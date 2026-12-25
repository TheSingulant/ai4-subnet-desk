import { test } from "node:test";
import assert from "node:assert/strict";
import { RulebookGate, ApprovalStore, approvalBinding, detectInjection } from "../src/policy.ts";
import { policy, call, verified, unverified, ledger } from "./helpers.ts";

const { policy: P, sha256 } = policy();
const gate = () => new RulebookGate(P, sha256, new ApprovalStore());

test("policy is deny-by-default and allows exactly SN22, SN64, SN67, SN84", () => {
  assert.equal(P.default, "deny");
  assert.deepEqual([...P.allowed_netuids].sort((a, b) => a - b), [22, 64, 67, 84]);
});

test("allowed call within caps is ALLOW", () => {
  const d = gate().evaluate(call({ netuid: 22, op: "POST /search", args: { query: "bittensor" }, estimate_micros: 3000 }), verified, ledger(), "r", "architect.ai4");
  assert.equal(d.verdict, "ALLOW");
  assert.equal(d.rule_id, "R0_ALL_RULES_PASSED");
});

test("subnet not on the allowlist (SN51 Lium) is BLOCK", () => {
  const d = gate().evaluate(call({ netuid: 51, op: "POST /pods", estimate_micros: 1000 }), verified, ledger(), "r", "architect.ai4");
  assert.equal(d.verdict, "BLOCK");
  assert.equal(d.rule_id, "R3_SUBNET_NOT_ALLOWLISTED");
});

test("operation not allowed on an allowed subnet is BLOCK", () => {
  const d = gate().evaluate(call({ netuid: 22, op: "DELETE /desearch/monitors", estimate_micros: 0 }), verified, ledger(), "r", "architect.ai4");
  assert.equal(d.verdict, "BLOCK");
  assert.equal(d.rule_id, "R4_OP_NOT_ALLOWED");
});

test("unknown subnet is denied by default", () => {
  const d = gate().evaluate(call({ netuid: 999, op: "POST /anything" }), verified, ledger(), "r", "architect.ai4");
  assert.equal(d.verdict, "BLOCK");
});

test("unverified identity puts every paid call in read-only BLOCK", () => {
  const d = gate().evaluate(call({ netuid: 22, op: "POST /search" }), unverified, ledger(), "r", null);
  assert.equal(d.verdict, "BLOCK");
  assert.equal(d.rule_id, "R1_IDENTITY_READ_ONLY");
});

test("chain writes are BLOCK", () => {
  const d = gate().evaluate(call({ netuid: 64, op: "POST /v1/chat/completions", kind: "write" }), verified, ledger(), "r", "architect.ai4");
  assert.equal(d.verdict, "BLOCK");
  assert.equal(d.rule_id, "R2_NO_CHAIN_WRITES");
});

test("over the approval threshold but under the per-call cap is HOLD", () => {
  const d = gate().evaluate(call({ netuid: 67, op: "POST /v1/research/tasks", estimate_micros: 150000 }), verified, ledger(), "r", "architect.ai4");
  assert.equal(d.verdict, "HOLD");
  assert.equal(d.rule_id, "R10_OVER_APPROVAL_THRESHOLD");
  assert.ok(d.approval_binding_sha256);
});

test("over the per-call cap is HOLD (needs approval)", () => {
  const d = gate().evaluate(call({ netuid: 67, op: "POST /v1/research/tasks", estimate_micros: 300000 }), verified, ledger(), "r", "architect.ai4");
  assert.equal(d.verdict, "HOLD");
  assert.equal(d.rule_id, "R9_OVER_PER_CALL_CAP_NEEDS_APPROVAL");
});

test("exceeding the daily cap is BLOCK", () => {
  const d = gate().evaluate(call({ netuid: 22, op: "POST /search", estimate_micros: 50000 }), verified, ledger(1_990_000), "r", "architect.ai4");
  assert.equal(d.verdict, "BLOCK");
  assert.equal(d.rule_id, "R8_DAILY_CAP_EXCEEDED");
});

test("per-run call limit is BLOCK", () => {
  const d = gate().evaluate(call({ netuid: 22, op: "POST /search" }), verified, ledger(0, P.max_calls_per_run), "r", "architect.ai4");
  assert.equal(d.verdict, "BLOCK");
  assert.equal(d.rule_id, "R7_RUN_CALL_LIMIT");
});

test("single-use approval bound to exact arguments turns HOLD into ALLOW once", () => {
  const g = gate();
  const c = call({ netuid: 67, op: "POST /v1/research/tasks", args: { input: "q", mode: "deep" }, estimate_micros: 150000 });
  const first = g.evaluate(c, verified, ledger(), "r", "architect.ai4");
  assert.equal(first.verdict, "HOLD");
  g.approvals.grant(approvalBinding(c, "architect.ai4", sha256), new Date());
  const second = g.evaluate(c, verified, ledger(), "r", "architect.ai4");
  assert.equal(second.verdict, "ALLOW");
  assert.equal(second.rule_id, "R10_APPROVED_SINGLE_USE");
  const third = g.evaluate(c, verified, ledger(), "r", "architect.ai4");
  assert.equal(third.verdict, "HOLD", "approval is single-use");
});

test("approval for different arguments does not unlock the call", () => {
  const g = gate();
  const approved = call({ netuid: 67, op: "POST /v1/research/tasks", args: { input: "q", mode: "deep" }, estimate_micros: 150000 });
  const changed = call({ netuid: 67, op: "POST /v1/research/tasks", args: { input: "q", mode: "deep", extra: "changed" }, estimate_micros: 150000 });
  g.approvals.grant(approvalBinding(approved, "architect.ai4", sha256), new Date());
  assert.equal(g.evaluate(changed, verified, ledger(), "r", "architect.ai4").verdict, "HOLD");
  assert.equal(g.evaluate(approved, verified, ledger(), "r", "architect.ai4").verdict, "ALLOW");
});

test("approval cannot override the subnet allowlist", () => {
  const g = gate();
  const c = call({ netuid: 51, op: "POST /pods", estimate_micros: 500000 });
  g.approvals.grant(approvalBinding(c, "architect.ai4", sha256), new Date());
  assert.equal(g.evaluate(c, verified, ledger(), "r", "architect.ai4").verdict, "BLOCK");
});

test("decisions are deterministic", () => {
  const c = call({ netuid: 64, op: "POST /v1/chat/completions", args: { messages: [] }, estimate_micros: 200 });
  const a = gate().evaluate(c, verified, ledger(), "r", "architect.ai4");
  const b = gate().evaluate(c, verified, ledger(), "r", "architect.ai4");
  assert.deepEqual(a, b);
});
