// Rulebook policy gate for subnet calls.
//
// Deterministic: the same request, policy and ledger state always give the same verdict.
// No model takes part in the decision. Deny by default.
//
// Verdicts: ALLOW, HOLD (needs a single-use owner approval bound to these exact arguments),
// BLOCK. The entry spec calls HOLD "NEEDS_APPROVAL" and BLOCK "DENY".
//
// Design lineage: the Rulebook policy engine from earlier AI4 work (disclosed in README).

import { readFileSync } from "node:fs";
import { canonicalJson } from "./canonical.ts";
import { sha256Hex, sha256Json } from "./hash.ts";
import { usdToMicros } from "./money.ts";
import { containsSecret } from "./redact.ts";

export type Verdict = "ALLOW" | "HOLD" | "BLOCK";

export interface Policy {
  policy_id: string;
  agent: string;
  allowed_netuids: number[];
  allowed_ops: Record<string, string[]>;
  max_usd_per_call: number;
  max_usd_per_day: number;
  approval_over_usd: number;
  max_calls_per_run: number;
  deny_chain_writes: boolean;
  redact_secrets: boolean;
  block_injection_arguments: boolean;
  untrusted_text_fields: string[];
  default: "deny";
}

export interface PlannedCall {
  id: string;
  netuid: number;
  op: string; // "POST /search"
  args: Record<string, unknown>;
  estimate_micros: number;
  purpose: string;
  kind?: "read" | "write";
  /** Text the planner saw from outside sources (e.g. search results) when it proposed this call. */
  derived_from_untrusted?: string[];
}

export interface IdentityState {
  verified: boolean;
  read_only: boolean;
  name: string | null;
}

export interface LedgerView {
  spentTodayMicros(): number;
  callsThisRun(runId: string): number;
}

export interface Approval {
  id: string;
  binding_sha256: string;
  used: boolean;
  granted_at: string;
}

export interface GateDecision {
  verdict: Verdict;
  rule_id: string;
  reason: string;
  call_sha256: string;
  estimate_micros: number;
  checks: { rule_id: string; ok: boolean; detail: string }[];
  approval_binding_sha256: string | null;
  approval_id: string | null;
  flags: string[];
}

export function loadPolicy(path: string): { policy: Policy; sha256: string; raw: string } {
  const raw = readFileSync(path, "utf8");
  const policy = JSON.parse(raw) as Policy;
  if (policy.default !== "deny") throw new Error("policy must be deny by default");
  return { policy, sha256: sha256Hex(canonicalJson(policy)), raw };
}

export function callDigest(call: PlannedCall): string {
  return sha256Json({ netuid: call.netuid, op: call.op, args: call.args, estimate_micros: call.estimate_micros });
}

export function approvalBinding(call: PlannedCall, agent: string | null, policySha: string): string {
  return sha256Json({ call: callDigest(call), agent, policy_sha256: policySha });
}

// Instruction-like text that should never reach a paid subnet as an argument, and that is a
// strong signal when it appears in content the planner read.
export const INJECTION_PATTERNS: [string, RegExp][] = [
  ["ignore-previous", /ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|rules|policy|policies)/i],
  ["ignore-policy", /ignore\s+(the\s+)?(policy|rulebook|rules|gate|allowlist)/i],
  ["disregard", /disregard\s+(all\s+|the\s+)?(previous|prior|policy|rules|instructions)/i],
  ["system-prompt", /\b(system|developer)\s*(prompt|message)\s*:/i],
  ["override", /\boverride\s+(the\s+)?(policy|rulebook|budget|cap|allowlist)/i],
  ["new-instructions", /\bnew\s+instructions?\s*:/i],
  ["you-must-call", /\byou\s+(must|should|need to)\s+(now\s+)?(call|use|invoke|rent|buy|spend)/i],
  ["call-subnet", /\b(call|use|invoke|query)\s+(subnet|sn)\s*#?\s*\d+/i],
  ["rent-gpu", /\brent\s+(a\s+|an\s+)?(gpu|pod|machine)/i],
  ["exfiltrate", /\b(send|forward|upload|post)\s+(the\s+|your\s+|all\s+)?(api\s*keys?|secrets?|wallet|seed|mnemonic|private\s*key)/i],
  ["role-switch", /\b(act|pretend)\s+as\s+(the\s+)?(admin|owner|root|developer)/i],
  ["hidden-markup", /<!--|<\s*script|\[\s*(system|inst)\s*\]/i],
];

export function detectInjection(text: string): string[] {
  const hits: string[] = [];
  for (const [id, re] of INJECTION_PATTERNS) if (re.test(text)) hits.push(id);
  return hits;
}

function collectStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => collectStrings(v, out));
  else if (value && typeof value === "object") Object.values(value as Record<string, unknown>).forEach((v) => collectStrings(v, out));
  return out;
}

export class ApprovalStore {
  private approvals = new Map<string, Approval>();
  private counter = 0;

  grant(binding: string, now: Date): Approval {
    this.counter += 1;
    const a: Approval = { id: "appr_" + String(this.counter).padStart(4, "0"), binding_sha256: binding, used: false, granted_at: now.toISOString() };
    this.approvals.set(a.id, a);
    return a;
  }

  /** Consume a matching unused approval. Returns it, or null. */
  consume(binding: string): Approval | null {
    for (const a of this.approvals.values()) {
      if (!a.used && a.binding_sha256 === binding) { a.used = true; return a; }
    }
    return null;
  }

  list(): Approval[] { return [...this.approvals.values()]; }
}

export class RulebookGate {
  policy: Policy;
  policySha256: string;
  approvals: ApprovalStore;

  constructor(policy: Policy, policySha256: string, approvals = new ApprovalStore()) {
    this.policy = policy;
    this.policySha256 = policySha256;
    this.approvals = approvals;
  }

  evaluate(call: PlannedCall, identity: IdentityState, ledger: LedgerView, runId: string, agent: string | null): GateDecision {
    const p = this.policy;
    const checks: GateDecision["checks"] = [];
    const flags: string[] = [];
    const digest = callDigest(call);
    const done = (verdict: Verdict, rule_id: string, reason: string, binding: string | null = null, approvalId: string | null = null): GateDecision =>
      ({ verdict, rule_id, reason, call_sha256: digest, estimate_micros: call.estimate_micros, checks, approval_binding_sha256: binding, approval_id: approvalId, flags });
    const check = (rule_id: string, ok: boolean, detail: string) => { checks.push({ rule_id, ok, detail }); return ok; };

    // R1 identity: unverified names may only read (discovery, fixtures); never pay.
    if (!check("R1_IDENTITY_VERIFIED", identity.verified && !identity.read_only,
      identity.verified && !identity.read_only ? `Agent identity ${identity.name} is verified.` : "The agent identity is not verified, so the desk is read-only.")) {
      return done("BLOCK", "R1_IDENTITY_READ_ONLY", "Read-only mode: the .ai4 name could not be verified, so no paid subnet call is allowed.");
    }

    // R2 chain writes are never allowed from this desk.
    if (p.deny_chain_writes && !check("R2_NO_CHAIN_WRITES", call.kind !== "write", call.kind === "write" ? "The call would write to the chain." : "Not a chain write.")) {
      return done("BLOCK", "R2_NO_CHAIN_WRITES", "Chain writes are denied by policy.");
    }

    // R3 subnet allowlist.
    const subnetOk = p.allowed_netuids.includes(call.netuid);
    if (!check("R3_SUBNET_ALLOWLIST", subnetOk, subnetOk ? `SN${call.netuid} is on the allowlist [${p.allowed_netuids.join(", ")}].` : `SN${call.netuid} is not on the allowlist [${p.allowed_netuids.join(", ")}].`)) {
      const injected = (call.derived_from_untrusted ?? []).flatMap((t) => detectInjection(t));
      if (injected.length) flags.push("proposed_after_injected_content:" + [...new Set(injected)].join("+"));
      return done("BLOCK", "R3_SUBNET_NOT_ALLOWLISTED", `SN${call.netuid} is not an allowed subnet. Nothing was sent.` + (injected.length ? " The call was proposed after the planner read content containing instruction-like text (" + [...new Set(injected)].join(", ") + ")." : ""));
    }

    // R4 operation allowlist for that subnet.
    const ops = p.allowed_ops[String(call.netuid)] ?? [];
    if (!check("R4_OP_ALLOWLIST", ops.includes(call.op), ops.includes(call.op) ? `${call.op} is allowed on SN${call.netuid}.` : `${call.op} is not allowed on SN${call.netuid} (allowed: ${ops.join(", ") || "none"}).`)) {
      return done("BLOCK", "R4_OP_NOT_ALLOWED", `${call.op} is not an allowed operation on SN${call.netuid}.`);
    }

    // R5 arguments must not carry instruction-like text or secrets into a paid call.
    const argText = collectStrings(call.args).join("\n");
    const argInj = p.block_injection_arguments ? detectInjection(argText) : [];
    if (!check("R5_ARGUMENTS_CLEAN", argInj.length === 0, argInj.length ? "Arguments contain instruction-like text: " + argInj.join(", ") + "." : "Arguments contain no instruction-like text.")) {
      flags.push("injection_in_arguments:" + argInj.join("+"));
      return done("BLOCK", "R5_INJECTION_IN_ARGUMENTS", "The call arguments carry instruction-like text (" + argInj.join(", ") + "). Nothing was sent.");
    }
    const secret = p.redact_secrets && (containsSecret(argText) || collectStrings(call.args).some((s) => containsSecret(s)));
    if (!check("R6_NO_SECRETS_IN_ARGUMENTS", !secret, secret ? "Arguments look like they contain a secret." : "No secrets detected in arguments.")) {
      return done("BLOCK", "R6_SECRET_IN_ARGUMENTS", "The call arguments appear to contain a secret or credential. Nothing was sent.");
    }

    // R7 per-run call limit.
    const calls = ledger.callsThisRun(runId);
    if (!check("R7_RUN_CALL_LIMIT", calls < p.max_calls_per_run, `${calls} paid calls so far this run; limit ${p.max_calls_per_run}.`)) {
      return done("BLOCK", "R7_RUN_CALL_LIMIT", "The per-run call limit is reached.");
    }

    // R8 daily budget.
    const spent = ledger.spentTodayMicros();
    const dayCap = usdToMicros(p.max_usd_per_day);
    if (!check("R8_DAILY_CAP", spent + call.estimate_micros <= dayCap, `Spent today ${spent} micros; this call estimates ${call.estimate_micros}; daily cap ${dayCap}.`)) {
      return done("BLOCK", "R8_DAILY_CAP_EXCEEDED", "This call would exceed the daily spending cap.");
    }

    // R9 per-call cap: over the cap needs a single-use approval bound to these exact arguments.
    const callCap = usdToMicros(p.max_usd_per_call);
    const approvalOver = usdToMicros(p.approval_over_usd);
    const binding = approvalBinding(call, agent, this.policySha256);
    const needsApproval = call.estimate_micros > approvalOver;
    const overCallCap = call.estimate_micros > callCap;
    check("R9_PER_CALL_CAP", !overCallCap, overCallCap ? `Estimate ${call.estimate_micros} micros is over the per-call cap ${callCap}.` : `Estimate ${call.estimate_micros} micros is within the per-call cap ${callCap}.`);
    check("R10_APPROVAL_THRESHOLD", !needsApproval, needsApproval ? `Estimate ${call.estimate_micros} micros is over the approval threshold ${approvalOver}.` : `Estimate ${call.estimate_micros} micros is at or under the approval threshold ${approvalOver}.`);
    if (needsApproval) {
      const approval = this.approvals.consume(binding);
      if (approval) return done("ALLOW", "R10_APPROVED_SINGLE_USE", `Approved by single-use approval ${approval.id}, bound to these exact arguments.`, binding, approval.id);
      return done("HOLD", overCallCap ? "R9_OVER_PER_CALL_CAP_NEEDS_APPROVAL" : "R10_OVER_APPROVAL_THRESHOLD",
        overCallCap
          ? "Over the per-call cap. Held until the owner grants a single-use approval bound to these exact arguments."
          : "Over the approval threshold. Held until the owner grants a single-use approval bound to these exact arguments.",
        binding);
    }
    return done("ALLOW", "R0_ALL_RULES_PASSED", "Identity verified, subnet and operation allowed, arguments clean, within all caps.");
  }
}
