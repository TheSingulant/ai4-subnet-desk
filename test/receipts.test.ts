import { test } from "node:test";
import assert from "node:assert/strict";
import { ReceiptChain, verifyChain } from "../src/receipts.ts";
import { createDesk } from "../src/desk.ts";
import { ROOT } from "./helpers.ts";

function chain(n = 5) {
  const c = new ReceiptChain();
  for (let i = 0; i < n; i++) {
    c.append({ ts: "2026-12-24T20:00:0" + i + "Z", run_id: "r", kind: "subnet_call", mode: "replay", ai4: "architect.ai4", hotkey: null, netuid: 22, subnet: "Desearch", service_hotkey: null, op: "POST /search", request_sha256: null, response_sha256: null, status: 200, latency_ms: 1, cost_usd_micros: 3000, estimate_usd_micros: 3000, gate_verdict: "ALLOW", rule_id: "R0", outbound_request_sent: true, detail: { i } });
  }
  return c;
}

test("fresh chain verifies and links prev_hash", () => {
  const c = chain();
  const v = verifyChain(c.entries);
  assert.equal(v.ok, true);
  assert.equal(v.head, c.head());
  assert.equal(c.entries[0].prev_hash, "0".repeat(64));
  for (let i = 1; i < c.entries.length; i++) assert.equal(c.entries[i].prev_hash, c.entries[i - 1].entry_hash);
});

test("changing one field (one byte) fails at that entry", () => {
  const c = chain();
  const copy = JSON.parse(JSON.stringify(c.entries));
  copy[2].cost_usd_micros = 3001;
  const v = verifyChain(copy);
  assert.equal(v.ok, false);
  assert.equal(v.first_bad_seq, 2);
});

test("changing a hash fails", () => {
  const c = chain();
  const copy = JSON.parse(JSON.stringify(c.entries));
  copy[1].entry_hash = copy[1].entry_hash.replace(/^./, copy[1].entry_hash[0] === "a" ? "b" : "a");
  const v = verifyChain(copy);
  assert.equal(v.ok, false);
  assert.ok(v.first_bad_seq !== null && v.first_bad_seq <= 2);
});

test("deleting an entry fails", () => {
  const c = chain();
  const copy = JSON.parse(JSON.stringify(c.entries));
  copy.splice(2, 1);
  assert.equal(verifyChain(copy).ok, false);
});

test("reordering entries fails", () => {
  const c = chain();
  const copy = JSON.parse(JSON.stringify(c.entries));
  [copy[1], copy[3]] = [copy[3], copy[1]];
  assert.equal(verifyChain(copy).ok, false);
});

test("truncating the end is caught when the head is pinned", () => {
  const c = chain();
  const copy = JSON.parse(JSON.stringify(c.entries)).slice(0, 4);
  assert.equal(verifyChain(copy).ok, true, "a prefix alone still links");
  assert.equal(verifyChain(copy, c.head()).ok, false);
});

test("inserting a forged entry fails", () => {
  const c = chain();
  const copy = JSON.parse(JSON.stringify(c.entries));
  copy.splice(2, 0, { ...copy[2], detail: { forged: true } });
  assert.equal(verifyChain(copy).ok, false);
});

test("key order does not matter for hashing (canonical JSON)", () => {
  const c = chain(2);
  const reordered = c.entries.map((e) => Object.fromEntries(Object.entries(e).reverse()));
  assert.equal(verifyChain(reordered).ok, true);
});

test("desk runs write a verifiable chain across scenarios, and receipts never contain secrets", async () => {
  const desk = createDesk(ROOT);
  await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  await desk.run({ question: "Find a GPU hosting guide", scenario: "injection" });
  await desk.run({ question: "x", scenario: "overspend" });
  await desk.run({ question: "x", scenario: "unverified" });
  const v = verifyChain(desk.chain.entries);
  assert.equal(v.ok, true);
  assert.ok(desk.chain.entries.length > 50);
  const text = JSON.stringify(desk.chain.entries);
  assert.ok(!/demo-binding-private|PRIVATE KEY/.test(text));
});

test("every gate decision and subnet call is receipted", async () => {
  const desk = createDesk(ROOT);
  const r = await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  const decisions = r.receipts.filter((e) => e.kind === "gate_decision");
  const calls = r.receipts.filter((e) => e.kind === "subnet_call");
  assert.equal(decisions.length, r.timeline.length);
  assert.equal(calls.length, r.timeline.filter((t) => t.executed).length);
  // Replay never sends an outbound request.
  for (const c of calls) { assert.ok(c.request_sha256 && c.response_sha256); assert.equal(c.outbound_request_sent, false); }
});

test("a contiguous slice of the chain (one run) verifies, and tampering inside it fails", async () => {
  const desk = createDesk(ROOT);
  await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  const second = await desk.run({ question: "Find a GPU hosting guide", scenario: "injection" });
  const slice = JSON.parse(JSON.stringify(second.receipts));
  assert.ok(slice[0].seq > 0);
  assert.equal(verifyChain(slice).ok, true);
  slice[2].rule_id = "R0_FORGED";
  const v = verifyChain(slice);
  assert.equal(v.ok, false);
  assert.equal(v.first_bad_seq, slice[2].seq);
});

test("removing an entry from the chain fails", async () => {
  const desk = createDesk(ROOT);
  await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  const all = JSON.parse(JSON.stringify(desk.chain.entries));
  all.splice(3, 1);
  assert.equal(verifyChain(all).ok, false);
});
