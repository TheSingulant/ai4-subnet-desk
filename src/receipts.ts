// Tamper-evident SHA-256 receipt chain.
//
// Every gate decision, approval, subnet call, skipped call and run marker becomes one entry.
// entry_hash = SHA-256(canonical JSON of the entry without entry_hash).
// Each entry carries prev_hash = the previous entry_hash (64 zeros for the first).
//
// Design lineage: the hash-chained audit log from Rulebook for Jira (disclosed in README).

import { canonicalJson } from "./canonical.ts";
import { sha256Hex, ZERO_HASH } from "./hash.ts";

export type ReceiptKind =
  | "run_start"
  | "identity"
  | "binding"
  | "discovery"
  | "plan"
  | "gate_decision"
  | "approval_granted"
  | "subnet_call"
  | "call_skipped"
  | "injection_detected"
  | "run_end";

export interface ReceiptBody {
  seq: number;
  ts: string;
  run_id: string;
  kind: ReceiptKind;
  mode: "replay" | "live" | "mixed";
  ai4: string | null;
  hotkey: string | null;
  netuid: number | null;
  subnet: string | null;
  service_hotkey: string | null;
  op: string | null;
  request_sha256: string | null;
  response_sha256: string | null;
  status: number | string | null;
  latency_ms: number | null;
  cost_usd_micros: number;
  estimate_usd_micros: number | null;
  gate_verdict: "ALLOW" | "HOLD" | "BLOCK" | null;
  rule_id: string | null;
  outbound_request_sent: boolean | null;
  detail: Record<string, unknown>;
  prev_hash: string;
}

export interface Receipt extends ReceiptBody { entry_hash: string }

export function hashEntry(body: ReceiptBody): string {
  return sha256Hex(canonicalJson(body));
}

export class ReceiptChain {
  entries: Receipt[] = [];

  append(fields: Omit<ReceiptBody, "seq" | "prev_hash">): Receipt {
    const prev = this.entries.length ? this.entries[this.entries.length - 1].entry_hash : ZERO_HASH;
    const body: ReceiptBody = { seq: this.entries.length, ...fields, prev_hash: prev };
    const entry: Receipt = { ...body, entry_hash: hashEntry(body) };
    this.entries.push(entry);
    return entry;
  }

  head(): string {
    return this.entries.length ? this.entries[this.entries.length - 1].entry_hash : ZERO_HASH;
  }
}

export interface VerifyResult {
  ok: boolean;
  entries: number;
  head: string;
  first_bad_seq: number | null;
  problems: { seq: number; problem: string }[];
  checked: { seq: number; ok: boolean; expected_hash: string; stored_hash: string }[];
}

export function verifyChain(entries: unknown, expectedHead?: string | null): VerifyResult {
  const problems: VerifyResult["problems"] = [];
  const checked: VerifyResult["checked"] = [];
  if (!Array.isArray(entries)) return { ok: false, entries: 0, head: ZERO_HASH, first_bad_seq: 0, problems: [{ seq: 0, problem: "not an array" }], checked };
  let prev = ZERO_HASH;
  let offset = 0;
  let firstBad: number | null = null;
  entries.forEach((raw, i) => {
    const e = raw as Receipt;
    let ok = true;
    const fail = (problem: string) => { ok = false; problems.push({ seq: offset + i, problem }); };
    if (!e || typeof e !== "object") { fail("entry is not an object"); }
    else {
      if (i === 0 && typeof e.seq === "number") offset = e.seq; // a contiguous slice (e.g. one run) may start after 0
      if (e.seq !== offset + i) fail(`seq is ${String(e.seq)}, expected ${offset + i}`);
      if (i > 0 && e.prev_hash !== prev) fail("prev_hash does not match the previous entry's hash");
      if (i === 0 && e.seq === 0 && e.prev_hash !== ZERO_HASH) fail("first entry prev_hash is not zero");
      const { entry_hash, ...body } = e;
      let expected = "";
      try { expected = hashEntry(body as ReceiptBody); } catch { expected = "unhashable"; }
      if (expected !== entry_hash) fail("entry_hash does not match the entry's contents (entry was changed)");
      checked.push({ seq: i, ok, expected_hash: expected, stored_hash: String(entry_hash) });
      prev = typeof entry_hash === "string" ? entry_hash : "";
    }
    if (!ok && firstBad === null) firstBad = offset + i;
  });
  if (expectedHead && entries.length && prev !== expectedHead) {
    problems.push({ seq: offset + entries.length - 1, problem: "chain head does not match the expected head (entries may be missing from the end)" });
    if (firstBad === null) firstBad = offset + entries.length - 1;
  }
  return { ok: problems.length === 0, entries: entries.length, head: prev, first_bad_seq: firstBad, problems, checked };
}
