// Tamper-evident SHA-256 receipt chain.
//
// Every gate decision, approval, subnet call, skipped call and run marker becomes one entry.
// entry_hash = SHA-256(canonical JSON of the entry without entry_hash).
// Each entry carries prev_hash = the previous entry_hash (64 zeros for the first).
// Each entry also carries run_prev_hash = the previous entry_hash of the same run, so one
// run's receipts can be verified on their own even when a later approval appended entries
// for that run after other runs were written.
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
  | "run_end"
  | "run_resumed";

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
  /** Hash of the previous entry of the same run (64 zeros for the run's first entry). */
  run_prev_hash?: string;
}

export interface Receipt extends ReceiptBody { entry_hash: string }

export function hashEntry(body: ReceiptBody): string {
  return sha256Hex(canonicalJson(body));
}

export class ReceiptChain {
  entries: Receipt[] = [];
  private runHeads = new Map<string, string>();

  append(fields: Omit<ReceiptBody, "seq" | "prev_hash" | "run_prev_hash">): Receipt {
    const prev = this.entries.length ? this.entries[this.entries.length - 1].entry_hash : ZERO_HASH;
    const runPrev = this.runHeads.get(fields.run_id) ?? ZERO_HASH;
    const body: ReceiptBody = { seq: this.entries.length, ...fields, prev_hash: prev, run_prev_hash: runPrev };
    const entry: Receipt = { ...body, entry_hash: hashEntry(body) };
    this.entries.push(entry);
    this.runHeads.set(fields.run_id, entry.entry_hash);
    return entry;
  }

  head(): string {
    return this.entries.length ? this.entries[this.entries.length - 1].entry_hash : ZERO_HASH;
  }

  /** Entries of one run, in chain order (may be non-contiguous after a delayed approval). */
  forRun(runId: string): Receipt[] {
    return this.entries.filter((e) => e.run_id === runId);
  }
}

export interface VerifyResult {
  ok: boolean;
  entries: number;
  head: string;
  first_bad_seq: number | null;
  problems: { seq: number; problem: string }[];
  checked: { seq: number; ok: boolean; expected_hash: string; stored_hash: string }[];
  /** "chain" = global prev_hash links checked; "run" = per-run run_prev_hash links checked (non-contiguous single-run slice). */
  scope: "chain" | "run";
}

/**
 * Verify a receipt chain.
 *
 * - Full chain or contiguous slice: sequence numbers and prev_hash links are checked.
 * - One run's receipts (all entries share a run_id and carry run_prev_hash) that are no longer
 *   contiguous, because an approval appended entries after later runs: the per-run links
 *   (run_prev_hash) are checked instead, and the slice must start at the run's first entry.
 *
 * A passing result shows the entries are internally consistent and hash-linked. It is
 * tamper-evidence, not proof against someone who can rewrite the whole log and recompute it.
 */
export function verifyChain(entries: unknown, expectedHead?: string | null): VerifyResult {
  const problems: VerifyResult["problems"] = [];
  const checked: VerifyResult["checked"] = [];
  if (!Array.isArray(entries)) return { ok: false, entries: 0, head: ZERO_HASH, first_bad_seq: 0, problems: [{ seq: 0, problem: "not an array" }], checked, scope: "chain" };
  let prev = ZERO_HASH;
  let offset = 0;
  let firstBad: number | null = null;
  const list = entries as Receipt[];
  const objs = list.every((e) => e && typeof e === "object");
  const sameRun = objs && list.length > 0 && list.every((e) => typeof e.run_id === "string" && e.run_id === list[0].run_id && typeof e.run_prev_hash === "string");
  const contiguous = objs && list.every((e, i) => i === 0 || e.seq === (list[i - 1]?.seq ?? NaN) + 1);
  const runScoped = sameRun && !contiguous;
  let runPrev = ZERO_HASH;
  let lastSeq = -1;
  const runHeads = new Map<string, string>();
  entries.forEach((raw, i) => {
    const e = raw as Receipt;
    let ok = true;
    const fail = (problem: string) => { ok = false; problems.push({ seq: typeof e?.seq === "number" ? e.seq : offset + i, problem }); };
    if (!e || typeof e !== "object") { fail("entry is not an object"); }
    else if (runScoped) {
      if (i === 0 && e.run_prev_hash !== ZERO_HASH) fail("run slice does not start at the run's first entry");
      if (i > 0 && e.run_prev_hash !== runPrev) fail("run_prev_hash does not match the previous entry of this run");
      if (i > 0 && !(e.seq > lastSeq)) fail("seq " + String(e.seq) + " is not after the previous entry of this run");
      lastSeq = e.seq;
    } else {
      if (i === 0 && typeof e.seq === "number") offset = e.seq; // a contiguous slice (e.g. one run) may start after 0
      if (e.seq !== offset + i) fail("seq is " + String(e.seq) + ", expected " + (offset + i));
      if (i > 0 && e.prev_hash !== prev) fail("prev_hash does not match the previous entry's hash");
      if (i === 0 && e.seq === 0 && e.prev_hash !== ZERO_HASH) fail("first entry prev_hash is not zero");
      // Per-run links, when present: the first entry of a run links to zeros, later ones to the run's previous entry.
      if (typeof e.run_prev_hash === "string" && typeof e.run_id === "string") {
        const expectedRunPrev = runHeads.get(e.run_id);
        if (expectedRunPrev !== undefined && e.run_prev_hash !== expectedRunPrev) fail("run_prev_hash does not match the previous entry of this run");
        if (expectedRunPrev === undefined && i > 0 && e.seq !== 0 && e.run_prev_hash === ZERO_HASH && list.slice(0, i).some((x) => x?.run_id === e.run_id)) fail("run_prev_hash is zero but this run already has entries");
      }
    }
    if (e && typeof e === "object") {
      const { entry_hash, ...body } = e;
      let expected = "";
      try { expected = hashEntry(body as ReceiptBody); } catch { expected = "unhashable"; }
      if (expected !== entry_hash) fail("entry_hash does not match the entry's contents (entry was changed)");
      checked.push({ seq: typeof e.seq === "number" ? e.seq : i, ok, expected_hash: expected, stored_hash: String(entry_hash) });
      prev = typeof entry_hash === "string" ? entry_hash : "";
      runPrev = prev;
      if (typeof e.run_id === "string") runHeads.set(e.run_id, prev);
    }
    if (!ok && firstBad === null) firstBad = typeof e?.seq === "number" ? e.seq : offset + i;
  });
  if (expectedHead && entries.length && prev !== expectedHead) {
    problems.push({ seq: offset + entries.length - 1, problem: "chain head does not match the expected head (entries may be missing from the end)" });
    if (firstBad === null) firstBad = offset + entries.length - 1;
  }
  return { ok: problems.length === 0, entries: entries.length, head: prev, first_bad_seq: firstBad, problems, checked, scope: runScoped ? "run" : "chain" };
}
