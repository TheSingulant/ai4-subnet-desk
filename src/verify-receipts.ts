// Independent receipt verifier: node src/verify-receipts.ts <receipts.json> [expected_head]
// Accepts a JSON array of receipts, or an object with an "entries" array (optionally "head"/"expected_head").
// Exit code 0 = PASS, 1 = FAIL, 2 = usage or read error.
// A PASS means the entries are internally consistent and hash-linked (tamper-evident).
// It does not prove that a provider issued a response, and it cannot stop someone who rewrites
// the whole log and recomputes every hash unless the head is pinned from somewhere trusted.

import { readFileSync } from "node:fs";
import { verifyChain } from "./receipts.ts";

const [file, headArg] = process.argv.slice(2);
if (!file) {
  console.error("usage: node src/verify-receipts.ts <receipts.json> [expected_head]");
  process.exit(2);
}
let data: any;
try { data = JSON.parse(readFileSync(file, "utf8")); } catch (e: any) {
  console.error("cannot read receipts: " + (e?.message ?? e));
  process.exit(2);
}
const entries = Array.isArray(data) ? data : data?.entries;
const expectedHead = headArg ?? (Array.isArray(data) ? null : data?.expected_head ?? null);
const v = verifyChain(entries, expectedHead);
const runs = Array.isArray(entries) ? [...new Set(entries.map((e: any) => e?.run_id))] : [];
console.log("Receipt verification: " + (v.ok ? "PASS" : "FAIL"));
console.log("Entries: " + v.entries + " | scope: " + (v.scope === "run" ? "single run (per-run hash links)" : "chain (prev_hash links)"));
console.log("Runs: " + runs.join(", "));
console.log("Head: " + v.head + (expectedHead ? " | expected head: " + (v.head === expectedHead ? "PASS" : "FAIL") : " | expected head: not pinned"));
for (const p of v.problems) console.log("  seq " + p.seq + ": " + p.problem);
console.log("Note: hash links show consistency and tamper-evidence, not provider authenticity.");
process.exit(v.ok ? 0 : 1);
