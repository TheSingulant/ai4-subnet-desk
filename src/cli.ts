// Command-line runner: npm run demo -- --scenario injection
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createDesk } from "./desk.ts";
import { verifyChain } from "./receipts.ts";
import type { Scenario } from "./orchestrator.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const get = (flag: string) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
const scenario = (get("--scenario") ?? "normal") as Scenario;
const question = get("--question") ?? (scenario === "injection" ? "Find a GPU hosting guide for Bittensor subnet services research" : "What changed in Bittensor subnet services this month?");
const desk = createDesk(ROOT);
const r = await desk.run({ question, scenario, mode: args.includes("--live") ? "live" : "replay", ai4: get("--ai4"), discovery: args.includes("--live-discovery") ? "live" : "replay", identity: args.includes("--live-identity") ? "live" : "replay" });
if (args.includes("--json")) {
  console.log(JSON.stringify(r, null, 2));
} else {
  console.log("AI4 Subnet Desk | " + r.mode_label);
  console.log("Run " + r.run_id + " | scenario " + r.scenario + " | question: " + r.question);
  console.log("Identity: " + (r.identity.name ?? r.identity.input) + " -> " + r.identity.verdict + (r.identity.read_only ? " (READ-ONLY)" : "") + " | binding " + (r.identity.binding ? (r.identity.binding.ok ? "verified" : "failed") : "n/a"));
  for (const t of r.timeline) {
    console.log("  [" + t.verdict.padEnd(5) + "] SN" + String(t.netuid).padEnd(3) + " " + t.subnet.padEnd(9) + " " + t.op.padEnd(32) + " " + t.rule_id + (t.executed ? "  -> " + t.status + " " + t.latency_ms + "ms $" + t.cost_usd : "  -> not sent"));
  }
  if (r.brief) console.log("Brief: " + r.brief.title);
  console.log("Spend (" + r.mode + "): $" + r.spend.total_usd + " | " + r.spend.bonus_note);
  const v = verifyChain(desk.chain.entries);
  console.log("Receipts: " + desk.chain.entries.length + " entries, chain " + (v.ok ? "PASS" : "FAIL") + ", head " + v.head);
}
