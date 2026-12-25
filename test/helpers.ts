import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { loadPolicy, type PlannedCall, type Policy } from "../src/policy.ts";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

export function policy(): { policy: Policy; sha256: string } {
  const { policy, sha256 } = loadPolicy(join(ROOT, "rulebook.bittensor.json"));
  return { policy, sha256 };
}

export function call(p: Partial<PlannedCall> & { netuid: number; op: string }): PlannedCall {
  return { id: p.id ?? "c", purpose: p.purpose ?? "test", args: p.args ?? {}, estimate_micros: p.estimate_micros ?? 1000, ...p } as PlannedCall;
}

export const verified = { verified: true, read_only: false, name: "architect.ai4" };
export const unverified = { verified: false, read_only: true, name: null };

export function ledger(spent = 0, calls = 0) {
  return { spentTodayMicros: () => spent, callsThisRun: () => calls };
}
