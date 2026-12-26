// Regression tests for the guest / auto-run guard (P0.4) and the .env.example quick start (P0.3).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { readFileSync } from "node:fs";
import { ROOT } from "./helpers.ts";

async function startServer(extra: Record<string, string> = {}): Promise<{ base: string; child: ChildProcess }> {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const child = spawn(process.execPath, ["src/server.ts"], { cwd: ROOT, env: { ...process.env, PORT: String(port), HOST: "127.0.0.1", SUBNET_DESK_OWNER_TOKEN: "", ...extra }, stdio: "ignore" });
  const base = "http://127.0.0.1:" + port;
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(base + "/api/health"); if (r.ok) break; } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  return { base, child };
}
const post = (base: string, path: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(base + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });

test("P0.4: live runs and approvals are refused without explicit opt-in / owner confirmation", async () => {
  const s = await startServer();
  try {
    const replay = await post(s.base, "/api/run", { question: "What changed in Bittensor subnet services this month?" });
    assert.equal(replay.status, 200);
    const live = await post(s.base, "/api/run", { question: "q", mode: "live" });
    assert.equal(live.status, 403);
    const liveOk = await post(s.base, "/api/run", { question: "q", mode: "live", live_opt_in: true, identity: "replay", discovery: "replay" });
    assert.equal(liveOk.status, 200);
    assert.equal((await liveOk.json()).mode, "live");

    const held = await (await post(s.base, "/api/run", { question: "What changed in Bittensor subnet services this month?", scenario: "overspend" })).json();
    assert.equal(held.holds.length, 1);
    const denied = await post(s.base, "/api/approve", { hold_id: held.holds[0].hold_id });
    assert.equal(denied.status, 403);
    const ok = await post(s.base, "/api/approve", { hold_id: held.holds[0].hold_id, owner_confirm: true });
    assert.equal(ok.status, 200);
    const approved = await ok.json();
    assert.equal(approved.ok, true);
    assert.equal(approved.run.workflow, "completed");
  } finally { s.child.kill(); }
});

test("P0.4: when SUBNET_DESK_OWNER_TOKEN is set, live runs and approvals need that token", async () => {
  const s = await startServer({ SUBNET_DESK_OWNER_TOKEN: "owner-secret-for-test" });
  try {
    const cfg = await (await fetch(s.base + "/api/config")).json();
    assert.equal(cfg.owner_token_required, true);
    assert.ok(!JSON.stringify(cfg).includes("owner-secret-for-test"));
    assert.equal((await post(s.base, "/api/run", { question: "q", mode: "live", live_opt_in: true })).status, 403);
    assert.equal((await post(s.base, "/api/run", { question: "q", mode: "live" }, { "x-owner-token": "wrong" })).status, 403);
    assert.equal((await post(s.base, "/api/run", { question: "q", mode: "live", identity: "replay" }, { "x-owner-token": "owner-secret-for-test" })).status, 200);
    const held = await (await post(s.base, "/api/run", { question: "q", scenario: "overspend" })).json();
    assert.equal((await post(s.base, "/api/approve", { hold_id: held.holds[0].hold_id, owner_confirm: true })).status, 403);
    assert.equal((await post(s.base, "/api/approve", { hold_id: held.holds[0].hold_id }, { "x-owner-token": "owner-secret-for-test" })).status, 200);
  } finally { s.child.kill(); }
});

test("P0.4: the page does not auto-run live mode on load, and sends opt-in only on a deliberate click", () => {
  const js = readFileSync(ROOT + "/public/app.js", "utf8");
  assert.match(js, /if \(state\.mode === "replay"\) run\(\);/);
  assert.doesNotMatch(js, /state\.preset = "services"; run\(\); \}\);/);
  assert.match(js, /live_opt_in: state\.mode === "live" && explicit/);
  assert.match(js, /owner_confirm: true/);
  assert.match(js, /run\(\{ explicit: true \}\)/);
});
