import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { ROOT } from "./helpers.ts";

async function startServer(): Promise<{ port: number; stop: () => void }> {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const child = spawn(process.execPath, ["src/server.ts"], { cwd: ROOT, env: { ...process.env, PORT: String(port), HOST: "127.0.0.1" }, stdio: "ignore" });
  for (let i = 0; i < 50; i++) {
    try { const r = await fetch("http://127.0.0.1:" + port + "/api/health"); if (r.ok) break; } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  return { port, stop: () => child.kill() };
}

test("server: guest UI, config, run, audio, receipts, verify and tamper detection", async () => {
  const s = await startServer();
  const base = "http://127.0.0.1:" + s.port;
  try {
    const html = await (await fetch(base + "/")).text();
    assert.match(html, /Subnet Desk/);
    assert.match(html, /Guest mode/);
    const cfg = await (await fetch(base + "/api/config")).json();
    assert.equal(cfg.presets.length, 5);
    const run = await (await fetch(base + "/api/run", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ question: "What changed in Bittensor subnet services this month?" }) })).json();
    assert.equal(run.mode, "replay");
    const audio = await fetch(base + run.audio.url);
    assert.equal(audio.status, 200);
    assert.match(String(audio.headers.get("content-type")), /audio/);
    const rec = await (await fetch(base + "/api/receipts")).json();
    const ok = await (await fetch(base + "/api/verify", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entries: rec.entries }) })).json();
    assert.equal(ok.ok, true);
    const tampered = JSON.parse(JSON.stringify(rec.entries));
    tampered[3].ts = tampered[3].ts.replace(/\dZ$/, "9Z") === tampered[3].ts ? tampered[3].ts + "x" : tampered[3].ts.replace(/\dZ$/, "9Z");
    const bad = await (await fetch(base + "/api/verify", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entries: tampered }) })).json();
    assert.equal(bad.ok, false);
    assert.equal(bad.first_bad_seq, 3);
    const traversal = await fetch(base + "/../package.json");
    assert.notEqual(traversal.status, 200);
  } finally { s.stop(); }
});
