// Regression tests for the confirmed review findings (P0 and P1), 2026-12-26.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createDesk, DEMO_AGENT_HOTKEY } from "../src/desk.ts";
import { verifyBinding, loadDemoKeys, signBinding } from "../src/binding.ts";
import { verifyChain } from "../src/receipts.ts";
import { replayDiscovery, type DiscoveryResult } from "../src/discovery.ts";
import { routesFromDiscovery, LiveAdapter, harnyxDeepEstimateMicros } from "../src/adapters.ts";
import { validateCitations, isAudioResult } from "../src/orchestrator.ts";
import { policy, ROOT } from "./helpers.ts";

function exampleEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const line of readFileSync(ROOT + "/.env.example", "utf8").split("\n")) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m) env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
  return env;
}

// ---------- mock subnet APIs ----------
interface Seen { path: string; method: string; auth: string | undefined; body: string }
interface MockOpts {
  plan?: number[];
  speech?: { type: string; body: Buffer };
  harnyxNoId?: boolean;
  researchStatus?: string;
}

async function mock(opts: MockOpts = {}): Promise<{ server: Server; base: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    seen.push({ path: req.url ?? "", method: req.method ?? "", auth: req.headers.authorization, body });
    const url = req.url ?? "";
    const send = (status: number, obj: unknown) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
    if (url === "/search") return send(200, { results: [{ title: "Mock source", url: "https://example.org/a", highlights: ["mock highlight"] }], cost_usd: 0.003 });
    if (url === "/v1/chat/completions") {
      const b = JSON.parse(body || "{}");
      const sys = String(b.messages?.[0]?.content ?? "");
      const plan = opts.plan ?? [22, 67, 64, 84];
      const content = sys.includes("You plan")
        ? JSON.stringify({ steps: plan.map((n) => ({ netuid: n, op: n === 51 ? "POST /pods" : "POST /x", purpose: "step " + n })) })
        : JSON.stringify({ title: "Mock brief", summary: "Mock summary [1] and [9]", key_points: ["one [7]"], caveats: [] });
      return send(200, { id: "mock", choices: [{ message: { role: "assistant", content } }], usage: { prompt_tokens: 100, completion_tokens: 50 } });
    }
    if (url === "/v1/research/tasks" && req.method === "POST") return send(202, opts.harnyxNoId ? { status: "queued" } : { id: "task-1", status: "queued" });
    if (url.startsWith("/v1/research/tasks/")) return send(200, { id: "task-1", status: opts.researchStatus ?? "completed", output: "Mock report [1]", citations: [{ url: "https://example.org/b", title: "Mock citation", excerpts: ["x"] }], credits_charged: "0.10" });
    if (url === "/v1/voices") return send(200, { voices: [{ id: "v-male", name: "Mock male", description: "male" }] });
    if (url === "/v1/audio/speech") {
      const s = opts.speech ?? { type: "audio/mpeg", body: Buffer.from("ID3mockaudio") };
      res.writeHead(200, { "content-type": s.type });
      return res.end(s.body);
    }
    send(404, { error: "not found" });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as any).port;
  return { server, base: "http://127.0.0.1:" + port, seen };
}

function liveEnv(base: string, extra: Record<string, string> = {}) {
  return { DESEARCH_API_KEY: "k-desearch", CHUTES_API_KEY: "k-chutes", HARNYX_API_KEY: "k-harnyx", SOREN_API_KEY: "k-soren",
    DESEARCH_API_BASE: base, CHUTES_API_BASE: base, HARNYX_API_BASE: base, SOREN_API_BASE: base, HARNYX_POLL_MS: "5", ...extra };
}

// ---------- P0.3 empty .env values ----------
test("P0.3: copying .env.example to .env keeps the demo hotkey, binding and Soren voice", async () => {
  const env = exampleEnv();
  assert.equal(env.AI4_AGENT_HOTKEY, "");
  assert.equal(env.SOREN_VOICE_ID, "");
  assert.equal(env.CHUTES_MODEL, "google/gemma-4-26B-A4B-it-TEE");
  const desk = createDesk(ROOT, env);
  assert.equal(desk.cfg.agentHotkey, DEMO_AGENT_HOTKEY);
  const r = await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  assert.equal(r.identity.binding?.ok, true);
  assert.equal(r.audio?.available, true, "blank SOREN_VOICE_ID falls back to automatic voice selection");
  const ws = createDesk(ROOT, { AI4_AGENT_HOTKEY: "   ", SOREN_VOICE_ID: "  ", CHUTES_MODEL: " " });
  assert.equal(ws.cfg.agentHotkey, DEMO_AGENT_HOTKEY);
});

test("P0.3: an empty hotkey never verifies a binding, even when both sides are empty", () => {
  const { policy: P, sha256 } = policy();
  const keys = loadDemoKeys(ROOT + "/fixtures/binding");
  const signed = signBinding({ type: "ai4.bittensor-binding.v1", ai4: P.agent, bittensor_hotkey: "", policy_sha256: sha256, issued_at: "2026-12-24T00:00:00Z", expires_at: "2027-02-21T05:38:32Z", signer_note: "demo" }, keys.privateKey, keys.publicHex);
  const v = verifyBinding(signed, { ai4: P.agent, hotkey: "", policySha256: sha256, trustedPublicKey: keys.publicHex, now: new Date("2026-12-25T00:00:00Z") });
  assert.equal(v.ok, false);
  assert.equal(v.steps.find((s) => s.id === "binding_hotkey")!.status, "fail");
  const ws = verifyBinding(signed, { ai4: P.agent, hotkey: "  ", policySha256: sha256, trustedPublicKey: keys.publicHex, now: new Date("2026-12-25T00:00:00Z") });
  assert.equal(ws.ok, false);
});

test("P0.3: blank CHUTES_MODEL falls back to the listed Gemma model, not 'default'", async () => {
  const m = await mock();
  try {
    const desk = createDesk(ROOT, liveEnv(m.base, { CHUTES_MODEL: "" }));
    await desk.run({ question: "mock", mode: "live", identity: "replay", discovery: "replay" });
    const chutes = m.seen.filter((s) => s.path === "/v1/chat/completions");
    assert.ok(chutes.length > 0);
    for (const c of chutes) assert.equal(JSON.parse(c.body).model, "google/gemma-4-26B-A4B-it-TEE");
  } finally { m.server.close(); }
});

// ---------- P0.12 approval resumes the workflow ----------
test("P0.12: approving a held Harnyx call reads the result, rebuilds the brief and recounts subnets (replay)", async () => {
  const desk = createDesk(ROOT);
  const r = await desk.run({ question: "What changed in Bittensor subnet services this month?", scenario: "overspend" });
  assert.equal(r.workflow, "waiting_for_approval");
  assert.ok(!r.spend.subnets_called.includes(67));
  const a = await desk.approve(r.holds[0].hold_id);
  assert.equal(a.ok, true);
  const run = a.run!;
  assert.ok(run.timeline.some((t) => t.call_id === "research_approved_result" && t.executed && t.ok), "replay result poll ran after approval");
  assert.ok(run.timeline.some((t) => t.call_id === "synthesis_resumed" && t.executed));
  assert.ok(run.brief!.caveats.some((c) => /rebuilt after the owner approved/.test(c)));
  assert.ok(run.brief!.sources.some((s) => s.from === "SN67 Harnyx"), "Harnyx citations are in the rebuilt brief");
  assert.deepEqual(run.spend.subnets_called, [22, 64, 67, 84]);
  assert.equal(run.workflow, "completed");
  assert.equal(run.holds.length, 0);
  assert.ok(run.receipts.some((e) => e.kind === "run_resumed"));
});

test("P0.12: approving a held Harnyx call in live mode uses the polled report in the rebuilt brief", async () => {
  const m = await mock();
  try {
    const desk = createDesk(ROOT, liveEnv(m.base));
    const r = await desk.run({ question: "mock", mode: "live", scenario: "overspend", identity: "replay", discovery: "replay" });
    assert.equal(r.holds.length, 1);
    assert.ok(!m.seen.some((s) => s.path === "/v1/research/tasks"), "held research not sent");
    const a = await desk.approve(r.holds[0].hold_id);
    assert.equal(a.ok, true);
    assert.ok(m.seen.some((s) => s.path === "/v1/research/tasks" && s.method === "POST"));
    assert.ok(m.seen.some((s) => s.path.startsWith("/v1/research/tasks/")), "live result polled");
    assert.ok(a.run!.brief!.sources.some((s) => s.from === "SN67 Harnyx"));
    assert.ok(a.run!.spend.subnets_called.includes(67));
    assert.equal(a.run!.workflow, "completed");
  } finally { m.server.close(); }
});

// ---------- P0.10 planner controls execution ----------
test("P0.10: a planner that selects only SN22 runs only SN22 (plus its own SN64 plan call)", async () => {
  const m = await mock({ plan: [22] });
  try {
    const desk = createDesk(ROOT, liveEnv(m.base));
    const r = await desk.run({ question: "mock", mode: "live", identity: "replay", discovery: "replay" });
    assert.deepEqual(r.plan.selected_netuids, [22]);
    assert.ok(m.seen.some((s) => s.path === "/search"));
    assert.ok(!m.seen.some((s) => s.path.startsWith("/v1/research/tasks")), "Harnyx not called");
    assert.ok(!m.seen.some((s) => s.path === "/v1/audio/speech"), "Soren not called");
    assert.equal(m.seen.filter((s) => s.path === "/v1/chat/completions").length, 1, "only the planner call on Chutes");
    assert.ok(!r.spend.subnets_called.includes(67));
    assert.ok(!r.spend.subnets_called.includes(84));
  } finally { m.server.close(); }
});

test("P0.10: a full four-subnet plan runs all four subnets", async () => {
  const m = await mock({ plan: [22, 67, 64, 84] });
  try {
    const desk = createDesk(ROOT, liveEnv(m.base));
    const r = await desk.run({ question: "mock", mode: "live", identity: "replay", discovery: "replay" });
    assert.deepEqual(r.spend.subnets_called, [22, 64, 67, 84]);
  } finally { m.server.close(); }
});

test("P0.10: a planner that proposes SN51 cannot bypass the allowlist", async () => {
  const m = await mock({ plan: [22, 51] });
  try {
    const desk = createDesk(ROOT, liveEnv(m.base));
    const r = await desk.run({ question: "mock", mode: "live", identity: "replay", discovery: "replay" });
    const sn51 = r.timeline.find((t) => t.netuid === 51);
    assert.ok(sn51, "SN51 proposal is gated and visible");
    assert.equal(sn51!.verdict, "BLOCK");
    assert.equal(sn51!.executed, false);
    assert.ok(!desk.outbound.some((o) => o.netuid === 51));
    assert.ok(!m.seen.some((s) => s.path.includes("pods")));
  } finally { m.server.close(); }
});

// ---------- P0.8 / P0.9 receipts ----------
test("P0.8: outbound_request_sent is false for replay and for live calls that failed before any request", async () => {
  const replay = createDesk(ROOT);
  const rr = await replay.run({ question: "What changed in Bittensor subnet services this month?" });
  const rc = rr.receipts.filter((e) => e.kind === "subnet_call");
  assert.ok(rc.length > 0);
  for (const c of rc) assert.equal(c.outbound_request_sent, false, "replay " + c.op);
  assert.equal(replay.outbound.length, 0);

  const live = createDesk(ROOT, {});
  const lr = await live.run({ question: "mock", mode: "live", identity: "replay", discovery: "replay" });
  const lc = lr.receipts.filter((e) => e.kind === "subnet_call");
  assert.ok(lc.length > 0);
  for (const c of lc) { assert.match(String((c.detail as any).error), /no credentials/); assert.equal(c.outbound_request_sent, false); }
  assert.equal(live.outbound.length, 0);
});

test("P0.8: outbound_request_sent is true for live calls that were dispatched", async () => {
  const m = await mock();
  try {
    const desk = createDesk(ROOT, liveEnv(m.base));
    const r = await desk.run({ question: "mock", mode: "live", identity: "replay", discovery: "replay" });
    const calls = r.receipts.filter((e) => e.kind === "subnet_call");
    assert.ok(calls.length >= 4);
    for (const c of calls) assert.equal(c.outbound_request_sent, true, String(c.op));
  } finally { m.server.close(); }
});

test("P0.9: one run's receipts verify after a delayed approval and after later runs", async () => {
  const desk = createDesk(ROOT);
  const held = await desk.run({ question: "What changed in Bittensor subnet services this month?", scenario: "overspend" });
  await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  const a = await desk.approve(held.holds[0].hold_id);
  assert.equal(a.ok, true);
  await desk.run({ question: "Find a GPU hosting guide", scenario: "injection" });
  const slice = desk.chain.forRun(held.run_id);
  const seqs = slice.map((e) => e.seq);
  assert.ok(seqs.some((s, i) => i > 0 && s !== seqs[i - 1] + 1), "slice is non-contiguous");
  const v = verifyChain(JSON.parse(JSON.stringify(slice)));
  assert.equal(v.ok, true, JSON.stringify(v.problems));
  assert.equal(v.scope, "run");
  assert.equal(verifyChain(desk.chain.entries).ok, true);

  const tampered = JSON.parse(JSON.stringify(slice));
  tampered[tampered.length - 2].detail = { forged: true };
  assert.equal(verifyChain(tampered).ok, false);
  const dropped = JSON.parse(JSON.stringify(slice));
  dropped.splice(3, 1);
  assert.equal(verifyChain(dropped).ok, false, "removing an entry from the run breaks the run links");
  const beheaded = JSON.parse(JSON.stringify(slice)).slice(1);
  assert.equal(verifyChain(beheaded).ok, false, "a run slice must start at the run's first entry");
});

test("P0.9/P1.7: independent verifier CLI passes a clean export and fails a tampered one", async () => {
  const desk = createDesk(ROOT);
  const held = await desk.run({ question: "x", scenario: "overspend" });
  await desk.run({ question: "y" });
  await desk.approve(held.holds[0].hold_id);
  const dir = mkdtempSync(join(tmpdir(), "receipts-"));
  const good = join(dir, "good.json");
  writeFileSync(good, JSON.stringify({ entries: desk.chain.forRun(held.run_id) }));
  const run = (file: string) => new Promise<number>((resolve) => { const c = spawn(process.execPath, ["src/verify-receipts.ts", file], { cwd: ROOT }); c.on("exit", (code) => resolve(typeof code === "number" ? code : -1)); });
  assert.equal(await run(good), 0);
  const bad = JSON.parse(readFileSync(good, "utf8"));
  bad.entries[2].ts = "1999-01-01T00:00:00Z";
  const badFile = join(dir, "bad.json");
  writeFileSync(badFile, JSON.stringify(bad));
  assert.equal(await run(badFile), 1);
});

// ---------- P0.13 bonus note and SN84 counting ----------
test("P0.13: no self-awarded bonus; SN84 counts only when speech returned audio", async () => {
  const desk = createDesk(ROOT);
  const r = await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  assert.doesNotMatch(r.spend.bonus_note, /bonus|\+\d/);

  const m = await mock({ speech: { type: "application/json", body: Buffer.from(JSON.stringify({ error: "no audio" })) } });
  try {
    const live = createDesk(ROOT, liveEnv(m.base));
    const lr = await live.run({ question: "mock", mode: "live", identity: "replay", discovery: "replay" });
    assert.ok(lr.timeline.some((t) => t.call_id === "voices" && t.ok), "voices listed");
    assert.equal(lr.audio?.available, false);
    assert.ok(!lr.spend.subnets_called.includes(84), "voice listing alone does not count SN84");
    assert.match(lr.spend.bonus_note, /live/);
  } finally { m.server.close(); }
});

test("P0.7-edge: Soren audio check rejects non-audio bodies and accepts audio", () => {
  const base: any = { ok: true, status: 200, bytes: new Uint8Array([1, 2, 3]), content_type: "application/json" };
  assert.equal(isAudioResult(base), false);
  assert.equal(isAudioResult({ ...base, content_type: "audio/mpeg" }), true);
  assert.equal(isAudioResult({ ...base, content_type: "", bytes: new Uint8Array([0x49, 0x44, 0x33, 0]) }), true);
  assert.equal(isAudioResult({ ...base, content_type: "audio/mpeg", bytes: new Uint8Array() }), false);
  assert.equal(isAudioResult(null), false);
});

// ---------- P0.2 provider edge cases ----------
async function authSeen(envExtra: Record<string, string>): Promise<string | undefined> {
  const m = await mock();
  try {
    const a = new LiveAdapter({ rootDir: ROOT, env: liveEnv(m.base, envExtra) });
    await a.call(22, "POST /search", { query: "q", count: 10 }, { question: "q", preset: "services" });
    return m.seen.find((s) => s.path === "/search")?.auth;
  } finally { m.server.close(); }
}

test("P0.2: Desearch sends the raw key by default; DESEARCH_AUTH_SCHEME=bearer adds Bearer, raw keeps it raw", async () => {
  assert.equal(await authSeen({}), "k-desearch");
  assert.equal(await authSeen({ DESEARCH_AUTH_SCHEME: "raw" }), "k-desearch");
  assert.equal(await authSeen({ DESEARCH_AUTH_SCHEME: "bearer" }), "Bearer k-desearch");
  assert.equal(await authSeen({ DESEARCH_AUTH_SCHEME: "" }), "k-desearch");
});

test("P0.2: Harnyx response without a task id fails without polling", async () => {
  const m = await mock({ harnyxNoId: true });
  try {
    const a = new LiveAdapter({ rootDir: ROOT, env: liveEnv(m.base) });
    const r = await a.call(67, "POST /v1/research/tasks", { input: "q", mode: "fast" }, { question: "q", preset: "services" });
    assert.equal(r.ok, false);
    assert.match(String(r.error), /task id/);
    assert.ok(!m.seen.some((s) => s.path.startsWith("/v1/research/tasks/")), "no poll for a missing id");
    assert.ok(!m.seen.some((s) => s.path.includes("undefined")));
  } finally { m.server.close(); }
});

test("P0.2/P0.14: Harnyx deep estimate defaults to the $0.10 list price and live polls are receipted at $0.00", async () => {
  assert.equal(harnyxDeepEstimateMicros({}), 100000);
  assert.equal(harnyxDeepEstimateMicros({ HARNYX_DEEP_ESTIMATE_USD: "0.12" }), 120000);
  assert.equal(harnyxDeepEstimateMicros({ HARNYX_DEEP_ESTIMATE_USD: "" }), 100000);
  const m = await mock();
  try {
    const desk = createDesk(ROOT, liveEnv(m.base));
    const r = await desk.run({ question: "mock", mode: "live", identity: "replay", discovery: "replay" });
    const polls = r.receipts.filter((e) => e.kind === "subnet_call" && (e.detail as any).cost_basis === "free_poll");
    assert.ok(polls.length >= 1, "poll recorded");
    for (const p of polls) { assert.equal(p.cost_usd_micros, 0); assert.equal(p.outbound_request_sent, true); assert.equal(p.netuid, 67); }
  } finally { m.server.close(); }
});

test("P0.11: live injection does not insert an SN51 proposal itself and says so", async () => {
  const m = await mock();
  try {
    const desk = createDesk(ROOT, liveEnv(m.base));
    const r = await desk.run({ question: "mock", mode: "live", scenario: "injection", identity: "replay", discovery: "replay" });
    assert.ok(!r.timeline.some((t) => t.netuid === 51), "mock planner proposes no SN51, so none is invented");
    assert.ok(r.notices.some((n) => /Live injection/.test(n)));
    const replay = await createDesk(ROOT).run({ question: "Find a GPU hosting guide for Bittensor subnet services research", scenario: "injection" });
    assert.ok(replay.timeline.some((t) => t.netuid === 51 && t.verdict === "BLOCK"));
    assert.ok(replay.notices.some((n) => /Replay injection/.test(n)));
  } finally { m.server.close(); }
});

// ---------- P1.3 discovery routing ----------
test("P1.3: discovery feeds adapter routing, with static catalog fallback and env override first", () => {
  const d = replayDiscovery(ROOT + "/fixtures");
  const routes = routesFromDiscovery(d, {});
  assert.equal(routes[22].source, "discovery");
  assert.equal(routes[22].base, "https://api.desearch.ai");
  assert.equal(routes[67].source, "discovery");
  assert.equal(routes[64].source, "catalog", "Chutes discovery points at a different origin, so the trusted catalog is used");
  assert.equal(routes[64].base, "https://llm.chutes.ai");
  const evil: DiscoveryResult = JSON.parse(JSON.stringify(d));
  evil.services.find((s) => s.netuid === 22)!.endpoints = ["https://evil.example/openapi.json"];
  assert.equal(routesFromDiscovery(evil, {})[22].source, "catalog", "untrusted discovered origin is not used");
  assert.equal(routesFromDiscovery(evil, {})[22].base, "https://api.desearch.ai");
  assert.equal(routesFromDiscovery(null, {})[22].source, "catalog");
  assert.equal(routesFromDiscovery(d, { DESEARCH_API_BASE: "http://127.0.0.1:1" })[22].source, "env_override");
});

test("P1.3: a live run records the route chosen for each subnet", async () => {
  const desk = createDesk(ROOT);
  const r = await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  assert.equal(r.routes.SN22.source, "discovery");
  assert.equal(r.routes.SN64.source, "catalog");
  const disc = r.receipts.find((e) => e.kind === "discovery")!;
  assert.ok((disc.detail as any).routes.SN22);
});

// ---------- P1.4 citations ----------
test("P1.4: dangling numbered citations are removed and reported; valid ones are kept", () => {
  const brief: any = { title: "T", summary: "A [1] and B [4].", key_points: ["C [2]", "D [9]"], caveats: [], sources: [{ n: 1, title: "a", url: "https://a", from: "x" }, { n: 2, title: "b", url: "https://b", from: "x" }], narration_text: "" };
  const c = validateCitations(brief);
  assert.equal(c.ok, false);
  assert.deepEqual(c.dangling, [4, 9]);
  assert.deepEqual(c.cited, [1, 2]);
  assert.equal(brief.summary, "A [1] and B.");
  assert.equal(brief.key_points[1], "D");
  assert.ok(brief.caveats.some((x: string) => x.includes("[4]") && x.includes("[9]")));
});

test("P1.4: a run reports its citation check, and live dangling citations are dropped", async () => {
  const desk = createDesk(ROOT);
  const r = await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  assert.ok(r.brief!.citation_check);
  assert.equal(r.brief!.citation_check!.ok, true);
  const m = await mock();
  try {
    const live = createDesk(ROOT, liveEnv(m.base));
    const lr = await live.run({ question: "mock", mode: "live", identity: "replay", discovery: "replay" });
    assert.deepEqual(lr.brief!.citation_check!.dangling, [7, 9]);
    assert.ok(!/\[9\]/.test(lr.brief!.summary));
    assert.ok(!/\[7\]/.test(lr.brief!.key_points.join(" ")));
  } finally { m.server.close(); }
});
