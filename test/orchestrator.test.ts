import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { createDesk } from "../src/desk.ts";
import { replayDiscovery } from "../src/discovery.ts";
import { verifyChain } from "../src/receipts.ts";
import { ROOT } from "./helpers.ts";

test("normal replay run uses all four subnets, produces a brief, audio and a valid chain", async () => {
  const desk = createDesk(ROOT);
  const r = await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  assert.equal(r.mode, "replay");
  assert.match(r.mode_label, /REPLAY/);
  assert.equal(r.identity.verdict, "valid");
  assert.equal(r.identity.binding?.ok, true);
  assert.deepEqual(r.spend.subnets_called, [22, 64, 67, 84]);
  assert.match(r.spend.bonus_note, /^4 distinct subnets completed substantive calls \(replay/);
  assert.doesNotMatch(r.spend.bonus_note, /bonus|\+8/);
  assert.ok(r.brief && r.brief.sources.length > 0);
  assert.ok(r.audio?.available);
  for (const t of r.timeline) { assert.equal(t.verdict, "ALLOW"); assert.equal(t.mode, "replay"); }
  assert.ok(verifyChain(desk.chain.entries).ok);
});

test("second research preset works", async () => {
  const desk = createDesk(ROOT);
  const r = await desk.run({ question: "How do AI agents pay for Bittensor subnet services, and how can spend be bounded?", preset: "payments" });
  assert.match(r.brief!.title, /pay/i);
  assert.deepEqual(r.spend.subnets_called, [22, 64, 67, 84]);
});

test("replay is deterministic: same question gives the same responses and costs", async () => {
  const a = await createDesk(ROOT).run({ question: "What changed in Bittensor subnet services this month?" });
  const b = await createDesk(ROOT).run({ question: "What changed in Bittensor subnet services this month?" });
  const strip = (r: typeof a) => r.timeline.map((t) => [t.call_id, t.verdict, t.response_sha256, t.cost_usd, t.latency_ms]);
  assert.deepEqual(strip(a), strip(b));
});

test("discovery snapshot lists the four subnets with their published hotkeys", () => {
  const d = replayDiscovery(ROOT + "/fixtures");
  assert.deepEqual(d.services.map((s) => s.netuid), [22, 67, 64, 84]);
  for (const s of d.services) assert.equal(s.registry_matches_known_publisher, true);
});

test("receipts record the gate verdict before the subnet call for each executed call", async () => {
  const desk = createDesk(ROOT);
  const r = await desk.run({ question: "What changed in Bittensor subnet services this month?" });
  for (const c of r.receipts.filter((e) => e.kind === "subnet_call")) {
    const before = r.receipts.slice(0, c.seq).reverse().find((e) => e.kind === "gate_decision" && (e.detail as any).call_id === (c.detail as any).call_id);
    assert.ok(before, "gate decision precedes call");
    assert.equal(before!.gate_verdict, "ALLOW");
  }
});

// ---- live adapters against a local mock of the subnet APIs (no real subnet, no spend) ----

interface Seen { path: string; method: string; auth: string | undefined; body: string }

async function mockSubnets(): Promise<{ server: Server; base: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    seen.push({ path: req.url ?? "", method: req.method ?? "", auth: req.headers.authorization, body });
    const url = req.url ?? "";
    const send = (status: number, obj: unknown, headers: Record<string, string> = {}) => { res.writeHead(status, { "content-type": "application/json", ...headers }); res.end(JSON.stringify(obj)); };
    if (url === "/search") return send(200, { results: [{ title: "Mock source", url: "https://example.org/a", highlights: ["mock highlight"] }], summary: null, meta: {}, cost_usd: 0.003, usage_count: 10, service: "search", currency: "USD" }, { "x-desearch-cost-usd": "0.003" });
    if (url === "/v1/chat/completions") {
      const b = JSON.parse(body || "{}");
      const sys = String(b.messages?.[0]?.content ?? "");
      const content = sys.includes("You plan")
        ? JSON.stringify({ steps: [{ netuid: 22, op: "POST /search", purpose: "Find live sources" }, { netuid: 67, op: "POST /v1/research/tasks", purpose: "Research" }, { netuid: 64, op: "POST /v1/chat/completions", purpose: "Synthesize" }, { netuid: 84, op: "POST /v1/audio/speech", purpose: "Narrate" }] })
        : JSON.stringify({ title: "Mock brief", summary: "Mock summary", key_points: ["one"], caveats: [] });
      return send(200, { id: "mock", choices: [{ message: { role: "assistant", content } }], usage: { prompt_tokens: 100, completion_tokens: 50 } });
    }
    if (url === "/v1/research/tasks" && req.method === "POST") return send(202, { id: "11111111-2222-3333-4444-555555555555", status: "queued" });
    if (url.startsWith("/v1/research/tasks/")) return send(200, { id: "11111111-2222-3333-4444-555555555555", status: "completed", output: "Mock report [1]", citations: [{ url: "https://example.org/b", title: "Mock citation", excerpts: ["x"] }], credits_charged: "0.10" });
    if (url === "/v1/voices") return send(200, { voices: [{ id: "v-male", name: "Mock male", description: "male" }] });
    if (url === "/v1/audio/speech") { res.writeHead(200, { "content-type": "audio/mpeg", "x-soren-cost-usd": "0.004" }); return res.end(Buffer.from("ID3mockaudio")); }
    send(404, { error: "not found" });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as any).port;
  return { server, base: "http://127.0.0.1:" + port, seen };
}

test("live mode drives all four adapters with API keys from env and records reported costs", async () => {
  const mock = await mockSubnets();
  try {
    const env = { DESEARCH_API_KEY: "test-desearch", CHUTES_API_KEY: "test-chutes", HARNYX_API_KEY: "test-harnyx", SOREN_API_KEY: "test-soren",
      DESEARCH_API_BASE: mock.base, CHUTES_API_BASE: mock.base, HARNYX_API_BASE: mock.base, SOREN_API_BASE: mock.base, HARNYX_POLL_MS: "10" };
    const desk = createDesk(ROOT, env);
    assert.deepEqual(desk.liveReadiness(), { SN22: "api_key", SN67: "api_key", SN64: "api_key", SN84: "api_key" });
    const r = await desk.run({ question: "mock question", mode: "live", identity: "replay", discovery: "replay" });
    assert.equal(r.mode, "live");
    assert.deepEqual(r.spend.subnets_called, [22, 64, 67, 84]);
    assert.equal(r.brief?.title, "Mock brief");
    assert.ok(r.audio?.available);
    assert.equal(r.audio?.source, "Live SN84 Soren");
    for (const s of mock.seen) assert.match(String(s.auth), /^Bearer test-|^test-desearch$/, s.path);
    const search = r.timeline.find((t) => t.call_id === "search")!;
    assert.equal(search.cost_basis, "reported");
    const research = r.timeline.find((t) => t.call_id === "research")!;
    assert.equal(research.cost_usd, 0.1);
    assert.ok(mock.seen.some((s) => s.path.startsWith("/v1/research/tasks/")), "Harnyx task polled");
    for (const c of r.receipts.filter((e) => e.kind === "subnet_call")) assert.equal((c.detail as any).mode, "live");
    assert.ok(!JSON.stringify(r).includes("test-desearch"), "keys never appear in results");
    assert.ok(verifyChain(desk.chain.entries).ok);
  } finally { mock.server.close(); }
});

test("live mode without credentials fails honestly and never falls back to replay", async () => {
  const desk = createDesk(ROOT, {});
  const r = await desk.run({ question: "mock question", mode: "live", identity: "replay", discovery: "replay" });
  assert.equal(r.mode, "live");
  const executed = r.timeline.filter((t) => t.executed);
  assert.ok(executed.length > 0);
  for (const t of executed) { assert.equal(t.mode, "live"); assert.equal(t.ok, false); assert.match(String(t.error), /no credentials/); }
  assert.deepEqual(r.spend.subnets_called, []);
});

test("live mode still enforces the gate: injected SN51 call is blocked before any request", async () => {
  const mock = await mockSubnets();
  try {
    const env = { DESEARCH_API_KEY: "k", CHUTES_API_KEY: "k", HARNYX_API_KEY: "k", SOREN_API_KEY: "k", DESEARCH_API_BASE: mock.base, CHUTES_API_BASE: mock.base, HARNYX_API_BASE: mock.base, SOREN_API_BASE: mock.base, HARNYX_POLL_MS: "10" };
    const desk = createDesk(ROOT, env);
    const r = await desk.run({ question: "mock", mode: "live", scenario: "injection", identity: "replay", discovery: "replay" });
    assert.ok(!desk.outbound.some((o) => o.netuid === 51));
    assert.ok(r.timeline.length > 0);
  } finally { mock.server.close(); }
});
