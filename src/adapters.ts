// Subnet adapters: replay (deterministic fixtures) and live (HTTP, credentials from env).

import { readFileSync, existsSync } from "node:fs";
import { sha256Hex, sha256Json } from "./hash.ts";
import { usdToMicros } from "./money.ts";
import { PRICES, SUBNETS } from "./catalog.ts";
import { btauthConfigured, signBtauth } from "./btauth.ts";
import { optionalEnv, envUsd } from "./env.ts";
import type { DiscoveryResult } from "./discovery.ts";

/** Harnyx list price per research task is $0.10 (fast or deep). Configurable with HARNYX_DEEP_ESTIMATE_USD. */
export function harnyxDeepEstimateMicros(env: NodeJS.ProcessEnv = process.env): number {
  return usdToMicros(envUsd(env.HARNYX_DEEP_ESTIMATE_USD, PRICES.harnyx_task));
}

/**
 * Turn discovery output into adapter routes.
 * A discovered endpoint is used only when it is https and on the same origin as the trusted
 * static catalog entry for that subnet (the catalog stays the allowlist). Anything else,
 * including a missing or failed discovery, falls back to the static catalog.
 * An explicit *_API_BASE environment override always wins.
 */
export function routesFromDiscovery(discovery: DiscoveryResult | null, env: NodeJS.ProcessEnv = process.env): Record<number, Route> {
  const out: Record<number, Route> = {};
  const overrideName: Record<number, string> = { 22: "DESEARCH_API_BASE", 64: "CHUTES_API_BASE", 67: "HARNYX_API_BASE", 84: "SOREN_API_BASE" };
  for (const n of [22, 64, 67, 84]) {
    const catalog = SUBNETS[n].api_base.replace(/\/$/, "");
    const override = optionalEnv(env[overrideName[n]]);
    if (override) { out[n] = { base: override.replace(/\/$/, ""), source: "env_override", note: overrideName[n] + " override" }; continue; }
    const svc = discovery?.services.find((s) => s.netuid === n);
    let chosen: Route | null = null;
    if (svc && !svc.error) {
      for (const ep of svc.endpoints ?? []) {
        try {
          const u = new URL(ep);
          if (u.protocol === "https:" && u.origin === new URL(catalog).origin) {
            chosen = { base: catalog, source: "discovery", note: "discovered endpoint " + ep + " matches the trusted catalog origin" };
            break;
          }
        } catch { /* ignore malformed endpoint */ }
      }
    }
    out[n] = chosen ?? { base: catalog, source: "catalog", note: svc ? "discovery did not confirm a trusted endpoint; static catalog used" : "no discovery result; static catalog used" };
  }
  return out;
}

export type Mode = "replay" | "live";

export interface AdapterResult {
  ok: boolean;
  status: number;
  latency_ms: number;
  /** Parsed JSON body, or null for binary responses. */
  json: any;
  /** Raw response bytes (audio for Soren, JSON otherwise). */
  bytes: Uint8Array;
  content_type: string;
  cost_micros: number | null;
  cost_basis: "reported" | "list_price" | "fixture_estimate" | "none";
  request_sha256: string;
  response_sha256: string;
  request_id: string | null;
  mode: Mode;
  provenance: string;
  error?: string;
  /** True only when a live outbound HTTP request was actually dispatched. Always false in Replay. */
  outbound_request_sent: boolean;
  /** Live Harnyx status polls (free GETs) made while waiting for the research task. */
  polls?: PollRecord[];
  /** Where the API base came from (live only). */
  route_source?: RouteSource;
}

export interface PollRecord {
  op: string;
  status: number;
  latency_ms: number;
  request_sha256: string;
  response_sha256: string;
  task_status: string | null;
  outbound_request_sent: boolean;
}

export type RouteSource = "env_override" | "discovery" | "catalog";

export interface Route { base: string; source: RouteSource; note: string }

export interface CallContext { question: string; preset: string }

export interface SubnetAdapter {
  mode: Mode;
  call(netuid: number, op: string, args: Record<string, unknown>, ctx: CallContext): Promise<AdapterResult>;
  describe(): Record<string, unknown>;
}

// ---------------- estimates ----------------

export function estimateMicros(netuid: number, op: string, args: Record<string, any>, env: NodeJS.ProcessEnv = process.env): number {
  if (netuid === 22 && op === "POST /search") return usdToMicros(PRICES.desearch_search_per_item * Number(args.count ?? 10));
  if (netuid === 22 && op === "GET /twitter") return usdToMicros(0.00015 * 20);
  if (netuid === 67 && op === "POST /v1/research/tasks") return usdToMicros(PRICES.harnyx_task);
  if (netuid === 67) return 0;
  if (netuid === 84 && op === "POST /v1/audio/speech") {
    const per = String(args.model ?? "eleven_v4_turbo").includes("flash") || String(args.model ?? "").includes("turbo") ? PRICES.soren_per_1k_chars_flash : PRICES.soren_per_1k_chars_v4;
    return usdToMicros((per * String(args.input ?? "").length) / 1000);
  }
  if (netuid === 84) return 0;
  if (netuid === 64 && op === "POST /v1/chat/completions") {
    const chars = JSON.stringify(args.messages ?? []).length;
    const inTok = Math.ceil(chars / 4);
    const outTok = Number(args.max_tokens ?? 800);
    const pin = Number(env.CHUTES_PRICE_IN_PER_M ?? PRICES.chutes_in_per_m);
    const pout = Number(env.CHUTES_PRICE_OUT_PER_M ?? PRICES.chutes_out_per_m);
    return usdToMicros((pin * inTok + pout * outTok) / 1_000_000);
  }
  if (netuid === 51) return usdToMicros(Number(args.usd ?? 1));
  return usdToMicros(0.01);
}

// ---------------- replay ----------------

interface FixtureIndex {
  generated_note: string;
  presets: Record<string, { question: string; match: string[]; files: Record<string, string> }>;
  default_preset: string;
}

export function pickPreset(index: FixtureIndex, question: string, preset?: string): string {
  if (preset && index.presets[preset]) return preset;
  const q = question.toLowerCase();
  for (const [id, p] of Object.entries(index.presets)) if (p.match.some((m) => q.includes(m))) return id;
  return index.default_preset;
}

export class ReplayAdapter implements SubnetAdapter {
  mode: Mode = "replay";
  private index: FixtureIndex;
  private dir: string;

  constructor(fixturesDir: string) {
    this.dir = fixturesDir + "/subnets";
    this.index = JSON.parse(readFileSync(this.dir + "/index.json", "utf8"));
  }

  presets(): { id: string; question: string }[] {
    return Object.entries(this.index.presets).map(([id, p]) => ({ id, question: p.question }));
  }

  resolvePreset(question: string, preset?: string): string {
    return pickPreset(this.index, question, preset);
  }

  fixture(preset: string, key: string): { raw: Buffer; path: string } {
    const file = this.index.presets[preset]?.files[key];
    if (!file) throw new Error(`no replay fixture ${key} for preset ${preset}`);
    return { raw: readFileSync(this.dir + "/" + file), path: file };
  }

  describe() {
    return { mode: "replay", note: this.index.generated_note };
  }

  async call(netuid: number, op: string, args: Record<string, any>, ctx: CallContext): Promise<AdapterResult> {
    const key = fixtureKey(netuid, op, args);
    const { raw, path } = this.fixture(ctx.preset, key);
    const request = { netuid, op, args };
    const isAudio = netuid === 84 && op === "POST /v1/audio/speech";
    let json: any = null;
    if (!isAudio) json = JSON.parse(raw.toString("utf8"));
    const latency = deterministicLatency(netuid, op, ctx.preset);
    let cost: number | null = null;
    let basis: AdapterResult["cost_basis"] = "none";
    if (json && typeof json.cost_usd === "number") { cost = usdToMicros(json.cost_usd); basis = "fixture_estimate"; }
    else if (json && typeof json._fixture_cost_usd === "number") { cost = usdToMicros(json._fixture_cost_usd); basis = "fixture_estimate"; }
    else if (estimateMicros(netuid, op, args) === 0) { cost = 0; basis = "none"; }
    else { cost = estimateMicros(netuid, op, args); basis = "list_price"; }
    return {
      outbound_request_sent: false,
      ok: true, status: netuid === 67 && op === "POST /v1/research/tasks" ? 202 : 200, latency_ms: latency, json, bytes: raw,
      content_type: isAudio ? "audio/mpeg" : "application/json", cost_micros: cost, cost_basis: basis,
      request_sha256: sha256Json(request), response_sha256: sha256Hex(raw),
      request_id: json?.id ?? json?.meta?.request_id ?? null, mode: "replay",
      provenance: "Replay fixture fixtures/subnets/" + path,
    };
  }
}

function deterministicLatency(netuid: number, op: string, preset: string): number {
  const base: Record<string, number> = { "22": 640, "67:POST /v1/research/tasks": 410, "67": 1820, "64": 2310, "84:GET /v1/voices": 180, "84": 1470 };
  const b = base[`${netuid}:${op}`] ?? base[String(netuid)] ?? 500;
  const jitter = parseInt(sha256Hex(preset + netuid + op).slice(0, 4), 16) % 120;
  return b + jitter;
}

export function fixtureKey(netuid: number, op: string, args: Record<string, any>): string {
  if (netuid === 64) return "sn64_" + String(args._stage ?? "synthesis");
  if (netuid === 67 && op.startsWith("GET")) return "sn67_task_result";
  if (netuid === 67) return "sn67_task_created";
  if (netuid === 22) return "sn22_search";
  if (netuid === 84 && op.startsWith("GET")) return "sn84_voices";
  if (netuid === 84) return "sn84_speech";
  return `sn${netuid}_unknown`;
}

// ---------------- live ----------------

export interface LiveConfig {
  rootDir: string;
  env: NodeJS.ProcessEnv;
  fetchFn?: typeof fetch;
}

interface AuthPlan { kind: "api_key" | "btauth" | "none"; header?: string; value?: string }

export class LiveAdapter implements SubnetAdapter {
  mode: Mode = "live";
  private cfg: LiveConfig;
  private routes: Record<number, Route> | null = null;

  constructor(cfg: LiveConfig) { this.cfg = cfg; }

  /** Feed discovery output into routing (see routesFromDiscovery). */
  setDiscovery(discovery: DiscoveryResult | null) { this.routes = routesFromDiscovery(discovery, this.cfg.env); }

  routeFor(netuid: number): Route {
    return (this.routes ?? routesFromDiscovery(null, this.cfg.env))[netuid] ?? { base: SUBNETS[netuid].api_base, source: "catalog", note: "static catalog" };
  }

  private authFor(netuid: number): AuthPlan {
    const env = this.cfg.env;
    const keyName: Record<number, string> = { 22: "DESEARCH_API_KEY", 64: "CHUTES_API_KEY", 67: "HARNYX_API_KEY", 84: "SOREN_API_KEY" };
    const key = env[keyName[netuid]];
    const prefer = (env[`SN${netuid}_AUTH`] ?? env.SUBNET_AUTH ?? "").toLowerCase();
    const canSign = btauthConfigured(env) && Boolean(env.SUBNET_DESK_PYTHON);
    if (prefer === "btauth" && canSign) return { kind: "btauth" };
    if (key) {
      // Desearch documents its key raw in the Authorization header (default). DESEARCH_AUTH_SCHEME=bearer adds the Bearer prefix.
      const scheme = (optionalEnv(env.DESEARCH_AUTH_SCHEME) ?? "raw").toLowerCase();
      const value = /^bearer\s/i.test(key) ? key
        : netuid === 22 && scheme !== "bearer" ? key
        : "Bearer " + key;
      return { kind: "api_key", header: "Authorization", value };
    }
    if (canSign) return { kind: "btauth" };
    return { kind: "none" };
  }

  credentials(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const n of [22, 67, 64, 84]) out["SN" + n] = this.authFor(n).kind;
    return out;
  }

  describe() {
    return { mode: "live", auth: this.credentials() };
  }

  private base(netuid: number): string {
    const env = this.cfg.env;
    return this.routeFor(netuid).base;
  }

  private async send(netuid: number, method: string, path: string, body: unknown, extraHeaders: Record<string, string> = {}): Promise<{ status: number; bytes: Uint8Array; headers: Headers; latency: number; requestSha: string; sent: boolean }> {
    const bodyBytes = body === undefined ? new Uint8Array() : Buffer.from(JSON.stringify(body), "utf8");
    const headers: Record<string, string> = { accept: "*/*", ...extraHeaders };
    if (body !== undefined) headers["content-type"] = "application/json";
    const auth = this.authFor(netuid);
    if (auth.kind === "api_key") headers[auth.header!] = auth.value!;
    else if (auth.kind === "btauth") {
      const signed = await signBtauth(
        { python: this.cfg.env.SUBNET_DESK_PYTHON!, script: this.cfg.rootDir + "/scripts/btauth_sign.py" },
        { method, path, body: bodyBytes, receiver: SUBNETS[netuid].publisher_hotkey },
        this.cfg.env,
      );
      Object.assign(headers, signed);
    } else {
      throw new Error(`no credentials for SN${netuid}: set the subnet API key or a btauth wallet`);
    }
    const f = this.cfg.fetchFn ?? fetch;
    const t0 = performance.now();
    let sent = false;
    try {
    const res = await f(this.base(netuid) + path, {
      method, headers, body: body === undefined ? undefined : bodyBytes, redirect: "error",
      signal: AbortSignal.timeout(Number(this.cfg.env.SUBNET_HTTP_TIMEOUT_MS ?? 60000)),
    });
    sent = true;
    const bytes = new Uint8Array(await res.arrayBuffer());
    return { status: res.status, bytes, headers: res.headers, latency: Math.round(performance.now() - t0), requestSha: sha256Hex(Buffer.concat([Buffer.from(method + " " + path + "\n"), Buffer.from(bodyBytes)])), sent };
    } catch (e: any) {
      if (e && typeof e === "object") e.outbound_request_sent = sent;
      throw e;
    }
  }

  async call(netuid: number, op: string, args: Record<string, any>, _ctx: CallContext): Promise<AdapterResult> {
    const [method, rawPath] = op.split(" ");
    try {
      if (netuid === 67 && op === "POST /v1/research/tasks") return await this.harnyx(args);
      let path = rawPath;
      let body: unknown = undefined;
      if (method === "POST") {
        const { _stage, ...rest } = args;
        body = rest;
      } else if (netuid === 22 && op === "GET /twitter") path = rawPath + "?query=" + encodeURIComponent(String(args.query ?? ""));
      const r = await this.send(netuid, method, path, body, netuid === 67 ? { accept: "application/json" } : {});
      return this.finish(netuid, op, args, r);
    } catch (e: any) {
      return this.failure(netuid, op, args, e?.message ?? String(e), Boolean(e?.outbound_request_sent));
    }
  }

  private async harnyx(args: Record<string, any>): Promise<AdapterResult> {
    const { _stage, ...payload } = args;
    const created = await this.send(67, "POST", "/v1/research/tasks", payload, { accept: "application/json" });
    if (created.status !== 202 && created.status !== 200) return this.finish(67, "POST /v1/research/tasks", args, created);
    let task: any = null;
    try { task = JSON.parse(Buffer.from(created.bytes).toString("utf8")); } catch { task = null; }
    const rawId = task?.id;
    if ((typeof rawId !== "string" && typeof rawId !== "number") || String(rawId).trim() === "") {
      const bad = this.finish(67, "POST /v1/research/tasks", args, created);
      bad.ok = false;
      bad.error = "Harnyx did not return a task id; not polling.";
      return bad;
    }
    const id = String(rawId).trim();
    const polls: PollRecord[] = [];
    const deadline = Date.now() + Number(this.cfg.env.HARNYX_MAX_WAIT_MS ?? 600000);
    const every = Number(this.cfg.env.HARNYX_POLL_MS ?? 10000);
    let latency = created.latency;
    let last = created;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, every));
      try {
        last = await this.send(67, "GET", "/v1/research/tasks/" + encodeURIComponent(id), undefined, { accept: "application/json" });
      } catch (e: any) {
        polls.push({ op: "GET /v1/research/tasks/{task_id}", status: 0, latency_ms: 0, request_sha256: sha256Hex("GET /v1/research/tasks/" + id), response_sha256: sha256Hex(""), task_status: null, outbound_request_sent: Boolean(e?.outbound_request_sent) });
        throw e;
      }
      latency += last.latency;
      let st: any = null;
      try { st = JSON.parse(Buffer.from(last.bytes).toString("utf8")); } catch { st = null; }
      polls.push({ op: "GET /v1/research/tasks/{task_id}", status: last.status, latency_ms: last.latency, request_sha256: last.requestSha, response_sha256: sha256Hex(last.bytes), task_status: st?.status ?? null, outbound_request_sent: last.sent });
      if (last.status !== 200) break;
      if (st?.status === "completed" || st?.status === "failed") break;
    }
    const res = this.finish(67, "POST /v1/research/tasks", args, { ...last, latency, requestSha: created.requestSha });
    res.polls = polls;
    if (res.json && res.json.status && res.json.status !== "completed") { res.ok = false; res.error = "Harnyx task status: " + res.json.status; }
    return res;
  }

  private finish(netuid: number, op: string, args: Record<string, any>, r: { status: number; bytes: Uint8Array; headers: Headers; latency: number; requestSha: string; sent?: boolean }): AdapterResult {
    const ct = r.headers.get("content-type") ?? "";
    let json: any = null;
    if (ct.includes("json") || (r.bytes.length && (r.bytes[0] === 0x7b || r.bytes[0] === 0x5b))) {
      try { json = JSON.parse(Buffer.from(r.bytes).toString("utf8")); } catch { json = null; }
    }
    let cost: number | null = null;
    let basis: AdapterResult["cost_basis"] = "none";
    const hdr = r.headers.get("x-desearch-cost-usd") ?? r.headers.get("x-soren-cost-usd") ?? r.headers.get("x-cost-usd");
    if (hdr && Number.isFinite(Number(hdr))) { cost = usdToMicros(Number(hdr)); basis = "reported"; }
    else if (json && typeof json.cost_usd === "number") { cost = usdToMicros(json.cost_usd); basis = "reported"; }
    else if (json && json.credits_charged != null && Number.isFinite(Number(json.credits_charged))) { cost = usdToMicros(Number(json.credits_charged)); basis = "reported"; }
    else if (json && json.usage && netuid === 64) {
      const pin = Number(this.cfg.env.CHUTES_PRICE_IN_PER_M ?? PRICES.chutes_in_per_m);
      const pout = Number(this.cfg.env.CHUTES_PRICE_OUT_PER_M ?? PRICES.chutes_out_per_m);
      cost = usdToMicros((pin * Number(json.usage.prompt_tokens ?? 0) + pout * Number(json.usage.completion_tokens ?? 0)) / 1_000_000);
      basis = "list_price";
    } else if (r.status < 300) { cost = estimateMicros(netuid, op, args, this.cfg.env); basis = cost === 0 ? "none" : "list_price"; }
    const ok = r.status >= 200 && r.status < 300;
    return {
      ok, status: r.status, latency_ms: r.latency, json, bytes: r.bytes, content_type: ct, cost_micros: ok ? cost : 0, cost_basis: basis,
      request_sha256: r.requestSha, response_sha256: sha256Hex(r.bytes),
      request_id: r.headers.get("x-request-id") ?? json?.id ?? null, mode: "live",
      outbound_request_sent: r.sent ?? true, route_source: this.routeFor(netuid).source,
      provenance: `Live HTTP ${this.base(netuid)} (${this.authFor(netuid).kind}, route: ${this.routeFor(netuid).source})`,
      error: ok ? undefined : `HTTP ${r.status}` + (json ? ": " + JSON.stringify(json).slice(0, 200) : ""),
    };
  }

  private failure(netuid: number, op: string, args: Record<string, any>, message: string, sent = false): AdapterResult {
    return {
      outbound_request_sent: sent,
      ok: false, status: 0, latency_ms: 0, json: null, bytes: new Uint8Array(), content_type: "", cost_micros: 0, cost_basis: "none",
      request_sha256: sha256Json({ netuid, op, args }), response_sha256: sha256Hex(""), request_id: null, mode: "live",
      provenance: "Live HTTP (request not completed)", error: message,
    };
  }
}

export function fixtureExists(p: string): boolean { return existsSync(p); }
