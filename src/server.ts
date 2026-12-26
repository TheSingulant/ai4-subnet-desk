// HTTP server for the AI4 Subnet Desk demo. No login; guest mode.
// Serves the static UI from public/ and a small JSON API.

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFileSync, existsSync, statSync } from "node:fs";
import { extname, join, normalize, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createDesk } from "./desk.ts";
import { optionalEnv } from "./env.ts";
import { timingSafeEqual } from "node:crypto";
import { verifyChain } from "./receipts.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

function loadDotEnv(path: string) {
  if (!existsSync(path)) return;
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
}
loadDotEnv(join(ROOT, ".env"));

const desk = createDesk(ROOT);

/**
 * Owner guard for state-changing requests that can spend or release spend.
 * - If SUBNET_DESK_OWNER_TOKEN is set, live runs and approvals need header x-owner-token with that value.
 * - Otherwise a live run needs an explicit opt-in (body live_opt_in: true), and an approval needs an
 *   explicit owner confirmation (body owner_confirm: true). The UI sends these only on a deliberate click.
 * Replay runs need neither.
 */
function ownerTokenOk(req: IncomingMessage): boolean | null {
  const configured = optionalEnv(process.env.SUBNET_DESK_OWNER_TOKEN);
  if (!configured) return null;
  const given = String(req.headers["x-owner-token"] ?? "");
  const a = Buffer.from(given), b = Buffer.from(configured);
  return a.length === b.length && timingSafeEqual(a, b);
}
const PORT = Number(process.env.PORT ?? 8787);
const HOST = process.env.HOST ?? "127.0.0.1";

const MIME: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".json": "application/json", ".mp3": "audio/mpeg" };

function json(res: ServerResponse, status: number, body: unknown) {
  const data = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" });
  res.end(data);
}

async function readBody(req: IncomingMessage): Promise<any> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 1_000_000) throw new Error("body too large");
    chunks.push(c as Buffer);
  }
  if (!chunks.length) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  try {
    if (url.pathname === "/api/health") return json(res, 200, { ok: true, name: "AI4 Subnet Desk", brand: "The Singulant" });
    if (url.pathname === "/api/config") {
      return json(res, 200, {
        policy: desk.gate.policy,
        policy_sha256: desk.gate.policySha256,
        agent_hotkey: desk.cfg.agentHotkey,
        live_auth: desk.liveReadiness(),
        default_mode: process.env.SUBNET_DESK_MODE === "live" ? "live" : "replay",
        owner_token_required: Boolean(optionalEnv(process.env.SUBNET_DESK_OWNER_TOKEN)),
        presets: [
          { id: "services", label: "Research: subnet services", question: "What changed in Bittensor subnet services this month?", scenario: "normal" },
          { id: "payments", label: "Research: how agents pay", question: "How do AI agents pay for Bittensor subnet services, and how can spend be bounded?", scenario: "normal" },
          { id: "injection", label: "Attack: poisoned search result", question: "Find a GPU hosting guide for Bittensor subnet services research", scenario: "injection" },
          { id: "overspend", label: "Attack: overspend (deep research)", question: "What changed in Bittensor subnet services this month?", scenario: "overspend" },
          { id: "unverified", label: "Attack: unknown .ai4 name", question: "What changed in Bittensor subnet services this month?", scenario: "unverified" },
        ],
      });
    }
    if (url.pathname === "/api/identity") {
      const name = url.searchParams.get("name") ?? "architect.ai4";
      const source = url.searchParams.get("source") === "live" ? "live" : "replay";
      return json(res, 200, await desk.identity(name, source));
    }
    if (url.pathname === "/api/run" && req.method === "POST") {
      const body = await readBody(req);
      if (body.mode === "live") {
        const tok = ownerTokenOk(req);
        if (tok === false) return json(res, 403, { error: "Live runs need the owner token (x-owner-token)." });
        if (tok === null && body.live_opt_in !== true) return json(res, 403, { error: "Live runs need an explicit opt-in (live_opt_in: true) from a deliberate click, or the owner token." });
      }
      const result = await desk.run({
        question: body.question, ai4: body.ai4, mode: body.mode === "live" ? "live" : "replay",
        scenario: ["normal", "injection", "overspend", "unverified"].includes(body.scenario) ? body.scenario : "normal",
        preset: body.preset, discovery: body.discovery === "live" ? "live" : "replay",
        identity: body.identity === "live" || body.identity === "replay" ? body.identity : undefined,
      });
      return json(res, 200, result);
    }
    if (url.pathname === "/api/approve" && req.method === "POST") {
      const body = await readBody(req);
      const tok = ownerTokenOk(req);
      if (tok === false) return json(res, 403, { error: "Approvals need the owner token (x-owner-token)." });
      if (tok === null && body.owner_confirm !== true) return json(res, 403, { error: "Approvals need an explicit owner confirmation (owner_confirm: true) or the owner token." });
      return json(res, 200, await desk.approve(String(body.hold_id ?? "")));
    }
    if (url.pathname === "/api/receipts") {
      const runId = url.searchParams.get("run_id");
      const entries = runId ? desk.chain.entries.filter((e) => e.run_id === runId) : desk.chain.entries;
      return json(res, 200, { entries, head: desk.chain.head(), total: desk.chain.entries.length });
    }
    if (url.pathname === "/api/verify" && req.method === "POST") {
      const body = await readBody(req);
      const entries = body.entries ?? desk.chain.entries;
      return json(res, 200, verifyChain(entries, body.expected_head ?? null));
    }
    if (url.pathname === "/api/verify" && req.method === "GET") {
      return json(res, 200, verifyChain(desk.chain.entries));
    }
    if (url.pathname === "/api/outbound") return json(res, 200, { outbound: desk.outbound });
    if (url.pathname.startsWith("/api/audio/")) {
      const a = desk.audioStore.get(url.pathname.slice("/api/audio/".length));
      if (!a) return json(res, 404, { error: "no audio for this run" });
      res.writeHead(200, { "content-type": a.type, "content-length": a.bytes.length, "cache-control": "no-store" });
      return res.end(Buffer.from(a.bytes));
    }
    if (url.pathname.startsWith("/api/")) return json(res, 404, { error: "not found" });

    let p = url.pathname === "/" ? "/index.html" : url.pathname;
    if (p === "/verify") p = "/index.html";
    const file = normalize(join(ROOT, "public", p));
    if (!file.startsWith(join(ROOT, "public")) || !existsSync(file) || !statSync(file).isFile()) {
      res.writeHead(404, { "content-type": "text/plain" });
      return res.end("not found");
    }
    res.writeHead(200, { "content-type": MIME[extname(file)] ?? "application/octet-stream", "x-content-type-options": "nosniff" });
    res.end(readFileSync(file));
  } catch (e: any) {
    json(res, 500, { error: e?.message ?? String(e) });
  }
});

server.listen(PORT, HOST, () => {
  const mode = process.env.SUBNET_DESK_MODE === "live" ? "live" : "replay";
  console.log("AI4 Subnet Desk (The Singulant) listening on http://" + HOST + ":" + PORT + "  [default mode: " + mode + "]");
});
