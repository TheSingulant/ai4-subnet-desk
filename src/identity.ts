// Read-only check of an .ai4 name's public control record on Polygon.
//
// Ported from the Name Desk browser verifier (names.thesingulant.ai, js/ai4-names.js),
// which is pre-existing AI4 work and is disclosed in the README. Same registry, same
// seven steps, same verdicts. Nothing here signs, writes or pays.
//
// Two sources:
//   replay: recorded public responses captured on Dec 24, 2026 (fixtures/identity)
//   live:   read-only eth_call to public Polygon RPCs plus the published files

import { readFileSync } from "node:fs";
import { keccak256, toHex, fromHex } from "./keccak.js";
import { sha256Hex } from "./hash.ts";

export const CHAIN = "eip155:137";
export const REGISTRY = "0xa9a6A3626993D487d2Dbda3173cf58cA1a9D9e9f";
export const RECORD_KEYS = ["ai4.control", "ai4.control.sha256"];
export const DEFAULT_RPC_URLS = ["https://polygon-bor-rpc.publicnode.com", "https://polygon.drpc.org"];
export const DEFAULT_FILE_ORIGINS = ["https://www.thesingulant.ai"];
export const MAX_FILE_BYTES = 65536;
export const STATEMENT_TITLE = "AI4 name control statement v1";
export const MANIFEST_SCHEMA = "ai4.proof-manifest.v1";

const SELECTOR_OWNER_OF = "6352211e";
const SELECTOR_GET_MANY = "1bd8cc1a";
const HEX64 = /^[0-9a-f]{64}$/;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const encoder = new TextEncoder();

export type StepStatus = "pass" | "fail";
export interface IdentityStep { id: string; title: string; status: StepStatus; detail: string }
export type Verdict = "valid" | "not_valid" | "no_record" | "not_a_name" | "could_not_check";
export interface IdentityReport {
  name: string | null;
  input: string;
  verdict: Verdict;
  summary: string;
  steps: IdentityStep[];
  facts: Record<string, string | number>;
  contacted: string[];
  checkedAt: string;
  source: "replay" | "live";
  source_note: string;
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

export function normalizeName(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const name = input.trim().toLowerCase();
  const parts = name.split(".");
  if (parts.length !== 2 || parts[1] !== "ai4" || !LABEL.test(parts[0])) return null;
  return name;
}

export function tokenIdOf(name: string): string {
  let node = new Uint8Array(32);
  for (const label of name.split(".").reverse()) {
    const joined = new Uint8Array(64);
    joined.set(node, 0);
    joined.set(keccak256(encoder.encode(label)) as Uint8Array<ArrayBuffer>, 32);
    node = keccak256(joined) as Uint8Array<ArrayBuffer>;
  }
  return toHex(node);
}

function word(value: number | bigint | string): string {
  return BigInt(value).toString(16).padStart(64, "0");
}

export function encodeStringArray(strings: string[]): string {
  const bodies = strings.map((text) => {
    const bytes = encoder.encode(text);
    const padded = Math.ceil(bytes.length / 32) * 32;
    return word(bytes.length) + toHex(bytes).padEnd(padded * 2, "0");
  });
  let offset = 32 * strings.length;
  let head = "";
  for (const body of bodies) {
    head += word(offset);
    offset += body.length / 2;
  }
  return word(strings.length) + head + bodies.join("");
}

export function decodeStringArray(hex: string): string[] {
  const data = fromHex(hex);
  const read = (at: number) => {
    if (at + 32 > data.length) throw new Error("record data is cut short");
    const value = BigInt("0x" + toHex(data.subarray(at, at + 32)));
    if (value > BigInt(data.length)) throw new Error("record data points outside itself");
    return Number(value);
  };
  const base = read(0);
  const count = read(base);
  if (count > 16) throw new Error("more records than were asked for");
  const out: string[] = [];
  for (let i = 0; i < count; i += 1) {
    const start = base + 32 + read(base + 32 + 32 * i);
    const length = read(start);
    if (start + 32 + length > data.length) throw new Error("record data is cut short");
    out.push(new TextDecoder("utf-8", { fatal: true }).decode(data.subarray(start + 32, start + 32 + length)));
  }
  return out;
}

export function ownerOfCall(tokenIdHex: string): string {
  return "0x" + SELECTOR_OWNER_OF + tokenIdHex;
}

export function getManyCall(keys: string[], tokenIdHex: string): string {
  return "0x" + SELECTOR_GET_MANY + word(64) + tokenIdHex + encodeStringArray(keys);
}

export function parseStatement(text: string): { ok: true; fields: Record<string, string> } | { ok: false; reason: string } {
  const lines = text.split("\n");
  if (lines.length !== 10) return { ok: false, reason: `expected 10 lines, found ${lines.length}` };
  if (lines[0] !== STATEMENT_TITLE) return { ok: false, reason: "the first line is not the statement title" };
  const order = ["system", "name", "chain", "referee_key", "agent", "agent_key_id", "not_before", "expires_at"];
  const fields: Record<string, string> = {};
  for (let i = 0; i < order.length; i += 1) {
    const prefix = order[i] + ": ";
    if (!lines[i + 1].startsWith(prefix)) return { ok: false, reason: `line ${i + 2} should start with "${prefix}"` };
    fields[order[i]] = lines[i + 1].slice(prefix.length);
  }
  fields.sentence = lines[9];
  if (!HEX64.test(fields.referee_key)) return { ok: false, reason: "referee_key is not 64 lowercase hex characters" };
  if (!HEX64.test(fields.agent_key_id)) return { ok: false, reason: "agent_key_id is not 64 lowercase hex characters" };
  if (!TIME.test(fields.not_before) || !TIME.test(fields.expires_at)) return { ok: false, reason: "a date is not in the form 2026-01-31T00:00:00Z" };
  if (!(Date.parse(fields.not_before) < Date.parse(fields.expires_at))) return { ok: false, reason: "the window ends before it starts" };
  return { ok: true, fields };
}

export function parseManifest(text: string): { ok: true; manifest: any } | { ok: false; reason: string } {
  let manifest: any;
  try { manifest = JSON.parse(text); } catch { return { ok: false, reason: "the manifest is not JSON" }; }
  const artifact = manifest && manifest.artifact;
  if (!manifest || manifest.schema_version !== MANIFEST_SCHEMA) return { ok: false, reason: `schema_version is not ${MANIFEST_SCHEMA}` };
  if (!manifest.subject || typeof manifest.subject.name !== "string") return { ok: false, reason: "subject.name is missing" };
  if (!artifact || typeof artifact.uri !== "string" || !HEX64.test(String(artifact.sha256))) return { ok: false, reason: "artifact.uri or artifact.sha256 is missing or malformed" };
  return { ok: true, manifest };
}

function allowedFileUrl(value: string, origins: string[]): { ok: true; url: URL } | { ok: false; reason: string } {
  let url: URL;
  try { url = new URL(value); } catch { return { ok: false, reason: "the address is not a URL" }; }
  if (url.protocol !== "https:") return { ok: false, reason: "the address is not https" };
  if (url.username || url.password) return { ok: false, reason: "the address carries a login" };
  if (!origins.includes(url.origin)) return { ok: false, reason: `this desk only fetches control files from ${origins.join(", ")}; the record points to ${url.origin}` };
  return { ok: true, url };
}

async function fetchBytes(fetchFn: FetchLike, url: string): Promise<Uint8Array> {
  const response = await fetchFn(url, { method: "GET", credentials: "omit", redirect: "error", cache: "no-store" });
  if (!response.ok) throw new Error(`the server answered ${response.status}`);
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.length > MAX_FILE_BYTES) throw new Error("the file is larger than this desk reads");
  return bytes;
}

async function ethCall(fetchFn: FetchLike, rpcUrls: string[], data: string): Promise<{ result?: string; error?: string; rpcUrl: string }> {
  let lastError = "no chain endpoint is configured";
  for (const rpcUrl of rpcUrls) {
    try {
      const response = await fetchFn(rpcUrl, {
        method: "POST",
        credentials: "omit",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to: REGISTRY, data }, "latest"] }),
      });
      if (!response.ok) throw new Error(`the endpoint answered ${response.status}`);
      const body: any = await response.json();
      if (body && typeof body.result === "string" && /^0x[0-9a-fA-F]*$/.test(body.result)) return { result: body.result, rpcUrl };
      if (body && body.error && body.error.message) return { error: String(body.error.message).slice(0, 160), rpcUrl };
      throw new Error("the endpoint returned no result");
    } catch (error: any) {
      lastError = error?.message ?? String(error);
    }
  }
  throw new Error(lastError);
}

export interface CheckOptions {
  fetchFn?: FetchLike;
  rpcUrls?: string[];
  fileOrigins?: string[];
  now?: Date;
  source?: "replay" | "live";
  sourceNote?: string;
}

export async function checkName(input: string, options: CheckOptions = {}): Promise<IdentityReport> {
  const fetchFn = options.fetchFn ?? (globalThis.fetch as unknown as FetchLike);
  const rpcUrls = options.rpcUrls ?? DEFAULT_RPC_URLS;
  const fileOrigins = options.fileOrigins ?? DEFAULT_FILE_ORIGINS;
  const now = options.now ?? new Date();
  const steps: IdentityStep[] = [];
  const facts: Record<string, string | number> = {};
  const contacted: string[] = [];
  const report: IdentityReport = {
    name: null, input: String(input ?? ""), verdict: "could_not_check", summary: "", steps, facts, contacted,
    checkedAt: now.toISOString(), source: options.source ?? "live", source_note: options.sourceNote ?? "",
  };
  const step = (id: string, title: string, status: StepStatus, detail: string) => steps.push({ id, title, status, detail });
  const finish = (verdict: Verdict, summary: string) => Object.assign(report, { verdict, summary });

  const name = normalizeName(input);
  if (!name) {
    step("name", "Read the name", "fail", "A name here is one label and .ai4, such as architect.ai4.");
    return finish("not_a_name", "That is not an .ai4 name.");
  }
  report.name = name;
  facts.chain = CHAIN;
  facts.registry = REGISTRY;
  facts.token_id = tokenIdOf(name);
  step("name", "Read the name", "pass", `${name} has registry id ${facts.token_id}.`);

  let records: string[];
  try {
    const owner = await ethCall(fetchFn, rpcUrls, ownerOfCall(facts.token_id as string));
    contacted.push(new URL(owner.rpcUrl).origin);
    if (owner.error) throw new Error(owner.error);
    if (!owner.result || owner.result.length !== 66) throw new Error("the name is not registered, or the endpoint could not read it");
    facts.holder = "0x" + owner.result.slice(26);
    const many = await ethCall(fetchFn, [owner.rpcUrl], getManyCall(RECORD_KEYS, facts.token_id as string));
    if (many.error || !many.result) throw new Error(many.error ?? "no records returned");
    records = decodeStringArray(many.result);
    if (records.length !== RECORD_KEYS.length) throw new Error("the registry returned an unexpected number of records");
  } catch (error: any) {
    const msg = String(error.message);
    step("chain", "Read the public record on Polygon", "fail", `Could not read it: ${msg}.`);
    if (/invalid token id|nonexistent token/i.test(msg)) return finish("no_record", `${name} is not registered on the Polygon registry.`);
    return finish("could_not_check", "The public record could not be read just now, so nothing was checked.");
  }
  const [controlUrl, controlSha] = records;
  facts.control_url = controlUrl;
  facts.control_sha256 = controlSha;
  if (!controlUrl && !controlSha) {
    step("chain", "Read the public record on Polygon", "pass", `Held by ${facts.holder}. No control record is set.`);
    return finish("no_record", `${name} is registered, and its holder has not published a control record.`);
  }
  step("chain", "Read the public record on Polygon", "pass", `Held by ${facts.holder}. The record points to ${controlUrl} with fingerprint ${controlSha}.`);
  if (!HEX64.test(controlSha)) {
    step("manifest", "Fetch the manifest and compare its fingerprint", "fail", "The fingerprint on the record is not 64 lowercase hex characters.");
    return finish("not_valid", "The record on the name is malformed.");
  }

  const fetchChecked = async (id: string, title: string, address: string, expected: string): Promise<string | null | undefined> => {
    const allowed = allowedFileUrl(address, fileOrigins);
    if (!allowed.ok) { step(id, title, "fail", `Not fetched: ${allowed.reason}.`); return null; }
    let bytes: Uint8Array;
    try {
      bytes = await fetchBytes(fetchFn, allowed.url.href);
      if (!contacted.includes(allowed.url.origin)) contacted.push(allowed.url.origin);
    } catch (error: any) {
      step(id, title, "fail", `Could not fetch ${allowed.url.href}: ${error.message}.`);
      return undefined;
    }
    const actual = sha256Hex(bytes);
    if (actual !== expected) {
      step(id, title, "fail", `The file's fingerprint is ${actual}. The record says ${expected}. They differ.`);
      return null;
    }
    step(id, title, "pass", `The file's fingerprint is ${actual}, the same as the record.`);
    return new TextDecoder().decode(bytes);
  };

  const manifestText = await fetchChecked("manifest", "Fetch the manifest and compare its fingerprint", controlUrl, controlSha);
  if (manifestText === undefined) return finish("could_not_check", "A published file could not be fetched just now.");
  if (manifestText === null) return finish("not_valid", "The manifest does not match the record on the name.");
  const parsedManifest = parseManifest(manifestText);
  if (!parsedManifest.ok || parsedManifest.manifest.subject.name !== name) {
    step("manifest_content", "Read the manifest", "fail", (parsedManifest.ok ? `It is about ${parsedManifest.manifest.subject.name}, not ${name}.` : parsedManifest.reason) + ".");
    return finish("not_valid", "The manifest is not a valid manifest for this name.");
  }
  facts.statement_url = parsedManifest.manifest.artifact.uri;
  facts.statement_sha256 = parsedManifest.manifest.artifact.sha256;
  step("manifest_content", "Read the manifest", "pass", `It is about ${name} and names a statement at ${facts.statement_url}.`);

  const statementText = await fetchChecked("statement", "Fetch the statement and compare its fingerprint", String(facts.statement_url), String(facts.statement_sha256));
  if (statementText === undefined) return finish("could_not_check", "A published file could not be fetched just now.");
  if (statementText === null) return finish("not_valid", "The statement does not match the manifest.");
  const parsed = parseStatement(statementText);
  const problem = !parsed.ok ? parsed.reason
    : parsed.fields.name !== name ? `it is about ${parsed.fields.name}, not ${name}`
    : parsed.fields.chain !== CHAIN ? `it names chain ${parsed.fields.chain}, not ${CHAIN}` : null;
  if (problem) {
    step("statement_content", "Read the statement", "fail", `The statement is not valid: ${problem}.`);
    return finish("not_valid", "The statement is not a valid statement for this name.");
  }
  const f = (parsed as { ok: true; fields: Record<string, string> }).fields;
  Object.assign(facts, { agent: f.agent, agent_key_id: f.agent_key_id, referee_key: f.referee_key, not_before: f.not_before, expires_at: f.expires_at });
  step("statement_content", "Read the statement", "pass", `Agent "${f.agent}" may carry ${name}, under referee key ${f.referee_key}.`);

  const from = Date.parse(f.not_before);
  const until = Date.parse(f.expires_at);
  if (now.getTime() < from || now.getTime() >= until) {
    step("window", "Check the dates", "fail", `The statement runs from ${f.not_before} to ${f.expires_at}. It is not in force at ${report.checkedAt}.`);
    return finish("not_valid", now.getTime() < from ? "The control record has not started yet." : "The control record has expired.");
  }
  facts.days_remaining = Math.floor((until - now.getTime()) / 86400000);
  step("window", "Check the dates", "pass", `In force from ${f.not_before} until ${f.expires_at}: ${facts.days_remaining} days remain.`);
  return finish("valid", `${name} has a valid public control record: its holder says agent "${f.agent}" may carry the name until ${f.expires_at}.`);
}

// ---------- replay source ----------

interface CaptureExchange { url: string; method: string; body: string | null; status: number; response_b64: string }
interface Capture { captured_at: string; note: string; exchanges: CaptureExchange[] }

function rpcKey(url: string, body: string | null): string {
  let data = "";
  try { data = String(JSON.parse(body ?? "{}").params?.[0]?.data ?? "").toLowerCase(); } catch { /* ignore */ }
  return "POST " + new URL(url).origin + " " + data;
}

/** A fetch function that answers only from the recorded capture. Unknown names get the recorded revert. */
export function replayFetch(capturePath: string): { fetchFn: FetchLike; capturedAt: string } {
  const capture = JSON.parse(readFileSync(capturePath, "utf8")) as Capture;
  const rpc = new Map<string, CaptureExchange>();
  const files = new Map<string, CaptureExchange>();
  let revertSample: CaptureExchange | null = null;
  for (const ex of capture.exchanges) {
    if (ex.method === "POST") {
      const text = Buffer.from(ex.response_b64, "base64").toString("utf8");
      if (/invalid token id/i.test(text)) { revertSample = ex; continue; }
      rpc.set(rpcKey(ex.url, ex.body), ex);
    } else files.set(ex.url, ex);
  }
  const respond = (ex: CaptureExchange) => new Response(Buffer.from(ex.response_b64, "base64"), { status: ex.status, headers: { "content-type": "application/json" } });
  const fetchFn: FetchLike = async (url, init) => {
    const method = (init?.method ?? "GET").toUpperCase();
    if (method === "POST") {
      const hit = rpc.get(rpcKey(url, typeof init?.body === "string" ? init.body : null));
      if (hit) return respond(hit);
      if (revertSample) return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: 3, message: "execution reverted: ERC721: invalid token ID" } }), { status: 200 });
      throw new Error("no recorded response");
    }
    const hit = files.get(url);
    if (hit) return respond(hit);
    return new Response("not found in replay capture", { status: 404 });
  };
  return { fetchFn, capturedAt: capture.captured_at };
}
