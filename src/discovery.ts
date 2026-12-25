// Subnet service discovery.
//
// replay: the registry snapshot read from Bittensor mainnet on Dec 24, 2026 with the
//         bittensor SDK (subnets.services), plus the service documents fetched that day.
// live:   read-only. Fetches each subnet's published service document over https and, when
//         SUBNET_DESK_PYTHON points at a Python with the bittensor SDK, reads the registry
//         from chain. No keys, no spend.

import { readFileSync, existsSync } from "node:fs";
import { execFile } from "node:child_process";
import { sha256Hex } from "./hash.ts";
import { SUBNETS } from "./catalog.ts";

export interface DiscoveredService {
  netuid: number;
  name: string;
  role: string;
  registry_url: string | null;
  publisher_hotkey: string | null;
  registry_matches_known_publisher: boolean | null;
  service_doc_sha256: string | null;
  service_doc_name: string | null;
  endpoints: string[];
  payment: string | null;
  source: "replay" | "live";
  error?: string;
}

export interface DiscoveryResult {
  source: "replay" | "live";
  registry_source: string;
  captured_at: string | null;
  services: DiscoveredService[];
}

const NETUIDS = [22, 67, 64, 84];

function summarizeDoc(doc: any): { name: string | null; endpoints: string[]; payment: string | null; publisher: string | null } {
  const endpoints: string[] = [];
  for (const s of doc?.services ?? []) if (s?.endpoint) endpoints.push(String(s.endpoint));
  const pay = (doc?.payments ?? []).map((p: any) => [p.type, p.signature].filter(Boolean).join(" / ")).join(", ") || null;
  const publisher = doc?.publishers?.[0]?.hotkey ?? null;
  return { name: doc?.name ?? null, endpoints, payment: pay, publisher };
}

export function replayDiscovery(fixturesDir: string): DiscoveryResult {
  const snap = JSON.parse(readFileSync(fixturesDir + "/discovery/services-mainnet-snapshot.json", "utf8"));
  const captured = existsSync(fixturesDir + "/discovery/captured_at.txt") ? readFileSync(fixturesDir + "/discovery/captured_at.txt", "utf8").trim() : null;
  const services = NETUIDS.map((n) => {
    const reg = snap.services?.[String(n)] ?? {};
    const hotkey = Object.keys(reg)[0] ?? null;
    const docPath = fixturesDir + `/discovery/sn${n}-service-doc.json`;
    const docRaw = existsSync(docPath) ? readFileSync(docPath) : null;
    const doc = docRaw ? JSON.parse(docRaw.toString("utf8")) : null;
    const s = summarizeDoc(doc);
    return {
      netuid: n, name: SUBNETS[n].name, role: SUBNETS[n].role,
      registry_url: hotkey ? reg[hotkey].url : null,
      publisher_hotkey: hotkey,
      registry_matches_known_publisher: hotkey ? hotkey === SUBNETS[n].publisher_hotkey : null,
      service_doc_sha256: docRaw ? sha256Hex(docRaw) : null,
      service_doc_name: s.name, endpoints: s.endpoints, payment: s.payment, source: "replay" as const,
    };
  });
  return { source: "replay", registry_source: "Snapshot of Bittensor mainnet subnets.services, read with bittensor SDK 11.3.17", captured_at: captured, services };
}

async function fetchDoc(url: string): Promise<{ raw: Buffer; doc: any }> {
  const r = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(15000) });
  if (!r.ok) throw new Error("HTTP " + r.status);
  const raw = Buffer.from(await r.arrayBuffer());
  return { raw, doc: JSON.parse(raw.toString("utf8")) };
}

function chainRegistry(python: string, script: string): Promise<Record<string, Record<string, { url: string }>>> {
  return new Promise((resolve, reject) => {
    execFile(python, [script, ...NETUIDS.map(String)], { timeout: 90000 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(String(stderr || err.message).slice(0, 300)));
      try { resolve(JSON.parse(stdout)); } catch { reject(new Error("bad output from chain reader")); }
    });
  });
}

export async function liveDiscovery(rootDir: string, python?: string): Promise<DiscoveryResult> {
  let registry: Record<string, Record<string, { url: string }>> | null = null;
  let registrySource = "Chain registry not read (set SUBNET_DESK_PYTHON to a Python with bittensor SDK); service documents fetched live over https";
  if (python) {
    try {
      registry = await chainRegistry(python, rootDir + "/scripts/discover_chain.py");
      registrySource = "Live read of Bittensor mainnet subnets.services via bittensor SDK";
    } catch (e: any) {
      registrySource = "Chain registry read failed: " + e.message + "; service documents fetched live over https";
    }
  }
  const services: DiscoveredService[] = [];
  for (const n of NETUIDS) {
    const info = SUBNETS[n];
    const reg = registry?.[String(n)] ?? null;
    const hotkey = reg ? Object.keys(reg)[0] ?? null : null;
    const url = hotkey && reg ? reg[hotkey].url : info.service_doc_url;
    try {
      const { raw, doc } = await fetchDoc(url);
      const s = summarizeDoc(doc);
      services.push({
        netuid: n, name: info.name, role: info.role, registry_url: url,
        publisher_hotkey: hotkey ?? s.publisher,
        registry_matches_known_publisher: (hotkey ?? s.publisher) ? (hotkey ?? s.publisher) === info.publisher_hotkey : null,
        service_doc_sha256: sha256Hex(raw), service_doc_name: s.name, endpoints: s.endpoints, payment: s.payment, source: "live",
      });
    } catch (e: any) {
      services.push({ netuid: n, name: info.name, role: info.role, registry_url: url, publisher_hotkey: hotkey, registry_matches_known_publisher: null, service_doc_sha256: null, service_doc_name: null, endpoints: [], payment: null, source: "live", error: e.message });
    }
  }
  return { source: "live", registry_source: registrySource, captured_at: new Date().toISOString(), services };
}
