// btauth/1 request signing through the bittensor SDK (scripts/btauth_sign.py).
// Node has no sr25519, so the SDK does the signing in a short-lived subprocess.

import { spawn } from "node:child_process";

export interface BtAuthConfig { python: string; script: string }

export function btauthConfigured(env: NodeJS.ProcessEnv): boolean {
  return Boolean(env.BT_WALLET_NAME || env.BT_HOTKEY_URI);
}

export function signBtauth(cfg: BtAuthConfig, req: { method: string; path: string; body: Uint8Array; receiver: string | null }, env = process.env): Promise<Record<string, string>> {
  return new Promise((resolve, reject) => {
    const child = spawn(cfg.python, [cfg.script], { env, stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    let err = "";
    const timer = setTimeout(() => { child.kill(); reject(new Error("btauth signing timed out")); }, 30000);
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.on("error", (e) => { clearTimeout(timer); reject(e); });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code !== 0) return reject(new Error("btauth signing failed: " + err.trim().slice(-300)));
      try { resolve(JSON.parse(out)); } catch { reject(new Error("btauth signer returned bad JSON")); }
    });
    child.stdin.end(JSON.stringify({ method: req.method, path: req.path, body_b64: Buffer.from(req.body).toString("base64"), receiver: req.receiver }));
  });
}
