// Binding between an .ai4 name and the agent's Bittensor hotkey.
//
// The statement is signed with Ed25519 by a DEMO binding key that ships with this repo
// (fixtures/binding). It is NOT signed by the Polygon holder of architect.ai4, and the UI
// says so. A production desk would have the name's holder sign the binding, or publish it
// in the name's control record.

import { createPrivateKey, createPublicKey, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { canonicalJson } from "./canonical.ts";
import { sha256Hex } from "./hash.ts";

export interface BindingStatement {
  type: "ai4.bittensor-binding.v1";
  ai4: string;
  bittensor_hotkey: string;
  policy_sha256: string;
  issued_at: string;
  expires_at: string;
  signer_note: string;
}

export interface SignedBinding {
  statement: BindingStatement;
  statement_sha256: string;
  signature: string; // hex
  public_key: string; // hex, raw 32 bytes
  algorithm: "Ed25519";
}

export interface BindingCheck {
  ok: boolean;
  steps: { id: string; title: string; status: "pass" | "fail"; detail: string }[];
  statement: BindingStatement;
  statement_sha256: string;
  signature: string;
  public_key: string;
}

export function loadDemoKeys(dir: string): { privateKey: KeyObject; publicKey: KeyObject; publicHex: string } {
  const privateKey = createPrivateKey(readFileSync(dir + "/demo-binding-private.pem"));
  const publicKey = createPublicKey(readFileSync(dir + "/demo-binding-public.pem"));
  const der = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  return { privateKey, publicKey, publicHex: der.subarray(der.length - 32).toString("hex") };
}

export function signBinding(statement: BindingStatement, privateKey: KeyObject, publicHex: string): SignedBinding {
  const msg = Buffer.from(canonicalJson(statement), "utf8");
  return {
    statement,
    statement_sha256: sha256Hex(msg),
    signature: edSign(null, msg, privateKey).toString("hex"),
    public_key: publicHex,
    algorithm: "Ed25519",
  };
}

function publicKeyFromRaw(hex: string): KeyObject {
  const raw = Buffer.from(hex, "hex");
  const prefix = Buffer.from("302a300506032b6570032100", "hex");
  return createPublicKey({ key: Buffer.concat([prefix, raw]), type: "spki", format: "der" });
}

export function verifyBinding(
  signed: SignedBinding,
  expect: { ai4: string | null; hotkey: string; policySha256: string; trustedPublicKey: string; now: Date },
): BindingCheck {
  const steps: BindingCheck["steps"] = [];
  const add = (id: string, title: string, ok: boolean, detail: string) => steps.push({ id, title, status: ok ? "pass" : "fail", detail });
  const msg = Buffer.from(canonicalJson(signed.statement), "utf8");
  const hash = sha256Hex(msg);
  add("binding_hash", "Hash the binding statement", hash === signed.statement_sha256, `Statement SHA-256 ${hash}${hash === signed.statement_sha256 ? "" : " differs from the recorded " + signed.statement_sha256}.`);
  let sigOk = false;
  try {
    sigOk = signed.public_key === expect.trustedPublicKey && edVerify(null, msg, publicKeyFromRaw(signed.public_key), Buffer.from(signed.signature, "hex"));
  } catch { sigOk = false; }
  add("binding_signature", "Check the binding signature", sigOk, sigOk
    ? `Ed25519 signature ${signed.signature} verifies under the desk's demo binding key ${signed.public_key}.`
    : "The signature does not verify under the trusted demo binding key.");
  const nameOk = expect.ai4 !== null && signed.statement.ai4 === expect.ai4;
  add("binding_name", "Match the .ai4 name", nameOk, nameOk ? `The binding names ${signed.statement.ai4}.` : `The binding names ${signed.statement.ai4}, not the verified name ${expect.ai4 ?? "(none)"}.`);
  // An empty hotkey never verifies, even if both sides are empty.
  const hotkeysPresent = String(expect.hotkey ?? "").trim() !== "" && String(signed.statement.bittensor_hotkey ?? "").trim() !== "";
  const hotkeyOk = hotkeysPresent && signed.statement.bittensor_hotkey === expect.hotkey;
  add("binding_hotkey", "Match the agent hotkey", hotkeyOk, !hotkeysPresent ? "The agent hotkey is empty. An empty hotkey is never accepted as a verified binding." : hotkeyOk ? `Bound to Bittensor hotkey ${signed.statement.bittensor_hotkey}.` : `The binding names hotkey ${signed.statement.bittensor_hotkey}, but this desk runs as ${expect.hotkey}.`);
  const polOk = signed.statement.policy_sha256 === expect.policySha256;
  add("binding_policy", "Match the Rulebook policy", polOk, polOk ? `The binding commits to policy SHA-256 ${signed.statement.policy_sha256}.` : "The binding commits to a different policy than the one loaded.");
  const t = expect.now.getTime();
  const timeOk = t >= Date.parse(signed.statement.issued_at) && t < Date.parse(signed.statement.expires_at);
  add("binding_window", "Check the binding dates", timeOk, `Issued ${signed.statement.issued_at}, expires ${signed.statement.expires_at}.`);
  return { ok: steps.every((s) => s.status === "pass"), steps, statement: signed.statement, statement_sha256: hash, signature: signed.signature, public_key: signed.public_key };
}
