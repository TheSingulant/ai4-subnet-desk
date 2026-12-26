import { test } from "node:test";
import assert from "node:assert/strict";
import { checkName, replayFetch, tokenIdOf, normalizeName } from "../src/identity.ts";
import { loadDemoKeys, signBinding, verifyBinding } from "../src/binding.ts";
import { policy, ROOT } from "./helpers.ts";

const replay = () => replayFetch(ROOT + "/fixtures/identity/polygon-capture.json");

test("name normalization", () => {
  assert.equal(normalizeName(" Architect.ai4 "), "architect.ai4");
  assert.equal(normalizeName("architect.eth"), null);
  assert.equal(normalizeName("-bad.ai4"), null);
});

test("token id matches the registry id recorded by Name Desk", () => {
  assert.equal(tokenIdOf("architect.ai4"), "66a538e50d11aeaf95cff1ce057b7aa2255290266f4073576beb08450239249d");
});

test("architect.ai4 passes all seven steps from the recorded public responses", async () => {
  const r = replay();
  const rep = await checkName("architect.ai4", { fetchFn: r.fetchFn, now: new Date("2026-12-24T20:00:00Z"), source: "replay" });
  assert.equal(rep.verdict, "valid");
  assert.equal(rep.steps.length, 7);
  assert.ok(rep.steps.every((s) => s.status === "pass"));
  assert.equal(rep.facts.holder, "0xee6eb1cbed38f170031f1657f8257dc113c314e1");
  assert.equal(rep.facts.control_sha256, "285aaf268758db04aa4543921dd636345329231cd614464d4181374d5ab96b20");
});

test("expired statement fails the date step", async () => {
  const r = replay();
  const rep = await checkName("architect.ai4", { fetchFn: r.fetchFn, now: new Date("2027-03-01T00:00:00Z") });
  assert.equal(rep.verdict, "not_valid");
  assert.equal(rep.steps.at(-1)!.id, "window");
});

test("unregistered name is not valid", async () => {
  const r = replay();
  const rep = await checkName("nobody-here-xyz.ai4", { fetchFn: r.fetchFn });
  assert.notEqual(rep.verdict, "valid");
});

test("tampered manifest fingerprint fails", async () => {
  const r = replay();
  const fetchFn = async (url: string, init?: RequestInit) => {
    const res = await r.fetchFn(url, init);
    if (url.includes("manifest")) { const b = Buffer.from(await res.arrayBuffer()); b[10] ^= 1; return new Response(b, { status: 200 }); }
    return res;
  };
  const rep = await checkName("architect.ai4", { fetchFn, now: new Date("2026-12-24T20:00:00Z") });
  assert.equal(rep.verdict, "not_valid");
});

test("live check of architect.ai4 (read-only Polygon) passes when the network is reachable", async (t) => {
  // Only an unreachable network skips. Assertion failures below are never swallowed as skips.
  let rep;
  try {
    rep = await checkName("architect.ai4", { source: "live" });
  } catch { t.skip("network unavailable"); return; }
  if (rep.verdict === "could_not_check") { t.skip("Polygon RPC not reachable from this box"); return; }
  assert.equal(rep.verdict, "valid");
});

test("demo binding verifies, and fails when the hotkey, policy or name differs", () => {
  const { policy: P, sha256 } = policy();
  const keys = loadDemoKeys(ROOT + "/fixtures/binding");
  const hotkey = "5DtDLm5rQHShDqojQpsvcN8tRXHVFaecfDoRet1SU6BFD9Fi";
  const signed = signBinding({ type: "ai4.bittensor-binding.v1", ai4: P.agent, bittensor_hotkey: hotkey, policy_sha256: sha256, issued_at: "2026-12-24T00:00:00Z", expires_at: "2027-02-21T05:38:32Z", signer_note: "demo" }, keys.privateKey, keys.publicHex);
  const now = new Date("2026-12-25T00:00:00Z");
  assert.equal(verifyBinding(signed, { ai4: "architect.ai4", hotkey, policySha256: sha256, trustedPublicKey: keys.publicHex, now }).ok, true);
  assert.equal(verifyBinding(signed, { ai4: "architect.ai4", hotkey: "5Other", policySha256: sha256, trustedPublicKey: keys.publicHex, now }).ok, false);
  assert.equal(verifyBinding(signed, { ai4: "architect.ai4", hotkey, policySha256: "0".repeat(64), trustedPublicKey: keys.publicHex, now }).ok, false);
  assert.equal(verifyBinding(signed, { ai4: "other.ai4", hotkey, policySha256: sha256, trustedPublicKey: keys.publicHex, now }).ok, false);
  const tampered = { ...signed, statement: { ...signed.statement, bittensor_hotkey: "5Evil" } };
  assert.equal(verifyBinding(tampered, { ai4: "architect.ai4", hotkey: "5Evil", policySha256: sha256, trustedPublicKey: keys.publicHex, now }).ok, false);
  assert.equal(verifyBinding(signed, { ai4: "architect.ai4", hotkey, policySha256: sha256, trustedPublicKey: keys.publicHex, now: new Date("2027-06-01T00:00:00Z") }).ok, false);
});
