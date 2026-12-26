import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { signBtauth } from "../src/btauth.ts";
import { ROOT } from "./helpers.ts";

/** Find a Python that can import the bittensor SDK: BITTENSOR_TEST_PYTHON, then python3 / python on PATH. */
function findPython(): string | null {
  const candidates = [process.env.BITTENSOR_TEST_PYTHON, "python3", "python"].filter((c): c is string => Boolean(c));
  for (const c of candidates) {
    const r = spawnSync(c, ["-c", "import bittensor.http_auth"], { stdio: "ignore", timeout: 30000 });
    if (r.status === 0) return c;
  }
  return null;
}

test("btauth/1 signer produces the five signed headers with a development hotkey", async (t) => {
  const PY = findPython();
  if (!PY) { t.skip("no Python with the bittensor SDK found (set BITTENSOR_TEST_PYTHON)"); return; }
  const h = await signBtauth({ python: PY, script: ROOT + "/scripts/btauth_sign.py" }, { method: "POST", path: "/search", body: Buffer.from('{"query":"x"}'), receiver: "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP" }, { ...process.env, BT_HOTKEY_URI: "//Alice", BT_WALLET_NAME: "" });
  assert.equal(h["X-Bittensor-Version"], "1");
  assert.equal(h["X-Bittensor-Hotkey"], "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY");
  assert.equal(h["X-Bittensor-Receiver"], "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP");
  assert.match(h["X-Bittensor-Signature"], /^0x[0-9a-f]{128}$/);
  assert.match(h["X-Bittensor-Nonce"], /^\d+$/);
});
