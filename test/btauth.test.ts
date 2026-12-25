import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { signBtauth } from "../src/btauth.ts";
import { ROOT } from "./helpers.ts";

const PY = process.env.BITTENSOR_TEST_PYTHON ?? "/workspace/bittensor-2027/.venv/bin/python";

test("btauth/1 signer produces the five signed headers with a development hotkey", async (t) => {
  if (!existsSync(PY)) { t.skip("bittensor SDK python not available"); return; }
  const h = await signBtauth({ python: PY, script: ROOT + "/scripts/btauth_sign.py" }, { method: "POST", path: "/search", body: Buffer.from('{"query":"x"}'), receiver: "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP" }, { ...process.env, BT_HOTKEY_URI: "//Alice", BT_WALLET_NAME: "" });
  assert.equal(h["X-Bittensor-Version"], "1");
  assert.equal(h["X-Bittensor-Hotkey"], "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY");
  assert.equal(h["X-Bittensor-Receiver"], "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP");
  assert.match(h["X-Bittensor-Signature"], /^0x[0-9a-f]{128}$/);
  assert.match(h["X-Bittensor-Nonce"], /^\d+$/);
});
