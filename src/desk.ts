// Wires config, policy, binding and the desk together.

import { loadPolicy } from "./policy.ts";
import { loadDemoKeys, signBinding, type SignedBinding } from "./binding.ts";
import { SubnetDesk } from "./orchestrator.ts";
import { optionalEnv } from "./env.ts";

export const DEMO_AGENT_HOTKEY = "5DtDLm5rQHShDqojQpsvcN8tRXHVFaecfDoRet1SU6BFD9Fi";

export function createDesk(rootDir: string, env: NodeJS.ProcessEnv = process.env, now?: () => Date): SubnetDesk {
  const { policy, sha256 } = loadPolicy(rootDir + "/rulebook.bittensor.json");
  const keys = loadDemoKeys(rootDir + "/fixtures/binding");
  const binding: SignedBinding = signBinding({
    type: "ai4.bittensor-binding.v1",
    ai4: policy.agent,
    bittensor_hotkey: optionalEnv(env.AI4_AGENT_HOTKEY) ?? DEMO_AGENT_HOTKEY,
    policy_sha256: sha256,
    issued_at: "2026-12-24T00:00:00Z",
    expires_at: "2027-02-21T05:38:32Z",
    signer_note: "Signed by the demo binding key shipped in fixtures/binding, not by the Polygon holder of the .ai4 name.",
  }, keys.privateKey, keys.publicHex);
  return new SubnetDesk({
    rootDir, policy, policySha256: sha256, binding, bindingPublicKey: keys.publicHex,
    agentHotkey: optionalEnv(env.AI4_AGENT_HOTKEY) ?? DEMO_AGENT_HOTKEY, env, now,
  });
}
