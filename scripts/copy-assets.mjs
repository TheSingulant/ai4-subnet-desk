// Copies runtime assets next to the compiled server so dist/ runs standalone.
import { cpSync, mkdirSync } from "node:fs";
for (const d of ["public", "fixtures"]) {
  cpSync(d, "dist/" + d, { recursive: true });
}
mkdirSync("dist/scripts", { recursive: true });
for (const f of ["btauth_sign.py", "discover_chain.py"]) cpSync("scripts/" + f, "dist/scripts/" + f);
cpSync("rulebook.bittensor.json", "dist/rulebook.bittensor.json");
console.log("copied public/, fixtures/, scripts/, rulebook.bittensor.json into dist/");
