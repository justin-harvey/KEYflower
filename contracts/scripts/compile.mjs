// Compile the gateway (and the test-only mock token) with solc-js.
// Output: contracts/out/<Contract>.json  { abi, bytecode }
import solc from "solc";
import { readFileSync, writeFileSync, mkdirSync, readdirSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) =>
  e.isDirectory() ? walk(join(d, e.name)) : e.name.endsWith(".sol") ? [join(d, e.name)] : []);
// src/wallet + test/wallet need solc >= 0.8.26 + Cancun (OZ 5.4 accounts): scripts/compile-wallet.mjs
const notWallet = (f) => !relative(ROOT, f).split(/[\\/]/).includes("wallet");
const files = [...walk(join(ROOT, "src")), ...walk(join(ROOT, "test"))].filter(notWallet);
const sources = Object.fromEntries(files.map((f) => [relative(ROOT, f), { content: readFileSync(f, "utf8") }]));

const input = {
  language: "Solidity",
  sources,
  settings: {
    evmVersion: "paris", // no PUSH0: runs on every EVM incl. Avalanche C-Chain/L1s and older test nodes
    optimizer: { enabled: true, runs: 200 },
    viaIR: true,
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"] } },
  },
};
const out = JSON.parse(solc.compile(JSON.stringify(input), {
  import: (p) => ({ contents: readFileSync(join(ROOT, p), "utf8") }),
}));
let failed = false;
for (const e of out.errors ?? []) {
  console.error(e.formattedMessage);
  if (e.severity === "error") failed = true;
}
if (failed) process.exit(1);
mkdirSync(join(ROOT, "out"), { recursive: true });
for (const [file, contracts] of Object.entries(out.contracts)) {
  for (const [name, c] of Object.entries(contracts)) {
    if (!c.evm.bytecode.object) continue; // interfaces
    writeFileSync(join(ROOT, "out", `${name}.json`), JSON.stringify({ source: file, abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` }, null, 2));
    console.log(`compiled ${name} (${c.evm.deployedBytecode.object.length / 2} bytes runtime) from ${file}`);
  }
}
