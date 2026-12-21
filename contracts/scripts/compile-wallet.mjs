// Compile the Agent Wallet stack (KEYflower Agent Wallet M2) with solc-js 0.8.28
// for the Cancun EVM: KeyflowerSpendModule + the test-only ERC-7579 account
// (OpenZeppelin Contracts 5.4 AccountERC7579, which needs solc >= 0.8.26 and
// MCOPY) + the real ERC-4337 EntryPoint v0.7.0 + mocks.
// Avalanche C-Chain (Fuji / mainnet) runs the Cancun opcodes since Etna (ACP-131).
// Output: contracts/out/wallet/<Contract>.json  { source, abi, bytecode }
import solc from "solc-cancun";
import { readFileSync, writeFileSync, mkdirSync, readdirSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) =>
  e.isDirectory() ? walk(join(d, e.name)) : e.name.endsWith(".sol") ? [join(d, e.name)] : []);
const files = [...walk(join(ROOT, "src", "wallet")), ...walk(join(ROOT, "test", "wallet"))];
const sources = Object.fromEntries(files.map((f) => [relative(ROOT, f), { content: readFileSync(f, "utf8") }]));

const input = {
  language: "Solidity",
  sources,
  settings: {
    evmVersion: "cancun",
    optimizer: { enabled: true, runs: 200 },
    viaIR: true,
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"] } },
  },
};
const resolve = (p) => (p.startsWith("@") ? join(ROOT, "node_modules", p) : join(ROOT, p));
const out = JSON.parse(solc.compile(JSON.stringify(input), {
  import: (p) => {
    try { return { contents: readFileSync(resolve(p), "utf8") }; } catch (e) { return { error: e.message }; }
  },
}));
let failed = false;
for (const e of out.errors ?? []) {
  if (e.severity === "error") failed = true;
  // Only surface our own warnings; vendored EntryPoint / OZ warnings are noise.
  if (e.severity === "error" || /^(src|test)\/wallet\//.test(e.sourceLocation?.file ?? "")) console.error(e.formattedMessage);
}
if (failed) process.exit(1);
mkdirSync(join(ROOT, "out", "wallet"), { recursive: true });
const keep = new Set(files.map((f) => relative(ROOT, f)));
for (const [file, contracts] of Object.entries(out.contracts)) {
  for (const [name, c] of Object.entries(contracts)) {
    if (!c.evm.bytecode.object) continue; // interfaces / abstract
    if (!keep.has(file) && !/EntryPoint\.sol$|SenderCreator\.sol$/.test(file)) continue;
    writeFileSync(join(ROOT, "out", "wallet", `${name}.json`), JSON.stringify({ source: file, abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` }, null, 2));
    console.log(`compiled ${name} (${c.evm.deployedBytecode.object.length / 2} bytes runtime) from ${file}`);
  }
}
