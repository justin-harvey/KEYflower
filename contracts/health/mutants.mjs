// KEYflower Agent Wallet M7: deliberately broken KeyflowerSpendModule builds.
//
// A green fuzz run only means something if the invariants can go red. Each
// mutant below is one realistic bug, applied as a source edit to the real
// module and compiled with the same solc settings as scripts/compile-wallet.mjs.
// The harness runs the fuzz engine against every mutant and expects at least
// one invariant to fire ("killed"). A mutant that survives is a blind spot in
// the harness, reported as such (never as a pass).
import solc from "solc-cancun";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const CONTRACTS = dirname(dirname(fileURLToPath(import.meta.url)));
const SRC = "src/wallet/KeyflowerSpendModule.sol";
const OUT = join(CONTRACTS, "out", "wallet-mutants");

const edit = (from, to, { all = false } = {}) => (src) => {
  const n = src.split(from).length - 1;
  if (n === 0 || (!all && n !== 1)) throw new Error(`mutant anchor matched ${n} times: ${from.slice(0, 60)}`);
  return all ? src.split(from).join(to) : src.replace(from, to);
};
const chain = (...fns) => (src) => fns.reduce((s, f) => f(s), src);

// `expect` names the invariants that should catch it (any one is a kill).
export const MUTANTS = Object.freeze([
  {
    id: "no-budget-charge",
    bug: "executed spends are never charged to the window budget",
    expect: ["BUDGET_CAP", "STATE_RECONCILE", "VERDICT_ORACLE"],
    apply: edit("        b.spent += amount;\n", "        // b.spent += amount;  (mutant)\n"),
  },
  {
    id: "window-never-resets",
    bug: "the spent counter is never reset when a new window starts",
    expect: ["STATE_RECONCILE", "VERDICT_ORACLE"],
    apply: edit("            b.windowIndex = idx;\n            b.spent = 0;\n", "            b.windowIndex = idx;\n"),
  },
  {
    id: "pause-ignored",
    bug: "the account pause flag is not enforced",
    expect: ["VERDICT_ORACLE", "NO_DEAD_EXECUTION"],
    apply: edit("        if (paused[account]) v |= V_ACCOUNT_PAUSED;\n", ""),
  },
  {
    id: "nonce-not-advanced",
    bug: "an accepted intent does not consume its nonce (replayable)",
    expect: ["NONCE_MONOTONIC", "VERDICT_ORACLE"],
    apply: edit("        s.nonce = it.nonce + 1;\n", "        s.nonce = it.nonce;\n"),
  },
  {
    id: "revocation-ignored-on-approved",
    bug: "executeApproved skips the liveness check (suspend / revoke / pause / replaced session)",
    expect: ["NO_DEAD_EXECUTION", "VERDICT_ORACLE"],
    apply: edit("        uint256 v = _liveMask(s, account);\n        if (s.serial != p.serial) v |= V_NO_SESSION;\n", "        uint256 v = 0;\n"),
  },
  {
    id: "budgets-not-account-scoped",
    bug: "budgets are keyed by session serial only, not by account (cross-account bleed)",
    expect: ["ACCOUNT_ISOLATION", "STATE_RECONCILE", "VERDICT_ORACLE"],
    apply: chain(
      edit("_budgets[_key(serial, a.asset)][account]", "_budgets[_key(serial, a.asset)][address(0)]"),
      edit("_budgets[_key(serial, c.target)][account]", "_budgets[_key(serial, c.target)][address(0)]"),
      edit("_budgets[_key(_sessions[agent][account].serial, asset)][account]", "_budgets[_key(_sessions[agent][account].serial, asset)][address(0)]"),
      edit("_budgets[_key(s.serial, it.asset)][it.account]", "_budgets[_key(s.serial, it.asset)][address(0)]"),
      edit("_budgets[_key(serial, it.asset)][account]", "_budgets[_key(serial, it.asset)][address(0)]"),
      edit("_budgets[_key(serial, asset)][account]", "_budgets[_key(serial, asset)][address(0)]"),
    ),
  },
  {
    id: "owner-sig-unchecked",
    bug: "decideProposalBySig accepts any signature (anyone can approve)",
    expect: ["ACCOUNT_ISOLATION", "PROPOSAL_FSM"],
    apply: edit("        if (!ok) revert BadOwnerSignature();\n        _decide(account", "        ok;\n        _decide(account"),
  },
  {
    id: "gas-allowance-not-debited",
    bug: "validateUserOp checks the gas allowance but never debits it (unbounded agent gas)",
    expect: ["GAS_BOUND", "VERDICT_ORACLE"],
    apply: edit("        s.gasAllowance = uint128(left - cost);\n", ""),
  },
  {
    id: "validity-window-dropped",
    bug: "validateUserOp returns no validAfter (a too-far deadline reverts in execution, paid by the account)",
    expect: ["VERDICT_ORACLE"],
    apply: edit("        return (validUntil << 160) | (validAfter << 208); // sigFailed = 0\n", "        validAfter;\n        return validUntil << 160;\n"),
  },
  {
    id: "per-tx-cap-off-by-one",
    bug: "per-tx cap compares with >= perTx + 1 (allows perTx + 1)",
    expect: ["BUDGET_CAP", "VERDICT_ORACLE"],
    apply: edit("            else if (it.amount > b.perTx) v |= V_OVER_PER_TX;", "            else if (it.amount > b.perTx + 1) v |= V_OVER_PER_TX;"),
  },
]);

export function mutantSource(m) {
  return m.apply(readFileSync(join(CONTRACTS, SRC), "utf8"));
}

// Compile one mutant (cached by source hash). Returns { abi, bytecode, cached }.
export function compileMutant(m) {
  const src = mutantSource(m);
  const hash = createHash("sha256").update(src).digest("hex").slice(0, 16);
  const file = join(OUT, `${m.id}.${hash}.json`);
  if (existsSync(file)) return { ...JSON.parse(readFileSync(file, "utf8")), cached: true };
  const input = {
    language: "Solidity",
    sources: { [SRC]: { content: src } },
    settings: {
      evmVersion: "cancun", optimizer: { enabled: true, runs: 200 }, viaIR: true,
      outputSelection: { [SRC]: { KeyflowerSpendModule: ["abi", "evm.bytecode.object"] } },
    },
  };
  const resolve = (p) => (p.startsWith("@") ? join(CONTRACTS, "node_modules", p) : join(CONTRACTS, p));
  const out = JSON.parse(solc.compile(JSON.stringify(input), {
    import: (p) => { try { return { contents: readFileSync(resolve(p), "utf8") }; } catch (e) { return { error: e.message }; } },
  }));
  const errs = (out.errors ?? []).filter((e) => e.severity === "error");
  if (errs.length) throw new Error(`mutant ${m.id} does not compile: ${errs.map((e) => e.formattedMessage).join("\n")}`);
  const c = out.contracts[SRC].KeyflowerSpendModule;
  const art = { mutant: m.id, sourceHash: hash, abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` };
  mkdirSync(OUT, { recursive: true });
  writeFileSync(file, JSON.stringify(art));
  return { ...art, cached: false };
}
