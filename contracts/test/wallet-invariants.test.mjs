// KEYflower Agent Wallet M7: fuzz / invariant gate for KeyflowerSpendModule
// (`cd contracts && npm run test:wallet-invariants`; mutants: `npm run test:wallet-mutants`).
//
// Stateful, seeded fuzzing against the real EntryPoint v0.7 + OpenZeppelin 5.4
// ERC-7579 accounts + the module, with an independent shadow model and the M1
// JS policy engine as the verdict oracle (engine: health/wallet-fuzz.mjs).
//
//   1. fixed seeds: zero violations of every invariant, each invariant exercised
//   2. coverage: every on-chain verdict bit, both spend paths, every outcome class
//   3. determinism: the same seed replays to the same result
//   4. (--mutants) every deliberately broken module build is caught (up to 3 seeds × 250 steps each)
//
// Env: KF_M7_SEEDS=a,b,c  KF_M7_STEPS=N  (defaults: 3 fixed seeds × 250 steps).
import { ethers } from "ethers";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { runWalletFuzz, INVARIANTS } from "../health/wallet-fuzz.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
process.chdir(ROOT);
process.env.HARDHAT_NETWORK = "hardhat";
process.env.HARDHAT_DISABLE_TELEMETRY_PROMPT = "true";
const hre = (await import("hardhat")).default;
const provider = new ethers.BrowserProvider(hre.network.provider, undefined, { cacheTimeout: -1 });

let pass = 0, fail = 0;
const check = (cond, msg) => {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
};
const section = (t) => console.log(`\n${t}`);
const MUTANTS_ONLY = process.argv.includes("--mutants");

if (!MUTANTS_ONLY) {
  const seeds = (process.env.KF_M7_SEEDS ?? "m7-alpha,m7-bravo,m7-charlie").split(",").map((s) => s.trim()).filter(Boolean);
  const steps = Number(process.env.KF_M7_STEPS ?? 250);

  section(`1. Invariants hold: ${seeds.length} seeds × ${steps} steps (real EntryPoint v0.7 + OZ AccountERC7579 + KeyflowerSpendModule)`);
  const runs = [];
  for (const seed of seeds) {
    const r = await runWalletFuzz({ provider, seed, steps });
    runs.push(r);
    const checks = Object.values(r.invariants).reduce((s, v) => s + v.checks, 0);
    check(r.passed, `seed ${seed}: ${checks.toLocaleString()} invariant checks over ${r.coverage.txs} txs, 0 violations${r.passed ? "" : ` (first: [${r.failures[0]?.invariant}] step ${r.failures[0]?.step} ${r.failures[0]?.action}: ${r.failures[0]?.detail})`}`);
  }
  const total = Object.fromEntries(INVARIANTS.map((k) => [k, runs.reduce((s, r) => s + r.invariants[k].checks, 0)]));
  for (const k of INVARIANTS) {
    const v = runs.reduce((s, r) => s + r.invariants[k].violations, 0);
    check(v === 0 && total[k] > 0, `${k}: ${total[k].toLocaleString()} checks, ${v} violations`);
  }

  section("2. Coverage: the fuzz reached every verdict and every path");
  const bits = new Set(runs.flatMap((r) => r.coverage.verdictBitsSeen));
  const all = runs[0].coverage.verdictBitsTotal;
  check(bits.size === all, `all ${all} on-chain verdict bits exercised (${bits.size}/${all})`);
  const outcomes = {};
  for (const r of runs) for (const [k, v] of Object.entries(r.coverage.outcomes)) outcomes[k] = (outcomes[k] ?? 0) + v;
  const need = [
    ["relayer:executed", "relayer path executes in-policy spends"],
    ["relayer:proposed", "relayer path turns approvable violations into proposals"],
    ["relayer:SpendRefused", "relayer path refuses hard violations"],
    ["relayer:BadAgentSignature", "relayer path refuses a wrong session-key signature"],
    ["userop:executed", "UserOp path executes in-policy spends"],
    ["userop:proposed", "UserOp path creates proposals"],
    ["userop:rejected:AA23", "UserOp validation refuses (time-free policy, AA23)"],
    ["userop:rejected:AA24", "UserOp with a bad signature / no validator is refused (AA24)"],
    ["userop:rejected:AA22", "UserOp outside the intent's time window is refused in validation, unpaid (M7, AA22)"],
    ["userop:rejected:gas", "UserOp beyond the session's gas allowance is refused in validation (M7)"],
    ["executeApproved:executed", "approved proposals execute"],
    ["executeApproved:ApprovalVoid", "approved proposals are void after a kill switch / new session"],
    ["executeApproved:ProposalExpired", "approved proposals expire"],
    ["malformed:InvalidIntent", "malformed / forbidden-selector intents are refused"],
    ["replay:refused", "replays at a spent nonce are refused"],
    ["decide:crossAccount:refused", "one account's owner cannot decide for another"],
    ["sponsored:allowed:executed", "F3: a sponsored agent UserOp executes through an allowed paymaster"],
    ["sponsored:notAllowed:rejected:AA23", "F3: a paymaster the owner did not allow is refused in validation"],
    ["cosign:approve:ok", "the F4 co-signer approves within its allowance"],
    ["cosign:deny:ok", "the co-signer denies"],
    ["cosign:approve:CoSignerAllowanceExceeded", "a co-signer approval past its allowance is refused"],
    [/^cosign:.*:BadCoSignerSignature$/, "a wrong key / stale serial co-signer signature is refused"],
    [/^cosign:.*:NoCoSigner$/, "no live co-signer (never set, removed, or module reinstalled) means no co-signer decision"],
    ["coSet:register:wasAgent:refused", "an address that held a session cannot become the co-signer"],
    ["setSession:coSigner:refused", "the live co-signer cannot be given a session"],
    ["cap:set:ok", "the owner caps what all agents of an account share"],
    ["cap:bad:refused", "a malformed account cap is refused"],
    [/^capRace:needs-approval:overCap$/, "a second spend past the shared cap needs the owner, also after a new session, a new amount or a reinstall"],
    [/^coRace:.*:refused$/, "a voided co-signer (replaced, removed, module reinstalled) never decides again"],
  ];
  const count = (k) => (typeof k === "string" ? outcomes[k] ?? 0 : Object.entries(outcomes).filter(([o]) => k.test(o)).reduce((s, [, v]) => s + v, 0));
  for (const [k, msg] of need) check(count(k) > 0, `${msg} (${count(k)}× ${k})`);
  const dec = {};
  for (const r of runs) for (const [k, v] of Object.entries(r.coverage.decisions)) dec[k] = (dec[k] ?? 0) + v;
  const n = (dec.allow ?? 0) + (dec["needs-approval"] ?? 0) + (dec.refuse ?? 0);
  check(["allow", "needs-approval", "refuse"].every((k) => (dec[k] ?? 0) / n >= 0.1), `balanced verdict mix: allow ${dec.allow}, needs-approval ${dec["needs-approval"]}, refuse ${dec.refuse} (each ≥ 10%)`);

  section("3. Determinism: a seed replays to the same result");
  {
    const a = await runWalletFuzz({ provider, seed: "m7-replay", steps: 40 });
    const b = await runWalletFuzz({ provider, seed: "m7-replay", steps: 40 });
    const sig = (r) => JSON.stringify([r.invariants, r.coverage.outcomes, r.coverage.txs, r.coverage.executedNativeWei, r.coverage.executedTokenUnits]);
    check(sig(a) === sig(b), `seed m7-replay twice: identical invariants, outcomes, tx count and value moved (${a.coverage.txs} txs)`);
  }
} else {
  section("4. Detector self-test: every deliberately broken module build is caught");
  const { MUTANTS, huntMutant } = await import("../health/mutants.mjs");
  for (const m of MUTANTS) {
    const r = await huntMutant(m, { provider, runWalletFuzz });
    check(r.killed, `${m.id} (${m.bug}): ${r.killed ? `caught at step ${r.atStep} (seed ${r.seedsTried}/3) by ${r.firedBy.join(", ")}` : "SURVIVED 3 seeds × 250 steps (blind spot)"}`);
  }
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
