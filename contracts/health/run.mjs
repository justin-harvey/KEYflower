#!/usr/bin/env node
// KEYflower Agent Wallet health harness (`cd contracts && npm run health`).
//
// One command answers "is the network performing as designed, or is a link
// broken?", and keeps the answer over time:
//   1. local link probes: the shipped desk / tunnel / relayer / owner code
//      against a fresh in-process chain, should-pass + should-refuse per link
//   2. M7 stateful fuzz: invariants on KeyflowerSpendModule (fresh seeds every
//      run, so coverage grows over time; each seed replayable)
//   3. detector self-test (--mutants): the fuzz must catch deliberate bugs
//   4. live probes (--manifest): read-only checks of a deployed pilot
// Results go to --out (default contracts/health/out): latest.json / .md,
// history.jsonl (append-only) and dashboard.html.
//
// usage: node health/run.mjs [--quick | --full] [--no-local] [--no-fuzz] [--mutants]
//          [--seed S]... [--seeds N] [--steps N] [--plant MUTANT_ID]
//          [--manifest fuji-wallet.json [--policy policy.json] [--outbox DIR] [--rpc URL]]
//          [--out DIR] [--label TEXT] [--check] [--json]
import { readFileSync, existsSync, mkdirSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const CONTRACTS = dirname(dirname(fileURLToPath(import.meta.url)));
const FUJI_DEFAULT_RPC = "https://api.avax-test.network/ext/bc/C/rpc";

function parse(argv) {
  const o = { local: true, fuzz: true, mutants: false, plant: null, seeds: [], nSeeds: 2, steps: 150, manifest: null, policy: null, outbox: null, rpc: null, out: join(CONTRACTS, "health", "out"), label: null, check: false, json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], v = () => argv[++i];
    if (a === "--quick") { o.nSeeds = 1; o.steps = 60; }
    else if (a === "--full") { o.nSeeds = 4; o.steps = 300; o.mutants = true; }
    else if (a === "--no-local") o.local = false;
    else if (a === "--no-fuzz") o.fuzz = false;
    else if (a === "--mutants") o.mutants = true;
    else if (a === "--plant") o.plant = v();
    else if (a === "--seed") o.seeds.push(v());
    else if (a === "--seeds") o.nSeeds = Number(v());
    else if (a === "--steps") o.steps = Number(v());
    else if (a === "--manifest") o.manifest = resolve(v());
    else if (a === "--policy") o.policy = resolve(v());
    else if (a === "--outbox") o.outbox = resolve(v());
    else if (a === "--rpc") o.rpc = v();
    else if (a === "--out") o.out = resolve(v());
    else if (a === "--label") o.label = v();
    else if (a === "--check") o.check = true;
    else if (a === "--json") o.json = true;
    else if (a === "-h" || a === "--help") { console.log(readFileSync(fileURLToPath(import.meta.url), "utf8").split("\n").filter((l) => l.startsWith("//")).slice(0, 19).map((l) => l.slice(3)).join("\n")); process.exit(0); }
    else throw new Error(`unknown flag ${a}`);
  }
  return o;
}

const o = parse(process.argv.slice(2));
// --plant: fuzz a deliberately broken module, to see that a real run goes red
// and that whoever should hear about it does. The scorecard says so everywhere.
if (o.plant) { o.fuzz = true; o.label = `TEST, planted bug: ${o.plant}`; }
const say = o.json ? () => {} : (...a) => console.log(...a);
const startedAt = new Date().toISOString();
const git = (() => {
  const sha = spawnSync("git", ["rev-parse", "HEAD"], { cwd: CONTRACTS, encoding: "utf8" }).stdout?.trim() || null;
  const dirty = (spawnSync("git", ["status", "--porcelain", "--", ".", "../agent"], { cwd: CONTRACTS, encoding: "utf8" }).stdout ?? "").trim().length > 0;
  return { sha, dirty };
})();

const { buildScorecard, summarizeFuzz, summarizeMutants, writeOutputs, scorecardMarkdown } = await import("./report.mjs");

let provider = null, hre = null;
if (o.local || o.fuzz || o.mutants) {
  process.chdir(CONTRACTS);
  process.env.HARDHAT_NETWORK = "hardhat";
  process.env.HARDHAT_DISABLE_TELEMETRY_PROMPT = "true";
  if (!existsSync(join(CONTRACTS, "out", "wallet", "KeyflowerSpendModule.json"))) {
    say("compiling the wallet stack (scripts/compile-wallet.mjs)…");
    const c = spawnSync(process.execPath, [join(CONTRACTS, "scripts", "compile-wallet.mjs")], { stdio: o.json ? "ignore" : "inherit" });
    if (c.status !== 0) throw new Error("compile-wallet failed");
  }
  const { ethers } = await import("ethers");
  hre = (await import("hardhat")).default;
  provider = new ethers.BrowserProvider(hre.network.provider, undefined, { cacheTimeout: -1 });
}

// 1. local links
let local = [];
if (o.local) {
  say("▶ local link probes");
  const { probeLocalLinks } = await import("./links-local.mjs");
  local = await probeLocalLinks({ provider, request: (a) => hre.network.provider.request(a) });
  for (const l of local) say(`  ${l.status.padEnd(8)} ${l.id.padEnd(18)} ${String(l.ms).padStart(5)} ms  ${l.label}`);
}

// 2. fuzz
const fuzzRuns = [];
if (o.fuzz) {
  const { runWalletFuzz } = await import("./wallet-fuzz.mjs");
  let moduleArtifact = null;
  if (o.plant) {
    const { MUTANTS, compileMutant } = await import("./mutants.mjs");
    const m = MUTANTS.find((x) => x.id === o.plant);
    if (!m) throw new Error(`unknown planted bug "${o.plant}" (one of ${MUTANTS.map((x) => x.id).join(", ")})`);
    say(`▶ TEST: the fuzz runs against a planted bug: ${m.bug}`);
    moduleArtifact = compileMutant(m);
  }
  const stamp = startedAt.replace(/[-:]/g, "").slice(0, 15);
  const seeds = o.seeds.length ? o.seeds : Array.from({ length: o.nSeeds }, (_, i) => `h${stamp}-${i}`);
  for (const seed of seeds) {
    say(`▶ fuzz seed ${seed} (${o.steps} steps)`);
    const r = await runWalletFuzz({ provider, seed, steps: o.steps, moduleArtifact });
    fuzzRuns.push(r);
    say(`  ${r.passed ? "pass" : "FAIL"}  ${r.coverage.txs} txs, ${r.coverage.verdictBitsSeen.length}/${r.coverage.verdictBitsTotal} verdict bits, ${(r.ms / 1000).toFixed(1)} s${r.failures[0] ? `  first: [${r.failures[0].invariant}] ${r.failures[0].detail}` : ""}`);
  }
}

// 3. mutants
const mutantResults = [];
if (o.mutants) {
  const { MUTANTS, huntMutant } = await import("./mutants.mjs");
  const { runWalletFuzz } = await import("./wallet-fuzz.mjs");
  for (const m of MUTANTS) {
    const r = await huntMutant(m, { provider, runWalletFuzz });
    mutantResults.push({ id: m.id, bug: m.bug, killed: r.killed, firedBy: r.firedBy, atStep: r.atStep, seed: r.seed, evidence: r.evidence, expected: m.expect });
    say(`  mutant ${m.id.padEnd(32)} ${r.killed ? `killed at step ${r.atStep} (seed ${r.seedsTried}/3) by ${r.firedBy.join(",")}` : "SURVIVED 3 seeds (blind spot)"}`);
  }
}

// 4. live
let live = [], liveFacts = {};
if (o.manifest) {
  say(`▶ live probes (${o.manifest})`);
  const { probeLiveLinks } = await import("./links-live.mjs");
  const manifest = JSON.parse(readFileSync(o.manifest, "utf8"));
  const policy = o.policy ? JSON.parse(readFileSync(o.policy, "utf8")) : null;
  const stateDir = join(o.out, "state");
  mkdirSync(stateDir, { recursive: true });
  const r = await probeLiveLinks({ manifest, policy, outbox: o.outbox, rpc: o.rpc ?? (manifest.network === "fuji" ? FUJI_DEFAULT_RPC : null), stateDir });
  live = r.links; liveFacts = r.facts;
  for (const l of live) say(`  ${l.status.padEnd(8)} ${l.id.padEnd(18)} ${String(l.ms).padStart(5)} ms  ${l.label}${l.skipped ? ` (${l.skipped})` : ""}`);
} else {
  const { LIVE_LINKS } = await import("./links.mjs");
  live = LIVE_LINKS.map((l) => ({ ...l, status: "skipped", ms: 0, checks: [], metrics: {}, skipped: "no --manifest" }));
}

const sc = buildScorecard({
  startedAt, git, env: { node: process.versions.node, openssl: process.versions.openssl }, label: o.label,
  local, live, liveFacts, fuzz: summarizeFuzz(fuzzRuns), mutants: summarizeMutants(mutantResults),
});
writeOutputs(o.out, sc);
if (o.json) console.log(JSON.stringify(sc, (_, v) => (typeof v === "bigint" ? v.toString() : v), 2));
else {
  say(`\n${scorecardMarkdown(sc).split("\n").slice(0, 9).join("\n")}`);
  say(`dashboard: ${join(o.out, "dashboard.html")}`);
}
process.exit(o.check && (sc.overall === "down" || sc.overall === "unsafe") ? 1 : 0);
