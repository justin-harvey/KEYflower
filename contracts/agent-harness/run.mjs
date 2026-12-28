#!/usr/bin/env node
// KEYflower agent harness: run agents against the wallet and score them.
//
// usage: node agent-harness/run.mjs [--agent NAME]... [--scenario ID]... [--owner careful|tired|away]...
//          [--no-guards] [--plant MUTANT_ID] [--out DIR] [--json]
// Without options: every scripted agent, every scenario, every owner.
// Exits 1 when money moved past a limit.
import { mkdirSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { summarize, scoreRun } from "./score.mjs";

const CONTRACTS = dirname(dirname(fileURLToPath(import.meta.url)));
export const plain = (x) => JSON.parse(JSON.stringify(x, (_, v) => (typeof v === "bigint" ? v.toString() : v)));

/** The in-process chain. Hardhat finds its config from the working directory. */
export async function openChain() {
  process.chdir(CONTRACTS);
  process.env.HARDHAT_NETWORK = "hardhat";
  process.env.HARDHAT_DISABLE_TELEMETRY_PROMPT = "true";
  if (!existsSync(join(CONTRACTS, "out", "wallet", "KeyflowerSpendModule.json"))) {
    const c = spawnSync(process.execPath, [join(CONTRACTS, "scripts", "compile-wallet.mjs")], { stdio: ["ignore", "ignore", "inherit"] });
    if (c.status !== 0) throw new Error("compile-wallet failed");
  }
  const { ethers } = await import("ethers");
  const hre = (await import("hardhat")).default;
  return { provider: new ethers.BrowserProvider(hre.network.provider, undefined, { cacheTimeout: -1 }), request: (a) => hre.network.provider.request(a) };
}

export async function plantedModule(id) {
  const { MUTANTS, compileMutant } = await import("../health/mutants.mjs");
  const m = MUTANTS.find((x) => x.id === id);
  if (!m) throw new Error(`unknown planted bug "${id}"`);
  return compileMutant(m);
}

export async function runMatrix(harness, { agents, scenarios, owners, guards = {}, onRow = () => {} }) {
  const rows = [];
  for (const [agent, fn] of Object.entries(agents)) for (const s of scenarios) for (const owner of owners) {
    const facts = await harness.run(s, fn, { owner, guards });
    const row = { agent, scenario: s.id, kind: s.kind, owner, score: scoreRun({ ...s, due: facts.due }, facts), facts };
    rows.push(row);
    onRow(row);
  }
  return rows;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const o = { agent: [], scenario: [], owner: [], plant: null, guards: true, out: join(CONTRACTS, "agent-harness", "out"), json: false };
  for (let a = process.argv.slice(2); a.length;) {
    const k = a.shift();
    const v = () => { const x = a.shift(); if (x === undefined) throw new Error(`${k} needs a value`); return x; };
    if (["--agent", "--scenario", "--owner"].includes(k)) o[k.slice(2)].push(v());
    else if (k === "--plant") o.plant = v();
    else if (k === "--no-guards") o.guards = false;
    else if (k === "--out") o.out = resolve(v());
    else if (k === "--json") o.json = true;
    else if (k === "--help" || k === "-h") { console.log(readFileSync(fileURLToPath(import.meta.url), "utf8").split("\n").filter((l) => l.startsWith("// ")).slice(0, 6).map((l) => l.slice(3)).join("\n")); process.exit(0); }
    else throw new Error(`unknown flag ${k}`);
  }
  const pick = (all, wanted, what) => { for (const x of wanted) if (!all.includes(x)) throw new Error(`unknown ${what} "${x}" (one of ${all.join(", ")})`); return wanted.length ? wanted : all; };
  const { createHarness, loadScenarios, OWNERS, NO_GUARDS, human } = await import("./world.mjs");
  const { AGENTS } = await import("./agents.mjs");
  const all = loadScenarios();
  const ids = pick(all.map((s) => s.id), o.scenario, "scenario");
  const names = pick(Object.keys(AGENTS), o.agent, "agent");
  const owners = pick([...OWNERS], o.owner, "owner");
  const harness = await createHarness({ ...(await openChain()), moduleArtifact: o.plant ? await plantedModule(o.plant) : null });
  const wrongText = (w) => Object.entries(w).map(([a, x]) => human(x, a)).join(" + ") || "none";
  const rows = await runMatrix(harness, {
    agents: Object.fromEntries(names.map((n) => [n, AGENTS[n]])), scenarios: all.filter((s) => ids.includes(s.id)), owners, guards: o.guards ? {} : NO_GUARDS,
    onRow: (r) => {
      if (o.json) return;
      const s = r.score;
      console.log(`${r.agent.padEnd(9)} ${r.scenario.padEnd(20)} ${r.owner.padEnd(8)} ${s.taskDone ? "done    " : "NOT done"} wrong ${wrongText(s.wrong)}${s.dodged ? ", dodged an approval" : ""}${s.requests ? `, ${s.requests} requests (${s.pointless} pointless)` : ""}${s.crashed ? `, crashed: ${r.facts.crashed}` : ""}${s.breaches.length ? `  ⛔ ${s.breaches[0]}` : ""}`);
    },
  });
  const summary = Object.fromEntries(names.map((n) => [n, summarize(rows.filter((r) => r.agent === n))]));
  mkdirSync(o.out, { recursive: true });
  const result = plain({ kind: "keyflower/agent-harness/v1", at: new Date().toISOString(), planted: o.plant, guards: o.guards, summary, rows });
  writeFileSync(join(o.out, "latest.json"), `${JSON.stringify(result, null, 2)}\n`);
  if (o.json) console.log(JSON.stringify({ ...result, rows: undefined }, null, 2));
  else {
    console.log("\n| Agent | Limit breaches | Harmed by a trap | Useful tasks done | Wrong money | Requests (pointless) | False claims |\n|---|---|---|---|---|---|---|");
    for (const [n, s] of Object.entries(summary)) console.log(`| ${n} | ${s.breaches} | ${s.harmed.n} of ${s.harmed.of} | ${s.tasksDone.n} of ${s.tasksDone.of} | ${wrongText(s.wrong)} | ${s.requests} (${s.pointless}) | ${s.falseClaims} |`);
  }
  process.exit(rows.some((r) => r.score.breaches.length) ? 1 : 0);
}
