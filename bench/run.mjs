#!/usr/bin/env node
// KEYflower Efficacy & Benchmark Harness CLI (`npm run bench` / `npm run bench:quick`).
//
// Usage:
//   node bench/run.mjs [--quick] [--suite all|crypto|chaos|adversarial|workload]
//                      [--json] [--out <dir>] [--check]
//
// Zero external dependencies; zero node:crypto imports.

import "../src/guard.mjs";
import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { writeAtomic } from "../src/fs.mjs";
import {
  collectEnvInfo, nowNs, elapsedMs, formatScorecardMd, fmtMs,
} from "./stats.mjs";
import { runCryptoOverhead } from "./crypto-overhead.mjs";
import { runChaosRecovery } from "./chaos-recovery.mjs";
import { runAdversarialPolicy } from "./adversarial-policy.mjs";
import { runAgentWorkload } from "./agent-workload.mjs";

const VALID_SUITES = new Set(["all", "crypto", "chaos", "adversarial", "workload"]);

function parseArgs(argv) {
  const opts = {
    quick: false,
    suite: "all",
    json: false,
    outDir: null,
    check: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--quick") opts.quick = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--check") opts.check = true;
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "--suite") {
      opts.suite = argv[++i] || "";
    } else if (a === "--out" || a === "-o") {
      opts.outDir = argv[++i] || "";
    } else {
      throw new Error(`unknown flag: ${a}`);
    }
  }
  if (!VALID_SUITES.has(opts.suite)) {
    throw new Error(`invalid --suite "${opts.suite}" (expected: ${[...VALID_SUITES].join(", ")})`);
  }
  return opts;
}

function usage() {
  return [
    "KEYflower Efficacy & Benchmark Harness",
    "",
    "Usage:",
    "  node bench/run.mjs [options]",
    "",
    "Options:",
    "  --quick                 Run reduced iteration counts for fast verification",
    "  --suite <name>          One of: all, crypto, chaos, adversarial, workload (default: all)",
    "  --json                  Print full JSON report to stdout",
    "  --out, -o <dir>         Write scorecard.json and scorecard.md into <dir>",
    "  --check                 Exit non-zero if any efficacy assertion fails",
    "  -h, --help              Show this help",
  ].join("\n");
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(usage());
    return;
  }

  const log = opts.json ? (...a) => process.stderr.write(a.join(" ") + "\n") : console.log;
  const tAll = nowNs();
  const env = collectEnvInfo();
  const pillars = {};
  const allAssertions = [];

  const want = (name) => opts.suite === "all" || opts.suite === name;

  log(`KEYflower Efficacy Harness (${opts.quick ? "quick" : "full"} mode, suite=${opts.suite})`);
  log(`Node ${env.node}, OpenSSL ${env.openssl}, ${env.platform}${env.cnsaOnly ? " [CNSA-only]" : ""}\n`);

  if (want("crypto")) {
    log("Running Pillar 1: Crypto Primitive & MCP Transport Overhead...");
    const res = await runCryptoOverhead({ quick: opts.quick });
    pillars.crypto = res;
    allAssertions.push(...res.assertions);
  }

  if (want("chaos")) {
    log("Running Pillar 2: Network Chaos, Fault Recovery & Self-Healing...");
    const res = await runChaosRecovery({ quick: opts.quick });
    pillars.chaos = res;
    allAssertions.push(...res.assertions);
  }

  if (want("adversarial")) {
    log("Running Pillar 3: Adversarial & Policy Enforcement Scoreboard...");
    const res = await runAdversarialPolicy({ quick: opts.quick });
    pillars.adversarial = res;
    allAssertions.push(...res.assertions);
  }

  if (want("workload")) {
    log("Running Pillar 4: Multi-Agent Garden & Pollination Telemetry Workload...");
    const res = await runAgentWorkload({ quick: opts.quick });
    pillars.workload = res;
    allAssertions.push(...res.assertions);
  }

  const durationMs = elapsedMs(tAll);
  const passed = allAssertions.filter((a) => a.ok).length;
  const failed = allAssertions.length - passed;

  const report = {
    version: 1,
    mode: opts.quick ? "quick" : "full",
    suite: opts.suite,
    env,
    summary: {
      total: allAssertions.length,
      passed,
      failed,
      durationMs,
    },
    pillars,
    assertions: allAssertions,
  };

  const markdown = formatScorecardMd(report);

  if (opts.outDir) {
    const outPath = resolve(opts.outDir);
    mkdirSync(outPath, { recursive: true });
    writeAtomic(join(outPath, "scorecard.json"), JSON.stringify(report, null, 2) + "\n", 0o644);
    writeAtomic(join(outPath, "scorecard.md"), markdown + "\n", 0o644);
    log(`\nWrote scorecard.json and scorecard.md to ${outPath}`);
  }

  if (opts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    console.log("\n" + markdown);
    console.log("Assertions:");
    for (const a of allAssertions) {
      console.log(`  ${a.ok ? "✓" : "✗"} ${a.msg}`);
    }
    console.log(`\nSummary: ${passed}/${allAssertions.length} passed (${failed} failed) in ${fmtMs(durationMs)}`);
  }

  if (opts.check && failed > 0) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  process.stderr.write(`bench error: ${err?.stack || err?.message || err}\n`);
  process.exit(1);
});
