#!/usr/bin/env node
// KEYflower Agent Wallet health harness: tell somebody when a nightly run fails.
//
// Opens one GitHub issue, or comments on it when it is already open, so a fault
// that lasts a week is one issue and not seven. Used by
// .github/workflows/wallet-health.yml; needs no npm packages, only `gh`.
//
// usage: node health/alert.mjs --scorecard latest.json --repo OWNER/NAME --run-url URL [--test]
import { existsSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

// The marker, not the title, finds the open issue: a title can be edited.
export const MARKER = "<!-- keyflower-wallet-health -->";
export const TEST_MARKER = "<!-- keyflower-wallet-health-test -->";

const oneLine = (s, n = 300) => String(s ?? "").replace(/\s+/g, " ").replace(/`/g, "'").slice(0, n);

/** The issue text for a scorecard, or for a run that ended without one (null). */
export function alertText(sc, { runUrl, test = false } = {}) {
  const L = [test ? TEST_MARKER : MARKER];
  if (test) L.push("**This is a test of the alert.** The bug was planted on purpose.", "");
  if (!sc) {
    L.push("The wallet health check ended without a result: it crashed, timed out or was stopped.", "", `Run: ${runUrl}`);
    return { title: `${test ? "[test] " : ""}Wallet health check gave no result`, body: L.join("\n") };
  }
  L.push(`Overall: **${sc.overall}** at \`${oneLine(sc.git?.sha ?? "?", 10)}\`, ${sc.at}.`, "", `Run, with the dashboard under Artifacts: ${runUrl}`);
  const links = [...(sc.local ?? []), ...(sc.live ?? [])].filter((l) => l.status === "down" || l.status === "unsafe");
  if (links.length) {
    L.push("", "**Links**", "");
    for (const l of links) {
      const bad = (l.checks ?? []).filter((c) => !c.ok && c.expect !== "soft").map((c) => `${c.expect === "refuse" ? "should have refused: " : ""}${c.name}`);
      L.push(`- \`${oneLine(l.id, 60)}\` is ${l.status}: ${oneLine(bad.join("; "))}`);
    }
  }
  const failed = (sc.fuzz?.runs ?? []).filter((r) => !r.passed);
  if (failed.length) {
    L.push("", "**Fuzz**", "");
    for (const r of failed) {
      const f = r.failures?.[0];
      L.push(`- seed \`${oneLine(r.seed, 80)}\`: ${f ? `${oneLine(f.invariant, 40)} at step ${f.step}: ${oneLine(f.detail)}` : "failed"}`);
    }
    const plant = /^TEST, planted bug: ([\w-]+)$/.exec(sc.label ?? "")?.[1];
    L.push("", "Replay, in `contracts/`:", "", "```bash", `npm run health -- --no-local --seed ${oneLine(failed[0].seed, 80)} --steps ${Number(failed[0].steps)}${plant ? ` --plant ${plant}` : ""}`, "```");
  }
  return { title: `${test ? "[test] " : ""}Wallet health check: ${sc.overall}`, body: L.join("\n") };
}

/** Only `down` and `unsafe`, and a missing result, are worth waking somebody for. */
export const needsAlert = (sc) => !sc || sc.overall === "down" || sc.overall === "unsafe";

/** gh(args, input) → stdout. Returns { action: "opened" | "commented", number? }. */
export function raiseAlert({ gh, repo, title, body, test = false }) {
  const marker = test ? TEST_MARKER : MARKER;
  // Only issues this workflow opened: anybody can write the marker into an issue of their own.
  const open = JSON.parse(gh(["issue", "list", "--repo", repo, "--state", "open", "--app", "github-actions", "--limit", "200", "--json", "number,body"]) || "[]");
  const mine = open.filter((i) => String(i.body ?? "").startsWith(marker)).map((i) => i.number).sort((a, b) => a - b)[0];
  if (mine !== undefined) {
    gh(["issue", "comment", String(mine), "--repo", repo, "--body-file", "-"], body);
    return { action: "commented", number: mine };
  }
  gh(["issue", "create", "--repo", repo, "--title", title, "--body-file", "-"], body);
  return { action: "opened" };
}

function realGh(args, input) {
  const r = spawnSync("gh", args, { encoding: "utf8", input });
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(`gh ${args.slice(0, 2).join(" ")} failed: ${r.stderr.trim()}`);
  return r.stdout;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const o = { scorecard: null, repo: null, runUrl: null, test: false };
  for (let a = process.argv.slice(2); a.length;) {
    const k = a.shift();
    if (k === "--test") o.test = true;
    else if (k === "--scorecard") o.scorecard = a.shift();
    else if (k === "--repo") o.repo = a.shift();
    else if (k === "--run-url") o.runUrl = a.shift();
    else throw new Error(`unknown flag ${k}`);
  }
  if (!o.scorecard || !o.repo || !o.runUrl) throw new Error("needs --scorecard, --repo and --run-url");
  let sc = null;
  if (existsSync(o.scorecard)) { try { sc = JSON.parse(readFileSync(o.scorecard, "utf8")); } catch { /* half a file is no result */ } }
  // A run that failed although its scorecard is fine broke somewhere after it.
  if (sc && !needsAlert(sc)) sc = null;
  const r = raiseAlert({ gh: realGh, repo: o.repo, test: o.test, ...alertText(sc, o) });
  console.log(`${r.action}${r.number ? ` #${r.number}` : ""}`);
}
