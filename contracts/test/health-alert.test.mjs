// KEYflower Agent Wallet: the nightly health check's alert
// (`cd contracts && npm run test:health-alert`). No chain and no network: `gh`
// is a stand-in that keeps its issues in memory.
import { alertText, needsAlert, raiseAlert, MARKER } from "../health/alert.mjs";

let pass = 0, fail = 0;
const check = (cond, msg) => { console.log(`  ${cond ? "✓" : "✗"} ${msg}`); if (cond) pass++; else fail++; };

const runUrl = "https://example.invalid/run/1";
const red = {
  overall: "unsafe", at: "2026-12-28T04:17:00Z", git: { sha: "0123456789abcdef" }, label: null, live: [],
  local: [
    { id: "kill-switch", status: "unsafe", checks: [{ name: "after suspend, the desk refuses", expect: "refuse", ok: false }] },
    { id: "tunnel", status: "ok", checks: [{ name: "handshake", expect: "pass", ok: true }] },
  ],
  fuzz: { runs: [
    { seed: "h1-0", steps: 300, passed: true, failures: [] },
    { seed: "h1-1", steps: 300, passed: false, failures: [{ invariant: "BUDGET_CAP", step: 41, detail: "spent `4` of 3\n@everyone" }] },
  ] },
};
const green = { ...red, overall: "ok", local: [], fuzz: { runs: [] } };

function fakeGh(issues = []) {
  const calls = [];
  const gh = (args, input) => {
    calls.push(args);
    const at = (f) => args[args.indexOf(f) + 1];
    if (args[1] === "list") return JSON.stringify(issues.filter((i) => i.open && i.author === `app/${at("--app")}`).map(({ number, body }) => ({ number, body })));
    if (args[1] === "create") issues.push({ number: issues.length + 1, open: true, author: "app/github-actions", title: at("--title"), body: input, comments: [] });
    if (args[1] === "comment") issues.find((i) => String(i.number) === args[2]).comments.push(input);
    return "";
  };
  return { gh, issues, calls };
}

console.log("\n1. What it says");
{
  const { title, body } = alertText(red, { runUrl });
  check(title === "Wallet health check: unsafe", "the title carries the status");
  check(body.includes("h1-1") && !body.includes("h1-0") && body.includes("BUDGET_CAP"), "it names the failing seed and what it broke, not the good one");
  check(body.includes("--seed h1-1 --steps 300"), "it gives the command that replays it");
  check(body.includes("should have refused: after suspend") && !body.includes("`tunnel`"), "it names the broken link, not the good one");
  check(!/spent `4`/.test(body) && body.split("\n").every((l) => !l.startsWith("@")), "text from the run stays on its line and out of the formatting");
  check(alertText(null, { runUrl }).body.includes("without a result"), "a crashed run is reported too");
  const t = alertText({ ...red, label: "TEST, planted bug: no-budget-charge" }, { runUrl, test: true });
  check(t.title.startsWith("[test]") && t.body.includes("planted on purpose") && t.body.includes("--plant no-budget-charge"), "a planted bug is marked as a test everywhere, and its replay plants it again");
}

console.log("\n2. When");
check(needsAlert(red) && needsAlert({ ...red, overall: "down" }) && needsAlert(null), "unsafe, down and no result: yes");
check(!needsAlert(green) && !needsAlert({ ...green, overall: "degraded" }), "ok and degraded: no");

console.log("\n3. One issue, not many");
{
  const f = fakeGh();
  const raise = (test = false) => raiseAlert({ gh: f.gh, repo: "o/r", test, ...alertText(red, { runUrl, test }) });
  check(raise().action === "opened" && f.issues.length === 1, "the first failure opens an issue");
  f.issues[0].title = "renamed by hand";
  const second = raise();
  check(second.action === "commented" && second.number === 1 && f.issues.length === 1 && f.issues[0].comments.length === 1, "the second comments on it, also when it was renamed");
  check(raise(true).action === "opened" && f.issues.length === 2, "a test does not comment on the real one");
  f.issues[0].open = false;
  check(raise().action === "opened" && f.issues.length === 3, "once it is closed, the next failure opens a new one");
  const g = fakeGh([{ number: 1, open: true, author: "somebody", body: `${MARKER} mine`, comments: [] }]);
  check(raiseAlert({ gh: g.gh, repo: "o/r", ...alertText(red, { runUrl }) }).action === "opened", "a stranger's issue with the same marker does not swallow the alert");
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
