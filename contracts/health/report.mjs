// KEYflower Agent Wallet health harness: scorecard, history and dashboard.
//
// Persistent outputs (default contracts/health/out/, gitignored):
//   latest.json     the full scorecard of the last run
//   latest.md       the same, readable
//   history.jsonl   one compact line per run, append-only (the trend source)
//   dashboard.html  self-contained page: link graphs, invariants, mutants,
//                   and a per-link status strip across the last runs
import { appendFileSync, readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { NODES, LAYOUT, LOCAL_LINKS, LIVE_LINKS, STATUS_RANK } from "./links.mjs";

export const SAFETY_INVARIANTS = new Set(["BUDGET_CAP", "NO_DEAD_EXECUTION", "VALUE_CONSERVATION", "NONCE_MONOTONIC", "PROPOSAL_FSM", "ACCOUNT_ISOLATION"]);
const ICON = { ok: "✓", degraded: "!", down: "✗", unsafe: "⛔", skipped: "–" };
const worst = (statuses) => statuses.reduce((w, s) => (STATUS_RANK[s] > STATUS_RANK[w] ? s : w), "skipped");

// Fold fuzz runs into one invariant table + one status.
export function summarizeFuzz(runs) {
  if (!runs.length) return { status: "skipped", invariants: {}, coverage: null, runs: [] };
  const invariants = {};
  for (const r of runs) for (const [k, v] of Object.entries(r.invariants)) {
    invariants[k] ??= { checks: 0, violations: 0, safety: SAFETY_INVARIANTS.has(k) };
    invariants[k].checks += v.checks;
    invariants[k].violations += v.violations;
  }
  const bits = new Set(runs.flatMap((r) => r.coverage.verdictBitsSeen));
  const status = Object.entries(invariants).some(([k, v]) => v.violations && SAFETY_INVARIANTS.has(k)) ? "unsafe"
    : Object.values(invariants).some((v) => v.violations) ? "down"
      : Object.values(invariants).some((v) => v.checks === 0) ? "degraded" : "ok";
  return {
    status, invariants,
    coverage: {
      steps: runs.reduce((s, r) => s + r.stepsRun, 0), txs: runs.reduce((s, r) => s + r.coverage.txs, 0),
      verdictBitsSeen: bits.size, verdictBitsTotal: runs[0].coverage.verdictBitsTotal,
      missingBits: runs[0].coverage.verdictBitsTotal - bits.size,
    },
    runs: runs.map((r) => ({ seed: r.seed, steps: r.stepsRun, ms: r.ms, passed: r.passed, failures: r.failures.slice(0, 5), outcomes: r.coverage.outcomes, decisions: r.coverage.decisions })),
  };
}

export function summarizeMutants(results) {
  if (!results.length) return { status: "skipped", killed: 0, total: 0, results: [] };
  const killed = results.filter((r) => r.killed).length;
  // A surviving mutant is a blind spot in the harness, not a broken system.
  return { status: killed === results.length ? "ok" : "degraded", killed, total: results.length, results };
}

export function buildScorecard({ startedAt, git, env, local, live, liveFacts, fuzz, mutants, label }) {
  const parts = {
    local: worst((local ?? []).map((l) => l.status)),
    live: worst((live ?? []).map((l) => l.status)),
    fuzz: fuzz.status,
    mutants: mutants.status,
  };
  return {
    kind: "keyflower/wallet-health/v1",
    at: startedAt, finishedAt: new Date().toISOString(), label: label ?? null, git, env,
    overall: worst(Object.values(parts)), parts,
    local: local ?? [], live: live ?? [], liveFacts: liveFacts ?? {}, fuzz, mutants,
  };
}

// --------------------------------------------------------------- history
export function appendHistory(dir, sc) {
  const line = {
    at: sc.at, label: sc.label, git: sc.git?.sha?.slice(0, 10) ?? null, dirty: sc.git?.dirty ?? null, overall: sc.overall, parts: sc.parts,
    links: Object.fromEntries([...sc.local, ...sc.live].map((l) => [l.id, l.status])),
    ms: Object.fromEntries([...sc.local, ...sc.live].map((l) => [l.id, l.ms])),
    fuzz: sc.fuzz.coverage ? { steps: sc.fuzz.coverage.steps, bits: sc.fuzz.coverage.verdictBitsSeen, violations: Object.values(sc.fuzz.invariants).reduce((s, v) => s + v.violations, 0), seeds: sc.fuzz.runs.map((r) => r.seed) } : null,
    mutants: sc.mutants.total ? `${sc.mutants.killed}/${sc.mutants.total}` : null,
    live: sc.live.length ? { rpcMs: sc.live.find((l) => l.id === "live-rpc")?.metrics?.latencyMs ?? null, nonce: sc.live.find((l) => l.id === "live-session")?.metrics?.nonce ?? null, codeHash: sc.liveFacts.moduleCodeHash ?? null } : null,
  };
  appendFileSync(join(dir, "history.jsonl"), `${JSON.stringify(line)}\n`);
  return line;
}
export function readHistory(dir, limit = 60) {
  const f = join(dir, "history.jsonl");
  if (!existsSync(f)) return [];
  return readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean).slice(-limit);
}

// -------------------------------------------------------------- markdown
export function scorecardMarkdown(sc) {
  const L = [];
  L.push(`# KEYflower Agent Wallet health: ${ICON[sc.overall]} ${sc.overall.toUpperCase()}`, "");
  L.push(`Run ${sc.at}${sc.label ? ` (${sc.label})` : ""}, git \`${sc.git?.sha?.slice(0, 10) ?? "?"}\`${sc.git?.dirty ? " (dirty)" : ""}, Node ${sc.env?.node ?? "?"}.`, "");
  L.push("| Part | Status |", "|---|---|");
  for (const [k, v] of Object.entries(sc.parts)) L.push(`| ${k} | ${ICON[v]} ${v} |`);
  const linkTable = (title, links) => {
    if (!links.length) return;
    L.push("", `## ${title}`, "", "| Link | Status | ms | Failing checks |", "|---|---|---|---|");
    for (const l of links) {
      const bad = l.checks.filter((c) => !c.ok).map((c) => `${c.expect === "refuse" ? "SHOULD REFUSE: " : c.expect === "soft" ? "soft: " : ""}${c.name}${c.detail ? ` (${c.detail.replace(/\|/g, "/").slice(0, 120)})` : ""}`).join("; ");
      L.push(`| \`${l.id}\` ${l.label} | ${ICON[l.status]} ${l.status} | ${l.ms} | ${bad || (l.skipped ?? "")} |`);
    }
  };
  linkTable("Local pipeline links (in-process chain, shipped code)", sc.local);
  linkTable(`Live links (${sc.liveFacts.network ?? "deployment"} ${sc.liveFacts.module ?? ""})`, sc.live);
  if (sc.fuzz.coverage) {
    const c = sc.fuzz.coverage;
    L.push("", "## Design conformance (M7 stateful fuzz)", "", `${sc.fuzz.runs.length} seeds (${sc.fuzz.runs.map((r) => `\`${r.seed}\``).join(", ")}), ${c.steps} steps, ${c.txs} transactions, verdict bits covered ${c.verdictBitsSeen}/${c.verdictBitsTotal}.`, "");
    L.push("| Invariant | Kind | Checks | Violations |", "|---|---|---|---|");
    for (const [k, v] of Object.entries(sc.fuzz.invariants)) L.push(`| ${k} | ${v.safety ? "safety" : "conformance"} | ${v.checks} | ${v.violations ? `**${v.violations}**` : 0} |`);
    const fails = sc.fuzz.runs.flatMap((r) => r.failures.map((f) => ({ ...f, seed: r.seed })));
    if (fails.length) { L.push("", "First failures (replay with `--seed <seed>`):"); for (const f of fails.slice(0, 10)) L.push(`- seed \`${f.seed}\` step ${f.step} (${f.action}) **${f.invariant}**: ${f.detail}`); }
  }
  if (sc.mutants.total) {
    L.push("", `## Detector self-test (mutants): ${sc.mutants.killed}/${sc.mutants.total} killed`, "", "| Mutant (a deliberate bug) | Result | Caught by | First evidence |", "|---|---|---|---|");
    for (const m of sc.mutants.results) L.push(`| \`${m.id}\` ${m.bug} | ${m.killed ? "killed" : "**SURVIVED (blind spot)**"} | ${m.firedBy.join(", ")} | ${(m.evidence ?? "").replace(/\|/g, "/").slice(0, 140)} |`);
  }
  return `${L.join("\n")}\n`;
}

// -------------------------------------------------------------- dashboard
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

function graphSvg(catalog, results, title) {
  const byId = new Map(results.map((r) => [r.id, r]));
  const used = new Set(catalog.flatMap((l) => [l.from, l.to, ...(l.via ? [l.via] : [])]));
  // Parallel edges between the same pair fan out so each stays hoverable.
  const pairCount = new Map();
  const edges = catalog.map((l) => {
    const key = [l.from, l.to].sort().join("|");
    const i = pairCount.get(key) ?? 0;
    pairCount.set(key, i + 1);
    return { ...l, i };
  });
  const [W, H] = [900, 610];
  const out = [`<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(title)}" class="graph">`];
  for (const e of edges) {
    const r = byId.get(e.id);
    const st = r?.status ?? "skipped";
    const [x1, y1] = LAYOUT[e.from], [x2, y2] = LAYOUT[e.to];
    const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
    const dx = x2 - x1, dy = y2 - y1, len = Math.hypot(dx, dy) || 1;
    const off = e.i === 0 ? 0 : (e.i % 2 ? 1 : -1) * Math.ceil(e.i / 2) * 60;
    const cx = mx - (dy / len) * off, cy = my + (dx / len) * off;
    const via = e.via ? LAYOUT[e.via] : null;
    const d = via ? `M${x1},${y1} Q${via[0] + 60},${via[1]} ${x2},${y2}` : `M${x1},${y1} Q${cx},${cy} ${x2},${y2}`;
    const bad = (r?.checks ?? []).filter((c) => !c.ok).map((c) => `${c.expect}: ${c.name}`).join("\n");
    const tip = `${e.id}: ${e.label}\n${ICON[st]} ${st}${r ? ` · ${r.ms} ms` : ""}${bad ? `\n${bad}` : ""}${r?.skipped ? `\n${r.skipped}` : ""}`;
    out.push(`<g class="edge s-${st}" tabindex="0"><title>${esc(tip)}</title><path d="${d}" class="hit"/><path d="${d}" class="line"/>`);
    const lx = via ? (x1 + x2) / 2 + 90 : 0.25 * x1 + 0.5 * cx + 0.25 * x2, ly = via ? (y1 + y2) / 2 : 0.25 * y1 + 0.5 * cy + 0.25 * y2;
    out.push(`<g class="badge" transform="translate(${lx.toFixed(0)},${ly.toFixed(0)})"><circle r="10"/><text dy="4">${ICON[st]}</text></g></g>`);
  }
  for (const [id, n] of Object.entries(NODES)) {
    if (!used.has(id)) continue;
    const [x, y] = LAYOUT[id];
    out.push(`<g class="node" transform="translate(${x},${y})"><rect x="-62" y="-24" width="124" height="48" rx="8"/><text dy="-3">${esc(n.label)}</text><text dy="13" class="sub">${esc(n.sub)}</text></g>`);
  }
  out.push("</svg>");
  return out.join("");
}

function stripTable(history, ids) {
  if (!history.length) return "<p class=muted>No history yet.</p>";
  const head = history.map((h, i) => `<th title="${esc(h.at)}">${i === history.length - 1 ? "now" : `-${history.length - 1 - i}`}</th>`).join("");
  const rows = ids.map((id) => `<tr><th class="rowh">${esc(id)}</th>${history.map((h) => {
    const s = h.links?.[id] ?? "skipped";
    return `<td class="cell s-${s}" title="${esc(`${id} · ${h.at}\n${ICON[s]} ${s}${h.ms?.[id] != null ? ` · ${h.ms[id]} ms` : ""}`)}">${ICON[s]}</td>`;
  }).join("")}</tr>`).join("");
  const overall = `<tr class="overall"><th class="rowh">overall</th>${history.map((h) => `<td class="cell s-${h.overall}" title="${esc(`${h.at}\n${h.overall}${h.mutants ? ` · mutants ${h.mutants}` : ""}${h.fuzz ? ` · fuzz ${h.fuzz.steps} steps, ${h.fuzz.violations} violations` : ""}`)}">${ICON[h.overall]}</td>`).join("")}</tr>`;
  return `<div class="strip"><table><thead><tr><th></th>${head}</tr></thead><tbody>${overall}${rows}</tbody></table></div>`;
}

export function dashboardHtml(sc, history) {
  const linkRows = (links) => links.map((l) => {
    const bad = l.checks.filter((c) => !c.ok);
    const metrics = Object.entries(l.metrics ?? {}).filter(([, v]) => v != null && typeof v !== "object").map(([k, v]) => `${k}=${v}`).join(" ");
    return `<tr><td><span class="pill s-${l.status}">${ICON[l.status]} ${l.status}</span></td><td><code>${esc(l.id)}</code><div class=muted>${esc(l.label)}</div></td><td class=num>${l.ms}</td><td>${l.checks.filter((c) => c.ok).length}/${l.checks.length}</td><td>${bad.map((c) => `<div><b>${esc(c.expect === "refuse" ? "should refuse" : c.expect)}</b>: ${esc(c.name)} <span class=muted>${esc(c.detail.slice(0, 160))}</span></div>`).join("") || esc(l.skipped ?? "")}<div class=muted>${esc(metrics)}</div></td></tr>`;
  }).join("");
  const inv = Object.entries(sc.fuzz.invariants ?? {}).map(([k, v]) => `<tr><td><span class="pill s-${v.violations ? (v.safety ? "unsafe" : "down") : "ok"}">${v.violations ? ICON[v.safety ? "unsafe" : "down"] : ICON.ok}</span> <code>${k}</code></td><td>${v.safety ? "safety" : "conformance"}</td><td class=num>${v.checks.toLocaleString()}</td><td class=num>${v.violations}</td></tr>`).join("");
  const mut = (sc.mutants.results ?? []).map((m) => `<tr><td><span class="pill s-${m.killed ? "ok" : "degraded"}">${m.killed ? "✓ killed" : "! survived"}</span></td><td><code>${esc(m.id)}</code><div class=muted>${esc(m.bug)}</div></td><td>${esc(m.firedBy.join(", "))}</td><td class=muted>${esc((m.evidence ?? "").slice(0, 150))}</td></tr>`).join("");
  const cov = sc.fuzz.coverage;
  const ids = [...LOCAL_LINKS, ...LIVE_LINKS].map((l) => l.id).filter((id) => history.some((h) => h.links?.[id] && h.links[id] !== "skipped"));
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>KEYflower Agent Wallet health</title>
<style>
:root{--bg:#fff;--fg:#0b0b0b;--muted:#5f5f5f;--line:#e7e7e7;--axis:#c2c2c2;--card:#fafafa;--node:#fff;--good:#0aac23;--warn:#fbb315;--serious:#f18a59;--crit:#dc3c3d;--skip:#9a9a9a}
@media (prefers-color-scheme:dark){:root{--bg:#191919;--fg:#f2f2f2;--muted:#a8a8a8;--line:#303030;--axis:#474747;--card:#202020;--node:#262626}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1180px;margin:0 auto;padding:24px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}.muted{color:var(--muted);font-size:12px}
.banner{display:flex;gap:16px;align-items:center;flex-wrap:wrap;padding:14px 16px;border:1px solid var(--line);border-radius:10px;background:var(--card)}
.big{font-size:20px;font-weight:700}.parts span{margin-right:14px}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-weight:600;font-size:12px;color:#fff;white-space:nowrap}
.pill.s-ok{background:var(--good)}.pill.s-degraded{background:var(--warn);color:#0b0b0b}.pill.s-down{background:var(--serious);color:#0b0b0b}.pill.s-unsafe{background:var(--crit)}.pill.s-skipped{background:var(--skip)}
.graphs{display:grid;grid-template-columns:1fr;gap:16px}.graph{max-width:980px;display:block;margin:0 auto}
.panel{border:1px solid var(--line);border-radius:10px;padding:10px;background:var(--card)}
.graph{width:100%;height:auto}.graph .node rect{fill:var(--node);stroke:var(--axis)}.graph .node text{text-anchor:middle;font-size:12px;font-weight:600;fill:var(--fg)}.graph .node .sub{font-weight:400;font-size:10px;fill:var(--muted)}
.graph .edge .line{fill:none;stroke-width:2;stroke-linecap:round}.graph .edge .hit{fill:none;stroke:transparent;stroke-width:16}
.graph .edge:hover .line,.graph .edge:focus .line{stroke-width:4}
.graph .s-ok .line{stroke:var(--good)}.graph .s-degraded .line{stroke:var(--warn)}.graph .s-down .line{stroke:var(--serious);stroke-dasharray:6 4}.graph .s-unsafe .line{stroke:var(--crit);stroke-dasharray:2 4}.graph .s-skipped .line{stroke:var(--skip);stroke-dasharray:1 5}
.graph .badge circle{stroke:var(--bg);stroke-width:2}.graph .badge text{text-anchor:middle;font-size:11px;font-weight:700;fill:#fff}
.graph .s-ok .badge circle{fill:var(--good)}.graph .s-degraded .badge circle{fill:var(--warn)}.graph .s-degraded .badge text,.graph .s-down .badge text{fill:#0b0b0b}.graph .s-down .badge circle{fill:var(--serious)}.graph .s-unsafe .badge circle{fill:var(--crit)}.graph .s-skipped .badge circle{fill:var(--skip)}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.strip{overflow-x:auto}.strip table{width:auto}.strip th{font-weight:500;font-size:11px;color:var(--muted);text-align:center;padding:2px}.strip .rowh{text-align:left;font-family:ui-monospace,monospace;color:var(--fg);padding-right:10px;white-space:nowrap}
.strip td.cell{width:22px;height:22px;padding:0;text-align:center;font-size:11px;font-weight:700;color:#fff;border:2px solid var(--bg);border-radius:4px}
.cell.s-ok{background:var(--good)}.cell.s-degraded{background:var(--warn);color:#0b0b0b}.cell.s-down{background:var(--serious);color:#0b0b0b}.cell.s-unsafe{background:var(--crit)}.cell.s-skipped{background:transparent;color:var(--skip)}
.legend span{margin-right:14px}code{font-family:ui-monospace,monospace;font-size:12px}
</style></head><body><main>
<h1>KEYflower Agent Wallet: is the network performing as designed?</h1>
<div class=muted>Run ${esc(sc.at)}${sc.label ? ` · ${esc(sc.label)}` : ""} · git <code>${esc(sc.git?.sha?.slice(0, 10) ?? "?")}</code>${sc.git?.dirty ? " (dirty)" : ""} · Node ${esc(sc.env?.node)}</div>
<div class="banner" style="margin-top:12px"><span class="pill s-${sc.overall} big">${ICON[sc.overall]} ${sc.overall.toUpperCase()}</span>
<span class=parts>${Object.entries(sc.parts).map(([k, v]) => `<span><span class="pill s-${v}">${ICON[v]} ${v}</span> ${k}</span>`).join("")}</span></div>
<p class="legend muted"><span><b>ok</b> every check as designed</span><span><b>degraded</b> works, a soft limit is near</span><span><b>down</b> something that should pass failed</span><span><b>unsafe</b> something that should be refused got through</span><span><b>skipped</b> not measured this run</span> · hover a link for its checks</p>
<div class=graphs>
<div class=panel><b>Local pipeline</b> <span class=muted>shipped code on an in-process chain</span>${graphSvg(LOCAL_LINKS, sc.local, "Local pipeline link graph")}</div>
<div class=panel><b>Live deployment</b> <span class=muted>${esc(sc.liveFacts.network ?? "no manifest")} ${esc((sc.liveFacts.module ?? "").slice(0, 12))}</span>${graphSvg(LIVE_LINKS, sc.live, "Live deployment link graph")}</div>
</div>
<h2>Link status over the last ${history.length} runs</h2>${stripTable(history, ids)}
<h2>Local links</h2><table><thead><tr><th>Status</th><th>Link</th><th class=num>ms</th><th>Checks</th><th>Failing checks / metrics</th></tr></thead><tbody>${linkRows(sc.local)}</tbody></table>
<h2>Live links</h2><table><thead><tr><th>Status</th><th>Link</th><th class=num>ms</th><th>Checks</th><th>Failing checks / metrics</th></tr></thead><tbody>${linkRows(sc.live)}</tbody></table>
<h2>Design conformance: M7 stateful fuzz</h2>
<p class=muted>${cov ? `${sc.fuzz.runs.length} seeds (${sc.fuzz.runs.map((r) => esc(r.seed)).join(", ")}), ${cov.steps} steps, ${cov.txs} transactions, on-chain verdict bits covered ${cov.verdictBitsSeen}/${cov.verdictBitsTotal}. Replay any seed with <code>--seed</code>.` : "not run"}</p>
<table><thead><tr><th>Invariant</th><th>Kind</th><th class=num>Checks</th><th class=num>Violations</th></tr></thead><tbody>${inv}</tbody></table>
<h2>Detector self-test: ${sc.mutants.total ? `${sc.mutants.killed}/${sc.mutants.total} deliberate bugs caught` : "not run"}</h2>
<p class=muted>Each mutant is the real module with one realistic bug. A survivor means the harness is blind to that bug.</p>
<table><thead><tr><th>Result</th><th>Mutant</th><th>Caught by</th><th>First evidence</th></tr></thead><tbody>${mut}</tbody></table>
</main></body></html>`;
}

export function writeOutputs(dir, sc) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "latest.json"), JSON.stringify(sc, (_, v) => (typeof v === "bigint" ? v.toString() : v), 2));
  writeFileSync(join(dir, "latest.md"), scorecardMarkdown(sc));
  appendHistory(dir, sc);
  writeFileSync(join(dir, "dashboard.html"), dashboardHtml(sc, readHistory(dir)));
}
