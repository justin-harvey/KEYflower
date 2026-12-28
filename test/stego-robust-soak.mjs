// Hidden bouquets (STEGO-PLAN.md) S5 soak: `npm run test:stego-robust-soak`.
//
// The S5 go/no-go, measured: random stalls (social-mode secrets, and ordinary
// stalls) are drawn by the in-app renderer, sent through the sharing channel
// (test/stego-channel.mjs: headless Chromium's resizer, JPEG codec and a
// phone-style screenshot; the 11 conditions in turn) and read back by the
// robust reader (site/flowers/lib/robust.mjs readStallRobust), then opened
// by the envelope (revealFromRead: an unread bouquet is an erasure for the
// parity).
//
// Go (STEGO-PLAN "### S5"): social mode >= 99% of bouquets exact, >= 99.9%
// of stalls revealed (with parity), zero false reveals: no hidden stall
// opens to anything but its secret, no stall opens with the wrong key, no
// ordinary stall opens at all.
//
//   node test/stego-robust-soak.mjs [--stalls 40] [--workers 8] [--conds a,b] [--out report.json]
//   node test/stego-robust-soak.mjs --merge a.json,b.json,... [--stalls 3000] [--out all.json]
//
// --merge reads no pictures: it adds up the reports of a soak that ran in parts
// (.github/workflows/soak.yml) and judges them as one run. With --stalls it is
// only a GO when that many stalls were read.
//
// Each bouquet has the drawing limit the app uses (picture.mjs MAX_DRAWINGS).
// Not part of any gate (hours); keep the report. Each worker runs its own
// browser for the channel. A worker that dies is counted as a crash, its
// stall is not retried, and the run stops after 3 crashes.

import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { readFileSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";

const KINDS = ["social", "social", "ordinary"];

if (!isMainThread) {
  // ---------------- worker: one stall at a time ----------------
  const { PACK, deriveStegoKeys, hide, open, ordinaryStall } = await import("../stego.mjs");
  const { REGISTRY } = await import("../site/flowers/lib/registry.mjs");
  const { createStillRenderer } = await import("../site/flowers/lib/engine.mjs");
  const { renderStallImage, stallPng } = await import("../site/flowers/lib/stall.mjs");
  const { revealFromRead } = await import("../site/flowers/lib/reader.mjs");
  const { readStallRobust } = await import("../site/flowers/lib/robust.mjs");
  const { MAX_DRAWINGS } = await import("../site/lib/stego/picture.mjs");
  const { STALL_RULE } = await import("../site/flowers/lib/bouquet-pack.mjs");
  const { openChannel, CONDITIONS } = await import("./stego-channel.mjs");
  const renderer = await createStillRenderer(REGISTRY);
  const ch = await openChannel();
  if (!ch) throw new Error("no browser for the channel (playwright-core / chromium not found)");

  async function makeStall(kind, k) {
    if (kind === "ordinary") {
      const o = await ordinaryStall(null);
      return { kind, shape: o.shape, values: o.values };
    }
    const keys = await deriveStegoKeys(new Uint8Array(randomBytes(32)), { epoch: 0 });
    for (let len = 4 + (k % 9); ; len = Math.max(1, len - 1)) {
      const secret = randomBytes(len);
      try {
        const h = await hide(keys, new Uint8Array(secret), { mode: kind });
        return { kind, shape: h.shape, values: h.values, keys, secret: secret.toString("hex") };
      } catch (e) { if (e.code !== "STEGO_TOO_LONG") throw e; }
    }
  }

  parentPort.on("message", async ({ k, cond }) => {
    const kind = KINDS[k % KINDS.length];
    const st = await makeStall(kind, k);
    const comp = PACK.toCompositionString(st.values, st.shape);
    const png = await stallPng((await renderStallImage(st.values, st.shape, { renderer })).image);
    const pic = await ch.degrade(png, CONDITIONS[cond]);
    let res;
    try {
      res = await readStallRobust(pic, { renderer, counts: STALL_RULE.bouquets, yieldEvery: 0, maxRenders: MAX_DRAWINGS.robust });
    } catch (e) {
      // not even registered: every bouquet lost
      parentPort.postMessage({ k, kind, cond, shape: st.shape, of: st.shape.length, exact: 0, wrong: 0, unregistered: String(e.message), opened: kind === "ordinary" ? null : false, falseReveal: false, perBouquet: st.shape.map((n) => ({ n, verdict: "miss", renders: 0 })), ms: 0, composition: comp });
      return;
    }
    const want = comp.split(";").slice(1);
    const verdicts = res.bouquets.map((b, i) => (!b.ok ? "miss" : b.string === want[i] ? "exact" : "wrong"));
    // false reveals: the wrong key, an ordinary stall, or a wrong payload
    const other = await deriveStegoKeys(new Uint8Array(randomBytes(32)), { epoch: 0 });
    const withOther = await revealFromRead(open, other, res);
    let opened = null, repaired = null, falseReveal = withOther.status === "ok";
    if (st.keys) {
      const back = await revealFromRead(open, st.keys, res);
      opened = back.status === "ok" && Buffer.from(back.payload).toString("hex") === st.secret;
      if (back.status === "ok" && !opened) falseReveal = true;
      repaired = back.repaired ?? null;
    }
    parentPort.postMessage({
      k, kind, cond, shape: st.shape, of: st.shape.length,
      exact: verdicts.filter((v) => v === "exact").length, wrong: verdicts.filter((v) => v === "wrong").length,
      opened, repaired, falseReveal, ms: res.ms, renders: res.renders,
      perBouquet: res.bouquets.map((b, i) => ({ n: st.shape[i], verdict: verdicts[i], renders: b.renders, ratio: b.ratio === undefined ? null : +b.ratio.toFixed(4), at: b.at, start: b.start, stages: b.stages })),
      misses: want.map((w, i) => (verdicts[i] === "exact" ? null : { b: i, verdict: verdicts[i], want: w, got: res.bouquets[i].string, tries: res.bouquets[i].tries })).filter(Boolean),
      composition: verdicts.every((v) => v === "exact") ? undefined : comp,
    });
  });
} else {
  // ---------------- main: hand out stalls, collect, report ----------------
  const arg = (name, dflt) => {
    const i = process.argv.indexOf(`--${name}`);
    return i > 0 ? process.argv[i + 1] : dflt;
  };
  const { CONDITIONS } = await import("./stego-channel.mjs");
  const CONDS = (arg("conds", null)?.split(",") ?? Object.keys(CONDITIONS));
  for (const c of CONDS) if (!CONDITIONS[c]) throw new Error(`unknown condition ${c}`);
  const STALLS = +arg("stalls", 40);
  const WORKERS = +arg("workers", Math.max(1, Math.min(8, availableParallelism() - 2)));
  const OUT = arg("out", null);
  const MAX_CRASHES = 3;

  const stalls = [], crashes = [];
  let nextK = 0, stop = false;
  const t0 = Date.now();
  const more = () => !stop && nextK < STALLS;

  function summarize() {
    const pct = (xs, p) => { const a = xs.slice().sort((x, y) => x - y); return a[Math.min(a.length - 1, Math.floor(p * a.length))]; };
    const bq = (list) => list.flatMap((s) => s.perBouquet);
    const line = (list) => {
      const all = bq(list);
      return { bouquets: all.length, exact: all.filter((b) => b.verdict === "exact").length, wrong: all.filter((b) => b.verdict === "wrong").length, stalls: list.length };
    };
    const all = bq(stalls), renders = all.map((b) => b.renders).filter((x) => x > 0);
    const hidden = stalls.filter((s) => s.kind !== "ordinary");
    const ratios = all.filter((b) => b.verdict === "exact").map((b) => b.ratio);
    return {
      when: new Date().toISOString(),
      ...line(stalls),
      exactShare: all.length ? +(all.filter((b) => b.verdict === "exact").length / all.length).toFixed(4) : null,
      byCondition: Object.fromEntries(CONDS.map((c) => [c, line(stalls.filter((s) => s.cond === c))])),
      byKind: Object.fromEntries([...new Set(KINDS)].map((m) => [m, line(stalls.filter((s) => s.kind === m))])),
      hiddenOpened: `${hidden.filter((s) => s.opened === true).length}/${hidden.length}`,
      hiddenRebuilt: hidden.filter((s) => s.repaired != null).length,
      falseReveals: stalls.filter((s) => s.falseReveal).length,
      unregistered: stalls.filter((s) => s.unregistered).length,
      provenAt: all.reduce((m, b) => { if (b.at) m[`${b.at}#${b.start}`] = (m[`${b.at}#${b.start}`] || 0) + 1; return m; }, {}),
      rendersByStage: all.reduce((m, b) => { for (const [k, v] of Object.entries(b.stages || {})) m[k] = (m[k] || 0) + v; return m; }, {}),
      exactRatio: ratios.length ? { p50: pct(ratios, 0.5), p99: pct(ratios, 0.99), max: Math.max(...ratios) } : null,
      rendersPerBouquet: renders.length ? { p50: pct(renders, 0.5), p90: pct(renders, 0.9), max: Math.max(...renders) } : null,
      secondsPerBouquet: all.length ? +(stalls.reduce((s, x) => s + x.ms, 0) / 1000 / all.length).toFixed(1) : null,
      workers: WORKERS, wallMinutes: +((Date.now() - t0) / 60000).toFixed(1),
      crashes: crashes.length,
    };
  }
  const save = () => { if (OUT) writeFileSync(OUT, JSON.stringify({ summary: summarize(), crashes, stalls }, null, 2)); };

  const self = fileURLToPath(import.meta.url);
  function startWorker(id) {
    return new Promise((resolve) => {
      if (!more()) { resolve(); return; }
      const w = new Worker(self, { workerData: { id } });
      let current = null;
      const feed = () => {
        if (!more()) { w.terminate(); return; }
        current = nextK++;
        w.postMessage({ k: current, cond: CONDS[current % CONDS.length] });
      };
      w.on("message", (rec) => {
        current = null;
        stalls.push(rec);
        const all = stalls.flatMap((s) => s.perBouquet), good = all.filter((b) => b.verdict === "exact").length;
        console.log(`[w${id}] ${rec.kind.padEnd(8)} ${rec.cond.padEnd(8)} ${rec.shape.join(",").padEnd(17)} ${rec.exact}/${rec.of} exact${rec.wrong ? `, ${rec.wrong} WRONG` : ""}, open ${rec.opened}${rec.repaired != null ? ` (b${rec.repaired} rebuilt)` : ""}${rec.falseReveal ? " FALSE REVEAL" : ""}, ${(rec.ms / 60000).toFixed(1)} min | total ${good}/${all.length} bouquets, ${stalls.length}/${STALLS} stalls, ${((Date.now() - t0) / 60000).toFixed(1)} min`);
        save();
        feed();
      });
      w.on("error", (e) => {
        crashes.push({ k: current, error: String(e?.stack || e).slice(0, 600) });
        console.log(`[w${id}] CRASH on stall ${current}: ${String(e).split("\n")[0]}`);
        if (crashes.length >= MAX_CRASHES) { stop = true; console.log(`stopping: ${crashes.length} crashes`); }
      });
      w.on("exit", () => resolve(more() ? startWorker(id) : undefined));
      w.on("online", feed);
    });
  }

  const parts = arg("merge", null)?.split(",").filter(Boolean);
  if (parts) {
    for (const f of parts) {
      const part = JSON.parse(readFileSync(f, "utf8"));
      stalls.push(...part.stalls.map((s) => ({ ...s, part: f })));
      crashes.push(...part.crashes.map((c) => ({ ...c, part: f })));
    }
    for (const s of stalls) if (s.exact !== s.of || s.falseReveal || s.opened === false || s.unregistered) console.log(`NOT PERFECT ${JSON.stringify(s)}`);
    for (const c of crashes) console.log(`CRASH ${JSON.stringify(c)}`);
  } else await Promise.all(Array.from({ length: WORKERS }, (_, i) => startWorker(i)));
  const summary = summarize();
  console.log("\n" + JSON.stringify(summary, null, 2));
  save();
  const hidden = stalls.filter((s) => s.kind !== "ordinary");
  const lost = hidden.filter((s) => s.opened !== true).length;
  const short = parts && process.argv.includes("--stalls") ? Math.max(0, STALLS - stalls.length) : 0;
  if (short) console.log(`\n${short} of ${STALLS} stalls were not read`);
  // The bar above: 99.9% of hidden stalls, so none lost in a run with fewer than 1,000.
  const go = summary.exactShare >= 0.99 && lost * 1000 <= hidden.length && summary.falseReveals === 0 && crashes.length === 0 && !short;
  console.log(`\nS5 gate on this run: ${go ? "GO" : "NOT YET"} (bouquets ${summary.exact}/${summary.bouquets} exact, ${summary.wrong} wrong; hidden ${summary.hiddenOpened} opened; ${summary.falseReveals} false reveals)`);
  // Exiting drops what a pipe has not taken yet, which cut off a long report.
  process.stdout.write("", () => process.exit(go ? 0 : 1));
}
