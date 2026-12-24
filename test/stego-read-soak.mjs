// Hidden bouquets (STEGO-PLAN.md) S4 soak: `npm run test:stego-read-soak`.
//
// The S4 done-when, measured: random stalls (hidden in social mode, hidden in
// file mode, and ordinary, all drawn by the D13 size rule) are drawn by the
// in-app renderer (D14), written to PNG by our own encoder, and read back by
// the exact reader (site/flowers/lib/reader.mjs) from those PNG bytes. Every
// bouquet must come back exactly, every hidden stall must open to its secret,
// and no ordinary stall may read as anything but itself.
//
// Since D14 the renderer gives the same bytes in Node and in every browser
// (test/stego-engines.mjs proves that), so the soak runs in Node, in parallel
// worker threads, with no browser at all.
//
//   node test/stego-read-soak.mjs [--bouquets 1000 | --stalls N] [--workers 8] [--out report.json]
//
// Not part of any gate (minutes to hours); keep the report. A worker that
// dies is counted as a crash, its stall is not retried, and the run stops
// after 3 crashes instead of looping.

import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";

const MODES = ["social", "file", "ordinary"];

if (!isMainThread) {
  // ---------------- worker: one stall at a time ----------------
  const { PACK, deriveStegoKeys, hide, open, ordinaryStall } = await import("../stego.mjs");
  const { REGISTRY } = await import("../site/flowers/lib/registry.mjs");
  const { createStillRenderer } = await import("../site/flowers/lib/engine.mjs");
  const { renderStallImage, stallPng } = await import("../site/flowers/lib/stall.mjs");
  const { readStall, revealFromRead } = await import("../site/flowers/lib/reader.mjs");
  const renderer = await createStillRenderer(REGISTRY);

  async function makeStall(kind, k) {
    if (kind === "ordinary") {
      const o = await ordinaryStall(null);
      return { kind, shape: o.shape, values: o.values };
    }
    const keys = await deriveStegoKeys(new Uint8Array(randomBytes(32)), { epoch: 0 });
    const secret = randomBytes(4 + (k % 9));
    for (;;) {
      try {
        const h = await hide(keys, new Uint8Array(secret), { mode: kind });
        return { kind, shape: h.shape, values: h.values, keys, secret: secret.toString("hex") };
      } catch (e) { if (e.code !== "STEGO_TOO_LONG") throw e; }
    }
  }

  parentPort.on("message", async ({ k }) => {
    const kind = MODES[k % MODES.length];
    const st = await makeStall(kind, k);
    const comp = PACK.toCompositionString(st.values, st.shape);
    const drawn = await renderStallImage(st.values, st.shape, { renderer });
    const png = await stallPng(drawn.image);
    const res = await readStall(png, { renderer });
    const want = comp.split(";").slice(1);
    const got = res.bouquets.map((b) => b.string);
    const exact = res.bouquets.map((b, i) => b.ok && got[i] === want[i]);
    let opened = null, repaired = null;
    if (st.keys) {
      // an unread bouquet is tried at every stem count and rebuilt from the
      // parity where the stall has room for it
      const back = await revealFromRead(open, st.keys, res);
      opened = back.status === "ok" && Buffer.from(back.payload).toString("hex") === st.secret;
      repaired = back.repaired ?? null;
    } else if (res.ok) {
      // an ordinary stall must never be "proven" as anything but itself
      opened = res.composition === comp;
    }
    parentPort.postMessage({
      k, kind, shape: st.shape, exact: exact.filter(Boolean).length, of: st.shape.length,
      stallExact: res.composition === comp, opened, repaired, ms: res.ms, renders: res.renders, pngBytes: png.length,
      perBouquet: res.bouquets.map((b, i) => ({ n: st.shape[i], ok: exact[i], renders: b.renders })),
      misses: want.map((w, i) => (exact[i] ? null : { b: i, want: w, got: got[i] ?? null, tries: res.bouquets[i].tries })).filter(Boolean),
      composition: exact.every(Boolean) ? undefined : comp,
    });
  });
} else {
  // ---------------- main: hand out stalls, collect, report ----------------
  const arg = (name, dflt) => {
    const i = process.argv.indexOf(`--${name}`);
    return i > 0 ? process.argv[i + 1] : dflt;
  };
  const STALLS = arg("stalls", null) != null ? +arg("stalls") : null;
  const BOUQUETS = STALLS == null ? +arg("bouquets", 1000) : Infinity;
  const WORKERS = +arg("workers", Math.max(1, Math.min(8, availableParallelism() - 2)));
  const OUT = arg("out", null);
  const MAX_CRASHES = 3;

  const stalls = [], crashes = [];
  let nextK = 0, bouquetsQueued = 0, stop = false;
  const t0 = Date.now();
  const more = () => !stop && (STALLS != null ? nextK < STALLS : bouquetsQueued < BOUQUETS);
  // stall sizes are only known once drawn, so queue against an estimate
  // (7.5 bouquets per stall) and settle on the real count as results come in
  const EST = 7.5;

  function summarize() {
    const all = stalls.flatMap((s) => s.perBouquet);
    const pct = (xs, p) => { const a = xs.slice().sort((x, y) => x - y); return a[Math.min(a.length - 1, Math.floor(p * a.length))]; };
    const renders = all.map((b) => b.renders);
    return {
      when: new Date().toISOString(),
      renderer: "in-app (D14), Node worker threads",
      bouquets: all.length, exact: all.filter((b) => b.ok).length,
      byStems: Object.fromEntries([5, 7].map((n) => [n, `${all.filter((b) => b.n === n && b.ok).length}/${all.filter((b) => b.n === n).length}`])),
      stalls: stalls.length,
      stallsExact: stalls.filter((s) => s.stallExact).length,
      byKind: Object.fromEntries(MODES.map((m) => [m, `${stalls.filter((s) => s.kind === m && s.stallExact).length}/${stalls.filter((s) => s.kind === m).length}`])),
      byStallSize: Object.fromEntries([...new Set(stalls.map((s) => s.of))].sort((a, b) => a - b).map((n) => [n, stalls.filter((s) => s.of === n).length])),
      hiddenOpened: `${stalls.filter((s) => s.opened === true && s.kind !== "ordinary").length}/${stalls.filter((s) => s.kind !== "ordinary").length}`,
      hiddenRebuilt: stalls.filter((s) => s.repaired != null).length,
      falseReads: stalls.filter((s) => s.kind === "ordinary" && s.opened === false).length,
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
        bouquetsQueued += EST;
        w.postMessage({ k: current });
      };
      w.on("message", (rec) => {
        bouquetsQueued += rec.of - EST;
        current = null;
        stalls.push(rec);
        const done = stalls.reduce((s, x) => s + x.of, 0), good = stalls.reduce((s, x) => s + x.exact, 0);
        console.log(`[w${id}] ${rec.kind.padEnd(8)} ${rec.shape.join(",").padEnd(17)} ${rec.exact}/${rec.of} exact, open ${rec.opened}${rec.repaired != null ? ` (b${rec.repaired} rebuilt)` : ""}, ${(rec.ms / 1000).toFixed(0)} s | total ${good}/${done} bouquets, ${stalls.length} stalls, ${((Date.now() - t0) / 60000).toFixed(1)} min`);
        save();
        feed();
      });
      w.on("error", (e) => {
        crashes.push({ k: current, error: String(e?.stack || e).slice(0, 600) });
        console.log(`[w${id}] CRASH on stall ${current}: ${String(e).split("\n")[0]}`);
        if (current != null) bouquetsQueued -= EST;   // not retried
        if (crashes.length >= MAX_CRASHES) { stop = true; console.log(`stopping: ${crashes.length} crashes`); }
      });
      w.on("exit", () => resolve(more() ? startWorker(id) : undefined));
      w.on("online", feed);
    });
  }

  await Promise.all(Array.from({ length: WORKERS }, (_, i) => startWorker(i)));
  const summary = summarize();
  console.log("\n" + JSON.stringify(summary, null, 2));
  save();
  const all = stalls.flatMap((s) => s.perBouquet);
  const good = all.filter((b) => b.ok).length;
  const hiddenAll = stalls.filter((s) => s.kind !== "ordinary").every((s) => s.opened === true);
  process.exit(good === all.length && hiddenAll && summary.falseReads === 0 && crashes.length === 0 ? 0 : 1);
}
