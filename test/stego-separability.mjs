// Hidden bouquets (STEGO-PLAN.md) S5, step 1: which features survive sharing?
//
// Random stalls go through the S5 channel matrix (test/stego-channel.mjs:
// real Chromium resizing, JPEG and screenshots). For every bouquet, every
// feature instance and every wrong value of it, the wrong composition is
// drawn (everything else true) and compared with the damaged picture the way
// a robust reader would: drawn at full size, area-resized onto the damaged
// picture's pixels, both blurred a little, summed squared colour difference.
// The true composition is drawn the same way (with the reader's fixed seed,
// as in S4, so the character jitter and stars are not the true ones: that
// is the noise floor). A feature value is separable in a condition when the
// wrong value scores worse than the truth.
//
//   node test/stego-separability.mjs [--stalls 8] [--own-seed] [--out report.json]
//
// --own-seed draws every candidate with its own scene seed instead (its own
// character jitter and stars, as the S4 ties step proves them): does a
// feature the picture hides still show through the jitter after damage?
//
// --score cells uses the S5 reader's cheap score instead (robust.mjs, step 2):
// the stall registered by registerSentStall, the damaged picture's cell
// means against each candidate's cell grid times expected glyph ink. No
// pixel is drawn, so it runs far faster.
//
// Not a gate. Prints, per feature and condition, the share of wrong values
// the truth beats and the median margin (wrong minus true, over true).

import { writeFileSync } from "node:fs";
import { openChannel, CONDITIONS } from "./stego-channel.mjs";
import { ordinaryStall } from "../stego.mjs";
import { REGISTRY } from "../site/flowers/lib/registry.mjs";
import { createStillRenderer } from "../site/flowers/lib/engine.mjs";
import { renderStallImage, stallPng } from "../site/flowers/lib/stall.mjs";
import { bouquetDefs, sceneSeed, stallGrid, FRAME } from "../site/flowers/lib/composition.mjs";
import { FEATURES, instancesAt } from "../site/flowers/lib/bouquet-pack.mjs";
import { variants as variantsOf, featureOf } from "./stego-variants.mjs";
import { registerSentStall, tileMeans, predictMeans, meansDistance, leakOf, prepareTarget, targetDistance, clipMeans, fitClip, modelMeans, GLYPH_COVER, CELLS } from "../site/flowers/lib/robust.mjs";

const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
const STALLS = +arg("--stalls", 8);
const OUT = arg("--out", null);
const OWN_SEED = process.argv.includes("--own-seed");
const SCORE = arg("--score", "pixels");
// fixed stalls: --tag <hex> gives view tags <hex><k as 4 hex>, so runs compare
const TAG = arg("--tag", null);
const tagOf = (k) => `${TAG}${k.toString(16).padStart(4, "0")}`.padStart(16, "0");

// area weights: output pixel X covers input [(X - o) / s - c, (X + 1 - o) / s - c)
function weights(outStart, outLen, o, s, c, inLen) {
  const ws = [];
  for (let X = outStart; X < outStart + outLen; X++) {
    const a = (X - o) / s - c, b = (X + 1 - o) / s - c, list = [];
    for (let i = Math.floor(a); i < Math.ceil(b); i++) {
      if (i < 0 || i >= inLen) continue;
      const w = Math.min(b, i + 1) - Math.max(a, i);
      if (w > 0) list.push(i, w * s);
    }
    ws.push(list);
  }
  return ws;
}

// the tile (FRAME size, RGBA) resized onto region r of the damaged picture
function simulate(tile, r) {
  const W = FRAME.width, tmp = new Float32Array(r.w * FRAME.height * 3), out = new Float32Array(r.w * r.h * 3);
  for (let y = 0; y < FRAME.height; y++) {
    for (let x = 0; x < r.w; x++) {
      const l = r.wx[x];
      let R = 0, G = 0, B = 0;
      for (let k = 0; k < l.length; k += 2) { const i = (y * W + l[k]) * 4, w = l[k + 1]; R += tile[i] * w; G += tile[i + 1] * w; B += tile[i + 2] * w; }
      const o = (y * r.w + x) * 3; tmp[o] = R; tmp[o + 1] = G; tmp[o + 2] = B;
    }
  }
  for (let y = 0; y < r.h; y++) {
    const l = r.wy[y];
    for (let x = 0; x < r.w; x++) {
      let R = 0, G = 0, B = 0;
      for (let k = 0; k < l.length; k += 2) { const i = (l[k] * r.w + x) * 3, w = l[k + 1]; R += tmp[i] * w; G += tmp[i + 1] * w; B += tmp[i + 2] * w; }
      const o = (y * r.w + x) * 3; out[o] = R; out[o + 1] = G; out[o + 2] = B;
    }
  }
  return blur(out, r.w, r.h);
}

function blur(a, w, h) {
  const t = new Float32Array(a.length), o = new Float32Array(a.length);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) for (let c = 0; c < 3; c++) {
    let s = 0, n = 0;
    for (let d = -1; d <= 1; d++) { const xx = x + d; if (xx >= 0 && xx < w) { s += a[(y * w + xx) * 3 + c]; n++; } }
    t[(y * w + x) * 3 + c] = s / n;
  }
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) for (let c = 0; c < 3; c++) {
    let s = 0, n = 0;
    for (let d = -1; d <= 1; d++) { const yy = y + d; if (yy >= 0 && yy < h) { s += t[(yy * w + x) * 3 + c]; n++; } }
    o[(y * w + x) * 3 + c] = s / n;
  }
  return o;
}

function region(img, cell) {
  const ox = img.offsetX, oy = img.offsetY, sx = img.scaleX, sy = img.scaleY;
  const X0 = Math.floor(ox + cell.x * sx), X1 = Math.ceil(ox + (cell.x + cell.width) * sx);
  const Y0 = Math.floor(oy + cell.y * sy), Y1 = Math.ceil(oy + (cell.y + cell.height) * sy);
  const r = { x: X0, y: Y0, w: X1 - X0, h: Y1 - Y0 };
  r.wx = weights(X0, r.w, ox, sx, cell.x, FRAME.width);
  r.wy = weights(Y0, r.h, oy, sy, cell.y, FRAME.height);
  const t = new Float32Array(r.w * r.h * 3);
  for (let y = 0; y < r.h; y++) for (let x = 0; x < r.w; x++) {
    const i = ((Y0 + y) * img.width + X0 + x) * 4, o = (y * r.w + x) * 3;
    t[o] = img.data[i]; t[o + 1] = img.data[i + 1]; t[o + 2] = img.data[i + 2];
  }
  r.target = blur(t, r.w, r.h);
  return r;
}

const ssd = (a, b) => { let s = 0; for (let i = 0; i < a.length; i++) { const d = a[i] - b[i]; s += d * d; } return s; };


const ch = await openChannel();
if (!ch) { console.log("SKIP: no browser (playwright-core / chromium not found)"); process.exit(0); }
const renderer = await createStillRenderer(REGISTRY);
const conds = Object.keys(CONDITIONS);
const stats = {}; // feature -> cond -> { n, wins, margins[] }
let seedState = 0x9e3779b9;
const rnd = () => { seedState = (seedState * 1664525 + 1013904223) >>> 0; return seedState / 2 ** 32; };
const t0 = Date.now();

for (let k = 0; k < STALLS; k++) {
  const st = await ordinaryStall(TAG ? tagOf(k) : null);
  const { values, shape } = st;
  const img = (await renderStallImage(values, shape, { renderer })).image;
  const png = await stallPng(img);
  const grid = stallGrid(shape.length);
  const damaged = {};
  for (const c of conds) damaged[c] = await ch.degrade(png, CONDITIONS[c]);
  if (SCORE === "cells") {
    const regs = Object.fromEntries(conds.map((c) => [c, registerSentStall(damaged[c])]));
    const leaks = Object.fromEntries(conds.map((c) => [c, leakOf(regs[c])]));
    for (let b = 0; b < shape.length; b++) {
      const obs = Object.fromEntries(conds.map((c) => [c, tileMeans(damaged[c], regs[c], b)]));
      // own seed: the candidate's own jitter, exact ink; else jitter off, expected ink
      const grid = (vals) => renderer.cells(bouquetDefs(vals, shape, b), OWN_SEED ? { seed: sceneSeed(vals, shape, b) } : { seed: "kf-read", jitter: false }).cells;
      const YCC = process.env.KF_SCORE_RGB !== "1";
      const tgt = Object.fromEntries(conds.map((c) => [c, prepareTarget(obs[c])]));
      const CLIP = process.env.KF_NO_CLIP !== "1";
      const truth = grid(values);
      const cover = OWN_SEED ? GLYPH_COVER : undefined;
      // the clip weight, fitted on the truth (the reader fits it on its first guess)
      const alpha = Object.fromEntries(conds.map((c) => [c, CLIP ? fitClip(obs[c], predictMeans(truth, leaks[c], null, null, cover), clipMeans(truth, leaks[c], null, cover)) : 0]));
      if (b === 0 && CLIP) console.error(`  clip weight: ${conds.map((c) => `${c} ${alpha[c].toFixed(2)}`).join(", ")}`);
      const dist = (cells, c) => {
        const P = modelMeans(cells, leaks[c], alpha[c], { exact: OWN_SEED });
        return YCC ? targetDistance(tgt[c], P) : meansDistance(obs[c], P);
      };
      const dTrue = Object.fromEntries(conds.map((c) => [c, dist(truth, c)]));
      const insts = [0, 1, 2].flatMap((lv) => instancesAt(lv, values, shape)).filter((i) => i.id.startsWith(`b${b}.`) && !i.id.endsWith(".template"));
      for (const inst of insts) {
        const f = featureOf(inst.id);
        for (const nv of variantsOf(values, shape, b, inst, rnd)) {
          const cells = grid(nv);
          for (const c of conds) {
            const dAlt = dist(cells, c);
            const s = ((stats[f] ??= {})[c] ??= { n: 0, wins: 0, margins: [] });
            s.n++;
            if (dAlt > dTrue[c]) s.wins++;
            s.margins.push((dAlt - dTrue[c]) / Math.max(1, dTrue[c]));
          }
        }
      }
    }
    console.error(`stall ${k + 1}/${STALLS} (${shape.length} bouquets) ${((Date.now() - t0) / 1000).toFixed(0)} s`);
    continue;
  }
  for (let b = 0; b < shape.length; b++) {
    const regions = Object.fromEntries(conds.map((c) => [c, region(damaged[c], grid.cells[b])]));
    const draw = (vals) => renderer.render(bouquetDefs(vals, shape, b), { seed: OWN_SEED ? sceneSeed(vals, shape, b) : "kf-read" }).image.data;
    const truthTile = draw(values);
    const dTrue = Object.fromEntries(conds.map((c) => [c, ssd(regions[c].target, simulate(truthTile, regions[c]))]));
    const insts = [0, 1, 2].flatMap((lv) => instancesAt(lv, values, shape)).filter((i) => i.id.startsWith(`b${b}.`) && !i.id.endsWith(".template"));
    for (const inst of insts) {
      const f = featureOf(inst.id);
      for (const nv of variantsOf(values, shape, b, inst, rnd)) {
        const tile = draw(nv);
        for (const c of conds) {
          const dAlt = ssd(regions[c].target, simulate(tile, regions[c]));
          const s = ((stats[f] ??= {})[c] ??= { n: 0, wins: 0, margins: [] });
          s.n++;
          if (dAlt > dTrue[c]) s.wins++;
          s.margins.push((dAlt - dTrue[c]) / Math.max(1, dTrue[c]));
        }
      }
    }
  }
  console.error(`stall ${k + 1}/${STALLS} (${shape.length} bouquets) ${((Date.now() - t0) / 1000).toFixed(0)} s`);
}

const quantile = (a, q) => { const s = a.slice().sort((x, y) => x - y); return s.length ? s[Math.floor(s.length * q)] : NaN; };
const tierOf = (f) => f === "species" ? "robust" : FEATURES.find((x) => x.id === f)?.tier ?? "?";
const summary = {};
console.log(`\nfeature (tier)            ${conds.map((c) => c.padStart(13)).join("")}`);
for (const f of Object.keys(stats).sort((a, b) => tierOf(a).localeCompare(tierOf(b)) || a.localeCompare(b))) {
  const row = conds.map((c) => {
    const s = stats[f][c];
    const r = { n: s.n, beat: s.wins / s.n, medianMargin: quantile(s.margins, 0.5), p5Margin: quantile(s.margins, 0.05), p1Margin: quantile(s.margins, 0.01), minMargin: quantile(s.margins, 0) };
    (summary[f] ??= { tier: tierOf(f) })[c] = r;
    return `${(100 * r.beat).toFixed(1)}%/${r.medianMargin.toFixed(2)}`.padStart(13);
  });
  console.log(`${`${f} (${tierOf(f)})`.padEnd(26)}${row.join("")}`);
}
console.log(`\ncells: share of wrong values the truth beats / median margin ((wrong - true) / true). ${((Date.now() - t0) / 1000).toFixed(0)} s`);
if (OUT) writeFileSync(OUT, JSON.stringify({ when: new Date().toISOString(), stalls: STALLS, ownSeed: OWN_SEED, score: SCORE, conditions: CONDITIONS, summary }, null, 1));
await ch.close();
renderer.destroy();
