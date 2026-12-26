// Hidden bouquets (STEGO-PLAN.md), S5: the robust reader.
//
// Reads a flower-stall picture after sharing: resized, JPEG-compressed, or
// screenshotted (shown smaller, on a page margin, under a status bar). The S4
// reader needs exact pixels; this one works on what is left.
//
// Step 1: registerStall finds the stall in the damaged
// picture. The stall is a black rectangle (composition.mjs stallGrid: fixed
// 48 px margin and gaps around fixed-size tiles), so:
//   a. coarse: grow a rectangle out from the picture's centre until each side
//      meets the page around it (a mostly light line) or the picture's edge;
//   b. fine: each side's exact, sub-pixel position from the integral of the
//      light-to-black step across it (any resampler or JPEG blur keeps the
//      integral of a step, so the edge sits where the light "mass" says);
//   c. which stall: the bouquet counts whose grid has the rectangle's aspect
//      ratio; counts that share a layout (7 and 8 bouquets) are told apart by
//      where the content sits (every bouquet stands on its tile's centre line).
// The result maps stall coordinates to picture pixels:
//   X = offsetX + x * scaleX,  Y = offsetY + y * scaleY.
//
// Step 2: the cell-means score (tileMeans, predictMeans, clipMeans, ...).
// Steps 3 to 5: readBouquetRobust / readStallRobust, the S4 search
// (reader.mjs searchBouquet) on that score, proved by the own-seed ratio
// (PROOF_RATIO); the envelope's check value and MAC stay the final word.
//
// Known limits (step 1): the stall must contain the picture's centre and be
// whole (not cropped), and the page around a screenshot must be light (or
// absent). A dark page is indistinguishable from the stall's own black frame
// by brightness alone; that case needs content-based registration (later).

import { stallGrid, FRAME } from "./composition.mjs";
import { STALL_RULE } from "./bouquet-pack.mjs";
import { GLYPHS, GLYPH_RAMP, GLYPH_W, GLYPH_H } from "./raster.mjs";
import { sceneSeed } from "./composition.mjs";
import { STEM_COUNTS, toCompositionString } from "./bouquet-pack.mjs";
import { searchBouquet, skippedBouquet, withinDrawings, makeTicker, guessDefs, guessValues, toImageData } from "./reader.mjs";
import { asciiJitterSeed, jitterStep } from "./engine.mjs";
import { makePrng } from "./phenotype.mjs";

// A page pixel: light and grey (a phone's page background, white or near it).
const isLight = (d, i) => {
  const r = d[i], g = d[i + 1], b = d[i + 2];
  const lo = Math.min(r, g, b), hi = Math.max(r, g, b);
  return lo > 170 && hi - lo < 48;
};
const lum = (d, i) => (d[i] + d[i + 1] + d[i + 2]) / 3;

function noStall(msg) {
  const err = new Error(msg);
  err.code = "STEGO_NO_STALL";
  return err;
}

// Share of light pixels on a column segment / row segment.
function colLight(img, x, y0, y1) {
  const d = img.data, W = img.width;
  let n = 0;
  for (let y = y0; y < y1; y++) if (isLight(d, (y * W + x) * 4)) n++;
  return n / Math.max(1, y1 - y0);
}
function rowLight(img, y, x0, x1) {
  const d = img.data, o = y * img.width;
  let n = 0;
  for (let x = x0; x < x1; x++) if (isLight(d, (o + x) * 4)) n++;
  return n / Math.max(1, x1 - x0);
}

// a. The coarse rectangle [L, R) x [T, B): grown from the centre while the
// next line out is mostly not page.
export function coarseRect(img) {
  const W = img.width, H = img.height;
  let L = Math.floor(W * 0.45), R = Math.ceil(W * 0.55), T = Math.floor(H * 0.45), B = Math.ceil(H * 0.55);
  for (let moved = true; moved;) {
    moved = false;
    while (L > 0 && colLight(img, L - 1, T, B) < 0.5) { L--; moved = true; }
    while (R < W && colLight(img, R, T, B) < 0.5) { R++; moved = true; }
    while (T > 0 && rowLight(img, T - 1, L, R) < 0.5) { T--; moved = true; }
    while (B < H && rowLight(img, B, L, R) < 0.5) { B++; moved = true; }
  }
  return { L, R, T, B };
}

// Mean brightness of column x over rows [y0, y1), or of row y over [x0, x1).
function colMean(img, x, y0, y1) {
  const d = img.data, W = img.width;
  let s = 0;
  for (let y = y0; y < y1; y++) s += lum(d, (y * W + x) * 4);
  return s / Math.max(1, y1 - y0);
}
function rowMean(img, y, x0, x1) {
  const d = img.data, o = y * img.width;
  let s = 0;
  for (let x = x0; x < x1; x++) s += lum(d, (o + x) * 4);
  return s / Math.max(1, x1 - x0);
}

// b. One side's sub-pixel position. `at(k)` is the mean brightness of line k
// (a column or a row along the side), `edge` the coarse boundary (the first
// stall line, or for a far side the first page line), `n` the line count,
// `dir` -1 when the page is below edge (left / top), +1 when above (right /
// bottom). Returns the continuous coordinate of the stall's edge.
const HALF = 4;   // half-width of the integration window, in lines
function subEdge(at, edge, n, dir) {
  if (dir < 0 ? edge <= 0 : edge >= n) return dir < 0 ? 0 : n;   // the picture's own edge
  // window [a, b] across the step; page level from beyond it, black from inside
  const a = Math.max(0, edge - HALF), b = Math.min(n - 1, edge + HALF - 1);
  const pageLines = [], blackLines = [];
  for (let k = 1; k <= 3; k++) {
    const p = dir < 0 ? a - k : b + k, q = dir < 0 ? b + k : a - k;
    if (p >= 0 && p < n) pageLines.push(at(p));
    if (q >= 0 && q < n) blackLines.push(at(q));
  }
  if (!pageLines.length || !blackLines.length) return edge;
  const P = pageLines.reduce((s, v) => s + v, 0) / pageLines.length;
  const K = blackLines.reduce((s, v) => s + v, 0) / blackLines.length;
  if (P - K < 30) return edge;   // no clear step: keep the coarse line
  let light = 0;
  for (let k = a; k <= b; k++) light += Math.min(1, Math.max(0, (at(k) - K) / (P - K)));
  return dir < 0 ? a + light : b + 1 - light;
}

export function fineRect(img, { L, R, T, B }) {
  // integrate along the side's middle 80%, clear of the corners
  const my = Math.round((B - T) * 0.1), mx = Math.round((R - L) * 0.1);
  const col = (x) => colMean(img, x, T + my, B - my);
  const row = (y) => rowMean(img, y, L + mx, R - mx);
  return {
    left: subEdge(col, L, img.width, -1),
    right: subEdge(col, R, img.width, +1),
    top: subEdge(row, T, img.height, -1),
    bottom: subEdge(row, B, img.height, +1),
  };
}

// c. Content per stall column x (in stall units, one bin per 12 px), summed
// over a row band of the stall, after the found mapping.
function columnContent(img, m, gw, y0, y1, black) {
  const BIN = 12, bins = new Float64Array(Math.ceil(gw / BIN));
  const d = img.data, W = img.width;
  const Y0 = Math.max(0, Math.floor(m.offsetY + y0 * m.scaleY)), Y1 = Math.min(img.height, Math.ceil(m.offsetY + y1 * m.scaleY));
  const X0 = Math.max(0, Math.floor(m.offsetX)), X1 = Math.min(W, Math.ceil(m.offsetX + gw * m.scaleX));
  for (let Y = Y0; Y < Y1; Y++) {
    for (let X = X0; X < X1; X++) {
      const v = lum(d, (Y * W + X) * 4) - black;
      if (v <= 8) continue;
      const x = (X + 0.5 - m.offsetX) / m.scaleX;
      const k = Math.floor(x / BIN);
      if (k >= 0 && k < bins.length) bins[k] += v;
    }
  }
  return { bins, BIN };
}

// How well a grid's tiles explain where the content sits: per tile row, the
// share of the row band's content that falls within +-WIN of a tile's centre
// line, and the emptiest tile's share of the content (every tile has a
// bouquet). Score = the worst row's share, 0 when any tile is empty.
const WIN = 230;
function layoutScore(img, m, g, black) {
  const rows = new Map();
  for (const c of g.cells) (rows.get(c.y) ?? rows.set(c.y, []).get(c.y)).push(c);
  let worst = 1;
  for (const [y, cells] of rows) {
    const { bins, BIN } = columnContent(img, m, g.width, y, y + FRAME.height, black);
    let total = 0, near = 0;
    const per = cells.map(() => 0);
    for (let k = 0; k < bins.length; k++) {
      total += bins[k];
      const x = (k + 0.5) * BIN;
      const j = cells.findIndex((c) => Math.abs(x - (c.x + FRAME.baseX)) <= WIN);
      if (j >= 0) { near += bins[k]; per[j] += bins[k]; }
    }
    if (!total) return 0;
    if (Math.min(...per) < total * 0.02) return 0;
    worst = Math.min(worst, near / total);
  }
  return worst;
}

/**
 * Find the stall in a (possibly damaged) picture {width, height, data}.
 * Returns { count, grid, scaleX, scaleY, offsetX, offsetY, rect, score }.
 * Throws STEGO_NO_STALL when no stall layout fits.
 */
export function registerStall(img, { counts = null } = {}) {
  const coarse = coarseRect(img);
  if (coarse.R - coarse.L < 32 || coarse.B - coarse.T < 32) throw noStall("no stall-sized dark rectangle in the picture");
  const rect = fineRect(img, coarse);
  const w = rect.right - rect.left, h = rect.bottom - rect.top;
  const tryCounts = counts ?? range(1, 16);
  const fits = [];
  for (const count of tryCounts) {
    const g = stallGrid(count);
    const aspect = (w / h) / (g.width / g.height);
    if (Math.abs(aspect - 1) > 0.015) continue;
    const m = { scaleX: w / g.width, scaleY: h / g.height, offsetX: rect.left, offsetY: rect.top };
    // the stall's black level, from the middle of its own top margin
    const black = rowMean(img, Math.min(img.height - 1, Math.floor(rect.top + 24 * m.scaleY)), Math.ceil(rect.left), Math.floor(rect.right));
    const score = layoutScore(img, m, g, black);
    fits.push({ count, grid: g, ...m, rect, score });
  }
  if (!fits.length) throw noStall("not a flower-stall picture (no stall layout has its shape)");
  fits.sort((a, b) => b.score - a.score);
  const best = fits[0];
  if (best.score < 0.6) throw noStall("not a flower-stall picture (the content does not sit on a stall layout)");
  if (fits.length > 1 && fits[1].score > best.score - 0.1) throw noStall("the picture fits more than one stall layout");
  return best;
}

/** Same, limited to the stall sizes a sender can draw (D13). */
export const registerSentStall = (img) => registerStall(img, { counts: STALL_RULE.bouquets });

function range(a, b) { const out = []; for (let i = a; i <= b; i++) out.push(i); return out; }

/* ---------------- area resampling (shared with the score, step 2) ---------------- */

// Area weights of a resize by s placed at offset o: output pixel X covers the
// input interval [(X - o) / s, (X + 1 - o) / s). Returns per output pixel a
// flat list [inputIndex, weight, ...] whose weights sum to 1 inside the input.
export function areaWeights(outLen, o, s, inLen) {
  const ws = [];
  for (let X = 0; X < outLen; X++) {
    const a = (X - o) / s, b = (X + 1 - o) / s, list = [];
    for (let i = Math.floor(a); i < Math.ceil(b); i++) {
      if (i < 0 || i >= inLen) continue;
      const wt = Math.min(b, i + 1) - Math.max(a, i);
      if (wt > 0) list.push(i, wt * s);
    }
    ws.push(list);
  }
  return ws;
}

/**
 * Resize an RGBA picture by (sx, sy) with exact area weights and place it at
 * (ox, oy) on an outW x outH canvas filled with `bg` [r, g, b]: a model of
 * sharing, for tests that run without a browser.
 */
export function resizeOnto(src, { sx, sy, ox = 0, oy = 0, outW, outH, bg = [0, 0, 0] }) {
  const wx = areaWeights(outW, ox, sx, src.width), wy = areaWeights(outH, oy, sy, src.height);
  const tmp = new Float32Array(outW * src.height * 4);
  const s = src.data, W = src.width;
  for (let y = 0; y < src.height; y++) {
    for (let X = 0; X < outW; X++) {
      const l = wx[X];
      let r = 0, g = 0, b = 0, a = 0;
      for (let k = 0; k < l.length; k += 2) { const i = (y * W + l[k]) * 4, wt = l[k + 1]; r += s[i] * wt; g += s[i + 1] * wt; b += s[i + 2] * wt; a += wt; }
      const o = (y * outW + X) * 4;
      tmp[o] = r; tmp[o + 1] = g; tmp[o + 2] = b; tmp[o + 3] = a;
    }
  }
  const out = new Uint8ClampedArray(outW * outH * 4);
  for (let Y = 0; Y < outH; Y++) {
    const l = wy[Y];
    for (let X = 0; X < outW; X++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let k = 0; k < l.length; k += 2) { const i = (l[k] * outW + X) * 4, wt = l[k + 1]; r += tmp[i] * wt; g += tmp[i + 1] * wt; b += tmp[i + 2] * wt; a += tmp[i + 3] * wt; }
      const o = (Y * outW + X) * 4;
      out[o] = r + bg[0] * (1 - a); out[o + 1] = g + bg[1] * (1 - a); out[o + 2] = b + bg[2] * (1 - a); out[o + 3] = 255;
    }
  }
  return { width: outW, height: outH, data: out };
}

/* ---------------- step 2: the cell-means score ---------------- */
//
// Every tile is 130 x 130 character cells of 6 x 10 px, each one glyph in one
// flat colour on black (raster.mjs). A cell's mean colour is its colour times
// its glyph's ink coverage, and means survive resizing and mostly JPEG. So a
// candidate is scored without drawing a single pixel: its cell grid
// (renderer.cells, the S4 fast path, character jitter off) times the expected
// ink of each ramp character under the jitter, against the damaged picture's
// own cell means, integrated with exact area weights at the registered scale.


export const COLS = 130, ROWS = 130, CW = 6, CH = 10, CELLS = COLS * ROWS;

// ink coverage per ramp index, and its expectation under the still jitter
// (engine.mjs jitterStep: down when j < 0.08, up when j > 0.94)
export const GLYPH_COVER = Object.freeze([...GLYPH_RAMP].map((c) => GLYPHS[c].reduce((s, v) => s + v, 0) / (GLYPH_W * GLYPH_H)));
const LAST = GLYPH_COVER.length - 1;
export const JITTER_COVER = Object.freeze(GLYPH_COVER.map((_, i) =>
  0.08 * GLYPH_COVER[Math.max(0, i - 1)] + 0.86 * GLYPH_COVER[i] + 0.06 * GLYPH_COVER[Math.min(LAST, i + 1)]));

// Per output index k (cells), the picture pixels [P0, P1) it overlaps and
// their weights: cell k covers stall [base + k * size, base + (k + 1) * size),
// i.e. picture [o + (base + k size) s, o + (base + (k + 1) size) s).
function cellWeights(n, base, size, o, s, picLen) {
  const out = [];
  for (let k = 0; k < n; k++) {
    const a = o + (base + k * size) * s, b = o + (base + (k + 1) * size) * s;
    const list = [];
    for (let P = Math.floor(a); P < Math.ceil(b); P++) {
      if (P < 0 || P >= picLen) continue;
      const w = Math.min(b, P + 1) - Math.max(a, P);
      if (w > 0) list.push(P, w / (b - a));
    }
    out.push(list);
  }
  return out;
}

/**
 * The observed cell means of tile `index` of a registered stall:
 * Float32Array(CELLS * 3), RGB per cell in row order.
 */
export function tileMeans(img, reg, index) {
  const cell = reg.grid.cells[index];
  const wx = cellWeights(COLS, cell.x, CW, reg.offsetX, reg.scaleX, img.width);
  const wy = cellWeights(ROWS, cell.y, CH, reg.offsetY, reg.scaleY, img.height);
  const d = img.data, W = img.width;
  // rows of the picture the tile touches, collapsed to cell columns first
  const Y0 = wy[0][0] ?? 0, Y1 = (wy[ROWS - 1].at(-2) ?? Y0) + 1;
  const tmp = new Float32Array((Y1 - Y0) * COLS * 3);
  for (let Y = Y0; Y < Y1; Y++) {
    const row = Y * W;
    for (let c = 0; c < COLS; c++) {
      const l = wx[c];
      let r = 0, g = 0, b = 0;
      for (let k = 0; k < l.length; k += 2) { const i = (row + l[k]) * 4, w = l[k + 1]; r += d[i] * w; g += d[i + 1] * w; b += d[i + 2] * w; }
      const o = ((Y - Y0) * COLS + c) * 3;
      tmp[o] = r; tmp[o + 1] = g; tmp[o + 2] = b;
    }
  }
  const out = new Float32Array(CELLS * 3);
  for (let r = 0; r < ROWS; r++) {
    const l = wy[r];
    for (let c = 0; c < COLS; c++) {
      let R = 0, G = 0, B = 0;
      for (let k = 0; k < l.length; k += 2) { const i = ((l[k] - Y0) * COLS + c) * 3, w = l[k + 1]; R += tmp[i] * w; G += tmp[i + 1] * w; B += tmp[i + 2] * w; }
      const o = (r * COLS + c) * 3;
      out[o] = R; out[o + 1] = G; out[o + 2] = B;
    }
  }
  return out;
}

/**
 * How much light a resize leaks into the neighbouring cell, per side, as a
 * share of a cell (from the registered scale). An area resize by s spreads
 * each picture pixel over 1/s stall pixels: about (1/s) / 8 of a cell's width
 * crosses each edge; the browser's smoother filter roughly doubles that.
 * Untouched scale leaks nothing (JPEG's colour blocks are left as noise).
 */
export function leakOf(reg) {
  const lx = reg.scaleX > 0.999 ? 0 : Math.min(0.25, 2 / (8 * reg.scaleX * CW));
  const ly = reg.scaleY > 0.999 ? 0 : Math.min(0.25, 2 / (8 * reg.scaleY * CH));
  return { lx, ly };
}

/**
 * A candidate's predicted cell means from its cell grid (renderer.cells with
 * jitter: false): colour times expected ink, then the resize's leak.
 * `into` (Float32Array(CELLS * 3)) is reused when given.
 */
export function predictMeans(cells, { lx = 0, ly = 0 } = {}, into = null, tmp = null, cover = JITTER_COVER) {
  const out = into ?? new Float32Array(CELLS * 3);
  const t = lx || ly ? (tmp ?? new Float32Array(CELLS * 3)) : out;
  for (let p = 0, i = 0, o = 0; p < CELLS; p++, i += 4, o += 3) {
    const idx = cells[i + 3];
    if (!idx) { t[o] = t[o + 1] = t[o + 2] = 0; continue; }
    const k = cover[idx - 1];
    t[o] = cells[i] * k; t[o + 1] = cells[i + 1] * k; t[o + 2] = cells[i + 2] * k;
  }
  if (!lx && !ly) return out;
  // separable [l, 1 - 2l, l], horizontal into out, then vertical back into t, copy
  const cx = 1 - 2 * lx, cy = 1 - 2 * ly;
  for (let r = 0; r < ROWS; r++) {
    for (let c = 0; c < COLS; c++) {
      const o = (r * COLS + c) * 3;
      for (let ch = 0; ch < 3; ch++) {
        const L = c > 0 ? t[o - 3 + ch] : 0, R = c < COLS - 1 ? t[o + 3 + ch] : 0;
        out[o + ch] = cx * t[o + ch] + lx * (L + R);
      }
    }
  }
  const S = COLS * 3;
  for (let r = 0; r < ROWS; r++) {
    for (let c = 0; c < COLS; c++) {
      const o = (r * COLS + c) * 3;
      for (let ch = 0; ch < 3; ch++) {
        const U = r > 0 ? out[o - S + ch] : 0, D = r < ROWS - 1 ? out[o + S + ch] : 0;
        t[o + ch] = cy * out[o + ch] + ly * (U + D);
      }
    }
  }
  out.set(t);
  return out;
}

/** Summed squared difference of two cell-mean grids (optionally one box only). */
export function meansDistance(a, b, box = null) {
  let s = 0;
  if (!box) {
    for (let i = 0; i < a.length; i++) { const d = a[i] - b[i]; s += d * d; }
    return s;
  }
  for (let r = box.r0; r <= box.r1; r++) {
    for (let i = (r * COLS + box.c0) * 3, e = (r * COLS + box.c1 + 1) * 3; i < e; i++) { const d = a[i] - b[i]; s += d * d; }
  }
  return s;
}

// JPEG keeps brightness sharp but stores colour at half resolution in coarse
// blocks, so colour detail finer than a few cells is lost (finding F23). The
// score therefore compares brightness cell by cell and colour after a box blur
// over 3 x 3 cells, on both sides alike: Y, Cb, Cr (BT.601), colour blurred.
const toYcc = (m) => {
  const y = new Float32Array(CELLS), cb = new Float32Array(CELLS), cr = new Float32Array(CELLS);
  for (let p = 0, i = 0; p < CELLS; p++, i += 3) {
    const R = m[i], G = m[i + 1], B = m[i + 2];
    y[p] = 0.299 * R + 0.587 * G + 0.114 * B;
    cb[p] = -0.168736 * R - 0.331264 * G + 0.5 * B;
    cr[p] = 0.5 * R - 0.418688 * G - 0.081312 * B;
  }
  return { y, cb, cr };
};
function box3(a, t = new Float32Array(CELLS), o = new Float32Array(CELLS)) {
  for (let r = 0; r < ROWS; r++) {
    const row = r * COLS;
    for (let c = 0; c < COLS; c++) {
      let s = a[row + c], n = 1;
      if (c > 0) { s += a[row + c - 1]; n++; }
      if (c < COLS - 1) { s += a[row + c + 1]; n++; }
      t[row + c] = s / n;
    }
  }
  for (let r = 0; r < ROWS; r++) {
    for (let c = 0; c < COLS; c++) {
      const p = r * COLS + c;
      let s = t[p], n = 1;
      if (r > 0) { s += t[p - COLS]; n++; }
      if (r < ROWS - 1) { s += t[p + COLS]; n++; }
      o[p] = s / n;
    }
  }
  return o;
}

/** The observed means made ready for scoring (once per tile). */
export function prepareTarget(obs) {
  const { y, cb, cr } = toYcc(obs);
  return { y, cb: box3(cb), cr: box3(cr) };
}

/**
 * Distance of predicted means P (predictMeans) from a prepared target:
 * brightness per cell plus blurred colour, summed squares (optionally inside
 * a cell box { r0, r1, c0, c1 } only).
 */
export function targetDistance(T, P, box = null) {
  const C = toYcc(P);
  const cb = box3(C.cb), cr = box3(C.cr);
  const r0 = box ? box.r0 : 0, r1 = box ? box.r1 : ROWS - 1, c0 = box ? box.c0 : 0, c1 = box ? box.c1 : COLS - 1;
  let s = 0;
  for (let r = r0; r <= r1; r++) {
    for (let p = r * COLS + c0, e = r * COLS + c1; p <= e; p++) {
      const dy = T.y[p] - C.y[p], db = T.cb[p] - cb[p], dr = T.cr[p] - cr[p];
      s += dy * dy + db * db + dr * dr;
    }
  }
  return s;
}

// JPEG's colour clipping (finding F23). JPEG stores colour (Cb, Cr) blurred
// over its 2 x 2 subsampling and coarse blocks but brightness per pixel. In a
// character cell the glyph's colour spreads onto the black pixels around it,
// and where that gives a channel below zero the decoder clips it to zero: the
// cell's mean comes back desaturated (mimosa yellow's blue channel rises from
// 11 to 36, so yellow reads as the paler colorway). clipMeans predicts a cell
// mean under that model: brightness kept per pixel, colour replaced by the
// cell's mean colour (mixed a little with its neighbours'), clipped, averaged.
// The reader mixes it with the plain prediction by a weight fitted per
// picture (fitClip): 0 when there was no JPEG, near 1 at full-size JPEG.
const CLIP_OWN = 0.7;   // share of a cell's own colour in the colour it decodes with
export function clipMeans(cells, { lx = 0, ly = 0 } = {}, into = null, cover = JITTER_COVER) {
  const out = into ?? new Float32Array(CELLS * 3);
  const cb = new Float32Array(CELLS), cr = new Float32Array(CELLS), yg = new Float32Array(CELLS), f = new Float32Array(CELLS);
  for (let p = 0, i = 0; p < CELLS; p++, i += 4) {
    const idx = cells[i + 3];
    if (!idx) continue;
    const R = cells[i], G = cells[i + 1], B = cells[i + 2], k = cover[idx - 1];
    f[p] = k;
    yg[p] = 0.299 * R + 0.587 * G + 0.114 * B;
    cb[p] = k * (-0.168736 * R - 0.331264 * G + 0.5 * B);
    cr[p] = k * (0.5 * R - 0.418688 * G - 0.081312 * B);
  }
  const nb = box3(cb), nr = box3(cr);
  const clip = (v) => (v < 0 ? 0 : v > 255 ? 255 : v);
  for (let p = 0, o = 0; p < CELLS; p++, o += 3) {
    const b = CLIP_OWN * cb[p] + (1 - CLIP_OWN) * nb[p], r = CLIP_OWN * cr[p] + (1 - CLIP_OWN) * nr[p];
    const dR = 1.402 * r, dG = -0.344136 * b - 0.714136 * r, dB = 1.772 * b;
    const k = f[p], Y = yg[p];
    out[o] = k * clip(Y + dR) + (1 - k) * clip(dR);
    out[o + 1] = k * clip(Y + dG) + (1 - k) * clip(dG);
    out[o + 2] = k * clip(Y + dB) + (1 - k) * clip(dB);
  }
  if (lx || ly) return leakBlur(out, lx, ly);
  return out;
}

function leakBlur(m, lx, ly) {
  const t = new Float32Array(m.length);
  const cx = 1 - 2 * lx, cy = 1 - 2 * ly, S = COLS * 3;
  for (let r = 0; r < ROWS; r++) for (let c = 0; c < COLS; c++) {
    const o = (r * COLS + c) * 3;
    for (let ch = 0; ch < 3; ch++) t[o + ch] = cx * m[o + ch] + lx * ((c > 0 ? m[o - 3 + ch] : 0) + (c < COLS - 1 ? m[o + 3 + ch] : 0));
  }
  for (let r = 0; r < ROWS; r++) for (let c = 0; c < COLS; c++) {
    const o = (r * COLS + c) * 3;
    for (let ch = 0; ch < 3; ch++) m[o + ch] = cy * t[o + ch] + ly * ((r > 0 ? t[o - S + ch] : 0) + (r < ROWS - 1 ? t[o + S + ch] : 0));
  }
  return m;
}

/** The clip weight in [0, 1] that best explains observed means O from a guess's plain (P0) and clipped (P1) predictions. */
export function fitClip(O, P0, P1) {
  let num = 0, den = 0;
  for (let i = 0; i < O.length; i++) { const d = P1[i] - P0[i]; num += (O[i] - P0[i]) * d; den += d * d; }
  return den > 0 ? Math.min(1, Math.max(0, num / den)) : 0;
}

/**
 * A candidate's prediction with clip weight a: (1 - a) plain + a clipped.
 * exact: the cells carry their own jitter (drawn with the candidate's own
 * scene seed), so use each character's exact ink, not the expectation.
 */
export function modelMeans(cells, leak, a, { into = null, exact = false } = {}) {
  const cover = exact ? GLYPH_COVER : JITTER_COVER;
  const P0 = predictMeans(cells, leak, into, null, cover);
  if (!a) return P0;
  const P1 = clipMeans(cells, leak, null, cover);
  for (let i = 0; i < P0.length; i++) P0[i] += a * (P1[i] - P0[i]);
  return P0;
}

/* ---------------- step 3: the robust reader ---------------- */

// The shape-only score ("mask") for the structure stage, where the probe
// species' colours are wrong: per cell, is it lit? On the damaged picture a
// soft answer from the cell's brightness (a lit cell can be as dim as 1 to 3
// of 255, an empty one next to a lit one picks up 5 to 20 under JPEG and
// resizing), on the candidate its lit cells with the resize's leak.
const MASK_LO = 3, MASK_HI = 10;

// The proof (step 4): a guess is taken when its own scene seed (its own
// character jitter, exact ink) explains the picture clearly better than the
// reader's fixed seed: r = d(own seed) / d(fixed seed) below PROOF_RATIO.
// Measured over 2 stalls x 11 conditions (ratio-run1): the truth's r is at
// most 0.83 (75% resize), every one of 1,922 single wrong values' at least
// 0.999. A wrong feature changes the scene seed, so every cell's jitter,
// which the picture does not show. The envelope's check value and MAC are
// still the final word (D12).
export const PROOF_RATIO = 0.92;
// the tie filter's bar (cheaper, approximate scoring; wrong values sit near 1)
const FILTER_RATIO = 0.97;

// Tie combinations tried per call, fewest changes first. Each is a jitter
// replay onto the shared cell grid (near ties patched in) plus a scoring
// (~3 ms); only those that pass get the proof's real render.
const ROBUST_TIE_COMBOS = 1024;

function cellBox(def, k) {
  return {
    c0: Math.max(0, Math.floor((def.x - def.L * k) / CW)), c1: Math.min(COLS - 1, Math.ceil((def.x + def.L * k) / CW)),
    r0: Math.max(0, Math.floor((def.y - def.L * k) / CH)), r1: Math.min(ROWS - 1, Math.ceil((def.y + def.L * k) / CH)),
  };
}

function leakBlur1(m, lx, ly) {
  if (!lx && !ly) return m;
  const t = new Float32Array(CELLS), cx = 1 - 2 * lx, cy = 1 - 2 * ly;
  for (let r = 0; r < ROWS; r++) for (let c = 0, p = r * COLS; c < COLS; c++, p++) t[p] = cx * m[p] + lx * ((c > 0 ? m[p - 1] : 0) + (c < COLS - 1 ? m[p + 1] : 0));
  for (let r = 0; r < ROWS; r++) for (let c = 0, p = r * COLS; c < COLS; c++, p++) m[p] = cy * t[p] + ly * ((r > 0 ? t[p - COLS] : 0) + (r < ROWS - 1 ? t[p + COLS] : 0));
  return m;
}

/**
 * Read one bouquet of a registered, damaged stall picture (S5).
 *   renderer: createStillRenderer(...)
 *   img, reg: the picture and registerStall(img)
 *   b:        the bouquet's index in its stall
 * Returns readBouquet's { ok, n, values, string, renders, tries, stages }
 * plus ratio (the proof ratio of the accepted guess, or the lowest seen).
 */
export async function readBouquetRobust(renderer, img, reg, b, { stems = STEM_COUNTS, onRender, yieldEvery = 8, maxStarts = 3, heightRetry = true, ratio = PROOF_RATIO, maxTieCombos = ROBUST_TIE_COMBOS } = {}) {
  const O = tileMeans(img, reg, b), T = prepareTarget(O), leak = leakOf(reg);
  const tm = new Float32Array(CELLS);
  for (let p = 0; p < CELLS; p++) tm[p] = Math.min(1, Math.max(0, (T.y[p] - MASK_LO) / (MASK_HI - MASK_LO)));
  const t = makeTicker({ onRender, yieldEvery });
  const cellsOf = async (g, seed = "kf-read", jitter = false) => {
    const { cells } = renderer.cells(guessDefs(b, g), { seed, jitter });
    await t.tick();
    return cells;
  };
  // the prediction with the clip weight fitted to this candidate
  const fitted = (cells, exact = false) => {
    const cover = exact ? GLYPH_COVER : JITTER_COVER;
    const P0 = predictMeans(cells, leak, null, null, cover), P1 = clipMeans(cells, leak, null, cover);
    const a = fitClip(O, P0, P1);
    if (a) for (let i = 0; i < P0.length; i++) P0[i] += a * (P1[i] - P0[i]);
    return P0;
  };
  const maskDist = (cells) => {
    const m = new Float32Array(CELLS);
    for (let p = 0; p < CELLS; p++) m[p] = cells[p * 4 + 3] ? 1 : 0;
    leakBlur1(m, leak.lx, leak.ly);
    let s = 0;
    for (let p = 0; p < CELLS; p++) { const d = m[p] - tm[p]; s += d * d; }
    return s;
  };
  // the same guess is scored many times over a search: cache by its signature
  const sig = (g) => `${g.n}|${g.h}|${g.species.join(",")}|${JSON.stringify(g.feats)}`;
  const memo = new Map();
  // the last few cell grids (jitter off), for score.cellChanges
  const recent = new Map();
  const gridOf = async (g) => {
    const k = sig(g);
    if (recent.has(k)) return recent.get(k);
    const cells = await cellsOf(g);
    recent.set(k, cells);
    if (recent.size > 64) recent.delete(recent.keys().next().value);
    return cells;
  };
  const score = async (g, metric = "full") => {
    const key = `${metric}|${sig(g)}`;
    if (memo.has(key)) return memo.get(key);
    const cells = await gridOf(g);
    const d = metric === "mask" ? maskDist(cells) : targetDistance(T, fitted(cells));
    if (memo.size > 50000) memo.clear();
    memo.set(key, d);
    return d;
  };
  // how many cells two guesses draw differently (a near tie by size: a leaf
  // that shows in a cell or two can score worse than none, F29)
  score.cellChanges = async (h, c) => {
    const a = await gridOf(h), z = await gridOf(c);
    let n = 0;
    for (let i = 0; i < a.length; i += 4) if (a[i] !== z[i] || a[i + 1] !== z[i + 1] || a[i + 2] !== z[i + 2] || a[i + 3] !== z[i + 3]) n++;
    return n;
  };
  score.slotsByResidual = async (g) => {
    const defs = guessDefs(b, g);
    const P = fitted(await cellsOf(g));
    return defs.map((def, s) => ({ s, r: targetDistance(T, P, cellBox(def, 1.2)) })).sort((x, y) => y.r - x.r).map((x) => x.s);
  };
  score.head = async (g, s) => {
    const defs = guessDefs(b, g);
    return targetDistance(T, fitted(await cellsOf(g)), cellBox(defs[s], 1.0));
  };
  let best = Infinity, proofs = 0;
  const proof = async (g) => {
    if (g.t === undefined) return null;
    const values = guessValues(b, g);
    const shape = [];
    shape[b] = g.n;
    const own = await cellsOf(g, sceneSeed(values, shape, b), true);
    const dO = targetDistance(T, fitted(own, true));
    const r = dO / (await score(g));
    proofs++;
    if (r < best) best = r;
    return r < ratio ? values : null;
  };
  // Tie combinations (createDecoder's tryTieCombos): a hidden feature changes
  // no cell, so every combination shares g's cell grid (jitter off) and
  // differs only in its scene seed, so its character jitter. The jitter is
  // replayed onto the shared grid (as S4 does) and the ratio taken on that,
  // without drawing; a combination that passes still goes to the proof.
  proof.baseCells = async (g) => {
    const cells = (await cellsOf(g)).slice();
    // the clip correction a * (clipped - plain) of g's own-seed prediction,
    // reused for every combination (the jitter barely moves it); the real
    // proof refits it
    const shape = [];
    shape[b] = g.n;
    const own0 = g.t === undefined ? cells : await cellsOf(g, sceneSeed(guessValues(b, g), shape, b), true);
    const P0 = predictMeans(own0, leak, null, null, GLYPH_COVER), P1 = clipMeans(own0, leak, null, GLYPH_COVER);
    const a = fitClip(O, P0, P1);
    const corr = new Float32Array(P0.length);
    if (a) for (let i = 0; i < P0.length; i++) corr[i] = a * (P1[i] - P0[i]);
    return { cells, dF: await score(g), own: new Uint8ClampedArray(cells.length), corr: a ? corr : null, pred: new Float32Array(P0.length) };
  };
  // a near tie's cells against the shared grid, as [byte index, r, g, b, a, ...]
  proof.patchOf = async (base, c) => {
    const cells = await cellsOf(c), src = base.cells, out = [];
    for (let i = 0; i < src.length; i += 4) {
      if (cells[i] !== src[i] || cells[i + 1] !== src[i + 1] || cells[i + 2] !== src[i + 2] || cells[i + 3] !== src[i + 3]) out.push(i, cells[i], cells[i + 1], cells[i + 2], cells[i + 3]);
    }
    return out;
  };
  proof.jitterMatches = (c, base, patches = []) => {
    if (c.t === undefined) return false;
    const shape = [];
    shape[b] = c.n;
    const rnd = makePrng(asciiJitterSeed(sceneSeed(guessValues(b, c), shape, b)));
    const own = base.own;
    own.set(base.cells);
    for (const p of patches) for (let k = 0; k < p.length; k += 5) { const i = p[k]; own[i] = p[k + 1]; own[i + 1] = p[k + 2]; own[i + 2] = p[k + 3]; own[i + 3] = p[k + 4]; }
    for (let i = 3; i < own.length; i += 4) if (own[i]) own[i] = jitterStep(own[i] - 1, rnd()) + 1;
    const P = predictMeans(own, leak, base.pred, null, GLYPH_COVER);
    if (base.corr) for (let i = 0; i < P.length; i++) P[i] += base.corr[i];
    // a looser bar than the proof's (the correction is approximate)
    return targetDistance(T, P) / base.dF < Math.max(FILTER_RATIO, ratio);
  };
  const res = await searchBouquet(score, proof, b, t, { stems, maxStarts, heightRetry, robust: true, maxTieCombos });
  return { ...res, ratio: best, proofs };
}

/**
 * Read a damaged flower-stall picture (S5): register it, then read every
 * bouquet robustly. Same result shape as readStall; a bouquet whose proof
 * fails is left out (an erasure for the envelope's parity), never guessed.
 */
export async function readStallRobust(src, { renderer, onProgress, stems, counts = null, maxUnread = Infinity, maxRenders = Infinity, ...opts } = {}) {
  const t0 = performance.now();
  const img = await toImageData(src);
  const reg = registerStall(img, { counts });
  const stemCounts = stems ?? (reg.count >= 2 ? STALL_RULE.stems : STEM_COUNTS);
  const shape = [], values = new Map(), bouquets = [];
  let renders = 0, unread = 0;
  for (let b = 0; b < reg.count; b++) {
    if (unread > maxUnread) { shape[b] = null; bouquets.push(skippedBouquet()); continue; }
    const res = await withinDrawings(maxRenders, (k) => onProgress?.({ bouquet: b, of: reg.count, renders: renders + k }),
      (onRender) => readBouquetRobust(renderer, img, reg, b, { stems: stemCounts, onRender, ...opts }));
    renders += res.renders;
    bouquets.push({ ok: res.ok, n: res.n ?? null, string: res.string ?? null, renders: res.renders, ratio: res.ratio, at: res.at ?? null, start: res.start ?? null, stages: res.stages, tries: res.tries, ...(res.gaveUp && { gaveUp: true }) });
    shape[b] = res.n ?? null;
    if (res.ok) for (const [k, v] of res.values) values.set(k, v); else unread++;
  }
  const ok = bouquets.every((x) => x.ok);
  return { ok, shape, values, bouquets, renders, reg, ms: Math.round(performance.now() - t0), composition: ok ? toCompositionString(values, shape) : null };
}
