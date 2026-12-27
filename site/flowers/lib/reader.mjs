// Hidden bouquets (STEGO-PLAN.md), S4: the exact reader.
//
// Reads an untouched flower-stall PNG (or one bouquet still) back to its
// composition, by analysis by synthesis: guess a bouquet, draw it with the
// same engine that drew the picture, compare, keep the better guess. No
// trained model and no new dependency; the engine is the codebook.
//
// How a picture is read:
//   1. findStall: the picture's size and its black gaps give the stall grid
//      (composition.mjs stallGrid: margin and gaps are fixed), so the tiles
//      are cut out exactly.
//   2. tileCells: every tile is 130 x 130 character cells. Since D14 the
//      characters are the in-app renderer's own glyphs (raster.mjs), each
//      drawn in one flat colour on a cleared cell, so every cell reads back
//      exactly: which character, and its colour. A cell with nothing but a
//      star dot is empty; a cell no glyph explains means the picture changed.
//   3. readBouquet, per tile, coarse to fine like the envelope's levels:
//        a. structure: stem count and height shape, from probe bouquets;
//        b. species slot by slot (every species any template allows there),
//           which also gives the template;
//        c. every per-stem feature (colorway, head size and tilt, blossoms,
//           leaves, stem), one stem at a time.
//      Since S4 every stem draws its free detail from its own streams
//      (composition.mjs stemStream), so changing one stem's feature changes
//      only that stem's cells and each decision is a local comparison, even
//      where heads overlap (finding F8).
//   4. Proof: the decoded bouquet is drawn in full (characters, stars and
//      all) and must equal the tile pixel for pixel. If it does not, the
//      reader tries the next structure guess and then a slower full search;
//      a bouquet that never matches is reported as unread, never guessed.
//
// Runs anywhere (D14): the still renderer and the PNG decoder are plain
// JavaScript, so the same reader works in Node and in every browser.

import {
  TEMPLATES, POOLS, FEATURES, STEM_COUNTS, HEIGHT_SHAPES, SPECIES_FACTS, STALL_RULE, toCompositionString,
} from "./bouquet-pack.mjs";
import { FRAME, stallGrid, stemDefs, sceneSeed, bouquetString } from "./composition.mjs";
import { createStillRenderer, asciiJitterSeed, jitterStep } from "./engine.mjs";
import { makePrng } from "./phenotype.mjs";
import { REGISTRY } from "./registry.mjs";
import { glyphCellAt } from "./raster.mjs";
import { decodePng } from "./png.mjs";

const COLS = 130, ROWS = 130, CW = 6, CH = 10;
const CELLS = COLS * ROWS;

// Per-cell distance: L1 over RGB, capped; a lit cell against an empty one
// costs the cap.
const CAP = 150;

// Per-stem features in the order the reader decides them: the biggest
// visual change first, so later, finer decisions see the right context.
const FEATURE_ORDER = ["colorway", "head-size", "head-tilt", "blossom-count", "leaf-count", "leaf-side", "leaf-length", "stem-curve", "stem-width"];
const STEM_FEATURES = FEATURE_ORDER.map((id) => FEATURES.find((f) => f.id === id));

// Probe bouquets for the structure guess: one mid-sized mass flower in every
// slot, a focal flower in the middle.
const PROBE_MASS = "carnation", PROBE_FOCAL = "peony";

// The head features a species candidate is fitted with, jointly, before the
// slow path compares candidates on the box around that head.
const HEAD_FEATURES = ["colorway", "head-size", "head-tilt", "blossom-count"];

// The most combinations of tied features tried for one bouquet (each costs
// a replay of the character jitter, microseconds).
const MAX_TIE_COMBOS = 1 << 20;

// The most points of the distance-0 plateau scanned for dependent ties (F20;
// each scan costs one cell render per feature value of the bouquet).
const MAX_TIE_POINTS = 24;

// How many runner-up species the slow path fits and proves per slot when the
// best head's proof fails (F18).
const ALT_SPECIES = 5;

// The features of one stem searched jointly when single changes cannot fix
// the picture (one extra leaf against one longer leaf, say).
const JOINT_FEATURES = ["leaf-count", "leaf-side", "leaf-length", "stem-curve", "stem-width"];

/* ---------------- picture in ---------------- */

// A PNG (Blob, File, ArrayBuffer or bytes) to pixels, with our own decoder
// (png.mjs): never through a canvas, which some browsers change on read
// (Brave's farbling, colour management). An ImageBitmap or a canvas still
// works, through a canvas, but is not exact in every browser.
export async function toImageData(src) {
  if (src && src.data && src.width && src.height) return src;
  if (src instanceof ArrayBuffer || ArrayBuffer.isView(src)) return decodePng(src instanceof ArrayBuffer ? new Uint8Array(src) : new Uint8Array(src.buffer, src.byteOffset, src.byteLength));
  if (typeof Blob !== "undefined" && src instanceof Blob) return decodePng(new Uint8Array(await src.arrayBuffer()));
  if (src && typeof src.getContext === "function") {
    return src.getContext("2d").getImageData(0, 0, src.width, src.height);
  }
  const canvas = document.createElement("canvas");
  canvas.width = src.width;
  canvas.height = src.height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(src, 0, 0);
  return ctx.getImageData(0, 0, src.width, src.height);
}

const lit = (d, i) => d[i] | d[i + 1] | d[i + 2];

// Is the stall rectangle (x, y, w, h) of the picture all black?
function blackRect(img, x, y, w, h) {
  const d = img.data, W = img.width;
  for (let yy = y; yy < y + h; yy++) {
    for (let xx = x; xx < x + w; xx++) if (lit(d, (yy * W + xx) * 4)) return false;
  }
  return true;
}

// The stall grid of a picture: the bouquet count whose grid has the picture's
// exact size, black outside every cell, and something drawn in every cell.
// (7 and 8 bouquets share one size; the black gaps tell them apart.)
export function findStall(img) {
  const found = [];
  for (let count = 1; count <= 16; count++) {
    const g = stallGrid(count);
    if (g.width !== img.width || g.height !== img.height) continue;
    if (!outsideBlack(img, g)) continue;
    if (!g.cells.every((c) => !blackRect(img, c.x, c.y + c.height - 140, c.width, 140))) continue;
    found.push(g);
  }
  if (found.length !== 1) {
    const err = new Error(found.length ? "the picture fits more than one stall grid" : "not an untouched flower-stall picture (size or layout does not match)");
    err.code = "STEGO_NO_STALL";
    throw err;
  }
  return found[0];
}

function outsideBlack(img, g) {
  // row bands between and around the cells, then column bands inside each row
  const d = img.data, W = img.width;
  const inCell = new Uint8Array(img.width * img.height);
  for (const c of g.cells) {
    for (let y = c.y; y < c.y + c.height; y++) inCell.fill(1, y * W + c.x, y * W + c.x + c.width);
  }
  for (let p = 0, i = 0; p < inCell.length; p++, i += 4) if (!inCell[p] && lit(d, i)) return false;
  return true;
}

// The 130 x 130 cell grid of one tile, read exactly (raster.mjs glyphs): per
// cell the character's RGB and ramp index + 1 (0 = empty; a lone star dot is
// empty, the engine's cell grid holds no stars). A cell no glyph explains is
// marked 255, which no drawing ever matches.
export function tileCells(img, cell) {
  const out = new Uint8ClampedArray(CELLS * 4);
  let unknown = 0;
  for (let r = 0; r < ROWS; r++) {
    for (let c = 0; c < COLS; c++) {
      const g = glyphCellAt(img.data, img.width, cell.x + c * CW, cell.y + r * CH);
      const o = (r * COLS + c) * 4;
      if (!g) { out[o + 3] = 255; unknown++; continue; }
      if (!g.idx) continue;
      out[o] = g.r; out[o + 1] = g.g; out[o + 2] = g.b; out[o + 3] = g.idx;
    }
  }
  out.unknown = unknown;
  return out;
}

// The tile's own pixels (RGBA, FRAME.width x FRAME.height), for the proof.
export function tilePixels(img, cell) {
  const W = img.width, w = cell.width, out = new Uint8ClampedArray(w * cell.height * 4);
  for (let y = 0; y < cell.height; y++) {
    const from = ((cell.y + y) * W + cell.x) * 4;
    out.set(img.data.subarray(from, from + w * 4), y * w * 4);
  }
  return out;
}

/* ---------------- comparing ---------------- */

export function cellDistance(target, cand) {
  let sum = 0;
  for (let i = 0; i < CELLS * 4; i += 4) {
    const a = target[i + 3], b = cand[i + 3];
    if (!a && !b) continue;
    if (!a || !b) { sum += CAP; continue; }
    const dd = Math.abs(target[i] - cand[i]) + Math.abs(target[i + 1] - cand[i + 1]) + Math.abs(target[i + 2] - cand[i + 2]);
    sum += dd < CAP ? dd : CAP;
  }
  return sum;
}

// cellDistance inside one stem's head box (a def's x, y and radius L, in
// frame pixels).
function boxDistance(target, cand, def, k = 1.2) {
  const c0 = Math.max(0, Math.floor((def.x - def.L * k) / CW)), c1 = Math.min(COLS - 1, Math.ceil((def.x + def.L * k) / CW));
  const r0 = Math.max(0, Math.floor((def.y - def.L * k) / CH)), r1 = Math.min(ROWS - 1, Math.ceil((def.y + def.L * k) / CH));
  let sum = 0;
  for (let r = r0; r <= r1; r++) {
    for (let c = c0; c <= c1; c++) {
      const i = (r * COLS + c) * 4;
      const a = target[i + 3], b = cand[i + 3];
      if (!a && !b) continue;
      if (!a || !b) { sum += CAP; continue; }
      const dd = Math.abs(target[i] - cand[i]) + Math.abs(target[i + 1] - cand[i + 1]) + Math.abs(target[i + 2] - cand[i + 2]);
      sum += dd < CAP ? dd : CAP;
    }
  }
  return sum;
}

// Shape only: how many cells are lit in one and empty in the other.
export function maskDistance(target, cand) {
  let sum = 0;
  for (let i = 3; i < CELLS * 4; i += 4) if (!target[i] !== !cand[i]) sum++;
  return sum;
}

function samePixels(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/* ---------------- one bouquet ---------------- */

// Every species any template of n stems allows in slot s.
function slotChoices(n) {
  return Array.from({ length: n }, (_, s) => {
    const set = new Set();
    for (const t of TEMPLATES[n]) for (const sp of POOLS[t[s]]) set.add(sp);
    return [...set];
  });
}
const SLOT_CHOICES = Object.fromEntries(STEM_COUNTS.map((n) => [n, slotChoices(n)]));

function templatesFitting(n, species) {
  const out = [];
  TEMPLATES[n].forEach((t, i) => { if (t.every((pool, s) => POOLS[pool].includes(species[s]))) out.push(i); });
  return out;
}

function optionsOf(id, sp) {
  return FEATURES.find((f) => f.id === id).options(sp);
}

// A bouquet guess: stem count, height shape, species and per-stem features.
function guessDefs(b, g) {
  return stemDefs(b, g.n, g.h, g.species, (id, s) => g.feats[s][id]);
}

// slot features for species sp, keeping the values of `old` that sp also has
function carryFeats(old, sp) {
  const f = freshFeats([sp])[0];
  for (const k of Object.keys(f)) if (old && old[k] !== undefined && old[k] < optionsOf(k, sp)) f[k] = old[k];
  return f;
}

function freshFeats(species) {
  return species.map((sp) => {
    const f = {};
    for (const feat of STEM_FEATURES) if (feat.options(sp) > 1) f[feat.id] = 0;
    return f;
  });
}

// The values Map of a finished guess (ids b<b>.*), as the envelope reads it.
function guessValues(b, g) {
  const v = new Map();
  v.set(`b${b}.template`, g.t);
  v.set(`b${b}.height-shape`, g.h);
  TEMPLATES[g.n][g.t].forEach((pool, s) => {
    if (POOLS[pool].length > 1) v.set(`b${b}.species@${s}`, POOLS[pool].indexOf(g.species[s]));
  });
  for (const f of FEATURES) {
    if (f.scope !== "stem") continue;
    g.species.forEach((sp, s) => { if (f.options(sp) > 1) v.set(`b${b}.${f.id}@${s}`, g.feats[s][f.id]); });
  }
  return v;
}

const clone = (g) => ({ ...g, species: g.species.slice(), feats: g.feats.map((f) => ({ ...f })) });

/**
 * Read one bouquet tile.
 *   renderer: createStillRenderer(...)
 *   target:   tileCells(...) of the tile
 *   pixels:   tilePixels(...) of the tile (for the proof)
 *   b:        the bouquet's index in its stall (part of its scene seed)
 * Returns { ok, n, values, string, renders, tries }.
 */
export async function readBouquet(renderer, target, pixels, b, { stems = STEM_COUNTS, onRender, yieldEvery = 8, maxStarts = 3, heightRetry = true } = {}) {
  // a cell no glyph explains: the tile was changed and can never be proven
  if (target.unknown) return { ok: false, changed: target.unknown, renders: 0, tries: [], stages: {} };
  const t = makeTicker({ onRender, yieldEvery });
  const tick = t.tick;
  const score = async (g, metric = "full") => {
    const { cells } = renderer.cells(guessDefs(b, g), { seed: "kf-read" });
    await tick();
    return metric === "mask" ? maskDistance(target, cells) : cellDistance(target, cells);
  };
  // how much of the picture around each head the guess leaves unexplained
  // (worst first): where the slow path looks first
  score.slotsByResidual = async (g) => {
    const defs = guessDefs(b, g);
    const { cells } = renderer.cells(defs, { seed: "kf-read" });
    await tick();
    return defs.map((def, s) => ({ s, r: boxDistance(target, cells, def) })).sort((x, y) => y.r - x.r).map((x) => x.s);
  };
  // the distance in the box around slot s's head only (the slow path ranks
  // species candidates on it: a stem's own leaves and bow differ between
  // species and would drown the head out on the whole picture)
  score.head = async (g, s) => {
    const defs = guessDefs(b, g);
    const { cells } = renderer.cells(defs, { seed: "kf-read" });
    await tick();
    return boxDistance(target, cells, defs[s], 1.0);
  };
  const proof = async (g) => {
    if (g.t === undefined) return null;
    const values = guessValues(b, g);
    await tick();
    return (await proves(renderer, b, g, values, pixels)) ? values : null;
  };
  // For guesses whose cells all equal the tile's (distance 0, so the same
  // light in every cell): does the character jitter of g's own scene seed
  // give the tile's characters? `base` is the cell grid without jitter.
  proof.jitterMatches = (g, base) => {
    if (g.t === undefined) return false;
    const shape = [];
    shape[b] = g.n;
    const rnd = makePrng(asciiJitterSeed(sceneSeed(guessValues(b, g), shape, b)));
    for (let i = 3; i < CELLS * 4; i += 4) {
      if (!base[i]) continue;
      if (jitterStep(base[i] - 1, rnd()) + 1 !== target[i]) return false;
    }
    return true;
  };
  proof.baseCells = async (g) => {
    const { cells } = renderer.cells(guessDefs(b, g), { seed: "kf-read", jitter: false });
    await tick();
    return cells;
  };
  // the cell grid drawn with the guess's own scene seed equals the tile's,
  // character jitter included: a cheap filter before the full proof
  proof.cellsMatch = async (g) => {
    if (g.t === undefined) return false;
    const shape = [];
    shape[b] = g.n;
    const { cells } = renderer.cells(guessDefs(b, g), { seed: sceneSeed(guessValues(b, g), shape, b) });
    await tick();
    for (let i = 0; i < CELLS * 4; i++) if (cells[i] !== target[i]) return false;
    return true;
  };
  return searchBouquet(score, proof, b, t, { stems, maxStarts, heightRetry });
}

// Counts renders (per stage) and yields to the page now and then.
export function makeTicker({ onRender, yieldEvery = 8 } = {}) {
  const t = { renders: 0, stages: {}, stage: "structure" };
  t.tick = async () => {
    t.renders++;
    t.stages[t.stage] = (t.stages[t.stage] || 0) + 1;
    onRender?.(t.renders);
    if (yieldEvery && t.renders % yieldEvery === 0) await new Promise((r) => setTimeout(r, 0));
  };
  return t;
}

/**
 * The search shared by the exact (S4) and robust (S5) readers, on any score
 * and proof with readBouquet's interface: score(g, "mask" | "full"),
 * score.slotsByResidual(g), score.head(g, s); proof(g) -> values or null,
 * proof.baseCells(g), proof.jitterMatches(g, base). robust: distances never
 * reach 0 (see createDecoder).
 */
const SCOUTS_FINISHED = 3;
export async function searchBouquet(score, proof, b, t, { stems = STEM_COUNTS, maxStarts = 3, heightRetry = true, robust = false, maxTieCombos = MAX_TIE_COMBOS } = {}) {
  const onStage = (name) => { t.stage = name; };
  const out = (o) => ({ ...o, renders: t.renders, tries, stages: t.stages });
  const tries = [];

  // a. structure: for every stem count, the height shape that fits probe
  // species best, then species fitted on shape; the stem count whose fitted
  // species compare best goes first (probe species alone often favour a
  // wrong count, fitted species rarely do)
  const starts = [];
  for (const n of stems) {
    const species = Array.from({ length: n }, (_, s) => (s === (n - 1) / 2 ? PROBE_FOCAL : PROBE_MASS));
    let best = null;
    for (let h = 0; h < HEIGHT_SHAPES.length; h++) {
      const g = { n, h, species, feats: freshFeats(species) };
      const pd = await score(g, "mask");
      if (!best || pd < best.d) best = { g, d: pd };
    }
    const dec = createDecoder(best.g, score, proof, onStage, { robust, deepTies: !robust, maxTieCombos });
    starts.push({ dec, d: await dec.shapeStage(1) });
  }
  starts.sort((x, y) => x.d - y.d);

  const run = async (dec, quick = false) => {
    const res = await dec.finish();
    if (robust && !res.values) {
      t.stage = "one-away";
      const v = await dec.oneAway();
      if (v) res.values = v;
    }
    tries.push({ n: res.g.n, h: res.g.h, d: res.d, ok: !!res.values, guess: res.g.t === undefined ? null : bouquetCompositionString(guessValues(b, res.g), b, res.g.n), ...(quick && { quick }) });
    return res.values ? out({ ok: true, n: res.g.n, values: res.values, string: bouquetCompositionString(res.values, b, res.g.n), at: t.stage, start: tries.length }) : null;
  };
  // the probe species can pick a wrong height shape that the descent never
  // leaves (finding F17): the other heights of a start
  const otherHeights = (dec, deepTies) => HEIGHT_SHAPES.map((_, h) => h).filter((h) => h !== dec.start.h).map((h) => ({
    h, make: () => createDecoder({ n: dec.start.n, h, species: dec.start.species, feats: freshFeats(dec.start.species) }, score, proof, onStage, { robust, deepTies, maxTieCombos, holdHeight: !deepTies }),
  }));
  const again = (dec) => createDecoder(dec.start, score, proof, onStage, { robust, deepTies: !robust, maxTieCombos });
  const first = starts.slice(0, maxStarts);
  let done = 0;
  // F32 (robust): when the best start fails, the truth is usually another
  // height shape, or the other stem count, that one plain descent reaches.
  // Finishing a wrong start costs ten times a descent, and the deep search
  // below more again. So look at all of them cheaply, then finish the few that
  // came closest (the score is cached: a second descent costs no drawings).
  if (robust && heightRetry && first.length) {
    const got = await run(first[done++].dec);
    if (got) return got;
    const scouts = first.slice(1).map(({ dec }) => ({ make: () => again(dec) })).concat(first.flatMap(({ dec }) => otherHeights(dec, false)));
    for (const x of scouts) {
      t.stage = "scout";
      const { g, d, values } = await x.make().descend();
      if (values) {
        tries.push({ n: g.n, h: g.h, d, ok: true, quick: true, guess: bouquetCompositionString(guessValues(b, g), b, g.n) });
        return out({ ok: true, n: g.n, values, string: bouquetCompositionString(values, b, g.n), at: "scout", start: tries.length });
      }
      x.d = d;
      x.guess = g && bouquetCompositionString(guessValues(b, g), b, g.n);
    }
    // closest first; two that ended on the same guess count once
    const seen = new Set();
    const distinct = scouts.sort((x, y) => x.d - y.d).filter((x) => x.guess && !seen.has(x.guess) && seen.add(x.guess));
    for (const x of distinct.slice(0, SCOUTS_FINISHED)) {
      t.stage = "scout";
      const got = await run(x.make(), true);
      if (got) return got;
    }
  }
  for (const { dec } of first.slice(done)) {
    const got = await run(dec);
    if (got) return got;
  }
  if (robust) {
    // the same starts again with the deep tie search (F20 closure and near
    // ties); the score is cached, so the descent up to where it differs costs
    // no renders
    for (const { dec } of first) {
      t.stage = "deep";
      const got = await run(createDecoder(dec.start, score, proof, onStage, { robust, deepTies: true, maxTieCombos }));
      if (got) return got;
    }
  }
  // e. fallback (only when every start failed, so it costs nothing on a
  // bouquet that reads): every height shape not yet finished, with the deep
  // search, best stem count first
  if (heightRetry) {
    for (const { dec } of first) {
      for (const { h, make } of otherHeights(dec, true)) {
        if (tries.some((x) => x.n === dec.start.n && x.h === h && !x.quick)) continue;
        t.stage = "retry";
        const got = await run(make());
        if (got) return got;
      }
    }
  }
  return out({ ok: false });
}

export function bouquetCompositionString(values, b, n) {
  const shape = [];
  shape[b] = n;
  return bouquetString(values, shape, b);
}

async function proves(renderer, b, g, values, pixels) {
  const shape = [];
  shape[b] = g.n;
  const out = await renderer.render(guessDefs(b, g), { seed: sceneSeed(values, shape, b) });
  return samePixels(out.image.data, pixels);
}

// Coordinate descent from a structure guess: species on shape, the template,
// the height shape, then every per-stem feature on colour, then the proof.
// If the proof fails, species are checked again with each candidate given
// its own best colorway and head (a colorway can make a wrong species look
// right), then the features again, then the proof again.
//
// robust (S5): the distance of the truth is never 0 (resizing, JPEG), so
// "every cell explained" never holds: the steps that wait for distance 0 run
// to the end, and the hidden features are looked for whenever the proof
// fails, among the changes that leave the distance exactly as it is (a
// hidden leaf changes no cell, so nothing at all) instead of those that keep
// it at 0. Near ties count too (within TIE_EPS of the distance: a leaf that
// shows in one cell, or after JPEG a fine feature whose true value scores a
// hair worse than a wrong one). A near tie changes a few cells: each is drawn
// once and kept as a patch to the shared cell grid, so its combinations get
// the same jitter-replay filter as exact ones (finding F28); at most
// MAX_ROBUST_PROOFS combinations per call that pass it are drawn and proved.
// FREE_TIE_CHECKS per call never draw on the budget (F30: an exhausted
// budget once skipped a one-change truth found by the first check)
const TIE_EPS = 0.002, MAX_ROBUST_PROOFS = 64, MAX_NEAR_PICKS = 2, ROBUST_TIE_BUDGET = 20000, FREE_TIE_CHECKS = 128;
// a near tie by size (F29): a change of at most NEAR_CELLS cells whose
// distance moves by at most NEAR_REL_MAX (a one-cell leaf tip the score
// model gets slightly wrong)
const NEAR_CELLS = 3, NEAR_REL_MAX = 0.02;
// robust, before the deep pass: the features a picture can hide (F21: a leaf
// or blossom behind a head, a thin stem's width or a leaf's length lost in
// the characters); the deep pass looks at every feature.
const HIDEABLE = STEM_FEATURES.filter((f) => ["blossom-count", "leaf-count", "leaf-side", "leaf-length", "stem-width"].includes(f.id));
function createDecoder(start, score, proof, onStage = () => {}, { robust = false, deepTies = true, maxTieCombos = MAX_TIE_COMBOS, holdHeight = false } = {}) {
  const explained = (x) => !robust && x === 0;
  let g = clone(start);
  // d is the current guess's distance under metric dm ("mask" or "full");
  // base(metric) gives it under the metric a step needs
  let d = Infinity, dm = null;
  const base = async (metric) => {
    if (dm !== metric) { d = await score(g, metric); dm = metric; }
    return d;
  };
  const choices = SLOT_CHOICES[g.n];
  const ranked = Array.from({ length: g.n }, () => new Map());

  // species on shape: try every candidate for slot s, keep the best
  const speciesOnShape = async (s, allowed) => {
    let best = g.species[s], bestD = await base("mask");
    ranked[s].set(best, d);
    for (const sp of allowed) {
      if (sp === g.species[s]) continue;
      const c = clone(g);
      c.species[s] = sp;
      c.feats[s] = freshFeats([sp])[0];
      const cd = await score(c, "mask");
      ranked[s].set(sp, cd);
      if (cd < bestD) { best = sp; bestD = cd; }
    }
    if (best === g.species[s]) return false;
    g.species[s] = best;
    g.feats[s] = freshFeats([best])[0];
    d = bestD;
    return true;
  };
  // holdHeight: stay on the height shape given. A descent with a few species
  // still wrong likes to slide back to the height it was sent away from.
  const heightOn = async (metric) => {
    if (holdHeight) return false;
    let best = g.h, bestD = await base(metric);
    for (let h = 0; h < HEIGHT_SHAPES.length; h++) {
      if (h === g.h) continue;
      const cd = await score({ ...clone(g), h }, metric);
      if (cd < bestD) { best = h; bestD = cd; }
    }
    if (best === g.h) return false;
    g.h = best; d = bestD;
    return true;
  };
  // one feature of one stem on colour. Values that compare exactly as well
  // as the best are ties: the feature does not show in the cells (a leaf
  // behind a head), but it still changes the picture's stars and character
  // jitter, so the proof can tell them apart.
  let ties = new Map();
  const feature = async (s, id) => {
    const k = optionsOf(id, g.species[s]);
    if (k < 2) return false;
    const cur = g.feats[s][id];
    let best = cur, bestD = await base("full");
    const level = [];
    for (let v = 0; v < k; v++) {
      if (v === cur) continue;
      const c = clone(g);
      c.feats[s][id] = v;
      const cd = await score(c);
      level.push([v, cd]);
      if (cd < bestD) { best = v; bestD = cd; }
    }
    const key = `${s}:${id}`;
    const tied = level.filter(([v, cd]) => cd === bestD && v !== best).map(([v]) => v);
    if (best !== cur && d === bestD) tied.push(cur);
    if (tied.length) ties.set(key, { s, id, values: tied }); else ties.delete(key);
    if (best === cur) return false;
    g.feats[s][id] = best; d = bestD;
    return true;
  };
  // feature passes until nothing changes; the proof after every pass that
  // changed something, so a bouquet that is right stops at once
  const featurePasses = async (max) => {
    for (let pass = 0; pass < max; pass++) {
      let changed = false;
      for (const f of STEM_FEATURES) for (let s = 0; s < g.n; s++) changed = (await feature(s, f.id)) || changed;
      if (!changed) return null;
      const v = await proof(g);
      if (v) return v;
    }
    return null;
  };

  // b. species on shape over every template's choices, two passes at most
  // (callable in steps: readBouquet runs one pass for every stem count, then
  // finishes only the best)
  let shapePasses = 0, shapeDone = false;
  const shapeStage = async (passes = 2) => {
    onStage("species");
    while (!shapeDone && passes-- > 0) {
      let changed = false;
      for (let s = 0; s < g.n; s++) changed = (await speciesOnShape(s, choices[s])) || changed;
      if (!changed || ++shapePasses >= 2) {
        shapeDone = true;
        if (await heightOn("mask")) for (let s = 0; s < g.n; s++) await speciesOnShape(s, choices[s]);
      }
    }
    return base("mask");
  };

  // the template: the one whose pools hold every decoded species; if none
  // does, the best-ranked species inside each template's pools, and the
  // template whose picks compare best
  const settleTemplate = async () => {
    let fit = templatesFitting(g.n, g.species);
    if (fit.length !== 1) {
      let bestT = -1, bestTD = Infinity, bestSp = null;
      for (let t = 0; t < TEMPLATES[g.n].length; t++) {
        const sp = TEMPLATES[g.n][t].map((pool, s) => {
          const opts = POOLS[pool];
          if (opts.includes(g.species[s])) return g.species[s];
          return opts.slice().sort((x, y) => (ranked[s].get(x) ?? Infinity) - (ranked[s].get(y) ?? Infinity))[0];
        });
        const c = { ...clone(g), species: sp, feats: freshFeats(sp) };
        const cd = await score(c, "mask");
        if (cd < bestTD) { bestT = t; bestTD = cd; bestSp = sp; }
      }
      g.feats = bestSp.map((sp, s) => (sp === g.species[s] ? g.feats[s] : carryFeats(g.feats[s], sp)));
      g.species = bestSp;
      d = bestTD; dm = "mask";
      const pools = TEMPLATES[g.n][bestT];
      for (let s = 0; s < g.n; s++) await speciesOnShape(s, POOLS[pools[s]]);
      fit = templatesFitting(g.n, g.species);
    }
    g.t = fit.length === 1 ? fit[0] : undefined;
    return g.t !== undefined;
  };

  // every value of one stem's joint features at once (up to 32 drawings);
  // keeps the best, true if it is better than before
  const stemJoint = async (s, feats = JOINT_FEATURES) => {
    const ids = feats.filter((id) => optionsOf(id, g.species[s]) >= 2);
    const sizes = ids.map((id) => optionsOf(id, g.species[s]));
    const total = sizes.reduce((x, y) => x * y, 1);
    let bestD = await base("full"), best = null;
    for (let code = 0; code < total && !explained(bestD); code++) {
      const c = clone(g);
      let x = code, same = true;
      ids.forEach((id, i) => { const v = x % sizes[i]; x = Math.floor(x / sizes[i]); if (v !== g.feats[s][id]) same = false; c.feats[s][id] = v; });
      if (same) continue;
      const cd = await score(c);
      if (cd < bestD) { bestD = cd; best = c; }
    }
    if (!best) return false;
    g = best; d = bestD; dm = "full";
    return true;
  };
  // F20: one stem's leaf can hide where another stem's leaf would be, so
  // the two are wrong only as a pair (either change alone explains no more
  // of the picture). Every joint feature is tried on every pair of stems at
  // once; the best pair that explains more is kept.
  const crossPairs = async () => {
    let bestD = await base("full"), best = null;
    for (const id of JOINT_FEATURES) {
      for (let s1 = 0; s1 < g.n && !explained(bestD); s1++) {
        const k1 = optionsOf(id, g.species[s1]);
        if (k1 < 2) continue;
        for (let s2 = s1 + 1; s2 < g.n && !explained(bestD); s2++) {
          const k2 = optionsOf(id, g.species[s2]);
          if (k2 < 2) continue;
          for (let v1 = 0; v1 < k1; v1++) {
            if (v1 === g.feats[s1][id]) continue;
            for (let v2 = 0; v2 < k2; v2++) {
              if (v2 === g.feats[s2][id]) continue;
              const c = clone(g);
              c.feats[s1][id] = v1;
              c.feats[s2][id] = v2;
              const cd = await score(c);
              if (cd < bestD) { bestD = cd; best = c; }
            }
          }
        }
      }
    }
    if (!best) return false;
    g = best; d = bestD; dm = "full";
    return true;
  };

  // At distance 0 the cells are explained exactly; what is left are features
  // that do not show in any cell (a leaf behind a head). Every such value
  // still changes the scene seed, so the stars and the character jitter, and
  // only the true combination reproduces them (finding F12). Below: the
  // single changes from h that keep every cell explained (distance 0)
  const zeroMoves = async (h, near = false) => {
    const out = [];
    const h0 = robust ? await score(h) : 0, eps = robust && near ? h0 * TIE_EPS : 0;
    const feats = robust && !deepTies && !near ? HIDEABLE : STEM_FEATURES;
    for (let s = 0; s < h.n; s++) {
      for (const f of feats) {
        const k = optionsOf(f.id, h.species[s]);
        for (let v = 0; v < k; v++) {
          if (v === h.feats[s][f.id]) continue;
          const c = clone(h);
          c.feats[s][f.id] = v;
          const cd = await score(c);
          if (cd === h0) out.push({ s, id: f.id, v });
          else if (eps && Math.abs(cd - h0) <= eps) out.push({ s, id: f.id, v, near: true });
          else if (eps && score.cellChanges && Math.abs(cd - h0) <= h0 * NEAR_REL_MAX && (await score.cellChanges(h, c)) <= NEAR_CELLS) out.push({ s, id: f.id, v, near: true });
        }
      }
    }
    return out;
  };
  // every combination of the tied values, filtered on the character jitter,
  // then proved
  // robust: combinations in tiers by how many near values they use (0, 1,
  // up to MAX_NEAR_PICKS): each near pick (or none) is combined with the
  // exact ties of the other features, fewest changes first, at most
  // maxTieCombos filter checks per tier (a near pick gets an equal share)
  // and ROBUST_TIE_BUDGET per decoder; near values patched onto the grid
  let tieBudget = ROBUST_TIE_BUDGET;
  const tryTieCombosRobust = async (tied, { nearOnly = false } = {}) => {
    if (globalThis.process?.env?.KF_TIE_DEBUG) console.error(`[ties] T=${tied.length} exactVals=${tied.reduce((x, t) => x + t.values.length - t.near.size, 0)} nearVals=${tied.reduce((x, t) => x + t.near.size, 0)} nearOnly=${nearOnly} budget=${tieBudget} deep=${deepTies} dist=${Math.round(await score(g))} lc=${g.feats.map((f) => f["leaf-count"]).join("")} | ${tied.map((t) => `${t.s}:${t.id}=${t.values.map((v) => (t.near.has(v) ? "~" : "") + v).join("/")}`).join(" ")}`);
    const base = await proof.baseCells(g);
    const exactOf = tied.map((t) => t.values.filter((v) => !t.near.has(v)));
    const nearOpts = [];
    tied.forEach((t, ti) => { for (const v of t.near) nearOpts.push({ ti, v }); });
    const patch = new Map();
    for (const { ti, v } of nearOpts) {
      const t = tied[ti], c = clone(g);
      c.feats[t.s][t.id] = v;
      patch.set(`${ti}:${v}`, await proof.patchOf(base, c));
    }
    let proved = 0, out = null, stop = false, free = FREE_TIE_CHECKS;
    // one check: near picks `picks` plus exact choices `ex` ([ti, v] pairs)
    const check = async (picks, ex) => {
      if (free > 0) free--;
      else if (tieBudget-- <= 0) { stop = true; return false; }
      const c = clone(g), patches = [];
      for (const { ti, v } of picks) { const t = tied[ti]; c.feats[t.s][t.id] = v; patches.push(patch.get(`${ti}:${v}`)); }
      for (const [ti, v] of ex) { const t = tied[ti]; c.feats[t.s][t.id] = v; }
      if (!proof.jitterMatches(c, base, patches)) return false;
      if (proved++ >= MAX_ROBUST_PROOFS) { stop = true; return false; }
      const v = await proof(c);
      if (v) { g = c; out = v; return true; }
      return false;
    };
    // the exact choices over features `feats`, fewest changes first, at most `cap` checks
    const exactCombos = async (picks, feats, cap) => {
      let left = cap;
      const usable = feats.filter((ti) => exactOf[ti].length);
      const rec = async (k, from, ex) => {
        if (ex.length === k) {
          if (left-- <= 0) return true;
          if ((await check(picks, ex)) || stop) return true;
          if (left % 512 === 0) await new Promise((r) => setTimeout(r, 0));
          return false;
        }
        for (let i = from; i < usable.length; i++) {
          for (const v of exactOf[usable[i]]) if (await rec(k, i + 1, [...ex, [usable[i], v]])) return true;
        }
        return false;
      };
      for (let k = picks.length ? 0 : 1; k <= usable.length; k++) if (await rec(k, 0, [])) return;
    };
    const all = tied.map((_, ti) => ti);
    for (let m = nearOnly ? 1 : 0; m <= Math.min(MAX_NEAR_PICKS, nearOpts.length) && !out && !stop; m++) {
      if (m === 0) { await exactCombos([], all, maxTieCombos); continue; }
      // the near picks of this tier (m of them, on different features)
      const sets = [];
      const pickRec = (from, cur) => {
        if (cur.length === m) { sets.push(cur); return; }
        for (let i = from; i < nearOpts.length; i++) if (!cur.some((p) => p.ti === nearOpts[i].ti)) pickRec(i + 1, [...cur, nearOpts[i]]);
      };
      pickRec(0, []);
      const share = Math.max(8, Math.floor(maxTieCombos / Math.max(1, sets.length)));
      for (const picks of sets) {
        if (out || stop) break;
        await exactCombos(picks, all.filter((ti) => !picks.some((p) => p.ti === ti)), share);
      }
    }
    return out;
  };
  const tryTieCombos = async (tied, { nearOnly = false } = {}) => {
    if (robust) return tryTieCombosRobust(tied, { nearOnly });
    let combos = 1;
    for (const t of tied) combos *= t.values.length + 1;
    if (combos > maxTieCombos) return null;
    const base = await proof.baseCells(g);
    for (let code = 0; code < combos; code++) {
      const c = clone(g);
      let x = code;
      for (const t of tied) {
        const pick = x % (t.values.length + 1);
        x = Math.floor(x / (t.values.length + 1));
        if (pick) c.feats[t.s][t.id] = t.values[pick - 1];
      }
      if (!proof.jitterMatches(c, base)) continue;
      const v = await proof(c);
      if (v) { g = c; return v; }
      if (code % 4096 === 4095) await new Promise((r) => setTimeout(r, 0));
    }
    return null;
  };
  const tiedList = (moves) => {
    const by = new Map();
    for (const { s, id, v, near } of moves) {
      const key = `${s}:${id}`;
      if (!by.has(key)) by.set(key, { s, id, values: [], near: new Set() });
      const t = by.get(key);
      if (!t.values.includes(v)) t.values.push(v);
      if (near) t.near.add(v);
    }
    return [...by.values()];
  };
  const resolveTies = async ({ closure = true, near = true } = {}) => {
    const first = await zeroMoves(g, near);
    const exact = first.filter((m) => !m.near);
    const hasNear = exact.length < first.length;
    const v = await tryTieCombos(tiedList(exact));
    if (v) return v;
    // near ties last (each of their combinations costs a render)
    const nearTies = async () => {
      if (!hasNear) return null;
      if (robust) onStage("ties-near");
      return tryTieCombos(tiedList(first), { nearOnly: true });
    };
    if (!closure) return nearTies();
    if (robust) onStage("ties-closure");
    // F20: ties can depend on each other. A leaf hidden by a head hides its
    // length too, so the length only ties once the count has moved. The tie
    // set is closed over the distance-0 plateau: from each point reached by
    // one more tied change, the changes that tie there join the set.
    const moves = exact.filter((m) => m.v !== g.feats[m.s][m.id]);
    const seenMove = new Set(moves.map((m) => `${m.s}:${m.id}:${m.v}`));
    const seenPoint = new Set([""]);
    const queue = moves.map((m) => [m]);
    let expanded = 0, grew = false;
    while (queue.length && expanded < MAX_TIE_POINTS) {
      const path = queue.shift();
      const sig = path.map((m) => `${m.s}:${m.id}:${m.v}`).sort().join("|");
      if (seenPoint.has(sig)) continue;
      seenPoint.add(sig);
      const h = clone(g);
      for (const m of path) h.feats[m.s][m.id] = m.v;
      expanded++;
      for (const m of await zeroMoves(h)) {
        if (m.v === g.feats[m.s][m.id]) continue;
        const key = `${m.s}:${m.id}:${m.v}`;
        if (path.some((p) => p.s === m.s && p.id === m.id)) continue;
        if (!seenMove.has(key)) { seenMove.add(key); moves.push(m); grew = true; }
        queue.push([...path, m]);
      }
    }
    return (grew ? await tryTieCombos(tiedList(moves)) : null) ?? nearTies();
  };

  // From a templated guess: the proof; else joint changes per stem where the
  // picture is still unexplained, a feature pass, and once every cell is
  // explained (distance 0), the hidden features.
  const settle = async () => {
    const v = await proof(g);
    if (v) return v;
    // robust: no distance 0 to say the cells are all explained, so the
    // single-step hidden features are tried first (cheap), then the joint
    // steps, then the hidden features in full
    if (robust) {
      onStage("ties-early");
      const vt = await resolveTies({ closure: false, near: false });
      if (vt) return vt;
    }
    onStage("joint");
    if (!explained(await base("full"))) {
      for (const s of await score.slotsByResidual(g)) { if (explained(d)) break; await stemJoint(s); }
      if (!explained(d)) {
        const vv = await featurePasses(1);
        if (vv) return vv;
      }
      // F19: head features can also be wrong only as a pair (a smaller head
      // with fewer blossoms looks like neither alone), so the head features
      // of each unexplained stem are tried jointly too, then the stem's own
      // joint features again
      if (!explained(d)) {
        for (const s of await score.slotsByResidual(g)) {
          if (explained(d)) break;
          if (await stemJoint(s, HEAD_FEATURES)) await stemJoint(s);
        }
        if (!explained(d)) {
          const vv = await featurePasses(1);
          if (vv) return vv;
        }
      }
      while (!explained(d) && (!robust || deepTies) && (await crossPairs())) {
        const vv = await featurePasses(1);
        if (vv) return vv;
      }
    }
    if (!robust && d !== 0) return null;
    onStage("ties");
    // robust: the F20 closure only on the deep pass (findings F27, F28: it
    // costs most of the renders and rarely decides; near ties often do)
    return resolveTies(robust ? { closure: deepTies, near: true } : {});
  };

  // the cheap first part of finish(): how close a start gets on its own
  const descend = async () => {
    await shapeStage(2);
    onStage("template");
    if (!(await settleTemplate())) return { d: Infinity, values: null };
    onStage("features");
    ties = new Map();
    const values = await featurePasses(3);
    return { g, d: await base("full"), values };
  };
  const finish = async () => {
    await shapeStage(2);
    onStage("template");
    if (!(await settleTemplate())) return { g, d, values: null };
    onStage("features");

    // c. per-stem features on colour, then the proof
    ties = new Map();
    let values = (await featurePasses(3)) ?? (await settle());
    if (values) return { g, d, values };

    // d. the slow path: height on colour, then species again, slot by slot
    // from the one whose head is explained worst, every species any template
    // allows there, each fitted with its own colorway and head first. A shape
    // twin of the right species (daisy for cosmos, calla lily for orchid) is
    // the usual miss, so the proof runs after every slot that changes.
    // (Moves may pass through species lists no template allows; the template
    // is settled again before each proof.)
    onStage("slow");
    let again = await heightOn("full");
    // a proof attempt that leaves the guess as it was when it fails
    const tryProof = async () => {
      const keep = clone(g), keepD = d, keepM = dm, keepT = g.t;
      if (await settleTemplate()) {
        if (g.species.some((sp, i) => sp !== keep.species[i])) {
          g.species.forEach((sp, i) => { if (sp !== keep.species[i]) g.feats[i] = carryFeats(keep.feats[i], sp); });
          await base("full");
          for (const f of STEM_FEATURES) for (let i = 0; i < g.n; i++) if (g.species[i] !== keep.species[i]) await feature(i, f.id);
        }
        const v = await settle();
        if (v) return v;
      }
      g = keep; g.t = keepT; d = keepD; dm = keepM;
      return null;
    };
    if (again && (values = await tryProof())) return { g, d, values };
    // every species allowed in slot s, its head features fitted jointly (the
    // stem's other features carried over), compared on the head's box
    const bestHead = async (s) => {
      let best = null;
      const perSpecies = new Map();
      for (const sp of choices[s]) {
        const base0 = carryFeats(g.feats[s], sp);
        const ids = HEAD_FEATURES.filter((id) => optionsOf(id, sp) >= 2);
        const sizes = ids.map((id) => optionsOf(id, sp));
        const total = sizes.reduce((x, y) => x * y, 1);
        for (let code = 0; code < total; code++) {
          const c = clone(g);
          c.species[s] = sp;
          c.feats[s] = { ...base0 };
          let x = code;
          ids.forEach((id, i) => { c.feats[s][id] = x % sizes[i]; x = Math.floor(x / sizes[i]); });
          const hd = await score.head(c, s);
          if (!best || hd < best.hd) best = { sp, feats: c.feats[s], hd };
          if (!perSpecies.has(sp) || hd < perSpecies.get(sp).hd) perSpecies.set(sp, { sp, feats: c.feats[s], hd });
        }
      }
      // the runners-up, best head per species, for the alternates below
      best.others = [...perSpecies.values()].filter((x) => x.sp !== best.sp).sort((x, y) => x.hd - y.hd);
      return best;
    };
    // F18: on the head box alone the true species can rank a few places down
    // (the stem's leaves and stem width are not fitted yet), so when the best
    // head's proof fails, the next ALT_SPECIES species are each fitted on the
    // whole stem and proven too. Only on bouquets that would stay unread.
    // Each runner-up is fitted on its whole stem and compared on the whole
    // picture; only the closest, and only if it beats the current guess, goes
    // to the (costly) proof. A runner-up that beats the guess is kept even if
    // its proof fails (it is a better guess; the sweep goes on from it).
    // Returns { values } when proven, { moved } when the guess changed.
    const tryAlternates = async (s, keep, others) => {
      const after = clone(g), afterD = await base("full"), afterT = g.t;
      let pick = null;
      for (const alt of others.slice(0, ALT_SPECIES)) {
        g = clone(keep);
        g.species[s] = alt.sp;
        g.feats[s] = { ...alt.feats };
        d = await score(g); dm = "full";
        await stemJoint(s);
        for (const f of STEM_FEATURES) await feature(s, f.id);
        if (d < afterD && (!pick || d < pick.d)) pick = { g: clone(g), d };
      }
      if (pick) {
        g = pick.g; d = pick.d; dm = "full";
        const v = await tryProof();
        if (v) return { values: v };
        return { moved: true };
      }
      g = after; g.t = afterT; d = afterD; dm = "full";
      return {};
    };
    for (let sweep = 0; sweep < 2; sweep++) {
      let moved = false;
      for (const s of await score.slotsByResidual(g)) {
        if (explained(await base("full"))) break;
        const best = await bestHead(s);
        const same = best.sp === g.species[s] && Object.keys(best.feats).every((k) => best.feats[k] === g.feats[s][k]);
        if (same) {
          // the slot already holds its best head: the runner-ups still get a
          // look (F18), from the guess as it is
          const alt = await tryAlternates(s, clone(g), best.others);
          if (alt.values) return { g, d, values: alt.values };
          if (alt.moved) moved = again = true;
          continue;
        }
        const keep = clone(g), keepD = d;
        g.species[s] = best.sp;
        g.feats[s] = { ...best.feats };
        d = await score(g); dm = "full";
        await stemJoint(s);
        if (d >= keepD && best.sp === keep.species[s]) { g = keep; d = keepD; dm = "full"; continue; }
        moved = again = true;
        if ((values = await tryProof())) return { g, d, values };
        const alt = await tryAlternates(s, keep, best.others);
        if (alt.values) return { g, d, values: alt.values };
      }
      if (!moved) break;
    }
    if (!again) return { g, d, values: null };
    if (!(await settleTemplate())) return { g, d, values: null };
    ties = new Map();
    values = (await featurePasses(2)) ?? (await settle());
    return { g, d, values };
  };

  // robust (F31): every single change of the current guess (each per-stem
  // feature value, each height shape), its cells drawn once and patched
  // onto the guess's grid, filtered by the own-seed jitter replay; those that
  // pass are proved. Catches a visible feature the score misjudged (a
  // colorway under JPEG) at one render per change.
  const oneAway = async () => {
    if (!proof.patchOf || g.t === undefined) return null;
    const base = await proof.baseCells(g);
    const tryC = async (c) => {
      const p = await proof.patchOf(base, c);
      if (!proof.jitterMatches(c, base, [p])) return null;
      const v = await proof(c);
      if (v) g = c;
      return v;
    };
    for (let s = 0; s < g.n; s++) {
      for (const f of STEM_FEATURES) {
        const k = optionsOf(f.id, g.species[s]);
        for (let v = 0; v < k; v++) {
          if (v === g.feats[s][f.id]) continue;
          const c = clone(g);
          c.feats[s][f.id] = v;
          const got = await tryC(c);
          if (got) return got;
        }
      }
    }
    for (let h = 0; h < HEIGHT_SHAPES.length; h++) {
      if (h === g.h) continue;
      const got = await tryC({ ...clone(g), h });
      if (got) return got;
    }
    return null;
  };

  return { shapeStage, descend, finish, oneAway, start: clone(start) };
}

/* ---------------- a whole stall ---------------- */

/** The entry for a bouquet nobody tried, because too many before it were unread. */
export const skippedBouquet = () => ({ ok: false, skipped: true, n: null, string: null, renders: 0 });

const GAVE_UP = new Error("past the drawing limit for one bouquet");
/**
 * One bouquet's read, given up as unread past `max` drawings: no drawing ever
 * matches a doctored picture, and a search for one would run for hours.
 * read(onRender) does the reading.
 */
export async function withinDrawings(max, onRender, read) {
  let renders = 0;
  try {
    return await read((k) => { renders = k; if (k > max) throw GAVE_UP; onRender(k); });
  } catch (e) {
    if (e !== GAVE_UP) throw e;
    return { ok: false, gaveUp: true, renders };
  }
}

/**
 * Read a flower-stall picture (PNG bytes or Blob, or decoded pixels
 * { width, height, data }) back to its composition.
 * Returns { ok, shape, values, composition, bouquets: [{ ok, renders }], renders, ms }.
 * `values` holds every bouquet that was read (ok); a bouquet that could not
 * be proven is left out (the envelope then treats it as lost, and its parity
 * may rebuild it), never guessed.
 * With `maxUnread`, reading stops once more bouquets than that are unread: the
 * rest are marked { ok: false, skipped: true }. With `maxRenders`, a bouquet
 * that takes more drawings is unread, marked { gaveUp: true }.
 */
export async function readStall(src, { renderer, registry = REGISTRY, onProgress, stems, maxUnread = Infinity, maxRenders = Infinity, pool, enough } = {}) {
  const t0 = performance.now();
  const img = await toImageData(src);
  const own = !renderer && !pool;
  const r = renderer ?? (pool ? null : await createStillRenderer(registry));
  try {
    const stall = exactStall(img, { renderer: r, stems });
    const read = await readBouquets(stall, { pool, job: { kind: "exact", img, stems }, onProgress, maxUnread, maxRenders, enough });
    return { ...read, ms: Math.round(performance.now() - t0) };
  } finally {
    if (own) r.destroy();
  }
}

/** A picture's bouquets for the exact reader: { count, read(b, onRender) }. */
export function exactStall(img, { renderer, stems } = {}) {
  const grid = findStall(img);
  // a stall of two or more follows the D13 size rule (5 or 7 stems); a single
  // bouquet may also have 3
  const stemCounts = stems ?? (grid.cells.length >= 2 ? STALL_RULE.stems : STEM_COUNTS);
  return {
    count: grid.cells.length,
    read: (b, onRender) => readBouquet(renderer, tileCells(img, grid.cells[b]), tilePixels(img, grid.cells[b]), b, { stems: stemCounts, onRender }),
  };
}

/**
 * Read every bouquet of a stall (exactStall, or robust.mjs robustStall), one
 * after another or, with `pool` (site/lib/stego/reader-pool.mjs), several at
 * once. No bouquet depends on another, so both give the same answer. Progress
 * counts bouquets finished: { bouquet, of, renders }.
 *
 * `enough(read)`, if given, is asked once when all but one bouquet are read:
 * true ends the reading there, with that bouquet marked skipped. One missing
 * bouquet is rebuilt from the others, and the last is often by far the slowest.
 */
export async function readBouquets({ count, read }, { pool, job, onProgress, maxUnread, maxRenders, enough }) {
  const report = (bouquet, renders) => onProgress?.({ bouquet, of: count, renders });
  const stop = enough && count > 1 ? (results) => enough(putTogether(count, results)) : null;
  let results = [];
  if (pool) results = await pool.read({ ...job, count, maxUnread, maxRenders, report, enough: stop });
  else {
    let renders = 0, unread = 0;
    for (let b = 0; b < count && unread <= maxUnread; b++) {
      const res = await withinDrawings(maxRenders, (k) => report(b, renders + k), (onRender) => read(b, onRender));
      renders += res.renders;
      results.push(res);
      if (!res.ok) unread++;
      if (stop && b === count - 2 && !unread && (await stop(results))) break;
    }
  }
  return putTogether(count, results);
}

function putTogether(count, results) {
  const shape = [], values = new Map(), bouquets = [];
  let renders = 0;
  for (let b = 0; b < count; b++) {
    const res = results[b];
    shape[b] = res?.n ?? null;
    if (!res) { bouquets.push(skippedBouquet()); continue; }
    renders += res.renders;
    if (res.ok) for (const [k, v] of res.values) values.set(k, v);
    bouquets.push({
      ok: res.ok, n: res.n ?? null, string: res.string ?? null, renders: res.renders,
      ...Object.fromEntries(["tries", "ratio", "at", "start", "stages"].filter((k) => res[k] !== undefined).map((k) => [k, res[k]])),
      ...(res.gaveUp && { gaveUp: true }),
    });
  }
  const ok = bouquets.every((x) => x.ok);
  return { ok, shape, values, bouquets, renders, composition: ok ? toCompositionString(values, shape) : null };
}

/**
 * Reveal from what readStall read, with any envelope's open().
 * A bouquet the reader could not prove leaves its stem count unknown, so
 * every stem count the stall rule allows is tried for it (the shape is part
 * of the check value, so a wrong guess can only fail, never mislead); the
 * envelope then rebuilds that bouquet from its parity, if the stall has room
 * for one. More than `maxUnread` unread bouquets: "damaged" without trying.
 *   const out = await readStall(png);
 *   const res = await revealFromRead(env.open, keys, out);
 */
export async function revealFromRead(open, keys, read, { stems = STALL_RULE.stems, maxUnread = 2, ...opts } = {}) {
  if (read.ok) return { ...(await open(keys, read.shape, read.values, opts)), shape: read.shape };
  const unread = read.shape.map((n, i) => (n == null ? i : -1)).filter((i) => i >= 0);
  if (unread.length > maxUnread) return { status: "damaged", unreadable: unread };
  let last = { status: "nothing" };
  for (let code = 0; code < stems.length ** unread.length; code++) {
    const shape = read.shape.slice();
    let x = code;
    for (const i of unread) { shape[i] = stems[x % stems.length]; x = Math.floor(x / stems.length); }
    const res = await open(keys, shape, read.values, opts);
    if (res.status === "ok") return { ...res, shape };
    if (res.status === "damaged") last = res;
  }
  return last;
}

// For tests and diagnostics.
export const __internals = { guessDefs, guessValues, freshFeats, createDecoder, SLOT_CHOICES, cellDistance };
export { guessDefs, guessValues };

// For tests: the features the reader decides per stem, in order.
export const READ_ORDER = Object.freeze(FEATURE_ORDER.slice());
export { SPECIES_FACTS };
