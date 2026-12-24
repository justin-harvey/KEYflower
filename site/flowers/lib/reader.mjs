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
//   2. tileCells: every tile is 130 x 130 character cells; the brightest
//      pixel of a cell is (nearly always exactly) the colour its character
//      was drawn in, and a cell with nothing but a grey star dot is empty.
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
// Browser only (canvas, WebGL through PIXI), like stall.mjs.

import {
  TEMPLATES, POOLS, FEATURES, STEM_COUNTS, HEIGHT_SHAPES, SPECIES_FACTS, STALL_RULE, toCompositionString,
} from "./bouquet-pack.mjs";
import { FRAME, stallGrid, stemDefs, sceneSeed, bouquetString } from "./composition.mjs";
import { createStillRenderer } from "./engine.mjs";
import { REGISTRY } from "./registry.mjs";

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

// What a species candidate gets fitted with in the slow path before it is
// compared (the features that change a head or stem the most).
const QUICK_FEATURES = ["colorway", "head-size", "head-tilt", "blossom-count", "leaf-count"];

// The most combinations of tied features the proof tries for one bouquet.
const MAX_TIE_PROOFS = 128;

/* ---------------- picture in ---------------- */

// A PNG Blob, File, ArrayBuffer or bytes, an ImageBitmap or a canvas to
// ImageData. Browser only.
export async function toImageData(src) {
  if (src && typeof src.getContext === "function") {
    return src.getContext("2d").getImageData(0, 0, src.width, src.height);
  }
  let bitmap = src;
  if (!(typeof ImageBitmap !== "undefined" && src instanceof ImageBitmap)) {
    const blob = src instanceof Blob ? src : new Blob([src], { type: "image/png" });
    // no colour management and no premultiply: the pixels exactly as stored
    bitmap = await createImageBitmap(blob, { colorSpaceConversion: "none", premultiplyAlpha: "none" });
  }
  const canvas = document.createElement("canvas");
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(bitmap, 0, 0);
  return ctx.getImageData(0, 0, bitmap.width, bitmap.height);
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

// The 130 x 130 cell grid of one tile: per cell the brightest pixel's RGB
// and a lit flag (0 = empty). A cell whose brightest pixel is a dim pure grey
// holds only a star dot (engine.mjs draws stars as dim white dots), which the
// engine's cell grid does not include, so it reads as empty.
export function tileCells(img, cell) {
  const d = img.data, W = img.width;
  const out = new Uint8ClampedArray(CELLS * 4);
  for (let r = 0; r < ROWS; r++) {
    for (let c = 0; c < COLS; c++) {
      let best = 0, bi = -1;
      for (let y = 0; y < CH; y++) {
        let i = ((cell.y + r * CH + y) * W + cell.x + c * CW) * 4;
        for (let x = 0; x < CW; x++, i += 4) {
          const s = d[i] + d[i + 1] + d[i + 2];
          if (s > best) { best = s; bi = i; }
        }
      }
      if (bi < 0) continue;
      const R = d[bi], G = d[bi + 1], B = d[bi + 2];
      if (R === G && G === B && R <= 130) continue;
      const o = (r * COLS + c) * 4;
      out[o] = R; out[o + 1] = G; out[o + 2] = B; out[o + 3] = 1;
    }
  }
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
function boxDistance(target, cand, def) {
  const c0 = Math.max(0, Math.floor((def.x - def.L * 1.2) / CW)), c1 = Math.min(COLS - 1, Math.ceil((def.x + def.L * 1.2) / CW));
  const r0 = Math.max(0, Math.floor((def.y - def.L * 1.2) / CH)), r1 = Math.min(ROWS - 1, Math.ceil((def.y + def.L * 1.2) / CH));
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
export async function readBouquet(renderer, target, pixels, b, { stems = STEM_COUNTS, onRender, yieldEvery = 8, maxStarts = 3 } = {}) {
  let renders = 0;
  const stages = {};
  let stage = "structure";
  const tick = async () => {
    renders++;
    stages[stage] = (stages[stage] || 0) + 1;
    onRender?.(renders);
    if (yieldEvery && renders % yieldEvery === 0) await new Promise((r) => setTimeout(r, 0));
  };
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
  const proof = async (g) => {
    if (g.t === undefined) return null;
    const values = guessValues(b, g);
    await tick();
    return (await proves(renderer, b, g, values, pixels)) ? values : null;
  };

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
    const dec = createDecoder(best.g, score, proof, (name) => { stage = name; });
    starts.push({ dec, d: await dec.shapeStage(1) });
  }
  starts.sort((x, y) => x.d - y.d);

  const tries = [];
  for (const { dec } of starts.slice(0, maxStarts)) {
    const res = await dec.finish();
    tries.push({ n: res.g.n, h: res.g.h, d: res.d, ok: !!res.values, guess: res.g.t === undefined ? null : bouquetCompositionString(guessValues(b, res.g), b, res.g.n) });
    if (res.values) {
      return { ok: true, n: res.g.n, values: res.values, string: bouquetCompositionString(res.values, b, res.g.n), renders, tries, stages };
    }
  }
  return { ok: false, renders, tries, stages };
}

function bouquetCompositionString(values, b, n) {
  const shape = [];
  shape[b] = n;
  return bouquetString(values, shape, b);
}

async function proves(renderer, b, g, values, pixels) {
  const shape = [];
  shape[b] = g.n;
  const out = await renderer.render(guessDefs(b, g), { seed: sceneSeed(values, shape, b) });
  const drawn = out.canvas.getContext("2d").getImageData(0, 0, FRAME.width, FRAME.height).data;
  return samePixels(drawn, pixels);
}

// Coordinate descent from a structure guess: species on shape, the template,
// the height shape, then every per-stem feature on colour, then the proof.
// If the proof fails, species are checked again with each candidate given
// its own best colorway and head (a colorway can make a wrong species look
// right), then the features again, then the proof again.
function createDecoder(start, score, proof, onStage = () => {}) {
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
  const heightOn = async (metric) => {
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
      g.feats = bestSp.map((sp, s) => (sp === g.species[s] ? g.feats[s] : freshFeats([sp])[0]));
      g.species = bestSp;
      d = bestTD; dm = "mask";
      const pools = TEMPLATES[g.n][bestT];
      for (let s = 0; s < g.n; s++) await speciesOnShape(s, POOLS[pools[s]]);
      fit = templatesFitting(g.n, g.species);
    }
    g.t = fit.length === 1 ? fit[0] : undefined;
    return g.t !== undefined;
  };

  // the proof, then the same with every combination of tied features
  const proveWithTies = async () => {
    const v = await proof(g);
    if (v) return v;
    onStage("ties");
    const list = [...ties.values()];
    let combos = 1;
    for (const t of list) combos *= t.values.length + 1;
    if (!list.length || combos > MAX_TIE_PROOFS) return null;
    for (let code = 1; code < combos; code++) {
      const c = clone(g);
      let x = code;
      for (const t of list) {
        const pick = x % (t.values.length + 1);
        x = Math.floor(x / (t.values.length + 1));
        if (pick) c.feats[t.s][t.id] = t.values[pick - 1];
      }
      const cv = await proof(c);
      if (cv) { g = c; return cv; }
    }
    return null;
  };

  const finish = async () => {
    await shapeStage(2);
    onStage("template");
    if (!(await settleTemplate())) return { g, d, values: null };
    onStage("features");

    // c. per-stem features on colour, then the proof
    ties = new Map();
    let values = (await featurePasses(3)) ?? (await proveWithTies());
    if (values) return { g, d, values };

    // d. the slow path: height on colour, then species again, slot by slot
    // from the one whose head is explained worst, every species any template
    // allows there, each fitted with its own colorway and head first. A shape
    // twin of the right species (daisy for cosmos, calla lily for orchid) is
    // the usual miss, so the proof runs after every slot that changes.
    // (Moves may pass through species lists no template allows; the template
    // is settled again before each proof.)
    onStage("slow");
    const before = clone(g);
    let again = await heightOn("full");
    // a proof attempt that leaves the guess as it was when it fails
    const tryProof = async () => {
      const keep = clone(g), keepD = d, keepM = dm, keepT = g.t;
      if (await settleTemplate()) {
        if (g.species.some((sp, i) => sp !== keep.species[i])) {
          g.species.forEach((sp, i) => { if (sp !== keep.species[i]) g.feats[i] = freshFeats([sp])[0]; });
          await base("full");
          for (const f of STEM_FEATURES) for (let i = 0; i < g.n; i++) if (g.species[i] !== keep.species[i]) await feature(i, f.id);
        }
        const v = await proof(g);
        if (v) return v;
      }
      g = keep; g.t = keepT; d = keepD; dm = keepM;
      return null;
    };
    if (again && (values = await tryProof())) return { g, d, values };
    // fit one slot's species with its own features: `quick` = the few that
    // change a head most, otherwise every feature, twice
    const fitSlot = async (s, sp, quick) => {
      if (g.species[s] !== sp) { g.species[s] = sp; g.feats[s] = freshFeats([sp])[0]; d = await score(g); dm = "full"; }
      if (quick) for (const id of QUICK_FEATURES) await feature(s, id);
      else for (let pass = 0; pass < 2; pass++) for (const f of STEM_FEATURES) await feature(s, f.id);
      return base("full");
    };
    for (const s of await score.slotsByResidual(g)) {
      const startD = await base("full"), start = clone(g);
      // every candidate fitted quickly, then the best three and the current
      // species fitted in full, and the best of those kept
      const quick = [];
      for (const sp of choices[s]) {
        if (sp === start.species[s]) continue;
        g = clone(start); d = startD; dm = "full";
        quick.push({ sp, d: await fitSlot(s, sp, true), g: clone(g) });
      }
      quick.sort((x, y) => x.d - y.d);
      g = clone(start); d = startD; dm = "full";
      let best = { g: clone(g), d: await fitSlot(s, start.species[s], false) };
      for (const q of quick.slice(0, 3)) {
        g = q.g; d = q.d; dm = "full";
        const fd = await fitSlot(s, q.sp, false);
        if (fd < best.d) best = { g: clone(g), d: fd };
      }
      g = best.g; d = best.d; dm = "full";
      const changed = g.species[s] !== start.species[s];
      if (!changed) continue;
      again = true;
      if ((values = await tryProof())) return { g, d, values };
    }
    if (!again) return { g, d, values: null };
    if (globalThis.__kfReadDebug) globalThis.__kfReadDebug.push({ h: [before.h, g.h], species: before.species.map((sp, i) => sp === g.species[i] ? null : `${i}:${sp}->${g.species[i]}`).filter(Boolean), feats: before.feats.map((f, i) => JSON.stringify(f) === JSON.stringify(g.feats[i]) ? null : `${i}:${JSON.stringify(f)}->${JSON.stringify(g.feats[i])}`).filter(Boolean) });
    if (!(await settleTemplate())) return { g, d, values: null };
    ties = new Map();
    values = (await featurePasses(2)) ?? (await proveWithTies());
    return { g, d, values };
  };

  return { shapeStage, finish };
}

/* ---------------- a whole stall ---------------- */

/**
 * Read a flower-stall picture (PNG Blob, bytes, ImageBitmap, canvas or
 * ImageData) back to its composition.
 * Returns { ok, shape, values, composition, bouquets: [{ ok, renders }], renders, ms }.
 * `values` holds every bouquet that was read (ok); a bouquet that could not
 * be proven is left out (the envelope then treats it as lost, and its parity
 * may rebuild it), never guessed.
 */
export async function readStall(src, { renderer, registry = REGISTRY, onProgress, stems } = {}) {
  const t0 = performance.now();
  const img = src && src.data && src.width ? src : await toImageData(src);
  const grid = findStall(img);
  // a stall of two or more follows the D13 size rule (5 or 7 stems); a single
  // bouquet may also have 3
  const stemCounts = stems ?? (grid.cells.length >= 2 ? STALL_RULE.stems : STEM_COUNTS);
  const own = !renderer;
  const r = renderer ?? (await createStillRenderer(registry));
  try {
    const shape = [];
    const values = new Map();
    const bouquets = [];
    let renders = 0;
    for (const cell of grid.cells) {
      const b = cell.index;
      const res = await readBouquet(r, tileCells(img, cell), tilePixels(img, cell), b, {
        stems: stemCounts, onRender: (k) => onProgress?.({ bouquet: b, of: grid.cells.length, renders: renders + k }),
      });
      renders += res.renders;
      bouquets.push({ ok: res.ok, n: res.n ?? null, string: res.string ?? null, renders: res.renders, tries: res.tries });
      shape[b] = res.n ?? null;
      if (res.ok) for (const [k, v] of res.values) values.set(k, v);
    }
    const ok = bouquets.every((x) => x.ok);
    return {
      ok, shape, values, bouquets, renders, ms: Math.round(performance.now() - t0),
      composition: ok ? toCompositionString(values, shape) : null,
    };
  } finally {
    if (own) r.destroy();
  }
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

// For tests: the features the reader decides per stem, in order.
export const READ_ORDER = Object.freeze(FEATURE_ORDER.slice());
export { SPECIES_FACTS };
