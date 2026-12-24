// Hidden bouquets (STEGO-PLAN.md), S3: from a composition to a drawable scene.
//
// A composition is the values Map of a stall (instance id -> option index,
// as made by sampleStall, encodeStall or parseCompositionString) plus its
// shape. This module turns one bouquet of it into engine defs: which species
// sits where, at which height, and every per-stem feature the engine's
// composition mode draws (colorway, leaf count and side, head tilt and size,
// blossom count, stem width, leaf length, stem curve).
//
// One code path for ordinary and hidden pictures: both are a values Map, and
// both go through bouquetDefs. Detail that never carries bits (exact angles,
// sway, stars, character jitter) comes from a scene seed made from the
// composition itself, so the same composition always gives the same picture.
//
// Zero DOM, zero PIXI, zero node:crypto, like phenotype.mjs and the pack.

import {
  TEMPLATES, HEIGHT_SHAPES, FEATURES, SPECIES_FACTS, bouquetSpecies, roleOf, toCompositionString,
} from "./bouquet-pack.mjs";

// The engine's virtual frame for one bouquet (engine.mjs: 130 x 130 cells of
// 6 x 10 pixels) and where every stem is tied.
export const FRAME = Object.freeze({ width: 780, height: 1300, baseX: 390 });

// Relative head height per position u in [-1, 1] (left to right), 1 = tallest.
// These are the four height shapes the pack names (medium tier; S5 measures
// whether they survive sharing).
export const HEIGHT_RISE = Object.freeze({
  fan: (u) => 1 - Math.abs(u),        // a point: center tallest, straight falloff
  dome: (u) => 1 - u * u,             // rounded top
  crescent: (u) => u * u,             // edges tallest, a dip in the middle
  step: (u) => (u + 1) / 2,           // rising left to right
});

const HEAD_Y = 470;          // tallest head
const HEIGHT_DEPTH = 230;    // tallest to lowest
const LINE_LIFT = 80;        // line flowers stand above their neighbors
const NEST = 22;             // alternate heads sit a little lower so they nest
const HEAD_SIZE = Object.freeze([0.9, 1.1]);
const WIDE_STEM = 1.4;

const STEM_FEATURE_IDS = FEATURES.filter((f) => f.scope === "stem").map((f) => f.id);

// The radius a bouquet of n stems uses, as bundle.html lays out a bunch.
export function headRadius(n) {
  return n <= 1 ? 275 : Math.max(135, 200 - (n - 2) * 16);
}

// FNV-1a 32-bit, like phenotype.mjs's hashSeed (kept local so this module
// stays importable on its own).
function fnv(str) {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}

// The composition string of one bouquet (no "kfb1;" prefix).
export function bouquetString(values, shape, b) {
  const one = new Map();
  const p = `b${b}.`;
  for (const [k, v] of values) if (k.startsWith(p)) one.set(`b0.${k.slice(p.length)}`, v);
  return toCompositionString(one, [shape[b]]).slice("kfb1;".length);
}

// The scene seed of one bouquet: a public function of the composition (never
// of a key), so ordinary and hidden bouquets get their free detail the same way.
export function sceneSeed(values, shape, b) {
  return `kfs1:${b}:${fnv(bouquetString(values, shape, b)).toString(16).padStart(8, "0")}`;
}

// Engine defs for bouquet b. Every def carries the slot's decoded features;
// features that do not apply to a species stay undefined (the engine then
// draws them as usual).
export function bouquetDefs(values, shape, b) {
  const n = shape[b];
  if (!TEMPLATES[n]) throw new RangeError(`stem count ${n} is not 3, 5 or 7`);
  const species = bouquetSpecies(values, shape, b);
  if (!species || species.includes(null)) throw new Error(`bouquet ${b}: species not decided`);
  const h = values.get(`b${b}.height-shape`);
  if (!Number.isInteger(h) || h < 0 || h >= HEIGHT_SHAPES.length) throw new Error(`bouquet ${b}: no height shape`);
  const rise = HEIGHT_RISE[HEIGHT_SHAPES[h]];
  const L0 = headRadius(n);
  const gap = L0 * (n <= 2 ? 0.95 : 0.92);
  // room for the largest head size at both edges
  const band = Math.min((n - 1) * gap, Math.max(0, FRAME.width - 2 * L0 * HEAD_SIZE[1] * 1.25));
  return species.map((sp, s) => {
    const f = (id) => values.get(`b${b}.${id}@${s}`);
    const frac = n === 1 ? 0 : s / (n - 1) - 0.5;
    const u = frac * 2;
    const facts = SPECIES_FACTS[sp];
    const headSize = f("head-size");
    const def = {
      species: sp,
      role: roleOf(sp),
      x: FRAME.baseX + frac * band,
      y: HEAD_Y + (1 - rise(u)) * HEIGHT_DEPTH + (s % 2) * NEST - (roleOf(sp) === "line" ? LINE_LIFT : 0),
      L: Math.round(L0 * (headSize === undefined ? 1 : HEAD_SIZE[headSize])),
      d: s * 0.3,
    };
    const cw = f("colorway");
    if (cw !== undefined) def.colorway = cw;
    const lc = f("leaf-count");
    if (lc !== undefined) def.leafCount = facts.leaves + lc;
    const ls = f("leaf-side");
    if (ls !== undefined) def.leafSide = ls ? 1 : -1;
    const ht = f("head-tilt");
    if (ht !== undefined) def.headTilt = ht ? 1 : -1;
    if (headSize !== undefined) def.headSize = headSize;
    const bc = f("blossom-count");
    if (bc !== undefined && facts.blossom) def.blossoms = bc ? facts.blossom.base : facts.blossom.fewer;
    const sw = f("stem-width");
    if (sw !== undefined) def.stemWidth = sw ? Math.round(facts.stemWidth * WIDE_STEM) : facts.stemWidth;
    const ll = f("leaf-length");
    if (ll !== undefined) def.leafLength = ll;
    const sc = f("stem-curve");
    if (sc !== undefined) def.stemCurve = sc ? 1 : -1;
    return def;
  });
}

// Every bouquet of a stall, with its scene seed: what the stall renderer draws.
export function stallScenes(values, shape) {
  return shape.map((_, b) => ({ index: b, stems: shape[b], seed: sceneSeed(values, shape, b), defs: bouquetDefs(values, shape, b) }));
}

// Grid placement of a stall's bouquets (S3 still frames): rows of at most
// `cols` bouquets, a short last row centered. 6 = 3 + 3, 7 = 4 + 3, 8 = 4 + 4,
// 9 = 3 + 3 + 3; anything else falls back to rows of 4.
export function stallGrid(count, { cellWidth = FRAME.width, cellHeight = FRAME.height, gap = 48, margin = 48 } = {}) {
  const cols = { 1: 1, 2: 2, 3: 3, 4: 2, 5: 3, 6: 3, 7: 4, 8: 4, 9: 3 }[count] ?? 4;
  const rows = Math.ceil(count / cols);
  const width = margin * 2 + cols * cellWidth + (cols - 1) * gap;
  const height = margin * 2 + rows * cellHeight + (rows - 1) * gap;
  const cells = [];
  for (let r = 0, i = 0; r < rows; r++) {
    const inRow = Math.min(cols, count - i);
    const offset = ((cols - inRow) * (cellWidth + gap)) / 2;
    for (let c = 0; c < inRow; c++, i++) {
      cells.push({ index: i, x: margin + offset + c * (cellWidth + gap), y: margin + r * (cellHeight + gap), width: cellWidth, height: cellHeight });
    }
  }
  return { width, height, cols, rows, cells };
}

// Every per-stem feature id the composition mode draws (for tests).
export const DRAWN_FEATURES = Object.freeze(STEM_FEATURE_IDS.slice());
