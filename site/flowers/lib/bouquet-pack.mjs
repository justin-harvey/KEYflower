// Hidden bouquets (STEGO-PLAN.md), S1: the bouquet rule pack.
//
// A rule pack tells the generic engine (site/lib/stego/core.mjs) which
// features a picture can vary, how well each one survives being shared (its
// tier), and how many options each has. Every option count is a power of two
// (decision D2), so uniform bits map to exactly the pack's distribution.
//
// This file is the FEATURE INVENTORY step of S1: it records, per species, the
// facts the features depend on (palette size, leaf count, stem width, whether
// the head nods, countable blossoms). test/stego.mjs cross-checks every fact
// against the species source files, so a species change cannot silently break
// the pack. The slot grammar (templates, disjoint species pools, color
// schemes) lands in the next S1 step.
//
// Step 2 adds the slot grammar: species pools, templates per stem count, and
// the levelled instance list the core walks (instancesAt), plus a composition
// string (the CLI's text form of a bouquet, D4).
//
// Zero DOM, zero PIXI, zero node:crypto, like phenotype.mjs. Nothing here is
// secret: the menu is public by design; the key decides which features a given
// message uses (the rule roulette, decision D10).

import { ALL_SPECIES } from "./species-list.mjs";

export const PACK_ID = "keyflower/bouquet-pack/v1-draft";

// Floristry roles (STEGO-PLAN "Why semantic / compositional rules").
export const ROLES = Object.freeze({
  focal: Object.freeze(["rose", "peony", "sunflower", "hydrangea", "orchid", "lilies", "calla-lily", "gerbera"]),
  mass: Object.freeze(["tulips", "daisy", "carnation", "cosmos", "zinnia", "chrysanthemum", "aster", "ranunculus", "scabiosa", "lisianthus"]),
  line: Object.freeze(["delphinium", "snapdragon"]),
  // Periwinkle is a small five-petal accent, used like a filler; it also makes
  // the filler role a power of two (4).
  filler: Object.freeze(["mimosa", "babys-breath", "lily-of-the-valley", "periwinkle"]),
});

// Per-species facts, as the species files define them today.
//   palette: colorways in PALETTE (0 = one fixed look)
//   leaves:  entries in leaf.stops (the engine draws one leaf per stop)
//   stemWidth, nods (false when the species sets `nod: false`)
//   blossom: a countable unit the species draws N of, with the source
//            constant that sets N (null when nothing countable is readable)
export const SPECIES_FACTS = Object.freeze({
  rose: { palette: 3, leaves: 3, stemWidth: 16, nods: true, blossom: null },
  sunflower: { palette: 0, leaves: 3, stemWidth: 20, nods: true, blossom: null },
  tulips: { palette: 8, leaves: 1, stemWidth: 10, nods: false, blossom: null },
  daisy: { palette: 3, leaves: 2, stemWidth: 8, nods: true, blossom: null },
  gerbera: { palette: 7, leaves: 0, stemWidth: 9, nods: true, blossom: null },
  carnation: { palette: 5, leaves: 3, stemWidth: 10, nods: true, blossom: null },
  lilies: { palette: 9, leaves: 3, stemWidth: 10, nods: true, blossom: null },
  cosmos: { palette: 4, leaves: 5, stemWidth: 8, nods: true, blossom: null },
  zinnia: { palette: 6, leaves: 3, stemWidth: 12, nods: true, blossom: null },
  peony: { palette: 5, leaves: 3, stemWidth: 15, nods: true, blossom: null },
  chrysanthemum: { palette: 5, leaves: 3, stemWidth: 14, nods: true, blossom: null },
  aster: { palette: 5, leaves: 3, stemWidth: 7, nods: true, blossom: null },
  ranunculus: { palette: 6, leaves: 3, stemWidth: 11, nods: true, blossom: null },
  scabiosa: { palette: 5, leaves: 3, stemWidth: 8, nods: true, blossom: null },
  lisianthus: { palette: 5, leaves: 3, stemWidth: 8, nods: true, blossom: null },
  periwinkle: { palette: 4, leaves: 3, stemWidth: 6, nods: true, blossom: null },
  orchid: { palette: 5, leaves: 2, stemWidth: 7, nods: true, blossom: { unit: "blooms", constant: "const N = api.blossoms ?? 5;", base: 5, fewer: 4 } },
  "calla-lily": { palette: 5, leaves: 2, stemWidth: 17, nods: true, blossom: null },
  hydrangea: { palette: 5, leaves: 3, stemWidth: 16, nods: true, blossom: null },
  delphinium: { palette: 5, leaves: 2, stemWidth: 12, nods: false, blossom: { unit: "florets", constant: "const N = api.blossoms ?? 34;", base: 34, fewer: 28 } },
  mimosa: { palette: 3, leaves: 4, stemWidth: 7, nods: false, blossom: { unit: "twigs", constant: "const TWIGS = api.blossoms ?? 9,", base: 9, fewer: 7 } },
  "babys-breath": { palette: 3, leaves: 2, stemWidth: 8, nods: false, blossom: null },
  "lily-of-the-valley": { palette: 3, leaves: 2, stemWidth: 7, nods: false, blossom: { unit: "bells", constant: "const N = api.blossoms ?? 9,", base: 9, fewer: 7 } },
  snapdragon: { palette: 6, leaves: 5, stemWidth: 12, nods: false, blossom: { unit: "florets", constant: "const N = api.blossoms ?? 14;", base: 14, fewer: 11 } },
});

// Largest power of two <= n (0 and 1 give 1: no bits).
// Integer log2 by doubling (D14: no Math.log2 / ** whose last bit may differ by engine).
export const ilog2 = (n) => { let k = 0; for (let p = 2; p <= n; p *= 2) k++; return k; };
export const pow2Floor = (n) => { let p = 1; while (p * 2 <= n) p *= 2; return p; };

// The feature menu. scope: "bouquet" (once per picture of one bouquet) or
// "stem" (once per stem). tier: expected survival (STEGO-PLAN, rule roulette);
// S5 measures every medium feature and demotes any that fails.
// engine: "prng" = the engine varies it from its scene PRNG (a composition
// fixes it through an override); "param" = a number in the species or engine
// code that a composition sets. S3 wires every one of them into the engine's
// composition mode (site/flowers/lib/composition.mjs, engine.mjs createScene).
// options(species) returns the power-of-two option count for one stem (1 = the
// feature does not apply to that species).
export const FEATURES = Object.freeze([
  {
    id: "colorway", scope: "stem", tier: "robust", engine: "prng",
    about: "which of the species' colorways the bloom shows (color cycling off in stills)",
    options: (sp) => pow2Floor(SPECIES_FACTS[sp].palette),
  },
  {
    id: "height-shape", scope: "bouquet", tier: "medium", engine: "param",
    about: "relative stem heights: fan, dome, crescent or step",
    options: () => 4,
  },
  {
    id: "leaf-count", scope: "stem", tier: "medium", engine: "param",
    about: "the species' usual number of leaves, or one more",
    options: (sp) => (SPECIES_FACTS[sp].leaves > 0 ? 2 : 1),
  },
  {
    id: "leaf-side", scope: "stem", tier: "medium", engine: "prng",
    about: "whether the first leaf grows on the left or the right",
    options: (sp) => (SPECIES_FACTS[sp].leaves > 0 ? 2 : 1),
  },
  {
    id: "head-tilt", scope: "stem", tier: "medium", engine: "prng",
    about: "whether an open head tilts left or right (species that do not nod stay upright)",
    options: (sp) => (SPECIES_FACTS[sp].nods ? 2 : 1),
  },
  {
    id: "head-size", scope: "stem", tier: "medium", engine: "param",
    about: "a smaller or larger head",
    options: () => 2,
  },
  {
    id: "blossom-count", scope: "stem", tier: "medium", engine: "param",
    about: "fewer or the usual number of florets, bells, blooms or twigs on spray species",
    options: (sp) => (SPECIES_FACTS[sp].blossom ? 2 : 1),
  },
  {
    id: "stem-width", scope: "stem", tier: "fragile", engine: "param",
    about: "the usual or a wider stem (shows only as different characters along the stem)",
    options: () => 2,
  },
  {
    id: "leaf-length", scope: "stem", tier: "fragile", engine: "prng",
    about: "leaves from the short or the long half of the species' range",
    options: (sp) => (SPECIES_FACTS[sp].leaves > 0 ? 2 : 1),
  },
  {
    id: "stem-curve", scope: "stem", tier: "fragile", engine: "prng",
    about: "whether the stem bows left or right on its way up",
    options: () => 2,
  },
]);

// Features too fine to read back at 130 x 130 character cells, kept out of
// the menu on purpose (STEGO-PLAN, rule roulette).
export const EXCLUDED = Object.freeze([
  { id: "ring-petal-count", why: "24 to 28 petals per ring (daisy, aster, chrysanthemum, gerbera) are finer than one character cell" },
  { id: "exact-angles", why: "continuous leaf and petal angles do not survive the character pass" },
]);

export function roleOf(species) {
  for (const [role, list] of Object.entries(ROLES)) if (list.includes(species)) return role;
  return null;
}

// Every feature instance a bouquet of these species (left to right) offers,
// in a fixed canonical order. Each instance has a power-of-two option count
// above 1. Species choice per slot is the grammar's job (next S1 step) and is
// not listed here.
export function featureInstances(species) {
  const out = [];
  for (const f of FEATURES) {
    if (f.scope === "bouquet") {
      const n = f.options();
      if (n > 1) out.push({ id: `${f.id}`, feature: f.id, tier: f.tier, options: n });
      continue;
    }
    species.forEach((sp, slot) => {
      if (!SPECIES_FACTS[sp]) throw new Error(`unknown species: ${sp}`);
      const n = f.options(sp);
      if (n > 1) out.push({ id: `${f.id}@${slot}`, feature: f.id, tier: f.tier, options: n, slot, species: sp });
    });
  }
  return out;
}

/* ---------------- slot grammar (S1 step 2) ---------------- */

// Species pools. Every pool is a power of two in size (D2). A template never
// uses two pools that share a species, so a bouquet never repeats a species.
export const POOLS = Object.freeze({
  F8: ROLES.focal,
  F4a: Object.freeze(["rose", "peony", "sunflower", "hydrangea"]),
  F4b: Object.freeze(["orchid", "lilies", "calla-lily", "gerbera"]),
  M8: Object.freeze(["tulips", "daisy", "carnation", "cosmos", "zinnia", "chrysanthemum", "aster", "ranunculus"]),
  M4a: Object.freeze(["tulips", "daisy", "carnation", "cosmos"]),
  M4b: Object.freeze(["zinnia", "chrysanthemum", "aster", "ranunculus"]),
  M2: Object.freeze(["scabiosa", "lisianthus"]),
  L2: ROLES.line,
  L1a: Object.freeze(["delphinium"]),
  L1b: Object.freeze(["snapdragon"]),
  Fi4: ROLES.filler,
  Fi2a: Object.freeze(["mimosa", "babys-breath"]),
  Fi2b: Object.freeze(["lily-of-the-valley", "periwinkle"]),
});

// Templates per stem count, left to right. Floristry rules: odd stem counts,
// a focal flower in the middle (two at most, side by side), line flowers only
// at the outer edges, fillers at edges or between mass flowers. Four templates
// per stem count, so the template carries 2 bits. Each template's role
// pattern is unique within its stem count, so a reader can tell them apart
// from the species alone.
export const TEMPLATES = Object.freeze({
  3: Object.freeze([
    Object.freeze(["M8", "F8", "Fi4"]),
    Object.freeze(["Fi4", "F8", "M8"]),
    Object.freeze(["L2", "F8", "M8"]),
    Object.freeze(["M8", "F8", "L2"]),
  ]),
  5: Object.freeze([
    Object.freeze(["L1a", "M4a", "F8", "M4b", "L1b"]),
    Object.freeze(["Fi2a", "M4a", "F8", "M4b", "Fi2b"]),
    Object.freeze(["L2", "M4a", "F8", "M4b", "Fi4"]),
    Object.freeze(["Fi4", "M4a", "F8", "M2", "L2"]),
  ]),
  7: Object.freeze([
    Object.freeze(["L1a", "M4a", "M2", "F8", "M4b", "Fi4", "L1b"]),
    Object.freeze(["Fi2a", "M4a", "F4b", "F4a", "M4b", "M2", "Fi2b"]),
    Object.freeze(["L2", "Fi2a", "M4a", "F8", "M4b", "Fi2b", "M2"]),
    Object.freeze(["L1a", "M4a", "Fi4", "F8", "M2", "M4b", "L1b"]),
  ]),
});
export const STEM_COUNTS = Object.freeze([3, 5, 7]);
export const HEIGHT_SHAPES = Object.freeze(["fan", "dome", "crescent", "step"]);

// Stall size rule (decision D13, S3). One rule for ordinary AND hidden stalls:
// 6 to 9 bouquets (equally likely), each of 5 or 7 stems (equally likely),
// drawn without looking at the message. A message that does not fit the drawn
// stall is refused, never redrawn (redrawing would put long messages on bigger
// pictures more often than ordinary pictures are big).
export const STALL_RULE = Object.freeze({
  bouquets: Object.freeze([6, 7, 8, 9]),
  stems: Object.freeze([5, 7]),
});
export function drawStallShape(randomBelow) {
  if (typeof randomBelow !== "function") throw new TypeError("randomBelow is required");
  const m = STALL_RULE.bouquets[randomBelow(STALL_RULE.bouquets.length)];
  return Array.from({ length: m }, () => STALL_RULE.stems[randomBelow(STALL_RULE.stems.length)]);
}
// Every shape the rule can draw, with its probability (for tests and capacity
// tables). 960 shapes.
export function allStallShapes() {
  const out = [];
  const pm = 1 / STALL_RULE.bouquets.length, ps = 1 / STALL_RULE.stems.length;
  for (const m of STALL_RULE.bouquets) {
    for (let code = 0; code < STALL_RULE.stems.length ** m; code++) {
      const shape = [];
      let c = code;
      for (let i = 0; i < m; i++) { shape.push(STALL_RULE.stems[c % STALL_RULE.stems.length]); c = Math.floor(c / STALL_RULE.stems.length); }
      out.push({ shape, p: pm * ps ** m });
    }
  }
  return out;
}

// Short codes for the composition string.
const CODES = Object.freeze({
  colorway: "c", "leaf-count": "lc", "leaf-side": "ls", "head-tilt": "ht", "head-size": "hs",
  "blossom-count": "bc", "stem-width": "sw", "leaf-length": "ll", "stem-curve": "sc",
});
const BY_CODE = Object.freeze(Object.fromEntries(Object.entries(CODES).map(([k, v]) => [v, k])));
const STEM_FEATURES = FEATURES.filter((f) => f.scope === "stem");
const HEIGHT = FEATURES.find((f) => f.id === "height-shape");

function checkShape(shape) {
  if (!Array.isArray(shape) || shape.length < 1 || shape.length > 16) throw new RangeError("a stall holds 1 to 16 bouquets");
  for (const n of shape) if (!STEM_COUNTS.includes(n)) throw new RangeError(`stem count ${n} is not 3, 5 or 7`);
}

// The species in one bouquet, left to right, once its template and species
// values are known (null for a slot not decided yet).
export function bouquetSpecies(values, shape, b) {
  const t = values.get(`b${b}.template`);
  if (t === undefined) return null;
  return TEMPLATES[shape[b]][t].map((pool, s) => {
    const p = POOLS[pool];
    if (p.length === 1) return p[0];
    const v = values.get(`b${b}.species@${s}`);
    return v === undefined ? null : p[v];
  });
}

// Levelled instance list, the interface the core walks:
//   level 0: per bouquet, the template (robust) and the height shape (medium)
//   level 1: species per slot (robust; depends on the template)
//   level 2: per-stem features (depend on the species)
// Structural instances (template, species) are always robust, so the core
// decides them before it needs the next level.
export const LEVELS = 3;
export function instancesAt(level, values, shape) {
  checkShape(shape);
  const out = [];
  shape.forEach((n, b) => {
    if (level === 0) {
      out.push({ id: `b${b}.template`, tier: "robust", options: TEMPLATES[n].length });
      out.push({ id: `b${b}.height-shape`, tier: HEIGHT.tier, options: HEIGHT_SHAPES.length });
    } else if (level === 1) {
      const t = values.get(`b${b}.template`);
      if (t === undefined) throw new Error(`b${b}: template not decided before level 1`);
      TEMPLATES[n][t].forEach((pool, s) => {
        if (POOLS[pool].length > 1) out.push({ id: `b${b}.species@${s}`, tier: "robust", options: POOLS[pool].length });
      });
    } else if (level === 2) {
      const species = bouquetSpecies(values, shape, b);
      if (!species || species.includes(null)) throw new Error(`b${b}: species not decided before level 2`);
      for (const f of STEM_FEATURES) {
        species.forEach((sp, s) => {
          const k = f.options(sp);
          if (k > 1) out.push({ id: `b${b}.${f.id}@${s}`, tier: f.tier, options: k });
        });
      }
    } else throw new RangeError(`no level ${level}`);
  });
  return out;
}

// Composition string: the text form of a stall (D4).
//   kfb1;<bouquet>;<bouquet>...
//   bouquet = n<stems>.t<template>.h<height>|<stem>,<stem>,...
//   stem    = <species>[.<code><value>...]   e.g. rose.c1.ls0.ht1.hs0.sw1.ll0.sc1
export function toCompositionString(values, shape) {
  checkShape(shape);
  const parts = shape.map((n, b) => {
    const species = bouquetSpecies(values, shape, b);
    if (!species || species.includes(null)) throw new Error(`b${b}: incomplete`);
    const head = `n${n}.t${values.get(`b${b}.template`)}.h${values.get(`b${b}.height-shape`) ?? "?"}`;
    const stems = species.map((sp, s) => {
      const codes = [];
      for (const f of STEM_FEATURES) {
        const v = values.get(`b${b}.${f.id}@${s}`);
        if (v !== undefined) codes.push(`${CODES[f.id]}${v}`);
      }
      return [sp, ...codes].join(".");
    });
    return `${head}|${stems.join(",")}`;
  });
  return `kfb1;${parts.join(";")}`;
}

// Parse and validate. Throws on anything that is not a rule-following stall,
// so a reader never acts on a malformed string.
export function parseCompositionString(str) {
  if (typeof str !== "string" || str.length > 8192) throw new TypeError("composition string must be a string up to 8 KiB");
  const [magic, ...bouquets] = str.trim().split(";");
  if (magic !== "kfb1") throw new Error("not a kfb1 composition string");
  const shape = [];
  const values = new Map();
  bouquets.forEach((bq, b) => {
    const m = bq.match(/^n(\d)\.t(\d)\.h(\d)\|(.+)$/);
    if (!m) throw new Error(`bouquet ${b}: malformed`);
    const n = +m[1], t = +m[2], h = +m[3];
    if (!STEM_COUNTS.includes(n)) throw new Error(`bouquet ${b}: bad stem count`);
    if (t >= TEMPLATES[n].length) throw new Error(`bouquet ${b}: bad template`);
    if (h >= HEIGHT_SHAPES.length) throw new Error(`bouquet ${b}: bad height shape`);
    shape.push(n);
    values.set(`b${b}.template`, t);
    values.set(`b${b}.height-shape`, h);
    const stems = m[4].split(",");
    if (stems.length !== n) throw new Error(`bouquet ${b}: ${stems.length} stems, expected ${n}`);
    stems.forEach((stem, s) => {
      const [sp, ...codes] = stem.split(".");
      const pool = POOLS[TEMPLATES[n][t][s]];
      const idx = pool.indexOf(sp);
      if (idx < 0) throw new Error(`bouquet ${b} slot ${s}: ${sp} is not allowed here`);
      if (pool.length > 1) values.set(`b${b}.species@${s}`, idx);
      const seen = new Set();
      for (const c of codes) {
        const cm = c.match(/^([a-z]+)(\d+)$/);
        const id = cm && Object.hasOwn(BY_CODE, cm[1]) && BY_CODE[cm[1]];
        if (!id || seen.has(id)) throw new Error(`bouquet ${b} slot ${s}: bad feature ${c}`);
        seen.add(id);
        const k = FEATURES.find((f) => f.id === id).options(sp);
        if (k < 2 || +cm[2] >= k) throw new Error(`bouquet ${b} slot ${s}: ${c} out of range for ${sp}`);
        values.set(`b${b}.${id}@${s}`, +cm[2]);
      }
    });
  });
  checkShape(shape);
  // one spelling per stall: no reordered features, no leading zeros
  if (toCompositionString(values, shape) !== str.trim()) throw new Error("composition string is not in its standard spelling");
  return { shape, values };
}

/* ---------------- per-bouquet units (S2) ----------------
 *
 * The envelope codes every bouquet of a stall on its own, so one unreadable
 * bouquet costs only its own bits and the parity can rebuild them. A unit is
 * one bouquet seen as a stall of one (ids b0.*).
 */
export function unitShape(shape, i) {
  checkShape(shape);
  if (!Number.isInteger(i) || i < 0 || i >= shape.length) throw new RangeError(`no bouquet ${i}`);
  return [shape[i]];
}
export function toUnit(values, i) {
  const p = `b${i}.`, out = new Map();
  for (const [k, v] of values) if (k.startsWith(p)) out.set(`b0.${k.slice(p.length)}`, v);
  return out;
}
export function fromUnit(unitValues, i, into = new Map()) {
  for (const [k, v] of unitValues) {
    if (!k.startsWith("b0.")) throw new Error(`not a unit id: ${k}`);
    into.set(`b${i}.${k.slice(3)}`, v);
  }
  return into;
}

// The smallest robust / social / file capacity any one bouquet of n stems can
// have, over every template and species choice (capacity is additive over
// slots once the template is fixed, so the minimum is a sum of per-slot
// minimums). The envelope sizes its fixed per-bouquet budgets from these, so
// the layout never depends on what the encrypted bits happen to pick.
const MIN_CAP = new Map();
export function minCapacity(unit) {
  checkShape(unit);
  if (unit.length !== 1) throw new RangeError("minCapacity takes one bouquet");
  const n = unit[0];
  if (MIN_CAP.has(n)) return MIN_CAP.get(n);
  const lg = (k) => { if (k & (k - 1)) throw new RangeError(`not a power of two: ${k}`); return ilog2(k); };
  const best = { robust: Infinity, social: Infinity, file: Infinity };
  for (const tp of TEMPLATES[n]) {
    const c = { robust: lg(TEMPLATES[n].length), social: lg(TEMPLATES[n].length) + lg(HEIGHT_SHAPES.length), file: lg(TEMPLATES[n].length) + lg(HEIGHT_SHAPES.length) };
    for (const pool of tp) {
      const P = POOLS[pool], sb = P.length > 1 ? lg(P.length) : 0;
      const per = P.map((sp) => {
        const t = { robust: sb, medium: 0, fragile: 0 };
        for (const f of STEM_FEATURES) { const k = f.options(sp); if (k > 1) t[f.tier] += lg(k); }
        return { robust: t.robust, social: t.robust + t.medium, file: t.robust + t.medium + t.fragile };
      });
      for (const k of Object.keys(c)) c[k] += Math.min(...per.map((x) => x[k]));
    }
    for (const k of Object.keys(best)) best[k] = Math.min(best[k], c[k]);
  }
  const out = Object.freeze(best);
  MIN_CAP.set(n, out);
  return out;
}

// The widest robust carrier (bits), which bounds the spare bits the header
// can leave unused in its last carrier.
export const MAX_ROBUST_CARRIER_BITS = Math.max(
  ilog2(4),
  ...Object.values(POOLS).filter((p) => p.length > 1).map((p) => ilog2(p.length)),
  ...FEATURES.filter((f) => f.tier === "robust" && f.scope === "stem").flatMap((f) => ALL_SPECIES.map(([sp]) => ilog2(f.options(sp)))),
);

export const PACK = Object.freeze({
  id: PACK_ID,
  speciesCount: ALL_SPECIES.length,
  roles: ROLES,
  features: FEATURES,
  excluded: EXCLUDED,
  instances: featureInstances,
  levels: LEVELS,
  instancesAt,
  unitShape,
  toUnit,
  fromUnit,
  minCapacity,
  drawShape: drawStallShape,
  maxRobustCarrierBits: MAX_ROBUST_CARRIER_BITS,
  toCompositionString,
  parseCompositionString,
});
