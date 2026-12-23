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
// Zero DOM, zero PIXI, zero node:crypto, like phenotype.mjs. Nothing here is
// secret: the menu is public by design; the key decides which features a given
// message uses (the rule roulette, decision D10).

import { ALL_SPECIES } from "./phenotype.mjs";

export const PACK_ID = "keyflower/bouquet-pack/v1-draft";

// Floristry roles (STEGO-PLAN "Why semantic / compositional rules").
export const ROLES = Object.freeze({
  focal: Object.freeze(["rose", "peony", "sunflower", "hydrangea", "orchid", "lilies", "calla-lily", "gerbera"]),
  mass: Object.freeze(["tulips", "daisy", "carnation", "cosmos", "zinnia", "chrysanthemum", "aster", "ranunculus", "scabiosa", "lisianthus", "periwinkle"]),
  line: Object.freeze(["delphinium", "snapdragon"]),
  filler: Object.freeze(["mimosa", "babys-breath", "lily-of-the-valley"]),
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
  orchid: { palette: 5, leaves: 2, stemWidth: 7, nods: true, blossom: { unit: "blooms", constant: "const N = 5;", base: 5, fewer: 4 } },
  "calla-lily": { palette: 5, leaves: 2, stemWidth: 17, nods: true, blossom: null },
  hydrangea: { palette: 5, leaves: 3, stemWidth: 16, nods: true, blossom: null },
  delphinium: { palette: 5, leaves: 2, stemWidth: 12, nods: false, blossom: { unit: "florets", constant: "const N = 34;", base: 34, fewer: 28 } },
  mimosa: { palette: 3, leaves: 4, stemWidth: 7, nods: false, blossom: { unit: "twigs", constant: "const TWIGS = 9,", base: 9, fewer: 7 } },
  "babys-breath": { palette: 3, leaves: 2, stemWidth: 8, nods: false, blossom: null },
  "lily-of-the-valley": { palette: 3, leaves: 2, stemWidth: 7, nods: false, blossom: { unit: "bells", constant: "const N = 9,", base: 9, fewer: 7 } },
  snapdragon: { palette: 6, leaves: 5, stemWidth: 12, nods: false, blossom: { unit: "florets", constant: "const N = 14;", base: 14, fewer: 11 } },
});

// Largest power of two <= n (0 and 1 give 1: no bits).
export const pow2Floor = (n) => (n < 2 ? 1 : 2 ** Math.floor(Math.log2(n)));

// The feature menu. scope: "bouquet" (once per picture of one bouquet) or
// "stem" (once per stem). tier: expected survival (STEGO-PLAN, rule roulette);
// S5 measures every medium feature and demotes any that fails.
// engine: "prng" = the engine already varies it from its scene PRNG and needs
// only an override hook; "param" = a fixed number in the species or engine
// code that S3 turns into a parameter.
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

export const PACK = Object.freeze({
  id: PACK_ID,
  speciesCount: ALL_SPECIES.length,
  roles: ROLES,
  features: FEATURES,
  excluded: EXCLUDED,
  instances: featureInstances,
});
