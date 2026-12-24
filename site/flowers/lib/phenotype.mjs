// Shared L5 genome-driven phenotype & cryptoperiod wilting helpers.
//
// Zero DOM, zero PIXI, zero node:crypto dependencies so the exact same mapping
// runs in both Node (CLI / tests) and the browser (site/bouquet.html,
// site/flowers/bundle.html, site/flowers/lib/engine.mjs).
//
// Security note: inputs here are strictly PUBLIC visual tags (such as the
// domain-separated 16-byte HKDF "living/epoch/view" output from LivingFlower
// or viewTag()) and non-secret storage-key age ratios (cryptoperiodStatus().health).
// Nothing derived here is secret or fed back into any cryptographic key.

import { ALL_SPECIES } from "./species-list.mjs";
import { PACK, STEM_COUNTS, bouquetSpecies, toCompositionString } from "./bouquet-pack.mjs";
import { sampleStall } from "../../lib/stego/core.mjs";
import * as DM from "./detmath.mjs";

export { ALL_SPECIES };

export const SPECIES_KEYS = Object.freeze(ALL_SPECIES.map(([key]) => key));
export const SPECIES_LABELS = Object.freeze(Object.fromEntries(ALL_SPECIES));

// Stem counts of an ordinary single bouquet: the grammar's 3, 5 or 7 (D1).
export const SIZE_MIN = 3;
export const SIZE_MAX = 7;

const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const lerp = (a, b, t) => a + (b - a) * t;

// FNV-1a 32-bit string hash -> unsigned 32-bit seed.
export function hashSeed(str) {
  const s = String(str);
  let h = 2166136261 >>> 0;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

// Deterministic mulberry32 PRNG. Accepts a uint32 number, a string (hashed via
// FNV-1a), or Uint8Array (first 4 big-endian bytes, matching bouquet.html).
// When seed is null/undefined/empty string, falls back to Math.random.
export function makePrng(seed) {
  if (seed == null || seed === "") return Math.random;
  let a;
  if (typeof seed === "number" && Number.isFinite(seed)) {
    a = seed >>> 0;
  } else if (seed instanceof Uint8Array && seed.length >= 4) {
    a = ((seed[0] << 24) | (seed[1] << 16) | (seed[2] << 8) | seed[3]) >>> 0;
  } else {
    a = hashSeed(seed);
  }
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Normalize a 32-hex (or general hex) view tag / bytes / string into a
// deterministic phenotype. Since S3 (decision D1) an ordinary bouquet is drawn
// from the Hidden bouquets grammar (site/flowers/lib/bouquet-pack.mjs): 3, 5
// or 7 stems, a floristry template, species from disjoint pools, and every
// per-stem feature, so ordinary bouquets and hidden ones share one look.
// Returns { seed, count, species, labels, picks } as before (species left to
// right), plus the composition: { shape, values, composition }.
export function phenotypeFromTag(tagOrBytes) {
  let seedInput = tagOrBytes;
  let canonicalSeed;
  if (tagOrBytes instanceof Uint8Array) {
    canonicalSeed = [...tagOrBytes].map((b) => b.toString(16).padStart(2, "0")).join("");
    seedInput = tagOrBytes;
  } else {
    const s = String(tagOrBytes ?? "").trim();
    canonicalSeed = s;
    // If it's a hex tag of at least 8 hex chars (e.g. LivingFlower.view() 32-hex
    // or a genome hash), seed from its first 4 bytes so hex-string and byte-array
    // representations of the same tag always yield the exact same bouquet.
    if (/^[0-9a-f]{8,}$/i.test(s)) {
      const b0 = parseInt(s.slice(0, 2), 16);
      const b1 = parseInt(s.slice(2, 4), 16);
      const b2 = parseInt(s.slice(4, 6), 16);
      const b3 = parseInt(s.slice(6, 8), 16);
      seedInput = ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
    } else {
      seedInput = s;
    }
  }

  // A public picture, so a seeded PRNG is enough here (a hidden bouquet's
  // free choices come from crypto randomness instead, see envelope.mjs).
  const rand = makePrng(seedInput);
  const randomBelow = (n) => Math.min(n - 1, Math.floor(rand() * n));
  const count = STEM_COUNTS[randomBelow(STEM_COUNTS.length)];
  const shape = [count];
  const values = sampleStall(PACK, shape, randomBelow);
  const species = bouquetSpecies(values, shape, 0);
  const picks = species.map((k) => ALL_SPECIES.find(([key]) => key === k));
  return {
    seed: canonicalSeed,
    count,
    species,
    labels: picks.map(([, label]) => label),
    picks,
    shape,
    values,
    composition: toCompositionString(values, shape),
  };
}

// Parse & clamp storage-key cryptoperiod health into [0, 1].
// Defaults to 1 (fresh/healthy) if missing or non-finite.
export function clampHealth(raw) {
  if (raw === null || raw === undefined || raw === "") return 1;
  const n = Number(raw);
  if (!Number.isFinite(n)) return 1;
  return clamp(n, 0, 1);
}

// Map cryptoperiod health (1 = fresh key, 0 = expired key) to continuous
// visual wilting parameters for the bouquet engine and status badges.
export function wiltingMetrics(rawHealth = 1) {
  const health = clampHealth(rawHealth);
  const wilt = 1 - health;
  // Slightly superlinear onset so a fresh key (health ~0.85..1.0) stays crisp,
  // while aging and near-expiry visibly droop and dry out.
  const ease = DM.pow(wilt, 1.3);

  let state = "fresh";
  if (health <= 0) state = "expired";
  else if (health < 0.25) state = "wilting";
  else if (health < 0.6) state = "aging";

  return {
    health,
    wilt,
    state,
    // Geometry: head nods downward, stem sags outward/downward, leaves droop, petals open less
    droopRad: ease * 1.05,            // extra head droop toward gravity (0..~60 deg)
    uprightDroopRad: ease * 0.55,     // gentler bend for nod:false upright spikes/sprays
    stemSagY: ease * 145,             // downward tip sag in virtual 780x1300 space
    stemSagX: ease * 62,              // outward horizontal sag
    leafDroopRad: ease * 0.62,        // extra leaf droop
    leafScale: lerp(1, 0.78, ease),   // leaves curl/shrink slightly
    bloomCap: lerp(1, 0.58, ease),    // wilted buds open less fully
    swayAmp: lerp(1, 0.32, ease),     // heavier, slower motion
    colorCycleSpeed: health <= 0 ? 0 : lerp(1, 0.2, ease),
    // Color: desaturate + warm dry ochre/straw cast + dim luminance
    desaturate: ease * 0.78,
    warmDry: ease * 0.45,
    brightness: lerp(1, 0.54, ease),
    // Stem & leaf base colors transition from lush green to dry olive/straw
    stemColor: lerpRgbHex(0x2a8a2e, 0x6b6032, ease),
    stemHighlight: lerpRgbHex(0x8fe07a, 0x9b8c52, ease),
    leafColor: lerpRgbHex(0x2f9a35, 0x706435, ease),
    leafVein: lerpRgbHex(0xb6f08a, 0xa8985e, ease),
  };
}

export function lerpRgbHex(a, b, t) {
  const m = clamp(t, 0, 1);
  const r = Math.round(lerp((a >> 16) & 255, (b >> 16) & 255, m));
  const g = Math.round(lerp((a >> 8) & 255, (b >> 8) & 255, m));
  const bl = Math.round(lerp(a & 255, b & 255, m));
  return (r << 16) | (g << 8) | bl;
}

// Apply cryptoperiod wilting to an RGB triple (0..255). Returns [r, g, b].
// Used in engine.mjs's ASCII render pass so all 24 species (both palette-tinted
// and fixed-color vector graphics) visibly fade and dry as health drops.
export function applyWiltRgb(r, g, b, rawHealth = 1) {
  const health = clampHealth(rawHealth);
  if (health >= 0.999) return [r, g, b];
  const m = wiltingMetrics(health);
  const lum = 0.299 * r + 0.587 * g + 0.114 * b;
  // 1. Desaturate toward luminance
  let nr = lerp(r, lum, m.desaturate);
  let ng = lerp(g, lum, m.desaturate);
  let nb = lerp(b, lum, m.desaturate);
  // 2. Dry straw / sepia tint proportional to pixel luminance (preserves black background)
  const dryR = lum * 1.08;
  const dryG = lum * 0.94;
  const dryB = lum * 0.62;
  nr = lerp(nr, dryR, m.warmDry);
  ng = lerp(ng, dryG, m.warmDry);
  nb = lerp(nb, dryB, m.warmDry);
  // 3. Dim overall brightness
  nr = clamp(nr * m.brightness, 0, 255);
  ng = clamp(ng * m.brightness, 0, 255);
  nb = clamp(nb * m.brightness, 0, 255);
  return [nr, ng, nb];
}

// Build canonical relative viewer URLs from a public view tag + storage health.
export function buildRenderUrls({ view, health = 1, epoch = null } = {}) {
  const h = clampHealth(health).toFixed(3).replace(/\.?0+$/, (s) => (s.startsWith(".") ? "" : s));
  const q = new URLSearchParams();
  if (view) q.set("view", String(view));
  q.set("health", h || "1");
  if (epoch != null && Number.isFinite(Number(epoch))) q.set("epoch", String(epoch));
  const qs = q.toString();
  return {
    bundle: `flowers/bundle.html?${qs}`,
    explainer: `bouquet.html#${qs}`,
  };
}
