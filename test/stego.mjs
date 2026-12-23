// Hidden bouquets (STEGO-PLAN.md) S1 gate: `npm run test:stego`.
//
//   1. Feature inventory: every per-species fact in bouquet-pack.mjs matches
//      the species source files (palette size, leaves, stem width, nodding,
//      blossom constants), and all 24 species have exactly one role.
//   2. Pack menu: tiers valid, every option count a power of two, excluded
//      features stay out.
//   3. Core: roulette determinism, mode limits (D11), robust-only header (D12),
//      pack then unpack is the identity, unbiased draws, no silent fallback.
//   4. Capacity per mode for sample bouquets (printed, and social < file).
//   5. Slot grammar: pools, templates, floristry rules, composition strings.
//   6. Stalls: encode then decode, header on robust only, F1 (two bouquets).
//   7. Hidden stalls match ordinary stalls (two-sample chi-square, D1).
//   8. Capacity with species choice, averaged over ordinary stalls.
//   9. S2 envelope: layout, round trips for 2 to 9 bouquet stalls in both
//      modes, any single lost bouquet rebuilt, wrong key / epoch / set,
//      reordered and mixed stalls read as nothing hidden, no fixed parity
//      relation between pictures, hidden stalls match ordinary ones.
//  10. Node and WebCrypto agree on every stego vector (test/kat.mjs).
//  11. Ordinary stalls (10^5 bouquets) never reveal anything.

import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";

import { ALL_SPECIES } from "../site/flowers/lib/phenotype.mjs";
import {
  ROLES, SPECIES_FACTS, FEATURES, EXCLUDED, featureInstances, roleOf, pow2Floor,
  POOLS, TEMPLATES, STEM_COUNTS, PACK, instancesAt, bouquetSpecies, toCompositionString, parseCompositionString,
} from "../site/flowers/lib/bouquet-pack.mjs";
import {
  MODES, isPow2, validateInstances, wheel, capacity, spinHeader, spinBody, packBits, unpackBits,
  encodeStall, decodeStall, sampleStall, stallCapacity,
} from "../site/lib/stego/core.mjs";
import { suite as getSuite, hkdf } from "../src/suite.mjs";
import { createEnvelope, layout, budgets, bitsToBytes, randomBelowFrom, TAG_BITS } from "../site/lib/stego/envelope.mjs";
import { webCryptoStegoProvider } from "../site/lib/stego/webcrypto.mjs";
import { envelope, deriveStegoKeys, seal, open } from "../stego.mjs";
import { STEGO_VECTORS, computeStego } from "./kat.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
let pass = 0, fail = 0;
function check(name, ok, detail = "") {
  if (ok) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? `: ${detail}` : ""}`); }
}
const speciesSrc = (sp) => readFileSync(join(ROOT, "site/flowers/lib", `${sp}.mjs`), "utf8");
const keys = ALL_SPECIES.map(([k]) => k);

console.log("1. Feature inventory matches the species files");
{
  const roled = Object.values(ROLES).flat();
  check(`all ${keys.length} species have exactly one role`, keys.length === 24 && roled.length === 24
    && keys.every((k) => roled.filter((r) => r === k).length === 1), keys.filter((k) => !roled.includes(k)).join(", "));
  check("role sizes are focal 8, mass 10, line 2, filler 4 (periwinkle is a filler)",
    ROLES.focal.length === 8 && ROLES.mass.length === 10 && ROLES.line.length === 2 && ROLES.filler.length === 4
      && ROLES.filler.includes("periwinkle"));
  check("every species has facts, and no extra species", keys.every((k) => SPECIES_FACTS[k]) && Object.keys(SPECIES_FACTS).length === 24);

  const wrong = [];
  for (const sp of keys) {
    const src = speciesSrc(sp);
    const f = SPECIES_FACTS[sp];
    const pal = src.match(/const PALETTE = \[([\s\S]*?)\n\];/);
    const palette = pal ? (pal[1].match(/^\s*\[0x/gm) || []).length : 0;
    if (palette !== f.palette) wrong.push(`${sp} palette ${palette} != ${f.palette}`);
    const stops = src.match(/stops: \[([^\]]*)\]/);
    const leaves = stops ? stops[1].split(",").filter((s) => s.trim()).length : 3; // engine default is 3 stops
    if (leaves !== f.leaves) wrong.push(`${sp} leaves ${leaves} != ${f.leaves}`);
    const sw = +(src.match(/stemWidth: (\d+)/) || [, 16])[1];
    if (sw !== f.stemWidth) wrong.push(`${sp} stemWidth ${sw} != ${f.stemWidth}`);
    const nods = !/nod: false/.test(src);
    if (nods !== f.nods) wrong.push(`${sp} nods ${nods} != ${f.nods}`);
    if (f.blossom) {
      if (!src.includes(f.blossom.constant)) wrong.push(`${sp} blossom constant "${f.blossom.constant}" not in source`);
      const n = +(f.blossom.constant.match(/= (\d+)/) || [])[1];
      if (n !== f.blossom.base) wrong.push(`${sp} blossom base ${f.blossom.base} != ${n}`);
      if (!(f.blossom.fewer >= 2 && f.blossom.fewer < f.blossom.base)) wrong.push(`${sp} blossom fewer out of range`);
    }
  }
  check("palette, leaves, stem width, nodding and blossom constants match all 24 species files", wrong.length === 0, wrong.join("; "));
  check("blossom-count species are the spray species (orchid, delphinium, mimosa, lily of the valley, snapdragon)",
    keys.filter((k) => SPECIES_FACTS[k].blossom).sort().join(",") === "delphinium,lily-of-the-valley,mimosa,orchid,snapdragon");
  check("roleOf finds every species and rejects strangers", keys.every((k) => roleOf(k)) && roleOf("cactus") === null);
}

console.log("\n2. Pack menu");
{
  check("every feature has a valid tier and engine status",
    FEATURES.every((f) => ["robust", "medium", "fragile"].includes(f.tier) && ["prng", "param"].includes(f.engine) && f.about));
  const ids = FEATURES.map((f) => f.id);
  check("feature ids are unique", new Set(ids).size === ids.length);
  check("menu covers species-independent and per-stem features from all three tiers",
    ["robust", "medium", "fragile"].every((t) => FEATURES.some((f) => f.tier === t)));
  const bad = [];
  for (const f of FEATURES) for (const sp of keys) {
    const n = f.scope === "bouquet" ? f.options() : f.options(sp);
    if (!(n === 1 || isPow2(n))) bad.push(`${f.id}/${sp}=${n}`);
  }
  check("every option count is 1 (not applicable) or a power of two (D2)", bad.length === 0, bad.join(", "));
  check("pow2Floor", [0, 1, 2, 3, 4, 5, 8, 9].map(pow2Floor).join(",") === "1,1,2,2,4,4,8,8");
  check("fine ring-petal counts stay out of the menu", EXCLUDED.some((e) => e.id === "ring-petal-count") && !ids.includes("ring-petal-count"));
  const inst = featureInstances(["delphinium", "carnation", "rose", "tulips", "snapdragon"]);
  check("instances validate for a sample bouquet", validateInstances(inst).length === 0, validateInstances(inst).join("; "));
  check("upright species carry no head tilt, leafless gerbera carries no leaf features",
    !inst.some((i) => i.id === "head-tilt@0" || i.id === "head-tilt@3")
      && !featureInstances(["gerbera"]).some((i) => /^leaf-/.test(i.id)));
  check("sunflower's single look carries no colorway bits", !featureInstances(["sunflower"]).some((i) => i.feature === "colorway"));
  let threw = false;
  try { featureInstances(["cactus"]); } catch { threw = true; }
  check("unknown species is refused", threw);
}

console.log("\n3. Core: roulette, modes, header, packing");
{
  const sample = featureInstances(["delphinium", "carnation", "rose", "tulips", "snapdragon"]);
  const wb = randomBytes(4096);
  const h1 = spinHeader(sample, 8, wb), h2 = spinHeader(sample, 8, wb);
  check("same wheel bytes give the same header carriers and masks", JSON.stringify(h1) === JSON.stringify(h2));
  const robustIds = new Set(sample.filter((i) => i.tier === "robust").map((i) => i.id));
  // The sample's robust capacity is colorways only; ask for what fits.
  const robustBits = capacity(sample.filter((i) => i.tier === "robust"), "social");
  const hdr = spinHeader(sample, robustBits, wb);
  check(`header sits on robust instances only (D12), ${robustBits} bits`, hdr.every((c) => robustIds.has(c.id)));
  let overflow = false;
  try { spinHeader(sample, robustBits + 1, wb); } catch (e) { overflow = /header/.test(e.message); }
  check("a header larger than the robust capacity is refused, never spilled onto weaker tiers", overflow);

  const small = spinHeader(sample, 4, wb);
  const bodyS = spinBody(sample, small, randomBytes(4096), "social");
  const bodyF = spinBody(sample, small, randomBytes(4096), "file");
  const tierOf = new Map(sample.map((i) => [i.id, i.tier]));
  check("social mode never lands on fragile features (D11)", bodyS.every((c) => tierOf.get(c.id) !== "fragile") && bodyS.length > 0);
  check("file mode may use fragile features", bodyF.some((c) => tierOf.get(c.id) === "fragile"));
  check("body never reuses a header carrier", !bodyS.some((c) => small.some((h) => h.id === c.id)));

  const orders = new Set();
  for (let i = 0; i < 20; i++) orders.add(spinBody(sample, small, randomBytes(4096), "social").map((c) => c.id).join(","));
  check(`different wheel bytes spin different carrier orders (${orders.size}/20 distinct)`, orders.size >= 19);

  let ok = true;
  for (let t = 0; t < 500 && ok; t++) {
    const w = randomBytes(4096);
    const body = spinBody(sample, [], w, t % 2 ? "file" : "social");
    const cap = body.reduce((s, c) => s + c.bits, 0);
    const n = 1 + (t % cap);
    const bits = Array.from(randomBytes(n), (b) => b & 1);
    const vals = packBits(body, bits, () => 0);
    const back = unpackBits(body, vals, n);
    if (back.join("") !== bits.join("")) ok = false;
    for (const [id, v] of vals) if (!(v >= 0 && v < body.find((c) => c.id === id).options)) ok = false;
  }
  check("pack then unpack is the identity (500 random messages, both modes)", ok);

  const body = spinBody(sample, [], randomBytes(4096), "social");
  const cap = body.reduce((s, c) => s + c.bits, 0);
  let tooBig = false;
  try { packBits(body, new Array(cap + 1).fill(1), () => 0); } catch { tooBig = true; }
  check("a message larger than the carriers is refused", tooBig);

  // Mask makes the option uniform: same message bits, many wheels, every option seen.
  const seen = new Set();
  for (let i = 0; i < 400; i++) {
    const b = spinBody(sample, [], randomBytes(4096), "social");
    const c = b.find((x) => x.id === "colorway@3"); // tulips: 8 colorways
    seen.add(packBits([c], [0, 0, 0], () => 0).get(c.id));
  }
  check(`keyed masks spread one message over all 8 tulip colorways (${seen.size}/8)`, seen.size === 8);

  const counts = new Array(6).fill(0);
  const w = wheel(randomBytes(120000));
  for (let i = 0; i < 50000; i++) counts[w.below(6)]++;
  const chi = counts.reduce((s, c) => s + (c - 50000 / 6) ** 2 / (50000 / 6), 0);
  check(`wheel draws are unbiased (chi-square ${chi.toFixed(1)} < 20.5, 5 dof, p 0.001)`, chi < 20.5);
  let dry = false;
  try { const e = wheel(new Uint8Array(3)); e.below(5); e.below(5); } catch (e) { dry = /exhausted/.test(e.message); }
  check("running out of wheel bytes is an error, never a silent fallback", dry);
  check("unknown sharing mode is refused", (() => { try { capacity(sample, "carrier-pigeon"); return false; } catch { return true; } })());
  check("only social and file modes exist", Object.keys(MODES).join(",") === "social,file");
}

console.log("\n4. Capacity per mode (stem features only; species-per-slot bits land with the grammar)");
{
  const samples = {
    "3 stems": ["carnation", "rose", "tulips"],
    "5 stems": ["delphinium", "carnation", "rose", "tulips", "snapdragon"],
    "7 stems": ["delphinium", "mimosa", "carnation", "peony", "zinnia", "lily-of-the-valley", "snapdragon"],
  };
  let ordered = true;
  for (const [name, sp] of Object.entries(samples)) {
    const inst = featureInstances(sp);
    const r = capacity(inst.filter((i) => i.tier === "robust"), "file");
    const s = capacity(inst, "social"), f = capacity(inst, "file");
    console.log(`       ${name}: robust ${r} bits, social ${s} bits, file ${f} bits`);
    if (!(r <= s && s < f)) ordered = false;
  }
  check("robust <= social < file for every sample", ordered);
}

const rb = (() => { // fresh randomness for fills, from node:crypto
  let buf = randomBytes(0), pos = 0;
  return (n) => {
    const limit = 65536 - (65536 % n);
    for (;;) {
      if (pos + 2 > buf.length) { buf = randomBytes(65536); pos = 0; }
      const v = (buf[pos] << 8) | buf[pos + 1]; pos += 2;
      if (v < limit) return v % n;
    }
  };
})();
const bitsRand = (n) => Array.from({ length: n }, () => rb(2));
const sameBits = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

console.log("\n5. Slot grammar");
{
  const keys24 = ALL_SPECIES.map(([k]) => k);
  check("every pool is a power of two in size (or a single fixed species)",
    Object.values(POOLS).every((p) => p.length === 1 || isPow2(p.length)));
  check("every pool draws from one role", Object.entries(POOLS).every(([, p]) => new Set(p.map(roleOf)).size === 1));
  check("four templates per stem count (2 bits), stem counts 3, 5, 7",
    STEM_COUNTS.join(",") === "3,5,7" && STEM_COUNTS.every((n) => TEMPLATES[n].length === 4 && TEMPLATES[n].every((tp) => tp.length === n)));
  const roleOfPool = (pool) => roleOf(POOLS[pool][0]);
  const rules = [];
  for (const n of STEM_COUNTS) TEMPLATES[n].forEach((tp, i) => {
    const sp = tp.flatMap((pool) => POOLS[pool]);
    if (new Set(sp).size !== sp.length) rules.push(`${n}/${i} repeats a species`);
    const roles = tp.map(roleOfPool);
    if (roles[(n - 1) / 2] !== "focal") rules.push(`${n}/${i} center is not focal`);
    if (roles.filter((r) => r === "focal").length > 2) rules.push(`${n}/${i} more than two focal`);
    const fi = roles.map((r, k) => (r === "focal" ? k : -1)).filter((k) => k >= 0);
    if (fi.length === 2 && fi[1] - fi[0] !== 1) rules.push(`${n}/${i} two focals not side by side`);
    roles.forEach((r, k) => { if (r === "line" && k !== 0 && k !== n - 1) rules.push(`${n}/${i} line flower inside`); });
  });
  check("templates follow the floristry rules (no repeats, focal center, at most two focals side by side, line at the edges)", rules.length === 0, rules.join("; "));
  const patterns = STEM_COUNTS.every((n) => new Set(TEMPLATES[n].map((tp) => tp.map(roleOfPool).join("-"))).size === 4);
  check("each template's role pattern is unique within its stem count (readable from the species alone)", patterns);
  const covered = new Set(STEM_COUNTS.flatMap((n) => TEMPLATES[n].flat().flatMap((pool) => POOLS[pool])));
  check("all 24 species appear in some template (none disappears from bouquets)", keys24.every((k) => covered.has(k)), keys24.filter((k) => !covered.has(k)).join(", "));

  // Exhaustive for 3 stems: every template x species combination is
  // rule-valid and survives a composition-string round trip.
  let combos = 0, bad = 0;
  for (let tIdx = 0; tIdx < 4; tIdx++) {
    const tp = TEMPLATES[3][tIdx];
    const sizes = tp.map((pool) => POOLS[pool].length);
    const total = sizes.reduce((a, b) => a * b, 1);
    for (let k = 0; k < total; k++) {
      let r = k;
      const v = new Map([["b0.template", tIdx], ["b0.height-shape", k % 4]]);
      tp.forEach((pool, s) => { const sz = POOLS[pool].length; if (sz > 1) v.set(`b0.species@${s}`, r % sz); r = Math.floor(r / sz); });
      for (const it of instancesAt(2, v, [3])) v.set(it.id, rb(it.options));
      const str = toCompositionString(v, [3]);
      const back = parseCompositionString(str);
      if (toCompositionString(back.values, back.shape) !== str || bouquetSpecies(back.values, [3], 0).includes(null)) bad++;
      combos++;
    }
  }
  check(`all ${combos} three-stem structures round-trip through the composition string`, bad === 0 && combos === 768, `${bad} bad`);
  let sampled = 0, sbad = 0;
  for (let i = 0; i < 2000; i++) {
    const shape = Array.from({ length: 1 + rb(4) }, () => STEM_COUNTS[rb(3)]);
    const v = sampleStall(PACK, shape, rb);
    const str = toCompositionString(v, shape);
    const back = parseCompositionString(str);
    if (toCompositionString(back.values, back.shape) !== str || back.values.size !== v.size) sbad++;
    sampled++;
  }
  check(`${sampled} random 5- and 7-stem stalls round-trip`, sbad === 0);
  const rejects = [
    "kfb2;n3.t0.h0|tulips,rose,mimosa",
    "kfb1;n4.t0.h0|tulips,rose,mimosa,daisy",
    "kfb1;n3.t0.h0|rose,rose,mimosa",
    "kfb1;n3.t0.h0|tulips,rose",
    "kfb1;n3.t0.h0|tulips.c9,rose,mimosa",
    "kfb1;n3.t0.h0|tulips.zz1,rose,mimosa",
    "kfb1;n3.t0.h0|tulips.c1.c2,rose,mimosa",
    "kfb1;n3.t0.h7|tulips,rose,mimosa",
    "kfb1;n3.t0.h0|sunflower.c0,rose,mimosa",
  ];
  const accepted = rejects.filter((s) => { try { parseCompositionString(s); return true; } catch { return false; } });
  check(`malformed or rule-breaking composition strings are refused (${rejects.length})`, accepted.length === 0, accepted.join(" | "));
}

console.log("\n6. Stalls: encode then decode");
{
  const opts = (hw, mode) => ({ headerWheel: hw, bodyWheelFor: (h) => bodyWheelFrom(hw, h), mode });
  // body wheel bytes keyed by the header bits through HKDF-SHA384 (src/suite.mjs),
  // the way the S2 envelope derives them from the check value
  const bodyWheelFrom = (hw, h) => new Uint8Array(hkdf(getSuite(2), hw.subarray(0, 32), bitsToBytes(h), "stego/test/body", 4096));
  let ok = 0, trials = 0, robustOnly = true;
  for (let t = 0; t < 400; t++) {
    const mode = t % 2 ? "file" : "social";
    const shape = Array.from({ length: 2 + rb(3) }, () => STEM_COUNTS[rb(3)]);
    const hw = randomBytes(4096);
    const header = bitsRand(32);
    // size the body to what this stall can hold (estimate from an ordinary sample)
    const probe = stallCapacity(PACK, shape, sampleStall(PACK, shape, rb));
    const body = bitsRand(Math.max(1, Math.floor((mode === "file" ? probe.file : probe.social) * 0.4)));
    let v;
    try { v = encodeStall(PACK, shape, { header, body, randomBelow: rb, ...opts(hw, mode) }); } catch { continue; }
    trials++;
    const str = toCompositionString(v, shape);
    const seen = parseCompositionString(str);
    const out = decodeStall(PACK, seen.shape, seen.values, { headerBits: 32, ...opts(hw, mode) });
    if (sameBits(out.header, header) && sameBits(out.body.slice(0, body.length), body)) ok++;
  }
  check(`encode, composition string, decode round-trips header and body (${ok}/${trials} stalls of 2 to 4 bouquets, both modes)`, ok === trials && trials >= 300);

  // D12: the header lands on robust instances only. Track which ids carried header bits.
  {
    const shape = [5, 7], hw = randomBytes(4096);
    const header = bitsRand(32);
    const v = encodeStall(PACK, shape, { header, body: [1], randomBelow: rb, ...opts(hw, "file") });
    const tierById = new Map();
    for (let l = 0; l < 3; l++) for (const it of instancesAt(l, v, shape)) tierById.set(it.id, it.tier);
    const out = decodeStall(PACK, shape, v, { headerBits: 32, ...opts(hw, "file") });
    // flipping every non-robust value must leave the header intact
    const flipped = new Map(v);
    for (const [id, x] of v) if (tierById.get(id) !== "robust") flipped.set(id, x ^ 1);
    const out2 = decodeStall(PACK, shape, flipped, { headerBits: 32, ...opts(hw, "file") });
    robustOnly = sameBits(out.header, header) && sameBits(out2.header, header);
  }
  check("the check value lives on robust features only: changing every medium and fragile feature leaves it intact (D12)", robustOnly);

  // F1: one 3-stem bouquet cannot hold a 32-bit header on robust features; two can.
  let single = 0, singleTried = 0, pairOk = 0, pairTried = 0;
  for (let t = 0; t < 200; t++) {
    const hw = randomBytes(4096);
    singleTried++;
    try { encodeStall(PACK, [3], { header: bitsRand(32), body: [], randomBelow: rb, ...opts(hw, "social") }); single++; } catch (e) { if (!/stall too small/.test(e.message)) throw e; }
    pairTried++;
    try { encodeStall(PACK, [5, 5], { header: bitsRand(32), body: [], randomBelow: rb, ...opts(hw, "social") }); pairOk++; } catch (e) { if (!/stall too small/.test(e.message)) throw e; }
  }
  check(`F1: a lone 3-stem bouquet never fits a 32-bit header (${single}/${singleTried})`, single === 0);
  check(`F1: two 5-stem bouquets always fit a 32-bit header (${pairOk}/${pairTried})`, pairOk === pairTried);

  // Wrong header wheel (wrong key): the header does not come back.
  let wrong = 0;
  for (let t = 0; t < 100; t++) {
    const shape = [7, 7], header = bitsRand(32);
    const v = encodeStall(PACK, shape, { header, body: [], randomBelow: rb, ...opts(randomBytes(4096), "social") });
    const out = decodeStall(PACK, shape, v, { headerBits: 32, ...opts(randomBytes(4096), "social") });
    if (sameBits(out.header, header)) wrong++;
  }
  check(`a different key's wheel never recovers the header (${wrong}/100)`, wrong === 0);

  // Social mode decoding does not need fragile features.
  {
    const shape = [7, 5], hw = randomBytes(4096), header = bitsRand(32), body = bitsRand(20);
    const v = encodeStall(PACK, shape, { header, body, randomBelow: rb, ...opts(hw, "social") });
    const tierById = new Map();
    for (let l = 0; l < 3; l++) for (const it of instancesAt(l, v, shape)) tierById.set(it.id, it.tier);
    const noFragile = new Map([...v].filter(([id]) => tierById.get(id) !== "fragile"));
    const out = decodeStall(PACK, shape, noFragile, { headerBits: 32, ...opts(hw, "social") });
    check("social mode decodes with every fragile feature missing", sameBits(out.header, header) && sameBits(out.body.slice(0, 20), body));
    const missing = new Map(v);
    missing.delete([...v.keys()].find((id) => tierById.get(id) === "robust" && /species/.test(id)));
    let damaged = false;
    try { decodeStall(PACK, shape, missing, { headerBits: 32, ...opts(hw, "social") }); } catch (e) { damaged = /damaged/.test(e.message); }
    check("a missing robust feature reads as damaged, never as a wrong message", damaged);
  }
}

console.log("\n7. Hidden stalls look like ordinary stalls (D1)");
{
  // Two-sample chi-square per observable, 6000 stalls of shape [5, 7] each.
  const N = 6000, shape = [5, 7];
  const observables = (v) => {
    const sp = [0, 1].map((b) => bouquetSpecies(v, shape, b));
    return {
      template0: v.get("b0.template"), template1: v.get("b1.template"),
      height0: v.get("b0.height-shape"),
      center1: sp[1][3], edge0: sp[0][0], slot1of1: sp[1][1],
      leafSide0: v.get("b0.leaf-side@0") ?? "x",
      stemWidth1: v.get("b1.stem-width@3") ?? "x",
    };
  };
  const ord = {}, hid = {};
  const add = (acc, obs) => { for (const [k, x] of Object.entries(obs)) { acc[k] ??= {}; acc[k][x] = (acc[k][x] || 0) + 1; } };
  for (let i = 0; i < N; i++) add(ord, observables(sampleStall(PACK, shape, rb)));
  for (let i = 0; i < N; i++) {
    const mode = i % 2 ? "file" : "social";
    const v = encodeStall(PACK, shape, {
      header: bitsRand(32), body: bitsRand(mode === "file" ? 40 : 24), randomBelow: rb,
      headerWheel: randomBytes(2048), bodyWheelFor: () => randomBytes(4096), mode,
    });
    add(hid, observables(v));
  }
  // 99.99th-percentile chi-square critical values by degrees of freedom
  const crit = (df) => df + 3.72 * Math.sqrt(2 * df) + 6;
  const fails = [];
  for (const k of Object.keys(ord)) {
    const cats = [...new Set([...Object.keys(ord[k]), ...Object.keys(hid[k])])];
    let chi = 0;
    for (const c of cats) {
      const a = ord[k][c] || 0, b = hid[k][c] || 0, e = (a + b) / 2;
      if (e > 0) chi += ((a - e) ** 2 + (b - e) ** 2) / e;
    }
    const df = cats.length - 1;
    console.log(`       ${k}: chi-square ${chi.toFixed(1)} on ${df} dof (limit ${crit(df).toFixed(1)})`);
    if (chi > crit(df)) fails.push(k);
  }
  check("no observable separates hidden from ordinary stalls (template, height, species by slot, leaf side, stem width)", fails.length === 0, fails.join(", "));
}

console.log("\n8. Capacity with species choice (mean over 3000 ordinary single bouquets each)");
{
  for (const n of STEM_COUNTS) {
    const sum = { robust: 0, social: 0, file: 0 };
    for (let i = 0; i < 3000; i++) {
      const c = stallCapacity(PACK, [n], sampleStall(PACK, [n], rb));
      for (const k of Object.keys(sum)) sum[k] += c[k];
    }
    console.log(`       ${n} stems: robust ${(sum.robust / 3000).toFixed(1)} bits, social ${(sum.social / 3000).toFixed(1)} bits, file ${(sum.file / 3000).toFixed(1)} bits`);
  }
  check("capacity table printed", true);
}

console.log("\n9. S2 envelope");
const randShape = (lo, hi) => Array.from({ length: lo + rb(hi - lo + 1) }, () => STEM_COUNTS[rb(3)]);
const sameBytes = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);
const newKeys = (epoch = 0) => deriveStegoKeys(new Uint8Array(randomBytes(32)), { epoch });
const viaString = (v, shape) => PACK_FULL.parseCompositionString(PACK_FULL.toCompositionString(v, shape));
const without = (v, i) => new Map([...v].filter(([k]) => !k.startsWith(`b${i}.`)));
const PACK_FULL = envelope.pack;
{
  // Layout facts, pinned.
  const b7 = budgets(PACK_FULL, [7], "social")[0], b7f = budgets(PACK_FULL, [7], "file")[0];
  const b5 = budgets(PACK_FULL, [5], "social")[0], b3 = budgets(PACK_FULL, [3], "social")[0];
  check(`per-bouquet budgets (header + body): 3 stems ${b3.header}+${b3.body}, 5 stems ${b5.header}+${b5.body}, 7 stems ${b7.header}+${b7.body} social, ${b7f.header}+${b7f.body} file`,
    b3.header === 12 && b3.body === 11 && b5.header === 16 && b5.body === 19 && b7.header === 22 && b7.body === 25 && b7f.body === 45);
  let tooSmall = 0;
  for (const sh of [[3], [7], [3, 3], [5, 3]]) { try { layout(PACK_FULL, sh, "social"); } catch (e) { if (/stall too small/.test(e.message)) tooSmall++; } }
  check("stalls with under 32 robust bits are refused (F1: [3], [7], [3,3], [5,3])", tooSmall === 4);
  const L2 = layout(PACK_FULL, [5, 5], "social"), L4 = layout(PACK_FULL, [7, 7, 7, 7], "social"), L6 = layout(PACK_FULL, [7, 7, 7, 7, 7, 7], "social");
  check(`capacity pinned: [5,5] ${L2.capacityBytes} B unprotected, [7x4] ${L4.capacityBytes} B, [7x6] ${L6.capacityBytes} B protected (social)`,
    !L2.isProtected && L2.capacityBytes === 3 && L4.isProtected && L4.capacityBytes === 9 && L6.capacityBytes === 20);
  let disjoint = true, onRobust = true;
  for (let t = 0; t < 300; t++) {
    const sh = randShape(2, 9);
    let L; try { L = layout(PACK_FULL, sh, t % 2 ? "file" : "social"); } catch { continue; }
    if (L.B && L.A.some((i) => L.B.includes(i))) disjoint = false;
    if (L.tagBits.some((tb, i) => tb > L.budgets[i].header)) onRobust = false;
    const per = (g) => g.reduce((s2, i) => s2 + L.tagBits[i], 0);
    if (per(L.A) !== TAG_BITS || (L.B && per(L.B) !== TAG_BITS)) onRobust = false;
  }
  check("the two check-value copies sit on disjoint bouquets, inside the robust header slices (D12)", disjoint && onRobust);
  console.log("       capacity in bytes (social / file):", ["5,5", "7,7,7", "7,7,7,7", "5,5,5,5,5", "7,7,7,7,7", "7,7,7,7,7,7", "7,7,7,7,7,7,7,7,7"]
    .map((k) => { const sh = k.split(",").map(Number); return `[${k}] ${envelope.capacityBytes(sh, "social")} / ${envelope.capacityBytes(sh, "file")}`; }).join(", "));
}
{
  // Round trips through the composition string, 2 to 9 bouquets, both modes.
  const keys = await newKeys(5);
  let ok = 0, trials = 0, sizes = new Set(), erased = 0, erasedOk = 0, misread = 0, misreadOk = 0, canary = 0;
  for (let t = 0; t < 240; t++) {
    const mode = t % 2 ? "file" : "social";
    const shape = randShape(2, 9);
    const cap = envelope.capacityBytes(shape, mode);
    if (!cap && layoutFails(shape, mode)) continue;
    const len = t % 7 === 0 ? 0 : rb(cap + 1);
    const payload = new Uint8Array(randomBytes(len));
    const v = await seal(keys, payload, { shape, mode });
    const seen = viaString(v, shape);
    const r = await open(keys, seen.shape, seen.values);
    trials++;
    if (r.status === "ok" && r.mode === mode && r.repaired === null && sameBytes(r.payload, payload)) { ok++; sizes.add(shape.length); if (!len) canary++; }
    const L = layout(PACK_FULL, shape, mode);
    if (L.isProtected) {
      const e = rb(shape.length);
      erased++;
      const r2 = await open(keys, shape, without(v, e));
      if (r2.status === "ok" && r2.repaired === e && sameBytes(r2.payload, payload)) erasedOk++;
      // a misread bouquet (an ordinary bouquet in its place, nothing flagged)
      const swap = new Map(v);
      for (const k of [...swap.keys()]) if (k.startsWith(`b${e}.`)) swap.delete(k);
      PACK_FULL.fromUnit(sampleStall(PACK_FULL, [shape[e]], rb), e, swap);
      misread++;
      const r3 = await open(keys, shape, swap);
      if (r3.status === "ok" && r3.repaired === e && sameBytes(r3.payload, payload)) misreadOk++;
    }
  }
  function layoutFails(shape, mode) { try { layout(PACK_FULL, shape, mode); return false; } catch { return true; } }
  check(`seal, composition string, open round-trips (${ok}/${trials} stalls, sizes ${[...sizes].sort((a, b) => a - b).join(",")}, both modes, ${canary} empty canaries)`,
    ok === trials && trials >= 200 && [2, 3, 4, 5, 6, 7, 8, 9].every((n) => sizes.has(n)));
  check(`any single missing bouquet is rebuilt from the parity (${erasedOk}/${erased})`, erasedOk === erased && erased >= 100);
  check(`a single misread bouquet, not flagged, is found and rebuilt (${misreadOk}/${misread})`, misreadOk === misread);
}
{
  const ikm = new Uint8Array(randomBytes(32));
  const keys = await deriveStegoKeys(ikm, { epoch: 9 });
  const shape = [7, 5, 7, 7, 5, 7], payload = new Uint8Array(randomBytes(10));
  const v = await seal(keys, payload, { shape, set: 2 });
  const okNow = (await open(keys, shape, v, { set: 2 })).status === "ok";
  const res = {
    "wrong key": await open(await newKeys(9), shape, v, { set: 2 }),
    "wrong epoch": await open(await deriveStegoKeys(ikm, { epoch: 10 }), shape, v, { set: 2 }),
    "wrong set": await open(keys, shape, v, { set: 1 }),
  };
  // reorder: swap two whole 7-stem bouquets
  const swapped = new Map();
  for (const [k, x] of v) {
    const m = k.match(/^b(\d+)\.(.*)$/);
    const i = +m[1], j = i === 0 ? 2 : i === 2 ? 0 : i;
    swapped.set(`b${j}.${m[2]}`, x);
  }
  res.reordered = await open(keys, shape, swapped, { set: 2 });
  // mixed: two bouquets from another message under the same key, set and shape
  const v2 = await seal(keys, new Uint8Array(randomBytes(10)), { shape, set: 2 });
  const mixed = new Map(v);
  for (const i of [1, 4]) { for (const k of [...mixed.keys()]) if (k.startsWith(`b${i}.`)) mixed.delete(k); PACK_FULL.fromUnit(PACK_FULL.toUnit(v2, i), i, mixed); }
  res.mixed = await open(keys, shape, mixed, { set: 2 });
  const bad = Object.entries(res).filter(([, r]) => r.status !== "nothing").map(([k, r]) => `${k}: ${r.status}`);
  check("wrong key, wrong epoch, wrong set, reordered and mixed stalls read as nothing hidden", okNow && bad.length === 0, bad.join("; "));
  // one bouquet from another message: either nothing, or the original message rebuilt, never a mix
  const one = new Map(v);
  for (const k of [...one.keys()]) if (k.startsWith("b3.")) one.delete(k);
  PACK_FULL.fromUnit(PACK_FULL.toUnit(v2, 3), 3, one);
  const r1 = await open(keys, shape, one, { set: 2 });
  check("one bouquet from another message: the original comes back, repaired, never a mixed message", r1.status === "ok" && r1.repaired === 3 && sameBytes(r1.payload, payload));
  const two = without(without(v, 0), 5);
  const r2 = await open(keys, shape, two, { set: 2 });
  check("two missing bouquets read as damaged, never as a message", r2.status === "damaged" && r2.unreadable.join(",") === "0,5");
  let refused = 0;
  try { await seal(keys, new Uint8Array(envelope.capacityBytes(shape, "social") + 1), { shape }); } catch (e) { if (/too long/.test(e.message)) refused++; }
  try { await seal(keys, new Uint8Array(1), { shape: [3, 3] }); } catch (e) { if (/stall too small/.test(e.message)) refused++; }
  try { await deriveStegoKeys(new Uint8Array(16)); } catch (e) { if (/32 bytes/.test(e.message)) refused++; }
  check("too-long messages, too-small stalls and short keys are refused", refused === 3);
  const v3 = await seal(keys, payload, { shape, set: 2 });
  const sameAll = [...v].filter(([k]) => /template|species/.test(k)).every(([k, x]) => v3.get(k) === x);
  check("the same short message sealed twice gives unrelated stalls (random pad under the check value)", !sameAll);
}
{
  // The parity must not show as a fixed relation between pictures made with
  // the same key and shape (the XOR of the bouquets' template values was
  // constant before every cell got a keystream keyed by the check value).
  const keys = await newKeys();
  const shape = [7, 7, 7, 7, 7], N = 600;
  const xorCount = [0, 0, 0, 0], t2Count = new Map();
  for (let t = 0; t < N; t++) {
    const v = await seal(keys, new Uint8Array(randomBytes(rb(envelope.capacityBytes(shape, "social") + 1))), { shape });
    let x = 0;
    for (let i = 0; i < shape.length; i++) x ^= v.get(`b${i}.template`);
    xorCount[x]++;
    const pair = `${v.get("b0.template")}:${v.get("b2.template")}`; // b0 holds copy 1, b2 copy 2
    t2Count.set(pair, (t2Count.get(pair) || 0) + 1);
  }
  const chi = (counts, cats) => { const e = N / cats; return counts.reduce((s2, c) => s2 + (c - e) ** 2 / e, 0); };
  const pairCounts = [...Array(16).keys()].map((k) => t2Count.get(`${k >> 2}:${k & 3}`) || 0);
  const c1 = chi(xorCount, 4), c2 = chi(pairCounts, 16);
  console.log(`       XOR of templates: chi-square ${c1.toFixed(1)} on 3 dof; copy-1 vs copy-2 templates: ${c2.toFixed(1)} on 15 dof`);
  check("no fixed relation between bouquets across pictures with one key (template XOR and the two check-value copies look independent)", c1 < 3 + 3.72 * Math.sqrt(6) + 6 && c2 < 15 + 3.72 * Math.sqrt(30) + 6);
}
{
  // Hidden stalls through the full envelope vs ordinary stalls.
  const keys = await newKeys(), shape = [7, 5, 7, 7], N = 3000;
  const obs = (v) => {
    const sp = shape.map((_, b) => bouquetSpecies(v, shape, b));
    return { t0: v.get("b0.template"), t3: v.get("b3.template"), h1: v.get("b1.height-shape"), c2: sp[2][3], e1: sp[1][0], s3: sp[3][1], ls2: v.get("b2.leaf-side@0") ?? "x" };
  };
  const ord = {}, hid = {};
  const add = (acc, o) => { for (const [k, x] of Object.entries(o)) { acc[k] ??= {}; acc[k][x] = (acc[k][x] || 0) + 1; } };
  for (let i = 0; i < N; i++) add(ord, obs(sampleStall(PACK_FULL, shape, rb)));
  for (let i = 0; i < N; i++) {
    const mode = i % 2 ? "file" : "social";
    add(hid, obs(await seal(keys, new Uint8Array(randomBytes(rb(envelope.capacityBytes(shape, mode) + 1))), { shape, mode })));
  }
  const crit = (df) => df + 3.72 * Math.sqrt(2 * df) + 6;
  const fails = [];
  for (const k of Object.keys(ord)) {
    const cats = [...new Set([...Object.keys(ord[k]), ...Object.keys(hid[k])])];
    let c = 0;
    for (const cat of cats) { const a = ord[k][cat] || 0, b = hid[k][cat] || 0, e = (a + b) / 2; if (e > 0) c += ((a - e) ** 2 + (b - e) ** 2) / e; }
    if (c > crit(cats.length - 1)) fails.push(`${k} ${c.toFixed(1)}`);
  }
  check("sealed stalls match ordinary stalls per observable (templates, height, species by slot, leaf side; both modes)", fails.length === 0, fails.join(", "));
}
{
  // PRP sanity: a bijection, and its inverse undoes it.
  const keys = await newKeys();
  const seen = new Set();
  let inv = true;
  for (let t = 0; t < 2000; t++) {
    const x = new Uint8Array(randomBytes(4));
    const y = await envelope.prp(keys, x);
    if (!sameBytes(await envelope.prpInverse(keys, y), x)) inv = false;
    seen.add(`${x.join(",")}>${y.join(",")}`);
  }
  check("the check-value permutation inverts exactly (2000 values)", inv);
}

console.log("\n10. Node and WebCrypto agree");
{
  const browser = createEnvelope({ pack: PACK_FULL, crypto: webCryptoStegoProvider({ cryptoImpl: webcrypto }) });
  const got = await computeStego(browser);
  const diff = Object.keys(STEGO_VECTORS).filter((k) => got[k] !== STEGO_VECTORS[k]);
  check(`the WebCrypto twin reproduces every stego vector in test/kat.mjs (${Object.keys(STEGO_VECTORS).length})`, diff.length === 0, diff.join(", "));
  let cross = 0;
  const ikm = new Uint8Array(randomBytes(32));
  for (let t = 0; t < 20; t++) {
    const shape = randShape(4, 8), mode = t % 2 ? "file" : "social";
    const payload = new Uint8Array(randomBytes(rb(envelope.capacityBytes(shape, mode) + 1)));
    const [kn, kb] = [await deriveStegoKeys(ikm, { epoch: t }), await browser.deriveKeys(ikm, { epoch: t })];
    const fromNode = await seal(kn, payload, { shape, mode });
    const fromBrowser = await browser.seal(kb, payload, { shape, mode });
    const a = await browser.open(kb, shape, fromNode), b = await open(kn, shape, fromBrowser);
    if (a.status === "ok" && b.status === "ok" && sameBytes(a.payload, payload) && sameBytes(b.payload, payload)) cross++;
  }
  check(`stalls sealed in Node open in the browser twin and back (${cross}/20)`, cross === 20);
}

console.log("\n11. Ordinary stalls never reveal anything");
{
  const keys = await newKeys();
  const t0 = performance.now();
  let bouquets = 0, stalls = 0, revealed = 0;
  const statuses = {};
  while (bouquets < 100000) {
    const shape = randShape(2, 9);
    const v = sampleStall(PACK_FULL, shape, rb);
    const r = await open(keys, shape, v);
    statuses[r.status] = (statuses[r.status] || 0) + 1;
    if (r.status === "ok") revealed++;
    bouquets += shape.length; stalls++;
  }
  console.log(`       ${bouquets} bouquets in ${stalls} stalls: ${JSON.stringify(statuses)} in ${((performance.now() - t0) / 1000).toFixed(1)} s`);
  check(`${bouquets} ordinary bouquets give zero false reveals`, revealed === 0);
}

console.log(`\nstego: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
