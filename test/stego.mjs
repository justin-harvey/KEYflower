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
//  12. S3 stall size rule (D13): 6 to 9 bouquets of 5 or 7 stems drawn blind,
//      smallest capacity pinned, hide refuses (never redraws), and ordinary and
//      hidden stalls share one shape distribution.
//  13. S3 composition mode (engine through a PIXI mock): every drawn feature
//      lands in the scene, stills are deterministic, heads stay in the frame,
//      the stall grid.
//  14. S4 exact reader, the parts that need no browser: the stall finder
//      (sizes, black gaps, 7 against 8 bouquets, refusals), the cell grid
//      (star dots read as empty), the reader's guesses map to exactly the
//      pack's values, and per-stem streams keep a stem's free detail its own.
//  15. The in-app renderer (D14): same bytes everywhere.
//  16. S5 without a browser (robust.mjs): registration (count, scale, offset
//      to a quarter pixel) in area-resized and screenshot-like pictures, and
//      the cell-means score (exact on an untouched picture, no leak, no JPEG
//      clip weight, the clip model desaturates); the real-channel matrix is
//      test:stego-robust.

import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";

import { ALL_SPECIES } from "../site/flowers/lib/phenotype.mjs";
import {
  ROLES, SPECIES_FACTS, FEATURES, EXCLUDED, featureInstances, roleOf, pow2Floor,
  POOLS, TEMPLATES, STEM_COUNTS, PACK, instancesAt, bouquetSpecies, toCompositionString, parseCompositionString,
  STALL_RULE, drawStallShape, allStallShapes,
} from "../site/flowers/lib/bouquet-pack.mjs";
import {
  MODES, isPow2, validateInstances, wheel, capacity, spinHeader, spinBody, packBits, unpackBits,
  encodeStall, decodeStall, sampleStall, stallCapacity, sampleOrdinary,
} from "../site/lib/stego/core.mjs";
import { suite as getSuite, hkdf } from "../src/suite.mjs";
import { createEnvelope, layout, budgets, bitsToBytes, randomBelowFrom, TAG_BITS } from "../site/lib/stego/envelope.mjs";
import { webCryptoStegoProvider } from "../site/lib/stego/webcrypto.mjs";
import { envelope, deriveStegoKeys, seal, hide, open, ordinaryStall } from "../stego.mjs";
import { createHash } from "node:crypto";
import { bouquetDefs, stallScenes, stallGrid, sceneSeed, drawnMismatches, FRAME, DRAWN_FEATURES } from "../site/flowers/lib/composition.mjs";
import { createStillRenderer } from "../site/flowers/lib/engine.mjs";
import { installPixiMock } from "./fixtures/pixi-mock.mjs";
import { createPixiStillRenderer } from "../site/flowers/lib/engine.mjs";
// D14: the pinned bytes of section 15's fixed bouquet (sha256 of its RGBA)
const STILL_GOLDEN = "c72475cc14f7a951a57f92f64fd35517a41447cdf1573becf92bccad8180b03e";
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
      const n = +(f.blossom.constant.match(/(\d+)[;,]$/) || [])[1];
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

console.log("\n12. Stall size rule (D13)");
{
  // a seeded byte source, so a draw can be replayed exactly
  const seeded = (seed) => {
    let ctr = 0;
    return randomBelowFrom((n) => {
      const out = new Uint8Array(n);
      for (let o = 0; o < n; o += 48) out.set(createHash("sha384").update(`${seed}/${ctr++}`).digest().subarray(0, Math.min(48, n - o)), o);
      return out;
    });
  };
  const shapes = allStallShapes();
  const psum = shapes.reduce((s, x) => s + x.p, 0);
  check(`the rule spans ${shapes.length} shapes (6 to 9 bouquets of 5 or 7 stems), probabilities sum to 1`,
    shapes.length === 960 && Math.abs(psum - 1) < 1e-12 && shapes.every((x) => x.shape.length >= 6 && x.shape.length <= 9 && x.shape.every((n) => n === 5 || n === 7)));
  const stat = { social: { min: Infinity, mean: 0, fit16: 0 }, file: { min: Infinity, mean: 0, fit16: 0 } };
  for (const { shape, p } of shapes) {
    for (const mode of ["social", "file"]) {
      const c = envelope.capacityBytes(shape, mode);
      stat[mode].min = Math.min(stat[mode].min, c);
      stat[mode].mean += p * c;
      if (c >= 16) stat[mode].fit16 += p;
    }
  }
  console.log(`       bytes social / file: smallest ${stat.social.min} / ${stat.file.min}, mean ${stat.social.mean.toFixed(1)} / ${stat.file.mean.toFixed(1)}, a 16-byte key fits ${(stat.social.fit16 * 100).toFixed(1)}% / ${(stat.file.fit16 * 100).toFixed(1)}% of draws`);
  check("smallest stall under the rule holds 12 bytes (social) and 21 bytes (file), pinned", stat.social.min === 12 && stat.file.min === 21);
  check("a 128-bit key fits about 85% of draws in social mode and every draw in file mode",
    Math.abs(stat.social.fit16 - 0.85) < 0.01 && stat.file.fit16 === 1);
  check("mean capacity 23.3 bytes (social) and 36.8 bytes (file)",
    Math.abs(stat.social.mean - 23.3) < 0.06 && Math.abs(stat.file.mean - 36.8) < 0.06);

  // drawStallShape is uniform over bouquet count and stem count
  const N = 8000, byM = new Map(), byStem = { 5: 0, 7: 0 };
  for (let t = 0; t < N; t++) {
    const sh = drawStallShape(rb);
    byM.set(sh.length, (byM.get(sh.length) || 0) + 1);
    for (const n of sh) byStem[n]++;
  }
  const chiM = STALL_RULE.bouquets.reduce((s, m) => s + ((byM.get(m) || 0) - N / 4) ** 2 / (N / 4), 0);
  const stems = byStem[5] + byStem[7];
  const chiS = ((byStem[5] - stems / 2) ** 2 + (byStem[7] - stems / 2) ** 2) / (stems / 2);
  check(`drawn shapes are uniform: bouquet count chi-square ${chiM.toFixed(1)} < 16.3 (3 dof), stem count ${chiS.toFixed(1)} < 10.8 (1 dof)`,
    chiM < 16.3 && chiS < 10.8 && [...byM.keys()].every((m) => m >= 6 && m <= 9));

  // hide draws the shape blind, from the same randomness the rule uses
  const keys = await newKeys(3);
  const payload = new Uint8Array(randomBytes(10));
  const r = await hide(keys, payload, { randomBelow: seeded("a") });
  const replay = drawStallShape(seeded("a"));
  const back = await open(keys, r.shape, viaString(r.values, r.shape).values);
  check("hide without a shape draws it with the rule (replayed exactly) and the stall opens",
    r.shape.join(",") === replay.join(",") && back.status === "ok" && sameBytes(back.payload, payload));
  let okCount = 0;
  for (let t = 0; t < 12; t++) {
    const mode = t % 2 ? "file" : "social";
    const p = new Uint8Array(randomBytes(rb(13)));
    const h = await hide(keys, p, { mode });
    const o = await open(keys, h.shape, viaString(h.values, h.shape).values);
    if (o.status === "ok" && sameBytes(o.payload, p) && h.mode === mode && h.shape.length >= 6) okCount++;
  }
  check(`messages up to 12 bytes always fit, both modes (${okCount}/12)`, okCount === 12);

  // too long: refused after ONE draw, pointing to file mode; never redrawn
  let calls = 0;
  const inner = seeded("b");
  const counting = (n) => { calls++; return inner(n); };
  let refused = null;
  try { await hide(keys, new Uint8Array(40), { randomBelow: counting }); } catch (e) { refused = e; }
  const expectShape = drawStallShape(seeded("b"));
  check("a message that does not fit is refused after one blind draw, never redrawn, and the error names file mode",
    refused?.code === "STEGO_TOO_LONG" && /file mode/.test(refused.message) && calls === 1 + expectShape.length);
  let refusedFile = null;
  try { await hide(keys, new Uint8Array(70), { mode: "file" }); } catch (e) { refusedFile = e; }
  check("in file mode the refusal points to a shorter secret", refusedFile?.code === "STEGO_TOO_LONG" && /shorter secret/.test(refusedFile.message));

  // ordinary and hidden stalls share one shape distribution
  const keyOf = (sh) => `${sh.length}:${sh.filter((n) => n === 7).length}`;
  const hid = new Map(), ord = new Map(), M = 1500;
  for (let t = 0; t < M; t++) {
    const h = await hide(keys, new Uint8Array(randomBytes(rb(13))), { mode: "social" });
    hid.set(keyOf(h.shape), (hid.get(keyOf(h.shape)) || 0) + 1);
    const o = sampleOrdinary(PACK_FULL, rb);
    ord.set(keyOf(o.shape), (ord.get(keyOf(o.shape)) || 0) + 1);
  }
  let chi2 = 0, dof = -1;
  for (const k of new Set([...hid.keys(), ...ord.keys()])) {
    const a = hid.get(k) || 0, b = ord.get(k) || 0;
    if (a + b < 10) continue;
    chi2 += (a - b) ** 2 / (a + b);
    dof++;
  }
  const crit = dof + 3.72 * Math.sqrt(2 * dof) + 6;
  check(`hidden and ordinary stalls share one shape distribution (two-sample chi-square ${chi2.toFixed(1)}, ${dof} dof, bound ${crit.toFixed(1)})`, chi2 < crit);
  check("ordinary stalls under the rule are full stalls the reader accepts", (() => {
    const o = sampleOrdinary(PACK_FULL, rb);
    return o.shape.length >= 6 && viaString(o.values, o.shape).shape.join(",") === o.shape.join(",");
  })());
}

console.log("\n13. Composition mode (the scene, through a PIXI mock)");
{
  const registry = {};
  for (const [sp] of ALL_SPECIES) registry[sp] = (await import(`../site/flowers/lib/${sp}.mjs`)).default;
  const env = installPixiMock();
  try {
    const r = await createPixiStillRenderer(registry);
    const facts = SPECIES_FACTS;
    const errs = [];
    let stems = 0, bouquets = 0;
    const seenFeature = new Set();
    for (let t = 0; t < 120; t++) {
      const { shape, values } = t % 2 ? sampleOrdinary(PACK_FULL, rb) : await hide(await newKeys(t), new Uint8Array(randomBytes(rb(13))), { mode: t % 4 ? "social" : "file" });
      const scenes = stallScenes(values, shape);
      for (const sc of scenes) {
        bouquets++;
        const xs = sc.defs.map((d) => d.x);
        if (!xs.every((x, i) => i === 0 || x > xs[i - 1])) errs.push(`b${sc.index}: slots not left to right`);
        if (sc.defs.map((d) => d.species).join(",") !== bouquetSpecies(values, shape, sc.index).join(",")) errs.push(`b${sc.index}: species order`);
        const out = await r.render(sc.defs, { seed: sc.seed });
        for (const d of sc.defs) {
          stems++;
          const s = sc.defs.indexOf(d);
          const a = out.stems.find((x) => x.species === d.species);
          const v = (id) => values.get(`b${sc.index}.${id}@${s}`);
          const f = facts[d.species];
          const bad = (what) => errs.push(`b${sc.index}.${d.species}: ${what}`);
          if (!a) { bad("not drawn"); continue; }
          if (v("colorway") !== undefined) { seenFeature.add("colorway"); if (a.colorway !== v("colorway")) bad(`colorway ${a.colorway} != ${v("colorway")}`); }
          if (v("leaf-count") !== undefined) { seenFeature.add("leaf-count"); if (a.leaves !== f.leaves + v("leaf-count")) bad(`leaves ${a.leaves}`); }
          else if (a.leaves !== f.leaves) bad(`leaves ${a.leaves} without a leaf-count value`);
          if (v("leaf-side") !== undefined) { seenFeature.add("leaf-side"); if (a.firstSide !== (v("leaf-side") ? 1 : -1)) bad("leaf side"); }
          if (v("head-tilt") !== undefined) {
            seenFeature.add("head-tilt");
            if (Math.sign(a.headRot) !== (v("head-tilt") ? 1 : -1) || Math.abs(a.headRot) < 0.12 - 1e-9 || Math.abs(a.headRot) > 0.35 + 1e-9) bad(`head tilt ${a.headRot}`);
          }
          if (v("head-size") !== undefined) seenFeature.add("head-size");
          if (v("blossom-count") !== undefined) { seenFeature.add("blossom-count"); if (a.blossoms !== (v("blossom-count") ? f.blossom.base : f.blossom.fewer)) bad("blossoms"); }
          if (v("stem-width") !== undefined) { seenFeature.add("stem-width"); if (a.stemWidth !== (v("stem-width") ? Math.round(f.stemWidth * 1.4) : f.stemWidth)) bad("stem width"); }
          if (v("leaf-length") !== undefined) {
            seenFeature.add("leaf-length");
            const lf = registry[d.species].leaf || {}, lo = lf.lenMin ?? 170, hi = lf.lenMax ?? 230, mid = (lo + hi) / 2;
            if (!a.leafLens.every((len) => (v("leaf-length") ? len >= mid && len <= hi : len >= lo && len <= mid))) bad("leaf length");
          }
          if (v("stem-curve") !== undefined) { seenFeature.add("stem-curve"); if (Math.sign(a.bow) !== (v("stem-curve") ? 1 : -1) || Math.abs(a.bow) < 8) bad("stem curve"); }
        }
      }
    }
    check(`every drawn feature lands in the scene as composed (${stems} stems in ${bouquets} bouquets, ordinary and hidden)`, errs.length === 0, errs.slice(0, 6).join("; "));
    // the shared checker (used by the browser gate and the S4 reader) agrees,
    // and catches a stem drawn the wrong way
    {
      const { shape, values } = sampleOrdinary(PACK_FULL, rb);
      const drawn = [];
      for (const sc of stallScenes(values, shape)) drawn.push((await r.render(sc.defs, { seed: sc.seed })).stems);
      const clean = drawnMismatches(values, shape, drawn, registry);
      const tampered = drawn.map((b) => b.map((x) => ({ ...x })));
      tampered[0][0].firstSide *= -1;
      tampered[1][0].stemWidth += 1;
      check("drawnMismatches passes a faithful stall and flags a flipped leaf and a wrong stem width",
        clean.length === 0 && drawnMismatches(values, shape, tampered, registry).length >= 1, clean.join("; "));
    }
    check(`all ${DRAWN_FEATURES.length} per-stem features were exercised`, DRAWN_FEATURES.every((id) => seenFeature.has(id)), DRAWN_FEATURES.filter((id) => !seenFeature.has(id)).join(", "));

    // blossom counts really change what the species builds
    const parts = [];
    for (const [sp, f] of Object.entries(facts).filter(([, x]) => x.blossom)) {
      const sizes = [];
      for (const n of [f.blossom.fewer, f.blossom.base]) {
        await r.render([{ species: sp, x: 390, y: 470, L: 160, d: 0, blossoms: n }], { seed: "blossoms" });
        const countPts = (node) => (node.pts ? node.pts.length : 0) + node.children.reduce((s2, ch) => s2 + countPts(ch), 0);
        sizes.push(countPts(env.layers()[2]));
      }
      parts.push(`${sp} ${sizes.join("<")}`);
      if (!(sizes[0] < sizes[1])) parts.push("FAIL");
    }
    check(`fewer blossoms draw less (${parts.filter((x) => x !== "FAIL").join(", ")})`, parts.length === 5 && !parts.includes("FAIL"));

    // determinism: one composition, one picture
    const { shape, values } = sampleOrdinary(PACK_FULL, rb);
    const shot = async () => {
      const outs = [];
      for (const sc of stallScenes(values, shape)) {
        env.drawCalls.length = 0;
        const out = await r.render(sc.defs, { seed: sc.seed });
        outs.push(JSON.stringify(out.stems), createHash("sha256").update(JSON.stringify(env.drawCalls)).digest("hex"));
      }
      return outs.join("|");
    };
    const s1 = await shot(), s2 = await shot();
    const again = stallScenes(PACK_FULL.parseCompositionString(PACK_FULL.toCompositionString(values, shape)).values, shape);
    check("the same composition gives the same features and the same characters every time (also after a trip through the string)",
      s1 === s2 && again.every((sc, i) => sc.seed === sceneSeed(values, shape, i)));
    const other = sampleOrdinary(PACK_FULL, rb);
    check("different compositions give different scene seeds", sceneSeed(values, shape, 0) !== sceneSeed(other.values, other.shape, 0) || PACK_FULL.toCompositionString(values, shape) === PACK_FULL.toCompositionString(other.values, other.shape));

    // every head stays inside its frame, for every height shape and stem count
    const over = [];
    let framed = 0;
    for (let t = 0; t < 1200; t++) {
      const n = STEM_COUNTS[t % 3];
      const v = sampleStall(PACK_FULL, [n], rb);
      v.set("b0.height-shape", t % 4);
      const sc = stallScenes(v, [n])[0];
      await r.render(sc.defs, { seed: sc.seed });
      const b = env.headBounds();
      framed++;
      if (b.minX < 0 || b.maxX > FRAME.width || b.minY < 0 || b.maxY > FRAME.height) over.push(`${PACK_FULL.toCompositionString(v, [n]).slice(5, 60)} x ${b.minX | 0}..${b.maxX | 0} y ${b.minY | 0}..${b.maxY | 0}`);
    }
    check(`every head stays inside the 780 x 1300 frame (${framed - over.length}/${framed} bouquets, all height shapes, 3 to 7 stems)`, over.length === 0, over.slice(0, 3).join("; "));

    // height shapes order the heads as named
    let v5;
    do v5 = sampleStall(PACK_FULL, [5], rb); while (v5.get("b0.template") !== 1); // Fi2a M4a F8 M4b Fi2b: no line flowers
    const ys = (h) => { v5.set("b0.height-shape", h); return bouquetDefs(v5, [5], 0).map((d) => d.y - (d.role === "line" ? -80 : 0) - (bouquetDefs(v5, [5], 0).indexOf(d) % 2) * 22); };
    const [fan, dome, cres, step] = [0, 1, 2, 3].map(ys);
    check("height shapes: fan and dome peak in the middle, crescent dips there, step rises left to right",
      fan[2] < fan[0] && dome[2] < dome[0] && dome[1] < fan[1] && cres[2] > cres[0] && step[4] < step[0] && step[2] < step[0]);
    r.destroy();
  } finally {
    env.restore();
  }
  const g = [6, 7, 8, 9].map((m) => stallGrid(m));
  const rowsOf = (gr) => { const by = new Map(); for (const c of gr.cells) by.set(c.y, (by.get(c.y) || 0) + 1); return [...by.values()].join("+"); };
  const noOverlap = g.every((gr) => gr.cells.every((a, i) => gr.cells.every((b, j) => i === j || a.x + a.width <= b.x || b.x + b.width <= a.x || a.y + a.height <= b.y || b.y + b.height <= a.y))
    && gr.cells.every((c) => c.x >= 0 && c.y >= 0 && c.x + c.width <= gr.width && c.y + c.height <= gr.height));
  check(`stall grid rows: ${g.map(rowsOf).join(", ")} (6 to 9 bouquets), cells inside the picture and apart`,
    g.map(rowsOf).join(",") === "3+3,4+3,4+4,3+3+3" && noOverlap);
}

console.log("\n14. S4 exact reader (no browser)");
{
  const R = await import("../site/flowers/lib/reader.mjs");
  const { findStall, tileCells, cellDistance, maskDistance, __internals: I } = R;
  const { stemDefs, stemStream } = await import("../site/flowers/lib/composition.mjs");

  // synthetic stall pictures: black, with a short green stem near the base
  // of every cell (where every real bouquet has its tied stems)
  const fake = (count, { skip = -1, gapPixel = false } = {}) => {
    const g = stallGrid(count);
    const data = new Uint8ClampedArray(g.width * g.height * 4);
    for (const c of g.cells) {
      if (c.index === skip) continue;
      for (let y = c.y + 1200; y < c.y + 1290; y++) {
        const i = (y * g.width + c.x + 390) * 4;
        data[i] = 40; data[i + 1] = 160; data[i + 2] = 50; data[i + 3] = 255;
      }
    }
    if (gapPixel) { const i = (10 * g.width + 10) * 4; data[i] = data[i + 1] = data[i + 2] = 90; data[i + 3] = 255; }
    return { width: g.width, height: g.height, data };
  };
  const counts = [1, 2, 3, 4, 5, 6, 7, 8, 9].map((m) => { try { return findStall(fake(m)).cells.length; } catch { return -1; } });
  check(`the stall finder reads the bouquet count from size and gaps (${counts.join(", ")}), 5 and 6, and 7 and 8, apart though each pair shares a picture size`,
    counts.join(",") === "1,2,3,4,5,6,7,8,9" && stallGrid(5).width === stallGrid(6).width && stallGrid(7).width === stallGrid(8).width && stallGrid(7).height === stallGrid(8).height);
  const refuses = (img) => { try { findStall(img); return false; } catch (e) { return e.code === "STEGO_NO_STALL"; } };
  const g6 = stallGrid(6);
  check("it refuses a resized picture, a lit pixel in a gap, and a stall with a bouquet missing",
    refuses({ width: g6.width - 6, height: g6.height, data: new Uint8ClampedArray((g6.width - 6) * g6.height * 4) })
    && refuses(fake(6, { gapPixel: true })) && refuses(fake(8, { skip: 7 })) && refuses(fake(9, { skip: 4 })));

  // the cell grid: every cell read exactly from the in-app glyphs (D14)
  {
    const { GLYPHS, STAR_GLYPH, GLYPH_W, GLYPH_H } = await import("../site/flowers/lib/raster.mjs");
    const img = { width: 780, height: 1300, data: new Uint8ClampedArray(780 * 1300 * 4) };
    const stamp = (cx, cy, mask, r, g, b) => {
      for (let y = 0; y < GLYPH_H; y++) for (let x = 0; x < GLYPH_W; x++) if (mask[y * GLYPH_W + x]) img.data.set([r, g, b, 255], ((cy * 10 + y) * 780 + cx * 6 + x) * 4);
    };
    stamp(0, 0, STAR_GLYPH, 100, 100, 100);          // cell (0, 0): a star dot
    stamp(1, 0, GLYPHS["#"], 200, 50, 50);           // cell (0, 1): "#" in red
    stamp(2, 0, GLYPHS["@"], 240, 240, 240);         // cell (0, 2): "@" in white
    stamp(3, 0, GLYPHS["+"], 60, 200, 60);           // cell (0, 3): "+", then one pixel changed
    img.data.set([61, 200, 60, 255], ((4) * 780 + 3 * 6 + 2) * 4);
    const c = tileCells(img, { x: 0, y: 0, width: 780, height: 1300 });
    check("cell grid: a star dot reads as empty, a character gives its ramp index and exact colour, a changed cell is marked unknown",
      c[3] === 0 && c[7] === 10 && c[4] === 200 && c[5] === 50 && c[6] === 50 && c[11] === 12 && c[8] === 240 && c[15] === 255 && c.unknown === 1);
    const other = c.slice(); other[4] = 190;
    check("distances: zero for the same grid, colour counts on lit cells, shape counts lit against empty",
      cellDistance(c, c) === 0 && cellDistance(c, other) === 10 && maskDistance(c, other) === 0 && maskDistance(c, new Uint8ClampedArray(c.length)) === 3);
  }

  // every species a template allows in a slot is a choice the reader tries
  const covered = STEM_COUNTS.every((n) => TEMPLATES[n].every((t) => t.every((pool, s) => POOLS[pool].every((sp) => I.SLOT_CHOICES[n][s].includes(sp)))));
  check(`the reader's species choices per slot cover every template (${STEM_COUNTS.map((n) => I.SLOT_CHOICES[n].map((x) => x.length).join("/")).join(", ")})`, covered);

  // a finished guess is exactly the pack's values, and draws the same defs
  let same = 0, total = 0;
  const bad = [];
  for (let t = 0; t < 600; t++) {
    const n = STEM_COUNTS[t % 3];
    const values = sampleStall(PACK_FULL, [n], rb);
    const species = bouquetSpecies(values, [n], 0);
    const feats = species.map((sp, s) => {
      const f = {};
      for (const feat of FEATURES) if (feat.scope === "stem" && feat.options(sp) > 1) f[feat.id] = values.get(`b0.${feat.id}@${s}`);
      return f;
    });
    const g = { n, t: values.get("b0.template"), h: values.get("b0.height-shape"), species, feats };
    total++;
    const back = I.guessValues(0, g);
    const key = (m) => [...m].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join(";");
    const defsSame = JSON.stringify(I.guessDefs(0, g)) === JSON.stringify(bouquetDefs(values, [n], 0));
    if (key(back) === key(values) && defsSame) same++; else if (bad.length < 3) bad.push(toCompositionString(values, [n]).slice(0, 60));
  }
  check(`a reader guess maps to exactly the pack's values and draws the same defs (${same}/${total} bouquets, 3, 5 and 7 stems)`, same === total, bad.join("; "));

  // stem streams: public, per stem, never a function of the stem's features
  {
    const values = sampleStall(PACK_FULL, [7], rb);
    const defs = bouquetDefs(values, [7], 0);
    const v2 = new Map(values);
    for (const [k, v] of values) if (/@3$/.test(k) && !k.includes("species")) v2.set(k, v ? 0 : 1);
    const defs2 = bouquetDefs(v2, [7], 0);
    check("a stem's stream names its stall position, stem count, height shape, slot and species, and none of its features",
      defs.every((d, s) => d.stream === stemStream(0, 7, values.get("b0.height-shape"), s, d.species)) && defs.every((d, s) => d.stream === defs2[s].stream)
      && new Set(defs.map((d) => d.stream)).size === 7 && stemStream(1, 7, 0, 0, "rose") !== stemStream(0, 7, 0, 0, "rose"));
  }
  {
    const registry = {};
    for (const [sp] of ALL_SPECIES) registry[sp] = (await import(`../site/flowers/lib/${sp}.mjs`)).default;
    {
      const r = await createStillRenderer(registry);
      const errs = [];
      let flips = 0;
      const geo = (x) => JSON.stringify([x.x, x.y, x.L, x.leaves, x.firstSide, x.leafLens.map((l) => +l.toFixed(6)), +x.headRot.toFixed(9), +x.bow.toFixed(9)]);
      for (let t = 0; t < 40; t++) {
        const n = t % 2 ? 7 : 5;
        const values = sampleStall(PACK_FULL, [n], rb);
        const base = (await r.render(bouquetDefs(values, [n], 0), { seed: "a" })).stems;
        const s = t % n;
        for (const [k, v] of values) {
          if (!k.endsWith(`@${s}`) || k.includes("species")) continue;
          const v2 = new Map(values);
          v2.set(k, v ? 0 : 1);
          // a different scene seed too: stars and jitter never move geometry
          const out = (await r.render(bouquetDefs(v2, [n], 0), { seed: "b" })).stems;
          flips++;
          const sp = bouquetSpecies(values, [n], 0);
          for (let o = 0; o < n; o++) {
            if (o === s) continue;
            const a = base.find((x) => x.species === sp[o]), b = out.find((x) => x.species === sp[o]);
            if (geo(a) !== geo(b)) errs.push(`${k}: stem ${o} moved`);
          }
        }
      }
      check(`changing one stem's feature leaves every other stem's free detail as it was (${flips} single-feature changes)`, errs.length === 0 && flips > 200, errs.slice(0, 3).join("; "));
      r.destroy();
    }
  }
}

console.log("\n15. The in-app renderer (D14): same bytes everywhere");
{
  const lib = join(ROOT, "site/flowers/lib");
  const { readdirSync } = await import("node:fs");
  const files = [...readdirSync(lib).filter((f) => f.endsWith(".mjs") && f !== "detmath.mjs").map((f) => join(lib, f)),
    ...readdirSync(join(ROOT, "site/lib/stego")).filter((f) => f.endsWith(".mjs")).map((f) => join(ROOT, "site/lib/stego", f))];
  const banned = /\bMath\.(sin|cos|tan|asin|acos|atan|atan2|sinh|cosh|tanh|pow|exp|expm1|log|log1p|log2|log10|cbrt|hypot)\(/;
  const offenders = files.filter((f) => banned.test(readFileSync(f, "utf8"))).map((f) => f.slice(ROOT.length + 1));
  check(`no drawing or envelope module calls a Math function whose last bit may differ by engine (${files.length} files)`, offenders.length === 0, offenders.join(", "));

  const DM = await import("../site/flowers/lib/detmath.mjs");
  let worst = 0;
  for (let i = 0; i < 20000; i++) {
    const x = (rb(1 << 16) / (1 << 16) - 0.5) * 60, y = (rb(1 << 16) / (1 << 16) - 0.5) * 60, p = rb(1 << 16) / (1 << 14); // rb is 16-bit: n above 65536 never returns
    worst = Math.max(worst, Math.abs(DM.sin(x) - Math.sin(x)), Math.abs(DM.cos(x) - Math.cos(x)), Math.abs(DM.atan2(y, x) - Math.atan2(y, x)),
      p > 1e-6 ? Math.abs(DM.pow(p, 1.3) / Math.pow(p, 1.3) - 1) : 0 /* p = 0 would be 0 / 0 */, Math.abs(DM.pow(p, 3) - Math.pow(p, 3)) / (1 + p ** 3));
  }
  check(`detmath agrees with Math to ${worst.toExponential(1)} (sin, cos, atan2, pow)`, worst < 1e-12);

  const { GLYPHS, STAR_GLYPH, GLYPH_RAMP } = await import("../site/flowers/lib/raster.mjs");
  const { createStillRenderer: still } = await import("../site/flowers/lib/engine.mjs");
  const masks = [...Object.values(GLYPHS), STAR_GLYPH].map((m) => m.join(""));
  check(`our own glyphs: the 12 ramp characters (${GLYPH_RAMP}) and the star dot are all different and all visible`,
    GLYPH_RAMP === ".,:;-~=+*#%@" && new Set(masks).size === 13 && masks.every((m) => m.includes("1")));

  // a fixed bouquet: pinned bytes (changing the drawing is a decision, not an accident)
  const registry = {};
  for (const [sp] of ALL_SPECIES) registry[sp] = (await import(`../site/flowers/lib/${sp}.mjs`)).default;
  const r = await still(registry);
  const fixedValues = sampleStall(PACK_FULL, [7], ((n) => { let x = 7; return (k) => { x = (Math.imul(x, 1103515245) + 12345) >>> 0; return (x >>> 8) % k; }; })());
  const fixed = r.render(bouquetDefs(fixedValues, [7], 0), { seed: sceneSeed(fixedValues, [7], 0), cells: true });
  const sha = createHash("sha256").update(fixed.image.data).digest("hex");
  const again = (await (await still(registry)).render(bouquetDefs(fixedValues, [7], 0), { seed: sceneSeed(fixedValues, [7], 0) })).image.data;
  check(`a fixed bouquet draws the pinned bytes (${sha.slice(0, 16)}), again with a fresh renderer`,
    sha === STILL_GOLDEN && createHash("sha256").update(again).digest("hex") === sha, `got ${sha}`);

  // every cell of a drawn picture reads back exactly as the engine drew it
  const { tileCells } = await import("../site/flowers/lib/reader.mjs");
  let cellsSame = 0;
  for (let t = 0; t < 12; t++) {
    const n = t % 2 ? 7 : 5;
    const values = sampleStall(PACK_FULL, [n], rb);
    const out = r.render(bouquetDefs(values, [n], 0), { seed: sceneSeed(values, [n], 0), cells: true });
    const back = tileCells(out.image, { x: 0, y: 0, width: 780, height: 1300 });
    if (back.unknown === 0 && back.every((v, i) => v === out.cells[i])) cellsSame++;
  }
  check(`every cell of a drawn bouquet reads back exactly: character, ramp index and colour (${cellsSame}/12 bouquets)`, cellsSame === 12);

  if (process.env.KF_STEGO_SKIP_READ) {
    console.log("  skip end-to-end read (KF_STEGO_SKIP_READ)");
  } else {
    // hide, draw, read and reveal, all in Node: the browser is not needed
    const { renderStallImage } = await import("../site/flowers/lib/stall.mjs");
    const { readStall, revealFromRead } = await import("../site/flowers/lib/reader.mjs");
    const keys = await newKeys(4);
    const secret = new TextEncoder().encode("meet at the flower market");
    let hidden = null;
    for (let tries = 0; !hidden && tries < 20; tries++) {
      try { hidden = await hide(keys, secret, { mode: "file" }); } catch (e) { if (e.code !== "STEGO_TOO_LONG") throw e; }
    }
    const t0 = Date.now();
    const pic = (await renderStallImage(hidden.values, hidden.shape, { renderer: r })).image;
    const read = await readStall(pic, { renderer: r });
    const back = await revealFromRead(open, keys, read);
    check(`a ${hidden.shape.length}-bouquet file-mode stall: drawn, read back exactly and revealed, in Node (${((Date.now() - t0) / 1000).toFixed(0)} s, ${read.renders} drawings)`,
      read.ok && read.composition === toCompositionString(hidden.values, hidden.shape) && back.status === "ok" && new TextDecoder().decode(back.payload) === "meet at the flower market");
    // one changed pixel: that bouquet is unread, never guessed
    const tampered = { ...pic, data: pic.data.slice() };
    const cell = stallGrid(hidden.shape.length).cells[0];
    const i = ((cell.y + 700) * pic.width + cell.x + 390) * 4;
    tampered.data[i] ^= 0x20; tampered.data[i + 3] = 255;
    const R2 = await import("../site/flowers/lib/reader.mjs");
    const tile = R2.tileCells(tampered, cell);
    const one = await R2.readBouquet(r, tile, R2.tilePixels(tampered, cell), 0, { stems: [5, 7], yieldEvery: 0, maxStarts: 1 });
    check(`one changed pixel in a bouquet: reported unread, never guessed (${one.renders} drawings)`, !one.ok);
  }
  r.destroy();
}

console.log("\n16. S5 registration and cell-means score (no browser)");
{
  const { registerSentStall, resizeOnto } = await import("../site/flowers/lib/robust.mjs");
  const { renderStallImage } = await import("../site/flowers/lib/stall.mjs");
  const reg16 = {};
  for (const [sp] of ALL_SPECIES) reg16[sp] = (await import(`../site/flowers/lib/${sp}.mjs`)).default;
  const r = await createStillRenderer(reg16);
  // a 7- and an 8-bouquet stall: the two sizes that share one layout
  const picks = {};
  for (let i = 0; i < 200 && !(picks[7] && picks[8]); i++) {
    const st = await ordinaryStall(null);
    if ((st.shape.length === 7 || st.shape.length === 8) && !picks[st.shape.length]) picks[st.shape.length] = st;
  }
  const cases = [
    { name: "75% resize", sx: 0.75 },
    { name: "41.3% on a light page under a dark bar", sx: 0.413, pad: 29, bar: 77 },
    { name: "57.1% on a white page, uneven scale", sx: 0.571, sy: 0.5713, pad: 41, bar: 0, page: [255, 255, 255] },
  ];
  for (const n of [7, 8]) {
    const st = picks[n];
    const img = (await renderStallImage(st.values, st.shape, { renderer: r })).image;
    for (const c of cases) {
      const sx = c.sx, sy = c.sy ?? c.sx, pad = c.pad ?? 0, bar = c.bar ?? 0;
      const w = Math.round(img.width * sx), h = Math.round(img.height * sy);
      const pic = resizeOnto(img, { sx: w / img.width, sy: h / img.height, ox: pad, oy: bar + pad, outW: w + 2 * pad, outH: h + 2 * pad + bar, bg: c.page ?? (pad ? [242, 242, 244] : [0, 0, 0]) });
      for (let y = 0; y < bar; y++) pic.data.fill(17, y * pic.width * 4, (y + 1) * pic.width * 4);   // the status bar
      for (let y = 0; y < bar; y++) for (let x = 0; x < pic.width; x++) pic.data[(y * pic.width + x) * 4 + 3] = 255;
      let reg = null, err = Infinity;
      try { reg = registerSentStall(pic); } catch (e) { reg = { error: e.message }; }
      if (reg.count) {
        err = Math.max(Math.abs(reg.offsetX - pad) + Math.abs(reg.scaleX - w / img.width) * img.width,
          Math.abs(reg.offsetY - bar - pad) + Math.abs(reg.scaleY - h / img.height) * img.height);
      }
      check(`${n} bouquets, ${c.name}: count and placement within 0.25 px`, reg.count === n && err <= 0.25, reg.error ?? `count ${reg.count}, err ${err.toFixed(3)} px`);
    }
  }
  let code = null;
  try { registerSentStall({ width: 1000, height: 817, data: new Uint8ClampedArray(1000 * 817 * 4).fill(255) }); } catch (e) { code = e.code; }
  check("a blank page is refused (STEGO_NO_STALL)", code === "STEGO_NO_STALL");

  // step 2, the cell-means score
  const RB = await import("../site/flowers/lib/robust.mjs");
  const st = picks[8];
  const img = (await renderStallImage(st.values, st.shape, { renderer: r })).image;
  const reg = registerSentStall(img);
  const leak = RB.leakOf(reg);
  let worst = 0, worstStar = 0, worstClip = 0;
  for (let b = 0; b < 3; b++) {
    const O = RB.tileMeans(img, reg, b);
    const own = r.cells(bouquetDefs(st.values, st.shape, b), { seed: sceneSeed(st.values, st.shape, b) }).cells;
    const P = RB.modelMeans(own, leak, 0, { exact: true });
    for (let i = 0; i < P.length; i += 3) {
      const d = Math.max(...[0, 1, 2].map((c) => Math.abs(P[i + c] - O[i + c])));
      if (P[i] || P[i + 1] || P[i + 2]) worst = Math.max(worst, d); else worstStar = Math.max(worstStar, d);
    }
    const plain = r.cells(bouquetDefs(st.values, st.shape, b), { seed: "kf-read", jitter: false }).cells;
    worstClip = Math.max(worstClip, RB.fitClip(O, RB.predictMeans(plain, leak), RB.clipMeans(plain, leak)));
  }
  // An empty cell can hold background stars: one dot of its 60 pixels, brighter
  // when several stars share the cell (never above 255 / 60).
  check(`untouched picture: no leak, and the true cells with their own jitter predict every drawn cell exactly (worst ${worst.toFixed(3)}), empty ones to a star dot (worst ${worstStar.toFixed(2)} <= 4.25)`,
    leak.lx === 0 && leak.ly === 0 && worst < 0.01 && worstStar <= 255 / 60 + 1e-3);
  check(`untouched picture: the fitted JPEG clip weight is ~0 (${worstClip.toFixed(3)})`, worstClip < 0.05);
  check("ink coverage: 12 ramp characters, all lit, and the jitter expectation stays inside each neighbour pair",
    RB.GLYPH_COVER.length === 12 && RB.GLYPH_COVER.every((c) => c > 0 && c < 1) &&
    RB.JITTER_COVER.every((c, i) => c >= Math.min(...RB.GLYPH_COVER.slice(Math.max(0, i - 1), i + 2)) - 1e-12 && c <= Math.max(...RB.GLYPH_COVER.slice(Math.max(0, i - 1), i + 2)) + 1e-12));
  {
    // a pure-colour cell under the clip model: full ink gives the colour back; partial ink desaturates (never more saturated)
    const cells = new Uint8ClampedArray(RB.CELLS * 4);
    const set = (p, rgb, idx) => { cells.set([...rgb, idx], p * 4); };
    for (let p = 0; p < RB.CELLS; p++) set(p, [230, 200, 20], 12);   // '@' everywhere, mimosa-like yellow
    const plain = RB.predictMeans(cells), clipped = RB.clipMeans(cells);
    const mid = (65 * RB.COLS + 65) * 3;
    check(`clip model: yellow's blue channel rises under JPEG clipping (${plain[mid + 2].toFixed(1)} -> ${clipped[mid + 2].toFixed(1)}), brightness close`,
      clipped[mid + 2] > plain[mid + 2] + 5 && Math.abs((clipped[mid] + clipped[mid + 1]) - (plain[mid] + plain[mid + 1])) < 0.25 * (plain[mid] + plain[mid + 1]));
  }
  r.destroy();
}

console.log(`\nstego: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
