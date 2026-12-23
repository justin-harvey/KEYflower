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

import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";

import { ALL_SPECIES } from "../site/flowers/lib/phenotype.mjs";
import { ROLES, SPECIES_FACTS, FEATURES, EXCLUDED, featureInstances, roleOf, pow2Floor } from "../site/flowers/lib/bouquet-pack.mjs";
import {
  MODES, isPow2, validateInstances, wheel, capacity, spinHeader, spinBody, packBits, unpackBits,
} from "../site/lib/stego/core.mjs";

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
  check("role sizes are focal 8, mass 11, line 2, filler 3",
    ROLES.focal.length === 8 && ROLES.mass.length === 11 && ROLES.line.length === 2 && ROLES.filler.length === 3);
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

console.log(`\nstego: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
