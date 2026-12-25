// Can anyone tell a hidden picture from an ordinary one? (STEGO-PLAN.md, S7)
//   npm run test:stego-lookalike             about two minutes
//   npm run test:stego-lookalike -- --more 5 five times the samples
//
// A picture is fully decided by its shape and feature values (section 1), so
// everything else compares those. The watcher here is a strong one: it knows
// the code, holds thousands of labelled pictures made with ONE key, and the
// hidden ones may all carry the same message at the longest safe length.
//
// "Nothing found" only means something if the same test finds real flaws. So
// every section also runs on a deliberately flawed encoder and must catch it.

import { createHash } from "node:crypto";
import { PACK, FEATURES, SPECIES_FACTS, bouquetSpecies, allStallShapes } from "../site/flowers/lib/bouquet-pack.mjs";
import { sampleOrdinary, sampleStall } from "../site/lib/stego/core.mjs";
import { randomBelowFrom, layout } from "../site/lib/stego/envelope.mjs";
import { safeRoom, FRESH_BITS } from "../site/lib/stego/room.mjs";
import { renderStallImage, stallPng } from "../site/flowers/lib/stall.mjs";
import { hide, deriveStegoKeys, nodeStegoCrypto, ordinaryStall, capacityBytes } from "../stego.mjs";

const at = process.argv.indexOf("--more");
const MORE = at > 0 ? Math.max(1, Number(process.argv[at + 1]) || 1) : 1;
let pass = 0, fail = 0;
const check = (m, ok, d = "") => { ok ? pass++ : (fail++, process.exitCode = 1); console.log(`  ${ok ? "ok  " : "FAIL"} ${m}${ok || !d ? "" : `: ${d}`}`); };
const node = nodeStegoCrypto(), rnd = randomBelowFrom(node.randomBytes);
const newKeys = () => deriveStegoKeys(node.randomBytes(32));
const MODES = ["social", "file"];
const SMALL = [5, 5, 5, 5, 5, 5]; // the smallest stall: least room, most strain

/* ---------- statistics ---------- */
// normal tail and the z that a two-sided p of `p` needs
const tail = (z) => { const t = 1 / (1 + 0.2316419 * z), d = Math.exp(-z * z / 2) / Math.sqrt(2 * Math.PI); return d * t * (0.31938153 + t * (-0.356563782 + t * (1.781477937 + t * (-1.821255978 + t * 1.330274429)))); };
const zFor = (p) => { let a = 0, b = 40; for (let i = 0; i < 80; i++) { const m = (a + b) / 2; if (2 * tail(m) > p) a = m; else b = m; } return b; };
// chi-square to z (Wilson-Hilferty)
const chiZ = (x, df) => (Math.cbrt(x / df) - (1 - 2 / (9 * df))) / Math.sqrt(2 / (9 * df));
// two-sample chi-square over category counts, rare categories pooled
function twoSample(A, B) {
  let na = 0, nb = 0; for (const v of A.values()) na += v; for (const v of B.values()) nb += v;
  let chi = 0, k = 0, ra = 0, rb = 0;
  const cell = (a, b) => { const e = (a + b) * na / (na + nb), f = (a + b) * nb / (na + nb); chi += (a - e) ** 2 / e + (b - f) ** 2 / f; k++; };
  for (const c of new Set([...A.keys(), ...B.keys()])) { const a = A.get(c) ?? 0, b = B.get(c) ?? 0; if (a + b < 20) { ra += a; rb += b; } else cell(a, b); }
  if (ra + rb >= 20) cell(ra, rb);
  return k > 1 ? chiZ(chi, k - 1) : 0;
}
const bump = (m, k) => m.set(k, (m.get(k) ?? 0) + 1);
// One false alarm in 10,000 runs, shared out over every comparison in a table.
const ALARM = 1e-4;
function compare(tableA, tableB) {
  const names = [...new Set([...tableA.keys(), ...tableB.keys()])], limit = zFor(ALARM / names.length);
  let worst = { z: -Infinity, name: "" };
  for (const n of names) { const z = twoSample(tableA.get(n) ?? new Map(), tableB.get(n) ?? new Map()); if (z > worst.z) worst = { z, name: n }; }
  return { ...worst, limit, tests: names.length, clean: worst.z < limit };
}
const say = (r) => `${r.tests} comparisons, worst ${r.name} z ${r.z.toFixed(1)}, limit ${r.limit.toFixed(1)}`;

/* ---------- what a watcher can count ---------- */
function observe(table, { shape, values }) {
  const put = (name, v) => { let m = table.get(name); if (!m) table.set(name, m = new Map()); bump(m, v); };
  put("shape", shape.join(""));
  let before = null;
  shape.forEach((n, b) => {
    const g = (id) => values.get(`b${b}.${id}`), sp = bouquetSpecies(values, shape, b);
    put(`${n}: template`, g("template")); put(`${n}: height`, g("height-shape")); put(`${n}: template x height`, `${g("template")}${g("height-shape")}`);
    sp.forEach((s, i) => {
      put(`${n}: species at ${i}`, s);
      if (i) put(`${n}: neighbours ${i - 1},${i}`, `${sp[i - 1]}/${s}`);
      const look = FEATURES.filter((f) => f.scope === "stem").map((f) => [f.id, g(`${f.id}@${i}`)]).filter(([, v]) => v !== undefined);
      for (const [id, v] of look) { put(`${id} of ${s}`, v); if (i && g(`${id}@${i - 1}`) !== undefined) put(`${id} beside itself`, `${g(`${id}@${i - 1}`)}${v}`); }
      for (let x = 0; x < look.length; x++) for (let y = x + 1; y < look.length; y++) put(`${look[x][0]} x ${look[y][0]}`, `${look[x][1]}${look[y][1]}/${SPECIES_FACTS[s].palette}`);
      const k = `${s} colour`; put(k, g(`colorway@${i}`) ?? "-");
    });
    const sum = `${g("template")}${g("height-shape")}`;
    if (before) put("bouquet beside bouquet", `${before}/${sum}`);
    before = sum;
  });
}
const collect = async (n, make) => { const t = new Map(); for (let i = 0; i < n; i++) observe(t, await make(i)); return t; };

/* ---------- bits that are in every picture of one shape ---------- */
const fixedIds = (shape) => shape.flatMap((n, b) => [[`b${b}.template`, 2], [`b${b}.height-shape`, 2], ...Array.from({ length: n }, (_, s) => ["head-size", "stem-width", "stem-curve"].map((f) => [`b${b}.${f}@${s}`, 1])).flat()]);
const bitsIn = (values, ids) => { const o = []; for (const [id, k] of ids) { const v = values.get(id); for (let j = 0; j < k; j++) o.push((v >> j) & 1); } return o; };
// Any fixed XOR relation between bits, over all pictures of one key, shows as
// missing rank. This is the test that would have caught finding F6.
function missingRank(rows) {
  const w = rows[0].length + 1, basis = new Array(w).fill(null);
  let rank = 0;
  for (const r of rows) {
    let x = 0n; r.forEach((b, i) => { if (b) x |= 1n << BigInt(i); }); x |= 1n << BigInt(w - 1);
    for (let i = w - 1; i >= 0 && x; i--) { if (!((x >> BigInt(i)) & 1n)) continue; if (basis[i] == null) { basis[i] = x; rank++; x = 0n; } else x ^= basis[i]; }
  }
  return w - rank;
}
// Largest |z| over every single bit and every pair of bits.
function worstPair(rows) {
  const n = rows.length, k = rows[0].length, words = Math.ceil(n / 32);
  const col = Array.from({ length: k }, (_, j) => { const a = new Uint32Array(words); rows.forEach((r, i) => { if (r[j]) a[i >> 5] |= 1 << (i & 31); }); return a; });
  const pop = (x) => { x -= (x >>> 1) & 0x55555555; x = (x & 0x33333333) + ((x >>> 2) & 0x33333333); return Math.imul((x + (x >>> 4)) & 0x0f0f0f0f, 0x01010101) >>> 24; };
  let worst = 0, tests = 0;
  const z = (ones) => { tests++; worst = Math.max(worst, Math.abs(2 * ones - n) / Math.sqrt(n)); };
  for (let i = 0; i < k; i++) { let c = 0; for (let q = 0; q < words; q++) c += pop(col[i][q]); z(c); for (let j = i + 1; j < k; j++) { c = 0; for (let q = 0; q < words; q++) c += pop(col[i][q] ^ col[j][q]); z(c); } }
  return { worst, limit: zFor(ALARM / tests), tests };
}

/* ---------- a trained classifier ---------- */
const SPACE = 1 << 18;
const hash = (s) => { let h = 2166136261; for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619); return (h ^ (h >>> 15)) & (SPACE - 1); };
// every feature value, plus pairs: in the same bouquet at random, and the same feature in the next bouquet
// Read back from the composition string first: the encoder stores features in
// the order it placed them, which is not in the picture (section 1), and a
// classifier fed that order "finds" every hidden stall.
function featuresOf(p) {
  const { shape, values } = PACK.parseCompositionString(PACK.toCompositionString(p.values, p.shape));
  const one = [`s${shape.join("")}`, `n${shape.length}`];
  for (const [id, v] of values) one.push(`${id}=${v}`);
  const out = one.map(hash);
  for (let i = 0; i + 1 < one.length; i++) { out.push(hash(`${one[i]}&${one[i + 1]}`)); if (i + 7 < one.length) out.push(hash(`${one[i]}&${one[i + 7]}`)); }
  return Int32Array.from(out);
}
// Logistic regression. Trains on one half, scores on the other half only.
function classifier(ord, hid, epochs = 4) {
  const w = new Float32Array(SPACE), half = ord.length >> 1;
  const f = (x) => { let s = 0; for (const j of x) s += w[j]; return s; };
  for (let e = 0; e < epochs; e++) for (let i = 0; i < half; i++) for (const [x, y] of [[ord[i], 0], [hid[i], 1]]) { const g = (y - 1 / (1 + Math.exp(-f(x)))) * 0.02 / (1 + e); for (const j of x) w[j] += g; }
  const s = [...ord.slice(half).map((x) => [f(x), 0]), ...hid.slice(half).map((x) => [f(x), 1])].sort((a, b) => a[0] - b[0]);
  let rank = 0; s.forEach(([, y], i) => { if (y) rank += i + 1; });
  const m = ord.length - half, auc = (rank - m * (m + 1) / 2) / (m * m);
  return { auc, z: (auc - 0.5) / Math.sqrt((2 * m + 1) / (12 * m * m)) };
}

const t0 = Date.now();
console.log("1. The picture shows nothing but its features");
{
  const h = await hide(await newKeys(), new TextEncoder().encode("hi"), {});
  const twin = PACK.parseCompositionString(PACK.toCompositionString(h.values, h.shape));
  const file = async (p) => Buffer.from(await stallPng((await renderStallImage(p.values, p.shape)).image));
  const [a, b, c] = [await file(h), await file(twin), await file(await ordinaryStall(node.randomBytes(16).reduce((s, x) => s + x.toString(16).padStart(2, "0"), "")))];
  const chunks = (p) => { const o = []; for (let i = 8; i < p.length; i += 12 + p.readUInt32BE(i)) o.push(p.toString("latin1", i + 4, i + 8)); return o.join(); };
  check("the same features draw the same file, byte for byte, message or not", a.equals(b) && createHash("sha256").update(a).digest("hex") === createHash("sha256").update(b).digest("hex"));
  check("an ordinary and a hidden file have the same parts and no extra data", chunks(a) === chunks(c) && chunks(a) === "IHDR,IDAT,IEND", `${chunks(a)} / ${chunks(c)}`);
}

console.log("2. Picture sizes");
{
  const share = (len, mode) => allStallShapes().reduce((s, x) => s + (capacityBytes(x.shape, mode) >= len ? x.p : 0), 0);
  check(`every safe length fits every size, so size says nothing (${MODES.map((m) => `${m} ${safeRoom(m)}`).join(", ")} bytes)`, MODES.every((m) => Math.abs(share(safeRoom(m), m) - 1) < 1e-9));
  const over = 1 - share(24, "social");
  check(`the test sees the flaw in longer ones: at 24 bytes ${Math.round(over * 100)}% of sizes never occur`, over > 0.4);
}

console.log("3. Every feature and every neighbouring pair");
{
  const N = 9000 * MORE;
  const ordinary = await collect(N, () => sampleOrdinary(PACK, rnd));
  for (const mode of MODES) {
    const text = new Uint8Array(safeRoom(mode)).fill(101);
    let keys = await newKeys();
    const many = compare(ordinary, await collect(N, async (i) => { if (i % 50 === 0) keys = await newKeys(); return hide(keys, text.slice(0, 1 + (i % text.length)), { mode }); }));
    check(`${mode}: many keys, many lengths (${say(many)})`, many.clean);
    const one = await newKeys();
    const same = compare(ordinary, await collect(N, () => hide(one, text, { mode })));
    check(`${mode}: one key, one longest message, over and over (${say(same)})`, same.clean);
  }
  const again = compare(ordinary, await collect(N, () => sampleOrdinary(PACK, rnd)));
  check(`two sets of ordinary pictures agree too (${say(again)})`, again.clean);
  const lean = compare(ordinary, await collect(N, () => { const p = sampleOrdinary(PACK, rnd); for (const [id, v] of p.values) if (id.includes("head-size") && v === 0 && rnd(100) < 4) p.values.set(id, 1); return p; }));
  check(`the test sees a 2-point lean in one feature (z ${lean.z.toFixed(1)} on ${lean.name})`, !lean.clean);
  // The F21 fallback idea: redraw a hidden picture until few extra leaves show.
  const picky = compare(ordinary, await collect(N, () => { const extra = (p) => [...p.values].filter(([id, v]) => id.includes("leaf-count") && v === 1).length / p.shape.reduce((a, b) => a + b); let p; do p = sampleOrdinary(PACK, rnd); while (extra(p) > 0.55); return p; }));
  check(`and it sees pictures that were redrawn to avoid something (z ${picky.z.toFixed(1)} on ${picky.name})`, !picky.clean);
}

console.log("4. Many pictures from one key");
{
  const ids = fixedIds(SMALL), N = 6000 * MORE;
  for (const mode of MODES) {
    // Longest safe messages that count up: as alike as different messages get.
    // (One message repeated thousands of times at this length and size runs
    // through its few thousand fresh patterns, and those repeats do show: L2.)
    const keys = await newKeys(), text = (i) => new TextEncoder().encode(String(i).padStart(safeRoom(mode), "0"));
    const rows = []; for (let i = 0; i < N; i++) rows.push(bitsIn((await hide(keys, text(i), { mode, shape: SMALL })).values, ids));
    const lost = missingRank(rows), p = worstPair(rows);
    check(`${mode}: no XOR relation holds across pictures (${rows[0].length} bits, ${lost} fixed relations)`, lost === 0);
    check(`${mode}: no bit and no pair of bits leans (${p.tests} tested, worst z ${p.worst.toFixed(1)}, limit ${p.limit.toFixed(1)})`, p.worst < p.limit);
  }
  const leak = []; for (let i = 0; i < N; i++) { const v = sampleStall(PACK, SMALL, rnd); let x = 0; for (let b = 0; b < 5; b++) x ^= v.get(`b${b}.template`); v.set("b5.template", x ^ 2); leak.push(bitsIn(v, ids)); }
  check(`the test sees a parity bouquet without its mask, finding F6 (${missingRank(leak)} fixed relations)`, missingRank(leak) === 2 && worstPair(leak).worst < worstPair(leak).limit);
}

console.log("5. The same message twice");
{
  const alike = (a, b) => { let s = 0, c = 0; for (const [id, v] of a) if (b.has(id)) { c++; if (b.get(id) === v) s++; } return s / c; };
  const top = async (n, make) => { const all = []; for (let i = 0; i < n; i++) all.push(await make()); let m = 0; for (let i = 0; i < n; i++) for (let j = 0; j < i; j++) m = Math.max(m, alike(all[i], all[j])); return m; };
  const n = 90, base = await top(n, () => sampleStall(PACK, SMALL, rnd));
  for (const mode of MODES) {
    const L = layout(PACK, SMALL, mode), keys = await newKeys();
    const safe = await top(n, async () => (await hide(keys, new Uint8Array(safeRoom(mode)), { mode, shape: SMALL })).values);
    // Two pictures of one message repeat only if they draw the same size AND
    // the same fresh bits. Summed over every size, per pair of pictures:
    const odds = -Math.log2(allStallShapes().reduce((t, x) => t + x.p ** 2 * 2 ** -(layout(PACK, x.shape, mode).dataBits - 8 * (safeRoom(mode) + 1)), 0));
    const least = L.dataBits - 8 * (safeRoom(mode) + 1);
    check(`${mode}: the longest safe message repeats its picture less than once in 2^${Math.floor(odds)} pairs (at least ${least} fresh bits; closest of ${n} forced to one size: ${Math.round(safe * 100)}% alike, ordinary ${Math.round(base * 100)}%)`, least >= FRESH_BITS && odds >= 24);
    const full = await top(n, async () => (await hide(keys, new Uint8Array(L.capacityBytes), { mode, shape: SMALL })).values);
    check(`${mode}: the test sees the flaw at the envelope's full length (${Math.round(full * 100)}% alike)`, full > 0.65);
  }
}

console.log("6. A trained classifier");
{
  const N = 6000 * MORE, keys = await newKeys();
  const set = async (make) => { const o = []; for (let i = 0; i < N; i++) o.push(featuresOf(await make())); return o; };
  const ord = await set(() => sampleOrdinary(PACK, rnd));
  for (const mode of MODES) {
    const text = new Uint8Array(safeRoom(mode)).fill(115);
    const r = classifier(ord, await set(() => hide(keys, text, { mode })));
    check(`${mode}: after ${N / 2} labelled pictures from one key it still guesses (score ${r.auc.toFixed(3)}, 0.5 is a coin toss)`, Math.abs(r.z) < zFor(ALARM));
  }
  const biased = classifier(ord, await set(() => { const p = sampleOrdinary(PACK, rnd); for (const [id] of p.values) if (id.includes("leaf-side") && rnd(100) < 12) p.values.set(id, 0); return p; }));
  check(`the classifier does learn when there is something to learn (score ${biased.auc.toFixed(3)})`, biased.z > zFor(ALARM));
}
console.log(`\nstego-lookalike: ${pass} passed, ${fail} failed (${Math.round((Date.now() - t0) / 1000)} s)`);
