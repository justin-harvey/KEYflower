// Reading hidden bouquets fast (STEGO-PLAN.md): the shortcuts must not change
// a byte or an answer.
//   npm run test:stego-pool
//
// 1. Drawings: fixed bouquets against fingerprints made with the slower
//    renderer of S7 (main @ 7900330). A picture made before must stay readable.
// 2. Reading several bouquets at once gives what one after another gives.
// 3. Helpers that fail, and pictures that cannot be read.

import { createHash } from "node:crypto";
import { PACK, deriveStegoKeys, open, seal } from "../stego.mjs";
import { nodeReaderPool } from "../stego-read-worker.mjs";
import { sampleStall } from "../site/lib/stego/core.mjs";
import { MAX_READERS, createReaderPool, readersFor } from "../site/lib/stego/reader-pool.mjs";
import { readPicture, revealPicture } from "../site/lib/stego/picture.mjs";
import { bouquetDefs, sceneSeed } from "../site/flowers/lib/composition.mjs";
import { createStillRenderer } from "../site/flowers/lib/engine.mjs";
import { REGISTRY } from "../site/flowers/lib/registry.mjs";
import { renderStallImage, stallPng } from "../site/flowers/lib/stall.mjs";

let pass = 0, fail = 0;
const check = (m, ok, d = "") => { ok ? pass++ : (fail++, process.exitCode = 1); console.log(`  ${ok ? "ok  " : "FAIL"} ${m}${ok || !d ? "" : `: ${String(d).slice(0, 300)}`}`); };
const counter = (seed) => { let a = seed >>> 0; return (n) => { a = (a + 0x6d2b79f5) >>> 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * n); }; };

console.log("1. The same drawings as before");
const GOLDEN = { cells: "a18f0d47a07d48d2a7ac78179ad67e18720d70beeb952e2395949a2a272b96c2", images: "912aaa3eafb8629ae11dcd08f1e0e8e71fc8836aff38d60bc05bbc6e82b91745", plain: "3b76e035c408e24b3f8a83466828c388740d579188bcb0ef0987085417782907" };
{
  const r = await createStillRenderer(REGISTRY);
  const rnd = counter(20261226);
  const cells = createHash("sha256"), images = createHash("sha256"), plain = createHash("sha256"), species = new Set();
  for (let i = 0; i < 120; i++) {
    const shape = [[3, 5, 7][i % 3]], values = sampleStall(PACK, shape, rnd), defs = bouquetDefs(values, shape, 0), seed = sceneSeed(values, shape, 0);
    for (const d of defs) species.add(d.species);
    cells.update(r.cells(defs, { seed: "kf-read", jitter: false }).cells);
    // one flower changed, the rest from memory
    const other = bouquetDefs(sampleStall(PACK, shape, rnd), shape, 0);
    cells.update(r.cells(defs.map((d, s) => (s === 1 ? other[1] : d)), { seed: "kf-read", jitter: false }).cells);
    cells.update(r.cells(defs, { seed }).cells);
    if (i % 6 === 0) images.update(r.render(defs, { seed }).image.data);
    if (i % 6 === 1) plain.update(r.cells(defs.map(({ stream, colorway, ...d }) => d), { seed, health: 0.6 }).cells);
  }
  const got = { cells: cells.digest("hex"), images: images.digest("hex"), plain: plain.digest("hex") };
  check(`360 character grids, all ${species.size} species`, got.cells === GOLDEN.cells && species.size === Object.keys(REGISTRY).length, got.cells);
  check("20 whole bouquets, characters and stars", got.images === GOLDEN.images, got.images);
  check("20 wilting bouquets without streams of their own (never remembered)", got.plain === GOLDEN.plain, got.plain);
  r.destroy();
}

console.log("2. Several bouquets at once");
const keys = await deriveStegoKeys(new Uint8Array(32).fill(11));
const shape = [5, 5, 5, 5, 5, 5];
const values = await seal(keys, new TextEncoder().encode("at dusk"), { shape, mode: "social" });
const { image } = await renderStallImage(values, shape);
const png = await stallPng(image);
const same = (a, b) => JSON.stringify([a.ok, a.reader, a.shape, a.composition, a.renders, a.bouquets, [...a.values]]) === JSON.stringify([b.ok, b.reader, b.shape, b.composition, b.renders, b.bouquets, [...b.values]]);
{
  const half = { width: image.width >> 1, height: image.height >> 1 };
  half.data = new Uint8ClampedArray(half.width * half.height * 4);
  for (let y = 0; y < half.height; y++) for (let x = 0; x < half.width; x++) for (let c = 0; c < 4; c++) {
    const at = (i, j) => image.data[((2 * y + j) * image.width + 2 * x + i) * 4 + c];
    half.data[(y * half.width + x) * 4 + c] = Math.round((at(0, 0) + at(1, 0) + at(0, 1) + at(1, 1)) / 4);
  }
  for (const [name, bytes, reader] of [["the original", png, "exact"], ["a half-size copy", await stallPng(half), "robust"]]) {
    let t = performance.now();
    const one = await readPicture(bytes);
    const alone = performance.now() - t;
    const steps = [];
    t = performance.now();
    const many = await readPicture(bytes, { pool: nodeReaderPool({ size: 3 }), onProgress: (p) => steps.push(p) });
    const together = performance.now() - t;
    const res = await revealPicture(open, keys, many);
    check(`${name}: the same result and the same drawings (${(alone / 1000).toFixed(0)} s, then ${(together / 1000).toFixed(0)} s)`, many.ok && many.reader === reader && one.helpers === 0 && many.helpers === 3 && same(one, many), JSON.stringify([one.bouquets, many.bouquets]));
    check(`${name}: opens to the message`, res.status === "ok" && new TextDecoder().decode(res.payload) === "at dusk", res.status);
    check(`${name}: progress only goes up and never passes the end`, steps.length > 5 && steps.every((s, i) => s.of === 6 && s.bouquet < 6 && (!i || (s.bouquet >= steps[i - 1].bouquet && s.renders >= steps[i - 1].renders))), JSON.stringify(steps.slice(-3)));
  }
}

console.log("3. Stopping when the message is out");
{
  const opens = async (k, read) => (await revealPicture(open, k, read)).status === "ok";
  for (const [name, pool] of [["one by one", undefined], ["several at once", nodeReaderPool({ size: 2 })]]) {
    let asked = 0;
    const read = await readPicture(png, { pool, enough: (r) => { asked++; return opens(keys, r); } });
    const res = await revealPicture(open, keys, read);
    check(`${name}: the last bouquet is left unread and the message still opens`, asked === 1 && read.bouquets.filter((b) => b.skipped).length === 1 && read.bouquets.filter((b) => b.ok).length === 5 && res.status === "ok" && new TextDecoder().decode(res.payload) === "at dusk", JSON.stringify([asked, res.status, read.bouquets]));
  }
  const other = await deriveStegoKeys(new Uint8Array(32).fill(12));
  const read = await readPicture(png, { pool: nodeReaderPool({ size: 2 }), enough: (r) => opens(other, r) });
  check("a key that opens nothing: the whole picture is read", read.ok && read.bouquets.length === 6);
}

console.log("4. When something goes wrong");
{
  const mirrored = { ...image, data: new Uint8ClampedArray(image.data.length) };
  for (let y = 0; y < image.height; y++) for (let x = 0; x < image.width; x++) for (let c = 0; c < 4; c++) mirrored.data[(y * image.width + x) * 4 + c] = image.data[(y * image.width + image.width - 1 - x) * 4 + c];
  const slow = await readPicture(await stallPng(mirrored), { pool: nodeReaderPool({ size: 2 }), maxDrawings: 60 }).then(() => "read", (e) => e.code);
  check("a doctored picture is given up on", slow === "STEGO_TOO_SLOW", slow);
  const blank = await readPicture(await stallPng({ width: 60, height: 60, data: new Uint8ClampedArray(14400).fill(255) }), { pool: nodeReaderPool({ size: 2 }) }).then(() => "read", (e) => e.code);
  check("a picture that is not a stall is refused before any helper starts", blank === "STEGO_NO_STALL", blank);

  let stopped = 0;
  const fake = (spawn) => createReaderPool({ size: 2, spawn });
  const broken = {
    "helpers that cannot start": fake(() => { throw new Error("no workers here"); }),
    "a helper that dies": fake(() => ({ post() {}, listen: (_, die) => setTimeout(die, 20), stop() { stopped++; } })),
  };
  for (const [name, pool] of Object.entries(broken)) {
    const read = await readPicture(png, { pool });
    check(`${name}: read without helpers instead`, read.ok && read.reader === "exact" && read.helpers === 0);
  }
  check("every helper is stopped", stopped === 2, stopped);
  check(`never more than ${MAX_READERS} helpers, and one core left free`, readersFor(1) === 1 && readersFor(2) === 2 && readersFor(4) === 3 && readersFor(64) === MAX_READERS && readersFor(undefined) === 1);
}

console.log(`\nstego-pool: ${pass} passed, ${fail} failed`);
