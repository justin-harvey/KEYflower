// The seed packet format (STEGO-PLAN.md, S6): a key drawn as seven bouquets.
//   npm run test:seedpacket               format, damage, chance matches
//   npm run test:seedpacket -- --picture  also draws one and reads it back (minutes)

import { createHash } from "node:crypto";
import { nodeStegoCrypto, hide, open, deriveStegoKeys } from "../stego.mjs";
import { webCryptoStegoProvider } from "../site/lib/stego/webcrypto.mjs";
import { sampleStall } from "../site/lib/stego/core.mjs";
import { randomBelowFrom } from "../site/lib/stego/envelope.mjs";
import { PACK, POOLS, TEMPLATES, HEIGHT_SHAPES, FEATURES, SPECIES_FACTS } from "../site/flowers/lib/bouquet-pack.mjs";
import { toSeedPacket, fromSeedPacket, SEED_SHAPE, SEED_FEATURES, CELL_BITS } from "../site/flowers/lib/seedpacket.mjs";

let pass = 0, fail = 0;
const check = (m, ok, d = "") => { ok ? pass++ : (fail++, process.exitCode = 1); console.log(`  ${ok ? "ok  " : "FAIL"} ${m}${ok || !d ? "" : `: ${d}`}`); };
const node = nodeStegoCrypto(), web = webCryptoStegoProvider();
const same = (a, b) => a != null && Buffer.from(a).equals(Buffer.from(b));
const copy = (p) => ({ shape: p.shape.slice(), values: new Map(p.values) });

console.log("1. Room");
const lg = (n) => Math.log2(n);
let least = Infinity;
for (const t of TEMPLATES[7]) {
  let bits = lg(TEMPLATES[7].length) + lg(HEIGHT_SHAPES.length);
  for (const pool of t) bits += Math.min(...POOLS[pool].map((sp) => lg(POOLS[pool].length) + FEATURES.filter((f) => f.scope === "stem" && SEED_FEATURES.includes(f.id)).reduce((s, f) => s + lg(f.options(sp)), 0)));
  least = Math.min(least, bits);
}
check(`every possible 7-stem bouquet has room for its ${CELL_BITS} bits (the smallest holds ${least})`, least >= CELL_BITS);
check("features a flower can cover carry nothing", !SEED_FEATURES.includes("leaf-count") && !SEED_FEATURES.includes("blossom-count"));

console.log("2. Round trip");
let all = true, crossed = true;
for (let i = 0; i < 300; i++) {
  const k = node.randomBytes(32), key = new Uint8Array(k);
  const p = await toSeedPacket(i % 2 ? node : web, key);
  const again = PACK.parseCompositionString(PACK.toCompositionString(p.values, p.shape));
  all &&= same(await fromSeedPacket(node, again), key);
  if (i < 20) crossed &&= same(await fromSeedPacket(web, again), key);
}
check("300 random keys come back exactly, through a valid stall", all);
check("Node and the browser's crypto agree", crossed);
for (const [n, k] of [["all zeros", new Uint8Array(32)], ["all ones", new Uint8Array(32).fill(255)]]) check(`a key of ${n} works`, same(await fromSeedPacket(node, await toSeedPacket(node, k)), k));
const key = Uint8Array.from({ length: 32 }, (_, i) => i);
const a = await toSeedPacket(node, key), b = await toSeedPacket(node, key);
check("the same key draws a different picture each time", PACK.toCompositionString(a.values, a.shape) !== PACK.toCompositionString(b.values, b.shape));
// The format is pinned: old seed packets must open forever.
let ctr = 0;
const pinned = await toSeedPacket(node, key, { randomBelow: randomBelowFrom((n) => { const out = Buffer.alloc(n); for (let o = 0; o < n; o += 32) createHash("sha256").update(`seed ${ctr++}`).digest().copy(out, o); return new Uint8Array(out); }) });
const hash = createHash("sha256").update(PACK.toCompositionString(pinned.values, pinned.shape)).digest("hex").slice(0, 32);
check("the format matches its pinned picture", hash === "e1eadad9e18ad6f63d29ba938c041d2e", hash);

console.log("3. Damage");
let one = true, two = true, noise = true;
for (let i = 0; i < 7; i++) {
  const d = copy(a); d.shape[i] = null; for (const id of [...d.values.keys()]) if (id.startsWith(`b${i}.`)) d.values.delete(id);
  one &&= same(await fromSeedPacket(node, d), key);
  const e = copy(d); e.shape[(i + 1) % 7] = null;
  two &&= (await fromSeedPacket(node, e)) === null;
  const f = copy(a); for (const id of f.values.keys()) if (/(leaf-count|blossom-count|stem-width|leaf-length)/.test(id)) f.values.delete(id);
  noise &&= same(await fromSeedPacket(node, f), key);
}
check("any one unreadable bouquet is rebuilt", one);
check("two unreadable bouquets give no key, never a wrong one", two);
check("the fine and coverable features are not needed", noise);
let wrong = 0, tried = 0;
for (const [id, v] of a.values) {
  if (!/^b[0-5]\./.test(id) || !/(colorway|leaf-side|head-tilt|head-size|height-shape|stem-curve)/.test(id)) continue;
  const d = copy(a); d.values.set(id, v ^ 1); tried++;
  const got = await fromSeedPacket(node, d);
  if (got && !same(got, key)) wrong++;
}
check(`one misread feature never gives a wrong key (${tried} tried)`, wrong === 0 && tried > 100);

console.log("4. Not to be mixed up");
let chance = 0;
const rnd = randomBelowFrom(node.randomBytes);
for (let i = 0; i < 2000; i++) { if (await fromSeedPacket(node, { shape: SEED_SHAPE, values: sampleStall(PACK, SEED_SHAPE, rnd) })) chance++; }
const keys = await deriveStegoKeys(key);
let msg = 0;
for (let i = 0; i < 200; i++) { const p = await hide(keys, new TextEncoder().encode("hi"), { shape: SEED_SHAPE }); if (await fromSeedPacket(node, p)) msg++; }
check("2,000 ordinary stalls of the same size and 200 message pictures hold no key", chance === 0 && msg === 0);
check("a seed packet holds no message for its own key", (await open(keys, a.shape, a.values)).status !== "ok");

if (process.argv.includes("--picture")) {
  console.log("5. A real picture");
  const { renderStallImage, stallPng } = await import("../site/flowers/lib/stall.mjs");
  const { readPicture } = await import("../site/lib/stego/picture.mjs");
  const t = Date.now();
  const read = await readPicture(await stallPng((await renderStallImage(a.values, a.shape)).image));
  check(`drawn as a PNG and read back (${Math.round((Date.now() - t) / 1000)} s)`, same(await fromSeedPacket(node, read), key));
}
console.log(`\nseedpacket: ${pass} passed, ${fail} failed`);
