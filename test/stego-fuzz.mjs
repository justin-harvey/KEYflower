// Hostile input against everything that reads a picture, a composition or a
// key somebody else made (STEGO-PLAN.md, S7).
//   npm run test:stego-fuzz                 all of it (about 10 minutes)
//   KF_STEGO_SKIP_READ=1 npm run ...        without the whole-picture reads (about a minute)
//   KF_FUZZ_SEED=123 KF_FUZZ=10             replay a run; ten times the cases
//
// The rule for every parser: refuse with its own message, or give an answer
// that holds up. Never crash with somebody else's error, hang, or reveal.

import { crc32, deflateSync } from "node:zlib";
import { randomBytes } from "node:crypto";
import { PACK, nodeStegoCrypto } from "../stego.mjs";
import { createEnvelope } from "../site/lib/stego/envelope.mjs";
import { sampleOrdinary } from "../site/lib/stego/core.mjs";
import { fromKeyFile, newSharedKey, toKeyFile } from "../site/lib/stego/sharedkey.mjs";
import { printableText } from "../site/lib/stego/text.mjs";
import { MAX_UNREAD, isNotAPicture, readPicture, revealPicture } from "../site/lib/stego/picture.mjs";
import { STALL_RULE, parseCompositionString, toCompositionString } from "../site/flowers/lib/bouquet-pack.mjs";
import { fromSeedPacket, toSeedPacket } from "../site/flowers/lib/seedpacket.mjs";
import { MAX_PNG_PIXELS, decodePng } from "../site/flowers/lib/png.mjs";
import { findStall } from "../site/flowers/lib/reader.mjs";
import { registerStall } from "../site/flowers/lib/robust.mjs";
import { renderStallImage, stallPng } from "../site/flowers/lib/stall.mjs";

const SEED = Number(process.env.KF_FUZZ_SEED ?? randomBytes(4).readUInt32LE());
const MORE = Number(process.env.KF_FUZZ ?? 1);
let state = SEED >>> 0;
const rnd = () => { // mulberry32: a run can be replayed from its seed
  state = (state + 0x6d2b79f5) >>> 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const int = (n) => Math.floor(rnd() * n);
const pick = (a) => a[int(a.length)];
const times = (n, f) => Array.from({ length: Math.round(n * MORE) }, (_, i) => f(i));

let pass = 0, fail = 0;
const check = (m, ok, d = "") => { ok ? pass++ : (fail++, process.exitCode = 1); console.log(`  ${ok ? "ok  " : "FAIL"} ${m}${ok || !d ? "" : `: ${String(d).slice(0, 400)}`}`); };
// run f on every case; collect errors that are not the parser's own, and the slowest
async function storm(cases, f, own) {
  const bad = [];
  let slowest = 0, refused = 0, taken = 0;
  for (const c of cases) {
    const t = performance.now();
    try { const why = await f(c); taken++; if (why) bad.push(why); } catch (e) { refused++; if (!own(e)) bad.push(`${e.name}: ${e.message}`); }
    slowest = Math.max(slowest, performance.now() - t);
  }
  return { bad: [...new Set(bad)], slowest: Math.round(slowest), refused, taken };
}
const report = (what, r, limitMs) => check(`${what}: ${r.refused} refused, ${r.taken} accepted, slowest ${r.slowest} ms`, !r.bad.length && r.slowest < limitMs, r.bad.join(" | ") || `slower than ${limitMs} ms`);

console.log(`hidden bouquets, hostile input (KF_FUZZ_SEED=${SEED})`);
const provider = nodeStegoCrypto();
const env = createEnvelope({ pack: PACK, crypto: provider });

/* ---------------- 1. PNG files ---------------- */
console.log("1. PNG files");
{
  const chunk = (type, body) => {
    const b = Buffer.concat([Buffer.alloc(4), Buffer.from(type, "latin1"), body, Buffer.alloc(4)]);
    b.writeUInt32BE(body.length, 0);
    b.writeUInt32BE(crc32(b.subarray(4, 8 + body.length)), 8 + body.length);
    return b;
  };
  const ihdr = (w, h, depth, type, lace = 0) => { const b = Buffer.alloc(13); b.writeUInt32BE(w, 0); b.writeUInt32BE(h, 4); b[8] = depth; b[9] = type; b[12] = lace; return b; };
  const SIG = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const channels = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
  // checksums always right, so the damage reaches the code behind them
  const make = () => {
    const w = 1 + int(24), h = 1 + int(24), type = pick([0, 2, 3, 4, 6, 6, 2, pick([1, 5, 7, 255])]);
    const raw = Buffer.from(times(1, () => 0).concat(Array.from({ length: (w * (channels[type] ?? 1) + 1) * h - 1 }, () => int(256))));
    if (rnd() < 0.7) for (let y = 0; y < h; y++) raw[y * (w * (channels[type] ?? 1) + 1)] = int(5);
    let z = deflateSync(raw);
    const twist = int(14); // 9 and up: left whole
    if (twist === 0) z = z.subarray(0, int(z.length));
    if (twist === 1) { z = Buffer.from(z); z[int(z.length)] ^= 1 << int(8); }
    if (twist === 2) z = deflateSync(Buffer.concat([raw, Buffer.alloc(1 + int(1e6))]));
    const parts = [chunk("IHDR", twist === 3 ? ihdr(int(2 ** 32), int(2 ** 32), 8, type) : ihdr(w, h, twist === 4 ? pick([1, 2, 4, 16, 0]) : 8, type, twist === 5 ? 1 : 0))];
    if (type === 3 && rnd() < 0.8) parts.push(chunk("PLTE", Buffer.from(Array.from({ length: int(769) }, () => int(256)))));
    if (rnd() < 0.3) parts.push(chunk("tRNS", Buffer.alloc(int(300))));
    const cut = int(z.length + 1);
    parts.push(chunk("IDAT", z.subarray(0, cut)), chunk("IDAT", z.subarray(cut)), chunk("IEND", Buffer.alloc(0)));
    if (twist === 6) parts.sort(() => rnd() - 0.5);
    let png = Buffer.concat([SIG, ...parts]);
    if (twist === 7) png = png.subarray(0, int(png.length));
    if (twist === 8) { png = Buffer.from(png); for (let k = 0; k < 3; k++) png[int(png.length)] = int(256); }
    return new Uint8Array(png);
  };
  const r = await storm(times(4000, make), async (png) => {
    const o = await decodePng(png);
    if (o.data.length !== o.width * o.height * 4 || o.width * o.height > MAX_PNG_PIXELS) return `wrong size ${o.width} x ${o.height}`;
  }, (e) => e.code === "STEGO_PNG");
  report("4 kinds of colour, 9 kinds of damage, right checksums", r, 1500);
  const n = await storm(times(400, () => new Uint8Array(provider.randomBytes(int(4000)))), (b) => decodePng(b).then(() => "random bytes were taken for a picture"), (e) => e.code === "STEGO_PNG");
  report("random bytes", n, 500);
  const p = await storm(times(300, make), (png) => readPicture(png, { maxDrawings: 20 }).then(() => "a tiny picture was read"), isNotAPicture);
  report("the same files through the one place pictures are read", p, 3000);
}

/* ---------------- 2. pictures that are not stalls ---------------- */
console.log("2. Pictures that are not stalls");
{
  const paint = () => {
    const w = 1 + int(1200), h = 1 + int(1200), data = new Uint8ClampedArray(w * h * 4);
    const kind = int(6), a = [int(256), int(256), int(256)], b = [int(256), int(256), int(256)], p = 2 + int(90);
    const blobs = Array.from({ length: 12 }, () => [rnd() * w, rnd() * h, 5 + rnd() * 200]);
    for (let y = 0, o = 0; y < h; y++) for (let x = 0; x < w; x++, o += 4) {
      let c = a;
      if (kind === 0) c = [int(256), int(256), int(256)]; // noise
      else if (kind === 1) { const t = x / w; c = a.map((v, i) => v + (b[i] - v) * t); } // gradient
      else if (kind === 2) c = (Math.floor(x / p) + Math.floor(y / p)) & 1 ? a : b; // chequers
      else if (kind === 3) c = blobs.some(([u, v, r]) => (x - u) ** 2 + (y - v) ** 2 < r * r) ? a : [0, 0, 0];
      else if (kind === 4) c = x < p || y < p || x > w - p || y > h - p ? [0, 0, 0] : a; // a black frame
      data[o] = c[0]; data[o + 1] = c[1]; data[o + 2] = c[2]; data[o + 3] = kind === 5 ? int(256) : 255;
    }
    return { width: w, height: h, data };
  };
  const finite = (v) => typeof v !== "number" || Number.isFinite(v);
  for (const [name, find] of [["exact", findStall], ["robust", (i) => registerStall(i, { counts: STALL_RULE.bouquets })], ["robust, any count", (i) => registerStall(i)]]) {
    const r = await storm(times(250, paint), (img) => {
      const g = find(img);
      if (!Object.values(g).every(finite)) return "a position that is not a number";
    }, (e) => e.code === "STEGO_NO_STALL");
    report(`${name} stall finder: noise, gradients, chequers, blobs, frames, see-through`, r, 3000);
  }
}

/* ---------------- 3. composition strings and key files ---------------- */
console.log("3. Composition strings and key files");
{
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789;|.,-_ \n\u0000\u202e";
  const mutate = (s) => {
    const k = int(7), i = int(s.length), j = Math.min(s.length, i + 1 + int(12));
    if (k === 0) return s.slice(0, i);
    if (k === 1) return s.slice(0, i) + s.slice(j);
    if (k === 2) return s.slice(0, i) + s.slice(i, j) + s.slice(i);
    if (k === 3) return s.slice(0, i) + pick(["constructor1", "toString0", "__proto__1", "999999999999", "n9.t9.h9|", ";;", "||", "-1", "1e3"]) + s.slice(i);
    if (k === 4) { const [p, q] = [pick(s.split(".")), pick(s.split("."))]; return s.replace(p, q); }
    return s.slice(0, i) + pick([...alphabet]) + s.slice(i + 1);
  };
  const good = times(20, () => { const { shape, values } = sampleOrdinary(PACK, int); return toCompositionString(values, shape); });
  const own = (e) => !(e instanceof TypeError && !/composition string/.test(e.message)) && !(e instanceof ReferenceError) && !/undefined|not a function|Cannot read/.test(e.message);
  const r = await storm(times(20000, () => { let s = pick(good); for (let k = 0; k <= int(3); k++) s = mutate(s || "k"); return s; }), (s) => {
    const { shape, values } = parseCompositionString(s);
    if (![...values.values()].every((v) => Number.isInteger(v) && v >= 0)) return "a value that is not a small whole number";
    let back; try { back = toCompositionString(values, shape); } catch (e) { return `accepted, then cannot be written: ${e.message}`; }
    if (back !== s.trim()) return `accepted a second spelling of the same bouquets: ${s.slice(0, 80)}`;
  }, own);
  report("composition strings", r, 500);

  const file = toKeyFile(await newSharedKey(provider));
  const key = JSON.parse(file).key;
  const odd = () => pick([null, 1, -1, true, [], {}, "", "x", key.toUpperCase(), key.slice(1), [key], { length: 64 }]);
  const files = times(5000, () => {
    const k = int(4);
    if (k === 0) return mutate(file);
    if (k === 1) { const o = JSON.parse(file); o[pick(Object.keys(o))] = odd(); return JSON.stringify(o); }
    if (k === 2) return pick([null, undefined, 5, {}, [], "", "null", "[]", "5", '"x"', "{".repeat(4000), " ".repeat(5000)]);
    return JSON.stringify(odd());
  });
  const kf = await storm(files, async (t) => { const o = await fromKeyFile(provider, t); if (Buffer.from(o.key).toString("hex") !== key) return "a damaged key file gave another key"; }, (e) => /^This (is not a KEYflower|key file)/.test(e.message));
  report("key files", kf, 500);
  const tx = await storm(times(5000, () => new Uint8Array(provider.randomBytes(int(24)))), (b) => {
    const t = printableText(b);
    if (t != null && /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(t)) return "control characters would reach the screen";
  }, () => false);
  report("random bytes shown as a message", tx, 100);
}

/* ---------------- 4. what a reader might hand on ---------------- */
console.log("4. Bouquets nobody hid anything in");
{
  const keys = await env.deriveKeys(provider.randomBytes(32));
  const cases = times(600, () => {
    const { shape, values } = sampleOrdinary(PACK, int);
    const s = shape.slice(), v = new Map(values);
    for (let k = int(4); k > 0; k--) { const b = int(s.length); s[b] = null; for (const id of [...v.keys()]) if (id.startsWith(`b${b}.`)) v.delete(id); }
    for (let k = int(4); k > 0; k--) { const id = pick([...v.keys()]); if (id) v.set(id, pick([0, 1, 2, 3, 99, -1])); }
    return { ok: s.every((n) => n != null), shape: s, values: v };
  });
  const r = await storm(cases, async (read) => {
    const res = await revealPicture(env.open, keys, read);
    if (res.status === "ok") return "something was revealed";
    if (await fromSeedPacket(provider, read)) return "taken for a seed packet";
  }, (e) => e instanceof RangeError);
  report("ordinary stalls with bouquets missing and values changed", r, 2000);

  // a real seed packet: at most one bad bouquet is repaired, never a wrong key
  const secret = provider.randomBytes(32);
  let right = 0, none = 0, wrong = 0;
  for (let i = 0; i < 300 * MORE; i++) {
    const { shape, values } = await toSeedPacket(provider, secret);
    for (let k = int(4); k > 0; k--) { const id = pick([...values.keys()]); values.set(id, int(4)); }
    const got = await fromSeedPacket(provider, { shape, values }).catch((e) => (e instanceof RangeError ? null : Promise.reject(e)));
    if (!got) none++; else if (Buffer.from(got).equals(Buffer.from(secret))) right++; else wrong++;
  }
  check(`seed packets with changed flowers: ${right} still right, ${none} refused, none wrong`, wrong === 0 && right > 0 && none > 0, wrong);
}

/* ---------------- 5. doctored pictures ---------------- */
console.log("5. Doctored flower-stall pictures");
{
  const secret = provider.randomBytes(32), keys = await env.deriveKeys(secret);
  const shape = [5, 5, 5, 5, 5, 5];
  const values = await env.seal(keys, new TextEncoder().encode("dusk"), { shape, mode: "social" });
  const { image } = await renderStallImage(values, shape);
  const edit = (f) => { const data = new Uint8ClampedArray(image.data); f(data, image.width, image.height); return { width: image.width, height: image.height, data }; };
  const read = async (img, o) => { let drawings = 0, last = 0; const seen = new Set(); try { const r = await readPicture(await stallPng(img), { ...o, onProgress: (p) => { seen.add(p.bouquet); last = p.renders; drawings++; } }); return { r, drawings, seen }; } catch (e) { return { code: e.code, message: e.message, drawings, seen, last }; } };

  const mirrored = edit((d, w, h) => { for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) for (let c = 0; c < 4; c++) d[(y * w + x) * 4 + c] = image.data[(y * w + w - 1 - x) * 4 + c]; });
  const swapped = edit((d) => { for (let o = 0; o < d.length; o += 4) [d[o], d[o + 2]] = [d[o + 2], d[o]]; });
  const LIMIT = 150;
  for (const [name, img] of [["mirrored", mirrored], ["red and blue swapped", swapped]]) {
    const out = await read(img, { maxDrawings: LIMIT });
    // two bouquets each for the exact and the robust reader, and no more
    check(`${name}: gives up after two bouquets (${out.drawings} drawings), reveals nothing`, out.code === "STEGO_TOO_SLOW" && out.drawings <= 4 * (LIMIT + 1) && out.seen.size <= MAX_UNREAD + 1, JSON.stringify({ code: out.code, m: out.message, n: out.drawings, seen: [...out.seen] }));
  }

  if (process.env.KF_STEGO_SKIP_READ) console.log("  skip whole-picture reads (KF_STEGO_SKIP_READ)");
  else {
    // a dot of ink in two bouquets: too much for the exact reader, whose rule
    // is every pixel, and nothing at all to the robust one
    const w = image.width;
    const lit = (from, to) => { for (let y = Math.floor(image.height * 0.25); y < image.height; y++) for (let x = Math.floor(w * from); x < w * to; x++) { const o = (y * w + x) * 4; if (image.data[o] + image.data[o + 1] + image.data[o + 2] > 300) return o; } };
    const inked = edit((d) => { for (const o of [lit(0.1, 0.25), lit(0.45, 0.55)]) d[o] ^= 64; });
    const t = performance.now();
    const out = await read(inked);
    const res = out.r && (await revealPicture(env.open, keys, out.r));
    check(`one dot changed in two bouquets: the robust reader takes over and it still opens (${Math.round((performance.now() - t) / 1000)} s)`, out.r?.reader === "robust" && res?.status === "ok" && new TextDecoder().decode(res.payload) === "dusk", JSON.stringify({ code: out.code, m: out.message, reader: out.r?.reader, b: out.r?.bouquets.map((b) => b.ok), s: res?.status }));

    // one bouquet painted over: read as unread, rebuilt, still opens
    const ruined = { ...out.r, ok: false, shape: out.r?.shape.slice(), values: new Map(out.r?.values) };
    if (out.r) { ruined.shape[2] = null; for (const id of [...ruined.values.keys()]) if (id.startsWith("b2.")) ruined.values.delete(id); }
    const again = out.r && (await revealPicture(env.open, keys, ruined));
    check("one bouquet given up on: rebuilt from the others, still opens", again?.status === "ok" && new TextDecoder().decode(again.payload) === "dusk", again?.status);
  }
}

console.log(`\nstego fuzz: ${pass} passed, ${fail} failed${fail ? ` (replay with KF_FUZZ_SEED=${SEED})` : ""}`);
