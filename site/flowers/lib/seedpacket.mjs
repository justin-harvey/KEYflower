// Hidden bouquets (STEGO-PLAN.md), S6: the seed packet, a shared picture key
// drawn as a flower stall of its own.
//
// NOT a hidden message. There is no key to keep this picture secret: it IS the
// key, and anyone with KEYflower who sees it can use it. It must reach the
// other person by a different route than the pictures it opens.
//
//   7 bouquets of 7 stems, 48 bits each
//   bouquets 1 to 6   the 256-bit key, then a 32-bit check value
//   bouquet  7        the XOR of the other six, so any one unreadable bouquet
//                     can be rebuilt
//
// The bits sit only on features that S5 measured as readable after resizing,
// JPEG and screenshots (F21). Leaf count and blossom count are left out: a
// flower head can cover them, so even a perfect copy may not show them. Those
// and every spare bit are fresh randomness, so saving a key twice draws two
// different pictures.
//
// The feature list and its order are part of the format. They are spelled out
// here, apart from the tiers in bouquet-pack.mjs, so moving a feature to
// another tier never changes what an existing seed packet says.

import { bitsOf } from "../../lib/stego/core.mjs";
import { randomBelowFrom } from "../../lib/stego/envelope.mjs";
import { KEY_BYTES } from "../../lib/stego/sharedkey.mjs";
import { PACK } from "./bouquet-pack.mjs";

export const SEED_SHAPE = Object.freeze([7, 7, 7, 7, 7, 7, 7]);
export const CELL_BITS = 48;
export const SEED_FEATURES = Object.freeze(["template", "species", "height-shape", "colorway", "leaf-side", "head-tilt", "head-size", "stem-curve"]);
const CHECK_LABEL = "stego/seed/v1/check";
const CHECK_BYTES = 4;
const UNIT = Object.freeze([7]);
const DATA = SEED_SHAPE.length - 1;

// "b0.colorway@3" -> [place in SEED_FEATURES, stem], or null when not used
function place(id) {
  const m = /^b0\.([a-z-]+)(?:@(\d+))?$/.exec(id);
  const f = m ? SEED_FEATURES.indexOf(m[1]) : -1;
  return f < 0 ? null : [f, m[2] === undefined ? 0 : Number(m[2])];
}

// Walks one bouquet. visit(instance, bits it carries, values) must set the value.
function walk(visit) {
  const values = new Map();
  let left = CELL_BITS;
  for (let level = 0; level < PACK.levels; level++) {
    const inst = PACK.instancesAt(level, values, UNIT).map((it) => ({ it, at: place(it.id) }));
    const carriers = inst.filter((x) => x.at).sort((a, b) => a.at[0] - b.at[0] || a.at[1] - b.at[1]);
    for (const { it } of carriers) {
      const n = Math.min(left, bitsOf(it.options));
      visit(it, n, values);
      left -= n;
    }
    for (const { it, at } of inst) if (!at) visit(it, 0, values);
  }
  if (left > 0) throw new RangeError(`a bouquet is ${left} bits short`); // ruled out by test/seedpacket.mjs
  return values;
}

function drawCell(bits, randomBelow) {
  let i = 0;
  return walk((it, n, values) => {
    let x = 0;
    for (let k = 0; k < bitsOf(it.options); k++) x = (x << 1) | (k < n ? bits[i++] : randomBelow(2));
    values.set(it.id, x);
  });
}

function readCell(observed) {
  const bits = [];
  walk((it, n, values) => {
    const x = observed.get(it.id);
    const ok = Number.isInteger(x) && x >= 0 && x < it.options;
    if (!ok && (n > 0 || place(it.id))) throw new RangeError(`unreadable: ${it.id}`);
    values.set(it.id, ok ? x : 0);
    const b = bitsOf(it.options);
    for (let k = 0; k < n; k++) bits.push((x >> (b - 1 - k)) & 1);
  });
  return bits;
}

const toBits = (bytes) => Array.from(bytes).flatMap((b) => [7, 6, 5, 4, 3, 2, 1, 0].map((k) => (b >> k) & 1));
const toBytes = (bits) => Uint8Array.from({ length: bits.length / 8 }, (_, i) => bits.slice(i * 8, i * 8 + 8).reduce((x, b) => (x << 1) | b, 0));
const xor = (cells) => cells.reduce((a, c) => a.map((b, i) => b ^ c[i]));
const checkOf = async (provider, key) => new Uint8Array(await provider.hkdf(key, new Uint8Array(0), CHECK_LABEL, CHECK_BYTES));

/** Draw a key as a stall: { shape, values }. */
export async function toSeedPacket(provider, key, { randomBelow } = {}) {
  if (!(key instanceof Uint8Array) || key.length !== KEY_BYTES) throw new TypeError("a shared key is 32 bytes");
  const rnd = randomBelow ?? randomBelowFrom(provider.randomBytes);
  const bits = [...toBits(key), ...toBits(await checkOf(provider, key))];
  const cells = Array.from({ length: DATA }, (_, i) => bits.slice(i * CELL_BITS, (i + 1) * CELL_BITS));
  cells.push(xor(cells));
  const values = new Map();
  cells.forEach((c, i) => PACK.fromUnit(drawCell(c, rnd), i, values));
  return { shape: SEED_SHAPE.slice(), values };
}

/**
 * The key in a read picture ({ shape, values }, as readStall gives it), or
 * null when it is not a seed packet or too much of it is unreadable. A shape
 * entry of null marks a bouquet the reader could not prove; one is rebuilt.
 */
export async function fromSeedPacket(provider, { shape, values }) {
  if (shape.length !== SEED_SHAPE.length || shape.some((n) => n != null && n !== 7)) return null;
  const cells = shape.map((n, i) => {
    if (n == null) return null;
    try { return readCell(PACK.toUnit(values, i)); } catch (e) { if (e instanceof RangeError) return null; throw e; }
  });
  const lost = cells.flatMap((c, i) => (c ? [] : [i]));
  if (lost.length > 1) return null;
  if (lost.length) cells[lost[0]] = xor(cells.filter(Boolean));
  const bytes = toBytes(cells.slice(0, DATA).flat());
  const key = bytes.slice(0, KEY_BYTES);
  const want = await checkOf(provider, key);
  return want.every((b, i) => b === bytes[KEY_BYTES + i]) ? key : null;
}
