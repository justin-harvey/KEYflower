// Hidden bouquets (STEGO-PLAN.md), S1: the generic engine core.
//
// Knows nothing about flowers (decision D7). A rule pack hands it a list of
// feature instances, each { id, tier, options } with a power-of-two option
// count (D2). The core then:
//   - spins the rule roulette (D10): from caller-supplied wheel bytes it picks
//     which instances carry bits, in which order, and an XOR mask per carrier
//     that maps option indexes to bit values;
//   - keeps the header (the check value) on robust instances only (D12);
//   - limits the wheel by sharing mode (D11): "social" = robust + medium,
//     "file" = robust + medium + fragile;
//   - packs bits into option indexes and unpacks them again.
//
// The wheel bytes are NOT made here. S2 derives them with HKDF from the pair
// key (header wheel) and from the check value (body wheel). This module stays
// zero DOM, zero node:crypto, so Node and the browser tool run the same code.
// Instances the wheel does not pick must still be drawn by the caller from
// fresh randomness with the same distribution (STEGO-PLAN, "Every feature
// varies in every bouquet").

export const TIERS = Object.freeze(["robust", "medium", "fragile"]);
export const MODES = Object.freeze({
  social: Object.freeze(["robust", "medium"]),
  file: Object.freeze(["robust", "medium", "fragile"]),
});

export const isPow2 = (n) => Number.isInteger(n) && n >= 2 && (n & (n - 1)) === 0;
export const bitsOf = (n) => Math.log2(n);

export function validateInstances(instances) {
  const errs = [];
  const seen = new Set();
  for (const it of instances) {
    if (!it || typeof it.id !== "string" || !it.id) { errs.push("instance without id"); continue; }
    if (seen.has(it.id)) errs.push(`duplicate instance ${it.id}`);
    seen.add(it.id);
    if (!TIERS.includes(it.tier)) errs.push(`${it.id}: unknown tier ${it.tier}`);
    if (!isPow2(it.options)) errs.push(`${it.id}: options ${it.options} is not a power of two >= 2`);
    if (it.options > 2 ** 16) errs.push(`${it.id}: options ${it.options} too large`);
  }
  return errs;
}

// A deterministic, unbiased draw from wheel bytes. Exhausting the bytes is an
// error, never a silent fallback to Math.random.
export function wheel(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError("wheel bytes must be a Uint8Array");
  let pos = 0;
  const u16 = () => {
    if (pos + 2 > bytes.length) throw new RangeError("wheel bytes exhausted");
    const v = (bytes[pos] << 8) | bytes[pos + 1];
    pos += 2;
    return v;
  };
  return {
    // uniform integer in [0, n), n <= 65536, by rejection sampling
    below(n) {
      if (!Number.isInteger(n) || n < 1 || n > 65536) throw new RangeError(`bad range ${n}`);
      const limit = 65536 - (65536 % n);
      for (;;) { const v = u16(); if (v < limit) return v % n; }
    },
    get used() { return pos; },
  };
}

function shuffle(list, w) {
  const a = list.slice();
  for (let i = a.length - 1; i > 0; i--) {
    const j = w.below(i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

// Choose carriers for `bits` bits from `instances`, robust ones only, in a
// keyed order. Returns [{ id, options, bits, mask }].
function pick(pool, bits, w, label) {
  const order = shuffle(pool, w);
  const out = [];
  let have = 0;
  for (const it of order) {
    if (have >= bits) break;
    const b = bitsOf(it.options);
    out.push({ id: it.id, options: it.options, bits: b, mask: w.below(it.options) });
    have += b;
  }
  if (have < bits) throw new RangeError(`${label}: needs ${bits} bits, the allowed instances hold ${have}`);
  return out;
}

// Capacity in bits of the instances a mode allows.
export function capacity(instances, mode = "social") {
  const tiers = MODES[mode];
  if (!tiers) throw new RangeError(`unknown mode ${mode}`);
  return instances.filter((it) => tiers.includes(it.tier)).reduce((s, it) => s + bitsOf(it.options), 0);
}

// The header wheel: which robust instances hold the check value. Both sides
// know these bytes in advance (S2: from the key and epoch).
export function spinHeader(instances, headerBits, wheelBytes) {
  const errs = validateInstances(instances);
  if (errs.length) throw new Error(errs.join("; "));
  const robust = instances.filter((it) => it.tier === "robust");
  return pick(robust, headerBits, wheel(wheelBytes), "header");
}

// The body wheel: every instance the mode allows that the header did not take,
// in keyed order with keyed masks (S2: these bytes come from the check value).
export function spinBody(instances, header, wheelBytes, mode = "social") {
  const tiers = MODES[mode];
  if (!tiers) throw new RangeError(`unknown mode ${mode}`);
  const taken = new Set(header.map((c) => c.id));
  const pool = instances.filter((it) => tiers.includes(it.tier) && !taken.has(it.id));
  const w = wheel(wheelBytes);
  return shuffle(pool, w).map((it) => ({ id: it.id, options: it.options, bits: bitsOf(it.options), mask: w.below(it.options) }));
}

// bits: array of 0/1, read most significant first per carrier. Carriers past
// the end of `bits` are left out (the caller fills them with fresh randomness).
// The last carrier used may be partly filled: its spare low bits come from
// `fill` (a function returning 0 or 1), so the option stays uniform.
export function packBits(carriers, bits, fill) {
  const out = new Map();
  let i = 0;
  for (const c of carriers) {
    if (i >= bits.length) break;
    let v = 0;
    for (let k = 0; k < c.bits; k++) {
      const b = i < bits.length ? bits[i++] : fill();
      if (b !== 0 && b !== 1) throw new TypeError("bits must be 0 or 1");
      v = (v << 1) | b;
    }
    out.set(c.id, v ^ c.mask);
  }
  if (i < bits.length) throw new RangeError(`message needs ${bits.length} bits, carriers hold ${i}`);
  return out;
}

export function unpackBits(carriers, values, count) {
  const bits = [];
  for (const c of carriers) {
    if (bits.length >= count) break;
    if (!values.has(c.id)) throw new RangeError(`missing value for ${c.id}`);
    const v = values.get(c.id) ^ c.mask;
    if (!Number.isInteger(v) || v < 0 || v >= c.options) throw new RangeError(`bad value for ${c.id}`);
    for (let k = c.bits - 1; k >= 0; k--) bits.push((v >> k) & 1);
  }
  if (bits.length < count) throw new RangeError(`carriers hold ${bits.length} bits, need ${count}`);
  return bits.slice(0, count);
}
