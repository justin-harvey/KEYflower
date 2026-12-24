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
// exact for the powers of two the core allows (no Math.log2: D14, same bits on every engine)
export const bitsOf = (n) => { let k = 0; for (let p = 2; p <= n; p *= 2) k++; return k; };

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

/* ---------------- levelled stalls (S1 step 2) ----------------
 *
 * A pack exposes `levels` and `instancesAt(level, values, shape)`. Instances
 * at a level may depend on the values chosen at earlier levels (a bouquet's
 * species depend on its template), so the core walks levels in order and only
 * ever shuffles WITHIN a level. Per level:
 *   1. while the header (check value) is incomplete, robust instances of this
 *      level, in header-wheel order, take header bits (D12);
 *   2. instances the mode does not allow are filled with fresh randomness;
 *   3. the rest wait until the header is complete. Then the body wheel
 *      (derived by the caller from the header bits) orders everything waiting,
 *      and those carriers take body bits; once the body is placed, carriers are
 *      filled with fresh randomness (masks are still drawn, so encoder and
 *      decoder stay in step).
 * Structural instances are robust, so they are always decided at their own
 * level, before the next level needs them.
 * The decoder repeats the same walk over observed values.
 */

function walk(pack, shape, { headerBits, headerWheel, bodyWheelFor, mode, onHeader, onBody, onFree }) {
  const tiers = MODES[mode];
  if (!tiers) throw new RangeError(`unknown mode ${mode}`);
  const values = new Map();
  const hw = wheel(headerWheel);
  let bw = null;
  let headerLeft = headerBits;
  let waiting = [];
  const startBody = () => {
    if (!bw) bw = wheel(bodyWheelFor()); // one body stream for the whole stall
    const queue = shuffle(waiting, bw);
    waiting = [];
    for (const it of queue) onBody(it, bitsOf(it.options), bw.below(it.options), values);
  };
  for (let level = 0; level < pack.levels; level++) {
    const inst = pack.instancesAt(level, values, shape);
    const errs = validateInstances(inst);
    if (errs.length) throw new Error(errs.join("; "));
    const allowed = inst.filter((it) => tiers.includes(it.tier));
    for (const it of inst) if (!tiers.includes(it.tier)) onFree(it, values);
    let rest = allowed;
    if (headerLeft > 0) {
      const robust = shuffle(allowed.filter((it) => it.tier === "robust"), hw);
      const used = new Set();
      for (const it of robust) {
        if (headerLeft <= 0) break;
        const b = bitsOf(it.options);
        onHeader(it, b, Math.min(b, headerLeft), hw.below(it.options), values);
        headerLeft -= b;
        used.add(it.id);
      }
      rest = allowed.filter((it) => !used.has(it.id));
      waiting.push(...rest);
      if (headerLeft <= 0) startBody();
      continue;
    }
    waiting.push(...rest);
    startBody();
  }
  if (headerLeft > 0) throw new RangeError(`stall too small: the header needs ${headerBits} robust bits, ${headerBits - headerLeft} available; add a bouquet`);
  return values;
}

// Encode header + body bits into a stall. randomBelow(n) must be a fresh,
// unpredictable source (crypto.getRandomValues); it fills everything that
// carries no bits. Returns the values Map (instance id -> option index).
export function encodeStall(pack, shape, { header, body, headerWheel, bodyWheelFor, mode = "social", randomBelow }) {
  if (typeof randomBelow !== "function") throw new TypeError("randomBelow is required");
  let hi = 0, bi = 0;
  const take = (arr, i) => (arr[i] !== 0 && arr[i] !== 1 ? (() => { throw new TypeError("bits must be 0 or 1"); })() : arr[i]);
  const values = walk(pack, shape, {
    headerBits: header.length, headerWheel, bodyWheelFor: () => bodyWheelFor(header), mode,
    onHeader(it, b, real, mask, v) {
      let x = 0;
      for (let k = 0; k < b; k++) x = (x << 1) | (k < real ? take(header, hi++) : randomBelow(2));
      v.set(it.id, x ^ mask);
    },
    onBody(it, b, mask, v) {
      if (bi >= body.length) { v.set(it.id, randomBelow(it.options)); return; }
      let x = 0;
      for (let k = 0; k < b; k++) x = (x << 1) | (bi < body.length ? take(body, bi++) : randomBelow(2));
      v.set(it.id, x ^ mask);
    },
    onFree(it, v) { v.set(it.id, randomBelow(it.options)); },
  });
  if (bi < body.length) throw new RangeError(`stall too small: the message needs ${body.length} bits, ${bi} placed; add a bouquet`);
  return values;
}

// Decode observed values. Returns { header, body } where body is every body
// carrier's bits in wheel order; the caller (S2 envelope) knows the message
// length and truncates. Missing or out-of-range values throw ("damaged").
// headerOnly: read the header and skip every body carrier, so a picture whose
// robust features survived but whose medium ones did not still gives up its
// check value (the header never depends on the body wheel).
export function decodeStall(pack, shape, observed, { headerBits, headerWheel, bodyWheelFor, mode = "social", headerOnly = false }) {
  const header = [], body = [];
  const read = (it, v) => {
    const x = observed.get(it.id);
    if (!Number.isInteger(x) || x < 0 || x >= it.options) throw new RangeError(`damaged: ${it.id}`);
    v.set(it.id, x);
    return x;
  };
  walk(pack, shape, {
    headerBits, headerWheel, bodyWheelFor: () => bodyWheelFor(header), mode,
    onHeader(it, b, real, mask, v) {
      const x = read(it, v) ^ mask;
      for (let k = b - 1; k >= b - real; k--) header.push((x >> k) & 1);
    },
    onBody(it, b, mask, v) {
      if (headerOnly) return;
      const x = read(it, v) ^ mask;
      for (let k = b - 1; k >= 0; k--) body.push((x >> k) & 1);
    },
    // Features the mode does not use may be unreadable (a fragile feature
    // after JPEG): never required, never trusted.
    onFree() {},
  });
  return { header, body };
}

// An ordinary stall: every instance from fresh randomness, no message. This is
// the distribution hidden stalls must match (D1).
export function sampleStall(pack, shape, randomBelow) {
  const values = new Map();
  for (let level = 0; level < pack.levels; level++) {
    for (const it of pack.instancesAt(level, values, shape)) values.set(it.id, randomBelow(it.options));
  }
  return values;
}

// An ordinary picture under the pack's size rule (D13): the shape is drawn
// with pack.drawShape from the same randomness, then every instance. Hidden
// stalls draw their shape with the very same function (envelope.hide), so the
// two share one shape distribution by construction.
export function sampleOrdinary(pack, randomBelow) {
  if (typeof pack.drawShape !== "function") throw new TypeError("this rule pack has no size rule (drawShape)");
  const shape = pack.drawShape(randomBelow);
  return { shape, values: sampleStall(pack, shape, randomBelow) };
}

// Robust / social / file capacity of one concrete stall.
export function stallCapacity(pack, shape, values) {
  const out = { robust: 0, social: 0, file: 0 };
  for (let level = 0; level < pack.levels; level++) {
    for (const it of pack.instancesAt(level, values, shape)) {
      const b = bitsOf(it.options);
      if (it.tier === "robust") out.robust += b;
      if (MODES.social.includes(it.tier)) out.social += b;
      out.file += b;
    }
  }
  return out;
}
