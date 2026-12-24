// Hidden bouquets (STEGO-PLAN.md), S2: the envelope.
//
// Turns a short secret into the option values of a flower stall, and back,
// under a pair key. Generic over the rule pack (D7) and over the crypto
// provider, so Node (stego.mjs, through src/suite.mjs) and the browser tool
// (webcrypto.mjs) run this same file and agree bit for bit.
//
// Layout (all sizes fixed by the stall's shape and mode, never by the data):
//   - Every bouquet is its own coding unit with a fixed budget: `header` bits
//     on robust features (the pack's smallest robust capacity for that stem
//     count) and `body` bits on whatever the mode allows. One unreadable
//     bouquet costs only its own bits.
//   - The check value T (32-bit SIV tag) fills the robust header slices of
//     group A (the first bouquets, until 32 bits). In a protected stall a
//     second copy, T2 = PRP(T) under a keyed 32-bit permutation, fills group
//     B (the next bouquets). A and B are disjoint, so one lost bouquet always
//     leaves one copy whole (D12: the check value lives on robust features).
//   - Every other bit is a cell of a data region. Cells are arranged in
//     columns (bit j of every bouquet's region); in a protected stall one
//     cell per column is parity, so any single lost bouquet is rebuilt.
//     Every cell is masked with a keystream keyed by T, so the parity never
//     shows as a fixed relation between pictures made with the same key.
//   - Data cells carry len (8 bits) || payload || pad. The pad is fresh
//     randomness and the check value covers it, so the same short message
//     sealed twice gives two unrelated stalls; the pad is at least the bits left
//     over after the last whole byte, and only a message that leaves no pad bit
//     at all is deterministic (SIV). Spare cells are fresh randomness.
//
// Crypto (labels under the suite domain, e.g. keyflower/v2/stego/v1/...):
//   enc, mac, wheel = HKDF(ikm, salt = u32be(epoch), stego/v1/enc|mac|wheel)
//   T  = HMAC(mac, 0x01 || version || epoch || set || mode || pack || shape || data bits)[0..4]
//        (data bits = len || payload || pad, packed into bytes)
//   T2 = 8-round Feistel over T, round function HMAC(mac, 0x02 || round || half)
//   cell keystream of bouquet i = HKDF(enc, salt = T, stego/v1/cells/<set>/<i>)
//   header wheel i = HKDF(wheel, salt = empty, stego/v1/wheel/header/<set>/<count>/<i>)
//   body wheel i   = HKDF(wheel, salt = T, stego/v1/wheel/body/<set>/<count>/<i>)
// No algorithm is named here: the provider supplies hkdf(ikm, salt, info, len)
// (prepending the suite domain to info), hmac(key, data) and randomBytes(n).

import { encodeStall, decodeStall, MODES } from "./core.mjs";

export const VERSION = 1;
export const TAG_BITS = 32;
export const LEN_BITS = 8;
export const WHEEL_BYTES = 1024;
export const PRP_ROUNDS = 8;
const MODE_ID = Object.freeze({ social: 1, file: 2 });
const utf8 = new TextEncoder();

/* ---------------- bit helpers ---------------- */

export function bytesToBits(bytes, nbits = bytes.length * 8) {
  const out = new Array(nbits);
  for (let i = 0; i < nbits; i++) out[i] = (bytes[i >> 3] >> (7 - (i & 7))) & 1;
  return out;
}
export function bitsToBytes(bits) {
  const out = new Uint8Array(Math.ceil(bits.length / 8));
  bits.forEach((b, i) => { if (b) out[i >> 3] |= 0x80 >> (i & 7); });
  return out;
}
const u32be = (n) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const eqBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

// Unbiased integers in [0, n) from a byte source (randomBytes(k) -> Uint8Array).
export function randomBelowFrom(randomBytes) {
  let buf = new Uint8Array(0), pos = 0;
  return (n) => {
    if (!Number.isInteger(n) || n < 1 || n > 65536) throw new RangeError(`bad range ${n}`);
    const limit = 65536 - (65536 % n);
    for (;;) {
      if (pos + 2 > buf.length) { buf = randomBytes(4096); pos = 0; }
      const v = (buf[pos] << 8) | buf[pos + 1];
      pos += 2;
      if (v < limit) return v % n;
    }
  };
}

function checkEpoch(epoch) {
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) throw new RangeError("epoch must be an integer 0 to 2^32 - 1");
}
function checkSet(set) {
  if (!Number.isInteger(set) || set < 0 || set > 255) throw new RangeError("set must be an integer 0 to 255");
}
function checkMode(mode) {
  if (!MODES[mode]) throw new RangeError(`unknown mode ${mode} (social or file)`);
}

/* ---------------- layout (pure, no crypto) ---------------- */

// Per-bouquet budgets. The header takes the smallest robust capacity for the
// stem count; the walk may leave up to (widest robust carrier - 1) bits of its
// last header carrier unused, so the body budget subtracts that too.
export function budgets(pack, shape, mode) {
  checkMode(mode);
  const waste = pack.maxRobustCarrierBits - 1;
  return shape.map((_, i) => {
    const c = pack.minCapacity(pack.unitShape(shape, i));
    return { header: c.robust, body: Math.max(0, c[mode] - c.robust - waste) };
  });
}

const LAYOUTS = new Map();
export function layout(pack, shape, mode = "social") {
  checkMode(mode);
  const key = `${pack.id}|${mode}|${shape.join(",")}`;
  if (LAYOUTS.has(key)) return LAYOUTS.get(key);
  const b = budgets(pack, shape, mode);
  const m = shape.length;
  const group = (start) => {
    const g = [];
    let sum = 0;
    for (let i = start; i < m && sum < TAG_BITS; i++) { g.push(i); sum += b[i].header; }
    return sum >= TAG_BITS ? g : null;
  };
  const A = group(0);
  if (!A) throw new RangeError(`stall too small: the check value needs ${TAG_BITS} robust bits, ${b.reduce((s, x) => s + x.header, 0)} available; add a bouquet`);
  const B = m >= 3 ? group(A.length) : null;
  const isProtected = !!B;
  // tag bits per bouquet: copy 1 across A, copy 2 across B
  const tagBits = new Array(m).fill(0);
  const tagCopy = new Array(m).fill(0); // 0 none, 1 T, 2 T2
  for (const [g, copy] of [[A, 1], [B, 2]]) {
    if (!g) continue;
    let left = TAG_BITS;
    for (const i of g) { tagBits[i] = Math.min(b[i].header, left); left -= tagBits[i]; tagCopy[i] = copy; }
  }
  const regions = b.map((x, i) => x.header + x.body - tagBits[i]);
  // cell roles, column by column
  const width = Math.max(0, ...regions);
  const role = regions.map((r) => new Array(r).fill("data"));
  const parityOf = new Array(width).fill(-1);
  for (let j = 0; j < width; j++) {
    const S = [];
    for (let i = 0; i < m; i++) if (regions[i] > j) S.push(i);
    if (!isProtected) continue;
    if (S.length === 1) { role[S[0]][j] = "spare"; continue; }
    const p = S[j % S.length];
    role[p][j] = "parity";
    parityOf[j] = p;
  }
  const dataCells = [];
  for (let i = 0; i < m; i++) for (let j = 0; j < regions[i]; j++) if (role[i][j] === "data") dataCells.push([i, j]);
  const dataBits = dataCells.length;
  const capacityBytes = Math.max(0, Math.min(255, Math.floor((dataBits - LEN_BITS) / 8)));
  const out = Object.freeze({
    shape: Object.freeze(shape.slice()), mode, budgets: b, A, B, isProtected,
    tagBits, tagCopy, regions, role, parityOf, dataCells, dataBits, capacityBytes,
  });
  LAYOUTS.set(key, out);
  return out;
}

/* ---------------- the envelope ---------------- */

export function createEnvelope({ pack, crypto }) {
  if (!pack || typeof pack.instancesAt !== "function" || typeof pack.unitShape !== "function") throw new TypeError("a rule pack with unit support is required");
  if (!crypto || typeof crypto.hkdf !== "function" || typeof crypto.hmac !== "function") throw new TypeError("a crypto provider (hkdf, hmac, randomBytes) is required");
  const packId = utf8.encode(pack.id);

  async function deriveKeys(ikm, { epoch = 0 } = {}) {
    checkEpoch(epoch);
    if (!(ikm instanceof Uint8Array) || ikm.length < 32) throw new TypeError("the stego key needs at least 32 bytes of key material");
    const salt = u32be(epoch);
    const [enc, mac, wheel] = await Promise.all(["enc", "mac", "wheel"].map((l) => crypto.hkdf(ikm, salt, `stego/v${VERSION}/${l}`, 32)));
    return Object.freeze({ enc: new Uint8Array(enc), mac: new Uint8Array(mac), wheel: new Uint8Array(wheel), epoch });
  }

  // plainBits: the stall's data bits (len || payload || pad).
  async function tagOf(keys, { set, mode, shape }, plainBits) {
    const input = concat(
      new Uint8Array([0x01, VERSION]), u32be(keys.epoch), new Uint8Array([set, MODE_ID[mode], packId.length]), packId,
      new Uint8Array([shape.length, ...shape]), bitsToBytes(plainBits),
    );
    return new Uint8Array(await crypto.hmac(keys.mac, input)).slice(0, TAG_BITS / 8);
  }

  // Keyed permutation of 32-bit values (balanced Feistel, 16-bit halves).
  async function round(keys, r, half) {
    const h = await crypto.hmac(keys.mac, new Uint8Array([0x02, r, half >> 8, half & 255]));
    return (h[0] << 8) | h[1];
  }
  async function prp(keys, t) {
    let L = (t[0] << 8) | t[1], R = (t[2] << 8) | t[3];
    for (let r = 0; r < PRP_ROUNDS; r++) [L, R] = [R, L ^ (await round(keys, r, R))];
    return new Uint8Array([L >> 8, L & 255, R >> 8, R & 255]);
  }
  async function prpInverse(keys, t) {
    let L = (t[0] << 8) | t[1], R = (t[2] << 8) | t[3];
    for (let r = PRP_ROUNDS - 1; r >= 0; r--) [L, R] = [R ^ (await round(keys, r, L)), L];
    return new Uint8Array([L >> 8, L & 255, R >> 8, R & 255]);
  }

  const headerWheel = (keys, set, m, i) => crypto.hkdf(keys.wheel, new Uint8Array(0), `stego/v${VERSION}/wheel/header/${set}/${m}/${i}`, WHEEL_BYTES);
  const bodyWheel = (keys, set, m, i, t) => crypto.hkdf(keys.wheel, t, `stego/v${VERSION}/wheel/body/${set}/${m}/${i}`, WHEEL_BYTES);
  const cellStream = async (keys, set, i, t, nbits) => (nbits ? bytesToBits(new Uint8Array(await crypto.hkdf(keys.enc, t, `stego/v${VERSION}/cells/${set}/${i}`, Math.ceil(nbits / 8))), nbits) : []);

  function capacityBytes(shape, mode = "social") {
    try { return layout(pack, shape, mode).capacityBytes; } catch { return 0; }
  }

  // Hide `payload` (Uint8Array, up to the stall's capacity) in a stall of the
  // given shape. Returns the values Map (instance id -> option index).
  // randomBelow (optional) replaces the fresh randomness, for test vectors.
  async function seal(keys, payload, { shape, set = 0, mode = "social", randomBelow } = {}) {
    checkSet(set);
    if (!(payload instanceof Uint8Array)) throw new TypeError("payload must be a Uint8Array");
    const L = layout(pack, shape, mode);
    if (payload.length > L.capacityBytes) throw new RangeError(`message too long for this stall: ${payload.length} bytes, it holds ${L.capacityBytes}; add a bouquet or use more stems`);
    const rnd = randomBelow ?? randomBelowFrom(crypto.randomBytes);
    const m = shape.length;
    const plain = [...bytesToBits(new Uint8Array([payload.length])), ...bytesToBits(payload)];
    while (plain.length < L.dataBits) plain.push(rnd(2));
    const T = await tagOf(keys, { set, mode, shape }, plain);
    const T2 = L.isProtected ? await prp(keys, T) : null;
    // u = unmasked region bits: data cells first, then parity per column
    const u = L.regions.map((r) => new Array(r).fill(0));
    L.dataCells.forEach(([i, j], k) => { u[i][j] = plain[k]; });
    for (let j = 0; j < L.parityOf.length; j++) {
      const p = L.parityOf[j];
      if (p < 0) continue;
      let x = 0;
      for (let i = 0; i < m; i++) if (i !== p && L.regions[i] > j) x ^= u[i][j];
      u[p][j] = x;
    }
    const values = new Map();
    for (let i = 0; i < m; i++) {
      const ks = await cellStream(keys, set, i, T, L.regions[i]);
      const region = u[i].map((x, j) => (L.role[i][j] === "spare" ? rnd(2) : x ^ ks[j]));
      const copy = L.tagCopy[i] === 1 ? T : L.tagCopy[i] === 2 ? T2 : null;
      const offset = copy ? tagOffset(L, i) : 0;
      const tag = copy ? bytesToBits(copy).slice(offset, offset + L.tagBits[i]) : [];
      const chunk = [...tag, ...region];
      const bud = L.budgets[i];
      const hwI = new Uint8Array(await headerWheel(keys, set, m, i));
      const bwI = new Uint8Array(await bodyWheel(keys, set, m, i, T));
      const unit = encodeStall(pack, pack.unitShape(shape, i), {
        header: chunk.slice(0, bud.header), body: chunk.slice(bud.header, bud.header + bud.body),
        headerWheel: hwI, bodyWheelFor: () => bwI, mode, randomBelow: rnd,
      });
      pack.fromUnit(unit, i, values);
    }
    return values;
  }

  // The D13 entry point: draw the stall shape from the pack's size rule
  // WITHOUT looking at the message, then seal. A message that does not fit the
  // drawn stall is refused, never redrawn. Returns { shape, values, mode }.
  // An explicit shape skips the draw (tests, vectors, a caller that already
  // drew one with pack.drawShape).
  async function hide(keys, payload, { shape, set = 0, mode = "social", randomBelow } = {}) {
    checkSet(set);
    checkMode(mode);
    if (!(payload instanceof Uint8Array)) throw new TypeError("payload must be a Uint8Array");
    const rnd = randomBelow ?? randomBelowFrom(crypto.randomBytes);
    let drawn = shape;
    if (!drawn) {
      if (typeof pack.drawShape !== "function") throw new TypeError("this rule pack has no size rule (drawShape); pass a shape");
      drawn = pack.drawShape(rnd);
    }
    const room = capacityBytes(drawn, mode);
    if (payload.length > room) {
      const hint = mode === "social" ? "use file mode (for pictures sent as untouched files) or a shorter secret" : "use a shorter secret";
      const err = new RangeError(`message too long for this picture: ${payload.length} bytes, this stall holds ${room} in ${mode} mode; ${hint}`);
      err.code = "STEGO_TOO_LONG";
      err.capacity = room;
      throw err;
    }
    const values = await seal(keys, payload, { shape: drawn, set, mode, randomBelow: rnd });
    return { shape: drawn.slice(), values, mode };
  }

  function tagOffset(L, i) {
    let off = 0;
    for (let k = 0; k < i; k++) if (L.tagCopy[k] === L.tagCopy[i]) off += L.tagBits[k];
    return off;
  }

  // Read a stall back. Returns
  //   { status: "ok", payload, mode, repaired }   repaired = rebuilt bouquet or null
  //   { status: "nothing" }                        the normal answer for an ordinary picture
  //   { status: "damaged", unreadable }            too many bouquets could not be read
  // mode "auto" tries social, then file.
  async function open(keys, shape, observed, { set = 0, mode = "auto" } = {}) {
    checkSet(set);
    const modes = mode === "auto" ? ["social", "file"] : (checkMode(mode), [mode]);
    const m = shape.length;
    let damaged = null;
    const hw = [];
    for (let i = 0; i < m; i++) hw.push(new Uint8Array(await headerWheel(keys, set, m, i)));
    const zeros = new Uint8Array(WHEEL_BYTES);
    for (const md of modes) {
      let L;
      try { L = layout(pack, shape, md); } catch { continue; }
      const units = shape.map((_, i) => pack.toUnit(observed, i));
      // pass 1: header slices (robust features only)
      const heads = units.map((uv, i) => {
        try {
          return decodeStall(pack, pack.unitShape(shape, i), uv, { headerBits: L.budgets[i].header, headerWheel: hw[i], bodyWheelFor: () => zeros, mode: md, headerOnly: true }).header;
        } catch { return null; }
      });
      const lostHead = heads.map((h, i) => (h ? -1 : i)).filter((i) => i >= 0);
      const tolerance = L.isProtected ? 1 : 0;
      if (lostHead.length > tolerance) { damaged = lostHead; continue; }
      const readCopy = (g, e) => {
        if (!g || g.includes(e) || g.some((i) => !heads[i])) return null;
        return bitsToBytes(g.flatMap((i) => heads[i].slice(0, L.tagBits[i])));
      };
      const bodyCache = new Map();
      const bodyOf = async (i, T) => {
        const k = `${i}|${T.join(",")}`;
        if (bodyCache.has(k)) return bodyCache.get(k);
        let out = null;
        try {
          const bw = new Uint8Array(await bodyWheel(keys, set, m, i, T));
          const r = decodeStall(pack, pack.unitShape(shape, i), units[i], { headerBits: L.budgets[i].header, headerWheel: hw[i], bodyWheelFor: () => bw, mode: md });
          out = [...r.header, ...r.body.slice(0, L.budgets[i].body)];
        } catch { out = null; }
        bodyCache.set(k, out);
        return out;
      };
      const hypotheses = lostHead.length ? lostHead : [null, ...(L.isProtected ? shape.map((_, i) => i) : [])];
      for (const e of hypotheses) {
        const t1 = readCopy(L.A, e);
        const t2 = L.isProtected ? readCopy(L.B, e) : null;
        let T;
        if (t1 && t2) { if (!eqBytes(await prp(keys, t1), t2)) continue; T = t1; }
        else if (t1) { if (L.isProtected && e === null) continue; T = t1; }
        else if (t2) T = await prpInverse(keys, t2);
        else continue;
        // unmasked regions of every bouquet but e
        const u = new Array(m).fill(null);
        let ok = true;
        for (let i = 0; i < m && ok; i++) {
          if (i === e) continue;
          const chunk = await bodyOf(i, T);
          if (!chunk) { ok = false; break; }
          const ks = await cellStream(keys, set, i, T, L.regions[i]);
          u[i] = chunk.slice(L.tagBits[i]).map((x, j) => x ^ ks[j]);
        }
        if (!ok) continue;
        if (e !== null) {
          u[e] = new Array(L.regions[e]).fill(0);
          for (let j = 0; j < L.regions[e]; j++) {
            if (L.role[e][j] === "spare") continue;
            let x = 0;
            for (let i = 0; i < m; i++) if (i !== e && L.regions[i] > j) x ^= u[i][j];
            u[e][j] = x;
          }
        } else if (L.isProtected) {
          // every column must check out when nothing is missing
          let good = true;
          for (let j = 0; j < L.parityOf.length && good; j++) {
            if (L.parityOf[j] < 0) continue;
            let x = 0;
            for (let i = 0; i < m; i++) if (L.regions[i] > j) x ^= u[i][j];
            if (x) good = false;
          }
          if (!good) continue;
        }
        const plain = L.dataCells.map(([i, j]) => u[i][j]);
        const len = bitsToBytes(plain.slice(0, LEN_BITS))[0];
        if (len > L.capacityBytes) continue;
        if (!eqBytes(await tagOf(keys, { set, mode: md, shape }, plain), T)) continue;
        const payload = bitsToBytes(plain.slice(LEN_BITS, LEN_BITS + len * 8));
        return { status: "ok", payload, mode: md, repaired: e };
      }
    }
    return damaged ? { status: "damaged", unreadable: damaged } : { status: "nothing" };
  }

  return Object.freeze({
    pack, deriveKeys, seal, hide, open, capacityBytes,
    layout: (shape, mode) => layout(pack, shape, mode),
    // exposed for known-answer tests
    tagOf, prp, prpInverse,
  });
}
