// fountain.mjs — KEYflower's transport-neutral LT (Luby Transform) rateless codec.
//
// A pollen grain is ~23 KB (gzip ~14.7 KB), far past a single QR/BLE/audio frame.
// The earlier QR path cut the payload into *indexed* chunks (KF2Q:<seq>:<total>):
// reorder- and repeat-tolerant, but it needs every specific index — a permanently
// lost chunk never completes. That is fine for a looping QR, but the acoustic path
// (GGwave) loses whole bursts to a cough or a passing car, so we want a *rateless*
// code: the sender emits an endless stream of droplets, each the XOR of a random
// subset of source blocks, and the receiver decodes the whole payload once it has
// collected ~K·(1+ε) droplets — any K·(1+ε), not specific ones.
//
// This is the shared engine under every transport skin (QR, WebRTC, GGwave): each
// skin only has to move opaque droplet bytes and hand them to the decoder.
//
// Pure by construction: no DOM, no node:crypto, no CompressionStream — only typed
// arrays and arithmetic — so it round-trips headlessly under Node (see
// test/fountain.mjs) and runs unchanged in the browser. gzip stays OUTSIDE this
// layer (a skin gzips the JSON grain, then fountain-codes the bytes).
//
// Integrity model: this layer carries a CRC-32 of the whole payload as a *stop /
// reassembly* guard, and assumes each DELIVERED droplet is intact — every real
// transport already provides per-packet integrity (QR's ECC, GGwave's Reed-Solomon
// per burst, WebRTC's reliable datachannel). End-to-end authenticity is the grain's
// ML-DSA-87 signature + the Phase-1 fingerprint confirm, exactly as with QR.
//
// Droplet wire layout (little-endian, HEADER = 20 bytes, then blockSize symbol):
//   0  u16  MAGIC 0x464B ("KF")      8   u32  len   (original byte length)
//   2  u8   VERSION (1)              12  u32  crc   (CRC-32 of the payload)
//   3  u8   flags (0)                16  u32  seed  (PRNG seed for this droplet)
//   4  u16  K  (block count)         20..  symbol bytes (blockSize)
//   6  u16  blockSize

export const MAGIC = 0x464b; // "KF" when written little-endian (0x4B,0x46)
export const VERSION = 1;
export const HEADER = 20;

// --- deterministic PRNG: mulberry32. Same seed → same (degree, indices) on both
//     ends, so a droplet need only carry its seed, not its block list. ------------
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// --- CRC-32 (IEEE 802.3), payload integrity / stop guard ------------------------
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// --- robust soliton degree distribution, as a cumulative table for sampling -----
function solitonCdf(K, c = 0.03, delta = 0.5) {
  const w = new Float64Array(K + 1); // ρ(d) + τ(d), unnormalized
  w[1] = 1 / K;
  for (let d = 2; d <= K; d++) w[d] = 1 / (d * (d - 1));
  const R = c * Math.log(K / delta) * Math.sqrt(K);
  const kr = Math.max(1, Math.round(K / R));
  for (let d = 1; d <= K; d++) {
    if (d < kr) w[d] += R / (d * K);
    else if (d === kr) w[d] += (R * Math.log(R / delta)) / K;
  }
  let beta = 0;
  for (let d = 1; d <= K; d++) beta += w[d];
  const cdf = new Float64Array(K + 1);
  let acc = 0;
  for (let d = 1; d <= K; d++) {
    acc += w[d] / beta;
    cdf[d] = acc;
  }
  cdf[K] = 1; // guard against float drift
  return cdf;
}

function sampleDegree(cdf, K, rnd) {
  const x = rnd();
  let lo = 1, hi = K;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (cdf[mid] >= x) hi = mid;
    else lo = mid + 1;
  }
  return lo;
}

// d distinct block indices via a partial Fisher–Yates shuffle (O(K), deterministic
// for a given rnd stream, identical on encoder and decoder).
function pickIndices(K, d, rnd) {
  const idx = new Int32Array(K);
  for (let i = 0; i < K; i++) idx[i] = i;
  const picks = new Array(d);
  for (let i = 0; i < d; i++) {
    const j = i + Math.floor(rnd() * (K - i));
    const tmp = idx[i];
    idx[i] = idx[j];
    idx[j] = tmp;
    picks[i] = idx[i];
  }
  return picks;
}

// Recover (degree, indices) for a seed exactly as the encoder produced them. K===1
// is special-cased on BOTH ends (skip sampleDegree so the rnd stream stays aligned).
function plan(K, cdf, seed) {
  const rnd = mulberry32(seed);
  const d = K === 1 ? 1 : sampleDegree(cdf, K, rnd);
  return pickIndices(K, d, rnd);
}

// --- encoder: an endless droplet source over `bytes` ----------------------------
export function createEncoder(bytes, { blockSize = 200, startSeed } = {}) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError("bytes must be a Uint8Array");
  if (bytes.length === 0) throw new Error("nothing to encode");
  if (blockSize < 1 || blockSize > 0xffff) throw new RangeError("blockSize out of range");
  const len = bytes.length;
  const K = Math.max(1, Math.ceil(len / blockSize));
  if (K > 0xffff) throw new RangeError("payload too large for 16-bit K at this blockSize");
  const blocks = [];
  for (let i = 0; i < K; i++) {
    const b = new Uint8Array(blockSize);
    b.set(bytes.subarray(i * blockSize, Math.min(len, (i + 1) * blockSize)));
    blocks.push(b);
  }
  const crc = crc32(bytes);
  const cdf = solitonCdf(K);
  let counter = startSeed != null
    ? (startSeed >>> 0)
    : ((Math.random() * 0x100000000) >>> 0); // random base so sessions differ

  function droplet(seed) {
    seed = seed >>> 0;
    const idxs = plan(K, cdf, seed);
    const sym = new Uint8Array(blockSize);
    for (const ix of idxs) {
      const blk = blocks[ix];
      for (let j = 0; j < blockSize; j++) sym[j] ^= blk[j];
    }
    const out = new Uint8Array(HEADER + blockSize);
    const dv = new DataView(out.buffer);
    dv.setUint16(0, MAGIC, true);
    out[2] = VERSION;
    out[3] = 0;
    dv.setUint16(4, K, true);
    dv.setUint16(6, blockSize, true);
    dv.setUint32(8, len, true);
    dv.setUint32(12, crc, true);
    dv.setUint32(16, seed, true);
    out.set(sym, HEADER);
    return out;
  }

  return {
    K, len, blockSize, crc,
    droplet,
    next() { return droplet(counter++ >>> 0); },
  };
}

// --- decoder: peeling (belief-propagation) over collected droplets --------------
export function createDecoder() {
  let K = null, blockSize = null, len = null, crc = null, cdf = null;
  let recovered = null; // Array<Uint8Array | undefined>, length K
  let recoveredCount = 0;
  const pending = []; // { idxs: Set<number>, sym: Uint8Array }
  const seenSeeds = new Set();

  function init(k, bs, l, c) {
    K = k;
    blockSize = bs;
    len = l;
    crc = c;
    cdf = solitonCdf(K);
    recovered = new Array(K);
  }

  // XOR any already-recovered indices out of an entry (lowering its degree).
  function reduce(entry) {
    for (const ix of [...entry.idxs]) {
      const blk = recovered[ix];
      if (blk) {
        const sym = entry.sym;
        for (let j = 0; j < blockSize; j++) sym[j] ^= blk[j];
        entry.idxs.delete(ix);
      }
    }
  }

  // Repeatedly solve degree-1 droplets and substitute into the rest.
  function peel() {
    let progress = true;
    while (progress) {
      progress = false;
      for (let p = 0; p < pending.length; p++) {
        const e = pending[p];
        if (e.idxs.size === 0) {
          pending.splice(p, 1);
          p--;
          continue;
        }
        if (e.idxs.size !== 1) continue;
        const ix = e.idxs.values().next().value;
        pending.splice(p, 1);
        p--;
        if (!recovered[ix]) {
          recovered[ix] = e.sym;
          recoveredCount++;
          for (const other of pending) {
            if (other.idxs.has(ix)) {
              const sym = other.sym;
              for (let j = 0; j < blockSize; j++) sym[j] ^= e.sym[j];
              other.idxs.delete(ix);
            }
          }
        }
        progress = true;
      }
    }
  }

  const api = {
    // Returns { ok, done, recovered, K } or { ok:false, reason }.
    push(droplet) {
      if (!(droplet instanceof Uint8Array) || droplet.length < HEADER) return { ok: false, reason: "short" };
      const dv = new DataView(droplet.buffer, droplet.byteOffset, droplet.byteLength);
      if (dv.getUint16(0, true) !== MAGIC || droplet[2] !== VERSION) return { ok: false, reason: "not a fountain droplet" };
      const k = dv.getUint16(4, true);
      const bs = dv.getUint16(6, true);
      const l = dv.getUint32(8, true);
      const c = dv.getUint32(12, true);
      const seed = dv.getUint32(16, true);
      if (droplet.length !== HEADER + bs) return { ok: false, reason: "bad length" };
      if (K === null) init(k, bs, l, c);
      else if (k !== K || bs !== blockSize || l !== len || c !== crc) return { ok: false, reason: "mismatched stream" };
      if (api.done) return { ok: true, done: true, recovered: recoveredCount, K };
      if (seenSeeds.has(seed)) return { ok: true, done: false, recovered: recoveredCount, K };
      seenSeeds.add(seed);
      const idxs = new Set(plan(K, cdf, seed));
      const entry = { idxs, sym: droplet.slice(HEADER, HEADER + bs) };
      reduce(entry);
      if (entry.idxs.size > 0) pending.push(entry);
      peel();
      return { ok: true, done: api.done, recovered: recoveredCount, K };
    },
    get K() { return K; },
    get recovered() { return recoveredCount; },
    get done() { return K !== null && recoveredCount === K; },
    // Fraction [0,1] of blocks recovered, for a progress bar.
    get progress() { return K === null ? 0 : recoveredCount / K; },
    reset() {
      K = blockSize = len = crc = cdf = recovered = null;
      recoveredCount = 0;
      pending.length = 0;
      seenSeeds.clear();
    },
    result() {
      if (!api.done) throw new Error("payload is incomplete");
      const out = new Uint8Array(K * blockSize);
      for (let i = 0; i < K; i++) out.set(recovered[i], i * blockSize);
      const trimmed = out.slice(0, len);
      if (crc32(trimmed) !== crc) throw new Error("checksum mismatch (corrupt droplet delivered)");
      return trimmed;
    },
  };
  return api;
}
