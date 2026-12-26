// fountain.mjs test — the pure rateless codec, headless under Node (zero-dep).
//
// Mirrors the qr-transport round-trip tests but exercises what makes a fountain
// code different from indexed chunks: decode from ANY K·(1+ε) droplets, through a
// lossy + reordered + repeating channel, with no specific frame required. This is
// the property the acoustic (GGwave) path depends on.
//
// Run: node test/fountain.mjs   (wired as `npm run test:fountain`)

import { createEncoder, createDecoder, crc32, HEADER } from "../site/lib/fountain.mjs";

let pass = 0, fail = 0;
function ok(cond, msg) {
  if (cond) { pass++; }
  else { fail++; console.error("  ✗ " + msg); }
}
function eq(a, b, msg) { ok(a === b, `${msg} (got ${a}, want ${b})`); }
function bytesEq(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

// deterministic payload PRNG so failures reproduce
function seeded(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function randomBytes(n, seed) {
  const r = seeded(seed);
  const b = new Uint8Array(n);
  for (let i = 0; i < n; i++) b[i] = (r() * 256) | 0;
  return b;
}

console.log("fountain codec");

// 1. Clean round-trip at a realistic grain size + block size.
//    Check mean overhead across deterministic seeds (avoiding single-seed
//    robust-soliton tail flakes) plus a random-seed completion check.
{
  const payload = randomBytes(14700, 1); // ~ a gzipped v2 grain
  const seeds = [1001, 2002, 3003, 4004, 5005, 6006, 7007, 8008];
  let totalDroplets = 0;
  let allDecoded = true, allMatch = true, maxOverhead = 0, K = 0;
  for (const startSeed of seeds) {
    const enc = createEncoder(payload, { blockSize: 200, startSeed });
    K = enc.K;
    const dec = createDecoder();
    let n = 0;
    while (!dec.done) {
      dec.push(enc.next());
      if (++n > enc.K * 4) break; // safety
    }
    if (!dec.done) allDecoded = false;
    else if (!bytesEq(dec.result(), payload)) allMatch = false;
    totalDroplets += n;
    maxOverhead = Math.max(maxOverhead, n / enc.K);
  }
  const meanOverhead = totalDroplets / (seeds.length * K);
  ok(allDecoded, `clean channel decodes across ${seeds.length} deterministic seeds (max ${maxOverhead.toFixed(2)}x)`);
  ok(allMatch, "clean round-trip is byte-identical");
  ok(meanOverhead < 1.7, `mean overhead reasonable (${meanOverhead.toFixed(2)}x across ${seeds.length} seeds, K=${K})`);

  // Also exercise default random startSeed with a tail-safe ceiling (40x K; 1 stream in 2,000 needs over 5x)
  const randEnc = createEncoder(payload, { blockSize: 200 });
  const randDec = createDecoder();
  let rn = 0;
  while (!randDec.done && rn < randEnc.K * 40) {
    randDec.push(randEnc.next());
    rn++;
  }
  ok(randDec.done && bytesEq(randDec.result(), payload), `random-seed clean channel decodes (${rn} droplets, ${(rn / randEnc.K).toFixed(2)}x)`);
}

// 2. Lossy + reordered + repeating channel: drop ~25%, shuffle a window, repeat
//    some — the hostile acoustic case — still decodes from whatever K·(1+ε) land.
{
  const payload = randomBytes(14700, 2);
  const enc = createEncoder(payload, { blockSize: 140, startSeed: 9009 }); // acoustic-ish block size
  const dec = createDecoder();
  const r = seeded(99);
  const queue = [];
  let produced = 0;
  const feed = () => {
    // replenish a shuffled window with drops + dups
    while (queue.length < 40 && produced < enc.K * 6) {
      const d = enc.next();
      produced++;
      if (r() < 0.25) continue;      // 25% packet loss
      queue.push(d);
      if (r() < 0.1) queue.push(d);  // occasional duplicate
    }
    // shuffle the window (reorder)
    for (let i = queue.length - 1; i > 0; i--) {
      const j = (r() * (i + 1)) | 0;
      [queue[i], queue[j]] = [queue[j], queue[i]];
    }
  };
  let guard = 0;
  while (!dec.done && guard++ < enc.K * 10) {
    if (queue.length === 0) feed();
    dec.push(queue.shift());
  }
  ok(dec.done, "lossy/reordered/duplicating channel still decodes");
  ok(bytesEq(dec.result(), payload), "lossy round-trip is byte-identical");
}

// 3. A foreign/mismatched droplet stream is rejected, never corrupts the real one.
{
  const payload = randomBytes(5000, 3);
  const other = randomBytes(5000, 4);
  const enc = createEncoder(payload, { blockSize: 200 });
  const encOther = createEncoder(other, { blockSize: 200 });
  const dec = createDecoder();
  dec.push(enc.next()); // locks the stream params
  const res = dec.push(encOther.next());
  ok(res.ok === false && res.reason === "mismatched stream", "foreign stream rejected");
  while (!dec.done) dec.push(enc.next());
  ok(bytesEq(dec.result(), payload), "real stream unaffected by the foreign droplet");
}

// 4. Non-frame / short / wrong-magic inputs rejected cleanly.
{
  const dec = createDecoder();
  eq(dec.push(new Uint8Array(3)).ok, false, "short buffer rejected");
  eq(dec.push("not bytes").ok, false, "non-Uint8Array rejected");
  const bogus = new Uint8Array(HEADER + 10);
  eq(dec.push(bogus).ok, false, "zero-magic rejected");
}

// 5. Degenerate sizes: K=1 (payload < one block) and an exact block multiple.
{
  for (const [n, bs, label] of [[50, 200, "K=1 (sub-block)"], [600, 200, "exact multiple"], [1, 200, "single byte"]]) {
    const payload = randomBytes(n, 10 + n);
    const enc = createEncoder(payload, { blockSize: bs });
    const dec = createDecoder();
    let guard = 0;
    while (!dec.done && guard++ < enc.K * 20 + 50) dec.push(enc.next());
    ok(dec.done && bytesEq(dec.result(), payload), `decodes ${label}`);
  }
}

// 6. CRC is the whole-payload guard: if the reconstructed bytes don't match the
//    declared CRC, result() refuses. We force the mismatch by rewriting the CRC
//    field (bytes 12..15) to a wrong-but-consistent value on every droplet, so the
//    stream reassembles cleanly yet fails the final checksum. (A single corrupt
//    *droplet* isn't a reliable test — a redundant one is peeled away harmlessly,
//    which is correct.)
{
  const payload = randomBytes(2000, 7);
  const enc = createEncoder(payload, { blockSize: 200 });
  const bogusCrc = (enc.crc ^ 0x1) >>> 0;
  const dec = createDecoder();
  while (!dec.done) {
    const d = enc.next();
    new DataView(d.buffer).setUint32(12, bogusCrc, true);
    dec.push(d);
  }
  let threw = false;
  try { dec.result(); } catch { threw = true; }
  ok(threw, "CRC mismatch caught at result()");
}

// 7. crc32 sanity vs a known vector ("123456789" → 0xCBF43926).
{
  const v = new TextEncoder().encode("123456789");
  eq(crc32(v), 0xcbf43926, "crc32 known-answer");
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
