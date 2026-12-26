// qr-fountain.mjs test — the fountain-coded QR skin end-to-end, headless under Node.
//
// qr-fountain.mjs is the path the page now ships for the Animated-QR transport. The
// fountain CODEC itself is proven in test/fountain.mjs; this file proves the SKIN
// on top of it — gzip → fountain → base64 "KF2F:" frame → scan → reassemble →
// gunzip → the original JSON — including the property that justified the migration:
// a camera that NEVER catches some frames still completes, because droplets are
// rateless (no specific frame is required).
//
// Run: node test/qr-fountain.mjs   (wired as `npm run test:qr-fountain`)

import { encodeGrainFountain, createFountainReassembler, MAGIC } from "../site/lib/qr-fountain.mjs";

let pass = 0, fail = 0;
function ok(cond, msg) {
  if (cond) { pass++; }
  else { fail++; console.error("  ✗ " + msg); }
}

// How many times K a random stream may take before a test calls it stuck. Of
// 80,000 streams every one finished: the median took 1.4 K, 1 in 2,000 took over
// 5 K (which failed CI twice), the worst 8.5 K. Efficiency is test/fountain.mjs.
const LIMIT = 40;

// A realistic ~23 KB grain: real JSON shape so gzip behaves like the real thing.
function makeGrain(seed = 1) {
  let a = seed >>> 0;
  const rnd = () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const b64 = (n) => { let s = ""; const c = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; for (let i = 0; i < n; i++) s += c[(rnd() * 64) | 0]; return s; };
  return JSON.stringify({ v: 2, genome: { channels: 24, hidden: 8, hue: 142, seed: b64(13000) }, identity: { pub: b64(3500) }, sig: b64(6000) });
}

console.log("qr-fountain skin");

// 1. Clean round-trip: collect frames in order until done, bytes identical.
{
  const json = makeGrain(1);
  const src = await encodeGrainFountain(json);
  const reasm = createFountainReassembler();
  let n = 0, last = null;
  while (true) {
    last = reasm.push(src.nextFrame());
    n++;
    ok(last.ok, "frame accepted");
    if (last.done) break;
    if (n > src.K * LIMIT) break; // safety
  }
  ok(last.done, "clean stream reassembles");
  ok((await reasm.result()) === json, "clean round-trip is byte-identical JSON");
  // Overhead is probabilistic; at the shipping K≈30 the robust-soliton variance is
  // wide, so this is a loose catastrophe ceiling, not a tight bound (the codec test
  // checks efficiency at larger K). Decoding itself always succeeds.
  ok(n < src.K * LIMIT, `overhead sane (${n} frames for K=${src.K}, ~${(n / src.K).toFixed(2)}x)`);
  console.log(`  grain ${(new Blob([json]).size / 1024).toFixed(1)} KB → gzip ${(src.gzBytes / 1024).toFixed(1)} KB, K=${src.K}, decoded in ${n} frames`);
}

// 2. The migration's whole point: a permanently-dropped subset still completes.
//    Drop every 3rd frame forever (a weak camera that never catches those) — the
//    indexed path would stall on the missing index; the fountain path must not.
{
  const json = makeGrain(2);
  const src = await encodeGrainFountain(json);
  const reasm = createFountainReassembler();
  let i = 0, done = false;
  for (let guard = 0; guard < src.K * LIMIT && !done; guard++, i++) {
    const frame = src.nextFrame();
    if (i % 3 === 2) continue;               // permanently drop 1 in 3
    done = reasm.push(frame).done;
  }
  ok(done, "completes with 1-in-3 frames permanently dropped (rateless)");
  ok((await reasm.result()) === json, "lossy round-trip is byte-identical");
}

// 3. Reordered + duplicated frames (a looping display the camera catches out of
//    phase, re-reading some) still decode and never double-count. A fountain needs
//    a VARIABLE number of droplets, so draw a shuffled window and keep topping it
//    up with fresh droplets (+ dups) until done — never a fixed pool.
{
  const json = makeGrain(3);
  const src = await encodeGrainFountain(json);
  const reasm = createFountainReassembler();
  const queue = [];
  const refill = () => {
    while (queue.length < 24) {
      const f = src.nextFrame();
      queue.push(f);
      if (Math.random() < 0.15) queue.push(f);                 // occasional duplicate
    }
    for (let i = queue.length - 1; i > 0; i--) {               // shuffle the window
      const j = (Math.random() * (i + 1)) | 0; [queue[i], queue[j]] = [queue[j], queue[i]];
    }
  };
  let done = false, guard = 0;
  while (!done && guard++ < src.K * LIMIT) {
    if (queue.length === 0) refill();
    done = reasm.push(queue.shift()).done;
  }
  ok(done, "reordered + duplicated stream reassembles");
  ok((await reasm.result()) === json, "reorder/dup round-trip is byte-identical");
}

// 4. A foreign grain's frames are ignored, never corrupt the real stream.
{
  const a = await encodeGrainFountain(makeGrain(4));
  const b = await encodeGrainFountain(makeGrain(5));
  const reasm = createFountainReassembler();
  reasm.push(a.nextFrame());                           // locks the stream
  const stray = reasm.push(b.nextFrame());
  ok(stray.ok === false, "foreign-grain frame rejected (mismatched stream)");
  let done = false;
  for (let g = 0; g < a.K * LIMIT && !done; g++) done = reasm.push(a.nextFrame()).done;
  ok(done && (await reasm.result()) === makeGrain(4), "real stream unaffected by the stray frame");
}

// 5. Non-frames rejected cleanly (a QR from somewhere else, or junk).
{
  const reasm = createFountainReassembler();
  ok(reasm.push("hello world").ok === false, "non-frame text rejected");
  ok(reasm.push("KF2Q:0:5:AAAA").ok === false, "an indexed-path frame is not a fountain frame");
  ok(reasm.push(`${MAGIC}:not base64!!`).ok === false, "malformed base64 rejected");
  ok(reasm.push(42).ok === false, "non-string rejected");
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
