// audio-transport.mjs test — the GGwave acoustic skin end-to-end, headless under Node.
//
// The fountain CODEC is proven in test/fountain.mjs; the real GGwave MFSK round-trip
// (encode→waveform→decode) is the vendored lib's job and is exercised in the page +
// the one-off Node sanity check (the 140-byte raw-byte round-trip that fixed the
// blockSize). This file proves the SKIN that sits between them — gzip → fountain →
// raw droplet packet → "received burst" → reassemble → gunzip → the original JSON —
// including the property that justified the rateless core: bursts the mic NEVER hears
// (a cough, a passing car) still complete, because droplets are rateless.
//
// GGwave is NOT imported here: it is a browser-vendored asset, not an npm dep, and the
// skin is deliberately pure (raw droplet bytes in, raw droplet bytes out). "Dropping a
// burst" is just skipping a packet, exactly as a lost acoustic burst would.
//
// Run: node test/audio-transport.mjs   (wired as `npm run test:audio`)

import { encodeGrainAudio, createAudioReassembler, MAX_PACKET } from "../site/lib/audio-transport.mjs";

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

console.log("audio-transport skin (GGwave)");

// 0. Every packet fits one GGwave burst (≤ 140 bytes), the whole constraint this
//    skin's blockSize is chosen around.
{
  const src = await encodeGrainAudio(makeGrain(0));
  ok(src.packetBytes <= MAX_PACKET, `packet ${src.packetBytes}B fits GGwave's ${MAX_PACKET}B limit`);
  let n = 0, max = 0;
  while (n++ < 50) max = Math.max(max, src.nextPacket().length);
  ok(max <= MAX_PACKET, `every emitted droplet ≤ ${MAX_PACKET}B (observed max ${max})`);
}

// 1. Clean round-trip: hear packets in order until done, bytes identical.
{
  const json = makeGrain(1);
  const src = await encodeGrainAudio(json);
  const reasm = createAudioReassembler();
  let n = 0, last = null;
  while (true) {
    last = reasm.push(src.nextPacket());
    n++;
    ok(last.ok, "packet accepted");
    if (last.done) break;
    if (n > src.K * LIMIT) break; // safety
  }
  ok(last.done, "clean stream reassembles");
  ok((await reasm.result()) === json, "clean round-trip is byte-identical JSON");
  // Overhead is probabilistic; loose catastrophe ceiling, not a tight bound.
  ok(n < src.K * LIMIT, `overhead sane (${n} packets for K=${src.K}, ~${(n / src.K).toFixed(2)}x)`);
  console.log(`  grain ${(new Blob([json]).size / 1024).toFixed(1)} KB → gzip ${(src.gzBytes / 1024).toFixed(1)} KB, blockSize=${src.blockSize}, K=${src.K}, decoded in ${n} packets`);
}

// 2. The rateless point: whole bursts permanently lost (a cough, a car) still
//    complete. Drop every 3rd burst forever — an indexed path would stall.
{
  const json = makeGrain(2);
  const src = await encodeGrainAudio(json);
  const reasm = createAudioReassembler();
  let i = 0, done = false;
  for (let guard = 0; guard < src.K * LIMIT && !done; guard++, i++) {
    const pkt = src.nextPacket();
    if (i % 3 === 2) continue;               // permanently drop 1 in 3 bursts
    done = reasm.push(pkt).done;
  }
  ok(done, "completes with 1-in-3 bursts permanently dropped (rateless)");
  ok((await reasm.result()) === json, "lossy round-trip is byte-identical");
}

// 3. Reordered + duplicated bursts (acoustic echo, a looping sender heard out of
//    phase) still decode and never double-count. Draw a shuffled window and keep
//    topping it up with fresh droplets (+ dups) until done — never a fixed pool.
{
  const json = makeGrain(3);
  const src = await encodeGrainAudio(json);
  const reasm = createAudioReassembler();
  const queue = [];
  const refill = () => {
    while (queue.length < 24) {
      const pkt = src.nextPacket();
      queue.push(pkt);
      if (Math.random() < 0.15) queue.push(pkt);               // occasional echo/duplicate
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

// 4. A foreign grain's bursts are ignored, never corrupt the real stream.
{
  const a = await encodeGrainAudio(makeGrain(4));
  const b = await encodeGrainAudio(makeGrain(5));
  const reasm = createAudioReassembler();
  reasm.push(a.nextPacket());                          // locks the stream
  const stray = reasm.push(b.nextPacket());
  ok(stray.ok === false, "foreign-grain burst rejected (mismatched stream)");
  let done = false;
  for (let g = 0; g < a.K * LIMIT && !done; g++) done = reasm.push(a.nextPacket()).done;
  ok(done && (await reasm.result()) === makeGrain(4), "real stream unaffected by the stray burst");
}

// 5. Non-droplet bursts rejected cleanly (noise GGwave happened to decode, or junk).
{
  const reasm = createAudioReassembler();
  ok(reasm.push(new Uint8Array([1, 2, 3])).ok === false, "short/garbage burst rejected");
  ok(reasm.push(new TextEncoder().encode("hello world")).ok === false, "arbitrary text bytes rejected");
  ok(reasm.push("not bytes").ok === false, "non-Uint8Array rejected");
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
