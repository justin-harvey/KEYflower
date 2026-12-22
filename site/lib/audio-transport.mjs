// audio-transport.mjs — KEYflower's data-over-sound transport, re-skinned onto the
// shared rateless fountain core (site/lib/fountain.mjs).
//
// This is the universal air-gap fallback: it needs only a speaker and a microphone,
// so it carries a grain across the gap when there is no camera (QR) and no shared
// LAN (WebRTC). It rides GGwave (vendored lib/ggwave.js, MFSK + Reed-Solomon over
// Web Audio); like the camera and the datachannel, GGwave loses whole bursts to a
// cough or a passing car, which is exactly why the rateless fountain sits underneath:
// the sender emits an endless droplet stream and the receiver decodes from any ~K it
// happens to hear, so a lost burst never stalls the set.
//
// Unlike the QR skin, the acoustic link is byte-clean — GGwave carries arbitrary
// bytes and its own Reed-Solomon guards each burst — so there is NO base64 and NO
// ASCII frame tag here: each "packet" is just one opaque fountain droplet, handed to
// GGwave as raw bytes and handed back to the shared decoder as raw bytes. The
// droplet's own 20-byte header (MAGIC "KF" + VERSION + K/blockSize/len/crc/seed) is
// what identifies a KEYflower droplet and rejects a foreign or mismatched stream, so
// no extra wrapper is needed. gzip stays in wire-codec.mjs (shared with the QR skin).
//
// Pure (no DOM, no vendored code, no AudioContext) so it round-trips headlessly under
// Node — see test/audio-transport.mjs. GGwave + Web Audio (encode→play, capture→
// decode) live in the page (setup/pair.html), exactly as qrcode/jsQR do for QR.
//
// Packet = one raw fountain droplet (Uint8Array, HEADER + blockSize bytes).

import { createEncoder, createDecoder } from "./fountain.mjs";
import { gzip, gunzip } from "./wire-codec.mjs";

// GGwave's largest reliable payload is 140 bytes (variable-length protocols), so a
// droplet must fit in 140: HEADER (20) + blockSize (120) = 140. A smaller block than
// the QR skin's 580 means a larger K, which actually tightens the robust-soliton
// overhead variance — the acoustic path's one upside over the slow raw bitrate.
export const MAX_PACKET = 140;
const DEFAULT_BLOCK = MAX_PACKET - 20; // = 120; keep in lockstep with fountain HEADER

// Grain JSON string → an endless droplet source. gzip once, then hand out packets:
//   nextPacket() → a fresh raw droplet (Uint8Array) each call (seeds advance).
// Returns { K, gzBytes, blockSize, packetBytes, nextPacket }. K is the lower bound on
// the packets a receiver needs — it will want ~1.5·K because droplets are rateless.
export async function encodeGrainAudio(jsonStr, { blockSize = DEFAULT_BLOCK } = {}) {
  if (typeof jsonStr !== "string" || jsonStr.length === 0) throw new Error("nothing to encode");
  if (blockSize + 20 > MAX_PACKET) throw new RangeError(`blockSize ${blockSize} exceeds GGwave's ${MAX_PACKET}-byte packet`);
  const gz = await gzip(new TextEncoder().encode(jsonStr));
  const enc = createEncoder(gz, { blockSize });
  return {
    K: enc.K,
    gzBytes: gz.length,
    blockSize: enc.blockSize,
    packetBytes: 20 + enc.blockSize,
    nextPacket() { return enc.next(); },
  };
}

// Collect droplet packets as GGwave decodes them from the microphone, in any order,
// tolerating repeats, dropped bursts, and the occasional unrelated GGwave signal.
// Call push() per received burst; when done is true call result() for the JSON string.
//
// The fountain decoder does the heavy lifting: duplicate seeds are deduped, a stray
// droplet from another grain is rejected as "mismatched stream" without corrupting the
// real one, and a non-KEYflower GGwave burst fails the droplet MAGIC check.
export function createAudioReassembler() {
  const dec = createDecoder();

  return {
    // bytes: the raw payload GGwave handed back (a signed Int8Array from the WASM must
    // be reinterpreted as Uint8Array by the caller first). Returns
    // { ok, have, total, done } or { ok:false, reason } for a non-droplet burst.
    push(bytes) {
      if (!(bytes instanceof Uint8Array)) return { ok: false, reason: "not bytes" };
      const r = dec.push(bytes);
      if (!r.ok) return r;                 // short / wrong-magic / mismatched stream
      return { ok: true, have: r.recovered, total: r.K, done: r.done };
    },
    get total() { return dec.K; },
    get have() { return dec.recovered; },
    get progress() { return dec.progress; },   // [0,1] for a progress bar
    reset() { dec.reset(); },
    async result() {
      const gz = dec.result();             // throws if incomplete / bad CRC
      return new TextDecoder().decode(await gunzip(gz));
    },
  };
}
