// qr-fountain.mjs — KEYflower's animated-QR transport, re-skinned onto the shared
// rateless fountain core (site/lib/fountain.mjs).
//
// The original indexed path (qr-transport.mjs) cut the gzipped grain into numbered
// frames KF2Q:<seq>:<total>:... — reorder- and repeat-tolerant, but it needs every
// specific index, so a frame a weak camera NEVER catches stalls the whole set. This
// skin instead gzips the grain, feeds the bytes to the fountain encoder, and renders
// an endless stream of DROPLETS. The receiver decodes once it has collected any
// K·(1+ε) of them — no specific frame is required — so permanently-missed frames no
// longer matter, and the exact same engine will carry the WebRTC and GGwave skins.
//
// Each frame is just a magic tag + base64 of one opaque droplet; the droplet's own
// 20-byte header carries K / blockSize / len / crc / seed, so frames need no seq or
// total of their own. gzip + base64 live in wire-codec.mjs (shared with the indexed
// path). Pure (no DOM, no vendored code) so it round-trips under Node too — see
// test/qr-fountain.mjs. Canvas render (qrcode.mjs) + camera decode (jsQR) stay in
// the page, exactly as before.
//
// Frame wire format (ASCII, QR byte mode):   KF2F:<base64 droplet>

import { createEncoder, createDecoder } from "./fountain.mjs";
import { gzip, gunzip, bytesToB64, b64ToBytes } from "./wire-codec.mjs";

export const MAGIC = "KF2F";                       // F = fountain (vs KF2Q indexed)
const FRAME_RE = /^KF2F:([A-Za-z0-9+/=]+)$/;

// blockSize 580 ⇒ droplet 600 B ⇒ ~800 base64 chars/frame, the same QR density
// (≈ version 24 at ECC-L) the indexed path proved readable while cycling.
const DEFAULT_BLOCK = 580;

// Grain JSON string → an endless droplet source. gzip once, then hand out frames:
//   nextFrame() → a fresh "KF2F:<base64>" each call (seeds advance internally).
// Returns { K, gzBytes, blockSize, nextFrame }. K is only the lower bound on the
// frames a receiver needs — it will want ~1.5·K because droplets are rateless.
export async function encodeGrainFountain(jsonStr, { blockSize = DEFAULT_BLOCK } = {}) {
  if (typeof jsonStr !== "string" || jsonStr.length === 0) throw new Error("nothing to encode");
  const gz = await gzip(new TextEncoder().encode(jsonStr));
  const enc = createEncoder(gz, { blockSize });
  return {
    K: enc.K,
    gzBytes: gz.length,
    blockSize: enc.blockSize,
    nextFrame() { return `${MAGIC}:${bytesToB64(enc.next())}`; },
  };
}

// Collect droplet frames as they are scanned, in any order, tolerating repeats,
// drops, and the occasional unrelated QR. Call push() per decode; when done is true
// call result() for the reassembled JSON string.
//
// Robustness mirrors the indexed reassembler, but the fountain decoder does the
// heavy lifting: duplicate seeds are deduped, a stray droplet from another grain is
// rejected as "mismatched stream" without corrupting the real one, and progress
// climbs toward K from whichever droplets happen to land.
export function createFountainReassembler() {
  const dec = createDecoder();

  return {
    // Returns { ok, have, total, done } or { ok:false, reason } for a non-frame.
    push(text) {
      if (typeof text !== "string") return { ok: false, reason: "not text" };
      const m = text.match(FRAME_RE);
      if (!m) return { ok: false, reason: "not a KEYflower fountain frame" };
      let bytes;
      try { bytes = b64ToBytes(m[1]); }
      catch { return { ok: false, reason: "bad base64" }; }
      const r = dec.push(bytes);
      if (!r.ok) return r;                         // short / wrong-magic / mismatched stream
      return { ok: true, have: r.recovered, total: r.K, done: r.done };
    },
    get total() { return dec.K; },
    get have() { return dec.recovered; },
    get progress() { return dec.progress; },       // [0,1] for a progress bar
    reset() { dec.reset(); },
    async result() {
      const gz = dec.result();                     // throws if incomplete / bad CRC
      return new TextDecoder().decode(await gunzip(gz));
    },
  };
}
