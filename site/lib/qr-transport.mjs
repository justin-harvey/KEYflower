// qr-transport.mjs — KEYflower's own animated-QR chunking protocol.
//
// A pollen grain is ~23 KB of JSON, far past a single QR code (~3 KB). So the
// grain is gzipped (native CompressionStream — no dependency), base64'd, and cut
// into a sequence of frames. The sender cycles the frames on screen; the receiver
// collects them by index until it has the whole set, in any order, tolerating
// repeats and dropped frames across cycles. Reassembly is the inverse: concat →
// base64-decode → gunzip → the original JSON.
//
// This file is pure (no DOM, no vendored code) so it round-trips under Node too;
// the canvas rendering (qrcode.mjs) and camera decode (jsQR) live in the page.
//
// Frame wire format (ASCII, QR byte mode):   KF2Q:<seq>:<total>:<base64 chunk>

export const MAGIC = "KF2Q";
const FRAME_RE = /^KF2Q:(\d+):(\d+):([A-Za-z0-9+/=]*)$/;

// --- gzip via the platform's Compression Streams (Node 24 + modern browsers) ---
async function pipeThrough(bytes, transform) {
  const writer = transform.writable.getWriter();
  writer.write(bytes);
  writer.close();
  const reader = transform.readable.getReader();
  const chunks = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  let len = 0;
  for (const c of chunks) len += c.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}
const gzip = (b) => pipeThrough(b, new CompressionStream("gzip"));
const gunzip = (b) => pipeThrough(b, new DecompressionStream("gzip"));

// --- base64 over raw bytes (btoa/atob are latin1; map bytes 1:1) ---
function bytesToB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function b64ToBytes(b64) {
  const s = atob(b64);
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return bytes;
}

// Grain JSON string → { frames: string[], total, gzBytes }.
// chunkChars is the base64 payload per frame; ~800 keeps each QR near version 24
// at ECC-L, which phone cameras read reliably while cycling.
export async function encodeGrain(jsonStr, { chunkChars = 800 } = {}) {
  if (typeof jsonStr !== "string" || jsonStr.length === 0) throw new Error("nothing to encode");
  const gz = await gzip(new TextEncoder().encode(jsonStr));
  const b64 = bytesToB64(gz);
  const total = Math.max(1, Math.ceil(b64.length / chunkChars));
  const frames = [];
  for (let i = 0; i < total; i++) {
    frames.push(`${MAGIC}:${i}:${total}:${b64.slice(i * chunkChars, (i + 1) * chunkChars)}`);
  }
  return { frames, total, gzBytes: gz.length };
}

// Collect frames as they are scanned, in any order, tolerating repeats and the
// frames of an unrelated grain. Call push() per decode; when done is true call
// result() for the reassembled JSON string.
//
// Frames are bucketed by their declared total, so a stray QR from somewhere else
// (even one scanned first) accumulates in its own bucket and never blocks the real
// grain — the first bucket to fill wins. This is the robustness a camera needs: it
// will scan whatever is in frame.
export function createReassembler() {
  const buckets = new Map();           // total → Map<seq, chunk>
  let doneTotal = null;                // the total of the first complete bucket

  const bestHave = () => {
    let have = 0, total = null;
    for (const [t, m] of buckets) if (m.size > have) { have = m.size; total = t; }
    return { have, total };
  };

  return {
    // Returns { ok, have, total, done } or { ok:false, reason } for a non-frame.
    push(text) {
      if (typeof text !== "string") return { ok: false, reason: "not text" };
      const m = text.match(FRAME_RE);
      if (!m) return { ok: false, reason: "not a KEYflower QR frame" };
      const seq = +m[1], tot = +m[2];
      if (tot < 1 || seq >= tot) return { ok: false, reason: "malformed frame" };
      let bucket = buckets.get(tot);
      if (!bucket) buckets.set(tot, (bucket = new Map()));
      bucket.set(seq, m[3]);
      if (bucket.size === tot && doneTotal === null) doneTotal = tot;
      const b = bestHave();
      return { ok: true, have: b.have, total: b.total, done: doneTotal !== null };
    },
    get total() { return doneTotal ?? bestHave().total; },
    get have() { return doneTotal ? doneTotal : bestHave().have; },
    reset() { buckets.clear(); doneTotal = null; },
    async result() {
      if (doneTotal === null) throw new Error("grain is incomplete");
      const bucket = buckets.get(doneTotal);
      let b64 = "";
      for (let i = 0; i < doneTotal; i++) {
        if (!bucket.has(i)) throw new Error(`missing frame ${i}`);
        b64 += bucket.get(i);
      }
      return new TextDecoder().decode(await gunzip(b64ToBytes(b64)));
    },
  };
}
