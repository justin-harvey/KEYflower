// sdp-qr.mjs — serverless SDP-over-QR signaling codec for WebRTC LAN pollination.
//
// A non-trickle WebRTC SDP offer/answer blob is ~1-4 KB of base64 JSON. After
// native gzip it typically compresses to ~400-800 bytes, fitting cleanly inside a
// single easily scannable QR code (`KF2SDP:<b64>`). If an unusually large
// multi-interface SDP ever exceeds the single-frame budget, this codec falls back
// automatically to the shared fountain QR stream (`KF2F:...`).
//
// Pure: no DOM, no node:crypto, zero runtime dependencies.

import { gzip, gunzip, bytesToB64, b64ToBytes } from "./wire-codec.mjs";
import { encodeGrainFountain, createFountainReassembler } from "./qr-fountain.mjs";

export const SDP_QR_PREFIX = "KF2SDP:";
export const SDP_SINGLE_MAX_B64 = 1400; // comfortably fits QR ~v22 ECC-L

export async function encodeSdpQr(sdpBlob) {
  const clean = String(sdpBlob || "").trim();
  if (!clean) throw new Error("empty WebRTC signal");
  const gz = await gzip(new TextEncoder().encode(clean));
  const b64 = bytesToB64(gz);
  if (b64.length <= SDP_SINGLE_MAX_B64) {
    const frame = `${SDP_QR_PREFIX}${b64}`;
    return {
      mode: "single",
      K: 1,
      gzBytes: gz.length,
      nextFrame: () => frame,
    };
  }
  const f = await encodeGrainFountain(clean);
  return {
    mode: "fountain",
    K: f.K,
    gzBytes: f.gzBytes,
    nextFrame: () => f.nextFrame(),
  };
}

export function createSdpQrDecoder() {
  const fReasm = createFountainReassembler();
  let singlePayload = null;
  let done = false;

  return {
    push(frame) {
      if (typeof frame !== "string") return { ok: false, done };
      const trimmed = frame.trim();
      if (trimmed.startsWith(SDP_QR_PREFIX)) {
        const b64 = trimmed.slice(SDP_QR_PREFIX.length);
        if (!b64) return { ok: false, done };
        singlePayload = b64;
        done = true;
        return { ok: true, mode: "single", have: 1, total: 1, done: true };
      }
      const st = fReasm.push(trimmed);
      if (st.ok && st.done) done = true;
      return { ...st, mode: "fountain" };
    },
    async result() {
      if (!done) throw new Error("SDP QR stream incomplete");
      if (singlePayload !== null) {
        const bytes = b64ToBytes(singlePayload);
        const raw = await gunzip(bytes);
        return new TextDecoder().decode(raw);
      }
      return fReasm.result();
    },
  };
}
