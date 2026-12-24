// Hidden bouquets (STEGO-PLAN.md), S3: ordinary flower-stall pictures.
//
// D13 says a stall picture must be ordinary in itself, so KEYflower draws
// ordinary stalls in the same size range as hidden ones ("flower market"
// view). An ordinary stall is sampleOrdinary over a byte stream:
//   - from fresh randomness (a new picture every time), or
//   - from a public view tag (the same picture for the same tag, in Node and
//     in the browser): stream = HKDF(tag, salt = empty, stall/v1/view, 8192)
//     under the suite domain, through the same crypto providers the envelope
//     uses (stego.mjs for Node, webcrypto.mjs for the browser).
// Nothing here is secret: a view tag is a public picture of a key, and the
// stall drawn from it carries no message.

import { sampleOrdinary } from "./core.mjs";
import { randomBelowFrom } from "./envelope.mjs";

export const VIEW_LABEL = "stall/v1/view";
export const VIEW_STREAM_BYTES = 8192;

export function tagBytes(tag) {
  if (tag instanceof Uint8Array) return tag;
  const s = String(tag ?? "").trim();
  if (!/^(?:[0-9a-f]{2}){8,64}$/i.test(s)) throw new TypeError("a view tag is 16 to 128 hex characters");
  return Uint8Array.from(s.match(/../g), (h) => parseInt(h, 16));
}

// A one-shot byte source: hands out the precomputed stream once, then refuses
// (never a silent fallback to other randomness).
function streamSource(bytes) {
  let used = false;
  return () => {
    if (used) throw new RangeError("view stream exhausted");
    used = true;
    return bytes;
  };
}

export async function ordinaryFromTag(pack, provider, tag) {
  const ikm = tagBytes(tag);
  if (ikm.length < 8) throw new TypeError("a view tag needs at least 8 bytes");
  const stream = new Uint8Array(await provider.hkdf(ikm, new Uint8Array(0), VIEW_LABEL, VIEW_STREAM_BYTES));
  return sampleOrdinary(pack, randomBelowFrom(streamSource(stream)));
}

export function ordinaryFresh(pack, provider) {
  return sampleOrdinary(pack, randomBelowFrom(provider.randomBytes));
}
