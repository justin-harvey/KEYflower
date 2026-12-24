// KEYflower Hidden bouquets (STEGO-PLAN.md), S2: the Node envelope.
//
// The envelope logic lives in site/lib/stego/envelope.mjs so the browser tool
// runs the same code; this file plugs in the Node crypto provider (through
// src/suite.mjs, so no algorithm is named outside it) and the bouquet rule
// pack. The browser twin is site/lib/stego/webcrypto.mjs; both reproduce the
// stego vectors in test/kat.mjs.
//
//   const keys = await deriveStegoKeys(pairStorageKey, { epoch });
//   const values = await seal(keys, payload, { shape: [7, 7, 5, 7], mode: "social" });
//   const text = PACK.toCompositionString(values, shape);
//   const out = await open(keys, shape, values);
//   const { shape, values } = await hide(keys, payload, { mode: "social" }); // D13: the shape is drawn blind   // { status: "ok", payload } | { status: "nothing" } | { status: "damaged" }

import { suite as getSuite, CURRENT, hkdf, hmac, randomBytes } from "./src/suite.mjs";
import { createEnvelope } from "./site/lib/stego/envelope.mjs";
import { PACK } from "./site/flowers/lib/bouquet-pack.mjs";
import { ordinaryFromTag, ordinaryFresh } from "./site/lib/stego/ordinary.mjs";

export function nodeStegoCrypto(suiteId = CURRENT) {
  const s = getSuite(suiteId);
  if (!s.cnsa2) throw new Error(`Hidden bouquets need a CNSA 2.0 suite (v${suiteId} is not)`);
  return Object.freeze({
    domain: s.domain,
    hkdf: (ikm, salt, info, len) => new Uint8Array(hkdf(s, ikm, salt, info, len)),
    hmac: (key, data) => new Uint8Array(hmac(s, key, data)),
    randomBytes: (n) => new Uint8Array(randomBytes(n)),
  });
}

export const envelope = createEnvelope({ pack: PACK, crypto: nodeStegoCrypto() });
export const { deriveKeys: deriveStegoKeys, seal, hide, open, capacityBytes, layout } = envelope;
export { PACK };

// Ordinary flower-stall pictures (D13, S3): the same picture for the same
// public view tag here and in site/flowers/stall.html#view=<tag>.
export const ordinaryStall = (tag) => (tag == null ? ordinaryFresh(PACK, nodeStegoCrypto()) : ordinaryFromTag(PACK, nodeStegoCrypto(), tag));
