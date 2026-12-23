// Hidden bouquets (STEGO-PLAN.md), S2: the browser crypto provider.
//
// The WebCrypto twin of stego.mjs's Node provider: HKDF and HMAC over SHA-384
// (suite v2, CNSA 2.0), info prefixed with the suite domain exactly as
// src/suite.mjs's hkdf() does. test/stego.mjs runs it under Node's WebCrypto
// and checks it reproduces every stego vector in test/kat.mjs.

const utf8 = new TextEncoder();

export function webCryptoStegoProvider({ domain = "keyflower/v2", cryptoImpl = globalThis.crypto } = {}) {
  if (!cryptoImpl?.subtle) throw new Error("this browser has no WebCrypto (crypto.subtle)");
  const { subtle } = cryptoImpl;
  return Object.freeze({
    domain,
    async hkdf(ikm, salt, info, len) {
      const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
      const bits = await subtle.deriveBits({ name: "HKDF", hash: "SHA-384", salt, info: utf8.encode(`${domain}/${info}`) }, key, len * 8);
      return new Uint8Array(bits);
    },
    async hmac(key, data) {
      const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-384" }, false, ["sign"]);
      return new Uint8Array(await subtle.sign("HMAC", k, data));
    },
    randomBytes(n) {
      const out = new Uint8Array(n);
      for (let o = 0; o < n; o += 65536) cryptoImpl.getRandomValues(out.subarray(o, Math.min(n, o + 65536)));
      return out;
    },
  });
}
