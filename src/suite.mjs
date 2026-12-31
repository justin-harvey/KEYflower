// KEYflower crypto suites — the ONE place algorithm choices live.
//
// Every other module asks this one for a suite by id and calls the primitives
// below; none of them names an algorithm or imports a primitive from node:crypto
// (test/run.mjs enforces that). Changing algorithms is therefore a new suite id,
// not a hunt through the codebase: that is the "crypto agility" NSA's Dec 2026
// post-quantum guidance asks for.
//
//   v1 — the original scheme (HKDF-SHA256, SHA-256, scrypt, ML-KEM-768, no
//        signatures). Kept so existing flowers, files and the pinned v1 test
//        vectors keep working. Read/migrate only for new work.
//   v2 — CNSA 2.0 algorithms only: AES-256-GCM, SHA-384 (digests + HKDF),
//        PBKDF2-HMAC-SHA384 (NIST SP 800-132) for passphrases, ML-KEM-1024
//        (FIPS 203) and ML-DSA-87 (FIPS 204).
//
// Node's crypto is imported as a namespace (not named imports) so that an old
// Node without `encapsulate` etc. still LOADS this module and reaches the
// readable assertRuntime() error instead of a link-time SyntaxError.

import * as nc from "node:crypto";
import { assertRuntime } from "./runtime.mjs";

assertRuntime();

// PBKDF2 work factor for new v2 blobs. Stored inside each blob, so raising it
// later never breaks existing flowers. ~0.3 s per unlock on a 2026 laptop core.
export const PBKDF2_ITERATIONS = 600_000;

export const SUITES = Object.freeze({
  1: Object.freeze({
    id: 1, label: "v1 (legacy, not CNSA 2.0)", cnsa2: false,
    domain: "keyflower/v1", ratchetDomain: "keyflower/ratchet/v1",
    hash: "sha256", aead: "aes-256-gcm", kem: "ml-kem-768", sig: null,
    stretch: Object.freeze({ kind: "scrypt", N: 1 << 15, r: 8, p: 1 }),
  }),
  2: Object.freeze({
    id: 2, label: "v2 (CNSA 2.0)", cnsa2: true,
    domain: "keyflower/v2", ratchetDomain: "keyflower/ratchet/v2",
    hash: "sha384", aead: "aes-256-gcm", kem: "ml-kem-1024", sig: "ml-dsa-87",
    stretch: Object.freeze({ kind: "pbkdf2", hash: "sha384", iterations: PBKDF2_ITERATIONS }),
  }),
});

export const CURRENT = 2;

// Hardware-binding (L4) TPM 2.0 storage parent profiles, ordered by preference.
// Every profile requires 256-bit AES symmetric wrapping (`aes256cfb`) so sealed
// KEK blobs match suite v2's 256-bit symmetric bar. Note: for local TPM2_Create
// / TPM2_Load / TPM2_Unseal, child private blobs are encrypted with a symmetric
// key derived from the parent's internal seedValue (AES-256-CFB + HMAC), not
// with the parent's asymmetric key. Keeping these names here preserves the
// single-file algorithm-agility invariant.
export const TPM_PARENT_PROFILES = Object.freeze([
  Object.freeze({ hash: "sha384", spec: "ecc384:aes256cfb", cnsa2Hash: true }),
  Object.freeze({ hash: "sha384", spec: "rsa2048:aes256cfb", cnsa2Hash: true }),
  Object.freeze({ hash: "sha384", spec: "ecc256:aes256cfb", cnsa2Hash: true }),
  Object.freeze({ hash: "sha256", spec: "ecc256:aes256cfb", cnsa2Hash: false }),
  Object.freeze({ hash: "sha256", spec: "rsa2048:aes256cfb", cnsa2Hash: false }),
]);

// CNSA-ONLY POLICY: when on, non-CNSA suites (v1) are refused everywhere — no
// reading, writing or pollinating v1 data. It is on automatically in FIPS mode
// (v1's scrypt is not FIPS-approved, so the module would refuse it anyway, less
// clearly), and can be forced with KEYFLOWER_REQUIRE_CNSA2=1 for deployments
// that must not touch legacy crypto even on a non-FIPS build.
export const fipsEnabled = () => nc.getFips() === 1;
export const cnsaOnly = () => fipsEnabled() || process.env.KEYFLOWER_REQUIRE_CNSA2 === "1";

// Look up a suite. `undefined` deliberately means "legacy data with no suite
// marker" = v1 — it exists for PARSING stored/received data whose version byte is
// absent (a v1 file, v1 pollen, a v1 ratchet header). For anything NEW, pass the
// suite id explicitly (`CURRENT` for new material): never rely on the default,
// or new data silently lands on v1 (and is then refused in CNSA-only / FIPS mode).
export function suite(id = 1) {
  const s = SUITES[id];
  if (!s) throw new Error(`unknown KEYflower suite v${id} (this build knows v1, v2)`);
  if (!s.cnsa2 && cnsaOnly()) {
    const why = fipsEnabled() ? "FIPS mode" : "KEYFLOWER_REQUIRE_CNSA2=1";
    throw new Error(`suite v${id} is refused in CNSA-only mode (${why}): it uses non-CNSA algorithms. Run kf migrate where that policy is off first.`);
  }
  return s;
}

// --- randomness ---------------------------------------------------------------
export const randomBytes = nc.randomBytes;

// --- hashing & key derivation ---------------------------------------------------

export function digest(s, buf) {
  return nc.createHash(s.hash).update(buf).digest();
}

// Streaming hash handle for large/piped payloads (keeps node:crypto isolated here).
export function createHasher(s) {
  return nc.createHash(s.hash);
}

// HKDF with domain separation: info = `${domain}/${info}`. One-way: given the
// output you cannot recover ikm, which is what gives every ratchet its forward
// secrecy. Output length is independent of the hash (32 bytes for AES-256 keys).
export function hkdf(s, ikm, salt, info, len = 32, domain = s.domain) {
  return Buffer.from(nc.hkdfSync(s.hash, ikm, salt, Buffer.from(`${domain}/${info}`), len));
}

// HMAC over the suite hash (HMAC-SHA384 in v2). Used by Hidden bouquets
// (stego.mjs) for its SIV-style 32-bit check value; every other MAC in
// KEYflower comes from the AEAD tag.
export function hmac(s, key, data) {
  return nc.createHmac(s.hash, key).update(data).digest();
}

// Passphrase → 32-byte wrapping key. `params` lets a stored blob carry its own
// work factor (v2) instead of trusting today's default.
export function stretch(s, passphrase, salt, params = s.stretch) {
  if (params.kind === "scrypt") {
    return nc.scryptSync(passphrase, salt, 32, { N: params.N, r: params.r, p: params.p, maxmem: 128 * 1024 * 1024 });
  }
  if (params.kind === "pbkdf2") {
    if (!Number.isInteger(params.iterations) || params.iterations < 100_000) throw new Error("PBKDF2 iteration count too low");
    return nc.pbkdf2Sync(passphrase, salt, params.iterations, 32, params.hash);
  }
  throw new Error(`unknown passphrase KDF ${params.kind}`);
}

// --- authenticated encryption ---------------------------------------------------

function assertNonce(nonce) {
  if (!(Buffer.isBuffer(nonce) || nonce instanceof Uint8Array) || nonce.byteLength !== 12) {
    throw new TypeError("AEAD nonce must be a 12-byte Buffer or Uint8Array");
  }
}

export function seal(s, key, nonce, plaintext, aad = null) {
  assertNonce(nonce);
  const c = nc.createCipheriv(s.aead, key, nonce);
  if (aad) c.setAAD(aad);
  const ciphertext = Buffer.concat([c.update(plaintext), c.final()]);
  return { ciphertext, tag: c.getAuthTag() };
}

// Throws on any tamper / wrong key — never returns wrong plaintext.
export function open(s, key, nonce, ciphertext, tag, aad = null) {
  assertNonce(nonce);
  const d = nc.createDecipheriv(s.aead, key, nonce);
  if (aad) d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ciphertext), d.final()]);
}

// --- public-key wire format (SPKI / PKCS#8 DER, base64) ---------------------------

export const pubToWire = (k) => k.export({ type: "spki", format: "der" }).toString("base64");
export const pubFromWire = (b64) => nc.createPublicKey({ key: Buffer.from(b64, "base64"), format: "der", type: "spki" });
export const privToWire = (k) => k.export({ type: "pkcs8", format: "der" }).toString("base64");
export const privFromWire = (b64) => nc.createPrivateKey({ key: Buffer.from(b64, "base64"), format: "der", type: "pkcs8" });

// The algorithm a wire public key actually is ("ml-kem-1024", "ml-dsa-87"...), so
// a v2 peer can't be handed a smaller v1 key.
export const keyAlgorithm = (k) => k.asymmetricKeyType;

// --- KEM (ML-KEM) ---------------------------------------------------------------

export const kemKeypair = (s) => nc.generateKeyPairSync(s.kem);

export function kemEncapsulate(s, peerPubWire) {
  const pub = pubFromWire(peerPubWire);
  if (keyAlgorithm(pub) !== s.kem) throw new Error(`peer KEM key is ${keyAlgorithm(pub)}, suite v${s.id} requires ${s.kem}`);
  return nc.encapsulate(pub); // { sharedKey, ciphertext }
}

export const kemDecapsulate = (privateKey, ciphertext) => nc.decapsulate(privateKey, ciphertext);

// --- hybrid classical leg (X25519) ----------------------------------------------
//
// OPTIONAL defense-in-depth for the ratchet's root step: an X25519 ECDH secret
// folded in ALONGSIDE the ML-KEM secret (concatenated into the root HKDF, never
// XORed). The root then stays secret unless BOTH the lattice KEM and X25519 are
// broken — security is the max of the two legs. It does NOT weaken the post-
// quantum claim, because the ML-KEM leg is still there and still carries the
// whole burden on its own; the classical leg only adds a second lock.
//
// X25519 is NOT a CNSA 2.0 algorithm (CNSA wants PQ-only), so this is the one
// classical primitive in the codebase. It lives here like every other algorithm
// name, and a hybrid session is strictly opt-in (`kf chat start --hybrid`); the
// default stays pure CNSA 2.0. Key material travels as the same SPKI/PKCS#8 wire
// the KEM and signature keys use. The 32-byte ECDH secret comes from
// crypto.diffieHellman over two X25519 KeyObjects.
export const HYBRID_DH = "x25519";

export const dhKeypair = () => nc.generateKeyPairSync(HYBRID_DH);

export function dhDerive(privateKey, peerPubWire) {
  const pub = pubFromWire(peerPubWire);
  if (keyAlgorithm(pub) !== HYBRID_DH) throw new Error(`peer hybrid key is ${keyAlgorithm(pub)}, hybrid requires ${HYBRID_DH}`);
  return nc.diffieHellman({ privateKey, publicKey: pub });
}

// --- signatures (ML-DSA) --------------------------------------------------------

function needSig(s) {
  if (!s.sig) throw new Error(`suite v${s.id} has no signature algorithm`);
}

export function sigKeypair(s) { needSig(s); return nc.generateKeyPairSync(s.sig); }

export function sign(s, privateKey, message) {
  needSig(s);
  if (keyAlgorithm(privateKey) !== s.sig) throw new Error(`signing key is ${keyAlgorithm(privateKey)}, suite v${s.id} requires ${s.sig}`);
  return nc.sign(null, message, privateKey); // ML-DSA hashes internally
}

export function verify(s, publicKey, message, signature) {
  needSig(s);
  if (keyAlgorithm(publicKey) !== s.sig) return false;
  try { return nc.verify(null, message, publicKey, signature); } catch { return false; }
}

// Identity keys travel as wire strings ({ pub: SPKI b64, priv: PKCS#8 b64 }) so
// they serialize into pressed flowers and pollen as plain JSON.
export function identityKeypair(s) {
  const { publicKey, privateKey } = sigKeypair(s);
  return { pub: pubToWire(publicKey), priv: privToWire(privateKey) };
}

export const signWire = (s, privWire, message) => sign(s, privFromWire(privWire), message).toString("base64");

export function verifyWire(s, pubWire, message, sigB64) {
  if (typeof pubWire !== "string" || typeof sigB64 !== "string") return false;
  let pub;
  try { pub = pubFromWire(pubWire); } catch { return false; }
  return verify(s, pub, message, Buffer.from(sigB64, "base64"));
}

// A short, human-comparable fingerprint of a public key: SHA-384 of the SPKI
// DER, first 16 bytes, as 8 groups of 4 hex digits. Compare it out-of-band.
export function fingerprint(s, pubWire) {
  const h = digest(s, Buffer.from(pubWire, "base64")).subarray(0, 16).toString("hex");
  return h.match(/.{4}/g).join(" ");
}

// --- EVM interop (ERC-3643 agent gateway, agent/erc3643.mjs) --------------------
//
// Keccak-256 is NOT a KEYflower security primitive and is NOT a CNSA 2.0
// algorithm. It exists only so KEYflower can compute the exact identifiers an
// EVM chain computes (EIP-712 type hashes, domain separators, intent digests and
// the on-chain `pqAttestation` commitment). Nothing KEYflower encrypts, derives
// or signs for its own protocols ever depends on it: the post-quantum leg of an
// agent intent is still an ML-DSA-87 signature over SHA-384-era suite bytes.
// It is the original Keccak padding (Ethereum), not FIPS 202 SHA3-256.
export const EVM_HASH = "keccak-256";

export function keccak256(buf) {
  try {
    return nc.createHash(EVM_HASH).update(buf).digest();
  } catch (err) {
    throw new Error(`EVM interop needs ${EVM_HASH} from OpenSSL 3.2+ (unavailable here, e.g. under a FIPS-only provider): ${err.message}`);
  }
}

// --- Stripe webhook interop (Card Rail C3, agent/card-auth.mjs) ---------------
//
// HMAC-SHA256 is Stripe's webhook signature scheme (`Stripe-Signature: t=…,
// v1=…`, the MAC of `${t}.${rawBody}` keyed with the endpoint secret as is,
// `whsec_` prefix included). Like keccak above, it is NOT a KEYflower security
// primitive: it only checks that a webhook really came from Stripe. Nothing
// KEYflower encrypts, derives or signs depends on it; the card intent is still
// an ML-DSA-87 document. FIPS-approved, so it also runs under a FIPS provider.
export const STRIPE_WEBHOOK_MAC = "sha256";

export function stripeWebhookMac(secret, payload) {
  return nc.createHmac(STRIPE_WEBHOOK_MAC, secret).update(payload).digest();
}

// Constant-time equality for two byte strings (false, not a throw, when the
// lengths differ: a length is not a secret here).
export function bytesEqual(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) return false;
  return nc.timingSafeEqual(a, b);
}

// Deterministic JSON for anything that gets hashed or signed (sorted keys), so
// signer and verifier always see identical bytes. Because the output drives
// ML-DSA signatures and shared-root derivation, it must be well-defined and
// INJECTIVE: a value that JSON cannot faithfully round-trip (undefined, a
// non-finite number, a bigint, or a non-plain object such as a Buffer / typed
// array / Date / class instance) would either emit invalid JSON (`"k":undefined`)
// or collide (a Buffer as `{"0":..}`), so it is refused outright rather than
// silently signed. For every value JSON can represent, the bytes are identical to
// the previous implementation, so existing signatures and KAT vectors still hold.
export function canonical(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const t = typeof value;
  if (t === "string" || t === "boolean") return JSON.stringify(value);
  if (t === "number") {
    if (!Number.isFinite(value)) throw new TypeError("canonical(): non-finite numbers are not representable");
    return JSON.stringify(value);
  }
  if (t === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new TypeError(`canonical(): only plain objects are representable, got ${value.constructor?.name ?? "a non-plain object"}`);
    }
    return `{${Object.keys(value).sort().map((k) => {
      if (value[k] === undefined) throw new TypeError(`canonical(): property ${JSON.stringify(k)} is undefined (not representable)`);
      return `${JSON.stringify(k)}:${canonical(value[k])}`;
    }).join(",")}}`;
  }
  throw new TypeError(`canonical(): a value of type ${t} is not representable`);
}
