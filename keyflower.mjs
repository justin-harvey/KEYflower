// KEYflower — a "software PUF" keystore that you grow like a flower.
//
//   node keyflower.mjs        # runs the self-test / demonstration below
//
// WHAT THIS IS
// -----------
// A locally-grown, ever-evolving genome used as *symmetric* key material. You
// PLANT a flower, GROW it (like tending a plant); each message pulls a fresh
// per-message key off the flower's current state. Two flowers can POLLINATE
// out-of-band (exchange pollen = migrant genomes) to agree on a shared root and
// then talk.
//
// It reuses the real sim's heritable genome (src/genome.js) as the evolving
// secret, but it does NOT invent a new cipher. The genome is the *key source and
// mixer*; the actual encryption is AES-256-GCM (a vetted authenticated cipher)
// and every key is derived via HKDF. This is the "don't roll your own
// primitive" discipline: novel key management, boring/vetted crypto underneath.
//
// Algorithms come from a versioned SUITE (src/suite.mjs). New flowers use suite
// v2 (CNSA 2.0: SHA-384, HKDF-SHA384, PBKDF2-HMAC-SHA384, AES-256-GCM, ML-DSA-87
// identity). Suite v1 (SHA-256 / scrypt) stays readable for existing flowers and
// its pinned test vectors; `plant({ suite: 1 })` reproduces them.
//
// WHY IT'S POST-QUANTUM (the honest version)
// ------------------------------------------
// NOT because it is "physical" — it's a file; it can be copied. It rests on three
// pillars (see CRYPTO.md §4): (1) keys are 256-bit SYMMETRIC secrets, so Grover's
// only halves the effective length and 256-bit keys keep ~128-bit PQ security;
// (2) key agreement is an OUT-OF-BAND pollen exchange, so there is no interactive
// Diffie-Hellman transcript for a quantum computer to harvest-now-decrypt-later;
// (3) the public-key operations that DO exist are post-quantum lattice primitives,
// not Shor-breakable RSA/ECC — v2 flowers carry an ML-DSA-87 identity that signs
// their pollen (§ below), and the two-party ratchet (ratchet.mjs) establishes keys
// with ML-KEM. The optional ratchet hybrid adds X25519 as a strictly-additive
// classical leg; it never replaces the ML-KEM leg, so the PQ claim stands.
//
// THE TWO DESIGN LESSONS BAKED IN (demonstrated at the bottom)
// ------------------------------------------------------------
//   1. Intricate dynamics are NOT secret. Mutation rate, growth speed, the
//      whole chaotic trajectory are a deterministic function of the seed — an
//      attacker who knows the seed reproduces them exactly. They are the MIXER,
//      worth 0 bits of key. The secret is the ENTROPY TAPS mixed into the root
//      (CSPRNG, pollination, tending timing). Demo #4 proves a seed-replay
//      attacker regrows the genome identically yet still cannot decrypt.
//   2. Raw genome slices LEAK each other (the genome is compressible/structured),
//      so we never slice the raw weights — we slice an HKDF expansion, whose
//      output is indistinguishable from random. Demo #5 shows the raw weights
//      compress (they leak) while the KDF stream does not.

import { makeRng } from "./src/rng.js";
import { randomGenome, mutate, inputSize, N_OUT } from "./src/genome.js";
import { serializeGenome } from "./src/checkpoint.js";
import { World } from "./src/world.js";
import {
  suite as getSuite, CURRENT, randomBytes, digest, hkdf, stretch, seal, open, canonical,
  identityKeypair, signWire, verifyWire, fingerprint,
} from "./src/suite.mjs"; // also asserts the runtime (Node 24+, ML-KEM / ML-DSA)
import { ensureStorage, adoptSharedStorageKey } from "./storage.mjs";
import { getProvider, HwKeyError } from "./src/hwkey.mjs";

// Small genome config — this is the "seed stock". Bump hidden/channels for a
// larger keystore; nothing below changes.
const CFG = {
  channels: 8,
  hidden: 16,
  mutationRate: 0.03,
  metaMutation: 0.08,
  mutationCeil: 0.3,
};

// ---------------------------------------------------------------------------
// crypto helpers (all symmetric: HKDF + SHA-2 + AES-256-GCM, per the suite `s`)
// ---------------------------------------------------------------------------

// HKDF → a Buffer of `len` bytes, domain-separated under the suite's domain.
// One-way: given output you cannot recover ikm, which is what gives the ratchet
// its forward secrecy.
const kdf = (s, ikm, salt, info, len = 32) => hkdf(s, ikm, salt, info, len);

// Expand a key into an arbitrarily long pseudorandom stream (HKDF caps a single
// call at 255 hash blocks, so chain 32-byte blocks with a counter in the info).
function kdfStream(s, key, len) {
  const blocks = [];
  for (let n = 0, got = 0; got < len; n++, got += 32) blocks.push(kdf(s, key, Buffer.from(`${n}`), `stream/${n}`, 32));
  return Buffer.concat(blocks).subarray(0, len);
}

// A canonical digest of the genome's current state — the "mixer" output. This
// is the diffuse fingerprint of the whole evolving network, safe to hash.
function genomeDigest(s, g) {
  return digest(s, Buffer.from(JSON.stringify(serializeGenome(g))));
}

// Which suite a pollen grain belongs to: v1 pollen is a bare serialized genome
// (no `v` field); v2+ pollen is { v, genome, ... }.
export const pollenSuite = (p) => (p && typeof p === "object" && Number.isInteger(p.v) ? p.v : 1);

// The RAW concatenated weight bytes. Structured + compressible ⇒ slices leak
// each other. Used ONLY to demonstrate why we must never key off this directly.
function rawGenomeBytes(g) {
  const parts = [g.Wxh, g.Whh, g.bh, g.Woh, g.bo, g.chemGain];
  return Buffer.concat(parts.map((a) => Buffer.from(a.buffer, a.byteOffset, a.byteLength)));
}

// Rebuild a live genome object from serializeGenome() output. serialize drops
// the derived `input`/`output` sizes, so recompute them — mutate() needs both.
function rehydrateGenome(s) {
  const f = (arr) => Float32Array.from(arr);
  return {
    channels: s.channels, hidden: s.hidden,
    input: inputSize(s.channels), output: N_OUT,
    Wxh: f(s.Wxh), Whh: f(s.Whh), bh: f(s.bh), Woh: f(s.Woh), bo: f(s.bo),
    chemGain: f(s.chemGain),
    writeChannel: s.writeChannel, hue: s.hue, mutationRate: s.mutationRate,
  };
}

// --- leakage analysis (sharper than compression) ---------------------------
// Order-0 Shannon entropy, bits/byte. 8.0 = every byte equally likely (ideal
// keystream); below 8 means some byte values dominate, i.e. structure an
// attacker can exploit.
function shannonBits(buf) {
  const h = new Float64Array(256);
  for (const b of buf) h[b]++;
  let bits = 0;
  for (const c of h) { if (!c) continue; const p = c / buf.length; bits -= p * Math.log2(p); }
  return bits;
}

// Order-1 next-byte predictability: train an argmax predictor P(next|prev) on
// the first half, score it on the second half. This is the slice-leakage test
// made literal — "given bytes I've seen, how well can I guess bytes I haven't?"
// Random chance is 1/256 ≈ 0.39%. A structured object scores far higher.
function nextBytePredictability(buf) {
  const mid = buf.length >> 1;
  const counts = Array.from({ length: 256 }, () => new Uint32Array(256));
  for (let i = 1; i < mid; i++) counts[buf[i - 1]][buf[i]]++;
  const guess = new Uint8Array(256);
  for (let c = 0; c < 256; c++) {
    let best = 0, bestN = -1;
    const row = counts[c];
    for (let n = 0; n < 256; n++) if (row[n] > bestN) { bestN = row[n]; best = n; }
    guess[c] = best;
  }
  let hits = 0, total = 0;
  for (let i = mid + 1; i < buf.length; i++) { total++; if (guess[buf[i - 1]] === buf[i]) hits++; }
  return total ? hits / total : 0;
}

// ---------------------------------------------------------------------------
// the flower
// ---------------------------------------------------------------------------

// Plant a flower. `seed` drives the (non-secret) genome dynamics; `entropy`
// is the SECRET tap folded into the root. If you leak the seed but not the
// entropy, the attacker can replay the flower's whole life and still not decrypt.
export function plant({ label = "flower", seed, entropy, suite = CURRENT } = {}) {
  const s = getSuite(suite);
  seed = (seed ?? (randomBytes(4).readUInt32LE(0))) >>> 0;
  entropy = entropy ?? randomBytes(32);
  const rng = makeRng(seed);
  const genome = randomGenome(rng, CFG);
  const rootKey = kdf(s, Buffer.from(entropy), genomeDigest(s, genome), "root");
  const flower = { suite: s.id, label, seed, rng, genome, rootKey, generation: 0 };
  return ensureIdentity(flower);
}

// IDENTITY (suite v2+): an ML-DSA-87 keypair that signs this flower's pollen and
// ratchet prekeys. It does not feed the root key (the secret is still the
// entropy taps); it lets a peer check that pollen wasn't altered and, by
// comparing fingerprints out-of-band, that it came from who they think.
export function ensureIdentity(flower) {
  const s = getSuite(flower.suite);
  if (s.sig && !flower.identity) flower.identity = identityKeypair(s);
  if (s.cnsa2) ensureStorage(flower); // stable storage key for files (storage.mjs, L2)
  return flower;
}

// MIGRATION v1 → current suite. Keeps the root key, genome and generation, so
// the migrated flower can still open (and `kf reseal`) files it sealed under v1;
// adds an identity key. The root was last derived with the v1 KDF, so after
// resealing, one `grow` re-derives it under v2 with fresh entropy. Pollinated
// pairs must re-pollinate with v2 pollen (each peer migrates first).
export function migrate(flower, toSuite = CURRENT) {
  const from = getSuite(flower.suite), to = getSuite(toSuite);
  if (from.id >= to.id) throw new Error(`flower is already suite v${from.id}`);
  flower.suite = to.id;
  return ensureIdentity(flower);
}

// Short fingerprint of the flower's identity key, for out-of-band comparison.
export function identityFingerprint(flowerOrPollen) {
  const pub = flowerOrPollen?.identity?.pub ?? flowerOrPollen?.identity;
  if (typeof pub !== "string") return null;
  return fingerprint(getSuite(flowerOrPollen.suite ?? flowerOrPollen.v ?? CURRENT), pub);
}

// Public 16-byte visual tag for the flower's current epoch (milestone L5).
// Matches LivingFlower.view() byte-for-byte: HKDF under the dedicated
// "living/epoch/view" label, so showing or sharing it reveals nothing about
// the root key, storage keyring, or any session/message key.
export function viewTag(flower) {
  const s = getSuite(flower.suite);
  const salt = Buffer.alloc(8);
  salt.writeBigUInt64BE(BigInt(flower.generation));
  return hkdf(s, flower.rootKey, salt, "living/epoch/view", 16).toString("hex");
}

// Grow the flower one or more generations. This is the SYMMETRIC RATCHET:
//   - the genome mutates (deterministic diffusion — the mixer)
//   - fresh entropy taps are folded in (the real secret: CSPRNG / a pollen grain /
//     the wall-clock gap since you last tended it, etc.)
//   - the root key advances irreversibly via HKDF (forward secrecy: a snapshot
//     stolen now cannot derive any past root).
export function grow(flower, taps = [], generations = 1) {
  const s = getSuite(flower.suite);
  for (let i = 0; i < generations; i++) {
    flower.genome = mutate(flower.genome, flower.rng, CFG);
    const tap = taps[i] ? Buffer.from(taps[i]) : randomBytes(16);
    flower.rootKey = kdf(
      s,
      Buffer.concat([flower.rootKey, tap]),
      genomeDigest(s, flower.genome),
      `ratchet/${flower.generation + 1}`
    );
    flower.generation++;
  }
  return flower;
}

// The "randomly requested portion each time" — but KDF-expanded, never a raw
// slice. The nonce IS the random request / challenge; different nonce ⇒
// independent-looking key, so key bytes are never reused across messages.
// `suiteId` defaults to the flower's; passing an older one lets a migrated
// flower still open data it sealed before migration (same root, old KDF).
export function messageKey(flower, nonce, suiteId = flower.suite) {
  return kdf(getSuite(suiteId), flower.rootKey, nonce, "msgkey", 32);
}

// Authenticated encryption. nonce defaults to fresh randomness (the request).
export function encrypt(flower, plaintext, nonce = randomBytes(12)) {
  const s = getSuite(flower.suite);
  const { ciphertext, tag } = seal(s, messageKey(flower, nonce), nonce, Buffer.from(plaintext, "utf8"));
  return { suite: s.id, nonce, ciphertext, tag };
}

export function decrypt(flower, { suite, nonce, ciphertext, tag }) {
  const s = getSuite(suite ?? flower.suite);
  const key = messageKey(flower, nonce, s.id);
  return open(s, key, nonce, ciphertext, tag).toString("utf8"); // throws on tamper/wrong key
}

// POLLINATION — out-of-band key agreement, NO Diffie-Hellman (hence post-quantum).
// Each side exports POLLEN (its serialized genome). The two pollen grains are
// exchanged over a trusted/out-of-band channel (QR, in person, the sim's own
// migrant pool). Both sides mix the two pollen digests — sorted, so the result
// is symmetric — into a shared root. An eavesdropper who never held pollen
// cannot compute it. Both grains must be the flower's suite: mixing a v1 grain
// into a v2 flower would silently drop to v1 hashing, so it is refused.
//
// v2 pollen is SIGNED: { v, genome, identity, [prekey], sig } where sig is the
// flower's ML-DSA-87 signature over the canonical body (everything but sig).
// The shared root hashes the body only — ML-DSA signatures are randomized, so
// re-exporting your own pollen gives a new sig but the same body and root.
const POLLEN_PURPOSE = "pollen";

export function pollenBody(p) {
  if (pollenSuite(p) === 1) return p;
  const { sig, ...body } = p;
  return body;
}

const pollenMessage = (s, body) => Buffer.from(`${s.domain}/${POLLEN_PURPOSE}\n${canonical(body)}`, "utf8");

export function pollen(flower, { prekey } = {}) {
  const s = getSuite(flower.suite);
  const genome = serializeGenome(flower.genome);
  if (s.id === 1) return genome; // legacy shape, byte-identical to before
  if (!flower.identity) throw new Error("this flower has no identity key (run kf migrate)");
  const body = { v: s.id, genome, identity: flower.identity.pub, ...(prekey ? { prekey } : {}) };
  return { ...body, sig: signWire(s, flower.identity.priv, pollenMessage(s, body)) };
}

// True when a v2+ grain carries a valid signature by its own identity key.
export function verifyPollen(p) {
  const id = pollenSuite(p);
  if (id === 1) return false; // v1 pollen is unsigned
  const s = getSuite(id);
  const body = pollenBody(p);
  return verifyWire(s, body.identity, pollenMessage(s, body), p.sig);
}

// The symmetric root from two pollen bodies (exported for the test vectors).
export function deriveSharedRoot(suiteId, ownBody, peerBody) {
  const s = getSuite(suiteId);
  const enc = s.id === 1 ? (p) => JSON.stringify(p) : canonical; // v1 bytes stay pinned
  const a = digest(s, Buffer.from(enc(ownBody)));
  const b = digest(s, Buffer.from(enc(peerBody)));
  const [lo, hi] = Buffer.compare(a, b) <= 0 ? [a, b] : [b, a]; // symmetric
  return kdf(s, Buffer.concat([lo, hi]), Buffer.from(`${s.domain}/pair`), "shared-root");
}

// `expectPeerFingerprint` pins the peer's identity: pass the fingerprint they
// read to you out-of-band and a substituted (re-signed) grain is refused.
export function pollinate(flower, ownPollen, peerPollen, { expectPeerFingerprint } = {}) {
  const s = getSuite(flower.suite);
  for (const [who, p] of [["own", ownPollen], ["peer", peerPollen]]) {
    if (pollenSuite(p) !== s.id) {
      throw new Error(`${who} pollen is suite v${pollenSuite(p)} but this flower is suite v${s.id}; both flowers must use the same suite (kf migrate)`);
    }
    if (s.sig && !verifyPollen(p)) throw new Error(`${who} pollen signature is missing or invalid (altered or corrupt pollen)`);
  }
  if (expectPeerFingerprint != null) {
    const norm = (x) => String(x).replace(/\s+/g, "").toLowerCase();
    const got = identityFingerprint(peerPollen);
    if (!got || norm(got) !== norm(expectPeerFingerprint)) {
      throw new Error(`peer identity fingerprint is ${got ?? "missing"}, expected ${expectPeerFingerprint}`);
    }
  }
  flower.rootKey = deriveSharedRoot(s.id, pollenBody(ownPollen), pollenBody(peerPollen));
  if (s.cnsa2) adoptSharedStorageKey(flower, flower.rootKey); // files now open on both flowers (L2)
  return flower.rootKey;
}

// ---------------------------------------------------------------------------
// growing the flower from the REAL simulation (the garden)
// ---------------------------------------------------------------------------
// The sim's chaotic observables (dominant-lineage share, evolved mutation rate,
// birth/death churn = growth speed, body size, season) are a vivid MIXER —
// but remember Lesson 1: they are a deterministic function of the sim's seed,
// so by themselves they are reproducible, not secret. The SECRET is the
// `pollen`: a genome arriving from another party's dish over the migrant pool,
// which a seed-replay attacker does not have. gardenTap mixes both: the sim state
// diffuses, the pollen supplies the unguessable entropy.
function gardenTap(s, world, ticks, pollenGrain = null) {
  for (let i = 0; i < ticks; i++) world.step();
  if (pollenGrain) world.injectMigrant(pollenGrain); // external DNA enters the dish
  const m = world.metrics();
  const observ = digest(s, Buffer.from(JSON.stringify(m)));            // reproducible mixer
  const secret = pollenGrain ? digest(s, Buffer.from(JSON.stringify(pollenGrain))) : randomBytes(32); // the tap
  return Buffer.concat([observ, secret]);
}

// Grow a flower in a running World (its garden). Each generation steps the sim,
// folds the resulting tap into the ratchet, and evolves the flower.
export function growFromSim(flower, world, { generations = 1, ticksPer = 10, pollen = [] } = {}) {
  const s = getSuite(flower.suite);
  for (let i = 0; i < generations; i++) {
    grow(flower, [gardenTap(s, world, ticksPer, pollen[i] ?? null)], 1);
  }
  return flower;
}

// ---------------------------------------------------------------------------
// pressing & reviving  (the one thing a ratcheting flower genuinely needs)
// ---------------------------------------------------------------------------
// A forward-secret ratchet means a lost flower = lost data, forever. Recovery
// requires escrowing enough state to regrow the CURRENT flower. HONEST TRADE-OFF:
// this pressed flower contains the live root key, so whoever holds it AND the
// passphrase can decrypt everything from the pressing point onward — it trades a
// slice of forward secrecy for recoverability. Protect the pressing at least as
// well as the flower. Like the rest of the scheme it is symmetric, so it stays
// post-quantum.
//
// Two on-disk formats, chosen by the flower's suite:
//   v1: base64( salt16 | nonce12 | tag16 | ct )                 — scrypt, legacy
//   v2: "kf2:" + base64( u16 hlen | header | salt32 | nonce12 | tag16 | ct )
//       header = JSON { suite, kdf: { kind:"pbkdf2", hash, iterations } }, and
//       the u16+header bytes are AES-GCM AAD, so the work factor can't be
//       quietly lowered by editing the file. v1 base64 never contains ":", so
//       the prefix is unambiguous.
const V2_PREFIX = "kf2:";
const MAX_ITERATIONS = 20_000_000; // refuse absurd work factors (DoS guard)

function flowerPayload(flower) {
  return {
    v: flower.suite, label: flower.label, seed: flower.seed, generation: flower.generation,
    genome: serializeGenome(flower.genome), rootKey: flower.rootKey.toString("hex"),
    ...(flower.identity ? { identity: flower.identity } : {}),
    ...(flower.storage ? { storage: flower.storage } : {}),
  };
}

function revive(p, suiteId) {
  return {
    suite: suiteId, label: p.label, seed: p.seed, generation: p.generation,
    rng: makeRng(p.seed), // resets the mutation stream; future growth re-diverges, which is fine
    genome: rehydrateGenome(p.genome), rootKey: Buffer.from(p.rootKey, "hex"),
    ...(p.identity ? { identity: p.identity } : {}),
    ...(p.storage ? { storage: p.storage } : {}),
  };
}

// Hardware-binding (L4) helpers. A bound flower wraps its sensitive keys
// (`storage`, `identity.priv`, `rootKey`) under a 256-bit hardware-held KEK
// inside the passphrase-wrapped v2 payload. The outer passphrase envelope stays
// identical, and `hw` metadata binds the inner blob to this flower's identity
// and provider handle via AEAD AAD.
function hwBindingAad(p, providerId, handle) {
  return Buffer.from(
    `keyflower/v${p.v}/hw\n` + canonical({
      v: p.v,
      label: p.label,
      seed: p.seed,
      generation: p.generation,
      pub: p.identity?.pub ?? null,
      provider: providerId,
      handle,
    }),
    "utf8",
  );
}

function checkProviderAvailable(prov, action) {
  const res = typeof prov.probe === "function" ? prov.probe() : { ok: !!prov.available() };
  if (!res.ok) {
    const why = res.reason || `hardware provider "${prov.id}" is not available on this machine`;
    throw new HwKeyError("HW_UNAVAILABLE", `${action}: ${why}`);
  }
}

export function isHardwareBound(flower) {
  return !!(flower?.hw && typeof flower.hw.provider === "string" && flower.hw.handle);
}

export function bindFlower(flower, { provider, rebind = false } = {}) {
  const s = getSuite(flower.suite);
  if (!s.cnsa2) throw new Error(`hardware binding requires a CNSA 2.0 flower (this one is suite v${s.id}; kf migrate first)`);
  if (isHardwareBound(flower) && !rebind) {
    throw new Error(`this flower is already hardware-bound to "${flower.hw.provider}" (unbind first)`);
  }
  const prov = getProvider(provider);
  checkProviderAvailable(prov, "cannot bind flower to hardware");
  const handle = prov.createKek();
  flower.hw = { provider: prov.id, handle };
  return { provider: prov.id, hardwareBound: !!prov.hardwareBound, handle };
}

export function unbindFlower(flower, { provider = null, destroy = true } = {}) {
  if (!isHardwareBound(flower)) throw new Error("this flower is not hardware-bound");
  const prev = flower.hw;
  if (destroy) {
    try {
      const prov = getProvider(provider ?? prev.provider);
      prov.destroy(prev.handle);
    } catch { /* best-effort cleanup */ }
  }
  delete flower.hw;
  return prev;
}

export function backup(flower, passphrase, { hw = true, hwProvider = null } = {}) {
  const s = getSuite(flower.suite);
  if (s.id === 1) {
    if (isHardwareBound(flower)) throw new Error("suite v1 flowers cannot be hardware-bound (kf migrate first)");
    const payload = Buffer.from(JSON.stringify(flowerPayload(flower)), "utf8");
    const nonce = randomBytes(12);
    const salt = randomBytes(16);
    const { ciphertext, tag } = seal(s, stretch(s, passphrase, salt), nonce, payload);
    return Buffer.concat([salt, nonce, tag, ciphertext]).toString("base64");
  }
  const p = flowerPayload(flower);
  if (hw !== false && isHardwareBound(flower)) {
    const prov = getProvider(hwProvider ?? flower.hw.provider);
    if (prov.id !== flower.hw.provider) {
      throw new HwKeyError(
        "HW_WRONG_DEVICE",
        `flower is hardware-bound to "${flower.hw.provider}", cannot wrap with "${prov.id}"`,
      );
    }
    checkProviderAvailable(prov, "cannot save hardware-bound flower");
    const secrets = {
      rootKey: p.rootKey,
      ...(p.identity?.priv ? { identityPriv: p.identity.priv } : {}),
      ...(p.storage ? { storage: p.storage } : {}),
    };
    delete p.rootKey;
    delete p.storage;
    if (p.identity) p.identity = { pub: p.identity.pub };
    const aad = hwBindingAad(p, flower.hw.provider, flower.hw.handle);
    const secretBytes = Buffer.from(JSON.stringify(secrets), "utf8");
    let hwBlob;
    try {
      hwBlob = prov.wrap(flower.hw.handle, secretBytes, aad);
    } finally {
      secretBytes.fill(0);
    }
    p.hw = { provider: flower.hw.provider, handle: flower.hw.handle, blob: hwBlob };
  }
  const payload = Buffer.from(JSON.stringify(p), "utf8");
  const nonce = randomBytes(12);
  const header = Buffer.from(JSON.stringify({ suite: s.id, kdf: s.stretch }), "utf8");
  const hlen = Buffer.alloc(2); hlen.writeUInt16BE(header.length, 0);
  const aad = Buffer.concat([hlen, header]);
  const salt = randomBytes(32);
  const { ciphertext, tag } = seal(s, stretch(s, passphrase, salt), nonce, payload, aad);
  return V2_PREFIX + Buffer.concat([aad, salt, nonce, tag, ciphertext]).toString("base64");
}

// Which suite a pressed blob uses, without the passphrase.
export const blobSuite = (blob) => (blob.trim().startsWith(V2_PREFIX) ? 2 : 1);

export function restore(blob, passphrase, { hwProvider = null } = {}) {
  blob = blob.trim();
  if (!blob.startsWith(V2_PREFIX)) {
    const s = getSuite(1);
    const buf = Buffer.from(blob, "base64");
    const salt = buf.subarray(0, 16), nonce = buf.subarray(16, 28);
    const tag = buf.subarray(28, 44), ct = buf.subarray(44);
    const p = JSON.parse(open(s, stretch(s, passphrase, salt), nonce, ct, tag).toString("utf8")); // throws on wrong passphrase
    return revive(p, 1);
  }
  const buf = Buffer.from(blob.slice(V2_PREFIX.length), "base64");
  const hlen = buf.readUInt16BE(0);
  const aad = buf.subarray(0, 2 + hlen);
  const header = JSON.parse(buf.subarray(2, 2 + hlen).toString("utf8"));
  const s = getSuite(header.suite);
  if (!s.cnsa2) throw new Error(`a kf2 backup cannot claim suite v${s.id}`);
  const kdfParams = header.kdf ?? {};
  // The header may tune the work factor, never the algorithm: anything other
  // than this suite's KDF + hash is refused before the passphrase is touched.
  if (kdfParams.kind !== s.stretch.kind || kdfParams.hash !== s.stretch.hash) throw new Error("backup header names an unexpected passphrase KDF");
  if (!(kdfParams.iterations <= MAX_ITERATIONS)) throw new Error("backup header work factor out of range");
  let q = 2 + hlen;
  const salt = buf.subarray(q, q + 32); q += 32;
  const nonce = buf.subarray(q, q + 12); q += 12;
  const tag = buf.subarray(q, q + 16); q += 16;
  const ct = buf.subarray(q);
  const p = JSON.parse(open(s, stretch(s, passphrase, salt, kdfParams), nonce, ct, tag, aad).toString("utf8"));
  if (p.v !== s.id) throw new Error("backup payload suite does not match its header");
  if (p.hw != null) {
    if (!p.hw || typeof p.hw !== "object" || typeof p.hw.provider !== "string" || !p.hw.handle || !p.hw.blob) {
      throw new HwKeyError("HW_TAMPERED", "hardware-bound flower metadata is malformed");
    }
    const prov = getProvider(hwProvider ?? p.hw.provider);
    if (prov.id !== p.hw.provider) {
      throw new HwKeyError(
        "HW_WRONG_DEVICE",
        `cannot unlock hardware-bound flower: bound to "${p.hw.provider}", not "${prov.id}"`,
      );
    }
    checkProviderAvailable(prov, "cannot unlock hardware-bound flower");
    const hwAad = hwBindingAad(p, p.hw.provider, p.hw.handle);
    const secretBuf = prov.unwrap(p.hw.handle, p.hw.blob, hwAad);
    let secrets;
    try {
      secrets = JSON.parse(secretBuf.toString("utf8"));
    } catch (err) {
      throw new HwKeyError("HW_TAMPERED", "hardware-bound payload did not decode to valid JSON", { cause: err });
    } finally {
      secretBuf.fill(0);
    }
    if (typeof secrets.rootKey === "string") p.rootKey = secrets.rootKey;
    if (typeof p.rootKey !== "string") {
      throw new HwKeyError("HW_TAMPERED", "hardware-bound payload is missing rootKey");
    }
    if (secrets.identityPriv) {
      p.identity = { ...(p.identity ?? {}), priv: secrets.identityPriv };
    }
    if (secrets.storage) {
      p.storage = secrets.storage;
    }
    const revived = revive(p, s.id);
    revived.hw = { provider: p.hw.provider, handle: p.hw.handle };
    return revived;
  }
  return revive(p, s.id);
}

// ---------------------------------------------------------------------------
// self-test / demonstration
// ---------------------------------------------------------------------------

async function demo() {
  const ok = (c, m) => console.log(`  ${c ? "✓" : "✗"} ${m}`) || (!c && process.exitCode === undefined ? (process.exitCode = 1) : 0);
  const tries = (fn) => { try { return fn(); } catch { return null; } };

  console.log("KEYflower — demonstration\n");

  // 1. Basic round-trip.
  console.log("1. Plant a flower and round-trip a message");
  const flower = plant({ label: "marigold" });
  grow(flower, [], 25); // 25 generations of growth
  const msg = "the gull flies at dawn";
  const env = encrypt(flower, msg);
  ok(decrypt(flower, env) === msg, `encrypt → decrypt recovers plaintext (gen ${flower.generation})`);

  // 2. Tamper detection (the GCM MAC).
  console.log("\n2. Authentication (tamper is rejected, not silently decrypted)");
  const bad = { ...env, ciphertext: Buffer.from(env.ciphertext) };
  bad.ciphertext[0] ^= 1;
  ok(tries(() => decrypt(flower, bad)) === null, "flipped ciphertext bit → decrypt throws");

  // 3. Forward secrecy — the ratchet is one-way.
  console.log("\n3. Forward secrecy (growing past a message destroys its key)");
  const snapshot = encrypt(flower, "old secret");
  const beforeRoot = Buffer.from(flower.rootKey);
  grow(flower, [], 5);
  ok(!flower.rootKey.equals(beforeRoot), "root key advanced after growing");
  ok(tries(() => decrypt(flower, snapshot)) === null,
     "a snapshot of the flower taken NOW cannot decrypt the older message");

  // 4. LESSON 1 — dynamics are not secret; only the entropy taps are.
  console.log("\n4. Seed-replay attacker: reproduces the genome, still cannot decrypt");
  const victim = plant({ label: "victim", seed: 0xC0FFEE, entropy: randomBytes(32) });
  grow(victim, [], 40);
  const stolen = encrypt(victim, "wire-tapped ciphertext");
  // Attacker knows the SEED (the non-secret dynamics) but not the entropy taps.
  const attacker = plant({ label: "attacker", seed: 0xC0FFEE, entropy: randomBytes(32) });
  grow(attacker, [], 40);
  const sameGenome = JSON.stringify(serializeGenome(victim.genome)) === JSON.stringify(serializeGenome(attacker.genome));
  ok(sameGenome, "attacker reproduced the victim's genome EXACTLY from the seed");
  ok(tries(() => decrypt(attacker, stolen)) === null,
     "...yet cannot decrypt — the secret is the entropy taps, not the dynamics");

  // 5. LESSON 2 — raw genome slices LEAK each other; KDF slices don't. The test
  //    is literal: entropy per byte, and "given seen bytes, guess unseen bytes".
  console.log("\n5. Why we slice a KDF, not the raw weights (next-byte leakage)");
  // Build a realistically-sized sample: a lineage of a larger genome evolving,
  // concatenated — exactly what an attacker would harvest across many sessions.
  const bigRng = makeRng(0xBADC0DE);
  let bg = randomGenome(bigRng, { channels: 16, hidden: 64, mutationRate: 0.03 });
  const chunks = [];
  for (let i = 0; i < 60; i++) { chunks.push(rawGenomeBytes(bg)); bg = mutate(bg, bigRng, CFG); }
  const raw = Buffer.concat(chunks);
  const stream = kdfStream(getSuite(victim.suite), victim.rootKey, raw.length);
  const chance = 1 / 256;
  const rawBits = shannonBits(raw), kdfBits = shannonBits(stream);
  const rawPred = nextBytePredictability(raw), kdfPred = nextBytePredictability(stream);
  console.log(`     raw genome : ${rawBits.toFixed(2)} bits/byte, next-byte guessable ${(rawPred * 100).toFixed(1)}% (chance ${(chance * 100).toFixed(2)}%)`);
  console.log(`     KDF stream : ${kdfBits.toFixed(2)} bits/byte, next-byte guessable ${(kdfPred * 100).toFixed(1)}%`);
  ok(rawPred > chance * 5, `raw genome next-byte guessable ${(rawPred / chance).toFixed(0)}× above chance → slicing it leaks`);
  ok(kdfBits > 7.95 && kdfPred < chance * 3, "KDF stream ≈ full entropy, unpredictable → safe to slice");

  // 6. Pollination — out-of-band agreement, post-quantum (no public-key step).
  console.log("\n6. Pollinating two flowers (out-of-band pollen exchange, no DH)");
  const alice = plant({ label: "alice" });
  const bob = plant({ label: "bob" });
  grow(alice, [], 10); grow(bob, [], 10);
  const ap = pollen(alice), bp = pollen(bob);
  pollinate(alice, ap, bp);
  pollinate(bob, bp, ap); // same inputs, symmetric mix ⇒ same shared root
  ok(alice.rootKey.equals(bob.rootKey), "Alice and Bob derive the SAME shared root");
  const toBob = encrypt(alice, "see you at the dock");
  ok(decrypt(bob, toBob) === "see you at the dock", "Alice → Bob message decrypts");
  const eve = plant({ label: "eve" });
  grow(eve, [], 10);
  ok(tries(() => decrypt(eve, toBob)) === null, "Eve (never held pollen) cannot decrypt");

  // 7. Growing from the REAL simulation, with pollination as the secret tap.
  console.log("\n7. Grown in the real garden (pollination = the secret tap)");
  const dish = new World({ seed: 0xD15, initPop: 120, maxPop: 400 });
  const otherIsland = new World({ seed: 0xA110, initPop: 120, maxPop: 400 }); // "someone else's dish"
  for (let i = 0; i < 40; i++) otherIsland.step();
  const grain = serializeGenome([...otherIsland.particles].sort((a, b) => b.energy - a.energy)[0].genome);
  const gardenFlower = plant({ label: "garden", seed: 0xD15 });
  growFromSim(gardenFlower, dish, { generations: 8, ticksPer: 15, pollen: [null, null, grain] });
  const gardenMsg = encrypt(gardenFlower, "fed by the dish");
  ok(decrypt(gardenFlower, gardenMsg) === "fed by the dish", `round-trips after ${gardenFlower.generation} garden-grown generations`);
  // A seed-replay attacker regrows the dish identically but never saw the pollen.
  const dishAttacker = plant({ label: "replay", seed: 0xD15 });
  const replayDish = new World({ seed: 0xD15, initPop: 120, maxPop: 400 });
  growFromSim(dishAttacker, replayDish, { generations: 8, ticksPer: 15 }); // no pollen
  ok(tries(() => decrypt(dishAttacker, gardenMsg)) === null,
     "replaying the garden without the pollen cannot decrypt (pollination carried the secret)");

  // 8. Pressing & reviving — survive a lost device.
  console.log("\n8. Pressing & reviving (and wrong-passphrase rejection)");
  const owner = plant({ label: "press-me" });
  grow(owner, [], 30);
  const sealed = encrypt(owner, "survives device loss");
  const blob = backup(owner, "correct horse battery staple");
  const revived = restore(blob, "correct horse battery staple");
  ok(revived.generation === owner.generation && revived.rootKey.equals(owner.rootKey),
     "revived flower matches the original (generation + root key)");
  ok(decrypt(revived, sealed) === "survives device loss", "revived flower decrypts the pre-pressing message");
  ok(tries(() => restore(blob, "wrong passphrase")) === null, "wrong passphrase is rejected (not silently wrong)");

  // 9. Signed pollen (suite v2): ML-DSA-87 identity, tamper + substitution caught.
  console.log("\n9. Signed pollen (ML-DSA-87 identity; altered or swapped pollen is refused)");
  const ann = plant({ label: "ann" }), ben = plant({ label: "ben" }), mal = plant({ label: "mallory" });
  const annP = pollen(ann), benP = pollen(ben);
  ok(verifyPollen(annP) && Buffer.from(annP.sig, "base64").length === 4627, "pollen carries a valid ML-DSA-87 signature (4,627 bytes)");
  const altered = { ...benP, genome: { ...benP.genome, hue: benP.genome.hue + 1 } };
  ok(tries(() => pollinate(plant(), annP, altered)) === null, "pollen altered after signing is refused");
  const benFp = identityFingerprint(ben);
  const swapped = pollen(mal); // Mallory hands over her own validly-signed pollen
  ok(tries(() => pollinate(ann, annP, swapped, { expectPeerFingerprint: benFp })) === null,
     "a substituted (validly signed) grain is refused when the peer's fingerprint is pinned");
  const r1 = pollinate(ann, pollen(ann), benP, { expectPeerFingerprint: benFp });
  const r2 = pollinate(ben, pollen(ben), annP, { expectPeerFingerprint: identityFingerprint(ann) });
  ok(r1.equals(r2), "re-exported (re-signed) pollen still yields the same shared root");

  // 10. Hardware binding (L4, mock provider): double-locked at rest.
  console.log("\n10. Hardware binding (L4: storage, identity.priv & rootKey wrapped by device KEK)");
  const { createMockProvider } = await import("./src/hwkey.mjs");
  const devA = createMockProvider();
  const devB = createMockProvider();
  const hwFlower = plant({ label: "hw-bound" });
  const origRoot = Buffer.from(hwFlower.rootKey);
  const origStorageKey = hwFlower.storage.keys[0].key;
  const origIdentityPriv = hwFlower.identity.priv;
  bindFlower(hwFlower, { provider: devA });
  ok(isHardwareBound(hwFlower) && hwFlower.hw.provider === "mock", "flower is marked hardware-bound");
  const hwPass = "hardware binding test passphrase";
  const hwBlob = backup(hwFlower, hwPass, { hwProvider: devA });

  // Strip ONLY the outer passphrase layer to confirm no secret leaks in the outer payload.
  const rawBuf = Buffer.from(hwBlob.slice(V2_PREFIX.length), "base64");
  const hlen = rawBuf.readUInt16BE(0);
  const outerAad = rawBuf.subarray(0, 2 + hlen);
  const outerHdr = JSON.parse(rawBuf.subarray(2, 2 + hlen).toString("utf8"));
  const s2 = getSuite(outerHdr.suite);
  let oq = 2 + hlen;
  const oSalt = rawBuf.subarray(oq, oq + 32); oq += 32;
  const oNonce = rawBuf.subarray(oq, oq + 12); oq += 12;
  const oTag = rawBuf.subarray(oq, oq + 16); oq += 16;
  const outerPayload = JSON.parse(open(s2, stretch(s2, hwPass, oSalt, outerHdr.kdf), oNonce, rawBuf.subarray(oq), oTag, outerAad).toString("utf8"));
  ok(outerPayload.storage === undefined && outerPayload.identity?.priv === undefined && outerPayload.rootKey === undefined && !!outerPayload.hw?.blob,
    "outer passphrase payload contains no plaintext storage, identity.priv, or rootKey");

  const openedOnA = restore(hwBlob, hwPass, { hwProvider: devA });
  ok(openedOnA.rootKey.equals(origRoot) && openedOnA.storage.keys[0].key === origStorageKey && openedOnA.identity.priv === origIdentityPriv && isHardwareBound(openedOnA),
    "restores cleanly on the bound device with matching root, storage keyring, and identity");

  let errB = null;
  try { restore(hwBlob, hwPass, { hwProvider: devB }); } catch (e) { errB = e; }
  ok(errB instanceof HwKeyError && errB.code === "HW_WRONG_DEVICE",
    "copied flower + passphrase fails on another device with HwKeyError (not wrong passphrase)");

  // Tamper the inner hw.blob and re-seal the outer layer so only the inner MAC fails.
  const tamperedOuter = {
    ...outerPayload,
    hw: { ...outerPayload.hw, blob: { ...outerPayload.hw.blob, ct: Buffer.from("forged").toString("base64") } },
  };
  const tNonce = randomBytes(12);
  const tSeal = seal(s2, stretch(s2, hwPass, oSalt, outerHdr.kdf), tNonce, Buffer.from(JSON.stringify(tamperedOuter), "utf8"), outerAad);
  const tBlob = V2_PREFIX + Buffer.concat([outerAad, oSalt, tNonce, tSeal.tag, tSeal.ciphertext]).toString("base64");
  let errTamper = null;
  try { restore(tBlob, hwPass, { hwProvider: devA }); } catch (e) { errTamper = e; }
  ok(errTamper instanceof HwKeyError && errTamper.code === "HW_TAMPERED",
    "tampered inner hardware blob fails with HwKeyError (HW_TAMPERED)");

  // Offline recovery copy (hw: false) opens anywhere with the passphrase alone.
  const recoveryBlob = backup(openedOnA, hwPass, { hw: false });
  const recovered = restore(recoveryBlob, hwPass);
  ok(!isHardwareBound(recovered) && recovered.rootKey.equals(origRoot) && recovered.storage.keys[0].key === origStorageKey,
    "explicit recovery copy (hw: false) restores without hardware");

  // Unbind returns the flower to passphrase-only.
  unbindFlower(openedOnA, { provider: devA });
  ok(!isHardwareBound(openedOnA), "unbindFlower clears hardware binding");
  const unboundRestored = restore(backup(openedOnA, hwPass), hwPass);
  ok(!isHardwareBound(unboundRestored) && unboundRestored.rootKey.equals(origRoot),
    "unbound flower re-saves and restores without hardware");

  console.log(`\nDone.${process.exitCode ? " (some checks FAILED)" : " all checks passed."}`);
}

// Run the demo only when invoked directly, not when imported.
if (import.meta.url === `file://${process.argv[1]}`) await demo();
