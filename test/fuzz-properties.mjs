// KEYflower — deterministic fuzz & property test suite (Audit Prep).
//
// Zero dependencies, deterministic seeded PRNG (reproducible via FUZZ_SEED),
// CNSA-only compatible (`KEYFLOWER_REQUIRE_CNSA2=1` safe).
//
// Run directly:  npm run test:fuzz
// Crank it up:   FUZZ_SEED=42 FUZZ_ITERS=200 node test/fuzz-properties.mjs

import {
  suite as getSuite, CURRENT, canonical, seal, open, kemKeypair, pubToWire,
} from "../src/suite.mjs";
import { plant, backup, restore, pollen } from "../keyflower.mjs";
import {
  responderPrekey, prekeyBundle, initInitiator, initResponder,
  ratchetEncrypt, ratchetDecrypt,
} from "../ratchet.mjs";
import {
  serializeSession, deserializeSession,
  sealSession, openSession, sealPrekey, openPrekey, sealEdge, openEdge,
} from "../session.mjs";
import {
  parseWireFrame, createCheckpointContext, sealCheckpoint, openCheckpoint,
} from "../src/tunnel-session.mjs";
import { parseEnvelopeLine } from "../tunnel/reliable-frame.mjs";
import { padPlaintext, unpadPlaintext, validatePadBucket } from "../tunnel/padding.mjs";
import {
  ID_CARD_MAX_BYTES, DETACHED_SIG_MAX_BYTES, ID_CHALLENGE_MAX_BYTES,
  ID_PROOF_MAX_BYTES, ID_REVOKE_MAX_BYTES, ID_ROTATE_MAX_BYTES,
  TRUST_STORE_MAX_BYTES, CRL_MAX_BYTES, FORBIDDEN_SECRET_KEYS,
  exportIdentityCard, verifyIdentityCard,
  signArtifact, verifyArtifact,
  createChallenge, parseChallenge, proveChallenge, verifyChallengeProof,
  createChallengeVerifier,
  createRevocationCert, verifyRevocationCert,
  createRotationCert, verifyRotationCert,
  createTrustStore, parseTrustStore, serializeTrustStore, trustPeer,
  createCrl, parseCrl, serializeCrl, importRevocation,
} from "../identity.mjs";
import { createEncoder, createDecoder, HEADER as FOUNTAIN_HEADER } from "../site/lib/fountain.mjs";

const SEED = Number.parseInt(process.env.FUZZ_SEED ?? "20261206", 10) >>> 0;
const ITERS = Math.max(10, Number.parseInt(process.env.FUZZ_ITERS ?? "40", 10) || 40);

// Deterministic mulberry32 PRNG so every fuzz run is 100% reproducible.
function makePrng(seed) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (lo, hi) => lo + Math.floor(next() * (hi - lo + 1));
  const pick = (arr) => arr[int(0, arr.length - 1)];
  const bytes = (n) => {
    const b = Buffer.allocUnsafe(n);
    for (let i = 0; i < n; i++) b[i] = int(0, 255);
    return b;
  };
  const ascii = (n) => {
    const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:/ ";
    let s = "";
    for (let i = 0; i < n; i++) s += alphabet[int(0, alphabet.length - 1)];
    return s;
  };
  const unicode = (n) => {
    const pool = ["a", "Z", "0", " ", "\n", "\t", "\"", "\\", ":", "{", "}", "🌼", "é", "中", "🔑", "\u0000"];
    let s = "";
    for (let i = 0; i < n; i++) s += pick(pool);
    return s;
  };
  const shuffle = (arr) => {
    const out = arr.slice();
    for (let i = out.length - 1; i > 0; i--) {
      const j = int(0, i);
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out;
  };
  return { next, int, pick, bytes, ascii, unicode, shuffle };
}

const rng = makePrng(SEED);
const s2 = getSuite(CURRENT);

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
function mustThrow(fn) {
  try {
    fn();
    return false;
  } catch {
    return true;
  }
}
function flipRandomBit(buf) {
  const copy = Buffer.from(buf);
  if (copy.length === 0) return Buffer.from([0x01]);
  const idx = rng.int(0, copy.length - 1);
  copy[idx] ^= (1 << rng.int(0, 7));
  return copy;
}
function flipB64Byte(b64) {
  const raw = Buffer.from(b64, "base64");
  if (raw.length === 0) return Buffer.from([1]).toString("base64");
  return flipRandomBit(raw).toString("base64");
}
function genJsonValue(depth = 0) {
  if (depth >= 3) {
    const kind = rng.int(0, 4);
    if (kind === 0) return null;
    if (kind === 1) return rng.int(0, 1) === 1;
    if (kind === 2) return rng.int(-100000, 100000);
    if (kind === 3) return Math.round((rng.next() * 2000 - 1000) * 1000) / 1000;
    return rng.unicode(rng.int(0, 16));
  }
  const kind = rng.int(0, 6);
  if (kind <= 4) return genJsonValue(3);
  if (kind === 5) {
    const len = rng.int(0, 5);
    return Array.from({ length: len }, () => genJsonValue(depth + 1));
  }
  const keys = Array.from({ length: rng.int(0, 6) }, (_, i) => `k_${i}_${rng.ascii(rng.int(1, 5))}`);
  const obj = {};
  for (const k of keys) obj[k] = genJsonValue(depth + 1);
  return obj;
}
function permuteKeysDeep(val) {
  if (Array.isArray(val)) return val.map(permuteKeysDeep);
  if (val && typeof val === "object") {
    const out = {};
    for (const k of rng.shuffle(Object.keys(val))) out[k] = permuteKeysDeep(val[k]);
    return out;
  }
  return val;
}

console.log(`KEYflower fuzz & property suite (seed=${SEED}, iters=${ITERS})`);

// ---------------------------------------------------------------------------
// 1. canonical() injectivity, key-order invariance & non-JSON rejection
// ---------------------------------------------------------------------------
console.log("\n1. canonical() injectivity, idempotency & rejection");
{
  let invariantOk = true;
  for (let i = 0; i < ITERS * 3; i++) {
    const v = genJsonValue(0);
    const p = permuteKeysDeep(v);
    const c1 = canonical(v);
    const c2 = canonical(p);
    const reparsed = JSON.parse(c1);
    const c3 = canonical(reparsed);
    if (c1 !== c2 || c1 !== c3) { invariantOk = false; break; }
  }
  check(invariantOk, `${ITERS * 3} randomized JSON trees are key-order invariant & round-trip idempotent`);

  class CustomBox { constructor(x) { this.x = x; } }
  const badValues = [
    undefined,
    { a: undefined },
    [1, undefined],
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    { nested: { bad: Number.NaN } },
    123n,
    Symbol("s"),
    () => {},
    Buffer.from("abc"),
    new Uint8Array([1, 2, 3]),
    new Date(),
    new Map([["a", 1]]),
    new Set([1, 2]),
    /abc/,
    new CustomBox(42),
  ];
  let allRejected = true;
  for (const bad of badValues) {
    if (!mustThrow(() => canonical(bad))) { allRejected = false; break; }
  }
  check(allRejected, `all ${badValues.length} non-JSON-injective types are rejected by canonical()`);
}

// ---------------------------------------------------------------------------
// 2. AEAD seal()/open() tamper & nonce-length invariants
// ---------------------------------------------------------------------------
console.log("\n2. AEAD seal()/open() tamper & nonce guards");
{
  let roundTripOk = true;
  let tamperRejected = true;
  for (let i = 0; i < ITERS; i++) {
    const key = rng.bytes(32);
    const nonce = rng.bytes(12);
    const pt = rng.bytes(rng.int(0, 2048));
    const aad = rng.int(0, 1) === 1 ? rng.bytes(rng.int(1, 128)) : null;
    const { ciphertext, tag } = seal(s2, key, nonce, pt, aad);
    const opened = open(s2, key, nonce, ciphertext, tag, aad);
    if (!opened.equals(pt)) { roundTripOk = false; break; }

    if (ciphertext.length > 0 && !mustThrow(() => open(s2, key, nonce, flipRandomBit(ciphertext), tag, aad))) {
      tamperRejected = false; break;
    }
    if (!mustThrow(() => open(s2, key, nonce, ciphertext, flipRandomBit(tag), aad))) {
      tamperRejected = false; break;
    }
    if (!mustThrow(() => open(s2, key, flipRandomBit(nonce), ciphertext, tag, aad))) {
      tamperRejected = false; break;
    }
    if (!mustThrow(() => open(s2, flipRandomBit(key), nonce, ciphertext, tag, aad))) {
      tamperRejected = false; break;
    }
    const badAad = aad ? flipRandomBit(aad) : Buffer.from("extra");
    if (!mustThrow(() => open(s2, key, nonce, ciphertext, tag, badAad))) {
      tamperRejected = false; break;
    }
  }
  check(roundTripOk, `${ITERS} randomized AEAD seal/open round-trips exact`);
  check(tamperRejected, `${ITERS} randomized ciphertext/tag/nonce/key/AAD bit-flips rejected`);

  const key = rng.bytes(32);
  const badNonces = [
    Buffer.alloc(0), Buffer.alloc(1), Buffer.alloc(8), Buffer.alloc(11),
    Buffer.alloc(13), Buffer.alloc(16), Buffer.alloc(32),
    "123456789012", null, undefined, 12, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
  ];
  let nonceGuardsOk = true;
  for (const n of badNonces) {
    if (!mustThrow(() => seal(s2, key, n, Buffer.from("hi")))) nonceGuardsOk = false;
    if (!mustThrow(() => open(s2, key, n, Buffer.from("hi"), Buffer.alloc(16)))) nonceGuardsOk = false;
  }
  check(nonceGuardsOk, `all ${badNonces.length} invalid nonce shapes rejected by seal() and open()`);
}

// ---------------------------------------------------------------------------
// 3. Fixed-bucket padding properties & corruption fuzzing
// ---------------------------------------------------------------------------
console.log("\n3. Fixed-bucket padding round-trip & corruption fuzzing");
{
  const buckets = [64, 128, 256, 512, 1024, 4096, 65536];
  let padOk = true;
  let corruptRejected = true;
  for (let i = 0; i < ITERS * 2; i++) {
    const bucket = rng.pick(buckets);
    const prefixTrick = i % 5 === 0 ? "kf2pad:1:00000003:abc" : "";
    const text = prefixTrick + rng.unicode(rng.int(0, 600));
    const padded = padPlaintext(text, bucket);
    const paddedBytes = Buffer.byteLength(padded, "utf8");
    if (paddedBytes < bucket || paddedBytes % bucket !== 0) { padOk = false; break; }
    const unpadded = unpadPlaintext(padded, { required: true, bucketSize: bucket });
    if (unpadded !== text) { padOk = false; break; }

    // Corrupt a trailing padding byte if one exists
    const raw = Buffer.from(padded, "utf8");
    const declaredEnd = 18 + Buffer.byteLength(text, "utf8");
    if (declaredEnd < raw.length) {
      const mut = Buffer.from(raw);
      mut[rng.int(declaredEnd, raw.length - 1)] = 0x31; // '1' instead of '0'
      if (!mustThrow(() => unpadPlaintext(mut.toString("utf8"), { required: true, bucketSize: bucket }))) {
        corruptRejected = false; break;
      }
    }
    // Truncate by 1 byte
    if (!mustThrow(() => unpadPlaintext(raw.subarray(0, raw.length - 1).toString("utf8"), { required: true, bucketSize: bucket }))) {
      corruptRejected = false; break;
    }
  }
  check(padOk, `${ITERS * 2} randomized Unicode/prefix-trick fixed-bucket round-trips exact & aligned`);
  check(corruptRejected, `trailing-pad mutations and truncations always rejected`);

  const badBuckets = [-1, 1, 63, 65537, 128.5, Number.NaN, "256"];
  check(badBuckets.every((b) => mustThrow(() => validatePadBucket(b))), "invalid bucket sizes rejected");
  const malformedPadded = [
    "kf2pad:1:short",
    "kf2pad:1:ZZZZZZZZ:hello",
    "kf2pad:1:000000ff:tiny",
    "kf2pad:1:00000004!test0000",
    "unpadded-when-required",
  ];
  check(
    malformedPadded.every((s) => mustThrow(() => unpadPlaintext(s, { required: true, bucketSize: 64 }))),
    "malformed padded headers and unpadded payloads rejected when required",
  );
}

// ---------------------------------------------------------------------------
// 4. Wire-frame & reliable-envelope parser bounds & fuzzing
// ---------------------------------------------------------------------------
console.log("\n4. Wire-frame & reliable-envelope parser bounds & fuzzing");
{
  const limit = 256;
  const overStr = " ".repeat(limit + 1);
  const overBuf = Buffer.alloc(limit + 1, 0x20);
  check(mustThrow(() => parseWireFrame(overStr, limit)), "parseWireFrame rejects string > maxFrameBytes pre-parse");
  check(mustThrow(() => parseWireFrame(overBuf, limit)), "parseWireFrame rejects Buffer > maxFrameBytes pre-parse");
  check(mustThrow(() => parseEnvelopeLine(overStr, limit)), "parseEnvelopeLine rejects string > maxFrameBytes pre-parse");
  check(mustThrow(() => parseEnvelopeLine(overBuf, limit)), "parseEnvelopeLine rejects Buffer > maxFrameBytes pre-parse");

  const badFrames = [
    "", "   ", "null", "[]", "123", "\"str\"", "{bad json",
    JSON.stringify({}),
    JSON.stringify({ header: null, ciphertext: "a", tag: "b" }),
    JSON.stringify({ header: { pub: "", n: 0, pn: 0 }, ciphertext: "a", tag: "b" }),
    JSON.stringify({ header: { pub: "x", n: -1, pn: 0 }, ciphertext: "a", tag: "b" }),
    JSON.stringify({ header: { pub: "x", n: 0, pn: -1 }, ciphertext: "a", tag: "b" }),
    JSON.stringify({ header: { pub: "x", n: 1.5, pn: 0 }, ciphertext: "a", tag: "b" }),
    JSON.stringify({ header: { pub: "x", n: "0", pn: 0 }, ciphertext: "a", tag: "b" }),
    JSON.stringify({ header: { pub: "x", n: 0, pn: 0 }, ciphertext: 123, tag: "b" }),
    JSON.stringify({ header: { pub: "x", n: 0, pn: 0 }, ciphertext: "a" }),
  ];
  check(badFrames.every((f) => mustThrow(() => parseWireFrame(f))), `parseWireFrame rejects all ${badFrames.length} malformed frames`);

  const badEnvelopes = [
    "", "[]", "{", JSON.stringify({ v: 2, type: "ack", epoch: 0, ack: 0 }),
    JSON.stringify({ v: 1, type: "ack", epoch: -1, ack: 0 }),
    JSON.stringify({ v: 1, type: "ack", epoch: 0, ack: -1 }),
    JSON.stringify({ v: 1, type: "msg", epoch: 0, seq: 0, ack: 0, frame: {} }),
    JSON.stringify({ v: 1, type: "msg", epoch: 0, seq: 1, ack: 0, frame: { header: { pub: "p", n: -1, pn: 0 }, ciphertext: "a", tag: "b" } }),
    JSON.stringify({ v: 1, type: "rekey", phase: "request", epoch: 0, challenge: "x", hybrid: false, identity: "i", sig: "s" }),
    JSON.stringify({ v: 1, type: "rekey", phase: "request", epoch: 1, challenge: "", hybrid: false, identity: "i", sig: "s" }),
    JSON.stringify({ v: 1, type: "rekey", phase: "request", epoch: 1, challenge: "x", hybrid: "no", identity: "i", sig: "s" }),
    JSON.stringify({ v: 1, type: "rekey", phase: "offer", epoch: 1, salt: "", challenge: null, hybrid: false, bundle: {}, identity: "i", sig: "s" }),
    JSON.stringify({ v: 1, type: "rekey", phase: "bogus", epoch: 1 }),
    JSON.stringify({ v: 1, type: "unknown", epoch: 0 }),
  ];
  check(badEnvelopes.every((e) => mustThrow(() => parseEnvelopeLine(e))), `parseEnvelopeLine rejects all ${badEnvelopes.length} malformed envelopes`);

  let randomFuzzOk = true;
  for (let i = 0; i < ITERS * 3; i++) {
    const junk = rng.bytes(rng.int(1, 200));
    if (!mustThrow(() => parseWireFrame(junk))) { randomFuzzOk = false; break; }
    if (!mustThrow(() => parseEnvelopeLine(junk))) { randomFuzzOk = false; break; }
  }
  check(randomFuzzOk, `${ITERS * 3} random binary fuzz inputs rejected cleanly by wire & envelope parsers`);
}

// ---------------------------------------------------------------------------
// 5. Double-ratchet randomized turns, reordering, replay & tamper fuzzing
// ---------------------------------------------------------------------------
console.log("\n5. Double-ratchet randomized turns, reordering, replay & tamper");
{
  const alice = plant({ label: "fuzz-alice", seed: 101 });
  const bob = plant({ label: "fuzz-bob", seed: 202 });
  const sharedRoot = rng.bytes(32);

  for (const hybrid of [false, true]) {
    const modeLabel = hybrid ? "hybrid X25519+ML-KEM" : "pure ML-KEM-1024";
    const bobPre = responderPrekey(CURRENT, { hybrid });
    const bundle = prekeyBundle(bob.identity, bobPre, CURRENT, { hybrid });
    const aSt = initInitiator(sharedRoot, bundle, { suite: CURRENT, peerIdentity: bob.identity.pub });
    const bSt = initResponder(sharedRoot, bobPre, { suite: CURRENT, hybrid });

    let turnsOk = true;
    let replayRejected = true;
    let tamperRejected = true;

    let sender = aSt, receiver = bSt;
    for (let turn = 0; turn < 6; turn++) {
      const count = rng.int(1, 5);
      const sent = [];
      for (let m = 0; m < count; m++) {
        const payload = `turn=${turn}:msg=${m}:${rng.unicode(rng.int(0, 64))}`;
        const wire = ratchetEncrypt(sender, payload);
        sent.push({ payload, wire });
      }
      // Deliver in shuffled order to stress skipped-key cache across turns
      for (const item of rng.shuffle(sent)) {
        const plain = ratchetDecrypt(receiver, item.wire).toString("utf8");
        if (plain !== item.payload) { turnsOk = false; break; }
        // Replay must fail
        if (!mustThrow(() => ratchetDecrypt(receiver, item.wire))) {
          replayRejected = false; break;
        }
      }
      // Test tamper mutations on isolated session clones so raw ratchetDecrypt
      // pre-AEAD state advances (handled by TunnelSessionActor rollback in M1)
      // don't desync the live chain.
      const probe = ratchetEncrypt(sender, "tamper-target");
      const snap = serializeSession(receiver);
      const mutations = [
        { ...probe, ciphertext: flipB64Byte(probe.ciphertext) },
        { ...probe, tag: flipB64Byte(probe.tag) },
        { ...probe, header: { ...probe.header, n: probe.header.n + 1 } },
        { ...probe, header: { ...probe.header, pn: probe.header.pn + 1 } },
        { ...probe, header: { ...probe.header, pub: flipB64Byte(probe.header.pub) } },
        { ...probe, header: { ...probe.header, ct: flipB64Byte(probe.header.ct) } },
        ...(hybrid ? [{ ...probe, header: { ...probe.header, dh: flipB64Byte(probe.header.dh) } }] : []),
        // Pre-AEAD MAX_SKIP overflow attempt
        { ...probe, header: { ...probe.header, n: probe.header.n + 5000 } },
      ];
      for (const mut of mutations) {
        const clone = deserializeSession(snap);
        if (!mustThrow(() => ratchetDecrypt(clone, mut))) { tamperRejected = false; break; }
      }
      // Still cleanly decrypt the untampered probe so chains stay synced
      if (ratchetDecrypt(receiver, probe).toString("utf8") !== "tamper-target") { turnsOk = false; break; }
      if (!turnsOk || !replayRejected || !tamperRejected) break;
      [sender, receiver] = [receiver, sender];
    }

    check(turnsOk, `(${modeLabel}) 6 randomized shuffled turns decrypt exact`);
    check(replayRejected, `(${modeLabel}) replayed messages always rejected`);
    check(tamperRejected, `(${modeLabel}) header/ct/tag/dh bit-flips & MAX_SKIP probes rejected`);
  }

  // Plaintext type guard & skipped-key forged-packet non-eviction guard
  const bobPre = responderPrekey(CURRENT);
  const aSt = initInitiator(sharedRoot, prekeyBundle(bob.identity, bobPre, CURRENT), { suite: CURRENT });
  const bSt = initResponder(sharedRoot, bobPre, { suite: CURRENT });
  const badPlaintexts = [123, null, undefined, {}, [], true];
  check(badPlaintexts.every((p) => mustThrow(() => ratchetEncrypt(aSt, p))), "ratchetEncrypt rejects non-string/Buffer/Uint8Array plaintexts");

  const m0 = ratchetEncrypt(aSt, "late-msg-0");
  const m1 = ratchetEncrypt(aSt, "early-msg-1");
  const m2 = ratchetEncrypt(aSt, "next-msg-2");
  check(ratchetDecrypt(bSt, m1).toString("utf8") === "early-msg-1", "out-of-order m1 caches skipped m0");
  // Forged packet targeting buffered skipped m0 must NOT evict m0's key
  const forgedM0 = { ...m0, ciphertext: flipB64Byte(m0.ciphertext) };
  check(mustThrow(() => ratchetDecrypt(bSt, forgedM0)), "forged packet targeting skipped m0 is rejected");
  check(ratchetDecrypt(bSt, m0).toString("utf8") === "late-msg-0", "legitimate late m0 still decrypts after forged probe");
  // Replaying m1 (n < Nr) must fail without consuming m2's key
  check(mustThrow(() => ratchetDecrypt(bSt, m1)), "stale replay of m1 is rejected without advancing chain");
  check(ratchetDecrypt(bSt, m2).toString("utf8") === "next-msg-2", "subsequent legitimate m2 still decrypts after stale replay");
}

// ---------------------------------------------------------------------------
// 6. Container envelopes: kf2:, kf2sess:, kf2pre:, kf2edge:, kf2ckpt:
// ---------------------------------------------------------------------------
console.log("\n6. Container envelope tamper, truncation & cross-prefix fuzzing");
{
  const f = plant({ label: "env-fuzz", seed: 303 });
  const passPhrase = "fuzz-passphrase-123";
  const flowerBlob = backup(f, passPhrase);

  // Tamper random positions inside kf2: base64 payload
  const rawFlower = Buffer.from(flowerBlob.slice("kf2:".length), "base64");
  let flowerTamperOk = true;
  for (let i = 0; i < 12; i++) {
    const mut = "kf2:" + flipRandomBit(rawFlower).toString("base64");
    if (!mustThrow(() => restore(mut, passPhrase))) { flowerTamperOk = false; break; }
  }
  check(flowerTamperOk, "kf2: flower backup rejects 12 randomized single-bit mutations");

  // Tamper KDF header bounds (iterations < 100k, > MAX_ITERATIONS, wrong kind/hash)
  const badHeaders = [
    { suite: 2, kdf: { kind: "scrypt", N: 32768, r: 8, p: 1 } },
    { suite: 2, kdf: { kind: "pbkdf2", hash: "sha256", iterations: 600_000 } },
    { suite: 2, kdf: { kind: "pbkdf2", hash: "sha384", iterations: 1000 } },
    { suite: 2, kdf: { kind: "pbkdf2", hash: "sha384", iterations: 50_000_000 } },
    { suite: 2, kdf: { kind: "pbkdf2", hash: "sha384", iterations: "600000" } },
    { suite: 1, kdf: { kind: "pbkdf2", hash: "sha384", iterations: 600_000 } },
  ];
  const tail = rawFlower.subarray(2 + rawFlower.readUInt16BE(0));
  let kdfHeaderChecksOk = true;
  for (const h of badHeaders) {
    const hb = Buffer.from(JSON.stringify(h), "utf8");
    const hl = Buffer.alloc(2); hl.writeUInt16BE(hb.length, 0);
    const forged = "kf2:" + Buffer.concat([hl, hb, tail]).toString("base64");
    if (!mustThrow(() => restore(forged, passPhrase))) { kdfHeaderChecksOk = false; break; }
  }
  check(kdfHeaderChecksOk, "kf2: rejects altered KDF kind/hash, low/excessive iterations, and suite v1 header claims");

  // Session, prekey, edge, checkpoint cross-prefix & bit-flip rejection
  const pre = responderPrekey(CURRENT);
  const bundle = prekeyBundle(f.identity, pre, CURRENT);
  const sess = initResponder(rng.bytes(32), pre, { suite: CURRENT });
  const sessBlob = sealSession(sess, passPhrase);
  const preBlob = sealPrekey(pre, { suite: CURRENT, bundle }, passPhrase);
  const edgeBlob = sealEdge({
    suite: CURRENT, mode: "endpoint", edgeId: "a--b", plot: "a", peer: "b",
    sharedRoot: rng.bytes(32), ownPrekey: pre, peerBundle: bundle, peerIdentity: f.identity.pub,
  }, passPhrase);
  const ckptCtx = createCheckpointContext(CURRENT, passPhrase);
  const ckptBlob = sealCheckpoint(ckptCtx, sess, { unacked: [] });

  check(
    mustThrow(() => openPrekey(sessBlob, passPhrase))
    && mustThrow(() => openEdge(sessBlob, passPhrase))
    && mustThrow(() => openCheckpoint(sessBlob, passPhrase))
    && mustThrow(() => openSession(preBlob, passPhrase))
    && mustThrow(() => openSession(edgeBlob, passPhrase))
    && mustThrow(() => openSession(ckptBlob, passPhrase))
    && mustThrow(() => restore(sessBlob, passPhrase)),
    "cross-prefix confusion across kf2:/kf2sess:/kf2pre:/kf2edge:/kf2ckpt: always rejected",
  );

  // Checkpoint fast-AEAD bit-flip + truncation checks
  const rawCkpt = Buffer.from(ckptBlob.slice("kf2ckpt:".length), "base64");
  let ckptTamperOk = true;
  for (let i = 0; i < 12; i++) {
    const mut = "kf2ckpt:" + flipRandomBit(rawCkpt).toString("base64");
    if (!mustThrow(() => openCheckpoint(mut, passPhrase))) { ckptTamperOk = false; break; }
  }
  for (const cut of [0, 1, 2, 10, Math.floor(rawCkpt.length / 2), rawCkpt.length - 1]) {
    const trunc = "kf2ckpt:" + rawCkpt.subarray(0, cut).toString("base64");
    if (!mustThrow(() => openCheckpoint(trunc, passPhrase))) { ckptTamperOk = false; break; }
  }
  check(ckptTamperOk, "kf2ckpt: rejects 12 random bit-flips and 6 truncation lengths");
}

// ---------------------------------------------------------------------------
// 7. Identity artifacts (ID1–ID5): bounds, proto-pollution, domain separation & fuzzing
// ---------------------------------------------------------------------------
console.log("\n7. Identity artifacts (ID1–ID5): bounds, proto-pollution, domain separation & fuzzing");
{
  const alice = plant({ label: "id-alice", seed: 401 });
  const bob = plant({ label: "id-bob", seed: 402 });
  const now = Date.parse("2026-12-06T12:00:00.000Z");

  const card = exportIdentityCard(alice, { now, claims: { role: "hub" } });
  const artifactPayload = Buffer.from("deploy-manifest-v1");
  const detSig = signArtifact(alice, artifactPayload, { context: "deploy", now });
  const chal = createChallenge({ audience: "mcp:hub", ttlSec: 60, now });
  const proof = proveChallenge(alice, chal, { now });
  const revCert = createRevocationCert(alice, { reason: "retired", now });
  const compCert = createRevocationCert(alice, { reason: "compromised", now });
  const rotCert = createRotationCert(alice, bob, { reason: "scheduled", now });

  // Positive baseline ensures all negative fuzz checks below exercise real verification paths
  const proofOpts = { audience: "mcp:hub", challenge: chal, now };
  check(
    !!verifyIdentityCard(card, { now }).fingerprint
    && !!verifyArtifact(detSig, artifactPayload, { expectedContext: "deploy" }).fingerprint
    && !!verifyChallengeProof(proof, proofOpts).fingerprint
    && !!verifyRevocationCert(revCert).fingerprint
    && !!verifyRotationCert(rotCert).newFingerprint,
    "positive baseline: all 5 signed ID1–ID5 artifacts verify cleanly before fuzzing",
  );

  // 7a. Pre-parse byte ceilings
  const over = (n) => " ".repeat(n + 1);
  check(
    mustThrow(() => verifyIdentityCard(over(ID_CARD_MAX_BYTES), { now }))
    && mustThrow(() => verifyArtifact(over(DETACHED_SIG_MAX_BYTES), artifactPayload, { expectedContext: "deploy" }))
    && mustThrow(() => parseChallenge(over(ID_CHALLENGE_MAX_BYTES)))
    && mustThrow(() => verifyChallengeProof(over(ID_PROOF_MAX_BYTES), proofOpts))
    && mustThrow(() => verifyRevocationCert(over(ID_REVOKE_MAX_BYTES)))
    && mustThrow(() => verifyRotationCert(over(ID_ROTATE_MAX_BYTES)))
    && mustThrow(() => parseTrustStore(over(TRUST_STORE_MAX_BYTES)))
    && mustThrow(() => parseCrl(over(CRL_MAX_BYTES))),
    "all 8 identity/store/CRL parsers reject inputs 1 byte above maxBytes pre-parse",
  );

  // 7b. Prototype-pollution key rejection across every JSON parser
  const injectProto = (obj, key) => {
    const raw = JSON.stringify(obj);
    return `{"${key}":{"polluted":true},${raw.slice(1)}`;
  };
  let protoOk = true;
  for (const badKey of ["__proto__", "constructor", "prototype"]) {
    const { store } = trustPeer(createTrustStore(), "alice", card, { now });
    const { crl } = importRevocation(createCrl(), revCert, { now });

    if (!mustThrow(() => verifyIdentityCard(injectProto(card, badKey), { now }))) protoOk = false;
    if (!mustThrow(() => verifyArtifact(injectProto(detSig, badKey), artifactPayload, { expectedContext: "deploy" }))) protoOk = false;
    if (!mustThrow(() => parseChallenge(injectProto(chal, badKey)))) protoOk = false;
    if (!mustThrow(() => verifyChallengeProof(injectProto(proof, badKey), proofOpts))) protoOk = false;
    if (!mustThrow(() => verifyRevocationCert(injectProto(revCert, badKey)))) protoOk = false;
    if (!mustThrow(() => verifyRotationCert(injectProto(rotCert, badKey)))) protoOk = false;
    if (!mustThrow(() => parseTrustStore(injectProto(JSON.parse(serializeTrustStore(store)), badKey)))) protoOk = false;
    if (!mustThrow(() => parseCrl(injectProto(JSON.parse(serializeCrl(crl)), badKey)))) protoOk = false;
  }
  check(protoOk && ({}).polluted === undefined, "prototype-pollution keys rejected across all 8 parsers (Object.prototype clean)");

  // 7c. Forbidden secret key rejection on identity cards
  let secretKeyOk = true;
  for (const secretKey of FORBIDDEN_SECRET_KEYS) {
    const tainted = { ...card, [secretKey]: "leaked" };
    if (!mustThrow(() => verifyIdentityCard(tainted, { now }))) { secretKeyOk = false; break; }
  }
  check(secretKeyOk, `all ${FORBIDDEN_SECRET_KEYS.length} forbidden secret keys rejected on identity cards`);

  // 7d. Cross-domain signature confusion & key-type substitution
  const kemPub = pubToWire(kemKeypair(s2).publicKey);
  const pollenGrain = pollen(alice);
  check(
    // Swap oldSig / newSig on rotation
    mustThrow(() => verifyRotationCert({ ...rotCert, oldSig: rotCert.newSig, newSig: rotCert.oldSig }))
    // Self-rotation (oldIdentity === newIdentity)
    && mustThrow(() => createRotationCert(alice, alice, { now }))
    && mustThrow(() => verifyRotationCert({ ...rotCert, newIdentity: rotCert.oldIdentity }))
    // Cross-artifact signature reuse (card sig -> revoke, pollen sig -> card, sig -> proof)
    && mustThrow(() => verifyRevocationCert({ ...revCert, sig: card.sig }))
    && mustThrow(() => verifyIdentityCard({ ...card, sig: pollenGrain.sig }, { now }))
    && mustThrow(() => verifyChallengeProof({ ...proof, sig: detSig.sig }, proofOpts))
    // Algorithm substitution: ML-KEM-1024 key presented as ML-DSA-87 identity
    && mustThrow(() => verifyIdentityCard({ ...card, identity: kemPub }, { now }))
    && mustThrow(() => verifyRevocationCert({ ...revCert, identity: kemPub }))
    // Context & audience mismatch
    && mustThrow(() => verifyArtifact(detSig, artifactPayload, { expectedContext: "other-context" }))
    && mustThrow(() => verifyChallengeProof(proof, { audience: "mcp:other", now })),
    "cross-domain signature swaps, self-rotation, ML-KEM key substitution & context/audience mismatch rejected",
  );

  // 7e. Single-use challenge verifier replay & forged-proof non-consumption
  const verifier = createChallengeVerifier({ audience: "mcp:hub", defaultTtlSec: 60 });
  const c1 = verifier.issue({ now });
  const p1 = proveChallenge(alice, c1, { now });
  const forgedP1 = { ...p1, sig: flipB64Byte(p1.sig) };
  check(mustThrow(() => verifier.verify(forgedP1, { now })), "challenge verifier rejects forged proof without consuming nonce");
  const v1 = verifier.verify(p1, { now });
  check(typeof v1.fingerprint === "string" && verifier.pendingCount() === 0 && mustThrow(() => verifier.verify(p1, { now })), "challenge verifier accepts valid proof once and rejects replay");

  // 7f. Self-authenticating CRL tamper & no-downgrade invariant
  const { crl: crl1 } = importRevocation(createCrl(), compCert, { now });
  // Attempting to import a "retired" cert for an already-"compromised" fingerprint must NOT downgrade
  const { crl } = importRevocation(crl1, revCert, { now: now + 1000 });
  const crlObj = JSON.parse(serializeCrl(crl));
  const [fpKey] = Object.keys(crlObj.revoked);
  check(crlObj.revoked[fpKey].reason === "compromised", "CRL never downgrades a compromised tombstone to retired");

  // Tampering with stored tombstone signature inside revoked.json must fail on parseCrl
  const tamperedCrl = JSON.parse(serializeCrl(crl));
  tamperedCrl.revoked[fpKey].cert.sig = flipB64Byte(tamperedCrl.revoked[fpKey].cert.sig);
  check(mustThrow(() => parseCrl(tamperedCrl)), "parseCrl re-verifies tombstones and rejects tampered entries");

  // 7g. Randomized mutation & bit-flip fuzzing over all signed identity artifacts
  let idFuzzOk = true;
  for (let i = 0; i < ITERS; i++) {
    const junk = rng.bytes(rng.int(1, 256));
    if (!mustThrow(() => verifyIdentityCard(junk, { now }))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyArtifact(junk, artifactPayload, { expectedContext: "deploy" }))) { idFuzzOk = false; break; }
    if (!mustThrow(() => parseChallenge(junk))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyChallengeProof(junk, proofOpts))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyRevocationCert(junk))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyRotationCert(junk))) { idFuzzOk = false; break; }
    if (!mustThrow(() => parseTrustStore(junk))) { idFuzzOk = false; break; }
    if (!mustThrow(() => parseCrl(junk))) { idFuzzOk = false; break; }

    // Mutate signatures & inject extra unauthenticated fields on valid artifacts
    if (!mustThrow(() => verifyIdentityCard({ ...card, sig: flipB64Byte(card.sig) }, { now }))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyIdentityCard({ ...card, extraField: rng.ascii(8) }, { now }))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyArtifact({ ...detSig, sig: flipB64Byte(detSig.sig) }, artifactPayload, { expectedContext: "deploy" }))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyArtifact({ ...detSig, extra: 1 }, artifactPayload, { expectedContext: "deploy" }))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyChallengeProof({ ...proof, sig: flipB64Byte(proof.sig) }, proofOpts))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyChallengeProof({ ...proof, extra: 1 }, proofOpts))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyRevocationCert({ ...revCert, sig: flipB64Byte(revCert.sig) }))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyRotationCert({ ...rotCert, oldSig: flipB64Byte(rotCert.oldSig) }))) { idFuzzOk = false; break; }
    if (!mustThrow(() => verifyRotationCert({ ...rotCert, newSig: flipB64Byte(rotCert.newSig) }))) { idFuzzOk = false; break; }
  }
  check(idFuzzOk, `${ITERS} randomized fuzz/bit-flip/extra-field trials rejected across all identity verifiers`);
}

// ---------------------------------------------------------------------------
// 8. LT Fountain codec randomized lossy/corrupt/foreign-stream fuzzing
// ---------------------------------------------------------------------------
console.log("\n8. LT Fountain codec fuzzing (loss, duplicates, foreign & corrupt droplets)");
{
  const sizes = [1, 7, 119, 120, 121, 580, 1500, 4096];
  let fountainOk = true;
  for (const size of sizes) {
    const payload = new Uint8Array(rng.bytes(size));
    const blockSize = size < 64 ? rng.pick([1, 8, 32]) : rng.pick([64, 120, 256]);
    const enc = createEncoder(payload, { blockSize, startSeed: rng.int(1, 100000) });
    const foreign = createEncoder(new Uint8Array(rng.bytes(size + 5)), { blockSize, startSeed: 999999 });
    const dec = createDecoder();

    let steps = 0;
    const maxSteps = Math.max(200, enc.K * 60);
    while (!dec.done && steps < maxSteps) {
      steps++;
      const d = enc.next();
      // 25% drop
      if (rng.next() < 0.25) continue;
      // Inject occasional foreign droplet or malformed/truncated bytes
      if (steps % 7 === 0) {
        const res = dec.push(foreign.next());
        if (res.ok && dec.have > 0) { fountainOk = false; break; }
      }
      if (steps % 9 === 0) {
        const shortBuf = new Uint8Array(rng.bytes(rng.int(0, FOUNTAIN_HEADER - 1)));
        if (dec.push(shortBuf).ok) { fountainOk = false; break; }
      }
      if (steps % 11 === 0) {
        const badMagic = new Uint8Array(d);
        badMagic[0] ^= 0xff;
        if (dec.push(badMagic).ok) { fountainOk = false; break; }
      }
      dec.push(d);
      // 20% duplicate replay
      if (rng.next() < 0.20) dec.push(d);
    }
    if (!dec.done) { fountainOk = false; break; }
    const out = dec.result();
    if (!Buffer.from(out).equals(Buffer.from(payload))) { fountainOk = false; break; }
  }
  check(fountainOk, `all ${sizes.length} payload sizes decode byte-exact under 25% drop + dups + foreign/corrupt droplets`);
}

console.log(`\n${pass} passed, ${fail} failed (seed=${SEED})`);
if (fail > 0) process.exit(1);
