// KEYflower — Authenticated Online ML-KEM-1024 Handshake (v0.3.0).
//
// Lets two online agents pair over an untrusted network or blind rendezvous
// relay WITHOUT ever transmitting secret `0600` pollen grains over the wire.
//
// Protocol (3-message mutually authenticated PQ-AKE, suite v2+ only):
//   1. Initiator -> Responder (`hello`):
//      ML-DSA-87 signed { v, kind, phase:"hello", room, nonceA, identity,
//                         kemPub, hybrid, [dhPub] }
//      under domain `${s.domain}/online-hello\n`.
//   2. Responder -> Initiator (`accept`):
//      Verifies hello sig, pins initiator identity (fail-closed) & CRL,
//      encapsulates `ss1` to `hello.kemPub`, mints fresh ephemeral KEM (+ optional
//      hybrid X25519) and a signed ratchet prekey bundle, signs under
//      `${s.domain}/online-accept\n` binding `helloDigest`.
//   3. Initiator -> Responder (`confirm`):
//      Verifies accept sig, pins responder identity & CRL, verifies prekeyBundle,
//      decapsulates `ss1`, encapsulates `ss2` to `accept.kemPub` (+ optional X25519),
//      derives `sharedRoot` + `confirmTag` via HKDF-SHA384 over `ss1 || ss2 [|| dhSS]`
//      salted with the full transcript hash, signs under `${s.domain}/online-confirm\n`
//      binding `acceptDigest`.
//   4. Both sides initialize a standard `ratchet.mjs` session (`initInitiator` /
//      `initResponder`) ready for `kf chat`, `kf tunnel`, or `kf mcp`, and wipe
//      all ephemeral handshake secrets from memory.
//
// Security invariants:
//   - Zero `node:crypto` imports and zero algorithm literals (passes test/run.mjs §0).
//   - Pre-`JSON.parse` byte ceiling (`HANDSHAKE_MAX_BYTES = 64 KiB`) and
//     prototype-pollution rejection on all untrusted wire messages.
//   - Fail-closed identity pinning (`expectPeerFingerprint` or `expectPeerIdentity`
//     required by default; never silent TOFU) + fail-closed CRL hook (`isRevoked`).
//   - Explicit hybrid downgrade rejection: if either side requires hybrid, a
//     non-hybrid peer message is refused.
//   - Constant-time comparison on `confirmTag`.

import {
  suite as getSuite,
  CURRENT,
  randomBytes,
  digest,
  hkdf,
  canonical,
  kemKeypair,
  kemEncapsulate,
  kemDecapsulate,
  dhKeypair,
  dhDerive,
  pubToWire,
  pubFromWire,
  keyAlgorithm,
  signWire,
  verifyWire,
  fingerprint,
} from "./src/suite.mjs";
import {
  responderPrekey,
  prekeyBundle,
  verifyPrekeyBundle,
  initInitiator,
  initResponder,
} from "./ratchet.mjs";

export const ONLINE_HANDSHAKE_KIND = "keyflower/online-handshake/v1";
export const ONLINE_HELLO_PURPOSE = "online-hello";
export const ONLINE_ACCEPT_PURPOSE = "online-accept";
export const ONLINE_CONFIRM_PURPOSE = "online-confirm";
export const HANDSHAKE_MAX_BYTES = 64 * 1024;
export const HANDSHAKE_NONCE_BYTES = 32;
export const MAX_ROOM_LEN = 128;

const ROOM_RE = /^[A-Za-z0-9._:/-]{1,128}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX96_RE = /^[0-9a-f]{96}$/;
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function makeError(message, code) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function normalizeFp(fp) {
  return String(fp || "").toLowerCase().replace(/\s+/g, "");
}

function constantTimeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function hasDangerousKey(value, depth = 0) {
  if (depth > 8) return true;
  if (!value || typeof value !== "object") return false;
  if (Array.isArray(value)) {
    for (const item of value) if (hasDangerousKey(item, depth + 1)) return true;
    return false;
  }
  for (const k of Object.keys(value)) {
    if (DANGEROUS_KEYS.has(k)) return true;
    if (hasDangerousKey(value[k], depth + 1)) return true;
  }
  return false;
}

function assertPlainObject(value, label) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw makeError(`${label} must be a JSON object`, "KF_HANDSHAKE_INVALID");
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw makeError(`${label} must be a plain object`, "KF_HANDSHAKE_INVALID");
  }
  if (hasDangerousKey(value)) {
    throw makeError(`${label} contains forbidden property name`, "KF_HANDSHAKE_INVALID");
  }
}

export function validateRoom(room) {
  if (typeof room !== "string" || !ROOM_RE.test(room)) {
    throw makeError(
      `invalid handshake room "${room}" (expected 1..${MAX_ROOM_LEN} chars of A-Za-z0-9._:/-)`,
      "KF_HANDSHAKE_INVALID",
    );
  }
  return room;
}

export function parseHandshakeMessage(input, { maxBytes = HANDSHAKE_MAX_BYTES } = {}) {
  let obj;
  if (typeof input === "string" || Buffer.isBuffer(input)) {
    const raw = Buffer.isBuffer(input) ? input : Buffer.from(input, "utf8");
    if (raw.byteLength === 0) throw makeError("handshake message is empty", "KF_HANDSHAKE_INVALID");
    if (raw.byteLength > maxBytes) {
      throw makeError(
        `handshake message exceeds ${maxBytes} byte ceiling (${raw.byteLength} bytes)`,
        "KF_HANDSHAKE_TOO_LARGE",
      );
    }
    try {
      obj = JSON.parse(raw.toString("utf8"));
    } catch (e) {
      throw makeError(`handshake message is not valid JSON: ${e.message}`, "KF_HANDSHAKE_INVALID");
    }
  } else {
    assertPlainObject(input, "handshake message");
    const serialized = Buffer.byteLength(JSON.stringify(input), "utf8");
    if (serialized > maxBytes) {
      throw makeError(
        `handshake message exceeds ${maxBytes} byte ceiling (${serialized} bytes)`,
        "KF_HANDSHAKE_TOO_LARGE",
      );
    }
    obj = input;
  }
  assertPlainObject(obj, "handshake message");
  if (obj.kind !== ONLINE_HANDSHAKE_KIND) {
    throw makeError(`unexpected handshake kind "${obj.kind}"`, "KF_HANDSHAKE_INVALID");
  }
  if (typeof obj.v !== "number" || !Number.isInteger(obj.v)) {
    throw makeError("handshake message missing integer suite version `v`", "KF_HANDSHAKE_INVALID");
  }
  return obj;
}

function domainMessage(s, purpose, body) {
  return Buffer.from(`${s.domain}/${purpose}\n${canonical(body)}`, "utf8");
}

function assertFlowerSuite(flower) {
  if (!flower || typeof flower !== "object") {
    throw makeError("flower is required for online handshake", "KF_HANDSHAKE_INVALID");
  }
  const s = getSuite(flower.suite ?? CURRENT);
  if (!s.sig || !flower.identity?.pub || !flower.identity?.priv) {
    throw makeError(
      `online handshake requires a suite v2+ flower with an ML-DSA identity (run kf migrate first)`,
      "KF_HANDSHAKE_SUITE",
    );
  }
  return s;
}

function assertExpectedPeer(s, peerIdentity, { expectPeerFingerprint, expectPeerIdentity, allowUnpinned = false, isRevoked } = {}) {
  if (typeof peerIdentity !== "string" || !peerIdentity) {
    throw makeError("peer handshake message is missing identity public key", "KF_HANDSHAKE_INVALID");
  }
  let pub;
  try {
    pub = pubFromWire(peerIdentity);
  } catch {
    throw makeError("peer identity key is not valid SPKI DER", "KF_HANDSHAKE_INVALID");
  }
  if (keyAlgorithm(pub) !== s.sig) {
    throw makeError(
      `peer identity algorithm is ${keyAlgorithm(pub)}, suite v${s.id} requires ${s.sig}`,
      "KF_HANDSHAKE_INVALID",
    );
  }
  const peerFp = fingerprint(s, peerIdentity);

  if (typeof isRevoked === "function") {
    const rev = isRevoked(peerFp, peerIdentity);
    if (rev) {
      const reason = typeof rev === "object" && rev.reason ? ` (${rev.reason})` : "";
      throw makeError(`peer identity ${peerFp} is revoked${reason}`, "KF_PEER_REVOKED");
    }
  }

  if (!allowUnpinned && !expectPeerFingerprint && !expectPeerIdentity) {
    throw makeError(
      "online handshake requires pinning the peer via expectPeerFingerprint or expectPeerIdentity (refusing silent TOFU)",
      "KF_HANDSHAKE_UNPINNED",
    );
  }
  if (expectPeerIdentity != null && peerIdentity !== expectPeerIdentity) {
    throw makeError(
      `peer identity SPKI mismatch (got ${peerFp})`,
      "KF_HANDSHAKE_PIN_MISMATCH",
    );
  }
  if (expectPeerFingerprint != null) {
    const want = normalizeFp(expectPeerFingerprint);
    if (!want || normalizeFp(peerFp) !== want) {
      throw makeError(
        `peer identity fingerprint mismatch: expected ${expectPeerFingerprint}, got ${peerFp}`,
        "KF_HANDSHAKE_PIN_MISMATCH",
      );
    }
  }
  return peerFp;
}

function computeTranscriptHash(s, fields) {
  return digest(s, Buffer.from(`${s.domain}/online-handshake/transcript\n${canonical(fields)}`, "utf8"));
}

function deriveHandshakeSecrets(s, { ss1, ss2, dhSS, transcriptHash }) {
  const ikm = dhSS ? Buffer.concat([ss1, ss2, dhSS]) : Buffer.concat([ss1, ss2]);
  try {
    const sharedRoot = hkdf(s, ikm, transcriptHash, "online-handshake/root", 32);
    const confirmKey = hkdf(s, ikm, transcriptHash, "online-handshake/confirm", 32);
    const confirmTag = digest(s, Buffer.concat([confirmKey, transcriptHash])).toString("hex");
    confirmKey.fill(0);
    return { sharedRoot, confirmTag };
  } finally {
    ikm.fill(0);
  }
}

/**
 * Deterministically derive an opaque relay room ID from two peer fingerprints
 * and an optional topic label (strictly public; avoids leaking raw fingerprints
 * in relay URLs).
 */
export function deriveRelayRoom(fpA, fpB, { topic = "default", suite = CURRENT } = {}) {
  const s = getSuite(suite);
  const a = normalizeFp(fpA);
  const b = normalizeFp(fpB);
  if (!a || !b) throw makeError("deriveRelayRoom requires two non-empty fingerprints", "KF_HANDSHAKE_INVALID");
  const pair = a <= b ? [a, b] : [b, a];
  const h = digest(
    s,
    Buffer.from(`${s.domain}/relay-room\n${canonical({ peers: pair, topic: String(topic) })}`, "utf8"),
  );
  return `kf-${h.subarray(0, 16).toString("hex")}`;
}

/**
 * Create the initiator side of an authenticated online ML-KEM-1024 handshake.
 *
 * Returns `{ hello, finish(acceptMsg) }`:
 *  - `hello`: signed message 1 to send to responder
 *  - `finish(acceptMsg)`: validates responder's `accept`, returns
 *    `{ confirm, session, sharedRoot, peerFingerprint, peerIdentity, hybrid, room }`
 */
export function createOnlineInitiator(flower, {
  room,
  expectPeerFingerprint,
  expectPeerIdentity,
  allowUnpinned = false,
  isRevoked,
  hybrid = false,
} = {}) {
  const s = assertFlowerSuite(flower);
  const cleanRoom = validateRoom(room);
  if (!allowUnpinned && !expectPeerFingerprint && !expectPeerIdentity) {
    throw makeError(
      "online handshake requires expectPeerFingerprint or expectPeerIdentity (refusing silent TOFU)",
      "KF_HANDSHAKE_UNPINNED",
    );
  }

  const nonceA = randomBytes(HANDSHAKE_NONCE_BYTES).toString("hex");
  const ephKem = kemKeypair(s);
  const ephDh = hybrid ? dhKeypair() : null;

  const helloBody = {
    v: s.id,
    kind: ONLINE_HANDSHAKE_KIND,
    phase: "hello",
    room: cleanRoom,
    nonceA,
    identity: flower.identity.pub,
    kemPub: pubToWire(ephKem.publicKey),
    hybrid: !!hybrid,
  };
  if (ephDh) helloBody.dhPub = pubToWire(ephDh.publicKey);

  const hello = {
    ...helloBody,
    sig: signWire(s, flower.identity.priv, domainMessage(s, ONLINE_HELLO_PURPOSE, helloBody)),
  };
  const helloDigest = digest(s, Buffer.from(canonical(hello), "utf8")).toString("hex");
  let finished = false;

  function finish(acceptInput) {
    if (finished) throw makeError("initiator handshake already completed", "KF_HANDSHAKE_STATE");
    const accept = parseHandshakeMessage(acceptInput);
    if (accept.v !== s.id) {
      throw makeError(`responder suite v${accept.v} does not match local suite v${s.id}`, "KF_HANDSHAKE_SUITE");
    }
    if (accept.phase !== "accept") {
      throw makeError(`expected handshake phase "accept", got "${accept.phase}"`, "KF_HANDSHAKE_INVALID");
    }
    if (accept.room !== cleanRoom) {
      throw makeError(`responder room mismatch: expected "${cleanRoom}", got "${accept.room}"`, "KF_HANDSHAKE_INVALID");
    }
    if (accept.nonceA !== nonceA) {
      throw makeError("responder echoed wrong nonceA", "KF_HANDSHAKE_INVALID");
    }
    if (typeof accept.nonceB !== "string" || !HEX64_RE.test(accept.nonceB)) {
      throw makeError("responder nonceB must be 64 lowercase hex chars", "KF_HANDSHAKE_INVALID");
    }
    if (accept.helloDigest !== helloDigest) {
      throw makeError("responder helloDigest does not match our hello message", "KF_HANDSHAKE_INVALID");
    }
    if (typeof accept.kemCt !== "string" || !accept.kemCt || typeof accept.kemPub !== "string" || !accept.kemPub) {
      throw makeError("responder accept message missing kemCt or kemPub", "KF_HANDSHAKE_INVALID");
    }

    const peerFp = assertExpectedPeer(s, accept.identity, {
      expectPeerFingerprint,
      expectPeerIdentity,
      allowUnpinned,
      isRevoked,
    });
    if (accept.identity === flower.identity.pub) {
      throw makeError("refusing online handshake with self identity", "KF_HANDSHAKE_INVALID");
    }

    const { sig, ...acceptBody } = accept;
    if (!verifyWire(s, accept.identity, domainMessage(s, ONLINE_ACCEPT_PURPOSE, acceptBody), sig)) {
      throw makeError("responder accept signature verification failed", "KF_HANDSHAKE_SIG");
    }

    const negotiatedHybrid = !!accept.hybrid;
    if (hybrid && !negotiatedHybrid) {
      throw makeError("responder attempted to downgrade hybrid handshake to KEM-only", "KF_HANDSHAKE_DOWNGRADE");
    }
    if (!hybrid && negotiatedHybrid) {
      throw makeError("responder requested hybrid mode when initiator did not offer it", "KF_HANDSHAKE_INVALID");
    }
    if (negotiatedHybrid && (typeof accept.dhPub !== "string" || !accept.dhPub)) {
      throw makeError("hybrid accept message missing dhPub", "KF_HANDSHAKE_INVALID");
    }

    if (!verifyPrekeyBundle(accept.prekeyBundle, s.id)) {
      throw makeError("responder ratchet prekeyBundle signature invalid", "KF_HANDSHAKE_SIG");
    }
    if (accept.prekeyBundle.identity !== accept.identity) {
      throw makeError("responder ratchet prekeyBundle signer does not match accept identity", "KF_HANDSHAKE_SIG");
    }
    if (!!accept.prekeyBundle.hybrid !== negotiatedHybrid) {
      throw makeError("responder ratchet prekeyBundle hybrid flag mismatches handshake", "KF_HANDSHAKE_DOWNGRADE");
    }

    const ss1 = kemDecapsulate(ephKem.privateKey, Buffer.from(accept.kemCt, "base64"));
    const { sharedKey: ss2, ciphertext: ct2 } = kemEncapsulate(s, accept.kemPub);
    const dhSS = negotiatedHybrid ? dhDerive(ephDh.privateKey, accept.dhPub) : null;
    const ct2B64 = ct2.toString("base64");

    const transcriptHash = computeTranscriptHash(s, {
      room: cleanRoom,
      nonceA,
      nonceB: accept.nonceB,
      initiatorIdentity: flower.identity.pub,
      responderIdentity: accept.identity,
      kemPubA: helloBody.kemPub,
      kemPubB: accept.kemPub,
      kemCt1: accept.kemCt,
      kemCt2: ct2B64,
      hybrid: negotiatedHybrid,
      dhPubA: negotiatedHybrid ? helloBody.dhPub : null,
      dhPubB: negotiatedHybrid ? accept.dhPub : null,
      ratchetPrekey: accept.prekeyBundle.prekey,
      ratchetDhPrekey: negotiatedHybrid ? accept.prekeyBundle.dhPrekey : null,
    });

    let sharedRoot, confirmTag;
    try {
      ({ sharedRoot, confirmTag } = deriveHandshakeSecrets(s, { ss1, ss2, dhSS, transcriptHash }));
    } finally {
      ss1.fill(0);
      ss2.fill(0);
      if (dhSS) dhSS.fill(0);
    }

    const acceptDigest = digest(s, Buffer.from(canonical(accept), "utf8")).toString("hex");
    const confirmBody = {
      v: s.id,
      kind: ONLINE_HANDSHAKE_KIND,
      phase: "confirm",
      room: cleanRoom,
      nonceA,
      nonceB: accept.nonceB,
      identity: flower.identity.pub,
      kemCt: ct2B64,
      acceptDigest,
      confirmTag,
    };
    const confirm = {
      ...confirmBody,
      sig: signWire(s, flower.identity.priv, domainMessage(s, ONLINE_CONFIRM_PURPOSE, confirmBody)),
    };

    const session = initInitiator(sharedRoot, accept.prekeyBundle, {
      suite: s.id,
      peerIdentity: accept.identity,
    });
    // Both identities were proven in this handshake; keep who it was with the session.
    session.peer = { fingerprint: peerFp, checked: !!(expectPeerFingerprint || expectPeerIdentity) };
    finished = true;

    return {
      confirm,
      session,
      sharedRoot,
      peerFingerprint: peerFp,
      peerIdentity: accept.identity,
      hybrid: negotiatedHybrid,
      room: cleanRoom,
      transcriptHash: transcriptHash.toString("hex"),
    };
  }

  return {
    hello,
    room: cleanRoom,
    hybrid: !!hybrid,
    finish,
  };
}

/**
 * Create the responder side of an authenticated online ML-KEM-1024 handshake.
 *
 * Returns `{ acceptHello(helloMsg) }`:
 *  - `acceptHello(helloMsg)` verifies initiator's `hello` and returns
 *    `{ accept, peerFingerprint, peerIdentity, hybrid, finish(confirmMsg) }`
 *  - `finish(confirmMsg)` verifies initiator's `confirm` + `confirmTag` and returns
 *    `{ session, sharedRoot, peerFingerprint, peerIdentity, hybrid, room, transcriptHash }`
 */
export function createOnlineResponder(flower, {
  room,
  expectPeerFingerprint,
  expectPeerIdentity,
  allowUnpinned = false,
  isRevoked,
  hybrid = false,
} = {}) {
  const s = assertFlowerSuite(flower);
  const cleanRoom = validateRoom(room);
  if (!allowUnpinned && !expectPeerFingerprint && !expectPeerIdentity) {
    throw makeError(
      "online handshake requires expectPeerFingerprint or expectPeerIdentity (refusing silent TOFU)",
      "KF_HANDSHAKE_UNPINNED",
    );
  }

  function acceptHello(helloInput) {
    const hello = parseHandshakeMessage(helloInput);
    if (hello.v !== s.id) {
      throw makeError(`initiator suite v${hello.v} does not match local suite v${s.id}`, "KF_HANDSHAKE_SUITE");
    }
    if (hello.phase !== "hello") {
      throw makeError(`expected handshake phase "hello", got "${hello.phase}"`, "KF_HANDSHAKE_INVALID");
    }
    if (hello.room !== cleanRoom) {
      throw makeError(`initiator room mismatch: expected "${cleanRoom}", got "${hello.room}"`, "KF_HANDSHAKE_INVALID");
    }
    if (typeof hello.nonceA !== "string" || !HEX64_RE.test(hello.nonceA)) {
      throw makeError("initiator nonceA must be 64 lowercase hex chars", "KF_HANDSHAKE_INVALID");
    }
    if (typeof hello.kemPub !== "string" || !hello.kemPub) {
      throw makeError("initiator hello message missing kemPub", "KF_HANDSHAKE_INVALID");
    }

    const peerFp = assertExpectedPeer(s, hello.identity, {
      expectPeerFingerprint,
      expectPeerIdentity,
      allowUnpinned,
      isRevoked,
    });
    if (hello.identity === flower.identity.pub) {
      throw makeError("refusing online handshake with self identity", "KF_HANDSHAKE_INVALID");
    }

    const { sig, ...helloBody } = hello;
    if (!verifyWire(s, hello.identity, domainMessage(s, ONLINE_HELLO_PURPOSE, helloBody), sig)) {
      throw makeError("initiator hello signature verification failed", "KF_HANDSHAKE_SIG");
    }

    const initiatorHybrid = !!hello.hybrid;
    if (hybrid && !initiatorHybrid) {
      throw makeError("initiator attempted to downgrade hybrid handshake to KEM-only", "KF_HANDSHAKE_DOWNGRADE");
    }
    if (initiatorHybrid && (typeof hello.dhPub !== "string" || !hello.dhPub)) {
      throw makeError("hybrid hello message missing dhPub", "KF_HANDSHAKE_INVALID");
    }
    const negotiatedHybrid = initiatorHybrid;

    const nonceB = randomBytes(HANDSHAKE_NONCE_BYTES).toString("hex");
    const { sharedKey: ss1, ciphertext: ct1 } = kemEncapsulate(s, hello.kemPub);
    const ct1B64 = ct1.toString("base64");
    const ephKem = kemKeypair(s);
    const ephDh = negotiatedHybrid ? dhKeypair() : null;
    const dhSS = negotiatedHybrid ? dhDerive(ephDh.privateKey, hello.dhPub) : null;

    const ratchetPrekey = responderPrekey(s.id, { hybrid: negotiatedHybrid });
    const bundle = prekeyBundle(flower.identity, ratchetPrekey, s.id, { hybrid: negotiatedHybrid });
    const helloDigest = digest(s, Buffer.from(canonical(hello), "utf8")).toString("hex");

    const acceptBody = {
      v: s.id,
      kind: ONLINE_HANDSHAKE_KIND,
      phase: "accept",
      room: cleanRoom,
      nonceA: hello.nonceA,
      nonceB,
      identity: flower.identity.pub,
      kemCt: ct1B64,
      kemPub: pubToWire(ephKem.publicKey),
      prekeyBundle: bundle,
      hybrid: negotiatedHybrid,
      helloDigest,
    };
    if (ephDh) acceptBody.dhPub = pubToWire(ephDh.publicKey);

    const accept = {
      ...acceptBody,
      sig: signWire(s, flower.identity.priv, domainMessage(s, ONLINE_ACCEPT_PURPOSE, acceptBody)),
    };
    const acceptDigest = digest(s, Buffer.from(canonical(accept), "utf8")).toString("hex");
    let finished = false;

    function finish(confirmInput) {
      if (finished) throw makeError("responder handshake already completed", "KF_HANDSHAKE_STATE");
      const confirm = parseHandshakeMessage(confirmInput);
      if (confirm.v !== s.id) {
        throw makeError(`initiator suite v${confirm.v} does not match local suite v${s.id}`, "KF_HANDSHAKE_SUITE");
      }
      if (confirm.phase !== "confirm") {
        throw makeError(`expected handshake phase "confirm", got "${confirm.phase}"`, "KF_HANDSHAKE_INVALID");
      }
      if (confirm.room !== cleanRoom) {
        throw makeError(`confirm room mismatch: expected "${cleanRoom}", got "${confirm.room}"`, "KF_HANDSHAKE_INVALID");
      }
      if (confirm.nonceA !== hello.nonceA || confirm.nonceB !== nonceB) {
        throw makeError("confirm nonces do not match handshake transcript", "KF_HANDSHAKE_INVALID");
      }
      if (confirm.identity !== hello.identity) {
        throw makeError("confirm identity does not match hello identity", "KF_HANDSHAKE_SIG");
      }
      if (confirm.acceptDigest !== acceptDigest) {
        throw makeError("confirm acceptDigest does not match our accept message", "KF_HANDSHAKE_INVALID");
      }
      if (typeof confirm.kemCt !== "string" || !confirm.kemCt) {
        throw makeError("confirm message missing kemCt", "KF_HANDSHAKE_INVALID");
      }
      if (typeof confirm.confirmTag !== "string" || !HEX96_RE.test(confirm.confirmTag)) {
        throw makeError("confirm message has invalid confirmTag format", "KF_HANDSHAKE_INVALID");
      }

      // Re-check CRL in case revocation arrived mid-handshake.
      assertExpectedPeer(s, confirm.identity, {
        expectPeerFingerprint,
        expectPeerIdentity,
        allowUnpinned,
        isRevoked,
      });

      const { sig: confirmSig, ...confirmBody } = confirm;
      if (!verifyWire(s, confirm.identity, domainMessage(s, ONLINE_CONFIRM_PURPOSE, confirmBody), confirmSig)) {
        throw makeError("initiator confirm signature verification failed", "KF_HANDSHAKE_SIG");
      }

      const ss2 = kemDecapsulate(ephKem.privateKey, Buffer.from(confirm.kemCt, "base64"));
      const transcriptHash = computeTranscriptHash(s, {
        room: cleanRoom,
        nonceA: hello.nonceA,
        nonceB,
        initiatorIdentity: hello.identity,
        responderIdentity: flower.identity.pub,
        kemPubA: hello.kemPub,
        kemPubB: acceptBody.kemPub,
        kemCt1: ct1B64,
        kemCt2: confirm.kemCt,
        hybrid: negotiatedHybrid,
        dhPubA: negotiatedHybrid ? hello.dhPub : null,
        dhPubB: negotiatedHybrid ? acceptBody.dhPub : null,
        ratchetPrekey: bundle.prekey,
        ratchetDhPrekey: negotiatedHybrid ? bundle.dhPrekey : null,
      });

      let sharedRoot, expectedTag;
      try {
        ({ sharedRoot, confirmTag: expectedTag } = deriveHandshakeSecrets(s, { ss1, ss2, dhSS, transcriptHash }));
      } finally {
        ss1.fill(0);
        ss2.fill(0);
        if (dhSS) dhSS.fill(0);
      }

      if (!constantTimeEqualHex(confirm.confirmTag, expectedTag)) {
        sharedRoot.fill(0);
        throw makeError("initiator key confirmation tag mismatch", "KF_HANDSHAKE_CONFIRM");
      }

      const session = initResponder(sharedRoot, ratchetPrekey, { suite: s.id });
      session.peer = { fingerprint: peerFp, checked: !!(expectPeerFingerprint || expectPeerIdentity) };
      finished = true;

      return {
        session,
        sharedRoot,
        peerFingerprint: peerFp,
        peerIdentity: hello.identity,
        hybrid: negotiatedHybrid,
        room: cleanRoom,
        transcriptHash: transcriptHash.toString("hex"),
      };
    }

    return {
      accept,
      peerFingerprint: peerFp,
      peerIdentity: hello.identity,
      hybrid: negotiatedHybrid,
      room: cleanRoom,
      finish,
    };
  }

  return {
    room: cleanRoom,
    hybrid: !!hybrid,
    acceptHello,
  };
}
