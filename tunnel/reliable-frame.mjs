// KEYflower — reliable framing, reconnect replay & authenticated rekey (MILESTONES.md M3).
//
// Sits directly above the M1 tunnel session actor (`src/tunnel-session.mjs`) and
// `ratchet.mjs` without altering any cryptographic primitive or wire header AAD:
//
//   1. `msg` envelopes carry `{ v: 1, type: "msg", epoch, seq, ack, frame }` where
//      `frame` is the exact unmodified ratchet wire object (`header` stays AAD).
//   2. Outbound encrypted `frame`s are cached in a bounded unacked buffer until
//      ACKed so reconnects REPLAY CIPHERTEXT without re-encrypting or reusing keys.
//      The unacked ciphertext buffer is persisted atomically inside the M1 actor's
//      AEAD-encrypted `kf2ckpt:` checkpoint (never plaintext on disk).
//   3. Inbound duplicate deliveries are suppressed by `(epoch, header.pub, header.n)`
//      while checking `frame.tag` equality so a forged collision still fails loud.
//   4. Unrecoverable chain loss (gap > MAX_SKIP or dropped initial chain) recovers
//      via an ML-DSA-87 authenticated 3-way `rekey` (`request` -> `offer` -> `confirm`)
//      pinned to the peer's `expectPeerFingerprint`, with strictly monotonic `epoch`
//      and hybrid-downgrade protection.
//
// Honesty:
//   - The ratchet in ratchet.mjs is an unaudited implementation of a known pattern.
//   - Stock Node 24 has no FIPS 140-3 validated module.
//   - Transport control fields (`type`, `epoch`, `seq`, `ack`) and ratchet headers
//     are sent in the clear; plaintext length is reflected in ciphertext length.
//
// No algorithms are named here and `node:crypto` is not imported; all crypto
// delegates to `src/suite.mjs`, `ratchet.mjs`, and `src/tunnel-session.mjs`.

import {
  suite as getSuite, hkdf, randomBytes, canonical, signWire, verifyWire, fingerprint,
} from "../src/suite.mjs";
import {
  responderPrekey, prekeyBundle, verifyPrekeyBundle,
  initInitiator, initResponder, ratchetDecrypt,
} from "../ratchet.mjs";
import { DEFAULT_MAX_FRAME_BYTES, parseWireFrame } from "../src/tunnel-session.mjs";
import {
  DEFAULT_PAD_BUCKET, validatePadBucket, padPlaintext, unpadPlaintext,
} from "./padding.mjs";

export const ENVELOPE_VERSION = 1;
export const DEFAULT_MAX_UNACKED = 2048;
export const DEFAULT_MAX_SEEN_IDS = 4096;
export { DEFAULT_MAX_FRAME_BYTES };

const MAX_EPOCH_JUMP = 1024;

function normalizeFingerprint(fp) {
  return String(fp).replace(/\s+/g, "").toLowerCase();
}

function makeSeenKey(epoch, header) {
  return `${epoch}:${header.pub}:${header.n}`;
}

function rekeySignPayload(s, body) {
  return Buffer.from(`${s.ratchetDomain}/rekey\n${canonical(body)}`, "utf8");
}

function rekeySalt(saltB64) {
  const salt = Buffer.from(saltB64, "base64");
  if (salt.length !== 32) throw new Error("rekey salt must decode to 32 bytes");
  return salt;
}

// How versions before 0.4.0 derive it: from the flower's own root. Only used when
// the offer does not say `root: "session"`.
function deriveRekeyRoot(s, rootKey, saltB64, epoch) {
  const salt = rekeySalt(saltB64);
  return hkdf(s, rootKey, salt, `rekey/epoch/${epoch}`, 32, s.ratchetDomain);
}

function signRekeyBody(s, identity, body) {
  return { ...body, sig: signWire(s, identity.priv, rekeySignPayload(s, body)) };
}

function verifyRekeyEnvelope(s, env, expectPeerFingerprint) {
  if (!s.sig) throw new Error(`suite v${s.id} has no identity signatures; authenticated rekey requires v2+`);
  if (typeof env.identity !== "string" || !env.identity) {
    throw new Error("rekey envelope is missing peer identity");
  }
  const actualFp = fingerprint(s, env.identity);
  if (normalizeFingerprint(actualFp) !== normalizeFingerprint(expectPeerFingerprint)) {
    throw new Error(`rekey peer identity fingerprint is ${actualFp}, expected ${expectPeerFingerprint}`);
  }
  const { sig, ...body } = env;
  if (typeof sig !== "string" || !sig) {
    throw new Error("rekey envelope is missing signature");
  }
  if (!verifyWire(s, env.identity, rekeySignPayload(s, body), sig)) {
    throw new Error("rekey envelope signature is invalid");
  }
  return actualFp;
}

// --- envelope parsing & pre-JSON.parse bounds -------------------------------

export function parseEnvelopeLine(input, maxFrameBytes = DEFAULT_MAX_FRAME_BYTES) {
  if (!Number.isInteger(maxFrameBytes) || maxFrameBytes <= 0) {
    throw new RangeError("maxFrameBytes must be a positive integer");
  }
  let env;
  if (typeof input === "string") {
    if (Buffer.byteLength(input, "utf8") > maxFrameBytes) {
      throw new Error(`envelope line exceeds ${maxFrameBytes} bytes`);
    }
    const trimmed = input.trim();
    if (!trimmed) throw new Error("empty envelope line");
    env = JSON.parse(trimmed);
  } else if (Buffer.isBuffer(input) || input instanceof Uint8Array) {
    if (input.byteLength > maxFrameBytes) {
      throw new Error(`envelope line exceeds ${maxFrameBytes} bytes`);
    }
    const trimmed = Buffer.from(input.buffer, input.byteOffset, input.byteLength).toString("utf8").trim();
    if (!trimmed) throw new Error("empty envelope line");
    env = JSON.parse(trimmed);
  } else if (input && typeof input === "object" && !Array.isArray(input)) {
    env = input;
  } else {
    throw new TypeError("envelope must be a JSON string, Buffer, Uint8Array, or object");
  }

  if (!env || typeof env !== "object" || Array.isArray(env)) {
    throw new Error("envelope must decode to a JSON object");
  }
  if (env.v !== ENVELOPE_VERSION) {
    throw new Error(`unsupported reliable envelope version: ${env.v}`);
  }
  if (!Number.isInteger(env.epoch) || env.epoch < 0) {
    throw new Error("envelope epoch must be a non-negative integer");
  }

  if (env.type === "msg") {
    if (!Number.isInteger(env.seq) || env.seq < 1) {
      throw new Error("msg envelope seq must be a positive integer");
    }
    if (!Number.isInteger(env.ack) || env.ack < 0) {
      throw new Error("msg envelope ack must be a non-negative integer");
    }
    env.frame = parseWireFrame(env.frame, maxFrameBytes);
    return env;
  }

  if (env.type === "ack") {
    if (!Number.isInteger(env.ack) || env.ack < 0) {
      throw new Error("ack envelope ack must be a non-negative integer");
    }
    return env;
  }

  if (env.type === "rekey") {
    if (env.epoch < 1) throw new Error("rekey envelope epoch must be >= 1");
    if (env.phase === "request") {
      if (typeof env.challenge !== "string" || !env.challenge) {
        throw new Error("rekey request is missing challenge");
      }
      if (typeof env.hybrid !== "boolean") {
        throw new Error("rekey request hybrid flag must be a boolean");
      }
      if (typeof env.identity !== "string" || typeof env.sig !== "string") {
        throw new Error("rekey request is missing identity or signature");
      }
      return env;
    }
    if (env.phase === "offer") {
      if (typeof env.salt !== "string" || !env.salt) {
        throw new Error("rekey offer is missing salt");
      }
      if (env.challenge !== null && typeof env.challenge !== "string") {
        throw new Error("rekey offer challenge must be a string or null");
      }
      if (typeof env.hybrid !== "boolean") {
        throw new Error("rekey offer hybrid flag must be a boolean");
      }
      if (!env.bundle || typeof env.bundle !== "object" || Array.isArray(env.bundle)) {
        throw new Error("rekey offer is missing prekey bundle");
      }
      if (typeof env.identity !== "string" || typeof env.sig !== "string") {
        throw new Error("rekey offer is missing identity or signature");
      }
      return env;
    }
    if (env.phase === "confirm") {
      if (typeof env.salt !== "string" || !env.salt) {
        throw new Error("rekey confirm is missing salt");
      }
      env.frame = parseWireFrame(env.frame, maxFrameBytes);
      return env;
    }
    throw new Error(`unknown rekey phase: ${env.phase}`);
  }

  throw new Error(`unknown envelope type: ${env.type}`);
}

// --- reliable session engine ------------------------------------------------

export function createReliableSession({
  actor,
  role,
  flower = null,
  expectPeerFingerprint = null,
  hybrid = null,
  maxUnacked = DEFAULT_MAX_UNACKED,
  maxSeenIds = DEFAULT_MAX_SEEN_IDS,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  autoRekeyOnChainLoss = true,
  padBucket = DEFAULT_PAD_BUCKET,
} = {}) {
  if (!actor || typeof actor.send !== "function" || typeof actor.recv !== "function") {
    throw new TypeError("createReliableSession requires a tunnel session actor from src/tunnel-session.mjs");
  }
  if (role !== "initiator" && role !== "responder") {
    throw new RangeError(`role must be "initiator" or "responder", got "${role}"`);
  }
  if (!Number.isInteger(maxUnacked) || maxUnacked <= 0) {
    throw new RangeError("maxUnacked must be a positive integer");
  }
  if (!Number.isInteger(maxSeenIds) || maxSeenIds <= 0) {
    throw new RangeError("maxSeenIds must be a positive integer");
  }
  if (!Number.isInteger(maxFrameBytes) || maxFrameBytes <= 0) {
    throw new RangeError("maxFrameBytes must be a positive integer");
  }
  const padBucketSize = validatePadBucket(padBucket);
  if (flower != null && (!flower || !Buffer.isBuffer(flower.rootKey))) {
    throw new TypeError("flower must be a pollinated flower with a rootKey Buffer");
  }

  let hydrated = false;
  let sessionSuiteId = flower?.suite ?? null;
  let sessionHybrid = hybrid;

  // Persisted inside actor's AEAD-encrypted kf2ckpt _meta (zero plaintext on disk).
  let epoch = 0;
  let nextSeq = 1;
  let peerAck = 0;
  let lastPeerSeq = 0;
  const recvSeqs = new Set();        // out-of-order peer seqs > lastPeerSeq already decrypted
  const unacked = new Map();         // seq -> { seq, epoch, frame }
  const seenIds = new Map();         // `${epoch}:${pub}:${n}` -> frame.tag

  // Volatile RAM-only state (never written to disk).
  const unackedPlaintexts = new Map(); // seq -> plaintext (cleared on ACK; used only if rekey kills old epoch)
  let pendingRekey = null;             // responder: { epoch, salt, prekey, rekeyRoot, offerEnv, offerLine }
  let pendingRekeyChallenge = null;    // initiator: { epoch, challenge, requestEnv, requestLine }
  let pendingConfirmLine = null;       // initiator: cached confirm wire line until responder ACKs new epoch

  // Metrics
  let duplicatesSuppressed = 0;
  let rekeysCompleted = 0;
  let replayedFrames = 0;

  let queue = Promise.resolve();
  const enqueue = (fn) => {
    const run = queue.then(fn, fn);
    queue = run.catch(() => {});
    return run;
  };

  const canRekey = () => {
    if (!flower || expectPeerFingerprint == null) return false;
    const s = getSuite(sessionSuiteId ?? flower.suite);
    return !!(s.sig && flower.identity?.pub && flower.identity?.priv);
  };

  const exportMeta = () => ({
    v: ENVELOPE_VERSION,
    epoch,
    nextSeq,
    peerAck,
    lastPeerSeq,
    recvSeqs: [...recvSeqs].sort((a, b) => a - b),
    unacked: [...unacked.values()].map(({ seq, epoch: ep, frame }) => ({ seq, epoch: ep, frame })),
    seenIds: [...seenIds.entries()],
    ...(pendingConfirmLine ? { pendingConfirmLine } : {}),
  });

  const hydrateFromActor = async () => {
    if (hydrated) return;
    const st = await actor.stats();
    sessionSuiteId = st.suite;
    if (sessionHybrid === null) sessionHybrid = !!st.hybrid;
    const saved = typeof actor.getMeta === "function" ? await actor.getMeta() : null;
    if (saved && saved.v === ENVELOPE_VERSION) {
      if (Number.isInteger(saved.epoch) && saved.epoch >= 0) epoch = saved.epoch;
      if (Number.isInteger(saved.nextSeq) && saved.nextSeq >= 1) nextSeq = saved.nextSeq;
      if (Number.isInteger(saved.peerAck) && saved.peerAck >= 0) peerAck = saved.peerAck;
      if (Number.isInteger(saved.lastPeerSeq) && saved.lastPeerSeq >= 0) lastPeerSeq = saved.lastPeerSeq;
      if (typeof saved.pendingConfirmLine === "string") pendingConfirmLine = saved.pendingConfirmLine;
      if (Array.isArray(saved.recvSeqs)) {
        for (const s of saved.recvSeqs) {
          if (Number.isInteger(s) && s > lastPeerSeq) recvSeqs.add(s);
        }
      }
      if (Array.isArray(saved.unacked)) {
        for (const item of saved.unacked) {
          if (item && Number.isInteger(item.seq) && item.frame) {
            unacked.set(item.seq, { seq: item.seq, epoch: item.epoch ?? epoch, frame: item.frame });
          }
        }
      }
      if (Array.isArray(saved.seenIds)) {
        for (const entry of saved.seenIds) {
          if (Array.isArray(entry) && typeof entry[0] === "string" && typeof entry[1] === "string") {
            seenIds.set(entry[0], entry[1]);
          }
        }
      }
    }
    hydrated = true;
  };

  const formatLine = (env) => {
    const line = JSON.stringify(env) + "\n";
    if (Buffer.byteLength(line, "utf8") > maxFrameBytes) {
      throw new Error(`outbound envelope exceeds ${maxFrameBytes} bytes`);
    }
    return line;
  };

  const makeAckEnvelope = () => ({
    v: ENVELOPE_VERSION,
    type: "ack",
    epoch,
    ack: lastPeerSeq,
  });

  const makeAckLine = () => formatLine(makeAckEnvelope());

  const makeMsgEnvelope = (entry) => ({
    v: ENVELOPE_VERSION,
    type: "msg",
    epoch: entry.epoch,
    seq: entry.seq,
    ack: lastPeerSeq,
    frame: entry.frame,
  });

  const pruneAcked = (ackSeq) => {
    const maxValid = nextSeq - 1;
    const bounded = Math.min(ackSeq, maxValid);
    let pruned = 0;
    if (bounded > peerAck) peerAck = bounded;
    for (const seq of [...unacked.keys()]) {
      if (seq <= peerAck) {
        unacked.delete(seq);
        unackedPlaintexts.delete(seq);
        pruned++;
      }
    }
    return pruned;
  };

  const recordPeerSeq = (seq) => {
    if (seq <= lastPeerSeq) return;
    if (seq === lastPeerSeq + 1) {
      lastPeerSeq = seq;
      while (recvSeqs.has(lastPeerSeq + 1)) {
        lastPeerSeq++;
        recvSeqs.delete(lastPeerSeq);
      }
    } else {
      recvSeqs.add(seq);
      while (recvSeqs.size > maxSeenIds) {
        const oldest = recvSeqs.values().next().value;
        recvSeqs.delete(oldest);
      }
    }
  };

  const recordSeenId = (idKey, tag) => {
    seenIds.set(idKey, tag);
    while (seenIds.size > maxSeenIds) {
      seenIds.delete(seenIds.keys().next().value);
    }
  };

  const resetEpochState = (newEpoch) => {
    const savedPlaintexts = [...unackedPlaintexts.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([, pt]) => pt);
    epoch = newEpoch;
    nextSeq = 1;
    peerAck = 0;
    lastPeerSeq = 0;
    recvSeqs.clear();
    unacked.clear();
    unackedPlaintexts.clear();
    seenIds.clear();
    return savedPlaintexts;
  };

  // Internal send helper (must run inside `enqueue` after `hydrateFromActor`).
  const sendInternal = async (plaintext) => {
    if (unacked.size >= maxUnacked) {
      throw new Error(`unacked outbound buffer reached limit (${maxUnacked})`);
    }
    let assignedSeq = null;
    let builtEnv = null;
    let builtLine = null;
    const prevNextSeq = nextSeq;

    try {
      const wirePlaintext = padBucketSize > 0 ? padPlaintext(plaintext, padBucketSize) : plaintext;
      await actor.send(wirePlaintext, {
        onEncrypted(frame) {
          assignedSeq = nextSeq;
          const entry = { seq: assignedSeq, epoch, frame };
          builtEnv = makeMsgEnvelope(entry);
          builtLine = formatLine(builtEnv); // validates maxFrameBytes BEFORE committing ratchet state!
          nextSeq = assignedSeq + 1;
          unacked.set(assignedSeq, entry);
          unackedPlaintexts.set(assignedSeq, plaintext);
          return exportMeta();
        },
      });
    } catch (err) {
      if (assignedSeq !== null && nextSeq !== prevNextSeq) {
        nextSeq = prevNextSeq;
        unacked.delete(assignedSeq);
        unackedPlaintexts.delete(assignedSeq);
      }
      throw err;
    }

    return { line: builtLine, envelope: builtEnv, seq: assignedSeq, epoch };
  };

  const buildRekeyRequest = (targetEpoch) => {
    const s = getSuite(sessionSuiteId);
    if (!canRekey()) throw new Error("authenticated rekey is not configured for this session");
    if (pendingRekeyChallenge && pendingRekeyChallenge.epoch >= targetEpoch) {
      return pendingRekeyChallenge;
    }
    const challenge = randomBytes(32).toString("base64");
    const body = {
      v: ENVELOPE_VERSION,
      type: "rekey",
      phase: "request",
      epoch: targetEpoch,
      challenge,
      hybrid: !!sessionHybrid,
      identity: flower.identity.pub,
    };
    const requestEnv = signRekeyBody(s, flower.identity, body);
    const requestLine = formatLine(requestEnv);
    pendingRekeyChallenge = { epoch: targetEpoch, challenge, requestEnv, requestLine };
    return pendingRekeyChallenge;
  };

  const buildRekeyOffer = async (targetEpoch, challenge = null) => {
    const s = getSuite(sessionSuiteId);
    if (!canRekey()) throw new Error("authenticated rekey is not configured for this session");
    if (pendingRekey && pendingRekey.epoch >= targetEpoch && pendingRekey.challenge === challenge) {
      return pendingRekey;
    }
    const prekey = responderPrekey(s.id, { hybrid: !!sessionHybrid });
    const bundle = prekeyBundle(flower.identity, prekey, s.id, { hybrid: !!sessionHybrid });
    const salt = randomBytes(32).toString("base64");
    const ownRoot = await actor.repairRoot?.(rekeySalt(salt), targetEpoch) ?? null;
    const rekeyRoot = ownRoot ?? deriveRekeyRoot(s, flower.rootKey, salt, targetEpoch);
    const body = {
      v: ENVELOPE_VERSION,
      type: "rekey",
      phase: "offer",
      epoch: targetEpoch,
      salt,
      challenge,
      hybrid: !!sessionHybrid,
      ...(ownRoot ? { root: "session" } : {}), // which secret `salt` goes with; signed
      bundle,
      identity: flower.identity.pub,
    };
    const offerEnv = signRekeyBody(s, flower.identity, body);
    const offerLine = formatLine(offerEnv);
    pendingRekey = { epoch: targetEpoch, salt, challenge, prekey, rekeyRoot, offerEnv, offerLine };
    return pendingRekey;
  };

  const handleRekeyEnvelope = async (env) => {
    const s = getSuite(sessionSuiteId);
    if (!canRekey()) {
      throw new Error("authenticated rekey is not configured for this session");
    }

    if (env.phase === "request") {
      if (role !== "responder") {
        throw new Error("only the responder can accept a rekey request");
      }
      verifyRekeyEnvelope(s, env, expectPeerFingerprint);
      if (env.hybrid !== !!sessionHybrid) {
        throw new Error(`rekey request hybrid mismatch (got ${env.hybrid}, expected ${!!sessionHybrid})`);
      }
      if (env.epoch <= epoch) {
        // Stale rekey request from an already-committed epoch -> ignore cleanly.
        return { kind: "stale", epoch, outboundLines: [] };
      }
      if (env.epoch > epoch + MAX_EPOCH_JUMP) {
        throw new Error("rekey request epoch jump out of bounds");
      }
      const offer = await buildRekeyOffer(env.epoch, env.challenge);
      return { kind: "rekey_offer", epoch: offer.epoch, outboundLines: [offer.offerLine] };
    }

    if (env.phase === "offer") {
      if (role !== "initiator") {
        throw new Error("only the initiator can accept a rekey offer");
      }
      verifyRekeyEnvelope(s, env, expectPeerFingerprint);
      if (env.hybrid !== !!sessionHybrid) {
        throw new Error(`rekey offer hybrid mismatch (got ${env.hybrid}, expected ${!!sessionHybrid})`);
      }
      if (!verifyPrekeyBundle(env.bundle, s.id)) {
        throw new Error("rekey offer prekey bundle signature is invalid");
      }
      if (env.bundle.identity !== env.identity) {
        throw new Error("rekey offer bundle identity does not match envelope signer");
      }
      if (!!env.bundle.hybrid !== !!sessionHybrid) {
        throw new Error("rekey offer prekey bundle hybrid flag mismatch");
      }
      if (env.epoch < epoch) {
        return { kind: "stale", epoch, outboundLines: [] };
      }
      if (env.epoch === epoch) {
        // Duplicate offer for an epoch we already committed: replay confirm if still pending.
        const out = pendingConfirmLine ? [pendingConfirmLine] : [];
        return { kind: "duplicate", duplicate: true, epoch, outboundLines: out };
      }
      if (env.epoch > epoch + MAX_EPOCH_JUMP) {
        throw new Error("rekey offer epoch jump out of bounds");
      }
      if (pendingRekeyChallenge && env.challenge !== null && env.challenge !== pendingRekeyChallenge.challenge) {
        throw new Error("rekey offer challenge does not match pending request");
      }

      let rekeyRoot;
      if (env.root === "session") {
        rekeyRoot = await actor.repairRoot?.(rekeySalt(env.salt), env.epoch) ?? null;
        if (!rekeyRoot) throw new Error("this session was made by a KEYflower before 0.4.0 and can't be repaired; pair again");
      } else if (env.root === undefined) {
        rekeyRoot = deriveRekeyRoot(s, flower.rootKey, env.salt, env.epoch);
      } else {
        throw new Error("rekey offer names an unknown root");
      }
      const freshState = initInitiator(rekeyRoot, env.bundle, {
        suite: s.id,
        peerIdentity: env.identity,
        identity: flower.identity, // the confirm below proves who we are, like a first message
      });
      const savedPlaintexts = resetEpochState(env.epoch);
      pendingRekeyChallenge = null;

      await actor.reload(freshState, { meta: exportMeta(), keepRepair: true });

      // Encrypt an authenticated confirmation frame inside the new epoch's ratchet
      // so the responder advances recvStep immediately and cryptographically confirms
      // our transition before committing.
      const confirmPayload = JSON.stringify({ rekeyConfirm: epoch, salt: env.salt });
      const confirmFrame = await actor.send(confirmPayload, {
        onEncrypted() {
          return exportMeta();
        },
      });
      const confirmEnv = {
        v: ENVELOPE_VERSION,
        type: "rekey",
        phase: "confirm",
        epoch,
        salt: env.salt,
        frame: confirmFrame,
      };
      const confirmLine = formatLine(confirmEnv);
      pendingConfirmLine = confirmLine;
      if (typeof actor.saveMeta === "function") await actor.saveMeta(exportMeta());
      rekeysCompleted++;

      const outboundLines = [confirmLine];
      for (const pt of savedPlaintexts) {
        const res = await sendInternal(pt);
        outboundLines.push(res.line);
      }

      return {
        kind: "rekey_committed",
        epoch,
        replayedCount: savedPlaintexts.length,
        outboundLines,
      };
    }

    if (env.phase === "confirm") {
      if (role !== "responder") {
        throw new Error("only the responder can accept a rekey confirm");
      }
      if (!pendingRekey) {
        if (env.epoch === epoch) {
          // Duplicate confirm for already-committed epoch -> re-send ACK so initiator clears pendingConfirmLine.
          return { kind: "duplicate", duplicate: true, epoch, outboundLines: [makeAckLine()] };
        }
        if (env.epoch < epoch) {
          return { kind: "stale", epoch, outboundLines: [] };
        }
        throw new Error("unexpected rekey confirm with no pending rekey offer");
      }
      if (env.epoch !== pendingRekey.epoch || env.salt !== pendingRekey.salt) {
        throw new Error("rekey confirm does not match pending rekey offer");
      }

      // Decrypt on a fresh candidate state derived from immutable prekey + rekeyRoot so
      // a tampered confirm frame can never corrupt pendingRekey.
      // The rekey root comes from the shared root, so it proves no identity: an offer
      // we made on our own (challenge null) could be answered by anyone who holds that
      // root. The confirm has to carry the pinned peer's signature.
      const candidate = initResponder(pendingRekey.rekeyRoot, pendingRekey.prekey, {
        suite: s.id,
        peer: { self: flower.identity.pub, expect: expectPeerFingerprint },
      });
      const plain = ratchetDecrypt(candidate, env.frame);
      let parsed;
      try { parsed = JSON.parse(plain); } catch { throw new Error("rekey confirm payload is not valid JSON"); }
      if (!parsed || parsed.rekeyConfirm !== pendingRekey.epoch || parsed.salt !== pendingRekey.salt) {
        throw new Error("rekey confirm payload mismatch");
      }

      const savedPlaintexts = resetEpochState(pendingRekey.epoch);
      pendingRekey = null;
      await actor.reload(candidate, { meta: exportMeta(), keepRepair: true });
      rekeysCompleted++;

      const outboundLines = [makeAckLine()];
      for (const pt of savedPlaintexts) {
        const res = await sendInternal(pt);
        outboundLines.push(res.line);
      }
      return {
        kind: "rekey_committed",
        epoch,
        replayedCount: savedPlaintexts.length,
        outboundLines,
      };
    }

    throw new Error(`unexpected rekey phase: ${env.phase}`);
  };

  return {
    send(plaintext) {
      return enqueue(async () => {
        await hydrateFromActor();
        return sendInternal(plaintext);
      });
    },

    recv(rawLineOrObj) {
      return enqueue(async () => {
        await hydrateFromActor();
        const env = parseEnvelopeLine(rawLineOrObj, maxFrameBytes);

        if (env.type === "rekey") {
          return handleRekeyEnvelope(env);
        }

        if (env.type === "ack") {
          if (env.epoch < epoch) {
            return { kind: "stale", epoch, outboundLines: [] };
          }
          if (env.epoch > epoch) {
            if (role === "responder" && pendingRekey && env.epoch === pendingRekey.epoch) {
              return { kind: "stale", epoch, outboundLines: [] };
            }
            // Peer moved to a newer epoch (e.g., after crash/partial state loss).
            if (canRekey() && autoRekeyOnChainLoss) {
              const nextEpoch = Math.max(epoch, env.epoch) + 1;
              if (role === "responder") {
                const offer = await buildRekeyOffer(nextEpoch, null);
                return { kind: "rekey_triggered", reason: "epoch_mismatch", epoch, outboundLines: [offer.offerLine] };
              }
              const req = buildRekeyRequest(nextEpoch);
              return { kind: "rekey_triggered", reason: "epoch_mismatch", epoch, outboundLines: [req.requestLine] };
            }
            return { kind: "stale", epoch, outboundLines: [] };
          }
          const hadConfirm = !!pendingConfirmLine;
          if (pendingConfirmLine) pendingConfirmLine = null;
          const pruned = pruneAcked(env.ack);
          if ((pruned > 0 || hadConfirm) && typeof actor.saveMeta === "function") {
            await actor.saveMeta(exportMeta());
          }
          return { kind: "ack", epoch, ack: env.ack, pruned, outboundLines: [] };
        }

        // env.type === "msg"
        if (env.epoch < epoch) {
          return { kind: "stale", epoch, seq: env.seq, outboundLines: [] };
        }
        if (env.epoch > epoch) {
          if (role === "responder" && pendingRekey && env.epoch === pendingRekey.epoch) {
            return { kind: "stale", epoch, seq: env.seq, outboundLines: [] };
          }
          if (canRekey() && autoRekeyOnChainLoss) {
            const nextEpoch = Math.max(epoch, env.epoch) + 1;
            if (role === "responder") {
              const offer = await buildRekeyOffer(nextEpoch, null);
              return { kind: "rekey_triggered", reason: "epoch_mismatch", epoch, outboundLines: [offer.offerLine] };
            }
            const req = buildRekeyRequest(nextEpoch);
            return { kind: "rekey_triggered", reason: "epoch_mismatch", epoch, outboundLines: [req.requestLine] };
          }
          throw new Error(`received msg for future epoch ${env.epoch} while on epoch ${epoch}`);
        }

        // Duplicate suppression by (epoch, header.pub, header.n) + tag check
        const idKey = makeSeenKey(env.epoch, env.frame.header);
        if (seenIds.has(idKey)) {
          if (seenIds.get(idKey) !== env.frame.tag) {
            throw new Error("duplicate frame header with mismatched authentication tag");
          }
          duplicatesSuppressed++;
          if (pendingConfirmLine) pendingConfirmLine = null;
          const pruned = pruneAcked(env.ack);
          if (pruned > 0 && typeof actor.saveMeta === "function") {
            await actor.saveMeta(exportMeta());
          }
          return {
            kind: "duplicate",
            duplicate: true,
            epoch,
            seq: env.seq,
            outboundLines: [makeAckLine()],
          };
        }

        // Decrypt atomically through the M1 actor; piggybacked ACK, seenIds, and
        // lastPeerSeq are ONLY updated inside onDecrypted (after GCM verifies!).
        let plaintext;
        try {
          await actor.recv(env.frame, {
            onDecrypted(rawPlain, msg) {
              const decoded = padBucketSize > 0
                ? unpadPlaintext(rawPlain, { required: true, bucketSize: padBucketSize })
                : rawPlain;
              plaintext = decoded;
              if (pendingConfirmLine) pendingConfirmLine = null;
              recordSeenId(idKey, msg.tag);
              recordPeerSeq(env.seq);
              pruneAcked(env.ack);
              return exportMeta();
            },
          });
        } catch (err) {
          const msgText = err?.message || String(err);
          const isMaxSkip = /too many skipped messages/i.test(msgText);
          if (isMaxSkip && canRekey() && autoRekeyOnChainLoss) {
            const targetEpoch = epoch + 1;
            if (role === "responder") {
              const offer = await buildRekeyOffer(targetEpoch, null);
              return {
                kind: "rekey_triggered",
                reason: "max_skip_exceeded",
                epoch,
                outboundLines: [offer.offerLine],
              };
            }
            const req = buildRekeyRequest(targetEpoch);
            return {
              kind: "rekey_triggered",
              reason: "max_skip_exceeded",
              epoch,
              outboundLines: [req.requestLine],
            };
          }
          throw err;
        }

        return {
          kind: "msg",
          plaintext,
          epoch,
          seq: env.seq,
          outboundLines: [makeAckLine()],
        };
      });
    },

    requestRekey(reason = "manual") {
      return enqueue(async () => {
        await hydrateFromActor();
        const targetEpoch = epoch + 1;
        if (role === "responder") {
          const offer = await buildRekeyOffer(targetEpoch, null);
          return { line: offer.offerLine, envelope: offer.offerEnv, epoch: offer.epoch, reason };
        }
        const req = buildRekeyRequest(targetEpoch);
        return { line: req.requestLine, envelope: req.requestEnv, epoch: req.epoch, reason };
      });
    },

    onReconnect() {
      return enqueue(async () => {
        await hydrateFromActor();
        const outboundLines = [];
        // Emit any pending rekey control frames FIRST so the peer commits the
        // target epoch before seeing ACKs or replayed frames from that epoch.
        if (pendingRekeyChallenge) outboundLines.push(pendingRekeyChallenge.requestLine);
        if (pendingRekey) outboundLines.push(pendingRekey.offerLine);
        if (pendingConfirmLine) outboundLines.push(pendingConfirmLine);
        outboundLines.push(makeAckLine());
        const entries = [...unacked.values()].sort((a, b) => a.seq - b.seq);
        for (const entry of entries) {
          outboundLines.push(formatLine(makeMsgEnvelope(entry)));
          replayedFrames++;
        }
        return { outboundLines, replayedFrames: entries.length, epoch };
      });
    },

    makeAckLine() {
      return enqueue(async () => {
        await hydrateFromActor();
        return makeAckLine();
      });
    },

    stats() {
      return enqueue(async () => {
        await hydrateFromActor();
        return {
          role,
          suite: sessionSuiteId,
          hybrid: !!sessionHybrid,
          epoch,
          nextSeq,
          peerAck,
          lastPeerSeq,
          unackedCount: unacked.size,
          unackedPlaintextCount: unackedPlaintexts.size,
          seenCount: seenIds.size,
          duplicatesSuppressed,
          rekeysCompleted,
          replayedFrames,
          padBucket: padBucketSize,
          pendingRekey: !!(pendingRekey || pendingRekeyChallenge || pendingConfirmLine),
          canRekey: canRekey(),
        };
      });
    },

    actor,
  };
}
