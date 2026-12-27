// KEYflower — serialized tunnel session actor with fast atomic checkpoints.
//
// Why this exists (MILESTONES.md M1):
//   1. `ratchetEncrypt` / `ratchetDecrypt` mutate session state in place, so
//      concurrent callers on one session must be serialized behind a single queue.
//   2. `session.mjs` `sealSession()` runs 600,000 PBKDF2-SHA384 iterations on
//      every save (~0.3 s/msg), which fits one-shot CLI commands but stalls live
//      RPC/agent streams. Here `sealSession()`/`openSession()` are reserved for
//      cold start and clean shutdown, while live checkpoints encrypt under a
//      per-session 32-byte wrapping key via `src/suite.mjs` `seal()`/`open()`.
//
// No algorithms are named here and `node:crypto` is not imported; everything
// cryptographic delegates to `src/suite.mjs`, `ratchet.mjs`, and `session.mjs`.

import { existsSync, readFileSync, statSync } from "node:fs";
import { suite as getSuite, stretch, seal, open, randomBytes } from "./suite.mjs";
import { ratchetEncrypt, ratchetDecrypt, sessionPeer, markPeerChecked, repairRoot } from "../ratchet.mjs";
import {
  serializeSession, deserializeSession, sealSession, openSession,
} from "../session.mjs";
import { writeAtomic, unlinkIfExists } from "./fs.mjs";

export const DEFAULT_MAX_FRAME_BYTES = 1024 * 1024; // 1 MiB ceiling before JSON.parse
const PREFIX_CKPT = "kf2ckpt:";
const MAX_ITERATIONS = 10_000_000;
const PERSIST_MODES = new Set(["every", "turn", "periodic", "manual"]);

// --- internal state helpers -------------------------------------------------

// Fast structural clone of a ratchet session so a failed `ratchetDecrypt()`
// (forged packet with a large header.n/pn) never leaves `Nr`/`CKr`/`skipped`
// mutated on the live session. KeyObjects are immutable and shared safely.
function cloneSessionState(st) {
  return {
    ...st,
    rootKey: Buffer.from(st.rootKey),
    CKs: st.CKs ? Buffer.from(st.CKs) : null,
    CKr: st.CKr ? Buffer.from(st.CKr) : null,
    repair: st.repair ? Buffer.from(st.repair) : null,
    self: st.self ? { ...st.self } : null,
    skipped: new Map(st.skipped),
  };
}

function zeroBuffer(buf) {
  if (Buffer.isBuffer(buf)) buf.fill(0);
}

function wipeSessionState(st) {
  if (!st) return;
  zeroBuffer(st.rootKey);
  zeroBuffer(st.CKs);
  zeroBuffer(st.CKr);
  zeroBuffer(st.repair);
  if (st.skipped instanceof Map) {
    for (const v of st.skipped.values()) zeroBuffer(v);
    st.skipped.clear();
  }
}

function validateKdfHeader(s, kdf) {
  if (!kdf || typeof kdf !== "object") throw new Error("checkpoint header is missing KDF params");
  if (kdf.kind !== s.stretch.kind) throw new Error("checkpoint header names an unexpected passphrase KDF");
  if (s.stretch.hash != null && kdf.hash !== s.stretch.hash) {
    throw new Error("checkpoint header names an unexpected KDF hash");
  }
  if (s.stretch.iterations != null && !(Number.isInteger(kdf.iterations) && kdf.iterations <= MAX_ITERATIONS)) {
    throw new Error("checkpoint header work factor out of range");
  }
}

// --- wire frame bounds & validation -----------------------------------------

export function parseWireFrame(input, maxFrameBytes = DEFAULT_MAX_FRAME_BYTES) {
  if (!Number.isInteger(maxFrameBytes) || maxFrameBytes <= 0) {
    throw new RangeError("maxFrameBytes must be a positive integer");
  }
  let msg;
  if (typeof input === "string") {
    if (Buffer.byteLength(input, "utf8") > maxFrameBytes) {
      throw new Error(`wire frame exceeds ${maxFrameBytes} bytes`);
    }
    const trimmed = input.trim();
    if (!trimmed) throw new Error("empty wire frame");
    msg = JSON.parse(trimmed);
  } else if (Buffer.isBuffer(input) || input instanceof Uint8Array) {
    if (input.byteLength > maxFrameBytes) {
      throw new Error(`wire frame exceeds ${maxFrameBytes} bytes`);
    }
    const trimmed = Buffer.from(input.buffer, input.byteOffset, input.byteLength).toString("utf8").trim();
    if (!trimmed) throw new Error("empty wire frame");
    msg = JSON.parse(trimmed);
  } else if (input && typeof input === "object" && !Array.isArray(input)) {
    msg = input;
  } else {
    throw new TypeError("wire frame must be a JSON string, Buffer, Uint8Array, or object");
  }

  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    throw new Error("wire frame must decode to a JSON object");
  }
  const { header } = msg;
  if (!header || typeof header !== "object" || Array.isArray(header)) {
    throw new Error("wire frame is missing header");
  }
  if (typeof header.pub !== "string" || !header.pub) {
    throw new Error("wire frame header.pub must be a non-empty string");
  }
  if (!Number.isInteger(header.n) || header.n < 0 || !Number.isInteger(header.pn) || header.pn < 0) {
    throw new Error("wire frame header counters must be non-negative integers");
  }
  if (typeof msg.ciphertext !== "string" || typeof msg.tag !== "string") {
    throw new Error("wire frame is missing ciphertext or tag");
  }
  return msg;
}

// --- fast checkpoint envelope (single PBKDF2 unwrap, AEAD-only per save) ----

export function createCheckpointContext(suiteId, passphrase) {
  if (typeof passphrase !== "string") throw new TypeError("passphrase must be a string");
  const s = getSuite(suiteId);
  const wrapKey = randomBytes(32);
  const wkSalt = randomBytes(32);
  const wkNonce = randomBytes(12);
  const wkHdr = Buffer.from(JSON.stringify({ v: s.id, kdf: s.stretch }), "utf8");
  const wkHlen = Buffer.alloc(2);
  wkHlen.writeUInt16BE(wkHdr.length, 0);
  const wkAad = Buffer.concat([wkHlen, wkHdr]);
  const { ciphertext: wkCt, tag: wkTag } = seal(s, stretch(s, passphrase, wkSalt), wkNonce, wrapKey, wkAad);

  const header = Buffer.from(JSON.stringify({
    v: s.id,
    kdf: s.stretch,
    wkHdr: wkHdr.toString("base64"),
    wkSalt: wkSalt.toString("base64"),
    wkNonce: wkNonce.toString("base64"),
    wkTag: wkTag.toString("base64"),
    wkCt: wkCt.toString("base64"),
  }), "utf8");
  const hlen = Buffer.alloc(2);
  hlen.writeUInt16BE(header.length, 0);
  const aad = Buffer.concat([hlen, header]);
  return { suite: s.id, wrapKey, aad };
}

export function sealCheckpoint(ctx, st, meta = null) {
  if (!ctx || !Buffer.isBuffer(ctx.wrapKey)) throw new TypeError("invalid checkpoint context");
  if (st.suite !== ctx.suite) throw new Error("checkpoint suite does not match session suite");
  const s = getSuite(ctx.suite);
  const serialized = serializeSession(st);
  if (meta !== null && meta !== undefined) serialized._meta = meta;
  const payload = Buffer.from(JSON.stringify(serialized), "utf8");
  const nonce = randomBytes(12);
  const { ciphertext, tag } = seal(s, ctx.wrapKey, nonce, payload, ctx.aad);
  return PREFIX_CKPT + Buffer.concat([ctx.aad, nonce, tag, ciphertext]).toString("base64");
}

export function openCheckpoint(blob, passphrase) {
  if (typeof passphrase !== "string") throw new TypeError("passphrase must be a string");
  const trimmed = String(blob).trim();
  if (!trimmed.startsWith(PREFIX_CKPT)) throw new Error("not a KEYflower tunnel checkpoint");
  const buf = Buffer.from(trimmed.slice(PREFIX_CKPT.length), "base64");
  if (buf.length < 2) throw new Error("truncated checkpoint header");
  const hlen = buf.readUInt16BE(0);
  if (buf.length < 2 + hlen + 12 + 16) throw new Error("truncated checkpoint envelope");
  const aad = buf.subarray(0, 2 + hlen);
  const header = JSON.parse(buf.subarray(2, 2 + hlen).toString("utf8"));
  const s = getSuite(header.v); // also enforces CNSA-only policy
  validateKdfHeader(s, header.kdf);

  const wkHdr = Buffer.from(String(header.wkHdr ?? ""), "base64");
  const wkParsed = JSON.parse(wkHdr.toString("utf8"));
  if (wkParsed.v !== s.id) throw new Error("checkpoint wrapping header suite mismatch");
  validateKdfHeader(s, wkParsed.kdf);
  const wkHlen = Buffer.alloc(2);
  wkHlen.writeUInt16BE(wkHdr.length, 0);
  const wkAad = Buffer.concat([wkHlen, wkHdr]);

  const wkSalt = Buffer.from(String(header.wkSalt ?? ""), "base64");
  const wkNonce = Buffer.from(String(header.wkNonce ?? ""), "base64");
  const wkTag = Buffer.from(String(header.wkTag ?? ""), "base64");
  const wkCt = Buffer.from(String(header.wkCt ?? ""), "base64");
  const wrapKey = open(s, stretch(s, passphrase, wkSalt, wkParsed.kdf), wkNonce, wkCt, wkTag, wkAad);
  if (wrapKey.length !== 32) throw new Error("unexpected checkpoint wrapping key length");

  let q = 2 + hlen;
  const nonce = buf.subarray(q, q + 12); q += 12;
  const tag = buf.subarray(q, q + 16); q += 16;
  const ct = buf.subarray(q);
  const payload = JSON.parse(open(s, wrapKey, nonce, ct, tag, aad).toString("utf8"));
  if (payload.suite !== s.id) throw new Error("checkpoint payload suite does not match its header");
  return {
    state: deserializeSession(payload),
    context: { suite: s.id, wrapKey, aad },
    meta: payload._meta ?? null,
  };
}

// --- serialized tunnel session actor ----------------------------------------

export function createTunnelActor({
  state: initialState,
  sessionFile = null,
  checkpointFile = sessionFile ? `${sessionFile}.ckpt` : null,
  passphrase = null,
  persist = "every",
  checkpointEvery = 1,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  checkpointContext = null,
  initialMeta = null,
  onFirstMessage = null, // called once, before the message that opens a waiting session is accepted; throw to refuse
} = {}) {
  if (!initialState || typeof initialState !== "object") {
    throw new TypeError("createTunnelActor requires an initial session state");
  }
  if (!PERSIST_MODES.has(persist)) {
    throw new RangeError(`invalid persist mode "${persist}" (expected: every, turn, periodic, manual)`);
  }
  if (!Number.isInteger(checkpointEvery) || checkpointEvery <= 0) {
    throw new RangeError("checkpointEvery must be a positive integer");
  }
  if ((sessionFile || checkpointFile) && typeof passphrase !== "string") {
    throw new TypeError("passphrase is required when sessionFile or checkpointFile is set");
  }

  let state = cloneSessionState(initialState);
  let ckptCtx = checkpointContext;
  let meta = initialMeta ?? null;
  let opsSinceCheckpoint = 0;
  let closed = false;
  let queue = Promise.resolve();

  const enqueue = (fn) => {
    const run = queue.then(fn, fn);
    queue = run.catch(() => {});
    return run;
  };

  const ensureOpen = () => {
    if (closed) throw new Error("tunnel session actor is closed");
  };

  const ensureContext = () => {
    if (!ckptCtx || ckptCtx.suite !== state.suite) {
      zeroBuffer(ckptCtx?.wrapKey);
      ckptCtx = createCheckpointContext(state.suite, passphrase);
    }
    return ckptCtx;
  };

  const writeCheckpointNow = () => {
    if (!checkpointFile) {
      opsSinceCheckpoint = 0;
      return;
    }
    const blob = sealCheckpoint(ensureContext(), state, meta);
    writeAtomic(checkpointFile, blob, 0o600);
    opsSinceCheckpoint = 0;
  };

  const maybePersist = (isTurn) => {
    opsSinceCheckpoint++;
    if (!checkpointFile) return;
    if (persist === "every") return writeCheckpointNow();
    if (persist === "turn" && isTurn) return writeCheckpointNow();
    if (persist === "periodic" && opsSinceCheckpoint >= checkpointEvery) return writeCheckpointNow();
  };

  return {
    send(plaintext, opts = null) {
      return enqueue(async () => {
        ensureOpen();
        const candidate = cloneSessionState(state);
        const isTurn = !!candidate.needSendStep;
        const msg = ratchetEncrypt(candidate, plaintext);
        if (opts && typeof opts.onEncrypted === "function") {
          const nextMeta = opts.onEncrypted(msg);
          if (nextMeta !== undefined) meta = nextMeta;
        }
        state = candidate;
        maybePersist(isTurn);
        return msg;
      });
    },

    sendLine(plaintext, opts = null) {
      return enqueue(async () => {
        ensureOpen();
        const candidate = cloneSessionState(state);
        const isTurn = !!candidate.needSendStep;
        const msg = ratchetEncrypt(candidate, plaintext);
        const line = JSON.stringify(msg) + "\n";
        if (Buffer.byteLength(line, "utf8") > maxFrameBytes) {
          throw new Error(`outbound wire frame exceeds ${maxFrameBytes} bytes`);
        }
        if (opts && typeof opts.onEncrypted === "function") {
          const nextMeta = opts.onEncrypted(msg);
          if (nextMeta !== undefined) meta = nextMeta;
        }
        state = candidate;
        maybePersist(isTurn);
        return line;
      });
    },

    recv(rawOrMsg, opts = null) {
      return enqueue(async () => {
        ensureOpen();
        const msg = parseWireFrame(rawOrMsg, maxFrameBytes);
        const candidate = cloneSessionState(state);
        const plain = ratchetDecrypt(candidate, msg);
        const isTurn = candidate.peerPubWire !== state.peerPubWire;
        if (state.gate && onFirstMessage) onFirstMessage(msg.header.pub, state.gate.id ?? null);
        if (opts && typeof opts.onDecrypted === "function") {
          const nextMeta = opts.onDecrypted(plain, msg);
          if (nextMeta !== undefined) meta = nextMeta;
        }
        state = candidate;
        maybePersist(isTurn);
        return plain;
      });
    },

    getMeta() {
      return enqueue(async () => (meta === null ? null : structuredClone(meta)));
    },

    saveMeta(nextMeta, { persistNow = true } = {}) {
      return enqueue(async () => {
        ensureOpen();
        meta = nextMeta ?? null;
        if (persistNow && checkpointFile) writeCheckpointNow();
      });
    },

    checkpoint() {
      return enqueue(async () => {
        ensureOpen();
        writeCheckpointNow();
      });
    },

    reload(freshState = null, opts = null) {
      return enqueue(async () => {
        ensureOpen();
        if (freshState) {
          const next = cloneSessionState(freshState);
          // a repaired session keeps the repair secret it started with
          if (opts?.keepRepair && state.repair) next.repair = Buffer.from(state.repair);
          wipeSessionState(state);
          state = next;
          if (opts && "meta" in opts) meta = opts.meta ?? null;
          zeroBuffer(ckptCtx?.wrapKey);
          ckptCtx = null;
          opsSinceCheckpoint = 0;
          if (checkpointFile) writeCheckpointNow();
          return;
        }
        if (!sessionFile && !checkpointFile) {
          throw new Error("reload() without freshState requires sessionFile or checkpointFile");
        }
        const loaded = loadLatestState({ sessionFile, checkpointFile, passphrase });
        wipeSessionState(state);
        state = loaded.state;
        meta = loaded.meta ?? null;
        zeroBuffer(ckptCtx?.wrapKey);
        ckptCtx = loaded.context;
        opsSinceCheckpoint = 0;
      });
    },

    // The root for a repair (rekey), or null if this session can't make one.
    repairRoot(salt, epoch) {
      return enqueue(async () => { ensureOpen(); return repairRoot(state, salt, epoch); });
    },

    stats() {
      return enqueue(async () => ({
        suite: state.suite,
        hybrid: !!state.hybrid,
        Ns: state.Ns,
        Nr: state.Nr,
        PN: state.PN,
        needSendStep: !!state.needSendStep,
        skippedCount: state.skipped.size,
        opsSinceCheckpoint,
        closed,
        peer: sessionPeer(state), // who is at the other end, and whether that was checked
      }));
    },

    // Record that this session's peer was compared with a pin (throws on a mismatch).
    confirmPeer(peerFingerprint) {
      return enqueue(async () => {
        ensureOpen();
        const candidate = cloneSessionState(state);
        markPeerChecked(candidate, peerFingerprint);
        state = candidate;
        if (checkpointFile) writeCheckpointNow();
      });
    },

    close() {
      return enqueue(async () => {
        if (closed) return;
        if (sessionFile) {
          writeAtomic(sessionFile, sealSession(state, passphrase), 0o600);
        }
        if (checkpointFile) {
          unlinkIfExists(checkpointFile);
        }
        closed = true;
        zeroBuffer(ckptCtx?.wrapKey);
        ckptCtx = null;
        wipeSessionState(state);
      });
    },
  };
}

function loadLatestState({ sessionFile, checkpointFile, passphrase }) {
  const hasCkpt = !!(checkpointFile && existsSync(checkpointFile));
  const hasSess = !!(sessionFile && existsSync(sessionFile));
  if (hasCkpt && (!hasSess || statSync(checkpointFile).mtimeMs >= statSync(sessionFile).mtimeMs)) {
    return openCheckpoint(readFileSync(checkpointFile, "utf8"), passphrase);
  }
  if (hasSess) {
    return { state: openSession(readFileSync(sessionFile, "utf8"), passphrase), context: null, meta: null };
  }
  return null;
}

export function openTunnelSession({
  sessionFile = null,
  checkpointFile = sessionFile ? `${sessionFile}.ckpt` : null,
  passphrase = null,
  initialState = null,
  ...opts
} = {}) {
  if ((sessionFile || checkpointFile) && typeof passphrase !== "string") {
    throw new TypeError("openTunnelSession requires passphrase when sessionFile or checkpointFile is set");
  }
  const existing = loadLatestState({ sessionFile, checkpointFile, passphrase });
  if (existing) {
    return createTunnelActor({
      ...opts,
      state: existing.state,
      sessionFile,
      checkpointFile,
      passphrase,
      checkpointContext: existing.context,
      initialMeta: existing.meta ?? null,
    });
  }
  if (!initialState) {
    throw new Error(`no tunnel session or checkpoint found${sessionFile ? ` at ${sessionFile}` : ""}`);
  }
  if (sessionFile) {
    writeAtomic(sessionFile, sealSession(initialState, passphrase), 0o600);
  }
  return createTunnelActor({
    ...opts,
    state: initialState,
    sessionFile,
    checkpointFile,
    passphrase,
  });
}
