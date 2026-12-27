// KEYflower — concurrent stdio MCP bridge over the M1 tunnel session actor.
//
// MILESTONES.md M2:
//   Wraps newline-delimited JSON-RPC (MCP stdio) over arbitrary byte streams
//   using KEYflower's post-quantum double ratchet without modifying the MCP
//   host or server. Both directions (wire -> plaintext and plaintext -> wire)
//   run CONCURRENTLY through the single-writer M1 actor queue, with stream
//   backpressure, pre-JSON.parse line byte bounds, and strict stderr isolation.
//
// Honesty:
//   - The ratchet in ratchet.mjs is an unaudited implementation of a known pattern.
//   - Stock Node 24 has no FIPS 140-3 validated module.
//   - Headers expose message counters / turn steps in the clear (authenticated as
//     AAD, not encrypted) and ciphertext length reflects plaintext length.
//
// No algorithms are named here and `node:crypto` is not imported; all crypto
// delegates to `src/suite.mjs`, `keyflower.mjs`, `ratchet.mjs`, and
// `src/tunnel-session.mjs`.

import { spawn } from "node:child_process";
import { suite as getSuite, pubToWire } from "../src/suite.mjs";
import { identityFingerprint } from "../keyflower.mjs";
import {
  responderPrekey, prekeyBundle, verifyPrekeyBundle, initInitiator, initResponder,
} from "../ratchet.mjs";
import {
  DEFAULT_MAX_FRAME_BYTES, createTunnelActor, openTunnelSession,
} from "../src/tunnel-session.mjs";
import { createReliableSession } from "./reliable-frame.mjs";
import { buildPolicyDeniedResponse } from "./mcp-policy.mjs";
import {
  DEFAULT_PAD_BUCKET, validatePadBucket, padPlaintext, unpadPlaintext,
} from "./padding.mjs";

export const DEFAULT_MAX_LINE_BYTES = 512 * 1024; // 512 KiB plaintext JSON-RPC ceiling
export { DEFAULT_MAX_FRAME_BYTES, createReliableSession };

function normalizeFingerprint(fp) {
  return String(fp).replace(/\s+/g, "").toLowerCase();
}

// --- standardized session bootstrap helpers ---------------------------------

// Create a responder tunnel session + signed prekey invite from an already-
// pollinated flower (its rootKey is the shared root by default, or pass an
// explicit `sharedRoot` / `prekey` for garden-backed domain-separated edges).
// `expectPeerFingerprint` says who may connect: the first message must carry that
// identity's signature (ratchet.mjs, WHO SPEAKS FIRST). Without it this refuses;
// `allowUnpinned: true` accepts whoever holds the shared root, also a peer too old
// to prove who it is.
export function createResponderBridgeSession({
  flower,
  sharedRoot = null,
  prekey: providedPrekey = null,
  hybrid = false,
  expectPeerFingerprint = null,
  allowUnpinned = false,
  ...actorOpts // also onFirstMessage (tunnel/lifecycle.mjs, usedMessageLog): give it when `prekey` is used again
} = {}) {
  if (!flower || !Buffer.isBuffer(flower.rootKey)) {
    throw new TypeError("createResponderBridgeSession requires a pollinated flower");
  }
  const root = sharedRoot ?? flower.rootKey;
  if (!Buffer.isBuffer(root) && !(root instanceof Uint8Array)) {
    throw new TypeError("createResponderBridgeSession sharedRoot must be a Buffer or Uint8Array");
  }
  const s = getSuite(flower.suite);
  if (hybrid && !s.sig) {
    throw new Error(`hybrid mode requires a signed suite (v2+); flower is suite v${s.id}`);
  }
  if (hybrid && providedPrekey && !providedPrekey.dh) {
    throw new Error("hybrid mode requires a prekey carrying a hybrid DH half");
  }
  if (s.sig && expectPeerFingerprint == null && !allowUnpinned) {
    throw new Error("tunnel responder requires expectPeerFingerprint: the identity that may connect (refusing silent TOFU)");
  }
  const prekey = providedPrekey || responderPrekey(s.id, { hybrid });
  const initialState = initResponder(Buffer.from(root), prekey, {
    suite: s.id,
    peer: s.sig ? { self: flower.identity.pub, expect: expectPeerFingerprint, required: !allowUnpinned } : null,
  });
  const invite = s.sig
    ? prekeyBundle(flower.identity, prekey, s.id, { hybrid })
    : { v: s.id, prekey: pubToWire(prekey.publicKey) };
  const actor = actorOpts.sessionFile || actorOpts.checkpointFile
    ? openTunnelSession({ ...actorOpts, initialState })
    : createTunnelActor({ ...actorOpts, state: initialState });
  return {
    actor,
    invite,
    fingerprint: s.sig ? identityFingerprint(flower) : null,
    suite: s.id,
    hybrid: !!initialState.hybrid,
  };
}

// Create an initiator tunnel session from an already-pollinated flower (or
// explicit garden `sharedRoot`) and the responder's invite, enforcing
// signature verification and identity pinning (`expectPeerFingerprint` or
// `peerIdentity`) via KEYflower's existing APIs. Without a pin it refuses, like
// handshake.mjs: `allowUnpinned: true` is the explicit way round.
export function createInitiatorBridgeSession({
  flower,
  sharedRoot = null,
  invite,
  expectPeerFingerprint = null,
  peerIdentity = null,
  allowUnpinned = false,
  ...actorOpts
} = {}) {
  if (!flower || !Buffer.isBuffer(flower.rootKey)) {
    throw new TypeError("createInitiatorBridgeSession requires a pollinated flower");
  }
  const root = sharedRoot ?? flower.rootKey;
  if (!Buffer.isBuffer(root) && !(root instanceof Uint8Array)) {
    throw new TypeError("createInitiatorBridgeSession sharedRoot must be a Buffer or Uint8Array");
  }
  if (!invite || typeof invite !== "object") {
    throw new TypeError("createInitiatorBridgeSession requires a responder invite object");
  }
  const s = getSuite(flower.suite);
  let peerFingerprint = null;
  let peerPrekey = invite.prekey;

  if (s.sig) {
    if (!verifyPrekeyBundle(invite, s.id)) {
      throw new Error("peer prekey bundle is missing or its signature is invalid");
    }
    peerFingerprint = identityFingerprint(invite);
    if (!allowUnpinned && expectPeerFingerprint == null && peerIdentity == null) {
      throw new Error("tunnel initiator requires pinning the peer via expectPeerFingerprint or peerIdentity (refusing silent TOFU)");
    }
    if (expectPeerFingerprint != null) {
      if (!peerFingerprint || normalizeFingerprint(peerFingerprint) !== normalizeFingerprint(expectPeerFingerprint)) {
        throw new Error(
          `peer identity fingerprint is ${peerFingerprint ?? "missing"}, expected ${expectPeerFingerprint}`
        );
      }
    }
    peerPrekey = invite;
  }

  const initialState = initInitiator(Buffer.from(root), peerPrekey, {
    suite: s.id,
    ...(peerIdentity != null ? { peerIdentity } : {}),
    ...(s.sig ? { identity: flower.identity, peerChecked: expectPeerFingerprint != null } : {}),
  });
  const actor = actorOpts.sessionFile || actorOpts.checkpointFile
    ? openTunnelSession({ ...actorOpts, initialState })
    : createTunnelActor({ ...actorOpts, state: initialState });
  return {
    actor,
    peerFingerprint,
    suite: s.id,
    hybrid: !!initialState.hybrid,
  };
}

// --- bounded line reader & backpressure writer ------------------------------

// Stream-safe newline-delimited reader that enforces `maxBytes` BEFORE
// buffering an unbounded line or invoking `JSON.parse`, while preserving full
// backpressure via async iteration.
export async function pumpBoundedLines(readable, { maxBytes, onLine, shouldStop = () => false }) {
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) {
    throw new RangeError("maxBytes must be a positive integer");
  }
  let chunks = [];
  let pendingBytes = 0;

  const flushSegment = async (buf) => {
    if (shouldStop()) return;
    // Strip a single trailing CR (\r\n)
    const cleanBuf = buf.length > 0 && buf[buf.length - 1] === 0x0d
      ? buf.subarray(0, buf.length - 1)
      : buf;
    if (cleanBuf.length === 0) return;
    const line = cleanBuf.toString("utf8");
    if (!line.trim()) return;
    await onLine(line);
  };

  for await (const raw of readable) {
    if (shouldStop()) break;
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      if (shouldStop()) break;
      const nl = buf.indexOf(0x0a, offset);
      if (nl === -1) {
        const piece = buf.subarray(offset);
        pendingBytes += piece.length;
        if (pendingBytes > maxBytes) {
          throw new Error(`stream line exceeds ${maxBytes} bytes`);
        }
        chunks.push(piece);
        break;
      }
      const piece = buf.subarray(offset, nl);
      if (pendingBytes + piece.length > maxBytes) {
        throw new Error(`stream line exceeds ${maxBytes} bytes`);
      }
      const fullLine = chunks.length === 0
        ? piece
        : Buffer.concat([...chunks, piece], pendingBytes + piece.length);
      chunks = [];
      pendingBytes = 0;
      await flushSegment(fullLine);
      offset = nl + 1;
    }
  }

  if (!shouldStop() && pendingBytes > 0) {
    const trailing = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, pendingBytes);
    chunks = [];
    pendingBytes = 0;
    await flushSegment(trailing);
  }
}

// Write a string/Buffer to a Node Writable stream, respecting highWaterMark
// backpressure without hanging if the target errors or closes mid-drain.
export function writeWithBackpressure(writable, data) {
  return new Promise((resolve, reject) => {
    if (writable.destroyed || writable.writableEnded) {
      reject(new Error("target stream is closed"));
      return;
    }
    const onError = (err) => { cleanup(); reject(err); };
    const onClose = () => { cleanup(); reject(new Error("target stream closed before drain")); };
    const onDrain = () => { cleanup(); resolve(); };
    const cleanup = () => {
      writable.off("error", onError);
      writable.off("close", onClose);
      writable.off("drain", onDrain);
    };
    writable.once("error", onError);
    if (writable.write(data)) {
      cleanup();
      resolve();
    } else {
      writable.once("close", onClose);
      writable.once("drain", onDrain);
    }
  });
}

function validatePlainJsonLine(line, label) {
  if (line.includes("\n") || line.includes("\r")) {
    throw new Error(`${label} must be a single newline-free line`);
  }
  const parsed = JSON.parse(line);
  if (!parsed || typeof parsed !== "object") {
    throw new Error(`${label} must decode to a JSON object or array`);
  }
  return line;
}

function normalizeDecryptedLine(plain, maxLineBytes, validateJson) {
  let clean = plain;
  if (clean.endsWith("\r\n")) clean = clean.slice(0, -2);
  else if (clean.endsWith("\n")) clean = clean.slice(0, -1);
  if (Buffer.byteLength(clean, "utf8") > maxLineBytes) {
    throw new Error(`decrypted JSON-RPC payload exceeds ${maxLineBytes} bytes`);
  }
  if (clean.includes("\n") || clean.includes("\r")) {
    throw new Error("decrypted JSON-RPC payload contains embedded newline");
  }
  if (validateJson) validatePlainJsonLine(clean, "decrypted JSON-RPC payload");
  return clean;
}

function writeDiag(stderr, tag, message) {
  if (!stderr || stderr.destroyed || stderr.writableEnded) return;
  try { stderr.write(`[kf-mcp:${tag}] ${message}\n`); } catch {}
}

// --- concurrent bidirectional stream bridge ---------------------------------

export function startStreamBridge({
  actor,
  plainIn,
  plainOut,
  transportIn,
  transportOut,
  label = "bridge",
  maxLineBytes = DEFAULT_MAX_LINE_BYTES,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  validateJson = true,
  abortOnDecryptError = true,
  closeTransportOnPlainEnd = true,
  closePlainOnTransportEnd = true,
  closeActorOnExit = false,
  policy = null,
  peerFingerprint = null,
  onPolicyDecision = null,
  padBucket = DEFAULT_PAD_BUCKET,
  stderr = process.stderr,
  onError = null,
} = {}) {
  if (!actor || typeof actor.sendLine !== "function" || typeof actor.recv !== "function") {
    throw new TypeError("startStreamBridge requires a tunnel session actor from src/tunnel-session.mjs");
  }
  if (!plainIn || !plainOut || !transportIn || !transportOut) {
    throw new TypeError("startStreamBridge requires plainIn, plainOut, transportIn, and transportOut streams");
  }
  if (policy != null && typeof policy.authorize !== "function") {
    throw new TypeError("policy must be a compiled MCP policy from tunnel/mcp-policy.mjs");
  }
  const padBucketSize = validatePadBucket(padBucket);

  let stopped = false;
  let fatalError = null;
  let framesSent = 0;
  let framesReceived = 0;
  let decryptErrors = 0;
  let policyDenials = 0;

  // Guard against uncaught EPIPE on outbound pipes during shutdown/abort.
  const swallowLateError = () => {};
  plainOut.on("error", swallowLateError);
  transportOut.on("error", swallowLateError);

  const safeEnd = (s) => {
    try {
      if (s && !s.destroyed && !s.writableEnded) s.end();
    } catch {}
  };

  const abortStreams = (err) => {
    if (!fatalError) fatalError = err;
    stopped = true;
    for (const s of [plainIn, transportIn]) {
      try { if (s && !s.destroyed) s.destroy(); } catch {}
    }
    safeEnd(plainOut);
    safeEnd(transportOut);
  };

  // Pump 1 (concurrent): plaintext JSON-RPC -> actor.sendLine -> encrypted wire
  const plainToWire = (async () => {
    try {
      await pumpBoundedLines(plainIn, {
        maxBytes: maxLineBytes,
        shouldStop: () => stopped,
        onLine: async (line) => {
          if (validateJson) validatePlainJsonLine(line, "outbound JSON-RPC line");
          const payload = padBucketSize > 0 ? padPlaintext(line, padBucketSize) : line;
          const wireLine = await actor.sendLine(payload);
          await writeWithBackpressure(transportOut, wireLine);
          framesSent++;
        },
      });
      if (!stopped && closeTransportOnPlainEnd) safeEnd(transportOut);
    } catch (err) {
      if (stopped) return;
      writeDiag(stderr, label, `outbound error: ${err?.message || String(err)}`);
      onError?.(err, "outbound");
      abortStreams(err);
      throw err;
    }
  })();

  // Pump 2 (concurrent): encrypted wire -> actor.recv -> plaintext JSON-RPC
  const wireToPlain = (async () => {
    try {
      await pumpBoundedLines(transportIn, {
        maxBytes: maxFrameBytes,
        shouldStop: () => stopped,
        onLine: async (wireLine) => {
          let plain;
          try {
            plain = await actor.recv(wireLine);
          } catch (err) {
            decryptErrors++;
            writeDiag(stderr, label, `decrypt rejected frame: ${err?.message || String(err)}`);
            onError?.(err, "inbound");
            if (abortOnDecryptError) throw err;
            return; // M1 actor already rolled back state atomically; drop forged frame
          }
          if (padBucketSize > 0) {
            plain = unpadPlaintext(plain, { required: true, bucketSize: padBucketSize });
          }
          const clean = normalizeDecryptedLine(plain, maxLineBytes, validateJson);
          if (policy) {
            const decision = policy.authorize(peerFingerprint, clean);
            onPolicyDecision?.(decision, clean);
            if (!decision.allowed) {
              policyDenials++;
              writeDiag(
                stderr,
                label,
                `policy denied (peer=${decision.peer ?? "unknown"}, method=${decision.method ?? "?"}, target=${decision.target ?? "-"}): ${decision.reason}`
              );
              const denyResp = buildPolicyDeniedResponse(clean, decision);
              if (denyResp) {
                const denyJson = JSON.stringify(denyResp);
                const denyPayload = padBucketSize > 0 ? padPlaintext(denyJson, padBucketSize) : denyJson;
                const denyWire = await actor.sendLine(denyPayload);
                await writeWithBackpressure(transportOut, denyWire);
                framesSent++;
              }
              return;
            }
          }
          await writeWithBackpressure(plainOut, `${clean}\n`);
          framesReceived++;
        },
      });
      if (!stopped && closePlainOnTransportEnd) safeEnd(plainOut);
    } catch (err) {
      if (stopped) return;
      if (!fatalError) {
        writeDiag(stderr, label, `inbound error: ${err?.message || String(err)}`);
        onError?.(err, "inbound");
      }
      abortStreams(err);
      throw err;
    }
  })();

  const done = Promise.allSettled([plainToWire, wireToPlain]).then(async (results) => {
    plainOut.off("error", swallowLateError);
    transportOut.off("error", swallowLateError);
    if (closeActorOnExit) {
      try { await actor.close(); } catch {}
    }
    const rejected = results.find((r) => r.status === "rejected");
    if (fatalError) throw fatalError;
    if (rejected) throw rejected.reason;
    return { framesSent, framesReceived, decryptErrors, policyDenials };
  });

  return {
    actor,
    done,
    stop() {
      stopped = true;
      for (const s of [plainIn, transportIn]) {
        try { if (s && !s.destroyed) s.destroy(); } catch {}
      }
      safeEnd(plainOut);
      safeEnd(transportOut);
    },
    metrics() {
      return { framesSent, framesReceived, decryptErrors, policyDenials, stopped };
    },
  };
}

// --- host (initiator) & responder (MCP child process) bridges ---------------

// Host / initiator side: plaintext MCP host streams <-> encrypted transport.
export function startHostBridge({
  actor,
  hostIn,
  hostOut,
  transportIn,
  transportOut,
  ...opts
} = {}) {
  return startStreamBridge({
    ...opts,
    actor,
    label: opts.label || "host",
    plainIn: hostIn,
    plainOut: hostOut,
    transportIn,
    transportOut,
  });
}

// Responder / MCP server side: spawns a local stdio MCP server child and pumps
// transportIn -> child.stdin and child.stdout -> transportOut concurrently.
// child.stderr is ALWAYS routed to `stderr` (never to the encrypted wire).
export function startResponderBridge({
  actor,
  command,
  args = [],
  spawnOptions = {},
  transportIn,
  transportOut,
  stderr = process.stderr,
  closeActorOnExit = false,
  ...opts
} = {}) {
  if (!command || typeof command !== "string") {
    throw new TypeError("startResponderBridge requires a child process command");
  }
  const child = spawn(command, args, {
    ...spawnOptions,
    stdio: ["pipe", "pipe", "pipe"],
  });

  // Strict stderr isolation: child diagnostics never touch the wire stream.
  child.stderr.on("data", (chunk) => {
    if (stderr && !stderr.destroyed && !stderr.writableEnded) {
      try { stderr.write(chunk); } catch {}
    }
  });

  let spawnError = null;
  let bridge = null;
  const childExit = new Promise((resolve, reject) => {
    child.once("error", (err) => {
      spawnError = err;
      bridge?.stop();
      reject(err);
    });
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });

  bridge = startStreamBridge({
    ...opts,
    actor,
    label: opts.label || "responder",
    plainIn: child.stdout,
    plainOut: child.stdin,
    transportIn,
    transportOut,
    stderr,
    closeActorOnExit: false, // closed after child finishes below
  });

  const stop = () => {
    bridge.stop();
    if (child.exitCode === null && child.signalCode === null) {
      try { child.kill("SIGTERM"); } catch {}
    }
  };

  const done = bridge.done
    .then(async (metrics) => {
      const exit = await childExit;
      if (closeActorOnExit) {
        try { await actor.close(); } catch {}
      }
      return { ...metrics, childExit: exit };
    })
    .catch(async (err) => {
      if (child.exitCode === null && child.signalCode === null) {
        try { child.kill("SIGTERM"); } catch {}
      }
      await childExit.catch(() => {});
      if (closeActorOnExit) {
        try { await actor.close(); } catch {}
      }
      throw spawnError || err;
    });

  return {
    actor,
    child,
    done,
    stop,
    metrics: bridge.metrics,
  };
}

// --- M3: reconnectable reliable stream & MCP bridges ------------------------
//
// Wraps `createReliableSession` (tunnel/reliable-frame.mjs) over detachable
// transport streams. Unlike the raw M2 bridge, a transport EOF/drop does NOT
// terminate `plainIn`/`plainOut` or the MCP server child when `reconnectable`
// is true: call `attachTransport(nextIn, nextOut)` to resume and replay any
// unacked outbound ciphertext frames (or pending authenticated rekeys).

export function startReliableStreamBridge({
  reliable,
  plainIn,
  plainOut,
  transportIn = null,
  transportOut = null,
  label = "reliable-bridge",
  maxLineBytes = DEFAULT_MAX_LINE_BYTES,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  validateJson = true,
  abortOnDecryptError = true,
  reconnectable = true,
  closeTransportOnPlainEnd = true,
  closePlainOnTransportEnd = !reconnectable,
  closeActorOnExit = false,
  policy = null,
  peerFingerprint = null,
  onPolicyDecision = null,
  stderr = process.stderr,
  onError = null,
  onDisconnect = null,
  onRekey = null,
} = {}) {
  if (!reliable || typeof reliable.send !== "function" || typeof reliable.recv !== "function") {
    throw new TypeError("startReliableStreamBridge requires a reliable session from tunnel/reliable-frame.mjs");
  }
  if (!plainIn || !plainOut) {
    throw new TypeError("startReliableStreamBridge requires plainIn and plainOut streams");
  }
  if (policy != null && typeof policy.authorize !== "function") {
    throw new TypeError("policy must be a compiled MCP policy from tunnel/mcp-policy.mjs");
  }

  let stopped = false;
  let shuttingDown = false;
  let plainEnded = false;
  let fatalError = null;
  let framesSent = 0;
  let framesReceived = 0;
  let decryptErrors = 0;
  let policyDenials = 0;
  let duplicatesSuppressed = 0;
  let rekeys = 0;
  let reconnects = 0;

  let activeConn = null; // { id, in, out, done }
  let connSeq = 0;
  let writeQueue = Promise.resolve();
  let resolveFinish = null;
  let rejectFinish = null;

  const swallowLateError = () => {};
  plainOut.on("error", swallowLateError);

  const safeEnd = (s) => {
    try {
      if (s && !s.destroyed && !s.writableEnded) s.end();
    } catch {}
  };

  const detachActiveConn = (conn) => {
    if (!conn) return;
    if (activeConn && activeConn.id === conn.id) {
      activeConn = null;
    }
    try { conn.out.off("error", swallowLateError); } catch {}
  };

  const writeLinesToConn = (conn, lines) => {
    if (!lines || lines.length === 0) return Promise.resolve();
    const targetId = conn ? conn.id : activeConn?.id;
    const run = writeQueue.then(async () => {
      if (stopped) return;
      const cur = conn || activeConn;
      if (!cur || (targetId != null && (!activeConn || activeConn.id !== targetId))) return;
      for (const line of lines) {
        if (stopped || !activeConn || activeConn.id !== cur.id) return;
        try {
          await writeWithBackpressure(cur.out, line);
        } catch (err) {
          // Transport dropped mid-write; frame is already cached in `reliable` unacked buffer.
          writeDiag(stderr, label, `transport write interrupted: ${err?.message || String(err)}`);
          detachActiveConn(cur);
          onDisconnect?.(err);
          return;
        }
      }
    });
    writeQueue = run.catch(() => {});
    return run;
  };

  const abortBridge = (err) => {
    if (!fatalError) fatalError = err;
    stopped = true;
    const cur = activeConn;
    detachActiveConn(cur);
    for (const s of [plainIn, cur?.in]) {
      try { if (s && !s.destroyed) s.destroy(); } catch {}
    }
    safeEnd(plainOut);
    safeEnd(cur?.out);
    if (rejectFinish) {
      const rej = rejectFinish;
      rejectFinish = null;
      resolveFinish = null;
      rej(fatalError);
    }
  };

  const maybeResolveClean = () => {
    if (!shuttingDown && !stopped) return;
    if (resolveFinish) {
      const res = resolveFinish;
      resolveFinish = null;
      rejectFinish = null;
      res();
    }
  };

  // Outbound plaintext pump: stays alive across transport reconnects.
  const plainToWire = (async () => {
    try {
      await pumpBoundedLines(plainIn, {
        maxBytes: maxLineBytes,
        shouldStop: () => stopped,
        onLine: async (line) => {
          if (validateJson) validatePlainJsonLine(line, "outbound JSON-RPC line");
          const { line: envLine } = await reliable.send(line);
          framesSent++;
          await writeLinesToConn(null, [envLine]);
        },
      });
      plainEnded = true;
      if (!stopped && closeTransportOnPlainEnd && activeConn) {
        await writeQueue;
        safeEnd(activeConn?.out);
      }
      if (!stopped && (!reconnectable || closeTransportOnPlainEnd)) {
        shuttingDown = true;
        if (!activeConn) maybeResolveClean();
      }
    } catch (err) {
      if (stopped) return;
      writeDiag(stderr, label, `outbound error: ${err?.message || String(err)}`);
      onError?.(err, "outbound");
      abortBridge(err);
    }
  })();

  function attachTransport(nextIn, nextOut) {
    if (stopped) throw new Error("reliable bridge is stopped");
    if (!nextIn || !nextOut) {
      throw new TypeError("attachTransport requires both transportIn and transportOut streams");
    }
    const prev = activeConn;
    if (prev) {
      detachActiveConn(prev);
      try { if (!prev.in.destroyed) prev.in.destroy(); } catch {}
      safeEnd(prev.out);
    }

    nextOut.on("error", swallowLateError);
    const conn = { id: ++connSeq, in: nextIn, out: nextOut, done: null };
    const isReconnect = conn.id > 1;
    if (isReconnect) reconnects++;
    activeConn = conn;

    // Queue reconnect flush (pending rekeys -> ACK -> unacked ciphertext replays)
    // BEFORE reading inbound lines on the new transport.
    const flushPromise = writeQueue.then(async () => {
      if (stopped || !activeConn || activeConn.id !== conn.id) return;
      const { outboundLines, replayedFrames } = await reliable.onReconnect();
      if (isReconnect) {
        writeDiag(stderr, label, `reconnected (conn=${conn.id}, replaying ${replayedFrames} unacked frames)`);
      }
      for (const line of outboundLines) {
        if (stopped || !activeConn || activeConn.id !== conn.id) return;
        try {
          await writeWithBackpressure(conn.out, line);
        } catch (err) {
          writeDiag(stderr, label, `reconnect flush interrupted: ${err?.message || String(err)}`);
          detachActiveConn(conn);
          onDisconnect?.(err);
          return;
        }
      }
    });
    writeQueue = flushPromise.catch(() => {});

    conn.done = (async () => {
      try {
        await flushPromise;
        await pumpBoundedLines(nextIn, {
          maxBytes: maxFrameBytes,
          shouldStop: () => stopped || !activeConn || activeConn.id !== conn.id,
          onLine: async (wireLine) => {
            let res;
            try {
              res = await reliable.recv(wireLine);
            } catch (err) {
              decryptErrors++;
              writeDiag(stderr, label, `decrypt/envelope rejected: ${err?.message || String(err)}`);
              onError?.(err, "inbound");
              if (abortOnDecryptError) throw err;
              return;
            }

            if (res.outboundLines && res.outboundLines.length > 0) {
              await writeLinesToConn(conn, res.outboundLines);
            }

            if (res.kind === "msg") {
              const clean = normalizeDecryptedLine(res.plaintext, maxLineBytes, validateJson);
              if (policy) {
                const decision = policy.authorize(peerFingerprint, clean);
                onPolicyDecision?.(decision, clean);
                if (!decision.allowed) {
                  policyDenials++;
                  writeDiag(
                    stderr,
                    label,
                    `policy denied (peer=${decision.peer ?? "unknown"}, method=${decision.method ?? "?"}, target=${decision.target ?? "-"}): ${decision.reason}`
                  );
                  const denyResp = buildPolicyDeniedResponse(clean, decision);
                  if (denyResp) {
                    const { line: denyLine } = await reliable.send(JSON.stringify(denyResp));
                    framesSent++;
                    await writeLinesToConn(conn, [denyLine]);
                  }
                  return;
                }
              }
              await writeWithBackpressure(plainOut, `${clean}\n`);
              framesReceived++;
            } else if (res.kind === "duplicate") {
              duplicatesSuppressed++;
              writeDiag(stderr, label, `suppressed duplicate frame (epoch=${res.epoch}, seq=${res.seq ?? "?"})`);
            } else if (res.kind === "rekey_committed") {
              rekeys++;
              writeDiag(stderr, label, `rekey committed (epoch=${res.epoch}, replayed=${res.replayedCount ?? 0})`);
              onRekey?.(res);
            } else if (res.kind === "rekey_triggered" || res.kind === "rekey_offer") {
              writeDiag(stderr, label, `${res.kind} (epoch=${res.epoch}${res.reason ? `, reason=${res.reason}` : ""})`);
              onRekey?.(res);
            }
          },
        });
      } catch (err) {
        if (stopped) return;
        if (!activeConn || activeConn.id !== conn.id) return; // superseded by new transport
        // Distinguish fatal crypto/frame errors from a plain transport drop
        const isTransportStreamErr = err && (
          err.code === "ECONNRESET"
          || err.code === "EPIPE"
          || err.code === "ERR_STREAM_PREMATURE_CLOSE"
          || (!abortOnDecryptError && reconnectable && (
            err.code === "KF_IDLE_TIMEOUT"
            || err.code === "KF_INVALID_DISCONNECT"
            || err.code === "KF_FRAME_TOO_LARGE"
            || err.code === "KF_FRAME_INVALID"
          ))
        );
        if (!isTransportStreamErr) {
          writeDiag(stderr, label, `inbound error: ${err?.message || String(err)}`);
          onError?.(err, "inbound");
          abortBridge(err);
          return;
        }
        writeDiag(stderr, label, `transport dropped: ${err.message}`);
      } finally {
        const wasActive = activeConn && activeConn.id === conn.id;
        detachActiveConn(conn);
        if (!stopped && wasActive) {
          if (shuttingDown || !reconnectable || (plainEnded && closeTransportOnPlainEnd)) {
            if (closePlainOnTransportEnd) safeEnd(plainOut);
            shuttingDown = true;
            maybeResolveClean();
          } else {
            writeDiag(stderr, label, `transport closed (conn=${conn.id}); awaiting reconnect`);
            onDisconnect?.();
          }
        }
      }
    })();

    return flushPromise;
  }

  async function triggerRekey(reason = "manual") {
    if (stopped) throw new Error("reliable bridge is stopped");
    const res = await reliable.requestRekey(reason);
    await writeLinesToConn(null, [res.line]);
    return res;
  }

  async function shutdown() {
    if (stopped || shuttingDown) return;
    shuttingDown = true;
    await writeQueue;
    const cur = activeConn;
    safeEnd(cur?.out);
    safeEnd(plainOut);
    try { if (cur?.in && !cur.in.destroyed) cur.in.destroy(); } catch {}
    try { if (!plainIn.destroyed) plainIn.destroy(); } catch {}
    stopped = true;
    detachActiveConn(cur);
    maybeResolveClean();
  }

  function stop() {
    stopped = true;
    shuttingDown = true;
    const cur = activeConn;
    detachActiveConn(cur);
    for (const s of [plainIn, cur?.in]) {
      try { if (s && !s.destroyed) s.destroy(); } catch {}
    }
    safeEnd(plainOut);
    safeEnd(cur?.out);
    maybeResolveClean();
  }

  const lifecycle = new Promise((resolve, reject) => {
    resolveFinish = resolve;
    rejectFinish = reject;
  });

  if (transportIn && transportOut) {
    attachTransport(transportIn, transportOut);
  }

  const done = lifecycle
    .then(async () => {
      await plainToWire.catch(() => {});
      await writeQueue.catch(() => {});
      plainOut.off("error", swallowLateError);
      if (closeActorOnExit && reliable.actor) {
        try { await reliable.actor.close(); } catch {}
      }
      return {
        framesSent,
        framesReceived,
        decryptErrors,
        policyDenials,
        duplicatesSuppressed,
        rekeys,
        reconnects,
      };
    })
    .catch(async (err) => {
      await plainToWire.catch(() => {});
      plainOut.off("error", swallowLateError);
      if (closeActorOnExit && reliable.actor) {
        try { await reliable.actor.close(); } catch {}
      }
      throw err;
    });

  return {
    reliable,
    actor: reliable.actor,
    done,
    attachTransport,
    triggerRekey,
    shutdown,
    stop,
    metrics() {
      return {
        framesSent,
        framesReceived,
        decryptErrors,
        policyDenials,
        duplicatesSuppressed,
        rekeys,
        reconnects,
        connected: !!activeConn,
        stopped,
      };
    },
  };
}

export function startReliableHostBridge({
  reliable,
  hostIn,
  hostOut,
  transportIn = null,
  transportOut = null,
  ...opts
} = {}) {
  return startReliableStreamBridge({
    ...opts,
    reliable,
    label: opts.label || "host-reliable",
    plainIn: hostIn,
    plainOut: hostOut,
    transportIn,
    transportOut,
  });
}

export function startReliableResponderBridge({
  reliable,
  command,
  args = [],
  spawnOptions = {},
  transportIn = null,
  transportOut = null,
  stderr = process.stderr,
  closeActorOnExit = false,
  ...opts
} = {}) {
  if (!command || typeof command !== "string") {
    throw new TypeError("startReliableResponderBridge requires a child process command");
  }
  const child = spawn(command, args, {
    ...spawnOptions,
    stdio: ["pipe", "pipe", "pipe"],
  });

  child.stderr.on("data", (chunk) => {
    if (stderr && !stderr.destroyed && !stderr.writableEnded) {
      try { stderr.write(chunk); } catch {}
    }
  });

  let spawnError = null;
  let bridge = null;
  const childExit = new Promise((resolve, reject) => {
    child.once("error", (err) => {
      spawnError = err;
      bridge?.stop();
      reject(err);
    });
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });

  bridge = startReliableStreamBridge({
    ...opts,
    reliable,
    label: opts.label || "responder-reliable",
    plainIn: child.stdout,
    plainOut: child.stdin,
    transportIn,
    transportOut,
    stderr,
    closeActorOnExit: false,
  });

  const shutdown = async () => {
    await bridge.shutdown();
  };

  const stop = () => {
    bridge.stop();
    if (child.exitCode === null && child.signalCode === null) {
      try { child.kill("SIGTERM"); } catch {}
    }
  };

  const done = bridge.done
    .then(async (metrics) => {
      const exit = await childExit;
      if (closeActorOnExit && reliable.actor) {
        try { await reliable.actor.close(); } catch {}
      }
      return { ...metrics, childExit: exit };
    })
    .catch(async (err) => {
      if (child.exitCode === null && child.signalCode === null) {
        try { child.kill("SIGTERM"); } catch {}
      }
      await childExit.catch(() => {});
      if (closeActorOnExit && reliable.actor) {
        try { await reliable.actor.close(); } catch {}
      }
      throw spawnError || err;
    });

  return {
    reliable,
    actor: reliable.actor,
    child,
    done,
    attachTransport: bridge.attachTransport,
    triggerRekey: bridge.triggerRekey,
    shutdown,
    stop,
    metrics: bridge.metrics,
  };
}
