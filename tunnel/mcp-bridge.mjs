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

export const DEFAULT_MAX_LINE_BYTES = 512 * 1024; // 512 KiB plaintext JSON-RPC ceiling
export { DEFAULT_MAX_FRAME_BYTES };

function normalizeFingerprint(fp) {
  return String(fp).replace(/\s+/g, "").toLowerCase();
}

// --- standardized session bootstrap helpers ---------------------------------

// Create a responder tunnel session + signed prekey invite from an already-
// pollinated flower (its rootKey is the shared root).
export function createResponderBridgeSession({
  flower,
  hybrid = false,
  ...actorOpts
} = {}) {
  if (!flower || !Buffer.isBuffer(flower.rootKey)) {
    throw new TypeError("createResponderBridgeSession requires a pollinated flower");
  }
  const s = getSuite(flower.suite);
  if (hybrid && !s.sig) {
    throw new Error(`hybrid mode requires a signed suite (v2+); flower is suite v${s.id}`);
  }
  const prekey = responderPrekey(s.id, { hybrid });
  const initialState = initResponder(flower.rootKey, prekey, { suite: s.id });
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

// Create an initiator tunnel session from an already-pollinated flower and the
// responder's invite, enforcing signature verification and optional identity
// fingerprint pinning (`expectPeerFingerprint`) via KEYflower's existing APIs.
export function createInitiatorBridgeSession({
  flower,
  invite,
  expectPeerFingerprint = null,
  peerIdentity = null,
  ...actorOpts
} = {}) {
  if (!flower || !Buffer.isBuffer(flower.rootKey)) {
    throw new TypeError("createInitiatorBridgeSession requires a pollinated flower");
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
    if (expectPeerFingerprint != null) {
      if (!peerFingerprint || normalizeFingerprint(peerFingerprint) !== normalizeFingerprint(expectPeerFingerprint)) {
        throw new Error(
          `peer identity fingerprint is ${peerFingerprint ?? "missing"}, expected ${expectPeerFingerprint}`
        );
      }
    }
    peerPrekey = invite;
  }

  const initialState = initInitiator(flower.rootKey, peerPrekey, {
    suite: s.id,
    ...(peerIdentity != null ? { peerIdentity } : {}),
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
  stderr = process.stderr,
  onError = null,
} = {}) {
  if (!actor || typeof actor.sendLine !== "function" || typeof actor.recv !== "function") {
    throw new TypeError("startStreamBridge requires a tunnel session actor from src/tunnel-session.mjs");
  }
  if (!plainIn || !plainOut || !transportIn || !transportOut) {
    throw new TypeError("startStreamBridge requires plainIn, plainOut, transportIn, and transportOut streams");
  }

  let stopped = false;
  let fatalError = null;
  let framesSent = 0;
  let framesReceived = 0;
  let decryptErrors = 0;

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
          const wireLine = await actor.sendLine(line);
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
          const clean = normalizeDecryptedLine(plain, maxLineBytes, validateJson);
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
    return { framesSent, framesReceived, decryptErrors };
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
      return { framesSent, framesReceived, decryptErrors, stopped };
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
