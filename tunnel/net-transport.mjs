// KEYflower — zero-dependency UDS & TCP network transport adapter (MILESTONES.md M4).
//
// Wraps Unix domain sockets and TCP (`node:net`), plus an optional outer
// TLS/mTLS hook (`node:tls`), into bounded bidirectional line streams that plug
// directly into `tunnel/mcp-bridge.mjs` (`attachTransport`) and
// `tunnel/reliable-frame.mjs`.
//
// Security properties & mitigations:
//   - Bounded framing (`line` or 4-byte uint32BE `length`) enforced at the
//     socket boundary BEFORE any bytes reach `JSON.parse`.
//   - Idle socket timeouts (`idleTimeoutMs`) reap stalled peers.
//   - Immediate socket disconnect on malformed frames or failed AEAD/envelope
//     verification (`conn.rejectInvalid(err)`), paired with a per-peer sliding
//     window rate limiter on listeners to mitigate pre-AEAD `MAX_SKIP` probing.
//   - Unix domain sockets are chmodded `0600` by default (owner-only).
//   - Outer TLS/mTLS (optional) is strictly a routing/DoS perimeter and stays
//     separate from KEYflower's E2E ML-DSA-87 pinning & ML-KEM-1024 ratchet.
//
// Honesty:
//   - The ratchet in ratchet.mjs is an unaudited implementation of a known pattern.
//   - Stock Node 24 has no FIPS 140-3 validated module.
//   - Transport envelopes and ratchet headers are sent in the clear (ratchet
//     headers are authenticated as AAD, not encrypted); ciphertext length
//     reflects plaintext length unless padded (M5).
//
// No algorithms are named here and `node:crypto` is not imported; this module
// passes the crypto-agility gate (test/run.mjs §0).

import net from "node:net";
import tls from "node:tls";
import { Transform } from "node:stream";
import { chmodSync, existsSync, lstatSync, mkdirSync, unlinkSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_MAX_FRAME_BYTES } from "../src/tunnel-session.mjs";

export { DEFAULT_MAX_FRAME_BYTES };
export const DEFAULT_FRAMING = "line";
export const FRAMING_MODES = new Set(["line", "length"]);
export const DEFAULT_IDLE_TIMEOUT_MS = 300_000;
export const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;
export const DEFAULT_INVALID_WINDOW_MS = 60_000;
export const DEFAULT_MAX_INVALID_PER_WINDOW = 3;
export const DEFAULT_RECONNECT_BASE_MS = 200;
export const DEFAULT_RECONNECT_MAX_MS = 5_000;

const NL = Buffer.from("\n", "utf8");

function makeCodedError(message, code) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function writeDiag(stderr, label, msg) {
  if (!stderr || stderr.destroyed || stderr.writableEnded) return;
  try { stderr.write(`🌼 [${label}] ${msg}\n`); } catch {}
}

// --- endpoint parsing -------------------------------------------------------

export function parseEndpoint(spec) {
  if (!spec) throw new TypeError("endpoint is required (e.g. unix:///path.sock or tcp://127.0.0.1:9443)");

  if (typeof spec === "object" && !Array.isArray(spec)) {
    if (typeof spec.path === "string" && spec.path.length > 0) {
      return { kind: "unix", path: spec.path };
    }
    if (spec.port != null) {
      const port = Number(spec.port);
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        throw new RangeError(`invalid TCP port: ${spec.port}`);
      }
      const host = spec.host == null || spec.host === "" ? "127.0.0.1" : String(spec.host);
      return { kind: "tcp", host, port };
    }
    throw new TypeError("endpoint object must specify { path } or { host, port }");
  }

  if (typeof spec !== "string") {
    throw new TypeError("endpoint must be a string or { path } / { host, port } object");
  }
  const raw = spec.trim();
  if (!raw) throw new TypeError("endpoint string must not be empty");

  if (raw.startsWith("unix://")) {
    const path = raw.slice("unix://".length);
    if (!path) throw new Error("unix:// endpoint requires a socket path");
    return { kind: "unix", path };
  }
  if (raw.startsWith("unix:")) {
    const path = raw.slice("unix:".length);
    if (!path) throw new Error("unix: endpoint requires a socket path");
    return { kind: "unix", path };
  }
  if (raw.startsWith("/") || raw.startsWith("./") || raw.startsWith("../")) {
    return { kind: "unix", path: raw };
  }

  let hostPort = raw;
  if (hostPort.startsWith("tcp://")) {
    hostPort = hostPort.slice("tcp://".length);
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(hostPort)) {
    throw new Error(`unsupported endpoint scheme in "${raw}" (use unix:// or tcp://)`);
  }

  let host, portStr;
  if (hostPort.startsWith("[")) {
    const closeIdx = hostPort.indexOf("]");
    if (closeIdx === -1 || hostPort[closeIdx + 1] !== ":") {
      throw new Error(`invalid IPv6 endpoint "${raw}" (expected [host]:port)`);
    }
    host = hostPort.slice(1, closeIdx);
    portStr = hostPort.slice(closeIdx + 2);
  } else {
    const lastColon = hostPort.lastIndexOf(":");
    if (lastColon === -1) {
      throw new Error(`endpoint "${raw}" is missing :port (or use unix:///path.sock)`);
    }
    host = hostPort.slice(0, lastColon) || "127.0.0.1";
    portStr = hostPort.slice(lastColon + 1);
  }

  if (!/^\d+$/.test(portStr)) {
    throw new RangeError(`invalid TCP port "${portStr}" in endpoint "${raw}"`);
  }
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new RangeError(`TCP port out of range (0-65535): ${port}`);
  }
  if (!host) throw new Error(`missing host in endpoint "${raw}"`);
  return { kind: "tcp", host, port };
}

export function formatEndpoint(ep) {
  if (!ep) return "";
  if (ep.kind === "unix") return `unix://${ep.path}`;
  const host = ep.host.includes(":") && !ep.host.startsWith("[") ? `[${ep.host}]` : ep.host;
  return `tcp://${host}:${ep.port}`;
}

function validateFraming(framing) {
  if (!FRAMING_MODES.has(framing)) {
    throw new RangeError(`unsupported framing mode "${framing}" (expected "line" or "length")`);
  }
  return framing;
}

function validateMaxFrameBytes(maxFrameBytes) {
  if (!Number.isInteger(maxFrameBytes) || maxFrameBytes <= 0) {
    throw new RangeError("maxFrameBytes must be a positive integer");
  }
  return maxFrameBytes;
}

// --- bounded framing transforms ---------------------------------------------

// Inbound line decoder: enforces `maxFrameBytes` before any newline arrives so
// an attacker cannot exhaust RAM with a newline-less flood.
function createLineDecoder(maxFrameBytes, onFrameViolation) {
  let chunks = [];
  let pendingBytes = 0;
  let framesIn = 0;
  let bytesIn = 0;

  const tr = new Transform({
    transform(chunk, _enc, cb) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      bytesIn += buf.length;
      let start = 0;
      while (start < buf.length) {
        const nl = buf.indexOf(0x0a, start);
        if (nl === -1) {
          const tail = buf.subarray(start);
          pendingBytes += tail.length;
          if (pendingBytes > maxFrameBytes) {
            const err = makeCodedError(`inbound line frame exceeds ${maxFrameBytes} bytes`, "KF_FRAME_TOO_LARGE");
            onFrameViolation(err);
            return cb(err);
          }
          chunks.push(tail);
          return cb();
        }
        const slice = buf.subarray(start, nl);
        const total = pendingBytes + slice.length;
        if (total > maxFrameBytes) {
          const err = makeCodedError(`inbound line frame exceeds ${maxFrameBytes} bytes`, "KF_FRAME_TOO_LARGE");
          onFrameViolation(err);
          return cb(err);
        }
        let lineBuf = chunks.length > 0 ? Buffer.concat([...chunks, slice], total) : slice;
        chunks = [];
        pendingBytes = 0;
        if (lineBuf.length > 0 && lineBuf[lineBuf.length - 1] === 0x0d) {
          lineBuf = lineBuf.subarray(0, lineBuf.length - 1);
        }
        if (lineBuf.length > 0) {
          framesIn++;
          this.push(Buffer.concat([lineBuf, NL]));
        }
        start = nl + 1;
      }
      cb();
    },
    flush(cb) {
      if (pendingBytes > 0) {
        let lineBuf = Buffer.concat(chunks, pendingBytes);
        chunks = [];
        pendingBytes = 0;
        if (lineBuf.length > 0 && lineBuf[lineBuf.length - 1] === 0x0d) {
          lineBuf = lineBuf.subarray(0, lineBuf.length - 1);
        }
        if (lineBuf.length > 0) {
          framesIn++;
          this.push(Buffer.concat([lineBuf, NL]));
        }
      }
      cb();
    },
  });

  tr.frameStats = () => ({ framesIn, bytesIn });
  return tr;
}

// Outbound line validator: verifies no single line exceeds `maxFrameBytes`.
function createLineEncoder(maxFrameBytes) {
  let pendingBytes = 0;
  let framesOut = 0;
  let bytesOut = 0;

  const tr = new Transform({
    transform(chunk, _enc, cb) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      let start = 0;
      while (start < buf.length) {
        const nl = buf.indexOf(0x0a, start);
        if (nl === -1) {
          pendingBytes += buf.length - start;
          if (pendingBytes > maxFrameBytes) {
            return cb(makeCodedError(`outbound line frame exceeds ${maxFrameBytes} bytes`, "KF_FRAME_TOO_LARGE"));
          }
          break;
        }
        const total = pendingBytes + (nl - start);
        if (total > maxFrameBytes) {
          return cb(makeCodedError(`outbound line frame exceeds ${maxFrameBytes} bytes`, "KF_FRAME_TOO_LARGE"));
        }
        pendingBytes = 0;
        framesOut++;
        start = nl + 1;
      }
      bytesOut += buf.length;
      this.push(buf);
      cb();
    },
  });

  tr.frameStats = () => ({ framesOut, bytesOut });
  return tr;
}

// Inbound 4-byte big-endian length-prefixed decoder -> newline-delimited lines.
// Validates length <= maxFrameBytes BEFORE buffering body bytes, and rejects
// embedded newlines inside a payload to prevent frame smuggling.
function createLengthDecoder(maxFrameBytes, onFrameViolation) {
  let buf = Buffer.alloc(0);
  let framesIn = 0;
  let bytesIn = 0;

  const tr = new Transform({
    transform(chunk, _enc, cb) {
      const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      bytesIn += piece.length;
      buf = buf.length === 0 ? piece : Buffer.concat([buf, piece]);

      while (buf.length >= 4) {
        const frameLen = buf.readUInt32BE(0);
        if (frameLen === 0) {
          const err = makeCodedError("inbound length-prefixed frame has zero length", "KF_FRAME_INVALID");
          onFrameViolation(err);
          return cb(err);
        }
        if (frameLen > maxFrameBytes) {
          const err = makeCodedError(
            `inbound length-prefixed frame (${frameLen} bytes) exceeds ${maxFrameBytes} bytes`,
            "KF_FRAME_TOO_LARGE",
          );
          onFrameViolation(err);
          return cb(err);
        }
        if (buf.length < 4 + frameLen) break;
        const payload = buf.subarray(4, 4 + frameLen);
        buf = buf.subarray(4 + frameLen);
        if (payload.indexOf(0x0a) !== -1 || payload.indexOf(0x0d) !== -1) {
          const err = makeCodedError("inbound length-prefixed frame contains embedded newline", "KF_FRAME_INVALID");
          onFrameViolation(err);
          return cb(err);
        }
        framesIn++;
        this.push(Buffer.concat([payload, NL]));
      }
      cb();
    },
    flush(cb) {
      if (buf.length > 0) {
        const err = makeCodedError(`truncated length-prefixed frame (${buf.length} trailing bytes)`, "KF_FRAME_INVALID");
        onFrameViolation(err);
        return cb(err);
      }
      cb();
    },
  });

  tr.frameStats = () => ({ framesIn, bytesIn });
  return tr;
}

// Outbound newline-delimited lines -> 4-byte big-endian length-prefixed frames.
function createLengthEncoder(maxFrameBytes) {
  let chunks = [];
  let pendingBytes = 0;
  let framesOut = 0;
  let bytesOut = 0;

  const emitPayload = (tr, payload) => {
    if (payload.length === 0) return;
    if (payload.length > maxFrameBytes) {
      throw makeCodedError(`outbound length-prefixed frame exceeds ${maxFrameBytes} bytes`, "KF_FRAME_TOO_LARGE");
    }
    const hdr = Buffer.allocUnsafe(4);
    hdr.writeUInt32BE(payload.length, 0);
    framesOut++;
    bytesOut += 4 + payload.length;
    tr.push(hdr);
    tr.push(payload);
  };

  const tr = new Transform({
    transform(chunk, _enc, cb) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      let start = 0;
      try {
        while (start < buf.length) {
          const nl = buf.indexOf(0x0a, start);
          if (nl === -1) {
            const tail = buf.subarray(start);
            pendingBytes += tail.length;
            if (pendingBytes > maxFrameBytes) {
              return cb(makeCodedError(`outbound length-prefixed frame exceeds ${maxFrameBytes} bytes`, "KF_FRAME_TOO_LARGE"));
            }
            chunks.push(tail);
            return cb();
          }
          const slice = buf.subarray(start, nl);
          const total = pendingBytes + slice.length;
          if (total > maxFrameBytes) {
            return cb(makeCodedError(`outbound length-prefixed frame exceeds ${maxFrameBytes} bytes`, "KF_FRAME_TOO_LARGE"));
          }
          let payload = chunks.length > 0 ? Buffer.concat([...chunks, slice], total) : slice;
          chunks = [];
          pendingBytes = 0;
          if (payload.length > 0 && payload[payload.length - 1] === 0x0d) {
            payload = payload.subarray(0, payload.length - 1);
          }
          emitPayload(this, payload);
          start = nl + 1;
        }
        cb();
      } catch (err) {
        cb(err);
      }
    },
    flush(cb) {
      try {
        if (pendingBytes > 0) {
          let payload = Buffer.concat(chunks, pendingBytes);
          chunks = [];
          pendingBytes = 0;
          if (payload.length > 0 && payload[payload.length - 1] === 0x0d) {
            payload = payload.subarray(0, payload.length - 1);
          }
          emitPayload(this, payload);
        }
        cb();
      } catch (err) {
        cb(err);
      }
    },
  });

  tr.frameStats = () => ({ framesOut, bytesOut });
  return tr;
}

// --- bounded socket connection adapter --------------------------------------

let connIdSeq = 0;

export function createBoundedSocketConnection(socket, {
  framing = DEFAULT_FRAMING,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
  remoteAddress = null,
  isTls = false,
  onInvalidFrame = null,
  onTimeout = null,
  onClose = null,
} = {}) {
  validateFraming(framing);
  validateMaxFrameBytes(maxFrameBytes);

  const id = ++connIdSeq;
  let closed = false;
  let invalidNotified = false;
  let timedOut = false;

  const peerAddr = remoteAddress ?? socket.remoteAddress ?? "unix";

  const notifyInvalid = (err) => {
    if (invalidNotified) return;
    invalidNotified = true;
    onInvalidFrame?.(err, conn);
  };

  const inbound = framing === "length"
    ? createLengthDecoder(maxFrameBytes, (err) => {
        notifyInvalid(err);
        if (!socket.destroyed) socket.destroy(err);
      })
    : createLineDecoder(maxFrameBytes, (err) => {
        notifyInvalid(err);
        if (!socket.destroyed) socket.destroy(err);
      });

  const outbound = framing === "length"
    ? createLengthEncoder(maxFrameBytes)
    : createLineEncoder(maxFrameBytes);

  socket.pipe(inbound);
  outbound.pipe(socket);

  // Propagate socket errors / abrupt close cleanly to inbound consumer without
  // crashing Node on unhandled stream error events.
  const swallow = () => {};
  socket.on("error", (err) => {
    if (!inbound.destroyed) inbound.destroy(err);
    if (!outbound.destroyed) outbound.destroy(err);
  });
  outbound.on("error", (err) => {
    if (!socket.destroyed) socket.destroy(err);
  });
  inbound.on("error", swallow);

  if (Number.isFinite(idleTimeoutMs) && idleTimeoutMs > 0) {
    socket.setTimeout(idleTimeoutMs);
    socket.on("timeout", () => {
      timedOut = true;
      const err = makeCodedError(`socket idle timeout after ${idleTimeoutMs} ms`, "KF_IDLE_TIMEOUT");
      onTimeout?.(err, conn);
      if (!socket.destroyed) socket.destroy(err);
    });
  }

  socket.once("close", (hadError) => {
    closed = true;
    if (!outbound.destroyed && !outbound.writableEnded) outbound.destroy();
    onClose?.(hadError, conn);
  });

  const conn = {
    id,
    in: inbound,
    out: outbound,
    socket,
    framing,
    tls: !!isTls,
    remoteAddress: peerAddr,

    // Immediately terminate the peer socket on a failed decrypt, bad envelope,
    // or framing violation to mitigate pre-AEAD MAX_SKIP probing.
    rejectInvalid(reason) {
      const err = reason instanceof Error
        ? reason
        : makeCodedError(String(reason || "invalid tunnel frame"), "KF_INVALID_DISCONNECT");
      if (!err.code) err.code = "KF_INVALID_DISCONNECT";
      notifyInvalid(err);
      if (!inbound.destroyed) inbound.destroy(makeCodedError(err.message, "KF_INVALID_DISCONNECT"));
      if (!outbound.destroyed) outbound.destroy();
      if (!socket.destroyed) socket.destroy();
    },

    close() {
      if (!outbound.destroyed && !outbound.writableEnded) {
        try { outbound.end(); } catch {}
      }
      if (!socket.destroyed && !socket.writableEnded) {
        try { socket.end(); } catch {}
      }
    },

    destroy(err = null) {
      if (!inbound.destroyed) inbound.destroy(err || undefined);
      if (!outbound.destroyed) outbound.destroy();
      if (!socket.destroyed) socket.destroy(err || undefined);
    },

    isClosed() {
      return closed || socket.destroyed;
    },

    stats() {
      return {
        id,
        framing,
        tls: !!isTls,
        remoteAddress: peerAddr,
        timedOut,
        invalidNotified,
        closed: closed || socket.destroyed,
        ...inbound.frameStats(),
        ...outbound.frameStats(),
      };
    },
  };

  return conn;
}

// --- UDS / TCP (+ optional outer TLS/mTLS) listener -------------------------

export function createNetListener({
  endpoint,
  framing = DEFAULT_FRAMING,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
  tls: tlsOptions = null,
  createServer = null,
  socketMode = 0o600,
  unlinkStaleSocket = true,
  invalidWindowMs = DEFAULT_INVALID_WINDOW_MS,
  maxInvalidPerWindow = DEFAULT_MAX_INVALID_PER_WINDOW,
  onConnection = null,
  onInvalidFrame = null,
  onRateLimited = null,
  onTimeout = null,
  stderr = process.stderr,
  label = "net-listener",
} = {}) {
  const ep = parseEndpoint(endpoint);
  validateFraming(framing);
  validateMaxFrameBytes(maxFrameBytes);

  let server = null;
  let listening = false;
  let boundEndpoint = ep;
  let createdUnixSocket = false;
  let activeConn = null;

  let accepted = 0;
  let rejectedRateLimit = 0;
  let invalidFrames = 0;
  let timeouts = 0;

  // Sliding-window strike counter per peer address to slow down reconnect probing.
  const strikesByPeer = new Map();

  const pruneStrikes = (peerKey, now) => {
    const arr = strikesByPeer.get(peerKey);
    if (!arr) return [];
    const kept = invalidWindowMs > 0 ? arr.filter((t) => now - t < invalidWindowMs) : [];
    if (kept.length === 0) strikesByPeer.delete(peerKey);
    else strikesByPeer.set(peerKey, kept);
    return kept;
  };

  const recordStrike = (peerKey) => {
    if (maxInvalidPerWindow <= 0 || invalidWindowMs <= 0) return 0;
    const now = Date.now();
    const kept = pruneStrikes(peerKey, now);
    kept.push(now);
    strikesByPeer.set(peerKey, kept);
    return kept.length;
  };

  const handleSocket = (socket) => {
    const peerKey = ep.kind === "unix" ? "unix" : (socket.remoteAddress || "unknown");
    const now = Date.now();
    if (maxInvalidPerWindow > 0 && invalidWindowMs > 0) {
      const strikes = pruneStrikes(peerKey, now).length;
      if (strikes >= maxInvalidPerWindow) {
        rejectedRateLimit++;
        writeDiag(stderr, label, `rate-limited peer ${peerKey} (${strikes} invalid frames in ${invalidWindowMs}ms window)`);
        onRateLimited?.(peerKey, strikes);
        socket.destroy();
        return;
      }
    }

    accepted++;
    const conn = createBoundedSocketConnection(socket, {
      framing,
      maxFrameBytes,
      idleTimeoutMs,
      remoteAddress: peerKey,
      isTls: !!tlsOptions,
      onInvalidFrame: (err, c) => {
        invalidFrames++;
        const strikes = recordStrike(peerKey);
        writeDiag(stderr, label, `disconnected peer ${peerKey} on invalid frame (strikes=${strikes}): ${err?.message || String(err)}`);
        onInvalidFrame?.(err, c, strikes);
      },
      onTimeout: (err, c) => {
        timeouts++;
        writeDiag(stderr, label, `idle timeout for peer ${peerKey}`);
        onTimeout?.(err, c);
      },
      onClose: (_hadError, c) => {
        if (activeConn && activeConn.id === c.id) activeConn = null;
      },
    });

    activeConn = conn;
    onConnection?.(conn);
  };

  async function listen() {
    if (listening) return { endpoint: boundEndpoint, address: server.address() };

    if (ep.kind === "unix") {
      mkdirSync(dirname(ep.path), { recursive: true, mode: 0o700 });
      if (existsSync(ep.path)) {
        const st = lstatSync(ep.path);
        if (!st.isSocket()) {
          throw new Error(`refusing to bind Unix socket over non-socket path: ${ep.path}`);
        }
        if (!unlinkStaleSocket) {
          throw new Error(`Unix socket already exists: ${ep.path}`);
        }
        unlinkSync(ep.path);
      }
    }

    if (typeof createServer === "function") {
      server = createServer(handleSocket);
    } else if (tlsOptions) {
      server = tls.createServer(tlsOptions, handleSocket);
      server.on("tlsClientError", (err, socket) => {
        const peerKey = ep.kind === "unix" ? "unix" : (socket?.remoteAddress || "unknown");
        invalidFrames++;
        const strikes = recordStrike(peerKey);
        writeDiag(stderr, label, `TLS handshake rejected from ${peerKey} (strikes=${strikes}): ${err?.message || String(err)}`);
        onInvalidFrame?.(err, null, strikes);
      });
    } else {
      server = net.createServer(handleSocket);
    }

    await new Promise((resolve, reject) => {
      const onErr = (err) => {
        server.off("listening", onListen);
        reject(err);
      };
      const onListen = () => {
        server.off("error", onErr);
        resolve();
      };
      server.once("error", onErr);
      server.once("listening", onListen);
      if (ep.kind === "unix") {
        server.listen(ep.path);
      } else {
        server.listen(ep.port, ep.host);
      }
    });

    listening = true;
    if (ep.kind === "unix") {
      createdUnixSocket = true;
      if (socketMode != null) {
        try { chmodSync(ep.path, socketMode); } catch {}
      }
      boundEndpoint = ep;
    } else {
      const addr = server.address();
      boundEndpoint = {
        kind: "tcp",
        host: typeof addr === "object" && addr ? addr.address : ep.host,
        port: typeof addr === "object" && addr ? addr.port : ep.port,
      };
    }

    return { endpoint: boundEndpoint, address: server.address() };
  }

  async function close() {
    if (activeConn) {
      try { activeConn.destroy(); } catch {}
      activeConn = null;
    }
    if (server && listening) {
      await new Promise((resolve) => {
        try { server.close(() => resolve()); } catch { resolve(); }
      });
    }
    listening = false;
    if (createdUnixSocket && ep.kind === "unix") {
      createdUnixSocket = false;
      try {
        if (existsSync(ep.path) && lstatSync(ep.path).isSocket()) unlinkSync(ep.path);
      } catch {}
    }
  }

  return {
    listen,
    close,
    endpoint: () => boundEndpoint,
    address: () => (server && listening ? server.address() : null),
    activeConnection: () => activeConn,
    clearStrikes: (peerKey = null) => {
      if (peerKey == null) strikesByPeer.clear();
      else strikesByPeer.delete(peerKey);
    },
    metrics: () => ({
      accepted,
      rejectedRateLimit,
      invalidFrames,
      timeouts,
      listening,
      activeConnection: !!activeConn,
      endpoint: formatEndpoint(boundEndpoint),
    }),
  };
}

// --- UDS / TCP (+ optional outer TLS/mTLS) client ---------------------------

export function createNetClient({
  endpoint,
  framing = DEFAULT_FRAMING,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
  connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS,
  tls: tlsOptions = null,
  createConnection = null,
  reconnect = false,
  reconnectBaseMs = DEFAULT_RECONNECT_BASE_MS,
  reconnectMaxMs = DEFAULT_RECONNECT_MAX_MS,
  maxReconnectAttempts = Infinity,
  onConnect = null,
  onDisconnect = null,
  onInvalidFrame = null,
  onTimeout = null,
  stderr = process.stderr,
  label = "net-client",
} = {}) {
  const ep = parseEndpoint(endpoint);
  validateFraming(framing);
  validateMaxFrameBytes(maxFrameBytes);

  let closed = false;
  let activeConn = null;
  let retryTimer = null;
  let attempts = 0;
  let consecutiveFailures = 0;
  let connections = 0;
  let disconnects = 0;
  let invalidFrames = 0;
  let timeouts = 0;

  const openSocketOnce = () => new Promise((resolve, reject) => {
    attempts++;
    const connectOpts = ep.kind === "unix"
      ? { path: ep.path }
      : { host: ep.host, port: ep.port };

    let socket;
    if (typeof createConnection === "function") {
      socket = createConnection(connectOpts);
    } else if (tlsOptions) {
      const opts = tlsOptions === true ? {} : tlsOptions;
      socket = tls.connect({ ...connectOpts, ...opts });
    } else {
      socket = net.createConnection(connectOpts);
    }

    const readyEvent = tlsOptions && typeof createConnection !== "function" ? "secureConnect" : "connect";
    let settled = false;
    let timer = null;

    const cleanup = () => {
      if (timer) { clearTimeout(timer); timer = null; }
      socket.off(readyEvent, onReady);
      socket.off("error", onErr);
    };

    const onReady = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(socket);
    };

    const onErr = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      try { socket.destroy(); } catch {}
      reject(err);
    };

    socket.once(readyEvent, onReady);
    socket.once("error", onErr);

    if (Number.isFinite(connectTimeoutMs) && connectTimeoutMs > 0) {
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        const err = makeCodedError(`connect timeout after ${connectTimeoutMs} ms`, "KF_CONNECT_TIMEOUT");
        try { socket.destroy(err); } catch {}
        reject(err);
      }, connectTimeoutMs);
      if (typeof timer.unref === "function") timer.unref();
    }
  });

  const scheduleReconnect = () => {
    if (closed || !reconnect) return;
    if (consecutiveFailures >= maxReconnectAttempts) return;
    const delay = Math.min(reconnectMaxMs, reconnectBaseMs * (2 ** Math.min(consecutiveFailures, 10)));
    retryTimer = setTimeout(async () => {
      retryTimer = null;
      if (closed) return;
      try {
        await connectOnceInternal();
      } catch (err) {
        consecutiveFailures++;
        writeDiag(stderr, label, `reconnect attempt ${consecutiveFailures} failed: ${err?.message || String(err)}`);
        scheduleReconnect();
      }
    }, delay);
    if (typeof retryTimer.unref === "function") retryTimer.unref();
  };

  const connectOnceInternal = async () => {
    const socket = await openSocketOnce();
    if (closed) {
      try { socket.destroy(); } catch {}
      return null;
    }

    consecutiveFailures = 0;
    connections++;
    let abortedByInvalid = false;

    const conn = createBoundedSocketConnection(socket, {
      framing,
      maxFrameBytes,
      idleTimeoutMs,
      remoteAddress: formatEndpoint(ep),
      isTls: !!tlsOptions,
      onInvalidFrame: (err, c) => {
        invalidFrames++;
        abortedByInvalid = true;
        writeDiag(stderr, label, `disconnected on invalid frame: ${err?.message || String(err)}`);
        onInvalidFrame?.(err, c);
      },
      onTimeout: (err, c) => {
        timeouts++;
        writeDiag(stderr, label, "socket idle timeout");
        onTimeout?.(err, c);
      },
      onClose: (_hadError, c) => {
        if (activeConn && activeConn.id === c.id) activeConn = null;
        disconnects++;
        onDisconnect?.(c);
        if (!closed && reconnect && !abortedByInvalid) {
          scheduleReconnect();
        }
      },
    });

    activeConn = conn;
    await onConnect?.(conn, connections);
    return conn;
  };

  async function connect() {
    if (closed) throw new Error("net client is closed");
    try {
      return await connectOnceInternal();
    } catch (err) {
      if (!reconnect) throw err;
      consecutiveFailures++;
      writeDiag(stderr, label, `initial connect failed (${err?.message || String(err)}); retrying`);
      scheduleReconnect();
      return null;
    }
  }

  function close() {
    closed = true;
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
    if (activeConn) {
      try { activeConn.close(); } catch {}
      try { activeConn.destroy(); } catch {}
      activeConn = null;
    }
  }

  return {
    connect,
    close,
    endpoint: () => ep,
    activeConnection: () => activeConn,
    metrics: () => ({
      attempts,
      connections,
      disconnects,
      invalidFrames,
      timeouts,
      connected: !!activeConn,
      closed,
      endpoint: formatEndpoint(ep),
    }),
  };
}

// --- bridge attachment helpers ----------------------------------------------

// Attach a `createNetListener` to a reliable bridge (M3). Returns a controller
// whose `onInvalidFrame` hook immediately drops the offending socket on decrypt
// or envelope failures.
export function bindBridgeToListener(bridge, listenerOpts) {
  let currentConn = null;
  const userOnConnection = listenerOpts?.onConnection;
  const listener = createNetListener({
    ...listenerOpts,
    onConnection: (conn) => {
      currentConn = conn;
      try {
        bridge.attachTransport(conn.in, conn.out);
      } catch (err) {
        conn.destroy(err);
      }
      userOnConnection?.(conn);
    },
  });

  return {
    listener,
    rejectActiveConnection(err) {
      const c = currentConn || listener.activeConnection();
      if (c && !c.isClosed()) c.rejectInvalid(err);
    },
  };
}

// Attach a `createNetClient` to a reliable bridge (M3).
export function bindBridgeToClient(bridge, clientOpts) {
  let currentConn = null;
  const userOnConnect = clientOpts?.onConnect;
  const client = createNetClient({
    ...clientOpts,
    onConnect: async (conn, attempt) => {
      currentConn = conn;
      await bridge.attachTransport(conn.in, conn.out);
      await userOnConnect?.(conn, attempt);
    },
  });

  return {
    client,
    rejectActiveConnection(err) {
      const c = currentConn || client.activeConnection();
      if (c && !c.isClosed()) c.rejectInvalid(err);
    },
  };
}
