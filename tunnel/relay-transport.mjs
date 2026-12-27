// KEYflower — Zero-Dependency WebSocket Relay Client & Online Handshake Runner (v0.3.0).
//
// Connects outbound over `ws://` or `wss://` to a blind KEYflower rendezvous
// relay (`tunnel/relay-server.mjs`), presenting the exact same line-stream
// `(in, out)` contract as `tunnel/net-transport.mjs` so `kf tunnel`, `kf mcp`,
// and `kf pair` work seamlessly behind NAT/firewalls without inbound ports.
//
// Security properties:
//   - Pre-buffer `maxFrameBytes` enforced inside the RFC 6455 frame parser.
//   - Embedded newline/CR smuggling guard on incoming/outgoing line frames.
//   - Optional custom TLS options (`ca`, `cert`, `key`, `rejectUnauthorized`,
//     `servername`) and optional operator `Authorization: Bearer <token>`.
//   - `runOnlineHandshakeOverRelay()` runs `handshake.mjs` (3-message ML-DSA-87
//     + ML-KEM-1024 authenticated key agreement) over a blind relay room without
//     ever exposing secret `0600` pollen over the network.
//   - Zero `node:crypto` imports and zero algorithm literals (passes test/run.mjs §0).

import net from "node:net";
import tls from "node:tls";
import { Transform } from "node:stream";
import { DEFAULT_MAX_FRAME_BYTES } from "../src/tunnel-session.mjs";
import {
  DEFAULT_IDLE_TIMEOUT_MS,
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_RECONNECT_BASE_MS,
  DEFAULT_RECONNECT_MAX_MS,
} from "./net-transport.mjs";
import {
  WS_OP_TEXT,
  WS_OP_BIN,
  WS_OP_PONG,
  computeWsAccept,
  generateWsKey,
  encodeWsFrame,
  encodeWsClose,
  createWsFrameParser,
} from "./ws-frame.mjs";
import { RELAY_CLAIM, RELAY_CLAIM_HEADER, RELAY_PEER_CHANGED, createRelayClaimer } from "./relay-claim.mjs";
import {
  createOnlineInitiator,
  createOnlineResponder,
  validateRoom,
} from "../handshake.mjs";

const NL = Buffer.from("\n", "utf8");
const HEADER_END = Buffer.from("\r\n\r\n", "ascii");
const MAX_HTTP_HEADER_BYTES = 16 * 1024;
export const DEFAULT_HANDSHAKE_TIMEOUT_MS = 30_000;

function makeCodedError(message, code) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function writeDiag(stderr, label, msg) {
  if (!stderr || stderr.destroyed || stderr.writableEnded) return;
  try { stderr.write(`🌼 [${label}] ${msg}\n`); } catch {}
}

export function isRelayEndpoint(spec) {
  if (typeof spec !== "string") return false;
  const s = spec.trim().toLowerCase();
  return s.startsWith("ws://") || s.startsWith("wss://");
}

/**
 * Parse a `ws://` or `wss://` relay endpoint. Accepts either:
 *   - `ws[s]://host[:port]/room/<roomId>`
 *   - `ws[s]://host[:port]` combined with `{ room: "<roomId>" }`
 */
export function parseRelayEndpoint(spec, { room = null } = {}) {
  if (typeof spec !== "string" || !spec.trim()) {
    throw new TypeError("relay endpoint must be a ws:// or wss:// URL");
  }
  let u;
  try {
    u = new URL(spec.trim());
  } catch (e) {
    throw new Error(`invalid relay URL "${spec}": ${e.message}`);
  }
  if (u.protocol !== "ws:" && u.protocol !== "wss:") {
    throw new Error(`relay endpoint must use ws:// or wss:// (got "${u.protocol}")`);
  }
  const secure = u.protocol === "wss:";
  const host = u.hostname;
  if (!host) throw new Error(`relay URL "${spec}" is missing a hostname`);
  const port = u.port ? Number(u.port) : (secure ? 443 : 80);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError(`invalid relay port: ${u.port}`);
  }

  let roomId = room ? validateRoom(room) : null;
  let path = u.pathname || "/";
  if (path.startsWith("/room/")) {
    const pathRoom = decodeURIComponent(path.slice("/room/".length));
    validateRoom(pathRoom);
    if (roomId && roomId !== pathRoom) {
      throw new Error(`relay URL room "${pathRoom}" conflicts with --room "${roomId}"`);
    }
    roomId = pathRoom;
  } else if (roomId) {
    const base = path.endsWith("/") ? path.slice(0, -1) : path;
    path = `${base}/room/${encodeURIComponent(roomId)}`;
  } else {
    throw new Error(`relay endpoint "${spec}" requires /room/<id> in the URL or --room <id>`);
  }

  const query = u.search || "";
  const requestPath = `${path}${query}`;
  const displayHost = host.includes(":") ? `[${host}]` : host;
  const defaultPort = secure ? 443 : 80;
  const hostHeader = port === defaultPort ? displayHost : `${displayHost}:${port}`;
  const url = `${u.protocol}//${hostHeader}${requestPath}`;

  return {
    kind: "relay",
    secure,
    host,
    port,
    room: roomId,
    path: requestPath,
    hostHeader,
    url,
  };
}

export function formatRelayEndpoint(ep) {
  return ep.url;
}

/**
 * Open a single RFC 6455 WebSocket connection to a relay room.
 */
export function openRelaySocket(endpointSpec, {
  room = null,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
  connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS,
  tls: tlsOpts = null,
  authToken = null,
  claim = null, // from createRelayClaimer: answers the relay when the room is full
  onPeerChanged = null,
} = {}) {
  const ep = typeof endpointSpec === "object" && endpointSpec?.kind === "relay"
    ? endpointSpec
    : parseRelayEndpoint(endpointSpec, { room });

  return new Promise((resolve, reject) => {
    let settled = false;
    let upgraded = false;
    let headerBuf = Buffer.alloc(0);
    const wsKey = generateWsKey();
    const expectedAccept = computeWsAccept(wsKey);

    const sock = ep.secure
      ? tls.connect({
          host: ep.host,
          port: ep.port,
          servername: tlsOpts?.servername || (net.isIP(ep.host) ? undefined : ep.host),
          ...(tlsOpts || {}),
        })
      : net.connect({ host: ep.host, port: ep.port });

    sock.setNoDelay(true);

    const connectTimer = connectTimeoutMs > 0
      ? setTimeout(() => {
          if (settled) return;
          settled = true;
          const err = makeCodedError(`relay connect to ${ep.url} timed out after ${connectTimeoutMs}ms`, "KF_CONNECT_TIMEOUT");
          try { sock.destroy(); } catch {}
          reject(err);
        }, connectTimeoutMs)
      : null;
    connectTimer?.unref?.();

    const failBeforeUpgrade = (err) => {
      if (settled) return;
      settled = true;
      if (connectTimer) clearTimeout(connectTimer);
      try { sock.destroy(); } catch {}
      reject(err);
    };

    const connectEvent = ep.secure ? "secureConnect" : "connect";
    sock.once(connectEvent, () => {
      const lines = [
        `GET ${ep.path} HTTP/1.1`,
        `Host: ${ep.hostHeader}`,
        `Upgrade: websocket`,
        `Connection: Upgrade`,
        `Sec-WebSocket-Key: ${wsKey}`,
        `Sec-WebSocket-Version: 13`,
      ];
      if (claim) lines.push(`${RELAY_CLAIM_HEADER}: 1`);
      if (authToken) lines.push(`Authorization: Bearer ${authToken}`);
      sock.write(lines.join("\r\n") + "\r\n\r\n");
    });

    const listeners = {
      message: new Set(),
      close: new Set(),
      error: new Set(),
    };
    const earlyMessages = [];
    let parser = null;
    let closed = false;

    function emitClose(code, reason) {
      if (closed) return;
      closed = true;
      for (const fn of listeners.close) {
        try { fn(code, reason); } catch {}
      }
    }
    function emitError(err) {
      for (const fn of listeners.error) {
        try { fn(err); } catch {}
      }
    }

    const wsHandle = {
      endpoint: ep,
      socket: sock,
      get closed() { return closed; },
      sendText(text) {
        if (closed || sock.destroyed || sock.writableEnded) return false;
        const payload = Buffer.isBuffer(text) ? text : Buffer.from(String(text), "utf8");
        if (payload.byteLength > maxFrameBytes) {
          throw makeCodedError(`outbound relay frame exceeds ${maxFrameBytes} byte limit`, "KF_FRAME_TOO_LARGE");
        }
        sock.write(encodeWsFrame(WS_OP_TEXT, payload, { mask: true }));
        return true;
      },
      close(code = 1000, reason = "") {
        if (closed) return;
        if (!sock.destroyed && !sock.writableEnded) {
          try { sock.write(encodeWsClose(code, reason, { mask: true })); } catch {}
          try { sock.end(); } catch {}
        }
        try { sock.destroy(); } catch {}
        emitClose(code, reason);
      },
      onMessage(fn) {
        listeners.message.add(fn);
        if (earlyMessages.length > 0) {
          const batch = earlyMessages.splice(0, earlyMessages.length);
          for (const item of batch) {
            try { fn(item.payload, item.opcode); } catch {}
          }
        }
        return () => listeners.message.delete(fn);
      },
      onClose(fn) { listeners.close.add(fn); return () => listeners.close.delete(fn); },
      onError(fn) { listeners.error.add(fn); return () => listeners.error.delete(fn); },
    };

    sock.on("data", (chunk) => {
      if (!upgraded) {
        headerBuf = headerBuf.length === 0 ? Buffer.from(chunk) : Buffer.concat([headerBuf, chunk]);
        const endIdx = headerBuf.indexOf(HEADER_END);
        if (endIdx === -1) {
          if (headerBuf.length > MAX_HTTP_HEADER_BYTES) {
            failBeforeUpgrade(makeCodedError("relay HTTP upgrade response exceeded 16 KiB", "KF_WS_UPGRADE"));
          }
          return;
        }
        const headText = headerBuf.subarray(0, endIdx).toString("latin1");
        const rest = headerBuf.subarray(endIdx + 4);
        headerBuf = Buffer.alloc(0);

        const headerLines = headText.split("\r\n");
        const statusLine = headerLines[0] || "";
        const m = statusLine.match(/^HTTP\/1\.[01]\s+(\d{3})\s*(.*)$/);
        if (!m || m[1] !== "101") {
          const status = m ? `${m[1]} ${m[2]}`.trim() : statusLine;
          failBeforeUpgrade(makeCodedError(`relay upgrade rejected (${status})`, "KF_WS_UPGRADE"));
          return;
        }

        const headers = Object.create(null);
        for (let i = 1; i < headerLines.length; i++) {
          const colon = headerLines[i].indexOf(":");
          if (colon === -1) continue;
          const k = headerLines[i].slice(0, colon).trim().toLowerCase();
          const v = headerLines[i].slice(colon + 1).trim();
          headers[k] = v;
        }
        if (headers["sec-websocket-accept"] !== expectedAccept) {
          failBeforeUpgrade(makeCodedError("relay Sec-WebSocket-Accept mismatch", "KF_WS_UPGRADE"));
          return;
        }

        upgraded = true;
        settled = true;
        if (connectTimer) clearTimeout(connectTimer);
        if (idleTimeoutMs > 0) sock.setTimeout(idleTimeoutMs);

        parser = createWsFrameParser({
          maxFrameBytes,
          expectMasked: false,
          onMessage(opcode, payload) {
            if (opcode !== WS_OP_TEXT && opcode !== WS_OP_BIN) return;
            if (listeners.message.size === 0) {
              earlyMessages.push({ opcode, payload });
              return;
            }
            for (const fn of listeners.message) {
              try { fn(payload, opcode); } catch {}
            }
          },
          onPing(payload) {
            if (!sock.destroyed && !sock.writableEnded) {
              try { sock.write(encodeWsFrame(WS_OP_PONG, payload, { mask: true })); } catch {}
              const ask = claim ? payload.toString("utf8") : "";
              if (ask === RELAY_PEER_CHANGED) onPeerChanged?.();
              if (ask.startsWith(RELAY_CLAIM) && /^[0-9a-f]{64}$/.test(ask.slice(RELAY_CLAIM.length))) {
                try { wsHandle.sendText(claim({ nonce: ask.slice(RELAY_CLAIM.length), relay: ep.hostHeader })); } catch {}
              }
            }
          },
          onClose(code, reason) {
            wsHandle.close(code, reason);
          },
          onError(err) {
            emitError(err);
            wsHandle.close(err.wsCloseCode || 1002, err.code || "protocol error");
          },
        });

        resolve(wsHandle);
        if (rest.length > 0) parser.push(rest);
        return;
      }

      parser?.push(chunk);
    });

    sock.on("timeout", () => {
      const err = makeCodedError("relay connection idle timeout", "KF_IDLE_TIMEOUT");
      if (!upgraded) {
        failBeforeUpgrade(err);
        return;
      }
      emitError(err);
      wsHandle.close(1001, "idle timeout");
    });

    sock.on("error", (err) => {
      if (!upgraded) {
        failBeforeUpgrade(err);
        return;
      }
      emitError(err);
      emitClose(1006, err.message);
    });

    sock.on("close", () => {
      if (!upgraded) {
        failBeforeUpgrade(makeCodedError("relay socket closed before WebSocket upgrade completed", "KF_WS_UPGRADE"));
        return;
      }
      emitClose(1006, "socket closed");
    });
  });
}

function wrapRelaySocketAsLineStreams(ws, { maxFrameBytes = DEFAULT_MAX_FRAME_BYTES, onFrameViolation } = {}) {
  const inbound = new Transform({
    transform(chunk, _enc, cb) { cb(null, chunk); },
  });
  let outBuf = "";
  const outbound = new Transform({
    transform(chunk, _enc, cb) {
      outBuf += chunk.toString("utf8");
      while (true) {
        const nl = outBuf.indexOf("\n");
        if (nl === -1) {
          if (Buffer.byteLength(outBuf, "utf8") > maxFrameBytes) {
            outBuf = "";
            cb(makeCodedError(`outbound relay frame exceeds ${maxFrameBytes} byte limit`, "KF_FRAME_TOO_LARGE"));
            return;
          }
          break;
        }
        let line = outBuf.slice(0, nl);
        outBuf = outBuf.slice(nl + 1);
        if (line.endsWith("\r")) line = line.slice(0, -1);
        if (!line) continue;
        try {
          ws.sendText(line);
        } catch (err) {
          cb(err);
          return;
        }
      }
      cb();
    },
    flush(cb) {
      const tail = outBuf.trim();
      outBuf = "";
      if (tail) {
        try { ws.sendText(tail); } catch (err) { cb(err); return; }
      }
      cb();
    },
  });

  ws.onMessage((payload) => {
    if (payload.byteLength > maxFrameBytes) {
      onFrameViolation?.(makeCodedError(`inbound relay frame exceeds ${maxFrameBytes} byte limit`, "KF_FRAME_TOO_LARGE"));
      ws.close(1009, "frame too large");
      return;
    }
    if (payload.includes(0x0a) || payload.includes(0x0d)) {
      onFrameViolation?.(makeCodedError("inbound relay frame contains embedded newline/CR", "KF_FRAME_INVALID"));
      ws.close(1002, "embedded newline");
      return;
    }
    if (!inbound.destroyed && !inbound.writableEnded) {
      inbound.write(Buffer.concat([payload, NL]));
    }
  });

  ws.onClose(() => {
    if (!inbound.destroyed && !inbound.writableEnded) inbound.end();
    if (!outbound.destroyed) outbound.destroy();
  });

  outbound.on("finish", () => ws.close(1000, "done"));
  outbound.on("error", () => ws.close(1002, "outbound error"));

  let rejected = false;
  function rejectInvalid(err) {
    if (rejected) return;
    rejected = true;
    ws.close(1008, err?.code || "invalid frame");
  }

  return {
    in: inbound,
    out: outbound,
    ws,
    endpoint: ws.endpoint,
    rejectInvalid,
    close: () => ws.close(1000, "closed"),
  };
}

/**
 * Reconnectable relay transport client exposing the same API as `createNetClient`.
 */
export function createRelayClient({
  endpoint,
  room = null,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
  connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS,
  tls: tlsOpts = null,
  authToken = null,
  claim = null,
  reconnect = true,
  reconnectBaseMs = DEFAULT_RECONNECT_BASE_MS,
  reconnectMaxMs = DEFAULT_RECONNECT_MAX_MS,
  label = "relay-client",
  stderr = null,
  onConnect,
  onDisconnect,
} = {}) {
  const ep = parseRelayEndpoint(endpoint, { room });
  let closed = false;
  let active = null;
  let reconnectTimer = null;
  let attempt = 0;

  function scheduleReconnect() {
    if (closed || !reconnect || reconnectTimer) return;
    const delay = Math.min(reconnectMaxMs, reconnectBaseMs * Math.pow(2, Math.min(attempt, 8)));
    attempt += 1;
    writeDiag(stderr, label, `relay disconnected; reconnecting in ${delay}ms`);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (closed) return;
      dial().catch((err) => {
        writeDiag(stderr, label, `relay reconnect failed: ${err.message}`);
        scheduleReconnect();
      });
    }, delay);
    reconnectTimer.unref?.();
  }

  async function dial() {
    const ws = await openRelaySocket(ep, {
      maxFrameBytes,
      idleTimeoutMs,
      connectTimeoutMs,
      tls: tlsOpts,
      authToken,
      claim,
      onPeerChanged: reconnect ? () => active?.close() : null, // comes back and replays
    });
    if (closed) {
      ws.close(1000, "closed");
      throw makeCodedError("relay client closed", "KF_CLOSED");
    }
    attempt = 0;
    const conn = wrapRelaySocketAsLineStreams(ws, {
      maxFrameBytes,
      onFrameViolation: (err) => writeDiag(stderr, label, `frame violation: ${err.message}`),
    });
    active = conn;
    ws.onClose(() => {
      if (active === conn) active = null;
      onDisconnect?.(conn);
      scheduleReconnect();
    });
    await onConnect?.(conn);
    return conn;
  }

  function close() {
    if (closed) return;
    closed = true;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    active?.close();
    active = null;
  }

  return {
    connect: dial,
    close,
    endpoint: () => ep,
    activeConnection: () => active,
  };
}

/**
 * Bind any reconnectable bridge (`startReliableResponderBridge`,
 * `startReliableHostBridge`, `startReliableStreamBridge`) to a blind relay room.
 */
export function bindBridgeToRelay(bridge, opts) {
  let activeConn = null;
  const client = createRelayClient({
    ...opts,
    onConnect: async (conn) => {
      activeConn = conn;
      await bridge.attachTransport(conn.in, conn.out);
    },
    onDisconnect: (conn) => {
      if (activeConn === conn) activeConn = null;
    },
  });
  return {
    client,
    rejectActiveConnection(err) {
      activeConn?.rejectInvalid(err);
    },
  };
}

/**
 * Execute the 3-message authenticated ML-KEM-1024 online handshake (`handshake.mjs`)
 * over a blind rendezvous relay room.
 *
 * Neither side ever transmits secret `0600` pollen over the relay; peers authenticate
 * via pinned ML-DSA-87 identities + local CRL and finish with a ready-to-save ratchet
 * session (`initInitiator` / `initResponder`).
 */
export async function runOnlineHandshakeOverRelay({
  role,
  flower,
  endpoint,
  room = null,
  expectPeerFingerprint,
  expectPeerIdentity,
  allowUnpinned = false,
  isRevoked,
  hybrid = false,
  topic = "default", // what `--room auto` was derived with
  tls: tlsOpts = null,
  authToken = null,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  timeoutMs = DEFAULT_HANDSHAKE_TIMEOUT_MS,
  resendIntervalMs = 1500,
  label = "pair",
  stderr = null,
} = {}) {
  if (role !== "initiator" && role !== "responder") {
    throw makeCodedError(`handshake role must be "initiator" or "responder" (got "${role}")`, "KF_HANDSHAKE_INVALID");
  }
  const ep = parseRelayEndpoint(endpoint, { room });

  // Validate pinning/suite eagerly before opening any network socket.
  const initiator = role === "initiator"
    ? createOnlineInitiator(flower, {
        room: ep.room,
        expectPeerFingerprint,
        expectPeerIdentity,
        allowUnpinned,
        isRevoked,
        hybrid,
      })
    : null;
  const responder = role === "responder"
    ? createOnlineResponder(flower, {
        room: ep.room,
        expectPeerFingerprint,
        expectPeerIdentity,
        allowUnpinned,
        isRevoked,
        hybrid,
      })
    : null;

  const ws = await openRelaySocket(ep, {
    maxFrameBytes,
    idleTimeoutMs: Math.max(timeoutMs + 5000, 10_000),
    connectTimeoutMs: Math.min(timeoutMs, DEFAULT_CONNECT_TIMEOUT_MS),
    tls: tlsOpts,
    authToken,
    claim: createRelayClaimer({ flower, peerFingerprint: expectPeerFingerprint, topic, room: ep.room }),
  });

  return await new Promise((resolve, reject) => {
    let settled = false;
    let resendTimer = null;
    let responderPending = null;
    let invalidFrames = 0;
    const MAX_INVALID_FRAMES = 5;

    const timer = setTimeout(() => {
      fail(makeCodedError(`online handshake in room "${ep.room}" timed out after ${timeoutMs}ms`, "KF_HANDSHAKE_TIMEOUT"));
    }, timeoutMs);
    timer.unref?.();

    function cleanup() {
      clearTimeout(timer);
      if (resendTimer) { clearInterval(resendTimer); resendTimer = null; }
      try { ws.close(1000, "handshake done"); } catch {}
    }

    function done(result) {
      if (settled) return;
      settled = true;
      // Give the socket a brief tick to flush the final frame before closing.
      setTimeout(() => {
        cleanup();
        resolve(result);
      }, 25);
    }

    function fail(err) {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    }

    ws.onError((err) => fail(err));
    ws.onClose((code, reason) => {
      if (!settled) fail(makeCodedError(`relay closed during handshake (${code}${reason ? `: ${reason}` : ""})`, "KF_HANDSHAKE_CLOSED"));
    });

    if (role === "initiator") {
      const helloWire = JSON.stringify(initiator.hello);
      ws.sendText(helloWire);
      writeDiag(stderr, label, `sent signed ML-KEM hello in room "${ep.room}" (awaiting responder)`);

      // Periodically re-emit hello in case the responder joined after a pending-queue flush or reconnect.
      if (resendIntervalMs > 0) {
        resendTimer = setInterval(() => {
          if (!settled && !ws.closed) {
            try { ws.sendText(helloWire); } catch {}
          }
        }, resendIntervalMs);
        resendTimer.unref?.();
      }

      ws.onMessage((payload) => {
        if (settled) return;
        let result;
        try {
          result = initiator.finish(payload);
        } catch (err) {
          // Hard-fail immediately on security errors (pin mismatch, revocation, sig, downgrade).
          if (
            err.code === "KF_HANDSHAKE_PIN_MISMATCH" ||
            err.code === "KF_PEER_REVOKED" ||
            err.code === "KF_HANDSHAKE_SIG" ||
            err.code === "KF_HANDSHAKE_DOWNGRADE" ||
            err.code === "KF_HANDSHAKE_SUITE"
          ) {
            fail(err);
            return;
          }
          invalidFrames += 1;
          if (invalidFrames >= MAX_INVALID_FRAMES) fail(err);
          return;
        }
        ws.sendText(JSON.stringify(result.confirm));
        writeDiag(stderr, label, `verified responder ${result.peerFingerprint}; sent confirm`);
        done(result);
      });
    } else {
      writeDiag(stderr, label, `waiting in room "${ep.room}" for initiator hello`);
      ws.onMessage((payload) => {
        if (settled) return;
        if (!responderPending) {
          try {
            responderPending = responder.acceptHello(payload);
          } catch (err) {
            if (
              err.code === "KF_HANDSHAKE_PIN_MISMATCH" ||
              err.code === "KF_PEER_REVOKED" ||
              err.code === "KF_HANDSHAKE_SIG" ||
              err.code === "KF_HANDSHAKE_DOWNGRADE" ||
              err.code === "KF_HANDSHAKE_SUITE"
            ) {
              fail(err);
              return;
            }
            invalidFrames += 1;
            if (invalidFrames >= MAX_INVALID_FRAMES) fail(err);
            return;
          }
          ws.sendText(JSON.stringify(responderPending.accept));
          writeDiag(stderr, label, `verified initiator ${responderPending.peerFingerprint}; sent accept`);
          return;
        }

        // Ignore duplicate resent `hello` frames while awaiting `confirm`.
        try {
          const peek = JSON.parse(payload.toString("utf8"));
          if (peek && peek.phase === "hello") {
            ws.sendText(JSON.stringify(responderPending.accept));
            return;
          }
        } catch {}

        try {
          const result = responderPending.finish(payload);
          writeDiag(stderr, label, `confirmed shared ML-KEM root with ${result.peerFingerprint}`);
          done(result);
        } catch (err) {
          fail(err);
        }
      });
    }
  });
}
