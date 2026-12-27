// KEYflower — Zero-Trust Blind WebSocket Rendezvous Relay (v0.3.0).
//
// Enables two online agents behind NAT/firewalls to meet outbound over `ws://`
// or `wss://` without opening inbound ports and without trusting the relay:
//   - Strictly blind ciphertext forwarder: inspects ZERO frame contents,
//     holds ZERO keys, persists ZERO disk state, and never sees plaintext or
//     secret pollen.
//   - All authenticity, confidentiality, replay defense, revocation (CRL), and
//     post-quantum forward secrecy remain 100% end-to-end in `handshake.mjs`,
//     `ratchet.mjs`, `tunnel/reliable-frame.mjs`, and `tunnel/mcp-policy.mjs`.
//   - A full `--room auto` room goes to the two identities it is named after
//     (relay-claim.mjs), so nobody else can keep them out of it.
//   - Hard DoS & resource bounds: 2-peer room cap (default), max rooms, max
//     connections per IP, pre-buffer `maxFrameBytes`, per-connection sliding
//     window rate limit, bounded pending queue (so peer A can send before peer B
//     joins without startup races), idle timeouts, and optional operator
//     `Authorization: Bearer <token>` access gating.
//
// Zero runtime dependencies; zero `node:crypto` imports; passes test/run.mjs §0.

import http from "node:http";
import https from "node:https";
import { randomBytes } from "../src/suite.mjs";
import { DEFAULT_MAX_FRAME_BYTES } from "../src/tunnel-session.mjs";
import { RELAY_CLAIM, RELAY_CLAIM_HEADER, RELAY_PEER_CHANGED, isClaimableRoom, verifyRelayClaim } from "./relay-claim.mjs";
import {
  WS_OP_TEXT,
  WS_OP_BIN,
  WS_OP_PONG,
  WS_OP_PING,
  computeWsAccept,
  encodeWsFrame,
  encodeWsClose,
  createWsFrameParser,
} from "./ws-frame.mjs";

export const RELAY_PROTOCOL = "keyflower-relay/v1";
export const DEFAULT_RELAY_MAX_ROOMS = 1024;
export const DEFAULT_RELAY_MAX_PEERS_PER_ROOM = 2;
export const DEFAULT_RELAY_MAX_CONNS_PER_IP = 32;
export const DEFAULT_RELAY_IDLE_TIMEOUT_MS = 300_000;
export const DEFAULT_RELAY_PING_INTERVAL_MS = 30_000;
export const DEFAULT_RELAY_MAX_FRAMES_PER_SEC = 120;
export const DEFAULT_RELAY_MAX_PENDING_FRAMES = 16;
export const DEFAULT_RELAY_MAX_PENDING_BYTES = 256 * 1024;
export const DEFAULT_RELAY_PENDING_TTL_MS = 30_000;
export const DEFAULT_RELAY_CLAIM_TIMEOUT_MS = 5_000;
const MAX_WAITING_PER_ROOM = 8;
const MAX_WAITING_PER_IP = 4;

const CLAIM_PREFIX = Buffer.from(RELAY_CLAIM, "utf8");
const ROOM_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

function constantTimeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function rejectUpgrade(socket, statusCode, statusText, body = "") {
  const payload = body || `${statusCode} ${statusText}\n`;
  try {
    socket.write(
      `HTTP/1.1 ${statusCode} ${statusText}\r\n` +
      `Content-Type: text/plain; charset=utf-8\r\n` +
      `Content-Length: ${Buffer.byteLength(payload, "utf8")}\r\n` +
      `Connection: close\r\n\r\n${payload}`,
    );
  } catch {}
  try { socket.destroy(); } catch {}
}

function parseRoomFromUrl(urlStr) {
  if (typeof urlStr !== "string") return null;
  const qIdx = urlStr.indexOf("?");
  const path = qIdx === -1 ? urlStr : urlStr.slice(0, qIdx);
  if (!path.startsWith("/room/")) return null;
  let rawRoom;
  try {
    rawRoom = decodeURIComponent(path.slice("/room/".length));
  } catch {
    return null;
  }
  if (!ROOM_ID_RE.test(rawRoom)) return null;
  return rawRoom;
}

function writeDiag(stderr, label, msg) {
  if (!stderr || stderr.destroyed || stderr.writableEnded) return;
  try { stderr.write(`🌼 [${label}] ${msg}\n`); } catch {}
}

/**
 * Create a blind zero-trust WebSocket rendezvous relay server.
 */
export function createRelayServer({
  host = "127.0.0.1",
  port = 8080,
  tls = null,
  authToken = null,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  maxRooms = DEFAULT_RELAY_MAX_ROOMS,
  maxPeersPerRoom = DEFAULT_RELAY_MAX_PEERS_PER_ROOM,
  maxConnsPerIp = DEFAULT_RELAY_MAX_CONNS_PER_IP,
  idleTimeoutMs = DEFAULT_RELAY_IDLE_TIMEOUT_MS,
  pingIntervalMs = DEFAULT_RELAY_PING_INTERVAL_MS,
  maxFramesPerSec = DEFAULT_RELAY_MAX_FRAMES_PER_SEC,
  maxPendingFrames = DEFAULT_RELAY_MAX_PENDING_FRAMES,
  maxPendingBytes = DEFAULT_RELAY_MAX_PENDING_BYTES,
  pendingTtlMs = DEFAULT_RELAY_PENDING_TTL_MS,
  claimTimeoutMs = DEFAULT_RELAY_CLAIM_TIMEOUT_MS,
  label = "relay",
  stderr = null,
} = {}) {
  const rooms = new Map(); // roomId -> { peers: Set<client>, pending: Array<{ from, opcode, payload, ts }>, pendingBytes }
  const ipCounts = new Map(); // ip -> number
  const allClients = new Set();
  let closed = false;
  let pingTimer = null;

  function stats() {
    return {
      ok: true,
      protocol: RELAY_PROTOCOL,
      rooms: rooms.size,
      clients: allClients.size,
      maxRooms,
      maxPeersPerRoom,
      maxFrameBytes,
    };
  }

  function requestHandler(req, res) {
    const path = (req.url || "/").split("?")[0];
    if (req.method === "GET" && (path === "/healthz" || path === "/")) {
      const body = JSON.stringify(stats()) + "\n";
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": Buffer.byteLength(body, "utf8"),
        "Cache-Control": "no-store",
      });
      res.end(body);
      return;
    }
    const body = "Not Found\n";
    res.writeHead(404, {
      "Content-Type": "text/plain; charset=utf-8",
      "Content-Length": Buffer.byteLength(body, "utf8"),
    });
    res.end(body);
  }

  const server = tls
    ? https.createServer(tls, requestHandler)
    : http.createServer(requestHandler);

  function pruneExpiredPending(room, now) {
    while (room.pending.length > 0 && now - room.pending[0].ts > pendingTtlMs) {
      const dropped = room.pending.shift();
      room.pendingBytes -= dropped.payload.length;
    }
  }

  function cleanupRoomIfEmpty(roomId) {
    const room = rooms.get(roomId);
    if (room && room.peers.size === 0 && room.waiting.size === 0) {
      room.pending.length = 0;
      room.pendingBytes = 0;
      rooms.delete(roomId);
    }
  }

  function removeClient(client) {
    if (client.removed) return;
    client.removed = true;
    clearTimeout(client.claimTimer);
    allClients.delete(client);
    const prev = ipCounts.get(client.ip) || 0;
    if (prev <= 1) ipCounts.delete(client.ip);
    else ipCounts.set(client.ip, prev - 1);

    const room = rooms.get(client.roomId);
    if (room) {
      room.peers.delete(client);
      room.waiting.delete(client);
      // Drop any queued frames authored by the departed client.
      for (let i = room.pending.length - 1; i >= 0; i--) {
        if (room.pending[i].from === client) {
          room.pendingBytes -= room.pending[i].payload.length;
          room.pending.splice(i, 1);
        }
      }
      settleRoom(room);
      cleanupRoomIfEmpty(client.roomId);
    }
  }

  function sendFrame(client, opcode, payload) {
    if (client.socket.destroyed || client.socket.writableEnded) return false;
    try {
      client.socket.write(encodeWsFrame(opcode, payload, { mask: false }));
      return true;
    } catch {
      return false;
    }
  }

  function closeClient(client, code = 1000, reason = "") {
    if (!client.socket.destroyed && !client.socket.writableEnded) {
      try { client.socket.write(encodeWsClose(code, reason, { mask: false })); } catch {}
      try { client.socket.end(); } catch {}
    }
    try { client.socket.destroy(); } catch {}
    removeClient(client);
  }

  // Ask a client which of the room's two identities it is (relay-claim.mjs).
  function askClaim(client) {
    if (client.nonce) return;
    client.nonce = randomBytes(32).toString("hex");
    sendFrame(client, WS_OP_PING, Buffer.from(RELAY_CLAIM + client.nonce, "utf8"));
    client.claimTimer = setTimeout(() => {
      client.claimFailed = true;
      const room = rooms.get(client.roomId);
      if (room?.waiting.has(client)) closeClient(client, 1008, "room is full");
      else if (room) settleRoom(room);
    }, claimTimeoutMs);
    client.claimTimer.unref?.();
  }

  function onClaim(client, text) {
    if (!client.nonce || client.owner || client.claimFailed) return; // not asked, or answered
    clearTimeout(client.claimTimer);
    const room = rooms.get(client.roomId);
    client.owner = verifyRelayClaim(text, { relay: client.relayHost, room: client.roomId, nonce: client.nonce });
    if (!client.owner) client.claimFailed = true;
    if (!room) return;
    if (room.waiting.has(client) && !client.owner) { closeClient(client, 1008, "room is full"); return; }
    settleRoom(room);
  }

  // Somebody outside has proven a place. Ask those inside, put out who can't answer
  // (and an earlier connection of the same identity), then let the owner in.
  function settleRoom(room) {
    if (room.settling) return;
    room.settling = true;
    const full = () => room.peers.size >= maxPeersPerRoom;
    let putOut = 0;
    const evict = (test, reason) => {
      for (const peer of [...room.peers]) {
        if (!full()) return;
        if (test(peer)) { closeClient(peer, 1008, reason); putOut++; }
      }
    };
    try {
      for (const next of [...room.waiting]) {
        if (!next.owner) continue;
        putOut = 0;
        evict((p) => p.owner === next.owner, "replaced by a newer connection");
        evict((p) => p.claimFailed, "this room belongs to others");
        if (full()) {
          const unsure = [...room.peers].filter((p) => p.canClaim && !p.owner);
          unsure.forEach(askClaim);
          if (unsure.length > 0) continue; // until they answer, or their time is up
          evict((p) => !p.owner, "this room belongs to others"); // too old to be asked
        }
        if (full()) continue;
        room.waiting.delete(next);
        // What the other peer sent so far may have gone to the one who left.
        if (putOut > 0) for (const p of room.peers) sendFrame(p, WS_OP_PING, Buffer.from(RELAY_PEER_CHANGED, "utf8"));
        admit(room, next);
      }
    } finally {
      room.settling = false;
    }
  }

  function admit(room, client) {
    room.peers.add(client);
    // Frames queued by a peer that was alone in the room.
    pruneExpiredPending(room, Date.now());
    const mine = room.pending.filter((item) => item.from === client);
    for (const item of room.pending) if (item.from !== client) sendFrame(client, item.opcode, item.payload);
    room.pending = mine;
    room.pendingBytes = mine.reduce((n, item) => n + item.payload.length, 0);
    for (const item of client.early.splice(0)) forward(client, item.opcode, item.payload);
  }

  function forward(client, opcode, payload) {
    const room = rooms.get(client.roomId);
    if (!room) return;
    const ts = Date.now();
    let delivered = 0;
    for (const peer of room.peers) {
      if (peer === client) continue;
      if (sendFrame(peer, opcode, payload)) delivered += 1;
    }
    if (delivered === 0 && maxPendingFrames > 0 && payload.length <= maxPendingBytes) {
      pruneExpiredPending(room, ts);
      while (room.pending.length >= maxPendingFrames || room.pendingBytes + payload.length > maxPendingBytes) {
        const oldest = room.pending.shift();
        if (!oldest) break;
        room.pendingBytes -= oldest.payload.length;
      }
      room.pending.push({ from: client, opcode, payload, ts });
      room.pendingBytes += payload.length;
    }
  }

  server.on("upgrade", (req, socket, head) => {
    if (closed) {
      rejectUpgrade(socket, 503, "Service Unavailable");
      return;
    }

    const upgrade = String(req.headers.upgrade || "").toLowerCase();
    const wsKey = req.headers["sec-websocket-key"];
    const wsVer = req.headers["sec-websocket-version"];
    if (upgrade !== "websocket" || typeof wsKey !== "string" || wsVer !== "13") {
      rejectUpgrade(socket, 400, "Bad Request", "expected WebSocket RFC 6455 upgrade\n");
      return;
    }

    if (authToken) {
      const auth = String(req.headers.authorization || "");
      const expected = `Bearer ${authToken}`;
      if (!constantTimeEqualStr(auth, expected)) {
        rejectUpgrade(socket, 401, "Unauthorized", "invalid relay authorization token\n");
        return;
      }
    }

    const roomId = parseRoomFromUrl(req.url || "");
    if (!roomId) {
      rejectUpgrade(socket, 400, "Bad Request", "invalid room path (expected /room/<id>)\n");
      return;
    }

    const ip = socket.remoteAddress || "unknown";
    const ipCount = ipCounts.get(ip) || 0;
    if (maxConnsPerIp > 0 && ipCount >= maxConnsPerIp) {
      rejectUpgrade(socket, 429, "Too Many Requests", "per-IP connection limit reached\n");
      return;
    }

    let room = rooms.get(roomId);
    if (!room) {
      if (maxRooms > 0 && rooms.size >= maxRooms) {
        rejectUpgrade(socket, 503, "Service Unavailable", "relay room capacity reached\n");
        return;
      }
      room = { peers: new Set(), waiting: new Set(), pending: [], pendingBytes: 0, settling: false };
      rooms.set(roomId, room);
    }

    const canClaim = req.headers[RELAY_CLAIM_HEADER] === "1" && isClaimableRoom(roomId);
    const full = maxPeersPerRoom > 0 && room.peers.size >= maxPeersPerRoom;
    if (full && (!canClaim || room.waiting.size >= MAX_WAITING_PER_ROOM || [...room.waiting].filter((c) => c.ip === ip).length >= MAX_WAITING_PER_IP)) {
      rejectUpgrade(socket, 409, "Conflict", "room is full\n");
      return;
    }

    let accept;
    try {
      accept = computeWsAccept(wsKey);
    } catch {
      cleanupRoomIfEmpty(roomId);
      rejectUpgrade(socket, 400, "Bad Request", "invalid Sec-WebSocket-Key\n");
      return;
    }

    socket.setNoDelay(true);
    if (idleTimeoutMs > 0) socket.setTimeout(idleTimeoutMs);

    const client = {
      socket,
      roomId,
      ip,
      removed: false,
      lastSeen: Date.now(),
      windowStart: Date.now(),
      windowFrames: 0,
      relayHost: String(req.headers.host || ""),
      canClaim,
      nonce: null,        // set once this client was asked
      owner: null,        // the fingerprint it has proven
      claimFailed: false,
      claimTimer: null,
      early: [],          // sent while waiting to be let in
    };
    if (full) room.waiting.add(client);
    allClients.add(client);
    ipCounts.set(ip, ipCount + 1);

    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\n` +
      `Upgrade: websocket\r\n` +
      `Connection: Upgrade\r\n` +
      `Sec-WebSocket-Accept: ${accept}\r\n` +
      `X-Keyflower-Relay: ${RELAY_PROTOCOL}\r\n\r\n`,
    );

    if (full) askClaim(client);
    else admit(room, client);

    const parser = createWsFrameParser({
      maxFrameBytes,
      expectMasked: true,
      onMessage(opcode, payload) {
        const ts = Date.now();
        client.lastSeen = ts;
        if (maxFramesPerSec > 0) {
          if (ts - client.windowStart >= 1000) {
            client.windowStart = ts;
            client.windowFrames = 0;
          }
          client.windowFrames += 1;
          if (client.windowFrames > maxFramesPerSec) {
            closeClient(client, 1008, "rate limit exceeded");
            return;
          }
        }
        if (opcode !== WS_OP_TEXT && opcode !== WS_OP_BIN) {
          closeClient(client, 1003, "unsupported opcode");
          return;
        }
        // An answer to the relay's own question: never passed on, asked for or not.
        if (payload.length >= CLAIM_PREFIX.length && payload.subarray(0, CLAIM_PREFIX.length).equals(CLAIM_PREFIX)) {
          onClaim(client, payload.toString("utf8"));
          return;
        }
        if (rooms.get(roomId)?.waiting.has(client)) {
          const bytes = client.early.reduce((n, item) => n + item.payload.length, payload.length);
          if (client.early.length >= Math.max(1, maxPendingFrames) || bytes > maxPendingBytes) closeClient(client, 1008, "room is full");
          else client.early.push({ opcode, payload });
          return;
        }
        forward(client, opcode, payload);
      },
      onPing(payload) {
        client.lastSeen = Date.now();
        sendFrame(client, WS_OP_PONG, payload);
      },
      onPong() {
        client.lastSeen = Date.now();
      },
      onClose() {
        closeClient(client, 1000, "bye");
      },
      onError(err) {
        closeClient(client, err.wsCloseCode || 1002, err.code || "protocol error");
      },
    });

    socket.on("data", (chunk) => parser.push(chunk));
    socket.on("timeout", () => closeClient(client, 1001, "idle timeout"));
    socket.on("error", () => removeClient(client));
    socket.on("close", () => removeClient(client));

    if (head && head.length > 0) parser.push(head);
  });

  function listen() {
    return new Promise((resolve, reject) => {
      const onErr = (err) => {
        server.off("listening", onListen);
        reject(err);
      };
      const onListen = () => {
        server.off("error", onErr);
        const addr = server.address();
        const scheme = tls ? "wss" : "ws";
        const boundHost = typeof addr === "object" && addr ? addr.address : host;
        const boundPort = typeof addr === "object" && addr ? addr.port : port;
        const displayHost = boundHost.includes(":") ? `[${boundHost}]` : boundHost;
        const url = `${scheme}://${displayHost}:${boundPort}`;

        if (pingIntervalMs > 0) {
          pingTimer = setInterval(() => {
            const now = Date.now();
            for (const c of Array.from(allClients)) {
              if (idleTimeoutMs > 0 && now - c.lastSeen > idleTimeoutMs) {
                closeClient(c, 1001, "idle timeout");
                continue;
              }
              sendFrame(c, WS_OP_PING, Buffer.alloc(0));
            }
          }, pingIntervalMs);
          pingTimer.unref?.();
        }
        writeDiag(stderr, label, `listening on ${url} (blind zero-trust relay, max-rooms=${maxRooms}, max-frame=${maxFrameBytes})`);
        resolve({ host: boundHost, port: boundPort, scheme, url });
      };
      server.once("error", onErr);
      server.once("listening", onListen);
      server.listen(port, host);
    });
  }

  function close() {
    if (closed) return Promise.resolve();
    closed = true;
    if (pingTimer) {
      clearInterval(pingTimer);
      pingTimer = null;
    }
    for (const c of Array.from(allClients)) {
      closeClient(c, 1001, "server shutting down");
    }
    rooms.clear();
    ipCounts.clear();
    return new Promise((resolve) => {
      try {
        server.close(() => resolve());
      } catch {
        resolve();
      }
    });
  }

  return {
    listen,
    close,
    stats,
    server,
  };
}
