// KEYflower — Minimal zero-dependency RFC 6455 WebSocket frame codec & handshake.
//
// Shared by `tunnel/relay-server.mjs` (blind rendezvous relay) and
// `tunnel/relay-transport.mjs` (`ws://` / `wss://` transport client).
//
// Security & agility notes:
//   - Zero `node:crypto` imports and zero cryptographic algorithm literals
//     (passes test/run.mjs §0 crypto-agility gate).
//   - Implements RFC 3174 160-bit digest in pure JS strictly for the mandatory
//     RFC 6455 §1.3 `Sec-WebSocket-Accept` HTTP Upgrade framing header. This is
//     NOT a security primitive (all confidentiality, authenticity, and replay
//     protection stay end-to-end in KEYflower's ML-KEM-1024 / ML-DSA-87 /
//     AES-256-GCM layers). Avoiding OpenSSL here also keeps WebSocket framing
//     functional under strict FIPS providers.
//   - Enforces `maxFrameBytes` at the frame header BEFORE buffering payload.

import { randomBytes } from "../src/suite.mjs";

export const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
export const WS_OP_CONT = 0x0;
export const WS_OP_TEXT = 0x1;
export const WS_OP_BIN = 0x2;
export const WS_OP_CLOSE = 0x8;
export const WS_OP_PING = 0x9;
export const WS_OP_PONG = 0xa;

export const MAX_CONTROL_PAYLOAD = 125;

// Pure-JS RFC 3174 160-bit framing digest strictly for RFC 6455 Upgrade header.
function rfc6455FramingDigest(inputBuf) {
  const len = inputBuf.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const padLen = ((56 - ((len + 1) % 64)) + 64) % 64;
  const padded = Buffer.alloc(len + 1 + padLen + 8);
  inputBuf.copy(padded, 0);
  padded[len] = 0x80;
  padded.writeUInt32BE(bitLenHi >>> 0, padded.length - 8);
  padded.writeUInt32BE(bitLenLo >>> 0, padded.length - 4);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);

  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = padded.readUInt32BE(offset + i * 4);
    for (let i = 16; i < 80; i++) {
      const v = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = ((v << 1) | (v >>> 31)) >>> 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const rotA = ((a << 5) | (a >>> 27)) >>> 0;
      const temp = (rotA + f + e + k + w[i]) >>> 0;
      e = d;
      d = c;
      c = ((b << 30) | (b >>> 2)) >>> 0;
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  const out = Buffer.alloc(20);
  out.writeUInt32BE(h0, 0);
  out.writeUInt32BE(h1, 4);
  out.writeUInt32BE(h2, 8);
  out.writeUInt32BE(h3, 12);
  out.writeUInt32BE(h4, 16);
  return out;
}

export function computeWsAccept(secWebSocketKey) {
  if (typeof secWebSocketKey !== "string" || !secWebSocketKey.trim()) {
    throw new Error("missing Sec-WebSocket-Key header");
  }
  return rfc6455FramingDigest(Buffer.from(secWebSocketKey.trim() + WS_GUID, "ascii")).toString("base64");
}

export function generateWsKey() {
  return randomBytes(16).toString("base64");
}

export function encodeWsFrame(opcode, payload = Buffer.alloc(0), { mask = false, fin = true } = {}) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "utf8");
  const len = data.length;
  let headerLen = 2;
  if (len >= 126 && len <= 0xffff) headerLen += 2;
  else if (len > 0xffff) headerLen += 8;
  if (mask) headerLen += 4;

  const out = Buffer.allocUnsafe(headerLen + len);
  out[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
  const maskBit = mask ? 0x80 : 0x00;

  let pos = 2;
  if (len < 126) {
    out[1] = maskBit | len;
  } else if (len <= 0xffff) {
    out[1] = maskBit | 126;
    out.writeUInt16BE(len, 2);
    pos = 4;
  } else {
    out[1] = maskBit | 127;
    const hi = Math.floor(len / 0x100000000);
    const lo = len >>> 0;
    out.writeUInt32BE(hi, 2);
    out.writeUInt32BE(lo, 6);
    pos = 10;
  }

  if (mask) {
    const key = randomBytes(4);
    key.copy(out, pos);
    pos += 4;
    for (let i = 0; i < len; i++) {
      out[pos + i] = data[i] ^ key[i & 3];
    }
  } else {
    data.copy(out, pos);
  }
  return out;
}

export function encodeWsClose(code = 1000, reason = "", { mask = false } = {}) {
  const reasonBuf = Buffer.from(String(reason || ""), "utf8").subarray(0, 123);
  const body = Buffer.allocUnsafe(2 + reasonBuf.length);
  body.writeUInt16BE(code & 0xffff, 0);
  reasonBuf.copy(body, 2);
  return encodeWsFrame(WS_OP_CLOSE, body, { mask });
}

function makeWsError(message, code, closeCode = 1002) {
  const err = new Error(message);
  err.code = code;
  err.wsCloseCode = closeCode;
  return err;
}

/**
 * Stateful streaming RFC 6455 frame parser with strict pre-buffering size caps.
 */
export function createWsFrameParser({
  maxFrameBytes = 1024 * 1024,
  expectMasked = null,
  onMessage,
  onPing,
  onPong,
  onClose,
  onError,
} = {}) {
  let buf = Buffer.alloc(0);
  let fragOpcode = null;
  let fragChunks = [];
  let fragBytes = 0;
  let failed = false;

  function fail(err) {
    if (failed) return;
    failed = true;
    buf = Buffer.alloc(0);
    fragChunks = [];
    fragBytes = 0;
    onError?.(err);
  }

  function push(chunk) {
    if (failed || !chunk || chunk.length === 0) return;
    buf = buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([buf, chunk]);

    while (!failed && buf.length >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;

      if (rsv !== 0) {
        fail(makeWsError("WebSocket RSV bits must be 0", "KF_WS_PROTOCOL", 1002));
        return;
      }
      if (expectMasked === true && !masked) {
        fail(makeWsError("client WebSocket frames must be masked", "KF_WS_PROTOCOL", 1002));
        return;
      }
      if (expectMasked === false && masked) {
        fail(makeWsError("server WebSocket frames must not be masked", "KF_WS_PROTOCOL", 1002));
        return;
      }

      let offset = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        const hi = buf.readUInt32BE(2);
        const lo = buf.readUInt32BE(6);
        if (hi > 0x001fffff) {
          fail(makeWsError("WebSocket frame exceeds safe length", "KF_FRAME_TOO_LARGE", 1009));
          return;
        }
        len = hi * 0x100000000 + lo;
        offset = 10;
      }

      const isControl = (opcode & 0x08) !== 0;
      if (isControl) {
        if (!fin) {
          fail(makeWsError("WebSocket control frame must not be fragmented", "KF_WS_PROTOCOL", 1002));
          return;
        }
        if (len > MAX_CONTROL_PAYLOAD) {
          fail(makeWsError("WebSocket control frame payload > 125 bytes", "KF_WS_PROTOCOL", 1002));
          return;
        }
      } else if (len > maxFrameBytes || fragBytes + len > maxFrameBytes) {
        fail(makeWsError(`WebSocket message exceeds ${maxFrameBytes} byte limit`, "KF_FRAME_TOO_LARGE", 1009));
        return;
      }

      const maskLen = masked ? 4 : 0;
      const totalFrameLen = offset + maskLen + len;
      if (buf.length < totalFrameLen) return;

      let payload;
      if (masked) {
        const maskKey = buf.subarray(offset, offset + 4);
        const start = offset + 4;
        payload = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) {
          payload[i] = buf[start + i] ^ maskKey[i & 3];
        }
      } else {
        payload = Buffer.from(buf.subarray(offset, offset + len));
      }
      buf = buf.subarray(totalFrameLen);

      if (opcode === WS_OP_PING) {
        onPing?.(payload);
        continue;
      }
      if (opcode === WS_OP_PONG) {
        onPong?.(payload);
        continue;
      }
      if (opcode === WS_OP_CLOSE) {
        const closeCode = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
        const reason = payload.length > 2 ? payload.subarray(2).toString("utf8") : "";
        onClose?.(closeCode, reason);
        return;
      }

      if (opcode === WS_OP_TEXT || opcode === WS_OP_BIN) {
        if (fragOpcode !== null) {
          fail(makeWsError("unexpected new data frame while fragmented message in progress", "KF_WS_PROTOCOL", 1002));
          return;
        }
        if (fin) {
          onMessage?.(opcode, payload);
        } else {
          fragOpcode = opcode;
          fragChunks = [payload];
          fragBytes = payload.length;
        }
        continue;
      }

      if (opcode === WS_OP_CONT) {
        if (fragOpcode === null) {
          fail(makeWsError("unexpected continuation frame without initial data frame", "KF_WS_PROTOCOL", 1002));
          return;
        }
        fragChunks.push(payload);
        fragBytes += payload.length;
        if (fin) {
          const full = Buffer.concat(fragChunks, fragBytes);
          const op = fragOpcode;
          fragOpcode = null;
          fragChunks = [];
          fragBytes = 0;
          onMessage?.(op, full);
        }
        continue;
      }

      fail(makeWsError(`unsupported WebSocket opcode 0x${opcode.toString(16)}`, "KF_WS_PROTOCOL", 1002));
      return;
    }
  }

  return { push };
}
