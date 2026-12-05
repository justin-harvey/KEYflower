// KEYflower — optional fixed-bucket inner frame padding (MILESTONES.md M5).
//
// Why this exists:
//   AES-256-GCM ciphertext length equals plaintext byte length. Without padding,
//   a passive observer watching the encrypted wire can infer message-length
//   patterns (e.g., short tool errors vs. large resource payloads).
//
// How it works:
//   Before passing plaintext to `ratchetEncrypt`, `padPlaintext(text, bucket)`
//   wraps it in a self-delimiting UTF-8 envelope:
//     `kf2pad:1:<8-hex-utf8-byte-len>:<plaintext><"0"...>`
//   padded to an exact multiple of `bucket` bytes (UTF-8 byte length).
//   Because AES-256-GCM preserves plaintext length, every encrypted message
//   falling into the same bucket produces the EXACT SAME ciphertext byte length
//   on the wire.
//
// Honesty:
//   - Fixed-bucket padding hides plaintext length ONLY up to bucket granularity.
//   - Ratchet headers (`pub`, `ct`, `pn`, `n`), reliable envelope fields
//     (`type`, `epoch`, `seq`, `ack`), packet counts, and inter-message timing
//     remain observable on the wire.
//   - Disabled (`0`) by default for byte-identical compatibility with M1–M4.
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithms.

export const PAD_PREFIX = "kf2pad:1:";
export const PAD_HEADER_BYTES = 18; // "kf2pad:1:" (9) + 8 hex chars + ":" (1)
export const MIN_PAD_BUCKET = 64;
export const MAX_PAD_BUCKET = 65_536;
export const DEFAULT_PAD_BUCKET = 0; // off by default

const PAD_CHAR_CODE = 0x30; // ASCII '0'
const HEX8_RE = /^[0-9a-f]{8}$/;

export function validatePadBucket(bucketSize) {
  if (bucketSize == null || bucketSize === 0) return 0;
  if (!Number.isInteger(bucketSize) || bucketSize < MIN_PAD_BUCKET || bucketSize > MAX_PAD_BUCKET) {
    throw new RangeError(
      `padBucket must be 0 (disabled) or an integer between ${MIN_PAD_BUCKET} and ${MAX_PAD_BUCKET} bytes`
    );
  }
  return bucketSize;
}

export function isPaddedPayload(text) {
  return typeof text === "string" && text.startsWith(PAD_PREFIX);
}

export function padPlaintext(plaintext, bucketSize) {
  if (typeof plaintext !== "string") {
    throw new TypeError("padPlaintext requires a UTF-8 string");
  }
  const bucket = validatePadBucket(bucketSize);
  if (bucket === 0) return plaintext;

  const plainBuf = Buffer.from(plaintext, "utf8");
  const contentLen = PAD_HEADER_BYTES + plainBuf.length;
  const targetLen = Math.ceil(contentLen / bucket) * bucket;
  const padLen = targetLen - contentLen;
  const lenHex = plainBuf.length.toString(16).padStart(8, "0");

  const out = Buffer.allocUnsafe(targetLen);
  out.write(`${PAD_PREFIX}${lenHex}:`, 0, PAD_HEADER_BYTES, "ascii");
  plainBuf.copy(out, PAD_HEADER_BYTES);
  if (padLen > 0) out.fill(PAD_CHAR_CODE, contentLen, targetLen);
  return out.toString("utf8");
}

export function unpadPlaintext(payload, { required = false, bucketSize = 0 } = {}) {
  if (typeof payload !== "string") {
    throw new TypeError("unpadPlaintext requires a UTF-8 string");
  }
  const bucket = validatePadBucket(bucketSize);
  if (!payload.startsWith(PAD_PREFIX)) {
    if (required) {
      throw new Error("expected fixed-bucket padded payload (missing kf2pad:1: header)");
    }
    return payload;
  }

  const rawBuf = Buffer.from(payload, "utf8");
  if (rawBuf.length < PAD_HEADER_BYTES) {
    throw new Error("truncated padded payload header");
  }
  if (bucket > 0 && (rawBuf.length % bucket !== 0 || rawBuf.length < bucket)) {
    throw new Error(`padded payload length ${rawBuf.length} is not a multiple of bucket size ${bucket}`);
  }

  const lenHex = rawBuf.subarray(PAD_PREFIX.length, PAD_PREFIX.length + 8).toString("ascii");
  const sep = rawBuf[PAD_HEADER_BYTES - 1];
  if (!HEX8_RE.test(lenHex) || sep !== 0x3a) {
    throw new Error("malformed padded payload length header");
  }

  const plainLen = Number.parseInt(lenHex, 16);
  const plainEnd = PAD_HEADER_BYTES + plainLen;
  if (plainEnd > rawBuf.length) {
    throw new Error("padded payload declared length exceeds frame bytes");
  }

  for (let i = plainEnd; i < rawBuf.length; i++) {
    if (rawBuf[i] !== PAD_CHAR_CODE) {
      throw new Error("corrupted fixed-bucket padding bytes");
    }
  }

  return rawBuf.subarray(PAD_HEADER_BYTES, plainEnd).toString("utf8");
}
