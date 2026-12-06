// KEYflower — Quantum-Resistant Peer Identity & Pinning (ID1+).
//
// Pure identity module (ID-DESIGN.md): zero `node:crypto` imports and zero
// algorithm literals. Every cryptographic operation delegates to `src/suite.mjs`
// (enforced by test/run.mjs §0).
//
// Milestone ID1: Public Identity Cards (`*.id.json`, mode 0644, max 64 KiB).
//   - Strictly public, zero-secret (never carries priv, rootKey, genome,
//     storage, hw, prekey, or sharedRoot — completely separate from secret
//     `pollen` grains).
//   - Suite v2+ only (requires a suite with a signature algorithm; v1 flowers
//     are refused with a clear `kf migrate` message).
//   - Domain-separated signature: UTF-8(`${s.domain}/id-card\n${canonical(body)}`).
//   - Canonical fingerprint is always recomputed from `identity` via suite
//     `fingerprint()` and omitted from the signed body so displayed fingerprints
//     and signed bytes can never diverge.

import {
  suite as getSuite,
  CURRENT,
  canonical,
  signWire,
  verifyWire,
  fingerprint,
} from "./src/suite.mjs";

export const ID_CARD_KIND = "keyflower/id/v1";
export const ID_CARD_PURPOSE = "id-card";
export const ID_CARD_MAX_BYTES = 64 * 1024;

export const FORBIDDEN_SECRET_KEYS = Object.freeze([
  "priv",
  "rootKey",
  "genome",
  "storage",
  "hw",
  "prekey",
  "sharedRoot",
]);

export const PROTO_POLLUTION_KEYS = Object.freeze([
  "__proto__",
  "constructor",
  "prototype",
]);

export const MAX_LABEL_LEN = 256;
export const MAX_CLAIMS = 16;
export const MAX_CLAIM_KEY_LEN = 128;
export const MAX_CLAIM_VAL_LEN = 512;
export const MAX_EXPIRES_DAYS = 36_500; // ~100 years

const FORBIDDEN_SECRET_SET = new Set(FORBIDDEN_SECRET_KEYS);
const PROTO_POLLUTION_SET = new Set(PROTO_POLLUTION_KEYS);
const DAY_MS = 86_400_000;
const MAX_JSON_DEPTH = 16;

// Strict UTC ISO-8601 regex: YYYY-MM-DDTHH:MM:SS(.frac)?Z
const UTC_ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;
const CANONICAL_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const FINGERPRINT_HEX_RE = /^[0-9a-f]{32}$/;

// ---------------------------------------------------------------------------
// shared validation & hardening helpers (reusable across ID1–ID5)
// ---------------------------------------------------------------------------

export function isPlainObject(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

export function normalizeFingerprint(fp) {
  if (typeof fp !== "string") {
    throw new TypeError("fingerprint must be a string");
  }
  const norm = fp.replace(/\s+/g, "").toLowerCase();
  if (!FINGERPRINT_HEX_RE.test(norm)) {
    throw new Error(`invalid identity fingerprint format "${fp}" (expected 32 hex digits)`);
  }
  return norm;
}

export function formatFingerprint(hex) {
  const norm = normalizeFingerprint(hex);
  return norm.match(/.{4}/g).join(" ");
}

// Reject prototype-pollution keys anywhere in a parsed JSON tree.
export function assertNoProtoPollution(value, { label = "JSON document", depth = 0 } = {}) {
  if (depth > MAX_JSON_DEPTH) {
    throw new Error(`${label} exceeds maximum nesting depth (${MAX_JSON_DEPTH})`);
  }
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoProtoPollution(value[i], { label, depth: depth + 1 });
    }
    return;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (PROTO_POLLUTION_SET.has(key)) {
      throw new Error(`${label} contains forbidden property "${key}"`);
    }
    assertNoProtoPollution(value[key], { label, depth: depth + 1 });
  }
}

// Enforce pre-JSON.parse byte ceiling and prototype-pollution guard.
export function parseBoundedJson(input, { maxBytes, label = "JSON document" }) {
  let text;
  let byteLength;
  if (Buffer.isBuffer(input) || input instanceof Uint8Array) {
    byteLength = input.byteLength;
    if (byteLength > maxBytes) {
      throw new RangeError(`${label} exceeds maximum size of ${maxBytes} bytes (got ${byteLength})`);
    }
    text = Buffer.from(input.buffer, input.byteOffset, input.byteLength).toString("utf8");
  } else if (typeof input === "string") {
    byteLength = Buffer.byteLength(input, "utf8");
    if (byteLength > maxBytes) {
      throw new RangeError(`${label} exceeds maximum size of ${maxBytes} bytes (got ${byteLength})`);
    }
    text = input;
  } else {
    throw new TypeError(`${label} must be a JSON string, Buffer, or Uint8Array`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`${label} is not valid JSON`);
  }
  assertNoProtoPollution(parsed, { label });
  return parsed;
}

// Reject forbidden secret keys anywhere inside a public artifact.
export function assertNoForbiddenSecrets(value, { label = "identity card", depth = 0 } = {}) {
  if (depth > MAX_JSON_DEPTH) {
    throw new Error(`${label} exceeds maximum nesting depth (${MAX_JSON_DEPTH})`);
  }
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoForbiddenSecrets(value[i], { label, depth: depth + 1 });
    }
    return;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_SECRET_SET.has(key)) {
      throw new Error(`${label} contains forbidden secret field "${key}" (public artifacts must never carry secrets or pollen)`);
    }
    assertNoForbiddenSecrets(value[key], { label, depth: depth + 1 });
  }
}

// Strict ISO-8601 UTC timestamp validation (rejects calendar overflow like Feb 30).
export function parseUtcIso(str, fieldName = "timestamp") {
  if (typeof str !== "string") {
    throw new TypeError(`${fieldName} must be an ISO-8601 UTC string`);
  }
  const m = UTC_ISO_RE.exec(str);
  if (!m) {
    throw new Error(`${fieldName} must be a strict ISO-8601 UTC timestamp ending in Z (got "${str}")`);
  }
  const ms = Date.parse(str);
  if (!Number.isFinite(ms)) {
    throw new Error(`${fieldName} is not a valid timestamp ("${str}")`);
  }
  const d = new Date(ms);
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (
    d.getUTCFullYear() !== year
    || d.getUTCMonth() + 1 !== month
    || d.getUTCDate() !== day
    || d.getUTCHours() !== hour
    || d.getUTCMinutes() !== minute
    || d.getUTCSeconds() !== second
  ) {
    throw new Error(`${fieldName} has an out-of-range calendar date/time ("${str}")`);
  }
  return ms;
}

function assertCanonicalBase64(str, fieldName) {
  if (typeof str !== "string" || str.length === 0 || !CANONICAL_B64_RE.test(str)) {
    throw new Error(`${fieldName} must be a non-empty canonical base64 string`);
  }
  const decoded = Buffer.from(str, "base64");
  if (decoded.length === 0 || decoded.toString("base64") !== str) {
    throw new Error(`${fieldName} must be a non-empty canonical base64 string`);
  }
}

function validateLabel(label) {
  if (typeof label !== "string" || label.length === 0 || label.length > MAX_LABEL_LEN) {
    throw new Error(`label must be a non-empty string (max ${MAX_LABEL_LEN} chars)`);
  }
  if (/[\x00-\x1f\x7f]/.test(label)) {
    throw new Error("label must not contain control characters");
  }
  return label;
}

export function validateClaims(claims) {
  if (!isPlainObject(claims)) {
    throw new TypeError("claims must be a flat plain object of string values");
  }
  assertNoProtoPollution(claims, { label: "claims" });
  assertNoForbiddenSecrets(claims, { label: "claims" });
  const keys = Object.keys(claims);
  if (keys.length > MAX_CLAIMS) {
    throw new Error(`claims may have at most ${MAX_CLAIMS} entries (got ${keys.length})`);
  }
  const clean = {};
  for (const k of keys.sort()) {
    if (k.length === 0 || k.length > MAX_CLAIM_KEY_LEN) {
      throw new Error(`claim key "${k}" must be 1..${MAX_CLAIM_KEY_LEN} chars`);
    }
    if (/[\x00-\x1f\x7f]/.test(k)) {
      throw new Error(`claim key "${k}" must not contain control characters`);
    }
    const v = claims[k];
    if (typeof v !== "string") {
      throw new TypeError(`claim "${k}" value must be a string`);
    }
    if (v.length > MAX_CLAIM_VAL_LEN) {
      throw new Error(`claim "${k}" value exceeds max length of ${MAX_CLAIM_VAL_LEN} chars`);
    }
    clean[k] = v;
  }
  return clean;
}

function requireSigSuite(suiteId) {
  if (!Number.isInteger(suiteId)) {
    throw new Error(`invalid suite version "${suiteId}" (expected integer suite id)`);
  }
  const s = getSuite(suiteId);
  if (!s.sig) {
    throw new Error(`suite v${s.id} has no identity signature algorithm (suite v${CURRENT}+ required; run kf migrate)`);
  }
  return s;
}

function resolveNowMs(now) {
  const ms = now instanceof Date ? now.getTime() : (typeof now === "number" ? now : Date.parse(now));
  if (!Number.isFinite(ms)) throw new TypeError("now must be a finite timestamp");
  return ms;
}

// ---------------------------------------------------------------------------
// ID1: Public Identity Cards (`*.id.json`)
// ---------------------------------------------------------------------------

const idCardMessage = (s, body) => Buffer.from(`${s.domain}/${ID_CARD_PURPOSE}\n${canonical(body)}`, "utf8");

function coerceCardObject(cardInput) {
  if (typeof cardInput === "string" || Buffer.isBuffer(cardInput) || cardInput instanceof Uint8Array) {
    return parseBoundedJson(cardInput, { maxBytes: ID_CARD_MAX_BYTES, label: "identity card" });
  }
  if (isPlainObject(cardInput)) {
    assertNoProtoPollution(cardInput, { label: "identity card" });
    let serialized;
    try {
      serialized = JSON.stringify(cardInput);
    } catch {
      throw new TypeError("identity card object is not JSON-serializable");
    }
    const byteLength = Buffer.byteLength(serialized, "utf8");
    if (byteLength > ID_CARD_MAX_BYTES) {
      throw new RangeError(`identity card exceeds maximum size of ${ID_CARD_MAX_BYTES} bytes (got ${byteLength})`);
    }
    return cardInput;
  }
  throw new TypeError("identity card must be a JSON string, Buffer, Uint8Array, or plain object");
}

// Export a strictly public, zero-secret, self-signed identity card from a v2+ flower.
export function exportIdentityCard(
  flower,
  { label, expiresAt, expiresInDays, claims, now = Date.now() } = {},
) {
  if (!flower || typeof flower !== "object") {
    throw new TypeError("exportIdentityCard requires a flower object");
  }
  const s = requireSigSuite(flower.suite);
  if (!flower.identity || typeof flower.identity.pub !== "string" || typeof flower.identity.priv !== "string") {
    throw new Error("this flower has no identity keypair (run kf migrate)");
  }
  assertCanonicalBase64(flower.identity.pub, "flower.identity.pub");

  const cardLabel = validateLabel(label !== undefined ? label : flower.label);
  const createdMs = resolveNowMs(now);
  const createdAt = new Date(createdMs).toISOString();

  if (expiresAt !== undefined && expiresInDays !== undefined) {
    throw new Error("specify either expiresAt or expiresInDays, not both");
  }
  let expIso;
  if (expiresInDays !== undefined) {
    if (typeof expiresInDays !== "number" || !Number.isFinite(expiresInDays) || expiresInDays <= 0 || expiresInDays > MAX_EXPIRES_DAYS) {
      throw new Error(`expiresInDays must be a finite number in (0, ${MAX_EXPIRES_DAYS}]`);
    }
    expIso = new Date(createdMs + Math.round(expiresInDays * DAY_MS)).toISOString();
  } else if (expiresAt !== undefined) {
    if (expiresAt === null) {
      throw new TypeError("expiresAt must be omitted when unset (never null)");
    }
    const rawExp = expiresAt instanceof Date ? expiresAt.toISOString() : expiresAt;
    const expMs = parseUtcIso(rawExp, "expiresAt");
    if (expMs <= createdMs) {
      throw new Error("expiresAt must be strictly after createdAt");
    }
    expIso = rawExp;
  }

  let cleanClaims;
  if (claims !== undefined) {
    if (claims === null) {
      throw new TypeError("claims must be omitted when unset (never null)");
    }
    const validated = validateClaims(claims);
    if (Object.keys(validated).length > 0) cleanClaims = validated;
  }

  // Construct strictly from explicit public allowlist — never spread `flower` or `pollen`.
  const body = {
    v: s.id,
    kind: ID_CARD_KIND,
    label: cardLabel,
    identity: flower.identity.pub,
    createdAt,
    ...(expIso !== undefined ? { expiresAt: expIso } : {}),
    ...(cleanClaims !== undefined ? { claims: cleanClaims } : {}),
  };

  // Belt-and-suspenders zero-secret invariant check before signing.
  assertNoForbiddenSecrets(body, { label: "identity card" });

  const sig = signWire(s, flower.identity.priv, idCardMessage(s, body));
  const card = { ...body, sig };

  const bytes = Buffer.byteLength(JSON.stringify(card), "utf8");
  if (bytes > ID_CARD_MAX_BYTES) {
    throw new RangeError(`exported identity card exceeds maximum size of ${ID_CARD_MAX_BYTES} bytes (got ${bytes})`);
  }
  return card;
}

function validateCardStructure(card) {
  if (!isPlainObject(card)) {
    throw new Error("identity card must be a JSON object");
  }
  assertNoForbiddenSecrets(card, { label: "identity card" });
  if (Object.hasOwn(card, "fingerprint")) {
    throw new Error("identity card must not carry a redundant fingerprint field (fingerprints are derived from identity)");
  }
  if (card.kind !== ID_CARD_KIND) {
    throw new Error(`unexpected identity card kind "${card.kind}" (expected "${ID_CARD_KIND}")`);
  }
  const s = requireSigSuite(card.v);
  validateLabel(card.label);
  assertCanonicalBase64(card.identity, "identity");
  const createdMs = parseUtcIso(card.createdAt, "createdAt");

  let expiresMs = null;
  if (Object.hasOwn(card, "expiresAt")) {
    expiresMs = parseUtcIso(card.expiresAt, "expiresAt");
    if (expiresMs <= createdMs) {
      throw new Error("identity card expiresAt must be strictly after createdAt");
    }
  }

  let claims = {};
  if (Object.hasOwn(card, "claims")) {
    claims = validateClaims(card.claims);
  }

  assertCanonicalBase64(card.sig, "sig");
  return { s, createdMs, expiresMs, claims };
}

// Strict verification of a public identity card. Throws on any violation:
// size > 64 KiB, invalid JSON, prototype pollution, forbidden secret fields,
// redundant fingerprint field, wrong kind/suite (incl. v1), malformed fields,
// invalid signature / wrong key algorithm, expiration (unless allowExpired),
// or --expect fingerprint mismatch.
export function verifyIdentityCard(
  cardInput,
  { expectFingerprint = null, now = Date.now(), allowExpired = false } = {},
) {
  const card = coerceCardObject(cardInput);
  const { s, expiresMs, claims } = validateCardStructure(card);

  // Strip ONLY `sig` before canonicalizing so no unauthenticated field can ride inside.
  const { sig, ...body } = card;
  if (!verifyWire(s, body.identity, idCardMessage(s, body), sig)) {
    throw new Error("identity card signature is invalid (tampered, corrupt, or wrong key type)");
  }

  const fp = fingerprint(s, body.identity);
  const nowMs = resolveNowMs(now);
  const expired = expiresMs !== null && nowMs > expiresMs;
  if (expired && !allowExpired) {
    throw new Error(`identity card expired at ${body.expiresAt}`);
  }

  if (expectFingerprint != null) {
    const expectedNorm = normalizeFingerprint(expectFingerprint);
    const actualNorm = normalizeFingerprint(fp);
    if (actualNorm !== expectedNorm) {
      throw new Error(`identity card fingerprint is ${fp}, expected ${expectFingerprint}`);
    }
  }

  return {
    valid: true,
    suite: s.id,
    kind: body.kind,
    label: body.label,
    identity: body.identity,
    fingerprint: fp,
    createdAt: body.createdAt,
    expiresAt: body.expiresAt ?? null,
    expired,
    claims,
  };
}

// Diagnostic inspection of a public identity card. Still enforces size limits,
// JSON validity, prototype-pollution guards, and zero-secret refusal (never
// inspects secret pollen/flower blobs), then reports signature & expiry state.
export function inspectIdentityCard(cardInput, { now = Date.now() } = {}) {
  const card = coerceCardObject(cardInput);
  if (!isPlainObject(card)) {
    throw new Error("identity card must be a JSON object");
  }
  assertNoForbiddenSecrets(card, { label: "identity card" });

  let s, expiresMs, claims;
  try {
    ({ s, expiresMs, claims } = validateCardStructure(card));
  } catch (err) {
    return {
      valid: false,
      signatureValid: false,
      expired: false,
      suite: Number.isInteger(card.v) ? card.v : null,
      kind: typeof card.kind === "string" ? card.kind : null,
      label: typeof card.label === "string" ? card.label : null,
      identity: typeof card.identity === "string" ? card.identity : null,
      fingerprint: null,
      createdAt: typeof card.createdAt === "string" ? card.createdAt : null,
      expiresAt: typeof card.expiresAt === "string" ? card.expiresAt : null,
      claims: null,
      error: err.message,
    };
  }

  const { sig, ...body } = card;
  const signatureValid = verifyWire(s, body.identity, idCardMessage(s, body), sig);
  const fp = fingerprint(s, body.identity);
  const nowMs = resolveNowMs(now);
  const expired = expiresMs !== null && nowMs > expiresMs;

  let error = null;
  if (!signatureValid) {
    error = "identity card signature is invalid (tampered, corrupt, or wrong key type)";
  } else if (expired) {
    error = `identity card expired at ${body.expiresAt}`;
  }

  return {
    valid: signatureValid && !expired,
    signatureValid,
    expired,
    suite: s.id,
    kind: body.kind,
    label: body.label,
    identity: body.identity,
    fingerprint: fp,
    createdAt: body.createdAt,
    expiresAt: body.expiresAt ?? null,
    claims,
    error,
  };
}
