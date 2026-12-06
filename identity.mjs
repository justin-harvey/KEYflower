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
//
// Milestone ID2: Local Trust Store (`trusted.json`, mode 0600, max 2 MiB) &
// `@alias` pinning.
//   - Local-first pinned peer store with strict alias grammar, canonical
//     scopes (`pollen`, `tunnel`, `sign`, `auth`), optional expiry & note,
//     key-type + fingerprint consistency checks on load, and silent-TOFU
//     refusal (existing aliases cannot be overwritten with a different key
//     without explicit `--force` or a future ID5 rotation certificate).
//
// Milestone ID3: Detached Artifact Signatures (`*.kfsig`, mode 0644, max 32 KiB).
//   - Domain-separated signature: UTF-8(`${s.domain}/id-sign\n${canonical(body)}`).
//   - Mandatory non-empty ASCII `context` binding (default `"file"`, 1..128 chars)
//     so signatures issued for one purpose cannot be substituted into another.
//   - Suite digest over payload bytes (supports buffered and streaming inputs),
//     zero-secret and redundant-fingerprint refusal, optional CRL hook, and
//     `--expect` / `@alias` (`sign` scope) pinning.

import { readFileSync, statSync } from "node:fs";
import { writeAtomic } from "./src/fs.mjs";
import {
  suite as getSuite,
  CURRENT,
  digest,
  createHasher,
  canonical,
  pubFromWire,
  keyAlgorithm,
  signWire,
  verifyWire,
  fingerprint,
} from "./src/suite.mjs";

export const ID_CARD_KIND = "keyflower/id/v1";
export const ID_CARD_PURPOSE = "id-card";
export const ID_CARD_MAX_BYTES = 64 * 1024;

export const DETACHED_SIG_KIND = "keyflower/sig/v1";
export const DETACHED_SIG_PURPOSE = "id-sign";
export const DETACHED_SIG_MAX_BYTES = 32 * 1024;
export const DEFAULT_SIGN_CONTEXT = "file";
export const MAX_CONTEXT_LEN = 128;

export const TRUST_STORE_VERSION = 1;
export const TRUST_STORE_KIND = "keyflower/trusted-peers/v1";
export const TRUST_STORE_MAX_BYTES = 2 * 1024 * 1024;
export const TRUST_SCOPES = Object.freeze(["pollen", "tunnel", "sign", "auth"]);
export const MAX_NOTE_LEN = 512;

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
const TRUST_SCOPE_SET = new Set(TRUST_SCOPES);
const TRUST_STORE_TOP_KEYS = new Set(["v", "kind", "peers"]);
const TRUST_PEER_KEYS = new Set(["suite", "identity", "fingerprint", "scopes", "addedAt", "expiresAt", "note"]);
const DAY_MS = 86_400_000;
const MAX_JSON_DEPTH = 16;

// Strict UTC ISO-8601 regex: YYYY-MM-DDTHH:MM:SS(.frac)?Z
const UTC_ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;
const CANONICAL_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const FINGERPRINT_HEX_RE = /^[0-9a-f]{32}$/;
const LOWER_HEX_RE = /^[0-9a-f]+$/;
const ASCII_CONTEXT_RE = /^[\x20-\x7e]{1,128}$/;
const ALIAS_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DIGEST_HEX_LEN_BY_SUITE = new Map();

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
  { expectFingerprint = null, expectIdentity = null, now = Date.now(), allowExpired = false } = {},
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

  if (expectIdentity != null) {
    if (typeof expectIdentity !== "string" || body.identity !== expectIdentity) {
      throw new Error(`identity card public key does not match pinned identity (fingerprint ${fp})`);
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

// ---------------------------------------------------------------------------
// ID2: Local Trust Store (`trusted.json`) & `@alias` Pinning
// ---------------------------------------------------------------------------

export function validateAlias(alias) {
  if (typeof alias !== "string" || !ALIAS_RE.test(alias)) {
    throw new Error(
      `invalid alias "${alias}" (expected 1..64 chars matching [A-Za-z0-9][A-Za-z0-9._-]*; no @, whitespace, or path separators)`,
    );
  }
  if (alias.includes("..")) {
    throw new Error(`invalid alias "${alias}" (must not contain "..")`);
  }
  if (PROTO_POLLUTION_SET.has(alias)) {
    throw new Error(`invalid alias "${alias}" (forbidden property name)`);
  }
  return alias;
}

export function validateScopes(scopes) {
  if (scopes === undefined) return [...TRUST_SCOPES];
  if (!Array.isArray(scopes) || scopes.length === 0) {
    throw new Error(`scopes must be a non-empty array of canonical scopes (${TRUST_SCOPES.join(", ")})`);
  }
  const seen = new Set();
  for (const sc of scopes) {
    if (typeof sc !== "string" || !TRUST_SCOPE_SET.has(sc)) {
      throw new Error(`unknown trust scope "${sc}" (allowed: ${TRUST_SCOPES.join(", ")})`);
    }
    seen.add(sc);
  }
  // Return in canonical order for deterministic serialization.
  return TRUST_SCOPES.filter((sc) => seen.has(sc));
}

function validateNote(note) {
  if (typeof note !== "string" || note.length === 0 || note.length > MAX_NOTE_LEN) {
    throw new Error(`note must be a non-empty string (max ${MAX_NOTE_LEN} chars)`);
  }
  if (/[\x00-\x1f\x7f]/.test(note)) {
    throw new Error("note must not contain control characters");
  }
  return note;
}

function assertValidSuiteIdentityKey(s, pubWire) {
  assertCanonicalBase64(pubWire, "identity");
  let pub;
  try {
    pub = pubFromWire(pubWire);
  } catch {
    throw new Error("identity is not a valid SPKI DER public key");
  }
  if (keyAlgorithm(pub) !== s.sig) {
    throw new Error(`identity key algorithm is incompatible with suite v${s.id}`);
  }
}

export function createTrustStore() {
  return {
    v: TRUST_STORE_VERSION,
    kind: TRUST_STORE_KIND,
    peers: {},
  };
}

function coerceTrustStoreObject(storeInput) {
  if (typeof storeInput === "string" || Buffer.isBuffer(storeInput) || storeInput instanceof Uint8Array) {
    return parseBoundedJson(storeInput, { maxBytes: TRUST_STORE_MAX_BYTES, label: "trust store" });
  }
  if (isPlainObject(storeInput)) {
    assertNoProtoPollution(storeInput, { label: "trust store" });
    let serialized;
    try {
      serialized = JSON.stringify(storeInput);
    } catch {
      throw new TypeError("trust store object is not JSON-serializable");
    }
    const byteLength = Buffer.byteLength(serialized, "utf8");
    if (byteLength > TRUST_STORE_MAX_BYTES) {
      throw new RangeError(`trust store exceeds maximum size of ${TRUST_STORE_MAX_BYTES} bytes (got ${byteLength})`);
    }
    return storeInput;
  }
  throw new TypeError("trust store must be a JSON string, Buffer, Uint8Array, or plain object");
}

function normalizeTrustPeerEntry(alias, entry) {
  validateAlias(alias);
  if (!isPlainObject(entry)) {
    throw new Error(`trust store entry "${alias}" must be a plain object`);
  }
  assertNoForbiddenSecrets(entry, { label: `trust store entry "${alias}"` });
  for (const k of Object.keys(entry)) {
    if (!TRUST_PEER_KEYS.has(k)) {
      throw new Error(`trust store entry "${alias}" contains unexpected property "${k}"`);
    }
  }

  const s = requireSigSuite(entry.suite);
  assertValidSuiteIdentityKey(s, entry.identity);

  const derivedFp = fingerprint(s, entry.identity);
  if (typeof entry.fingerprint !== "string") {
    throw new Error(`trust store entry "${alias}" is missing fingerprint`);
  }
  if (normalizeFingerprint(entry.fingerprint) !== normalizeFingerprint(derivedFp)) {
    throw new Error(
      `trust store entry "${alias}" fingerprint ${entry.fingerprint} does not match its identity key (${derivedFp})`,
    );
  }

  if (!Array.isArray(entry.scopes)) {
    throw new Error(`trust store entry "${alias}" is missing scopes array`);
  }
  const scopes = validateScopes(entry.scopes);
  const addedMs = parseUtcIso(entry.addedAt, `peers.${alias}.addedAt`);

  let expiresAt;
  if (Object.hasOwn(entry, "expiresAt")) {
    const expMs = parseUtcIso(entry.expiresAt, `peers.${alias}.expiresAt`);
    if (expMs <= addedMs) {
      throw new Error(`trust store entry "${alias}" expiresAt must be strictly after addedAt`);
    }
    expiresAt = entry.expiresAt;
  }

  let note;
  if (Object.hasOwn(entry, "note")) {
    note = validateNote(entry.note);
  }

  return {
    suite: s.id,
    identity: entry.identity,
    fingerprint: derivedFp,
    scopes,
    addedAt: entry.addedAt,
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    ...(note !== undefined ? { note } : {}),
  };
}

// Parse and strictly validate a trust store (JSON string, Buffer, or object).
// Enforces 2 MiB ceiling before JSON.parse, prototype-pollution & zero-secret
// guards, suite v2+ key-type check, and identity<->fingerprint consistency.
export function parseTrustStore(storeInput) {
  const obj = coerceTrustStoreObject(storeInput);
  if (!isPlainObject(obj)) {
    throw new Error("trust store must be a JSON object");
  }
  assertNoForbiddenSecrets(obj, { label: "trust store" });
  for (const k of Object.keys(obj)) {
    if (!TRUST_STORE_TOP_KEYS.has(k)) {
      throw new Error(`trust store contains unexpected property "${k}"`);
    }
  }
  if (obj.v !== TRUST_STORE_VERSION) {
    throw new Error(`unsupported trust store version "${obj.v}" (expected ${TRUST_STORE_VERSION})`);
  }
  if (obj.kind !== TRUST_STORE_KIND) {
    throw new Error(`unexpected trust store kind "${obj.kind}" (expected "${TRUST_STORE_KIND}")`);
  }
  if (!isPlainObject(obj.peers)) {
    throw new Error("trust store peers must be a plain object");
  }

  const peers = {};
  for (const alias of Object.keys(obj.peers).sort()) {
    peers[alias] = normalizeTrustPeerEntry(alias, obj.peers[alias]);
  }
  return {
    v: TRUST_STORE_VERSION,
    kind: TRUST_STORE_KIND,
    peers,
  };
}

export function serializeTrustStore(store) {
  const clean = parseTrustStore(store);
  const text = JSON.stringify(clean, null, 2) + "\n";
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes > TRUST_STORE_MAX_BYTES) {
    throw new RangeError(`serialized trust store exceeds maximum size of ${TRUST_STORE_MAX_BYTES} bytes (got ${bytes})`);
  }
  return text;
}

// Load a local trust store from disk. Returns an empty store if the file does
// not exist yet; fails closed on oversized, unreadable, or corrupt files.
export function loadTrustStore(storePath) {
  let st;
  try {
    st = statSync(storePath);
  } catch (err) {
    if (err && err.code === "ENOENT") return createTrustStore();
    throw new Error(`cannot read trust store at ${storePath}: ${err?.message || String(err)}`);
  }
  if (st.size > TRUST_STORE_MAX_BYTES) {
    throw new RangeError(`trust store at ${storePath} exceeds maximum size of ${TRUST_STORE_MAX_BYTES} bytes (got ${st.size})`);
  }
  const raw = readFileSync(storePath);
  return parseTrustStore(raw);
}

// Persist a trust store atomically with mode 0600 via src/fs.mjs.
export function saveTrustStore(storePath, store) {
  const text = serializeTrustStore(store);
  writeAtomic(storePath, text, 0o600);
}

// Pin a verified public identity card under `alias` in the trust store.
// Refuses silent TOFU: overwriting an existing alias with a different
// fingerprint throws unless `force: true` is passed (ID5 will also accept a
// verified rotation certificate chaining from the existing pinned identity).
export function trustPeer(
  store,
  alias,
  cardInput,
  {
    scopes,
    expiresAt,
    expiresInDays,
    note,
    expectFingerprint = null,
    force = false,
    now = Date.now(),
  } = {},
) {
  const cleanStore = parseTrustStore(store);
  validateAlias(alias);

  const nowMs = resolveNowMs(now);
  const verified = verifyIdentityCard(cardInput, { expectFingerprint, now: nowMs });
  const cleanScopes = validateScopes(scopes);

  if (expiresAt !== undefined && expiresInDays !== undefined) {
    throw new Error("specify either expiresAt or expiresInDays, not both");
  }
  let pinExpiresAt;
  if (expiresInDays !== undefined) {
    if (typeof expiresInDays !== "number" || !Number.isFinite(expiresInDays) || expiresInDays <= 0 || expiresInDays > MAX_EXPIRES_DAYS) {
      throw new Error(`expiresInDays must be a finite number in (0, ${MAX_EXPIRES_DAYS}]`);
    }
    pinExpiresAt = new Date(nowMs + Math.round(expiresInDays * DAY_MS)).toISOString();
  } else if (expiresAt !== undefined) {
    if (expiresAt === null) {
      throw new TypeError("expiresAt must be omitted when unset (never null)");
    }
    const rawExp = expiresAt instanceof Date ? expiresAt.toISOString() : expiresAt;
    const expMs = parseUtcIso(rawExp, "expiresAt");
    if (expMs <= nowMs) {
      throw new Error("expiresAt must be strictly after addedAt");
    }
    pinExpiresAt = rawExp;
  } else if (verified.expiresAt !== null) {
    const cardExpMs = parseUtcIso(verified.expiresAt, "expiresAt");
    if (cardExpMs <= nowMs) {
      throw new Error(`identity card expired at ${verified.expiresAt}`);
    }
    pinExpiresAt = verified.expiresAt;
  }

  let cleanNote;
  if (note !== undefined) {
    if (note === null) {
      throw new TypeError("note must be omitted when unset (never null)");
    }
    cleanNote = validateNote(note);
  }

  const existing = Object.hasOwn(cleanStore.peers, alias) ? cleanStore.peers[alias] : null;
  let action = "added";
  let previousFingerprint = null;
  if (existing) {
    previousFingerprint = existing.fingerprint;
    const sameKey = normalizeFingerprint(existing.fingerprint) === normalizeFingerprint(verified.fingerprint)
      && existing.identity === verified.identity;
    if (!sameKey) {
      if (!force) {
        throw new Error(
          `alias "${alias}" is already pinned to fingerprint ${existing.fingerprint} ` +
          `(refusing silent overwrite with ${verified.fingerprint}; pass --force or a valid rotation certificate to replace)`,
        );
      }
      action = "replaced";
    } else {
      action = "updated";
    }
  }

  const entry = {
    suite: verified.suite,
    identity: verified.identity,
    fingerprint: verified.fingerprint,
    scopes: cleanScopes,
    addedAt: new Date(nowMs).toISOString(),
    ...(pinExpiresAt !== undefined ? { expiresAt: pinExpiresAt } : {}),
    ...(cleanNote !== undefined ? { note: cleanNote } : {}),
  };

  const nextPeers = { ...cleanStore.peers, [alias]: entry };
  const nextStore = parseTrustStore({
    v: TRUST_STORE_VERSION,
    kind: TRUST_STORE_KIND,
    peers: nextPeers,
  });

  return {
    store: nextStore,
    alias,
    action,
    previousFingerprint,
    entry: nextStore.peers[alias],
  };
}

export function untrustPeer(store, alias) {
  const cleanStore = parseTrustStore(store);
  validateAlias(alias);
  if (!Object.hasOwn(cleanStore.peers, alias)) {
    throw new Error(`unknown trusted alias "${alias}"`);
  }
  const removed = cleanStore.peers[alias];
  const nextPeers = {};
  for (const k of Object.keys(cleanStore.peers).sort()) {
    if (k !== alias) nextPeers[k] = cleanStore.peers[k];
  }
  return {
    store: {
      v: TRUST_STORE_VERSION,
      kind: TRUST_STORE_KIND,
      peers: nextPeers,
    },
    alias,
    removed,
  };
}

export function listTrustedPeers(
  store,
  { scope = null, includeExpired = true, now = Date.now() } = {},
) {
  const cleanStore = parseTrustStore(store);
  if (scope != null && (typeof scope !== "string" || !TRUST_SCOPE_SET.has(scope))) {
    throw new Error(`unknown trust scope "${scope}" (allowed: ${TRUST_SCOPES.join(", ")})`);
  }
  const nowMs = resolveNowMs(now);
  const out = [];
  for (const alias of Object.keys(cleanStore.peers).sort()) {
    const p = cleanStore.peers[alias];
    const expired = p.expiresAt !== undefined && nowMs > parseUtcIso(p.expiresAt, "expiresAt");
    if (!includeExpired && expired) continue;
    if (scope != null && !p.scopes.includes(scope)) continue;
    out.push({
      alias,
      suite: p.suite,
      identity: p.identity,
      fingerprint: p.fingerprint,
      scopes: [...p.scopes],
      addedAt: p.addedAt,
      expiresAt: p.expiresAt ?? null,
      note: p.note ?? null,
      expired,
    });
  }
  return out;
}

// Resolve a pinned `@alias` (or bare `alias`) from a trust store, enforcing
// optional scope, expiration, and optional CRL revocation callback (fail-closed).
export function resolveTrustedPeer(
  store,
  aliasRef,
  { scope = null, now = Date.now(), isRevoked = null } = {},
) {
  if (typeof aliasRef !== "string") {
    throw new TypeError("alias reference must be a string");
  }
  const rawAlias = aliasRef.startsWith("@") ? aliasRef.slice(1) : aliasRef;
  const alias = validateAlias(rawAlias);
  if (scope != null && (typeof scope !== "string" || !TRUST_SCOPE_SET.has(scope))) {
    throw new Error(`unknown trust scope "${scope}" (allowed: ${TRUST_SCOPES.join(", ")})`);
  }

  const cleanStore = parseTrustStore(store);
  if (!Object.hasOwn(cleanStore.peers, alias)) {
    throw new Error(`unknown trusted alias "@${alias}"`);
  }
  const peer = cleanStore.peers[alias];

  if (typeof isRevoked === "function" && isRevoked(peer.fingerprint)) {
    throw new Error(`trusted alias "@${alias}" (${peer.fingerprint}) is revoked`);
  }

  const nowMs = resolveNowMs(now);
  if (peer.expiresAt !== undefined && nowMs > parseUtcIso(peer.expiresAt, "expiresAt")) {
    throw new Error(`trusted alias "@${alias}" expired at ${peer.expiresAt}`);
  }

  if (scope != null && !peer.scopes.includes(scope)) {
    throw new Error(
      `trusted alias "@${alias}" does not allow scope "${scope}" (allowed: ${peer.scopes.join(", ")})`,
    );
  }

  return {
    alias,
    suite: peer.suite,
    identity: peer.identity,
    fingerprint: peer.fingerprint,
    scopes: [...peer.scopes],
    addedAt: peer.addedAt,
    expiresAt: peer.expiresAt ?? null,
    note: peer.note ?? null,
  };
}

// Resolve a CLI `--expect` specification: either a raw 32-hex fingerprint or
// `@<alias>` backed by `trustStore` / `trustStorePath`. Always fails closed on
// malformed input, unknown alias, missing required scope, expiry, or revocation.
export function resolveExpectTarget(
  expectSpec,
  {
    scope = null,
    trustStore = null,
    trustStorePath = null,
    now = Date.now(),
    isRevoked = null,
  } = {},
) {
  if (expectSpec == null) return null;
  if (typeof expectSpec !== "string" || expectSpec.trim().length === 0) {
    throw new Error("--expect must be a 32-hex fingerprint or @alias");
  }
  const trimmed = expectSpec.trim();
  if (trimmed.startsWith("@")) {
    const alias = validateAlias(trimmed.slice(1));
    let store;
    if (trustStore != null) {
      store = trustStore;
    } else if (typeof trustStorePath === "string" && trustStorePath.length > 0) {
      store = loadTrustStore(trustStorePath);
    } else {
      throw new Error(`cannot resolve "@${alias}" without a trust store`);
    }
    const resolved = resolveTrustedPeer(store, alias, { scope, now, isRevoked });
    return {
      source: "alias",
      alias: resolved.alias,
      fingerprint: resolved.fingerprint,
      identity: resolved.identity,
      suite: resolved.suite,
      scopes: resolved.scopes,
    };
  }

  const fp = formatFingerprint(trimmed);
  if (typeof isRevoked === "function" && isRevoked(fp)) {
    throw new Error(`expected identity fingerprint ${fp} is revoked`);
  }
  return {
    source: "fingerprint",
    alias: null,
    fingerprint: fp,
    identity: null,
    suite: null,
    scopes: null,
  };
}

// ---------------------------------------------------------------------------
// ID3: Detached Artifact Signatures (`*.kfsig`)
// ---------------------------------------------------------------------------

const idSignMessage = (s, body) => Buffer.from(`${s.domain}/${DETACHED_SIG_PURPOSE}\n${canonical(body)}`, "utf8");

function suiteDigestHexLen(s) {
  let len = DIGEST_HEX_LEN_BY_SUITE.get(s.id);
  if (len === undefined) {
    len = digest(s, Buffer.alloc(0)).length * 2;
    DIGEST_HEX_LEN_BY_SUITE.set(s.id, len);
  }
  return len;
}

export function validateSignContext(context) {
  if (typeof context !== "string" || !ASCII_CONTEXT_RE.test(context) || context.trim().length === 0) {
    throw new Error(
      `sign context must be a non-empty printable ASCII string (1..${MAX_CONTEXT_LEN} chars, no control characters)`,
    );
  }
  return context;
}

function validateDigestHex(s, hex, fieldName = "digest") {
  const expectedLen = suiteDigestHexLen(s);
  if (typeof hex !== "string" || hex.length !== expectedLen || !LOWER_HEX_RE.test(hex)) {
    throw new Error(`${fieldName} must be ${expectedLen} lowercase hex characters for suite v${s.id}`);
  }
  return hex;
}

export function digestPayload(s, payload) {
  if (Buffer.isBuffer(payload) || payload instanceof Uint8Array) {
    return digest(s, payload).toString("hex");
  }
  if (typeof payload === "string") {
    return digest(s, Buffer.from(payload, "utf8")).toString("hex");
  }
  throw new TypeError("payload must be a Buffer, Uint8Array, or string");
}

export async function digestPayloadStream(s, readable) {
  if (!readable || typeof readable[Symbol.asyncIterator] !== "function") {
    throw new TypeError("payload stream must be an async iterable / Readable stream");
  }
  const hasher = createHasher(s);
  for await (const chunk of readable) {
    if (Buffer.isBuffer(chunk) || chunk instanceof Uint8Array) {
      hasher.update(chunk);
    } else if (typeof chunk === "string") {
      hasher.update(chunk, "utf8");
    } else {
      throw new TypeError("payload stream chunks must be Buffer, Uint8Array, or string");
    }
  }
  return hasher.digest("hex");
}

function assertSigningFlower(flower) {
  if (!flower || typeof flower !== "object") {
    throw new TypeError("detached signing requires a flower object");
  }
  const s = requireSigSuite(flower.suite);
  if (!flower.identity || typeof flower.identity.pub !== "string" || typeof flower.identity.priv !== "string") {
    throw new Error("this flower has no identity keypair (run kf migrate)");
  }
  assertCanonicalBase64(flower.identity.pub, "flower.identity.pub");
  return s;
}

function coerceDetachedSigObject(sigInput) {
  if (typeof sigInput === "string" || Buffer.isBuffer(sigInput) || sigInput instanceof Uint8Array) {
    return parseBoundedJson(sigInput, { maxBytes: DETACHED_SIG_MAX_BYTES, label: "detached signature" });
  }
  if (isPlainObject(sigInput)) {
    assertNoProtoPollution(sigInput, { label: "detached signature" });
    let serialized;
    try {
      serialized = JSON.stringify(sigInput);
    } catch {
      throw new TypeError("detached signature object is not JSON-serializable");
    }
    const byteLength = Buffer.byteLength(serialized, "utf8");
    if (byteLength > DETACHED_SIG_MAX_BYTES) {
      throw new RangeError(
        `detached signature exceeds maximum size of ${DETACHED_SIG_MAX_BYTES} bytes (got ${byteLength})`,
      );
    }
    return sigInput;
  }
  throw new TypeError("detached signature must be a JSON string, Buffer, Uint8Array, or plain object");
}

function validateDetachedSigStructure(doc) {
  if (!isPlainObject(doc)) {
    throw new Error("detached signature must be a JSON object");
  }
  assertNoForbiddenSecrets(doc, { label: "detached signature" });
  if (Object.hasOwn(doc, "fingerprint")) {
    throw new Error("detached signature must not carry a redundant fingerprint field (fingerprints are derived from identity)");
  }
  if (doc.kind !== DETACHED_SIG_KIND) {
    throw new Error(`unexpected detached signature kind "${doc.kind}" (expected "${DETACHED_SIG_KIND}")`);
  }
  const s = requireSigSuite(doc.v);
  validateSignContext(doc.context);
  validateDigestHex(s, doc.digest, "digest");
  assertCanonicalBase64(doc.identity, "identity");
  parseUtcIso(doc.signedAt, "signedAt");
  assertCanonicalBase64(doc.sig, "sig");
  return { s };
}

// Sign a precomputed suite digest hex string under `keyflower/v2/id-sign\n`.
export function signArtifactDigest(
  flower,
  digestHex,
  { context = DEFAULT_SIGN_CONTEXT, now = Date.now() } = {},
) {
  const s = assertSigningFlower(flower);
  const cleanContext = validateSignContext(context);
  const cleanDigest = validateDigestHex(s, digestHex, "digest");
  const signedAt = new Date(resolveNowMs(now)).toISOString();

  // Construct strictly from explicit public allowlist — never spread `flower`.
  const body = {
    v: s.id,
    kind: DETACHED_SIG_KIND,
    context: cleanContext,
    digest: cleanDigest,
    identity: flower.identity.pub,
    signedAt,
  };

  assertNoForbiddenSecrets(body, { label: "detached signature" });

  const sig = signWire(s, flower.identity.priv, idSignMessage(s, body));
  const doc = { ...body, sig };

  const bytes = Buffer.byteLength(JSON.stringify(doc), "utf8");
  if (bytes > DETACHED_SIG_MAX_BYTES) {
    throw new RangeError(
      `detached signature exceeds maximum size of ${DETACHED_SIG_MAX_BYTES} bytes (got ${bytes})`,
    );
  }
  return doc;
}

// Sign an in-memory Buffer / Uint8Array / UTF-8 string payload into a `*.kfsig` document.
export function signArtifact(
  flower,
  payload,
  { context = DEFAULT_SIGN_CONTEXT, now = Date.now() } = {},
) {
  const s = assertSigningFlower(flower);
  validateSignContext(context);
  const digestHex = digestPayload(s, payload);
  return signArtifactDigest(flower, digestHex, { context, now });
}

// Sign an async iterable / Readable binary stream into a `*.kfsig` document.
export async function signArtifactStream(
  flower,
  readable,
  { context = DEFAULT_SIGN_CONTEXT, now = Date.now() } = {},
) {
  const s = assertSigningFlower(flower);
  validateSignContext(context);
  resolveNowMs(now);
  const digestHex = await digestPayloadStream(s, readable);
  return signArtifactDigest(flower, digestHex, { context, now });
}

function verifyDetachedSigEnvelope(
  sigInput,
  {
    expectedContext = DEFAULT_SIGN_CONTEXT,
    expectFingerprint = null,
    expectIdentity = null,
    isRevoked = null,
  } = {},
) {
  const cleanExpectedContext = validateSignContext(expectedContext);
  const doc = coerceDetachedSigObject(sigInput);
  const { s } = validateDetachedSigStructure(doc);

  // Strip ONLY `sig` before canonicalizing so no unauthenticated field can ride inside.
  const { sig, ...body } = doc;
  if (!verifyWire(s, body.identity, idSignMessage(s, body), sig)) {
    throw new Error("detached signature is invalid (tampered, corrupt, or wrong key type)");
  }

  const fp = fingerprint(s, body.identity);
  if (typeof isRevoked === "function" && isRevoked(fp)) {
    throw new Error(`detached signature signer ${fp} is revoked`);
  }

  if (expectFingerprint != null) {
    const expectedNorm = normalizeFingerprint(expectFingerprint);
    const actualNorm = normalizeFingerprint(fp);
    if (actualNorm !== expectedNorm) {
      throw new Error(`detached signature fingerprint is ${fp}, expected ${expectFingerprint}`);
    }
  }

  if (expectIdentity != null) {
    if (typeof expectIdentity !== "string" || body.identity !== expectIdentity) {
      throw new Error(`detached signature public key does not match pinned identity (fingerprint ${fp})`);
    }
  }

  if (body.context !== cleanExpectedContext) {
    throw new Error(`detached signature context is "${body.context}", expected "${cleanExpectedContext}"`);
  }

  return { s, body, fp };
}

// Strictly verify a `*.kfsig` detached signature against a precomputed suite digest hex.
export function verifyArtifactDigest(
  sigInput,
  actualDigestHex,
  {
    expectedContext = DEFAULT_SIGN_CONTEXT,
    expectFingerprint = null,
    expectIdentity = null,
    isRevoked = null,
  } = {},
) {
  const { s, body, fp } = verifyDetachedSigEnvelope(sigInput, {
    expectedContext,
    expectFingerprint,
    expectIdentity,
    isRevoked,
  });
  const cleanActual = validateDigestHex(s, actualDigestHex, "payload digest");
  if (body.digest !== cleanActual) {
    throw new Error("payload digest does not match detached signature (payload modified or wrong file)");
  }
  return {
    valid: true,
    suite: s.id,
    kind: body.kind,
    context: body.context,
    digest: body.digest,
    identity: body.identity,
    fingerprint: fp,
    signedAt: body.signedAt,
  };
}

// Strictly verify a `*.kfsig` detached signature against an in-memory Buffer / Uint8Array / string.
export function verifyArtifact(
  sigInput,
  payload,
  {
    expectedContext = DEFAULT_SIGN_CONTEXT,
    expectFingerprint = null,
    expectIdentity = null,
    isRevoked = null,
  } = {},
) {
  const { s, body, fp } = verifyDetachedSigEnvelope(sigInput, {
    expectedContext,
    expectFingerprint,
    expectIdentity,
    isRevoked,
  });
  const actualDigestHex = digestPayload(s, payload);
  if (body.digest !== actualDigestHex) {
    throw new Error("payload digest does not match detached signature (payload modified or wrong file)");
  }
  return {
    valid: true,
    suite: s.id,
    kind: body.kind,
    context: body.context,
    digest: body.digest,
    identity: body.identity,
    fingerprint: fp,
    signedAt: body.signedAt,
  };
}

// Strictly verify a `*.kfsig` detached signature against a binary Readable / async iterable stream.
export async function verifyArtifactStream(
  sigInput,
  readable,
  {
    expectedContext = DEFAULT_SIGN_CONTEXT,
    expectFingerprint = null,
    expectIdentity = null,
    isRevoked = null,
  } = {},
) {
  if (!readable || typeof readable[Symbol.asyncIterator] !== "function") {
    throw new TypeError("payload stream must be an async iterable / Readable stream");
  }
  const { s, body, fp } = verifyDetachedSigEnvelope(sigInput, {
    expectedContext,
    expectFingerprint,
    expectIdentity,
    isRevoked,
  });
  const actualDigestHex = await digestPayloadStream(s, readable);
  if (body.digest !== actualDigestHex) {
    throw new Error("payload digest does not match detached signature (payload modified or wrong file)");
  }
  return {
    valid: true,
    suite: s.id,
    kind: body.kind,
    context: body.context,
    digest: body.digest,
    identity: body.identity,
    fingerprint: fp,
    signedAt: body.signedAt,
  };
}
