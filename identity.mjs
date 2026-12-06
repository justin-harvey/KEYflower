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
//
// Milestone ID4: Challenge-Response Proof of Possession (`*.challenge.json`,
// `*.proof.json`, max 16 KiB / 32 KiB).
//   - Domain-separated signature: UTF-8(`${s.domain}/id-proof\n${canonical(body)}`).
//   - Single-use 32-byte CSPRNG nonces (64 lowercase hex chars), bounded TTL
//     (`1s..300s`, default `60s`), configurable clock skew (default `30s`),
//     exact `audience` match (relay defense), optional channel `binding`,
//     zero-secret & redundant-fingerprint refusal, optional CRL hook, and
//     stateful `createChallengeVerifier` with single-use consumption & expiry sweep.
//
// Milestone ID5: Revocation Certificates (`*.revoke.json`, max 32 KiB),
// Dual-Signed Key Rotation (`*.rotate.json`, max 64 KiB), & Local Fail-Closed
// CRL (`revoked.json`, mode 0600, max 2 MiB).
//   - Domain-separated signatures:
//       - `${s.domain}/id-revoke\n`     (revocation tombstone)
//       - `${s.domain}/id-rotate-old\n` (outgoing identity role)
//       - `${s.domain}/id-rotate-new\n` (incoming identity role)
//   - Role separation prevents swapping `oldSig` and `newSig`, and verifiers
//     reject `oldIdentity === newIdentity`.
//   - Every CRL tombstone stores and re-verifies its signed revocation cert on
//     load; `"compromised"` revocations cannot be downgraded and invalidate any
//     rotation certificate signed by that compromised key.

import { readFileSync, statSync } from "node:fs";
import { writeAtomic } from "./src/fs.mjs";
import {
  suite as getSuite,
  CURRENT,
  randomBytes,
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

export const ID_CHALLENGE_KIND = "keyflower/id-challenge/v1";
export const ID_PROOF_KIND = "keyflower/id-proof/v1";
export const ID_PROOF_PURPOSE = "id-proof";
export const ID_CHALLENGE_MAX_BYTES = 16 * 1024;
export const ID_PROOF_MAX_BYTES = 32 * 1024;
export const CHALLENGE_NONCE_BYTES = 32;
export const MIN_CHALLENGE_TTL_SEC = 1;
export const MAX_CHALLENGE_TTL_SEC = 300;
export const DEFAULT_CHALLENGE_TTL_SEC = 60;
export const DEFAULT_CLOCK_SKEW_SEC = 30;
export const MAX_CLOCK_SKEW_SEC = 300;
export const MAX_AUDIENCE_LEN = 256;
export const MAX_BINDING_LEN = 512;
export const DEFAULT_MAX_PENDING_CHALLENGES = 10_000;

export const TRUST_STORE_VERSION = 1;
export const TRUST_STORE_KIND = "keyflower/trusted-peers/v1";
export const TRUST_STORE_MAX_BYTES = 2 * 1024 * 1024;
export const TRUST_SCOPES = Object.freeze(["pollen", "tunnel", "sign", "auth"]);
export const MAX_NOTE_LEN = 512;

export const ID_REVOKE_KIND = "keyflower/id-revoke/v1";
export const ID_REVOKE_PURPOSE = "id-revoke";
export const ID_REVOKE_MAX_BYTES = 32 * 1024;
export const REVOCATION_REASONS = Object.freeze([
  "compromised",
  "retired",
  "superseded",
  "unspecified",
]);
export const DEFAULT_REVOCATION_REASON = "unspecified";

export const ID_ROTATE_KIND = "keyflower/id-rotate/v1";
export const ID_ROTATE_OLD_PURPOSE = "id-rotate-old";
export const ID_ROTATE_NEW_PURPOSE = "id-rotate-new";
export const ID_ROTATE_MAX_BYTES = 64 * 1024;
export const DEFAULT_ROTATE_REASON = "scheduled-rotation";
export const MAX_ROTATE_REASON_LEN = 128;

export const CRL_VERSION = 1;
export const CRL_KIND = "keyflower/revoked-peers/v1";
export const CRL_MAX_BYTES = 2 * 1024 * 1024;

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
const CHALLENGE_KEYS = new Set(["v", "kind", "nonce", "audience", "issuedAt", "expiresAt", "binding"]);
const PROOF_BODY_KEYS = new Set(["v", "kind", "nonce", "audience", "issuedAt", "expiresAt", "binding", "identity"]);
const REVOCATION_REASON_SET = new Set(REVOCATION_REASONS);
const REVOKE_BODY_KEYS = new Set(["v", "kind", "identity", "reason", "revokedAt"]);
const ROTATE_BODY_KEYS = new Set(["v", "kind", "oldIdentity", "newIdentity", "rotatedAt", "reason"]);
const CRL_TOP_KEYS = new Set(["v", "kind", "revoked"]);
const CRL_ENTRY_KEYS = new Set(["suite", "identity", "fingerprint", "reason", "revokedAt", "importedAt", "cert"]);
const DAY_MS = 86_400_000;
const MAX_JSON_DEPTH = 16;

// Strict UTC ISO-8601 regex: YYYY-MM-DDTHH:MM:SS(.frac)?Z
const UTC_ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;
const CANONICAL_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const FINGERPRINT_HEX_RE = /^[0-9a-f]{32}$/;
const CHALLENGE_NONCE_HEX_RE = /^[0-9a-f]{64}$/;
const LOWER_HEX_RE = /^[0-9a-f]+$/;
const ASCII_CONTEXT_RE = /^[\x20-\x7e]{1,128}$/;
const ASCII_ROTATE_REASON_RE = /^[\x20-\x7e]{1,128}$/;
const ASCII_AUDIENCE_RE = /^[\x20-\x7e]{1,256}$/;
const ASCII_BINDING_RE = /^[\x20-\x7e]{1,512}$/;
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
  { expectFingerprint = null, expectIdentity = null, isRevoked = null, now = Date.now(), allowExpired = false } = {},
) {
  const card = coerceCardObject(cardInput);
  const { s, expiresMs, claims } = validateCardStructure(card);

  // Strip ONLY `sig` before canonicalizing so no unauthenticated field can ride inside.
  const { sig, ...body } = card;
  if (!verifyWire(s, body.identity, idCardMessage(s, body), sig)) {
    throw new Error("identity card signature is invalid (tampered, corrupt, or wrong key type)");
  }

  const fp = fingerprint(s, body.identity);
  if (typeof isRevoked === "function" && isRevoked(fp)) {
    throw new Error(`identity card signer ${fp} is revoked`);
  }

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
// inspects secret pollen/flower blobs), then reports signature, expiry & CRL state.
export function inspectIdentityCard(cardInput, { now = Date.now(), isRevoked = null } = {}) {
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
      revoked: false,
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
  const revoked = typeof isRevoked === "function" && Boolean(isRevoked(fp));

  let error = null;
  if (!signatureValid) {
    error = "identity card signature is invalid (tampered, corrupt, or wrong key type)";
  } else if (revoked) {
    error = `identity card signer ${fp} is revoked`;
  } else if (expired) {
    error = `identity card expired at ${body.expiresAt}`;
  }

  return {
    valid: signatureValid && !expired && !revoked,
    signatureValid,
    expired,
    revoked,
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
// fingerprint throws unless `force: true` or a valid ID5 `rotationCert`
// chaining from the existing pinned identity is provided. Refuses pinning a
// revoked identity when `crl` or `isRevoked` reports it revoked.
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
    rotationCert = null,
    crl = null,
    isRevoked = null,
    now = Date.now(),
  } = {},
) {
  const cleanStore = parseTrustStore(store);
  validateAlias(alias);

  const cleanCrl = crl != null ? parseCrl(crl) : null;
  const effectiveIsRevoked = (cleanCrl || typeof isRevoked === "function")
    ? (fp) => (cleanCrl != null && isFingerprintRevoked(cleanCrl, fp))
      || (typeof isRevoked === "function" && Boolean(isRevoked(fp)))
    : null;

  const nowMs = resolveNowMs(now);
  const verified = verifyIdentityCard(cardInput, {
    expectFingerprint,
    isRevoked: effectiveIsRevoked,
    now: nowMs,
  });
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
      if (rotationCert != null) {
        verifyRotationCert(rotationCert, {
          expectOldFingerprint: existing.fingerprint,
          expectOldIdentity: existing.identity,
          expectNewFingerprint: verified.fingerprint,
          expectNewIdentity: verified.identity,
          crl: cleanCrl,
          isRevoked,
        });
        action = "rotated";
      } else if (!force) {
        throw new Error(
          `alias "${alias}" is already pinned to fingerprint ${existing.fingerprint} ` +
          `(refusing silent overwrite with ${verified.fingerprint}; pass --force or a valid rotation certificate to replace)`,
        );
      } else {
        action = "replaced";
      }
    } else {
      action = "updated";
    }
  } else if (rotationCert != null) {
    throw new Error(`cannot apply rotation certificate: alias "${alias}" is not yet pinned in trust store`);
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

// Rotate an existing pinned alias directly from a verified dual-signed ID5
// rotation certificate (`*.rotate.json`) without requiring `--force`. Preserves
// existing scopes, unexpired expiry, and note unless explicitly overridden.
export function rotateTrustedPeer(
  store,
  alias,
  rotationCertInput,
  {
    scopes,
    expiresAt,
    expiresInDays,
    note,
    expectNewFingerprint = null,
    crl = null,
    isRevoked = null,
    now = Date.now(),
  } = {},
) {
  const cleanStore = parseTrustStore(store);
  validateAlias(alias);
  if (!Object.hasOwn(cleanStore.peers, alias)) {
    throw new Error(`unknown trusted alias "${alias}" (cannot rotate an unpinned alias)`);
  }
  const existing = cleanStore.peers[alias];
  const cleanCrl = crl != null ? parseCrl(crl) : null;
  const nowMs = resolveNowMs(now);

  const verified = verifyRotationCert(rotationCertInput, {
    expectOldFingerprint: existing.fingerprint,
    expectOldIdentity: existing.identity,
    expectNewFingerprint,
    crl: cleanCrl,
    isRevoked,
  });

  const cleanScopes = scopes !== undefined ? validateScopes(scopes) : [...existing.scopes];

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
  } else if (existing.expiresAt !== undefined) {
    const existingExpMs = parseUtcIso(existing.expiresAt, "expiresAt");
    if (existingExpMs > nowMs) {
      pinExpiresAt = existing.expiresAt;
    }
  }

  let cleanNote = existing.note;
  if (note !== undefined) {
    if (note === null) {
      throw new TypeError("note must be omitted when unset (never null)");
    }
    cleanNote = validateNote(note);
  }

  const entry = {
    suite: verified.suite,
    identity: verified.newIdentity,
    fingerprint: verified.newFingerprint,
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
    action: "rotated",
    previousFingerprint: existing.fingerprint,
    entry: nextStore.peers[alias],
    rotation: verified,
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
  { scope = null, includeExpired = true, isRevoked = null, now = Date.now() } = {},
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
    const revoked = typeof isRevoked === "function" && Boolean(isRevoked(p.fingerprint));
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
      revoked,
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

// ---------------------------------------------------------------------------
// ID4: Challenge-Response Proof of Possession (`*.challenge.json`, `*.proof.json`)
// ---------------------------------------------------------------------------

const idProofMessage = (s, body) => Buffer.from(`${s.domain}/${ID_PROOF_PURPOSE}\n${canonical(body)}`, "utf8");

export function validateAudience(audience) {
  if (typeof audience !== "string" || !ASCII_AUDIENCE_RE.test(audience) || audience.trim().length === 0) {
    throw new Error(
      `audience must be a non-empty printable ASCII string (1..${MAX_AUDIENCE_LEN} chars, no control characters)`,
    );
  }
  return audience;
}

export function validateChannelBinding(binding) {
  if (typeof binding !== "string" || !ASCII_BINDING_RE.test(binding) || binding.trim().length === 0) {
    throw new Error(
      `binding must be a non-empty printable ASCII string (1..${MAX_BINDING_LEN} chars, no control characters)`,
    );
  }
  return binding;
}

export function validateChallengeNonce(nonce, fieldName = "nonce") {
  if (typeof nonce !== "string" || !CHALLENGE_NONCE_HEX_RE.test(nonce)) {
    throw new Error(`${fieldName} must be ${CHALLENGE_NONCE_BYTES * 2} lowercase hex characters (${CHALLENGE_NONCE_BYTES} bytes)`);
  }
  return nonce;
}

function validateChallengeTtlSec(ttlSec) {
  if (
    typeof ttlSec !== "number"
    || !Number.isFinite(ttlSec)
    || ttlSec < MIN_CHALLENGE_TTL_SEC
    || ttlSec > MAX_CHALLENGE_TTL_SEC
  ) {
    throw new Error(`ttlSec must be a finite number in [${MIN_CHALLENGE_TTL_SEC}, ${MAX_CHALLENGE_TTL_SEC}]`);
  }
  return ttlSec;
}

function validateClockSkewSec(clockSkewSec) {
  if (
    typeof clockSkewSec !== "number"
    || !Number.isFinite(clockSkewSec)
    || clockSkewSec < 0
    || clockSkewSec > MAX_CLOCK_SKEW_SEC
  ) {
    throw new Error(`clockSkewSec must be a finite number in [0, ${MAX_CLOCK_SKEW_SEC}]`);
  }
  return clockSkewSec;
}

function coerceBoundedObject(input, { maxBytes, label }) {
  if (typeof input === "string" || Buffer.isBuffer(input) || input instanceof Uint8Array) {
    return parseBoundedJson(input, { maxBytes, label });
  }
  if (isPlainObject(input)) {
    assertNoProtoPollution(input, { label });
    let serialized;
    try {
      serialized = JSON.stringify(input);
    } catch {
      throw new TypeError(`${label} object is not JSON-serializable`);
    }
    const byteLength = Buffer.byteLength(serialized, "utf8");
    if (byteLength > maxBytes) {
      throw new RangeError(`${label} exceeds maximum size of ${maxBytes} bytes (got ${byteLength})`);
    }
    return input;
  }
  throw new TypeError(`${label} must be a JSON string, Buffer, Uint8Array, or plain object`);
}

function validateChallengeLifetime(issuedMs, expiresMs, label) {
  const lifetimeMs = expiresMs - issuedMs;
  if (lifetimeMs < MIN_CHALLENGE_TTL_SEC * 1000 || lifetimeMs > MAX_CHALLENGE_TTL_SEC * 1000) {
    throw new Error(
      `${label} TTL must be between ${MIN_CHALLENGE_TTL_SEC}s and ${MAX_CHALLENGE_TTL_SEC}s`,
    );
  }
}

// Parse and strictly validate an ID4 challenge document.
export function parseChallenge(challengeInput) {
  const doc = coerceBoundedObject(challengeInput, {
    maxBytes: ID_CHALLENGE_MAX_BYTES,
    label: "identity challenge",
  });
  if (!isPlainObject(doc)) {
    throw new Error("identity challenge must be a JSON object");
  }
  assertNoForbiddenSecrets(doc, { label: "identity challenge" });
  if (Object.hasOwn(doc, "fingerprint")) {
    throw new Error("identity challenge must not carry a redundant fingerprint field");
  }
  for (const k of Object.keys(doc)) {
    if (!CHALLENGE_KEYS.has(k)) {
      throw new Error(`identity challenge contains unexpected property "${k}"`);
    }
  }
  if (doc.kind !== ID_CHALLENGE_KIND) {
    throw new Error(`unexpected identity challenge kind "${doc.kind}" (expected "${ID_CHALLENGE_KIND}")`);
  }
  const s = requireSigSuite(doc.v);
  const nonce = validateChallengeNonce(doc.nonce, "nonce");
  const audience = validateAudience(doc.audience);
  const issuedMs = parseUtcIso(doc.issuedAt, "issuedAt");
  const expiresMs = parseUtcIso(doc.expiresAt, "expiresAt");
  validateChallengeLifetime(issuedMs, expiresMs, "identity challenge");

  let binding;
  if (Object.hasOwn(doc, "binding")) {
    binding = validateChannelBinding(doc.binding);
  }

  return {
    s,
    issuedMs,
    expiresMs,
    challenge: {
      v: s.id,
      kind: ID_CHALLENGE_KIND,
      nonce,
      audience,
      issuedAt: doc.issuedAt,
      expiresAt: doc.expiresAt,
      ...(binding !== undefined ? { binding } : {}),
    },
  };
}

// Create a fresh nonce-bound ID4 proof-of-possession challenge.
export function createChallenge({
  audience,
  ttlSec = DEFAULT_CHALLENGE_TTL_SEC,
  binding,
  suite = CURRENT,
  now = Date.now(),
} = {}) {
  const s = requireSigSuite(suite);
  const cleanAudience = validateAudience(audience);
  const cleanTtl = validateChallengeTtlSec(ttlSec);
  const issuedMs = resolveNowMs(now);
  const expiresMs = issuedMs + Math.round(cleanTtl * 1000);

  let cleanBinding;
  if (binding !== undefined) {
    if (binding === null) {
      throw new TypeError("binding must be omitted when unset (never null)");
    }
    cleanBinding = validateChannelBinding(binding);
  }

  const challenge = {
    v: s.id,
    kind: ID_CHALLENGE_KIND,
    nonce: randomBytes(CHALLENGE_NONCE_BYTES).toString("hex"),
    audience: cleanAudience,
    issuedAt: new Date(issuedMs).toISOString(),
    expiresAt: new Date(expiresMs).toISOString(),
    ...(cleanBinding !== undefined ? { binding: cleanBinding } : {}),
  };

  const bytes = Buffer.byteLength(JSON.stringify(challenge), "utf8");
  if (bytes > ID_CHALLENGE_MAX_BYTES) {
    throw new RangeError(`identity challenge exceeds maximum size of ${ID_CHALLENGE_MAX_BYTES} bytes (got ${bytes})`);
  }
  return challenge;
}

// Sign an ID4 challenge with a v2+ flower's identity keypair under `keyflower/v2/id-proof\n`.
export function proveChallenge(
  flower,
  challengeInput,
  {
    expectAudience = null,
    expectBinding = undefined,
    now = Date.now(),
    clockSkewSec = DEFAULT_CLOCK_SKEW_SEC,
  } = {},
) {
  if (!flower || typeof flower !== "object") {
    throw new TypeError("proveChallenge requires a flower object");
  }
  const s = requireSigSuite(flower.suite);
  if (!flower.identity || typeof flower.identity.pub !== "string" || typeof flower.identity.priv !== "string") {
    throw new Error("this flower has no identity keypair (run kf migrate)");
  }
  assertCanonicalBase64(flower.identity.pub, "flower.identity.pub");

  const { s: challengeSuite, challenge, issuedMs, expiresMs } = parseChallenge(challengeInput);
  if (challengeSuite.id !== s.id) {
    throw new Error(`challenge requires suite v${challengeSuite.id}, but flower uses suite v${s.id}`);
  }

  if (expectAudience != null) {
    const cleanExpectedAud = validateAudience(expectAudience);
    if (challenge.audience !== cleanExpectedAud) {
      throw new Error(`challenge audience is "${challenge.audience}", expected "${cleanExpectedAud}"`);
    }
  }
  if (expectBinding !== undefined && expectBinding !== null) {
    const cleanExpectedBinding = validateChannelBinding(expectBinding);
    if (challenge.binding !== cleanExpectedBinding) {
      throw new Error(
        `challenge binding ${challenge.binding === undefined ? "is missing" : `is "${challenge.binding}"`}, expected "${cleanExpectedBinding}"`,
      );
    }
  }

  const nowMs = resolveNowMs(now);
  const skewMs = validateClockSkewSec(clockSkewSec) * 1000;
  if (nowMs > expiresMs + skewMs) {
    throw new Error(`identity challenge expired at ${challenge.expiresAt}`);
  }
  if (issuedMs > nowMs + skewMs) {
    throw new Error(`identity challenge issuedAt ${challenge.issuedAt} is in the future`);
  }

  // Construct strictly from explicit public allowlist — never spread `flower` or untrusted inputs.
  const body = {
    v: s.id,
    kind: ID_PROOF_KIND,
    nonce: challenge.nonce,
    audience: challenge.audience,
    issuedAt: challenge.issuedAt,
    expiresAt: challenge.expiresAt,
    ...(challenge.binding !== undefined ? { binding: challenge.binding } : {}),
    identity: flower.identity.pub,
  };

  assertNoForbiddenSecrets(body, { label: "identity proof" });

  const sig = signWire(s, flower.identity.priv, idProofMessage(s, body));
  const proof = { ...body, sig };

  const bytes = Buffer.byteLength(JSON.stringify(proof), "utf8");
  if (bytes > ID_PROOF_MAX_BYTES) {
    throw new RangeError(`identity proof exceeds maximum size of ${ID_PROOF_MAX_BYTES} bytes (got ${bytes})`);
  }
  return proof;
}

function validateProofStructure(doc) {
  if (!isPlainObject(doc)) {
    throw new Error("identity proof must be a JSON object");
  }
  assertNoForbiddenSecrets(doc, { label: "identity proof" });
  if (Object.hasOwn(doc, "fingerprint")) {
    throw new Error("identity proof must not carry a redundant fingerprint field (fingerprints are derived from identity)");
  }
  if (doc.kind !== ID_PROOF_KIND) {
    throw new Error(`unexpected identity proof kind "${doc.kind}" (expected "${ID_PROOF_KIND}")`);
  }
  const s = requireSigSuite(doc.v);
  validateChallengeNonce(doc.nonce, "nonce");
  validateAudience(doc.audience);
  const issuedMs = parseUtcIso(doc.issuedAt, "issuedAt");
  const expiresMs = parseUtcIso(doc.expiresAt, "expiresAt");
  validateChallengeLifetime(issuedMs, expiresMs, "identity proof");
  if (Object.hasOwn(doc, "binding")) {
    validateChannelBinding(doc.binding);
  }
  assertCanonicalBase64(doc.identity, "identity");
  assertCanonicalBase64(doc.sig, "sig");
  return { s, issuedMs, expiresMs };
}

// Strictly verify an ID4 proof of possession (stateless verification against
// required `audience`, bounded TTL, clock skew, optional original `challenge`,
// optional `expectedNonce`, optional channel `binding`, CRL hook, and pinning).
// For single-use nonce replay defense, use `createChallengeVerifier`.
export function verifyChallengeProof(
  proofInput,
  {
    audience,
    challenge = null,
    expectedNonce = null,
    binding = undefined,
    expectFingerprint = null,
    expectIdentity = null,
    isRevoked = null,
    now = Date.now(),
    clockSkewSec = DEFAULT_CLOCK_SKEW_SEC,
  } = {},
) {
  const cleanAudience = validateAudience(audience);
  const nowMs = resolveNowMs(now);
  const skewMs = validateClockSkewSec(clockSkewSec) * 1000;

  let parsedChallenge = null;
  if (challenge != null) {
    parsedChallenge = parseChallenge(challenge).challenge;
    if (parsedChallenge.audience !== cleanAudience) {
      throw new Error(`challenge audience is "${parsedChallenge.audience}", expected "${cleanAudience}"`);
    }
  }

  let cleanExpectedNonce = null;
  if (expectedNonce != null) {
    cleanExpectedNonce = validateChallengeNonce(expectedNonce, "expectedNonce");
    if (parsedChallenge && parsedChallenge.nonce !== cleanExpectedNonce) {
      throw new Error("expectedNonce does not match challenge nonce");
    }
  }

  let hasExplicitBinding = false;
  let cleanExpectedBinding;
  if (binding !== undefined && binding !== null) {
    hasExplicitBinding = true;
    cleanExpectedBinding = validateChannelBinding(binding);
    if (parsedChallenge && parsedChallenge.binding !== cleanExpectedBinding) {
      throw new Error(
        `challenge binding ${parsedChallenge.binding === undefined ? "is missing" : `is "${parsedChallenge.binding}"`}, expected "${cleanExpectedBinding}"`,
      );
    }
  }

  const doc = coerceBoundedObject(proofInput, {
    maxBytes: ID_PROOF_MAX_BYTES,
    label: "identity proof",
  });
  const { s, issuedMs, expiresMs } = validateProofStructure(doc);

  // Strip ONLY `sig` before canonicalizing so no unauthenticated field can ride inside.
  const { sig, ...body } = doc;
  if (!verifyWire(s, body.identity, idProofMessage(s, body), sig)) {
    throw new Error("identity proof signature is invalid (tampered, corrupt, or wrong key type)");
  }

  for (const k of Object.keys(body)) {
    if (!PROOF_BODY_KEYS.has(k)) {
      throw new Error(`identity proof contains unexpected property "${k}"`);
    }
  }

  const fp = fingerprint(s, body.identity);
  if (typeof isRevoked === "function" && isRevoked(fp)) {
    throw new Error(`identity proof signer ${fp} is revoked`);
  }

  if (expectFingerprint != null) {
    const expectedNorm = normalizeFingerprint(expectFingerprint);
    const actualNorm = normalizeFingerprint(fp);
    if (actualNorm !== expectedNorm) {
      throw new Error(`identity proof fingerprint is ${fp}, expected ${expectFingerprint}`);
    }
  }

  if (expectIdentity != null) {
    if (typeof expectIdentity !== "string" || body.identity !== expectIdentity) {
      throw new Error(`identity proof public key does not match pinned identity (fingerprint ${fp})`);
    }
  }

  if (body.audience !== cleanAudience) {
    throw new Error(`identity proof audience is "${body.audience}", expected "${cleanAudience}"`);
  }

  if (parsedChallenge) {
    if (body.v !== parsedChallenge.v) {
      throw new Error(`identity proof suite v${body.v} does not match challenge suite v${parsedChallenge.v}`);
    }
    if (body.nonce !== parsedChallenge.nonce) {
      throw new Error("identity proof nonce does not match challenge nonce");
    }
    if (body.issuedAt !== parsedChallenge.issuedAt || body.expiresAt !== parsedChallenge.expiresAt) {
      throw new Error("identity proof timestamps do not match challenge");
    }
    if (body.binding !== parsedChallenge.binding) {
      throw new Error("identity proof channel binding does not match challenge");
    }
  }

  if (cleanExpectedNonce !== null && body.nonce !== cleanExpectedNonce) {
    throw new Error("identity proof nonce does not match expected nonce");
  }

  if (hasExplicitBinding) {
    if (body.binding !== cleanExpectedBinding) {
      throw new Error(
        `identity proof binding ${body.binding === undefined ? "is missing" : `is "${body.binding}"`}, expected "${cleanExpectedBinding}"`,
      );
    }
  } else if (!parsedChallenge && body.binding !== undefined) {
    throw new Error("identity proof carries a channel binding, but verifier did not specify expected binding");
  }

  if (nowMs > expiresMs + skewMs) {
    throw new Error(`identity proof expired at ${body.expiresAt}`);
  }
  if (issuedMs > nowMs + skewMs) {
    throw new Error(`identity proof issuedAt ${body.issuedAt} is in the future`);
  }

  return {
    valid: true,
    suite: s.id,
    kind: body.kind,
    nonce: body.nonce,
    audience: body.audience,
    issuedAt: body.issuedAt,
    expiresAt: body.expiresAt,
    binding: body.binding ?? null,
    identity: body.identity,
    fingerprint: fp,
  };
}

// Stateful single-use challenge-response verifier (ID-DESIGN.md §4.4).
// Stores issued nonces with `{ audience, expiresAt, binding? }`, sweeps expired
// entries automatically, refuses forged proofs without consuming valid pending
// nonces, and deletes each nonce immediately upon first valid verification.
export function createChallengeVerifier({
  audience,
  defaultTtlSec = DEFAULT_CHALLENGE_TTL_SEC,
  clockSkewSec = DEFAULT_CLOCK_SKEW_SEC,
  suite = CURRENT,
  maxPending = DEFAULT_MAX_PENDING_CHALLENGES,
  isRevoked = null,
} = {}) {
  const s = requireSigSuite(suite);
  const cleanAudience = validateAudience(audience);
  const cleanDefaultTtl = validateChallengeTtlSec(defaultTtlSec);
  const cleanSkewSec = validateClockSkewSec(clockSkewSec);
  const skewMs = cleanSkewSec * 1000;
  if (!Number.isInteger(maxPending) || maxPending < 1) {
    throw new Error("maxPending must be a positive integer");
  }
  if (isRevoked !== null && typeof isRevoked !== "function") {
    throw new TypeError("isRevoked must be a function or null");
  }

  const pending = new Map();

  function sweep(now = Date.now()) {
    const nowMs = resolveNowMs(now);
    let removed = 0;
    for (const [nonce, entry] of pending) {
      if (nowMs > entry.expiresMs + skewMs) {
        pending.delete(nonce);
        removed++;
      }
    }
    return removed;
  }

  function issue({ ttlSec = cleanDefaultTtl, binding, now = Date.now() } = {}) {
    const nowMs = resolveNowMs(now);
    sweep(nowMs);
    if (pending.size >= maxPending) {
      throw new RangeError(`challenge verifier reached maximum pending challenges (${maxPending})`);
    }
    const challenge = createChallenge({
      audience: cleanAudience,
      ttlSec,
      binding,
      suite: s.id,
      now: nowMs,
    });
    const issuedMs = parseUtcIso(challenge.issuedAt, "issuedAt");
    const expiresMs = parseUtcIso(challenge.expiresAt, "expiresAt");
    pending.set(challenge.nonce, { challenge, issuedMs, expiresMs });
    return challenge;
  }

  function verify(
    proofInput,
    {
      expectFingerprint = null,
      expectIdentity = null,
      binding = undefined,
      isRevoked: callIsRevoked = null,
      now = Date.now(),
    } = {},
  ) {
    const nowMs = resolveNowMs(now);
    if (callIsRevoked !== null && typeof callIsRevoked !== "function") {
      throw new TypeError("isRevoked must be a function or null");
    }

    // Parse and validate proof envelope before consulting pending nonce map.
    const doc = coerceBoundedObject(proofInput, {
      maxBytes: ID_PROOF_MAX_BYTES,
      label: "identity proof",
    });
    validateProofStructure(doc);

    if (doc.audience !== cleanAudience) {
      throw new Error(`identity proof audience is "${doc.audience}", expected "${cleanAudience}"`);
    }

    const entry = pending.get(doc.nonce);

    // Sweep other expired entries without hiding expiry diagnostics for this nonce.
    for (const [k, e] of pending) {
      if (k !== doc.nonce && nowMs > e.expiresMs + skewMs) {
        pending.delete(k);
      }
    }

    if (!entry) {
      throw new Error("unknown, expired, or already-used challenge nonce");
    }

    if (nowMs > entry.expiresMs + skewMs) {
      pending.delete(doc.nonce);
      throw new Error(`identity challenge expired at ${entry.challenge.expiresAt}`);
    }

    const combinedIsRevoked = (isRevoked || callIsRevoked)
      ? (fp) => (typeof isRevoked === "function" && isRevoked(fp))
        || (typeof callIsRevoked === "function" && callIsRevoked(fp))
      : null;

    const result = verifyChallengeProof(doc, {
      audience: cleanAudience,
      challenge: entry.challenge,
      ...(binding !== undefined ? { binding } : {}),
      expectFingerprint,
      expectIdentity,
      isRevoked: combinedIsRevoked,
      now: nowMs,
      clockSkewSec: cleanSkewSec,
    });

    // Single-use guarantee: consume nonce only after full cryptographic verification succeeds.
    pending.delete(doc.nonce);
    return result;
  }

  return Object.freeze({
    audience: cleanAudience,
    suite: s.id,
    defaultTtlSec: cleanDefaultTtl,
    clockSkewSec: cleanSkewSec,
    issue,
    verify,
    sweep,
    pendingCount: () => pending.size,
  });
}

// ---------------------------------------------------------------------------
// ID5: Revocation Certificates (`*.revoke.json`), Dual-Signed Rotation
// Certificates (`*.rotate.json`), & Local Fail-Closed CRL (`revoked.json`)
// ---------------------------------------------------------------------------

const idRevokeMessage = (s, body) => Buffer.from(`${s.domain}/${ID_REVOKE_PURPOSE}\n${canonical(body)}`, "utf8");
const idRotateOldMessage = (s, body) => Buffer.from(`${s.domain}/${ID_ROTATE_OLD_PURPOSE}\n${canonical(body)}`, "utf8");
const idRotateNewMessage = (s, body) => Buffer.from(`${s.domain}/${ID_ROTATE_NEW_PURPOSE}\n${canonical(body)}`, "utf8");

export function validateRevocationReason(reason) {
  if (typeof reason !== "string" || !REVOCATION_REASON_SET.has(reason)) {
    throw new Error(
      `invalid revocation reason "${reason}" (allowed: ${REVOCATION_REASONS.join(", ")})`,
    );
  }
  return reason;
}

export function validateRotateReason(reason) {
  if (typeof reason !== "string" || !ASCII_ROTATE_REASON_RE.test(reason) || reason.trim().length === 0) {
    throw new Error(
      `rotation reason must be a non-empty printable ASCII string (1..${MAX_ROTATE_REASON_LEN} chars, no control characters)`,
    );
  }
  return reason;
}

// Create a self-signed ID5 revocation certificate (`*.revoke.json`) under
// `keyflower/v2/id-revoke\n`. Can be published immediately or pre-generated
// offline (`kf id revoke --prepare -o <file>`, mode 0600).
export function createRevocationCert(
  flower,
  { reason = DEFAULT_REVOCATION_REASON, now = Date.now() } = {},
) {
  if (!flower || typeof flower !== "object") {
    throw new TypeError("createRevocationCert requires a flower object");
  }
  const s = requireSigSuite(flower.suite);
  if (!flower.identity || typeof flower.identity.pub !== "string" || typeof flower.identity.priv !== "string") {
    throw new Error("this flower has no identity keypair (run kf migrate)");
  }
  assertCanonicalBase64(flower.identity.pub, "flower.identity.pub");
  const cleanReason = validateRevocationReason(reason);
  const revokedAt = new Date(resolveNowMs(now)).toISOString();

  // Construct strictly from explicit public allowlist — never spread `flower`.
  const body = {
    v: s.id,
    kind: ID_REVOKE_KIND,
    identity: flower.identity.pub,
    reason: cleanReason,
    revokedAt,
  };

  assertNoForbiddenSecrets(body, { label: "revocation certificate" });

  const sig = signWire(s, flower.identity.priv, idRevokeMessage(s, body));
  const cert = { ...body, sig };

  const bytes = Buffer.byteLength(JSON.stringify(cert), "utf8");
  if (bytes > ID_REVOKE_MAX_BYTES) {
    throw new RangeError(
      `revocation certificate exceeds maximum size of ${ID_REVOKE_MAX_BYTES} bytes (got ${bytes})`,
    );
  }
  return cert;
}

function validateRevocationCertStructure(doc) {
  if (!isPlainObject(doc)) {
    throw new Error("revocation certificate must be a JSON object");
  }
  assertNoForbiddenSecrets(doc, { label: "revocation certificate" });
  if (Object.hasOwn(doc, "fingerprint")) {
    throw new Error("revocation certificate must not carry a redundant fingerprint field (fingerprints are derived from identity)");
  }
  if (doc.kind !== ID_REVOKE_KIND) {
    throw new Error(`unexpected revocation certificate kind "${doc.kind}" (expected "${ID_REVOKE_KIND}")`);
  }
  const s = requireSigSuite(doc.v);
  assertCanonicalBase64(doc.identity, "identity");
  validateRevocationReason(doc.reason);
  parseUtcIso(doc.revokedAt, "revokedAt");
  assertCanonicalBase64(doc.sig, "sig");
  return { s };
}

// Strictly verify an ID5 revocation certificate (`*.revoke.json`).
export function verifyRevocationCert(
  certInput,
  { expectFingerprint = null, expectIdentity = null } = {},
) {
  const doc = coerceBoundedObject(certInput, {
    maxBytes: ID_REVOKE_MAX_BYTES,
    label: "revocation certificate",
  });
  const { s } = validateRevocationCertStructure(doc);

  // Strip ONLY `sig` before canonicalizing so no unauthenticated field can ride inside.
  const { sig, ...body } = doc;
  if (!verifyWire(s, body.identity, idRevokeMessage(s, body), sig)) {
    throw new Error("revocation certificate signature is invalid (tampered, corrupt, or wrong key type)");
  }

  for (const k of Object.keys(body)) {
    if (!REVOKE_BODY_KEYS.has(k)) {
      throw new Error(`revocation certificate contains unexpected property "${k}"`);
    }
  }

  const fp = fingerprint(s, body.identity);
  if (expectFingerprint != null) {
    const expectedNorm = normalizeFingerprint(expectFingerprint);
    const actualNorm = normalizeFingerprint(fp);
    if (actualNorm !== expectedNorm) {
      throw new Error(`revocation certificate fingerprint is ${fp}, expected ${expectFingerprint}`);
    }
  }

  if (expectIdentity != null) {
    if (typeof expectIdentity !== "string" || body.identity !== expectIdentity) {
      throw new Error(`revocation certificate public key does not match pinned identity (fingerprint ${fp})`);
    }
  }

  return {
    valid: true,
    suite: s.id,
    kind: body.kind,
    identity: body.identity,
    fingerprint: fp,
    reason: body.reason,
    revokedAt: body.revokedAt,
    cert: {
      v: body.v,
      kind: body.kind,
      identity: body.identity,
      reason: body.reason,
      revokedAt: body.revokedAt,
      sig,
    },
  };
}

// Create a dual-signed ID5 rotation certificate (`*.rotate.json`) signed by
// `oldFlower` under `keyflower/v2/id-rotate-old\n` and by `newFlower` under
// `keyflower/v2/id-rotate-new\n`. Rejects identical keys or mismatched suites.
export function createRotationCert(
  oldFlower,
  newFlower,
  { reason = DEFAULT_ROTATE_REASON, now = Date.now() } = {},
) {
  if (!oldFlower || typeof oldFlower !== "object") {
    throw new TypeError("createRotationCert requires an outgoing (old) flower object");
  }
  if (!newFlower || typeof newFlower !== "object") {
    throw new TypeError("createRotationCert requires an incoming (new) flower object");
  }
  const sOld = requireSigSuite(oldFlower.suite);
  const sNew = requireSigSuite(newFlower.suite);
  if (sOld.id !== sNew.id) {
    throw new Error(`rotation requires matching suites (old is v${sOld.id}, new is v${sNew.id})`);
  }
  if (!oldFlower.identity || typeof oldFlower.identity.pub !== "string" || typeof oldFlower.identity.priv !== "string") {
    throw new Error("outgoing flower has no identity keypair (run kf migrate)");
  }
  if (!newFlower.identity || typeof newFlower.identity.pub !== "string" || typeof newFlower.identity.priv !== "string") {
    throw new Error("incoming flower has no identity keypair (run kf migrate)");
  }
  assertCanonicalBase64(oldFlower.identity.pub, "oldFlower.identity.pub");
  assertCanonicalBase64(newFlower.identity.pub, "newFlower.identity.pub");
  if (oldFlower.identity.pub === newFlower.identity.pub) {
    throw new Error("rotation certificate requires distinct oldIdentity and newIdentity");
  }
  const oldFp = fingerprint(sOld, oldFlower.identity.pub);
  const newFp = fingerprint(sNew, newFlower.identity.pub);
  if (normalizeFingerprint(oldFp) === normalizeFingerprint(newFp)) {
    throw new Error("rotation certificate requires distinct old and new identity fingerprints");
  }

  let cleanReason;
  if (reason !== undefined) {
    if (reason === null) {
      throw new TypeError("reason must be omitted when unset (never null)");
    }
    cleanReason = validateRotateReason(reason);
  }
  const rotatedAt = new Date(resolveNowMs(now)).toISOString();

  // Construct strictly from explicit public allowlist — never spread flowers.
  const body = {
    v: sOld.id,
    kind: ID_ROTATE_KIND,
    oldIdentity: oldFlower.identity.pub,
    newIdentity: newFlower.identity.pub,
    rotatedAt,
    ...(cleanReason !== undefined ? { reason: cleanReason } : {}),
  };

  assertNoForbiddenSecrets(body, { label: "rotation certificate" });

  const oldSig = signWire(sOld, oldFlower.identity.priv, idRotateOldMessage(sOld, body));
  const newSig = signWire(sNew, newFlower.identity.priv, idRotateNewMessage(sNew, body));
  const cert = { ...body, oldSig, newSig };

  const bytes = Buffer.byteLength(JSON.stringify(cert), "utf8");
  if (bytes > ID_ROTATE_MAX_BYTES) {
    throw new RangeError(
      `rotation certificate exceeds maximum size of ${ID_ROTATE_MAX_BYTES} bytes (got ${bytes})`,
    );
  }
  return cert;
}

function validateRotationCertStructure(doc) {
  if (!isPlainObject(doc)) {
    throw new Error("rotation certificate must be a JSON object");
  }
  assertNoForbiddenSecrets(doc, { label: "rotation certificate" });
  for (const redundant of ["fingerprint", "oldFingerprint", "newFingerprint"]) {
    if (Object.hasOwn(doc, redundant)) {
      throw new Error(`rotation certificate must not carry a redundant ${redundant} field (fingerprints are derived from identities)`);
    }
  }
  if (doc.kind !== ID_ROTATE_KIND) {
    throw new Error(`unexpected rotation certificate kind "${doc.kind}" (expected "${ID_ROTATE_KIND}")`);
  }
  const s = requireSigSuite(doc.v);
  assertCanonicalBase64(doc.oldIdentity, "oldIdentity");
  assertCanonicalBase64(doc.newIdentity, "newIdentity");
  if (doc.oldIdentity === doc.newIdentity) {
    throw new Error("rotation certificate must not have identical oldIdentity and newIdentity");
  }
  parseUtcIso(doc.rotatedAt, "rotatedAt");
  if (Object.hasOwn(doc, "reason")) {
    validateRotateReason(doc.reason);
  }
  assertCanonicalBase64(doc.oldSig, "oldSig");
  assertCanonicalBase64(doc.newSig, "newSig");
  return { s };
}

// Strictly verify a dual-signed ID5 rotation certificate (`*.rotate.json`).
// Enforces distinct role prefixes (`id-rotate-old` / `id-rotate-new`), distinct
// keys, and CRL checks (a `"compromised"` outgoing key invalidates rotation;
// any revoked incoming key is rejected).
export function verifyRotationCert(
  certInput,
  {
    expectOldFingerprint = null,
    expectOldIdentity = null,
    expectNewFingerprint = null,
    expectNewIdentity = null,
    crl = null,
    isRevoked = null,
    isCompromised = null,
  } = {},
) {
  const doc = coerceBoundedObject(certInput, {
    maxBytes: ID_ROTATE_MAX_BYTES,
    label: "rotation certificate",
  });
  const { s } = validateRotationCertStructure(doc);

  // Strip ONLY `oldSig` and `newSig` so no unauthenticated field can ride inside.
  const { oldSig, newSig, ...body } = doc;
  if (!verifyWire(s, body.oldIdentity, idRotateOldMessage(s, body), oldSig)) {
    throw new Error("rotation certificate oldSig is invalid (tampered, wrong role prefix, or wrong key type)");
  }
  if (!verifyWire(s, body.newIdentity, idRotateNewMessage(s, body), newSig)) {
    throw new Error("rotation certificate newSig is invalid (tampered, wrong role prefix, or wrong key type)");
  }

  for (const k of Object.keys(body)) {
    if (!ROTATE_BODY_KEYS.has(k)) {
      throw new Error(`rotation certificate contains unexpected property "${k}"`);
    }
  }

  const oldFp = fingerprint(s, body.oldIdentity);
  const newFp = fingerprint(s, body.newIdentity);
  if (normalizeFingerprint(oldFp) === normalizeFingerprint(newFp)) {
    throw new Error("rotation certificate old and new identities produce the same fingerprint");
  }

  if (crl != null) {
    const cleanCrl = parseCrl(crl);
    const oldRev = getRevocationEntry(cleanCrl, oldFp);
    if (oldRev && oldRev.reason === "compromised") {
      throw new Error(
        `rotation certificate invalidated: outgoing identity ${oldFp} is revoked as compromised`,
      );
    }
    const newRev = getRevocationEntry(cleanCrl, newFp);
    if (newRev) {
      throw new Error(
        `rotation certificate rejected: incoming identity ${newFp} is revoked (${newRev.reason})`,
      );
    }
  }

  if (typeof isCompromised === "function") {
    if (isCompromised(oldFp)) {
      throw new Error(`rotation certificate invalidated: outgoing identity ${oldFp} is compromised`);
    }
    if (isCompromised(newFp)) {
      throw new Error(`rotation certificate rejected: incoming identity ${newFp} is compromised`);
    }
  }

  if (typeof isRevoked === "function" && isRevoked(newFp)) {
    throw new Error(`rotation certificate rejected: incoming identity ${newFp} is revoked`);
  }

  if (expectOldFingerprint != null) {
    if (normalizeFingerprint(oldFp) !== normalizeFingerprint(expectOldFingerprint)) {
      throw new Error(`rotation outgoing fingerprint is ${oldFp}, expected ${expectOldFingerprint}`);
    }
  }
  if (expectOldIdentity != null) {
    if (typeof expectOldIdentity !== "string" || body.oldIdentity !== expectOldIdentity) {
      throw new Error(`rotation outgoing public key does not match pinned identity (fingerprint ${oldFp})`);
    }
  }
  if (expectNewFingerprint != null) {
    if (normalizeFingerprint(newFp) !== normalizeFingerprint(expectNewFingerprint)) {
      throw new Error(`rotation incoming fingerprint is ${newFp}, expected ${expectNewFingerprint}`);
    }
  }
  if (expectNewIdentity != null) {
    if (typeof expectNewIdentity !== "string" || body.newIdentity !== expectNewIdentity) {
      throw new Error(`rotation incoming public key does not match pinned identity (fingerprint ${newFp})`);
    }
  }

  return {
    valid: true,
    suite: s.id,
    kind: body.kind,
    oldIdentity: body.oldIdentity,
    oldFingerprint: oldFp,
    newIdentity: body.newIdentity,
    newFingerprint: newFp,
    rotatedAt: body.rotatedAt,
    reason: body.reason ?? null,
  };
}

// ---------------------------------------------------------------------------
// Local Fail-Closed CRL (`<KEYFLOWER_HOME>/revoked.json`, mode 0600, atomic)
// ---------------------------------------------------------------------------

export function createCrl() {
  return {
    v: CRL_VERSION,
    kind: CRL_KIND,
    revoked: {},
  };
}

function normalizeCrlEntry(normKey, entry) {
  if (typeof normKey !== "string" || !FINGERPRINT_HEX_RE.test(normKey)) {
    throw new Error(`CRL key "${normKey}" must be a normalized 32-char lowercase hex fingerprint`);
  }
  if (!isPlainObject(entry)) {
    throw new Error(`CRL entry "${normKey}" must be a plain object`);
  }
  assertNoForbiddenSecrets(entry, { label: `CRL entry "${normKey}"` });
  for (const k of Object.keys(entry)) {
    if (!CRL_ENTRY_KEYS.has(k)) {
      throw new Error(`CRL entry "${normKey}" contains unexpected property "${k}"`);
    }
  }

  const verified = verifyRevocationCert(entry.cert);
  const derivedNorm = normalizeFingerprint(verified.fingerprint);
  if (derivedNorm !== normKey) {
    throw new Error(`CRL entry "${normKey}" certificate fingerprint ${verified.fingerprint} does not match its key`);
  }
  if (entry.suite !== verified.suite) {
    throw new Error(`CRL entry "${normKey}" suite v${entry.suite} does not match its signed certificate (v${verified.suite})`);
  }
  if (entry.identity !== verified.identity) {
    throw new Error(`CRL entry "${normKey}" identity does not match its signed certificate`);
  }
  if (typeof entry.fingerprint !== "string" || normalizeFingerprint(entry.fingerprint) !== normKey) {
    throw new Error(`CRL entry "${normKey}" fingerprint does not match its signed certificate`);
  }
  if (entry.reason !== verified.reason) {
    throw new Error(`CRL entry "${normKey}" reason "${entry.reason}" does not match its signed certificate ("${verified.reason}")`);
  }
  if (entry.revokedAt !== verified.revokedAt) {
    throw new Error(`CRL entry "${normKey}" revokedAt does not match its signed certificate`);
  }
  parseUtcIso(entry.importedAt, `revoked.${normKey}.importedAt`);

  return {
    suite: verified.suite,
    identity: verified.identity,
    fingerprint: verified.fingerprint,
    reason: verified.reason,
    revokedAt: verified.revokedAt,
    importedAt: entry.importedAt,
    cert: verified.cert,
  };
}

// Parse and strictly validate a local CRL (JSON string, Buffer, or object).
// Enforces 2 MiB ceiling before JSON.parse, prototype-pollution & zero-secret
// guards, and cryptographically re-verifies every stored revocation tombstone.
export function parseCrl(crlInput) {
  const obj = coerceBoundedObject(crlInput, {
    maxBytes: CRL_MAX_BYTES,
    label: "revocation list",
  });
  if (!isPlainObject(obj)) {
    throw new Error("revocation list must be a JSON object");
  }
  assertNoForbiddenSecrets(obj, { label: "revocation list" });
  for (const k of Object.keys(obj)) {
    if (!CRL_TOP_KEYS.has(k)) {
      throw new Error(`revocation list contains unexpected property "${k}"`);
    }
  }
  if (obj.v !== CRL_VERSION) {
    throw new Error(`unsupported revocation list version "${obj.v}" (expected ${CRL_VERSION})`);
  }
  if (obj.kind !== CRL_KIND) {
    throw new Error(`unexpected revocation list kind "${obj.kind}" (expected "${CRL_KIND}")`);
  }
  if (!isPlainObject(obj.revoked)) {
    throw new Error("revocation list revoked map must be a plain object");
  }

  const revoked = {};
  for (const key of Object.keys(obj.revoked).sort()) {
    revoked[key] = normalizeCrlEntry(key, obj.revoked[key]);
  }
  return {
    v: CRL_VERSION,
    kind: CRL_KIND,
    revoked,
  };
}

export function serializeCrl(crl) {
  const clean = parseCrl(crl);
  const text = JSON.stringify(clean, null, 2) + "\n";
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes > CRL_MAX_BYTES) {
    throw new RangeError(`serialized revocation list exceeds maximum size of ${CRL_MAX_BYTES} bytes (got ${bytes})`);
  }
  return text;
}

// Load a local CRL from disk. Returns an empty CRL if the file does not exist
// yet; fails closed on oversized, unreadable, corrupt, or forged tombstones.
export function loadCrl(crlPath) {
  let st;
  try {
    st = statSync(crlPath);
  } catch (err) {
    if (err && err.code === "ENOENT") return createCrl();
    throw new Error(`cannot read revocation list at ${crlPath}: ${err?.message || String(err)}`);
  }
  if (st.size > CRL_MAX_BYTES) {
    throw new RangeError(`revocation list at ${crlPath} exceeds maximum size of ${CRL_MAX_BYTES} bytes (got ${st.size})`);
  }
  const raw = readFileSync(crlPath);
  return parseCrl(raw);
}

// Persist a local CRL atomically with mode 0600 via src/fs.mjs.
export function saveCrl(crlPath, crl) {
  const text = serializeCrl(crl);
  writeAtomic(crlPath, text, 0o600);
}

// Verify and import a signed revocation certificate into a local CRL.
// Preserves `"compromised"` precedence: a `"compromised"` tombstone can never
// be downgraded to a non-compromised reason by a later certificate.
export function importRevocation(
  crl,
  certInput,
  { expectFingerprint = null, now = Date.now() } = {},
) {
  const cleanCrl = parseCrl(crl);
  const verified = verifyRevocationCert(certInput, { expectFingerprint });
  const normFp = normalizeFingerprint(verified.fingerprint);
  const importedAt = new Date(resolveNowMs(now)).toISOString();

  const existing = Object.hasOwn(cleanCrl.revoked, normFp) ? cleanCrl.revoked[normFp] : null;
  let action = "added";
  let entry;

  if (existing) {
    if (existing.reason === "compromised" && verified.reason !== "compromised") {
      // Never downgrade a compromise tombstone.
      return {
        crl: cleanCrl,
        action: "kept-compromised",
        fingerprint: existing.fingerprint,
        normFingerprint: normFp,
        entry: existing,
      };
    }
    if (existing.reason === verified.reason && existing.revokedAt === verified.revokedAt) {
      return {
        crl: cleanCrl,
        action: "already-revoked",
        fingerprint: existing.fingerprint,
        normFingerprint: normFp,
        entry: existing,
      };
    }
    action = verified.reason === "compromised" && existing.reason !== "compromised"
      ? "upgraded"
      : "updated";
  }

  entry = {
    suite: verified.suite,
    identity: verified.identity,
    fingerprint: verified.fingerprint,
    reason: verified.reason,
    revokedAt: verified.revokedAt,
    importedAt,
    cert: verified.cert,
  };

  const nextRevoked = { ...cleanCrl.revoked, [normFp]: entry };
  const nextCrl = parseCrl({
    v: CRL_VERSION,
    kind: CRL_KIND,
    revoked: nextRevoked,
  });

  return {
    crl: nextCrl,
    action,
    fingerprint: verified.fingerprint,
    normFingerprint: normFp,
    entry: nextCrl.revoked[normFp],
  };
}

export function getRevocationEntry(crl, fp) {
  if (!crl || !isPlainObject(crl.revoked)) {
    throw new TypeError("getRevocationEntry requires a valid CRL object");
  }
  const norm = normalizeFingerprint(fp);
  return Object.hasOwn(crl.revoked, norm) ? crl.revoked[norm] : null;
}

export function isFingerprintRevoked(crl, fp) {
  return getRevocationEntry(crl, fp) !== null;
}

export function isFingerprintCompromised(crl, fp) {
  const entry = getRevocationEntry(crl, fp);
  return entry !== null && entry.reason === "compromised";
}

export function createRevocationChecker(crl) {
  const cleanCrl = parseCrl(crl);
  return (fp) => isFingerprintRevoked(cleanCrl, fp);
}

export function listRevocations(crl) {
  const cleanCrl = parseCrl(crl);
  const out = [];
  for (const normFp of Object.keys(cleanCrl.revoked).sort()) {
    const r = cleanCrl.revoked[normFp];
    out.push({
      fingerprint: r.fingerprint,
      normFingerprint: normFp,
      suite: r.suite,
      identity: r.identity,
      reason: r.reason,
      revokedAt: r.revokedAt,
      importedAt: r.importedAt,
    });
  }
  return out;
}
