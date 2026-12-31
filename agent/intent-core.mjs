// KEYflower — Shared Agent Intent Core (zero-dependency EVM / EIP-712 + PQ docs).
//
// Profile-agnostic building blocks shared by KEYflower's on-chain agent
// modules (ERC-3643 Agent Gateway, Agent Wallet, and future intent profiles):
//
//   1. Strict EVM field validators & canonical ABI word/tail encoders
//   2. Generic EIP-712 domain separator, struct hash, digest & typedData builder
//   3. Safe v1.3/v1.4 ERC-1271 SafeMessage EIP-712 & signature packing helpers
//   4. Parameterized PQ-signed document sign/verify & keccak256 attestation
//   5. Generic on-chain event field matching & fail-closed relayer bundle gate
//   6. Avalanche L1 on-chain PQ precompile key-digest, message, sign/verify & ABI
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithm
// (every primitive comes from src/suite.mjs — enforced by test/run.mjs §0).

import {
  suite as getSuite,
  CURRENT,
  canonical,
  signWire,
  verifyWire,
  fingerprint,
  keccak256,
  digest as suiteDigest,
} from "../src/suite.mjs";
import {
  isPlainObject,
  parseBoundedJson,
  assertNoForbiddenSecrets,
  assertNoProtoPollution,
  normalizeFingerprint,
  parseUtcIso,
} from "../identity.mjs";

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
export const ZERO_BYTES32 = "0x0000000000000000000000000000000000000000000000000000000000000000";
export const ERC1271_MAGIC = "0x1626ba7e";
export const MAX_SIG_BYTES = 16 * 1024;
export const DEFAULT_DOC_MAX_BYTES = 32 * 1024;
export const MAX_REASON_LEN = 1024;
export const MAX_EVIDENCE = 16;
export const MAX_EVIDENCE_LABEL_LEN = 128;

export const UINT64_MAX = (1n << 64n) - 1n;
export const UINT256_MAX = (1n << 256n) - 1n;

export const DOMAIN_TYPE_STRING = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
export const SAFE_DOMAIN_TYPE_STRING = "EIP712Domain(uint256 chainId,address verifyingContract)";
export const SAFE_MSG_TYPE_STRING = "SafeMessage(bytes message)";

export const L1_PQ_VERIFIER_ADDRESS = "0x0300000000000000000000000000000000000087";
export const L1_PQ_SPKI_BYTES = 2614;
export const L1_PQ_RAW_PUBKEY_BYTES = 2592;
export const L1_PQ_SIG_BYTES = 4627;
export const L1_PQ_SPKI_PREFIX_HEX = "30820a32300b060960864801650304031303820a2100";
export const PRECOMPILE_VERIFY_SIGNATURE = "verify(bytes,bytes,bytes)";
export const PRECOMPILE_VERIFY_KEYFLOWER_SIGNATURE = "verifyKeyflower(bytes,bytes,bytes)";
export const PRECOMPILE_KEYFLOWER_DIGEST_SIGNATURE = "keyflowerDigest(bytes)";

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const UINT_RE = /^(0|[1-9][0-9]*)$/;
const HEX32_RE = /^0x[0-9a-f]{64}$/;
const SIG65_RE = /^0x[0-9a-fA-F]{130}$/;
const HEX_BYTES_RE = /^0x([0-9a-fA-F]{2})*$/;
const ASCII_REASON_RE = /^[\x20-\x7e\n]*$/;
const ASCII_LABEL_RE = /^[\x20-\x7e]{1,128}$/;
const UINT_TYPE_RE = /^uint(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)$/;
const FIXED_BYTES_TYPE_RE = /^bytes([1-9]|[12][0-9]|3[0-2])$/;

// ---------------------------------------------------------------------------
// low-level ABI word / hex / keccak helpers
// ---------------------------------------------------------------------------

export const padWord = (hexNo0x) => hexNo0x.padStart(64, "0");
export const uintWord = (dec) => padWord(BigInt(dec).toString(16));
export const addrWord = (a) => padWord(a.slice(2).toLowerCase());
export const hexOf = (buf) => `0x${Buffer.from(buf).toString("hex")}`;
export const keccakHex = (str) => keccak256(Buffer.from(str, "utf8")).toString("hex");
export const functionSelector = (sig) => keccakHex(sig).slice(0, 8);

export const DOMAIN_TYPEHASH = `0x${keccakHex(DOMAIN_TYPE_STRING)}`;
export const SAFE_DOMAIN_TYPEHASH = `0x${keccakHex(SAFE_DOMAIN_TYPE_STRING)}`;
export const SAFE_MSG_TYPEHASH = `0x${keccakHex(SAFE_MSG_TYPE_STRING)}`;

// ---------------------------------------------------------------------------
// field validators & normalizers
// ---------------------------------------------------------------------------

export function normalizeAddress(addr, field = "address") {
  if (typeof addr !== "string" || !ADDRESS_RE.test(addr)) {
    throw new Error(`${field} must be a 0x-prefixed 20-byte hex address`);
  }
  return addr.toLowerCase();
}

export function normalizeUint(v, field, max = UINT256_MAX) {
  let n;
  if (typeof v === "bigint") n = v;
  else if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) n = BigInt(v);
  else if (typeof v === "string" && UINT_RE.test(v)) n = BigInt(v);
  else throw new Error(`${field} must be a non-negative integer (decimal string, safe integer or bigint)`);
  if (n < 0n || n > max) throw new Error(`${field} is out of range`);
  return n.toString();
}

export function assertBytes32(val, field, { allowZero = false } = {}) {
  if (typeof val !== "string" || !HEX32_RE.test(val) || (!allowZero && val === ZERO_BYTES32)) {
    const prefix = allowZero ? "a" : "a non-zero";
    throw new Error(`${field} must be ${prefix} 0x-prefixed 32-byte lowercase hex string`);
  }
  return val;
}

export function assertSig65(val, field = "ecdsaSig") {
  if (typeof val !== "string" || !SIG65_RE.test(val)) {
    throw new Error(`${field} must be a 0x-prefixed 65-byte hex signature`);
  }
  return val.toLowerCase();
}

export function normalizeHexBytes(val, field, { exactLen = null, maxLen = null } = {}) {
  if (typeof val !== "string" || !HEX_BYTES_RE.test(val)) {
    throw new Error(`${field} must be a 0x-prefixed even-length hex byte string`);
  }
  const clean = val.slice(2).toLowerCase();
  const byteLen = clean.length / 2;
  if (exactLen !== null && byteLen !== exactLen) {
    throw new Error(`${field} must be exactly ${exactLen} bytes (got ${byteLen})`);
  }
  if (maxLen !== null && byteLen > maxLen) {
    throw new Error(`${field} exceeds ${maxLen} bytes (got ${byteLen})`);
  }
  return clean;
}

export function validateReason(reason, { maxLen = MAX_REASON_LEN } = {}) {
  if (reason === undefined || reason === null) return "";
  if (typeof reason !== "string" || reason.length > maxLen || !ASCII_REASON_RE.test(reason)) {
    throw new Error(`reason must be printable ASCII (newlines allowed), at most ${maxLen} chars`);
  }
  return reason;
}

export function validateEvidence(s, evidence, { maxItems = MAX_EVIDENCE } = {}) {
  if (evidence === undefined || evidence === null) return [];
  if (!Array.isArray(evidence) || evidence.length > maxItems) {
    throw new Error(`evidence must be an array of at most ${maxItems} items`);
  }
  const hexLen = suiteDigest(s, Buffer.alloc(0)).length * 2;
  const re = new RegExp(`^[0-9a-f]{${hexLen}}$`);
  return evidence.map((e, i) => {
    if (!isPlainObject(e) || Object.keys(e).some((k) => k !== "label" && k !== "digest")) {
      throw new Error(`evidence[${i}] must be { label, digest }`);
    }
    if (typeof e.label !== "string" || !ASCII_LABEL_RE.test(e.label)) {
      throw new Error(`evidence[${i}].label must be 1..${MAX_EVIDENCE_LABEL_LEN} printable ASCII chars`);
    }
    if (typeof e.digest !== "string" || !re.test(e.digest)) {
      throw new Error(`evidence[${i}].digest must be ${hexLen} lowercase hex chars (suite v${s.id} digest)`);
    }
    return { label: e.label, digest: e.digest };
  });
}

// Suite digest of an evidence payload (a risk report, invoice, price snapshot…),
// so a signed document can commit to it without carrying the raw content.
export function evidenceDigest(payload, { suiteId = CURRENT } = {}) {
  const s = getSuite(suiteId);
  const buf = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
  if (!(Buffer.isBuffer(buf) || buf instanceof Uint8Array)) {
    throw new TypeError("evidence payload must be a string, Buffer or Uint8Array");
  }
  return suiteDigest(s, buf).toString("hex");
}

// A KEYflower fingerprint ("abcd ef01 …", 16 bytes) as Solidity bytes16.
export function fingerprintToBytes16(fp) {
  return `0x${normalizeFingerprint(fp)}`;
}

// Encode trailing dynamic `bytes` ABI arguments after `staticWordsCount`
// 32-byte head words. Each element of `cleanHexBytesList` is lowercase hex
// without a 0x prefix.
export function encodeDynamicTailArgs(staticWordsCount, cleanHexBytesList) {
  let offsetBytes = (staticWordsCount + cleanHexBytesList.length) * 32;
  let head = "";
  let tail = "";
  for (const b of cleanHexBytesList) {
    const byteLen = b.length / 2;
    const padded = byteLen === 0 ? "" : b.padEnd(Math.ceil(b.length / 64) * 64, "0");
    head += uintWord(offsetBytes);
    tail += uintWord(byteLen) + padded;
    offsetBytes += 32 + padded.length / 2;
  }
  return head + tail;
}

// ---------------------------------------------------------------------------
// Generic EIP-712 encoder (zero-dep, byte-identical to Solidity / ethers v6)
// ---------------------------------------------------------------------------

export function eip712TypeString(primaryType, fields) {
  if (typeof primaryType !== "string" || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(primaryType)) {
    throw new Error(`invalid EIP-712 primaryType "${primaryType}"`);
  }
  if (!Array.isArray(fields) || fields.length === 0) {
    throw new Error("EIP-712 type requires a non-empty fields array");
  }
  return `${primaryType}(${fields.map((f) => `${f.type} ${f.name}`).join(",")})`;
}

export function eip712TypeHash(typeString) {
  if (typeof typeString !== "string" || typeString.length === 0) {
    throw new Error("typeString must be a non-empty string");
  }
  return `0x${keccakHex(typeString)}`;
}

// Encode a single EIP-712 atomic field value into its 64-char hex word.
export function encodeEip712Word(type, value, field = "value") {
  if (type === "address") {
    return addrWord(normalizeAddress(value, field));
  }
  if (type === "bool") {
    if (typeof value !== "boolean") throw new Error(`${field} must be a boolean`);
    return uintWord(value ? 1 : 0);
  }
  if (type === "string") {
    if (typeof value !== "string") throw new Error(`${field} must be a string`);
    return keccakHex(value);
  }
  if (type === "bytes") {
    const clean = Buffer.isBuffer(value) || value instanceof Uint8Array
      ? Buffer.from(value).toString("hex")
      : normalizeHexBytes(value, field);
    return keccak256(Buffer.from(clean, "hex")).toString("hex");
  }
  const um = UINT_TYPE_RE.exec(type);
  if (um) {
    const bits = Number(um[1]);
    const max = (1n << BigInt(bits)) - 1n;
    return uintWord(normalizeUint(value, field, max));
  }
  const bm = FIXED_BYTES_TYPE_RE.exec(type);
  if (bm) {
    const len = Number(bm[1]);
    const clean = normalizeHexBytes(value, field, { exactLen: len });
    return clean.padEnd(64, "0");
  }
  throw new Error(`unsupported EIP-712 field type "${type}" for ${field}`);
}

// Compute EIP-712 domain separator for any subset of standard EIP712Domain
// fields in canonical spec order: name, version, chainId, verifyingContract, salt.
export function eip712DomainSeparator(domain) {
  if (!isPlainObject(domain)) throw new TypeError("EIP-712 domain must be a plain object");
  const spec = [
    ["name", "string"],
    ["version", "string"],
    ["chainId", "uint256"],
    ["verifyingContract", "address"],
    ["salt", "bytes32"],
  ];
  const fields = [];
  let words = "";
  for (const [k, t] of spec) {
    if (domain[k] === undefined) continue;
    fields.push({ name: k, type: t });
    words += encodeEip712Word(t, domain[k], `domain.${k}`);
  }
  if (fields.length === 0) throw new Error("EIP-712 domain must include at least one field");
  const typeHash = keccakHex(eip712TypeString("EIP712Domain", fields));
  return hexOf(keccak256(Buffer.from(typeHash + words, "hex")));
}

// Compute EIP-712 hashStruct for a flat struct definition.
export function eip712StructHash(primaryType, fields, message) {
  if (!isPlainObject(message)) throw new TypeError("EIP-712 message must be a plain object");
  const typeHash = keccakHex(eip712TypeString(primaryType, fields));
  let words = "";
  for (const f of fields) {
    if (!Object.hasOwn(message, f.name)) throw new Error(`EIP-712 message is missing "${f.name}"`);
    words += encodeEip712Word(f.type, message[f.name], `${primaryType}.${f.name}`);
  }
  return hexOf(keccak256(Buffer.from(typeHash + words, "hex")));
}

// Compute EIP-712 final signing digest: keccak256("\x19\x01" || domainSeparator || structHash).
export function eip712Digest(domainSep, structHash) {
  const dom = assertBytes32(typeof domainSep === "string" ? domainSep.toLowerCase() : domainSep, "domainSeparator", { allowZero: true });
  const sh = assertBytes32(typeof structHash === "string" ? structHash.toLowerCase() : structHash, "structHash", { allowZero: true });
  return hexOf(keccak256(Buffer.from(`1901${dom.slice(2)}${sh.slice(2)}`, "hex")));
}

// Build ethers v6 / viem compatible EIP-712 typed data object.
export function eip712TypedData({ domain, primaryType, fields, message }) {
  return {
    domain: { ...domain },
    types: { [primaryType]: fields.map((f) => ({ name: f.name, type: f.type })) },
    primaryType,
    message: { ...message },
  };
}

// ---------------------------------------------------------------------------
// Safe v1.3/v1.4 ERC-1271 SafeMessage EIP-712 & signature packing helpers
// ---------------------------------------------------------------------------

export function safeDomainSeparator({ chainId, safe }) {
  const cid = normalizeUint(chainId, "chainId", UINT256_MAX);
  if (cid === "0") throw new Error("chainId must be non-zero");
  const safeAddr = normalizeAddress(safe, "safe");
  if (safeAddr === ZERO_ADDRESS) throw new Error("safe must be a non-zero address");
  return eip712DomainSeparator({ chainId: cid, verifyingContract: safeAddr });
}

export function safeMessageTypedData({ chainId, safe, digest }) {
  const cid = normalizeUint(chainId, "chainId", UINT256_MAX);
  if (cid === "0") throw new Error("chainId must be non-zero");
  const safeAddr = normalizeAddress(safe, "safe");
  if (safeAddr === ZERO_ADDRESS) throw new Error("safe must be a non-zero address");
  const msg = assertBytes32(typeof digest === "string" ? digest.toLowerCase() : digest, "digest");
  return eip712TypedData({
    domain: { chainId: cid, verifyingContract: safeAddr },
    primaryType: "SafeMessage",
    fields: [{ name: "message", type: "bytes" }],
    message: { message: msg },
  });
}

export function safeMessageHash({ chainId, safe, digest }) {
  const td = safeMessageTypedData({ chainId, safe, digest });
  const structHash = eip712StructHash("SafeMessage", td.types.SafeMessage, td.message);
  const dom = safeDomainSeparator({ chainId: td.domain.chainId, safe: td.domain.verifyingContract });
  return eip712Digest(dom, structHash);
}

// Pack Safe owner ECDSA signatures in strictly ascending owner-address order
// (required by Safe.checkNSignatures).
export function packSafeSignatures(entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new Error("packSafeSignatures requires a non-empty array of { signer, signature }");
  }
  const normalized = entries.map((e, i) => {
    if (!isPlainObject(e)) throw new TypeError(`entries[${i}] must be { signer, signature }`);
    const signer = normalizeAddress(e.signer, `entries[${i}].signer`);
    if (signer === ZERO_ADDRESS) throw new Error(`entries[${i}].signer must be non-zero`);
    const sig = assertSig65(e.signature, `entries[${i}].signature`).slice(2);
    return { signer, sortKey: BigInt(signer), sig };
  });
  normalized.sort((a, b) => (a.sortKey < b.sortKey ? -1 : a.sortKey > b.sortKey ? 1 : 0));
  for (let i = 1; i < normalized.length; i++) {
    if (normalized[i].signer === normalized[i - 1].signer) {
      throw new Error(`duplicate Safe owner signer ${normalized[i].signer}`);
    }
  }
  return `0x${normalized.map((x) => x.sig).join("")}`;
}

// ---------------------------------------------------------------------------
// Generic PQ-signed document sign / verify / attestation
// ---------------------------------------------------------------------------

export function requireSigningFlower(flower, { label = "intent" } = {}) {
  if (!flower || typeof flower !== "object") {
    throw new TypeError(`${label} signing requires a flower object`);
  }
  const s = getSuite(flower.suite);
  if (!s.sig) throw new Error(`suite v${s.id} has no identity signature algorithm (run kf migrate)`);
  if (!flower.identity || typeof flower.identity.pub !== "string" || typeof flower.identity.priv !== "string") {
    throw new Error("this flower has no identity keypair (run kf migrate)");
  }
  return s;
}

// keccak256 of the canonical signed document: the commitment carried on-chain.
export function attestationOf(doc) {
  return hexOf(keccak256(Buffer.from(canonical(doc), "utf8")));
}

export function pqDocMessage(s, purpose, body) {
  if (typeof purpose !== "string" || purpose.length === 0) {
    throw new Error("PQ document purpose must be a non-empty string");
  }
  return Buffer.from(`${s.domain}/${purpose}\n${canonical(body)}`, "utf8");
}

export function coerceDoc(input, { maxBytes = DEFAULT_DOC_MAX_BYTES, label = "document" } = {}) {
  if (typeof input === "string" || Buffer.isBuffer(input) || input instanceof Uint8Array) {
    return parseBoundedJson(input, { maxBytes, label });
  }
  if (!isPlainObject(input)) throw new TypeError(`${label} must be a JSON string, Buffer or plain object`);
  assertNoProtoPollution(input, { label });
  return JSON.parse(JSON.stringify(input));
}

// Sign any canonical PQ document parameterized by `kind` and `purpose`.
// Profile modules validate/normalize their domain `fields` before calling.
// `attest(doc)` computes the returned commitment: keccak256 by default (the
// on-chain profiles); off-chain profiles (the card rail) pass a suite digest so
// they keep working under a FIPS-only provider.
export function signPqDocument(
  flower,
  {
    kind,
    purpose,
    fields,
    reason,
    evidence,
    now = Date.now(),
    maxBytes = DEFAULT_DOC_MAX_BYTES,
    label = "intent",
    attest = attestationOf,
  },
) {
  const s = requireSigningFlower(flower, { label });
  if (typeof kind !== "string" || kind.length === 0) throw new Error(`${label} kind must be a non-empty string`);
  if (!isPlainObject(fields)) throw new TypeError(`${label} fields must be a plain object`);
  const nowMs = now instanceof Date ? now.getTime() : now;
  if (!Number.isFinite(nowMs)) throw new TypeError("now must be a finite timestamp");
  const body = {
    v: s.id,
    kind,
    ...fields,
    identity: flower.identity.pub,
    issuedAt: new Date(nowMs).toISOString(),
    reason: validateReason(reason),
    evidence: validateEvidence(s, evidence),
  };
  assertNoForbiddenSecrets(body, { label });
  const doc = { ...body, sig: signWire(s, flower.identity.priv, pqDocMessage(s, purpose, body)) };
  const bytes = Buffer.byteLength(JSON.stringify(doc), "utf8");
  if (bytes > maxBytes) throw new RangeError(`${label} exceeds ${maxBytes} bytes (got ${bytes})`);
  return {
    suite: s.id,
    doc,
    attestation: attest(doc),
    fingerprint: fingerprint(s, flower.identity.pub),
  };
}

// Strictly verify any canonical PQ document parameterized by `kind`, `purpose`,
// `bodyKeys`, and `normalizeFields`. Fails closed on unknown/missing keys,
// non-canonical field encodings, invalid PQ signature, revoked/unexpected
// signer, or expired deadline.
export function verifyPqDocument(
  input,
  {
    kind,
    purpose,
    bodyKeys,
    normalizeFields,
    label = "document",
    maxBytes = DEFAULT_DOC_MAX_BYTES,
    expectFingerprint = null,
    expectIdentity = null,
    isRevoked = null,
    requireUnexpired = false,
    deadlineField = "deadline",
    now = Date.now(),
    attest = attestationOf,
  },
) {
  const doc = coerceDoc(input, { maxBytes, label });
  const allowedKeys = bodyKeys instanceof Set ? bodyKeys : new Set(bodyKeys);
  for (const k of Object.keys(doc)) {
    if (k !== "sig" && !allowedKeys.has(k)) throw new Error(`${label} has unknown field "${k}"`);
  }
  for (const k of allowedKeys) {
    if (!Object.hasOwn(doc, k)) throw new Error(`${label} is missing "${k}"`);
  }
  if (doc.kind !== kind) throw new Error(`unexpected ${label} kind "${doc.kind}"`);
  if (!Number.isInteger(doc.v)) throw new Error(`${label} suite must be an integer`);
  const s = getSuite(doc.v);
  if (!s.sig) throw new Error(`suite v${s.id} cannot sign ${label}s`);
  const { sig, ...body } = doc;

  // Normalize and compare: a field that only differs in case or encoding is a
  // different document, so it must be rejected, not silently fixed.
  const normalized = normalizeFields(body);
  for (const k of Object.keys(normalized)) {
    if (normalized[k] !== body[k]) throw new Error(`${label} field "${k}" is not in canonical form`);
  }
  if (validateReason(body.reason) !== body.reason) throw new Error(`${label} reason is not canonical`);
  validateEvidence(s, body.evidence);
  parseUtcIso(body.issuedAt, "issuedAt");
  assertNoForbiddenSecrets(body, { label });

  if (!verifyWire(s, body.identity, pqDocMessage(s, purpose, body), sig)) {
    throw new Error(`${label} signature is invalid (tampered, corrupt, or wrong key type)`);
  }
  const fp = fingerprint(s, body.identity);
  if (typeof isRevoked === "function" && isRevoked(fp)) throw new Error(`${label} signer ${fp} is revoked`);
  if (expectFingerprint != null && normalizeFingerprint(expectFingerprint) !== normalizeFingerprint(fp)) {
    throw new Error(`${label} signer is ${fp}, expected ${expectFingerprint}`);
  }
  if (expectIdentity != null && body.identity !== expectIdentity) {
    throw new Error(`${label} signer does not match the pinned identity`);
  }
  if (requireUnexpired && deadlineField && Object.hasOwn(normalized, deadlineField)) {
    const nowSec = BigInt(Math.floor((now instanceof Date ? now.getTime() : now) / 1000));
    if (nowSec > BigInt(normalized[deadlineField])) {
      throw new Error(`${label} deadline ${normalized[deadlineField]} has passed`);
    }
  }

  return {
    valid: true,
    suite: s.id,
    doc,
    fields: normalized,
    fingerprint: fp,
    identity: body.identity,
    issuedAt: body.issuedAt,
    reason: body.reason,
    evidence: body.evidence,
    attestation: attest(doc),
  };
}

// ---------------------------------------------------------------------------
// Generic on-chain event matching & PQ-gated relayer verification
// ---------------------------------------------------------------------------

// Verify that decoded on-chain event arguments match expected values derived
// from a verified PQ document. `requiredChecks` fail if missing; `optionalChecks`
// are verified when present on the event.
export function matchOnChainEvent(
  event,
  requiredChecks,
  { optionalChecks = [], label = "signed document" } = {},
) {
  if (!isPlainObject(event)) throw new TypeError("event must be a plain object of decoded arguments");
  const eq = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
  const fmt = (v) => (typeof v === "bigint" ? v.toString() : v);
  for (const [k, want] of requiredChecks) {
    if (!Object.hasOwn(event, k)) throw new Error(`event is missing "${k}"`);
    if (!eq(fmt(event[k]), want)) {
      throw new Error(`on-chain ${k} (${event[k]}) does not match the ${label} (${want})`);
    }
  }
  for (const [k, want] of optionalChecks) {
    if (!Object.hasOwn(event, k)) continue;
    if (!eq(fmt(event[k]), want)) {
      throw new Error(`on-chain ${k} (${event[k]}) does not match the ${label} (${want})`);
    }
  }
  return true;
}

// Generic fail-closed PQ-gated relayer bundle verifier. Every profile relayer
// (ERC-3643, Agent Wallet, etc.) uses this BEFORE signing any EVM transaction:
//   1. checks bundle kind & requires a pinned `expectFingerprint`;
//   2. runs the profile's PQ verifier with `requireUnexpired: true` & CRL check;
//   3. asserts every unauthenticated convenience header field on the bundle
//      matches the cryptographically verified document.
export function verifyRelayerBundle(
  bundle,
  {
    expectedKind,
    expectFingerprint,
    verifyDoc,
    headerMatches = null,
    label = "bundle",
    signerRole = "signer",
  },
) {
  if (!bundle || typeof bundle !== "object" || bundle.kind !== expectedKind) {
    throw new Error(`not a ${label}`);
  }
  if (!expectFingerprint) {
    throw new Error(`refusing to relay without a pinned ${signerRole} fingerprint`);
  }
  const verified = verifyDoc(bundle.doc);
  if (typeof headerMatches === "function") {
    const pairs = headerMatches(verified);
    for (const [bundleVal, verifiedVal] of pairs) {
      if (bundleVal !== verifiedVal) {
        throw new Error(`${label} header does not match its signed document`);
      }
    }
  }
  return verified;
}

// ---------------------------------------------------------------------------
// Avalanche L1 on-chain PQ precompile helpers (full 48-byte SHA-384 binding)
// ---------------------------------------------------------------------------

// Compute the full 48-byte suite digest of a canonical SPKI DER public key,
// split into (bytes16 pqFingerprint, bytes32 pqKeyHashTail) for on-chain L1
// binding (full 384-bit digest => 2^192 Grover resistance).
export function identityPqKeyDigest(pubWireOrHex, { suiteId = CURRENT } = {}) {
  const s = getSuite(suiteId);
  if (!s.sig) throw new Error(`suite v${s.id} has no identity signature algorithm`);
  let spkiBuf;
  if (typeof pubWireOrHex === "string" && pubWireOrHex.startsWith("0x")) {
    spkiBuf = Buffer.from(normalizeHexBytes(pubWireOrHex, "spkiPublicKey", { exactLen: L1_PQ_SPKI_BYTES }), "hex");
  } else if (typeof pubWireOrHex === "string") {
    spkiBuf = Buffer.from(pubWireOrHex, "base64");
  } else if (Buffer.isBuffer(pubWireOrHex) || pubWireOrHex instanceof Uint8Array) {
    spkiBuf = Buffer.from(pubWireOrHex);
  } else {
    throw new TypeError("public key must be a base64 SPKI string, 0x hex string, or Buffer");
  }
  if (spkiBuf.length !== L1_PQ_SPKI_BYTES || spkiBuf.subarray(0, 22).toString("hex") !== L1_PQ_SPKI_PREFIX_HEX) {
    throw new Error(`expected canonical ${L1_PQ_SPKI_BYTES}-byte SPKI DER public key`);
  }
  const full = suiteDigest(s, spkiBuf);
  if (full.length !== 48) throw new Error(`suite v${s.id} digest must be 48 bytes for L1 PQ key binding`);
  const fpHex = full.subarray(0, 16).toString("hex");
  return {
    pqFingerprint: fpHex.match(/.{4}/g).join(" "),
    pqFingerprintBytes16: `0x${fpHex}`,
    pqKeyHashTail: `0x${full.subarray(16, 48).toString("hex")}`,
    spkiHex: `0x${spkiBuf.toString("hex")}`,
    rawPubKeyHex: `0x${spkiBuf.subarray(22).toString("hex")}`,
  };
}

// Fixed-length binary message constructed in Solidity for on-chain PQ
// precompile verification:
//   `${s.domain}/${purpose}\n` || digest (32 B) || actor (20 B) || pqFingerprint (16 B)
export function l1PqMessage({
  purpose,
  digest,
  actor,
  pqFingerprint,
  suiteId = CURRENT,
  digestField = "digest",
  actorField = "actor",
}) {
  const s = getSuite(suiteId);
  if (typeof purpose !== "string" || purpose.length === 0) {
    throw new Error("L1 PQ purpose must be a non-empty string");
  }
  const id = assertBytes32(typeof digest === "string" ? digest.toLowerCase() : digest, digestField);
  const act = normalizeAddress(actor, actorField);
  if (act === ZERO_ADDRESS) throw new Error(`${actorField} must be non-zero`);
  const fpHex = normalizeFingerprint(pqFingerprint);
  return Buffer.concat([
    Buffer.from(`${s.domain}/${purpose}\n`, "utf8"),
    Buffer.from(id.slice(2), "hex"),
    Buffer.from(act.slice(2), "hex"),
    Buffer.from(fpHex, "hex"),
  ]);
}

export function signL1PqAuth(
  flower,
  { purpose, digest, actor, digestField = "digest", actorField = "actor" },
) {
  const s = requireSigningFlower(flower);
  const keyInfo = identityPqKeyDigest(flower.identity.pub, { suiteId: s.id });
  const msg = l1PqMessage({
    purpose,
    digest,
    actor,
    pqFingerprint: keyInfo.pqFingerprint,
    suiteId: s.id,
    digestField,
    actorField,
  });
  const sigB64 = signWire(s, flower.identity.priv, msg);
  const sigBuf = Buffer.from(sigB64, "base64");
  if (sigBuf.length !== L1_PQ_SIG_BYTES) throw new Error(`unexpected PQ signature length ${sigBuf.length}`);
  return {
    suite: s.id,
    [digestField]: assertBytes32(digest.toLowerCase(), digestField),
    [actorField]: normalizeAddress(actor, actorField),
    pqFingerprint: keyInfo.pqFingerprint,
    pqFingerprintBytes16: keyInfo.pqFingerprintBytes16,
    pqKeyHashTail: keyInfo.pqKeyHashTail,
    pqPubKey: keyInfo.spkiHex,
    pqSig: `0x${sigBuf.toString("hex")}`,
    messageHex: `0x${msg.toString("hex")}`,
  };
}

export function verifyL1PqAuth({
  purpose,
  digest,
  actor,
  pqPubKey,
  pqSig,
  expectFingerprint = null,
  expectKeyTail = null,
  isRevoked = null,
  suiteId = CURRENT,
  label = "L1 PQ",
  digestField = "digest",
  actorField = "actor",
}) {
  const s = getSuite(suiteId);
  const keyInfo = identityPqKeyDigest(pqPubKey, { suiteId: s.id });
  const sigClean = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const msg = l1PqMessage({
    purpose,
    digest,
    actor,
    pqFingerprint: keyInfo.pqFingerprint,
    suiteId: s.id,
    digestField,
    actorField,
  });
  const spkiB64 = Buffer.from(keyInfo.spkiHex.slice(2), "hex").toString("base64");
  const sigB64 = Buffer.from(sigClean, "hex").toString("base64");
  if (!verifyWire(s, spkiB64, msg, sigB64)) {
    throw new Error(`${label} signature is invalid`);
  }
  if (typeof isRevoked === "function" && isRevoked(keyInfo.pqFingerprint)) {
    throw new Error(`${label} signer ${keyInfo.pqFingerprint} is revoked`);
  }
  if (expectFingerprint != null && normalizeFingerprint(expectFingerprint) !== normalizeFingerprint(keyInfo.pqFingerprint)) {
    throw new Error(`${label} signer is ${keyInfo.pqFingerprint}, expected ${expectFingerprint}`);
  }
  if (expectKeyTail != null && assertBytes32(expectKeyTail.toLowerCase(), "expectKeyTail") !== keyInfo.pqKeyHashTail) {
    throw new Error(`${label} signer key hash tail does not match pinned tail`);
  }
  return { valid: true, ...keyInfo, messageHex: `0x${msg.toString("hex")}` };
}

export function encodeVerifyKeyflowerCalldata(pqPubKey, message, pqSig) {
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey");
  const msgClean = Buffer.isBuffer(message) || message instanceof Uint8Array
    ? Buffer.from(message).toString("hex")
    : normalizeHexBytes(message, "message");
  const sig = normalizeHexBytes(pqSig, "pqSig");
  const selector = functionSelector(PRECOMPILE_VERIFY_KEYFLOWER_SIGNATURE);
  return `0x${selector}${encodeDynamicTailArgs(0, [pk, msgClean, sig])}`;
}

export function encodeKeyflowerDigestCalldata(pqPubKey) {
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey");
  const selector = functionSelector(PRECOMPILE_KEYFLOWER_DIGEST_SIGNATURE);
  return `0x${selector}${encodeDynamicTailArgs(0, [pk])}`;
}
