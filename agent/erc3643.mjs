// KEYflower — ERC-3643 agent intents (dual-signed: ML-DSA-87 + EIP-712).
//
// An AI agent never holds the ERC-3643 "agent" role itself. The role belongs to
// the on-chain KeyflowerAgentGateway (contracts/src/KeyflowerAgentGateway.sol),
// which only acts on an AgentIntent that is:
//
//   1. signed by a registered operator's EVM key (EIP-712, secp256k1) — the leg
//      the chain can check today, and
//   2. committed to a KEYflower post-quantum intent document through the
//      `pqAttestation` field: keccak256(canonical(intentDoc)), where intentDoc
//      is the full intent plus the agent's reason and evidence digests, signed
//      with the operator's ML-DSA-87 (FIPS 204) identity.
//
// The gateway also stores each operator's 16-byte KEYflower fingerprint, so an
// auditor holding only the chain's event log and the intent documents can prove,
// offline, that every action was authorised by a specific pinned post-quantum
// identity, for a stated reason, at a stated time — and that nobody swapped the
// document afterwards (verifyAgentIntent + matchExecutedEvent).
//
// Honest scope (see ERC3643-AGENT.md):
//   - The EVM cannot verify ML-DSA-87 at a sane gas cost, so on-chain
//     authorisation still rests on classical ECDSA. The PQ leg is an audit-grade,
//     harvest-now-forge-later-resistant record and an off-chain gate (MCP policy,
//     relayers, guardians refuse intents whose PQ document does not verify). It
//     is not on-chain post-quantum security.
//   - This module never signs with secp256k1. Bring your own EVM signer (KMS,
//     HSM, hardware wallet, ethers/viem account) via `typedData`/`digest`.
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithm
// (every primitive comes from src/suite.mjs — test/run.mjs §0).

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

export const INTENT_KIND = "keyflower/erc3643-intent/v1";
export const INTENT_PURPOSE = "erc3643-intent";
export const INTENT_MAX_BYTES = 32 * 1024;
export const APPROVAL_KIND = "keyflower/erc3643-approval/v1";
export const APPROVAL_PURPOSE = "erc3643-approval";
export const APPROVAL_MAX_BYTES = 32 * 1024;
export const APPROVAL_BUNDLE_KIND = "keyflower/erc3643-approval-bundle/v1";
export const L1_INTENT_PURPOSE = "erc3643-l1-intent";
export const L1_APPROVAL_PURPOSE = "erc3643-l1-approval";
export const L1_PQ_VERIFIER_ADDRESS = "0x0300000000000000000000000000000000000087";
export const L1_PQ_SPKI_BYTES = 2614;
export const L1_PQ_RAW_PUBKEY_BYTES = 2592;
export const L1_PQ_SIG_BYTES = 4627;
export const L1_PQ_SPKI_PREFIX_HEX = "30820a32300b060960864801650304031303820a2100";
export const MAX_REASON_LEN = 1024;
export const MAX_EVIDENCE = 16;
export const MAX_EVIDENCE_LABEL_LEN = 128;

export const GATEWAY_NAME = "KEYflower Agent Gateway";
export const GATEWAY_VERSION = "1";

// Must match `enum Action` in KeyflowerAgentGateway.sol, in order.
//   containment — restricts movement; may run immediately (still capped & logged)
//   release     — lifts a restriction; guardian approval by default
//   value       — moves, creates or destroys value; guardian approval ALWAYS
//                 (the contract refuses to configure these as immediate)
export const ACTIONS = Object.freeze([
  Object.freeze({ id: 0, name: "FREEZE_ADDRESS", tier: "containment", tool: "erc3643_freeze_address", shape: { from: 1, to: 0, amount: 0, onchainId: 0 }, call: "setAddressFrozen(from, true)" }),
  Object.freeze({ id: 1, name: "UNFREEZE_ADDRESS", tier: "release", tool: "erc3643_unfreeze_address", shape: { from: 1, to: 0, amount: 0, onchainId: 0 }, call: "setAddressFrozen(from, false)" }),
  Object.freeze({ id: 2, name: "FREEZE_PARTIAL", tier: "containment", tool: "erc3643_freeze_partial", shape: { from: 1, to: 0, amount: 1, onchainId: 0 }, call: "freezePartialTokens(from, amount)" }),
  Object.freeze({ id: 3, name: "UNFREEZE_PARTIAL", tier: "release", tool: "erc3643_unfreeze_partial", shape: { from: 1, to: 0, amount: 1, onchainId: 0 }, call: "unfreezePartialTokens(from, amount)" }),
  Object.freeze({ id: 4, name: "PAUSE", tier: "containment", tool: "erc3643_pause", shape: { from: 0, to: 0, amount: 0, onchainId: 0 }, call: "pause()" }),
  Object.freeze({ id: 5, name: "UNPAUSE", tier: "release", tool: "erc3643_unpause", shape: { from: 0, to: 0, amount: 0, onchainId: 0 }, call: "unpause()" }),
  Object.freeze({ id: 6, name: "FORCED_TRANSFER", tier: "value", tool: "erc3643_forced_transfer", shape: { from: 1, to: 1, amount: 1, onchainId: 0 }, call: "forcedTransfer(from, to, amount)" }),
  Object.freeze({ id: 7, name: "MINT", tier: "value", tool: "erc3643_mint", shape: { from: 0, to: 1, amount: 1, onchainId: 0 }, call: "mint(to, amount)" }),
  Object.freeze({ id: 8, name: "BURN", tier: "value", tool: "erc3643_burn", shape: { from: 1, to: 0, amount: 1, onchainId: 0 }, call: "burn(from, amount)" }),
  Object.freeze({ id: 9, name: "RECOVER", tier: "value", tool: "erc3643_recover_wallet", shape: { from: 1, to: 1, amount: 0, onchainId: 1 }, call: "recoveryAddress(from, to, onchainId)" }),
]);
const ACTION_BY_NAME = new Map(ACTIONS.map((a) => [a.name, a]));

export const INTENT_TYPE_STRING =
  "AgentIntent(address token,uint8 action,address from,address to,uint256 amount,address onchainId,bytes32 pqAttestation,uint64 nonce,uint64 deadline)";
export const APPROVAL_TYPE_STRING =
  "GuardianApproval(address guardian,bytes32 intentId,uint8 decision,bytes32 pqApprovalAttestation,uint64 deadline)";
const DOMAIN_TYPE_STRING = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
const SAFE_DOMAIN_TYPE_STRING = "EIP712Domain(uint256 chainId,address verifyingContract)";
export const SAFE_MSG_TYPE_STRING = "SafeMessage(bytes message)";
export const ERC1271_MAGIC = "0x1626ba7e";
export const MAX_SIG_BYTES = 16 * 1024;
export const SUBMIT_SIGNATURE = "submit((address,uint8,address,address,uint256,address,bytes32,uint64,uint64),bytes)";
export const SUBMIT_PQ_SIGNATURE = "submitPq((address,uint8,address,address,uint256,address,bytes32,uint64,uint64),address,bytes,bytes)";
export const SUBMIT_WITH_PQ_SIGNATURE = "submitWithPq((address,uint8,address,address,uint256,address,bytes32,uint64,uint64),bytes,bytes,bytes)";
export const APPROVE_PQ_SIGNATURE = "approveWithPq(bytes32,bytes32)";
export const VETO_PQ_SIGNATURE = "vetoWithPq(bytes32,bytes32)";
export const APPROVE_BY_SIG_SIGNATURE = "approveBySig((address,bytes32,uint8,bytes32,uint64),bytes)";
export const APPROVE_BY_PQ_SIG_SIGNATURE = "approveByPqSig((address,bytes32,uint8,bytes32,uint64),bytes,bytes)";
export const APPROVE_BY_SIG_WITH_PQ_SIGNATURE = "approveBySigWithPq((address,bytes32,uint8,bytes32,uint64),bytes,bytes,bytes)";
export const PRECOMPILE_VERIFY_SIGNATURE = "verify(bytes,bytes,bytes)";
export const PRECOMPILE_VERIFY_KEYFLOWER_SIGNATURE = "verifyKeyflower(bytes,bytes,bytes)";
export const PRECOMPILE_KEYFLOWER_DIGEST_SIGNATURE = "keyflowerDigest(bytes)";

// Must match `enum GuardianDecision` in KeyflowerAgentGateway.sol, in order.
export const GUARDIAN_DECISIONS = Object.freeze([
  Object.freeze({ id: 0, name: "APPROVE" }),
  Object.freeze({ id: 1, name: "VETO" }),
]);
const DECISION_BY_NAME = new Map(GUARDIAN_DECISIONS.map((d) => [d.name, d]));

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const UINT_RE = /^(0|[1-9][0-9]*)$/;
const HEX32_RE = /^0x[0-9a-f]{64}$/;
const SIG65_RE = /^0x[0-9a-fA-F]{130}$/;
const HEX_BYTES_RE = /^0x([0-9a-fA-F]{2})*$/;
const ASCII_REASON_RE = /^[\x20-\x7e\n]*$/;
const ASCII_LABEL_RE = /^[\x20-\x7e]{1,128}$/;
const UINT64_MAX = (1n << 64n) - 1n;
const UINT256_MAX = (1n << 256n) - 1n;

const BODY_KEYS = new Set([
  "v", "kind", "chainId", "gateway", "token", "action", "from", "to", "amount", "onchainId",
  "nonce", "deadline", "operator", "identity", "issuedAt", "reason", "evidence",
]);
const APPROVAL_BODY_KEYS = new Set([
  "v", "kind", "chainId", "gateway", "guardian", "intentId", "decision",
  "deadline", "identity", "issuedAt", "reason", "evidence",
]);

// ---------------------------------------------------------------------------
// small validators
// ---------------------------------------------------------------------------

export function actionByName(name) {
  const a = typeof name === "string" ? ACTION_BY_NAME.get(name.toUpperCase()) : (Number.isInteger(name) ? ACTIONS[name] : undefined);
  if (!a) throw new Error(`unknown ERC-3643 agent action "${name}" (allowed: ${ACTIONS.map((x) => x.name).join(", ")})`);
  return a;
}

export function decisionByName(name) {
  const d = typeof name === "string" ? DECISION_BY_NAME.get(name.toUpperCase()) : (Number.isInteger(name) ? GUARDIAN_DECISIONS[name] : undefined);
  if (!d) throw new Error(`unknown guardian decision "${name}" (allowed: ${GUARDIAN_DECISIONS.map((x) => x.name).join(", ")})`);
  return d;
}

export function normalizeAddress(addr, field = "address") {
  if (typeof addr !== "string" || !ADDRESS_RE.test(addr)) throw new Error(`${field} must be a 0x-prefixed 20-byte hex address`);
  return addr.toLowerCase();
}

function normalizeUint(v, field, max) {
  let n;
  if (typeof v === "bigint") n = v;
  else if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) n = BigInt(v);
  else if (typeof v === "string" && UINT_RE.test(v)) n = BigInt(v);
  else throw new Error(`${field} must be a non-negative integer (decimal string, safe integer or bigint)`);
  if (n < 0n || n > max) throw new Error(`${field} is out of range`);
  return n.toString();
}

function validateReason(reason) {
  if (reason === undefined || reason === null) return "";
  if (typeof reason !== "string" || reason.length > MAX_REASON_LEN || !ASCII_REASON_RE.test(reason)) {
    throw new Error(`reason must be printable ASCII (newlines allowed), at most ${MAX_REASON_LEN} chars`);
  }
  return reason;
}

function validateEvidence(s, evidence) {
  if (evidence === undefined || evidence === null) return [];
  if (!Array.isArray(evidence) || evidence.length > MAX_EVIDENCE) throw new Error(`evidence must be an array of at most ${MAX_EVIDENCE} items`);
  const hexLen = suiteDigest(s, Buffer.alloc(0)).length * 2;
  const re = new RegExp(`^[0-9a-f]{${hexLen}}$`);
  return evidence.map((e, i) => {
    if (!isPlainObject(e) || Object.keys(e).some((k) => k !== "label" && k !== "digest")) {
      throw new Error(`evidence[${i}] must be { label, digest }`);
    }
    if (typeof e.label !== "string" || !ASCII_LABEL_RE.test(e.label)) throw new Error(`evidence[${i}].label must be 1..${MAX_EVIDENCE_LABEL_LEN} printable ASCII chars`);
    if (typeof e.digest !== "string" || !re.test(e.digest)) throw new Error(`evidence[${i}].digest must be ${hexLen} lowercase hex chars (suite v${s.id} digest)`);
    return { label: e.label, digest: e.digest };
  });
}

// Suite digest of an evidence payload (a risk report, price snapshot, ticket…),
// so the intent can commit to it without carrying it.
export function evidenceDigest(payload, { suiteId = CURRENT } = {}) {
  const s = getSuite(suiteId);
  const buf = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
  if (!(Buffer.isBuffer(buf) || buf instanceof Uint8Array)) throw new TypeError("evidence payload must be a string, Buffer or Uint8Array");
  return suiteDigest(s, buf).toString("hex");
}

// Check an intent's fields against the action's shape. The contract runs the
// identical check (`_checkShape`), so a malformed intent fails before signing.
export function normalizeIntentFields(fields) {
  if (!isPlainObject(fields)) throw new TypeError("intent fields must be a plain object");
  const action = actionByName(fields.action);
  const out = {
    chainId: normalizeUint(fields.chainId, "chainId", UINT256_MAX),
    gateway: normalizeAddress(fields.gateway, "gateway"),
    token: normalizeAddress(fields.token, "token"),
    action: action.name,
    from: normalizeAddress(fields.from ?? ZERO_ADDRESS, "from"),
    to: normalizeAddress(fields.to ?? ZERO_ADDRESS, "to"),
    amount: normalizeUint(fields.amount ?? "0", "amount", UINT256_MAX),
    onchainId: normalizeAddress(fields.onchainId ?? ZERO_ADDRESS, "onchainId"),
    nonce: normalizeUint(fields.nonce, "nonce", UINT64_MAX),
    deadline: normalizeUint(fields.deadline, "deadline", UINT64_MAX),
    operator: normalizeAddress(fields.operator, "operator"),
  };
  if (out.chainId === "0") throw new Error("chainId must be non-zero");
  if (out.token === ZERO_ADDRESS || out.gateway === ZERO_ADDRESS || out.operator === ZERO_ADDRESS) {
    throw new Error("token, gateway and operator must be non-zero addresses");
  }
  for (const [field, need] of Object.entries(action.shape)) {
    const isZero = field === "amount" ? out.amount === "0" : out[field] === ZERO_ADDRESS;
    if (need && isZero) throw new Error(`${action.name} requires a non-zero ${field}`);
    if (!need && !isZero) throw new Error(`${action.name} does not take ${field} (must be zero)`);
  }
  if (out.from !== ZERO_ADDRESS && out.from === out.to) throw new Error("from and to must differ");
  return out;
}

// ---------------------------------------------------------------------------
// EIP-712 (computed byte-for-byte as the gateway does; pinned in tests)
// ---------------------------------------------------------------------------

const word = (hexNo0x) => hexNo0x.padStart(64, "0");
const uintWord = (dec) => word(BigInt(dec).toString(16));
const addrWord = (a) => word(a.slice(2).toLowerCase());
const hex = (buf) => `0x${Buffer.from(buf).toString("hex")}`;
const kHex = (str) => keccak256(Buffer.from(str, "utf8")).toString("hex");

export const INTENT_TYPEHASH = `0x${kHex(INTENT_TYPE_STRING)}`;
export const APPROVAL_TYPEHASH = `0x${kHex(APPROVAL_TYPE_STRING)}`;
export const SAFE_MSG_TYPEHASH = `0x${kHex(SAFE_MSG_TYPE_STRING)}`;
const DOMAIN_TYPEHASH = kHex(DOMAIN_TYPE_STRING);
const SAFE_DOMAIN_TYPEHASH = kHex(SAFE_DOMAIN_TYPE_STRING);

export function domainSeparator({ chainId, gateway }) {
  const enc = DOMAIN_TYPEHASH + kHex(GATEWAY_NAME) + kHex(GATEWAY_VERSION) +
    uintWord(normalizeUint(chainId, "chainId", UINT256_MAX)) + addrWord(normalizeAddress(gateway, "gateway"));
  return hex(keccak256(Buffer.from(enc, "hex")));
}

function assertBytes32(val, field) {
  if (typeof val !== "string" || !HEX32_RE.test(val) || /^0x0{64}$/.test(val)) {
    throw new Error(`${field} must be a non-zero 0x-prefixed 32-byte lowercase hex string`);
  }
  return val;
}

function assertAttestation(pqAttestation) {
  return assertBytes32(pqAttestation, "pqAttestation");
}

export function intentStructHash(intent, pqAttestation) {
  const it = normalizeIntentFields(intent);
  const enc = INTENT_TYPEHASH.slice(2) + addrWord(it.token) + uintWord(actionByName(it.action).id) +
    addrWord(it.from) + addrWord(it.to) + uintWord(it.amount) + addrWord(it.onchainId) +
    assertAttestation(pqAttestation).slice(2) + uintWord(it.nonce) + uintWord(it.deadline);
  return hex(keccak256(Buffer.from(enc, "hex")));
}

// The digest the operator's EVM key signs, and the gateway's intent id.
export function intentDigest(intent, pqAttestation) {
  const it = normalizeIntentFields(intent);
  const enc = `1901${domainSeparator(it).slice(2)}${intentStructHash(it, pqAttestation).slice(2)}`;
  return hex(keccak256(Buffer.from(enc, "hex")));
}

// EIP-712 typed data for any standard signer:
//   ethers: wallet.signTypedData(td.domain, td.types, td.message)
//   viem:   account.signTypedData(td)        (domain/types/primaryType/message)
export function intentTypedData(intent, pqAttestation) {
  const it = normalizeIntentFields(intent);
  return {
    domain: { name: GATEWAY_NAME, version: GATEWAY_VERSION, chainId: it.chainId, verifyingContract: it.gateway },
    types: {
      AgentIntent: [
        { name: "token", type: "address" },
        { name: "action", type: "uint8" },
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "amount", type: "uint256" },
        { name: "onchainId", type: "address" },
        { name: "pqAttestation", type: "bytes32" },
        { name: "nonce", type: "uint64" },
        { name: "deadline", type: "uint64" },
      ],
    },
    primaryType: "AgentIntent",
    message: {
      token: it.token, action: actionByName(it.action).id, from: it.from, to: it.to, amount: it.amount,
      onchainId: it.onchainId, pqAttestation: assertAttestation(pqAttestation), nonce: it.nonce, deadline: it.deadline,
    },
  };
}

// Raw calldata for KeyflowerAgentGateway.submit(intent, sig): lets a relayer
// with nothing but eth_sendTransaction broadcast an intent (no ABI library).
export function encodeSubmitCalldata(intent, pqAttestation, ecdsaSig) {
  const it = normalizeIntentFields(intent);
  if (typeof ecdsaSig !== "string" || !SIG65_RE.test(ecdsaSig)) throw new Error("ecdsaSig must be a 0x-prefixed 65-byte hex signature");
  const selector = kHex(SUBMIT_SIGNATURE).slice(0, 8);
  const tuple = addrWord(it.token) + uintWord(actionByName(it.action).id) + addrWord(it.from) + addrWord(it.to) +
    uintWord(it.amount) + addrWord(it.onchainId) + assertAttestation(pqAttestation).slice(2) +
    uintWord(it.nonce) + uintWord(it.deadline);
  const sigBytes = ecdsaSig.slice(2).toLowerCase();
  const offset = uintWord(10 * 32); // 9 static tuple words + this offset word
  const bytesPart = uintWord(65) + sigBytes.padEnd(Math.ceil(sigBytes.length / 64) * 64, "0");
  return `0x${selector}${tuple}${offset}${bytesPart}`;
}

// A KEYflower fingerprint ("abcd ef01 …", 16 bytes) as the gateway's bytes16.
export function fingerprintToBytes16(fp) {
  return `0x${normalizeFingerprint(fp)}`;
}

// ---------------------------------------------------------------------------
// PQ-signed guardian approvals (ML-DSA-87 + optional EIP-712 relay)
// ---------------------------------------------------------------------------

export function normalizeApprovalFields(fields) {
  if (!isPlainObject(fields)) throw new TypeError("approval fields must be a plain object");
  const decision = decisionByName(fields.decision ?? "APPROVE");
  const out = {
    chainId: normalizeUint(fields.chainId, "chainId", UINT256_MAX),
    gateway: normalizeAddress(fields.gateway, "gateway"),
    guardian: normalizeAddress(fields.guardian, "guardian"),
    intentId: typeof fields.intentId === "string" ? fields.intentId.toLowerCase() : fields.intentId,
    decision: decision.name,
    deadline: normalizeUint(fields.deadline, "deadline", UINT64_MAX),
  };
  if (out.chainId === "0") throw new Error("chainId must be non-zero");
  if (out.gateway === ZERO_ADDRESS || out.guardian === ZERO_ADDRESS) {
    throw new Error("gateway and guardian must be non-zero addresses");
  }
  assertBytes32(out.intentId, "intentId");
  return out;
}

export function approvalStructHash(approval, pqApprovalAttestation) {
  const ap = normalizeApprovalFields(approval);
  const enc = APPROVAL_TYPEHASH.slice(2) + addrWord(ap.guardian) + ap.intentId.slice(2) + uintWord(decisionByName(ap.decision).id) +
    assertBytes32(pqApprovalAttestation, "pqApprovalAttestation").slice(2) + uintWord(ap.deadline);
  return hex(keccak256(Buffer.from(enc, "hex")));
}

export function approvalDigest(approval, pqApprovalAttestation) {
  const ap = normalizeApprovalFields(approval);
  const enc = `1901${domainSeparator(ap).slice(2)}${approvalStructHash(ap, pqApprovalAttestation).slice(2)}`;
  return hex(keccak256(Buffer.from(enc, "hex")));
}

export function approvalTypedData(approval, pqApprovalAttestation) {
  const ap = normalizeApprovalFields(approval);
  return {
    domain: { name: GATEWAY_NAME, version: GATEWAY_VERSION, chainId: ap.chainId, verifyingContract: ap.gateway },
    types: {
      GuardianApproval: [
        { name: "guardian", type: "address" },
        { name: "intentId", type: "bytes32" },
        { name: "decision", type: "uint8" },
        { name: "pqApprovalAttestation", type: "bytes32" },
        { name: "deadline", type: "uint64" },
      ],
    },
    primaryType: "GuardianApproval",
    message: {
      guardian: ap.guardian,
      intentId: ap.intentId,
      decision: decisionByName(ap.decision).id,
      pqApprovalAttestation: assertBytes32(pqApprovalAttestation, "pqApprovalAttestation"),
      deadline: ap.deadline,
    },
  };
}

export function encodeApprovePqCalldata(intentId, pqApprovalAttestation) {
  const id = assertBytes32(typeof intentId === "string" ? intentId.toLowerCase() : intentId, "intentId");
  const att = assertBytes32(pqApprovalAttestation, "pqApprovalAttestation");
  const selector = kHex(APPROVE_PQ_SIGNATURE).slice(0, 8);
  return `0x${selector}${id.slice(2)}${att.slice(2)}`;
}

export function encodeVetoPqCalldata(intentId, pqVetoAttestation) {
  const id = assertBytes32(typeof intentId === "string" ? intentId.toLowerCase() : intentId, "intentId");
  const att = assertBytes32(pqVetoAttestation, "pqVetoAttestation");
  const selector = kHex(VETO_PQ_SIGNATURE).slice(0, 8);
  return `0x${selector}${id.slice(2)}${att.slice(2)}`;
}

// Encodes approveBySig(GuardianApproval, bytes) for both EOA ECDSA signatures
// (65 bytes) and ERC-1271 / Safe multisig signatures (arbitrary byte length,
// including empty 0x for Safe SignMessageLib pre-approved hashes).
export function encodeApproveBySigCalldata(approval, pqApprovalAttestation, sig) {
  const ap = normalizeApprovalFields(approval);
  if (typeof sig !== "string" || !HEX_BYTES_RE.test(sig)) {
    throw new Error("sig must be a 0x-prefixed even-length hex byte string");
  }
  const sigBytes = sig.slice(2).toLowerCase();
  const sigLen = sigBytes.length / 2;
  if (sigLen > MAX_SIG_BYTES) throw new Error(`sig exceeds ${MAX_SIG_BYTES} bytes (got ${sigLen})`);
  const selector = kHex(APPROVE_BY_SIG_SIGNATURE).slice(0, 8);
  const tuple = addrWord(ap.guardian) + ap.intentId.slice(2) + uintWord(decisionByName(ap.decision).id) +
    assertBytes32(pqApprovalAttestation, "pqApprovalAttestation").slice(2) + uintWord(ap.deadline);
  const offset = uintWord(6 * 32); // 5 static tuple words + this offset word
  const padded = sigLen === 0 ? "" : sigBytes.padEnd(Math.ceil(sigBytes.length / 64) * 64, "0");
  const bytesPart = uintWord(sigLen) + padded;
  return `0x${selector}${tuple}${offset}${bytesPart}`;
}

// Safe v1.3/v1.4 CompatibilityFallbackHandler EIP-712 helpers for ERC-1271
// multisig guardians. Safe owners sign `safeMessageTypedData(...)` over the
// gateway's `approvalDigest`, then pack their 65-byte signatures in ascending
// owner-address order via `packSafeSignatures(...)`.
export function safeDomainSeparator({ chainId, safe }) {
  const cid = normalizeUint(chainId, "chainId", UINT256_MAX);
  if (cid === "0") throw new Error("chainId must be non-zero");
  const safeAddr = normalizeAddress(safe, "safe");
  if (safeAddr === ZERO_ADDRESS) throw new Error("safe must be a non-zero address");
  const enc = SAFE_DOMAIN_TYPEHASH + uintWord(cid) + addrWord(safeAddr);
  return hex(keccak256(Buffer.from(enc, "hex")));
}

export function safeMessageTypedData({ chainId, safe, digest }) {
  const cid = normalizeUint(chainId, "chainId", UINT256_MAX);
  if (cid === "0") throw new Error("chainId must be non-zero");
  const safeAddr = normalizeAddress(safe, "safe");
  if (safeAddr === ZERO_ADDRESS) throw new Error("safe must be a non-zero address");
  const msg = assertBytes32(typeof digest === "string" ? digest.toLowerCase() : digest, "digest");
  return {
    domain: { chainId: cid, verifyingContract: safeAddr },
    types: { SafeMessage: [{ name: "message", type: "bytes" }] },
    primaryType: "SafeMessage",
    message: { message: msg },
  };
}

export function safeMessageHash({ chainId, safe, digest }) {
  const td = safeMessageTypedData({ chainId, safe, digest });
  const msgHash = keccak256(Buffer.from(td.message.message.slice(2), "hex")).toString("hex");
  const structHash = keccak256(Buffer.from(SAFE_MSG_TYPEHASH.slice(2) + msgHash, "hex")).toString("hex");
  const dom = safeDomainSeparator({ chainId: td.domain.chainId, safe: td.domain.verifyingContract }).slice(2);
  return hex(keccak256(Buffer.from(`1901${dom}${structHash}`, "hex")));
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
    if (typeof e.signature !== "string" || !SIG65_RE.test(e.signature)) {
      throw new Error(`entries[${i}].signature must be a 0x-prefixed 65-byte hex signature`);
    }
    return { signer, sortKey: BigInt(signer), sig: e.signature.slice(2).toLowerCase() };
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
// ML-DSA-87 intent documents
// ---------------------------------------------------------------------------

const intentMessage = (s, body) => Buffer.from(`${s.domain}/${INTENT_PURPOSE}\n${canonical(body)}`, "utf8");
const approvalMessage = (s, body) => Buffer.from(`${s.domain}/${APPROVAL_PURPOSE}\n${canonical(body)}`, "utf8");

function requireSigningFlower(flower) {
  if (!flower || typeof flower !== "object") throw new TypeError("intent signing requires a flower object");
  const s = getSuite(flower.suite);
  if (!s.sig) throw new Error(`suite v${s.id} has no identity signature algorithm (run kf migrate)`);
  if (!flower.identity || typeof flower.identity.pub !== "string" || typeof flower.identity.priv !== "string") {
    throw new Error("this flower has no identity keypair (run kf migrate)");
  }
  return s;
}

// keccak256 of the canonical signed document: the value carried on-chain.
export function attestationOf(doc) {
  return hex(keccak256(Buffer.from(canonical(doc), "utf8")));
}

// Sign an intent with the operator's flower. Returns the PQ document, its
// on-chain commitment, the EIP-712 digest and typed data for the EVM signer.
// When `l1Auth: true`, also signs the 99-byte Avalanche L1 precompile message
// (`l1Auth` sits alongside `doc`, leaving `doc` and `pqAttestation` unchanged).
export function signAgentIntent(flower, fields, { reason, evidence, now = Date.now(), l1Auth = false } = {}) {
  const s = requireSigningFlower(flower);
  const it = normalizeIntentFields(fields);
  const nowMs = now instanceof Date ? now.getTime() : now;
  if (!Number.isFinite(nowMs)) throw new TypeError("now must be a finite timestamp");
  const body = {
    v: s.id,
    kind: INTENT_KIND,
    ...it,
    identity: flower.identity.pub,
    issuedAt: new Date(nowMs).toISOString(),
    reason: validateReason(reason),
    evidence: validateEvidence(s, evidence),
  };
  assertNoForbiddenSecrets(body, { label: "agent intent" });
  const doc = { ...body, sig: signWire(s, flower.identity.priv, intentMessage(s, body)) };
  const bytes = Buffer.byteLength(JSON.stringify(doc), "utf8");
  if (bytes > INTENT_MAX_BYTES) throw new RangeError(`agent intent exceeds ${INTENT_MAX_BYTES} bytes (got ${bytes})`);
  const pqAttestation = attestationOf(doc);
  const digest = intentDigest(it, pqAttestation);
  const out = {
    doc,
    pqAttestation,
    digest,
    typedData: intentTypedData(it, pqAttestation),
    fingerprint: fingerprint(s, flower.identity.pub),
  };
  if (l1Auth) out.l1Auth = signL1IntentAuth(flower, { intentId: digest, operator: it.operator });
  return out;
}

function coerceIntentDoc(input) {
  if (typeof input === "string" || Buffer.isBuffer(input) || input instanceof Uint8Array) {
    return parseBoundedJson(input, { maxBytes: INTENT_MAX_BYTES, label: "agent intent" });
  }
  if (!isPlainObject(input)) throw new TypeError("agent intent must be a JSON string, Buffer or plain object");
  assertNoProtoPollution(input, { label: "agent intent" });
  return JSON.parse(JSON.stringify(input));
}

// Strictly verify an intent document. Fails closed on any unknown field, bad
// signature, revoked or unexpected signer, wrong chain/gateway, or (optionally)
// an expired deadline.
export function verifyAgentIntent(
  input,
  {
    expectFingerprint = null,
    expectIdentity = null,
    isRevoked = null,
    expectChainId = null,
    expectGateway = null,
    expectOperator = null,
    requireUnexpired = false,
    now = Date.now(),
  } = {},
) {
  const doc = coerceIntentDoc(input);
  for (const k of Object.keys(doc)) {
    if (k !== "sig" && !BODY_KEYS.has(k)) throw new Error(`agent intent has unknown field "${k}"`);
  }
  for (const k of BODY_KEYS) if (!Object.hasOwn(doc, k)) throw new Error(`agent intent is missing "${k}"`);
  if (doc.kind !== INTENT_KIND) throw new Error(`unexpected agent intent kind "${doc.kind}"`);
  if (!Number.isInteger(doc.v)) throw new Error("agent intent suite must be an integer");
  const s = getSuite(doc.v);
  if (!s.sig) throw new Error(`suite v${s.id} cannot sign agent intents`);
  const { sig, ...body } = doc;
  // Normalise and compare: a field that only differs in case or encoding is a
  // different document, so it must be rejected, not silently fixed.
  const it = normalizeIntentFields(body);
  for (const k of Object.keys(it)) if (it[k] !== body[k]) throw new Error(`agent intent field "${k}" is not in canonical form`);
  if (validateReason(body.reason) !== body.reason) throw new Error("agent intent reason is not canonical");
  validateEvidence(s, body.evidence);
  parseUtcIso(body.issuedAt, "issuedAt");
  assertNoForbiddenSecrets(body, { label: "agent intent" });

  if (!verifyWire(s, body.identity, intentMessage(s, body), sig)) {
    throw new Error("agent intent signature is invalid (tampered, corrupt, or wrong key type)");
  }
  const fp = fingerprint(s, body.identity);
  if (typeof isRevoked === "function" && isRevoked(fp)) throw new Error(`agent intent signer ${fp} is revoked`);
  if (expectFingerprint != null && normalizeFingerprint(expectFingerprint) !== normalizeFingerprint(fp)) {
    throw new Error(`agent intent signer is ${fp}, expected ${expectFingerprint}`);
  }
  if (expectIdentity != null && body.identity !== expectIdentity) throw new Error("agent intent signer does not match the pinned identity");
  if (expectChainId != null && normalizeUint(expectChainId, "expectChainId", UINT256_MAX) !== it.chainId) {
    throw new Error(`agent intent is for chain ${it.chainId}, expected ${expectChainId}`);
  }
  if (expectGateway != null && normalizeAddress(expectGateway, "expectGateway") !== it.gateway) {
    throw new Error(`agent intent is for gateway ${it.gateway}, expected ${expectGateway}`);
  }
  if (expectOperator != null && normalizeAddress(expectOperator, "expectOperator") !== it.operator) {
    throw new Error(`agent intent names operator ${it.operator}, expected ${expectOperator}`);
  }
  const nowSec = BigInt(Math.floor((now instanceof Date ? now.getTime() : now) / 1000));
  if (requireUnexpired && nowSec > BigInt(it.deadline)) throw new Error(`agent intent deadline ${it.deadline} has passed`);

  const pqAttestation = attestationOf(doc);
  return {
    valid: true,
    suite: s.id,
    intent: it,
    action: actionByName(it.action),
    fingerprint: fp,
    identity: body.identity,
    issuedAt: body.issuedAt,
    reason: body.reason,
    evidence: body.evidence,
    pqAttestation,
    digest: intentDigest(it, pqAttestation),
  };
}

// Prove that an on-chain AgentActionExecuted / IntentProposed event is exactly
// the verified PQ intent: same fields, same commitment, same bound fingerprint.
// `event` uses the gateway's argument names (decoded by any ABI library).
export function matchExecutedEvent(verified, event) {
  if (!verified || verified.valid !== true) throw new Error("pass the result of verifyAgentIntent");
  if (!isPlainObject(event)) throw new TypeError("event must be a plain object of decoded arguments");
  const it = verified.intent;
  const eq = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
  // pqAttestation first: a rewritten document changes it (and therefore the
  // intent id), and "the attestation differs" is the error a reviewer needs.
  const checks = [
    ["pqAttestation", verified.pqAttestation],
    ["intentId", verified.digest],
    ["operator", it.operator],
    ["pqFingerprint", fingerprintToBytes16(verified.fingerprint)],
    ["token", it.token],
    ["action", String(actionByName(it.action).id)],
  ];
  for (const [k, want] of [...checks, ["from", it.from], ["to", it.to], ["amount", it.amount], ["onchainId", it.onchainId]]) {
    if (!Object.hasOwn(event, k)) {
      if (checks.some(([c]) => c === k)) throw new Error(`event is missing "${k}"`);
      continue; // IntentProposed omits the per-field values
    }
    if (!eq(typeof event[k] === "bigint" ? event[k].toString() : event[k], want)) {
      throw new Error(`on-chain ${k} (${event[k]}) does not match the signed intent (${want})`);
    }
  }
  return true;
}

// Sign a guardian approval or veto document with the guardian's ML-DSA-87 flower.
// Returns the PQ document, its on-chain commitment (`pqApprovalAttestation`),
// EIP-712 digest/typedData (for relayed `approveBySig`), and direct calldata
// (for direct `approveWithPq` / `vetoWithPq`). When `l1Auth: true`, also signs
// the 101-byte Avalanche L1 precompile message (`l1Auth` rides alongside `doc`).
export function signGuardianApproval(flower, fields, { reason, evidence, now = Date.now(), l1Auth = false } = {}) {
  const s = requireSigningFlower(flower);
  const ap = normalizeApprovalFields(fields);
  const nowMs = now instanceof Date ? now.getTime() : now;
  if (!Number.isFinite(nowMs)) throw new TypeError("now must be a finite timestamp");
  const body = {
    v: s.id,
    kind: APPROVAL_KIND,
    ...ap,
    identity: flower.identity.pub,
    issuedAt: new Date(nowMs).toISOString(),
    reason: validateReason(reason),
    evidence: validateEvidence(s, evidence),
  };
  assertNoForbiddenSecrets(body, { label: "guardian approval" });
  const doc = { ...body, sig: signWire(s, flower.identity.priv, approvalMessage(s, body)) };
  const bytes = Buffer.byteLength(JSON.stringify(doc), "utf8");
  if (bytes > APPROVAL_MAX_BYTES) throw new RangeError(`guardian approval exceeds ${APPROVAL_MAX_BYTES} bytes (got ${bytes})`);
  const pqApprovalAttestation = attestationOf(doc);
  const digest = approvalDigest(ap, pqApprovalAttestation);
  const directCalldata = ap.decision === "VETO"
    ? encodeVetoPqCalldata(ap.intentId, pqApprovalAttestation)
    : encodeApprovePqCalldata(ap.intentId, pqApprovalAttestation);
  const out = {
    doc,
    pqApprovalAttestation,
    digest,
    typedData: approvalTypedData(ap, pqApprovalAttestation),
    safeMessageTypedData: safeMessageTypedData({ chainId: ap.chainId, safe: ap.guardian, digest }),
    safeMessageHash: safeMessageHash({ chainId: ap.chainId, safe: ap.guardian, digest }),
    directCalldata,
    fingerprint: fingerprint(s, flower.identity.pub),
  };
  if (l1Auth) out.l1Auth = signL1ApprovalAuth(flower, { approvalDigest: digest, guardian: ap.guardian });
  return out;
}

function coerceApprovalDoc(input) {
  if (typeof input === "string" || Buffer.isBuffer(input) || input instanceof Uint8Array) {
    return parseBoundedJson(input, { maxBytes: APPROVAL_MAX_BYTES, label: "guardian approval" });
  }
  if (!isPlainObject(input)) throw new TypeError("guardian approval must be a JSON string, Buffer or plain object");
  assertNoProtoPollution(input, { label: "guardian approval" });
  return JSON.parse(JSON.stringify(input));
}

// Strictly verify a PQ-signed guardian approval/veto document. Fails closed on
// any unknown field, non-canonical value, invalid ML-DSA-87 signature, revoked
// or unexpected signer, mismatched chain/gateway/guardian/intent/decision, or
// expired deadline.
export function verifyGuardianApproval(
  input,
  {
    expectFingerprint = null,
    expectIdentity = null,
    isRevoked = null,
    expectChainId = null,
    expectGateway = null,
    expectGuardian = null,
    expectIntentId = null,
    expectDecision = null,
    requireUnexpired = false,
    now = Date.now(),
  } = {},
) {
  const doc = coerceApprovalDoc(input);
  for (const k of Object.keys(doc)) {
    if (k !== "sig" && !APPROVAL_BODY_KEYS.has(k)) throw new Error(`guardian approval has unknown field "${k}"`);
  }
  for (const k of APPROVAL_BODY_KEYS) if (!Object.hasOwn(doc, k)) throw new Error(`guardian approval is missing "${k}"`);
  if (doc.kind !== APPROVAL_KIND) throw new Error(`unexpected guardian approval kind "${doc.kind}"`);
  if (!Number.isInteger(doc.v)) throw new Error("guardian approval suite must be an integer");
  const s = getSuite(doc.v);
  if (!s.sig) throw new Error(`suite v${s.id} cannot sign guardian approvals`);
  const { sig, ...body } = doc;
  const ap = normalizeApprovalFields(body);
  for (const k of Object.keys(ap)) if (ap[k] !== body[k]) throw new Error(`guardian approval field "${k}" is not in canonical form`);
  if (validateReason(body.reason) !== body.reason) throw new Error("guardian approval reason is not canonical");
  validateEvidence(s, body.evidence);
  parseUtcIso(body.issuedAt, "issuedAt");
  assertNoForbiddenSecrets(body, { label: "guardian approval" });

  if (!verifyWire(s, body.identity, approvalMessage(s, body), sig)) {
    throw new Error("guardian approval signature is invalid (tampered, corrupt, or wrong key type)");
  }
  const fp = fingerprint(s, body.identity);
  if (typeof isRevoked === "function" && isRevoked(fp)) throw new Error(`guardian approval signer ${fp} is revoked`);
  if (expectFingerprint != null && normalizeFingerprint(expectFingerprint) !== normalizeFingerprint(fp)) {
    throw new Error(`guardian approval signer is ${fp}, expected ${expectFingerprint}`);
  }
  if (expectIdentity != null && body.identity !== expectIdentity) throw new Error("guardian approval signer does not match the pinned identity");
  if (expectChainId != null && normalizeUint(expectChainId, "expectChainId", UINT256_MAX) !== ap.chainId) {
    throw new Error(`guardian approval is for chain ${ap.chainId}, expected ${expectChainId}`);
  }
  if (expectGateway != null && normalizeAddress(expectGateway, "expectGateway") !== ap.gateway) {
    throw new Error(`guardian approval is for gateway ${ap.gateway}, expected ${expectGateway}`);
  }
  if (expectGuardian != null && normalizeAddress(expectGuardian, "expectGuardian") !== ap.guardian) {
    throw new Error(`guardian approval names guardian ${ap.guardian}, expected ${expectGuardian}`);
  }
  if (expectIntentId != null) {
    const wantId = assertBytes32(typeof expectIntentId === "string" ? expectIntentId.toLowerCase() : expectIntentId, "expectIntentId");
    if (wantId !== ap.intentId) throw new Error(`guardian approval is for intent ${ap.intentId}, expected ${wantId}`);
  }
  if (expectDecision != null && decisionByName(expectDecision).name !== ap.decision) {
    throw new Error(`guardian approval decision is ${ap.decision}, expected ${decisionByName(expectDecision).name}`);
  }
  const nowSec = BigInt(Math.floor((now instanceof Date ? now.getTime() : now) / 1000));
  if (requireUnexpired && nowSec > BigInt(ap.deadline)) throw new Error(`guardian approval deadline ${ap.deadline} has passed`);

  const pqApprovalAttestation = attestationOf(doc);
  return {
    valid: true,
    suite: s.id,
    approval: ap,
    decision: decisionByName(ap.decision),
    fingerprint: fp,
    identity: body.identity,
    issuedAt: body.issuedAt,
    reason: body.reason,
    evidence: body.evidence,
    pqApprovalAttestation,
    digest: approvalDigest(ap, pqApprovalAttestation),
  };
}

// Prove that an on-chain IntentApproved or IntentVetoed event matches a
// verified PQ guardian approval document: same intentId, guardian, bound
// PQ fingerprint, decision kind, and attestation hash.
export function matchApprovalEvent(verified, event) {
  if (!verified || verified.valid !== true || !verified.approval) throw new Error("pass the result of verifyGuardianApproval");
  if (!isPlainObject(event)) throw new TypeError("event must be a plain object of decoded arguments");
  const ap = verified.approval;
  const eq = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
  const isVeto = ap.decision === "VETO";
  if (isVeto && Object.hasOwn(event, "approvals")) {
    throw new Error("cannot match a VETO document against an IntentApproved event");
  }
  if (!isVeto && Object.hasOwn(event, "pqVetoAttestation") && !Object.hasOwn(event, "pqApprovalAttestation")) {
    throw new Error("cannot match an APPROVE document against an IntentVetoed event");
  }
  const attField = isVeto ? "pqVetoAttestation" : "pqApprovalAttestation";
  const checks = [
    [attField, verified.pqApprovalAttestation],
    ["intentId", ap.intentId],
    ["guardian", ap.guardian],
    ["pqFingerprint", fingerprintToBytes16(verified.fingerprint)],
  ];
  for (const [k, want] of checks) {
    if (!Object.hasOwn(event, k)) throw new Error(`event is missing "${k}"`);
    if (!eq(typeof event[k] === "bigint" ? event[k].toString() : event[k], want)) {
      throw new Error(`on-chain ${k} (${event[k]}) does not match the signed guardian approval (${want})`);
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Avalanche L1 on-chain ML-DSA-87 precompile auth & calldata (Roadmap #2)
// ---------------------------------------------------------------------------

function normalizeHexBytes(val, field, { exactLen = null, maxLen = null } = {}) {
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

function encodeDynamicTailArgs(staticWordsCount, cleanHexBytesList) {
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

// Compute the full 48-byte suite digest of an ML-DSA-87 SPKI DER public key
// split into (bytes16 pqFingerprint, bytes32 pqKeyHashTail) for on-chain
// Avalanche L1 binding (full 384-bit SHA-384 => 2^192 Grover resistance).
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

// Exact 99-byte message constructed in Solidity by KeyflowerAgentGateway.intentPqMessage.
export function l1IntentPqMessage({ intentId, operator, pqFingerprint, suiteId = CURRENT }) {
  const s = getSuite(suiteId);
  const id = assertBytes32(typeof intentId === "string" ? intentId.toLowerCase() : intentId, "intentId");
  const op = normalizeAddress(operator, "operator");
  if (op === ZERO_ADDRESS) throw new Error("operator must be non-zero");
  const fpHex = normalizeFingerprint(pqFingerprint);
  return Buffer.concat([
    Buffer.from(`${s.domain}/${L1_INTENT_PURPOSE}\n`, "utf8"),
    Buffer.from(id.slice(2), "hex"),
    Buffer.from(op.slice(2), "hex"),
    Buffer.from(fpHex, "hex"),
  ]);
}

// Exact 101-byte message constructed in Solidity by KeyflowerAgentGateway.approvalPqMessage.
export function l1ApprovalPqMessage({ approvalDigest: apDigest, guardian, pqFingerprint, suiteId = CURRENT }) {
  const s = getSuite(suiteId);
  const id = assertBytes32(typeof apDigest === "string" ? apDigest.toLowerCase() : apDigest, "approvalDigest");
  const g = normalizeAddress(guardian, "guardian");
  if (g === ZERO_ADDRESS) throw new Error("guardian must be non-zero");
  const fpHex = normalizeFingerprint(pqFingerprint);
  return Buffer.concat([
    Buffer.from(`${s.domain}/${L1_APPROVAL_PURPOSE}\n`, "utf8"),
    Buffer.from(id.slice(2), "hex"),
    Buffer.from(g.slice(2), "hex"),
    Buffer.from(fpHex, "hex"),
  ]);
}

export function signL1IntentAuth(flower, { intentId, operator }) {
  const s = requireSigningFlower(flower);
  const keyInfo = identityPqKeyDigest(flower.identity.pub, { suiteId: s.id });
  const msg = l1IntentPqMessage({ intentId, operator, pqFingerprint: keyInfo.pqFingerprint, suiteId: s.id });
  const sigB64 = signWire(s, flower.identity.priv, msg);
  const sigBuf = Buffer.from(sigB64, "base64");
  if (sigBuf.length !== L1_PQ_SIG_BYTES) throw new Error(`unexpected PQ signature length ${sigBuf.length}`);
  return {
    suite: s.id,
    intentId: assertBytes32(intentId.toLowerCase(), "intentId"),
    operator: normalizeAddress(operator, "operator"),
    pqFingerprint: keyInfo.pqFingerprint,
    pqFingerprintBytes16: keyInfo.pqFingerprintBytes16,
    pqKeyHashTail: keyInfo.pqKeyHashTail,
    pqPubKey: keyInfo.spkiHex,
    pqSig: `0x${sigBuf.toString("hex")}`,
    messageHex: `0x${msg.toString("hex")}`,
  };
}

export function verifyL1IntentAuth({
  intentId,
  operator,
  pqPubKey,
  pqSig,
  expectFingerprint = null,
  expectKeyTail = null,
  isRevoked = null,
  suiteId = CURRENT,
}) {
  const s = getSuite(suiteId);
  const keyInfo = identityPqKeyDigest(pqPubKey, { suiteId: s.id });
  const sigClean = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const msg = l1IntentPqMessage({ intentId, operator, pqFingerprint: keyInfo.pqFingerprint, suiteId: s.id });
  const spkiB64 = Buffer.from(keyInfo.spkiHex.slice(2), "hex").toString("base64");
  const sigB64 = Buffer.from(sigClean, "hex").toString("base64");
  if (!verifyWire(s, spkiB64, msg, sigB64)) {
    throw new Error("L1 on-chain PQ intent signature is invalid");
  }
  if (typeof isRevoked === "function" && isRevoked(keyInfo.pqFingerprint)) {
    throw new Error(`L1 PQ intent signer ${keyInfo.pqFingerprint} is revoked`);
  }
  if (expectFingerprint != null && normalizeFingerprint(expectFingerprint) !== normalizeFingerprint(keyInfo.pqFingerprint)) {
    throw new Error(`L1 PQ intent signer is ${keyInfo.pqFingerprint}, expected ${expectFingerprint}`);
  }
  if (expectKeyTail != null && assertBytes32(expectKeyTail.toLowerCase(), "expectKeyTail") !== keyInfo.pqKeyHashTail) {
    throw new Error("L1 PQ intent signer key hash tail does not match pinned tail");
  }
  return { valid: true, ...keyInfo, messageHex: `0x${msg.toString("hex")}` };
}

export function signL1ApprovalAuth(flower, { approvalDigest: apDigest, guardian }) {
  const s = requireSigningFlower(flower);
  const keyInfo = identityPqKeyDigest(flower.identity.pub, { suiteId: s.id });
  const msg = l1ApprovalPqMessage({ approvalDigest: apDigest, guardian, pqFingerprint: keyInfo.pqFingerprint, suiteId: s.id });
  const sigB64 = signWire(s, flower.identity.priv, msg);
  const sigBuf = Buffer.from(sigB64, "base64");
  if (sigBuf.length !== L1_PQ_SIG_BYTES) throw new Error(`unexpected PQ signature length ${sigBuf.length}`);
  return {
    suite: s.id,
    approvalDigest: assertBytes32(apDigest.toLowerCase(), "approvalDigest"),
    guardian: normalizeAddress(guardian, "guardian"),
    pqFingerprint: keyInfo.pqFingerprint,
    pqFingerprintBytes16: keyInfo.pqFingerprintBytes16,
    pqKeyHashTail: keyInfo.pqKeyHashTail,
    pqPubKey: keyInfo.spkiHex,
    pqSig: `0x${sigBuf.toString("hex")}`,
    messageHex: `0x${msg.toString("hex")}`,
  };
}

export function verifyL1ApprovalAuth({
  approvalDigest: apDigest,
  guardian,
  pqPubKey,
  pqSig,
  expectFingerprint = null,
  expectKeyTail = null,
  isRevoked = null,
  suiteId = CURRENT,
}) {
  const s = getSuite(suiteId);
  const keyInfo = identityPqKeyDigest(pqPubKey, { suiteId: s.id });
  const sigClean = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const msg = l1ApprovalPqMessage({ approvalDigest: apDigest, guardian, pqFingerprint: keyInfo.pqFingerprint, suiteId: s.id });
  const spkiB64 = Buffer.from(keyInfo.spkiHex.slice(2), "hex").toString("base64");
  const sigB64 = Buffer.from(sigClean, "hex").toString("base64");
  if (!verifyWire(s, spkiB64, msg, sigB64)) {
    throw new Error("L1 on-chain PQ approval signature is invalid");
  }
  if (typeof isRevoked === "function" && isRevoked(keyInfo.pqFingerprint)) {
    throw new Error(`L1 PQ approval signer ${keyInfo.pqFingerprint} is revoked`);
  }
  if (expectFingerprint != null && normalizeFingerprint(expectFingerprint) !== normalizeFingerprint(keyInfo.pqFingerprint)) {
    throw new Error(`L1 PQ approval signer is ${keyInfo.pqFingerprint}, expected ${expectFingerprint}`);
  }
  if (expectKeyTail != null && assertBytes32(expectKeyTail.toLowerCase(), "expectKeyTail") !== keyInfo.pqKeyHashTail) {
    throw new Error("L1 PQ approval signer key hash tail does not match pinned tail");
  }
  return { valid: true, ...keyInfo, messageHex: `0x${msg.toString("hex")}` };
}

export function encodeSubmitPqCalldata(intent, pqAttestation, operator, pqPubKey, pqSig) {
  const it = normalizeIntentFields(intent);
  const op = normalizeAddress(operator, "operator");
  if (op === ZERO_ADDRESS) throw new Error("operator must be non-zero");
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey", { exactLen: L1_PQ_SPKI_BYTES });
  const sig = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const selector = kHex(SUBMIT_PQ_SIGNATURE).slice(0, 8);
  const tuple = addrWord(it.token) + uintWord(actionByName(it.action).id) + addrWord(it.from) + addrWord(it.to) +
    uintWord(it.amount) + addrWord(it.onchainId) + assertAttestation(pqAttestation).slice(2) +
    uintWord(it.nonce) + uintWord(it.deadline) + addrWord(op);
  return `0x${selector}${tuple}${encodeDynamicTailArgs(10, [pk, sig])}`;
}

export function encodeSubmitWithPqCalldata(intent, pqAttestation, ecdsaSig, pqPubKey, pqSig) {
  const it = normalizeIntentFields(intent);
  if (typeof ecdsaSig !== "string" || !SIG65_RE.test(ecdsaSig)) {
    throw new Error("ecdsaSig must be a 0x-prefixed 65-byte hex signature");
  }
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey", { exactLen: L1_PQ_SPKI_BYTES });
  const sig = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const selector = kHex(SUBMIT_WITH_PQ_SIGNATURE).slice(0, 8);
  const tuple = addrWord(it.token) + uintWord(actionByName(it.action).id) + addrWord(it.from) + addrWord(it.to) +
    uintWord(it.amount) + addrWord(it.onchainId) + assertAttestation(pqAttestation).slice(2) +
    uintWord(it.nonce) + uintWord(it.deadline);
  return `0x${selector}${tuple}${encodeDynamicTailArgs(9, [ecdsaSig.slice(2).toLowerCase(), pk, sig])}`;
}

export function encodeApproveByPqSigCalldata(approval, pqApprovalAttestation, pqPubKey, pqSig) {
  const ap = normalizeApprovalFields(approval);
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey", { exactLen: L1_PQ_SPKI_BYTES });
  const sig = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const selector = kHex(APPROVE_BY_PQ_SIG_SIGNATURE).slice(0, 8);
  const tuple = addrWord(ap.guardian) + ap.intentId.slice(2) + uintWord(decisionByName(ap.decision).id) +
    assertBytes32(pqApprovalAttestation, "pqApprovalAttestation").slice(2) + uintWord(ap.deadline);
  return `0x${selector}${tuple}${encodeDynamicTailArgs(5, [pk, sig])}`;
}

export function encodeApproveBySigWithPqCalldata(approval, pqApprovalAttestation, classicalSig, pqPubKey, pqSig) {
  const ap = normalizeApprovalFields(approval);
  const cSig = normalizeHexBytes(classicalSig, "sig", { maxLen: MAX_SIG_BYTES });
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey", { exactLen: L1_PQ_SPKI_BYTES });
  const sig = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const selector = kHex(APPROVE_BY_SIG_WITH_PQ_SIGNATURE).slice(0, 8);
  const tuple = addrWord(ap.guardian) + ap.intentId.slice(2) + uintWord(decisionByName(ap.decision).id) +
    assertBytes32(pqApprovalAttestation, "pqApprovalAttestation").slice(2) + uintWord(ap.deadline);
  return `0x${selector}${tuple}${encodeDynamicTailArgs(5, [cSig, pk, sig])}`;
}

export function encodeVerifyKeyflowerCalldata(pqPubKey, message, pqSig) {
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey");
  const msgClean = Buffer.isBuffer(message) || message instanceof Uint8Array
    ? Buffer.from(message).toString("hex")
    : normalizeHexBytes(message, "message");
  const sig = normalizeHexBytes(pqSig, "pqSig");
  const selector = kHex(PRECOMPILE_VERIFY_KEYFLOWER_SIGNATURE).slice(0, 8);
  return `0x${selector}${encodeDynamicTailArgs(0, [pk, msgClean, sig])}`;
}

export function encodeKeyflowerDigestCalldata(pqPubKey) {
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey");
  const selector = kHex(PRECOMPILE_KEYFLOWER_DIGEST_SIGNATURE).slice(0, 8);
  return `0x${selector}${encodeDynamicTailArgs(0, [pk])}`;
}

// ---------------------------------------------------------------------------
// agent-side preflight (defense in depth; the chain enforces its own copy)
// ---------------------------------------------------------------------------
//
// A local policy the intent desk checks BEFORE it signs anything, e.g.
//   { tokens: ["0x…"], actions: ["FREEZE_ADDRESS", "FREEZE_PARTIAL"],
//     maxAmount: "1000000", requireReason: true }
// Missing keys mean "no extra local restriction"; an empty list denies all.

export function preflight(fields, policy = {}, { reason } = {}) {
  const it = normalizeIntentFields(fields);
  if (!isPlainObject(policy)) throw new TypeError("policy must be a plain object");
  if (policy.tokens !== undefined) {
    const allowed = new Set(policy.tokens.map((t) => normalizeAddress(t, "policy.tokens[]")));
    if (!allowed.has(it.token)) throw new Error(`token ${it.token} is not in this desk's local allowlist`);
  }
  if (policy.actions !== undefined) {
    const allowed = new Set(policy.actions.map((a) => actionByName(a).name));
    if (!allowed.has(it.action)) throw new Error(`action ${it.action} is not allowed by this desk's local policy`);
  }
  if (policy.maxAmount !== undefined && BigInt(it.amount) > BigInt(normalizeUint(policy.maxAmount, "policy.maxAmount", UINT256_MAX))) {
    throw new Error(`amount ${it.amount} exceeds this desk's local cap ${policy.maxAmount}`);
  }
  if (policy.requireReason && !(typeof reason === "string" && reason.trim().length > 0)) {
    throw new Error("this desk requires a reason on every intent");
  }
  return it;
}
