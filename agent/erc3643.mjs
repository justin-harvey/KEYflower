// KEYflower — ERC-3643 agent intents (dual-signed: ML-DSA-87 + EIP-712).
//
// Thin ERC-3643 profile built on top of `agent/intent-core.mjs`.
//
// An AI agent never holds the ERC-3643 "agent" role itself. The role belongs to
// the on-chain KeyflowerAgentGateway (contracts/src/KeyflowerAgentGateway.sol),
// which only acts on an AgentIntent that is:
//
//   1. signed by a registered operator's EVM key (EIP-712, secp256k1) — or
//      directly verified via the Avalanche L1 ML-DSA-87 precompile — and
//   2. committed to a KEYflower post-quantum intent document through the
//      `pqAttestation` field: keccak256(canonical(intentDoc)), where intentDoc
//      is the full intent plus the agent's reason and evidence digests, signed
//      with the operator's ML-DSA-87 (FIPS 204) identity.
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithm
// (every primitive comes from src/suite.mjs via agent/intent-core.mjs — test/run.mjs §0).

import { isPlainObject } from "../identity.mjs";
import {
  ZERO_ADDRESS,
  ERC1271_MAGIC,
  MAX_SIG_BYTES,
  DEFAULT_DOC_MAX_BYTES,
  MAX_REASON_LEN,
  MAX_EVIDENCE,
  MAX_EVIDENCE_LABEL_LEN,
  UINT64_MAX,
  UINT256_MAX,
  SAFE_MSG_TYPE_STRING,
  SAFE_MSG_TYPEHASH,
  L1_PQ_VERIFIER_ADDRESS,
  L1_PQ_SPKI_BYTES,
  L1_PQ_RAW_PUBKEY_BYTES,
  L1_PQ_SIG_BYTES,
  L1_PQ_SPKI_PREFIX_HEX,
  PRECOMPILE_VERIFY_SIGNATURE,
  PRECOMPILE_VERIFY_KEYFLOWER_SIGNATURE,
  PRECOMPILE_KEYFLOWER_DIGEST_SIGNATURE,
  uintWord,
  addrWord,
  functionSelector,
  normalizeAddress,
  normalizeUint,
  assertBytes32,
  assertSig65,
  normalizeHexBytes,
  evidenceDigest,
  fingerprintToBytes16,
  encodeDynamicTailArgs,
  eip712TypeString,
  eip712TypeHash,
  eip712DomainSeparator,
  eip712StructHash,
  eip712Digest,
  eip712TypedData,
  safeDomainSeparator,
  safeMessageTypedData,
  safeMessageHash,
  packSafeSignatures,
  attestationOf,
  signPqDocument,
  verifyPqDocument,
  matchOnChainEvent,
  identityPqKeyDigest,
  l1PqMessage,
  signL1PqAuth,
  verifyL1PqAuth,
  encodeVerifyKeyflowerCalldata,
  encodeKeyflowerDigestCalldata,
} from "./intent-core.mjs";

// Re-export generic helpers that ERC-3643 callers already import from here.
export {
  ZERO_ADDRESS,
  ERC1271_MAGIC,
  MAX_SIG_BYTES,
  MAX_REASON_LEN,
  MAX_EVIDENCE,
  MAX_EVIDENCE_LABEL_LEN,
  SAFE_MSG_TYPE_STRING,
  SAFE_MSG_TYPEHASH,
  L1_PQ_VERIFIER_ADDRESS,
  L1_PQ_SPKI_BYTES,
  L1_PQ_RAW_PUBKEY_BYTES,
  L1_PQ_SIG_BYTES,
  L1_PQ_SPKI_PREFIX_HEX,
  PRECOMPILE_VERIFY_SIGNATURE,
  PRECOMPILE_VERIFY_KEYFLOWER_SIGNATURE,
  PRECOMPILE_KEYFLOWER_DIGEST_SIGNATURE,
  normalizeAddress,
  evidenceDigest,
  fingerprintToBytes16,
  safeDomainSeparator,
  safeMessageTypedData,
  safeMessageHash,
  packSafeSignatures,
  attestationOf,
  identityPqKeyDigest,
  encodeVerifyKeyflowerCalldata,
  encodeKeyflowerDigestCalldata,
};

export const INTENT_KIND = "keyflower/erc3643-intent/v1";
export const INTENT_PURPOSE = "erc3643-intent";
export const INTENT_MAX_BYTES = DEFAULT_DOC_MAX_BYTES;
export const APPROVAL_KIND = "keyflower/erc3643-approval/v1";
export const APPROVAL_PURPOSE = "erc3643-approval";
export const APPROVAL_MAX_BYTES = DEFAULT_DOC_MAX_BYTES;
export const APPROVAL_BUNDLE_KIND = "keyflower/erc3643-approval-bundle/v1";
export const L1_INTENT_PURPOSE = "erc3643-l1-intent";
export const L1_APPROVAL_PURPOSE = "erc3643-l1-approval";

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

// Must match `enum GuardianDecision` in KeyflowerAgentGateway.sol, in order.
export const GUARDIAN_DECISIONS = Object.freeze([
  Object.freeze({ id: 0, name: "APPROVE" }),
  Object.freeze({ id: 1, name: "VETO" }),
]);
const DECISION_BY_NAME = new Map(GUARDIAN_DECISIONS.map((d) => [d.name, d]));

const INTENT_EIP712_FIELDS = Object.freeze([
  Object.freeze({ name: "token", type: "address" }),
  Object.freeze({ name: "action", type: "uint8" }),
  Object.freeze({ name: "from", type: "address" }),
  Object.freeze({ name: "to", type: "address" }),
  Object.freeze({ name: "amount", type: "uint256" }),
  Object.freeze({ name: "onchainId", type: "address" }),
  Object.freeze({ name: "pqAttestation", type: "bytes32" }),
  Object.freeze({ name: "nonce", type: "uint64" }),
  Object.freeze({ name: "deadline", type: "uint64" }),
]);

const APPROVAL_EIP712_FIELDS = Object.freeze([
  Object.freeze({ name: "guardian", type: "address" }),
  Object.freeze({ name: "intentId", type: "bytes32" }),
  Object.freeze({ name: "decision", type: "uint8" }),
  Object.freeze({ name: "pqApprovalAttestation", type: "bytes32" }),
  Object.freeze({ name: "deadline", type: "uint64" }),
]);

export const INTENT_TYPE_STRING = eip712TypeString("AgentIntent", INTENT_EIP712_FIELDS);
export const APPROVAL_TYPE_STRING = eip712TypeString("GuardianApproval", APPROVAL_EIP712_FIELDS);
export const INTENT_TYPEHASH = eip712TypeHash(INTENT_TYPE_STRING);
export const APPROVAL_TYPEHASH = eip712TypeHash(APPROVAL_TYPE_STRING);

export const SUBMIT_SIGNATURE = "submit((address,uint8,address,address,uint256,address,bytes32,uint64,uint64),bytes)";
export const SUBMIT_PQ_SIGNATURE = "submitPq((address,uint8,address,address,uint256,address,bytes32,uint64,uint64),address,bytes,bytes)";
export const SUBMIT_WITH_PQ_SIGNATURE = "submitWithPq((address,uint8,address,address,uint256,address,bytes32,uint64,uint64),bytes,bytes,bytes)";
export const APPROVE_PQ_SIGNATURE = "approveWithPq(bytes32,bytes32)";
export const VETO_PQ_SIGNATURE = "vetoWithPq(bytes32,bytes32)";
export const APPROVE_BY_SIG_SIGNATURE = "approveBySig((address,bytes32,uint8,bytes32,uint64),bytes)";
export const APPROVE_BY_PQ_SIG_SIGNATURE = "approveByPqSig((address,bytes32,uint8,bytes32,uint64),bytes,bytes)";
export const APPROVE_BY_SIG_WITH_PQ_SIGNATURE = "approveBySigWithPq((address,bytes32,uint8,bytes32,uint64),bytes,bytes,bytes)";

const BODY_KEYS = new Set([
  "v", "kind", "chainId", "gateway", "token", "action", "from", "to", "amount", "onchainId",
  "nonce", "deadline", "operator", "identity", "issuedAt", "reason", "evidence",
]);
const APPROVAL_BODY_KEYS = new Set([
  "v", "kind", "chainId", "gateway", "guardian", "intentId", "decision",
  "deadline", "identity", "issuedAt", "reason", "evidence",
]);

// ---------------------------------------------------------------------------
// ERC-3643 profile validators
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

// ---------------------------------------------------------------------------
// EIP-712 & calldata encoders (delegated to intent-core)
// ---------------------------------------------------------------------------

export function domainSeparator({ chainId, gateway }) {
  return eip712DomainSeparator({
    name: GATEWAY_NAME,
    version: GATEWAY_VERSION,
    chainId: normalizeUint(chainId, "chainId", UINT256_MAX),
    verifyingContract: normalizeAddress(gateway, "gateway"),
  });
}

function intentMessageStruct(it, pqAttestation) {
  return {
    token: it.token,
    action: actionByName(it.action).id,
    from: it.from,
    to: it.to,
    amount: it.amount,
    onchainId: it.onchainId,
    pqAttestation: assertBytes32(pqAttestation, "pqAttestation"),
    nonce: it.nonce,
    deadline: it.deadline,
  };
}

function encodeIntentTupleWords(it, pqAttestation) {
  return addrWord(it.token) + uintWord(actionByName(it.action).id) + addrWord(it.from) + addrWord(it.to) +
    uintWord(it.amount) + addrWord(it.onchainId) + assertBytes32(pqAttestation, "pqAttestation").slice(2) +
    uintWord(it.nonce) + uintWord(it.deadline);
}

export function intentStructHash(intent, pqAttestation) {
  const it = normalizeIntentFields(intent);
  return eip712StructHash("AgentIntent", INTENT_EIP712_FIELDS, intentMessageStruct(it, pqAttestation));
}

// The digest the operator's EVM key signs, and the gateway's intent id.
export function intentDigest(intent, pqAttestation) {
  const it = normalizeIntentFields(intent);
  return eip712Digest(domainSeparator(it), intentStructHash(it, pqAttestation));
}

export function intentTypedData(intent, pqAttestation) {
  const it = normalizeIntentFields(intent);
  return eip712TypedData({
    domain: { name: GATEWAY_NAME, version: GATEWAY_VERSION, chainId: it.chainId, verifyingContract: it.gateway },
    primaryType: "AgentIntent",
    fields: INTENT_EIP712_FIELDS,
    message: intentMessageStruct(it, pqAttestation),
  });
}

export function encodeSubmitCalldata(intent, pqAttestation, ecdsaSig) {
  const it = normalizeIntentFields(intent);
  const sigBytes = assertSig65(ecdsaSig, "ecdsaSig").slice(2);
  const selector = functionSelector(SUBMIT_SIGNATURE);
  const tuple = encodeIntentTupleWords(it, pqAttestation);
  return `0x${selector}${tuple}${encodeDynamicTailArgs(9, [sigBytes])}`;
}

function approvalMessageStruct(ap, pqApprovalAttestation) {
  return {
    guardian: ap.guardian,
    intentId: ap.intentId,
    decision: decisionByName(ap.decision).id,
    pqApprovalAttestation: assertBytes32(pqApprovalAttestation, "pqApprovalAttestation"),
    deadline: ap.deadline,
  };
}

function encodeApprovalTupleWords(ap, pqApprovalAttestation) {
  return addrWord(ap.guardian) + ap.intentId.slice(2) + uintWord(decisionByName(ap.decision).id) +
    assertBytes32(pqApprovalAttestation, "pqApprovalAttestation").slice(2) + uintWord(ap.deadline);
}

export function approvalStructHash(approval, pqApprovalAttestation) {
  const ap = normalizeApprovalFields(approval);
  return eip712StructHash("GuardianApproval", APPROVAL_EIP712_FIELDS, approvalMessageStruct(ap, pqApprovalAttestation));
}

export function approvalDigest(approval, pqApprovalAttestation) {
  const ap = normalizeApprovalFields(approval);
  return eip712Digest(domainSeparator(ap), approvalStructHash(ap, pqApprovalAttestation));
}

export function approvalTypedData(approval, pqApprovalAttestation) {
  const ap = normalizeApprovalFields(approval);
  return eip712TypedData({
    domain: { name: GATEWAY_NAME, version: GATEWAY_VERSION, chainId: ap.chainId, verifyingContract: ap.gateway },
    primaryType: "GuardianApproval",
    fields: APPROVAL_EIP712_FIELDS,
    message: approvalMessageStruct(ap, pqApprovalAttestation),
  });
}

export function encodeApprovePqCalldata(intentId, pqApprovalAttestation) {
  const id = assertBytes32(typeof intentId === "string" ? intentId.toLowerCase() : intentId, "intentId");
  const att = assertBytes32(pqApprovalAttestation, "pqApprovalAttestation");
  return `0x${functionSelector(APPROVE_PQ_SIGNATURE)}${id.slice(2)}${att.slice(2)}`;
}

export function encodeVetoPqCalldata(intentId, pqVetoAttestation) {
  const id = assertBytes32(typeof intentId === "string" ? intentId.toLowerCase() : intentId, "intentId");
  const att = assertBytes32(pqVetoAttestation, "pqVetoAttestation");
  return `0x${functionSelector(VETO_PQ_SIGNATURE)}${id.slice(2)}${att.slice(2)}`;
}

export function encodeApproveBySigCalldata(approval, pqApprovalAttestation, sig) {
  const ap = normalizeApprovalFields(approval);
  const sigBytes = normalizeHexBytes(sig, "sig", { maxLen: MAX_SIG_BYTES });
  const selector = functionSelector(APPROVE_BY_SIG_SIGNATURE);
  const tuple = encodeApprovalTupleWords(ap, pqApprovalAttestation);
  return `0x${selector}${tuple}${encodeDynamicTailArgs(5, [sigBytes])}`;
}

// ---------------------------------------------------------------------------
// ML-DSA-87 intent & guardian approval documents
// ---------------------------------------------------------------------------

export function signAgentIntent(flower, fields, { reason, evidence, now = Date.now(), l1Auth = false } = {}) {
  const it = normalizeIntentFields(fields);
  const signed = signPqDocument(flower, {
    kind: INTENT_KIND,
    purpose: INTENT_PURPOSE,
    fields: it,
    reason,
    evidence,
    now,
    maxBytes: INTENT_MAX_BYTES,
    label: "agent intent",
  });
  const pqAttestation = signed.attestation;
  const digest = intentDigest(it, pqAttestation);
  const out = {
    doc: signed.doc,
    pqAttestation,
    digest,
    typedData: intentTypedData(it, pqAttestation),
    fingerprint: signed.fingerprint,
  };
  if (l1Auth) out.l1Auth = signL1IntentAuth(flower, { intentId: digest, operator: it.operator });
  return out;
}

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
  const v = verifyPqDocument(input, {
    kind: INTENT_KIND,
    purpose: INTENT_PURPOSE,
    bodyKeys: BODY_KEYS,
    normalizeFields: normalizeIntentFields,
    label: "agent intent",
    maxBytes: INTENT_MAX_BYTES,
    expectFingerprint,
    expectIdentity,
    isRevoked,
    requireUnexpired,
    deadlineField: "deadline",
    now,
  });
  const it = v.fields;
  if (expectChainId != null && normalizeUint(expectChainId, "expectChainId", UINT256_MAX) !== it.chainId) {
    throw new Error(`agent intent is for chain ${it.chainId}, expected ${expectChainId}`);
  }
  if (expectGateway != null && normalizeAddress(expectGateway, "expectGateway") !== it.gateway) {
    throw new Error(`agent intent is for gateway ${it.gateway}, expected ${expectGateway}`);
  }
  if (expectOperator != null && normalizeAddress(expectOperator, "expectOperator") !== it.operator) {
    throw new Error(`agent intent names operator ${it.operator}, expected ${expectOperator}`);
  }
  return {
    valid: true,
    suite: v.suite,
    intent: it,
    action: actionByName(it.action),
    fingerprint: v.fingerprint,
    identity: v.identity,
    issuedAt: v.issuedAt,
    reason: v.reason,
    evidence: v.evidence,
    pqAttestation: v.attestation,
    digest: intentDigest(it, v.attestation),
  };
}

export function matchExecutedEvent(verified, event) {
  if (!verified || verified.valid !== true) throw new Error("pass the result of verifyAgentIntent");
  const it = verified.intent;
  return matchOnChainEvent(
    event,
    [
      ["pqAttestation", verified.pqAttestation],
      ["intentId", verified.digest],
      ["operator", it.operator],
      ["pqFingerprint", fingerprintToBytes16(verified.fingerprint)],
      ["token", it.token],
      ["action", String(actionByName(it.action).id)],
    ],
    {
      optionalChecks: [
        ["from", it.from],
        ["to", it.to],
        ["amount", it.amount],
        ["onchainId", it.onchainId],
      ],
      label: "signed intent",
    },
  );
}

export function signGuardianApproval(flower, fields, { reason, evidence, now = Date.now(), l1Auth = false } = {}) {
  const ap = normalizeApprovalFields(fields);
  const signed = signPqDocument(flower, {
    kind: APPROVAL_KIND,
    purpose: APPROVAL_PURPOSE,
    fields: ap,
    reason,
    evidence,
    now,
    maxBytes: APPROVAL_MAX_BYTES,
    label: "guardian approval",
  });
  const pqApprovalAttestation = signed.attestation;
  const digest = approvalDigest(ap, pqApprovalAttestation);
  const directCalldata = ap.decision === "VETO"
    ? encodeVetoPqCalldata(ap.intentId, pqApprovalAttestation)
    : encodeApprovePqCalldata(ap.intentId, pqApprovalAttestation);
  const out = {
    doc: signed.doc,
    pqApprovalAttestation,
    digest,
    typedData: approvalTypedData(ap, pqApprovalAttestation),
    safeMessageTypedData: safeMessageTypedData({ chainId: ap.chainId, safe: ap.guardian, digest }),
    safeMessageHash: safeMessageHash({ chainId: ap.chainId, safe: ap.guardian, digest }),
    directCalldata,
    fingerprint: signed.fingerprint,
  };
  if (l1Auth) out.l1Auth = signL1ApprovalAuth(flower, { approvalDigest: digest, guardian: ap.guardian });
  return out;
}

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
  const v = verifyPqDocument(input, {
    kind: APPROVAL_KIND,
    purpose: APPROVAL_PURPOSE,
    bodyKeys: APPROVAL_BODY_KEYS,
    normalizeFields: normalizeApprovalFields,
    label: "guardian approval",
    maxBytes: APPROVAL_MAX_BYTES,
    expectFingerprint,
    expectIdentity,
    isRevoked,
    requireUnexpired,
    deadlineField: "deadline",
    now,
  });
  const ap = v.fields;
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
  return {
    valid: true,
    suite: v.suite,
    approval: ap,
    decision: decisionByName(ap.decision),
    fingerprint: v.fingerprint,
    identity: v.identity,
    issuedAt: v.issuedAt,
    reason: v.reason,
    evidence: v.evidence,
    pqApprovalAttestation: v.attestation,
    digest: approvalDigest(ap, v.attestation),
  };
}

export function matchApprovalEvent(verified, event) {
  if (!verified || verified.valid !== true || !verified.approval) throw new Error("pass the result of verifyGuardianApproval");
  if (!isPlainObject(event)) throw new TypeError("event must be a plain object of decoded arguments");
  const ap = verified.approval;
  const isVeto = ap.decision === "VETO";
  if (isVeto && Object.hasOwn(event, "approvals")) {
    throw new Error("cannot match a VETO document against an IntentApproved event");
  }
  if (!isVeto && Object.hasOwn(event, "pqVetoAttestation") && !Object.hasOwn(event, "pqApprovalAttestation")) {
    throw new Error("cannot match an APPROVE document against an IntentVetoed event");
  }
  const attField = isVeto ? "pqVetoAttestation" : "pqApprovalAttestation";
  return matchOnChainEvent(
    event,
    [
      [attField, verified.pqApprovalAttestation],
      ["intentId", ap.intentId],
      ["guardian", ap.guardian],
      ["pqFingerprint", fingerprintToBytes16(verified.fingerprint)],
    ],
    { label: "signed guardian approval" },
  );
}

// ---------------------------------------------------------------------------
// Avalanche L1 on-chain ML-DSA-87 precompile auth & calldata
// ---------------------------------------------------------------------------

export function l1IntentPqMessage({ intentId, operator, pqFingerprint, suiteId }) {
  return l1PqMessage({
    purpose: L1_INTENT_PURPOSE,
    digest: intentId,
    actor: operator,
    pqFingerprint,
    suiteId,
    digestField: "intentId",
    actorField: "operator",
  });
}

export function l1ApprovalPqMessage({ approvalDigest: apDigest, guardian, pqFingerprint, suiteId }) {
  return l1PqMessage({
    purpose: L1_APPROVAL_PURPOSE,
    digest: apDigest,
    actor: guardian,
    pqFingerprint,
    suiteId,
    digestField: "approvalDigest",
    actorField: "guardian",
  });
}

export function signL1IntentAuth(flower, { intentId, operator }) {
  return signL1PqAuth(flower, {
    purpose: L1_INTENT_PURPOSE,
    digest: intentId,
    actor: operator,
    digestField: "intentId",
    actorField: "operator",
  });
}

export function verifyL1IntentAuth({
  intentId,
  operator,
  pqPubKey,
  pqSig,
  expectFingerprint = null,
  expectKeyTail = null,
  isRevoked = null,
  suiteId,
}) {
  return verifyL1PqAuth({
    purpose: L1_INTENT_PURPOSE,
    digest: intentId,
    actor: operator,
    pqPubKey,
    pqSig,
    expectFingerprint,
    expectKeyTail,
    isRevoked,
    suiteId,
    label: "L1 on-chain PQ intent",
    digestField: "intentId",
    actorField: "operator",
  });
}

export function signL1ApprovalAuth(flower, { approvalDigest: apDigest, guardian }) {
  return signL1PqAuth(flower, {
    purpose: L1_APPROVAL_PURPOSE,
    digest: apDigest,
    actor: guardian,
    digestField: "approvalDigest",
    actorField: "guardian",
  });
}

export function verifyL1ApprovalAuth({
  approvalDigest: apDigest,
  guardian,
  pqPubKey,
  pqSig,
  expectFingerprint = null,
  expectKeyTail = null,
  isRevoked = null,
  suiteId,
}) {
  return verifyL1PqAuth({
    purpose: L1_APPROVAL_PURPOSE,
    digest: apDigest,
    actor: guardian,
    pqPubKey,
    pqSig,
    expectFingerprint,
    expectKeyTail,
    isRevoked,
    suiteId,
    label: "L1 on-chain PQ approval",
    digestField: "approvalDigest",
    actorField: "guardian",
  });
}

export function encodeSubmitPqCalldata(intent, pqAttestation, operator, pqPubKey, pqSig) {
  const it = normalizeIntentFields(intent);
  const op = normalizeAddress(operator, "operator");
  if (op === ZERO_ADDRESS) throw new Error("operator must be non-zero");
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey", { exactLen: L1_PQ_SPKI_BYTES });
  const sig = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const selector = functionSelector(SUBMIT_PQ_SIGNATURE);
  const tuple = encodeIntentTupleWords(it, pqAttestation) + addrWord(op);
  return `0x${selector}${tuple}${encodeDynamicTailArgs(10, [pk, sig])}`;
}

export function encodeSubmitWithPqCalldata(intent, pqAttestation, ecdsaSig, pqPubKey, pqSig) {
  const it = normalizeIntentFields(intent);
  const cSig = assertSig65(ecdsaSig, "ecdsaSig").slice(2);
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey", { exactLen: L1_PQ_SPKI_BYTES });
  const sig = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const selector = functionSelector(SUBMIT_WITH_PQ_SIGNATURE);
  const tuple = encodeIntentTupleWords(it, pqAttestation);
  return `0x${selector}${tuple}${encodeDynamicTailArgs(9, [cSig, pk, sig])}`;
}

export function encodeApproveByPqSigCalldata(approval, pqApprovalAttestation, pqPubKey, pqSig) {
  const ap = normalizeApprovalFields(approval);
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey", { exactLen: L1_PQ_SPKI_BYTES });
  const sig = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const selector = functionSelector(APPROVE_BY_PQ_SIG_SIGNATURE);
  const tuple = encodeApprovalTupleWords(ap, pqApprovalAttestation);
  return `0x${selector}${tuple}${encodeDynamicTailArgs(5, [pk, sig])}`;
}

export function encodeApproveBySigWithPqCalldata(approval, pqApprovalAttestation, classicalSig, pqPubKey, pqSig) {
  const ap = normalizeApprovalFields(approval);
  const cSig = normalizeHexBytes(classicalSig, "sig", { maxLen: MAX_SIG_BYTES });
  const pk = normalizeHexBytes(pqPubKey, "pqPubKey", { exactLen: L1_PQ_SPKI_BYTES });
  const sig = normalizeHexBytes(pqSig, "pqSig", { exactLen: L1_PQ_SIG_BYTES });
  const selector = functionSelector(APPROVE_BY_SIG_WITH_PQ_SIGNATURE);
  const tuple = encodeApprovalTupleWords(ap, pqApprovalAttestation);
  return `0x${selector}${tuple}${encodeDynamicTailArgs(5, [cSig, pk, sig])}`;
}

// ---------------------------------------------------------------------------
// agent-side preflight (defense in depth; the chain enforces its own copy)
// ---------------------------------------------------------------------------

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
