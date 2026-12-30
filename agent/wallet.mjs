// KEYflower — Agent Wallet spend intents + local spend policy (Agent Wallet M1).
//
// Thin profile on top of `agent/intent-core.mjs`. An AI agent asks to spend
// from an ERC-4337 / ERC-7579 smart account its owner controls. Every request
// is a `keyflower/agent-spend/v1` document:
//
//   1. signed by the agent's ML-DSA-87 (FIPS 204) identity under the 19th
//      signature domain `keyflower/v2/agent-spend\n` (CRYPTO-INVENTORY.md §3.1);
//   2. committed on-chain through `pqAttestation` = keccak256(canonical(doc))
//      inside the EIP-712 `SpendIntent` struct that the agent's EVM session key
//      signs for `KeyflowerSpendModule` (Agent Wallet M2);
//   3. checked first by a local, owner-authored spend policy (`evaluateSpend`):
//      per-asset per-tx and per-window caps, payee allowlist, call allowlist
//      (target + selector), session expiry, intent TTL and a mandatory reason.
//      The module re-enforces the same rules on-chain; this is defense in depth.
//
// Actions (must match `enum SpendAction` in KeyflowerSpendModule.sol, in order):
//   PAY      — send native coin (AVAX on Fuji) to a payee
//   TRANSFER — ERC-20 `transfer(to, amount)` of an allowlisted token
//   CALL     — allowlisted contract + function selector, bound by calldata hash,
//              optionally carrying native value
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithm
// (every primitive comes from src/suite.mjs — test/run.mjs §0).

import { isPlainObject } from "../identity.mjs";
import { canonical, keccak256 } from "../src/suite.mjs";
import {
  ZERO_ADDRESS,
  ZERO_BYTES32,
  DEFAULT_DOC_MAX_BYTES,
  UINT64_MAX,
  UINT256_MAX,
  uintWord,
  addrWord,
  hexOf,
  functionSelector,
  normalizeAddress,
  normalizeUint,
  assertBytes32,
  assertSig65,
  normalizeHexBytes,
  encodeDynamicTailArgs,
  eip712TypeString,
  eip712TypeHash,
  encodeEip712Word,
  eip712DomainSeparator,
  eip712StructHash,
  eip712Digest,
  eip712TypedData,
  signPqDocument,
  verifyPqDocument,
} from "./intent-core.mjs";

export const SPEND_KIND = "keyflower/agent-spend/v1";
export const SPEND_PURPOSE = "agent-spend";
export const SPEND_MAX_BYTES = DEFAULT_DOC_MAX_BYTES;
export const POLICY_KIND = "keyflower/agent-spend-policy/v1";
// Agent Wallet M4: the owner's decision on a proposal, its own (20th) ML-DSA-87
// domain `keyflower/v2/agent-spend-approval\n`. Deliberately NOT the ERC-3643
// guardian-approval domain: different fields (module + account, not gateway +
// guardian) and different consequences, so a signature for one can never be
// presented as the other.
export const APPROVAL_KIND = "keyflower/agent-spend-approval/v1";
export const APPROVAL_PURPOSE = "agent-spend-approval";
export const APPROVAL_MAX_BYTES = DEFAULT_DOC_MAX_BYTES;
export const SPEND_DECISIONS = Object.freeze(["APPROVE", "DENY"]);

export const MODULE_NAME = "KEYflower Spend Module";
export const MODULE_VERSION = "1";

export const NATIVE_ASSET = ZERO_ADDRESS;
export const ZERO_SELECTOR = "0x00000000";
export const MAX_CALL_DATA_BYTES = 8 * 1024;
export const DEFAULT_MAX_INTENT_TTL_SECONDS = 3600;
export const MAX_INTENT_TTL_SECONDS = 7 * 24 * 3600;
export const MIN_WINDOW_SECONDS = 60;
export const MAX_WINDOW_SECONDS = 366 * 24 * 3600;
export const MAX_POLICY_ASSETS = 16;
export const MAX_POLICY_PAYEES = 256;
export const MAX_POLICY_CALLS = 64;
export const MAX_LEDGER_ENTRIES = 10_000;

export const ERC20_TRANSFER_SIGNATURE = "transfer(address,uint256)";
export const ERC7579_EXECUTE_SIGNATURE = "execute(bytes32,bytes)";
// ERC-7579 ModeCode: callType SINGLE (0x00) + execType DEFAULT (0x00), rest zero.
export const ERC7579_MODE_SINGLE_DEFAULT = ZERO_BYTES32;

// Selectors that grant a third party standing spending power over the
// account's assets. An agent may never call these in v1, on any target: they
// would let a spender drain funds outside every per-tx / per-window budget.
export const FORBIDDEN_CALL_SELECTORS = Object.freeze(new Map([
  [`0x${functionSelector("approve(address,uint256)")}`, "approve(address,uint256)"],
  [`0x${functionSelector("increaseAllowance(address,uint256)")}`, "increaseAllowance(address,uint256)"],
  [`0x${functionSelector("setApprovalForAll(address,bool)")}`, "setApprovalForAll(address,bool)"],
  [`0x${functionSelector("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)")}`, "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"],
  [`0x${functionSelector("transferFrom(address,address,uint256)")}`, "transferFrom(address,address,uint256)"],
]));

export const SPEND_ACTIONS = Object.freeze([
  Object.freeze({ id: 0, name: "PAY", tool: "wallet_pay", call: "account.execute(to, amount, 0x)" }),
  Object.freeze({ id: 1, name: "TRANSFER", tool: "wallet_transfer", call: "account.execute(asset, 0, transfer(to, amount))" }),
  Object.freeze({ id: 2, name: "CALL", tool: "wallet_call", call: "account.execute(to, amount, data)" }),
]);
const ACTION_BY_NAME = new Map(SPEND_ACTIONS.map((a) => [a.name, a]));

const SPEND_EIP712_FIELDS = Object.freeze([
  Object.freeze({ name: "account", type: "address" }),
  Object.freeze({ name: "agent", type: "address" }),
  Object.freeze({ name: "action", type: "uint8" }),
  Object.freeze({ name: "asset", type: "address" }),
  Object.freeze({ name: "to", type: "address" }),
  Object.freeze({ name: "amount", type: "uint256" }),
  Object.freeze({ name: "selector", type: "bytes4" }),
  Object.freeze({ name: "dataHash", type: "bytes32" }),
  Object.freeze({ name: "pqAttestation", type: "bytes32" }),
  Object.freeze({ name: "nonce", type: "uint64" }),
  Object.freeze({ name: "deadline", type: "uint64" }),
]);

export const SPEND_TYPE_STRING = eip712TypeString("SpendIntent", SPEND_EIP712_FIELDS);
export const SPEND_TYPEHASH = eip712TypeHash(SPEND_TYPE_STRING);

const BODY_KEYS = new Set([
  "v", "kind", "chainId", "module", "account", "agent", "action", "asset", "to", "amount",
  "selector", "data", "dataHash", "nonce", "deadline", "identity", "issuedAt", "reason", "evidence",
]);
const FIELD_KEYS = new Set([
  "chainId", "module", "account", "agent", "action", "asset", "to", "amount",
  "selector", "data", "dataHash", "nonce", "deadline",
]);
const POLICY_KEYS = new Set([
  "kind", "chainId", "module", "account", "agent", "expiresAt", "maxIntentTtlSeconds", "gasAllowance", "assets", "payees", "calls",
]);
const UINT128_MAX = (1n << 128n) - 1n;
const POLICY_ASSET_KEYS = new Set(["asset", "label", "perTx", "perWindow", "windowSeconds"]);
const POLICY_CALL_KEYS = new Set(["target", "selector", "maxValue", "label"]);
const LABEL_RE = /^[\x20-\x7e]{1,64}$/;

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

const bytesKeccak = (cleanHex) => hexOf(keccak256(Buffer.from(cleanHex, "hex")));

function normalizeAsset(asset, field) {
  if (asset === undefined || asset === null || asset === "native") return NATIVE_ASSET;
  return normalizeAddress(asset, field);
}

function normalizeSelector(sel, field) {
  return `0x${normalizeHexBytes(sel, field, { exactLen: 4 })}`;
}

function rejectUnknownKeys(obj, allowed, label) {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) throw new Error(`${label} has unknown field "${k}"`);
  }
}

const nowSeconds = (now) => BigInt(Math.floor((now instanceof Date ? now.getTime() : now) / 1000));

export function spendActionByName(name) {
  const a = typeof name === "string"
    ? ACTION_BY_NAME.get(name.toUpperCase())
    : (Number.isInteger(name) ? SPEND_ACTIONS[name] : undefined);
  if (!a) throw new Error(`unknown spend action "${name}" (allowed: ${SPEND_ACTIONS.map((x) => x.name).join(", ")})`);
  return a;
}

// ---------------------------------------------------------------------------
// spend intent fields
// ---------------------------------------------------------------------------

// Normalize and shape-check a spend intent. The module runs the identical
// check, so a malformed intent fails here before anything is signed.
//
//   PAY      asset = native, to = payee, amount > 0, no calldata
//   TRANSFER asset = ERC-20 token, to = payee, amount > 0, no calldata
//   CALL     asset = native (value), to = target, amount >= 0 (value),
//            data = calldata (>= 4 bytes); selector + dataHash are derived
export function normalizeSpendFields(fields) {
  if (!isPlainObject(fields)) throw new TypeError("spend intent fields must be a plain object");
  rejectUnknownKeys(fields, FIELD_KEYS, "spend intent fields");
  const action = spendActionByName(fields.action);
  const out = {
    chainId: normalizeUint(fields.chainId, "chainId", UINT256_MAX),
    module: normalizeAddress(fields.module, "module"),
    account: normalizeAddress(fields.account, "account"),
    agent: normalizeAddress(fields.agent, "agent"),
    action: action.name,
    asset: normalizeAsset(fields.asset, "asset"),
    to: normalizeAddress(fields.to, "to"),
    amount: normalizeUint(fields.amount ?? "0", "amount", UINT256_MAX),
    selector: ZERO_SELECTOR,
    data: "0x",
    dataHash: ZERO_BYTES32,
    nonce: normalizeUint(fields.nonce, "nonce", UINT64_MAX),
    deadline: normalizeUint(fields.deadline, "deadline", UINT64_MAX),
  };
  if (out.chainId === "0") throw new Error("chainId must be non-zero");
  for (const k of ["module", "account", "agent", "to"]) {
    if (out[k] === ZERO_ADDRESS) throw new Error(`${k} must be a non-zero address`);
  }
  if (out.deadline === "0") throw new Error("deadline must be non-zero");
  if (out.account === out.module) throw new Error("account and module must differ");
  if (out.agent === out.account || out.agent === out.module) {
    throw new Error("agent session key must differ from the account and the module");
  }
  if (out.to === out.account || out.to === out.module) {
    throw new Error(`${action.name} may not target the smart account or the spend module itself`);
  }

  const data = fields.data === undefined ? "0x" : `0x${normalizeHexBytes(fields.data, "data", { maxLen: MAX_CALL_DATA_BYTES })}`;

  if (action.name === "PAY" || action.name === "TRANSFER") {
    if (action.name === "PAY" && out.asset !== NATIVE_ASSET) throw new Error("PAY sends the native coin (asset must be native / zero)");
    if (action.name === "TRANSFER" && out.asset === NATIVE_ASSET) throw new Error("TRANSFER requires a non-zero ERC-20 asset (use PAY for native coin)");
    if (out.amount === "0") throw new Error(`${action.name} requires a non-zero amount`);
    if (data !== "0x") throw new Error(`${action.name} does not take calldata`);
    if (fields.selector !== undefined && normalizeSelector(fields.selector, "selector") !== ZERO_SELECTOR) {
      throw new Error(`${action.name} does not take a selector (must be zero)`);
    }
    if (fields.dataHash !== undefined && assertBytes32(String(fields.dataHash).toLowerCase(), "dataHash", { allowZero: true }) !== ZERO_BYTES32) {
      throw new Error(`${action.name} does not take a dataHash (must be zero)`);
    }
    if (action.name === "TRANSFER" && out.to === out.asset) throw new Error("TRANSFER may not send a token to its own contract");
    return out;
  }

  // CALL
  if (out.asset !== NATIVE_ASSET) throw new Error("CALL carries only native value (asset must be native / zero)");
  if (data.length < 2 + 8) throw new Error("CALL requires calldata of at least 4 bytes (a function selector)");
  out.data = data;
  out.selector = data.slice(0, 10);
  out.dataHash = bytesKeccak(data.slice(2));
  if (fields.selector !== undefined && normalizeSelector(fields.selector, "selector") !== out.selector) {
    throw new Error("selector does not match the first 4 bytes of data");
  }
  if (fields.dataHash !== undefined && String(fields.dataHash).toLowerCase() !== out.dataHash) {
    throw new Error("dataHash does not match keccak256(data)");
  }
  if (FORBIDDEN_CALL_SELECTORS.has(out.selector)) {
    throw new Error(`CALL may never grant spending power (${FORBIDDEN_CALL_SELECTORS.get(out.selector)} is forbidden for agents)`);
  }
  return out;
}

// What a spend intent charges against the per-asset budgets.
export function chargeOf(fields) {
  const it = normalizeSpendFields(fields);
  return { asset: it.asset, amount: it.amount };
}

// The single call the smart account performs if the intent executes.
export function executionCall(fields) {
  const it = normalizeSpendFields(fields);
  if (it.action === "PAY") return { target: it.to, value: it.amount, data: "0x" };
  if (it.action === "TRANSFER") {
    return {
      target: it.asset,
      value: "0",
      data: `0x${functionSelector(ERC20_TRANSFER_SIGNATURE)}${addrWord(it.to)}${uintWord(it.amount)}`,
    };
  }
  return { target: it.to, value: it.amount, data: it.data };
}

// ERC-7579 single-execution encoding: abi.encodePacked(target, uint256 value, callData).
export function erc7579SingleExecution(call) {
  if (!isPlainObject(call)) throw new TypeError("call must be { target, value, data }");
  const target = normalizeAddress(call.target, "call.target");
  const value = normalizeUint(call.value ?? "0", "call.value", UINT256_MAX);
  const data = call.data === undefined ? "" : normalizeHexBytes(call.data, "call.data", { maxLen: MAX_CALL_DATA_BYTES + 68 });
  return `0x${target.slice(2)}${uintWord(value)}${data}`;
}

// ERC-7579 `execute(bytes32 mode, bytes executionCalldata)` with the single/default mode.
export function encodeErc7579ExecuteCalldata(call) {
  const exec = erc7579SingleExecution(call).slice(2);
  return `0x${functionSelector(ERC7579_EXECUTE_SIGNATURE)}${ERC7579_MODE_SINGLE_DEFAULT.slice(2)}${encodeDynamicTailArgs(1, [exec])}`;
}

// ---------------------------------------------------------------------------
// EIP-712 (SpendIntent under the KEYflower Spend Module domain)
// ---------------------------------------------------------------------------

export function spendDomainSeparator({ chainId, module }) {
  const cid = normalizeUint(chainId, "chainId", UINT256_MAX);
  if (cid === "0") throw new Error("chainId must be non-zero");
  return eip712DomainSeparator({
    name: MODULE_NAME,
    version: MODULE_VERSION,
    chainId: cid,
    verifyingContract: normalizeAddress(module, "module"),
  });
}

function spendMessageStruct(it, pqAttestation) {
  return {
    account: it.account,
    agent: it.agent,
    action: spendActionByName(it.action).id,
    asset: it.asset,
    to: it.to,
    amount: it.amount,
    selector: it.selector,
    dataHash: it.dataHash,
    pqAttestation: assertBytes32(pqAttestation, "pqAttestation"),
    nonce: it.nonce,
    deadline: it.deadline,
  };
}

export function spendStructHash(fields, pqAttestation) {
  const it = normalizeSpendFields(fields);
  return eip712StructHash("SpendIntent", SPEND_EIP712_FIELDS, spendMessageStruct(it, pqAttestation));
}

// The digest the agent's EVM session key signs; also the module's intent id.
export function spendDigest(fields, pqAttestation) {
  const it = normalizeSpendFields(fields);
  return eip712Digest(spendDomainSeparator(it), spendStructHash(it, pqAttestation));
}

export function spendTypedData(fields, pqAttestation) {
  const it = normalizeSpendFields(fields);
  return eip712TypedData({
    domain: { name: MODULE_NAME, version: MODULE_VERSION, chainId: it.chainId, verifyingContract: it.module },
    primaryType: "SpendIntent",
    fields: SPEND_EIP712_FIELDS,
    message: spendMessageStruct(it, pqAttestation),
  });
}

// ---------------------------------------------------------------------------
// KeyflowerSpendModule wire surface (Agent Wallet M2)
// ---------------------------------------------------------------------------
//
// ERC-4337 path: the UserOp callData routes the account back into the module
//   account.execute(0, abi.encodePacked(module, 0, executeUserOpSpend(intent, data)))
// and the agent session key signs EIP-712 SpendUserOperation(intentId, userOpHash),
// which binds the gas fields (a bundler cannot inflate fees against the account).
// Relayer path: anyone submits executeSpend(intent, data, sig) with the agent's
// signature over spendDigest. Owner approvals: EIP-712 SpendApproval(account,
// intentId), checked through the account's ERC-1271.

export const SPEND_USEROP_TYPE_STRING = "SpendUserOperation(bytes32 intentId,bytes32 userOpHash)";
export const SPEND_USEROP_TYPEHASH = eip712TypeHash(SPEND_USEROP_TYPE_STRING);
export const SPEND_APPROVAL_TYPE_STRING = "SpendApproval(address account,bytes32 intentId)";
export const SPEND_APPROVAL_TYPEHASH = eip712TypeHash(SPEND_APPROVAL_TYPE_STRING);
export const SPEND_DECISION_TYPE_STRING = "SpendDecision(address account,bytes32 intentId,bool approve,bytes32 pqApprovalAttestation)";
export const SPEND_DECISION_TYPEHASH = eip712TypeHash(SPEND_DECISION_TYPE_STRING);
export const DECIDE_WITH_PQ_SIGNATURE = "decideProposalWithPq(bytes32,bool,bytes32)";
export const DECIDE_BY_SIG_SIGNATURE = "decideProposalBySig(address,bytes32,bool,bytes32,bytes)";
export const EXECUTE_APPROVED_SIGNATURE = "executeApproved(address,bytes32,bytes)";
// F4: the account's scoped decision co-signer (deny always; approve within its allowance).
export const SPEND_COSIGNER_DECISION_TYPE_STRING = "SpendCoSignerDecision(address account,bytes32 intentId,bool approve,bytes32 pqApprovalAttestation,uint64 coSignerSerial)";
export const SPEND_COSIGNER_DECISION_TYPEHASH = eip712TypeHash(SPEND_COSIGNER_DECISION_TYPE_STRING);
export const DECIDE_BY_COSIGNER_SIGNATURE = "decideProposalByCoSigner(address,bytes32,bool,bytes32,bytes)";

const SPEND_TUPLE = "(address,address,uint8,address,address,uint256,bytes4,bytes32,bytes32,uint64,uint64)";
export const EXECUTE_USEROP_SPEND_SIGNATURE = `executeUserOpSpend(${SPEND_TUPLE},bytes)`;
export const EXECUTE_SPEND_SIGNATURE = `executeSpend(${SPEND_TUPLE},bytes,bytes)`;

// On-chain verdict bits: bit i = SPEND_VIOLATIONS[i] (KeyflowerSpendModule V_* constants).
// `onChain: false` codes are enforced elsewhere: chain + module by the EIP-712
// domain, account + agent by msg.sender and the signature, the reason by the
// relayer through the PQ document that pqAttestation commits to.
export const SPEND_VIOLATIONS = Object.freeze([
  ["CHAINID_MISMATCH", false, false], ["MODULE_MISMATCH", false, false],
  ["ACCOUNT_MISMATCH", false, false], ["AGENT_MISMATCH", false, false],
  ["SESSION_EXPIRED", false, true], ["DEADLINE_PASSED", false, true],
  ["DEADLINE_TOO_FAR", false, true], ["DEADLINE_AFTER_SESSION", false, true],
  ["REASON_REQUIRED", false, false], ["NONCE_MISMATCH", false, true],
  ["CALL_NOT_ALLOWED", false, true], ["CALL_VALUE_OVER_MAX", true, true],
  ["PAYEE_NOT_ALLOWED", true, true], ["ASSET_NOT_ALLOWED", false, true],
  ["OVER_PER_TX", true, true], ["OVER_WINDOW", true, true],
  ["NO_SESSION", false, true], ["SESSION_SUSPENDED", false, true],
  ["PQ_REVOKED", false, true], ["ACCOUNT_PAUSED", false, true],
  ["PQ_ATTESTATION_MISSING", false, true], ["OVER_ACCOUNT_WINDOW", true, true],
].map(([code, approvable, onChain], bit) => Object.freeze({ bit, code, approvable, onChain })));
const VIOLATION_BY_CODE = new Map(SPEND_VIOLATIONS.map((v) => [v.code, v]));
export const APPROVABLE_VIOLATION_MASK = SPEND_VIOLATIONS
  .filter((v) => v.approvable).reduce((m, v) => m | (1n << BigInt(v.bit)), 0n);

// Bitmask of a verdict's (or a code list's) violations, as the module reports them.
export function violationMask(verdictOrCodes, { onChainOnly = false } = {}) {
  const codes = Array.isArray(verdictOrCodes) ? verdictOrCodes : verdictOrCodes?.violations?.map((v) => v.code);
  if (!Array.isArray(codes)) throw new TypeError("violationMask takes a verdict or an array of codes");
  let m = 0n;
  for (const c of codes) {
    const v = VIOLATION_BY_CODE.get(c);
    if (!v) throw new Error(`unknown spend violation code "${c}"`);
    if (!onChainOnly || v.onChain) m |= 1n << BigInt(v.bit);
  }
  return m;
}

export function violationsFromMask(mask) {
  const m = BigInt(mask);
  if (m < 0n || m >> BigInt(SPEND_VIOLATIONS.length) !== 0n) throw new RangeError(`unknown bits in violation mask ${m}`);
  return SPEND_VIOLATIONS.filter((v) => (m >> BigInt(v.bit)) & 1n).map((v) => v.code);
}

// The ABI words of the SpendIntent tuple (all static: encoded inline).
function spendTupleWords(it, pqAttestation) {
  const msg = spendMessageStruct(it, pqAttestation);
  return SPEND_EIP712_FIELDS.map((f) => encodeEip712Word(f.type, msg[f.name], `SpendIntent.${f.name}`)).join("");
}

// module.executeUserOpSpend(intent, data): what the account calls on the module.
export function encodeExecuteUserOpSpendCalldata(fields, pqAttestation) {
  const it = normalizeSpendFields(fields);
  return `0x${functionSelector(EXECUTE_USEROP_SPEND_SIGNATURE)}${spendTupleWords(it, pqAttestation)}${encodeDynamicTailArgs(SPEND_EIP712_FIELDS.length, [it.data.slice(2)])}`;
}

// The complete UserOp callData: account.execute(0, encodePacked(module, 0, executeUserOpSpend(...))).
export function encodeSpendUserOpCallData(fields, pqAttestation) {
  const it = normalizeSpendFields(fields);
  return encodeErc7579ExecuteCalldata({ target: it.module, value: "0", data: encodeExecuteUserOpSpendCalldata(it, pqAttestation) });
}

// module.executeSpend(intent, data, agentSignature): the relayer path.
export function encodeExecuteSpendCalldata(fields, pqAttestation, agentSignature) {
  const it = normalizeSpendFields(fields);
  const sig = assertSig65(String(agentSignature).toLowerCase(), "agentSignature").slice(2);
  return `0x${functionSelector(EXECUTE_SPEND_SIGNATURE)}${spendTupleWords(it, pqAttestation)}${encodeDynamicTailArgs(SPEND_EIP712_FIELDS.length, [it.data.slice(2), sig])}`;
}

// What the agent's session key signs for a UserOp (EIP-712, module domain).
export function spendUserOpDigest({ chainId, module }, intentId, userOpHash) {
  const struct = eip712StructHash("SpendUserOperation", [
    { name: "intentId", type: "bytes32" },
    { name: "userOpHash", type: "bytes32" },
  ], { intentId: assertBytes32(intentId, "intentId"), userOpHash: assertBytes32(userOpHash, "userOpHash") });
  return eip712Digest(spendDomainSeparator({ chainId, module }), struct);
}

// The same SpendUserOperation as EIP-712 typed data, for signers that only take
// typed data (KMS / HSM / hardware wallets): the relayer never signs a raw hash.
export function spendUserOpTypedData({ chainId, module }, intentId, userOpHash) {
  const cid = normalizeUint(chainId, "chainId", UINT256_MAX);
  return eip712TypedData({
    domain: { name: MODULE_NAME, version: MODULE_VERSION, chainId: cid, verifyingContract: normalizeAddress(module, "module") },
    primaryType: "SpendUserOperation",
    fields: [{ name: "intentId", type: "bytes32" }, { name: "userOpHash", type: "bytes32" }],
    message: { intentId: assertBytes32(intentId, "intentId"), userOpHash: assertBytes32(userOpHash, "userOpHash") },
  });
}

// module.previewSpend(intent, data): the on-chain verdict bitmask, read with eth_call.
export const PREVIEW_SPEND_SIGNATURE = `previewSpend(${SPEND_TUPLE},bytes)`;
export function encodePreviewSpendCalldata(fields, pqAttestation) {
  const it = normalizeSpendFields(fields);
  return `0x${functionSelector(PREVIEW_SPEND_SIGNATURE)}${spendTupleWords(it, pqAttestation)}${encodeDynamicTailArgs(SPEND_EIP712_FIELDS.length, [it.data.slice(2)])}`;
}

// The decision a verdict mask means: 0 = allow, only approvable bits = needs-approval, else refuse.
export function decisionOfMask(mask) {
  const m = BigInt(mask);
  if (m === 0n) return "allow";
  return (m & ~APPROVABLE_VIOLATION_MASK) === 0n ? "needs-approval" : "refuse";
}

// What the account owner signs (through the account's ERC-1271) to approve a proposal.
export function spendApprovalDigest({ chainId, module, account }, intentId) {
  const struct = eip712StructHash("SpendApproval", [
    { name: "account", type: "address" },
    { name: "intentId", type: "bytes32" },
  ], { account: normalizeAddress(account, "account"), intentId: assertBytes32(intentId, "intentId") });
  return eip712Digest(spendDomainSeparator({ chainId, module }), struct);
}

// ---------------------------------------------------------------------------
// M4: owner decisions that cite a PQ approval document
// ---------------------------------------------------------------------------

const DECISION_FIELDS = Object.freeze([
  Object.freeze({ name: "account", type: "address" }),
  Object.freeze({ name: "intentId", type: "bytes32" }),
  Object.freeze({ name: "approve", type: "bool" }),
  Object.freeze({ name: "pqApprovalAttestation", type: "bytes32" }),
]);

function decisionMessage(account, intentId, approve, pqApprovalAttestation) {
  if (typeof approve !== "boolean") throw new TypeError("approve must be a boolean");
  const att = assertBytes32(String(pqApprovalAttestation).toLowerCase(), "pqApprovalAttestation");
  if (att === ZERO_BYTES32) throw new Error("pqApprovalAttestation must be non-zero");
  return {
    account: normalizeAddress(account, "account"),
    intentId: assertBytes32(String(intentId).toLowerCase(), "intentId"),
    approve,
    pqApprovalAttestation: att,
  };
}

// What the account owner signs (through the account's ERC-1271) for decideProposalBySig.
export function spendDecisionDigest({ chainId, module, account }, intentId, approve, pqApprovalAttestation) {
  const msg = decisionMessage(account, intentId, approve, pqApprovalAttestation);
  return eip712Digest(spendDomainSeparator({ chainId, module }), eip712StructHash("SpendDecision", DECISION_FIELDS, msg));
}

// The same as EIP-712 typed data, for signers that only sign typed data.
export function spendDecisionTypedData({ chainId, module, account }, intentId, approve, pqApprovalAttestation) {
  return eip712TypedData({
    domain: { name: MODULE_NAME, version: MODULE_VERSION, chainId: normalizeUint(chainId, "chainId", UINT256_MAX), verifyingContract: normalizeAddress(module, "module") },
    primaryType: "SpendDecision",
    fields: DECISION_FIELDS,
    message: decisionMessage(account, intentId, approve, pqApprovalAttestation),
  });
}

// module.decideProposalWithPq(intentId, approve, att): the owner's own call, as the account.
export function encodeDecideWithPqCalldata(intentId, approve, pqApprovalAttestation) {
  const m = decisionMessage(ZERO_ADDRESS, intentId, approve, pqApprovalAttestation);
  return `0x${functionSelector(DECIDE_WITH_PQ_SIGNATURE)}${m.intentId.slice(2)}${encodeEip712Word("bool", m.approve, "approve")}${m.pqApprovalAttestation.slice(2)}`;
}

// module.decideProposalBySig(account, intentId, approve, att, ownerSignature): anyone relays.
export function encodeDecideBySigCalldata(account, intentId, approve, pqApprovalAttestation, ownerSignature) {
  const m = decisionMessage(account, intentId, approve, pqApprovalAttestation);
  const sig = normalizeHexBytes(ownerSignature, "ownerSignature", { maxLen: 8 * 1024 });
  if (sig.length === 0) throw new Error("ownerSignature must not be empty");
  return `0x${functionSelector(DECIDE_BY_SIG_SIGNATURE)}${addrWord(m.account)}${m.intentId.slice(2)}${encodeEip712Word("bool", m.approve, "approve")}${m.pqApprovalAttestation.slice(2)}${encodeDynamicTailArgs(4, [sig])}`;
}

// F4: what the account's decision co-signer signs (plain ECDSA, no ERC-1271).
const COSIGNER_DECISION_FIELDS = Object.freeze([...DECISION_FIELDS, Object.freeze({ name: "coSignerSerial", type: "uint64" })]);
function coSignerMessage(account, intentId, approve, pqApprovalAttestation, coSignerSerial) {
  return { ...decisionMessage(account, intentId, approve, pqApprovalAttestation), coSignerSerial: normalizeUint(coSignerSerial, "coSignerSerial", UINT64_MAX) };
}
export function spendCoSignerDecisionDigest({ chainId, module, account }, intentId, approve, pqApprovalAttestation, coSignerSerial) {
  const msg = coSignerMessage(account, intentId, approve, pqApprovalAttestation, coSignerSerial);
  return eip712Digest(spendDomainSeparator({ chainId, module }), eip712StructHash("SpendCoSignerDecision", COSIGNER_DECISION_FIELDS, msg));
}
export function spendCoSignerDecisionTypedData({ chainId, module, account }, intentId, approve, pqApprovalAttestation, coSignerSerial) {
  return eip712TypedData({
    domain: { name: MODULE_NAME, version: MODULE_VERSION, chainId: normalizeUint(chainId, "chainId", UINT256_MAX), verifyingContract: normalizeAddress(module, "module") },
    primaryType: "SpendCoSignerDecision",
    fields: COSIGNER_DECISION_FIELDS,
    message: coSignerMessage(account, intentId, approve, pqApprovalAttestation, coSignerSerial),
  });
}
// module.decideProposalByCoSigner(account, intentId, approve, att, coSignerSignature): anyone relays.
export function encodeDecideByCoSignerCalldata(account, intentId, approve, pqApprovalAttestation, coSignerSignature) {
  const m = decisionMessage(account, intentId, approve, pqApprovalAttestation);
  const sig = normalizeHexBytes(coSignerSignature, "coSignerSignature", { exactLen: 65 });
  return `0x${functionSelector(DECIDE_BY_COSIGNER_SIGNATURE)}${addrWord(m.account)}${m.intentId.slice(2)}${encodeEip712Word("bool", m.approve, "approve")}${m.pqApprovalAttestation.slice(2)}${encodeDynamicTailArgs(4, [sig])}`;
}

// module.executeApproved(account, intentId, data): anyone executes an approved proposal.
export function encodeExecuteApprovedCalldata(account, intentId, data = "0x") {
  const d = normalizeHexBytes(data, "data", { maxLen: MAX_CALL_DATA_BYTES });
  return `0x${functionSelector(EXECUTE_APPROVED_SIGNATURE)}${addrWord(normalizeAddress(account, "account"))}${assertBytes32(String(intentId).toLowerCase(), "intentId").slice(2)}${encodeDynamicTailArgs(2, [d])}`;
}

const APPROVAL_BODY_KEYS = new Set([
  "v", "kind", "chainId", "module", "account", "agent", "intentId", "decision", "deadline",
  "identity", "issuedAt", "reason", "evidence",
]);
const APPROVAL_FIELD_KEYS = new Set(["chainId", "module", "account", "agent", "intentId", "decision", "deadline"]);

export function normalizeSpendApprovalFields(fields) {
  if (!isPlainObject(fields)) throw new TypeError("approval fields must be a plain object");
  rejectUnknownKeys(fields, APPROVAL_FIELD_KEYS, "spend approval");
  const decision = fields.decision ?? "APPROVE";
  if (!SPEND_DECISIONS.includes(decision)) throw new Error(`decision must be one of ${SPEND_DECISIONS.join(", ")} (got "${decision}")`);
  const out = {
    chainId: normalizeUint(fields.chainId, "chainId", UINT256_MAX),
    module: normalizeAddress(fields.module, "module"),
    account: normalizeAddress(fields.account, "account"),
    agent: normalizeAddress(fields.agent, "agent"),
    intentId: assertBytes32(typeof fields.intentId === "string" ? fields.intentId.toLowerCase() : fields.intentId, "intentId"),
    decision,
    deadline: normalizeUint(fields.deadline, "deadline", UINT64_MAX),
  };
  if (out.chainId === "0") throw new Error("chainId must be non-zero");
  for (const k of ["module", "account", "agent"]) if (out[k] === ZERO_ADDRESS) throw new Error(`${k} must be a non-zero address`);
  if (out.intentId === ZERO_BYTES32) throw new Error("intentId must be non-zero");
  if (out.deadline === "0") throw new Error("deadline must be non-zero");
  return out;
}

function approvalOutputs(ap, pqApprovalAttestation) {
  const approve = ap.decision === "APPROVE";
  const where = { chainId: ap.chainId, module: ap.module, account: ap.account };
  return {
    approve,
    digest: spendDecisionDigest(where, ap.intentId, approve, pqApprovalAttestation),
    typedData: spendDecisionTypedData(where, ap.intentId, approve, pqApprovalAttestation),
    directCalldata: encodeDecideWithPqCalldata(ap.intentId, approve, pqApprovalAttestation),
  };
}

// The owner signs a decision on one proposal (by intent id) with their ML-DSA-87
// identity. `digest` is what the account's ERC-1271 owner signs for
// decideProposalBySig; `directCalldata` is the owner's own call as the account.
export function signSpendApproval(flower, fields, { reason, evidence, now = Date.now() } = {}) {
  const ap = normalizeSpendApprovalFields(fields);
  const signed = signPqDocument(flower, {
    kind: APPROVAL_KIND,
    purpose: APPROVAL_PURPOSE,
    fields: ap,
    reason,
    evidence,
    now,
    maxBytes: APPROVAL_MAX_BYTES,
    label: "spend approval",
  });
  return { doc: signed.doc, pqApprovalAttestation: signed.attestation, fingerprint: signed.fingerprint, ...approvalOutputs(ap, signed.attestation) };
}

export function verifySpendApproval(
  input,
  {
    expectFingerprint = null,
    expectIdentity = null,
    isRevoked = null,
    expectChainId = null,
    expectModule = null,
    expectAccount = null,
    expectAgent = null,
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
    normalizeFields: (body) => {
      const f = {};
      for (const k of APPROVAL_FIELD_KEYS) f[k] = body[k];
      return normalizeSpendApprovalFields(f);
    },
    label: "spend approval",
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
    throw new Error(`spend approval is for chain ${ap.chainId}, expected ${expectChainId}`);
  }
  for (const [want, key] of [[expectModule, "module"], [expectAccount, "account"], [expectAgent, "agent"]]) {
    if (want != null && normalizeAddress(want, `expect ${key}`) !== ap[key]) throw new Error(`spend approval is for ${key} ${ap[key]}, expected ${want}`);
  }
  if (expectIntentId != null && assertBytes32(String(expectIntentId).toLowerCase(), "expectIntentId") !== ap.intentId) {
    throw new Error(`spend approval is for intent ${ap.intentId}, expected ${expectIntentId}`);
  }
  if (expectDecision != null && expectDecision !== ap.decision) throw new Error(`spend approval decision is ${ap.decision}, expected ${expectDecision}`);
  return {
    valid: true,
    suite: v.suite,
    approval: ap,
    fingerprint: v.fingerprint,
    identity: v.identity,
    issuedAt: v.issuedAt,
    reason: v.reason,
    evidence: v.evidence,
    pqApprovalAttestation: v.attestation,
    ...approvalOutputs(ap, v.attestation),
  };
}

// Turn an M1 policy into KeyflowerSpendModule.setSession(agent, cfg) arguments.
// The module stores policyHash as the owner's commitment to this exact policy.
export function spendSessionConfig(policy, { pqFingerprint } = {}) {
  const pol = normalizeSpendPolicy(policy);
  const fp = `0x${normalizeHexBytes(pqFingerprint, "pqFingerprint", { exactLen: 16 })}`;
  if (/^0x0+$/.test(fp)) throw new Error("pqFingerprint must be non-zero");
  return {
    agent: pol.agent,
    config: {
      pqFingerprint: fp,
      expiresAt: pol.expiresAt,
      maxIntentTtl: pol.maxIntentTtlSeconds,
      policyHash: spendPolicyHash(pol),
      gasAllowance: pol.gasAllowance ?? "0",
      assets: pol.assets.map((a) => ({ asset: a.asset, perTx: a.perTx, perWindow: a.perWindow, windowSeconds: a.windowSeconds })),
      payees: [...pol.payees],
      calls: pol.calls.map((c) => ({ target: c.target, selector: c.selector, maxValue: c.maxValue })),
    },
  };
}

// M7: the most an agent UserOp can cost, exactly as
// KeyflowerSpendModule.maxGasCost computes it (the EntryPoint v0.7 required
// prefund): (verificationGasLimit + callGasLimit + preVerificationGas
// [+ paymasterVerificationGasLimit + paymasterPostOpGasLimit]) * maxFeePerGas.
// F3: the paymaster limits apply only to a sponsored op (paymasterAndData set).
export function userOpMaxGasCost({ verificationGasLimit, callGasLimit, preVerificationGas, maxFeePerGas, paymasterVerificationGasLimit = 0, paymasterPostOpGasLimit = 0 }) {
  const g = (v, f, max) => BigInt(normalizeUint(v, f, max));
  const UINT128 = UINT128_MAX;
  return (g(verificationGasLimit, "verificationGasLimit", UINT128) + g(callGasLimit, "callGasLimit", UINT128)
    + g(preVerificationGas, "preVerificationGas", UINT256_MAX)
    + g(paymasterVerificationGasLimit, "paymasterVerificationGasLimit", UINT128) + g(paymasterPostOpGasLimit, "paymasterPostOpGasLimit", UINT128))
    * g(maxFeePerGas, "maxFeePerGas", UINT128);
}

// F3: ERC-4337 v0.7 paymasterAndData = paymaster (20) || paymasterVerificationGasLimit (16)
// || paymasterPostOpGasLimit (16) || paymasterData. The module accepts it on an agent
// UserOp only for a paymaster the owner allowed (setAgentPaymaster).
export function encodePaymasterAndData({ paymaster, verificationGasLimit, postOpGasLimit, data = "0x" }) {
  const u128 = (v, f) => BigInt(normalizeUint(v, f, UINT128_MAX)).toString(16).padStart(32, "0");
  const d = normalizeHexBytes(data, "paymasterData", { maxLen: MAX_CALL_DATA_BYTES });
  return `0x${normalizeAddress(paymaster, "paymaster").slice(2)}${u128(verificationGasLimit, "paymasterVerificationGasLimit")}${u128(postOpGasLimit, "paymasterPostOpGasLimit")}${d}`;
}
// The cap all agents of the account share for one asset; 0 and 0 removes it.
export const SET_ACCOUNT_CAP_SIGNATURE = "setAccountCap(address,uint256,uint64)";
export function encodeSetAccountCapCalldata(asset, perWindow, windowSeconds) {
  return `0x${functionSelector(SET_ACCOUNT_CAP_SIGNATURE)}${addrWord(normalizeAsset(asset, "asset"))}`
    + `${encodeEip712Word("uint256", normalizeUint(perWindow, "perWindow", UINT256_MAX), "perWindow")}${encodeEip712Word("uint64", normalizeUint(windowSeconds, "windowSeconds", UINT64_MAX), "windowSeconds")}`;
}
export const SET_AGENT_PAYMASTER_SIGNATURE = "setAgentPaymaster(address,bool)";
export function encodeSetAgentPaymasterCalldata(paymaster, allowed) {
  return `0x${functionSelector(SET_AGENT_PAYMASTER_SIGNATURE)}${addrWord(normalizeAddress(paymaster, "paymaster"))}${encodeEip712Word("bool", Boolean(allowed), "allowed")}`;
}

// ---------------------------------------------------------------------------
// ML-DSA-87 spend intent documents
// ---------------------------------------------------------------------------

function requireReason(reason) {
  if (!(typeof reason === "string" && reason.trim().length > 0)) {
    throw new Error("a spend intent requires a non-empty reason");
  }
}

export function signSpendIntent(flower, fields, { reason, evidence, now = Date.now() } = {}) {
  requireReason(reason);
  const it = normalizeSpendFields(fields);
  const signed = signPqDocument(flower, {
    kind: SPEND_KIND,
    purpose: SPEND_PURPOSE,
    fields: it,
    reason,
    evidence,
    now,
    maxBytes: SPEND_MAX_BYTES,
    label: "spend intent",
  });
  const pqAttestation = signed.attestation;
  return {
    doc: signed.doc,
    pqAttestation,
    digest: spendDigest(it, pqAttestation),
    typedData: spendTypedData(it, pqAttestation),
    call: executionCall(it),
    fingerprint: signed.fingerprint,
  };
}

export function verifySpendIntent(
  input,
  {
    expectFingerprint = null,
    expectIdentity = null,
    isRevoked = null,
    expectChainId = null,
    expectModule = null,
    expectAccount = null,
    expectAgent = null,
    requireUnexpired = false,
    now = Date.now(),
  } = {},
) {
  const v = verifyPqDocument(input, {
    kind: SPEND_KIND,
    purpose: SPEND_PURPOSE,
    bodyKeys: BODY_KEYS,
    normalizeFields: (body) => {
      const f = {};
      for (const k of FIELD_KEYS) f[k] = body[k];
      return normalizeSpendFields(f);
    },
    label: "spend intent",
    maxBytes: SPEND_MAX_BYTES,
    expectFingerprint,
    expectIdentity,
    isRevoked,
    requireUnexpired,
    deadlineField: "deadline",
    now,
  });
  requireReason(v.reason);
  const it = v.fields;
  if (expectChainId != null && normalizeUint(expectChainId, "expectChainId", UINT256_MAX) !== it.chainId) {
    throw new Error(`spend intent is for chain ${it.chainId}, expected ${expectChainId}`);
  }
  if (expectModule != null && normalizeAddress(expectModule, "expectModule") !== it.module) {
    throw new Error(`spend intent is for module ${it.module}, expected ${expectModule}`);
  }
  if (expectAccount != null && normalizeAddress(expectAccount, "expectAccount") !== it.account) {
    throw new Error(`spend intent is for account ${it.account}, expected ${expectAccount}`);
  }
  if (expectAgent != null && normalizeAddress(expectAgent, "expectAgent") !== it.agent) {
    throw new Error(`spend intent names agent ${it.agent}, expected ${expectAgent}`);
  }
  return {
    valid: true,
    suite: v.suite,
    intent: it,
    action: spendActionByName(it.action),
    fingerprint: v.fingerprint,
    identity: v.identity,
    issuedAt: v.issuedAt,
    reason: v.reason,
    evidence: v.evidence,
    pqAttestation: v.attestation,
    digest: spendDigest(it, v.attestation),
    call: executionCall(it),
  };
}

// ---------------------------------------------------------------------------
// owner-authored spend policy (mirrored on-chain by KeyflowerSpendModule)
// ---------------------------------------------------------------------------
//
// {
//   kind: "keyflower/agent-spend-policy/v1",
//   chainId, module, account, agent,           // which session this governs
//   expiresAt,                                  // unix seconds: session expiry
//   maxIntentTtlSeconds,                        // optional, default 3600
//   assets:  [{ asset: "native" | 0x…, perTx, perWindow, windowSeconds, label? }],
//   payees:  [0x…],                             // PAY / TRANSFER recipients
//   calls:   [{ target, selector, maxValue?, label? }],
// }
//
// Windows are FIXED and ALIGNED: window index = floor(t / windowSeconds). That
// is cheap to mirror exactly on-chain; the documented worst case is up to
// 2 × perWindow spent across one window boundary.

export function normalizeSpendPolicy(policy) {
  if (!isPlainObject(policy)) throw new TypeError("spend policy must be a plain object");
  rejectUnknownKeys(policy, POLICY_KEYS, "spend policy");
  if (policy.kind !== POLICY_KIND) throw new Error(`spend policy kind must be "${POLICY_KIND}"`);
  const out = {
    kind: POLICY_KIND,
    chainId: normalizeUint(policy.chainId, "policy.chainId", UINT256_MAX),
    module: normalizeAddress(policy.module, "policy.module"),
    account: normalizeAddress(policy.account, "policy.account"),
    agent: normalizeAddress(policy.agent, "policy.agent"),
    expiresAt: normalizeUint(policy.expiresAt, "policy.expiresAt", UINT64_MAX),
    maxIntentTtlSeconds: normalizeUint(policy.maxIntentTtlSeconds ?? DEFAULT_MAX_INTENT_TTL_SECONDS, "policy.maxIntentTtlSeconds", UINT64_MAX),
    assets: [],
    payees: [],
    calls: [],
  };
  if (out.chainId === "0") throw new Error("policy.chainId must be non-zero");
  for (const k of ["module", "account", "agent"]) {
    if (out[k] === ZERO_ADDRESS) throw new Error(`policy.${k} must be a non-zero address`);
  }
  if (out.expiresAt === "0") throw new Error("policy.expiresAt must be non-zero");
  // M7: wei of worst-case EntryPoint prefund the agent's UserOps may commit,
  // across the whole session (KeyflowerSpendModule debits it in validation).
  // Omitted = 0 = no agent UserOps (relayer path only). Kept out of the
  // normalized policy when omitted, so existing policy hashes do not change.
  if (policy.gasAllowance !== undefined) out.gasAllowance = normalizeUint(policy.gasAllowance, "policy.gasAllowance", UINT128_MAX);
  const ttl = BigInt(out.maxIntentTtlSeconds);
  if (ttl < 1n || ttl > BigInt(MAX_INTENT_TTL_SECONDS)) {
    throw new Error(`policy.maxIntentTtlSeconds must be 1..${MAX_INTENT_TTL_SECONDS}`);
  }
  const reserved = new Set([out.account, out.module]);

  if (!Array.isArray(policy.assets) || policy.assets.length === 0 || policy.assets.length > MAX_POLICY_ASSETS) {
    throw new Error(`policy.assets must list 1..${MAX_POLICY_ASSETS} assets`);
  }
  const seenAssets = new Set();
  for (const [i, a] of policy.assets.entries()) {
    const f = `policy.assets[${i}]`;
    if (!isPlainObject(a)) throw new TypeError(`${f} must be a plain object`);
    rejectUnknownKeys(a, POLICY_ASSET_KEYS, f);
    const asset = normalizeAsset(a.asset, `${f}.asset`);
    if (reserved.has(asset)) throw new Error(`${f}.asset may not be the account or module`);
    if (seenAssets.has(asset)) throw new Error(`${f}.asset ${asset} is listed twice`);
    seenAssets.add(asset);
    const perTx = normalizeUint(a.perTx, `${f}.perTx`, UINT256_MAX);
    const perWindow = normalizeUint(a.perWindow, `${f}.perWindow`, UINT256_MAX);
    const windowSeconds = normalizeUint(a.windowSeconds, `${f}.windowSeconds`, UINT64_MAX);
    if (perTx === "0") throw new Error(`${f}.perTx must be non-zero`);
    if (BigInt(perTx) > BigInt(perWindow)) throw new Error(`${f}.perTx may not exceed perWindow`);
    const w = BigInt(windowSeconds);
    if (w < BigInt(MIN_WINDOW_SECONDS) || w > BigInt(MAX_WINDOW_SECONDS)) {
      throw new Error(`${f}.windowSeconds must be ${MIN_WINDOW_SECONDS}..${MAX_WINDOW_SECONDS}`);
    }
    const entry = { asset, perTx, perWindow, windowSeconds };
    if (a.label !== undefined) {
      if (typeof a.label !== "string" || !LABEL_RE.test(a.label)) throw new Error(`${f}.label must be 1..64 printable ASCII chars`);
      entry.label = a.label;
    }
    out.assets.push(entry);
  }

  const payees = policy.payees ?? [];
  if (!Array.isArray(payees) || payees.length > MAX_POLICY_PAYEES) {
    throw new Error(`policy.payees must be an array of at most ${MAX_POLICY_PAYEES} addresses`);
  }
  const seenPayees = new Set();
  for (const [i, p] of payees.entries()) {
    const addr = normalizeAddress(p, `policy.payees[${i}]`);
    if (addr === ZERO_ADDRESS || reserved.has(addr)) throw new Error(`policy.payees[${i}] may not be zero, the account or the module`);
    if (seenPayees.has(addr)) throw new Error(`policy.payees[${i}] ${addr} is listed twice`);
    seenPayees.add(addr);
    out.payees.push(addr);
  }

  const calls = policy.calls ?? [];
  if (!Array.isArray(calls) || calls.length > MAX_POLICY_CALLS) {
    throw new Error(`policy.calls must be an array of at most ${MAX_POLICY_CALLS} entries`);
  }
  const seenCalls = new Set();
  for (const [i, c] of calls.entries()) {
    const f = `policy.calls[${i}]`;
    if (!isPlainObject(c)) throw new TypeError(`${f} must be a plain object`);
    rejectUnknownKeys(c, POLICY_CALL_KEYS, f);
    const target = normalizeAddress(c.target, `${f}.target`);
    if (target === ZERO_ADDRESS || reserved.has(target)) throw new Error(`${f}.target may not be zero, the account or the module`);
    if (seenAssets.has(target)) throw new Error(`${f}.target is a budgeted asset; use TRANSFER, not CALL`);
    const selector = normalizeSelector(c.selector, `${f}.selector`);
    if (selector === ZERO_SELECTOR) throw new Error(`${f}.selector must be non-zero`);
    if (FORBIDDEN_CALL_SELECTORS.has(selector)) {
      throw new Error(`${f}.selector ${FORBIDDEN_CALL_SELECTORS.get(selector)} grants spending power and is never agent-callable`);
    }
    const key = `${target}:${selector}`;
    if (seenCalls.has(key)) throw new Error(`${f} ${key} is listed twice`);
    seenCalls.add(key);
    const entry = { target, selector, maxValue: normalizeUint(c.maxValue ?? "0", `${f}.maxValue`, UINT256_MAX) };
    if (c.label !== undefined) {
      if (typeof c.label !== "string" || !LABEL_RE.test(c.label)) throw new Error(`${f}.label must be 1..64 printable ASCII chars`);
      entry.label = c.label;
    }
    out.calls.push(entry);
  }
  return out;
}

// keccak256 of the canonical normalized policy: a stable id the owner can pin
// and the module can commit to.
export function spendPolicyHash(policy) {
  return hexOf(keccak256(Buffer.from(canonical(normalizeSpendPolicy(policy)), "utf8")));
}

// Sum of earlier spends of `asset` that fall in the same aligned window as `atSec`.
// Ledger entries: { asset, amount, at } with `at` in unix seconds.
export function spentInWindow(spent, asset, windowSeconds, atSec) {
  if (!Array.isArray(spent)) throw new TypeError("spent must be an array of { asset, amount, at }");
  if (spent.length > MAX_LEDGER_ENTRIES) throw new RangeError(`spent ledger exceeds ${MAX_LEDGER_ENTRIES} entries`);
  const a = normalizeAsset(asset, "asset");
  const w = BigInt(normalizeUint(windowSeconds, "windowSeconds", UINT64_MAX));
  if (w === 0n) throw new Error("windowSeconds must be non-zero");
  const idx = BigInt(atSec) / w;
  let total = 0n;
  for (const [i, e] of spent.entries()) {
    if (!isPlainObject(e)) throw new TypeError(`spent[${i}] must be { asset, amount, at }`);
    rejectUnknownKeys(e, new Set(["asset", "amount", "at"]), `spent[${i}]`);
    if (normalizeAsset(e.asset, `spent[${i}].asset`) !== a) continue;
    const at = BigInt(normalizeUint(e.at, `spent[${i}].at`, UINT64_MAX));
    if (at / w !== idx) continue;
    total += BigInt(normalizeUint(e.amount, `spent[${i}].amount`, UINT256_MAX));
  }
  return total;
}

// Evaluate a spend intent against the owner's policy. Never throws for an
// out-of-policy request (only for malformed input); returns a verdict:
//
//   decision "allow"          — within every limit: execute immediately
//   decision "needs-approval" — only approvable violations (over a cap, new
//                               payee, call value over its max): becomes an
//                               owner-approved proposal (Agent Wallet M2/M4)
//   decision "refuse"         — at least one hard violation (wrong session,
//                               expired, unlisted asset or call, no reason…)
//
// `accountCaps` are the caps all agents of the account share. They live on-chain
// (setAccountCap), not in this agent's policy: [{ asset, perWindow, windowSeconds,
// spent }], with `spent` = what all agents spent in the current window.
export function evaluateSpend(fields, policy, { reason, spent = [], accountCaps = [], expectNonce = null, now = Date.now() } = {}) {
  const it = normalizeSpendFields(fields);
  const pol = normalizeSpendPolicy(policy);
  const nowSec = nowSeconds(now);
  const violations = [];
  const hard = (code, message) => violations.push({ code, message, approvable: false });
  const soft = (code, message) => violations.push({ code, message, approvable: true });

  for (const k of ["chainId", "module", "account", "agent"]) {
    if (it[k] !== pol[k]) hard(`${k.toUpperCase()}_MISMATCH`, `intent ${k} ${it[k]} is not this policy's ${k} ${pol[k]}`);
  }
  if (nowSec >= BigInt(pol.expiresAt)) hard("SESSION_EXPIRED", `agent session expired at ${pol.expiresAt}`);
  const deadline = BigInt(it.deadline);
  if (deadline < nowSec) hard("DEADLINE_PASSED", `intent deadline ${it.deadline} has passed`);
  if (deadline > nowSec + BigInt(pol.maxIntentTtlSeconds)) {
    hard("DEADLINE_TOO_FAR", `intent deadline is more than ${pol.maxIntentTtlSeconds}s ahead`);
  }
  if (deadline > BigInt(pol.expiresAt)) hard("DEADLINE_AFTER_SESSION", "intent deadline is after the session expiry");
  if (!(typeof reason === "string" && reason.trim().length > 0)) hard("REASON_REQUIRED", "every spend intent requires a reason");
  if (expectNonce != null && normalizeUint(expectNonce, "expectNonce", UINT64_MAX) !== it.nonce) {
    hard("NONCE_MISMATCH", `intent nonce ${it.nonce}, expected ${expectNonce}`);
  }

  if (it.action === "CALL") {
    const entry = pol.calls.find((c) => c.target === it.to && c.selector === it.selector);
    if (!entry) hard("CALL_NOT_ALLOWED", `call ${it.to} ${it.selector} is not on the call allowlist`);
    else if (BigInt(it.amount) > BigInt(entry.maxValue)) {
      soft("CALL_VALUE_OVER_MAX", `call value ${it.amount} exceeds this call's max ${entry.maxValue}`);
    }
  } else if (!pol.payees.includes(it.to)) {
    soft("PAYEE_NOT_ALLOWED", `payee ${it.to} is not on the payee allowlist`);
  }

  let budget = null;
  const charge = { asset: it.asset, amount: it.amount };
  if (charge.amount !== "0") {
    const a = pol.assets.find((x) => x.asset === charge.asset);
    if (!a) {
      hard("ASSET_NOT_ALLOWED", `asset ${charge.asset} has no budget in this policy`);
    } else {
      const amount = BigInt(charge.amount);
      const w = BigInt(a.windowSeconds);
      const used = spentInWindow(spent, a.asset, a.windowSeconds, nowSec);
      const windowStart = (nowSec / w) * w;
      budget = {
        asset: a.asset,
        windowStart: windowStart.toString(),
        windowEnd: (windowStart + w).toString(),
        perTx: a.perTx,
        perWindow: a.perWindow,
        spent: used.toString(),
        remaining: (used >= BigInt(a.perWindow) ? 0n : BigInt(a.perWindow) - used).toString(),
      };
      if (amount > BigInt(a.perTx)) soft("OVER_PER_TX", `amount ${charge.amount} exceeds the per-tx cap ${a.perTx}`);
      if (used + amount > BigInt(a.perWindow)) {
        soft("OVER_WINDOW", `amount ${charge.amount} would exceed the window cap ${a.perWindow} (spent ${used})`);
      }
    }
    const cap = accountCaps.find((c) => normalizeAsset(c.asset, "accountCaps.asset") === charge.asset);
    if (cap && BigInt(cap.windowSeconds) !== 0n && BigInt(cap.spent) + BigInt(charge.amount) > BigInt(cap.perWindow)) {
      soft("OVER_ACCOUNT_WINDOW", `amount ${charge.amount} would exceed the cap ${cap.perWindow} that all agents of this account share (spent ${cap.spent})`);
    }
  }

  const decision = violations.length === 0
    ? "allow"
    : violations.every((v) => v.approvable) ? "needs-approval" : "refuse";
  return { decision, intent: it, charge, budget, violations, policyHash: spendPolicyHash(pol) };
}

// Strict agent-side preflight: throws unless the intent is fully within policy.
export function preflightSpend(fields, policy, opts = {}) {
  const verdict = evaluateSpend(fields, policy, opts);
  if (verdict.decision !== "allow") {
    const err = new Error(`spend ${verdict.decision === "refuse" ? "refused" : "needs owner approval"}: ${verdict.violations.map((v) => `${v.code} (${v.message})`).join("; ")}`);
    err.verdict = verdict;
    throw err;
  }
  return verdict;
}
