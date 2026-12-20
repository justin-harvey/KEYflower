// KEYflower — ERC-3643 Agent Gateway event indexer, audit store & zgres sink.
//
// Indexes KeyflowerAgentGateway on-chain events (zero runtime dependencies:
// raw ABI log decoding using src/suite.mjs keccak256 + JSON-RPC via Node's
// built-in fetch), cryptographically correlates each event with its off-chain
// ML-DSA-87 intent and guardian approval documents (verifyAgentIntent +
// matchExecutedEvent / verifyGuardianApproval + matchApprovalEvent), persists
// an append-only JSONL audit log with atomic checkpoints, answers "why was this
// frozen?" queries with verifiable citations, and optionally files every audit
// record into a zgres memory engine (`POST /v1/memories/ingest`) and queries it
// via `POST /v1/memories/recall`.
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithm
// (enforced by test/run.mjs §0).

import {
  readFileSync, appendFileSync, existsSync, statSync, readdirSync, mkdirSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { keccak256 } from "../src/suite.mjs";
import { writeAtomic } from "../src/fs.mjs";
import { isPlainObject, normalizeFingerprint } from "../identity.mjs";
import {
  ACTIONS,
  INTENT_KIND,
  APPROVAL_KIND,
  APPROVAL_BUNDLE_KIND,
  ZERO_ADDRESS,
  actionByName,
  normalizeAddress,
  verifyAgentIntent,
  matchExecutedEvent,
  verifyGuardianApproval,
  matchApprovalEvent,
} from "./erc3643.mjs";
import { BUNDLE_KIND } from "./erc3643-mcp.mjs";

export const AUDIT_RECORD_KIND = "keyflower/erc3643-audit-record/v1";
export const AUDIT_STATE_KIND = "keyflower/erc3643-audit-state/v1";
export const ZERO_BYTES32 = `0x${"0".repeat(64)}`;
export const ZERO_BYTES16 = `0x${"0".repeat(32)}`;
export const ZGRES_RINGS = Object.freeze(["core", "connective", "exterior"]);

const HEX_RE = /^0x[0-9a-fA-F]*$/;
const HEX32_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX16_RE = /^0x[0-9a-fA-F]{32}$/;

const kTopic = (sig) => `0x${keccak256(Buffer.from(sig, "utf8")).toString("hex")}`;

// ---------------------------------------------------------------------------
// Gateway event ABI catalog (every event in KeyflowerAgentGateway.sol)
// ---------------------------------------------------------------------------
// Every parameter across all 18 gateway events is a static ABI type, so
// decoding is exact, bounded, and requires no external ABI library.

const RAW_EVENT_SPECS = [
  {
    name: "IntentProposed",
    inputs: [
      { name: "intentId", type: "bytes32", indexed: true },
      { name: "operator", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "token", type: "address", indexed: false },
      { name: "action", type: "uint8", indexed: false },
      { name: "pqAttestation", type: "bytes32", indexed: false },
      { name: "expiresAt", type: "uint64", indexed: false },
    ],
  },
  {
    name: "IntentApproved",
    inputs: [
      { name: "intentId", type: "bytes32", indexed: true },
      { name: "guardian", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "pqApprovalAttestation", type: "bytes32", indexed: false },
      { name: "approvals", type: "uint8", indexed: false },
    ],
  },
  {
    name: "IntentVetoed",
    inputs: [
      { name: "intentId", type: "bytes32", indexed: true },
      { name: "guardian", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "pqVetoAttestation", type: "bytes32", indexed: false },
    ],
  },
  {
    name: "AgentActionExecuted",
    inputs: [
      { name: "intentId", type: "bytes32", indexed: true },
      { name: "operator", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "token", type: "address", indexed: false },
      { name: "action", type: "uint8", indexed: false },
      { name: "from", type: "address", indexed: false },
      { name: "to", type: "address", indexed: false },
      { name: "amount", type: "uint256", indexed: false },
      { name: "onchainId", type: "address", indexed: false },
      { name: "pqAttestation", type: "bytes32", indexed: false },
    ],
  },
  {
    name: "OperatorSet",
    inputs: [
      { name: "operator", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "scopes", type: "uint16", indexed: false },
      { name: "expiresAt", type: "uint64", indexed: false },
      { name: "windowSeconds", type: "uint64", indexed: false },
      { name: "maxCallsPerWindow", type: "uint32", indexed: false },
      { name: "maxAmountPerWindow", type: "uint256", indexed: false },
    ],
  },
  {
    name: "OperatorSuspended",
    inputs: [
      { name: "operator", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "by", type: "address", indexed: true },
    ],
  },
  {
    name: "PqIdentityRevoked",
    inputs: [
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "operator", type: "address", indexed: true },
      { name: "by", type: "address", indexed: true },
    ],
  },
  {
    name: "GatewayPaused",
    inputs: [{ name: "by", type: "address", indexed: true }],
  },
  {
    name: "GatewayUnpaused",
    inputs: [{ name: "by", type: "address", indexed: true }],
  },
  {
    name: "GuardianSet",
    inputs: [
      { name: "guardian", type: "address", indexed: true },
      { name: "enabled", type: "bool", indexed: false },
    ],
  },
  {
    name: "GuardianPqIdentitySet",
    inputs: [
      { name: "guardian", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
    ],
  },
  {
    name: "RequirePqApprovalsSet",
    inputs: [{ name: "required", type: "bool", indexed: false }],
  },
  {
    name: "MlDsaVerifierSet",
    inputs: [{ name: "verifier", type: "address", indexed: true }],
  },
  {
    name: "OnChainPqPolicySet",
    inputs: [
      { name: "requireIntents", type: "bool", indexed: false },
      { name: "requireApprovals", type: "bool", indexed: false },
    ],
  },
  {
    name: "OperatorPqKeyTailSet",
    inputs: [
      { name: "operator", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "pqKeyHashTail", type: "bytes32", indexed: false },
    ],
  },
  {
    name: "GuardianPqKeyTailSet",
    inputs: [
      { name: "guardian", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "pqKeyHashTail", type: "bytes32", indexed: false },
    ],
  },
  {
    name: "IntentPqVerified",
    inputs: [
      { name: "intentId", type: "bytes32", indexed: true },
      { name: "operator", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "dualAuth", type: "bool", indexed: false },
    ],
  },
  {
    name: "ApprovalPqVerified",
    inputs: [
      { name: "intentId", type: "bytes32", indexed: true },
      { name: "guardian", type: "address", indexed: true },
      { name: "pqFingerprint", type: "bytes16", indexed: true },
      { name: "decision", type: "uint8", indexed: false },
      { name: "dualAuth", type: "bool", indexed: false },
    ],
  },
  {
    name: "ApprovalThresholdSet",
    inputs: [{ name: "threshold", type: "uint8", indexed: false }],
  },
  {
    name: "TokenAllowed",
    inputs: [
      { name: "token", type: "address", indexed: true },
      { name: "allowed", type: "bool", indexed: false },
    ],
  },
  {
    name: "ActionPolicySet",
    inputs: [
      { name: "action", type: "uint8", indexed: true },
      { name: "needsApproval", type: "bool", indexed: false },
      { name: "delay", type: "uint64", indexed: false },
    ],
  },
  {
    name: "ProposalTtlSet",
    inputs: [{ name: "ttl", type: "uint64", indexed: false }],
  },
  {
    name: "GovernanceTransferStarted",
    inputs: [
      { name: "current", type: "address", indexed: true },
      { name: "pending", type: "address", indexed: true },
    ],
  },
  {
    name: "GovernanceTransferred",
    inputs: [
      { name: "previous", type: "address", indexed: true },
      { name: "current", type: "address", indexed: true },
    ],
  },
];

export const GATEWAY_EVENTS = Object.freeze(
  RAW_EVENT_SPECS.map((spec) => {
    const signature = `${spec.name}(${spec.inputs.map((i) => i.type).join(",")})`;
    const topic0 = kTopic(signature);
    return Object.freeze({
      name: spec.name,
      signature,
      topic0,
      inputs: Object.freeze(spec.inputs.map((i) => Object.freeze({ ...i }))),
    });
  }),
);

export const EVENT_BY_NAME = new Map(GATEWAY_EVENTS.map((e) => [e.name, e]));
export const EVENT_BY_TOPIC = new Map(GATEWAY_EVENTS.map((e) => [e.topic0, e]));

// ---------------------------------------------------------------------------
// Helpers: bytes16 <-> KEYflower spaced fingerprint, hex parsing, ABI words
// ---------------------------------------------------------------------------

export function bytes16ToFingerprint(b16) {
  if (typeof b16 !== "string" || !HEX16_RE.test(b16)) {
    throw new Error(`expected 0x-prefixed 16-byte hex string (got "${b16}")`);
  }
  const clean = b16.slice(2).toLowerCase();
  if (/^0{32}$/.test(clean)) return null;
  return clean.match(/.{1,4}/g).join(" ");
}

function parseHexQuantity(val, field) {
  if (typeof val === "number" && Number.isSafeInteger(val) && val >= 0) return val;
  if (typeof val === "bigint" && val >= 0n && val <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(val);
  if (typeof val === "string") {
    if (/^0x[0-9a-fA-F]+$/.test(val)) {
      const n = BigInt(val);
      if (n <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(n);
    } else if (/^(0|[1-9][0-9]*)$/.test(val)) {
      const n = BigInt(val);
      if (n <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(n);
    }
  }
  throw new Error(`${field} must be a non-negative integer or hex quantity (got "${val}")`);
}

function decodeAbiWord(wordHex, type, field) {
  if (typeof wordHex !== "string" || !/^[0-9a-f]{64}$/.test(wordHex)) {
    throw new Error(`${field}: invalid 32-byte ABI word`);
  }
  if (type === "address") return `0x${wordHex.slice(24)}`;
  if (type === "bytes32") return `0x${wordHex}`;
  if (type === "bytes16") {
    if (wordHex.slice(32) !== "0".repeat(32)) {
      throw new Error(`${field}: non-zero trailing padding in bytes16`);
    }
    return `0x${wordHex.slice(0, 32)}`;
  }
  if (type === "bool") {
    const n = BigInt(`0x${wordHex}`);
    if (n !== 0n && n !== 1n) throw new Error(`${field}: invalid bool word`);
    return n === 1n;
  }
  if (type === "uint8" || type === "uint16" || type === "uint32") {
    const bits = Number(type.slice(4));
    const n = BigInt(`0x${wordHex}`);
    if (n >= (1n << BigInt(bits))) throw new Error(`${field}: value exceeds ${type}`);
    return Number(n);
  }
  if (type === "uint64" || type === "uint256") {
    const bits = Number(type.slice(4));
    const n = BigInt(`0x${wordHex}`);
    if (n >= (1n << BigInt(bits))) throw new Error(`${field}: value exceeds ${type}`);
    return n.toString();
  }
  throw new Error(`unsupported static ABI type "${type}"`);
}

// Decode one raw Ethereum log emitted by KeyflowerAgentGateway.
// Returns `null` if the topic0 is not a KeyflowerAgentGateway event.
// Throws if the log matches a known gateway event topic0 but is malformed or removed.
export function decodeGatewayLog(log, { allowRemoved = false } = {}) {
  if (!log || typeof log !== "object") throw new TypeError("log must be an object");
  if (log.removed && !allowRemoved) {
    throw new Error("refusing to decode a reorged/removed log");
  }
  const topics = Array.isArray(log.topics) ? log.topics : [];
  if (topics.length === 0 || typeof topics[0] !== "string") return null;
  const topic0 = topics[0].toLowerCase();
  const spec = EVENT_BY_TOPIC.get(topic0);
  if (!spec) return null;

  const indexedInputs = spec.inputs.filter((i) => i.indexed);
  const dataInputs = spec.inputs.filter((i) => !i.indexed);
  if (topics.length !== indexedInputs.length + 1) {
    throw new Error(`${spec.name}: expected ${indexedInputs.length + 1} topics, got ${topics.length}`);
  }
  const rawData = typeof log.data === "string" ? log.data : "0x";
  if (!HEX_RE.test(rawData) || rawData.length % 2 !== 0) {
    throw new Error(`${spec.name}: log.data must be even-length 0x hex`);
  }
  const dataHex = rawData.slice(2).toLowerCase();
  const expectedDataChars = dataInputs.length * 64;
  if (dataHex.length !== expectedDataChars) {
    throw new Error(`${spec.name}: expected ${dataInputs.length} ABI words (${expectedDataChars / 2} bytes), got ${dataHex.length / 2} bytes`);
  }

  const args = {};
  for (let i = 0; i < indexedInputs.length; i++) {
    const t = String(topics[i + 1]).toLowerCase();
    if (!HEX32_RE.test(t)) throw new Error(`${spec.name}.${indexedInputs[i].name}: invalid topic word`);
    args[indexedInputs[i].name] = decodeAbiWord(t.slice(2), indexedInputs[i].type, `${spec.name}.${indexedInputs[i].name}`);
  }
  for (let i = 0; i < dataInputs.length; i++) {
    const wordHex = dataHex.slice(i * 64, (i + 1) * 64);
    args[dataInputs[i].name] = decodeAbiWord(wordHex, dataInputs[i].type, `${spec.name}.${dataInputs[i].name}`);
  }

  let actionName = null;
  let actionTier = null;
  if (Object.hasOwn(args, "action")) {
    const a = ACTIONS[args.action];
    if (a) {
      actionName = a.name;
      actionTier = a.tier;
    }
  }

  const gateway = log.address ? normalizeAddress(log.address, "log.address") : null;
  const blockNumber = log.blockNumber != null ? parseHexQuantity(log.blockNumber, "log.blockNumber") : null;
  const logIndex = log.logIndex != null ? parseHexQuantity(log.logIndex, "log.logIndex") : (log.index != null ? parseHexQuantity(log.index, "log.index") : 0);
  const txIndex = log.transactionIndex != null ? parseHexQuantity(log.transactionIndex, "log.transactionIndex") : null;
  const txHash = typeof log.transactionHash === "string" ? log.transactionHash.toLowerCase() : null;
  const blockHash = typeof log.blockHash === "string" ? log.blockHash.toLowerCase() : null;

  return {
    event: spec.name,
    topic0,
    gateway,
    blockNumber,
    blockHash,
    txHash,
    txIndex,
    logIndex,
    timestamp: log.timestamp != null ? parseHexQuantity(log.timestamp, "log.timestamp") : null,
    actionName,
    actionTier,
    args,
  };
}

// ---------------------------------------------------------------------------
// Off-chain PQ document loader & cryptographic correlator
// ---------------------------------------------------------------------------

function collectJsonFiles(paths, { maxDepth = 3 } = {}) {
  const out = [];
  const seen = new Set();
  const walk = (p, depth) => {
    const full = resolve(p);
    if (seen.has(full) || !existsSync(full)) return;
    seen.add(full);
    const st = statSync(full);
    if (st.isFile()) {
      if (full.endsWith(".json")) out.push(full);
      return;
    }
    if (st.isDirectory() && depth < maxDepth) {
      for (const name of readdirSync(full).sort()) {
        if (name === "node_modules" || name === ".git") continue;
        walk(join(full, name), depth + 1);
      }
    }
  };
  const list = Array.isArray(paths) ? paths : (paths ? [paths] : []);
  for (const p of list) walk(p, 0);
  return out;
}

// Scan files/directories (e.g. outbox, outbox/sent, guardian approval folders)
// and strictly verify every ML-DSA-87 intent and guardian approval document.
// Never trusts unauthenticated bundle wrapper fields; always re-verifies `doc`.
export function loadAuditDocuments(paths, { chainId = null, gateway = null, isRevoked = null } = {}) {
  const intentsByAttestation = new Map();
  const approvalsByAttestation = new Map();
  const diagnostics = [];
  const files = collectJsonFiles(paths);

  for (const filePath of files) {
    let raw;
    try {
      raw = JSON.parse(readFileSync(filePath, "utf8"));
    } catch (e) {
      diagnostics.push({ file: filePath, kind: "parse_error", error: e.message });
      continue;
    }
    if (!isPlainObject(raw)) continue;

    let docType = null;
    let doc = null;
    let isBundle = false;
    if (raw.kind === BUNDLE_KIND && isPlainObject(raw.doc)) {
      docType = "intent";
      doc = raw.doc;
      isBundle = true;
    } else if (raw.kind === INTENT_KIND) {
      docType = "intent";
      doc = raw;
    } else if (raw.kind === APPROVAL_BUNDLE_KIND && isPlainObject(raw.doc)) {
      docType = "approval";
      doc = raw.doc;
      isBundle = true;
    } else if (raw.kind === APPROVAL_KIND) {
      docType = "approval";
      doc = raw;
    } else {
      continue; // unrelated JSON file (e.g. state file)
    }

    if (docType === "intent") {
      try {
        const v = verifyAgentIntent(doc, {
          expectChainId: chainId,
          expectGateway: gateway,
          isRevoked,
        });
        if (isBundle && (raw.pqAttestation !== v.pqAttestation || raw.intentId !== v.digest)) {
          throw new Error("bundle header does not match its verified signed document");
        }
        intentsByAttestation.set(v.pqAttestation, { verified: v, sourceFile: filePath });
      } catch (e) {
        diagnostics.push({ file: filePath, kind: "invalid_intent", error: e.message });
      }
    } else {
      try {
        const v = verifyGuardianApproval(doc, {
          expectChainId: chainId,
          expectGateway: gateway,
          isRevoked,
        });
        if (
          isBundle && (
            raw.pqApprovalAttestation !== v.pqApprovalAttestation
            || raw.approvalDigest !== v.digest
            || raw.intentId !== v.approval.intentId
            || raw.decision !== v.approval.decision
          )
        ) {
          throw new Error("approval bundle header does not match its verified signed document");
        }
        approvalsByAttestation.set(v.pqApprovalAttestation, { verified: v, sourceFile: filePath });
      } catch (e) {
        diagnostics.push({ file: filePath, kind: "invalid_approval", error: e.message });
      }
    }
  }

  return {
    intentsByAttestation,
    approvalsByAttestation,
    diagnostics,
    counts: {
      filesScanned: files.length,
      verifiedIntents: intentsByAttestation.size,
      verifiedApprovals: approvalsByAttestation.size,
      errors: diagnostics.length,
    },
  };
}

export function eventKeyOf({ chainId, gateway, txHash, logIndex }) {
  return `${String(chainId)}:${String(gateway).toLowerCase()}:${String(txHash).toLowerCase()}:${Number(logIndex)}`;
}

export function sourceUriOf({ chainId, gateway, txHash, logIndex }) {
  return `keyflower://erc3643/${String(chainId)}/${String(gateway).toLowerCase()}/tx/${String(txHash).toLowerCase()}/log/${Number(logIndex)}`;
}

// Correlate a decoded gateway event against verified ML-DSA-87 documents and
// produce a canonical, self-contained audit record with citation metadata.
export function buildAuditRecord(decoded, { chainId, docIndex = null, indexedAt = new Date().toISOString() } = {}) {
  if (!decoded || typeof decoded !== "object") throw new TypeError("decoded event required");
  if (chainId == null) throw new Error("chainId is required to build an audit record");
  const cid = String(chainId);
  const gateway = decoded.gateway ? normalizeAddress(decoded.gateway, "gateway") : ZERO_ADDRESS;
  const txHash = decoded.txHash || ZERO_BYTES32;
  const logIndex = Number(decoded.logIndex ?? 0);
  const eventKey = eventKeyOf({ chainId: cid, gateway, txHash, logIndex });
  const sourceUri = sourceUriOf({ chainId: cid, gateway, txHash, logIndex });

  const args = decoded.args || {};
  const fpFormatted = typeof args.pqFingerprint === "string" && HEX16_RE.test(args.pqFingerprint)
    ? bytes16ToFingerprint(args.pqFingerprint)
    : null;

  let pqStatus = "onchain_only";
  let pqError = null;
  let pqAttestation = null;
  let pqDoc = null;

  if (decoded.event === "IntentProposed" || decoded.event === "AgentActionExecuted") {
    pqAttestation = args.pqAttestation ?? null;
    const entry = docIndex?.intentsByAttestation?.get(pqAttestation) ?? null;
    if (!entry) {
      pqStatus = "unmatched";
    } else {
      try {
        matchExecutedEvent(entry.verified, args);
        pqStatus = "verified";
        pqDoc = {
          kind: INTENT_KIND,
          signer: entry.verified.fingerprint,
          issuedAt: entry.verified.issuedAt,
          reason: entry.verified.reason,
          evidence: entry.verified.evidence,
          intent: entry.verified.intent,
          sourceFile: entry.sourceFile,
        };
      } catch (e) {
        pqStatus = "mismatch";
        pqError = e.message;
      }
    }
  } else if (decoded.event === "IntentApproved" || decoded.event === "IntentVetoed") {
    pqAttestation = decoded.event === "IntentApproved" ? args.pqApprovalAttestation : args.pqVetoAttestation;
    if (!pqAttestation || pqAttestation === ZERO_BYTES32) {
      pqStatus = "classical";
    } else {
      const entry = docIndex?.approvalsByAttestation?.get(pqAttestation) ?? null;
      if (!entry) {
        pqStatus = "unmatched";
      } else {
        try {
          matchApprovalEvent(entry.verified, args);
          pqStatus = "verified";
          pqDoc = {
            kind: APPROVAL_KIND,
            decision: entry.verified.approval.decision,
            signer: entry.verified.fingerprint,
            issuedAt: entry.verified.issuedAt,
            reason: entry.verified.reason,
            evidence: entry.verified.evidence,
            approval: entry.verified.approval,
            sourceFile: entry.sourceFile,
          };
        } catch (e) {
          pqStatus = "mismatch";
          pqError = e.message;
        }
      }
    }
  }

  return {
    kind: AUDIT_RECORD_KIND,
    eventKey,
    sourceUri,
    chainId: cid,
    gateway,
    event: decoded.event,
    blockNumber: decoded.blockNumber,
    blockHash: decoded.blockHash,
    txHash,
    txIndex: decoded.txIndex,
    logIndex,
    timestamp: decoded.timestamp,
    timestampIso: decoded.timestamp != null ? new Date(decoded.timestamp * 1000).toISOString() : null,
    intentId: args.intentId ?? null,
    actionName: decoded.actionName ?? null,
    actionTier: decoded.actionTier ?? null,
    pqFingerprint: fpFormatted,
    pqFingerprintBytes16: args.pqFingerprint ?? null,
    pqAttestation,
    pqStatus,
    pqError,
    pqDoc,
    args,
    indexedAt,
  };
}

// ---------------------------------------------------------------------------
// Local append-only JSONL audit store + atomic checkpoint state
// ---------------------------------------------------------------------------

export function defaultStatePath(storePath) {
  return `${resolve(storePath)}.state.json`;
}

export function loadAuditStore(storePath) {
  const p = resolve(storePath);
  if (!existsSync(p)) return [];
  const raw = readFileSync(p, "utf8");
  const byKey = new Map();
  const order = [];
  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    let rec;
    try {
      rec = JSON.parse(line);
    } catch (e) {
      throw new Error(`corrupt JSONL in ${p} at line ${i + 1}: ${e.message}`);
    }
    if (!isPlainObject(rec) || rec.kind !== AUDIT_RECORD_KIND || typeof rec.eventKey !== "string") {
      throw new Error(`invalid audit record in ${p} at line ${i + 1}`);
    }
    if (!byKey.has(rec.eventKey)) order.push(rec.eventKey);
    // Later revisions (e.g. late-arriving PQ doc upgrading unmatched -> verified)
    // supersede earlier lines while keeping the JSONL file strictly append-only.
    byKey.set(rec.eventKey, rec);
  }
  return order.map((k) => byKey.get(k));
}

export function loadAuditState(statePath) {
  const p = resolve(statePath);
  if (!existsSync(p)) return null;
  let st;
  try {
    st = JSON.parse(readFileSync(p, "utf8"));
  } catch (e) {
    throw new Error(`corrupt audit state file ${p}: ${e.message}`);
  }
  if (!isPlainObject(st) || st.kind !== AUDIT_STATE_KIND) {
    throw new Error(`invalid audit state file ${p}`);
  }
  return st;
}

export function saveAuditState(statePath, state) {
  const p = resolve(statePath);
  mkdirSync(dirname(p), { recursive: true });
  writeAtomic(p, `${JSON.stringify({ kind: AUDIT_STATE_KIND, ...state }, null, 2)}\n`, 0o600);
}

export function appendAuditRecords(storePath, records) {
  if (!records || records.length === 0) return;
  const p = resolve(storePath);
  mkdirSync(dirname(p), { recursive: true });
  const chunk = `${records.map((r) => JSON.stringify(r)).join("\n")}\n`;
  appendFileSync(p, chunk, { encoding: "utf8", mode: 0o644 });
}

// ---------------------------------------------------------------------------
// Zero-dep JSON-RPC client (works with HTTP URL or EIP-1193/ethers provider)
// ---------------------------------------------------------------------------

export function createRpcClient(rpc, { fetchImpl = globalThis.fetch, timeoutMs = 15_000 } = {}) {
  if (rpc && typeof rpc === "object") {
    if (typeof rpc.request === "function") {
      return { call: (method, params = []) => rpc.request({ method, params }) };
    }
    if (typeof rpc.send === "function") {
      return { call: (method, params = []) => rpc.send(method, params) };
    }
    throw new TypeError("rpc object must expose request({ method, params }) or send(method, params)");
  }
  if (typeof rpc !== "string" || !/^https?:\/\//i.test(rpc)) {
    throw new Error("rpc must be an http(s):// URL or an EIP-1193/ethers provider");
  }
  if (typeof fetchImpl !== "function") throw new Error("fetch is not available in this runtime");
  let nextId = 1;
  return {
    async call(method, params = []) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs);
      try {
        const res = await fetchImpl(rpc, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: nextId++, method, params }),
          signal: ctrl.signal,
        });
        if (!res.ok) {
          throw new Error(`RPC HTTP ${res.status} for ${method}`);
        }
        const body = await res.json();
        if (body.error) {
          throw new Error(`RPC ${method} error (${body.error.code}): ${body.error.message}`);
        }
        return body.result;
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Main indexer: poll RPC (or ingest offline raw logs) -> verify PQ -> store -> sink
// ---------------------------------------------------------------------------

export async function indexGatewayEvents({
  rpc = null,
  rawLogs = null,
  gateway,
  chainId = null,
  fromBlock = null,
  toBlock = null,
  confirmations = 0,
  chunkSize = 2000,
  includeTimestamps = true,
  docs = [],
  docIndex = null,
  isRevoked = null,
  storePath = null,
  statePath = null,
  sink = null,
  events = null,
  fetchImpl = globalThis.fetch,
  now = () => new Date().toISOString(),
} = {}) {
  if (!rpc && !Array.isArray(rawLogs)) {
    throw new Error("indexGatewayEvents requires either rpc (URL/provider) or rawLogs[]");
  }
  const gw = normalizeAddress(gateway, "gateway");
  if (!Number.isInteger(confirmations) || confirmations < 0) {
    throw new Error("confirmations must be a non-negative integer");
  }
  if (!Number.isInteger(chunkSize) || chunkSize < 1) {
    throw new Error("chunkSize must be a positive integer");
  }

  const client = rpc ? createRpcClient(rpc, { fetchImpl }) : null;
  let resolvedChainId = chainId != null ? String(chainId) : null;
  if (client) {
    const rpcChainId = String(BigInt(await client.call("eth_chainId", [])));
    if (resolvedChainId != null && resolvedChainId !== rpcChainId) {
      throw new Error(`RPC chainId is ${rpcChainId}, expected ${resolvedChainId}`);
    }
    resolvedChainId = rpcChainId;
  }
  if (!resolvedChainId) {
    throw new Error("chainId is required when indexing offline rawLogs");
  }

  const resolvedStatePath = statePath ? resolve(statePath) : (storePath ? defaultStatePath(storePath) : null);
  const prevState = resolvedStatePath ? loadAuditState(resolvedStatePath) : null;
  if (prevState) {
    if (prevState.chainId !== resolvedChainId || prevState.gateway !== gw) {
      throw new Error(
        `audit store state is bound to chain ${prevState.chainId} gateway ${prevState.gateway}, refusing to mix with chain ${resolvedChainId} gateway ${gw}`,
      );
    }
  }

  const existingRecords = storePath ? loadAuditStore(storePath) : [];
  const existingByKey = new Map(existingRecords.map((r) => [r.eventKey, r]));
  const syncedSinkKeys = new Map(Object.entries(prevState?.sinkSynced ?? {}));

  const resolvedDocs = docIndex ?? loadAuditDocuments(docs, {
    chainId: resolvedChainId,
    gateway: gw,
    isRevoked,
  });

  // Validate optional event-name filter
  let topicFilter = null;
  if (Array.isArray(events) && events.length > 0) {
    topicFilter = events.map((name) => {
      const spec = EVENT_BY_NAME.get(name);
      if (!spec) throw new Error(`unknown gateway event "${name}"`);
      return spec.topic0;
    });
  }

  let logs = [];
  let startBlock = 0;
  let endBlock = 0;

  if (client) {
    const latestHex = await client.call("eth_blockNumber", []);
    const latest = parseHexQuantity(latestHex, "eth_blockNumber");
    const safeHead = Math.max(0, latest - confirmations);
    startBlock = fromBlock != null
      ? parseHexQuantity(fromBlock, "fromBlock")
      : (prevState?.lastBlock != null ? prevState.lastBlock + 1 : 0);
    endBlock = toBlock != null ? Math.min(parseHexQuantity(toBlock, "toBlock"), safeHead) : safeHead;

    if (startBlock <= endBlock) {
      for (let b = startBlock; b <= endBlock; b += chunkSize) {
        const hi = Math.min(endBlock, b + chunkSize - 1);
        const filter = {
          address: gw,
          fromBlock: `0x${b.toString(16)}`,
          toBlock: `0x${hi.toString(16)}`,
        };
        if (topicFilter) filter.topics = [topicFilter];
        const batch = await client.call("eth_getLogs", [filter]);
        if (Array.isArray(batch)) logs.push(...batch);
      }
    }
  } else {
    logs = rawLogs;
    const nums = logs.filter((l) => l && l.blockNumber != null).map((l) => parseHexQuantity(l.blockNumber, "blockNumber"));
    startBlock = fromBlock != null ? parseHexQuantity(fromBlock, "fromBlock") : (nums.length ? Math.min(...nums) : 0);
    endBlock = toBlock != null ? parseHexQuantity(toBlock, "toBlock") : (nums.length ? Math.max(...nums) : 0);
  }

  const blockTimeCache = new Map();
  const resolveTimestamp = async (blockNum) => {
    if (!client || !includeTimestamps || blockNum == null) return null;
    if (blockTimeCache.has(blockNum)) return blockTimeCache.get(blockNum);
    const blk = await client.call("eth_getBlockByNumber", [`0x${blockNum.toString(16)}`, false]);
    const ts = blk?.timestamp != null ? parseHexQuantity(blk.timestamp, "block.timestamp") : null;
    blockTimeCache.set(blockNum, ts);
    return ts;
  };

  const indexedAt = typeof now === "function" ? now() : String(now);
  const toAppend = [];
  let scannedLogs = 0;
  let indexed = 0;
  let upgraded = 0;
  let skipped = 0;

  // 1. Check whether any previously indexed "unmatched" record can now be enriched
  //    by newly available verified PQ documents.
  for (const prev of existingRecords) {
    if (prev.pqStatus !== "unmatched") continue;
    const rebuilt = buildAuditRecord(
      {
        event: prev.event,
        gateway: prev.gateway,
        blockNumber: prev.blockNumber,
        blockHash: prev.blockHash,
        txHash: prev.txHash,
        txIndex: prev.txIndex,
        logIndex: prev.logIndex,
        timestamp: prev.timestamp,
        actionName: prev.actionName,
        actionTier: prev.actionTier,
        args: prev.args,
      },
      { chainId: resolvedChainId, docIndex: resolvedDocs, indexedAt },
    );
    if (rebuilt.pqStatus === "verified") {
      rebuilt.revision = (prev.revision ?? 1) + 1;
      existingByKey.set(rebuilt.eventKey, rebuilt);
      toAppend.push(rebuilt);
      upgraded++;
    }
  }

  // 2. Decode & correlate newly fetched logs.
  for (const rawLog of logs) {
    if (!rawLog || rawLog.removed) continue;
    if (rawLog.address && normalizeAddress(rawLog.address, "log.address") !== gw) continue;
    const decoded = decodeGatewayLog(rawLog);
    if (!decoded) continue;
    scannedLogs++;
    if (decoded.timestamp == null) {
      decoded.timestamp = await resolveTimestamp(decoded.blockNumber);
    }
    const record = buildAuditRecord(decoded, {
      chainId: resolvedChainId,
      docIndex: resolvedDocs,
      indexedAt,
    });
    const prev = existingByKey.get(record.eventKey);
    if (prev) {
      if (prev.pqStatus === "unmatched" && record.pqStatus === "verified") {
        record.revision = (prev.revision ?? 1) + 1;
        existingByKey.set(record.eventKey, record);
        toAppend.push(record);
        upgraded++;
      } else {
        skipped++;
      }
      continue;
    }
    existingByKey.set(record.eventKey, record);
    toAppend.push(record);
    indexed++;
  }

  if (storePath && toAppend.length > 0) {
    appendAuditRecords(storePath, toAppend);
  }

  // 3. Optionally file new/upgraded (or previously unsynced) records into sink (e.g. zgres).
  let sinkIngested = 0;
  const sinkErrors = [];
  if (sink && typeof sink.ingest === "function") {
    const candidates = [...existingByKey.values()].filter((rec) => {
      const synced = syncedSinkKeys.get(rec.eventKey);
      return !synced || synced.pqStatus !== rec.pqStatus;
    });
    for (const rec of candidates) {
      try {
        const res = await sink.ingest(rec);
        syncedSinkKeys.set(rec.eventKey, {
          pqStatus: rec.pqStatus,
          noteId: res?.note_id ?? res?.noteId ?? null,
          syncedAt: indexedAt,
        });
        sinkIngested++;
      } catch (e) {
        sinkErrors.push({ eventKey: rec.eventKey, sourceUri: rec.sourceUri, error: e.message });
      }
    }
  }

  if (resolvedStatePath) {
    const prevLast = prevState?.lastBlock ?? -1;
    const nextLast = Math.max(prevLast, endBlock);
    saveAuditState(resolvedStatePath, {
      chainId: resolvedChainId,
      gateway: gw,
      lastBlock: nextLast,
      totalRecords: existingByKey.size,
      updatedAt: indexedAt,
      sinkSynced: Object.fromEntries(syncedSinkKeys),
    });
  }

  return {
    chainId: resolvedChainId,
    gateway: gw,
    fromBlock: startBlock,
    toBlock: endBlock,
    scannedLogs,
    indexed,
    upgraded,
    skipped,
    totalRecords: existingByKey.size,
    sinkIngested,
    sinkErrors,
    records: toAppend,
    diagnostics: resolvedDocs.diagnostics,
  };
}

// ---------------------------------------------------------------------------
// Citation & Timeline Query Engine ("why was this frozen?")
// ---------------------------------------------------------------------------

function makeCitation(rec, id) {
  return {
    id,
    sourceUri: rec.sourceUri,
    eventKey: rec.eventKey,
    event: rec.event,
    chainId: rec.chainId,
    gateway: rec.gateway,
    blockNumber: rec.blockNumber,
    txHash: rec.txHash,
    logIndex: rec.logIndex,
    timestampIso: rec.timestampIso,
    intentId: rec.intentId,
    actionName: rec.actionName,
    pqFingerprint: rec.pqFingerprint,
    pqAttestation: rec.pqAttestation,
    pqStatus: rec.pqStatus,
    reason: rec.pqDoc?.reason ?? null,
    evidence: rec.pqDoc?.evidence ?? [],
  };
}

// Group IntentProposed / IntentApproved / IntentVetoed / AgentActionExecuted
// events into chronological per-intent case timelines.
export function buildIntentTimelines(records) {
  const byIntent = new Map();
  const sorted = [...records].sort((a, b) => (
    (a.blockNumber ?? 0) - (b.blockNumber ?? 0)
    || (a.txIndex ?? 0) - (b.txIndex ?? 0)
    || (a.logIndex ?? 0) - (b.logIndex ?? 0)
  ));

  for (const rec of sorted) {
    if (!rec.intentId) continue;
    let entry = byIntent.get(rec.intentId);
    if (!entry) {
      entry = {
        intentId: rec.intentId,
        chainId: rec.chainId,
        gateway: rec.gateway,
        status: "unknown",
        actionName: null,
        actionTier: null,
        token: null,
        from: null,
        to: null,
        amount: null,
        onchainId: null,
        operator: null,
        operatorPqFingerprint: null,
        pqAttestation: null,
        pqStatus: null,
        onChainPqVerified: false,
        onChainPqDualAuth: null,
        reason: null,
        evidence: [],
        proposed: null,
        approvals: [],
        veto: null,
        executed: null,
        events: [],
      };
      byIntent.set(rec.intentId, entry);
    }
    entry.events.push(rec);

    if (rec.event === "IntentPqVerified") {
      entry.onChainPqVerified = true;
      entry.onChainPqDualAuth = Boolean(rec.args.dualAuth);
      entry.operator ??= rec.args.operator;
      entry.operatorPqFingerprint ??= rec.pqFingerprint;
    } else if (rec.event === "ApprovalPqVerified") {
      const g = rec.args.guardian?.toLowerCase();
      if (rec.args.decision === 0) {
        const match = entry.approvals.find((a) => a.guardian?.toLowerCase() === g);
        if (match) {
          match.onChainPqVerified = true;
          match.onChainPqDualAuth = Boolean(rec.args.dualAuth);
        }
      } else if (entry.veto && entry.veto.guardian?.toLowerCase() === g) {
        entry.veto.onChainPqVerified = true;
        entry.veto.onChainPqDualAuth = Boolean(rec.args.dualAuth);
      }
    } else if (rec.event === "IntentProposed") {
      entry.proposed = rec;
      if (entry.status === "unknown") entry.status = "proposed";
      entry.actionName ??= rec.actionName;
      entry.actionTier ??= rec.actionTier;
      entry.token ??= rec.args.token;
      entry.operator ??= rec.args.operator;
      entry.operatorPqFingerprint ??= rec.pqFingerprint;
      entry.pqAttestation ??= rec.pqAttestation;
      entry.pqStatus = rec.pqStatus;
      if (rec.pqDoc) {
        entry.reason = rec.pqDoc.reason;
        entry.evidence = rec.pqDoc.evidence;
        if (rec.pqDoc.intent) {
          entry.from ??= rec.pqDoc.intent.from;
          entry.to ??= rec.pqDoc.intent.to;
          entry.amount ??= rec.pqDoc.intent.amount;
          entry.onchainId ??= rec.pqDoc.intent.onchainId;
        }
      }
    } else if (rec.event === "IntentApproved") {
      entry.approvals.push({
        guardian: rec.args.guardian,
        pqFingerprint: rec.pqFingerprint,
        pqAttestation: rec.pqAttestation,
        pqStatus: rec.pqStatus,
        approvalsCount: rec.args.approvals,
        reason: rec.pqDoc?.reason ?? null,
        evidence: rec.pqDoc?.evidence ?? [],
        blockNumber: rec.blockNumber,
        txHash: rec.txHash,
        logIndex: rec.logIndex,
        sourceUri: rec.sourceUri,
        record: rec,
      });
    } else if (rec.event === "IntentVetoed") {
      entry.status = "vetoed";
      entry.veto = {
        guardian: rec.args.guardian,
        pqFingerprint: rec.pqFingerprint,
        pqAttestation: rec.pqAttestation,
        pqStatus: rec.pqStatus,
        reason: rec.pqDoc?.reason ?? null,
        evidence: rec.pqDoc?.evidence ?? [],
        blockNumber: rec.blockNumber,
        txHash: rec.txHash,
        logIndex: rec.logIndex,
        sourceUri: rec.sourceUri,
        record: rec,
      };
    } else if (rec.event === "AgentActionExecuted") {
      entry.status = "executed";
      entry.executed = rec;
      entry.actionName = rec.actionName;
      entry.actionTier = rec.actionTier;
      entry.token = rec.args.token;
      entry.from = rec.args.from;
      entry.to = rec.args.to;
      entry.amount = rec.args.amount;
      entry.onchainId = rec.args.onchainId;
      entry.operator = rec.args.operator;
      entry.operatorPqFingerprint = rec.pqFingerprint;
      entry.pqAttestation = rec.pqAttestation;
      if (rec.pqStatus === "verified" || entry.pqStatus !== "verified") {
        entry.pqStatus = rec.pqStatus;
      }
      if (rec.pqDoc) {
        entry.reason = rec.pqDoc.reason;
        entry.evidence = rec.pqDoc.evidence;
      }
    }
  }

  return [...byIntent.values()];
}

function recordMatchesAddress(rec, addr) {
  const a = addr.toLowerCase();
  const fields = [
    rec.gateway,
    rec.args?.token,
    rec.args?.from,
    rec.args?.to,
    rec.args?.onchainId,
    rec.args?.operator,
    rec.args?.guardian,
    rec.args?.by,
    rec.pqDoc?.intent?.from,
    rec.pqDoc?.intent?.to,
    rec.pqDoc?.intent?.token,
    rec.pqDoc?.intent?.onchainId,
  ];
  return fields.some((v) => typeof v === "string" && v.toLowerCase() === a);
}

function recordMatchesFingerprint(rec, fp) {
  const want = normalizeFingerprint(fp);
  const candidates = [rec.pqFingerprint, rec.pqFingerprintBytes16?.slice(2), rec.pqDoc?.signer];
  return candidates.some((c) => {
    if (!c) return false;
    try { return normalizeFingerprint(c) === want; } catch { return false; }
  });
}

export function queryAuditRecords(records, {
  address = null,
  token = null,
  intentId = null,
  action = null,
  fingerprint = null,
  event = null,
  text = null,
} = {}) {
  const wantAddr = address ? normalizeAddress(address, "address") : null;
  const wantToken = token ? normalizeAddress(token, "token") : null;
  const wantIntent = intentId ? intentId.toLowerCase() : null;
  const wantAction = action ? actionByName(action).name : null;
  const wantEvent = event ? String(event) : null;
  const wantText = text ? String(text).toLowerCase().trim() : null;

  return records.filter((rec) => {
    if (wantAddr && !recordMatchesAddress(rec, wantAddr)) return false;
    if (wantToken) {
      const t = rec.args?.token ?? rec.pqDoc?.intent?.token;
      if (!t || t.toLowerCase() !== wantToken) return false;
    }
    if (wantIntent && (!rec.intentId || rec.intentId.toLowerCase() !== wantIntent)) return false;
    if (wantAction && rec.actionName !== wantAction) return false;
    if (wantEvent && rec.event !== wantEvent) return false;
    if (fingerprint && !recordMatchesFingerprint(rec, fingerprint)) return false;
    if (wantText) {
      const hay = [
        rec.event,
        rec.actionName,
        rec.pqDoc?.reason,
        ...(rec.pqDoc?.evidence ?? []).flatMap((e) => [e.label, e.digest]),
        rec.intentId,
        rec.txHash,
        rec.pqFingerprint,
        ...Object.values(rec.args ?? {}).map((v) => String(v)),
      ].filter(Boolean).join(" ").toLowerCase();
      if (!hay.includes(wantText)) return false;
    }
    return true;
  });
}

// Parse a natural-language compliance question like:
//   "why was 0x3333... frozen?"
//   "why was 0x4444... forced transfer executed?"
//   "show approvals for 0xabcd..."
function parseAuditQuestion(question) {
  const out = { address: null, intentId: null, actionGroup: null, keywords: [] };
  if (!question || typeof question !== "string") return out;
  const idMatch = question.match(/0x[0-9a-fA-F]{64}\b/);
  if (idMatch) out.intentId = idMatch[0].toLowerCase();
  const addrMatch = question.match(/0x[0-9a-fA-F]{40}\b/);
  if (addrMatch) out.address = addrMatch[0].toLowerCase();

  const lower = question.toLowerCase();
  if (/\bunfroz|unfreeze/.test(lower)) out.actionGroup = ["UNFREEZE_ADDRESS", "UNFREEZE_PARTIAL"];
  else if (/\bfroz|freeze/.test(lower)) out.actionGroup = ["FREEZE_ADDRESS", "FREEZE_PARTIAL", "UNFREEZE_ADDRESS", "UNFREEZE_PARTIAL"];
  else if (/\bunpaus/.test(lower)) out.actionGroup = ["UNPAUSE"];
  else if (/\bpaus/.test(lower)) out.actionGroup = ["PAUSE", "UNPAUSE"];
  else if (/\bforced[_\s-]?transfer|liquidat|seiz/.test(lower)) out.actionGroup = ["FORCED_TRANSFER"];
  else if (/\bmint\b/.test(lower)) out.actionGroup = ["MINT"];
  else if (/\bburn\b/.test(lower)) out.actionGroup = ["BURN"];
  else if (/\brecover/.test(lower)) out.actionGroup = ["RECOVER"];
  else if (/\bveto/.test(lower)) out.actionGroup = ["VETO"];
  else if (/\brevok|suspend/.test(lower)) out.actionGroup = ["SAFETY"];

  return out;
}

// Answer an audit question ("why was <address> frozen?") directly from the
// indexed records, producing a grounded narrative summary, chronological
// timeline cases, current freeze/pause state, and numbered verifiable citations.
export function explainAudit(records, {
  question = null,
  address = null,
  token = null,
  intentId = null,
  action = null,
  fingerprint = null,
} = {}) {
  const parsed = parseAuditQuestion(question);
  const effAddress = address ? normalizeAddress(address, "address") : parsed.address;
  const effIntentId = intentId ? intentId.toLowerCase() : parsed.intentId;
  const effToken = token ? normalizeAddress(token, "token") : null;
  const effAction = action ? actionByName(action).name : null;

  const timelines = buildIntentTimelines(records);

  const matchingCases = timelines.filter((c) => {
    if (effIntentId && c.intentId !== effIntentId) return false;
    if (effToken && c.token !== effToken) return false;
    if (effAction && c.actionName !== effAction) return false;
    if (effAddress) {
      const hit = [c.from, c.to, c.token, c.operator, c.onchainId, ...c.approvals.map((a) => a.guardian), c.veto?.guardian]
        .some((v) => v && v.toLowerCase() === effAddress);
      if (!hit) return false;
    }
    if (fingerprint) {
      const want = normalizeFingerprint(fingerprint);
      const fps = [c.operatorPqFingerprint, ...c.approvals.map((a) => a.pqFingerprint), c.veto?.pqFingerprint].filter(Boolean);
      if (!fps.some((f) => normalizeFingerprint(f) === want)) return false;
    }
    if (!effAction && parsed.actionGroup) {
      if (parsed.actionGroup[0] === "VETO") return c.status === "vetoed";
      if (parsed.actionGroup[0] === "SAFETY") return false;
      if (!parsed.actionGroup.includes(c.actionName)) return false;
    }
    return true;
  });

  const governanceEvents = records.filter((rec) => {
    if (rec.intentId) return false;
    if (effAddress && !recordMatchesAddress(rec, effAddress)) return false;
    if (effToken && rec.args?.token !== effToken) return false;
    if (fingerprint && !recordMatchesFingerprint(rec, fingerprint)) return false;
    if (parsed.actionGroup?.[0] === "SAFETY") {
      return rec.event === "OperatorSuspended" || rec.event === "PqIdentityRevoked" || rec.event === "GatewayPaused";
    }
    return Boolean(effAddress || effToken || fingerprint);
  });

  // Build deduplicated numbered citations in chronological order.
  const citationByKey = new Map();
  const citations = [];
  const cite = (rec) => {
    if (!rec) return "";
    let entry = citationByKey.get(rec.eventKey);
    if (!entry) {
      entry = makeCitation(rec, `[${citations.length + 1}]`);
      citationByKey.set(rec.eventKey, entry);
      citations.push(entry);
    }
    return entry.id;
  };

  // Compute current freeze state for an address if freeze/unfreeze events exist.
  let freezeState = null;
  if (effAddress) {
    let frozen = null;
    let partialFrozen = 0n;
    for (const c of matchingCases) {
      if (c.status !== "executed" || c.from !== effAddress) continue;
      if (c.actionName === "FREEZE_ADDRESS") frozen = true;
      else if (c.actionName === "UNFREEZE_ADDRESS") frozen = false;
      else if (c.actionName === "FREEZE_PARTIAL") partialFrozen += BigInt(c.amount ?? "0");
      else if (c.actionName === "UNFREEZE_PARTIAL") {
        const amt = BigInt(c.amount ?? "0");
        partialFrozen = amt >= partialFrozen ? 0n : partialFrozen - amt;
      }
    }
    if (frozen !== null || partialFrozen > 0n) {
      freezeState = { addressFrozen: frozen, partialFrozenAmount: partialFrozen.toString() };
    }
  }

  const lines = [];
  for (const c of matchingCases) {
    const primaryRec = c.executed ?? c.proposed ?? c.events[0];
    const cid = cite(primaryRec);
    const subjectPart = c.from && c.from !== ZERO_ADDRESS
      ? (c.to && c.to !== ZERO_ADDRESS ? `${c.from} -> ${c.to}` : c.from)
      : (c.to && c.to !== ZERO_ADDRESS ? c.to : c.token);
    const amountPart = c.amount && c.amount !== "0" ? ` amount=${c.amount}` : "";
    const reasonPart = c.reason
      ? `Reason: "${c.reason}"`
      : (c.pqStatus === "unmatched" ? "Reason unavailable (PQ document not yet matched)" : "Reason: (none)");
    const pqLabel = c.pqStatus === "verified"
      ? `PQ verified (${c.operatorPqFingerprint})`
      : `PQ status: ${c.pqStatus}`;
    const evidencePart = c.evidence.length > 0
      ? ` Evidence: ${c.evidence.map((e) => `${e.label}=${e.digest.slice(0, 16)}…`).join(", ")}.`
      : "";

    let line = `${c.actionName} (${c.status}) on token ${c.token} target ${subjectPart}${amountPart} at block ${primaryRec.blockNumber} by operator ${c.operator} [${pqLabel}]. ${reasonPart}.${evidencePart} ${cid}`;

    if (c.approvals.length > 0) {
      const appParts = c.approvals.map((a) => {
        const aid = cite(a.record);
        const aReason = a.reason ? ` "${a.reason}"` : "";
        return `${a.guardian} (${a.pqStatus}${a.pqFingerprint ? ` ${a.pqFingerprint}` : ""}${aReason}) ${aid}`;
      });
      line += ` Approved by: ${appParts.join("; ")}.`;
    }
    if (c.veto) {
      const vid = cite(c.veto.record);
      const vReason = c.veto.reason ? ` "${c.veto.reason}"` : "";
      line += ` Vetoed by: ${c.veto.guardian} (${c.veto.pqStatus}${c.veto.pqFingerprint ? ` ${c.veto.pqFingerprint}` : ""}${vReason}) ${vid}.`;
    }
    lines.push(line);
  }

  for (const g of governanceEvents) {
    const gid = cite(g);
    lines.push(`${g.event} at block ${g.blockNumber} (tx ${g.txHash}) ${gid}`);
  }

  const summary = lines.length > 0
    ? lines.join("\n")
    : "No matching ERC-3643 gateway audit records found.";

  return {
    question: question ?? null,
    filter: { address: effAddress, token: effToken, intentId: effIntentId, action: effAction, fingerprint },
    freezeState,
    summary,
    cases: matchingCases.map(({ events: _ev, ...rest }) => ({
      ...rest,
      approvals: rest.approvals.map(({ record: _r, ...a }) => a),
      veto: rest.veto ? (({ record: _r, ...v }) => v)(rest.veto) : null,
      proposed: rest.proposed ? makeCitation(rest.proposed, citationByKey.get(rest.proposed.eventKey)?.id ?? null) : null,
      executed: rest.executed ? makeCitation(rest.executed, citationByKey.get(rest.executed.eventKey)?.id ?? null) : null,
    })),
    governanceEvents: governanceEvents.map((g) => makeCitation(g, citationByKey.get(g.eventKey)?.id ?? null)),
    citations,
  };
}

// ---------------------------------------------------------------------------
// zgres Audit Store Sink (`POST /v1/memories/ingest`) & Recall (`POST /v1/memories/recall`)
// ---------------------------------------------------------------------------
// Matches zgres's strict Zod schemas in packages/api/src/server.ts:
//   IngestRequest: { content, summary?, source_uri?, initial_tags?, tier_hint?, ring_hint? }
//   RecallRequest: { query, max_hops?, max_forks?, token_budget?, fidelity?, include_governance_trace? }

function sanitizeTag(tag) {
  const s = String(tag).trim().toLowerCase();
  if (!s) return null;
  return s.length <= 64 ? s : s.slice(0, 64);
}

// Format a correlated audit record into a strict zgres IngestRequest payload.
export function formatZgresNote(record, { ringHint = "core", tierHint = 2 } = {}) {
  if (!record || record.kind !== AUDIT_RECORD_KIND) {
    throw new TypeError("formatZgresNote requires an audit record");
  }
  if (!ZGRES_RINGS.includes(ringHint)) {
    throw new Error(`ringHint must be one of ${ZGRES_RINGS.join(", ")}`);
  }
  if (tierHint !== 0 && tierHint !== 1 && tierHint !== 2) {
    throw new Error("tierHint must be 0, 1, or 2");
  }

  const a = record.args || {};
  const lines = [];

  if (record.event === "AgentActionExecuted" || record.event === "IntentProposed") {
    const verb = record.event === "AgentActionExecuted" ? "executed" : "proposed";
    const subject = a.from && a.from !== ZERO_ADDRESS
      ? `address ${a.from}`
      : (a.to && a.to !== ZERO_ADDRESS ? `recipient ${a.to}` : `token ${a.token}`);
    lines.push(`ERC-3643 ${record.event}: ${record.actionName} ${verb} on token ${a.token} affecting ${subject}.`);
    if (a.from && a.from !== ZERO_ADDRESS) lines.push(`From: ${a.from}`);
    if (a.to && a.to !== ZERO_ADDRESS) lines.push(`To: ${a.to}`);
    if (a.amount && a.amount !== "0") lines.push(`Amount: ${a.amount}`);
    if (a.onchainId && a.onchainId !== ZERO_ADDRESS) lines.push(`ONCHAINID: ${a.onchainId}`);
    lines.push(`Operator: ${a.operator} (PQ fingerprint: ${record.pqFingerprint ?? a.pqFingerprint})`);
  } else if (record.event === "IntentApproved" || record.event === "IntentVetoed") {
    const verb = record.event === "IntentApproved" ? "approved" : "vetoed";
    lines.push(`ERC-3643 ${record.event}: guardian ${a.guardian} ${verb} intent ${record.intentId}.`);
    lines.push(`Guardian: ${a.guardian} (PQ fingerprint: ${record.pqFingerprint ?? "none (classical)"})`);
    if (a.approvals != null) lines.push(`Approval count: ${a.approvals}`);
  } else {
    lines.push(`ERC-3643 ${record.event} on gateway ${record.gateway}.`);
    for (const [k, v] of Object.entries(a)) lines.push(`${k}: ${v}`);
  }

  lines.push(`Chain: ${record.chainId} | Gateway: ${record.gateway} | Block: ${record.blockNumber}${record.timestampIso ? ` (${record.timestampIso})` : ""}`);
  lines.push(`Transaction: ${record.txHash} (logIndex ${record.logIndex})`);
  if (record.intentId) lines.push(`Intent ID: ${record.intentId}`);
  if (record.pqAttestation) lines.push(`PQ Attestation: ${record.pqAttestation} (status: ${record.pqStatus})`);
  if (record.pqDoc) {
    lines.push(`PQ Signer: ${record.pqDoc.signer} (issuedAt: ${record.pqDoc.issuedAt})`);
    lines.push(`Reason: ${record.pqDoc.reason || "(none)"}`);
    if (record.pqDoc.evidence?.length > 0) {
      lines.push("Evidence:");
      for (const e of record.pqDoc.evidence) {
        lines.push(`  - ${e.label}: ${e.digest}`);
      }
    }
  } else if (record.pqError) {
    lines.push(`PQ Verification Error: ${record.pqError}`);
  }
  lines.push(`Citation URI: ${record.sourceUri}`);

  const content = lines.join("\n").replace(/\u0000/g, "");
  const rawSummary = record.pqDoc?.reason
    ? `${record.event}${record.actionName ? ` ${record.actionName}` : ""} (${a.from && a.from !== ZERO_ADDRESS ? a.from : (a.token ?? a.guardian ?? record.gateway)}): ${record.pqDoc.reason}`
    : `${record.event}${record.actionName ? ` ${record.actionName}` : ""} at block ${record.blockNumber} (${record.pqStatus})`;
  const summary = rawSummary.replace(/\u0000/g, "").trim().slice(0, 500);

  const rawTags = [
    "erc3643",
    "keyflower-audit",
    `chain:${record.chainId}`,
    `event:${record.event}`,
    `pq:${record.pqStatus}`,
    record.actionName ? `action:${record.actionName}` : null,
    record.actionTier ? `tier:${record.actionTier}` : null,
    a.token ? `token:${a.token}` : null,
    a.from && a.from !== ZERO_ADDRESS ? `from:${a.from}` : null,
    a.to && a.to !== ZERO_ADDRESS ? `to:${a.to}` : null,
    a.operator ? `operator:${a.operator}` : null,
    a.guardian ? `guardian:${a.guardian}` : null,
    record.intentId ? `intent:${record.intentId.slice(0, 18)}` : null,
    record.pqFingerprintBytes16 && record.pqFingerprintBytes16 !== ZERO_BYTES16
      ? `fp:${record.pqFingerprintBytes16.slice(2)}`
      : null,
  ];
  const initial_tags = [...new Set(rawTags.filter(Boolean).map(sanitizeTag).filter(Boolean))].slice(0, 32);

  return {
    content,
    summary,
    source_uri: record.sourceUri,
    initial_tags,
    tier_hint: tierHint,
    ring_hint: ringHint,
  };
}

// Parse a Server-Sent Events (SSE) text stream from zgres `POST /v1/memories/recall`.
export function parseZgresRecallSse(sseText) {
  const events = [];
  let text = "";
  let traversalTrace = null;
  let governanceStatus = null;
  let complete = null;
  let error = null;

  const blocks = String(sseText).split(/\r?\n\r?\n/);
  for (const block of blocks) {
    if (!block.trim()) continue;
    let eventName = "message";
    const dataLines = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("event:")) eventName = line.slice(6).trim();
      else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
    }
    if (dataLines.length === 0) continue;
    let data;
    try { data = JSON.parse(dataLines.join("\n")); } catch { data = dataLines.join("\n"); }
    events.push({ event: eventName, data });
    if (eventName === "delta" && typeof data?.token === "string") text += data.token;
    else if (eventName === "traversal_trace") traversalTrace = data;
    else if (eventName === "governance_status") governanceStatus = data;
    else if (eventName === "complete") complete = data;
    else if (eventName === "error") error = data;
  }

  return {
    answer: text,
    citationIds: complete?.citation_ids ?? [],
    contextNoteIds: complete?.context_note_ids ?? [],
    finishReason: complete?.finish_reason ?? null,
    governanceStatus,
    traversalTrace,
    error,
    events,
  };
}

// Create a zero-dependency zgres REST sink & recall client.
export function createZgresSink({
  baseUrl,
  apiKey,
  ringHint = "core",
  tierHint = 2,
  fetchImpl = globalThis.fetch,
  timeoutMs = 30_000,
} = {}) {
  if (typeof baseUrl !== "string" || !/^https?:\/\//i.test(baseUrl)) {
    throw new Error("zgres baseUrl must be an http(s):// URL");
  }
  if (typeof apiKey !== "string" || apiKey.trim().length === 0) {
    throw new Error("zgres apiKey (Bearer token) is required");
  }
  if (typeof fetchImpl !== "function") throw new Error("fetch is not available in this runtime");
  const root = baseUrl.replace(/\/+$/, "");

  const post = async (path, body, { expectSse = false } = {}) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetchImpl(`${root}${path}`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiKey}`,
          "content-type": "application/json",
          accept: expectSse ? "text/event-stream" : "application/json",
        },
        body: JSON.stringify(body),
        signal: ctrl.signal,
      });
      if (!res.ok) {
        const errBody = await res.text().catch(() => "");
        throw new Error(`zgres ${path} HTTP ${res.status}: ${errBody.slice(0, 300)}`);
      }
      return expectSse ? await res.text() : await res.json();
    } finally {
      clearTimeout(timer);
    }
  };

  return {
    async health() {
      const res = await fetchImpl(`${root}/healthz`);
      if (!res.ok) throw new Error(`zgres /healthz HTTP ${res.status}`);
      return res.json();
    },

    async ingest(record) {
      const payload = formatZgresNote(record, { ringHint, tierHint });
      return post("/v1/memories/ingest", payload);
    },

    async recall(query, { maxHops = 3, maxForks = 4, tokenBudget = 1200, includeGovernanceTrace = true } = {}) {
      if (typeof query !== "string" || !query.trim()) throw new Error("recall query must be a non-empty string");
      const sse = await post(
        "/v1/memories/recall",
        {
          query,
          max_hops: maxHops,
          max_forks: maxForks,
          token_budget: tokenBudget,
          include_governance_trace: includeGovernanceTrace,
        },
        { expectSse: true },
      );
      return parseZgresRecallSse(sse);
    },
  };
}
