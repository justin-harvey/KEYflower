// KEYflower — Agent Wallet event indexer + post-quantum attestation audit
// (threat model F5 / F8, Agent Wallet M4 follow-up).
//
// KeyflowerSpendModule enforces budgets on-chain but does not verify ML-DSA-87
// there (F5): it only requires a non-zero `pqAttestation`. The PQ check happens
// at the desk and the relayer. So a leaked agent session key can spend within
// the remaining budget with NO post-quantum document behind it, and the chain
// alone cannot tell. This module closes the detection gap:
//
//   1. scan the module's events for one account over JSON-RPC (eth_getLogs,
//      adaptive block span for capped public RPCs, resumable cursor),
//   2. keep them in an append-only JSONL event cache,
//   3. load every ML-DSA-87 spend document and owner decision document from the
//      desk outbox (queued, sent, proposed, rejected, decisions/*) and verify
//      each signature,
//   4. cross-check: every SpendExecuted / SpendProposed must cite (pqAttestation)
//      a verified spend document whose fields, intentId and signer match the
//      event; every ProposalDecided must cite a verified owner decision; every
//      ProposalExecuted must follow an on-chain approval.
//
// Verdicts are recomputed from the cache on every run, so a document that
// reaches the outbox late upgrades its event without rewriting history.
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithm.

import { existsSync, readFileSync, readdirSync, mkdirSync, appendFileSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { writeAtomic } from "../src/fs.mjs";
import { keccakHex, normalizeAddress, fingerprintToBytes16 } from "./intent-core.mjs";
import { SPEND_ACTIONS, verifySpendIntent, verifySpendApproval } from "./wallet.mjs";

export const WALLET_AUDIT_EVENT_KIND = "keyflower/wallet-audit-event/v1";
export const WALLET_AUDIT_STATE_KIND = "keyflower/wallet-audit-state/v1";
export const WALLET_AUDIT_REPORT_KIND = "keyflower/wallet-audit-report/v1";
export const DEFAULT_LOG_SPAN = 2000;
export const MAX_CHUNKS_PER_RUN = 500;

const SPEND_DIRS = ["", "sent", "proposed", "rejected"];
const DECISION_DIRS = ["decisions", "decisions/done", "decisions/rejected"];
const SPEND_SUFFIX = ".spend.json";
const DECISION_SUFFIX = ".decision.json";
const THROTTLED = /rate.?limit|too many requests|429|exceeded|capacity/i;

// --------------------------------------------------------------- event table
//
// [name, [[field, type, indexed]...]] in Solidity declaration order. Every type
// is static, so decoding is word slicing.
const EVENT_DEFS = [
  ["ModuleInstalled", [["account", "address", 1], ["generation", "uint64"]]],
  ["ModuleUninstalled", [["account", "address", 1], ["generation", "uint64"]]],
  ["SessionSet", [["account", "address", 1], ["agent", "address", 1], ["pqFingerprint", "bytes16", 1],
    ["serial", "uint64"], ["expiresAt", "uint64"], ["maxIntentTtl", "uint64"], ["policyHash", "bytes32"]]],
  ["AgentSuspended", [["account", "address", 1], ["agent", "address", 1], ["pqFingerprint", "bytes16", 1]]],
  ["PqFingerprintRevoked", [["account", "address", 1], ["pqFingerprint", "bytes16", 1]]],
  ["AccountPaused", [["account", "address", 1], ["paused", "bool"]]],
  ["GasAllowanceSet", [["account", "address", 1], ["agent", "address", 1], ["serial", "uint64"], ["gasAllowance", "uint128"]]],
  ["SpendExecuted", [["account", "address", 1], ["agent", "address", 1], ["intentId", "bytes32", 1],
    ["pqFingerprint", "bytes16"], ["action", "uint8"], ["asset", "address"], ["to", "address"], ["amount", "uint256"],
    ["pqAttestation", "bytes32"], ["nonce", "uint64"]]],
  ["SpendProposed", [["account", "address", 1], ["agent", "address", 1], ["intentId", "bytes32", 1],
    ["pqFingerprint", "bytes16"], ["violations", "uint256"], ["action", "uint8"], ["asset", "address"], ["to", "address"],
    ["amount", "uint256"], ["pqAttestation", "bytes32"], ["nonce", "uint64"], ["deadline", "uint64"]]],
  ["ProposalApproved", [["account", "address", 1], ["intentId", "bytes32", 1], ["agent", "address", 1], ["bySignature", "bool"]]],
  ["ProposalRejected", [["account", "address", 1], ["intentId", "bytes32", 1], ["agent", "address", 1]]],
  ["ProposalDecided", [["account", "address", 1], ["intentId", "bytes32", 1],
    ["approve", "bool"], ["pqApprovalAttestation", "bytes32"], ["bySignature", "bool"]]],
  ["DecisionCoSignerSet", [["account", "address", 1], ["signer", "address", 1], ["serial", "uint64"]]],
  ["AgentPaymasterSet", [["account", "address", 1], ["paymaster", "address", 1], ["allowed", "bool"]]],
  ["AccountCapSet", [["account", "address", 1], ["asset", "address", 1], ["perWindow", "uint256"], ["windowSeconds", "uint64"]]],
  ["ProposalDecidedByCoSigner", [["account", "address", 1], ["intentId", "bytes32", 1], ["signer", "address", 1],
    ["serial", "uint64"], ["asset", "address"], ["allowanceLeft", "uint256"]]],
  ["ProposalExecuted", [["account", "address", 1], ["intentId", "bytes32", 1], ["agent", "address", 1],
    ["action", "uint8"], ["asset", "address"], ["to", "address"], ["amount", "uint256"]]],
];

export const WALLET_EVENTS = Object.freeze(EVENT_DEFS.map(([name, fields]) => {
  const signature = `${name}(${fields.map((f) => f[1]).join(",")})`;
  return Object.freeze({ name, signature, topic0: `0x${keccakHex(signature)}`, fields });
}));
const EVENT_BY_TOPIC = new Map(WALLET_EVENTS.map((e) => [e.topic0, e]));
export const WALLET_EVENT_BY_NAME = new Map(WALLET_EVENTS.map((e) => [e.name, e]));

function decodeWord(word, type) {
  const w = word.toLowerCase();
  switch (type) {
    case "address": return `0x${w.slice(24)}`;
    case "bytes32": return `0x${w}`;
    case "bytes16": return `0x${w.slice(0, 32)}`;
    case "bool": return BigInt(`0x${w}`) !== 0n;
    default: return BigInt(`0x${w}`).toString(); // uintN
  }
}

const hexBody = (h, label) => {
  const c = String(h ?? "").replace(/^0x/i, "");
  if (!/^[0-9a-f]*$/i.test(c) || c.length % 64 !== 0) throw new Error(`${label}: malformed hex`);
  return c;
};
const asNumber = (v) => (typeof v === "number" ? v : Number(BigInt(v)));

// Decode one raw eth_getLogs entry; null for a log this module does not emit.
export function decodeWalletLog(log) {
  const topics = Array.isArray(log?.topics) ? log.topics.map((t) => String(t).toLowerCase()) : [];
  const ev = EVENT_BY_TOPIC.get(topics[0]);
  if (!ev) return null;
  const indexed = ev.fields.filter((f) => f[2]);
  const plain = ev.fields.filter((f) => !f[2]);
  if (topics.length !== indexed.length + 1) throw new Error(`${ev.name}: expected ${indexed.length + 1} topics, got ${topics.length}`);
  const data = hexBody(log.data ?? "0x", `${ev.name} data`);
  if (data.length < plain.length * 64) throw new Error(`${ev.name}: short data`);
  const args = {};
  indexed.forEach(([n, t], i) => { args[n] = decodeWord(hexBody(topics[i + 1], `${ev.name} topic`), t); });
  plain.forEach(([n, t], i) => { args[n] = decodeWord(data.slice(i * 64, (i + 1) * 64), t); });
  const blockNumber = asNumber(log.blockNumber);
  const logIndex = asNumber(log.logIndex ?? log.index ?? 0);
  return {
    name: ev.name,
    address: String(log.address ?? "").toLowerCase(),
    blockNumber,
    logIndex,
    txHash: String(log.transactionHash ?? "").toLowerCase(),
    args,
  };
}

const eventKeyOf = (e) => `${e.blockNumber}:${e.logIndex}:${e.txHash}`;

// ------------------------------------------------------------ outbox loading

function listFiles(dir, suffix) {
  return existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith(suffix)).sort() : [];
}

// Load and verify every PQ document the desk wrote. Nothing is trusted from a
// bundle header: each signature is verified and the attestation is recomputed
// from the document itself.
export function loadOutboxAttestations(outbox, {
  chainId = null, module = null, account = null,
  deskFingerprint = null, ownerFingerprint = null, isRevoked = null,
} = {}) {
  const spends = new Map(); // pqAttestation -> { intentId, intent, fingerprint, fp16, reason, file }
  const decisions = new Map(); // pqApprovalAttestation -> { intentId, decision, fingerprint, reason, file }
  const problems = [];
  if (!outbox || !existsSync(outbox)) return { spends, decisions, problems, scanned: 0 };
  let scanned = 0;
  const read = (path) => JSON.parse(readFileSync(path, "utf8"));
  for (const d of SPEND_DIRS) {
    for (const f of listFiles(join(outbox, d), SPEND_SUFFIX)) {
      const file = join(d, f);
      scanned++;
      try {
        const b = read(join(outbox, file));
        const v = verifySpendIntent(b.doc, {
          expectFingerprint: deskFingerprint, isRevoked, expectChainId: chainId, expectModule: module, expectAccount: account,
        });
        if (b.pqAttestation && String(b.pqAttestation).toLowerCase() !== v.pqAttestation) throw new Error("bundle header pqAttestation does not match its document");
        if (b.intentId && String(b.intentId).toLowerCase() !== v.digest) throw new Error("bundle header intentId does not match its document");
        spends.set(v.pqAttestation, { intentId: v.digest, intent: v.intent, fingerprint: v.fingerprint, fp16: fingerprintToBytes16(v.fingerprint), reason: v.reason, file });
      } catch (e) {
        problems.push({ file, problem: e?.message ?? String(e) });
      }
    }
  }
  for (const d of DECISION_DIRS) {
    for (const f of listFiles(join(outbox, d), DECISION_SUFFIX)) {
      const file = join(d, f);
      scanned++;
      try {
        const b = read(join(outbox, file));
        const v = verifySpendApproval(b.doc, {
          expectFingerprint: ownerFingerprint, isRevoked, expectChainId: chainId, expectModule: module, expectAccount: account,
        });
        decisions.set(v.pqApprovalAttestation, { intentId: v.approval.intentId, decision: v.approval.decision, fingerprint: v.fingerprint, reason: v.reason, file });
      } catch (e) {
        problems.push({ file, problem: e?.message ?? String(e) });
      }
    }
  }
  return { spends, decisions, problems, scanned };
}

// ------------------------------------------------------------- cross-check

const ACTION_NAME = new Map(SPEND_ACTIONS.map((a) => [String(a.id), a.name]));

function compareSpend(ev, doc) {
  const a = ev.args, it = doc.intent;
  const diffs = [];
  if (a.intentId !== doc.intentId) diffs.push(`intentId ${a.intentId} vs document ${doc.intentId}`);
  if (a.pqFingerprint !== doc.fp16) diffs.push(`signer ${doc.fp16} is not the session's PQ identity ${a.pqFingerprint}`);
  if (a.account !== it.account) diffs.push(`account ${a.account} vs ${it.account}`);
  if (a.agent !== it.agent) diffs.push(`agent ${a.agent} vs ${it.agent}`);
  if (ACTION_NAME.get(a.action) !== it.action) diffs.push(`action ${ACTION_NAME.get(a.action) ?? a.action} vs ${it.action}`);
  if (a.asset !== it.asset) diffs.push(`asset ${a.asset} vs ${it.asset}`);
  if (a.to !== it.to) diffs.push(`to ${a.to} vs ${it.to}`);
  if (a.amount !== it.amount) diffs.push(`amount ${a.amount} vs ${it.amount}`);
  if (a.nonce !== it.nonce) diffs.push(`nonce ${a.nonce} vs ${it.nonce}`);
  if (a.deadline !== undefined && a.deadline !== it.deadline) diffs.push(`deadline ${a.deadline} vs ${it.deadline}`);
  return diffs;
}

// Severity: "alert" (money moved or a decision landed with no verified PQ
// document behind it: investigate, suspend the agent), "warn" (state the
// operator should look at), "ok", "info".
export function auditWalletEvents(events, attest, { deskFingerprint = null } = {}) {
  const deskFp16 = deskFingerprint ? fingerprintToBytes16(deskFingerprint) : null;
  const sorted = [...events].sort((x, y) => x.blockNumber - y.blockNumber || x.logIndex - y.logIndex);
  const approvedAt = new Map(); // intentId -> first approval position
  const proposedSeen = new Set();
  const proposalAttested = new Set(); // intentIds whose SpendProposed matched a verified document
  const pqDecided = new Set(); // intentIds with an attested APPROVE decision
  const records = [];
  for (const ev of sorted) {
    const a = ev.args;
    const r = { eventKey: eventKeyOf(ev), name: ev.name, blockNumber: ev.blockNumber, logIndex: ev.logIndex, txHash: ev.txHash, args: a };
    switch (ev.name) {
      case "SpendExecuted":
      case "SpendProposed": {
        const doc = attest.spends.get(a.pqAttestation);
        if (!doc) {
          Object.assign(r, { severity: "alert", code: "UNATTESTED_SPEND",
            detail: `${ev.name === "SpendExecuted" ? "money moved" : "a proposal was written"} citing pqAttestation ${a.pqAttestation}, but no verified ML-DSA-87 spend document in the desk outbox has it: a leaked session key, or a desk this audit does not watch` });
        } else {
          const diffs = compareSpend(ev, doc);
          Object.assign(r, diffs.length
            ? { severity: "alert", code: "ATTESTATION_MISMATCH", detail: diffs.join("; "), document: doc.file }
            : { severity: "ok", code: "ATTESTED", detail: `matches ${doc.file}`, document: doc.file, reason: doc.reason, signer: doc.fingerprint });
        }
        if (ev.name === "SpendProposed") {
          proposedSeen.add(a.intentId);
          if (r.code === "ATTESTED") proposalAttested.add(a.intentId);
        }
        break;
      }
      case "ProposalDecided": {
        const doc = attest.decisions.get(a.pqApprovalAttestation);
        if (!doc) {
          Object.assign(r, { severity: "alert", code: "UNATTESTED_DECISION",
            detail: `owner decision on ${a.intentId} cites pqApprovalAttestation ${a.pqApprovalAttestation}, but no verified ML-DSA-87 owner decision in the outbox has it` });
        } else {
          const diffs = [];
          if (doc.intentId !== a.intentId) diffs.push(`intentId ${a.intentId} vs document ${doc.intentId}`);
          if ((doc.decision === "APPROVE") !== a.approve) diffs.push(`on-chain ${a.approve ? "APPROVE" : "DENY"} vs document ${doc.decision}`);
          Object.assign(r, diffs.length
            ? { severity: "alert", code: "DECISION_MISMATCH", detail: diffs.join("; "), document: doc.file }
            : { severity: "ok", code: "ATTESTED", detail: `matches ${doc.file}`, document: doc.file, reason: doc.reason, signer: doc.fingerprint });
        }
        if (a.approve && !approvedAt.has(a.intentId)) approvedAt.set(a.intentId, r.eventKey);
        if (a.approve && r.code === "ATTESTED") pqDecided.add(a.intentId);
        break;
      }
      case "ProposalApproved":
        if (!approvedAt.has(a.intentId)) approvedAt.set(a.intentId, r.eventKey);
        Object.assign(r, { severity: "info", code: "APPROVED" });
        break;
      case "ProposalExecuted": {
        const approved = approvedAt.has(a.intentId);
        Object.assign(r, approved
          ? (pqDecided.has(a.intentId)
            ? { severity: "ok", code: "EXECUTED_AFTER_APPROVAL" }
            : { severity: "warn", code: "APPROVED_WITHOUT_PQ_DECISION", detail: `proposal ${a.intentId} was approved by the owner directly, with no ML-DSA-87 owner decision document behind it` })
          : proposedSeen.has(a.intentId)
            ? { severity: "alert", code: "EXECUTED_WITHOUT_APPROVAL", detail: `proposal ${a.intentId} executed with no approval event before it` }
            : { severity: "warn", code: "APPROVAL_OUT_OF_RANGE", detail: `proposal ${a.intentId} was proposed before the scanned range; scan from an earlier block to check it` });
        break;
      }
      case "SessionSet":
        Object.assign(r, deskFp16 && a.pqFingerprint !== deskFp16
          ? { severity: "warn", code: "SESSION_FOREIGN_PQ_IDENTITY", detail: `session for agent ${a.agent} binds PQ identity ${a.pqFingerprint}, not the pinned desk ${deskFp16}` }
          : { severity: "info", code: "SESSION_SET" });
        break;
      default:
        Object.assign(r, { severity: "info", code: ev.name.replace(/([a-z])([A-Z])/g, "$1_$2").toUpperCase() });
    }
    records.push(r);
  }
  const counts = { ok: 0, info: 0, warn: 0, alert: 0 };
  for (const r of records) counts[r.severity]++;
  const outboxProblems = attest.problems ?? [];
  return {
    kind: WALLET_AUDIT_REPORT_KIND,
    clean: counts.alert === 0,
    counts,
    // Money that moved: direct spends plus executed proposals. An executed
    // proposal counts as attested only if both its proposal and the owner's
    // APPROVE decision matched verified ML-DSA-87 documents.
    spends: records.filter((r) => r.name === "SpendExecuted" || r.name === "ProposalExecuted").length,
    attestedSpends: records.filter((r) => (r.name === "SpendExecuted" && r.code === "ATTESTED")
      || (r.name === "ProposalExecuted" && proposalAttested.has(r.args.intentId) && pqDecided.has(r.args.intentId))).length,
    alerts: records.filter((r) => r.severity === "alert"),
    warnings: [
      ...records.filter((r) => r.severity === "warn"),
      ...outboxProblems.map((p) => ({ severity: "warn", code: "OUTBOX_DOCUMENT_INVALID", detail: p.problem, document: p.file })),
    ],
    records,
  };
}

// ------------------------------------------------------------- RPC + store

export function rpcClientOf({ request = null, url = null, fetchImpl = globalThis.fetch, timeoutMs = 15_000 } = {}) {
  if (typeof request === "function") return (method, params) => request({ method, params });
  if (request && typeof request.send === "function") return (method, params) => request.send(method, params);
  if (typeof url !== "string" || !/^https?:\/\//i.test(url)) throw new Error("wallet audit needs an http(s) RPC URL or an EIP-1193 request function");
  let id = 1;
  return async (method, params) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: id++, method, params }), signal: ctrl.signal,
      });
      if (!res.ok) throw new Error(`RPC HTTP ${res.status} for ${method}`);
      const body = await res.json();
      if (body.error) throw new Error(`RPC ${method} error (${body.error.code}): ${body.error.message}`);
      return body.result;
    } finally {
      clearTimeout(timer);
    }
  };
}

const hexQty = (n) => `0x${BigInt(n).toString(16)}`;

// Scan module logs [fromBlock, toBlock]; the span shrinks to a provider's cap
// ("maximum of N blocks") and a throttled RPC stops the run early with the
// cursor kept, so the next run resumes where this one stopped.
export async function scanWalletLogs({ rpc, module, account = null, fromBlock, toBlock = null, span = DEFAULT_LOG_SPAN, maxChunks = MAX_CHUNKS_PER_RUN }) {
  const mod = normalizeAddress(module, "module");
  const head = toBlock == null ? Number(BigInt(await rpc("eth_blockNumber", []))) : Number(toBlock);
  const topics = account ? [null, `0x${normalizeAddress(account, "account").slice(2).padStart(64, "0")}`] : [];
  const events = [];
  let from = Number(fromBlock), chunks = 0, throttled = null;
  while (from <= head && chunks < maxChunks) {
    const to = Math.min(from + span - 1, head);
    let logs;
    try {
      logs = await rpc("eth_getLogs", [{ address: mod, fromBlock: hexQty(from), toBlock: hexQty(to), topics }]);
    } catch (e) {
      const msg = String(e?.error?.message ?? e?.message ?? e);
      const cap = msg.match(/maximum of (\d+) blocks|(\d+) block range|range (?:is )?(?:limited to|exceeds) (\d+)/i);
      const n = cap ? Number(cap[1] ?? cap[2] ?? cap[3]) : NaN;
      if (Number.isFinite(n) && n > 0 && n < span) { span = n; continue; }
      if (THROTTLED.test(msg)) { throttled = msg.slice(0, 120); break; }
      throw e;
    }
    for (const l of logs ?? []) {
      if (l.removed) continue;
      const d = decodeWalletLog(l);
      if (d) events.push(d);
    }
    from = to + 1;
    chunks++;
  }
  return { events, nextBlock: from, head, span, throttled, caughtUp: from > head };
}

export function defaultAuditStorePath(home, { chainId, module, account }) {
  return join(home, "wallet-audit", `${chainId}-${String(module).toLowerCase()}-${String(account ?? "all").toLowerCase()}.events.jsonl`);
}

export function loadEventCache(storePath) {
  const p = resolve(storePath);
  if (!existsSync(p)) return [];
  const byKey = new Map();
  readFileSync(p, "utf8").split(/\r?\n/).forEach((line, i) => {
    if (!line.trim()) return;
    let rec;
    try { rec = JSON.parse(line); } catch (e) { throw new Error(`corrupt JSONL in ${p} at line ${i + 1}: ${e.message}`); }
    if (rec?.kind !== WALLET_AUDIT_EVENT_KIND || !rec.event) throw new Error(`invalid wallet audit event in ${p} at line ${i + 1}`);
    byKey.set(eventKeyOf(rec.event), rec.event);
  });
  return [...byKey.values()];
}

function loadState(statePath) {
  if (!existsSync(statePath)) return null;
  const st = JSON.parse(readFileSync(statePath, "utf8"));
  if (st?.kind !== WALLET_AUDIT_STATE_KIND) throw new Error(`invalid wallet audit state ${statePath}`);
  return st;
}

// One audit run: scan new blocks into the cache, then re-verify everything.
export async function runWalletAudit({
  rpc, chainId, module, account = null, outbox = null, store = null,
  fromBlock = null, toBlock = null, span = DEFAULT_LOG_SPAN,
  deskFingerprint = null, ownerFingerprint = null, isRevoked = null,
}) {
  const call = typeof rpc === "function" ? rpc : rpcClientOf(rpc);
  const mod = normalizeAddress(module, "module");
  const acct = account ? normalizeAddress(account, "account") : null;
  const remoteChain = BigInt(await call("eth_chainId", [])).toString();
  if (chainId != null && String(chainId) !== remoteChain) throw new Error(`RPC is chain ${remoteChain}, expected ${chainId}`);
  const code = await call("eth_getCode", [mod, "latest"]);
  if (!code || code === "0x") throw new Error(`no contract code at module ${mod} on chain ${remoteChain}`);

  const storePath = store ? resolve(store) : null;
  const statePath = storePath ? `${storePath}.state.json` : null;
  const st = statePath ? loadState(statePath) : null;
  if (st && (st.chainId !== remoteChain || st.module !== mod || st.account !== acct)) {
    throw new Error(`audit store ${storePath} belongs to chain ${st.chainId} module ${st.module} account ${st.account}`);
  }
  const cached = storePath ? loadEventCache(storePath) : [];
  const start = fromBlock != null ? Number(fromBlock) : (st?.nextBlock ?? 0);
  const scan = await scanWalletLogs({ rpc: call, module: mod, account: acct, fromBlock: start, toBlock, span: st?.span && fromBlock == null ? Math.min(st.span, span) : span });

  const known = new Set(cached.map(eventKeyOf));
  const fresh = scan.events.filter((e) => !known.has(eventKeyOf(e)));
  if (storePath) {
    if (fresh.length) {
      mkdirSync(dirname(storePath), { recursive: true });
      appendFileSync(storePath, `${fresh.map((event) => JSON.stringify({ kind: WALLET_AUDIT_EVENT_KIND, event })).join("\n")}\n`, { mode: 0o644 });
    }
    const nextBlock = Math.max(scan.nextBlock, st?.nextBlock ?? 0);
    writeAtomic(statePath, `${JSON.stringify({ kind: WALLET_AUDIT_STATE_KIND, chainId: remoteChain, module: mod, account: acct, nextBlock, span: scan.span, updatedAt: new Date().toISOString() }, null, 2)}\n`, 0o644);
  }

  const attest = loadOutboxAttestations(outbox, { chainId: remoteChain, module: mod, account: acct, deskFingerprint, ownerFingerprint, isRevoked });
  const report = auditWalletEvents([...cached, ...fresh], attest, { deskFingerprint });
  return {
    ...report,
    chainId: remoteChain,
    module: mod,
    account: acct,
    scan: { from: start, to: scan.nextBlock - 1, head: scan.head, caughtUp: scan.caughtUp, span: scan.span, throttled: scan.throttled, newEvents: fresh.length },
    outbox: { path: outbox, documents: attest.scanned, spends: attest.spends.size, decisions: attest.decisions.size, invalid: attest.problems.length },
  };
}
