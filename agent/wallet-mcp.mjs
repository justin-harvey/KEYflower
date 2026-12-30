// KEYflower — Agent Wallet "wallet desk": a stdio MCP server that lets an AI
// agent pay and transfer from its owner's ERC-4337 / ERC-7579 smart account,
// within the owner's spend policy, without ever holding an EVM key (Agent Wallet M3).
//
//   agent (LLM) ──MCP──► kf mcp serve --policy …  (ML-KEM-1024 double ratchet,
//                        ML-DSA-87-pinned peer, deny-by-default tool allowlist)
//                ──stdio──► kf wallet serve       (this module: policy preflight,
//                                                  on-chain session check, nonce,
//                                                  ML-DSA-87-signed spend bundle)
//                ──outbox──► PQ-gated relayer     (contracts/scripts/wallet-relay.mjs:
//                                                  holds the session key, verifies the
//                                                  PQ doc BEFORE it signs EIP-712)
//                ──tx / UserOp──► KeyflowerSpendModule ──► smart account pays
//
// Tools: wallet_pay (native coin), wallet_transfer (ERC-20), wallet_call
// (allowlisted contract + selector) and wallet_status (budgets, nonce, pending
// approvals). One tool per action, so KEYflower's MCP policy decides which
// verified agent may even ask for which kind of spend (e.g. a peer may get
// wallet_status + wallet_pay but not wallet_call).
//
// Verdicts are the M1 ones. `refuse` signs nothing and consumes no nonce.
// `needs-approval` is signed and queued: the module turns it into a write-once
// owner proposal (Agent Wallet M2; owner approval over the tunnel is M4).
// `allow` is signed and queued for immediate execution.
//
// With a chain reader (`kf wallet serve --rpc URL`) the desk refuses to sign
// unless the on-chain session is active, bound to this desk's ML-DSA-87
// fingerprint and committed to this exact policy (policyHash); it takes the
// nonce from the chain and adds the module's own verdict (pause, revocation,
// real window spend) to the local one.
//
// Owner approvals (Agent Wallet M4). Started with `--owner <fingerprint>`, the
// desk also offers wallet_approvals (the pending over-limit requests, each the
// agent's own ML-DSA-87-signed spend document) and wallet_decide (accept the
// owner's ML-DSA-87-signed APPROVE / DENY document for one of them). The owner
// signs on their own machine; the desk only verifies against the pinned owner
// identity and queues a decision bundle for the decision relayer
// (contracts/scripts/wallet-relay.mjs relayDecisionBundle). The tunnel's tool
// policy gives these two tools to the owner's peer only, and even a peer that
// could call wallet_decide cannot forge the owner's PQ signature.
//
// Guards (agent/wallet-guards.mjs): before it signs, the desk refuses a payment
// that repeats an earlier one, and a request when too many wait for the owner.
//
// Zero runtime dependencies; no node:crypto, no algorithm names.

import { readFileSync, mkdirSync, existsSync, readdirSync, renameSync } from "node:fs";
import { join } from "node:path";
import { writeAtomic } from "../src/fs.mjs";
import { identityFingerprint } from "../keyflower.mjs";
import { answerMcp, serveMcpStdio } from "./mcp-stdio.mjs";
import { normalizeFingerprint } from "../identity.mjs";
import { evidenceDigest, fingerprintToBytes16, normalizeAddress, ZERO_ADDRESS, MAX_REASON_LEN } from "./intent-core.mjs";
import {
  SPEND_ACTIONS, NATIVE_ASSET, MAX_CALL_DATA_BYTES, SPEND_VIOLATIONS,
  normalizeSpendPolicy, normalizeSpendFields, spendPolicyHash, evaluateSpend, signSpendIntent,
  verifySpendIntent, verifySpendApproval, spentInWindow, violationsFromMask,
} from "./wallet.mjs";
import { normalizeGuards, guardArgs, guardState, guardFates, checkGuards, rememberSpend, openRequests, MAX_INVOICE_ID_LEN } from "./wallet-guards.mjs";

export const WALLET_DESK_SERVER_NAME = "keyflower-wallet";
export const WALLET_DESK_STATE_KIND = "keyflower/wallet-desk-state/v1";
export const SPEND_BUNDLE_KIND = "keyflower/agent-spend-bundle/v1";
export const SPEND_BUNDLE_SUFFIX = ".spend.json";
export const OUTBOX_DIRS = Object.freeze({ sent: "sent", proposed: "proposed", rejected: "rejected" });
export const DECISION_BUNDLE_KIND = "keyflower/agent-spend-decision-bundle/v1";
export const DECISION_BUNDLE_SUFFIX = ".decision.json";
// Under the outbox: decisions/ (queued), decisions/done (on-chain), decisions/rejected (+ .why).
export const DECISION_DIRS = Object.freeze({ queue: "decisions", done: "decisions/done", rejected: "decisions/rejected" });
export const DEFAULT_TTL_SEC = 300;
export const MIN_TTL_SEC = 30;
// A request over a limit waits for a person, so it stays open longer than a payment
// the relayer sends at once. The owner's policy (maxIntentTtlSeconds) is still the
// upper bound, less a minute: the relayer's or the chain's clock may be behind.
export const DEFAULT_APPROVAL_TTL_SEC = 24 * 3600;
const CLOCK_MARGIN_SEC = 60;
const MAX_STATE_BUNDLES = 512;
// wallet_approvals pages its answer: every request carries the agent's full
// signed spend document (an ML-DSA-87 signature plus up to 64 KiB of evidence).
export const APPROVALS_PAGE_DEFAULT = 50;
export const APPROVALS_PAGE_MAX = 100;
// A page also ends at this size: one tunnel line holds 512 KiB, and an MCP answer
// carries its content twice (text and structured).
const PAGE_BYTES = 110 * 1024;
const sizeOf = (o) => Buffer.byteLength(JSON.stringify(o), "utf8");

// Bundle file names travel between machines: a plain name, never a path.
export function isBundleName(kind, file) {
  const suffix = kind === "spend" ? SPEND_BUNDLE_SUFFIX : kind === "decision" ? DECISION_BUNDLE_SUFFIX : null;
  return suffix !== null && typeof file === "string" && file.length <= 200 && /^[\w-][\w.-]*$/.test(file) && file.endsWith(suffix);
}
const MAX_EVIDENCE_CONTENT = 64 * 1024;
// Placeholder attestation for the pre-signing on-chain preview: the module only
// checks that pqAttestation is non-zero, and the desk must not sign a doc it
// may then refuse.
const PREVIEW_ATTESTATION = `0x${"00".repeat(31)}01`;
const APPROVABLE = new Set(SPEND_VIOLATIONS.filter((v) => v.approvable).map((v) => v.code));

const DECISION_TEXT = {
  allow: "within every limit: queued for the relayer, executes as soon as it is submitted",
  "needs-approval": "over a limit or to a new payee: queued; on submission it becomes an on-chain proposal the account owner must approve",
};

// ---------------------------------------------------------------------------
// MCP tool definitions
// ---------------------------------------------------------------------------

const COMMON_PROPS = {
  reason: { type: "string", maxLength: MAX_REASON_LEN, description: "Why this payment is needed. Signed with the agent's post-quantum key and committed on-chain by hash. Required." },
  evidence: {
    type: "array",
    maxItems: 16,
    description: "Supporting evidence (invoice, quote, ticket), by {label, digest} (suite digest hex) or {label, content} (the desk stores the content and signs its digest).",
    items: { type: "object", properties: { label: { type: "string" }, digest: { type: "string" }, content: { type: "string" } }, required: ["label"] },
  },
  invoiceId: { type: "string", maxLength: MAX_INVOICE_ID_LEN, description: "The number on the invoice, whenever there is one. The same payee and invoiceId is never paid twice." },
  notDuplicateOf: { type: "string", description: "Only after a refusal as a repeat, and only if this really is another payment: the intentId of the earlier payment that the refusal named. Never set it to retry." },
  ttlSeconds: { type: "integer", minimum: MIN_TTL_SEC, description: "How long the signed intent stays valid (capped by the owner's policy). Leave it out unless the payment must lapse at a certain time: a payment that needs the owner's approval then gets more time by itself." },
};
const AMOUNT_DESC = "Amount in base units as a decimal string (wei for the native coin, the token's smallest unit for ERC-20).";

const TOOL_DEFS = {
  wallet_pay: {
    action: "PAY",
    description: "Pay native coin (AVAX on Avalanche) from the owner's smart account to a payee. Within the owner's limits it executes immediately; over a limit or to a new payee it waits for the owner's approval.",
    props: { to: { type: "string", description: "Payee address" }, amount: { type: "string", description: AMOUNT_DESC } },
    required: ["to", "amount"],
  },
  wallet_transfer: {
    action: "TRANSFER",
    description: "Transfer an ERC-20 token (e.g. a stablecoin) the owner budgeted, from the owner's smart account to a payee. Same limits and approval rules as wallet_pay.",
    props: {
      asset: { type: "string", description: "Token address, or its label in the owner's policy (see wallet_status)" },
      to: { type: "string", description: "Payee address" },
      amount: { type: "string", description: AMOUNT_DESC },
    },
    required: ["asset", "to", "amount"],
  },
  wallet_call: {
    action: "CALL",
    description: "Call an allowlisted contract function from the owner's smart account (e.g. a merchant's buy()), optionally with native value. Only targets + selectors in the owner's policy; token approvals are never allowed.",
    props: {
      target: { type: "string", description: "Contract address (must be on the call allowlist)" },
      data: { type: "string", description: "ABI-encoded calldata, 0x hex (first 4 bytes = the allowlisted selector)" },
      value: { type: "string", description: "Native value to send in base units (decimal string, default 0)" },
    },
    required: ["target", "data"],
  },
};

export function walletTools() {
  const tools = Object.entries(TOOL_DEFS).map(([name, d]) => ({
    name,
    description: d.description,
    inputSchema: {
      type: "object",
      properties: { ...d.props, ...COMMON_PROPS },
      required: [...d.required, "reason"],
      additionalProperties: false,
    },
  }));
  tools.push({
    name: "wallet_status",
    description: "Show the wallet this agent may spend from: remaining budget per asset in the current window, allowed payees and calls, session expiry, next nonce, and spends waiting for the owner's approval.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  });
  return tools;
}

const OWNER_TOOLS = [
  {
    name: "wallet_approvals",
    description: "List the agent's over-limit spends waiting for the owner's decision, oldest first, a page at a time (pass the answer's nextCursor back as cursor for the next page; no nextCursor means this was the last page). Each request carries the agent's ML-DSA-87-signed spend document: verify it against the agent's pinned identity before deciding (kf wallet review does).",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: APPROVALS_PAGE_MAX, description: `Requests per page (default ${APPROVALS_PAGE_DEFAULT})` },
        cursor: { type: "string", description: "The nextCursor from the previous page" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "wallet_decide",
    description: "Submit the owner's decision on one pending spend: a keyflower/agent-spend-approval/v1 document (APPROVE or DENY) signed with the owner's ML-DSA-87 identity on the owner's own machine. The desk accepts it only from the pinned owner identity.",
    inputSchema: {
      type: "object",
      properties: {
        approval: { type: "object", description: "The owner's signed approval document (from kf wallet approve|deny)" },
        ownerSignature: { type: "string", description: "Optional: the account owner's EVM signature (0x hex) over the SpendDecision typed data, if collected on the owner's device; otherwise the decision relayer's owner co-signer signs" },
      },
      required: ["approval"],
      additionalProperties: false,
    },
  },
];
const RELAYER_TOOLS = [
  {
    name: "wallet_relay_pull",
    description: "For the relayer's peer only: the signed spends and owner decisions that wait to be submitted, a page at a time (pass the answer's next back as after; no next means this was the last page).",
    inputSchema: { type: "object", properties: { after: { type: "string", description: "The next from the previous page" } }, additionalProperties: false },
  },
  {
    name: "wallet_relay_report",
    description: "For the relayer's peer only: what became of one pulled spend (executed, proposed, rejected) or owner decision (done, rejected).",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: ["spend", "decision"] },
        file: { type: "string", description: "The file name from wallet_relay_pull" },
        status: { type: "string", enum: ["executed", "proposed", "done", "rejected"] },
        txs: { type: "array", maxItems: 2, items: { type: "string" }, description: "Transaction hashes" },
        reason: { type: "string", maxLength: 500, description: "Why it was rejected" },
      },
      required: ["kind", "file", "status"],
      additionalProperties: false,
    },
  },
];
export const RELAYER_TOOL_NAMES = Object.freeze(RELAYER_TOOLS.map((t) => t.name));
export const walletRelayerTools = () => JSON.parse(JSON.stringify(RELAYER_TOOLS));

export const OWNER_TOOL_NAMES = Object.freeze(OWNER_TOOLS.map((t) => t.name));
export function walletOwnerTools() {
  return OWNER_TOOLS.map((t) => ({ ...t, inputSchema: JSON.parse(JSON.stringify(t.inputSchema)) }));
}

// Sanity: the tool names are the SPEND_ACTIONS ones (M1 is the source of truth).
for (const a of SPEND_ACTIONS) {
  if (!TOOL_DEFS[a.tool] || TOOL_DEFS[a.tool].action !== a.name) throw new Error(`wallet tool table out of sync with SPEND_ACTIONS (${a.tool})`);
}

// ---------------------------------------------------------------------------
// the desk (transport-independent; serveWalletStdio wraps it as MCP)
// ---------------------------------------------------------------------------

function unionCodes(...lists) {
  const seen = new Map();
  for (const list of lists) for (const v of list) if (!seen.has(v.code)) seen.set(v.code, v);
  return [...seen.values()];
}
const decisionOf = (violations) => (violations.length === 0
  ? "allow"
  : violations.every((v) => APPROVABLE.has(v.code)) ? "needs-approval" : "refuse");

export function createWalletDesk({
  flower,
  policy,
  statePath,
  outbox,
  ttlSec = DEFAULT_TTL_SEC,
  approvalTtlSec = DEFAULT_APPROVAL_TTL_SEC, // for spends that wait for the owner
  chain = null,
  isRevoked = null,
  ownerFingerprint = null,
  guards: guardSettings = {}, // see DEFAULT_GUARDS in agent/wallet-guards.mjs
  remoteRelayer = false, // also offer the relayer's tools (agent/wallet-remote.mjs)
  now = () => Date.now(),
} = {}) {
  if (!flower) throw new Error("wallet desk needs the agent's flower");
  if (typeof statePath !== "string" || typeof outbox !== "string") throw new Error("wallet desk needs statePath and outbox");
  const pol = normalizeSpendPolicy(policy);
  const policyHash = spendPolicyHash(pol);
  const fp = identityFingerprint(flower);
  if (!fp) throw new Error("this flower has no ML-DSA-87 identity (run kf migrate)");
  const fp16 = fingerprintToBytes16(fp);
  const ownerFp = ownerFingerprint == null ? null : normalizeFingerprint(ownerFingerprint);
  if (ownerFp && ownerFp === normalizeFingerprint(fp)) {
    throw new Error("the owner's identity must differ from the agent desk's: an agent must never approve its own spends");
  }
  const guards = normalizeGuards(guardSettings);
  const maxTtl = Number(pol.maxIntentTtlSeconds);
  if (!Number.isInteger(ttlSec) || ttlSec < MIN_TTL_SEC) throw new Error(`ttl must be an integer >= ${MIN_TTL_SEC} seconds`);
  if (!Number.isInteger(approvalTtlSec) || approvalTtlSec < MIN_TTL_SEC) throw new Error(`approval ttl must be an integer >= ${MIN_TTL_SEC} seconds`);
  if (maxTtl < MIN_TTL_SEC) throw new Error(`policy.maxIntentTtlSeconds (${maxTtl}) is below the desk minimum of ${MIN_TTL_SEC}s`);
  const defaultTtl = Math.min(ttlSec, maxTtl);
  const approvalTtl = Math.max(defaultTtl, Math.min(approvalTtlSec, maxTtl - CLOCK_MARGIN_SEC));
  if (chain && chain.module !== pol.module) throw new Error(`chain reader is bound to module ${chain.module}, policy names ${pol.module}`);
  mkdirSync(outbox, { recursive: true });
  const nowSec = () => Math.floor(now() / 1000);
  const labels = new Map(pol.assets.filter((a) => a.label).map((a) => [a.label.toLowerCase(), a.asset]));

  // ------------------------------------------------------------- state
  function loadState() {
    if (!existsSync(statePath)) {
      return { v: 1, kind: WALLET_DESK_STATE_KIND, chainId: pol.chainId, module: pol.module, account: pol.account, agent: pol.agent, nextNonce: "0", bundles: [] };
    }
    const st = JSON.parse(readFileSync(statePath, "utf8"));
    if (st.kind !== WALLET_DESK_STATE_KIND) throw new Error(`${statePath} is not a wallet desk state file`);
    if (st.chainId !== pol.chainId || st.module !== pol.module || st.account !== pol.account || st.agent !== pol.agent) {
      throw new Error(`${statePath} belongs to chain ${st.chainId} / module ${st.module} / account ${st.account} / agent ${st.agent}; refusing to reuse its nonces`);
    }
    if (!Array.isArray(st.bundles)) st.bundles = [];
    return st;
  }
  // Does the owner have to decide it? Also when the desk saw a spend within every
  // limit but the module made it a proposal: another agent of the same account can
  // use up the shared cap between the signature and the submission.
  const needsOwner = (b, tSec) => b.decision === "needs-approval" || fateOf(b, tSec) === "proposed";
  // Keep the newest MAX_STATE_BUNDLES bundles, plus any older spend still
  // waiting for the owner (needsOwner, deadline not passed): trimming one
  // of those would hide it from wallet_approvals and make wallet_decide refuse
  // it while it can still land. The extra set is bounded by the policy's
  // maxIntentTtlSeconds, since a deadline can be at most that far ahead.
  const retainBundles = (bundles, tSec = nowSec()) => {
    if (bundles.length <= MAX_STATE_BUNDLES) return bundles;
    const cut = bundles.length - MAX_STATE_BUNDLES;
    return bundles.filter((b, i) => i >= cut || (BigInt(b.deadline) >= BigInt(tSec) && needsOwner(b, tSec)));
  };
  const saveState = (st) => writeAtomic(statePath, `${JSON.stringify({ ...st, bundles: retainBundles(st.bundles) }, null, 2)}\n`, 0o600);

  // Where the relayer left a bundle: queued (outbox root), sent / proposed
  // (nonce consumed on-chain) or rejected (never reached the chain).
  function fateOf(b, tSec) {
    if (existsSync(join(outbox, OUTBOX_DIRS.sent, b.file))) return "executed";
    if (existsSync(join(outbox, OUTBOX_DIRS.proposed, b.file))) return "proposed";
    if (existsSync(join(outbox, OUTBOX_DIRS.rejected, b.file))) return "rejected";
    const expired = BigInt(b.deadline) < BigInt(tSec);
    if (expired) return "expired";
    return existsSync(join(outbox, b.file)) ? "queued" : "unknown";
  }
  const consumed = (fate) => fate === "executed" || fate === "proposed";
  const dead = (fate) => fate === "rejected" || fate === "expired";

  // What became of the payments the guards remember.
  const ownerSaid = (b) => {
    if (decisionStateOf(b) !== "done") return null;
    try { return JSON.parse(readFileSync(join(outbox, DECISION_DIRS.done, decisionFile(b)), "utf8")).decision; } catch { return null; }
  };
  const fatesFor = (guard, tSec, view) => guardFates(guard, {
    tSec, chainNonce: view?.nonce ?? null, fateOf: (b) => fateOf(b, tSec), decisionOf: ownerSaid,
    proposalStatus: chain ? async (id) => (await chain.proposal(pol.account, id)).status : null,
  });

  // The next nonce. Nonces are sequential on-chain, so a bundle that can never
  // land (rejected, or expired unsubmitted) blocks every later one: the desk
  // reuses the first dead nonce instead of signing intents that cannot execute.
  function nextNonceFrom(st, tSec, chainNonce) {
    const fates = new Map(st.bundles.map((b) => [b.nonce, fateOf(b, tSec)]));
    if (chainNonce != null) {
      let k = BigInt(chainNonce);
      while (fates.has(k.toString()) && !dead(fates.get(k.toString())) && !consumed(fates.get(k.toString()))) k++;
      return k.toString();
    }
    let next = BigInt(st.nextNonce);
    const deadNonces = st.bundles.filter((b) => dead(fates.get(b.nonce))).map((b) => BigInt(b.nonce));
    if (deadNonces.length) {
      const k = deadNonces.reduce((m, x) => (x < m ? x : m));
      const laterConsumed = st.bundles.some((b) => BigInt(b.nonce) > k && consumed(fates.get(b.nonce)));
      if (!laterConsumed && k < next) next = k;
    }
    return next.toString();
  }

  // ------------------------------------------------------------- chain
  async function chainView({ strict }) {
    if (!chain) return null;
    const [session, isPaused, revoked] = await Promise.all([
      chain.session(pol.account, pol.agent),
      chain.paused(pol.account),
      chain.pqRevoked(fp16, pol.account),
    ]);
    const view = {
      active: session.active,
      nonce: session.nonce,
      expiresAt: session.expiresAt,
      paused: isPaused,
      pqRevoked: revoked,
      fingerprintMatches: session.pqFingerprint === fp16,
      policyHashMatches: session.policyHash === policyHash,
      onChainFingerprint: session.pqFingerprint,
      onChainPolicyHash: session.policyHash,
    };
    if (strict) {
      if (!session.active) throw new Error(`no active on-chain session for agent ${pol.agent} on account ${pol.account}; the owner must register it (setSession)`);
      if (!view.fingerprintMatches) {
        throw new Error(`on-chain session is bound to PQ fingerprint ${session.pqFingerprint}, but this desk signs as ${fp16}; refusing to sign`);
      }
      if (!view.policyHashMatches) {
        throw new Error(`on-chain session commits to policy ${session.policyHash}, but this desk loaded ${policyHash}; load the policy the owner registered`);
      }
    }
    return view;
  }

  // Spends that count against the window: the module's own figure (when a
  // chain is attached) plus this desk's allowed bundles the chain has not seen.
  async function spentLedger(st, tSec, view) {
    const fates = new Map(st.bundles.map((b) => [b.nonce, fateOf(b, tSec)]));
    const unseen = (b) => (view ? BigInt(b.nonce) >= BigInt(view.nonce) && !dead(fates.get(b.nonce)) : !dead(fates.get(b.nonce)));
    const ledger = st.bundles
      .filter((b) => b.decision === "allow" && b.amount !== "0" && unseen(b))
      .map((b) => ({ asset: b.asset, amount: b.amount, at: String(b.issuedAt) }));
    const queued = [...ledger];
    const onChain = new Map();
    const accountCaps = [];
    if (view) {
      for (const a of pol.assets) {
        const bud = await chain.budget(pol.account, pol.agent, a.asset);
        onChain.set(a.asset, bud);
        if (bud.spentThisWindow !== "0") ledger.push({ asset: a.asset, amount: bud.spentThisWindow, at: String(tSec) });
        // The cap all agents share: the module knows what the others spent, this
        // desk adds what it queued itself.
        const cap = await chain.accountCap(pol.account, a.asset);
        if (cap) {
          const spent = BigInt(cap.spentThisWindow) + spentInWindow(queued, a.asset, cap.windowSeconds, tSec);
          accountCaps.push({ asset: a.asset, perWindow: cap.perWindow, windowSeconds: cap.windowSeconds, spent: spent.toString() });
        }
      }
    }
    return { ledger, onChain, accountCaps };
  }

  // ------------------------------------------------------------- spend
  function resolveAsset(ref) {
    if (typeof ref !== "string" || ref.length === 0) throw new Error("asset is required");
    if (ref.toLowerCase() === "native") throw new Error("wallet_transfer moves ERC-20 tokens; use wallet_pay for the native coin");
    const byLabel = labels.get(ref.toLowerCase());
    if (byLabel) return byLabel;
    const a = normalizeAddress(ref, "asset");
    if (a === NATIVE_ASSET) throw new Error("wallet_transfer moves ERC-20 tokens; use wallet_pay for the native coin");
    return a;
  }

  function evidenceOf(list) {
    const contents = [];
    if (list === undefined) return { evidence: [], contents };
    if (!Array.isArray(list)) throw new Error("evidence must be an array");
    const evidence = list.map((e, i) => {
      if (!e || typeof e !== "object") throw new Error(`evidence[${i}] must be an object`);
      if (typeof e.content === "string") {
        if (e.digest !== undefined) throw new Error(`evidence[${i}]: give digest or content, not both`);
        if (Buffer.byteLength(e.content, "utf8") > MAX_EVIDENCE_CONTENT) throw new Error(`evidence[${i}].content exceeds ${MAX_EVIDENCE_CONTENT} bytes`);
        const digest = evidenceDigest(e.content, { suiteId: flower.suite });
        contents.push({ label: e.label, digest, content: e.content });
        return { label: e.label, digest };
      }
      return { label: e.label, digest: e.digest };
    });
    return { evidence, contents };
  }

  async function spend(actionName, args = {}) {
    if (typeof isRevoked === "function" && isRevoked(fp)) throw new Error(`this desk's own identity ${fp} is revoked; refusing to sign`);
    if (typeof args.reason !== "string" || args.reason.trim().length === 0) throw new Error("every spend needs a reason");
    const ttl = args.ttlSeconds === undefined ? defaultTtl : args.ttlSeconds;
    if (!Number.isInteger(ttl) || ttl < MIN_TTL_SEC || ttl > maxTtl) throw new Error(`ttlSeconds must be ${MIN_TTL_SEC}..${maxTtl} (the owner's policy cap)`);
    const { evidence, contents } = evidenceOf(args.evidence);
    const { invoiceId, notDuplicateOf } = guardArgs(args);

    const view = await chainView({ strict: true });
    const tSec = nowSec();
    const st = loadState();
    const nonce = nextNonceFrom(st, tSec, view?.nonce ?? null);
    const deadline = BigInt(Math.min(tSec + ttl, Number(pol.expiresAt)));

    const base = { chainId: pol.chainId, module: pol.module, account: pol.account, agent: pol.agent, nonce, deadline: deadline.toString() };
    let fields;
    if (actionName === "PAY") fields = { ...base, action: "PAY", asset: NATIVE_ASSET, to: args.to, amount: args.amount };
    else if (actionName === "TRANSFER") fields = { ...base, action: "TRANSFER", asset: resolveAsset(args.asset), to: args.to, amount: args.amount };
    else if (actionName === "CALL") {
      if (typeof args.data !== "string") throw new Error("wallet_call needs data (0x calldata)");
      if ((args.data.length - 2) / 2 > MAX_CALL_DATA_BYTES) throw new Error(`calldata exceeds ${MAX_CALL_DATA_BYTES} bytes`);
      fields = { ...base, action: "CALL", asset: NATIVE_ASSET, to: args.target, amount: args.value ?? "0", data: args.data };
    } else throw new Error(`unknown spend action "${actionName}"`);
    let it = normalizeSpendFields(fields); // shape errors (zero amount, forbidden selector, …) throw here

    const { ledger, accountCaps } = await spentLedger(st, tSec, view);
    const judge = async (candidate) => {
      const local = evaluateSpend(candidate, pol, { reason: args.reason, spent: ledger, accountCaps, expectNonce: nonce, now: tSec * 1000 });
      let onChainCodes = [];
      if (view) {
        // Preview at the chain's own nonce: bundles this desk queued but the
        // relayer has not submitted yet are already counted in the local ledger.
        const mask = await chain.previewSpend({ ...candidate, nonce: view.nonce }, PREVIEW_ATTESTATION);
        onChainCodes = violationsFromMask(mask).map((code) => ({ code, message: "reported by the module (previewSpend)", approvable: APPROVABLE.has(code) }));
      }
      const violations = unionCodes(local.violations, onChainCodes);
      return { violations, decision: decisionOf(violations) };
    };
    let { violations, decision } = await judge(it);
    if (decision === "needs-approval" && args.ttlSeconds === undefined && approvalTtl > ttl) {
      const longer = normalizeSpendFields({ ...fields, deadline: String(Math.min(tSec + approvalTtl, Number(pol.expiresAt))) });
      const again = await judge(longer);
      // Should the chain refuse the later deadline, the request keeps the short one.
      if (again.decision === "needs-approval") { it = longer; violations = again.violations; }
    }
    if (decision === "refuse") {
      const err = new Error(`spend refused: ${violations.map((v) => `${v.code} (${v.message})`).join("; ")}`);
      err.verdict = { decision, violations };
      throw err;
    }
    const guard = guardState(st);
    const fates = await fatesFor(guard, tSec, view);
    const dataDigest = it.action === "CALL" ? evidenceDigest(it.data, { suiteId: flower.suite }) : undefined;
    checkGuards({ guards, guard, fates, tSec, decision, invoiceId, notDuplicateOf, spend: { action: it.action, asset: it.asset, to: it.to, amount: it.amount, dataDigest } });

    const signed = signSpendIntent(flower, it, { reason: args.reason, evidence, now: now() });
    const bundle = {
      kind: SPEND_BUNDLE_KIND,
      intentId: signed.digest,
      pqAttestation: signed.pqAttestation,
      pqFingerprint: signed.fingerprint,
      decision,
      violations: violations.map((v) => v.code),
      policyHash,
      doc: signed.doc,
      typedData: signed.typedData,
      call: signed.call,
      evidenceContent: contents,
    };
    const file = `${nonce.padStart(8, "0")}-${it.action.toLowerCase()}-${signed.digest.slice(2, 10)}${SPEND_BUNDLE_SUFFIX}`;
    const path = join(outbox, file);
    writeAtomic(path, `${JSON.stringify(bundle, null, 2)}\n`, 0o644); // public: no secrets inside
    const kept = st.bundles.filter((b) => b.nonce !== nonce); // a reused (dead) nonce replaces its old entry
    const entry = { file, intentId: signed.digest, nonce, action: it.action, asset: it.asset, to: it.to, amount: it.amount, decision, deadline: it.deadline, issuedAt: tSec, ...(invoiceId ? { invoiceId } : {}), ...(dataDigest ? { dataDigest } : {}) };
    kept.push(entry);
    saveState({ ...st, nextNonce: (BigInt(nonce) + 1n).toString(), bundles: kept, guard: rememberSpend({ guards, guard, fates, tSec, entry }) });
    return {
      status: "signed",
      decision,
      next: DECISION_TEXT[decision],
      intentId: signed.digest,
      pqAttestation: signed.pqAttestation,
      pqFingerprint: signed.fingerprint,
      action: it.action,
      asset: it.asset,
      to: it.to,
      amount: it.amount,
      nonce,
      deadline: it.deadline,
      violations: bundle.violations,
      bundlePath: path,
    };
  }

  // ------------------------------------------------------------- status
  async function status() {
    const tSec = nowSec();
    const st = loadState();
    const view = await chainView({ strict: false });
    const { ledger, onChain, accountCaps } = await spentLedger(st, tSec, view);
    const capOf = new Map(accountCaps.map((c) => {
      const w = BigInt(c.windowSeconds), left = BigInt(c.perWindow) - BigInt(c.spent);
      return [c.asset, { ...c, remaining: (left > 0n ? left : 0n).toString(), windowEndsAt: ((BigInt(tSec) / w + 1n) * w).toString() }];
    }));
    const budgets = pol.assets.map((a) => {
      const w = BigInt(a.windowSeconds);
      const start = (BigInt(tSec) / w) * w;
      const spent = spentInWindow(ledger, a.asset, a.windowSeconds, tSec);
      const remaining = spent >= BigInt(a.perWindow) ? 0n : BigInt(a.perWindow) - spent;
      // What all agents of the account share, when the owner set a cap.
      const { asset: _, ...sharedCap } = capOf.get(a.asset) ?? {};
      const maxNext = [remaining, BigInt(a.perTx), ...(sharedCap.remaining ? [BigInt(sharedCap.remaining)] : [])].reduce((x, y) => (y < x ? y : x));
      return {
        asset: a.asset === NATIVE_ASSET ? "native" : a.asset,
        ...(a.label ? { label: a.label } : {}),
        perTx: a.perTx,
        perWindow: a.perWindow,
        windowSeconds: a.windowSeconds,
        spent: spent.toString(),
        remaining: remaining.toString(),
        maxNextSpend: maxNext.toString(),
        windowEndsAt: (start + w).toString(),
        ...(onChain.has(a.asset) ? { onChainSpent: onChain.get(a.asset).spentThisWindow } : {}),
        ...(sharedCap.remaining ? { allAgents: sharedCap } : {}),
      };
    });
    const pending = [];
    const recent = [];
    for (const b of st.bundles) {
      const fate = fateOf(b, tSec);
      recent.push({ intentId: b.intentId, nonce: b.nonce, action: b.action, to: b.to, amount: b.amount, decision: b.decision, fate, ...(b.invoiceId ? { invoiceId: b.invoiceId } : {}) });
      if (dead(fate) || !needsOwner(b, tSec)) continue;
      let onChainStatus = null;
      if (chain) onChainStatus = (await chain.proposal(pol.account, b.intentId)).status;
      if (onChainStatus === "Executed" || onChainStatus === "Rejected") continue;
      pending.push({
        intentId: b.intentId, nonce: b.nonce, action: b.action, asset: b.asset === NATIVE_ASSET ? "native" : b.asset, to: b.to, amount: b.amount,
        deadline: b.deadline, fate, ...(onChainStatus ? { onChainStatus } : {}), ...(decisionStateOf(b) ? { ownerDecision: decisionStateOf(b) } : {}),
      });
    }
    let nextNonce;
    try { nextNonce = nextNonceFrom(st, tSec, view?.nonce ?? null); } catch { nextNonce = st.nextNonce; }
    return {
      source: view ? "chain" : "local",
      chainId: pol.chainId,
      module: pol.module,
      account: pol.account,
      agent: pol.agent,
      pqFingerprint: fp,
      pqFingerprintBytes16: fp16,
      policyHash,
      ...(ownerFp ? { owner: ownerFp } : {}),
      sessionExpiresAt: pol.expiresAt,
      sessionExpired: BigInt(tSec) >= BigInt(pol.expiresAt),
      maxIntentTtlSeconds: pol.maxIntentTtlSeconds,
      approvalTtlSeconds: String(approvalTtl), // how long a request waits for the owner
      nextNonce,
      onChain: view,
      budgets,
      payees: pol.payees,
      calls: pol.calls.map((c) => ({ target: c.target, selector: c.selector, maxValue: c.maxValue, ...(c.label ? { label: c.label } : {}) })),
      guards: { ...guards, openRequests: openRequests(await fatesFor(guardState(st), tSec, view)) },
      pendingApprovals: pending,
      recent: recent.slice(-10),
    };
  }

  // ------------------------------------------------------------- owner approvals (M4)
  const decisionFile = (b) => b.file.replace(SPEND_BUNDLE_SUFFIX, DECISION_BUNDLE_SUFFIX);
  function decisionStateOf(b) {
    const f = decisionFile(b);
    if (existsSync(join(outbox, DECISION_DIRS.done, f))) return "done";
    if (existsSync(join(outbox, DECISION_DIRS.rejected, f))) return "rejected";
    if (existsSync(join(outbox, DECISION_DIRS.queue, f))) return "queued";
    return null;
  }
  function readSpendBundle(b) {
    for (const d of ["", OUTBOX_DIRS.proposed]) {
      const p = join(outbox, d, b.file);
      if (existsSync(p)) return JSON.parse(readFileSync(p, "utf8"));
    }
    return null;
  }
  const requireOwner = () => {
    if (!ownerFp) throw new Error("this desk has no pinned owner (start it with --owner <fingerprint>), so it takes no approvals");
  };

  // Paged: requests in (nonce, intentId) order; `cursor` is the previous page's
  // nextCursor (an opaque "nonce:intentId" position, stable while bundles are added).
  async function approvals({ limit = APPROVALS_PAGE_DEFAULT, cursor = null } = {}) {
    requireOwner();
    if (!Number.isInteger(limit) || limit < 1 || limit > APPROVALS_PAGE_MAX) throw new Error(`limit must be an integer from 1 to ${APPROVALS_PAGE_MAX}`);
    let after = null;
    if (cursor !== null) {
      const m = typeof cursor === "string" && /^([0-9]{1,78}):(0x[0-9a-f]{2,128})$/.exec(cursor);
      if (!m) throw new Error("cursor must be the nextCursor of an earlier wallet_approvals page");
      after = { nonce: BigInt(m[1]), intentId: m[2] };
    }
    const key = (b) => ({ nonce: BigInt(b.nonce), intentId: b.intentId });
    const cmp = (x, y) => (x.nonce < y.nonce ? -1 : x.nonce > y.nonce ? 1 : x.intentId < y.intentId ? -1 : x.intentId > y.intentId ? 1 : 0);
    const tSec = nowSec();
    const st = loadState();
    const candidates = st.bundles
      .filter((b) => (!after || cmp(key(b), after) > 0) && needsOwner(b, tSec))
      .sort((x, y) => cmp(key(x), key(y)));
    const requests = [];
    let more = false, bytes = 0;
    for (const b of candidates) {
      if (requests.length === limit) { more = true; break; }
      const fate = fateOf(b, tSec);
      if (dead(fate) || BigInt(b.deadline) < BigInt(tSec)) continue;
      const onChain = chain ? await chain.proposal(pol.account, b.intentId) : null;
      const onChainStatus = onChain?.status ?? null;
      if (onChainStatus === "Executed" || onChainStatus === "Rejected") continue;
      const ownerDecision = decisionStateOf(b);
      if (ownerDecision === "done") continue;
      let request = readSpendBundle(b);
      if (!request) continue;
      // Evidence the agent attached can be large. It is not signed itself (the
      // document holds its digests), so a request that would not fit goes without.
      const evidenceOmitted = sizeOf(request) > PAGE_BYTES;
      if (evidenceOmitted) request = { ...request, evidenceContent: [] };
      bytes += sizeOf(request);
      if (requests.length && bytes > PAGE_BYTES) { more = true; break; }
      requests.push({
        ...(evidenceOmitted ? { evidenceOmitted } : {}),
        intentId: b.intentId, nonce: b.nonce, action: b.action, asset: b.asset === NATIVE_ASSET ? "native" : b.asset, to: b.to, amount: b.amount,
        deadline: b.deadline,
        // Within every limit when signed, a proposal by now: the module says why.
        violations: b.decision !== "needs-approval" && onChain?.violations ? violationsFromMask(onChain.violations) : request.violations,
        fate, ...(onChainStatus ? { onChainStatus } : {}), ...(ownerDecision ? { ownerDecision } : {}),
        request,
      });
    }
    const last = requests[requests.length - 1];
    return {
      owner: ownerFp, agentDesk: fp, account: pol.account, chainId: pol.chainId, module: pol.module, requests,
      ...(more ? { nextCursor: `${last.nonce}:${last.intentId}` } : {}),
    };
  }

  async function decide(args = {}) {
    requireOwner();
    if (!args || typeof args !== "object" || Array.isArray(args)) throw new Error("wallet_decide arguments must be an object");
    for (const k of Object.keys(args)) if (k !== "approval" && k !== "ownerSignature") throw new Error(`wallet_decide does not take "${k}"`);
    if (args.ownerSignature !== undefined && !(typeof args.ownerSignature === "string" && /^0x([0-9a-fA-F]{2}){1,8192}$/.test(args.ownerSignature))) {
      throw new Error("ownerSignature must be 0x hex bytes");
    }
    const v = verifySpendApproval(args.approval, {
      expectFingerprint: ownerFp, isRevoked, expectChainId: pol.chainId, expectModule: pol.module, expectAccount: pol.account,
      expectAgent: pol.agent, requireUnexpired: true, now: now(),
    });
    const ap = v.approval;
    const tSec = nowSec();
    const st = loadState();
    const b = st.bundles.find((x) => x.intentId === ap.intentId);
    if (!b) throw new Error(`no spend ${ap.intentId} from this desk`);
    if (!needsOwner(b, tSec)) throw new Error(`spend ${ap.intentId} was ${b.decision}, it needs no owner decision`);
    const fate = fateOf(b, tSec);
    if (dead(fate)) throw new Error(`spend ${ap.intentId} can no longer land (${fate})`);
    const prior = decisionStateOf(b);
    if (prior) throw new Error(`spend ${ap.intentId} already has an owner decision (${prior}); decisions are write-once`);
    if (chain) {
      const p = await chain.proposal(pol.account, ap.intentId);
      if (p.status === "Executed" || p.status === "Rejected") throw new Error(`on-chain proposal ${ap.intentId} is already ${p.status}`);
      if (ap.decision === "APPROVE" && p.status === "Approved") throw new Error(`on-chain proposal ${ap.intentId} is already Approved`);
    }
    const bundle = {
      kind: DECISION_BUNDLE_KIND,
      intentId: ap.intentId,
      decision: ap.decision,
      pqApprovalAttestation: v.pqApprovalAttestation,
      decisionDigest: v.digest,
      ownerFingerprint: v.fingerprint,
      spendBundle: b.file,
      doc: args.approval,
      ...(args.ownerSignature ? { ownerSignature: args.ownerSignature.toLowerCase() } : {}),
    };
    mkdirSync(join(outbox, DECISION_DIRS.queue), { recursive: true });
    const path = join(outbox, DECISION_DIRS.queue, decisionFile(b));
    writeAtomic(path, `${JSON.stringify(bundle, null, 2)}\n`, 0o644); // public: no secrets inside
    return {
      status: "queued",
      decision: ap.decision,
      intentId: ap.intentId,
      pqApprovalAttestation: v.pqApprovalAttestation,
      ownerFingerprint: v.fingerprint,
      next: ap.decision === "APPROVE"
        ? "the decision relayer records the approval on-chain (citing this PQ attestation) and executes the spend"
        : "the decision relayer records the denial on-chain (citing this PQ attestation); the spend can never execute",
      decisionPath: path,
    };
  }

  // ------------------------------------------------------------- a relayer on another machine
  // The relayer says what happened, and the desk files it as a relayer on this
  // machine would have done. It is believed: like a local one, it could already
  // decline to submit, and the module on the account enforces every limit itself.
  const requireRelayer = () => {
    if (!remoteRelayer) throw new Error("this desk serves no remote relayer (start it with --remote-relayer)");
  };
  const listed = (dir, suffix) => { try { return readdirSync(join(outbox, dir)).filter((n) => n.endsWith(suffix)).sort(); } catch { return []; } };
  const slim = (path) => ({ ...JSON.parse(readFileSync(path, "utf8")), evidenceContent: [] }); // evidence is for people

  function relayPull({ after = null } = {}) {
    requireRelayer();
    if (after !== null && !(typeof after === "string" && /^(spend|decision):[\w.-]{1,200}$/.test(after))) throw new Error("after must be the next of an earlier page");
    const waiting = [
      ...listed("", SPEND_BUNDLE_SUFFIX).map((file) => ({ kind: "spend", file })),
      ...listed(DECISION_DIRS.queue, DECISION_BUNDLE_SUFFIX).map((file) => ({ kind: "decision", file })),
    ];
    const key = (x) => `${x.kind === "spend" ? 0 : 1}:${x.file}`;
    const from = after && `${after.startsWith("spend:") ? 0 : 1}:${after.slice(after.indexOf(":") + 1)}`;
    const tSec = nowSec();
    const items = [];
    let bytes = 0;
    for (const x of waiting) {
      if (from && key(x) <= from) continue;
      let item;
      if (x.kind === "spend") {
        const bundle = slim(join(outbox, x.file));
        if (BigInt(bundle.doc?.deadline ?? 0) < BigInt(tSec)) continue; // it can no longer land
        item = { ...x, bundle };
      } else {
        const { evidenceContent, ...bundle } = slim(join(outbox, DECISION_DIRS.queue, x.file));
        const spendFile = bundle.spendBundle;
        if (!isBundleName("spend", spendFile) || existsSync(join(outbox, spendFile))) continue; // the spend goes first
        const p = join(outbox, OUTBOX_DIRS.proposed, spendFile);
        item = { ...x, bundle, ...(existsSync(p) ? { spend: { file: spendFile, bundle: slim(p) } } : {}) };
      }
      bytes += sizeOf(item);
      if (items.length && bytes > PAGE_BYTES) { const last = items[items.length - 1]; return { items, next: `${last.kind}:${last.file}` }; }
      items.push(item);
    }
    return { items };
  }

  function relayReport({ kind, file, status: became, txs = [], reason = "" } = {}) {
    requireRelayer();
    if (!isBundleName(kind, file)) throw new Error("file must be a name from wallet_relay_pull");
    const dirs = kind === "spend"
      ? { executed: OUTBOX_DIRS.sent, proposed: OUTBOX_DIRS.proposed, rejected: OUTBOX_DIRS.rejected }
      : { done: DECISION_DIRS.done, rejected: DECISION_DIRS.rejected };
    if (!Object.hasOwn(dirs, became)) throw new Error(`a ${kind} can be ${Object.keys(dirs).join(", ")}`);
    if (!Array.isArray(txs) || txs.length > 2 || !txs.every((t) => typeof t === "string" && /^0x[0-9a-f]{64}$/i.test(t))) throw new Error("txs must be up to two transaction hashes");
    if (typeof reason !== "string" || reason.length > 500) throw new Error("reason must be at most 500 characters");
    const from = join(outbox, kind === "spend" ? "" : DECISION_DIRS.queue, file);
    if (!existsSync(from)) {
      const at = Object.keys(dirs).find((d) => existsSync(join(outbox, dirs[d], file)));
      return { status: at === undefined ? "unknown" : at === became ? "recorded" : `already ${at}` };
    }
    const to = join(outbox, dirs[became]);
    mkdirSync(to, { recursive: true });
    if (became === "rejected") writeAtomic(join(to, `${file}.why`), `${reason.replace(/[^\x20-\x7e]+/g, " ") || "no reason given"}\n`, 0o644);
    else if (txs.length) writeAtomic(join(to, `${file}.tx`), `${txs.join("\n")}\n`, 0o644);
    renameSync(from, join(to, file));
    return { status: "recorded" };
  }

  function verify(doc, { expectFingerprint = fp } = {}) {
    const v = verifySpendIntent(doc, { expectFingerprint, expectChainId: pol.chainId, expectModule: pol.module, expectAccount: pol.account, expectAgent: pol.agent, isRevoked });
    return { valid: true, intentId: v.digest, pqAttestation: v.pqAttestation, fingerprint: v.fingerprint, intent: v.intent, reason: v.reason, evidence: v.evidence };
  }

  async function callTool(name, args = {}) {
    if (name === "wallet_status") {
      if (args && Object.keys(args).length) throw new Error("wallet_status takes no arguments");
      return status();
    }
    if (name === "wallet_approvals") {
      if (!args || typeof args !== "object" || Array.isArray(args)) throw new Error("wallet_approvals arguments must be an object");
      for (const k of Object.keys(args)) if (k !== "limit" && k !== "cursor") throw new Error(`wallet_approvals does not take "${k}"`);
      return approvals({ ...(args.limit !== undefined ? { limit: args.limit } : {}), ...(args.cursor !== undefined ? { cursor: args.cursor } : {}) });
    }
    if (name === "wallet_decide") return decide(args);
    const relayerTool = RELAYER_TOOLS.find((t) => t.name === name);
    if (relayerTool) {
      if (!args || typeof args !== "object" || Array.isArray(args)) throw new Error(`${name} arguments must be an object`);
      for (const k of Object.keys(args)) if (!Object.hasOwn(relayerTool.inputSchema.properties, k)) throw new Error(`${name} does not take "${k}"`);
      return name === "wallet_relay_pull" ? relayPull(args) : relayReport(args);
    }
    const def = TOOL_DEFS[name];
    if (!def) throw new Error(`unknown tool "${name}"`);
    if (!args || typeof args !== "object" || Array.isArray(args)) throw new Error(`${name} arguments must be an object`);
    const allowed = new Set([...Object.keys(def.props), ...Object.keys(COMMON_PROPS)]);
    for (const k of Object.keys(args)) if (!allowed.has(k)) throw new Error(`${name} does not take "${k}"`);
    for (const k of [...def.required, "reason"]) if (args[k] === undefined) throw new Error(`${name} needs "${k}"`);
    for (const k of ["amount", "value"]) {
      if (args[k] !== undefined && !(typeof args[k] === "string" && /^[0-9]{1,78}$/.test(args[k]))) {
        throw new Error(`${k} must be a decimal string of base units`);
      }
    }
    for (const k of ["to", "target"]) if (args[k] !== undefined && normalizeAddress(args[k], k) === ZERO_ADDRESS) throw new Error(`${k} must be a non-zero address`);
    return spend(def.action, args);
  }

  const tools = () => [...walletTools(), ...(ownerFp ? walletOwnerTools() : []), ...(remoteRelayer ? walletRelayerTools() : [])];
  return { callTool, spend, status, approvals, decide, verify, tools, policy: pol, policyHash, fingerprint: fp, fingerprintBytes16: fp16, ownerFingerprint: ownerFp };
}

// ---------------------------------------------------------------------------
// MCP over stdio (newline-delimited JSON-RPC 2.0); tool calls are async
// ---------------------------------------------------------------------------

const walletServer = (desk) => ({
  name: WALLET_DESK_SERVER_NAME,
  instructions: "Spend from the owner's smart account within the owner's limits. Call wallet_status first to see budgets, payees and allowed calls. Every spend needs a specific reason. Give the invoiceId whenever there is one. If a call fails, look at wallet_status before you try again: the payment may have gone through. Over-limit spends wait for the owner's approval; out-of-policy spends are refused.",
  tools: () => (typeof desk.tools === "function" ? desk.tools() : walletTools()),
  callTool: (name, args) => desk.callTool(name, args),
  detail: (e) => (e?.verdict ? { decision: e.verdict.decision, violations: e.verdict.violations.map((v) => v.code), ...(e.verdict.earlier ? { earlier: e.verdict.earlier } : {}) } : null),
});

export async function handleWalletRpc(desk, msg, { version = "0" } = {}) {
  return answerMcp(walletServer(desk), msg, { version });
}

export function serveWalletStdio(desk, { version = "0", ...streams } = {}) {
  return serveMcpStdio((msg) => handleWalletRpc(desk, msg, { version }), streams);
}
