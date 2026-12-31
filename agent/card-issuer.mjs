// KEYflower — the card issuer (Card Rail C2).
//
// Turns a verified card intent into one single-use Stripe Issuing virtual
// card. It is the card rail's relayer: it holds the restricted Stripe key the
// way the Fuji relayer holds the EVM session key, and it runs every check
// BEFORE it makes any Stripe call:
//
//   1. the bundle is a card issue bundle and its ML-DSA-87 card intent is
//      signed by the PINNED agent fingerprint (refuses to run without a pin),
//      unexpired, and the signer is not on the live CRL (`isRevoked`);
//   2. the bundle's unsigned header (intent id, policy hash) matches the
//      verified document, and the policy hash is the issuer's own pinned one;
//   3. the nonce was not used by another intent;
//   4. the card policy verdict (`evaluateCardSpend`, with the kill switches)
//      is `allow`, or `needs-approval` plus a verified owner APPROVE signed by
//      the PINNED owner fingerprint for exactly this intent id.
//
// Only then: make sure the agent's cardholder exists (one per agent, decision
// 10, created once and reused), set its interval limit for this window, and
// create the card with C1's controls, `Idempotency-Key` = intent id and the
// intent metadata. The issuer stores references only: card id, last 4,
// status, amounts. Never a card number or CVC (it never asks Stripe for them).
//
// Decision 13 (Justin 2026-12-30): an owner-approved OVER_WINDOW card first
// raises the cardholder's interval limit by exactly the approved overage, and
// the limit goes back to the plain window cap when the next window starts (on
// the next issue call after the boundary, and by `sweep()`).
//
// One process owns a state file: calls are serialized inside the process; two
// processes must not share one state file.
//
// Names no algorithm and imports no node:crypto (test/run.mjs §0).

import { readFileSync, existsSync } from "node:fs";
import { isPlainObject, formatFingerprint, normalizeFingerprint } from "../identity.mjs";
import { suite as getSuite, CURRENT, canonical, digest } from "../src/suite.mjs";
import { writeAtomic } from "../src/fs.mjs";
import { verifyRelayerBundle } from "./intent-core.mjs";
import {
  CARD_SPEND_KIND,
  normalizeCardPolicy, cardPolicyHash, cardDocId, cardWindowBounds, stripeIntervalOf,
  evaluateCardSpend, toStripeSpendingControls, toStripeCardholderControls, cardMetadata,
  verifyCardSpend, verifyCardApproval,
} from "./card.mjs";
import { scrubCardSecrets } from "./card-stripe.mjs";

export const CARD_ISSUE_BUNDLE_KIND = "keyflower/agent-card-issue-bundle/v1";
export const CARD_ISSUER_STATE_KIND = "keyflower/card-issuer-state/v1";
const MAX_STATE_CARDS = 5000;
const ID_RE = /^[A-Za-z0-9_]{1,128}$/;
const PROFILE_KEYS = new Set(["name", "email", "phone_number", "billing", "individual", "type", "preferred_locales"]);

export class CardIssueError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = "CardIssueError";
    this.code = code;
    Object.assign(this, extra);
  }
}

// The bundle the desk hands the issuer: the signed card intent plus, for an
// over-limit request, the owner's signed decision. `intentId` and
// `policyHash` are unsigned conveniences; the issuer checks both.
export function makeCardIssueBundle({ doc, policyHash, approval = null }) {
  if (!isPlainObject(doc) || doc.kind !== CARD_SPEND_KIND) throw new TypeError("makeCardIssueBundle takes a signed card intent document");
  const b = { kind: CARD_ISSUE_BUNDLE_KIND, intentId: cardDocId(doc), policyHash, doc };
  if (approval) b.approval = approval;
  return b;
}

const keyDigest = (obj) => digest(getSuite(CURRENT), Buffer.from(canonical(obj), "utf8")).toString("hex");

export function normalizeCardholderProfile(profile) {
  if (!isPlainObject(profile)) throw new TypeError("cardholder profile must be a plain object");
  for (const k of Object.keys(profile)) {
    if (!PROFILE_KEYS.has(k)) throw new Error(`cardholder profile has field "${k}" the issuer does not take (it sets status, metadata and spending controls itself)`);
  }
  if (typeof profile.name !== "string" || !/^[\x20-\x7e]{1,24}$/.test(profile.name)) throw new Error("cardholder profile name must be 1..24 printable ASCII characters");
  const addr = profile.billing?.address;
  if (!isPlainObject(addr)) throw new Error("cardholder profile needs billing.address");
  for (const k of ["line1", "city", "postal_code", "country"]) {
    if (typeof addr[k] !== "string" || addr[k].length === 0) throw new Error(`cardholder profile billing.address.${k} is required`);
  }
  const type = profile.type ?? "individual";
  if (type !== "individual" && type !== "company") throw new Error('cardholder profile type must be "individual" or "company"');
  return { ...profile, type };
}

// ---------------------------------------------------------------------------
// createCardIssuer
// ---------------------------------------------------------------------------
//
//   stripe             a client from createStripeClient (agent/card-stripe.mjs)
//   policy             the owner's card policy (keyflower/agent-card-policy/v1)
//   expectPolicyHash   the policy hash the owner pinned; must match `policy`
//   agentFingerprint   the agent desk's pinned ML-DSA-87 fingerprint
//   ownerFingerprint   the owner's pinned fingerprint (needed for approvals)
//   statePath          JSON state file (0600)
//   isRevoked(fpr)     live CRL check
//   killState()        -> { suspended, revoked, paused } (the M7 kill switches)
//   ownerCap()         -> { perWindow, window, spent } | null (shared owner cap)
//   cardholderProfile  name + billing address etc. for the first cardholder
//   financialAccount   optional v2 financial account id for new sandboxes
export function createCardIssuer({
  stripe,
  policy,
  expectPolicyHash,
  agentFingerprint,
  ownerFingerprint = null,
  statePath,
  isRevoked = null,
  killState = null,
  ownerCap = null,
  cardholderProfile = null,
  financialAccount = null,
  now = Date.now,
  log = null,
} = {}) {
  if (!stripe || typeof stripe.createCard !== "function") throw new Error("card issuer needs a Stripe client (createStripeClient)");
  const pol = normalizeCardPolicy(policy);
  const policyHash = cardPolicyHash(pol);
  if (typeof expectPolicyHash !== "string" || expectPolicyHash.toLowerCase() !== policyHash) {
    throw new Error(`card policy hash ${policyHash} is not the pinned policy hash${expectPolicyHash ? ` ${expectPolicyHash}` : " (none given)"}`);
  }
  if (!agentFingerprint) throw new Error("refusing to issue cards without a pinned agent fingerprint");
  const agentFpr = formatFingerprint(agentFingerprint);
  if (normalizeFingerprint(agentFpr) !== normalizeFingerprint(pol.agent)) throw new Error(`pinned agent ${agentFpr} is not the policy's agent ${pol.agent}`);
  const ownerFpr = ownerFingerprint ? formatFingerprint(ownerFingerprint) : null;
  if (ownerFpr && normalizeFingerprint(ownerFpr) !== normalizeFingerprint(pol.owner)) throw new Error(`pinned owner ${ownerFpr} is not the policy's owner ${pol.owner}`);
  if (typeof statePath !== "string" || statePath.length === 0) throw new Error("card issuer needs a statePath");
  const profile = cardholderProfile ? normalizeCardholderProfile(cardholderProfile) : null;
  if (financialAccount !== null && (typeof financialAccount !== "string" || !ID_RE.test(financialAccount))) throw new Error("financialAccount must be a Stripe id");
  const nowMs = () => (typeof now === "function" ? now() : now);
  const nowSec = () => Math.floor(nowMs() / 1000);
  const say = (line) => { if (typeof log === "function") log(line); };
  const kill = () => {
    const s = typeof killState === "function" ? killState() : (killState ?? {});
    return { suspended: Boolean(s?.suspended), revoked: Boolean(s?.revoked), paused: Boolean(s?.paused) };
  };
  const interval = stripeIntervalOf(pol.window);

  // ------------------------------------------------------------- state
  function loadState() {
    if (!existsSync(statePath)) {
      return { v: 1, kind: CARD_ISSUER_STATE_KIND, owner: pol.owner, agent: pol.agent, cardholder: null, holderLimit: null, holderSeq: 0, cards: [], denied: [] };
    }
    const st = JSON.parse(readFileSync(statePath, "utf8"));
    if (st.kind !== CARD_ISSUER_STATE_KIND) throw new Error(`${statePath} is not a card issuer state file`);
    if (normalizeFingerprint(st.agent) !== normalizeFingerprint(pol.agent) || normalizeFingerprint(st.owner) !== normalizeFingerprint(pol.owner)) {
      throw new Error(`${statePath} belongs to agent ${st.agent} / owner ${st.owner}; refusing to reuse its cardholder and nonces`);
    }
    if (!Array.isArray(st.cards)) st.cards = [];
    if (!Array.isArray(st.denied)) st.denied = [];
    if (!Number.isInteger(st.holderSeq)) st.holderSeq = 0;
    return st;
  }
  const saveState = (st) => {
    const cards = st.cards.length > MAX_STATE_CARDS ? st.cards.slice(-MAX_STATE_CARDS) : st.cards;
    writeAtomic(statePath, `${JSON.stringify({ ...st, cards }, null, 2)}\n`, 0o600);
  };

  // One call at a time: two issues in flight could both pass the window check.
  let chain = Promise.resolve();
  const serial = (fn) => {
    const run = chain.then(fn);
    chain = run.catch(() => {});
    return run;
  };

  const windowOf = (tSec) => cardWindowBounds(pol.window, tSec);
  const inWindow = (st, start) => st.cards.filter((c) => c.windowStart === start.toString());
  const ledger = (st, tSec) => {
    const { start } = windowOf(tSec);
    return inWindow(st, start).map((c) => ({ amount: c.amount, at: c.at }));
  };
  const extraIn = (st, start) => inWindow(st, start).reduce((sum, c) => sum + BigInt(c.overage ?? "0"), 0n);

  // ------------------------------------------------------------- cardholder
  async function ensureCardholder(st) {
    if (st.cardholder?.id) return st.cardholder.id;
    if (!profile) throw new CardIssueError("NO_CARDHOLDER_PROFILE", "this agent has no cardholder yet: give the issuer a cardholder profile (name + billing address) for the first card");
    const controls = toStripeCardholderControls(pol);
    const params = {
      ...profile,
      status: "active",
      metadata: { kf_owner_fpr: pol.owner, kf_agent_fpr: pol.agent },
      spending_controls: controls.spending_controls,
    };
    const ch = await stripe.createCardholder(params, { idempotencyKey: `kf-holder-${keyDigest({ owner: pol.owner, agent: pol.agent, policyHash })}` });
    if (typeof ch?.id !== "string" || !ID_RE.test(ch.id)) throw new CardIssueError("STRIPE_BAD_ANSWER", "Stripe returned a cardholder without an id");
    st.cardholder = { id: ch.id, createdAt: nowSec() };
    st.holderLimit = { windowStart: windowOf(nowSec()).start.toString(), interval: controls.interval, limit: controls.limit };
    saveState(st);
    say(`card issuer: cardholder ${ch.id} for agent ${pol.agent}`);
    return ch.id;
  }

  // Make the cardholder's interval limit the window cap + every approved
  // overage in the current window (+ `pendingExtra`, the card about to be
  // made). No call when Stripe already has that limit.
  async function syncHolder(st, tSec, pendingExtra = 0n) {
    if (!st.cardholder?.id) return { changed: false, limit: null };
    const { start } = windowOf(tSec);
    const want = toStripeCardholderControls(pol, { approvedExtra: (extraIn(st, start) + pendingExtra).toString() });
    const have = st.holderLimit;
    if (have && have.limit === want.limit && have.interval === want.interval) {
      if (have.windowStart !== start.toString()) { st.holderLimit = { ...have, windowStart: start.toString() }; saveState(st); }
      return { changed: false, limit: want.limit };
    }
    const seq = st.holderSeq + 1;
    await stripe.updateCardholder(st.cardholder.id, { spending_controls: want.spending_controls }, {
      idempotencyKey: `kf-holder-limit-${keyDigest({ cardholder: st.cardholder.id, seq, limit: want.limit, windowStart: start.toString() })}`,
    });
    st.holderSeq = seq;
    st.holderLimit = { windowStart: start.toString(), interval: want.interval, limit: want.limit };
    saveState(st);
    say(`card issuer: cardholder ${st.cardholder.id} limit ${want.limit ?? "none"}${want.interval ? ` ${want.interval}` : ""}`);
    return { changed: true, limit: want.limit };
  }

  const cardRef = (c) => ({
    intentId: c.intentId, cardId: c.cardId, last4: c.last4, status: c.status, amount: c.amount,
    merchantName: c.merchantName, merchantCategory: c.merchantCategory, taskId: c.taskId,
    decision: c.decision, approvalId: c.approvalId, overage: c.overage, issuedAt: c.at,
  });

  // ------------------------------------------------------------- issue
  async function issueNow(bundle) {
    const tMs = nowMs();
    const tSec = Math.floor(tMs / 1000);
    // 1 + 2: signature, pin, CRL, deadline, header vs signed document.
    let v;
    try {
      v = verifyRelayerBundle(bundle, {
        expectedKind: CARD_ISSUE_BUNDLE_KIND,
        expectFingerprint: agentFpr,
        verifyDoc: (doc) => verifyCardSpend(doc, {
          expectFingerprint: agentFpr, isRevoked, expectOwner: pol.owner, expectAgent: pol.agent, requireUnexpired: true, now: tMs,
        }),
        headerMatches: (ver) => [[bundle.intentId, ver.intentId]],
        label: "card issue bundle",
        signerRole: "agent",
      });
    } catch (e) {
      throw new CardIssueError("BAD_INTENT", e.message);
    }
    if (bundle.policyHash !== policyHash) throw new CardIssueError("POLICY_MISMATCH", `bundle policy hash ${bundle.policyHash} is not this issuer's ${policyHash}`);
    const intentId = v.intentId;
    const it = v.intent;
    const st = loadState();

    // Same intent again (a retry after a lost answer): the same card, no call.
    const done = st.cards.find((c) => c.intentId === intentId);
    if (done) return { replayed: true, card: cardRef(done) };
    if (st.denied.some((d) => d.intentId === intentId)) throw new CardIssueError("DENIED", `the owner denied intent ${intentId}`);
    // 3: a nonce belongs to one intent.
    if (st.cards.some((c) => c.nonce === it.nonce)) throw new CardIssueError("NONCE_REUSED", `nonce ${it.nonce} was already used by another card intent`);

    // 4: policy verdict.
    const verdict = evaluateCardSpend(it, pol, {
      reason: v.reason,
      spent: ledger(st, tSec),
      ownerCap: typeof ownerCap === "function" ? ownerCap() : ownerCap,
      state: kill(),
      now: tMs,
    });
    if (verdict.decision === "refuse") {
      throw new CardIssueError("REFUSED", `card refused: ${verdict.violations.filter((x) => !x.approvable).map((x) => `${x.code} (${x.message})`).join("; ")}`, { verdict });
    }
    let approvalId = null;
    if (verdict.decision === "needs-approval") {
      const codes = verdict.violations.map((x) => x.code).join(", ");
      if (!bundle.approval) throw new CardIssueError("NEEDS_APPROVAL", `card needs the owner's approval (${codes}); no card exists until then`, { verdict });
      if (!ownerFpr) throw new CardIssueError("NO_OWNER_PIN", "card needs the owner's approval but the issuer has no pinned owner fingerprint");
      let ap;
      try {
        ap = verifyCardApproval(bundle.approval, {
          expectFingerprint: ownerFpr, isRevoked, expectOwner: pol.owner, expectAgent: pol.agent, expectIntentId: intentId, requireUnexpired: true, now: tMs,
        });
      } catch (e) {
        throw new CardIssueError("BAD_APPROVAL", e.message, { verdict });
      }
      if (!ap.approve) {
        st.denied.push({ intentId, approvalId: ap.approvalId, at: tSec });
        saveState(st);
        throw new CardIssueError("DENIED", `the owner denied intent ${intentId}`, { verdict });
      }
      approvalId = ap.approvalId;
    }

    // Decision 13: the approved overage above the window cap (+ what earlier
    // approvals already added in this window), only when Stripe holds the
    // window as a cardholder interval.
    const { start } = windowOf(tSec);
    let overage = 0n;
    if (interval && verdict.violations.some((x) => x.code === "OVER_WINDOW")) {
      const used = BigInt(verdict.budget.spent);
      const cap = BigInt(pol.perWindow) + extraIn(st, start);
      const need = used + BigInt(it.amount);
      if (need > cap) overage = need - cap;
    }
    const controls = toStripeSpendingControls(pol, it, { approvedExtra: (extraIn(st, start) + overage).toString() });

    // Network, in order: cardholder, its limit for this window, the card.
    const holderId = await ensureCardholder(st);
    await syncHolder(st, tSec, overage);
    const params = {
      ...controls.card,
      cardholder: holderId,
      status: "active",
      metadata: cardMetadata({ intentId, owner: it.owner, agent: it.agent, taskId: it.taskId }),
    };
    if (financialAccount) params.financial_account_v2 = financialAccount;
    let card;
    try {
      card = scrubCardSecrets(await stripe.createCard(params, { idempotencyKey: intentId }));
    } catch (e) {
      // Don't leave a raise behind for a card that doesn't exist.
      if (overage > 0n) { try { await syncHolder(st, tSec, 0n); } catch {} }
      throw e;
    }
    if (typeof card?.id !== "string" || !ID_RE.test(card.id)) throw new CardIssueError("STRIPE_BAD_ANSWER", "Stripe returned a card without an id");
    if (card.metadata?.kf_intent_id !== undefined && card.metadata.kf_intent_id !== intentId) {
      throw new CardIssueError("STRIPE_BAD_ANSWER", `Stripe returned card ${card.id} for another intent`);
    }
    const rec = {
      intentId,
      cardId: card.id,
      last4: typeof card.last4 === "string" ? card.last4 : null,
      status: typeof card.status === "string" ? card.status : "active",
      cardholder: holderId,
      amount: it.amount,
      at: tSec,
      windowStart: start.toString(),
      nonce: it.nonce,
      taskId: it.taskId,
      merchantName: it.merchantName,
      merchantCategory: it.merchantCategory,
      merchantNetworkId: it.merchantNetworkId ?? null,
      currency: it.currency,
      deadline: it.deadline,
      decision: verdict.decision,
      approvalId,
      overage: overage.toString(),
    };
    st.cards.push(rec);
    saveState(st);
    say(`card issuer: card ${rec.cardId} (…${rec.last4 ?? "????"}) for intent ${intentId.slice(0, 16)}…, ${it.amount} ${it.currency}`);
    return { replayed: false, card: cardRef(rec), verdict: { decision: verdict.decision, violations: verdict.violations.map((x) => x.code) } };
  }

  // ------------------------------------------------------------- status / sweep
  async function statusNow({ intentId = null, refresh = false } = {}) {
    const st = loadState();
    const tSec = nowSec();
    const { start, end } = windowOf(tSec);
    let cards = st.cards;
    if (intentId) cards = cards.filter((c) => c.intentId === intentId);
    if (refresh) {
      for (const c of cards) {
        const fresh = scrubCardSecrets(await stripe.retrieveCard(c.cardId));
        if (typeof fresh?.status === "string") c.status = fresh.status;
      }
      saveState(st);
    }
    const spent = inWindow(st, start).reduce((s, c) => s + BigInt(c.amount), 0n);
    const extra = extraIn(st, start);
    return {
      owner: pol.owner,
      agent: pol.agent,
      policyHash,
      cardholder: st.cardholder?.id ?? null,
      holderLimit: st.holderLimit,
      window: { window: pol.window, start: start.toString(), end: end.toString(), interval },
      budget: {
        perWindow: pol.perWindow,
        approvedExtra: extra.toString(),
        spent: spent.toString(),
        remaining: (spent >= BigInt(pol.perWindow) + extra ? 0n : BigInt(pol.perWindow) + extra - spent).toString(),
      },
      cards: cards.map(cardRef),
      denied: st.denied.length,
    };
  }

  // Reset the cardholder limit for the current window (decision 13). Run it
  // after each window boundary; `nextSweepAt()` says when.
  async function sweepNow() {
    const st = loadState();
    return syncHolder(st, nowSec(), 0n);
  }

  return Object.freeze({
    policyHash,
    agent: pol.agent,
    owner: pol.owner,
    issue: (bundle) => serial(() => issueNow(bundle)),
    status: (opts) => serial(() => statusNow(opts)),
    sweep: () => serial(() => sweepNow()),
    nextSweepAt: () => Number(windowOf(nowSec()).end),
  });
}
