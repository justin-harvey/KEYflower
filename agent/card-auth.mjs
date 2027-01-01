// KEYflower — the card rail's real-time authorization webhook (Card Rail C3).
//
// Stripe asks this webhook about every charge on a KEYflower card
// (`issuing_authorization.request`) and waits at most 2 seconds for
// `{ "approved": true | false }`. The answer is a pure, in-memory check of the
// authorization against the signed card intent the issuer (C2) made the card
// for: the post-quantum checks already happened at issue time, so nothing here
// signs, verifies a PQ document or calls Stripe.
//
//   1. the `Stripe-Signature` header is a valid MAC of `${t}.${rawBody}` under
//      the endpoint secret, with `t` within the tolerance (400 otherwise);
//   2. the card's `kf_intent_id` metadata names an intent this issuer made a
//      card for, and the card id, agent and owner on the authorization are the
//      ones the issuer recorded;
//   3. the agent is not suspended, PQ-revoked or paused, the intent has not
//      expired, the currency is USD;
//   4. the merchant is the intent's payee (its network id if the intent pins
//      one, else `merchantKey` of the name) in the intent's category;
//   5. the card was not already used (one approved authorization per intent;
//      an increment on that authorization only up to the intent amount);
//   6. the amount is no more than the intent amount.
//
// Exact-or-decline: the reply never carries `amount` (no partial approvals).
// An internal deadline (1.5 s) declines when a hook is slow, so Stripe always
// hears an answer before its own 2 s timeout. Any error declines.
//
// The webhook also watches `issuing_authorization.created` / `.updated`. When
// `request_history` shows Stripe decided without us (`webhook_timeout` /
// `webhook_error`), or an authorization is approved that this webhook did not
// approve, it raises an alert; approved-by-fallback is the one that matters.
//
// It keeps its own ledger file (decisions, the intent state machine
// issued -> authorized | declined | needs_review -> closed | expired, alerts)
// and only READS the issuer's state file and the owner's review file, so each
// file keeps a single writer. One process owns the ledger.
//
// Review after repeated declines (Justin, 2026-12-31): a charge that keeps
// failing on a detail (wrong shop name, category, amount or currency) is not
// left to loop. After `maxDeclines` such declines (default 3) the intent is
// paused as `needs_review`, an alert says what checkout sent and what the
// intent says, and every further charge is declined NEEDS_REVIEW until the
// owner runs `kf wallet card review --reopen ID` (try again) or `--close ID`
// (stop for good; the fix is a new intent with the details checkout shows).
// Declines that are not about the purchase details (our own deadline, an
// internal error, the kill switch, a canceled card) never count.
//
// Names no algorithm and imports no node:crypto (test/run.mjs §0): the MAC is
// `stripeWebhookMac` in src/suite.mjs.

import { readFileSync, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { formatFingerprint, normalizeFingerprint } from "../identity.mjs";
import { stripeWebhookMac, bytesEqual } from "../src/suite.mjs";
import { writeAtomic } from "../src/fs.mjs";
import { merchantKey } from "./card.mjs";
import { categoryInfo } from "./card-categories.mjs";
import { STRIPE_API_VERSION, redactSecrets } from "./card-stripe.mjs";
import { CARD_ISSUER_STATE_KIND } from "./card-issuer.mjs";

export const CARD_AUTH_STATE_KIND = "keyflower/card-auth-state/v1";
export const CARD_REVIEW_KIND = "keyflower/card-review/v1";
export const DEFAULT_MAX_DECLINES = 3;
export const MAX_MAX_DECLINES = 20;
// The declines that count toward a review: the purchase details did not match.
export const REVIEW_COUNTED = Object.freeze(["MERCHANT_MISMATCH", "CATEGORY_MISMATCH", "OVER_INTENT", "BAD_AMOUNT", "CURRENCY_NOT_ALLOWED"]);
export const REVIEW_DECISIONS = Object.freeze(["reopen", "close"]);
export const AUTH_DEADLINE_MS = 1500;          // Stripe waits 2 s; answer well before
export const SIGNATURE_TOLERANCE_SEC = 300;    // Stripe's libraries default to 5 minutes
export const MAX_WEBHOOK_BYTES = 256 * 1024;
export const FALLBACK_REASONS = Object.freeze(["webhook_timeout", "webhook_error"]);
const MAX_INTENTS = 5000;
const MAX_EVENTS = 2000;
const MAX_ALERTS = 2000;
const SECRET_RE = /^whsec_[A-Za-z0-9+/=_-]{8,256}$/;
const ID_RE = /^[A-Za-z0-9_]{1,128}$/;
const HEX_RE = /^[0-9a-f]{64}$/;

// Decline codes (the reply's metadata.kf_reason).
export const AUTH_DECLINES = Object.freeze([
  "LIVE_MODE", "BAD_REQUEST", "BAD_AMOUNT", "CURRENCY_NOT_ALLOWED",
  "NO_INTENT", "UNKNOWN_INTENT", "CARD_MISMATCH", "AGENT_MISMATCH", "OWNER_MISMATCH",
  "SESSION_SUSPENDED", "PQ_REVOKED", "ACCOUNT_PAUSED", "CARD_CANCELED",
  "INTENT_INCOMPLETE", "INTENT_EXPIRED", "MERCHANT_MISMATCH", "CATEGORY_MISMATCH",
  "CARD_ALREADY_USED", "OVER_INTENT", "DEADLINE", "INTERNAL_ERROR",
  "NEEDS_REVIEW", "REVIEW_CLOSED",
]);
// Alert codes (C5 folds these into the hash-chained wallet audit).
export const AUTH_ALERTS = Object.freeze([
  "APPROVED_BY_FALLBACK", "WEBHOOK_FALLBACK", "APPROVED_WITHOUT_WEBHOOK", "AUTH_WITHOUT_INTENT", "LIVE_MODE_EVENT", "WEBHOOK_INTERNAL_ERROR",
  "DECLINES_NEED_REVIEW",
]);

export class CardAuthError extends Error {
  constructor(code, message) { super(message); this.name = "CardAuthError"; this.code = code; }
}

// ---------------------------------------------------------------------------
// Stripe-Signature
// ---------------------------------------------------------------------------

function checkSecret(s) {
  if (typeof s !== "string" || !SECRET_RE.test(s)) throw new CardAuthError("BAD_SECRET", "the webhook signing secret must look like whsec_…");
  return s;
}

// The header Stripe would send for `payload` at unix time `t` (tests, the mock).
export function stripeSignatureHeader(secret, payload, t) {
  const mac = stripeWebhookMac(checkSecret(secret), `${t}.${Buffer.isBuffer(payload) ? payload.toString("utf8") : payload}`).toString("hex");
  return `t=${t},v1=${mac}`;
}

// Checks the header against the raw body. `secrets`: one whsec_ or a list
// (during a secret roll both are valid). Returns { t }; throws CardAuthError.
export function verifyStripeSignature(payload, header, secrets, { toleranceSec = SIGNATURE_TOLERANCE_SEC, now = Date.now() } = {}) {
  const list = (Array.isArray(secrets) ? secrets : [secrets]).map(checkSecret);
  if (list.length === 0) throw new CardAuthError("BAD_SECRET", "no webhook signing secret");
  if (!Number.isInteger(toleranceSec) || toleranceSec < 1) throw new CardAuthError("BAD_TOLERANCE", "the signature tolerance must be a positive number of seconds (never 0)");
  if (typeof header !== "string" || header.length === 0 || header.length > 4096) throw new CardAuthError("NO_SIGNATURE", "no Stripe-Signature header");
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), "utf8");
  let t = null;
  const v1 = [];
  for (const part of header.split(",")) {
    const i = part.indexOf("=");
    if (i <= 0) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k === "t") { if (t !== null || !/^\d{1,12}$/.test(v)) throw new CardAuthError("BAD_SIGNATURE", "Stripe-Signature has a bad timestamp"); t = Number(v); }
    else if (k === "v1" && HEX_RE.test(v)) v1.push(Buffer.from(v, "hex"));
    // v0 (sandbox-only legacy scheme) and unknown entries are ignored, as Stripe asks.
  }
  if (t === null) throw new CardAuthError("BAD_SIGNATURE", "Stripe-Signature has no timestamp");
  if (v1.length === 0) throw new CardAuthError("BAD_SIGNATURE", "Stripe-Signature has no v1 signature");
  const nowSec = Math.floor((typeof now === "function" ? now() : now) / 1000);
  if (Math.abs(nowSec - t) > toleranceSec) throw new CardAuthError("STALE_SIGNATURE", `Stripe-Signature timestamp is ${nowSec - t} s away from now (tolerance ${toleranceSec} s)`);
  const signed = Buffer.concat([Buffer.from(`${t}.`, "utf8"), body]);
  let okSig = false;
  for (const sec of list) {
    const want = stripeWebhookMac(sec, signed);
    for (const got of v1) if (bytesEqual(want, got)) okSig = true; // no early exit
  }
  if (!okSig) throw new CardAuthError("BAD_SIGNATURE", "Stripe-Signature does not match the body");
  return { t };
}

// ---------------------------------------------------------------------------
// What checkout sent, and how to fix a decline (for the owner's review)
// ---------------------------------------------------------------------------

const clip = (v, n) => (typeof v === "string" ? v.replace(/[^\x20-\x7e]/g, "?").slice(0, n) : null);

// The merchant details Stripe reported for one authorization. No card data.
export function seenAtCheckout(authz) {
  const m = authz?.merchant_data && typeof authz.merchant_data === "object" ? authz.merchant_data : {};
  const p = authz?.pending_request && typeof authz.pending_request === "object" ? authz.pending_request : {};
  return {
    merchantName: clip(m.name, 100),
    category: clip(m.category, 80),
    networkId: clip(m.network_id, 32),
    amount: Number.isSafeInteger(p.amount) && p.amount >= 0 ? String(p.amount) : null,
    currency: clip(p.currency, 8),
  };
}

const cents = (v) => (v !== null && v !== undefined && /^\d+$/.test(String(v)) ? `$${(Number(v) / 100).toFixed(2)}` : "an unknown amount");
const catName = (c) => { const i = categoryInfo(c); return i ? `${c} (${i.label})` : `${c ?? "no category"}`; };

// One plain sentence: what differed, then what to do about it.
export function declineHint(code, seen = {}, record = {}) {
  switch (code) {
    case "MERCHANT_MISMATCH":
      return record.merchantNetworkId
        ? `Checkout came from network id ${seen.networkId ?? "(none)"}, the intent pins ${record.merchantNetworkId}. If it is the same shop, sign a new intent without the network id or with the one checkout shows.`
        : `Checkout named the shop "${seen.merchantName ?? ""}", the intent says "${record.merchantName ?? ""}". If it is the same shop, sign a new intent with the name checkout shows (and add that name to the policy's merchants).`;
    case "CATEGORY_MISMATCH":
      return `Checkout reported the category ${catName(seen.category)}, the intent says ${catName(record.merchantCategory)}. Sign a new intent with the category checkout shows; if the policy does not list it, the owner adds it first.`;
    case "OVER_INTENT":
      return `Checkout asked for ${cents(seen.amount)}, the intent allows ${cents(record.amount)}. Sign a new intent for the real total (taxes and fees included).`;
    case "CURRENCY_NOT_ALLOWED":
      return `Checkout charged in ${seen.currency ? seen.currency.toUpperCase() : "another currency"}; the card rail pays in USD only. Ask the shop for a USD checkout.`;
    case "BAD_AMOUNT":
      return "Checkout sent no usable amount. Try the purchase again, or ask the shop.";
    default:
      return "";
  }
}

// ---------------------------------------------------------------------------
// The decision (pure)
// ---------------------------------------------------------------------------

const decline = (code, message) => ({ approved: false, code, message });
const sameFpr = (a, b) => {
  try { return normalizeFingerprint(a) === normalizeFingerprint(b); } catch { return false; }
};
const uint = (v) => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? BigInt(v) : null);

// `authz`  the Issuing Authorization from the event (event.data.object)
// `record` the issuer's card record for authz.card.metadata.kf_intent_id, or null
// `entry`  this webhook's ledger entry for that intent, or null
// `kill`   { suspended, revoked, paused }; `revoked` = the agent is on the CRL
// Never throws: any surprise is a decline.
export function decideCardAuthorization(authz, { record, entry = null, agent, owner, kill = {}, revoked = false, nowSec }) {
  try {
    if (!authz || typeof authz !== "object" || Array.isArray(authz)) return decline("BAD_REQUEST", "no authorization object");
    if (authz.livemode !== false) return decline("LIVE_MODE", "the card rail runs in test mode only");
    if (typeof authz.id !== "string" || !ID_RE.test(authz.id)) return decline("BAD_REQUEST", "authorization has no id");
    const pending = authz.pending_request;
    if (!pending || typeof pending !== "object") return decline("BAD_REQUEST", "no pending_request");
    const amount = uint(pending.amount);
    if (amount === null || amount === 0n) return decline("BAD_AMOUNT", "pending_request.amount must be a positive integer");
    if (pending.currency !== "usd" || (authz.currency !== undefined && authz.currency !== "usd")) return decline("CURRENCY_NOT_ALLOWED", "only USD");

    const card = authz.card;
    const md = card && typeof card === "object" ? card.metadata : null;
    const intentId = md && typeof md === "object" ? md.kf_intent_id : undefined;
    if (typeof intentId !== "string" || intentId.length === 0) return decline("NO_INTENT", "the card carries no kf_intent_id");
    if (!record) return decline("UNKNOWN_INTENT", `no card was issued for intent ${intentId.slice(0, 16)}…`);
    if (record.intentId !== intentId || typeof card.id !== "string" || card.id !== record.cardId) return decline("CARD_MISMATCH", "the card is not the one issued for this intent");
    if (!sameFpr(md.kf_agent_fpr, agent)) return decline("AGENT_MISMATCH", "the card's agent is not this webhook's agent");
    if (!sameFpr(md.kf_owner_fpr, owner)) return decline("OWNER_MISMATCH", "the card's owner is not this webhook's owner");

    if (kill.suspended) return decline("SESSION_SUSPENDED", "the agent is suspended");
    if (kill.revoked || revoked) return decline("PQ_REVOKED", "the agent's identity is revoked");
    if (kill.paused) return decline("ACCOUNT_PAUSED", "the owner paused all agents");
    if (record.status === "canceled" || record.status === "inactive") return decline("CARD_CANCELED", `the issuer marked the card ${record.status}`);
    if (entry?.state === "closed") return decline("REVIEW_CLOSED", "the owner closed this intent after reviewing its declines");
    if (entry?.state === "needs_review") return decline("NEEDS_REVIEW", "this card is paused after repeated declines until the owner reviews it (kf wallet card review)");

    if (typeof record.deadline !== "string" || !/^\d+$/.test(record.deadline) || typeof record.amount !== "string" || !/^\d+$/.test(record.amount)) {
      return decline("INTENT_INCOMPLETE", "the issuer record has no deadline or amount");
    }
    if (BigInt(nowSec) > BigInt(record.deadline)) return decline("INTENT_EXPIRED", "the intent's deadline has passed");
    if (record.currency !== undefined && record.currency !== "usd") return decline("CURRENCY_NOT_ALLOWED", "the intent is not USD");

    const m = authz.merchant_data;
    if (!m || typeof m !== "object") return decline("MERCHANT_MISMATCH", "no merchant_data");
    if (record.merchantNetworkId) {
      if (m.network_id !== record.merchantNetworkId) return decline("MERCHANT_MISMATCH", "the merchant network id is not the intent's");
    } else {
      let k = null;
      try { k = merchantKey(String(m.name ?? "")); } catch { k = null; }
      if (k === null || k !== merchantKey(record.merchantName)) return decline("MERCHANT_MISMATCH", "the merchant is not the intent's payee");
    }
    if (m.category !== record.merchantCategory) return decline("CATEGORY_MISMATCH", "the merchant category is not the intent's");

    const cap = BigInt(record.amount);
    const auths = entry?.auths ?? {};
    const mine = auths[authz.id];
    if (mine?.approved) {
      // Stripe re-sends the request for an increment on an approved
      // authorization; pending_request.amount is the increment.
      const total = BigInt(mine.amount) + amount;
      if (total > cap) return decline("OVER_INTENT", `the increment takes the authorization to ${total}, above the intent's ${cap}`);
      return { approved: true, code: "APPROVED", message: "increment within the intent", increment: true, total: total.toString() };
    }
    if (Object.entries(auths).some(([id, a]) => id !== authz.id && a.approved)) return decline("CARD_ALREADY_USED", "this single-use intent already has an approved authorization");
    if (amount > cap) return decline("OVER_INTENT", `amount ${amount} is above the intent's ${cap}`);
    return { approved: true, code: "APPROVED", message: "matches the signed intent", increment: false, total: amount.toString() };
  } catch (e) {
    return decline("INTERNAL_ERROR", e?.message || String(e));
  }
}

// ---------------------------------------------------------------------------
// createCardAuthorizer
// ---------------------------------------------------------------------------
//
//   secrets            whsec_ endpoint secret, or a list during a roll
//   issuerStatePath    the card issuer's state file (read only)
//   statePath          this webhook's ledger file (0600)
//   owner, agent       the pinned fingerprints (must match the issuer state)
//   killState()        -> { suspended, revoked, paused } (may be async)
//   isRevoked(fpr)     live CRL (may be async)
//   deadlineMs         internal deadline for a request decision (default 1500)
//   maxDeclines        detail declines before an intent needs review (default 3)
//   reviewPath         the owner's review decisions (read only; written by
//                      `kf wallet card review`), or null
//   onAlert(alert)     called for every new alert
export function createCardAuthorizer({
  secrets,
  issuerStatePath,
  statePath,
  owner,
  agent,
  killState = null,
  isRevoked = null,
  deadlineMs = AUTH_DEADLINE_MS,
  maxDeclines = DEFAULT_MAX_DECLINES,
  reviewPath = null,
  toleranceSec = SIGNATURE_TOLERANCE_SEC,
  apiVersion = STRIPE_API_VERSION,
  now = Date.now,
  onAlert = null,
  log = null,
} = {}) {
  const secretList = (Array.isArray(secrets) ? secrets : [secrets]).map(checkSecret);
  if (typeof issuerStatePath !== "string" || !issuerStatePath) throw new Error("card webhook needs the issuer's statePath");
  if (typeof statePath !== "string" || !statePath) throw new Error("card webhook needs its own statePath");
  if (statePath === issuerStatePath) throw new Error("the webhook ledger must not be the issuer's state file (one writer per file)");
  if (!owner || !agent) throw new Error("card webhook needs the pinned owner and agent fingerprints");
  const OWNER = formatFingerprint(owner);
  const AGENT = formatFingerprint(agent);
  if (!Number.isInteger(deadlineMs) || deadlineMs < 1 || deadlineMs >= 2000) throw new Error("deadlineMs must be 1..1999 (Stripe waits 2000 ms)");
  if (!Number.isInteger(maxDeclines) || maxDeclines < 1 || maxDeclines > MAX_MAX_DECLINES) throw new Error(`maxDeclines must be 1..${MAX_MAX_DECLINES}`);
  if (reviewPath !== null && (typeof reviewPath !== "string" || !reviewPath || reviewPath === statePath || reviewPath === issuerStatePath)) {
    throw new Error("the review file must be its own file (one writer per file)");
  }
  const nowMs = () => (typeof now === "function" ? now() : now);
  const say = (line) => { if (typeof log === "function") log(redactSecrets(line)); };

  // ----------------------------------------------------------- ledger
  function loadLedger() {
    if (!existsSync(statePath)) return { v: 1, kind: CARD_AUTH_STATE_KIND, owner: OWNER, agent: AGENT, intents: {}, events: {}, alerts: [] };
    const st = JSON.parse(readFileSync(statePath, "utf8"));
    if (st.kind !== CARD_AUTH_STATE_KIND) throw new Error(`${statePath} is not a card webhook ledger`);
    if (!sameFpr(st.agent, AGENT) || !sameFpr(st.owner, OWNER)) throw new Error(`${statePath} belongs to agent ${st.agent} / owner ${st.owner}`);
    st.intents ??= {}; st.events ??= {}; st.alerts ??= [];
    return st;
  }
  const L = loadLedger();
  function save() {
    const ids = Object.keys(L.intents);
    if (ids.length > MAX_INTENTS) for (const id of ids.slice(0, ids.length - MAX_INTENTS)) delete L.intents[id];
    const ev = Object.keys(L.events);
    if (ev.length > MAX_EVENTS) for (const id of ev.slice(0, ev.length - MAX_EVENTS)) delete L.events[id];
    if (L.alerts.length > MAX_ALERTS) L.alerts = L.alerts.slice(-MAX_ALERTS);
    writeAtomic(statePath, `${JSON.stringify(L, null, 2)}\n`, 0o600);
  }
  function alert(code, fields) {
    const key = `${code}:${fields.authorization ?? ""}:${fields.key ?? ""}`;
    if (L.alerts.some((a) => a.key === key)) return null;
    const a = { code, at: Math.floor(nowMs() / 1000), key, ...fields };
    L.alerts.push(a);
    say(`card webhook ALERT ${code}: ${fields.message ?? ""}`);
    if (typeof onAlert === "function") { try { onAlert(a); } catch {} }
    return a;
  }

  // ----------------------------------------------------------- issuer state (read only, cached by mtime)
  let cache = { mtimeMs: -1, size: -1, byIntent: new Map() };
  function issuerRecord(intentId) {
    if (typeof intentId !== "string") return null;
    if (!existsSync(issuerStatePath)) return null;
    const s = statSync(issuerStatePath);
    if (s.mtimeMs !== cache.mtimeMs || s.size !== cache.size) {
      const st = JSON.parse(readFileSync(issuerStatePath, "utf8"));
      if (st.kind !== CARD_ISSUER_STATE_KIND) throw new Error(`${issuerStatePath} is not a card issuer state file`);
      if (!sameFpr(st.agent, AGENT) || !sameFpr(st.owner, OWNER)) throw new Error(`${issuerStatePath} belongs to another agent / owner`);
      cache = { mtimeMs: s.mtimeMs, size: s.size, byIntent: new Map((st.cards ?? []).map((c) => [c.intentId, c])) };
    }
    return cache.byIntent.get(intentId) ?? null;
  }

  // ----------------------------------------------------------- owner review decisions (read only, cached by mtime)
  let rcache = { mtimeMs: -1, size: -1, decisions: {} };
  function reviewDecision(intentId) {
    if (!reviewPath || !existsSync(reviewPath)) return null;
    const s = statSync(reviewPath);
    if (s.mtimeMs !== rcache.mtimeMs || s.size !== rcache.size) {
      const st = JSON.parse(readFileSync(reviewPath, "utf8"));
      if (st.kind !== CARD_REVIEW_KIND) throw new Error(`${reviewPath} is not a card review file`);
      if (!sameFpr(st.agent, AGENT) || !sameFpr(st.owner, OWNER)) throw new Error(`${reviewPath} belongs to another agent / owner`);
      rcache = { mtimeMs: s.mtimeMs, size: s.size, decisions: st.decisions ?? {} };
    }
    return Object.hasOwn(rcache.decisions, intentId) ? rcache.decisions[intentId] : null;
  }
  // A decision applies only to the flag it answers (flaggedAt), so an old
  // "reopen" can't wave through a later pause.
  function applyReview(intentId) {
    const e = L.intents[intentId];
    if (!e || e.state !== "needs_review" || !e.review) return;
    const r = reviewDecision(intentId);
    if (!r || r.flaggedAt !== e.review.flaggedAt || !REVIEW_DECISIONS.includes(r.decision)) return;
    e.review.resolved = { decision: r.decision, at: Number.isSafeInteger(r.at) ? r.at : Math.floor(nowMs() / 1000), ...(typeof r.note === "string" ? { note: clip(r.note, 200) } : {}) };
    if (r.decision === "reopen") { e.state = "declined"; e.strikes = 0; }
    else e.state = "closed";
    (e.reviews ??= []).push(e.review);
    if (e.reviews.length > 20) e.reviews = e.reviews.slice(-20);
    delete e.review;
  }

  // ----------------------------------------------------------- hooks under the deadline
  async function hooks(deadlineAt) {
    const work = Promise.all([
      Promise.resolve(typeof killState === "function" ? killState() : (killState ?? {})),
      Promise.resolve(typeof isRevoked === "function" ? isRevoked(AGENT) : false),
    ]);
    let timer;
    const late = new Promise((r) => { timer = setTimeout(() => r(null), Math.max(0, deadlineAt - nowMs())); });
    try {
      const got = await Promise.race([work, late]);
      if (got === null) return null;
      const [k, r] = got;
      return { kill: { suspended: Boolean(k?.suspended), revoked: Boolean(k?.revoked), paused: Boolean(k?.paused) }, revoked: Boolean(r) };
    } finally { clearTimeout(timer); }
  }

  // ----------------------------------------------------------- request (2 s path)
  async function onRequest(event, startedAt) {
    const authz = event.data?.object;
    const deadlineAt = startedAt + deadlineMs;
    let h = null;
    let hookErr = null;
    try { h = await hooks(deadlineAt); } catch (e) { hookErr = e; }
    // From here to the save, no await: the check and the record are one step,
    // so two authorizations can't both use one single-use intent.
    // The same event again (a redelivery, or two at once): the stored answer.
    const again = L.events[event.id];
    if (again) return { approved: again.approved, code: again.code, replayed: true };
    const intentId = authz?.card?.metadata?.kf_intent_id;
    let d;
    let record = null;
    if (hookErr) d = decline("INTERNAL_ERROR", `a kill-switch / CRL hook failed: ${hookErr.message}`);
    else if (h === null || nowMs() > deadlineAt) d = decline("DEADLINE", `no decision within ${deadlineMs} ms`);
    else {
      try { record = issuerRecord(intentId); } catch (e) { d = decline("INTERNAL_ERROR", `issuer state unreadable: ${e.message}`); }
      if (!d && typeof intentId === "string") {
        try { applyReview(intentId); } catch (e) { d = decline("INTERNAL_ERROR", `review file unreadable: ${e.message}`); }
      }
      d ??= decideCardAuthorization(authz, {
        record, entry: typeof intentId === "string" ? L.intents[intentId] : null, agent: AGENT, owner: OWNER,
        kill: h.kill, revoked: h.revoked, nowSec: Math.floor(nowMs() / 1000),
      });
    }
    const authId = typeof authz?.id === "string" && ID_RE.test(authz.id) ? authz.id : null;
    const amount = uint(authz?.pending_request?.amount);
    if (typeof intentId === "string" && /^[0-9a-f]{16,128}$/.test(intentId) && authId && d.code !== "NO_INTENT" && d.code !== "UNKNOWN_INTENT") {
      const e = (L.intents[intentId] ??= { state: "issued", auths: {} });
      const prev = e.auths[authId];
      if (d.approved) {
        e.auths[authId] = { approved: true, amount: d.total, at: Math.floor(nowMs() / 1000), increments: (prev?.increments ?? 0) + (d.increment ? 1 : 0) };
        e.state = "authorized";
      } else if (!prev?.approved) {
        // A declined increment leaves the approved authorization as it was.
        const at = Math.floor(nowMs() / 1000);
        const counts = REVIEW_COUNTED.includes(d.code) && e.state !== "authorized";
        const seen = seenAtCheckout(authz);
        e.auths[authId] = { approved: false, amount: amount === null ? "0" : amount.toString(), code: d.code, at, ...(counts ? { seen, hint: declineHint(d.code, seen, record ?? {}) } : {}) };
        if (e.state === "issued") e.state = "declined";
        if (counts) {
          e.strikes = (e.strikes ?? 0) + 1;
          if (e.strikes >= maxDeclines && e.state !== "needs_review" && e.state !== "closed") {
            const recent = Object.entries(e.auths).filter(([, a]) => !a.approved && REVIEW_COUNTED.includes(a.code)).slice(-e.strikes);
            e.state = "needs_review";
            e.review = { flaggedAt: at, declines: e.strikes, codes: [...new Set(recent.map(([, a]) => a.code))] };
            alert("DECLINES_NEED_REVIEW", {
              authorization: authId, intentId, key: `${at}`,
              message: `intent ${intentId.slice(0, 16)}… was declined ${e.strikes} times (${e.review.codes.join(", ")}); its card is paused until you review it: kf wallet card review`,
            });
          }
        }
      }
    }
    if (d.code === "NO_INTENT" || d.code === "UNKNOWN_INTENT") alert("AUTH_WITHOUT_INTENT", { authorization: authId, message: d.message });
    if (d.code === "LIVE_MODE") alert("LIVE_MODE_EVENT", { authorization: authId, message: "a live-mode authorization reached the test-mode webhook" });
    if (d.code === "INTERNAL_ERROR") alert("WEBHOOK_INTERNAL_ERROR", { authorization: authId, key: event.id, message: d.message });
    L.events[event.id] = { type: event.type, approved: d.approved, code: d.code, authorization: authId, at: Math.floor(nowMs() / 1000) };
    try { save(); } catch (e) {
      // Can't record it: don't approve what we can't remember approving.
      say(`card webhook: ledger write failed (${e.message}); declining`);
      return { approved: false, code: "INTERNAL_ERROR" };
    }
    say(`card webhook: ${authId ?? "?"} ${d.approved ? "APPROVED" : `declined ${d.code}`} (${nowMs() - startedAt} ms)`);
    return { approved: d.approved, code: d.code };
  }

  // ----------------------------------------------------------- monitor (created / updated)
  function onAuthorizationEvent(event) {
    if (L.events[event.id]) return { duplicate: true };
    const a = event.data?.object ?? {};
    const authId = typeof a.id === "string" ? a.id : null;
    const intentId = a.card?.metadata?.kf_intent_id;
    const raised = [];
    if (a.livemode !== false) { const x = alert("LIVE_MODE_EVENT", { authorization: authId, message: "a live-mode authorization event reached the test-mode webhook" }); if (x) raised.push(x); }
    const hist = Array.isArray(a.request_history) ? a.request_history : [];
    hist.forEach((r, i) => {
      if (!FALLBACK_REASONS.includes(r?.reason)) return;
      const base = { authorization: authId, intentId: typeof intentId === "string" ? intentId : null, key: `${r.created ?? i}`, reason: r.reason, amount: r.amount ?? null };
      const x = r.approved
        ? alert("APPROVED_BY_FALLBACK", { ...base, message: `Stripe APPROVED ${authId} by its fallback (${r.reason}); KEYflower never approved it` })
        : alert("WEBHOOK_FALLBACK", { ...base, message: `Stripe decided ${authId} without the webhook (${r.reason}); declined` });
      if (x) raised.push(x);
    });
    if (a.approved === true && !hist.some((r) => FALLBACK_REASONS.includes(r?.reason) && r.approved)) {
      const mine = typeof intentId === "string" ? L.intents[intentId]?.auths?.[authId] : null;
      if (!mine?.approved) {
        const x = alert(typeof intentId === "string" && issuerRecordSafe(intentId) ? "APPROVED_WITHOUT_WEBHOOK" : "AUTH_WITHOUT_INTENT", {
          authorization: authId, intentId: typeof intentId === "string" ? intentId : null,
          message: `authorization ${authId} is approved but this webhook never approved it`,
        });
        if (x) raised.push(x);
      }
    }
    L.events[event.id] = { type: event.type, authorization: authId, at: Math.floor(nowMs() / 1000), alerts: raised.map((x) => x.code) };
    save();
    return { alerts: raised };
  }
  function issuerRecordSafe(id) { try { return issuerRecord(id); } catch { return null; } }

  // ----------------------------------------------------------- one webhook delivery
  // { body: Buffer|string (raw), headers: { "stripe-signature": … } } ->
  // { status, headers, body (string) }. Never throws.
  async function handle({ body, headers = {} }) {
    const startedAt = nowMs();
    const json = (status, obj, extra = {}) => ({ status, headers: { "content-type": "application/json", ...extra }, body: JSON.stringify(obj) });
    const raw = Buffer.isBuffer(body) ? body : Buffer.from(String(body ?? ""), "utf8");
    if (raw.length > MAX_WEBHOOK_BYTES) return json(413, { error: "body too large" });
    const sig = headers["stripe-signature"] ?? headers["Stripe-Signature"];
    try {
      verifyStripeSignature(raw, sig, secretList, { toleranceSec, now: startedAt });
    } catch (e) {
      say(`card webhook: refused a delivery (${e.code ?? "error"})`);
      return json(400, { error: e.code ?? "BAD_SIGNATURE" });
    }
    let event;
    try { event = JSON.parse(raw.toString("utf8")); } catch { return json(400, { error: "body is not JSON" }); }
    if (!event || typeof event !== "object" || typeof event.id !== "string" || typeof event.type !== "string") return json(400, { error: "not a Stripe event" });
    if (event.type === "issuing_authorization.request") {
      let r;
      try { r = await onRequest(event, startedAt); } catch (e) { say(`card webhook: ${e.message}; declining`); r = { approved: false, code: "INTERNAL_ERROR" }; }
      const reply = { approved: r.approved === true };
      if (!reply.approved) reply.metadata = { kf_reason: r.code };
      return json(200, reply, { "Stripe-Version": apiVersion });
    }
    if (event.type === "issuing_authorization.created" || event.type === "issuing_authorization.updated") {
      try { onAuthorizationEvent(event); } catch (e) { say(`card webhook: monitor failed on ${event.id}: ${e.message}`); return json(500, { error: "monitor failed" }); }
      return json(200, { received: true });
    }
    return json(200, { received: true, ignored: event.type });
  }

  // ----------------------------------------------------------- reading the ledger
  function intentStates() {
    const tSec = BigInt(Math.floor(nowMs() / 1000));
    const out = [];
    let cards = [];
    try {
      if (existsSync(issuerStatePath)) cards = JSON.parse(readFileSync(issuerStatePath, "utf8")).cards ?? [];
    } catch { cards = []; }
    for (const c of cards) {
      const e = L.intents[c.intentId];
      let state = e?.state ?? "issued";
      if (state !== "authorized" && state !== "closed" && typeof c.deadline === "string" && tSec > BigInt(c.deadline)) state = "expired";
      const approved = e ? Object.entries(e.auths).filter(([, a]) => a.approved) : [];
      out.push({
        intentId: c.intentId, cardId: c.cardId, last4: c.last4, amount: c.amount, merchantName: c.merchantName, state,
        authorized: approved.reduce((s, [, a]) => s + BigInt(a.amount), 0n).toString(),
        declines: e ? Object.values(e.auths).filter((a) => !a.approved).length : 0,
        ...(e?.review ? { review: { ...e.review } } : {}),
      });
    }
    return out;
  }

  return Object.freeze({
    agent: AGENT,
    owner: OWNER,
    handle,
    intents: intentStates,
    alerts: () => L.alerts.map((a) => ({ ...a })),
    entry: (intentId) => (L.intents[intentId] ? structuredClone(L.intents[intentId]) : null),
  });
}

// ---------------------------------------------------------------------------
// The owner's review file (written by `kf wallet card review`, read by the
// webhook). One decision per intent; it answers one pause (flaggedAt).
// ---------------------------------------------------------------------------
export function readCardReviews(reviewPath, { owner, agent }) {
  const O = formatFingerprint(owner), A = formatFingerprint(agent);
  if (!existsSync(reviewPath)) return { v: 1, kind: CARD_REVIEW_KIND, owner: O, agent: A, decisions: {} };
  const st = JSON.parse(readFileSync(reviewPath, "utf8"));
  if (st.kind !== CARD_REVIEW_KIND) throw new Error(`${reviewPath} is not a card review file`);
  if (!sameFpr(st.agent, A) || !sameFpr(st.owner, O)) throw new Error(`${reviewPath} belongs to agent ${st.agent} / owner ${st.owner}`);
  st.decisions ??= {};
  return st;
}

export function writeCardReviewDecision(reviewPath, { owner, agent, intentId, decision, flaggedAt, note = null, now = Date.now() }) {
  if (!REVIEW_DECISIONS.includes(decision)) throw new Error(`a review decision is ${REVIEW_DECISIONS.join(" or ")}`);
  if (typeof intentId !== "string" || !/^[0-9a-f]{16,128}$/.test(intentId)) throw new Error("intentId must be the intent's hex id");
  if (!Number.isSafeInteger(flaggedAt) || flaggedAt < 0) throw new Error("flaggedAt must be the pause's time (from the webhook ledger)");
  if (note !== null && (typeof note !== "string" || !/^[\x20-\x7e]{1,200}$/.test(note))) throw new Error("--note must be 1..200 printable ASCII characters");
  const st = readCardReviews(reviewPath, { owner, agent });
  st.decisions[intentId] = { decision, flaggedAt, at: Math.floor((typeof now === "function" ? now() : now) / 1000), ...(note ? { note } : {}) };
  writeAtomic(reviewPath, `${JSON.stringify(st, null, 2)}\n`, 0o600);
  return st.decisions[intentId];
}

// ---------------------------------------------------------------------------
// HTTP server (node:http). Stripe reaches it through `stripe listen` or a
// reverse proxy on the desk host (decision 11); bind it to loopback.
// ---------------------------------------------------------------------------
export async function startCardAuthServer(authorizer, { host = "127.0.0.1", port = 0, path = "/stripe/issuing" } = {}) {
  const server = createServer((req, res) => {
    const url = new URL(req.url, "http://webhook");
    if (url.pathname !== path) { res.writeHead(404).end(); return; }
    if (req.method !== "POST") { res.writeHead(405, { allow: "POST" }).end(); return; }
    const chunks = [];
    let size = 0;
    let over = false;
    req.on("data", (d) => {
      size += d.length;
      if (size > MAX_WEBHOOK_BYTES) { over = true; req.destroy(); return; }
      chunks.push(d);
    });
    req.on("end", async () => {
      if (over) return;
      const r = await authorizer.handle({ body: Buffer.concat(chunks), headers: req.headers });
      res.writeHead(r.status, r.headers);
      res.end(r.body);
    });
    req.on("error", () => {});
  });
  await new Promise((r, j) => { server.once("error", j); server.listen(port, host, r); });
  const a = server.address();
  return {
    url: `http://${a.address.includes(":") ? `[${a.address}]` : a.address}:${a.port}${path}`,
    server,
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }),
  };
}
