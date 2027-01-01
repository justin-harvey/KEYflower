// KEYflower — Card Rail card intents + local card policy (Card Rail C1).
//
// The Agent Wallet's leash (`agent/wallet.mjs`) applied to Stripe Issuing
// cards. An AI agent asks to buy something; the desk turns the request into a
// `keyflower/agent-card-spend/v1` document:
//
//   1. signed by the agent's ML-DSA-87 (FIPS 204) identity under its own
//      signature domain `keyflower/v2/agent-card-spend\n` (CRYPTO-INVENTORY.md
//      §3.1), so a card signature can never be presented as an on-chain spend,
//      a spend approval or an ERC-3643 document, and none of those as a card;
//   2. checked by an owner-authored card policy (`evaluateCardSpend`): per-tx
//      and per-window caps, merchant allowlist, allowed Stripe categories
//      (only the names Stripe accepts: agent/card-categories.mjs),
//      session expiry, intent TTL, single use, USD only, test mode only and a
//      mandatory reason. Verdicts are the wallet's: allow / needs-approval /
//      refuse;
//   3. mapped to Stripe spending controls (`toStripeSpendingControls`) that are
//      never looser than the policy. Those controls are a backstop: the desk
//      and the authorization webhook (C3) stay the primary enforcement.
//
// Over-limit requests need the owner's decision, a
// `keyflower/agent-card-approval/v1` document under the domain
// `keyflower/v2/agent-card-approval\n`. A category miss is never approvable
// (CARD-RAIL-PLAN decision 9): the owner changes the policy instead.
//
// No network, no Stripe SDK, zero runtime dependencies. Imports no
// `node:crypto` and names no algorithm (test/run.mjs §0). Unlike the on-chain
// profiles nothing here uses keccak256: the intent id and the policy hash are
// suite digests, so the card rail also runs under a FIPS-only provider.

import { isPlainObject, formatFingerprint, normalizeFingerprint } from "../identity.mjs";
import { suite as getSuite, CURRENT, canonical, digest, fingerprint } from "../src/suite.mjs";
import {
  UINT64_MAX,
  DEFAULT_DOC_MAX_BYTES,
  normalizeUint,
  signPqDocument,
  verifyPqDocument,
} from "./intent-core.mjs";
import { STRIPE_CATEGORIES, isStripeCategory, suggestCategories } from "./card-categories.mjs";

export const CARD_SPEND_KIND = "keyflower/agent-card-spend/v1";
export const CARD_SPEND_PURPOSE = "agent-card-spend";
export const CARD_APPROVAL_KIND = "keyflower/agent-card-approval/v1";
export const CARD_APPROVAL_PURPOSE = "agent-card-approval";
export const CARD_POLICY_KIND = "keyflower/agent-card-policy/v1";
export const CARD_DECISIONS = Object.freeze(["APPROVE", "DENY"]);
export const CARD_MAX_BYTES = DEFAULT_DOC_MAX_BYTES;

export const CARD_RAIL = "stripe-issuing";
export const CARD_CURRENCY = "usd";
// Stripe's unconfigurable cap on one Issuing authorization: $10,000.00.
export const STRIPE_MAX_PER_AUTHORIZATION = 1_000_000;
// Largest window cap a policy may set ($1,000,000.00), so every amount handed
// to Stripe stays an exact JavaScript number.
export const MAX_CARD_WINDOW_CAP = 100_000_000;
export const DEFAULT_MAX_INTENT_TTL_SECONDS = 3600;
export const MAX_INTENT_TTL_SECONDS = 7 * 24 * 3600;
export const MIN_WINDOW_SECONDS = 60;
export const MAX_WINDOW_SECONDS = 366 * 24 * 3600;
export const MAX_POLICY_MERCHANTS = 256;
export const MAX_POLICY_CATEGORIES = 64;
export const MAX_LEDGER_ENTRIES = 10_000;
export const MAX_USES = 1000;

// Named windows that line up exactly with a Stripe spending-limit interval.
// Stripe intervals start at midnight UTC and its weeks start on Sunday.
export const CARD_WINDOWS = Object.freeze(["daily", "weekly", "monthly"]);

const DAY = 86_400n;
const WEEK = 7n * DAY;
// 1970-01-01 was a Thursday; the first Sunday 00:00 UTC is 1970-01-04.
const FIRST_SUNDAY = 3n * DAY;

const CATEGORY_RE = /^[a-z][a-z0-9_]{1,79}$/;
const NETWORK_ID_RE = /^[A-Za-z0-9]{1,32}$/;
const MERCHANT_NAME_RE = /^[\x20-\x7e]{1,100}$/;
const TASK_ID_RE = /^[\x21-\x7e]{1,128}$/;
const CURRENCY_RE = /^[a-z]{3}$/;
const LABEL_RE = /^[\x20-\x7e]{1,64}$/;

const FIELD_KEYS = new Set([
  "owner", "agent", "rail", "livemode", "amount", "currency",
  "merchantName", "merchantCategory", "merchantNetworkId", "taskId", "nonce", "deadline", "uses",
]);
const BODY_KEYS = new Set([...FIELD_KEYS, "v", "kind", "identity", "issuedAt", "reason", "evidence"]);
const APPROVAL_FIELD_KEYS = new Set(["owner", "agent", "intentId", "decision", "deadline"]);
const APPROVAL_BODY_KEYS = new Set([...APPROVAL_FIELD_KEYS, "v", "kind", "identity", "issuedAt", "reason", "evidence"]);
const POLICY_KEYS = new Set([
  "kind", "owner", "agent", "rail", "currency", "livemode", "expiresAt", "maxIntentTtlSeconds",
  "perTx", "perWindow", "window", "categories", "merchants",
]);
const MERCHANT_KEYS = new Set(["name", "networkId", "label"]);

// Hex length of the current suite's digest: the length of every intent id.
const ID_HEX_LEN = digest(getSuite(CURRENT), Buffer.alloc(0)).length * 2;
const ID_RE = new RegExp(`^[0-9a-f]{${ID_HEX_LEN}}$`);

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

function rejectUnknownKeys(obj, allowed, label) {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) throw new Error(`${label} has unknown field "${k}"`);
  }
}

const nowSeconds = (now) => BigInt(Math.floor((now instanceof Date ? now.getTime() : now) / 1000));

function normalizeFpr(fp, field) {
  try { return formatFingerprint(fp); } catch { throw new Error(`${field} must be a KEYflower fingerprint (32 hex digits)`); }
}

const sameFpr = (a, b) => normalizeFingerprint(a) === normalizeFingerprint(b);

// The doc's canonical merchant name: trimmed, inner runs of spaces collapsed.
export function canonicalMerchantName(name, field = "merchantName") {
  if (typeof name !== "string") throw new TypeError(`${field} must be a string`);
  const out = name.trim().replace(/\s+/g, " ");
  if (!MERCHANT_NAME_RE.test(out)) throw new Error(`${field} must be 1..100 printable ASCII characters`);
  return out;
}

// What two merchant names are compared by (here and in the C3 webhook): the
// letters and digits only, upper case. "Acme Cloud, Inc." === "ACME CLOUD INC".
export function merchantKey(name) {
  const key = canonicalMerchantName(name).toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (key.length === 0) throw new Error("merchant name needs at least one letter or digit");
  return key;
}

// A category must be one of the card company's own names (agent/card-categories.mjs),
// checked when the policy or intent is written, so it never fails later at
// Stripe without an explanation. The error says what to use instead.
export function categoryProblem(c, field) {
  const shown = typeof c === "string" ? JSON.stringify(c.length > 80 ? `${c.slice(0, 80)}…` : c) : String(c);
  const near = suggestCategories(typeof c === "string" ? c : "");
  const tip = near.length
    ? ` Did you mean ${near.map((x) => `${x.name} (${x.label}, MCC ${x.mcc})`).join(", or ")}?`
    : "";
  return `${field} ${shown} is not one of Stripe's ${STRIPE_CATEGORIES.length} merchant categories.${tip} See them all with: kf wallet card categories --search WORD`;
}

function normalizeCategory(c, field) {
  if (typeof c !== "string" || !CATEGORY_RE.test(c) || !isStripeCategory(c)) throw new Error(categoryProblem(c, field));
  return c;
}

function normalizeNetworkId(id, field) {
  if (id === undefined || id === null) return null;
  if (typeof id !== "string" || !NETWORK_ID_RE.test(id)) throw new Error(`${field} must be 1..32 letters or digits`);
  return id;
}

// Card numbers must never sit in a signed document (CARD-RAIL-PLAN decision
// 12): refuse any 13 to 19 digit run (spaces or dashes allowed) that passes
// the Luhn check.
function luhnValid(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}
export function containsCardNumber(text) {
  if (typeof text !== "string") return false;
  for (const m of text.matchAll(/\d(?:[ -]?\d){12,18}/g)) {
    const digits = m[0].replace(/[ -]/g, "");
    // A longer run can hide a number inside it: test every 13..19 window.
    for (let len = 13; len <= Math.min(19, digits.length); len++) {
      for (let i = 0; i + len <= digits.length; i++) if (luhnValid(digits.slice(i, i + len))) return true;
    }
  }
  return false;
}
function refuseCardNumbers(entries, label) {
  for (const [field, text] of entries) {
    if (containsCardNumber(text)) throw new Error(`${label} ${field} looks like it contains a card number; card details never go in a signed document`);
  }
}

function requireReason(reason) {
  if (!(typeof reason === "string" && reason.trim().length > 0)) {
    throw new Error("a card intent requires a non-empty reason");
  }
}

// The id of a signed card document: the suite digest of its canonical JSON
// (signature included), lower-case hex. It is the card's `intent_id` metadata
// and the Stripe Idempotency-Key for card creation (C2).
export function cardDocId(doc) {
  if (!isPlainObject(doc) || !Number.isInteger(doc.v)) throw new TypeError("cardDocId takes a signed card document");
  return digest(getSuite(doc.v), Buffer.from(canonical(doc), "utf8")).toString("hex");
}

function normalizeIntentId(id, field = "intentId") {
  if (typeof id !== "string" || !ID_RE.test(id)) throw new Error(`${field} must be ${ID_HEX_LEN} lower-case hex digits`);
  return id;
}

// ---------------------------------------------------------------------------
// card intent fields
// ---------------------------------------------------------------------------
//
// {
//   owner, agent,                 // KEYflower fingerprints; the agent signs
//   rail: "stripe-issuing",       // default
//   livemode: false,              // default; true is always refused (v1 = test mode)
//   amount,                       // minor units (cents), > 0
//   currency: "usd",              // default; anything else is refused
//   merchantName, merchantCategory, merchantNetworkId?,
//                                 // or merchant: { name, category, networkId? }
//   taskId,                       // what the purchase is for (audit)
//   nonce, deadline,              // deadline = unix seconds
//   uses: 1,                      // default; anything else is refused
// }
//
// Only malformed input throws. Out-of-policy values (another currency, more
// than one use, live mode) normalize so `evaluateCardSpend` can refuse them
// with a reason.
export function normalizeCardSpendFields(fields) {
  if (!isPlainObject(fields)) throw new TypeError("card intent fields must be a plain object");
  let f = fields;
  if (Object.hasOwn(fields, "merchant")) {
    const { merchant, ...rest } = fields;
    if (!isPlainObject(merchant)) throw new TypeError("card intent merchant must be { name, category, networkId? }");
    rejectUnknownKeys(merchant, new Set(["name", "category", "networkId", "network_id"]), "card intent merchant");
    for (const k of ["merchantName", "merchantCategory", "merchantNetworkId"]) {
      if (Object.hasOwn(rest, k)) throw new Error(`card intent gives both merchant and ${k}`);
    }
    f = { ...rest, merchantName: merchant.name, merchantCategory: merchant.category, merchantNetworkId: merchant.networkId ?? merchant.network_id ?? null };
  }
  rejectUnknownKeys(f, FIELD_KEYS, "card intent fields");
  const rail = f.rail ?? CARD_RAIL;
  if (rail !== CARD_RAIL) throw new Error(`card intent rail must be "${CARD_RAIL}"`);
  const livemode = f.livemode ?? false;
  if (typeof livemode !== "boolean") throw new TypeError("card intent livemode must be a boolean");
  const currency = f.currency ?? CARD_CURRENCY;
  if (typeof currency !== "string" || !CURRENCY_RE.test(currency)) throw new Error("card intent currency must be a lower-case ISO 4217 code");
  const uses = f.uses ?? 1;
  if (!Number.isSafeInteger(uses) || uses < 1 || uses > MAX_USES) throw new Error(`card intent uses must be an integer 1..${MAX_USES}`);
  if (typeof f.taskId !== "string" || !TASK_ID_RE.test(f.taskId)) throw new Error("card intent taskId must be 1..128 printable ASCII characters, no spaces");
  const out = {
    owner: normalizeFpr(f.owner, "owner"),
    agent: normalizeFpr(f.agent, "agent"),
    rail,
    livemode,
    amount: normalizeUint(f.amount, "amount", UINT64_MAX),
    currency,
    merchantName: canonicalMerchantName(f.merchantName),
    merchantCategory: normalizeCategory(f.merchantCategory, "merchantCategory"),
    merchantNetworkId: normalizeNetworkId(f.merchantNetworkId, "merchantNetworkId"),
    taskId: f.taskId,
    nonce: normalizeUint(f.nonce, "nonce", UINT64_MAX),
    deadline: normalizeUint(f.deadline, "deadline", UINT64_MAX),
    uses,
  };
  if (out.amount === "0") throw new Error("card intent amount must be non-zero");
  if (out.deadline === "0") throw new Error("card intent deadline must be non-zero");
  if (sameFpr(out.owner, out.agent)) throw new Error("card intent owner and agent must be different identities");
  merchantKey(out.merchantName);
  refuseCardNumbers([["merchantName", out.merchantName], ["taskId", out.taskId]], "card intent");
  return out;
}

// ---------------------------------------------------------------------------
// owner-authored card policy
// ---------------------------------------------------------------------------
//
// {
//   kind: "keyflower/agent-card-policy/v1",
//   owner, agent,                    // fingerprints: whose leash, which agent
//   rail: "stripe-issuing", currency: "usd", livemode: false,   // v1 fixed
//   expiresAt,                       // unix seconds: session expiry
//   maxIntentTtlSeconds?,            // default 3600, at most 7 days
//   perTx,                           // minor units, at most $10,000 (Stripe)
//   perWindow,                       // minor units, at least perTx
//   window,                          // "daily" | "weekly" | "monthly" (Stripe
//                                    // intervals, UTC, weeks from Sunday) or a
//                                    // number of seconds (fixed aligned windows,
//                                    // floor(t / seconds), like the wallet)
//   categories: ["…"],               // allowed Stripe merchant categories
//   merchants: [{ name, networkId?, label? }],   // merchant allowlist
// }

function normalizeWindow(w) {
  if (typeof w === "string" && CARD_WINDOWS.includes(w)) return w;
  const msg = `policy.window must be one of ${CARD_WINDOWS.join(", ")} or ${MIN_WINDOW_SECONDS}..${MAX_WINDOW_SECONDS} seconds`;
  let secs;
  try { secs = normalizeUint(w, "policy.window", UINT64_MAX); } catch { throw new Error(msg); }
  const n = BigInt(secs);
  if (n < BigInt(MIN_WINDOW_SECONDS) || n > BigInt(MAX_WINDOW_SECONDS)) throw new Error(msg);
  return secs;
}

export function normalizeCardPolicy(policy) {
  if (!isPlainObject(policy)) throw new TypeError("card policy must be a plain object");
  rejectUnknownKeys(policy, POLICY_KEYS, "card policy");
  if (policy.kind !== CARD_POLICY_KIND) throw new Error(`card policy kind must be "${CARD_POLICY_KIND}"`);
  if ((policy.rail ?? CARD_RAIL) !== CARD_RAIL) throw new Error(`card policy rail must be "${CARD_RAIL}"`);
  if ((policy.currency ?? CARD_CURRENCY) !== CARD_CURRENCY) throw new Error(`card policy currency must be "${CARD_CURRENCY}" in v1`);
  if ((policy.livemode ?? false) !== false) throw new Error("card policy livemode must be false: the card rail is test mode only in v1");
  const out = {
    kind: CARD_POLICY_KIND,
    owner: normalizeFpr(policy.owner, "policy.owner"),
    agent: normalizeFpr(policy.agent, "policy.agent"),
    rail: CARD_RAIL,
    currency: CARD_CURRENCY,
    livemode: false,
    expiresAt: normalizeUint(policy.expiresAt, "policy.expiresAt", UINT64_MAX),
    maxIntentTtlSeconds: normalizeUint(policy.maxIntentTtlSeconds ?? DEFAULT_MAX_INTENT_TTL_SECONDS, "policy.maxIntentTtlSeconds", UINT64_MAX),
    perTx: normalizeUint(policy.perTx, "policy.perTx", UINT64_MAX),
    perWindow: normalizeUint(policy.perWindow, "policy.perWindow", UINT64_MAX),
    window: normalizeWindow(policy.window),
    categories: [],
    merchants: [],
  };
  if (sameFpr(out.owner, out.agent)) throw new Error("policy owner and agent must be different identities");
  if (out.expiresAt === "0") throw new Error("policy.expiresAt must be non-zero");
  const ttl = BigInt(out.maxIntentTtlSeconds);
  if (ttl < 1n || ttl > BigInt(MAX_INTENT_TTL_SECONDS)) throw new Error(`policy.maxIntentTtlSeconds must be 1..${MAX_INTENT_TTL_SECONDS}`);
  const perTx = BigInt(out.perTx), perWindow = BigInt(out.perWindow);
  if (perTx === 0n) throw new Error("policy.perTx must be non-zero");
  if (perTx > BigInt(STRIPE_MAX_PER_AUTHORIZATION)) throw new Error(`policy.perTx may not exceed Stripe's ${STRIPE_MAX_PER_AUTHORIZATION} per authorization`);
  if (perTx > perWindow) throw new Error("policy.perTx may not exceed policy.perWindow");
  if (perWindow > BigInt(MAX_CARD_WINDOW_CAP)) throw new Error(`policy.perWindow may not exceed ${MAX_CARD_WINDOW_CAP}`);

  if (!Array.isArray(policy.categories) || policy.categories.length === 0 || policy.categories.length > MAX_POLICY_CATEGORIES) {
    throw new Error(`policy.categories must list 1..${MAX_POLICY_CATEGORIES} Stripe merchant categories`);
  }
  const seenCat = new Set();
  for (const [i, c] of policy.categories.entries()) {
    const cat = normalizeCategory(c, `policy.categories[${i}]`);
    if (seenCat.has(cat)) throw new Error(`policy.categories[${i}] "${cat}" is listed twice`);
    seenCat.add(cat);
    out.categories.push(cat);
  }

  const merchants = policy.merchants ?? [];
  if (!Array.isArray(merchants) || merchants.length > MAX_POLICY_MERCHANTS) {
    throw new Error(`policy.merchants must be an array of at most ${MAX_POLICY_MERCHANTS} entries`);
  }
  const seenMerchant = new Set();
  for (const [i, m] of merchants.entries()) {
    const f = `policy.merchants[${i}]`;
    if (!isPlainObject(m)) throw new TypeError(`${f} must be { name, networkId?, label? }`);
    rejectUnknownKeys(m, MERCHANT_KEYS, f);
    const entry = { name: canonicalMerchantName(m.name, `${f}.name`), networkId: normalizeNetworkId(m.networkId, `${f}.networkId`) };
    const key = entry.networkId ? `id:${entry.networkId}` : `name:${merchantKey(entry.name)}`;
    if (seenMerchant.has(key)) throw new Error(`${f} is listed twice`);
    seenMerchant.add(key);
    if (m.label !== undefined) {
      if (typeof m.label !== "string" || !LABEL_RE.test(m.label)) throw new Error(`${f}.label must be 1..64 printable ASCII chars`);
      entry.label = m.label;
    }
    out.merchants.push(entry);
  }
  return out;
}

// Suite digest of the canonical normalized policy (hex): the id the owner pins
// and the issuer (C2) checks before it creates a card.
export function cardPolicyHash(policy) {
  return digest(getSuite(CURRENT), Buffer.from(canonical(normalizeCardPolicy(policy)), "utf8")).toString("hex");
}

// The window that contains `atSec`: { start, end } in unix seconds (BigInt),
// start inclusive, end exclusive.
export function cardWindowBounds(window, atSec) {
  const w = normalizeWindow(window);
  const t = BigInt(atSec);
  if (t < 0n) throw new RangeError("time must be non-negative");
  if (w === "daily") { const s = (t / DAY) * DAY; return { start: s, end: s + DAY }; }
  if (w === "weekly") {
    if (t < FIRST_SUNDAY) return { start: FIRST_SUNDAY - WEEK, end: FIRST_SUNDAY };
    const s = FIRST_SUNDAY + ((t - FIRST_SUNDAY) / WEEK) * WEEK;
    return { start: s, end: s + WEEK };
  }
  if (w === "monthly") {
    const d = new Date(Number(t) * 1000);
    const y = d.getUTCFullYear(), m = d.getUTCMonth();
    return { start: BigInt(Date.UTC(y, m, 1) / 1000), end: BigInt(Date.UTC(y, m + 1, 1) / 1000) };
  }
  const n = BigInt(w);
  const s = (t / n) * n;
  return { start: s, end: s + n };
}

// The Stripe spending-limit interval a window equals exactly, or null. A
// fixed 86,400 s window is the same as "daily"; a fixed 604,800 s window is
// not "weekly" (it starts on Thursdays).
export function stripeIntervalOf(window) {
  const w = normalizeWindow(window);
  if (CARD_WINDOWS.includes(w)) return w;
  return BigInt(w) === DAY ? "daily" : null;
}

// Sum of earlier card spends in the window that contains `atSec`. Ledger
// entries: { amount, at } with `at` in unix seconds. A card counts its full
// intent amount from the moment it is issued until it is canceled unused.
export function cardSpentInWindow(spent, window, atSec) {
  if (!Array.isArray(spent)) throw new TypeError("spent must be an array of { amount, at }");
  if (spent.length > MAX_LEDGER_ENTRIES) throw new RangeError(`spent ledger exceeds ${MAX_LEDGER_ENTRIES} entries`);
  const { start, end } = cardWindowBounds(window, atSec);
  let total = 0n;
  for (const [i, e] of spent.entries()) {
    if (!isPlainObject(e)) throw new TypeError(`spent[${i}] must be { amount, at }`);
    rejectUnknownKeys(e, new Set(["amount", "at"]), `spent[${i}]`);
    const at = BigInt(normalizeUint(e.at, `spent[${i}].at`, UINT64_MAX));
    if (at < start || at >= end) continue;
    total += BigInt(normalizeUint(e.amount, `spent[${i}].amount`, UINT64_MAX));
  }
  return total;
}

// ---------------------------------------------------------------------------
// verdicts
// ---------------------------------------------------------------------------

// Every code `evaluateCardSpend` can return. Approvable codes become an owner
// decision (needs-approval); any other code refuses the request outright.
export const CARD_VIOLATIONS = Object.freeze([
  ["OWNER_MISMATCH", false], ["AGENT_MISMATCH", false],
  ["LIVE_MODE_REFUSED", false], ["CURRENCY_NOT_ALLOWED", false], ["USES_NOT_SINGLE", false],
  ["OVER_STRIPE_LIMIT", false], ["REASON_REQUIRED", false], ["NONCE_MISMATCH", false],
  ["SESSION_EXPIRED", false], ["DEADLINE_PASSED", false], ["DEADLINE_TOO_FAR", false], ["DEADLINE_AFTER_SESSION", false],
  ["SESSION_SUSPENDED", false], ["PQ_REVOKED", false], ["ACCOUNT_PAUSED", false],
  ["CATEGORY_NOT_ALLOWED", false],
  ["PAYEE_NOT_ALLOWED", true], ["OVER_PER_TX", true], ["OVER_WINDOW", true], ["OVER_ACCOUNT_WINDOW", true],
].map(([code, approvable]) => Object.freeze({ code, approvable })));
export const CARD_APPROVABLE = Object.freeze(CARD_VIOLATIONS.filter((v) => v.approvable).map((v) => v.code));

// Is this merchant on the policy's allowlist? A pinned network id must match
// exactly; otherwise the names are compared by `merchantKey`.
export function merchantAllowed(policy, merchantName, merchantNetworkId = null) {
  const pol = normalizeCardPolicy(policy);
  const key = merchantKey(merchantName);
  const id = normalizeNetworkId(merchantNetworkId, "merchantNetworkId");
  return pol.merchants.some((m) => (m.networkId ? m.networkId === id : merchantKey(m.name) === key));
}

// Evaluate a card intent against the owner's policy. Never throws for an
// out-of-policy request (only for malformed input); returns a verdict:
//
//   decision "allow"          — within every limit: the issuer may create the card
//   decision "needs-approval" — only approvable violations (over a cap, a new
//                               merchant): no card until the owner approves
//   decision "refuse"         — at least one hard violation (wrong category,
//                               not USD, more than one use, live mode, expired,
//                               no reason, suspended / revoked / paused…)
//
// `spent` = this agent's card ledger ({ amount, at }); `ownerCap` = the cap
// all agents of the owner share ({ perWindow, window, spent }, `spent` = what
// they all spent in the current window). `state` carries the kill switches:
// { suspended, revoked, paused }.
export function evaluateCardSpend(fields, policy, {
  reason, spent = [], ownerCap = null, expectNonce = null, state = {}, now = Date.now(),
} = {}) {
  const it = normalizeCardSpendFields(fields);
  const pol = normalizeCardPolicy(policy);
  if (!isPlainObject(state)) throw new TypeError("state must be { suspended?, revoked?, paused? }");
  const nowSec = nowSeconds(now);
  const violations = [];
  const hard = (code, message) => violations.push({ code, message, approvable: false });
  const soft = (code, message) => violations.push({ code, message, approvable: true });

  if (!sameFpr(it.owner, pol.owner)) hard("OWNER_MISMATCH", `intent owner ${it.owner} is not this policy's owner ${pol.owner}`);
  if (!sameFpr(it.agent, pol.agent)) hard("AGENT_MISMATCH", `intent agent ${it.agent} is not this policy's agent ${pol.agent}`);
  if (it.livemode) hard("LIVE_MODE_REFUSED", "the card rail runs in test mode only (v1)");
  if (it.currency !== pol.currency) hard("CURRENCY_NOT_ALLOWED", `currency ${it.currency} is not allowed (only ${pol.currency})`);
  if (it.uses !== 1) hard("USES_NOT_SINGLE", `cards are single use; the intent asks for ${it.uses} uses`);
  const amount = BigInt(it.amount);
  if (amount > BigInt(STRIPE_MAX_PER_AUTHORIZATION)) {
    hard("OVER_STRIPE_LIMIT", `amount ${it.amount} is over Stripe's ${STRIPE_MAX_PER_AUTHORIZATION} per authorization`);
  }
  if (!(typeof reason === "string" && reason.trim().length > 0)) hard("REASON_REQUIRED", "every card intent requires a reason");
  if (expectNonce != null && normalizeUint(expectNonce, "expectNonce", UINT64_MAX) !== it.nonce) {
    hard("NONCE_MISMATCH", `intent nonce ${it.nonce}, expected ${expectNonce}`);
  }
  if (nowSec >= BigInt(pol.expiresAt)) hard("SESSION_EXPIRED", `agent session expired at ${pol.expiresAt}`);
  const deadline = BigInt(it.deadline);
  if (deadline < nowSec) hard("DEADLINE_PASSED", `intent deadline ${it.deadline} has passed`);
  if (deadline > nowSec + BigInt(pol.maxIntentTtlSeconds)) hard("DEADLINE_TOO_FAR", `intent deadline is more than ${pol.maxIntentTtlSeconds}s ahead`);
  if (deadline > BigInt(pol.expiresAt)) hard("DEADLINE_AFTER_SESSION", "intent deadline is after the session expiry");
  if (state.suspended) hard("SESSION_SUSPENDED", "the owner suspended this agent");
  if (state.revoked) hard("PQ_REVOKED", "this agent's identity is revoked");
  if (state.paused) hard("ACCOUNT_PAUSED", "the owner paused every agent");
  if (!pol.categories.includes(it.merchantCategory)) {
    hard("CATEGORY_NOT_ALLOWED", `category ${it.merchantCategory} is not allowed by the policy (the owner changes the policy to allow it)`);
  }

  if (!merchantAllowed(pol, it.merchantName, it.merchantNetworkId)) {
    soft("PAYEE_NOT_ALLOWED", `merchant "${it.merchantName}" is not on the merchant allowlist`);
  }
  const used = cardSpentInWindow(spent, pol.window, nowSec);
  const { start, end } = cardWindowBounds(pol.window, nowSec);
  const budget = {
    window: pol.window,
    windowStart: start.toString(),
    windowEnd: end.toString(),
    perTx: pol.perTx,
    perWindow: pol.perWindow,
    spent: used.toString(),
    remaining: (used >= BigInt(pol.perWindow) ? 0n : BigInt(pol.perWindow) - used).toString(),
  };
  if (amount > BigInt(pol.perTx)) soft("OVER_PER_TX", `amount ${it.amount} exceeds the per-tx cap ${pol.perTx}`);
  if (used + amount > BigInt(pol.perWindow)) soft("OVER_WINDOW", `amount ${it.amount} would exceed the window cap ${pol.perWindow} (spent ${used})`);
  if (ownerCap != null) {
    if (!isPlainObject(ownerCap)) throw new TypeError("ownerCap must be { perWindow, window, spent }");
    const capSpent = BigInt(normalizeUint(ownerCap.spent ?? "0", "ownerCap.spent", UINT64_MAX));
    const cap = BigInt(normalizeUint(ownerCap.perWindow, "ownerCap.perWindow", UINT64_MAX));
    normalizeWindow(ownerCap.window);
    if (capSpent + amount > cap) {
      soft("OVER_ACCOUNT_WINDOW", `amount ${it.amount} would exceed the cap ${cap} that all of this owner's agents share (spent ${capSpent})`);
    }
  }

  const decision = violations.length === 0
    ? "allow"
    : violations.every((v) => v.approvable) ? "needs-approval" : "refuse";
  return { decision, intent: it, budget, violations, policyHash: cardPolicyHash(pol) };
}

// Strict agent-side preflight: throws unless the intent is fully within policy.
export function preflightCardSpend(fields, policy, opts = {}) {
  const verdict = evaluateCardSpend(fields, policy, opts);
  if (verdict.decision !== "allow") {
    const err = new Error(`card spend ${verdict.decision === "refuse" ? "refused" : "needs owner approval"}: ${verdict.violations.map((v) => `${v.code} (${v.message})`).join("; ")}`);
    err.verdict = verdict;
    throw err;
  }
  return verdict;
}

// ---------------------------------------------------------------------------
// Stripe spending controls (a backstop, never looser than the policy)
// ---------------------------------------------------------------------------
//
// Card: single use, `per_authorization` and `all_time` = the intent amount,
// `allowed_categories` = the intent's one category. Cardholder (one per agent,
// decision 10): `allowed_categories` = the policy's, plus an interval limit =
// the window cap only when the window equals a Stripe interval
// (`stripeIntervalOf`). Otherwise the desk's own window is the only window
// cap. Two limits are desk-only by design: the cap all of an owner's agents
// share (Stripe has no such object), and the merchant allowlist (merchant
// controls are a private preview; the C3 webhook checks it).
//
// `approvedExtra` (minor units): what the owner approved above the window cap
// in the current window. Without it the cardholder limit would decline a card
// the owner approved over the window. Refuses (throws) for an intent that
// policy hard-refuses, so the controls can never cover a forbidden purchase.
export function toStripeSpendingControls(policy, fields, { approvedExtra = "0" } = {}) {
  const pol = normalizeCardPolicy(policy);
  const it = normalizeCardSpendFields(fields);
  if (!sameFpr(it.owner, pol.owner) || !sameFpr(it.agent, pol.agent)) throw new Error("intent is not governed by this policy (owner or agent differs)");
  if (it.livemode) throw new Error("no Stripe controls for a live-mode intent");
  if (it.currency !== CARD_CURRENCY) throw new Error(`no Stripe controls for currency ${it.currency}`);
  if (it.uses !== 1) throw new Error("no Stripe controls for a card with more than one use");
  if (!pol.categories.includes(it.merchantCategory)) throw new Error(`no Stripe controls for category ${it.merchantCategory}: the policy does not allow it`);
  const amount = BigInt(it.amount);
  if (amount > BigInt(STRIPE_MAX_PER_AUTHORIZATION)) throw new Error("amount is over Stripe's per-authorization cap");
  const holder = toStripeCardholderControls(pol, { approvedExtra });
  const interval = holder.interval;
  const n = Number(amount);
  return {
    card: {
      type: "virtual",
      currency: CARD_CURRENCY,
      lifecycle_controls: { cancel_after: { payment_count: 1 } },
      spending_controls: {
        allowed_categories: [it.merchantCategory],
        spending_limits: [
          { amount: n, interval: "per_authorization" },
          { amount: n, interval: "all_time" },
        ],
      },
    },
    cardholder: { spending_controls: holder.spending_controls },
    cardholderInterval: interval,
    deskOnly: [
      ...(interval ? [] : ["window cap (the policy window is not a Stripe interval)"]),
      "merchant allowlist (checked by the authorization webhook)",
      "cap shared by all of the owner's agents",
    ],
  };
}

// The agent's cardholder controls on their own (one cardholder per agent,
// decision 10): the policy's categories, plus the window cap + `approvedExtra`
// as an interval limit when the window equals a Stripe interval. The issuer
// (C2) uses it to raise the limit for an approved over-window card and to
// reset it when the next window starts (decision 13).
export function toStripeCardholderControls(policy, { approvedExtra = "0" } = {}) {
  const pol = normalizeCardPolicy(policy);
  const extra = BigInt(normalizeUint(approvedExtra, "approvedExtra", UINT64_MAX));
  const interval = stripeIntervalOf(pol.window);
  const holderCap = BigInt(pol.perWindow) + extra;
  if (holderCap > BigInt(MAX_CARD_WINDOW_CAP)) throw new Error("window cap plus approved extra is over the largest supported cap");
  return {
    interval,
    limit: interval ? holderCap.toString() : null,
    spending_controls: {
      allowed_categories: [...pol.categories],
      spending_limits: interval ? [{ amount: Number(holderCap), interval }] : [],
    },
  };
}

// Metadata the issuer (C2) puts on the card; Stripe returns it on every
// authorization and transaction, so the webhook (C3) finds the intent by it.
// Stripe limits: 50 keys, 40-character keys, 500-character values.
export function cardMetadata({ intentId, owner, agent, taskId }) {
  if (typeof taskId !== "string" || !TASK_ID_RE.test(taskId)) throw new Error("taskId must be 1..128 printable ASCII characters, no spaces");
  return {
    kf_intent_id: normalizeIntentId(intentId),
    kf_owner_fpr: normalizeFpr(owner, "owner"),
    kf_agent_fpr: normalizeFpr(agent, "agent"),
    kf_task_id: taskId,
  };
}

// ---------------------------------------------------------------------------
// ML-DSA-87 card intent documents (domain keyflower/v2/agent-card-spend)
// ---------------------------------------------------------------------------

function cardSignerFpr(flower) {
  const s = getSuite(flower?.suite ?? CURRENT);
  if (typeof flower?.identity?.pub !== "string") throw new Error("this flower has no identity keypair (run kf migrate)");
  return { s, fpr: normalizeFingerprint(fingerprint(s, flower.identity.pub)) };
}

// The agent signs its own card intent: the doc's `agent` field must be the
// signer, so nobody can sign a request in another agent's name.
export function signCardSpend(flower, fields, { reason, evidence, now = Date.now() } = {}) {
  requireReason(reason);
  const it = normalizeCardSpendFields(fields);
  const { fpr } = cardSignerFpr(flower);
  if (normalizeFingerprint(it.agent) !== fpr) throw new Error(`card intent names agent ${it.agent} but this flower is ${formatFingerprint(fpr)}`);
  refuseCardNumbers([["reason", reason]], "card intent");
  const signed = signPqDocument(flower, {
    kind: CARD_SPEND_KIND,
    purpose: CARD_SPEND_PURPOSE,
    fields: it,
    reason,
    evidence,
    now,
    maxBytes: CARD_MAX_BYTES,
    label: "card intent",
    attest: cardDocId,
  });
  return { doc: signed.doc, intentId: signed.attestation, fingerprint: signed.fingerprint, intent: it };
}

export function verifyCardSpend(input, {
  expectFingerprint = null, expectIdentity = null, isRevoked = null,
  expectOwner = null, expectAgent = null, requireUnexpired = false, now = Date.now(),
} = {}) {
  const v = verifyPqDocument(input, {
    kind: CARD_SPEND_KIND,
    purpose: CARD_SPEND_PURPOSE,
    bodyKeys: BODY_KEYS,
    normalizeFields: (body) => {
      const f = {};
      for (const k of FIELD_KEYS) f[k] = body[k];
      return normalizeCardSpendFields(f);
    },
    label: "card intent",
    maxBytes: CARD_MAX_BYTES,
    expectFingerprint,
    expectIdentity,
    isRevoked,
    requireUnexpired,
    deadlineField: "deadline",
    now,
    attest: cardDocId,
  });
  requireReason(v.reason);
  refuseCardNumbers([["reason", v.reason]], "card intent");
  const it = v.fields;
  if (!sameFpr(v.fingerprint, it.agent)) throw new Error(`card intent names agent ${it.agent} but is signed by ${v.fingerprint}`);
  if (expectOwner != null && !sameFpr(expectOwner, it.owner)) throw new Error(`card intent is for owner ${it.owner}, expected ${expectOwner}`);
  if (expectAgent != null && !sameFpr(expectAgent, it.agent)) throw new Error(`card intent names agent ${it.agent}, expected ${expectAgent}`);
  return {
    valid: true,
    suite: v.suite,
    intent: it,
    intentId: v.attestation,
    fingerprint: v.fingerprint,
    identity: v.identity,
    issuedAt: v.issuedAt,
    reason: v.reason,
    evidence: v.evidence,
  };
}

// ---------------------------------------------------------------------------
// owner decisions (domain keyflower/v2/agent-card-approval)
// ---------------------------------------------------------------------------

export function normalizeCardApprovalFields(fields) {
  if (!isPlainObject(fields)) throw new TypeError("card approval fields must be a plain object");
  rejectUnknownKeys(fields, APPROVAL_FIELD_KEYS, "card approval");
  const decision = fields.decision ?? "APPROVE";
  if (!CARD_DECISIONS.includes(decision)) throw new Error(`decision must be one of ${CARD_DECISIONS.join(", ")} (got "${decision}")`);
  const out = {
    owner: normalizeFpr(fields.owner, "owner"),
    agent: normalizeFpr(fields.agent, "agent"),
    intentId: normalizeIntentId(fields.intentId),
    decision,
    deadline: normalizeUint(fields.deadline, "deadline", UINT64_MAX),
  };
  if (sameFpr(out.owner, out.agent)) throw new Error("card approval owner and agent must be different identities");
  if (out.deadline === "0") throw new Error("card approval deadline must be non-zero");
  return out;
}

// The owner signs a decision on one over-limit card request (by intent id).
// No card exists until a verified APPROVE (CARD-RAIL-PLAN C4).
export function signCardApproval(flower, fields, { reason, evidence, now = Date.now() } = {}) {
  const ap = normalizeCardApprovalFields(fields);
  const { fpr } = cardSignerFpr(flower);
  if (normalizeFingerprint(ap.owner) !== fpr) throw new Error(`card approval names owner ${ap.owner} but this flower is ${formatFingerprint(fpr)}`);
  const signed = signPqDocument(flower, {
    kind: CARD_APPROVAL_KIND,
    purpose: CARD_APPROVAL_PURPOSE,
    fields: ap,
    reason,
    evidence,
    now,
    maxBytes: CARD_MAX_BYTES,
    label: "card approval",
    attest: cardDocId,
  });
  return { doc: signed.doc, approvalId: signed.attestation, fingerprint: signed.fingerprint, approve: ap.decision === "APPROVE", approval: ap };
}

export function verifyCardApproval(input, {
  expectFingerprint = null, expectIdentity = null, isRevoked = null,
  expectOwner = null, expectAgent = null, expectIntentId = null, expectDecision = null,
  requireUnexpired = false, now = Date.now(),
} = {}) {
  const v = verifyPqDocument(input, {
    kind: CARD_APPROVAL_KIND,
    purpose: CARD_APPROVAL_PURPOSE,
    bodyKeys: APPROVAL_BODY_KEYS,
    normalizeFields: (body) => {
      const f = {};
      for (const k of APPROVAL_FIELD_KEYS) f[k] = body[k];
      return normalizeCardApprovalFields(f);
    },
    label: "card approval",
    maxBytes: CARD_MAX_BYTES,
    expectFingerprint,
    expectIdentity,
    isRevoked,
    requireUnexpired,
    deadlineField: "deadline",
    now,
    attest: cardDocId,
  });
  const ap = v.fields;
  if (!sameFpr(v.fingerprint, ap.owner)) throw new Error(`card approval names owner ${ap.owner} but is signed by ${v.fingerprint}`);
  if (expectOwner != null && !sameFpr(expectOwner, ap.owner)) throw new Error(`card approval is for owner ${ap.owner}, expected ${expectOwner}`);
  if (expectAgent != null && !sameFpr(expectAgent, ap.agent)) throw new Error(`card approval is for agent ${ap.agent}, expected ${expectAgent}`);
  if (expectIntentId != null && normalizeIntentId(expectIntentId, "expectIntentId") !== ap.intentId) {
    throw new Error(`card approval is for intent ${ap.intentId}, expected ${expectIntentId}`);
  }
  if (expectDecision != null && expectDecision !== ap.decision) throw new Error(`card approval decision is ${ap.decision}, expected ${expectDecision}`);
  return {
    valid: true,
    suite: v.suite,
    approval: ap,
    approve: ap.decision === "APPROVE",
    approvalId: v.attestation,
    fingerprint: v.fingerprint,
    identity: v.identity,
    issuedAt: v.issuedAt,
    reason: v.reason,
    evidence: v.evidence,
  };
}
