// KEYflower Card Rail C3 — the real-time authorization webhook (`npm run test:card-auth`).
//
// The C2 issuer makes cards on the local mock Stripe (test/card-stripe-mock.mjs);
// the mock then plays Stripe's test helper: it runs the card + cardholder
// controls, sends a signed `issuing_authorization.request` to the webhook over
// HTTP, applies the "timeout setting" when the reply is late or broken, and
// sends `issuing_authorization.created` / `.updated`. No network, no account.

import { mkdtempSync, readFileSync, writeFileSync, rmSync, statSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { plant, identityFingerprint } from "../keyflower.mjs";
import { CARD_POLICY_KIND, cardPolicyHash, signCardSpend, signCardApproval } from "../agent/card.mjs";
import { STRIPE_API_VERSION, createStripeClient } from "../agent/card-stripe.mjs";
import { makeCardIssueBundle, createCardIssuer } from "../agent/card-issuer.mjs";
import {
  CARD_AUTH_STATE_KIND, AUTH_DECLINES, AUTH_ALERTS, stripeSignatureHeader, verifyStripeSignature,
  decideCardAuthorization, createCardAuthorizer, startCardAuthServer, writeCardReviewDecision,
} from "../agent/card-auth.mjs";
import { stripeWebhookMac, bytesEqual } from "../src/suite.mjs";
import { startMockStripe } from "./card-stripe-mock.mjs";

let pass = 0, fail = 0;
const check = (cond, msg) => {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
};
const section = (t) => console.log(`\n${t}`);
const throws = (fn, re, msg) => {
  try { fn(); check(false, `${msg} (did not throw)`); }
  catch (e) { const okMsg = re.test(e.code ?? "") || re.test(e.message); check(okMsg, `${msg}${okMsg ? "" : ` (got: ${e.code ?? ""} ${e.message})`}`); }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const KEY = "sk_test_51MockKeyForKeyflowerCardRailTests000000000000";
const SECRET = "whsec_KeyflowerCardRailTestSecret0001";
const SECRET2 = "whsec_KeyflowerCardRailTestSecret0002";
const DIR = mkdtempSync(join(tmpdir(), "kf-card-c3-"));
const NOW = 1_800_000_000_000; // 2027-01-15T08:00:00Z
const NOW_S = NOW / 1000;
const DAY = 86_400;
let clock = NOW;

const agent = plant({ label: "c3-agent" });
const owner = plant({ label: "c3-owner" });
const A = identityFingerprint(agent);
const O = identityFingerprint(owner);
const POLICY = {
  kind: CARD_POLICY_KIND, owner: O, agent: A, expiresAt: NOW_S + 30 * DAY,
  perTx: 10000, perWindow: 200000, window: "daily",
  categories: ["computer_software_stores", "computer_network_services"],
  merchants: [{ name: "Acme Cloud" }, { name: "Pinned Host", networkId: "998877665544" }],
};
const PH = cardPolicyHash(POLICY);
const PROFILE = {
  name: "KEYflower Agent", billing: { address: { line1: "1 Main St", city: "Portland", state: "ME", postal_code: "04101", country: "US" } },
  individual: { first_name: "Keyflower", last_name: "Agent", card_issuing: { user_terms_acceptance: { date: NOW_S, ip: "127.0.0.1" } } },
};
let nonce = 0;
const fields = (over = {}) => ({
  owner: O, agent: A, amount: 1999, merchant: { name: "Acme Cloud", category: "computer_software_stores" },
  taskId: `task-${nonce}`, nonce: nonce++, deadline: Math.floor(clock / 1000) + 600, ...over,
});
const bundleOf = (f) => makeCardIssueBundle({ doc: signCardSpend(agent, f, { reason: "renew the API plan", now: clock }).doc, policyHash: PH });

const mock = await startMockStripe({ apiVersion: STRIPE_API_VERSION });
const stripe = createStripeClient({ apiKey: KEY, baseUrl: mock.url, sleep: async () => {} });
const ISSUER_STATE = join(DIR, "issuer.json");
const issuer = createCardIssuer({
  stripe, policy: POLICY, expectPolicyHash: PH, agentFingerprint: A, ownerFingerprint: O,
  statePath: ISSUER_STATE, cardholderProfile: PROFILE, now: () => clock,
});
const issue = async (over = {}) => (await issuer.issue(bundleOf(fields(over)))).card;

const kill = { suspended: false, revoked: false, paused: false };
let revokedSet = new Set();
let hookDelay = 0;
const alertsSeen = [];
const makeAuthorizer = (name, opts = {}) => createCardAuthorizer({
  secrets: SECRET, issuerStatePath: ISSUER_STATE, statePath: join(DIR, `${name}.json`), owner: O, agent: A,
  killState: async () => { if (hookDelay) await sleep(hookDelay); return { ...kill }; },
  isRevoked: (fpr) => revokedSet.has(fpr),
  now: () => clock, onAlert: (a) => alertsSeen.push(a), ...opts,
});

// A crafted authorization object (what Stripe puts in event.data.object).
const authzFor = (card, over = {}) => ({
  id: `iauth_craft${++nonce}`, object: "issuing.authorization", livemode: false, approved: false, amount: 0, currency: "usd", status: "pending",
  card: { id: card.cardId, metadata: { kf_intent_id: card.intentId, kf_owner_fpr: O, kf_agent_fpr: A, kf_task_id: card.taskId } },
  merchant_data: { name: "ACME CLOUD", category: "computer_software_stores", network_id: "1234567890", country: "US" },
  pending_request: { amount: 1999, currency: "usd", merchant_amount: 1999, merchant_currency: "usd", is_amount_controllable: false },
  request_history: [], ...over,
});
const eventOf = (type, object, id = `evt_craft${++nonce}`) => ({ id, object: "event", type, livemode: object?.livemode ?? false, created: Math.floor(clock / 1000), data: { object } });
const signed = (event, secret = SECRET, t = Math.floor(clock / 1000)) => {
  const body = JSON.stringify(event);
  return { body, headers: { "stripe-signature": stripeSignatureHeader(secret, body, t) } };
};
const ask = async (az, event) => {
  const r = await az.handle(signed(event));
  return { ...r, json: JSON.parse(r.body) };
};

try {
  // -------------------------------------------------------------------------
  section("1. Stripe-Signature (HMAC over t.payload, pinned vector, tolerance)");
  {
    const body = '{"id":"evt_vector","object":"event","type":"issuing_authorization.request"}';
    const VEC = "045cd256d574b77dbdbf6433e67c7ef04f36542177ebeeedf7827b1c19f35a57"; // Python hmac/hashlib
    check(stripeWebhookMac(SECRET, `1800000000.${body}`).toString("hex") === VEC, "MAC matches the Python-computed vector (secret used as is, whsec_ included)");
    check(stripeSignatureHeader(SECRET, body, 1800000000) === `t=1800000000,v1=${VEC}`, "header is t=…,v1=…");
    const h = stripeSignatureHeader(SECRET, body, NOW_S);
    check(verifyStripeSignature(body, h, SECRET, { now: NOW }).t === NOW_S, "a good signature verifies");
    check(verifyStripeSignature(Buffer.from(body), h, SECRET, { now: NOW }).t === NOW_S, "…from a Buffer body too");
    throws(() => verifyStripeSignature(body.replace("vector", "vect0r"), h, SECRET, { now: NOW }), /BAD_SIGNATURE/, "one changed byte in the body fails");
    throws(() => verifyStripeSignature(`${body} `, h, SECRET, { now: NOW }), /BAD_SIGNATURE/, "re-serialised (trailing space) body fails: the raw body is what is signed");
    throws(() => verifyStripeSignature(body, h, SECRET2, { now: NOW }), /BAD_SIGNATURE/, "another secret fails");
    check(verifyStripeSignature(body, h, [SECRET2, SECRET], { now: NOW }).t === NOW_S, "a secret roll (two secrets) accepts either");
    const two = `t=${NOW_S},v1=${"0".repeat(64)},v1=${h.split("v1=")[1]}`;
    check(verifyStripeSignature(body, two, SECRET, { now: NOW }).t === NOW_S, "several v1 entries: one good one is enough");
    check(verifyStripeSignature(body, `${h},v0=deadbeef,secret=x,destination=y`, SECRET, { now: NOW }).t === NOW_S, "v0 and unknown entries are ignored");
    throws(() => verifyStripeSignature(body, `t=${NOW_S},v0=${h.split("v1=")[1]}`, SECRET, { now: NOW }), /no v1/, "a v0-only header fails");
    throws(() => verifyStripeSignature(body, h, SECRET, { now: NOW + 301_000 }), /STALE/, "301 s late fails (tolerance 300 s)");
    throws(() => verifyStripeSignature(body, h, SECRET, { now: NOW - 301_000 }), /STALE/, "301 s early fails");
    check(verifyStripeSignature(body, h, SECRET, { now: NOW + 300_000 }).t === NOW_S, "300 s late passes");
    throws(() => verifyStripeSignature(body, h, SECRET, { now: NOW, toleranceSec: 0 }), /never 0/, "tolerance 0 is refused");
    throws(() => verifyStripeSignature(body, "", SECRET, { now: NOW }), /NO_SIGNATURE/, "no header fails");
    throws(() => verifyStripeSignature(body, `t=${NOW_S},t=${NOW_S},v1=${VEC}`, SECRET, { now: NOW }), /bad timestamp/, "two timestamps fail");
    throws(() => verifyStripeSignature(body, `v1=${VEC}`, SECRET, { now: NOW }), /no timestamp/, "no timestamp fails");
    throws(() => verifyStripeSignature(body, h, "not-a-secret", { now: NOW }), /whsec_/, "a secret that isn't whsec_… is refused");
    check(bytesEqual(Buffer.from("ab"), Buffer.from("ab")) && !bytesEqual(Buffer.from("ab"), Buffer.from("abc")) && !bytesEqual("ab", "ab"), "bytesEqual: equal, length mismatch false, non-Buffers false");
  }

  // -------------------------------------------------------------------------
  section("2. The decision (pure): every rule, exact-or-decline");
  {
    const rec = {
      intentId: "a".repeat(96), cardId: "ic_x1", amount: "1999", currency: "usd", deadline: String(NOW_S + 600),
      merchantName: "Acme Cloud", merchantCategory: "computer_software_stores", merchantNetworkId: null, status: "active",
    };
    const card = { cardId: rec.cardId, intentId: rec.intentId, taskId: "t" };
    const ctx = (over = {}) => ({ record: rec, entry: null, agent: A, owner: O, kill: {}, revoked: false, nowSec: NOW_S, ...over });
    const d = (az, over) => decideCardAuthorization(az, ctx(over));
    check(d(authzFor(card)).approved === true, "a matching authorization is approved");
    check(d(authzFor(card, { merchant_data: { name: "Acme  Cloud, Inc", category: "computer_software_stores" } })).code === "MERCHANT_MISMATCH", "'Acme Cloud, Inc' is another merchant (merchantKey is exact)");
    check(d(authzFor(card, { merchant_data: { name: "acme-cloud", category: "computer_software_stores" } })).approved, "'acme-cloud' matches 'Acme Cloud' by merchantKey");
    const codeOf = (az, over) => d(az, over).code;
    const cases = [
      ["LIVE_MODE", authzFor(card, { livemode: true })],
      ["LIVE_MODE", authzFor(card, { livemode: undefined })],
      ["BAD_REQUEST", null],
      ["BAD_REQUEST", authzFor(card, { pending_request: null })],
      ["BAD_AMOUNT", authzFor(card, { pending_request: { amount: 0, currency: "usd" } })],
      ["BAD_AMOUNT", authzFor(card, { pending_request: { amount: 10.5, currency: "usd" } })],
      ["BAD_AMOUNT", authzFor(card, { pending_request: { amount: "1999", currency: "usd" } })],
      ["CURRENCY_NOT_ALLOWED", authzFor(card, { pending_request: { amount: 1999, currency: "eur" } })],
      ["CURRENCY_NOT_ALLOWED", authzFor(card, { currency: "gbp" })],
      ["NO_INTENT", authzFor(card, { card: { id: "ic_x1", metadata: {} } })],
      ["CARD_MISMATCH", authzFor({ ...card, cardId: "ic_other" })],
      ["AGENT_MISMATCH", authzFor(card, { card: { id: "ic_x1", metadata: { kf_intent_id: rec.intentId, kf_owner_fpr: O, kf_agent_fpr: O } } })],
      ["OWNER_MISMATCH", authzFor(card, { card: { id: "ic_x1", metadata: { kf_intent_id: rec.intentId, kf_owner_fpr: A, kf_agent_fpr: A } } })],
      ["MERCHANT_MISMATCH", authzFor(card, { merchant_data: { name: "Evil Corp", category: "computer_software_stores" } })],
      ["MERCHANT_MISMATCH", authzFor(card, { merchant_data: { name: "!!!", category: "computer_software_stores" } })],
      ["MERCHANT_MISMATCH", authzFor(card, { merchant_data: null })],
      ["CATEGORY_MISMATCH", authzFor(card, { merchant_data: { name: "Acme Cloud", category: "computer_network_services" } })],
      ["OVER_INTENT", authzFor(card, { pending_request: { amount: 2000, currency: "usd" } })],
    ];
    for (const [want, az] of cases) check(codeOf(az) === want, `${want}${az === null ? " (no object)" : ""}`);
    check(codeOf(authzFor(card), { record: null }) === "UNKNOWN_INTENT", "UNKNOWN_INTENT (no issuer record)");
    check(codeOf(authzFor(card), { kill: { suspended: true } }) === "SESSION_SUSPENDED", "SESSION_SUSPENDED");
    check(codeOf(authzFor(card), { kill: { revoked: true } }) === "PQ_REVOKED", "PQ_REVOKED (kill switch)");
    check(codeOf(authzFor(card), { revoked: true }) === "PQ_REVOKED", "PQ_REVOKED (CRL)");
    check(codeOf(authzFor(card), { kill: { paused: true } }) === "ACCOUNT_PAUSED", "ACCOUNT_PAUSED");
    check(codeOf(authzFor(card), { record: { ...rec, status: "canceled" } }) === "CARD_CANCELED", "CARD_CANCELED");
    check(codeOf(authzFor(card), { record: { ...rec, deadline: undefined } }) === "INTENT_INCOMPLETE", "INTENT_INCOMPLETE (a C2-era record without a deadline)");
    check(codeOf(authzFor(card), { nowSec: NOW_S + 601 }) === "INTENT_EXPIRED", "INTENT_EXPIRED one second after the deadline");
    check(d(authzFor(card), { nowSec: NOW_S + 600 }).approved, "…approved at the deadline itself");
    check(d(authzFor(card, { pending_request: { amount: 1999, currency: "usd" } })).approved, "amount == intent amount is approved");
    check(d(authzFor(card, { pending_request: { amount: 1, currency: "usd" } })).approved, "a smaller amount is approved (the card's own limit is the intent amount)");
    const pinned = { ...rec, merchantName: "Pinned Host", merchantNetworkId: "998877665544" };
    check(d(authzFor(card, { merchant_data: { name: "Totally Different Name", network_id: "998877665544", category: "computer_software_stores" } }), { record: pinned }).approved, "a pinned network id matches whatever the name says");
    check(codeOf(authzFor(card, { merchant_data: { name: "Pinned Host", network_id: "111", category: "computer_software_stores" } }), { record: pinned }) === "MERCHANT_MISMATCH", "…and the right name with another network id is declined");
    const az1 = authzFor(card);
    const used = { state: "authorized", auths: { iauth_first: { approved: true, amount: "1999" } } };
    check(codeOf(az1, { entry: used }) === "CARD_ALREADY_USED", "a second authorization on a used single-use intent is declined");
    const declinedOnly = { state: "declined", auths: { iauth_first: { approved: false, amount: "1999", code: "MERCHANT_MISMATCH" } } };
    check(d(az1, { entry: declinedOnly }).approved, "after only declines, a matching authorization is still approved");
    const inc = authzFor(card, { id: "iauth_inc", pending_request: { amount: 400, currency: "usd" } });
    const incEntry = { state: "authorized", auths: { iauth_inc: { approved: true, amount: "1500" } } };
    const r = d(inc, { entry: incEntry });
    check(r.approved && r.increment && r.total === "1900", "an increment within the intent is approved (1500 + 400 = 1900 <= 1999)");
    check(codeOf(authzFor(card, { id: "iauth_inc", pending_request: { amount: 500, currency: "usd" } }), { entry: incEntry }) === "OVER_INTENT", "an increment past the intent is declined (1500 + 500 > 1999)");
    check(codeOf(authzFor(card, { approved: true, merchant_data: { name: "Evil", category: "computer_software_stores" } })) === "MERCHANT_MISMATCH", "the authorization's own `approved: true` is never trusted");
    check(codeOf(authzFor(card), { record: { ...rec, amount: {} } }) === "INTENT_INCOMPLETE", "a malformed record declines, never throws");
    const allCodes = new Set(cases.map(([c]) => c).concat(["UNKNOWN_INTENT", "SESSION_SUSPENDED", "PQ_REVOKED", "ACCOUNT_PAUSED", "CARD_CANCELED", "INTENT_INCOMPLETE", "INTENT_EXPIRED", "CARD_ALREADY_USED"]));
    check([...allCodes].every((c) => AUTH_DECLINES.includes(c)), "every decline code is in AUTH_DECLINES");
  }

  // -------------------------------------------------------------------------
  section("3. Over HTTP with the mock's test helper: in-limit approve, the reply format");
  const az = makeAuthorizer("auth");
  const srv = await startCardAuthServer(az);
  mock.setWebhook({ url: srv.url, secret: SECRET, now: () => clock, timeoutMs: 2000 });
  let okCard;
  {
    okCard = await issue();
    const a = await mock.createAuthorization({ card: okCard.cardId, amount: 1999, merchant_data: { name: "ACME CLOUD" }, at: Math.floor(clock / 1000) });
    const req = mock.deliveries.find((x) => x.event.type === "issuing_authorization.request" && x.event.data.object.id === a.id);
    check(a.approved === true && a.request_history[0].reason === "webhook_approved", "in-limit purchase approved by the webhook (request_history: webhook_approved)");
    check(req.status === 200 && req.headers["stripe-version"] === STRIPE_API_VERSION && req.headers["content-type"] === "application/json", "reply: 200, Stripe-Version, application/json");
    check(JSON.stringify(req.json) === '{"approved":true}', "reply body is exactly {\"approved\":true} (no amount: never a partial approval)");
    check(req.ms < 300, `answered in ${req.ms} ms (< 300 ms target)`);
    check(az.entry(okCard.intentId).state === "authorized", "ledger: intent issued -> authorized");
    check(mock.cards.get(okCard.cardId).status === "canceled", "the single-use card is canceled by Stripe after the payment");
    const created = mock.deliveries.find((x) => x.event.type === "issuing_authorization.created" && x.event.data.object.id === a.id);
    check(created?.status === 200 && alertsSeen.length === 0, "the .created event is acknowledged, no alert on the happy path");
  }

  // -------------------------------------------------------------------------
  section("4. Declines: Stripe's controls first, then the webhook");
  {
    const before = mock.deliveries.length;
    const c1 = await issue();
    const wrongCat = await mock.createAuthorization({ card: c1.cardId, amount: 1999, merchant_data: { name: "ACME CLOUD", category: "computer_network_services" }, at: Math.floor(clock / 1000) });
    check(!wrongCat.approved && wrongCat.request_history[0].reason === "spending_controls", "wrong category: declined by Stripe's control (spending_controls)");
    check(!mock.deliveries.slice(before).some((x) => x.event.type === "issuing_authorization.request"), "…the webhook was never asked");

    const wrongMerchant = await mock.createAuthorization({ card: c1.cardId, amount: 1999, merchant_data: { name: "Shady Reseller" }, at: Math.floor(clock / 1000) });
    const wmReply = mock.deliveries.find((x) => x.event.data.object.id === wrongMerchant.id && x.event.type === "issuing_authorization.request");
    check(!wrongMerchant.approved && wrongMerchant.request_history[0].reason === "webhook_declined", "wrong merchant: declined by the webhook");
    check(wmReply.json.approved === false && wmReply.json.metadata?.kf_reason === "MERCHANT_MISMATCH", "…reply carries metadata.kf_reason = MERCHANT_MISMATCH", JSON.stringify(wmReply.json));
    check(az.entry(c1.intentId).state === "declined", "ledger: issued -> declined");

    const over = await mock.createAuthorization({ card: c1.cardId, amount: 2500, merchant_data: { name: "ACME CLOUD" }, at: Math.floor(clock / 1000) });
    check(!over.approved && over.request_history[0].reason === "spending_controls", "amount above the intent: Stripe's per_authorization control declines first");
    const r = await ask(az, eventOf("issuing_authorization.request", authzFor(c1, { pending_request: { amount: 2500, currency: "usd" } })));
    check(r.json.approved === false && r.json.metadata.kf_reason === "OVER_INTENT", "…and the webhook declines it too if it ever gets there (OVER_INTENT)");

    const fine = await mock.createAuthorization({ card: c1.cardId, amount: 1999, merchant_data: { name: "Acme Cloud" }, at: Math.floor(clock / 1000) });
    check(fine.approved, "after those declines, the right purchase on the same card is approved (declined = not terminal)");
    const second = await mock.createAuthorization({ card: c1.cardId, amount: 1999, merchant_data: { name: "Acme Cloud" }, at: Math.floor(clock / 1000) });
    check(!second.approved && second.request_history[0].reason === "card_canceled", "second authorization on the single-use card: Stripe declines (card canceled)");
    const again = await ask(az, eventOf("issuing_authorization.request", authzFor(c1)));
    check(again.json.metadata?.kf_reason === "CARD_ALREADY_USED", "…and the webhook declines a second authorization itself (CARD_ALREADY_USED)");

    const c2 = await issue();
    for (const [flag, code] of [["suspended", "SESSION_SUSPENDED"], ["revoked", "PQ_REVOKED"], ["paused", "ACCOUNT_PAUSED"]]) {
      kill[flag] = true;
      const x = await mock.createAuthorization({ card: c2.cardId, amount: 1999, at: Math.floor(clock / 1000) });
      const rep = mock.deliveries.find((y) => y.event.data.object.id === x.id && y.event.type === "issuing_authorization.request");
      check(!x.approved && rep.json.metadata.kf_reason === code, `${flag} agent: declined (${code})`);
      kill[flag] = false;
    }
    revokedSet = new Set([A]);
    const rv = await mock.createAuthorization({ card: c2.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    check(!rv.approved, "agent on the live CRL: declined");
    revokedSet = new Set();
    clock += 601_000;
    const ex = await mock.createAuthorization({ card: c2.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    const exRep = mock.deliveries.find((y) => y.event.data.object.id === ex.id && y.event.type === "issuing_authorization.request");
    check(!ex.approved && exRep.json.metadata.kf_reason === "INTENT_EXPIRED", "past the intent deadline: declined (INTENT_EXPIRED)");
    check(az.entry(c2.intentId).state === "declined" && az.intents().find((i) => i.intentId === c2.intentId).state === "expired", "ledger: declined attempts only; past the deadline intents() reads it as expired");
    clock -= 601_000;

    // A card made outside the issuer (no intent metadata).
    const holder = [...mock.cardholders.keys()][0];
    const rogue = await stripe.createCard({ cardholder: holder, type: "virtual", currency: "usd", status: "active" }, { idempotencyKey: "rogue-card-1" });
    const ra = await mock.createAuthorization({ card: rogue.id, amount: 500, at: Math.floor(clock / 1000) });
    const raRep = mock.deliveries.find((y) => y.event.data.object.id === ra.id && y.event.type === "issuing_authorization.request");
    check(!ra.approved && raRep.json.metadata.kf_reason === "NO_INTENT", "a card the issuer never made: declined (NO_INTENT)");
    check(alertsSeen.some((x) => x.code === "AUTH_WITHOUT_INTENT" && x.authorization === ra.id), "…and AUTH_WITHOUT_INTENT is raised");
  }

  // -------------------------------------------------------------------------
  section("5. Bad signatures, bad requests, other routes");
  {
    const c = await issue();
    mock.setWebhook({ url: srv.url, secret: SECRET, now: () => clock, tamper: "signature" });
    const t1 = await mock.createAuthorization({ card: c.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    const rep = mock.deliveries.find((y) => y.event.data.object.id === t1.id && y.event.type === "issuing_authorization.request");
    check(rep.status === 400, "a bad signature gets 400");
    check(!t1.approved && t1.request_history[0].reason === "webhook_error", "…Stripe sees webhook_error and the timeout setting (decline) decides");
    mock.setWebhook({ url: srv.url, secret: SECRET, now: () => clock, tamper: "body" });
    const t2 = await mock.createAuthorization({ card: c.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    check(mock.deliveries.find((y) => y.event.data.object.id === t2.id && y.event.type === "issuing_authorization.request").status === 400, "a body changed after signing gets 400");
    mock.setWebhook({ url: srv.url, secret: SECRET2, now: () => clock });
    const t3 = await mock.createAuthorization({ card: c.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    check(!t3.approved, "a delivery signed with another endpoint's secret is refused");
    mock.setWebhook({ url: srv.url, secret: SECRET, now: () => clock - 400_000 });
    const t4 = await mock.createAuthorization({ card: c.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    check(!t4.approved && mock.deliveries.at(-2).status === 400, "a signature 400 s old is refused (replay window 300 s)");
    mock.setWebhook({ url: srv.url, secret: SECRET, now: () => clock });
    check(az.entry(c.intentId) === null, "none of those reached the ledger");
    const plain = await fetch(srv.url, { method: "POST", body: JSON.stringify(eventOf("issuing_authorization.request", authzFor(c))) });
    check(plain.status === 400, "an unsigned POST gets 400");
    check((await fetch(srv.url)).status === 405, "GET gets 405");
    check((await fetch(srv.url.replace("/stripe/issuing", "/other"), { method: "POST", body: "{}" })).status === 404, "another path gets 404");
    const big = await fetch(srv.url, { method: "POST", body: "x".repeat(300 * 1024) }).then((r) => r.status, () => "reset");
    check(big === 413 || big === "reset", "a body over 256 KiB is cut off");
    const nj = signed({}); nj.body = "not json"; nj.headers["stripe-signature"] = stripeSignatureHeader(SECRET, "not json", Math.floor(clock / 1000));
    check((await az.handle(nj)).status === 400, "a signed body that isn't JSON gets 400");
    const other = await ask(az, eventOf("issuing_card.updated", { id: c.cardId, livemode: false }));
    check(other.status === 200 && other.json.ignored === "issuing_card.updated", "other event types are acknowledged and ignored");
    const live = await ask(az, eventOf("issuing_authorization.request", authzFor(c, { livemode: true })));
    check(live.json.approved === false && live.json.metadata.kf_reason === "LIVE_MODE", "a live-mode authorization is declined");
    check(alertsSeen.some((x) => x.code === "LIVE_MODE_EVENT"), "…and LIVE_MODE_EVENT is raised");
  }

  // -------------------------------------------------------------------------
  section("6. Speed: the internal deadline, the slow path, p99");
  {
    const c = await issue();
    hookDelay = 1700;
    const t0 = Date.now();
    const slow = await mock.createAuthorization({ card: c.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    const ms = Date.now() - t0;
    const rep = mock.deliveries.find((y) => y.event.data.object.id === slow.id && y.event.type === "issuing_authorization.request");
    hookDelay = 0;
    check(!slow.approved && rep.json.metadata?.kf_reason === "DEADLINE", "a hook slower than 1.5 s: the webhook declines (DEADLINE)");
    check(rep.ms >= 1400 && rep.ms < 2000 && slow.request_history[0].reason === "webhook_declined", `…answered in ${rep.ms} ms, inside Stripe's 2 s (webhook_declined, not a timeout)`);
    check(ms < 4000, "…no hang");
    const fast = await mock.createAuthorization({ card: c.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    check(fast.approved, "the next authorization (hooks fast again) is approved: a DEADLINE decline is not terminal");

    // p99 of the decision path over many deliveries (in process, signature included).
    const cards = [];
    for (let i = 0; i < 20; i++) cards.push(await issue({ amount: 100 + i }));
    const times = [];
    for (let i = 0; i < 400; i++) {
      const cc = cards[i % cards.length];
      const ev = eventOf("issuing_authorization.request", authzFor(cc, { pending_request: { amount: 100, currency: "usd" }, merchant_data: { name: i % 3 ? "Acme Cloud" : "Elsewhere", category: "computer_software_stores" } }));
      const s = signed(ev);
      const t = process.hrtime.bigint();
      await az.handle(s);
      times.push(Number(process.hrtime.bigint() - t) / 1e6);
    }
    times.sort((x, y) => x - y);
    const p99 = times[Math.floor(times.length * 0.99)];
    check(p99 < 300, `p99 decision time ${p99.toFixed(2)} ms over 400 deliveries (target < 300 ms)`);
    check(cards.every((cc) => az.entry(cc.intentId).state === "authorized" && Object.values(az.entry(cc.intentId).auths).filter((x) => x.approved).length === 1), "…each of the 20 intents was approved exactly once");
  }

  // -------------------------------------------------------------------------
  section("7. Single use under concurrency, duplicate events, increments");
  {
    const c = await issue();
    hookDelay = 30;
    const a1 = authzFor(c, { id: "iauth_race1" });
    const a2 = authzFor(c, { id: "iauth_race2" });
    const [r1, r2] = await Promise.all([ask(az, eventOf("issuing_authorization.request", a1)), ask(az, eventOf("issuing_authorization.request", a2))]);
    hookDelay = 0;
    check([r1, r2].filter((x) => x.json.approved).length === 1, "two authorizations at once on one intent: exactly one approved");
    check([r1, r2].some((x) => x.json.metadata?.kf_reason === "CARD_ALREADY_USED"), "…the other is CARD_ALREADY_USED");

    const c2 = await issue();
    const ev = eventOf("issuing_authorization.request", authzFor(c2, { id: "iauth_dup", pending_request: { amount: 1500, currency: "usd" } }));
    hookDelay = 20;
    const [d1, d2] = await Promise.all([ask(az, ev), ask(az, ev)]);
    hookDelay = 0;
    check(d1.json.approved && d2.json.approved && az.entry(c2.intentId).auths.iauth_dup.amount === "1500", "the same event delivered twice at once: same answer, counted once (1500, not 3000)");
    const d3 = await ask(az, ev);
    check(d3.json.approved && az.entry(c2.intentId).auths.iauth_dup.increments === 0, "…and once more later: still the stored answer");
    const inc = await ask(az, eventOf("issuing_authorization.request", authzFor(c2, { id: "iauth_dup", pending_request: { amount: 400, currency: "usd" } })));
    check(inc.json.approved && az.entry(c2.intentId).auths.iauth_dup.amount === "1900", "an increment (new event, same authorization) within the intent is approved: 1900");
    const inc2 = await ask(az, eventOf("issuing_authorization.request", authzFor(c2, { id: "iauth_dup", pending_request: { amount: 200, currency: "usd" } })));
    check(!inc2.json.approved && inc2.json.metadata.kf_reason === "OVER_INTENT" && az.entry(c2.intentId).auths.iauth_dup.approved && az.entry(c2.intentId).auths.iauth_dup.amount === "1900", "an increment past the intent is declined; the approved 1900 stays as it was");

    // The mock's own increment helper end to end.
    const c3 = await issue({ amount: 3000 });
    const a = await mock.createAuthorization({ card: c3.cardId, amount: 2000, at: Math.floor(clock / 1000) });
    const up = await mock.incrementAuthorization(a.id, 1000, { at: Math.floor(clock / 1000) });
    check(a.approved && up.amount === 3000 && up.request_history.at(-1).reason === "webhook_approved", "mock increment 2000 + 1000 = 3000 approved (the intent amount)");
    const up2 = await mock.incrementAuthorization(a.id, 1, { at: Math.floor(clock / 1000) });
    check(up2.amount === 3000 && up2.request_history.at(-1).reason === "webhook_declined", "one more cent is declined; Stripe keeps 3000");
  }

  // -------------------------------------------------------------------------
  section("8. The monitor: Stripe deciding without us (timeout / error / Autopilot)");
  {
    const c = await issue();
    const n0 = alertsSeen.length;
    // Forced timeout: Stripe waits 300 ms here, the webhook needs 600 ms; Autopilot approves.
    mock.setWebhook({ url: srv.url, secret: SECRET, now: () => clock, timeoutMs: 300, fallback: "approve" });
    hookDelay = 600;
    const a = await mock.createAuthorization({ card: c.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    hookDelay = 0;
    await sleep(700); // let the late reply finish
    check(a.approved && a.request_history[0].reason === "webhook_timeout" && a.request_history[0].approved === true, "forced timeout: Stripe's fallback APPROVED it (webhook_timeout)");
    const fb = alertsSeen.slice(n0).find((x) => x.code === "APPROVED_BY_FALLBACK" && x.authorization === a.id);
    check(Boolean(fb), "the monitor raises APPROVED_BY_FALLBACK from the .created event");
    check(fb?.intentId === c.intentId && fb?.reason === "webhook_timeout", "…naming the intent and the reason");
    // Same timeout with the timeout setting = decline.
    const c2 = await issue();
    mock.setWebhook({ url: srv.url, secret: SECRET, now: () => clock, timeoutMs: 300, fallback: "decline" });
    hookDelay = 600;
    const b = await mock.createAuthorization({ card: c2.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    hookDelay = 0;
    await sleep(700);
    check(!b.approved && alertsSeen.some((x) => x.code === "WEBHOOK_FALLBACK" && x.authorization === b.id), "timeout with fallback=decline: WEBHOOK_FALLBACK (declined, still worth knowing)");
    // webhook_error: wrong secret on Stripe's side, Autopilot approves.
    const c3 = await issue();
    mock.setWebhook({ url: srv.url, secret: SECRET, now: () => clock, fallback: "approve", tamper: "signature" });
    const e = await mock.createAuthorization({ card: c3.cardId, amount: 1999, at: Math.floor(clock / 1000) });
    check(e.approved && e.request_history[0].reason === "webhook_error", "a broken endpoint + Autopilot approves (webhook_error)…");
    mock.setWebhook({ url: srv.url, secret: SECRET, now: () => clock });
    // The .created for that one was ALSO tampered (same webhook config), so redeliver it signed.
    const createdEv = mock.deliveries.filter((y) => y.event.type === "issuing_authorization.created" && y.event.data.object.id === e.id).at(-1).event;
    await az.handle(signed(createdEv));
    check(alertsSeen.some((x) => x.code === "APPROVED_BY_FALLBACK" && x.authorization === e.id && x.reason === "webhook_error"), "…and the monitor flags it once the event arrives");
    // Approved, no fallback in the history, but this webhook never approved it.
    const c4 = await issue();
    const ghost = authzFor(c4, { id: "iauth_ghost", approved: true, amount: 1999, pending_request: null, request_history: [{ amount: 1999, approved: true, reason: "webhook_approved", created: Math.floor(clock / 1000) }] });
    await ask(az, eventOf("issuing_authorization.created", ghost));
    check(alertsSeen.some((x) => x.code === "APPROVED_WITHOUT_WEBHOOK" && x.authorization === "iauth_ghost"), "an approved authorization this webhook never approved: APPROVED_WITHOUT_WEBHOOK");
    const nBefore = alertsSeen.length;
    const evDup = eventOf("issuing_authorization.updated", ghost);
    await ask(az, evDup); await ask(az, evDup);
    check(alertsSeen.length === nBefore, "the same alert is raised once (events and alerts are deduped)");
    check(alertsSeen.every((x) => AUTH_ALERTS.includes(x.code)), "every alert code is in AUTH_ALERTS");
  }

  // -------------------------------------------------------------------------
  section("9. The ledger: persistence, restart, guards");
  {
    const path = join(DIR, "auth.json");
    const st = JSON.parse(readFileSync(path, "utf8"));
    check(st.kind === CARD_AUTH_STATE_KIND && st.agent === A && st.owner === O, "ledger file has its kind and the pinned agent / owner");
    check((statSync(path).mode & 0o777) === 0o600, "ledger file is 0600");
    const az2 = makeAuthorizer("auth");
    check(az2.entry(okCard.intentId)?.state === "authorized" && az2.alerts().length === az.alerts().length, "a restarted webhook reloads states and alerts");
    const r = await ask(az2, eventOf("issuing_authorization.request", authzFor(okCard)));
    check(r.json.metadata?.kf_reason === "CARD_ALREADY_USED", "…and still refuses a second use after the restart");
    throws(() => makeAuthorizer("x", { statePath: ISSUER_STATE }), /one writer per file/, "the ledger can't be the issuer's state file");
    throws(() => makeAuthorizer("x", { deadlineMs: 2000 }), /1\.\.1999/, "an internal deadline of 2000 ms or more is refused");
    throws(() => makeAuthorizer("x", { secrets: "sk_test_nope" }), /whsec_/, "a non-whsec_ secret is refused");
    const other = plant({ label: "c3-other" });
    throws(() => makeAuthorizer("auth", { agent: identityFingerprint(other) }), /belongs to agent/, "a ledger of another agent is refused");
    const az3 = makeAuthorizer("auth3", { agent: identityFingerprint(other) });
    const r3 = await ask(az3, eventOf("issuing_authorization.request", authzFor(okCard)));
    check(r3.json.approved === false && r3.json.metadata.kf_reason === "INTERNAL_ERROR", "a webhook pinned to another agent can't read this issuer's state: declines");
    // An unreadable issuer state declines (never approves blind).
    const saved = readFileSync(ISSUER_STATE, "utf8");
    writeFileSync(ISSUER_STATE, "{broken");
    const c = { cardId: "ic_none", intentId: "b".repeat(96), taskId: "t" };
    const rb = await ask(az, eventOf("issuing_authorization.request", authzFor(c)));
    writeFileSync(ISSUER_STATE, saved);
    check(rb.json.approved === false && rb.json.metadata.kf_reason === "INTERNAL_ERROR", "a broken issuer state file: declined (INTERNAL_ERROR)");
    // A kill-switch hook that throws: declined, never approved.
    const cE = await issue();
    const azE = makeAuthorizer("authE", { killState: () => { throw new Error("kill-switch store offline"); } });
    const rE = await ask(azE, eventOf("issuing_authorization.request", authzFor(cE)));
    check(rE.json.approved === false && rE.json.metadata.kf_reason === "INTERNAL_ERROR", "a kill-switch hook that throws: declined (INTERNAL_ERROR)");
    check(azE.alerts().some((x) => x.code === "WEBHOOK_INTERNAL_ERROR"), "…and WEBHOOK_INTERNAL_ERROR is raised");
    // A ledger that can't be written: declined (don't approve what we can't remember approving).
    const roDir = mkdtempSync(join(DIR, "ro-"));
    const azW = makeAuthorizer("unused", { statePath: join(roDir, "ledger.json") });
    chmodSync(roDir, 0o500);
    const rW = await ask(azW, eventOf("issuing_authorization.request", authzFor(cE)));
    chmodSync(roDir, 0o700);
    check(rW.json.approved === false && rW.json.metadata.kf_reason === "INTERNAL_ERROR", "a ledger write that fails: declined, though the authorization matches");
    const states = new Set(az.intents().map((i) => i.state));
    check(states.has("authorized") && states.has("declined") && states.has("issued"), `intents() reports the state machine (${[...states].join(", ")})`);
    clock += 3600_000;
    check(az.intents().some((i) => i.state === "expired"), "…and an unused intent past its deadline reads as expired");
    clock -= 3600_000;
    const replies = mock.deliveries.filter((y) => y.event.type === "issuing_authorization.request" && y.json);
    check(replies.length > 10 && replies.every((y) => y.json.amount === undefined), `no reply ever carried an amount (${replies.length} replies)`);
  }

  // -------------------------------------------------------------------------
  section("10. Repeated declines pause the card for the owner's review");
  {
    const REVIEW = join(DIR, "card-review.json");
    const azR = makeAuthorizer("authR", { reviewPath: REVIEW });
    const wrongShop = () => authzFor(cR, { merchant_data: { name: "ACME CLOUD SERVICES LLC", category: "computer_software_stores", country: "US" } });
    const cR = await issue();
    const codeFor = async (a) => (await ask(azR, eventOf("issuing_authorization.request", a))).json.metadata?.kf_reason ?? "APPROVED";
    check(await codeFor(wrongShop()) === "MERCHANT_MISMATCH" && azR.entry(cR.intentId).strikes === 1, "1st wrong-shop attempt: declined, 1 strike");
    check(await codeFor(authzFor(cR, { pending_request: { amount: 2500, currency: "usd" } })) === "OVER_INTENT", "2nd (over the amount): declined, 2 strikes");
    check(azR.entry(cR.intentId).state === "declined" && !azR.alerts().some((x) => x.code === "DECLINES_NEED_REVIEW"), "…two declines: still open, no alert yet");
    const before = alertsSeen.length;
    check(await codeFor(wrongShop()) === "MERCHANT_MISMATCH", "3rd: declined for its own reason");
    const e = azR.entry(cR.intentId);
    check(e.state === "needs_review" && e.review?.declines === 3 && e.review.codes.join(",") === "MERCHANT_MISMATCH,OVER_INTENT", "…and the intent is now needs_review (3 declines, both reasons listed)");
    const al = alertsSeen.slice(before).find((x) => x.code === "DECLINES_NEED_REVIEW");
    check(al && al.intentId === cR.intentId && /kf wallet card review/.test(al.message), "a DECLINES_NEED_REVIEW alert names the intent and the command to run");
    const last = Object.values(e.auths).at(-1);
    check(last.seen?.merchantName === "ACME CLOUD SERVICES LLC" && /Checkout named the shop "ACME CLOUD SERVICES LLC", the intent says "Acme Cloud"/.test(last.hint), "each counted decline keeps what checkout sent and a plain fix");
    const overHint = Object.values(e.auths).find((a) => a.code === "OVER_INTENT").hint;
    check(/Checkout asked for \$25\.00, the intent allows \$19\.99/.test(overHint), "the amount hint reads in dollars");
    check(await codeFor(authzFor(cR)) === "NEEDS_REVIEW", "paused: even the right purchase is declined NEEDS_REVIEW (no loop)");
    check(azR.entry(cR.intentId).strikes === 3, "…and NEEDS_REVIEW declines do not add strikes");
    check(azR.intents().find((i) => i.intentId === cR.intentId)?.review?.declines === 3, "intents() shows the pause");

    // An old decision can't answer a new pause.
    writeCardReviewDecision(REVIEW, { owner: O, agent: A, intentId: cR.intentId, decision: "reopen", flaggedAt: e.review.flaggedAt - 1, now: clock });
    check(await codeFor(authzFor(cR)) === "NEEDS_REVIEW", "a reopen for another pause (flaggedAt) is ignored");
    // The owner reopens it: the right purchase goes through.
    writeCardReviewDecision(REVIEW, { owner: O, agent: A, intentId: cR.intentId, decision: "reopen", flaggedAt: e.review.flaggedAt, note: "shop fixed its checkout", now: clock });
    check(await codeFor(authzFor(cR)) === "APPROVED", "after the owner reopens it, the right purchase is approved");
    const after = azR.entry(cR.intentId);
    check(after.state === "authorized" && after.strikes === 0 && after.reviews?.[0]?.resolved?.decision === "reopen" && after.reviews[0].resolved.note === "shop fixed its checkout", "…strikes reset, the review kept in the history with the owner's note");

    // Close: stops for good.
    const cC = await issue();
    const wrong = () => authzFor(cC, { merchant_data: { name: "Elsewhere", category: "computer_software_stores" } });
    for (let i = 0; i < 3; i++) await ask(azR, eventOf("issuing_authorization.request", wrong()));
    const eC = azR.entry(cC.intentId);
    writeCardReviewDecision(REVIEW, { owner: O, agent: A, intentId: cC.intentId, decision: "close", flaggedAt: eC.review.flaggedAt, now: clock });
    check((await ask(azR, eventOf("issuing_authorization.request", authzFor(cC)))).json.metadata?.kf_reason === "REVIEW_CLOSED", "closed by the owner: declined REVIEW_CLOSED from then on");
    check(azR.intents().find((i) => i.intentId === cC.intentId)?.state === "closed", "…and reads as closed");

    // Declines that are not about the purchase never count.
    const cK = await issue();
    const azK = makeAuthorizer("authK", { reviewPath: REVIEW, maxDeclines: 2 });
    kill.paused = true;
    for (let i = 0; i < 4; i++) await ask(azK, eventOf("issuing_authorization.request", authzFor(cK)));
    kill.paused = false;
    check(azK.entry(cK.intentId).state === "declined" && !azK.entry(cK.intentId).strikes, "kill-switch declines never count toward a review");
    check(await (async () => (await ask(azK, eventOf("issuing_authorization.request", authzFor(cK)))).json.approved)(), "…so the card still works once the owner unpauses");
    const cM = await issue();
    await ask(azK, eventOf("issuing_authorization.request", authzFor(cM, { merchant_data: { name: "Nope", category: "computer_software_stores" } })));
    await ask(azK, eventOf("issuing_authorization.request", authzFor(cM, { merchant_data: { name: "Acme Cloud", category: "computer_network_services" } })));
    const eM = azK.entry(cM.intentId);
    check(eM.state === "needs_review" && eM.review.declines === 2, "maxDeclines is configurable (2 here)");
    check(/category computer_network_services \(Computer Network Services\), the intent says computer_software_stores \(Computer Software Stores\)/.test(Object.values(eM.auths).at(-1).hint), "the category hint names both categories in plain words");

    // Guards.
    check((() => { try { makeAuthorizer("x", { maxDeclines: 0 }); return false; } catch { return true; } })(), "maxDeclines 0 refused");
    check((() => { try { makeAuthorizer("x2", { reviewPath: join(DIR, "x2.json") }); return false; } catch { return true; } })(), "the review file can't be the ledger (one writer per file)");
    check((() => { try { writeCardReviewDecision(REVIEW, { owner: A, agent: O, intentId: cR.intentId, decision: "reopen", flaggedAt: 1 }); return false; } catch (err) { return /belongs to/.test(err.message); } })(), "a review file for another agent / owner is refused");
    check(statSync(REVIEW).mode % 0o1000 === 0o600, "the review file is 0600");
    check(AUTH_DECLINES.includes("NEEDS_REVIEW") && AUTH_DECLINES.includes("REVIEW_CLOSED") && AUTH_ALERTS.includes("DECLINES_NEED_REVIEW"), "the new codes are listed");
  }

  await srv.close();
} finally {
  await mock.close();
  rmSync(DIR, { recursive: true, force: true });
}

console.log(`\n${pass} passed, ${fail} failed`);
