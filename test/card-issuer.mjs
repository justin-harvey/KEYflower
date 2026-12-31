// KEYflower Card Rail C2 — Stripe client + card issuer (`npm run test:card-issuer`).
//
// Runs against the local mock Stripe in test/card-stripe-mock.mjs: no network,
// no Stripe account. Section 9 talks to a real Stripe sandbox only when
// KEYFLOWER_STRIPE_TEST_KEY is set (a sk_test_ / rk_test_ key), else it skips.

import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { plant, identityFingerprint } from "../keyflower.mjs";
import {
  CARD_POLICY_KIND, cardPolicyHash, signCardSpend, signCardApproval, toStripeSpendingControls, toStripeCardholderControls,
} from "../agent/card.mjs";
import {
  STRIPE_API_VERSION, assertTestKey, redactSecrets, scrubCardSecrets, formEncode, formDecode, createStripeClient,
} from "../agent/card-stripe.mjs";
import { CARD_ISSUE_BUNDLE_KIND, makeCardIssueBundle, createCardIssuer, normalizeCardholderProfile } from "../agent/card-issuer.mjs";
import { startMockStripe } from "./card-stripe-mock.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (cond, msg) => {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
};
const section = (t) => console.log(`\n${t}`);
const throws = (fn, re, msg) => {
  try { fn(); check(false, `${msg} (did not throw)`); }
  catch (e) { check(re.test(e.message), `${msg}${re.test(e.message) ? "" : ` (got: ${e.message})`}`); }
};
const rejects = async (p, re, msg) => {
  try { await p; check(false, `${msg} (did not throw)`); return null; }
  catch (e) {
    const okMsg = re.test(e.code ?? "") || re.test(e.message);
    check(okMsg, `${msg}${okMsg ? "" : ` (got: ${e.code ?? ""} ${e.message})`}`);
    return e;
  }
};

const KEY = "sk_test_51MockKeyForKeyflowerCardRailTests000000000000";
const DIR = mkdtempSync(join(tmpdir(), "kf-card-c2-"));
const NOW = 1_800_000_000_000; // 2027-01-15T08:00:00Z (a Friday)
const NOW_S = NOW / 1000;
const DAY = 86_400;
const noSleep = async () => {};

const agent = plant({ label: "c2-agent" });
const owner = plant({ label: "c2-owner" });
const stranger = plant({ label: "c2-stranger" });
const A = identityFingerprint(agent);
const O = identityFingerprint(owner);

const POLICY = {
  kind: CARD_POLICY_KIND, owner: O, agent: A, expiresAt: NOW_S + 7 * DAY,
  perTx: 10000, perWindow: 20000, window: "daily",
  categories: ["computer_software_stores", "computer_network_services"],
  merchants: [{ name: "Acme Cloud" }],
};
const PH = cardPolicyHash(POLICY);
const PROFILE = {
  name: "KEYflower Agent", email: "agent@example.invalid", phone_number: "+15555550100",
  billing: { address: { line1: "address_full_match", city: "Portland", state: "ME", postal_code: "04101", country: "US" } },
  // Stripe test values; a card can't be activated until the cardholder accepted the Issuing terms.
  individual: { first_name: "Keyflower", last_name: "Agent", card_issuing: { user_terms_acceptance: { date: Math.floor(Date.now() / 1000), ip: "127.0.0.1" } } },
};

let nonce = 0;
const intent = (over = {}, at = NOW) => ({
  owner: O, agent: A, amount: 1999,
  merchant: { name: "Acme Cloud", category: "computer_software_stores" },
  taskId: `task-${nonce}`, nonce: nonce++, deadline: Math.floor(at / 1000) + 600, ...over,
});
const sign = (fields, at = NOW, who = agent) => signCardSpend(who, fields, { reason: "renew the API plan", now: at });
const bundleOf = (fields, at = NOW, extra = {}) => makeCardIssueBundle({ doc: sign(fields, at).doc, policyHash: PH, ...extra });
const approve = (intentId, at = NOW, decision = "APPROVE", who = owner) => signCardApproval(who, {
  owner: O, agent: A, intentId, decision, deadline: Math.floor(at / 1000) + 3600,
}, { reason: "fine this once", now: at }).doc;

const mock = await startMockStripe({ apiVersion: STRIPE_API_VERSION });
const client = (opts = {}) => createStripeClient({ apiKey: KEY, baseUrl: mock.url, sleep: noSleep, ...opts });
const posts = (path) => mock.requests.filter((r) => r.method === "POST" && (path instanceof RegExp ? path.test(r.path) : r.path === path));
let clock = NOW;
const makeIssuer = (name, opts = {}) => createCardIssuer({
  stripe: client(), policy: POLICY, expectPolicyHash: PH, agentFingerprint: A, ownerFingerprint: O,
  statePath: join(DIR, `${name}.json`), cardholderProfile: PROFILE, now: () => clock, ...opts,
});

try {
  // -------------------------------------------------------------------------
  section("1. Form encoding (Stripe's nested bracket keys)");
  {
    const card = toStripeSpendingControls(POLICY, intent({ amount: 500 })).card;
    const enc = formEncode({ ...card, cardholder: "ich_1", metadata: { kf_task_id: "t 1" } });
    check(enc === ("type=virtual&currency=usd&lifecycle_controls[cancel_after][payment_count]=1"
      + "&spending_controls[allowed_categories][0]=computer_software_stores"
      + "&spending_controls[spending_limits][0][amount]=500&spending_controls[spending_limits][0][interval]=per_authorization"
      + "&spending_controls[spending_limits][1][amount]=500&spending_controls[spending_limits][1][interval]=all_time"
      + "&cardholder=ich_1&metadata[kf_task_id]=t+1").replace(/\[/g, "%5B").replace(/\]/g, "%5D"), "card params encode to the exact Stripe form (brackets percent-encoded)");
    check(formEncode({ a: [], b: null, c: undefined, d: true, e: false }) === "a=&d=true&e=false", "empty array = unset, null/undefined left out, booleans spelled out");
    const back = formDecode(enc);
    check(back.spending_controls.spending_limits[1].interval === "all_time" && back.metadata.kf_task_id === "t 1" && back.lifecycle_controls.cancel_after.payment_count === "1", "decode round-trips nested keys and arrays");
    throws(() => formEncode({ "a&b": 1 }), /bad Stripe param name/, "a key with & is refused");
    throws(() => formEncode({ a: { "x]": 1 } }), /bad Stripe param name/, "a nested key with ] is refused");
    throws(() => formEncode({ a: 1.5 }), /safe integer/, "a non-integer amount is refused");
    throws(() => formEncode({ a: 2 ** 60 }), /safe integer/, "an unsafe integer is refused");
    throws(() => formEncode([1]), /plain object/, "a top-level array is refused");
    throws(() => formDecode("__proto__[x]=1"), /bad form key/, "decode refuses __proto__");
    let deep = {}; const root = deep; for (let i = 0; i < 12; i++) { deep.x = {}; deep = deep.x; } deep.y = 1;
    throws(() => formEncode(root), /too deep/, "nesting deeper than 8 is refused");
  }

  // -------------------------------------------------------------------------
  section("2. Test mode only: the live-key guard, base URL, live answers");
  {
    check(assertTestKey(KEY) === KEY && assertTestKey("rk_test_abcdefgh12345678") === "rk_test_abcdefgh12345678", "sk_test_ and rk_test_ keys pass");
    throws(() => assertTestKey("sk_live_abcdefgh12345678"), /live Stripe key/, "sk_live_ is refused");
    throws(() => assertTestKey("rk_live_abcdefgh12345678"), /live Stripe key/, "rk_live_ is refused");
    throws(() => assertTestKey("pk_test_abcdefgh12345678"), /not a Stripe test secret/, "a publishable key is refused");
    throws(() => assertTestKey(""), /no Stripe key/, "an empty key is refused");
    throws(() => createStripeClient({ apiKey: "sk_live_abcdefgh12345678", baseUrl: mock.url }), /live Stripe key/, "the client refuses a live key at construction");
    let k = KEY;
    const c = createStripeClient({ apiKey: () => k, baseUrl: mock.url, sleep: noSleep });
    k = "sk_live_abcdefgh12345678";
    const before = mock.requests.length;
    await rejects(c.retrieveCard("ic_x"), /live Stripe key/, "a key that turns live after construction is refused before the request");
    check(mock.requests.length === before, "…and nothing reached Stripe");
    let k2 = KEY, hits = 0;
    const flip = createStripeClient({
      apiKey: () => k2, baseUrl: mock.url, sleep: noSleep,
      fetchImpl: async () => { hits++; k2 = "sk_live_abcdefgh12345678"; return new Response('{"error":{"type":"api_error"}}', { status: 500 }); },
    });
    await rejects(flip.retrieveCard("ic_x"), /live Stripe key/, "a key that turns live between retries is refused before the retry");
    check(hits === 1, "…the retry never went out");
    throws(() => createStripeClient({ apiKey: KEY, baseUrl: "http://example.com" }), /https/, "plain http to a non-loopback host is refused");
    throws(() => createStripeClient({ apiKey: KEY, baseUrl: "https://u:p@api.stripe.com" }), /credentials/, "a base URL with credentials is refused");
    check(createStripeClient({ apiKey: KEY }).origin === "https://api.stripe.com", "default base URL is https://api.stripe.com");
    await rejects(client().request("POST", "/v1/issuing/cards", { params: { a: 1 } }), /Idempotency-Key/, "a write without an Idempotency-Key is refused");
    await rejects(client().request("GET", "/v2/core/accounts"), /path must look like/, "only /v1/ paths");
    check(mock.requests.length === before, "neither reached Stripe");
    mock.setLiveAnswer(true);
    await rejects(client().createCardholder({ name: "x", billing: PROFILE.billing }, { idempotencyKey: "live-1" }), /live mode/, "a livemode:true answer is refused");
    mock.setLiveAnswer(false);
  }

  // -------------------------------------------------------------------------
  section("3. Retries keep the same Idempotency-Key; secrets never reach logs");
  {
    const logs = [];
    const c = client({ log: (l) => logs.push(l) });
    const hp = { name: "Retry Holder", billing: PROFILE.billing, status: "active" };
    mock.reset();
    mock.fault({ kind: "status", status: 500, method: "POST" });
    const h1 = await c.createCardholder(hp, { idempotencyKey: "retry-500" });
    check(mock.requests.length === 2 && mock.requests.every((r) => r.idempotencyKey === "retry-500"), "500 then 200: two attempts, the same key");
    check(mock.requests.every((r) => r.version === STRIPE_API_VERSION && r.auth === `Bearer ${KEY}` && r.contentType === "application/x-www-form-urlencoded"), `pinned Stripe-Version ${STRIPE_API_VERSION}, Bearer auth, form body`);
    mock.reset();
    mock.fault({ kind: "status", status: 429, headers: { "retry-after": "0" } });
    await c.retrieveCardholder(h1.id);
    check(mock.requests.length === 2, "429 is retried");
    mock.reset();
    mock.fault({ kind: "status", status: 400, body: { error: { type: "invalid_request_error", message: `bad key ${KEY} card 4242 4242 4242 4242 cvc: 123` } } });
    const e = await rejects(c.retrieveCardholder(h1.id), /invalid_request_error/, "400 is not retried and surfaces as a StripeError");
    check(mock.requests.length === 1, "…one attempt only");
    check(e && !e.message.includes(KEY) && !e.message.includes("4242 4242 4242 4242") && !/cvc: 123/.test(e.message), "the error message has the key, card number and CVC redacted");
    mock.reset();
    mock.fault({ kind: "status", status: 503, headers: { "stripe-should-retry": "false" } });
    await rejects(c.retrieveCardholder(h1.id), /503/, "Stripe-Should-Retry: false stops the retry");
    check(mock.requests.length === 1, "…one attempt only");
    mock.reset();
    const nHolders = mock.cardholders.size;
    mock.fault({ kind: "drop", method: "POST" });
    const h2 = await c.createCardholder({ ...hp, name: "Drop Holder" }, { idempotencyKey: "drop-1" });
    check(mock.requests.length === 2 && mock.cardholders.size === nHolders + 1, "a dropped answer is retried and Stripe made ONE object");
    check(typeof h2.id === "string" && mock.cardholders.has(h2.id), "…and the retry returned that object");
    mock.reset();
    await rejects(c.createCardholder({ ...hp, name: "Other" }, { idempotencyKey: "drop-1" }), /idempotency_error/, "the same key with other params is Stripe's idempotency_error");
    const slow = createStripeClient({
      apiKey: KEY, baseUrl: mock.url, sleep: noSleep, timeoutMs: 30, maxRetries: 1,
      fetchImpl: (url, init) => new Promise((_, rej) => init.signal.addEventListener("abort", () => rej(init.signal.reason))),
    });
    await rejects(slow.retrieveCard("ic_x"), /no answer in 30 ms/, "a timeout is reported (after the retry)");
    check(logs.length > 0 && logs.every((l) => !l.includes(KEY) && !l.includes("sk_test_51")), "no log line contains the key");
    check(redactSecrets(`k=${KEY} n=4000-0566-5566-5556 cvc=999 order 1234567890123`) === "k=sk_test_[redacted] n=[card number redacted] cvc=[redacted] order 1234567890123", "redactSecrets masks keys, Luhn-valid numbers and CVCs, keeps other digits");
    const scrubbed = scrubCardSecrets({ id: "ic_1", number: "4242424242424242", cvc: "123", nested: [{ number: "x", last4: "4242" }] });
    check(!("number" in scrubbed) && !("cvc" in scrubbed) && !("number" in scrubbed.nested[0]) && scrubbed.nested[0].last4 === "4242", "scrubCardSecrets drops number / cvc at any depth");
  }

  // -------------------------------------------------------------------------
  section("4. Issuer construction refuses unpinned or mismatched setups");
  {
    const base = { stripe: client(), policy: POLICY, expectPolicyHash: PH, agentFingerprint: A, ownerFingerprint: O, statePath: join(DIR, "c.json") };
    throws(() => createCardIssuer({ ...base, agentFingerprint: null }), /pinned agent fingerprint/, "no agent pin, no issuer");
    throws(() => createCardIssuer({ ...base, expectPolicyHash: null }), /pinned policy hash/, "no policy hash pin, no issuer");
    throws(() => createCardIssuer({ ...base, expectPolicyHash: "0".repeat(96) }), /is not the pinned policy hash/, "a different policy hash, no issuer");
    throws(() => createCardIssuer({ ...base, agentFingerprint: identityFingerprint(stranger) }), /is not the policy's agent/, "an agent pin that isn't the policy's agent");
    throws(() => createCardIssuer({ ...base, ownerFingerprint: identityFingerprint(stranger) }), /is not the policy's owner/, "an owner pin that isn't the policy's owner");
    throws(() => createCardIssuer({ ...base, stripe: null }), /Stripe client/, "no Stripe client");
    throws(() => normalizeCardholderProfile({ ...PROFILE, spending_controls: {} }), /does not take/, "a profile can't set spending controls");
    throws(() => normalizeCardholderProfile({ name: "x", billing: { address: { line1: "a" } } }), /billing.address.city/, "a profile needs a full billing address");
  }

  // -------------------------------------------------------------------------
  section("5. Gate order: a bad request never reaches Stripe");
  {
    const revoked = new Set();
    let killed = {};
    const iss = makeIssuer("gates", { isRevoked: (f) => revoked.has(f), killState: () => killed });
    mock.reset();
    const good = intent();
    const signed = sign(good);
    const cases = [
      ["not a bundle", () => ({ kind: "nope", doc: signed.doc }), /not a card issue bundle/],
      ["no doc", () => ({ kind: CARD_ISSUE_BUNDLE_KIND, intentId: "x", policyHash: PH }), /BAD_INTENT/],
      ["signed by another identity", () => {
        const other = signCardSpend(stranger, { ...good, agent: identityFingerprint(stranger) }, { reason: "x", now: NOW });
        return makeCardIssueBundle({ doc: other.doc, policyHash: PH });
      }, /BAD_INTENT/],
      ["tampered amount", () => {
        const doc = { ...signed.doc, amount: "9999" };
        return { kind: CARD_ISSUE_BUNDLE_KIND, intentId: signed.intentId, policyHash: PH, doc };
      }, /BAD_INTENT/],
      ["header intent id differs from the signed doc", () => ({ kind: CARD_ISSUE_BUNDLE_KIND, intentId: "a".repeat(96), policyHash: PH, doc: signed.doc }), /header does not match/],
      ["policy hash differs", () => makeCardIssueBundle({ doc: signed.doc, policyHash: "b".repeat(96) }), /POLICY_MISMATCH/],
      ["deadline passed", () => makeCardIssueBundle({ doc: sign(intent({ deadline: NOW_S - 1 }), NOW - 3_600_000).doc, policyHash: PH }), /BAD_INTENT|deadline/],
      ["category not allowed (decision 9)", () => bundleOf(intent({ merchant: { name: "Acme Cloud", category: "betting_casino_gambling" } })), /REFUSED.*|CATEGORY_NOT_ALLOWED/],
      ["over per-tx, no approval", () => bundleOf(intent({ amount: 15000 })), /NEEDS_APPROVAL/],
      ["new merchant, no approval", () => bundleOf(intent({ merchant: { name: "Unknown Shop", category: "computer_network_services" } })), /NEEDS_APPROVAL/],
      ["approval signed by the agent", () => { const b = sign(intent({ amount: 15000 })); return makeCardIssueBundle({ doc: b.doc, policyHash: PH, approval: signCardApproval(stranger, { owner: identityFingerprint(stranger), agent: A, intentId: b.intentId, decision: "APPROVE", deadline: NOW_S + 3600 }, { reason: "x", now: NOW }).doc }); }, /BAD_APPROVAL/],
      ["approval for another intent", () => { const b = sign(intent({ amount: 15000 })); return makeCardIssueBundle({ doc: b.doc, policyHash: PH, approval: approve(signed.intentId) }); }, /BAD_APPROVAL/],
    ];
    for (const [name, make, re] of cases) {
      let b;
      try { b = make(); } catch (e) { check(false, `${name}: fixture failed (${e.message})`); continue; }
      const err = await rejects(iss.issue(b), re, `${name} is refused`);
      if (name.startsWith("category")) check(err?.code === "REFUSED", "…a category miss is a hard refusal, not an approval request");
    }
    revoked.add(A);
    await rejects(iss.issue(makeCardIssueBundle({ doc: signed.doc, policyHash: PH })), /revoked/, "a revoked agent (live CRL) is refused");
    revoked.clear();
    const over = sign(intent({ amount: 15000 }));
    revoked.add(O);
    await rejects(iss.issue(makeCardIssueBundle({ doc: over.doc, policyHash: PH, approval: approve(over.intentId) })), /revoked/, "an approval by a revoked owner is refused");
    revoked.clear();
    for (const k of ["suspended", "revoked", "paused"]) {
      killed = { [k]: true };
      await rejects(iss.issue(makeCardIssueBundle({ doc: signed.doc, policyHash: PH })), /REFUSED/, `kill switch "${k}" refuses the card`);
    }
    killed = {};
    const noOwner = makeIssuer("gates-noowner", { ownerFingerprint: null });
    await rejects(noOwner.issue(makeCardIssueBundle({ doc: over.doc, policyHash: PH, approval: approve(over.intentId) })), /NO_OWNER_PIN/, "an issuer without an owner pin refuses every approval");
    check(mock.requests.length === 0, "none of the refused requests reached Stripe (0 requests)");
    const ok = await iss.issue(makeCardIssueBundle({ doc: signed.doc, policyHash: PH }));
    check(ok.card.cardId.startsWith("ic_") && mock.requests.length === 2, "the good request then goes through (cardholder + card)");
    const reuse = sign({ ...intent(), nonce: good.nonce, amount: 2500 });
    mock.reset();
    await rejects(iss.issue(makeCardIssueBundle({ doc: reuse.doc, policyHash: PH })), /NONCE_REUSED/, "another intent with a used nonce is refused");
    check(mock.requests.length === 0, "…before any Stripe call");
  }

  // -------------------------------------------------------------------------
  section("6. Happy path: request shape, one cardholder per agent, replays");
  {
    const iss = makeIssuer("happy");
    mock.reset();
    const f = intent({ amount: 1999 });
    const s = sign(f);
    const r = await iss.issue(makeCardIssueBundle({ doc: s.doc, policyHash: PH }));
    check(r.replayed === false && r.verdict.decision === "allow", "allow verdict, new card");
    const [holderReq, cardReq] = mock.requests;
    check(holderReq?.path === "/v1/issuing/cardholders" && cardReq?.path === "/v1/issuing/cards", "first the cardholder, then the card");
    const hp = formDecode(holderReq.body);
    check(hp.name === PROFILE.name && hp.status === "active" && hp.billing.address.line1 === "address_full_match" && hp.phone_number === PROFILE.phone_number, "cardholder carries the profile and is active");
    check(hp.metadata.kf_agent_fpr === A && hp.metadata.kf_owner_fpr === O, "cardholder metadata names agent and owner");
    check(JSON.stringify(hp.spending_controls) === JSON.stringify({ allowed_categories: ["computer_software_stores", "computer_network_services"], spending_limits: [{ amount: "20000", interval: "daily" }] }), "cardholder controls = the policy's categories + the daily window cap");
    const cp = formDecode(cardReq.body);
    check(cardReq.idempotencyKey === s.intentId && s.intentId.length === 96, "card Idempotency-Key = the 96-hex intent id");
    const holderId = mock.cards.get(r.card.cardId).cardholder;
    check(cp.type === "virtual" && cp.currency === "usd" && cp.status === "active" && cp.cardholder === holderId && mock.cardholders.get(holderId)?.name === PROFILE.name, "virtual, usd, active, on the agent's cardholder");
    check(cp.lifecycle_controls.cancel_after.payment_count === "1", "single use: cancel_after.payment_count = 1");
    check(JSON.stringify(cp.spending_controls) === JSON.stringify({ allowed_categories: ["computer_software_stores"], spending_limits: [{ amount: "1999", interval: "per_authorization" }, { amount: "1999", interval: "all_time" }] }), "card controls: the intent's category, per_authorization + all_time = the amount");
    check(JSON.stringify(cp.metadata) === JSON.stringify({ kf_intent_id: s.intentId, kf_owner_fpr: O, kf_agent_fpr: A, kf_task_id: f.taskId }), "card metadata = intent id, owner, agent, task");
    check(!/expand/.test(cardReq.body + cardReq.query), "the issuer never asks Stripe to expand number / cvc");
    mock.reset();
    const again = await iss.issue(makeCardIssueBundle({ doc: s.doc, policyHash: PH }));
    check(again.replayed === true && again.card.cardId === r.card.cardId && mock.requests.length === 0, "the same bundle again = the same card, no Stripe call");
    const r2 = await iss.issue(bundleOf(intent({ amount: 500 })));
    check(posts("/v1/issuing/cardholders").length === 0 && r2.card.cardId !== r.card.cardId, "a second intent reuses the cardholder (no new cardholder)");
    const restarted = makeIssuer("happy");
    mock.reset();
    await restarted.issue(bundleOf(intent({ amount: 700 })));
    check(posts("/v1/issuing/cardholders").length === 0, "a restarted issuer on the same state file reuses the cardholder");
    const st = await restarted.status();
    check(st.cards.length === 3 && st.budget.spent === "3199" && st.budget.remaining === "16801" && st.cardholder.startsWith("ich_"), "status: 3 cards, spent and remaining in this window");
    const leaky = makeIssuer("leaky");
    mock.setLeakSecrets(true);
    const lr = await leaky.issue(bundleOf(intent({ amount: 800 })));
    const ls = await leaky.status({ refresh: true });
    mock.setLeakSecrets(false);
    const stateText = readFileSync(join(DIR, "leaky.json"), "utf8");
    check(!stateText.includes("4242424242424242") && !/"cvc"/.test(stateText) && !JSON.stringify(lr).includes("4242424242424242") && !JSON.stringify(ls).includes("4242424242424242"),
      "if Stripe ever returned a number / CVC, neither the state file nor any result keeps it");
    check(stateText.includes(`"last4"`) && (await import("node:fs")).statSync(join(DIR, "leaky.json")).mode % 0o1000 === 0o600, "state keeps references (last 4), file mode 0600");
    const fresh = makeIssuer("noprofile", { cardholderProfile: null });
    mock.reset();
    await rejects(fresh.issue(bundleOf(intent())), /NO_CARDHOLDER_PROFILE/, "no cardholder yet and no profile: refused");
    check(mock.requests.length === 0, "…before any Stripe call");
  }

  // -------------------------------------------------------------------------
  section("7. Idempotency after a lost answer and after a crash");
  {
    const iss = makeIssuer("idem");
    await iss.issue(bundleOf(intent({ amount: 100 })));
    const nCards = mock.cards.size;
    mock.reset();
    mock.fault({ kind: "drop", method: "POST", path: /^\/v1\/issuing\/cards$/ });
    const s = sign(intent({ amount: 1234 }));
    const r = await iss.issue(makeCardIssueBundle({ doc: s.doc, policyHash: PH }));
    const cardPosts = posts("/v1/issuing/cards");
    check(cardPosts.length === 2 && cardPosts.every((p) => p.idempotencyKey === s.intentId), "a dropped card answer is retried with the same key");
    check(mock.cards.size === nCards + 1 && mock.cards.has(r.card.cardId), "…and Stripe holds exactly one card for the intent, the one returned");
    const crashy = createCardIssuer({
      stripe: client({ maxRetries: 0 }), policy: POLICY, expectPolicyHash: PH, agentFingerprint: A, ownerFingerprint: O,
      statePath: join(DIR, "idem.json"), now: () => clock,
    });
    mock.fault({ kind: "drop", method: "POST", path: /^\/v1\/issuing\/cards$/ });
    const s2 = sign(intent({ amount: 4321 }));
    await rejects(crashy.issue(makeCardIssueBundle({ doc: s2.doc, policyHash: PH })), /network error/, "no retries left: the issuer reports the lost answer");
    check((await crashy.status()).cards.every((c) => c.intentId !== s2.intentId), "…and records no card it never saw");
    const before = mock.cards.size;
    const r2 = await iss.issue(makeCardIssueBundle({ doc: s2.doc, policyHash: PH }));
    check(mock.cards.size === before && mock.cards.get(r2.card.cardId)?.metadata.kf_intent_id === s2.intentId, "the next try gets the card Stripe already made (same key), not a second one");
  }

  // -------------------------------------------------------------------------
  section("8. Decision 13: an approved over-window card raises the cardholder limit, the next window resets it");
  {
    clock = NOW;
    const iss = makeIssuer("d13");
    const a1 = await iss.issue(bundleOf(intent({ amount: 9000 })));
    const a2 = await iss.issue(bundleOf(intent({ amount: 9000 })));
    const holderId = mock.cards.get(a1.card.cardId).cardholder;
    check(mock.authorize(a1.card.cardId, 9000, { at: NOW_S + 60, category: "computer_software_stores" }).approved
      && mock.authorize(a2.card.cardId, 9000, { at: NOW_S + 61, category: "computer_software_stores" }).approved, "two in-window cards (18,000 of 20,000) authorize");
    const over = sign(intent({ amount: 5000 }));
    mock.reset();
    await rejects(iss.issue(makeCardIssueBundle({ doc: over.doc, policyHash: PH })), /NEEDS_APPROVAL/, "5,000 more is over the window: needs the owner");
    check(mock.requests.length === 0, "an unapproved request never raises the limit (0 Stripe calls)");
    const denyMe = sign(intent({ amount: 4000 }));
    await rejects(iss.issue(makeCardIssueBundle({ doc: denyMe.doc, policyHash: PH, approval: approve(denyMe.intentId, NOW, "DENY") })), /DENIED/, "an owner DENY refuses the card");
    check(mock.requests.length === 0, "a denied request never raises the limit (0 Stripe calls)");
    await rejects(iss.issue(makeCardIssueBundle({ doc: denyMe.doc, policyHash: PH, approval: approve(denyMe.intentId) })), /DENIED/, "a denied intent stays denied");
    const r = await iss.issue(makeCardIssueBundle({ doc: over.doc, policyHash: PH, approval: approve(over.intentId) }));
    const [upd, mk] = mock.requests;
    check(upd?.path === `/v1/issuing/cardholders/${holderId}` && mk?.path === "/v1/issuing/cards", "approved: first the cardholder update, then the card");
    check(formDecode(upd.body).spending_controls.spending_limits[0].amount === "23000", "limit raised by exactly the overage: 20,000 + 3,000 = 23,000");
    check(r.card.overage === "3000" && r.card.decision === "needs-approval", "the card records its approved overage");
    const h = mock.cardholders.get(holderId);
    const saved = h.limits;
    h.limits = [{ amount: 20000, interval: "daily" }];
    const cf = mock.authorize(r.card.cardId, 5000, { at: NOW_S + 120, category: "computer_software_stores" });
    check(!cf.approved && cf.reason === "cardholder_spending_controls", "counterfactual: without the raise Stripe would decline it");
    h.limits = saved;
    check(mock.authorize(r.card.cardId, 5000, { at: NOW_S + 121, category: "computer_software_stores" }).approved, "the approved card authorizes (not declined by the cardholder limit)");
    const over2 = sign(intent({ amount: 1000 }));
    mock.reset();
    const r3 = await iss.issue(makeCardIssueBundle({ doc: over2.doc, policyHash: PH, approval: approve(over2.intentId) }));
    check(formDecode(mock.requests[0].body).spending_controls.spending_limits[0].amount === "24000" && r3.card.overage === "1000", "a second approval adds only its own overage (24,000)");
    const st = await iss.status();
    check(st.budget.approvedExtra === "4000" && st.holderLimit.limit === "24000", "status shows the approved extra and Stripe's limit");
    mock.reset();
    check((await iss.sweep()).changed === false && mock.requests.length === 0, "a sweep in the same window changes nothing");
    check(iss.nextSweepAt() === Math.floor(NOW_S / DAY) * DAY + DAY, "next sweep = next midnight UTC");
    clock = NOW + DAY * 1000;
    mock.reset();
    const sw = await iss.sweep();
    check(sw.changed && formDecode(mock.requests[0].body).spending_controls.spending_limits[0].amount === "20000", "after midnight the sweep resets the limit to the window cap (20,000)");
    mock.reset();
    check((await iss.sweep()).changed === false && mock.requests.length === 0, "…once");
    // Reset on the next issue call when nobody swept.
    clock = NOW;
    const iss2 = makeIssuer("d13b");
    await iss2.issue(bundleOf(intent({ amount: 10000 })));
    await iss2.issue(bundleOf(intent({ amount: 10000 })));
    const o = sign(intent({ amount: 2000 }));
    await iss2.issue(makeCardIssueBundle({ doc: o.doc, policyHash: PH, approval: approve(o.intentId) }));
    check((await iss2.status()).holderLimit.limit === "22000", "second issuer: raised to 22,000");
    clock = NOW + DAY * 1000;
    mock.reset();
    const next = await iss2.issue(bundleOf(intent({ amount: 300 }, clock), clock));
    check(mock.requests[0]?.path.startsWith("/v1/issuing/cardholders/") && formDecode(mock.requests[0].body).spending_controls.spending_limits[0].amount === "20000"
      && mock.requests[1]?.path === "/v1/issuing/cards" && next.verdict.decision === "allow", "the first issue of the next window resets the limit before the card");
    // A failed card creation doesn't leave a raise behind.
    clock = NOW + 2 * DAY * 1000;
    const iss3 = makeIssuer("d13c", { stripe: client({ maxRetries: 0 }) });
    await iss3.issue(bundleOf(intent({ amount: 10000 }, clock), clock));
    await iss3.issue(bundleOf(intent({ amount: 10000 }, clock), clock));
    const o3 = sign(intent({ amount: 2500 }, clock), clock);
    mock.reset();
    mock.fault({ kind: "status", status: 402, method: "POST", path: /^\/v1\/issuing\/cards$/, body: { error: { type: "card_error", message: "insufficient funds" } } });
    await rejects(iss3.issue(makeCardIssueBundle({ doc: o3.doc, policyHash: PH, approval: approve(o3.intentId, clock) })), /402/, "card creation fails after the raise");
    const lim = mock.requests.filter((q) => q.path.startsWith("/v1/issuing/cardholders/")).map((q) => formDecode(q.body).spending_controls.spending_limits[0].amount);
    check(JSON.stringify(lim) === JSON.stringify(["22500", "20000"]), "…the issuer raised (22,500) and then lowered back (20,000)");
    // A window that is not a Stripe interval: no cardholder interval, no raise.
    clock = NOW;
    const hourly = { ...POLICY, window: 3600, perWindow: 20000 };
    const hPH = cardPolicyHash(hourly);
    const iss4 = makeIssuer("d13d", { policy: hourly, expectPolicyHash: hPH });
    check(toStripeCardholderControls(hourly).interval === null, "an hourly window has no Stripe interval");
    const hb = (f) => makeCardIssueBundle({ doc: sign(f).doc, policyHash: hPH });
    mock.reset();
    await iss4.issue(hb(intent({ amount: 10000 })));
    const hpBody = formDecode(mock.requests[0].body);
    check(hpBody.spending_controls.spending_limits === "", "its cardholder gets no interval limit (spending_limits unset)");
    await iss4.issue(hb(intent({ amount: 10000 })));
    const ho = sign(intent({ amount: 3000 }));
    mock.reset();
    const hr = await iss4.issue(makeCardIssueBundle({ doc: ho.doc, policyHash: hPH, approval: approve(ho.intentId) }));
    check(hr.card.overage === "0" && posts(/^\/v1\/issuing\/cardholders\//).length === 0, "an approved over-window card there needs no raise (no cardholder update)");
  }

  // -------------------------------------------------------------------------
  section("9. kf wallet card issue | status | sweep (CLI against the mock)");
  {
    clock = NOW;
    const policyFile = join(DIR, "cli-policy.json");
    const profileFile = join(DIR, "cli-profile.json");
    const stateFile = join(DIR, "cli-state.json");
    writeFileSync(policyFile, JSON.stringify(POLICY));
    writeFileSync(profileFile, JSON.stringify(PROFILE));
    // The CLI uses the real clock: sign at the real time.
    const realNow = Date.now();
    const cliPolicy = { ...POLICY, expiresAt: Math.floor(realNow / 1000) + 7 * DAY };
    writeFileSync(policyFile, JSON.stringify(cliPolicy));
    const cliPH = cardPolicyHash(cliPolicy);
    const f = intent({ deadline: Math.floor(realNow / 1000) + 600 }, realNow);
    const s = sign(f, realNow);
    const bundleFile = join(DIR, "cli-bundle.json");
    writeFileSync(bundleFile, JSON.stringify(makeCardIssueBundle({ doc: s.doc, policyHash: cliPH })));
    const docFile = join(DIR, "cli-doc.json");
    writeFileSync(docFile, JSON.stringify(s.doc));
    const kf = (args, env = {}) => new Promise((res) => {
      const p = spawn(process.execPath, [join(ROOT, "cli.mjs"), ...args], {
        env: { ...process.env, KEYFLOWER_HOME: join(DIR, "home"), KEYFLOWER_STRIPE_KEY: KEY, ...env },
      });
      let out = "", err = "";
      p.stdout.on("data", (d) => { out += d; });
      p.stderr.on("data", (d) => { err += d; });
      p.on("close", (code) => res({ code, out, err }));
    });
    const common = ["--policy", policyFile, "--policy-hash", cliPH, "--expect", A, "--owner", O, "--state", stateFile, "--stripe-base", mock.url];
    mock.reset();
    let r = await kf(["wallet", "card", "issue", bundleFile, ...common, "--cardholder", profileFile, "--json"]);
    let out = null;
    try { out = JSON.parse(r.out); } catch {}
    check(r.code === 0 && out?.card?.cardId?.startsWith("ic_") && out.card.last4, `issue prints the card reference${r.code ? ` (exit ${r.code}: ${r.err.trim()})` : ""}`);
    check(!r.out.includes(KEY) && !r.err.includes(KEY), "the key is never printed");
    r = await kf(["wallet", "card", "issue", docFile, ...common, "--json"]);
    try { out = JSON.parse(r.out); } catch { out = null; }
    check(r.code === 0 && out?.replayed === true, "a bare signed doc works too, and the same intent replays");
    r = await kf(["wallet", "card", "status", ...common, "--json"]);
    try { out = JSON.parse(r.out); } catch { out = null; }
    check(r.code === 0 && out?.cards?.length === 1 && out.budget.spent === "1999", "status lists the card and the window budget");
    r = await kf(["wallet", "card", "sweep", ...common]);
    check(r.code === 0 && /limit/.test(r.out), "sweep runs");
    r = await kf(["wallet", "card", "issue", bundleFile, ...common], { KEYFLOWER_STRIPE_KEY: "sk_live_abcdefgh12345678" });
    check(r.code !== 0 && /live Stripe key/.test(r.err) && !r.err.includes("abcdefgh12345678"), "a live key in the environment is refused (and not echoed)");
    r = await kf(["wallet", "card", "issue", bundleFile, ...common.filter((x, i, a) => x !== "--expect" && a[i - 1] !== "--expect")]);
    check(r.code !== 0 && /--expect/.test(r.err), "issue without a pinned agent (--expect) is refused");
    r = await kf(["wallet", "card", "issue", bundleFile, ...common], { KEYFLOWER_STRIPE_KEY: "" });
    check(r.code !== 0 && /KEYFLOWER_STRIPE_KEY/.test(r.err), "issue without a key says where the key goes");
  }

  // -------------------------------------------------------------------------
  section("10. Real Stripe sandbox (only with KEYFLOWER_STRIPE_TEST_KEY)");
  {
    const key = process.env.KEYFLOWER_STRIPE_TEST_KEY;
    if (!key) {
      console.log("  - SKIP (set KEYFLOWER_STRIPE_TEST_KEY to a sk_test_ / rk_test_ sandbox key to run)");
    } else {
      clock = Date.now();
      const sbPolicy = { ...POLICY, expiresAt: Math.floor(clock / 1000) + 7 * DAY };
      const sbPH = cardPolicyHash(sbPolicy);
      const iss = createCardIssuer({
        stripe: createStripeClient({ apiKey: key }), policy: sbPolicy, expectPolicyHash: sbPH, agentFingerprint: A, ownerFingerprint: O,
        statePath: join(DIR, "sandbox.json"), cardholderProfile: PROFILE, financialAccount: process.env.KEYFLOWER_STRIPE_FA ?? null, now: () => clock,
      });
      try {
        const s = sign(intent({ deadline: Math.floor(clock / 1000) + 600 }, clock), clock);
        const r = await iss.issue(makeCardIssueBundle({ doc: s.doc, policyHash: sbPH }));
        const card = await createStripeClient({ apiKey: key }).retrieveCard(r.card.cardId);
        check(card.metadata?.kf_intent_id === s.intentId && card.spending_controls?.spending_limits?.[0]?.amount === 1999 && card.type === "virtual", "sandbox: card created with the right controls and metadata");
        await createStripeClient({ apiKey: key }).updateCard(r.card.cardId, { status: "canceled" }, { idempotencyKey: `cancel-${s.intentId}` });
      } catch (e) {
        check(false, `sandbox: ${e.message}`);
      }
    }
  }
} finally {
  await mock.close();
  rmSync(DIR, { recursive: true, force: true });
}

console.log(`\n${pass} passed, ${fail} failed`);
