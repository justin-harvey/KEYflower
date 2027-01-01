// KEYflower Card Rail C1 — card intents + card policy (`npm run test:card`).
//
// No network, zero-dependency. The pinned digests and window bounds below were
// produced independently in Python (hashlib SHA-384 over sort_keys compact
// JSON; datetime in UTC) and must never be regenerated from this module's
// output.

import { readFileSync } from "node:fs";
import { plant, identityFingerprint } from "../keyflower.mjs";
import { suite as getSuite, CURRENT, digest, verifyWire } from "../src/suite.mjs";
import { pqDocMessage, signPqDocument } from "../agent/intent-core.mjs";
import { signAgentIntent, verifyAgentIntent, signGuardianApproval, verifyGuardianApproval } from "../agent/erc3643.mjs";
import { signSpendIntent, verifySpendIntent, signSpendApproval, verifySpendApproval } from "../agent/wallet.mjs";
import { STRIPE_CATEGORIES, CATEGORY_HINTS, isStripeCategory, categoryInfo, searchCategories, suggestCategories } from "../agent/card-categories.mjs";
import {
  CARD_SPEND_KIND, CARD_SPEND_PURPOSE, CARD_APPROVAL_KIND, CARD_APPROVAL_PURPOSE, CARD_POLICY_KIND,
  STRIPE_MAX_PER_AUTHORIZATION, CARD_VIOLATIONS, CARD_APPROVABLE,
  canonicalMerchantName, merchantKey, containsCardNumber, cardDocId,
  normalizeCardSpendFields, normalizeCardPolicy, cardPolicyHash, cardWindowBounds, stripeIntervalOf,
  cardSpentInWindow, merchantAllowed, evaluateCardSpend, preflightCardSpend, toStripeSpendingControls,
  cardMetadata, signCardSpend, verifyCardSpend, normalizeCardApprovalFields, signCardApproval, verifyCardApproval,
} from "../agent/card.mjs";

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

const O = "0123 4567 89ab cdef 0123 4567 89ab cdef";
const A = "fedc ba98 7654 3210 fedc ba98 7654 3210";
const NOW = 1_800_000_000_000; // 2027-01-15T08:00:00Z
const NOW_S = NOW / 1000;
const POLICY = {
  kind: CARD_POLICY_KIND, owner: O, agent: A, expiresAt: NOW_S + 86_400,
  perTx: 5000, perWindow: 20000, window: "daily",
  categories: ["computer_software_stores", "computer_network_services"],
  merchants: [{ name: "Acme Cloud" }, { name: "Widget Hosting", networkId: "1234567890", label: "hosting" }],
};
const INTENT = {
  owner: O, agent: A, amount: 1999,
  merchant: { name: "Acme Cloud", category: "computer_software_stores" },
  taskId: "task-42", nonce: 7, deadline: NOW_S + 600,
};
const REASON = "renew the API plan";
const s2 = getSuite(CURRENT);
const sha = (buf) => digest(s2, buf).toString("hex");

// ---------------------------------------------------------------------------
section("1. Kinds, domains and pinned vectors (independent: Python hashlib)");
{
  check(CARD_SPEND_KIND === "keyflower/agent-card-spend/v1" && CARD_APPROVAL_KIND === "keyflower/agent-card-approval/v1" && CARD_POLICY_KIND === "keyflower/agent-card-policy/v1", "card doc and policy kinds");
  check(pqDocMessage(s2, CARD_SPEND_PURPOSE, {}).toString("utf8").startsWith("keyflower/v2/agent-card-spend\n"), "card intents sign under keyflower/v2/agent-card-spend\\n");
  check(pqDocMessage(s2, CARD_APPROVAL_PURPOSE, {}).toString("utf8").startsWith("keyflower/v2/agent-card-approval\n"), "card approvals sign under keyflower/v2/agent-card-approval\\n");
  const body = {
    v: 2, kind: CARD_SPEND_KIND, ...normalizeCardSpendFields({ ...INTENT, deadline: 1_800_000_600 }),
    identity: "AAAA", issuedAt: "2027-01-15T08:00:00.000Z", reason: REASON, evidence: [],
  };
  check(sha(pqDocMessage(s2, CARD_SPEND_PURPOSE, body)) === "6e26d23631c3426ef3561f45bb087a37770cecfca14921112a7bf68a6afb7e5bceae4d8300c3c40f3f693a1f22156d28", "card intent signing message vector");
  check(sha(pqDocMessage(s2, CARD_APPROVAL_PURPOSE, body)) === "f3328ab11927a0107270ca3f0fcab5a06646e3b542ce0658a1cee6d277a10ecd95ea509a9e0b40807def7066343983eb", "card approval signing message vector (same body, other domain)");
  check(cardDocId({ ...body, sig: "c2lnbmF0dXJl" }) === "62e2f967df07052e4e3520f19ae8d59283f348bb5b3e05c9656538f28d5064de0b1ae2eb68d0b5e27b3073fccaec954e", "intent id vector (digest of the canonical signed doc)");
  check(cardPolicyHash(POLICY) === "d0ddd416c32539733f197d8e575f41a35038ed75eb0f69f858e6ada1cee5f9699dfb1103679628c7bb39396deabc7560", "policy hash vector");
  const src = readFileSync(new URL("../agent/card.mjs", import.meta.url), "utf8");
  check(!/keccak/i.test(src.split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n")), "card.mjs never uses keccak256 (runs under a FIPS-only provider)");
}

// ---------------------------------------------------------------------------
section("2. Card intent fields");
{
  const it = normalizeCardSpendFields(INTENT);
  check(it.rail === "stripe-issuing" && it.livemode === false && it.currency === "usd" && it.uses === 1, "defaults: stripe-issuing, test mode, usd, single use");
  check(it.amount === "1999" && it.nonce === "7" && it.merchantNetworkId === null && it.merchantName === "Acme Cloud", "amounts as decimal strings, no network id = null");
  const flat = normalizeCardSpendFields({ owner: O, agent: A, amount: "1999", merchantName: "  Acme   Cloud ", merchantCategory: "computer_software_stores", taskId: "task-42", nonce: "7", deadline: String(NOW_S + 600) });
  check(JSON.stringify(flat) === JSON.stringify(it), "flat and nested merchant forms normalize the same (name trimmed and collapsed)");
  check(normalizeCardSpendFields({ ...INTENT, merchant: { ...INTENT.merchant, network_id: "ABC123" } }).merchantNetworkId === "ABC123", "Stripe's network_id spelling accepted");
  check(normalizeCardSpendFields({ ...INTENT, owner: O.replace(/ /g, "").toUpperCase() }).owner === O, "fingerprints normalize to the spaced lower-case form");
  check(merchantKey("Acme Cloud, Inc.") === merchantKey("ACME CLOUD INC") && merchantKey("acme-cloud") === "ACMECLOUD", "merchant names compare by letters and digits");
  throws(() => normalizeCardSpendFields({ ...INTENT, extra: 1 }), /unknown field "extra"/, "unknown field refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, merchantName: "x" }), /both merchant and merchantName/, "merchant given twice refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, rail: "lithic" }), /rail must be/, "other rail refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, amount: 0 }), /non-zero/, "zero amount refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, amount: -5 }), /non-negative|range|integer/, "negative amount refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, amount: 12.5 }), /integer|decimal/, "fractional amount refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, merchant: { ...INTENT.merchant, category: "Software" } }), /not one of Stripe's 292 merchant categories/, "malformed category refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, agent: O }), /different identities/, "owner = agent refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, owner: "abcd" }), /fingerprint/, "malformed fingerprint refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, uses: 0 }), /uses must be/, "zero uses refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, livemode: "false" }), /boolean/, "non-boolean livemode refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, currency: "USD" }), /lower-case/, "upper-case currency refused (non-canonical)");
  throws(() => normalizeCardSpendFields({ ...INTENT, taskId: "has space" }), /taskId/, "taskId with spaces refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, merchant: { ...INTENT.merchant, name: "---" } }), /letter or digit/, "merchant name with no letters refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, deadline: 0 }), /deadline must be non-zero/, "zero deadline refused");
  check(containsCardNumber("pay with 4242 4242 4242 4242 please") && containsCardNumber("4000-0566-5566-5556") && containsCardNumber("x4242424242424242x"), "card numbers detected (spaces, dashes, embedded)");
  check(!containsCardNumber("order 1234567890123") && !containsCardNumber("task 2026-12-30") && !containsCardNumber("acct 12345"), "ordinary numbers are not card numbers (Luhn)");
  throws(() => normalizeCardSpendFields({ ...INTENT, merchant: { ...INTENT.merchant, name: "Acme 4242424242424242" } }), /card number/, "card number in a merchant name refused");
  throws(() => normalizeCardSpendFields({ ...INTENT, taskId: "pan-4242424242424242" }), /card number/, "card number in a task id refused");
}

// ---------------------------------------------------------------------------
section("3. Card policy schema (owner-authored)");
{
  const pol = normalizeCardPolicy(POLICY);
  check(pol.rail === "stripe-issuing" && pol.currency === "usd" && pol.livemode === false && pol.maxIntentTtlSeconds === "3600", "v1 fixed fields + default intent TTL");
  check(pol.merchants[0].networkId === null && pol.merchants[1].label === "hosting", "merchant entries normalized");
  check(cardPolicyHash({ ...POLICY, perTx: "5000" }) === cardPolicyHash(POLICY), "policy hash ignores number vs string encoding");
  check(cardPolicyHash({ ...POLICY, perTx: 5001 }) !== cardPolicyHash(POLICY), "policy hash changes with any limit");
  const bad = (patch, re, msg) => throws(() => normalizeCardPolicy({ ...POLICY, ...patch }), re, msg);
  bad({ kind: "keyflower/agent-spend-policy/v1" }, /kind must be/, "wallet policy kind refused");
  bad({ livemode: true }, /test mode only/, "live-mode policy refused");
  bad({ currency: "eur" }, /currency must be "usd"/, "non-USD policy refused");
  bad({ rail: "lithic" }, /rail must be/, "other rail refused");
  bad({ perTx: STRIPE_MAX_PER_AUTHORIZATION + 1, perWindow: STRIPE_MAX_PER_AUTHORIZATION + 1 }, /Stripe's 1000000/, "perTx over Stripe's $10,000 cap refused");
  bad({ perTx: 30000 }, /may not exceed policy.perWindow/, "perTx > perWindow refused");
  bad({ perTx: 0 }, /non-zero/, "zero perTx refused");
  bad({ perWindow: 100_000_001 }, /may not exceed/, "window cap over $1M refused");
  bad({ window: "yearly" }, /window must be one of/, "unknown named window refused");
  bad({ window: 59 }, /window must be one of/, "window under 60 s refused");
  bad({ maxIntentTtlSeconds: 8 * 86_400 }, /maxIntentTtlSeconds/, "intent TTL over 7 days refused");
  bad({ categories: [] }, /1\.\.64/, "empty category list refused");
  bad({ categories: ["computer_network_services", "computer_network_services"] }, /listed twice/, "duplicate category refused");
  bad({ merchants: [{ name: "Acme Cloud" }, { name: "ACME cloud" }] }, /listed twice/, "same merchant twice (by name key) refused");
  bad({ merchants: [{ name: "Acme", id: "x" }] }, /unknown field "id"/, "unknown merchant field refused");
  bad({ agent: O }, /different identities/, "owner = agent refused");
  bad({ spendAnything: true }, /unknown field/, "unknown policy field refused");
  check(merchantAllowed(POLICY, "ACME CLOUD, INC") === false && merchantAllowed(POLICY, "acme  cloud") === true, "allowlist matches by name key (Inc. is a different key)");
  check(merchantAllowed(POLICY, "Widget Hosting") === false && merchantAllowed(POLICY, "Anything", "1234567890") === true, "a pinned network id must match; the name alone is not enough");
}

// ---------------------------------------------------------------------------
section("3b. Stripe's category list, pinned (agent/card-categories.mjs)");
{
  check(STRIPE_CATEGORIES.length === 292 && new Set(STRIPE_CATEGORIES.map((c) => c.name)).size === 292, "292 distinct category names, as docs.stripe.com/issuing/categories lists them");
  check(STRIPE_CATEGORIES.every((c) => /^[a-z][a-z0-9_]{1,79}$/.test(c.name) && /^\d{4}$/.test(c.mcc) && /^[\x20-\x7e]+$/.test(c.label)), "every row: snake_case name, 4-digit MCC, plain ASCII label");
  check(new Set(STRIPE_CATEGORIES.map((c) => c.mcc)).size === 292, "each MCC names one category");
  check(Object.values(CATEGORY_HINTS).flat().every(isStripeCategory), "every everyday-word hint points at a real category");
  check(categoryInfo("computer_software_stores")?.mcc === "5734" && categoryInfo("computer_network_services")?.mcc === "4816", "spot check: 5734 software stores, 4816 network services");
  // A made-up name is refused when the owner writes the policy, with a fix.
  let msg = "";
  try { normalizeCardPolicy({ ...POLICY, categories: ["computer_software_stores", "cloud_services"] }); } catch (e) { msg = e.message; }
  check(/policy\.categories\[1\] "cloud_services" is not one of Stripe's 292/.test(msg), "a made-up category (cloud_services) is refused at policy time, naming the field");
  check(/Did you mean computer_network_services \(Computer Network Services, MCC 4816\)/.test(msg), "…and the error suggests the real name, with its label and MCC");
  check(/kf wallet card categories --search WORD/.test(msg), "…and says how to see the whole list");
  throws(() => normalizeCardPolicy({ ...POLICY, categories: ["gambling"] }), /Did you mean betting_casino_gambling/, "gambling -> betting_casino_gambling");
  throws(() => normalizeCardSpendFields({ ...INTENT, merchant: { ...INTENT.merchant, category: "computer_sofware_stores" } }), /Did you mean computer_software_stores/, "a typo in an intent's category is caught before signing, with the fix");
  let none = "";
  try { normalizeCardPolicy({ ...POLICY, categories: ["zzzz"] }); } catch (e) { none = e.message; }
  check(!/Did you mean/.test(none) && /kf wallet card categories/.test(none), "nothing close: no wild guess, just where to look");
  check(searchCategories("cloud").map((c) => c.name).includes("computer_network_services") && searchCategories("5734").length === 1 && searchCategories("").length === 292, "search by everyday word, by MCC, or list all");
  check(suggestCategories("cloud_services")[0].name === "computer_network_services", "cloud_services suggests computer_network_services first");
  const siteCopy = readFileSync(new URL("../site/setup/card-categories.mjs", import.meta.url), "utf8");
  check(siteCopy === readFileSync(new URL("../agent/card-categories.mjs", import.meta.url), "utf8"), "the setup portal's copy is byte-identical to the rail's list");
}

// ---------------------------------------------------------------------------
section("4. Windows (UTC, weeks from Sunday; independent: Python datetime)");
{
  const b = (w, t) => { const r = cardWindowBounds(w, t); return [Number(r.start), Number(r.end)]; };
  const eq = (a, e) => a[0] === e[0] && a[1] === e[1];
  check(eq(b("daily", 1_800_000_000), [1_799_971_200, 1_800_057_600]), "daily window = UTC midnight to midnight");
  check(eq(b("weekly", 1_798_675_200), [1_798_329_600, 1_798_934_400]), "weekly: Thu 2026-12-31 is in the week of Sun 2026-12-27");
  check(eq(b("weekly", 1_800_000_000), [1_799_539_200, 1_800_144_000]), "weekly: Fri 2027-01-15 is in the week of Sun 2027-01-10");
  check(eq(b("weekly", 259_199), [-345_600, 259_200]) && eq(b("weekly", 259_200), [259_200, 864_000]), "weekly boundary at the first Sunday 1970-01-04");
  check(eq(b("monthly", 1_767_225_599), [1_764_547_200, 1_767_225_600]) && eq(b("monthly", 1_767_225_600), [1_767_225_600, 1_769_904_000]), "monthly: Dec 2025 ends where Jan 2026 begins");
  check(eq(b("monthly", 1_800_000_000), [1_798_761_600, 1_801_440_000]), "monthly: January 2027");
  check(eq(b(3600, 1_800_000_000), [1_800_000_000, 1_800_003_600]) && eq(b("3600", 1_800_000_001), [1_800_000_000, 1_800_003_600]), "fixed windows align to floor(t / seconds)");
  check(stripeIntervalOf("daily") === "daily" && stripeIntervalOf("weekly") === "weekly" && stripeIntervalOf("monthly") === "monthly", "named windows map to Stripe intervals");
  check(stripeIntervalOf(86_400) === "daily" && stripeIntervalOf(604_800) === null && stripeIntervalOf(3600) === null, "fixed 86,400 s = daily; fixed 604,800 s is not weekly (Thursdays); others none");
  const ledger = [{ amount: 1000, at: 1_799_971_199 }, { amount: 2000, at: 1_799_971_200 }, { amount: 3000, at: 1_800_057_599 }, { amount: 4000, at: 1_800_057_600 }];
  check(cardSpentInWindow(ledger, "daily", 1_800_000_000) === 5000n, "ledger sums only the current window (start inclusive, end exclusive)");
  throws(() => cardSpentInWindow([{ amount: 1, at: 1, asset: "x" }], "daily", 1), /unknown field/, "ledger entries are strict");
}

// ---------------------------------------------------------------------------
section("5. Verdicts (allow / needs-approval / refuse)");
{
  const ev = (patch = {}, opts = {}, pol = POLICY) => evaluateCardSpend({ ...INTENT, ...patch }, pol, { reason: REASON, now: NOW, ...opts });
  const codes = (v) => v.violations.map((x) => x.code).sort().join(",");
  const ok = ev();
  check(ok.decision === "allow" && ok.violations.length === 0 && ok.policyHash === cardPolicyHash(POLICY), "in-policy intent allowed, verdict carries the policy hash");
  check(ok.budget.spent === "0" && ok.budget.remaining === "20000" && ok.budget.windowStart === "1799971200", "budget shows the current window");

  const soft = [
    [{ merchant: { name: "New Vendor", category: "computer_network_services" } }, {}, "PAYEE_NOT_ALLOWED"],
    [{ amount: 6000 }, {}, "OVER_PER_TX"],
    [{}, { spent: [{ amount: 19000, at: NOW_S - 60 }] }, "OVER_WINDOW"],
    [{}, { ownerCap: { perWindow: 50000, window: "daily", spent: 49000 } }, "OVER_ACCOUNT_WINDOW"],
  ];
  for (const [patch, opts, code] of soft) {
    const v = ev(patch, opts);
    check(v.decision === "needs-approval" && codes(v) === code, `${code} needs the owner's approval`);
  }
  check(ev({}, { spent: [{ amount: 19000, at: NOW_S - 86_400 }] }).decision === "allow", "yesterday's spending does not count today");
  check(ev({ amount: 5000 }).decision === "allow" && codes(ev({ amount: 5001 })) === "OVER_PER_TX", "per-tx boundary: exactly the cap is allowed, one cent more needs approval");
  check(ev({}, { spent: [{ amount: 18001, at: NOW_S - 60 }] }).decision === "allow" && codes(ev({}, { spent: [{ amount: 18002, at: NOW_S - 60 }] })) === "OVER_WINDOW", "window boundary: filling the cap exactly is allowed, one cent over needs approval");
  check(ev({}, { ownerCap: { perWindow: 21999, window: "daily", spent: 20000 } }).decision === "allow" && codes(ev({}, { ownerCap: { perWindow: 21998, window: "daily", spent: 20000 } })) === "OVER_ACCOUNT_WINDOW", "shared owner cap boundary");

  const hard = [
    [{ owner: "1111 1111 1111 1111 1111 1111 1111 1111" }, {}, "OWNER_MISMATCH"],
    [{ agent: "2222 2222 2222 2222 2222 2222 2222 2222" }, {}, "AGENT_MISMATCH"],
    [{ livemode: true }, {}, "LIVE_MODE_REFUSED"],
    [{ currency: "eur" }, {}, "CURRENCY_NOT_ALLOWED"],
    [{ uses: 2 }, {}, "USES_NOT_SINGLE"],
    [{ merchant: { name: "Acme Cloud", category: "betting_casino_gambling" } }, {}, "CATEGORY_NOT_ALLOWED"],
    [{}, { reason: "  " }, "REASON_REQUIRED"],
    [{}, { reason: undefined }, "REASON_REQUIRED"],
    [{}, { expectNonce: 8 }, "NONCE_MISMATCH"],
    [{ deadline: NOW_S - 1 }, {}, "DEADLINE_PASSED"],
    [{ deadline: NOW_S + 3601 }, {}, "DEADLINE_TOO_FAR"],
    [{}, { state: { suspended: true } }, "SESSION_SUSPENDED"],
    [{}, { state: { revoked: true } }, "PQ_REVOKED"],
    [{}, { state: { paused: true } }, "ACCOUNT_PAUSED"],
  ];
  for (const [patch, opts, code] of hard) {
    const v = ev(patch, opts);
    check(v.decision === "refuse" && codes(v) === code, `${code} is refused`);
  }
  const after = ev({}, {}, { ...POLICY, expiresAt: NOW_S + 300 });
  check(after.decision === "refuse" && codes(after) === "DEADLINE_AFTER_SESSION", "deadline after the session expiry refused");
  const late = ev({ deadline: NOW_S + 90_000 }, { now: NOW + 86_400_000 });
  check(late.decision === "refuse" && codes(late).includes("SESSION_EXPIRED"), "expired session refused");
  const huge = ev({ amount: STRIPE_MAX_PER_AUTHORIZATION + 1 });
  check(huge.decision === "refuse" && codes(huge).includes("OVER_STRIPE_LIMIT") && codes(huge).includes("OVER_PER_TX"), "over Stripe's $10,000 cap refused even though OVER_PER_TX alone is approvable");
  const mixed = ev({ amount: 6000, merchant: { name: "New Vendor", category: "betting_casino_gambling" } });
  check(mixed.decision === "refuse" && codes(mixed) === "CATEGORY_NOT_ALLOWED,OVER_PER_TX,PAYEE_NOT_ALLOWED", "a category miss refuses the whole request, whatever else is approvable (decision 9)");
  check(CARD_APPROVABLE.join(",") === "PAYEE_NOT_ALLOWED,OVER_PER_TX,OVER_WINDOW,OVER_ACCOUNT_WINDOW" && !CARD_APPROVABLE.includes("CATEGORY_NOT_ALLOWED"), "approvable set = the wallet's caps + payee; a category miss is not approvable");
  const known = new Set(CARD_VIOLATIONS.map((v) => v.code));
  const seen = new Set([...soft, ...hard].map((x) => x[2]).concat(["DEADLINE_AFTER_SESSION", "SESSION_EXPIRED", "OVER_STRIPE_LIMIT"]));
  check([...known].every((c) => seen.has(c)) && [...seen].every((c) => known.has(c)), `every one of the ${known.size} violation codes is exercised`);

  check(preflightCardSpend(INTENT, POLICY, { reason: REASON, now: NOW }).decision === "allow", "preflight passes an in-policy intent");
  let err = null;
  try { preflightCardSpend({ ...INTENT, amount: 6000 }, POLICY, { reason: REASON, now: NOW }); } catch (e) { err = e; }
  check(err && /needs owner approval: OVER_PER_TX/.test(err.message) && err.verdict.decision === "needs-approval", "preflight throws on needs-approval, with the verdict attached");
  err = null;
  try { preflightCardSpend({ ...INTENT, merchant: { name: "Acme Cloud", category: "betting_casino_gambling" } }, POLICY, { reason: REASON, now: NOW }); } catch (e) { err = e; }
  check(err && /refused: CATEGORY_NOT_ALLOWED/.test(err.message), "preflight throws on refuse");
}

// ---------------------------------------------------------------------------
section("6. Stripe spending controls (backstop, never looser than the policy)");
{
  const c = toStripeSpendingControls(POLICY, INTENT);
  check(JSON.stringify(c.card) === JSON.stringify({
    type: "virtual", currency: "usd",
    lifecycle_controls: { cancel_after: { payment_count: 1 } },
    spending_controls: { allowed_categories: ["computer_software_stores"], spending_limits: [{ amount: 1999, interval: "per_authorization" }, { amount: 1999, interval: "all_time" }] },
  }), "card: single use, per_authorization and all_time = intent amount, one category (pinned)");
  check(JSON.stringify(c.cardholder) === JSON.stringify({
    spending_controls: { allowed_categories: ["computer_software_stores", "computer_network_services"], spending_limits: [{ amount: 20000, interval: "daily" }] },
  }) && c.cardholderInterval === "daily", "cardholder: policy categories + daily window cap (pinned)");
  check(c.deskOnly.some((d) => /merchant allowlist/.test(d)) && c.deskOnly.some((d) => /all of the owner's agents/.test(d)), "desk-only limits are listed");
  const odd = toStripeSpendingControls({ ...POLICY, window: 7200 }, INTENT);
  check(odd.cardholder.spending_controls.spending_limits.length === 0 && odd.cardholderInterval === null && odd.deskOnly.some((d) => /window cap/.test(d)), "a window that is not a Stripe interval: no cardholder limit, the desk is the only window cap");
  check(toStripeSpendingControls({ ...POLICY, window: "weekly" }, INTENT).cardholder.spending_controls.spending_limits[0].interval === "weekly", "weekly window -> weekly cardholder limit");
  check(toStripeSpendingControls(POLICY, INTENT, { approvedExtra: 3000 }).cardholder.spending_controls.spending_limits[0].amount === 23000, "an owner-approved overage raises the cardholder limit by exactly that amount");
  check(toStripeSpendingControls(POLICY, { ...INTENT, amount: 6000 }).card.spending_controls.spending_limits[0].amount === 6000, "an approved over-per-tx card is capped at its own approved amount");
  throws(() => toStripeSpendingControls(POLICY, { ...INTENT, merchant: { name: "Acme Cloud", category: "betting_casino_gambling" } }), /does not allow it/, "no controls for a forbidden category");
  throws(() => toStripeSpendingControls(POLICY, { ...INTENT, livemode: true }), /live-mode/, "no controls for a live-mode intent");
  throws(() => toStripeSpendingControls(POLICY, { ...INTENT, currency: "eur" }), /currency/, "no controls for another currency");
  throws(() => toStripeSpendingControls(POLICY, { ...INTENT, uses: 3 }), /more than one use/, "no controls for a multi-use card");
  throws(() => toStripeSpendingControls(POLICY, { ...INTENT, amount: STRIPE_MAX_PER_AUTHORIZATION + 1 }), /per-authorization cap/, "no controls over Stripe's cap");
  throws(() => toStripeSpendingControls(POLICY, { ...INTENT, agent: "2222 2222 2222 2222 2222 2222 2222 2222" }), /not governed by this policy/, "no controls for another agent's intent");
  const md = cardMetadata({ intentId: "ab".repeat(48), owner: O, agent: A, taskId: "task-42" });
  check(Object.keys(md).length === 4 && Object.entries(md).every(([k, v]) => k.length <= 40 && v.length <= 500) && md.kf_intent_id.length === 96, "card metadata fits Stripe's key and value limits");
  throws(() => cardMetadata({ intentId: "AB".repeat(48), owner: O, agent: A, taskId: "t" }), /lower-case hex/, "metadata refuses a malformed intent id");

  // Property: for random policies and intents, whenever the desk would allow
  // the intent, the Stripe controls are never looser than the policy.
  let seed = 0x5eed;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  const CATS = ["computer_network_services", "computer_software_stores", "book_stores", "betting_casino_gambling", "airlines_air_carriers"];
  const WINS = ["daily", "weekly", "monthly", 3600, 86_400, 604_800];
  let allowed = 0, loose = 0, leaked = 0;
  for (let i = 0; i < 600; i++) {
    const perTx = 1 + rnd(STRIPE_MAX_PER_AUTHORIZATION);
    const pol = { ...POLICY, perTx, perWindow: perTx + rnd(5_000_000), window: WINS[rnd(WINS.length)], categories: CATS.filter(() => rnd(2)).slice(0, 3) };
    if (pol.categories.length === 0) pol.categories = [CATS[rnd(CATS.length)]];
    const intent = { ...INTENT, amount: 1 + rnd(perTx * 2), merchant: { name: "Acme Cloud", category: CATS[rnd(CATS.length)] } };
    const v = evaluateCardSpend(intent, pol, { reason: REASON, now: NOW });
    let ctrl = null;
    try { ctrl = toStripeSpendingControls(pol, intent); } catch { /* refused */ }
    if (v.decision === "refuse" && ctrl && v.violations.some((x) => x.code === "CATEGORY_NOT_ALLOWED")) leaked++;
    if (v.decision !== "allow") continue;
    allowed++;
    const lim = ctrl.card.spending_controls.spending_limits;
    const cats = ctrl.card.spending_controls.allowed_categories;
    const holder = ctrl.cardholder.spending_controls;
    const interval = stripeIntervalOf(pol.window);
    const tight = lim.every((l) => l.amount <= Math.min(Number(v.intent.amount), perTx))
      && cats.length === 1 && pol.categories.includes(cats[0])
      && holder.allowed_categories.every((x) => pol.categories.includes(x))
      && ctrl.card.lifecycle_controls.cancel_after.payment_count === 1
      && (interval ? holder.spending_limits.length === 1 && holder.spending_limits[0].amount <= pol.perWindow && holder.spending_limits[0].interval === interval : holder.spending_limits.length === 0);
    if (!tight) loose++;
  }
  check(allowed > 50 && loose === 0, `600 random policies: every allowed intent's controls are within the policy (${allowed} allowed, ${loose} looser)`);
  check(leaked === 0, "no controls are ever produced for a category the policy refuses");
}

// ---------------------------------------------------------------------------
section("7. ML-DSA-87 card intent documents (domain keyflower/v2/agent-card-spend)");
const agent = plant({ label: "card-agent" });
const owner = plant({ label: "card-owner" });
const AFP = identityFingerprint(agent);
const OFP = identityFingerprint(owner);
const LIVE = { ...INTENT, owner: OFP, agent: AFP };
let signed;
{
  throws(() => signCardSpend(agent, LIVE, { now: NOW }), /non-empty reason/, "signing refuses a missing reason");
  throws(() => signCardSpend(owner, LIVE, { reason: REASON, now: NOW }), /names agent .* but this flower is/, "only the named agent can sign its card intent");
  throws(() => signCardSpend(agent, LIVE, { reason: "use 4242 4242 4242 4242", now: NOW }), /card number/, "signing refuses a card number in the reason");
  signed = signCardSpend(agent, LIVE, { reason: REASON, now: NOW });
  check(signed.doc.kind === CARD_SPEND_KIND && signed.fingerprint === AFP && signed.intentId === cardDocId(signed.doc) && signed.intentId.length === 96, "signCardSpend returns the doc and its intent id");
  const v = verifyCardSpend(signed.doc, { expectFingerprint: AFP, expectOwner: OFP, expectAgent: AFP, requireUnexpired: true, now: NOW });
  check(v.valid && v.intentId === signed.intentId && v.intent.amount === "1999" && v.reason === REASON, "verifyCardSpend round-trips with every pin");
  check(verifyCardSpend(JSON.stringify(signed.doc)).intentId === signed.intentId, "JSON wire form verifies to the same intent id");
  const tamper = (patch) => ({ ...signed.doc, ...patch });
  throws(() => verifyCardSpend(tamper({ amount: "1998" })), /invalid/, "tampered amount breaks the signature");
  throws(() => verifyCardSpend(tamper({ merchantCategory: "computer_network_services" })), /invalid/, "tampered category breaks the signature");
  throws(() => verifyCardSpend(tamper({ merchantName: "Acme  Cloud" })), /canonical/, "non-canonical merchant name refused");
  throws(() => verifyCardSpend(tamper({ extra: 1 })), /unknown field "extra"/, "unknown doc field refused");
  const { uses: _u, ...noUses } = signed.doc;
  throws(() => verifyCardSpend(noUses), /missing "uses"/, "missing field refused");
  throws(() => verifyCardSpend(signed.doc, { isRevoked: (fp) => fp === AFP }), /revoked/, "revoked agent refused");
  throws(() => verifyCardSpend(signed.doc, { expectFingerprint: OFP }), /expected/, "wrong pinned fingerprint refused");
  throws(() => verifyCardSpend(signed.doc, { expectOwner: AFP }), /owner/, "wrong owner pin refused");
  throws(() => verifyCardSpend(signed.doc, { requireUnexpired: true, now: NOW + 601_000 }), /deadline .* has passed/, "expired intent refused");
  // A doc in another agent's name, signed directly through intent-core (no profile guard).
  const forged = signPqDocument(owner, { kind: CARD_SPEND_KIND, purpose: CARD_SPEND_PURPOSE, fields: normalizeCardSpendFields(LIVE), reason: REASON, now: NOW, attest: cardDocId });
  throws(() => verifyCardSpend(forged.doc), /names agent .* but is signed by/, "a doc signed by someone other than its agent is refused");
  const pan = signPqDocument(agent, { kind: CARD_SPEND_KIND, purpose: CARD_SPEND_PURPOSE, fields: normalizeCardSpendFields(LIVE), reason: "card 4000056655665556", now: NOW, attest: cardDocId });
  throws(() => verifyCardSpend(pan.doc), /card number/, "a signed doc carrying a card number is refused");
  const blank = signPqDocument(agent, { kind: CARD_SPEND_KIND, purpose: CARD_SPEND_PURPOSE, fields: normalizeCardSpendFields(LIVE), reason: "", now: NOW, attest: cardDocId });
  throws(() => verifyCardSpend(blank.doc), /non-empty reason/, "a signed doc with no reason is refused");
}

// ---------------------------------------------------------------------------
section("8. Owner decisions (domain keyflower/v2/agent-card-approval)");
let approval;
{
  const AP = { owner: OFP, agent: AFP, intentId: signed.intentId, decision: "APPROVE", deadline: NOW_S + 3600 };
  check(normalizeCardApprovalFields({ ...AP, decision: undefined }).decision === "APPROVE", "decision defaults to APPROVE");
  throws(() => normalizeCardApprovalFields({ ...AP, decision: "VETO" }), /decision must be/, "unknown decision refused");
  throws(() => normalizeCardApprovalFields({ ...AP, intentId: `0x${signed.intentId.slice(2)}` }), /hex digits/, "0x-prefixed or wrong-length intent id refused");
  throws(() => signCardApproval(agent, AP, { reason: "ok", now: NOW }), /names owner .* but this flower is/, "only the named owner can sign a decision");
  approval = signCardApproval(owner, AP, { reason: "one-off upgrade is fine", now: NOW });
  const v = verifyCardApproval(approval.doc, { expectFingerprint: OFP, expectOwner: OFP, expectAgent: AFP, expectIntentId: signed.intentId, expectDecision: "APPROVE", requireUnexpired: true, now: NOW });
  check(v.valid && v.approve && v.approvalId === approval.approvalId && v.approvalId !== signed.intentId, "verifyCardApproval round-trips with every pin");
  throws(() => verifyCardApproval(approval.doc, { expectIntentId: "cd".repeat(48) }), /is for intent/, "approval for another intent refused");
  throws(() => verifyCardApproval(approval.doc, { expectDecision: "DENY" }), /decision is APPROVE/, "decision pin enforced");
  throws(() => verifyCardApproval({ ...approval.doc, decision: "DENY" }), /invalid/, "flipping the decision breaks the signature");
  throws(() => verifyCardApproval(approval.doc, { requireUnexpired: true, now: NOW + 3_601_000 }), /has passed/, "expired approval refused");
  const deny = signCardApproval(owner, { ...AP, decision: "DENY" }, { reason: "no", now: NOW });
  check(verifyCardApproval(deny.doc).approve === false, "DENY verifies as approve = false");
  const forged = signPqDocument(agent, { kind: CARD_APPROVAL_KIND, purpose: CARD_APPROVAL_PURPOSE, fields: normalizeCardApprovalFields(AP), reason: "self-approved", now: NOW, attest: cardDocId });
  throws(() => verifyCardApproval(forged.doc), /names owner .* but is signed by/, "an agent cannot approve its own request");
}

// ---------------------------------------------------------------------------
section("9. Domain separation, both ways (card vs spend vs approvals vs ERC-3643)");
{
  const PURPOSES = ["agent-card-spend", "agent-card-approval", "agent-spend", "agent-spend-approval", "erc3643-intent", "erc3643-approval"];
  const crossFails = (doc, own) => {
    const { sig, ...body } = doc;
    const okOwn = verifyWire(s2, body.identity, pqDocMessage(s2, own, body), sig);
    const others = PURPOSES.filter((p) => p !== own).every((p) => !verifyWire(s2, body.identity, pqDocMessage(s2, p, body), sig));
    return okOwn && others;
  };
  check(crossFails(signed.doc, CARD_SPEND_PURPOSE), "a card intent signature verifies only under agent-card-spend (fails under the 5 other agent domains)");
  check(crossFails(approval.doc, CARD_APPROVAL_PURPOSE), "a card approval signature verifies only under agent-card-approval");

  throws(() => verifySpendIntent(signed.doc), /unknown field|unexpected/, "the on-chain spend verifier refuses a card intent");
  throws(() => verifySpendApproval(signed.doc), /unknown field|unexpected/, "the spend approval verifier refuses a card intent");
  throws(() => verifyAgentIntent(signed.doc), /unknown field|unexpected/, "the ERC-3643 intent verifier refuses a card intent");
  throws(() => verifyGuardianApproval(signed.doc), /unknown field|unexpected/, "the ERC-3643 approval verifier refuses a card intent");
  throws(() => verifySpendApproval(approval.doc), /unknown field|unexpected/, "the spend approval verifier refuses a card approval");
  throws(() => verifyGuardianApproval(approval.doc), /unknown field|unexpected/, "the ERC-3643 approval verifier refuses a card approval");
  throws(() => verifyCardApproval(signed.doc), /unknown field|unexpected/, "a card intent is not a card approval");
  throws(() => verifyCardSpend(approval.doc), /unknown field|unexpected|missing/, "a card approval is not a card intent");
  // Relabelling the kind does not help: the domain prefix still differs.
  throws(() => verifySpendIntent({ ...signed.doc, kind: "keyflower/agent-spend/v1" }), /unknown field|invalid/, "a card intent relabelled as a spend intent still fails");

  const H = (n) => `0x${String(n).repeat(40)}`;
  const spend = signSpendIntent(agent, { chainId: "43113", module: H(1), account: H(2), agent: H(3), action: "PAY", to: H(4), amount: "1000", nonce: 0, deadline: NOW_S + 600 }, { reason: REASON, now: NOW });
  const spendAp = signSpendApproval(owner, { chainId: "43113", module: H(1), account: H(2), agent: H(3), intentId: spend.pqAttestation, decision: "APPROVE", deadline: NOW_S + 600 }, { reason: "ok", now: NOW });
  const erc = signAgentIntent(agent, { chainId: 43113, gateway: H(1), token: H(2), operator: H(5), nonce: 0, deadline: 4_000_000_000, action: "PAUSE" }, { reason: REASON, now: NOW });
  const ercAp = signGuardianApproval(owner, { chainId: 43113, gateway: H(1), guardian: H(8), intentId: erc.digest, decision: "APPROVE", deadline: 4_000_000_000 }, { reason: "ok", now: NOW });
  for (const [name, doc, own] of [["spend intent", spend.doc, "agent-spend"], ["spend approval", spendAp.doc, "agent-spend-approval"], ["ERC-3643 intent", erc.doc, "erc3643-intent"], ["ERC-3643 approval", ercAp.doc, "erc3643-approval"]]) {
    check(crossFails(doc, own), `a ${name} signature fails under both card domains`);
    throws(() => verifyCardSpend(doc), /unknown field|unexpected|missing/, `verifyCardSpend refuses a ${name}`);
    throws(() => verifyCardApproval(doc), /unknown field|unexpected|missing/, `verifyCardApproval refuses a ${name}`);
  }
}

console.log(`\n${pass} passed, ${fail} failed`);
