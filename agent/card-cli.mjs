// `kf wallet card …` — CLI wiring for the card issuer (Card Rail C2).
// agent/wallet-cli.mjs dispatches here. Names no algorithm; no node:crypto.
//
// The Stripe key comes from the environment only (KEYFLOWER_STRIPE_KEY, a
// sk_test_ / rk_test_ key), never from a flag, so it stays out of shell
// history and process lists. It is never printed.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { CARD_SPEND_KIND, normalizeCardPolicy, cardPolicyHash, toStripeCardholderControls, stripeIntervalOf } from "./card.mjs";
import { createStripeClient, STRIPE_API_BASE, redactSecrets } from "./card-stripe.mjs";
import { CARD_ISSUE_BUNDLE_KIND, makeCardIssueBundle, createCardIssuer, CardIssueError } from "./card-issuer.mjs";

export const CARD_USAGE = `Card rail (Stripe Issuing, TEST MODE ONLY; the agent's approved spends become single-use virtual cards):
  kf wallet card policy <card-policy.json> [--json]       validate a card policy; print its policy hash (pin it
                                                            with --policy-hash) and the cardholder controls
  kf wallet card issue <bundle.json|doc.json> --policy FILE --policy-hash HEX --expect AGENT_FPR|@alias
                  [--owner FPR|@alias] [--approval FILE] [--cardholder FILE] [--financial-account ID]
                  [--state FILE] [--crl FILE] [--stripe-base URL] [--json]
                                                            verify the ML-DSA-87 card intent (pinned agent, CRL,
                                                            policy hash, nonce, verdict; an over-limit intent
                                                            needs --approval, the owner's signed APPROVE, and
                                                            --owner) BEFORE any Stripe call, then create one
                                                            single-use card; prints only its id and last 4.
                                                            --cardholder: name + billing address JSON for the
                                                            agent's first card (one cardholder per agent).
                                                            Key: KEYFLOWER_STRIPE_KEY (sk_test_ / rk_test_ only)
  kf wallet card status --policy FILE --policy-hash HEX --expect AGENT_FPR|@alias [--intent ID] [--refresh]
                  [--state FILE] [--stripe-base URL] [--json]
                                                            cards issued, window budget, the cardholder limit
  kf wallet card sweep --policy FILE --policy-hash HEX --expect AGENT_FPR|@alias [--state FILE] [--stripe-base URL]
                                                            reset the cardholder limit for the current window
                                                            (an approved over-window card raised it); run it
                                                            after each window starts, e.g. from cron
`;

function readJson(path, what, die) {
  try { return JSON.parse(readFileSync(resolve(path), "utf8")); } catch (e) { return die(`cannot read ${what} ${path}: ${e.message}`); }
}

export async function runCard(sub, { opts, pos, home, die, ok, resolveCliExpect, cliRevocationChecker }) {
  const guard = (fn) => { try { return fn(); } catch (e) { return die(redactSecrets(e?.message || String(e))); } };
  const loadPolicy = () => {
    if (!opts.policy) die(`wallet card ${sub} needs --policy FILE (the owner's keyflower/agent-card-policy/v1)`);
    return guard(() => normalizeCardPolicy(readJson(opts.policy, "--policy", die)));
  };

  if (sub === "policy") {
    const src = pos[3];
    if (!src) die("wallet card policy needs a <card-policy.json>");
    const pol = guard(() => normalizeCardPolicy(readJson(src, "card policy", die)));
    const out = { policyHash: cardPolicyHash(pol), policy: pol, cardholder: toStripeCardholderControls(pol), stripeInterval: stripeIntervalOf(pol.window) };
    if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }
    ok(`valid card policy for agent ${pol.agent} (owner ${pol.owner})`);
    console.log(`  policyHash:  ${out.policyHash}`);
    console.log(`  per tx ${pol.perTx}, per window ${pol.perWindow} (${pol.window}), categories ${pol.categories.join(", ")}`);
    console.log(out.stripeInterval
      ? `  cardholder:  ${pol.perWindow} ${out.stripeInterval} on Stripe (backstop)`
      : "  cardholder:  no Stripe interval matches this window; the desk is the only window cap");
    return;
  }

  if (!["issue", "status", "sweep"].includes(sub)) die(`unknown wallet card subcommand "${sub ?? ""}" (try: kf wallet card policy|issue|status|sweep)`);
  const policy = loadPolicy();
  if (!opts["policy-hash"]) die(`pin the owner's card policy with --policy-hash HEX (kf wallet card policy <file> prints it)`);
  const expect = resolveCliExpect(opts, "sign");
  if (!expect) die("pin the agent desk's identity with --expect FPR|@alias");
  const ownerFingerprint = opts.owner ? resolveCliExpect({ ...opts, expect: opts.owner }, "sign").fingerprint : null;
  const key = process.env.KEYFLOWER_STRIPE_KEY;
  if (!key) die("set KEYFLOWER_STRIPE_KEY to a Stripe TEST key (sk_test_ / rk_test_, ideally restricted to Issuing cards + cardholders)");
  const { isRevoked } = cliRevocationChecker(opts);
  const stripe = guard(() => createStripeClient({ apiKey: key, baseUrl: opts["stripe-base"] || STRIPE_API_BASE }));
  const cardholderProfile = opts.cardholder ? readJson(opts.cardholder, "--cardholder", die) : null;
  const issuer = guard(() => createCardIssuer({
    stripe,
    policy,
    expectPolicyHash: String(opts["policy-hash"]),
    agentFingerprint: expect.fingerprint,
    ownerFingerprint,
    statePath: resolve(opts.state || `${home}/card-issuer.state.json`),
    isRevoked,
    cardholderProfile,
    financialAccount: opts["financial-account"] || null,
    log: (l) => console.error(l),
  }));
  const run = async (fn) => {
    try { return await fn(); } catch (e) {
      const code = e instanceof CardIssueError ? `${e.code}: ` : "";
      return die(redactSecrets(`${code}${e?.message || String(e)}`));
    }
  };

  if (sub === "issue") {
    const src = pos[3];
    if (!src) die("wallet card issue needs a <bundle.json|doc.json>");
    const raw = readJson(src, "bundle", die);
    let bundle = raw;
    if (raw?.kind === CARD_SPEND_KIND) bundle = guard(() => makeCardIssueBundle({ doc: raw, policyHash: issuer.policyHash }));
    else if (raw?.kind !== CARD_ISSUE_BUNDLE_KIND) die(`${src} is neither a card issue bundle nor a signed card intent`);
    if (opts.approval) bundle = { ...bundle, approval: readJson(opts.approval, "--approval", die) };
    const r = await run(() => issuer.issue(bundle));
    if (opts.json) { console.log(JSON.stringify(r, null, 2)); return; }
    ok(`${r.replayed ? "already issued" : "issued"} single-use card ${r.card.cardId} (…${r.card.last4 ?? "????"}) for ${r.card.amount} cents at ${r.card.merchantName}`);
    console.log(`  intent id: ${r.card.intentId}`);
    if (r.card.overage !== "0") console.log(`  owner-approved overage ${r.card.overage}: the cardholder limit is raised for this window`);
    return;
  }

  if (sub === "status") {
    const st = await run(() => issuer.status({ intentId: opts.intent || null, refresh: Boolean(opts.refresh) }));
    if (opts.json) { console.log(JSON.stringify(st, null, 2)); return; }
    ok(`agent ${st.agent}: ${st.cards.length} card(s), cardholder ${st.cardholder ?? "(none yet)"}`);
    console.log(`  window ${st.window.window} ${st.window.start}..${st.window.end}: spent ${st.budget.spent} of ${st.budget.perWindow}${st.budget.approvedExtra !== "0" ? ` + ${st.budget.approvedExtra} approved` : ""}, ${st.budget.remaining} left`);
    for (const c of st.cards) console.log(`    ${c.cardId} …${c.last4 ?? "????"} ${c.status.padEnd(8)} ${String(c.amount).padStart(8)}  ${c.merchantName}  (${c.intentId.slice(0, 16)}…)`);
    return;
  }

  const r = await run(() => issuer.sweep());
  ok(r.changed ? `cardholder limit set to ${r.limit} for this window` : `cardholder limit already right for this window (${r.limit ?? "no interval limit"})`);
}
