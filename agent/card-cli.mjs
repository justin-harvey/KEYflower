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
import {
  createCardAuthorizer, startCardAuthServer, CARD_AUTH_STATE_KIND, DEFAULT_MAX_DECLINES, MAX_MAX_DECLINES,
  readCardReviews, writeCardReviewDecision,
} from "./card-auth.mjs";
import { STRIPE_CATEGORIES, STRIPE_CATEGORY_SOURCE, searchCategories } from "./card-categories.mjs";

export const CARD_USAGE = `Card rail (Stripe Issuing, TEST MODE ONLY; the agent's approved spends become single-use virtual cards):
  kf wallet card categories [--search WORD] [--json]      the merchant categories a policy may allow (Stripe's
                                                            292; search by word, name or 4-digit MCC). A policy
                                                            with any other name is refused, with a suggestion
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
  kf wallet card webhook --expect AGENT_FPR|@alias --owner FPR|@alias [--state FILE]
                  [--auth-state FILE] [--review FILE] [--max-declines 3] [--crl FILE]
                  [--host 127.0.0.1] [--port 8787] [--path /stripe/issuing]
                                                            the real-time authorization webhook: approves a charge
                                                            only if it matches the signed intent its card was issued
                                                            for (merchant, category, amount, single use, deadline,
                                                            CRL), else declines; declines on its own after 1.5 s.
                                                            Watches .created/.updated for Stripe fallback approvals.
                                                            After --max-declines declines on the purchase details
                                                            (shop, category, amount, currency) the card is paused
                                                            for your review instead of failing in a loop.
                                                            Secret: KEYFLOWER_STRIPE_WEBHOOK_SECRET (whsec_…, a
                                                            comma-separated pair while rolling). Sandbox: stripe listen
                                                            --forward-to localhost:8787/stripe/issuing
  kf wallet card auth-log [--auth-state FILE] [--json]      the webhook's alerts and decisions; exits 2 on any alert
  kf wallet card review --expect AGENT_FPR|@alias --owner FPR|@alias [--auth-state FILE] [--review FILE]
                  [--reopen ID | --close ID] [--note TEXT] [--json]
                                                            paused cards: what checkout sent, what the intent says,
                                                            how to fix it. --reopen ID lets the agent try again;
                                                            --close ID stops it for good (sign a new intent with the
                                                            details checkout shows). ID: the intent id or its first
                                                            8+ characters. Exits 2 while a card waits for review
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

  if (sub === "categories") {
    const q = opts.search === true ? "" : String(opts.search ?? "");
    const hits = searchCategories(q);
    if (opts.json) { console.log(JSON.stringify({ source: STRIPE_CATEGORY_SOURCE, total: STRIPE_CATEGORIES.length, query: q, categories: hits }, null, 2)); return; }
    if (hits.length === 0) {
      console.log(`no category matches "${q}". Try a shorter word, or the 4-digit MCC; all ${STRIPE_CATEGORIES.length}: kf wallet card categories`);
      process.exit(1);
    }
    ok(q ? `${hits.length} of ${STRIPE_CATEGORIES.length} categories match "${q}"` : `${hits.length} merchant categories (${STRIPE_CATEGORY_SOURCE})`);
    const w = Math.max(...hits.map((c) => c.name.length));
    for (const c of hits) console.log(`  ${c.name.padEnd(w)}  ${c.mcc}  ${c.label}`);
    console.log('  put the names in your policy\'s "categories" list');
    return;
  }

  if (sub === "review") {
    const expect = resolveCliExpect(opts, "sign");
    if (!expect) die("pin the agent desk's identity with --expect FPR|@alias");
    if (!opts.owner) die("pin the owner with --owner FPR|@alias");
    const owner = resolveCliExpect({ ...opts, expect: opts.owner }, "sign").fingerprint;
    if (opts.reopen !== undefined && opts.close !== undefined) die("give --reopen ID or --close ID, not both");
    const ledgerPath = resolve(opts["auth-state"] || `${home}/card-auth.state.json`);
    const reviewPath = resolve(opts.review || `${home}/card-review.json`);
    const st = readJson(ledgerPath, "--auth-state", die);
    if (st?.kind !== CARD_AUTH_STATE_KIND) die(`${ledgerPath} is not a card webhook ledger`);
    const reviews = guard(() => readCardReviews(reviewPath, { owner, agent: expect.fingerprint }));
    const paused = Object.entries(st.intents ?? {}).filter(([, e]) => e.state === "needs_review" && e.review);
    const act = opts.reopen !== undefined ? "reopen" : opts.close !== undefined ? "close" : null;
    if (act) {
      const want = String(opts[act] === true ? "" : opts[act]).toLowerCase().replace(/[…. ]/g, "");
      if (!/^[0-9a-f]{8,128}$/.test(want)) die(`--${act} needs the intent id (or its first 8+ characters) from kf wallet card review`);
      const hits = paused.filter(([id]) => id.startsWith(want));
      if (hits.length === 0) {
        const known = Object.keys(st.intents ?? {}).find((id) => id.startsWith(want));
        die(known ? `intent ${want}… is not waiting for review (it is ${st.intents[known].state})` : `no intent starting ${want} in ${ledgerPath}`);
      }
      if (hits.length > 1) die(`${want} matches ${hits.length} paused intents; give more characters`);
      const [id, e] = hits[0];
      const note = opts.note === undefined ? null : String(opts.note);
      const d = guard(() => writeCardReviewDecision(reviewPath, { owner, agent: expect.fingerprint, intentId: id, decision: act, flaggedAt: e.review.flaggedAt, note }));
      if (opts.json) { console.log(JSON.stringify({ intentId: id, ...d }, null, 2)); return; }
      ok(act === "reopen"
        ? `reopened ${id.slice(0, 16)}…: the agent may try the same purchase again (the webhook picks this up at the next charge)`
        : `closed ${id.slice(0, 16)}…: every further charge on its card is declined. To buy it, the agent signs a new intent with the details checkout shows`);
      return;
    }
    const rows = paused.map(([id, e]) => {
      const d = reviews.decisions[id];
      const pending = d && d.flaggedAt === e.review.flaggedAt ? d.decision : null;
      const attempts = Object.entries(e.auths ?? {}).filter(([, a]) => !a.approved && a.hint).slice(-e.review.declines)
        .map(([auth, a]) => ({ authorization: auth, code: a.code, at: a.at, seen: a.seen ?? null, hint: a.hint }));
      return { intentId: id, flaggedAt: e.review.flaggedAt, declines: e.review.declines, decided: pending, attempts };
    });
    if (opts.json) console.log(JSON.stringify({ agent: st.agent, owner: st.owner, waiting: rows }, null, 2));
    else if (rows.length === 0) ok("no card is waiting for review");
    else {
      console.log(`${rows.length} card(s) paused after repeated declines:`);
      for (const r of rows) {
        console.log(`\n  intent ${r.intentId.slice(0, 16)}…  declined ${r.declines} times, paused ${new Date(r.flaggedAt * 1000).toISOString().replace(".000", "")}${r.decided ? `  (you chose ${r.decided}; applies at the next charge)` : ""}`);
        const groups = new Map();
        for (const a of r.attempts) groups.set(a.hint, { code: a.code, n: (groups.get(a.hint)?.n ?? 0) + 1 });
        for (const [hint, g] of groups) console.log(`    - ${g.n > 1 ? `${g.n}x ` : ""}${g.code}: ${hint}`);
        if (!r.decided) {
          console.log("    decide (same command, plus one of):");
          console.log(`      --reopen ${r.intentId.slice(0, 16)}   let the agent try the same purchase again`);
          console.log(`      --close ${r.intentId.slice(0, 16)}    stop it; the agent signs a new intent with the details checkout shows`);
        }
      }
    }
    if (rows.some((r) => !r.decided)) process.exit(2);
    return;
  }

  if (sub === "auth-log") {
    const path = resolve(opts["auth-state"] || `${home}/card-auth.state.json`);
    const st = readJson(path, "--auth-state", die);
    if (st?.kind !== CARD_AUTH_STATE_KIND) die(`${path} is not a card webhook ledger`);
    const intents = Object.entries(st.intents ?? {});
    const alerts = st.alerts ?? [];
    if (opts.json) console.log(JSON.stringify({ agent: st.agent, owner: st.owner, intents: Object.fromEntries(intents), alerts }, null, 2));
    else {
      ok(`card webhook ledger for agent ${st.agent}: ${intents.length} intent(s) seen, ${alerts.length} alert(s)`);
      for (const [id, e] of intents) {
        const ap = Object.values(e.auths ?? {}).filter((a) => a.approved);
        console.log(`    ${id.slice(0, 16)}…  ${String(e.state).padEnd(12)} ${ap.length ? `approved ${ap.map((a) => a.amount).join("+")}` : ""}${Object.values(e.auths ?? {}).some((a) => !a.approved) ? `  declined ${Object.values(e.auths).filter((a) => !a.approved).map((a) => a.code).join(", ")}` : ""}`);
      }
      for (const a of alerts) console.log(`  ALERT ${a.code} ${a.authorization ?? ""} ${a.message ?? ""}`);
    }
    if (alerts.length) process.exit(2);
    return;
  }

  if (sub === "webhook") {
    const expect = resolveCliExpect(opts, "sign");
    if (!expect) die("pin the agent desk's identity with --expect FPR|@alias");
    if (!opts.owner) die("pin the owner with --owner FPR|@alias");
    const owner = resolveCliExpect({ ...opts, expect: opts.owner }, "sign").fingerprint;
    const secrets = String(process.env.KEYFLOWER_STRIPE_WEBHOOK_SECRET ?? "").split(",").map((x) => x.trim()).filter(Boolean);
    if (!secrets.length) die("set KEYFLOWER_STRIPE_WEBHOOK_SECRET to the endpoint's signing secret (whsec_…; `stripe listen` prints one)");
    const { isRevoked } = cliRevocationChecker(opts);
    const maxDeclines = opts["max-declines"] === undefined ? DEFAULT_MAX_DECLINES : Number(opts["max-declines"]);
    if (!Number.isInteger(maxDeclines) || maxDeclines < 1 || maxDeclines > MAX_MAX_DECLINES) die(`--max-declines must be 1..${MAX_MAX_DECLINES}`);
    // The issuer's state file pins the agent and owner; the webhook refuses one that doesn't match.
    const az = guard(() => createCardAuthorizer({
        secrets,
        issuerStatePath: resolve(opts.state || `${home}/card-issuer.state.json`),
        statePath: resolve(opts["auth-state"] || `${home}/card-auth.state.json`),
        owner, agent: expect.fingerprint, isRevoked,
        log: (l) => console.error(l),
        onAlert: (a) => console.error(`ALERT ${a.code}: ${a.message ?? ""}`),
        reviewPath: resolve(opts.review || `${home}/card-review.json`),
        maxDeclines,
    }));
    const port = opts.port === undefined ? 8787 : Number(opts.port);
    if (!Number.isInteger(port) || port < 0 || port > 65535) die("--port must be 0..65535");
    const srv = await startCardAuthServer(az, { host: opts.host || "127.0.0.1", port, path: opts.path || "/stripe/issuing" }).catch((e) => die(`cannot listen: ${e.message}`));
    ok(`card webhook listening on ${srv.url} (agent ${az.agent}); test mode only, Ctrl-C to stop`);
    await new Promise((r) => { process.once("SIGINT", r); process.once("SIGTERM", r); });
    await srv.close();
    return;
  }

  if (!["issue", "status", "sweep"].includes(sub)) die(`unknown wallet card subcommand "${sub ?? ""}" (try: kf wallet card categories|policy|issue|status|sweep|webhook|auth-log|review)`);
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
