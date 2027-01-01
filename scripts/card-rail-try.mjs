#!/usr/bin/env node
// card-rail-try.mjs: try the card rail on your own machine, with no Stripe
// account. `npm run card:try`
//
// It starts the local Stripe simulator (test/card-stripe-mock.mjs, the same one
// the card-rail tests use), then runs the REAL `kf wallet card` commands
// against it, one step at a time, and prints what each step did:
//
//   1. two throwaway identities (an agent desk and you, the owner) and a card
//      policy, checked by `kf wallet card policy`
//   2. a signed card intent for one purchase ($19.99 at Acme Cloud), which
//      `kf wallet card issue` verifies before it makes a single-use card; an
//      intent for a shop not on the policy's list gets no card (it needs the
//      owner's signed approval first)
//   3. `kf wallet card webhook`, the real-time check, listening on loopback
//   4. a matching charge (approved), a second charge on the same card
//      (declined: single use) and a charge at another shop on a second card
//      (declined: wrong merchant)
//   5. a third card whose charges keep naming the shop differently: after 3
//      declines it is paused for your review (`kf wallet card review`) instead
//      of failing in a loop; you reopen it and the right charge goes through
//   6. `kf wallet card status` and `kf wallet card auth-log`
//
// The agent tool that writes the intent for you (wallet_card_pay) is card-rail
// milestone C4, not built yet, so step 2 signs the intent here with the
// library, the way the desk will. Everything runs in a scratch folder (or
// --dir DIR) with test keys only; nothing leaves the machine. Exit 0 only if
// every outcome matched. Options: --dir DIR (keep the files), --quiet.
// `npm run test:card-try` runs it quietly as a gate, so the setup guide that
// tells people to run it can't drift from the code.

import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { plant, identityFingerprint } from "../keyflower.mjs";
import { CARD_POLICY_KIND, cardPolicyHash, signCardSpend } from "../agent/card.mjs";
import { STRIPE_API_VERSION } from "../agent/card-stripe.mjs";
import { makeCardIssueBundle } from "../agent/card-issuer.mjs";
import { startMockStripe } from "../test/card-stripe-mock.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const QUIET = args.includes("--quiet");
const keep = opt("--dir");
const DIR = keep ? resolve(keep) : mkdtempSync(join(tmpdir(), "kf-card-try-"));
if (keep) mkdirSync(DIR, { recursive: true });

// Test-mode placeholders: the simulator accepts any sk_test_ key and signs its
// events with this secret. Neither is a real credential.
const KEY = "sk_test_LocalSimulatorOnly0000000000000000000000000000";
const SECRET = "whsec_LocalSimulatorOnly0000000000";

const say = (s = "") => { if (!QUIET) console.log(s); };
let failures = 0;
const expect = (cond, what) => {
  say(`   ${cond ? "✓" : "✗"} ${what}`);
  if (!cond) failures++;
};

const kf = (argv, env = {}) => new Promise((res) => {
  const p = spawn(process.execPath, [join(ROOT, "cli.mjs"), ...argv], {
    env: { ...process.env, KEYFLOWER_HOME: join(DIR, "home"), KEYFLOWER_STRIPE_KEY: KEY, ...env },
  });
  let out = "", err = "";
  p.stdout.on("data", (d) => { out += d; });
  p.stderr.on("data", (d) => { err += d; });
  p.on("close", (code) => res({ code, out, err }));
});
const json = (s) => { try { return JSON.parse(s); } catch { return null; } };

const now = Date.now();
const nowS = Math.floor(now / 1000);
const agent = plant({ label: "try-agent" });
const owner = plant({ label: "try-owner" });
const A = identityFingerprint(agent);
const O = identityFingerprint(owner);

const policy = {
  kind: CARD_POLICY_KIND, owner: O, agent: A, expiresAt: nowS + 7 * 86_400,
  perTx: 5000, perWindow: 20000, window: "daily",
  categories: ["computer_software_stores"],
  merchants: [{ name: "Acme Cloud" }],
};
const PH = cardPolicyHash(policy);
const files = {
  policy: join(DIR, "card-policy.json"),
  cardholder: join(DIR, "cardholder.json"),
  state: join(DIR, "card-issuer.state.json"),
  authState: join(DIR, "card-auth.state.json"),
  review: join(DIR, "card-review.json"),
};
writeFileSync(files.policy, JSON.stringify(policy, null, 2));
writeFileSync(files.cardholder, JSON.stringify({
  name: "KEYflower Try Agent",
  billing: { address: { line1: "1 Main St", city: "Portland", state: "ME", postal_code: "04101", country: "US" } },
  individual: { first_name: "Try", last_name: "Agent", card_issuing: { user_terms_acceptance: { date: nowS, ip: "127.0.0.1" } } },
}, null, 2));

let nonce = 0;
const intentFile = (name, merchantName, amount) => {
  const fields = {
    owner: O, agent: A, amount, merchant: { name: merchantName, category: "computer_software_stores" },
    taskId: `try-${name}`, nonce: nonce++, deadline: nowS + 600,
  };
  const { doc } = signCardSpend(agent, fields, { reason: `try the card rail: ${name}`, now });
  const f = join(DIR, `intent-${name}.json`);
  writeFileSync(f, JSON.stringify(makeCardIssueBundle({ doc, policyHash: PH }), null, 2));
  return f;
};

const mock = await startMockStripe({ apiVersion: STRIPE_API_VERSION });
const common = ["--policy", files.policy, "--policy-hash", PH, "--expect", A, "--owner", O, "--state", files.state, "--stripe-base", mock.url];
let hook = null;

try {
  say(`Card rail, local try-out (simulator at ${mock.url}, files in ${DIR})`);
  say("Test mode only: no Stripe account, no real cards, no money.\n");

  say("1. Identities and a card policy");
  say(`   agent desk ${A.slice(0, 16)}…, owner ${O.slice(0, 16)}…`);
  let r = await kf(["wallet", "card", "policy", files.policy, "--json"]);
  const pol = json(r.out);
  expect(r.code === 0 && pol, "kf wallet card policy accepts it (up to $50.00 a purchase, $200.00 a day, Acme Cloud only)");

  say("\n2. A signed intent for one purchase becomes one single-use card");
  r = await kf(["wallet", "card", "issue", intentFile("acme", "Acme Cloud", 1999), ...common, "--cardholder", files.cardholder, "--json"]);
  const card1 = json(r.out)?.card;
  expect(r.code === 0 && card1?.cardId?.startsWith("ic_"), `kf wallet card issue made card ${card1?.cardId ?? "?"} ending ${card1?.last4 ?? "?"}, capped at $19.99${r.code ? ` (${r.err.trim()})` : ""}`);
  expect(!r.out.includes(KEY) && !/\b\d{16}\b/.test(r.out), "only the card's id and last 4 were printed, never the number or the key");
  r = await kf(["wallet", "card", "issue", intentFile("other", "Other Shop", 1500), ...common, "--json"]);
  expect(r.code !== 0 && /NEEDS_APPROVAL/.test(r.err) && /PAYEE_NOT_ALLOWED/.test(r.err), "an intent for a shop not on your list waits for your approval: no card exists until you sign yes");
  r = await kf(["wallet", "card", "issue", intentFile("acme-2", "Acme Cloud", 1500), ...common, "--json"]);
  const card2 = json(r.out)?.card;
  expect(r.code === 0 && card2?.cardId, `a second intent made a second card ${card2?.cardId ?? "?"}, capped at $15.00`);
  r = await kf(["wallet", "card", "issue", intentFile("acme-3", "Acme Cloud", 1200), ...common, "--json"]);
  const card3 = json(r.out)?.card;
  expect(r.code === 0 && card3?.cardId, `a third intent made card ${card3?.cardId ?? "?"}, capped at $12.00 (used in step 5)`);

  say("\n3. The real-time check (kf wallet card webhook) starts");
  hook = spawn(process.execPath, [join(ROOT, "cli.mjs"), "wallet", "card", "webhook", "--expect", A, "--owner", O,
    "--state", files.state, "--auth-state", files.authState, "--review", files.review, "--port", "0"], {
    env: { ...process.env, KEYFLOWER_HOME: join(DIR, "home"), KEYFLOWER_STRIPE_WEBHOOK_SECRET: SECRET },
  });
  let hookLog = "";
  const url = await new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error(`the webhook did not start: ${hookLog.trim()}`)), 10_000);
    const onData = (d) => {
      hookLog += d;
      const m = hookLog.match(/listening on (http:\/\/[^\s]+)/);
      if (m) { clearTimeout(t); res(m[1]); }
    };
    hook.stdout.on("data", onData);
    hook.stderr.on("data", onData);
    hook.on("exit", (c) => { clearTimeout(t); rej(new Error(`the webhook exited (${c}): ${hookLog.trim()}`)); });
  });
  expect(/^http:\/\/127\.0\.0\.1:\d+\//.test(url), `listening on ${url} (loopback only)`);
  mock.setWebhook({ url, secret: SECRET, fallback: "decline" });

  say("\n4. Charges, as the card network would send them");
  const charge = (card, amount, merchant) => mock.createAuthorization({ card: card.cardId, amount, merchant_data: { name: merchant } });
  const reason = (a) => a.request_history.at(-1)?.reason;
  let a = await charge(card1, 1999, "ACME CLOUD");
  expect(a.approved && reason(a) === "webhook_approved", "$19.99 at Acme Cloud on card 1: approved by the webhook (it matches the signed intent)");
  a = await charge(card1, 1999, "ACME CLOUD");
  expect(!a.approved, `the same charge again on card 1: declined (${reason(a)}; the card was single use)`);
  a = await charge(card2, 1500, "OTHER SHOP");
  expect(!a.approved && reason(a) === "webhook_declined", "$15.00 at Other Shop on card 2: declined by the webhook (wrong merchant for its intent)");
  a = await charge(card2, 2500, "ACME CLOUD");
  expect(!a.approved, `$25.00 at Acme Cloud on card 2: declined (${reason(a)}; above the $15.00 the intent allows)`);

  say("\n5. Repeated declines pause the card for your review (no loop)");
  const kfReason = (a) => mock.deliveries.find((x) => x.event.type === "issuing_authorization.request" && x.event.data.object.id === a.id)?.json?.metadata?.kf_reason;
  for (let i = 1; i <= 3; i++) {
    a = await charge(card3, 1200, "ACME CLOUD SVCS");
    expect(!a.approved && kfReason(a) === "MERCHANT_MISMATCH", `attempt ${i}: $12.00 from "ACME CLOUD SVCS" on card 3: declined (the intent says Acme Cloud)`);
  }
  a = await charge(card3, 1200, "ACME CLOUD");
  expect(!a.approved && kfReason(a) === "NEEDS_REVIEW", "after 3 declines, even the right charge waits (NEEDS_REVIEW): the card is paused, not stuck retrying");
  const reviewArgs = ["wallet", "card", "review", "--expect", A, "--owner", O, "--auth-state", files.authState, "--review", files.review];
  r = await kf(reviewArgs);
  say(r.out.trimEnd().split("\n").map((l) => `     | ${l}`).join("\n"));
  expect(r.code === 2 && /Checkout named the shop "ACME CLOUD SVCS", the intent says "Acme Cloud"/.test(r.out) && /--reopen/.test(r.out),
    "kf wallet card review shows what checkout sent, what the intent says, and the two choices (exit 2: one card waits)");
  r = await kf([...reviewArgs, "--reopen", card3.intentId.slice(0, 16), "--note", "the shop fixed its checkout name"]);
  expect(r.code === 0 && /reopened/.test(r.out), "you reopen it (kf wallet card review --reopen ID)");
  a = await charge(card3, 1200, "ACME CLOUD");
  expect(a.approved, "the right charge on card 3 now goes through");

  say("\n6. What you can check afterwards");
  r = await kf(["wallet", "card", "status", ...common, "--json"]);
  const st = json(r.out);
  expect(r.code === 0 && st?.cards?.length === 3, `kf wallet card status: ${st?.cards?.length ?? "?"} cards, $${((Number(st?.budget?.spent ?? 0)) / 100).toFixed(2)} of today's budget committed`);
  r = await kf(["wallet", "card", "auth-log", "--auth-state", files.authState, "--json"]);
  const log = json(r.out);
  const intents = Object.values(log?.intents ?? {});
  const alerts = (log?.alerts ?? []).map((x) => x.code);
  expect(r.code === 2 && intents.length === 3 && alerts.join(",") === "DECLINES_NEED_REVIEW",
    `kf wallet card auth-log: ${intents.length} intents seen (${intents.map((i) => i.state).join(", ")}), one alert kept on record: ${alerts.join(", ") || "none"} (exit ${r.code})`);
} catch (e) {
  failures++;
  console.error(`✗ ${e.message}`);
} finally {
  if (hook && hook.exitCode === null) { hook.kill("SIGTERM"); await new Promise((r) => hook.once("exit", r)); }
  await mock.close?.();
  if (!keep) rmSync(DIR, { recursive: true, force: true });
}

say(failures ? `\n${failures} step(s) did not go as expected.` : "\nEvery step went as expected. Next: the Stripe sandbox guide in the setup portal (Payments, card path).");
process.exit(failures ? 1 : 0);
