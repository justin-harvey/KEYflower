# Payment cards with a Stripe sandbox

> **Blocked, test mode only.** A new Stripe sandbox keeps its Issuing
> financial account `pending`, and only Stripe can open it; until it does,
> cardholders work but cards can't be created. Follow
> [the simulator guide](setup:card-rail-try) today. The issuer refuses live
> keys (`sk_live_`, `rk_live_`); never point this at a live account.

**What this turns on:** single-use Stripe Issuing virtual cards for the
requests your card policy allows, and a webhook Stripe asks before every
charge. Over-limit requests get no card until you sign an approval.

## Before you start

- [Try payment cards on your machine](setup:card-rail-try) working.
- A Stripe **sandbox** (never live) with Issuing turned on, its financial
  account **Open**, and the real-time authorization timeout set to
  **decline**, so a webhook outage fails closed.
- The Stripe CLI, logged in to that sandbox (for `stripe listen`).
- Keys in environment variables only, never as flags and never printed: a
  restricted test key with Issuing cards and cardholders write access in
  `KEYFLOWER_STRIPE_KEY`, and the webhook's signing secret in
  `KEYFLOWER_STRIPE_WEBHOOK_SECRET`.

## 1. A card policy

Write `card-policy.json` with the [Card policy builder](setup:card-policy),
which picks the categories from Stripe's own list (or find them with
`kf wallet card categories --search WORD`), then:

```bash
kf wallet card policy card-policy.json      # validates it; prints the policy hash
```

Every command below pins that hash with `--policy-hash`.

## 2. A signed card intent

Until C4 adds the agent tool, sign the intent with the library
(`signCardSpend` from `keyflower/agent/card`, the way
[the walkthrough](repo:scripts/card-rail-try.mjs) does), signed by the agent
desk's flower and naming your owner fingerprint.

## 3. Issue the card

```bash
kf wallet card issue intent.json --policy card-policy.json --policy-hash "<hash>" \
  --expect "<desk fingerprint>" --owner "<your fingerprint>" \
  --cardholder cardholder.json --financial-account "<fa_test_...>"
kf wallet card status --policy card-policy.json --policy-hash "<hash>" --expect "<desk fingerprint>"
```

`--cardholder` is needed for the agent's first card only (name, billing
address, and the individual's terms acceptance). An over-limit intent also
needs `--approval` with your signed APPROVE.

## 4. Run the webhook and forward Stripe's events

```bash
stripe listen --forward-to localhost:8787/stripe/issuing \
  --events issuing_authorization.request,issuing_authorization.created,issuing_authorization.updated
# copy the whsec_... it prints into KEYFLOWER_STRIPE_WEBHOOK_SECRET, then:
kf wallet card webhook --expect "<desk fingerprint>" --owner "<your fingerprint>"
```

Create a test authorization on the card from the Dashboard or Stripe's test
helper (`POST /v1/test_helpers/issuing/authorizations`): a matching charge is
approved, a wrong merchant or a bigger amount is declined. Three such
declines on one card pause it for your review instead of looping.

## 5. Check it, and reset the window

```bash
kf wallet card auth-log                     # decisions and alerts; exits 2 on any alert
kf wallet card review --expect "<desk fingerprint>" --owner "<your fingerprint>"   # paused cards; exits 2 while one waits
kf wallet card sweep --policy card-policy.json --policy-hash "<hash>" --expect "<desk fingerprint>"
```

Run `sweep` after each window starts (from cron): it resets the cardholder
limit an approved over-window card raised.

## Learn how it works

- [Payment cards (Stripe): how it works](wiki:card-rail).
- [Payment cards: status & limits](wiki:card-rail-limits), including the card
  program eligibility question.
