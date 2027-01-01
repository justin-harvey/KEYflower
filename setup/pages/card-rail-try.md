# Try payment cards on your machine

> **Simulator only, no money.** This runs the real `kf wallet card` commands
> against a local copy of Stripe's Issuing API (the same simulator the card
> tests use). No Stripe account, no real cards, nothing leaves your machine.

## Before you start

- A clone of the repository with Node 24 or later. The simulator lives in the
  repo's tests, so it is not in the npm package.

```bash
git clone https://github.com/justin-harvey/KEYflower.git && cd KEYflower
node --version                 # v24 or later
```

## 1. Run the walkthrough

```bash
npm run card:try
```

It makes two throwaway identities (an agent desk and you, the owner) in a
scratch folder, then walks through six steps and prints a tick or a cross
for each:

1. **A card policy:** up to $50.00 a purchase, $200.00 a day, Acme Cloud
   only, checked with `kf wallet card policy`.
2. **One intent, one card:** a signed request for $19.99 at Acme Cloud;
   `kf wallet card issue` verifies it and makes one single-use card, printing
   only its id and last 4. A request for a shop not on the list gets no card:
   it needs your signed approval first. A third card is made for step 5.
3. **The real-time check:** `kf wallet card webhook` starts on loopback.
4. **Charges:** the matching $19.99 is approved; the same charge again is
   declined (single use); $15.00 at another shop is declined by the webhook;
   $25.00 on a $15.00 card is declined.
5. **Repeated declines pause the card:** three charges from "ACME CLOUD
   SVCS" on an Acme Cloud card are declined, and then the card waits for you
   instead of failing in a loop. `kf wallet card review` shows what checkout
   sent, what the intent says and how to fix it; `--reopen` lets the right
   charge through.
6. **What you can check:** `kf wallet card status` and
   `kf wallet card auth-log`, which exits 2 here because the pause in step 5
   stays on record as an alert.

To keep the files it wrote (policy, intents, issuer and webhook state), give
it a folder:

```bash
npm run card:try -- --dir ./card-try
```

## 2. Check it worked

The last line reads "Every step went as expected" and the command exits 0.
`npm run test:card-try` runs the same walkthrough quietly as a test.

## What it does not show yet

The agent asking from its own tools and your approvals over the tunnel are
card-rail milestone C4, not built yet, so the walkthrough signs the intents
itself with the library (`signCardSpend` from `keyflower/agent/card`); see
[the script](repo:scripts/card-rail-try.mjs).

## Next: write your own policy

The [Card policy builder](setup:card-policy) writes the policy file from a
form, with the kinds of shop picked from the card company's list. Check the
result with `kf wallet card policy card-policy.json`.

## Learn how it works

- [Payment cards (Stripe): how it works](wiki:card-rail): the flow, the
  issuer's checks and the webhook's decision.
- [Payment cards: status & limits](wiki:card-rail-limits).
