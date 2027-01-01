# Payment cards: status & limits

> **In development, test mode only.** Do not put a real card or real money
> behind the card path. It has had no external audit, no legal review and no
> PCI DSS scope review.

## Where it stands

- **C1 to C3 are built** on the card-rail branches and pass their suites
  (`npm run test:card` 183, `test:card-issuer` 129, `test:card-auth` 164)
  against a local Stripe simulator that applies Stripe's card and cardholder
  controls, real-time requests, timeouts and fallbacks.
- **The Stripe sandbox is blocked.** Cardholder creation works in a real
  Stripe sandbox; card creation stops because the sandbox's v2 financial
  account stays `pending`, and only Stripe can open it. A support ticket is
  open. Until then nothing has run against Stripe's own servers end to end.
- **C4 to C7 are on hold** until Stripe answers, including the question of
  which card program fits (below).

## Honest limits

- **Softer enforcement than the on-chain wallet.** The limit rests on
  Stripe's card controls and KEYflower's webhook, not on a contract. If the
  webhook doesn't answer within 2 seconds, Stripe's timeout setting (or
  Autopilot) decides without it. The monitor detects that
  (`APPROVED_BY_FALLBACK`, `WEBHOOK_FALLBACK`), it can't prevent it. Set the
  timeout to decline.
- **The card networks are classical.** Post-quantum protection covers the
  agent, desk and owner channel and the signed intents, not the card rails
  or Stripe's API.
- **Settlement differs from the authorization.** Cards settle 1 to 2 days
  later; tips and fees can be captured above the authorized amount, and a
  force post can land after a single-use card was canceled. Reconciliation
  (C5) catches these after the fact; it is not built yet.
- **Stripe's spend aggregation lags** (up to about 30 seconds), so the desk
  and issuer keep their own window totals and never rely on Stripe's.
- **A declined attempt does not use up an intent, but repeats pause it.**
  Only an approval uses the single use. After 3 declines on the purchase
  details the card waits for the owner's review (`kf wallet card review`)
  rather than failing in a loop; the owner reopens or closes it.
- **The category list is a pinned copy.** Stripe's 292 merchant categories
  were copied on 2026-12-31. If Stripe adds one, it is refused locally until
  the copy is updated; a name Stripe drops would still pass locally and fail
  at Stripe.
- **The agent tool and the checkout helper are not built.** Today a card
  intent is signed with the library; until C4, nothing stops an operator from
  handling the card number by hand.
- **Your own business, not other people's money.** Stripe Issuing is a
  business program: every card hangs off a verified business.

## Card program eligibility

Stripe's Standard Issuing program (no sales conversation) allows two use
cases: **reseller** (buying to resell) and **on-demand services and
fulfillment** (buying because a service for one of your customers requires
it). An agent buying SaaS or cloud credits for the business's own use reads
as "buying to consume", which may need the **Custom** program through Stripe
sales. Standard limits: 25 cards a week, $5,000 a week, $500 per card per
day, single-use cards only, which fits the one-card-per-intent design. The
full discussion is in the [comparison](payments.md).
