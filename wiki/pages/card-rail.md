# Payment cards (Stripe): how it works

**Payment cards** is the second agentic payment path. An approved spend gets
a **single-use Stripe Issuing virtual card** capped to that one spend, and a
**real-time authorization webhook** that KEYflower runs approves or declines
every charge against the signed intent. It uses the same tunnel, desk, policy
style, verdicts and owner approvals as the [on-chain wallet](agent-wallet.md);
what changes is where the money is and who enforces the limit.

> **In development, test mode only.** C1 to C3 are built and tested against a
> local Stripe simulator. The Stripe sandbox is blocked until Stripe opens its
> financial account, and C4 to C7 wait on that. The issuer refuses live keys.
> See [Payment cards: status & limits](card-rail-limits.md).

## The flow, from request to charge

1. **The agent asks.** A card intent (`keyflower/agent-card-spend/v1`,
   ML-DSA-87, domain `keyflower/v2/agent-card-spend`) names the owner, the
   agent, the amount in cents, USD, the merchant name, its Stripe category,
   an optional pinned merchant network id, a task id, a nonce, a deadline,
   `uses: 1` and a mandatory reason. Its id is a SHA-384 digest (no keccak,
   so the card path also runs under a FIPS-only provider).
2. **The policy decides** (`evaluateCardSpend`): `allow`, `needs-approval`
   or `refuse`.
3. **The issuer verifies, then makes one card.** All checks run before any
   Stripe call, in this order: bundle kind, ML-DSA-87 signature by the
   pinned agent, revocation list, expiry, intent id, pinned policy hash,
   nonce, verdict (kill switches included). `needs-approval` also needs the
   owner's signed APPROVE for this intent id (domain
   `keyflower/v2/agent-card-approval`); a DENY is final. Then: one
   cardholder per agent (created once), its limit for this window, and the
   card with `Idempotency-Key` = intent id, so a retry can never make two.
4. **The shop charges the card.** Stripe applies the card's own controls
   first, then sends `issuing_authorization.request` to the webhook and
   waits up to 2 seconds.
5. **The webhook answers.** Exact match or decline (below), within a 1.5 s
   internal deadline.
6. **Alerts.** The webhook also watches `issuing_authorization.created` and
   `.updated` for decisions Stripe made without it.

Only the card id and last 4 are ever printed. The issuer never asks Stripe
for the number or CVC, and every log line and error is scrubbed of keys,
Luhn-valid numbers and CVCs. A Luhn-valid number inside a merchant name,
task id or reason is refused at sign and at verify.

## The policy

| Field | Meaning |
|---|---|
| `perTx` | Cap per purchase, in cents |
| `perWindow`, `window` | Budget per window: `daily`, `weekly` (from Sunday 00:00 UTC), `monthly` (UTC calendar month), or a fixed number of seconds |
| `categories` | Allowed merchant categories: only names on Stripe's own list of 292 (pinned in `agent/card-categories.mjs`). Any other name is refused when the policy is checked, with the closest real names suggested; `kf wallet card categories --search WORD` searches the list by word, name or MCC, and the [Card policy builder](../../site/setup/card-policy.html) picks from it |
| `merchants` | Approved merchants by name, optionally pinned to a network id |
| `expiresAt` | When the policy stops working |
| `ownerCap` (optional) | One cap that all of an owner's agents share |

`kf wallet card policy` validates a policy and prints its hash; the issuer and
every command pin that hash with `--policy-hash`.

| Verdict | Codes |
|---|---|
| Approvable (`needs-approval`) | `PAYEE_NOT_ALLOWED`, `OVER_PER_TX`, `OVER_WINDOW`, `OVER_ACCOUNT_WINDOW` |
| Always refused | `CATEGORY_NOT_ALLOWED` (even next to approvable codes: to allow a new category, change the policy), `CURRENCY_NOT_ALLOWED`, `USES_NOT_SINGLE`, `LIVE_MODE_REFUSED`, `OVER_STRIPE_LIMIT` (over $10,000), `REASON_REQUIRED`, `NONCE_MISMATCH`, owner or agent mismatch, session and deadline codes, and the kill switches `SESSION_SUSPENDED`, `PQ_REVOKED`, `ACCOUNT_PAUSED` |

## Let Stripe enforce what it can

KEYflower maps the policy onto Stripe's own controls as a backstop, and the
webhook decides only what Stripe can't express.

- **Card:** virtual, USD, `cancel_after.payment_count = 1`,
  `per_authorization` and `all_time` = the intent amount,
  `allowed_categories` = the intent's one category.
- **Cardholder** (one per agent, so suspending one agent never touches
  another): the policy's categories, plus the window cap as an interval
  limit when the window is a Stripe interval. A fixed window that isn't one
  gets no cardholder interval, and the desk is the only window cap.
- **Over-window approvals:** when the owner approves an `OVER_WINDOW` card,
  the issuer first raises the cardholder limit by exactly the approved
  overage, then creates the card, and resets the limit when the next window
  starts (`kf wallet card sweep`, for cron). Without the raise, Stripe would
  decline the card the owner approved.
- A property test over 600 random policies shows the Stripe controls are
  never looser than the policy.

## The real-time check

`kf wallet card webhook` is a `node:http` server on loopback. For each
`issuing_authorization.request`:

1. **Signature.** `Stripe-Signature` is checked (HMAC-SHA256 over
   `t.payload`, constant-time, 300 s tolerance, a two-secret roll accepted).
   A bad, stale or missing signature gets 400 and never reaches the ledger.
2. **Decision** (`decideCardAuthorization`, pure, never throws): test mode,
   a positive amount, USD, `kf_intent_id` names a card this issuer made, the
   same card, agent and owner, kill switches and revocation list, card not
   canceled, deadline, merchant (pinned network id, else the normalized
   name), category, single use, amount no more than the intent. Stripe's own
   `approved` field is never trusted.
3. **Reply.** Exactly `{"approved":true}` or
   `{"approved":false,"metadata":{"kf_reason":CODE}}`, with `Stripe-Version`.
   Never a partial amount.

**Increments** (Stripe re-asking on the same authorization) are approved
only while the running total stays within the intent. **Single use holds
under concurrency:** the check and the record are one step, so two
authorizations at once on one intent approve exactly one.

**Fail closed.** Any error declines. If the kill-switch or revocation hooks
are slower than 1.5 s, the webhook declines on its own (`DEADLINE`), inside
Stripe's 2 seconds. Measured p99: 0.82 ms over 400 signed deliveries.

**Monitor alerts** (`kf wallet card auth-log` exits 2 on any):

| Alert | Meaning |
|---|---|
| `APPROVED_BY_FALLBACK` | Stripe approved without the webhook (timeout or error, then Autopilot) |
| `WEBHOOK_FALLBACK` | Stripe decided without the webhook and declined |
| `APPROVED_WITHOUT_WEBHOOK` | An approved authorization this webhook never approved |
| `AUTH_WITHOUT_INTENT` | A charge on a card with no issuer intent |
| `DECLINES_NEED_REVIEW` | A card was paused after repeated declines; see `kf wallet card review` |

Set Stripe's timeout setting to **decline**, so a webhook outage fails closed.

**Repeated declines pause the card for review.** A charge that keeps failing
on a detail (the shop name, category, amount or currency checkout sends) is
not left to loop. After 3 such declines (`--max-declines N`, 1 to 20) the
intent becomes `needs_review`: every further charge is declined
`NEEDS_REVIEW`, and a `DECLINES_NEED_REVIEW` alert names it. Each counted
decline keeps what checkout sent (never card data) and a one-sentence fix.
`kf wallet card review` shows them; `--reopen ID` lets the same purchase try
again, `--close ID` stops it for good (`REVIEW_CLOSED`; the fix is a new
intent with the details checkout shows). Declines that are not about the
purchase (the webhook's own deadline or an error, the kill switches, a
canceled card) never count. The owner's decisions sit in their own file,
`card-review.json`, which only the CLI writes and the webhook reads, and
each one answers only the pause it was made for.

## Built, and still ahead

| Piece | Status |
|---|---|
| Card intents, policy, verdicts, Stripe-control mapping, Stripe's category list pinned (C1) | Built, 183 checks |
| Stripe client, issuer, `kf wallet card policy / issue / status / sweep` (C2) | Built, 129 checks, simulator-tested; sandbox creates cardholders, cards wait on the financial account |
| Real-time webhook, review after repeated declines, `kf wallet card webhook / auth-log / review` (C3) | Built, 164 checks; 24 of 24 webhook mutants killed, and 9 of 9 for the review and category rules |
| `kf wallet card categories`, the [Card policy builder](../../site/setup/card-policy.html) | Built |
| `wallet_card_pay` MCP tool, owner approvals over the tunnel, desk-side checkout helper so the model never sees card numbers (C4) | In development, on hold until Stripe answers |
| Reconciliation, dispute drafts, kill switches that deactivate cards, one audit log across both paths (C5) | Planned |
| Sandbox pilot and runbook (C6), hardening and threat model (C7) | Planned |

Today the card intent is signed with the library (`signCardSpend` from
`keyflower/agent/card`); C4 moves that into the desk behind an MCP tool.
The full milestone list is on the [roadmap](card-rail-roadmap.md).

## The card handoff (C4 design)

The model must never see a card number. Encrypting it through the tunnel
isn't enough: whoever decrypts it holds the number, and if that is the agent
it lands in the model's context. So a **desk-side checkout helper**, on the
same host as the issuer, gets the number in memory, fills the merchant's
payment form and wipes it. The agent calls `wallet_card_checkout` and gets back
only a result and the last 4. The number never crosses the tunnel at all.
