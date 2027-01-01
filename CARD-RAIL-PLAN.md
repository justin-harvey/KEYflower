# KEYflower Card Rail: the Wallet desk on Stripe Issuing (milestone plan)

_Docs (2026-12-31): the card path is documented on the Payments tab: plain page `site/agent-cards.html`, wiki `card-rail` / `card-rail-limits` / `card-rail-roadmap` (comparison on `payments`), setup `card-rail-try` (simulator, `npm run card:try`) and `card-rail` (sandbox, blocked)._

_Status (2026-12-31): C0 decisions answered by Justin. **C1 built** (branch `card-rail/c1`, see "C1 results" below); **C2 built** (branch `card-rail/c2`, see "C2 results"); **C3 built** (branch `card-rail/c3`, see "C3 results"); C0's last sandbox check is blocked on Stripe (financial account). Written for handoff to a developer. Sandbox / test mode only. It extends the shipped Agent Wallet (`AGENT-WALLET-PLAN.md`, M0–M7) and is the "fiat payment rails" adapter that plan lists as a v1 non-goal ("a later adapter could call a payments API from the desk, same intent pattern")._

## The idea in one line

**One leash, two rails.** The same desk, policy, PQ-signed intents and owner approvals that govern the agent's on-chain spending now also govern **Stripe Issuing cards**. An approved spend gets a **single-use virtual card** capped to that spend, and a **real-time authorization webhook** that KEYflower owns approves or declines every charge against the signed intent.

Why it fits: Stripe's "Issuing for agents" gives you cards, spend controls and a real-time authorization webhook, and says **"You own the authorization integration."** KEYflower already makes exactly that decision for the Fuji rail.

## How this differs from the Fuji Agent Wallet

_Short version with use cases and the card-program eligibility question: [`PAYMENT-RAILS.md`](PAYMENT-RAILS.md)._

Same front half, different back half. The agent, tunnel, desk, policy, verdicts and owner approvals are shared; what changes is where the money is and who enforces the limit.

| | Fuji Agent Wallet (shipped, M0–M7) | Card Rail (this plan) |
|---|---|---|
| Money | AVAX + a test stablecoin in the owner's own ERC-4337 / ERC-7579 smart account | Dollars in a Stripe Issuing balance (test funds in the sandbox) |
| Who can pay | Anyone on-chain: other contracts, wallets, anything that takes tokens | Any merchant that accepts Visa / Mastercard |
| Limit enforced by | A smart contract (`KeyflowerSpendModule`); nobody can override it, not even KEYflower's own servers | Stripe's card controls + KEYflower's authorization webhook; Stripe can fall back to its timeout / Autopilot setting |
| When the decision happens | Before the transaction, in validation (no time pressure) | At the moment of purchase, within **2 seconds** |
| Over-limit approval | Proposal written on-chain; owner approves later and anyone executes it | No card exists until the owner approves (a person can't fit inside 2 s) |
| What the agent spends with | Nothing it holds; the relayer submits for it | A single-use card number, valid for one purchase |
| Settlement | Final in seconds; the amount is exact | Settles 1–2 days later; the amount can differ (tips, over-capture, force posts) |
| After the fact | Audit: every on-chain spend must match a PQ document | Audit **plus** reconciliation and dispute drafts when the charge differs |
| Reversibility | None: a transfer is final | Card disputes exist (110-day window) |
| Trust root | The chain + the owner's account key | Stripe + the card networks + KEYflower's webhook |
| Post-quantum coverage | Channel + intents + an on-chain attestation link | Channel + intents only; the card rails are classical |
| Status | Shipped; piloted on Fuji testnet; unaudited | Proposal; sandbox only |

In short, the Fuji wallet is **stronger enforcement but narrower reach** (only on-chain payees), and the card rail is **far wider reach but weaker enforcement** (a webhook and a company, not a contract). Holding both behind one policy and one audit log is the point.

## How Stripe's side works (facts the design depends on, checked 2026-12-30)

| Stripe fact | Consequence for this plan |
|---|---|
| "Issuing for agents" requires a **preview access request**. Cards are created with the standard Issuing APIs. | Build against a **sandbox** with standard Issuing. Request preview access in parallel. |
| Real-time auth: Stripe sends `issuing_authorization.request`; you reply `200` + `Stripe-Version` header + JSON `{ "approved": true \| false }`. | Webhook = KEYflower's decision point. |
| **No reply within 2 seconds** → Stripe uses the Dashboard **timeout setting** (or Autopilot, if configured). | Set timeout to **decline** (fail closed). No human can be in this loop, so owner approval happens **before** a card exists. |
| `webhook_error` / `webhook_timeout` in `request_history.reason` means Stripe isn't getting your answers. Autopilot can **approve** during errors. | Monitor `issuing_authorization.created` / `.updated` and alert on these reasons. Never trust `approved` alone. |
| Single-use card: `lifecycle_controls[cancel_after][payment_count]=1`. Approved auths > $1, captured ≤ $1 auths, and force posts count. A **force post can still land after cancellation** (network rules). | Single-use is the default. Reconciliation must catch a second payment on a canceled card. |
| `spending_controls`: `allowed_categories`, `blocked_categories`, `spending_limits` (`per_authorization`, daily, weekly, monthly, yearly, all-time), merchant countries, card presence. Intervals start at **midnight UTC; weeks start Sunday**. Controls run **before** the webhook. | Map policy to Stripe controls as a **backstop**. The desk + webhook stay primary. |
| Defaults: **$500/day per new card if no `spending_limits`**; an unconfigurable **$10,000 per authorization** cap. | Always set limits explicitly. |
| Spend aggregation is **best effort, up to ~30 s delay**. Tips and fees can be **posted later and exceed limits** (over-capture). | Never rely on Stripe's aggregation for window caps. Reconcile at settlement. |
| Merchant-ID spending controls are **private preview**. | Enforce the payee (merchant) allowlist in the webhook (`merchant_data.network_id` / name), not in Stripe controls. |
| Card `metadata` comes back on every authorization and transaction. | Put `intent_id`, `agent_fpr`, `task_id` on the card. The webhook looks up the intent by metadata. |
| Sandbox: `POST /v1/test_helpers/issuing/authorizations` creates a test authorization (with `merchant_data[...]`) and **fires the real-time webhook**. `.../capture` settles it into a transaction. Fund the test Issuing balance with a test top-up first. | Fully testable without real money. |
| Disputes: `POST /v1/issuing/disputes` creates one, but **nothing goes to the network until `/submit`**; it expires 110 days after clearing. | KEYflower **drafts** disputes; the owner submits. |

## Locked decisions (proposed; confirm in C0)

1. **Rail:** Stripe Issuing, **virtual cards only**, **single-use by default**, USD only.
2. **Environment:** **sandbox / test mode only** in v1. The issuer **refuses live keys** (`sk_live_`, `rk_live_`) at startup and on every call.
3. **Packaging:** inside `keyflower` under `agent/`, **zero-dependency** (no Stripe SDK). Use Node 24 `fetch` with form encoding, and `node:crypto` HMAC for webhook signatures. Dev-only fixtures go under `test/`.
4. **New ML-DSA-87 domains**, the next free ones, registered in `CRYPTO-INVENTORY.md`: `keyflower/v2/agent-card-spend` and `keyflower/v2/agent-card-approval`. Same reasoning as M4: a card signature must never be presentable as an on-chain spend or ERC-3643 signature, and vice versa.
5. **Who holds what:** the LLM agent holds no key. The **desk** holds the agent's ML-DSA-87 identity (unchanged). A new **card issuer** holds a **restricted Stripe API key** (Issuing card + cardholder write, nothing else), the way the relayer holds the EVM session key. The **auth webhook** holds the webhook signing secret and read access to issued intents.
6. **Verdicts are M1's** (`allow` / `needs-approval` / `refuse`). Same approvable set, plus card-specific hard violations (see C1).
7. **Disputes are never auto-submitted.** Settlement mismatches create a draft; the owner submits.
8. **Out of v1:** Shared Payment Tokens / MPP / UCP (programmatic checkout), agentic network tokens, "Cards for your platform", live mode.
9. **Category miss = always refused** (Justin 2026-12-30). A purchase outside the policy's allowed Stripe categories is a hard violation; the owner cannot approve it through a card request. To allow a new category, the owner changes the policy.
10. **One cardholder per agent** (Justin 2026-12-30). The agent's window cap lives on its cardholder, and suspending one agent never touches another agent's cards.
11. **Pilot hosting: issuer, webhook and desk on one host** (Justin 2026-12-30), so the pilot doesn't need the remote worker pattern (`agent/wallet-remote.mjs`); it stays available if the issuer moves later. The webhook still needs a public HTTPS endpoint for Stripe (sandbox: `stripe listen` forwarding, or a tunnel such as a reverse proxy on the same host).
12. **Card details never enter the model's context** (Justin approved 2026-12-30; see "Card handoff" under C4).
13. **Over-window approvals raise the cardholder limit** (Justin 2026-12-30). When the owner approves an `OVER_WINDOW` card, the issuer first raises the agent's cardholder interval limit by exactly the approved overage, then creates the card, and resets the limit to the window cap when the next window starts. Without this, Stripe would decline the card the owner approved.

## What already exists (reuse, don't rebuild)

| Need | Already in KEYflower |
|---|---|
| Agent ↔ desk ↔ owner channel | Tunnels + MCP over tunnel (ML-KEM-1024 ratchet, pinned ML-DSA-87 peers, blind relay); `tunnel/mcp-policy.mjs` deny-by-default tools |
| Sign / verify intent documents, relayer-style gate order | `agent/intent-core.mjs` (`signPqDocument`, `verifyPqDocument`, `verifyRelayerBundle`), live CRL |
| Policy engine, verdicts, fixed aligned windows | `agent/wallet.mjs` (`evaluateSpend`, approvable set, `spendPolicyHash`) |
| Desk + MCP loop, outbox, nonces | `agent/wallet-mcp.mjs`, `agent/mcp-stdio.mjs` |
| Owner review / approve / deny over the tunnel | `agent/wallet-owner.mjs`, `kf wallet review [--watch \| --interactive]` |
| Remote worker pattern (pull work, report results) | `agent/wallet-remote.mjs` (`wallet_relay_pull` / `wallet_relay_report`) |
| Event audit with alerts, exit code 2 | `agent/wallet-audit.mjs`, `kf wallet audit` |
| Kill switches, threat model, fuzz + mutants pattern | M7 |

## Design sketch

```
 owner  ◄── tunnel: notices, over-limit approvals (PQ-signed) ──►  agent (no keys)
                                                                     │ MCP: wallet_card_pay
                                                                     ▼
                                                  desk (agent ML-DSA-87 id, policy, nonces)
                                                     │ signed card intent (allow / needs-approval)
                                                     ▼
                card issuer (restricted Stripe key) ── verify PQ doc, CRL, policy, nonce
                     │ POST /v1/issuing/cards (single-use, per_authorization = intent amount,
                     │   allowed_categories, metadata{intent_id, agent_fpr, task_id},
                     │   Idempotency-Key = intent_id)
                     ▼
                  Stripe Issuing ──► merchant charge ──► issuing_authorization.request
                                                               │ (≤ 2 s)
                                                               ▼
                auth webhook: HMAC check → intent lookup → amount / merchant / state checks → {approved}
                     │
                     ▼
  issuing_transaction.created ─► reconcile vs intent ─► draft dispute ─► owner submits
  everything ─► one hash-chained audit log across both rails (Fuji + card)
```

## Milestones

Each milestone is one PR with its own tests, kept green alongside `npm test` and the wallet suites. Tests that need a real Stripe sandbox run only when `KEYFLOWER_STRIPE_TEST_KEY` is set and are skipped otherwise (like the hardware tests). The default CI path uses a local mock Stripe server with recorded fixtures.

Relative size: **S** ≈ days, **M** ≈ 1–2 weeks, **L** ≈ 2–3 weeks for one developer familiar with the codebase. These are planning guesses, not commitments.

### C0: Decisions + sandbox setup (S)
- Confirm the locked decisions above and record them at the top of this file.
- Request "Issuing for agents" preview access (doesn't block anything).
- Sandbox: enable Issuing, fund the test Issuing balance with a test top-up (in new sandboxes: open and fund the v2 financial account instead, see C0 progress), register the test authorization endpoint, **set the timeout behavior to decline**, and create a restricted key scoped to Issuing cards and cardholders.
- **Done when:** `stripe listen --forward-to localhost:PORT/...` + `stripe trigger issuing_authorization.request` reaches a stub that declines, and a written note in this file records the sandbox settings (no secrets).
- **C0 progress (2026-12-30, PAUSED by Justin at the financial-account step):**
  - Done: Stripe CLI 1.57.0; blank US sandbox "KEYflower card rail" (`acct_1UsYYiRA5jTq9CFt`) under Justin's account; Issuing turned on; timeout = **decline**; the CLI is logged in to the sandbox (never run card-rail work against the live account it was first logged in to).
  - Verified: `stripe listen --all-snapshot --forward-to localhost:4242/webhook` delivers signed events to a zero-dep `node:http` stub (HMAC check passes, 200). Use `--all-snapshot` as the quickstart does; with an `--events` filter the listener sat at "Getting ready...".
  - **Finding: new sandboxes use Issuing on a v2 financial account, not the classic Issuing balance.** `POST /v1/topups` with `destination_balance=issuing` is refused (`parameter_unknown`, any API version), and `test_helpers/issuing/fund_balance` is not supported for US. Cards need `financial_account_v2`. Turning on Issuing created a storage financial account (`/v2/money_management/financial_accounts`), but it stays `pending` until the account's onboarding is complete, and a pending account can't take bank details or back cards. Test money later = a financial address on the account plus `/v2/test_helpers/financial_addresses/{id}/credit`.
  - Trigger recipe so far: `stripe trigger issuing_authorization.request --add card:financial_account_v2=<fa id> --add cardholder:phone_number=+15555550100` (a phone number is required for 3-D Secure). It now stops only at "FinancialAccount ... status is pending".
  - **Blocker:** opening the financial account means finishing the onboarding forms. In a sandbox, use Stripe's test identity values only (business tax ID `000000000`, DOB 1901-01-01, address line 1 `address_full_match`, bank `110000000` / `000999999991`); never real details, and never the live activation form. Justin backed out of the business registration, so C0 waits here. C1 and C2 don't need it (no network / local mock Stripe).
  - **Later the same day:** the sandbox dashboard shows **no** account setup option, and even the full sandbox secret key gets `403 Permission denied` on `GET /v2/core/accounts/acct_1UsYYiRA5jTq9CFt` (v1 `/v1/account`: `details_submitted: false`, nothing listed as due). So the financial account can't be opened from our side: next step is Stripe support + the "Issuing for agents" preview request (OPEN-ITEMS 27).
  - **Recheck (2026-12-31, after C3):** still `pending`. The only event on it is `financial_account.created` (02:06 UTC); it has never been updated. v1 `/v1/account` = `standard`, `business_type: null`, `details_submitted: false`, and the `card_issuing` capability is `unrequested`. An Issuing program exists (`iprg_1UsYl1…`, Mastercard, `card_issuing_prepaid_card_cross_river`, default; read it with `Stripe-Version: 2026-12-16.preview;issuing_program_beta=v2`). Reading our own v2 account is still 403. **Diagnosis:** the financial account waits on the account's own business onboarding (KYB), which was never submitted, so Issuing was never actually requested. Stripe's "Issuing for your business" page says to "launch a card program" from Dashboard > Issuing > Overview, and that sandbox access is instant without sales. **Not a copied-live-account problem:** the sandbox was created blank (`stripe sandboxes create "KEYflower card rail" --create-blank --country US`), yet its "Add business information" link still goes to the live account, so it seems to rely on the live account's business profile, and a fresh blank sandbox would likely hit the same wall. **The platform route is closed:** `configuration.money_manager` / `card_creator` / `storage` are rejected even at `2026-12-16.preview`, so this sandbox has no Treasury-for-platforms preview. **Next (Justin):** a support ticket (recommended): ask how to open a sandbox financial account for Issuing without activating live; the other option, finishing the live account's real business profile, is Justin's call and only if support says it's required. Ticket text: blank US sandbox made by CLI, financial account pending since creation with nothing due, "Add business information" goes to live, self v2 account 403. (Tried first: Issuing > Overview has no program launch that bypasses this; a Standard program would be 25 cards/week, $500/card/day, single-use only.) Open the ticket from inside the sandbox quoting the account, the financial account id and "pending with no requirements, self v2 account 403". Side finding: each test cardholder also creates a v2 account (9 so far: "My Cardholder", "Justin Harvey", "KEYflower Agent").

### C1: Card intents + policy (JS only, zero-dep, no network) (M)
- `agent/card.mjs`: intent kind `keyflower/agent-card-spend/v1`, fields `owner`, `agent` (fpr), `rail: "stripe-issuing"`, `amount` (minor units), `currency: "usd"`, `merchant { name, category, network_id? }`, `reason` (mandatory), `task_id`, `nonce`, `deadline`, `uses: 1`.
- Policy schema: per-tx cap, per-window cap (window seconds), merchant allowlist, **allowed Stripe categories**, expiry, max intent TTL.
- `evaluateCardSpend()` returns M1 verdicts. Approvable: `OVER_PER_TX`, `OVER_WINDOW`, `PAYEE_NOT_ALLOWED`. Hard refusals: `CATEGORY_NOT_ALLOWED`, non-USD, `uses ≠ 1`, missing reason, expired session or deadline, nonce mismatch, live-mode marker. A category miss is always refused (decision 9).
- `toStripeSpendingControls(policy, intent)`: a pure function. Card: `per_authorization` = intent amount, `allowed_categories` = intent category. Cardholder: an interval limit = window cap **only** when the window equals a Stripe interval (day / week-from-Sunday / month, UTC). Otherwise there is no cardholder interval and the desk's own window is the only cap (documented).
- Register both new domains in `CRYPTO-INVENTORY.md`.
- **Done when:** pinned vectors; preflight refuses every out-of-policy case; domain-separation tests prove a card signature fails as an on-chain spend, an approval and an ERC-3643 doc, and the reverse; a mapping test shows the Stripe controls are never looser than the policy; tests in `npm test` (`npm run test:card`).

- **C1 results (2026-12-30, built, not merged):** `agent/card.mjs` + `test/card.mjs` (`npm run test:card`, 169 checks incl. cap boundaries, also in `npm test` §1; same count under CNSA-only; 17 hand-made mutants of the rules all caught). Domains registered in `CRYPTO-INVENTORY.md` §3.1 and `ID-DESIGN.md` §3, marked **unreleased** (the wiki's release-page domain count skips them, so the site still says 23).
  - **Exports:** `normalizeCardSpendFields`, `normalizeCardPolicy`, `cardPolicyHash`, `evaluateCardSpend` / `preflightCardSpend`, `toStripeSpendingControls`, `cardMetadata`, `signCardSpend` / `verifyCardSpend`, `signCardApproval` / `verifyCardApproval`, plus helpers (`cardWindowBounds`, `stripeIntervalOf`, `cardSpentInWindow`, `merchantAllowed`, `merchantKey`, `containsCardNumber`, `cardDocId`).
  - **Shape changes from the sketch above:** the doc keeps camelCase like the wallet and stores the merchant flat (`merchantName`, `merchantCategory`, `merchantNetworkId` = null when not pinned), because the shared verifier compares fields one by one; the nested `merchant { name, category, networkId | network_id }` form is accepted as input. The intent also carries `livemode` (default false) so a live-mode request is refused with a reason (`LIVE_MODE_REFUSED`), and the policy refuses `livemode: true` outright.
  - **No keccak:** the intent id and the policy hash are SHA-384 suite digests (96 hex characters, fits Stripe's 255-character idempotency key and 500-character metadata values), so the card rail runs under a FIPS-only provider where the on-chain profiles can't. `agent/intent-core.mjs` gained an `attest` option on `signPqDocument` / `verifyPqDocument` for this; the default (keccak) is unchanged, wallet and ERC-3643 suites pass as before.
  - **Signer binding:** the intent's `agent` must be its signer and the approval's `owner` must be its signer, checked at sign and at verify (a doc signed straight through intent-core in someone else's name is refused).
  - **Codes:** approvable = `PAYEE_NOT_ALLOWED`, `OVER_PER_TX`, `OVER_WINDOW`, `OVER_ACCOUNT_WINDOW` (optional `ownerCap`: the cap all of an owner's agents share, desk-only). Hard = `CATEGORY_NOT_ALLOWED` (decision 9: refuses the whole request even alongside approvable codes), `CURRENCY_NOT_ALLOWED`, `USES_NOT_SINGLE`, `LIVE_MODE_REFUSED`, `OVER_STRIPE_LIMIT` (over $10,000), `REASON_REQUIRED`, `NONCE_MISMATCH`, `OWNER_MISMATCH` / `AGENT_MISMATCH`, session and deadline codes, and the kill switches passed in as `state` (`SESSION_SUSPENDED`, `PQ_REVOKED`, `ACCOUNT_PAUSED`), ready for C3 and C5.
  - **Windows:** `"daily"`, `"weekly"` (Sunday 00:00 UTC) and `"monthly"` (UTC calendar month) line up with Stripe's intervals and become the cardholder limit; a number of seconds is a fixed aligned window like the wallet's. A fixed 86,400 s window equals `daily`; a fixed 604,800 s window does **not** equal `weekly` (epoch weeks start on Thursday), so it gets no cardholder limit and the desk is the only window cap. Vectors cross-checked in Python.
  - **Stripe mapping:** card = virtual, USD, `cancel_after.payment_count = 1`, `per_authorization` **and** `all_time` = the intent amount, `allowed_categories` = the intent's one category. Cardholder = the policy's categories + the window cap as an interval limit when the window maps. It throws (no controls at all) for anything the policy hard-refuses. Property test: 600 random policies, every allowed intent's controls within the policy.
  - **Card numbers:** any Luhn-valid 13 to 19 digit run in the merchant name, task id or reason is refused at sign and at verify (decision 12, defense in depth).
  - **Finding for C2, DECIDED (Justin 2026-12-30, decision 13):** an owner-approved `OVER_WINDOW` card would be **declined by the cardholder's own interval limit**, since that limit equals the window cap. So the issuer raises the cardholder limit by exactly the approved overage (`toStripeSpendingControls(..., { approvedExtra })`) before it creates that card, and resets it to the plain window cap when the next window starts.

### C2: Stripe client + card issuer (M)
- `agent/card-stripe.mjs`: zero-dep REST client. Nested form encoding (`spending_controls[spending_limits][0][amount]`), pinned `Stripe-Version`, **`Idempotency-Key` = intent id** on card creation, retry on 429 / 5xx with the same key, timeouts, and **never logs the secret key, card number or CVC**.
- **Live-key guard:** throws on `sk_live_` / `rk_live_`, checked at construction and before every request.
- `agent/card-issuer.mjs`: gate order, all before any Stripe call: ML-DSA-87 doc vs the pinned agent fingerprint, live CRL, policy hash, nonce, deadline, verdict = `allow` (or `needs-approval` plus a verified owner APPROVE). Then create the single-use card (`lifecycle_controls[cancel_after][payment_count]=1`, controls from C1, metadata) and record intent → card.
- One cardholder per agent (decision 10; the agent's window cap lives on the cardholder); created once and reused.
- Over-window approvals (decision 13): before creating an approved `OVER_WINDOW` card, update the cardholder's interval limit to window cap + the approved overage in this window (`approvedExtra`); reset it to the plain cap at the next window start (on the next issue call after the boundary, plus a sweep). Tests: the approved card is not declined by the cardholder limit; the limit is back to the cap in the next window; a denied or unapproved request never raises it.
- `kf wallet card issue|status` in `agent/wallet-cli.mjs`.
- **Done when:** mock-server tests prove the request shape, the live-key guard, the decision-13 raise-and-reset and the gate order (a bad doc never reaches the network); a retry after a dropped response returns the **same** card (idempotency); the sandbox test (if the key is set) creates a card with the right controls and metadata.

- **C2 results (2026-12-31, built on `card-rail/c2`, not merged, not pushed):** `agent/card-stripe.mjs`, `agent/card-issuer.mjs`, `agent/card-cli.mjs`, mock `test/card-stripe-mock.mjs`, suite `test/card-issuer.mjs` = `npm run test:card-issuer` (129 checks, also in `npm test` §1). C1 gained `toStripeCardholderControls` (the cardholder half of the mapping, used for the raise and the reset).
  - **Client:** pinned `Stripe-Version: 2026-12-16.endive` (what the sandbox answered on 2026-12-31). Every POST must carry an `Idempotency-Key` (the client refuses one without, so a retry can never make a second object); retries on network errors, timeouts, 409, 429 and 5xx with the same key, honouring `Stripe-Should-Retry` and `Retry-After`. The key is checked as a test key at construction and before every attempt (a key that turns live between retries stops the retry); a `livemode: true` answer is refused; plain http only to loopback. `redactSecrets` masks keys, Luhn-valid numbers and CVCs in every log line and error; `scrubCardSecrets` drops `number` / `cvc` from anything Stripe returns; the issuer never asks Stripe to expand them.
  - **Issuer gate order** (all before any Stripe call; the suite proves 0 requests for each): bundle kind, ML-DSA-87 doc signed by the pinned agent, CRL, unexpired, header intent id matches the doc, pinned policy hash, nonce not used by another intent, verdict (kill switches included). `needs-approval` needs a verified APPROVE for this intent id, signed by the pinned owner; a DENY is recorded and final. Then the cardholder (one per agent, created once, reused across restarts), its limit for this window, then the card with `Idempotency-Key` = intent id. Same bundle again = the stored card, no call. Lost answer = retry returns Stripe's one card; a crash between create and save = the next try gets the card Stripe already made.
  - **Decision 13:** overage = spent + amount minus (window cap + earlier approved overages in this window); the cardholder update goes out before the card. The suite shows the approved card authorizes on the mock (which applies Stripe's card + cardholder controls), and that it would be declined without the raise. The limit goes back to the cap on the first issue of the next window or by `sweep()` (`nextSweepAt()` = next window start; `kf wallet card sweep` for cron). A failed card creation lowers a raise straight back. Unapproved or denied requests make no Stripe call at all. A window that is not a Stripe interval has no cardholder interval, so it needs no raise.
  - **CLI:** `kf wallet card policy|issue|status|sweep`. Key from `KEYFLOWER_STRIPE_KEY` only (never a flag, never printed); `--policy-hash` and `--expect` are required; `--cardholder` gives the first cardholder's profile; `--financial-account` for v2 sandboxes; `--stripe-base` for the mock.
  - **Mutants:** 22 hand-made mutants of the issuer and client; 19 killed, the 1 real survivor got a test (key flips live between retries), and 3 are equivalent: the agent and owner pins are also enforced by the signer binding + `expectAgent` / `expectOwner`, and the scrub is backed by the issuer copying only named fields.
  - **Real sandbox run (2026-12-31, `KEYFLOWER_STRIPE_TEST_KEY` set):** cardholder creation works. Card creation stops at Stripe: "You cannot create a new card for FinancialAccount fa_test_… because its status is pending" (without `financial_account_v2`: "You need a financial account to create a card"). Same blocker as C0 (OPEN-ITEMS 27): the C2 sandbox check passes once Stripe opens the account. Each sandbox run leaves one test cardholder behind.
  - **Findings:** (1) Stripe's cardholder needs `individual.first_name` / `last_name` and `individual.card_issuing.user_terms_acceptance { date, ip }`, or cards can't be activated; the `--cardholder` profile must carry them. (2) **C1 accepts any snake_case category, but Stripe only takes its own list** (292 names, https://docs.stripe.com/issuing/categories; e.g. `computer_network_services`, not `cloud_services`). The test fixtures used made-up names. Follow-up: pin Stripe's category list in `card.mjs` so a policy with a bad category is refused locally (needs Justin's OK, it tightens C1).
  - **Gates on the branch:** root 226, CNSA-only 215, `test:card` 169, `test:card-issuer` 129, wiki 200/201 (the same pre-existing S6 signature failure; `cli.html` + `library-api.html` regenerated).

### C3: Real-time authorization webhook (L)
- `agent/card-auth.mjs`: a `node:http` server.
  1. Verify the `Stripe-Signature` header (HMAC-SHA256 over `t.payload`, timestamp tolerance, constant-time compare). Return 400 on failure.
  2. Parse `issuing_authorization.request`.
  3. Look up the intent by `card.metadata.intent_id`.
  4. Approve only if **all** hold: the intent exists and was issued by this issuer; `pending_request.amount` ≤ intent amount; currency USD; the merchant matches the intent payee (`network_id` if pinned, else normalized name) and category; the card hasn't already been used; the intent hasn't expired, and the agent isn't suspended, PQ-revoked or paused.
  5. Reply `200`, `Stripe-Version`, `{ "approved": bool }`, plus `metadata.reason` on a decline.
- **Speed:** the decision is a pure, in-memory lookup (PQ checks already happened at issue time). Internal deadline 1.5 s → decline. Target p99 < 300 ms locally.
- Never use partial approval (the `amount` field); always exact-or-decline.
- Monitor `issuing_authorization.created` / `.updated`: alert on `request_history.reason` ∈ {`webhook_timeout`, `webhook_error`}, **especially with `approved: true`**.
- Intent state machine: `issued → authorized → captured | declined | expired | canceled`.
- **Done when:** sandbox test-helper scenarios pass: in-limit approve; wrong category declined (by Stripe's control); wrong merchant declined (by the webhook); amount above the intent declined; second authorization on a single-use card declined; suspended, revoked or expired declined; bad signature → 400; slow path → decline; the monitor raises a fallback alert in a forced-timeout test.

- **C3 results (2026-12-31, built on `card-rail/c3`, not merged, not pushed):** `agent/card-auth.mjs`, the mock's real-time path in `test/card-stripe-mock.mjs`, suite `test/card-auth.mjs` = `npm run test:card-auth` (139 checks, also in `npm test` §1). Every "Done when" scenario passes against the mock; the sandbox half waits on the financial account (OPEN-ITEMS 27).
  - **Signature:** `src/suite.mjs` gained `stripeWebhookMac` (HMAC-SHA256, Stripe's fixed scheme, registered in CRYPTO-INVENTORY as interop-only like keccak) and `bytesEqual` (constant time), so `agent/` still imports no `node:crypto` (§0). The secret is used as is, `whsec_` included (pinned vector cross-checked in Python). Several `v1` entries and a two-secret roll are accepted, `v0` and unknown entries ignored, tolerance 300 s (0 refused). Bad or stale signature, unsigned POST, changed body: 400, nothing reaches the ledger.
  - **Decision** (`decideCardAuthorization`, pure, never throws): test mode, positive integer amount, USD, `kf_intent_id` names a card this issuer made, same card id / agent / owner, kill switches + CRL, card not marked canceled, deadline, merchant (pinned network id if the intent has one, else `merchantKey` of the name), category, single use, amount <= intent. The authorization's own `approved` is never read. The reply is exactly `{"approved":true}` or `{"approved":false,"metadata":{"kf_reason":CODE}}` with `Stripe-Version`; never an `amount`.
  - **Increments:** Stripe re-sends the request on the same `iauth_` id with `pending_request.amount` = the increment. Approved only while the running total stays <= the intent amount; a declined increment leaves the approved amount as it was.
  - **Speed:** the kill-switch / CRL hooks race a 1.5 s internal deadline (a slower hook = `DEADLINE` decline, answered in ~1.5 s, Stripe records `webhook_declined`, not a timeout). Measured p99 0.82 ms over 400 signed deliveries (target < 300 ms). Any error (hook throws, issuer state unreadable, ledger write fails) declines.
  - **Ledger:** its own file (`card-auth.state.json`, 0600); the issuer state is only read (cached by mtime), so each file has one writer. The check and the record are one synchronous step after the hooks, so two authorizations at once on one intent approve exactly one; the same event twice at once is counted once. Intent states: `issued -> authorized | declined | expired` (C5 adds `captured` / `canceled`).
  - **Monitor:** `.created` / `.updated` with `request_history.reason` in {`webhook_timeout`, `webhook_error`} raise `APPROVED_BY_FALLBACK` when Stripe approved (Autopilot) or `WEBHOOK_FALLBACK` when it declined; an approved authorization this webhook never approved raises `APPROVED_WITHOUT_WEBHOOK`; a card without an issuer intent raises `AUTH_WITHOUT_INTENT`. Alerts are deduped and kept in the ledger for C5's audit.
  - **CLI:** `kf wallet card webhook --expect AGENT --owner OWNER [--state] [--auth-state] [--port 8787] [--path /stripe/issuing]` (secret from `KEYFLOWER_STRIPE_WEBHOOK_SECRET` only, binds loopback) and `kf wallet card auth-log` (exits 2 on any alert). Smoke-tested as a real process against the mock.
  - **Mock:** `createAuthorization` / `POST /v1/test_helpers/issuing/authorizations` and `incrementAuthorization` run the card + cardholder controls, send the signed request with a timeout, read the reply like Stripe (missing `Stripe-Version`, non-200 or an `amount` = `webhook_error`), apply the timeout setting (`fallback: "decline"` or `"approve"` for Autopilot), then send `.created` / `.updated`. The client gained `createTestAuthorization` / `retrieveAuthorization` for the sandbox.
  - **Mutants:** 24 hand-made mutants of the webhook (skip each rule, accept unsigned, trust `approved`, no deadline, approve on a hook error or a failed ledger write, reply with an amount, no fallback alert…): all killed. Two survivors of the first pass got tests; one was equivalent and its redundant code was removed.
  - **Not wired yet:** the CLI webhook passes the CRL but not the M7 suspend / pause state (C5 wires the kill switches together with card deactivation). The tests drive the hook.
  - **Sandbox run (when the financial account opens):** `stripe listen --forward-to localhost:8787/stripe/issuing --events issuing_authorization.request,issuing_authorization.created,issuing_authorization.updated` prints the `whsec_`; run `kf wallet card webhook` with it, issue a card, then `createTestAuthorization` (or the Dashboard) for each scenario.
  - **Gates on the branch:** root 228, CNSA-only 217, `test:card` 169, `test:card-issuer` 129, `test:card-auth` 139, wiki 200/201 (the same pre-existing S6 signature failure; `cli.html`, `cryptography.html`, `library-api.html` regenerated).
  - **For Justin:** (1) a declined attempt does not use up the intent: the right purchase can still go through until the deadline (only an approval uses the single use). Lock an intent after N declines instead? (2) The C2 question stands: pin Stripe's 292 category names in `card.mjs`? **Both DECIDED 2026-12-31, decisions 14 and 15 below.**

### Decisions 14 and 15 (Justin 2026-12-31): review after repeated declines, pinned categories
Justin: "a few declined attempts should be flagged for review so that the details can be fixed without being stuck in a loop"; categories "autopopulated in an admin selection so that they do not fail later without an explanation"; "heuristic design principles should be at the forefront". Built on branch `card-rail/review-and-categories` (tightens C1 and C3; no new dependency, no Stripe call).
- **Decision 14, review after repeated declines (C3).** After `maxDeclines` declines on the purchase details (default 3, `--max-declines 1..20`) an intent becomes `needs_review`: every further charge is declined `NEEDS_REVIEW`, and a `DECLINES_NEED_REVIEW` alert names the intent and the command. Only detail declines count (`MERCHANT_MISMATCH`, `CATEGORY_MISMATCH`, `OVER_INTENT`, `BAD_AMOUNT`, `CURRENCY_NOT_ALLOWED`), never our own `DEADLINE` / `INTERNAL_ERROR`, the kill switches or a canceled card, and never after an approval. Each counted decline stores what checkout sent (merchant name, category, network id, amount, currency; no card data) and a one-sentence fix (`declineHint`). `kf wallet card review` lists paused cards with those hints (repeats grouped, exits 2 while one waits); `--reopen ID` resets the strikes and lets the same purchase try again, `--close ID` declines `REVIEW_CLOSED` for good (the fix is a new intent with the details checkout shows). The decisions live in `card-review.json` (0600), written only by the CLI and read by the webhook (one writer per file, like the issuer state); a decision applies only to the pause it answers (`flaggedAt`), so an old reopen can't wave through a later pause. Same trust as the issuer state file: the desk host is the owner's; a reopen only allows more tries of the same signed intent, which the webhook still matches exactly.
- **Decision 15, pinned categories and an admin picker (C1 + setup portal).** `agent/card-categories.mjs` pins Stripe's 292 names with labels and MCCs (from https://docs.stripe.com/issuing/categories, 2026-12-31). `normalizeCardPolicy` and intent fields refuse any other name, with the field, up to three suggestions (everyday words like "cloud" or "SaaS" map through `CATEGORY_HINTS`; rarer shared words rank first; no wild guesses) and `kf wallet card categories --search WORD` (search by word, name or MCC). The setup portal's **Card policy builder** (`setup:card-policy`, noindex) picks categories from a byte-identical copy (`site/setup/card-categories.mjs`), with quick picks, search and plain errors that name the field and the fix; its output passes the real `normalizeCardPolicy`. Test fixtures that used made-up names (`cloud_services`, `gambling`) now use real ones; the C1 policy-hash vector changed with the fixture and was re-derived independently in Python (hashlib SHA-384 over the sorted canonical JSON).
- **Heuristics applied (Nielsen):** visibility of status (paused state in `review`, `auth-log`, `intents()`); match with the real world (labels and dollars, not snake_case and cents, in hints and the builder); user control (reopen / close); consistency (one list for the check, the CLI and the builder; `kf wallet card review` mirrors `kf wallet review`); error prevention (pick, don't type; checked when the policy is written, not at Stripe); recognition over recall (search, quick picks); flexibility (word, name or MCC); minimalist output (repeats grouped); recover from errors (every error says what to do next).
- **Gates:** `test:card` 183, `test:card-issuer` 129, `test:card-auth` 164 (section 10, 25 new checks; 9 of 9 new hand mutants killed), `test:card-try` now 6 steps incl. pause → review → reopen, `test:setup` 65, `test:site` 238.

### C4: Desk + MCP + owner approvals (M)
- `agent/wallet-mcp.mjs`: new tool `wallet_card_pay` (merchant, amount, category, reason, task_id). `wallet_status` gains a card rail section (spent / remaining / pending / cards outstanding).
- `allow` → the issuer creates the card. The agent's MCP response carries only a `card_ref`, the last 4 and the intent id; the card number and CVC never go to the agent (see Card handoff below). They are never written to the outbox, logs or audit.
- `needs-approval` → the existing M4 flow with the `agent-card-approval` domain: `kf wallet review` shows card requests, and on a PQ-signed APPROVE the issuer creates the card. **No card exists before approval.**
- Tunnel policy example: the agent's peer gets `wallet_card_pay` / `wallet_status`; the owner's peer gets the approvals tools only.
- **Card handoff (decision 12, approved):** the model never sees the card number.
  - Justin asked (2026-12-30) whether the number could be encrypted through the tunnel. The tunnel already encrypts everything it carries, but encryption only protects the trip: whoever decrypts it holds the number. If that is the agent, the number lands in the model's context (and any provider-side logs, transcripts or memory). So the rule is about the endpoint, not the wire.
  - Design: a **desk-side checkout helper** on the desk host (decision 11) receives the number in memory from the issuer, fills the merchant's payment fields, and wipes it. The agent calls `wallet_card_checkout { card_ref, checkout_url }` and gets back a result (paid / declined / needs a human) and the masked last 4. Because issuer, desk and helper share one host, the number never crosses the tunnel at all, which is stronger than encrypting it across.
  - If the helper ever runs on another host: seal the card details end to end to the **helper's own pinned identity** over a separate tunnel peer (not the agent's peer), so a relay, the agent host or the model can't read them.
  - Flower pictures (hidden bouquets) are the wrong tool here: they hide *that* a message exists, they don't add encryption beyond the same keys, a picture is a lasting copy that can be saved, forwarded or shown to an image-reading model (the context we're keeping the number out of), and the reader takes tens of seconds per bouquet. Single-use cards already make a leaked number worth one capped purchase.
  - The helper drives a browser (e.g. Playwright), so it is an optional module outside the zero-dep core, like `contracts/`. Retrieving the number from Stripe (`expand[]=number`, `expand[]=cvc`) is fine in the sandbox; live use brings PCI DSS scope (C7).
- **Done when:** a full pipeline test (agent → tunnel → desk → issuer → mock Stripe → test authorization → webhook → approved) passes, plus over-limit → owner approve → card → approved, and owner deny → no card.

### C5: Reconciliation, disputes, kill switches, audit (M)
- `agent/card-recon.mjs`: on `issuing_transaction.created`, match by metadata and compare the settled amount with the intent and the authorization.
  - Over the threshold → **draft** a dispute (`POST /v1/issuing/disputes`, evidence text generated from the signed intent). The owner submits it with `kf wallet card dispute submit <id>`. Nothing is auto-submitted.
  - Flag a **second payment on a single-use card** (force post after cancellation).
- Kill switches: suspend or revoke an agent → set all its open cards and its cardholder `inactive`; pause → same for every agent of the owner.
- `agent/wallet-audit.mjs`: card events in the same hash-chained log, new alerts `UNATTESTED_CARD` (a card exists without a verified PQ doc), `AUTH_WITHOUT_INTENT`, `APPROVED_BY_FALLBACK`, `SETTLED_ABOVE_INTENT`, `SECOND_PAYMENT_ON_SINGLE_USE`; `kf wallet audit` exits 2 on any alert.
- **Done when:** sandbox over-capture (capture above the authorization via the capture test helper) is caught and drafted; a card created outside the issuer is flagged; kill switches deactivate the cards; the audit is clean on the happy path and exits 2 on each alert.

### C6: Sandbox pilot + runbook (S–M)
- `CARD-RUNBOOK.md`, runnable step by step like `contracts/FUJI-RUNBOOK.md`; CI runs it against the mock server so the doc can't drift.
- Four demo scenarios, recorded honestly:
  1. In-limit purchase approved.
  2. Wrong-category purchase declined, with the reason.
  3. Over-limit purchase approved by the owner over the tunnel, then the card issued and used.
  4. Settled amount above the intent caught, with a dispute drafted.
- **Done when:** someone other than the author runs the runbook from scratch in a fresh sandbox, and the results (including anything that failed) are written into this file.

### C7: Hardening (M)
- Card threat model, added to the M7 threat model:
  - leaked issuer key (restricted scopes, per-agent cardholder caps as backstop);
  - leaked webhook secret;
  - card number exposure to the LLM context or logs;
  - Autopilot / timeout approvals during an outage;
  - the 30 s aggregation delay;
  - tips and over-capture; force posts;
  - webhook event replay (dedupe by authorization id); clock skew.
- Property / fuzz tests: for random policies and intents, the local verdict plus the Stripe controls are never looser than the policy; the webhook never approves without a matching issued intent. Mutants (for example: skip the amount check, skip the merchant check, accept an unsigned body, trust the `approved` field) must be killed.
- **Before any live use (not in v1):** a PCI DSS scope review (raw card numbers), legal review, Stripe live access, and an independent review.
- **Done when:** the threat model is written, the fuzz invariants run in `npm test`, and every mutant is killed.

## Where credentials live (rule for every milestone)

- **Store nothing reusable.** A single-use card exists for one spend and is canceled after it. The desk keeps only references: card id, last 4, intent id, status.
- **Never put card numbers, CVCs or tokens in zgres** (or any agent memory). zgres notes are append-only by design, so a card number could never be removed; and zgres exists to feed context to a model, which is exactly where card numbers must not go. zgres may hold **non-secret** history: approved merchants, past owner rulings, receipt metadata.
- Secrets that must persist (the restricted Stripe key, the webhook secret) live in the KEYflower keystore or the host's secret manager, never in the repo, the outbox or memory.
- The industry is moving to **tokens instead of card numbers**: Visa Intelligent Commerce, Mastercard Agent Pay and Stripe's agentic network tokens keep the real card in a vault and give the agent a scoped token. Prefer those over raw card numbers as soon as access allows (see Later).

## Later (out of v1)
_The `builds.md #N` references below point at the build-ideas list kept outside this repo._
- **Agentic network tokens** (Visa Intelligent Commerce, Mastercard Agent Pay; Stripe can create them from an Issuing card) as the default credential instead of raw single-use card numbers.
- **AP2 mandates:** express a KEYflower spend intent / owner approval as Google's Agent Payments Protocol Intent and Cart Mandates (signed proofs of the user's instructions), so KEYflower-governed agents can pay AP2 merchants and wallets.
- **Shared Payment Tokens** from the Issuing card for programmatic checkout (MPP / UCP); agentic network tokens.
- **Cards for your platform:** Civic-Chain budget-code cards for agents (builds.md #2).
- **Approvals that become memory** (builds.md #1), **email-to-pay** (builds.md #7), a **Lithic adapter**, one policy across rails (builds.md #11).

## Non-goals
- Live money, or handling real card numbers in production.
- Custody of anyone else's funds.
- Auto-submitting disputes.
- Making KEYflower core depend on any of this. It stays an optional module, like the wallet and `contracts/`.

## Honest limits (repeat these in any demo or write-up)
- **Sandbox / test mode only.** "Issuing for agents" is a preview that needs access.
- **The card network is classical.** Post-quantum protection covers the agent ↔ desk ↔ owner channel and the signed intents, **not** the card rails or Stripe's API.
- Enforcement on this rail is **Stripe's controls + KEYflower's webhook**, not a smart contract. A Stripe-side fallback (timeout setting, Autopilot) can decide without KEYflower; the monitor detects that, it can't prevent it.
- Stripe's limit aggregation lags (~30 s) and over-capture can exceed limits. Reconciliation catches these **after** the fact.

## Open questions for Justin
1. ~~Is a category miss approvable?~~ Always refused (decision 9).
2. ~~May raw card details enter the LLM's context?~~ No; a desk-side checkout helper fills the form (decision 12, approved; Card handoff under C4).
3. ~~Cardholder per agent or per owner?~~ Per agent (decision 10).
4. ~~Where do issuer + webhook run (same host as the desk, or remote like `wallet-remote.mjs`)?~~ Same host as the desk (decision 11).
5. ~~Open this as a PR on KEYflower now, or keep it in Autobot until a developer is chosen?~~ Added to KEYflower 2026-12-30 as a parked proposal; no build work until Justin schedules it.
6. ~~Lock an intent after N declines?~~ Not locked: paused for the owner's review after 3 detail declines (decision 14).
7. ~~Pin Stripe's 292 categories?~~ Yes, with suggestions and an admin picker (decision 15).

## Sources (Stripe docs, read 2026-12-30)
- Issuing for agents: https://docs.stripe.com/issuing/agents
- Real-time authorizations: https://docs.stripe.com/issuing/controls/real-time-authorizations
- Spending controls: https://docs.stripe.com/issuing/controls/spending-controls
- Lifecycle controls (single-use): https://docs.stripe.com/issuing/controls/lifecycle-controls
- Testing Issuing: https://docs.stripe.com/issuing/testing
