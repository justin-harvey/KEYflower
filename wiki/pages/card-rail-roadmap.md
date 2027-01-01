# Payment cards: roadmap

## Milestones at a glance

The card path is built as eight small milestones, each with its own tests,
on top of the shipped on-chain wallet's desk, policy and approvals.

| Milestone | Deliverable | Status |
|---|---|---|
| C0 | Decisions and sandbox setup: virtual single-use cards only, USD, test mode only, zero-dependency, one cardholder per agent, issuer and webhook on the desk host, category miss always refused, card numbers never in the model's context, over-window approvals raise the cardholder limit | Decisions locked. Sandbox blocked on Stripe's financial account |
| C1 | Card intents and policy: `keyflower/agent-card-spend/v1` and the owner approval under two new ML-DSA-87 domains, `evaluateCardSpend` with the wallet's verdicts, the mapping onto Stripe's spending controls | Built (`npm run test:card`, 183 checks). Stripe's 292 categories pinned, with suggestions, `kf wallet card categories` and the Card policy builder (decision 15) |
| C2 | Stripe client and card issuer: zero-dependency REST client with a live-key guard and idempotent retries, the issuer's gate order before any Stripe call, `kf wallet card policy / issue / status / sweep` | Built (`test:card-issuer`, 129 checks); sandbox cards wait on Stripe |
| C3 | Real-time authorization webhook: signature check, exact match or decline within 1.5 s, single use under concurrency, increments, fallback alerts, `kf wallet card webhook / auth-log` | Built (`test:card-auth`, 164 checks; 24 of 24 webhook mutants and 9 of 9 for the new rules killed). Repeated declines pause the card for review, `kf wallet card review` (decision 14) |
| C4 | Desk, MCP and owner approvals: a `wallet_card_pay` tool, card requests in `kf wallet review`, the desk-side checkout helper | On hold until Stripe answers |
| C5 | Reconciliation, dispute drafts the owner submits, kill switches that deactivate cards, card events in the wallet's hash-chained audit log | On hold |
| C6 | Sandbox pilot and a runbook CI runs against the simulator | On hold |
| C7 | Hardening: card threat model, fuzz invariants, mutants; PCI DSS, legal and independent review before any live use | On hold |

## Later, out of v1

- Agentic network tokens (Visa Intelligent Commerce, Mastercard Agent Pay)
  instead of raw single-use card numbers.
- AP2 mandates: express a KEYflower intent and owner approval as Agent
  Payments Protocol mandates.
- Shared Payment Tokens for programmatic checkout.
- Other issuers behind the same intent pattern.

## Rules that keep it thin

- Let Stripe enforce everything it can express; the webhook decides only what
  Stripe can't (exact merchant, the signed intent, single use across
  increments).
- Reconciliation and disputes read Stripe's records and compare them with
  the signed intents; they never rebuild Stripe's records or its dispute flow.
- If Stripe's "Issuing for agents" preview turns out to be a better base,
  build on it and make the card path thinner, not wider.

The working plan with every decision and result is `CARD-RAIL-PLAN.md` in the
repository.
