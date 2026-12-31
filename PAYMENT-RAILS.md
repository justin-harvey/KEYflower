# KEYflower payment rails: Avalanche wallet vs Stripe card rail

_Status (2026-12-31): the Avalanche Agent Wallet is shipped (M0 to M7) and piloted on Fuji testnet, unaudited. The Stripe card rail has C1 to C3 built and tested against the local Stripe mock (branches `card-rail/c1` to `card-rail/c3`); the real sandbox is blocked on Stripe opening its financial account (OPEN-ITEMS 27). Detailed plans: [`AGENT-WALLET-PLAN.md`](AGENT-WALLET-PLAN.md) and [`CARD-RAIL-PLAN.md`](CARD-RAIL-PLAN.md)._

## The idea in one line

**One leash, two kinds of money.** Both rails give an agent a leash: the owner approves what it may spend, KEYflower signs and checks every spend, and the owner can cut it off at any time. The front half is shared: the tunnel to the agent, the policy, the ML-DSA-87 signed intents and the owner approvals. What differs is where the money sits and who enforces the limit.

## Avalanche: the Agent Wallet

- **Money:** AVAX and a test stablecoin in the owner's own ERC-4337 / ERC-7579 smart account.
- **Enforcement:** `KeyflowerSpendModule`, a smart contract installed on that account, enforces caps, the payee allowlist, expiry and the kill switches. Nobody can override it, not even KEYflower's own servers.
- **Over-limit spends:** become a write-once proposal on-chain that the owner approves later. No time pressure.
- **Settlement:** final in seconds, for the exact amount. There is no undo.
- **Post-quantum coverage:** reaches the chain itself. Each spend is linked on-chain to its ML-DSA-87 document (`pqAttestation`), and on a permissioned Avalanche L1 the planned precompile would verify those signatures on-chain ([`contracts/AVALANCHE-L1-MLDSA87.md`](contracts/AVALANCHE-L1-MLDSA87.md)).

## Stripe: the Card Rail

- **Money:** dollars in a Stripe account (a v2 financial account in new sandboxes), spent through ordinary Visa / Mastercard cards.
- **Enforcement:** Stripe's card controls plus KEYflower's real-time authorization webhook, which approves or declines each charge within 2 seconds. Weaker than a contract: Stripe can fall back to its timeout setting or Autopilot, which is why the webhook raises alerts when that happens.
- **Over-limit spends:** the owner approves first, and only then does a single-use card exist. A person can't approve inside 2 seconds.
- **Settlement:** 1 to 2 days later, and the final amount can differ (tips, over-capture, force posts). Disputes exist.
- **Post-quantum coverage:** KEYflower's side only (channel and intents). The card networks are classical.

## In one line each

The Avalanche rail has **strong enforcement but narrow reach**: only on-chain payees can be paid. The card rail has **wide reach but weaker enforcement**: almost any merchant, but it trusts a webhook and a company instead of a contract. Holding both behind one policy and one audit log is the point.

## Use cases

| Avalanche wallet fits | Card rail fits |
|---|---|
| Paying APIs, services or other agents that take stablecoins | Buying from ordinary merchants: SaaS, cloud credits, domains, travel, supplies |
| Recurring capped payouts in crypto (bounties, contributor payments) | Company purchasing done by an agent, with a card per approved purchase |
| Any spend where "no one can override the limit" is the selling point | Any spend where the merchant only takes cards, and you want dispute rights |
| Post-quantum enforcement on a permissioned Avalanche L1 (regulated or institutional settings) | Showing auditors a signed approval behind every card charge |

## Open question: card program eligibility

Stripe's Standard Issuing program (no sales conversation) allows only two use cases: **reseller** ("buying to resell instead of buying to consume") and **on-demand services and fulfillment** (buying because a service for one of your customers requires it). An agent buying things for the business's own use, like SaaS or cloud credits, reads as "buying to consume", which may need the **Custom** program through Stripe sales. Issuing for your business is also a business program: every card hangs off a verified business, and an individual giving their own agent a card would be a consumer program instead. The Avalanche wallet has no such gate, but its payees must be on-chain.

Standard program limits, for reference: 25 cards a week, $5,000 a week, $500 per card per day, single-use cards only. They fit the card rail, which issues one single-use card per intent anyway.

**Before building C4 to C7:** get Stripe's answer on program eligibility (add it to the support ticket) and pin down the target user in one sentence: whose card it is, and what the agent buys.

## What Stripe already has, and what KEYflower adds

The sandbox roadblock (OPEN-ITEMS 27) is **not** caused by reinventing Stripe: anyone using Stripe Issuing, even with only Stripe's own controls, hits the same pending financial account and the same program-eligibility question. But the overlap is real, so the card rail must stay a thin layer.

**Stripe already provides** (from the Stripe research in `CARD-RAIL-PLAN.md`, checked 2026-12-30):

- **Cards:** virtual cards, including single-use ones (`lifecycle_controls[cancel_after][payment_count]=1`).
- **Spending controls:** amount limits per charge or per period, allowed and blocked merchant categories, allowed countries.
- **Real-time authorization:** Stripe sends `issuing_authorization.request` to a webhook and waits 2 seconds. Stripe built the hook; KEYflower only writes the decision.
- **Fallbacks:** the Dashboard timeout setting and Autopilot when the webhook doesn't answer.
- **After the purchase:** transactions, captures, refunds and disputes.
- **"Issuing for agents":** a preview of the above aimed at AI agents. Its docs say "You own the authorization integration."

**KEYflower adds on top:**

1. **A signed owner approval behind every purchase,** with ML-DSA-87 (post-quantum). Stripe trusts whoever holds the API key; KEYflower requires the owner's signature per purchase.
2. **Exact matching:** this merchant, this amount, this one purchase. Stripe's controls cover categories and limits, not "only this order at this store".
3. **The agent never sees card numbers:** the desk-side checkout helper keeps them out of the model's context.
4. **Agent identity:** a key per agent, which the owner can suspend or revoke.
5. **One policy and one audit log across both rails,** cards and on-chain.
6. **Owner approvals over the encrypted tunnel,** before a card exists.

**Rules to avoid reinventing Stripe:**

- Let Stripe enforce everything it can express. C1 already maps the KEYflower policy onto Stripe's native controls; the webhook decides only what Stripe can't (exact merchant, the signed intent, single use across increments).
- C5 to C7 (reconciliation, dispute drafts, monitoring) **read** Stripe's transactions and disputes and compare them against the signed intents. They don't rebuild Stripe's records or its dispute flow.
- If a user only wants "a capped card for my agent", Stripe's Issuing for agents does that and KEYflower is overhead. KEYflower earns its place when the pitch is provable owner control: a signature behind every charge, an agent that can't see the card, and one audit trail across cards and crypto.
- If Stripe's Issuing-for-agents preview turns out to be a better base (asked in the support ticket), build the card rail on it and make it thinner, not wider.

**Recommendation (2026-12-31):** keep the card rail a thin layer over Stripe and add nothing to it until Stripe answers the support ticket. Spend the effort on what only KEYflower does (items 1 to 6).

## Not covered here

The **ERC-3643 gateway** ([`ERC3643-AGENT.md`](ERC3643-AGENT.md)) also runs on Avalanche, but it is a different product: agents perform admin and compliance actions on someone else's regulated token, and it does not spend the owner's money.

The longer side-by-side table (who can pay, decision timing, reversibility, trust root and more) is in `CARD-RAIL-PLAN.md`, section "How this differs from the Fuji Agent Wallet".
