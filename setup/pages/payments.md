# Choose a payment path

> **Preview, test money only.** Both paths are unaudited. The on-chain wallet
> runs on the Avalanche Fuji test network; payment cards are in development
> and run against a local Stripe simulator while the Stripe sandbox is pending.

KEYflower has two agentic payment paths. They share the front half (the
tunnel to the agent, the signed requests, your approvals and kill switches)
and differ in where the money sits and who enforces your limits.

| | On-chain wallet (Avalanche) | Payment cards (Stripe) |
|---|---|---|
| Pick it to pay | On-chain payees: services and agents that take stablecoins, wallets, contracts | Ordinary merchants that take cards: SaaS, cloud credits, domains, travel |
| Limits enforced by | A module on your own smart account; nobody can override it | Stripe's card controls plus KEYflower's real-time webhook |
| Settles | In seconds, exact and final | 1 to 2 days later; disputes exist |
| You need | A Fuji test account with the spend module installed | Nothing for the simulator; a Stripe sandbox with Issuing for the real thing |
| Status | Built, piloted on Fuji | In development; simulator works today, sandbox blocked |

## Path one: the on-chain wallet

What it turns on: a wallet desk the agent reaches over a tunnel
(`wallet_pay`, `wallet_transfer`, `wallet_call`, `wallet_status`), a relayer
that submits what the desk signed, the spend module's limits on your account,
and your approvals with `kf wallet review`.

- [On-chain wallet setup (Avalanche Fuji)](setup:agent-wallet)

## Path two: payment cards

What it turns on: a card policy, a card issuer that turns each approved
request into one single-use card, and a real-time webhook that approves or
declines every charge against the signed request.

1. [Try payment cards on your machine](setup:card-rail-try): the simulator,
   no Stripe account, about 2 minutes.
2. [Payment cards with a Stripe sandbox](setup:card-rail): blocked until
   Stripe opens the sandbox's financial account.

## Both at once

The two paths don't share state, so you can run both for one agent: give it
the wallet desk for on-chain payees and, once C4 adds the card tool, the card
desk for merchants. Each keeps its own policy and its own approvals.

## Learn how it works

- [Agentic payments: the two paths](wiki:payments): the full comparison.
- [On-chain wallet (Avalanche): how it works](wiki:agent-wallet) and
  [Payment cards (Stripe): how it works](wiki:card-rail).
