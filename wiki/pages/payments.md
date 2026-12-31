# Agentic payments: the two paths

KEYflower lets an AI agent spend its owner's money in two very different
ways. Both give the agent a leash: it never holds a key that can go past
the owner's limits, every request it makes is a signed document with a
reason, and anything over a limit waits for the owner's signed approval.
What differs is where the money sits and who enforces the limit.

> **Preview, test money only.** The on-chain wallet is built (M0 to M7) and
> piloted on Avalanche Fuji, unaudited. The card path is in development: C1
> to C3 are built and tested against a local Stripe simulator, and the Stripe
> sandbox is pending. Nothing here touches real money.

## Two paths at a glance

| | Path one: on-chain wallet (Avalanche) | Path two: payment cards (Stripe Issuing) |
|---|---|---|
| Money | AVAX and stablecoins in your own ERC-4337 / ERC-7579 smart account | Dollars in a Stripe Issuing balance, spent through single-use virtual cards |
| Limit enforced by | `KeyflowerSpendModule` on your account; nobody can override it | Stripe's card controls plus KEYflower's real-time authorization webhook |
| Who can be paid | Anyone on-chain: wallets, contracts, services, other agents | Almost any merchant that takes Visa or Mastercard |
| Over a limit | A write-once proposal on-chain, approved later, no time pressure | No card exists until the owner approves |
| Settlement | Seconds, exact amount, final | 1 to 2 days, the amount can differ, disputes exist |
| Post-quantum reach | Channel, intents and an on-chain attestation link | Channel and intents; the card networks are classical |
| Status | Built, piloted on Fuji, unaudited | In development; simulator-tested, sandbox pending |
| Read next | [How it works](agent-wallet.md), [limits](agent-wallet-limits.md), [roadmap](agent-wallet-roadmap.md) | [How it works](card-rail.md), [limits](card-rail-limits.md), [roadmap](card-rail-roadmap.md) |

## What both paths share

The front half is one design, reused:

- **The tunnel.** The agent reaches the desk over a KEYflower MCP tunnel
  (ML-KEM-1024 ratchet, pinned ML-DSA-87 peers, blind relay), so the owner's
  channel to the agent is post-quantum on both paths.
- **No keys for the agent.** The agent holds nothing that can spend. The
  desk holds the agent's ML-DSA-87 identity; the relayer (on-chain) or the
  card issuer (cards) holds the credential that actually moves money.
- **Signed intents.** Every spend is an ML-DSA-87 signed document under its
  own domain (`keyflower/v2/agent-spend` on-chain, `keyflower/v2/agent-card-spend`
  for cards), so a card signature can never be replayed as an on-chain spend or
  the other way round.
- **The same verdicts.** `allow`, `needs-approval` or `refuse`, with the same
  approvable set (new payee, over the per-payment cap, over the window, over
  the shared cap for all agents).
- **Owner approvals with the owner's own key,** pinned, under a separate
  approval domain per path.
- **Kill switches** (suspend an agent, revoke its key, pause everything) and
  a revocation list both paths read.
