# On-chain wallet setup (Avalanche Fuji)

> **Preview, testnet only.** The spend module and wallet desk are tested and
> one pilot ran on the Fuji test network, but there has been no external
> audit or legal review. Do not point it at real money.

This is path one of [agentic payments](setup:payments): the on-chain wallet
(Agent Wallet) lets an AI agent spend from your own smart account (ERC-4337
/ ERC-7579) on Avalanche within limits you set: per-payment and per-window budgets,
allowed recipients, and anything over a limit waits for you to approve it
with your own flower.

## Before you start

- [Connect two agents](setup:connect-agents) working: the agent reaches the
  wallet desk over a tunnel.
- A test-network smart account with the KEYflower spend module installed:
  follow the [wallet Fuji runbook](repo:contracts/WALLET-FUJI-RUNBOOK.md),
  which also shows a complete `policy.json`.

## 1. The desk's identity and policy

```bash
kf plant -f agent.flower --label shopping-agent
kf wallet info -f agent.flower                 # fingerprint (bytes16 for setSession) and tools
kf wallet policy policy.json -f agent.flower   # validate; prints the policyHash and setSession arguments
```

You (the owner) register the session on-chain with the arguments
`kf wallet policy` printed.

Set `maxIntentTtlSeconds` to `86400` in `policy.json` if requests over a limit should
wait for you for up to a day. Without it they lapse after an hour.

**More than one agent?** Their limits add up. Cap what they spend together with
`setAccountCap` (the [runbook](repo:contracts/WALLET-FUJI-RUNBOOK.md) has the command).

## 2. Run the wallet desk behind a tunnel

```bash
kf mcp serve --relay wss://relay.example.com --room auto --expect @agent \
  --policy tunnel-policy.json -f hub.flower -s hub.session -- \
  kf wallet serve -f agent.flower --policy policy.json --rpc https://api.avax-test.network/ext/bc/C/rpc --owner "<your fingerprint>"
```

The agent gets `wallet_pay`, `wallet_transfer`, `wallet_call` and
`wallet_status`. With `--rpc`, the desk refuses to start unless the on-chain
session is bound to this flower and this exact policy.

The desk also has guards of its own, on from the start:

| Guard | Default | Change it with |
|---|---|---|
| The same payee and `invoiceId` is never paid twice | always | |
| The same payee, asset and amount again needs a second step: the agent must name the earlier payment | within 24 hours | `--repeat-window SEC` (0 is off) |
| Requests that wait for you | at most 10 | `--max-open-requests N` |
| New requests to you in an hour | at most 20 | `--max-requests-hour N` |

They catch honest mistakes and retries, not a clever cheat: an agent that changes the
amount and the invoice number gets past them, and only your limits hold it then.

## 3. Watch it, approve what waits for you

Leave this running on your own machine. It tells you when a request arrives:

```bash
kf wallet review --watch --expect "<desk fingerprint>" --on-request ./notify.sh -- \
  kf mcp connect --connect unix:///tmp/owner.sock -s owner.session
```

`--on-request` is optional: it runs your own program (a desktop notification, a text
message) once for each request that verifies, with the request as JSON on its input.
The agent wrote the `reason` in it, so show it, never run it.

```bash
kf wallet status --policy policy.json          # budgets left, next nonce, pending approvals
kf wallet review -f owner.flower --expect "<desk fingerprint>" -- kf mcp connect --connect unix:///tmp/owner.sock -s owner.session
kf wallet audit --rpc https://api.avax-test.network/ext/bc/C/rpc --policy policy.json
```

`kf wallet review` lists each waiting request, verified against the pinned
desk; add `--approve ID` or `--deny ID` to sign your decision. `kf wallet
audit` checks every on-chain spend against a signed document and exits 2 on
any alert (a spend with no document means a leaked session key).

## 4. The relayer, also on another machine

The relayer holds the agent's session key and submits what the desk signed. On the
desk's machine it only needs the same outbox folder:

```bash
SESSION_KEY=0x... kf wallet relay --rpc https://api.avax-test.network/ext/bc/C/rpc \
  --policy policy.json --expect "<desk fingerprint>" --owner "<your fingerprint>" --watch
```

To keep that key away from the desk, run the relayer somewhere else. Start a desk for
it with `--remote-relayer`, behind its own tunnel, with a tunnel policy that allows
the relayer's peer `wallet_relay_pull` and `wallet_relay_report` and nothing else.
Then add the way to reach it:

```bash
SESSION_KEY=0x... kf wallet relay --rpc https://api.avax-test.network/ext/bc/C/rpc \
  --policy policy.json --expect "<desk fingerprint>" --owner "<your fingerprint>" --watch -- \
  kf mcp connect --relay wss://relay.example.com --room "<room>" -s relay.session
```

## Learn how it works

- [On-chain wallet (Avalanche): how it works](wiki:agent-wallet): the gates between the
  agent and your money.
- [On-chain wallet: status & limits](wiki:agent-wallet-limits) and the
  [roadmap](wiki:agent-wallet-roadmap).
