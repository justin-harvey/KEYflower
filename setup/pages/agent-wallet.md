# Agent Wallet setup

> **Preview, testnet only.** The spend module and wallet desk are tested and
> one pilot ran on the Fuji test network, but there has been no external
> audit or legal review. Do not point it at real money.

The Agent Wallet lets an AI agent spend from your own smart account (ERC-4337
/ ERC-7579) within limits you set: per-payment and per-window budgets,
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

## 2. Run the wallet desk behind a tunnel

```bash
kf mcp serve --relay wss://relay.example.com --room auto --expect @agent \
  --policy tunnel-policy.json -f hub.flower -s hub.session -- \
  kf wallet serve -f agent.flower --policy policy.json --rpc https://api.avax-test.network/ext/bc/C/rpc --owner "<your fingerprint>"
```

The agent gets `wallet_pay`, `wallet_transfer`, `wallet_call` and
`wallet_status`. With `--rpc`, the desk refuses to start unless the on-chain
session is bound to this flower and this exact policy.

## 3. Watch it, approve what waits for you

```bash
kf wallet status --policy policy.json          # budgets left, next nonce, pending approvals
kf wallet review -f owner.flower --expect "<desk fingerprint>" -- kf mcp connect --connect unix:///tmp/owner.sock -s owner.session
kf wallet audit --rpc https://api.avax-test.network/ext/bc/C/rpc --policy policy.json
```

`kf wallet review` lists each waiting request, verified against the pinned
desk; add `--approve ID` or `--deny ID` to sign your decision. `kf wallet
audit` checks every on-chain spend against a signed document and exits 2 on
any alert (a spend with no document means a leaked session key).

## Learn how it works

- [Agent Wallet: how it works](wiki:agent-wallet): the gates between the
  agent and your money.
- [Agent Wallet: status & limits](wiki:agent-wallet-limits) and the
  [roadmap](wiki:agent-wallet-roadmap).
