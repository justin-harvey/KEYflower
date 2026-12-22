# Agent Gateway setup

> **Preview, not audited.** The contracts and the agent desk are tested
> (see [Check your install](setup:check-install)) but have had no external
> audit, and the gateway has not been run on a public testnet. Use test
> networks and test tokens only.

The Agent Gateway lets an AI agent act on a regulated (ERC-3643) token, such
as freezing an address, without ever holding an Ethereum key. The agent asks
an **intent desk** over an encrypted tunnel, the desk signs a post-quantum
intent, a relayer checks that signature before signing anything on-chain,
and big actions wait for human guardians.

## Before you start

- [Connect two agents](setup:connect-agents) working, so the desk can sit
  behind a tunnel.
- A deployed `KeyflowerAgentGateway` contract on a test network: see
  [contracts/README.md](repo:contracts/README.md) and the
  [Fuji runbook](repo:contracts/FUJI-RUNBOOK.md).

## 1. Identities and the desk

```bash
# the agent's post-quantum identity, and the bytes16 to register on-chain
kf plant -f op.flower --label collateral-agent
kf erc3643 info -f op.flower

# run the intent desk as an MCP server (put it behind kf mcp serve for a tunnel)
kf erc3643 serve -f op.flower --chain-id 43113 --gateway 0x... --operator 0x...
```

Each guardian plants a flower too (`kf plant -f guardian1.flower --label ops-lead`)
and registers the bytes16 that `kf erc3643 info` prints. In production the
desk runs behind a tunnel, with a tool policy that names which tools each
peer may call:

```bash
kf mcp serve --relay wss://relay.example --room auto --expect @risk-agent \
  --policy desk-policy.json -f hub.flower -s hub.session -- \
  kf erc3643 serve -f op.flower --chain-id 43113 --gateway 0x... --operator 0x... --desk-policy desk-local.json
```

## 2. Guardians approve, auditors verify

```bash
# guardian signs a post-quantum approval and auditors verify both logs
kf erc3643 approve bundle.json -f guardian.flower --guardian 0x... --reason "cure elapsed" -o g1-approve.json
kf erc3643 verify bundle.json --expect @collateral-agent --event event.json
kf erc3643 verify-approval g1-approve.json --expect @ops-lead --event approved.json
```

## 3. Index and ask questions

```bash
# index on-chain events + verified PQ docs into JSONL (or zgres) and query with citations
kf erc3643 index --rpc https://api.avax-test.network/ext/bc/C/rpc --gateway 0x... --docs ~/.keyflower/erc3643-outbox
kf erc3643 audit "why was 0x... frozen?"
```

The relayer that turns verified bundles into transactions is a dev tool in
[contracts/scripts/relay.mjs](repo:contracts/scripts/relay.mjs); it needs the
contract dependencies (`cd contracts && npm i`).

## Learn how it works

- [Agent Gateway: how it works](wiki:agent-gateway): the four gates and the
  intent flow.
- [Agent Gateway: status & limits](wiki:agent-gateway-limits): what is
  tested, what is not, and the L1 path.
