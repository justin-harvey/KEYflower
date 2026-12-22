The **ERC-3643 Agent Gateway** lets AI agents act on regulated tokens without
holding the keys to them. Agents can stop harm on their own. Only humans can
restart things or move value. Every action carries a post-quantum signed
record of who asked, why, and on what evidence, committed on-chain when it
happens.

> **Preview module, testnet only, unaudited.** See
> [Agent Gateway: status & limits](agent-gateway-limits.md) before you rely
> on it.

## The problem: a powerful role, held by a hot key, explained by email

ERC-3643 tokens (tokenized funds, bonds, private credit, collateral) have an
*agent* role that can freeze wallets, pause trading, force transfers, mint,
burn and recover lost wallets. Today a person or a multisig holds that power,
and the reason for each action lives in someone's inbox. Handing that power to
an AI agent directly would be reckless. The gateway lets agents do the work
without ever holding the role: the gateway contract is the token's only
agent.

## The rule: agents contain, people release, people move value

| Tier | Actions | What happens |
|---|---|---|
| Containment, immediate | Freeze, partial freeze, pause | Executes in the submitting transaction, still limited by scope, budget and nonce. Stopping harm can't wait for a meeting |
| Release, guardian approval | Unfreeze, unpause | Becomes a proposal; a threshold of human guardians must approve before anything restarts |
| Value, approval and delay | Forced transfer, mint, burn, recover | Guardian approval plus a time delay (1 hour by default, at most 30 days). Governance can tune the delay, but the contract refuses any setting that drops the guardian approval |

The worst a misbehaving or prompt-injected agent can do is freeze or pause
things within its scope and budget. Any single guardian can stop it at once
(suspend the operator, revoke its post-quantum identity, or pause the
gateway). Undoing its freezes is a release action, so it takes an unfreeze
proposal and the guardian threshold, like any other restart.

## Agents send intents, not transactions

An intent is one requested action (token, action, accounts, amount) plus the
agent's reason and evidence. It passes four independent gates: the encrypted,
policy-scoped MCP tunnel ([Agent tunnels](agent-tunnels.md),
[Tool policy reference](tool-policy.md)), the desk's preflight and ML-DSA-87
signature, the verifying relayer, and the on-chain gateway. The full pipeline,
the dual signature that binds the post-quantum document into the EIP-712
request, the action tiers and the safety properties are in the design below.

A fingerprint of the signed document (`pqAttestation`, its keccak256) sits
inside the signed EIP-712 request, and the gateway records it with the action.
So the chain only executes an action whose signature covers the exact
post-quantum document. Years later, anyone holding the event log and the
documents can prove which agent asked, why, and that nobody rewrote the
paperwork.

## Where it fits: machines watch and contain, people decide

Each of these is worked through in the use cases below.

- **Collateral and margin calls.** A risk agent freezes pledged fund shares
  the moment a loan breaches its threshold; a forced transfer to the lender
  waits for the lender and the custodian to approve.
- **Sanctions screening.** A screening agent freezes a confirmed match at
  once, with the screening result as evidence; unfreezing a false positive
  needs compliance sign-off.
- **Incident circuit breaker.** A monitoring agent scoped only to pause and
  freeze can stop a market during an exploit; only humans restart it.
- **Fund operations.** An operations agent reconciles settled cash and
  proposes mints and burns with the settlement attached; the transfer agent
  approves a queue of pre-checked proposals.
- **Lost-wallet recovery.** A servicing agent handles the KYC paperwork and
  proposes the recovery; staff approve the value movement.
- **Decades-long records.** Securities records outlive today's signatures.
  The ML-DSA-87 intent documents keep proving authorship after classical
  keys can be forged.

## What it is not

- **Not a trading or payments agent.** It never spends from anyone's wallet,
  does no swaps, and has no idea of prices. It performs administrative and
  compliance actions on the token itself. For an agent that pays from your
  own account, see [Agent Wallet](agent-wallet.md).
- **Not general crypto.** It only works on ERC-3643 tokens whose issuer has
  deliberately made the gateway their agent and registered each agent with
  specific limits.
- **Not on by default.** Installing KEYflower gives no agent power over
  anything.

## Try it: from a flower to an audited action

```bash
# the agent's post-quantum identity, and the bytes16 to register on-chain
kf plant -f op.flower --label collateral-agent
kf erc3643 info -f op.flower
# run the intent desk as an MCP server (put it behind kf mcp serve for a tunnel)
kf erc3643 serve -f op.flower --chain-id 43113 --gateway 0x... --operator 0x...
# guardian signs a post-quantum approval and auditors verify both logs
kf erc3643 approve bundle.json -f guardian.flower --guardian 0x... --reason "cure elapsed" -o g1-approve.json
kf erc3643 verify bundle.json --expect @collateral-agent --event event.json
kf erc3643 verify-approval g1-approve.json --expect @ops-lead --event approved.json
# index on-chain events + verified PQ docs into JSONL (or zgres) and query with citations
kf erc3643 index --rpc https://api.avax-test.network/ext/bc/C/rpc --gateway 0x... --docs ~/.keyflower/erc3643-outbox
kf erc3643 audit "why was 0x... frozen?"
```

Every `kf erc3643` flag is listed in the [CLI reference](cli.md). The full
setup, the contract, the relayer and the test suites follow below and in
[`contracts/`](../../contracts/README.md).
