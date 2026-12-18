# KEYflower Agent Wallet: spend-limited agents (milestone plan)

_Status: PLAN, nothing built. Drafted 2026-12-18._

## The idea in one line

**You keep the wallet. Your agent gets a leash.** An AI agent you talk to over a KEYflower tunnel can pay, transfer and (optionally) trade from a smart account you own. It can only do that within limits the account itself enforces, and it never holds a key that can exceed them.

This is the "trade or pay for me" feature that the ERC-3643 gateway is deliberately *not* (see `ERC3643-AGENT.md`). The gateway lets agents perform admin and compliance actions on someone else's regulated token. The wallet lets an agent spend **your own** funds under **your own** rules.

## What already exists (reuse, don't rebuild)

| Need | Already in KEYflower |
|---|---|
| Talk to the agent securely, from anywhere | Tunnels + MCP over tunnel: ML-KEM-1024 ratchet, pinned ML-DSA-87 peers, blind relay |
| Limit which tools the agent may call | `tunnel/mcp-policy.mjs` deny-by-default allowlist |
| Agent identity with rotation and revocation | ID1 to ID5 (`identity.mjs`) |
| "Agent signs an intent with a reason, policy checks it, chain enforces it" | `agent/erc3643.mjs`: EIP-712 encoder, ML-DSA-87 intent docs, `pqAttestation`, preflight, intent desk, PQ-gated relayer |

What's missing is the wallet side: a smart-account module that enforces spending limits on-chain, plus an approval flow for anything over the limit.

## Design sketch

```
 you (owner)  ◄── KEYflower tunnel: notices, over-limit approval requests ──►  agent
    │                                                                         │
    │ owns                                                                    │ signs ML-DSA-87 spend intent
    ▼                                                                         ▼
 Safe smart account ── module ──►  KeyflowerSpendModule  ◄── relayer (PQ gate, rebuilds EIP-712)
                                     per agent: PQ fingerprint, assets, caps per tx / per window,
                                     payee allowlist, call allowlist (target + selector), expiry,
                                     nonces; over-limit → owner approval; owner revokes instantly
```

- **Within limits:** executes immediately (that's the point of an agent paying for you).
- **Over a limit or to a new payee:** becomes a proposal that the owner approves, ideally with a PQ-signed approval sent back over the tunnel.
- **Kill switches:** the owner (or any listed guardian) can suspend the agent, revoke its PQ fingerprint, or remove the module. The Safe's own owners always stay in full control.

## Milestones

Each milestone is one PR with its own tests, kept green alongside `npm test`, `test:erc3643` and `test:erc3643-evm`.

### M0: Decisions + shared intent core (refactor, no new behavior)
- Decide the open questions below (account base, first chain, first assets).
- Extract the generic parts of `agent/erc3643.mjs` into `agent/intent-core.mjs`: EIP-712 encoder, PQ intent doc sign/verify parameterized by kind and purpose, attestation, event matching, relayer verify. `erc3643.mjs` becomes a thin profile on top.
- **Done when:** all existing ERC-3643 suites pass unchanged (70 / 53) and the shared core has its own vectors.

### M1: Spend intents + local policy (JS only, zero-dep)
- New intent kind `keyflower/agent-spend/v1` (16th ML-DSA-87 domain, registered in `CRYPTO-INVENTORY.md`).
- Actions: `PAY` (native coin), `TRANSFER` (ERC-20, e.g. a stablecoin), `CALL` (allowlisted contract + function selector, with a calldata hash).
- Policy schema: per-asset per-tx cap, per-window cap, payee allowlist, call allowlist, expiry, mandatory reason.
- **Done when:** vectors are pinned from ethers, preflight refuses every out-of-policy case, and the tests are in `npm test`.

### M2: `KeyflowerSpendModule.sol` (on-chain enforcement)
- A Safe module that enforces the M1 policy on-chain: fingerprint binding, caps, allowlists, sequential nonces, deadlines, and write-once proposals (lesson from the gateway).
- Over-limit → proposal → owner approval (Safe owner threshold) → execute.
- Fail closed: suspend, revoke PQ fingerprint, pause.
- **Done when:** end-to-end tests against a real Safe deployment on a local chain, covering budget exhaustion, replay, cross-agent collision, revocation mid-flight and tampered bundles.

### M3: Wallet desk + MCP tools
- `kf wallet serve` exposes `wallet_pay`, `wallet_transfer`, `wallet_call` and `wallet_status` (remaining budget, pending approvals) as MCP tools, behind `kf mcp serve` tunnel policy.
- Outbox bundles + the PQ-gated relayer, generalized from the ERC-3643 relayer.
- **Done when:** a full-pipeline test (agent → tunnel → desk → relayer → module → balance change) passes.

### M4: Owner approvals over the tunnel (PQ-signed)
- Over-limit proposals reach the owner as KEYflower messages; the owner approves with a PQ signature over the intent id (`kf id sign`), committed with the approval.
- This also delivers ERC-3643 roadmap item 1 (PQ-signed guardian approvals), so build it once for both.
- **Done when:** an approval without a valid PQ signature from a pinned owner is rejected, and the CLI approve/deny flow works end to end.

### M5: Testnet pilot
- Deploy on a public testnet (Avalanche Fuji or Base Sepolia) with a real Safe and a testnet stablecoin.
- Runbook: create a Safe, enable the module, register the agent, run the desk + relayer, make a payment within limits and one over-limit approval.
- **Done when:** the runbook is reproduced from scratch by following the doc only.

### M6 (optional, gated): Trading adapter
- One venue only (e.g. a single DEX router function), with the module **decoding** the call to enforce token-in, token-out, max amount and minimum-out (slippage). A selector allowlist alone is not enough.
- Optional oracle sanity check against a price feed.
- **Done when:** the module rejects any swap outside the configured pair, size or slippage, including crafted calldata.

### M7: Hardening and gates (before any real money)
- Fuzz / invariant tests on the module (budgets never exceeded, no execution after revoke).
- Threat-model doc.
- **Third-party audit.**
- **Legal review.** Owner-operated self-custody of your own funds is the target. Spending other people's money, or trading on their behalf, can trigger money-transmission, custody or investment-adviser rules.

## Non-goals
- Custody of anyone else's funds.
- Fiat payment rails (a later adapter could call a payments API from the desk, same intent pattern).
- Trading strategies. The agent decides what to do; this only bounds what it *can* do.
- Making KEYflower core depend on any of this. It stays an optional module with dev-only EVM tooling, like `contracts/`.

## Open decisions (for Justin, at M0)
1. **Account base:** Safe module (recommended: widely used, and the owners/threshold model maps onto approvals) vs. an ERC-4337 / ERC-7579 session-key module (more portable, more moving parts).
2. **First chain:** Avalanche Fuji (matches the ERC-3643 story) vs. Base Sepolia (where most stablecoin payment demos live).
3. **First assets:** native coin + one testnet stablecoin only.
4. **Packaging:** ship inside `keyflower` under `agent/`, or split both agent modules into a separate package (e.g. `@keyflower/agents`) now.
5. **Is M6 (trading) in scope at all,** or are payments enough for v1?
