# Agent Wallet: threat model (M7)

_Status: 2026-12-21. Testnet only, unaudited. Covers `KeyflowerSpendModule` (`contracts/src/wallet/`), the wallet desk (`agent/wallet-mcp.mjs`), the PQ-gated relayer (`contracts/scripts/wallet-relay.mjs`), the owner tools (`agent/wallet-owner.mjs`, `kf wallet review | approve | deny`) and the Fuji pilot tooling. Plan and milestones: [AGENT-WALLET-PLAN.md](AGENT-WALLET-PLAN.md)._

This document is written for the third-party auditor and for an owner deciding whether to put value behind the module. Every "what stops it" names the code and the test that proves it. Every residual risk is stated, not hidden.

## 1. What we protect

| Asset | Where it lives | Worst outcome |
|---|---|---|
| The account's native coin and tokens | the ERC-7579 smart account | drained beyond the owner's policy |
| The owner's authority | the account's owner key (ECDSA today) | an attacker acts as the owner: everything is lost, the module cannot help |
| The policy's meaning | `setSession` config on-chain, `spendPolicyHash` off-chain | the chain enforces a different policy than the owner signed off on |
| The audit trail | `SpendExecuted` / `SpendProposed` / `ProposalDecided` events + the ML-DSA-87 documents they cite | a spend or approval that cannot be traced to who authorized it |
| The owner's attention | `kf wallet review` queue | flooded, so a real request is missed or rubber-stamped |

## 2. Components and trust boundaries

```
 owner device ──(KEYflower tunnel, ML-KEM-1024 + pinned ML-DSA-87)──► wallet desk (MCP)  ◄── AI agent (LLM)
   owner key (ECDSA, on-chain authority)                               desk flower (ML-DSA-87, signs spend docs)
   owner flower (ML-DSA-87, signs decisions)                           no EVM key, no gas choices
                                                                          │ outbox/*.spend.json (PQ-signed)
                                                                          ▼
                                                     relayer host: verifies the PQ doc against the pinned desk,
                                                     CRL, chain, module, account, live session, previewSpend;
                                                     holds the SESSION KEY (ECDSA) and picks the gas fields
                                                                          │ executeSpend tx   or   UserOp
                                                                          ▼
                                     EntryPoint v0.7 ──► ERC-7579 account ──► KeyflowerSpendModule (policy, caps,
                                                                               allowlists, nonces, gas allowance)
```

Trust boundaries, from least to most trusted:

1. **The AI agent.** Untrusted by design. It can ask the desk for any spend; the desk signs only what the local policy allows or turns into a proposal, and the tunnel policy denies it the owner tools.
2. **The desk host.** Holds the desk flower (ML-DSA-87). Trusted to sign only real requests, but a compromise is bounded: the relayer and the chain still enforce the policy.
3. **The relayer host.** Holds the agent **session key** (ECDSA) and chooses UserOp gas fields. This is the key the chain trusts for in-policy spends, so its compromise is the main on-chain threat (section 4, A3).
4. **The chain.** `KeyflowerSpendModule` + the account + EntryPoint are the enforcement point. Everything above may lie; the module must still hold the line.
5. **The owner key.** Sovereign over the account. Not protected by the module (it can uninstall it).

## 3. Security claims (what the module guarantees on-chain)

With an honest owner key and a correct account, for any holder of an agent session key:

- **C1 Budget.** Autonomous spends never exceed `perTx`, nor push an aligned window past `perWindow` (worst case 2 × `perWindow` across one boundary, by design). Fuzz invariant `BUDGET_CAP`.
- **C2 Allowlists.** PAY / TRANSFER only to allowlisted payees, CALL only to an allowlisted `(target, selector)` with `value <= maxValue`; `approve`, `increaseAllowance`, `setApprovalForAll`, `permit`, `transferFrom` are never agent-callable. Module test sections 3, 11; `VERDICT_ORACLE`.
- **C3 Kill switches.** Nothing executes after `suspendAgent`, `revokePqFingerprint`, `setPaused(true)`, uninstall, or session replacement, including already-approved proposals. `NO_DEAD_EXECUTION`, module test sections 13 and 14, mutant `revocation-ignored-on-approved`.
- **C4 Replay.** Each intent nonce is used once, per agent per account, and survives session replacement and uninstall. `NONCE_MONOTONIC`, mutant `nonce-not-advanced`.
- **C5 Isolation.** One account's sessions, budgets, proposals and decisions never affect another's. Module test section 9, `ACCOUNT_ISOLATION`, mutants `budgets-not-account-scoped`, `owner-sig-unchecked`.
- **C6 Gas (new in M7).** The session-key holder can make the account pay at most the session's **gas allowance** in UserOp fees, in total, whatever the gas fields say and whether the op executes, proposes or reverts. F3: a sponsored op (only through a paymaster the owner allowed) costs the account no gas, and still debits the allowance by the full prefund incl. the paymaster's gas limits, so the same bound caps what a leaked session key can burn from the sponsor. `GAS_BOUND`, module test sections 16-17, mutants `gas-allowance-not-debited`, `paymaster-gas-uncounted`.
- **C7 Over-limit = owner.** Approvable violations (over a cap, new payee, call value over max) become write-once proposals; only the account (directly or by ERC-1271 signature) can approve or deny them. `PROPOSAL_FSM`.
- **C8 All agents together (2026-12-30).** Once the owner sets an account cap (`setAccountCap`), the autonomous spends of all agents of the account together never push an aligned window past it (same 2 × edge as C1). A replaced session, a new cap amount or a reinstall does not reset the count; owner-approved spends count too. Off until set. Fuzz `ACCOUNT_CAP`, module test section 18, mutants `account-cap-not-charged`, `account-cap-per-agent`, `account-cap-reset-by-new-amount`, `account-cap-skips-approved`.

What the module does **not** claim: that a spend was requested by the AI agent, or that an ML-DSA-87 document exists for it. On-chain, `pqAttestation` is only a non-zero commitment (section 4, A3).

## 4. Adversaries

Each entry: capability, what stops it, residual risk.

### A1. A misbehaving or prompt-injected AI agent

- **Can:** call any desk tool the tunnel policy grants, with any arguments, as often as it likes.
- **Stopped by:** the desk's local policy check (M1 `evaluateSpend`) and on-chain session binding before it signs; tool policy denies it `wallet_approvals` / `wallet_decide` (`test/wallet-desk.mjs`, pipeline test sections 2 and 6b); the chain enforces C1 to C7 regardless.
- **Residual:** within policy, the agent can spend the whole budget on allowlisted payees for bad reasons. The `reason` field is signed and logged but not judged. Keep budgets and allowlists tight; the module limits what it *can* spend, not whether the spend is wise.
- **Slowed by (H4):** the desk refuses a second payment with the same payee and invoice ID, and one with the same payee, asset and amount within 24 hours unless the agent names the earlier one (`agent/wallet-guards.mjs`). This stops mistakes and retries. An agent that varies the amount and invoice ID, or that names the earlier payment without cause, gets past it. So does an overcharge. Measured in `contracts/agent-harness/`.
- **Residual:** requests that take the owner's attention (A7 below).

### A2. A compromised desk host

- **Can:** sign any ML-DSA-87 spend document with the desk flower.
- **Stopped by:** the relayer re-checks every document against the pinned desk fingerprint, the live CRL, chain, module, account, nonce and `previewSpend` before gas (`relaySpendBundle`, health link `relayer-gate`); the chain enforces C1 to C7.
- **Residual:** equal to A1, plus a forged audit trail of "reasons". Revoke the desk identity (`kf id revoke`, then `revokePqFingerprint` on-chain).

### A3. A compromised relayer host, or a leaked session key

This is the strongest on-chain adversary short of the owner key.

- **Can:** sign any `SpendIntent` / UserOp as the agent, with any non-zero `pqAttestation`, bypassing the PQ gate entirely. Choose every UserOp gas field. Run its own bundler and pick the fee beneficiary.
- **Stopped by:** everything in section 3. In particular, before M7 nothing bounded C6: see finding F1.
- **Residual:** up to the full policy (C1) plus the gas allowance (C6) until the owner notices and pulls a kill switch. The PQ document trail is absent for such spends (`pqAttestation` points at nothing), which is detected after the fact by `kf wallet audit` / `agent/wallet-audit.mjs` (2026-12-21): it checks every `SpendExecuted` / `SpendProposed.pqAttestation` and every `ProposalDecided.pqApprovalAttestation` against ML-DSA-87 documents it verifies from the desk outbox, raises `UNATTESTED_SPEND`, and exits 2. The health harness runs it on every live pass (`live-pq-attestation`), so detection time is the harness interval.
- **Residual (quantum):** the session key is ECDSA (secp256k1). A future attacker with a cryptographically relevant quantum computer could recover it from any published signature and act as A3. The ML-DSA-87 layer does not change that on-chain; the Avalanche L1 precompile route (ERC-3643 roadmap #2) would.

### A4. A malicious bundler or relayer submitter (without the session key)

- **Can:** reorder, delay, drop or front-run submissions; replay what it saw.
- **Stopped by:** the agent's UserOp signature covers `userOpHash`, so gas fields and calldata cannot be altered (module test section 10: inflated fees are AA24); nonces stop replays (module test section 8); `executeApproved` binds a CALL's calldata through `dataHash`.
- **Residual:** liveness only. A withholding bundler delays spends; the relayer path (`--mode relayer`) is the fallback.

### A5. A hostile payee, token or call target

- **Can:** re-enter the module on receipt, revert, return `false`, burn gas.
- **Stopped by:** state is written before the external call (nonce, budget, proposal status); re-entry with the same intent is refused (module test section 12); a token returning `false` or a non-contract token is `TokenTransferFailed` (section 11); CALL targets are owner-allowlisted.
- **Residual:** an allowlisted CALL target is trusted with its selector and any arguments (the module checks `target`, `selector`, `value`, not the arguments). Allowlist only calls whose every argument is safe for the agent to choose. A reverting target makes a UserOp revert in execution, which costs gas: bounded by C6 since M7.

### A6. A network attacker (tunnel, RPC, relay server)

- **Can:** observe and tamper with tunnel traffic, serve lying RPC responses to the desk or relayer.
- **Stopped by:** the tunnel's ML-KEM-1024 ratchet with pinned ML-DSA-87 peers and the blind relay (see `CRYPTO.md`, `WIRE-FORMAT.md`); the chain is authoritative, so a lying RPC can at worst make the relayer submit something that reverts (relayer path: the relayer's gas) or skip a preflight.
- **Residual:** a lying RPC can hide a pending proposal from `kf wallet review`. Use an RPC you trust, or two.

### A7. Owner-attention attacks

- **Can:** A1 to A3 can create many over-limit proposals; each one is a request in the owner's queue.
- **Could, until 2026-12-27:** cut the owner off, because a page of requests over 512 KiB ended the owner's tunnel (SF-15). Pages are now limited by size.
- **Slowed by (H4):** the desk signs nothing more when 10 requests wait for the owner or 20 were made in the last hour, and it doesn't simply repeat one the owner denied. This holds A1. It does not hold A2 or A3, who don't need the desk's consent.
- **Stopped by:** proposals cost the proposer gas (relayer path: the relayer; UserOp path: the gas allowance, C6); each needs a fresh nonce; the owner can suspend the agent.
- **Residual:** no on-chain rate limit on proposals. `kf wallet review --watch --on-request` tells the owner about each verified request once, so many requests mean many messages. An owner who approves without reading defeats C7.

### A8. A compromised owner device or owner key

- **Can:** everything. The account owner is sovereign: approve any proposal, change any policy, uninstall the module.
- **Stopped by:** nothing in this module, by design.
- **Residual:** device signatures (`kf wallet approve` typed data signed on the owner's device) remain the strongest path. For an always-on relayer, use the F4 decision co-signer (`setDecisionCoSigner`, relayer `CO_SIGNER_KEY`): the account accepts it only for module decisions, it can always DENY, it can APPROVE only within a per-asset allowance the owner sets (debited per approval), rotation voids its old signatures (serial in the EIP-712 type), and uninstall voids it (generation). A stolen co-signer key plus a rogue agent moves at most that allowance over the agent's own budget. The legacy `ownerSigner` (an owner key on a server) still works but is discouraged.

### A9. Implementation bugs (module, account, EntryPoint)

- **Mitigated by:** the 296-check module suite against the real EntryPoint v0.7 and OpenZeppelin 5.4 `AccountERC7579`; the stateful fuzzer with twelve invariants (incl. F4 `COSIGNER_BOUND`, and F3 sponsored UserOps) and an independent shadow model (`contracts/health/wallet-fuzz.mjs`, 3 seeds × 250 steps per gate run); nineteen mutants of realistic bugs, all caught (up to 3 seeds each) (`npm run test:wallet-mutants`); the persistent health harness (`npm run health`).
- **Residual:** no third-party audit yet; `TestERC7579Account` is a test account, production needs an audited ERC-7579 account (Safe7579, Kernel, Nexus); a second, independent property engine (Foundry / Echidna) is optional and not done.

## 5. Findings

| # | Finding | Severity | Status |
|---|---|---|---|
| F1 | **UserOp fee extraction.** The session-key holder chose `preVerificationGas`, gas limits and fees freely; the account paid the prefund. Proof of concept on the real EntryPoint: one in-policy 0.001 AVAX payment under a 0.02 AVAX/hour budget cost the account 3.31 AVAX, paid to the bundler beneficiary the attacker named. The whole native balance was reachable. | Critical (pre-M7) | **Fixed in M7**: per-session gas allowance, debited in validation (C6); module test section 16 replays the attack and it is refused (`GasAllowanceExceeded`) |
| F2 | **Execution-phase revert loop.** A too-far deadline (`DEADLINE_TOO_FAR`) or the session-expiry second passed time-free validation and reverted in execution; the intent nonce was never consumed, so the same op could be resent forever at the account's cost. Also any target that reverts. | High (pre-M7) | **Fixed in M7**: `validAfter = deadline - maxIntentTtl`, `validUntil = min(deadline, expiresAt - 1)` make the EntryPoint refuse those for free; every other execution revert is bounded by the allowance (the debit is a validation write that survives an execution revert). Fuzz `GAS_BOUND` + mutants `gas-allowance-not-debited`, `validity-window-dropped` |
| F3 | **Paymaster ops.** A paymaster's `postOp` can charge the account outside the allowance (for example an ERC-20 paymaster with an allowance the owner granted elsewhere). | Medium | **Fixed in M7**: agent UserOps with `paymasterAndData` are refused (`PaymasterNotAllowed`). **Follow-up shipped 2026-12-21**: per-account paymaster allowlist (`setAgentPaymaster`, `isAgentPaymaster`, event `AgentPaymasterSet`, generation-bound so uninstall voids it); any other paymaster, or a `paymasterAndData` under 52 bytes, is still refused in validation; `maxGasCost` counts the paymaster's verification + postOp limits. **Residual:** allowing a paymaster trusts its `postOp`; allow only a pure sponsor, never an ERC-20 paymaster holding an allowance from the account. Module section 17, pipeline 6a, rehearsal 6c, fuzz (sponsored ops in `VERDICT_ORACLE` / `VALUE_CONSERVATION` / `GAS_BOUND`), mutants `paymaster-allowlist-ignored`, `paymaster-gas-uncounted`. Not yet deployed to the Fuji pilot |
| F4 | The decision relayer's `ownerSigner` co-signer is an owner key on a server. | Medium | **Fixed 2026-12-21**: scoped decision co-signer (`setDecisionCoSigner`, `decideProposalByCoSigner`, EIP-712 `SpendCoSignerDecision` with a rotation serial, per-asset approval allowance, generation-bound, never an agent). Relayer prefers device signature, then `CO_SIGNER_KEY`, then the legacy `OWNER_KEY`. Module tests section 7c, pipeline 6c, Fuji rehearsal 6b, fuzz invariant `COSIGNER_BOUND` + mutants `cosigner-allowance-not-debited`, `cosigner-survives-reinstall`, `cosigner-may-be-agent`. Not yet deployed to the Fuji pilot (needs a module redeploy) |
| F5 | On-chain enforcement does not verify ML-DSA-87; a leaked session key spends without any PQ document (A3). | Medium (by design today) | **Detected** since 2026-12-21 (F8 indexer, `live-pq-attestation` health probe). Prevention still open: enforce on an Avalanche L1 with the ML-DSA-87 precompile |
| F6 | Owner UserOps sign the raw `userOpHash`; no hardware-wallet path. | Low | Open (M5 follow-up) |
| F7 | ERC-7562: the M7 allowance write in validation is to account-associated storage (`_sessions[agent][account]`, allowed by STO-021 for a deployed sender), but no public bundler has traced the module yet. | Medium (liveness) | Open: M5 public-bundler trace (needs a Pimlico / Alchemy key) |
| F8 | No wallet event indexer cross-checks `SpendExecuted.pqAttestation` against the desk outbox. | Low | **Fixed 2026-12-21**: `agent/wallet-audit.mjs` + `kf wallet audit` (all 13 module events of that day, append-only event cache, resumable adaptive-span scan; alerts `UNATTESTED_SPEND`, `ATTESTATION_MISMATCH`, `UNATTESTED_DECISION`, `DECISION_MISMATCH`, `EXECUTED_WITHOUT_APPROVAL`; warns on direct owner approvals with no PQ decision). Pipeline section 9 replays a leaked-key spend and catches it; live Fuji pilot audits 2/2 spends attested |
| F9 | Fixed aligned windows allow 2 × `perWindow` across one boundary. | Low (documented since M1) | Accepted |
| F10 | The first Fuji pilot module (`0x8e08…046a`, deployed 2026-12-21 before M7) has F1 and F2. | Testnet only | **Closed 2026-12-21**: its agent session is suspended (tx `0x4a7060f4…`); the pilot was redeployed with the M7 module (`0x9c272d0b…1e66`) and re-run, see BACKLOG.md |
| F11 | **Budgets add up.** Limits were per agent only: two agents with 100 a day each could move 200 of the account's money, and two leaked session keys likewise. | Medium | **Fixed 2026-12-30** (local; not yet on the Fuji pilot, needs a redeploy): optional account cap, C8. **Residual:** off until the owner sets it; a co-signer (F4) can approve past it within its own allowance; two desks can sign at the same moment, then the module lets one through and makes the other a proposal |
| F12 | **Requests lapsed before the owner could answer.** An over-limit request used the 5-minute lifetime of an ordinary payment. And a spend signed as within limits that the module made a proposal was missing from `wallet_approvals`, and `wallet_decide` refused it. | Low (availability) | **Fixed 2026-12-30**: requests stay open for a day (`--approval-ttl`), at most the policy's `maxIntentTtlSeconds`; every proposal is listed and can be decided. **Residual:** a spend that became a proposal through a race keeps its short lifetime; the agent can ask again and then gets the long one |

## 6. Gas allowance: how to size it

The module debits each agent UserOp's **worst case**, `(verificationGasLimit + callGasLimit + preVerificationGas) × maxFeePerGas`, not what it actually cost; the refund of the difference goes to the account's EntryPoint deposit, not back into the allowance. With the relayer's defaults (1.5M + 1.5M + 60k gas) at 3 gwei that is 0.00918 AVAX per op, while a typical op costs far less. So:

- `allowance ≈ expected agent UserOps × relayer default gas × the maxFeePerGas you expect`, plus headroom.
- When it runs out, agent UserOps fail validation (free) and the relayer refuses before signing (`gas allowance: this UserOp may cost up to …`). The relayer path still works (the relayer pays). Top up with `setGasAllowance(agent, wei)` (absolute, not additive; Fuji CLI: `deploy-wallet-fuji.mjs gas-allowance --agent 0x… --avax N`).
- A policy without `gasAllowance` gives 0: the agent can only spend through the relayer path. That is the safe default.

## 7. Out of scope

Custody of other people's funds, trading (M6), fiat rails, the security of the LLM itself, and the owner's own key management. Legal review (money transmission, custody, adviser rules) is a separate M7 gate.
