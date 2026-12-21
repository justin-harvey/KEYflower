# KEYflower Agent Wallet: spend-limited agents (milestone plan)

_Status: M0 to M4 complete (2026-12-20); ready for M5 (Fuji pilot)._

## The idea in one line

**You keep the wallet. Your agent gets a leash.** An AI agent you talk to over a KEYflower tunnel can pay and transfer from an ERC-4337 / ERC-7579 smart account you own. It can only do that within limits the account's session-key module enforces on-chain, and it never holds a key that can exceed them.

This is the "pay or transfer for me" feature that the ERC-3643 gateway is deliberately *not* (see `ERC3643-AGENT.md`). The gateway lets agents perform admin and compliance actions on someone else's regulated token. The wallet lets an agent spend **your own** funds under **your own** rules.

## Locked M0 decisions (2026-12-20)

1. **Account base:** **ERC-4337 / ERC-7579 session-key module** (`KeyflowerSpendModule`) — portable across ERC-7579 smart accounts (Safe7579, Kernel, Nexus, etc.) via standard validator/executor module interfaces (`IERC7579Module`, `IERC7579Validator`, `IERC7579Executor`) and ERC-4337 `EntryPoint` v0.7 `UserOperation` validation.
2. **First testnet:** **Avalanche Fuji** (`chainId: 43113`), matching the ERC-3643 gateway and `contracts/FUJI-RUNBOOK.md`.
3. **First assets:** Native coin (AVAX) + one testnet ERC-20 stablecoin only.
4. **Packaging:** Ship inside `keyflower` under `agent/` (zero-dependency JS core + `kf wallet` CLI; dev-only Solidity/EVM tooling under `contracts/`).
5. **M6 (trading adapter):** **Deferred out of v1.** Payments (`PAY` / `TRANSFER` / `CALL`) are the complete v1 scope.

## What already exists (reuse, don't rebuild)

| Need | Already in KEYflower |
|---|---|
| Talk to the agent securely, from anywhere | Tunnels + MCP over tunnel: ML-KEM-1024 ratchet, pinned ML-DSA-87 peers, blind relay |
| Limit which tools the agent may call | `tunnel/mcp-policy.mjs` deny-by-default allowlist |
| Agent identity with rotation and revocation | ID1 to ID5 (`identity.mjs`) |
| "Agent signs an intent with a reason, policy checks it, chain enforces it" | `agent/intent-core.mjs` + `agent/erc3643.mjs`: generic EIP-712 encoder, ML-DSA-87 doc sign/verify, `pqAttestation`, event matching, PQ-gated relayer |

What's missing is the wallet side: spend-intent schemas, an ERC-4337 / ERC-7579 spend module enforcing limits on-chain, and an owner approval flow for anything over the limit.

## Design sketch

```
 you (owner)  ◄── KEYflower tunnel: notices, over-limit approval requests ──►  agent
    │                                                                         │
    │ owns                                                                    │ signs ML-DSA-87 spend intent
    ▼                                                                         ▼
 ERC-7579 smart account ◄── validator/executor ──  KeyflowerSpendModule  ◄── relayer / bundler (PQ gate, rebuilds EIP-712)
   (via ERC-4337 EntryPoint v0.7)                    per agent: PQ fingerprint, session key, assets,
                                                     caps per tx / per window, payee allowlist,
                                                     call allowlist (target + selector), expiry,
                                                     nonces; over-limit → owner approval; instant revoke
```

- **Within limits:** validates as an ERC-7579 session key and executes immediately (that's the point of an agent paying for you).
- **Over a limit or to a new payee:** becomes a write-once proposal that the owner approves, with a PQ-signed approval sent back over the KEYflower tunnel.
- **Kill switches:** the account owner (or any listed guardian) can suspend the agent, revoke its PQ fingerprint, pause the module, or uninstall the module from the smart account. The account's own owner always stays in full control.

## Milestones

Each milestone is one PR with its own tests, kept green alongside `npm test`, `test:intent-core`, `test:erc3643`, and `test:erc3643-evm`.

### M0: Decisions + shared intent core (refactor, no new behavior)
- Lock the M0 decisions above (ERC-4337 / ERC-7579 module, Avalanche Fuji, native + 1 stablecoin, `agent/` packaging, M6 deferred).
- Extract the generic parts of `agent/erc3643.mjs` into `agent/intent-core.mjs`: EIP-712 encoder, PQ intent doc sign/verify parameterized by kind and purpose, attestation, event matching, L1 PQ helpers, and relayer bundle verification. `erc3643.mjs` becomes a thin profile on top.
- **Done when:** all existing ERC-3643 suites pass unchanged and `agent/intent-core.mjs` has its own pinned vectors in `test/intent-core.mjs` wired into `npm test`.

### M1: Spend intents + local policy (JS only, zero-dep)
- New intent kind `keyflower/agent-spend/v1` (19th ML-DSA-87 domain, registered in `CRYPTO-INVENTORY.md`).
- Actions: `PAY` (native coin), `TRANSFER` (ERC-20, e.g. a stablecoin), `CALL` (allowlisted contract + function selector, with a calldata hash).
- Policy schema: per-asset per-tx cap, per-window cap, payee allowlist, call allowlist, expiry, mandatory reason.
- **Done when:** vectors are pinned from ethers, preflight refuses every out-of-policy case, and the tests are in `npm test`.
- **Shipped (2026-12-20):** `agent/wallet.mjs` (export `./agent/wallet`), `test/wallet-agent.mjs` (126 checks, `npm run test:wallet`, in `npm test` §1). What M2 must mirror exactly:
  - **EIP-712:** domain `KEYflower Spend Module` / `1` / chainId / module; struct `SpendIntent(address account,address agent,uint8 action,address asset,address to,uint256 amount,bytes4 selector,bytes32 dataHash,bytes32 pqAttestation,uint64 nonce,uint64 deadline)`. `account` is in the struct because one module instance serves many smart accounts.
  - **Shapes:** `PAY` = native asset, payee, amount > 0, no calldata. `TRANSFER` = ERC-20 asset, payee, amount > 0, executes `transfer(to, amount)`. `CALL` = native value only, target, `selector` = first 4 bytes of calldata, `dataHash` = keccak256(calldata), calldata at most 8 KiB.
  - **Execution:** ERC-7579 `execute(bytes32(0), abi.encodePacked(target, value, callData))` (single call, default exec type); helpers `executionCall`, `erc7579SingleExecution`, `encodeErc7579ExecuteCalldata`.
  - **Never agent-callable** (refused in intents and in policies): `approve`, `increaseAllowance`, `setApprovalForAll`, EIP-2612 `permit`, `transferFrom`; any call to the smart account or the module itself; a `CALL` to a budgeted token (must use `TRANSFER`, so caps can't be bypassed).
  - **Policy verdicts:** `allow` (execute now), `needs-approval` (only approvable violations: `OVER_PER_TX`, `OVER_WINDOW`, `PAYEE_NOT_ALLOWED`, `CALL_VALUE_OVER_MAX`, which become owner proposals), `refuse` (any hard violation: chain/module/account/agent mismatch, session expired, deadline passed or beyond the TTL / session, missing reason, unbudgeted asset, call not allowlisted, nonce mismatch).
  - **Windows:** fixed and aligned, window index = `floor(t / windowSeconds)`. Cheap to mirror exactly on-chain; the documented worst case is 2 × `perWindow` across one window boundary.
  - **Policy id:** `spendPolicyHash` = keccak256(canonical(normalized policy)) for the module to commit to.

### M2: `KeyflowerSpendModule.sol` (ERC-4337 / ERC-7579 on-chain enforcement)
- An ERC-7579 validator + executor module (compatible with ERC-4337 `EntryPoint` v0.7) that enforces the M1 policy per smart account and per agent session: PQ fingerprint binding, caps, fixed aligned windows (M1 semantics), allowlists, sequential nonces, deadlines, and write-once proposals (lesson from the gateway).
- Over-limit → proposal → owner approval (direct owner tx or ERC-1271 / EIP-712 owner signature) → execute via the smart account.
- Fail closed: suspend agent, revoke PQ fingerprint, pause account policy, or uninstall module (`onUninstall`).
- **Done when:** end-to-end tests against a real ERC-4337 `EntryPoint` + ERC-7579 smart account on a local chain cover in-limit UserOp execution, budget exhaustion, replay, cross-account/cross-agent isolation, revocation mid-flight, uninstall cleanup, and tampered bundles.

- **Shipped (2026-12-20):** `contracts/src/wallet/KeyflowerSpendModule.sol` (15,558 B runtime), `contracts/test/wallet-module.test.mjs` (176 checks, `cd contracts && npm run test:wallet`, also in `cd contracts && npm test`; root `npm run test:wallet-evm`), M2 wire helpers in `agent/wallet.mjs` (pinned ethers vectors: `test/wallet-agent.mjs` §7, 150/150).
  - **Test stack (decided):** the real, unmodified ERC-4337 **EntryPoint v0.7.0** (`@account-abstraction/contracts@0.7.0`) + **OpenZeppelin Contracts 5.4 `AccountERC7579`** as the independent ERC-7579 account (`contracts/test/wallet/TestERC7579Account.sol`; only owner-side adaptations: v0.7 `entryPoint()`, ECDSA owner as native signer). OZ 5.4 needs solc >= 0.8.26 and Cancun (`MCOPY`), so the wallet stack builds with solc 0.8.28 / `evmVersion: cancun` (`scripts/compile-wallet.mjs`, `npm:solc@0.8.28` alias) and runs on in-process **Hardhat Network (EDR)**, chainId 43113, hardfork cancun (`contracts/hardhat.config.cjs`). Avalanche C-Chain runs the Cancun opcodes since Etna (ACP-131). The gateway keeps solc 0.8.24 / paris / Ganache unchanged.
  - **Two spend paths, one policy check (`_spend`).** ERC-4337: UserOp `callData` = `account.execute(0, module ‖ 0 ‖ executeUserOpSpend(intent, data))`; the session key signs EIP-712 `SpendUserOperation(bytes32 intentId, bytes32 userOpHash)` so the gas fields are bound (a bundler cannot inflate fees against the account's prefund). Relayer: anyone submits `executeSpend(intent, data, sig)` with the agent's signature over the `SpendIntent` digest. Execution goes through `executeFromExecutor` with the M1 single-call encoding.
  - **ERC-7562-shaped validation.** `validateUserOp` reads only account-associated storage (account is always the innermost mapping key) and never reads `TIMESTAMP`: it checks the session, nonce, attestation, allowlists and per-tx caps, and returns `validUntil = min(deadline, session expiry)`. TTL and window caps run in the execution phase. Hard violations revert in validation, so the account pays nothing for them.
  - **Verdicts are M1's.** `previewSpend` returns a bitmask with bit i = `SPEND_VIOLATIONS[i]` (16 on-chain codes; the module adds `NO_SESSION`, `SESSION_SUSPENDED`, `PQ_REVOKED`, `ACCOUNT_PAUSED`, `PQ_ATTESTATION_MISSING`). `APPROVABLE_MASK` == M1's approvable set. The test runs 13 scenarios through both `evaluateSpend` and `previewSpend` and requires identical masks and decisions.
  - **Proposals:** approvable violations write a write-once proposal (nonce consumed, nothing moves). The owner approves as the account (`approveProposal`) or by EIP-712 `SpendApproval(account, intentId)` checked through the account's ERC-1271 (`approveProposalBySig`); anyone then calls `executeApproved`. Approved spends count against the window. A proposal is void if its session was re-registered, suspended, PQ-revoked, paused or uninstalled, or its deadline passed.
  - **Kill switches:** `suspendAgent`, `revokePqFingerprint` (permanent per account, survives reinstall), `setPaused`, and `onUninstall` (bumps the account generation: every session and approved proposal is void, even with the executor still installed). Agent nonces survive re-registration and uninstall, so no old intent can replay.
  - **Session keys never sign for the account:** `isValidSignatureWithSender` always returns `0xffffffff` (no Permit2 / off-chain approval escapes).
  - **Known limits (carried to M7):** an agent can still burn the account's gas with UserOps that pass validation but fail a time rule at execution (TTL, expiry race) or that create proposals; the owner's answer is suspend / revoke. ERC-7562 compliance is by construction, not yet traced by a real bundler (M5 on Fuji). `ProposalExists` is unreachable while nonces are sequential (kept as defense in depth). Fixed windows allow up to 2 × `perWindow` across a boundary (as documented in M1).

### M3: Wallet desk + MCP tools
- `kf wallet serve` exposes `wallet_pay`, `wallet_transfer`, `wallet_call`, and `wallet_status` (remaining budget, pending approvals) as MCP tools, behind `kf mcp serve` tunnel policy.
- Outbox bundles + the PQ-gated relayer/bundler helper, generalized from the ERC-3643 relayer.
- **Done when:** a full-pipeline test (agent → tunnel → desk → relayer → module → smart-account balance change) passes.

- **Shipped (2026-12-20):** zero-dep `agent/wallet-mcp.mjs` (desk + async stdio MCP, export `./agent/wallet-mcp`), `agent/wallet-chain.mjs` (read-only JSON-RPC view of the module, export `./agent/wallet-chain`), `agent/wallet-cli.mjs` (`kf wallet info | policy | serve | status | verify`), and the ethers dev-tool relayer `contracts/scripts/wallet-relay.mjs`. Tests: `test/wallet-desk.mjs` (98 checks, `npm run test:wallet-desk`, in `npm test` §1) and `contracts/test/wallet-pipeline.test.mjs` (50 checks, `cd contracts && npm run test:wallet-pipeline`, also in `npm run test:wallet` and `npm test` there).
  - **Who holds what.** The LLM agent holds no key. The desk (`kf wallet serve -f agent.flower --policy policy.json`) holds the agent's ML-DSA-87 identity, the one bound on-chain as the session's `pqFingerprint`. The relayer holds the EVM session key (KMS / HSM in production) and signs EIP-712 only for a document it has verified. Same split as the ERC-3643 desk + relayer.
  - **Desk verdicts are M1's.** `refuse` signs nothing and consumes no nonce. `needs-approval` (only approvable violations) is signed and queued, and becomes a write-once proposal when relayed. `allow` is signed and queued for immediate execution. The agent never chooses its nonce. `wallet_status` reports per-asset spent / remaining / max next spend, window end, payees, calls, pending approvals (with on-chain proposal status) and recent bundles with their fate.
  - **On-chain gate (`--rpc`).** Before signing, the desk requires the on-chain session to be active, bound to this desk's bytes16 fingerprint and committed to this exact `spendPolicyHash`. It takes the nonce from the chain and merges the module's `previewSpend` verdict (pause, PQ revocation, real window spend) with the local one. `kf wallet serve --rpc` exits before serving MCP if the session does not match. The preview runs at the chain's nonce with a placeholder attestation, so nothing is signed for a spend that is then refused.
  - **Nonces without a chain.** The relayer leaves each bundle in `outbox/sent`, `outbox/proposed` or `outbox/rejected`. A bundle that can never land (rejected, or expired while unsubmitted) blocks every later nonce, so the desk reuses the first dead nonce. With `--rpc` it walks forward from the chain's nonce over still-live queued bundles.
  - **Relayer gate order (all before gas):** ML-DSA-87 doc vs the pinned agent fingerprint, chain, module, the session key's address, deadline and a live CRL (`verifyRelayerBundle`), plus a header match. Then the on-chain session: active, same bytes16 fingerprint, not paused, not PQ-revoked, nonce equal, and optionally the policyHash of a given policy file. Then `previewSpend`, which must not be `refuse`. Only after that does it rebuild the EIP-712 data, sign and submit (`executeSpend`, or a UserOp whose `SpendUserOperation` signature binds the gas fields). Two modes: `relayer` (the relayer pays gas) and `userop` (the account pays through the EntryPoint).
  - **The tunnel decides which tools a peer even sees work.** The pipeline test gives the agent `wallet_status` / `wallet_pay` / `wallet_transfer` and denies `wallet_call` in `kf mcp serve --policy`. The denial never reaches the desk, and no reason text or payee address crosses the wire in the clear.
  - **Known limits (carried forward):** the desk and the relayer share the outbox directory (same host or a synced folder). The ERC-3643 desk still has its own sync MCP stdio loop (a candidate to fold into the wallet desk's async one). Over-limit approvals were the owner's on-chain `approveProposal` / `approveProposalBySig` only (PQ-signed approvals over the tunnel shipped in M4). Real-bundler ERC-7562 tracing stays with M5.

### M4: Owner approvals over the tunnel (PQ-signed)
- Over-limit proposals reach the owner as KEYflower messages; the owner approves with a PQ signature over the spend intent id (reusing the `erc3643-approval` PQ approval pattern shipped for ERC-3643 roadmap item 1).
- **Done when:** an approval without a valid PQ signature from a pinned owner is rejected, and the CLI approve/deny flow works end to end.

- **Shipped (2026-12-20):** new 20th ML-DSA-87 domain + owner decision docs in `agent/wallet.mjs`, desk tools in `agent/wallet-mcp.mjs`, the owner side `agent/wallet-owner.mjs` (export `./agent/wallet-owner`), `kf wallet review | approve | deny` + `kf wallet serve --owner` + `kf wallet verify` for decisions (`agent/wallet-cli.mjs`), on-chain `decideProposalWithPq` / `decideProposalBySig` in `KeyflowerSpendModule.sol` (16,523 B runtime), and the decision relayer `relayDecisionBundle` / `processDecisionOutbox` in `contracts/scripts/wallet-relay.mjs` (CLI: `--owner FPR`, optional `OWNER_KEY`). Tests: `test/wallet-agent.mjs` **189/189** (+39: pinned ethers vectors, domain separation), `test/wallet-desk.mjs` **156/156** (+58: desk gate, owner CLI), `contracts/test/wallet-module.test.mjs` **194/194** (+18: on-chain decisions), `contracts/test/wallet-pipeline.test.mjs` **84/84** (+34: owner over their own tunnel, relayer gates, CLI hardware-wallet path).
  - **Domain decision (made by Claude):** a new domain `keyflower/v2/agent-spend-approval\n` (kind `keyflower/agent-spend-approval/v1`, decisions `APPROVE` / `DENY`), not a reuse of `erc3643-approval`. The pattern is reused (intent-core `signPqDocument` / `verifyPqDocument` / `verifyRelayerBundle`); the domain is not, because the fields (module + account + agent, not gateway + guardian) and the consequences differ, and one signature must never be presentable as the other. Tests prove both directions fail, including a guardian approval re-labelled with the new kind (different signing prefix).
  - **Flow.** The agent's over-limit spend lands as an on-chain proposal (M3). The desk, started with `--owner <fingerprint>`, offers `wallet_approvals` (each request is the agent's own ML-DSA-87-signed spend bundle) and `wallet_decide`. The tunnel's tool policy gives these to the owner's peer only (and denies that peer the spend tools); the agent's peer is denied them. The owner verifies every request against the **pinned agent desk** (`kf wallet review --expect`), signs APPROVE / DENY over the intent id with their own flower on their own machine (valid no longer than the spend itself), and submits it. The desk verifies against the **pinned owner** (CRL, chain, module, account, agent, unexpired, its own needs-approval spend, on-chain proposal still open, write-once) and queues a decision bundle in `outbox/decisions/`.
  - **On-chain citation.** `decideProposalBySig(account, intentId, approve, pqApprovalAttestation, ownerSig)` checks the account's ERC-1271 over EIP-712 `SpendDecision(address account,bytes32 intentId,bool approve,bytes32 pqApprovalAttestation)`; `decideProposalWithPq` is the owner's own call as the account. A zero attestation reverts (`PqApprovalAttestationMissing`). `ProposalDecided(account, intentId, approve, pqApprovalAttestation, bySignature)` links each decision to the PQ document that authorized it; `ProposalApproved` / `ProposalRejected` still fire. DENY works on Pending or Approved (the owner can change their mind before execution), and a denied proposal can never be approved or executed.
  - **Decision relayer gate order (all before gas):** pinned owner fingerprint required; ML-DSA-87 doc vs that pin, chain, module, deadline, live CRL; header match (intent id, decision, attestation, decision digest); on-chain proposal exists for that agent, is Pending (or Approved, for DENY), not past its deadline; the owner's PQ identity is not the agent session's own. Then the owner's EVM signature: from the bundle (collected on the owner's device from the `kf wallet approve` typed data), or from `ownerSigner`, a PQ-gated co-signer that signs only the `SpendDecision` it rebuilt from the verified doc. It simulates `decideProposalBySig` and refuses on revert, then sends; for APPROVE it executes (`executeApproved`, a CALL's calldata from the agent's verified spend bundle, bound on-chain by `dataHash`). A decision whose spend is still unrelayed waits for a later pass.
  - **Honest limits.** The ML-DSA-87 check on the owner's decision is off-chain (desk + relayer, both pinned); on-chain the authority is still the account's own ERC-1271 owner key, so this does not make an ECDSA-owned account quantum-safe. What it adds: an authenticated, end-to-end post-quantum approval channel (a compromised desk host, relayer host or tunnel cannot invent or alter an approval the co-signer will act on), and an on-chain audit link from each decision to its PQ document. Verifying the owner's ML-DSA-87 signature on-chain needs the Avalanche L1 precompile route (as for ERC-3643 roadmap #2); candidate for after M5. The plain `approveProposal` / `approveProposalBySig` / `rejectProposal` stay: the account owner is sovereign over their own account anyway. The `ownerSigner` co-signer holds an owner key and is therefore a hot key; prefer device signatures, or give the co-signer a key the account accepts only for module decisions (M7 threat model).

### M5: Testnet pilot (Avalanche Fuji)
- Deploy on **Avalanche Fuji** (`chainId: 43113`) with an ERC-7579 smart account, `EntryPoint` v0.7, and a testnet stablecoin.
- Runbook: deploy/configure the smart account, install `KeyflowerSpendModule`, register the agent session, run the desk + relayer, make a payment within limits and one over-limit approval.
- **Done when:** the runbook is reproduced from scratch by following the doc only.
- **Shipped, agent side (2026-12-21, branch `agent-wallet/m5`):** `contracts/scripts/deploy-wallet-fuji.mjs` (`plan` / `deploy` / `install` / `policy-template` / `session` / `verify` / `sign-decision` / `kill-switch`; self-bundled owner UserOps against the canonical EntryPoint v0.7 `0x0000000071727De22E5E9d8BAf0edAc6f37da032`, confirmed live on Fuji; manifest `keyflower/agent-wallet-deployment/v1`; refuses mainnet `43114`), `contracts/test/wallet/PilotStablecoin.sol` (owner-only mint, no fail switch), `contracts/WALLET-FUJI-RUNBOOK.md`, and `contracts/test/wallet-fuji-rehearsal.test.mjs` (35 checks: the runbook's commands as child processes against a real `hardhat node` JSON-RPC). The runbook's bash was also walked by hand against a local node. Found and fixed: the relayer CLI reused a cached nonce when it sent `decideProposalBySig` and `executeApproved` back to back (now an ethers `NonceManager`). `plan` against live Fuji: ok, fees about 170 wei. **Fuji run (2026-12-21):** steps 2-8 ran on Fuji unchanged: module `0x8e085f2e7b2154b424271baa765ad9320c21046a`, account `0x758096f77253fca52f5d16189f835bd657ef257f`, in-limit payment `0xe458c291…`, over-limit proposal `0xee69d91a…`, owner approval + execute `0x6b044565…` / `0x0a41ec1c…` (tx hashes in full in BACKLOG.md). **Still open:** an independent run from the doc alone, and a public bundler accepting the agent UserOp (the ERC-7562 trace).

### M6 (deferred past v1): Trading adapter
- Single-venue DEX adapter with on-chain calldata decoding to enforce token-in, token-out, max amount, and minimum-out (slippage) plus optional oracle sanity check. Explicitly deferred out of v1 so v1 ships cleanly for payments.

### M7: Hardening and gates (before any real money)
- Fuzz / invariant tests on the module (budgets never exceeded, no execution after revoke or uninstall, strict multi-account storage isolation).
  - **Shipped (2026-12-21, branch `agent-wallet/m7`):** `contracts/health/wallet-fuzz.mjs`, a seeded, deterministic stateful fuzzer (two accounts, three session keys, both spend paths, every owner decision route incl. cross-account forgeries, every kill switch, session replacement, uninstall / reinstall, a failing token, window and expiry time jumps, malformed and forbidden-selector intents, replays, an approve → kill → execute race) with an independent shadow model and the M1 JS `evaluateSpend` as the verdict oracle. Nine invariants after every step: VERDICT_ORACLE, BUDGET_CAP, NO_DEAD_EXECUTION, VALUE_CONSERVATION, NONCE_MONOTONIC, PROPOSAL_FSM, ACCOUNT_ISOLATION, STATE_RECONCILE, SIM_FIDELITY. Gate `npm run test:wallet-invariants` (29 checks: 3 seeds × 250 steps, ~38k invariant checks, 0 violations, 16/16 verdict bits, 14 outcome classes, deterministic replay). Detector self-test `npm run test:wallet-mutants`: 8 realistic bugs applied to the real module source (`health/mutants.mjs`), all 8 caught. **No module bug found.**
  - **Health harness** (`contracts/health/run.mjs`, `npm run health`, [contracts/health/README.md](contracts/health/README.md)): the network as 14 local links (shipped desk / tunnel / relayer / owner code on an in-process chain, a should-pass and a should-refuse half per link) + 10 read-only live links against the Fuji pilot (incl. "a 1-wei in-policy spend would execute now" and agreement with the M1 engine), statuses ok / degraded / down / unsafe, persistent `history.jsonl` + `dashboard.html`. Baseline 2026-12-21: all green, local 14/14, live 10/10, fuzz 0 violations, mutants 8/8.
  - Still open in this bullet: agent gas burn via execution-phase refusals / proposal spam (owner remedy today: suspend / revoke); a Foundry / Echidna property suite as a second, independent engine (optional).
- Threat-model doc.
- **Third-party audit.**
- **Legal review.** Owner-operated self-custody of your own funds is the target. Spending other people's money, or trading on their behalf, can trigger money-transmission, custody, or investment-adviser rules.

## Non-goals
- Custody of anyone else's funds.
- Fiat payment rails (a later adapter could call a payments API from the desk, same intent pattern).
- Trading strategies or DEX swaps in v1 (deferred to M6). The agent decides what to pay; this only bounds what it *can* spend.
- Making KEYflower core depend on any of this. It stays an optional module with dev-only EVM tooling, like `contracts/`.
