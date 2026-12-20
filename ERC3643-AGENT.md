# KEYflower ERC-3643 Agent Gateway

**AI agents that can act on regulated, tokenized assets without holding the keys to them.**

ERC-3643 (T-REX) is the standard for permissioned security tokens: tokenized funds, bonds, private credit, collateral. Every such token has an *agent* role that can freeze wallets, pause the token, force transfers, mint, burn and recover lost wallets. Today that role is a human-held hot key or a multisig, and every action it takes is explained, if at all, in an email.

This feature lets AI agents carry out those agent duties safely. The agent never holds the role. It **requests** an action with a dual-signed *intent*. Policy decides whether the request goes through, and for anything that moves value, so do humans. The record of who asked, why, and on what evidence is signed with post-quantum cryptography and committed on-chain.

```
 AI agent (LLM)
    │  MCP over a KEYflower tunnel: ML-KEM-1024 double ratchet, ML-DSA-87-pinned peer,
    │  deny-by-default tool allowlist (tunnel/mcp-policy.mjs)              ── gate 1: WHO may ask for WHAT
    ▼
 kf erc3643 serve   (agent/erc3643-mcp.mjs, one MCP tool per action)
    │  local preflight (tokens, actions, caps, mandatory reason)          ── gate 2: desk policy
    │  ML-DSA-87-signed intent document  ──►  pqAttestation = keccak256(doc)
    ▼
 outbox bundle  ──►  EVM signer / relayer (contracts/scripts/relay.mjs)
    │  verifies the PQ doc against the PINNED fingerprint, rebuilds EIP-712   ── gate 3: PQ check before any EVM signature
    │  from the verified doc, signs with KMS/HSM, submits
    ▼
 KeyflowerAgentGateway  (contracts/src/KeyflowerAgentGateway.sol)          ── gate 4: on-chain policy
    │  operator ↔ PQ fingerprint binding, scopes, budgets, nonces, expiry,
    │  tiered approvals by human guardians, fail-closed kill switches
    ▼
 ERC-3643 token (the gateway is its only agent)
```

## The intent

An intent is one requested agent action: `token, action, from, to, amount, onchainId, nonce, deadline`. It is signed twice:

| Leg | Algorithm | Who checks it | What it gives you |
|---|---|---|---|
| Intent document (`keyflower/erc3643-intent/v1`) | **ML-DSA-87** (FIPS 204) over `keyflower/v2/erc3643-intent\n` + canonical JSON | relayers, guardians, auditors, `kf erc3643 verify` | Who asked, **why** (`reason`), on what **evidence** (suite digests), when; quantum-resistant |
| `AgentIntent` struct | **EIP-712** / secp256k1 | the gateway contract | On-chain authorisation the EVM can check today |

The two are bound by `pqAttestation = keccak256(canonical(signedDoc))`, which is a field *inside* the EIP-712 struct. So the chain only executes an intent whose operator signature covers the exact post-quantum document. The gateway stores each operator's 16-byte KEYflower fingerprint and emits it with every action. Anyone holding the event log and the documents can then prove offline, with `verifyAgentIntent` + `matchExecutedEvent`, that:

- each action was authorised by one specific, pinned post-quantum identity;
- the reason and evidence shown today are the ones that were committed at the time;
- nobody swapped, edited or back-filled the paperwork afterwards.

## PQ-signed guardian approvals & vetoes

Guardians follow the same dual-signed pattern so human sign-off carries the same post-quantum audit trail:

- Governance binds each guardian's 16-byte KEYflower PQ fingerprint with `setGuardianPqIdentity(guardian, bytes16)` (disjoint from operator fingerprints — one PQ identity can never be both an operator and a guardian) and can require PQ-attested approvals on-chain via `setRequirePqApprovals(true)`.
- A guardian signs a `keyflower/erc3643-approval/v1` document (`keyflower/v2/erc3643-approval\n`, ML-DSA-87) with `kf erc3643 approve` (or `--veto`), committing `chainId`, `gateway`, `guardian`, `intentId`, `decision`, `deadline`, `reason`, and `evidence`.
- The commitment `pqApprovalAttestation = keccak256(canonical(signedApprovalDoc))` is recorded on-chain either directly via `approveWithPq(intentId, pqApprovalAttestation)` / `vetoWithPq(intentId, pqVetoAttestation)` (EOA tx or Safe `execTransaction`) or gaslessly via EIP-712 `approveBySig(GuardianApproval, sig)` through `relayApprovalBundle()` (which verifies the PQ document and live CRL before signing).
- **ERC-1271 Safe multisig guardians:** `GuardianApproval` binds `address guardian` inside the EIP-712 struct, and `approveBySig` authenticates contract guardians via bounded-returndata ERC-1271 `staticcall` (`IERC1271.isValidSignature(digest, sig) == 0x1626ba7e`). Safe v1.3/v1.4 `CompatibilityFallbackHandler` off-chain threshold signatures (`safeMessageTypedData` / `safeMessageHash` / `packSafeSignatures`), mixed `v=1` `approvedHashes`, and `SignMessageLib` empty (`0x`) signatures all work in both classical and mandatory-PQ modes (`relayApprovalBundle(..., { mode: "erc1271" })`).
- Anyone can prove an on-chain `IntentApproved` or `IntentVetoed` event matches the guardian's signed reasoning offline with `kf erc3643 verify-approval --event` (`verifyGuardianApproval` + `matchApprovalEvent`).
- Plain `veto(intentId)` (and classical `approveBySig` with `decision = VETO`, zero attestation) remains unconditionally available as an emergency stop switch even when `requirePqApprovals` is enabled. Revoking a guardian's PQ identity via `revokePqIdentity(fp)` immediately blocks that guardian's approvals (EOA or Safe, PQ or classical) on-chain and prevents re-binding.

## Action tiers

| Tier | Actions | On-chain behaviour |
|---|---|---|
| **Containment** | `FREEZE_ADDRESS`, `FREEZE_PARTIAL`, `PAUSE` | Executes immediately (still scoped, budgeted, nonce-ordered, logged). Stopping harm can't wait for a meeting. |
| **Release** | `UNFREEZE_ADDRESS`, `UNFREEZE_PARTIAL`, `UNPAUSE` | Becomes a proposal. `approvalThreshold` guardians must approve. |
| **Value** | `FORCED_TRANSFER`, `MINT`, `BURN`, `RECOVER` | Proposal + guardian threshold + time delay (default 1 h). **Governance cannot make these immediate**: the contract refuses the configuration. |

The asymmetry is deliberate. **Agents can stop things on their own. Only humans can restart things or move value.**

## Safety properties (all tested)

- **Deny by default, three times over.** The MCP policy decides which agent may call which tool. The desk's local policy limits tokens, actions and amounts and requires a reason. The gateway checks scope bitmask, token allowlist, per-window call and amount budgets, operator expiry and strictly sequential nonces.
- **Fail closed, fast.** Any *single* guardian can suspend an operator, pause the whole gateway, veto a proposal, or `revokePqIdentity`. That last one mirrors a KEYflower `compromised` CRL entry: the fingerprint can never be re-bound, even by governance. A suspended or revoked operator's already-approved proposals can no longer execute. Granting authority is slow (governance). Removing it is instant (any guardian).
- **No self-approval.** Operators can't be guardians, and the proposer can't approve its own intent.
- **No blind signing.** The reference relayer verifies the PQ document against a pinned fingerprint before the EVM key signs anything. It rebuilds the EIP-712 data from the verified document and ignores the bundle's convenience copy, so a tampered bundle can't trick the HSM.
- **No replay.** The domain includes chain id and gateway address, nonces are sequential per operator, deadlines are enforced, and the desk's nonce state file is bound to one chain, gateway and operator.
- **Write-once proposals.** A proposal id can never be reused. Another operator key that signs the same struct can't reset an executed or vetoed proposal to pending and inherit its approvals; the gateway reverts `ProposalExists`.
- **Shape-checked.** Each action has one valid field shape (e.g. `FREEZE_ADDRESS` takes no amount). It is checked in JS before signing and again in Solidity.

## Use cases

### 1. Collateral management and margin calls
*Tokenized T-bill fund shares pledged as collateral for a loan.*

A risk agent watches the oracle price and loan-to-value. When LTV crosses the maintenance threshold, it calls `erc3643_freeze_partial` for the pledged amount. That's containment, so it lands in the same block, with the oracle snapshot attached as evidence. The borrower's agent is notified over a KEYflower tunnel and the cure period starts. If the borrower doesn't top up, the risk agent calls `erc3643_forced_transfer` to the secured lender. That creates a proposal, and nothing moves until the lender's ops lead and the custodian (two of three guardians) approve and the delay passes. The forced transfer's on-chain record then carries a hash of the agent's reasoning, the price evidence and the cure-period notice, all signed by an identity the custodian pinned at onboarding.

*Why it matters:* collateral operations run around the clock, but liquidation decisions are legally and reputationally serious. This splits them the right way: machines watch and contain, people decide, and the evidence trail writes itself.

### 2. Sanctions and AML screening response
A screening agent rescreens holders against updated sanctions lists. On a confident hit it calls `erc3643_freeze_address` with the screening result as evidence. Containment is instant, which is what regulators expect once a match is known. If the hit turns out to be a false positive, `erc3643_unfreeze_address` needs compliance approval. Every freeze carries a reason a regulator can read and a digest that proves it wasn't written after the fact.

### 3. Circuit breaker for incidents
Oracle outage, exploit on a venue the token integrates with, abnormal outflows. A monitoring agent calls `erc3643_pause` immediately. `UNPAUSE` is release tier, so only humans restart the market. Scope this agent to *only* `PAUSE` and the freeze tools in both the MCP policy and the gateway. The worst it can do then is stop things, and stopping is cheap to undo.

### 4. Investor servicing: lost-key recovery
A servicing agent handles "I lost my wallet" end to end. It collects KYC re-verification, checks the investor's ONCHAINID, and calls `erc3643_recover_wallet` with the KYC evidence digests. The transfer agent's staff approve. The agent does the paperwork; humans sign off on the value movement.

### 5. Fund operations: subscriptions and redemptions
For tokenized funds, an operations agent reconciles incoming cash against subscription orders and proposes `MINT` once settlement is confirmed, or `BURN` on redemption. The evidence is the cash-settlement confirmation, and the transfer agent approves. The agent turns a daily manual reconciliation into a queue of pre-checked proposals with evidence attached.

### 6. Legal and regulatory orders
A court order or regulator instruction to move or freeze assets becomes a `FORCED_TRANSFER` or `FREEZE_ADDRESS` intent with the order's digest as evidence, approved by legal guardians. The chain shows not just *that* a seizure happened but *which order* authorised it.

### 7. Agent-to-agent coordination between institutions
The lender's agent, the borrower's agent and the custodian's agent already have pinned KEYflower identities and talk over ML-KEM-1024 tunnels, possibly through a blind relay across firewalls. A margin call notice, a cure-period acknowledgement or a proposed settlement is a signed KEYflower message. The action that follows is an intent the other parties can verify against the same identities. Communication and execution share one identity layer, so "who said what" and "who did what" can't drift apart.

### 8. Records that must stay verifiable for decades
Securities records are kept for years, sometimes decades. An audit trail backed only by ECDSA is exposed to *forge-later* risk: once secp256k1 can be broken, an old signature no longer proves who authorised an action. The ML-DSA-87 intent documents, committed on-chain at the time, keep proving authorship after that point.

## The bigger idea: agents send intents, not transactions

Most agent stacks give an agent an API key or a wallet and hope the prompt holds. This design rests on three different primitives:

1. **Identity, not credentials.** An agent is a pinned post-quantum identity with rotation and revocation (KEYflower ID1–ID5), not a bearer secret that works for whoever holds it.
2. **Authority that is scoped, budgeted, tiered and revocable.** It is enforced at the transport (MCP policy), the desk (preflight) and the settlement layer (gateway), so a prompt injection or compromised model has to get past all three. The worst case is bounded by design: a few freezes within budget, which any guardian can reverse.
3. **Accountability by construction.** Every action carries a reason and evidence, signed by the identity that asked and committed where the action happened.

Agents decide. Policy and people authorise. Contracts execute. Each layer can check the others.

## Using it

```bash
# 1. Operator & guardian identities (once). Prints the bytes16 to register on-chain.
kf plant -f op.flower --label collateral-agent
kf erc3643 info -f op.flower
kf plant -f guardian1.flower --label ops-lead
kf erc3643 info -f guardian1.flower

# 2. Deploy & configure (governance): contracts/README.md
#    setTokenAllowed(token, true)
#    setOperator(evmOperator, <op bytes16>, scopes, expiry, window, calls, amount)
#    setGuardianPqIdentity(evmGuardian, <guardian bytes16>); setRequirePqApprovals(true)
#    token.addAgent(gateway)

# 3. Run the desk behind an encrypted, policy-scoped MCP tunnel
KEYFLOWER_PASSPHRASE=… kf mcp serve --relay wss://relay.example --room auto --expect @risk-agent \
  --policy desk-policy.json -f hub.flower -s hub.session -- \
  kf erc3643 serve -f op.flower --chain-id 43113 --gateway 0x… --operator 0x… --desk-policy desk-local.json

# 4. Relay (PQ-gated EVM signer; enforces local CRL live on every pass)
OPERATOR_KEY=… node contracts/scripts/relay.mjs --rpc https://api.avax-test.network/ext/bc/C/rpc \
  --gateway 0x… --expect "<op fingerprint>" --outbox ~/.keyflower/erc3643-outbox \
  [--crl ~/.keyflower/revoked.json] --watch

# 5. Guardian PQ-signed approval (or --veto) & audit verification
kf erc3643 approve bundle.json -f guardian1.flower --guardian 0x… --reason "cure elapsed" -o g1-approve.json
kf erc3643 verify bundle.json --expect @collateral-agent --event executed.json
kf erc3643 verify-approval g1-approve.json --expect @ops-lead --event approved.json

# 6. Index on-chain events + ML-DSA-87 docs into an append-only JSONL audit store (and optional zgres)
kf erc3643 index --rpc https://api.avax-test.network/ext/bc/C/rpc --gateway 0x… \
  --docs ~/.keyflower/erc3643-outbox --store ~/.keyflower/erc3643-audit.jsonl \
  [--zgres http://127.0.0.1:8787] [--watch]
kf erc3643 audit "why was 0x… frozen?" --store ~/.keyflower/erc3643-audit.jsonl
ZGRES_API_KEY=… kf erc3643 audit "why was 0x… frozen?" --zgres http://127.0.0.1:8787
```

An MCP policy that lets a monitoring agent contain but never release or move value:

```json
{ "v": 1, "default": "deny", "peers": { "<monitor fingerprint>": {
  "label": "monitor",
  "methods": ["initialize", "notifications/*", "ping", "tools/list", "tools/call"],
  "tools": ["erc3643_freeze_*", "erc3643_pause", "erc3643_desk_info"] } } }
```

## Honest scope

- **On-chain authorisation is still classical.** The EVM can't verify ML-DSA-87 at a sane gas cost, so the gateway checks ECDSA. The PQ leg is an audit-grade commitment and an off-chain gate (MCP policy, desk, relayer), not on-chain post-quantum security. Keccak-256 is an interop hash here, not a KEYflower security primitive and not CNSA 2.0.
- **Unaudited.** The gateway contract and this module have not had a third-party review. Don't put real value behind them before one.
- **Tested against real Tokeny T-REX v4.1.6 + ONCHAINID v2.2.1.** In addition to `contracts/test/MockERC3643Token.sol`, `contracts/test/trex-integration.test.mjs` (`npm run test:erc3643-trex`) exercises all 10 gateway actions against the real upstream `@tokenysolutions/t-rex@4.1.6` proxy suite (`TokenProxy`, `IdentityRegistry`, `ModularCompliance` with `SupplyLimitModule` & `CountryAllowModule`) and `@onchain-id/solidity@2.2.1` (`IdentityProxy`, `ClaimIssuer`, signed ERC-735 KYC claims, claim revocation, and ONCHAINID management-key recovery) on an in-process EVM configured with Fuji's chain ID (`43113`), plus `contracts/scripts/deploy-fuji.mjs` and [contracts/FUJI-RUNBOOK.md](./contracts/FUJI-RUNBOOK.md) (verified read-only against live Fuji RPC). Live funded broadcast on Avalanche Fuji/mainnet still requires operator keys and third-party audit.
- **Operational notes.** An intent that is signed but never relayed leaves a nonce gap, so re-sync the desk from `getOperator(op).nonce`. Budgets are consumed when a proposal is submitted, even if it is later vetoed. One PQ identity binds to at most one operator or guardian key (never both). An intent's `deadline` bounds *submission*. A proposal then has its own expiry (`proposalTtl`, default 3 days). Approvals from a guardian who is later removed still count toward pending proposals, so veto them if that matters. On real T-REX tokens, `Token.init()` starts paused (`UNPAUSE` via the gateway before trading), `Token` must be an agent on `IdentityRegistry` for `RECOVER` (`recoveryAddress`) to work, and `newWallet` must hold a purpose-1 management key on the investor's ONCHAINID.

## Roadmap

1. ~~**PQ-signed guardian approvals:**~~ **Shipped.** Guardians sign `keyflower/erc3643-approval/v1` (`keyflower/v2/erc3643-approval\n`, ML-DSA-87) via `kf erc3643 approve [--veto]`, committed on-chain via `approveWithPq` / `vetoWithPq` / EIP-712 `approveBySig`, optionally enforced by `setRequirePqApprovals(true)`, and verified offline against `IntentApproved` / `IntentVetoed` events via `kf erc3643 verify-approval`.
2. **On-chain ML-DSA verification on a permissioned Avalanche L1.** EVM-based L1s can add custom precompiles, so an ML-DSA-87 verify precompile would let the gateway check the post-quantum leg itself and turn the audit commitment into enforcement.
3. ~~**Integration tests against Tokeny's T-REX contracts and the Fuji testnet:**~~ **Shipped.** `contracts/scripts/trex.mjs` deploys the real upstream `@tokenysolutions/t-rex@4.1.6` proxy suite + `@onchain-id/solidity@2.2.1` (`ClaimIssuer`, ERC-735 claims, `SupplyLimitModule`, `CountryAllowModule`); `contracts/test/trex-integration.test.mjs` (`npm run test:erc3643-trex`, 50 checks on chainId `43113`) proves all 10 gateway actions, real KYC/compliance reverts, auto-unfreeze on `forcedTransfer`/`burn`, ONCHAINID management-key `recoveryAddress`, EOA + Safe ERC-1271 PQ approvals, and 100% ML-DSA-87 audit-indexer correlation; `contracts/scripts/deploy-fuji.mjs` (`--dry-run`, live deploy, `--verify`) and [contracts/FUJI-RUNBOOK.md](./contracts/FUJI-RUNBOOK.md) provide reproducible Avalanche Fuji C-Chain deployment and live RPC verification.
4. ~~**ERC-1271 support so guardians can be Safe multisigs:**~~ **Shipped.** `GuardianApproval` binds `guardian` in the EIP-712 struct; `approveBySig` verifies contract guardians via bounded-returndata `STATICCALL` to `IERC1271.isValidSignature` (supporting Safe v1.3/v1.4 off-chain threshold signatures, mixed `v=1` `approvedHashes`, and `SignMessageLib` empty `0x` signatures in both classical and mandatory-PQ modes, plus direct Safe `execTransaction`), with zero-dep Safe EIP-712 helpers (`safeDomainSeparator`, `safeMessageTypedData`, `safeMessageHash`, `packSafeSignatures`) and `relayApprovalBundle(..., { mode: "erc1271" })`.
5. ~~**Event indexer that files every intent, approval and execution into an audit store (e.g. zgres) for "why was this frozen?" queries with citations:**~~ **Shipped.** Zero-dependency `agent/erc3643-audit.mjs` (`decodeGatewayLog`, `loadAuditDocuments`, `indexGatewayEvents`, `buildIntentTimelines`, `explainAudit`, `formatZgresNote`, `createZgresSink`) and CLI `kf erc3643 index` / `kf erc3643 audit` decode all 18 `KeyflowerAgentGateway` events directly from JSON-RPC (`eth_getLogs`) or offline log dumps, cryptographically correlate them against ML-DSA-87 intent and guardian approval/veto documents (with late-arriving doc enrichment and fail-closed tamper rejection), persist an append-only JSONL store with atomic block checkpoints, answer `"why was <0x…> frozen?"` with timelines and numbered `keyflower://erc3643/…` citations, and file structured notes into `zgres` (`POST /v1/memories/ingest`) with governed SSE recall (`POST /v1/memories/recall`).

## Files

| File | What it is |
|---|---|
| `agent/erc3643.mjs` | Intents, guardian approvals & Safe ERC-1271 helpers: shapes, EIP-712, ML-DSA-87 sign/verify, attestations, event matching, preflight, calldata |
| `agent/erc3643-mcp.mjs` | The intent desk and its stdio MCP server |
| `agent/erc3643-audit.mjs` | Zero-dep event indexer (all 18 gateway events), PQ doc correlator, append-only JSONL audit store, citation query engine & `zgres` ingest/recall sink |
| `agent/erc3643-cli.mjs` | `kf erc3643 info\|prepare\|verify\|approve\|verify-approval\|serve\|index\|audit` |
| `src/suite.mjs` | `keccak256` (EVM interop; the only new primitive) |
| `contracts/src/KeyflowerAgentGateway.sol` | The gateway (EOA + ERC-1271 Safe multisig guardians) |
| `contracts/src/interfaces/IERC1271.sol` | Minimal ERC-1271 contract-signature validation interface |
| `contracts/scripts/relay.mjs` | Reference PQ-gated signer/relayer (`relayBundle`, `relayApprovalBundle` incl. `erc1271`) and deploy helper |
| `contracts/scripts/trex.mjs` | Real Tokeny T-REX v4.1.6 + ONCHAINID v2.2.1 deployment & investor KYC onboarding helpers |
| `contracts/scripts/deploy-fuji.mjs` | Avalanche Fuji (chainId 43113) & local deployment + read-only `--verify` CLI & library |
| `contracts/FUJI-RUNBOOK.md` | Reproducible Avalanche Fuji deployment, verification, operation & incident-response runbook |
| `test/erc3643-agent.mjs` | Zero-dependency tests (vectors pinned from ethers, indexer, citations & mock `zgres`), part of `npm test` |
| `contracts/test/gateway.test.mjs` | End-to-end EVM tests incl. `MockSafe` / adversarial ERC-1271 & live Ganache event indexer (`npm run test:erc3643-evm`) |
| `contracts/test/trex-integration.test.mjs` | End-to-end integration tests against real Tokeny T-REX v4.1.6 + ONCHAINID v2.2.1 + Fuji deploy/verify CLI (`npm run test:erc3643-trex`) |
