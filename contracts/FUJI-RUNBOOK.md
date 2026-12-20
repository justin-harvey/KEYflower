# Avalanche Fuji Testnet Runbook — KEYflower ERC-3643 Agent Gateway

Reproducible deployment, verification, operation, and incident-response guide for running `KeyflowerAgentGateway` alongside real **Tokeny T-REX v4.1.6 (ERC-3643)** and **ONCHAINID v2.2.1** contracts on **Avalanche Fuji C-Chain** (`chainId: 43113`).

> **Testnet only — unaudited.** Do not deploy with real assets or mainnet funds before an independent smart-contract and cryptography audit.

## Prerequisites

- **Node.js 24+** (`nvm use 24`; required for native ML-DSA-87 / ML-KEM-1024 in KEYflower).
- Compiled gateway artifacts and dev toolchain:
  ```bash
  cd contracts
  npm install --no-audit --no-fund
  npm run build
  npm test            # 140 gateway checks + 50 real Tokeny T-REX v4.1.6 checks (chainId 43113)
  ```
- **Avalanche Fuji C-Chain RPC & Explorer:**
  - RPC: `https://api.avax-test.network/ext/bc/C/rpc`
  - Chain ID: `43113`
  - Explorer: `https://testnet.snowtrace.io`
  - Faucet: fund your deployer and relayer accounts with testnet AVAX (`https://core.app/tools/testnet-faucet/?subnet=c&token=c`).
- **EVM accounts:**
  - `DEPLOYER_KEY`: funds deployment transactions (never holds the token agent role after deploy).
  - `GOVERNANCE_ADDR`: multisig (recommended, e.g. Safe on Fuji) or deployer EOA for a quick pilot.
  - `GUARDIAN1_ADDR`, `GUARDIAN2_ADDR` (EOAs and/or Safe multisigs supporting ERC-1271).
  - `OPERATOR_ADDR` / `OPERATOR_KEY`: dedicated EIP-712 operator key used only by the PQ-gated relayer (swap in KMS/HSM for production).

---

## Step 1 — Create ML-DSA-87 KEYflower Identities & Local CRL

Plant separate post-quantum identities for the operator desk and each human/Safe guardian, then capture their `bytes16` on-chain bindings:

```bash
# Operator identity (held by the intent desk)
KEYFLOWER_PASSPHRASE="…" kf plant -f op.flower --label fuji-risk-agent
kf erc3643 info -f op.flower
# Copy:
#   fingerprint: xxxx xxxx xxxx xxxx xxxx xxxx xxxx xxxx
#   bytes16:     0x…

# Guardian 1 identity (EOA guardian)
KEYFLOWER_PASSPHRASE="…" kf plant -f g1.flower --label fuji-ops-lead
kf erc3643 info -f g1.flower

# Guardian 2 identity (Safe multisig guardian)
KEYFLOWER_PASSPHRASE="…" kf plant -f g2.flower --label fuji-custodian-safe
kf erc3643 info -f g2.flower
```

Initialize or verify the local fail-closed CRL checked live by the relayer:

```bash
kf id crl verify
```

---

## Step 2 — Dry-Run Deployment Plan (No Broadcast, No Private Key)

Validate addresses, scope bitmasks, threshold, and PQ fingerprint bindings against live Fuji RPC before spending gas:

```bash
cd contracts
node scripts/deploy-fuji.mjs --dry-run --deploy-trex \
  --rpc https://api.avax-test.network/ext/bc/C/rpc \
  --governance "$GOVERNANCE_ADDR" \
  --guardians "$GUARDIAN1_ADDR,$GUARDIAN2_ADDR" \
  --threshold 2 \
  --guardian-pq "$GUARDIAN1_ADDR=$G1_FP,$GUARDIAN2_ADDR=$G2_FP" \
  --require-pq-approvals \
  --operator "$OPERATOR_ADDR" \
  --operator-pq "$OP_FP" \
  --scopes all
```

Review the printed JSON plan: confirm `chainId: 43113`, `network: "avalanche-fuji"`, `operator.scopeNames`, and `guardianPqBindings`.

---

## Step 3 — Deploy to Avalanche Fuji

### Path A: Full Tokeny T-REX v4.1.6 + ONCHAINID + Gateway Pilot

Deploys the complete upstream T-REX v4.1.6 proxy suite (`TREXImplementationAuthority`, `ClaimTopicsRegistry`, `TrustedIssuersRegistry`, `IdentityRegistryStorage`, `IdentityRegistry`, `ModularCompliance`, `TokenProxy`, ONCHAINID `IdentityProxy` + `ClaimIssuer`) and `KeyflowerAgentGateway`, wires `token.addAgent(gateway)` (sole token agent) and `identityRegistry.addAgent(token)` (required for `recoveryAddress`), and writes an atomic deployment manifest:

```bash
cd contracts
DEPLOYER_KEY="$DEPLOYER_KEY" node scripts/deploy-fuji.mjs \
  --rpc https://api.avax-test.network/ext/bc/C/rpc \
  --deploy-trex \
  --name "KEYflower Fuji T-Bill" \
  --symbol "KFTB" \
  --decimals 6 \
  --governance "$GOVERNANCE_ADDR" \
  --guardians "$GUARDIAN1_ADDR,$GUARDIAN2_ADDR" \
  --threshold 2 \
  --guardian-pq "$GUARDIAN1_ADDR=$G1_FP,$GUARDIAN2_ADDR=$G2_FP" \
  --require-pq-approvals \
  --operator "$OPERATOR_ADDR" \
  --operator-pq "$OP_FP" \
  --scopes all \
  --window-seconds 86400 \
  --max-calls 50 \
  --max-amount 1000000000000 \
  --out fuji-deployment.json
```

> **Separate multisig governance:** If `$GOVERNANCE_ADDR` is a Safe multisig (different from `DEPLOYER_KEY`), `deploy-fuji.mjs` deploys the contracts and records the exact governance calls (`setTokenAllowed`, `setGuardianPqIdentity`, `setRequirePqApprovals`, `setOperator`) under `pendingGovernanceActions` in `fuji-deployment.json` so the Safe can execute them cleanly.

### Path B: Attach Gateway to an Existing T-REX Token on Fuji

```bash
cd contracts
DEPLOYER_KEY="$DEPLOYER_KEY" node scripts/deploy-fuji.mjs \
  --rpc https://api.avax-test.network/ext/bc/C/rpc \
  --token "$EXISTING_TREX_TOKEN" \
  --governance "$GOVERNANCE_ADDR" \
  --guardians "$GUARDIAN1_ADDR,$GUARDIAN2_ADDR" \
  --threshold 2 \
  --guardian-pq "$GUARDIAN1_ADDR=$G1_FP,$GUARDIAN2_ADDR=$G2_FP" \
  --require-pq-approvals \
  --operator "$OPERATOR_ADDR" \
  --operator-pq "$OP_FP" \
  --scopes "FREEZE_ADDRESS,FREEZE_PARTIAL,PAUSE,UNFREEZE_ADDRESS,UNFREEZE_PARTIAL,UNPAUSE,FORCED_TRANSFER" \
  --out fuji-deployment.json
```

Then from the existing T-REX token owner (e.g. issuer Safe):
1. Call `token.addAgent(<gateway>)` and remove any legacy human hot-key agents (`token.removeAgent(<oldAgent>)`).
2. Confirm `identityRegistry.isAgent(<token>) == true` if the `RECOVER` (`recoveryAddress`) action will be used.
3. Execute any `pendingGovernanceActions` listed in `fuji-deployment.json` from `$GOVERNANCE_ADDR`.

### Operational T-REX Semantics (Verified Against Real T-REX v4.1.6)

- **Starts paused:** T-REX `Token.init()` initializes `_tokenPaused = true`. Submit an `UNPAUSE` intent through the gateway and collect guardian PQ approvals before opening normal investor transfers.
- **KYC & compliance enforced on-chain:** `MINT` and `FORCED_TRANSFER` enforce `IdentityRegistry.isVerified(to)`; `MINT` also enforces every bound `ModularCompliance` module (`SupplyLimitModule`, `CountryAllowModule`, etc.). Reverts leave the proposal pending so guardians can resolve or veto cleanly.
- **Auto-unfreeze on forced transfer & burn:** Real T-REX `forcedTransfer` and `burn` automatically unfreeze partial frozen tokens when the requested amount exceeds the investor's free balance.
- **Wallet recovery (`RECOVER`):** `Token.recoveryAddress(lostWallet, newWallet, onchainId)` requires `newWallet` to be registered as a purpose-1 `MANAGEMENT` key on the investor's ONCHAINID contract, and preserves both `isFrozen` and `getFrozenTokens` on `newWallet` while deleting `lostWallet` from `IdentityRegistry`.

---

## Step 4 — Verify Live Deployment & Source Code

Run the read-only live verifier against Fuji RPC:

```bash
cd contracts
node scripts/deploy-fuji.mjs --verify \
  --rpc https://api.avax-test.network/ext/bc/C/rpc \
  --manifest fuji-deployment.json
```

This checks live `chainId`, deployed bytecode, governance, guardian membership & PQ bindings, `requirePqApprovals`, operator config, `tokenAllowed`, `token.isAgent(gateway)`, T-REX `identityRegistry` / `compliance` wiring, `identityRegistry.isAgent(token)`, and `ClaimIssuer` trust status.

For **Snowtrace / Routescan source verification** of `KeyflowerAgentGateway.sol`, use the exact compiler parameters from `scripts/compile.mjs`:
- Compiler: `solc 0.8.24`
- EVM Version: `paris`
- Optimizer: enabled, `200` runs
- `viaIR`: `true`
- Constructor ABI arguments: `(address governance, address[] guardians, uint8 threshold)`

---

## Step 5 — Run the Intent Desk & PQ-Gated Relayer

1. **Intent desk behind an encrypted KEYflower MCP tunnel:**
   ```bash
   KEYFLOWER_PASSPHRASE="…" kf mcp serve \
     --relay wss://relay.example --room auto --expect "@risk-agent" \
     --policy desk-mcp-policy.json -f hub.flower -s hub.session -- \
     kf erc3643 serve -f op.flower \
       --chain-id 43113 \
       --gateway "$GATEWAY_ADDR" \
       --operator "$OPERATOR_ADDR" \
       --outbox ~/.keyflower/erc3643-outbox \
       --desk-policy desk-local.json
   ```
   Every desk tool call (`erc3643_freeze_address`, `erc3643_mint`, etc.) enforces local policy, signs an ML-DSA-87 intent document (`keyflower/erc3643-intent/v1`), and writes an outbox bundle.

2. **PQ-gated EVM relayer (enforces pinned operator fingerprint + live CRL on every pass):**
   ```bash
   cd contracts
   OPERATOR_KEY="$OPERATOR_KEY" RELAYER_KEY="$RELAYER_KEY" node scripts/relay.mjs \
     --rpc https://api.avax-test.network/ext/bc/C/rpc \
     --gateway "$GATEWAY_ADDR" \
     --expect "$OP_FP" \
     --outbox ~/.keyflower/erc3643-outbox \
     --crl ~/.keyflower/revoked.json \
     --watch
   ```

---

## Step 6 — Guardian PQ Approvals, Safe Multisigs & Execution

For Release-tier (`UNFREEZE_*`, `UNPAUSE`) and Value-tier (`FORCED_TRANSFER`, `MINT`, `BURN`, `RECOVER`) proposals:

1. Each guardian inspects the intent bundle and signs an ML-DSA-87 approval (or `--veto`):
   ```bash
   KEYFLOWER_PASSPHRASE="…" kf erc3643 approve ~/.keyflower/erc3643-outbox/sent/<intent>.intent.json \
     -f g1.flower --guardian "$GUARDIAN1_ADDR" \
     --reason "Verified KYC and settlement wire" \
     -o ~/.keyflower/erc3643-approvals/g1-approve.json
   ```
2. Submit approvals via `relayApprovalBundle`:
   - EOA guardian: `mode: "sig"` (gasless EIP-712 `approveBySig`) or `mode: "direct"` (`approveWithPq`).
   - Safe multisig guardian: `mode: "erc1271"` (Safe v1.3/v1.4 `CompatibilityFallbackHandler` threshold signatures via `safeMessageTypedData` + `packSafeSignatures`, or `SignMessageLib` empty `0x` sig).
3. Once threshold is met and the value-tier delay (default 1 hour) has elapsed, any account calls `gateway.executeApproved(intentId)`.

---

## Step 7 — Continuous Audit Indexing & Citation Queries

Index all 18 `KeyflowerAgentGateway` events from Fuji RPC, cryptographically correlate them against the ML-DSA-87 intent and guardian approval/veto documents, and answer regulator/auditor questions with citations:

```bash
# Index from Fuji RPC into append-only JSONL (+ optional zgres)
kf erc3643 index \
  --rpc https://api.avax-test.network/ext/bc/C/rpc \
  --gateway "$GATEWAY_ADDR" \
  --docs ~/.keyflower/erc3643-outbox/sent \
  --docs ~/.keyflower/erc3643-approvals \
  --store ~/.keyflower/fuji-audit.jsonl \
  --confirmations 2 \
  --watch

# Query locally with numbered keyflower://erc3643/... citations
kf erc3643 audit "why was 0xInvestor… frozen?" --store ~/.keyflower/fuji-audit.jsonl
```

---

## Step 8 — Incident Response & Fail-Closed Kill Switches

Any **single** guardian can halt a misbehaving or compromised operator immediately without waiting for governance quorum:

| Incident | On-chain action (any single guardian) | Off-chain KEYflower action |
|---|---|---|
| Suspected prompt injection / bad desk behavior | `gateway.suspendOperator(operator)` | Revoke MCP tool grant (`kf garden policy revoke`) |
| Compromised operator or guardian ML-DSA-87 key | `gateway.revokePqIdentity(bytes16Fp)` (permanent; blocks pending proposals & prevents re-binding) | `kf id revoke -f <flower> --reason compromised` → `kf id crl import` (live relayer blocks on next pass) |
| Bad pending Release/Value proposal | `gateway.veto(intentId)` (always available, even with `requirePqApprovals = true`) or `vetoWithPq(...)` | File veto doc in `--docs` dir so audit store explains why |
| Broad market/infra emergency | `gateway.pauseGateway()` (freezes all gateway submissions & executions) | Stop relayer; investigate via `kf erc3643 audit` |
