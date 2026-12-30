# KEYflower Agent Gateway & Agent Wallet contracts

Solidity side of the ERC-3643 agent gateway (design, use cases and limits: [../ERC3643-AGENT.md](../ERC3643-AGENT.md)) and of the Agent Wallet spend module (ERC-4337 / ERC-7579, [../AGENT-WALLET-PLAN.md](../AGENT-WALLET-PLAN.md)).

This folder has its own **dev-only** toolchain (solc-js, ethers, ganache, Hardhat Network for the wallet suite). KEYflower itself keeps zero runtime dependencies.

```bash
cd contracts
npm install
npm test            # compile + 140 gateway + 50 real Tokeny T-REX v4.1.6 + 49 Avalanche L1 ML-DSA-87 precompile + 217 Agent Wallet spend module + 84 Agent Wallet pipeline + 35 Fuji runbook rehearsal + 32 invariant + 10 mutant checks
npm run test:wallet # Agent Wallet M2-M5: KeyflowerSpendModule vs real EntryPoint v0.7 + OZ 5.4 AccountERC7579 (217) + full desk → relayer pipeline (84) + Fuji runbook rehearsal (35)
npm run test:wallet-invariants # Agent Wallet M7: stateful fuzz, 10 invariants (M7 adds GAS_BOUND), 3 seeds × 250 steps, coverage + determinism (32 checks)
npm run test:wallet-mutants # Agent Wallet M7: the fuzz catches all 10 deliberately broken module builds (10 checks)
npm run health      # health harness: local link probes + fresh fuzz seeds → health/out/dashboard.html (see health/README.md)
npm run test:wallet-fuji # Agent Wallet M5 only: WALLET-FUJI-RUNBOOK.md's commands against a real `hardhat node` JSON-RPC (35 checks)
npm run test:wallet-pipeline # Agent Wallet M3 only: agent → tunnel → kf wallet serve → PQ-gated relayer → module → balance (50 checks)
npm run test:trex   # real Tokeny T-REX v4.1.6 + ONCHAINID v2.2.1 integration & Fuji deploy/verify suite (50 checks)
npm run test:l1     # permissioned Avalanche L1 on-chain ML-DSA-87 precompile (0x0300...0087) + T-REX v4.1.6 suite (49 checks)
```

| File | |
|---|---|
| `src/KeyflowerAgentGateway.sol` | The gateway: holds the ERC-3643 agent role, executes dual-signed intents, authenticates EOA & ERC-1271 Safe guardians, and enforces on-chain ML-DSA-87 precompile auth on Avalanche L1s |
| `src/interfaces/IERC3643Agentable.sol` | T-REX `IToken` agent functions |
| `src/interfaces/IERC1271.sol` | Minimal ERC-1271 contract-signature validation interface for smart-contract guardians |
| `src/interfaces/IMlDsa87Verifier.sol` | Canonical Avalanche L1 custom ML-DSA-87 precompile interface (`0x0300...0087`) |
| `avalanche-l1/` | Avalanche Subnet-EVM Go custom precompile (`mldsa87`, `cloudflare/circl`), permissioned L1 `genesis.json` & cross-language OpenSSL 3.5 KAT |
| `test/MockERC3643Token.sol` | Lightweight unit fixture with T-REX agent semantics |
| `test/MockSafe.sol` | Test fixtures reproducing Safe v1.3/v1.4 `CompatibilityFallbackHandler` ERC-1271 + adversarial verifier edge cases |
| `test/MockBadMlDsaVerifier.sol` | Adversarial ML-DSA-87 verifier fixtures (return-bomb, short/empty returns, dirty bits, SSTORE under STATICCALL, 384-bit tail mismatch) |
| `test/gateway.test.mjs` | Hash agreement JS ≡ Solidity ≡ ethers, all tiers, budgets, kill switches, PQ approvals, Safe ERC-1271 guardians, full desk → relayer → chain → audit indexer & `zgres` pipeline (140 checks) |
| `test/trex-integration.test.mjs` | End-to-end integration against real `@tokenysolutions/t-rex@4.1.6` + `@onchain-id/solidity@2.2.1` (`SupplyLimitModule`, `CountryAllowModule`, signed KYC claims, all 10 actions, ONCHAINID recovery, audit indexer & Fuji deploy/verify CLI, 50 checks) |
| `test/avalanche-l1-pq.test.mjs` | End-to-end permissioned Avalanche L1 (`chainId 431130`) ML-DSA-87 precompile enforcement: pure-PQ, dual-auth, Safe+PQ, quantum-ECDSA forgery defense, adversarial verifiers & real T-REX v4.1.6 (49 checks) |
| `src/wallet/KeyflowerSpendModule.sol` | Agent Wallet ERC-7579 validator + executor module: per-account agent sessions bound to an ML-DSA-87 fingerprint, per-asset per-tx / per-window caps, payee and call allowlists, nonces, deadlines, write-once owner-approved proposals, suspend / PQ revoke / pause / uninstall |
| `test/wallet/TestERC7579Account.sol` | Test ERC-7579 account: OpenZeppelin 5.4 `AccountERC7579` + ECDSA owner, pointed at EntryPoint v0.7 |
| `test/wallet/PilotStablecoin.sol` | Agent Wallet M5 Fuji pilot `tUSD` (6 decimals, owner-only mint, no fail switch, so it cannot be griefed on a public testnet) |
| `test/wallet/WalletMocks.sol` | Pulls in the real EntryPoint v0.7.0; testnet stablecoin (with a returns-false mode), merchant call target, re-entrant payee |
| `test/wallet-module.test.mjs` | Agent Wallet M2 end to end on Hardhat EDR (`chainId 43113`, Cancun): JS ≡ Solidity bytes and verdicts, in-limit UserOps, relayer path, budget windows, proposals + ERC-1271 owner approvals, replay, cross-account / cross-agent isolation, tampered bundles, revocation mid-flight, uninstall cleanup (176 checks) |
| `test/wallet-pipeline.test.mjs` | Agent Wallet M3 full pipeline on Hardhat EDR: MCP host → ML-KEM-1024 ratchet tunnel with a deny-by-default tool policy → real `kf wallet serve --rpc` child → outbox → PQ-gated relayer (`executeSpend`) and bundler (EntryPoint UserOp) → balance changes; over-limit proposal → owner approval; tampered / foreign-identity / revoked / replayed / expired bundles refused before gas; owner suspension stops desk and relayer (50 checks) |
| `scripts/compile.mjs` | solc 0.8.24, `evmVersion: paris`, optimizer + viaIR → `out/*.json` (skips `wallet/`) |
| `scripts/compile-wallet.mjs` | solc 0.8.28, `evmVersion: cancun` (OZ 5.4 accounts need `MCOPY`; Avalanche C-Chain has Cancun since Etna) → `out/wallet/*.json` |
| `hardhat.config.cjs` | In-process Hardhat Network for the wallet suite only (chainId 43113, hardfork cancun) |
| `scripts/l1-precompile-sim.mjs` | In-process Avalanche L1 EVM simulator registering real OpenSSL 3.5 FIPS 204 ML-DSA-87 + SHA-384 at `0x0300...0087` |
| `scripts/relay.mjs` | Reference PQ-gated EVM signer/relayer (`relayBundle` `ecdsa`/`pq`/`dual`, `relayApprovalBundle` `sig`/`direct`/`erc1271`/`pq`/`dual`/`erc1271-pq`) and `deployGateway` |
| `scripts/wallet-relay.mjs` | Agent Wallet PQ-gated relayer / bundler: verifies the ML-DSA-87 spend document (pinned agent fingerprint, CRL, deadline, header match), checks the on-chain session (bound fingerprint, nonce, pause, PQ revocation, optional policyHash) and `previewSpend` before gas, rebuilds the EIP-712 data, submits `executeSpend` (mode `relayer`) or an EntryPoint v0.7 UserOp (mode `userop`); `processWalletOutbox` → `sent/` · `proposed/` · `rejected/` |
| `scripts/deploy-wallet-fuji.mjs` | Agent Wallet M5 Fuji pilot CLI: `plan` · `deploy` · `install` · `policy-template` · `session` · `verify` · `sign-decision` · `kill-switch`; self-bundled owner UserOps, manifest `keyflower/agent-wallet-deployment/v1`, refuses mainnet `43114` |
| `test/wallet-invariants.test.mjs` | Agent Wallet M7: fuzz / invariant gate over `health/wallet-fuzz.mjs` (shadow model + M1 JS verdict oracle); `--mutants` runs the detector self-test (`health/mutants.mjs`) |
| `health/` | Agent Wallet health harness: link probes (local pipeline + read-only live pilot), fuzz, mutants, persistent history + dashboard ([health/README.md](health/README.md)) |
| `agent-harness/` | Agent harness: scripted agents pay bills and meet traps on the real wallet, scored from chain events ([agent-harness/README.md](agent-harness/README.md)) |
| `test/wallet-fuji-rehearsal.test.mjs` | Agent Wallet M5: runs the runbook's commands as child processes against `hardhat node` (deploy, install, policy, session, in-limit payment, over-limit approval with an owner-device signature, kill switch) |
| `WALLET-FUJI-RUNBOOK.md` | Agent Wallet Avalanche Fuji pilot runbook (M5) |
| `scripts/trex.mjs` | Real Tokeny T-REX v4.1.6 proxy suite + ONCHAINID v2.2.1 deployment & investor onboarding library |
| `scripts/deploy-fuji.mjs` | Avalanche Fuji (`43113`) / Avalanche L1 (`431130`) deployment + read-only `--verify` & `--dry-run` CLI |
| `FUJI-RUNBOOK.md` | Reproducible Avalanche Fuji deployment, verification, operation & incident-response runbook |
| `AVALANCHE-L1-MLDSA87.md` | Avalanche L1 ML-DSA-87 precompile spec, gas schedule, 384-bit Grover binding proof & Subnet-EVM build guide |

## Deploying on Avalanche Fuji (chain id 43113)

See **[FUJI-RUNBOOK.md](./FUJI-RUNBOOK.md)** for the full step-by-step deployment, live verification, relayer, guardian approval, audit indexing, and incident-response guide. Quick summary:

1. `node scripts/deploy-fuji.mjs --dry-run --deploy-trex ...` to validate configuration against Fuji RPC.
2. `DEPLOYER_KEY=0x… node scripts/deploy-fuji.mjs --rpc https://api.avax-test.network/ext/bc/C/rpc --deploy-trex ... --out fuji-deployment.json` (or `--token 0x…` to attach to an existing T-REX token). Use a Safe multisig for `--governance`.
3. `node scripts/deploy-fuji.mjs --verify --rpc https://api.avax-test.network/ext/bc/C/rpc --manifest fuji-deployment.json` to verify all on-chain wiring live.
4. Run `kf erc3643 serve` (the desk), `scripts/relay.mjs --crl … --watch` (the signer), and `kf erc3643 index` / `audit`.

Unaudited. Don't use it with real value before an independent review.
