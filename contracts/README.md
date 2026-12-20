# KEYflower Agent Gateway contracts

Solidity side of the ERC-3643 agent gateway. Design, use cases and limits: [../ERC3643-AGENT.md](../ERC3643-AGENT.md).

This folder has its own **dev-only** toolchain (solc-js, ethers, ganache). KEYflower itself keeps zero runtime dependencies.

```bash
cd contracts
npm install
npm test            # compile + 140 gateway checks + 50 real Tokeny T-REX v4.1.6 checks (chain id 43113)
npm run test:trex   # real Tokeny T-REX v4.1.6 + ONCHAINID v2.2.1 integration & Fuji deploy/verify suite (50 checks)
```

| File | |
|---|---|
| `src/KeyflowerAgentGateway.sol` | The gateway: holds the ERC-3643 agent role, executes dual-signed intents, authenticates EOA & ERC-1271 Safe multisig guardians |
| `src/interfaces/IERC3643Agentable.sol` | T-REX `IToken` agent functions |
| `src/interfaces/IERC1271.sol` | Minimal ERC-1271 contract-signature validation interface for smart-contract guardians |
| `test/MockERC3643Token.sol` | Lightweight unit fixture with T-REX agent semantics |
| `test/MockSafe.sol` | Test fixtures reproducing Safe v1.3/v1.4 `CompatibilityFallbackHandler` ERC-1271 + adversarial verifier edge cases |
| `test/gateway.test.mjs` | Hash agreement JS ≡ Solidity ≡ ethers, all tiers, budgets, kill switches, PQ approvals, Safe ERC-1271 guardians, full desk → relayer → chain → audit indexer & `zgres` pipeline (140 checks) |
| `test/trex-integration.test.mjs` | End-to-end integration against real `@tokenysolutions/t-rex@4.1.6` + `@onchain-id/solidity@2.2.1` (`SupplyLimitModule`, `CountryAllowModule`, signed KYC claims, all 10 actions, ONCHAINID recovery, audit indexer & Fuji deploy/verify CLI, 50 checks) |
| `scripts/compile.mjs` | solc 0.8.24, `evmVersion: paris`, optimizer + viaIR → `out/*.json` |
| `scripts/relay.mjs` | Reference PQ-gated EVM signer/relayer (`relayBundle`, `relayApprovalBundle` for EOA `sig`/`direct` & Safe `erc1271`) and `deployGateway` |
| `scripts/trex.mjs` | Real Tokeny T-REX v4.1.6 proxy suite + ONCHAINID v2.2.1 deployment & investor onboarding library |
| `scripts/deploy-fuji.mjs` | Avalanche Fuji (`chainId: 43113`) & local deployment + read-only `--verify` & `--dry-run` CLI |
| `FUJI-RUNBOOK.md` | Reproducible Avalanche Fuji deployment, verification, operation & incident-response runbook |

## Deploying on Avalanche Fuji (chain id 43113)

See **[FUJI-RUNBOOK.md](./FUJI-RUNBOOK.md)** for the full step-by-step deployment, live verification, relayer, guardian approval, audit indexing, and incident-response guide. Quick summary:

1. `node scripts/deploy-fuji.mjs --dry-run --deploy-trex ...` to validate configuration against Fuji RPC.
2. `DEPLOYER_KEY=0x… node scripts/deploy-fuji.mjs --rpc https://api.avax-test.network/ext/bc/C/rpc --deploy-trex ... --out fuji-deployment.json` (or `--token 0x…` to attach to an existing T-REX token). Use a Safe multisig for `--governance`.
3. `node scripts/deploy-fuji.mjs --verify --rpc https://api.avax-test.network/ext/bc/C/rpc --manifest fuji-deployment.json` to verify all on-chain wiring live.
4. Run `kf erc3643 serve` (the desk), `scripts/relay.mjs --crl … --watch` (the signer), and `kf erc3643 index` / `audit`.

Unaudited. Don't use it with real value before an independent review.
