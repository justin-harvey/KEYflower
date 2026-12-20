# KEYflower Agent Gateway contracts

Solidity side of the ERC-3643 agent gateway. Design, use cases and limits: [../ERC3643-AGENT.md](../ERC3643-AGENT.md).

This folder has its own **dev-only** toolchain (solc-js, ethers, ganache). KEYflower itself keeps zero runtime dependencies.

```bash
cd contracts
npm install
npm test          # compile + 140 end-to-end checks on an in-process EVM (chain id 43113)
```

| File | |
|---|---|
| `src/KeyflowerAgentGateway.sol` | The gateway: holds the ERC-3643 agent role, executes dual-signed intents, authenticates EOA & ERC-1271 Safe multisig guardians |
| `src/interfaces/IERC3643Agentable.sol` | T-REX `IToken` agent functions |
| `src/interfaces/IERC1271.sol` | Minimal ERC-1271 contract-signature validation interface for smart-contract guardians |
| `test/MockERC3643Token.sol` | Test fixture with T-REX agent semantics (not a compliant T-REX token) |
| `test/MockSafe.sol` | Test fixtures reproducing Safe v1.3/v1.4 `CompatibilityFallbackHandler` ERC-1271 + adversarial verifier edge cases |
| `test/gateway.test.mjs` | Hash agreement JS ≡ Solidity ≡ ethers, all tiers, budgets, kill switches, PQ approvals, Safe ERC-1271 guardians, full desk → relayer → chain → audit indexer & `zgres` pipeline |
| `scripts/compile.mjs` | solc 0.8.24, `evmVersion: paris`, optimizer + viaIR → `out/*.json` |
| `scripts/relay.mjs` | Reference PQ-gated EVM signer/relayer (`relayBundle`, `relayApprovalBundle` for EOA `sig`/`direct` & Safe `erc1271`) and `deployGateway` |

## Deploying (e.g. Avalanche Fuji, chain id 43113)

1. `deployGateway(deployer, { governance, guardians, threshold })`. Use a multisig for `governance`.
2. On the ERC-3643 token (owner): `addAgent(gateway)`. Remove any human hot-key agents you no longer need.
3. On the gateway (governance):
   - `setTokenAllowed(token, true)`
   - `setOperator(evmOperator, pqFingerprintBytes16, scopes, expiresAt, windowSeconds, maxCallsPerWindow, maxAmountPerWindow)`. Get the bytes16 from `kf erc3643 info`. `scopes` is a bitmask of action ids: bit 0 `FREEZE_ADDRESS` … bit 9 `RECOVER`.
   - `setGuardianPqIdentity(evmGuardian, pqFingerprintBytes16)` for each guardian, then `setRequirePqApprovals(true)` to enforce ML-DSA-87-attested approvals on-chain.
   - Optionally `setActionPolicy(action, needsApproval, delay)`. Value actions (6–9) can't be made immediate.
4. Run `kf erc3643 serve` (the desk) and `scripts/relay.mjs` (the signer).

Unaudited. Don't use it with real value before an independent review.
