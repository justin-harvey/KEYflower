_Path one of [agentic payments](payments.md), on Avalanche. The other path is [payment cards (Stripe)](card-rail.md); the two are compared on [Agentic payments: the two paths](payments.md)._

## Milestones at a glance

The Agent Wallet is built as eight small milestones, each with its own tests.
The full plan, with what each one shipped, follows below.

| Milestone | Deliverable | Status |
|---|---|---|
| M0 | Decisions and shared intent core: lock the design choices, and extract the generic EIP-712 and ML-DSA-87 intent helpers from `agent/erc3643.mjs` into `agent/intent-core.mjs` with no change in behavior | Shipped |
| M1 | Spend intents and local policy: zero-dependency `keyflower/agent-spend/v1` (the 19th ML-DSA-87 signing domain) covering `PAY`, `TRANSFER` and `CALL`, with vectors pinned from ethers and a local policy preflight | Shipped |
| M2 | `KeyflowerSpendModule.sol`: the on-chain ERC-4337 / ERC-7579 validator and executor module enforcing caps, windows, allowlists, nonces, deadlines, write-once proposals and the kill switches, tested against a real local EntryPoint and smart account | Shipped |
| M3 | Wallet desk and MCP tools: `kf wallet serve` exposing `wallet_pay`, `wallet_transfer`, `wallet_call` and `wallet_status` behind a KEYflower MCP tunnel, plus the PQ-gated relayer (`kf wallet relay`) | Shipped |
| M4 | PQ-signed owner approvals over the tunnel: over-limit proposals reach you as KEYflower messages and execute only after your pinned ML-DSA-87 approval (the 20th signing domain, `keyflower/agent-spend-approval/v1`) | Shipped |
| M5 | Testnet pilot and runbook: a reproducible deployment on Avalanche Fuji with an ERC-7579 account, EntryPoint v0.7 and a testnet stablecoin, covering in-limit and over-limit spends | Shipped and run on Fuji. Open: a run by someone other than the author from the doc alone, and a public bundler trace |
| M6 | Trading adapter (after v1): a single DEX venue with on-chain calldata decoding for the token pair, maximum input, minimum output and an optional oracle check | Deferred out of v1 |
| M7 | Hardening and gates: fuzz and invariant suites, the threat model, an independent third-party audit and a legal review before any real money | Fuzzing, mutants, health harness, threat model and its fixes shipped. Open: audit, legal review |

Several follow-ups shipped after the milestones they belong to: the wallet
event indexer (`kf wallet audit`), the scoped decision co-signer, the
paymaster allowlist for sponsored agent UserOps, `kf wallet relay` in the main
CLI, a watch that tells the owner when a request arrives, and a relayer on another
machine than the desk. Each is described in the plan below.
