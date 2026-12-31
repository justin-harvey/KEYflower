_Path one of [agentic payments](payments.md), on Avalanche. The other path is [payment cards (Stripe)](card-rail.md); the two are compared on [Agentic payments: the two paths](payments.md)._

> **Testnet only, unaudited.** Do not put real money behind the Agent Wallet
> until an independent audit and a legal review are done.

## Where it stands

- **Milestones M0 to M5 are shipped; M6 is deferred; M7 is partly done.** The
  decisions are locked: an ERC-4337 / ERC-7579 session-key module, Avalanche
  Fuji as the first testnet, the native coin plus one testnet stablecoin,
  packaged under `agent/`, and payments only in v1 (the M6 swap adapter is
  deferred). The full table is on the [roadmap](agent-wallet-roadmap.md).
- **Tested end to end on a local chain** against the real, unmodified
  ERC-4337 EntryPoint v0.7 and an OpenZeppelin 5.4 `AccountERC7579` account:
  the spend module, the `kf wallet serve` desk, the PQ-gated relayer and the
  owner's approval flow over their own tunnel.
- **Ran on Avalanche Fuji.** The M5 pilot ran one in-limit payment and one
  over-limit payment approved by the owner, first with the pre-M7 module and
  then again with the M7 module (module
  `0x9c272d0b253cb5b4fd8dae12624da4f4971d1e66`, account
  `0x7101afff0afa046434b28c0ae6609c0e2ac6b4a2`, chainId `43113`). The live
  pilot module predates the scoped decision co-signer (F4), the paymaster
  allowlist (F3) and the account cap (F11); those run only in the local suites
  until a redeploy.
- **Hardening (M7):** a seeded stateful fuzzer with twelve invariants
  (budgets never exceeded, no execution after a kill switch, accounts
  isolated, gas bounded, and more), nineteen realistic mutants of the module
  that the fuzzer must catch, a health harness, and a written threat model
  (below). The fuzzer and the mutants found no module bug. Writing the threat
  model turned up a critical gas hole (F1), fixed in M7.

## Honest limits

- **Post-quantum checks are off-chain.** The ML-DSA-87 signature on each spend
  intent and on your approval is checked by the desk and the relayer, both
  pinned. On-chain, the authority is the agent's ECDSA session key and your
  account's own owner key. `pqAttestation` on-chain is a commitment, not a
  verified signature. A leaked session key can spend within the policy with no
  post-quantum document at all; `kf wallet audit` detects that after the fact
  (threat model F5).
- **Third-party audit required before real funds.** The fuzz and invariant
  suites and the threat model are done; an independent audit still gates any
  mainnet use.
- **Legal review for anything beyond your own money.** Owner-operated
  self-custody of your own funds is the target. Spending other people's
  money, or trading for them, can trigger money-transmission, custody or
  investment-adviser rules.
- **No public bundler has traced the module yet.** Its ERC-7562 validation
  rules hold by construction and in local tests; the real-bundler check on
  Fuji (for example Pimlico or Alchemy) is still open.
- **Owner UserOps sign the raw `userOpHash`,** so a hardware wallet cannot
  sign them yet. Owner decisions are EIP-712 typed data and hardware-wallet
  friendly.
- **The pilot account is a test account.** Production would install the same
  module on an audited ERC-7579 account (Safe7579, Kernel, Nexus).
- **Fixed windows.** Budgets use fixed, aligned windows, so an agent can
  spend up to twice the per-window budget across one window boundary
  (documented since M1, accepted as F9). The account cap has the same edge.
- **The account cap is off until you set it.** Without `setAccountCap` each agent
  is held only by its own budget, and the budgets add up.

## The Fuji pilot, in brief

The runbook, [`contracts/WALLET-FUJI-RUNBOOK.md`](../../contracts/WALLET-FUJI-RUNBOOK.md),
deploys the wallet on Fuji in eight steps. Every command in it also runs, in
order, against a local node in `npm run test:wallet-fuji`, so the doc and the
code cannot drift apart unnoticed.

1. **Identities.** Plant a desk flower and your owner flower
   (`kf plant`, then `kf wallet info` for each fingerprint).
2. **Plan.** `deploy-wallet-fuji.mjs plan` checks the network and the funded
   deployer without broadcasting; it refuses Avalanche mainnet (`43114`).
3. **Deploy** the module, a test ERC-7579 account owned by you, and a pilot
   stablecoin (`tUSD`).
4. **Install** the module on the account (two owner UserOps: validator and
   executor).
5. **Policy.** `policy-template` writes a starting policy (small per-tx and
   per-window caps, one payee, no calls, a 7-day session, a small gas
   allowance); `kf wallet policy` validates it and prints the exact
   `setSession` arguments.
6. **Register the session,** binding the agent's session key to the desk's
   ML-DSA-87 fingerprint and the policy hash.
7. **One payment inside the limits:** the desk answers `allow`, the relayer
   executes it.
8. **One over-limit payment:** the desk answers `needs-approval`, the
   relayer writes the proposal, you approve with `kf wallet approve`, and the
   relayer executes it.

Incident response is one command: `kill-switch --suspend-agent`, `--pause`,
or `--revoke-pq`. After a suspension, `kf wallet serve --rpc` refuses to
start and the relayer refuses every bundle before spending gas.

Four throwaway keys run the pilot: a deployer, the owner, the agent's session
key (held by the relayer, never the agent) and a relayer key that pays gas.
