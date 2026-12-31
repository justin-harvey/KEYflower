_Path one of [agentic payments](payments.md), on Avalanche. The other path is [payment cards (Stripe)](card-rail.md); the two are compared on [Agentic payments: the two paths](payments.md)._

**Agent Wallet** lets an AI agent pay and transfer from an ERC-4337 /
ERC-7579 smart account that you own. The agent can spend only inside limits
that a module on your account enforces on-chain. It never holds a key that can
exceed them, and every request it makes carries a reason signed with
ML-DSA-87.

> **Preview module, testnet only.** Nothing here is audited or on mainnet. See
> [Agent Wallet: status & limits](agent-wallet-limits.md) before you plan
> around it.

## The problem

If you want an AI agent to pay for APIs, settle a vendor invoice, top up gas
or call an allowlisted contract, you usually face two bad choices. You can put
a hot private key in its environment and hope a prompt injection never drains
the account. Or you can click approve on every small payment yourself.

Agent Wallet keeps custody in your own smart account and gives each agent an
on-chain spend policy it cannot bypass.

## The rule: routine spends move fast, exceptions wait for you

| Tier | What | How it runs |
|---|---|---|
| Within limits: pay, transfer, allowlisted calls | Native coin (`PAY`), ERC-20 transfers (`TRANSFER`), allowlisted contract calls (`CALL`) | Executes in one step when it fits the per-transaction cap, the window budget and the payee or call allowlist |
| Over a limit: new payees and larger amounts | A larger amount, a new payee, or a call sending more value than allowed | Becomes a write-once on-chain proposal. Nothing moves until you approve it |
| Kill switches: suspend, revoke, remove | Suspend one agent, revoke its post-quantum fingerprint, pause every agent on the account, or uninstall the module | Take effect at once, including for proposals you already approved |

Only five violations can become proposals: `OVER_PER_TX`, `OVER_WINDOW`,
`OVER_ACCOUNT_WINDOW`, `PAYEE_NOT_ALLOWED` and `CALL_VALUE_OVER_MAX`. Anything else (wrong chain,
expired session, missing reason, an asset or call that is not allowlisted, a
bad nonce) is refused outright and signs nothing.

Each agent has its own limits, and they add up: two agents with 100 a day can
spend 200. To hold them together, set an **account cap** (`setAccountCap`): what
all agents of the account may spend of one asset per window. Past it, a payment
waits for you, whatever is left in that agent's own budget. Giving an agent a new
session or reinstalling the module does not reset the count.

The kill switches are calls your smart account makes for itself
(`suspendAgent`, `revokePqFingerprint`, `setPaused`, and uninstalling through
`onUninstall`). The module has no separate guardian role: you, as the account
owner, hold every switch.

The worst a misbehaving or prompt-injected agent can do is spend what is left
of its window budget at payees and calls you already allowlisted, plus at most
the session's gas allowance in fees if you let it send UserOps. You stay in
full control of the account.

## How it works: spend intents, never raw wallet keys

An agent never sends a transaction. It sends a **spend intent**
(`keyflower/agent-spend/v1`): one asset, one action, a payee or contract call,
an amount, a deadline and a mandatory reason. The intent crosses four
independent gates:

1. **Encrypted, policy-scoped channel.** You and the agent talk over a
   KEYflower MCP tunnel (ML-KEM-1024 ratchet, pinned identity; see
   [Agent tunnels](agent-tunnels.md)). A deny-by-default tool policy decides
   which of `wallet_pay`, `wallet_transfer`, `wallet_call` and
   `wallet_status` each peer may call ([Tool policy reference](tool-policy.md)).
2. **Desk preflight and post-quantum signature.** The wallet desk
   (`kf wallet serve`) checks per-asset caps, the window budget, payee and
   call allowlists, deadlines and the reason. Then it signs the intent with
   its own ML-DSA-87 identity. With `--rpc` it first checks that the on-chain
   session is bound to this desk's fingerprint and this exact policy, takes
   the nonce from the chain, and merges the module's own verdict.
3. **Verifying relayer.** Before any blockchain key signs, the relayer
   (`kf wallet relay`) verifies the ML-DSA-87 document against the pinned desk
   and your local revocation list, checks the live session, and rebuilds the
   EIP-712 spend struct from the verified document, refusing any bundle whose
   header does not match it, so a tampered bundle cannot trick the signer.
4. **On-chain module (`KeyflowerSpendModule`).** Installed on your account as
   an ERC-7579 validator and executor, it enforces per-agent caps, windows,
   allowlists, sequential nonces, deadlines, write-once proposals and the kill
   switches, whatever the layers above it say.

Every execution commits `pqAttestation`, the keccak256 of the signed
post-quantum intent document, inside the signed EIP-712 `SpendIntent`. So you
can always match each on-chain transfer to the exact request and reason that
produced it, and `kf wallet audit` raises an alert for any spend that has no
matching document (the sign of a leaked session key).

### Who holds which key

| Party | Holds | Cannot |
|---|---|---|
| The AI agent (LLM) | Nothing. It calls desk tools over the tunnel | Sign anything, choose its nonce, or reach the owner tools |
| The wallet desk | The desk flower (ML-DSA-87): the identity bound on-chain as the session's `pqFingerprint` | Pay gas or submit a transaction |
| The relayer | The agent's EVM session key (`SESSION_KEY`, in a KMS or HSM in production) and the gas-paying key | Sign for a document it has not verified |
| (The relayer may run on another machine) | It fetches signed bundles and reports results through two desk tools of its own, `wallet_relay_pull` and `wallet_relay_report` (`kf wallet serve --remote-relayer`) | Reach the agent's or the owner's tools, if the tunnel policy grants it only those two |
| You (owner) | The account's owner key, and your own flower for signing decisions | (Sovereign over the account) |

### Over-limit spends: your post-quantum approval

An over-limit spend lands on-chain as a proposal. The desk, started with
`--owner <your fingerprint>`, offers two more tools, `wallet_approvals` and
`wallet_decide`. In the tunnel policy you grant those to your own peer only,
and deny them to the agent's. On your own
machine, `kf wallet review` lists each request verified against the pinned
desk, and `kf wallet review --interactive` walks you through them one at a
time (approve, deny, skip or quit). The desk answers a page at a time and never
drops a request that is still waiting for you. A request stays open for a day
(`kf wallet serve --approval-ttl`), but never longer than the policy's
`maxIntentTtlSeconds`, which is one hour unless you set it. You sign APPROVE or DENY with your own flower
(`kf wallet approve` / `kf wallet deny`, kind
`keyflower/agent-spend-approval/v1`). The desk and relayer verify it against
your pinned fingerprint, and the chain records which signed decision settled
the proposal (`ProposalDecided` carries its `pqApprovalAttestation`).

`kf wallet review --watch` stays connected and tells you when a request arrives. With
`--on-request PROGRAM` it also runs your own notifier, once for each request that
verifies.

That ML-DSA-87 check on your decision happens at the desk and the relayer.
On-chain, the authority is still your account's own owner key (ERC-1271), or a
scoped decision co-signer you registered.

## Safety model: your smart account stays yours

| Property | What it means |
|---|---|
| Independent gates | The tunnel tool policy, the desk preflight, the relayer and the on-chain `KeyflowerSpendModule` each enforce bounds on their own. The module holds the line even if everything above it lies |
| Self-custody by design | Your account's owner keeps full authority. Installing, configuring, pausing or uninstalling the module is always an owner action |
| Fail closed | Suspending an agent, revoking its fingerprint, pausing the account or uninstalling the module blocks new intents and pending or approved proposals at once |
| No blind signing | The relayer refuses tampered bundles and rebuilds the EIP-712 struct from the verified post-quantum document |
| No replay or overwrites | Chain id and module address are in the signed domain, nonces are strictly sequential per agent per account (and survive re-registration and uninstall), deadlines are enforced, and proposals are write-once |
| Never agent-callable | `approve`, `increaseAllowance`, `setApprovalForAll`, EIP-2612 `permit` and `transferFrom` are refused, as are calls to the account or module itself and a `CALL` to a budgeted token (which must use `TRANSFER`) |
| Bounded gas | A per-session gas allowance caps what the agent's UserOps can ever cost the account in fees. A policy without `gasAllowance` allows no agent UserOps at all |
| Reuses shipped primitives | Built on KEYflower's tunnels, deny-by-default MCP policy, [identity](identity.md) (ID1 to ID5, revocation list) and the shared intent core in `agent/intent-core.mjs`, extracted from the ERC-3643 gateway's `agent/erc3643.mjs` |

## Where it fits

- **Pay-per-call AI and compute.** Let an agent settle API, RPC or inference
  invoices in a stablecoin up to a daily allowance, without clicks.
- **Recurring vendor payouts.** Allowlist known supplier addresses and monthly
  caps. A new payee or an over-budget invoice escalates to you over the
  tunnel.
- **Gas and service refills.** Keep worker or relayer addresses funded within
  tight per-transaction and per-hour limits.
- **Scoped contract calls.** Allow specific target contracts and function
  selectors. Each call commits a hash of its calldata (`dataHash`). The module
  checks the target, selector and value, not the arguments, so allowlist only
  calls whose every argument is safe for the agent to choose.
- **Optional single-venue swaps (deferred).** A future opt-in adapter (M6)
  would decode swap calldata on-chain to enforce the token pair, maximum input
  and minimum output, never trusting a selector allowlist alone. It is not
  built.
- **Signed spend receipts.** Every automatic payment and every over-limit
  approval leaves an ML-DSA-87 signed document tied to the on-chain
  transaction by its attestation.

## What it is not

- **Not custody of anyone else's funds.** It targets owner-operated
  self-custody of your own smart account, not pooled customer deposits or
  third-party asset management.
- **Not the ERC-3643 Agent Gateway.** The [Agent Gateway](agent-gateway.md)
  lets agents perform issuer compliance and admin actions on someone else's
  regulated token. Agent Wallet lets an agent spend your own funds under your
  own rules.
- **Not a trading strategy or a fiat payment rail.** The agent decides what to
  pay; the module only bounds what it is allowed to spend. Fiat APIs are out
  of scope for v1.
- **Not on by default.** KEYflower core stays zero-dependency. The wallet is
  an optional module under `agent/`, and its EVM tooling is dev-only, under
  `contracts/`.

## Where next

- **What it does not protect against yet:** [Agent Wallet: status & limits](agent-wallet-limits.md).
- **What shipped and what is ahead:** [Agent Wallet: roadmap](agent-wallet-roadmap.md).
- **The other payment path:** [Payment cards (Stripe): how it works](card-rail.md), compared on [Agentic payments: the two paths](payments.md).
- **The tunnel the agent talks over:** [Agent tunnels](agent-tunnels.md) and [Tool policy reference](tool-policy.md).
- **Try it:** the [agents quick start](../../site/agents.html) sets up the tunnel; the Fuji pilot runbook, [`contracts/WALLET-FUJI-RUNBOOK.md`](../../contracts/WALLET-FUJI-RUNBOOK.md), deploys the module on testnet. The marketing page is the [Agent Wallet page](../../site/agent-wallet.html).
