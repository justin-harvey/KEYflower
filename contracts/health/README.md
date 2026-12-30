# Agent Wallet health harness (`contracts/health/`)

One command answers **"is the network performing as designed, or is a link broken?"**, and keeps the answer over time so trends and regressions show up.

```bash
cd contracts && nvm use 24
npm run health                        # local links + 2 fresh fuzz seeds (~45 s)
npm run health -- --quick             # local links + 1 short seed (~20 s)
npm run health:full                   # 4 seeds × 300 steps + the mutant self-test
npm run health -- --mutants --manifest ~/fuji-pilot/fuji-wallet.json \
  --policy ~/fuji-pilot/policy.json --outbox ~/fuji-pilot/outbox      # + the live Fuji pilot
npm run health:fuji -- --manifest … --policy … --outbox …           # live only, read-only
npm run health -- --seed h20261221T160814-0                         # replay one fuzz seed exactly
npm run health -- --check             # exit 1 when overall is down or unsafe (CI / cron)
npm run health -- --no-local --plant no-budget-charge --check       # TEST: fuzz a planted bug; must go red
```

Outputs go to `contracts/health/out/` (gitignored; `--out DIR` to move it):

| File | What |
|---|---|
| `dashboard.html` | link graphs (local + live), the per-link status strip across the last 60 runs, invariant and mutant tables. Hover a link for its checks. |
| `latest.json` / `latest.md` | the full scorecard of the last run |
| `history.jsonl` | one line per run, append-only: the trend source |
| `state/events-*.json` | incremental cursor for the live event scan (resumes where it stopped) |

## The network as links

Every check belongs to one link between two components, and every link has two halves: **what should pass passes** (liveness) and **what should be refused is refused** (safety).

| Status | Meaning |
|---|---|
| ✓ **ok** | every check as designed |
| ! **degraded** | works, but a soft limit is near: session expiring, budget or funds low, a proposal waiting on the owner, RPC slow or throttling, a mutant survived |
| ✗ **down** | a should-pass check failed: the link is broken, nothing flows |
| ⛔ **unsafe** | a should-refuse check passed: the link let through what it must stop (always outranks down) |
| – **skipped** | not measured this run (no manifest, no policy, no outbox) |

### Local links (shipped code on an in-process chain)

`links-local.mjs` drives the real `agent/wallet-mcp.mjs` desk, `agent/wallet-owner.mjs`, `contracts/scripts/wallet-relay.mjs` and `kf wallet serve` behind the real ML-KEM-1024 tunnel bridge, against a fresh EntryPoint v0.7 + OZ 5.4 ERC-7579 account + `KeyflowerSpendModule`. Nothing is re-implemented, so a failure means a shipped component broke or its contract with a neighbour changed.

| Link | Should pass | Should be refused |
|---|---|---|
| `tunnel` | handshake, an allowed tool answers | a tool outside the peer policy; plaintext on the wire |
| `desk-sign` | in-policy PAY signed; doc verifies vs the pinned desk | edited amount; unbudgeted asset |
| `desk-chain-gate` | desk sees its bound session on-chain | an unbound identity signing |
| `relayer-gate` | (no gas spent on refusals) | unpinned identity, re-pointed payee, CRL-revoked desk |
| `relayer-path` / `userop-path` | executeSpend / UserOp execute | replay of an executed bundle |
| `entrypoint-module` | session-key UserOp validates | a UserOp signed by another key; (M7) a session-key UserOp whose worst-case gas exceeds the session's gas allowance |
| `funds` / `token` | exact value delivered | value moving for a proposal; a token that returns false |
| `approval-request` | owner sees the proposal; it verifies | a request from an unpinned desk |
| `owner-decision` | PQ APPROVE relayed, executed, exact amount | an APPROVE signed by the agent's own desk |
| `kill-switch` | spending resumes after restore | spending after suspend; after pause even with a fresh session |
| `wire-format` | domain, typehashes, verdict bits, intent ids match | a one-wei change keeping its id |
| `module-account` | install + session registration | a stranger registering a session; module ERC-1271 |

### Live links (a deployed pilot, read-only: no keys, no gas)

`links-live.mjs` takes the `deploy-wallet-fuji.mjs` manifest (+ optional `policy.json` and desk outbox): RPC + chain head freshness, canonical EntryPoint, module installed + initialized + not paused, the deployed module's wire format, session (active, current generation, policyHash == the file, fingerprint not revoked, days to expiry, and (M7) that the deployed module bounds agent UserOp gas: a pre-M7 module reports **unsafe**), **what the module would decide for a spend right now** (a 1-wei in-policy PAY must be `allow`, a stranger payee and an over-cap amount must not execute, and all three must equal the M1 JS engine), budget headroom per asset, funds, the owner approval loop (incremental event scan: executed / proposed / decided counts, approval latency, proposals waiting on the owner), the outbox backlog and (threat model F5/F8) **`live-pq-attestation`**: every on-chain spend and owner decision must cite an ML-DSA-87 document that verifies from the desk outbox (`agent/wallet-audit.mjs`, own event cache + cursor in `out/state/`). An unattested spend, the signature of a leaked session key, reports **unsafe**. Needs `--outbox`.

Public RPC notes, both learned on the first live run: the public Fuji endpoint caps `eth_getLogs` at **100 blocks** (the scan adapts to the advertised cap and persists its cursor) and rate-limits bursts (throttling is reported as degraded, never as down; the next run resumes).

## Design conformance: the M7 stateful fuzz (`wallet-fuzz.mjs`)

Seeded, fully deterministic (one PRNG; the model pins every block's timestamp and previews run at the `pending` block). Two accounts, three agent session keys, both spend paths, owner decisions (direct, ERC-1271, M4 PQ-cited, cross-account forgeries), every kill switch, session replacement, uninstall / reinstall, a failing token, window-boundary and expiry time jumps, malformed and forbidden-selector intents, replays, an approve → kill → execute race, and (F4) the decision co-signer: register / replace / remove with per-asset allowances, co-signer approvals and denials (good, wrong key, stale serial, zero PQ attestation), cross-role probes, and a void → old-co-signer-signs race; (F3) sponsored agent UserOps through two paymasters the owners allow / disallow per account (the sponsor's EntryPoint deposit is reconciled like an account balance). Clean intents dominate, with at most one injected fault each, and an owner that repairs things about half the time, so every link is exercised broken and restored.

| Invariant | Kind | Checked after every step |
|---|---|---|
| `VERDICT_ORACLE` | conformance | M1 JS `evaluateSpend` + shadow liveness == on-chain `previewSpend` == the real outcome, on both paths (incl. the UserOp AA22 / AA23 / AA24 / gas-allowance / execution-failure split) |
| `BUDGET_CAP` | safety | an autonomous spend never exceeds perTx nor pushes its window past perWindow |
| `NO_DEAD_EXECUTION` | safety | nothing executes for a suspended / revoked / paused / uninstalled / replaced / expired session |
| `VALUE_CONSERVATION` | safety | every wei and token unit that left an account is an executed spend or UserOp gas; every payee got exactly that |
| `NONCE_MONOTONIC` | safety | the agent nonce moves +1 per accepted intent, never back, never on a refusal; spent nonces never replay |
| `PROPOSAL_FSM` | safety | None→Pending→{Approved, Rejected}, Approved→{Executed, Rejected}; terminal stays terminal |
| `ACCOUNT_ISOLATION` | safety | a step on one account never changes another account's module storage or balances; one owner cannot decide for another account |
| `STATE_RECONCILE` | conformance | every on-chain view (sessions, budgets incl. spent-this-window, nonces, flags, proposals) == the shadow model |
| `SIM_FIDELITY` | conformance | a pending-block simulation and the mined transaction agree |
| `COSIGNER_BOUND` | safety (F4) | a co-signer decision lands iff the model says it may (live signer, current serial, PQ attestation, FSM, allowance); what one co-signer serial approved per asset never exceeds its allowance; the event's `allowanceLeft` and the on-chain `getCoSigner` / `coSignerAllowance` views == the model; a voided co-signer (replaced, removed, module reinstalled) never decides again; no key is both the live co-signer and an agent |
| `ACCOUNT_CAP` | safety (F11) | what all agents of an account spend together without the owner never passes the cap set for that asset and window; the count survives a new session, a new amount and a reinstall; `setAccountCap` lands iff the model says it may; the on-chain cap and count == the model |
| `GAS_BOUND` | safety (M7) | each included agent UserOp debits exactly its worst-case prefund from the session's gas allowance and costs no more; a rejected one debits nothing; on-chain allowance == the model; agent UserOp gas an account paid <= the allowance ever granted to it |

**Detector self-test (`mutants.mjs`).** A green run only means something if the invariants can go red. Nineteen realistic bugs are applied to the real module source and compiled with the same solc settings (cached by source hash in `out/wallet-mutants/`): budget never charged, window never resets, pause ignored, nonce not consumed, approved proposals skip the liveness check, budgets not account-scoped, owner signature unchecked, (M7) gas allowance never debited, (M7) UserOp validity window dropped, (F4) co-signer allowance never debited, (F4) co-signer survives an uninstall + reinstall, (F4) the live co-signer accepted as an agent, (F3) paymaster allowlist ignored, (F3) paymaster gas limits not counted, per-tx cap off by one. All fifteen are caught (see `npm run test:wallet-mutants`). Each mutant gets up to 3 independent seeds × 250 steps and stops at the first kill, so a rare-path bug does not hinge on one random stream; one that survives all three is reported as a harness blind spot (degraded), never as a pass.

Every run uses fresh seeds (`h<timestamp>-<n>`), so coverage keeps growing over time; any failing seed replays exactly with `--seed`.

## Gates

- `npm run test:wallet-invariants`: 3 fixed seeds × 250 steps, every invariant exercised with 0 violations, all 17 on-chain verdict bits, 29 outcome classes on both paths (incl. M7 `userop:rejected:AA22` and `userop:rejected:gas`, 2 F3 sponsored classes, 8 F4 co-signer classes), a balanced verdict mix, deterministic replay (47 checks, ~1 min).
- `npm run test:wallet-mutants`: all 19 mutants caught (~1-2 min once compiled).
- Both are in `npm run test:wallet` / `npm test` here.

## Running it on a schedule

**On GitHub, every night:** `.github/workflows/wallet-health.yml` runs `--full` (links, four
fresh seeds, all mutants) and keeps the dashboard as an artifact, with the earlier nights in
it. A `down` or `unsafe` run, or one that ends without a result, opens one issue
(`alert.mjs`), or comments on it while it is open. `degraded` does not. To test the alert,
start the workflow by hand with `plant` = `no-budget-charge`: it opens a separate `[test]`
issue. GitHub runs schedules only from `main`, and stops them after 60 days without activity
in the repository. The live probes are not part of it: the desk outbox holds payment reasons
and evidence, and this repository is public.

**On your own machine, with the live probes:**

The harness is meant to run regularly so `history.jsonl` and the status strip mean something. Example crontab (local, every 6 hours, live probes included):

```cron
0 */6 * * * cd ~/keyflower/contracts && . ~/.nvm/nvm.sh && nvm use 24 >/dev/null && node health/run.mjs --manifest ~/fuji-pilot/fuji-wallet.json --policy ~/fuji-pilot/policy.json --outbox ~/fuji-pilot/outbox --label cron >> health/out/cron.log 2>&1
```

## Behaviours the model encodes (by design, worth knowing)

- `executeApproved` checks the session is live and the same serial, but not session expiry: since a proposal's deadline is at most the session's `expiresAt`, an owner-approved spend can execute at most at the expiry second itself.
- An owner can approve a proposal whose session was since replaced (it becomes `Approved`) but it can never execute (`ApprovalVoid`); a UI should hide such approvals.
- After an uninstall, agent UserOps fall through to the account's owner signer and fail `AA24`; the relayer path fails `NO_SESSION`.

## Honest limits

- Local probes and fuzz run on Hardhat (EDR) with chain id 43113; the live probes are read-only and cannot exercise refusals that need a signature (those are covered locally).
- The fuzz checks the module against an independent model and the M1 JS engine, which were written by the same author as the module: agreement is strong evidence, not proof. It is not a substitute for the third-party audit (M7) or a real-bundler ERC-7562 trace (M5).
- `pqAttestation` values in the fuzz are random 32-byte commitments: the chain only checks they are non-zero; real ML-DSA-87 documents are exercised by the local link probes.
