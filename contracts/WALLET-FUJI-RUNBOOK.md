# Avalanche Fuji Pilot Runbook: KEYflower Agent Wallet (M5)

Deploy a spend-limited AI-agent wallet on **Avalanche Fuji C-Chain** (`chainId 43113`), then make one payment inside the limits and one over-limit payment that waits for your approval. Every command below is also run, in order, by `npm run test:wallet-fuji` against a local node, so if this doc and the code drift apart, that test fails.

> **Testnet only, unaudited.** The module, the pilot account and the relayer have had no third-party audit (Agent Wallet M7). The script refuses Avalanche mainnet (`43114`). Use throwaway keys only.

What you end up with:

```
agent (any MCP client) ──► kf wallet serve (desk, ML-DSA-87 identity, policy preflight)
                              │ outbox/*.spend.json (PQ-signed intents)
                              ▼
                     wallet-relay.mjs (holds the agent's EVM session key; PQ + on-chain gates)
                              ▼
         KeyflowerSpendModule ◄── installed on ──► ERC-7579 smart account (owner = you) ──► payee
                              ▲
     you: kf wallet review / approve ─► sign-decision (your owner key) ─► relayer executes
```

## Prerequisites

- **Node.js 24+** (`nvm use 24`), and from the repo root: `cd contracts && npm install --no-audit --no-fund && npm run build:wallet`.
- Optional rehearsal on your machine first (about 20 s, no keys, no network): `npm run test:wallet-fuji`.
- **Fuji network:** RPC `https://api.avax-test.network/ext/bc/C/rpc` (the script's default; any Fuji RPC works with `--rpc URL`), explorer `https://testnet.snowtrace.io`, faucet `https://core.app/tools/testnet-faucet/?subnet=c&token=c`.
- **Four throwaway EVM keys.** Generate them with `node -e 'const {Wallet}=require("ethers");for(const k of ["DEPLOYER","RELAYER","OWNER","SESSION"]){const w=Wallet.createRandom();console.log(k+"_KEY="+w.privateKey+"  # "+w.address)}'` (run inside `contracts/`, which has ethers installed).

| Key | Who holds it | Needs AVAX? | What it does |
|---|---|---|---|
| `DEPLOYER_KEY` | you, once | yes, about 0.25 | deploys, funds the account with 0.2 AVAX, submits your owner UserOps |
| `OWNER_KEY` | you (in production: a hardware wallet) | no | owns the smart account; signs install, session, approvals, kill switch |
| `SESSION_KEY` | the relayer only, never the agent | no | the agent's EVM session key, leashed on-chain by the module |
| `RELAYER_KEY` | the relayer | yes, about 0.05 | pays gas for `executeSpend` / decisions |

Fuji gas is very cheap (the plan step prints the current `maxFeePerGasGwei`); almost all of the AVAX is the account's own float for the agent to spend.

Keep the keys in a file outside the repo and load it per shell: `set -a; . ~/fuji-pilot.env; set +a`. Never commit it.

## Step 1: KEYflower identities

```bash
cd contracts
export KEYFLOWER_PASSPHRASE='…'          # or let kf prompt
node ../cli.mjs plant -f desk.flower  --label fuji-wallet-desk    # the agent desk's ML-DSA-87 identity
node ../cli.mjs plant -f owner.flower --label fuji-wallet-owner   # YOUR identity, for approvals
DESK_FP=$(node ../cli.mjs wallet info -f desk.flower  --json | node -pe 'JSON.parse(require("fs").readFileSync(0)).pqFingerprint')
OWNER_FP=$(node ../cli.mjs wallet info -f owner.flower --json | node -pe 'JSON.parse(require("fs").readFileSync(0)).pqFingerprint')
```

(`kf` works in place of `node ../cli.mjs` if KEYflower is installed globally.)

## Step 2: Plan (read-only)

```bash
DEPLOYER_KEY=$DEPLOYER_KEY node scripts/deploy-wallet-fuji.mjs plan
```

Expect `"entryPointLive": true` (the canonical EntryPoint v0.7 `0x0000000071727De22E5E9d8BAf0edAc6f37da032` is on Fuji), `"problems": []`, `"ok": true`. An unfunded deployer shows up here, before anything is broadcast.

Options: `--fund-avax 0.1` for a smaller float; `--stablecoin 0x5425890298aed601595a70AB815c96711a31Bc65` to use Circle's Fuji USDC instead of deploying the pilot `tUSD` (then fund the account yourself at `faucet.circle.com`).

## Step 3: Deploy

```bash
DEPLOYER_KEY=$DEPLOYER_KEY node scripts/deploy-wallet-fuji.mjs deploy \
  --owner <OWNER address> --out fuji-wallet.json
```

This deploys `KeyflowerSpendModule`, a `TestERC7579Account` (OpenZeppelin 5.4 `AccountERC7579` with an ECDSA owner, pointed at the canonical EntryPoint), and `PilotStablecoin` (`tUSD`, 6 decimals, mint is owner-only so nobody can grief it), mints 1000 tUSD to the account and sends it 0.2 AVAX. `fuji-wallet.json` is the manifest every later step reads; it includes Snowtrace links.

```bash
node scripts/deploy-wallet-fuji.mjs verify --manifest fuji-wallet.json
```

At this point verify fails **only** on the two "module installed" checks. That is expected.

## Step 4: Install the module (owner UserOps)

```bash
OWNER_KEY=$OWNER_KEY DEPLOYER_KEY=$DEPLOYER_KEY node scripts/deploy-wallet-fuji.mjs install --manifest fuji-wallet.json
```

Two UserOps signed by the owner key install the module as validator (type 1) and executor (type 2). The deployer submits them straight to `EntryPoint.handleOps` (self-bundled; set `BUNDLER_KEY` to submit from another key). The account pays the prefund from its float. Running it again is a no-op.

## Step 5: Spend policy

```bash
node scripts/deploy-wallet-fuji.mjs policy-template --manifest fuji-wallet.json \
  --agent <SESSION address> --payees <a payee address you control> --out policy.json
```

The template: 0.01 AVAX per tx and 0.03 per hour, 10 tUSD per tx and 25 per day, one allowlisted payee, no contract calls, expires in 7 days (`--days N`), signed requests valid for up to a day (`maxIntentTtlSeconds` 86400: how long an over-limit request can wait for you), and a **gas allowance** of 0.05 AVAX (`--gas-allowance N`): the most the agent's UserOps may ever cost the account in fees over the session (Agent Wallet M7; see [AGENT-WALLET-THREAT-MODEL.md](../AGENT-WALLET-THREAT-MODEL.md) section 6). Each UserOp is charged its worst case, `(verificationGasLimit + callGasLimit + preVerificationGas) × maxFeePerGas`. A policy without `gasAllowance` allows no agent UserOps at all (the relayer path still works). Edit `policy.json` if you want other limits, then check it:

```bash
node ../cli.mjs wallet policy policy.json -f desk.flower --json > set-session.json
```

## Step 6: Register the agent session

```bash
OWNER_KEY=$OWNER_KEY DEPLOYER_KEY=$DEPLOYER_KEY node scripts/deploy-wallet-fuji.mjs session \
  --manifest fuji-wallet.json --set-session set-session.json
node scripts/deploy-wallet-fuji.mjs verify --manifest fuji-wallet.json --policy policy.json
```

`session` first re-checks `set-session.json` against the manifest (chain, module, account, agent, recomputed `policyHash`) and refuses a mismatch. Then `setSession` binds the session key to the desk's ML-DSA-87 fingerprint and the policy hash. Every `verify` line must now be ✓.

`verify` also prints the session's remaining gas allowance. When it runs out, the relayer refuses UserOps before signing; top it up (it sets, not adds):

```bash
OWNER_KEY=$OWNER_KEY DEPLOYER_KEY=$DEPLOYER_KEY node scripts/deploy-wallet-fuji.mjs gas-allowance --manifest fuji-wallet.json --agent <SESSION address> --avax 0.05
```

With more than one agent on the account, also cap what they spend together. The per-agent limits add up otherwise:

```bash
OWNER_KEY=$OWNER_KEY DEPLOYER_KEY=$DEPLOYER_KEY node scripts/deploy-wallet-fuji.mjs account-cap --manifest fuji-wallet.json --avax 0.05
```

That is per day; `--window SECONDS` sets another window, `--stable N` caps the stablecoin, `--remove` lifts a cap.

## Step 7: One payment inside the limits

Set up the two commands once (bash arrays, because the fingerprints contain spaces):

```bash
RPC=https://api.avax-test.network/ext/bc/C/rpc
MODULE=$(node -pe 'require("./fuji-wallet.json").module')
PAYEE=<the payee address from step 5>
DESK=(node ../cli.mjs wallet serve --policy policy.json --rpc $RPC -f desk.flower \
      --state desk-state.json --outbox outbox --owner "$OWNER_FP")
relay() { SESSION_KEY=$SESSION_KEY RELAYER_KEY=$RELAYER_KEY node scripts/wallet-relay.mjs --rpc $RPC \
      --module $MODULE --expect "$DESK_FP" --outbox outbox --policy policy.json "$@"; }
pay() { echo "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"wallet_pay\",\"arguments\":{\"to\":\"$PAYEE\",\"amount\":\"$1\",\"reason\":\"$2\"}}}" | "${DESK[@]}"; }
```

`relay` is the same relayer as `kf wallet relay` (M3 follow-up): `SESSION_KEY=$SESSION_KEY RELAYER_KEY=$RELAYER_KEY node ../cli.mjs wallet relay --rpc $RPC --policy policy.json --expect "$DESK_FP" --outbox outbox` does the same pass, resolves `@alias` pins and the kf revocation list, defaults `--outbox` to the desk's own, and exits 1 if a bundle was rejected. Either works for this runbook.

In production an agent reaches the desk over the KEYflower tunnel (`kf mcp serve --policy … -- kf wallet serve …`); for the pilot, one JSON-RPC line on stdin stands in for the agent:

```bash
pay 5000000000000000 "fuji pilot: in-limit payment"     # 0.005 AVAX
relay
```

The desk answers `"decision": "allow"` and writes a PQ-signed bundle to `outbox/`; the relayer prints `executed … → 0x<tx>`. The payee's balance on Snowtrace goes up by 0.005 AVAX, sent by the smart account. (`relay --watch` keeps the relayer running.)

## Step 8: One over-limit payment, approved by you

```bash
pay 20000000000000000 "fuji pilot: over the per-tx cap"   # 0.02 AVAX, over the 0.01 cap
relay
```

The desk answers `"decision": "needs-approval"`, `"violations": ["OVER_PER_TX"]`; the relayer prints `proposed …`. The module has written an on-chain proposal and no funds moved. Now, as the owner:

```bash
node ../cli.mjs wallet review -f owner.flower --expect "$DESK_FP" -- "${DESK[@]}"   # lists it, verified against the pinned desk
node ../cli.mjs wallet approve outbox/proposed/<file>.spend.json -f owner.flower --expect "$DESK_FP" \
  --reason "pilot: approved" -o decision.json                                         # ML-DSA-87 APPROVE, offline
SIG=$(OWNER_KEY=$OWNER_KEY node scripts/deploy-wallet-fuji.mjs sign-decision decision.json --manifest fuji-wallet.json)
node ../cli.mjs wallet review --submit decision.json --owner-signature $SIG -- "${DESK[@]}"
relay --owner "$OWNER_FP"
```

Expect `APPROVE + executed …`. The payee receives 0.02 AVAX, and the `ProposalDecided` event on Snowtrace cites your ML-DSA-87 approval attestation. `sign-decision` stands in for your device: the relayer never holds `OWNER_KEY`. (Alternative for an always-on relayer: register a scoped decision co-signer, `OWNER_KEY=$OWNER_KEY DEPLOYER_KEY=$DEPLOYER_KEY node scripts/deploy-wallet-fuji.mjs co-signer --manifest fuji-wallet.json --signer <CO_SIGNER address> --avax 0.05`, and run the relayer with `CO_SIGNER_KEY`. It can deny anything and approve only up to that allowance, and it has no power over the account. Avoid running the relayer with `OWNER_KEY`: that puts an owner key on a server.)

Optional, sponsored agent UserOps (F3): allow a sponsoring paymaster for the account with `OWNER_KEY=$OWNER_KEY DEPLOYER_KEY=$DEPLOYER_KEY node scripts/deploy-wallet-fuji.mjs paymaster --manifest fuji-wallet.json --address <PAYMASTER>` (`--remove` disallows it), then run the relayer in UserOp mode with `--paymaster <PAYMASTER>`. The account then pays no gas, and the session's gas allowance still caps each op. Allow only a pure sponsor: a paymaster's `postOp` can charge the account. The relayer refuses before signing if the paymaster is not allowed on that account.

## Incident response

```bash
OWNER_KEY=$OWNER_KEY DEPLOYER_KEY=$DEPLOYER_KEY node scripts/deploy-wallet-fuji.mjs kill-switch --manifest fuji-wallet.json --suspend-agent <SESSION address>
#   or --pause / --unpause (all agents on the account), or --revoke-pq 0x<desk bytes16 from kf wallet info>
```

After a suspension, `verify --policy` fails on the session, `kf wallet serve --rpc` refuses to start, and the relayer refuses every bundle before spending gas.

## Done-when (M5)

- [ ] Someone other than the author follows steps 1 to 8 on Fuji from this doc alone; record the manifest and the tx hashes (in-limit `executed`, over-limit `proposed`, `APPROVE + executed`) in the backlog.
- [ ] A public ERC-4337 bundler (for example Pimlico or Alchemy on Fuji) accepts the agent's UserOp (`--mode userop --entry-point 0x0000000071727De22E5E9d8BAf0edAc6f37da032`), which is the real ERC-7562 validation-rule check. The self-bundled path above does not exercise it.

## Known pilot limits

- `TestERC7579Account` is a pilot account; a production deployment installs the same module on an audited ERC-7579 account (Safe7579, Kernel, Nexus).
- Owner UserOps sign the raw `userOpHash` with `OWNER_KEY`, so a hardware wallet cannot sign them yet; owner *decisions* are EIP-712 and hardware-wallet friendly.
- The first pilot module (deployed 2026-12-21, before M7) has no gas allowance: a holder of the session key could make the account pay any gas fee. `verify` and `npm run health` flag such a module; redeploy with the current module.
- The ML-DSA-87 check on spend intents and owner decisions runs off-chain (desk and relayer); on-chain authority is the session key and the account owner (M4 limit, see `AGENT-WALLET-PLAN.md`).
