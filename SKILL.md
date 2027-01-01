---
name: keyflower
description: Post-quantum keystore, ML-DSA-87 peer identity & CRL pinning, authenticated online ML-KEM-1024 agent pairing, zero-trust WebSocket relay, and deny-by-default encrypted MCP tunnels (zero dependencies, Node 24+). Use when an agent needs to establish encrypted peer-to-peer or MCP channels, sign/verify artifacts, prove identity, or encrypt secrets locally without external CAs or cloud KMS.
---

# KEYflower Agent Skill

Zero-dependency post-quantum cryptography CLI (`kf`) and ESM library built on Node 24's native **ML-KEM-1024**, **ML-DSA-87**, **HKDF-SHA384**, **PBKDF2-HMAC-SHA384**, and **AES-256-GCM**.

## Requirements & Installation

- **Runtime:** Node.js `>= 24.0.0` (native OpenSSL 3.5+ ML-KEM-1024 & ML-DSA-87).
- **Install:**
  ```bash
  npm install -g keyflower
  # or run directly:
  npx keyflower help
  # or install as a library:
  npm install keyflower
  ```
- **Non-interactive passphrases:** Set `KEYFLOWER_PASSPHRASE` (and `KEYFLOWER_NEW_PASSPHRASE` for `kf passwd` / `kf id rotate`). Never echo secrets into logs or stdout.

## Critical Security Rules for Agents

1. **Never transmit `*.pollen` (`0600`) over an untrusted network or public relay.** Pollen grains carry secret root/genome material meant for offline/air-gapped channels (QR, acoustic GGwave, USB). For online agents, ALWAYS use `kf pair` (authenticated ephemeral ML-KEM-1024 handshake) instead.
2. **Never skip `--expect <FPR|@alias>`.** Always pin the remote peer's ML-DSA-87 identity card (`*.id.json`, safe to share publicly) in `trusted.json` via `kf id trust` before pairing or opening tunnels. Commands that connect to a peer, or wait for one, refuse without it. Never pass `--allow-unpinned` unless a person told you to for this peer.
3. **Check revocations fail-closed.** Import any peer `*.revoke.json` into the local CRL (`kf id crl import`); revoked fingerprints override `trusted.json`, `garden.json`, and `--expect`, and end tunnels that are already running. A list named with `--crl` has to exist.
4. **Always enforce `--policy` on exposed MCP servers.** `kf mcp serve --policy policy.json --expect @client` applies deny-by-default method/tool/resource/prompt authorization for the ML-DSA-87 identity you name with `--expect`. The listener checks that identity on the first message, and closes a running tunnel when it is revoked.
5. **Respect honest boundaries:** `ratchet.mjs` and `handshake.mjs` are unaudited implementations of known cryptographic patterns over OpenSSL 3.5 vetted primitives; stock Node 24 is not FIPS 140-3 validated; ciphertext length leaks unless `--pad-bucket <64..65536>` is set.

## Core Workflows

### 1. Create an Agent Identity & Share Public ID Card

```bash
# Plant a suite v2 flower (mode 0600, AES-256-GCM + PBKDF2-HMAC-SHA384)
KEYFLOWER_PASSPHRASE="..." kf plant --label agent-a -f agent-a.flower

# Export a strictly public, zero-secret ML-DSA-87 identity card (mode 0644)
KEYFLOWER_PASSPHRASE="..." kf id export -f agent-a.flower -o agent-a.id.json --claim role=mcp-host

# Pin a remote agent's public identity card for tunnel + signing scopes (always pin --expect out of band)
kf id trust agent-b agent-b.id.json --expect "<Agent B's SHA-384 fingerprint>" --scopes tunnel,sign,auth
kf id list --json
```

### 2. Pair Two Online Agents Over a Zero-Trust Relay (No Inbound Ports)

Start a stateless blind relay anywhere (or point at an existing `wss://` relay):

```bash
kf relay serve --listen 127.0.0.1:8080
```

Both agents run `kf pair` (in either order). `--room auto` deterministically derives the same opaque room ID from the two pinned fingerprints without exposing them in the URL:

```bash
# Agent B (responder):
KEYFLOWER_PASSPHRASE="..." kf pair \
  --relay wss://relay.example.com --room auto \
  --role responder --expect @agent-a \
  -f agent-b.flower -s ab.session --json

# Agent A (initiator):
KEYFLOWER_PASSPHRASE="..." kf pair \
  --relay wss://relay.example.com --room auto \
  --role initiator --expect @agent-b \
  -f agent-a.flower -s ab.session --json
```

Add `--hybrid` to fold an extra ephemeral X25519 leg alongside ML-KEM-1024.

### 3. Run an Encrypted MCP Server & Client Over the Relay

```bash
# Agent B (exposes a local stdio MCP server with deny-by-default policy):
KEYFLOWER_PASSPHRASE="..." kf mcp serve \
  --relay wss://relay.example.com --room auto \
  --expect @agent-a --policy policy.json --pad-bucket 4096 \
  -f agent-b.flower -s ab.session -- node ./my-mcp-server.mjs

# Agent A (attaches an MCP host's stdio to the encrypted relay tunnel):
KEYFLOWER_PASSPHRASE="..." kf mcp connect \
  --relay wss://relay.example.com --room auto \
  --expect @agent-b --pad-bucket 4096 \
  -f agent-a.flower -s ab.session
```

Raw line tunnels work identically with `kf tunnel listen` / `kf tunnel connect` (supporting `unix:///path.sock`, `tcp://host:port`, `ws://`, and `wss://`).

### 4. Sign & Verify Artifacts, Prove Identity, or Encrypt Files

```bash
# Detached ML-DSA-87 signature (*.kfsig, mandatory context binding)
KEYFLOWER_PASSPHRASE="..." kf id sign artifact.tar.gz --context release -f agent-a.flower -o artifact.tar.gz.kfsig
kf id verify artifact.tar.gz --sig artifact.tar.gz.kfsig --context release --expect @agent-a --json

# Single-use challenge-response proof of possession
kf id challenge --audience "api.example.com" --ttl 60 -o ch.json
KEYFLOWER_PASSPHRASE="..." kf id prove ch.json -f agent-a.flower -o proof.json
kf id verify-proof proof.json --challenge ch.json --audience "api.example.com" --expect @agent-a --json

# Local file encryption (L2 stable storage key survives kf grow; --epoch locks out on kf grow)
KEYFLOWER_PASSPHRASE="..." kf encrypt secret.bin -o secret.bin.kf -f agent-a.flower
KEYFLOWER_PASSPHRASE="..." kf decrypt secret.bin.kf -o secret.out -f agent-a.flower

# Rotate or revoke an agent identity (ID5) & import into fail-closed local CRL
KEYFLOWER_PASSPHRASE="..." kf id revoke --prepare -o agent-a.revoke.json -f agent-a.flower
kf id crl import agent-b.revoke.json && kf id crl list --json
KEYFLOWER_PASSPHRASE="..." KEYFLOWER_NEW_PASSPHRASE="..." kf id rotate --old agent-a.flower --new agent-a-v2.flower -o agent-a.rotate.json
kf id trust agent-a --rotation agent-a.rotate.json --scopes tunnel,sign,auth
```

### 5. Multi-Agent Isolation & Live Revocation (`kf garden`, L6-L7)

```bash
kf garden init --name ops --topology star --hub hub --dir ./ops-garden
kf garden plant hub  --tenant core --own-passphrase --dir ./ops-garden
kf garden plant acme --tenant acme --own-passphrase --dir ./ops-garden
kf garden wire --dir ./ops-garden
kf garden policy grant acme --tools echo,add --dir ./ops-garden
kf mcp serve --garden ./ops-garden --plot hub --peer acme --listen unix:///tmp/hub.sock -- node ./my-mcp-server.mjs
kf garden retire acme --scrub --emit-revocation acme.revoke.json --dir ./ops-garden
```

### 6. Agentic Payments (preview, two paths, test money only)

Two very different ways for an agent to spend its owner's money. The agent never holds a key or a card number; it sends ML-DSA-87 signed requests, and anything over a limit waits for the owner's signed approval. Compare them first: https://keyf1ower.netlify.app/wiki/payments.html

- **On-chain wallet (Avalanche):** preview, Fuji testnet only, unaudited. Limits enforced on-chain by the owner's smart account; settles in seconds, final. Desk tools `wallet_pay`, `wallet_transfer`, `wallet_call`, `wallet_status` (`kf wallet serve` behind `kf mcp serve`). Setup: https://keyf1ower.netlify.app/setup/agent-wallet.html
- **Payment cards (Stripe Issuing):** in development, tested against a local Stripe simulator, Stripe sandbox pending; test keys only, live keys refused. One single-use virtual card per approved intent; a real-time webhook approves or declines each charge against the signed intent. There is no agent card tool yet (`wallet_card_pay` is milestone C4). Setup: https://keyf1ower.netlify.app/setup/card-rail-try.html

```bash
npm run card:try                                   # repo checkout: the card path end to end against the simulator
kf wallet card categories --search cloud          # the merchant categories a policy may allow (Stripe's 292; word, name or MCC)
kf wallet card policy card-policy.json             # validate a card policy; prints its hash (a made-up category is refused, with suggestions)
kf wallet card issue intent.json --policy card-policy.json --policy-hash "<hash>" --expect "<desk fpr>" --owner "<owner fpr>"
kf wallet card webhook --expect "<desk fpr>" --owner "<owner fpr>"   # KEYFLOWER_STRIPE_WEBHOOK_SECRET from the environment
kf wallet card auth-log                            # exits 2 on any alert
kf wallet card review --expect "<desk fpr>" --owner "<owner fpr>"    # cards paused after 3 declines: what checkout sent and the fix; the owner runs --reopen ID or --close ID
```

Never put a card number, CVC or Stripe key in a prompt, a log, memory or a tool argument.

## Programmatic ESM Exports (Node 24+)

The npm release `keyflower@0.4.0` has 30 subpath exports. The `keyflower/agent/*` ones are unaudited previews.

```js
import { plant, encrypt, decrypt, identityFingerprint } from "keyflower";
import { createOnlineInitiator, createOnlineResponder, deriveRelayRoom } from "keyflower/handshake";
import { initInitiator, initResponder, ratchetEncrypt, ratchetDecrypt } from "keyflower/ratchet";
import { exportIdentityCard, verifyIdentityCard, signArtifact, verifyArtifact } from "keyflower/identity";
import { openGardenTunnelEndpoint, retireInGarden } from "keyflower/garden";
import { createRelayServer } from "keyflower/tunnel/relay-server";
import { runOnlineHandshakeOverRelay, bindBridgeToRelay } from "keyflower/tunnel/relay";
import { createNetListener, createNetClient } from "keyflower/tunnel/net";
import { startReliableHostBridge, startReliableResponderBridge } from "keyflower/tunnel/mcp";
import { loadLivePolicyFile } from "keyflower/tunnel/policy";
import { rotateTaskEpoch, scrubAndUnlink } from "keyflower/tunnel/lifecycle";
import { getProvider } from "keyflower/hwkey";
```

## Canonical References

- Setup guides, step by step (install, first key, pairing, connecting agents, tool policy): https://keyf1ower.netlify.app/setup/
- Wiki (every command, the library, limits; start with "For AI agents"): https://keyf1ower.netlify.app/wiki/ and https://keyf1ower.netlify.app/wiki/for-ai-agents
- Live site & offline visual tools: https://keyf1ower.netlify.app/
- LLM discovery index: https://keyf1ower.netlify.app/llms.txt
- Source repository & audit specs (`CRYPTO.md`, `CRYPTO-INVENTORY.md`, `WIRE-FORMAT.md`, `relay/README.md`, `bench/README.md`): https://github.com/justin-harvey/KEYflower
- npm package: https://www.npmjs.com/package/keyflower
