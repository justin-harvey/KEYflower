## Versions at a glance

| Version | Date | Where | Status |
|---|---|---|---|
| `0.4.0` | December 2026 | [`main`](https://github.com/justin-harvey/KEYflower), **not on npm yet** | Next release |
| `0.3.1` | 2026-12-06 | [GitHub release](https://github.com/justin-harvey/KEYflower/releases/tag/v0.3.1), [npm](https://www.npmjs.com/package/keyflower/v/0.3.1) (`latest`) | Current release |
| `0.3.0` | 2026-12-06 | npm only (no GitHub tag or release) | Superseded by 0.3.1 the same day |
| `0.2.0` | 2026-12-06 | [GitHub release](https://github.com/justin-harvey/KEYflower/releases/tag/v0.2.0) | Pre-release |
| `0.1.0` | 2026-12-06 | [GitHub release](https://github.com/justin-harvey/KEYflower/releases/tag/v0.1.0) | Pre-release, first tagged version |

Every version is pre-production: the external gates in
[`tunnel/PRODUCTION-GATES.md`](../../tunnel/PRODUCTION-GATES.md) (an
independent cryptographic audit, a run on a real FIPS 140-3 host, and an
operational key-hygiene review) are still open. See
[Security model & limits](security-model.md).

## Release notes

### Unreleased: agentic payments, two paths (docs)

- A **Payments** tab on the site, the wiki and the setup portal, with two
  separate paths: the on-chain wallet on Avalanche (the Agent Wallet, renamed
  in the docs) and **payment cards** on Stripe Issuing (in development, card
  rail C1 to C3: card intents and policy, the issuer, the real-time webhook,
  `kf wallet card`). See [Agentic payments: the two paths](payments.md).
- `npm run card:try` runs the card path end to end against a local Stripe
  simulator, with no Stripe account.

### 0.4.0: agents that act, and messages in flowers

Everything marked preview is **unaudited**. The on-chain parts have only run on
the Avalanche Fuji testnet: do not use them with real funds.

- **Hidden bouquets** (preview): a very short message, up to 11 or 20 bytes,
  hidden in what a flower picture shows. `kf bouquet` with `hide`, `reveal`,
  `key`, `serve` and `pack`, picture keys made by `kf pair`, key files and key
  pictures, a [setup page](../../site/setup/hidden-bouquet.html) that does it all in the browser,
  and logged tools for AI agents. It hides the message, not the use of KEYflower.
  See [Hidden bouquets](hidden-bouquets.md).
- **Agent Wallet** (preview, milestones M0 to M7): an AI agent spends from your
  ERC-4337 / ERC-7579 smart account within limits you set, with ML-DSA-87 signed
  spend intents, owner approvals over the tunnel (`kf wallet review`), a
  post-quantum attestation audit (`kf wallet audit`) and a relayer
  (`kf wallet relay`), which can run on another machine than the desk.
  `kf wallet review --watch` tells you when a request arrives. See [Agent Wallet](agent-wallet.md).
- **ERC-3643 Agent Gateway** (preview, roadmap items 1 to 5): agents request
  actions on permissioned tokens through dual-signed intents (`kf erc3643`), with
  post-quantum guardian approvals, Safe multisig support, an event indexer and
  audit store, and an Avalanche L1 precompile that verifies ML-DSA-87 on-chain.
  See [Agent Gateway](agent-gateway.md).
- **Library:** 30 import paths, up from 19. New: `keyflower/hwkey`,
  `keyflower/tunnel/lifecycle` and nine `keyflower/agent/*` modules. See
  [Library API](library-api.md).
- **Signing domains:** nine more, seven of them for the preview modules, 23 in all.
- **The site:** agents, identity and files pages, this wiki, and step-by-step
  setup guides.

- **Security, may break scripts:**
  - **No unchecked peers.** Every command that connects to a new peer or waits for
    one needs `--expect "<fingerprint|@alias>"`: `kf pollinate`, `kf tunnel`,
    `kf mcp`, `kf chat start`, `kf live --peer` and `kf garden link --peer`.
    `--allow-unpinned` goes on without the check. In code,
    `createInitiatorBridgeSession`, `createResponderBridgeSession`,
    `pairExternalPeer` and `linkExternalInGarden` need `expectPeerFingerprint` or
    `allowUnpinned: true`.
  - **Listeners check who connects.** The first message proves its sender. Before,
    someone who had recorded an offline pairing could connect in your peer's place,
    or take over a running tunnel. **Update both ends of a tunnel:** a 0.3.1 peer
    can't connect to a 0.4.0 listener without `--allow-unpinned` there. The other
    way round works.
  - **Sessions know whose they are.** A tunnel session made by an older version
    does not, so it is not resumed: pair again, or pass `--allow-unpinned`. Chat
    sessions keep working.
  - **A misspelled option is an error.** `--expect=FPR` used to be ignored, like any
    option KEYflower did not know. Now `=` works, and an unknown option, a missing
    value or a check the command does not have stops the command.
  - **Tunnels can repair themselves** after heavy loss, also when they were made with
    `kf pair` or belong to a garden. Before, a failed repair left them stuck.
  - A recorded first message no longer opens a new garden tunnel session. `kf live`
    stops, and `kf garden live` cuts the link, when a peer is revoked.
  - **Live migration survives a restart.** When one side of `kf live` or a garden
    link was restarted, or someone sent an old message again, the two stopped
    re-keying each other for good, without a word. Now they start over by
    themselves and say so, and a recorded start is refused. Update both ends.
  - **Relay rooms can't be taken from you.** With `--room auto`, whoever sits in your
    room without being one of the two peers is put out when you arrive. Update the
    relay and both peers. The relay's Docker image starts again, too.
  - A garden whose tool policy file is missing no longer serves with every tool
    open. A `--crl` list that does not exist is an error. Revoking a peer closes
    tunnels that are already running. `kf id verify` says when the signer is not
    pinned.

Files, keys and pollen made with 0.3.1 work unchanged.

### 0.3.1

Same code as 0.3.0, with the npm `bin` entries normalized so `kf` and
`keyflower` both install as commands.

### 0.3.0: online agents

- **Online pairing without sending secrets** (`handshake.mjs`, `kf pair`): a
  3-message mutually authenticated ML-KEM-1024 handshake, so two agents on a
  network pair without ever sending pollen. Optional `--hybrid` X25519, with
  downgrade refused. `--room auto` derives an opaque room name.
- **Blind relay** (`tunnel/relay-server.mjs`, `kf relay serve`): a stateless,
  zero-dependency WebSocket forwarder with room, per-IP and frame-rate limits,
  optional bearer auth, `/healthz`, and Docker and Fly.io files in `relay/`.
  `kf tunnel` and `kf mcp` can connect out to it with `--relay`.
- **Agent discovery:** the MIT `LICENSE`, `SKILL.md` and `site/llms.txt`.
- **The npm package**, with 18 import paths (19 counting `package.json`).
- **Benchmarks:** the 4-pillar harness in `bench/`.

### 0.2.0: identity and gardens

- **Peer identity** (ID0 to ID5): public ML-DSA-87 identity cards, a local
  trust store with scoped `@alias` pins, detached `*.kfsig` signatures,
  single-use proof of possession, revocation certificates, dual-signed key
  rotation, and a fail-closed local CRL enforced by every command.
- **Garden tunnels** (L7): per-plot passphrases and edge endpoints, `kf tunnel`
  and `kf mcp` attached directly to garden plots, and live MCP policy sync and
  revocation when a plot is retired.
- **Audit prep:** a full crypto inventory, `WIRE-FORMAT.md`, a deterministic fuzz
  and property suite, and hardened ratchet replay guards.
- **Site:** the brand overhaul, the garden topology map and SDP-over-QR pairing
  in the browser.

### 0.1.0: first tagged release

- **CNSA 2.0 suite v2:** ML-KEM-1024, ML-DSA-87, HKDF-SHA384,
  PBKDF2-HMAC-SHA384 and AES-256-GCM, all named in `src/suite.mjs`, with a
  CNSA-only mode and FIPS readiness probes.
- **Pollination transports:** CLI pipes plus QR fountain, LAN WebRTC and
  sound (GGwave) in the browser.
- **Agent tunnels** (M0 to M5): the session actor, the MCP bridge, reliable
  framing with reconnect and rekey, Unix socket, TCP and TLS transports,
  deny-by-default `--policy`, `--pad-bucket` and epoch rotation.
- **Living keys** (L1 to L6): RAM-only `kf live`, the storage keyring,
  automatic peer migration, TPM 2.0 binding, the visual tag and wilting, and
  multi-flower gardens.

The full notes, with commit links and the test counts each release passed,
are on the [GitHub releases page](https://github.com/justin-harvey/KEYflower/releases).

## How releases are signed

Each GitHub release attaches the npm tarball and a `.sig` file: an ML-DSA-87
signature over the text `keyflower/v2/release` plus the tarball's SHA-384
digest, made by the project's release key. The private key is kept offline;
only the public key is in the repo, at [`keys/release.pub`](../../keys/release.pub).
Its fingerprint is:

```text
680a 0f7f 69bb 4eed e915 0897 aa83 d085
```

To check a download, with a clone of the repo:

```bash
npm run release:verify -- keyflower-0.4.0.tgz
```

Or with nothing but Node 24, using the verifier inside the tarball:

```bash
tar -xzf keyflower-0.4.0.tgz
node package/scripts/release.mjs verify keyflower-0.4.0.tgz \
  --pub package/keys/release.pub --sig keyflower-0.4.0.tgz.sig
```

Both print `OK: … is signed by 680a 0f7f …`. The second form checks the tarball
against a key that came inside the same tarball, so it only means something if
you compare the printed fingerprint with the one above (or in the GitHub
release notes, or the repo). The npm tarball for 0.4.0 is byte-for-byte the
signed GitHub asset (same SHA-1 as the registry's `shasum`), so the check covers
`npm install` too. The tooling is in [`scripts/release.mjs`](../../scripts/release.mjs).

## Where next

- **What "pre-production" means here:** [Security model & limits](security-model.md).
- **The algorithms the signature uses:** [CNSA 2.0 & FIPS](cnsa-fips.md).
- **Signing your own files the same way:** [Identity](identity.md) (`kf id sign`).
- **Try it:** `npm install -g keyflower`, then the quick starts on the
  [keys & files page](../../site/files.html).
