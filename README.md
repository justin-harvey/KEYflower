# KEYflower

**A zero-dependency, post-quantum encryption toolkit for files, peer identities, AI agents, and air-gapped or online teams.**

[![npm](https://img.shields.io/npm/v/keyflower)](https://www.npmjs.com/package/keyflower) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE) [![Node >=24](https://img.shields.io/badge/node-%3E%3D24-brightgreen.svg)](./package.json)

**Start here:** [setup guides](https://keyf1ower.netlify.app/setup/) · [wiki](https://keyf1ower.netlify.app/wiki/) · **Live site & offline tools:** [keyf1ower.netlify.app](https://keyf1ower.netlify.app/) · **npm:** [keyflower](https://www.npmjs.com/package/keyflower) · **Signed Releases:** [GitHub Releases](https://github.com/justin-harvey/KEYflower/releases) · **AI Agents:** [SKILL.md](https://keyf1ower.netlify.app/SKILL.md) · [llms.txt](https://keyf1ower.netlify.app/llms.txt)

KEYflower replaces a stack of separate security tools (GPG/age file encryption, SSH/PGP public-key sharing, mTLS/CA certificate setups for agent tunnels, and static long-lived secrets) with one zero-dependency CLI and ESM library built on Node 24's native **ML-KEM-1024**, **ML-DSA-87**, **HKDF-SHA384**, and **AES-256-GCM**. It works both **air-gapped** (QR/LAN/acoustic pollen, TPM 2.0 binding, RAM-only file-drop rotation) and **online behind NAT** (authenticated ephemeral ML-KEM-1024 pairing via `kf pair` + stateless blind WebSocket relay via `kf relay serve`). There is no cloud service, no certificate authority, and zero npm runtime dependencies.

*(About the naming: KEYflower uses a garden metaphor for key lifecycles. A "flower" is an encrypted keyfile, "pollen" is an offline pairing bundle, and a "garden" is a multi-agent workspace. Every command below maps to standard, vetted cryptography.)*

## What each feature replaces (and how)

| Feature (CLI) | What it replaces | How KEYflower does it |
|---|---|---|
| **Local file & secret encryption** (`kf plant`, `kf encrypt` / `kf decrypt`, `kf storage`) | `gpg`, `age`, OpenSSL `enc` scripts, or unencrypted `.env` / key files on disk | Stores your keys in one passphrase-locked `0600` file (PBKDF2-HMAC-SHA384 + AES-256-GCM, atomic writes). Files use a stable per-file AES-256-GCM storage keyring (365-day rotation schedule) so rotating session keys never locks you out of saved files. Add `--epoch` when you want a disposable file to become permanently unreadable after the next `kf grow`. |
| **Machine hardware locking** (`kf plant --bind`, `kf bind` / `kf unbind`) | Copyable private keyfiles that work on any host if stolen, or external HSMs/smartcards just to lock a key to one box | Wraps your secret keys under a 256-bit key sealed directly to your Linux machine's built-in **TPM 2.0** chip on top of your passphrase. Copying both the keyfile and passphrase to another machine fails. Optional `--recovery` writes an offline backup. |
| **Public post-quantum identity cards, pinning, detached signing, proof of possession, rotation & revocation** (`kf id export\|inspect\|sign\|verify\|challenge\|prove\|verify-proof\|trust\|list\|untrust\|revoke\|rotate\|verify-rotation\|crl`) | PGP public keys (`.asc`), SSH public keys / `known_hosts`, `gpg --detach-sign`, or self-signed X.509 certificates + CRLs for identifying peers, signing artifacts, proving live identity, rotating keys, and revoking compromised peers | Exports a public, zero-secret JSON card (`0644`) containing an **ML-DSA-87** (FIPS 204) public key, optional key/value claims, optional expiration, and a self-signature. Anyone can inspect or verify it offline without a passphrase or CA, pin it locally in `trusted.json` (`0600`) with explicit scopes (`pollen`, `tunnel`, `sign`, `auth`) and silent-TOFU refusal, sign binary files or stdin streams into context-bound `*.kfsig` detached signatures (`kf id sign` / `kf id verify --sig`), prove live possession against nonce- and audience-bound challenges (`kf id challenge\|prove\|verify-proof` / `createChallengeVerifier`), rotate pinned keys without `--force` via dual-signed `*.rotate.json` certificates (`kf id rotate` / `kf id trust --rotation`), and enforce fail-closed offline revocations via `*.revoke.json` tombstones (`kf id revoke [--prepare]`, `kf id crl import|list|check`, `kf garden retire --emit-revocation`) stored in `revoked.json` (`0600`). |
| **Air-gapped key pairing** (`kf pollen`, `kf pollinate`, `site/setup/pair.html`) | Online Diffie-Hellman handshakes, key-exchange servers, or pasting shared secrets over chat/email | Exchanges signed key-agreement bundles out of band via CLI pipes, USB/file drop, Animated QR codes, serverless LAN WebRTC, or acoustic audio (GGwave). Both sides verify each other's ML-DSA-87 fingerprint and derive the same 256-bit shared secret with zero interactive Diffie-Hellman traffic to harvest. |
| **Self-healing encrypted messaging** (`kf chat start\|send\|recv\|live`) | PGP messages (no forward secrecy) or cloud chat relays when piping encrypted messages over SSH, `nc`, or files | Runs a Signal-style double ratchet over **ML-KEM-1024** + **AES-256-GCM** (plus optional `--hybrid` X25519). Every message gets a fresh key, and every reply performs a new post-quantum key encapsulation so a compromised session heals after one clean round trip. |
| **Encrypted AI agent & MCP tunnels** (`kf mcp serve\|connect`, `kf tunnel listen\|connect`, `kf pair`, `kf relay serve`) | Plaintext `stdio` MCP connections, unauthenticated local sockets, SSH tunnel scripts, NAT port-forwarding, or complex mTLS/CA cert setups | Wraps any `stdio` MCP server or line-oriented agent stream over a `0600` Unix socket, TCP socket, or stateless zero-trust WebSocket relay (`ws://`/`wss://`) with ML-KEM-1024 double-ratchet encryption, authenticated online ML-KEM pairing (`kf pair`, never sending secret pollen over the wire), ML-DSA-87 peer pinning, automatic reconnect/rekey on dropped links, and deny-by-default MCP tool/resource/prompt allowlists (`--policy`) tied to verified peer identity. Zero code changes to your agent. |
| **RAM-only ephemeral key rotation** (`kf live`) | Long-lived static API keys, shared secrets baked into config files, or manual cron key-rotation scripts | Evolves keys strictly in memory on a timer using fresh OS randomness, serves short-lived epoch keys over an NDJSON REPL, and wipes RAM on exit without writing the live root to disk. Paired machines can auto-rekey over air-gapped `0600` file-drop folders. |
| **Multi-tenant agent isolation & live revocation** (`kf garden`) | One shared master key across all tenants/agents, loose folders of keyfiles, or heavyweight KMS/Vault clusters for local agent fleets | Organizes separate per-tenant/per-agent keyfiles ("plots") into one workspace with independent per-agent passphrases (`--own-passphrase`), isolated pairwise links (`ring`/`star`/`mesh`), and per-peer MCP policies. `kf garden retire --scrub` wipes one agent's keys and revokes its MCP access live on open tunnels without disrupting sibling agents. |
| **ERC-3643 agent gateway for AI agents** (`kf erc3643 info\|prepare\|verify\|approve\|verify-approval\|serve\|index\|audit`, `contracts/`) | Giving a bot the permissioned token's agent hot key, or emailing ops to freeze a wallet, with no record of why | Agents *request* freezes, pauses, forced transfers, mints, burns and recoveries as **dual-signed intents**: an ML-DSA-87 document (reason + evidence digests) committed on-chain via `pqAttestation` inside an EIP-712 struct. The `KeyflowerAgentGateway` contract holds the agent role and enforces scopes, budgets, nonces, PQ-fingerprint binding and PQ-attested human guardian approvals (`approveWithPq` / `approveBySig`, supporting both EOAs and ERC-1271 Safe multisigs) for anything that releases or moves value. One MCP tool per action, so the existing deny-by-default policy decides which agent may ask for what; `kf erc3643 index` and `kf erc3643 audit` file every on-chain event + verified PQ document into an append-only JSONL audit store or `zgres` for "why was this frozen?" queries with citations. See [ERC3643-AGENT.md](./ERC3643-AGENT.md). |
| **Agentic payments, two paths** (`kf wallet`, `kf wallet card`; preview, test money only) | Handing an agent a hot wallet key or a company card, or clicking approve on every small payment | Two very different rails behind one leash. **On-chain wallet (Avalanche):** a module on your own smart account enforces caps, budgets and payees, settles in seconds (Fuji testnet, unaudited). **Payment cards (Stripe Issuing):** one single-use card per approved purchase and a real-time webhook that checks every charge against the signed intent (in development, simulator-tested, sandbox pending; try it with `npm run card:try`). Compared in [PAYMENT-RAILS.md](./PAYMENT-RAILS.md) and on the [Payments tab](https://keyf1ower.netlify.app/payments.html). |
| **Offline key-age & topology monitoring** (`kf view`, `site/setup/garden.html`) | Spreadsheets or raw CLI dates for tracking expiring keys, without risking secret leakage to a dashboard | Derives a strictly public 16-byte visual tag (zero key bits leaked) and tracks each storage key's 365-day age so a local browser page ([garden.html](https://keyf1ower.netlify.app/setup/garden.html)) shows aging ("wilting") keys, progress bars, and topology health completely offline (optional decorative flower animations load PixiJS when online). |

### Choose your pairing path: Air-Gapped vs. Online Behind NAT

| Environment | Pairing Mechanism | What Crosses the Wire | Command Flow |
|---|---|---|---|
| **Air-gapped / physical proximity** | Out-of-band signed pollen (`0600`) via USB, stdin pipe, Animated QR, LAN WebRTC, or acoustic GGwave | Signed `*.pollen.json` (secret material — never send over untrusted networks) + SHA-384 fingerprint confirm | `kf pollen` → [pollinate.html](https://keyf1ower.netlify.app/setup/pair.html) → `kf pollinate --expect` |
| **Online agents behind NAT / firewalls** | 3-message mutually authenticated ephemeral ML-KEM-1024 handshake (`handshake.mjs`) over a stateless blind WebSocket relay | Public `*.id.json` cards (`0644`) pinned first; ephemeral ML-KEM-1024 + ML-DSA-87 handshake over `wss://` (zero static secrets sent) | `kf id export` → `kf id trust` → `kf pair --relay ... --room auto` → `kf mcp` / `kf tunnel` |
| **Local multi-agent fleet** | Isolated per-tenant garden workspace (`garden.mjs`, L6–L7) | Pairwise isolated `0600` edge endpoints + live deny-by-default MCP policy | `kf garden init\|plant\|wire\|policy` → `kf mcp --garden` |

Requires **Node 24+** (OpenSSL 3.5, for native ML-KEM / ML-DSA). Zero build step. MIT licensed.

### Install (CLI & ESM library)

```bash
npm install -g keyflower    # installs `kf` and `keyflower` CLI binaries
npx keyflower help          # run directly without a global install
npm install keyflower       # 30 ESM subpath exports in 0.4.0 (`keyflower`, `keyflower/handshake`, `keyflower/identity`, `keyflower/tunnel/relay`, ...)
```

For AI agents: see [SKILL.md](./SKILL.md) (Agent Skills format, live at [keyf1ower.netlify.app/SKILL.md](https://keyf1ower.netlify.app/SKILL.md)) and [site/llms.txt](./site/llms.txt) (live at [keyf1ower.netlify.app/llms.txt](https://keyf1ower.netlify.app/llms.txt)). For self-hosting a blind zero-trust WebSocket relay (Docker / Fly.io), see [relay/README.md](./relay/README.md).

```bash
npm test                # full zero-dep gate (219 checks; §0 agility across the modules; KATs, CLI, chat, tunnels, L1-L7, ID1-ID5, online relay, fuzz, fountain skins)
npm run test:cnsa-only  # full gate under KEYFLOWER_REQUIRE_CNSA2=1 (refuses legacy v1 everywhere)
npm run test:online     # online ML-KEM-1024 handshake, blind WS relay, --room auto, CRL/pinning & encrypted MCP-over-relay E2E
npm run test:fuzz       # deterministic fuzz & property suite: canonical(), AEAD, padding, ratchet, containers, ID1-ID5, fountain
npm run test:net        # UDS/TCP/TLS transport E2E, framing bounds, MAX_SKIP mitigation & reconnect replay
npm run test:live       # kf live CLI E2E: RAM-only ticks, --repl epoch keys, L4 mock, air-gapped file-drop migration
npm run test:l5         # L5 deterministic view-tag rendering, cryptoperiod wilting & kf view
npm run test:garden     # L6 multi-flower gardens: ring/star/mesh topologies, tenant isolation, kf garden CLI & site viewer
npm run test:l7         # L7 garden-backed MCP/tunnel endpoints, per-plot passphrases & live policy revocation
npm run test:erc3643    # ERC-3643 agent intents, PQ guardian approvals, Safe ERC-1271, Avalanche L1 PQ auth & 24-event indexer/zgres store
npm run test:erc3643-evm # gateway contract + real Tokeny T-REX v4.1.6 + Avalanche L1 ML-DSA-87 precompile end to end on in-process EVM (dev deps in contracts/)
npm run test:erc3643-trex # real Tokeny T-REX v4.1.6 + ONCHAINID v2.2.1 integration & Fuji deploy/verify suite
npm run test:erc3643-l1 # permissioned Avalanche L1 on-chain ML-DSA-87 precompile (0x0300...0087) + T-REX v4.1.6 suite
npm run test:id         # ID1-ID5 public ML-DSA-87 identity cards, trust store, @alias pinning, detached signing, proof of possession, rotation & local CRL
npm run test:site       # headless Playwright run of the marketing pages, wiki, setup portal and tools, SVG topology geometry & redirects
npm run fips:check      # FIPS 140-3 readiness probes (provider check, ML-KEM/ML-DSA, external AES-GCM IV)
npm run bench:quick     # 4-pillar efficacy & benchmark harness (~15-25 s; `npm run bench` for full scorecard)
node keyflower.mjs      # proves seed-replay resistance + HKDF-vs-raw-slice entropy
node ratchet.mjs        # proves forward secrecy + post-compromise self-healing
node living.mjs         # L1: flower evolving on a timer in memory
node storage.mjs        # L2: stable storage keyring (files survive growth)
node migration.mjs      # L3: two flowers re-keying each other on timers
node garden.mjs         # L6: coordinated multi-flower garden self-test
```

Those commands are the whole trust story: every claim below reproduces from
them, and `test/kat.mjs` pins the exact byte outputs in [CRYPTO.md](./CRYPTO.md).

## Efficacy & benchmark scorecard (`bench/`)

Reproduce locally with `npm run bench:quick` or `npm run bench` (see [bench/README.md](./bench/README.md); loopback Node `24.23.0` / OpenSSL `3.5.9` baseline):

| Pillar | Benchmark / Verification | Measured Result |
|---|---|---|
| **1. Crypto & MCP** | M1 `kf2ckpt:` fast AEAD checkpoint vs. PBKDF2 `sealSession` | **~3,150× faster** per save |
| **1. Crypto & MCP** | Encrypted MCP RPC latency (p50) | **~6–11 ms** (0 plaintext canary leaks) |
| **2. Chaos & Recovery** | Live TCP-sever proxy MTTR (`kf mcp`) | **~235 ms** (100% delivery, 0 dupes, 0 loss) |
| **2. Chaos & Recovery** | 20% drop + reorder + 15% dup + ML-DSA-87 3-way rekey | **~6.7 ms** authenticated rekey |
| **2. Chaos & Recovery** | L3 PCS self-healing after full state theft | **3 turns** (1-message lockout window) |
| **2. Chaos & Recovery** | LT fountain recovery on ~23 KiB v2 pollen | **100% byte-exact** up to 50% droplet loss |
| **3. Adversarial & Policy** | Red-team MITM, DoS flood & MCP policy escape suite | **100% blocked** (`-32003`, 0 MCP server leaks) |
| **3. Adversarial & Policy** | Live L7 `kf garden retire` + ID5 CRL eviction on open tunnel | **~433 ms** eviction, **0** sibling blast radius |
| **4. Multi-Agent Workload** | 3-plot ring garden ticks + migrations + mid-flight retire | **0** collateral failures on surviving siblings |

## Project goals & roadmap

### Shipped today
- **Post-quantum CLI keystore (`cli.mjs`, `keyflower.mjs`, `storage.mjs`, `src/fs.mjs`):** Passphrase-wrapped keyfiles (`0600`, atomic writes via `writeAtomic`), binary-safe `KFLW` file encryption under a stable per-flower storage keyring (`kf storage list|rotate|prune`) plus explicit `--epoch` root-sealed files, forward-secret epoch rotation (`kf grow`), and CNSA 2.0 suite v2 (`kf migrate` / `kf reseal`).
- **Living KEYflower L1–L7 & `kf live` / `kf view` / `kf garden` CLI (`living.mjs`, `storage.mjs`, `migration.mjs`, `garden.mjs`, `src/hwkey.mjs`, `site/flowers/lib/phenotype.mjs`, `site/flowers/lib/garden-view.mjs`, `cli.mjs`):** Continuously evolving in-memory `LivingFlower` with CSPRNG taps on a timer (`kf live`, never serialized, wiped on exit; `--repl --json` for ephemeral epoch keys), stable AES-256 storage keyring with per-file HKDF-SHA384 keys and 365-day cryptoperiod so growth never locks out files, timer-driven ML-KEM-1024 + ML-DSA-87 automatic migration between paired flowers over `0600` file-drop spools (`kf live prekey` + `kf live --peer --inbox --outbox`), optional **device hardware binding (L4)** via Linux TPM 2.0 (`kf plant --bind`, `kf bind`, `kf unbind`, optional `--recovery <file>`), **genome-driven rendering & cryptoperiod wilting (L5)** (`viewTag()`, `kf view [--json]`, deterministic `?seed`/`?view` stem/color rendering and continuous `?health` wilting in `site/flowers/` and `site/bouquet.html`), **multi-flower gardens (L6)** (`Garden`, `kf garden init|plant|link|wire|status|view|rotate|retire|live`, ring/star/mesh migration topologies with independent pairwise edge roots, per-tenant/task plot isolation, and the multi-flower viewer in `site/setup/garden.html`), and **garden-backed MCP/tunnel & multi-operator isolation (L7)** (per-plot passphrases via `--own-passphrase` / `kf garden passwd` / isolated per-plot edge endpoints, direct `kf tunnel` / `kf mcp --garden DIR --plot A --peer B` attachment with domain-separated tunnel roots and auto-pinned ML-DSA-87 peer fingerprints, `kf garden policy grant|revoke|sync|show`, and live fail-closed policy revocation on `kf garden retire`).
- **Air-gapped agentic communication (zero internet, zero PKI, zero broker):** Combine air-gapped out-of-band pollination (Animated QR fountain, GGwave acoustic audio, USB/file drop, or LAN WebRTC) with TPM-bound flowers (`kf bind`), RAM-only living epoch keys and file-drop re-keying (`kf live`), and deny-by-default (`--policy`) ML-KEM-1024 double-ratcheted MCP/agent tunnels (`kf mcp`, `kf tunnel`, `kf chat live`) over local `stdio`, Unix domain sockets (`0600`), or isolated LAN TCP. *(Honest scope: air-gapped means zero external network, CA, or broker dependencies — your chosen local medium moves the authenticated ciphertext; the ratchet remains unaudited and stock Node 24 has no FIPS 140-3 provider.)*
- **Out-of-band pollination & transports:** Signed `ML-DSA-87` pollen exchange with `--expect` fingerprint pinning via CLI pipes (`kf pollen -o - | kf pollinate --peer - --expect FPR`) or browser transport skins in `site/setup/pair.html` (Animated QR fountain, serverless WebRTC LAN, and GGwave acoustic — see [TRANSPORTS.md](./site/lib/TRANSPORTS.md)).
- **Public PQ peer identity cards, local trust store, detached signing, proof of possession, rotation & local CRL (`identity.mjs`, `kf id`, ID1–ID5):** Export strictly public, zero-secret ML-DSA-87 identity cards (`*.id.json`, mode `0644`, signed under `keyflower/v2/id-card\n`, completely separate from secret `0600` pollen) with optional claims and expiration (`kf id export`), verify/inspect without a passphrase (`kf id inspect`, `kf id verify --expect`), pin verified peers in `<KEYFLOWER_HOME>/trusted.json` (`0600`, atomic writes, silent-TOFU refusal, `kf id trust|list|untrust`), create and verify context-bound SHA-384 + ML-DSA-87 detached artifact signatures (`*.kfsig`, mode `0644`, signed under `keyflower/v2/id-sign\n`, streaming files or stdin, L4 TPM-bound compatible) via `kf id sign` / `kf id verify --sig`, run nonce- and audience-bound ML-DSA-87 challenge-response proofs (`keyflower/v2/id-proof\n`, bounded `1s..300s` TTL, optional channel `binding`, single-use `createChallengeVerifier`, L4 TPM-bound compatible) via `kf id challenge|prove|verify-proof`, issue signed revocation certificates (`*.revoke.json`, `keyflower/v2/id-revoke\n`, including `kf id revoke --prepare` mode `0600` offline safekeeping and `kf garden retire --emit-revocation`), roll keys without `--force` via role-separated dual-signed rotation certificates (`*.rotate.json`, `keyflower/v2/id-rotate-old\n` + `keyflower/v2/id-rotate-new\n`, `kf id rotate` / `kf id verify-rotation` / `kf id trust --rotation`), maintain a fail-closed local CRL (`<KEYFLOWER_HOME>/revoked.json`, mode `0600`, `kf id crl import|list|check|verify`) whose tombstones override `trusted.json`, `garden.json`, and `--expect` everywhere (and whose `"compromised"` entries invalidate rotations signed by that key), and resolve `--expect @alias` with fail-closed canonical scopes (`pollen`, `tunnel`, `sign`, `auth`) across `pollinate`, `chat`, `live`, `tunnel`, `mcp`, `garden link`, `id verify`, and `id verify-proof`. See [ID-DESIGN.md](./ID-DESIGN.md).
- **Online agent pairing & zero-trust WebSocket relay (`handshake.mjs`, `tunnel/relay-server.mjs`, `tunnel/relay-transport.mjs`, `relay/`, `SKILL.md`, `site/llms.txt`):** Mutually authenticated 3-message ephemeral ML-KEM-1024 (+ optional `--hybrid` X25519) online handshake (`kf pair`) with fail-closed ML-DSA-87 pinning and local CRL enforcement so online agents never transmit secret `0600` pollen over an untrusted network; stateless zero-dependency blind WebSocket rendezvous relay (`kf relay serve`, Docker & Fly.io ready in `relay/`) and outbound `ws://`/`wss://` (`--relay` + `--room auto`) support in `kf tunnel` and `kf mcp`; clean `package.json` ESM `"exports"`, portable [SKILL.md](./SKILL.md), and [site/llms.txt](./site/llms.txt).
- **Two-party KEM double ratchet (`ratchet.mjs`, `session.mjs`):** `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` with `ML-DSA-87`-signed prekeys, opt-in `X25519` hybrid (`--hybrid`), and interactive/piped `kf chat start|send|recv|live`.

### Shipped messaging & agentic tunnel milestones (M0–M5)
Documented in [tunnel/README.md](./tunnel/README.md), [tunnel/PRODUCTION-GATES.md](./tunnel/PRODUCTION-GATES.md), [relay/README.md](./relay/README.md), and [BACKLOG.md](./BACKLOG.md):
- **M0 — Baseline alignment (done):** Scope locked in [tunnel/README.md](./tunnel/README.md), `writeAtomic` extracted to `src/fs.mjs`, and peer pinning standardized on `verifyPrekeyBundle`, `initInitiator(..., { peerIdentity })`, `pollinate(..., { expectPeerFingerprint })`, and `identityFingerprint`.
- **M1 — Fast serialized session actor (done):** `src/tunnel-session.mjs` wraps `ratchetEncrypt`/`ratchetDecrypt` behind a single-writer async queue with fast `kf2ckpt:` AEAD checkpoints (`seal`/`open`, `0600` atomic writes, sustaining 1,000+ msg/s vs. ~3 msg/s under per-message PBKDF2) and pre-`JSON.parse` frame bounds; `sealSession`/`openSession` stay for cold start and clean shutdown.
- **M2 — Concurrent `stdio` MCP bridge & local E2E harness (done):** `tunnel/mcp-bridge.mjs` wraps local `stdio` MCP servers and host pipes with concurrent bidirectional pumps over the M1 actor, backpressure, pre-`JSON.parse` line bounds, and strict `stderr` log isolation; `test/mcp-ratchet.mjs` exercises `initialize`, `tools/list`, rapid `tools/call` bursts, bidirectional notifications, pure v2 + `--hybrid` KEM steps, out-of-order `MAX_SKIP`, tampering, and identity pinning.
- **M3 — Reconnect & chain-loss recovery (done):** `tunnel/reliable-frame.mjs` adds a bounded `msg`/`ack`/`rekey` envelope above the M1 actor with AEAD-checkpointed unacked ciphertext replay (zero key reuse, zero plaintext on disk), `(epoch, header.pub, header.n)` duplicate suppression with GCM tag verification, and ML-DSA-87 authenticated 3-way `rekey` on dropped initial chains or gaps exceeding `MAX_SKIP` (1,024); `tunnel/mcp-bridge.mjs` adds reconnectable `startReliableHostBridge`/`startReliableResponderBridge` verified by `test/reliable-frame.mjs` and fault-injection sections 8–12 of `test/mcp-ratchet.mjs`.
- **M4 — Local/LAN network adapters (`kf tunnel` / `kf mcp`) (done):** `tunnel/net-transport.mjs` provides a zero-dependency Unix domain socket (`0600`) and TCP (`node:net`) adapter with optional outer TLS/mTLS hook, bounded `line` or 4-byte uint32BE `length` framing, idle timeouts, and immediate disconnect + sliding-window rate limiting on invalid frames (mitigating pre-AEAD `MAX_SKIP` probing); wired into `cli.mjs` as `kf tunnel listen|connect`, `kf mcp serve|connect`, and `kf pollen --prekey` / `kf pollinate --own`, verified by two-process TCP/UDS E2E tests in `test/net-transport.mjs` (`npm run test:net`).
- **M5 — Policy boundary, key lifecycle & pre-production gates (done; external gates 1–3 remain open):** `tunnel/mcp-policy.mjs` enforces deny-by-default MCP tool/resource/prompt authorization keyed off verified ML-DSA-87 `identityFingerprint` (post-verification, pre-execution, `--policy` requiring `--expect`); `tunnel/padding.mjs` adds optional fixed-bucket inner frame padding (`--pad-bucket`); `tunnel/lifecycle.mjs` wires `kf grow --task --tenant --retire-session` epoch isolation and session retirement (`npm run test:policy`); and [tunnel/PRODUCTION-GATES.md](./tunnel/PRODUCTION-GATES.md) documents the remaining external pre-production prerequisites (independent crypto audit, real FIPS 140-3 host `npm run test:fips`, and operational key-hygiene review; Gate 4 signed release publication is closed via `v0.1.0`, `v0.2.0`, `v0.3.1`, and `v0.4.0` + live npm publish).

### Explicit non-goals
- **Not a login/SSO or PKI system:** No OIDC/SAML/WebAuthn, user accounts, or multi-device fan-out.
- **Not a replacement for kernel VPNs or TLS:** Targets lightweight application-layer Node 24+ tunnels, agent bridges, and CLI workflows.
- **No browser-side PQ crypto yet:** `site/setup/pair.html` only transports and fingerprints pollen; all `ML-KEM-1024` / `ML-DSA-87` operations run in Node 24+.

## What provides the security (metaphor → cryptographic reality)

Security readers scan for one question: *is the artificial-life simulation doing
the encryption?* It is not. Here is the translation in one glance.

| KEYflower term | Cryptographic reality | What actually provides security |
|---|---|---|
| **Flower** | Passphrase-encrypted keyfile (`0600`); optionally device-bound (L4) | PBKDF2-HMAC-SHA384 + AES-256-GCM (+ optional TPM 2.0 256-bit KEK) |
| **Genome / Growth** | Deterministic state mixer | HKDF-SHA384 salt/context (0 bits of secret) |
| **Entropy taps** | CSPRNG / out-of-band inputs | `crypto.randomBytes` (the real root entropy) |
| **Pollen / Pollinate** | Signed, out-of-band key-exchange bundle | shared pollen secret + ML-DSA-87 signature |
| **Chat session** | Self-healing KEM double ratchet | ML-KEM-1024 + symmetric HKDF chain |

The genome is a *deterministic function of a non-secret seed* — it is worth **0
bits of key** (see [Two lessons](#two-lessons-baked-in)). Confidentiality,
integrity, key derivation, key establishment, and signatures all come from the
standard primitives in that right-hand column, never from the simulation.

## CNSA 2.0 compliance status

> **Algorithms: aligned with CNSA 2.0. Product: not yet certified.**
> Since the `cnsa2` release (December 2026), new KEYflower data uses only the
> algorithms in NSA's Commercial National Security Algorithm Suite 2.0, which
> NSA's [December 2, 2026 advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
> tells National Security System owners to adopt now. Full CNSA 2.0 compliance
> also requires a FIPS 140-3 validated crypto module and independent review;
> neither is in place yet. **Algorithm alignment ≠ certification.**

| CNSA 2.0 requirement | KEYflower (suite v2) | Status |
|---|---|---|
| AES-256 | AES-256-GCM | ✅ Met |
| SHA-384 or SHA-512 | SHA-384 and HKDF-SHA384 | ✅ Met |
| ML-KEM-1024 (key establishment) | ML-KEM-1024 in the double ratchet | ✅ Met |
| ML-DSA-87 (signatures) | ML-DSA-87 identity; signs pollen, prekeys and releases | ✅ Met |
| No classical public-key by default | Pure ML-KEM / ML-DSA; X25519 only in opt-in `--hybrid` | ✅ Met (default) |
| Passphrase KDF (outside CNSA's scope) | PBKDF2-HMAC-SHA384, NIST SP 800-132 | ✅ NIST-approved |
| FIPS 140-3 validated module | FIPS-mode ready (`npm run test:fips`), but stock Node 24 has no FIPS provider, so not yet run | ⏳ Open |
| Independent review | Not done; the ratchet is an unaudited implementation of a known pattern | ⏳ Open |
| Signed releases | ML-DSA-87 project key (`keys/release.pub` committed, private key offline); verify release tarballs with `npm run release:verify -- <tarball>` | ✅ Met |
| Device hardware binding (L4, optional) | Linux TPM 2.0 (`aes256cfb` storage parent, `tpm2-tools`) + mock test provider (`KEYFLOWER_HW=tpm2 npm run test:hw`) | ✅ Met (verified on Linux TPM 2.0) |

**Legacy suite v1 (SHA-256, scrypt, ML-KEM-768) is not CNSA 2.0 compliant.** It
stays readable so existing flowers keep working. Upgrade with `kf migrate` and
`kf reseal`, or set `KEYFLOWER_REQUIRE_CNSA2=1` to refuse v1 entirely (automatic
in FIPS mode). `src/suite.mjs` is the only file that names an algorithm, and
`npm test` enforces that. Details: [CRYPTO-INVENTORY.md](./CRYPTO-INVENTORY.md),
[WIRE-FORMAT.md](./WIRE-FORMAT.md), and [CRYPTO.md](./CRYPTO.md) §4, §7 and §8.

## The `kf` command line

Tend a flower from the terminal. A flower lives on disk as a **passphrase-wrapped
file** (the same PBKDF2-HMAC-SHA384 + AES-256-GCM blob `backup()` produces — no
plaintext key ever hits disk; written mode `0600` via an atomic temp-file +
rename, so a crash never truncates it). Unlock it with the passphrase (prompted
with no echo) or the `KEYFLOWER_PASSPHRASE` env var for scripting.

```bash
# Core keystore, TPM 2.0 binding & L2 storage keyring (use `kf` after `npm i -g keyflower`, or `npx keyflower`)
kf plant --label marigold --grow 5             # plant & press a new flower (0600)
kf plant --label laptop --bind                 # plant & bind to this machine's TPM 2.0 (L4)
kf bind --recovery offline.flower              # bind an existing flower + export offline recovery copy
kf unbind                                      # remove hardware binding (on the bound device)
kf info                                        # label + generation + identity + storage + binding
kf view --json                                 # public L5 view tag, species mix & cryptoperiod health
kf encrypt secret.pdf                          # → secret.pdf.kf  (stable storage key, survives grow)
kf encrypt --epoch temp.txt                    # → temp.txt.kf    (root-sealed, locked out by grow)
kf decrypt secret.pdf.kf                       # → secret.pdf
kf grow -n 3                                   # ratchet root forward (--epoch / v1 files lock out)
kf passwd                                      # re-wrap under a new passphrase
kf migrate                                     # upgrade a v1 flower to suite v2 (CNSA 2.0)
kf reseal old.kf                               # move a sealed file onto the current storage key
kf storage [list|rotate|prune --force]         # manage the stable keys files are sealed under

# ID1-ID5: public ML-DSA-87 ID cards, @alias pinning, signing, proof of possession, rotation & local CRL
kf id export -o me.id.json --claim role=hub --expires-days 365
kf id inspect me.id.json
kf id trust alice alice.id.json --expect "<Alice's fingerprint>" --scopes tunnel,sign,auth
kf id verify alice.id.json --expect @alice
kf id sign deploy.tar --context deploy-manifest
kf id verify deploy.tar --sig deploy.tar.kfsig --context deploy-manifest --expect @alice
kf id challenge --audience mcp-hub -o ch.json && kf id prove ch.json -o proof.json
kf id verify-proof proof.json --challenge ch.json --audience mcp-hub --expect @alice
kf id rotate --new ./marigold-v2.flower -o marigold.rotate.json
kf id trust alice --rotation marigold.rotate.json --scopes tunnel,sign,auth
kf id revoke --prepare -o me.revoke.json       # pre-signed 0600 offline revocation cert
kf id crl import alice.revoke.json && kf id crl list

# Online agents behind NAT: pair via authenticated ML-KEM-1024 over a blind relay (never sends secret pollen)
kf relay serve --listen 127.0.0.1:8080         # or deploy relay/Dockerfile / relay/fly.toml
kf pair --relay wss://relay.example.com --room auto --role responder --expect @alice -f bob.flower -s ab.session
kf pair --relay wss://relay.example.com --room auto --role initiator --expect @bob   -f alice.flower -s ab.session
kf mcp serve   --relay wss://relay.example.com --room auto --expect @alice --policy policy.json --pad-bucket 4096 -f bob.flower -s ab.session -- node my-mcp-server.mjs
kf mcp connect --relay wss://relay.example.com --room auto --expect @bob   --pad-bucket 4096 -f alice.flower -s ab.session

# Air-gapped pairing (no server) & self-healing chat
kf pollen -o me.pollen.json                    # export signed 0600 pollen (offline/air-gap only)
kf pollinate --peer them.pollen.json --expect "<their fingerprint>"
kf chat start --role responder --invite bob.invite.json --expect "<Alice's fingerprint>"
kf chat start --role initiator --invite bob.invite.json --expect "<Bob's fingerprint>"
kf chat send --text "hello bob" -o m1.kfmsg && kf chat recv m1.kfmsg
kf chat live                                   # line-oriented REPL (one in-memory session)

# Living flowers (L1 + L3) & air-gapped file-drop re-keying (RAM-only root, wiped on exit)
kf live --interval 10000 --repl --json         # tick in RAM, derive :key/:view/:status as NDJSON
kf live prekey -f alice.flower -o alice.prekey --pollen alice.pollen.json
kf live prekey -f bob.flower   -o bob.prekey   --pollen bob.pollen.json
kf live -f alice.flower --peer bob.pollen.json --expect @bob --prekey alice.prekey --inbox ./spool/alice-in --outbox ./spool/bob-in
kf live -f bob.flower   --peer alice.pollen.json --expect @alice --prekey bob.prekey --inbox ./spool/bob-in --outbox ./spool/alice-in

# Multi-flower gardens (L6-L7: topologies, per-plot passphrases, garden-backed MCP & live revocation)
kf garden init --name ops --topology star --hub hub --dir ./ops-garden
kf garden plant hub    --tenant core   --own-passphrase --dir ./ops-garden
kf garden plant acme   --tenant acme   --task billing --own-passphrase --dir ./ops-garden
kf garden plant globex --tenant globex --task audit   --own-passphrase --dir ./ops-garden
kf garden wire   --dir ./ops-garden            # isolated per-plot ML-KEM-1024 + ML-DSA-87 endpoints
kf garden passwd acme --dir ./ops-garden       # rotate one plot's passphrase independently
kf garden policy grant acme --tools echo,add --dir ./ops-garden
kf garden status --dir ./ops-garden            # public status, wilting alerts & viewer URL
kf garden view   --dir ./ops-garden --json     # public JSON for site/setup/garden.html
kf garden live   --dir ./ops-garden --repl --json
kf mcp serve   --garden ./ops-garden --plot hub  --peer acme --listen unix:///tmp/hub.sock -- node my-mcp-server.mjs
kf mcp connect --garden ./ops-garden --plot acme --peer hub  --connect unix:///tmp/hub.sock
kf garden retire acme --scrub --emit-revocation acme.revoke.json --dir ./ops-garden

# Two-process PQ network tunnels & MCP stdio bridge over Unix domain sockets, TCP, or WS relay
kf mcp serve --listen unix:///tmp/kf-mcp.sock --invite bob.invite.json --expect @alice --policy policy.json --pad-bucket 512 -- node my-mcp-server.mjs
kf mcp connect --connect unix:///tmp/kf-mcp.sock --invite bob.invite.json --expect @bob --pad-bucket 512
kf tunnel listen --listen tcp://127.0.0.1:9443 --invite bob.invite.json --expect @alice
kf tunnel connect --connect tcp://127.0.0.1:9443 --invite bob.invite.json --expect @bob
kf grow --tenant acme --task task-b --retire-session ~/.keyflower/task-a.session
```

For air-gapped or cross-device pollination without copying files manually, open
[keyf1ower.netlify.app/setup/pair.html](https://keyf1ower.netlify.app/setup/pair.html)
(or local `site/setup/pair.html` — Animated QR fountain, serverless WebRTC LAN
with SDP-over-QR, and acoustic GGwave; details in
[TRANSPORTS.md](./site/lib/TRANSPORTS.md)).

**Upgrading a v1 flower:** `kf migrate`, then `kf reseal` every `.kf` file
*before* any `grow`, then `kf grow -n 1`, then re-pollinate with peers (they
migrate too). v1 flowers and files keep working until you do.

Files are sealed under the flower's stable **storage key**, not its ratcheting
root, so growing never locks you out of your own files. Each file gets its own
derived key (`HKDF-SHA384` with a random 32-byte salt); `kf storage rotate`
starts a new key on a schedule (default cryptoperiod 365 days) and `kf reseal`
moves old files onto it. Pollinated flowers derive a shared storage key, so
files either one seals open on both even after either grows. Pass
`kf encrypt --epoch` when you explicitly want a disposable task/tenant file
bound to the ratcheting root so `kf grow` permanently locks it out. (Legacy v1
files are still root-sealed: reseal them before you grow.) The default flower
lives at `~/.keyflower/default.flower`; override with `-f`.

## The garden, at a glance

| Verb | What it does |
|---|---|
| `plant({ seed, entropy })` | Grow a new flower from a genome. `entropy` is the **secret**; `seed` only drives the (non-secret) dynamics. |
| `grow(flower, taps, n)` | Advance the flower `n` generations — the one-way **symmetric ratchet** (forward secrecy). |
| `encrypt` / `decrypt` | AES-256-GCM authenticated encryption with a per-message key. |
| `pollen(flower)` | Export this flower's pollen (serialized genome, signed with its ML-DSA-87 identity in v2) to hand to a peer. |
| `pollinate(flower, own, peer, { expectPeerFingerprint })` | Agree a shared root from two pollen grains — **out-of-band key agreement, no interactive Diffie-Hellman transcript**. Verifies signatures; optionally pins the peer's identity. |
| `migrate(flower)` | Upgrade a v1 flower to the current suite (keeps its root so old files can be resealed). |
| `growFromSim(flower, world, …)` | Grow a flower in a live simulation garden; incoming pollen is the secret tap. |
| `backup` / `restore` | Press a flower to a passphrase-sealed blob (PBKDF2-HMAC-SHA384 + AES-GCM in v2) and revive it later. |

### Programmatic ESM exports

The npm release `keyflower@0.4.0` has all of these, plus nine `keyflower/agent/*` modules for the on-chain previews, which are unaudited (30 in all).

| Subpath | Module | Role |
|---|---|---|
| `keyflower` | `keyflower.mjs` | Core keystore (`plant`, `grow`, `encrypt`, `decrypt`, `pollen`, `pollinate`, `backup`, `restore`, `identityFingerprint`, `viewTag`) |
| `keyflower/handshake` | `handshake.mjs` | Authenticated 3-message online ML-KEM-1024 handshake & `deriveRelayRoom` |
| `keyflower/identity` | `identity.mjs` | ID1–ID5 cards, `trusted.json`, detached `*.kfsig` signing, challenges/proofs, revocations, rotations & local CRL |
| `keyflower/ratchet` | `ratchet.mjs` | ML-KEM-1024 (+ optional X25519 hybrid) double ratchet |
| `keyflower/session` | `session.mjs` | `kf2sess:`, `kf2pre:`, and `kf2edge:` authenticated envelopes |
| `keyflower/living`, `.../storage`, `.../migration`, `.../garden` | `living.mjs`, `storage.mjs`, `migration.mjs`, `garden.mjs` | L1–L7 living roots, 365-day storage keyring, timed migration & multi-flower gardens |
| `keyflower/suite`, `keyflower/hwkey` | `src/suite.mjs`, `src/hwkey.mjs` | Single-file CNSA 2.0 suite registry & Linux TPM 2.0 / mock L4 providers |
| `keyflower/tunnel/*` | `session`, `reliable`, `net`, `relay`, `relay-server`, `mcp`, `policy`, `padding`, `lifecycle` | M1–M5 + `v0.3.x` tunnel actor, reliable framing, UDS/TCP/TLS, blind WS relay, MCP bridge, policy, padding & lifecycle |

## Documentation map

- **Step by step:** the [setup guides](https://keyf1ower.netlify.app/setup/) ([install](https://keyf1ower.netlify.app/setup/install), [first key](https://keyf1ower.netlify.app/setup/first-key), [pair two devices](https://keyf1ower.netlify.app/setup/pair-devices), [connect agents](https://keyf1ower.netlify.app/setup/connect-agents))
- **How it works:** the [wiki](https://keyf1ower.netlify.app/wiki/) ([commands](https://keyf1ower.netlify.app/wiki/cli), [library](https://keyf1ower.netlify.app/wiki/library-api), [security model & limits](https://keyf1ower.netlify.app/wiki/security-model), [releases](https://keyf1ower.netlify.app/wiki/releases))
- **Getting started & AI agents:** [README.md](./README.md) · [SKILL.md](./SKILL.md) · [site/llms.txt](./site/llms.txt) · [Live site](https://keyf1ower.netlify.app/)
- **Cryptography & audit pack:** [CRYPTO.md](./CRYPTO.md) · [CRYPTO-INVENTORY.md](./CRYPTO-INVENTORY.md) · [WIRE-FORMAT.md](./WIRE-FORMAT.md) · [RATCHET-DESIGN.md](./RATCHET-DESIGN.md) · [ID-DESIGN.md](./ID-DESIGN.md)
- **ERC-3643 agent gateway (tokenized assets):** [ERC3643-AGENT.md](./ERC3643-AGENT.md) · [contracts/README.md](./contracts/README.md) · [contracts/FUJI-RUNBOOK.md](./contracts/FUJI-RUNBOOK.md) · [contracts/AVALANCHE-L1-MLDSA87.md](./contracts/AVALANCHE-L1-MLDSA87.md)
- **Tunnels, relay, benchmarks & gates:** [tunnel/README.md](./tunnel/README.md) · [relay/README.md](./relay/README.md) · [bench/README.md](./bench/README.md) · [tunnel/PRODUCTION-GATES.md](./tunnel/PRODUCTION-GATES.md)
- **Offline browser pollination & brand:** [site/lib/TRANSPORTS.md](./site/lib/TRANSPORTS.md) · [site/lib/VENDOR.md](./site/lib/VENDOR.md) · [site/BRAND-GUIDE.md](./site/BRAND-GUIDE.md)

## Why post-quantum? (precise claims)

The post-quantum posture rests on three pillars, not on any "physical" property of
the file (it is a file — it can be copied):

- **256-bit symmetric keys (~128-bit PQ margin).** Root keys, message keys, and
  AEAD keys are 256-bit secrets derived via HKDF and protected with AES-256-GCM.
  Grover's algorithm offers only a quadratic speedup on symmetric search, halving
  effective strength from 256 bits to ~128 bits — the standard PQ-safe margin.
- **No classical Diffie-Hellman key agreement.** Air-gapped `pollinate` combines
  out-of-band pollen grains with zero interactive traffic, and online `kf pair`
  runs a mutually authenticated ephemeral **ML-KEM-1024** handshake — leaving no
  classical DH transcript on the wire for a harvest-now-decrypt-later adversary.
- **Post-quantum asymmetric primitives by default.** Where public-key operations
  *are* used — ML-KEM for online pairing (`handshake.mjs`) and the self-healing
  root ratchet (`ratchet.mjs`), and ML-DSA for signing pollen, prekey bundles,
  identity/CRL artifacts, handshake phases, releases, and ERC-3643 agent intents/approvals
  (21 disjoint domains in suite v2) — they are standardized post-quantum lattice algorithms (FIPS 203
  ML-KEM-1024 and FIPS 204 ML-DSA-87), never RSA or classical ECC/DH.

The optional **X25519 + ML-KEM hybrid** (`kf chat start --hybrid`) concatenates
the X25519 shared secret with the ML-KEM shared secret into the root HKDF
(`ikm = kem_ss || dh_ss`), never XORing them. Because the ML-KEM leg stays intact
on its own, a quantum break of X25519 alone does not compromise the root — security
is at least as strong as the stronger leg. X25519 is not in CNSA 2.0, so hybrid is
opt-in and off by default.

## Two lessons baked in

1. **The dynamics are a mixer, not a secret.** The whole chaotic growth
   trajectory is a deterministic function of the seed — worth **0 bits of key**.
   The secret is the *entropy taps* folded in (CSPRNG, pollination, timing). A
   seed-replay attacker regrows the exact genome and still can't decrypt.
2. **Never slice the raw weights.** The genome is structured and leaks across
   slices; keys come from an HKDF expansion that measures as full entropy.

`node keyflower.mjs` demonstrates both numerically, plus tamper rejection, forward
secrecy, pollination, and pressing/reviving.

## Self-healing conversations (the KEM double ratchet)

For a two-party session, `ratchet.mjs` is a post-quantum analog of the Signal
Double Ratchet: a per-message symmetric chain (forward secrecy) plus a **ML-KEM
root ratchet on every direction change** (post-compromise security — after a full
state theft, one clean round-trip locks the attacker back out). The asymmetric
step is **FIPS 203 ML-KEM-1024** (v2), with the responder's prekey signed by its
ML-DSA-87 identity, all native in Node 24: post-quantum, no interactive Diffie-
Hellman, no new dependency. Drive it from the terminal with `kf chat start|send|recv`
(above): the signed prekey is the invite, `--expect` pins the peer's fingerprint,
and the session is pressed to disk between messages with the same passphrase
envelope as a flower.

Add `--hybrid` to `kf chat start --role responder` for belt-and-suspenders: each
root step then also folds an **X25519** ECDH secret in alongside the ML-KEM one
(concatenated into the root HKDF, never XOR), so the session survives a future
break of *either* primitive. It is opt-in and advertised inside the responder's
signed prekey bundle, so both ends agree over an authenticated channel; the
default stays pure ML-KEM. This strengthens, never weakens, the post-quantum
claim — security is at least the stronger of the two legs. Design and honest
caveats: **[RATCHET-DESIGN.md](./RATCHET-DESIGN.md)**. It implements a known
pattern and is **not an audited protocol**.

## The living flower (L1–L7)

Inspired by galapa-git's continuously evolving islands, `living.mjs` keeps a
flower alive in memory and grows it on a timer. Every tick mutates the genome
and folds a fresh 32-byte CSPRNG tap into the root with HKDF-SHA384, giving each
tick its own epoch keys.

```bash
node living.mjs                  # L1: watch it tick, then run its self-test
node storage.mjs                 # L2: stable storage keyring self-test
node migration.mjs               # L3: two flowers re-keying on timers (in-memory + file drop)
node src/hwkey.mjs               # L4: hardware KEK provider self-test (mock + simulated TPM)
KEYFLOWER_HW=tpm2 npm run test:hw # L4: verify against a real Linux TPM 2.0 (/dev/tpmrm0)
npm run test:l5                  # L5: deterministic view-tag rendering & cryptoperiod wilting
node garden.mjs                  # L6: multi-flower garden self-test (ring/star/mesh, tenant isolation)
npm run test:garden              # L6: full garden CLI, file-drop, external peer & site viewer E2E
npm run test:l7                  # L7: per-plot passphrases, garden-backed MCP/tunnels & live policy revocation
```

- **L1 (`living.mjs`):** a stolen RAM snapshot holds the current epoch's keys
  but goes stale at the next tick; replaying the seed regrows the genome exactly
  but never the keys. The living root is never written to disk and `stop()`
  wipes it.
- **L2 (`storage.mjs`):** files live under a separate 256-bit storage keyring
  with per-file HKDF-SHA384 keys and a 365-day cryptoperiod, so growing never
  locks out your own files (while `--epoch` remains available for root-bound
  artifacts). See [CRYPTO.md](./CRYPTO.md) §9.
- **L3 (`migration.mjs`):** paired flowers exchange ML-DSA-87-signed
  ML-KEM-1024 migrants on a timer, taking strict turns and feeding a shared
  export key into both living flowers. A thief holding a full stolen session is
  locked out after one round, even when nobody sends a message. See
  [CRYPTO.md](./CRYPTO.md) §10.
- **L4 (`src/hwkey.mjs`):** optional device binding (`kf plant --bind`,
  `kf bind`, `kf unbind`) wraps `storage`, `identity.priv`, and `rootKey` under
  a random 256-bit KEK sealed to this device's TPM 2.0 (`aes256cfb`, non-PCR-bound
  by default) inside the outer passphrase envelope. Copying a bound flower plus
  its passphrase to another machine fails with a clear hardware error; optional
  `--recovery <file>` exports a passphrase-only offline backup. See
  [CRYPTO.md](./CRYPTO.md) §11.
- **L5 (`site/flowers/lib/phenotype.mjs`, `site/flowers/lib/engine.mjs`, `kf view`):**
  every flower derives a public 16-byte `viewTag()` (byte-identical to
  `LivingFlower.view()`, domain-separated under `"living/epoch/view"` so it
  reveals zero bits of any key) that deterministically drives both species
  selection and per-stem layout/color in `site/flowers/bundle.html` and
  `site/bouquet.html`. Separately, `cryptoperiodStatus().health` (`1.0` fresh →
  `0.0` expired) drives continuous visual wilting (stem sag, head/leaf droop,
  tighter petals, muted dry tones) as a non-secret cue to run
  `kf storage rotate` + `kf reseal`. Run `kf view [--json]` for any flower's
  public visual descriptor and viewer links.
- **L6 (`garden.mjs`, `site/flowers/lib/garden-view.mjs`, `site/setup/garden.html`, `kf garden`):**
  multi-flower orchestration across per-tenant and per-task plots (`0600`
  individual flower files under a `0700` garden directory, shared or per-plot
  passphrases, strictly public `garden.json` manifest) with pairwise-independent
  L3 migration links (`kf2edge:` envelopes) across `ring`, `star`, `mesh`, or
  explicit local/external edges, coordinated `kf garden live` RAM ticks and
  clean single-plot retirement (`kf garden retire --scrub`), garden-wide
  cryptoperiod wilting alerts, and the multi-flower browser viewer at
  `site/setup/garden.html` (`setup/garden.html#g=...`).
- **L7 (`garden.mjs`, `session.mjs`, `tunnel/mcp-policy.mjs`, `tunnel/mcp-bridge.mjs`, `cli.mjs`):**
  multi-operator isolation and garden-backed MCP/tunnels. Plots can hold
  independent passphrases (`kf garden plant --own-passphrase`, `kf garden passwd`,
  `KEYFLOWER_PLOT_PASSPHRASE_<PLOT>`) with isolated per-plot edge endpoint files
  (`edges/<edge>.<plot>.link`, mode `0600`) so operators never share a master
  secret or see sibling private prekeys. `kf tunnel` and `kf mcp` attach directly
  to any linked garden plot (`--garden DIR --plot A --peer B`) with zero manual
  invite exchange (or `--hybrid --invite`), domain-separated `HKDF-SHA384` tunnel
  roots, and automatic ML-DSA-87 peer fingerprint pinning. `kf garden policy
  grant|revoke|sync|show` manages deny-by-default `<garden>/policy.json`, and
  `kf garden retire` atomically scrubs garden-managed sessions and revokes the
  retired plot's fingerprint so already-running `kf mcp serve` instances fail
  closed on the very next call. See [CRYPTO.md](./CRYPTO.md) §12.

## Threat model & non-goals

Security practitioners trust projects that state their non-goals upfront. The full
threat model, the precise post-quantum argument, and reproducible known-answer
vectors are in **[CRYPTO.md](./CRYPTO.md)**. In short:

- **Algorithm alignment ≠ certification.** Suite v2 targets CNSA 2.0 algorithm
  choices (AES-256, SHA-384, ML-KEM-1024, ML-DSA-87); it does **not** claim FIPS
  140-3 validation or a third-party audit. Both `ratchet.mjs` and
  `handshake.mjs` are unaudited implementations of known patterns (Gate 1).
- **Keyfile by default; optionally device-bound (L4).** By default a flower is
  a file on disk — protected at rest by a passphrase, vulnerable to copying if
  both file and passphrase leak. With `kf bind` / `kf plant --bind` (L4), the
  flower file is *bound to its device* via TPM 2.0 so copying the file plus
  passphrase to another machine fails; it still does not defend against active
  malware on the same booted host or RAM scraping. The backup blob escrows the
  live root key (a deliberate recoverability-vs-forward-secrecy trade-off).
- **Out-of-band trust anchor & local CRL.** ML-DSA-87 signatures authenticate
  *integrity* (the pollen, ID card, handshake, or prekey was not altered after
  signing); `--expect <fingerprint|@alias>` authenticates *identity*. Without
  pinning the fingerprint out-of-band, an active attacker controlling delivery
  can substitute their own signed bundle. Local revocations (`revoked.json`)
  fail closed everywhere.
- **Metadata & blind relay boundaries.** Ratchet headers (`pub`, `ct`, `pn`,
  `n`), reliable counters, timing, and packet counts remain visible on the wire;
  enable `--pad-bucket <64..65536>` to quantize plaintext length. On a blind
  WebSocket relay (`kf relay serve`), the server holds zero keys and sees zero
  plaintext, but observes room IDs (obscure peer fingerprints with
  `--room auto`), IP addresses, and frame timing.
- **Base `grow` is forward-secret, not self-healing on its own.** Post-compromise
  recovery needs the two-party KEM double ratchet above, and nonce reuse under a
  given root key must be avoided.

None of these are hand-waved — every vector in CRYPTO.md reproduces from the code.

---

*KEYflower grows on the genome from an artificial-life field simulation; the sim
source it needs is vendored under `src/`.*
