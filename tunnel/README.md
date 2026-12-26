# KEYflower Tunnel: post-quantum agentic communication tunneling

**What this is:** a thin, zero-dependency Node 24+ layer that wraps
agent-to-agent and agent-to-tool (MCP) traffic inside KEYflower's existing
post-quantum double ratchet so it can travel safely over an untrusted transport.

**What this is not:** a login system, token issuer, PKI, or OS sandbox.
KEYflower authenticates *which* ML-DSA-87 identity is on the other end (with
fail-closed local CRL enforcement) and keeps the bytes confidential in transit.
Tool/resource authorization stays in the host policy boundary
(`mcp-policy.mjs`, keyed off verified `identityFingerprint`, deny-by-default,
enforced post-verification and pre-execution).

### Current modules
- `../src/tunnel-session.mjs` (**M1**, extended in **M3**): single-writer serialized session actor, pre-`JSON.parse` frame bounds, and fast `kf2ckpt:` atomic checkpoints with optional AEAD-encrypted metadata (`npm run test:tunnel`).
- `reliable-frame.mjs` (**M3**): reliable `msg`/`ack`/`rekey` framing envelope above the ratchet; caches outbound encrypted wire frames until ACKed (persisted in `kf2ckpt:`, never plaintext on disk) for ciphertext-only reconnect replay without key reuse, suppresses duplicates by `(epoch, header.pub, header.n)` with GCM tag verification, and performs ML-DSA-87 authenticated 3-way `rekey` (`request` -> `offer` -> `confirm`) pinned to `expectPeerFingerprint` with monotonic epochs and hybrid-downgrade protection (`npm run test:reliable`).
- `mcp-bridge.mjs` (**M2** + **M3** + **L7**): concurrent bidirectional `stdio` MCP bridge (raw M2 + reconnectable M3 `startReliableHostBridge`/`startReliableResponderBridge` with `attachTransport` and `triggerRekey`), stream backpressure, pre-`JSON.parse` byte bounds, strict `stderr` isolation, live policy reload, and standardized `verifyPrekeyBundle`/`identityFingerprint` pinning (`npm run test:mcp`).
- `net-transport.mjs` (**M4**): zero-dependency Unix domain socket (`0600`) and TCP (`node:net`) transport adapter with optional outer TLS/mTLS hook (`node:tls`, separate from E2E ML-DSA-87 pinning), bounded `line` or 4-byte uint32BE `length` framing, idle timeouts, immediate disconnect on invalid/forged frames + per-peer sliding-window rate limiting to mitigate pre-AEAD `MAX_SKIP` probing, and automatic reconnect backoff; wired into `cli.mjs` as `kf tunnel listen|connect`, `kf mcp serve|connect`, and `kf pollen --prekey` (`npm run test:net`).
- `ws-frame.mjs` (**v0.3.0**): zero-dependency RFC 6455 WebSocket frame codec with pure-JS RFC 3174 SHA-1 Upgrade framing digest (`computeWsAccept`, zero `node:crypto` imports, FIPS-safe), pre-buffer `maxFrameBytes`, mask enforcement, and control-frame validation.
- `relay-server.mjs` (**v0.3.0**): stateless, zero-dependency blind WebSocket rendezvous relay server (`kf relay serve`, `keyflower-relay/v1`) over `/room/<id>` + `/healthz` with 2-peer room cap (`409`), per-IP cap, frame rate limit, bounded pending queue for startup races, optional TLS, and optional Bearer token gating (`npm run test:online`; Docker/Fly.io deployment in `../relay/`).
- `relay-transport.mjs` (**v0.3.0**): outbound `ws://`/`wss://` relay transport client (`--relay` + `--room <id|auto>`), exponential reconnect, bridge binding (`bindBridgeToRelay`), and online PQ-AKE runner (`runOnlineHandshakeOverRelay` driving `../handshake.mjs` for `kf pair`).
- `mcp-policy.mjs` (**M5** + **L7**): fail-closed, deny-by-default MCP authorization policy keyed off verified ML-DSA-87 `identityFingerprint` (authentication != authorization), with `loadLivePolicyFile()` for live L7 garden retirement eviction. Enforces method, `tools/call`, `resources/read|subscribe|unsubscribe` (with URI path-traversal blocking), `prompts/get`, and batch-smuggling guards post-verification and pre-execution, returning encrypted JSON-RPC `-32003` (`KF_POLICY_DENIED`) replies without invoking the MCP server child (`--policy <file.json>`, requires `--expect`).
- `padding.mjs` (**M5**): optional fixed-bucket inner UTF-8 frame padding (`kf2pad:1:`, `--pad-bucket <64..65536>`) inside AES-256-GCM so messages in the same bucket produce identical ciphertext byte lengths on the wire (off by default for M1–M4 compatibility; atomic rollback on malformed padding).
- `lifecycle.mjs` (**M5**): task/tenant epoch rotation (`rotateTaskEpoch`, `makeEpochTap`, `scrubAndUnlink`) wired into `kf grow --task <name> --tenant <name> --retire-session <file>` to lock out prior `.kf` task artifacts with fresh CSPRNG entropy and scrub/remove retired session and checkpoint files (`npm run test:policy`).
- `PRODUCTION-GATES.md` (**M5**): explicit pre-production external gates (independent cryptographic audit, real FIPS 140-3 OpenSSL host validation via `npm run test:fips`, operational at-rest/RAM key hygiene review, and signed release publication).

## The cryptographic envelope (unchanged primitives)

All cryptographic primitives stay isolated in `../src/suite.mjs` (enforced by `test/run.mjs §0`). The tunnel layer reuses:

| Concern | Provided by | Primitive |
|---|---|---|
| Online pairing (`kf pair`) | `handshake.mjs` `createOnlineInitiator` / `createOnlineResponder` | 3-msg ephemeral ML-KEM-1024 (+ opt. X25519) + ML-DSA-87 + HKDF-SHA384 |
| Session establishment | `ratchet.mjs` `initInitiator` / `initResponder` | ML-KEM-1024 (+ opt. X25519 hybrid) |
| Per-message confidentiality/integrity | `ratchet.mjs` `ratchetEncrypt` / `ratchetDecrypt` | HKDF-SHA384 chain + AES-256-GCM (header as AAD) |
| Peer identity, pinning & CRL | `identity.mjs` / `keyflower.mjs` / `ratchet.mjs` | ML-DSA-87 (`id-card`, `prekeyBundle`, `revoked.json`, `identityFingerprint`) |
| Out-of-band air-gap trust | `keyflower.mjs` | `pollen({prekey})`, `pollinate({expectPeerFingerprint})` |
| State serialization | `session.mjs` / `src/tunnel-session.mjs` | `kf2sess:` cold storage + fast `kf2ckpt:` AEAD checkpoints |

*(Note: `ws-frame.mjs` includes a non-cryptographic pure-JS RFC 3174 SHA-1 helper strictly for RFC 6455 `Sec-WebSocket-Accept` framing so it never imports `node:crypto` and stays compatible with FIPS providers.)*

## Positioning vs. mainstream PQC tunnels

| Ecosystem | Layer | KEYflower's difference |
|---|---|---|
| TLS 1.3 hybrid KEX (e.g. X25519MLKEM768) | transport/session | KEYflower is app-layer; no TLS server, cert, or PKI to stand up |
| OpenSSH PQ KEX | SSH transport | KEYflower is not a shell/transport daemon; it's an embeddable envelope |
| Cloudflare / SASE PQ tunnels | network edge | KEYflower is local/LAN, peer-to-peer, no cloud dependency |
| WireGuard PSK stopgap | kernel VPN | KEYflower is userspace, per-message ratcheted, no kernel module |

**KEYflower's niche:** lightweight, zero-dependency, application-layer,
Node-to-Node tunneling where two parties want an ML-KEM-1024 double ratchet with
ML-DSA-87 identity **without** standing up a full PKI or TLS server, ideal for
local agent meshes, MCP tool bridges, and NAT-traversing online agents via a
stateless blind WebSocket relay.

## Scope

**In scope (Node 24+ endpoints only):** local, LAN, and online agents/tools over
`stdio` pipes, Unix domain sockets (`0600`), TCP (`node:net` + optional TLS/mTLS),
and outbound WebSocket (`ws://`/`wss://`) via a stateless blind rendezvous relay
(`kf relay serve` / `relay/Dockerfile` / `relay/fly.toml`).

**Out of scope / non-goals:**
- Login, SSO, FIDO2/WebAuthn, OIDC/SAML, session tokens, or global CA/OCSP servers
  (local fail-closed CRLs in `revoked.json` ARE supported via ID5).
- Multi-device fan-out (KEYflower is a two-party, file-based keystore model).
- UDP hole-punching (ICE/STUN/TURN) or QUIC (NAT traversal uses outbound
  WebSocket connections through a blind zero-trust relay instead).
- Being a hardened public listener. The TCP listener accepts any number of
  connections and the newest replaces the one before, ahead of any
  authentication; the strike counter (3 invalid frames a minute per address) only
  slows probing. On a public address, expect OS or container limits in front of
  it (firewall allow-list, connections per address, memory and CPU), or use the
  relay so nothing listens.
- Being a compliance boundary (see honesty notes below).
- The browser transports in `site/lib/` (QR / WebRTC / audio): these do **no** PQ
  crypto and only move ~23 KB pollen grains; all ML-KEM / ML-DSA stays in Node 24.

## Honesty (carried from the rest of KEYflower)

- The ratchet in `ratchet.mjs`, the online handshake in `handshake.mjs`, and the
  M3 reliable framing are **unaudited** implementations of known patterns. An
  independent audit is a mandatory pre-production gate (see
  [PRODUCTION-GATES.md](./PRODUCTION-GATES.md)).
- Stock Node 24 provides **no FIPS 140-3 validated module** (`npm run fips:check`
  surfaces the external-IV / IG C.H question).
- **Metadata is exposed:** ratchet headers (`pub`, `ct`, `pn`, `n`) and reliable
  envelope counters (`seq`, `ack`, `epoch`) travel in the clear (headers are
  authenticated via GCM AAD, not encrypted). Ciphertext length reflects plaintext
  length unless `--pad-bucket <BYTES>` is enabled (which hides plaintext length
  only up to bucket granularity; headers, packet counts, and timing remain visible).

Treat this layer as an experimental / internal prototyping tunnel, not a drop-in
regulated-production boundary, until all external gates in
[PRODUCTION-GATES.md](./PRODUCTION-GATES.md) are satisfied.
