# Hydrogen Notes — Messaging Branch Feasibility & Milestone Path

Review of the design notes in `improvements/messaging branch/` (`agent to agent comms`, `market research options`, `MCP ratchet`, `session handling`, `tunnel messaging`) cross-checked against the full KEYflower repository (`keyflower.mjs`, `ratchet.mjs`, `session.mjs`, `cli.mjs`, `src/suite.mjs`, `src/guard.mjs`, `src/runtime.mjs`, `test/run.mjs`, `CRYPTO.md`, `CRYPTO-INVENTORY.md`, `RATCHET-DESIGN.md`, `BACKLOG.md`, `scripts/`, and `site/lib/`).

---

## 1. Feasibility Assessment

### Strong Fit (Proceed)
* **Post-quantum agent-to-agent and MCP (`stdio` / local socket) tunneling:** KEYflower already provides the core cryptographic primitives in zero-dependency Node 24+ ES modules: `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` double ratchet with opt-in `X25519` hybrid (`ratchet.mjs`), `ML-DSA-87` signed pollen and prekey bundles (`keyflower.mjs`, `ratchet.mjs`), and full JSON session serialization (`session.mjs`).
* **Natural turn discipline for MCP:** MCP always begins with client/host → server (`initialize`), which aligns directly with `ratchet.mjs`'s invariant that the initiator speaks first and the responder cannot call `ratchetEncrypt` until `recvStep` runs.

### Out of Scope / Weak Fit (Exclude from Roadmap)
* **Login / SSO / FIDO2 / RBAC / multi-device fan-out:** As noted in `market research options` and `RATCHET-DESIGN.md` §5, KEYflower is a two-party, file-based keystore model with no token issuer, passkey/OIDC integration, or authorization engine. Tool/scope authorization must stay in the MCP host layer, keyed off verified peer identity fingerprints.

---

## 2. Critical Bugs & Gaps in the Draft Sketches (Fix Before Coding)

Cross-checking the sketches in `improvements/messaging branch/` against the live codebase surfaces six concrete issues:

1. **Per-message `sealSession()` PBKDF2 bottleneck (~0.3 s event-loop stall per frame)**
   * Both `MCP ratchet` and `session handling` call `sealSession(state, passphrase)` on *every* sent and received JSON-RPC line.
   * In `session.mjs` and `src/suite.mjs`, `sealSession()` calls `stretch()`, which runs synchronous `pbkdf2Sync` with `PBKDF2_ITERATIONS = 600_000` (`~0.3 s` per unlock on a laptop core).
   * Calling that per message caps throughput at ~1.5–3 messages/sec and freezes the Node event loop on every RPC call.
   * *Fix:* Use `sealSession()` / `openSession()` for cold start and clean shutdown, and use a fast random 32-byte session-wrapping key (unwrapped once at session start) with `src/suite.mjs` `seal()`/`open()` for live atomic checkpoints.

2. **Deadlock in the `MCP ratchet` `for await` sketch**
   * `MCP ratchet` awaits `for await (const line of wireLines)` sequentially before starting `for await (const rpcLine of rpcLines)`.
   * Because the first `for await` blocks until `transportIn` reaches EOF, the responder never reads `child.stdout` or emits responses while the connection is open.
   * *Fix:* Pump `transportIn` and `child.stdout` concurrently (e.g., `Promise.all` or event-driven line handlers feeding the shared per-session serialized queue), with `child.stdin` backpressure handling and a max-line-length guard before `JSON.parse`.

3. **Crypto-agility violation & bundle schema mismatch in `session handling`**
   * The `session handling` verification snippet imports `node:crypto` directly, names `"sha384"`, uses uncanonical `JSON.stringify` over invented fields (`identityPublicKey`, `kemPublicKey`, `dhPublicKey`, `suite`), and computes a 96-hex fingerprint instead of KEYflower's 16-byte grouped format.
   * That directly fails `test/run.mjs` §0 (the crypto-agility gate: **only `src/suite.mjs` may import `node:crypto` or name algorithms**) and duplicates code that already exists.
   * *Fix:* Reuse `verifyPrekeyBundle(bundle, suiteId)` and `initInitiator(sharedRoot, peerPrekey, { suite, peerIdentity })` in `ratchet.mjs`, plus `identityFingerprint()` and `pollinate(..., { expectPeerFingerprint })` in `keyflower.mjs`.

4. **`writeAtomic` already exists in `cli.mjs` (unexported)**
   * `cli.mjs` already implements `writeAtomic(file, data, mode = 0o600)` (temp file + `renameSync` + pid stamp + `unlinkSync` on error, landed in the 2026-12-05 hardening pass), whereas `session handling`'s sketch omits `0o600` permissions and temp-file cleanup.
   * *Fix:* Extract `cli.mjs`'s `writeAtomic` into a small shared helper (e.g. `src/fs.mjs`) rather than reimplementing it.

5. **Reconnect & whole-chain loss desync**
   * `onReconnect` in `session handling` reloads state from disk, which does **not** recover encrypted frames lost in flight (`ratchetEncrypt` already incremented `Ns` and consumed `messageKey`), nor can it advance if an entire new KEM chain is dropped before arrival.
   * *Fix:* Add an outbound unacked wire-frame buffer (`{ header, ciphertext, tag }`) + lightweight ACK/seq and duplicate `(pub, n)` suppression, plus an authenticated session re-establishment flow when a whole chain is lost past `MAX_SKIP`.

6. **UTF-8 vs. binary payload contract & pre-AEAD `MAX_SKIP` DoS**
   * `ratchetDecrypt()` returns `.toString("utf8")` (`ratchet.mjs`). Arbitrary binary frames need base64 wrapping (as `cli.mjs` does), while UTF-8 JSON-RPC lines round-trip directly if single-line framed.
   * `skipRecv()` runs up to `MAX_SKIP` (1,024) HKDF derivations *before* `tryDecrypt()` verifies the AES-GCM tag (`RATCHET-DESIGN.md` §5). Network listeners must enforce frame-size limits (accounting for ~4.2 KB suite v2 headers) and drop/rate-limit peers on the first failed decrypt.

---

## 3. Consistency with Existing KEYflower Capabilities

Reviewing the rest of the repository highlights five additional constraints and built-in hooks to leverage:

* **`pollen(flower, { prekey })` already exists (`keyflower.mjs`):** The library already supports bundling a responder `prekey` inside the ML-DSA-87-signed pollen grain, even though `cli.mjs`'s `pollen` command does not expose it yet. This can optionally collapse the two-step out-of-band handoff (`pollen` + `bob.invite.json`) into one signed bootstrap artifact.
* **`kf chat live` sets the CLI/stdio wire conventions (`cli.mjs`, `test/run.mjs` §10):** Single-line JSON envelopes on `stdout`, diagnostics/prompts on `stderr`, `KEYFLOWER_PASSPHRASE` for non-interactive automation, and `0600` atomic session persistence are already established and tested. New `kf mcp` / `kf tunnel` subcommands should match these conventions. Note that `kf chat live` itself currently calls `saveSession()` (600k PBKDF2) on every line—fine for interactive typing, not for automated RPC bridges.
* **Zero-dep Node 24 constraint rules out a WebSocket *server* without custom framing:** `package.json` has zero runtime dependencies (`site/lib/` vendors browser-only assets). Node 24 has a built-in WebSocket *client* (`globalThis.WebSocket`), **not** a built-in WebSocket *server* in `node:http`. Target **Unix domain sockets, TCP (`node:net`), and `stdio` pipes** first for Node-to-Node tunnels rather than assuming a zero-dep WebSocket server.
* **Browser transport stack does no PQ crypto (`site/lib/TRANSPORTS.md`, `BACKLOG.md`):** Animated QR (`qr-fountain.mjs`), serverless WebRTC LAN (`webrtc-transport.mjs`), and acoustic GGwave (`audio-transport.mjs`) move ~23 KB pollen grains and check WebCrypto SHA-384 fingerprints, while all `ML-KEM-1024`, `ML-DSA-87`, and root derivation live in Node 24. Keep the messaging/MCP roadmap scoped to **Node 24+ endpoints** (local/LAN processes and tools).
* **Runtime, agility, CNSA-only, and FIPS gates:**
  * New CLI entry points must import `./src/guard.mjs` first.
  * New library modules must import only `./src/suite.mjs` (never `node:crypto` or algorithm string literals) and pass under `KEYFLOWER_REQUIRE_CNSA2=1` (`npm run test:cnsa-only`).
  * Any live checkpoint envelope using `seal()` from `src/suite.mjs` with caller-supplied nonces shares the existing FIPS 140-3 external-IV check documented in `CRYPTO-INVENTORY.md` (`npm run fips:check`).
  * `site/lib/wire-codec.mjs` provides zero-dep `CompressionStream` gzip/gunzip if optional payload compression is ever wanted for large RPC responses (note: ~4.2 KB KEM headers are incompressible).

---

## 4. Recommended Milestone Path

### Milestone 0 — Baseline Alignment & Shared Helpers
* **Scope:**
  * Extract `writeAtomic(file, data, mode = 0o600)` from `cli.mjs` into a shared helper (e.g., `src/fs.mjs`).
  * Standardize peer verification exclusively on `pollinate(..., { expectPeerFingerprint })`, `verifyPrekeyBundle()`, `initInitiator(..., { peerIdentity })`, and `identityFingerprint()`.
  * Optionally complete the two small open hardening items in `BACKLOG.md` (12-byte nonce assert in `src/suite.mjs` `seal`/`open`; per-chain `skipped` cache scoping in `ratchet.mjs`).
* **Exit Gate:** `npm test` and `npm run test:cnsa-only` pass with zero §0 agility violations.

### Milestone 1 — Serialized Session Actor & Fast Checkpoint Persistence
* **Scope:**
  * Create `src/tunnel-session.mjs` wrapping `ratchetEncrypt`, `ratchetDecrypt`, `serializeSession`, and `deserializeSession` behind a single per-session async promise queue.
  * Keep `sealSession()` / `openSession()` (600k PBKDF2) for cold start and clean shutdown, while using a session-derived/unwrapped 32-byte wrapping key + `src/suite.mjs` `seal()`/`open()` for fast atomic (`0600`) live checkpoints on configurable cadence.
  * Enforce max frame/line byte bounds before `JSON.parse`.
* **Exit Gate:** Concurrent send/recv stress test shows zero ratchet counter races and high message throughput (hundreds+ msg/s vs. ~3 msg/s under per-message PBKDF2).

### Milestone 2 — Concurrent `stdio` MCP Bridge & Local E2E Harness
*(Addresses the `NEEEEEEEEED` item in `session handling`.)*
* **Scope:**
  * Implement the bidirectional stream/stdio MCP bridge (`initiator` host side + `responder` MCP child wrapper) with **concurrent** read pumps, `stdin` backpressure handling, and strict `stderr`-only diagnostics.
  * Build `test/mcp-ratchet.mjs` (mock MCP host ↔ relay stream ↔ responder bridge ↔ mock `stdio` MCP server).
  * Test: `initialize` → `tools/list` → rapid `tools/call` bursts → bidirectional notifications → direction-change KEM steps (pure v2 and `--hybrid`) → out-of-order frames within `MAX_SKIP` → tamper rejection → wrong `--expect` identity rejection → responder-cannot-send-first guard.
* **Exit Gate:** Deterministic pass in both default mode and `KEYFLOWER_REQUIRE_CNSA2=1`.

### Milestone 3 — Reliable Framing, Reconnect Recovery & Chain-Loss Handling
* **Scope:**
  * Add a thin transport envelope (`msg` / `ack` / `rekey`, `seq`, `ack`, `frame`) above `ratchetEncrypt`/`ratchetDecrypt`:
    * Cache outbound encrypted wire frames until ACKed so reconnects replay ciphertext without reusing keys.
    * Suppress duplicate `(header.pub, header.n)` deliveries cleanly.
    * Trigger authenticated session re-establishment via a fresh signed `prekeyBundle` pinned to the peer's `ML-DSA-87` identity if an entire chain is lost or gap > `MAX_SKIP`.
  * Expand `test/mcp-ratchet.mjs` with fault injection (socket drop mid-turn, dropped initial chain, duplicate replay, crash-restart from atomic checkpoint).
* **Exit Gate:** Fault-injection suite recovers cleanly across packet drops, reconnects, and unrecoverable chain loss.

### Milestone 4 — Network Transport Adapter & CLI (`kf tunnel` / `kf mcp`)
* **Scope:**
  * Add a zero-dep transport adapter for **Unix domain sockets and TCP (`node:net`)** (with optional outer TLS/mTLS hook), bounded line/length-prefixed framing, idle timeouts, and immediate disconnect on invalid frames (mitigating pre-AEAD `MAX_SKIP` probing).
  * Expose CLI subcommands in `cli.mjs` reusing `src/guard.mjs`, `KEYFLOWER_HOME`, `KEYFLOWER_PASSPHRASE`, `--expect`, `--hybrid`, and `stderr` diagnostics.
* **Exit Gate:** Two-process TCP/UDS E2E test with `--expect` pinning passes cleanly.

### Milestone 5 — Policy Boundary, Key Lifecycle & Production Readiness Gate
* **Scope:**
  * Keep tool/resource authorization in the MCP host, mapped to verified `identityFingerprint` (authentication ≠ authorization).
  * Support `kf grow` epoch rotation between sensitive agent tasks/tenants.
  * Optional fixed-bucket frame padding if message-length traffic analysis is in scope.
  * **Pre-production external gates:** independent cryptographic audit of `ratchet.mjs` + Milestone 3 framing, validation under a real FIPS 140-3 OpenSSL provider (`npm run test:fips`), and operational review of at-rest key/wrapping-key hygiene.
