# KEYflower — Agentic Communication Tunneling: Milestone Plan

**Goal of this branch:** turn KEYflower from a transport-agnostic, hand-relayed
two-party chat (`kf chat live`) into a **post-quantum encrypted tunnel for
agent-to-agent and agent-to-tool (MCP) traffic over untrusted transports** —
without weakening any existing honesty or crypto-agility guardrail.

This plan supersedes the first draft. It has been **reconciled against
`../../hydrogen notes.md`**, a repo-grounded review that caught six concrete bugs
in the design sketches and five consistency constraints the first draft missed.
The milestone spine now follows Hydrogen's corrected M0–M5 path; the per-note
traceability the original task asked for is preserved in the table below.

Each milestone is derived from one or more notes in this folder. They are
**stacked**: later milestones assume earlier ones landed. Scope is **Node 24+
endpoints only** (local/LAN processes and tools) — the browser transports in
`site/lib/` do no PQ crypto and are out of scope.

| M | Derived from note(s) | One-line outcome |
|---|---|---|
| M0 | `market research options` | Positioning + scope locked; shared helpers extracted; standardize on existing verify APIs |
| M1 | `tunnel messaging` | Serialized session actor + **fast** checkpoint persistence (no per-message PBKDF2) |
| M2 | `MCP ratchet` + `session handling` ("NEEEEEEEEED") | Concurrent `stdio` MCP bridge + runnable local E2E harness |
| M3 | `session handling` | Reliable framing, reconnect recovery, whole-chain-loss re-establishment |
| M4 | `tunnel messaging` + `agent to agent comms` | Zero-dep network transport (UDS/TCP) + `kf tunnel`/`kf mcp` CLI |
| M5 | `agent to agent comms` + `market research options` | Policy boundary, key lifecycle, production-readiness gates (audit/FIPS) |

---

## Corrections applied from `hydrogen notes.md`

**Six bugs in the draft sketches — fixed in the milestones below, not copied:**
1. **Per-message `sealSession()` PBKDF2 stall (~0.3s/frame, ~3 msg/s cap).**
   `sealSession`/`openSession` (600k-iter `pbkdf2Sync` via `src/suite.mjs`
   `stretch()`) are for cold start / clean shutdown only. Live checkpoints use a
   random 32-byte session-wrapping key unwrapped **once** at session start, with
   `src/suite.mjs` `seal()`/`open()`.
2. **Deadlock in the `MCP ratchet` `for await` sketch** (inbound loop blocks on EOF
   before the child-stdout loop starts). Pump `transportIn` and `child.stdout`
   **concurrently** into the shared per-session queue, with `stdin` backpressure and
   a max-line guard before `JSON.parse`.
3. **Crypto-agility violation in `session handling`** (imports `node:crypto`, names
   `"sha384"`, invents a bundle schema + 96-hex fingerprint). This fails
   `test/run.mjs §0`. Reuse `verifyPrekeyBundle()`, `initInitiator(..., {peerIdentity})`,
   `identityFingerprint()`, and `pollinate(..., {expectPeerFingerprint})` instead.
4. **`writeAtomic` already exists** (unexported, in `cli.mjs`, with `0o600` + temp +
   `renameSync` + cleanup). Extract to `src/fs.mjs`; do not reimplement.
5. **Reconnect ≠ reload-from-disk.** A disk reload can't recover frames lost in
   flight (`Ns` already advanced, `messageKey` consumed) nor a dropped whole chain.
   Needs an unacked outbound wire-frame buffer + ACK/seq + `(pub,n)` dup suppression
   + authenticated re-establishment past `MAX_SKIP`.
6. **UTF-8/binary contract + pre-AEAD `MAX_SKIP` DoS.** `ratchetDecrypt` returns
   `utf8`; base64-wrap binary (as `cli.mjs` does); single-line UTF-8 JSON-RPC
   round-trips directly. `skipRecv()` runs up to 1,024 HKDF derivations **before**
   the GCM tag is checked — enforce frame-size limits (~4.2 KB suite-v2 headers) and
   drop/rate-limit a peer on first failed decrypt.

**Five consistency constraints now baked in:**
- **No zero-dep WebSocket *server* in Node 24** (client only). Target **UDS, TCP
  (`node:net`), and `stdio`** first. (Dropped the first draft's `transport-ws.mjs`.)
- **`pollen(flower, {prekey})` already exists** in `keyflower.mjs` (not yet exposed
  in the CLI) and can collapse the two-step out-of-band handoff into one signed
  bootstrap artifact.
- **Match `kf chat live` conventions:** single-line JSON on `stdout`, diagnostics on
  `stderr`, `KEYFLOWER_PASSPHRASE` for automation, `0600` atomic session persistence.
- **New CLI entry points import `./src/guard.mjs` first; new library modules import
  only `./src/suite.mjs`** (never `node:crypto` / algorithm literals) and pass under
  `KEYFLOWER_REQUIRE_CNSA2=1` (`npm run test:cnsa-only`).
- **`seal()` with caller-supplied nonces shares the FIPS external-IV check** in
  `CRYPTO-INVENTORY.md` (`npm run fips:check`); `site/lib/wire-codec.mjs` offers
  zero-dep gzip if large-response compression is ever wanted (KEM headers are
  incompressible).

---

## M0 — Baseline alignment, scope lock & shared helpers
**Derived from:** `market research options`

Lock the product framing (the note's verdict: PQ message/command tunneling is the
**strong fit**; login/SSO/FIDO2/RBAC/multi-device is **out of scope** — tool/scope
authz stays in the MCP host, keyed off verified identity fingerprints), and do the
boring groundwork so later milestones don't reinvent or violate gates.

**Scope**
- `tunnel/README.md` — positioning vs. mainstream PQC tunnels (TLS 1.3 hybrid,
  OpenSSH PQ KEX, Cloudflare/SASE, WireGuard PSK); KEYflower's niche =
  lightweight, zero-dep, app-layer, Node-to-Node PQ double ratchet with no PKI/TLS
  server. Explicit non-goals: login, token issuer, NAT traversal, QUIC, WS server,
  revocation lists, FIPS boundary.
- Extract `writeAtomic(file, data, mode = 0o600)` from `cli.mjs` into `src/fs.mjs`;
  repoint `cli.mjs` at it.
- Standardize peer verification exclusively on `pollinate(..., {expectPeerFingerprint})`,
  `verifyPrekeyBundle()`, `initInitiator(..., {peerIdentity})`, `identityFingerprint()`.
- Optional: close the two small `BACKLOG.md` hardening items (12-byte nonce assert
  in `src/suite.mjs` `seal`/`open`; per-chain `skipped` cache scoping in `ratchet.mjs`).

**Exit gate:** `npm test` and `npm run test:cnsa-only` pass with zero §0 agility
violations.

---

## M1 — Serialized session actor + fast checkpoint persistence
**Derived from:** `tunnel messaging`

The note's core rule: ratcheting mutates state in place (`Ns`, `Nr`, `PN`, `CKs`,
`CKr`, `skipped`, root/KEM keys), so a tunnel must serialize every encrypt/decrypt/
save through one queue. Fix #1 reshapes *how* we persist.

**Scope**
- `src/tunnel-session.mjs` — single-writer/single-reader actor: a promise queue in
  front of `ratchetEncrypt`, `ratchetDecrypt`, `serializeSession`,
  `deserializeSession`. No two operations ever interleave on one session.
- **Fast persistence:** `sealSession()`/`openSession()` (600k PBKDF2) for cold start
  and clean shutdown only; a random 32-byte session-wrapping key unwrapped once at
  start + `src/suite.mjs` `seal()`/`open()` for `0600` atomic live checkpoints on a
  configurable cadence.
- Enforce max frame/line byte bounds **before** `JSON.parse`.

**Exit gate:** concurrent send/recv stress test shows zero ratchet-counter races and
hundreds+ msg/s (vs. ~3 msg/s under per-message PBKDF2).

---

## M2 — Concurrent `stdio` MCP bridge + local E2E harness
**Derived from:** `MCP ratchet` + the all-caps "NEEEEEEEEED" in `session handling`

MCP moves newline-delimited JSON-RPC over byte streams with `stderr` for logs, and
always starts client→server (`initialize`) — which aligns with the ratchet's
initiator-speaks-first invariant. Fix #2 (concurrent pumps) is mandatory here.

**Scope**
- `tunnel/mcp-bridge.mjs`:
  - **Responder side:** spawn the MCP server child (`stdio:["pipe","pipe","pipe"]`);
    decrypt inbound wire → child `stdin`; encrypt child `stdout` → wire; route child
    `stderr` to the bridge's own `stderr` (never into the encrypted stream). Inbound
    and child-stdout pumps run **concurrently** through the M1 queue, with `stdin`
    backpressure and a max-line guard.
  - **Host side (initiator):** plaintext JSON-RPC from the MCP host → encrypt →
    transport; decrypt replies → host.
- `test/mcp-ratchet.mjs` — mock MCP host ↔ relay stream ↔ responder bridge ↔ mock
  `stdio` MCP server. Exercises: `initialize` → `tools/list` → rapid `tools/call`
  bursts → bidirectional notifications → direction-change KEM steps (pure v2 **and**
  `--hybrid`) → out-of-order frames within `MAX_SKIP` → tamper rejection → wrong
  `--expect` identity rejection → responder-cannot-send-first guard.

**Exit gate:** deterministic pass in default mode **and** under
`KEYFLOWER_REQUIRE_CNSA2=1`; a stock MCP client/server talks through the bridge
unmodified.

---

## M3 — Reliable framing, reconnect recovery & chain-loss handling
**Derived from:** `session handling`

Fix #5: disk reload alone desyncs. Add a thin reliability envelope above the ratchet.

**Scope**
- Transport envelope (`msg`/`ack`/`rekey`, `seq`, `ack`, `frame`) over
  `ratchetEncrypt`/`ratchetDecrypt`:
  - cache outbound encrypted wire frames until ACKed so reconnects **replay
    ciphertext** without reusing keys;
  - suppress duplicate `(header.pub, header.n)` deliveries;
  - trigger authenticated re-establishment via a fresh signed `prekeyBundle` pinned
    to the peer's ML-DSA-87 identity when a whole chain is lost or a gap exceeds
    `MAX_SKIP`.
- Expand `test/mcp-ratchet.mjs` with fault injection: socket drop mid-turn, dropped
  initial chain, duplicate replay, crash-restart from atomic checkpoint.

**Exit gate:** fault-injection suite recovers cleanly across packet drops,
reconnects, and unrecoverable chain loss.

---

## M4 — Network transport adapter + CLI (`kf tunnel` / `kf mcp`)
**Derived from:** `tunnel messaging` + `agent to agent comms`

Fix: UDS/TCP first, **no WS server**. This is where the tunnel becomes a real
two-process thing a user can run.

**Scope**
- Zero-dep transport adapter for **Unix domain sockets and TCP (`node:net`)** (with
  an optional outer TLS/mTLS hook for routing/DoS, kept separate from the E2E
  ML-DSA-87 pinning), bounded line/length-prefixed framing, idle timeouts, and
  immediate disconnect on invalid frames (mitigating pre-AEAD `MAX_SKIP` probing,
  per Fix #6).
- CLI subcommands in `cli.mjs` reusing `src/guard.mjs`, `KEYFLOWER_HOME`,
  `KEYFLOWER_PASSPHRASE`, `--expect`, `--hybrid`, `stderr` diagnostics, and the
  `kf chat live` wire conventions. Optionally expose `pollen --prekey` to collapse
  the out-of-band handoff.

**Exit gate:** two-process TCP/UDS E2E test with `--expect` pinning passes cleanly.

---

## M5 — Policy boundary, key lifecycle & production-readiness gate
**Derived from:** `agent to agent comms` + `market research options`

ML-DSA-87 proves *which* agent signed a message, not *what* it may do. Authorization
stays in the host layer, keyed off verified identity.

**Scope**
- Tool/resource authorization in the MCP host, mapped to verified
  `identityFingerprint` (authentication ≠ authorization); deny-by-default scope map.
- `kf grow` epoch rotation between sensitive agent tasks/tenants so prior task
  artifacts become unrecoverable.
- Optional fixed-bucket frame padding if message-length traffic analysis is in scope.
- **Pre-production external gates:** independent crypto audit of `ratchet.mjs` + the
  M3 framing; validation under a real FIPS 140-3 OpenSSL provider
  (`npm run test:fips`); operational review of at-rest key / wrapping-key hygiene.

**Exit gate:** policy denials block post-verification but pre-execution; external
gates documented as prerequisites before any regulated-production claim.

---

## PR stack & build order

```
M0 (scope + shared helpers)
  └─ M1 (session actor + fast persistence)
       └─ M2 (concurrent stdio MCP bridge + E2E harness)
            └─ M3 (framing + reconnect + chain-loss)
                 └─ M4 (UDS/TCP transport + CLI)
                      └─ M5 (policy + lifecycle + prod gates)
```

Mostly linear (unlike the first draft's fork) because M2's harness is the proof
rig that M3/M4 extend. One stacked PR per milestone, each green under `npm test`
**and** `npm run test:cnsa-only`, each adding its honesty language (unaudited
ratchet, no FIPS module, metadata exposure) to the relevant `--help` and docs.

## Cross-cutting invariants (every milestone)
- **Single-writer per session;** persist **after** advancing, atomically (`0600`).
- **Fast checkpoints via `seal()`/`open()`**, never per-message PBKDF2.
- **Library code imports only `src/suite.mjs`;** CLI entry imports `src/guard.mjs` first.
- **Same suite + hybrid + pinned identity** on both sides before start.
- **Headers are AAD** — never strip/mutate `header.*`.
- **Bound frame size; drop/rate-limit on first failed decrypt** (pre-AEAD MAX_SKIP).
- **Honesty:** unaudited ratchet, no FIPS 140-3 module, metadata exposure unless
  padded — stated in every new doc.
