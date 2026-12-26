# KEYflower Tunnel: Pre-Production External Gates

**Status:** Engineering milestones **M0–M5**, **L1–L7**, **ID0–ID5**, the
**4-pillar benchmark harness**, and the **`v0.3.x` online ML-KEM handshake +
blind WebSocket relay** are complete for local/LAN/relay prototyping and
evaluation. **Do not make any regulated-production, FIPS-compliance, or
security-certification claim until every external gate below is explicitly
closed and signed off.**

---

## Gate Summary

| # | Gate | Owner | Current Status | Blocking For |
|---|---|---|---|---|
| 1 | Independent cryptographic audit (`ratchet.mjs`, `handshake.mjs`, M1/M3/M5 framing, ID1–ID5, relay) | External auditor | **Open** | Any production or regulated claim |
| 2 | FIPS 140-3 OpenSSL provider validation (`npm run test:fips`) | Ops / FIPS host owner | **Open** | FIPS / CNSA 2.0 compliance claim |
| 3 | Operational review: at-rest key, wrapping-key, relay & host hygiene | Security engineering / Ops | **Open** | Production deployment |
| 4 | Signed release artifact publication | Project maintainer | **Closed (`v0.1.0`, `v0.2.0`, `v0.3.1`, `v0.4.0` signed & published; live on npm)** | Public distribution |

---

## Gate 1: Independent Cryptographic Audit

KEYflower reuses vetted Node 24 / OpenSSL 3.5 primitives (`ML-KEM-1024`, `ML-DSA-87`,
`AES-256-GCM`, `HKDF-SHA384`, `PBKDF2-HMAC-SHA384`, plus opt-in `X25519`), all
confined to `src/suite.mjs` (enforced by `test/run.mjs §0`). However, the protocol
constructions built on top of them have **not** undergone third-party cryptographic
review.

### Audit scope
See `../CRYPTO-INVENTORY.md` (full primitive & domain-separation inventory) and
`../WIRE-FORMAT.md` (unified binary/envelope/JSON wire specification).
- `src/suite.mjs`: algorithm parameters, domain separation, 12-byte nonce guard,
  `canonical()` injectivity, CNSA-only policy enforcement, TPM parent profile ordering.
- `keyflower.mjs`, `storage.mjs`, `living.mjs`, `migration.mjs`, `src/hwkey.mjs`:
  flower backups (`kf2:`), L2 per-file storage keyring, L3 signed migration envelopes,
  L4 TPM 2.0 KEK wrapping (`keyflower/v2/hw\n` AAD).
- `ratchet.mjs`: KEM double ratchet state machine, root-step folding (`ikm = kem_ss || dh_ss`
  in `--hybrid` mode), header AAD binding, `MAX_SKIP` (1,024) and `MAX_SKIP_CHAINS` (4)
  skipped-key cache pruning and zeroing.
- `session.mjs`, `garden.mjs`: authenticated `kf2sess:` / `kf2pre:` / `kf2edge:` envelopes,
  per-plot passphrases, and L7 garden tunnel root derivation (`keyflower/garden-tunnel/v1`).
- `identity.mjs`: ID1–ID5 ML-DSA-87 identity cards, `trusted.json` `@alias` scoping,
  detached `*.kfsig` signatures, single-use challenge-response proofs, revocation
  certificates, dual-signed key rotation (`id-rotate-old`/`id-rotate-new`), and
  fail-closed self-authenticating `revoked.json` CRL.
- `src/tunnel-session.mjs`: serialized actor queue, atomic rollback on decrypt failure,
  `kf2ckpt:` fast AEAD checkpoint wrapping-key construction and authenticated KDF headers.
- `tunnel/reliable-frame.mjs`: `msg`/`ack`/`rekey` envelope, unacked ciphertext-only
  replay buffer (zero key reuse, zero plaintext on disk), `(epoch, header.pub, header.n)`
  duplicate suppression with GCM tag verification, and ML-DSA-87 authenticated 3-way
  `rekey` (`request` -> `offer` -> `confirm`) with monotonic epochs and hybrid-downgrade guard.
- `tunnel/padding.mjs`: optional fixed-bucket inner UTF-8 framing (`kf2pad:1:`) and
  atomic rollback on malformed/unpadded payloads.
- `tunnel/net-transport.mjs`: pre-AEAD `MAX_SKIP` DoS surface mitigation (bounded frames,
  immediate disconnect on first forged frame, per-peer sliding-window rate limiter).
- `handshake.mjs`: 3-message mutually authenticated ephemeral ML-KEM-1024 (+ optional
  X25519 `--hybrid`) online handshake (`online-hello`/`online-accept`/`online-confirm`),
  transcript hashing, HKDF root/confirm derivation, constant-time `confirmTag` check,
  fail-closed pinning/CRL enforcement, hybrid downgrade refusal, and opaque
  `deriveRelayRoom()` (`--room auto`).
- `tunnel/ws-frame.mjs`, `tunnel/relay-server.mjs`, `tunnel/relay-transport.mjs`:
  RFC 6455 frame parsing & pure-JS RFC 3174 SHA-1 Upgrade framing digest, stateless
  blind forwarding, 2-peer room cap, per-IP/rate/frame/pending bounds, Bearer auth
  constant-time check, and hard-fail handshake error handling.

### Exit criteria
- Written audit report with all Critical/High/Medium findings remediated and regression-tested.

---

## Gate 2: Real FIPS 140-3 OpenSSL Provider Validation

Stock official Node 24 binaries link OpenSSL 3.5 without an active FIPS provider
(`crypto.getFips() === 0`). KEYflower's code is FIPS-ready (automatically enforcing
CNSA-only mode under FIPS), and `scripts/fips-check.mjs` / `scripts/test-fips.mjs`
automate the host checks, but validation belongs to the underlying OpenSSL FIPS module.

### Required checks on a real FIPS 140-3 host
1. Run `npm run fips:check` and confirm:
   - Check 0 reports Node entered FIPS mode (`--force-fips` active).
   - Check 1 confirms `ML-KEM-1024` and `ML-DSA-87` round-trips succeed under the active
     FIPS provider, **and** manually verify the provider's CMVP certificate covers FIPS 203
     and FIPS 204 inside its validated boundary (release notes alone are insufficient).
   - Check 2 resolves the **FIPS 140-3 IG C.H / SP 800-38D external AES-GCM IV** question:
     `src/suite.mjs` `seal()` currently supplies caller-provided 96-bit nonces (CSPRNG
     for files/backups/checkpoints, HKDF-derived for ratchet frames). If the target FIPS
     provider rejects externally supplied GCM IVs, switch `seal()` to provider-generated
     IVs before deployment.
2. Run `npm run test:fips` and confirm the full gate passes (not SKIPPED) under `--force-fips`.
3. Record host details, OpenSSL FIPS provider version, CMVP certificate number, and test
   results in `../CRYPTO-INVENTORY.md`.

---

## Gate 3: Operational Review of At-Rest Key & Wrapping-Key Hygiene

KEYflower uses a **keyfile threat model**, not a hardware security module (HSM) or secure
enclave. Before deploying in production, operations teams must review and accept or
mitigate the following boundaries:

### On-disk artifacts inventory
| Artifact | Permissions | Contains | Escrow / Exposure Trade-off |
|---|---|---|---|
| `~/.keyflower/*.flower` | `0600` (atomic) | Flower rootKey, genome, ML-DSA-87 private key | Passphrase-wrapped (`PBKDF2-HMAC-SHA384` + `AES-256-GCM`); escrows live root until rotated via `kf grow` |
| `*.session` | `0600` (atomic) | Live ratchet state (KEM/X25519 keys, chains, skipped keys) | Written on cold start and clean shutdown; escrows live ratchet state |
| `*.session.ckpt` | `0600` (atomic) | Live ratchet state + unacked **ciphertext** buffer (`_meta`) | Encrypted under per-session random 32-byte `wrapKey` (itself PBKDF2-wrapped in header); zero plaintext on disk; removed on clean `close()` |
| `*.pollen.json` | `0600` | Shared-root pollen secret + ML-DSA-87 signature | **Secret material**: whoever holds both peers' pollen grains derives the shared root; handle out-of-band and delete after pollination |
| `*.invite.json` | `0644` | Public ML-DSA-87 signed prekey bundle | Public, but must be pinned with `--expect <fingerprint>` out-of-band |
| `*.id.json`, `*.kfsig`, `*.rotate.json` | `0644` | Public ML-DSA-87 identity card / detached sig / dual-signed rotation | Public, zero-secret; pin via `trusted.json` / `--expect` |
| `*.revoke.json` | `0600` (`--prepare`) / `0644` | Signed ML-DSA-87 revocation tombstone | Keep offline/private if pre-generated with `--prepare`; public once published |
| `trusted.json` / `revoked.json` | `0600` (atomic) | Pinned SPKI keys + scopes / self-authenticating CRL tombstones | Integrity-critical local trust & revocation anchors |
| `*.prekey` / `edges/*.link` | `0600` (atomic) | `kf2pre:` / `kf2edge:` passphrase-wrapped migration & garden links | Secret material; isolated per plot under L7 `--own-passphrase` |
| `garden.json` | `0600` / `0644` | Garden topology & public SHA-384 fingerprints (no secrets) | Integrity-critical workspace metadata |
| `policy.json` | read-only | Peer fingerprint -> MCP method/tool/resource allowlist | Integrity-critical: protect against unauthorized modification (e.g., `0444` owned by root/service admin) |

### RAM & lifecycle hygiene
- **In-memory secrets:** The unwrapped 32-byte checkpoint `wrapKey`, active ratchet keys,
  and volatile `unackedPlaintexts` (used only to re-encrypt unacknowledged messages across
  an authenticated `rekey`) live in Node process RAM while a tunnel runs. `actor.close()`
  zeroes key buffers (`wrapKey`, `rootKey`, `CKs`, `CKr`, `skipped`), but JavaScript strings
  (such as `unackedPlaintexts` or `passphrase`) are garbage-collected by V8 and cannot be
  deterministically scrubbed from heap memory.
- **Task/tenant epoch rotation (`kf grow`):** Between sensitive tasks or tenants, run
  `kf grow --tenant <id> --task <id> --retire-session <session>` to advance the flower
  with fresh CSPRNG entropy (permanently locking out prior `--epoch` root-sealed `.kf`
  artifacts while keeping L2 storage-key files readable) and scrub + unlink retired
  session/checkpoint files. Rotate and prune storage keys separately via
  `kf storage rotate` / `kf storage prune --force` when retiring durable files.
- **Physical erasure caveat:** `scrubAndUnlink()` performs best-effort zero-overwrite
  before unlinking, which does **not** guarantee physical block erasure on SSD wear-leveling
  controllers or copy-on-write/journaling filesystems (APFS, btrfs, ZFS). Use full-disk
  encryption and ephemeral RAM-backed storage (`tmpfs`) for high-sensitivity sessions.
- **Passphrase delivery:** Avoid passing `KEYFLOWER_PASSPHRASE` on command lines or
  world-readable unit files; use a secret manager or private root-only environment file.
- **Process & tool isolation:** `tunnel/mcp-policy.mjs` enforces deny-by-default JSON-RPC
  authorization keyed off verified ML-DSA-87 `identityFingerprint` (post-verification,
  pre-execution). It does **not** replace OS/container sandboxing for the spawned MCP server
  child process.
- **Metadata & blind relay exposure:** Without `--pad-bucket`, ciphertext length matches plaintext length.
  Even with `--pad-bucket <BYTES>`, plaintext length is only hidden up to bucket granularity,
  while ratchet headers (`pub`, `ct`, `pn`, `n`), reliable envelope counters (`seq`, `ack`,
  `epoch`), packet counts, and timing remain observable on the wire. On a WebSocket relay
  (`kf relay serve`), room IDs, peer IP addresses, and frame timing are visible to the relay
  operator; use `--room auto` to obscure peer fingerprints, terminate TLS (`wss://`), and
  gate private relays with `KEYFLOWER_RELAY_TOKEN` (`--auth-token`).

---

## Gate 4: Signed Release Publication

The project ML-DSA-87 release signing keypair (`keys/release.pub` committed,
fingerprint `680a 0f7f 69bb 4eed e915 0897 aa83 d085`; private seed stored offline outside
the repository) signed **`v0.1.0`**, **`v0.2.0`**, **`v0.3.1`**, and **`v0.4.0`**, published as GitHub
Releases with each `keyflower-<version>.tgz` and `keyflower-<version>.tgz.sig` attached
(and `keyflower@0.4.0` published live on npm). Repeat for every future tag:
1. Build release tarball (`npm pack`).
2. Sign with `npm run release:sign -- <tarball> --key <offline-release.key>`.
3. Verify independently with `npm run release:verify -- <tarball>` against
   `keys/release.pub`.
4. Publish tarball + `.sig` together with the tagged release.
