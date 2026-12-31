# KEYflower crypto inventory

Every cryptographic primitive KEYflower uses, where it is isolated, every HKDF
and signature domain-separation prefix, every on-disk and wire artifact, and
current FIPS / CNSA 2.0 readiness.

- **Scope:** Full codebase through **CNSA 2.0 (M0–M6)**, **Tunnel/MCP (M0–M5)**,
  **Living/Garden (L1–L7)**, **Peer Identity & Pinning (ID0–ID5)**, and
  **Online ML-KEM Handshake & Zero-Trust Relay (`v0.3.x`)**.
- **Runtime verified:** Node `24.23.0`, OpenSSL `3.5.9`.
- **Single-file agility invariant:** Every algorithm name and every `node:crypto`
  primitive call lives exclusively in `src/suite.mjs` (plus runtime key-type
  probing in `src/runtime.mjs`). `test/run.mjs §0` enforces this across all 33
  checked library, CLI, tunnel, benchmark, and script modules.
- **Companion references:** `CRYPTO.md` (threat model & KAT vectors),
  `WIRE-FORMAT.md` (unified binary/envelope/JSON wire layouts),
  `RATCHET-DESIGN.md` (KEM double ratchet design & caveats), `ID-DESIGN.md`
  (ID0–ID5 peer identity spec), and `tunnel/PRODUCTION-GATES.md` (external gates).

---

## 1. Suite v2 Primitives (Current Default, CNSA 2.0 Aligned)

All new flowers, files, sessions, gardens, tunnels, and identity artifacts use
suite **v2**. Requirements column references the
[NSA CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF).

| Primitive | Parameters | Used For | Isolated In | CNSA 2.0 Status |
|---|---|---|---|---|
| **AES-256-GCM** | 256-bit key, 96-bit nonce (enforced by `assertNonce`), 128-bit tag | Message/file AEAD (`KFLW`), pressed flowers (`kf2:`), sessions (`kf2sess:`), migration prekeys (`kf2pre:`), garden links (`kf2edge:`), fast checkpoints (`kf2ckpt:`), ratchet frames, L2 storage sealing, L4 hardware KEK wrapping | `src/suite.mjs` (`seal`, `open`) | Compliant algorithm (module FIPS 140-3 validation pending Gate 2) |
| **SHA-384** | 384-bit digest (FIPS 180-4) | Genome digests, pollen digests, public key fingerprints (first 16 bytes = 128 bits grouped hex), release tarball digests, ID3 detached artifact digests (`createHasher` / `digest`), online handshake transcript/confirm/relay-room digests (`handshake.mjs`) | `src/suite.mjs` (`digest`, `createHasher`, `fingerprint`) | Compliant algorithm |
| **HKDF-SHA384** | RFC 5869 over SHA-384 | Root ratcheting (`grow`), per-message keys, pollination shared root, online handshake root & confirm keys (`handshake.mjs`), ratchet root/chain/AEAD/export keys, L1 living epoch views/keys, L2 per-file & shared storage keys, M3 rekey epoch roots, L7 garden tunnel roots | `src/suite.mjs` (`hkdf`) | Compliant (uses SHA-384) |
| **HMAC-SHA384** | RFC 2104 over SHA-384, output truncated to 32 bits for the check value | Hidden bouquets (preview, S2): SIV-style check value and round function of the 8-round 32-bit Feistel permutation that hides the second check-value copy (`stego.mjs`; browser twin `site/lib/stego/webcrypto.mjs` via WebCrypto) | `src/suite.mjs` (`hmac`) | Compliant (uses SHA-384); the 32-bit truncation is an integrity check against chance, not a forgery bound for an online attacker |
| **PBKDF2-HMAC-SHA384** | 600,000 default iterations (`>= 100,000` enforced, bounded `<= 10M` / `<= 20M` on parse), 32-byte salt, 32-byte key (NIST SP 800-132) | Passphrase wrapping for `kf2:` flower backups, `kf2sess:`, `kf2pre:`, `kf2edge:`, and `kf2ckpt:` wrapping-key headers | `src/suite.mjs` (`stretch`) | NIST-approved KDF with SHA-384 |
| **ML-KEM-1024** | FIPS 203 (Category 5), SPKI/PKCS#8 DER wire | Online PQ-AKE (`handshake.mjs`), double ratchet root steps (`ratchet.mjs`), prekey bundles, L3 `migration.mjs`, L6/L7 garden links, M1–M5 tunnels | `src/suite.mjs` (`kemKeypair`, `kemEncapsulate`, `kemDecapsulate`) | Compliant (FIPS 203 Category 5) |
| **ML-DSA-87** | FIPS 204 (Category 5), SPKI/PKCS#8 DER wire | Pollen signatures, ratchet prekey bundles, M3 rekey envelopes, L3 migrants, release tarball signatures, ID1 cards, ID3 detached signatures, ID4 proofs of possession, ID5 revocations & dual-signed rotations, online handshake phases (`handshake.mjs`) | `src/suite.mjs` (`sigKeypair`, `identityKeypair`, `signWire`, `verifyWire`) | Compliant (FIPS 204 Category 5) |
| **CSPRNG** | `crypto.randomBytes` (OpenSSL DRBG) | Plant entropy, `grow` taps, AEAD nonces, salts, storage key IDs/keys, checkpoint `wrapKey`, ID4 32-byte challenge nonces, online handshake 32-byte nonces (`handshake.mjs`), rekey salts/challenges, L4 KEKs | `src/suite.mjs` (`randomBytes`) | Compliant when backed by a FIPS-validated module (Gate 2) |

### Opt-In / Auxiliary Primitives (Non-Default or Hardware-Local)

| Primitive | Parameters | Used For | Isolated In | CNSA 2.0 Notes |
|---|---|---|---|---|
| **X25519** *(opt-in `--hybrid` only)* | RFC 7748, SPKI/PKCS#8 DER wire | Optional classical defense-in-depth leg in online handshake (`handshake.mjs`) and ratchet root steps (`ikm = ml_kem_1024_ss \|\| x25519_ss`, negotiated inside ML-DSA-87-signed envelopes) | `src/suite.mjs` (`HYBRID_DH`, `dhKeypair`, `dhDerive`) | **Not a CNSA 2.0 algorithm.** Off by default; pure ML-KEM-1024 is the default. Adding X25519 via concatenation never weakens PQ security. |
| **TPM 2.0 Parent Profiles** *(L4 `kf bind` only)* | Ordered preference: `sha384` + `ecc384:aes256cfb`, `rsa2048:aes256cfb`, `ecc256:aes256cfb`; fallback `sha256` (`ecc256` / `rsa2048`) when not in CNSA-only mode | Local TPM 2.0 storage primary parent for sealing a random 256-bit KEK (`TPM2_Create`/`TPM2_Load`/`TPM2_Unseal` via `tpm2-tools`) | `src/suite.mjs` (`TPM_PARENT_PROFILES`), orchestrated in `src/hwkey.mjs` | Child private blobs are symmetrically wrapped by the TPM parent's internal `seedValue` (AES-256-CFB + HMAC), not asymmetric encryption. CNSA-only mode restricts parent hashes to `sha384`. |
| **Keccak-256** *(EVM interop only)* | Original Keccak padding (Ethereum), not FIPS 202 SHA3-256; OpenSSL 3.2+ `keccak-256` | EIP-712 type hashes (`AgentIntent`, `GuardianApproval`), domain separator and digests, and the on-chain `pqAttestation` / `pqApprovalAttestation` = `keccak256(canonical(signed ML-DSA-87 doc))` for the ERC-3643 agent gateway (`agent/erc3643.mjs`); Agent Wallet EIP-712 `SpendIntent`, `SpendUserOperation` (session-key UserOp auth) and `SpendApproval` (owner ERC-1271 approval) digests and `pqAttestation` for `KeyflowerSpendModule` (`agent/wallet.mjs`) | `src/suite.mjs` (`EVM_HASH`, `keccak256`) | **Not a CNSA 2.0 algorithm and not a KEYflower security primitive.** Nothing KEYflower encrypts, derives or signs for its own protocols depends on it; the PQ leg of an agent intent or guardian approval is the ML-DSA-87 signature. Unavailable under a FIPS-only OpenSSL provider, where `kf erc3643` fails closed with a clear error. |
| **HMAC-SHA256** *(Stripe webhook interop only, unreleased: Card Rail C3)* | RFC 2104 over SHA-256, keyed with the Stripe endpoint secret as is (`whsec_…`); `v1` = hex MAC of `${t}.${rawBody}`, 300 s timestamp tolerance, constant-time compare (`bytesEqual`) | Checking that an `issuing_authorization.request` / `.created` / `.updated` delivery really came from Stripe, in the card rail's real-time authorization webhook (`agent/card-auth.mjs`) | `src/suite.mjs` (`STRIPE_WEBHOOK_MAC`, `stripeWebhookMac`, `bytesEqual`) | **Not a CNSA 2.0 choice and not a KEYflower security primitive:** Stripe fixes the scheme. It only authenticates Stripe to the webhook; nothing KEYflower encrypts, derives or signs depends on it, and the card intent itself is an ML-DSA-87 document checked at issue time. FIPS-approved, so it also runs under a FIPS-only provider. |
| **CRC-32 (IEEE 802.3)** *(non-cryptographic)* | 32-bit polynomial `0xedb88320` | Browser pollination LT fountain codec reassembly/stop guard (`site/lib/fountain.mjs`) | `site/lib/fountain.mjs` | Not used for security. End-to-end authenticity of pollen grains is enforced by ML-DSA-87 signatures + out-of-band SHA-384 fingerprint confirmation. |
| **RFC 3174 SHA-1 (pure JS)** *(non-cryptographic transport framing)* | Pure-JS SHA-1 mandated by RFC 6455 §1.3 | Computing `Sec-WebSocket-Accept` during WebSocket Upgrade framing (`computeWsAccept`) | `tunnel/ws-frame.mjs` | **Not used for confidentiality, integrity, or authentication.** Implemented in pure JS so `tunnel/ws-frame.mjs` never imports `node:crypto` and stays operational under OpenSSL FIPS providers that block SHA-1. All end-to-end security comes from ML-DSA-87 + ML-KEM-1024 + AES-256-GCM. |

---

## 2. Legacy Suite v1 Primitives (Read / Migrate Only)

Suite **v1** is retained solely to open legacy flowers/files and run `kf migrate`
/ `kf reseal`, and to preserve the pinned `CRYPTO.md §6` KAT vectors. In FIPS
mode or with `KEYFLOWER_REQUIRE_CNSA2=1`, suite **v1** is **refused everywhere**.

| Primitive (v1) | Parameters | Legacy Role | CNSA 2.0 Gap | Remediation |
|---|---|---|---|---|
| **AES-256-GCM** | 256-bit key, 96-bit nonce, 128-bit tag | Message, file (`KFLW\x01`), backup, ratchet AEAD | None (algorithm OK) | Carried into v2 with authenticated headers |
| **HKDF-SHA256 / SHA-256** | 256-bit digest | Root/message KDFs, genome/pollen digests | SHA-384/512 required | Replaced by SHA-384 / HKDF-SHA384 in v2 |
| **scrypt** | `N=2^15`, `r=8`, `p=1`, 16-byte salt, 32-byte key | Passphrase wrapping for v1 backups | Not a NIST-approved KDF | Replaced by PBKDF2-HMAC-SHA384 in v2 |
| **ML-KEM-768** | FIPS 203 Category 3 | Legacy ratchet root step | ML-KEM-1024 required | Replaced by ML-KEM-1024 in v2 |
| **Signatures** | None | Legacy pollen & prekeys unsigned | ML-DSA-87 required | Added ML-DSA-87 in v2 |

---

## 3. Complete Domain-Separation Registry

### 3.1 Signature Domains (ML-DSA-87, Suite v2, 23 Disjoint Contexts + 2 unreleased)

The two rows marked **Unreleased** (Card Rail C1) are on no released version yet and are not counted in the 23.

Every ML-DSA-87 signature signs `UTF-8("<prefix>\n" + <payload>)` (or `<prefix>\n || <fixed binary fields>` for Avalanche L1 on-chain precompile auth). No prefix can
collide with another.

| Prefix | Payload | Module | Feature |
|---|---|---|---|
| `keyflower/v2/pollen\n` | `canonical(body)` | `keyflower.mjs` | Signed pollen grain |
| `keyflower/v2/migrant\n` | `canonical(body)` | `migration.mjs` | L3 periodic migration envelope |
| `keyflower/v2/release\n` | `<sha384-hex>` | `scripts/release.mjs` | Signed release tarball (`.sig`) |
| `keyflower/ratchet/v2/prekey\n` | `canonical(body)` | `ratchet.mjs` | Signed ML-KEM (+ optional X25519) prekey bundle |
| `keyflower/ratchet/v2/rekey\n` | `canonical(body)` | `tunnel/reliable-frame.mjs` | M3 3-way `rekey` (`request`/`offer`/`confirm`) |
| `keyflower/v2/id-card\n` | `canonical(body)` | `identity.mjs` | ID1 public identity card (`*.id.json`) |
| `keyflower/v2/id-sign\n` | `canonical(body)` | `identity.mjs` | ID3 detached artifact signature (`*.kfsig`) |
| `keyflower/v2/id-proof\n` | `canonical(body)` | `identity.mjs` | ID4 challenge-response proof (`*.proof.json`) |
| `keyflower/v2/id-revoke\n` | `canonical(body)` | `identity.mjs` | ID5 revocation certificate (`*.revoke.json`) |
| `keyflower/v2/id-rotate-old\n` | `canonical(body)` | `identity.mjs` | ID5 outgoing key signature (`*.rotate.json`) |
| `keyflower/v2/id-rotate-new\n` | `canonical(body)` | `identity.mjs` | ID5 incoming key signature (`*.rotate.json`) |
| `keyflower/v2/online-hello\n` | `canonical(body)` | `handshake.mjs` | Online PQ-AKE Phase 1 initiator hello (`kf pair`) |
| `keyflower/v2/online-accept\n` | `canonical(body)` | `handshake.mjs` | Online PQ-AKE Phase 2 responder accept (`kf pair`) |
| `keyflower/v2/online-confirm\n` | `canonical(body)` | `handshake.mjs` | Online PQ-AKE Phase 3 initiator confirm (`kf pair`) |
| `keyflower/v2/erc3643-intent\n` | `canonical(body)` | `agent/erc3643.mjs` | ERC-3643 agent intent document (`kf erc3643`, `ERC3643-AGENT.md`) |
| `keyflower/v2/erc3643-approval\n` | `canonical(body)` | `agent/erc3643.mjs` | ERC-3643 guardian PQ approval / veto document (`kf erc3643 approve`, `ERC3643-AGENT.md`) |
| `keyflower/v2/erc3643-l1-intent\n` | `intentId (32B) \|\| operator (20B) \|\| pqFp (16B)` | `agent/erc3643.mjs` | Avalanche L1 on-chain ML-DSA-87 operator intent auth (`submitPq`/`submitWithPq`, `contracts/AVALANCHE-L1-MLDSA87.md`) |
| `keyflower/v2/erc3643-l1-approval\n` | `approvalDigest (32B) \|\| guardian (20B) \|\| pqFp (16B)` | `agent/erc3643.mjs` | Avalanche L1 on-chain ML-DSA-87 guardian approval/veto auth (`approveByPqSig`/`approveBySigWithPq`, `contracts/AVALANCHE-L1-MLDSA87.md`) |
| `keyflower/v2/agent-spend\n` | `canonical(body)` | `agent/wallet.mjs` | Agent Wallet spend intent document (`PAY`/`TRANSFER`/`CALL`, kind `keyflower/agent-spend/v1`, committed on-chain as `pqAttestation` in the EIP-712 `SpendIntent`, `AGENT-WALLET-PLAN.md`) |
| `keyflower/v2/agent-spend-approval\n` | `canonical(body)` | `agent/wallet.mjs` | Agent Wallet owner decision (`APPROVE`/`DENY` on one over-limit proposal by intent id, kind `keyflower/agent-spend-approval/v1`; cited on-chain as `pqApprovalAttestation` in the EIP-712 `SpendDecision` and the `ProposalDecided` event; `kf wallet approve|deny|review`, `AGENT-WALLET-PLAN.md` M4). Its own domain on purpose, not the ERC-3643 guardian-approval one. Since F4 it can also be cited through the scoped decision co-signer's EIP-712 `SpendCoSignerDecision(address account,bytes32 intentId,bool approve,bytes32 pqApprovalAttestation,uint64 coSignerSerial)` (secp256k1 ECDSA, EVM interop only) |
| `keyflower/v2/stego-pack\n` | `canonical(body)` | `pack-signature.mjs` | Hidden bouquets rule pack (D8), kind `keyflower/stego-pack-signature/v1`; `body` = version, kind, suite, pack id and the SHA-384 digest of the canonical pack description; signed with the release key |
| `keyflower/ratchet/v2/first-message\n` | `canonical(body)` | `ratchet.mjs` | The initiator's proof of identity on the first messages of a chat, tunnel or rekey; `body` = version, the responder's identity and prekey, the initiator's first ratchet key, KEM ciphertext and optional X25519 key |
| `keyflower/v2/relay-claim\n` | `canonical(body)` | `tunnel/relay-claim.mjs` | A peer's proof to a relay that a full `--room auto` room is its own; `body` = version, relay host, room, the relay's nonce, topic, the other peer's fingerprint and the own identity |
| `keyflower/v2/agent-card-spend\n` | `canonical(body)` | `agent/card.mjs` | **Unreleased (Card Rail C1).** An agent's request for a single-use Stripe Issuing test-mode card, kind `keyflower/agent-card-spend/v1` (owner, agent, amount in cents, USD, merchant name / Stripe category / optional network id, task id, nonce, deadline, uses = 1); the doc's `agent` must be its signer. Its id is the SHA-384 suite digest of the canonical signed doc (no keccak, so it runs under a FIPS-only provider); it becomes the card's `kf_intent_id` metadata and the Stripe Idempotency-Key (`CARD-RAIL-PLAN.md`) |
| `keyflower/v2/agent-card-approval\n` | `canonical(body)` | `agent/card.mjs` | **Unreleased (Card Rail C1).** The owner's `APPROVE`/`DENY` on one over-limit card request by intent id, kind `keyflower/agent-card-approval/v1`; the doc's `owner` must be its signer. Its own domain on purpose, not the wallet's `agent-spend-approval`, so a card decision can never authorize an on-chain spend or the reverse |

### 3.2 HKDF Info & Salt Domains

`hkdf(s, ikm, salt, info, len, domain)` passes `Buffer.from("${domain}/${info}")`
as the HKDF `info` parameter (`s.domain` = `keyflower/v2` or `keyflower/v1`;
`s.ratchetDomain` = `keyflower/ratchet/v2` or `keyflower/ratchet/v1`).

| HKDF `info` String | Salt | Output Len | Module | Purpose |
|---|---|---|---|---|
| `<domain>/root` | `genomeDigest` | 32 B | `keyflower.mjs` | Initial flower root from `plant()` entropy |
| `<domain>/ratchet/<gen>` | `genomeDigest` | 32 B | `keyflower.mjs` | Symmetric root advance in `grow()` |
| `<domain>/msgkey` | 12 B nonce | 32 B | `keyflower.mjs` | Per-message / `--epoch` file AEAD key |
| `<domain>/shared-root` | `<domain>/pair` | 32 B | `keyflower.mjs` | Pollination shared root from sorted pollen digests |
| `<domain>/living/epoch/view` | `u64be(epoch)` | 16 B | `keyflower.mjs`, `living.mjs` | Public visual tag for current epoch (L1/L5) |
| `<domain>/living/epoch/<purpose>` | `u64be(epoch)` | caller `len` | `living.mjs` | Ephemeral epoch-scoped derived key (L1) |
| `<domain>/storage/pair/id` | empty | 8 B | `storage.mjs` | Deterministic shared storage key ID post-pollination (L2) |
| `<domain>/storage/pair/key` | empty | 32 B | `storage.mjs` | Deterministic shared storage key post-pollination (L2) |
| `<domain>/storage/file/<keyId>` | 32 B `fileSalt` | 32 B | `storage.mjs` | Unique per-file AEAD key (L2) |
| `<domain>/edge:<edgeId>` | `keyflower/garden-tunnel/v1` | 32 B | `garden.mjs` | Garden-backed `kf tunnel`/`kf mcp` root key (L7) |
| `<ratchetDomain>/root` | `rootKey` | 64 B | `ratchet.mjs` | Next `(rootKey \|\| chainKey)` from ML-KEM (or `ML-KEM \|\| X25519`) secret |
| `<ratchetDomain>/msg` | empty | 32 B | `ratchet.mjs` | Per-message chain key output |
| `<ratchetDomain>/chain` | empty | 32 B | `ratchet.mjs` | Next symmetric chain key |
| `<ratchetDomain>/aead` | empty | 44 B | `ratchet.mjs` | Per-message `(32 B AES key \|\| 12 B GCM nonce)` |
| `<ratchetDomain>/export/<label>` | empty | caller `len` | `ratchet.mjs` | Session key exporter (e.g. `"living"` in L3 migration) |
| `<ratchetDomain>/rekey/epoch/<epoch>` | 32 B random `salt` | 32 B | `tunnel/reliable-frame.mjs` | Fresh epoch root during M3 authenticated rekey with a peer or session older than 0.4.0 (from the flower's root) |
| `<ratchetDomain>/repair` | empty | 32 B | `ratchet.mjs` | A session's repair secret, from its shared root |
| `<ratchetDomain>/repair/epoch/<epoch>` | 32 B random `salt` | 32 B | `ratchet.mjs` | Fresh epoch root during an authenticated rekey, from the repair secret |
| `<domain>/online-handshake/root` | `transcriptHash` (48 B) | 32 B | `handshake.mjs` | Initial ratchet `sharedRoot` from `ss1 \|\| ss2 [\|\| dhSS]` (`kf pair`) |
| `<domain>/online-handshake/confirm` | `transcriptHash` (48 B) | 32 B | `handshake.mjs` | Key-confirmation input key for constant-time `confirmTag` (`kf pair`) |
| `<domain>/stego/v1/enc` | `u32be(epoch)` | 32 B | `stego.mjs`, `site/lib/stego/envelope.mjs` | Hidden bouquets (preview, S2): cell keystream key, from the pair storage key or a living epoch key |
| `<domain>/stego/v1/mac` | `u32be(epoch)` | 32 B | `stego.mjs`, `site/lib/stego/envelope.mjs` | Hidden bouquets: HMAC key for the 32-bit SIV check value (input prefix `0x01`) and the check-value Feistel permutation (input prefix `0x02`) |
| `<domain>/stego/v1/wheel` | `u32be(epoch)` | 32 B | `stego.mjs`, `site/lib/stego/envelope.mjs` | Hidden bouquets: rule-roulette wheel key |
| `<domain>/stego/v1/cells/<set>/<i>` | 4 B check value | region bits / 8 | `site/lib/stego/envelope.mjs` | Hidden bouquets: keystream masking bouquet `i`'s data and parity cells |
| `<domain>/stego/v1/wheel/header/<set>/<count>/<i>` | empty | 1024 B | `site/lib/stego/envelope.mjs` | Hidden bouquets: header wheel of bouquet `i` (known before reading, from the key and epoch) |
| `<domain>/stego/v1/wheel/body/<set>/<count>/<i>` | 4 B check value | 1024 B | `site/lib/stego/envelope.mjs` | Hidden bouquets: body wheel of bouquet `i` (per message, from the check value) |
| `<domain>/picture/pair/key` | empty | 32 B | `picture-keys.mjs` | Hidden bouquets: picture key both ends of `kf pair` derive from the handshake's shared root |
| `<domain>/stego/portal/v1/check` | empty | 16 B | `site/lib/stego/sharedkey.mjs` | Hidden bouquets: a picture key's public check code |
| `<domain>/stego/portal/v1/view` | empty | 16 B | `site/lib/stego/sharedkey.mjs` | Hidden bouquets: a picture key's public view tag |
| `<domain>/stego/portal/v1/flower` | empty | 4096 B | `site/setup/hidden-bouquet-worker.mjs` | Hidden bouquets: drawing stream of the key's flower, from the view tag |
| `<domain>/stego/seed/v1/check` | empty | 4 B | `site/flowers/lib/seedpacket.mjs` | Hidden bouquets: a seed packet's check value |

*(SHA-384 digest domain prefixes in `handshake.mjs`: `<domain>/online-handshake/transcript\n` for handshake transcript hashing, and `<domain>/relay-room\n` for deterministic opaque `--room auto` derivation via `deriveRelayRoom()`.)*

### 3.3 Dedicated AAD Prefixes

| AAD Format | Module | Bound Data |
|---|---|---|
| `keyflower/v<v>/hw\n` + `canonical({v,label,seed,generation,pub,provider,handle})` | `keyflower.mjs` | L4 hardware-wrapped inner secrets (`rootKey`, `identity.priv`, `storage`) |
| `u16be(hlen) \|\| headerJSON` | `keyflower.mjs`, `session.mjs`, `src/tunnel-session.mjs` | Suite ID, KDF parameters, and checkpoint `wrapKey` metadata |
| `"KFLW" \|\| version(1) \|\| u32be(hlen) \|\| headerJSON` | `cli.mjs` | Sealed v2 `.kf` file header (`suite`, optional `keyId`, `label`, `generation`) |
| `canonical(header)` | `ratchet.mjs` | Ratchet frame header (`v`, `pub`, `ct`, `pn`, `n`, optional `dh`) |

---

## 4. Data-at-Rest & Wire Artifact Inventory

See `WIRE-FORMAT.md` for full byte-level layouts and size ceilings.

| Artifact | Marker / Kind | Primitives Used | Permissions | Sensitivity |
|---|---|---|---|---|
| Flower file (`*.flower`, v2) | `kf2:` | PBKDF2-HMAC-SHA384 + AES-256-GCM (+ optional L4 TPM KEK inner AEAD) | `0600` (atomic) | **Secret** (live root, ML-DSA-87 priv, L2 storage keyring) |
| Flower file (`*.flower`, v1 legacy) | raw base64 | scrypt + AES-256-GCM | `0600` (atomic) | **Secret** (`kf migrate` upgrades to v2) |
| Sealed file (`*.kf`, v2 L2 default) | `KFLW\x02` + `keyId` | HKDF-SHA384 (`fileSalt`) + AES-256-GCM (AAD = prefix) | `0644` / caller | Ciphertext (survives `kf grow`) |
| Sealed file (`*.kf`, v2 `--epoch` / v1) | `KFLW\x02` (no `keyId`) / `KFLW\x01` | HKDF root `msgkey` + AES-256-GCM | `0644` / caller | Ciphertext (locked out by `kf grow`) |
| Pollen grain (`*.pollen.json`) | `{ v:2, genome, identity, [prekey], sig }` | SHA-384 + ML-DSA-87 | `0600` | **Secret** (derives shared root; delete after pollination) |
| Signed prekey invite (`*.invite.json`) | `{ v:2, prekey, identity, [hybrid, dhPrekey], sig }` | ML-KEM-1024 (+ optional X25519) + ML-DSA-87 | `0644` | Public (must pin with `--expect`) |
| Chat / tunnel session (`*.session`) | `kf2sess:` | PBKDF2-HMAC-SHA384 + AES-256-GCM | `0600` (atomic) | **Secret** (live ratchet keys & skipped-key cache) |
| Tunnel checkpoint (`*.session.ckpt`) | `kf2ckpt:` | PBKDF2-wrapped 32 B `wrapKey` + per-save AES-256-GCM | `0600` (atomic) | **Secret** (live ratchet + unacked **ciphertext** only) |
| Migration prekey (`*.prekey`) | `kf2pre:` | PBKDF2-HMAC-SHA384 + AES-256-GCM | `0600` (atomic) | **Secret** (responder ML-KEM private key) |
| Garden link (`edges/*.link`) | `kf2edge:` | PBKDF2-HMAC-SHA384 + AES-256-GCM | `0600` (atomic) | **Secret** (pairwise `sharedRoot` + prekeys + pinned bundles) |
| Garden manifest (`garden.json`) | JSON topology & plot metadata | SHA-384 fingerprints only (no private keys) | `0600` / `0644` | Metadata (integrity-sensitive) |
| MCP policy (`policy.json`) | JSON peer allowlist | Keyed by verified ML-DSA-87 fingerprint | `0444` / `0600` | Integrity-critical (no secrets) |
| Public identity card (`*.id.json`) | `keyflower/id/v1` | ML-DSA-87 (`id-card`) | `0644` | **Public, zero-secret** |
| Detached signature (`*.kfsig`) | `keyflower/sig/v1` | SHA-384 + ML-DSA-87 (`id-sign`) | `0644` | **Public** |
| Auth challenge / proof | `keyflower/id-challenge/v1`, `keyflower/id-proof/v1` | CSPRNG 32 B nonce + ML-DSA-87 (`id-proof`) | `0644` / transient | **Public / transient** |
| Revocation cert (`*.revoke.json`) | `keyflower/id-revoke/v1` | ML-DSA-87 (`id-revoke`) | `0600` (`--prepare`) / `0644` (published) | Sensitive while held offline; public once published |
| Rotation cert (`*.rotate.json`) | `keyflower/id-rotate/v1` | Dual ML-DSA-87 (`id-rotate-old` + `id-rotate-new`) | `0644` | **Public** |
| Local trust store (`trusted.json`) | `keyflower/trusted-peers/v1` | Pinned SPKI keys & SHA-384 fingerprints | `0600` (atomic) | Integrity-critical local trust anchor |
| Local CRL (`revoked.json`) | `keyflower/revoked-peers/v1` | Self-authenticating ML-DSA-87 tombstones (re-verified on load) | `0600` (atomic) | Integrity-critical local revocation state |
| Online handshake wire (`kf pair`) | `keyflower/online-handshake/v1` | Ephemeral ML-KEM-1024 (+ optional X25519) + ML-DSA-87 + HKDF-SHA384 | transient wire | Authenticated ephemeral AKE (zero static secrets transmitted) |
| Blind WS relay framing (`kf relay serve`) | `keyflower-relay/v1` (RFC 6455) | Pure-JS RFC 3174 SHA-1 Upgrade digest + optional Bearer token | transient wire | Blind ciphertext forwarder (zero keys, zero disk writes) |
| Release signature (`*.tgz.sig`) | `{ suite:2, digest, sig }` | SHA-384 + ML-DSA-87 (`release`) | `0644` | **Public** (`keys/release.pub`) |

---

## 5. Runtime Requirements & FIPS Mode (M6 / Gate 2)

Node `>= 24` (OpenSSL 3.5+) is required for native ML-KEM-1024 and ML-DSA-87,
enforced by `package.json` `"engines"` and `src/runtime.mjs` / `src/guard.mjs`.

The M6 readiness checklist is executable via `npm run fips:check`
(`scripts/fips-check.mjs`) and `npm run test:fips` (`scripts/test-fips.mjs`),
and guarded against regressions by `test/run.mjs §11`.

- **Default Node 24 binaries cannot enter FIPS mode:** official builds
  statically link OpenSSL 3.5.9 without a FIPS provider (`crypto.getFips() === 0`).
  `npm run test:fips` detects this and exits 0 with a clear `SKIPPED` line; on a
  FIPS-capable Node host it runs the entire test gate under `--force-fips`.
- **Automatic CNSA-only policy:** under FIPS mode (or when
  `KEYFLOWER_REQUIRE_CNSA2=1` is set), `src/suite.mjs` refuses suite v1
  everywhere and restricts TPM parent profile selection to `sha384`. CI runs both
  default and `KEYFLOWER_REQUIRE_CNSA2=1` gates on every push and PR.
- **Open checks requiring a real FIPS 140-3 host (Gate 2):**
  1. Confirm `npm run fips:check` Check 0 reports `--force-fips` active.
  2. Confirm Check 1 passes ML-KEM-1024 and ML-DSA-87 round-trips **and**
     manually verify the OpenSSL FIPS provider's CMVP certificate includes
     FIPS 203 and FIPS 204 inside its validated boundary.
  3. Confirm Check 2 resolves the FIPS 140-3 IG C.H / SP 800-38D external
     AES-GCM IV question (switch `src/suite.mjs` `seal()` to provider-generated
     IVs if the target FIPS provider rejects caller-supplied 96-bit nonces).
  4. Run `npm run test:fips` and record the host, OpenSSL FIPS provider version,
     and CMVP certificate number here.

**Latest host check (2026-12-06, Node `24.23.0`, OpenSSL `3.5.9`, non-FIPS build):**
- Check 0: process not in FIPS mode; no OpenSSL FIPS provider linked.
- Check 1: `ml-kem-1024` and `ml-dsa-87` round-trips PASS (default provider).
- Check 2: `aes-256-gcm` external-IV round-trip PASS (default provider; must be
  re-verified on a FIPS host).
- Verdict: primitives usable; FIPS boundary validation still pending a real FIPS
  140-3 host. Validation belongs to the crypto module vendor (OpenSSL), not to
  KEYflower.
