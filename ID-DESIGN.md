# 🌼 KEYflower: Quantum-Resistant Peer Identity & Pinning Design Spec (ID0–ID5)

_Status: **ID0–ID5 Complete on `main` (2026-12-06)**: design and domain-separation contract locked by ID0 and implemented across `identity.mjs`, `cli.mjs`, `garden.mjs`, and `test/id-pinning.mjs` (`ID1` `66838a7`, `ID2` `b69d6df`, `ID3` `9aaa8ff`, `ID4` `ad54f4e`, `ID5` `a91ca8a`)._

---

## 1. Purpose & Honest Scope

Suite v2 KEYflower keyfiles carry an **ML-DSA-87** (FIPS 204) identity
keypair and a 16-byte SHA-384 fingerprint (`kf info`, `kf pollen`, `--expect`).
Prior to ID1–ID5, that identity was coupled tightly to secret exchange:

- **`pollen` is NOT a public ID card:** a pollen grain (`0600`) carries secret
  material used to derive a shared root key during pollination, so it cannot be
  published, committed to git, or shared with untrusted verifiers.
- **Pinning was manual:** callers previously had to pass raw 32-hex `--expect`
  fingerprints on every command rather than referencing a local pinned trust
  store.
- **No general detached signing, live proof-of-possession, or offline
  revocation:** `scripts/release.mjs` signed only release tarballs, there was no
  nonce-bound liveness challenge, and outside L7 gardens there was no signed
  revocation tombstone or rotation chain.

Milestones **ID1–ID5** (now shipped on `main`) turn that ML-DSA-87 keypair into
a standalone, zero-dependency **post-quantum peer identity layer** for CLI
workflows, scripts, agents, and local services, while preserving KEYflower's
single-file crypto-agility (`src/suite.mjs`), CNSA-only mode
(`KEYFLOWER_REQUIRE_CNSA2=1`), and optional L4 TPM 2.0 device binding
(`kf bind`).

### Explicit Non-Goals (Honest Boundaries)
- **Not a web login or SSO system:** no OIDC, SAML, OAuth2, session cookies, or
  centralized token issuer.
- **Not WebAuthn / FIDO2:** no browser passkey protocol and no browser-side PQ
  signing (Node 24+ runs all ML-DSA-87 cryptography).
- **Not a global CA or PKI:** trust is strictly local-first and out-of-band
  pinned (`trusted.json` / `--expect` / garden topology), with signed
  revocation certificates distributed over whatever channel peers use.
- **Same keyfile / host-RAM threat model:** an unbound flower file + passphrase
  can be copied; L4 TPM 2.0 `kf bind` binds `identity.priv` to the local chip,
  but active malware on a running host with access to process RAM remains out of
  scope (`CRYPTO.md` §3.4, §11).

---

## 2. Crypto-Agility & Suite Invariants

1. **Algorithm isolation (`test/run.mjs` §0):** All new identity code lives in a
   pure module `identity.mjs` (plus CLI wiring in `cli.mjs`). `identity.mjs`
   **must not** import `node:crypto` or contain algorithm string literals; it
   delegates exclusively to `src/suite.mjs` (`suite`, `CURRENT`, `digest`,
   `randomBytes`, `canonical`, `signWire`, `verifyWire`, `fingerprint`).
2. **Suite v2+ only:** `ID1–ID5` require `s.sig !== null` (suite v2:
   **ML-DSA-87** + **SHA-384**). Legacy suite v1 flowers have no identity key
   and are refused with a clear `kf migrate` error in both default and
   `KEYFLOWER_REQUIRE_CNSA2=1` modes.
3. **Key-type enforcement:** Every verification passes through `verifyWire(s,
   pubWire, message, sigB64)`, which calls `pubFromWire` and checks
   `keyAlgorithm(pub) === s.sig` (`ml-dsa-87`), rejecting algorithm downgrade or
   substituted KEM/X25519 keys.
4. **Canonical fingerprint derivation:** The 16-byte grouped hex fingerprint
   (`xxxx xxxx xxxx xxxx xxxx xxxx xxxx xxxx`) is **always** recomputed from
   `identity` (SPKI DER base64) via `fingerprint(s, identity)`. Signed bodies
   carry `identity` directly and omit any redundant `fingerprint` field so
   signed bytes and displayed fingerprints can never diverge.
5. **Injective canonical JSON:** All signed payloads use `canonical(body)` from
   `src/suite.mjs` (sorted keys, rejects `undefined`, non-finite numbers,
   `bigint`, and non-plain objects). Untrusted JSON inputs must be size-bounded
   **before** `JSON.parse` and checked for prototype-pollution keys
   (`__proto__`, `constructor`, `prototype`).

---

## 3. Complete Repository Signature Domain-Separation Registry

Every ML-DSA-87 signature in KEYflower signs:

```
UTF-8( "<domain-prefix>\n" + <payload> )
```

Because every prefix ends in `\n` and starts with a unique path segment, no
valid signature from one protocol flow can ever verify under another, even if
the canonical JSON bodies happen to contain overlapping fields.

### Existing Shipped Domains (Frozen, Do Not Alter)

| Prefix | Payload | Module |
|---|---|---|
| `keyflower/v2/pollen\n` | `canonical(body)` | `keyflower.mjs` |
| `keyflower/v2/migrant\n` | `canonical(body)` | `migration.mjs` |
| `keyflower/v2/release\n` | `<sha384-hex>` | `scripts/release.mjs` |
| `keyflower/ratchet/v2/prekey\n` | `canonical(body)` | `ratchet.mjs` |
| `keyflower/ratchet/v2/rekey\n` | `canonical(body)` | `tunnel/reliable-frame.mjs` |

*(For reference, `keyflower/v2/hw\n` is used as AES-256-GCM AAD in
`keyflower.mjs`, not an ML-DSA signature.)*

### Shipped ID1–ID5 Domains (`identity.mjs`)

| Milestone | Prefix (`s.domain` = `keyflower/v2`) | Signed Payload | Signer |
|---|---|---|---|
| **ID1** | `${s.domain}/id-card\n` | `canonical(body)` | Identity owner (`identity.priv`) |
| **ID3** | `${s.domain}/id-sign\n` | `canonical(body)` | Identity owner (`identity.priv`) |
| **ID4** | `${s.domain}/id-proof\n` | `canonical(body)` | Prover (`identity.priv`) |
| **ID5** | `${s.domain}/id-revoke\n` | `canonical(body)` | Revoking identity (`identity.priv`) |
| **ID5** | `${s.domain}/id-rotate-old\n` | `canonical(body)` | Outgoing identity (`old.priv`) |
| **ID5** | `${s.domain}/id-rotate-new\n` | `canonical(body)` | Incoming identity (`new.priv`) |

### Shipped Online Handshake Domains (`v0.3.0`, `handshake.mjs`)

| Milestone | Prefix (`s.domain` = `keyflower/v2`) | Signed Payload | Signer |
|---|---|---|---|
| **`v0.3.0`** | `${s.domain}/online-hello\n` | `canonical(body)` | Online initiator (`identity.priv`) |
| **`v0.3.0`** | `${s.domain}/online-accept\n` | `canonical(body)` | Online responder (`identity.priv`) |
| **`v0.3.0`** | `${s.domain}/online-confirm\n` | `canonical(body)` | Online initiator (`identity.priv`) |

### Preview Module Domains (`v0.4.0`: `agent/erc3643.mjs`, `agent/wallet.mjs`, `pack-signature.mjs`)

| Milestone | Prefix (`s.domain` = `keyflower/v2`) | Signed Payload | Signer |
|---|---|---|---|
| **`v0.4.0`** | `${s.domain}/erc3643-intent\n` | `canonical(body)` | ERC-3643 agent operator (`identity.priv`, `ERC3643-AGENT.md`) |
| **`v0.4.0`** | `${s.domain}/erc3643-approval\n` | `canonical(body)` | ERC-3643 guardian approval / veto (`identity.priv`, `ERC3643-AGENT.md`) |
| **`v0.4.0`** | `${s.domain}/erc3643-l1-intent\n` | `intentId \|\| operator \|\| pqFp` (68 B binary) | ERC-3643 Avalanche L1 on-chain operator auth (`contracts/AVALANCHE-L1-MLDSA87.md`) |
| **`v0.4.0`** | `${s.domain}/erc3643-l1-approval\n` | `approvalDigest \|\| guardian \|\| pqFp` (68 B binary) | ERC-3643 Avalanche L1 on-chain guardian auth (`contracts/AVALANCHE-L1-MLDSA87.md`) |
| **`v0.4.0`** | `${s.domain}/agent-spend\n` | `canonical(body)` | Agent Wallet spend intent (`agent/wallet.mjs`, `AGENT-WALLET-PLAN.md`) |
| **`v0.4.0`** | `${s.domain}/agent-spend-approval\n` | `canonical(body)` | Agent Wallet owner decision on one proposal (`agent/wallet.mjs`, `AGENT-WALLET-PLAN.md`) |
| **`v0.4.0`** | `${s.domain}/stego-pack\n` | `canonical(body)` | Release key, over the Hidden bouquets rules (`pack-signature.mjs`, `STEGO-PLAN.md`) |
| **`v0.4.0`** | `keyflower/ratchet/v2/first-message\n` | `canonical(body)` | Initiator, on its first messages (`ratchet.mjs`; rekeys too) |
| **`v0.4.0`** | `keyflower/v2/relay-claim\n` | `canonical(body)` | Either peer, to a relay whose room is full (`tunnel/relay-claim.mjs`) |
| **Card Rail C1 (unreleased)** | `${s.domain}/agent-card-spend\n` | `canonical(body)` | Agent, over its own Stripe Issuing card request (`agent/card.mjs`, `CARD-RAIL-PLAN.md`) |
| **Card Rail C1 (unreleased)** | `${s.domain}/agent-card-approval\n` | `canonical(body)` | Owner decision on one over-limit card request (`agent/card.mjs`, `CARD-RAIL-PLAN.md`) |

*(All 23 shipped disjoint ML-DSA-87 domains, plus the 2 unreleased card rail domains, are mirrored in `CRYPTO-INVENTORY.md` §3.1.)*

**Role separation on rotation:** `id-rotate-old` and `id-rotate-new` use
distinct prefixes over the same canonical body so `oldSig` and `newSig` can
never be swapped or replayed across roles, and verifiers must reject
`oldIdentity === newIdentity`.

---

## 4. Artifact Schemas, Size Bounds & File Permissions

All timestamps are strict ISO-8601 UTC strings (`YYYY-MM-DDTHH:MM:SS.sssZ` or
`Z`-suffixed parseable UTC). All verifiers strip **only** the designated
signature field(s) (`sig`, or `oldSig`/`newSig`) before passing the remaining
object to `canonical(body)` so no unauthenticated field can ride inside a
signed JSON document.

### Size Ceilings (Enforced Before `JSON.parse`)

| Artifact | Max Bytes | On-Disk Mode |
|---|---|---|
| Public identity card (`*.id.json`) | `64 KiB` | `0644` |
| Detached signature (`*.kfsig`) | `32 KiB` | `0644` |
| Challenge (`*.challenge.json`) | `16 KiB` | `0644` / transient |
| Proof (`*.proof.json`) | `32 KiB` | `0644` / transient |
| Revocation certificate (`*.revoke.json`) | `32 KiB` | `0600` (prepared offline) / `0644` (published) |
| Rotation certificate (`*.rotate.json`) | `64 KiB` | `0644` |
| Local trust store (`trusted.json`) | `2 MiB` | `0600` (atomic) |
| Local CRL (`revoked.json`) | `2 MiB` | `0600` (atomic) |

### 4.1 ID1: Public Identity Card (`*.id.json`)

Strictly **public, zero-secret**. Safe to share over public channels, commit to
git, or distribute to verifiers.

```json
{
  "v": 2,
  "kind": "keyflower/id/v1",
  "label": "hub-agent",
  "identity": "<SPKI DER ML-DSA-87 public key, base64>",
  "createdAt": "2026-12-05T23:40:00.000Z",
  "expiresAt": "2027-12-05T23:40:00.000Z",
  "claims": { "role": "mcp-hub", "tenant": "core" },
  "sig": "<ML-DSA-87 signature over keyflower/v2/id-card\\n + canonical(body), base64>"
}
```

- `expiresAt` and `claims` are optional (omitted when unset, never `undefined`
  or `null`). `claims`, when present, must be a flat plain object of string
  values (max 16 keys, max 128 chars/key, max 512 chars/value).
- **Zero-secret invariant:** `exportIdentityCard` constructs this object from an
  explicit allowlist (`flower.label`, `flower.identity.pub`, options) and never
  spreads `flower` or `pollen`. Both exporter and verifier explicitly reject
  forbidden secret keys (`priv`, `rootKey`, `genome`, `storage`, `hw`, `prekey`,
  `sharedRoot`).
- **Expiration check:** Verifiers reject `now > Date.parse(expiresAt)` (unless
  an explicit diagnostic flag like `allowExpired` is requested in `inspect`).

### 4.2 ID2: Local Trust Store (`trusted.json`) & `@alias` Pinning

Stored at `<KEYFLOWER_HOME>/trusted.json` (mode `0600`, atomic writes via
`src/fs.mjs` `writeAtomic`), overridable via `--trust-store <path>`.

```json
{
  "v": 1,
  "kind": "keyflower/trusted-peers/v1",
  "peers": {
    "alice": {
      "suite": 2,
      "identity": "<SPKI DER ML-DSA-87 public key, base64>",
      "fingerprint": "a1b2 c3d4 e5f6 7890 1234 5678 9abc def0",
      "scopes": ["pollen", "tunnel", "sign", "auth"],
      "addedAt": "2026-12-05T23:45:00.000Z",
      "expiresAt": "2027-12-05T23:45:00.000Z",
      "note": "verified in person"
    }
  }
}
```

- **Alias grammar:** `/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/` (disallows `@`,
  whitespace, path separators, `..`, and prototype keys).
- **Canonical scopes:** `pollen`, `tunnel`, `sign`, `auth`. Any command
  resolving `--expect @<alias>` checks the required scope (`kf pollinate` /
  `kf garden link` -> `pollen`, `kf pair` / `kf chat` / `kf tunnel` / `kf mcp` /
  `kf live` -> `tunnel`, `kf id verify` -> `sign`, `kf id verify-proof` ->
  `auth`) and fails closed on unknown alias, missing scope, expired entry, or
  revoked fingerprint.
- **No silent TOFU:** `kf id trust` refuses to overwrite an existing alias with
  a different fingerprint unless `--force` or a valid **ID5** rotation
  certificate chaining from the currently pinned key is provided.

### 4.3 ID3: Detached Artifact Signature (`*.kfsig`)

```json
{
  "v": 2,
  "kind": "keyflower/sig/v1",
  "context": "deploy-manifest",
  "digest": "<SHA-384 hex of payload bytes (96 hex chars)>",
  "identity": "<SPKI DER ML-DSA-87 public key, base64>",
  "signedAt": "2026-12-05T23:50:00.000Z",
  "sig": "<ML-DSA-87 signature over keyflower/v2/id-sign\\n + canonical(body), base64>"
}
```

- `context` is a required non-empty ASCII string (`1..128` chars, default
  `"file"` when signing generic files, or caller-supplied like `"mcp-config"` /
  `"agent-output"`). Verifier must check `sig.context === expectedContext` so a
  signature issued for one purpose cannot be substituted into another.
- Verifier recomputes `digest(s, payloadBytes).toString("hex")`, checks equality
  against `sig.digest`, verifies the ML-DSA-87 signature, checks CRL status
  (ID5), and checks `--expect <fp|@alias>`.
- `scripts/release.mjs` (`keyflower/v2/release\n`) remains untouched and
  backward-compatible for `v0.1.0`, `v0.2.0`, `v0.3.1`, and future release
  tarballs.

### 4.4 ID4: Challenge-Response Proof of Possession

**Step 1: Verifier issues challenge:**
```json
{
  "v": 2,
  "kind": "keyflower/id-challenge/v1",
  "nonce": "<32 CSPRNG bytes, 64 lowercase hex chars>",
  "audience": "mcp-hub:unix:///tmp/hub.sock",
  "issuedAt": "2026-12-05T23:55:00.000Z",
  "expiresAt": "2026-12-05T23:56:00.000Z"
}
```

**Step 2: Prover returns signed proof:**
```json
{
  "v": 2,
  "kind": "keyflower/id-proof/v1",
  "nonce": "<copied 64-hex challenge nonce>",
  "audience": "mcp-hub:unix:///tmp/hub.sock",
  "issuedAt": "2026-12-05T23:55:00.000Z",
  "expiresAt": "2026-12-05T23:56:00.000Z",
  "identity": "<SPKI DER ML-DSA-87 public key, base64>",
  "sig": "<ML-DSA-87 signature over keyflower/v2/id-proof\\n + canonical(body), base64>"
}
```

- **Replay & relay guards:**
  - `nonce` must be 32 bytes (64 hex chars), single-use: `createChallengeVerifier`
    stores issued nonces with `{ audience, expiresAt }` and deletes each nonce
    immediately on first valid verification (plus sweeps expired entries).
  - `ttl` is bounded (`1s`..`300s`, default `60s`); clock skew tolerance
    defaults to `30s`.
  - `audience` must match the verifier's own configured audience string exactly
    (prevents a malicious service `A` from relaying a prover's proof to service
    `B`).
  - Optional `binding` string (e.g. outer TLS exporter or channel transcript hash)
    may be included in both challenge and proof when binding to a transport.

### 4.5 ID5: Revocation Certificates, Key Rotation & Local CRL

**Revocation certificate (`*.revoke.json`):**
```json
{
  "v": 2,
  "kind": "keyflower/id-revoke/v1",
  "identity": "<SPKI DER ML-DSA-87 public key, base64>",
  "reason": "compromised",
  "revokedAt": "2026-12-06T00:00:00.000Z",
  "sig": "<ML-DSA-87 signature over keyflower/v2/id-revoke\\n + canonical(body), base64>"
}
```
- Allowed `reason` values: `"compromised"`, `"retired"`, `"superseded"`,
  `"unspecified"`.
- **Pre-generated offline revocation:** `kf id revoke --prepare -o <file>` signs
  a revocation certificate immediately (e.g., right after `kf plant` or
  `kf bind`) and writes it mode `0600` for offline safekeeping, so the owner can
  still publish a valid revocation even if the host or TPM is lost.

**Dual-signed rotation certificate (`*.rotate.json`):**
```json
{
  "v": 2,
  "kind": "keyflower/id-rotate/v1",
  "oldIdentity": "<outgoing SPKI DER ML-DSA-87 public key, base64>",
  "newIdentity": "<incoming SPKI DER ML-DSA-87 public key, base64>",
  "rotatedAt": "2026-12-06T00:00:00.000Z",
  "reason": "scheduled-rotation",
  "oldSig": "<ML-DSA-87 sig by oldIdentity over keyflower/v2/id-rotate-old\\n + canonical(body)>",
  "newSig": "<ML-DSA-87 sig by newIdentity over keyflower/v2/id-rotate-new\\n + canonical(body)>"
}
```
- Verifier requires `oldIdentity !== newIdentity`, valid `oldSig` under
  `id-rotate-old`, valid `newSig` under `id-rotate-new`, and neither key
  compromised in the CRL.

**Local CRL (`<KEYFLOWER_HOME>/revoked.json`, mode `0600`, atomic):**
- Stores verified revocation tombstones keyed by normalized 32-hex fingerprint.
- **Revocation precedence (fail-closed):** A fingerprint present in `revoked.json`
  is rejected everywhere (`kf id verify`, `kf id verify-proof`, `kf id trust`,
  `kf id verify-rotation`, `kf pollinate`, `kf pair`, `kf chat start`, `kf live`,
  `kf tunnel`, `kf mcp`, `kf garden link`), overriding `trusted.json`,
  `garden.json`, and `--expect`. A `"compromised"` revocation also invalidates
  any rotation certificate signed by that compromised key.
- **L7 garden bridge:** `kf garden retire <plot> --emit-revocation <file>`
  writes a signed revocation tombstone before scrubbing `plots/<plot>.flower`,
  so offline peers outside the garden can import it into their CRL.

---

## 5. Milestone Exit Gates (ID1–ID5)

| Milestone | Deliverables | Automated Gate |
|---|---|---|
| **ID0** | `ID-DESIGN.md`, `CRYPTO.md` §13, domain registry lock | Docs & existing `npm test` (169/169) + `npm run test:cnsa-only` (159/159) green |
| **ID1** | `identity.mjs` card API + `kf id export\|inspect\|verify` | Zero-secret assertions, tamper/expiry/v1 rejection, §0 agility check |
| **ID2** | `trusted.json` store + `kf id trust\|list\|untrust` + `--expect @alias` | Scope enforcement, substitution & silent-TOFU refusal across CLI commands |
| **ID3** | Detached `*.kfsig` API + `kf id sign\|verify` (incl. stdin & L4 TPM) | Binary/stream round-trip, context/signer/bit-flip checks, L4 mock signing |
| **ID4** | `createChallengeVerifier` + `kf id challenge\|prove\|verify-proof` | Valid proof, expired TTL, wrong audience, single-use nonce replay checks |
| **ID5** | Revocation, rotation, local CRL + `kf garden retire --emit-revocation` | `test/id-pinning.mjs` (`npm run test:id`) wired into `test/run.mjs` §20 (default + CNSA-only) |
