# CRYPTO-INVENTORY.md — KEYflower

Every cryptographic primitive KEYflower uses, where it is used, and what data at
rest depends on it. This is step 1 of NSA's Dec 2, 2026 post-quantum guidance
(inventory, assess, mitigate) and milestone M0 of the CNSA 2.0 plan.

Baseline: `main` at `e6aec54` (suite **v1**). Runtime: Node 24.22.3, OpenSSL 3.5.9.
Requirements column = CNSA 2.0 ([NSA CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF)).

## Primitives (suite v1)

| Primitive | Parameters | Used for | Location (v1) | CNSA 2.0 | Fix |
|---|---|---|---|---|---|
| AES-GCM | 256-bit key, 96-bit nonce, 128-bit tag | message, file, backup, ratchet AEAD | `keyflower.mjs` encrypt/decrypt/backup/restore, `cli.mjs` sealFile/openFile, `ratchet.mjs` ratchetEncrypt/tryDecrypt | OK (AES-256) | none |
| HKDF | SHA-256 | root, ratchet, message keys, key stream, pollination root | `keyflower.mjs` kdf/kdfStream, `ratchet.mjs` hkdf | Gap: SHA-384/512 required | M2 |
| SHA-2 digest | SHA-256 | genome digest, pollen digests, garden tap | `keyflower.mjs` sha256 → genomeDigest, pollinate, gardenTap | Gap: SHA-384/512 required | M2 |
| scrypt | N=2^15, r=8, p=1, 32-byte key, 16-byte salt | passphrase → backup / at-rest flower key | `keyflower.mjs` backup/restore | Gap: not a NIST-approved KDF | M2 (PBKDF2-HMAC-SHA384) |
| ML-KEM | ML-KEM-768 (Category 3) | ratchet root step (post-compromise security) | `ratchet.mjs` KEM | Gap: ML-KEM-1024 required | M3 |
| Signatures | none | — | — | Gap: ML-DSA-87 (or LMS/XMSS for software signing) | M4 |
| CSPRNG | `crypto.randomBytes` (OpenSSL DRBG) | entropy, salts, nonces, taps | throughout | OK when module is validated | M6 |
| RSA / ECC / DH | none | — | — | OK (nothing to retire) | none |

## Data at rest that depends on these

| Artifact | Format marker | Primitives | Migration path |
|---|---|---|---|
| Flower file (`~/.keyflower/*.flower`) | none (base64 of salt‖nonce‖tag‖ct) | scrypt + AES-256-GCM; contains root key derived with HKDF-SHA256 | `kf migrate` (M5) |
| Sealed file (`*.kf`) | magic `KFLW\x01` | HKDF-SHA256 message key + AES-256-GCM | `kf reseal` (M5), before any `grow` |
| Pollen (`*.pollen.json`) | none (raw serialized genome) | hashed with SHA-256 during pollination | re-export as v2 pollen (M5) |
| Ratchet session | in-memory only | ML-KEM-768, HKDF-SHA256, AES-256-GCM | none needed (no persistence yet) |

## Domain separation strings (v1)

`keyflower/v1/*` (library), `keyflower/ratchet/v1/*` (ratchet). Test vectors in
CRYPTO.md §6 are pinned to these and stay valid for suite v1.

## Runtime requirements

Node ≥ 24 (OpenSSL 3.5) for ML-KEM and ML-DSA. Enforced by `package.json`
`engines` and `src/runtime.mjs` (readable failure on older Node). Confirmed on
Node 24.22.3: ML-KEM-768/1024, ML-DSA-87, HKDF-SHA384 and PBKDF2-HMAC-SHA384 all
available. Node's default build does not run in FIPS mode (`crypto.getFips()` = 0).

## FIPS mode (M6) — status as of 2026-12-04

The checklist below is now **executable**: `npm run fips:check`
(`scripts/fips-check.mjs`) runs the three probes on whatever host you point it
at and prints a verdict you can paste back here. `npm test` §11 asserts that
script stays working and that its verdict matches the host's real FIPS state, so
the readiness tooling can't silently rot.

- **This build can't enter FIPS mode.** Official Node 24 binaries statically link
  OpenSSL 3.5.9 without a FIPS provider; `node --force-fips` exits with
  "requires an active OpenSSL provider named fips". FIPS mode needs a Node built
  or configured against an OpenSSL FIPS provider (see the Node docs, "FIPS mode").
  `npm run test:fips` now detects this and prints a clear SKIPPED line (exit 0)
  instead of surfacing that raw error; on a real FIPS host it runs the whole gate
  under `--force-fips`.
- **The code is ready for it.** In FIPS mode KEYflower switches to *CNSA-only*
  mode automatically: suite v1 (scrypt, SHA-256) is refused with a clear
  message, and everything else uses v2 algorithms. The same policy can be forced
  on any build with `KEYFLOWER_REQUIRE_CNSA2=1`; `npm run test:cnsa-only` runs
  the whole suite that way (CI does too).
- **Open checks for a real FIPS host** (automated by `npm run fips:check`):
  1. Confirm the OpenSSL FIPS provider version in use has ML-KEM and ML-DSA inside
     its CMVP-validated boundary (check the module's certificate, not the
     release notes). `fips:check` check 1 proves the primitives *run* under the
     active provider with a real round-trip, which is the signal to re-check the
     certificate; it cannot read the certificate for you.
  2. AES-GCM nonces are supplied by KEYflower (random for files and backups,
     HKDF-derived in the ratchet). FIPS 140-3 (SP 800-38D / IG C.H) expects GCM
     IVs generated inside the module or by an approved construction. `fips:check`
     check 2 seals + opens with an external IV: on a FIPS host that rejects it,
     the probe fails with a pointer to switch to provider-generated IVs.
  3. Run `npm run test:fips` and record the result here.

**Result on this host (Node 24.22.3, OpenSSL 3.5.9, no FIPS provider),
2026-12-04 via `npm run fips:check`:** check 0 — cannot enter FIPS mode (no
provider linked); check 1 — ML-KEM-1024 and ML-DSA-87 round-trips PASS under the
default provider; check 2 — AES-256-GCM external-IV round-trip PASS (non-FIPS;
must be re-confirmed on a FIPS host). `npm run test:fips` → SKIPPED (no
provider). Verdict: primitives usable, FIPS-boundary checks still pending a real
FIPS host.

Validation itself belongs to the crypto module's vendor (OpenSSL), not to KEYflower.
