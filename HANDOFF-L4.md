# Handoff: KEYflower milestone L4 (hardware binding) — for a session on the user's machine

> **Status: SHIPPED (2026-12-05, commit `0f42d9a` on `main`).** Implemented in `src/hwkey.mjs`, `src/suite.mjs` (`TPM_PARENT_PROFILES`), `keyflower.mjs`, `cli.mjs`, `test/run.mjs` (§10c), `test/hw-real.mjs`, and `CRYPTO.md` §11. Verified on Linux Nuvoton TPM 2.0 (`/dev/tpmrm0`): `npm test` 163/163, `npm run test:cnsa-only` 153/153, `KEYFLOWER_HW=tpm2 npm run test:hw` 14/14. Kept below as the historical design record.

_Written 2026-12-03 by the cloud session that built CNSA 2.0 (M0–M6) and living-flower L1–L3.
L4 needs real hardware, which the cloud session doesn't have. Start here._

## 1. Where things stand

All earlier tracks — CNSA 2.0 (M0–M6), `kf chat` / `--hybrid` / `kf chat live`,
browser pollination transports (QR/WebRTC/GGwave), the Agentic PQC Tunnel
(M0–M5), and **Living KEYflower L1–L3** (`living.mjs`, `storage.mjs`,
`migration.mjs`) — are now merged onto **`main`**.

**Run it:** Node **24+** is required (ML-KEM / ML-DSA). Check with `node --version`.

```bash
npm test                    # full gate (agility, KATs, CLI, chat, tunnel, policy, L1–L3)
npm run test:cnsa-only      # full gate with v1 refused everywhere
node living.mjs             # L1 self-test
node storage.mjs            # L2 self-test
node migration.mjs          # L3 self-test
```

**Plans (claude.ai docs, for the user; may not open from a terminal):**
- CNSA 2.0 milestone plan: https://claude.ai/artifact/WceRbwW8JY2N9ChC5MiUiU
- Living KEYflower milestone plan: https://claude.ai/artifact/UVa79wPyNNXYzQEbzVUfP6

**Read before coding:** `CRYPTO.md` §2 (suites), §8 (signatures), §9 (storage keys),
§10 (migration); `CRYPTO-INVENTORY.md` (FIPS status and open checks).

## 2. Ground rules the code enforces (keep them)

1. **Algorithm names live only in `src/suite.mjs`.** No other `.mjs` may name an
   algorithm in a string literal or import `node:crypto`; `npm test` section 0
   fails otherwise. Hardware *provider* names (e.g. "tpm") are fine.
2. **Every change passes both modes:** `npm test` and `npm run test:cnsa-only`.
3. **The genome carries no secrecy.** It's salt, looks and lineage. Security
   claims rest on CNSA 2.0 / NIST-approved primitives and, after L4, hardware.
4. **No overclaiming.** Don't call KEYflower "CNSA 2.0 compliant" or
   "unclonable" in docs. After L4 ships it is fair to say a flower file is
   *bound to its device*; README's compliance table should be updated, not
   inflated.

## 3. The L4 goal

Today a flower file holds its storage keyring (`flower.storage`) and identity
private key (`flower.identity.priv`) inside a passphrase-wrapped blob. Anyone
with the file **and** the passphrase can use it anywhere (CRYPTO.md §9 states
this trade-off). L4 adds a second lock that can't leave the device:

- Generate a random 256-bit **key-encryption key (KEK)** held by the device's
  hardware, and wrap `storage` + `identity.priv` under it (AES-256-GCM via
  `src/suite.mjs` `seal`/`open`, or by the hardware itself if it can do
  AES-256).
- The passphrase wrap stays as the outer layer. Result: a copied flower file
  is useless on another machine, even with the passphrase.
- The living root (`living.mjs`) never touches disk and is unaffected.

**Exit criteria:** a flower made on this machine opens only here; copying the
file plus passphrase to another machine (or a fresh user account) fails with a
clear message; tests pass with a mock provider in CI and with the real
provider on this machine.

## 4. Step 0 — ask the user, then probe the machine

Ask which hardware to target first, then confirm it's really there:

| Hardware | Probe | Notes |
|---|---|---|
| PC/Linux with TPM 2.0 | `ls /dev/tpmrm0`; `tpm2_getcap algorithms` (tpm2-tools) | Check `aes` with 256-bit keys is listed |
| Windows with TPM | `Get-Tpm` in PowerShell | Platform Crypto Provider / CNG |
| Mac | `system_profiler SPiBridgeDataType` (T2) or Apple silicon | See the Secure Enclave warning below |
| YubiKey | `ykman info` | See the YubiKey warning below |

## 5. Hardware options — verify each claim before relying on it

These are the cloud session's understanding, **not verified on real hardware**.
Check each against vendor docs on this machine before building on it.

- **TPM 2.0 (likely best fit).** Seal the KEK as a TPM sealed-data object under
  a storage parent (tpm2-tools: `tpm2_createprimary`, `tpm2_create -i -`,
  `tpm2_load`, `tpm2_unseal`). *Verify:* create the parent with a 256-bit AES
  symmetric scheme (e.g. `aes256cfb`), because the sealed blob's protection
  follows the parent's symmetric algorithm, and the default may be AES-128.
  Optional: bind to PCRs, but PCR policies break on firmware updates — plan a
  recovery path first.
- **Mac Secure Enclave — warning.** The Secure Enclave's own keys are ECC
  P-256, which is *not* post-quantum and not CNSA 2.0. Don't wrap with an
  SE-ECDH scheme. A likelier CNSA-friendly route: keep a random 256-bit KEK as
  a Keychain item restricted to this device (`ThisDeviceOnly` accessibility,
  not synced to iCloud). *Verify* in Apple's Platform Security guide what
  protects such items and whether that meets the bar; document the answer.
- **YubiKey — warning.** Standard YubiKeys offer PIV (RSA/ECC) and
  HMAC-SHA1 challenge-response; none of those are CNSA 2.0. A YubiHSM 2 can hold
  AES-256 wrap keys. *Verify* the user's model before choosing this path.
- **Real PUF chip (later).** Out of scope for L4 unless the user has one.

## 6. Suggested design

- New `src/hwkey.mjs` with a provider interface:
  `{ id, available(): bool, createKek(): handle, wrap(handle, bytes) → blob, unwrap(handle, blob) → bytes, destroy(handle) }`.
  Providers: `mock` (software, for CI and tests, clearly labelled not
  hardware-bound), plus the one real provider chosen in step 0.
- Talk to hardware by spawning the vendor CLI (`tpm2-tools`, `security` on
  macOS) or a tiny native helper. **Pass secrets on stdin, never on the command
  line** (visible in `ps`). No new npm dependencies without asking the user.
- Flower payload v2 gains `hw: { provider, handle, blob }`; when present,
  `storage` and `identity.priv` are absent from the payload and live only in
  `blob`. `restore()` unwraps through the provider; a missing or wrong device
  gives a clear error, not "wrong passphrase".
- CLI: `kf bind` (move an existing flower under hardware), `kf info` shows
  `bound to: <provider>`; `kf plant --bind` for new flowers.
- **Recovery is a real decision for the user:** once bound, losing the device
  loses the files. Options: an offline recovery copy (passphrase-only, printed
  or stored elsewhere), or none. Ask; don't decide silently.

## 7. Tests to add

- Mock provider round-trip; payload has no plaintext `storage`/`identity.priv`
  when bound; tampered blob fails; a different provider instance (simulating
  another machine) can't open it, with a clear message.
- A manual `test/hw-real.mjs` that runs only when `KEYFLOWER_HW=<provider>` is
  set, against the real hardware on this machine.
- Keep `npm test` passing in CI, where no hardware exists.

## 8. Open decisions already in front of the user (from PR #2)

PBKDF2 at 600,000 iterations; only the ratchet's prekey bundle is signed (not
every turn; migrants ARE signed); the X25519 + ML-KEM hybrid dropped for v2;
v1 data readable unless CNSA-only mode. Plus, from the living plan: tick
interval, and whether the living flower runs as a Node process or a browser
worker like galapa-git.

## 9. Housekeeping

- Commit/push only when the user asks. Branch off `living` (e.g. `l4-hardware`).
- Not done anywhere yet: a real FIPS-mode run, the project release key, an
  independent review, a CLI for living flowers/migration (`kf live`), L5
  (rendering) and L6 (gardens).
