# CNSA 2.0 & FIPS status

Two different U.S. government rules come up when people ask whether
KEYflower is "approved". They are easy to mix up, and KEYflower is in a
different place on each.

| Rule | What it covers | KEYflower today |
|---|---|---|
| **CNSA 2.0** (NSA) | Which algorithms to use for national-security systems, including the post-quantum ones | **Aligned on algorithms.** Every new flower uses only CNSA 2.0 algorithms. |
| **FIPS 140-3** (NIST) | Whether a specific crypto *module* (the code that runs the algorithms) has been tested and certified | **Not certified.** Stock Node 24 ships no validated module. |

In short: KEYflower is built on the algorithms the U.S. government requires
for its own secrets. Formal certification is still ahead, and it belongs to
the crypto module's vendor (OpenSSL), not to KEYflower.

## CNSA 2.0: the algorithms

Suite v2, the default for every new flower, file, session, garden, tunnel and
identity artifact, uses:

| Job | Algorithm | Standard |
|---|---|---|
| Key exchange | ML-KEM-1024 | FIPS 203, Category 5 |
| Signatures | ML-DSA-87 | FIPS 204, Category 5 |
| Encryption | AES-256-GCM | |
| Hashing and key derivation | SHA-384, HKDF-SHA384 | FIPS 180-4, RFC 5869 |
| Passphrases | PBKDF2-HMAC-SHA384 (600,000 iterations by default) | NIST SP 800-132 |

How it is enforced:

- **One file names every algorithm.** All algorithm names and crypto calls
  live in `src/suite.mjs`. The test suite fails if any other checked module
  names an algorithm or calls the crypto library directly, so swapping an
  algorithm is a one-file change.
- **CNSA-only mode.** Set `KEYFLOWER_REQUIRE_CNSA2=1` (or run under FIPS
  mode) and the legacy suite v1 is refused everywhere, and hardware binding
  only accepts SHA-384 chip profiles. CI runs the full test gate both ways on
  every push.
- **Migration.** `kf migrate` and `kf reseal` move old suite v1 flowers and
  files onto suite v2.
- **The one classical exception is opt-in.** `--hybrid` adds X25519 next to
  ML-KEM in chat and handshakes. X25519 is not a CNSA 2.0 algorithm, so it is
  off by default, and it can only add strength because the ML-KEM part still
  carries the post-quantum claim on its own.

The full list, including legacy and auxiliary primitives, is on
[Cryptography at a glance](../../CRYPTO-INVENTORY.md).

## FIPS 140-3: the module

Official Node 24 builds include OpenSSL 3.5 without a FIPS provider, so they
cannot enter FIPS mode at all. Until KEYflower runs on a host with a validated
FIPS 140-3 provider, the honest claim is "CNSA 2.0 algorithms", not "FIPS
validated".

### Check your own host

Two commands turn the readiness checklist into probes you can run anywhere,
including a real FIPS host:

```bash
npm run fips:check   # three probes and a verdict
npm run test:fips    # the whole test gate under --force-fips, or SKIPPED
```

`fips:check` runs three probes, pulling every algorithm name from
`src/suite.mjs`:

1. **FIPS mode status.** Is this process in FIPS mode, and can this Node
   build enter it at all (`node --force-fips`)? Informational.
2. **Post-quantum primitives usable.** ML-KEM-1024 and ML-DSA-87 round-trips
   under whatever provider is active. A failure here is a hard fail.
3. **Externally supplied AES-GCM nonces.** KEYflower picks its own 96-bit
   nonces. Some FIPS providers require the module to generate them instead
   (FIPS 140-3 guidance IG C.H and SP 800-38D); this probe surfaces that.

On a normal host the verdict is "primitives usable; FIPS boundary validation
still pending". `test:fips` exits cleanly with a `SKIPPED` line when no FIPS
provider is present, instead of failing on a raw OpenSSL error.

What the probes cannot do is tell you a module is certified. Only the
module's CMVP certificate can.

### What a real FIPS host still has to show

This is Gate 2 in the [production gates](../../tunnel/PRODUCTION-GATES.md):

1. `fips:check` probe 1 reports `--force-fips` active.
2. Probe 2 passes, **and** the OpenSSL FIPS provider's CMVP certificate
   includes FIPS 203 and FIPS 204 inside its validated boundary.
3. Probe 3 settles the nonce question. If the provider rejects
   caller-supplied nonces, `seal()` in `src/suite.mjs` switches to
   provider-generated ones.
4. `npm run test:fips` passes, and the host, provider version and CMVP
   certificate number are recorded in the crypto inventory.
