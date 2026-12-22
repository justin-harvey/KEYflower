KEYflower uses a small, fixed set of standard algorithms. The public-key
parts are post-quantum (ML-KEM and ML-DSA), so there is nothing for a future
quantum computer running Shor's algorithm to break. Everything else is
symmetric (AES and SHA-384), where a quantum computer at best halves the
effective strength, which 256-bit keys are sized for.

## At a glance

| | |
|---|---|
| **Key exchange** | ML-KEM-1024 (FIPS 203) |
| **Identity & signatures** | ML-DSA-87 (FIPS 204), with a separate signing domain for every kind of signed document |
| **Encryption** | AES-256-GCM |
| **Hashing & key derivation** | SHA-384, HKDF-SHA384 |
| **Passphrases** | PBKDF2-HMAC-SHA384 |
| **Runtime dependencies** | None. Everything runs on Node 24's built-in OpenSSL 3.5. |
| **Where algorithms live** | One file, `src/suite.mjs`, enforced by the test suite |

These are the CNSA 2.0 algorithms. What that does and does not mean for
government certification is on
[CNSA 2.0 & FIPS status](cnsa-fips.md). The exact bytes each one produces
are on [Wire format](../../WIRE-FORMAT.md).

The full inventory below lists every primitive, what it is used for, every
domain-separation prefix and every file and wire artifact.
