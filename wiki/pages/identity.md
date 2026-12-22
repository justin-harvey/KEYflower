Every CNSA 2.0 flower has an **ML-DSA-87** identity key. Its fingerprint (the
first 16 bytes of the SHA-384 of the public key) is how two people or two
agents recognise each other. The identity layer lets you publish that key,
pin other people's, sign files, prove you hold a key, and rotate or revoke
it, with no certificate company involved.

## The five pieces from the command line

| Piece | Commands | What it gives you |
|---|---|---|
| ID1 Public identity cards | `kf id export`, `kf id inspect` | A self-signed `*.id.json` card (mode `0644`) with your public key, label, optional claims and expiry. It carries zero secrets, and export refuses if any would leak |
| ID2 Scoped `@alias` pins | `kf id trust`, `kf id list`, `kf id untrust` | Pins a card's fingerprint under an `@alias` in a `0600` `trusted.json`, scoped to `pollen`, `tunnel`, `sign` or `auth`. You confirm the fingerprint out of band with `--expect`; silent trust on first use is refused |
| ID3 Detached `*.kfsig` signatures | `kf id sign`, `kf id verify` | Signs a streamed SHA-384 digest with a mandatory context, so a release signature can't be replayed as anything else. `kf id verify --expect @alias` checks signer, digest, context and the `sign` scope |
| ID4 Proof of possession | `kf id challenge`, `kf id prove`, `kf id verify-proof` | A single-use nonce bound to an audience (and an optional channel binding) with a short lifetime; the key holder answers with `kf id prove`. Services using the library's `createChallengeVerifier` accept each nonce exactly once. Works with TPM-bound keys |
| ID5 Rotation & revocation | `kf id rotate`, `kf id revoke`, `kf id crl import` | A rotation certificate signed by both the old and the new key moves pins forward safely. A signed revocation, imported into a local `revoked.json`, overrides every pin, garden entry and `--expect` on every `kf` command, and fails closed |

Every kind of signature signs under its own domain-separated context, so a
signature made for one purpose never verifies as another
([Architecture](architecture.md) lists the domains).

The design spec below is the full contract: formats, scopes, the domain
registry and the threat model.
