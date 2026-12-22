# Identity: share, sign, prove, rotate, revoke

Every flower has a post-quantum signing identity. Its public half travels as
an **ID card** that is safe to publish. Others pin it under an alias, and from
then on `kf` checks that alias everywhere: pairing, tunnels, signatures and
proofs.

## Before you start

- A [planted flower](setup:first-key). `kf info` shows its fingerprint.

## 1. Share your card, pin someone else's

```bash
# publish your public card (safe to share)
kf id export -o hub.id.json --claim role=mcp-hub --expires-days 365

# check a card someone sent you, then pin it under an alias
kf id verify hub.id.json
kf id trust hub hub.id.json --expect "<hub fingerprint>" \
  --scopes tunnel,sign,auth
kf id list --json
```

Always confirm the fingerprint out of band (in person, by phone). Scopes
limit what a pin is good for: `pollen`, `tunnel`, `sign` and `auth`.

## 2. Sign and verify a file

```bash
# sign a release with a context that can't be reused elsewhere
kf id sign release.bin -o release.bin.kfsig --context release-v0.3.1

# verify signer, digest and context against the pinned alias
kf id verify release.bin --sig release.bin.kfsig \
  --expect @hub --context release-v0.3.1
```

## 3. Prove you hold the key

```bash
# verifier issues a single-use, 60-second challenge
kf id challenge --audience api.example.com --ttl 60 -o ch.json

# key holder answers it
kf id prove ch.json -o proof.json

# verifier checks it once against the pinned identity
kf id verify-proof proof.json --challenge ch.json \
  --audience api.example.com --expect @hub
```

## 4. Rotate to a new key, or revoke a leaked one

```bash
# move pins to a new key with a dual-signed certificate
kf id rotate --new ./hub-v2.flower -o hub.rotate.json
kf id trust hub --rotation hub.rotate.json --scopes tunnel,sign,auth

# prepare a revocation now, keep it offline, publish it if the key leaks
kf id revoke --prepare --reason compromised -o hub.revoke.json
kf id crl import hub.revoke.json
kf id crl list --json
```

Plant the new flower first (`kf plant -f ./hub-v2.flower`). Anyone who pinned
you runs the `kf id trust ... --rotation` line to follow you to the new key.
Once a revocation is imported, every `kf` command refuses that key, even if
it is still pinned.

## More identity commands

```bash
kf id inspect hub.id.json             # read a card without a passphrase
kf id verify-rotation hub.rotate.json --expect-old @hub
kf id crl check @hub                  # is this pin revoked?
kf id untrust hub                     # remove a pin
```

## Check it worked

`kf id list` shows your pins with their scopes, `kf id verify` passes on an
untouched file and fails on a changed one.

## Learn how it works

- [Identity & trust](wiki:identity): cards, pins, scopes, rotation and
  revocation.
- [Wire format](wiki:wire-format): the exact formats of cards, signatures
  and certificates.
