## The short version

KEYflower puts four jobs into one tool and one file format: encrypting files,
proving who you are, pairing two machines, and keeping a live encrypted channel
between them. Every one of those jobs uses NIST's post-quantum standards at
their highest security level: **ML-KEM-1024** to agree keys and **ML-DSA-87**
to sign (the CNSA 2.0 set), with AES-256-GCM and SHA-384 around them.

The tools it is usually compared with are older, much more widely used, and
have been reviewed by far more people. Most of them have started adding
post-quantum *key exchange*. What none of them offer yet is a post-quantum
*signature* on the identity itself, and that is the gap KEYflower is built
around. It is also young and unaudited, which matters more than any table.

## What it replaces

These are the lists from the feature pages, in one place.

| You use today | KEYflower instead | Read more |
|---|---|---|
| `gpg`, `age` or OpenSSL `enc` scripts for files | `kf encrypt` / `kf decrypt` under a storage keyring | [Keys & files](keys-and-files.md) |
| Plaintext `.env` files and private keys on disk | One passphrase-locked `0600` flower file | [Keys & files](keys-and-files.md) |
| Keyfiles that work anywhere once stolen, or an HSM just to tie a key to one host | `kf bind`: the flower's key-encryption key sealed to this machine's TPM 2.0 | [Hardware binding](hardware-binding.md) |
| Long-lived static API keys and cron jobs that rotate them | `kf live`: keys that advance in RAM on a timer | [Living keys](living-keys.md) |
| Diffie-Hellman key exchange, or secrets pasted into chat or email | `kf pollen` / `kf pollinate` out of band, or `kf pair` online | [Pairing transports](pairing-transports.md) |
| PGP-encrypted messages with no forward secrecy | `kf chat`: a self-healing ML-KEM-1024 double ratchet | [Encrypted chat](encrypted-chat.md) |
| PGP public keys (`.asc`) and detached GPG signatures | `kf id export` cards and `kf id sign` `*.kfsig` signatures | [Identity](identity.md) |
| SSH `known_hosts` and "trust this key?" prompts | `kf id trust` pins with scopes, and refuses to silently replace a pin | [Identity](identity.md) |
| Hand-rolled challenge-response login handshakes | `kf id challenge` / `prove` / `verify-proof` | [Identity](identity.md) |
| Self-signed X.509 with CRL and OCSP setups | `kf id revoke` and a local, fail-closed `revoked.json` | [Identity](identity.md) |
| Plaintext stdio MCP pipes and unauthenticated local sockets | `kf mcp serve` / `connect` over the ratchet | [Agent tunnels](agent-tunnels.md) |
| SSH port forwarding scripts and NAT punch servers | `kf pair` plus a blind relay (`kf relay serve`) | [Relay](relay.md) |
| A full mTLS and certificate-authority setup just so two agents can talk | Pinned ML-DSA-87 identities, no CA | [Agent tunnels](agent-tunnels.md) |
| One master key shared across every customer, tenant or agent | `kf garden`: one isolated flower per plot, live revocation | [Gardens](gardens.md) |

## Tool by tool

Where other tools stand is as of late 2026; check their release notes, since
several are adding post-quantum options.

### GnuPG and OpenPGP

**What it does well:** decades of use, a huge ecosystem, keyservers, smartcard
support, and an open standard that many programs speak.

**Post-quantum status:** the GnuPG 2.5 series (now the stable line) adds Kyber
(ML-KEM) for encryption. Signatures and key certification are still classical
(RSA, ECC), so a future quantum computer could forge them.

**Where KEYflower differs:** signatures are ML-DSA-87, so identity cards,
`*.kfsig` files, revocations and rotations stay unforgeable against that
attacker. There is no web of trust and no keyserver: you pin a peer's
fingerprint yourself with `kf id trust`, with scopes. OpenPGP tools cannot
read KEYflower files, and KEYflower cannot read OpenPGP messages.

### age

**What it does well:** small, simple, well-reviewed file encryption with no
configuration, and a growing set of plugins.

**Post-quantum status:** age 1.3 adds a hybrid recipient type
(`mlkem768x25519`) that combines ML-KEM-768 with X25519.

**Where KEYflower differs:** age only encrypts; it deliberately has no
signatures or identities. KEYflower's files are sealed under keys from the
flower's own storage keyring (AES-256-GCM, one HKDF-SHA384 key per file), which
rotates on a 365-day cryptoperiod with `kf storage rotate` and `kf reseal`, and
the same flower also signs, pairs and runs tunnels. age's hybrid uses ML-KEM-768
(NIST Category 3); KEYflower uses ML-KEM-1024 (Category 5), the level CNSA 2.0
requires.

### SSH keys and `known_hosts`

**What it does well:** everywhere, battle-tested, and the right tool for remote
shells and file copy.

**Post-quantum status:** OpenSSH 10.0 made the hybrid `mlkem768x25519-sha256`
key exchange the default, so recorded sessions are protected. Host and user
keys are still classical signatures (Ed25519, ECDSA, RSA), and first contact
is usually "trust this key?".

**Where KEYflower differs:** it is not a remote shell. What it takes from SSH
is the job of knowing who is on the other end: identity keys are ML-DSA-87 and
a pin is explicit (`kf id trust`, or `--expect` on the command line). Online
pairing (`kf pair`) will not run without a pin. Offline `kf pollinate` without
`--expect` still works, but prints the peer's fingerprint for you to confirm. For tunnelling an
agent's tool server, `kf mcp` replaces an SSH port forward.

### mTLS and a private certificate authority

**What it does well:** the standard for service-to-service authentication,
supported by every proxy, mesh and cloud.

**Post-quantum status:** hybrid ML-KEM key exchange (`X25519MLKEM768`) is now
common in TLS 1.3. Certificates and their chains are still classical
signatures in nearly all deployments.

**Where KEYflower differs:** no CA, no certificate chain, no expiry tooling.
Each side pins the other's ML-DSA-87 fingerprint, and authorization is a
deny-by-default [tool policy](tool-policy.md) keyed to that fingerprint. It is
meant for a handful of agents and machines, not a fleet of services: it is an
application-layer tunnel in Node, not a replacement for TLS. It can also run
inside TLS (`--tls`) when you want both.

### Hardware security modules (HSMs) and smartcards

**What they do well:** keys are generated and used inside tamper-resistant
hardware and never leave it, with certified (FIPS 140-3) modules available.

**Where KEYflower differs:** `kf bind` seals the flower's key-encryption key to
the machine's TPM 2.0 chip, so a copied keyfile is useless on another machine.
That protects the keys **at rest only**. Once a flower is unlocked, its keys
are in the program's memory like any other software key, and Node 24's OpenSSL
is not a FIPS 140-3 validated module. If your threat model needs keys that are
never in host memory, or certified crypto, use an HSM.

## Where KEYflower is the wrong choice

- **You need an audited, certified product today.** The primitives are
  OpenSSL's, but the ratchet, online handshake and tunnel framing have not had
  an independent audit. See [Security model & limits](security-model.md) and
  [CNSA 2.0 & FIPS](cnsa-fips.md).
- **You need to talk to existing tools.** KEYflower's formats are its own; it
  does not read or write OpenPGP, age, SSH or X.509.
- **You need logins, SSO or many devices per person.** There are no user
  accounts, no OIDC or SAML, and no multi-device sync.
- **You need a VPN.** Tunnels carry one application's stream at a time, not
  network traffic.
- **You are not on Node 24 or newer.** The post-quantum algorithms come from
  Node 24's OpenSSL 3.5; there is no browser crypto yet.

## Where next

- **Why the signature gap matters:** [Why post-quantum](why-post-quantum.md).
- **The honest limits in full:** [Security model & limits](security-model.md).
- **Measured cost of all this:** [Benchmarks](benchmarks.md).
- **Try it:** the quick starts on the [keys & files page](../../site/files.html)
  and the [identity page](../../site/identity.html).
