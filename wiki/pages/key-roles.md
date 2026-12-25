# Key roles

One flower file holds several keys, and each one does exactly one job. Keeping
them apart is what lets a flower grow forward without locking you out of your
files, and lets a chat heal after a leak without touching your identity.

| Role | Plain job | Algorithm | Changes when | If it leaks |
|---|---|---|---|---|
| Identity | Proves who you are and signs things | ML-DSA-87 (FIPS 204) | You rotate it on purpose | Someone can sign as you until you revoke it |
| Ratcheting root | The forward-moving epoch key | HKDF-SHA384 | Every grow, or every tick of a living flower | Exposes the current epoch only, not earlier ones |
| Storage keyring | Locks your stored files | AES-256-GCM, per-file HKDF-SHA384 keys | You rotate it, about once a year | Exposes files sealed under that slot |
| Session ratchet | Locks a live conversation or tunnel | ML-KEM-1024 + HKDF-SHA384 chain | Every message, and every change of direction | Heals after one round of fresh keys |

The flower also publishes a **view tag**: a 16-byte public value used to draw
the flower and show its health. It is not a key and reveals nothing about any
of the four roles.

## Role 1: Identity (who you are)

An ML-DSA-87 key pair, created when the flower is planted. The public half
goes out on a zero-secret identity card (`*.id.json`); the private half stays
inside the passphrase-wrapped flower.

It is used to:

- sign your pollen and ratchet prekeys, so a peer can tell they were not
  altered;
- sign files and streams into detached signatures (`*.kfsig`);
- answer live challenges that prove you hold the key right now;
- sign rotation and revocation certificates.

Peers pin your identity by its SHA-384 fingerprint under a local alias
(`@alias`) with explicit scopes, in `trusted.json`. A local revocation list,
`revoked.json`, fails closed and overrides every pin. Each use has its own
signing domain, 14 of them in the core, so a signature made for one job never
verifies as another.

The identity key does **not** feed the root key: the secret behind your
encryption is still the entropy taps. Details: [Identity](identity.md).

## Role 2: Ratcheting root (the forward-only epoch)

The root moves one way on `kf grow` and on every tick of a `LivingFlower`
(`kf live`). Each step folds in fresh randomness through HKDF-SHA384, so a
root stolen today cannot derive any earlier one.

It drives:

- epoch keys for messages sealed under the current generation;
- the initial pollination agreement between two flowers;
- optional disposable files sealed with `kf encrypt --epoch`, which the next
  grow destroys for good.

A living flower's root stays in memory and is never written to disk. Details:
[The flower metaphor & mechanics](flower-mechanics.md) and
[Living keys](living-keys.md).

## Role 3: Storage keyring (durable files)

A stable 256-bit key per keyring slot, kept inside the flower and separate
from the root, so growing never locks you out of your own files. Each `.kf`
file gets a one-time AES-256-GCM key derived from the slot key and a random
32-byte file salt.

Each slot has a 365-day **cryptoperiod**, its planned lifetime. As it ages
the flower visibly wilts. Rotate with `kf storage rotate`, move files to the
new slot with `kf reseal`, then drop old slots with `kf storage prune --force`.
Two pollinated flowers adopt the same shared storage key, so files either one
seals open on both.

The keyring is only as safe as the flower file and its passphrase, unless the
flower is bound to the computer's TPM 2.0 chip. Details:
[Keys & files](keys-and-files.md), [Key health](key-health.md) and
[Hardware binding](hardware-binding.md).

**Picture keys** (preview) sit in the same keyring but never lock a file. You
hold one per person you share [hidden bouquets](hidden-bouquets.md) with, made
by `kf pair` or a key file. Whoever has one can read the pictures made with it,
and nothing else of yours.

## Role 4: Session ratchet (the self-healing wire)

A post-quantum double ratchet for live two-way traffic: `kf chat`, `kf tunnel`,
`kf mcp` and timed migration. It starts from either an off-wire pollination or
an online `kf pair` handshake through a relay that sees only ciphertext.

- Every message advances a symmetric HKDF-SHA384 chain, so old message keys
  are gone once used.
- Every change of direction encapsulates a fresh ML-KEM-1024 secret (plus
  X25519 when `--hybrid` is on), so a thief who stole the whole session state
  is locked out once both sides have exchanged one more round.

Saved sessions are stored under the same passphrase envelope as a flower
(`0600`). Details: [Encrypted chat & the ratchet](encrypted-chat.md) and
[Agent tunnels](agent-tunnels.md).

## Why keep them apart

- **Growing must not break files.** If files were sealed under the root, every
  grow would lock you out. The storage keyring breaks that link.
- **Healing must not need a new identity.** The session ratchet recovers from
  a leak on its own; your pinned identity, and everyone's trust in it, stays.
- **A signature must not be a key.** The identity key only signs. It never
  derives encryption keys, so signing and encryption share no key material.
- **Showing the flower must not show a key.** The view tag comes from its own
  HKDF label, so the picture, the health bar and the garden view are safe to
  share.

## Where next

- **How the keys fit with the rest of the system:** [Architecture](architecture.md).
- **Many flowers at once:** [Gardens & topologies](gardens.md).
- **Try it:** watch a storage key age and wilt with the slider on the
  [mechanics page](../../site/bouquet.html), or see every plot's key health on
  the [garden view](../../site/setup/garden.html).
