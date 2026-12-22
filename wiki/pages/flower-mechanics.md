# The flower metaphor & mechanics

The hard part of encryption was never the lock. It was agreeing on the key,
and keeping it moving after you do. KEYflower tells that story with a
botanical metaphor: a **flower** is your encrypted keyfile, **pollen** is a
signed pairing bundle you hand to someone in person, and a **garden** is a workspace of
many flowers. Under the metaphor every step is standard, vetted cryptography
from the CNSA 2.0 suite.

This page walks through the six mechanics that make up the whole system, then
the two design lessons that explain why it is built this way.

## The vocabulary

| Word | What it really is |
|---|---|
| Flower | A local keyfile, sealed with your passphrase (`0600` on disk), holding an identity key, a ratcheting root key and a storage keyring |
| Seed / genome | Public, deterministic input from an artificial-life simulation. It shapes how the flower grows and looks. It is **not** secret |
| Entropy taps | Fresh randomness from the operating system, folded in at every step. **This is the secret** |
| Grow | Move the root key one irreversible step forward |
| Pollen | A signed pairing bundle (genome + public identity key). Whoever holds **both** grains can derive the shared key, so pollen is a secret: it is written `0600` and handed over off the internet only |
| Pollinate | Combine your pollen and a peer's into one shared root |
| Wilting | The visual sign that a storage key is nearing the end of its planned lifetime |
| Garden / plot | Many flowers in one workspace, one plot per tenant, agent or task. See [Gardens & topologies](gardens.md) |

## The six mechanics at a glance

1. **Plant:** start a key nobody can guess. The public seed is kept apart from
   the secret randomness, which is mixed in with HKDF-SHA384.
2. **Grow:** move forward so old keys cannot be recovered. `kf grow` does it
   on demand; `kf live` does it on a timer in memory.
3. **Separate:** your files stay readable. Stored files use their own storage
   keyring, so growing never locks you out.
4. **Pollinate:** pair without sending a key. Two peers trade signed pollen
   off the wire and both derive the same root.
5. **Heal:** a leak fixes itself. Each turn of a conversation runs a fresh
   ML-KEM-1024 step, so a stolen session goes stale after one round.
6. **Seal:** the flower is locked with your password, and optionally with the
   security chip in your computer.

The sections below take each one in turn.

## Mechanic 1: the genome is a mixer, the taps are the secret

A KEYflower genome comes from an artificial-life field simulation: a small
recurrent neural controller plus a few chemistry parameters that evolve
across generations. The flowers drawn on the [mechanics page](../../site/bouquet.html)
are its visual phenotype, so when the genome mutates, the bouquet changes
with it.

Planting runs a deterministic sequence, so the same seed always grows the same
generation-0 ancestor. That is **lesson one** in plain sight: the genome and
its chaotic dynamics are worth zero bits of secrecy. Anyone who learns your
seed can regrow the exact same genome byte for byte and still cannot derive a
single key.

The real secret is the **entropy taps**: fresh randomness from the operating
system's secure random generator, folded in at every plant, grow, living tick
and pollination. The taps never appear in the seed.

```
root₀ = HKDF-SHA384(
  ikm  = entropy,
  salt = digest(genome₀),
  info = "keyflower/v2/root" )
```

## Mechanic 2: forward only, never back up the tree

Each grow mutates the genome, draws a fresh tap, and pushes the root one way:

```
rootₙ₊₁ = HKDF-SHA384(
  ikm  = rootₙ ‖ tap,
  salt = digest(genomeₙ₊₁),
  info = "keyflower/v2/ratchet/n+1" )
```

HKDF is one-way, so you can step forward forever and never rewind to an
earlier root. That gives **forward secrecy** for epoch keys: a root stolen
today cannot unlock anything sealed under an earlier one.

A **living flower** (`kf live`, `living.mjs`) keeps ticking on a timer in
memory and never writes its root to disk. A stolen memory snapshot holds the
current epoch key at the moment of theft, then goes permanently stale on the
very next tick, because the thief never sees the new tap. See
[Living keys](living-keys.md).

## Mechanic 3: key separation

Two design rules govern how keys leave a flower.

**Never use raw genome bytes as key material.** Controller weights are
structured and leak statistical patterns between slices. Every usable key is
an HKDF-SHA384 expansion with its own domain-separated label, for example
`keyₙ = HKDF(rootₙ, salt, "keyflower/v2/msgkey")`. This is **lesson two**.

**Keep stored files off the ratcheting root.** If the root keeps advancing,
sealing long-lived files directly under it would lock you out of your own
data. Suite v2 keeps a dedicated 256-bit **storage keyring** (`storage.mjs`)
inside the passphrase-wrapped flower. Each `.kf` file gets its own one-time
AES-256-GCM key, derived from the storage key plus a random 32-byte file salt,
and the file header (including the key id) is authenticated as GCM additional
data. Files survive growth. Storage keys rotate on a 365-day schedule with
`kf storage rotate`, `kf reseal` and `kf storage prune --force`. See
[Keys & files](keys-and-files.md) and [Key health](key-health.md).

If you specifically want a disposable file that the next grow destroys for
good, `kf encrypt --epoch` seals it under the ratcheting root instead.

**Honest trade-off:** the storage keyring lives inside the flower file, so
anyone who steals both the file and its passphrase can open stored files,
unless the flower is bound to the computer's TPM 2.0 chip with `kf bind`. See
[Hardware binding](hardware-binding.md).

## Mechanic 4: off-wire pollination

Two flowers agree on a shared secret by exchanging signed pollen grains out of
band: by QR code, over the local network, or by sound, never across the
internet. The grains themselves are the shared secret (anyone who holds both
can compute the root), which is why the hand-over happens off the wire. Each side verifies the peer's ML-DSA-87 signature, checks it against a
pinned SHA-384 fingerprint (`--expect`), then mixes both grains in a fixed
sorted order:

```
shared = HKDF-SHA384(
  ikm  = sort(H(body_A), H(body_B)),
  salt = "keyflower/v2/pair",
  info = "keyflower/v2/shared-root" )
```

`H` is SHA-384 over each grain's signed body (not the signature, which is
randomized). Sorting makes the derivation **commutative**: A-then-B and B-then-A land on
the exact same shared root and the same shared storage key, so files either
side seals open on both, even after either flower grows. No classical
Diffie-Hellman transcript ever crosses a public network, so there is nothing
for a harvest-now, decrypt-later attacker to record. The signature does not
make pollen safe to publish; it proves the grain was not altered, and the
fingerprint check proves whose it is. See
[Why post-quantum](why-post-quantum.md) and
[Pairing transports](pairing-transports.md).

## Mechanic 5: self-healing sessions & timed migration

Once two flowers share a root, live two-way communication runs a
post-quantum **double ratchet** (`ratchet.mjs`):

- every message advances a symmetric HKDF-SHA384 chain key (forward secrecy);
- every change of direction encapsulates a fresh ML-KEM-1024 secret (plus
  X25519 when `--hybrid` is on) into the root key (healing after a leak).

Chat (`kf chat live`) and agent tunnels (`kf tunnel`, `kf mcp`) wrap
stdin/stdout, Unix sockets or TCP streams with this ratchet, plus fast
encrypted checkpoints, replay of unacknowledged messages after a reconnect,
deny-by-default tool access keyed to the verified peer, and optional
fixed-size padding. See [Encrypted chat & the ratchet](encrypted-chat.md) and
[Agent tunnels](agent-tunnels.md).

Healing only happens when fresh KEM steps actually run. For flowers that sit
idle, **timed migration** (`migration.mjs`) has paired flowers trade
ML-DSA-87-signed migrants on a timer, taking strict turns over a shared folder
or channel, and feed a domain-separated export key back into both living
flowers. A thief holding a full stolen session is locked out after one round.
This implementation is not yet independently audited.

## Mechanic 6: genome-driven rendering & wilting

In the simulation these genomes come from, cells had to earn teamwork:
sticking to their offspring as one body, sharing energy, signalling
neighbours, and budding only once the body had enough reserve. The bouquet
renderer mirrors that lineage by drawing every species the genome expresses
together in one tied frame.

Rendering is fully deterministic from a flower's public **view tag**: 16
bytes of HKDF-SHA384 output under the dedicated `living/epoch/view` label,
never a slice of any key. Separately, the storage key's age drives continuous
**wilting** (drooping stems, muted colours, tighter petals), so a key that is
due for rotation is obvious at a glance. `kf view` prints the public tag and a
viewer link for any v2 flower. See [Key health](key-health.md).

## The two lessons

The construction looks the way it does because of two lessons, measured and
written up in the [audit pack](../../CRYPTO.md#5-the-two-design-lessons-why-the-construction-looks-the-way-it-does):

1. **The pattern is public; the randomness is the secret.** Mutation rate,
   growth speed and the whole chaotic trajectory are a deterministic function
   of the seed. The genome is only mixing material for HKDF; the entropy taps
   are the key. A seed-replay attacker regrows the genome identically and
   still cannot decrypt.
2. **We never use the flower itself as the key.** Raw weight slices leak each
   other (measured at 7.36 bits per byte, next byte guessable about 18 times
   above chance). An HKDF expansion measures 8.00 bits per byte, with the next
   byte at chance. Every key is an expansion, never a slice.

## About the browser demo

The [mechanics page](../../site/bouquet.html) runs a lightweight WebCrypto
SHA-256 sketch with no hidden taps, so you can check determinism and the
one-way steps in the page itself. It is a picture of the idea, not the real
encryption: the Node keystore uses the CNSA 2.0 suite (SHA-384, ML-KEM-1024,
ML-DSA-87) and fresh secure randomness on every step. A pasted view tag is a
public output and reveals nothing about any key.

## Where next

- **The jobs each key does:** [Key roles](key-roles.md).
- **How the pieces fit:** [Architecture](architecture.md).
- **Try it:** plant, grow and cross-pollinate on the
  [mechanics page](../../site/bouquet.html), or exchange real pollen between
  two devices on the [pollination demo](../../site/setup/pair.html).
