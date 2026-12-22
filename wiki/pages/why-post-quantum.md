# Why post-quantum

Attackers can record encrypted traffic today and keep it until a quantum
computer can unlock it. KEYflower is built so that the recording is useless:
it never sends the kind of key exchange a quantum computer can break, and the
keys it uses to lock data stay strong even against one.

This page explains the threat in plain words first, then what KEYflower does
about it, then where that protection stops.

## The threat in one paragraph

Almost all encryption on the internet today agrees on a key with a public-key
handshake (RSA, elliptic curves, or Diffie-Hellman). A large enough quantum
computer running **Shor's algorithm** solves the maths those handshakes rely
on. Nobody has built that computer yet, but an attacker does not need it
today: they can copy your encrypted traffic now and decrypt it the day the
machine exists. This is called **harvest now, decrypt later**. Anything that
must stay secret for years (health records, legal files, long-lived keys,
agent credentials) is exposed to it already.

## Two kinds of cryptography, two different risks

| Kind | What it does | Quantum risk | KEYflower's choice |
|---|---|---|---|
| Public-key (key exchange, signatures) | Lets two strangers agree a key or prove who signed something | **Broken** by Shor's algorithm (RSA, ECC, Diffie-Hellman) | Lattice-based ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204) |
| Symmetric (the actual lock on the data) | Encrypts the bytes once both sides share a key | **Weakened, not broken**: Grover's algorithm roughly halves the strength | 256-bit keys: AES-256-GCM keeps about 128-bit security against Grover |
| Hashing and key derivation | Turns secrets into clean keys, detects tampering | Same halving as symmetric | SHA-384, HKDF-SHA384, PBKDF2-HMAC-SHA384 |

The short version: the public-key half has to be replaced, the symmetric half
only has to be big enough. KEYflower does both.

## What KEYflower does about it

### 1. No classical key exchange to record

Two flowers get a shared key in one of two ways, and neither puts an RSA,
elliptic-curve or Diffie-Hellman exchange on the wire:

- **Off-wire pollination.** The two devices swap signed pollen grains out of
  band (animated QR code, local network, or sound) and each derives the same
  shared root on its own. There is no handshake transcript on any public
  network to harvest. See [Pairing transports](pairing-transports.md).
- **Online pairing.** When the devices are far apart, `kf pair` runs an
  authenticated ML-KEM-1024 handshake through a relay that only forwards
  ciphertext. See [Relay](relay.md).

X25519 (a classical elliptic-curve exchange) exists only as an opt-in extra,
the `--hybrid` flag, mixed in *alongside* ML-KEM-1024. Recording it alone
gives an attacker nothing, because the session key also depends on the
ML-KEM-1024 secret. The point of the hybrid is the reverse case: if a flaw is
ever found in the newer lattice maths, the classical half still holds.

### 2. Every new key exchange is post-quantum

Once a session is running, every change of direction in a chat or an agent
tunnel encapsulates a fresh ML-KEM-1024 secret into the root key. That is what
lets a session heal after a leak, and it means there is no point in the
conversation where a classical exchange takes over. Details are in
[Encrypted chat & the ratchet](encrypted-chat.md).

### 3. Every signature is post-quantum

Pollen grains, ratchet prekeys, identity cards, file signatures, proofs and
revocations are all signed with ML-DSA-87. A quantum attacker cannot forge one
to impersonate a peer. Each kind of signature uses its own domain label, so a
signature made for one job can never be replayed as another. See
[Architecture](architecture.md) and [Identity](identity.md).

### 4. Big enough symmetric keys

Stored files and messages are locked with AES-256-GCM under keys derived with
HKDF-SHA384. Passphrases are stretched with PBKDF2-HMAC-SHA384. These sizes
are the ones the NSA's CNSA 2.0 suite requires for national-security systems.
Every algorithm name lives in one file, `src/suite.mjs`, and the test suite
fails if any module uses something else. See
[Cryptography at a glance](cryptography.md) and
[CNSA 2.0 & FIPS status](cnsa-fips.md).

## Where this protection stops

Post-quantum algorithms solve one problem: a future computer breaking today's
key exchange. They do not fix everything else:

- **The protocol code is not yet independently audited.** The algorithms come
  from OpenSSL 3.5; the ratchet, handshake, identity formats and framing that
  KEYflower builds on top have not had an outside review.
- **It is not government-certified.** Stock Node 24 has no validated FIPS 140-3
  module, so CNSA 2.0 alignment covers the algorithm choice only.
- **A hacked computer is still a hacked computer.** KEYflower protects keys on
  disk and data in transit, not a machine whose memory an attacker can read.
- **Metadata is authenticated, not hidden.** Headers, counters, timing and
  sizes are visible on the wire, though any tampering with them is detected.

The full list is on [Security model & limits](security-model.md).

## Where next

- **How the keys themselves work:** [The flower metaphor & mechanics](flower-mechanics.md)
  and [Key roles](key-roles.md).
- **How it fits together:** [Architecture](architecture.md).
- **Try it:** pair two devices with no internet handshake on the
  [pollination demo](../../site/setup/pair.html), or step through the key
  mechanics on the [mechanics page](../../site/bouquet.html).
