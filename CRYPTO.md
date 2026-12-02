# CRYPTO.md — KEYflower

Threat model, security claims, and known-answer test vectors for `keyflower.mjs`.
The goal of this document is to make every claim in the module auditable: what it
protects against, what it explicitly does **not**, and how to reproduce the exact
byte outputs.

Scheme domain string: `keyflower/v1`. Changing the domain, the genome layout, or
`serializeGenome`'s output **invalidates the vectors below** — they are pinned to
`v1`.

---

## 1. What this is (one paragraph)

A locally-grown, ever-evolving genome used as **symmetric key material**. You
**plant** a flower, **grow** it like a Tamagotchi; each message pulls a fresh
per-message key off its current state. Two flowers can **pollinate** out-of-band
to agree on a shared root. The genome is only the key *source and mixer* — all
actual cryptography is **vetted, not rolled**: HKDF-SHA256 for every key
derivation, AES-256-GCM for authenticated encryption, scrypt for passphrase
stretching. No novel cipher, no novel KDF.

---

## 2. Primitives (none rolled by hand)

| Purpose | Primitive | Where |
|---|---|---|
| Key derivation / expansion | HKDF-SHA256 | `kdf`, `kdfStream` |
| Authenticated encryption | AES-256-GCM (128-bit tag) | `encrypt`/`decrypt`, `backup`/`restore` |
| Genome fingerprint / mixer | SHA-256 | `genomeDigest`, `pollinate`, `gardenTap` |
| Passphrase stretch (pressing) | scrypt `N=2^15, r=8, p=1` | `backup`/`restore` |
| Entropy source | `crypto.randomBytes` (CSPRNG) | `plant`, `grow`, `encrypt` |

Keys are 256-bit; AES-GCM nonces are 96-bit (12 bytes); the GCM tag is 128-bit.

---

## 3. Threat model

### 3.1 Assets
- **Root key** (`flower.rootKey`): the current ratchet secret. Compromise =
  ability to derive all future message keys until the next ratchet step the
  attacker does not observe.
- **Message keys**: per-message, derived from root + nonce. Compromise affects
  one message.
- **Plaintext**: what the owner actually cares about.

### 3.2 This is a KEYFILE, not a hardware PUF
The flower is a **file**. It can be copied. The "PUF" framing is about *how the
key is grown* (an evolving, entropy-fed genome), **not** an un-clonable physical
token. Anyone who exfiltrates the live flower state holds the root key. Protect
the flower (and especially any pressed-flower backup blob) like a private key.

### 3.3 Adversaries we defend against
- **Passive wiretap.** Sees ciphertext + nonce + tag. Gains nothing: AES-256-GCM
  confidentiality, and message keys are HKDF outputs, indistinguishable from
  random (see §5, Lesson 2).
- **Active tamper / forgery.** Any bit flip in ciphertext, nonce, or tag fails
  the GCM MAC → `decrypt` **throws**, never returns wrong plaintext.
- **Seed-replay attacker.** Knows the (non-secret) genome seed and can replay the
  flower's entire growth trajectory byte-for-byte. Still cannot decrypt, because
  the secret is the **entropy taps** folded into the root, not the dynamics (see
  §5, Lesson 1; demo #4; vector §6.2).
- **Eavesdropper on a pollination.** Someone who never physically held pollen
  cannot compute the shared root (the two pollen grains are exchanged
  out-of-band).
- **Quantum adversary.** See §4.

### 3.4 Adversaries / failures we do NOT defend against (honest limits)
- **Live-flower exfiltration.** If the attacker steals `flower.rootKey` at time
  *t*, they can read every message from *t* forward until fresh, unobserved key
  material is folded in. The base single-flower `grow` ratchet is forward-secret
  but **not self-healing** on its own. For a two-party session, the optional
  **KEM double ratchet** (`ratchet.mjs`) adds post-compromise security: one clean
  round-trip after a full state theft locks the attacker back out (demo #4 there).
  PCS is not instant — it takes a direction change whose ML-KEM private key the
  attacker never held, and an attacker who re-steals state every round never lets
  it heal (standard double-ratchet limit). See §7 and RATCHET-DESIGN.md.
- **Pressed-flower holder + passphrase.** `backup` escrows the **live root key**.
  A holder of the blob who also has (or brute-forces) the passphrase can decrypt
  everything from the pressing point forward. This deliberately trades a slice of
  forward secrecy for recoverability. scrypt (`N=2^15`) slows passphrase
  brute-force but does not eliminate it for weak passphrases.
- **Nonce reuse.** AES-GCM is catastrophically broken if the same (key, nonce)
  pair encrypts two different plaintexts. `encrypt` defaults the nonce to fresh
  CSPRNG randomness per call; **if a caller supplies nonces manually they must
  never repeat under the same root key.** The CLI/library must preserve this.
- **Endpoint / malware, side channels, RAM scraping, rubber-hose.** Out of scope.
- **Metadata.** Ciphertext length leaks plaintext length (no padding).

---

## 4. The post-quantum claim (precise version)

The scheme is quantum-resistant **because it is symmetric**, not because it is
"physical":

- There is **no public-key trapdoor anywhere** (no RSA, no ECC, no
  Diffie-Hellman). Shor's algorithm breaks exactly those trapdoors, so it has
  nothing to attack here.
- **Grover's algorithm** gives only a quadratic speedup on brute-forcing a
  symmetric key, i.e. it halves the effective key length. 256-bit keys →
  **~128-bit post-quantum security**, which is the standard PQ-safe margin.
- The one step that is normally public-key-shaped — **key agreement** — is done
  as an **out-of-band pollen exchange** (`pollinate`), so there is no DH
  transcript for a quantum computer to harvest-now-decrypt-later.

Caveat kept honest: this PQ argument holds **only as long as no DH/ECC step is
introduced.** The self-healing ratchet (`ratchet.mjs`) honors this: its
asymmetric step is **FIPS 203 ML-KEM-768** (native in Node 24 / OpenSSL 3.5), a
standardized post-quantum KEM — *not* X25519 DH, which would silently void this
entire section. ML-KEM is the only public-key primitive in the whole project and
it is post-quantum, so §4 stays unqualified. See §7 and RATCHET-DESIGN.md.

---

## 5. The two design lessons (why the construction looks the way it does)

**Lesson 1 — dynamics are a mixer, not a secret (0 bits of key).** Mutation rate,
growth speed, and the whole chaotic trajectory are a *deterministic function of
the seed*. An attacker who knows the seed reproduces them exactly. Therefore the
genome digest is only folded in as HKDF *salt/mixing material*; the actual secret
is the **entropy taps** (`entropy` at planting, `taps`/`randomBytes` and pollen
on each `grow`). Demo #4 and vector §6.2 prove a seed-replay attacker regrows the
genome identically and still cannot decrypt.

**Lesson 2 — never slice the raw weights.** The genome is structured and
compressible, so raw weight slices **leak each other** (measured: 7.36 bits/byte,
next-byte guessable ~18× above chance). We never key off raw weights; we key off
an **HKDF expansion** (8.00 bits/byte, next-byte at chance). Demo #5 shows the
gap numerically.

---

## 6. Known-answer test vectors (keyflower/v1)

All values are hex. Reproduce them with the snippet in §6.6. They are stable for
a given `keyflower/v1` genome layout + Node's HKDF/AES-GCM (both deterministic).

### 6.1 HKDF primitive
```
ikm  = 01 repeated 32 bytes
salt = 02 repeated 32 bytes
info = "keyflower/v1/root"
len  = 32
=> c09adba326f6fe702d918630aaa7cb5cc8fac2147f6c8d9d08e2459e9d8cdd2c
```

### 6.2 Root key (planting) — determinism + Lesson 1
```
seed    = 0x1234
entropy = 42 repeated 32 bytes
=> rootKey(gen0) = 70fb2b4e707d81ec42deea4788e75277f643a8f881b60f83846c880e3b09784b
```
Same seed with a *different* entropy produces the same genome but a different
root key — that is Lesson 1 in one vector.

### 6.3 Growth ratchet (3 explicit generations)
```
start   = the gen0 flower from §6.2
taps    = [ AA*16, BB*16, CC*16 ]   (one 16-byte tap per generation)
=> rootKey(gen3) = 4eae504d7a1296022180de0bff14c96945c3e7da6114940c096873f67cb2541b
```

### 6.4 Message key + AES-256-GCM encryption
```
flower     = the gen3 flower from §6.3
nonce      = 07 repeated 12 bytes
messageKey = 0aab32b81a059cb49dd15042bad507d9d8ad7bd6651fe444b123b52ddb7ac2d7

plaintext  = "attack at dawn"  (14 bytes, UTF-8)
ciphertext = 70bc5e8fecc5aed1b76f05d17e83
tag        = 3373664e5d5fd5091f2e4ec7f89185a6
```
Flipping any bit of ciphertext/nonce/tag makes `decrypt` throw.

### 6.5 Pollination (out-of-band shared root)
```
Alice: seed=0x1, entropy=11*32
Bob:   seed=0x2, entropy=22*32
pollinate(Alice, alicePollen, bobPollen) == pollinate(Bob, bobPollen, alicePollen)
=> shared rootKey = 71b10ed561ee034ae895f734b38a1c469ea388f75934a36e5bc9f02d28471eea
```

### 6.6 Reproduce
```js
// node --input-type=module, run from the repo root
import { plant, grow, messageKey, encrypt, decrypt,
         pollinate, pollen } from "./keyflower.mjs";
const hex = b => Buffer.from(b).toString("hex");

const f = plant({ label:"kat", seed:0x1234, entropy:Buffer.alloc(32,0x42) });
console.log("gen0", hex(f.rootKey));                          // 6.2
grow(f, [Buffer.alloc(16,0xAA),Buffer.alloc(16,0xBB),Buffer.alloc(16,0xCC)], 3);
console.log("gen3", hex(f.rootKey));                          // 6.3
const nonce = Buffer.alloc(12,0x07);
console.log("mk  ", hex(messageKey(f, nonce)));               // 6.4
const env = encrypt(f, "attack at dawn", nonce);
console.log("ct  ", hex(env.ciphertext), "tag", hex(env.tag)); // 6.4
```
Also: `node keyflower.mjs` runs the 8-section self-test (round-trip, tamper
rejection, forward secrecy, seed-replay resistance, slice-leakage, pollination,
garden-grown ratchet, pressing/reviving).

---

## 7. Crypto work — status

**Done:**
1. **CLI** (`cli.mjs`) — file encrypt/decrypt, `pollinate`, press/revive. The
   at-rest decision was resolved in favor of a **passphrase-wrapped file** (the
   scrypt + AES-256-GCM `backup()` blob written mode `0600`); no plaintext key on
   disk.
2. **KEM double ratchet (self-healing)** (`ratchet.mjs`) — a post-quantum analog
   of the Signal Double Ratchet: a per-message symmetric chain (forward secrecy)
   plus a **ML-KEM-768 root ratchet on each direction change** (post-compromise
   security). Satisfies the §4 constraint (KEM, not DH). Full design and honest
   caveats in **RATCHET-DESIGN.md**; `node ratchet.mjs` runs its self-test
   (multi-turn conversation, forward secrecy, self-healing after a full state
   compromise, header/ciphertext tamper rejection, out-of-order delivery).
   **Not audited**; it implements a known pattern, it is not a reviewed protocol.

**Remaining follow-ups (none blocking):** wire the ratchet into the CLI as a
session transport; on-disk session persistence / resumption; QR transport for
pollen + prekey; richer out-of-order / skipped-key handling and replay windows;
an optional X25519+ML-KEM **hybrid** step (strictly stronger, does not void §4);
and third-party review before any non-toy use.

Explicitly out of scope for the crypto track: genome-informed displayed artwork
(a later milestone; it reads the same `serializeGenome` state and changes no
crypto).
