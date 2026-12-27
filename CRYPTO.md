# KEYflower cryptographic design

Threat model, security claims, and known-answer test vectors for KEYflower
(`keyflower.mjs`, `ratchet.mjs`, `handshake.mjs`, `identity.mjs`, `storage.mjs`,
`living.mjs`, `migration.mjs`, `garden.mjs`, `src/hwkey.mjs`, and `tunnel/*`).
Every claim in this document is scoped to what the code actually does: what it
protects against, what it explicitly does **not**, and how to reproduce the exact
byte outputs.

KEYflower has two **suites**, defined in `src/suite.mjs` (the only file that names
an algorithm):

- **v2, CNSA 2.0** (default for new flowers since the `cnsa2` branch): domain
  `keyflower/v2`, SHA-384, HKDF-SHA384, PBKDF2-HMAC-SHA384, AES-256-GCM,
  ML-KEM-1024, ML-DSA-87.
- **v1, legacy**: domain `keyflower/v1`, SHA-256, HKDF-SHA256, scrypt,
  AES-256-GCM, ML-KEM-768. Kept readable so existing flowers and files keep
  working; `kf migrate` / `kf reseal` move them to v2.

Changing a domain, the genome layout, or `serializeGenome`'s output
**invalidates the vectors below**. Both suites' vectors are enforced by
`test/kat.mjs` on every `npm test`.

---

## 1. What this is (one paragraph)

A local-first keystore and ratchet session layer that wraps key-state lifecycle
in an artificial-life metaphor ("flowers" you plant, grow, and pollinate) while
keeping all cryptography inside vetted primitives. You **plant** a flower,
**grow** it over time, and derive per-message keys from its current state; two
flowers can **pollinate** out-of-band to establish a shared root. The genome
acts only as a deterministic state container and mixer; all cryptographic
confidentiality, integrity, key derivation, key establishment, and signatures
come from standard primitives (HKDF, AES-256-GCM, PBKDF2 / scrypt, ML-KEM, and
ML-DSA), with no custom cipher or KDF. The specific algorithms are chosen by the
flower's suite (§2): v2 (default, CNSA 2.0) or v1 (legacy).

---

## 2. Primitives (none rolled by hand)

| Purpose | v2 (CNSA 2.0) | v1 (legacy) | Where |
|---|---|---|---|
| Key derivation / expansion | HKDF-SHA384 | HKDF-SHA256 | `kdf`, `kdfStream`, ratchet `hkdf` |
| Authenticated encryption | AES-256-GCM (128-bit tag) | same | `encrypt`/`decrypt`, `backup`/`restore`, CLI files, ratchet |
| Genome fingerprint / mixer | SHA-384 | SHA-256 | `genomeDigest`, `pollinate`, `gardenTap` |
| Passphrase stretch (pressing) | PBKDF2-HMAC-SHA384, 600,000 iterations (NIST SP 800-132), 32-byte salt | scrypt `N=2^15, r=8, p=1` | `backup`/`restore` |
| Key establishment (online AKE & ratchet) | ML-KEM-1024 (FIPS 203, Category 5) | ML-KEM-768 | `handshake.mjs`, `ratchet.mjs` |
| Signatures (identity, pollen, prekeys, ID1–ID5, online AKE, releases) | ML-DSA-87 (FIPS 204) | none | see §8, §13, §14 |
| Entropy source | `crypto.randomBytes` (CSPRNG) | same | `plant`, `grow`, `encrypt` |

Keys are 256-bit; AES-GCM nonces are 96-bit (12 bytes); the GCM tag is 128-bit.
HKDF output length does not depend on the hash: message keys stay 32 bytes.

**At-rest formats carry their suite.** v2 pressed flowers start `kf2:` and bind a
header (suite + PBKDF2 parameters) as AES-GCM AAD, so the work factor can be
raised later and cannot be quietly lowered. v2 sealed files use version byte 2
(`KFLW\x02`) and authenticate their whole header. v2 pollen and ratchet headers
carry `v: 2`. Mixing suites (v1 pollen into a v2 flower, a v1 ratchet message
into a v2 session, an ML-KEM-768 key handed to a v2 session) is refused.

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
  PCS is not instant: it takes a direction change whose ML-KEM private key the
  attacker never held, and an attacker who re-steals state every round never lets
  it heal (standard double-ratchet limit). See §7 and RATCHET-DESIGN.md.
- **Pressed-flower holder + passphrase.** `backup` escrows the **live root key**.
  A holder of the blob who also has (or brute-forces) the passphrase can decrypt
  everything from the pressing point forward. This deliberately trades a slice of
  forward secrecy for recoverability. The passphrase KDF slows brute-force but
  does not eliminate it for weak passphrases. **v2 trade-off, stated plainly:**
  PBKDF2-HMAC-SHA384 is NIST-approved (SP 800-132) but not memory-hard, so a
  GPU attacker gets more guesses per dollar than against v1's scrypt. 600,000
  iterations (~0.3 s per unlock) offsets part of that; a long passphrase does
  the rest.
- **Nonce reuse.** AES-GCM is catastrophically broken if the same (key, nonce)
  pair encrypts two different plaintexts. `encrypt` defaults the nonce to fresh
  CSPRNG randomness per call; **if a caller supplies nonces manually they must
  never repeat under the same root key.** The CLI/library must preserve this.
- **Endpoint / malware, side channels, RAM scraping, rubber-hose.** Out of scope.
- **Metadata.** Raw file/message ciphertext length reflects plaintext length;
  for `kf tunnel` and `kf mcp`, optional fixed-bucket inner padding
  (`--pad-bucket <64..65536>`, `tunnel/padding.mjs`) quantizes plaintext lengths
  to bucket multiples, while headers, packet counts, and timing remain visible.

---

## 4. Post-quantum and CNSA 2.0 claims (precise version)

KEYflower's post-quantum posture rests on three pillars, not on any "physical"
property of the file:

- **256-bit symmetric keys (~128-bit PQ margin).** Root keys, message keys, and
  AEAD keys are 256-bit secrets derived via HKDF and protected with AES-256-GCM.
  Grover's algorithm offers only a quadratic speedup on symmetric search, halving
  effective strength from 256 bits to ~128 bits, the standard PQ-safe margin.
- **Out-of-band initial key agreement.** `pollinate` combines out-of-band pollen
  grains with no interactive Diffie-Hellman key exchange, leaving no DH transcript
  on the wire for harvest-now-decrypt-later capture.
- **Post-quantum asymmetric primitives by default.** Where public-key operations
  are used, ML-KEM for self-healing root ratchet steps (`ratchet.mjs`) and
  ML-DSA for signing pollen, prekey bundles, and releases in suite v2, they use
  standardized post-quantum lattice algorithms (FIPS 203 ML-KEM-1024 and FIPS 204
  ML-DSA-87; native in Node 24 / OpenSSL 3.5), not RSA or classical ECC/DH.

**Optional X25519 + ML-KEM hybrid (`kf chat start --hybrid`).** Hybrid mode
concatenates the X25519 shared secret with the ML-KEM shared secret into the root
HKDF (`ikm = kem_ss || dh_ss`), never XORing them. Because the ML-KEM leg remains
intact on its own, a quantum break of X25519 alone does not compromise the root:
security is at least as strong as the stronger individual leg (the PQ claim holds
via the ML-KEM leg; classical defense-in-depth holds against a lattice break).
What *would* void the PQ claim is a scheme whose root secrecy *depends* on a
classical step (DH-only, or XOR-combining such that the DH leg can be cancelled);
KEYflower does neither. The only public-key primitives are ML-KEM, ML-DSA (both
post-quantum) and, when hybrid is on, X25519 as a strictly-additive second lock.
Because X25519 is not in CNSA 2.0, hybrid mode is opt-in and off by default.
See §7 and RATCHET-DESIGN.md.

**CNSA 2.0.** Following NSA's December 2, 2026 post-quantum transition advisory,
suite v2 uses only CNSA 2.0 algorithms (AES-256, SHA-384, ML-KEM-1024, ML-DSA-87,
plus NIST-approved PBKDF2-HMAC-SHA384 for passphrases, which is outside CNSA's
scope). That is an *algorithm* alignment claim, not a compliance or certification
claim: full CNSA 2.0 compliance also requires a FIPS 140-3 validated cryptographic
module and independent review, neither of which is complete yet (see
CRYPTO-INVENTORY.md and §7).

---

## 5. The two design lessons (why the construction looks the way it does)

**Lesson 1: dynamics are a mixer, not a secret (0 bits of key).** Mutation rate,
growth speed, and the whole chaotic trajectory are a *deterministic function of
the seed*. An attacker who knows the seed reproduces them exactly. Therefore the
genome digest is only folded in as HKDF *salt/mixing material*; the actual secret
is the **entropy taps** (`entropy` at planting, `taps`/`randomBytes` and pollen
on each `grow`). Demo #4 and vector §6.2 prove a seed-replay attacker regrows the
genome identically and still cannot decrypt.

**Lesson 2: never slice the raw weights.** The genome is structured and
compressible, so raw weight slices **leak each other** (measured: 7.36 bits/byte,
next-byte guessable ~18× above chance). We never key off raw weights; we key off
an **HKDF expansion** (8.00 bits/byte, next-byte at chance). Demo #5 shows the
gap numerically.

---

## 6. Known-answer test vectors

All values are hex. §6.1–6.5 are the original **suite v1** vectors (unchanged);
§6.7 gives the same five for **suite v2**. `test/kat.mjs` recomputes all of them
on every `npm test`. Reproduce by hand with §6.6 (pass `suite: 1` or `suite: 2`
to `plant`).

### 6.1 HKDF primitive
```
ikm  = 01 repeated 32 bytes
salt = 02 repeated 32 bytes
info = "keyflower/v1/root"
len  = 32
=> c09adba326f6fe702d918630aaa7cb5cc8fac2147f6c8d9d08e2459e9d8cdd2c
```

### 6.2 Root key (planting): determinism + Lesson 1
```
seed    = 0x1234
entropy = 42 repeated 32 bytes
=> rootKey(gen0) = 70fb2b4e707d81ec42deea4788e75277f643a8f881b60f83846c880e3b09784b
```
Same seed with a *different* entropy produces the same genome but a different
root key; that is Lesson 1 in one vector.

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

const suite = 1; // or 2 for §6.7
const f = plant({ label:"kat", seed:0x1234, entropy:Buffer.alloc(32,0x42), suite });
console.log("gen0", hex(f.rootKey));                          // 6.2
grow(f, [Buffer.alloc(16,0xAA),Buffer.alloc(16,0xBB),Buffer.alloc(16,0xCC)], 3);
console.log("gen3", hex(f.rootKey));                          // 6.3
const nonce = Buffer.alloc(12,0x07);
console.log("mk  ", hex(messageKey(f, nonce)));               // 6.4
const env = encrypt(f, "attack at dawn", nonce);
console.log("ct  ", hex(env.ciphertext), "tag", hex(env.tag)); // 6.4
```
Or simply `node test/kat.mjs --print`. Also: `node keyflower.mjs` runs the
8-section self-test (round-trip, tamper rejection, forward secrecy, seed-replay
resistance, slice-leakage, pollination, garden-grown ratchet, pressing/reviving).

### 6.7 Suite v2 (CNSA 2.0) vectors
Same inputs as §6.1–6.5, with `suite: 2` (HKDF info for 6.1 is
`"keyflower/v2/root"`, hash SHA-384). v2 pollen also carries a random ML-DSA-87
identity and a randomized signature, so 6.5 pins the root derivation itself:
`deriveSharedRoot(2, { v: 2, genome: A }, { v: 2, genome: B })`.
```
6.1 hkdf       = 74625b94f17b32dd8820b3637b600317fa1edd664c8b391ae01254ad8c68bfb2
6.2 gen0       = 26af4fefa31bc9ac66e336fa6ed57324afcea254c95045c1936470e33326102a
6.3 gen3       = 34fc3a6d37f12f220d11689c9fce462feaddf1b30fe21aeb8c8b20cd6bb090cd
6.4 messageKey = dfb29b210618a8b73d8ac85806993f834a4f5cfbe636499bf8ea8cdfb0efae90
    ciphertext = b54ba786853e9e9967aaf4c9692d
    tag        = 50f3ff19b19ecfcba7c39391dcdc42bb
6.5 shared     = 7a1688902d05816631c93b8877abe5fdd863881e509618db14f4b3ac2bb6c525
```
6.1 was cross-checked against an independent HKDF-SHA384 (Python `hmac` +
`hashlib`), not only against this code.

---

## 7. Crypto work: status

**Done:**
1. **CLI** (`cli.mjs`): file encrypt/decrypt, `pollinate`, press/revive,
   `kf pair`, `kf relay`, `kf id`, `kf live`, `kf garden`, `kf tunnel`, `kf mcp`.
   The at-rest decision was resolved in favor of a **passphrase-wrapped file**
   (`PBKDF2-HMAC-SHA384` + `AES-256-GCM` in suite v2, legacy `scrypt` in v1,
   plus optional L4 Linux TPM 2.0 KEK wrapping, written atomically mode `0600`);
   no plaintext key on disk.
2. **KEM double ratchet (self-healing)** (`ratchet.mjs`): a post-quantum analog
   of the Signal Double Ratchet: a per-message symmetric chain (forward secrecy)
   plus a **ML-KEM root ratchet on each direction change** (ML-KEM-1024 in v2,
   ML-KEM-768 in v1), giving post-compromise security. Satisfies the §4 posture
   (post-quantum KEM, no interactive DH). Full design and honest
   caveats in **RATCHET-DESIGN.md**; `node ratchet.mjs` runs its self-test
   (multi-turn conversation, forward secrecy, self-healing after a full state
   compromise, header/ciphertext tamper rejection, out-of-order delivery).
   **Not audited**; it implements a known pattern, it is not a reviewed protocol.

3. **CNSA 2.0 suite (v2)** (branch `cnsa2`, 2026-12-03): in response to NSA's
   Dec 2, 2026 post-quantum guidance. Versioned suites in `src/suite.mjs` (the
   only file that names an algorithm); SHA-384 / HKDF-SHA384; PBKDF2-HMAC-SHA384
   for passphrases; ML-KEM-1024 ratchet; ML-DSA-87 identity signing pollen,
   prekeys and releases; `kf migrate` / `kf reseal`; v1 vectors and data still
   work. In FIPS mode (or with `KEYFLOWER_REQUIRE_CNSA2=1`) v1 is refused
   entirely ("CNSA-only mode", tested by `npm run test:cnsa-only`). A real FIPS
   run is still pending: the stock Node 24 build has no FIPS provider (see
   CRYPTO-INVENTORY.md, which also lists the AES-GCM IV question to check).

**Remaining follow-ups:** a FIPS 140-3 validated OpenSSL provider deployment
(the code is ready; the module is not ours to validate); third-party review of
the v2 protocol, ratchet, and tunnel framing before any non-toy use; and
publishing signed release artifacts alongside tagged releases (the ML-DSA-87
project key is generated, `keys/release.pub` is committed, and `v0.1.0`,
`v0.2.0`, `v0.3.1`, and `v0.4.0` are signed and verified via `npm run release:sign` /
`npm run release:verify`, with `keyflower@0.4.0` published to public npm).
The X25519 + ML-KEM hybrid is **implemented as an opt-in**
(`kf chat start --hybrid`), not the default: it is a strictly-additive
classical leg concatenated into the root HKDF (see §4). It is off by default
precisely because X25519 is not a CNSA 2.0 algorithm, so a pure CNSA 2.0
deployment leaves it off; a deployment that wants belt-and-suspenders
defense-in-depth during the transition turns it on.

Previously deferred items that have since shipped: browser pollination
transports over a shared LT fountain core (`site/setup/pair.html`: animated QR,
serverless WebRTC LAN, GGwave acoustic; plus `kf pollen --prekey`), per-chain
skipped-key cache pruning (`MAX_SKIP_CHAINS = 4`, with zeroing on eviction) and
reliable tunnel duplicate suppression + authenticated `rekey` past `MAX_SKIP`
(`tunnel/reliable-frame.mjs`), and genome-driven deterministic rendering /
cryptoperiod wilting (`viewTag()` domain-separated public tag, `phenotype.mjs`,
`garden-view.mjs`, `site/bouquet.html`, `site/setup/garden.html`; strictly public
inputs, zero secret bits exposed).

---

## 8. Signatures and identity (suite v2, ML-DSA-87)

**What is signed.** Each v2 flower has an ML-DSA-87 identity keypair (FIPS 204,
the CNSA 2.0 signature algorithm), stored inside the passphrase-wrapped flower
file. It signs:

| Object | Signed bytes | Checked by |
|---|---|---|
| Pollen | `keyflower/v2/pollen\n` + canonical JSON of `{ v, genome, identity, [prekey] }` | `pollinate` (both grains, always) |
| Ratchet prekey bundle | `keyflower/ratchet/v2/prekey\n` + canonical JSON of `{ v, prekey, identity }` | `initInitiator` (v2 refuses an unsigned or invalid bundle) |
| Release artifacts | `keyflower/v2/release\n` + SHA-384 hex of the file | `scripts/release.mjs verify` |

*(For the complete 14-context ML-DSA-87 domain registry (including L3 migrants §10, M3 rekeys, ID1–ID5 §13, and online handshake phases §14), see §13 below and `CRYPTO-INVENTORY.md` §3.1.)*

**What a signature proves, and what it doesn't.** A valid signature proves the
pollen or prekey wasn't altered after its owner signed it. It does *not* prove
who the owner is: anyone can sign their own substitute pollen. Authenticity
comes from comparing the 32-hex-digit **identity fingerprint** (SHA-384 of the
public key, shown by `kf info` and `kf pollen`) out-of-band, or enforcing it
with `kf pollinate --expect "<fingerprint>"` / `initInitiator(..., { peerIdentity })`.

**Design decisions.**
- The shared root hashes the pollen *body* (not the signature), because ML-DSA
  signatures are randomized; re-exporting pollen changes the signature, not the
  root. The identity key is in the body, so both sides must agree on both
  identities to derive the same root.
- The prekey bundle and the initiator's first message are signed, not every
  ratchet turn (since 0.4.0; before that only the bundle, so a responder could
  not tell who spoke first, see `SECURITY-FINDINGS.md` SF-1a). Per-turn ML-DSA-87
  would add 4,627 bytes to each direction change; the KEM step is already bound
  to the signed prekey and the shared root.
- The identity key does not feed the root key. The secret is still the entropy
  taps (§5, Lesson 1).
- Pollen is still a shared **secret** (whoever holds both grains can derive the
  root). Signing doesn't change that: hand it over out-of-band only. `kf pollen
  -o` now writes it mode 0600.

**Release key.** `npm run release:keygen -- --key <path outside the repo>` makes
the project key; commit only `keys/release.pub`. The private key is written mode
0600 and should live offline or in an HSM. The project key has been generated
(fingerprint `680a 0f7f 69bb 4eed e915 0897 aa83 d085`); its public half is
committed at `keys/release.pub` and the private half is kept offline outside the
repository. Sign a release with `npm run release:sign -- <artifact> --key <path>`
and verify with `npm run release:verify -- <artifact>`.

---

## 9. Storage keys (living-flower milestone L2)

**Why.** A root that ratchets forward can't protect long-lived stored files:
every `grow` (and every tick of a living flower) locked out files sealed before
it. Default suite v2 files now sit under a separate, stable **storage key**;
the ratcheting root keeps its job for sessions, identity, epoch keys, and
explicit `--epoch` root-sealed files.

| Piece | Construction |
|---|---|
| Storage key | 256-bit random, with an 8-byte id and creation time, in a keyring inside the passphrase-wrapped flower (`storage.mjs`) |
| Per-file key | HKDF-SHA384(storage key, salt = 32 random bytes, info = `keyflower/v2/storage/file/<id>`); one AES-GCM key per file, so the random-nonce limit of a long-lived GCM key never applies |
| File format | `KFLW` version 2, header `{ suite, keyId, label, generation }`; body `fileSalt(32) ‖ nonce(12) ‖ tag(16) ‖ ct`; everything before the body is AAD |
| Rotation | `kf storage rotate` makes a new current key; the old one is retired but kept, so its files open until `kf reseal` moves them; `kf storage prune --force` then deletes it |
| Cryptoperiod | Default 365 days (NIST SP 800-57's term); `kf info` reports age and flags an expired key |
| Pollination | Both flowers derive the same storage key and id from the shared root (`storage/pair/id`, `storage/pair/key`), so files either seals open on both, even after either grows |
| Picture key (`kf pair`) | Both sides derive a 256-bit key from the online handshake's shared root: HKDF-SHA384(root, info = `picture/pair/key`), kept in the same keyring under `pictures`. Used only for hidden bouquets (preview, not audited). It is not a storage key, so pairing online shares no files |
| Seed packet | A picture key drawn as a stall of 7 bouquets of 7 stems: 256 key bits + a 32-bit check value HKDF(key, `stego/seed/v1/check`), 48 bits per bouquet, and one XOR parity bouquet. It is the key in the clear, not an encryption of it: whoever sees the picture has the key |
| Bouquet log | `kf bouquet serve` seals each agent call with AES-256-GCM under a random 256-bit key in the keyring (`logKey`, never rotated), random 96-bit nonce, AAD = label, line number and a digest of the previous line. Edits, reordering and missing lines are detected; lines cut from the end are not |
| Epoch-bound files | `kf encrypt --epoch` seals under the ratcheting root (version 2 header without `keyId`, authenticated AAD) so `kf grow` permanently locks out disposable task/tenant artifacts |

**Trade-off, stated plainly.** Storage-keyed files lose forward secrecy against
someone who steals the flower file *and* its passphrase: the keyring is in
there. That is the price of not losing your own data. Sessions and `--epoch`
artifacts keep forward secrecy through the ratcheting/living root. Milestone L4
(§11) adds optional device hardware binding so a copied flower file plus
passphrase cannot be opened on another machine.

Root-sealed files (v1, pre-L2 v2, and `--epoch` v2 with no `keyId`) open until
the flower grows past them; `kf reseal` moves them onto the current storage key.

---

## 10. Automatic migration (living-flower milestone L3)

**What a migrant is.** One step of the KEM double ratchet between two
pollinated flowers (§7, RATCHET-DESIGN.md): ML-KEM-1024 encapsulation to the
peer's latest ratchet key, wrapped as `{ v, kind: "migrant", msg, sig }` where
`sig` is the sender's ML-DSA-87 signature over `keyflower/v2/migrant\n` +
canonical JSON of the rest. The receiver checks it against the identity pinned
from the peer's verified pollen. About 10 KB per migrant as JSON.

**Why on a timer.** Post-compromise security only kicks in when the session
takes fresh KEM steps. Migrating every interval (default 60 s), with or without
messages, bounds how long a full state theft stays useful: the thief can follow
until the robbed side takes its next step with a keypair the thief never saw
and the peer answers it: one round, about two intervals (`node migration.mjs`,
test 3).

**Turn-taking.** This KEM ratchet keeps only its current keypair, so the two
sides must never step at once. A side steps only on its turn (after hearing
from the peer). If its migrant seems lost it re-sends in the same chain, with no
new step, which is always safe. Which side starts is decided by comparing
identity keys.

**Living flowers.** After each step both ends derive the same export key
(`export/living`, domain-separated from message keys) and fold it into their
living flower's root next to its own random tap.

**Transports.** In memory (tests) and file drop: signed, encrypted JSON files,
mode 0600, written atomically into the peer's inbox folder, which can be any
shared or synced directory. Network transports (`tunnel/net-transport.mjs`)
handle interactive streams separately.

**Limits.** An attacker who holds the stolen identity key and is actively in
the middle during the window can keep impersonating; the window closes only if
the real peers' migrants get through. Signing every migrant (4,627 bytes) is a
deliberate choice for a low-frequency channel; interactive tunnel/chat traffic
does not sign per message.

---

## 11. Hardware binding (living-flower milestone L4)

**Goal.** By default a flower file is a passphrase-wrapped keyfile (§3.2):
anyone who copies the file *and* knows the passphrase can open it on any
machine. Hardware binding (`src/hwkey.mjs`, `kf plant --bind`, `kf bind`,
`kf unbind`) adds an inner device lock so a flower file is **bound to its
device**: copying the file and passphrase to another machine fails with a
clear hardware error rather than `"wrong passphrase"`.

| Piece | Construction |
|---|---|
| Outer layer | Unchanged suite v2 passphrase wrap (`kf2:`, PBKDF2-HMAC-SHA384 + AES-256-GCM with header AAD) |
| Inner layer | Random 256-bit key-encryption key (KEK) held by device hardware; wraps `{ rootKey, identityPriv, storage }` under AES-256-GCM (`src/suite.mjs` `seal`/`open`) with fresh 12-byte nonce per save |
| Inner AAD | `keyflower/v2/hw\n` + canonical JSON of `{ v, label, seed, generation, pub, provider, handle }`, binding the wrapped secrets to that flower and provider handle |
| Payload layout | When bound, `storage`, `identity.priv`, and `rootKey` are absent from the outer JSON payload and live only inside `hw.blob`; `hw` carries `{ provider, handle, blob }` |
| Linux TPM 2.0 (`tpm2`) | Talks to `/dev/tpmrm0` via `tpm2-tools` (`tpm2_createprimary`, `tpm2_create`, `tpm2_load`, `tpm2_unseal`). Deterministic Owner-hierarchy storage parent requiring 256-bit AES symmetric wrapping (`aes256cfb`, from `src/suite.mjs` `TPM_PARENT_PROFILES`; SHA-384 preferred and required in CNSA-only mode; never downgrades to AES-128). Sealed child uses `fixedtpm\|fixedparent\|userwithauth` (non-duplicable). The 32-byte KEK is passed only on stdin and read only from stdout (never argv or temp files). Non-PCR-bound by default (survives BIOS/kernel updates while staying bound to this TPM chip). |
| Mock provider (`mock`) | Software-only provider for CI and tests (`--provider mock`), explicitly labelled **not hardware-bound**; never selected by default |
| Recovery | Optional explicit offline passphrase-only copy via `--recovery <file>` (mode `0600`), plus `kf unbind` while on the bound device. No recovery copy is written unless requested. |

**Why TPM 2.0 local sealing aligns with the post-quantum posture.** For local
`TPM2_Create` / `TPM2_Load` / `TPM2_Unseal`, the TPM encrypts the sealed KEK's
private blob using a symmetric key derived from the storage parent's internal
`seedValue` (protected by the parent's `aes256cfb` symmetric cipher and HMAC),
not under RSA/ECC asymmetric encryption.

**Honest limits (not "unclonable").** Hardware binding stops offline copying of
a flower file + passphrase to another machine. It does **not** defend against
active malware running on the *same* booted device as the user (if an attacker
controls the host and captures the passphrase, they can ask the local TPM to
unseal). Hardware binding applies only to suite v2 flowers; the in-memory
living root (`living.mjs`) never touches disk and is unaffected. Losing the
bound device (or clearing the TPM) permanently loses access unless an offline
`--recovery` copy was saved beforehand.

---

## 12. Gardens & multi-operator MCP/tunnel isolation (living-flower milestones L6–L7)

**Goal.** Coordinate multiple isolated `LivingFlower` instances (`garden.mjs`,
`kf garden`) under one lifecycle: per-tenant / per-task flower plots, optional
per-plot operator passphrases (`--own-passphrase`, `kf garden passwd`), multi-peer
L3 migration topologies (`ring`, `star`, `mesh`, or explicit links), garden-backed
`kf tunnel` / `kf mcp` endpoints with domain-separated tunnel roots, live
deny-by-default MCP policy sync on `kf garden retire`, aggregated L2/L5 storage
cryptoperiod wilting alerts, and clean single-plot or whole-garden RAM wipes.

| Piece | Construction |
|---|---|
| Plot isolation | Each plot is a full suite v2 flower (`plots/<name>.flower`, mode `0600`) with its own ML-DSA-87 identity, living root, and L2 storage keyring (optionally L4 TPM-bound). |
| Per-plot passphrases (L7) | Plots may share one garden passphrase (L6) or use independent operator passphrases (`kf garden plant --own-passphrase`, `kf garden passwd <plot>`, `KEYFLOWER_PLOT_PASSPHRASE_<PLOT>`). Each local edge `(A, B)` writes per-plot isolated endpoint files (`edges/<edgeId>.<a>.link` sealed under `A`'s passphrase, `edges/<edgeId>.<b>.link` sealed under `B`'s passphrase, mode `0600`) containing ONLY that plot's `ownPrekey` + `sharedRoot` + the peer's public signed `peerBundle`. When plots have distinct passphrases and no shared garden secret, no combined `edges/<edgeId>.link` is written. |
| Pairwise edge independence | Each migration link `(A, B)` mints fresh per-edge ML-KEM-1024 prekeys (`responderPrekey`) and derives its own pairwise `sharedRoot` via `deriveSharedRoot` from the two verified ML-DSA-87 signed pollen grains (with embedded prekey bundles), without mutating either plot's personal root or sharing tenant storage keyrings. A third plot `C` in the same garden cannot decrypt or forge `A <-> B` migrants. |
| Garden-backed tunnel root (L7) | `openGardenTunnelEndpoint` derives a domain-separated 32-byte `tunnelRoot` via `HKDF-SHA384(ikm=edge.sharedRoot, salt="keyflower/garden-tunnel/v1", info="keyflower/v2/edge:<edgeId>")` so L7 `kf tunnel` / `kf mcp` double ratchets are cryptographically independent from L3 `Migration` ratchets sharing the same edge. `kf tunnel` / `kf mcp --garden DIR --plot A --peer B` unlocks ONLY plot `A`, auto-pins the peer's verified ML-DSA-87 fingerprint, and stores sessions under `sessions/<A>--<B>.session` (`0600`). |
| Live MCP policy sync (L7) | `kf garden policy grant|revoke|sync|show` manages deny-by-default `<garden>/policy.json` (`0600`, atomic writes via `writeAtomic`). `kf mcp serve|connect` loads policies via `loadLivePolicyFile`, which checks `statSync` (`ino`, `size`, `mtimeMs`) on `authorize()` and fails closed on corrupt/unreadable reloads. `kf garden retire <plot>` scrubs all edge endpoints and garden-managed sessions for `<plot>` and atomically revokes its ML-DSA-87 identity (plus orphaned external peer identities) from `<garden>/policy.json` and any explicit `--policy` files, causing already-running MCP tunnels to deny the retired peer on its very next JSON-RPC call. |
| On-disk workspace | Directory mode `0700`. `garden.json` (`0600`) holds strictly PUBLIC metadata (names, tenant/task labels, `ownPassphrase` flag, policy pointer, identity fingerprints, public 16-byte `view()` tags, storage creation timestamps, and edge topology; zero secrets). Secrets live exclusively in `plots/<name>.flower`, `edges/*.link`, and `sessions/*.session`. |
| RAM-only runtime | `Garden` (`garden.mjs`) refuses `JSON.stringify` (`toJSON()` throws); `stop()` stops all migration timers, closes transports, and calls `LivingFlower.stop()` on every plot. `retirePlot(name)` / `kf garden retire <name> [--scrub]` stops and removes only the links touching `<name>`, advances its task epoch (`rotateTaskEpoch`), scrubs `.link` / `.session` files (and optionally `plots/<name>.flower`), and leaves sibling plots and unrelated edges running untouched. |
| Public multi-flower viewer | `site/flowers/lib/garden-view.mjs` + `site/setup/garden.html` render only public `view()` tags, storage health ratios, and topology edges (`setup/garden.html#g=...`); no keys or passphrases ever enter the browser. |

**Honest limits.** Even with per-plot passphrases, running multiple plots inside
one `kf garden live` process provides cryptographic key separation and clean
per-plot retirement, not OS-process or memory-address-space isolation; for strict
OS isolation, run each operator's `kf tunnel` / `kf mcp` endpoint in its own
process/container (which only requires that plot's passphrase and isolated
endpoint link). Pairwise migration and garden-backed tunnels inherit the same
unaudited-ratchet and same-host active-malware boundaries documented in §10 and
§11.

---

## 13. Quantum-resistant peer identity & pinning (ID1–ID5 shipped)

**Goal.** Separate public post-quantum peer identity from secret `pollen`
exchange (`0600`) by building a zero-dependency ML-DSA-87 identity card, local
pinning store, detached artifact signing, nonce-bound challenge-response proof
of possession, and signed revocation/rotation layer on top of suite v2's
existing ML-DSA-87 identity keypair (`ID-DESIGN.md`).

**Signature domain-separation registry (all 23 ML-DSA-87 signatures sign
`UTF-8("<prefix>\n" + <payload>)` or `<prefix>\n || <fixed binary fields>` for Avalanche L1 precompile auth; canonical mirror in `CRYPTO-INVENTORY.md` §3.1):**

| Prefix | Payload | Status | Module |
|---|---|---|---|
| `keyflower/v2/pollen\n` | `canonical(body)` | Shipped | `keyflower.mjs` |
| `keyflower/v2/migrant\n` | `canonical(body)` | Shipped | `migration.mjs` |
| `keyflower/v2/release\n` | `<sha384-hex>` | Shipped | `scripts/release.mjs` |
| `keyflower/ratchet/v2/prekey\n` | `canonical(body)` | Shipped | `ratchet.mjs` |
| `keyflower/ratchet/v2/rekey\n` | `canonical(body)` | Shipped | `tunnel/reliable-frame.mjs` |
| `keyflower/v2/id-card\n` | `canonical(body)` | Shipped (ID1) | `identity.mjs` |
| `keyflower/v2/id-sign\n` | `canonical(body)` | Shipped (ID3) | `identity.mjs` |
| `keyflower/v2/id-proof\n` | `canonical(body)` | Shipped (ID4) | `identity.mjs` |
| `keyflower/v2/id-revoke\n` | `canonical(body)` | Shipped (ID5) | `identity.mjs` |
| `keyflower/v2/id-rotate-old\n` | `canonical(body)` | Shipped (ID5) | `identity.mjs` |
| `keyflower/v2/id-rotate-new\n` | `canonical(body)` | Shipped (ID5) | `identity.mjs` |
| `keyflower/v2/online-hello\n` | `canonical(body)` | Shipped (`v0.3.0`) | `handshake.mjs` |
| `keyflower/v2/online-accept\n` | `canonical(body)` | Shipped (`v0.3.0`) | `handshake.mjs` |
| `keyflower/v2/online-confirm\n` | `canonical(body)` | Shipped (`v0.3.0`) | `handshake.mjs` |
| `keyflower/v2/erc3643-intent\n` | `canonical(body)` | Preview (`v0.4.0`) | `agent/erc3643.mjs` |
| `keyflower/v2/erc3643-approval\n` | `canonical(body)` | Preview (`v0.4.0`) | `agent/erc3643.mjs` |
| `keyflower/v2/erc3643-l1-intent\n` | `intentId (32B) \|\| operator (20B) \|\| pqFp (16B)` | Preview (`v0.4.0`) | `agent/erc3643.mjs` |
| `keyflower/v2/erc3643-l1-approval\n` | `approvalDigest (32B) \|\| guardian (20B) \|\| pqFp (16B)` | Preview (`v0.4.0`) | `agent/erc3643.mjs` |
| `keyflower/v2/agent-spend\n` | `canonical(body)` | Preview (`v0.4.0`) | `agent/wallet.mjs` |
| `keyflower/v2/agent-spend-approval\n` | `canonical(body)` | Preview (`v0.4.0`) | `agent/wallet.mjs` |
| `keyflower/v2/stego-pack\n` | `canonical(body)` | Preview (`v0.4.0`) | `pack-signature.mjs` |
| `keyflower/ratchet/v2/first-message\n` | `canonical(body)` | Shipped (`v0.4.0`) | `ratchet.mjs` |
| `keyflower/v2/relay-claim\n` | `canonical(body)` | Shipped (`v0.4.0`) | `tunnel/relay-claim.mjs` |

**Invariants locked by ID0 (`ID-DESIGN.md`):**
- **Suite v2+ only:** Requires `s.sig` (`ML-DSA-87` + `SHA-384`); legacy suite
  v1 flowers have no identity key and are refused cleanly.
- **Zero-secret public cards (ID1):** `*.id.json` (`0644`) carries only the ML-DSA-87
  SPKI public key and public metadata (never `rootKey`, `genome`, `storage`,
  `priv`, `hw`, `prekey`, or `sharedRoot`), keeping public identity completely
  separate from secret `pollen`.
- **Local trust store & `@alias` pinning (ID2):** `<KEYFLOWER_HOME>/trusted.json`
  (`0600`, atomic writes via `src/fs.mjs`, 2 MiB pre-`JSON.parse` ceiling,
  `--trust-store` override) pins verified identity cards under strict aliases
  with canonical scopes (`pollen`, `tunnel`, `sign`, `auth`), optional expiry,
  key-type and fingerprint-consistency checks on load, and silent-TOFU refusal
  (overwriting an existing alias with a different key requires `--force` or an
  ID5 rotation certificate). Resolving `--expect @<alias>` enforces the caller's
  required scope (`kf pollinate`/`kf garden link` → `pollen`;
  `kf chat`/`kf tunnel`/`kf mcp`/`kf live` → `tunnel`; `kf id verify` → `sign`;
  `kf id verify-proof` → `auth`) and full SPKI public-key equality, failing
  closed on unknown, out-of-scope, expired, or tampered entries.
- **Detached artifact signatures (ID3):** `*.kfsig` (`0644`, atomic writes,
  32 KiB pre-`JSON.parse` ceiling) binds a suite SHA-384 payload digest
  (buffered or streaming via `src/suite.mjs` `createHasher`) and a mandatory
  printable-ASCII `context` (`1..128` chars, default `"file"`) under domain
  `keyflower/v2/id-sign\n`. Verifiers (`kf id verify <file|-> --sig <file.kfsig|->`)
  recompute the payload digest, check exact `context` equality, reject
  cross-domain/key-substituted/redundant-fingerprint/secret-leaking artifacts,
  enforce `--expect <fpr|@alias>` (`sign` scope), and support L4 TPM-bound
  flowers. `scripts/release.mjs` (`keyflower/v2/release\n`) remains untouched.
- **Challenge-response proof of possession (ID4):** `createChallenge` /
  `proveChallenge` / `verifyChallengeProof` and stateful
  `createChallengeVerifier` (`kf id challenge|prove|verify-proof`) prove live
  possession of a suite v2 ML-DSA-87 identity under domain
  `keyflower/v2/id-proof\n` (`*.challenge.json` max 16 KiB, `*.proof.json` max
  32 KiB, `0644`/transient). Each challenge mints a 32-byte CSPRNG nonce (64
  lowercase hex chars), enforces bounded `1s..300s` TTL (default `60s`, default
  `30s` clock skew), requires an exact `audience` match (relay defense), and
  supports optional channel `binding` (e.g. outer TLS exporter).
  `createChallengeVerifier` enforces single-use nonce consumption (deleting
  each nonce immediately on first valid verification, refusing forged proofs
  without burning pending nonces, and sweeping expired entries), while
  `kf id verify-proof --expect @alias` enforces the `auth` trust-store scope
  and L4 TPM-bound flowers prove seamlessly.
- **Revocation certificates, dual-signed rotation & local fail-closed CRL (ID5):**
  - *Revocation tombstones (`*.revoke.json`, max 32 KiB):* `createRevocationCert` /
    `verifyRevocationCert` (`kf id revoke [--prepare]`, `kf id crl verify`) sign
    under `keyflower/v2/id-revoke\n` with allowed reasons `compromised`,
    `retired`, `superseded`, or `unspecified`. `--prepare -o <file>` writes mode
    `0600` for offline safekeeping so an owner can publish a valid revocation
    even if the host or TPM is lost.
  - *Dual-signed key rotation (`*.rotate.json`, max 64 KiB, `0644`):*
    `createRotationCert` / `verifyRotationCert` (`kf id rotate`, `kf id verify-rotation`)
    require distinct `oldIdentity !== newIdentity` and bind `oldSig` under
    `keyflower/v2/id-rotate-old\n` and `newSig` under `keyflower/v2/id-rotate-new\n`
    so role signatures can never be swapped. Valid rotation certificates update
    pinned aliases in `trusted.json` without `--force` (`kf id trust <alias> [card] --rotation <cert>`
    / `rotateTrustedPeer`).
  - *Fail-closed local CRL (`<KEYFLOWER_HOME>/revoked.json`, mode `0600`, atomic,
    max 2 MiB):* `loadCrl` / `saveCrl` / `importRevocation` (`kf id crl import|list|check`)
    store and cryptographically re-verify every signed revocation certificate on
    load (refusing forged entries or reason downgrades). `"compromised"`
    tombstones can never be downgraded and invalidate any rotation certificate
    signed by that compromised key; revoked fingerprints override `trusted.json`,
    `garden.json`, and `--expect` across `kf id verify`, `kf id verify-proof`,
    `kf id trust`, `kf pollinate`, `kf pair`, `kf chat start`, `kf live`,
    `kf tunnel`, `kf mcp`, and `kf garden link`.
  - *L7 garden bridge:* `kf garden retire <plot> --emit-revocation <file>`
    (`retireInGarden`) signs and writes a revocation tombstone before rotating or
    scrubbing `plots/<plot>.flower`, so offline peers outside the garden can
    import it into their local CRL.
- **Canonical fingerprint & injective JSON:** Fingerprints are always recomputed
  from `identity` via `src/suite.mjs` `fingerprint()`; all signed payloads use
  injective `canonical(body)` with pre-`JSON.parse` byte ceilings and
  prototype-pollution guards.
- **Honest non-goals:** This is local-first post-quantum peer identity, not
  web login/SSO (OIDC/SAML/OAuth2), not WebAuthn/FIDO2, and not a global CA/PKI.
  It inherits KEYflower's keyfile / host-RAM boundary (§3.4, §11).

---

## 14. Online Agent Handshake & Zero-Trust Relay (`handshake.mjs`, `tunnel/relay-*.mjs`)

Secret `0600` pollen grains (`*.pollen`) are designed for offline/air-gapped
exchange (QR, acoustic GGwave, USB) and must **never** be transmitted over an
untrusted network or public relay. For online agents behind NAT/firewalls,
KEYflower provides a mutually authenticated 3-message ephemeral ML-KEM-1024
handshake (`handshake.mjs`, `kf pair`) over a stateless blind WebSocket
rendezvous relay (`tunnel/relay-server.mjs`, `tunnel/relay-transport.mjs`):

- **Three dedicated ML-DSA-87 signature domains** (disjoint from all 11
  existing domains in §13 / `ID-DESIGN.md`): `keyflower/v2/online-hello\n`,
  `keyflower/v2/online-accept\n`, and `keyflower/v2/online-confirm\n`.
- **Mutual post-quantum forward secrecy:** both initiator and responder
  contribute fresh ephemeral ML-KEM-1024 shared secrets (`ss1 || ss2`, plus
  optional ephemeral X25519 `|| dhSS` under `--hybrid` with strict downgrade
  refusal) salted with the full SHA-384 transcript hash into HKDF-SHA384 to
  derive the initial ratchet `sharedRoot` and explicit constant-time key
  confirmation tag (`confirmTag`). Ephemeral secrets are wiped immediately on
  completion.
- **Fail-closed pinning & CRL:** both sides require `--expect <FPR|@alias>`
  (no silent TOFU) and re-check the local CRL (`revoked.json`) before accepting
  any peer identity.
- **Blind relay boundary:** the relay sees only opaque room IDs (obscured via
  `--room auto` -> `deriveRelayRoom()`), timing, and frame sizes (use
  `--pad-bucket` to quantize plaintext length). It holds zero keys, sees zero
  plaintext, and cannot impersonate or MITM pinned peers.
- **Honest status:** like `ratchet.mjs`, `handshake.mjs` implements a standard
  authenticated KEM key-exchange pattern over OpenSSL 3.5's vetted primitives
  and awaits independent third-party cryptographic review (Gate 1).
