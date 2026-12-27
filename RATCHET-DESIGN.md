# 🌼 KEYflower: self-healing ratchet design memo

_2026-12-02. Design-first, per the backlog. Implementation lands in `ratchet.mjs`._

## 1. What we have, and the gap

KEYflower's `grow` is a **single symmetric KDF ratchet**: the root key advances
one-way via HKDF, so a snapshot of the flower can't derive any *past* key. That
is **forward secrecy (FS)**, and it is all we have today.

What it is NOT is **post-compromise security (PCS)**, the "self-healing"
property. If an attacker steals the live flower state, the one-way chain does not
help: in a two-party conversation each side must fold in the *same* fresh entropy
to stay in sync, and `grow`'s local `randomBytes` taps can't be reproduced by the
peer, so they can't be used to re-key a shared session. There is no in-band way
for the two sides to inject fresh, attacker-unknown secrecy and recover. That is
exactly the gap a **double ratchet** closes.

The goal of this milestone: after a full state compromise, once both parties
exchange one more round of fresh key material, the attacker is **locked back
out**: security heals.

## 2. The hard constraint, and why it forces a KEM

A classic Signal double ratchet gets its self-healing from a **Diffie–Hellman
ratchet**: each side periodically ships a new DH public key, both recompute a
shared secret, and that fresh secret re-seeds the root chain. DH is the natural
fit because it is *symmetric in roles*: both sides derive the same secret from
their own private key and the other's public key.

**We cannot use X25519 (or any classical DH/ECDH).** CRYPTO.md §4/§7 stakes the
whole post-quantum claim on there being *no Shor-breakable public-key trapdoor
anywhere in the scheme*. A DH ratchet would reintroduce exactly that trapdoor and
silently void the claim: a store-now-decrypt-later adversary with a quantum
computer could break every ratchet step retroactively.

So the asymmetric step must be **post-quantum**. Two honest options:

| Option | In-band self-healing? | New dependency? | Verdict |
|---|---|---|---|
| **Out-of-band re-pollination** (symmetric only) | No, manual, needs a fresh out-of-band pollen each heal | None | Already possible today via `pollinate`; not a *protocol*, and not automatic. Keep as the manual fallback. |
| **KEM ratchet (ML-KEM)** | **Yes**: a KEM public key + ciphertext ride in the message header | **None, native in Node** | **Chosen.** |

A purely symmetric scheme *cannot* give in-band PCS over a public channel: the
attacker who holds your state sees everything you send, so recovery has to come
from key material they can't derive, which is what public-key (here, a KEM)
buys. Hence a KEM is not a nicety, it is the minimum.

### Hybrid (X25519 + ML-KEM): available, opt-in, not the default

Apple PQ3 and Signal's PQXDH use a **hybrid** so a future break of the ML-KEM
*implementation* still leaves classical security standing. Hybrid does **not**
void our PQ claim (security is the max of the two legs). The **default stays pure
ML-KEM** because KEYflower's identity is "no DH anywhere, so the PQ argument needs
no asterisk," and FIPS 203 is a standardized, vetted primitive shipped by OpenSSL.

The hybrid is now **implemented as an explicit opt-in** (`kf chat start --hybrid`,
or `responderPrekey(.., { hybrid:true })`). Each root step folds a fresh X25519
ECDH secret in alongside the ML-KEM secret, by **concatenation** into the root
HKDF (`ikm = kem_ss || dh_ss`), **never XOR**. Both ends agree on hybrid over the
responder's **ML-DSA-87-signed prekey bundle** (the `hybrid` flag and the X25519
prekey ride inside the signed body), so a downgrade or a swapped X25519 key is
caught. A hybrid receiver refuses a step with no X25519 key, so there is no silent
fall-back to KEM-only. When hybrid is off the wire is byte-for-byte unchanged.
X25519 is not a CNSA 2.0 algorithm, so it is the one classical primitive in the
codebase and lives, like every algorithm name, only in `src/suite.mjs`.

## 3. The enabling finding: ML-KEM is native in Node 24

No "roll your own," no third-party PQ library. Verified on this machine:

```
node v24.22.3  ·  openssl 3.5.9
crypto.generateKeyPairSync("ml-kem-768")  → OK   (also 512 / 1024)
crypto.encapsulate(publicKey)   → { sharedKey: 32B, ciphertext: 1088B }   (1024: 1568B)
crypto.decapsulate(privateKey, ciphertext) → 32B   (matches)
wrong-key decapsulate → different secret (IND-CCA implicit rejection, no throw)
SPKI-DER public key round-trips over the wire and still encapsulates
```

**Parameter choice (updated 2026-12-03): ML-KEM-1024** (NIST security category 5,
~AES-256) in suite v2. The first cut used ML-KEM-768 (category 3), the common
default in Signal, TLS and Apple PQ3. NSA's CNSA 2.0 accepts only ML-KEM-1024 at
every classification level, and its Dec 2, 2026 guidance says to move now, so
v2 uses 1024. Suite v1 sessions keep ML-KEM-768 for compatibility; the two never
interoperate (a v2 session refuses a v1 message and refuses to encapsulate to a
768 key). Cost: the public key grows 1184 → 1568 bytes and the ciphertext
1088 → 1568 bytes. The primitive stays vetted and
standardized, same discipline as the rest of the scheme (HKDF-SHA384 in v2 +
AES-256-GCM underneath, novel key *management* only).

## 4. The protocol (KEM double ratchet)

Two intertwined ratchets, exactly as in Signal, with the DH step KEM-ified:

**Symmetric chain ratchet (per message → forward secrecy).** Each direction has a
chain key `CK`. Every message advances it: `mk = HKDF(CK, "msg")`,
`CK' = HKDF(CK, "chain")`. `mk` is used once; losing the flower can't recover a
spent `mk`. Cheap: no KEM on same-direction messages.

**KEM root ratchet (per direction change → post-compromise security).** When the
conversation turns around, the sender does one ML-KEM encapsulation to the peer's
current ratchet public key and re-seeds the root chain:

```
rootKDF(RK, ss):  okm = HKDF(ikm = ss, salt = RK, info = "root", 64)
                  RK' = okm[0:32] ;  CK = okm[32:64]
```

Trace (Alice initiates; Bob published prekey `pkB0` with his pollen, out-of-band):

```
Alice→Bob step:  (ss, ct) = encapsulate(pkB0)
                 (RK, CKs) = rootKDF(RK, ss)
                 fresh (pkA1, skA1);   header carries { pkA1, ct }
Bob receives:    ss = decapsulate(skB0, ct)             # Bob still holds skB0
                 (RK, CKr) = rootKDF(RK, ss)            # == Alice's CKs
                 store peerPub = pkA1
Bob→Alice step:  (ss2, ct2) = encapsulate(pkA1)
                 (RK, CKs) = rootKDF(RK, ss2)
                 fresh (pkB1, skB1);   header carries { pkB1, ct2 }
Alice receives:  ss2 = decapsulate(skA1, ct2); (RK, CKr)=rootKDF(RK,ss2); peerPub=pkB1
```

**Invariant:** when you take a sending step you encapsulate to the peer's
*latest* published key and publish a *fresh* keypair whose private half you keep;
the peer decapsulates the next step with the private half of the key it last
published. The **ML-KEM encapsulation happens only on direction changes** (the
expensive operation, once per turn); same-direction messages just advance the
cheap symmetric chain. The resulting public key + ciphertext are then carried on
*every* message of that chain (~4.2 KB of base64 header in v2, ~3 KB in v1), not only the first, so any
surviving message can drive the receiver's step and reordering/small losses within
a chain stay decryptable. It is the encapsulation cost we save by only stepping on
a turn, not the header bytes.

**Initial root.** Comes from one of three post-quantum bootstraps: (1) air-gapped
out-of-band `pollinate` (with the responder's signed prekey bundle), (2) the
online mutually authenticated 3-message ephemeral ML-KEM-1024 handshake
(`handshake.mjs`, `kf pair`) over a blind relay, or (3) an L7 garden pairwise
edge (`deriveGardenTunnelRoot`). None rely on classical Diffie-Hellman.

**Binding & nonces.** The header `{ pub, ct, pn, n }` is fed as AES-256-GCM
AAD, so tampering with it fails the tag. Per-message AEAD key+nonce are both
derived from the unique `mk` (`HKDF(mk, "aead", 44)` → 32-byte key ‖ 12-byte
nonce), so the (key, nonce) pair is unique by construction: no nonce-reuse risk.

**Out of order.** A bounded skipped-message-key cache lets normal reordering and
small gaps within a chain decrypt. Documented limits below.

## 5. Honest Caveats & Threat Boundaries

`ratchet.mjs` implements a well-known cryptographic pattern (a symmetric
per-message hash ratchet combined with an asymmetric KEM root ratchet), using
standard primitives from Node 24 / OpenSSL 3.5 (`ML-KEM-1024`, `ML-DSA-87`,
`HKDF-SHA384`, `AES-256-GCM`, and opt-in `X25519`). It has **not** undergone an
independent cryptographic audit or formal verification. This section is the
source of truth; the matching boundaries in CRYPTO.md §3/§4 and the README are
derived from it.

### What this ratchet guarantees (assuming sound endpoints & verified keys)

- **Forward secrecy per message.** Each message key is derived via one-way
  `HKDF` and immediately replaced by the next chain key (`chainKDF`). Once a
  message is sent or decrypted and its key discarded, compromising the current
  session state cannot decrypt past messages.
- **Post-compromise security (self-healing) on direction changes.** If an
  attacker snapshots a party's full live session state at time *t*, one clean
  round-trip (`sendStep` → `recvStep` → `sendStep`) folds fresh `ML-KEM` (and, in
  hybrid mode, `X25519`) shared secrets into the root chain via `rootKDF`,
  locking out the passive snapshot.
- **Authenticated headers & downgrade resistance.** Every message header (`v`,
  `pub`, `ct`, `pn`, `n`, and `dh` when hybrid is active) is bound as AEAD
  additional authenticated data (`AAD`). Suite mismatches, missing KEM/DH
  material, and altered headers cause `ratchetDecrypt` to throw before returning
  plaintext.
- **Post-quantum key establishment by default.** Suite v2 uses `ML-KEM-1024`
  (FIPS 203) and `ML-DSA-87` (FIPS 204) with no classical Diffie-Hellman or ECC
  dependency. Opt-in `--hybrid` mode concatenates an `X25519` shared secret
  alongside the `ML-KEM-1024` secret (`ikm = kem_ss || dh_ss`), preserving the
  post-quantum guarantee while adding classical defense-in-depth.

### What it does NOT protect against (explicit boundaries)

- **Continuous or active-MITM state compromise.** Post-compromise security is not
  instantaneous. Healing requires a full direction change using fresh KEM
  keypairs the attacker never observed. An attacker who continuously exfiltrates
  state on every turn, or who holds a compromised endpoint and actively injects
  forged KEM steps, prevents recovery.
- **Whole-chain loss on raw `ratchet.mjs` (recovered in M3 tunnels).** Because
  the KEM ciphertext rides on every message of a chain, *any* surviving message
  establishes the step, but on raw `ratchet.mjs` / `kf chat`, if *every*
  message of a new chain is dropped, the next chain can't be reached (the root
  never advances past it). For `kf tunnel` and `kf mcp`, M3
  `tunnel/reliable-frame.mjs` resolves this with AEAD-checkpointed unacked
  ciphertext replay and an ML-DSA-87 authenticated 3-way `rekey` past
  `MAX_SKIP`. The per-message header carries the full public key + ciphertext
  (~4.2 KB in v2), the price of that reordering robustness.
- **Unverified out-of-band identity.** In suite v2, `ML-DSA-87` signatures prove
  that a prekey bundle was not modified after signing, **not** who generated it.
  If the initiator does not pin the responder's identity fingerprint out-of-band
  (`--expect` / `peerIdentity`), an active attacker who controls initial invite
  delivery can substitute their own signed prekey bundle.
- **Who speaks first (0.4.0).** The shared root proves no identity: after an
  offline pairing it can be worked out from the two pollen grains. So the
  initiator signs its first ratchet key and KEM ciphertext, together with the
  responder's identity and prekey, under `keyflower/ratchet/v2/first-message`.
  The signature and its public key ride beside the header as `auth` on at most the
  first 16 messages, until the peer answers. A responder that was told whom to
  expect checks it before it decrypts anything. The same proof is required on a
  rekey `confirm`. It is in the clear, so whoever carries the first messages learns
  which identity starts the session, as with `kf pair` and rekeys. A peer older
  than 0.4.0 sends no proof and is refused unless `--allow-unpinned` is given; it
  ignores ours.
- **Repair (0.4.0).** A session keeps `repair = HKDF(sharedRoot, "repair")` from its
  start to its end. A rekey derives its root from that and a fresh salt, and then
  takes a normal first step to a fresh signed ML-KEM prekey. `repair` opens no
  message, so stealing it alone gives nothing; a repair also needs the peer's
  signature. It used to be the flower's own root, which only `kf pollinate` shares.
- **Unauthenticated skip-window CPU/memory probing (`MAX_SKIP`).** Header fields
  (`pn`, `n`) are authenticated via the AES-GCM tag *after* `skipRecv` advances
  the receiving chain. A network sender delivering forged packets with large `n`
  or `pn` values can force up to `MAX_SKIP` (1,024) HKDF derivations per packet
  before AEAD verification fails. The cap bounds it to a few milliseconds of CPU
  and a bounded cache; it is a minor DoS surface, not a confidentiality break.
  Stale/replayed numbers (`header.n < st.Nr`) are rejected up front without
  advancing the chain, and buffered skipped keys are zeroed/deleted only after
  AEAD authentication succeeds (so forged probes cannot evict valid skipped
  keys). Since 0.4.0 `ratchetDecrypt` works on a copy: a message that does not open
  leaves the session exactly as it was (SF-14). In tunnel deployments,
  `tunnel/net-transport.mjs` also disconnects and rate-limits offending peers.
- **Single conversation, single device.** No multi-device fan-out. Sessions
  **are** now persisted between CLI invocations (`session.mjs` seals the live
  ratchet to disk under the same passphrase envelope as a flower, mode `0600`),
  but there is no cross-device session sync or multi-party fan-out.
- **Metadata & traffic analysis.** On raw `ratchet.mjs` / `kf chat`, ciphertext
  lengths reflect plaintext lengths. On `kf tunnel` and `kf mcp`, optional
  fixed-bucket inner padding (`--pad-bucket <64..65536>`, `tunnel/padding.mjs`)
  quantizes plaintext length to bucket multiples. In all modes, ratchet headers
  expose key-rotation boundaries and message counters (`pn`, `n`) in the clear
  (authenticated as AAD, not encrypted).
- **At-rest & endpoint compromise.** Between CLI invocations, session state is
  stored on disk inside a passphrase-encrypted envelope (`0600`). Weak
  passphrases, malware, RAM scraping, or a compromised OS/Node runtime are out
  of scope.
- **FIPS 140-3 & formal certification.** Suite v2 aligns with CNSA 2.0 algorithm
  choices (`ML-KEM-1024`, `ML-DSA-87`, `SHA-384`, `AES-256`), but running on
  stock Node 24 does not provide a FIPS 140-3 validated cryptographic module.

### The PQ claim, stated precisely

By default ML-KEM and ML-DSA are the only public-key primitives, and both are
post-quantum; `HKDF`/`AES-GCM` are symmetric, so there is no Shor target anywhere.
With `--hybrid` on, `X25519` is added as a *strictly additive* classical leg
(concatenated, never XORed): it can only strengthen the root, because the ML-KEM
leg still carries the post-quantum claim on its own.

## 6. Scope, and what has shipped since

The first cut was `ratchet.mjs` standalone, importing only the suite layer
(keeping `keyflower.mjs` and its pinned KAT vectors untouched):
`init{Initiator,Responder}`, `ratchetEncrypt`, `ratchetDecrypt`, a bounded
skipped-key cache, and a self-test demonstrating a multi-turn conversation,
within-chain forward secrecy, **self-healing after a full state compromise**,
header/ciphertext tamper rejection, and out-of-order delivery.

Shipped since (all covered by `npm test`):

- **CLI wiring**: `kf chat start|send|recv|live` drive the ratchet from the
  terminal; the signed prekey is the invite and `--expect` pins the peer.
- **On-disk session persistence**: `session.mjs` seals the live session under
  the same passphrase envelope as a flower (`0600`), so a conversation survives
  across process invocations without desyncing the ratchet.
- **The X25519 + ML-KEM hybrid**: now an authenticated opt-in (§2), not a
  follow-up.
- **Out-of-band & online transports**: `site/setup/pair.html` (Animated QR
  fountain, serverless WebRTC LAN with SDP-over-QR, GGwave acoustic) +
  `kf pollen --prekey` for air-gapped setup; `handshake.mjs` (`kf pair`) +
  `tunnel/relay-server.mjs` (`kf relay serve`) for online agents behind NAT;
  M1–M5 tunnels (`kf tunnel`, `kf mcp`) with fast `kf2ckpt:` checkpoints, M3
  reliable reconnect/rekey, M5 `--pad-bucket` padding, and deny-by-default MCP
  policy.

**Still ahead (external gates, see `tunnel/PRODUCTION-GATES.md`):** independent
third-party cryptographic audit (Gate 1), real FIPS 140-3 OpenSSL host
validation (Gate 2), and operational key-hygiene sign-off (Gate 3). Multi-device
session fan-out/sync remains an explicit non-goal.
