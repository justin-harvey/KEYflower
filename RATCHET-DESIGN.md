# 🌼 KEYflower — self-healing ratchet design memo

_2026-12-02. Design-first, per the backlog. Implementation lands in `ratchet.mjs`._

## 1. What we have, and the gap

KEYflower's `grow` is a **single symmetric KDF ratchet**: the root key advances
one-way via HKDF, so a snapshot of the flower can't derive any *past* key. That
is **forward secrecy (FS)**, and it is all we have today.

What it is NOT is **post-compromise security (PCS)** — the "self-healing"
property. If an attacker steals the live flower state, the one-way chain does not
help: in a two-party conversation each side must fold in the *same* fresh entropy
to stay in sync, and `grow`'s local `randomBytes` taps can't be reproduced by the
peer, so they can't be used to re-key a shared session. There is no in-band way
for the two sides to inject fresh, attacker-unknown secrecy and recover. That is
exactly the gap a **double ratchet** closes.

The goal of this milestone: after a full state compromise, once both parties
exchange one more round of fresh key material, the attacker is **locked back
out** — security heals.

## 2. The hard constraint, and why it forces a KEM

A classic Signal double ratchet gets its self-healing from a **Diffie–Hellman
ratchet**: each side periodically ships a new DH public key, both recompute a
shared secret, and that fresh secret re-seeds the root chain. DH is the natural
fit because it is *symmetric in roles* — both sides derive the same secret from
their own private key and the other's public key.

**We cannot use X25519 (or any classical DH/ECDH).** CRYPTO.md §4/§7 stakes the
whole post-quantum claim on there being *no Shor-breakable public-key trapdoor
anywhere in the scheme*. A DH ratchet would reintroduce exactly that trapdoor and
silently void the claim — a store-now-decrypt-later adversary with a quantum
computer could break every ratchet step retroactively.

So the asymmetric step must be **post-quantum**. Two honest options:

| Option | In-band self-healing? | New dependency? | Verdict |
|---|---|---|---|
| **Out-of-band re-pollination** (symmetric only) | No — manual, needs a fresh out-of-band pollen each heal | None | Already possible today via `pollinate`; not a *protocol*, and not automatic. Keep as the manual fallback. |
| **KEM ratchet (ML-KEM)** | **Yes** — a KEM public key + ciphertext ride in the message header | **None — native in Node** | **Chosen.** |

A purely symmetric scheme *cannot* give in-band PCS over a public channel: the
attacker who holds your state sees everything you send, so recovery has to come
from key material they can't derive — which is what public-key (here, a KEM)
buys. Hence a KEM is not a nicety, it is the minimum.

### Why not hybrid (X25519 + ML-KEM)?

Apple PQ3 and Signal's PQXDH use a **hybrid** so a future break of the ML-KEM
*implementation* still leaves classical security standing. Hybrid would **not**
void our PQ claim (security is the max of the two legs). We still choose
**pure ML-KEM** because KEYflower's entire identity is "no DH anywhere, so the PQ
argument needs no asterisk," and FIPS 203 is a standardized, vetted primitive
shipped by OpenSSL. Hybrid is recorded as an explicit future hardening, not the
default. If adopted, combine the two secrets by concatenation into the root HKDF
(`ikm = kem_ss || dh_ss`), never XOR.

## 3. The enabling finding: ML-KEM is native in Node 24

No "roll your own," no third-party PQ library. Verified on this machine:

```
node v24.22.3  ·  openssl 3.5.9
crypto.generateKeyPairSync("ml-kem-768")  → OK   (also 512 / 1024)
crypto.encapsulate(publicKey)   → { sharedKey: 32B, ciphertext: 1088B }
crypto.decapsulate(privateKey, ciphertext) → 32B   (matches)
wrong-key decapsulate → different secret (IND-CCA implicit rejection, no throw)
SPKI-DER public key round-trips over the wire and still encapsulates
```

**Parameter choice: ML-KEM-768** (NIST security category 3, ~AES-192). It is the
widely-deployed default (Signal, TLS, Apple PQ3), and comfortably clears
KEYflower's stated ~128-bit post-quantum target. The primitive stays vetted and
standardized — same discipline as the rest of the scheme (HKDF-SHA256 +
AES-256-GCM underneath, novel key *management* only).

## 4. The protocol (KEM double ratchet)

Two intertwined ratchets, exactly as in Signal, with the DH step KEM-ified:

**Symmetric chain ratchet (per message → forward secrecy).** Each direction has a
chain key `CK`. Every message advances it: `mk = HKDF(CK, "msg")`,
`CK' = HKDF(CK, "chain")`. `mk` is used once; losing the flower can't recover a
spent `mk`. Cheap — no KEM on same-direction messages.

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
expensive operation, once per turn) — same-direction messages just advance the
cheap symmetric chain. The resulting public key + ciphertext are then carried on
*every* message of that chain (~3 KB of base64 header), not only the first, so any
surviving message can drive the receiver's step and reordering/small losses within
a chain stay decryptable. It is the encapsulation cost we save by only stepping on
a turn, not the header bytes.

**Initial root.** Comes from `pollinate` (symmetric, out-of-band, already PQ). The
responder's KEM prekey travels in the same out-of-band pollen. So the full
handshake still has **no online DH** — consistent with the existing story.

**Binding & nonces.** The header `{ pub, ct, pn, n }` is fed as AES-256-GCM
AAD, so tampering with it fails the tag. Per-message AEAD key+nonce are both
derived from the unique `mk` (`HKDF(mk, "aead", 44)` → 32-byte key ‖ 12-byte
nonce), so the (key, nonce) pair is unique by construction — no nonce-reuse risk.

**Out of order.** A bounded skipped-message-key cache lets normal reordering and
small gaps within a chain decrypt. Documented limits below.

## 5. Honest caveats (go verbatim into CRYPTO.md)

- **This is an implementation of a known pattern, not an audited protocol.** It
  faithfully follows the Signal double ratchet with a FIPS 203 ML-KEM step; it has
  **not** had formal analysis or third-party review. Don't protect lives with it.
- **PCS is not instant.** Healing takes effect only after a *direction change*
  whose KEM private key the attacker never held. A passive attacker who keeps
  re-stealing state each round never lets it heal (standard double-ratchet limit).
- **A whole chain can still be lost.** Because the KEM ciphertext rides on every
  message of a chain, *any* surviving message establishes the step — but if
  *every* message of a new chain is dropped, the next chain can't be reached (the
  root never advances past it). Real deployments resend / use sender-keys; out of
  scope. The per-message header carries the full public key + ciphertext (~3 KB),
  the price of that reordering robustness.
- **Single conversation, single device.** No multi-device fan-out, no session
  export/resumption across processes yet (state is in-memory). The skipped-key
  cache is bounded (default 1024) to cap a memory-exhaustion vector.
- **Metadata still leaks** (who talks to whom, when, message sizes). Unchanged.
- **The PQ claim stays unqualified.** ML-KEM is the only public-key primitive and
  it is post-quantum; HKDF/AES-GCM are symmetric. No Shor target anywhere.

## 6. Scope of the first cut

`ratchet.mjs`, standalone, importing only `node:crypto` (keeps `keyflower.mjs`
and its pinned KAT vectors untouched): `init{Initiator,Responder}`,
`ratchetEncrypt`, `ratchetDecrypt`, a bounded skipped-key cache, and a self-test
demonstrating a multi-turn conversation, within-chain forward secrecy,
**self-healing after a full state compromise**, header/ciphertext tamper
rejection, and out-of-order delivery. CLI wiring, on-disk session persistence,
QR transport, and the hybrid option are follow-ups (see BACKLOG).
