# 🌼 KEYflower

**A keystore you grow like a flower.**

KEYflower turns an ever-evolving artificial-life genome into **symmetric,
post-quantum key material**. You *plant* a flower, *grow* it over time, and each
message draws a fresh key from its current state. Two flowers can *pollinate*
out-of-band to share a secret. The genome is only the key *source and mixer* —
the cryptography underneath is boring and vetted: **HKDF-SHA256 + AES-256-GCM**,
never a home-rolled cipher.

```bash
node keyflower.mjs      # runs the 8-section self-test / demonstration
```

## The garden, at a glance

| Verb | What it does |
|---|---|
| `plant({ seed, entropy })` | Grow a new flower from a genome. `entropy` is the **secret**; `seed` only drives the (non-secret) dynamics. |
| `grow(flower, taps, n)` | Advance the flower `n` generations — the one-way **symmetric ratchet** (forward secrecy). |
| `encrypt` / `decrypt` | AES-256-GCM authenticated encryption with a per-message key. |
| `pollen(flower)` | Export this flower's pollen (a serialized genome) to hand to a peer. |
| `pollinate(flower, own, peer)` | Agree a shared root from two pollen grains — **out-of-band key agreement, no Diffie-Hellman** (so it stays post-quantum). |
| `growFromSim(flower, world, …)` | Grow a flower in a live simulation garden; incoming pollen is the secret tap. |
| `backup` / `restore` | Press a flower to a passphrase-sealed blob (scrypt + AES-GCM) and revive it later. |

## Why post-quantum?

Because it is **symmetric**, not because it is "physical" (it's a file — it can be
copied). There is no RSA/ECC/DH trapdoor for Shor's algorithm to break, and
Grover's only halves a symmetric key's strength, so 256-bit keys keep ~128-bit
post-quantum security. **Key agreement is done out-of-band on purpose** so there
is no DH transcript to harvest-now-decrypt-later.

## Two lessons baked in

1. **The dynamics are a mixer, not a secret.** The whole chaotic growth
   trajectory is a deterministic function of the seed — worth **0 bits of key**.
   The secret is the *entropy taps* folded in (CSPRNG, pollination, timing). A
   seed-replay attacker regrows the exact genome and still can't decrypt.
2. **Never slice the raw weights.** The genome is structured and leaks across
   slices; keys come from an HKDF expansion that measures as full entropy.

The self-test demonstrates both, plus tamper rejection, forward secrecy,
pollination, and pressing/reviving.

## Honest limits

Read **[CRYPTO.md](./CRYPTO.md)** for the full threat model, the precise
post-quantum argument, and reproducible known-answer test vectors. In short: the
backup blob escrows the live root key (recoverability vs. forward secrecy
trade-off), the ratchet is forward-secret but **not yet self-healing**, and nonce
reuse must be avoided. None of the claims here are hand-waved — every vector in
CRYPTO.md reproduces from the code.

---

*KEYflower grows on the genome from an artificial-life field simulation; the sim
source it needs is vendored under `src/`.*
