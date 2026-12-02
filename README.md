# 🌼 KEYflower

**A keystore you grow like a garden.**

KEYflower turns an ever-evolving artificial-life genome into **symmetric,
post-quantum key material**. You *plant* a flower, *grow* it over time, and each
message draws a fresh key from its current state. Two flowers can *pollinate*
out-of-band to share a secret. The genome is only the key *source and mixer* —
the cryptography underneath is boring and vetted: **HKDF-SHA256 + AES-256-GCM**,
never a home-rolled cipher.

```bash
node keyflower.mjs      # runs the 8-section self-test / demonstration
node ratchet.mjs        # runs the self-healing KEM double-ratchet self-test
```

## The `kf` command line

Tend a flower from the terminal. A flower lives on disk as a **passphrase-wrapped
file** (the same scrypt + AES-256-GCM blob `backup()` produces — no plaintext key
ever hits disk; the file is written mode `0600`). Unlock it with the passphrase
(prompted with no echo) or the `KEYFLOWER_PASSPHRASE` env var for scripting.

```bash
node cli.mjs plant --label marigold --grow 5   # plant & press a new flower
node cli.mjs info                               # label + generation
node cli.mjs encrypt secret.pdf                 # → secret.pdf.kf  (binary-safe)
node cli.mjs decrypt secret.pdf.kf              # → secret.pdf
node cli.mjs grow -n 3                           # ratchet forward (older files lock out)
node cli.mjs pollen -o me.pollen.json           # export pollen for a peer
node cli.mjs pollinate --peer them.pollen.json  # agree a shared root (no DH)
node cli.mjs passwd                              # re-wrap under a new passphrase
```

File encryption uses the flower's **current** root (it does not auto-ratchet), so
the same stored flower always re-opens its files. `grow` is the explicit ratchet:
grow past a sealed file and forward secrecy permanently locks it — by design. The
default flower lives at `~/.keyflower/default.flower`; override with `-f`.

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

## Self-healing conversations (the KEM double ratchet)

For a two-party session, `ratchet.mjs` is a post-quantum analog of the Signal
Double Ratchet: a per-message symmetric chain (forward secrecy) plus a **ML-KEM
root ratchet on every direction change** (post-compromise security — after a full
state theft, one clean round-trip locks the attacker back out). The asymmetric
step is **FIPS 203 ML-KEM-768**, native in Node 24, so it stays post-quantum with
no Diffie-Hellman and no new dependency. Design and honest caveats:
**[RATCHET-DESIGN.md](./RATCHET-DESIGN.md)**. It implements a known pattern and is
**not an audited protocol**.

## Honest limits

Read **[CRYPTO.md](./CRYPTO.md)** for the full threat model, the precise
post-quantum argument, and reproducible known-answer test vectors. In short: the
backup blob escrows the live root key (recoverability vs. forward secrecy
trade-off), the base `grow` ratchet is forward-secret but self-healing only via
the KEM double ratchet above, and nonce reuse must be avoided. None of the claims
here are hand-waved — every vector in CRYPTO.md reproduces from the code.

---

*KEYflower grows on the genome from an artificial-life field simulation; the sim
source it needs is vendored under `src/`.*
