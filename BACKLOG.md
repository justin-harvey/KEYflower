# 🌼 KEYflower — Backlog & Handoff

_Last updated: 2026-12-02_

A software-PUF keystore you grow like a flower: the artificial-life field-sim's
ever-evolving genome used as **symmetric, post-quantum key material**. Vetted
primitives only (HKDF-SHA256 + AES-256-GCM + scrypt); post-quantum **because
symmetric** (no Shor-breakable DH/ECC trapdoor), NOT because "physical" — it's a
copyable file, so a **keyfile threat model**.

- **Location:** `/home/nah/keyflower` — standalone, zero-build, ES modules.
- **Run:** `node keyflower.mjs` → 8-section self-test, all passing.
- **Repo:** `justin-harvey/KEYflower`, **PRIVATE**, `main` @ `c79d882` pushed.
- Spun out of the field sim (`~/field-sim`, repo `justin-harvey/galapa-git`) on
  2026-12-02, renamed from the old "PUF companion" to the botanical KEYflower.

## ⏯ Resume here (next session)

Two next steps, both crypto (genome-informed displayed artwork is explicitly
DEFERRED to a later milestone — it will read the same `serializeGenome` state and
change no crypto):

1. **Real CLI** — encrypt/decrypt a file, `pollinate` via QR, press/revive.
   **BLOCKING DECISION (ask the user):** how is the live root key stored at rest?
   Options: OS keyring (`keytar`-style) / passphrase-wrapped file (reuse the
   scrypt+AES-GCM `backup` format as the at-rest format) / chmod'd plaintext file.
   Today there is **no at-rest flower persistence** — only the passphrase-escrow
   `backup`/`restore`. Everything else about the CLI is mechanical once this is
   settled; the scrypt-wrapped-file option is the natural default (reuses code,
   no new dep).
2. **Full double ratchet (self-healing)** — add a per-message asymmetric ratchet
   so a single root-key compromise heals instead of leaking forward forever.
   **HARD DESIGN CONSTRAINT:** the asymmetric step MUST be a KEM (ML-KEM / hybrid)
   or a symmetric construction — **NOT X25519 DH**, which would silently void the
   post-quantum claim in CRYPTO.md §4/§7. This is its own milestone, not a
   default; do the design memo first.

## Done

- **`keyflower.mjs`** — the keystore + self-test. Botanical API:
  - `plant({ label, seed, entropy })` — grow a new flower. `entropy` = the
    SECRET; `seed` only drives the non-secret dynamics (Lesson 1).
  - `grow(flower, taps, n)` — the one-way symmetric ratchet (forward secrecy).
  - `encrypt` / `decrypt` — AES-256-GCM, per-message key, throws on tamper.
  - `pollen(flower)` / `pollinate(flower, own, peer)` — export pollen + agree a
    shared root out-of-band, NO Diffie-Hellman (keeps it post-quantum).
  - `growFromSim(flower, world, { generations, ticksPer, pollen })` — grow in a
    live sim garden; incoming pollen is the secret tap (`gardenTap` internal).
  - `backup(flower, pass)` / `restore(blob, pass)` — press/revive via scrypt +
    AES-GCM. HONEST: escrows the live root key (recoverability vs forward-secrecy
    trade-off).
- **`CRYPTO.md`** — primitives table, full threat model (assets; keyfile-not-
  hardware-PUF; defended adversaries: wiretap/tamper/seed-replay/pollination-
  eavesdrop/quantum; NOT-defended: live-flower exfiltration, backup escrow, nonce
  reuse, endpoint/side-channel, metadata), precise PQ argument, the two lessons,
  and **5 known-answer vectors reproduced live** under `keyflower/v1`.
- **`README.md`** — botanical showcase + garden API table.
- **`src/`** — vendored snapshot of `genome.js`/`rng.js`/`checkpoint.js`/
  `world.js`/`field.js` from `~/field-sim` (the exact import closure).
- **`package.json`** (`type:module`, `npm test`), **`.gitignore`**.

## Hard-won notes / caveats (don't trip on these)

- **The domain string is load-bearing.** `DOMAIN = "keyflower/v1"` feeds every
  HKDF `info`, so changing it changes **every derived key**. The rename from
  `field-puf/v1` is why the CRYPTO.md vectors were regenerated. Bump to `v2` only
  with intent, and regenerate the KATs.
- **`src/` is a VENDORED snapshot, not a live link.** If the field sim evolves its
  genome layout (N_OUT, inputSize, serializeGenome shape — e.g. the sim's
  multicellularity track adds outputs), re-vendor the 5 files AND regenerate the
  KAT vectors (they are pinned to the current genome layout). The sim and the
  keystore are now decoupled on purpose.
- **Vectors are pinned.** CRYPTO.md §6 vectors depend on `keyflower/v1` + the
  current genome layout + Node's HKDF/AES-GCM. Re-verify with the §6.6 snippet
  after any change that could touch key derivation.
- **Nonce discipline.** `encrypt` defaults to a fresh CSPRNG nonce; any
  manual-nonce caller (the future CLI) must never reuse a (root key, nonce) pair.

## Push recipe

PAT inline per-push, never persisted (see the user's GitHub-token-handling
preference). The plain inline-token URL fails on GitHub's redirect; use the
base64 extraheader. Repo was created + set private via the REST API with `curl`
(no `gh` in this env):

```bash
AUTH=$(printf 'x-access-token:%s' "$PAT" | base64 -w0)
git -c http.extraheader="Authorization: Basic $AUTH" \
    push https://github.com/justin-harvey/KEYflower.git main
```

## Note on the old location

The original `~/field-sim` copies (`puf-companion.mjs` untracked + a CRYPTO.md +
the `🔐 PUF Companion` edits in `~/field-sim/BACKLOG.md`) are **superseded** by
this repo and were left uncommitted there. KEYflower is the canonical home. If
you want a clean field-sim tree, delete those three (the user hasn't asked yet).
