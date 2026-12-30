# Brief for an outside reviewer

For a cryptographer who has not seen this before. Everything here was designed and
tested by its authors only. **Nothing has been reviewed.** Please assume we are wrong.

## In one paragraph

A flower holds a small artificial-life population. All its randomness comes from the
operating system. At each checkpoint the whole state is hashed into a key chain together
with a fresh 32-byte value, and a signed, hash-linked public entry is written. Files are
sealed under their own keys, which are locked again under each new root. A recovery kit
opens with a key drawn as a picture plus six random words. Two flowers can pair, exchange
sealed files, and notice when either one was cloned.

## Claims to attack

| # | Claim | Where |
|---|---|---|
| 1 | A copy taken at checkpoint n can't compute root(n+1), if **either** the 32-byte tap **or** the evolution since then is unknown | `flower.mjs` `deriveRoot`, `checkpoint` |
| 2 | A genome that is new since the last checkpoint adds far more than 256 bits of min-entropy. Our estimate is over 10,000 | `world.mjs`, `EVOLUTION-PLAN.md` |
| 3 | Root(n) says nothing about root(n-1) | HKDF-SHA384 |
| 4 | The public trail, the counts and a portrait say nothing useful about any key | `trail.mjs`, `portrait.mjs` |
| 5 | An opened checkpoint shows that garden and no key | `openCheckpoint` |
| 6 | Without the identity key, no entry can be changed, dropped from the middle, or reordered | `verifyTrail` |
| 7 | An old root can't open a newer locker | `files.mjs` |
| 8 | A kit needs the picture **and** the six words, and neither can be tested without the kit | `recovery.mjs` |
| 9 | Someone who intercepts an invite can't take part or read anything | `bonds.mjs`, `../ratchet.mjs` |
| 10 | Nobody without a flower's identity key can make it look cloned | `verifyProof`, `follow`, `checkOwn` |
| 11 | Going back to a saved session never exposes message content, though it repeats a ratchet key and nonce | `writeMessage` |

## Where we would look first

1. **Claim 2.** The min-entropy argument is ours. It treats every weight as an independent
   Gaussian step rounded to a 32-bit float, and conditions on the newborn being alive.
2. **Claim 11.** After a reuse, the same AES-GCM key and nonce have wrapped two different
   random content keys. We think that costs only the chance to garble a message.
3. **The starting root of a pairing is public.** Secrecy rests on ML-KEM to a signed,
   one-time prekey, and on the first-message signature in `ratchet.mjs`. Is anything in
   that ratchet relying on a secret starting root?
4. **Claim 8** combines `pictureKey || PBKDF2(words)` in HKDF. PBKDF2 is there for CNSA
   alignment and is not memory-hard. The words are 77 bits.
5. **Rollback.** Nothing stops someone from putting back an old flower, locker and trail
   together. It shows only when a friend saw a newer entry.
6. **Signed JSON.** Signatures cover `canonical()` from `../src/suite.mjs`. Is it
   injective for everything these parsers accept?
7. **Memory.** Keys are JavaScript buffers and strings. Wiping is best effort.

## Known weaknesses, accepted for now

- Whoever has the folder and the passphrase has everything in it, identity key included.
- Old lockers have to be really gone. A synced folder with past versions keeps them.
- A clone that talks to nobody the owner talks to is never noticed.
- Sender, receiver, sizes and trail heads of messages are visible.
- No hardware binding (E6 is parked), and no independent clock.

## Primitives

Only what `../src/suite.mjs` offers as suite v2, from Node's OpenSSL: SHA-384, HKDF-SHA384,
AES-256-GCM, ML-KEM-1024, ML-DSA-87, PBKDF2-HMAC-SHA384 (600,000 rounds). `evolve/`
imports nothing from `node:crypto`; the test gate enforces it.

## Running it

Node 24 or newer, no dependencies.

```bash
npm run test:evolve            # every claim above that a test can reach
npm run test:evolve-cli        # the commands, with real pictures
npm run test:evolve-selection  # does the population adapt?
```

Read in this order: `EVOLUTION-PLAN.md`, `trail.mjs`, `flower.mjs`, `files.mjs`,
`store.mjs`, `recovery.mjs`, `bonds.mjs`.
