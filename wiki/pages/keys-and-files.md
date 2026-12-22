# Keys & files

A **flower** is one passphrase-protected file. It holds every key KEYflower
needs, and its most everyday job is encrypting files. This page covers how the
flower file is stored, how files are sealed, and how to rotate the keys that
seal them without ever locking yourself out.

## The flower file at rest

The flower lives at `~/.keyflower/default.flower` unless you pass `-f FILE` (or
set `KEYFLOWER_HOME`). On disk it is a single sealed blob:

- Your passphrase is stretched with **PBKDF2-HMAC-SHA384** (600,000 iterations
  for new flowers) into a 256-bit key, which encrypts the whole flower with
  **AES-256-GCM**.
- The work factor is stored in a small header that is authenticated along with
  the ciphertext, so nobody can quietly lower it by editing the file.
- The file is written mode `0600` (owner only) and **atomically**: KEYflower
  writes a temporary file and renames it over the old one, so a crash never
  leaves half a flower behind.

Inside are the flower's label, generation, genome, ratcheting root key,
ML-DSA-87 identity key pair and its **storage keyring** (below). No key is ever
written to disk in plain text.

You unlock it by typing the passphrase (no echo), or by setting
`KEYFLOWER_PASSPHRASE` for scripts and pipes. `kf passwd` re-wraps the flower
under a new passphrase (read from `KEYFLOWER_NEW_PASSPHRASE` when set).
`kf migrate` upgrades an old suite v1 flower to the CNSA 2.0 suite.

## Why files get their own keyring

The flower's root key moves forward every time the flower grows. That is what
gives sessions forward secrecy, but it would be a disaster for files: anything
sealed under an old root could never be opened again. So files are sealed
under a separate, **stable** set of keys, the storage keyring. See
[Key roles](key-roles.md) for why the two are kept apart.

The keyring holds one or more 256-bit AES storage keys, each with a random id
and a creation time. Exactly one is **current**; older ones are kept as
**retired**, so files sealed under them still open.

## How a file is sealed

`kf encrypt secret.pdf` writes `secret.pdf.kf`:

1. KEYflower takes the current storage key and 32 fresh random bytes (the
   file salt).
2. It derives a key just for this file with HKDF-SHA384 (salt = the file
   salt, label = `storage/file/<key id>`). Every file gets its own key, so no
   AES-GCM key is ever used for more than one message.
3. It encrypts the file with AES-256-GCM under a fresh 12-byte nonce.

The sealed file starts with `KFLW`, a version byte and a small JSON header
naming the suite, the storage key id, the flower's label and its generation.
That whole header is authenticated with the ciphertext, so the key id or suite
cannot be swapped. The exact layout is on [Wire format](wire-format.md).

`kf decrypt secret.pdf.kf -o secret.pdf` opens it with whichever key on the
ring sealed it, current or retired. Both commands accept `-` for stdin or
stdout, so you can pipe through them (piping needs `KEYFLOWER_PASSPHRASE`).
Encryption is binary-safe.

## Files that should not outlive the key: `--epoch`

`kf encrypt --epoch` seals a file under a key from the flower's **ratcheting
root** instead of the storage keyring. The next `kf grow` moves the root
forward one way, and from then on that file can no longer be opened by
anyone, you included. Rotating storage keys does not affect epoch files; only
growing the flower does.

Use it for throwaway task or tenant artifacts. `kf grow --task NAME
--tenant NAME` does the same lock-out with fresh randomness, and
`--retire-session FILE` also scrubs and removes a retired tunnel session file.

## Rotating, resealing and pruning

Storage keys have a planned lifetime (a **cryptoperiod**) of 365 days.
KEYflower does not rotate them on its own: it tells you how old the current
key is (see [Key health](key-health.md)), and you rotate when it is due.

| Step | Command | What happens |
|---|---|---|
| See the keyring | `kf storage list` | Every key with its id, creation date and age; `*` marks the current one |
| Rotate | `kf storage rotate` | A new current key; the old one is retired but kept, so its files still open |
| Reseal | `kf reseal file.kf ...` | Re-encrypts files under the current key, in place, crash-safe, keeping each file's mode |
| Prune | `kf storage prune --force` | Deletes retired keys. Files still sealed under them become unreadable, so reseal first |

`kf reseal` also moves old epoch-sealed or suite v1 files onto the current
storage key, as long as the flower can still open them.

## Sharing files between two flowers

When two flowers pollinate, both derive the **same** storage key from their
shared root, and it becomes current on both. A file either one seals after
that opens on the other, and keeps opening after either flower grows. The
previous storage key is retired, so older files still open too. See
[Pairing transports](pairing-transports.md) for how the pollen gets across.

## Quick start

```bash
kf plant --label marigold          # passphrase-protected 0600 flower
kf encrypt secret.pdf              # -> secret.pdf.kf
kf decrypt secret.pdf.kf -o secret.pdf
kf storage list                    # storage keys and their age
```

## Limits

- **A flower is a file.** Anyone with the file and the passphrase has the
  keys, unless it is bound to a TPM ([Hardware binding](hardware-binding.md)).
- **Recovery over forward secrecy.** The storage keyring and any backup keep
  files readable after rotation, by design. Use `--epoch` for files that
  should not survive.
- **Not FIPS-certified.** Stock Node 24 has no validated FIPS 140-3 module.
  See [CNSA 2.0 & FIPS status](cnsa-fips.md).

## Where next

- **Lock the file to one machine:** [Hardware binding](hardware-binding.md).
- **Keys that rotate in memory:** [Living keys](living-keys.md).
- **When to rotate:** [Key health](key-health.md).
- **Try it:** drag the storage-key age slider on the
  [mechanics page](../../site/bouquet.html) to watch a key age and rotate.
