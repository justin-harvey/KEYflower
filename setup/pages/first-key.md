# Plant your first key

## Before you start

- [Install](setup:install) done: `kf --help` runs.
- Pick a passphrase you will not forget. There is no reset: without it, the
  flower cannot be opened.

## 1. Plant a flower, then encrypt and decrypt a file

```bash
kf plant --label marigold              # passphrase-protected 0600 flower
kf encrypt secret.pdf                  # -> secret.pdf.kf
kf decrypt secret.pdf.kf -o secret.pdf
kf storage list                        # storage keys and their age
```

The flower is written to `~/.keyflower/default.flower`, readable by you only.
`kf encrypt` and `kf decrypt` also take `-` for stdin or stdout, so you can
pipe through them (piping needs `KEYFLOWER_PASSPHRASE`).

## 2. Look at your flower

```bash
kf info                                # label, suite, identity fingerprint, storage key age
kf view                                # public view tag, species and health
```

`kf info` shows your **identity fingerprint**. You will read it to people you
pair with, so they know the key is really yours. The view tag from `kf view`
is public: paste it into the [mechanics page](site:bouquet.html) to see your
own flower.

## 3. Keep the storage key healthy

A storage key is planned to last 365 days. KEYflower tells you its age (in
`kf info`, `kf view` and `kf storage list`) but never rotates on its own.
When it is due:

```bash
kf storage rotate                      # new current key; old one kept, so old files still open
kf reseal secret.pdf.kf                # re-encrypt a file under the current key
kf storage prune --force               # delete retired keys (reseal first!)
```

## 4. Files that should not outlive the key

```bash
kf encrypt notes.txt --epoch           # sealed under the ratcheting root
kf grow                                # move the root forward: notes.txt.kf can never be opened again
```

Normal files keep opening after `kf grow`. Only `--epoch` files are locked
out, so use it for throwaway artifacts.

## 5. Change the passphrase

```bash
kf passwd                              # re-wrap the flower under a new passphrase
```

## Check it worked

`kf decrypt` gives back the exact bytes you encrypted, and `kf storage list`
shows one key marked `*` (current). Next:
[Lock it to this computer](setup:lock-to-computer) or
[Pair two devices](setup:pair-devices).

## Learn how it works

- [Keys & files](wiki:keys-and-files): how the flower and each file are sealed.
- [Key health](wiki:key-health): the 365-day cryptoperiod and the view tag.
- [Key roles](wiki:key-roles): why files and sessions use different keys.
