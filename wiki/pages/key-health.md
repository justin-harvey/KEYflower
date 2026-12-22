# Key health

You should be able to tell whether a key is fresh or overdue without ever
showing the key. KEYflower gives every flower two **public** signals that
carry no key bits: a **view tag** that changes with each epoch, and a
**health** number for its storage key. The flower drawings on the site are
built from nothing else.

## The view tag

Each flower derives a 16-byte (32 hex character) tag for its current epoch:
HKDF-SHA384 of the root key, with the epoch number as salt and its own label,
`living/epoch/view`. Because it comes from a separate HKDF label, showing or
sharing it reveals nothing about the root key, the storage keyring, or any
session key.

- It changes every time the flower grows or ticks, so it shows that the key
  moved on, and which epoch you are looking at.
- It is **not** an identity. To check who a peer is, compare identity
  fingerprints ([Identity](identity.md)).
- The tag picks the flower's species mix and shape when it is drawn
  ([The flower metaphor & mechanics](flower-mechanics.md)). A living flower
  gives the same tag from `LivingFlower.view()`, byte for byte.

## Storage key health

Storage keys have a **cryptoperiod**: the planned lifetime of a key before you
should rotate (the term comes from NIST SP 800-57). For KEYflower storage keys
it is **365 days**. Health (`cryptoperiodStatus().health` in `storage.mjs`)
is simply how much of that lifetime is left:

`health = max(0, 1 - age in days / 365)`

| State | Health | Roughly | The flower |
|---|---|---|---|
| fresh | 0.6 and up | days 0 to 146 | upright, full colour |
| aging | 0.25 to 0.6 | days 146 to 274 | starting to droop |
| wilting | below 0.25 | days 274 to 365 | drooping, faded |
| expired | 0 | day 365 on | dry; time to rotate |

Health is a reminder, not a lock. An expired key still seals and opens files;
KEYflower just tells you it is overdue (`kf view` adds "EXPIRED: kf storage
rotate").

## Where you can see it

| Where | Shows |
|---|---|
| `kf view` (`--json` for scripts) | Epoch, view tag, species, health, days used of 365 |
| `kf info` | The same view and storage line next to identity and binding |
| `kf live`, `:status` and tick events | Live epoch, view tag and storage health |
| `kf garden status`, `kf garden view --json` | Every plot's view tag and health, plus alerts for keys that are due |
| [Mechanics page](../../site/bouquet.html) | A storage-key age slider that wilts and revives the bouquet |
| [Garden view](../../site/setup/garden.html) | Health bars for every plot, fully offline |

The `kf` commands unlock the flower to read its state; what they print is
public. The two site pages need no passphrase at all: they render from the
public tag and health alone, with no key material.

## What to do when a key is due

```bash
kf storage rotate               # new current key; the old one is kept as retired
kf reseal *.kf                  # move your files onto the new key
kf storage prune --force        # then drop the retired key
```

Rotating brings health back to 100% without touching the living epoch or the
flower's identity. Pruning is the only step that can lose data, which is why it
needs `--force` and should come after resealing. In a garden,
`kf garden rotate NAME` rotates one plot's storage key. Details are on
[Keys & files](keys-and-files.md).

## Where next

- **The keys being measured:** [Keys & files](keys-and-files.md).
- **Epochs that advance on their own:** [Living keys](living-keys.md).
- **Try it:** drag the age slider on the [mechanics page](../../site/bouquet.html),
  or plant plots on the [garden view](../../site/setup/garden.html).
