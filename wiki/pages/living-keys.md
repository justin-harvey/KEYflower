# Living keys

Most keys sit still until someone rotates them. A **living flower** rotates
itself. `kf live` loads your flower into memory and lets it grow on a timer:
every tick folds fresh randomness from the operating system into the root
key, so every tick is a new **epoch** with new keys. The living root is never
written to disk.

## What a tick does

On each tick (every 10 seconds by default, `--interval MS`, minimum 10 ms):

1. the genome mutates one generation (this changes how the flower looks; it
   is not a secret);
2. 32 fresh random bytes (an **entropy tap**) are folded into the root key with
   HKDF-SHA384, a one-way step.

That buys two things:

- **A stolen copy goes stale.** Someone who copies the flower's memory at
  epoch E holds epoch E's keys. From the next tick on they cannot follow,
  because the new root depends on a tap they never saw.
- **Earlier epochs stay sealed.** HKDF cannot be run backwards, so today's
  root reveals nothing about yesterday's keys (forward secrecy).

It does **not** stop the copy itself. Constant change only shortens how long a
stolen copy is useful; [Hardware binding](hardware-binding.md) is what makes a
flower hard to copy at all.

## RAM only

A living flower has no save method, and trying to serialize one throws an
error. `kf live` never writes the living root to disk: your flower file is
left exactly as it was, and the next `kf live` starts again from it.

When it stops (`:q`, Ctrl-C, `SIGTERM`, or after `--ticks N`), it zeroes the
root key and drops the identity private key and the storage keyring from
memory. JavaScript cannot promise that no other copy remains somewhere in the
runtime, so this is best effort.

Files are not the living flower's job. They stay sealed under the stable
storage keyring ([Keys & files](keys-and-files.md)), because a ticking root
would lock out every file sealed before it.

## Handing keys to local programs

With `--repl`, `kf live` reads commands from stdin, and with `--json` every
answer and event is one line of JSON (NDJSON), so another program can drive
it through a pipe.

| Command | What it does |
|---|---|
| `:key [purpose] [bytes]` | A key for this epoch and purpose (default `session`, 32 bytes, up to 256) |
| `:tick` | Tick now instead of waiting for the timer |
| `:view` | The public 16-byte view tag and flower species for this epoch |
| `:step` | Take a migration step now (when migration is on, below) |
| `:status` | Label, identity, epoch, ticks, storage key health, migration counters |
| `:help`, `:q` | List the commands; stop and wipe |

Each `:key` is HKDF-SHA384 of the root with the epoch number as salt and
`living/epoch/<purpose>` as the label. Different purposes and different epochs
give independent keys, and none of them reveals the root. Ticks are announced
as events, so a consumer knows when to ask for a fresh key.

```bash
kf live --repl --json          # :key :view :status as NDJSON
```

## Timed migration between two machines

Two paired living flowers can keep re-keying each other, even when nobody is
sending anything. Each **migrant** is one step of the post-quantum double
ratchet: a fresh ML-KEM-1024 exchange, signed with the sender's ML-DSA-87
identity and checked against the identity pinned from the peer's verified
pollen. Every migration also folds a secret both sides now share into each
living root.

- Migrants go out on a timer (every 60 seconds by default, `--migrate-ms`).
- The two sides take turns: the side with the lower identity key starts, and
  a side only steps after hearing from the peer. If a migrant seems lost
  (3 missed intervals by default, `--resend-after`), it is re-sent without a
  new step, which is always safe.
- A thief holding a full snapshot can follow for at most one round, about two
  migration intervals.
- When one side is restarted, the two **start over** by themselves: at once if it
  was the side that starts, otherwise after nine intervals without an answer. Both
  print it (`restarted` with `--json`). A recorded old migrant is refused, also
  after a restart: `kf live` keeps a hash of each start it accepted in a folder next
  to the prekey (`alice.prekey.used/`, no secrets). Keep it with the prekey.
- Migrants travel through two **file-drop folders**, an inbox and an outbox
  (folders `0700`, files `0600`, written atomically, polled every second by
  default, `--poll-ms`). Any way of moving files between the machines works,
  including fully air-gapped ones.

Setting it up, on each machine:

```bash
# 1. a passphrase-sealed ML-KEM-1024 prekey, plus pollen with it embedded
kf live prekey -o alice.prekey --pollen alice.pollen.json
# 2. swap pollen privately, then pollinate (confirm the fingerprint out of band)
kf pollinate --own alice.pollen.json --peer bob.pollen.json --expect "<bob fingerprint>"
# 3. live, migrating through the drop folders
kf live --peer bob.pollen.json --prekey alice.prekey --expect "<bob fingerprint>" \
  --inbox ./from-bob --outbox ./to-bob
```

The side that turns out to be the responder must pass `--prekey`. Without
`--expect`, `kf live` refuses and shows the fingerprint to check with your peer.
Revoked peers are refused too (see [Identity](identity.md)).

## Where next

- **How the ratchet step works:** [Encrypted chat & the ratchet](encrypted-chat.md).
- **The public view tag and key age:** [Key health](key-health.md).
- **Many living flowers at once:** [Gardens & topologies](gardens.md)
  (`kf garden live`).
- **Try it:** press **Live ticks** on the [mechanics page](../../site/bouquet.html)
  to watch epochs advance.
