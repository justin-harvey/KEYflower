# Living keys

`kf live` loads your flower into memory and lets it grow on a timer. The
living root is never written to disk, and memory is wiped on exit.

## Before you start

- A [planted flower](setup:first-key). For peer migration, also a flower you
  have [paired](setup:pair-devices) with.

## 1. Run a living flower and ask it for keys

```bash
kf live --repl --json                 # :key :view :status as NDJSON
```

Type commands on stdin: `:key` (a key for this epoch), `:view` (the public
view tag), `:status`, `:tick`, `:q` to quit. With `--json` every answer is one
line of JSON, easy to read from another program.

## 2. Migrate keys with a peer, fully offline

Each side mints a prekey and exports pollen with it embedded:

```bash
kf live prekey -o alice.prekey --pollen alice.pollen.json
```

Swap grains as in [Pair two devices](setup:pair-devices), pollinate with your
own grain, then run the living flower with two file-drop folders:

```bash
kf pollinate --own alice.pollen.json --peer bob.pollen.json --expect "<bob fingerprint>"
kf live --peer bob.pollen.json --prekey alice.prekey --expect "<bob fingerprint>" \
  --inbox ./from-bob --outbox ./to-bob
```

Carry the folders' files between the machines (a USB stick works; nothing
needs a network). The side that turns out to be the responder must pass
`--prekey`.

## 3. Watch a key age

```bash
kf view                               # the view tag and health for this epoch
```

Paste the tag into the [mechanics page](site:bouquet.html) to see your
flower and drag its age slider.

## Check it worked

`:status` shows the epoch and tick counters going up, and with a peer, the
migration counters. Your flower file on disk is unchanged.

## Learn how it works

- [Living keys](wiki:living-keys): ticks, the RAM-only root and timed
  migrations.
- [Key health](wiki:key-health): what the view tag shows.
