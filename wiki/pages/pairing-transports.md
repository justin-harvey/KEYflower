Two flowers pair by swapping **pollen**: a signed grain of about 23 KB that
carries the flower's genome and public identity key. Each side imports the
other's grain and derives the same shared root locally. Nothing is negotiated
over a network, so pairing works between devices that have no network at all.

## Pollen is a secret

Whoever holds **both** grains can derive the shared root, and with it the
storage key the two flowers then share for files. So the CLI writes pollen
`0600`, and pollen is only ever moved by a path the two of you control. Two
checks stop a **swapped** grain, whatever the transport:

1. every grain is signed with its flower's ML-DSA-87 identity key, and
2. the two people read their identity fingerprints to each other (in person
   or on a call) and confirm them before deriving the root.

Neither check hides the grain from someone recording the transfer. Chat,
tunnel and migration sessions add a fresh ML-KEM-1024 secret on top of the
root and check who speaks first, so a recorded pair of grains neither opens nor
joins them. It would open files sealed under the shared storage key. Keep the
transfer private, or use `kf pair`.

Agents that are only connected over the internet should not send pollen at
all: they pair with `kf pair` and public identity cards instead, over a
[relay](relay.md).

## Which transport?

All four move the same grain. Pick by what the two devices can physically do.

| Transport | Reach for it when | Needs | Speed |
|---|---|---|---|
| Paste / file | You can already move a file between devices you control (USB stick, a local file drop) | Any trusted local way to copy ~23 KB | Instant |
| Animated QR | Same room, a camera, no shared network: the default face-to-face path | A screen on one side, a camera on the other | Seconds |
| WebRTC on a LAN | Both devices on the same Wi-Fi or LAN | One offer and one answer swapped by paste or QR, no server | Near-instant once connected |
| Sound | Nothing else is possible: no camera, no network | A speaker, a microphone, a quiet room | About 15 bytes a second, several minutes |

Every air-gap path uses the same rateless **fountain code**: the sender streams
endless droplets and the receiver rebuilds the grain from any sufficient set
of them, so a dropped frame or a lost burst never stalls the transfer. All
four work on iOS Safari. Bluetooth is not offered, because a browser can only
be a Bluetooth client, so two browsers cannot pair with each other directly.

## The CLI side and the browser side

The keys never leave the CLI. The [pollinate page](../../site/setup/pair.html)
only moves bytes and shows fingerprints: it does no post-quantum crypto, and
computes each grain's identity fingerprint with the browser's own WebCrypto so
you can compare it with what your peer reads out. Every transport library is
vendored into the page, so it works fully offline.

```bash
# export your signed grain (0600: it carries secret material)
kf pollen -o alice.pollen.json
# move it by USB, or open the pairing tool (setup/pair.html) for QR, LAN or sound,
# then confirm the fingerprint your peer reads to you
kf pollinate --peer bob.pollen.json --expect "<bob fingerprint>"
```

Without `--expect`, `kf pollinate` changes nothing and shows the fingerprint to
check with your peer. `--expect` also accepts a pinned `@alias` (scope `pollen`), and a revoked
fingerprint is refused. After pollinating, the two flowers can open each
other's files ([Keys & files](keys-and-files.md)) and start an
[encrypted chat](encrypted-chat.md).

The rest of this page is the architecture note for the browser transports:
how the grain is compressed, fountain-coded and carried by each one.
