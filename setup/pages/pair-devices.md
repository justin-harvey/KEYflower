# Pair two devices

To **pollinate** is to pair two flowers. Each side exports its **pollen** (a
signed grain), takes the other's, and both derive the same shared root and
the same storage key. No key is ever sent: only the two grains move.

## Before you start

- Both people have [planted a flower](setup:first-key).
- A way to talk that you trust (in person, a phone call) to read each other's
  fingerprint aloud.
- **Pollen is secret material.** Move it by USB, QR code, local network or
  sound, never over the internet. For agents that are online, use
  [Connect two agents](setup:connect-agents) instead: it pairs with public ID
  cards and never sends pollen.

## 1. Export your grain

```bash
# export your signed grain (0600: it carries secret material)
kf pollen -o alice.pollen.json
```

`kf pollen` prints your identity fingerprint. Read it to your peer, and write
down theirs.

## 2. Swap grains

- **USB stick or shared folder:** copy the files across.
- **QR code, local network or sound:** open the [Pairing tool](setup:pair)
  on both devices. `kf pollen -o -` prints the grain to stdout, ready to
  paste into it.

## 3. Pollinate, pinned to the fingerprint you were read

```bash
# move it by USB, or open the pairing tool for QR, LAN or sound,
# then confirm the fingerprint your peer reads to you
kf pollinate --peer bob.pollen.json --expect "<bob fingerprint>"
```

Bob runs the same with Alice's grain and fingerprint. Without `--expect` the
command stops and shows the fingerprint to check. `--expect` refuses the
grain if it was signed by anyone else, and a revoked key is refused too.

## Check it worked

Both sides print the **same** storage key id ("both sides now share a root
and storage key ..."). From now on a file either of you seals with
`kf encrypt` opens on the other. Next: [Encrypted chat](setup:encrypted-chat)
or [Living keys](setup:living-keys).

## Learn how it works

- [Pairing transports](wiki:pairing-transports): QR, local network and sound,
  and which to pick.
- [Keys & files](wiki:keys-and-files#sharing-files-between-two-flowers):
  sharing files between two flowers.
- [Security model & limits](wiki:security-model): why pollen must stay off
  the network.
