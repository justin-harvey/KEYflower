# Hide a message in a bouquet

A **hidden bouquet** is a picture of a flower stall that carries a few words.
Anyone can look at it. Only someone with the same key can read the words, and
to everyone else it is a picture of flowers.

## Before you start

- **This is a preview and has not been audited.** It hides the message, not the
  fact that you use KEYflower.
- **Short secrets only:** up to 21 bytes always fit in `file` mode, 12 in
  `social` mode. A plain letter is one byte.
- **Send the picture as a file, not a photo.** Apps shrink photos, and only
  untouched pictures can be read back for now.

## In the browser

Nothing to install. Open the [Hidden bouquet](setup:hidden-bouquet) page, make
a key, and give the key file to the other person in person or through a
different app than the one you use for pictures. Never send the key next to the
picture: anyone who has both can read the message.

The page and the commands below use different keys, so read a picture where its
key lives.

## With the kf command

[Pair your two flowers](setup:pair-devices) first. They share a storage key
after that, and nothing else needs to be sent.

```bash
# how much fits
kf bouquet capacity
# hide a message, and draw the picture
kf bouquet hide --text "meet at noon" --mode file -o stall.png
```

The message lands in your shell history that way. `--in FILE` reads it from a
file instead. The other side reads the picture back, which takes several
minutes:

```bash
kf bouquet reveal stall.png
```

## Check it worked

The other side sees your words. With any other flower, the same command says
"nothing hidden here for this flower" and exits with code 1. That is also the
normal answer for an ordinary picture.

## Learn how it works

- [Hidden bouquets](wiki:hidden-bouquets): how the flowers carry the message,
  what it protects and what it does not.
- [Pairing transports](wiki:pairing-transports): ways to hand something over in
  person.
