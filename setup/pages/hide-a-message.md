# Hide a message in a bouquet

A **hidden bouquet** is a picture of a flower stall that carries a few words.
Anyone can look at it. Only someone with the same key can read the words, and
to everyone else it is a picture of flowers.

## Before you start

- **This is a preview and has not been audited.** It hides the message, not the
  fact that you use KEYflower.
- **The commands need KEYflower 0.4.0 or newer** (`npm install -g keyflower`).
  The web page needs nothing installed.
- **Short secrets only:** up to 20 bytes in `file` mode, 11 in `social`
  mode. A plain letter is one byte.
- **Post `social` pictures anywhere.** They survive shrinking, JPEG and
  screenshots, as long as nobody crops them. Send `file` pictures as an unchanged
  file.

## In the browser

Nothing to install. Open the [Hidden bouquet](setup:hidden-bouquet) page:

1. **Make a key and save it.** It saves as a small file or as a picture. Give it to
   the other person face to face, or through a different app than your messages.
2. **Write a message** and make the picture. On a phone, **Send the picture** opens
   your usual apps; everywhere else, save it and send it yourself.
3. **They read it** on the same page: open the key, then **Read a picture**.

Never send the key next to the picture: anyone who has both can read the message.

## With the kf command

First get a key you both hold. **Pairing online** is the usual way: each of you
pins the other's public ID card, then you pair through a relay that only sees
ciphertext. [Connect two agents](setup:connect-agents) covers the cards and the
relay.

```bash
# both sides run this at the same time, one as responder, one as initiator
kf pair --relay wss://relay.example.com --room auto --role initiator --expect @bob
```

Both of you see the same picture key code. The key itself is worked out on each
side and never sent, and it opens pictures only, not your files.

Then hide a message:

```bash
# how much fits
kf bouquet capacity
# hide a message, and draw the picture
kf bouquet hide --to bob --text "see you 6pm" -o stall.png
```

The message lands in your shell history that way, and others on the same
computer can see it while the command runs. `--in FILE` reads it from a
file instead. The other side reads the picture back, which can take a
few minutes, and does not need to say who it came from:

```bash
kf bouquet reveal stall.png
```

If you [paired in person](setup:pair-devices) with `kf pollinate` instead, add
`--to flower`.

## Between the page and the command

Both use the same key files and show the same code, so one of you can use the
page and the other the command:

```bash
# make a key for someone who uses the page
kf bouquet key new carol
kf bouquet key export carol -o carol-key.json
# or add a key file saved by the page
kf bouquet key import bouquet-key.json --name carol
# the same key as a picture of flowers: a seed packet
kf bouquet key export carol -o carol-key.png
# see your keys
kf bouquet key list
```

A **seed packet** is the key drawn as seven bouquets. The page makes and opens
them too. It is not protected by anything: whoever sees it has the key, so hand
it over in person or through a different app than your messages. Opening one can
take a few minutes, so use a key file when speed matters.

## Let an AI agent use it

`kf bouquet serve` gives an agent three tools over MCP: hide, reveal and
capacity. You name the people it may write to and read from, and it never sees
a key.

```bash
# start the tools for one person's key
KEYFLOWER_PASSPHRASE="..." kf bouquet serve --with carol
# read what the agent did, messages included
kf bouquet log
```

- **Every call is logged first.** If the log cannot be written, the agent gets
  no answer. The log is encrypted under your flower.
- **Restart it after removing a key.** A running server keeps the keys it
  started with.
- **Run it out of the agent's reach.** An agent that can write to your files
  could delete the log. Put the tools on your own machine and connect the agent
  through [an encrypted tunnel](setup:connect-agents), whose
  [tool policy](wiki:tool-policy) can also switch single tools off.

## Check it worked

The other side sees your words. Without the key, the same command says
"nothing hidden here for this flower" and exits with code 1. That is also the
normal answer for an ordinary picture.

## Check the flower rules

The rules that say which flowers can carry a message are signed by the project,
so nobody can hand you a version that makes hidden pictures easy to spot.

```bash
kf bouquet pack verify
```

It prints `signed`. Pictures made before the rules were signed (2026-12) do not
open any more; make them again with the same key.
If finished rules are unsigned or changed, `kf bouquet` refuses to hide or read
anything.

## Learn how it works

- [Hidden bouquets](wiki:hidden-bouquets): how the flowers carry the message,
  what it protects and what it does not.
- [Pairing transports](wiki:pairing-transports): ways to hand something over in
  person.
