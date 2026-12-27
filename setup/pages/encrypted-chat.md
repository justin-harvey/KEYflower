# Encrypted chat

A chat session is a self-healing post-quantum double ratchet between two
flowers that have already [paired](setup:pair-devices). Every message gets a
one-time key, and every reply folds in a fresh key exchange, so a leaked
session heals after one clean round trip.

## Before you start

- Alice and Bob have pollinated with each other
  ([Pair two devices](setup:pair-devices)).
- Each knows the other's identity fingerprint (from `kf info`).

## 1. The responder starts and writes an invite

```bash
kf chat start --role responder --expect "<alice fingerprint>"   # writes a signed invite next to the session file
kf chat live                          # one long-lived session; pipe it anywhere
```

The invite (by default `~/.keyflower/default.session.invite.json`, or name it
with `--invite bob.invite.json`) is a fresh one-time key signed by Bob's
identity. It holds nothing secret; give it to Alice any way you like.

`--expect` says who may start the conversation. Alice's first message proves that
it is from her; anything else is refused.

## 2. The initiator joins, pinned to the responder

```bash
kf chat start --role initiator --invite bob.invite.json --expect "<bob fingerprint>"
```

`--expect` checks the invite's signature against Bob's fingerprint (or an
`@alias` you pinned with scope `tunnel`, see [Identity](setup:identity)).

## 3. Talk

The initiator sends first; the responder can reply once it has received.

```bash
kf chat live                          # type to send, paste a wire line to receive, :q to quit
```

Or one message at a time, as files or through a pipe:

```bash
kf chat send --text "hello bob" -o hello.kfmsg
kf chat recv hello.kfmsg
```

`kf chat send` also takes a file name, or `-` to read stdin. Each message is
one line of text, so it travels over anything that carries a line: `ssh`,
`nc`, a shared folder, a chat window.

## Check it worked

`kf chat recv` prints the exact message. Each side keeps its session in a
passphrase-protected file (`-s SESSION` to pick another).

## Learn how it works

- [Encrypted chat](wiki:encrypted-chat): the ratchet design, what it heals
  and what it does not.
- [Agent tunnels](wiki:agent-tunnels): the same ratchet carrying agent
  traffic.
