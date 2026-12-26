An **agent tunnel** carries an AI agent's traffic (an MCP tool connection, or
any line-based stream) inside KEYflower's post-quantum double ratchet. Neither
the agent nor the MCP server needs to change: KEYflower sits on their stdio and
encrypts every line before it leaves the machine.

## Wrap an MCP server

`kf mcp serve` starts your existing stdio MCP server and exposes it through
the tunnel. `kf mcp connect` runs on the other side and gives your MCP host a
local stdio that reaches it. `kf tunnel listen` and `kf tunnel connect` do the
same for any plain line stream.

Three ways to carry the encrypted lines:

| Transport | Flag | Use it for |
|---|---|---|
| Unix socket | `--listen unix:///path` / `--connect unix:///path` | Two agents on one machine; the socket is `0600`, owner only |
| TCP | `--listen tcp://host:port` | A LAN; optionally wrapped in outer TLS or mTLS (`--tls ...`) |
| Relay | `--relay wss://... --room ID` | Agents behind routers, with no inbound ports ([Relay](relay.md)) |

Outer TLS is optional and separate. Peer identity is always checked end to
end with ML-DSA-87, whatever the transport.

## Pair without inbound ports

Two agents that are only connected online never send pollen. Each exports a
public identity card (`kf id export`, a `*.id.json` file safe to publish),
pins the other's under an alias (`kf id trust`), and then both run `kf pair`
against a relay:

- a three-message handshake: fresh ML-KEM-1024 key exchange, authenticated by
  both ML-DSA-87 identities, mixed with HKDF-SHA384 (optional X25519 leg with
  `--hybrid`);
- `--expect` is required: the handshake fails closed if the peer is not the
  pinned identity, or if that identity is on your local revocation list;
- `--room auto` derives an opaque room name from both fingerprints, so the
  relay URL never names either agent.

The result is a `0600` session file (`-s ab.session`) that `kf tunnel` and
`kf mcp` then use. The handshake is specified in
[Wire format](wire-format.md) and [Identity](identity.md).

## A ratchet on every frame

Every line is sealed with AES-256-GCM under a one-time key from an
HKDF-SHA384 chain, so each key is used once and then destroyed (forward
secrecy). Every time the direction of conversation changes, the ratchet folds
in a fresh ML-KEM-1024 exchange, so a session whose state leaks heals itself:
the thief is locked out after one clean round trip. The design is on
[Encrypted chat & the ratchet](encrypted-chat.md).

## Pinned, revocable, and policy-gated

Peers are pinned by fingerprint or by a pinned `@alias` (`--expect`), and
checked fail-closed against your local revocation list. The connecting side
refuses to start a new session without a pin (`--allow-unpinned` is the explicit
way round). On top of that,
`--policy` lists exactly which MCP methods, tools, resources and prompts each
peer may use; anything else is refused before it reaches your server.
See [Tool policy reference](tool-policy.md).

On the listening side, `--expect` says which peer's policy to apply. The listener
does not check it: what it can tell is that the other end holds the keys from your
pairing. So name the peer this flower was paired with, and pair with
`kf pair`: someone who recorded both halves of an *offline* pairing holds those
keys too, and could connect in your peer's place.

## A listener on a public address

`kf tunnel listen` and `kf mcp serve` are made for one machine, a LAN or a private
network. On `tcp://` they are not a hardened public server:

- they accept any number of connections, also from one address;
- the newest connection takes the place of the one before, before it has proved
  anything, so a stranger can keep interrupting a tunnel (not read it or join it);
- three bad frames in a minute block an address for a while, but behind a proxy
  everyone has the same address.

If it has to be reachable from the internet, use a [relay](relay.md) so nothing
listens at all, or put limits in front: a firewall that lets in only your peer, a
connection limit per address, and memory and CPU limits on the container or
service. `--tls` with `--tls-request-cert` also turns strangers away earlier.

## Surviving dropped links

Real networks drop connections, so tunnels use a small reliable framing layer
above the ratchet (`msg`, `ack` and `rekey` frames):

- Sent frames are kept, still encrypted, until the peer acknowledges them.
  After a reconnect they are replayed as the same ciphertext, so no key is
  ever reused, and duplicates are dropped.
- A receiver keeps at most `MAX_SKIP` (1,024) skipped message keys, so a
  flood of fake future messages cannot exhaust memory. If a whole chain is lost
  beyond that, the two sides run an authenticated three-way rekey
  (`request`, `offer`, `confirm`), pinned to the expected identity and safe
  against a downgrade from hybrid.
- Session state is saved as fast `kf2ckpt:` checkpoints, so busy RPC
  streams do not stall on the slow passphrase-protected save after every
  message.
- `--pad-bucket BYTES` pads every message up to a fixed bucket size inside the
  encryption, so messages in one bucket look the same length on the wire.

Ratchet headers, counters, timing and sizes are authenticated but readable;
that and the other honest limits are on
[Security model & limits](security-model.md).

## Quick start: two agents on one machine

```bash
# bob exposes an MCP server on an owner-only socket, deny-by-default
kf mcp serve --listen unix:///tmp/ab.sock --expect @alice \
  --policy policy.json -f bob.flower -s ab.session -- node my-mcp.mjs
# alice attaches her MCP host's stdio to it
kf mcp connect --connect unix:///tmp/ab.sock --expect @bob \
  -f alice.flower -s ab.session
```

The relay and garden versions are on the
[agents page](../../site/agents.html) quick start. The module reference below
lists every file in the tunnel layer.
