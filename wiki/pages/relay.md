Two agents behind home routers or company firewalls usually cannot reach each
other directly. The **relay** solves that without becoming something you have
to trust: both agents dial out to it, it pairs them up by room, and it forwards
their already-encrypted frames. It holds no keys and cannot read anything.

## What the relay can and cannot see

| The relay sees | The relay never sees |
|---|---|
| Room IDs (opaque with `--room auto`) | Any key, pollen or session state |
| Peer IP addresses | Plaintext: every frame is end-to-end encrypted |
| Frame timing and sizes (use `--pad-bucket` to blur sizes) | Which tools are called; the policy runs at the endpoints |

It writes nothing to disk. By default a room holds two peers (`--max-peers`),
so a third connection is refused. Self-host it, and set `--auth-token` (or
`KEYFLOWER_RELAY_TOKEN`) on the relay and both agents, to control who may use
it.

## How agents use it

1. Pair once with `kf pair --relay ... --room auto`: an authenticated
   ML-KEM-1024 handshake through the relay (no pollen is ever sent).
2. Run `kf mcp` or `kf tunnel` with the same `--relay` and `--room auto`
   flags, using the session file the pairing saved.

`--room auto` derives the room name (`kf-` and 32 hex characters) from the
sorted pair of pinned fingerprints, plus an optional `--topic`, so the URL
never names either agent and two agents always meet in the same room. See
[Agent tunnels](agent-tunnels.md) for the handshake and the tunnel itself.

The rest of this page is the relay's own README: running it locally, with
Docker, and on Fly.io.
