# Connect two agents

Two AI agents (or an agent and a tool server) on different machines get an
encrypted, identity-pinned tunnel, with a policy that decides which tools the
other side may call. Nothing secret is ever sent: they pair with **public**
ID cards and a post-quantum handshake over a relay that sees only ciphertext.

## Before you start

- Each agent has its own flower, for example
  `kf plant -f bob.flower --label bob` and
  `kf plant -f alice.flower --label alice`.
- A relay both can reach. `kf relay serve` starts one; for a real deployment
  see [Run your own relay](setup:relay).

## 1. Swap and pin public ID cards

```bash
# 0. each agent exports a public ID card; pin the other's (confirm it out of band)
kf id export -f bob.flower -o bob.id.json
kf id trust alice alice.id.json --expect "<alice fingerprint>" --scopes tunnel
```

Alice does the same with Bob's card. ID cards hold no secrets, so email or a
repo is fine; the fingerprint check is what makes the pin trustworthy.

## 2. Start a relay and pair over it

```bash
# 1. start a blind relay (or self-host relay/Dockerfile, relay/fly.toml)
kf relay serve --listen 127.0.0.1:8080

# 2. pair over it: one command per agent, in either order
kf pair --relay wss://relay.example.com --room auto \
  --role responder --expect @alice -f bob.flower -s ab.session
kf pair --relay wss://relay.example.com --room auto \
  --role initiator --expect @bob -f alice.flower -s ab.session
```

`--room auto` derives an opaque room name from the two pinned fingerprints,
so neither identity appears in the relay URL. Each side ends up with a session file,
`ab.session`, ready for the next step. For a local test, point both at
`ws://127.0.0.1:8080`.

## 3. Run an MCP server through the tunnel

Write the `policy.json` with the [Tool policy builder](setup:tool-policy), or
start from this one:

```json
{ "v": 1, "default": "deny",
  "peers": { "<alice fingerprint>": {
    "label": "alice",
    "methods": ["initialize", "notifications/initialized", "ping",
                "tools/list", "tools/call"],
    "tools": ["search_*"] } } }
```

```bash
# bob exposes an MCP server, deny-by-default, padded to 4 KiB buckets
kf mcp serve --relay wss://relay.example.com --room auto \
  --expect @alice --policy policy.json --pad-bucket 4096 \
  -f bob.flower -s ab.session -- node my-mcp.mjs

# alice attaches her MCP host's stdio to the tunnel
kf mcp connect --relay wss://relay.example.com --room auto \
  --expect @bob --pad-bucket 4096 -f alice.flower -s ab.session
```

Point Alice's MCP host (any client that speaks MCP over stdio) at that
`kf mcp connect` command.

## 4. Same machine or same LAN: skip the relay

```bash
# same machine: an owner-only 0600 Unix socket instead of a relay
kf mcp serve --listen unix:///tmp/ab.sock --expect @alice \
  --policy policy.json -f bob.flower -s ab.session -- node my-mcp.mjs
kf mcp connect --connect unix:///tmp/ab.sock --expect @bob \
  -f alice.flower -s ab.session

# across a LAN: TCP, optionally wrapped in outer TLS (--tls ...)
kf tunnel listen  --listen tcp://0.0.0.0:7700 --expect @alice -s ab.session
kf tunnel connect --connect tcp://10.0.0.5:7700 --expect @bob -s ab.session
```

The TCP listener is for a private network. On a public address, let only your
peer through the firewall, or use the relay above.

`kf tunnel` carries plain lines instead of MCP, for anything that reads and
writes stdin and stdout.

## Check it worked

Alice's MCP host lists Bob's tools, and a call to a tool outside the policy
comes back as a refusal (JSON-RPC error `-32003`) that never reaches Bob's
server. Kill the network for a moment: the tunnel reconnects and resumes.

## Learn how it works

- [Agent tunnels](wiki:agent-tunnels): the handshake, the ratchet, framing
  and reconnects.
- [Tool policy reference](wiki:tool-policy): every policy field.
- [Relay](wiki:relay): what the relay can and cannot see.
