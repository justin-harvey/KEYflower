# KEYflower Zero-Trust Rendezvous Relay

A stateless, zero-dependency WebSocket (`ws://` / `wss://`) blind ciphertext forwarder for online KEYflower agents behind NAT or firewalls.

## Security Model

- **Zero secrets on the relay:** The relay holds no keys, writes nothing to disk, and never inspects frame contents.
- **No secret pollen over the wire:** Online agents pair with `kf pair` (3-message ML-DSA-87 authenticated ephemeral ML-KEM-1024 handshake with fail-closed identity pinning and local CRL checks), then run `kf tunnel` or `kf mcp` over the same relay using the resulting double-ratchet session.
- **Rooms belong to their peers:** when a `--room auto` room is full, a newcomer that proves (ML-DSA-87) to be one of the two identities the room is named after gets in, and occupants that can't prove it are put out. Only then does the relay learn the two fingerprints. Rooms with a name of their own stay first come, first served.
- **Abuse controls:** 2-peer room cap, max rooms (`--max-rooms`), per-IP connection cap (`--max-conns-per-ip`), pre-buffer frame ceiling (`--max-frame`), per-connection frame rate limit, bounded pending buffer for startup races, and optional `Authorization: Bearer <token>` gating via `--auth-token` or `KEYFLOWER_RELAY_TOKEN`.

## Run Locally (Node 24+)

```bash
kf relay serve --listen 127.0.0.1:8080
# Optional TLS, auth token, and NDJSON telemetry:
kf relay serve --listen 0.0.0.0:8443 --tls --tls-cert cert.pem --tls-key key.pem \
  --auth-token "$KEYFLOWER_RELAY_TOKEN" --max-rooms 512 --idle-ms 300000 --json
# Health check:
curl http://127.0.0.1:8080/healthz
```

## Connect Online Agents (`--relay` + `--room auto`)

```bash
# 1. Pair online via ML-KEM-1024 + ML-DSA-87 (never sends secret 0600 pollen):
kf pair --relay wss://your-app.fly.dev --room auto --role responder --expect @alice -f bob.flower -s ab.session
kf pair --relay wss://your-app.fly.dev --room auto --role initiator --expect @bob   -f alice.flower -s ab.session

# 2. Run an encrypted, policy-gated MCP tunnel over the same blind relay:
kf mcp serve   --relay wss://your-app.fly.dev --room auto --expect @alice --policy policy.json --pad-bucket 4096 -f bob.flower -s ab.session -- node server.mjs
kf mcp connect --relay wss://your-app.fly.dev --room auto --expect @bob --pad-bucket 4096 -f alice.flower -s ab.session
```

`--room auto` derives an opaque deterministic room ID (`kf-<32-hex>`) from the
sorted pair of pinned ML-DSA-87 fingerprints (plus optional `--topic`) so peer
identities never appear in the relay URL (`/room/<id>`). Pass `--auth-token` or
set `KEYFLOWER_RELAY_TOKEN` on both server and clients for private relays.

## Run with Docker

```bash
docker build -f relay/Dockerfile -t keyflower-relay .
docker run --rm -p 8080:8080 keyflower-relay
```

Optional access token:

```bash
docker run --rm -p 8080:8080 -e KEYFLOWER_RELAY_TOKEN="your-secret-token" keyflower-relay
```

## Deploy to Fly.io

Edit `app` and `primary_region` in `relay/fly.toml`, then run from the repository root:

```bash
fly deploy --config relay/fly.toml --dockerfile relay/Dockerfile
```

Fly terminates TLS (`wss://your-app.fly.dev/room/<id>`), while KEYflower keeps ML-DSA-87 pinning, ML-KEM-1024 key agreement, AES-256-GCM AEAD, and deny-by-default MCP policy enforcement 100% end-to-end.
