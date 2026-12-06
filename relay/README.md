# KEYflower Zero-Trust Rendezvous Relay

A stateless, zero-dependency WebSocket (`ws://` / `wss://`) blind ciphertext forwarder for online KEYflower agents behind NAT or firewalls.

## Security Model

- **Zero secrets on the relay:** The relay holds no keys, writes nothing to disk, and never inspects frame contents.
- **No secret pollen over the wire:** Online agents pair with `kf pair` (3-message ML-DSA-87 authenticated ephemeral ML-KEM-1024 handshake with fail-closed identity pinning and local CRL checks), then run `kf tunnel` or `kf mcp` over the same relay using the resulting double-ratchet session.
- **Abuse controls:** 2-peer room cap, max rooms (`--max-rooms`), per-IP connection cap (`--max-conns-per-ip`), pre-buffer frame ceiling (`--max-frame`), per-connection frame rate limit, bounded pending buffer for startup races, and optional `Authorization: Bearer <token>` gating via `--auth-token` or `KEYFLOWER_RELAY_TOKEN`.

## Run Locally (Node 24+)

```bash
kf relay serve --listen 127.0.0.1:8080
# Health check:
curl http://127.0.0.1:8080/healthz
```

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
