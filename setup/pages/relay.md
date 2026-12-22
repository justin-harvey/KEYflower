# Run your own relay

The relay is a small WebSocket server that only forwards encrypted frames
between two peers. It holds no keys and stores nothing, so you can run it
anywhere, including on hardware you do not fully trust.

## Before you start

- [Install](setup:install) for the plain command, or Docker, or a Fly.io
  account. The Docker and Fly.io builds run from a clone of the repo:

```bash
git clone https://github.com/justin-harvey/KEYflower.git
cd KEYflower
```

## 1. On one machine

```bash
kf relay serve --listen 127.0.0.1:8080
curl http://127.0.0.1:8080/healthz
```

With TLS, an access token and JSON logs:

```bash
kf relay serve --listen 0.0.0.0:8443 --tls --tls-cert cert.pem --tls-key key.pem \
  --auth-token "$KEYFLOWER_RELAY_TOKEN" --max-rooms 512 --idle-ms 300000 --json
```

## 2. In Docker

```bash
docker build -f relay/Dockerfile -t keyflower-relay .
docker run --rm -p 8080:8080 keyflower-relay
docker run --rm -p 8080:8080 -e KEYFLOWER_RELAY_TOKEN="your-secret-token" keyflower-relay
```

## 3. On Fly.io

Edit `app` and `primary_region` in [relay/fly.toml](repo:relay/fly.toml),
then from the repo root:

```bash
fly deploy --config relay/fly.toml --dockerfile relay/Dockerfile
```

Fly terminates TLS, so peers connect to `wss://your-app.fly.dev`.

## 4. Point your agents at it

```bash
kf pair --relay wss://your-app.fly.dev --room auto --role responder --expect @alice -f bob.flower -s ab.session
kf pair --relay wss://your-app.fly.dev --room auto --role initiator --expect @bob   -f alice.flower -s ab.session
```

For a private relay, set the same token on the relay and on every client:
`--auth-token` or the `KEYFLOWER_RELAY_TOKEN` environment variable.

## Check it worked

`/healthz` answers, and two agents pair through it
([Connect two agents](setup:connect-agents)).

## Learn how it works

- [Relay](wiki:relay): limits, tokens, and what the relay can see.
- [Agent tunnels](wiki:agent-tunnels): what travels through it.
