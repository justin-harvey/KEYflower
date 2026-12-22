# Multi-tenant garden

A **garden** is a folder of flowers, one per tenant or task (each one a
**plot**). Plots are wired into a topology (ring, star or mesh), agent tunnels
run only along those links, and one plot can be retired without touching the
others.

## Before you start

- [Install](setup:install) done. Knowing [Connect two agents](setup:connect-agents)
  helps: a garden runs the same tunnels, with the keys managed for you.
- With `--own-passphrase`, each plot gets its own passphrase, so one operator
  cannot unlock another's plot. For scripts, set
  `KEYFLOWER_PLOT_PASSPHRASE_<PLOT>` (for example
  `KEYFLOWER_PLOT_PASSPHRASE_ACME`).

## 1. A star garden: one hub, one key per tenant

```bash
# a star garden: one hub, one keyfile and passphrase per tenant
kf garden init --name ops --topology star --hub hub --dir ./ops-garden
kf garden plant hub  --tenant core --own-passphrase --dir ./ops-garden
kf garden plant acme --tenant acme --own-passphrase --dir ./ops-garden
kf garden wire --dir ./ops-garden
kf garden policy grant acme --tools echo,add --dir ./ops-garden
```

`kf garden policy grant` writes the tool policy for you: without `--methods`
it adds the MCP handshake plus `tools/list` and `tools/call`.

## 2. Serve tools from the hub to a tenant

```bash
# serve MCP from the hub to acme over a local socket
kf mcp serve --garden ./ops-garden --plot hub --peer acme \
  --listen unix:///tmp/hub.sock -- node my-mcp.mjs
kf mcp connect --garden ./ops-garden --plot acme --peer hub \
  --connect unix:///tmp/hub.sock
```

The same `--garden DIR --plot A --peer B` flags work with `--relay` and
`--room auto`, or TCP, exactly as in [Connect two agents](setup:connect-agents).

## 3. Or a ring, with a task per plot

```bash
# initialize a multi-flower garden and plant isolated tenant/task plots
kf garden init --name ops --topology ring --dir ./ops-garden
kf garden plant hub     --tenant core   --own-passphrase --dir ./ops-garden
kf garden plant acme    --tenant acme   --task billing --own-passphrase --dir ./ops-garden
kf garden plant globex  --tenant globex --task audit   --own-passphrase --dir ./ops-garden

# wire the pairwise links, then print the public view
kf garden wire   --dir ./ops-garden
kf garden view   --dir ./ops-garden --json

# attach encrypted MCP tunnels over Unix sockets, TCP, or a blind relay (--relay --room auto)
kf mcp serve   --garden ./ops-garden --plot hub  --peer acme --listen unix:///tmp/hub.sock -- node my-mcp.mjs
kf mcp connect --garden ./ops-garden --plot acme --peer hub  --connect unix:///tmp/hub.sock
```

## 4. Run the whole garden in memory

```bash
# coordinated ticks and migrations across every plot, with a REPL
kf garden live   --dir ./ops-garden --repl --json
```

## 5. See it on a map

```bash
kf garden status --dir ./ops-garden --json   # plots, health alerts, topology
kf garden view --dir ./ops-garden            # prints a setup/garden.html#g=... viewer link
```

The view is strictly public (view tags, key health, topology; no key bits).
Open the printed link on this site, or paste it into the
[Garden view](setup:garden-view).

## 6. Retire one plot, live

```bash
# retire acme live: scrub its keys, revoke its tool access on open tunnels, emit a revocation
kf garden retire acme --scrub --emit-revocation ./acme.revoke.json \
  --dir ./ops-garden

# or retire one plot of the ring and emit its signed revocation certificate
kf garden retire globex --scrub --emit-revocation ./globex.revoke.json --dir ./ops-garden
```

Share the `.revoke.json` file with anyone who pinned that plot: importing it
(`kf id crl import`) makes every `kf` command refuse that key.

## Check it worked

`kf garden status` lists every plot with its health, and after a retire the
plot is gone and its fingerprint is out of the policy.

## Learn how it works

- [Gardens & topologies](wiki:gardens): plots, edges, policy and retirement.
- [Tool policy reference](wiki:tool-policy#gardens-kf-garden-policy): the
  `kf garden policy` commands.
- [Identity & trust](wiki:identity): revocation certificates.
