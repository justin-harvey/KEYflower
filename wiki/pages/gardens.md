# Gardens & topologies

A **garden** runs many flowers together in one workspace: one **plot** per
tenant, agent or task. Each plot is a full flower of its own, so one customer
or agent can be paired, rotated or cut off without touching the rest. It is the
alternative to one shared master key for everybody, a loose folder of keyfiles,
or a full key-management cluster for a small local fleet.

## What each plot keeps to itself

Every plot has its own:

- living root key, ticking in memory when the garden runs live;
- ML-DSA-87 identity key and fingerprint;
- storage keyring for files;
- optional passphrase of its own (`--own-passphrase`, changed later with
  `kf garden passwd`), so one operator cannot unlock another's plot.

Plots are labelled with a tenant and a task, for example tenant `acme`, task
`billing`.

## Topologies: who is linked to whom

Plots that need to talk are joined by **edges**. Each edge is an independent
pairwise link with its own root, made from an ML-KEM-1024 + ML-DSA-87
migration between the two plots. Encrypted agent tunnels (`kf mcp`,
`kf tunnel`) run along these edges, and nowhere else.

The topology decides which edges exist. Plot names are sorted first, so the
same set of plots always gives the same edges.

| Topology | Edges | Good for | Links for n plots |
|---|---|---|---|
| `ring` | Each plot to the next, the last back to the first | A chain of agents that pass work along | n (1 for two plots) |
| `star` | One hub to every other plot, no plot-to-plot links | One coordinator talking to isolated tenants | n − 1 |
| `mesh` | Every plot to every other | A small team of agents that all need each other | n(n − 1) / 2 |
| `none` | No links | Plots that only need isolated keys, no channels | 0 |

In a `star`, the hub is named with `--hub` (otherwise the first plot by name).
Tenants in a star cannot reach each other directly, only through the hub.

## Tool access, per peer

On top of the topology, each edge carries a **tool policy**: which tools one
plot may call on another over MCP. Access is deny-by-default and keyed to the
verified peer fingerprint, not to a name the peer claims.
`kf garden policy grant|revoke|sync|show` manages it. See
[Tool policy reference](tool-policy.md) and [Agent tunnels](agent-tunnels.md).

## Retiring a plot

`kf garden retire <plot>` takes one plot out without disturbing its siblings:

- it wipes the plot's keys from memory, and with `--scrub` overwrites and
  removes its files;
- it drops only that plot's edges;
- it revokes the plot's tool access **live**, on tunnels that are already open;
- with `--emit-revocation <file>` it writes a signed revocation certificate
  that other machines can import into their local revocation list, so the
  retired identity fails closed everywhere.

In the project's adversarial runs, a retire on a live garden evicted the plot
in about 433 ms with zero failures on the surviving plots. Numbers are on
[Benchmarks](benchmarks.md).

## The public garden view

`kf garden view --json` prints a strictly public description of a garden:
each plot's 16-byte view tag, its storage key health, and the topology labels.
No key bits are in it. The [garden view](../../site/setup/garden.html) renders that
description as a map with live health bars, entirely offline (decorative
flower animations load PixiJS only when online). See [Key health](key-health.md).

## Running a garden

The commands, in order: `kf garden init` (name and topology),
`kf garden plant` (one per plot), `kf garden wire` (create the edges),
`kf garden policy` (tool access), `kf mcp` / `kf tunnel` with
`--garden DIR --plot A --peer B` (attach channels), `kf garden live` (run it
all in memory with coordinated ticks and migrations), and `kf garden retire`.
A step-by-step guide will live in the setup portal; until then the full
command list is on the [garden view](../../site/setup/garden.html) and in the
[CLI reference](cli.md).

## Where next

- **How a channel between two plots works:** [Agent tunnels](agent-tunnels.md)
  and [Encrypted chat & the ratchet](encrypted-chat.md).
- **How revocation works across machines:** [Identity](identity.md).
- **Try it:** plant plots and switch between ring, star and mesh on the
  [garden view](../../site/setup/garden.html).
