# Tool policy reference

Encryption and identity pinning answer **who** is on the other end of a
tunnel. They do not answer **what** that peer may do. A tool policy does: it
is a small JSON file that lists, per verified peer, which MCP methods, tools,
resources and prompts it may use. Everything not listed is refused.

## Where the policy sits

`kf mcp serve --policy policy.json` (and `kf mcp connect --policy`) checks
every incoming message **after** it has been decrypted and its sender's
identity verified, and **before** it reaches the MCP server. A refused call
never touches your server: KEYflower answers it itself with an encrypted
JSON-RPC error, code `-32003`, `data.code` `KF_POLICY_DENIED`, and a reason.

Policies are keyed to the peer's verified **identity fingerprint** (the first
16 bytes of the SHA-384 of its ML-DSA-87 public key, 32 hex characters), never
to a name the peer claims. That is why `--policy` requires `--expect`: the
tunnel must be pinned to one identity before a rule can apply to it.

## The file

```json
{
  "v": 1,
  "default": "deny",
  "peers": {
    "<alice fingerprint>": {
      "label": "alice",
      "methods": ["initialize", "notifications/initialized", "ping",
                  "tools/list", "tools/call"],
      "tools": ["search_*"],
      "denyTools": ["search_admin"]
    }
  }
}
```

- `v` is `1`. `default` must be `"deny"`: a policy with any other default is
  rejected when loaded, so the file can never fail open.
- `peers` maps fingerprints (spaces and case are ignored) to rules. A peer
  that is not listed can do nothing at all, not even `initialize`.

## Rule fields

| Field | Checked against | Notes |
|---|---|---|
| `methods` / `denyMethods` | Every JSON-RPC `method` | Required for anything to work; include the MCP handshake methods |
| `tools` / `denyTools` | `params.name` of `tools/call` | |
| `resources` / `denyResources` | `params.uri` of `resources/read`, `subscribe`, `unsubscribe` | URIs with `..` or `.` path segments, backslashes or null bytes (raw or percent-encoded, up to twice) are refused before matching |
| `prompts` / `denyPrompts` | `params.name` of `prompts/get` | |
| `allowBatch` | JSON-RPC batch arrays | Off by default; when on, every item in a batch must pass, or the whole batch is refused |
| `allowResponses` | Messages with `result` or `error` and no `method` | On by default, so replies to your own requests get through |
| `label` | | A note for people; not used for matching |

Patterns are exact strings, with `*` as a wildcard for any run of characters
(`search_*`, `file:///workspace/public/*`). A `deny` match always wins over an
allow match. A method in `methods` with no extra field (for example
`tools/list`) is allowed outright; `tools/call`, the resource methods and
`prompts/get` also need their target to match.

**Do not forget the handshake.** An MCP client starts with `initialize`,
`notifications/initialized` and often `ping`. If `methods` leaves them out,
the session is refused before any tool is listed.

## Changing a policy while tunnels are open

The CLI reloads the policy file whenever it changes on disk (checked on every
message), so a revoke takes effect on the very next call, without restarting
the tunnel. If the file becomes unreadable or invalid, every call is refused
until it is fixed.

## Gardens: `kf garden policy`

In a [garden](gardens.md) you rarely write the file by hand:

| Command | What it does |
|---|---|
| `kf garden policy grant PEER --tools a,b` | Adds or replaces a rule for a plot, an external peer or a raw fingerprint. Without `--methods`, it adds the handshake methods plus `tools/list` and `tools/call` (or the matching list/read and list/get methods for `--resources` and `--prompts`) |
| `kf garden policy revoke PEER` | Removes that peer's rule |
| `kf garden policy sync` | Drops rules for fingerprints that no longer belong to an active plot or link |
| `kf garden policy show` | Lists the rules next to each plot's status |

`grant` also takes `--deny-tools`, `--resources`, `--deny-resources`,
`--prompts`, `--deny-prompts`, `--deny-methods`, `--allow-batch` and
`--label`. The garden's policy file is written `0600`, atomically, and
`kf mcp serve --garden` picks it up automatically. `kf garden retire` removes
the retired plot's rules, which cuts its access on tunnels that are already
open.

## Limits

- **Authorization, not a sandbox.** The policy gates JSON-RPC calls. A tool
  that is allowed can still do anything its process can do, so run untrusted
  tool servers inside OS or container isolation too.
- **It trusts the identity check under it.** A policy is only as good as the
  fingerprint pin; see [Identity](identity.md) and
  [Security model & limits](security-model.md).

## Where next

- **The tunnel the policy guards:** [Agent tunnels](agent-tunnels.md).
- **Per-tenant policies:** [Gardens & topologies](gardens.md).
- **Try it:** the Garden tab of the [agents quick start](../../site/agents.html)
  grants tools and retires a plot live; the [garden view](../../site/setup/garden.html)
  shows the links those policies sit on.
