# Tool policy builder

A tool policy is a small JSON file that `kf mcp serve --policy policy.json`
checks on every message, after decryption and identity checks and before the
message reaches your MCP server. Peers are named by their verified identity
fingerprint, and anything not listed is refused.

Fill in the form and copy or download the result. It runs in this page only:
nothing is sent anywhere, and no key or passphrase is ever needed, because a
policy holds none.

{{widget}}

## How the defaults work

- Leave **Methods** empty and the builder adds what `kf garden policy grant`
  adds: the MCP handshake (`initialize`, `notifications/initialized`,
  `ping`), plus `tools/list` and `tools/call` when you list tools, the
  resource list and read methods when you list resources, and the prompt list
  and get methods when you list prompts.
- `*` is a wildcard: `search_*` allows every tool whose name starts with
  `search_`. A deny pattern always wins over an allow.
- Batches (several calls in one message) stay refused unless you tick
  **Allow batches**.

Save the file next to your server and start it with
`kf mcp serve ... --policy policy.json`. The policy is reloaded whenever the
file changes, so an edit takes effect on the next call, with no restart.

## Learn how it works

- [Tool policy reference](wiki:tool-policy): every field, and what happens
  when the file is invalid.
- [Connect two agents](setup:connect-agents): where the policy plugs in.
