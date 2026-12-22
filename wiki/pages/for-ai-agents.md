## Two files written for agents

KEYflower ships two plain-text files meant to be read by AI agents and coding
assistants rather than people. Both are reproduced in full below, so this page
is also the easiest way for a person to check what an agent is being told.

| File | Live at | What it is |
|---|---|---|
| `site/llms.txt` | [keyf1ower.netlify.app/llms.txt](https://keyf1ower.netlify.app/llms.txt) | The [llms.txt](https://llmstxt.org/) summary: what KEYflower is, install, entry points, links, honest limits. |
| `SKILL.md` | [keyf1ower.netlify.app/SKILL.md](https://keyf1ower.netlify.app/SKILL.md) | An agent skill: security rules plus copy-paste workflows for identity, pairing, MCP tunnels, signing and gardens. |

`SKILL.md` is kept in two places (the repo root, which npm ships, and `site/`,
which the website serves); `npm run test:online` fails if the two copies ever
differ. `test:wiki` checks that every `kf` command either file mentions exists
in the [CLI reference](cli.md), so an agent is never told to run a command that
is not there.

## How an agent should use them

1. Read `llms.txt` first to decide whether KEYflower fits the task.
2. Load `SKILL.md` before running any `kf` command. Its "Critical Security
   Rules" section is the part that matters most: never send pollen over an
   untrusted network (use `kf pair` online), always pin a peer with `--expect`,
   import revocations into the local CRL, and always run an exposed MCP server
   with `--policy`.
3. For exact flags, use `kf <command> --help` or the [CLI reference](cli.md);
   for code, the [Library API](library-api.md).

The npm package version described in these files is the published release; a
few entry points on `main` are newer (see [Library API](library-api.md)).
