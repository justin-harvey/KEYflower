# Marketing page archive

Frozen copies of marketing pages as they were just before their plain-language
rewrite (W7: `index`, `agents`, `identity`, `files`; W8: `bouquet`,
`agent-wallet`, `agent-gateway`). They are not published
(Netlify serves `site/` only).

They exist so nothing written for the old pages is lost:

- `scripts/wiki-gen.mjs` harvests the glossary from these copies as well as
  the live pages, so every old tooltip keeps its glossary entry.
- `test/wiki-build.mjs` and `test/setup-build.mjs` run their W1 to W6
  "copied before cut" checks (and the W5 module-page check) against these copies, so the wiki and portal must
  keep holding everything the old pages said.

Do not edit these files. When a later milestone rewrites another page, add a
new folder (for example `pre-w9/`) the same way. The newest folder holding a
page wins (`preRewritePage` in `scripts/wiki-gen.mjs`).
