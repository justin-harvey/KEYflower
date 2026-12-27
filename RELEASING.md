# Releasing KEYflower

For the maintainer. The release key stays offline: only you run the two `sign`
steps. `npm pack` stops if the flower rules are not signed.

```bash
V=0.4.0; KEY=/path/to/release.key

# 1. Once per version of the flower rules (skip if it already says "signed")
node cli.mjs bouquet pack verify
node cli.mjs bouquet pack sign --key "$KEY"
git add site/flowers/lib/bouquet-pack.sig.json && git commit -m "Sign rule pack v1"

# 2. Check, build, sign, verify
npm test && npm run test:cnsa-only
npm pack
npm run release:sign -- keyflower-$V.tgz --key "$KEY"
npm run release:verify -- keyflower-$V.tgz

# 3. Publish that exact file, so npm and GitHub carry the same bytes
npm publish keyflower-$V.tgz
git tag v$V && git push origin main v$V
gh release create v$V keyflower-$V.tgz keyflower-$V.tgz.sig --title "KEYflower v$V" --notes-file NOTES.md

# 4. In wiki/pages/releases.md make the new version "Current release", then
npm run wiki:build   # commit and push to main: this deploys the site
```

0.4.0 is released from `main`. Do step 4 last: the site says which version is on npm.

Before the next release, update in one commit: `version` in `package.json`,
`RELEASED` in `scripts/wiki-gen.mjs`, the version stamps in `site/`, the counts
in `README.md`, `SKILL.md` (both copies) and `site/llms.txt`, and the table and
notes in `wiki/pages/releases.md`; then `npm run wiki:build && npm run setup:build`.
A published version can't be replaced on npm, only followed by a new one.
