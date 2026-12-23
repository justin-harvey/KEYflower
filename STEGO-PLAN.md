# KEYflower Hidden Bouquets: semantic steganography (milestone plan)

_Status (2026-12-23): planned, nothing built. S0 (this plan) is written; the open decisions lock at the start of S1._

## The idea in one line

Hide a short secret in **what a bouquet picture shows and how it is arranged**
(which flowers, in which order, in which colors, at which heights), never in
the pixels. Anyone can look at the picture. Only the person you paired with can
read it, and to everyone else it is just another KEYflower bouquet.

## Why semantic / compositional rules, not pixels

Classic image steganography hides bits in pixel noise (least significant bits,
JPEG coefficients). That has two well-known problems:

1. **It does not survive the trip.** Messaging apps and social networks resize
   and recompress images, which wipes pixel-level bits.
2. **It is detectable.** Statistical steganalysis is very good at spotting
   tampered pixel noise.

Semantic steganography moves the message up a level, into the *content* of the
picture. A rose on the left and a delphinium on the right is still a rose on
the left and a delphinium on the right after a screenshot, a resize, or a pass
through JPEG at quality 60. The message lives in choices a viewer would read
as composition, not in noise.

**Compositional rules** are what keep this from being detectable. A bouquet
picked by raw random bits would look odd: three line flowers in a row, clashing
colors, a filler as the centerpiece. So every bouquet, hidden message or not,
follows the same small grammar taken from floristry:

- an odd number of stems (3, 5 or 7);
- one focal flower at the center (rose, peony, sunflower, hydrangea, orchid,
  lily, calla lily, gerbera), two at most;
- line flowers (delphinium, snapdragon) at the outer edges and tallest;
- mass flowers (tulip, daisy, carnation, cosmos, zinnia, chrysanthemum, aster,
  ranunculus, scabiosa, lisianthus, periwinkle) between the edges and the focal;
- fillers (mimosa, baby's breath, lily of the valley) only in edge or gap slots;
- one color scheme per bouquet (single hue, two neighboring hues, or two
  opposite hues), with white and green always allowed;
- relative heights from a short list of shapes (fan, dome, crescent), never a
  random skyline.

The message picks *which* rule-following bouquet gets drawn. Because ordinary
bouquets are drawn from the same grammar with fresh random bits, and a hidden
message is encrypted first (so its bits look random too), a bouquet that
carries a message and one that does not come from the same distribution.

## What already exists to build on

KEYflower already has most of the cover generator:

- `site/flowers/lib/` holds 24 species, each with its own color palettes
  (3 to 9 colorways, the sunflower has one fixed look), and one shared engine
  (`engine.mjs`) that draws any mix of stems into one scene and renders it as
  a colored character grid (130 x 130 cells).
- `site/flowers/lib/phenotype.mjs` already turns a 16-byte public view tag
  into a bouquet (`phenotypeFromTag`: 3 to 5 distinct species from a seeded
  shuffle). Today that is a picture of a key, not a hiding place: no rules,
  no colors, no heights.
- `site/lib/fountain.mjs` (QR pairing) is a working erasure code, and
  `src/suite.mjs` has HKDF-SHA384 and HMAC-SHA384.
- The setup portal and `setup/pair.html` show the pattern for a local-only
  browser tool that reads camera or file input, and `kf garden view` shows the
  pattern for a CLI command that prints a viewer link with the data in the
  `#fragment` (never sent to a server).

## How it works (design)

### 1. The grammar is the codebook

A bouquet is a short list of **slots**, left to right. Each slot has a role
(focal, mass, line, filler), a species, a colorway and a height rank. The
grammar says which combinations are allowed. Every allowed bouquet gets a
number (ranking), and every number in range maps back to exactly one bouquet
(unranking). Encoding a message = encrypt it, read the ciphertext as a number,
draw the bouquet with that number.

**Power-of-two grammar (recommended, D2).** If every choice the grammar offers
is a power of two in size (8 focal flowers, 4 mass flowers per mass slot from
disjoint pools, 2 or 4 colorways per stem under the scheme, 4 height shapes),
then each slot carries a whole number of bits, uniform random bits give exactly
the grammar's distribution, and decoding is a plain mixed-radix read. Disjoint
pools per slot also make "no species twice" automatic. The cost is a few bits
of capacity compared with counting every allowed bouquet, and in return the
encoding is exact (no statistical leak to tune) and a misread slot damages only
that slot's bits.

### 2. Capacity

Rough numbers from a draft grammar over the real palettes (S1 computes the
exact figure from the final grammar and pins it in a test):

| Bouquet | Hidden bits (species + colors) | Plus height shape |
|---|---|---|
| 3 stems | about 17 | about 19 |
| 5 stems | about 26 | about 30 |
| 7 stems | about 31 | about 44 |

For comparison, today's `phenotypeFromTag` bouquets span about 22 bits of
species choice with no rules at all.

That is small on purpose. A single bouquet holds a 32-bit check value and very
little else, so real payloads use a **flower stall**: one picture holding a grid
of 4 to 9 bouquets, about 120 to 280 bits per image. That is enough for a
128-bit key plus its check value plus one parity bouquet. It is **not** a way
to move files.

### 3. The envelope (crypto)

- **Key:** derived from the pair's shared storage key with HKDF-SHA384 under new
  labels `<domain>/stego/v1/enc` and `<domain>/stego/v1/mac` (added to
  `CRYPTO-INVENTORY.md` in S2). Optional `--epoch` binding derives from the
  living-key epoch instead, so once both sides `kf grow`, old hidden bouquets
  become unreadable even to them.
- **Framing (SIV style):** `tag = HMAC-SHA384(macKey, version || epoch || index || payload)`
  truncated to 32 bits; `ciphertext = payload XOR HKDF-Expand(encKey, tag)`;
  the bouquet carries `tag || ciphertext`. The tag doubles as the nonce, so no
  extra nonce bits are spent. Identical messages under the same key and epoch
  give the identical bouquet, which is why the epoch is in the MAC input.
- **Nothing here:** a random bouquet passes the 32-bit check with odds of about
  1 in 4 billion, so `reveal` on an ordinary bouquet says "nothing hidden here"
  and that answer is the normal case.
- **Sets:** a stall carries a set index in the MAC input so bouquets cannot be
  reordered or mixed between messages. One XOR parity bouquet per set recovers
  any single unreadable bouquet; `fountain.mjs` is the fallback only if
  payloads ever grow past a stall.
- **Post-quantum:** symmetric only (256-bit keys, SHA-384), so a quantum
  computer gains nothing useful beyond Grover's square root. No new signature
  domain: a signature (ML-DSA-87 is 4,627 bytes) does not fit in a picture.

### 4. Drawing the picture

- The engine gets a **composition mode**: species, order, colorway and height
  shape come from the decoded slots instead of the scene PRNG. Everything that
  carries no bits (leaf placement, small lean jitter, star field) stays random,
  drawn the same way for ordinary and hidden bouquets.
- **Stills only.** Live bouquets cycle their colors after they open, which would
  scramble the colorway bits, so both ordinary and hidden exports are full-bloom
  frozen frames with color cycling off.
- Output is a PNG from the browser (canvas), either one bouquet or a stall grid.

### 5. Reading the picture

Two readers, built in order:

1. **Exact reader (lossless).** For a PNG that went through untouched (file
   attachments in Signal, email, AirDrop): find the character grid, then for
   each slot compare against the 24 species rendered by the same engine
   (analysis by synthesis, no trained model), then classify the colorway.
2. **Robust reader.** For screenshots, resizes and JPEG: register the grid from
   the glyph lattice, classify per slot with a confidence score, and treat a
   low-confidence bouquet as an erasure for the parity bouquet to repair. This
   is the riskiest part of the plan and has a go/no-go gate (S5).

Image decoding happens in the browser tool (the browser decodes PNG and JPEG
for free). The CLI hides and reveals from a **composition string** (the slots
as text), prints a viewer link with the composition in the `#fragment`, and in
S6 may read lossless PNG through `node:zlib` if that stays small. No JPEG
decoder in Node and no new runtime dependency.

## What it is for

- **Prove it is you, in public.** Post a bouquet that carries a fresh check
  value; your paired contact confirms it came from the holder of your shared
  key, while everyone else sees a flower picture.
- **A meeting point.** Hide a relay room code and an expiry in a profile picture
  or a post, so two agents or people can find each other without a visible
  message.
- **Hand over a short secret.** A 128-bit key or a passphrase seed inside one
  flower-stall picture.
- **A canary.** One bit, renewed each epoch: "all is well".

## Threat model and honest limits

| Who or what | What they get |
|---|---|
| Someone without the key | Cannot read the message. Cannot tell a bouquet with a message from one without, because both come from the same grammar (exact under the power-of-two grammar, assuming HMAC and HKDF behave as random functions). |
| Someone who knows KEYflower | Sees that you post KEYflower bouquets. **Hidden bouquets hide the message, not the fact that you use KEYflower.** |
| A platform that edits images | Recompression and resizing are what the robust reader is for. Cropping off whole bouquets, mirroring, heavy filters or redrawing breaks it. |
| An active warden who swaps a flower | The check value fails and reveal says "nothing hidden here". Integrity, not availability. |
| Someone who watches when you post | Timing and frequency are visible. Out of scope. |
| Someone who later gets the pair key | Can read every old hidden bouquet under that key, unless you used `--epoch` and have grown past it. |
| Someone who forces you to hand over the key | No deniable second message in v1. |
| Malformed images sent to the reader | The reader runs locally in the browser on untrusted input; S7 fuzzes it. |

Non-goals: pixel (LSB / DCT) steganography; hiding files; hiding that you use
KEYflower; deniable encryption; photo-realistic flowers from an image model (it
would need a model dependency and lose the exact-distribution property).

## Open decisions

| # | Decision | Recommendation |
|---|---|---|
| D1 | Move ordinary bouquets (`kf view`, the bouquet page, the garden view) onto the grammar, which changes how every existing view tag looks | **Yes.** Without it hidden bouquets are the only rule-following ones and stand out. View tags are public pictures, not keys, so nothing breaks except the look; call it out in the release notes. |
| D2 | Power-of-two grammar (exact, simple) or maximum-capacity grammar (a few more bits, needs a statistical bound) | **Power-of-two.** |
| D3 | Key source: pair storage key only, or also a passphrase mode | **Pair key, with optional `--epoch`.** Passphrase mode later if asked for. |
| D4 | Where images are decoded | **Browser tool for images; CLI for composition strings** (plus lossless PNG via `node:zlib` if cheap). |
| D5 | Names | Plain name **Hidden bouquets**; CLI `kf bouquet hide`, `kf bouquet reveal`, `kf bouquet capacity`; portal tool `setup/hidden-bouquet.html`. |
| D6 | Status while building | Preview module: wiki page `noindex`, "Preview, not audited" stamp, no marketing page until S7 passes. |

## Milestones

Level of effort is in focused build sessions (one session is roughly half a day
of agent work plus a maintainer review). Total: **10 to 15 sessions**, about 3 to 5
weeks at the current pace. Critical path: S1, S3, S5.

| Milestone | Deliverable | Effort | Status |
|---|---|---|---|
| S0 | This plan: grammar draft, capacity estimate, envelope, threat model, decisions | 1 session | Done |
| S1 | Grammar engine: pure zero-dependency `bouquet-grammar.mjs` (rules, ranking and unranking, capacity), ordinary bouquets moved onto it | 1 to 2 sessions | Planned |
| S2 | Envelope: keys, SIV framing, sets with a parity bouquet, `CRYPTO-INVENTORY.md` labels, test vectors | 1 session | Planned |
| S3 | Composition renderer: engine composition mode, still frames, flower-stall layout, PNG export in the browser | 2 sessions | Planned |
| S4 | Exact reader for untouched PNGs, end to end hide then reveal | 1 session | Planned |
| S5 | Robust reader for screenshots, resizes and JPEG, with a go/no-go gate | 2 to 4 sessions | Planned |
| S6 | CLI, portal guide and tool, MCP tools | 1 to 2 sessions | Planned |
| S7 | Steganalysis and hardening, fuzzing, threat model review, wiki page goes live | 1 to 2 sessions | Planned |

A **minimum useful slice** is S0 to S4 plus the S6 CLI and portal tool, about
7 to 9 sessions: it works whenever the picture travels as a file (most chat
attachments and email), and simply skips the screenshot and social media case.

### S1: Grammar engine

- `site/flowers/lib/bouquet-grammar.mjs` (zero DOM, zero `node:crypto`, like
  `phenotype.mjs`): role table for all 24 species, slot templates for 3, 5 and
  7 stems, color schemes from palette hues, height shapes, power-of-two pools.
- `rank(composition)` / `unrank(n)` / `capacityBits(format)` /
  `sampleOrdinary(randomBytes)` / `toCompositionString` / `parseCompositionString`.
- `phenotypeFromTag` becomes `sampleOrdinary` fed by the view tag (D1).
- **Done when:** every number in range unranks to a rule-valid bouquet and ranks
  back to itself (exhaustive for 3 stems, sampled for 5 and 7); ordinary
  bouquets and bouquets from random numbers match per slot (chi-square, 10^5
  draws); exact capacity pinned in the test; existing `test:l5` updated for the
  new look; no em dashes; root gate green.

### S2: Envelope

- `stego.mjs`: `deriveStegoKeys`, `seal(payload, {epoch, set})`,
  `open(slots)` returning the payload or "nothing hidden here", set split and
  join with one XOR parity bouquet.
- HKDF labels in `CRYPTO-INVENTORY.md`; known-answer vectors in `test/kat.mjs`.
- **Done when:** round trip for 1 to 9 bouquet sets; any single missing bouquet
  in a set is recovered; wrong key, wrong epoch, reordered or mixed sets all
  return "nothing hidden here"; 10^5 ordinary bouquets produce zero false
  reveals; CNSA-only gate green.

### S3: Composition renderer

- `engine.mjs` composition mode (slots in, PRNG only for non-carrying detail);
  still-frame export (full bloom, color cycling off); flower-stall grid layout;
  `canvas.toBlob` PNG export.
- **Done when:** in a real browser (Playwright, like `test:site`), a composition
  renders to a PNG with zero console errors, the same composition renders the
  same slots every time, and ordinary stills and hidden stills use the same
  code path.

### S4: Exact reader

- Grid finder plus per-slot species and colorway classifier by analysis by
  synthesis against the engine's own renders.
- **Done when:** 10^3 random compositions (all three sizes and stalls) read back
  exactly from untouched PNGs; hide then reveal works end to end in the browser.

### S5: Robust reader (go/no-go)

- Glyph-lattice grid registration, confidence scores, erasures handed to the
  parity bouquet.
- Test matrix in the headless browser: JPEG quality 90, 75, 60; downscale to
  75% and 50%; screenshot with margins and a status bar; PNG to JPEG to PNG.
- **Go when:** at least 99% of bouquets read exactly across the matrix and at
  least 99.9% of stalls decode with the parity bouquet, with zero false
  reveals. **No-go:** ship lossless only (S4), say so plainly in the limits, and
  park the robust reader.

### S6: CLI, portal, MCP

- `kf bouquet hide --text|--in FILE [--epoch] [--stall N] [-f FILE]` prints a
  composition string and a viewer link (`#fragment` only);
  `kf bouquet reveal <composition|PNG>`; `kf bouquet capacity`.
- Portal guide "Hide a message in a bouquet" and the local-only tool
  `setup/hidden-bouquet.html` (hide, download PNG, reveal by file drop or
  camera; nothing leaves the page).
- MCP tools `bouquet_hide` / `bouquet_reveal` on composition strings, behind the
  existing tool policy.
- **Done when:** `test:setup` parses the new commands against `kf --help`;
  the portal tool passes the `test:site` browser checks; CLI and browser agree
  on the same composition strings.

### S7: Steganalysis and hardening

- Distinguisher suite: species, pair-adjacency, colorway and height statistics,
  plus a simple trained classifier, all at chance (within confidence bounds)
  between ordinary and hidden bouquets.
- Fuzz the reader with malformed and adversarial images; review the threat
  model; flip the wiki page from plan to live; decide on a marketing mention.
- **Done when:** distinguishers at chance, fuzz clean, honest limits reviewed by the
  maintainer.

## Risks

- **Robust reading may be harder than planned** (S5). The character-grid look
  helps (strong edges, few colors) and the parity bouquet absorbs single
  failures, but if it misses the gate the feature ships lossless only.
- **Color under JPEG.** Neighboring colorways (two pinks) may blur together;
  the grammar may need to keep only colorways that stay apart under
  compression, which lowers capacity a little.
- **The look changes (D1).** Every existing view-tag bouquet will look different
  after S1. Harmless for security, visible to users.
- **Small capacity is the point, and also the limit.** Anyone expecting to hide
  a document will be disappointed; the wiki and portal must say "short secrets
  only" up front.
