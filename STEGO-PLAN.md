# KEYflower Hidden Bouquets: semantic steganography (milestone plan)

_Status (2026-12-25): S0 to S5 done and S6 built, as a preview that has not been audited. The exact reader (S4) read 1,003 of 1,003 untouched bouquets in its last soak. The robust reader (S5) read 1,134 of 1,141 bouquets from resized, JPEG-compressed and screenshotted pictures, none of them wrong, and opened all 103 hidden messages. S6 adds the `kf bouquet` commands, the setup portal page, picture keys from `kf pair`, seed packets, agent tools with an owner log, and the signing of rule packs. S7 has its look-alike tests and a first security review (`STEGO-REVIEW.md`). The long soak of the final reader (2026-12-27) opened 2,009 of 2,010 hidden messages in 3,000 damaged pictures, with no wrong bouquet and no false reveal. Still open: the maintainer's review of the limits, and signing the finished rules._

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
  opposite hues), with white and green always allowed (deferred, see finding
  F4: v1 relies on each species' own hand-picked palette);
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

### 2. The rule roulette (which features carry bits)

Species, order and colorway are not the only things a bouquet can vary. The
bouquet pack lists every feature the engine can draw in more than one way, each
with an expected **tier** (how well it survives being shared):

| Tier | Features | Survives |
|---|---|---|
| Robust | species per slot, left-to-right order, colorway | screenshots, resizing, JPEG |
| Medium | leaf count, which side the first leaf grows on, head tilt, head size, height shape, blossom count on the spray species (delphinium florets, snapdragon florets, lily-of-the-valley bells, orchid blooms, mimosa twigs) | resizing and mild JPEG; S5 measures each one |
| Fragile | stem width, leaf length, stem curve | an untouched PNG only |

Petal counts on ring flowers (24 on a daisy, 26 on a chrysanthemum ring) are
left out: they are finer than one character cell and cannot be read back.

For each message, the key **spins a wheel** that decides which features carry
bits, in which order, and how each feature's options map to bit values:

1. A small **header** (the check value) always sits on robust features (D12).
   The wheel for the header comes from the key and epoch, so both sides know it
   in advance.
2. The check value read from the header spins the wheel for the **body**: which
   further features carry the message this time. Different messages use
   different mixes, at no cost in bits.
3. The **sharing mode** limits the wheel: `social` (default) uses robust and
   medium features only; `file` may also land on fragile ones, for pictures
   sent as untouched files.

Two rules keep the roulette safe:

- **Every feature varies in every bouquet.** Features the wheel did not pick
  are filled from the same rules with fresh randomness, and ordinary bouquets
  vary all of them too. Otherwise the variety itself would give hidden
  bouquets away.
- **The key protects the message, not secret rules.** The roulette code is open
  source. What it adds: no fixed place to look, and a message that is hard to
  wipe on purpose, because someone who does not know the spin has to disturb
  every feature, which visibly ruins the picture.

Capacity now varies with the spin and the mode, so the number of bouquets in a
stall varies too; the envelope works that out.

### 3. Capacity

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
to move files. (As built: S1 measured the exact grammar, and S2's protection
against a lost bouquet costs room, so a 128-bit key takes six 7-stem bouquets
in `social` mode and four in `file` mode; see "S2 progress and findings".)

### 4. The envelope (crypto)

- **Key:** derived from the pair's shared storage key with HKDF-SHA384 under new
  labels `<domain>/stego/v1/enc` and `<domain>/stego/v1/mac` (added to
  `CRYPTO-INVENTORY.md` in S2). Optional `--epoch` binding derives from the
  living-key epoch instead, so once both sides `kf grow`, old hidden bouquets
  become unreadable even to them.
- **Framing (SIV style), as built in S2:** `T = HMAC-SHA384(macKey, 0x01 || version || epoch || set || mode || pack id || shape || data bits)`
  truncated to 32 bits, where the data bits are `len || payload || pad` and the
  pad is fresh randomness. Every data and parity cell is masked with an HKDF
  keystream keyed by `T`, and the stall carries `T` on robust features. The tag
  doubles as the nonce, so no extra nonce bits are spent; the random pad under
  the tag means the same short message sealed twice gives unrelated stalls
  (finding F7). The layout and the parity are in "S2 progress and findings".
- **Nothing here:** a random bouquet passes the 32-bit check with odds of about
  1 in 4 billion, so `reveal` on an ordinary bouquet says "nothing hidden here"
  and that answer is the normal case.
- **Sets:** a stall carries a set index (0 to 255) in the MAC input and in
  every wheel and keystream label, and every bouquet's wheels are keyed by its
  position, so bouquets cannot be reordered or mixed between messages. A
  stall of three or more bouquets with room for two copies of the check value
  rebuilds any single unreadable bouquet (S2, finding F6); `fountain.mjs` is
  the fallback only if payloads ever grow past a stall.
- **Roulette seeding:** the header wheel is HKDF output from the key and epoch
  (label `<domain>/stego/v1/wheel`); the body wheel is HKDF output keyed by the
  check value, so it differs per message and both sides rebuild it.
- **Post-quantum:** symmetric only (256-bit keys, SHA-384), so a quantum
  computer gains nothing useful beyond Grover's square root. No signature goes
  inside a picture (an ML-DSA-87 signature is 4,627 bytes). The one new
  signature domain, `keyflower/v2/stego-pack`, signs rule packs (D8).

### 5. Drawing the picture

- The engine gets a **composition mode**: every inventory feature (species,
  order, colorway, height shape, leaf count, head tilt, blossom counts and the
  rest) can be set from decoded values instead of the scene PRNG. Features the
  roulette did not pick, and detail that never carries bits (exact leaf angles,
  sway, star field), stay random, drawn the same way for ordinary and hidden
  bouquets.
- **Stills only.** Live bouquets cycle their colors after they open, which would
  scramble the colorway bits, so both ordinary and hidden exports are full-bloom
  frozen frames with color cycling off.
- Output is a PNG from the browser (canvas), either one bouquet or a stall grid.

### 6. Reading the picture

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

## Reusable across agents: engine, rule packs, skill

The hiding is done by code, never by a model reasoning about pictures, so it
can be taught to many different agents:

- **Generic engine** (`site/lib/stego/core.mjs`): turns any rule pack into a
  codebook, runs the roulette and packs bits. It knows nothing about flowers.
- **Rule packs**: the bouquet pack is the first. A later pack (a bookshelf, a
  skyline, a game board) needs no engine change. Packs are signed (D8) so an
  agent cannot be handed a tampered one that makes hidden pictures easy to spot.
- **Four ways in**: the library (`keyflower/stego`), the CLI (`kf bouquet`),
  the browser tool, and MCP tools (`bouquet_hide`, `bouquet_reveal`) that any
  agent speaking MCP can call. Keys stay inside the tool; the agent passes a
  short message in and gets a bouquet back, or the other way round.
- **A skill file** shipped with the MCP tools teaches an agent when to use it,
  that only short secrets fit, that "nothing hidden here" is the normal answer,
  and what it never does.
- **Owner oversight** (D9): two agents with a shared key can pass hidden
  messages, which is the feature and also exactly what an owner may want to
  watch. Every call goes through the tool policy and into a log the owner can
  read, and the owner can switch the tools off per agent.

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
| Someone who studies the open-source roulette | Learns the menu of features, not which ones a given message used. Without the key the spin is unpredictable. |
| A tampered rule pack | Refused: packs must carry a valid signature (D8). |
| An agent hiding messages from its owner | Not possible through these tools: every call is logged where the owner can read it (D9). |
| Someone who gets a key file or seed packet | Has the key, and reads every picture made with it. It must travel by a different route than the pictures. |
| Someone who steals a flower and its passphrase | Reads every picture made with its picture keys, old ones too. Pairing again only protects new ones. |
| A message meant to steer an AI agent | Revealed text is marked as information, not instructions, and invisible characters are refused. The agent's owner sees it in the log. |

Look-alike results, the S6 review and the full list of limits: `STEGO-REVIEW.md`.


Non-goals: pixel (LSB / DCT) steganography; hiding files; hiding that you use
KEYflower; deniable encryption; photo-realistic flowers from an image model (it
would need a model dependency and lose the exact-distribution property).

## Decisions (locked 2026-12-23)

All twelve were accepted as recommended. D13 (stall size) was added after S2, also as recommended.

| # | Decision | Locked choice |
|---|---|---|
| D1 | Ordinary bouquets (`kf view`, the bouquet page, the garden view) follow the grammar too | **Yes.** Every existing view tag will look different after S1; view tags are public pictures, not keys. Call it out in the release notes. |
| D2 | How exact the encoding is | **Power-of-two choices everywhere**, so uniform bits give exactly the grammar's distribution. |
| D3 | Which key reads a hidden bouquet | **The pair's shared storage key**, with optional `--epoch` binding. Passphrase mode later if asked for. |
| D4 | Where images are decoded | **Browser tool for images; CLI for composition strings** (plus lossless PNG via `node:zlib` if cheap). No JPEG decoder in Node, no new dependency. |
| D5 | Names | **Hidden bouquets**; CLI `kf bouquet hide`, `kf bouquet reveal`, `kf bouquet capacity`; portal tool `setup/hidden-bouquet.html`. |
| D6 | Status while building | **Preview module**: wiki page `noindex`, "Preview, not audited" stamp, no marketing page until S7 passes. |
| D7 | Generic engine or flowers only | **Generic engine plus rule packs.** The engine knows nothing about flowers; the bouquet pack is the first pack. |
| D8 | Rule packs signed | **Signed** with ML-DSA-87 under a new signing domain `keyflower/v2/stego-pack`, so an agent cannot be handed a tampered pack. |
| D9 | Owner visibility | **Every hide and reveal call goes through the existing tool policy and lands in a log the owner can read.** The channel is hidden from outsiders, not from the people running the agents. |
| D10 | Rule roulette | **On**: the key spins which features carry bits, per message. |
| D11 | Sharing modes | **`social` (default)** uses robust and medium features only; **`file`** may also use fragile ones. |
| D12 | Robust floor | **Required**: the check value always sits on robust features, so a damaged picture reads as "nothing hidden here" or "damaged", never as a wrong message. |
| D13 | Stall size (F5, decided 2026-12-23) | **One size rule for ordinary and hidden stalls: 6 to 9 bouquets (equally likely), each of 5 or 7 stems (equally likely), drawn without looking at the message; a message that does not fit the drawn stall is refused, never redrawn.** Up to 12 bytes (`social`) or 21 bytes (`file`) always fits; a 128-bit key fits 85% of draws in `social` and every draw in `file`. On refusal the tool points to `file` mode or a shorter secret. KEYflower also ships ordinary stall pictures in the same size range, so a stall is not unusual in itself. |
| D14 | Stall renderer (F15, decided 2026-12-24) | **Our own deterministic renderer for every stego path**: stall pictures and the reader's test drawings come from `raster.mjs` (scene shim, scanline rasteriser, our own 13 glyphs) with `detmath.mjs` instead of `Math` transcendentals and our own PNG codec (`png.mjs`). No GPU, no system fonts, no canvas reads: the same bytes in Node, Chromium, Brave and Firefox. The live garden keeps PixiJS. |

## Milestones

Level of effort is in focused build sessions (one session is roughly half a day
of agent work plus a maintainer review). Total: **13 to 21 sessions**, about 4
to 6 weeks at the current pace. Critical path: S1, S3, S5. The roulette (D10,
D11) and the generic engine with packs (D7, D8) added about 3 to 6 sessions to
the first estimate of 10 to 15.

| Milestone | Deliverable | Effort | Status |
|---|---|---|---|
| S0 | This plan: grammar draft, capacity estimate, envelope, roulette, threat model, decisions | 1 session | Done |
| S1 | Generic core (`site/lib/stego/core.mjs`) and the bouquet rule pack (`site/flowers/lib/bouquet-pack.mjs`): feature inventory, rules, ranking and unranking, roulette selection, capacity; ordinary bouquets moved onto it | 2 to 3 sessions | Done (the D1 switch of live bouquets moved to S3) |
| S2 | Envelope: keys, SIV framing, roulette seeding, sets with a parity bouquet, Node and browser implementations with shared test vectors, `CRYPTO-INVENTORY.md` labels | 1 to 2 sessions | Done (parity as column parity with two check-value copies, F6) |
| S3 | Renderer: engine composition mode for every inventory feature, still frames, flower-stall layout, PNG export | 2 to 3 sessions | Done (with the D13 size rule, ordinary stalls and the D1 switch, in one session) |
| S4 | Exact reader for untouched PNGs, end to end hide then reveal, both sharing modes | 1 to 2 sessions | Done (on the D14 deterministic renderer; four soaks, findings F11 to F20) |
| S5 | Robust reader for screenshots, resizes and JPEG, measured per feature tier, with a go/no-go gate | 3 to 5 sessions | Done (three soaks, findings F21 to F31; Justin accepted the two bouquets still unread, 2026-12-25) |
| S6 | CLI, portal guide and tool, MCP tools with owner-visible logging, signed pack format, agent skill bundle | 2 to 3 sessions | Done (preview; rule pack v1 finished and signed with the release key) |
| S7 | Steganalysis and hardening, fuzzing, threat model review, wiki page goes live | 1 to 2 sessions | In progress (look-alike tests, S6 review and fuzzing done, `STEGO-REVIEW.md`; rules finished; long soak passed 2026-12-27; the maintainer's review of the limits open) |

A **minimum useful slice** is S0 to S4 plus the S6 CLI and portal tool in
`file` mode only, about 9 to 12 sessions: it works whenever the picture travels
as a file (most chat attachments and email), and skips the screenshot and
social media case.

### S1: Generic core and bouquet pack

- **Feature inventory first** (data plus a test that cross-checks it against
  the 24 species files, so a species change cannot silently break the pack):
  every feature, its scope (bouquet, slot or stem), its expected tier, its
  power-of-two option count, and whether the engine can vary it today.
- `site/lib/stego/core.mjs` (zero DOM, zero `node:crypto`): a pack is a list of
  features with power-of-two option counts and rules; the core does
  mixed-radix packing and unpacking, roulette selection from caller-supplied
  wheel bytes (S2 supplies them from the key), and capacity per sharing mode.
- `site/flowers/lib/bouquet-pack.mjs`: role table, slot templates, color
  schemes, height shapes, disjoint pools, and the feature inventory.
- `phenotypeFromTag` becomes "sample an ordinary bouquet from the pack" fed by
  the view tag (D1).
- **Done when:** the inventory test passes against every species file; every
  option count is a power of two; pack then unpack is the identity (exhaustive
  for 3 stems, sampled for 5 and 7); the roulette picks only features allowed
  by the sharing mode and always keeps the check value on robust features
  (D12); ordinary bouquets and bouquets from random bits match per feature
  (chi-square, 10^5 draws); exact capacity per mode pinned in the test;
  `test:l5` updated for the new look; root gate green.

### S2: Envelope

- `stego.mjs` (Node, through `src/suite.mjs`) and a WebCrypto twin for the
  browser tool, pinned to the same known-answer vectors:
  `deriveStegoKeys`, `seal(payload, {epoch, set, mode})`, `open(features)`
  returning the payload, "nothing hidden here" or "damaged".
- Roulette seeding: the header wheel comes from the key and epoch; the check
  value read from the header spins the body wheel.
- HKDF labels in `CRYPTO-INVENTORY.md`; vectors in `test/kat.mjs`.
- **Done when:** round trip for 1 to 9 bouquet sets in both modes; any single
  missing bouquet in a set is recovered; wrong key, wrong epoch, reordered or
  mixed sets return "nothing hidden here"; Node and browser agree on every
  vector; 10^5 ordinary bouquets give zero false reveals; CNSA-only gate green.

### S3: Renderer

- **Stall size rule (D13):** `drawStallShape(randomBelow)` in the bouquet pack
  (6 to 9 bouquets, 5 or 7 stems each, uniform), used by both the ordinary
  stall view and `seal`; `seal` without an explicit shape draws one and
  refuses (`message too long for this picture`) if the message does not fit,
  naming `file` mode. A test pins the rule's smallest capacity (12 / 21 bytes)
  and checks ordinary and hidden stalls share one shape distribution.
- **Ordinary stall pictures:** a "flower market" view that draws an ordinary
  stall in the D13 size range (for example from a garden or a view tag), so a
  stall picture is ordinary in itself.

- **D1 switch (moved here from S1):** `phenotypeFromTag` and every page that
  draws ordinary bouquets (`kf view`, the bouquet page, the garden view, the
  portal garden, the bundle page) move onto `sampleStall`, so ordinary and
  hidden bouquets share one distribution; `test:l5` pins update and gain a
  7-stem frame check. Done here, not in S1, so the visible change ships once,
  together with the renderer that draws every feature.
- `engine.mjs` composition mode: every inventory feature can be set from the
  decoded values (leaf count, leaf side, head tilt, head size, stem width,
  blossom counts on the spray species, plus species, order, colorway and height
  shape); features that carry nothing are drawn from the same rules with fresh
  randomness. Still-frame export (full bloom, color cycling off), flower-stall
  grid, `canvas.toBlob` PNG.
- **Done when:** in a real browser (Playwright, like `test:site`) a composition
  renders to a PNG with zero console errors, the same composition gives the same
  features every time, and ordinary and hidden stills share one code path.

### S4: Exact reader

- Grid finder plus per-feature classifiers by analysis by synthesis against the
  engine's own renders.
- **Done when:** 10^3 random compositions (all sizes, stalls and both modes)
  read back exactly from untouched PNGs; hide then reveal works end to end in
  the browser.

### S5: Robust reader (go/no-go)

- Glyph-lattice grid registration, confidence scores per feature, erasures
  handed to the parity bouquet.
- Test matrix in the headless browser: JPEG quality 90, 75, 60; downscale to
  75% and 50%; screenshot with margins and a status bar; PNG to JPEG to PNG.
  Every medium-tier feature is measured on its own: one that fails moves to the
  fragile tier and leaves `social` mode.
- **Go when:** in `social` mode at least 99% of bouquets read exactly across the
  matrix and at least 99.9% of stalls decode with the parity bouquet, with zero
  false reveals. **No-go:** ship `file` mode only (S4), say so plainly in the
  limits, and park the robust reader.

### S6: CLI, portal, MCP, skill

- `kf bouquet hide --text|--in FILE [--epoch] [--stall N] [--mode social|file] [-f FILE]`
  prints a composition string and a viewer link (`#fragment` only);
  `kf bouquet reveal <composition|PNG>`; `kf bouquet capacity [--mode]`.
- Portal guide "Hide a message in a bouquet" and the local-only tool
  `setup/hidden-bouquet.html` (hide, download PNG, reveal by file drop or
  camera; nothing leaves the page).
- **Justin, 2026-12-24: a must-have for human users.** People generate
  pictures (type a message, get a stall picture to download or share) and
  translate them (drop a picture in, get the message back), in the page, with
  no CLI. This is the portal tool above, built first in S6. The
  key question is settled: see "S6 decisions".
- MCP tools `bouquet_hide` / `bouquet_reveal` on composition strings, behind the
  existing tool policy, every call written to the owner-visible log (D9).
- Signed pack format (D8): `kf bouquet pack verify`, the bouquet pack shipped
  signed, unsigned or wrongly signed packs refused.
- Agent skill bundle: a short skill file (when to use it, the short-secrets
  limit, "nothing hidden here" is normal, what it never does) shipped with the
  MCP tools, so any agent that speaks MCP can be taught it.
- **Done when:** `test:setup` parses the new commands against `kf --help`;
  the portal tool passes the `test:site` browser checks; CLI and browser agree
  on the same composition strings; a tampered pack is refused; every MCP call
  shows up in the log.

### S7: Steganalysis and hardening

- Distinguisher suite: per-feature statistics, pair adjacency, colorway and
  height statistics, plus a simple trained classifier, all at chance (within
  confidence bounds) between ordinary and hidden bouquets in both modes.
- Fuzz the reader with malformed and adversarial images; review the threat
  model; flip the wiki page from plan to live; decide on a marketing mention.
- **Done when:** distinguishers at chance, fuzz clean, honest limits reviewed by
  the maintainer.

### S1 progress and findings (2026-12-23)

- **Built:** `site/flowers/lib/bouquet-pack.mjs` (roles, per-species facts,
  10-feature menu with tiers and power-of-two option counts, excluded features)
  and `site/lib/stego/core.mjs` (validation, unbiased wheel draws, header and
  body roulette, sharing-mode limits, keyed XOR masks, pack and unpack).
  `npm run test:stego` (31 checks, in CI) cross-checks every per-species fact
  against the 24 species files.
- **Measured capacity, per-stem features only** (species choice adds more once
  the grammar lands):

| Bouquet | Robust only | `social` mode | `file` mode |
|---|---|---|---|
| 3 stems | 6 bits | 19 bits | 28 bits |
| 5 stems | 10 bits | 31 bits | 46 bits |
| 7 stems | 12 bits | 42 bits | 63 bits |

- **Finding F1: a 32-bit check value does not fit on one bouquet's robust
  features.** Colorways give 6 to 12 robust bits per bouquet, and species choice
  will add roughly 8 to 12 more, so D12 (check value on robust features only)
  means the header has to span the stall. Recommendation: the header spans
  every bouquet in the stall, and the smallest stall is 2 bouquets. A single
  bouquet can then carry only a short check, for the one-bit canary case.
- **Finding F2: the roulette roughly triples capacity.** Medium and fragile
  features hold about 3 to 5 times the robust bits, so if the medium tier
  survives S5, a 4-bouquet stall in `social` mode holds a 128-bit key with
  room to spare.
- **Step 2 built:** slot grammar in `bouquet-pack.mjs` (13 power-of-two
  species pools, 4 templates each for 3, 5 and 7 stems following the floristry
  rules, composition string `kfb1;...` with strict parsing) and levelled stalls
  in `core.mjs` (`encodeStall`, `decodeStall`, `sampleStall`,
  `stallCapacity`): the walk goes template, then species, then per-stem
  features, shuffles only within a level, puts the check value on robust
  features across the whole stall (F1), and fills every unused feature with
  fresh randomness. Periwinkle moved from mass to filler, which makes both
  roles powers of two (10 and 4) after pooling.
- **Gate:** `npm run test:stego` 49 checks, about one second: all 768
  three-stem structures round-trip exactly; 2,000 random stalls round-trip;
  386 encode and decode round trips in both modes; changing every medium and
  fragile feature leaves the check value intact (D12); `social` mode decodes
  with every fragile feature missing; a missing robust feature reads as
  damaged; a different key never recovers the check value; and a two-sample
  chi-square over template, height shape, species by slot, leaf side and stem
  width finds no difference between 6,000 hidden and 6,000 ordinary stalls.
- **Measured capacity with species choice** (mean over ordinary single
  bouquets):

| Bouquet | Robust | `social` mode | `file` mode |
|---|---|---|---|
| 3 stems | 14.9 bits | 28.5 bits | 37.3 bits |
| 5 stems | 19.7 bits | 41.1 bits | 56.0 bits |
| 7 stems | 25.1 bits | 54.3 bits | 75.1 bits |

  A 128-bit key plus its 32-bit check value fits in three 7-stem bouquets in
  `social` mode, four or five with the parity bouquet.
- **F1 confirmed by test:** a lone 3-stem bouquet never fits a 32-bit check
  value on robust features; two 5-stem bouquets always do.
- **Finding F4: a bouquet-wide color scheme breaks the power-of-two pools.**
  Some species only come in one hue family (the delphinium's five colorways are
  all blue), so a "warm" scheme would have to drop them from the pool and the
  pool sizes would stop being powers of two. v1 relies on each species' own
  hand-picked palette instead. Settled in S7: no scheme rule. Hidden and
  ordinary pictures draw their colors the same way, so a scheme would change
  how pictures look and not how well a message hides.
- **Finding F5: the number of bouquets in a picture is a choice the encoder
  makes.** Stem counts are drawn at random like an ordinary bouquet, but a long
  message needs more bouquets. Ordinary pictures should therefore also come as
  stalls of varying size (a "flower market" view), or the size of a stall
  gives a hint. S2 and S3 decide how.
- **Finding F3: not every feature applies to every species.** The gerbera has
  no leaves (no leaf features), the sunflower's one fixed look carries no
  colorway bits, and the seven upright species (`nod: false`) carry no head
  tilt, so capacity depends on which species the grammar picks.

### S2 progress and findings (2026-12-23)

- **Built:** `site/lib/stego/envelope.mjs` (the envelope, generic over the
  rule pack and the crypto provider), `stego.mjs` (Node provider through
  `src/suite.mjs`, which gains `hmac`), `site/lib/stego/webcrypto.mjs` (the
  browser twin), per-bouquet unit helpers and `minCapacity` in
  `site/flowers/lib/bouquet-pack.mjs`, a header-only read in
  `site/lib/stego/core.mjs`. Seven stego vectors in `test/kat.mjs` (keys, check
  value, permutation, a sealed stall, its reading), the key, check value and
  permutation cross-checked against an independent Python implementation.
  `stego.mjs` joins the root agility check (root gate 207). Labels in
  `CRYPTO-INVENTORY.md`.
- **How a stall is laid out.** Every bouquet is its own coding unit with a
  fixed bit budget (its header on robust features, then a body), sized from
  the smallest capacity any bouquet of that stem count can have, so the
  layout never depends on what the encrypted bits pick. Per bouquet, header +
  body bits: 3 stems 12 + 11 (social) or 12 + 19 (file), 5 stems 16 + 19 or
  16 + 33, 7 stems 22 + 25 or 22 + 45. The fixed budget gives up about a fifth
  of the mean capacity measured in S1, in exchange for a layout that one lost
  bouquet cannot scramble.
- **Finding F6: a plain XOR parity bouquet leaks.** Every bouquet's template
  is its first robust carrier, so with a parity bouquet the XOR of the
  bouquets' template values would be the same in every picture made with one
  key and shape: a handful of pictures would give the channel away. Built
  instead:
  - every data and parity cell is masked with a keystream keyed by the check
    value, so the parity relation differs per message;
  - the check value itself cannot be masked (it is the key to the masks), so
    a protected stall carries it twice on disjoint bouquets, the second copy
    passed through a keyed 32-bit permutation (8-round Feistel over HMAC) so
    the copies show no relation either;
  - parity is per column of the data regions (one parity cell per bit
    position, spread over the bouquets), so any single lost or misread
    bouquet is rebuilt, whichever it is.
  The second copy and the parity cost capacity: a 128-bit key needs six
  7-stem bouquets in `social` mode (20 bytes) or four in `file` mode (17 bytes).
  Capacity in bytes, social / file: [5,5] 3 / 7 (no protection), [7,7,7]
  12 / 20 (no protection), [7,7,7,7] 9 / 17, [7 x 5] 14 / 24, [7 x 6] 20 / 32,
  [7 x 9] 38 / 58. Stalls of two bouquets, or too few robust bits for a second
  copy, are unprotected: one lost bouquet reads as damaged.
- **Finding F7: SIV is deterministic.** With the plan's framing the same
  message under one key gives the same check value and so the same robust
  structure; a canary sent twice would be two identical-looking pictures.
  Fixed at no cost: the unused data bits carry fresh randomness and the check
  value covers them, so only a message that fills every data bit is
  deterministic.
- **Reading.** `open` returns ok (with the payload, the mode and any rebuilt
  bouquet), "nothing hidden here", or "damaged" (more bouquets unreadable than
  the stall can rebuild). It tries no loss first, then each bouquet as lost,
  in both modes when the mode is not given: at most about 2 x (bouquets + 1)
  checks of a 32-bit value, plus the second copy and the column parity where
  present. One bouquet swapped in from another message under the same key
  rebuilds the original message (it is handled like a damaged bouquet); two
  or more read as nothing hidden.
- **Gate:** `npm run test:stego` 67 checks, about 35 seconds: 230-odd round
  trips through the composition string for stalls of 2 to 9 bouquets in both
  modes (including empty canaries); every single lost bouquet and every
  single unflagged misread bouquet rebuilt; wrong key, epoch, set, reordered
  and mixed stalls read as nothing; two lost bouquets read as damaged; no fixed
  relation across 600 pictures under one key; sealed and ordinary stalls match
  per observable; the WebCrypto twin reproduces every vector and opens stalls
  sealed in Node and back; 100,000 ordinary bouquets (about 18,000 stalls) give
  zero false reveals.
- **F5 decided (D13):** the number of bouquets in a picture is the encoder's
  choice, so it must not depend on the message. S2 takes the shape as an
  input; S3 adds the one size rule (6 to 9 bouquets of 5 or 7 stems, drawn
  blind, refuse if the message does not fit) and ordinary stall pictures in
  the same range. Why refuse and not redraw: redrawing makes long messages
  land on bigger pictures more often than ordinary ones do. Measured over the
  rule (bytes, social / file): smallest stall 12 / 21, mean 23.3 / 36.8, a
  16-byte key fits 85% / 100% of draws. For comparison, 4 to 9 bouquets of any
  stem count gives a smallest stall of 5 / 9 bytes (16 bytes fits 41% / 79%),
  and a fixed 6 x 7 gives 20 / 32 always but every stall looks alike.
- **Single bouquets:** a lone bouquet cannot hold a 32-bit check value on
  robust features (F1), so the one-bouquet canary is not offered.

### S3 progress and findings (2026-12-23)

- **Built:**
  - `drawStallShape` / `STALL_RULE` / `allStallShapes` in the bouquet pack
    (D13) and `sampleOrdinary` in the core.
  - `hide()` in the envelope: the D13 entry point. It draws the shape blind
    and refuses a message that does not fit (`STEGO_TOO_LONG`, naming `file`
    mode or a shorter secret), never redrawing. `seal()` keeps taking an
    explicit shape, for vectors and tests.
  - `site/flowers/lib/composition.mjs`: a values Map becomes engine defs
    (layout, height shapes, every per-stem feature), plus the per-bouquet
    scene seed, the stall grid and `drawnMismatches`.
  - Engine composition mode and `createStillRenderer` (full bloom, no colour
    cycling, seeded character jitter, one WebGL context for a whole stall).
  - `site/flowers/lib/stall.mjs` (`renderStall`, `toPngBlob`) and the flower
    market page `site/flowers/stall.html` (`#view=`, `#c=` or fresh;
    Download PNG; noindex; Preview stamp).
  - `site/lib/stego/ordinary.mjs`: ordinary stalls from a public view tag
    through an HKDF stream (label `stall/v1/view`), the same in Node
    (`stego.mjs` `ordinaryStall`) and in the browser.
- **D1 done.** `phenotypeFromTag` now samples one grammar bouquet (3, 5 or 7
  stems) and also returns its composition string; `flowers/bundle.html` lays
  it out with `bouquetDefs`. Every page that shows a key's bouquet (`kf view`,
  the bouquet page, both garden views) goes through those two, so they all
  changed together. `?mix=` keeps the old free layout as a developer override.
  Live bouquets still cycle colour (they are decorative); stills never do.
- **What the composition fixes, and what the scene seed fills in.** A
  composition fixes the direction of head tilt and stem curve and which half
  of the leaf-length range is used. The size of the tilt, the curve and the
  exact leaf length, plus every other free detail, come from a scene seed
  hashed from the bouquet's own composition string (never from a key). So the
  same composition always gives the same PNG, byte for byte (checked in
  Chromium), and ordinary and hidden bouquets fill their free detail the same
  way.
- **Finding F8: heads overlap by about half.** The bunch layout from
  `bundle.html` nests neighbouring heads so they read as one bouquet. S4's
  reader has to classify species and colorways where heads overlap, so it
  needs to handle occlusion (synthesis over the whole bouquet, not one head
  at a time). If that proves too hard, wider spacing is an option, but it
  changes every picture, so it would need a new pack version.
- **Finding F9: stall pictures are large.** At native resolution (6 x 10
  pixels per character) a 9-bouquet stall is 2532 x 4092 pixels, about 2.4 MB
  as PNG. Most social platforms shrink anything that big, so S5 should treat a
  50% downscale as the normal case for `social` mode, not an edge case. S4
  reads native resolution only.
- **Finding F10: wilting pushed edge heads out of the frame.** This happened
  in the old layout too (up to 28 px). The engine now stops the outward sag at
  the frame edge, for every layout.
- **Gates:** `test:stego` 87 (section 12, D13: smallest stall 12 / 21 bytes,
  a 16-byte key fits 85% / 100% of draws, refusal after one blind draw, one
  shape distribution; section 13, composition mode via a PIXI mock: every
  feature lands in the scene for about 5,400 stems, fewer blossoms draw less,
  deterministic, every head inside the frame for 1,200 bouquets, grid rows).
  New `npm run test:stego-browser` 16 (real PixiJS in headless Chromium, skips
  cleanly without a browser or the CDN): a sealed stall becomes a PNG at the
  grid size with zero errors, every feature the engine reports drawing
  matches, the drawn composition still opens, the same composition gives the
  same PNG bytes, view-tag stalls match Node, a fresh stall is inside the
  rule, and `bundle.html` draws the grammar bouquet Node computes. `test:l5`
  83 (3, 5 or 7 stems, the composition, 7-stem and wilted frame checks). Root
  207, CNSA-only 197, site 195, setup 41, wiki 202.

### S4 progress and findings (2026-12-23)

- **Built:**
  - `site/flowers/lib/reader.mjs`, the exact reader. `findStall` cuts the
    tiles out of an untouched stall PNG from its size and its black gaps (5
    and 6 bouquets share a size, as do 7 and 8; the gaps tell them apart).
    `tileCells` reads every tile as 130 x 130 cells (the brightest pixel of a
    cell is the colour its character was drawn in; a dim pure grey dot is a
    star and reads as empty). `readBouquet` decodes one tile by analysis by
    synthesis against the engine's own cell grid, and `readStall` does a
    whole picture. `revealFromRead` hands the result to any envelope's
    `open`, trying each allowed stem count for a bouquet that could not be
    read, so the parity can still rebuild it.
  - Engine: `createStillRenderer().cells(defs)`, the fast path that returns
    the cell grid (colour and character per cell) without drawing any text,
    and `render(defs, { cells: true })`. Composition mode sets a per-stem
    `stream` (below).
  - `site/flowers/stall.html` gained **Read a picture**: pick a PNG, see the
    composition it proved (no key, nothing leaves the page).
  - `test:stego` section 14 (no browser): stall finder, cell grid, guesses map
    to exactly the pack's values, per-stem streams. `test:stego-browser`
    section 6: hide then reveal in the browser, an ordinary stall read back,
    refusals. `npm run test:stego-read-soak`: the 10^3-bouquet soak.
- **How a bouquet is read.** Coarse to fine, like the envelope's levels: for
  each stem count the stall rule allows, the height shape that best fits
  probe flowers, then species slot by slot on shape only (every species any
  template allows there); the stem count whose fitted species compare best
  goes on. Then the template (the one whose pools hold the species), then
  every per-stem feature on colour, one stem at a time. Then the **proof**:
  the bouquet is drawn in full and must equal the tile pixel for pixel. If it
  does not, a slower path re-checks species slot by slot, starting where the
  picture is explained worst, each candidate fitted with its own features. A
  bouquet that never proves is reported as unread. Nothing is ever guessed:
  every bouquet the reader returns was redrawn and matched exactly.
- **Finding F11: free detail had to become per stem.** In S3 every stem drew
  its free detail (tilt size, stem bow, leaf angles, petal jitter) from one
  scene PRNG seeded by the whole composition, so changing any feature redrew
  every stem and no single feature could be decided on its own. Since S4 each
  stem in composition mode has its own streams, named by its stall position,
  stem count, height shape, slot and species (`stemStream`, label `kfg1`),
  never by its other features or by a key. Changing one stem now changes only
  that stem's cells (tested), which is what makes the search local even where
  heads overlap (F8). Stars and character jitter still come from the scene
  seed of the whole composition. **Visible change:** every stall picture
  differs from the S3 ones. Nothing was deployed, so no live picture changes.
- **Finding F12: features hidden behind heads are read through the stars.** A
  leaf or stem segment fully behind a head changes no cell, so two
  compositions can have identical cell grids. They still differ in their
  stars and character jitter (the scene seed covers every feature), so the
  reader keeps every tied value and lets the pixel proof choose (at most 128
  combinations per bouquet).
- **Finding F13: PixiJS 8 leaked about 9 MB per still.** Three causes, all
  fixed in the engine: Graphics contexts are only freed with
  `destroy({ context: true })`; destroyed renderables wait for a timer
  (`renderableGC.run()` now runs after every still); and PixiJS keeps batch
  buffers for every root container it has rendered, so stills now render
  under one long-lived holder. A reader drawing thousands of stills ran the
  tab out of memory before; heap now stays flat (about 50 MB after 350
  stills).
- **Finding F14: reading is slow on software WebGL.** In headless Chromium
  with SwiftShader one test drawing takes about 30 to 40 ms (rasterising, not
  JavaScript: a redraw of an already built scene still costs two thirds), and
  a bouquet takes about 200 to 1,500 drawings: roughly 7 to 50 s per bouquet,
  a few minutes per stall. Rendering many candidates into one big texture
  gave no speedup and was not pixel identical, so it was dropped. A real GPU
  should be much faster but is not measured yet; S6's portal must show
  progress (the flower market page does).
- **Finding F15 (blocker for the done-when as written): stall pictures are
  not the same on every device.** The same `#view=` stall drawn in headless
  Chromium 159 with SwiftShader and with hardware GL (Mesa, Intel Iris Xe)
  gives different PNGs; in bouquet 0 alone, 14 cells are lit in one and empty
  in the other, and 637 cell colours differ (54 by more than 30). WebGL
  rasterisation (antialiasing, blending) is not specified to the bit, so a
  pixel-exact proof only holds when the reader draws on the same kind of
  renderer as the person who made the picture. In Brave the stall also fails
  `findStall` (its own picture is refused as not untouched; plain 2D canvas
  readback is clean there, so it is the WebGL path, not yet pinned down).
  Every S4 test so far draws and reads on one renderer, so none of them sees
  this. **Decision needed (Justin):** (a) draw stall pictures with our own
  deterministic software rasteriser (plain JS, no GPU: same bytes
  everywhere, slower to draw, and the reader then also no longer needs
  WebGL), or (b) keep WebGL and make the proof tolerant (a match within a
  noise bound per cell, which gives up "never guesses" in its strict form),
  or (c) both: a reference rasteriser for the stego paths only, the live
  garden keeps PixiJS. Recommendation: (c), because exact reading is the
  whole point of S4 and the live bouquets need not change.
  **Resolved 2026-12-24 as D14** (Justin approved option (c)): the stego
  paths draw with our own deterministic renderer. `test:stego-engines`
  draws one fixed stall in Node, Chromium, Brave and Firefox: byte for byte
  the same, through our PNG encoder and decoder, and read back exactly in
  each (9/9). WebKit/Safari is not covered (no build on this machine).
- **Finding F16: Brave changes canvas reads and canvas PNGs ("farbling").**
  Its `getImageData` and `canvas.toBlob` add small noise (258 channel values
  on the test stall), so a picture made through a canvas would never read
  exactly in Brave. The stego path now never reads a canvas: drawing is in
  JS, PNG files come from `encodePng`, and the reader decodes PNG bytes with
  `decodePng`. The canvas is for display only.
- **Finding F17: a wrong height shape can stick.** The structure step picks
  each stem count's height shape with probe species; on some bouquets the
  probe's best shape is wrong and the descent never leaves it (soak miss:
  "dome" chosen for a "step" bouquet). When every start fails, the reader now
  starts again from each untried height shape. This only runs on bouquets
  that would otherwise stay unread, so it adds no cost to the rest.
- **Finding F18: the true focal species can rank a few places down.** Soak
  run 1 on the D14 renderer (2026-12-24, 8 Node workers, 64 min): 999 of
  1,002 bouquets exact (5 stems 483/483, 7 stems 516/519), 131/134 stalls
  exact, 90/90 hidden stalls opened to their secret (one through the parity
  bouquet), 0 false reads, 0 crashes. All three misses were the focal stem of
  a 7-stem bouquet read as the wrong species (peony as gerbera, gerbera as
  hydrangea, lilies as orchid). On the head box alone, before the stem's
  leaves and width are fitted, the true species ranked up to 5th, and the
  slow path only ever tried the top one (and skipped a slot whose top head
  it already held). Now the next 5 species are each fitted on the whole stem
  and compared on the whole picture; the closest goes to the proof if it
  beats the guess and stays as the new guess even if the proof fails. All
  three misses then read in 23 to 39 s.
- **Finding F19: head features can be wrong only as a pair.** Soak run 2
  (with F18, 79 min): 1,009 of 1,010 bouquets exact (7 stems 515/515),
  134/135 stalls, 90/90 hidden opened with no parity needed, 0 false reads,
  0 crashes. The one miss had every species right and was nearly explained
  (distance 4,585): one stem's head size and blossom count were both off by
  one, which neither single-feature step could fix (plus a leaf count on a
  neighbour that followed from it). The settle step now also tries each
  unexplained stem's head features (colorway, head size, tilt, blossom
  count) jointly, then its stem features again. The miss then reads in 7 s,
  and every earlier miss still reads.
- **Finding F20: leaves between stems tie and hide each other.** Soak run 3
  (with F19, 96 min): 1,003 of 1,005 bouquets exact (5 stems 510/510, 7
  stems 493/495), 132/134 stalls, 90/90 hidden opened (one by parity), 0
  false reads, 0 crashes. Both misses were leaf features on two different
  stems. In the first the guess explained every cell (distance 0), but the
  truth was three changes away, and one of them, a leaf length, only tied
  once the same stem's leaf count had moved (the leaf hidden, its length no
  longer shows). The tie step collected ties from one point only, so it
  never saw it. It now first tries the single-point ties as before, then, if
  none proves, closes the tie set over the distance-0 plateau (up to 24
  points, each scanned for further ties) and tries again. In the second, one
  stem's leaf covered the place another stem's leaf would be: neither leaf
  count alone explained more, both together explained everything but one
  hidden tie. The settle step now also tries every joint stem feature on
  every pair of stems at once, keeping the best pair that explains more. Both
  misses then read in about 30 s, every earlier miss still reads (7 to 13%
  more renders), and the stego suite passes 102/102.
- **Erasures (for S5).** An unread bouquet leaves its stem count unknown, and
  the envelope needs the shape. `revealFromRead` tries every stem count the
  stall rule allows for up to two unread bouquets; the shape is in the MAC
  input, so a wrong guess fails the check and cannot mislead.
- **Soak (the done-when): met.** Soak run 4 (with F20, Node worker threads, 8
  workers, 93 min): 1,003 of 1,003 bouquets exact (5 stems 523/523, 7 stems
  480/480), 133/133 stalls (social 45, file 44, ordinary 44; stall sizes 6
  to 9), 89/89 hidden stalls opened with no parity needed, 0 false reads, 0
  crashes. Renders per bouquet: median 1,494, p90 4,355, max 45,425; about
  44 s of one core per bouquet. Earlier runs, for the record: run 1 999/1002
  (F18), run 2 1009/1010 (F19), run 3 1003/1005 (F20); every miss was an
  honest refusal, never a false read. Reports in
  `/home/nah/keyflower-stego-soak/report-d14-run{1,2,3,4}.json` (local only).

### S5 progress and findings (2026-12-24)

- **Built: the channel and the measurement.** `test/stego-channel.mjs` puts a
  stall PNG through headless Chromium's own resizer and JPEG codec, 11
  conditions: lossless (control, comes back byte-identical), 75% and 50%,
  JPEG 90/75/60, the two combined, and a phone-style screenshot (42%, page
  margin, status bar) with and without JPEG 75. `npm run
  test:stego-separability` draws every wrong value of every feature instance
  (everything else true), area-resizes it onto the damaged picture's pixels,
  blurs both a little and compares summed squared colour difference with the
  truth drawn the same way (the reader's fixed seed, as S4 scores).
- **Finding F21: damage is not the problem, hidden features are.** Over 8
  stalls (64 bouquets, about 4,000 wrong values per condition), the truth
  beats every wrong value of species, colorway, height shape, head size,
  head tilt and leaf side in all 11 conditions, and stem curve too (rated
  fragile). The worst 5% margins stay positive (colorway's is the thinnest,
  +3% at 50% with JPEG 60). The misses are flat across conditions, lossless
  included: leaf count 89 to 91% (a leaf behind a head is an exact tie),
  blossom count 98 to 99%, leaf length 97 to 99% (margins under 1%), stem
  width 86 to 94% (worst 5% negative: truly fragile). So a robust reader can
  be the S4 descent run through a simulated channel; what it cannot do
  without exact pixels is the S4 ties step, which reads hidden features off
  the character jitter. Tiering from this: stem curve can move up to medium;
  stem width and leaf length stay fragile; leaf count and blossom count stay
  medium only if their hidden cases are handled (the seed-aware run below,
  or the encoder refusing to put message bits on a feature its own picture
  hides, re-rolling free fills until none is hidden).
- **Finding F22: the character jitter survives sharing.** The same 8-stall
  measurement with every candidate drawn with its own scene seed
  (`--own-seed`; its own jitter and stars, as the S4 ties step proves them):
  the truth beats every wrong value of every feature, fragile and hidden ones
  included, in all 11 conditions, by at least +52% in the worst 5% (JPEG 75
  screenshot, stem width) and by far more elsewhere. A wrong value changes
  the scene seed, so the jitter of every lit cell, and that still shows after
  JPEG and a 42% screenshot. It is a check, not a guide: one wrong feature
  looks as wrong as all of them, so it cannot steer a search.
- **S5 reader design, from F21 and F22.** (1) Find the stall in the damaged
  picture: scale and offset from the black frame and the fixed `stallGrid`
  layout (a screenshot adds a margin and a status bar). (2) Score candidates
  on cell means: each character cell's average colour, taken from the damaged
  picture with exact area weights at the found scale, against the candidate's
  cell grid (`renderer.cells`, the S4 fast path) times each glyph's known ink
  coverage. Means survive resizing and mostly JPEG, and cost no full draw.
  (3) The S4 descent on that score with the reader's fixed seed. (4) The
  proof becomes a ratio: drawn with its own seed, the true composition
  explains the picture much better than with the fixed seed; a wrong one does
  not (both seeds wrong). Ties (hidden features) are enumerated against the
  same ratio, as S4 enumerates them against exact pixels. (5) The envelope's
  check value and MAC stay the final word (D12): a stall opens only if they
  verify, so a wrong read reveals nothing. Per-bouquet confidence is the
  ratio; a bouquet that fails it is an erasure for the parity bouquet.
- **Built (step 1): registration.** `registerStall` / `registerSentStall`
  in `site/flowers/lib/robust.mjs`. The stall is a black rectangle with a
  fixed 48 px frame: a rectangle grown out from the picture's centre stops
  at the page around a screenshot (a mostly light line) or at the picture's
  edge; each side's sub-pixel position is the integral of the light-to-black
  step across it (any resampler or JPEG keeps a step's integral); the bouquet
  counts whose grid has the rectangle's aspect ratio are told apart (7
  against 8) by where the content sits, since every bouquet stands on its
  tile's centre line. Real channel (`npm run test:stego-robust`): 128 of 128
  pictures (8 stalls of 6 to 9 bouquets, the 11 conditions plus 5 extra
  screenshots: other margins, bar heights, a white page, 28% to 90% scale)
  registered with the right count, worst error 0.065 px anywhere on the
  stall; a black picture, a grey page, noise, an empty stall-shaped box and
  a cropped stall are refused. Limits: the stall must contain the picture's
  centre and be whole, and the page around it must be light or absent (a
  dark page needs content-based registration, not built).
- **Finding F23: the cell-means score beats drawing pixels, once JPEG's
  colour clipping is modelled.** Step 2 (`tileMeans`, `predictMeans`,
  `clipMeans`, `fitClip`, `modelMeans`, `prepareTarget`, `targetDistance`):
  per character cell the damaged picture's mean colour, integrated with
  exact area weights at the registered scale, against the candidate's cell
  grid (`renderer.cells`, jitter off) times each character's expected ink
  under the jitter, plus a small neighbour leak for the resize. On an
  untouched picture the model is exact (to the star dots, 2.1 of 255). A
  candidate costs one cell render (~9 ms) and ~1 ms per scoring, against
  ~4 min per stall for the pixel harness. Separability (`npm run
  test:stego-separability -- --score cells`, 6 fixed stalls, `--tag f23`):
  stem width 99 to 100% (pixel score: 86 to 94%), leaf length and blossom
  count about 100%, leaf count ~86% (hidden leaves: exact ties, as before).
  One real miss class: colorway under JPEG at full size (97 to 99%, the
  wrong value up to 30% better), every case mimosa yellow read as the paler
  colorway. Cause: JPEG keeps brightness per pixel but colour blurred, so
  the glyph's colour spreads onto the black pixels around it and the
  decoder clips the channels that go below zero; yellow's blue mean rises
  from 11 to 36. `clipMeans` predicts that (brightness per pixel, the
  cell's colour mixed 70/30 with its neighbours', clipped, averaged) and
  the score mixes it in by a weight fitted per picture: 0.00 without JPEG,
  0.47 to 0.81 with it (a JPEG detector for free). With it colorway is
  100% in every condition and species margins under JPEG triple. Colour is
  also compared after a 3 x 3 cell blur (brightness per cell): a small gain.
  Gate (`test:stego-robust` section 3, 2 fixed stalls x 11 conditions): the
  truth beats all 8,767 wrong values of the shown features (species,
  colorway, height shape, head size and tilt, leaf side, stem curve),
  thinnest margin 0.13%.
- **Finding F24: the own-seed proof signal holds on cell means.** Drawn
  with each candidate's own scene seed and exact ink, the truth beats every
  wrong value of every feature in all 11 conditions: the minimum margin
  (not the worst 5%) is at least +29% (75% resizes are the hardest; full
  size is +550% and up). Gate: 11,946 of 11,946, thinnest +34%. So step 4
  can enumerate ties (leaf count, blossom count, the near-tie stem width
  and leaf length) against own-seed distance with a wide margin.
- **Finding F25: the proof ratio is a clean truth detector.** For a guess,
  r = (distance drawn with its own scene seed, exact ink) / (distance with
  the reader's fixed seed, expected ink), each with its own fitted clip
  weight. Over 2 stalls x 11 conditions (`tools/ratio.mjs`, report
  `s5/ratio-run1`): the truth's r is at most 0.83 (75% resize; 0.004 on an
  untouched picture, 0.30 to 0.45 under JPEG at full size), every one of
  1,922 single wrong values (every feature, hidden ones included) at least
  0.999. A wrong value changes the scene seed, so the jitter of every lit
  cell, and own-seed exact ink then explains the picture no better than the
  expectation. `PROOF_RATIO` = 0.92, between the two; the robust soak will
  say whether it holds.
- **Built (steps 3 to 5): the robust reader.** `readBouquetRobust` /
  `readStallRobust` in `robust.mjs` run the S4 search (`readBouquet`'s
  start, retry and fallback logic, moved into a shared `searchBouquet` in
  `reader.mjs`; S4 behaviour unchanged, `test:stego` 113/113) on a robust
  score object: "full" = the cell-means distance with the clip weight fitted
  per candidate (no stale weight as the guess moves); "mask" = shape only
  for the probe species, the candidate's lit cells blurred by the resize
  leak against a soft lit mask of the picture (brightness 3 to 10 of 255
  ramps from empty to lit: a lit cell can be as dim as 1, an empty one next
  to a lit one picks up 5 to 20 under JPEG); head and residual boxes as S4.
  The proof is the F25 ratio. `createDecoder` got a `robust` mode: the
  steps that wait for distance 0 run to the end; when the proof fails the
  exact ties (changes that leave the distance exactly as it is: a hidden
  feature changes no cell) are tried at once, then the joint steps, then the
  F20 tie closure, then near ties (within 0.2%: after JPEG a fine feature's
  true value can score a hair worse than a wrong one). Exact-tie
  combinations share one cell grid, so each is a jitter replay onto it plus
  a scoring (~3 ms, no render; what S4's `jitterMatches` does), fewest
  changes first; only those that pass are rendered and proved. A
  combination with a near tie changes cells, so it costs a render, at most
  48 per call. Step 5 needed no new code: `open()` already decodes only the
  levels of its mode and takes any one bouquet as an erasure, and
  `revealFromRead` takes `readStallRobust`'s result as it takes
  `readStall`'s.
- **Finding F26: the robust reader reads, damage or not; speed is the
  issue.** One 8-bouquet stall under lossless, 75%, 50% + JPEG 75, JPEG 60
  and the JPEG 75 screenshot: 40 of 40 bouquets exact, none wrong, ratios
  0.001 to 0.003 lossless and 0.35 to 0.84 damaged. Two more stalls (12
  bouquets) under the other six conditions (50%, JPEG 90 and 75, 75% + JPEG
  75, 50% + JPEG 60, plain screenshot): 72 of 72 exact. So 112 of 112
  bouquets over all 11 conditions, none wrong. Cost does not depend on
  the damage: the same bouquet takes about the same renders in every
  condition (p50 ~7,500 renders, the worst ~30,000 on a bouquet that needs
  its second start; ~10 ms per render, ~2 to 3 min a bouquet on a loaded
  machine). Time went to the tie stage: proving every tie combination by
  render cost 250 s on one bouquet, the jitter replay took it to 62 s; near
  ties at 512 combinations wasted ~500 renders a bouquet, 48 keeps the one
  bouquet that needed them.
- **Finding F27: most tie work never decides; it moved to a deep pass.**
  With stage labels per tie phase, three bouquets (50% + JPEG 75) were all
  proven by the plain exact-tie step of a later settle; the F20 closure and
  the near ties had spent 50 to 70% of their renders and proved nothing. So
  in the robust reader the closure, the near ties and the cross-stem pairs
  now run only in a deep pass (`deepTies`), after every start has failed
  (the same starts again; the score cache makes the shared part free), and
  the normal pass looks for exact ties only among the features a picture
  can hide (blossom count, leaf count, side and length, stem width). Same
  reads, fewer renders: 6,944 / 2,213 / 20,163 renders became 3,016 / 868 /
  8,676; two screenshot stalls (12 bouquets) went from median 3,389 (worst
  17,209) to 1,254 (worst 12,686), 12 of 12 exact. The one bouquet that
  needed a near tie (lossless, b2 of the first test stall) now reads in the
  deep pass at 12,883 renders instead of 4,856: rare cases pay, common ones
  gain. S4 is unchanged (its decoder keeps every step).
- **Robust soak run 1 (pre-F27 search; stopped at 20 of 40 stalls when
  the machine ran out of memory: 10 browsers, 10 workers and a gate at
  once on 31 GB).** 148 bouquets: 147 exact, 0 wrong, 1 unread (lossless,
  rebuilt by the parity); 14 of 14 hidden stalls opened, 0 false reveals
  (wrong key on every stall, 6 ordinary stalls, wrong payloads); accepted
  ratios p50 0.45, p99 0.79, max 0.82 against the 0.92 bar. Which step
  proved each bouquet: near ties 13, the F20 closure 2; the closure took
  55% of all renders. So F27 went too far for near ties; F28 below.
  Report `s5/robust-soak-run1.{json,log}`.
- **Finding F28: near ties are cheap once patched, and the order of tie
  combinations matters.** The soak's one miss: the truth was the guess plus
  two exact ties (hidden leaves) plus one near tie (a leaf showing in one
  cell: 0.4 of 95,037 in distance). A near tie changes a few cells, so it
  was proved by a render, capped at 48, and the 3-change combination never
  came up. Now each near value is drawn once and kept as a patch to the
  shared cell grid, so near combinations get the same jitter-replay filter
  as exact ones; the filter reuses the base guess's JPEG clip correction
  (scored against a looser 0.97, the proof refits and keeps 0.92). Tie
  combinations come in tiers: exact ties only, then one near value, then
  two, each near pick combined with the other features' exact ties, fewest
  changes first; 1,024 checks per tier, 20,000 per decoder, 64 proofs per
  call. Near ties are back in the normal pass (F27 had moved them to the
  deep pass); the closure and cross pairs stay deep. Also fixed: the
  per-call cap never reached the robust decoder (`searchBouquet` dropped
  `maxTieCombos`), so it was S4's 2^20, which made one screenshot bouquet
  take 1,008 s on 2,687 renders. Result: the soak miss reads (5,460
  renders, 88 s), the near-tie bouquet 1,539 renders (was 12,883 under
  F27), 50% + JPEG 75 at 3,039 / 880 / 8,872, two screenshot stalls 12 of
  12 exact at median 1,194 renders, mean 22 s a bouquet (4 processes).
- **Robust soak run 2 (F28 code): the gate holds on this run.** 44 stalls
  (4 per condition, 30 social, 14 ordinary), 321 bouquets: 319 exact
  (99.4%), 0 wrong, 2 unread (50%, and 50% + JPEG 75; both rebuilt by the
  parity); 30 of 30 hidden stalls opened, 0 false reveals; accepted ratios
  p50 0.48, p99 0.82, max 0.84 (bar 0.92); renders per bouquet p50 1,411,
  p90 5,146, max 105,170; 92 minutes on 7 workers. Per condition every one
  of the 11 is 100% but those two. 44 stalls cannot show 99.9% of stalls;
  that needs a soak in the thousands. Report `s5/robust-soak-run2.{json,log}`.
- **Finding F29: a near tie can be small, not close.** The gate's unread
  bouquet (`test:stego-robust` section 4, JPEG 75 screenshot) was one
  feature from the truth: periwinkle's leaf count. The leaf shows in one
  cell, and the expected-ink model scores that cell 0.30% worse lit than
  empty, just outside the 0.2% near-tie window, so the tie search never
  offered it and the reader gave up after 112,662 renders (51 minutes). A
  change of at most 3 cells whose distance moves by at most 2% is now a
  near tie too (counted from a cache of the last 64 cell grids, no extra
  render). That bouquet reads in 909 renders (33 s); the earlier test
  bouquets read as before.
- **Finding F30: the tie budget must not starve the cheapest checks.**
  Soak 2's other two misses: one was a leaf showing in 2 cells, 0.6% worse
  (F29 reads it: 470 renders, 5 s); the other was the truth minus one exact
  tie (a hidden leaf), the first combination the tie search tries. Tie
  debugging showed the search had reached that guess, with the fix in its
  tie list, but the decoder's 20,000-check budget was already spent on
  earlier failed settles, so no check ran. Each call now gets 128 checks
  that do not draw on the budget. That bouquet reads in 4,314 renders (55
  s; it was a 99,963-render miss). Every miss seen so far (soak 1's, soak
  2's two, the gate's) now reads exactly.
- **Finding F31: a visible feature can still be misjudged; one change
  away is cheap to check.** Soak 3's first miss (50% + JPEG 75) was the
  truth with one rose's colorway read as the neighbouring one (12 cells,
  the score 0.2% in favour of the wrong colour: the F23 class). The proof
  refused it (ratio 1.00), so nothing was read wrong, but no tie search
  offers a visible change. Now, when a start fails, every single change of
  its final guess (each per-stem feature value, each height shape) is drawn
  once, patched onto the guess's grid and put through the own-seed jitter
  filter; only those that pass are proved. That bouquet reads at the first
  start's one-away scan, 37 renders into it (5,287 in all; it was a
  44,984-render miss).
- **Robust soak run 3 (F30 code): the gate holds again.** 88 stalls (8 per
  condition), 672 bouquets: 668 exact (99.4%), 0 wrong, 4 unread; 59 of 59
  hidden stalls opened (2 rebuilt by the parity), 0 false reveals; accepted
  ratios p50 0.48, p99 0.81, max 0.83; renders p50 1,478, p90 5,045; 167
  minutes on 7 workers. The 4 misses: two single colorway misreads under
  JPEG (the F31 class), one bouquet with a species misread (rose as peony)
  plus two fine features, one with three features off. Across soaks 1 to 3:
  1,141 bouquets, 1,134 exact, 0 wrong, 103 of 103 hidden stalls opened, 0
  false reveals. Report `s5/robust-soak-run3.{json,log}`. Re-read with the
  F31 code: both colorway misses read (one-away scan, ~5,300 renders, ~85
  s each); the two three-feature misses (stall 35 b4 at 50%, stall 41 b5 at
  50% + JPEG 60, the rose read as peony) still miss after 54,000 to 74,000
  renders, never wrong. They are the next diagnosis targets.
- **Go/no-go: GO (Justin, 2026-12-25).** Every soak met the bar of 99% of
  bouquets, every hidden stall opened, and no false reveals. The bar of 99.9% of
  stalls needs a soak in the thousands on the final reader (F31). It moved to S7
  and was met on 2026-12-27, see "The long soak" below.

### Reader speed (2026-12-26)

Reading was 100% drawing guesses, 7 to 9 ms each, one bouquet after another.
Four changes, none of which moves a byte of any picture or any read result:

- **Remembered stems.** Since S4 every stem draws its free detail from its own
  streams, so its shapes depend on its own settings alone. The still renderer
  keeps them (12 MB) and a guess that changes one flower redraws one flower.
- **Rasteriser and scoring.** Edges are walked over the rows they cross, and
  the robust score has no per-guess arrays. Same expressions, same order.
- **Several bouquets at once.** `site/lib/stego/reader-pool.mjs`, at most 4
  helpers of about 150 MB each. Where helpers cannot start, one by one as before.
- **Stopping early.** With all but one bouquet read, the reader tries to open
  the picture. If it opens, the last one (often by far the slowest) is left.
  All 3,610 messages tried opened with any one bouquet missing.

Measured on two cores, the same pictures before and after:

| Picture | Before | After |
|---|---|---|
| Original PNG, 6 bouquets, read in full | 45 s | 7 s |
| Half-size copy, read in full | 64 s | 16 s |
| Half-size JPEG, 8 bouquets, opened with its key | 156 s | 26 s |
| Half-size JPEG, 6 bouquets, opened with its key | 138 s | 21 s |

`npm run test:stego-pool` pins the drawings to fingerprints made with the old
renderer and checks that every way of reading gives the same answer. Phones
have not been measured.

- **Finding F32: a slow bouquet is nearly always a wrong first guess at the
  heights or the stem count.** The robust reader used to finish every start,
  deep search included, before it tried another height. Now, when the best start
  fails, it looks at every other height and stem count with one cheap descent
  each (the height held fixed), finishes the three closest, and only then goes
  deep. On 44 shared pictures (321 bouquets, all 11 kinds of damage) nothing was
  misread either way, the same 319 bouquets read, and every one of them now
  takes under 15,000 drawings; four used to take 33,000 to 92,000.
- **Two of the 321 stay unread**, as in S5 (4 of 672): one descent stuck two
  species away from the truth, one with every species right and a hidden detail
  wrong. They were in different pictures, and parity rebuilds one per picture.
- **Soak of the final reader and rules, two cores, 49 minutes:** 86 new
  pictures over all 11 kinds of damage, 652 of 652 bouquets exact, 58 of 58
  messages opened, no false reveals. Slowest bouquet 13,718 drawings, 8.7 s each
  on average. The 99.9% goal needs thousands of pictures: see the next section.

### The long soak (2026-12-27): GO

3,000 new pictures over all 11 kinds of damage, on the reader and rules of 0.4.0. It
ran as 15 parts side by side on GitHub's machines (`.github/workflows/soak.yml`, run
52154837109), 94 hours of reading in a little over two hours.

| | Bar | Result |
|---|---|---|
| Hidden messages opened | 99.9% | 2,009 of 2,010 (99.95%) |
| Bouquets exact | 99% | 22,545 of 22,594 (99.8%) |
| Bouquets read wrongly | | 0 (49 stayed unread) |
| False reveals | 0 | 0, also over 990 ordinary pictures |
| Crashes | 0 | 0 |

- **Parity earned its place:** 32 messages opened with one unread bouquet rebuilt.
- **The one lost message** was a screenshot saved again as JPEG 75: two of its seven
  bouquets stayed unread, and parity rebuilds one. The reader said "nothing" after
  26 minutes, the slowest picture of the run.
- **Unread bouquets come with every kind of damage**, 3 to 8 per kind in about 2,000,
  also untouched PNGs read by the robust reader (4 in 2,171). A screenshot saved as
  JPEG had the most (8 in 2,024).
- **How sure:** one miss in 2,010 fits a true rate of about 99.7% or better, so this
  meets the bar but does not prove 99.9%.
- **The script's rule was brought in line with the bar before the run.** It used to
  fail a run of any length for one lost message, so this run would have failed it.

### S6 decisions

- **Sharing a key.** `kf pair` is the default: both sides work out a key used
  only for pictures, and it never crosses the relay. Key files and seed packets
  (the key drawn as seven 7-stem bouquets, one of them parity) link the command
  and the web page. A key never travels with its messages, and there is no
  passphrase mode.
- **Safe lengths (tightens D13).** 11 bytes in `social` mode and 20 in `file`
  mode, from `site/lib/stego/room.mjs`: a message must fit every stall size and
  leave at least 12 fresh bits. `--large` lifts it with a warning.
- **Parked:** pairing inside the browser (Safari and Firefox have no ML-KEM
  yet), the public-key flower, and the hint flower (reading already tries every
  key).

## Risks

- **Robust reading may be harder than planned** (S5). The character-grid look
  helps (strong edges, few colors) and the parity bouquet absorbs single
  failures, but if it misses the gate the feature ships `file` mode only.
- **Medium-tier features are a guess until S5 measures them.** Leaf count, head
  tilt and blossom counts look readable at 130 columns, but each one has to earn
  its place in `social` mode.
- **"Pixel width" is really character width here.** The engine draws a vector
  scene, then turns it into a 130 x 130 grid of colored characters, so a stem
  that is a few pixels wider shows up only as different characters along the
  stem. That is why stem width and similar features are fragile and `file`
  mode only.
- **Color under JPEG.** Neighboring colorways (two pinks) may blur together;
  the pack may keep only colorways that stay apart under compression, which
  lowers capacity a little.
- **The look changes (D1).** Every existing view-tag bouquet will look different
  after S1. Harmless for security, visible to users.
- **Small capacity is the point, and also the limit.** Anyone expecting to hide
  a document will be disappointed; the wiki, the portal and the skill must say
  "short secrets only" up front.
