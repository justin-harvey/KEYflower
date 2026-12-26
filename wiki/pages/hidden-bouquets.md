> **Preview, not audited.** Hidden bouquets work in the repository and on the
> [setup page](setup:hidden-bouquet), but `kf bouquet` is not in the released npm
> package yet. The flower rules are finished and signed. Pictures made with the
> earlier draft rules (before the rules were signed) no longer open: make them
> again with the same key. Below is the full plan, with what was measured.

## The idea

Hidden bouquets put a short secret into **what a bouquet picture shows and how
it is arranged**: which flowers, in which order, in which colors, at which
heights. The pixels carry nothing. Anyone can look at the picture; only the
person you paired with can read it; to everyone else it is one more KEYflower
bouquet.

Because the message lives in the composition, it is meant to survive the things
that wipe ordinary pixel-level hiding: screenshots, resizing and JPEG
recompression. Because every bouquet, with or without a message, follows the
same floristry rules (odd stem counts, one focal flower in the middle, line
flowers at the edges), a bouquet that carries a message looks like any other.

## At a glance

| Question | Short answer |
|---|---|
| How much fits? | Measured: about 28 to 54 bits per bouquet for pictures that may be compressed, 37 to 75 for untouched files. A 128-bit key fits in one flower-stall picture of six 7-stem bouquets (four for untouched files), with room to rebuild one lost bouquet. Short secrets only: a key, a check value, a meeting code. |
| What key reads it? | The shared key from pairing, optionally tied to a living-key epoch. |
| What does it hide? | The message, and whether a given bouquet carries one. Not the fact that you use KEYflower. |
| What breaks it? | Losing two or more bouquets (one lost or misread bouquet is rebuilt), mirroring, heavy filters, redrawing. Changes the key cannot account for make the check fail, so you get "nothing hidden here", never a wrong message. |
| Which features carry the bits? | It changes with every message. The key spins a "rule roulette" over species, order, colors, leaf count, head tilt, blossom counts and more; only the paired key can tell which ones were used. |
| Can other agents use it? | Yes. The hiding is done by code (library, CLI, browser tool, MCP tools), with a short skill file to teach any agent when to use it. Every call is logged where the agent's owner can see it. |
| Effort | 13 to 21 build sessions; 9 to 12 for a first version that works on pictures sent as untouched files. |

The full plan, with the design, the decisions still open and every milestone,
follows below.

