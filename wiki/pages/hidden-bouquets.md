> **Planned, not built.** This page is the plan for a future module. No command
> on this page works yet, and nothing here is audited.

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
flowers at the edges, one color scheme), a bouquet that carries a message looks
like any other.

## At a glance

| Question | Short answer |
|---|---|
| How much fits? | About 17 to 44 bits per bouquet, about 120 to 280 bits in one flower-stall picture of 4 to 9 bouquets. Short secrets only: a key, a check value, a meeting code. |
| What key reads it? | The shared key from pairing, optionally tied to a living-key epoch. |
| What does it hide? | The message, and whether a given bouquet carries one. Not the fact that you use KEYflower. |
| What breaks it? | Cropping off whole bouquets, mirroring, heavy filters, redrawing. A swapped flower makes the check fail. |
| Effort | 10 to 15 build sessions; 7 to 9 for a lossless-only first version. |

The full plan, with the design, the decisions still open and every milestone,
follows below.

