# Hidden bouquets: look-alike tests and S6 security review

_2026-12-25. S5 changed no feature tier, so these results hold for the merged
code. Rerun `npm run test:stego-lookalike -- --more 3` after any change to the
rules. This is our own review, not an outside audit._

## Can a hidden picture be told from an ordinary one?

`test/stego-lookalike.mjs` plays a strong watcher: it knows the code and holds
thousands of labelled pictures made with one key. Every test also runs on a
deliberately flawed encoder and must catch it.

| Test | Result at the safe length |
|---|---|
| Same features draw the same file; no extra data in the PNG | Holds |
| Picture sizes | Same as ordinary |
| 286 single-feature and pair comparisons, both modes | Nothing above chance |
| Fixed XOR relations and leaning bit pairs across one key's pictures | None |
| Trained classifier, 9,000 labelled pictures per side | 0.494 and 0.500 (0.5 is a coin toss) |

### Found and fixed

- **L1. Long messages showed in the size.** A message that does not fit the
  smaller stalls is refused there, so only bigger pictures were ever sent. At 24
  bytes in `social` mode, half of all sizes never occurred. D13's "refuse, never
  redraw" does not prevent this: refusing is itself a selection.
- **L2. A repeated full-length message could repeat its picture.** Only the
  unused message bits are fresh. At the envelope's limit 5 to 7 were left, and
  two pictures of one message could be 95% alike (ordinary pairs: up to 56%).

One rule fixes both (`site/lib/stego/room.mjs`): a message must fit every size
and leave at least 12 fresh bits. **Safe lengths are 11 bytes (`social`) and 20
bytes (`file`)**, down from 12 and 21. The command, page and agent tools all use
it. `kf bouquet hide --large` lifts it with a warning. A 128-bit key fits `file`
mode safely, and no longer fits `social`.

## S6 review

| Area | Finding | Now |
|---|---|---|
| Revealed text | Invisible characters passed as printable. A picture could say something to an agent that the person reading along never saw | Refused as "not text" |
| PNG files | No size limit: a 194 KB file could unpack to 200 MB | Stops at the size the header claims, 40 million pixels at most |
| Doctored pictures | A picture no drawing matches kept the reader busy for over 9 minutes, with no end | See "Hostile input" below |
| Browser page | "Nothing leaves this page" was a promise | The browser blocks all connections, for the page and its worker |
| Agent tools | A runaway agent could fill the disk with log lines | 60 calls a minute, then it waits |

## Hostile input (S7)

`npm run test:stego-fuzz` throws damaged files, odd pictures, crafted text and
doctored stalls at everything that reads something from another person. A run
can be replayed from the seed it prints. It checks for crashes, hangs, wrong
answers and anything revealed that nobody hid. What it led to:

| Found | Now |
|---|---|
| A doctored picture could cost the full search for every one of its 9 bouquets | A bouquet counts as unread past 60,000 drawings (100,000 for the robust reader), and reading stops at the second unread one, since only one can be rebuilt |
| One very hard bouquet that ran past the limit failed the whole picture | Only that bouquet is unread, and the others rebuild it |
| Small edits in two bouquets of an original file made it unreadable, though the robust reader could read it | The robust reader takes over |
| Crafted composition text could raise a raw JavaScript error, and one stall could be spelled several ways | Refused with a plain message; one spelling per stall |

**Tried and dropped:** giving up early when no drawing comes close. In 44
bouquets from real, damaged pictures, two were as far off after 3,200 drawings
as a doctored picture is, and one of them then read correctly. A cutoff would
refuse genuine pictures. So a doctored picture can still keep the reader busy
for a long time: at most 200,000 drawings. A mirrored picture took 4
minutes to give up on with two cores; a phone will take longer. The page can
be closed and the command stopped at any point.

## Limits that stay

- **One key per pair, kept for good.** Whoever gets a flower and its passphrase
  can read every picture made with its picture keys, old ones included. Pairing
  again makes a new key but keeps the old one. `kf bouquet key remove CODE`
  drops it, and then its pictures cannot be read.
- **A shared key does not say who.** Either of the two people could have made a
  picture. Exporting a key to a third person makes it three.
- **A seed packet or key file is the key.** Whoever sees it has it. Seed packets
  are easy to recognize: always seven 7-stem bouquets, with a public check value.
- **The check value is 32 bits.** Reading tries every key in several ways, so with 20 keys
  roughly one ordinary picture in 50 million would show random bytes.
- **Same message, same key, thousands of times.** At the longest safe length two
  pictures repeat about once in 2^27 pairs. Change the message or re-pair well
  before that.
- **The agent log cannot notice lines cut from its end**, or the whole file
  gone. A process running as the same user as `kf bouquet serve` can also read
  its passphrase from the environment. Run it where the agent has no account.
- **Text messages on the command line** (`--text`) show in the shell history and
  the process list. `--in` avoids both.
- **A damaged picture can stay unread.** In 3,000 damaged pictures 1 of 2,010
  messages did not open (`STEGO-PLAN.md`, "The long soak"). The reader then says it
  found nothing, never something wrong. Ask for a new picture.
- **Looks are not everything.** Posting flower pictures, when, and to whom is
  visible to everyone.
