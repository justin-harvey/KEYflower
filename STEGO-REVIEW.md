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
| Doctored pictures | A picture no drawing matches kept the reader busy for over 9 minutes, with no end | Gives up after 60,000 drawings for one bouquet (150,000 for the robust reader) |
| Browser page | "Nothing leaves this page" was a promise | The browser blocks all connections, for the page and its worker |
| Agent tools | A runaway agent could fill the disk with log lines | 60 calls a minute, then it waits |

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
- **Looks are not everything.** Posting flower pictures, when, and to whom is
  visible to everyone.
