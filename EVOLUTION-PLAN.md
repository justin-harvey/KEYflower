# The evolving genome as the key: milestone plan

_Branch `evolving-genome`, started 2026-12-30. A prototype. Not reviewed by a
cryptographer, not in the npm package, and not for real secrets._

## Why

KEYflower began as "an evolving genome you use as a key". What shipped is a
keyfile: files are sealed under a fixed random storage key, and the genome is
salt that adds nothing to security (`CRYPTO.md` §5). This plan builds the
original idea in a form that holds up: a population that really evolves, a key
taken from its state, and a signed record of the path it took.

## The design

1. **Evolve.** A flower holds a garden: the galapa-git simulation, with every
   random draw taken from the operating system's secure generator. There is no
   seed, so nobody can replay the path.
2. **Checkpoint.** Every so often the whole garden state is hashed and mixed with
   the previous root and a fresh 32-byte tap:
   `root(n) = HKDF-SHA384( root(n-1) || tap || SHA-384(state(n)) )`
3. **Two halves.** Keys come from the root and stay secret. The trail gets a
   blinded commitment to the state, which reveals nothing.
4. **Sign.** Every trail entry is chained to the one before and signed with the
   flower's ML-DSA-87 identity.
5. **Carry files forward.** Each file has its own key. Those keys sit in a locker
   that is locked again under each new root.

### Why the genome counts as a key source here

`CRYPTO.md` §5 lesson 1 says the genome is worth 0 bits. That is true when it
grows from a seed. Here a newborn genome is 674 numbers, each moved by fresh
secure randomness with a spread of at least 0.03. For weights below 16 in size, a
stored value then has at most about a 1 in 80,000 chance of being guessed
(neighbouring 32-bit floats are at most 2^-20 apart, times a peak density of
13.3). That is over 16 bits per number and over 10,000 bits per newborn, and the
key needs 256. So a checkpoint is refused until a genome that is new since the last
one is alive (a newborn, or a founder drawn fresh after a die-off). This is our own estimate, not an outside analysis.

The tap is a second, conventional source. Either one alone keeps a thief out
(tested both ways). It also makes it safe to show an auditor one checkpoint.

### What this is not

**Not a PUF.** The state is data, and whoever copies it holds the key at that
moment. What the design gives is weaker and still useful:

- a copy stops matching at the next checkpoint;
- if both copies go on, their two signed trails share a past and then split,
  which proves the flower was used twice (a clone, or a restored backup);
- neither trail says which one is the original.

E6 ties the root to a TPM chip, which is as close as this gets to unclonable.

### Limits found while building

- Someone with the whole folder and the passphrase keeps every file that was in it,
  and also gets the identity key, so they can sign a trail of their own. Only E6
  changes that.
- Old lockers must really be gone. A synced folder that keeps past versions keeps
  them, and a restored old flower can't open files whose locker was deleted.
- A trail can't show that its newest entries were left off. A reader has to
  remember the newest entry they saw (E5 does this for peers).
- Random deaths (1 in 400 per tick) are an addition to the galapa-git rules.

## Recovery with a picture

Justin's idea: keep the key as a picture of flowers, on a phone or a USB stick.

- **The picture** is a seed packet from Hidden bouquets: 256 random bits drawn as
  seven bouquets. It holds a key, not the genome, which is about 400 KB.
- **The kit** (`recovery.kfr`, about 0.5 MB) holds the whole flower, genomes
  included, and all file keys, sealed.
- **It takes the picture AND six words to open the kit** (Justin, 2026-12-30). "Only KEYflower can read
  it" is not protection: KEYflower is public, so anyone who sees the picture can read
  its key. Phones also copy photos to the cloud by themselves.
- **The six words are made, not chosen:** drawn at random from the EFF's 7,776-word
  list, 77 bits. A phrase of someone's own is refused, since it is the only protection
  left if picture and kit are both found. They are shown once and stored nowhere.
- **Both layers open in one step.** If the words opened the picture on their own, a
  thief with only the picture could test guesses on it. Now a guess needs the kit too.
- **The flower keeps its kit current without the picture**, by sealing it to an
  ML-KEM-1024 public key. Copies elsewhere only know what was there when copied.
- **It is a fixed key.** Kit, picture and six words together give the flower as of
  that kit, whatever the genome did since. That is the price of being able to recover.
- **Pictures need signed flower rules.** The rules in this repo are not signed yet
  (`OPEN-ITEMS.md` 8), so `picture` and `recover` refuse to run until they are.

Measured on one 3360 x 2744 picture (2 cores): the original reads in about 16 s. A copy
2048 wide (JPEG 85) and one 1600 wide (JPEG 75) read in under 40 s, after turning them
back into PNG. A 1290-wide phone screenshot and a cropped picture are refused.

## Milestones

| # | What | Done when | State |
|---|---|---|---|
| E0 | This plan | Design and limits are written down | done |
| E1 | **A population that evolves**, with no seed, saved exactly | Resuming matches never having stopped; two copies diverge; evolved genomes beat random ones | done |
| E2 | **Checkpoints, keys and the signed trail** | Any change to a trail is caught; a trail reveals no key; a clone shows as a split; one checkpoint can be opened for an auditor | done |
| E3 | **Files that follow the evolution**, stored safely on disk | Old files open after many checkpoints; an old root can't open today's locker; a crash at any step loses nothing | done |
| E4 | **Commands and recovery.** `node evolve/cli.mjs` (apart from `kf` until reviewed), a background mode, a recovery kit that a flower picture opens | A full cycle from the terminal, with a real picture: folder deleted, everything recovered | done |
| E5 | **Pairing and clone alerts.** Pair with ML-KEM-1024, never by sending a genome; peers keep each other's trail heads | Two flowers pair without either genome leaving; a peer spots a split | |
| E6 | **Hardware.** Each checkpoint needs a secret in the TPM | A copied flower can't take another step on another machine | |
| E7 | Pictures drawn from the genome, a lineage view, docs, outside review | The picture changes because the genome did | |

## Decisions for Justin

1. **Backups (E4): decided 2026-12-30**, a flower picture holds the recovery key (see
   "Recovery with a picture"), with six random words as the second layer. Off unless
   asked for.
2. **Today's flowers.** Keep this as a separate kind of flower, or make it the
   default once it has been reviewed?
3. **Pairing today.** `kf pollinate` still derives its shared key from pollen whose
   genome comes from a 32-bit seed: about 2^64 guesses with both public identity
   keys known, about 2^32 if one pollen file leaks as well. E5 avoids this for new
   flowers. Existing pairing needs its own fix (`OPEN-ITEMS.md` 16).

## Measurements

Garden settings were chosen by measuring (Node 24, one core).

- **The original settings freeze a small garden.** Once full, nothing dies and
  nothing is born: up to 2,841 ticks without a birth. Cells now die at random with
  a chance of 1 in 400 per tick, whatever their genome. After that: about 300 births
  per 1,000 ticks, longest gap 140 ticks, never fewer than 28 cells in 25,000 ticks.
- **Selection works.** See `node test/evolve-selection.mjs`.
- **Cost.** About 0.3 ms per tick, and up to about 415 KB of state.
