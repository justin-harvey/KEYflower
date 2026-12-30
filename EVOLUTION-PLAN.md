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
  remember the newest entry they saw (paired friends do, since E5).
- Families die out: in a typical run 60 founder lines are down to a few within 10 to 20
  checkpoints, and to one or two by 40. Mutation goes on, so the key does not suffer, but
  the garden has less to choose from. Migrants from a friend, as in galapa-git, would
  bring variety back, but would mean sending a genome.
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

## Friends and clones (E5)

**Pairing** is two files, an invite and an answer, over any channel. Each side must
have the other's fingerprint first, in person or on a call. The secrecy comes from
ML-KEM-1024 and the repo's own message ratchet, used unchanged; the genome gives each
message's content key a second source and never leaves the flower.

**How a clone shows.** Every message is sent from a checkpoint of its own, carries the
sender's signed trail, and gives back the newest entry its sender saw of the receiver.

| What happens | Who finds out |
|---|---|
| Original and copy both write to one friend | The friend, with a proof anyone can check |
| Only the copy writes to a friend, and the friend writes back to the owner | The owner, from the friend's message |
| A doctored copy sends without making a checkpoint | The friend, but it can't be proven to others |
| The copy talks to nobody the owner talks to | **Nobody** |
| The copy writes, and the owner and that friend never exchange another message | **Nobody** |

**Limits**

- Until the alert, a copy can write as the owner. The first such message gets through.
- A split says "used twice", not who the thief is. Going back to an old backup looks
  the same. After an alert: talk to each other, plant a new flower, pair again.
- Messages show who writes to whom, and both trails' newest steps, to whoever carries
  them. The content and file names are sealed; the size is not hidden.
- Messages are files that people carry. There is no network transport yet.
- After a recovery, friends have to pair again. This is so that no key is used twice.
- Each message is about 30 KB plus its content, mostly signatures.

## Ideas put aside

- **An owner's mark** (Justin, 2026-12-30): a touch on a fingerprint reader or security
  key signs checkpoints, so that after a split the marked trail is the owner's. Needs the
  same hardware as E6.
- **Marked backups:** each recovery kit gets a signing key of its own, so a flower that
  goes on from a stolen kit shows which kit it was. Needs no hardware.
- **Hashing sections** of the garden in a tree, to open one genome instead of all of them:
  see `evolve/AUDIT-TRAIL.md`.

## Milestones

| # | What | Done when | State |
|---|---|---|---|
| E0 | This plan | Design and limits are written down | done |
| E1 | **A population that evolves**, with no seed, saved exactly | Resuming matches never having stopped; two copies diverge; evolved genomes beat random ones | done |
| E2 | **Checkpoints, keys and the signed trail** | Any change to a trail is caught; a trail reveals no key; a clone shows as a split; one checkpoint can be opened for an auditor | done |
| E3 | **Files that follow the evolution**, stored safely on disk | Old files open after many checkpoints; an old root can't open today's locker; a crash at any step loses nothing | done |
| E4 | **Commands and recovery.** `node evolve/cli.mjs` (apart from `kf` until reviewed), a background mode, a recovery kit that a flower picture opens | A full cycle from the terminal, with a real picture: folder deleted, everything recovered | done |
| E5 | **Pairing and clone alerts.** Pair with ML-KEM-1024, never by sending a genome; friends keep copies of each other's trails; files between friends | Two flowers pair without either genome leaving; a friend spots a split, and the owner is told | done |
| E6 | **Hardware.** Each checkpoint needs a secret in the TPM | A copied flower can't take another step on another machine | parked 2026-12-30: no TPM, fingerprint reader or security key at hand |
| E7 | **To be seen and checked.** A portrait drawn from the genomes, the audit trail as a web page, an explanation of the hashing (`evolve/AUDIT-TRAIL.md`), a brief for reviewers (`evolve/REVIEW.md`) | The picture changes because the genome did; a reader's own browser redoes the chain | done, except the outside review itself |

## Decisions for Justin

1. **Backups (E4): decided 2026-12-30**, a flower picture holds the recovery key (see
   "Recovery with a picture"), with six random words as the second layer. Off unless
   asked for.
2. **Today's flowers.** Keep this as a separate kind of flower, or make it the
   default once it has been reviewed?
3. **Pairing today.** `kf pollinate` still derives its shared key from pollen whose
   genome comes from a 32-bit seed: about 2^64 guesses with both public identity
   keys known, about 2^32 if one pollen file leaks as well. Pairing between evolving
   flowers (E5) does not have this problem. Existing pairing needs its own fix (`OPEN-ITEMS.md` 16).

## Measurements

Garden settings were chosen by measuring (Node 24, one core).

- **The original settings freeze a small garden.** Once full, nothing dies and
  nothing is born: up to 2,841 ticks without a birth. Cells now die at random with
  a chance of 1 in 400 per tick, whatever their genome. After that: about 300 births
  per 1,000 ticks, longest gap 140 ticks, never fewer than 28 cells in 25,000 ticks.
- **Selection works.** See `node test/evolve-selection.mjs`.
- **Cost.** About 0.3 ms per tick, and up to about 415 KB of state.
