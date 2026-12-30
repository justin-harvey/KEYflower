# How the audit trail adds up

A plain explanation of the hashing in `trail.mjs` and `flower.mjs`. To see it work,
make a page from any flower: `node evolve/cli.mjs page DIR -o trail.html`.

## Chained, not added

It is tempting to think of the trail as a running sum of hashes. It is a **chain**:
each entry contains the hash of the entry before it, and is then hashed itself.

```
id(0) = H( entry 0 )
id(1) = H( entry 1, which contains id(0) )
id(2) = H( entry 2, which contains id(1) )
```

So the newest id depends on everything before it, in that order. Changing one number
in entry 1 changes id(1), so entry 2 points at something that no longer exists.

Literally adding (or XORing) hashes would be weaker, and we should not do it:

| | Added or XORed | Chained |
|---|---|---|
| Two entries swapped | same total, not noticed | noticed |
| The same entry put in twice | with XOR it cancels out, not noticed | noticed |
| Different entries with the same total | can be searched for much faster than breaking the hash | as hard as breaking the hash |

## Two chains, one secret and one public

Each checkpoint hashes the whole garden once. That hash feeds two chains.

```
                 garden at checkpoint n
                          |
                     H(state n)
                   /            \
     SECRET CHAIN                PUBLIC CHAIN
root(n) = HKDF( root(n-1)        commitment(n) = H( blind(n), H(state n) )
              + fresh tap        entry(n) = { n, time, counts, commitment(n),
              + H(state n) )                  prev = id(n-1), signature }
        |
 keys for files and messages
```

(`+` here means "put one after the other", not arithmetic.)

They have to be separate. If the trail held the state's own hash, a thief with an old
copy would be missing only the tap. The commitment is mixed with 32 random secret bytes
(the blind), so it says nothing until the owner chooses to open it.

## What each part does

| Part | Stops |
|---|---|
| Hash links | changing, removing, inserting or reordering old entries |
| ML-DSA-87 signatures | someone else rebuilding the whole chain |
| Commitment | the owner claiming later that the genome was a different one |
| Blind | readers learning or guessing anything about the genome |
| Counts that must go up | a checkpoint in which nothing evolved |

## What a valid trail does not prove

- **When.** The time is the owner's clock. To prove that an entry existed by some date,
  publish its id somewhere you don't control. One id covers everything before it.
- **That it is complete.** A trail cut off at the end still checks. Only someone who saw
  a newer entry can tell. Paired friends do (`bonds.mjs`).
- **Who.** It names a key, not a person.
- **That there is one copy.** Two trails that split show a clone; one trail shows nothing.

## Hashing sections (an idea, not built)

Today the garden is hashed whole, so opening a checkpoint for an auditor shows every
genome. If each cell were hashed by itself, and those hashes joined in a tree (a Merkle
tree), the owner could show **one** genome from a checkpoint and prove that it was in
there, without showing the others.

- The key would still come from the top of the tree, so from every section together.
- Each section needs its own blind. Otherwise the hashes next to it in the proof could
  be used to test guesses.
- It costs one more hash and 32 more random bytes per cell, about 120 at a checkpoint.
- It changes the commitment, so it needs a new entry version.
