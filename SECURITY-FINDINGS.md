# Security findings

Weak spots found in KEYflower's own code, what was done, and where the same
mistake may be hiding. Issue #5 is the earlier review; `OPEN-ITEMS.md` says who
does what next.

## SF-1: a check that is promised but does not always run (2026-12-26)

**The mistake.** The docs promise that a check always holds ("never skip
`--expect`", "silent TOFU is refused by design"). On some paths the code only
warned, said nothing, or did not run the check at all. Whoever relied on the
promise was not protected, and nothing failed.

**Why no test saw it.** Tests pinned their peer, so the path without a pin was
never run. No test asked "what happens if you leave it out?" or "what happens if
it is wrong here?".

### Found, and fixed in 0.4.0

| Where | What it did without `--expect` | Now |
|---|---|---|
| `kf tunnel connect`, `kf mcp connect` | connected after one warning line | refuses, shows the fingerprint to check |
| `kf live --peer` | started migrating, warned afterwards | refuses |
| `kf chat start --role initiator` | saved the session, then printed a note | refuses, saves nothing |
| `kf garden link --peer` | linked, **said nothing**, and the garden then treated that key as pinned | refuses, links nothing |
| `createInitiatorBridgeSession` (`keyflower/tunnel/mcp`) | accepted | throws |
| `pairExternalPeer`, `linkExternalInGarden` (`keyflower/garden`) | accepted | throws |

The way round is explicit: `--allow-unpinned`, or `allowUnpinned: true` in code.
It never switches off a wrong `--expect`. Test: `npm run test:unpinned`.

### The other half: the listening side and resumed sessions (fixed in 0.4.0)

**SF-1a. `--expect` was not checked on the listening side.** `kf tunnel listen`,
`kf mcp serve` and `kf chat start --role responder` never learned who connected.
What stopped a stranger was the shared root from pairing, and after an **offline**
pairing (`kf pollinate`) that can be worked out from the two pollen grains.

- *Seen:* a third flower with both grains and the invite connected as the peer.
- *Seen:* the same flower took over a tunnel that was **already running**, through
  its repair step (rekey): the listener offers new keys to anyone who claims to be
  ahead, and accepted an answer that proved no identity. `WIRE-FORMAT.md` said that
  answer was signed; it was not.
- *Seen:* listening with `--expect "<C>"` accepted A and gave it C's policy.
- *Now:* the initiator signs its first message and its rekey answer
  (`RATCHET-DESIGN.md`, "Who speaks first"). The listener checks that against
  `--expect` before it decrypts anything, and does not start without `--expect`.
- *Compatibility:* new to old works. Old to new is refused unless the listener has
  `--allow-unpinned`.

**SF-1b. `--expect` was ignored when a session was resumed.** The session file now
says whose it is and whether that was checked. Another `--expect`, or a revoked
peer, is refused. So is a tunnel session from an older version, which does not say.

**SF-1c. `kf pollinate` without `--expect` worked**, and only printed the fingerprint
afterwards. *Now (2026-12-27, Justin's decision):* it refuses like the others, shows
the fingerprint to check and leaves the flower as it was. `--allow-unpinned` goes on.
In code, `pollinate()` still accepts any signed pollen when it gets no
`expectPeerFingerprint`; the library page says so.

## The search for more (2026-12-26)

The question for each check: *what happens when it is left out, when it is wrong,
and when the same thing is reached another way?* Looked at: every command that
resumes something, both sides of every connection, exported functions with an
optional check, every verify command, every warning, missing and unreadable files,
and the promises in the docs.

### Found and fixed in 0.4.0

| | What happened | Now |
|---|---|---|
| **SF-2** | Options nobody knew were ignored. `--expect=FPR`, `--expct FPR`, or `--expect` with its value forgotten verified **without the check** and reported success. The same for `--policy`, `--crl` and every other option. | `=` works. An unknown option, a missing value, or a check the command does not have is an error. |
| **SF-3** | A garden whose `policy.json` was missing served **every tool** to the peer, without a word. | It does not start. A listener without a policy says so. |
| **SF-4** | `--crl` with a name that does not exist counted as "nobody is revoked". | Error. |
| **SF-5** | A revoked peer kept its running tunnel; the list was only read at the start. | Read every two seconds; the tunnel closes. |
| **SF-6** | `kf id verify`, `kf id verify-proof` and `kf erc3643 verify` said "verified" or "valid" without saying that nobody compared the signer. | They say "NOT pinned". `verify-proof` also says when your challenge was not given. |
| **SF-7** | `--hybrid` when connecting or resuming did nothing if the session was not hybrid. | Error. |
| **SF-8** | Two ends that both refused a call answered each other's refusals forever. | A refused reply gets no reply. |
| **SF-9** | One forged line in `kf chat live` made it refuse the real messages after it. | Tried on a copy first. |

Tests: `npm run test:unpinned` and `npm run test:checks`. The second also fails when
an option is used in the code and missing from the help.

### Found, and fixed in a second round (2026-12-26, also in 0.4.0)

- **SF-10. Repair did not work after `kf pair`, or between garden plots.** The repair
  step (rekey) built on the flower's own root, which the two ends only share after
  `kf pollinate`. *Seen:* one forged `ack` made both ends try, and the tunnel was
  stuck until paired again. *Now:* every session keeps a repair secret of its own,
  set apart when it starts.
- **SF-11. A garden tunnel could be opened again with a recorded first message**,
  because a garden link has one prekey for as long as it exists. *Now:* the listener
  notes each first message it accepted (a hash, in `sessions/used/`) and refuses it
  on a new session. Someone who can delete those notes on the listener's disk can
  undo that.
- **SF-12. `kf live` read the revocation list only at the start, and `kf garden live`
  never did.** *Now:* both read it every two seconds. `kf live` stops; a garden cuts
  that link and the other plots live on.
- **SF-13. In code, many checks are optional.** *Now:* the library page says for each
  what happens when it is left out.

Test: `npm run test:repair`.

### Found, and fixed in a third round (2026-12-27, also in 0.4.0)

- **SF-14. Live migration (`kf live`, gardens) stopped for good, without a word.**
  *Seen:* when one side was restarted, neither could open what the other sent, ever
  again. *Seen:* one old migrant sent again had the same effect, because the message
  spoiled the session before it failed. *Seen:* a recorded first migrant was accepted
  by a restarted side. Keys still grew on each side, but a stolen session no longer
  healed. *Now:* a message that does not open changes nothing. A side that was
  restarted starts over with its peer, at once or after nine intervals without an
  answer, and both say so (`restarted`). A recorded start is refused, also after a
  restart (hashes in `<prekey>.used/`).
- **SF-15. The owner of an Agent Wallet could be cut off from the requests.** An
  answer over 512 KiB ends a tunnel, and a page of waiting requests had no size
  limit. *Seen:* 20 waiting requests, or one or two with long evidence, were enough,
  so an agent could do it on purpose. Nothing could be spent that way: a request that
  is not approved does nothing. *Now:* pages end at 110 KiB, evidence that does not
  fit stays at the desk, and no desk sends an answer that is too long.

Tests: `npm run test:repair` and `npm run test:wallet-desk`.

### Looked at, fine

Unreadable or broken trust stores, revocation lists and policies refuse. A policy
that breaks while a tunnel runs refuses every call. Migration messages are each
signed by the pinned peer. `kf pair` checks both identities. `kf wallet` relays and
reviews need a pin.

Not covered: the smart contracts, the site's JavaScript and timing. This was a
search by the project for one kind of mistake, not an audit.
