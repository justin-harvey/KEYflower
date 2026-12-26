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

### Found, not fixed yet

**SF-1a. `--expect` is not checked on the listening side.** `kf tunnel listen` and
`kf mcp serve` never learn who connected. What stops a stranger is the shared
root from pairing. So `--expect` there is
your statement of who that is, and it is used for the policy, the revocation list
and rekeying, but it is not compared with anything.

- *Seen:* a flower paired with A, listening with `--expect "<C>"`. A connected and
  its message was delivered. No error, no warning.
- *Also seen:* after an **offline** pairing (`kf pollinate`), a third flower that had
  both pollen grains and the listener's invite connected as the peer, and its
  message was accepted. The invite only checks the listener's identity, and the
  shared root can be worked out from the two grains (open item 16). The docs said
  sessions stay safe in that case; that is true for reading them, not for joining.
- *What it means:* a wrong name on `--expect` gives A the policy written for C, and
  checks C against the revocation list instead of A. A stranger with nothing can't
  get in; one who recorded an offline pairing can. After `kf pair` neither half
  applies: that handshake checks both identities and its root can't be recorded.
- *Until it is fixed:* use `kf pair` for anything that listens.
- *Fix to consider:* have the initiator sign its first message and let the listener
  check it against `--expect` (changes the wire format). Keeping the peer's
  fingerprint in the flower at pairing time catches the wrong name, but not the
  recorded pairing.

**SF-1b. `--expect` is ignored when a session is resumed.** With a session file
already there, `kf tunnel connect`, `kf mcp connect` and the listeners pick it up
without comparing `--expect`: the file does not say whose session it is.

- *Seen:* a session with B, resumed with `--expect "<C>"`. It carried on with B.
- *What it means:* a session first made with `--allow-unpinned`, or the wrong
  session file, is not caught by adding `--expect` later.
- *Fix to consider:* store the checked fingerprint in the session file (it is
  sealed and authenticated already) and refuse a mismatch; for old files, say that
  it could not be checked.

**SF-1c. `kf pollinate` without `--expect` still works.** This one is documented,
and pairing in person may not need it. It prints the fingerprint afterwards. It is
also what the shared root rests on, so SF-1a leans on it. Decision for Justin:
refuse here too?

### Where to look for more

Not searched yet. The question for each: *what happens when the check is left out,
when it is wrong, and when the same thing is reached another way?*

0. **"Safe because of the layer on top."** SF-1a hid behind that sentence. Wherever
   the docs say one weakness is covered by another layer, test it for reading *and*
   for joining.
1. **Resuming.** Every command that loads an existing session, checkpoint or
   garden edge: which options given on the command line are ignored without a word?
   (`--expect`, `--policy`, `--hybrid`, `--crl`)
2. **The other side.** Each check made by the initiator: does the responder make it,
   and do the docs say which side does?
3. **The library under the command.** Exported functions with an optional
   `expect…`, `trust…`, `isRevoked`, `policy` or `verify…`: does leaving it out
   refuse, or pass? Start with `pollinate`, the `migration.mjs` and `living.mjs`
   peers, and `reliable-frame.mjs` (a missing pin turns rekeying off quietly).
4. **Verify commands without a pin.** `kf id verify`, `kf erc3643 verify`,
   `kf wallet verify`, `kf wallet audit`, `kf bouquet`: a good signature from an
   unknown key must not read like "trusted".
5. **Warnings.** Every `WARNING` and every `note(` after something was saved or
   sent: should it have been a refusal, before?
6. **Missing files.** A trust store, revocation list or policy that is missing,
   empty or unreadable: does it refuse, or count as "nothing revoked"?
7. **Words in the docs.** Search for "always", "never", "refused", "verified",
   "fail-closed" and find the test behind each one. No test means a lead.
