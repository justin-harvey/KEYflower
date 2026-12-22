## The numbers on the site

The site quotes a handful of measurements. All of them come from scripts in the
repo, and you can run every one yourself.

| Claim on the site | Where | Comes from |
|---|---|---|
| ~6 to 11 ms p50 for an encrypted MCP round trip, 0 plaintext leaks | Landing, Agents | `npm run bench`, pillar 1 |
| `kf2ckpt:` checkpoint ~3,150x faster than a PBKDF2 session save | Agents | `npm run bench`, pillar 1 |
| ~235 ms to recover a tunnel after an abrupt TCP drop, 0 dupes, 0 loss | Landing, Agents | `npm run bench`, pillar 2 |
| ~6.7 ms authenticated rekey after 20% loss, reordering and 15% duplicates | Agents | `npm run bench`, pillar 2 |
| A thief locked out 3 turns after stealing the full session state | Agents, Keys & files | `npm run bench`, pillar 2 |
| 100% exact pollen recovery over QR fountain codes at 50% frame loss | Keys & files | `npm run bench`, pillar 2 |
| 100% of red-team MITM, `MAX_SKIP` flood and MCP policy escapes blocked | Landing, Agents | `npm run bench`, pillar 3 |
| ~433 ms to evict a retired garden plot from an open tunnel, 0 sibling failures | Agents | `npm run bench`, pillars 3 and 4 |
| 0 bits of key in the seed: a seed-replay attacker regrows the genome and still cannot decrypt | Keys & files | `node keyflower.mjs`, demo 4 |
| The full test gate passes | Landing | `npm test` |

## A second run, for comparison

The published baseline was measured once, on one machine. To show how much it
moves, here is a full `npm run bench` run from 2026-12-22 on a different
machine (a 12th-gen Intel Core i7 laptop, Node 24.23.0, OpenSSL 3.5.9,
loopback), next to the published figures:

| Measurement | Published baseline | 2026-12-22 run |
|---|---|---|
| Encrypted MCP round trip, p50 (128 B to 64 KiB) | ~6 to 11 ms | 8.3 to 18.7 ms |
| `kf2ckpt:` checkpoint vs. PBKDF2 session save | ~3,150x | ~4,420x |
| Tunnel recovery after a TCP drop (mean) | ~235 ms | ~231 ms |
| Authenticated rekey under loss | ~6.7 ms | ~11.6 ms |
| Post-compromise lockout | 3 turns | 3 turns |
| Fountain recovery at 50% loss | 100% exact | 100% exact (10/10) |
| Attacks and policy escapes blocked | 100% | 100% (38/38), 0 server leaks |
| Garden retire + revocation on an open tunnel | ~433 ms | ~700 ms |

Every pass or fail result matched. The timings are the same order of
magnitude, but three are slower on this machine, so read the millisecond
figures as "this kind of machine, roughly" rather than as a guarantee. Nothing
here includes wide-area network latency.

## Run them yourself

```bash
npm run bench:quick      # every assertion, fewer iterations (about a minute)
npm run bench            # the full scorecard
node bench/run.mjs --out ./bench-out    # also write scorecard.json + scorecard.md
npm test                 # the full test gate the landing page counts
npm run test:fuzz        # deterministic fuzz and property suite
node keyflower.mjs       # seed-replay and entropy demos
node ratchet.mjs         # forward secrecy and self-healing demo
```

`bench:quick` and `bench` exit non-zero if any assertion fails (for example, a
plaintext marker seen on the wire, or an attack that gets through), so they are
checks as well as timings. The harness itself is described below.
