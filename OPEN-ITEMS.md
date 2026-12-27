# Open items

What is still to do, pulled out of `BACKLOG.md`, GitHub issue #5 and
`tunnel/PRODUCTION-GATES.md` and checked against the code on 2026-12-26.
`BACKLOG.md` stays the history. Close an item here when it is done.

**Who:** *Agent* can be done in the repo. *Justin* needs his key, account,
device or decision. *Outside* needs someone else.

## 1. Before publishing 0.4.0

A version on npm can't be replaced, so these come first.

| # | Item | Who |
|---|---|---|
| 5 | Read "Limits that stay" in `STEGO-REVIEW.md` and accept it (ends S7) | Justin |
| 6 | Long soak, 7 workers or fewer: `npm run test:stego-robust-soak -- --stalls 3000 --workers 7 --out soak.json` | Justin |
| 7 | Time one picture read on a real phone | Justin |
| 8 | Sign the flower rules, sign the package, publish (`RELEASING.md`), then merge | Justin |

Done on 2026-12-26: refuse unverified peers unless `--allow-unpinned` is given (B1);
listeners check who connects, sessions know whose they are, and the search for
similar gaps, with eight more fixed (`SECURITY-FINDINGS.md`); integrity hash on the
flower animation library (D4); security headers on `setup/garden.html` and
`bouquet.html` (D3); say what the tunnel listener does not do (C2).

## 2. After the release

| # | Item | Who |
|---|---|---|
| 8b | **Repair after `kf pair`**: does not work, and a relay can use that to break a tunnel for good (SF-10). A fresh prekey for each garden session (SF-11). Revocation while `kf live` runs (SF-12). Say in the library docs which checks are optional (SF-13) | Agent |
| 9 | **Relay rooms can be squatted.** Anyone who knows a fixed room name can take one of its two places and block the real peer. `--room auto` is not guessable. Needs a signed claim on the room. (C1) | Agent |
| 10 | **Contracts and Go tests in CI.** Neither runs there today. GitHub can fetch what the Avalanche precompile's Go tests need, so they no longer need a person. | Agent |
| 11 | Finish W9: add a sitemap, and point `SKILL.md` and `README.md` at the wiki and the setup guides | Agent |
| 12 | Agent Wallet: share one MCP stdio loop with the gateway desk; support a desk and relayer on different machines; tell the owner when a request arrives | Agent |
| 13 | Agent Wallet: verify owner decisions on-chain on an Avalanche L1, as the gateway does; database sink and citation queries for the audit store | Agent |
| 14 | Agent Wallet: hardware-wallet signing for owner operations; install on an audited account (Safe7579, Kernel or Nexus) instead of the test one | Agent |
| 15 | Schedule the wallet health check | Agent |

## 3. Decisions for Justin

| # | Question |
|---|---|
| 16 | **Offline pairing:** anyone who records both pollen grains can work out the shared root. They can then open files under the shared key. Chat, tunnels and migration are safe since 0.4.0 (fresh ML-KEM on top, and the first message proves its sender). Add an ML-KEM step to `kf pollinate`? It changes the format. |
| 16b | **Offline pairing without `--expect`:** `kf pollinate` still allows it and prints the fingerprint afterwards. Refuse there too, like every other command now does? (SF-1c) |
| 17 | Make the two on-chain preview pages findable by search engines, or keep them hidden (`noindex`)? |
| 18 | Turn on `--estimate-gas` by default in the wallet relayer, once it has run on a real bundler? |

## 4. Needs an account, a device or someone else

| # | Item | Who |
|---|---|---|
| 19 | **Independent cryptographic audit** of the ratchet, handshake and tunnels (Gate 1). The main thing between this and real secrets. | Outside |
| 20 | Audit of the smart contracts and the Go precompile, and a legal review, before any real value | Outside |
| 21 | Run on a real FIPS 140-3 host: `npm run test:fips` (Gate 2) | Outside |
| 22 | Operational review of key handling and hosts (Gate 3) | Outside |
| 23 | One Fuji session with a Pimlico or Alchemy key: redeploy the current module, register a co-signer, allow a real paymaster, trace an agent operation through a public bundler | Justin |
| 24 | Someone other than the author follows `contracts/WALLET-FUJI-RUNBOOK.md` alone | Outside |
| 25 | Try the sound transfer on two real devices (`npm run phone-serve`) | Justin |

## 5. Parked on purpose

- Pairing inside the browser: Safari and Firefox have no ML-KEM yet.
- Hint flower and public-key flower for hidden bouquets; the 1 in 150 bouquets the robust reader leaves unread (rebuilt from the others).
- Agent Wallet trading adapter (M6). `kf chat` over a network and on several devices.
- The mock hardware provider keeps its key beside the flower (test only, D1). Suite v1's older encoding goes when v1 does (D2).
- Bluetooth pairing (dropped), simulator clean-ups (won't fix here), extra flower details.
