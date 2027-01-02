# 🌼 KEYflower — Backlog & Handoff

_Last updated: 2027-01-01 (card rail decisions 14 + 15 LIVE on `main` @ `a218fc9`; S7 sign-off open)_

## ▶ NEXT SESSION PICKUP

**What is still open is in [`OPEN-ITEMS.md`](OPEN-ITEMS.md)** (checked against the code 2026-12-26). This file is the history.

- **▶ START HERE (2026-12-31, latest): card rail decisions 14 + 15 BUILT and LIVE: fast-forwarded `main` to `a218fc9` and pushed 2027-01-01 with Justin's OK (Netlify deployed; live `setup/card-policy.html` 200, `card-categories.mjs` byte-identical).** Justin answered both open questions: (14) repeated declines are **flagged for review**, not locked: after 3 detail declines the card pauses (`NEEDS_REVIEW`, alert `DECLINES_NEED_REVIEW`), `kf wallet card review` shows what checkout sent + a one-line fix, `--reopen ID` / `--close ID`; (15) Stripe's 292 categories pinned in `agent/card-categories.mjs`, refused with suggestions at policy time, `kf wallet card categories --search`, and a **Card policy builder** in the setup portal (`setup/card-policy`, noindex) that picks categories from the list. "Heuristic design principles at the forefront" (Nielsen list in CARD-RAIL-PLAN decisions 14 and 15). Gates: `test:card` 183, `test:card-issuer` 129, `test:card-auth` 164, `test:card-try` 6 steps, `test:setup` 65, `test:site` 238. NEXT: Stripe sandbox financial account (ticket sent), then C4 to C7; release 0.4.0 per RELEASING.md.
- **(done) START HERE (2026-12-31, docs, later): the Payments docs tab is DEPLOYED: merged to `main` @ `6baaf2b` (with card rail C1 to C3) and pushed 2026-12-31 on Justin's OK; live at /payments.** Two separate paths per Justin: on-chain wallet (Avalanche) and payment cards (Stripe), each with its own features, benefits, wiki pages and setup guides. Marketing pages never name Stripe (Justin, AP0). Write-up + gates: `AGENTIC-PAYMENTS-DOCS-PLAN.md` top. Waiting on Stripe (sandbox financial account); C4 to C7 stay on hold until then.
- **(done, see above) START HERE NEXT SESSION (2026-12-31, docs): Agentic payments documentation.** Plan = [`AGENTIC-PAYMENTS-DOCS-PLAN.md`](AGENTIC-PAYMENTS-DOCS-PLAN.md) (AP0 to AP5): one "Payments" tab across the marketing site, wiki and setup portal, comparing the Avalanche on-chain wallet with the Stripe card rail, plus setup guides (on-chain wallet, card rail on the local simulator, card rail on a Stripe sandbox). Start with AP0 (Justin's six decisions), then AP1. Content source = `PAYMENT-RAILS.md`. Card rail code work (C4 to C7) stays on hold until Stripe answers the support ticket.
- **▶ START HERE (2026-12-31, later): card rail C3 (real-time authorization webhook) is BUILT on local branch `card-rail/c3` (off `card-rail/c2`); next = C4 (desk + MCP `wallet_card_pay` + owner approvals) on a branch off it.** First: `cd ~/keyflower && git fetch && git checkout card-rail/c3`, `source ~/.nvm/nvm.sh && nvm use 24`, `npm run test:card-auth` (139) + `test:card-issuer` (129) + `test:card` (169). Nothing merged or pushed (`main` still has `204eb1a` local-only). Full write-up: CARD-RAIL-PLAN "C3 results".
  - **Built:** `agent/card-auth.mjs` (Stripe-Signature check via `stripeWebhookMac` / `bytesEqual` in `src/suite.mjs`, pure `decideCardAuthorization`, 1.5 s internal deadline, own ledger file, single use under concurrency, increments, monitor alerts `APPROVED_BY_FALLBACK` / `WEBHOOK_FALLBACK` / `APPROVED_WITHOUT_WEBHOOK` / `AUTH_WITHOUT_INTENT`), CLI `kf wallet card webhook` + `auth-log`, mock real-time test helper with timeout / Autopilot fallback. 24/24 mutants killed. p99 0.82 ms.
  - **Ask Justin:** (1) lock an intent after N declined attempts? (today only an approval uses it up); (2) pin Stripe's 292 categories (from C2).
  - **C4 next:** `wallet_card_pay` / `wallet_status` card section in `agent/wallet-mcp.mjs`, `needs-approval` through the M4 owner flow (`agent-card-approval` domain), the desk-side checkout helper boundary (decision 12, card numbers never reach the agent), full pipeline test agent -> tunnel -> desk -> issuer -> mock -> webhook. Wire the M7 suspend / pause state into `kf wallet card webhook` (C5 at the latest).
  - **Sandbox still BLOCKED** (financial account pending, OPEN-ITEMS 27). When open: the C3 sandbox steps are in CARD-RAIL-PLAN "C3 results".

- **▶ START HERE (2026-12-31): card rail C2 is BUILT on local branch `card-rail/c2` (off `card-rail/c1`); next = C3 (real-time authorization webhook) on a branch off it.** First: `cd ~/keyflower && git fetch && git checkout card-rail/c2`, `source ~/.nvm/nvm.sh && nvm use 24`, `npm run test:card-issuer` (129) + `npm run test:card` (169). Nothing merged or pushed (`main` still has `204eb1a` local-only). Full write-up: CARD-RAIL-PLAN "C2 results".
  - **Built:** zero-dep Stripe client (`agent/card-stripe.mjs`, pinned `2026-12-16.endive`, live-key guard per attempt, idempotent retries, secret redaction), issuer (`agent/card-issuer.mjs`, gate order before any Stripe call, one cardholder per agent, decision-13 raise-and-reset + `sweep()`), CLI `kf wallet card policy|issue|status|sweep` (`agent/card-cli.mjs`), local mock Stripe (`test/card-stripe-mock.mjs`, applies Stripe's card + cardholder controls in `authorize()`).
  - **Sandbox:** cardholder creation works for real; card creation still blocked by the `pending` financial account (OPEN-ITEMS 27, Stripe support). Rerun: `KEYFLOWER_STRIPE_TEST_KEY=<sk_test from ~/.config/keyflower/stripe-sandbox.env> KEYFLOWER_STRIPE_FA=fa_test_65W1wiIHvFOL0TAAD4816W1wW4PaSQ4PCF9dTJ9sFzMGu8 npm run test:card-issuer` (section 10). Each run leaves one test cardholder.
  - **Ask Justin:** pin Stripe's 292-category list in `card.mjs` so a policy with a made-up category (C1 fixtures used `cloud_services`) is refused locally?
  - **C3 next (mock first):** `agent/card-auth.mjs` webhook: HMAC check over `t.payload` (needs an HMAC primitive in `src/suite.mjs`, since §0 keeps `node:crypto` out of `agent/`), intent lookup by `kf_intent_id` from the issuer state, exact-or-decline, 1.5 s internal deadline, the timeout/error monitor. The mock needs an `issuing_authorization.request` sender.

- **▶ START HERE (2026-12-30, later): card rail C1 is BUILT on local branch `card-rail/c1`; NEXT SESSION = build C2 on that branch (or a `card-rail/c2` branch off it).** First: `cd ~/keyflower && git fetch && git checkout card-rail/c1`, `source ~/.nvm/nvm.sh && nvm use 24`, `npm run test:card` (169). Not merged, not pushed (`main` also still has `204eb1a` local-only). Full write-up: CARD-RAIL-PLAN "C1 results".
  - **Built:** `agent/card.mjs` (card intent + approval docs under the new `keyflower/v2/agent-card-spend` / `agent-card-approval` domains, card policy, `evaluateCardSpend` with M1 verdicts, `toStripeSpendingControls`, `cardMetadata`), `test/card.mjs` = `npm run test:card` (169 checks, pinned vectors cross-checked in Python, domain separation both ways against spend / spend approval / ERC-3643 intent and approval, 600-policy "never looser" property). `intent-core` gained an `attest` option so card ids are SHA-384, not keccak (FIPS-friendly). Domains registered as unreleased in CRYPTO-INVENTORY + ID-DESIGN; the wiki domain count skips unreleased rows, so no site change.
  - **C2 decision made (Justin 2026-12-30, CARD-RAIL-PLAN decision 13):** an approved over-window card first raises the cardholder limit by exactly the approved amount; the issuer resets it to the window cap when the next window starts. Listed in the C2 bullets of the plan.
  - **Gates on the branch:** root 222, CNSA-only 211, `test:card` 169, wiki 200/201. The one wiki failure is pre-existing on `main` (S6 marked done while `site/flowers/lib/bouquet-pack.sig.json` waits on Justin's release-key signature). Wiki pages identity / cryptography / library-api regenerated for the new rows and the `./agent/card` export (site change ships only when the branch merges).
  - **C2 next (no sandbox needed):** `agent/card-stripe.mjs` zero-dep REST client + live-key guard, `agent/card-issuer.mjs` gate order, mock Stripe server tests, `kf wallet card issue|status`.

- **▶ START HERE (2026-12-30): build card rail C1** (Justin: "continue building in the next session"). Plan = `CARD-RAIL-PLAN.md`; C0 decisions 9 to 12 are locked (category miss always refused, one cardholder per agent, issuer + webhook on the desk host, desk-side checkout helper so the model never sees card numbers).
  - **C1 = no network, zero-dep:** `agent/card.mjs` (intent kind `keyflower/agent-card-spend/v1`, `evaluateCardSpend()` with M1 verdicts, `toStripeSpendingControls()`), the two new ML-DSA-87 domains `keyflower/v2/agent-card-spend` + `keyflower/v2/agent-card-approval` in `CRYPTO-INVENTORY.md`, pinned vectors, domain-separation tests both ways, `npm run test:card`. Then C2 (REST client + issuer) against a local mock Stripe. Neither needs the sandbox.
  - **Stripe sandbox is BLOCKED, C0 not done:** sandbox "KEYflower card rail" `acct_1UsYYiRA5jTq9CFt` (under Justin's "New business" account; dashboard link `https://dashboard.stripe.com/acct_1UsYYiRA5jTq9CFt/test/issuing/overview`). Issuing on, timeout = decline, `stripe listen --all-snapshot` -> stub verified. Its v2 financial account stays `pending`: the sandbox dashboard shows no setup option and even the full sandbox key gets 403 reading `/v2/core/accounts/<self>`, so only Stripe can open it. Justin to file a support ticket from inside the sandbox + the "Issuing for agents" preview request (OPEN-ITEMS 27). When it's Open: rerun the trigger in CARD-RAIL-PLAN C0 progress and finish C0. **Recheck 2026-12-31:** the financial account waits on business onboarding (`card_issuing` unrequested), and the sandbox (created blank) has no form of its own: its "Add business information" link goes to the live account. Next = Stripe support ticket; finishing the live profile is Justin's call (details in CARD-RAIL-PLAN C0 'Recheck').
  - **Env:** Stripe CLI 1.57.0 in `~/.local/bin`, logged in to the sandbox (session expires; re-auth with `stripe login`, pick the sandbox). The CLI also prints a `<claude-code-hint ...>` line before JSON: strip to the first `{` before parsing. Use `curl -g` for v2 URLs with `include[0]` (else curl globbing silently drops the request). Sandbox secret key: `~/.config/keyflower/stripe-sandbox.env` (0600, outside the repo; it was pasted in chat, Justin may roll it). Never run card-rail work on a live account; a `pk_live_` key from a third account (made by an abandoned registration) was pasted once: not stored, not needed.
  - **Open with Justin:** send the drafted Stripe feedback (in the 2026-12-30 session; describes the v2 financial-account gap)? Add the card rail to the site later?

- **▶ START HERE (2026-12-26): S6 (PR #8) and S7 hardening (PR #9) and reader speed are on `main`, merged with Justin's yes, and deployed. S7 is not finished: see NEXT.** Built in a separate session from the S4 backup, then rebased onto `main` @ `de95cdb`. S6 = `kf bouquet hide/reveal/capacity/key/serve/log/pack`, picture keys from `kf pair`, seed packets, the portal page `setup/hidden-bouquet.html`, agent tools with a sealed owner log, signed rule packs (D8). Plus the S7 look-alike suite and a security review: `STEGO-REVIEW.md`.
  - **Reader:** `site/lib/stego/picture.mjs` is the one place pictures are read: exact reader first, S5 robust reader when that finds nothing. Command = PNG only; page = PNG, JPEG, WebP.
  - **S5 = GO (Justin, 2026-12-25), two misses accepted.** Key model settled: see "S6 decisions" in STEGO-PLAN.
  - **New gates:** `test:stego-cli`, `test:seedpacket`, `test:portal-bouquet`, `test:bouquet-mcp`, `test:pack-signature`, `test:stego-lookalike`.
  - **S7 so far (merged):** `test:stego-fuzz`; reading stops at the second unread bouquet; the drawing limit counts per bouquet; the robust reader takes over an edited original; composition strings have one spelling. A distance-based early give-up was measured and dropped (it would refuse genuine pictures). CI ran out of memory once because the test mock kept every scene: fixed on `s6-merge`.
  - **Rule pack v1 is finished** (branch `stego-final`): `PACK_ID` has no "-draft", vectors refreshed and cross-checked in Python, all gates green in a copy signed with a throwaway key. `kf bouquet` refuses unsigned finished rules, so the branch must not reach `main` before `site/flowers/lib/bouquet-pack.sig.json` is on it. CI on the branch is red until then.
  - **Slow reads (F32):** the robust search scouts every height and stem count cheaply before it goes deep. Slowest read on 44 pictures: 92,432 drawings before, 14,613 after.
  - **NEXT, in order:** (1) Justin signs: `node cli.mjs bouquet pack sign --key RELEASE_PRIVATE.key` on `release-0.4.0`, commit the `.sig.json`, push; CI goes green. PR #12 (`release-0.4.0`) replaced PR #11, so sign there. (2) He reads "Limits that stay" in `STEGO-REVIEW.md`. (3) Long soak: DONE 2026-12-27, GO (STEGO-PLAN "The long soak"). (4) Time a read on a real phone. (5) npm release 0.4.0: ready on branch `release-0.4.0` (on top of `stego-final`), steps in `RELEASING.md`. It merges after npm has 0.4.0, since the site then says so. `test:stego-browser` runs offline with `KF_PIXI` set to the npm copy of PixiJS.
  - **Reader speed (merged and deployed 2026-12-26 with Justin's yes):** 5 to 7 times faster on two cores, same bytes. Remembered stems, faster rasteriser and scoring, up to 4 helpers (`reader-pool.mjs`, `stego-read-worker.mjs`), stops early when the message opens. Gate: `test:stego-pool`. See "Reader speed" in STEGO-PLAN. The long soak should run on this version.

- **DEPLOYED 2026-12-25 (Justin: "push all 59 commits to main"): the deploy hold is LIFTED for S0 to S5.** `main` @ `819700c` pushed (S0 to S5 + soak tooling + W6 to W8 wiki/portal + wallet follow-ups); every gate green first (setup 41, wiki 202, site 195, root 207, CNSA-only 197, stego 113, wallet-desk 178, contracts all green; the L1 suite crashed once on a ganache nonce error and passed 49/49 on rerun, watch for the flake). GOTCHA: the head commit carried `[skip netlify]`, so Netlify skipped the build; this commit (no tag) triggers it. S6/S7 ship in a later deploy.

- **▶ START HERE NEXT SESSION (2026-12-25, late): S5 robust reader passes the soak gate; next = longer soak on current code and Justin's S5 go/no-go, then S6.** Local `stego/s5` @ the F31 commit + this docs commit (nothing pushed, deploy hold stands; backup branch not refreshed). Full write-up: STEGO-PLAN "S5 progress and findings" F25 to F31 and soak runs 1 to 3.
  - **Soak results (all 11 conditions):** run 2 (F28): 319/321 exact. Run 3 (F30, 88 stalls): 668/672 exact (99.4%), 59/59 hidden opened, 0 false reveals, ratio max 0.83, p50 1,478 renders, 167 min on 7 workers. Soaks 1 to 3 combined: 1,141 bouquets, 1,134 exact, **0 wrong**, 103/103 hidden opened, **0 false reveals**. Gate (>= 99% bouquets, every hidden stall opened, 0 false reveals) holds on every run; 99.9% of stalls needs a soak in the thousands.
  - **Fixed since run 3 started (F31, `4537b29`):** one-away scan after a failed start; both run-3 colorway misses now read. **Still missing:** run 3 stall 35 b4 (s50, 3 features off) and stall 41 b5 (s50j60, rose read as peony + 2 fine features). Repro: `node /home/nah/keyflower-stego-soak/tools/robust-diag.mjs /home/nah/keyflower-stego-soak/s5/robust-soak-run3.json 35 4 --read` (add `KF_TIE_DEBUG=1` for the tie calls); each takes ~15 min.
  - **Those two misses are PARKED (Justin 2026-12-25: not significant; never read wrong, parity covers them).** See "S5 residual misses" in the parked list below.
  - **NEXT, in order:** (1) soak run 4 on the F31 code, ideally longer (several hundred stalls overnight, <= 7 workers). (2) Justin decides the S5 go/no-go, then S6 (portal tool first) from the parked list below.
  - **Gates at `4537b29`:** `test:stego` 113 (last at F30; S4 path untouched since), `test:stego-robust` 27/27, wiki 202. Root 207 last run at `e6a5f37`.
  - **Ops notes:** soak with <= 7 workers (31 GB box also runs a ~9 GB llama-server; run 1 died of OOM at 10). Robust reads never yield (`yieldEvery: 0`), so they ignore SIGTERM: stop stray runs with kill -9 by PID.

- **▶ START HERE NEXT SESSION (2026-12-25): S5 robust soak run 1 = the go/no-go data; then reader speed.** The robust reader is BUILT on local `stego/s5` (`e6a5f37` + the soak commit after it; nothing pushed, deploy hold stands; backup branch not refreshed). Full write-up: STEGO-PLAN "S5 progress and findings" (F25, "Built (steps 3 to 5)", F26, "Next").
  - **Built:** `readBouquetRobust` / `readStallRobust` in `robust.mjs` = the S4 search (now a shared `searchBouquet` in `reader.mjs`, S4 behaviour unchanged) on the cell-means score (clip weight fitted per candidate; "mask" = soft lit mask, brightness 3 to 10), proof = own-seed/fixed-seed distance ratio < `PROOF_RATIO` 0.92 (F25: truth <= 0.83, wrong >= 0.999). `createDecoder(..., { robust })`: no distance-0 shortcuts; on a failed proof exact ties first (jitter replay onto the shared cell grid, no render), then joint steps, then F20 closure, then near ties (0.2%, <= 48 renders). Stage labels `ties-early` / `ties-closure` / `ties-near` (robust only). Step 5 needed no code (`open` + `revealFromRead` take the robust read as is).
  - **Results so far (F26):** 40/40 bouquets exact on one 8-bouquet stall x 5 conditions, then 2 more stalls (12 bouquets) x 6 conditions (s50 j90 j75 s75j75 s50j60 shot) 72/72: 112/112 over all 11 conditions, 0 wrong. Cost ~independent of damage: p50 ~4,500 to 7,500 renders, worst ~30,000 (second start), ~1 to 3 min per bouquet under load. Logs `/home/nah/keyflower-stego-soak/s5/robust-read-t{2..6}-*.log`, ratio data `s5/ratio-run1.{json,log}`.
  - **Soak:** `npm run test:stego-robust-soak -- --stalls 40 --workers 10 --out /home/nah/keyflower-stego-soak/s5/robust-soak-run1.json` (log `.log` beside it) was started 2026-12-25; 2/3 social, 1/3 ordinary stalls, conditions cycled, each worker its own Chromium; reports exact share, wrong reads, hidden opened, false reveals (wrong key, ordinary, wrong payload), `provenAt` + `rendersByStage` for the speed work. Gate: >= 99% bouquets exact, every hidden stall opened, 0 false reveals.
  - **Soak run 1 (pre-F27 code) died of OOM at 20/40 stalls** (10 workers + 10 browsers + a gate on 31 GB; use <= 7 workers and nothing else running): 148 bouquets, 147 exact, 0 wrong, 1 unread (rebuilt by parity), 14/14 hidden opened, 0 false reveals, accepted ratio max 0.82. Report `s5/robust-soak-run1.{json,log}`.
  - **Speed/accuracy passes F27 + F28 (STEGO-PLAN):** F20 closure + cross pairs only in a robust deep pass after all starts fail; normal-pass exact ties only on hideable features; near ties patched onto the shared grid (one render per near value, then jitter-replay filter like exact ties), tiers exact / +1 near / +2 near, each near pick x exact subsets fewest-first, 1,024 checks per tier, 20,000 per decoder; fixed `searchBouquet` dropping `maxTieCombos` (robust cap was 2^20). The soak-1 miss now reads (5,460 renders, 88 s); screenshot stalls median ~1,200 renders, ~20 s a bouquet. `KF_TIE_DEBUG=1` prints each robust tie call. Tools: `tools/robust-diag.mjs <report> <k> <b> [--read]` (truth vs guess per differing key, then a re-read).
  - **Gates after F28:** `test:stego` 113, `test:stego-robust` 27/27 (1,369 s; section 4 shotj75: 5/6 read, 0 wrong, bouquet 2 unread at ratio 1.00 after 116k drawings, parity rebuilt it, revealed; wrong key nothing). That unread bouquet is reproducible (fixed keys) = a good next diagnosis target. Root 207 + wiki 202 last run at `e6a5f37`.
  - **Soak run 2 (F28 code) = GO on that run:** 44 stalls, 319/321 bouquets exact (99.4%), 0 wrong, 30/30 hidden opened (2 rebuilt), 0 false reveals, ratio max 0.84, p50 1,411 renders, 92 min on 7 workers. **F29** (a change of <= 3 cells within 2% is a near tie) + **F30** (128 free tie checks per call, the per-decoder budget had starved the first check) make every miss seen so far read (soak 1's, soak 2's two, the gate's). Gates after F30: `test:stego` 113, `test:stego-robust` 27/27 (end-to-end 6/6 in 65 s). Soak run 3 (F30 code, 88 stalls) started 2026-12-25: `s5/robust-soak-run3.{json,log}`.
  - **NEXT, in order:** (1) read the soak run 3 report; misses -> save + diagnose (the `misses` entries carry want/got/tries). (2) Speed: `rendersByStage` says where renders go (suspect: zeroMoves inside `ties-closure`, ~200 renders per plateau point x up to 24 points, run on every failed settle); options = closure only in the last fallback, fewer points, or caching cells by guess. (3) a bigger soak once faster (99.9% of stalls needs thousands). (4) then S6 (portal tool first) per the parked list below.
  - **Tools:** `/home/nah/keyflower-stego-soak/tools/ratio.mjs` (F25 measurement), `robust-read.mjs [--tag0 hex] [--stalls N] [--conds a,b] [--bouquets 0,1]` (per-bouquet robust reads with verdict, ratio, stage), `masky.mjs` (lit/empty cell brightness per condition).
  - **Gates at `e6a5f37`:** root 207, `test:stego` 113, wiki 202; `test:stego-robust` now has section 4 (end-to-end, ~5 min, `--read-conds none` skips) and has NOT been run in full since the change.

- **▶ START HERE NEXT SESSION (2026-12-24, late): S5 step 3, the descent on the cell-means score.** S5 steps 1 and 2 DONE on local `stego/s5` @ `d5ec103` (+ this docs commit; nothing pushed, deploy hold stands; backup branch not refreshed). Full write-up: STEGO-PLAN "S5 progress and findings" (registration bullet, F23, F24, "Next (step 3)").
  - **Built:** `site/flowers/lib/robust.mjs` = `registerStall`/`registerSentStall` (stall count + scale + offset in a damaged picture; 128/128 real-channel pictures, worst 0.065 px; refuses non-stalls; limit: light or no page around a screenshot, stall whole and on the centre) + the cell-means score: `tileMeans` (observed per-cell means, exact area weights), `predictMeans` (cells x expected ink, resize leak `leakOf`), `clipMeans` + `fitClip` + `modelMeans` (JPEG colour-clipping model, weight fitted per picture: 0 no JPEG, 0.47 to 0.81 JPEG), `prepareTarget`/`targetDistance` (Y per cell + 3x3-blurred Cb/Cr). Also `resizeOnto`/`areaWeights` for browser-free tests.
  - **Findings:** F23 = cell means separate better than drawn pixels (stem width 99 to 100% vs 86 to 94%); the only real miss was mimosa yellow under full-size JPEG (clipping), fixed by `clipMeans`. F24 = own-seed proof on cell means: truth beats every wrong value of every feature in all 11 conditions, minimum margin >= +29%.
  - **Tests:** `test:stego` 113 (new section 16: registration on area-resized/screenshot-like pictures + score exactness/clip checks; also fixed a pre-existing ~26%-per-run flake in the detmath check, 0/0 when p = 0). New `npm run test:stego-robust` (real Chromium, SKIPs without it; ~90 s): registration matrix (16 conditions incl. 5 extra screenshots), refusals, score gate (search 8,767/8,767 thinnest 0.13%; proof 11,946/11,946 thinnest 34%). `test:stego-separability --score cells [--own-seed] [--tag hex]` (fixed stalls via view tags; ~80 s for 6 stalls). Shared helper `test/stego-variants.mjs`. Channel accepts `cond.pad/bar/page`. Reports: `/home/nah/keyflower-stego-soak/s5/sep-cells-*-f23.{json,log}`.
  - **NEXT, in order:** (3) S4 descent (`createDecoder` in `reader.mjs`, takes `score(g, metric)` with metric "mask"/"full", `score.slotsByResidual(g)`, `score.head(g, s)` box distance) on a robust score object: build it in robust.mjs (`readBouquetRobust`), fit the clip weight on the structure guess, decide what "mask" means on means (lit-cell shape: thresholded luminance of the means?). (4) own-seed proof ratio + tie enumeration: measure the truth-vs-wrong ratio distribution first. (5) envelope check value/MAC final, failed bouquets -> erasures (`revealFromRead`). Then the robust soak for the go/no-go (social >= 99% bouquets exact, >= 99.9% stalls with parity, zero false reveals). Reader speed matters: cells ~9 ms per candidate.
  - **Gates at this commit:** root 207, `test:stego` 113, `test:stego-robust` 24, wiki 202 (`test:stego-browser` 22 / `test:stego-engines` 9 last run at S4, untouched code).

- **▶ START HERE NEXT SESSION (2026-12-24, end): build the S5 robust reader.** Justin's priority is S5; every other stego feature (S6 portal tool, key model, Justin's key-flower idea, CLI/MCP, S7, in-browser handshake, Safari, speed) is parked in the "Ancillary features" list in the entry below until S5's go/no-go.
  - **Git (LOCAL ONLY, nothing to push; deploy hold stands):** local `main` @ `f4b2e8d` (S4 done + docs). Branch `stego/s5` @ this commit (after `74496e1`) = main + S5 step 1 (`28ff0b7` harness, `2fb58fa` F21, `74496e1` F22 + reader design); not merged (S5 WIP). `stego/s4` = `f4b2e8d`. GitHub backup branch `backup/2026-12-24-local-state` @ `2af851a` = local state at `5dbe983` (S4 done), so it lacks the S5 commits; refresh only when Justin asks (fast-forward merge commit via `git commit-tree <tree> -p <old backup> -p <head>`, `[skip netlify]`, token in `.session-tokens.env`, push with the http.extraheader method, never print the token).
  - **Env:** `source ~/.nvm/nvm.sh && nvm use 24`. Browser = playwright-core borrowed from `~/interactive-book-club/node_modules`, Chromium from `~/.cache/ms-playwright/chromium-*`.
  - **S5 built so far:** `test/stego-channel.mjs` (`openChannel()` -> `degrade(png, CONDITIONS.x)`; 11 conditions png/s75/s50/j90/j75/j60/s75j75/s50j75/s50j60/shot/shotj75 via real Chromium; returns RGBA + scaleX/scaleY/offsetX/offsetY; lossless control byte-identical) and `npm run test:stego-separability [--stalls N] [--own-seed] [--out f]` (~4 min per stall, single thread). Reports in `/home/nah/keyflower-stego-soak/s5/separability-{run1,own-seed}.{json,log}`.
  - **Findings (STEGO-PLAN "S5 progress and findings"):** F21 = damage barely matters; with the reader's fixed seed the truth beats every wrong species/colorway/height/head size/tilt/leaf side/stem curve value in all 11 conditions; misses are hidden features, flat across conditions (leaf count ~90%, blossom 98-99%, leaf length 97-99% thin, stem width 86-94% negative worst 5%). F22 = drawn with each candidate's own scene seed, the truth beats every wrong value of every feature in every condition, worst 5% margin +52% (jitter survives JPEG + 42% screenshots), but it is a check, not a search guide.
  - **NEXT, in order (STEGO-PLAN "S5 reader design"):** (1) stall registration in a damaged picture: scale + offset from the black frame and `stallGrid` layout, screenshots add margin + status bar (the channel returns the true scale/offset to test against). (2) cell-means score: per character cell, the average colour from the damaged picture with exact area weights, vs `renderer.cells()` x each glyph's ink coverage (glyphs in `raster.mjs`). (3) S4 descent (`createDecoder` in `site/flowers/lib/reader.mjs`) on that score, fixed seed `kf-read`. (4) proof = own-seed vs fixed-seed distance ratio, plus tie enumeration against it; measure the ratio's distribution first (truth vs wrong) before trusting a threshold. (5) envelope check value/MAC final (D12); failed bouquets -> erasures for parity (`revealFromRead`). Then a robust soak over the matrix for the gate: social mode >= 99% bouquets exact and >= 99.9% stalls with parity, zero false reveals; no-go = ship file mode only. Also decide tiers: stem curve up to medium; stem width + leaf length stay fragile; optional encoder write-verify (refuse message bits on a feature its own picture hides).
  - **Tools kept outside the scratchpad:** `/home/nah/keyflower-stego-soak/tools/` = `repro.mjs <compfile> <bouquet> [maxStarts]` (re-read one bouquet with the S4 reader), `pairdiag.mjs <compfile> <b> 'b4.leaf-count@0=0,...' ...` (cell distance of edited compositions; no args lists the bouquet's keys), `ch-smoke.mjs` (channel smoke test), and every saved S4 miss (`miss-*.txt` + `.b` bouquet index; `miss1.txt` is bouquet 0). S4 soak reports: `/home/nah/keyflower-stego-soak/report-d14-run{1,2,3,4}.json`.
  - **Gates at `74496e1`:** root 207, `test:stego` 102, `test:stego-browser` 22 (last run at S4), `test:stego-engines` 9, wiki 202.

- **(earlier 2026-12-24, after S4) S5 = the robust reader is the PRIORITY (Justin).** The ancillary-features list below stays current. S4 done, local `main` @ `5dbe983`, backup branch `backup/2026-12-24-local-state` refreshed to `2af851a` (fast-forward merge commit, `[skip netlify]`; `main` NOT pushed, deploy hold stands). S5 work on local branch `stego/s5`: step 1 DONE `28ff0b7` = `test/stego-channel.mjs` (real Chromium resize/JPEG/screenshot matrix, 11 conditions) + `npm run test:stego-separability` (per feature: does the truth still beat every wrong value after damage). One-stall result: damage barely matters (JPEG q60, 50%, screenshot all fine); the only misses are features the picture never shows (hidden leaf count 87 to 91%, stem width 85 to 96%, blossom count 93%), flat across conditions. 8-stall run writing `/home/nah/keyflower-stego-soak/s5/separability-run1.{json,log}`. 8-stall runs done (F21: damage barely matters, hidden features do; F22: own-seed jitter separates every feature in every condition, worst 5% +52%). Next: the S5 reader per STEGO-PLAN "S5 reader design" (register the stall, cell-means score, S4 descent, own-seed ratio proof + tie enumeration, envelope MAC final). S5 per STEGO-PLAN "### S5": glyph-lattice grid registration, per-feature confidence, erasures to the parity bouquet; matrix JPEG q90/75/60, downscale 75%/50%, screenshot with margins + status bar, PNG to JPEG to PNG; go = social mode at least 99% of bouquets exact and 99.9% of stalls with parity, zero false reveals; no-go = ship file mode only.
- **Ancillary features, parked until S5's go/no-go (Justin 2026-12-24: keep them all here):**
  - S5 residual misses (parked 2026-12-25, Justin: not significant): soak 3 stall 35 b4 (s50, 3 features off) and stall 41 b5 (s50j60, rose read as peony + 2 fine features) stay unread with the F31 code after 54,000 to 74,000 renders (never wrong; parity rebuilds them). Ideas: a two-away scan, species alternates in the one-away scan. Repro: `node /home/nah/keyflower-stego-soak/tools/robust-diag.mjs /home/nah/keyflower-stego-soak/s5/robust-soak-run3.json 35 4 --read` (`KF_TIE_DEBUG=1` for tie calls), ~15 min each.
  - S6 portal tool `setup/hidden-bouquet.html`: generate a picture from a message and translate a picture back, in the page (Justin's must-have for human users; first S6 item).
  - Key model for the portal tool (open): existing KEYflower pair key only, or a shared passphrase (slow KDF + warning), or browser-to-browser pairing (WebRTC datachannel from `site/lib/webrtc-transport.mjs`, hybrid X25519 + vendored ML-KEM-1024, spoken check code of ~3 flower names, key kept in the browser; +2 to 3 sessions).
  - Justin's idea "a simple flower sent as the key ahead of the 9-tile message": as asked it puts the key on the same channel as the message, so anyone who sees both reads it. Workable variants: (a) a "seed packet" key flower shared out of band (in person, printed, another app); (b) a key-hint flower naming which already-shared key or epoch to use (no secret in it); (c) a public-key flower for key agreement: X25519 (32 bytes) fits one stall, ML-KEM-1024 (1,568 bytes) is dozens of stalls, so it would be classical-only unless paired with (a) or the browser tunnel. Decide with the key model.
  - S6 rest: `kf bouquet hide/reveal/capacity` CLI, MCP `bouquet_hide`/`bouquet_reveal` with owner-visible logging (D9), signed pack format (D8), agent skill bundle.
  - S7: steganalysis + hardening, fuzzing, threat-model review, wiki page goes live.
  - Card rail (added 2026-12-30, not stego): `CARD-RAIL-PLAN.md` = Agent Wallet adapter on Stripe Issuing, sandbox only, milestones C0 to C7 (single-use virtual cards per signed intent, 2 s real-time auth webhook that fails closed, reconciliation + draft disputes, one audit log across both rails). Proposal only. Justin 2026-12-30: category miss always refused, one cardholder per agent, issuer + webhook on the desk host; card handoff (desk-side checkout helper, model never sees the number) approved; C0 also needs a Stripe sandbox with Issuing (preview access for "Issuing for agents" requested in parallel).
  - In-browser key handshake generally (fixes the "recording both pollen grains yields the root" weakness); WebKit/Safari engine check for D14 (no build here); reader speed (p90 ~4,400 renders, ~44 s/bouquet on one core).

- **▶ START HERE (2026-12-24, end): S4 DONE, local `main` fast-forwarded to `885b832` (= `stego/s4`). NOTHING PUSHED; deploy hold stands.** Soak run 4 (F20) 1003/1003 exact, 133/133 stalls, 89/89 hidden opened, 0 false reads, 0 crashes; gates root 207, `test:stego` 102, wiki 202. NEXT = S6 portal tool first (generate a picture from a message and translate a picture back, in the page). Blocked on Justin's answers: (a) key model = browser-to-browser pairing (hybrid X25519 + ML-KEM-1024, spoken check code, +2 to 3 sessions) instead of a passphrase? (b) refresh the GitHub backup branch (new empty `[skip netlify]` commit, `main` untouched)? (c) file-mode minimum slice or full S5 to S7?
- **▶ START HERE (2026-12-24, earlier): soak 4 running on `stego/s4` @ `9ed5bb9` (F20).** Soak run 2 (F18) 1009/1010; F19 commit `2d0bfa3`. Soak run 3 (F19, 96 min) 1003/1005, 90/90 hidden, 0 false reads, 0 crashes; both misses were leaf features across two stems, fixed in `9ed5bb9` (tie closure over the distance-0 plateau + cross-stem pair moves); both now read in ~30 s, all 5 earlier misses still read, `test:stego` 102/102. Reports archived as `report-d14-run{1,2,3}.json` beside `report.json`. If soak 4 is all exact: fill `SOAK_RESULT_PLACEHOLDER`, mark S4 Done (milestone table, status line, `doneCode.S4` in `test/wiki-build.mjs`), rebuild the wiki, fast-forward local `main`. If not: save misses with the pairdiag/repro approach (`PACK.parseCompositionString` on the report's `composition`). Then the open questions for Justin (browser pairing key model vs passphrase; backup refresh; slice vs full).
- **▶ START HERE (2026-12-24, later): S4 gates GREEN on `stego/s4`; soak to 10^3 bouquets running.** Commits `be7ec77` (section 15 hang was a test bug: 16-bit `rb(1 << 20)` never returns; `STILL_GOLDEN` pinned; browser test on `stallPng`, 22/22; `test:stego-engines` script, 9/9; soak rewritten for Node worker threads with a 3-crash cap; reader retries every untried height shape when all starts fail, F17) and `56ddc0e` (renderer ~2x faster full / ~18% cells, same bytes; STEGO-PLAN D14 row, F15 resolved, F16, F17). `test:stego` 102/102. Soak: `node test/stego-read-soak.mjs --bouquets 1000 --workers 8 --out /home/nah/keyflower-stego-soak/report.json` (log `soak.log` beside it; the old PixiJS report kept as `report-pre-d14-pixi.json`). NEXT: fill `SOAK_RESULT_PLACEHOLDER` in STEGO-PLAN from the report, mark S4 Done in the milestone table + status line, rebuild the wiki, fast-forward local `main` to `stego/s4`, refresh the backup branch (new empty `[skip netlify]` commit on a backup branch). Then S6 portal tool FIRST (Justin 2026-12-24: people must be able to generate pictures and translate them back in the page); open question for Justin = key model (KEYflower pair key only, or also a shared passphrase). Then Justin picks: file-mode minimum slice or full S5 to S7.
- **Off-machine backup (2026-12-24):** branch `backup/2026-12-24-local-state` pushed to GitHub = `stego/s4` (`999ec55`, contains local `main` and every local branch) plus one empty `[skip netlify]` commit `826552e`. `main` NOT pushed; deploy hold unchanged. Refresh it the same way (new empty `[skip netlify]` commit on a backup branch) after big local progress.
- **▶ START HERE (2026-12-24): D14 in-app renderer BUILT on `stego/s4` (WIP commit, unpolished).** Justin approved D14: stall pictures and the reader use our own deterministic renderer, no GPU, no system fonts, no Math transcendentals. Built: `site/flowers/lib/detmath.mjs`, `raster.mjs` (scene shim + scanline rasteriser + our 13 glyphs + exact `glyphCellAt`), `png.mjs` (own PNG encode/decode; Brave farbles canvas reads AND canvas.toBlob PNGs, so canvas is display-only), engine `createStillRenderer` = deterministic (old WebGL path kept as `createPixiStillRenderer` for section 13 mock tests), `stall.mjs` `renderStallImage`/`stallPng`, `stall.html` no PixiJS, reader exact cells + `stemJoint` + head-box slow path + jitter-replay tie resolution. Results: Node read sample 157/160 exact before the last fix, the 3 misses (hidden leaf counts) now read; `node test/stego-engines.mjs` 9/9 (Chromium, Brave, Firefox byte-identical to Node, read back exactly). TODO next: (1) set `STILL_GOLDEN` in test/stego.mjs (currently "PENDING", section 15 fails until set) and run `test:stego` in full; (2) add `test:stego-engines` script to package.json; (3) update `test/stego-browser.mjs` (still uses `toPngBlob`, removed; use `stallPng`/`encodePng`, drop the PIXI skip); (4) rewrite `test/stego-read-soak.mjs` to run in Node (fast, parallel processes; also fix its infinite CRASH loop when the browser dies) and soak to 10^3; (5) speed (p90 ~2,500 drawings, ~10 ms each in Node); (6) docs: STEGO-PLAN D14 + F15 resolved + F16 Brave farbling, wiki rebuild, README, memory; then mark S4 done and merge to local `main`. WebKit/Safari not tested (no build here).

- **▶ START HERE NEXT SESSION (2026-12-23, late): finish Hidden bouquets S4 (exact reader accuracy).** Branch `stego/s4` (LOCAL, off local `main` @ `2f35843`; NOT merged to local `main`, nothing pushed; deploy hold stands): `84c4832` reader + engine + tests, `fd1597f` soak snapshot + STEGO-PLAN S4 draft (F11 to F14; one `SOAK_RESULT_PLACEHOLDER` left to fill). Full write-up: STEGO-PLAN "S4 progress and findings".
  - **Built:** `site/flowers/lib/reader.mjs` (`findStall`, `tileCells`, `readBouquet`, `readStall`, `revealFromRead`); engine `cells()` fast path + per-stem `stream` (F11, every stall picture changed vs S3) + PIXI leak fixes (F13); `stemDefs`/`stemStream` in composition.mjs; **Read a picture** on `flowers/stall.html`; `test:stego` 95 (section 14), `test:stego-browser` section 6 (22 checks), `npm run test:stego-read-soak`; l5 shim moved onto `test/fixtures/pixi-mock.mjs` (the S3 tidy-up). Gates: root 207, `test:stego` 95, `test:l5` 83, wiki 202 (rebuilt).
  - **Where it stands (honest):** the reader never guesses (every bouquet it returns was redrawn and matched pixel for pixel; shrunk pictures refused, a painted patch reported unread). But recall is not there yet: about 85 to 95% of bouquets read exactly in single-bouquet runs, and the gate's 9-bouquet file-mode stall had 3 unread (did not open), so `test:stego-browser` is 20 pass / 2 FAIL. Speed: 7 to 50 s per bouquet on SwiftShader (F14).
  - **Soak running detached:** `test/stego-read-soak.mjs --bouquets 1000 --workers 3`, report at `/home/nah/keyflower-stego-soak/report.json` (rewritten after every stall; `log.txt` beside it; misses include the reader's guesses). Several hours. Read it first: it says which cases fail.
  - **⚠ BLOCKER, DECISION FOR JUSTIN (F15):** the same stall renders differently on SwiftShader vs hardware GL (14 cells lit/empty differ, 637 colours differ in one bouquet), and Brave refuses its own stall picture. Pixel-exact reading therefore only works same renderer to same renderer. Options in STEGO-PLAN F15; recommendation (c) = a deterministic plain-JS reference rasteriser for stall pictures and the reader, live garden stays on PixiJS. This decides whether steps (1) to (2) below are worth doing on the WebGL path at all: settle it FIRST.
  - **Next, in order (after F15 is settled):** (1) **exact cell extraction**: 17% of lit cells (`%` and `@`, whose glyphs have no fully covered pixel) and spill read slightly off, so the true composition scores 7k to 30k instead of 0. Every cell sits at the same sub-pixel offset, so build a per-glyph coverage lookup table in the page (draw each of the 12 ramp characters at every grey level) and invert it on the spill-free pixels: cells become exact, `d = 0` at the truth. (2) With exact cells, check each stem alone: render without stem s to get its footprint, and a stem is right iff the target matches there; search only the wrong stems, fully (species + all features). (3) Re-run the soak to the done-when (10^3 bouquets exact, both modes, ordinary too), then fill the STEGO-PLAN placeholder, mark S4 Done (also `doneCode.S4` in `test/wiki-build.mjs`), update the wiki page status line, merge `stego/s4` into local `main`. (4) Speed only after that (cache unchanged stems' built graphics: a redraw costs about two thirds of a first draw).

- **▶ (earlier 2026-12-23, end) START HERE: Hidden bouquets S4 = the exact reader (BUILT, see above).** S3 is DONE on branch `stego/s3` (`f5cdc20` D13 + composition mode + still renderer, `03564a2` stalls + flower market + PNG + D1 switch, then docs; local `main` fast-forwarded; nothing pushed, the deploy hold below still stands). Full write-up: STEGO-PLAN "S3 progress and findings".
  - **Built:** `drawStallShape` / `STALL_RULE` (D13) in the pack; `sampleOrdinary` in the core; `hide()` in the envelope (draws the shape blind, refuses with `STEGO_TOO_LONG`; `seal()` still takes an explicit shape); `site/flowers/lib/composition.mjs` (values to engine defs, scene seed, stall grid, `drawnMismatches`); engine `createScene` shared by live + `createStillRenderer`; `stall.mjs` + `site/flowers/stall.html` (flower market view, `#view=` / `#c=` / fresh, Download PNG); `site/lib/stego/ordinary.mjs` (view-tag stalls via HKDF `stall/v1/view`, Node `ordinaryStall` == browser); `species-list.mjs`, `registry.mjs`; spray species read `api.blossoms`.
  - **D1 DONE (visible change, call out in release notes):** `phenotypeFromTag` = one grammar bouquet (3, 5 or 7 stems, was 3 to 5 free species) + its composition string; `bundle.html` lays out with `bouquetDefs`, so `kf view`, the bouquet page and both garden views all changed. `?mix=` keeps the old layout.
  - **Gates:** root 207, CNSA-only 197, `test:stego` 87, NEW `npm run test:stego-browser` 16 (headless Chromium + real PixiJS from the CDN; skips cleanly offline; NOT in CI, which has no browser), `test:l5` 83 (README synced), site 195, setup 41, wiki 202.
  - **Findings for Justin:** F8 heads overlap by about half, so the S4 reader must handle occlusion (a wider layout = new pack version); F9 a 9-bouquet stall is 2532 x 4092 px / ~2.4 MB, so S5 should treat a 50% downscale as normal in `social` mode; F10 wilting pushed edge heads out of the frame (old layout too, up to 28 px), now capped in the engine.
  - **S4 to build:** read an untouched stall PNG back to its composition: grid finder from `stallGrid` (the margin and gaps are fixed), then per bouquet analysis by synthesis (render candidate compositions with `createStillRenderer` and compare characters + colours cell by cell; template and species first, then per-stem features, matching the walk's levels), then `open`. Done when 10^3 random compositions (all sizes, both modes) read back exactly from untouched PNGs and hide then reveal works end to end in the browser. Keep `drawnMismatches` as the oracle. Tidy-up: dedupe the PIXI shim in `test/l5-render.mjs` onto `test/fixtures/pixi-mock.mjs`.

- **▶ (earlier 2026-12-23, later) START HERE: Hidden bouquets S3 = the renderer (DONE, see above).** S2 (the envelope) is DONE on branch `stego/s2` (local `main` fast-forwarded to it; nothing pushed, the deploy hold below still stands). Full write-up: STEGO-PLAN "S2 progress and findings".
  - **Built:** `site/lib/stego/envelope.mjs` (generic over pack + crypto provider), `stego.mjs` (Node, via `src/suite.mjs`, which gains `hmac`), `site/lib/stego/webcrypto.mjs` (browser twin), unit helpers + `minCapacity` in `bouquet-pack.mjs`, `headerOnly` read in `core.mjs`. 7 stego KATs in `test/kat.mjs` (key/tag/PRP cross-checked in Python). HKDF + HMAC rows in CRYPTO-INVENTORY.
  - **Gates:** root `npm test` **207** (stego.mjs joins §0 agility; README + landing synced), CNSA-only **197**, `test:stego` **67** (now ~35 s: the 10^5-bouquet false-reveal sweep is most of it), `test:wiki` 202, plus test:site / test:setup / test:l5 (see the commit).
  - **Design changes vs the S0 plan (tell Justin):** F6, a plain XOR parity bouquet leaks (the XOR of the bouquets' templates is constant per key + shape), so every cell is masked with a keystream keyed by the check value, the check value is carried twice on disjoint bouquets (the second copy through a keyed 32-bit Feistel), and parity is per column (any single lost or misread bouquet is rebuilt). Cost: a 128-bit key needs six 7-stem bouquets in social mode, four in file mode (plan said 4 to 5). F7, SIV made repeated short messages look identical; the unused data bits are now fresh randomness under the check value (free).
  - **F5 DECIDED = D13 (Justin, 2026-12-23):** one size rule for ordinary AND hidden stalls: 6 to 9 bouquets (uniform), each 5 or 7 stems (uniform), drawn without looking at the message; a message that does not fit is REFUSED (never redrawn: redrawing biases long messages onto bigger pictures), the error points to `file` mode or a shorter secret. Numbers (bytes social / file): smallest 12 / 21, mean 23.3 / 36.8, 16-byte key fits 85% / 100% of draws. Short messages are already padded with fresh random bits under the check value (S2, F7), so nothing else is needed for padding. KEYflower must also ship ordinary stall pictures ("flower market" view) in the same range so a stall is not unusual in itself. Full reasoning + alternatives in STEGO-PLAN D13 and "S2 progress and findings".
  - **S3 to build:** D13 shape rule first (`drawStallShape` in `bouquet-pack.mjs`, `seal` draws a shape when none is given and refuses on misfit; test pins smallest capacity 12 / 21 B and one shared shape distribution), ordinary "flower market" stall view, then D1 switch (phenotypeFromTag + call sites onto `sampleStall`, test:l5 pins + 7-stem frame check), engine composition mode for every inventory feature, still frames, stall grid, PNG export, Playwright gate (see STEGO-PLAN S3).

- **▶ (earlier 2026-12-23, end) START HERE: Hidden bouquets S2 = the envelope (DONE, see above).** S1 is DONE on branch `stego/s1` @ `ea37b72` (local `main` fast-forwarded to it): slot grammar (13 power-of-two pools, 4 floristry templates per 3/5/7 stems, `kfb1;...` composition string) + levelled `encodeStall`/`decodeStall`/`sampleStall`/`stallCapacity` in `site/lib/stego/core.mjs`; `npm run test:stego` 49/49 in about 1 s. Justin approved F1 (check value spans the stall, smallest stall 2 bouquets). Measured capacity per bouquet (robust / social / file): 3 stems 14.9 / 28.5 / 37.3, 5 stems 19.7 / 41.1 / 56.0, 7 stems 25.1 / 54.3 / 75.1 bits.
  - **DEPLOY HOLD UNTIL STEGO IS COMPLETE (Justin, 2026-12-23): "wait for everything".** Do NOT push `main` or any branch, and do not suggest pushing, until Hidden bouquets is finished (S2 to S7, or the file-mode minimum slice if Justin calls it). Then ONE deploy carries everything. Justin knows the trade-offs: the live site keeps the W5 copy with the known errors listed below until then, and the local-only commits have NO remote backup.
  - **Local state at session close:** `main` tip = the "deploy hold until stego is complete" backlog commit (contains `wiki/w6`, `wiki/w7`, `wiki/w8`, `agent-wallet/followups`, `stego/s0-plan`, `stego/s1`; verified with `git merge-base --is-ancestor`). `origin/main` = `6ea12f7` (W5). Cut each new stego milestone branch from local `main` (`git checkout -b stego/s2 main`) and fast-forward `main` after each milestone's gates pass, so `main` stays the single deploy candidate.
  - **Known errors still LIVE (fixed in local `main`, so they disappear at the final deploy; nothing to do before then):** agent-wallet.html says "you, or any guardian you list" can pull the kill switches (no guardian role exists); agent-gateway.html says "any single guardian can reverse" a freeze (needs a guardian-approved proposal) and the value-tier delay "refuses any setting that would make these immediate" (tunable up to 30 days); agent-wallet.html "M0 to M5 done" and "Three independent gates" (four gates); files.html `--epoch` "after the next rotation" (after the next `kf grow`) and chat responder "prints a signed invite" (writes an invite file); stale counts (landing 186, llms.txt/README/SKILL "21 subpaths", npm 0.3.1 has 19). Source: W6 BUG PASS bullet below.
  - **Final deploy recipe (when the hold lifts):** `nvm use 24`; run every gate on local `main`: `setup:check`, `wiki:check`, `test:setup` (41), `test:wiki` (202+), `test:site` (195+), `npm test` (207), `test:cnsa-only` (197), `test:stego` (67+), `test:wallet-desk` (178), `cd contracts && npm test`; then push `main` + all branches with the Push recipe (session token file); then the live checks in "Combined deploy steps" step 4 (portal 200s, `/pollinate.html` + `/garden.html` 301 to `/setup/...`, old `garden.html#g=` links, plain copy on W7/W8 pages, `/llms.txt`), plus the stego pages/tool once they exist. The push of `main` was blocked 3 times by the auto-mode classifier this session; expect Justin to approve it at the prompt.
  - **S2 to build:** `stego.mjs` (Node via `src/suite.mjs`) + WebCrypto twin: HKDF labels `<domain>/stego/v1/enc|mac|wheel`, header wheel from key + epoch, body wheel from the check value (replace the test's xorshift stand-in in `test/stego.mjs` §6), SIV 32-bit tag over version + epoch + set index + payload, message length framing (the decoder returns every body bit; S2 decides fixed sizes vs a length field), stall split + one XOR parity bouquet, KATs in `test/kat.mjs`, CRYPTO-INVENTORY rows; HKDF must stay inside `src/suite.mjs` (root §0 agility check).
  - **Decide with Justin (F5):** stall size is an encoder choice, so ordinary pictures should also come as stalls of random size, or size leaks. Recommendation: draw stall size from one fixed distribution for both kinds and pad short messages to fill.
  - **F4 parked for S7:** bouquet-wide color scheme dropped (breaks power-of-two pools, delphinium is all blue).
  - **D1 switch moved to S3** (phenotypeFromTag + 9 call sites + test:l5 pins + 7-stem frame check), so the visible change ships with the renderer.

- **▶ (earlier 2026-12-23) START HERE: Hidden bouquets S1 step 2 = the slot grammar.** Justin accepted ALL decisions D1 to D12 as recommended (incl. D7 generic engine + rule packs, D8 signed packs, D9 owner-visible logging, D10 rule roulette, D11 `social`/`file` modes, D12 robust-only header). Branch `stego/s1` (LOCAL, off local `main` @ `6310592`): `0beeaed` plan update (effort 13 to 21 sessions) + `3f6810f` S1 feature inventory (`site/flowers/lib/bouquet-pack.mjs`) + flower-agnostic roulette core (`site/lib/stego/core.mjs`) + `npm run test:stego` 31/31 (CI step added; NOT in root `npm test` on purpose, so the landing 206 count is untouched). Gates green: root 206, CNSA-only 196, wiki 202, setup 41, site 195, l5 78.
  - **Push still pending:** the push of `main` + branches was blocked by the auto-mode classifier twice; Justin must approve it. Check `origin/main` (was `6ea12f7`) before anything else.
  - **Next (S1 step 2):** slot templates for 3/5/7 stems, disjoint power-of-two species pools per slot (mass role has 11 species: pools must be designed so no species disappears from bouquets), color schemes over palette hues, height shapes; rank/unrank; species-per-slot bits into `featureInstances`; then `phenotypeFromTag` onto the pack (D1, changes `test:l5` pins) and the chi-square ordinary-vs-random check.
  - **Open design item from F1 (STEGO-PLAN "S1 progress and findings"):** a 32-bit check value does not fit on one bouquet's robust features (6 to 12 bits from colorways). Recommendation: the header spans the stall, smallest stall = 2 bouquets. Confirm with Justin before S2.

- **▶ (earlier) START HERE (2026-12-23): Hidden bouquets S1.** Justin asked for a level of effort + milestones for image steganography, specifically **semantic / compositional rules**, then a wiki page, then "merge all of it" (this lifted the merge hold and waived the pending W7 copy review + W8 eyeball gates).
  - **Shipped in one deploy:** `main` = `wiki/w8` (W6 portal + W7 + W8 plain rewrites) + `stego/s0-plan` (`4e10dca`) + merge of `agent-wallet/followups` (`4d21ce2`, the generated `site/wiki/cli.html` conflict resolved by `--theirs` + `wiki:build` as rehearsed). Gates on the merged tree (Node 24): root 206, CNSA-only 196, `test:wiki` 202 (new §11), `test:setup` 41, `test:site` 195, `test:wallet-desk` 178, `contracts npm test` all green (module 267, wallet-pipeline 119, invariants 43, mutants 15).
  - **The plan:** `STEGO-PLAN.md` (also rendered as wiki page `hidden-bouquets`, noindex, Modules (preview)). Message goes into the *composition* of a bouquet (species per slot, order, colorway, height shape) under a floristry grammar that ordinary bouquets also follow, never into pixels. Envelope = SIV-style HMAC-SHA384 32-bit tag + HKDF keystream from the pair storage key (optional `--epoch`). Capacity ~17 / 26 / 31 bits for 3 / 5 / 7 stems (~44 with height shape), so payloads use a "flower stall" of 4 to 9 bouquets + one XOR parity bouquet. LOE 10 to 15 sessions (S0 to S7), minimum useful lossless-only slice 7 to 9.
  - **Before S1, get Justin's answers to D1 to D6** (table in STEGO-PLAN "Open decisions"; recommendations given). D1 is the big one: moving ordinary bouquets onto the grammar changes how every existing view tag looks.
  - **S1 starts:** branch `stego/s1` from `main`, new `site/flowers/lib/bouquet-grammar.mjs` (zero-dep like `phenotype.mjs`). Capacity numbers came from a throwaway draft-grammar script (crude hue classifier, schemes double-counted); S1 computes the exact figure and pins it. `test:wiki` §11 checks only S0 is marked Done and that the plan's backticked repo paths exist (with `bouquet-grammar.mjs` whitelisted as planned): update both when S1 lands. Adding a script under `scripts/` raises the root gate count (sync README + landing N / N).
  - **Still open from before:** W9 (SKILL.md + README point at the wiki/portal, sitemap, final SEO flip), live check of the `_redirects` 301s (step 4 of the combined deploy steps below), the pollen design question, v0.3.0 GitHub release.

- **(Superseded 2026-12-23, kept for history) Previous START HERE:**
  - **(2026-12-22) three local branches wait on Justin, none pushed, none merged (merge hold still on).**
  1. `wiki/w7` (W7 copy, stacked on `wiki/w6`): Justin's copy review / edits on landing, agents, identity, files (the planned pickup; loop below).
  2. `wiki/w8` @ `0b61f77` (stacked on `wiki/w7`): **W8 BUILT**, needs Justin's eyeball on `site/bouquet.html`, `site/agent-wallet.html`, `site/agent-gateway.html` (W8 human gate). Details in the W8 BUILT bullet.
  3. `agent-wallet/followups` @ `74d5040` (off `main`, code only): interactive owner review, paged `wallet_approvals`, a fix for pending spends lost past the 512-bundle trim, opt-in `--estimate-gas`. Details in the Agent Wallet section (M3/M4 follow-ups). Needs a code read, no copy gate.
  - **One deploy when the hold lifts:** `main` ff to `wiki/w8` (takes W6 + W7 + W8), then `git merge agent-wallet/followups`. The only conflict is the generated `site/wiki/cli.html`: `git checkout --theirs site/wiki/cli.html && npm run wiki:build && git add site/wiki`. **Rehearsed 2026-12-22 in a throwaway branch: merged tree green** (root 206, CNSA-only 196, test:wiki 192, test:setup 41, test:wallet-desk 178, test:site 195). Then the Combined deploy steps below.
  - **If Justin edits W7 copy:** commit on `wiki/w7`, then `git checkout wiki/w8 && git rebase wiki/w7` (W8 touches different pages; expect at most generated `site/wiki/glossary.html` conflicts, fix with `npm run wiki:build`), re-run the gates.
  - **W7 copy edit loop (unchanged):** Start: `cd ~/keyflower && nvm use 24 && git checkout wiki/w7`. Preview locally with `python3 -m http.server -d site 8080` (or `npm run phone-serve` for a phone). Edit loop per change: edit the page, run `node scripts/plain-copy.mjs site/{index,agents,identity,files}.html`, then the full gate set. Gotchas: (1) changing the landing masthead/footer makes every portal guide stale, so run `npm run setup:build` and hand-copy the chrome into `site/setup/garden.html` + `pair.html`; (2) adding a script under `scripts/` raises the root gate count, so sync README line 49 + the landing "N / N" stat; (3) don't edit `wiki/archive/pre-w7/` or `pre-w8/` (frozen copies the tests read); (4) if a moved technical claim is reworded on its wiki/portal owner page, update the §1d / §1e owner-page lists in `test/site-browser.mjs` and the `site/llms.txt` descriptions. Commit, don't push or merge unless Justin says so.
- **W8 BUILT (2026-12-22, branch `wiki/w8` @ `0b61f77`, stacked on `wiki/w7`; waiting on Justin's copy review + the merge hold):** plain-language rewrite of mechanics, Agent Wallet, Agent Gateway per SITE-WIKI-SPLIT page maps.
  - **bouquet.html:** keeps the interactive bouquet, toolbar and key-age slider; six plain steps (Plant / Grow / Separate / Pollinate / Heal / Seal) + the two lessons; role cards, CNSA primitive list, L5 module-name notes and the mechanic long form removed (wiki Flower mechanics, Key roles, Key health own them). The live readout's notes are plain too ("Step 1, plant", "Step 4, pollinate (the same result from either side)", "Message key", "Rotate file key"); deep links (`#seed`, `#health`) and pasted view tags still work. "This page is a picture of the idea, not the real encryption" links the wiki's browser-demo note.
  - **agent-wallet.html / agent-gateway.html:** problem, the rule (3 tiers), short how-it-works naming all four independent checks, two plain safety cards (wallet: Self-custody, Instant kill switch; gateway: Slow to grant instant to revoke, Agents can't approve themselves), uses (wallet 4: swaps + scoped-calls cards dropped; gateway 6), what it is not, exactly 3 honest limits + one preview band; each links its wiki pages and portal guide. Gateway try-it commands replaced by a link to `setup/agent-gateway.html`. Gateway honest limits now say plainly it has never been on a public network (W5 finding 5). Shared footer incl. "For AI agents"; stamps "Preview · test network only" / "Preview · not audited". `noindex` kept on both.
  - **Acronyms:** one plain tooltip survivor per page ("quantum computers"). `scripts/plain-copy.mjs` budget gains ERC, gateway page only (named once: "ERC-3643, the standard for regulated tokens", which its buyers search for). **Justin may prefer dropping it**: then delete the clause and the budget entry.
  - **Nothing lost:** pre-rewrite copies frozen in `wiki/archive/pre-w8/`; the W5 module-page check in `test:wiki` §10 now reads them via `preRewritePage`. Glossary unchanged in substance (117 tooltips harvested incl. archive). `site/llms.txt` mechanics entry repointed to the wiki deep dive.
  - **Tests:** `test:site` new §1e: plain copy + title/meta on all three pages, ≤3 acronyms each, shared footer link, exactly 3 honest limits + 1 preview line on wallet/gateway, the checker fails the archived pre-W8 wallet page, moved technical copy present on its owner pages (flower-mechanics, keys-and-files, key-roles, key-health, agent-wallet, agent-wallet-roadmap, agent-gateway, agent-gateway-limits, setup/agent-gateway). §3/§5/§6 flipped from "≥18 / ≥6 tooltips" to 1 to 3 survivors + wiki/portal links.
  - **Gates (Node 24):** plain-copy all 7 marketing pages plain, `wiki:check` ok, `setup:check` ok, `test:wiki` 192, `test:setup` 41, `test:site` 195, root `npm test` 206, `test:cnsa-only` 196.
  - **Left for W9:** pointing `SKILL.md` + README at the wiki and portal, sitemap (none exists yet), push + live deploy eyeball.

- **W7 BUILT (2026-12-22, branch `wiki/w7`):** plain-language rewrite of landing, agents, identity, files per SITE-WIKI-SPLIT page maps.
  - **Copy:** plain hero, cards, limits, `<title>` + meta on all four. No commands, flags, file names, file modes, module names, milestone codes, algorithm names. Acronyms used: AI, QR, MIT, plus MCP on the agents page only (explained inline). Every feature card ends in "Learn how it works →" (wiki page or anchor) and, where a guide exists, "Set it up →" (portal). Hero first button = the portal guide (landing: "Get started" → `setup/`; the install strip is gone). Quick-start tabs and command blocks removed (all in the portal since W6). Tooltips cut to one plain survivor per page (quantum computers, MCP, fingerprint, flower). Landing spec strip = plain badges; FIG. 01 relabelled Your key / Your files / Your connections / Your identity; hero backdrop words = plant / grow / pollinate / bloom.
  - **Bench-range decision (W4 finding 3) resolved for marketing:** the pages no longer quote ranges ("Milliseconds added to each message", "Under ¼ second to reconnect", "Every attack in our own red-team suite blocked", "Half the frames can be missed"). The exact numbers + both machine columns stay on wiki/benchmarks.
  - **Shared chrome on every marketing page + portal + the two tools:** nav stamp `v0.3.1 · Open source` (was CNSA 2.0), footer "Open source (MIT) · private files, identity and AI agents", one "For AI agents" link (→ llms.txt) replacing the llms.txt + SKILL.md pair. Wallet/Gateway pages keep their own preview stamp/footer (W8).
  - **Nothing lost:** pre-rewrite copies frozen in `wiki/archive/pre-w7/` (unpublished, see its README). `scripts/wiki-gen.mjs` harvests glossary tooltips from live pages + archive (`archiveDirs`, `preRewritePage`), so the glossary is unchanged (110 tooltips, 59 terms). The W1 to W6 "copied before cut" checks in `test:wiki` + `test:setup` now read the archived copy of a rewritten page.
  - **Tests (pulled the four-page part of W9 forward so `test:site` stays green):** new `scripts/plain-copy.mjs` (plain-language linter: commands, flags, .mjs, file modes, codes, file names, npm scripts, em dashes, acronym budget incl. MCP agents-only; also runnable as a CLI). `test:site` §1/§1b flipped to plain checks (Get started, cards end in wiki links, no command blocks, 2 to 4 limits linked to the security model, ≤3 tooltips), new §1d = plain-language check on the four pages + titles/meta, acronyms ≤5, the checker fails the archived pre-W7 page, and every moved technical assertion (`kf pair`, `MAX_SKIP`, `revoked.json`, `*.kfsig`, `--epoch`, `TPM 2.0`, `WIRE-FORMAT.md`, `test:fuzz`, `bench:quick`, 14 domains, CNSA 2.0, `~6 to 11 ms`, `~235 ms`) is checked on the wiki/portal page that owns it. Root gate 206 (new module in §0), README + landing synced.
  - **Gates (Node 24):** `setup:check` ok, `wiki:check` ok, `test:wiki` 189/189, `test:setup` 41/41, `test:site` 169/169, root `npm test` 206/206.
  - **llms.txt repointed (pre-merge fix, pulled from W9):** its resource list told agents the agents / identity / files pages hold `kf pair`, `--policy`, ID1-ID5, `kf encrypt`, which W7 removed. Entries now point at the wiki (index, CLI reference, For AI agents, agent tunnels, tool policy, identity, keys & files, hardware binding, living keys, pairing transports, encrypted chat) and the portal (index, connect two agents, the two tools); the marketing overview entry says it carries no commands. New `test:wiki` checks: every site link in llms.txt exists, every `code` term an entry promises is on the page it links (caught two of my own wrong claims), and no entry for the three plain pages promises commands. `test:wiki` 192/192; other gates unchanged (setup 41, site 169, root 206, CNSA-only 196).
  - **Left for W9:** bouquet / wallet / gateway plain checks (after W8), pointing `SKILL.md` + README at the wiki and portal, sitemap (none exists yet).
- **(Superseded by the 2026-12-23 DEPLOY HOLD in START HERE: merges to local `main` are fine, pushes are not.) MERGES ON HOLD (Justin, 2026-12-22), LIFTED 2026-12-23 ("merge all of it"): "too many merges are overwhelming Netlify".** Keep batching: one deploy per session, not one per milestone. Do NOT merge anything to `main` (and don't push branches, which may trigger Netlify) until Justin lifts the hold. When he does, ship everything stacked on the top wiki branch as ONE deploy, not one merge per milestone. Remote today: `main` @ `6ea12f7` (W5, live), `wiki/w6` @ `5d07164`; `wiki/w6`'s backlog commit `7c364b0` and all of `wiki/w7` are local only.
- **Combined deploy steps (W6 + W7 + W8, plus `agent-wallet/followups`; only after the hold is lifted and Justin says to merge):**
  1. `nvm use 24`. Fetch with the Push recipe and explicit refspecs (`main:refs/remotes/origin/main`, `wiki/w6:refs/remotes/origin/wiki/w6`).
  2. On the top branch re-run the gates: `npm run setup:check`, `npm run wiki:check`, `npm run test:setup`, `npm run test:wiki`, `npm run test:site`, `npm test`, `npm run test:cnsa-only` (expected counts are in that branch's BUILT note; at W8: 41 / 192 / 195 / 206 / 196, and with the wallet branch merged: same plus `test:wallet-desk` 178 and `cd contracts && npm test` all green incl. wallet-pipeline 119).
  3. `git checkout main && git merge --ff-only wiki/w8`, then `git merge agent-wallet/followups` (regenerate `site/wiki/cli.html` as in START HERE), re-run the gates, push `main` (push the branches too, for the record).
  4. Verify live after about 20 s: `https://keyf1ower.netlify.app/setup/` and every guide return 200; `/setup/pair.html` + `/setup/garden.html` work; **`/pollinate.html` and `/garden.html` answer 301 to `/setup/...`** (first real test of `site/_redirects` on Netlify), and an old `garden.html#g=...` link lands on the portal garden with its plots; `curl -sI` the old URLs. The four W7 pages show the plain copy and `/llms.txt` points at the wiki and portal.
- **W6 BUG PASS (2026-12-22, Justin: "do not merge yet, let's do the bugs first"; on `wiki/w6`, not merged, ships in the combined deploy):** fixed the factual errors the W3 to W6 findings had parked for W7, each re-checked against the code first:
  - agent-gateway.html: "any single guardian can reverse" a freeze -> one guardian stops the agent at once, undoing a freeze is a guardian-approved proposal (the page's own Release card already said so); value-tier delay "refuses any setting that would make these immediate" -> tunable up to 30 days, the contract refuses dropping the approval (`setActionPolicy`).
  - agent-wallet.html: "You, or any guardian you list" can pull the kill switches -> only you, through your smart account (`suspendAgent`/`revokePqFingerprint`/`setPaused` key on `msg.sender`, no guardian role); "Three independent gates" -> "Independent gates" naming all four (matches the wiki); "M0 to M5 done" -> "M0 to M4 done, M5 pilot run" + the two open M5 items (wiki security-model mirrors it).
  - files.html: `--epoch` "after the next rotation" -> "after the next `kf grow`"; chat responder "prints a signed invite" -> "writes a signed invite file".
  - Counts: landing "186 / 186" -> 205 (both spots), README `npm test` 186/33 modules -> 205/48, `test:l5` 67 -> 78, `test:site` 42 -> 142; "21 subpaths" in llms.txt, README, SKILL.md (+ site copy) and landing "21 ESM exports" -> npm 0.3.1 has 19, `hwkey` + `tunnel/lifecycle` ship next. `test:site` no longer pins the literal 186: it checks the landing's N / N equals the README `npm test` count.
  - `kf erc3643 query` alias now in the help (so the CLI reference).
  - **Test bug found:** `test:setup`'s stale-path check used `git grep` without `--untracked`, so it passed before the W6 commit only because the new portal files were untracked; after the commit it flagged every correct `garden.html` link inside `site/setup/` (and matched `multi-tenant-garden.html`). Now `--untracked`, a hyphen ends a match, and the portal folder has its own rule (no `pollinate.html`, no `../garden.html`), which caught a stale comment in `setup/pair.html`. `test:setup` 41.
  - Left alone on purpose: the `sound`/`authenticated` tooltips (W4 finding 5: the glossary already merges them deliberately, the hover text fits in place). Still open: bench ranges (W4 finding 3, a W7 decision), v0.3.0 has no GitHub release (W4 finding 7, outward action), the pollen design question.
  - Gates (Node 24): `setup:check` ok, `wiki:check` ok, `test:setup` 41/41, `test:wiki` 188/188, `test:site` 142/142, root `npm test` 205/205, plus `test:online` 55, `test:fuzz` 43, `test:net` 65, `test:live` 46, `test:l5` 78, `test:l7` 55, `test:erc3643` 156, `test:id` 552, `test:garden` 65.
- **W6 BUILT (2026-12-22, branch `wiki/w6`):** the setup portal at `site/setup/`.
  - **Build:** new zero-dep `scripts/build-setup.mjs` (reuses `wiki-md.mjs`; `npm run setup:build` / `setup:check`) renders `setup/pages/<slug>.md` per `setup/manifest.json` into an app-like shell: masthead lifted from the landing page with "Set up" current, numbered task rail (folds into a menu on phones), "Task N of 16" header with time + "Do first" links, Mark as done progress in `localStorage` only (`site/setup.js`), Previous / Mark as done / Next bar. Guides link with checked schemes (`wiki:slug#id`, `setup:slug`, `site:page`, `repo:path`); a dead link or a missing wiki anchor fails the build. Styles in `site/setup.css` (reuses `wiki.css` content styles).
  - **16 tasks:** Install, Plant your first key, Lock it to this computer, Pair two devices, Encrypted chat, Living keys, Connect two agents, Tool policy builder, Run your own relay, Multi-tenant garden, Agent Gateway setup (noindex), Agent Wallet setup (noindex, extra, testnet-only), Identity, the two tools (Pairing tool, Garden view), Check your install. Every guide: Before you start / numbered steps / Check it worked / Learn how it works (wiki links).
  - **Tools moved (`git mv`, history kept):** `site/pollinate.html` -> `site/setup/pair.html`, `site/garden.html` -> `site/setup/garden.html`, every relative asset, import and template path rewritten to `../`. `site/_redirects` 301s `/pollinate.html`, `/pollinate`, `/garden.html`, `/garden` (no `/setup` rewrite: relative links need the real `/setup/` path). Marketing masthead: "Garden" + "Pollinate" replaced by one "Set up" link on every page; footer: Set up, Garden view, Pair devices. All refs outside the history files updated (README, CRYPTO.md, RATCHET-DESIGN.md, site/llms.txt, BRAND-GUIDE, TRANSPORTS/VENDOR, wiki sources + manifest, phone-serve, the camera / WebRTC / l6 tests). `buildGardenViewerUrl` (so `kf garden view`) now prints `setup/garden.html#g=...` (**library output change: mention it in the next release notes**). The glossary harvester also reads the two hand-written tools in `site/setup/` (110/110 tooltips still harvested).
  - **Tool policy builder:** `setup/widgets/policy-builder.html` + `site/setup/policy-builder.mjs` (pure `buildPolicy()` + DOM wiring, no network/storage/crypto). Default methods mirror `kf garden policy grant` exactly; output compact fingerprints; copy + download.
  - **Tests:** new `test/setup-build.mjs` (`npm run test:setup`, 40 checks, also in CI next to the wiki step): done-when = every line of all marketing command blocks (and the two tools') is in a portal guide, and every inline `kf`/`npm`/`node` command the pages name is run in one; **every `kf` command in the portal is parsed against `kf --help`** (real verb, every flag in that verb's synopsis or a parser alias, nested `-- kf ...` commands too; the checker has negative self-tests); npm scripts + repo paths exist; old tool files gone + 301 rules present + no stale refs; builder output loads in the real `createMcpPolicy` and enforces allow/deny. `test/site-browser.mjs` now reads `site/_redirects` (Netlify-style 301s), runs the tools at their new paths, and adds section 8 (portal home + rail order, every guide 200 + zero console errors, Set up in every masthead, Mark as done + Next, policy builder in a real browser, old URLs 301 incl. `#g=`, phone menu, phone layout). Gates (Node 24): `test:setup` 40/40, `setup:check` ok, `test:wiki` 188/188, `wiki:check` ok, `test:site` 141/141, root `npm test` 205/205, `test:garden` 65/65, `test:webrtc` + `test:camera` green at the new path. Guides were also smoke-run in a temp `KEYFLOWER_HOME` (plant/encrypt/decrypt/storage/view, pollen + pollinate + chat start/send/recv, the whole identity guide, garden init/plant/view).
  - **W6 findings (verify-against-code):** (1) **`kf chat send "hello"` is wrong:** the positional is a FILE (`readInput`); text needs `--text`. The wiki `encrypted-chat` row said `kf chat send "hello"`: FIXED, and `test:setup` guards it. (2) files.html Chat card comment says `kf chat start --role responder # prints a signed invite`; it WRITES the invite to `<session>.invite.json` (or `--invite FILE`) and prints the path. W7 copy. (3) `--dir` is a real alias of `-d` (parser alias table), so the garden commands on the site are fine. (4) The marketing quick-start pre in files.html said "open pollinate.html": now "open the pairing tool (setup/pair.html)"; the W7 rewrite removes the block anyway.

### Recently landed (2026-12-21 — Agent Wallet M5 + Fuji pilot run, merged to `main`)
  - [x] `22c71f8` Fuji pilot CLI + pilot tUSD + runbook + 35-check rehearsal; relayer nonce fix. Details: `AGENT-WALLET-PLAN.md` M5 "Shipped, agent side".
  - [x] `d35de98` Funded Fuji run of runbook steps 2-8, all green, unchanged doc (addresses + txs above).

### Recently landed (2026-12-20 — Agent Wallet M4, branch `agent-wallet/m4`)
  - [x] **M4:** `agent/wallet.mjs` (approval docs, `SpendDecision` digest / typed data, decide + executeApproved encoders, pinned ethers vectors), `agent/wallet-mcp.mjs` (`--owner`, `wallet_approvals`, `wallet_decide`, `outbox/decisions/`), new `agent/wallet-owner.mjs`, `agent/wallet-cli.mjs` (`review | approve | deny`, decision `verify`), `KeyflowerSpendModule.sol` (`decideProposalWithPq`, `decideProposalBySig`, `hashDecision`, `ProposalDecided`, `PqApprovalAttestationMissing`), `contracts/scripts/wallet-relay.mjs` (`relayDecisionBundle`, `processDecisionOutbox`, `--owner`, `OWNER_KEY`), `CRYPTO-INVENTORY.md` (20th domain), `AGENT-WALLET-PLAN.md` M4 "Shipped", `site/agent-wallet.html` copy (still `noindex`). Pipeline test section 7 now queues a small tUSD transfer before the suspension (the M4 approvals use the hourly AVAX window).

### Recently landed (2026-12-20 — Agent Wallet M3, `7cdf884`, merged to `main`)
  - [x] **M3 `7cdf884`:** `kf wallet serve` MCP desk (`agent/wallet-mcp.mjs`), zero-dep module reader (`agent/wallet-chain.mjs`), `kf wallet` CLI (`agent/wallet-cli.mjs`), PQ-gated relayer / bundler (`contracts/scripts/wallet-relay.mjs`), `agent/wallet.mjs` + `spendUserOpTypedData` / `encodePreviewSpendCalldata` / `decisionOfMask`; `test/wallet-desk.mjs` 98/98, `contracts/test/wallet-pipeline.test.mjs` 50/50; `site/agent-wallet.html` status copy updated (still `noindex`).

### Recently landed (2026-12-20 — Agent Wallet M0 + M1, `f94d516`, `9fc9ff5`)
  - [x] **M0 `f94d516`:** locked decisions (ERC-4337 / ERC-7579 module, Fuji, native + 1 stablecoin, `agent/`, M6 deferred) + zero-dep `agent/intent-core.mjs` extracted from `agent/erc3643.mjs` (`test/intent-core.mjs` 60/60).
  - [x] **M1 `9fc9ff5`:** `agent/wallet.mjs` (`keyflower/agent-spend/v1`, 19th ML-DSA-87 domain `keyflower/v2/agent-spend\n`, `PAY`/`TRANSFER`/`CALL`, EIP-712 `SpendIntent`, ERC-7579 execute encoding, owner spend policy + `evaluateSpend`) + `test/wallet-agent.mjs`.

### Recently landed on `main` (2026-12-18/19 — Site branch consolidation + ERC-3643 Roadmap #1–#5, `5d7303a`..`f4e2dac`)
  - [x] **`345093d` + `1811a51` — Merged `origin/site/feature-pages` (incl. `origin/site/mobile-landing-overhaul`) into `main`:**
    - Mobile-first landing router (`site/index.html`) + dedicated feature pages (`site/agents.html`, `site/identity.html`, `site/files.html`), shared `site/kf-page.css` / `site/kf-page.js`, updated `site/brand.css` (one-row phone masthead + zero sideways tooltip overflow), updated nav across `site/bouquet.html`, `site/garden.html`, `site/pollinate.html`, and `site/agent-gateway.html`, updated `site/llms.txt`, and expanded `test/l5-render.mjs` + `test/site-browser.mjs` (86/86 checks incl. 390px phone checks on all 8 pages).
  - [x] **`8197b82` — ERC-3643 Roadmap #2 (On-chain ML-DSA-87 precompile verification on a permissioned Avalanche L1):**
    - `contracts/src/interfaces/IMlDsa87Verifier.sol`: canonical Avalanche L1 custom precompile interface at `0x0300000000000000000000000000000000000087` (`verify`, `verifyKeyflower`, `keyflowerDigest`; exact 2,592 B raw / 2,614 B SPKI DER pubkey + 4,627 B FIPS 204 sig; gas schedule `25,000 + 50/word` and `3,000`).
    - `contracts/avalanche-l1/`: Avalanche Subnet-EVM Go custom precompile package (`go.mod`, `genesis.json` for `chainId 431130`, `precompile/mldsa87/{config.go,module.go,contract.go,contract_test.go}`, plus real Node 24 / OpenSSL 3.5 cross-language KAT `testdata/keyflower_kat.json`).
    - `contracts/src/KeyflowerAgentGateway.sol` (`22,991` bytes runtime, 1,585 B under EIP-170): added `mlDsaVerifier`, `requireOnChainPqIntents`, `requireOnChainPqApprovals`, full 48-byte `SHA-384(SPKI DER)` public key commitment (`pqFingerprint || operatorPqKeyTail/guardianPqKeyTail`, $2^{192}$ Grover resistance, auto-cleared on key rotation), bounded-returndata `STATICCALL` precompile verifier (`_verifyOnChainMlDsa` checking exact 96 B return, canonical `bool == 1`, zeroed `bytes16` low bits, rejecting standard precompiles `<= 0xff`), pure-PQ paths (`submitPq`, `approveByPqSig`), dual-auth paths (`submitWithPq`, `approveBySigWithPq` for EOA + Safe ERC-1271), retroactive classical-proposal guard in `executeApproved`, unconditional emergency `veto()`, and 6 new static events (24 total).
    - `agent/erc3643.mjs`, `agent/erc3643-mcp.mjs`, `agent/erc3643-cli.mjs`, `cli.mjs`, `agent/erc3643-audit.mjs`: zero-dep 17th & 18th ML-DSA-87 domains (`keyflower/v2/erc3643-l1-intent\n`, `keyflower/v2/erc3643-l1-approval\n`), `identityPqKeyDigest`, `l1IntentPqMessage` (99 B) / `l1ApprovalPqMessage` (101 B), `signL1IntentAuth` / `verifyL1IntentAuth` / `signL1ApprovalAuth` / `verifyL1ApprovalAuth`, raw ABI encoders, CLI `kf erc3643 info|prepare|approve|serve --l1`, and 24-event audit indexer tracking `onChainPqVerified` / `onChainPqDualAuth`.
    - `contracts/scripts/l1-precompile-sim.mjs`, `contracts/scripts/relay.mjs`, `contracts/scripts/deploy-fuji.mjs`: real OpenSSL 3.5 FIPS 204 ML-DSA-87 precompile simulator registered at `0x0300...0087` on in-process Ganache EVM, relayer modes `pq` / `dual` / `erc1271-pq`, and L1 verifier/tail wiring & verification in `deployPilotStack` / `verifyDeployment`.
    - `contracts/test/MockBadMlDsaVerifier.sol`, `contracts/test/avalanche-l1-pq.test.mjs` (**49/49 checks**, `npm run test:erc3643-l1`), `test/erc3643-agent.mjs` §11 (+21 checks -> **156/156**), `contracts/AVALANCHE-L1-MLDSA87.md`, `ERC3643-AGENT.md`, `CRYPTO-INVENTORY.md`, `CRYPTO.md`, `ID-DESIGN.md`, `contracts/README.md`, `README.md`, `site/agent-gateway.html`, `package.json`, `contracts/package.json`.
  - [x] **`7128042` — ERC-3643 Roadmap #3 (Real Tokeny T-REX v4.1.6 + ONCHAINID v2.2.1 integration tests & Avalanche Fuji testnet deploy/runbook):** `contracts/scripts/trex.mjs`, `contracts/scripts/deploy-fuji.mjs`, `contracts/test/trex-integration.test.mjs` (50/50 checks), `contracts/FUJI-RUNBOOK.md`.
  - [x] **`79fc2c0` — ERC-3643 Roadmap #5 (Event indexer, append-only JSONL audit store, citation queries & `zgres` sink):** `agent/erc3643-audit.mjs`, `kf erc3643 index` / `audit`, `test/erc3643-agent.mjs` §10, `contracts/test/gateway.test.mjs` §12.
  - [x] **`db07bad` (2026-12-18) — ERC-3643 Roadmap #4 (ERC-1271 Safe multisig guardian support):** `IERC1271.sol`, bounded-returndata `STATICCALL`, Safe EIP-712 helpers, `relayApprovalBundle(..., { mode: "erc1271" })`, `MockSafe.sol` + §11 tests.
  - [x] **`5d7303a`..`de313e6` (2026-12-18) — Threshold-lowering liveness, live relayer CRL & ERC-3643 Roadmap #1:** PQ-signed guardian approvals & vetoes (`keyflower/v2/erc3643-approval\n`, `setGuardianPqIdentity`, `setRequirePqApprovals`, `approveWithPq`/`vetoWithPq`/`approveBySig`, `kf erc3643 approve|verify-approval`, `relayApprovalBundle`).

### ERC-3643 Agent Gateway & Agent Wallet Roadmap

- **ERC-3643 Agent Gateway (ALL 5/5 ROADMAP ITEMS SHIPPED on `main`, 2026-12-18/19):** dual-signed (ML-DSA-87 + EIP-712) intents and PQ-signed guardian approvals/vetoes (`agent/erc3643*.mjs`), `KeyflowerAgentGateway.sol` with write-once `ProposalExists` guard (§8), threshold-lowering liveness (§6c), live relayer CRL (§9), PQ guardian binding/approvals (`approveWithPq`/`vetoWithPq`/`approveBySig`, §10), ERC-1271 Safe multisig guardian support (`IERC1271`, `MockSafe`, `mode: "erc1271"`, §11), zero-dep 24-event indexer, append-only JSONL audit store, citation engine & `zgres` sink (`agent/erc3643-audit.mjs`, `kf erc3643 index|audit`, §10/§12), real Tokeny T-REX v4.1.6 + ONCHAINID v2.2.1 integration suite (`contracts/scripts/trex.mjs`, `contracts/scripts/deploy-fuji.mjs`, `contracts/test/trex-integration.test.mjs`, `contracts/FUJI-RUNBOOK.md`, 50 checks on chainId `43113`), and permissioned Avalanche L1 on-chain ML-DSA-87 precompile enforcement (`IMlDsa87Verifier` at `0x0300...0087`, Go Subnet-EVM package `contracts/avalanche-l1/`, full 48-byte SHA-384 key tails, `submitPq`/`submitWithPq`/`approveByPqSig`/`approveBySigWithPq`, `contracts/scripts/l1-precompile-sim.mjs`, `contracts/test/avalanche-l1-pq.test.mjs`, 49 checks on chainId `431130`, `contracts/AVALANCHE-L1-MLDSA87.md`); 15th–18th ML-DSA-87 domains (`erc3643-intent`, `erc3643-approval`, `erc3643-l1-intent`, `erc3643-l1-approval`) + Keccak-256 (EVM interop only) registered in `CRYPTO-INVENTORY.md`/`CRYPTO.md`/`ID-DESIGN.md`/`README.md`, and draft `site/agent-gateway.html` (`noindex`, `test:site` 52/52). Design & roadmap (all 5 items shipped): `ERC3643-AGENT.md`.
  - [x] (done on `release-0.4.0`: 21 domains; the two preview pages keep `noindex`) Domain count at the next release: W7 removed "14 domains" from the marketing pages; the count now lives on `wiki/pages/architecture.md` ("The core ships **14** domains", accurate for released v0.3.1) and `wiki/pages/releases.md` (20 on `main`), and `test/site-browser.mjs` §1d checks it there. When shipping a release, bump the architecture page (and its test) to 20 and drop `noindex` from `site/agent-gateway.html` + `site/agent-wallet.html` if they launch with it.
- **Agent Wallet (`AGENT-WALLET-PLAN.md`, draft `site/agent-wallet.html` `noindex`):** ERC-4337 / ERC-7579 session-key module (`KeyflowerSpendModule`) targeting Avalanche Fuji, packaged under `agent/`, payments-only v1 (M6 trading deferred).
  - [x] M0 decisions locked + extracted `agent/intent-core.mjs` from `agent/erc3643.mjs` (zero behavior change; `test/intent-core.mjs` 60/60, `test/erc3643-agent.mjs` 156/156, `contracts` 239/239)
  - [x] M1 `keyflower/agent-spend/v1` intents (PAY / TRANSFER / CALL) + policy preflight, zero-dep vectors (19th ML-DSA-87 domain) (`9fc9ff5`, `test/wallet-agent.mjs`)
  - [x] M2 `KeyflowerSpendModule.sol` (ERC-4337 / ERC-7579 validator + executor module), local-chain E2E tests against real EntryPoint v0.7.0 + OZ 5.4 `AccountERC7579` (2026-12-20, `contracts/test/wallet-module.test.mjs` 176/176)
    - [x] M7 follow-up found in M2: agent gas-burn via execution-phase refusals / proposal spam, FIXED 2026-12-21 (gas allowance + validation time window; UserOp proposal spam now costs the allowance, relayer-path spam costs the relayer)
    - [ ] real-bundler ERC-7562 trace (M5); now also confirms the M7 allowance write in validation is accepted (STO-021, account-associated storage)
    - [ ] Threat-model follow-ups (`AGENT-WALLET-THREAT-MODEL.md` F4-F8, F10): ~~scoped module-decision co-signer key (F4)~~ done 2026-12-21 (`setDecisionCoSigner` / `decideProposalByCoSigner`, relayer `CO_SIGNER_KEY`; add it to the fuzz model + redeploy the Fuji pilot to use it); ~~indexer that cross-checks every `SpendExecuted.pqAttestation` against the desk outbox (F5/F8)~~ done 2026-12-21 (`agent/wallet-audit.mjs`, `kf wallet audit`, health `live-pq-attestation`); paymaster allowlist for sponsored agent ops (F3 follow-up); ~~redeploy the Fuji pilot with the M7 module (F10)~~ done 2026-12-21
    - [x] fuzz/invariant suite on budgets + isolation (2026-12-21, `contracts/health/wallet-fuzz.mjs`, 9 invariants, 8/8 mutants caught) + persistent health harness (`npm run health`)
    - [ ] Health harness follow-ups: schedule it (cron or a GH Actions workflow; contracts deps are not in CI today); add a desk-side live probe (`kf wallet serve --rpc` status) once a long-running desk exists; ~~feed wallet events into the M4 indexer~~ done 2026-12-21 (`live-pq-attestation` runs the indexer)
  - [x] M3 `kf wallet serve` MCP desk + generalized PQ-gated relayer, full-pipeline test (2026-12-20, `7cdf884`, `test/wallet-desk.mjs` 98/98, `contracts/test/wallet-pipeline.test.mjs` 50/50)
    - [ ] M3 follow-ups: fold the ERC-3643 desk's sync MCP stdio loop into the wallet desk's async one (shared `agent/mcp-stdio`); desk + relayer share the outbox directory (document / support a synced folder or a queue for split hosts); ~~a `kf wallet relay` wrapper so operators don't need `contracts/` tooling paths~~ (done 2026-12-21); relayer `--watch` exists; ~~per-bundle gas estimation for UserOps~~ built 2026-12-22 on `agent-wallet/followups` as opt-in `--estimate-gas` (measured + 25% + 15k; pipeline §6x; NOT yet tried on Fuji or a public bundler; flipping it to the default is Justin's call)
  - [x] M4 PQ-signed owner approvals over the tunnel: 20th ML-DSA-87 domain `agent-spend-approval`, desk `wallet_approvals` / `wallet_decide`, `kf wallet review | approve | deny`, on-chain `decideProposalWithPq` / `decideProposalBySig` + `ProposalDecided`, decision relayer (2026-12-20, branch `agent-wallet/m4`; wallet-agent 189, wallet-desk 156, module 194, pipeline 84)
    - [ ] M4 follow-ups: on-chain ML-DSA-87 verification of owner decisions via the Avalanche L1 precompile (as ERC-3643 roadmap #2); ~~a scoped co-signer key the account accepts only for module decisions~~ done 2026-12-21 (F4); push notification to the owner when a request lands (today the owner polls with `kf wallet review`); ~~interactive `kf wallet review` (prompt per request)~~ built 2026-12-22 on `agent-wallet/followups` (`--interactive`); ~~wallet event indexer / audit store~~ done 2026-12-21 (`agent/wallet-audit.mjs`; zgres sink + citation queries like `agent/erc3643-audit.mjs` not ported); ~~desk-side `wallet_approvals` paging past 512 state bundles~~ built 2026-12-22 on `agent-wallet/followups`: `{ limit, cursor }` paging, AND a real bug fixed (the 512 trim dropped still-pending over-limit spends, hiding them from review and making `wallet_decide` refuse them)
  - [~] M5 Avalanche Fuji testnet pilot + reproducible runbook: agent side DONE 2026-12-21 (`deploy-wallet-fuji.mjs`, `WALLET-FUJI-RUNBOOK.md`, rehearsal 35/35)
    - [x] Funded Fuji run of steps 2-8, all green, no doc changes (2026-12-21, txs in NEXT SESSION PICKUP)
    - [ ] Independent run from the doc alone by someone other than the author; public-bundler ERC-7562 trace of the agent UserOp
    - [ ] Combined Fuji session (needs a Pimlico / Alchemy key): redeploy with the F4 + F3 module, register a co-signer, allow the provider's sponsoring paymaster, trace an agent UserOp through the public bundler (plain + sponsored), point the health harness at the new manifest (see START HERE)
    - [ ] M5 follow-ups: owner UserOps sign the raw userOpHash (no hardware-wallet path yet); production should install the module on an audited ERC-7579 account (Safe7579 / Kernel / Nexus) instead of `TestERC7579Account`
  - [ ] M6 (deferred past v1) single-venue trading adapter · M7: fuzz/invariants DONE, gas bound DONE, threat model DONE (2026-12-21); remaining = third-party audit, legal review (human gates)

### Recently landed on `main` (2026-12-06 — v0.3.1 Final Narrative & Docs Pass, `c23e04c`..`6ad05d1`)

Canonical live site URL: **`https://keyf1ower.netlify.app/`** (v0.3.1 release @ `9c3b183`, `keyflower@0.3.1` live on npm with `bin: { kf, keyflower }` and 21 ESM subpath exports; `test:site` 47/47, `test:online` 55/55, `test:net` 65/65, `test:garden` 65/65, `bench:quick` 37/37).
Offline visual policy: **flower animations are decorative and online-only (PixiJS CDN)** — only progress bars, topology SVGs, and measurement visualizations (`pollinate.html`, `garden.html` metrics/graph, `bouquet.html` cryptoperiod bars/lineage) are guaranteed 100% offline / 0-CDN.

- [x] **Item 1 — Public repo hygiene (`ca915ee`):** Removed tracked internal scratch files (`improvements/`, `hydrogen notes.md`, `HANDOFF-L4.md`) from `main` (retained in git history) and cleaned up stale `Repo: ... PRIVATE` text in `BACKLOG.md`.
- [x] **Item 2 — Audit pack & protocol specs sync (`50a2176`):** Synced `CRYPTO-INVENTORY.md`, `WIRE-FORMAT.md`, `CRYPTO.md`, `ID-DESIGN.md`, `RATCHET-DESIGN.md` to `v0.3.1` (14 ML-DSA-87 domains, `handshake.mjs`, pure-JS RFC 3174 SHA-1 WS framing, `KF2SDP:`, M3/M5 status).
- [x] **Item 3 — Sub-READMEs, gates & site-lib docs sync (`708c5f5`):** Synced `tunnel/README.md`, `tunnel/PRODUCTION-GATES.md`, `relay/README.md`, `bench/README.md`, `site/lib/VENDOR.md`, `site/lib/TRANSPORTS.md`, `site/BRAND-GUIDE.md`.
- [x] **Item 4 — `cli.mjs` help, `package.json` exports & CI polish (`645a243`):** Synced `cli.mjs` `USAGE`, added `./hwkey` and `./tunnel/lifecycle` exports (21 total), added `npm run bench:quick` to CI.
- [x] **Item 5 — `README.md`, `SKILL.md`, `site/SKILL.md` & `site/llms.txt` narrative refresh (`474881e`):** Unified Air-Gapped + Online Behind NAT narrative, `kf` CLI examples, `https://keyf1ower.netlify.app/`, benchmark scorecard, 21-export ESM map, Doc Map.
- [x] **Item 6 — Marketing site `site/index.html` full `v0.3.1` narrative refresh (`1aebc7c`):** Hero install strip, dual-bootstrap `FIG. 01`, Benchmark Scorecard, updated metrics (`186/186`, `33 modules`, `14 domains`), updated `test/site-browser.mjs`.
- [x] **Item 7 — Companion site pages & verification (`8674f0d`):** Fixed `site/pollinate.html`, refreshed `site/bouquet.html` & `site/garden.html`, graceful offline fallback & em-dash fix in `site/flowers/bundle.html`, unified nav/footers, fixed `test/l6-garden.mjs` SIGTERM race.

### Recently landed on `main` (2026-12-06 — Online Agent Availability Layer & npm Publish, `e18688f`, `9c3b183`)
- **Authenticated Online ML-KEM-1024 Handshake (`handshake.mjs`):** 3-message mutually authenticated PQ-AKE (`online-hello` / `online-accept` / `online-confirm`, disjoint ML-DSA-87 domains, optional `--hybrid` X25519 with downgrade refusal, fail-closed pinning & local CRL checks, constant-time `confirmTag`, `deriveRelayRoom()` opaque `--room auto` derivation) so online agents never transmit secret `0600` pollen over an untrusted relay.
- **Zero-Trust Blind WebSocket Rendezvous Relay (`tunnel/ws-frame.mjs`, `tunnel/relay-server.mjs`, `tunnel/relay-transport.mjs`, `relay/`):** zero-dependency RFC 6455 server & client (pure-JS RFC 3174 Upgrade framing digest so zero `node:crypto` imports & FIPS-safe), 2-peer room cap (`409`), per-IP cap, frame rate limit, pre-buffer `maxFrameBytes`, bounded pending buffer for startup races, optional Bearer token gating, `/healthz`, plus self-hostable `relay/Dockerfile`, `relay/fly.toml`, and `relay/README.md`.
- **CLI & Agent Distribution (`cli.mjs`, `package.json`, `LICENSE`, `SKILL.md`, `site/llms.txt`, `site/SKILL.md`, `site/index.html`, `WIRE-FORMAT.md`, `CRYPTO.md`, `README.md`):** wired `kf relay serve`, `kf pair`, and `--relay` / `--room <id|auto>` / `ws://` / `wss://` on `kf tunnel` and `kf mcp`; added MIT `LICENSE`, removed `private: true`, added ESM subpath `exports` + `kf`/`keyflower` bins, published `keyflower@0.3.1` to npm, and added `test/online-relay.mjs` (`npm run test:online`, wired into `test/run.mjs` §23).

### Recently landed on `main` (2026-12-06 - Efficacy & Benchmark Harness, commit `79c5674`)

- Built 4-pillar zero-dependency efficacy & benchmark harness under `bench/` (`run.mjs`, `stats.mjs`, `crypto-overhead.mjs`, `chaos-recovery.mjs`, `adversarial-policy.mjs`, `agent-workload.mjs`, `README.md`) with `--quick`, `--suite`, `--json`, `--out <dir>` (`scorecard.json` + `scorecard.md`), and `--check`.
- Measured baseline: M1 `kf2ckpt:` ~3,150x faster than PBKDF2 `sealSession`, encrypted MCP ~6-11 ms p50 (0 plaintext leaks), TCP drop proxy MTTR ~235 ms (0 dupes/0 loss), 20% loss + M3 rekey ~6.7 ms, L3 PCS self-heal in 3 turns (1-msg window), fountain recovery 100% exact at up to 50% loss, 100% red-team/policy block rate (0 MCP server leaks, open tunnel evicted in ~433 ms on `kf garden retire`, sibling blast radius 0).
- Wired `npm run bench` / `npm run bench:quick` + `"bench/"` allowlist in `package.json`, added `bench/` to `test/run.mjs` §0 crypto-agility enforcement, and updated `README.md`.

### Recently landed on `main` (2026-12-06 - Test Stability, Flower Bounds & Field-Sim Cleanup, commit `f417472`)

- Eliminated `test/live-cli.mjs` §5 startup resend/auto-stop race (`--resend-after 100` + `procB.waitFor` for 2 `migrated` events before `SIGTERM`).
- Added optional `startSeed` to `createEncoder()` in `site/lib/fountain.mjs` (making `test/fountain.mjs` & `test/fuzz-properties.mjs` deterministic) and hardened `test/fountain.mjs` §1 with an 8-seed mean check + tail-safe random check.
- Tuned non-radial bouquet species (`babys-breath.mjs`, `snapdragon.mjs`, `delphinium.mjs`, `lily-of-the-valley.mjs`) and capped multi-stem horizontal spread in `site/flowers/bundle.html` to stay within `780×1300`; added frame-bounds regression check in `test/l5-render.mjs`.
- Cleaned up the 3 superseded uncommitted legacy PUF files in `~/field-sim` (`puf-companion.mjs`, `CRYPTO.md`, `BACKLOG.md` hunk).

### Recently landed on `main` (2026-12-06 — Site & Transport Polish, commit `f3607d9`)

- **Frontier Brand & Visual Overhaul (`f3607d9`):** Created `site/BRAND-GUIDE.md` (`HERBARIUM // CNSA-2.0`), shared `site/brand.css` (100% CDN-free editorial typography triad, archival obsidian/mineral palette, unified sticky masthead, specimen plates), and `site/favicon.svg` (6-petal botanical-lattice crest); added archival hero compass SVG + `FIG. 01` 4-plane protocol schematic on `site/index.html` and unified `site/bouquet.html`, `site/garden.html`, `site/pollinate.html`.
- **Topology Map Redesign (`f3607d9`):** Re-engineered `#topoSvg` in `site/garden.html` (`720×440`, roomy `r=49..53` circles cleanly encompassing all labels/telemetry, calibrated circular cryptoperiod health arcs, canonical sorted ring placement eliminating bowtie crossings, perimeter-clipped edges with midpoint diamonds, inline legend).
- **ID1–ID5 Site Sync, SDP-over-QR & Browser Verification (`f3607d9`):** Synced `site/index.html` to ID1–ID5 + Audit Prep (`WIRE-FORMAT.md`, `test:fuzz`, 175 checks); added serverless SDP-over-QR (`site/lib/sdp-qr.mjs`, `KF2SDP:` single-frame + fountain fallback, `Show/Scan offer/answer QR` in `site/pollinate.html`, 3.5 s ICE-gathering cap in `site/lib/webrtc-transport.mjs`, documented in `site/lib/TRANSPORTS.md`); added Playwright browser & SVG geometry regression suite `test/site-browser.mjs` (`npm run test:site` in `package.json`).

### Recently landed on `main` (2026-12-06 — Audit Prep & CI Hardening, commit `fba3f11`)

- **Audit Prep, Unified Wire Spec, Fuzz Suite & CI Gates (`fba3f11`):** Refreshed `CRYPTO-INVENTORY.md` to full suite v2; created `WIRE-FORMAT.md` (added to `package.json` `"files"`, `README.md`, `tunnel/PRODUCTION-GATES.md`); added deterministic fuzz/property suite `test/fuzz-properties.mjs` (`npm run test:fuzz`, 43 checks, `test/run.mjs` §21); hardened `ratchet.mjs` `ratchetDecrypt()` against non-integer/negative/stale replay counters and pre-AEAD `st.skipped` deletion (`RATCHET-DESIGN.md` §5); wired zero-dep pollination tests into `test/run.mjs` §22 and added `test:net` + `fips:check && test:fips` to `.github/workflows/test.yml`.

### Recently landed on `main` (2026-12-06 — ID0–ID5, commits `a6a4fe7`..`a91ca8a`)

- **ID5 — Revocation Certificates, Dual-Signed Key Rotation & Local Fail-Closed CRL (`a91ca8a`; completes ID0–ID5):** Added ID5 constants (`ID_REVOKE_KIND`, `ID_REVOKE_PURPOSE`, `ID_REVOKE_MAX_BYTES` 32 KiB, `REVOCATION_REASONS`, `ID_ROTATE_KIND`, `ID_ROTATE_OLD_PURPOSE`, `ID_ROTATE_NEW_PURPOSE`, `ID_ROTATE_MAX_BYTES` 64 KiB, `CRL_VERSION`, `CRL_KIND`, `CRL_MAX_BYTES` 2 MiB) and pure API (`validateRevocationReason`, `validateRotateReason`, `createRevocationCert`, `verifyRevocationCert`, `createRotationCert`, `verifyRotationCert`, `createCrl`, `parseCrl`, `serializeCrl`, `loadCrl`, `saveCrl`, `importRevocation`, `getRevocationEntry`, `isFingerprintRevoked`, `isFingerprintCompromised`, `createRevocationChecker`, `listRevocations`, `rotateTrustedPeer`, plus CRL + rotation support in `verifyIdentityCard`, `inspectIdentityCard`, `trustPeer`, `listTrustedPeers`) to `identity.mjs` (`keyflower/v2/id-revoke\n`, role-separated `keyflower/v2/id-rotate-old\n` + `keyflower/v2/id-rotate-new\n` enforcing `oldIdentity !== newIdentity`, self-authenticating `0600` atomic `revoked.json` that re-verifies every tombstone signature on load and never downgrades `"compromised"` entries); wired `kf id revoke [--prepare]` (`0600` offline safekeeping / `0644` published), `kf id rotate`, `kf id verify-rotation`, `kf id crl import|list|check|verify`, `kf id trust --rotation` (with card or cardless, without `--force`), and fail-closed local CRL precedence across `kf id verify`, `kf id verify-proof`, `kf id inspect`, `kf id trust`, `kf id list`, `kf pollinate`, `kf chat start`, `kf live`, `kf tunnel`, `kf mcp`, and `kf garden link` in `cli.mjs`; added `retireInGarden(..., { emitRevocation, revocationReason })` / `kf garden retire <plot> --emit-revocation <file>` and `openGardenTunnelEndpoint(..., { isRevoked })` in `garden.mjs`; extended `test/id-pinning.mjs` (+141 checks -> 552 default / 542 CNSA-only, wired into `test/run.mjs` §20) and updated `CRYPTO.md` §13 & `README.md`.

### Recently landed on `main` (2026-12-05 — L7, commit `14ee395`)

- **Per-plot passphrases & isolated endpoint links (`session.mjs`, `garden.mjs`, `cli.mjs`):** Added `mode: "endpoint"` to `sealEdge`/`openEdge` (`kf2edge:` envelope holding only one plot's `ownPrekey` + `sharedRoot` + peer's public signed `peerBundle`), `resolvePassphrase`, `ownPassphrase` manifest flag, `kf garden plant --own-passphrase`, `KEYFLOWER_PLOT_PASSPHRASE_<PLOT>`, and `kf garden passwd <plot>`.
- **Garden-backed `kf tunnel` & `kf mcp` endpoints (`garden.mjs`, `tunnel/mcp-bridge.mjs`, `cli.mjs`):** Added `deriveGardenTunnelRoot` (HKDF-SHA384 `"keyflower/garden-tunnel/v1"` + `edge:<id>`), `openGardenTunnelEndpoint`, and `--garden DIR --plot A --peer B` with automatic ML-DSA-87 peer pinning and `0600` sessions under `<garden>/sessions/`.
- **Live deny-by-default MCP policy sync (`tunnel/mcp-policy.mjs`, `garden.mjs`, `cli.mjs`):** Added `loadLivePolicyFile`, `kf garden policy show|grant|revoke|sync`, and automatic live revocation on `kf garden retire`; verified by `test/l7-garden-tunnel.mjs` (`npm run test:l7`, 55 checks, wired into `test/run.mjs` §19).

## 🌸 Hidden bouquets: semantic steganography milestones (planned 2026-12-23)

Source of truth: `STEGO-PLAN.md` (design, threat model, decisions, done-when per
milestone). One branch per milestone (`stego/s1`, ...), no new runtime dependency,
no em dashes, preview/noindex until S7.

- [x] **S0: Plan + wiki page.** `STEGO-PLAN.md`, wiki `hidden-bouquets`, `test:wiki` §11. Shipped to `main` 2026-12-23.
- [x] **S1: Generic core + bouquet pack.** DONE 2026-12-23 (`3f6810f` inventory + roulette core, `fe8ca7a` slot grammar + stall encoder/decoder; `test:stego` 49). D1 live switch moved to S3.
- [x] **S2: Envelope.** DONE 2026-12-23 (`fb7b8b0`; F6 column parity + two check-value copies, F7 random pad, F5 decided as D13).
- [x] **S3: Composition renderer.** DONE 2026-12-23 on `stego/s3` (D13 size rule, composition mode, stills, stall grid, PNG, flower market view, D1 switch; `test:stego` 87, `test:stego-browser` 16, `test:l5` 83).
- [x] **S4: Exact reader.** DONE 2026-12-24. Original note: Reader built and safe (never guesses), recall not yet at the done-when; next = exact cell extraction, per-stem checks, soak. Details in START HERE.
- [x] **S5: Robust reader, go/no-go.** GO 2026-12-25. Original note: JPEG 90/75/60, 75%/50% downscale, screenshots; ship lossless-only on no-go.
- [x] **S6: CLI, portal, MCP.** DONE 2026-12-26 (PR #8; rules finished in the 0.4.0 branch). Original note: `kf bouquet hide|reveal|capacity`, `setup/hidden-bouquet.html`, `bouquet_hide`/`bouquet_reveal`.
- [ ] **S7: Steganalysis + hardening.** Built (PR #9); the long soak passed 2026-12-27; Justin's review of the limits is open. Original note: Distinguishers at chance, reader fuzzing, page goes live.

## 📚 Wiki + setup portal milestones (planned 2026-12-21)

Source of truth for *what* moves where: `SITE-WIKI-SPLIT.md`. These milestones
say *in what order*, and when each is done. Rules for every milestone: one
branch per milestone (`wiki/w0`, `wiki/w1`, ...), no em dashes, no new runtime
dependency, `npm run test:site` stays green, and **nothing is deleted from the
marketing pages before W7** (copy, don't cut, so no content is ever lost).

Phase map: **P1 = W0 to W6** (build wiki + portal, copy content in),
**P2 = W7 to W8** (plain-language marketing rewrite), **P3 = W9** (tests +
SEO flip). W1 to W5 are independent of each other once W0 lands.

- [x] **W0: Wiki engine + skeleton.** ✅ SHIPPED 2026-12-21 on branch `wiki/w0` (see "W0 landed" note below the list). `scripts/build-wiki.mjs`, zero-dep: a
  small markdown → HTML converter covering what the repo docs actually use
  (headings with anchors, paragraphs, lists, tables, fenced code, inline code,
  links, bold/italic), wrapped in a wiki page template that reuses
  `site/brand.css` + `site/kf-page.css`, with a left nav built from a manifest
  (`wiki/manifest.json`: slug, title, source file, section). Output to
  `site/wiki/` (committed, so Netlify needs no build step, matching today's
  `publish = "site"`). Add `npm run wiki:build` and a `wiki:check` that fails
  if `site/wiki/` is stale versus its sources. Stub every page from the
  SITE-WIKI-SPLIT wiki tree with a "coming soon" body so the nav is complete.
  Add a "Docs" link to the marketing nav + footer. **Done when:** `/wiki/`
  renders on a local serve with the full nav, every stub resolves, internal
  `.md` links between repo docs are rewritten to wiki URLs, `wiki:check`
  passes, `test:site` green.
  - **W0 landed (2026-12-21):** `scripts/wiki-md.mjs` (zero-dep converter:
    front matter, ATX headings with GitHub-compatible anchors, nested/ordered/task
    lists, GFM tables incl. alignment + escaped pipes, fenced + indented code,
    blockquotes, hr, links/images/autolinks, bold/italic/strike; raw HTML is
    always escaped) + `scripts/build-wiki.mjs` (build / `--check`, manifest
    validation, link homes, masthead + footer lifted from `site/index.html` so a
    nav change shows up as a stale wiki). `wiki/manifest.json` = all 33 pages of
    the SITE-WIKI-SPLIT tree, every one `status: "stub"` with a coming-soon body
    that links its source docs on GitHub + where it lives on the site today;
    module pages `noindex`. `site/wiki.css` = reading layout (sticky side nav,
    `<details>` Wiki menu on phones, scrollable tables, Copy buttons on code via
    kf-page.js, pager). Docs link added to masthead + footer of all 9 marketing
    pages. New gates: `npm run test:wiki` (70 checks: converter cases, all repo
    docs render with headings/tables intact, link rewriting, manifest covers the
    tree, deterministic build, every relative link resolves, no em dashes, a
    flipped-to-live page renders + flags stale) and `npm run wiki:check`, both in
    CI; `test:site` section 7 (wiki) + wiki pages in the phone loop, 111 checks.
  - **How to make a page real (W1 onward):** set its `status` to `"live"` in
    `wiki/manifest.json` (and add/adjust `sources`; a hand-written page goes in
    `wiki/pages/<slug>.md`), run `npm run wiki:build`, commit `site/wiki/`. One
    source: its H1 is dropped (the page title is the H1). Several: each source's
    headings shift down one level. A doc linked from another doc resolves to its
    home page; a doc claimed by two pages needs a `homes` entry (CRYPTO.md →
    audit-pack is already set).
  - **W1 watch-out: the source docs contain em dashes** (e.g. RATCHET-DESIGN.md),
    and `test:wiki` fails on any em dash in `site/wiki/`. Rewrite them in the
    source docs (commas, per house rule) as each page goes live, rather than
    adding a silent replace in the converter.
  - **Flake seen once:** `test:site` "garden.html Pulse migration highlights
    active edges" (pulseCount=0) failed on one run, passed on the next two;
    timing-sensitive, predates W0.
- [x] **W1: Security + crypto pages from existing docs.** ✅ SHIPPED 2026-12-21 on branch `wiki/w1` (see "W1 landed" below). Wire real sources:
  `Cryptography at a glance` ← CRYPTO-INVENTORY.md + landing spec bar;
  `Wire format` ← WIRE-FORMAT.md; `Audit pack` ← CRYPTO.md +
  tunnel/PRODUCTION-GATES.md; `Encrypted chat & the ratchet` ←
  RATCHET-DESIGN.md; `Identity` ← ID-DESIGN.md. New merged page
  `Security model & limits` = every "Honest boundaries" list from all nine
  marketing pages, deduped, grouped (protocol / endpoints / metadata / relays /
  identity / files / modules). `CNSA 2.0 & FIPS status` ← landing CNSA copy +
  `scripts/fips-check.mjs` behaviour. **Done when:** those 7 pages are real,
  every boundary bullet on the site appears on the merged page.
  - **W1 landed (2026-12-21):** 7 pages live. Straight from repo docs:
    `wire-format` (WIRE-FORMAT.md), `encrypted-chat` (RATCHET-DESIGN.md),
    `identity` (ID-DESIGN.md), `audit-pack` (CRYPTO.md +
    tunnel/PRODUCTION-GATES.md). Hand-written in `wiki/pages/`:
    `cryptography.md` (plain intro + spec table, then CRYPTO-INVENTORY.md as a
    second source), `cnsa-fips.md` (CNSA vs FIPS table, suite, enforcement,
    the three `fips:check` probes, Gate 2 list), `security-model.md` (every
    marketing "Honest boundaries"/"Honest limits" bullet, deduped, grouped
    protocol / endpoints / metadata / relays / agents / identity / files /
    certification / scope / website demos / modules, plus the ratchet doc's
    boundaries and the bouquet + pollinate caveats). All 78 em dashes in the
    six source docs rewritten (colons in headings and list leads, commas
    elsewhere); heading anchors in those docs changed accordingly, nothing in
    the repo linked to the old ones. Engine: TOC falls back to H2 + H3 when a
    page has fewer than three H2s (multi-source pages like audit-pack now get
    one). Tests: `test:wiki` section 6 (W1 pages live, spec table, both audit
    sources, three probes, **security model covers every marketing boundary
    bullet by its bold lead, 25 bullets**: add a bullet to a marketing page
    and this fails until the merged page has it); stub/flip checks now pick
    the first remaining stub dynamically; `test:site` identity check now
    asserts a rendered live page.
- [x] **W2: Concepts pages** ✅ SHIPPED 2026-12-21 on branch `wiki/w2` (see "W2 landed" below) (copied from marketing long-form):
  `Why post-quantum` (landing security section), `The flower metaphor &
  mechanics` (bouquet.html Mechanic 01 to N incl. formulas + the two lessons),
  `Key roles` (bouquet role cards), `Architecture` (landing FIG. 01 + 14
  signing domains), `Gardens & topologies` (garden concepts + agents card 06),
  `Start here` (one-page overview). **Done when:** all six real, each links to
  the matching feature and portal pages.
  - **W2 landed (2026-12-21):** 6 pages live, all hand-written in
    `wiki/pages/` (`index.md` = Start here, `why-post-quantum.md`,
    `flower-mechanics.md`, `key-roles.md`, `architecture.md`, `gardens.md`),
    each ending in a "Where next" block that links its feature pages and a
    hands-on page (today `../bouquet.html` / `../garden.html` /
    `../pollinate.html`; repoint to `setup/...` in W6). Facts were checked
    against code, not only copied: grow/plant/pollinate formulas match
    `keyflower.mjs` (`ratchet/<n+1>` label, `root ‖ tap` ikm, genome digest
    salt; shared root = HKDF over sorted SHA-384 body digests), pollen is
    described as a **secret** (CRYPTO.md §8: whoever holds both grains derives
    the root), 14 shipped + 5 preview = 19 signature domains per ID-DESIGN.md
    §3, topologies incl. `none` per `garden-view.mjs`. **Marketing fix:**
    `site/bouquet.html` Mechanic 02 formulas said `n-1` (subscript minus) and
    the label `keyflower/v2/grow`; now `n+1` and
    `HKDF-SHA384(rootₙ ‖ tap, genome, "keyflower/v2/ratchet/n+1")`. Engine: a
    hand-written page can link a sibling wiki page by slug (`relay.md`) even
    while it is a stub (`makeResolver`, unknown slugs still flagged broken).
    Tests: `test:wiki` section 2 (+2 sibling-link cases) and new section 7
    (W2 pages live, each links >=1 feature page + >=1 hands-on page, six
    mechanics + both lessons, grow formula steps n+1 and matches `grow()`,
    pollen-is-secret wording, four roles, domain count derived from
    ID-DESIGN.md = 14, four planes, four topologies, Start here keeps the wiki
    map + limits): 94 checks.
- [x] **W3: Feature pages** ✅ SHIPPED + DEPLOYED 2026-12-21 (`main` @ `f33286a`, see "W3 landed" below). (the mechanism text behind each marketing card):
  `Keys & files`, `Hardware binding` (TPM), `Living keys`, `Key health`
  (view tag + cryptoperiod), `Pairing transports` (QR fountain / LAN / sound /
  USB comparison from files 04 + pollinate "Which transport?"), `Agent tunnels`
  (agents 01 to 05: sockets, 3-message handshake, `--room auto`, reliable
  framing, `MAX_SKIP`, `kf2ckpt:`), `Tool policy reference` (policy.json
  schema), `Relay` (relay/README.md, Docker, Fly.io, `--auth-token`).
  **Done when:** every "How it works" card on agents/identity/files/bouquet
  has its full technical text on a wiki page.
  - **W3 landed (2026-12-21):** all 8 Features pages live. Hand-written in
    `wiki/pages/`: `keys-and-files`, `hardware-binding`, `living-keys`,
    `key-health`, `tool-policy`. Doc-backed, as intro + repo doc + a
    `<slug>-next.md` tail (so each page still ends with "Where next"):
    `pairing-transports` (+ `site/lib/TRANSPORTS.md`), `agent-tunnels`
    (+ `tunnel/README.md`), `relay` (+ `relay/README.md`). The done-when check
    also needed CLI intros on two W1 pages: `encrypted-chat` (`kf chat ...`
    table, + RATCHET-DESIGN.md) and `identity` (ID1 to ID5 command table,
    + ID-DESIGN.md). Em dashes stripped from TRANSPORTS.md (17) + tunnel/README.md (4).
    `test:wiki` section 8 (25 checks, gate now 119): every W3 page ends with
    "Where next" linking feature + hands-on pages; **done-when**: every `<code>`
    term in every card on agents/identity/files + bouquet role cards, mechanics
    and L5 block (134 terms; `a|b` commands expanded, formulas skipped since
    section 7 pins them) appears on a live wiki page; both policy examples run
    through `createMcpPolicy`; page numbers vs code (PBKDF2 600,000, 365-day
    cryptoperiod + wilting thresholds, MAX_SKIP 1,024, kf live defaults);
    pollen-secrecy wording. Gates (Node 24): test:wiki 119/119, wiki:check ok,
    test:site 111/111, root npm test 203/203, and `KEYFLOWER_HW=tpm2 npm run
    test:hw` 14/14 on this machine's real TPM 2.0 (ecc384:aes256cfb / sha384).
  - **W3 findings fixed (verify-against-code, like W2):**
    1. **Pollen secrecy over transports (security wording).** `site/lib/TRANSPORTS.md`
       said a transport "never has to be trusted, it only has to move bytes",
       and `pollinate.html` said the transports "change nothing about
       security". Wrong: `deriveSharedRoot` uses only the two pollen bodies, so
       anyone who records both grains (films the QR, records the sound) derives
       the shared root and the shared storage key (`adoptSharedStorageKey`).
       Chat / tunnel / migration sessions stay safe (fresh ML-KEM-1024 on top).
       Rewrote TRANSPORTS.md "The one idea", one sentence on pollinate.html and
       files.html card 04 ("There is no key exchange on the wire to record" was
       misleading). Still open: is a passive grain recorder worth a protocol
       fix (e.g. fold an ML-KEM step into pollinate so the root is not a pure
       function of the grains)? Design question for Justin, not done.
    2. **agents.html policy example refused every real MCP client**: its
       `methods` lacked `initialize` / `notifications/initialized` / `ping`, so
       the session failed before `tools/list`. Added them (section 8 runs it).
    3. bouquet.html message-key label said `keyflower/v2/msg/…`; code is
       `keyflower/v2/msgkey` (`messageKey` in keyflower.mjs). Fixed.
    4. **Engine bug:** `build-wiki.mjs` decided whether a multi-source file had an
       H1 with `/^#\s/m`, so a `# comment` in a bash block demoted a whole intro
       to H3. New exported `hasH1()` ignores fenced code; W1 pages unchanged.
  - **W7 copy note:** files.html card 01 says `--epoch` files "become
    unreadable after the next rotation"; precisely it is after the next
    `kf grow` (storage-key rotation does not touch them). The wiki page says it
    right; fix the card in the W7 rewrite.
- [x] **W4: Reference pages** ✅ SHIPPED + DEPLOYED 2026-12-22 (`main` @ `5f31004`, see NEXT SESSION PICKUP). `CLI reference` generated from `cli.mjs` help
  output (script, so it never drifts; fold into `wiki:check`), `Library API`
  (the 21 subpaths from llms.txt, one section each), `Glossary` (harvest all
  110 `.term` `data-tip` texts from `site/*.html` by script, dedupe, sort,
  anchor each term), `Benchmarks` (agents table + landing/files proof + how to
  reproduce: `npm test`, `test:fuzz`, `bench:quick`), `Comparisons` (the GPG /
  PGP / age / SSH / mTLS / HSM "what it replaces" lists), `For AI agents`
  (llms.txt + SKILL.md), `Releases & changelog`. **Done when:** CLI page lists
  every `kf` verb, glossary has every tooltip term.
- [x] **W5: Module pages (preview).** ✅ BUILT 2026-12-22 on `wiki/w5` @ `dbb9a61` (merge next session, see NEXT SESSION PICKUP). `Agent Wallet: how it works / status &
  limits / roadmap` ← agent-wallet.html gates + safety table + honest limits +
  M0 to M7 table, AGENT-WALLET-PLAN.md, AGENT-WALLET-THREAT-MODEL.md,
  contracts/WALLET-FUJI-RUNBOOK.md (summary). `Agent Gateway: how it works /
  status & limits` ← agent-gateway.html, ERC3643-AGENT.md,
  contracts/AVALANCHE-L1-MLDSA87.md, contracts/FUJI-RUNBOOK.md (summary).
  Keep the pages `noindex` like their marketing twins. **Done when:** all
  technical text on both marketing pages exists in the wiki.
- [x] **W6: Setup portal `site/setup/`.** (BUILT 2026-12-22 on `wiki/w6`, merge pending Justin's OK; see NEXT SESSION PICKUP) App-like shell (same brand CSS,
  task-list nav, not the reading layout). Guides built from every quick-start
  tab (Install, Plant your first key, Lock it to this computer, Encrypted chat,
  Living keys, Connect two agents, Run your own relay, Multi-tenant garden,
  Identity share/sign/prove/rotate/revoke, Agent Gateway setup, Check your
  install). Move the tools: `pollinate.html` → `setup/pair.html`,
  `garden.html` → `setup/garden.html`, keeping the old URLs working via
  Netlify redirects (`site/_redirects` 301s; **106 references** to these two
  pages exist outside `site/` in docs and scripts, plus test paths, so update
  or redirect them all). New `Tool policy builder` (form that writes
  `policy.json`, client-side only, no crypto in the browser). **Done when:**
  every command block on the marketing site exists in the portal, both tools
  work at the new paths, old URLs redirect, `test:site` updated for new paths
  and green.
- [x] **W7: Plain-language rewrite: landing, agents, identity, files.** (BUILT 2026-12-22 on `wiki/w7`, waiting on Justin's copy review + the merge hold; see NEXT SESSION PICKUP)
  Apply SITE-WIKI-SPLIT page maps: plain hero/cards/limits, acronym budget
  (5 or fewer: AI, QR, MCP explained once), no commands, flags, file names,
  file modes, module names or milestone codes; each card ends in "Learn how
  it works →" (wiki) and/or "Set it up →" (portal). Tooltips cut to only the
  survivors. Plain `<title>` + meta descriptions. **Done when:** a grep of the
  four pages finds no `kf `, no `--`, no `.mjs`, no `0600`, no `ID1`/`L1`-style
  codes; Justin eyeballs the copy (human gate).
- [x] **W8: Plain-language rewrite: mechanics, Agent Wallet, Agent Gateway.** (BUILT 2026-12-22 on `wiki/w8`, waiting on Justin's copy review + the merge hold; see NEXT SESSION PICKUP)
  Mechanics keeps the bouquet + slider + six plain steps, long form removed;
  Wallet/Gateway keep problem / rule / use cases / what it is not / 3-bullet
  limits with one "preview" line. **Done when:** same grep as W7 passes on
  these pages; Justin eyeballs.
- [x] **W9: Flip tests + SEO + machine docs.** Move the technical assertions
  in `test/site-browser.mjs` (`kf pair`, `MAX_SKIP`, `ID1-ID5`, `revoked.json`,
  `*.kfsig`, `--epoch`, `WIRE-FORMAT.md`, `test:fuzz`, `14 domains`, tooltip
  minimums 10/6/10) to the matching wiki/portal pages; add marketing
  plain-language checks (no commands, no flags, acronym count within budget,
  no em dashes). Point `site/llms.txt` + `site/SKILL.md` + README at the wiki
  and portal; add wiki/portal pages to the sitemap if one exists (else add
  one). **Done when:** `test:site` green with the new checks, pushed, live
  deploy eyeballed (human gate).

## 🔧 Docs & hardening pass (2026-12-05) — `improvements/` reconciled

Worked the `improvements/` review notes into the tree as six milestones; the full
gate stays green (108 checks; 98 CNSA-only) and all KAT vectors are byte-identical.

- **M1 — README dev-forward rewrite.** Leads with concrete engineering (native
  ML-KEM-1024 / ML-DSA-87 / HKDF-SHA384 / AES-256-GCM) before the metaphor; adds a
  metaphor→crypto→"what provides security" translation table; drops the
  "no public-key trapdoor anywhere" overstatement for three precise PQ pillars;
  tightens a "Threat model & non-goals" block; promotes the 3-command
  reproducible-proof box to the top.
- **M2 — CRYPTO.md alignment.** Opening now scopes `keyflower.mjs` **and**
  `ratchet.mjs`; §1 reframed as metaphor-vs-vetted-primitives (was HKDF-SHA256 /
  scrypt only); §4 rewritten to the three-pillar framing + accurate hybrid
  concatenation wording; fixed a stale "ML-KEM-768 by default" line in §7.
- **M3 — RATCHET-DESIGN.md + headers.** §5 replaced with a full "Honest Caveats &
  Threat Boundaries" section (now the source of truth the README/CRYPTO derive
  from); §6 marks CLI wiring / on-disk sessions / hybrid as shipped, not
  follow-ups; `keyflower.mjs` header no longer claims "no public-key step" (v2 has
  ML-DSA-87 signed pollen + ML-KEM ratchet).
- **M4 — atomic saves (NEW).** Extracted `writeAtomic(file,data,mode=0o600)` in
  `cli.mjs` (temp-file + `renameSync`, unlink-on-error, pid-stamped temp name);
  `saveFlower` / `saveSession` and `reseal` all use it, so a crash never truncates
  a flower or a live ratchet session.
- **M5 — ratchet hardening (NEW).** `ratchetEncrypt` now rejects a non
  string/Buffer/Uint8Array plaintext (TypeError, no silent `Buffer.from`
  coercion); added self-test §10 (a late chain-1 message still decrypts from the
  skipped-key cache after a direction change into chain 2) and §11 (plaintext
  guard). MAX_SKIP pre-AEAD behavior is now documented in RATCHET-DESIGN §5.
- **M6 — crypto/sim gotchas (NEW).** `canonical()` is now injective — it refuses
  values JSON can't faithfully round-trip (undefined, non-finite numbers, bigint,
  non-plain objects like Buffers/typed arrays) so signed/hashed bytes are always
  well-defined; byte-identical for every real input (signatures + KATs unchanged).
  `suite(undefined)→v1` contract documented as parse-only. `src/world.js`
  `buildNeighborIndex()` now wraps the bucket cell the same way `neighborsOf()`
  does, and `neighborsOf()` caps its scan ring at half-grid to avoid toroidal
  double-visits (both no-ops for in-bounds coords / normal radii).

`improvements/` kept as the review record (the empty `Untitled Document` is cruft,
safe to delete).

### Open follow-ups from the review notes (deferred, not bugs)

None of these are defects in shipped crypto — they are optional hardening or
0-bit-mixer sim cleanups. Grouped by value.

**Crypto / ratchet — optional hardening (CLOSED 2026-12-05)**

- [x] **Nonce length/type assert in `seal`/`open`** (`src/suite.mjs`). Added
  `assertNonce()` enforcing a 12-byte `Buffer`/`Uint8Array` in both `seal()` and
  `open()` (covered by `ratchet.mjs` self-test §12).
- [x] **Per-receiving-chain scoping of the skipped-key cache** (`ratchet.mjs`).
  Added `pruneSkippedChains()` (`MAX_SKIP_CHAINS = 4`) + zeroing of evicted keys
  in `skipRecv()` / `recvStep()` (covered by `ratchet.mjs` self-test §10 + §12).

**Simulation engine — WON'T FIX here, by design (genome = 0-bit mixer)**

Reclassified 2026-12-22 (backlog review): KEYflower takes its secrets from the entropy taps, not the sim trajectory, so none of these affect the crypto, and changing the vendored sim would break the byte-identical KAT vectors. Left as `[-]` observations; fix them upstream in `~/field-sim` if the sim itself needs them.

- [-] **RNG draw-order coupling between `Field` and `World`** — determinism is
  fragile if particle count/replication order/spatial-query order changes; both
  draw from the same PRNG stream. (`improvements/gotchas`)
- [-] **`step()` in-place mutation order** (`src/world.js`) — the §7b energy-
  sharing cascade is iteration-order dependent, and the §7c budding loop uses
  `break` on `maxPop` rather than `continue`. (`improvements/gotchas`)
- [-] **`championRecord()` stores a full `cfg` snapshot** (`src/checkpoint.js`) —
  guard against a stale `cfg` silently overriding a target dish's config on
  re-import into a different regime. (`improvements/gotchas`)
- [-] **`revive()` resets `rng: makeRng(p.seed)`** without fast-forwarding past
  `generation` ticks (`keyflower.mjs`) — benign for crypto (secrets come from the
  entropy taps, not the RNG trajectory), but the restored RNG state doesn't match
  a never-pressed flower. (`improvements/gotchas2`)
- [-] **`rng.js` Box-Muller `spare` shared state** — don't share one `makeRng`
  instance across independent subsystems if isolated streams are wanted.
  (`improvements/gotchas`, observation only)

**Resolved / by-design during this pass — no action needed (recorded for closure)**

- Session field completeness — VERIFIED: `session.mjs` serialize/deserialize round-
  trips every ratchet field (`sendCt`, `sendDhPub`, `needSendStep`, `PN`, `Ns`,
  `Nr`, `peerDhPubWire`, `hybrid`, `self.dh`, `peerPrekeyPriv`), so persisted
  sessions don't desync. The `cloneState`-subset caveat in `improvements/ratchet`
  #3 applied only to the in-memory compromise demo, not to disk persistence.
- `MAX_SKIP` pre-AEAD chain advance — DOCUMENTED in RATCHET-DESIGN §5 (bounded
  CPU/memory DoS surface, not a confidentiality break).
- `guard.mjs` `process.exit` on import — INTENTIONAL for entry points; libraries
  import `assertRuntime()` (throws) instead, so they never kill a test runner.
- `runtime.mjs` one-time keypair generation on first probe, and `kf chat live`
  multi-line-JSON handling — EXPECTED behavior, no change.
- `suite(undefined) → v1` — INTENTIONAL (parse-only for unmarked legacy data); now
  documented at the function so new material always passes an explicit suite id.


A software-PUF keystore you grow like a flower: the artificial-life field-sim's
ever-evolving genome used as **symmetric, post-quantum key material**. Vetted
primitives only — suite v2 uses only CNSA 2.0 algorithms (AES-256-GCM, SHA-384 /
HKDF-SHA384, ML-KEM-1024, ML-DSA-87, PBKDF2-HMAC-SHA384); suite v1 (HKDF-SHA256
+ scrypt) stays readable; post-quantum **because
symmetric** (no Shor-breakable DH/ECC trapdoor), NOT because "physical" — it's a
copyable file, so a **keyfile threat model**.

- **Location:** `/home/nah/keyflower` — standalone, zero-build, ES modules.
- **Run:** `npm test` → full gate (agility + library + ratchet + KATs + whole CLI
  incl. chat + hybrid + live REPL + FIPS readiness, 107 checks; `npm run
  test:cnsa-only` = 97 in CNSA-only mode, all green); `node keyflower.mjs` runs
  just the library self-test. `npm run fips:check` runs the M6 readiness probes;
  `npm run test:fips` runs the gate under a FIPS provider (SKIPPED if none).
- **Repo:** `justin-harvey/KEYflower`, **PUBLIC** (live site `https://keyf1ower.netlify.app/`, npm `keyflower@0.3.1`). *(Historical note from 2026-12-04: initially private through `eddc0eb` covering CNSA 2.0 M0–M6, `kf chat`, X25519+ML-KEM hybrid, `kf chat live`, FIPS readiness, and release keygen.)*
- Spun out of the field sim (`~/field-sim`, repo `justin-harvey/galapa-git`) on
  2026-12-02, renamed from the old "PUF companion" to the botanical KEYflower.

## ⏯ Resume here (next session)

**CNSA 2.0 milestones M0–M5 landed on branch `cnsa2` (2026-12-03)**, after NSA's
Dec 2, 2026 advisory to move to post-quantum crypto now. New flowers are suite
v2; `src/suite.mjs` is the only file that names an algorithm (`npm test`
enforces it); `kf migrate` + `kf reseal` upgrade v1 flowers and files; pollen,
prekeys and releases are signed with ML-DSA-87. Node 24+ is now required.
Still open: M6 on a real FIPS host (the readiness tooling now exists — `npm run
fips:check` / `npm run test:fips`, see "Open follow-ups" §1) and third-party
review. The **project release key is now generated (2026-12-04)** and the
`release:sign`→`release:verify` path is verified end-to-end — see "Open
follow-ups" §1.

**`kf chat` SESSION TRANSPORT SHIPPED (2026-12-03), on top of the CNSA 2.0 line.**
The ML-KEM double ratchet is now a persisted, one-message-per-invocation CLI
transport between two already-pollinated flowers (shared `rootKey` = the ratchet
`sharedRoot`). Verbs: `kf chat start --role initiator|responder`, `kf chat send`,
`kf chat recv`.
- A v2 responder's `--invite` is the suite's **ML-DSA-87-signed `prekeyBundle`**
  (`{v,prekey,identity,sig}`); the initiator calls `initInitiator`, which verifies
  the signature, and `--expect <fingerprint>` pins the signer (reuses
  `identityFingerprint`). So the first KEM step is bound to the pollinated peer —
  this is exactly the "sign the invite with ML-DSA" ask, done via the existing
  suite machinery rather than a second scheme. v1 falls back to an unsigned invite.
- New **`session.mjs`** presses the live ratchet session to disk: KEM KeyObjects →
  DER wire (suite `pubToWire`/`privToWire`), Buffers → hex, skipped-key Map →
  array, sealed with the **same suite envelope as `backup()`** (v2 = PBKDF2-SHA384
  + AES-256-GCM, authenticated `{v,kdf}` header, mode 0600 / dir 0700). It names no
  algorithm and imports no `node:crypto` (agility check now covers it too).
- CLI base64-wraps payloads so the ratchet's utf8 contract is binary-safe;
  `ratchet.mjs` and `keyflower.mjs` were NOT modified for this.
- Gate +14 chat checks (now 81): signed-invite shape, 0600 perms, wrong/right
  `--expect`, a prekey altered under the signature is refused, responder-can't-
  send-first, a two-message same-chain round-trip persisted across invocations, a
  direction-change KEM step, consumed-key replay rejection, binary pipe.
- **`kf chat live` SHIPPED (2026-12-04):** a long-lived REPL that holds ONE session
  in memory and advances the ratchet line by line, so a conversation no longer
  costs a process per message. A typed line is encrypted and the wire printed to
  stdout (relay over any channel); a wire line pasted/piped in is decrypted and the
  plaintext printed to stdout — distinguished by `looksLikeWire` (single-line JSON
  with a `header`), with `:send`/`:recv` overrides and `:q` to quit. Human notes go
  to stderr so stdout stays a clean one-line-per-message stream you can pipe. It
  re-seals the session to disk after every step (same trade-off as `send`/`recv`),
  so `live` interoperates with the one-shot verbs and a crash can't desync the
  ratchet. Transport stays channel-agnostic (no socket/network baked in — pipe it
  over ssh/nc/a file). Gate +8 (§10): multi-message in one process both ways,
  out-of-order delivery over the REPL (skipped-key cache), and a live direction
  change. ***Local REPL only*** — no network socket (deliberate), still single
  conversation / single device.
- **Still a first cut** (honest): single conversation, single device; the session
  file escrows the live root (same trade-off as a flower backup); inherits the
  ratchet's "known pattern, NOT audited" caveat.

The CLI, the self-healing KEM double ratchet, the full CNSA 2.0 suite, and the
`kf chat` transport have all shipped and are on `main`. Genome-informed displayed
artwork stays explicitly DEFERRED (it reads the same `serializeGenome` state and
changes no crypto). Full per-feature detail is in the "Done" section below; the
pre-CNSA entries there (ML-KEM-768, scrypt, 27/41-check gate, the pre-signing
ratchet) are HISTORICAL — suite v2 (ML-KEM-1024 + ML-DSA-87 + PBKDF2-SHA384) is
the default now.

**Open follow-ups (all non-blocking):**

1. **CNSA 2.0 tail:** third-party review remains the one human-only gap. The
   **project release key is now generated (2026-12-04)** — ML-DSA-87, fingerprint
   `680a 0f7f 69bb 4eed e915 0897 aa83 d085`; `keys/release.pub` is committed, the
   private half lives offline at `~/Claudia/keyflower-internal-docs/release.key`
   (mode 0600, outside the repo, seed-form). The full `release:sign`→`release:verify`
   path was exercised end-to-end against a real `npm pack` tarball, with tamper and
   wrong-signer both correctly rejected; only *publishing* a signed artifact with a
   tagged release is left. **M6 FIPS
   readiness is now tooled** (2026-12-04): `npm run fips:check` runs the §M6
   checklist as three probes (FIPS-mode status, ML-KEM-1024 + ML-DSA-87 usable
   under the active provider, externally-supplied AES-GCM IV per FIPS 140-3 IG
   C.H), `npm run test:fips` runs the whole gate under `--force-fips` and SKIPs
   cleanly where no provider is linked, and `npm test` §11 keeps both honest.
   What remains for M6 is a real FIPS host: run `fips:check`/`test:fips` there,
   confirm the provider's CMVP boundary covers ML-KEM/ML-DSA, and resolve the
   external-IV question. Validation itself is OpenSSL's, not KEYflower's.
2. **`kf chat` depth (remaining):** a networked session (socket/WebSocket) and
   multi-device. The long-lived session loop + out-of-order-over-the-CLI are DONE
   (`kf chat live`, §10); what's left is deliberately out of scope for the
   channel-agnostic design and would bake in a transport + add surface.
3. **`pollinate` via QR + BLE** — see the dedicated section below. No longer a
   "small CLI item": a pollen grain is ~23 KB, which no single QR code can hold,
   so this is a browser-side transport tool, not a CLI flag.

## QR + BLE pollination (planned 2026-12-04)

Pollen exchange is already transport-independent ("out-of-band pollen exchange,
no DH"), so QR and BLE are just two transport *skins* over the same signed grain,
exactly the way FIDO treats BLE as a transport for a transport-independent
credential. The crypto does not change; only how the two grains meet.

**The sizing fact that shapes everything:** a v2 pollen grain is ~23 KB of JSON
(genome 13.3 KB + ML-DSA-87 identity pubkey 3.5 KB + ML-DSA-87 sig 6.2 KB;
gzip -9 ≈ 14.7 KB). A single QR code tops out near 2,953 bytes (v40, binary,
ECC-L) and far less at phone-scannable density. So **one QR code is impossible —
~5+ frames minimum** → animated/chunked QR is mandatory. These sizes are inherent
to post-quantum material (the sig/pubkey are ~10 KB of incompressible random bytes).

**Decisions already made (2026-12-04):**
- QR/BLE live in a **browser tool** (`site/pollinate.html`), NOT the Node CLI. The
  CLI has no camera and Node has no built-in Bluetooth; CLI-native BLE would need a
  native module and break the zero-dep package. So "CLI or desktop" means *open the
  page on desktop Chrome*, which can use Web Bluetooth. **The `keyflower` npm
  package stays zero-dep**; any QR lib is loaded in-browser only, isolated to the page.
- Two transports, by capability:

  | Transport | Works on | Role |
  |-----------|----------|------|
  | BLE (Web Bluetooth) | Desktop Chrome ↔ Android, Android ↔ Android | Primary — 23 KB clean, bidirectional, one pairing |
  | Animated QR | Any camera incl. iOS, offline, any browser | Universal fallback — multi-frame, slower |
  | File / paste / stdin | CLI, everything | Base case — already shipped (Phase 0) |

  Web Bluetooth is **Chromium-only**: no Firefox, no iOS/Safari. iPhones always
  fall back to QR. That split is *why* both transports exist.

**Phases:**
- **Phase 0 (core, in-repo, zero-dep): DONE** (commit 1c7d6b3) — `kf pollen -o -`
  streams the grain to stdout (status/fingerprint → stderr), `kf pollinate --peer -`
  reads stdin, so `kf pollen -o - | kf pollinate --peer -` round-trips.
- **Phase 1: DONE** (commit 64b5cec) — `site/pollinate.html`: two grain slots
  (paste/file), live validation + suite/genome summary, and the fingerprint-confirm
  box (WebCrypto SHA-384, byte-identical to the CLI; verified headless). Match reveals
  a pinned `kf pollinate --expect` command + peer-grain download; mismatch blocks it.
  Transport picker scaffolded (Paste live; QR/BLE disabled) + capability banner.
  Linked from index.html. NOTE: the page does no PQ crypto — signing/root derivation
  stay in the CLI; it is a transport + verification surface only.
- **Phase 2 (QR): DONE** (this session) — `site/lib/qr-transport.mjs` (ours):
  gzip via native `CompressionStream` → base64 → ~25 indexed frames
  (`KF2Q:<seq>:<total>:<b64>`); the reassembler buckets by declared total so a
  stray/foreign QR (even scanned first) never blocks the real grain. Rendering uses
  vendored **qrcode-generator@2.0.4** (`qrcode.mjs`, auto-fit ~v20, ECC-L); scanning
  uses vendored **jsQR@1.4.0** (pure JS → works incl. iOS, not just BarcodeDetector
  browsers). Both committed in `site/lib/` (offline/air-gap; `VENDOR.md` has
  provenance + shasums); the npm package stays zero-dep. UI: a QR tab reveals
  display (cycle your grain) + scan (camera → fills the peer slot → the Phase-1
  confirm flow). Verified headless: protocol round-trips out-of-order/with
  repeats/foreign frames, and all 25 real frames render→jsQR-decode→reassemble
  byte-exact. NOTE: camera decode needs `getUserMedia` (https/localhost + a camera);
  the decode *pipeline* is tested, live camera capture is not.
- **Phase 3 (BLE, where available):** Web Bluetooth GATT — a KEYflower service +
  characteristic, chunked writes with MTU negotiation (BLE packets ~180–512 B);
  require encrypted pairing (BLE Security Mode 1 Level 2/3) as the FIDO-style link
  security, with the grain's ML-DSA-87 sig as the end-to-end integrity check on
  top. Capability-detect `navigator.bluetooth`; hide + steer to QR when absent.
- **Phase 4 (MITM defense — the real risk):** both transports must surface the
  identity fingerprint and force an out-of-band confirm (the web equivalent of
  `--expect`). Without this, any transport is swap-able by a MITM.
- **Phase 5:** docs — transport matrix, the Chromium/iOS limits, "BLE pairing
  secures the link, the grain signature secures the content," and the zero-dep note.

**NEXT SESSION pickup (QR/BLE):**
1. **Live camera-path test — DONE via a fake camera (2026-12-04).** `test/qr-camera.mjs`
   (`npm run test:camera`) drives the REAL scan loop in `pollinate.html`:
   `getUserMedia` → `<video>` → canvas → jsQR → `createReassembler` → the peer slot →
   the WebCrypto fingerprint. Since we can't hold up a phone, Chromium is fed a FAKE
   camera (`--use-file-for-fake-video-capture`) backed by a Y4M that cycles the 25
   real QR frames at scannable density (~97-module QR, 6 px/module in 640×640, each
   frame held 4 video frames @ 20 fps, looped). It plants/uses a real `kf pollen`
   grain, independently derives the expected SHA-384 fingerprint in Node, and asserts
   the scanned peer grain is **byte-identical** and the page's fingerprint **matches**.
   Stable across repeated runs. It SKIPs (exit 0) if `playwright-core` is absent and
   reuses any cached full Chromium under `~/.cache/ms-playwright`; deliberately NOT in
   the zero-dep `npm test` gate (it borrows playwright). The grain round-trips through
   the live video decode + per-rAF capture + out-of-order/looped reassembly, not just
   the pure protocol.
   **Real-device scan VERIFIED 2026-12-04** on an actual phone via `npm run phone-serve`
   (`scripts/phone-serve.mjs` — LAN HTTPS, self-signed cert SAN'd for the LAN IP, since
   a phone on the LAN isn't localhost and `getUserMedia` needs a secure context): laptop
   showed the animated QR (grain loaded via "Load file"), phone read all frames → bar
   filled → fingerprint confirmed → peer pollen downloaded. Two UX fixes fell out
   (commit `279b2b6`): the scan `<video>` was mirrored (`scaleX(-1)`, wrong for the rear
   camera — decode never affected) → removed; and the sender QR was too small/glare-washed
   → canvas 340→560 render, 320→440 display + white padding. Phases 0–4 of QR are now
   real-device-proven. (If a weak camera ever misses frames: slow the 200 ms interval or
   lower `chunkChars`.)
   QR is therefore DONE and real-device-proven (Phases 0–2 shipped, Phase 4 confirm
   gate live, Phase 5 the QR half of the docs). **The next build is BLE.**

### ▶ DECISION 2026-12-04: BLE DROPPED → QR / WebRTC-LAN / GGwave stack

**Phase 3 is no longer BLE.** Web Bluetooth is **central-only** — a browser can be
a GATT *client* but never a *peripheral* — so two browsers both running the page are
both centrals and **pure browser↔browser BLE is impossible with the API**. The
"BLE = primary, bidirectional" row was not buildable as framed, and neither of us
has a GATT peripheral to test a central-only path against. So BLE is dropped.

The replacement transport tier (Justin's call, 2026-12-04), **all over one shared
rateless core**:

| Tier | Transport | Works on | Role |
|------|-----------|----------|------|
| 1 (root/default) | **Animated QR** | any camera incl. iOS, offline | default; already shipped + real-device-proven |
| 2 (when QR impractical) | **WebRTC data channel (LAN)** | any modern browser incl. iOS Safari | fast bidirectional 23 KB on a trusted LAN; needs a signaling handshake (reuse QR/paste, no server) |
| 3 (universal air-gap fallback) | **GGwave acoustic** | speaker + mic, any browser | MFSK over Web Audio; survives no-camera / no-network; needs vendored `ggwave` WASM |
| base | File / paste / stdin | CLI, everything | shipped (Phase 0) |

**Shared rateless core — DONE this session (2026-12-04):** `site/lib/fountain.mjs`
— a pure LT (Luby Transform) fountain codec, transport-neutral, zero-dep, no DOM / no
`node:crypto` / no `CompressionStream` (gzip stays one layer up in the skin). The
sender emits an endless stream of droplets (each an XOR of a random subset of source
blocks, seeded so a droplet carries only its 4-byte seed + 20-byte header + symbol);
the receiver peels the payload once it has collected ~K·(1+ε) droplets — **any**
K·(1+ε), not specific ones. This is the rateless property the acoustic path needs
(GGwave loses whole bursts to a cough/car). CRC-32 of the whole payload is the
stop/reassembly guard; per-packet integrity is the transport's job (QR ECC / GGwave
Reed-Solomon / WebRTC reliable mode); end-to-end authenticity stays the grain's
ML-DSA-87 sig + the Phase-1 fingerprint confirm. Tested headless: `test/fountain.mjs`
(`npm run test:fountain`, 15 checks) — clean round-trip at grain size, a lossy (25%
drop) + reordered + duplicating channel, foreign-stream rejection, K=1 / single-byte
/ exact-multiple degenerate sizes, the CRC guard, and a crc32 KAT. It is zero-dep so
it *could* fold into the main gate; kept standalone like `test:camera` for now.

**▶ STATUS 2026-12-04 (later): steps 1 + 2 DONE + browser-verified + PUSHED (`main` @ `b9740fb`).**
**TRANSPORT STACK COMPLETE (2026-12-04): QR + WebRTC-LAN + GGwave acoustic, all over
one shared fountain core, plus Phase 5 docs — all shipped.** GGwave (step 3) + Phase 5
(the transport matrix) both landed this session. The pollination transport work is done;
remaining items are the non-blocking ones (real-device acoustic optics, a human step;
SDP-over-QR nicety). Added npm scripts: `test:qr-fountain`,
`test:webrtc`, `test:audio`. Full test roster now = `npm test` (108, zero-dep gate) ·
`test:fountain` · `test:qr-fountain` · `test:audio` · `test:camera` (browser) · `test:webrtc`
(browser). The two browser tests reuse the qr-camera playwright/Chromium discovery and skip
cleanly if playwright-core is absent.

1. **Migrate QR onto the fountain core — ✅ DONE + VERIFIED.** New skin
   `site/lib/qr-fountain.mjs` (frame tag `KF2F:`, blockSize 580 ⇒ ~800 base64
   chars/frame = the proven QR density) gzips the grain (shared `site/lib/wire-codec.mjs`,
   which both skins now use), fountain-codes it, and emits an endless droplet stream —
   any ~K droplets decode, so a permanently-missed frame no longer stalls. `pollinate.html`
   ships it (sender = endless `nextFrame()` loop, receiver = `createFountainReassembler`).
   Indexed `qr-transport.mjs` retained as the documented fallback, now also on wire-codec.
   Tests: `test/qr-fountain.mjs` (`npm run test:qr-fountain`, round-trip + 1-in-3
   permanent drop + reorder/dup + foreign-grain + junk) AND the live-browser camera
   loop `test/qr-camera.mjs` re-pointed at the fountain path (real Chromium fake-camera,
   byte-identical grain + matching fingerprint). **Real-phone re-check still welcome**
   but the automated browser camera path is green.
2. **WebRTC LAN skin — ✅ DONE + VERIFIED.** `site/lib/webrtc-transport.mjs`
   (`createOfferer`/`createAnswerer`, `RTCPeerConnection` + reliable ordered datachannel,
   `iceServers:[]`, **non-trickle**: wait for ICE-complete so one ~1–4 KB base64 SDP blob
   each way suffices — no signaling server). Grain moves as gzipped binary chunked under
   16 KB (reliable+ordered, no sequencing). `pollinate.html` has a `#xport-webrtc` panel
   (the dropped-BLE tab repurposed): paste the offer code → answer code → connect; on open
   **both grains cross at once** (full-duplex) into the peer slot + fingerprint-confirm flow.
   Test: `test/webrtc-lan.mjs` (`npm run test:webrtc`) — two real Chromium pages, serverless
   paste handshake, both grains byte-identical + both fingerprints matched. (Chromium hides
   LAN host candidates behind mDNS; the test launches with
   `--disable-features=WebRtcHideLocalIpsWithMdns` so loopback connects with no STUN.)
   Caps banner + copy updated (Bluetooth row gone). SDP-over-QR reuse of the fountain skin
   is a possible later nicety; paste is the shipped signaling surface.

**NEXT (docs only — all three skins shipped):**
3. **GGwave acoustic skin — ✅ DONE + VERIFIED (2026-12-04).** New pure skin
   `site/lib/audio-transport.mjs` over the shared fountain core: gzip grain →
   `createEncoder(gz,{blockSize:120})` → raw droplets. **No base64 and no ASCII frame
   tag** (the acoustic link is byte-clean and the droplet's own 20-byte header
   self-identifies / rejects foreign + mismatched streams) — thinner than the QR skin.
   **blockSize 120 ⇒ droplet = 140 B = GGwave's max variable-length payload** (measured:
   140 B round-trips, 160 B truncates to 140 and fails; `MAX_PACKET=140` guards it).
   Vendored `site/lib/ggwave.js` = ggwave@0.4.0, MIT, Emscripten MODULARIZE **single file**
   (WASM embedded as a base64 data URI — no separate `.wasm` fetch), sha256 in `VENDOR.md`;
   loads as a classic `<script>` → global `ggwave_factory` (also exports CJS/AMD, so it
   runs under Node). `pollinate.html` has a `#xport-audio` tab + panel (transmit = endless
   `createBufferSource` loop playing each droplet's waveform; listen = `getUserMedia` with
   echo/noise/gain suppression **off** → `ScriptProcessorNode` 4096 → `ggwave.decode` →
   reassembler → peer slot + fingerprint-confirm). GOTCHAs baked in: GGwave `encode`
   returns an **Int8Array of the raw bytes of a Float32 waveform** (view as Float32 for
   Web Audio); `decode` returns a **signed Int8Array** of payload bytes (reinterpret as
   Uint8Array before `reasm.push`); AudioContext sampleRate is pushed into
   `parameters.sampleRate{,Inp,Out}` so encode and mic agree; the ScriptProcessor must be
   `connect`ed to `destination` to fire (output left unfilled = silent, no feedback).
   Honest UX: AUDIBLE_FAST ≈ 15 B/s ≈ **9.3 s/burst**, so a full grain is ~several minutes
   — framed in the UI as the last-resort air-gap fallback. Tests: `test/audio-transport.mjs`
   (`npm run test:audio`, 202 checks — packet-size cap, clean round-trip, 1-in-3 permanent
   burst drop, reorder/dup, foreign-grain, junk; GGwave NOT imported, the skin is pure).
   Real-codec e2e was proven in a one-off Node check (the vendored WASM, encode→chunked
   streaming decode→reassemble): K=10 incompressible grain, 10 real bursts, 4 dropped
   (1-in-3), byte-identical — **not committed** (ggwave is a browser-vendored asset, not an
   npm dep, and keyflower is `"type":"module"` so a Node import needs a `.cjs` copy). Core
   gate still 108/108; fountain 15, qr-fountain 55, audio 202 all green.

**Phase 5 — docs — ✅ DONE (2026-12-04).** Both homes shipped: (a) a **"Which transport?"**
reference section on `pollinate.html` — a styled matrix (paste / QR / WebRTC / acoustic ×
when-to-use / needs / speed / works-on), the framing line ("all four move the same grain and
change nothing about security; the ML-DSA-87 signature + out-of-band fingerprint secure the
exchange, the transport only decides how the bytes cross"), a "Why no Bluetooth?" callout
(Web Bluetooth is central-only), and the offline/zero-dep note linking `VENDOR.md` +
`TRANSPORTS.md`; (b) **`site/lib/TRANSPORTS.md`** — the developer architecture note: the one
idea (transport-independent pollination), the gzip→fountain→skin layer diagram, per-transport
specifics (QR `KF2F:` blockSize 580; WebRTC non-trickle SDP chunks; acoustic raw 140-byte
GGwave bursts + the Int8/Float32/signed-byte gotchas), the Bluetooth rationale, the zero-dep
story, and the iOS/Chromium reality. index.html needed no change (it only links to the page,
doesn't enumerate transports). Markup tag-balanced + module syntax-checked; gate still 108/108.

**Carry-forward findings from steps 1–2 (read before step 3):**
- **Robust-soliton overhead is wide at small K.** At the shipping QR size (gz grain
  ~16.7 KB, blockSize 580 ⇒ K≈30) a clean decode usually lands in ~1.2–1.4·K droplets but
  occasionally ~2.8·K (≈80 frames ≈ 16 s at the 200 ms cadence). Always succeeds; just slow
  in the unlucky case. Two consequences already handled: `test/qr-fountain.mjs` uses a loose
  5·K catastrophe ceiling (not a tight bound), and `test/qr-camera.mjs` bakes 4·K DISTINCT
  droplets into the looping Y4M (looping replays the same seeds — dupes are deduped — so a
  too-small fixed pool can fail to decode). **GGwave's smaller blockSize (~140 ⇒ larger K)
  tightens this variance**, so it's less of a concern there, but if QR worst-case latency ever
  matters, a larger blockSize or a tuned degree distribution is the lever.
- **Fountain tests pick droplet counts with a guard loop, never a fixed pool** — mirror that
  pattern for the GGwave test.

**Original BLE plan (SUPERSEDED 2026-12-04, kept for the record):**

**Hard constraints / facts to carry in:**
- **Chromium-only, and HTTPS/secure-context-only.** `navigator.bluetooth` is absent
  in Firefox and on all of iOS/Safari. The BLE tab must capability-detect
  `navigator.bluetooth` and, when absent, stay disabled + steer the user to QR
  (the capability banner `#caps` already reports `hasBLE`). Desktop Chrome ↔ Android
  and Android ↔ Android are the supported pairs. **iPhones always fall back to QR.**
- **A grain is ~23 KB**, far past a single GATT write (ATT MTU is ~23–512 B, so a
  payload characteristic realistically moves ~180–244 B/write). So BLE needs the
  SAME chunking discipline as QR: length-prefixed or indexed chunks + reassembly.
  Strong steer: factor a transport-neutral chunker so BLE and QR share it — today
  `qr-transport.mjs` owns `encodeGrain`/`createReassembler` around a base64 frame
  string; for BLE prefer raw-bytes chunks (`{seq,total,bytes}`), so either lift a
  shared `chunk(bytes,size)`/`reassemble()` core out of qr-transport, or give
  ble-transport its own tiny binary chunker. Keep the gzip step (native
  `CompressionStream`) — 23 KB → ~14.7 KB fewer writes.
- **Web Bluetooth GATT shape** (one side advertises, one scans — but note: Web
  Bluetooth is CENTRAL-only; browsers cannot act as a GATT *peripheral*). This is the
  real design fork, resolve it FIRST:
  - *Honest problem:* two laptops/phones both running a web page are both centrals;
    neither can be the peripheral a browser connects to. So pure browser-to-browser
    BLE is NOT possible with Web Bluetooth alone. Options to pick from next session:
    (a) scope Phase 3 to **browser central ↔ a real BLE peripheral** (e.g. a companion
    device / a future `kf` running on a Bluetooth-capable host exposing a GATT server)
    and document that browser↔browser stays on QR; (b) use Web Bluetooth only for the
    *discovery/opportunistic* case and keep QR as the browser↔browser path; (c) defer
    BLE as "needs a peripheral" and instead invest in the QR polish / a WebRTC
    data-channel LAN transport (which *is* browser↔browser). **Decide (a/b/c) before
    writing GATT code** — this determines whether Phase 3 is even buildable as framed.
  - If proceeding with a peripheral: define a KEYflower **GATT service UUID** + a
    **grain characteristic** (write-with-response for inbound chunks, notify for
    outbound), a tiny **control characteristic** (total-length / seq handshake / done),
    chunk to the negotiated MTU, require `BluetoothDevice` with encrypted pairing
    (Security Mode 1 Level 2/3). Feed received bytes into the shared reassembler →
    gunzip → the peer slot → the SAME Phase-1 fingerprint-confirm flow (no new MITM
    surface; Phase 4 is already satisfied by that gate).
- **Testing reality:** there is NO headless Web Bluetooth (Playwright/Chromium can't
  fake a BLE device the way `--use-file-for-fake-video-capture` fakes a camera). So
  Phase 3 cannot get a `test/` gate like `qr-camera.mjs`. Plan: unit-test the pure
  `ble-transport.mjs` chunk/reassemble in Node (mirror the qr-transport round-trip
  tests), and treat the live GATT path as a documented real-device-only step (like the
  phone scan was). Keep all BLE DOM/`navigator.bluetooth` code out of the pure module.

**Then:** Phase 5 docs — finish the transport matrix (paste/QR/BLE), the Chromium/iOS
limits, "BLE pairing secures the link, the grain signature secures the content," and
the zero-dep note. (The QR half of these docs is partly in place via `pollinate.html`
copy + `BACKLOG`/`VENDOR.md`; consolidate once BLE's shape is decided.)

**Useful context for the BLE session:**
- Capability banner + tab scaffold already exist in `pollinate.html`: `#tab-ble` is
  present but `disabled`; `#caps` already computes `hasBLE = !!navigator.bluetooth`.
  Un-disable the tab only when `hasBLE`, add an `#xport-ble` panel mirroring `#xport-qr`.
- The injection point is identical to QR: call `peer.set(jsonString)` once the grain
  is reassembled, and everything downstream (fingerprint, confirm, finish) just works.
- Real-device test harness already built: `npm run phone-serve` (LAN HTTPS) is how you
  load `pollinate.html` on an Android phone to exercise live Web Bluetooth.

**Done since (2026-12-03):** the **X25519 + ML-KEM hybrid** root step shipped as
an opt-in (`kf chat start --hybrid`, PR #3, now merged to `main`); and **`kf chat
live`** (2026-12-04) — the long-lived in-memory REPL — see above and "Done" below.

**Coordination:** Justin runs parallel Claude sessions on this repo; `main` moved
mid-task on 2026-12-03 (the CNSA 2.0 PR #2 landed under an in-flight branch).
ALWAYS `git fetch` before pushing. Push recipe below.

## Marketing site — bouquet engine (`site/flowers/`)

The landing `bouquet.html` demo renders the genome's phenotype as a bunch of
ASCII flowers. The 24 standalone `flowers/*.html` files were each a copy of one
PIXI→ASCII template. **Shipped 2026-12-02 (branch `bouquet-engine-species`):** a
shared engine + per-species modules so a single frame grows a *mixed* bunch, and
the genome page now embeds **one** `bundle.html` that re-blooms as a random draw.

- `lib/engine.mjs` — the template factored out once: PIXI app, offscreen RT,
  stem + leaves, star field, ASCII pass, DEFS loop, and generic colour cycling
  (palette + `wave` + per-flower clock). Species options: `nod`, `budMin`,
  `headScaleY`, `leaf{stops,lenMin,lenMax,wide,splayDeg}`, `stemWidth`.
- `lib/<species>.mjs` — a species = builders + palette + `buildHead` +
  `updateHead` (+ optional `tick`). **All 24 ported:** rose, sunflower, tulips,
  daisy, gerbera, carnation, lilies, cosmos, zinnia, peony, chrysanthemum,
  aster, ranunculus, scabiosa, lisianthus, periwinkle, orchid, calla-lily,
  hydrangea, delphinium, mimosa, babys-breath, lily-of-the-valley, snapdragon.
- `bundle.html` — one tied frame; `?mix=rose,peony` forces a set, `?seed=foo`
  reproduces a random draw, else every load draws 3–5 random species.
- `bouquet.html` — `phenotype(genome)` picks the species mix from genome bytes
  and embeds a single `bundle.html?mix=…&seed=<genome fp>`; grow/pollinate swaps
  the mix and re-blooms. (`.bouquet.bundle` CSS = one centred 3/4 frame.)

**Non-radial species adapted to the head-at-tip model.** The engine grows one
head at the stem tip, so forms that aren't a radial head were rendered in
head-space: `snapdragon`/`delphinium` as upright spikes (florets open bottom-up),
`orchid` as a hanging phalaenopsis spray, `lily-of-the-valley` as a hanging-bell
raceme, `mimosa`/`babys-breath` as fanned sprays of puffs over static branch
threads, `hydrangea` as a mophead cluster, `calla-lily` as a single spathe that
unfurls on the x-axis. Deliberate simplifications when the original attached
geometry along the *stem* (not the head): `ranunculus`/`scabiosa` feather foliage
→ the shared leaf; `lisianthus` dropped its two stalked side-buds; `calla-lily`
uses the shared leaf, not arrow leaves. All visual-only; the genome mapping is
unchanged.

**TODO (optional, follow-ups):**
- ~~Visual tuning pass — spike/spray extents (`columnLen`, `span`, fan spread) so big-`L` stems don't overrun the frame.~~ **DONE (2026-12-06):** tuned `babys-breath.mjs`, `snapdragon.mjs`, `delphinium.mjs`, `lily-of-the-valley.mjs`, and `bundle.html` multi-stem band cap; regression-tested in `test/l5-render.mjs`.
- Restore the per-species flourishes dropped above if wanted (lisianthus buds,
  feather/arrow foliage) — would need a per-species leaf/stem-extra hook in the
  engine.
- ~~Thread `?seed` through the engine's `rnd` so per-stem layout/colour is fully genome-deterministic.~~ **DONE (L5).**

## Marketing site — narrative, plain-language, tooltips

**Shipped 2026-12-02** across `site/bouquet.html` + `site/index.html` (commits
`07dbe54` reframe, `eb30df6` plain-language, `3496b7c` tooltips; `main` @ `3496b7c`,
pushed, Netlify auto-deploys).

- **Narrative reframed** from "a seed picks which flowers bloom" to **the flowers
  are an evolving genome**: descent/lineage/mutation language grounded in the
  field-sim genome model (RNN controller + chemistry, self-adaptive mutation, the
  evolved cooperative behaviours adhere/share/signal/bud → why the bouquet grows as
  one tied body). Plant = grow the first ancestor, Grow = one generation forward
  (one-way descent = forward secrecy), Cross-pollinate = breed a shared child.
- **Demo page leads with a Bottom-Line-Up-Front block** (`.bluf`): thesis = the
  weak point is the **key exchange**, which AI-accelerated cryptanalysis + quantum
  are closing in on (anchored to asymmetric RSA/ECC/DH, NOT a claim that AES is
  broken — the PQ pitch depends on symmetric staying strong), plus the six-step
  summary Plant / Grow / Encrypt&decrypt / Pollinate / Heal / Back up.
- **Plain-language pass** (Justin: "dumb it down 30 IQ points") and **every em dash
  removed** (entity + literal, house style [[feedback-no-em-dashes]]). Landing kept
  in step incl. a `heal` verb (`ratchetEncrypt`/`ratchetDecrypt`, ML-KEM-768).
- **No-JS glossary tooltips** (`.term` span: dotted underline, shown on `:hover`
  AND `:focus` so touch/keyboard work; `pointer-events:auto` so hero terms over the
  iframe are hoverable; right-aligns under 560px). Plain-English defs for PUF,
  Diffie-Hellman, HKDF-SHA256, AES-256-GCM, entropy, forward secrecy, ML-KEM-768,
  scrypt, RSA, ECC, Shor's, Grover's, harvest-now-decrypt-later, CSPRNG, SHA-256,
  symmetric, post-quantum (16 on landing, 12 on demo; first prominent use only).

**UPDATE 2026-12-04 (`eddc0eb`, pushed):** both pages brought CURRENT to the CNSA
2.0 line, closing the crypto drift (they still said HKDF-SHA256 / ML-KEM-768 /
scrypt and named no CNSA 2.0 / chat / signatures / hybrid). Landing gained an
"Aligned with CNSA 2.0" section (honest status: algorithms met, FIPS-validated
module + independent review still open) and a `kf` CLI section incl. `kf chat` /
`kf chat live`; the garden verbs now name ML-KEM-1024, PBKDF2-HMAC-SHA384, the
ML-DSA-87-signed pollen/invites and the opt-in X25519 hybrid; the try-it block
points at `npm test` + signed releases. The demo's six-step BLUF uses HKDF-SHA384 /
ML-KEM-1024 / PBKDF2-SHA384 + signed pollen, and its "picture, not the real thing"
note is honest that the in-browser sketch stays SHA-256 while the real suite is
CNSA 2.0. Claim discipline kept (aligned-with, not certified); no em dashes;
HTML tag-balance checked.

**TODO (optional):**
- Eyeball the deploy in a real browser (not possible headlessly here): the
  hero-tagline tooltips that open upward, and the new CNSA 2.0 + CLI tooltips.
- If wanted, dial the BLUF headline more provocative, add tooltips to the two
  "lessons" cards, and/or a one-line "ratchet not yet independently audited" note
  near the demo's Heal step to match CRYPTO.md.

## 🗄 Archived pickup notes (superseded START HERE entries, kept for history)

Moved out of NEXT SESSION PICKUP on 2026-12-22 during the backlog review. Everything here is done or carried forward above; read it for the history of W0 to W5 and Agent Wallet M3 to M7.

- **W5 DEPLOYED 2026-12-22 (Justin OK, agreed the session before):** `main` fast-forwarded to `wiki/w5` @ `6ea12f7` and pushed; verified live: all 5 module pages (`agent-wallet`, `agent-wallet-limits`, `agent-wallet-roadmap`, `agent-gateway`, `agent-gateway-limits`) return 200, `data-wiki-status="live"`, no coming-soon callout, `noindex` kept.
- **W1 + W2 DEPLOYED (2026-12-21, Justin OK):** `main` fast-forwarded to `wiki/w2` @ `d4a5b8e` and pushed (Netlify). Verified live: `/wiki/`, `/wiki/flower-mechanics.html`, `/wiki/architecture.html`, `/wiki/security-model.html`, `/wiki/audit-pack.html` all 200 + live; `bouquet.html` formula fix live. Cut `wiki/w3` from `main`.
- **W4 DEPLOYED 2026-12-22 (Justin OK):** `main` fast-forwarded to `wiki/w4` @ `5f31004` and pushed; verified live: all 7 Reference pages return 200 with `data-wiki-status="live"` and no coming-soon callout, glossary has 59 term anchors, releases shows the key fingerprint.
- **W5 BUILT (2026-12-22, branch `wiki/w5`, NOT merged; needs Justin's OK to merge to `main` = Netlify deploy):** the 5 module pages are live in the manifest (`noindex` kept): `wiki/pages/agent-wallet.md`, `agent-wallet-limits.md` (+ `AGENT-WALLET-THREAT-MODEL.md`), `agent-wallet-roadmap.md` (+ `AGENT-WALLET-PLAN.md`), `agent-gateway.md` (+ `ERC3643-AGENT.md`), `agent-gateway-limits.md` (+ `contracts/AVALANCHE-L1-MLDSA87.md`), each ending in a `-next.md` "Where next". The two runbooks are summarized, not rendered (linked on GitHub). `test:wiki` section 10 (28 checks) covers the done-when: every `<code>` term, card title, table row label and try-it command on both marketing pages is in the live wiki (normalized match; one deliberate rename, "Three independent gates" -> "Independent gates"). It also pins facts to the code: approvable violations, forbidden selectors, desk tools, kill switches and no guardian role, event counts 16/24, invariants 11 and mutants 15, Fuji pilot address, value-tier delay rules, single-guardian powers, L1 selectors, gas and message cap, domains 17 to 20, and only real `kf wallet`/`kf erc3643` verbs. Gates (Node 24): `test:wiki` 188/188, `wiki:check` ok, `test:site` 111/111, root `npm test` 204/204, `cd contracts && npm test` all green (gateway 140, T-REX 50, L1 49, wallet module 267, pipeline 113, rehearsal 41, invariants 43, mutants 15). **Findings for the W7 copy rewrite:** (1) agent-wallet.html says "You, or any guardian you list" can pull the kill switches. That is FALSE: the spend module has no guardian, only the owner (as the account) can. The plan is fixed. (2) agent-gateway.html says "any single guardian can reverse" a freeze. That is FALSE: one guardian can stop the agent, but an unfreeze needs a proposal plus the guardian threshold. ERC3643-AGENT.md is fixed. (3) The value-tier delay is tunable from 0 to 30 days; only the approval can't be dropped. (4) The wallet's "Three independent gates" are really four (tunnel, desk, relayer, module). (5) The gateway has never been broadcast on Fuji (only the wallet pilot ran there). (6) The wallet status copy is "M0 to M5 done"; it is more precise to say the M5 done-when is still open and M7 is done except the audit and legal review. Repo doc fixes made: event counts 13->16 (wallet) and 18->24 (gateway, also in FUJI-RUNBOOK), threat model module suite 217->267, LaTeX `$2^{192}$` -> 2^192, em dashes, stale plan status line.
- **Previous START HERE: wiki milestone W5** (built, see above; merge scheduled for next session). (Module pages, preview: Agent Wallet + Agent Gateway, `noindex`; spec in the milestone list). Steps: `nvm use 24`, `git fetch` (Push recipe), `git checkout -b wiki/w5` from `main` after the merge. Same rules: verify every claim against code, no em dashes, "Where next" tails, `test:wiki` section 10 for the done-when ("all technical text on both marketing pages exists in the wiki"; the W3 section 8 card-term matcher is a good model).
  - **W4 built (2026-12-22, branch `wiki/w4`, NOT merged):** all 7 Reference pages live in the manifest. New `scripts/wiki-gen.mjs`: a manifest source `gen:<name>` is generated from code at build time (`gen:cli` from `node cli.mjs --help` with `KEYFLOWER_HOME=~/.keyflower` so no machine path leaks; `gen:glossary` from every `data-tip` on `site/*.html`; `gen:library-api` from `package.json` exports + static export parsing), so `wiki:check` now catches CLI/tooltip/export drift (test proves it). Hand-written: `library-api.md` (+ runnable example, run by the test), `benchmarks.md` (+ `bench/README.md`), `comparisons.md`, `for-ai-agents.md` (+ `site/llms.txt` + `SKILL.md`), `releases.md`, plus `*-next.md` tails. Gates (Node 24): `test:wiki` 163/163 (section 9 = 44 W4 checks: every kf verb from the dispatch switches is on the CLI page, all 78 help synopses verbatim, 110/110 tooltips harvested and every term in the glossary, exports match real `import()` keys, RELEASED list matches tag v0.3.1, SKILL.md/llms.txt only name real commands, release key fingerprint, 20 signing domains), `wiki:check` ok (33 pages), `test:site` 111/111, root `npm test` 204/204 (new agility check covers `wiki-gen.mjs`; the first run said 203 passed, 1 failed, but the output was truncated so the failing check is unknown and a rerun was clean: watch for a flake), `bench:quick` 37/37.
  - **W4 findings (verify-against-code):** (1) `site/llms.txt` + README say the npm package has 21 subpaths; npm 0.3.1 has 19 (`hwkey`, `tunnel/lifecycle` were exported after the release), `main` has 30. Fix at the next release. (2) Landing + README still say "186/186 checks" (the v0.3.1 gate; root gate is 203 now). W7. (3) Full `npm run bench` re-run on this laptop (i7-1255U): pass/fail identical, but MCP p50 8.3 to 18.7 ms vs site "~6 to 11", rekey ~11.6 vs "~6.7", garden eviction ~700 vs "~433" ms; the benchmarks page shows both columns. W7 decision: widen ranges or qualify the machine. (4) `CRYPTO-INVENTORY.md` §3.1 heading said 19 domains over a 20-row table: FIXED. (5) Two site tooltips reuse another term's definition (`authenticated` carries the GCM AAD tip, `sound` the GGwave tip); the glossary merges them. (6) `kf erc3643 query` is an undocumented alias of `audit`. (7) v0.3.0 is on npm with no GitHub release. (8) Verified: the v0.3.1 GitHub tarball's ML-DSA-87 signature checks out against `keys/release.pub` and is byte-identical to the npm tarball.
- **Previous START HERE: wiki milestone W4** (Reference pages: CLI reference generated from `cli.mjs` help, Library API, Glossary harvested from `.term` tooltips, Benchmarks, Comparisons, For AI agents, Releases; done-when in the milestone list). **W3 DEPLOYED 2026-12-21 (Justin OK):** `main` fast-forwarded to `wiki/w3` @ `f33286a` and pushed; verified live: all 8 Features pages + encrypted-chat + identity return 200 with real content, and the agents.html policy fix, pollinate.html + files.html pollen-secrecy wording are live. Steps: `nvm use 24`, `git fetch` (Push recipe), `git checkout -b wiki/w4` from `main`. Open design question from W3: pollen shared root is a pure function of the two grains (see W3 finding 1).
  - **Session close (2026-12-22, context ~63% used, Justin: "complete next session after a clear"):** tree clean, `main` @ `c695fda` = remote (local `origin/main` may show "ahead N" after a URL push; `git fetch` per Push recipe fixes it). `wiki/w3` pushed too. Gates at W3 close (Node 24): `test:wiki` 119/119, `wiki:check` ok, `test:site` 111/111, root `npm test` 203/203, `KEYFLOWER_HW=tpm2 npm run test:hw` 14/14 (this machine has a real TPM 2.0 at `/dev/tpmrm0`, user in `tss`, tpm2-tools installed).
  - **Open, needs Justin (not agent-doable alone):** (1) pollen design question: the shared root is `deriveSharedRoot(own, peer)` over the two pollen bodies only, so a recorder of both grains derives it plus the shared storage key; fold an ML-KEM step into pollinate? (W3 finding 1; wording already fixed on site + wiki). (2) W7 copy note: files.html card 01 `--epoch` "after the next rotation" should say "after the next `kf grow`".
  - **W4 kickoff map (7 pages; manifest `milestone: "W4"`: `cli`, `library-api`, `glossary`, `benchmarks`, `comparisons`, `for-ai-agents`, `releases`):**
    - `cli`: generate from `cli.mjs` `USAGE` (plus `ERC3643_USAGE` + `WALLET_USAGE` it interpolates) by a script, so it never drifts; fold the drift check into `wiki:check`. Done-when: every `kf` verb listed.
    - `library-api`: the **21 subpaths** in `site/llms.txt` "Programmatic ESM Entrypoints"; cross-check against `package.json` `exports` (count both, they may differ), one section each.
    - `glossary`: harvest the **110** `data-tip` tooltips from `site/*.html` by script, dedupe, sort, anchor each term. Done-when: every tooltip term present.
    - `benchmarks`: agents.html "Measured" table + landing/files proof numbers + how to reproduce (`npm test`, `test:fuzz`, `bench:quick`). `comparisons`: the "What it replaces" lists (GPG / PGP / age / SSH / mTLS / HSM). `for-ai-agents`: `site/llms.txt` + `SKILL.md` (homes already maps llms.txt → for-ai-agents). `releases`: changelog / npm versions.
    - Same rules as W2/W3: verify every claim against code, no em dashes, end hand-written pages with "Where next", add `test:wiki` section 9 for the done-when, branch `wiki/w4`, merge to `main` only with Justin's OK. Multi-source intro pattern: intro without H1 + repo doc + `<slug>-next.md` tail (`hasH1()` now ignores `#` in fenced code).
- **Previous START HERE: wiki milestone W3** (Feature pages, done). `main` @ `4a8fc7c` holds W0 + W1 + W2, deployed and verified live 2026-12-21; tree clean. Steps: `nvm use 24`, `git fetch` (Push recipe; the local `origin/main` ref goes stale after a URL push, so fetch before trusting "ahead N"), `git checkout -b wiki/w3`. Gates at W2 close (Node 24): `test:wiki` 94/94, `wiki:check` ok, `test:site` 111/111, root `npm test` 203/203. W2 pages already link every W3 page by slug, so they light up as each flips live. W3 to W5 stay independent.
  - **W3 kickoff map (8 pages; manifest `milestone: "W3"`):**
    - From repo docs (set `status: "live"`, keep the source): `pairing-transports` ← `site/lib/TRANSPORTS.md` (+ files.html card 04 and the pollinate "Which transport?" table, likely as a hand-written intro page + the doc as a second source, like `cryptography`), `agent-tunnels` ← `tunnel/README.md` (+ agents.html cards 01 to 05), `relay` ← `relay/README.md` (Docker, Fly.io, `--auth-token`). Strip em dashes in those source docs as they go live (`test:wiki` fails on any in `site/wiki/`; counted at W2 close: TRANSPORTS.md 17, tunnel/README.md 4, relay/README.md 0).
    - Hand-written in `wiki/pages/` (no source doc yet): `keys-and-files` (files.html cards 01/03: PBKDF2-HMAC-SHA384 + AES-256-GCM wrap, storage keyring, `--epoch`, NDJSON REPL + file-drop), `hardware-binding` (files.html card 02 + `src/hwkey.mjs`: TPM 2.0 sealing, tpm2-tools, `--recovery`, `kf bind/unbind`), `living-keys` (`living.mjs`, `kf live`, ticks, RAM-only root, `migration.mjs` timed migrants), `key-health` (bouquet L5 block: 16-byte view tag, `cryptoperiodStatus().health`, 365-day cryptoperiod, `kf storage rotate` + `kf reseal` + `prune`), `tool-policy` (agents.html `policy.json` example + `tunnel/mcp-policy.mjs` schema, deny-by-default, keyed to peer fingerprint, `kf garden policy`).
    - Same rule as W2: verify every claim against the code (W2 found pollen-is-secret and a wrong bouquet formula), end each page with "Where next" (feature pages + a hands-on page), add `test:wiki` section 8 with a done-when check: every "How it works" card on agents/identity/files/bouquet has its mechanism text on a wiki page (e.g. match each card's code-footer commands or key terms against the built pages).
    - Then push `wiki/w3`, and merge to `main` only with Justin's OK (= Netlify deploy).
- **Previous START HERE: wiki milestone W1** (done, see the W1 landed note under the milestone list). W0 was pushed + fast-forward merged to `main` @ `7879e82` on 2026-12-21 (Justin OK).
- **Previous START HERE (2026-12-21 close): Site split, milestone W0.** Plan = `SITE-WIKI-SPLIT.md` (every marketing block mapped to KEEP / WIKI / PORTAL, decisions recorded). Milestones W0 to W9 are in the section **"Wiki + setup portal milestones"** just below. Justin accepted all recommendations: wiki = static `site/wiki/` built from repo markdown by a zero-dep script, portal = `site/setup/`, Wallet + Gateway stay as short marketing preview pages, order = build + copy (no deletes) → plain rewrite → flip tests. `main` @ `6b099fa`, pushed, tree clean. Push token: `.session-tokens.env` (gitignored, see Push recipe). Always `nvm use 24`.
- **Previous START HERE (Agent Wallet, session close 2026-12-21):** `main` @ `4f53e9e`, pushed, working tree clean. Branches pushed: `agent-wallet/indexer`, `agent-wallet/cosigner`, `agent-wallet/cosigner-fuzz`, `agent-wallet/paymaster`, `agent-wallet/relay-cli`. Shipped this session: landing `#payments` section, F5/F8 PQ-attestation indexer (`kf wallet audit`), F4 scoped decision co-signer, co-signer in the fuzz model (`COSIGNER_BOUND`, 3-seed mutant hunt), F3 paymaster allowlist (sponsored agent UserOps), `kf wallet relay`. Last full verification (Node 24): root 201, CNSA-only 191, wallet-agent 196, wallet-desk 156, gateway 140, T-REX 50, L1 49, module 267, pipeline 113, rehearsal 41, invariants 43, mutants 15/15; runtime 20,250 B. Live Fuji health: all ok except the two log-scan probes the public RPC throttles (degraded, expected).
  - **Next agent-doable:** remaining M3 follow-ups (shared `agent/mcp-stdio`, split-host outbox, per-bundle UserOp gas estimation). Watch for the possible pipeline flake noted below.
  - **Fuji redeploy: DEFERRED by plan (Justin, 2026-12-21).** The live pilot module (`0x9c27…1e66`) predates F4 + F3. A redeploy adds real-chain evidence, not much correctness confidence (every feature already runs end to end on the real EntryPoint v0.7 + OZ accounts locally, 15/15 mutants caught). Its value: (1) the public claim "ran on Fuji" would cover the co-signer and sponsored payments, with tx links; (2) the live health harness would watch the code we would ship, not the pre-F4 module; (3) the `co-signer` and `paymaster` runbook commands get one live run; (4) it is the base the public-bundler ERC-7562 trace must use. Cost: minutes + ~0.1 testnet AVAX from the throwaway keys, new pilot addresses, suspend the old session. **Plan: do it in ONE Fuji session together with the public-bundler trace once Justin has a Pimlico or Alchemy API key** (their Fuji sponsoring paymasters also test F3 against a real third-party sponsor, not `MockSponsorPaymaster`). Steps: redeploy (runbook 3-8) → `co-signer` → `paymaster --address <provider paymaster>` → agent UserOp via the public bundler with and without the sponsor → `verify` + `npm run health` against the new manifest → record txs here.

- **Site + F5/F8 indexer (2026-12-21, later session):** landing page got a concise "Agentic payments" section (`#payments`, links `agent-wallet.html`, whose stale status copy was refreshed; still `noindex`), pushed to `main` @ `ce54b05` (Netlify). Then branch `agent-wallet/indexer`: `agent/wallet-audit.mjs` + `kf wallet audit` + health probe `live-pq-attestation` (threat model F5 now detected, F8 fixed). Verified (Node 24): root `npm test` 201/201, CNSA-only 191/191, wallet-agent 196/196, wallet-desk 156/156, wallet-pipeline 95/95 (new section 9), live Fuji health 11/11 ok (2/2 spends attested). One unreproduced failure in the very first pipeline run (output truncated, 3 reruns 93-95/0 and `main` 84/0): treat as a possible flake, watch for it. Then branch `agent-wallet/cosigner`: **F4 scoped decision co-signer** shipped (module + JS + relayer `CO_SIGNER_KEY` + Fuji `co-signer` subcommand + indexer knows its 2 events); module 243/243, pipeline 104/104, rehearsal 38/38, full contracts suite green, runtime 19,554 B. Live Fuji pilot module predates F4 (redeploy needed to use it). Then branch `agent-wallet/cosigner-fuzz`: co-signer in the M7 fuzz model, new invariant `COSIGNER_BOUND` (11 invariants), gate 41/41, mutants 13/13 (3 new co-signer mutants; each mutant now gets up to 3 seeds via `huntMutant`, because single-seed kills flipped as action weights changed). Then **F3 paymaster allowlist** (`setAgentPaymaster` / `isAgentPaymaster`, sponsored agent UserOps still debit the gas allowance incl. paymaster limits; relayer `--paymaster`, Fuji `paymaster` subcommand): module 267/267, pipeline 109/109, rehearsal 41/41, invariants 43/43, mutants 15/15, root 201, CNSA-only 191, wallet-agent 196, wallet-desk 156, gateway 140, T-REX 50, L1 49; runtime 20,250 B. Live Fuji health: local 14/14 ok; live probes ok except the two log-scan probes throttled by the public RPC (degraded, expected). Then **`kf wallet relay`** (M3 follow-up; shared `runRelayer` in `contracts/scripts/wallet-relay.mjs`, desk outbox by default, ethers loaded lazily): pipeline 113/113, rehearsal 41/41, root 201, wallet-desk 156, wallet-agent 196. NEXT agent-doable: remaining M3 follow-ups (shared `agent/mcp-stdio`, split-host outbox, per-bundle UserOp gas estimation); human: Fuji redeploy OK (pilot module predates F4 + F3), audit, legal, public-bundler trace, independent runbook run.
- **M7 gas bound + threat model (2026-12-21, branch `agent-wallet/m7-gas` off `main` @ `ec034cd`, committed locally, NOT pushed / merged):** writing the threat model found a **critical** hole, now fixed: the agent's UserOp gas fields were unbounded (PoC: an in-policy 0.001 AVAX payment cost the account 3.31 AVAX to a bundler beneficiary the attacker chose), plus a repeatable execution-revert gas drain. Fix = per-session `gasAllowance` debited in validation, paymaster refused, `validAfter`/`validUntil` = the execution time rules. Doc: `AGENT-WALLET-THREAT-MODEL.md` (claims C1-C7, adversaries A1-A9, findings F1-F10). Details: `AGENT-WALLET-PLAN.md` M7 "Gas bound". Verified (Node 24): module 217/217, pipeline 84/84, rehearsal 35/35, invariants 32/32 (10 invariants incl. new GAS_BOUND), mutants 10/10, wallet-agent 196/196, wallet-desk 156/156, health local 14/14 ok.
- **Merged + pushed (2026-12-21):** `agent-wallet/m7-gas` fast-forwarded into `main` @ `da31ea9`, pushed with the branch.
- **FUJI PILOT RE-RUN WITH THE M7 MODULE (2026-12-21, by Claude, Justin OK'd):** runbook steps 3-8 on Fuji with no doc changes, files in `~/fuji-pilot/m7/` (same throwaway keys + flowers; `deploy --fund-avax 0.1` because the deployer had 0.2499 AVAX). Module `0x9c272d0b253cb5b4fd8dae12624da4f4971d1e66`, account `0x7101afff0afa046434b28c0ae6609c0e2ac6b4a2`, tUSD `0xf6d03218d15605fa1eba4ace80d55fd79d3b3f75`, policy `0x978d55d5…cd2bf01` with **gasAllowance 0.05 AVAX**. Install txs `0xf2acf76d…` / `0xfe06637…`, setSession `0xe08b040a…`. In-limit 0.005 AVAX **as an agent UserOp** (M7 path live) `executed` `0xfe1d090d78fcd8417b0aec5d99a031e5311d3c76fd7f73ec3a519d441ff53a53`: allowance debited exactly the worst case 520,200,000 wei (3.06M gas × 170 wei), actual cost 56,987,840 wei. Over-limit 0.02 AVAX `proposed` (UserOp) `0x43487c61987f65abbc6723b350e4d9f6b68b78644b889cd7d604d26c28fe671a`; owner ML-DSA-87 `APPROVE + executed` decide `0xe90455aa36ee178884d1e8a99a299e78c7214854b3b765e000e2b4f6185058f6` + execute `0xb7b13514f6b7a2055dc26980dc62c797ee87b9e2d8fa81d144311c626389d14e`. Payee +0.025 AVAX. `verify` all ✓ (incl. the M7 gas check); live health all ok except `live-budget` soft (window nearly used, expected).
- **Old pilot retired:** the pre-M7 module's agent session suspended (`kill-switch --suspend-agent`, tx `0x4a7060f43b43f575edd7d3812b062527d7e65c56cc8a0fdd3aa9772f0a168136`); its manifest stays in `~/fuji-pilot/` for the record. Point `npm run health` at `--manifest ~/fuji-pilot/m7/fuji-wallet.json --policy ~/fuji-pilot/m7/policy.json --outbox ~/fuji-pilot/m7/outbox` from now on.

- **State (2026-12-21, Agent Wallet M5 session close):** M4 + M5 fast-forward merged into `main` (M5 code `22c71f8`, Fuji run record `d35de98`, plus this backlog commit) and **pushed** to origin together with branches `agent-wallet/m4` and `agent-wallet/m5` (pushing `main` deploys the `site/agent-wallet.html` copy via Netlify; page still `noindex`). Working tree clean. Public repo `https://github.com/justin-harvey/KEYflower`; npm **`keyflower@0.3.1`** (Agent Wallet + ERC-3643 work is unreleased).
- **Agent Wallet M5 agent side shipped (2026-12-21):** `contracts/scripts/deploy-wallet-fuji.mjs` (plan / deploy / install / policy-template / session / verify / sign-decision / kill-switch), `contracts/test/wallet/PilotStablecoin.sol`, `contracts/WALLET-FUJI-RUNBOOK.md`, `contracts/test/wallet-fuji-rehearsal.test.mjs` (35/35, runbook commands vs a real `hardhat node`), relayer CLI `NonceManager` fix (back-to-back decide + execute reused a nonce). Canonical EntryPoint v0.7 and Circle Fuji USDC confirmed to have code on Fuji; `plan` against live Fuji is ok.
- **FUJI PILOT RUN (2026-12-21, by Claude from the runbook, Justin funded the faucet):** every runbook step 2-8 worked on Avalanche Fuji with NO doc or code changes. Canonical EntryPoint v0.7 `0x0000000071727De22E5E9d8BAf0edAc6f37da032` (owner UserOps self-bundled through it). Module `0x8e085f2e7b2154b424271baa765ad9320c21046a`, account `0x758096f77253fca52f5d16189f835bd657ef257f` (owner `0xC7c2…0ccA`), tUSD `0xb647e3de6a05f05463c2a2d207c1e7d6af09c08f`, agent session key `0x2765…bE4E` bound to desk PQ `0xba3d3e575eaae477a2bf77798d5987fd`, policyHash `0xa2ed1ee7…d56ed9e7`. Txs (testnet.snowtrace.io/tx/…): module install validator `0x15d2e584…` + executor `0x1b31f4a5…`, setSession `0xe648ea25…`; in-limit 0.005 AVAX `executed` `0xe458c2917803666f37f2466101869c7bdbcd0363e5c6488f0200b1163ace416c`; over-limit 0.02 AVAX `proposed` `0xee69d91acb2664644d3521d3eed60cef06473f614027e74cbc2c63541a70332c`; owner `APPROVE + executed` decide `0x6b04456561587546df8bbaba3a5c78ccf107c2f43e9ddb7649da14d9b230cdce` + execute `0x0a41ec1caedd33849765010514a2cf2ad2979d2b24d03db11260b59730d536c3`. Payee received 0.025 AVAX. Three owner UserOps cost the account ~0.0000000004 AVAX. Keys: `~/fuji-pilot.env` (throwaway, mode 600, NOT in repo); working files `~/fuji-pilot/`. Session left ACTIVE (not kill-switched).
- **Verified (Node `v24.23.0`; always `nvm use 24`):** `cd contracts && npm test` **552/552** (gateway 140 + T-REX 50 + L1 49 + wallet module 194 + wallet pipeline 84 + Fuji rehearsal 35), `npm run test:wallet` **189/189**, `npm run test:wallet-desk` **156/156** (root `npm test`, `test:cnsa-only`, `test:site` untouched since M4: 200 / 190 / 93).
- **M7 fuzz/invariants + health harness (2026-12-21, branch `agent-wallet/m7`, not pushed):** `contracts/health/` (fuzz engine, mutants, local + live link probes, report/dashboard, CLI) + `contracts/test/wallet-invariants.test.mjs`. `npm run test:wallet-invariants` 29/29, `npm run test:wallet-mutants` 8/8, `npm run health` baseline all green (local 14/14, live Fuji 10/10). No module bug found. Live-run lessons: public Fuji RPC caps `eth_getLogs` at 100 blocks and rate-limits bursts (harness adapts, reports throttling as degraded). Run the harness regularly (`contracts/health/README.md` has a cron line) so `health/out/history.jsonl` builds a trend.
- **Next concrete step:** M5 remaining = (a) someone other than the author follows `contracts/WALLET-FUJI-RUNBOOK.md` alone (the done-when), (b) HUMAN: point `wallet-relay.mjs --mode userop --entry-point 0x0000000071727De22E5E9d8BAf0edAc6f37da032` at a public Fuji bundler (Pimlico / Alchemy API key) for the ERC-7562 trace. Agent-doable: M7 fuzz/invariant suite, M3/M4 follow-ups. Public claim allowed now: "pilot ran on Avalanche Fuji" (cite the txs above), still unaudited/testnet only.
- **Open blockers / human-only gates:** Go 1.23+ test run for `contracts/avalanche-l1/`; third-party audit of `KeyflowerAgentGateway.sol`, `KeyflowerSpendModule.sol` + Go precompile + live funded Avalanche Fuji/L1 broadcast before real value; real-bundler ERC-7562 trace of the spend module (M5); `tunnel/PRODUCTION-GATES.md` (independent crypto audit Gate 1, real FIPS 140-3 host `npm run test:fips` Gate 2, operational key/RAM hygiene Gate 3, real-device GGwave via `npm run phone-serve`, eyeball live site).

## Done

- **Hybrid root step (X25519 + ML-KEM), opt-in (2026-12-03).** `kf chat start
  --hybrid` (and `responderPrekey(.., { hybrid:true })`) folds a fresh X25519 ECDH
  secret into each ratchet root step alongside the ML-KEM secret, **concatenated**
  into the root HKDF (`ikm = kem_ss || dh_ss`), never XOR. Strictly stronger
  defense-in-depth: the root survives a break of *either* primitive (security =
  max of the two legs), and it does NOT void the PQ claim because the ML-KEM leg
  still carries it alone. Opt-in only; default stays pure ML-KEM (X25519 is not a
  CNSA 2.0 algorithm). Both ends negotiate hybrid over the responder's
  **ML-DSA-87-signed prekey bundle** (the `hybrid` flag + X25519 prekey ride inside
  the signed body, so a downgrade or swapped X25519 key is caught); a hybrid
  receiver refuses a step with no X25519 key (no silent KEM-only fallback). When
  off the wire is byte-for-byte unchanged, so existing v1/v2 sessions and KATs are
  untouched — **no KAT regeneration needed** (the ratchet uses fresh random keys,
  it has no pinned vectors). Touched `src/suite.mjs` (the one `x25519` home:
  `HYBRID_DH`/`dhKeypair`/`dhDerive`), `ratchet.mjs` (fold + header `dh` + signed
  bundle), `session.mjs` (persist the X25519 half + flags), `cli.mjs` (`--hybrid`).
  Gate +9 CLI checks + a ratchet self-test §9 (→ **90 checks**, 80 CNSA-only, green
  both modes); agility regex §0 extended to cover `x25519`. CRYPTO.md §4/§7 +
  RATCHET-DESIGN.md §2 + README updated.
- **`test/run.mjs` — the test gate.** `npm test` now runs three layers, any
  failure → non-zero exit: (1) `keyflower.mjs` + `ratchet.mjs` self-tests as
  subprocesses (their pinned KATs/demos stay untouched — we only assert a clean
  exit); (2) a scriptable CLI smoke test driving the real `kf` binary in a
  throwaway temp dir via `KEYFLOWER_PASSPHRASE` (plant/perms/overwrite-refusal/
  info/wrong-pass/5 KB binary round-trip/tamper/forward-secrecy lockout/`passwd`
  re-wrap under a *different* passphrase); (3) two-flower pollination with a real
  cross-decrypt, plus a stdin/stdout pipe round-trip. 27 checks. Closed the gap where `npm test` ran only the library
  and `passwd` had no coverage at all. Added one tiny, documented hook to
  `cli.mjs` — `KEYFLOWER_NEW_PASSPHRASE` supplies the new passphrase so `passwd`
  is testable non-interactively; it does not change interactive behavior.
- **`ratchet.mjs` + `RATCHET-DESIGN.md`** — the self-healing **KEM double
  ratchet** (design memo written first, per this backlog). PQ analog of the Signal
  Double Ratchet: per-message symmetric chain (forward secrecy) + an **ML-KEM-768
  root ratchet on each direction change** (post-compromise security). The
  asymmetric step is FIPS 203 ML-KEM-768, **native in Node 24 / OpenSSL 3.5** —
  no Diffie-Hellman (honors the CRYPTO.md §4 PQ constraint), no new dependency,
  imports only `node:crypto`. `keyflower.mjs` and its pinned KAT vectors left
  untouched. Init from a `pollinate` shared root + an out-of-band ML-KEM prekey;
  header `{pub,ct,pn,n}` bound as GCM AAD; per-message AEAD key+nonce both derived
  from the one-time message key (no nonce-reuse); bounded skipped-key cache
  (`MAX_SKIP=1024`) for reordering. `node ratchet.mjs` self-test green: multi-turn
  conversation, responder-can't-send-first, forward secrecy, **self-healing after
  a full state compromise**, header+ciphertext tamper rejection, out-of-order
  delivery. NOT audited — implements a known pattern, not a reviewed protocol.
- **`cli.mjs`** — the `kf` command line (thin wrapper; `keyflower.mjs` and its
  pinned KAT vectors untouched). Commands: `plant` / `info` / `grow` / `encrypt`
  / `decrypt` / `pollen` / `pollinate` / `passwd` / `help`. `encrypt`/`decrypt`
  accept `-` for stdin/stdout (binary-safe; status line goes to stderr so it
  never corrupts a piped stream; piping needs `KEYFLOWER_PASSPHRASE`).
  - **At-rest flower = a `backup()` blob on disk**, mode `0600`, dir `~/.keyflower`
    mode `0700`. Unlock via no-echo passphrase prompt or `KEYFLOWER_PASSPHRASE`.
  - **Binary-safe file crypto**: a `KFLW\x01` container (magic | u32 header len |
    `{label,generation}` header | 12-byte nonce | 16-byte tag | ciphertext),
    sealed with the library's `messageKey` + AES-256-GCM. The header is
    diagnostics only; secrecy is entirely in the AEAD.
  - File encryption uses the flower's **current** root and does NOT auto-ratchet,
    so the same stored flower always re-opens its files. `grow` is the explicit
    ratchet; growing past a sealed file locks it out and the error says so.
  - Verified end-to-end (temp dir, `KEYFLOWER_PASSPHRASE`): plant + 0600/0700
    perms, overwrite-refusal, info, wrong-passphrase rejection, 5 KB binary
    round-trip byte-identical, tamper rejected, forward-secrecy lockout message,
    and full Alice/Bob pollinate → cross-decrypt. Library self-test still green.
- **`keyflower.mjs`** — the keystore + self-test. Botanical API:
  - `plant({ label, seed, entropy })` — grow a new flower. `entropy` = the
    SECRET; `seed` only drives the non-secret dynamics (Lesson 1).
  - `grow(flower, taps, n)` — the one-way symmetric ratchet (forward secrecy).
  - `encrypt` / `decrypt` — AES-256-GCM, per-message key, throws on tamper.
  - `pollen(flower)` / `pollinate(flower, own, peer)` — export pollen + agree a
    shared root out-of-band, NO Diffie-Hellman (keeps it post-quantum).
  - `growFromSim(flower, world, { generations, ticksPer, pollen })` — grow in a
    live sim garden; incoming pollen is the secret tap (`gardenTap` internal).
  - `backup(flower, pass)` / `restore(blob, pass)` — press/revive via scrypt +
    AES-GCM. HONEST: escrows the live root key (recoverability vs forward-secrecy
    trade-off).
- **`CRYPTO.md`** — primitives table, full threat model (assets; keyfile-not-
  hardware-PUF; defended adversaries: wiretap/tamper/seed-replay/pollination-
  eavesdrop/quantum; NOT-defended: live-flower exfiltration, backup escrow, nonce
  reuse, endpoint/side-channel, metadata), precise PQ argument, the two lessons,
  and **5 known-answer vectors reproduced live** under `keyflower/v1`.
- **`README.md`** — botanical showcase + garden API table.
- **`src/`** — vendored snapshot of `genome.js`/`rng.js`/`checkpoint.js`/
  `world.js`/`field.js` from `~/field-sim` (the exact import closure).
- **`package.json`** (`type:module`, `npm test`), **`.gitignore`**.

## Hard-won notes / caveats (don't trip on these)

- **The domain string is load-bearing.** `DOMAIN = "keyflower/v1"` feeds every
  HKDF `info`, so changing it changes **every derived key**. The rename from
  `field-puf/v1` is why the CRYPTO.md vectors were regenerated. Bump to `v2` only
  with intent, and regenerate the KATs.
- **`src/` is a VENDORED snapshot, not a live link.** If the field sim evolves its
  genome layout (N_OUT, inputSize, serializeGenome shape — e.g. the sim's
  multicellularity track adds outputs), re-vendor the 5 files AND regenerate the
  KAT vectors (they are pinned to the current genome layout). The sim and the
  keystore are now decoupled on purpose.
- **Vectors are pinned.** CRYPTO.md §6 vectors depend on `keyflower/v1` + the
  current genome layout + Node's HKDF/AES-GCM. Re-verify with the §6.6 snippet
  after any change that could touch key derivation.
- **Nonce discipline.** `encrypt` defaults to a fresh CSPRNG nonce; any
  manual-nonce caller (the future CLI) must never reuse a (root key, nonce) pair.

## Push recipe

PAT inline per-push, never persisted (see the user's GitHub-token-handling
preference). The plain inline-token URL fails on GitHub's redirect; use the
base64 extraheader. Repo was created + set private via the REST API with `curl`
(no `gh` in this env):

```bash
AUTH=$(printf 'x-access-token:%s' "$PAT" | base64 -w0)
git -c http.extraheader="Authorization: Basic $AUTH" \
    push https://github.com/justin-harvey/KEYflower.git main
```

## Note on the old location

The original `~/field-sim` copies (`puf-companion.mjs` untracked + `CRYPTO.md` +
the `🔐 PUF Companion` edits in `~/field-sim/BACKLOG.md`) were **superseded** by
this repo and cleaned up on 2026-12-06. KEYflower is the canonical home.
