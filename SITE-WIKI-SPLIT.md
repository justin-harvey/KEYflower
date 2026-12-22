# Marketing site → Wiki + Setup Portal: extraction map

Status: **plan approved (2026-12-21).** Justin accepted all four recommendations
(see "Decisions" at the end). Nothing has been moved or rewritten yet; next step
is P1.
This document says, page by page, what stays on the marketing site, what moves
to a new wiki, and what moves to a setup portal.

## The rule

| Surface | Audience | Answers | Allowed |
|---|---|---|---|
| **Marketing site** | Anyone: a founder, an ops lead, a curious developer | "What problem does this solve, and roughly how?" | Plain words, outcomes, short honest limits, 2 to 4 numbers. Almost no acronyms. No commands, flags, file names, file modes, module names, milestone codes. |
| **Wiki** | People evaluating or learning it | "How does it work, exactly, and where does it stop?" | Concepts, algorithm names, threat models, benchmarks, specs, glossary, roadmaps. |
| **Setup portal** | People actually installing it | "What do I type, and in what order?" | Commands, flags, config files, copy buttons, the interactive tools (pollinate, garden). |

A good test for any sentence on the marketing site: *would a non-technical
buyer understand it, and does it describe something the product does for them?*
If it describes how the product is built, it belongs in the wiki. If it tells
you what to type, it belongs in the portal.

## What the site looks like today

Nine HTML pages under `site/`. Every one mixes all three layers. Counted on the
current pages:

- **Dozens of acronyms and spec names** on marketing surfaces, including
  ML-KEM-1024, ML-DSA-87, AES-256-GCM, HKDF-SHA384, PBKDF2-HMAC-SHA384, CNSA 2.0,
  FIPS 140-3, MCP, NAT, TOFU, CRL, OCSP, X.509, mTLS, TPM, HSM, AKE, AAD, NDJSON,
  WebRTC, GGwave, ESM, ERC-3643/4337/7579, EIP-712, EVM, ECDSA, ERC-1271, KYC,
  DEX, RPC, L1, CSPRNG.
- **Internal codes** that mean nothing to outsiders: ID1 to ID5, L1 to L7, M0 to
  M7, `keyflower/agent-spend/v1`, "19th ML-DSA-87 domain", `kf2ckpt:`,
  `MAX_SKIP`, precompile address `0x0300...0087`.
- **Full quick-start terminals** (tabbed, copyable) on agents, identity, files,
  gateway and garden pages.
- **110 glossary tooltips** (`.term`), which are a symptom: the copy needs a
  dictionary to be read.

## Page-by-page map

Legend: **KEEP** = stays on marketing (often rewritten plainer).
**WIKI** = moves to the wiki page named. **PORTAL** = moves to the setup portal.

### `index.html` (landing)

| Block | Verdict | Notes |
|---|---|---|
| Hero headline "Post-quantum encryption, identity and AI-agent tunnels…" | KEEP, rewrite | Lead with the outcome, e.g. *"Keep your files, your identity and your AI agents' conversations private, even from future quantum computers. No cloud account, no certificate authority."* |
| "Replaces GPG, PGP/SSH keys, CRLs and mTLS plumbing…" | KEEP, rewrite | Say what it replaces in plain words: "the tangle of key files, signing tools and certificate setups most teams stitch together." Product names list → WIKI `Comparisons`. |
| `npm i -g keyflower` install strip | PORTAL | Marketing keeps one button: "Get started →" to the portal. |
| Spec bar (ML-KEM-1024 / ML-DSA-87 / AES-256-GCM / 0 deps / 186 checks) | WIKI `Cryptography at a glance` | Replace with 3 plain badges: "Quantum-resistant", "No outside dependencies", "Open source (MIT)". |
| "Choose your path" 3 cards | KEEP, rewrite | Good structure. Strip the "Replaces" lines of jargon (plaintext MCP pipes, known_hosts, `.env`, HSM). |
| Payments preview | KEEP, mostly | Already the plainest block on the site. Drop "smart account", "ML-DSA-87", "Avalanche Fuji testnet" → "a test network". |
| FIG. 01 "Four planes, one keyfile" + "14 Domain-Separated ML-DSA-87 Contexts" | WIKI `Architecture` | Marketing can keep a simplified picture with plain labels (Your key / Your files / Your connections / Your identity). |
| "Why post-quantum" (Grover, Shor, harvest-now-decrypt-later) | WIKI `Why post-quantum` | Marketing keeps one sentence: *"Attackers are recording encrypted traffic today to unlock it later with quantum computers. KEYflower never sends the kind of key exchange they can record."* |
| "Honest boundaries" | KEEP, short | Trust signal, keep it. Plain version: not yet independently audited; protects data stored and sent, not a hacked computer; not government-certified yet. Full list → WIKI `Security model & limits`. |
| "src/suite.mjs … enforced across 33 modules" | WIKI `Cryptography at a glance` | |
| Proof: 186/186, 6 to 11 ms, 235 ms, 100% blocked | KEEP 2 or 3, rewrite | e.g. "Adds a few milliseconds to each message", "Reconnects in under a quarter second", "Blocked every attack in our red-team suite". Test-command names and audit-pack file names → WIKI `Benchmarks` / `Audit pack`. |
| "Try it in the browser" (Mechanics / Garden / Pollinate) | KEEP Mechanics; Garden + Pollinate → PORTAL | See those pages below. |
| llms.txt / SKILL.md links | WIKI `For AI agents` | Machine-facing, stays technical. Footer link only. |
| Version strip "v0.3.1 · CNSA 2.0" in nav | WIKI `Releases` | |

### `agents.html` (AI agents & MCP)

| Block | Verdict | Notes |
|---|---|---|
| Hero | KEEP, rewrite | *"Let your AI agents talk to each other and to your tools privately, and only use the tools you allow."* "MCP" at most once, explained inline. Drop NAT, "blind relay" → "even when both sit behind home or office routers". |
| "What it replaces" | KEEP, rewrite | Plain: "open, unencrypted connections between agents", "custom tunnels and port-forwarding", "a full certificate setup just so two agents can talk", "one shared master key for every customer". |
| How it works 01 to 06 | Split | Each card keeps a one-line plain outcome on marketing (Drop-in / No open ports / Heals itself after a leak / Only the tools you allow / Survives dropped connections / One key per customer). The mechanism text (0600 sockets, 3-message AKE, `--room auto`, HKDF chain, `MAX_SKIP`, `kf2ckpt:`, msg/ack/rekey framing) → WIKI `Agent tunnels: how it works`. Command footers → PORTAL. |
| Quick start (4 tabs: Relay & pair, MCP over relay, Local socket, Garden) | PORTAL | `Connect two agents` guided setup. Also `policy.json` example → PORTAL `Tool policy builder` + WIKI `Tool policy reference`. |
| "Building an agent? import keyflower/handshake…" | WIKI `Library API` | |
| Benchmarks table (7 rows) | WIKI `Benchmarks` | Marketing keeps the 2 numbers from the landing. |
| Honest boundaries (AAD metadata, relay sees IPs, `--pad-bucket`, not a sandbox) | KEEP 2 lines plain; detail → WIKI `Security model & limits` | Plain: "The relay can see that two agents are talking, never what they say." "Tool limits are not a sandbox: still isolate untrusted tools." |

### `identity.html`

| Block | Verdict | Notes |
|---|---|---|
| Hero "Sign, verify and revoke without a CA" + ML-DSA-87, ID1-ID5 | KEEP, rewrite | *"Prove who you are, sign what you ship, and cut off a stolen key, with no certificate company in the middle."* |
| "What it replaces" (PGP .asc, known_hosts, X.509 CRL/OCSP) | KEEP, rewrite | "Key servers, 'do you trust this key?' prompts, and certificate revocation setups." |
| Five pieces ID1 to ID5 + 14 signing domains | Split | Marketing: five plain cards with no codes (Share a public card / Trust a specific person / Sign files / Prove it's really you / Rotate or cancel a key). Mechanism (file modes, scopes, SHA-384 digest, nonces, channel binding, dual-signed rotation, `revoked.json`, domain separation) → WIKI `Identity` (seed from ID-DESIGN.md). |
| Quick start (4 tabs) | PORTAL `Identity setup` | |
| Library import line | WIKI `Library API` | |
| Honest boundaries | KEEP 1 to 2 lines plain; rest → WIKI | "You share cards and cancellations yourself; there is no central directory." "Check the fingerprint in person or by phone; that check is what makes trust real." |

### `files.html` (Keys & files)

| Block | Verdict | Notes |
|---|---|---|
| Hero | KEEP, rewrite | *"One password-protected key that encrypts your files, can be locked to one computer, and pairs with another device without ever going online."* Drop TPM 2.0 → "the security chip already in your computer". |
| "What it replaces" (6 items) | KEEP 3 or 4, rewrite | Drop Diffie-Hellman, HSM, `.env`, OpenSSL enc. Keep "passwords and keys sitting in plain files", "keys that work anywhere once stolen", "secrets pasted into chat or email". |
| Six jobs 01 to 06 | Split | Plain one-liners stay. PBKDF2/AES/365-day keyring/`--epoch`, TPM sealing + tpm2-tools, NDJSON REPL + file-drop, QR fountain codes / WebRTC / GGwave, double ratchet, 16-byte view tag + cryptoperiod → WIKI `Keys & files: how it works`, `Hardware binding`, `Living keys`, `Pairing transports`, `Encrypted chat`, `Key health`. |
| Quick start (5 tabs) | PORTAL | |
| Proof (0 bits in seed, 100% QR recovery at 50% loss, 3 turns) | KEEP 1, rewrite | "Pairs reliably by QR code even when half the frames are missed." The seed-replay claim → WIKI `Mechanics`. |
| Honest boundaries | KEEP 2 lines plain | "Anyone with your key file and password has your keys, unless it's locked to your computer's chip." "Not yet government-certified." |

### `bouquet.html` (Mechanics)

This is the metaphor explainer. It is the right *idea* for marketing and the
wrong *depth*.

| Block | Verdict | Notes |
|---|---|---|
| Interactive bouquet + Plant / Grow / Cross-pollinate / Live ticks | KEEP | The visual is the brand. |
| Headline "The hard part of encryption was never the lock…" | KEEP | Strong, already plain. Cut the RSA/ECC/Diffie-Hellman and CNSA 2.0 primitive list from the subhead. |
| Six-step list | KEEP, rewrite | Each step as one sentence of outcome: Plant (start a key nobody can guess), Grow (move forward, old keys can't be recovered), Separate (your files stay readable), Pollinate (pair without sending a key), Heal (a leak fixes itself), Seal (locked with your password or your computer's chip). Module names (`living.mjs`, `storage.mjs`, `migration.mjs`) → WIKI. |
| Four "Role" cards (Identity / Ratcheting root / Storage keyring / Session ratchet) | WIKI `Key roles` | |
| "Visual model (L5)" + cryptoperiod slider | KEEP the slider, rewrite label | "Keys age like flowers: rotate before they wilt." Drop `cryptoperiodStatus().health`, "32-hex view tag", `kf storage rotate + kf reseal` → WIKI `Key health`. |
| "Paste a real view tag from kf view" | PORTAL | It's a tool for people who already run it. |
| Mechanic 01 to N long-form (genome as mixer, formulas `rootₙ = HKDF-SHA384(…)`, raw-weights leak, key separation, AAD) | WIKI `Mechanics (deep dive)` | Seed from CRYPTO.md. Marketing keeps the two "lessons" as two plain sentences: *"The pattern is public; the randomness is the secret."* and *"We never use the flower itself as the key."* |
| "Browser sketch uses SHA-256, real suite uses CNSA 2.0" note | WIKI | Marketing: "This page is a picture of the idea, not the real encryption." |

### `garden.html` (multi-flower garden & topology view)

Functionally a **tool**: plant drawers, import drawers, topology map, telemetry,
plot specimens, "Run a real garden" commands.

| Block | Verdict | Notes |
|---|---|---|
| Whole interactive view | PORTAL `Garden view` | It visualises a garden you configured. |
| Ring / star / mesh concept | WIKI `Gardens & topologies` | |
| "Run a real garden on Node 24+" commands | PORTAL `Multi-tenant setup` | |
| Marketing | One sentence + screenshot on agents page | "Give every customer or agent its own key, see them all on one map, and retire one without touching the rest." |

### `pollinate.html`

Also a **tool**: pick a transport, show/scan QR, WebRTC offer/answer, sound,
exchange grains, confirm fingerprint.

| Block | Verdict | Notes |
|---|---|---|
| Whole page | PORTAL `Pair two devices` | Rename for normies in the portal nav ("Pair two devices"), keep "pollinate" as the brand verb inside. |
| "Which transport?" comparison | WIKI `Pairing transports` (and a short version in the portal) | |
| Marketing | Mention only | "Pair two devices by QR code, local network or sound, with nothing sent over the internet." |

### `agent-wallet.html` (preview)

| Block | Verdict | Notes |
|---|---|---|
| Status banner listing M1 to M7 | WIKI `Agent Wallet roadmap` | Marketing: one line "Preview: tested on a test network, not audited, not for real money yet." |
| Hero "You keep the wallet. Your agent gets a leash." | KEEP | Excellent. Drop ERC-4337 / ERC-7579 from the subhead. |
| The problem | KEEP, light edit | Remove ERC names. |
| The rule (3 tiers) | KEEP | Drop PAY/TRANSFER/CALL codes and ERC-20 → "stablecoins". |
| "Worst a prompt-injected agent can do…" | KEEP | Strong trust line. |
| How it works: 4 gates (MCP tunnel, desk preflight + ML-DSA-87, verifying relayer + EIP-712, on-chain KeyflowerSpendModule) | Split | Marketing: "Three independent checks, any one can say no: your private channel, your local rules, and the account itself." Full gate detail → WIKI `Agent Wallet: how it works`. |
| Safety model table (6 properties) | WIKI | Marketing keeps "Self-custody" and "Instant kill switch" as plain lines. |
| Where it fits (6 use cases) | KEEP 4 | Drop "Optional single-venue swaps (M6)" and "hashed calldata commitment". |
| What it is not | KEEP | Plain already; drop "dev-only EVM tooling". |
| Honest limits (long M0 to M5 paragraph) | WIKI `Agent Wallet: status & limits` | Marketing keeps 3 bullets: testnet only, needs an independent audit before real money, personal use (spending others' money has legal rules). |
| Milestone plan table M0 to M7 | WIKI `Agent Wallet roadmap` | Seed from AGENT-WALLET-PLAN.md. |

### `agent-gateway.html` (ERC-3643 preview)

The most specialised page. Its audience (tokenized-asset issuers, transfer
agents, compliance) is not "normie", but they are also not cryptographers.

| Block | Verdict | Notes |
|---|---|---|
| Hero "AI agents that can act on regulated assets without holding the keys." | KEEP | |
| "Agents contain. People release. People move value." + 3 tiers | KEEP | The best plain copy on the site. |
| The problem (ERC-3643, multisig) | KEEP, rewrite | "Tokenized funds and bonds have an admin role that can freeze, pause, and move holdings…" ERC-3643 named once, as "the standard for regulated tokens". |
| How it works (4 gates) + EIP-712 fingerprint paragraph | Split, like the wallet | Marketing keeps: "Every action leaves a signed record of who asked, why, and on what evidence, that still proves itself decades from now." Rest → WIKI `Agent Gateway: how it works`. |
| Safety table | WIKI | Marketing keeps "Slow to grant, instant to revoke" + "Agents can't approve themselves". |
| Where it fits (6 use cases) | KEEP | Already plain. |
| What it is not | KEEP | |
| Honest limits (Avalanche L1 precompile, `setOnChainPqPolicy`, T-REX v4.1.6, ONCHAINID, `setGuardianPqIdentity`, `approveWithPq`) | WIKI `Agent Gateway: status & limits` | Marketing: "Preview. Tested against the real token standard on a local test network. Not audited." |
| Try it (`kf erc3643 …`) | PORTAL `Agent Gateway setup` | Seed from ERC3643-AGENT.md + contracts/FUJI-RUNBOOK.md. |

## Proposed wiki structure

Most of the wiki already exists as repo markdown. The work is mostly
re-homing, not writing.

```
Wiki
├── Start here: what KEYflower is, in one page
├── Concepts
│   ├── Why post-quantum                 ← index "Why post-quantum", CRYPTO.md
│   ├── The flower metaphor & mechanics  ← bouquet.html long form, CRYPTO.md lessons
│   ├── Key roles                        ← bouquet.html role cards
│   ├── Architecture                     ← index FIG. 01
│   └── Gardens & topologies             ← garden.html, agents card 06
├── Features (how each works)
│   ├── Keys & files / Hardware binding / Living keys / Key health
│   ├── Pairing transports               ← files 04, pollinate "Which transport?"
│   ├── Encrypted chat & the ratchet     ← RATCHET-DESIGN.md
│   ├── Agent tunnels                    ← agents 01 to 05
│   ├── Tool policy reference            ← agents policy.json
│   ├── Relay                            ← agents 02, relay/
│   └── Identity (cards, pins, signatures, proofs, rotation, revocation) ← ID-DESIGN.md
├── Modules (preview)
│   ├── Agent Wallet: how it works / status & limits / roadmap ← AGENT-WALLET-PLAN.md, AGENT-WALLET-THREAT-MODEL.md
│   └── Agent Gateway: how it works / status & limits          ← ERC3643-AGENT.md, contracts/AVALANCHE-L1-MLDSA87.md
├── Security
│   ├── Security model & limits          ← every page's "Honest boundaries", merged
│   ├── Cryptography at a glance         ← index spec bar, CRYPTO-INVENTORY.md
│   ├── CNSA 2.0 & FIPS status           ← index CNSA notes, scripts/fips-check.mjs
│   ├── Wire format                      ← WIRE-FORMAT.md
│   └── Audit pack                       ← CRYPTO.md, PRODUCTION-GATES.md
├── Benchmarks                           ← agents table, index + files proof
├── Reference
│   ├── CLI reference (every kf verb)    ← generate from cli.mjs help
│   ├── Library API (21 subpaths)        ← llms.txt list
│   └── Glossary                         ← harvest all 110 .term tooltips, dedupe
├── For AI agents                        ← llms.txt, SKILL.md
└── Releases & changelog
```

## Proposed setup portal structure

The portal is where commands live. Everything here exists today as quick-start
tabs or the two interactive tools.

```
Setup portal
├── Install                       ← landing install strip
├── Plant your first key          ← files "Files" tab
├── Lock it to this computer      ← files "TPM" tab
├── Pair two devices (pollinate)  ← pollinate.html, files "Pair offline" tab
├── Encrypted chat                ← files "Chat" tab
├── Living keys                   ← files "Live keys" tab, bouquet "paste a view tag"
├── Connect two agents            ← agents "Relay & pair", "MCP over relay", "Local socket"
├── Tool policy builder           ← agents policy.json (form that writes the JSON)
├── Run your own relay            ← relay/ Docker + Fly.io
├── Multi-tenant garden           ← agents "Garden" tab, garden.html commands
├── Garden view                   ← garden.html
├── Identity: share, sign, prove, rotate, revoke ← identity quick-start tabs
├── Agent Gateway setup           ← gateway "Try it", FUJI-RUNBOOK.md
└── Check your install            ← npm test, fips:check
```

## Acronym budget for the marketing site

Target: **five or fewer**, each explained in place the first time.

| Keep (explained once) | Replace with plain words |
|---|---|
| AI | ML-KEM-1024, ML-DSA-87 → "quantum-resistant encryption / signatures" |
| QR | AES-256-GCM, HKDF, PBKDF2, SHA-384 → drop |
| MCP (agents page only, "the standard way AI agents use tools") | TPM 2.0 → "the security chip in your computer" |
| | NAT → "behind a router" |
| | CA, CRL, OCSP, X.509 → "certificate company", "cancel a key" |
| | TOFU, AKE, AAD, NDJSON, ESM → drop |
| | GPG, PGP, SSH, mTLS, HSM → product names only in WIKI `Comparisons` |
| | CNSA 2.0, FIPS 140-3 → "built on the algorithms the U.S. government requires for its own secrets; formal certification still ahead" |
| | ERC-3643 / 4337 / 7579, EIP-712, EVM → "regulated tokens", "your own on-chain account" |
| | WebRTC, GGwave → "local network", "sound" |

Brand verbs (plant, grow, pollinate, garden, flower) stay. They are the
metaphor, and the metaphor is the normie on-ramp. Each gets a plain gloss the
first time ("pollinate: pair two devices").

## Knock-on work the split creates

1. **Site tests encode the technical copy.** `test/site-browser.mjs` asserts
   that marketing pages contain `kf pair`, `MAX_SKIP`, `ID1-ID5`, `revoked.json`,
   `*.kfsig`, `--epoch`, `WIRE-FORMAT.md`, `test:fuzz`, `14 domains`, and minimum
   tooltip counts (10 / 6 / 10). Those assertions have to move to the wiki and
   portal pages, and the marketing checks should flip to *plain-language* checks
   (for example: no `kf ` commands, no `--flags`, acronym count under budget).
2. **Tooltips shrink.** With jargon gone, most of the `.term` tooltips go
   away. Harvest all of them into the wiki Glossary first so none of that
   writing is lost.
3. **`llms.txt` and `SKILL.md` stay technical.** They serve machines. Point
   them at the wiki and portal instead of the marketing pages.
4. **SEO titles and descriptions** are currently packed with ML-KEM / ML-DSA /
   ERC terms. Marketing pages get plain-language titles; the wiki pages pick up
   the technical keywords (developers do search for "ML-KEM-1024 Node").
5. **No em dashes** anywhere, same house rule as today.

## Decisions (Justin, 2026-12-21: all four recommendations accepted)

1. **Wiki technology: static pages under `site/wiki/`**, rendered from the repo
   markdown by a small zero-dependency build script, reusing the brand CSS, on
   the same Netlify deploy. (Rejected: GitHub wiki, separate from the brand; a
   docs framework such as Starlight or Docusaurus, which adds a toolchain.)
2. **Setup portal: its own `/setup` section** (`site/setup/`), app-like, holding
   the interactive tools (pollinate, garden view) and the guided commands.
3. **Agent Wallet and Agent Gateway stay on the marketing site** as short pages
   built from their plain copy, each with a clear "preview, not audited" line.
4. **Order of work:**
   - **P1** build the wiki and portal skeletons and move content into them.
     Nothing is deleted from the marketing pages yet, so nothing is lost.
   - **P2** rewrite the marketing pages in plain language and remove the
     content that moved.
   - **P3** move the technical assertions in `test/site-browser.mjs` to the wiki
     and portal pages, and add plain-language checks for the marketing pages
     (no `kf ` commands, no `--flags`, acronym count within budget).
