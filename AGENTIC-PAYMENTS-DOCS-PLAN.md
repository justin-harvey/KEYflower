# Agentic payments documentation: plan (AP0 to AP5)

_Status (2026-12-31, later): **AP0 decided, AP1 to AP5 BUILT** on local branch `docs/agentic-payments` (off `card-rail/c3`), not committed, not merged, not pushed. Merge with the card rail branches as one deploy, only when Justin says so. Source of truth for the content: [`PAYMENT-RAILS.md`](PAYMENT-RAILS.md), [`AGENT-WALLET-PLAN.md`](AGENT-WALLET-PLAN.md) and [`CARD-RAIL-PLAN.md`](CARD-RAIL-PLAN.md)._

## AP0 decisions (Justin, 2026-12-31)

1. Tab name **Payments**; page title "Agentic payments". (Recommended, accepted.)
2. Docs branch off `card-rail/c3`, merged with the card rail in one deploy. (Default.)
3. Card path label **"In development: tested against a local simulator; sandbox pending"**. Never "available" or "live". (Accepted.)
4. **Marketing pages do NOT name Stripe** (Justin overrode the recommendation): "payment cards" / "the card company" on `site/*.html`; the wiki and setup portal name Stripe. Enforced by `test:site` ("does not name the card company").
5. Agent Gateway stays out of the Payments tab, under "Modules (preview)". (Default.)
6. Program-eligibility caveat in the wiki (`card-rail-limits`, `payments`), not on marketing beyond "depends on the card company's rules". (Default.)
7. Setup: ship both card guides, the sandbox guide marked blocked. (Accepted.)
8. **Justin (mid-session): two clearly separate paths**, one for Avalanche and all its features, one for Stripe and all its features, expressing their different benefits. Built as: hub `site/payments.html` with two full path columns (what it does, why choose it, status, own links), plus a detail page per path (`site/agent-wallet.html` = "On-chain wallet (Avalanche)" with a new features table; new `site/agent-cards.html` = "Payment cards" with built vs in-development features); wiki sections "Agentic payments", "On-chain wallet (Avalanche)", "Payment cards (Stripe)"; setup section "Agentic payments" with a chooser and one guide set per path.

## What was built (AP1 to AP5)

- **Marketing:** `site/payments.html` (new, noindex), `site/agent-cards.html` (new, noindex), `site/agent-wallet.html` retitled + features table, `site/index.html` payments preview shows both paths and links the tab; **Payments** in the masthead + footer of all nine pages, after Agents.
- **Wiki:** new `payments` (+ `PAYMENT-RAILS.md` pulled in whole), `card-rail`, `card-rail-limits`, `card-rail-roadmap`; the three wallet pages moved into "On-chain wallet (Avalanche)" and retitled, each with a path line at the top; `security-model` gained "Both payment paths" and "Payment cards (Stripe)"; home + releases updated. `CARD-RAIL-PLAN.md` is deliberately NOT pulled into the public wiki (it holds the sandbox account and financial-account ids).
- **Setup:** section "Agentic payments": `payments` (chooser), `agent-wallet` (moved, retitled), `card-rail-try` (simulator), `card-rail` (sandbox, blocked).
- **Code:** `scripts/card-rail-try.mjs` = `npm run card:try` (the real `kf wallet card` verbs against `test/card-stripe-mock.mjs`: policy, issue, an unlisted shop needs approval, webhook, approve / single-use / wrong merchant / over amount, status, auth-log) and `npm run test:card-try` (quiet gate). Repo-checkout only (imports the test simulator).
- **Cross-links:** README row, `SKILL.md` + `site/SKILL.md` section 6, `site/llms.txt` entry + boundary line, plan headers.
- **Tests updated:** `test:wiki` (tree titles, 10 noindex pages, pager), `test:setup` (noindex list), `test:site` (plain copy on both new pages, no Stripe on marketing, two-path hub structure, nav on every page, phone layout for the new pages).
- **Gates (2026-12-31):** root 229, `test:card` 169, `test:card-issuer` 129, `test:card-auth` 139, `test:card-try` ok, `test:setup` 47/47, `test:site` 230/230, `test:wiki` 200/201 (the one failure is the pre-existing S6 signature check), `wiki:check` + `setup:check` fresh.

## Original plan

## Goal

One **Agentic payments** tab across all three doc surfaces. It highlights how the two rails differ (Avalanche on-chain wallet vs Stripe cards), and it gets a setup guide that says how to turn each rail on and what it does. Today the payment docs cover only the Avalanche wallet, under the wiki's "Modules (preview)" section and the setup portal's "Agents" section, and the card rail exists only in plan files.

## The three surfaces (rules from `SITE-WIKI-SPLIT.md`)

| Surface | Source | Built by | Audience and rule |
|---|---|---|---|
| Marketing site | `site/*.html`, hand-written | none (static) | Anyone. Plain words, outcomes, short honest limits. No commands, flags, file names or milestone codes. |
| Wiki | `wiki/pages/*.md` + `wiki/manifest.json` (a page can also pull a root plan `.md` as a source) | `npm run wiki:build` → `site/wiki/` | Evaluators. How it works, limits, roadmaps, specs. |
| Setup portal | `setup/pages/*.md` + `setup/manifest.json` | `npm run setup:build` → `site/setup/` | Installers. What to type, in what order, how to check it worked. |

The wiki and setup portal copy their top nav from `site/index.html` at build time. The other six site pages each carry their own copy of the nav, so a new tab means seven hand edits plus two rebuilds.

## What exists today (inventory)

| Surface | Payments content now |
|---|---|
| Marketing | `site/agent-wallet.html` (Avalanche wallet page, not in the nav); an "Agent payments · preview" block on `site/index.html` (`#payments`) linking to it |
| Wiki, "Modules (preview)" | `agent-wallet`, `agent-wallet-limits` (pulls `AGENT-WALLET-THREAT-MODEL.md`), `agent-wallet-roadmap` (pulls `AGENT-WALLET-PLAN.md`), plus `agent-gateway`, `agent-gateway-limits`, `hidden-bouquets`. All `noindex: true` |
| Wiki, generated | `cli` page already lists `kf wallet card policy|issue|status|sweep|webhook|auth-log` (on the card-rail branches only) |
| Setup, "Agents" | `agent-wallet` guide (desk identity and policy, desk behind a tunnel, approvals, relayer) |
| Nothing yet | Any card rail page on any surface; any page comparing the rails |

## AP0: decisions (Justin, before any build)

1. **Tab name.** Recommended: **"Payments"** in the nav, with "Agentic payments" as the page title. Short enough for the nav bar; the page says "agentic".
2. **Branch and merge order.** The card rail code (C1 to C3) is only on `card-rail/c3`, and the wiki's CLI page is generated from the code. Recommended: build the docs on a branch off `card-rail/c3` (`docs/agentic-payments`) and merge card rail + docs together, so nothing on the live site describes commands `main` doesn't have.
3. **How the card rail is labelled while Stripe is blocked.** Recommended: "In development: tested against a local Stripe simulator; Stripe sandbox pending". Never "available" or "live".
4. **Naming Stripe on the marketing site.** Recommended: yes, factually ("works with Stripe Issuing cards"), with no partner wording, no Stripe logo, and no claims Stripe hasn't confirmed.
5. **Agent Gateway placement.** Recommended: it stays out of the Payments tab (it acts on someone else's regulated token, it doesn't spend the owner's money). It keeps its own page and stays under the wiki's "Modules (preview)".
6. **Program-eligibility caveat.** Recommended: say in the wiki (not the marketing page) that the card rail's use cases depend on Stripe's program rules (Standard vs Custom), linking `PAYMENT-RAILS.md`.

## AP1: marketing tab (`site/payments.html`)

- New page **`site/payments.html`**, "Agentic payments": one leash, two kinds of money.
  - Hero: what it does for the owner (the agent spends only what you approve; you can cut it off).
  - **Side-by-side comparison in plain words** (the heart of the tab): where the money is, who enforces the limit, what the agent can pay, how fast it settles, whether it can be undone, how it's protected.
  - **Use cases**, one column per rail (from `PAYMENT-RAILS.md`, reworded plainer).
  - **What's shared**: the same approvals, limits, kill switch and audit trail for both.
  - **Honest status**: on-chain wallet = test network only, unaudited; cards = in development, Stripe sandbox pending. Both: no real money.
  - Calls to action: "How it works" → wiki Payments section; "Set it up" → setup portal Payments section.
- Keep **`site/agent-wallet.html`** as the on-chain rail's detail page; retitle it "On-chain wallet (Avalanche)" and link it from the tab. No separate marketing page for the card rail until Stripe unblocks the sandbox: the tab's card column is enough.
- Nav: add **Payments** after Agents on all seven pages (`index`, `agents`, `identity`, `files`, `bouquet`, `agent-wallet`, `agent-gateway`); `aria-current="page"` on the new page.
- `site/index.html` `#payments` preview: mention both rails in one line each and link to `payments.html` instead of `agent-wallet.html`.
- New tooltip terms (they feed the generated glossary): single-use card, authorization check, settlement. Plain definitions, no jargon inside them.
- Sitemap: `npm run wiki:build` regenerates it; add `payments.html` if it isn't picked up automatically.
- **Done when:** the page reads with no acronyms a buyer wouldn't know, passes `npm run test:site`, and every link resolves.

## AP2: wiki section "Agentic payments"

New manifest section **"Agentic payments"** placed before "Modules (preview)". The three Agent Wallet pages move into it (slugs unchanged, so no links break).

| Slug | Title | Sources | Status |
|---|---|---|---|
| `payments` | Agentic payments: the two rails | new `wiki/pages/payments.md` + `PAYMENT-RAILS.md` + `payments-next.md` | new |
| `agent-wallet` | On-chain wallet (Avalanche): how it works | existing | moved |
| `agent-wallet-limits` | On-chain wallet: status & limits | existing | moved |
| `agent-wallet-roadmap` | On-chain wallet: roadmap | existing | moved |
| `card-rail` | Card rail (Stripe): how it works | new `wiki/pages/card-rail.md` | new |
| `card-rail-limits` | Card rail: status & limits | new `wiki/pages/card-rail-limits.md` + `card-rail-limits-next.md` | new |
| `card-rail-roadmap` | Card rail: roadmap | new `wiki/pages/card-rail-roadmap.md` + `CARD-RAIL-PLAN.md` + `card-rail-roadmap-next.md` | new |

- **`payments.md`** (the comparison page): the shared front half (tunnel, policy, signed intents, approvals) as one picture, then `PAYMENT-RAILS.md` pulled in whole: the comparison, use cases, the Stripe overlap ("what Stripe already has, and what KEYflower adds") and the eligibility question.
- **`card-rail.md`**: the flow from approval to charge (owner approves → single-use card capped to the intent → Stripe asks the webhook → exact-match check → approve or decline in under 2 s), the check order, single use and increments, what the checkout helper keeps away from the model, the monitor alerts (fallback approvals, approvals the webhook never made).
- **`card-rail-limits.md`**: sandbox blocked (OPEN-ITEMS 27), the 2-second fallback risk, classical card rails (no post-quantum past KEYflower's side), settlement differences and force posts, Standard-program use-case limits, unaudited.
- **`card-rail-roadmap.md`**: C0 to C7 at a glance, with C1 to C3 marked built and C4 to C7 on hold until Stripe answers.
- Existing Agent Wallet pages: retitle with "On-chain wallet (Avalanche)", and add one line at the top of each linking the comparison page.
- Wiki home (`index.md`) and `for-ai-agents`: link the new section.
- **Done when:** `npm run wiki:check` is fresh, `npm run test:wiki` has no new failures (the S6 signature failure is known and separate), and no em dashes.

## AP3: setup portal section "Agentic payments"

New setup section **"Agentic payments"**, placed after "Agents". The existing `agent-wallet` task moves into it.

| Slug | Kind | Title | Needs |
|---|---|---|---|
| `payments` | guide | Choose a payment rail | `connect-agents` |
| `agent-wallet` | guide | On-chain wallet (Avalanche Fuji) | existing; moved |
| `card-rail-try` | guide | Try the card rail on your machine (simulator) | `install` |
| `card-rail` | guide | Card rail with a Stripe sandbox | `card-rail-try` |

- **`payments`**: a short chooser (pay on-chain payees → on-chain wallet; pay ordinary merchants → card rail), what each one turns on, and what stays the same (desk, policy, approvals, kill switch). Links the wiki comparison.
- **`card-rail-try`**: the path that works today with no Stripe account. Run the issuer and the webhook against the local Stripe simulator (`test/card-stripe-mock.mjs`), make a card policy, issue a card for one intent, send a matching and a mismatching charge, read `kf wallet card auth-log`. The simulator has no launcher today (it is only imported by the tests), so AP3 adds a small supported way to start it, such as an npm script (a code change with its own test).
- **`card-rail`**: the real sandbox. Before you start: a Stripe **sandbox** (never live), Issuing turned on, timeout set to decline, the financial account open (link to the known blocker). Steps: keys in environment variables only (`KEYFLOWER_STRIPE_KEY`, `KEYFLOWER_STRIPE_WEBHOOK_SECRET`; never flags, never printed), `kf wallet card policy` → `issue` → `status`, run `kf wallet card webhook`, forward events with `stripe listen --forward-to localhost:8787/stripe/issuing --events issuing_authorization.request,issuing_authorization.created,issuing_authorization.updated`, check with `auth-log` (exit 2 means an alert), clean up with `sweep`. A "what this turns on" box at the top.
- Every command and flag is copied from `node cli.mjs wallet card <sub> --help` on the branch, not from the plan.
- **Done when:** `npm run setup:check` is fresh, `npm run test:setup` passes, and someone can follow `card-rail-try` start to finish on a clean checkout (run it once in a scratch home directory).

## AP4: cross-links and machine-readable docs

- `README.md`: one short "Agentic payments" paragraph linking the tab and `PAYMENT-RAILS.md`.
- `site/llms.txt` and `SKILL.md`: add the card rail and the comparison page, with the same status labels as AP0 item 3.
- `wiki/pages/releases.md`: note the docs change (no version bump unless Justin asks).
- `CARD-RAIL-PLAN.md`, `AGENT-WALLET-PLAN.md`: link the wiki and setup pages once they exist.

## AP5: gates and release

- Run: `npm run wiki:build`, `npm run setup:build`, then `wiki:check`, `setup:check`, `test:wiki`, `test:setup`, `test:site`, and `npm test` (root suite).
- Claim review, page by page: nothing says "live", "available" or "production" for either rail; no real-money wording; Stripe named factually only; no em dashes.
- Release: pushing to `main` deploys Netlify. Merge only when Justin says so, as one deploy with the card rail branches (AP0 item 2). Docs-only follow-ups use `[skip netlify]`.

## Open questions for Justin

- AP0 items 1 to 6 (tab name, branch order, card rail label, naming Stripe, gateway placement, eligibility caveat).
- Should the setup guide wait for Stripe's answer, or ship with the simulator path (`card-rail-try`) now and the sandbox guide marked "blocked"? Recommended: ship both, sandbox guide marked blocked.
