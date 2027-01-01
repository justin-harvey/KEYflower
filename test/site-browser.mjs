// site-browser.mjs — Playwright headless browser verification for the KEYflower
// site pages (index.html, agents.html, identity.html, files.html, bouquet.html,
// the setup portal under setup/, including its two tools setup/garden.html and
// setup/pair.html, and the wiki).
//
// Verifies:
//   1. Zero JS/console errors across all pages (ignoring offline CDN PixiJS).
//   2. Zero em dashes across user-facing copy on all pages.
//   1b. Feature pages (agents/identity/files): plain cards that each end in a
//      wiki link, no command blocks (they live in the portal), short limits.
//   1d. Plain language on the four W7 pages (scripts/plain-copy.mjs), and their
//      old technical copy on the wiki and portal pages that own it.
//   1c. Phone (390px): no page scrolls sideways and the masthead stays one row.
//   3. setup/garden.html Topology Map geometry: every node's text elements sit strictly
//      inside its circle disc (no text-circle collisions), no two plot circles
//      overlap across ring/star/mesh topologies + newly planted plots, and
//      interactive controls (tick, migrate, rotate alerts, plant, retire, #g=).
//   4. bouquet.html mechanics explainer: Plant / Grow / Cross-pollinate, storage
//      cryptoperiod slider + Rotate storage key, and #view= / #health= deep links.
//   5. setup/pair.html SDP-over-QR codec (single-frame + fountain fallback) and
//      live WebRTC "Show offer QR" canvas rendering.
//   7. Wiki (site/wiki/, built by scripts/build-wiki.mjs): /wiki/ renders with
//      the full manifest nav, every page resolves with zero errors, every
//      marketing page links to it, and wiki pages pass the phone layout check.
//   8. Setup portal (site/setup/, built by scripts/build-setup.mjs): every task
//      resolves, Mark as done persists, the Tool policy builder writes a valid
//      policy, the old pollinate.html / garden.html URLs 301 to the portal
//      (the test server reads site/_redirects, like Netlify), phone layout.
//
// Run: npm run test:site (skips cleanly with exit 0 if playwright-core is absent).

import { createServer } from "node:http";
import { readFile, existsSync, readdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { encodeSdpQr, createSdpQrDecoder, SDP_QR_PREFIX } from "../site/lib/sdp-qr.mjs";
import { loadManifest, pagesOf } from "../scripts/build-wiki.mjs";
import { loadManifest as loadSetupManifest, tasksOf, taskFile } from "../scripts/build-setup.mjs";
import { readFileSync } from "node:fs";
import { buildGardenViewerUrl } from "../site/flowers/lib/garden-view.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SITE = join(HERE, "..", "site");
const require = createRequire(import.meta.url);

let pass = 0, fail = 0;
function check(name, cond, detail = "") {
  if (cond) {
    pass++;
    console.log(`  ok   ${name}`);
  } else {
    fail++;
    console.error(`  FAIL ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

// --- 0. Pure Node unit checks for SDP-over-QR codec (always runs, zero dep) ---
console.log("0. SDP-over-QR codec (pure Node)");
{
  const smallSdp = Buffer.from(JSON.stringify({
    t: "offer",
    s: "v=0\r\no=- 12345 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host\r\n",
  })).toString("base64");
  const enc = await encodeSdpQr(smallSdp);
  check("compact SDP uses single-frame QR mode", enc.mode === "single" && enc.K === 1);
  const frame = enc.nextFrame();
  check("single-frame QR carries KF2SDP: prefix", frame.startsWith(SDP_QR_PREFIX));
  const dec = createSdpQrDecoder();
  const st = dec.push(frame);
  check("single-frame SDP decoder completes in 1 push", st.ok && st.done && st.mode === "single");
  const got = await dec.result();
  check("single-frame SDP round-trips byte-identical", got === smallSdp);

  // Oversized incompressible blob triggers automatic fountain fallback
  let big = "";
  let x = 0x12345678;
  for (let i = 0; i < 4000; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    big += String.fromCharCode(33 + ((x >>> 16) % 90));
  }
  const bigEnc = await encodeSdpQr(big);
  check("oversized SDP falls back to fountain QR mode", bigEnc.mode === "fountain" && bigEnc.K >= 2, `mode=${bigEnc.mode} K=${bigEnc.K} gz=${bigEnc.gzBytes}`);
  const bigDec = createSdpQrDecoder();
  let steps = 0, done = false;
  while (!done && steps < bigEnc.K * 40) {
    const res = bigDec.push(bigEnc.nextFrame());
    done = !!res.done;
    steps++;
  }
  check("fountain SDP fallback decodes cleanly", done && (await bigDec.result()) === big);
}

// --- locate playwright-core (optional browser verification) -------------------
let chromium;
for (const p of [join(process.env.HOME, "interactive-book-club", "node_modules", "playwright-core")]) {
  if (existsSync(p)) { chromium = require(join(p, "index.js")).chromium; break; }
}
if (!chromium) {
  console.log("SKIP browser checks: playwright-core not found");
  console.log(`\nsite-browser: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}

// --- static server for site/ --------------------------------------------------
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".md": "text/markdown; charset=utf-8",
};
// Netlify-style redirects from site/_redirects ("/from /to 301"), so the old
// tool URLs are tested exactly as they will be served.
const REDIRECTS = new Map(readFileSync(join(SITE, "_redirects"), "utf8").split("\n")
  .map((l) => l.trim()).filter((l) => l && !l.startsWith("#"))
  .map((l) => l.split(/\s+/)).map(([from, to, code]) => [from, { to, code: Number(code) || 301 }]));
// The response headers Netlify will send (site/_headers), so the pages are
// tested under their real Content-Security-Policy.
const HEADERS = {};
{ let path = null; for (const l of readFileSync(join(SITE, "_headers"), "utf8").split("\n")) { if (/^\//.test(l)) HEADERS[path = l.trim()] = {}; else if (/^\s+\S/.test(l)) { const at = l.indexOf(":"); HEADERS[path][l.slice(0, at).trim().toLowerCase()] = l.slice(at + 1).trim(); } } }
const server = createServer((req, res) => {
  const url = decodeURIComponent(req.url.split("?")[0]);
  const redirect = REDIRECTS.get(url);
  if (redirect && redirect.code >= 300 && redirect.code < 400) {
    res.writeHead(redirect.code, { location: redirect.to });
    res.end();
    return;
  }
  const file = join(SITE, url.endsWith("/") ? `${url}index.html` : url);
  readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); res.end("not found"); return; }
    res.writeHead(200, { "content-type": MIME[extname(file)] || "application/octet-stream", ...HEADERS[url] });
    res.end(buf);
  });
});
await new Promise((r) => server.listen(0, r));
const PORT = server.address().port;

let exe;
for (const d of ["1255", "1243", "1217", "1181"]) {
  const p = join(process.env.HOME, ".cache/ms-playwright", `chromium-${d}`, "chrome-linux64", "chrome");
  if (existsSync(p)) { exe = p; break; }
}

const browser = await chromium.launch({
  executablePath: exe,
  args: ["--disable-features=WebRtcHideLocalIpsWithMdns"],
  env: {
    ...process.env,
    XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME || "/tmp/kf-pw-xdg-cfg",
    XDG_CACHE_HOME: process.env.XDG_CACHE_HOME || "/tmp/kf-pw-xdg-cache",
  },
});

async function openCleanPage(path) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const errors = [];
  page.on("pageerror", (e) => {
    if (!/PIXI is not defined/i.test(String(e))) errors.push(String(e));
  });
  page.on("console", (m) => {
    if (m.type() === "error") {
      const txt = m.text();
      const loc = m.location()?.url || "";
      if (!/cdn\.jsdelivr\.net/i.test(loc) && !/cdn\.jsdelivr\.net|ERR_INTERNET_DISCONNECTED|ERR_NAME_NOT_RESOLVED|PIXI/i.test(txt)) {
        errors.push(txt);
      }
    }
  });
  await page.goto(`http://localhost:${PORT}/${path}`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(350);
  return { page, errors };
}

try {
  // --- 1. index.html ---------------------------------------------------------
  // W7 rewrote the landing and the three feature pages in plain language
  // (SITE-WIKI-SPLIT.md): the technical copy they used to carry now lives on the
  // wiki and portal pages that own it, checked in 1d.
  console.log("\n1. site/index.html");
  {
    const { page, errors } = await openCleanPage("index.html");
    check("index.html loads with zero page/console errors", errors.length === 0, errors.join("; "));
    const info = await page.evaluate(() => {
      const text = document.body.innerText;
      const fig = document.querySelector(".schematic-box svg")?.getBoundingClientRect();
      const heroSvg = document.querySelector(".hero-backdrop")?.getBoundingClientRect();
      const pathHrefs = [...document.querySelectorAll("#paths a[href]")].map((a) => a.getAttribute("href"));
      return {
        hasEmDash: text.includes("\u2014") || [...document.querySelectorAll(".term[data-tip]")].some((el) => (el.getAttribute("data-tip") || "").includes("\u2014")),
        hasNav: !!document.querySelector("nav.kf-nav"),
        hasPaths: ["agents.html", "identity.html", "files.html"].every((h) => pathHrefs.includes(h)),
        getStarted: [...document.querySelectorAll(".hero .cta a")].some((a) => a.getAttribute("href") === "setup/index.html" && /Get started/.test(a.textContent)),
        gateCounts: [...text.matchAll(/(\d+) \/ (\d+)(?: checks| passing)?/g)].filter((m) => m[1] === m[2]).map((m) => m[1]),
        figVisible: !!fig && fig.width > 400 && fig.height > 100,
        heroSvgVisible: !!heroSvg && heroSvg.width > 400 && heroSvg.height > 200,
        tooltipCount: document.querySelectorAll(".term[data-tip]").length,
        deepLinks: ["wiki/architecture.html", "wiki/security-model.html", "wiki/benchmarks.html"].every((h) => !!document.querySelector(`main a[href="${h}"]`)),
      };
    });
    check("index.html has zero em dashes (body + tooltips)", !info.hasEmDash);
    check("index.html renders unified masthead nav", info.hasNav);
    check("index.html routes to the agents, identity and files pages", info.hasPaths);
    check("index.html hero leads with Get started into the setup portal (no install command)", info.getStarted);
    {
      // The landing's "N / N" must match the README's npm test count, so
      // the two can't drift apart (W6 bug: both said 186 long after the gate grew).
      const readmeGate = readFileSync(join(HERE, "..", "README.md"), "utf8").match(/^npm test\s+#[^(]*\((\d+) checks/m)?.[1];
      check(`index.html test gate count matches README npm test (${readmeGate})`,
        !!readmeGate && info.gateCounts.length >= 2 && info.gateCounts.every((n) => n === readmeGate), info.gateCounts.join(", "));
    }
    check("index.html links the wiki for architecture, limits and numbers", info.deepLinks);
    check("index.html renders hero botanical SVG and FIG. 01 schematic", info.heroSvgVisible && info.figVisible);
    check("index.html keeps tooltips to the few plain survivors (1 to 4)", info.tooltipCount >= 1 && info.tooltipCount <= 4, `total=${info.tooltipCount}`);
    const tipCheck = await page.evaluate(() => {
      const el = document.querySelector(".term[data-tip]");
      el.focus();
      const cs = getComputedStyle(el, "::after");
      return {
        hasContent: cs.content && cs.content !== "none" && cs.content.length > 10,
        hasShiftVar: el.style.getPropertyValue("--tip-shift") !== "",
      };
    });
    check("index.html glossary tooltip activates on focus with viewport clamping", tipCheck.hasContent && tipCheck.hasShiftVar, JSON.stringify(tipCheck));
    await page.close();
  }

  // --- 1b. feature pages -----------------------------------------------------
  console.log("\n1b. site/agents.html, identity.html, files.html");
  for (const [file, navLabel, setupHref, minCards] of [
    ["agents.html", "Agents", "setup/connect-agents.html", 6],
    ["identity.html", "Identity", "setup/identity.html", 5],
    ["files.html", "Files", "setup/first-key.html", 6],
  ]) {
    const { page, errors } = await openCleanPage(file);
    check(`${file} loads with zero page/console errors`, errors.length === 0, errors.join("; "));
    const info = await page.evaluate(() => {
      const text = document.body.innerText;
      const cards = [...document.querySelectorAll("#how .card")];
      return {
        hasEmDash: text.includes("—") || [...document.querySelectorAll(".term[data-tip]")].some((el) => (el.getAttribute("data-tip") || "").includes("—")),
        current: document.querySelector('nav.kf-nav .kf-links a[aria-current="page"]')?.textContent.trim() || null,
        tooltipCount: document.querySelectorAll(".term[data-tip]").length,
        cards: cards.length,
        cardsLearn: cards.filter((c) => [...c.querySelectorAll(".go a")].some((a) => /^wiki\/[\w-]+\.html/.test(a.getAttribute("href")) && /Learn how it works/.test(a.textContent))).length,
        heroSetup: [...document.querySelectorAll(".page-hero .cta a")].map((a) => a.getAttribute("href")),
        commandBlocks: document.querySelectorAll("pre, [role=tab], .copy").length,
        boundaries: document.querySelectorAll("#boundaries li").length,
        boundaryMore: !!document.querySelector('#boundaries a[href^="wiki/security-model.html"]'),
      };
    });
    check(`${file} has zero em dashes (body + tooltips)`, !info.hasEmDash);
    check(`${file} marks "${navLabel}" as the current nav page`, info.current === navLabel, `current=${info.current}`);
    check(`${file} hero's first button is Set it up (${setupHref})`, info.heroSetup[0] === setupHref, info.heroSetup.join(", "));
    check(`${file} every card ends in "Learn how it works" on the wiki (${info.cardsLearn} of ${info.cards})`, info.cards >= minCards && info.cardsLearn === info.cards);
    check(`${file} carries no command blocks, tabs or copy buttons (they live in the portal)`, info.commandBlocks === 0, `found=${info.commandBlocks}`);
    check(`${file} keeps a short honest-limits list linked to the security model`, info.boundaries >= 2 && info.boundaries <= 4 && info.boundaryMore, `items=${info.boundaries}`);
    check(`${file} keeps tooltips to the few plain survivors (at most 3)`, info.tooltipCount <= 3, `total=${info.tooltipCount}`);
    await page.close();
  }

  // --- 1d. plain language on the rewritten pages; their old technical copy on
  // the wiki and portal pages that own it ------------------------------------
  console.log("\n1d. Plain language (W7 pages) and where their technical copy went");
  {
    const { plainCopyFindings, readerText, acronymsIn } = await import("../scripts/plain-copy.mjs");
    const acronyms = new Set();
    for (const file of ["index.html", "agents.html", "identity.html", "files.html"]) {
      const html = readFileSync(join(SITE, file), "utf8");
      const found = plainCopyFindings(html, file);
      check(`${file} copy is plain: no commands, flags, file names, file modes, module names or codes; acronyms on budget`, found.length === 0, found.join("; "));
      acronymsIn(readerText(html)).forEach((a) => acronyms.add(a));
      check(`${file} has a plain <title> and meta description`, plainCopyFindings(`${html.match(/<title>[\s\S]*?<\/title>/)[0]}${html.match(/<meta name="description"[^>]*>/)[0]}`, file).length === 0);
    }
    check(`the four pages use 5 or fewer acronyms (${[...acronyms].join(", ")})`, acronyms.size <= 5);
    // The checker itself: the pre-W7 copies it replaced must fail it.
    const old = readFileSync(join(HERE, "..", "wiki/archive/pre-w7/identity.html"), "utf8");
    check("plain-language checker flags the pre-W7 identity page (commands, flags, codes)", plainCopyFindings(old, "identity.html").length >= 5);
    for (const [owner, terms] of [
      ["wiki/agent-tunnels.html", ["kf pair", "kf mcp serve", "--policy", "MAX_SKIP"]],
      ["setup/connect-agents.html", ["kf relay serve", "kf mcp serve", "--expect"]],
      ["wiki/identity.html", ["ID5", "revoked.json", "*.kfsig", "kf id trust", "@alias"]],
      ["wiki/keys-and-files.html", ["kf encrypt", "--epoch"]],
      ["wiki/hardware-binding.html", ["TPM 2.0"]],
      ["wiki/pairing-transports.html", ["kf pollinate"]],
      ["wiki/living-keys.html", ["kf live"]],
      ["wiki/audit-pack.html", ["WIRE-FORMAT.md"]],
      ["wiki/benchmarks.html", ["test:fuzz", "bench:quick", "~6 to 11 ms", "~235 ms"]],
      ["wiki/cnsa-fips.html", ["CNSA 2.0"]],
    ]) {
      const { page, errors } = await openCleanPage(owner);
      const text = await page.evaluate(() => document.body.innerText);
      const missing = terms.filter((t) => !text.includes(t));
      check(`${owner} carries the moved technical copy (${terms.join(", ")})`, errors.length === 0 && missing.length === 0, `missing=${missing.join(", ")} ${errors.join("; ")}`);
      await page.close();
    }
    {
      const arch = readFileSync(join(SITE, "wiki/architecture.html"), "utf8");
      check("wiki/architecture.html carries the 23 signing domains the landing dropped", arch.includes("<strong>23</strong> domains"));
    }
  }

  // --- 1e. plain language on the W8 pages (mechanics, Agent Wallet, Agent
  // Gateway); their old technical copy on the wiki and portal pages ----------
  console.log("\n1e. Plain language (W8 pages) and where their technical copy went");
  {
    const { plainCopyFindings, readerText, acronymsIn } = await import("../scripts/plain-copy.mjs");
    for (const file of ["bouquet.html", "agent-wallet.html", "agent-gateway.html", "payments.html", "agent-cards.html"]) {
      const html = readFileSync(join(SITE, file), "utf8");
      const found = plainCopyFindings(html, file);
      check(`${file} copy is plain: no commands, flags, file names, file modes, module names or codes; acronyms on budget`, found.length === 0, found.join("; "));
      check(`${file} has a plain <title> and meta description`, plainCopyFindings(`${html.match(/<title>[\s\S]*?<\/title>/)[0]}${html.match(/<meta name="description"[^>]*>/)[0]}`, file).length === 0);
      const acr = acronymsIn(readerText(html));
      check(`${file} uses 3 or fewer acronyms (${acr.join(", ")})`, acr.length <= 3);
      check(`${file} keeps the shared footer link for AI agents`, html.includes('<a href="llms.txt">For AI agents</a>'));
    }
    // Agentic payments (AP1): two paths on one tab. The marketing copy names
    // the card path generically, never the card company (Justin, AP0 2026-12-31);
    // the wiki and the setup portal name it.
    for (const file of ["payments.html", "agent-cards.html", "agent-wallet.html", "index.html"]) {
      check(`${file} does not name the card company`, !/stripe/i.test(readerText(readFileSync(join(SITE, file), "utf8"))));
    }
    {
      const hub = readFileSync(join(SITE, "payments.html"), "utf8");
      check("payments.html shows two paths, each with its features, its benefits, a status and its own links",
        ['id="on-chain"', 'id="cards"'].every((id) => hub.includes(id)) && (hub.match(/<h4>What it does<\/h4>/g) || []).length === 2
          && (hub.match(/<h4>Why choose it<\/h4>/g) || []).length === 2 && (hub.match(/class="state"/g) || []).length === 2
          && ["agent-wallet.html", "agent-cards.html", "wiki/agent-wallet.html", "wiki/card-rail.html", "setup/agent-wallet.html", "setup/card-rail-try.html"].every((h) => hub.includes(`href="${h}"`)));
      check("payments.html marks the card path's unbuilt features as in development, and never says available or live",
        (hub.match(/class="soon">in development</g) || []).length >= 3 && !/\b(available|live|production)\b/i.test(readerText(hub)));
      const navs = ["index", "agents", "identity", "files", "bouquet", "agent-wallet", "agent-gateway", "agent-cards", "payments"]
        .filter((f) => !/<nav class="kf-nav"[\s\S]*?<a href="agents\.html"[^>]*>Agents<\/a>\s*<a href="payments\.html"[^>]*>Payments<\/a>/.test(readFileSync(join(SITE, `${f}.html`), "utf8")));
      check("every marketing page has Payments in the masthead, after Agents", navs.length === 0, navs.join(", "));
      check("payments.html marks Payments as the current page", hub.includes('<a href="payments.html" aria-current="page">Payments</a>'));
      check("the landing's payments preview links the Payments tab", readFileSync(join(SITE, "index.html"), "utf8").includes('<a href="payments.html">Compare the two paths &rarr;</a>'));
    }
    for (const file of ["agent-wallet.html", "agent-gateway.html", "agent-cards.html"]) {
      const html = readFileSync(join(SITE, file), "utf8");
      const limits = (html.split('id="honest"')[1] || "").split("</ul>")[0].match(/<li>/g) || [];
      check(`${file} keeps exactly three honest limits and one preview line`, limits.length === 3 && (html.match(/class="preview-band"/g) || []).length === 1, `limits=${limits.length}`);
    }
    const oldW8 = readFileSync(join(HERE, "..", "wiki/archive/pre-w8/agent-wallet.html"), "utf8");
    check("plain-language checker flags the pre-W8 wallet page (codes, file names, acronyms)", plainCopyFindings(oldW8, "agent-wallet.html").length >= 3);
    for (const [owner, terms] of [
      ["wiki/flower-mechanics.html", ["HKDF-SHA384", "Diffie-Hellman", "0600"]],
      ["wiki/keys-and-files.html", ["PBKDF2-HMAC-SHA384", "AES-256-GCM"]],
      ["wiki/key-roles.html", ["ML-DSA-87", "ML-KEM-1024", "kf storage rotate", "kf reseal"]],
      ["wiki/key-health.html", ["kf view"]],
      ["wiki/agent-wallet.html", ["KeyflowerSpendModule", "wallet_pay", "EIP-712", "ERC-7579"]],
      ["wiki/agent-wallet-roadmap.html", ["M6"]],
      ["wiki/agent-gateway.html", ["ERC-3643", "EIP-712", "kf erc3643"]],
      ["wiki/agent-gateway-limits.html", ["IMlDsa87Verifier", "setOnChainPqPolicy"]],
      ["setup/agent-gateway.html", ["kf erc3643"]],
    ]) {
      const { page, errors } = await openCleanPage(owner);
      const text = await page.evaluate(() => document.body.innerText);
      const missing = terms.filter((t) => !text.includes(t));
      check(`${owner} carries the moved technical copy (${terms.join(", ")})`, errors.length === 0 && missing.length === 0, `missing=${missing.join(", ")} ${errors.join("; ")}`);
      await page.close();
    }
  }

  // --- 1c. phone layout across every page ------------------------------------
  console.log("\n1c. Phone layout (390px): no sideways scroll, one-row masthead");
  {
    const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
    for (const file of ["index.html", "agents.html", "identity.html", "files.html", "bouquet.html", "setup/garden.html", "setup/hidden-bouquet.html", "setup/pair.html", "agent-gateway.html", "agent-wallet.html", "payments.html", "agent-cards.html", "wiki/index.html", "wiki/payments.html", "setup/payments.html", "wiki/wire-format.html", "setup/index.html", "setup/tool-policy.html", "setup/connect-agents.html"]) {
      const page = await ctx.newPage();
      await page.route(/cdn\.jsdelivr\.net/, (r) => r.abort());
      await page.goto(`http://localhost:${PORT}/${file}`, { waitUntil: "domcontentloaded" });
      await page.waitForTimeout(350);
      const m = await page.evaluate(async () => {
        const doc = document.documentElement;
        document.querySelectorAll("details").forEach((d) => { d.open = true; });
        const base = doc.scrollWidth;
        // Tap every visible glossary tooltip open (tooltips.js clamps it to the
        // viewport on click): an open bubble must never widen the page.
        let worst = base;
        const tap = (el) => el.dispatchEvent(new MouseEvent("click", { bubbles: true }));
        for (const t of document.querySelectorAll(".term[data-tip]")) {
          if (!t.getClientRects().length) continue;
          tap(t);
          worst = Math.max(worst, doc.scrollWidth);
          tap(t);
        }
        return { vw: doc.clientWidth, base, worst, navH: document.querySelector(".kf-nav")?.getBoundingClientRect().height || 0 };
      });
      check(`${file} does not scroll sideways on a phone (incl. open tooltips)`, m.base <= m.vw && m.worst <= m.vw, JSON.stringify(m));
      check(`${file} keeps the masthead to one row on a phone`, m.navH > 0 && m.navH < 70, `navH=${m.navH}`);
      await page.close();
    }
    await ctx.close();
  }

  // --- 1e. what the pages may run ---------------------------------------------
  console.log("\n1e. Pages that draw what a link says: only their own scripts run (site/_headers)");
  for (const file of ["setup/garden.html", "bouquet.html"]) {
    const csp = HEADERS[`/${file}`]?.["content-security-policy"] || "";
    const own = [...readFileSync(join(SITE, file), "utf8").matchAll(/<script(?![^>]*\bsrc=)[^>]*>([^]*?)<\/script>/g)]
      .map((m) => `'sha256-${createHash("sha256").update(m[1]).digest("base64")}'`);
    const allowed = csp.match(/'sha256-[^']+'/g) || [];
    check(`${file}: site/_headers lists exactly its inline scripts`, own.length > 0 && own.join() === allowed.join(), `site/_headers needs: script-src 'self' ${own.join(" ")}`);
    check(`${file}: the same header with and without .html`, csp !== "" && HEADERS[`/${file.replace(/\.html$/, "")}`]?.["content-security-policy"] === csp);
    const { page, errors } = await openCleanPage(file);
    const ran = await page.evaluate(async () => {
      document.body.insertAdjacentHTML("beforeend", '<img src="data:," onerror="window.__h = 1">');
      const s = document.createElement("script"); s.textContent = "window.__s = 1"; document.body.append(s);
      let net = "blocked"; try { await fetch("/index.html"); net = "sent"; } catch { /* the policy */ }
      await new Promise((r) => setTimeout(r, 200));
      return { handler: !!window.__h, script: !!window.__s, net };
    });
    check(`${file}: an injected script or handler does not run, and nothing can be sent`, !ran.handler && !ran.script && ran.net === "blocked" && errors.some((e) => /Content Security Policy/.test(e)), JSON.stringify(ran));
    await page.close();
  }
  {
    const pages = readdirSync(join(SITE, "flowers")).filter((f) => f.endsWith(".html"));
    const tags = pages.flatMap((f) => [...readFileSync(join(SITE, "flowers", f), "utf8").matchAll(/<script[^>]*\bsrc="https?:[^>]*>/g)].map((m) => [f, m[0]]));
    const bad = tags.filter(([, t]) => !/ integrity="sha384-PfqUexIGfgbonrJB39NLcHnVpOBUTPqJuyUFMMGGlIc\/mpa37XOOxPaEryh1S\/h2" crossorigin="anonymous"/.test(t) || !t.includes("pixi.js@8.6.6/dist/pixi.min.js"));
    check(`every flower page pins the one outside script it loads by hash (${tags.length} pages)`, tags.length >= 25 && bad.length === 0, bad.map(([f]) => f).join(", "));
  }

  // --- 2. setup/garden.html + Topology Map geometry assertions ---------------
  console.log("\n2. site/setup/garden.html & Topology Map geometry");
  {
    const { page, errors } = await openCleanPage("setup/garden.html");

    const assertTopoGeometry = async (label) => {
      const geom = await page.evaluate(() => {
        const nodes = [...document.querySelectorAll("#topoSvg g.topo-node[data-plot]")];
        const circles = [];
        const textOverflows = [];
        for (const g of nodes) {
          const name = g.getAttribute("data-plot");
          const c = g.querySelector("circle.node-bg");
          const cRect = c.getBoundingClientRect();
          const cx = cRect.left + cRect.width / 2;
          const cy = cRect.top + cRect.height / 2;
          const r = Math.min(cRect.width, cRect.height) / 2;
          circles.push({ name, cx, cy, r });
          for (const t of g.querySelectorAll("text")) {
            const tRect = t.getBoundingClientRect();
            const corners = [
              [tRect.left, tRect.top],
              [tRect.right, tRect.top],
              [tRect.left, tRect.bottom],
              [tRect.right, tRect.bottom],
            ];
            for (const [x, y] of corners) {
              const d = Math.hypot(x - cx, y - cy);
              if (d > r - 1.5) {
                textOverflows.push(`${name}:"${t.textContent}" (dist=${d.toFixed(1)} > r=${r.toFixed(1)})`);
                break;
              }
            }
          }
        }
        const overlaps = [];
        for (let i = 0; i < circles.length; i++) {
          for (let j = i + 1; j < circles.length; j++) {
            const a = circles[i], b = circles[j];
            const dist = Math.hypot(a.cx - b.cx, a.cy - b.cy);
            if (dist < a.r + b.r + 4) {
              overlaps.push(`${a.name}<->${b.name} (dist=${dist.toFixed(1)} < sum=${(a.r + b.r).toFixed(1)})`);
            }
          }
        }
        const edges = document.querySelectorAll("#topoSvg line.topo-edge").length;
        return { nodeCount: circles.length, edges, textOverflows, overlaps };
      });
      check(`topology (${label}): every node text sits strictly inside its circle`, geom.textOverflows.length === 0, geom.textOverflows.join("; "));
      check(`topology (${label}): no plot circles overlap`, geom.overlaps.length === 0, geom.overlaps.join("; "));
      return geom;
    };

    const ringGeom = await assertTopoGeometry("ring 4-plot");
    check("garden.html default ring renders 4 plots & 4 edges", ringGeom.nodeCount === 4 && ringGeom.edges === 4);

    // Switch to star and mesh and re-verify geometry
    await page.selectOption("#topoSelect", "star");
    await page.waitForTimeout(150);
    const starGeom = await assertTopoGeometry("star 4-plot");
    check("garden.html star renders 3 spoke edges", starGeom.edges === 3);

    await page.selectOption("#topoSelect", "mesh");
    await page.waitForTimeout(150);
    const meshGeom = await assertTopoGeometry("mesh 4-plot");
    check("garden.html mesh renders 6 pairwise edges", meshGeom.edges === 6);

    // Plant a 5th plot with a longer name and verify circles still encompass text!
    await page.selectOption("#topoSelect", "ring");
    await page.click("#togglePlantBtn");
    await page.fill("#newPlotName", "prod-billing");
    await page.fill("#newPlotTenant", "finance");
    await page.click("#confirmPlantBtn");
    await page.waitForTimeout(200);
    const plantedGeom = await assertTopoGeometry("ring 5-plot w/ prod-billing");
    check("garden.html planting adds 5th plot cleanly", plantedGeom.nodeCount === 5 && plantedGeom.edges === 5);

    // Tick all, pulse migration, rotate alerts
    await page.click("#tickAllBtn");
    await page.waitForTimeout(150);
    const ticksAfter = Number(await page.textContent("#statTicks"));
    check("garden.html Tick all advances total ticks", ticksAfter === 5, `ticks=${ticksAfter}`);

    await page.click("#migrateBtn");
    await page.waitForTimeout(150);
    const pulseCount = await page.locator("#topoSvg line.topo-edge.pulse").count();
    check("garden.html Pulse migration highlights active edges", pulseCount === 5, `pulseCount=${pulseCount}`);

    await page.click("#rotateAlertsBtn");
    await page.waitForTimeout(150);
    const alertsAfter = Number(await page.textContent("#statAlerts"));
    check("garden.html Rotate aging keys clears wilting alerts", alertsAfter === 0, `alerts=${alertsAfter}`);

    // Verify #g= deep link reload preserves garden state
    const hashUrl = page.url();
    check("garden.html syncs public #g= hash", hashUrl.includes("#g="));
    const { page: page2, errors: err2 } = await openCleanPage(`setup/garden.html${hashUrl.slice(hashUrl.indexOf("#"))}`);
    const reloadedPlots = await page2.locator(".plot-card").count();
    check("garden.html #g= hash restores 5 plots cleanly", reloadedPlots === 5 && err2.length === 0, `plots=${reloadedPlots}`);
    await page2.close();

    const gTips = await page.evaluate(() => ({
      hasEmDash: document.body.innerText.includes("\u2014") || [...document.querySelectorAll(".term[data-tip]")].some((el) => (el.getAttribute("data-tip") || "").includes("\u2014")),
      count: document.querySelectorAll(".term[data-tip]").length,
    }));
    check("garden.html has zero em dashes (body + tooltips)", !gTips.hasEmDash);
    check("garden.html includes glossary tooltips", gTips.count >= 5, `count=${gTips.count}`);
    check("garden.html had zero JS/console errors", errors.length === 0, errors.join("; "));
    await page.close();
  }

  // --- 3. bouquet.html -------------------------------------------------------
  console.log("\n3. site/bouquet.html");
  {
    const { page, errors } = await openCleanPage("bouquet.html#seed=frontier-test&health=0.5");
    await page.waitForTimeout(250);
    const initialPanel = await page.textContent("#panel");
    check("bouquet.html loads #seed deep link", initialPanel.includes("frontier-test") && initialPanel.includes("gen 0"));
    const initialHealth = await page.textContent("#healthReadout");
    check("bouquet.html honors #health=0.5 deep link", initialHealth.includes("50%"));

    await page.click("#grow");
    await page.waitForTimeout(200);
    const grownPanel = await page.textContent("#panel");
    check("bouquet.html Grow advances to gen 1", grownPanel.includes("gen 1"));

    await page.click("#rotateStorage");
    await page.waitForTimeout(150);
    const rotatedHealth = await page.textContent("#healthReadout");
    check("bouquet.html Rotate storage key restores 100% fresh", rotatedHealth.includes("100% fresh"));

    await page.click("#pollinate");
    await page.waitForTimeout(200);
    const pollinatedPanel = await page.textContent("#panel");
    check("bouquet.html Cross-pollinate gives the same result from either side", pollinatedPanel.includes("the same result from either side"));

    const bTips = await page.evaluate(() => ({
      hasEmDash: document.body.innerText.includes("\u2014") || [...document.querySelectorAll(".term[data-tip]")].some((el) => (el.getAttribute("data-tip") || "").includes("\u2014")),
      count: document.querySelectorAll(".term[data-tip]").length,
    }));
    check("bouquet.html has zero em dashes (body + tooltips)", !bTips.hasEmDash);
    check("bouquet.html keeps tooltips to the plain survivors (W8: 1 to 3)", bTips.count >= 1 && bTips.count <= 3, `count=${bTips.count}`);
    check("bouquet.html had zero JS/console errors", errors.length === 0, errors.join("; "));
    await page.close();
  }

  // --- 4. setup/pair.html (UI + WebRTC Show Offer QR) ------------------------
  console.log("\n4. site/setup/pair.html (pairing tool) & SDP-over-QR UI");
  {
    const home = "/tmp/kf-site-browser-home";
    const env = { ...process.env, KEYFLOWER_HOME: home, KEYFLOWER_PASSPHRASE: "site-browser" };
    execFileSync("node", [join(HERE, "..", "cli.mjs"), "plant", "--label", "site", "--force"], { env });
    const grain = execFileSync("node", [join(HERE, "..", "cli.mjs"), "pollen", "-o", "-"], { env }).toString().trim();

    const { page, errors } = await openCleanPage("setup/pair.html");
    const pTips = await page.evaluate(() => ({
      hasEmDash: document.body.innerText.includes("\u2014") || [...document.querySelectorAll(".term[data-tip]")].some((el) => (el.getAttribute("data-tip") || "").includes("\u2014")),
      count: document.querySelectorAll(".term[data-tip]").length,
    }));
    check("pollinate.html has zero em dashes (body + tooltips)", !pTips.hasEmDash);
    check("pollinate.html includes glossary tooltips", pTips.count >= 8, `count=${pTips.count}`);

    await page.click("#tab-webrtc");
    await page.fill("#mine", grain);
    await page.waitForSelector("#rtc-offer:not([disabled])");
    await page.click("#rtc-offer");
    await page.waitForSelector("#rtc-offer-qr-btn:not([disabled])", { timeout: 15000 });
    await page.click("#rtc-offer-qr-btn");
    await page.waitForTimeout(200);

    const qrState = await page.evaluate(() => {
      const box = document.getElementById("rtc-offer-qr-box");
      const canvas = document.getElementById("rtc-offer-qr-canvas");
      const meta = document.getElementById("rtc-offer-qr-meta").textContent;
      const ctx = canvas.getContext("2d");
      const data = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
      let dark = 0;
      for (let i = 0; i < data.length; i += 4) if (data[i] < 40) dark++;
      return { visible: !box.hidden, darkPixels: dark, meta };
    });
    check("pollinate.html Show offer QR renders crisp dark QR modules", qrState.visible && qrState.darkPixels > 2000, JSON.stringify(qrState));
    check("pollinate.html had zero JS/console errors", errors.length === 0, errors.join("; "));
    await page.close();
  }
  // --- 5. agent-gateway.html (ERC-3643 module preview) ----------------------
  console.log("\n5. site/agent-gateway.html (ERC-3643 preview)");
  {
    const { page, errors } = await openCleanPage("agent-gateway.html");
    const g = await page.evaluate(() => ({
      hasEmDash: document.body.innerText.includes("—") || [...document.querySelectorAll(".term[data-tip]")].some((el) => (el.getAttribute("data-tip") || "").includes("—")),
      count: document.querySelectorAll(".term[data-tip]").length,
      noindex: document.querySelector('meta[name="robots"]')?.content === "noindex",
      sections: ["problem", "tiers", "how", "safety", "uses", "isnt", "honest", "try"].every((id) => document.getElementById(id)),
      learn: [...document.querySelectorAll('a[href^="wiki/agent-gateway"]')].length >= 3 && !!document.querySelector('a[href="setup/agent-gateway.html"]'),
    }));
    check("agent-gateway.html has zero em dashes (body + tooltips)", !g.hasEmDash);
    check("agent-gateway.html keeps tooltips to the plain survivors (W8: 1 to 3)", g.count >= 1 && g.count <= 3, `count=${g.count}`);
    check("agent-gateway.html links its wiki pages and the setup guide", g.learn);
    check("agent-gateway.html is noindex while the module is a preview", g.noindex);
    check("agent-gateway.html has all sections", g.sections);
    check("agent-gateway.html had zero JS/console errors", errors.length === 0, errors.join("; "));
    await page.close();
  }
  // --- 6. agent-wallet.html (Agent Wallet planned module) -------------------
  console.log("\n6. site/agent-wallet.html (Agent Wallet planned module)");
  {
    const { page, errors } = await openCleanPage("agent-wallet.html");
    const w = await page.evaluate(() => ({
      hasEmDash: document.body.innerText.includes("—") || [...document.querySelectorAll(".term[data-tip]")].some((el) => (el.getAttribute("data-tip") || "").includes("—")),
      count: document.querySelectorAll(".term[data-tip]").length,
      noindex: document.querySelector('meta[name="robots"]')?.content === "noindex",
      sections: ["problem", "tiers", "how", "safety", "uses", "isnt", "honest"].every((id) => document.getElementById(id)),
      learn: [...document.querySelectorAll('a[href^="wiki/agent-wallet"]')].length >= 3 && !!document.querySelector('a[href="setup/agent-wallet.html"]'),
    }));
    check("agent-wallet.html has zero em dashes (body + tooltips)", !w.hasEmDash);
    check("agent-wallet.html keeps tooltips to the plain survivors (W8: 1 to 3)", w.count >= 1 && w.count <= 3, `count=${w.count}`);
    check("agent-wallet.html links its wiki pages (how it works, limits, roadmap) and the setup guide", w.learn);
    check("agent-wallet.html is noindex while the module is planned", w.noindex);
    check("agent-wallet.html has all sections", w.sections);
    check("agent-wallet.html had zero JS/console errors", errors.length === 0, errors.join("; "));
    await page.close();
  }

  // --- 7. wiki (site/wiki/) -----------------------------------------------
  console.log("\n7. site/wiki/ (wiki engine skeleton)");
  {
    const pages = pagesOf(loadManifest());
    const { page, errors } = await openCleanPage("wiki/");
    check("/wiki/ serves the wiki home with zero page/console errors", errors.length === 0, errors.join("; "));
    const home = await page.evaluate(() => ({
      title: document.title,
      h1: document.querySelector("h1")?.textContent.trim(),
      navHrefs: [...document.querySelectorAll(".wiki-side .wiki-nav a")].map((a) => a.getAttribute("href")),
      sideVisible: !!document.querySelector(".wiki-side")?.getClientRects().length,
      docsCurrent: document.querySelector('nav.kf-nav .kf-links a[aria-current="page"]')?.textContent.trim() || null,
      hasEmDash: document.body.innerText.includes("\u2014"),
      css: getComputedStyle(document.querySelector(".wiki-shell")).display,
    }));
    check("wiki home renders its title and heading", home.title === "KEYflower wiki" && home.h1 === "Start here", JSON.stringify(home.h1));
    check(`wiki side nav lists every manifest page (${pages.length})`, pages.every((p) => home.navHrefs.includes(`${p.slug}.html`)) && home.navHrefs.length === pages.length, `nav=${home.navHrefs.length}`);
    check("wiki uses the grid reading layout with the side nav on desktop", home.css === "grid" && home.sideVisible);
    check("wiki masthead marks Docs as current", home.docsCurrent === "Docs");
    check("wiki home has zero em dashes", !home.hasEmDash);
    await page.close();

    let bad = [];
    for (const p of pages) {
      const r = await fetch(`http://localhost:${PORT}/wiki/${p.slug}.html`);
      const html = await r.text();
      if (r.status !== 200 || !html.includes(`data-wiki-page="${p.slug}"`)) bad.push(`${p.slug}:${r.status}`);
    }
    check("every wiki page resolves (HTTP 200, right page)", bad.length === 0, bad.join(", "));

    const { page: stub, errors: stubErr } = await openCleanPage("wiki/identity.html");
    const s = await stub.evaluate(() => ({
      current: document.querySelector('.wiki-side a[aria-current="page"]')?.textContent.trim(),
      rendered: !!document.querySelector('.wiki-source[data-source="ID-DESIGN.md"] h2') && !document.querySelector(".wiki-callout"),
      srcLink: !!document.querySelector('.wiki-doc a[href$="/ID-DESIGN.md"]'),
      backToSite: document.querySelector('.kf-links a[href="../identity.html"]')?.textContent.trim(),
    }));
    check("wiki page loads with zero errors and marks itself current", stubErr.length === 0 && s.current === "Identity", stubErr.join("; "));
    check("live page (W1) renders its source doc and credits it on GitHub", s.rendered && s.srcLink);
    check("wiki masthead links back to the marketing pages", s.backToSite === "Identity");
    await stub.click(".wiki-pager .next");
    await stub.waitForLoadState("domcontentloaded");
    check("pager Next goes to the next page in nav order", stub.url().endsWith("/wiki/payments.html"), stub.url());
    await stub.close();

    const missingDocs = [];
    for (const file of ["index.html", "agents.html", "identity.html", "files.html", "bouquet.html", "setup/garden.html", "setup/hidden-bouquet.html", "setup/pair.html", "agent-gateway.html", "agent-wallet.html"]) {
      const html = await (await fetch(`http://localhost:${PORT}/${file}`)).text();
      const nav = html.match(/<div class="kf-links">[\s\S]*?<\/div>/)?.[0] || "";
      const foot = html.match(/<footer class="kf-foot">[\s\S]*?<\/footer>/)?.[0] || "";
      const docs = file.startsWith("setup/") ? 'href="../wiki/index.html">Docs<' : 'href="wiki/index.html">Docs<';
      if (!nav.includes(docs) || !foot.includes(docs)) missingDocs.push(file);
    }
    check("every marketing page links Docs in its masthead and footer", missingDocs.length === 0, missingDocs.join(", "));

    const { page: land } = await openCleanPage("index.html");
    await land.click('.kf-links a[href="wiki/index.html"]');
    await land.waitForLoadState("domcontentloaded");
    check("Docs link on the landing page opens the wiki", land.url().endsWith("/wiki/index.html") && (await land.title()) === "KEYflower wiki", land.url());
    await land.close();

    const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
    const ph = await ctx.newPage();
    await ph.goto(`http://localhost:${PORT}/wiki/identity.html`, { waitUntil: "domcontentloaded" });
    const m = await ph.evaluate(() => ({
      side: !!document.querySelector(".wiki-side")?.getClientRects().length,
      menu: !!document.querySelector(".wiki-menu")?.getClientRects().length,
    }));
    await ph.click(".wiki-menu summary");
    const opened = await ph.evaluate(() => document.querySelector(".wiki-menu").open && document.querySelectorAll(".wiki-menu .wiki-nav a").length);
    check("on a phone the side nav folds into a tap-to-open Wiki menu", !m.side && m.menu && opened === pages.length, JSON.stringify({ ...m, opened }));
    await ctx.close();
  }

  // --- 8. setup portal (site/setup/) ---------------------------------------
  console.log("\n8. site/setup/ (setup portal)");
  {
    const tasks = tasksOf(loadSetupManifest());
    const guides = tasks.filter((t) => t.kind === "guide");
    const counted = guides.filter((t) => t.n > 0).length;
    const { page, errors } = await openCleanPage("setup/");
    const home = await page.evaluate(() => ({
      title: document.title,
      h1: document.querySelector("h1")?.textContent.trim(),
      rail: [...document.querySelectorAll(".setup-rail .setup-tasks a")].map((a) => a.getAttribute("href")),
      railVisible: !!document.querySelector(".setup-rail")?.getClientRects().length,
      current: document.querySelector('nav.kf-nav .kf-links a[aria-current="page"]')?.textContent.trim() || null,
      progress: document.querySelector(".setup-rail [data-setup-progress]")?.textContent.trim(),
      mapLinks: document.querySelectorAll(".setup-map a").length,
      hasEmDash: document.body.innerText.includes("\u2014"),
    }));
    check("/setup/ serves the portal home with zero page/console errors", errors.length === 0, errors.join("; "));
    check("portal home renders its title and heading", home.title === "KEYflower setup" && home.h1 === "Setup portal", JSON.stringify([home.title, home.h1]));
    check(`portal task rail lists every manifest task (${tasks.length}) in order`, JSON.stringify(home.rail) === JSON.stringify(tasks.map(taskFile)) && home.railVisible, JSON.stringify(home.rail));
    check("portal masthead marks Set up as current", home.current === "Set up", `current=${home.current}`);
    check(`portal progress starts at 0 of ${counted}`, home.progress === `0 of ${counted} done`, home.progress);
    check("portal home maps every task except itself", home.mapLinks === tasks.length - 1, `links=${home.mapLinks}`);
    check("portal home has zero em dashes", !home.hasEmDash);
    await page.close();

    const bad = [];
    for (const t of guides) {
      const r = await fetch(`http://localhost:${PORT}/setup/${taskFile(t)}`);
      const html = await r.text();
      if (r.status !== 200 || !html.includes(`data-setup-task="${t.slug}"`) || html.includes("\u2014")) bad.push(`${t.slug}:${r.status}`);
    }
    check(`every portal guide resolves (HTTP 200, right task, no em dash) (${guides.length})`, bad.length === 0, bad.join(", "));
    const pageErrs = [];
    for (const t of guides) {
      const { page: g, errors: e } = await openCleanPage(`setup/${taskFile(t)}`);
      if (e.length) pageErrs.push(`${t.slug}: ${e.join("; ")}`);
      await g.close();
    }
    check("every portal guide loads with zero page/console errors", pageErrs.length === 0, pageErrs.join(" | "));

    const missingSetup = [];
    for (const file of ["index.html", "agents.html", "identity.html", "files.html", "bouquet.html", "agent-gateway.html", "agent-wallet.html", "payments.html", "agent-cards.html", "wiki/index.html"]) {
      const html = await (await fetch(`http://localhost:${PORT}/${file}`)).text();
      const nav = html.match(/<div class="kf-links">[\s\S]*?<\/div>/)?.[0] || "";
      const want = file.startsWith("wiki/") ? 'href="../setup/index.html">Set up<' : 'href="setup/index.html">Set up<';
      if (!nav.includes(want)) missingSetup.push(file);
    }
    check("every marketing page and the wiki link Set up in the masthead", missingSetup.length === 0, missingSetup.join(", "));

    // Mark as done persists in localStorage and updates the progress count.
    const { page: g, errors: gErr } = await openCleanPage("setup/install.html");
    await g.click(".setup-done");
    const after = await g.evaluate(() => ({
      pressed: document.querySelector(".setup-done").getAttribute("aria-pressed"),
      progress: document.querySelector(".setup-rail [data-setup-progress]").textContent.trim(),
      ticked: document.querySelector('.setup-rail li[data-task="install"]').getAttribute("data-done"),
    }));
    check("Mark as done ticks the task and counts it", after.pressed === "true" && after.progress === `1 of ${counted} done` && after.ticked === "true", JSON.stringify(after));
    await g.click(".setup-next");
    await g.waitForLoadState("domcontentloaded");
    const kept = await g.evaluate(() => document.querySelector(".setup-rail [data-setup-progress]").textContent.trim());
    check("Next goes to the next task and progress survives the page change", g.url().endsWith("/setup/first-key.html") && kept === `1 of ${counted} done`, `${g.url()} ${kept}`);
    check("portal task pages had zero JS/console errors", gErr.length === 0, gErr.join("; "));
    await g.close();

    // Tool policy builder: the form writes a valid, deny-by-default policy.
    const { page: pb, errors: pbErr } = await openCleanPage("setup/tool-policy.html");
    const fp = "e4fe 68ec b59c 38ae 0a77 6c1b 5f40 a400";
    await pb.fill('[data-peer] input[name="fingerprint"]', "not-hex");
    const badState = await pb.evaluate(() => ({
      bad: document.querySelectorAll(".policy-notes li.bad").length,
      dl: document.querySelector("[data-policy-download]").disabled,
    }));
    check("policy builder flags a bad fingerprint and disables download", badState.bad === 1 && badState.dl, JSON.stringify(badState));
    await pb.fill('[data-peer] input[name="fingerprint"]', fp);
    await pb.fill('[data-peer] input[name="label"]', "alice");
    await pb.fill('[data-peer] input[name="tools"]', "search_*, add");
    await pb.fill('[data-peer] input[name="denyTools"]', "search_admin");
    const built = await pb.evaluate(() => ({
      json: document.querySelector("#policy-out pre").textContent,
      dl: document.querySelector("[data-policy-download]").disabled,
      notes: document.querySelectorAll(".policy-notes li").length,
    }));
    let doc = null;
    try { doc = JSON.parse(built.json); } catch {}
    const rule = doc?.peers?.["e4fe68ecb59c38ae0a776c1b5f40a400"];
    check("policy builder writes v1 deny-by-default JSON keyed by the compact fingerprint",
      doc?.v === 1 && doc?.default === "deny" && Object.keys(doc.peers).length === 1 && !!rule, built.json);
    check("policy builder adds the handshake + tools methods like kf garden policy grant",
      JSON.stringify(rule?.methods) === JSON.stringify(["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"])
      && JSON.stringify(rule?.tools) === '["search_*","add"]' && JSON.stringify(rule?.denyTools) === '["search_admin"]' && rule?.label === "alice", JSON.stringify(rule));
    check("policy builder enables download once the policy is valid", !built.dl && built.notes === 0, JSON.stringify(built));
    await pb.click("[data-add-peer]");
    const two = await pb.evaluate(() => document.querySelectorAll("[data-peer]").length);
    check("policy builder adds a second peer card", two === 2, `peers=${two}`);
    check("policy builder page had zero JS/console errors", pbErr.length === 0, pbErr.join("; "));
    await pb.close();

    // Card policy builder: kinds of shop are picked from the card company's list.
    const { page: cb, errors: cbErr } = await openCleanPage("setup/card-policy.html");
    const start = await cb.evaluate(() => ({
      results: document.querySelectorAll("[data-cat-results] li").length,
      dl: document.querySelector("#card-policy-builder [data-policy-download]").disabled,
      bad: [...document.querySelectorAll("#card-policy-builder .policy-notes li.bad")].map((li) => li.textContent),
      ends: document.querySelector('#card-policy-builder [name="endsOn"]').value,
    }));
    check("card builder lists categories before any typing and starts with download disabled", start.results === 40 && start.dl && /^\d{4}-\d{2}-\d{2}$/.test(start.ends), JSON.stringify(start));
    check("card builder says what is missing (fingerprints, a kind of shop)", start.bad.some((t) => /^Owner:/.test(t)) && start.bad.some((t) => /choose at least one kind of shop/.test(t)), start.bad.join(" | "));
    await cb.fill('#card-policy-builder [name="owner"]', "8d91 c7d0 dfd9 6b2a 0000 1111 2222 3333");
    await cb.fill('#card-policy-builder [name="agent"]', "5832 792a 2194 4e10 aaaa bbbb cccc dddd");
    await cb.fill('#card-policy-builder [name="merchants"]', "Acme Cloud");
    await cb.fill('#card-policy-builder [name="categorySearch"]', "cloud");
    const cloud = await cb.evaluate(() => [...document.querySelectorAll("[data-cat-results] input")].map((i) => i.value));
    check("searching an everyday word ('cloud') finds the card company's names", cloud.includes("computer_network_services") && cloud.length === 3, cloud.join(","));
    await cb.check('[data-cat-results] input[value="computer_network_services"]');
    await cb.click('[data-quick-pick="Software and cloud"]');
    await cb.fill('#card-policy-builder [name="categorySearch"]', "5734");
    const mcc = await cb.evaluate(() => [...document.querySelectorAll("[data-cat-results] input")].map((i) => [i.value, i.checked]));
    check("search by the 4-digit code, and chosen ones stay ticked", JSON.stringify(mcc) === '[["computer_software_stores",true]]', JSON.stringify(mcc));
    let cbuilt = await cb.evaluate(() => ({
      json: document.querySelector("#card-policy-out pre").textContent,
      dl: document.querySelector("#card-policy-builder [data-policy-download]").disabled,
      notes: document.querySelectorAll("#card-policy-builder .policy-notes li").length,
      chosen: document.querySelectorAll("[data-cat-chosen] li:not(.empty)").length,
    }));
    let cdoc = null;
    try { cdoc = JSON.parse(cbuilt.json); } catch {}
    check("card builder writes a policy with the picked categories and enables download",
      !cbuilt.dl && cbuilt.notes === 0 && cbuilt.chosen === 3 && cdoc?.kind === "keyflower/agent-card-policy/v1"
      && JSON.stringify(cdoc.categories) === '["computer_network_services","computer_software_stores","digital_goods_applications"]'
      && cdoc.perTx === 5000 && cdoc.owner === "8d91 c7d0 dfd9 6b2a 0000 1111 2222 3333", cbuilt.json);
    await cb.click('[data-cat-chosen] li[data-name="digital_goods_applications"] button');
    await cb.fill('#card-policy-builder [name="perTx"]', "500");
    cbuilt = await cb.evaluate(() => ({
      cats: JSON.parse(document.querySelector("#card-policy-out pre").textContent).categories,
      bad: [...document.querySelectorAll("#card-policy-builder .policy-notes li.bad")].map((li) => li.textContent),
      dl: document.querySelector("#card-policy-builder [data-policy-download]").disabled,
    }));
    check("removing a category drops it from the file", JSON.stringify(cbuilt.cats) === '["computer_network_services","computer_software_stores"]', JSON.stringify(cbuilt.cats));
    check("per purchase over the period total: explained, download disabled", cbuilt.dl && cbuilt.bad.some((t) => /Per purchase \(\$500\.00\) can't be more than the period total \(\$200\.00\)/.test(t)), cbuilt.bad.join(" | "));
    check("card policy builder page had zero JS/console errors", cbErr.length === 0, cbErr.join("; "));
    await cb.close();

    // Old tool URLs: a 301 to the portal, keeping the #g= fragment.
    const r1 = await fetch(`http://localhost:${PORT}/pollinate.html`, { redirect: "manual" });
    const r2 = await fetch(`http://localhost:${PORT}/garden.html`, { redirect: "manual" });
    check("old /pollinate.html answers 301 to /setup/pair.html", r1.status === 301 && r1.headers.get("location") === "/setup/pair.html", `${r1.status} ${r1.headers.get("location")}`);
    check("old /garden.html answers 301 to /setup/garden.html", r2.status === 301 && r2.headers.get("location") === "/setup/garden.html", `${r2.status} ${r2.headers.get("location")}`);
    const sampleUrl = buildGardenViewerUrl({
      name: "ops", topology: "star", hub: "hub",
      plots: [
        { name: "hub", tenant: "core", epoch: 1, view: "00112233445566778899aabbccddeeff", health: 0.9 },
        { name: "acme", tenant: "acme", epoch: 2, view: "ffeeddccbbaa99887766554433221100", health: 0.4 },
      ],
      edges: [{ a: "hub", b: "acme", mode: "local" }],
    });
    check("kf garden view links point at the portal (setup/garden.html#g=)", sampleUrl.startsWith("setup/garden.html#g="), sampleUrl.slice(0, 30));
    const hash = sampleUrl.slice(sampleUrl.indexOf("#"));
    const { page: old, errors: oldErr } = await openCleanPage(`garden.html${hash}`);
    const landed = await old.evaluate(() => ({ path: location.pathname, hash: location.hash.slice(0, 3) }));
    const oldPlots = await old.locator(".plot-card").count();
    check("an old garden.html#g= link lands on setup/garden.html with its garden", landed.path === "/setup/garden.html" && landed.hash === "#g=" && oldPlots === 2 && oldErr.length === 0, JSON.stringify({ ...landed, oldPlots }) + oldErr.join("; "));
    await old.close();

    // Phone: the task rail folds into a tap-to-open menu.
    const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
    const ph = await ctx.newPage();
    await ph.goto(`http://localhost:${PORT}/setup/connect-agents.html`, { waitUntil: "domcontentloaded" });
    const m = await ph.evaluate(() => ({
      rail: !!document.querySelector(".setup-rail")?.getClientRects().length,
      menu: !!document.querySelector(".setup-menu")?.getClientRects().length,
    }));
    await ph.click(".setup-menu summary");
    const opened = await ph.evaluate(() => document.querySelector(".setup-menu").open && document.querySelectorAll(".setup-menu .setup-tasks a").length);
    check("on a phone the task rail folds into a tap-to-open menu", !m.rail && m.menu && opened === tasks.length, JSON.stringify({ ...m, opened }));
    await ctx.close();
  }
} finally {
  await browser.close();
  server.close();
}

console.log(`\nsite-browser: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
