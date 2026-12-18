// site-browser.mjs — Playwright headless browser verification for the KEYflower
// site pages (index.html, garden.html, bouquet.html, pollinate.html).
//
// Verifies:
//   1. Zero JS/console errors across all four pages (ignoring offline CDN PixiJS).
//   2. Zero em dashes across user-facing copy on all four pages.
//   3. garden.html Topology Map geometry: every node's text elements sit strictly
//      inside its circle disc (no text-circle collisions), no two plot circles
//      overlap across ring/star/mesh topologies + newly planted plots, and
//      interactive controls (tick, migrate, rotate alerts, plant, retire, #g=).
//   4. bouquet.html mechanics explainer: Plant / Grow / Cross-pollinate, storage
//      cryptoperiod slider + Rotate storage key, and #view= / #health= deep links.
//   5. pollinate.html SDP-over-QR codec (single-frame + fountain fallback) and
//      live WebRTC "Show offer QR" canvas rendering.
//
// Run: npm run test:site (skips cleanly with exit 0 if playwright-core is absent).

import { createServer } from "node:http";
import { readFile, existsSync } from "node:fs";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { encodeSdpQr, createSdpQrDecoder, SDP_QR_PREFIX } from "../site/lib/sdp-qr.mjs";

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
  while (!done && steps < bigEnc.K * 6) {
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
const server = createServer((req, res) => {
  const url = req.url.split("?")[0];
  const file = join(SITE, url === "/" ? "index.html" : url);
  readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); res.end("not found"); return; }
    res.writeHead(200, { "content-type": MIME[extname(file)] || "application/octet-stream" });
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
  console.log("\n1. site/index.html");
  {
    const { page, errors } = await openCleanPage("index.html");
    check("index.html loads with zero page/console errors", errors.length === 0, errors.join("; "));
    const info = await page.evaluate(() => {
      const text = document.body.innerText;
      const fig = document.querySelector(".schematic-box svg")?.getBoundingClientRect();
      const heroSvg = document.querySelector(".hero-backdrop")?.getBoundingClientRect();
      return {
        hasEmDash: text.includes("\u2014") || [...document.querySelectorAll(".term[data-tip]")].some((el) => (el.getAttribute("data-tip") || "").includes("\u2014")),
        hasNav: !!document.querySelector("nav.kf-nav"),
        hasId5: text.includes("ID1-ID5") && text.includes("revoked.json") && text.includes("*.kfsig"),
        hasAudit: text.includes("WIRE-FORMAT.md") && text.includes("test:fuzz") && text.includes("186"),
        hasV031: text.includes("kf pair") && text.includes("kf relay serve") && text.includes("bench:quick") && text.includes("14 domains"),
        figVisible: !!fig && fig.width > 400 && fig.height > 100,
        heroSvgVisible: !!heroSvg && heroSvg.width > 400 && heroSvg.height > 200,
        tooltipCount: document.querySelectorAll(".term[data-tip]").length,
        replaceTooltipCount: document.querySelectorAll("#what-it-replaces .term[data-tip]").length,
      };
    });
    check("index.html has zero em dashes (body + tooltips)", !info.hasEmDash);
    check("index.html renders unified masthead nav", info.hasNav);
    check("index.html synced to ID1-ID5 (cards, @alias, *.kfsig, CRL)", info.hasId5);
    check("index.html synced to Audit Prep (WIRE-FORMAT, fuzz, 186 checks)", info.hasAudit);
    check("index.html synced to v0.3.1 (kf pair, relay, benchmarks, 14 domains)", info.hasV031);
    check("index.html renders hero botanical SVG and FIG. 01 schematic", info.heroSvgVisible && info.figVisible);
    check("index.html has rich glossary tooltips incl. #what-it-replaces", info.tooltipCount >= 35 && info.replaceTooltipCount >= 12, `total=${info.tooltipCount} replace=${info.replaceTooltipCount}`);
    const tipCheck = await page.evaluate(() => {
      const el = document.querySelector("#what-it-replaces .term[data-tip]");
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

  // --- 2. garden.html + Topology Map geometry assertions ---------------------
  console.log("\n2. site/garden.html & Topology Map geometry");
  {
    const { page, errors } = await openCleanPage("garden.html");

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
    const { page: page2, errors: err2 } = await openCleanPage(`garden.html${hashUrl.slice(hashUrl.indexOf("#"))}`);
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
    check("bouquet.html Cross-pollinate creates commutative child", pollinatedPanel.includes("commutative pollination"));

    const bTips = await page.evaluate(() => ({
      hasEmDash: document.body.innerText.includes("\u2014") || [...document.querySelectorAll(".term[data-tip]")].some((el) => (el.getAttribute("data-tip") || "").includes("\u2014")),
      count: document.querySelectorAll(".term[data-tip]").length,
    }));
    check("bouquet.html has zero em dashes (body + tooltips)", !bTips.hasEmDash);
    check("bouquet.html retains & expands glossary tooltips", bTips.count >= 18, `count=${bTips.count}`);
    check("bouquet.html had zero JS/console errors", errors.length === 0, errors.join("; "));
    await page.close();
  }

  // --- 4. pollinate.html (UI + WebRTC Show Offer QR) -------------------------
  console.log("\n4. site/pollinate.html & SDP-over-QR UI");
  {
    const home = "/tmp/kf-site-browser-home";
    const env = { ...process.env, KEYFLOWER_HOME: home, KEYFLOWER_PASSPHRASE: "site-browser" };
    execFileSync("node", [join(HERE, "..", "cli.mjs"), "plant", "--label", "site", "--force"], { env });
    const grain = execFileSync("node", [join(HERE, "..", "cli.mjs"), "pollen", "-o", "-"], { env }).toString().trim();

    const { page, errors } = await openCleanPage("pollinate.html");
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
    }));
    check("agent-gateway.html has zero em dashes (body + tooltips)", !g.hasEmDash);
    check("agent-gateway.html includes glossary tooltips", g.count >= 6, `count=${g.count}`);
    check("agent-gateway.html is noindex while the module is a preview", g.noindex);
    check("agent-gateway.html has all sections", g.sections);
    check("agent-gateway.html had zero JS/console errors", errors.length === 0, errors.join("; "));
    await page.close();
  }
} finally {
  await browser.close();
  server.close();
}

console.log(`\nsite-browser: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
