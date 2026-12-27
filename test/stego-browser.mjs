// Hidden bouquets (STEGO-PLAN.md) S3 browser gate: `npm run test:stego-browser`.
//
// Drives site/flowers/stall.html in headless Chromium (Playwright, like
// test:site) with the in-app renderer (D14: no GPU, no PixiJS):
//   1. A hidden stall sealed in Node renders to a PNG with zero console
//      errors, at the stall grid's size, and every feature the engine reports
//      drawing matches the composition.
//   2. The same composition gives the same PNG, byte for byte, every time.
//   3. Ordinary stalls from a view tag: the page draws the same composition
//      Node computes for the tag (stego.mjs ordinaryStall), inside the D13 size
//      rule, the same PNG every time; a fresh stall is also inside the rule.
//   4. Ordinary and hidden stalls go through one code path (renderStall): a
//      hidden composition and an ordinary one report the same fields.
//   5. D1: the live bouquet page (flowers/bundle.html) draws a view tag's
//      bouquet from the grammar, the same composition Node computes.
//   6. S4 exact reader: hide then reveal, all in the browser (WebCrypto
//      envelope, stall PNG, reader, open); an ordinary view-tag stall reads
//      back to its exact composition and reveals nothing; a resized picture
//      is refused and a tampered bouquet is reported unread, never guessed.
//      (A few minutes. KF_STEGO_SKIP_READ=1 skips it. The 10^3-stall soak is
//      test/stego-read-soak.mjs, in Node.)
// Skips cleanly (exit 0) if playwright-core is unavailable.
// PNGs are written to $KF_STEGO_PNG_DIR when it is set, for a look by eye.

import { createServer } from "node:http";
import { readFile, existsSync, writeFileSync, mkdirSync } from "node:fs";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
import { PACK, deriveStegoKeys, hide, open, ordinaryStall } from "../stego.mjs";
import { drawnMismatches, stallGrid } from "../site/flowers/lib/composition.mjs";
import { STALL_RULE } from "../site/flowers/lib/bouquet-pack.mjs";
import { REGISTRY } from "../site/flowers/lib/registry.mjs";
import { phenotypeFromTag } from "../site/flowers/lib/phenotype.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SITE = join(HERE, "..", "site");
const require = createRequire(import.meta.url);
const PNG_DIR = process.env.KF_STEGO_PNG_DIR || null;

let pass = 0, fail = 0;
function check(name, ok, detail = "") {
  if (ok) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; console.error(`  FAIL ${name}${detail ? ` (${detail})` : ""}`); }
}
const done = () => { console.log(`\nstego-browser: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0); };

let chromium;
for (const p of [join(process.env.HOME, "interactive-book-club", "node_modules", "playwright-core")]) {
  if (existsSync(p)) { chromium = require(join(p, "index.js")).chromium; break; }
}
if (!chromium) { console.log("SKIP: playwright-core not found"); done(); }

const MIME = { ".html": "text/html; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8" };
const server = createServer((req, res) => {
  const url = decodeURIComponent(req.url.split("?")[0]);
  const file = join(SITE, url.endsWith("/") ? `${url}index.html` : url);
  if (!file.startsWith(SITE)) { res.writeHead(403); res.end(); return; }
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
  args: ["--use-angle=swiftshader", "--enable-unsafe-swiftshader"],
  env: { ...process.env, XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME || "/tmp/kf-pw-xdg-cfg", XDG_CACHE_HOME: process.env.XDG_CACHE_HOME || "/tmp/kf-pw-xdg-cache" },
});

// The live view loads PixiJS from a CDN. Where that is not reachable, point
// KF_PIXI at the same file from the npm package (pixi.js@8.6.6 dist/pixi.min.js).
const PIXI_FILE = process.env.KF_PIXI || null;

async function drawStall(hash, name) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await page.goto(`http://localhost:${PORT}/flowers/stall.html${hash}`, { waitUntil: "load" });
  await page.waitForFunction(() => window.__kfStall && window.__kfStall.ready, null, { timeout: 30000 });
  const info = await page.evaluate(() => window.__kfStall.ready);
  if (PNG_DIR && name && !info.error) {
    const b64 = await page.evaluate(async () => {
      // the page's own PNG bytes (our encoder), never canvas.toBlob (D14)
      const u8 = new Uint8Array(await window.__kfStall.png().arrayBuffer());
      let s = ""; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
      return btoa(s);
    });
    mkdirSync(PNG_DIR, { recursive: true });
    writeFileSync(join(PNG_DIR, `${name}.png`), Buffer.from(b64, "base64"));
  }
  await page.close();
  return { info, errors };
}

const PNG_SIG = [137, 80, 78, 71, 13, 10, 26, 10];
const inRule = (shape) => STALL_RULE.bouquets.includes(shape.length) && shape.every((n) => STALL_RULE.stems.includes(n));

try {
  console.log("1. A hidden stall renders to a PNG");
  const keys = await deriveStegoKeys(new Uint8Array(randomBytes(32)), { epoch: 0 });
  const secret = new TextEncoder().encode("meet at noon");
  const hidden = await hide(keys, secret, { mode: "social" });
  const comp = PACK.toCompositionString(hidden.values, hidden.shape);
  const h1 = await drawStall(`#c=${encodeURIComponent(comp)}`, "hidden");
  const i1 = h1.info;
  check("stall.html draws a hidden composition with zero page or console errors", !i1.error && h1.errors.length === 0, i1.error || h1.errors.join("; "));
  const grid = stallGrid(hidden.shape.length);
  check(`the PNG is a real PNG at the grid size (${i1.width} x ${i1.height}, ${(i1.png.size / 1024).toFixed(0)} KiB)`,
    i1.png.signature.join(",") === PNG_SIG.join(",") && i1.width === grid.width && i1.height === grid.height && i1.png.size > 10000);
  check("the page read the composition string exactly", i1.composition === comp && i1.source === "composition");
  const mism = drawnMismatches(hidden.values, hidden.shape, i1.stems, REGISTRY);
  check(`every feature the in-app renderer drew matches the composition (${i1.stems.flat().length} stems)`, mism.length === 0, mism.slice(0, 5).join("; "));
  const back = await open(keys, hidden.shape, PACK.parseCompositionString(i1.composition).values);
  check("the composition the page drew still opens to the secret", back.status === "ok" && new TextDecoder().decode(back.payload) === "meet at noon");

  console.log("\n2. Same composition, same PNG");
  const h2 = await drawStall(`#c=${encodeURIComponent(comp)}`);
  check("a second draw of the same composition gives the same PNG, byte for byte", h2.info.png.sha256 === i1.png.sha256, `${h2.info.png.sha256.slice(0, 12)} vs ${i1.png.sha256.slice(0, 12)}`);

  console.log("\n3. Ordinary stalls (flower market view)");
  const tag = randomBytes(16).toString("hex");
  const nodeView = await ordinaryStall(tag);
  const v1 = await drawStall(`#view=${tag}`, "ordinary-view");
  const v2 = await drawStall(`#view=${tag}`);
  check("a view tag draws with zero errors", !v1.info.error && v1.errors.length === 0, v1.info.error || v1.errors.join("; "));
  check("the page draws the same ordinary stall Node computes for the tag (HKDF stream, both providers)",
    v1.info.composition === PACK.toCompositionString(nodeView.values, nodeView.shape));
  check(`the view-tag stall is inside the D13 size rule (${v1.info.shape.length} bouquets: ${v1.info.shape.join(",")})`, inRule(v1.info.shape));
  check("the same view tag gives the same PNG every time", v1.info.png.sha256 === v2.info.png.sha256);
  const mv = drawnMismatches(nodeView.values, nodeView.shape, v1.info.stems, REGISTRY);
  check("every feature of the ordinary stall is drawn as composed", mv.length === 0, mv.slice(0, 5).join("; "));
  const f1 = await drawStall("", "ordinary-fresh");
  check(`a fresh stall (no fragment) draws inside the rule with zero errors (${f1.info.shape?.length} bouquets)`,
    !f1.info.error && f1.errors.length === 0 && inRule(f1.info.shape) && f1.info.source === "fresh", f1.info.error || f1.errors.join("; "));
  const ordinaryOpen = await open(keys, nodeView.shape, nodeView.values);
  check("the ordinary stall reads as nothing hidden under the pair key", ordinaryOpen.status === "nothing");

  console.log("\n4. One code path");
  const fields = (i) => Object.keys(i).sort().join(",");
  check("hidden and ordinary stalls report the same fields from the same renderer", fields(i1) === fields(v1.info) && fields(i1) === fields(f1.info));

  console.log("\n5. Live bouquets follow the grammar (D1)");
  for (const vt of [randomBytes(16).toString("hex"), randomBytes(16).toString("hex")]) {
    const page = await browser.newPage({ viewport: { width: 800, height: 900 } });
    if (PIXI_FILE) await page.route(/cdn\.jsdelivr\.net\/npm\/pixi\.js@8\.6\.6\/dist\/pixi\.min\.js$/, (r) => r.fulfill({ path: PIXI_FILE, contentType: "text/javascript", headers: { "access-control-allow-origin": "*" } }));
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    await page.goto(`http://localhost:${PORT}/flowers/bundle.html?view=${vt}&health=1`, { waitUntil: "load" });
    await page.waitForFunction(() => window.__kfBouquet, null, { timeout: 15000 });
    await page.waitForTimeout(600);
    const got = await page.evaluate(() => window.__kfBouquet.composition);
    const want = phenotypeFromTag(vt);
    check(`bundle.html?view= draws the grammar bouquet Node computes (${want.count} stems: ${want.labels.join(", ")}), zero errors`,
      got === want.composition && errors.length === 0, errors.join("; "));
    await page.close();
  }

  if (!process.env.KF_STEGO_SKIP_READ) {
    console.log("\n6. Exact reader (S4)");
    const page = await browser.newPage({ viewport: { width: 800, height: 600 } });
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    await page.goto(`http://localhost:${PORT}/flowers/stall.html`, { waitUntil: "load" });
    await page.waitForFunction(() => window.__kfStall && window.__kfStall.ready, null, { timeout: 30000 });
    const e2e = await page.evaluate(async () => {
      await window.__kfStall.ready;
      const { PACK } = await import("./lib/bouquet-pack.mjs");
      const { createEnvelope } = await import("../lib/stego/envelope.mjs");
      const { webCryptoStegoProvider } = await import("../lib/stego/webcrypto.mjs");
      const { renderStall, stallPng } = await import("./lib/stall.mjs");
      const { readStall } = await import("./lib/reader.mjs");
      const env = createEnvelope({ pack: PACK, crypto: webCryptoStegoProvider() });
      const keys = await env.deriveKeys(crypto.getRandomValues(new Uint8Array(32)), { epoch: 0 });
      const secret = "meet at the flower market";
      let hidden;
      for (;;) {
        try { hidden = await env.hide(keys, new TextEncoder().encode(secret), { mode: "file" }); break; }
        catch (e) { if (e.code !== "STEGO_TOO_LONG") throw e; }
      }
      const drawn = await renderStall(hidden.values, hidden.shape);
      const png = await stallPng(drawn.image);
      const read = await readStall(png);
      const back = read.ok ? await env.open(keys, read.shape, read.values) : { status: "unread" };
      return {
        shape: hidden.shape, wanted: PACK.toCompositionString(hidden.values, hidden.shape), got: read.composition,
        ok: read.ok, status: back.status, text: back.payload ? new TextDecoder().decode(back.payload) : null,
        ms: read.ms, renders: read.renders, bouquets: read.bouquets.map((b) => b.ok),
      };
    });
    check(`hide then reveal in the browser: a ${e2e.shape.length}-bouquet file-mode stall drawn to PNG reads back exactly and opens to the secret (${(e2e.ms / 1000).toFixed(0)} s, ${e2e.renders} renders)`,
      e2e.ok && e2e.got === e2e.wanted && e2e.status === "ok" && e2e.text === "meet at the flower market", `${e2e.bouquets.join(",")} ${e2e.status}`);

    const tag = randomBytes(16).toString("hex");
    const nodeView = await ordinaryStall(tag);
    const ord = await page.evaluate(async (tag) => {
      const { PACK } = await import("./lib/bouquet-pack.mjs");
      const { ordinaryFromTag } = await import("../lib/stego/ordinary.mjs");
      const { webCryptoStegoProvider } = await import("../lib/stego/webcrypto.mjs");
      const { renderStall, stallPng } = await import("./lib/stall.mjs");
      const { readStall, readBouquet, tileCells, tilePixels, findStall } = await import("./lib/reader.mjs");
      const { createStillRenderer } = await import("./lib/engine.mjs");
      const { REGISTRY } = await import("./lib/registry.mjs");
      const { shape, values } = await ordinaryFromTag(PACK, webCryptoStegoProvider(), tag);
      const drawn = await renderStall(values, shape);
      const read = await readStall(await stallPng(drawn.image));
      // a downscaled copy is not an untouched picture
      const small = document.createElement("canvas");
      small.width = Math.round(drawn.canvas.width * 0.75); small.height = Math.round(drawn.canvas.height * 0.75);
      small.getContext("2d").drawImage(drawn.canvas, 0, 0, small.width, small.height);
      let refused = null;
      const smallImg = small.getContext("2d").getImageData(0, 0, small.width, small.height);
      try { await readStall(await stallPng(smallImg)); refused = false; } catch (e) { refused = e.code; }
      // a bouquet with a painted-over patch: unread, not a wrong guess
      // patch the drawn bytes directly (a canvas read may be farbled, D14)
      const cell = findStall(drawn.image).cells[0];
      const img2 = { ...drawn.image, data: drawn.image.data.slice() };
      for (let y = cell.y + 500; y < cell.y + 580; y++) {
        for (let x = cell.x + 300; x < cell.x + 420; x++) img2.data.set([255, 0, 255, 255], (y * img2.width + x) * 4);
      }
      const r = await createStillRenderer(REGISTRY);
      const tampered = await readBouquet(r, tileCells(img2, cell), tilePixels(img2, cell), 0, { stems: [5, 7] });
      r.destroy();
      return { got: read.composition, ok: read.ok, refused, tamperedOk: tampered.ok, tamperedRenders: tampered.renders };
    }, tag);
    check("an ordinary view-tag stall reads back to the exact composition Node computes for the tag", ord.ok && ord.got === PACK.toCompositionString(nodeView.values, nodeView.shape));
    check("the ordinary stall it read opens to nothing hidden", (await open(keys, nodeView.shape, nodeView.values)).status === "nothing");
    check("a picture shrunk to 75% is refused as not untouched (STEGO_NO_STALL), not misread", ord.refused === "STEGO_NO_STALL", String(ord.refused));
    check(`a bouquet with a painted-over patch is reported unread, never guessed (${ord.tamperedRenders} renders)`, ord.tamperedOk === false);
    check("the reader ran with zero page or console errors", errors.length === 0, errors.slice(0, 3).join("; "));
    await page.close();
  }
} finally {
  await browser.close();
  server.close();
}
done();
