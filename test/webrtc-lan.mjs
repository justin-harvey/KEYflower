// webrtc-lan.mjs — two-page browser test for the WebRTC LAN transport.
//
// The QR skins are one-directional and can be driven with a fake camera, but a
// datachannel needs two live peers. So this opens TWO pages in one Chromium, plants
// a grain in each, and drives the real serverless handshake in site/setup/pair.html:
// page A creates an offer → the blob is carried to page B (here, by the test — in
// life, by copy/paste or a QR) → B creates an answer → carried back → A connects.
// Then it asserts BOTH sides received the other's grain byte-identically and the
// page computed the right fingerprint for each — the whole point of the transport.
//
// Chromium hides LAN host candidates behind mDNS .local names by default, which do
// not resolve in a headless loopback; --disable-features=WebRtcHideLocalIpsWithMdns
// exposes the 127.0.0.1 host candidate so the two pages connect with no STUN server.
//
// Run: node test/webrtc-lan.mjs   (reuses playwright-core + a cached Chromium, same
// discovery as test/qr-camera.mjs). Exits non-zero on any failure.

import { createServer } from "node:http";
import { readFile, existsSync } from "node:fs";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";

const HERE = dirname(fileURLToPath(import.meta.url));
const SITE = join(HERE, "..", "site");
const require = createRequire(import.meta.url);

// --- locate playwright-core (not a dep of this zero-dep package) ----------
let chromium;
for (const p of [join(process.env.HOME, "interactive-book-club", "node_modules", "playwright-core")]) {
  if (existsSync(p)) { chromium = require(join(p, "index.js")).chromium; break; }
}
if (!chromium) { console.error("SKIP webrtc-lan: playwright-core not found"); process.exit(0); }

// --- plant two throwaway flowers → two grains + their fingerprints ----------
function plantGrain(label) {
  const home = `/tmp/kf-rtc-${label}`;
  const env = { ...process.env, KEYFLOWER_HOME: home, KEYFLOWER_PASSPHRASE: `rtc-${label}` };
  execFileSync("node", [join(HERE, "..", "cli.mjs"), "plant", "--label", label, "--force"], { env });
  return execFileSync("node", [join(HERE, "..", "cli.mjs"), "pollen", "-o", "-"], { env }).toString().trim();
}
function fpOf(grainJson) {
  const g = JSON.parse(grainJson);
  const der = Buffer.from(g.identity?.pub ?? g.identity, "base64");
  const full = createHash(g.v === 1 ? "sha256" : "sha384").update(der).digest();
  return [...full.subarray(0, 16)].map((b) => b.toString(16).padStart(2, "0")).join("").match(/.{4}/g).join(" ");
}
const grainA = plantGrain("a"), grainB = plantGrain("b");
const fpA = fpOf(grainA), fpB = fpOf(grainB);
console.log(`webrtc-lan: A fp ${fpA}\nwebrtc-lan: B fp ${fpB}`);

// --- static server for site/ ------------------------------------------------
const MIME = { ".html": "text/html", ".mjs": "text/javascript", ".js": "text/javascript", ".css": "text/css", ".json": "application/json" };
const server = createServer((req, res) => {
  const file = join(SITE, req.url.split("?")[0] === "/" ? "setup/pair.html" : req.url.split("?")[0]);
  readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); res.end("no"); return; }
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

let failed = false;
const browser = await chromium.launch({
  executablePath: exe,
  args: ["--disable-features=WebRtcHideLocalIpsWithMdns"],
});

// open one setup/pair.html page, switch to WebRTC, load `grain` into #mine.
async function openPage(grain) {
  const page = await browser.newContext().then((c) => c.newPage());
  page.on("console", (m) => { if (m.type() === "error") console.error("  [page error]", m.text()); });
  await page.goto(`http://localhost:${PORT}/setup/pair.html`);
  await page.click("#tab-webrtc");
  await page.fill("#mine", grain);
  return page;
}
const peerFilled = (page) => page.waitForFunction(() => {
  const ta = document.getElementById("peer");
  return ta && ta.value.trim().length > 100 ? ta.value : null;
}, null, { timeout: 30000, polling: 200 }).then((h) => h.jsonValue());

try {
  const A = await openPage(grainA);
  const B = await openPage(grainB);

  // A: create the offer. B: take it, create the answer. A: accept it, connect.
  await A.waitForSelector("#rtc-offer:not([disabled])");
  await A.click("#rtc-offer");
  const offer = await A.waitForFunction(() => {
    const v = document.getElementById("rtc-offer-out").value.trim();
    return v.length > 20 ? v : null;
  }, null, { timeout: 15000 }).then((h) => h.jsonValue());

  await B.fill("#rtc-offer-in", offer);
  await B.waitForSelector("#rtc-answer:not([disabled])");
  await B.click("#rtc-answer");
  const answer = await B.waitForFunction(() => {
    const v = document.getElementById("rtc-answer-out").value.trim();
    return v.length > 20 ? v : null;
  }, null, { timeout: 15000 }).then((h) => h.jsonValue());

  await A.fill("#rtc-answer-in", answer);
  await A.click("#rtc-connect");

  // both sides should now receive the other's grain over the open channel.
  const [gotOnA, gotOnB] = await Promise.all([peerFilled(A), peerFilled(B)]);
  const fpShownA = (await A.textContent("#peer-fp")).trim();  // A received B
  const fpShownB = (await B.textContent("#peer-fp")).trim();  // B received A

  const aOk = gotOnA.trim() === grainB && fpShownA === fpB;
  const bOk = gotOnB.trim() === grainA && fpShownB === fpA;
  console.log(`webrtc-lan: A received B's grain byte-identical + fp match: ${aOk}`);
  console.log(`webrtc-lan: B received A's grain byte-identical + fp match: ${bOk}`);
  if (!aOk) { console.error(`FAIL on A: fp ${fpShownA} (want ${fpB}), bytes match ${gotOnA.trim() === grainB}`); failed = true; }
  if (!bOk) { console.error(`FAIL on B: fp ${fpShownB} (want ${fpA}), bytes match ${gotOnB.trim() === grainA}`); failed = true; }
} catch (e) {
  console.error("FAIL: " + (e && e.message || e));
  failed = true;
} finally {
  await browser.close();
  server.close();
}

console.log(failed ? "webrtc-lan: ✗ FAILED" : "webrtc-lan: ✓ both grains crossed the LAN datachannel + fingerprints matched");
process.exit(failed ? 1 : 0);
