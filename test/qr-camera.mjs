// qr-camera.mjs — live getUserMedia camera-path test for the animated-QR pollen
// transport, the one gap the headless codec test (test/qr-fountain.mjs) could not
// cover. It drives the path the page SHIPS: the fountain skin (qr-fountain.mjs).
//
// It drives the REAL scan loop in site/setup/pair.html: getUserMedia → <video> →
// canvas → jsQR → createFountainReassembler → the peer slot → the WebCrypto
// fingerprint. We can't hold up a phone, so we feed Chromium a FAKE camera backed
// by a Y4M video that cycles a pool of the actual droplet QRs the sender emits,
// exactly as a laptop screen would show them. This exercises everything short of
// real optics: the video decode, the per-rAF canvas grab, jsQR, and the rateless
// reassembly that completes from whatever droplets land across cycles.
//
// Run: node test/qr-camera.mjs   (needs a grain at /tmp or plants one; borrows
// playwright-core + a cached Chromium — see PW_DIRS below). Exits non-zero on
// any failure so it can join the gate once a browser is guaranteed present.

import { createServer } from "node:http";
import { readFile, writeFile, readFileSync as read, existsSync } from "node:fs";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import qrcode from "../site/lib/qrcode.mjs";
import { encodeGrainFountain } from "../site/lib/qr-fountain.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SITE = join(HERE, "..", "site");
const require = createRequire(import.meta.url);

// --- locate playwright-core (not a dep of this zero-dep package) ----------
const PW_CANDIDATES = [
  join(process.env.HOME, "interactive-book-club", "node_modules", "playwright-core"),
];
let chromium;
for (const p of PW_CANDIDATES) {
  if (existsSync(p)) { chromium = require(join(p, "index.js")).chromium; break; }
}
if (!chromium) { console.error("SKIP qr-camera: playwright-core not found"); process.exit(0); }

// --- a real grain: use /tmp one if present, else plant a throwaway flower ---
const GRAIN_PATH = "/tmp/kf-qr-test-grain.json";
let grainJson, expectedFp;
if (existsSync(GRAIN_PATH)) {
  grainJson = read(GRAIN_PATH, "utf8").trim();
} else {
  const home = "/tmp/kf-qr-camera-home";
  const env = { ...process.env, KEYFLOWER_HOME: home, KEYFLOWER_PASSPHRASE: "qr-camera" };
  execFileSync("node", [join(HERE, "..", "cli.mjs"), "plant", "--label", "cam"], { env });
  grainJson = execFileSync("node", [join(HERE, "..", "cli.mjs"), "pollen", "-o", "-"], { env }).toString().trim();
}
// derive the expected fingerprint exactly like the suite (SHA-384 of SPKI DER).
{
  const g = JSON.parse(grainJson);
  const pub = g.identity?.pub ?? g.identity;
  const der = Buffer.from(pub, "base64");
  const { createHash } = await import("node:crypto");
  const full = createHash(g.v === 1 ? "sha256" : "sha384").update(der).digest();
  expectedFp = [...full.subarray(0, 16)].map((b) => b.toString(16).padStart(2, "0")).join("").match(/.{4}/g).join(" ");
}

// --- render the grain's QR frames into a cycling Y4M "camera" ---------------
// Each distinct QR is held for several video frames so at least one scanTick
// captures it cleanly; the whole set loops so dropped frames fill on re-view.
const W = 640, H = 640, HOLD = 3, FPS = 20;
// Fountain droplets are an endless stream, but a Y4M is finite and LOOPS the same
// seeds (the decoder dedupes a repeated seed), so the pool must hold enough DISTINCT
// droplets to decode on its own. Robust-soliton overhead at this small K is wide
// (occasionally ~2.8·K), so bake 4·K unique droplets — decode is then effectively
// certain. The live sender just keeps emitting, so it never hits this ceiling.
const src = await encodeGrainFountain(grainJson);
const total = src.K;
const frames = Array.from({ length: src.K * 4 }, () => src.nextFrame());

function renderY(text) {                      // → Y (luma) plane, 255 bg / 0 dark
  const qr = qrcode(0, "L"); qr.addData(text, "Byte"); qr.make();
  const n = qr.getModuleCount(), quiet = 4, dim = n + quiet * 2;
  const px = Math.max(1, Math.floor(Math.min(W, H) / dim));
  const span = dim * px, ox = ((W - span) >> 1), oy = ((H - span) >> 1);
  const Y = Buffer.alloc(W * H, 255);
  for (let r = 0; r < n; r++)
    for (let c = 0; c < n; c++)
      if (qr.isDark(r, c)) {
        const x0 = ox + (c + quiet) * px, y0 = oy + (r + quiet) * px;
        for (let yy = 0; yy < px; yy++) Y.fill(0, (y0 + yy) * W + x0, (y0 + yy) * W + x0 + px);
      }
  return Y;
}

const UV = Buffer.alloc((W / 2) * (H / 2), 128);   // neutral chroma, shared
const planes = frames.map(renderY);
const Y4M = "/tmp/kf-qr-camera.y4m";
const header = Buffer.from(`YUV4MPEG2 W${W} H${H} F${FPS}:1 Ip A1:1 C420jpeg\n`, "ascii");
const FRAME = Buffer.from("FRAME\n", "ascii");
const parts = [header];
for (const Y of planes) for (let h = 0; h < HOLD; h++) parts.push(FRAME, Y, UV, UV);
await new Promise((res, rej) => writeFile(Y4M, Buffer.concat(parts), (e) => e ? rej(e) : res()));
console.log(`qr-camera: ${frames.length} droplets (K=${total}) → ${Y4M} (${(Buffer.concat(parts).length / 1e6).toFixed(1)} MB), expect fp ${expectedFp}`);

// --- static server for site/ ------------------------------------------------
const MIME = { ".html": "text/html", ".mjs": "text/javascript", ".js": "text/javascript", ".css": "text/css", ".json": "application/json" };
const server = createServer((req, res) => {
  const url = req.url.split("?")[0];
  const file = join(SITE, url === "/" ? "setup/pair.html" : url);
  readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); res.end("no"); return; }
    res.writeHead(200, { "content-type": MIME[extname(file)] || "application/octet-stream" });
    res.end(buf);
  });
});
await new Promise((r) => server.listen(0, r));
const PORT = server.address().port;

// --- launch Chromium with the fake camera backed by our Y4M -----------------
// Playwright's pinned headless-shell may not be cached; reuse any full Chromium
// build already under ~/.cache/ms-playwright (full chrome supports getUserMedia).
let exe;
for (const d of ["1255", "1243", "1217", "1181"]) {
  const p = join(process.env.HOME, ".cache/ms-playwright", `chromium-${d}`, "chrome-linux64", "chrome");
  if (existsSync(p)) { exe = p; break; }
}
let failed = false;
const browser = await chromium.launch({
  executablePath: exe,
  args: [
    "--use-fake-ui-for-media-stream",
    "--use-fake-device-for-media-stream",
    `--use-file-for-fake-video-capture=${Y4M}`,
  ],
});
try {
  const ctx = await browser.newContext({ permissions: ["camera"] });
  const page = await ctx.newPage();
  page.on("console", (m) => { if (m.type() === "error") console.error("  [page error]", m.text()); });
  await page.goto(`http://localhost:${PORT}/setup/pair.html`);

  // switch to the QR transport tab, then start the camera scan.
  await page.click("#tab-qr");
  await page.click("#qr-scan");

  // poll the live scan progress until the peer slot is filled (or time out).
  const peerText = await page.waitForFunction(() => {
    const ta = document.getElementById("peer");
    return ta && ta.value.trim().length > 100 ? ta.value : null;
  }, null, { timeout: 60000, polling: 250 }).then((h) => h.jsonValue());

  // the page computed the peer fingerprint from the scanned grain; read it.
  const shownFp = (await page.textContent("#peer-fp")).trim();
  const progress = (await page.textContent("#qr-progress")).trim();

  const receivedMatches = JSON.parse(peerText.trim()) && peerText.trim() === grainJson;
  const fpMatches = shownFp === expectedFp;

  console.log(`qr-camera: scan progress "${progress}"`);
  console.log(`qr-camera: peer grain byte-identical: ${receivedMatches}`);
  console.log(`qr-camera: peer fingerprint ${fpMatches ? "MATCHES" : "MISMATCH"} (${shownFp})`);

  if (!receivedMatches) { console.error("FAIL: scanned grain != original"); failed = true; }
  if (!fpMatches) { console.error(`FAIL: fingerprint ${shownFp} != ${expectedFp}`); failed = true; }
} catch (e) {
  console.error("FAIL: " + (e && e.message || e));
  failed = true;
} finally {
  await browser.close();
  server.close();
}

console.log(failed ? "qr-camera: ✗ FAILED" : "qr-camera: ✓ live camera path round-tripped the grain");
process.exit(failed ? 1 : 0);
