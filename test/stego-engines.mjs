// Hidden bouquets, D14: the same stall, the same bytes, in every engine.
//
// Draws one fixed stall in Node (V8), in Chromium (Blink + V8, through
// playwright-core), in Brave (Chromium with its canvas "farbling") and in
// Firefox (Gecko + SpiderMonkey, the system binary, headless), and checks
// in each browser:
//   1. the stall's RGBA bytes equal Node's, byte for byte (sha256);
//   2. after our own PNG encoder and decoder (png.mjs) they still do; the
//      browser's canvas is never in the path (Brave adds noise to canvas
//      reads and to canvas PNGs), which the test reports for information;
//   3. the exact reader reads that decoded picture back to the composition.
// A browser that is not installed is skipped, not failed. WebKit is not
// covered here (no WebKit build on this machine; see STEGO-PLAN D14).
//
//   node test/stego-engines.mjs

import { createServer } from "node:http";
import { readFile, existsSync, mkdtempSync, rmSync } from "node:fs";
import { join, extname, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { PACK } from "../site/flowers/lib/bouquet-pack.mjs";
import { sampleStall } from "../site/lib/stego/core.mjs";
import { renderStallImage } from "../site/flowers/lib/stall.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SITE = join(HERE, "..", "site");
const require = createRequire(import.meta.url);
let pass = 0, fail = 0, skipped = 0;
const check = (name, ok, detail = "") => { ok ? pass++ : fail++; console.log(`  ${ok ? "ok  " : "FAIL"} ${name}${!ok && detail ? `  (${detail})` : ""}`); };

// a fixed stall: two bouquets, 7 and 5 stems
let x = 20261224;
const rnd = (n) => { x = (Math.imul(x, 1103515245) + 12345) >>> 0; return (x >>> 8) % n; };
const shape = [7, 5];
const values = sampleStall(PACK, shape, rnd);
const comp = PACK.toCompositionString(values, shape);
const node = (await renderStallImage(values, shape)).image;
const nodeSha = createHash("sha256").update(node.data).digest("hex");
console.log(`Node: ${node.width} x ${node.height}, sha256 ${nodeSha.slice(0, 16)}`);

const PAGE = `<!doctype html><meta charset="utf-8"><title>kf engines</title><script type="module">
const post = (o) => fetch("/__result", { method: "POST", body: JSON.stringify(o) });
try {
  const comp = decodeURIComponent(location.hash.slice(3));
  const { PACK } = await import("/flowers/lib/bouquet-pack.mjs");
  const { renderStallImage } = await import("/flowers/lib/stall.mjs");
  const { readStall } = await import("/flowers/lib/reader.mjs");
  const { encodePng, decodePng } = await import("/flowers/lib/png.mjs");
  const { values, shape } = PACK.parseCompositionString(comp);
  const t0 = performance.now();
  const { image } = await renderStallImage(values, shape);
  const drawMs = performance.now() - t0;
  const hex = async (u8) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", u8))].map((b) => b.toString(16).padStart(2, "0")).join("");
  const raw = await hex(image.data);
  const file = await encodePng(image);
  const back = await decodePng(file);
  const png = await hex(back.data);
  // diagnostic only: would this browser's canvas have changed the picture?
  const c = document.createElement("canvas");
  c.width = image.width; c.height = image.height;
  const ctx = c.getContext("2d");
  ctx.putImageData(new ImageData(image.data, image.width, image.height), 0, 0);
  const rb = ctx.getImageData(0, 0, c.width, c.height).data;
  let canvasChanged = 0;
  for (let i = 0; i < rb.length; i++) if (rb[i] !== image.data[i]) canvasChanged++;
  const t1 = performance.now();
  const read = await readStall(file);
  post({ raw, png, pngBytes: file.length, canvasChanged, drawMs, readMs: performance.now() - t1, readOk: read.ok, composition: read.composition, renders: read.renders, ua: navigator.userAgent });
} catch (e) { post({ error: String(e && e.stack || e) }); }
</script>`;

let onResult = null;
const MIME = { ".html": "text/html", ".mjs": "text/javascript", ".js": "text/javascript", ".json": "application/json" };
const server = createServer((req, res) => {
  const path = decodeURIComponent(req.url.split(/[?#]/)[0]);
  if (path === "/__engines.html") { res.writeHead(200, { "content-type": "text/html" }); res.end(PAGE); return; }
  if (path === "/__result" && req.method === "POST") {
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => { res.writeHead(204); res.end(); onResult?.(JSON.parse(body)); });
    return;
  }
  const file = join(SITE, path);
  if (!file.startsWith(SITE)) { res.writeHead(403); res.end(); return; }
  readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { "content-type": MIME[extname(file)] || "application/octet-stream" });
    res.end(buf);
  });
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const URL0 = `http://localhost:${server.address().port}/__engines.html#c=${encodeURIComponent(comp)}`;
const waitResult = (ms) => new Promise((resolve) => {
  const t = setTimeout(() => { onResult = null; resolve({ error: `no result in ${ms / 1000} s` }); }, ms);
  onResult = (o) => { clearTimeout(t); onResult = null; resolve(o); };
});

function judge(name, r) {
  console.log(`\n${name}${r.ua ? `: ${r.ua}` : ""}`);
  if (r.error) { check(`${name} drew and read the stall`, false, r.error.split("\n")[0]); return; }
  check(`${name} draws the stall byte for byte as Node does (${r.raw.slice(0, 16)}, ${r.drawMs.toFixed(0)} ms)`, r.raw === nodeSha, `${r.raw.slice(0, 16)} vs ${nodeSha.slice(0, 16)}`);
  check(`${name} keeps every byte through our PNG encoder and decoder (${(r.pngBytes / 1024).toFixed(0)} KiB)`, r.png === nodeSha, `${r.png.slice(0, 16)}`);
  console.log(`       (its own canvas would have changed ${r.canvasChanged} channel values; the stego path never uses it)`);
  check(`${name} reads the picture back to the exact composition (${(r.readMs / 1000).toFixed(1)} s, ${r.renders} drawings)`, r.readOk && r.composition === comp);
}

// Chromium (playwright-core)
let chromium;
for (const p of [join(HERE, "..", "node_modules/playwright-core"), join(process.env.HOME, "interactive-book-club/node_modules/playwright-core")]) {
  if (existsSync(p)) { chromium = require(join(p, "index.js")).chromium; break; }
}
let exe;
for (const d of ["1255", "1243", "1217", "1181"]) {
  const p = join(process.env.HOME, ".cache/ms-playwright", `chromium-${d}`, "chrome-linux64", "chrome");
  if (existsSync(p)) { exe = p; break; }
}
if (chromium && exe) {
  const browser = await chromium.launch({ executablePath: exe, env: { ...process.env, XDG_CONFIG_HOME: "/tmp/kf-pw-xdg-cfg", XDG_CACHE_HOME: "/tmp/kf-pw-xdg-cache" } });
  const page = await browser.newPage();
  const got = waitResult(300000);
  await page.goto(URL0);
  judge("Chromium", await got);
  await browser.close();
} else { console.log("\nChromium: SKIP (playwright-core or a Chromium build not found)"); skipped++; }

// Brave (Chromium-based, with its own canvas "farbling"), if installed
const brave = ["/usr/bin/brave-browser", "/usr/bin/brave"].find((p) => existsSync(p));
if (chromium && brave) {
  const browser = await chromium.launch({ executablePath: brave, env: { ...process.env, XDG_CONFIG_HOME: "/tmp/kf-pw-xdg-cfg-brave", XDG_CACHE_HOME: "/tmp/kf-pw-xdg-cache-brave" } });
  const page = await browser.newPage();
  const got = waitResult(300000);
  await page.goto(URL0);
  judge("Brave", await got);
  await Promise.race([browser.close(), new Promise((r) => setTimeout(r, 5000))]);
} else { console.log("\nBrave: SKIP (not installed)"); skipped++; }

// Firefox (system binary, headless, throwaway profile)
const ff = ["/usr/bin/firefox", "/usr/local/bin/firefox", "/snap/bin/firefox"].find((p) => existsSync(p));
if (ff) {
  const profile = mkdtempSync(join(tmpdir(), "kf-ff-"));
  const got = waitResult(300000);
  const proc = spawn(ff, ["--headless", "--no-remote", "--profile", profile, URL0], { stdio: "ignore", env: { ...process.env, MOZ_HEADLESS: "1" } });
  judge("Firefox", await got);
  proc.kill("SIGTERM");
  await new Promise((r) => setTimeout(r, 1500));
  try { rmSync(profile, { recursive: true, force: true }); } catch {}
} else { console.log("\nFirefox: SKIP (no firefox binary)"); skipped++; }

server.close();
console.log(`\nstego-engines: ${pass} passed, ${fail} failed${skipped ? `, ${skipped} browser(s) skipped` : ""}`);
process.exit(fail ? 1 : 0);
