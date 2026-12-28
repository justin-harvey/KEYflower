// The portal's hidden bouquet page (STEGO-PLAN.md, S6) in headless Chromium,
// as two people use it: Alice makes a key and a picture, Bob opens both.
//   npm run test:portal-bouquet
// Reading a picture takes minutes. KF_STEGO_SKIP_READ=1 skips that part.
// Skips cleanly (exit 0) if playwright-core is unavailable, like test:site.
// Screenshots go to $KF_STEGO_PNG_DIR when it is set.

import { createServer } from "node:http";
import { readFile, readFileSync, writeFileSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { join, extname, dirname } from "node:path";
import { cpus, tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { nodeStegoCrypto } from "../stego.mjs";
import { fromKeyFile, toKeyFile, newSharedKey } from "../site/lib/stego/sharedkey.mjs";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..", "site");
const require = createRequire(import.meta.url);
const SHOTS = process.env.KF_STEGO_PNG_DIR || null;
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => { ok ? pass++ : fail++; console.log(`  ${ok ? "ok  " : "FAIL"} ${name}${ok || !detail ? "" : ` (${detail})`}`); };

console.log("1. The shared key");
const node = nodeStegoCrypto();
const k = await newSharedKey(node);
const again = await fromKeyFile(node, toKeyFile(k));
check("a key file round trips with the same code and flowers", Buffer.from(again.key).equals(Buffer.from(k.key)) && again.check === k.check && again.view === k.view);
check("the code and the flowers do not contain key bytes", !Buffer.from(k.key).toString("hex").includes(k.view.slice(0, 8)) && /^([0-9a-z]{4}-){3}[0-9a-z]{4}$/.test(k.check));
const refuses = async (t) => { try { await fromKeyFile(node, t); return false; } catch (e) { return /^This (is not|key file)/.test(e.message); } };
const j = JSON.parse(toKeyFile(k));
const flipped = { ...j, key: (j.key[0] === "0" ? "1" : "0") + j.key.slice(1) };
check("damaged, foreign and oversized key files are refused in plain words", (await Promise.all(
  ["", "{", "[]", "null", JSON.stringify({ ...j, kind: "x" }), JSON.stringify({ ...j, v: 2 }), JSON.stringify({ ...j, key: "abc" }), JSON.stringify(flipped), " ".repeat(5000)].map(refuses))).every(Boolean));

let chromium;
for (const p of [join(process.env.HOME, "interactive-book-club", "node_modules", "playwright-core")]) if (existsSync(p)) chromium = require(join(p, "index.js")).chromium;
if (!chromium) { console.log(`SKIP browser checks: playwright-core not found\n\nportal-bouquet: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0); }
let exe;
for (const d of ["1255", "1243", "1217", "1181"]) {
  const p = join(process.env.HOME, ".cache/ms-playwright", `chromium-${d}`, "chrome-linux64", "chrome");
  if (existsSync(p)) { exe = p; break; }
}
const MIME = { ".html": "text/html; charset=utf-8", ".mjs": "text/javascript", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" };
// The same response headers Netlify will send (site/_headers).
const HEADERS = {};
{ let path = null; for (const l of readFileSync(join(SITE, "_headers"), "utf8").split("\n")) { if (/^\//.test(l)) HEADERS[path = l.trim()] = {}; else if (/^\s+\S/.test(l)) { const [n, ...v] = l.trim().split(": "); HEADERS[path][n.toLowerCase()] = v.join(": "); } } }
const server = createServer((req, res) => {
  const file = join(SITE, decodeURIComponent(req.url.split("?")[0]));
  readFile(file, (err, buf) => { res.writeHead(err ? 404 : 200, { "content-type": MIME[extname(file)] || "application/octet-stream", ...(HEADERS[req.url.split("?")[0]] ?? {}) }); res.end(err ? "" : buf); });
});
await new Promise((r) => server.listen(0, r));
const URL_ = `http://localhost:${server.address().port}/setup/hidden-bouquet.html`;
const browser = await chromium.launch({ executablePath: exe, args: ["--no-sandbox"] });
const dir = mkdtempSync(join(tmpdir(), "kf-portal-"));
const errors = [];
async function person(opts = {}) {
  const ctx = await browser.newContext({ acceptDownloads: true, ...opts });
  const page = await ctx.newPage();
  // what the page's workers answer, to see how a picture was read
  await page.addInitScript(() => {
    window.answers = [];
    const Plain = window.Worker;
    window.Worker = class extends Plain { constructor(...a) { super(...a); this.addEventListener("message", ({ data }) => { if (data.type !== "progress") window.answers.push({ status: data.status, helpers: data.helpers }); }); } };
  });
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await page.goto(URL_, { waitUntil: "networkidle" });
  return page;
}
const text = (p, id) => p.locator(id).textContent();
const saveAs = async (p, click, name) => { const [d] = await Promise.all([p.waitForEvent("download"), p.click(click)]); const f = join(dir, name); await d.saveAs(f); return { f, name: d.suggestedFilename() }; };
const shot = async (p, name) => { if (SHOTS) await p.screenshot({ path: join(SHOTS, `${name}.png`), fullPage: true }); };

try {
  console.log("2. Alice makes a key and a picture");
  const alice = await person();
  await alice.fill("#text", "hi bob");
  check("before that it asks for a key", /^Make or open a key first/.test(await text(alice, "#need")));
  check("one thing at a time: reading is a tap away, not further down", await alice.isHidden("#p-read") && await alice.isVisible("#tab-read"));
  await alice.focus("#tab-hide"); await alice.keyboard.press("ArrowRight");
  check("the two tabs work from the keyboard", await alice.isVisible("#p-read") && await alice.isHidden("#p-hide") && await alice.evaluate(() => document.activeElement.id === "tab-read" && document.activeElement.getAttribute("aria-selected") === "true"));
  await alice.keyboard.press("ArrowLeft");
  check("nothing can be hidden without a key", await alice.isDisabled("#hide"));
  await shot(alice, "start");
  await alice.click("#make");
  check("nor before a new key is saved", await alice.isDisabled("#hide") && /Save the key first/.test(await text(alice, "#savefirst")) && await alice.isVisible("#savefirst"));
  check("the grey button says why, and where to go", /^Save your key first/.test(await text(alice, "#need")) && await alice.getAttribute("#need a", "href") === "#h-key");
  const key = await saveAs(alice, "#save", "key.json");
  check("saving the key turns hiding on, and says so", !(await alice.isDisabled("#hide")) && await alice.isHidden("#need") && (await text(alice, "#savefirst")) === "Key saved.");
  await alice.waitForSelector("#flower:not([hidden])", { timeout: 60000 });
  check("a saved key folds its buttons away", await alice.isHidden("#savepic") && await alice.isVisible("#keyoptsname"));
  await alice.click("#keyoptsname");
  const keyPic = await saveAs(alice, "#savepic", "key.png");
  check("the key also saves as a picture, named as a key", /^bouquet-key-\w{4}\.png$/.test(keyPic.name));
  check("it starts in the mode that survives posting, with room for 11", await alice.isChecked("input[value=social]") && /11 letters/.test(await (async () => { await alice.fill("#text", ""); return text(alice, "#count"); })()));
  await alice.check("input[value=file]");
  await alice.fill("#text", "x".repeat(21));
  check("a message over the room every picture has is stopped, with how much to cut", await alice.isDisabled("#hide") && /Too long by 1\b/.test(await text(alice, "#count")));
  await alice.fill("#text", "é🌼".repeat(4));
  check("accents and emoji are counted at their real size", /Too long by 4\b/.test(await text(alice, "#count")));

  const sent = [];
  alice.on("request", (r) => { if (!/^(blob|data):/.test(r.url())) sent.push(r.url()); });
  await alice.fill("#text", "meet at noon 🌼");
  await alice.click("#hide");
  await alice.waitForSelector("#hideout:not([hidden])", { timeout: 120000 });
  await shot(alice, "made");
  const pic = await saveAs(alice, "#download", "stall.png");
  check("the picture is saved under the same name as any other stall", pic.name === "flower-stall.png");
  const blocked = (where) => where.evaluate(() => fetch("/brand.css").then(() => "sent", () => "blocked"));
  const seenErrors = errors.length;
  check("the browser itself blocks sending, from the page and from its worker", (await blocked(alice)) === "blocked" && alice.workers().length > 0 && (await Promise.all(alice.workers().map(blocked))).every((r) => r === "blocked"));
  errors.length = seenErrors; // the two blocked tries above log errors, as they should
  check("no request leaves the page while hiding", sent.length === 0, sent.join(", "));
  const pngBytes = readFileSync(pic.f);
  check("the file holds neither the message nor the key", !pngBytes.includes("meet at noon") && !pngBytes.includes(JSON.parse(readFileSync(key.f, "utf8")).key));
  await alice.check("input[value=social]");
  await alice.fill("#text", "see you at 6");
  check("a message that only fits as a file says so", /Too long by 1\. It fits if you send it as an unchanged file/.test(await text(alice, "#count")));
  await alice.fill("#text", "see you 6pm");
  await alice.press("#text", "Enter");
  await alice.waitForSelector("#hideout:not([hidden])", { timeout: 120000 });
  const posted = await saveAs(alice, "#download", "posted.png");
  // what a chat app does to it: half size, then JPEG
  const small = await alice.evaluate(async (b64) => {
    const bmp = await createImageBitmap(new Blob([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))]));
    const c = new OffscreenCanvas(Math.round(bmp.width / 2), Math.round(bmp.height / 2)), x = c.getContext("2d");
    x.imageSmoothingQuality = "high"; x.drawImage(bmp, 0, 0, c.width, c.height);
    const b = new Uint8Array(await (await c.convertToBlob({ type: "image/jpeg", quality: 0.75 })).arrayBuffer());
    let s = ""; for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192)); return btoa(s);
  }, readFileSync(posted.f).toString("base64"));
  writeFileSync(join(dir, "posted.jpg"), Buffer.from(small, "base64"));
  await alice.fill("#text", "changed");
  check("editing the message takes the old picture away", await alice.isHidden("#hideout"));

  console.log("3. Bob, on a phone");
  const bob = await person({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  // what a phone has and this browser does not: a share sheet and a screen lock
  await bob.evaluate(() => {
    window.shared = []; window.locks = { asked: 0, open: 0 };
    navigator.canShare = (d) => d.files?.length === 1;
    navigator.share = async (d) => { window.shared.push({ keys: Object.keys(d).join(), name: d.files[0].name, type: d.files[0].type, size: d.files[0].size }); };
    Object.defineProperty(navigator, "wakeLock", { value: { request: async () => { window.locks.asked++; window.locks.open++; const l = new EventTarget(); l.release = async () => { window.locks.open--; l.dispatchEvent(new Event("release")); }; return l; } } });
  });
  const inView = (id) => bob.waitForFunction((i) => { const r = document.getElementById(i).getBoundingClientRect(); return r.height > 0 && r.top >= 54 && r.bottom <= innerHeight; }, id, { timeout: 5000 }).then(() => true, () => false);
  const bobSent = [];
  bob.on("request", (r) => { if (!/^(blob|data):/.test(r.url())) bobSent.push(r.url()); });
  check("no sideways scroll on a phone", await bob.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth));
  writeFileSync(join(dir, "bad.json"), JSON.stringify(flipped));
  await bob.setInputFiles("#keyfile", join(dir, "bad.json"));
  await bob.waitForFunction(() => /damaged/.test(document.getElementById("keystatus").textContent));
  check("a damaged key file is refused and no key is taken", await bob.isHidden("#haskey"));
  await bob.setInputFiles("#keyfile", keyPic.f);
  await bob.waitForFunction(() => /bouquet 1 of 7/.test(document.getElementById("keystatus").textContent), null, { timeout: 60000 });
  await shot(bob, "keyread");
  await bob.click("#keycancel");
  check("reading a key picture can be stopped", (await text(bob, "#keystatus")) === "Stopped." && await bob.isVisible("#make"));
  await bob.setInputFiles("#keyfile", key.f);
  await bob.waitForSelector("#haskey:not([hidden])");
  check("Bob sees the same code as Alice", (await text(bob, "#check")) === (await text(alice, "#check")));
  await bob.waitForSelector("#flower:not([hidden])", { timeout: 60000 });
  const pixels = (p) => p.evaluate(async () => { const i = document.getElementById("flower"), c = document.createElement("canvas"); c.width = i.naturalWidth; c.height = i.naturalHeight; const x = c.getContext("2d"); x.drawImage(i, 0, 0); const b = x.getImageData(0, 0, c.width, c.height).data; return [...new Uint8Array(await crypto.subtle.digest("SHA-256", b))].join(); });
  check("and the same flowers, pixel for pixel", (await pixels(bob)) === (await pixels(alice)));
  check("the key's flowers fill their frame and nothing is cut off", await bob.evaluate(() => { const i = document.getElementById("flower"), f = i.parentElement; const a = i.naturalWidth / i.naturalHeight, b = f.clientWidth / f.clientHeight; return Math.abs(a / b - 1) < 0.03 && getComputedStyle(i).transform === "none"; }));
  await shot(bob, "phone");
  check("the code breaks between groups, never inside one", await bob.evaluate(() => [...document.querySelectorAll("#check span")].every((s) => s.getClientRects().length === 1)));
  await bob.fill("#text", "hi alice");
  await bob.tap("#hide");
  await bob.waitForSelector("#hideout:not([hidden])", { timeout: 120000 });
  check("the picture and its Send button are both on the screen", await inView("picture") && await inView("share"));
  await shot(bob, "phone-made");
  await bob.tap("#share");
  await bob.waitForFunction(() => window.shared.length === 1);
  const gave = await bob.evaluate(() => window.shared[0]);
  check("Send hands over the picture and not one word more", gave.keys === "files" && gave.name === "flower-stall.png" && gave.type === "image/png" && gave.size > 10000, JSON.stringify(gave));
  await bob.check("input[value=file]");
  await bob.tap("#hide");
  await bob.waitForSelector("#hideout:not([hidden])", { timeout: 120000 });
  check("a file that must stay unchanged is saved, not sent through an app that shrinks it", await bob.isHidden("#share") && /not as a photo/.test(await text(bob, "#sendnote")));

  writeFileSync(join(dir, "notes.png"), "not a picture");
  await bob.setInputFiles("#pick", join(dir, "notes.png"));
  await bob.waitForFunction(() => /no whole KEYflower/.test(document.getElementById("readstatus").textContent), null, { timeout: 30000 });
  check("a file that is not a stall picture gets a plain answer", true);
  await bob.setInputFiles("#pick", pic.f);
  await bob.waitForFunction(() => /Reading bouquet/.test(document.getElementById("readstatus").textContent), null, { timeout: 60000 });
  await bob.click("#cancel");
  check("reading can be stopped", (await text(bob, "#readstatus")) === "Stopped." && await bob.isVisible("#picklabel"));
  check("the screen is kept on while reading, and only then", await bob.evaluate(() => window.locks.asked >= 2 && window.locks.open === 0), JSON.stringify(await bob.evaluate(() => window.locks)));

  if (process.env.KF_STEGO_SKIP_READ !== "1") {
    console.log("4. Bob reads the picture (minutes)");
    const t0 = Date.now();
    const done = () => document.getElementById("cancel").hidden && document.getElementById("readstatus").textContent !== "";
    const waitDone = () => bob.waitForFunction(done, null, { timeout: 30 * 60000 });
    await bob.setInputFiles("#pick", pic.f);
    await bob.waitForSelector("#cancel:not([hidden])");
    await waitDone();
    await bob.waitForSelector("#message:not([hidden])", { timeout: 30000 }).catch(() => {});
    check(`Bob reads Alice's words (${Math.round((Date.now() - t0) / 1000)} s)`, (await text(bob, "#message")) === "meet at noon 🌼", await text(bob, "#readstatus"));
    check("the words are on the screen without scrolling", await inView("message"));
    await shot(bob, "read");
    const helped = await bob.evaluate(() => window.answers.filter((a) => a.status === "read").map((a) => a.helpers));
    check(`several bouquets were read at once, under the page's own security rules (${helped} helpers)`, cpus().length < 2 ? helped[0] === 0 : helped[0] >= 2, helped);
    check("every helper is barred from sending anything", /connect-src 'none'/.test(HEADERS["/setup/hidden-bouquet-reader.mjs"]?.["content-security-policy"]));
    check("no request leaves the page while reading", bobSent.filter((u) => !u.startsWith(new URL(URL_).origin)).length === 0);

    const t2 = Date.now();
    await bob.setInputFiles("#pick", join(dir, "posted.jpg"));
    await bob.waitForSelector("#cancel:not([hidden])");
    await waitDone();
    await bob.waitForSelector("#message:not([hidden])", { timeout: 30000 }).catch(() => {});
    check(`Bob reads the one an app shrank to a half-size JPEG (${Math.round((Date.now() - t2) / 1000)} s)`, (await text(bob, "#message")) === "see you 6pm", await text(bob, "#readstatus"));

    console.log("5. Carol opens the key from its picture (minutes)");
    const carol = await person();
    const t1 = Date.now();
    // dropped on the key, not chosen
    const dropOn = (p, where, f, name) => p.evaluate(async ([where, b64, name]) => {
      const dt = new DataTransfer();
      dt.items.add(new File([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], name));
      document.querySelector(where).dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
    }, [where, readFileSync(f).toString("base64"), name]);
    await dropOn(carol, "#keydrop", keyPic.f, "a.png");
    await carol.waitForSelector("#haskey:not([hidden])", { timeout: 30 * 60000 });
    check(`Carol gets Alice's key (${Math.round((Date.now() - t1) / 1000)} s)`, (await text(carol, "#check")) === (await text(alice, "#check")));
    check("and can hide with it at once", await (async () => { await carol.fill("#text", "hi"); return !(await carol.isDisabled("#hide")); })());

    await dropOn(carol, "h1", key.f, "key.json");
    await carol.waitForFunction(() => /already have a key/.test(document.getElementById("keystatus").textContent));
    await dropOn(carol, "h1", posted.f, "posted.png");
    check("a picture dropped anywhere else is read", await carol.waitForSelector("#cancel:not([hidden])").then(() => true) && await carol.isVisible("#p-read"));
    await carol.click("#cancel");

    writeFileSync(join(dir, "other.json"), toKeyFile(k));
    await bob.click("#keyoptsname");
    await bob.click("#change");
    check("dropping the key hides the message", await bob.isHidden("#message"));
    await bob.setInputFiles("#keyfile", join(dir, "other.json"));
    await bob.waitForFunction(() => /Nothing hidden here/.test(document.getElementById("readstatus").textContent), null, { timeout: 60000 });
    check("another key finds nothing, without reading the picture again", await bob.isHidden("#message"));
  }
  check("no page or console errors", errors.length === 0, errors.join(" | "));
} finally {
  await browser.close();
  server.close();
  rmSync(dir, { recursive: true, force: true });
}
console.log(`\nportal-bouquet: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
