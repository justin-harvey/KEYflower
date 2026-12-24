// Hidden bouquets (STEGO-PLAN.md) S4 soak: `npm run test:stego-read-soak`.
//
// The S4 done-when, measured: random stalls (hidden in social mode, hidden in
// file mode, and ordinary, all drawn by the D13 size rule) are drawn to PNG in
// headless Chromium with the real PixiJS engine and read back by the exact
// reader (site/flowers/lib/reader.mjs) from the untouched PNG. Every bouquet
// must come back exactly, and every hidden stall must open to its secret.
//
//   node test/stego-read-soak.mjs [--bouquets 1000] [--workers 4] [--out report.json]
//
// Slow on purpose (software WebGL: about 10 to 40 s per bouquet), so it is not
// part of any gate; run it in the background and keep the report. Skips
// cleanly (exit 0) without playwright-core or PixiJS (CDN).

import { createServer } from "node:http";
import { readFile, existsSync, writeFileSync, cpSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
import { PACK, deriveStegoKeys, hide, open, ordinaryStall } from "../stego.mjs";
import { revealFromRead } from "../site/flowers/lib/reader.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
// serve a snapshot of site/ taken at start, so edits made while a long soak
// runs cannot mix code versions into one report
const SITE = mkdtempSync(join(tmpdir(), "kf-soak-site-"));
cpSync(join(HERE, "..", "site"), SITE, { recursive: true });
const require = createRequire(import.meta.url);

const arg = (name, dflt) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : dflt;
};
const TARGET = +arg("bouquets", 1000);
const WORKERS = +arg("workers", 4);
const OUT = arg("out", null);

let chromium;
for (const p of [join(process.env.HOME, "interactive-book-club", "node_modules", "playwright-core")]) {
  if (existsSync(p)) { chromium = require(join(p, "index.js")).chromium; break; }
}
if (!chromium) { console.log("SKIP: playwright-core not found"); process.exit(0); }

const MIME = { ".html": "text/html; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".js": "text/javascript; charset=utf-8" };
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

const MODES = ["social", "file", "ordinary"];
let nextStall = 0, bouquetsStarted = 0;
const stalls = [];
const crashes = [];
const t0 = Date.now();

async function makeStall(kind) {
  if (kind === "ordinary") {
    const o = await ordinaryStall(null);
    return { kind, shape: o.shape, values: o.values };
  }
  const keys = await deriveStegoKeys(new Uint8Array(randomBytes(32)), { epoch: 0 });
  const secret = randomBytes(4 + (nextStall % 9));
  const h = await hide(keys, new Uint8Array(secret), { mode: kind });
  return { kind, shape: h.shape, values: h.values, keys, secret: Buffer.from(secret).toString("hex") };
}

async function worker(id) {
  const browser = await chromium.launch({
    executablePath: exe,
    args: ["--use-angle=swiftshader", "--enable-unsafe-swiftshader"],
    env: { ...process.env, XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME || "/tmp/kf-pw-xdg-cfg", XDG_CACHE_HOME: process.env.XDG_CACHE_HOME || "/tmp/kf-pw-xdg-cache" },
  });
  try {
    while (bouquetsStarted < TARGET) {
      const k = nextStall++;
      let st;
      try { st = await makeStall(MODES[k % MODES.length]); }
      catch (e) { if (e.code === "STEGO_TOO_LONG") continue; throw e; }
      bouquetsStarted += st.shape.length;
      const comp = PACK.toCompositionString(st.values, st.shape);
      try {
      const page = await browser.newPage({ viewport: { width: 800, height: 600 } });
      const errors = [];
      page.on("pageerror", (e) => errors.push(String(e)));
      await page.goto(`http://localhost:${PORT}/flowers/stall.html#c=${encodeURIComponent(comp)}`, { waitUntil: "load" });
      if (!(await page.evaluate(() => typeof window.PIXI !== "undefined"))) { console.log("SKIP: PixiJS did not load (offline?)"); process.exit(0); }
      await page.waitForFunction(() => window.__kfStall && window.__kfStall.ready, null, { timeout: 60000 });
      const res = await page.evaluate(async () => {
        await window.__kfStall.ready;
        const { readStall } = await import("./lib/reader.mjs");
        const c = document.querySelector("#stall canvas");
        const blob = await new Promise((r) => c.toBlob(r, "image/png"));
        const out = await readStall(blob);
        return { ok: out.ok, composition: out.composition, shape: out.shape, values: [...out.values], ms: out.ms, renders: out.renders, bouquets: out.bouquets.map((b) => ({ ok: b.ok, string: b.string, renders: b.renders, tries: b.ok ? undefined : b.tries })) };
      }, null);
      await page.close();
      const want = comp.split(";").slice(1);
      // per bouquet: one unread bouquet must not hide how the others did
      const got = res.bouquets.map((b) => b.string);
      const exact = res.bouquets.map((b, i) => b.ok && got[i] === want[i]);
      let opened = null;
      let repaired = null;
      if (st.keys) {
        // an unread bouquet is tried at every stem count and rebuilt from
        // the parity where the stall has room for it
        const back = await revealFromRead(open, st.keys, { ...res, values: new Map(res.values) });
        opened = back.status === "ok" && Buffer.from(back.payload).toString("hex") === st.secret;
        repaired = back.repaired ?? null;
      } else if (res.ok) {
        // an ordinary stall must never be "proven" as anything but itself
        opened = res.composition === comp;
      }
      const rec = {
        kind: st.kind, shape: st.shape, exact: exact.filter(Boolean).length, of: st.shape.length,
        stallExact: res.composition === comp, opened, repaired, ms: res.ms, renders: res.renders,
        perBouquet: res.bouquets.map((b, i) => ({ n: st.shape[i], ok: exact[i], renders: b.renders })),
        misses: want.map((w, i) => (exact[i] ? null : { b: i, want: w, got: got[i] ?? null, tries: res.bouquets[i].tries })).filter(Boolean),
        errors,
      };
      stalls.push(rec);
      const done = stalls.reduce((s, x) => s + x.of, 0), good = stalls.reduce((s, x) => s + x.exact, 0);
      console.log(`[w${id}] ${st.kind.padEnd(8)} ${st.shape.join(",").padEnd(17)} ${rec.exact}/${rec.of} exact, open ${opened}${repaired != null ? ` (b${repaired} rebuilt)` : ""}, ${(res.ms / 1000).toFixed(0)} s | total ${good}/${done} bouquets, ${((Date.now() - t0) / 60000).toFixed(1)} min`);
      if (OUT) writeFileSync(OUT, JSON.stringify({ summary: summarize(), stalls }, null, 2));
      } catch (e) {
        // a crashed page is logged and counted, not fatal to the run
        crashes.push({ kind: st.kind, shape: st.shape, error: String(e).slice(0, 300) });
        console.log(`[w${id}] CRASH ${st.kind} ${st.shape.join(",")}: ${String(e).split("\n")[0]}`);
        bouquetsStarted -= st.shape.length;
      }
    }
  } finally {
    await browser.close();
  }
}

function summarize() {
  const all = stalls.flatMap((s) => s.perBouquet);
  const good = all.filter((b) => b.ok).length;
  const pct = (xs, p) => { const a = xs.slice().sort((x, y) => x - y); return a[Math.min(a.length - 1, Math.floor(p * a.length))]; };
  const renders = all.map((b) => b.renders);
  const summary = {
    when: new Date().toISOString(),
    bouquets: all.length, exact: good,
    byStems: Object.fromEntries([5, 7].map((n) => [n, `${all.filter((b) => b.n === n && b.ok).length}/${all.filter((b) => b.n === n).length}`])),
    stalls: stalls.length,
    stallsExact: stalls.filter((s) => s.stallExact).length,
    byKind: Object.fromEntries(MODES.map((m) => [m, `${stalls.filter((s) => s.kind === m && s.stallExact).length}/${stalls.filter((s) => s.kind === m).length}`])),
    hiddenOpened: `${stalls.filter((s) => s.opened === true && s.kind !== "ordinary").length}/${stalls.filter((s) => s.kind !== "ordinary").length}`,
    hiddenRebuilt: stalls.filter((s) => s.repaired != null).length,
    falseReads: stalls.filter((s) => s.kind === "ordinary" && s.opened === false).length,
    rendersPerBouquet: { p50: pct(renders, 0.5), p90: pct(renders, 0.9), max: Math.max(...renders) },
    secondsPerBouquet: +(stalls.reduce((s, x) => s + x.ms, 0) / 1000 / all.length).toFixed(1),
    workers: WORKERS, wallMinutes: +((Date.now() - t0) / 60000).toFixed(1),
    pageErrors: stalls.reduce((s, x) => s + x.errors.length, 0),
    crashes: crashes.length,
  };
  return summary;
}

try {
  await Promise.all(Array.from({ length: WORKERS }, (_, i) => worker(i)));
} finally {
  server.close();
}

const summary = summarize();
const all = stalls.flatMap((s) => s.perBouquet);
const good = all.filter((b) => b.ok).length;
console.log("\n" + JSON.stringify(summary, null, 2));
if (OUT) writeFileSync(OUT, JSON.stringify({ summary, stalls }, null, 2));
process.exit(good === all.length && summary.falseReads === 0 && summary.pageErrors === 0 ? 0 : 1);
