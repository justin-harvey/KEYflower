// Hidden bouquets (STEGO-PLAN.md) S5: the sharing channel, simulated in a
// real browser. A stall PNG goes into headless Chromium and comes back as
// what a person would get after sharing it: resized, JPEG-compressed, or
// screenshotted with margins and a status bar (cond.pad / cond.bar / cond.page
// vary the screenshot's margin, bar height and page colour). The browser's own image code
// does the damage (its resampler, its JPEG encoder and decoder), so the S5
// reader is measured against the real thing, not our model of it.
//
//   const ch = await openChannel();            // null if no browser here
//   const img = await ch.degrade(pngBytes, CONDITIONS.s50j75);
//   // img = { width, height, data, scale, offsetX, offsetY }
//   await ch.close();
//
// The returned picture is lossless PNG from the browser decoded by our own
// decoder, so what Node sees is exactly what the page drew. scale/offset say
// where the stall now sits (known here; the S5 reader must find them itself).

import { existsSync } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";
import { decodePng } from "../site/flowers/lib/png.mjs";

const require = createRequire(import.meta.url);

// The S5 test matrix (STEGO-PLAN "### S5"). scale: resize factor; jpeg: the
// quality of one JPEG pass (none = lossless); shot: a phone-style screenshot
// (the picture shown smaller, on a page margin, under a status bar).
export const CONDITIONS = Object.freeze({
  png: { scale: 1 },
  s75: { scale: 0.75 },
  s50: { scale: 0.5 },
  j90: { scale: 1, jpeg: 0.9 },
  j75: { scale: 1, jpeg: 0.75 },
  j60: { scale: 1, jpeg: 0.6 },
  s75j75: { scale: 0.75, jpeg: 0.75 },
  s50j75: { scale: 0.5, jpeg: 0.75 },
  s50j60: { scale: 0.5, jpeg: 0.6 },
  shot: { scale: 0.42, shot: true },
  shotj75: { scale: 0.42, shot: true, jpeg: 0.75 },
});

function findChromium() {
  let chromium = null, exe;
  for (const p of [join(process.env.HOME, "interactive-book-club", "node_modules", "playwright-core")]) {
    if (existsSync(p)) { chromium = require(join(p, "index.js")).chromium; break; }
  }
  for (const d of ["1255", "1243", "1217", "1181"]) {
    const p = join(process.env.HOME, ".cache/ms-playwright", `chromium-${d}`, "chrome-linux64", "chrome");
    if (existsSync(p)) { exe = p; break; }
  }
  return chromium ? { chromium, exe } : null;
}

// runs in the page: decode, place, resize, JPEG, back to lossless PNG
async function pageDegrade({ b64, scale, jpeg, shot, pad: padIn, bar: barIn, page }) {
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const bmp = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
  const w = Math.round(bmp.width * scale), h = Math.round(bmp.height * scale);
  const pad = shot ? (padIn ?? 36) : 0, bar = shot ? (barIn ?? 88) : 0;
  const c = new OffscreenCanvas(w + pad * 2, h + pad * 2 + bar);
  const ctx = c.getContext("2d");
  if (shot) {
    ctx.fillStyle = page ?? "#f2f2f4"; ctx.fillRect(0, 0, c.width, c.height);
    ctx.fillStyle = "#111"; ctx.fillRect(0, 0, c.width, bar);
    ctx.fillStyle = "#fff"; ctx.font = "34px sans-serif"; ctx.fillText("9:41", 24, 58);
    ctx.fillRect(c.width - 110, 30, 70, 30);
  }
  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = "high";
  ctx.drawImage(bmp, pad, bar + pad, w, h);
  let out = c;
  if (jpeg) {
    const jb = await c.convertToBlob({ type: "image/jpeg", quality: jpeg });
    const back = await createImageBitmap(jb);
    out = new OffscreenCanvas(back.width, back.height);
    out.getContext("2d").drawImage(back, 0, 0);
  }
  const pb = new Uint8Array(await (await out.convertToBlob({ type: "image/png" })).arrayBuffer());
  let s = "";
  for (let i = 0; i < pb.length; i += 0x8000) s += String.fromCharCode(...pb.subarray(i, i + 0x8000));
  return { png: btoa(s), offsetX: pad, offsetY: bar + pad, scaleX: w / bmp.width, scaleY: h / bmp.height };
}

export async function openChannel() {
  const found = findChromium();
  if (!found) return null;
  const browser = await found.chromium.launch({
    executablePath: found.exe,
    env: { ...process.env, XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME || "/tmp/kf-pw-xdg-cfg", XDG_CACHE_HOME: process.env.XDG_CACHE_HOME || "/tmp/kf-pw-xdg-cache" },
  });
  const page = await browser.newPage();
  await page.goto("about:blank");
  return {
    async degrade(png, cond) {
      const b64 = Buffer.from(png).toString("base64");
      const r = await page.evaluate(pageDegrade, { b64, scale: cond.scale, jpeg: cond.jpeg ?? 0, shot: !!cond.shot, pad: cond.pad, bar: cond.bar, page: cond.page });
      const img = await decodePng(new Uint8Array(Buffer.from(r.png, "base64")));
      return { width: img.width, height: img.height, data: img.data, scaleX: r.scaleX, scaleY: r.scaleY, offsetX: r.offsetX, offsetY: r.offsetY };
    },
    close: () => browser.close(),
  };
}
