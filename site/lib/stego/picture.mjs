// Hidden bouquets (STEGO-PLAN.md), S6: the one place a picture is read.
//
// `kf bouquet reveal`, key pictures and the portal page all come through here.
//   1. An untouched PNG goes to the exact reader (S4). It reads every feature.
//   2. Anything else (resized, JPEG, a screenshot) goes to the robust reader
//      (S5), which finds the stall in the picture first. Social-mode messages
//      and seed packets are made to survive that. A file-mode message often
//      does too, since a bouquet is proven as a whole, but it is not promised.
// Our own decoder reads PNG. Other formats need the browser's, so the page
// takes JPEG and WebP and the command does not.

import { createStillRenderer } from "../../flowers/lib/engine.mjs";
import { REGISTRY } from "../../flowers/lib/registry.mjs";
import { STALL_RULE } from "../../flowers/lib/bouquet-pack.mjs";
import { decodePng, MAX_PNG_PIXELS } from "../../flowers/lib/png.mjs";
import { readStall, revealFromRead } from "../../flowers/lib/reader.mjs";
import { readStallRobust } from "../../flowers/lib/robust.mjs";

export const READS_SHARED_PICTURES = true; // resized, recompressed, screenshots

// A picture can be doctored so that no drawing ever matches it, and a reader
// would then try for hours. Past this many drawings for one bouquet it gives
// up. Slowest honest ones seen: about 12,500 (exact), and 116,000 (robust, for
// a bouquet it then rightly left unread).
export const MAX_DRAWINGS = Object.freeze({ exact: 60_000, robust: 150_000 });

const coded = (code, msg) => Object.assign(new Error(msg), { code });
const isPng = (b) => b.length > 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47;

// The browser's own decoder: every format it knows, colour profile applied.
async function browserPixels(bytes) {
  if (typeof createImageBitmap !== "function" || typeof OffscreenCanvas !== "function") return null;
  let bmp;
  try { bmp = await createImageBitmap(new Blob([bytes])); } catch { return null; }
  try {
    if (bmp.width * bmp.height > MAX_PNG_PIXELS) throw coded("STEGO_PNG", "the picture is too large");
    const ctx = new OffscreenCanvas(bmp.width, bmp.height).getContext("2d", { willReadFrequently: true });
    ctx.drawImage(bmp, 0, 0);
    return ctx.getImageData(0, 0, bmp.width, bmp.height);
  } finally { bmp.close(); }
}

function guard(onProgress, max) {
  let bouquet = -1, before = 0, seen = 0;
  return (p) => {
    if (p.bouquet !== bouquet) { bouquet = p.bouquet; before = seen; }
    seen = p.renders ?? seen;
    if (seen - before > max) throw coded("STEGO_TOO_SLOW", "this picture takes too long to read; it may have been altered");
    onProgress?.(p);
  };
}

/** Picture bytes to { ok, shape, values, bouquets, reader, ... }. Needs no key. */
export async function readPicture(input, { onProgress, maxDrawings } = {}) {
  const bytes = new Uint8Array(input);
  const limit = (kind) => guard(onProgress, maxDrawings ?? MAX_DRAWINGS[kind]);
  let own = null;
  if (isPng(bytes)) {
    try { own = await decodePng(bytes); } catch (e) { if (e.code !== "STEGO_PNG") throw e; }
  }
  if (own) {
    try {
      const read = await readStall(own, { onProgress: limit("exact") });
      // the right size but not one bouquet proven: a full-size JPEG saved as PNG
      if (read.bouquets.some((b) => b.ok)) return { ...read, reader: "exact" };
    } catch (e) { if (e.code !== "STEGO_NO_STALL") throw e; }
  }
  const img = (await browserPixels(bytes)) ?? own;
  if (!img) throw coded("STEGO_FORMAT", isPng(bytes) ? "this PNG cannot be opened" : "this is not a picture this version can open; the kf command reads PNG, and the web page also reads JPEG and WebP");
  const renderer = await createStillRenderer(REGISTRY);
  try {
    const read = await readStallRobust(img, { renderer, counts: STALL_RULE.bouquets, onProgress: limit("robust") });
    return { ...read, reader: "robust" };
  } finally { renderer.destroy(); }
}

/** Try one key on a read picture: { status: "ok" | "nothing" | "damaged", ... }. */
export const revealPicture = revealFromRead;

/** The file itself was refused: not a picture, or no whole flower stall in it. */
export const isNotAPicture = (e) => ["STEGO_NO_STALL", "STEGO_PNG", "STEGO_FORMAT"].includes(e?.code);
