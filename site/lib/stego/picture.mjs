// Hidden bouquets (STEGO-PLAN.md), S6: the one place a picture is read.
//
// `kf bouquet reveal` and the portal page both come through here, so S5's
// robust reader is connected in this file and nowhere else:
//   1. call it in readPicture (same result shape as readStall), and
//   2. set READS_SHARED_PICTURES to true.
// The portal then offers pictures meant for posting (social mode) as well as
// untouched files (file mode).

import { readStall, revealFromRead } from "../../flowers/lib/reader.mjs";

export const READS_SHARED_PICTURES = false; // resized, recompressed, screenshots

// A picture can be doctored so that no drawing ever matches it, and the reader
// would then try for hours. The slowest honest bouquet seen so far took about
// 12,500 drawings; past this many for one bouquet it gives up. The reader must
// report { bouquet, renders } while it works for this to bite.
export const MAX_DRAWINGS = 60_000;

/** Picture bytes to { ok, shape, values, bouquets, ... }. Needs no key. */
export function readPicture(bytes, { onProgress, maxDrawings = MAX_DRAWINGS } = {}) {
  let bouquet = -1, before = 0, seen = 0;
  return readStall(new Uint8Array(bytes), { onProgress(p) {
    if (p.bouquet !== bouquet) { bouquet = p.bouquet; before = seen; }
    seen = p.renders ?? seen;
    if (seen - before > maxDrawings) {
      const e = new Error("this picture takes too long to read; it may have been altered");
      e.code = "STEGO_TOO_SLOW";
      throw e;
    }
    onProgress?.(p);
  } });
}

/** Try one key on a read picture: { status: "ok" | "nothing" | "damaged", ... }. */
export const revealPicture = revealFromRead;

/** The reader refused the file itself (not a stall picture, or not untouched). */
export const isNotAPicture = (e) => e?.code === "STEGO_NO_STALL" || e?.code === "STEGO_PNG";
