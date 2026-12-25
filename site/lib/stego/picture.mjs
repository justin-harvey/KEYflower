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

/** Picture bytes to { ok, shape, values, bouquets, ... }. Needs no key. */
export const readPicture = (bytes, { onProgress } = {}) => readStall(new Uint8Array(bytes), { onProgress });

/** Try one key on a read picture: { status: "ok" | "nothing" | "damaged", ... }. */
export const revealPicture = revealFromRead;

/** The reader refused the file itself (not a stall picture, or not untouched). */
export const isNotAPicture = (e) => e?.code === "STEGO_NO_STALL" || e?.code === "STEGO_PNG";
