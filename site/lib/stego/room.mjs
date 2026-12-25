// Hidden bouquets (STEGO-PLAN.md): how long a message may be without giving
// the picture away. The command, the browser page and the agent tools all use
// this one rule.
//
// The envelope can carry more, but two things happen near its limit
// (test/stego-lookalike.mjs measures both):
//   L1  A message that does not fit the smaller stalls is refused there, so
//       only bigger pictures ever get sent. Sizes then differ from ordinary
//       ones, even if nobody retries. So: it must fit EVERY stall the size rule
//       can draw.
//   L2  Unused message bits are fresh randomness, and that is what makes the
//       same message look different each time. With only a few of them, a
//       repeated message can draw nearly the same picture twice. So: at least
//       FRESH_BITS always stay unused.
// Computed from the pack, so it follows any change to the features or tiers.

import { layout, LEN_BITS } from "./envelope.mjs";
import { PACK, allStallShapes } from "../../flowers/lib/bouquet-pack.mjs";

export const FRESH_BITS = 12;

const memo = new Map();
/** Bytes that are always safe to hide in this mode. */
export function safeRoom(mode) {
  if (!memo.has(mode)) memo.set(mode, Math.min(...allStallShapes().map(({ shape }) => Math.floor((layout(PACK, shape, mode).dataBits - LEN_BITS - FRESH_BITS) / 8))));
  return memo.get(mode);
}
