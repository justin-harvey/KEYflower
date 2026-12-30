// KEYflower evolving genome, milestone E4: a picture key as a PNG.
//
// The drawing and reading are the seed packets of Hidden bouquets (STEGO-PLAN.md).
// Reading takes some seconds, up to minutes on a slow computer. KEEP THE ORIGINAL
// FILE. Copies scaled to 2048 and 1600 pixels wide and saved as JPEG still read in a
// test (after turning them back into PNG); a 1290-pixel phone screenshot did not.

import { nodeStegoCrypto } from "../stego.mjs";
import { newSharedKey, describeKey } from "../site/lib/stego/sharedkey.mjs";
import { toSeedPacket, fromSeedPacket } from "../site/flowers/lib/seedpacket.mjs";

/** A new picture: { key, code, png }. */
export async function newPictureKey() {
  const crypto = nodeStegoCrypto();
  const { key, check: code } = await newSharedKey(crypto);
  const { renderStallImage, stallPng } = await import("../site/flowers/lib/stall.mjs");
  const { values, shape } = await toSeedPacket(crypto, key);
  return { key, code, png: Buffer.from(await stallPng((await renderStallImage(values, shape)).image)) };
}

/** The key in a picture: { key, code }. Throws when there is none. */
export async function readPictureKey(png, { onProgress } = {}) {
  const crypto = nodeStegoCrypto();
  const { readPicture, isNotAPicture } = await import("../site/lib/stego/picture.mjs");
  const { nodeReaderPool } = await import("../stego-read-worker.mjs");
  let read;
  try {
    read = await readPicture(png, { pool: nodeReaderPool(), onProgress, enough: async (r) => (await fromSeedPacket(crypto, r)) != null });
  } catch (e) {
    if (isNotAPicture(e)) throw new Error(e.code === "STEGO_FORMAT" ? "this is not a PNG picture" : "there is no whole flower picture here (it may be cropped)");
    throw e;
  }
  const key = await fromSeedPacket(crypto, read);
  if (!key) throw new Error("there is no key in this picture, or too much of it can't be read");
  return { key, code: (await describeKey(crypto, key)).check };
}
