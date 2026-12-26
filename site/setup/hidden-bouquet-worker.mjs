// The portal's hidden bouquet tool, off the main thread: drawing and reading
// a picture keep the page responsive, and closing the worker is "cancel".
// Everything runs on this device; this file makes no network request beyond
// loading the site's own modules.
//
//   in   { id, op: "flower", view }            the single flower of a key
//        { id, op: "hide", key, text, mode }   a picture carrying the message
//        { id, op: "read", bytes, key? }       read a picture; with a key it stops as soon as that opens it
//        { id, op: "reveal", key }             try a key on the last picture read
//        { id, op: "drawkey", key }            a key as a picture (seed packet)
//        { id, op: "readkey", bytes }          the key in a seed packet
//   out  { id, type: "progress" | "done" | "error", ... }

import { createEnvelope } from "../lib/stego/envelope.mjs";
import { webCryptoStegoProvider } from "../lib/stego/webcrypto.mjs";
import { sampleStall } from "../lib/stego/core.mjs";
import { randomBelowFrom } from "../lib/stego/envelope.mjs";
import { tagBytes } from "../lib/stego/ordinary.mjs";
import { printableText } from "../lib/stego/text.mjs";
import { readPicture, revealPicture, isNotAPicture } from "../lib/stego/picture.mjs";
import { createReaderPool, readersFor } from "../lib/stego/reader-pool.mjs";
import { PACK } from "../flowers/lib/bouquet-pack.mjs";
import { renderStallImage, stallPng } from "../flowers/lib/stall.mjs";
import { toSeedPacket, fromSeedPacket } from "../flowers/lib/seedpacket.mjs";

const provider = webCryptoStegoProvider();
const envelope = createEnvelope({ pack: PACK, crypto: provider });
let lastRead = null;

// Helpers for reading several bouquets at once, about 150 MB each: two on a
// phone with little memory, three where the browser does not say. Where a worker cannot start workers of its own, pictures are read
// one bouquet after another.
const readers = Math.min(readersFor(navigator.hardwareConcurrency || 1), navigator.deviceMemory === undefined ? 3 : navigator.deviceMemory <= 4 ? 2 : Infinity);
const pool = typeof Worker !== "function" || readers < 2 ? undefined : createReaderPool({
  size: readers,
  spawn() {
    const w = new Worker(new URL("./hidden-bouquet-reader.mjs", import.meta.url), { type: "module" });
    return {
      post: (m) => w.postMessage(m),
      listen(onMessage, onFailure) { w.onmessage = ({ data }) => onMessage(data); w.onerror = (e) => { e.preventDefault(); onFailure(); }; },
      stop: () => w.terminate(),
    };
  },
});

const draw = async (values, shape) => stallPng((await renderStallImage(values, shape)).image);

const ops = {
  async flower({ view }) {
    const bytes = await provider.hkdf(tagBytes(view), new Uint8Array(0), "stego/portal/v1/flower", 4096);
    let used = false;
    const once = () => { if (used) throw new RangeError("flower stream exhausted"); used = true; return bytes; };
    return { png: await draw(sampleStall(PACK, [5], randomBelowFrom(once)), [5]) };
  },

  async hide({ key, text, mode }) {
    const keys = await envelope.deriveKeys(key);
    const { shape, values } = await envelope.hide(keys, new TextEncoder().encode(text), { mode });
    return { png: await draw(values, shape), bouquets: shape.length };
  },

  async drawkey({ key }) {
    const { shape, values } = await toSeedPacket(provider, key);
    return { png: await draw(values, shape) };
  },

  async readkey({ bytes }, progress) {
    try {
      const read = await readPicture(bytes, { pool, enough: async (r) => (await fromSeedPacket(provider, r)) != null, onProgress: ({ bouquet, of }) => progress({ bouquet, of }) });
      const key = await fromSeedPacket(provider, read);
      return key ? { status: "ok", key } : { status: "no-key" };
    } catch (e) {
      if (isNotAPicture(e)) return { status: "not-a-picture" };
      throw e;
    }
  },

  async read({ bytes, key }, progress) {
    lastRead = null;
    const keys = key ? await envelope.deriveKeys(key) : null;
    const enough = async (read) => (keys != null && (await revealPicture(envelope.open, keys, read)).status === "ok") || (await fromSeedPacket(provider, read)) != null;
    try {
      lastRead = await readPicture(bytes, { pool, enough, onProgress: ({ bouquet, of }) => progress({ bouquet, of }) });
    } catch (e) {
      if (isNotAPicture(e)) return { status: "not-a-picture" };
      throw e;
    }
    return { status: "read", helpers: lastRead.helpers };
  },

  async reveal({ key }) {
    if (!lastRead) throw new Error("no picture has been read");
    const res = await revealPicture(envelope.open, await envelope.deriveKeys(key), lastRead);
    if (res.status !== "ok") return { status: (await fromSeedPacket(provider, lastRead)) ? "seed-packet" : res.status };
    const text = printableText(res.payload);
    return text == null ? { status: "not-text", bytes: res.payload.length } : { status: "ok", text };
  },
};

let last = -1;
self.addEventListener("message", async ({ data }) => {
  const { id, op } = data;
  last = -1;
  const progress = (p) => { if (p.bouquet !== last) { last = p.bouquet; self.postMessage({ id, type: "progress", ...p }); } };
  try {
    self.postMessage({ id, type: "done", ...(await ops[op](data, progress)) });
  } catch (e) {
    self.postMessage({ id, type: "error", message: e?.message || String(e) });
  }
});
