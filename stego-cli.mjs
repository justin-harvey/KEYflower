// `kf bouquet hide|reveal|capacity`: CLI wiring for Hidden bouquets
// (STEGO-PLAN.md, S6). cli.mjs loads this file only when the command is used,
// so no other command pays for the drawing engine. Names no algorithm.
//
// The key is the flower's storage key (D3). After `kf pollinate` both sides
// hold the same one, so whatever one side hides the other can reveal. Reveal
// tries every storage key on the ring, current first, so a rotated key still
// opens older pictures until it is pruned.
//
// The stall size is drawn without looking at the message (D13): there is no
// flag to choose it, and a message that does not fit is refused, not redrawn.

import { readFileSync, writeFileSync } from "node:fs";
import { hide, open, deriveStegoKeys, capacityBytes, PACK } from "./stego.mjs";
import { allStallShapes } from "./site/flowers/lib/bouquet-pack.mjs";
import { currentStorageKey } from "./storage.mjs";
import { suite as getSuite } from "./src/suite.mjs";

export const BOUQUET_MODES = Object.freeze(["social", "file"]);
const KEY_BYTES = 16; // the "128-bit key" row of the capacity report
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const hexBytes = (hex) => new Uint8Array(Buffer.from(hex, "hex"));

/** Storage keys to try, current first, then retired ones, newest first. */
export function bouquetKeyring(flower) {
  const current = currentStorageKey(flower);
  return [current, ...flower.storage.keys.filter((k) => k.id !== current.id).reverse()];
}

/** What a stall drawn by the size rule holds: { mode, always, max, fitsKey }. */
export function capacityReport(mode) {
  let always = Infinity, max = 0, fitsKey = 0;
  for (const { shape, p } of allStallShapes()) {
    const room = capacityBytes(shape, mode);
    always = Math.min(always, room);
    max = Math.max(max, room);
    if (room >= KEY_BYTES) fitsKey += p;
  }
  return { mode, always, max, fitsKey };
}

/** The payload as printable text, or null if it is not safe to print. */
export function printableText(payload) {
  let text;
  try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(payload); } catch { return null; }
  // Control characters (tab and newline aside) could drive the terminal, and
  // bidi controls could reorder what the reader sees.
  return /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(text) ? null : text;
}

// The one place that turns a picture into a composition. S5's robust reader
// replaces the readStall call here; everything else stays as it is.
async function readPicture(bytes, onProgress) {
  const { readStall } = await import("./site/flowers/lib/reader.mjs");
  return readStall(new Uint8Array(bytes), { onProgress });
}

export async function runBouquet(sub, { opts, pos, file, loadFlower, promptHidden, die }) {
  const status = (msg) => process.stderr.write(`🌼 ${msg}\n`); // stdout carries only the result
  const readInput = (src) => {
    try { return readFileSync(src === "-" ? 0 : src); }
    catch (e) { return die(`cannot read ${src === "-" ? "stdin" : src}: ${e.code || e.message}`); }
  };
  const writePrivate = (out, buf, mode) => {
    try { writeFileSync(out, buf, { mode }); } catch (e) { die(`cannot write ${out}: ${e.code || e.message}`); }
  };
  if (opts.mode != null && !BOUQUET_MODES.includes(opts.mode)) die("--mode must be social or file");
  // Refuse flags that look plausible but would silently do nothing.
  if (opts.epoch) die("kf bouquet always uses the storage key; --epoch is not supported");
  if (opts.stall != null) die("the stall size is drawn at random and cannot be chosen (a chosen size would give hidden pictures away)");
  const unlock = async () => {
    const flower = loadFlower(file, await promptHidden("Passphrase: "));
    if (!getSuite(flower.suite).cnsa2) die("hidden bouquets need a CNSA 2.0 flower (kf migrate first)");
    return flower;
  };

  switch (sub) {
    case "capacity": {
      const rows = (opts.mode ? [opts.mode] : BOUQUET_MODES).map(capacityReport);
      if (opts.json) { console.log(JSON.stringify(rows)); return; }
      for (const r of rows) {
        console.log(`${`${r.mode}:`.padEnd(8)} up to ${r.always} bytes always fit, ${r.max} at most; a 128-bit key fits ${Math.floor(r.fitsKey * 100)}% of pictures`);
      }
      console.log("Plain English letters take 1 byte each; accents and emoji take 2 to 4.");
      return;
    }

    case "hide": {
      if (pos.length) die("hide takes its message from --text or --in, not as an argument");
      if ((opts.text == null) === (opts.in == null)) die("hide needs exactly one of --text STR or --in FILE (--in - reads stdin)");
      const mode = opts.mode ?? "social";
      const payload = new Uint8Array(opts.text != null ? Buffer.from(opts.text, "utf8") : readInput(opts.in));
      if (!payload.length) die("nothing to hide: the message is empty");
      const { max } = capacityReport(mode);
      if (payload.length > max) die(`message too long: ${payload.length} bytes, and no ${mode} picture holds more than ${max}`);
      const flower = await unlock();
      const key = currentStorageKey(flower);
      let hidden;
      try { hidden = await hide(await deriveStegoKeys(hexBytes(key.key)), payload, { mode }); }
      catch (e) { die(e.message); }
      const { shape, values } = hidden;
      const composition = PACK.toCompositionString(values, shape);
      const link = `flowers/stall.html#c=${encodeURIComponent(composition)}`;
      if (opts.out) {
        const { renderStallImage, stallPng } = await import("./site/flowers/lib/stall.mjs");
        const { image } = await renderStallImage(values, shape);
        writePrivate(opts.out, Buffer.from(await stallPng(image)), 0o644); // a picture made to be shared
      }
      if (opts.json) {
        console.log(JSON.stringify({ composition, link, mode, bouquets: shape.length, bytes: payload.length, storageKey: key.id, ...(opts.out ? { png: opts.out } : {}) }));
        return;
      }
      console.log(composition);
      status(`hid ${payload.length} bytes in ${shape.length} bouquets (${mode} mode, storage key ${key.id})`);
      status(`viewer: ${link}`);
      if (opts.out) status(`picture → ${opts.out}`);
      return;
    }

    case "reveal": {
      const src = pos[0];
      if (!src || pos.length > 1) die("reveal needs one composition string or picture (use - for stdin)");
      // Parse before asking for the passphrase, so a bad input fails at once.
      let observed = null, picture = null;
      const parseText = (text) => {
        try { return PACK.parseCompositionString(text); } catch (e) { return die(`not a readable composition: ${e.message}`); }
      };
      if (src.trimStart().startsWith("kfb1;")) observed = parseText(src);
      else {
        const buf = readInput(src);
        if (buf.subarray(0, PNG_SIGNATURE.length).equals(PNG_SIGNATURE)) picture = buf;
        else if (buf.subarray(0, 64).toString("latin1").trimStart().startsWith("kfb1;")) observed = parseText(buf.toString("utf8"));
        else die("not a PNG picture or a kfb1 composition string");
      }
      const flower = await unlock();
      let attempt;
      if (observed) attempt = (keys) => open(keys, observed.shape, observed.values, { mode: opts.mode ?? "auto" });
      else {
        status("reading the picture (this can take several minutes)");
        let last = -1;
        let read;
        try {
          read = await readPicture(picture, ({ bouquet, of }) => {
            if (bouquet !== last) { last = bouquet; status(`bouquet ${bouquet + 1} of ${of}`); }
          });
        } catch (e) {
          if (e.code === "STEGO_NO_STALL" || e.code === "STEGO_PNG") die("this is not an untouched flower-stall PNG (it may have been resized or recompressed)");
          throw e;
        }
        const { revealFromRead } = await import("./site/flowers/lib/reader.mjs");
        attempt = (keys) => revealFromRead(open, keys, read, { mode: opts.mode ?? "auto" });
      }
      let result = { status: "nothing" }, keyId = null;
      for (const k of bouquetKeyring(flower)) {
        const r = await attempt(await deriveStegoKeys(hexBytes(k.key)));
        if (r.status === "ok") { result = r; keyId = k.id; break; }
        if (r.status === "damaged") result = r;
      }
      if (result.status !== "ok") {
        if (opts.json) console.log(JSON.stringify({ status: result.status }));
        else if (result.status === "damaged") status("too much of this picture could not be read, so nothing is guessed");
        else status("nothing hidden here for this flower");
        process.exitCode = 1;
        return;
      }
      const payload = Buffer.from(result.payload);
      const text = printableText(payload);
      if (opts.out && opts.out !== "-") writePrivate(opts.out, payload, 0o600);
      if (opts.json) {
        console.log(JSON.stringify({
          status: "ok", mode: result.mode, bytes: payload.length, storageKey: keyId, repaired: result.repaired != null,
          ...(opts.out && opts.out !== "-" ? { out: opts.out } : { text, hex: payload.toString("hex") }),
        }));
        return;
      }
      if (opts.out === "-") process.stdout.write(payload);
      else if (!opts.out) {
        if (text == null) die(`found ${payload.length} bytes that are not plain text; use -o FILE to save them, or --json for hex`);
        console.log(text);
      }
      status(`revealed ${payload.length} bytes (${result.mode} mode, storage key ${keyId}${result.repaired != null ? ", one bouquet rebuilt from parity" : ""})${opts.out && opts.out !== "-" ? ` → ${opts.out}` : ""}`);
      return;
    }

    default:
      die(`unknown bouquet command "${sub ?? ""}" (try: kf bouquet hide|reveal|capacity)`);
  }
}
