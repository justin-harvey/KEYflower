// `kf bouquet`: CLI wiring for Hidden bouquets
// (STEGO-PLAN.md, S6). cli.mjs loads this file only when the command is used,
// so no other command pays for the drawing engine. Names no algorithm.
//
// `kf bouquet hide|reveal|capacity|key|serve|log|pack`. Which key a picture is made with:
//   - a picture key (picture-keys.mjs), one per person, from `kf pair`, a key
//     file or `kf bouquet key new`; or
//   - the flower's own storage key (D3), which a flower paired in person with
//     `kf pollinate` also holds. `--to flower` names it.
// Reveal needs no choice: it tries every picture key, then every storage key,
// newest first, so older pictures keep opening.
//
// The stall size is drawn without looking at the message (D13): there is no
// flag to choose it. A message must be short enough for every size (room.mjs);
// --large lifts that, with a warning, for whoever needs the space more.

import { readFileSync, writeFileSync } from "node:fs";
import { hide, open, deriveStegoKeys, capacityBytes, PACK } from "./stego.mjs";
import { allStallShapes } from "./site/flowers/lib/bouquet-pack.mjs";
import { currentStorageKey } from "./storage.mjs";
import { suite as getSuite } from "./src/suite.mjs";
import { PACK_SIGNATURE_FILE, RELEASE_KEY_FILE, checkShippedPack, requireUsablePack, signPack } from "./pack-signature.mjs";
import { safeRoom } from "./site/lib/stego/room.mjs";
import { printableText } from "./site/lib/stego/text.mjs";
import { newSharedKey, fromKeyFile, toKeyFile, describeKey, KEY_FILE_MAX } from "./site/lib/stego/sharedkey.mjs";
import { nodeStegoCrypto } from "./stego.mjs";
import { toSeedPacket, fromSeedPacket } from "./site/flowers/lib/seedpacket.mjs";
import { OWN_NAME, addPictureKey, findPictureKey, pictureKeyName, pictureKeys, removePictureKey } from "./picture-keys.mjs";

export const BOUQUET_MODES = Object.freeze(["social", "file"]);
const KEY_BYTES = 16; // the "128-bit key" row of the capacity report
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const hexBytes = (hex) => new Uint8Array(Buffer.from(hex, "hex"));

const own = (k) => ({ name: OWN_NAME, code: k.id, key: k.key });

/** Every key to try on a picture, likeliest first: { name, code, key }. */
export function bouquetKeyring(flower) {
  const current = currentStorageKey(flower);
  return [...pictureKeys(flower), own(current), ...flower.storage.keys.filter((k) => k.id !== current.id).reverse().map(own)];
}

/**
 * The key to hide with. Without `to` there must be only one sensible answer;
 * guessing could make a picture for the wrong person.
 */
export function chooseKey(flower, to) {
  const current = currentStorageKey(flower);
  if (to != null) {
    if (String(to).toLowerCase() === OWN_NAME) return own(current);
    const k = findPictureKey(flower, to);
    if (!k) throw new Error(`no picture key called "${to}" (see: kf bouquet key list)`);
    return k;
  }
  const names = [...new Set(pictureKeys(flower).map((k) => k.name))];
  if (!names.length) return own(current);
  if (names.length === 1 && !current.shared) return pictureKeys(flower)[0];
  throw new Error(`who is it for? add --to ${[...names, ...(current.shared ? [`${OWN_NAME} (the flower you pollinated with)`] : [])].join(", or --to ")}`);
}

/** What a picture holds: { mode, safe, always, max, fitsKey }. safe is the limit without --large. */
export function capacityReport(mode) {
  let always = Infinity, max = 0, fitsKey = 0;
  for (const { shape, p } of allStallShapes()) {
    const room = capacityBytes(shape, mode);
    always = Math.min(always, room);
    max = Math.max(max, room);
    if (room >= KEY_BYTES) fitsKey += p;
  }
  return { mode, safe: safeRoom(mode), always, max, fitsKey };
}

export async function runBouquet(sub, { opts, pos, file, loadFlower, saveFlower, promptHidden, die }) {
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
  if (opts.epoch) die("kf bouquet never uses the epoch key; --epoch is not supported");
  if (opts.stall != null) die("the stall size is drawn at random and cannot be chosen (a chosen size would give hidden pictures away)");
  let pass = null;
  const unlock = async () => {
    pass = await promptHidden("Passphrase: ");
    const flower = loadFlower(file, pass);
    if (!getSuite(flower.suite).cnsa2) die("hidden bouquets need a CNSA 2.0 flower (kf migrate first)");
    return flower;
  };

  const isPicture = (buf) => buf.subarray(0, PNG_SIGNATURE.length).equals(PNG_SIGNATURE);
  // PNG bytes to what the reader saw, with progress on stderr. enough(read):
  // may stop when all but one bouquet are read.
  const readPng = async (buf, enough) => {
    const { readPicture, isNotAPicture } = await import("./site/lib/stego/picture.mjs");
    const { nodeReaderPool } = await import("./stego-read-worker.mjs");
    status("reading the picture (this can take a few minutes)");
    let last = -1;
    try {
      return await readPicture(buf, { pool: nodeReaderPool(), enough, onProgress: ({ bouquet, of }) => {
        if (bouquet !== last) { last = bouquet; status(`bouquet ${bouquet + 1} of ${of}`); }
      } });
    } catch (e) {
      if (isNotAPicture(e)) die(e.code === "STEGO_FORMAT" ? e.message : "no whole flower-stall picture found here (it may be cropped)");
      if (e.code === "STEGO_TOO_SLOW") die(e.message);
      throw e;
    }
  };
  const drawPng = async ({ values, shape }) => {
    const { renderStallImage, stallPng } = await import("./site/flowers/lib/stall.mjs");
    return Buffer.from(await stallPng((await renderStallImage(values, shape)).image));
  };

  // Hide, read or hand out nothing with rules that fail their signature (D8).
  if (["hide", "reveal", "serve"].includes(sub) || (sub === "key" && ["import", "export"].includes(pos[0]))) { try { requireUsablePack(); } catch (e) { die(e.message); } }

  switch (sub) {
    case "capacity": {
      const rows = (opts.mode ? [opts.mode] : BOUQUET_MODES).map(capacityReport);
      if (opts.json) { console.log(JSON.stringify(rows)); return; }
      for (const r of rows) {
        console.log(`${`${r.mode}:`.padEnd(8)} up to ${r.safe} bytes (with --large up to ${r.max}, if the picture drawn happens to be big enough)`);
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
      const { safe, max } = capacityReport(mode);
      if (payload.length > max) die(`message too long: ${payload.length} bytes, and no ${mode} picture holds more than ${max}`);
      if (payload.length > safe && !opts.large) {
        die(`message too long: ${payload.length} bytes, and ${mode} mode safely holds ${safe}. Shorten it${mode === "social" && payload.length <= safeRoom("file") ? ", or use --mode file if you will send the picture as an unchanged file" : ""}. --large allows more, but makes the picture easier to tell from an ordinary one`);
      }
      const flower = await unlock();
      let hidden, key;
      try { key = chooseKey(flower, opts.to); } catch (e) { die(e.message); }
      try { hidden = await hide(await deriveStegoKeys(hexBytes(key.key)), payload, { mode }); }
      catch (e) { die(e.message); }
      const { shape, values } = hidden;
      const composition = PACK.toCompositionString(values, shape);
      const link = `flowers/stall.html#c=${encodeURIComponent(composition)}`;
      if (opts.out) {
        writePrivate(opts.out, await drawPng({ values, shape }), 0o644); // a picture made to be shared
      }
      if (opts.json) {
        console.log(JSON.stringify({ composition, link, mode, bouquets: shape.length, bytes: payload.length, to: key.name, code: key.code, ...(opts.out ? { png: opts.out } : {}) }));
        return;
      }
      console.log(composition);
      status(`hid ${payload.length} bytes in ${shape.length} bouquets (${mode} mode) for ${key.name}, key ${key.code}`);
      status(`viewer: ${link}`);
      if (payload.length > safe) status("this message is over the safe length, so the picture is easier to tell from an ordinary one");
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
        if (isPicture(buf)) picture = buf;
        else if (buf.subarray(0, 64).toString("latin1").trimStart().startsWith("kfb1;")) observed = parseText(buf.toString("utf8"));
        else die("not a PNG picture or a kfb1 composition string");
      }
      const flower = await unlock();
      let attempt;
      if (observed) attempt = (keys) => open(keys, observed.shape, observed.values, { mode: opts.mode ?? "auto" });
      else {
        const { revealPicture } = await import("./site/lib/stego/picture.mjs");
        const ring = [];
        for (const k of bouquetKeyring(flower)) ring.push(await deriveStegoKeys(hexBytes(k.key)));
        const look = (keys, read) => revealPicture(open, keys, read, { mode: opts.mode ?? "auto" });
        observed = await readPng(picture, async (read) => {
          for (const keys of ring) if ((await look(keys, read)).status === "ok") return true;
          return (await fromSeedPacket(nodeStegoCrypto(), read)) != null;
        });
        attempt = (keys) => look(keys, observed);
      }
      let result = { status: "nothing" }, key = null;
      for (const k of bouquetKeyring(flower)) {
        const r = await attempt(await deriveStegoKeys(hexBytes(k.key)));
        if (r.status === "ok") { result = r; key = k; break; }
        if (r.status === "damaged") result = r;
      }
      if (result.status !== "ok") {
        const isKey = (await fromSeedPacket(nodeStegoCrypto(), observed)) != null;
        if (opts.json) console.log(JSON.stringify({ status: isKey ? "seed-packet" : result.status }));
        else if (isKey) status("this picture is a key, not a message. Add it with: kf bouquet key import PICTURE.png --name NAME");
        else if (result.status === "damaged") status("too much of this picture could not be read, so nothing is guessed");
        else status("nothing hidden here for this flower");
        process.exitCode = 1;
        return;
      }
      const payload = Buffer.from(result.payload);
      const text = printableText(payload);
      // a bouquet left unread to save time was not damaged
      const repaired = result.repaired != null && !observed.bouquets?.some((b) => b.skipped);
      if (opts.out && opts.out !== "-") writePrivate(opts.out, payload, 0o600);
      if (opts.json) {
        console.log(JSON.stringify({
          status: "ok", mode: result.mode, bytes: payload.length, with: key.name, code: key.code, repaired,
          ...(opts.out && opts.out !== "-" ? { out: opts.out } : { text, hex: payload.toString("hex") }),
        }));
        return;
      }
      if (opts.out === "-") process.stdout.write(payload);
      else if (!opts.out) {
        if (text == null) die(`found ${payload.length} bytes that are not plain text; use -o FILE to save them, or --json for hex`);
        console.log(text);
      }
      status(`revealed ${payload.length} bytes (${result.mode} mode) with ${key.name}, key ${key.code}${repaired ? ", one bouquet rebuilt from parity" : ""}${opts.out && opts.out !== "-" ? ` → ${opts.out}` : ""}`);
      return;
    }

    case "key": {
      const [verb, what, ...rest] = pos;
      if (rest.length) die(`too many arguments: ${rest.join(" ")}`);
      const day = (t) => new Date(t).toISOString().slice(0, 10);
      const origin = { pair: "kf pair", file: "key file", made: "made here" };
      const named = (name) => { try { return pictureKeyName(name); } catch (e) { return die(e.message); } };
      const pick = (flower) => findPictureKey(flower, what) ?? die(`no picture key called "${what}" (see: kf bouquet key list)`);
      switch (verb) {
        case undefined:
        case "list": {
          const all = pictureKeys(await unlock());
          if (opts.json) { console.log(JSON.stringify(all.map(({ name, code, from, peer, created }) => ({ name, code, from, peer, created })))); return; }
          if (!all.length) { status("no picture keys yet (kf pair makes one, or: kf bouquet key new NAME)"); return; }
          for (const k of all) console.log(`${k.name.padEnd(16)}  ${k.code}  ${day(k.created)}  ${origin[k.from] ?? k.from}`);
          return;
        }
        case "new":
        case "import": {
          // Check the input before asking for the passphrase.
          const importing = verb === "import";
          const name = named(importing ? opts.name : what);
          let made;
          if (importing) {
            if (!what) die("import needs a key file: kf bouquet key import FILE --name NAME");
            const buf = readInput(what);
            if (isPicture(buf)) {
              await unlock(); // a wrong passphrase should not cost minutes of reading
              const key = await fromSeedPacket(nodeStegoCrypto(), await readPng(buf, async (r) => (await fromSeedPacket(nodeStegoCrypto(), r)) != null));
              if (!key) die("there is no key in this picture (it may be a message: kf bouquet reveal)");
              made = await describeKey(nodeStegoCrypto(), key);
            } else if (buf.length > KEY_FILE_MAX) die("This is not a KEYflower bouquet key file.");
            else try { made = await fromKeyFile(nodeStegoCrypto(), buf.toString("utf8")); } catch (e) { die(e.message); }
          } else made = await newSharedKey(nodeStegoCrypto());
          // After a long read, take the flower as it is on disk now.
          const flower = pass == null ? await unlock() : loadFlower(file, pass);
          const k = await addPictureKey(flower, { key: made.key, name, from: importing ? "file" : "made" });
          saveFlower(flower, file, pass);
          if (opts.json) { console.log(JSON.stringify({ name: k.name, code: k.code, isNew: k.isNew })); return; }
          console.log(k.code);
          status(k.isNew ? `picture key "${k.name}" saved in ${file}` : `you already had this key; it is now called "${k.name}"`);
          status(importing ? "the other person should see the same code" : `share it with: kf bouquet key export ${k.name} -o KEYFILE`);
          return;
        }
        case "export": {
          if (!what || !opts.out) die("export needs a key and a file: kf bouquet key export NAME -o FILE");
          const k = pick(await unlock());
          const drawn = /\.png$/i.test(opts.out); // a seed packet: the key as a picture
          const text = drawn ? await drawPng(await toSeedPacket(nodeStegoCrypto(), hexBytes(k.key))) : toKeyFile({ key: hexBytes(k.key), check: k.code });
          if (opts.out === "-") process.stdout.write(text);
          else {
            // Never through an existing file: it could keep looser permissions.
            try { writeFileSync(opts.out, text, { mode: 0o600, flag: "wx" }); }
            catch (e) { die(e.code === "EEXIST" ? `${opts.out} already exists; pick another name` : `cannot write ${opts.out}: ${e.code || e.message}`); }
          }
          status(`key "${k.name}" (${k.code})${opts.out === "-" ? "" : ` → ${opts.out}`}`);
          status(`anyone with this ${drawn ? "picture" : "file"} can read those messages. Hand it over in person or through a different app, then delete it`);
          return;
        }
        case "remove": {
          if (!what) die("remove needs a key: kf bouquet key remove NAME --force");
          const flower = await unlock();
          const k = pick(flower);
          if (!opts.force) die(`this forgets key "${k.name}" (${k.code}) for good, and its pictures can no longer be read; add --force to do it`);
          removePictureKey(flower, k.code);
          saveFlower(flower, file, pass);
          status(`forgot key "${k.name}" (${k.code})`);
          return;
        }
        default:
          die(`unknown key command "${verb}" (try: kf bouquet key list|new|import|export|remove)`);
      }
      return;
    }

    // For an AI agent: an MCP server on stdio, for named people only, with
    // every call in a log the owner can read (D9).
    case "serve": {
      const { createBouquetDesk, serveBouquetStdio } = await import("./agent/bouquet-mcp.mjs");
      const { ensureLogKey, openBouquetLog } = await import("./agent/bouquet-log.mjs");
      const wanted = [...new Set(String(opts.with ?? "").split(",").map((x) => x.trim().replace(/^@/, "")).filter(Boolean))];
      if (!wanted.length) die("serve needs the people the agent may write to and read from: --with bob,carol");
      // stdout is the MCP channel, so never prompt on it.
      if (process.env.KEYFLOWER_PASSPHRASE == null) die("bouquet serve needs KEYFLOWER_PASSPHRASE (stdout carries MCP, so it cannot prompt)");
      const flower = await unlock();
      const people = new Map();
      for (const w of wanted) {
        // The flower's own key is refused: the agent could open the owner's
        // private pictures, and so could anyone it was pollinated with.
        if (w.toLowerCase() === OWN_NAME) die(`an agent cannot use this flower's own key; make one for it: kf bouquet key new NAME`);
        const k = findPictureKey(flower, w) ?? die(`no picture key called "${w}" (see: kf bouquet key list)`);
        people.set(k.name, pictureKeys(flower).filter((x) => x.name === k.name).map((x) => ({ code: x.code, key: hexBytes(x.key) })));
      }
      if (ensureLogKey(flower)) saveFlower(flower, file, pass);
      const logFile = opts.log ?? `${file}.bouquet-log`;
      let log;
      try { log = openBouquetLog(flower, logFile); } catch (e) { die(e.message); }
      process.once("exit", () => log.close());
      for (const sig of ["SIGINT", "SIGTERM"]) process.once(sig, () => process.exit(0));
      const room = Object.fromEntries(BOUQUET_MODES.map((m) => [m, safeRoom(m)]));
      status(`bouquet tools for ${[...people.keys()].join(", ")}; every call is logged in ${logFile} (read it with: kf bouquet log)`);
      await serveBouquetStdio(createBouquetDesk({ people, room, log }));
      log.close();
      return;
    }

    case "log": {
      const { readBouquetLog } = await import("./agent/bouquet-log.mjs");
      const logFile = opts.log ?? `${file}.bouquet-log`;
      const flower = await unlock();
      let entries;
      try { ({ entries } = readBouquetLog(flower, logFile)); } catch (e) { die(e.message); }
      if (opts.json) { console.log(JSON.stringify(entries)); return; }
      for (const e of entries) {
        const what = { bouquet_hide: "hide", bouquet_reveal: "reveal", bouquet_capacity: "capacity" }[e.tool] ?? "other";
        // JSON quoting plus the printable check: a message can never drive the terminal.
        const shown = e.message == null ? (e.hex ? `hex ${e.hex}` : "") : printableText(Buffer.from(e.message)) == null ? "(message holds control characters; see --json)" : JSON.stringify(e.message);
        const why = e.why ? `(${JSON.stringify(e.why).slice(1, -1)})` : "";
        console.log([String(e.n).padStart(4), e.at.slice(0, 19).replace("T", " "), what.padEnd(8), e.result.padEnd(8), (e.person ?? "").padEnd(12), shown, why].join("  ").trimEnd());
      }
      status(`${entries.length} calls, unbroken from the first (${logFile})`);
      return;
    }

    case "pack": {
      const [verb, ...rest] = pos;
      if (rest.length) die(`too many arguments: ${rest.join(" ")}`);
      const pubFile = opts.pub ? { pubFile: opts.pub } : {};
      if (verb === "verify") {
        let r;
        try { r = checkShippedPack({ ...pubFile, ...(opts.sig ? { signatureFile: opts.sig } : {}) }); } catch (e) { die(e.message); }
        if (opts.json) console.log(JSON.stringify(r));
        else {
          console.log({ signed: "signed", draft: "draft, not signed yet", unsigned: "NOT SIGNED", bad: "BAD SIGNATURE" }[r.status]);
          status(`pack ${r.pack}`);
          status(`rules ${r.digest}`);
          if (r.reason) status(r.reason);
          if (r.status === "signed") status(`signed by ${r.signer}`);
        }
        if (r.status !== "signed") process.exitCode = 1;
        return;
      }
      if (verb === "sign") { // for the maintainer, with the release key
        if (!opts.key) die("sign needs the release key: kf bouquet pack sign --key PRIVATE.key");
        const json = (f) => { try { return JSON.parse(readInput(f).toString("utf8")); } catch { return die(`${f} is not a key file`); } };
        const out = opts.out ?? PACK_SIGNATURE_FILE;
        let signed;
        try { signed = signPack({ key: json(opts.key), pub: json(opts.pub ?? RELEASE_KEY_FILE) }); } catch (e) { die(e.message); }
        writePrivate(out, `${JSON.stringify(signed, null, 2)}\n`, 0o644);
        status(`signed ${signed.pack}, rules ${signed.digest}`);
        status(`signature → ${out}. Commit it, then check it with: kf bouquet pack verify`);
        return;
      }
      die(`unknown pack command "${verb ?? ""}" (try: kf bouquet pack verify|sign)`);
      return;
    }

    default:
      die(`unknown bouquet command "${sub ?? ""}" (try: kf bouquet hide|reveal|capacity|key|serve|log|pack)`);
  }
}
