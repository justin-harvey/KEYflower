#!/usr/bin/env node
// KEYflower evolving genome, milestone E4: commands for the prototype.
//
//   node evolve/cli.mjs help
//
// Kept apart from `kf` on purpose: this is not reviewed and not in the npm package.

import { readFileSync, openSync, writeSync, fsyncSync, closeSync, unlinkSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { basename } from "node:path";
import { EvolvingStore } from "./store.mjs";
import { describeKit } from "./recovery.mjs";
import { verifyTrail, compareTrails } from "./trail.mjs";
import { newPhrase, parsePhrase } from "./phrase.mjs";
import { verifyProof } from "./bonds.mjs";

const USAGE = `KEYflower evolving genome (prototype: not reviewed, not for real secrets)

  plant DIR [--label NAME]             start a flower in a new folder
  status DIR                           how it is doing
  checkpoint DIR [--times N]           evolve, and move the key on
  live DIR [--every SECONDS]           keep doing that until Ctrl-C (default 600)
  seal DIR FILE [-o OUT]               lock a file with the flower (default FILE.kfx)
  open DIR FILE.kfx -o OUT             open it again

  draw DIR -o FLOWER.png               a portrait of its living genomes, meant to be shown
  page DIR -o TRAIL.html               its audit trail as a web page, meant to be shown

  picture DIR -o KEY.png               make a recovery kit; a flower picture and six
                                       words (shown once) open it
  picture DIR --off                    stop keeping one
  recover KIT --picture KEY.png --to DIR [--trail trail.jsonl]
                                       bring a flower back from its kit
  kit KIT                              what a recovery kit is for, without opening it

  invite DIR NAME --expect FINGERPRINT -o INVITE    ask a friend's flower to pair
  join DIR NAME INVITE --expect FINGERPRINT -o ANSWER   accept, and write the answer
  send DIR NAME [FILE] -o MESSAGE      a message only that friend can open
  receive DIR MESSAGE [-o OUT]         read a message, or the answer to an invite
  friends DIR                          who you are paired with, and whether they were cloned
  alert DIR NAME|me -o PROOF           save the proof of a clone, for others to check
  proof PROOF                          check such a proof
  forget DIR NAME                      end a pairing

  trail TRAIL [--owner FINGERPRINT] [--saw ENTRY]   check an audit trail
  compare TRAIL TRAIL                  same flower, or a clone?

The picture is a key: anyone who sees it can read it. It opens nothing without the
six words that "picture" gives you, so keep the two apart, and keep both apart from
the kit. Scripts can set KEYFLOWER_PASSPHRASE, and KEYFLOWER_RECOVERY_PHRASE for
"recover".`;

const OPTIONS = {
  plant: ["label"], status: [], checkpoint: ["times"], live: ["every"], seal: ["o"], open: ["o"],
  picture: ["o", "off"], recover: ["picture", "to", "trail"], kit: [], trail: ["owner", "saw"], compare: [], help: [],
  invite: ["expect", "o"], join: ["expect", "o"], send: ["o"], receive: ["o"], friends: [], draw: ["o"], page: ["o"], alert: ["o"], proof: [], forget: [],
};
const ARGS = { plant: 1, status: 1, checkpoint: 1, live: 1, seal: 2, open: 2, picture: 1, recover: 1, kit: 1, trail: 1, compare: 2, help: 0,
  invite: 2, join: 3, send: [2, 3], receive: 2, friends: 1, draw: 1, page: 1, alert: 2, proof: 1, forget: 2 };

const say = (m) => process.stderr.write(`${m}\n`);
const fail = (m) => { throw Object.assign(new Error(m), { plain: true }); };

function parse(argv) {
  const [cmd = "help", ...rest] = argv;
  if (cmd === "--help" || cmd === "-h") return { cmd: "help", pos: [], opts: {} };
  if (!Object.hasOwn(OPTIONS, cmd)) fail(`unknown command "${cmd}" (see: help)`);
  const pos = [], opts = {};
  for (let i = 0; i < rest.length; i++) {
    if (!rest[i].startsWith("-")) { pos.push(rest[i]); continue; }
    const k = rest[i].replace(/^--?/, "");
    if (!OPTIONS[cmd].includes(k)) fail(`${cmd} has no option ${rest[i]} (see: help)`);
    if (k === "off") { opts.off = true; continue; }
    if (rest[i + 1] === undefined) fail(`${rest[i]} needs a value`);
    opts[k] = rest[++i];
  }
  const want = [ARGS[cmd]].flat();
  if (!want.includes(pos.length)) fail(`${cmd} takes ${want.join(" or ")} argument${want.at(-1) === 1 ? "" : "s"} (see: help)`);
  return { cmd, pos, opts };
}

function askHidden(query) {
  const { stdin } = process;
  if (!stdin.isTTY) fail("no terminal to type a passphrase in; set KEYFLOWER_PASSPHRASE (and KEYFLOWER_RECOVERY_PHRASE to recover)");
  return new Promise((resolve, reject) => {
    process.stderr.write(query);
    stdin.setRawMode(true); stdin.resume();
    let buf = "";
    const done = (f) => { stdin.removeListener("data", onData); stdin.setRawMode(false); stdin.pause(); process.stderr.write("\n"); f(); };
    const onData = (d) => {
      for (const ch of d.toString("utf8")) {
        if (ch === "\r" || ch === "\n" || ch === "\u0004") return done(() => resolve(buf));
        if (ch === "\u0003") return done(() => reject(Object.assign(new Error("stopped"), { plain: true })));
        if (ch === "\u007f" || ch === "\b") buf = [...buf].slice(0, -1).join(""); else buf += ch;
      }
    };
    stdin.on("data", onData);
  });
}
async function passphrase({ isNew = false } = {}) {
  if (process.env.KEYFLOWER_PASSPHRASE != null) return process.env.KEYFLOWER_PASSPHRASE;
  const p = await askHidden(isNew ? "New passphrase for the flower: " : "Passphrase: ");
  if (!p) fail("a passphrase can't be empty");
  if (isNew && (await askHidden("Again: ")) !== p) fail("those are not the same");
  return p;
}
async function typedPhrase(query, good = () => true) { // a slip of the finger gets another try
  for (;;) {
    try {
      const p = parsePhrase(await askHidden(query));
      if (good(p)) return p;
      say("  those are not the six words shown");
    } catch (e) { if (e.plain) throw e; say(`  ${e.message}`); }
  }
}

const read = (f) => { try { return readFileSync(f); } catch (e) { return fail(`can't read ${f}: ${e.code}`); } };
function writeNew(file, data) { // never over something that is there; on the disk when it returns
  let fd;
  try { fd = openSync(file, "wx", 0o600); } catch (e) { fail(e.code === "EEXIST" ? `${file} already exists` : `can't write ${file}: ${e.code}`); }
  try { for (let o = 0; o < data.length;) o += writeSync(fd, data, o); fsyncSync(fd); } finally { closeSync(fd); }
}
const readTrailFile = (f) => { try { return read(f).toString("utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)); } catch (e) { return e.plain ? fail(e.message) : fail(`${f} is not a trail`); } };
const whole = (v, name) => { const n = Number(v); if (!Number.isInteger(n) || n < 1) fail(`${name} must be a whole number above 0`); return n; };

async function pictureTools() {
  // The rules that turn a picture into bits must be the signed ones (STEGO-PLAN.md,
  // D8). A picture made with other rules might not open later.
  const { requireUsablePack } = await import("../pack-signature.mjs");
  requireUsablePack();
  return import("./picture.mjs");
}
const progress = () => { let last = -1; return ({ bouquet, of }) => { if (bouquet > last) { last = bouquet; say(`  bouquet ${bouquet + 1} of ${of}`); } }; };

async function withStore(dir, use) {
  const s = EvolvingStore.open(dir, await passphrase());
  try { return await use(s); } finally { s.close(); }
}
const needOut = (cmd, o) => o ?? fail(`${cmd} needs -o FILE`);
// A name or note from somebody else must not be able to drive this terminal.
const clean = (t) => JSON.stringify(String(t).replace(/[\p{C}\p{Zl}\p{Zp}]/gu, "?").slice(0, 200));
function warnCopied(a) {
  say(`\n!! SOMEBODY ELSE HAS A COPY OF THIS FLOWER, or you went back to an old backup.\n   ${a.from} has seen its entry ${a.entry.n}, signed with this flower's key, and this flower never made it.\n   Stop using it for anything secret. Plant a new one, and tell your friends its fingerprint yourself.\n`);
  process.exitCode = 1;
}
const about = (f) => `checkpoint ${f.n}, tick ${f.stats.tick}: ${f.stats.population} cells from ${f.stats.lineages} ${f.stats.lineages === 1 ? "family" : "families"}, ${f.stats.births} births, ${f.stats.deaths} deaths`;

const commands = {
  help() { console.log(USAGE); },

  async plant([dir], { label }) {
    const s = EvolvingStore.create(dir, await passphrase({ isNew: true }), { label });
    say(`planted in ${dir}`);
    console.log(s.flower.identity);
    say("that is its fingerprint: others need it to check its trail");
    s.close();
  },

  status: ([dir]) => withStore(dir, (s) => {
    const f = s.flower;
    console.log([
      `flower       ${f.label}`, `fingerprint  ${f.identity}`, `evolution    ${about(f)}`, `files        ${f.files}`,
      `recovery     ${f.recovery ? `on, with picture ${f.recovery} (${s.kitFile})` : "off: if this folder is lost, so are the files"}`,
      `trail        ${s.trailProblem ?? "fine"}`,
    ].join("\n"));
    if (s.trailProblem) process.exitCode = 1;
    if (f.alarm) warnCopied(f.alarm);
  }),

  checkpoint: ([dir], { times = "1" }) => withStore(dir, (s) => {
    for (let i = whole(times, "--times"); i > 0; i--) s.checkpoint();
    console.log(about(s.flower));
  }),

  live: ([dir], { every = "600" }) => withStore(dir, (s) => new Promise((resolve, reject) => {
    const ms = whole(every, "--every") * 1000;
    if (ms > 2 ** 31 - 1) fail("--every is too long");
    const step = () => { try { s.checkpoint(); console.log(about(s.flower)); } catch (e) { clearInterval(timer); reject(e); } };
    const timer = setInterval(step, ms);
    for (const sig of ["SIGINT", "SIGTERM"]) process.once(sig, () => { clearInterval(timer); say("stopped; everything is saved"); resolve(); });
    say(`evolving every ${every} seconds; Ctrl-C stops`);
  })),

  seal: ([dir, file], { o = `${file}.kfx` }) => withStore(dir, (s) => {
    const data = read(file);
    writeNew(o, s.seal(data));
    say(`sealed ${file} → ${o} (the original is still there)`);
  }),

  open: ([dir, file], { o }) => {
    if (!o) fail("open needs -o OUT");
    return withStore(dir, (s) => { writeNew(o, s.open(read(file))); say(`opened ${file} → ${o}`); });
  },

  draw: ([dir], { o }) => withStore(dir, async (s) => {
    if (!o || !/\.png$/i.test(o)) fail("draw needs -o FLOWER.png");
    const { drawPortrait } = await import("./portrait.mjs");
    const p = s.portrait;
    writeNew(o, await drawPortrait(p));
    console.log(p.stems.map((x) => `${x.species} (family ${x.lineage}${x.cells ? `, ${x.cells} cells` : ", another cell"})`).join(", "));
    say(`portrait → ${o}. It holds no key and may be shown`);
  }),

  page: ([dir], { o }) => withStore(dir, async (s) => {
    if (!o || !/\.html?$/i.test(o)) fail("page needs -o TRAIL.html");
    if (s.trailProblem) fail(s.trailProblem);
    const [{ drawPortrait }, { trailPage }] = [await import("./portrait.mjs"), await import("./page.mjs")];
    const p = s.portrait;
    writeNew(o, Buffer.from(trailPage(s.trail, { identity: s.publicKey, picture: { png: await drawPortrait(p), stems: p.stems } })));
    say(`page → ${o}. It holds only what is public`);
  }),

  picture: ([dir], { o, off }) => {
    if (off) return withStore(dir, (s) => { s.turnOffRecovery(); say("no recovery kit is kept any more; copies you made still open with the picture they were made for"); });
    if (!o || !/\.png$/i.test(o)) fail("picture needs -o KEY.png");
    return withStore(dir, async (s) => {
      const { newPictureKey, readPictureKey } = await pictureTools();
      const { key, code, png } = await newPictureKey();
      writeNew(o, png);
      try {
        say("reading the picture back from the disk, to be sure that it works (this can take a minute)");
        const back = await readPictureKey(read(o), { onProgress: progress() });
        if (!Buffer.from(back.key).equals(Buffer.from(key))) fail("the picture did not read back correctly; nothing was changed, try again");
        const phrase = newPhrase();
        say("\nYour six words. Write them on paper now: they are not saved and not shown again.\n");
        console.log(phrase);
        if (process.stdin.isTTY) { say(""); await typedPhrase("Type them to check your copy (nothing shows while you type): ", (p) => p === phrase); say("Correct. They are still on this screen: close the window when you are done."); }
        s.turnOnRecovery({ pictureKey: key, code, phrase });
      } catch (e) { try { unlinkSync(o); } catch {} throw e; }
      console.log(code);
      say(`picture ${code} → ${o}\nrecovery kit → ${s.kitFile}\n`);
      say("Now: 1. Move the picture to your phone or a USB stick as a FILE. A screenshot may not work.");
      say("     2. Copy the kit somewhere else than this computer, and again now and then: a copy only");
      say("        knows the files that were there when you made it.");
      say("     3. Keep the paper with the six words apart from the picture and the kit.");
    });
  },

  async recover([kitFile], { picture, to, trail }) {
    if (!picture || !to) fail("recover needs --picture KEY.png and --to DIR");
    const kit = read(kitFile), about1 = describeKit(kit);
    const { readPictureKey } = await pictureTools();
    say(`this kit is from checkpoint ${about1.n} and opens with picture ${about1.picture}; reading yours`);
    const { key, code } = await readPictureKey(read(picture), { onProgress: progress() });
    if (code !== about1.picture) fail(`this is picture ${code}, and the kit opens with picture ${about1.picture}`);
    const phrase = process.env.KEYFLOWER_RECOVERY_PHRASE ?? await typedPhrase("Your six words: ");
    const { store, newer } = EvolvingStore.recover(kit, {
      pictureKey: key, code, phrase, dir: to,
      passphrase: await passphrase({ isNew: true }), trail: trail ? read(trail).toString("utf8") : null,
    });
    say(`recovered into ${to}, with the keys of ${store.flower.files} files`);
    console.log(about(store.flower));
    if (newer) say(`the trail had ${newer} newer entries. Going on from here will look like a clone to anyone who saw them`);
    say("use only one: if the old flower still runs somewhere, the two will show up as clones");
    store.close();
  },

  kit([file]) { const k = describeKit(read(file)); console.log(`flower ${k.identity}\ncheckpoint ${k.n}\nopens with picture ${k.picture} and its six words`); },

  invite: ([dir, name], { expect, o }) => withStore(dir, (s) => {
    needOut("invite", o);
    writeNew(o, s.invite(name, expect));
    say(`invite → ${o}. Give it to ${name}, any way you like: it holds no secret.\n${name} needs your fingerprint too, in person or on a call: ${s.flower.identity}`);
  }),

  join: ([dir, name, invite], { expect, o }) => withStore(dir, (s) => {
    needOut("join", o);
    writeNew(o, s.join(name, read(invite), expect));
    say(`answer → ${o}. Send it back to ${name}; when they have read it you are paired`);
  }),

  send: ([dir, name, file], { o }) => withStore(dir, (s) => {
    needOut("send", o);
    const data = file ? read(file) : null;
    writeNew(o, s.send(name, data, file ? { name: basename(file) } : {}));
    say(`${file ? `${file}, for ${name}` : `news for ${name}`} → ${o}`);
  }),

  receive: ([dir, file], { o }) => withStore(dir, (s) => {
    let r;
    try {
      r = s.receive(read(file), { deliver({ from, info, data }) {
        if (!info.file) return;
        if (!o) fail(`${from} sent a file, ${clean(info.name ?? "without a name")}, ${data.length} bytes. Say where to save it: -o OUT`);
        writeNew(o, data);
      } });
    } catch (e) { if (s.flower.alarm) warnCopied(s.flower.alarm); throw e; } // often the very message that shows it does not open
    if (r.isNew) say(`you are paired with ${r.from}`);
    console.log(r.info.file ? `from ${r.from}: ${clean(r.info.name ?? "a file")} → ${o}` : `from ${r.from}: news, now at checkpoint ${r.n}`);
    if (r.alarm) warnCopied(r.alarm);
  }),

  friends: ([dir]) => withStore(dir, (s) => {
    const all = s.friends;
    if (!all.length) say("nobody yet (see: invite)");
    for (const f of all) console.log(`${f.name.padEnd(12)} ${f.identity}  checkpoint ${f.n}, ${new Date(f.seen).toISOString().slice(0, 16).replace("T", " ")}  ${f.state === "split" ? "CLONED (see: alert)" : f.state}`);
    if (all.some((f) => f.state === "split")) process.exitCode = 1;
    if (s.flower.alarm) warnCopied(s.flower.alarm);
  }),

  alert: ([dir, name], { o }) => withStore(dir, (s) => {
    needOut("alert", o);
    writeNew(o, Buffer.from(`${JSON.stringify(s.proof(name))}\n`));
    say(`proof → ${o}. It holds no secret; anyone can check it with: proof ${o}`);
  }),

  proof([file]) {
    let p; try { p = JSON.parse(read(file).toString("utf8")); } catch (e) { fail(e.plain ? e.message : `${file} is not a proof`); }
    const v = verifyProof(p);
    if (!v.ok) { console.log(`NOT A PROOF: ${v.why}`); process.exitCode = 1; return; }
    console.log(`PROVEN: flower ${v.identity} was used twice from checkpoint ${v.at}: a clone, or an old backup that was restored`);
  },

  forget: ([dir, name]) => withStore(dir, (s) => { s.forget(name); say(`forgot ${name}`); }),

  trail([file], { owner, saw }) {
    const v = verifyTrail(readTrailFile(file), { expectIdentity: owner ?? null, expectHead: saw ?? null });
    if (!v.ok) { console.log(`NOT VALID: ${v.why}`); process.exitCode = 1; return; }
    console.log(`valid: ${v.length} entries, newest ${v.head}\nsigned by ${v.identity}`);
    if (!owner) say("that only shows that one key signed it all; use --owner with the fingerprint its owner gave you");
  },

  compare([a, b]) {
    const r = compareTrails(readTrailFile(a), readTrailFile(b));
    console.log(r.relation === "split" ? `SPLIT at entry ${r.at}: this flower was cloned, or an old copy of it was restored. The trails don't show which one is the original` : r.relation);
    if (r.relation === "split") process.exitCode = 1;
  },
};

export async function main(argv) {
  try {
    const { cmd, pos, opts } = parse(argv);
    await commands[cmd](pos, opts);
  } catch (e) { say(`✗ ${e.message}`); process.exitCode = 1; }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main(process.argv.slice(2));
