#!/usr/bin/env node
// KEYflower CLI — grow, tend, and encrypt with a flower from the terminal.
//
//   kf plant [--label NAME] [--grow N] [-f FILE] [--force]
//   kf info  [-f FILE]
//   kf grow  -n N [-f FILE]
//   kf encrypt <in> [-o OUT] [-f FILE]
//   kf decrypt <in> [-o OUT] [-f FILE]
//   kf pollen [-o OUT.json | -o -] [-f FILE]
//   kf pollinate --peer PEER.json|- [--expect FINGERPRINT] [-f FILE]
//   kf passwd [-f FILE]
//   kf migrate [-f FILE]
//   kf reseal <file.kf>... [-o OUT] [-f FILE]
//
// AT-REST MODEL (the chosen design): a flower lives on disk as the *same*
// scrypt + AES-256-GCM blob that `backup()` produces — passphrase-wrapped, no new
// dependency, no plaintext key ever touches the filesystem. The file is written
// mode 0600. Unlock it with the passphrase (prompted with no echo) or the
// KEYFLOWER_PASSPHRASE env var (for scripting / tests). `passwd` additionally
// reads the *new* passphrase from KEYFLOWER_NEW_PASSPHRASE when set.
//
// File encryption is binary-safe and uses the flower's CURRENT root key via the
// library's `messageKey` (the real KDF); it does NOT advance the ratchet, so you
// can always decrypt a file with the same stored flower. Call `grow` explicitly
// when you want to ratchet forward (after which, by forward secrecy, older files
// sealed at an earlier root can no longer be opened — that is the point).

import "./src/guard.mjs"; // FIRST: readable exit on Node < 24 (no ML-KEM / ML-DSA)
import {
  readFileSync, writeFileSync, existsSync, mkdirSync, statSync, renameSync, unlinkSync,
} from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { createInterface } from "node:readline";
import { plant, grow, pollen, pollinate, messageKey, backup, restore, identityFingerprint, migrate } from "./keyflower.mjs";
import { suite as getSuite, randomBytes, seal, open, pubToWire } from "./src/suite.mjs";
import {
  responderPrekey, initInitiator, initResponder, ratchetEncrypt, ratchetDecrypt, prekeyBundle,
} from "./ratchet.mjs";
import { sealSession, openSession } from "./session.mjs";

// ---------------------------------------------------------------------------
// paths & small utilities
// ---------------------------------------------------------------------------

const HOME = process.env.KEYFLOWER_HOME || join(homedir(), ".keyflower");
const DEFAULT_FILE = join(HOME, "default.flower");
const DEFAULT_SESSION = join(HOME, "default.session");

const die = (msg) => { console.error(`kf: ${msg}`); process.exit(1); };
const ok = (msg) => console.log(`🌼 ${msg}`);

// Pipe helpers. `-` means stdin (input) / stdout (output); reading fd 0 picks up
// piped data. When output goes to stdout the 🌼 status line is routed to stderr
// so it never corrupts the binary stream. (Piping needs KEYFLOWER_PASSPHRASE,
// since stdin is carrying data, not a passphrase prompt.)
const readInput = (src) => (src === "-" ? readFileSync(0) : readFileSync(src));
const srcName = (src) => (src === "-" ? "stdin" : src);
const writeOutput = (out, buf) => (out == null ? process.stdout.write(buf) : writeFileSync(out, buf));
const note = (toStderr, msg) => (toStderr ? process.stderr.write(`🌼 ${msg}\n`) : ok(msg));

// Read a passphrase with no terminal echo. Falls back to KEYFLOWER_PASSPHRASE
// (handy for pipelines and the test harness). Honors backspace, Ctrl-C, Ctrl-D.
function promptHidden(query) {
  if (process.env.KEYFLOWER_PASSPHRASE != null) return Promise.resolve(process.env.KEYFLOWER_PASSPHRASE);
  return new Promise((resolve) => {
    const stdin = process.stdin;
    if (!stdin.isTTY) die("no TTY for passphrase; set KEYFLOWER_PASSPHRASE");
    process.stdout.write(query);
    const wasRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    let buf = "";
    const cleanup = () => { stdin.removeListener("data", onData); stdin.setRawMode(wasRaw); stdin.pause(); };
    const onData = (d) => {
      for (const ch of d.toString("utf8")) {
        if (ch === "\r" || ch === "\n" || ch === "\u0004") { cleanup(); process.stdout.write("\n"); return resolve(buf); } // enter / Ctrl-D
        if (ch === "\u0003") { cleanup(); process.stdout.write("\n"); process.exit(130); }  // Ctrl-C
        if (ch === "\u007f" || ch === "\b") { buf = buf.slice(0, -1); continue; }           // backspace
        buf += ch;
      }
    };
    stdin.on("data", onData);
  });
}

// Plain (echoed) line prompt, for non-secret questions like a new label.
function promptLine(query) {
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    rl.question(query, (a) => { rl.close(); resolve(a); });
  });
}

async function newPassphrase() {
  // Scripting/test hook: KEYFLOWER_NEW_PASSPHRASE supplies the *new* passphrase
  // non-interactively so `passwd` can be exercised with a different passphrase
  // than the current one (which comes from KEYFLOWER_PASSPHRASE). Checked first
  // so `passwd` under both vars actually re-wraps; `plant` (no NEW set) still
  // falls through to KEYFLOWER_PASSPHRASE.
  if (process.env.KEYFLOWER_NEW_PASSPHRASE != null) return process.env.KEYFLOWER_NEW_PASSPHRASE;
  if (process.env.KEYFLOWER_PASSPHRASE != null) return process.env.KEYFLOWER_PASSPHRASE;
  const a = await promptHidden("New passphrase: ");
  if (!a) die("empty passphrase");
  const b = await promptHidden("Confirm passphrase: ");
  if (a !== b) die("passphrases do not match");
  return a;
}

// ---------------------------------------------------------------------------
// at-rest flower persistence  (reuses backup()/restore() verbatim)
// ---------------------------------------------------------------------------

// Crash-safe write: stage the bytes in a sibling temp file in the SAME directory,
// then renameSync over the target. On any POSIX filesystem the rename is atomic,
// so `file` is only ever the previous complete blob or the new complete blob —
// never a truncated half-write. The temp name carries the pid so two processes
// touching one path don't collide, and it is unlinked on error so a failed write
// leaves no stray file. Both flowers and sessions hold live key material, so the
// mode defaults to 0600 even when `file` did not exist before.
function writeAtomic(file, data, mode = 0o600) {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  try {
    writeFileSync(tmp, data, { mode });
    renameSync(tmp, file);
  } catch (err) {
    try { unlinkSync(tmp); } catch {}
    throw err;
  }
}

function saveFlower(flower, file, pass) {
  writeAtomic(file, backup(flower, pass), 0o600);
}

function loadFlower(file, pass) {
  let blob;
  try { blob = readFileSync(file, "utf8"); }
  catch { die(`no flower at ${file} (plant one with: kf plant -f ${file})`); }
  let f;
  try { f = restore(blob.trim(), pass); }
  catch (e) { die(/CNSA-only/.test(e?.message) ? e.message : "wrong passphrase, or the flower file is corrupt"); }
  if (!getSuite(f.suite).cnsa2 && process.argv[2] !== "migrate") {
    process.stderr.write(`kf: note: ${file} is suite v${f.suite} (not CNSA 2.0); upgrade it with: kf migrate -f ${file}\n`);
  }
  return f;
}

// Chat sessions press to disk with the same suite envelope and the same
// 0600/0700 permissions as a flower (see session.mjs). A session carries the
// LIVE ratchet root, so protect it as you would a flower.
function saveSession(st, file, pass) {
  writeAtomic(file, sealSession(st, pass), 0o600);
}

function loadSession(file, pass) {
  let blob;
  try { blob = readFileSync(file, "utf8"); }
  catch { die(`no chat session at ${file} (start one with: kf chat start ...)`); }
  try { return openSession(blob.trim(), pass); }
  catch (e) { die(/CNSA-only/.test(e?.message) ? e.message : "wrong passphrase, or the session file is corrupt"); }
}

// A chat wire message is single-line JSON with a `header` object (see `chat
// send`). `kf chat live` uses this to tell an incoming wire (→ decrypt) from a
// line of text to send; a `:send`/`:recv` prefix forces the choice for the rare
// plaintext that is itself wire-shaped JSON.
function looksLikeWire(line) {
  if (line[0] !== "{") return false;
  try { const o = JSON.parse(line); return !!(o && typeof o === "object" && o.header && typeof o.header === "object"); }
  catch { return false; }
}

// ---------------------------------------------------------------------------
// binary-safe file envelope  (uses the library's messageKey + AES-256-GCM)
// ---------------------------------------------------------------------------
// Layout:  "KFLW" | version(1) | u32be(headerLen) | header(JSON utf8) | nonce(12) | tag(16) | ciphertext
//   version 1 (suite v1): header is diagnostics only and NOT authenticated.
//   version 2 (suite v2): header = { suite, label, generation } and everything
//     before the nonce is AES-GCM AAD, so the suite marker can't be swapped.
// The version byte decides which suite's KDF opens the file, so a migrated flower
// (same root, now v2) can still open — and `kf reseal` — its v1 files.

const MAGIC = Buffer.from("KFLW", "binary");

function sealFile(flower, plainBuf) {
  const s = getSuite(flower.suite);
  const nonce = randomBytes(12);
  const key = messageKey(flower, nonce);
  const header = Buffer.from(JSON.stringify(
    s.id === 1 ? { label: flower.label, generation: flower.generation }
               : { suite: s.id, label: flower.label, generation: flower.generation }), "utf8");
  const hlen = Buffer.alloc(4); hlen.writeUInt32BE(header.length, 0);
  const prefix = Buffer.concat([MAGIC, Buffer.from([s.id]), hlen, header]);
  const { ciphertext, tag } = seal(s, key, nonce, plainBuf, s.id === 1 ? null : prefix);
  return Buffer.concat([prefix, nonce, tag, ciphertext]);
}

// Parse a sealed file without opening it (used by open and by `kf reseal`).
function parseSealed(buf) {
  if (buf.length < MAGIC.length + 5 || !buf.subarray(0, MAGIC.length).equals(MAGIC)) die("not a KEYflower file (bad magic)");
  const version = buf[MAGIC.length];
  if (version !== 1 && version !== 2) die(`unsupported KEYflower file version ${version} (this build reads 1 and 2)`);
  let p = MAGIC.length + 1;
  const hlen = buf.readUInt32BE(p); p += 4;
  const header = JSON.parse(buf.subarray(p, p + hlen).toString("utf8")); p += hlen;
  if (version === 2 && header.suite !== 2) die("file header suite does not match its version byte");
  const prefix = buf.subarray(0, p);
  const nonce = buf.subarray(p, p + 12); p += 12;
  const tag = buf.subarray(p, p + 16); p += 16;
  return { version, header, prefix, nonce, tag, ct: buf.subarray(p) };
}

function openFile(flower, buf) {
  const { version, header, prefix, nonce, tag, ct } = parseSealed(buf);
  let s;
  try { s = getSuite(version); } catch (e) { die(e.message); }
  const key = messageKey(flower, nonce, s.id);
  try { return open(s, key, nonce, ct, tag, version === 1 ? null : prefix); }
  catch {
    const hint = header.generation !== flower.generation
      ? ` — sealed at generation ${header.generation}, your flower is at ${flower.generation}; forward secrecy means a flower grown past a file can no longer open it`
      : " — wrong flower, or the file was tampered with";
    die(`cannot decrypt${hint}`);
  }
}

// ---------------------------------------------------------------------------
// arg parsing (tiny; subcommand first, then flags + positionals)
// ---------------------------------------------------------------------------

function parse(argv) {
  const opts = {}, pos = [];
  const alias = { f: "file", o: "out", n: "num", l: "label", s: "session" };
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    if (a === "--force") { opts.force = true; continue; }
    if (a === "--hybrid") { opts.hybrid = true; continue; }
    if (a.startsWith("--")) { const k = a.slice(2); opts[k] = argv[++i]; continue; }
    if (a.startsWith("-") && a.length === 2) { const k = alias[a[1]] || a[1]; opts[k] = argv[++i]; continue; }
    pos.push(a);
  }
  return { opts, pos };
}

const USAGE = `🌼 KEYflower — grow a post-quantum symmetric keystore like a flower

  kf plant [--label NAME] [--grow N] [-f FILE] [--force]   plant & press a new flower
  kf info  [-f FILE]                                        show label + generation
  kf grow  -n N [-f FILE]                                   ratchet forward N generations
  kf encrypt <in> [-o OUT] [-f FILE]                        seal a file to the flower
  kf decrypt <in> [-o OUT] [-f FILE]                        open a sealed file
      (<in> or -o may be "-" for stdin/stdout; piping needs KEYFLOWER_PASSPHRASE)
  kf pollen [-o OUT.json | -o -] [-f FILE]                  export this flower's pollen (-o - streams to stdout)
  kf pollinate --peer PEER.json|- [--expect FPR] [-f FILE]  agree a shared root (no DH); --peer - reads stdin,
                                                            --expect pins the peer's identity fingerprint
  kf passwd [-f FILE]                                       re-wrap under a new passphrase
  kf migrate [-f FILE]                                      upgrade a v1 flower to suite v2 (CNSA 2.0)
  kf reseal <file.kf>... [-o OUT] [-f FILE]                 re-encrypt sealed files under the flower's suite

  kf chat start --role initiator|responder [-f FILE] [-s SESSION]
        responder also: --invite OUT.json [--hybrid]  (the ML-DSA-signed prekey; give it to the initiator)
        initiator  also: --invite PEER.json [--expect FPR]  (--expect pins the signer's fingerprint)
                                                            open a self-healing ratchet session
        --hybrid: fold an extra X25519 leg into each root step (v2+, defense-in-depth)
  kf chat send [MSG | -] [--text STR] [-s SESSION] [-o OUT.kfmsg]
                                                            encrypt one message, advance the ratchet
  kf chat recv [IN.kfmsg | -] [-s SESSION] [-o OUT]         decrypt one message, advance the ratchet
  kf chat live [-s SESSION]                                 live REPL: type to send, paste a wire line to
                                                            receive; one in-memory session, :q to quit

Default flower file:   ${DEFAULT_FILE}  (override with -f)
Default chat session:  ${DEFAULT_SESSION}  (override with -s)
Passphrase: prompted with no echo, or via KEYFLOWER_PASSPHRASE.
Chat needs two flowers that have already pollinated (shared root); a v2 responder
signs its prekey invite with its ML-DSA-87 identity and the initiator verifies it.
The ratchet (ratchet.mjs) is forward-secret + self-healing but NOT an audited
protocol (see CRYPTO.md / RATCHET-DESIGN.md).`;

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { opts, pos } = parse(rest);
  const file = opts.file || DEFAULT_FILE;

  switch (cmd) {
    case undefined: case "help": case "-h": case "--help":
      console.log(USAGE); return;

    case "plant": {
      if (existsSync(file) && !opts.force) die(`${file} already exists (use --force to replace)`);
      const label = opts.label || "flower";
      const n = Number(opts.grow ?? 0);
      const pass = await newPassphrase();
      const flower = plant({ label });
      if (n > 0) grow(flower, [], n);
      saveFlower(flower, file, pass);
      ok(`planted "${label}" at generation ${flower.generation} → ${file}`);
      return;
    }

    case "info": {
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      const fp = identityFingerprint(f);
      console.log(`label:      ${f.label}\nsuite:      ${getSuite(f.suite).label}\ngeneration: ${f.generation}\nseed:       ${f.seed}\n` +
        `identity:   ${fp ?? "none (v1 flowers have no identity; run kf migrate)"}\nfile:       ${file}`);
      return;
    }

    case "grow": {
      const n = Number(opts.num);
      if (!Number.isInteger(n) || n <= 0) die("grow needs -n <positive integer>");
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      const was = f.generation;
      grow(f, [], n);
      saveFlower(f, file, pass);
      ok(`grew "${f.label}" ${was} → ${f.generation} (older sealed files can no longer be opened)`);
      return;
    }

    case "encrypt": {
      const src = pos[0]; if (!src) die("encrypt needs an input file (use - for stdin)");
      const toStdout = opts.out === "-" || (src === "-" && !opts.out);
      const out = toStdout ? null : (opts.out || `${src}.kf`);
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      writeOutput(out, sealFile(f, readInput(src)));
      note(toStdout, `sealed ${srcName(src)} → ${out ?? "stdout"} (generation ${f.generation})`);
      return;
    }

    case "decrypt": {
      const src = pos[0]; if (!src) die("decrypt needs an input file (use - for stdin)");
      const toStdout = opts.out === "-" || (src === "-" && !opts.out);
      const out = toStdout ? null : (opts.out || (src.endsWith(".kf") ? src.slice(0, -3) : `${src}.plain`));
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      writeOutput(out, openFile(f, readInput(src)));
      note(toStdout, `opened ${srcName(src)} → ${out ?? "stdout"}`);
      return;
    }

    case "pollen": {
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      const fp = identityFingerprint(f);
      // `-o -` streams the grain to stdout (single-line JSON, newline-terminated)
      // so it can be piped into another tool or `kf pollinate --peer -`; status and
      // fingerprint then go to stderr to keep the pipe clean. Default (no -o) still
      // pretty-prints to stdout. Pollen is the shared SECRET (whoever holds both
      // grains has the root): a real file is written 0600, handed over out-of-band.
      const toStdout = opts.out == null || opts.out === "-";
      const grain = JSON.stringify(pollen(f), null, toStdout && opts.out === "-" ? 0 : 2);
      if (opts.out === "-") process.stdout.write(grain + "\n");
      else if (opts.out) { writeFileSync(opts.out, grain, { mode: 0o600 }); ok(`pollen → ${opts.out}`); }
      else console.log(grain);
      if (fp) note(toStdout, `your identity fingerprint: ${fp} (read it to your peer out-of-band)`);
      return;
    }

    case "pollinate": {
      if (!opts.peer) die("pollinate needs --peer <peer-pollen.json> (or --peer - for stdin)");
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      let peer;
      try { peer = JSON.parse(readInput(opts.peer).toString("utf8")); }
      catch { die(`cannot read peer pollen at ${srcName(opts.peer)}`); }
      const peerFp = identityFingerprint(peer);
      try { pollinate(f, pollen(f), peer, { expectPeerFingerprint: opts.expect }); }
      catch (e) { die(e.message); }
      saveFlower(f, file, pass);
      ok(`pollinated "${f.label}" with ${srcName(opts.peer)} — both sides now share a root (exchange pollen BEFORE either grows)`);
      if (peerFp && opts.expect == null) {
        note(false, `peer identity fingerprint: ${peerFp} — confirm it with your peer out-of-band, or re-run with --expect "<fingerprint>" to enforce it`);
      }
      return;
    }

    case "migrate": {
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      const was = getSuite(f.suite).label;
      try { migrate(f); } catch (e) { die(e.message); }
      saveFlower(f, file, pass);
      ok(`migrated "${f.label}" ${was} → ${getSuite(f.suite).label}; identity ${identityFingerprint(f)}`);
      console.log(`   next: 1) kf reseal your .kf files (BEFORE any grow — growing locks old files out)
         2) kf grow -n 1 to re-derive the root under v2
         3) re-export pollen and re-pollinate with peers (they migrate too)`);
      return;
    }

    case "reseal": {
      if (!pos.length) die("reseal needs one or more sealed files");
      if (opts.out && pos.length > 1) die("-o only works with a single file");
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      for (const src of pos) {
        const buf = readFileSync(src);
        const { version } = parseSealed(buf);
        if (version === f.suite && !opts.out) { ok(`${src} is already suite v${version}, left as is`); continue; }
        const resealed = sealFile(f, openFile(f, buf)); // dies if it can't open (e.g. grown past it)
        const out = opts.out ?? src;
        // Crash-safe in-place rewrite, preserving the source file's mode.
        writeAtomic(out, resealed, statSync(src).mode & 0o777);
        ok(`resealed ${src} v${version} → v${f.suite}${out === src ? "" : ` → ${out}`}`);
      }
      return;
    }

    case "passwd": {
      const oldPass = await promptHidden("Current passphrase: ");
      const f = loadFlower(file, oldPass);
      const newPass = await newPassphrase();
      saveFlower(f, file, newPass);
      ok(`re-wrapped ${file} under a new passphrase`);
      return;
    }

    case "chat": {
      const sub = pos[0];
      const sessionFile = opts.session || DEFAULT_SESSION;

      switch (sub) {
        case "start": {
          const role = opts.role;
          if (role !== "initiator" && role !== "responder") die("chat start needs --role initiator|responder");
          if (existsSync(sessionFile) && !opts.force) die(`${sessionFile} already exists (use --force to replace)`);
          const pass = await promptHidden("Passphrase: ");
          const f = loadFlower(file, pass); // its current root is the pollinated shared root
          const s = getSuite(f.suite);
          const sharedRoot = f.rootKey;

          // --hybrid: fold an extra X25519 leg into every root step (defense-in-
          // depth). It needs the signed bundle to carry the intent, so it requires
          // a suite with signatures (v2+); the initiator picks it up automatically.
          const hybrid = !!opts.hybrid;
          if (hybrid && !s.sig) die(`--hybrid needs a signed suite (v2+); ${s.label} has no signatures. Migrate the flower first: kf migrate -f ${file}`);

          if (role === "responder") {
            // Publish a one-time ML-KEM prekey out-of-band; a v2 responder SIGNS it
            // with its ML-DSA-87 identity so the initiator can bind the first KEM
            // step to the flower it pollinated with. --hybrid also mints a signed
            // X25519 prekey in the same bundle.
            const prekey = responderPrekey(s.id, { hybrid });
            const st = initResponder(sharedRoot, prekey, { suite: s.id });
            const invite = opts.invite || `${sessionFile}.invite.json`;
            const bundle = s.sig
              ? prekeyBundle(f.identity, prekey, s.id, { hybrid })
              : { v: s.id, prekey: pubToWire(prekey.publicKey) }; // v1: unsigned
            writeFileSync(invite, JSON.stringify(bundle, null, 2));
            saveSession(st, sessionFile, pass);
            ok(`chat session (responder, ${s.label}${hybrid ? ", hybrid X25519+ML-KEM" : ""}) ready → ${sessionFile}`);
            ok(`${s.sig ? "signed " : ""}invite for the initiator → ${invite} (responder must receive before it can send)`);
            if (s.sig) note(false, `your identity fingerprint: ${identityFingerprint(f)} — read it to your peer so they can --expect it`);
          } else {
            if (!opts.invite) die("initiator needs --invite <responder-invite.json>");
            let inv;
            try { inv = JSON.parse(readFileSync(opts.invite, "utf8")); }
            catch { die(`cannot read invite at ${opts.invite}`); }
            if (s.sig && opts.expect != null && identityFingerprint(inv) !== opts.expect) {
              die(`invite is signed by ${identityFingerprint(inv) ?? "an unknown identity"}, expected ${opts.expect}`);
            }
            // v2: initInitiator verifies the bundle signature; v1: pass the raw key.
            const peerPrekey = s.sig ? inv : inv.prekey;
            let st;
            try { st = initInitiator(sharedRoot, peerPrekey, { suite: s.id }); }
            catch (e) { die(e.message); }
            saveSession(st, sessionFile, pass);
            ok(`chat session (initiator, ${s.label}${st.hybrid ? ", hybrid X25519+ML-KEM" : ""}) ready → ${sessionFile} (send the first message)`);
            if (s.sig && opts.expect == null) {
              note(false, `invite signed by ${identityFingerprint(inv)} — confirm it out-of-band, or re-run with --expect "<fingerprint>"`);
            }
          }
          return;
        }

        case "send": {
          const src = pos[1];
          const pass = await promptHidden("Passphrase: ");
          const st = loadSession(sessionFile, pass);
          // base64-wrap the payload so the ratchet's utf8 message contract carries
          // arbitrary bytes losslessly (ratchet.mjs is untouched).
          let plainBuf;
          if (opts.text != null) plainBuf = Buffer.from(opts.text, "utf8");
          else { if (!src) die("chat send needs a message (a file, - for stdin, or --text STR)"); plainBuf = readInput(src); }
          let msg;
          try { msg = ratchetEncrypt(st, plainBuf.toString("base64")); }
          catch (e) { die(e?.message || String(e)); }
          saveSession(st, sessionFile, pass);
          const toStdout = opts.out === "-" || opts.out == null;
          const wire = Buffer.from(JSON.stringify(msg) + "\n");
          if (toStdout) process.stdout.write(wire); else writeFileSync(opts.out, wire);
          note(toStdout, `sent message #${msg.header.n} → ${toStdout ? "stdout" : opts.out}`);
          return;
        }

        case "recv": {
          const src = pos[1];
          const pass = await promptHidden("Passphrase: ");
          const st = loadSession(sessionFile, pass);
          const wire = (!src || src === "-") ? readFileSync(0, "utf8") : readFileSync(src, "utf8");
          let msg;
          try { msg = JSON.parse(wire); }
          catch { die("not a KEYflower chat message (bad JSON)"); }
          let plainB64;
          try { plainB64 = ratchetDecrypt(st, msg); }
          catch (e) { die(`cannot decrypt message — ${e?.message || String(e)}`); }
          saveSession(st, sessionFile, pass); // persist the advanced ratchet
          const toStdout = opts.out === "-" || opts.out == null;
          writeOutput(toStdout ? null : opts.out, Buffer.from(plainB64, "base64"));
          note(toStdout, `received message #${msg.header.n}${toStdout ? "" : ` → ${opts.out}`}`);
          return;
        }

        case "live": {
          // A long-lived REPL that holds ONE session in memory and advances the
          // ratchet line by line, so a conversation no longer costs a process per
          // message. The transport stays channel-agnostic: a line you type is
          // encrypted and the wire printed to stdout (relay it over any channel);
          // a wire line pasted/piped in is decrypted and the plaintext printed to
          // stdout. Human notes go to stderr so stdout is a clean one-line-per-
          // message stream you can pipe. The session is re-sealed to disk after
          // every step (same recoverability/forward-secrecy trade-off as `send`/
          // `recv`), so `live` interoperates with the one-shot commands and a
          // crash never desyncs the ratchet.
          const pass = await promptHidden("Passphrase: ");
          const st = loadSession(sessionFile, pass);
          const isTTY = !!process.stdin.isTTY;
          note(true, `chat live (${getSuite(st.suite).label}${st.hybrid ? ", hybrid X25519+ML-KEM" : ""}) — type to send, paste a wire line to receive, :q to quit`);
          const rl = createInterface({ input: process.stdin, terminal: false });
          const prompt = () => { if (isTTY) process.stderr.write("kf> "); };
          prompt();
          for await (const raw of rl) {
            const line = raw.trim();
            if (line === "") { prompt(); continue; }
            if (line === ":q" || line === ":quit") break;
            if (line === ":help") { note(true, "type text to send; paste a wire JSON line to receive; :send TEXT / :recv WIRE force the choice; :q to quit"); prompt(); continue; }

            let mode, payload = line;
            if (line.startsWith(":send ")) { mode = "send"; payload = line.slice(6); }
            else if (line.startsWith(":recv ")) { mode = "recv"; payload = line.slice(6); }
            else mode = looksLikeWire(line) ? "recv" : "send";

            if (mode === "recv") {
              let msg;
              try { msg = JSON.parse(payload); }
              catch { note(true, "not a wire message (bad JSON) — prefix :send to send it as text"); prompt(); continue; }
              let plainB64;
              try { plainB64 = ratchetDecrypt(st, msg); }
              catch (e) { note(true, `cannot decrypt — ${e?.message || String(e)}`); prompt(); continue; }
              saveSession(st, sessionFile, pass); // persist the advanced ratchet before surfacing plaintext
              process.stdout.write(Buffer.from(plainB64, "base64").toString("utf8") + "\n");
              note(true, `recv #${msg.header.n}`);
            } else {
              let msg;
              try { msg = ratchetEncrypt(st, Buffer.from(payload, "utf8").toString("base64")); }
              catch (e) { note(true, e?.message || String(e)); prompt(); continue; }
              saveSession(st, sessionFile, pass);
              process.stdout.write(JSON.stringify(msg) + "\n");
              note(true, `sent #${msg.header.n} (relay the line above)`);
            }
            prompt();
          }
          rl.close();
          note(true, "chat live ended");
          return;
        }

        default:
          die(`unknown chat subcommand "${sub ?? ""}" (try: kf chat start|send|recv|live)`);
      }
    }

    default:
      die(`unknown command "${cmd}" (try: kf help)`);
  }
}

main().catch((e) => die(e?.message || String(e)));
