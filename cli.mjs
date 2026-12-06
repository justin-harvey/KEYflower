#!/usr/bin/env node
// KEYflower CLI — grow, tend, and encrypt with a flower from the terminal.
//
//   kf plant [--label NAME] [--grow N] [--bind] [--provider P] [--recovery FILE] [-f FILE] [--force]
//   kf info  [-f FILE]
//   kf bind  [--provider P] [--recovery FILE] [--force] [-f FILE]
//   kf unbind [-f FILE]
//   kf grow  -n N [-f FILE]
//   kf encrypt <in> [--epoch] [-o OUT] [-f FILE]
//   kf decrypt <in> [-o OUT] [-f FILE]
//   kf pollen [-o OUT.json | -o -] [-f FILE]
//   kf pollinate --peer PEER.json|- [--expect FINGERPRINT] [-f FILE]
//   kf passwd [-f FILE]
//   kf migrate [-f FILE]
//   kf reseal <file.kf>... [-o OUT] [-f FILE]
//   kf storage [list|rotate|prune --force] [-f FILE]
//
// AT-REST MODEL (the chosen design): a flower lives on disk as the *same*
// PBKDF2-SHA384 (v2) / scrypt (v1) + AES-256-GCM blob that `backup()` produces
// — passphrase-wrapped, no new dependency, no plaintext key ever touches the
// filesystem. The file is written mode 0600. Unlock it with the passphrase
// (prompted with no echo) or the KEYFLOWER_PASSPHRASE env var (for scripting /
// tests). `passwd` additionally reads the *new* passphrase from
// KEYFLOWER_NEW_PASSPHRASE when set.
//
// File encryption is binary-safe. On suite v2 (L2), files default to sealing
// under the flower's stable storage keyring (per-file HKDF-SHA384 keys, AAD-
// bound keyId) so routine `kf grow` never locks out stored files. Pass
// `--epoch` to seal under the flower's ratcheting root key instead when you
// want `kf grow` to permanently lock out disposable task/tenant artifacts.

import "./src/guard.mjs"; // FIRST: readable exit on Node < 24 (no ML-KEM / ML-DSA)
import {
  readFileSync, writeFileSync, existsSync, statSync,
} from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { writeAtomic } from "./src/fs.mjs";
import { createInterface } from "node:readline";
import {
  plant, grow, pollen, pollinate, verifyPollen, messageKey, backup, restore,
  identityFingerprint, migrate, bindFlower, unbindFlower, isHardwareBound,
} from "./keyflower.mjs";
import { formatBindingInfo, defaultProviderId } from "./src/hwkey.mjs";
import { suite as getSuite, randomBytes, seal, open, pubToWire } from "./src/suite.mjs";
import {
  ensureStorage, currentStorageKey, storageKeyById, storageSeal, storageOpen,
  rotateStorageKey, pruneRetiredKeys, cryptoperiodStatus,
} from "./storage.mjs";
import {
  responderPrekey, initInitiator, initResponder, ratchetEncrypt, ratchetDecrypt, prekeyBundle,
} from "./ratchet.mjs";
import { sealSession, openSession } from "./session.mjs";
import { openTunnelSession, DEFAULT_MAX_FRAME_BYTES } from "./src/tunnel-session.mjs";
import { createReliableSession } from "./tunnel/reliable-frame.mjs";
import {
  createResponderBridgeSession,
  createInitiatorBridgeSession,
  startReliableStreamBridge,
  startReliableHostBridge,
  startReliableResponderBridge,
} from "./tunnel/mcp-bridge.mjs";
import {
  DEFAULT_FRAMING,
  DEFAULT_IDLE_TIMEOUT_MS,
  formatEndpoint,
  bindBridgeToListener,
  bindBridgeToClient,
} from "./tunnel/net-transport.mjs";
import { loadPolicyFile } from "./tunnel/mcp-policy.mjs";
import { DEFAULT_PAD_BUCKET, validatePadBucket } from "./tunnel/padding.mjs";
import { rotateTaskEpoch } from "./tunnel/lifecycle.mjs";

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
const storageLine = (c) => `key ${c.id}, ${Math.floor(c.ageDays)} of ${c.cryptoperiodDays} days used` +
  (c.expired ? " — EXPIRED: kf storage rotate, then kf reseal" : "");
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

function saveFlower(flower, file, pass, opts) {
  let blob;
  try { blob = backup(flower, pass, opts); }
  catch (e) { die(e?.message || String(e)); }
  writeAtomic(file, blob, 0o600);
}

function loadFlower(file, pass) {
  let blob;
  try { blob = readFileSync(file, "utf8"); }
  catch { die(`no flower at ${file} (plant one with: kf plant -f ${file})`); }
  let f;
  try { f = restore(blob.trim(), pass); }
  catch (e) {
    if (e?.name === "HwKeyError" || /CNSA-only/.test(e?.message)) die(e.message);
    die("wrong passphrase, or the flower file is corrupt");
  }
  if (!getSuite(f.suite).cnsa2) {
    if (process.argv[2] !== "migrate") {
      process.stderr.write(`kf: note: ${file} is suite v${f.suite} (not CNSA 2.0); upgrade it with: kf migrate -f ${file}\n`);
    }
  } else if (ensureStorage(f)) {
    // A v2 flower from before storage keys (L2): give it a keyring now.
    saveFlower(f, file, pass);
    process.stderr.write(`kf: note: added a storage key to ${file}; new files are sealed under it and survive growth\n`);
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
// binary-safe file envelope
// ---------------------------------------------------------------------------
// Layout:  "KFLW" | version(1) | u32be(headerLen) | header(JSON utf8) | body
//   version 1 (suite v1): body = nonce(12) | tag(16) | ct, key from the flower's
//     ROOT; header is diagnostics only and NOT authenticated.
//   version 2 (suite v2), header has `keyId` (current default, L2):
//     body = fileSalt(32) | nonce(12) | tag(16) | ct, sealed under the flower's
//     STABLE storage key (storage.mjs) — survives any amount of growth.
//   version 2 without `keyId` (pre-L2, or explicit `--epoch`):
//     body as v1, key from the ratcheting root (locked out by `kf grow`).
//   In version 2, everything before the body is AES-GCM AAD, so neither the
//   suite marker nor the key id can be swapped.
// Root-sealed files (v1, pre-L2 v2, `--epoch`) open until the flower grows past
// them; `kf reseal` moves them onto the current storage key.

const MAGIC = Buffer.from("KFLW", "binary");

function headerPrefix(version, headerObj) {
  const header = Buffer.from(JSON.stringify(headerObj), "utf8");
  const hlen = Buffer.alloc(4); hlen.writeUInt32BE(header.length, 0);
  return Buffer.concat([MAGIC, Buffer.from([version]), hlen, header]);
}

function sealFile(flower, plainBuf, { epoch = false } = {}) {
  const s = getSuite(flower.suite);
  if (s.id === 1) { // legacy: root-derived key, unauthenticated header
    const nonce = randomBytes(12);
    const prefix = headerPrefix(1, { label: flower.label, generation: flower.generation });
    const { ciphertext, tag } = seal(s, messageKey(flower, nonce), nonce, plainBuf);
    return Buffer.concat([prefix, nonce, tag, ciphertext]);
  }
  if (epoch) { // explicit epoch-bound (root-sealed): locked out by `kf grow`
    const nonce = randomBytes(12);
    const prefix = headerPrefix(s.id, { suite: s.id, label: flower.label, generation: flower.generation });
    const { ciphertext, tag } = seal(s, messageKey(flower, nonce), nonce, plainBuf, prefix);
    return Buffer.concat([prefix, nonce, tag, ciphertext]);
  }
  const keyId = currentStorageKey(flower).id;
  const prefix = headerPrefix(s.id, { suite: s.id, keyId, label: flower.label, generation: flower.generation });
  const env = storageSeal(flower, plainBuf, prefix);
  if (env.keyId !== keyId) die("internal error: storage key changed while sealing");
  return Buffer.concat([prefix, env.fileSalt, env.nonce, env.tag, env.ciphertext]);
}

// Parse a sealed file without opening it (used by open and by `kf reseal`).
function parseSealed(buf) {
  if (buf.length < MAGIC.length + 5 || !buf.subarray(0, MAGIC.length).equals(MAGIC)) die("not a KEYflower file (bad magic)");
  const version = buf[MAGIC.length];
  if (version !== 1 && version !== 2) die(`unsupported KEYflower file version ${version} (this build reads 1 and 2)`);
  let p = MAGIC.length + 1;
  const hlen = buf.readUInt32BE(p); p += 4;
  let header;
  try { header = JSON.parse(buf.subarray(p, p + hlen).toString("utf8")); } catch { die("corrupt KEYflower file header"); }
  p += hlen;
  if (version === 2 && header.suite !== 2) die("file header suite does not match its version byte");
  const prefix = buf.subarray(0, p);
  const keyId = version === 2 && typeof header.keyId === "string" ? header.keyId : null;
  let fileSalt = null;
  if (keyId) { fileSalt = buf.subarray(p, p + 32); p += 32; }
  const nonce = buf.subarray(p, p + 12); p += 12;
  const tag = buf.subarray(p, p + 16); p += 16;
  return { version, header, prefix, keyId, fileSalt, nonce, tag, ct: buf.subarray(p) };
}

function openFile(flower, buf) {
  const { version, header, prefix, keyId, fileSalt, nonce, tag, ct } = parseSealed(buf);
  let s;
  try { s = getSuite(version); } catch (e) { die(e.message); }
  if (keyId) {
    if (!getSuite(flower.suite).cnsa2 || !storageKeyById(flower, keyId)) {
      die(`cannot decrypt — sealed under storage key ${keyId}, which isn't on this flower's keyring (wrong flower, or the key was pruned)`);
    }
    try { return storageOpen(flower, { keyId, fileSalt, nonce, ciphertext: ct, tag }, prefix); }
    catch { die("cannot decrypt — the file was tampered with or is corrupt"); }
  }
  const key = messageKey(flower, nonce, s.id);
  try { return open(s, key, nonce, ct, tag, version === 1 ? null : prefix); }
  catch {
    const hint = header.generation !== flower.generation
      ? ` — sealed at generation ${header.generation} under the flower's root, and your flower is at ${flower.generation}; forward secrecy means a flower grown past a root-sealed file can no longer open it (default v2 files use the storage key and survive growth)`
      : " — wrong flower, or the file was tampered with";
    die(`cannot decrypt${hint}`);
  }
}

// ---------------------------------------------------------------------------
// arg parsing (tiny; subcommand first, then flags + positionals)
// ---------------------------------------------------------------------------

function parse(argv) {
  const opts = {}, pos = [], extra = [];
  const alias = { f: "file", o: "out", n: "num", l: "label", s: "session", h: "help" };
  const boolFlags = new Set([
    "force", "hybrid", "help", "no-reconnect", "json", "strict", "epoch", "bind",
    "tls", "tls-request-cert", "tls-insecure",
  ]);
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    if (a === "--") { extra.push(...argv.slice(i + 1)); break; }
    if (a === "-h") { opts.help = true; continue; }
    if (a.startsWith("--")) {
      const k = a.slice(2);
      if (boolFlags.has(k)) { opts[k] = true; continue; }
      opts[k] = argv[++i];
      continue;
    }
    if (a.startsWith("-") && a.length === 2) {
      const k = alias[a[1]] || a[1];
      if (boolFlags.has(k)) { opts[k] = true; continue; }
      opts[k] = argv[++i];
      continue;
    }
    pos.push(a);
  }
  return { opts, pos, extra };
}

function parseOptionalInt(val, name, fallback, { min = 0 } = {}) {
  if (val == null) return fallback;
  const n = Number(val);
  if (!Number.isInteger(n) || n < min) die(`${name} must be an integer >= ${min}`);
  return n;
}

function readTlsOptions(opts, isServer) {
  const wantsTls = !!(
    opts.tls || opts["tls-cert"] || opts["tls-key"] || opts["tls-ca"]
    || opts["tls-servername"] || opts["tls-request-cert"] || opts["tls-insecure"]
  );
  if (!wantsTls) return null;
  const tlsOpts = {};
  try {
    if (opts["tls-cert"]) tlsOpts.cert = readFileSync(opts["tls-cert"]);
    if (opts["tls-key"]) tlsOpts.key = readFileSync(opts["tls-key"]);
    if (opts["tls-ca"]) tlsOpts.ca = readFileSync(opts["tls-ca"]);
  } catch (e) {
    die(`cannot read TLS PEM file: ${e?.message || String(e)}`);
  }
  if (isServer) {
    if (!tlsOpts.cert || !tlsOpts.key) {
      die("server outer TLS requires both --tls-cert <file> and --tls-key <file>");
    }
    if (opts["tls-request-cert"]) {
      tlsOpts.requestCert = true;
      tlsOpts.rejectUnauthorized = !opts["tls-insecure"];
    }
  } else {
    if (opts["tls-servername"]) tlsOpts.servername = opts["tls-servername"];
    if (opts["tls-insecure"]) tlsOpts.rejectUnauthorized = false;
  }
  return tlsOpts;
}

// Extract a signed prekey bundle from either a standalone invite JSON or a
// signed pollen grain exported via `kf pollen --prekey`.
function loadInviteObject(invitePath, suiteId) {
  let raw;
  try { raw = JSON.parse(readFileSync(invitePath, "utf8")); }
  catch { die(`cannot read invite at ${invitePath}`); }
  if (raw && typeof raw === "object" && raw.genome && raw.prekey && typeof raw.prekey === "object") {
    const s = getSuite(suiteId);
    if (s.sig && !verifyPollen(raw)) die(`pollen invite at ${invitePath} has an invalid signature`);
    return raw.prekey;
  }
  return raw;
}

function openOrInitTunnel({
  role,
  flower,
  sessionFile,
  passphrase,
  invitePath,
  expect,
  hybrid,
  force,
  maxFrameBytes,
  padBucket = DEFAULT_PAD_BUCKET,
  label,
}) {
  const ckptFile = `${sessionFile}.ckpt`;
  const hasExisting = !force && (existsSync(sessionFile) || existsSync(ckptFile));

  let actor;
  if (hasExisting) {
    try {
      actor = openTunnelSession({
        sessionFile,
        passphrase,
        persist: "every",
        maxFrameBytes,
      });
    } catch (e) {
      die(`cannot open tunnel session at ${sessionFile}: ${e?.message || String(e)}`);
    }
    note(true, `[${label}] resumed ${role} session from ${existsSync(ckptFile) ? ckptFile : sessionFile}`);
  } else if (role === "responder") {
    let created;
    try {
      created = createResponderBridgeSession({
        flower,
        hybrid: !!hybrid,
        sessionFile,
        passphrase,
        persist: "every",
        maxFrameBytes,
      });
    } catch (e) {
      die(e?.message || String(e));
    }
    actor = created.actor;
    const outInvite = invitePath || `${sessionFile}.invite.json`;
    writeAtomic(outInvite, JSON.stringify(created.invite, null, 2), 0o644);
    note(true, `[${label}] responder session ready (${getSuite(created.suite).label}${created.hybrid ? ", hybrid" : ""}) → ${sessionFile}`);
    note(true, `[${label}] signed invite → ${outInvite}`);
    if (created.fingerprint) {
      note(true, `[${label}] your identity fingerprint: ${created.fingerprint} (share out-of-band for --expect)`);
    }
  } else {
    if (!invitePath) die(`${label} requires --invite <responder-invite.json> when starting a new session`);
    const invite = loadInviteObject(invitePath, flower.suite);
    let created;
    try {
      created = createInitiatorBridgeSession({
        flower,
        invite,
        expectPeerFingerprint: expect ?? null,
        sessionFile,
        passphrase,
        persist: "every",
        maxFrameBytes,
      });
    } catch (e) {
      die(e?.message || String(e));
    }
    actor = created.actor;
    note(true, `[${label}] initiator session ready (${getSuite(created.suite).label}${created.hybrid ? ", hybrid" : ""}) → ${sessionFile}`);
    if (created.peerFingerprint && expect == null) {
      note(true, `[${label}] WARNING: invite signed by ${created.peerFingerprint} — pin it out-of-band with --expect`);
    }
  }

  const reliable = createReliableSession({
    actor,
    role,
    flower,
    expectPeerFingerprint: expect ?? null,
    maxFrameBytes,
    padBucket,
  });

  return { actor, reliable };
}

const USAGE = `🌼 KEYflower — grow a post-quantum symmetric keystore like a flower

  kf plant [--label NAME] [--grow N] [--bind] [--provider tpm2|mock] [--recovery FILE] [-f FILE] [--force]
                                                            plant & press a new flower (--bind locks to device hardware)
  kf info  [-f FILE]                                        show label, generation, identity, storage & binding
  kf bind  [--provider tpm2|mock] [--recovery FILE] [--force] [-f FILE]
                                                            bind an existing v2 flower to device hardware (L4)
  kf unbind [-f FILE]                                       remove hardware binding (requires the bound device)
  kf grow  [-n N] [--task NAME] [--tenant NAME] [--retire-session FILE] [-f FILE]
                                                            ratchet root forward N generations (locks out
                                                            --epoch / v1 root-sealed files; storage-key
                                                            files stay readable; optionally scrubs and
                                                            removes retired tunnel session/ckpt files)
  kf encrypt <in> [--epoch] [-o OUT] [-f FILE]              seal a file under the stable storage key
                                                            (--epoch binds to the ratcheting root instead)
  kf decrypt <in> [-o OUT] [-f FILE]                        open a sealed file
      (<in> or -o may be "-" for stdin/stdout; piping needs KEYFLOWER_PASSPHRASE)
  kf pollen [--prekey BUNDLE.json] [-o OUT.json | -o -] [-f FILE]
                                                            export this flower's pollen (-o - streams to stdout;
                                                            --prekey embeds a signed prekey bundle in the grain)
  kf pollinate --peer PEER.json|- [--own OWN.json] [--expect FPR] [-f FILE]
                                                            agree a shared root (no DH); --peer - reads stdin,
                                                            --expect pins the peer's identity fingerprint
  kf passwd [-f FILE]                                       re-wrap under a new passphrase
  kf migrate [-f FILE]                                      upgrade a v1 flower to suite v2 (CNSA 2.0)
  kf reseal <file.kf>... [-o OUT] [-f FILE]                 re-encrypt sealed files under the current storage key
  kf storage [list|rotate|prune --force] [-f FILE]          manage the stable storage keys files are sealed under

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

  kf tunnel listen --listen <unix:///path|tcp://host:port> [-f FILE] [-s SESSION]
        [--invite OUT.json] [--expect FPR] [--hybrid] [--framing line|length]
        [--pad-bucket BYTES] [--idle-ms MS] [--max-frame BYTES] [--json]
        [--no-reconnect] [--strict] [--force]
        [--tls --tls-cert PEM --tls-key PEM [--tls-ca PEM --tls-request-cert]]
                                                            listen for a ratcheted line tunnel (stdio <-> net)
  kf tunnel connect --connect <unix:///path|tcp://host:port> [-f FILE] [-s SESSION]
        [--invite PEER.json] [--expect FPR] [--framing line|length] [--pad-bucket BYTES]
        [--idle-ms MS] [--max-frame BYTES] [--json] [--no-reconnect] [--force]
        [--tls [--tls-ca PEM] [--tls-cert PEM --tls-key PEM] [--tls-servername HOST]]
                                                            connect to a ratcheted line tunnel (stdio <-> net)

  kf mcp serve --listen <unix:///path|tcp://host:port> [-f FILE] [-s SESSION]
        [--invite OUT.json] [--expect FPR] [--policy POLICY.json] [--hybrid]
        [--framing line|length] [--pad-bucket BYTES] [--idle-ms MS] [--max-frame BYTES]
        [--no-reconnect] [--strict] [--force] [--tls ...] -- <mcp-server-cmd> [args...]
                                                            expose a stdio MCP server over a PQ ratchet tunnel
                                                            (--policy enforces deny-by-default tool/resource
                                                            authorization keyed off --expect identity)
  kf mcp connect --connect <unix:///path|tcp://host:port> [-f FILE] [-s SESSION]
        [--invite PEER.json] [--expect FPR] [--policy POLICY.json] [--framing line|length]
        [--pad-bucket BYTES] [--idle-ms MS] [--max-frame BYTES] [--no-reconnect]
        [--force] [--tls ...]
                                                            connect an MCP host's stdio to a remote kf mcp serve

Default flower file:   ${DEFAULT_FILE}  (override with -f)
Default chat session:  ${DEFAULT_SESSION}  (override with -s)
Passphrase: prompted with no echo, or via KEYFLOWER_PASSPHRASE.
Chat and tunnel sessions need two flowers that have already pollinated (shared root);
a v2 responder signs its prekey invite with its ML-DSA-87 identity and the initiator
verifies it (--expect pins the fingerprint). Diagnostics go to stderr; stdout stays clean.
Honesty: the ratchet (ratchet.mjs) is NOT an audited protocol, stock Node 24 has no
FIPS 140-3 validated module, and wire headers/lengths expose metadata unless --pad-bucket
is enabled (which quantizes plaintext length only; headers/timing stay visible).
Pre-production prerequisites: see tunnel/PRODUCTION-GATES.md and tunnel/README.md.`;

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

async function runNetListenerCmd({
  isMcp,
  opts,
  pos,
  extra,
  file,
  sessionFile,
}) {
  const label = isMcp ? "mcp-serve" : "tunnel-listen";
  if (opts.help) { console.log(USAGE); return; }
  if (!opts.listen) die(`${isMcp ? "mcp serve" : "tunnel listen"} needs --listen <unix:///path.sock | tcp://host:port>`);
  let mcpCmd = null, mcpArgs = [];
  if (isMcp) {
    const cmdParts = extra.length > 0 ? extra : pos.slice(1);
    if (cmdParts.length === 0) die("mcp serve needs a server command after -- (e.g. kf mcp serve --listen ... -- node server.mjs)");
    mcpCmd = cmdParts[0];
    mcpArgs = cmdParts.slice(1);
  }
  const framing = opts.framing || DEFAULT_FRAMING;
  const maxFrameBytes = parseOptionalInt(opts["max-frame"], "--max-frame", DEFAULT_MAX_FRAME_BYTES, { min: 1024 });
  const idleTimeoutMs = parseOptionalInt(opts["idle-ms"], "--idle-ms", DEFAULT_IDLE_TIMEOUT_MS, { min: 0 });
  const rawPadBucket = parseOptionalInt(opts["pad-bucket"], "--pad-bucket", DEFAULT_PAD_BUCKET, { min: 0 });
  let padBucket;
  try { padBucket = validatePadBucket(rawPadBucket); } catch (e) { die(e?.message || String(e)); }
  let policy = null;
  if (opts.policy) {
    if (!isMcp) die("--policy is supported on kf mcp serve|connect");
    if (!opts.expect) {
      die("--policy requires --expect <peer-fingerprint> so authorization is bound to a verified ML-DSA-87 identity");
    }
    try { policy = loadPolicyFile(opts.policy); } catch (e) { die(e?.message || String(e)); }
  }
  const tlsOpts = readTlsOptions(opts, true);
  const reconnectable = !opts["no-reconnect"];
  const abortOnDecryptError = !!opts.strict;

  const pass = await promptHidden("Passphrase: ");
  const flower = loadFlower(file, pass);

  const { reliable } = openOrInitTunnel({
    role: "responder",
    flower,
    sessionFile,
    passphrase: pass,
    invitePath: opts.invite || null,
    expect: opts.expect ?? null,
    hybrid: !!opts.hybrid,
    force: !!opts.force,
    maxFrameBytes,
    padBucket,
    label,
  });

  let bound = null;
  const commonBridgeOpts = {
    reliable,
    label,
    maxFrameBytes,
    validateJson: isMcp ? true : !!opts.json,
    abortOnDecryptError,
    reconnectable,
    closeTransportOnPlainEnd: isMcp ? true : !reconnectable,
    closePlainOnTransportEnd: !reconnectable,
    closeActorOnExit: true,
    policy,
    peerFingerprint: opts.expect ?? null,
    stderr: process.stderr,
    onError: (err, where) => {
      if (where === "inbound") bound?.rejectActiveConnection(err);
    },
  };

  const bridge = isMcp
    ? startReliableResponderBridge({
        ...commonBridgeOpts,
        command: mcpCmd,
        args: mcpArgs,
      })
    : startReliableStreamBridge({
        ...commonBridgeOpts,
        plainIn: process.stdin,
        plainOut: process.stdout,
      });

  bound = bindBridgeToListener(bridge, {
    endpoint: opts.listen,
    framing,
    maxFrameBytes,
    idleTimeoutMs,
    tls: tlsOpts,
    label,
    stderr: process.stderr,
  });

  let shuttingDown = false;
  const onSignal = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    note(true, `[${label}] shutting down`);
    bound.listener.close().catch(() => {});
    bridge.shutdown().catch(() => {});
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  try {
    const { endpoint: boundEp } = await bound.listener.listen();
    note(true, `[${label}] listening on ${formatEndpoint(boundEp)} (framing=${framing}${padBucket ? `, pad-bucket=${padBucket}` : ""}${policy ? ", policy=deny-by-default" : ""}${tlsOpts ? ", outer-tls" : ""})`);
    await bridge.done;
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    await bound.listener.close().catch(() => {});
  }
}

async function runNetClientCmd({
  isMcp,
  opts,
  file,
  sessionFile,
}) {
  const label = isMcp ? "mcp-connect" : "tunnel-connect";
  if (opts.help) { console.log(USAGE); return; }
  if (!opts.connect) die(`${isMcp ? "mcp connect" : "tunnel connect"} needs --connect <unix:///path.sock | tcp://host:port>`);
  const framing = opts.framing || DEFAULT_FRAMING;
  const maxFrameBytes = parseOptionalInt(opts["max-frame"], "--max-frame", DEFAULT_MAX_FRAME_BYTES, { min: 1024 });
  const idleTimeoutMs = parseOptionalInt(opts["idle-ms"], "--idle-ms", DEFAULT_IDLE_TIMEOUT_MS, { min: 0 });
  const rawPadBucket = parseOptionalInt(opts["pad-bucket"], "--pad-bucket", DEFAULT_PAD_BUCKET, { min: 0 });
  let padBucket;
  try { padBucket = validatePadBucket(rawPadBucket); } catch (e) { die(e?.message || String(e)); }
  let policy = null;
  if (opts.policy) {
    if (!isMcp) die("--policy is supported on kf mcp serve|connect");
    if (!opts.expect) {
      die("--policy requires --expect <peer-fingerprint> so authorization is bound to a verified ML-DSA-87 identity");
    }
    try { policy = loadPolicyFile(opts.policy); } catch (e) { die(e?.message || String(e)); }
  }
  const tlsOpts = readTlsOptions(opts, false);
  const reconnect = !opts["no-reconnect"];

  const pass = await promptHidden("Passphrase: ");
  const flower = loadFlower(file, pass);

  const { reliable } = openOrInitTunnel({
    role: "initiator",
    flower,
    sessionFile,
    passphrase: pass,
    invitePath: opts.invite || null,
    expect: opts.expect ?? null,
    hybrid: false,
    force: !!opts.force,
    maxFrameBytes,
    padBucket,
    label,
  });

  // Pause stdin until the first socket attaches so piped input cannot hit EOF
  // before the transport is ready.
  process.stdin.pause();

  let bridge = null;
  let bound = null;
  let resolveFirstConnect = null;
  const firstConnectPromise = new Promise((resolve) => { resolveFirstConnect = resolve; });

  const clientWrapper = {
    attachTransport(nextIn, nextOut) {
      if (bridge) return bridge.attachTransport(nextIn, nextOut);
      resolveFirstConnect?.({ in: nextIn, out: nextOut });
      resolveFirstConnect = null;
      return Promise.resolve();
    },
  };

  bound = bindBridgeToClient(clientWrapper, {
    endpoint: opts.connect,
    framing,
    maxFrameBytes,
    idleTimeoutMs,
    tls: tlsOpts,
    reconnect,
    label,
    stderr: process.stderr,
  });

  let shuttingDown = false;
  const onSignal = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    note(true, `[${label}] shutting down`);
    bound.client.close();
    bridge?.shutdown().catch(() => {});
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  try {
    const initialConn = await bound.client.connect();
    const first = initialConn || await firstConnectPromise;
    note(true, `[${label}] connected to ${formatEndpoint(bound.client.endpoint())} (framing=${framing}${padBucket ? `, pad-bucket=${padBucket}` : ""}${policy ? ", policy=deny-by-default" : ""}${tlsOpts ? ", outer-tls" : ""})`);

    const commonBridgeOpts = {
      reliable,
      transportIn: first.in,
      transportOut: first.out,
      label,
      maxFrameBytes,
      validateJson: isMcp ? true : !!opts.json,
      abortOnDecryptError: true,
      reconnectable: reconnect,
      closeTransportOnPlainEnd: true,
      closePlainOnTransportEnd: !reconnect,
      closeActorOnExit: true,
      policy,
      peerFingerprint: opts.expect ?? null,
      stderr: process.stderr,
      onError: (err, where) => {
        if (where === "inbound") {
          bound.rejectActiveConnection(err);
          bound.client.close();
        }
      },
    };

    bridge = isMcp
      ? startReliableHostBridge({
          ...commonBridgeOpts,
          hostIn: process.stdin,
          hostOut: process.stdout,
        })
      : startReliableStreamBridge({
          ...commonBridgeOpts,
          plainIn: process.stdin,
          plainOut: process.stdout,
        });

    process.stdin.resume();
    await bridge.done;
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    bound.client.close();
  }
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { opts, pos, extra } = parse(rest);
  const file = opts.file || DEFAULT_FILE;

  switch (cmd) {
    case undefined: case "help": case "-h": case "--help":
      console.log(USAGE); return;

    case "plant": {
      if (existsSync(file) && !opts.force) die(`${file} already exists (use --force to replace)`);
      if (opts.recovery && !opts.bind) die("--recovery only applies with --bind");
      if (opts.provider && !opts.bind) die("--provider only applies with --bind");
      if (opts.recovery && existsSync(opts.recovery) && !opts.force) {
        die(`recovery file ${opts.recovery} already exists (use --force to replace)`);
      }
      const label = opts.label || "flower";
      const n = Number(opts.grow ?? 0);
      const pass = await newPassphrase();
      const flower = plant({ label });
      if (n > 0) grow(flower, [], n);
      let boundInfo = null;
      if (opts.bind) {
        try { boundInfo = bindFlower(flower, { provider: opts.provider || defaultProviderId() }); }
        catch (e) { die(e?.message || String(e)); }
      }
      if (opts.recovery) {
        saveFlower(flower, opts.recovery, pass, { hw: false });
      }
      saveFlower(flower, file, pass);
      ok(`planted "${label}" at generation ${flower.generation} → ${file}${boundInfo ? ` (bound to ${boundInfo.provider})` : ""}`);
      if (boundInfo) {
        if (!boundInfo.hardwareBound) {
          note(true, `WARNING: provider "${boundInfo.provider}" is a SOFTWARE MOCK (not hardware-bound; for testing only)`);
        }
        if (opts.recovery) {
          ok(`offline recovery copy (passphrase-only, NOT device-bound) → ${opts.recovery} (store offline)`);
        } else {
          note(true, "note: no recovery copy written; losing this device loses access to this flower (pass --recovery <file> to export an offline backup)");
        }
      }
      return;
    }

    case "info": {
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      const fp = identityFingerprint(f);
      console.log(`label:      ${f.label}\nsuite:      ${getSuite(f.suite).label}\ngeneration: ${f.generation}\nseed:       ${f.seed}\n` +
        `identity:   ${fp ?? "none (v1 flowers have no identity; run kf migrate)"}\n` +
        `storage:    ${getSuite(f.suite).cnsa2 ? storageLine(cryptoperiodStatus(f)) : "none (v1 files are sealed under the root)"}\n` +
        `bound to:   ${formatBindingInfo(f.hw)}\nfile:       ${file}`);
      return;
    }

    case "bind": {
      if (opts.recovery && existsSync(opts.recovery) && !opts.force) {
        die(`recovery file ${opts.recovery} already exists (use --force to replace)`);
      }
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      let boundInfo;
      try { boundInfo = bindFlower(f, { provider: opts.provider || defaultProviderId() }); }
      catch (e) { die(e?.message || String(e)); }
      if (opts.recovery) {
        saveFlower(f, opts.recovery, pass, { hw: false });
      }
      saveFlower(f, file, pass);
      ok(`bound "${f.label}" to ${boundInfo.provider} → ${file}`);
      if (!boundInfo.hardwareBound) {
        note(true, `WARNING: provider "${boundInfo.provider}" is a SOFTWARE MOCK (not hardware-bound; for testing only)`);
      }
      if (opts.recovery) {
        ok(`offline recovery copy (passphrase-only, NOT device-bound) → ${opts.recovery} (store offline)`);
      } else {
        note(true, "note: no recovery copy written; losing this device loses access to this flower (pass --recovery <file> to export an offline backup)");
      }
      return;
    }

    case "unbind": {
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      if (!isHardwareBound(f)) die(`${file} is not hardware-bound`);
      let prev;
      try { prev = unbindFlower(f); }
      catch (e) { die(e?.message || String(e)); }
      saveFlower(f, file, pass);
      ok(`unbound "${f.label}" from ${prev.provider} → ${file} (now passphrase-only; usable on any machine with the passphrase)`);
      return;
    }

    case "grow": {
      const hasEpochOpts = !!(opts.task || opts.tenant || opts["retire-session"]);
      const n = opts.num != null ? Number(opts.num) : (hasEpochOpts ? 1 : NaN);
      if (!Number.isInteger(n) || n <= 0) die("grow needs -n <positive integer> (or --task/--tenant/--retire-session)");
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      const retireSessions = opts["retire-session"]
        ? String(opts["retire-session"]).split(",").map((s) => s.trim()).filter(Boolean)
        : [];
      let res;
      if (hasEpochOpts) {
        try {
          res = rotateTaskEpoch(f, {
            generations: n,
            task: opts.task ?? null,
            tenant: opts.tenant ?? null,
            retireSessions,
          });
        } catch (e) {
          die(e?.message || String(e));
        }
      } else {
        const was = f.generation;
        grow(f, [], n);
        res = { fromGeneration: was, toGeneration: f.generation, task: null, tenant: null, retiredFiles: [] };
      }
      saveFlower(f, file, pass);
      const ctxParts = [];
      if (res.tenant) ctxParts.push(`tenant=${res.tenant}`);
      if (res.task) ctxParts.push(`task=${res.task}`);
      const ctxNote = ctxParts.length ? ` [${ctxParts.join(", ")}]` : "";
      const retiredNote = res.retiredFiles.length
        ? `; retired ${res.retiredFiles.length} session file(s)`
        : "";
      ok(getSuite(f.suite).cnsa2
        ? `grew "${f.label}" ${res.fromGeneration} → ${res.toGeneration}${ctxNote}${retiredNote} (storage-key files are unaffected; any --epoch or v1 root-sealed files can no longer be opened)`
        : `grew "${f.label}" ${res.fromGeneration} → ${res.toGeneration}${ctxNote}${retiredNote} (older sealed files can no longer be opened)`);
      return;
    }

    case "encrypt": {
      const src = pos[0]; if (!src) die("encrypt needs an input file (use - for stdin)");
      const toStdout = opts.out === "-" || (src === "-" && !opts.out);
      const out = toStdout ? null : (opts.out || `${src}.kf`);
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      const epoch = !!opts.epoch;
      writeOutput(out, sealFile(f, readInput(src), { epoch }));
      note(toStdout, `sealed ${srcName(src)} → ${out ?? "stdout"} (${epoch || !getSuite(f.suite).cnsa2 ? `epoch/root generation ${f.generation}` : `storage key ${currentStorageKey(f).id}`})`);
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
      let prekeyOpt;
      if (opts.prekey) {
        try { prekeyOpt = JSON.parse(readFileSync(opts.prekey, "utf8")); }
        catch { die(`cannot read prekey bundle at ${opts.prekey}`); }
      }
      // `-o -` streams the grain to stdout (single-line JSON, newline-terminated)
      // so it can be piped into another tool or `kf pollinate --peer -`; status and
      // fingerprint then go to stderr to keep the pipe clean. Default (no -o) still
      // pretty-prints to stdout. Pollen is the shared SECRET (whoever holds both
      // grains has the root): a real file is written 0600, handed over out-of-band.
      const toStdout = opts.out == null || opts.out === "-";
      const grainObj = prekeyOpt !== undefined ? pollen(f, { prekey: prekeyOpt }) : pollen(f);
      const grain = JSON.stringify(grainObj, null, toStdout && opts.out === "-" ? 0 : 2);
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
      let own = null;
      if (opts.own) {
        try { own = JSON.parse(readFileSync(opts.own, "utf8")); }
        catch { die(`cannot read own pollen at ${opts.own}`); }
      }
      const peerFp = identityFingerprint(peer);
      try { pollinate(f, own ?? pollen(f), peer, { expectPeerFingerprint: opts.expect }); }
      catch (e) { die(e.message); }
      saveFlower(f, file, pass);
      ok(`pollinated "${f.label}" with ${srcName(opts.peer)} — both sides now share a root` +
        (getSuite(f.suite).cnsa2 ? ` and storage key ${currentStorageKey(f).id}: files either of you seals from now on open on both` : " (exchange pollen BEFORE either grows)"));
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
        const { version, keyId } = parseSealed(buf);
        const current = getSuite(f.suite).cnsa2 ? currentStorageKey(f).id : null;
        const upToDate = version === f.suite && (version === 1 || keyId === current);
        if (upToDate && !opts.out) { ok(`${src} is already suite v${version}${keyId ? " under the current storage key" : ""}, left as is`); continue; }
        const resealed = sealFile(f, openFile(f, buf)); // dies if it can't open (e.g. grown past it)
        const out = opts.out ?? src;
        // Crash-safe in-place rewrite, preserving the source file's mode.
        writeAtomic(out, resealed, statSync(src).mode & 0o777);
        ok(`resealed ${src} v${version}${keyId ? ` (key ${keyId})` : " (root-sealed)"} → v${f.suite}${current ? ` (key ${current})` : ""}${out === src ? "" : ` → ${out}`}`);
      }
      return;
    }

    case "storage": {
      const sub = pos[0] ?? "list";
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      if (!getSuite(f.suite).cnsa2) die("storage keys need a CNSA 2.0 flower (kf migrate first)");
      if (sub === "list") {
        for (const k of f.storage.keys) {
          const status = k.id === f.storage.current ? storageLine(cryptoperiodStatus(f)) : `retired ${new Date(k.retired).toISOString().slice(0, 10)}`;
          console.log(`${k.id === f.storage.current ? "*" : " "} ${k.id}  created ${new Date(k.created).toISOString().slice(0, 10)}  ${status}`);
        }
        return;
      }
      if (sub === "rotate") {
        const r = rotateStorageKey(f);
        saveFlower(f, file, pass);
        ok(`new storage key ${r.current}; ${r.retired} retired (its files still open — kf reseal them, then kf storage prune --force)`);
        return;
      }
      if (sub === "prune") {
        if (!opts.force) die("prune deletes retired storage keys; files still sealed under them become unreadable. Reseal first, then re-run with --force");
        const n = pruneRetiredKeys(f);
        saveFlower(f, file, pass);
        ok(`pruned ${n} retired storage key(s)`);
        return;
      }
      die(`unknown storage command "${sub}" (list, rotate, prune)`);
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
            const inv = loadInviteObject(opts.invite, f.suite);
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

    case "tunnel": {
      const sub = pos[0];
      const sessionFile = opts.session || DEFAULT_SESSION;
      if (opts.help || !sub || sub === "help") { console.log(USAGE); return; }
      switch (sub) {
        case "listen":
          await runNetListenerCmd({ isMcp: false, opts, pos, extra, file, sessionFile });
          return;
        case "connect":
          await runNetClientCmd({ isMcp: false, opts, file, sessionFile });
          return;
        default:
          die(`unknown tunnel subcommand "${sub}" (try: kf tunnel listen|connect)`);
      }
    }

    case "mcp": {
      const sub = pos[0];
      const sessionFile = opts.session || DEFAULT_SESSION;
      if (opts.help || !sub || sub === "help") { console.log(USAGE); return; }
      switch (sub) {
        case "serve":
          await runNetListenerCmd({ isMcp: true, opts, pos, extra, file, sessionFile });
          return;
        case "connect":
          await runNetClientCmd({ isMcp: true, opts, file, sessionFile });
          return;
        default:
          die(`unknown mcp subcommand "${sub}" (try: kf mcp serve|connect)`);
      }
    }

    default:
      die(`unknown command "${cmd}" (try: kf help)`);
  }
}

main().catch((e) => die(e?.message || String(e)));
