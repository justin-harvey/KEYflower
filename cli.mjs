#!/usr/bin/env node
// KEYflower CLI — grow, tend, and encrypt with a flower from the terminal.
//
//   kf plant [--label NAME] [--grow N] [--bind] [--provider P] [--recovery FILE] [-f FILE] [--force]
//   kf info  [-f FILE]
//   kf view  [--json] [-f FILE]
//   kf bind  [--provider P] [--recovery FILE] [--force] [-f FILE]
//   kf unbind [-f FILE]
//   kf grow  [-n N] [--task NAME] [--tenant NAME] [--retire-session FILE] [-f FILE]
//   kf encrypt <in> [--epoch] [-o OUT] [-f FILE]
//   kf decrypt <in> [-o OUT] [-f FILE]
//   kf pollen [--prekey BUNDLE.json] [-o OUT.json | -o -] [-f FILE]
//   kf pollinate --peer PEER.json|- --expect FPR|@alias [--own OWN.json] [-f FILE]
//   kf id [export|inspect|sign|verify|challenge|prove|verify-proof|trust|list|untrust|revoke|rotate|verify-rotation|crl] ...
//   kf passwd [-f FILE]
//   kf migrate [-f FILE]
//   kf reseal <file.kf>... [-o OUT] [-f FILE]
//   kf storage [list|rotate|prune --force] [-f FILE]
//   kf bouquet hide|reveal|capacity|key|serve|log|pack ...
//   kf live prekey [-o OUT.prekey] [--pollen OUT.json|-] [--bundle OUT.json] [--force] [-f FILE]
//   kf live [--interval MS] [--ticks N] [--migrations N] [--repl] [--json]
//           [--peer PEER.json --inbox DIR --outbox DIR --expect FPR|@alias [--prekey FILE]
//            [--migrate-ms MS] [--poll-ms MS] [--resend-after N]] [-f FILE]
//   kf garden [init|plant|passwd|link|wire|policy|status|list|view|rotate|retire|live] [-d DIR]
//   kf chat [start|send|recv|live] ...
//   kf tunnel [listen|connect] ...
//   kf mcp [serve|connect] ...
//   kf pair --relay <ws[s]://...> --room <ID|auto> --role initiator|responder --expect <FPR|@alias> ...
//   kf relay serve [--listen <host:port>] ...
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
  readFileSync, writeFileSync, existsSync, statSync, createReadStream, unlinkSync,
} from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { writeAtomic } from "./src/fs.mjs";
import { createInterface } from "node:readline";
import {
  plant, grow, pollen, pollinate, verifyPollen, messageKey, backup, restore,
  identityFingerprint, viewTag, migrate, bindFlower, unbindFlower, isHardwareBound,
} from "./keyflower.mjs";
import { phenotypeFromTag, wiltingMetrics, buildRenderUrls } from "./site/flowers/lib/phenotype.mjs";
import { formatBindingInfo, defaultProviderId } from "./src/hwkey.mjs";
import { suite as getSuite, randomBytes, seal, open, pubToWire } from "./src/suite.mjs";
import {
  ensureStorage, currentStorageKey, storageKeyById, storageSeal, storageOpen,
  rotateStorageKey, pruneRetiredKeys, cryptoperiodStatus,
} from "./storage.mjs";
import {
  responderPrekey, initInitiator, initResponder, ratchetEncrypt, ratchetDecrypt, prekeyBundle,
} from "./ratchet.mjs";
import { sealSession, openSession, sealPrekey, openPrekey } from "./session.mjs";
import { LivingFlower } from "./living.mjs";
import { Migration, fileDropTransport, isInitiator } from "./migration.mjs";
import {
  initGardenDir, plantInGarden, passwdPlotInGarden, linkInGarden, wireTopologyInGarden,
  linkExternalInGarden, rotatePlotStorageInGarden, retireInGarden,
  inspectGardenDir, openGardenRuntime, loadGardenManifest,
  openGardenTunnelEndpoint, grantGardenPolicy, revokeGardenPolicy,
  syncGardenPolicy, inspectGardenPolicy,
} from "./garden.mjs";
import {
  ID_CARD_MAX_BYTES,
  DETACHED_SIG_KIND,
  DETACHED_SIG_MAX_BYTES,
  DEFAULT_SIGN_CONTEXT,
  ID_CHALLENGE_MAX_BYTES,
  ID_PROOF_MAX_BYTES,
  ID_REVOKE_MAX_BYTES,
  ID_ROTATE_MAX_BYTES,
  REVOCATION_REASONS,
  DEFAULT_REVOCATION_REASON,
  DEFAULT_ROTATE_REASON,
  TRUST_SCOPES,
  exportIdentityCard,
  verifyIdentityCard,
  inspectIdentityCard,
  loadTrustStore,
  saveTrustStore,
  trustPeer,
  rotateTrustedPeer,
  untrustPeer,
  listTrustedPeers,
  resolveExpectTarget,
  signArtifactStream,
  verifyArtifactStream,
  createChallenge,
  proveChallenge,
  verifyChallengeProof,
  createRevocationCert,
  verifyRevocationCert,
  createRotationCert,
  verifyRotationCert,
  loadCrl,
  saveCrl,
  importRevocation,
  getRevocationEntry,
  isFingerprintRevoked,
  listRevocations,
} from "./identity.mjs";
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
import { loadLivePolicyFile, MCP_HANDSHAKE_METHODS } from "./tunnel/mcp-policy.mjs";
import { DEFAULT_PAD_BUCKET, validatePadBucket } from "./tunnel/padding.mjs";
import { rotateTaskEpoch, usedMessageLog } from "./tunnel/lifecycle.mjs";
import { runErc3643, ERC3643_USAGE } from "./agent/erc3643-cli.mjs";
import { runWallet, WALLET_USAGE } from "./agent/wallet-cli.mjs";
import { deriveRelayRoom } from "./handshake.mjs";
import {
  createRelayServer,
  DEFAULT_RELAY_MAX_ROOMS,
  DEFAULT_RELAY_MAX_PEERS_PER_ROOM,
  DEFAULT_RELAY_MAX_CONNS_PER_IP,
  DEFAULT_RELAY_IDLE_TIMEOUT_MS,
} from "./tunnel/relay-server.mjs";
import { createRelayClaimer } from "./tunnel/relay-claim.mjs";
import {
  isRelayEndpoint,
  parseRelayEndpoint,
  formatRelayEndpoint,
  bindBridgeToRelay,
  runOnlineHandshakeOverRelay,
  DEFAULT_HANDSHAKE_TIMEOUT_MS,
} from "./tunnel/relay-transport.mjs";

// ---------------------------------------------------------------------------
// paths & small utilities
// ---------------------------------------------------------------------------

const HOME = process.env.KEYFLOWER_HOME || join(homedir(), ".keyflower");
const DEFAULT_FILE = join(HOME, "default.flower");
const DEFAULT_SESSION = join(HOME, "default.session");
const DEFAULT_GARDEN = join(HOME, "garden");
const DEFAULT_TRUST_STORE = join(HOME, "trusted.json");
const DEFAULT_CRL = join(HOME, "revoked.json");

const die = (msg) => { console.error(`kf: ${msg}`); process.exit(1); };
const ok = (msg) => console.log(`🌼 ${msg}`);

function trustStorePathFor(opts) {
  return resolve(opts["trust-store"] || DEFAULT_TRUST_STORE);
}

function crlPathFor(opts) {
  return resolve(opts.crl || DEFAULT_CRL);
}

function loadCliCrl(opts) {
  const p = crlPathFor(opts);
  // The default list may not exist yet. One you named has to: a missing file would
  // read as "nobody is revoked".
  if (opts.crl && !existsSync(p)) die(`no revocation list at ${p} (--crl)`);
  try { return loadCrl(p); }
  catch (e) { die(e?.message || String(e)); }
}

function cliRevocationChecker(opts) {
  const crl = loadCliCrl(opts);
  return {
    crl,
    isRevoked: (fp) => isFingerprintRevoked(crl, fp),
  };
}

function assertNotRevokedCli(opts, fp, label = "peer identity") {
  if (!fp) return;
  const crl = loadCliCrl(opts);
  const entry = getRevocationEntry(crl, fp);
  if (entry) {
    die(`${label} ${entry.fingerprint} is revoked (${entry.reason}, revokedAt ${entry.revokedAt})`);
  }
}

// Resolve `--expect <FPR | @alias>` with fail-closed canonical scope and CRL checks.
function resolveCliExpect(opts, scope) {
  if (opts.expect == null) return null;
  const { isRevoked } = cliRevocationChecker(opts);
  try {
    return resolveExpectTarget(opts.expect, {
      scope,
      trustStorePath: trustStorePathFor(opts),
      isRevoked,
    });
  } catch (e) {
    die(e?.message || String(e));
  }
}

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

async function newPassphrase(query = "New passphrase: ") {
  // Scripting/test hook: KEYFLOWER_NEW_PASSPHRASE supplies the *new* passphrase
  // non-interactively so `passwd` can be exercised with a different passphrase
  // than the current one (which comes from KEYFLOWER_PASSPHRASE). Checked first
  // so `passwd` under both vars actually re-wraps; `plant` (no NEW set) still
  // falls through to KEYFLOWER_PASSPHRASE.
  if (process.env.KEYFLOWER_NEW_PASSPHRASE != null) return process.env.KEYFLOWER_NEW_PASSPHRASE;
  if (process.env.KEYFLOWER_PASSPHRASE != null) return process.env.KEYFLOWER_PASSPHRASE;
  const a = await promptHidden(query);
  if (!a) die("empty passphrase");
  const b = await promptHidden("Confirm passphrase: ");
  if (a !== b) die("passphrases do not match");
  return a;
}

// Per-plot passphrase env var name (L7 multi-operator isolation), e.g.
// plot "task-a" -> KEYFLOWER_PLOT_PASSPHRASE_TASK_A.
function plotEnvVar(plotName) {
  return `KEYFLOWER_PLOT_PASSPHRASE_${String(plotName).toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`;
}

function promptHiddenStrict(query) {
  return new Promise((resolve) => {
    const stdin = process.stdin;
    if (!stdin.isTTY) die(`no TTY for passphrase (${query.trim()}); set KEYFLOWER_PLOT_PASSPHRASE_<PLOT> or KEYFLOWER_PASSPHRASE`);
    process.stdout.write(query);
    const wasRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    let buf = "";
    const cleanup = () => { stdin.removeListener("data", onData); stdin.setRawMode(wasRaw); stdin.pause(); };
    const onData = (d) => {
      for (const ch of d.toString("utf8")) {
        if (ch === "\r" || ch === "\n" || ch === "\u0004") { cleanup(); process.stdout.write("\n"); return resolve(buf); }
        if (ch === "\u0003") { cleanup(); process.stdout.write("\n"); process.exit(130); }
        if (ch === "\u007f" || ch === "\b") { buf = buf.slice(0, -1); continue; }
        buf += ch;
      }
    };
    stdin.on("data", onData);
  });
}

async function promptPlotPassphrase(plotName, query = null) {
  const envVal = process.env[plotEnvVar(plotName)];
  if (envVal != null && envVal.length > 0) return envVal;
  return promptHidden(query || `Passphrase for plot "${plotName}": `);
}

async function newPlotPassphrase(plotName, { ownPassphrase = false } = {}) {
  const envVal = process.env[plotEnvVar(plotName)];
  if (envVal != null && envVal.length > 0) return envVal;
  if (process.env.KEYFLOWER_NEW_PASSPHRASE != null) return process.env.KEYFLOWER_NEW_PASSPHRASE;
  if (process.env.KEYFLOWER_PASSPHRASE != null) return process.env.KEYFLOWER_PASSPHRASE;
  const a = await promptHiddenStrict(ownPassphrase ? `Plot passphrase for "${plotName}": ` : "New passphrase: ");
  if (!a) die("empty passphrase");
  const b = await promptHiddenStrict("Confirm passphrase: ");
  if (a !== b) die("passphrases do not match");
  return a;
}

// Build a passphrase map `{ garden?, plots }` for multi-plot garden commands
// (`link`, `wire`, `live`). Supports both single shared passphrase (L6) and
// strict per-plot passphrases (L7) with zero shared garden secret.
async function resolveGardenPassphrases(gardenDir, plotNames) {
  let manifest;
  try { manifest = loadGardenManifest(gardenDir); }
  catch (e) { die(e?.message || String(e)); }

  const plots = {};
  const sharedPlots = [];
  for (const name of plotNames) {
    const envVal = process.env[plotEnvVar(name)];
    if (envVal != null && envVal.length > 0) {
      plots[name] = envVal;
    } else if (manifest.plots[name]?.ownPassphrase) {
      plots[name] = await promptHidden(`Passphrase for plot "${name}": `);
    } else {
      sharedPlots.push(name);
    }
  }

  let gardenPass = null;
  if (sharedPlots.length > 0) {
    gardenPass = await promptHidden("Garden passphrase: ");
    for (const name of sharedPlots) plots[name] = gardenPass;
  } else if (process.env.KEYFLOWER_PASSPHRASE != null && plotNames.length === 0) {
    gardenPass = process.env.KEYFLOWER_PASSPHRASE;
  }

  return gardenPass != null ? { garden: gardenPass, plots } : { plots };
}

function parseCsvFlag(val) {
  if (val == null) return null;
  const items = String(val).split(",").map((s) => s.trim()).filter(Boolean);
  return items;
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

function savePrekey(prekey, meta, file, pass) {
  writeAtomic(file, sealPrekey(prekey, meta, pass), 0o600);
}

function loadPrekey(file, pass) {
  let blob;
  try { blob = readFileSync(file, "utf8"); }
  catch { die(`no migration prekey at ${file} (create one with: kf live prekey -o ${file})`); }
  try { return openPrekey(blob.trim(), pass); }
  catch (e) { die(/CNSA-only/.test(e?.message) ? e.message : "wrong passphrase, or the migration prekey file is corrupt"); }
}

const normalizeFpr = (fp) => String(fp).replace(/\s+/g, "").toLowerCase();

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
  const alias = { f: "file", o: "out", n: "num", l: "label", s: "session", h: "help", d: "dir" };
  const boolFlags = new Set([
    "force", "hybrid", "help", "no-reconnect", "json", "strict", "epoch", "bind", "repl", "scrub",
    "tls", "tls-request-cert", "tls-insecure",
    "own-passphrase", "no-garden-policy", "allow-batch", "allow-expired", "prepare", "veto", "watch", "l1", "full", "large", "interactive", "estimate-gas", "allow-unpinned", "remote-relayer", "refresh",
  ]);
  const multiFlags = new Set(["claim", "evidence", "docs"]);
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    if (a === "--") { extra.push(...argv.slice(i + 1)); break; }
    if (a === "-h") { opts.help = true; continue; }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const k = eq === -1 ? a.slice(2) : a.slice(2, eq);
      if (boolFlags.has(k)) {
        if (eq !== -1) die(`--${k} takes no value`);
        opts[k] = true;
        continue;
      }
      // A forgotten value must not read as "option not given".
      const v = eq === -1 ? argv[++i] : a.slice(eq + 1);
      if (v === undefined) die(`--${k} needs a value`);
      if (multiFlags.has(k)) {
        if (!Array.isArray(opts[k])) opts[k] = [];
        opts[k].push(v);
      } else {
        opts[k] = v;
      }
      continue;
    }
    if (a.startsWith("-") && a.length === 2) {
      const k = alias[a[1]] || a[1];
      if (boolFlags.has(k)) { opts[k] = true; continue; }
      opts[k] = argv[++i];
      if (opts[k] === undefined) die(`${a} needs a value`);
      continue;
    }
    if (/^-[a-z]{2,}/i.test(a)) die(`unknown option "${a}" (long options start with two dashes)`);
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

// A revocation has to end a tunnel that is already running, not only stop the next
// one. The list is read again every two seconds; one that can't be read counts as
// a revocation (loadCliCrl stops the command).
function watchRevocation(opts, label, fpr, stop) {
  if (!fpr) return () => {};
  const timer = setInterval(() => {
    if (!isFingerprintRevoked(loadCliCrl(opts), fpr)) return;
    clearInterval(timer);
    note(true, `[${label}] peer ${fpr} was revoked: ${label === "live" ? "stopping" : "closing the tunnel"}`);
    process.exitCode = 1;
    stop();
  }, 2000);
  timer.unref();
  return () => clearInterval(timer);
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

// Refuse a peer nobody checked. A signature only says that some key signed; the
// fingerprint has to come from the peer by another route. --allow-unpinned is
// the one way round this, and it is never the default.
function requirePin(allowUnpinned, label, what, fingerprint) {
  if (allowUnpinned) return;
  die(`${label} needs --expect: ${what} ${fingerprint ?? "an unknown identity"}. Check that with your peer another way (in person, by phone), then pass --expect "<fingerprint|@alias>". To go on without checking: --allow-unpinned`);
}

// The same for the side that waits: it has to be told who may come in.
function requireCaller(allowUnpinned, label) {
  if (allowUnpinned) return;
  die(`${label} needs --expect "<fingerprint|@alias>": the peer that may connect. To accept anyone who holds the keys from your pairing: --allow-unpinned`);
}

// A session file knows whose it is. Compare that with --expect, and with the
// revocation list, before a resumed session is used.
async function checkResumedPeer(actor, { label, sessionFile, expect, isRevoked, allowUnpinned }) {
  const { peer } = await actor.stats();
  const again = `Start a new session (kf pair --force, or --force here)`;
  if (peer && expect != null && normalizeFpr(peer.fingerprint) !== normalizeFpr(expect)) {
    die(`${label}: the session in ${sessionFile} is with ${peer.fingerprint}, not ${expect}. Use that peer's own session file, or start a new one`);
  }
  if (peer && typeof isRevoked === "function" && isRevoked(peer.fingerprint)) {
    die(`${label}: the peer of the session in ${sessionFile} (${peer.fingerprint}) is revoked`);
  }
  if (peer?.checked) return;
  if (peer && expect != null) { if (!peer.waiting) await actor.confirmPeer(expect); return; }
  if (!allowUnpinned) {
    die(peer
      ? `${label}: nobody has checked who the session in ${sessionFile} is with. It says ${peer.fingerprint}. Check that with your peer another way, then pass --expect "<fingerprint|@alias>". To go on without checking: --allow-unpinned`
      : `${label}: the session in ${sessionFile} does not say who it is with (KEYflower before 0.4.0 did not record it). ${again}. To go on without checking: --allow-unpinned`);
  }
  note(true, `[${label}] WARNING: resuming without checking who this session is with${peer ? ` (${peer.fingerprint})` : ""}, because of --allow-unpinned`);
}

async function openOrInitTunnel({
  role,
  flower,
  sharedRoot = null,
  prekey = null,
  defaultInvite = null,
  peerIdentity = null,
  gardenEdgeId = null,
  usedMessages = null,
  sessionFile,
  passphrase,
  invitePath,
  expect,
  isRevoked = null,
  allowUnpinned = false,
  hybrid,
  wantHybrid = false,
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
        onFirstMessage: usedMessages ? usedMessageLog(usedMessages) : null,
        persist: "every",
        maxFrameBytes,
      });
    } catch (e) {
      die(`cannot open tunnel session at ${sessionFile}: ${e?.message || String(e)}`);
    }
    if (getSuite(flower.suite).sig) await checkResumedPeer(actor, { label, sessionFile, expect, isRevoked, allowUnpinned });
    if (wantHybrid && !(await actor.stats()).hybrid) die(`${label}: the session in ${sessionFile} is not hybrid, so --hybrid would do nothing. Start a new one with --hybrid on the listening side`);
    note(true, `[${label}] resumed ${role} session from ${existsSync(ckptFile) ? ckptFile : sessionFile}`);
  } else if (role === "responder") {
    const useGardenPrekey = !!(prekey && !hybrid && !invitePath);
    if (getSuite(flower.suite).sig && expect == null) requireCaller(allowUnpinned, label);
    let created;
    try {
      created = createResponderBridgeSession({
        flower,
        ...(sharedRoot ? { sharedRoot } : {}),
        ...(useGardenPrekey ? { prekey } : {}),
        onFirstMessage: usedMessages ? usedMessageLog(usedMessages) : null,
        hybrid: !!hybrid,
        expectPeerFingerprint: expect ?? null,
        allowUnpinned,
        sessionFile,
        passphrase,
        persist: "every",
        maxFrameBytes,
      });
    } catch (e) {
      die(e?.message || String(e));
    }
    actor = created.actor;
    if (!useGardenPrekey || invitePath) {
      const outInvite = invitePath || `${sessionFile}.invite.json`;
      writeAtomic(outInvite, JSON.stringify(created.invite, null, 2), 0o644);
      note(true, `[${label}] signed invite → ${outInvite}`);
    }
    note(true, `[${label}] responder session ready (${getSuite(created.suite).label}${created.hybrid ? ", hybrid" : ""}${gardenEdgeId ? `, garden edge ${gardenEdgeId}` : ""}) → ${sessionFile}`);
    if (created.fingerprint && !gardenEdgeId) {
      note(true, `[${label}] your identity fingerprint: ${created.fingerprint} (share out-of-band for --expect)`);
    }
    if (getSuite(created.suite).sig && allowUnpinned) {
      note(true, `[${label}] WARNING: a peer that does not prove who it is will be let in, because of --allow-unpinned`);
    }
  } else {
    let invite = null;
    if (invitePath) {
      invite = loadInviteObject(invitePath, flower.suite);
    } else if (defaultInvite) {
      invite = defaultInvite;
    } else {
      die(`${label} requires --invite <responder-invite.json> when starting a new session`);
    }
    if (wantHybrid && !invite?.hybrid) die(`${label}: this invite is not hybrid, so --hybrid would do nothing. The listening side has to pass --hybrid`);
    if (getSuite(flower.suite).sig && typeof isRevoked === "function") {
      const invFp = identityFingerprint(invite);
      if (invFp && isRevoked(invFp)) {
        die(`${label} invite signer ${invFp} is revoked`);
      }
    }
    if (getSuite(flower.suite).sig && expect == null) requirePin(allowUnpinned, label, "this invite is signed by", identityFingerprint(invite));
    let created;
    try {
      created = createInitiatorBridgeSession({
        flower,
        ...(sharedRoot ? { sharedRoot } : {}),
        invite,
        expectPeerFingerprint: expect ?? null,
        allowUnpinned,
        ...(peerIdentity != null ? { peerIdentity } : {}),
        sessionFile,
        passphrase,
        persist: "every",
        maxFrameBytes,
      });
    } catch (e) {
      die(e?.message || String(e));
    }
    actor = created.actor;
    note(true, `[${label}] initiator session ready (${getSuite(created.suite).label}${created.hybrid ? ", hybrid" : ""}${gardenEdgeId ? `, garden edge ${gardenEdgeId}` : ""}) → ${sessionFile}`);
    if (created.peerFingerprint && expect == null) {
      note(true, `[${label}] WARNING: connecting without checking who signed the invite (${created.peerFingerprint}), because of --allow-unpinned`);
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

  return { actor, reliable, peerFingerprint: expect ?? (await actor.stats()).peer?.fingerprint ?? null };
}

const USAGE = `🌼 KEYflower — grow a post-quantum symmetric keystore like a flower

  kf help                                                   show every command (kf COMMAND --help shows one)
  kf version                                                print the installed version (also kf --version)
  kf plant [--label NAME] [--grow N] [--bind] [--provider tpm2|mock] [--recovery FILE] [-f FILE] [--force]
                                                            plant & press a new flower (--bind locks to device hardware)
  kf info  [-f FILE]                                        show label, generation, identity, storage & binding
  kf view  [--json] [-f FILE]                               show public L5 view tag, species mix & wilting health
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
  kf pollinate --peer PEER.json|- --expect FPR|@alias [--own OWN.json] [--trust-store FILE] [--crl FILE] [-f FILE]
                                                            agree a shared root (no DH); --peer - reads stdin,
                                                            --expect pins the peer's fingerprint or @alias (scope: pollen)
                                                            (--allow-unpinned skips the identity check; avoid it)
  kf id export [-o OUT.id.json | -o -] [--label NAME] [--expires ISO | --expires-days N]
        [--claim KEY=VAL ...] [-f FILE]                     export a public, zero-secret ML-DSA-87 identity card
                                                            (0644; safe to publish or commit — no pollen/secrets)
  kf id inspect <card.id.json | -> [--json] [--allow-expired] [--crl FILE]
                                                            inspect a public identity card and verify its signature
                                                            (no passphrase needed; --allow-expired for diagnostics)
  kf id sign <file | -> [--context CTX] [-o OUT.kfsig | -o -] [-f FILE] [--json]
                                                            create a detached ML-DSA-87 signature (0644) bound to a
                                                            SHA-384 payload digest and mandatory context (default: "file";
                                                            - reads binary payload from stdin; needs KEYFLOWER_PASSPHRASE)
  kf id verify <card.id.json | -> [--expect FPR|@alias] [--trust-store FILE] [--crl FILE] [--json]
  kf id verify <file | -> [--sig <file.kfsig | -> | <file.kfsig>] [--context CTX] [--expect FPR|@alias] [--trust-store FILE] [--crl FILE] [--json]
                                                            strictly verify a public identity card OR a detached *.kfsig
                                                            artifact signature against a payload file/stream (rejects
                                                            tamper, digest/context/signer mismatch, expired cards, and
                                                            secret leakage; @alias requires scope: sign)
  kf id challenge --audience AUD [--ttl SEC] [--binding STR] [-o OUT.challenge.json | -o -] [--json]
                                                            issue a nonce-bound proof-of-possession challenge (32B
                                                            CSPRNG, bounded 1..300s TTL, 0644/stdout; no passphrase)
  kf id prove <challenge.json | -> [--audience AUD] [--binding STR] [--clock-skew SEC]
        [-o OUT.proof.json | -o -] [-f FILE] [--json]       prove possession of this flower's ML-DSA-87 identity
                                                            against a challenge (L4 TPM-bound compatible; - reads
                                                            challenge from stdin, needs KEYFLOWER_PASSPHRASE)
  kf id verify-proof <proof.json | -> --audience AUD [--challenge FILE|-] [--nonce HEX] [--binding STR]
        [--clock-skew SEC] [--expect FPR|@alias] [--trust-store FILE] [--crl FILE] [--json]
                                                            strictly verify an ML-DSA-87 proof of possession against
                                                            exact audience, TTL, optional challenge/binding, and signer
                                                            pin (@alias requires scope: auth; use createChallengeVerifier
                                                            in long-lived services for single-use nonce replay defense)
  kf id trust <alias> [<card.id.json | ->] [--rotation CERT.rotate.json] [--scopes|--scope pollen,tunnel,sign,auth]
        [--expires ISO | --expires-days N] [--note TEXT] [--expect FPR]
        [--trust-store FILE] [--crl FILE] [--force] [--json]
                                                            verify and pin a public identity card under @alias in
                                                            trusted.json (0600, atomic; refuses revoked keys and
                                                            silent overwrite unless --force or valid --rotation)
  kf id list [--scope pollen|tunnel|sign|auth] [--trust-store FILE] [--crl FILE] [--json]
                                                            list pinned peers in the local trust store (flags revoked)
  kf id untrust <alias> [--trust-store FILE] [--json]       remove a pinned peer alias from trusted.json
  kf id revoke [--reason compromised|retired|superseded|unspecified] [--prepare] [-o OUT.revoke.json | -o -]
        [-f FILE] [--json]                                  sign a revocation certificate (keyflower/v2/id-revoke;
                                                            --prepare writes mode 0600 for offline safekeeping)
  kf id rotate [--old OLD.flower] --new NEW.flower [--reason TEXT] [-o OUT.rotate.json | -o -] [--json]
                                                            create a dual-signed key rotation certificate (0644;
                                                            old flower defaults to -f; new passphrase uses
                                                            KEYFLOWER_NEW_PASSPHRASE or falls back to KEYFLOWER_PASSPHRASE)
  kf id verify-rotation <cert.rotate.json | -> [--expect-old FPR|@alias] [--expect-new FPR|@alias]
        [--trust-store FILE] [--crl FILE] [--json]          strictly verify a dual-signed rotation certificate
                                                            (rejects compromised outgoing keys or revoked incoming keys)
  kf id crl import <cert.revoke.json | -> [--expect FPR] [--crl FILE] [--json]
  kf id crl list [--crl FILE] [--json]
  kf id crl check <FPR|@alias> [--trust-store FILE] [--crl FILE] [--json]
  kf id crl verify <cert.revoke.json | -> [--expect FPR] [--json]
                                                            manage the fail-closed local CRL (revoked.json, 0600;
                                                            revoked fingerprints override trusted.json, garden.json,
                                                            and --expect across all kf commands)
${ERC3643_USAGE}${WALLET_USAGE}  kf passwd [-f FILE]                                       re-wrap under a new passphrase
  kf migrate [-f FILE]                                      upgrade a v1 flower to suite v2 (CNSA 2.0)
  kf reseal <file.kf>... [-o OUT] [-f FILE]                 re-encrypt sealed files under the current storage key
  kf storage [list|rotate|prune --force] [-f FILE]          manage the stable storage keys files are sealed under

  kf bouquet hide (--text STR | --in FILE|-) [--to NAME] [--mode social|file] [-o OUT.png] [--large] [--json] [-f FILE]
                                                            preview: hide a short secret in a flower-stall
                                                            picture that only the person it is for can read;
                                                            prints the composition string (-o also draws it)
  kf bouquet reveal <composition | PICTURE.png | -> [--mode social|file] [-o OUT] [--json] [-f FILE]
                                                            read the secret back; exit 1 when nothing is hidden
                                                            for this flower (pictures can take a few minutes)
  kf bouquet capacity [--mode social|file] [--json]         show how many bytes a picture holds
  kf bouquet key [list] [--json] [-f FILE]                  list your picture keys (kf pair makes one per peer)
  kf bouquet key new NAME [--json] [-f FILE]                make a picture key to share with someone
  kf bouquet key import FILE|PICTURE.png --name NAME [--json] [-f FILE]
                                                            add a key file or seed packet, also one saved by
                                                            the browser page
  kf bouquet key export NAME -o FILE|OUT.png|- [-f FILE]    write a key file, or a seed packet: the key drawn as
                                                            flowers (secret either way: hand it over privately)
  kf bouquet key remove NAME --force [-f FILE]              forget a picture key; its pictures become unreadable
  kf bouquet serve --with NAME[,NAME] [--log FILE] [-f FILE]
                                                            give an AI agent bouquet tools over MCP (stdio), for
                                                            the named people only; every call is logged
  kf bouquet log [--log FILE] [--json] [-f FILE]            read that log: who, when and every message
  kf bouquet pack verify [--pub FILE] [--json]              check the flower rules against the project's signature
  kf bouquet pack sign --key PRIVATE.key [--pub FILE] [-o FILE]
                                                            maintainers: sign finished rules with the release key

  kf live prekey [-o OUT.prekey] [--pollen OUT.json|-] [--bundle OUT.json] [--force] [-f FILE]
                                                            mint a passphrase-sealed ML-KEM-1024 prekey for
                                                            living migration; optionally export signed pollen
                                                            with the prekey bundle embedded
  kf live [--interval MS] [--ticks N] [--migrations N] [--repl] [--json] [-f FILE]
        [--peer PEER.pollen.json --inbox DIR --outbox DIR --expect FPR|@alias [--prekey FILE]
         [--trust-store FILE] [--crl FILE] [--migrate-ms MS] [--poll-ms MS] [--resend-after N]]
                                                            run a living flower in RAM (ticks with fresh CSPRNG
                                                            taps, never writes the living root to disk, wipes
                                                            RAM on exit). With --peer/--inbox/--outbox, runs
                                                            timed ML-KEM-1024 + ML-DSA-87 peer migration over
                                                            0600 file-drop directories (works fully air-gapped).
                                                            (--allow-unpinned skips the identity check; avoid it)
                                                            --repl reads :key/:tick/:view/:step/:status/:q
                                                            commands from stdin; --json emits NDJSON events.

  kf garden init [--name NAME] [--topology none|ring|star|mesh] [--hub PLOT] [-d DIR] [--force]
                                                            initialize a multi-flower garden workspace (0700)
  kf garden plant <name> [--label L] [--tenant T] [--task K] [--grow N] [--own-passphrase]
        [--bind [--provider P] [--recovery FILE]] [-d DIR] [--force]
                                                            plant an isolated plot flower (0600) in the garden
                                                            (--own-passphrase isolates this plot from any shared
                                                            garden passphrase; env KEYFLOWER_PLOT_PASSPHRASE_<PLOT>)
  kf garden passwd <name> [-d DIR]                          rotate one plot's passphrase & its edge endpoints
                                                            without touching sibling plots
  kf garden link <plotA> <plotB> [-d DIR] [--force]         pair two plots with isolated per-plot edge endpoints
  kf garden link --plot NAME --peer PEER.json --peer-name P --inbox DIR --outbox DIR
        --expect FPR|@alias [--prekey FILE] [--trust-store FILE] [--crl FILE] [--pollen OUT.json] [-d DIR] [--force]
                                                            link one plot to an external peer (air-gapped)
                                                            (--allow-unpinned skips the identity check; avoid it)
  kf garden wire [--topology ring|star|mesh|none] [--hub PLOT] [-d DIR] [--force]
                                                            wire all missing edges for the garden topology
  kf garden policy show|list [--json] [--policy FILE] [-d DIR]
                                                            inspect garden MCP policy & active/stale peers
  kf garden policy grant <plot|peer|fpr> [--methods M,...] [--deny-methods M,...] [--tools T,...]
        [--deny-tools T,...] [--resources R,...] [--deny-resources R,...] [--prompts P,...]
        [--deny-prompts P,...] [--label L] [--allow-batch] [--policy FILE] [-d DIR]
                                                            grant deny-by-default MCP scopes to a plot/peer
  kf garden policy revoke <plot|peer|fpr> [--policy FILE] [-d DIR]
                                                            revoke a peer's ML-DSA-87 identity from MCP policy
  kf garden policy sync [--policy FILE] [-d DIR]            prune retired/stale identities from MCP policy
  kf garden status|list [--json] [-d DIR]                   show plots, health/wilting alerts & topology (public)
  kf garden view [--json] [-d DIR]                          public garden descriptor & setup/garden.html#g= viewer URL
  kf garden rotate <name> [-d DIR]                          rotate a plot's L2 storage key (relieves wilting)
  kf garden retire <name> [--scrub] [--force] [--emit-revocation OUT.revoke.json [--reason R]]
        [--retire-session FILE] [--policy FILE] [-d DIR]    retire a plot, optionally emit a signed revocation cert
                                                            before scrubbing, advance epoch, scrub links & sessions,
                                                            and revoke its fingerprint from garden/external policies
  kf garden live [--interval MS] [--migrate-ms MS] [--poll-ms MS] [--resend-after N]
        [--ticks N] [--migrations N] [--transport filedrop|memory] [--repl] [--json] [-d DIR]
                                                            run the whole garden in RAM with coordinated ticks
                                                            and multi-peer migrations (shared or per-plot passphrases)

  kf chat start --role initiator|responder --expect FPR|@alias [-f FILE] [-s SESSION] [--trust-store FILE] [--crl FILE] (scope: tunnel)
        responder also: --invite OUT.json [--hybrid]  (the ML-DSA-signed prekey; give it to the initiator)
        initiator  also: --invite PEER.json
                                                            (--allow-unpinned skips the identity check; avoid it)
                                                            open a self-healing ratchet session
        --hybrid: fold an extra X25519 leg into each root step (v2+, defense-in-depth)
  kf chat send [MSG | -] [--text STR] [-s SESSION] [-o OUT.kfmsg]
                                                            encrypt one message, advance the ratchet
  kf chat recv [IN.kfmsg | -] [-s SESSION] [-o OUT]         decrypt one message, advance the ratchet
  kf chat live [-s SESSION]                                 live REPL: type to send, paste a wire line to
                                                            receive; one in-memory session, :q to quit

  kf tunnel listen (--listen <unix:///path|tcp://host:port|ws[s]://.../room/ID> | --relay <ws[s]://...> --room <ID|auto>)
        [-f FILE] [-s SESSION] [--garden DIR --plot NAME --peer NAME] [--invite OUT.json]
        --expect FPR|@alias [--trust-store FILE] [--crl FILE] [--hybrid] [--auth-token STR] [--topic STR]
        [--framing line|length] [--pad-bucket BYTES] [--idle-ms MS] [--max-frame BYTES]
        [--json] [--no-reconnect] [--strict] [--force]
        [--tls --tls-cert PEM --tls-key PEM [--tls-ca PEM --tls-request-cert] [--tls-insecure]]
                                                            listen for a ratcheted line tunnel (stdio <-> net/relay);
                                                            --expect says who may connect (--allow-unpinned lets in
                                                            anyone who holds the keys from pairing; avoid it)
  kf tunnel connect (--connect <unix:///path|tcp://host:port|ws[s]://.../room/ID> | --relay <ws[s]://...> --room <ID|auto>)
        [-f FILE] [-s SESSION] [--garden DIR --plot NAME --peer NAME] [--invite PEER.json]
        --expect FPR|@alias [--trust-store FILE] [--crl FILE] [--auth-token STR] [--topic STR]
        [--framing line|length] [--pad-bucket BYTES] [--idle-ms MS] [--max-frame BYTES]
        [--json] [--no-reconnect] [--force]
        [--tls [--tls-ca PEM] [--tls-cert PEM --tls-key PEM] [--tls-servername HOST] [--tls-insecure]]
                                                            connect to a ratcheted line tunnel (stdio <-> net/relay)
                                                            (a new session needs --expect, or a garden link;
                                                            --allow-unpinned skips the identity check; avoid it)

  kf mcp serve (--listen <unix:///path|tcp://host:port|ws[s]://.../room/ID> | --relay <ws[s]://...> --room <ID|auto>)
        [-f FILE] [-s SESSION] [--garden DIR --plot NAME --peer NAME] [--invite OUT.json]
        --expect FPR|@alias [--trust-store FILE] [--crl FILE] [--policy POLICY.json | --no-garden-policy]
        [--hybrid] [--auth-token STR] [--topic STR] [--framing line|length]
        [--pad-bucket BYTES] [--idle-ms MS] [--max-frame BYTES] [--no-reconnect]
        [--strict] [--force] [--tls ...] -- <mcp-server-cmd> [args...]
                                                            expose a stdio MCP server over a PQ ratchet tunnel/relay
                                                            (--policy or garden policy.json enforces live
                                                            deny-by-default authorization keyed off peer identity;
                                                            --allow-unpinned lets in a peer that does not prove who
                                                            it is; avoid it)
  kf mcp connect (--connect <unix:///path|tcp://host:port|ws[s]://.../room/ID> | --relay <ws[s]://...> --room <ID|auto>)
        [-f FILE] [-s SESSION] [--garden DIR --plot NAME --peer NAME] [--invite PEER.json]
        --expect FPR|@alias [--trust-store FILE] [--crl FILE] [--policy POLICY.json | --no-garden-policy]
        [--auth-token STR] [--topic STR] [--framing line|length]
        [--pad-bucket BYTES] [--idle-ms MS] [--max-frame BYTES] [--no-reconnect]
        [--force] [--tls ...]
                                                            connect an MCP host's stdio to a remote kf mcp serve
                                                            (a new session needs --expect, or a garden link;
                                                            --allow-unpinned skips the identity check; avoid it)

  kf pair --relay <ws[s]://...> --room <ID|auto> --role initiator|responder --expect <FPR|@alias>
        [-f FILE] [-s SESSION] [--trust-store FILE] [--crl FILE] [--hybrid] [--topic STR]
        [--auth-token STR] [--timeout-ms MS] [--max-frame BYTES]
        [--tls [--tls-ca PEM] [--tls-cert PEM --tls-key PEM] [--tls-servername HOST] [--tls-insecure]]
        [--force] [--json]                                  pair two online agents via an authenticated ML-KEM-1024
                                                            handshake over a blind relay (never sends secret pollen);
                                                            saves a 0600 kf2sess: ratchet session ready for tunnel/mcp
                                                            and a picture key for kf bouquet

  kf relay serve [--listen <host:port>] [--max-rooms N] [--max-peers N] [--max-conns-per-ip N]
        [--max-frame BYTES] [--idle-ms MS] [--auth-token STR] [--json]
        [--tls --tls-cert PEM --tls-key PEM [--tls-ca PEM --tls-request-cert] [--tls-insecure]]
                                                            run a stateless zero-trust WebSocket rendezvous relay
                                                            (blind ciphertext forwarder; env KEYFLOWER_RELAY_TOKEN)

Default flower file:   ${DEFAULT_FILE}  (override with -f)
Default chat session:  ${DEFAULT_SESSION}  (override with -s)
Default trust store:   ${DEFAULT_TRUST_STORE}  (override with --trust-store)
Default local CRL:     ${DEFAULT_CRL}  (override with --crl)
Passphrase: prompted with no echo, or via KEYFLOWER_PASSPHRASE.
Chat and tunnel sessions bootstrap via air-gapped pollination (kf pollen / pollinate),
online authenticated ML-KEM-1024 pairing (kf pair over a blind relay), or L7 gardens
(kf garden wire). A v2 responder signs its prekey invite with ML-DSA-87 and the
initiator pins it (--expect); local CRL revocations fail closed everywhere.
Diagnostics go to stderr; stdout stays clean.
Honesty: the ratchet (ratchet.mjs) and online handshake (handshake.mjs) are NOT audited
protocols, stock Node 24 has no FIPS 140-3 validated module, and wire headers/lengths
expose metadata unless --pad-bucket is enabled (which quantizes plaintext length only;
headers/timing stay visible).
Pre-production prerequisites: see tunnel/PRODUCTION-GATES.md and tunnel/README.md.`;

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

async function resolveNetEndpointContext({ isMcp, opts, file, sessionFile, label }) {
  const gardenMode = !!(opts.garden || opts.plot);
  if (opts.policy && !isMcp) die("--policy is supported on kf mcp serve|connect");
  if (opts["no-garden-policy"] && !isMcp) die("--no-garden-policy is supported on kf mcp serve|connect");

  const resolvedExpect = resolveCliExpect(opts, "tunnel");
  const { isRevoked } = cliRevocationChecker(opts);

  if (!gardenMode) {
    let policy = null;
    if (opts.policy) {
      if (!resolvedExpect) {
        die("--policy requires --expect <peer-fingerprint|@alias> so authorization is bound to a verified ML-DSA-87 identity");
      }
      try { policy = loadLivePolicyFile(opts.policy); } catch (e) { die(e?.message || String(e)); }
    }
    const pass = await promptHidden("Passphrase: ");
    const flower = loadFlower(file, pass);
    return {
      flower,
      passphrase: pass,
      sessionFile,
      expect: resolvedExpect?.fingerprint ?? null,
      isRevoked,
      policy,
      policySource: policy ? "file" : null,
      sharedRoot: null,
      ownPrekey: null,
      peerBundle: null,
      peerIdentity: resolvedExpect?.identity ?? null,
      gardenEdgeId: null,
    };
  }

  if (!opts.plot) die(`${label} with --garden requires --plot <plot-name>`);
  if (!opts.peer) die(`${label} with --garden/--plot requires --peer <peer-name>`);
  const gardenDir = resolve(opts.garden || opts.dir || DEFAULT_GARDEN);
  const pass = await promptPlotPassphrase(opts.plot);
  let ep;
  try {
    ep = openGardenTunnelEndpoint(gardenDir, opts.plot, opts.peer, pass, { isRevoked });
  } catch (e) {
    die(e?.message || String(e));
  }

  if (resolvedExpect && normalizeFpr(resolvedExpect.fingerprint) !== normalizeFpr(ep.peerFingerprint)) {
    die(`--expect ${opts.expect} does not match garden edge "${ep.edgeId}" verified peer fingerprint ${ep.peerFingerprint}`);
  }
  if (resolvedExpect?.identity && ep.peerIdentity && resolvedExpect.identity !== ep.peerIdentity) {
    die(`--expect ${opts.expect} public key does not match garden edge "${ep.edgeId}" peer identity`);
  }
  const effectiveExpect = ep.peerFingerprint;
  const effectiveSession = opts.session || ep.sessionFile;

  let policy = null;
  let policySource = null;
  if (isMcp) {
    const policyPath = opts.policy || (!opts["no-garden-policy"] ? ep.policyFile : null);
    if (policyPath) {
      try { policy = loadLivePolicyFile(policyPath); } catch (e) { die(e?.message || String(e)); }
      policySource = opts.policy ? "file" : "garden";
    }
  }

  note(true, `[${label}] attached to garden "${ep.gardenName}" plot "${ep.plot}" <-> "${ep.peer}" (pinned peer ${effectiveExpect})`);
  return {
    flower: ep.flower,
    passphrase: ep.passphrase,
    sessionFile: effectiveSession,
    expect: effectiveExpect,
    isRevoked,
    policy,
    policySource,
    sharedRoot: ep.tunnelRoot,
    ownPrekey: ep.ownPrekey,
    peerBundle: ep.peerBundle,
    peerIdentity: ep.peerIdentity,
    gardenEdgeId: ep.edgeId,
    usedMessages: ep.usedMessages,
  };
}

function resolveRelayOption(opts, endpointFlagValue, flower, expectFp) {
  const rawSpec = opts.relay || endpointFlagValue;
  if (!rawSpec) return null;
  if (!opts.relay && !isRelayEndpoint(rawSpec)) return null;
  let room = opts.room || null;
  if (room === "auto") {
    const myFp = identityFingerprint(flower);
    if (!myFp) die("--room auto requires a suite v2+ flower with an ML-DSA-87 identity");
    if (!expectFp) die("--room auto requires --expect <FPR|@alias>");
    room = deriveRelayRoom(myFp, expectFp, { topic: opts.topic || "default", suite: flower.suite });
  }
  const topic = opts.topic || "default";
  try {
    const ep = parseRelayEndpoint(rawSpec, { room });
    // Answers the relay if somebody else sits in our room (tunnel/relay-claim.mjs).
    const claim = createRelayClaimer({ flower, peerFingerprint: expectFp, topic, room: ep.room });
    if (!claim) note(true, `room "${ep.room}" is a name anyone can use: whoever knows it can take a place and keep your peer out (they can't read or join). --room auto --topic NAME is yours alone`);
    return { ...ep, claim, topic };
  } catch (e) {
    die(e?.message || String(e));
  }
}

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
  if (!opts.listen && !opts.relay) {
    die(`${isMcp ? "mcp serve" : "tunnel listen"} needs --listen <unix:///path.sock | tcp://host:port | ws[s]://...> or --relay <ws[s]://...> --room <id|auto>`);
  }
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
  const useRelay = !!(opts.relay || isRelayEndpoint(opts.listen));
  const tlsOpts = readTlsOptions(opts, !useRelay);
  const authToken = opts["auth-token"] || process.env.KEYFLOWER_RELAY_TOKEN || null;
  const reconnectable = !opts["no-reconnect"];
  const abortOnDecryptError = !!opts.strict;

  const ctx = await resolveNetEndpointContext({ isMcp, opts, file, sessionFile, label });
  const relayEp = useRelay ? resolveRelayOption(opts, opts.listen, ctx.flower, ctx.expect) : null;

  const { reliable, peerFingerprint } = await openOrInitTunnel({
    role: "responder",
    flower: ctx.flower,
    sharedRoot: ctx.sharedRoot,
    prekey: ctx.ownPrekey,
    gardenEdgeId: ctx.gardenEdgeId,
    usedMessages: ctx.usedMessages ?? null,
    sessionFile: ctx.sessionFile,
    passphrase: ctx.passphrase,
    invitePath: opts.invite || null,
    expect: ctx.expect,
    isRevoked: ctx.isRevoked,
    hybrid: !!opts.hybrid,
    wantHybrid: !!opts.hybrid,
    allowUnpinned: !!opts["allow-unpinned"],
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
    policy: ctx.policy,
    peerFingerprint: ctx.expect,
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

  if (relayEp) {
    bound = bindBridgeToRelay(bridge, {
      endpoint: relayEp.url,
      maxFrameBytes,
      idleTimeoutMs,
      tls: tlsOpts,
      authToken,
      claim: relayEp.claim,
      reconnect: reconnectable,
      label,
      stderr: process.stderr,
    });

    let shuttingDown = false;
    const onSignal = () => {
      if (shuttingDown) return;
      shuttingDown = true;
      note(true, `[${label}] shutting down`);
      bound.client.close();
      bridge.shutdown().catch(() => {});
    };
    process.on("SIGINT", onSignal);
    process.on("SIGTERM", onSignal);
    const unwatch = watchRevocation(opts, label, peerFingerprint, onSignal);

    try {
      await bound.client.connect();
      note(true, `[${label}] listening via relay ${formatRelayEndpoint(relayEp)} (${padBucket ? `pad-bucket=${padBucket}, ` : ""}${ctx.policy ? `policy=deny-by-default(${ctx.policySource}), ` : isMcp ? "no policy: every tool is open to this peer, " : ""}zero-trust blind relay)`);
      await bridge.done;
    } finally {
      unwatch();
      process.off("SIGINT", onSignal);
      process.off("SIGTERM", onSignal);
      bound.client.close();
    }
    return;
  }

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
  const unwatch = watchRevocation(opts, label, peerFingerprint, onSignal);

  try {
    const { endpoint: boundEp } = await bound.listener.listen();
    note(true, `[${label}] listening on ${formatEndpoint(boundEp)} (framing=${framing}${padBucket ? `, pad-bucket=${padBucket}` : ""}${ctx.policy ? `, policy=deny-by-default(${ctx.policySource})` : isMcp ? ", no policy: every tool is open to this peer" : ""}${tlsOpts ? ", outer-tls" : ""})`);
    await bridge.done;
  } finally {
    unwatch();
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
  if (!opts.connect && !opts.relay) {
    die(`${isMcp ? "mcp connect" : "tunnel connect"} needs --connect <unix:///path.sock | tcp://host:port | ws[s]://...> or --relay <ws[s]://...> --room <id|auto>`);
  }
  const framing = opts.framing || DEFAULT_FRAMING;
  const maxFrameBytes = parseOptionalInt(opts["max-frame"], "--max-frame", DEFAULT_MAX_FRAME_BYTES, { min: 1024 });
  const idleTimeoutMs = parseOptionalInt(opts["idle-ms"], "--idle-ms", DEFAULT_IDLE_TIMEOUT_MS, { min: 0 });
  const rawPadBucket = parseOptionalInt(opts["pad-bucket"], "--pad-bucket", DEFAULT_PAD_BUCKET, { min: 0 });
  let padBucket;
  try { padBucket = validatePadBucket(rawPadBucket); } catch (e) { die(e?.message || String(e)); }
  const useRelay = !!(opts.relay || isRelayEndpoint(opts.connect));
  const tlsOpts = readTlsOptions(opts, false);
  const authToken = opts["auth-token"] || process.env.KEYFLOWER_RELAY_TOKEN || null;
  const reconnect = !opts["no-reconnect"];

  const ctx = await resolveNetEndpointContext({ isMcp, opts, file, sessionFile, label });
  const relayEp = useRelay ? resolveRelayOption(opts, opts.connect, ctx.flower, ctx.expect) : null;

  const { reliable, peerFingerprint } = await openOrInitTunnel({
    role: "initiator",
    flower: ctx.flower,
    sharedRoot: ctx.sharedRoot,
    defaultInvite: ctx.peerBundle,
    peerIdentity: ctx.peerIdentity,
    gardenEdgeId: ctx.gardenEdgeId,
    sessionFile: ctx.sessionFile,
    passphrase: ctx.passphrase,
    invitePath: opts.invite || null,
    expect: ctx.expect,
    isRevoked: ctx.isRevoked,
    hybrid: false,
    wantHybrid: !!opts.hybrid,
    allowUnpinned: !!opts["allow-unpinned"],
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

  bound = relayEp
    ? bindBridgeToRelay(clientWrapper, {
        endpoint: relayEp.url,
        maxFrameBytes,
        idleTimeoutMs,
        tls: tlsOpts,
        authToken,
        claim: relayEp.claim,
        reconnect,
        label,
        stderr: process.stderr,
      })
    : bindBridgeToClient(clientWrapper, {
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
  const unwatch = watchRevocation(opts, label, peerFingerprint, onSignal);

  try {
    const initialConn = await bound.client.connect();
    const first = initialConn || await firstConnectPromise;
    const epStr = relayEp ? formatRelayEndpoint(relayEp) : formatEndpoint(bound.client.endpoint());
    note(true, `[${label}] connected to ${epStr} (${relayEp ? "zero-trust blind relay" : `framing=${framing}`}${padBucket ? `, pad-bucket=${padBucket}` : ""}${ctx.policy ? `, policy=deny-by-default(${ctx.policySource})` : ""}${tlsOpts ? ", outer-tls" : ""})`);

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
      policy: ctx.policy,
      peerFingerprint: ctx.expect,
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
    unwatch();
    bound.client.close();
  }
}

// The part of the usage text about one command: from each line that starts with
// it to the next command or blank line.
function commandHelp(cmd) {
  const out = [];
  let on = false;
  for (const line of USAGE.split("\n")) {
    const m = /^ {2,}kf (\S+)/.exec(line);
    if (m) on = m[1] === cmd; else if (!line.trim()) on = false;
    if (on) out.push(line);
  }
  return out.length ? out.join("\n") : null;
}

// An option nobody reads is an error, not a no-op: a misspelled --expect or
// --policy would switch the check off without a word. The help is the list of
// what exists. Options that ask for a check also have to belong to the command.
const EXPLAINED = ["stall"]; // refused by the command itself, with the reason
const SHORT_OPTIONS = ["file", "out", "num", "label", "session", "dir", "help"];
const CHECK_OPTIONS = new Set([
  "expect", "expect-old", "expect-new", "policy", "crl", "trust-store", "strict", "hybrid", "owner", "allow-unpinned", "no-garden-policy",
  "tls", "tls-ca", "tls-request-cert", "auth-token", "context", "scope", "scopes", "audience", "binding", "nonce",
]);
const optionsIn = (text) => new Set([...text.matchAll(/--([a-z][a-z0-9-]*)/g)].map((m) => m[1]));
function checkOptions(cmd, opts) {
  const block = commandHelp(cmd);
  if (!block) return;
  const all = optionsIn(USAGE), here = optionsIn(block);
  for (const k of Object.keys(opts)) {
    if (SHORT_OPTIONS.includes(k) || EXPLAINED.includes(k) || here.has(k)) continue;
    if (!all.has(k)) die(`unknown option "${k.length === 1 ? "-" : "--"}${k}" (kf ${cmd} --help lists what there is)`);
    if (CHECK_OPTIONS.has(k) && !(k.startsWith("tls") && here.has("tls"))) die(`kf ${cmd} does not use --${k}, so it would check nothing (see kf ${cmd} --help)`);
  }
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { opts, pos, extra } = parse(rest);
  const file = opts.file || DEFAULT_FILE;

  if (cmd !== undefined && (opts.help || (pos[0] === "help" && ["bouquet", "erc3643", "wallet"].includes(cmd)))) {
    const lines = commandHelp(cmd);
    if (lines) { console.log(`${lines}\n\nEvery command: kf help`); return; }
  }
  checkOptions(cmd, opts);

  switch (cmd) {
    case undefined: case "help": case "-h": case "--help":
      console.log(USAGE); return;

    case "version": case "--version":
      console.log(JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version); return;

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
      const tag = viewTag(f);
      const pheno = phenotypeFromTag(tag);
      const cnsa = getSuite(f.suite).cnsa2;
      const cp = cnsa ? cryptoperiodStatus(f) : null;
      const wilt = cp ? wiltingMetrics(cp.health) : null;
      console.log(`label:      ${f.label}\nsuite:      ${getSuite(f.suite).label}\ngeneration: ${f.generation}\nseed:       ${f.seed}\n` +
        `identity:   ${fp ?? "none (v1 flowers have no identity; run kf migrate)"}\n` +
        `view:       ${tag} (${pheno.labels.join(" · ")}${wilt ? `; ${Math.round(wilt.health * 100)}% ${wilt.state}` : ""})\n` +
        `storage:    ${cp ? storageLine(cp) : "none (v1 files are sealed under the root)"}\n` +
        `bound to:   ${formatBindingInfo(f.hw)}\nfile:       ${file}`);
      return;
    }

    case "view": {
      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      const cnsa = getSuite(f.suite).cnsa2;
      const tag = viewTag(f);
      const pheno = phenotypeFromTag(tag);
      const cp = cnsa ? cryptoperiodStatus(f) : null;
      const wilt = wiltingMetrics(cp ? cp.health : 1);
      const urls = buildRenderUrls({ view: tag, health: wilt.health, epoch: f.generation });
      if (opts.json) {
        console.log(JSON.stringify({
          label: f.label,
          suite: f.suite,
          epoch: f.generation,
          view: tag,
          species: pheno.species,
          labels: pheno.labels,
          health: wilt.health,
          state: wilt.state,
          storage: cp,
          urls,
        }));
      } else {
        const healthLine = cp
          ? `${(wilt.health * 100).toFixed(1)}% (${wilt.state}; ${Math.floor(cp.ageDays)} of ${cp.cryptoperiodDays} days used${cp.expired ? " — EXPIRED: kf storage rotate" : ""})`
          : "n/a (v1 flowers have no storage keyring)";
        console.log(
          `label:      ${f.label}\n` +
          `epoch:      ${f.generation}\n` +
          `view:       ${tag}\n` +
          `species:    ${pheno.labels.join(" · ")}\n` +
          `health:     ${healthLine}\n` +
          `render:     ${urls.bundle}\n` +
          `explainer:  ${urls.explainer}`
        );
      }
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
      const resolvedExpect = resolveCliExpect(opts, "pollen");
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
      assertNotRevokedCli(opts, peerFp, "peer pollen signer");
      if (resolvedExpect?.identity && peer?.identity && peer.identity !== resolvedExpect.identity) {
        die(`peer identity public key does not match pinned alias "@${resolvedExpect.alias}"`);
      }
      try { pollinate(f, own ?? pollen(f), peer, { expectPeerFingerprint: resolvedExpect?.fingerprint ?? null }); }
      catch (e) { die(e.message); }
      // Nothing is saved yet: the root that was just derived goes away with this process.
      if (!resolvedExpect && !opts["allow-unpinned"] && !peerFp) {
        die("pollinate needs --expect, and suite v1 pollen has no identity to check. Run kf migrate on both flowers and swap new pollen. To go on without checking: --allow-unpinned");
      }
      if (!resolvedExpect) requirePin(!!opts["allow-unpinned"], "pollinate", "the peer's pollen is signed by", peerFp);
      saveFlower(f, file, pass);
      ok(`pollinated "${f.label}" with ${srcName(opts.peer)} — both sides now share a root` +
        (getSuite(f.suite).cnsa2 ? ` and storage key ${currentStorageKey(f).id}: files either of you seals from now on open on both` : " (exchange pollen BEFORE either grows)"));
      if (!resolvedExpect) note(true, `WARNING: pollinated without checking the peer's identity (${peerFp ?? "it has none"}), because of --allow-unpinned`);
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

    case "live": {
      if (opts.help || pos[0] === "help") { console.log(USAGE); return; }

      if (pos[0] === "prekey") {
        const outPrekey = opts.out || `${file}.prekey`;
        if (existsSync(outPrekey) && !opts.force) die(`${outPrekey} already exists (use --force to replace)`);
        if (opts.pollen && opts.pollen !== "-" && existsSync(opts.pollen) && !opts.force) {
          die(`${opts.pollen} already exists (use --force to replace)`);
        }
        if (opts.bundle && existsSync(opts.bundle) && !opts.force) {
          die(`${opts.bundle} already exists (use --force to replace)`);
        }
        const pass = await promptHidden("Passphrase: ");
        const f = loadFlower(file, pass);
        const s = getSuite(f.suite);
        if (!s.cnsa2) die(`kf live prekey requires a CNSA 2.0 flower (this one is suite v${s.id}; kf migrate first)`);
        const prekey = responderPrekey(f.suite);
        const bundle = prekeyBundle(f.identity, prekey, f.suite);
        savePrekey(prekey, { suite: f.suite, bundle }, outPrekey, pass);
        const fp = identityFingerprint(f);
        const toStdout = opts.pollen === "-";
        if (opts.bundle) writeAtomic(opts.bundle, JSON.stringify(bundle, null, 2), 0o644);
        if (opts.pollen) {
          const grainObj = pollen(f, { prekey: bundle });
          if (toStdout) process.stdout.write(JSON.stringify(grainObj) + "\n");
          else writeAtomic(opts.pollen, JSON.stringify(grainObj, null, 2), 0o600);
        }
        note(toStdout, `sealed migration prekey (${s.label}) → ${outPrekey}`);
        if (opts.pollen && !toStdout) note(toStdout, `pollen with signed prekey → ${opts.pollen}`);
        if (opts.bundle) note(toStdout, `signed prekey bundle → ${opts.bundle}`);
        if (fp) note(toStdout, `your identity fingerprint: ${fp} (share out-of-band so your peer can --expect it)`);
        return;
      }

      if (pos[0]) die(`unknown live subcommand "${pos[0]}" (try: kf live [options] or kf live prekey [options])`);

      const intervalMs = parseOptionalInt(opts.interval, "--interval", 10_000, { min: 10 });
      const maxTicks = opts.ticks != null ? parseOptionalInt(opts.ticks, "--ticks", 0, { min: 1 }) : null;
      const maxMigrations = opts.migrations != null ? parseOptionalInt(opts.migrations, "--migrations", 0, { min: 1 }) : null;
      const wantsMigration = !!(
        opts.peer || opts.inbox || opts.outbox || opts.prekey
        || opts["migrate-ms"] || opts["poll-ms"] || opts["resend-after"] || maxMigrations != null
      );

      let migrateMs = 60_000, pollMs = 1_000, resendAfter = 3;
      const resolvedExpect = resolveCliExpect(opts, "tunnel");
      if (wantsMigration) {
        if (!opts.peer || !opts.inbox || !opts.outbox) {
          die("live migration requires --peer <peer-pollen.json>, --inbox <dir>, and --outbox <dir>");
        }
        if (resolve(opts.inbox) === resolve(opts.outbox)) {
          die("--inbox and --outbox must be different directories");
        }
        migrateMs = parseOptionalInt(opts["migrate-ms"], "--migrate-ms", 60_000, { min: 10 });
        pollMs = parseOptionalInt(opts["poll-ms"], "--poll-ms", 1_000, { min: 10 });
        resendAfter = parseOptionalInt(opts["resend-after"], "--resend-after", 3, { min: 1 });
      }

      const pass = await promptHidden("Passphrase: ");
      const f = loadFlower(file, pass);
      const s = getSuite(f.suite);
      if (!s.cnsa2) die(`only CNSA 2.0 flowers can live (this one is suite v${s.id}; kf migrate first)`);

      const sharedRoot = wantsMigration ? Buffer.from(f.rootKey) : null;
      const boundProvider = isHardwareBound(f) ? f.hw.provider : null;
      const label = f.label;
      const curStorage = currentStorageKey(f);
      const cpPeriodDays = f.storage.cryptoperiodDays;
      const cpCreated = curStorage.created;
      const cpId = curStorage.id;
      const getHealth = () => {
        const ageDays = (Date.now() - cpCreated) / 86_400_000;
        const remainingDays = cpPeriodDays - ageDays;
        return {
          id: cpId,
          ageDays: Number(ageDays.toFixed(4)),
          cryptoperiodDays: cpPeriodDays,
          remainingDays: Number(remainingDays.toFixed(4)),
          expired: ageDays >= cpPeriodDays,
          health: Number(Math.max(0, 1 - ageDays / cpPeriodDays).toFixed(4)),
        };
      };

      let peer = null, peerFp = null, ownPrekey = null;
      if (wantsMigration) {
        try { peer = JSON.parse(readFileSync(opts.peer, "utf8")); }
        catch { die(`cannot read peer pollen at ${opts.peer}`); }
        if (peer?.v !== f.suite) {
          die(`peer pollen at ${opts.peer} is suite v${peer?.v ?? "unknown"}, expected suite v${f.suite}`);
        }
        if (!verifyPollen(peer)) {
          die(`peer pollen at ${opts.peer} has a missing or invalid signature`);
        }
        peerFp = identityFingerprint(peer);
        assertNotRevokedCli(opts, peerFp, "live migration peer");
        if (resolvedExpect) {
          if (!peerFp || normalizeFpr(peerFp) !== normalizeFpr(resolvedExpect.fingerprint)) {
            die(`peer identity fingerprint is ${peerFp ?? "missing"}, expected ${resolvedExpect.fingerprint}`);
          }
          if (resolvedExpect.identity && peer.identity !== resolvedExpect.identity) {
            die(`peer identity public key does not match pinned alias "@${resolvedExpect.alias}"`);
          }
        }
        if (!resolvedExpect) requirePin(!!opts["allow-unpinned"], "live migration", "the peer's pollen is signed by", peerFp);
        if (peer.identity === f.identity?.pub) {
          die("a flower cannot migrate with itself (peer pollen has the same identity)");
        }
        const role = isInitiator(f.identity.pub, peer.identity) ? "initiator" : "responder";
        if (role === "initiator" && !peer.prekey) {
          die(`peer pollen at ${opts.peer} has no signed prekey bundle (peer should export with: kf live prekey --pollen <file>)`);
        }
        if (opts.prekey) {
          const loadedPre = loadPrekey(opts.prekey, pass);
          if (loadedPre.suite !== f.suite) {
            die(`migration prekey at ${opts.prekey} is suite v${loadedPre.suite}, expected suite v${f.suite}`);
          }
          ownPrekey = loadedPre.prekey;
        } else if (role === "responder") {
          die("this flower is the migration responder; pass --prekey <file> created by: kf live prekey");
        }
      }

      const living = new LivingFlower(f, { intervalMs });
      let transport = null, migration = null;
      if (wantsMigration) {
        transport = fileDropTransport({ inbox: opts.inbox, outbox: opts.outbox, pollMs });
        try {
          migration = new Migration({
            living,
            sharedRoot,
            ownPrekey,
            peerBundle: peer.prekey ?? null,
            peerIdentity: peer.identity,
            transport,
            intervalMs: migrateMs,
            resendAfter,
            suite: f.suite,
            onFirstMessage: usedMessageLog(`${opts.prekey}.used`),
          });
        } catch (e) {
          transport.close();
          sharedRoot?.fill(0);
          living.stop();
          die(e?.message || String(e));
        }
        if (opts.expect == null) {
          note(true, `WARNING: migrating without checking the peer's identity (${peerFp}), because of --allow-unpinned`);
        }
      }

      const asJson = !!opts.json;
      const useRepl = !!opts.repl || (!!process.stdin.isTTY && maxTicks == null && maxMigrations == null);
      const emit = (obj, humanMsg, { toStdout = false } = {}) => {
        if (asJson) process.stdout.write(JSON.stringify(obj) + "\n");
        else if (toStdout || !useRepl) console.log(humanMsg);
        else process.stderr.write(humanMsg + "\n");
      };

      let tickCount = 0;
      let lastEpoch = living.epoch;
      let stopped = false;
      let keepAlive = null;
      let rl = null;
      let stopResolve = null;
      const done = new Promise((res) => { stopResolve = res; });

      const onSigInt = () => shutdown("SIGINT");
      const onSigTerm = () => shutdown("SIGTERM");
      const unwatchPeer = migration ? watchRevocation(opts, "live", peerFp, () => shutdown("peer revoked")) : () => {};

      function shutdown(reason = "stop") {
        if (stopped) return;
        stopped = true;
        unwatchPeer();
        if (keepAlive) { clearInterval(keepAlive); keepAlive = null; }
        process.removeListener("SIGINT", onSigInt);
        process.removeListener("SIGTERM", onSigTerm);
        if (rl) { const curRl = rl; rl = null; curRl.close(); }
        if (migration) migration.wipe();
        if (transport) transport.close();
        if (sharedRoot) sharedRoot.fill(0);
        const finalEpoch = living.alive ? living.epoch : lastEpoch;
        living.stop();
        emit(
          {
            event: "stop",
            reason,
            epoch: finalEpoch,
            ticks: tickCount,
            sent: migration?.sent ?? 0,
            received: migration?.received ?? 0,
          },
          `🌼 living "${label}" stopped (${reason}, epoch ${finalEpoch}, RAM keys wiped)`,
        );
        stopResolve?.();
      }

      living.on("tick", (e) => {
        if (stopped) return;
        tickCount++;
        lastEpoch = e.epoch;
        const h = getHealth();
        const pheno = phenotypeFromTag(e.view);
        const w = wiltingMetrics(h.health);
        emit(
          { event: "tick", epoch: e.epoch, view: e.view, species: pheno.species, healthState: w.state, storage: h },
          `🌼 tick  epoch ${e.epoch}  view ${e.view}  storage-health ${(h.health * 100).toFixed(1)}% (${w.state})`,
        );
        if (maxTicks != null && tickCount >= maxTicks) shutdown("ticks");
      });

      living.on("error", (err) => {
        if (stopped) return;
        const msg = err?.message || String(err);
        emit({ event: "error", message: msg }, `kf: live error: ${msg}`);
      });

      if (migration) {
        migration.on("sent", (e) => {
          if (stopped) return;
          emit(
            { event: "sent", why: e.why, stepped: e.stepped, bytes: e.bytes, sent: migration.sent, epoch: living.epoch },
            `🌼 migrant sent (${e.why}, ${e.bytes} B, #${migration.sent})`,
          );
        });
        migration.on("migrated", (e) => {
          if (stopped) return;
          lastEpoch = e.epoch;
          emit(
            { event: "migrated", received: e.received, epoch: e.epoch, view: e.view, species: phenotypeFromTag(e.view).species },
            `🌼 migrated (#${e.received}, epoch ${e.epoch}, view ${e.view})`,
          );
          if (maxMigrations != null && e.received >= maxMigrations) shutdown("migrations");
        });
        migration.on("rejected", (reason) => {
          if (stopped) return;
          emit({ event: "rejected", reason }, `kf: migrant rejected: ${reason}`);
        });
        migration.on("restarted", (e) => {
          if (stopped) return;
          emit({ event: "restarted", ...e }, e.why === "peer" ? "🌼 the peer started over: migrating with it again" : `🌼 no answer for ${e.waited} intervals: starting over with the peer`);
        });
      }

      const startHealth = getHealth();
      const startView = living.view();
      const startPheno = phenotypeFromTag(startView);
      const startWilt = wiltingMetrics(startHealth.health);
      // Before "start" is out: whoever waits for it may stop us right away.
      process.on("SIGINT", onSigInt);
      process.on("SIGTERM", onSigTerm);
      emit(
        {
          event: "start",
          label,
          suite: living.suite,
          identity: living.identity,
          bound: boundProvider,
          epoch: living.epoch,
          view: startView,
          species: startPheno.species,
          healthState: startWilt.state,
          intervalMs,
          storage: startHealth,
          ...(migration ? {
            migration: {
              role: migration.role,
              peer: peerFp,
              pinned: opts.expect != null,
              inbox: opts.inbox,
              outbox: opts.outbox,
              migrateMs,
              pollMs,
            },
          } : {}),
        },
        `🌼 living "${label}" (${s.label}, identity ${living.identity}${boundProvider ? `, bound: ${boundProvider}` : ""}) — epoch ${living.epoch}, view ${living.view()}, interval ${intervalMs} ms` +
          (migration ? `\n🌼 migration active (${migration.role}, peer ${peerFp}${opts.expect != null ? ", pinned" : ", UNPINNED"}, inbox ${opts.inbox}, outbox ${opts.outbox})` : "") +
          (useRepl ? "\n🌼 commands: :key [purpose] [bytes], :tick, :view, :step, :status, :help, :q" : ""),
      );

      living.start();
      if (migration) {
        transport.pollNow();
        migration.start();
      }

      keepAlive = setInterval(() => {}, 60_000);
      if (useRepl) {
        const isTTY = !!process.stdin.isTTY;
        const prompt = () => { if (isTTY && !asJson && !stopped) process.stderr.write("kf-live> "); };
        rl = createInterface({ input: process.stdin, terminal: false });
        prompt();
        rl.on("line", (raw) => {
          if (stopped) return;
          const line = raw.trim();
          if (!line) { prompt(); return; }
          const parts = line.split(/\s+/);
          const op = parts[0];
          if (op === ":q" || op === ":quit") { shutdown("quit"); return; }
          if (op === ":help") {
            emit(
              { event: "help", commands: [":key [purpose] [bytes]", ":tick", ":view", ":step", ":status", ":q"] },
              "commands: :key [purpose] [bytes] | :tick | :view | :step | :status | :q",
              { toStdout: true },
            );
            prompt();
            return;
          }
          if (op === ":tick") {
            living.tick();
            prompt();
            return;
          }
          if (op === ":view") {
            const h = getHealth();
            const v = living.view();
            const pheno = phenotypeFromTag(v);
            const w = wiltingMetrics(h.health);
            const urls = buildRenderUrls({ view: v, health: w.health, epoch: living.epoch });
            emit(
              { event: "view", epoch: living.epoch, view: v, species: pheno.species, labels: pheno.labels, healthState: w.state, storage: h, urls },
              `epoch ${living.epoch}  view ${v}  species ${pheno.labels.join(" · ")}  storage-health ${(h.health * 100).toFixed(1)}% (${w.state})`,
              { toStdout: true },
            );
            prompt();
            return;
          }
          if (op === ":step") {
            if (!migration) {
              emit({ event: "error", message: "migration is not enabled" }, "kf: migration is not enabled");
            } else {
              const sent = migration.step();
              if (!sent) {
                emit(
                  { event: "step", sent: false, turnIsMine: migration.turnIsMine },
                  "🌼 migration step skipped (waiting for peer turn)",
                  { toStdout: true },
                );
              }
            }
            prompt();
            return;
          }
          if (op === ":status") {
            const h = getHealth();
            emit(
              {
                event: "status",
                label,
                identity: living.identity,
                bound: boundProvider,
                epoch: living.epoch,
                view: living.view(),
                ticks: tickCount,
                storage: h,
                ...(migration ? {
                  migration: {
                    role: migration.role,
                    turnIsMine: migration.turnIsMine,
                    sent: migration.sent,
                    received: migration.received,
                    peer: peerFp,
                  },
                } : {}),
              },
              `label: ${label}  epoch: ${living.epoch}  view: ${living.view()}  ticks: ${tickCount}  storage: ${(h.health * 100).toFixed(1)}%` +
                (migration ? `  migration: ${migration.role} (sent ${migration.sent}, recv ${migration.received})` : ""),
              { toStdout: true },
            );
            prompt();
            return;
          }
          if (op === ":key") {
            const purpose = parts[1] || "session";
            const bytes = parts[2] != null ? Number(parts[2]) : 32;
            if (!Number.isInteger(bytes) || bytes < 1 || bytes > 256) {
              emit({ event: "error", message: "key length must be an integer 1..256" }, "kf: key length must be an integer 1..256");
              prompt();
              return;
            }
            const keyHex = living.epochKey(purpose, bytes).toString("hex");
            emit(
              { event: "key", epoch: living.epoch, purpose, bytes, key: keyHex },
              `key ${purpose} (epoch ${living.epoch}): ${keyHex}`,
              { toStdout: true },
            );
            prompt();
            return;
          }
          emit(
            { event: "error", message: `unknown command "${op}"` },
            `kf: unknown command "${op}" (try :key, :tick, :view, :step, :status, :help, :q)`,
          );
          prompt();
        });
        rl.on("close", () => { if (!stopped) shutdown("eof"); });
      }

      await done;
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
            const resolvedExpect = resolveCliExpect(opts, "tunnel");
            const allowUnpinned = !!opts["allow-unpinned"];
            if (s.sig && !resolvedExpect) requireCaller(allowUnpinned, "chat start");
            if (resolvedExpect && !s.sig) die(`--expect requires a signed suite (v2+); ${s.label} messages are unsigned`);
            const prekey = responderPrekey(s.id, { hybrid });
            const st = initResponder(sharedRoot, prekey, {
              suite: s.id,
              peer: s.sig ? { self: f.identity.pub, expect: resolvedExpect?.fingerprint ?? null, required: !allowUnpinned } : null,
            });
            const invite = opts.invite || `${sessionFile}.invite.json`;
            const bundle = s.sig
              ? prekeyBundle(f.identity, prekey, s.id, { hybrid })
              : { v: s.id, prekey: pubToWire(prekey.publicKey) }; // v1: unsigned
            writeFileSync(invite, JSON.stringify(bundle, null, 2));
            saveSession(st, sessionFile, pass);
            ok(`chat session (responder, ${s.label}${hybrid ? ", hybrid X25519+ML-KEM" : ""}) ready → ${sessionFile}`);
            ok(`${s.sig ? "signed " : ""}invite for the initiator → ${invite} (responder must receive before it can send)`);
            if (s.sig) note(false, `your identity fingerprint: ${identityFingerprint(f)} — read it to your peer so they can --expect it`);
            if (s.sig && allowUnpinned) note(true, "WARNING: the first message is accepted without proof of who sent it, because of --allow-unpinned");
          } else {
            if (!opts.invite) die("initiator needs --invite <responder-invite.json>");
            const resolvedExpect = resolveCliExpect(opts, "tunnel");
            const inv = loadInviteObject(opts.invite, f.suite);
            if (hybrid && !inv?.hybrid) die("this invite is not hybrid, so --hybrid would do nothing. The responder has to start with --hybrid");
            if (resolvedExpect && !s.sig) {
              die(`--expect requires a signed suite (v2+); ${s.label} invites are unsigned`);
            }
            if (s.sig) {
              const invFp = identityFingerprint(inv);
              assertNotRevokedCli(opts, invFp, "chat invite signer");
              if (resolvedExpect) {
                if (!invFp || normalizeFpr(invFp) !== normalizeFpr(resolvedExpect.fingerprint)) {
                  die(`invite is signed by ${invFp ?? "an unknown identity"}, expected ${resolvedExpect.fingerprint}`);
                }
                if (resolvedExpect.identity && inv.identity !== resolvedExpect.identity) {
                  die(`invite public key does not match pinned alias "@${resolvedExpect.alias}"`);
                }
              } else requirePin(!!opts["allow-unpinned"], "chat start", "this invite is signed by", invFp);
            }
            // v2: initInitiator verifies the bundle signature; v1: pass the raw key.
            const peerPrekey = s.sig ? inv : inv.prekey;
            let st;
            try { st = initInitiator(sharedRoot, peerPrekey, { suite: s.id, ...(s.sig ? { identity: f.identity, peerChecked: !!resolvedExpect } : {}) }); }
            catch (e) { die(e.message); }
            saveSession(st, sessionFile, pass);
            ok(`chat session (initiator, ${s.label}${st.hybrid ? ", hybrid X25519+ML-KEM" : ""}) ready → ${sessionFile} (send the first message)`);
            if (s.sig && !resolvedExpect) {
              note(true, `WARNING: started without checking who signed the invite (${identityFingerprint(inv)}), because of --allow-unpinned`);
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

    case "pair": {
      if (opts.help) { console.log(USAGE); return; }
      const role = opts.role;
      if (role !== "initiator" && role !== "responder") {
        die("pair needs --role initiator|responder");
      }
      if (!opts.relay) die("pair needs --relay <ws://host:port | wss://host/room/ID>");
      if (!opts.expect) die("pair requires --expect <FPR|@alias> to pin the peer's ML-DSA-87 identity (refusing silent TOFU)");
      const sessionFile = opts.session || DEFAULT_SESSION;
      if (existsSync(sessionFile) && !opts.force) {
        die(`session ${sessionFile} already exists (use --force to replace)`);
      }
      const resolvedExpect = resolveCliExpect(opts, "tunnel");
      const { isRevoked } = cliRevocationChecker(opts);
      const pass = await promptHidden("Passphrase: ");
      const flower = loadFlower(file, pass);
      const relayEp = resolveRelayOption(opts, null, flower, resolvedExpect.fingerprint);
      const tlsOpts = readTlsOptions(opts, false);
      const authToken = opts["auth-token"] || process.env.KEYFLOWER_RELAY_TOKEN || null;
      const timeoutMs = parseOptionalInt(opts["timeout-ms"], "--timeout-ms", DEFAULT_HANDSHAKE_TIMEOUT_MS, { min: 1000 });
      const maxFrameBytes = parseOptionalInt(opts["max-frame"], "--max-frame", DEFAULT_MAX_FRAME_BYTES, { min: 1024 });

      let result;
      try {
        result = await runOnlineHandshakeOverRelay({
          role,
          flower,
          endpoint: relayEp.url,
          expectPeerFingerprint: resolvedExpect.fingerprint,
          expectPeerIdentity: resolvedExpect.identity ?? null,
          topic: relayEp.topic,
          isRevoked,
          hybrid: !!opts.hybrid,
          tls: tlsOpts,
          authToken,
          maxFrameBytes,
          timeoutMs,
          stderr: opts.json ? process.stderr : process.stderr,
        });
      } catch (e) {
        die(e?.message || String(e));
      }

      saveSession(result.session, sessionFile, pass);
      // Remove any stale fast-checkpoint from an older session when --force replaced it.
      const ckptPath = `${sessionFile}.ckpt`;
      if (existsSync(ckptPath)) {
        try { unlinkSync(ckptPath); } catch {}
      }
      // A key for hidden bouquets only (picture-keys.mjs), derived on both
      // sides and never sent. The flower is read again first: the handshake can
      // wait minutes for the peer, and another command may have saved it since.
      // The session is already safe, so a problem here warns instead of failing.
      let picture = null;
      try {
        const { addPictureKey, pictureKeyName, picturePairKey } = await import("./picture-keys.mjs");
        // Named after the alias you pinned, else the start of the fingerprint.
        let alias = result.peerFingerprint.replace(/[^0-9a-z]/gi, "").slice(0, 8);
        if (/^@/.test(opts.expect)) { try { alias = pictureKeyName(opts.expect); } catch { /* keep the fingerprint */ } }
        const fresh = restore(readFileSync(file, "utf8").trim(), pass);
        picture = await addPictureKey(fresh, { key: picturePairKey(fresh.suite, result.sharedRoot), name: alias, from: "pair", peer: result.peerFingerprint });
        writeAtomic(file, backup(fresh, pass), 0o600);
      } catch (e) {
        picture = null;
        process.stderr.write(`🌼 paired, but the picture key could not be saved (${e?.message || e}); pair again with --force to use kf bouquet with this peer\n`);
      }
      result.sharedRoot.fill(0);

      if (opts.json) {
        console.log(JSON.stringify({
          ok: true,
          role,
          session: sessionFile,
          relay: relayEp.url,
          room: result.room,
          peerFingerprint: result.peerFingerprint,
          hybrid: result.hybrid,
          transcriptHash: result.transcriptHash,
          pictureKey: picture ? { name: picture.name, code: picture.code } : null,
        }));
      } else {
        ok(`paired online (${role}${result.hybrid ? ", hybrid ML-KEM-1024 + X25519" : ", ML-KEM-1024"}) with ${result.peerFingerprint} in room "${result.room}" → ${sessionFile} (0600)`);
        if (picture) ok(`picture key "${picture.name}" ready, code ${picture.code}: kf bouquet hide --to ${picture.name}`);
      }
      return;
    }

    case "relay": {
      const sub = pos[0];
      if (opts.help || !sub || sub === "help") { console.log(USAGE); return; }
      if (sub !== "serve") die(`unknown relay subcommand "${sub}" (try: kf relay serve)`);

      const listenSpec = opts.listen || "127.0.0.1:8080";
      let host = "127.0.0.1", port = 8080;
      const cleaned = listenSpec.replace(/^tcp:\/\//, "").replace(/^ws:\/\//, "").replace(/^wss:\/\//, "");
      if (cleaned.startsWith("[")) {
        const end = cleaned.indexOf("]");
        if (end === -1 || cleaned[end + 1] !== ":") die(`invalid --listen "${listenSpec}" (expected [host]:port)`);
        host = cleaned.slice(1, end);
        port = Number(cleaned.slice(end + 2));
      } else {
        const idx = cleaned.lastIndexOf(":");
        if (idx === -1) die(`invalid --listen "${listenSpec}" (expected host:port)`);
        host = cleaned.slice(0, idx) || "127.0.0.1";
        port = Number(cleaned.slice(idx + 1));
      }
      if (!Number.isInteger(port) || port < 0 || port > 65535) die(`invalid relay port in "${listenSpec}"`);

      const tlsOpts = readTlsOptions(opts, true);
      const authToken = opts["auth-token"] || process.env.KEYFLOWER_RELAY_TOKEN || null;
      const maxFrameBytes = parseOptionalInt(opts["max-frame"], "--max-frame", DEFAULT_MAX_FRAME_BYTES, { min: 1024 });
      const maxRooms = parseOptionalInt(opts["max-rooms"], "--max-rooms", DEFAULT_RELAY_MAX_ROOMS, { min: 1 });
      const maxPeersPerRoom = parseOptionalInt(opts["max-peers"], "--max-peers", DEFAULT_RELAY_MAX_PEERS_PER_ROOM, { min: 2 });
      const maxConnsPerIp = parseOptionalInt(opts["max-conns-per-ip"], "--max-conns-per-ip", DEFAULT_RELAY_MAX_CONNS_PER_IP, { min: 1 });
      const idleTimeoutMs = parseOptionalInt(opts["idle-ms"], "--idle-ms", DEFAULT_RELAY_IDLE_TIMEOUT_MS, { min: 0 });

      const relay = createRelayServer({
        host,
        port,
        tls: tlsOpts,
        authToken,
        maxFrameBytes,
        maxRooms,
        maxPeersPerRoom,
        maxConnsPerIp,
        idleTimeoutMs,
        stderr: process.stderr,
      });

      let stopping = false;
      let resolveStop;
      const donePromise = new Promise((r) => { resolveStop = r; });
      const stop = () => {
        if (stopping) return;
        stopping = true;
        note(true, "[relay] shutting down");
        relay.close().finally(resolveStop);
      };
      process.on("SIGINT", stop);
      process.on("SIGTERM", stop);

      try {
        const bound = await relay.listen();
        if (opts.json) {
          console.log(JSON.stringify({ ok: true, ...bound, maxRooms, maxPeersPerRoom, maxFrameBytes }));
        }
        await donePromise;
      } finally {
        process.off("SIGINT", stop);
        process.off("SIGTERM", stop);
      }
      return;
    }

    case "garden": {
      const sub = pos[0];
      const gardenDir = resolve(opts.dir || DEFAULT_GARDEN);
      if (opts.help || !sub || sub === "help") { console.log(USAGE); return; }

      switch (sub) {
        case "init": {
          let manifest;
          try {
            manifest = initGardenDir(gardenDir, {
              name: opts.name || null,
              topology: opts.topology || "ring",
              hub: opts.hub || null,
              force: !!opts.force,
            });
          } catch (e) { die(e?.message || String(e)); }
          ok(`initialized garden "${manifest.name}" (topology: ${manifest.topology}${manifest.hub ? `, hub: ${manifest.hub}` : ""}) → ${gardenDir}`);
          return;
        }

        case "plant": {
          const plotName = pos[1];
          if (!plotName) die("garden plant needs a plot name (e.g. kf garden plant alpha --tenant acme)");
          if (opts.recovery && !opts.bind) die("--recovery only applies with --bind");
          if (opts.provider && !opts.bind) die("--provider only applies with --bind");
          if (opts.recovery && existsSync(opts.recovery) && !opts.force) {
            die(`recovery file ${opts.recovery} already exists (use --force to replace)`);
          }
          const growN = parseOptionalInt(opts.grow, "--grow", 0, { min: 0 });
          const ownPass = !!opts["own-passphrase"] || process.env[plotEnvVar(plotName)] != null;
          const pass = await newPlotPassphrase(plotName, { ownPassphrase: ownPass });
          let res;
          try {
            res = plantInGarden(gardenDir, plotName, pass, {
              label: opts.label || plotName,
              tenant: opts.tenant || null,
              task: opts.task || null,
              growN,
              bind: !!opts.bind,
              provider: opts.provider || (opts.bind ? defaultProviderId() : null),
              recovery: opts.recovery || null,
              ownPassphrase: ownPass,
              force: !!opts.force,
            });
          } catch (e) { die(e?.message || String(e)); }
          const tags = [
            res.meta.tenant ? `tenant=${res.meta.tenant}` : null,
            res.meta.task ? `task=${res.meta.task}` : null,
            res.meta.ownPassphrase ? "own-pass" : null,
            res.boundInfo ? `bound=${res.boundInfo.provider}` : null,
          ].filter(Boolean).join(", ");
          ok(`planted plot "${plotName}" at epoch ${res.meta.epoch}${tags ? ` (${tags})` : ""} → ${res.file}`);
          if (res.boundInfo && !res.boundInfo.hardwareBound) {
            note(true, `WARNING: provider "${res.boundInfo.provider}" is a SOFTWARE MOCK (not hardware-bound; for testing only)`);
          }
          if (opts.recovery) {
            ok(`offline recovery copy (passphrase-only, NOT device-bound) → ${opts.recovery}`);
          }
          return;
        }

        case "passwd": {
          const plotName = pos[1];
          if (!plotName) die("garden passwd needs a plot name (e.g. kf garden passwd alpha)");
          const oldPass = await promptPlotPassphrase(plotName, `Current passphrase for plot "${plotName}": `);
          const nextPass = process.env.KEYFLOWER_NEW_PASSPHRASE != null
            ? process.env.KEYFLOWER_NEW_PASSPHRASE
            : await (async () => {
                const a = await promptHiddenStrict(`New passphrase for plot "${plotName}": `);
                if (!a) die("empty passphrase");
                const b = await promptHiddenStrict("Confirm passphrase: ");
                if (a !== b) die("passphrases do not match");
                return a;
              })();
          let res;
          try { res = passwdPlotInGarden(gardenDir, plotName, oldPass, nextPass); }
          catch (e) { die(e?.message || String(e)); }
          ok(`re-wrapped plot "${plotName}" under its own passphrase (${res.rekeyedEdges.length} edge endpoint(s) updated)`);
          return;
        }

        case "link": {
          if (opts.peer) {
            const plotName = opts.plot || pos[1];
            const peerName = opts["peer-name"] || pos[2];
            if (!plotName) die("external garden link needs --plot <name> (or positional plot name)");
            if (!peerName) die("external garden link needs --peer-name <name>");
            if (!opts.inbox || !opts.outbox) die("external garden link needs --inbox DIR and --outbox DIR");
            const resolvedExpect = resolveCliExpect(opts, "pollen");
            let peerPollen;
            try { peerPollen = JSON.parse(readFileSync(opts.peer, "utf8")); }
            catch { die(`cannot read peer pollen at ${opts.peer}`); }
            if (!resolvedExpect) requirePin(!!opts["allow-unpinned"], "external garden link", "the peer's pollen is signed by", identityFingerprint(peerPollen));
            const pass = await promptPlotPassphrase(plotName, `Passphrase for plot "${plotName}": `);
            assertNotRevokedCli(opts, identityFingerprint(peerPollen), "external peer pollen signer");
            if (resolvedExpect?.identity && peerPollen?.identity && peerPollen.identity !== resolvedExpect.identity) {
              die(`peer identity public key does not match pinned alias "@${resolvedExpect.alias}"`);
            }
            let ownPrekey = null;
            if (opts.prekey) {
              ownPrekey = loadPrekey(opts.prekey, pass).prekey;
            }
            let res;
            try {
              res = linkExternalInGarden(gardenDir, plotName, peerPollen, pass, {
                peerName,
                expectPeerFingerprint: resolvedExpect?.fingerprint ?? null,
                allowUnpinned: !!opts["allow-unpinned"],
                ownPrekey,
                inbox: resolve(opts.inbox),
                outbox: resolve(opts.outbox),
                force: !!opts.force,
              });
            } catch (e) { die(e?.message || String(e)); }
            if (opts.pollen) {
              writeAtomic(opts.pollen, JSON.stringify(res.ownPollen, null, 2), 0o600);
              ok(`exported matching signed pollen for "${plotName}" → ${opts.pollen}`);
            }
            ok(`linked plot "${plotName}" <-> external peer "${peerName}" (${res.peerFingerprint}) → ${res.edge.id}`);
            if (!resolvedExpect) note(true, `WARNING: linked without checking the peer's identity (${res.peerFingerprint}), because of --allow-unpinned; the garden now treats that key as this peer`);
            return;
          }

          const plotA = pos[1], plotB = pos[2];
          if (!plotA || !plotB) die("garden link needs two plot names (e.g. kf garden link alpha bravo)");
          const passSpec = await resolveGardenPassphrases(gardenDir, [plotA, plotB]);
          let edge;
          try { edge = linkInGarden(gardenDir, plotA, plotB, passSpec, { force: !!opts.force }); }
          catch (e) { die(e?.message || String(e)); }
          ok(`linked plots ${edge.a} <-> ${edge.b} → ${edge.file || `${edge.endpointA} + ${edge.endpointB}`}`);
          return;
        }

        case "wire": {
          let manifest;
          try { manifest = loadGardenManifest(gardenDir); }
          catch (e) { die(e?.message || String(e)); }
          const passSpec = await resolveGardenPassphrases(gardenDir, Object.keys(manifest.plots).sort());
          let res;
          try {
            res = wireTopologyInGarden(gardenDir, passSpec, {
              topology: opts.topology || null,
              hub: opts.hub || null,
              force: !!opts.force,
            });
          } catch (e) { die(e?.message || String(e)); }
          ok(`wired ${res.topology} topology${res.hub ? ` (hub: ${res.hub})` : ""}: ${res.created.length} created, ${res.skipped.length} kept`);
          return;
        }

        case "policy": {
          const action = pos[1] || "show";
          const policyPath = opts.policy || null;
          if (action === "show" || action === "list") {
            let info;
            try { info = inspectGardenPolicy(gardenDir, { policyPath }); }
            catch (e) { die(e?.message || String(e)); }
            if (opts.json) {
              console.log(JSON.stringify(info));
              return;
            }
            if (!info.exists) {
              console.log(`policy:     (none at ${info.file} — grant with: kf garden policy grant <plot> --tools ...)`);
              return;
            }
            console.log(`policy:     ${info.file} (default=deny, ${info.peers.length} peer(s), ${info.staleCount} stale)`);
            for (const p of info.peers) {
              const who = p.plot ? `plot:${p.plot}` : p.externalPeer ? `ext:${p.externalPeer}` : "raw";
              const state = p.active ? "active" : "STALE (run: kf garden policy sync)";
              console.log(
                `  • ${p.fingerprint} [${who}, ${state}]${p.label ? ` "${p.label}"` : ""}\n` +
                `    methods=${p.methods.join(",") || "(none)"}  tools=${p.tools.join(",") || "(none)"}` +
                (p.denyTools.length ? `  denyTools=${p.denyTools.join(",")}` : "") +
                (p.resources.length ? `  resources=${p.resources.join(",")}` : "") +
                (p.prompts.length ? `  prompts=${p.prompts.join(",")}` : "")
              );
            }
            return;
          }

          if (action === "grant") {
            const target = pos[2];
            if (!target) die("garden policy grant needs a plot name, external peer name, or fingerprint");
            const tools = parseCsvFlag(opts.tools);
            const denyTools = parseCsvFlag(opts["deny-tools"]);
            const resources = parseCsvFlag(opts.resources);
            const denyResources = parseCsvFlag(opts["deny-resources"]);
            const prompts = parseCsvFlag(opts.prompts);
            const denyPrompts = parseCsvFlag(opts["deny-prompts"]);
            let methods = parseCsvFlag(opts.methods);
            const denyMethods = parseCsvFlag(opts["deny-methods"]);
            if (!methods) {
              const auto = new Set(MCP_HANDSHAKE_METHODS);
              if (tools && tools.length) { auto.add("tools/list"); auto.add("tools/call"); }
              if (resources && resources.length) { auto.add("resources/list"); auto.add("resources/read"); }
              if (prompts && prompts.length) { auto.add("prompts/list"); auto.add("prompts/get"); }
              methods = [...auto];
            }
            const rule = {
              ...(opts.label ? { label: opts.label } : {}),
              methods,
              ...(denyMethods ? { denyMethods } : {}),
              ...(tools ? { tools } : {}),
              ...(denyTools ? { denyTools } : {}),
              ...(resources ? { resources } : {}),
              ...(denyResources ? { denyResources } : {}),
              ...(prompts ? { prompts } : {}),
              ...(denyPrompts ? { denyPrompts } : {}),
              ...(opts["allow-batch"] ? { allowBatch: true } : {}),
            };
            let res;
            try { res = grantGardenPolicy(gardenDir, target, rule, { policyPath }); }
            catch (e) { die(e?.message || String(e)); }
            ok(`granted MCP policy for "${target}" (${res.fingerprint}) → ${res.file}`);
            return;
          }

          if (action === "revoke") {
            const target = pos[2];
            if (!target) die("garden policy revoke needs a plot name, external peer name, or fingerprint");
            let res;
            try { res = revokeGardenPolicy(gardenDir, target, { policyPath }); }
            catch (e) { die(e?.message || String(e)); }
            ok(`${res.revoked ? "revoked" : "no matching rule for"} "${target}" (${res.fingerprint}) in ${res.file}`);
            return;
          }

          if (action === "sync") {
            let res;
            try { res = syncGardenPolicy(gardenDir, { policyPath }); }
            catch (e) { die(e?.message || String(e)); }
            ok(`synced MCP policy ${res.file} (${res.activeCount} active garden identity(ies), pruned ${res.removed.length} stale rule(s))`);
            return;
          }

          die(`unknown garden policy action "${action}" (try: show|grant|revoke|sync)`);
        }

        case "status":
        case "list": {
          let info;
          try { info = inspectGardenDir(gardenDir); }
          catch (e) { die(e?.message || String(e)); }
          if (opts.json) {
            console.log(JSON.stringify(info));
            return;
          }
          console.log(
            `garden:     ${info.name}\n` +
            `dir:        ${info.dir}\n` +
            `topology:   ${info.topology}${info.hub ? ` (hub: ${info.hub})` : ""}\n` +
            (info.policy ? `policy:     ${info.policy}\n` : "") +
            `plots:      ${info.plotCount}  links: ${info.linkCount}\n` +
            `viewer:     ${info.viewerUrl}`
          );
          if (info.plots.length === 0) {
            console.log("  (no plots planted yet — run: kf garden plant <name>)");
          } else {
            for (const p of info.plots) {
              const scope = [
                p.tenant ? `tenant:${p.tenant}` : null,
                p.task ? `task:${p.task}` : null,
                p.ownPassphrase ? "own-pass" : null,
                p.bound ? `hw:${p.bound}` : null,
              ].filter(Boolean).join(" ");
              console.log(
                `  • ${p.name}${scope ? ` [${scope}]` : ""}  epoch=${p.epoch}  ` +
                `health=${Math.round(p.health * 100)}% (${p.healthState})  ` +
                `view=${p.view.slice(0, 12)}... (${p.labels.join(" · ")})`
              );
            }
          }
          if (info.edges.length > 0) {
            console.log("links:");
            for (const e of info.edges) {
              console.log(`  • ${e.a} <-> ${e.b} (${e.mode}${e.peerFingerprint ? `, peer ${e.peerFingerprint}` : ""})`);
            }
          }
          if (info.alerts.length > 0) {
            console.log("alerts:");
            for (const a of info.alerts) {
              console.log(`  ! ${a.plot}: ${a.state} (${Math.round(a.health * 100)}%) — run: ${a.action}`);
            }
          }
          return;
        }

        case "view": {
          let info;
          try { info = inspectGardenDir(gardenDir); }
          catch (e) { die(e?.message || String(e)); }
          const out = {
            ...info.publicView,
            alerts: info.alerts,
            viewerUrl: info.viewerUrl,
          };
          if (opts.json) {
            console.log(JSON.stringify(out));
          } else {
            console.log(
              `garden:     ${out.name}\n` +
              `topology:   ${out.topology}${out.hub ? ` (hub: ${out.hub})` : ""}\n` +
              `plots:      ${out.plots.length}  edges: ${out.edges.length}\n` +
              `viewer:     ${out.viewerUrl}`
            );
            for (const p of out.plots) {
              console.log(`  • ${p.name}: view=${p.view}  health=${Math.round(p.health * 100)}% (${p.healthState})  species=${p.labels.join(" · ")}`);
            }
          }
          return;
        }

        case "rotate": {
          const plotName = pos[1];
          if (!plotName) die("garden rotate needs a plot name (e.g. kf garden rotate alpha)");
          const pass = await promptPlotPassphrase(plotName, `Passphrase for plot "${plotName}": `);
          let rot;
          try { rot = rotatePlotStorageInGarden(gardenDir, plotName, pass); }
          catch (e) { die(e?.message || String(e)); }
          ok(`rotated storage key for plot "${plotName}": retired ${rot.retired}, current ${rot.current}`);
          return;
        }

        case "retire": {
          const plotName = pos[1];
          if (!plotName) die("garden retire needs a plot name (e.g. kf garden retire task-a --scrub)");
          const hasPlotEnv = process.env[plotEnvVar(plotName)] != null || process.env.KEYFLOWER_PASSPHRASE != null;
          const emitRevocation = opts["emit-revocation"] ?? null;
          const emergencyScrub = !!(opts.scrub && opts.force && !emitRevocation && !hasPlotEnv && !process.stdin.isTTY);
          if (emitRevocation && !hasPlotEnv && !process.stdin.isTTY) {
            die(`garden retire --emit-revocation requires the plot passphrase to sign the revocation certificate`);
          }
          const pass = emergencyScrub ? null : await promptPlotPassphrase(plotName, `Passphrase for plot "${plotName}": `);
          const retireSessions = opts["retire-session"] ? [opts["retire-session"]] : [];
          const policyPaths = opts.policy ? [opts.policy] : [];
          let res;
          try {
            res = retireInGarden(gardenDir, plotName, pass, {
              scrub: !!opts.scrub,
              retireSessions,
              policyPaths,
              ...(emitRevocation !== null ? { emitRevocation } : {}),
              ...(opts.reason !== undefined ? { revocationReason: opts.reason } : {}),
            });
          } catch (e) { die(e?.message || String(e)); }
          const details = [
            `removed ${res.removedEdges.length} link(s)`,
            res.scrubbedFlower ? "scrubbed flower file" : "advanced task epoch",
            res.revocationFile ? `emitted revocation cert → ${res.revocationFile}` : null,
            res.scrubbedSessions.length ? `scrubbed ${res.scrubbedSessions.length} session file(s)` : null,
            res.revokedPolicies.length ? `revoked from ${res.revokedPolicies.length} policy file(s)` : null,
          ].filter(Boolean).join(", ");
          ok(`retired plot "${plotName}" (${details})`);
          return;
        }

        case "live": {
          const intervalMs = parseOptionalInt(opts.interval, "--interval", 10_000, { min: 10 });
          const migrateMs = parseOptionalInt(opts["migrate-ms"], "--migrate-ms", 60_000, { min: 10 });
          const pollMs = parseOptionalInt(opts["poll-ms"], "--poll-ms", 200, { min: 10 });
          const resendAfter = parseOptionalInt(opts["resend-after"], "--resend-after", 3, { min: 1 });
          const maxTicks = opts.ticks != null ? parseOptionalInt(opts.ticks, "--ticks", 0, { min: 1 }) : null;
          const maxMigrations = opts.migrations != null ? parseOptionalInt(opts.migrations, "--migrations", 0, { min: 1 }) : null;
          const transport = opts.transport || "filedrop";
          if (transport !== "filedrop" && transport !== "memory") {
            die('--transport must be "filedrop" or "memory"');
          }
          const jsonMode = !!opts.json;
          const replMode = !!opts.repl;

          let manifest;
          try { manifest = loadGardenManifest(gardenDir); }
          catch (e) { die(e?.message || String(e)); }
          const passSpec = await resolveGardenPassphrases(gardenDir, Object.keys(manifest.plots).sort());
          let garden;
          try {
            garden = openGardenRuntime(gardenDir, passSpec, {
              intervalMs,
              migrateMs,
              pollMs,
              resendAfter,
              transport,
            });
          } catch (e) { die(e?.message || String(e)); }

          const emit = (obj, humanLine, { toStdout = false } = {}) => {
            if (jsonMode) process.stdout.write(JSON.stringify(obj) + "\n");
            else if (humanLine) {
              if (toStdout) process.stdout.write(humanLine + "\n");
              else process.stderr.write(humanLine + "\n");
            }
          };

          let totalTicks = 0;
          let totalMigrations = 0;
          let stopped = false;
          let rl = null;
          let keepAlive = null;
          let resolveDone;
          const done = new Promise((r) => { resolveDone = r; });

          const shutdown = (reason) => {
            if (stopped) return;
            stopped = true;
            if (keepAlive) { clearInterval(keepAlive); keepAlive = null; }
            clearInterval(crlTimer);
            process.off("SIGINT", onSigInt);
            process.off("SIGTERM", onSigTerm);
            if (rl) { try { rl.close(); } catch {} rl = null; }
            const finalStatus = garden.alive ? { plots: garden.size, links: garden.linkCount } : { plots: 0, links: 0 };
            garden.stop();
            emit(
              { event: "stop", reason, totalTicks, totalMigrations, wiped: true, ...finalStatus },
              `🌼 garden "${garden.name}" stopped (${reason}); ${totalTicks} tick(s), ${totalMigrations} migration(s), all living roots wiped from RAM`,
            );
            resolveDone();
          };
          const onSigInt = () => shutdown("SIGINT");
          const onSigTerm = () => shutdown("SIGTERM");
          process.on("SIGINT", onSigInt);
          process.on("SIGTERM", onSigTerm);

          const maybeFinish = () => {
            if (stopped) return;
            const ticksDone = maxTicks == null || totalTicks >= maxTicks;
            const migsDone = maxMigrations == null || totalMigrations >= maxMigrations;
            if ((maxTicks != null || maxMigrations != null) && ticksDone && migsDone) {
              shutdown("limit");
            }
          };

          garden.on("tick", (e) => {
            totalTicks++;
            const pheno = phenotypeFromTag(e.view);
            emit(
              { event: "tick", plot: e.plot, tenant: e.tenant, task: e.task, epoch: e.epoch, view: e.view, species: pheno.species },
              `🌼 [${e.plot}] tick epoch=${e.epoch} view=${e.view}`,
            );
            maybeFinish();
          });

          garden.on("migration-sent", (e) => {
            emit(
              { event: "migration-sent", link: e.link, from: e.from, to: e.to, why: e.why, stepped: e.stepped, bytes: e.bytes },
              `🌼 [${e.link}] sent ${e.why} (${e.from} -> ${e.to}, ${e.bytes} B)`,
            );
          });

          garden.on("migrated", (e) => {
            totalMigrations++;
            emit(
              { event: "migrated", link: e.link, plot: e.plot, peer: e.peer, received: e.received, epoch: e.epoch, view: e.view },
              `🌼 [${e.link}] migrated ${e.plot} <- ${e.peer} (epoch ${e.epoch}, #${e.received})`,
            );
            maybeFinish();
          });

          // The revocation list, now and every two seconds: a revoked peer loses its
          // links, the other plots live on.
          garden.on("revoked", (e) => {
            emit({ event: "revoked", ...e }, `🌼 [${e.link}] cut: ${e.fingerprint} is revoked`);
          });
          const cutRevoked = () => garden.alive && garden.dropRevoked(cliRevocationChecker(opts).isRevoked);
          cutRevoked();
          const crlTimer = setInterval(cutRevoked, 2000);

          garden.on("rejected", (e) => {
            emit(
              { event: "rejected", link: e.link, plot: e.plot, peer: e.peer, reason: e.reason },
              `kf: [${e.link}] rejected migrant on ${e.plot}: ${e.reason}`,
            );
          });

          garden.on("restarted", (e) => {
            emit({ event: "restarted", ...e }, `🌼 [${e.link}] ${e.plot}: ${e.why === "peer" ? "the peer started over" : `no answer for ${e.waited} intervals, starting over`}`);
          });

          garden.on("retire", (e) => {
            emit(
              { event: "retire", ...e },
              `🌼 retired plot "${e.plot}" in RAM (removed ${e.removedLinks.length} link(s))`,
            );
          });

          garden.on("error", (e) => {
            emit(
              { event: "error", plot: e.plot, message: e.error?.message || String(e.error) },
              `kf: [${e.plot}] error: ${e.error?.message || String(e.error)}`,
            );
          });

          const startStatus = garden.status();
          emit(
            {
              event: "start",
              name: startStatus.name,
              topology: startStatus.topology,
              hub: startStatus.hub,
              transport,
              plotCount: startStatus.plotCount,
              linkCount: startStatus.linkCount,
              plots: startStatus.plots.map((p) => ({
                name: p.name, tenant: p.tenant, task: p.task, epoch: p.epoch, view: p.view, health: p.health, healthState: p.healthState,
              })),
              alerts: startStatus.alerts,
              viewerUrl: startStatus.viewerUrl,
            },
            `🌼 garden "${startStatus.name}" live in RAM (${startStatus.plotCount} plots, ${startStatus.linkCount} ${transport} links, topology=${startStatus.topology})` +
              (replMode ? " — REPL: :status, :view, :key <plot> [purpose] [bytes], :tick [plot], :step, :retire <plot>, :q" : ""),
          );

          garden.start();
          keepAlive = setInterval(() => {}, 60_000);

          if (replMode) {
            const isTTY = !!process.stdin.isTTY;
            const prompt = () => { if (isTTY && !jsonMode && !stopped) process.stderr.write("garden> "); };
            rl = createInterface({ input: process.stdin, terminal: false });
            prompt();
            rl.on("line", (raw) => {
              if (stopped) return;
              const line = raw.trim();
              if (!line) { prompt(); return; }
              const parts = line.split(/\s+/);
              const op = parts[0];
              if (op === ":q" || op === ":quit") { shutdown("quit"); return; }
              if (op === ":help") {
                emit(
                  { event: "help", commands: [":status", ":view", ":key <plot> [purpose] [bytes]", ":tick [plot]", ":step", ":retire <plot>", ":q"] },
                  "commands: :status | :view | :key <plot> [purpose] [bytes] | :tick [plot] | :step | :retire <plot> | :q",
                );
                prompt();
                return;
              }
              if (op === ":status") {
                const st = garden.status();
                emit(
                  { event: "status", ...st },
                  `garden "${st.name}": ${st.plotCount} plots, ${st.linkCount} links, ${st.alerts.length} alert(s)`,
                  { toStdout: true },
                );
                prompt();
                return;
              }
              if (op === ":view") {
                const pv = garden.publicView();
                emit(
                  { event: "view", ...pv },
                  `viewer: ${pv.viewerUrl}`,
                  { toStdout: true },
                );
                prompt();
                return;
              }
              if (op === ":tick") {
                const target = parts[1];
                try {
                  if (target) garden.tick(target);
                  else garden.tickAll();
                } catch (e) {
                  emit({ event: "error", message: e?.message || String(e) }, `kf: ${e?.message || String(e)}`);
                }
                prompt();
                return;
              }
              if (op === ":step") {
                const sent = garden.stepMigrations();
                emit(
                  { event: "step", sent },
                  `🌼 stepped garden migrations (${sent} migrant(s) sent)`,
                  { toStdout: true },
                );
                prompt();
                return;
              }
              if (op === ":key") {
                const plotName = parts[1];
                const purpose = parts[2] || "session";
                const bytes = parts[3] != null ? Number(parts[3]) : 32;
                if (!plotName) {
                  emit({ event: "error", message: ":key requires a plot name" }, "kf: usage: :key <plot> [purpose] [bytes]");
                  prompt();
                  return;
                }
                if (!Number.isInteger(bytes) || bytes < 1 || bytes > 256) {
                  emit({ event: "error", message: "key length must be an integer 1..256" }, "kf: key length must be an integer 1..256");
                  prompt();
                  return;
                }
                try {
                  const keyHex = garden.epochKey(plotName, purpose, bytes).toString("hex");
                  const ep = garden.getPlot(plotName).living.epoch;
                  emit(
                    { event: "key", plot: plotName, epoch: ep, purpose, bytes, key: keyHex },
                    `key ${plotName}/${purpose} (epoch ${ep}): ${keyHex}`,
                    { toStdout: true },
                  );
                } catch (e) {
                  emit({ event: "error", message: e?.message || String(e) }, `kf: ${e?.message || String(e)}`);
                }
                prompt();
                return;
              }
              if (op === ":retire") {
                const plotName = parts[1];
                if (!plotName) {
                  emit({ event: "error", message: ":retire requires a plot name" }, "kf: usage: :retire <plot>");
                  prompt();
                  return;
                }
                try {
                  garden.retirePlot(plotName);
                } catch (e) {
                  emit({ event: "error", message: e?.message || String(e) }, `kf: ${e?.message || String(e)}`);
                }
                prompt();
                return;
              }
              emit(
                { event: "error", message: `unknown command "${op}"` },
                `kf: unknown command "${op}" (try :status, :view, :key, :tick, :step, :retire, :help, :q)`,
              );
              prompt();
            });
            rl.on("close", () => { if (!stopped) shutdown("eof"); });
          }

          await done;
          return;
        }

        default:
          die(`unknown garden subcommand "${sub}" (try: kf garden init|plant|passwd|link|wire|policy|status|list|view|rotate|retire|live)`);
      }
    }

    case "id": {
      const sub = pos[0];
      if (opts.help || !sub || sub === "help") { console.log(USAGE); return; }

      const readBoundedArtifact = (src, maxBytes, label) => {
        if (src !== "-") {
          let st;
          try { st = statSync(src); }
          catch { die(`cannot read ${label} at ${src}`); }
          if (st.size > maxBytes) {
            die(`${label} exceeds maximum size of ${maxBytes} bytes (got ${st.size})`);
          }
          try { return readFileSync(src); }
          catch { die(`cannot read ${label} at ${src}`); }
        }
        try { return readFileSync(0); }
        catch { die(`cannot read ${label} from stdin`); }
      };

      switch (sub) {
        case "export": {
          const pass = await promptHidden("Passphrase: ");
          const f = loadFlower(file, pass);

          let claims;
          if (Array.isArray(opts.claim) && opts.claim.length > 0) {
            claims = {};
            for (const entry of opts.claim) {
              if (typeof entry !== "string") die("--claim expects KEY=VALUE");
              const eq = entry.indexOf("=");
              if (eq <= 0) die(`invalid --claim "${entry}" (expected KEY=VALUE with non-empty KEY)`);
              const k = entry.slice(0, eq);
              const v = entry.slice(eq + 1);
              if (Object.hasOwn(claims, k)) die(`duplicate --claim key "${k}"`);
              claims[k] = v;
            }
          }

          let expiresInDays;
          if (opts["expires-days"] != null) {
            expiresInDays = Number(opts["expires-days"]);
            if (!Number.isFinite(expiresInDays) || expiresInDays <= 0) {
              die("--expires-days must be a positive number");
            }
          }

          let card;
          try {
            card = exportIdentityCard(f, {
              ...(opts.label !== undefined ? { label: opts.label } : {}),
              ...(opts.expires !== undefined ? { expiresAt: opts.expires } : {}),
              ...(expiresInDays !== undefined ? { expiresInDays } : {}),
              ...(claims !== undefined ? { claims } : {}),
            });
          } catch (e) { die(e?.message || String(e)); }

          const fp = identityFingerprint(f);
          const toStdout = opts.out == null || opts.out === "-";
          const json = JSON.stringify(card, null, opts.out === "-" ? 0 : 2);
          if (opts.out === "-") {
            process.stdout.write(json + "\n");
          } else if (opts.out) {
            writeAtomic(opts.out, json + "\n", 0o644);
            ok(`identity card (public, zero-secret) → ${opts.out}`);
          } else {
            console.log(json);
          }
          if (fp) note(toStdout, `identity fingerprint: ${fp} (public card — safe to publish or pin)`);
          return;
        }

        case "inspect": {
          const src = pos[1];
          if (!src) die("id inspect needs a card file (or - for stdin)");
          const raw = readBoundedArtifact(src, ID_CARD_MAX_BYTES, "identity card");
          const { isRevoked } = cliRevocationChecker(opts);
          let info;
          try { info = inspectIdentityCard(raw, { isRevoked }); }
          catch (e) { die(e?.message || String(e)); }

          const allowed = info.valid || (!!opts["allow-expired"] && info.signatureValid && info.expired && !info.revoked);
          if (opts.json) {
            console.log(JSON.stringify(info, null, 2));
          } else {
            const suiteText = info.suite != null
              ? (() => { try { return getSuite(info.suite).label; } catch { return `v${info.suite}`; } })()
              : "unknown";
            const claimKeys = info.claims ? Object.keys(info.claims) : [];
            const claimsText = claimKeys.length
              ? claimKeys.map((k) => `${k}=${info.claims[k]}`).join(", ")
              : "none";
            const statusText = info.valid
              ? "valid"
              : (info.revoked
                ? "REVOKED (local CRL)"
                : (info.signatureValid && info.expired
                  ? `EXPIRED (${info.expiresAt})`
                  : `INVALID (${info.error || "failed verification"})`));
            console.log(
              `kind:        ${info.kind ?? "unknown"}\n` +
              `suite:       ${suiteText}\n` +
              `label:       ${info.label ?? "unknown"}\n` +
              `fingerprint: ${info.fingerprint ?? "n/a"}\n` +
              `createdAt:   ${info.createdAt ?? "unknown"}\n` +
              `expiresAt:   ${info.expiresAt ?? "none"}\n` +
              `claims:      ${claimsText}\n` +
              `signature:   ${info.signatureValid ? "valid" : "INVALID"}\n` +
              `revoked:     ${info.revoked ? "YES" : "no"}\n` +
              `status:      ${statusText}`
            );
          }
          if (!allowed) process.exitCode = 1;
          return;
        }

        case "sign": {
          const src = pos[1];
          if (!src) die("id sign needs a file (or - for stdin)");
          if (src === "-" && process.env.KEYFLOWER_PASSPHRASE == null) {
            die("cannot prompt for passphrase while reading payload from stdin; set KEYFLOWER_PASSPHRASE");
          }
          if (src !== "-") {
            let st;
            try { st = statSync(src); }
            catch { die(`cannot read payload at ${src}`); }
            if (st.isDirectory()) die(`cannot sign directory ${src}`);
          }

          const pass = await promptHidden("Passphrase: ");
          const f = loadFlower(file, pass);
          const context = opts.context !== undefined ? opts.context : DEFAULT_SIGN_CONTEXT;
          const toStdout = opts.out === "-" || (src === "-" && !opts.out);
          const out = toStdout ? null : (opts.out || `${src}.kfsig`);

          const stream = src === "-" ? process.stdin : createReadStream(src);
          let sigDoc;
          try {
            sigDoc = await signArtifactStream(f, stream, { context });
          } catch (e) {
            if (src !== "-" && typeof stream.destroy === "function") stream.destroy();
            die(e?.message || String(e));
          }

          const fp = identityFingerprint(f);
          const json = JSON.stringify(sigDoc, null, opts.out === "-" ? 0 : 2);
          if (toStdout) {
            process.stdout.write(json + "\n");
            note(true, `signed ${srcName(src)} (context: ${sigDoc.context}, fingerprint: ${fp})`);
          } else {
            writeAtomic(out, json + "\n", 0o644);
            if (opts.json) {
              console.log(JSON.stringify({
                signed: true,
                file: srcName(src),
                out,
                suite: sigDoc.v,
                kind: sigDoc.kind,
                context: sigDoc.context,
                digest: sigDoc.digest,
                fingerprint: fp,
                signedAt: sigDoc.signedAt,
              }, null, 2));
            } else {
              ok(`signed ${srcName(src)} → ${out} (context: ${sigDoc.context}, fingerprint: ${fp})`);
            }
          }
          return;
        }

        case "verify": {
          const isDetached = opts.sig !== undefined || pos[2] !== undefined || opts.context !== undefined;
          if (isDetached) {
            if (opts.sig !== undefined && pos[2] !== undefined) {
              die("specify detached signature via --sig <file.kfsig> or as second argument, not both");
            }
            const payloadSrc = pos[1];
            if (!payloadSrc) die("id verify needs a payload file (or - for stdin) with --sig <file.kfsig>");
            const sigSrc = opts.sig ?? pos[2] ?? (payloadSrc !== "-" && existsSync(`${payloadSrc}.kfsig`) ? `${payloadSrc}.kfsig` : null);
            if (!sigSrc) {
              die("id verify with --context requires --sig <file.kfsig> (or <file.kfsig> as second argument)");
            }
            if (payloadSrc === "-" && sigSrc === "-") {
              die("cannot read both payload and detached signature from stdin");
            }
            if (payloadSrc !== "-") {
              let st;
              try { st = statSync(payloadSrc); }
              catch { die(`cannot read payload at ${payloadSrc}`); }
              if (st.isDirectory()) die(`cannot verify directory ${payloadSrc}`);
            }

            const resolvedExpect = resolveCliExpect(opts, "sign");
            const { isRevoked } = cliRevocationChecker(opts);
            const rawSig = readBoundedArtifact(sigSrc, DETACHED_SIG_MAX_BYTES, "detached signature");
            const expectedContext = opts.context !== undefined ? opts.context : DEFAULT_SIGN_CONTEXT;
            const stream = payloadSrc === "-" ? process.stdin : createReadStream(payloadSrc);
            let res;
            try {
              res = await verifyArtifactStream(rawSig, stream, {
                expectedContext,
                expectFingerprint: resolvedExpect?.fingerprint ?? null,
                expectIdentity: resolvedExpect?.identity ?? null,
                isRevoked,
              });
            } catch (e) {
              if (payloadSrc !== "-" && typeof stream.destroy === "function") stream.destroy();
              die(e?.message || String(e));
            }

            const output = resolvedExpect?.alias
              ? { ...res, pinnedAlias: resolvedExpect.alias }
              : res;
            if (opts.json) {
              console.log(JSON.stringify(output, null, 2));
            } else {
              const pinNote = resolvedExpect ? (resolvedExpect.alias ? `, pinned @${resolvedExpect.alias}` : ", pinned") : "; signer NOT pinned: pass --expect";
              ok(
                `verified detached signature for ${srcName(payloadSrc)} ` +
                `(context: ${res.context}, suite v${res.suite}, fingerprint: ${res.fingerprint}${pinNote})`,
              );
            }
            return;
          }

          const src = pos[1];
          if (!src) die("id verify needs a card file (or - for stdin), or <file> --sig <file.kfsig>");
          const resolvedExpect = resolveCliExpect(opts, "sign");
          const { isRevoked } = cliRevocationChecker(opts);
          const raw = readBoundedArtifact(src, ID_CARD_MAX_BYTES, "identity card");
          let res;
          try {
            res = verifyIdentityCard(raw, {
              expectFingerprint: resolvedExpect?.fingerprint ?? null,
              expectIdentity: resolvedExpect?.identity ?? null,
              isRevoked,
            });
          } catch (e) {
            const msg = e?.message || String(e);
            if (msg.includes(`"${DETACHED_SIG_KIND}"`)) {
              die(`${msg} (to verify a detached signature, run: kf id verify <file|-> --sig ${src})`);
            }
            die(msg);
          }

          const output = resolvedExpect?.alias
            ? { ...res, pinnedAlias: resolvedExpect.alias }
            : res;
          if (opts.json) {
            console.log(JSON.stringify(output, null, 2));
          } else {
            const pinNote = resolvedExpect ? (resolvedExpect.alias ? `, pinned @${resolvedExpect.alias}` : ", pinned") : "; NOT pinned: compare the fingerprint, or pass --expect";
            ok(`verified identity card "${res.label}" (suite v${res.suite}, fingerprint: ${res.fingerprint}${pinNote}${res.expiresAt ? `, expires ${res.expiresAt}` : ""})`);
          }
          return;
        }

        case "challenge": {
          if (!opts.audience) die("id challenge requires --audience <AUD>");
          let ttlSec;
          if (opts.ttl != null) {
            ttlSec = Number(opts.ttl);
            if (!Number.isFinite(ttlSec)) die("--ttl must be a finite number in [1, 300]");
          }

          let challenge;
          try {
            challenge = createChallenge({
              audience: opts.audience,
              ...(ttlSec !== undefined ? { ttlSec } : {}),
              ...(opts.binding !== undefined ? { binding: opts.binding } : {}),
            });
          } catch (e) { die(e?.message || String(e)); }

          const toStdout = opts.out == null || opts.out === "-";
          const json = JSON.stringify(challenge, null, opts.out === "-" ? 0 : 2);
          if (opts.out === "-") {
            process.stdout.write(json + "\n");
            note(true, `issued challenge for "${challenge.audience}" (expires ${challenge.expiresAt})`);
          } else if (opts.out) {
            writeAtomic(opts.out, json + "\n", 0o644);
            if (opts.json) {
              console.log(JSON.stringify({ issued: true, out: opts.out, challenge }, null, 2));
            } else {
              ok(`issued challenge for "${challenge.audience}" (expires ${challenge.expiresAt}) → ${opts.out}`);
            }
          } else {
            console.log(json);
            note(toStdout, `issued challenge for "${challenge.audience}" (expires ${challenge.expiresAt})`);
          }
          return;
        }

        case "prove": {
          const src = pos[1];
          if (!src) die("id prove needs a challenge file (or - for stdin)");
          if (src === "-" && process.env.KEYFLOWER_PASSPHRASE == null) {
            die("cannot prompt for passphrase while reading challenge from stdin; set KEYFLOWER_PASSPHRASE");
          }
          let clockSkewSec;
          if (opts["clock-skew"] != null) {
            clockSkewSec = Number(opts["clock-skew"]);
            if (!Number.isFinite(clockSkewSec)) die("--clock-skew must be a finite number in [0, 300]");
          }

          const rawChallenge = readBoundedArtifact(src, ID_CHALLENGE_MAX_BYTES, "identity challenge");
          const pass = await promptHidden("Passphrase: ");
          const f = loadFlower(file, pass);

          let proof;
          try {
            proof = proveChallenge(f, rawChallenge, {
              expectAudience: opts.audience ?? null,
              ...(opts.binding !== undefined ? { expectBinding: opts.binding } : {}),
              ...(clockSkewSec !== undefined ? { clockSkewSec } : {}),
            });
          } catch (e) { die(e?.message || String(e)); }

          const fp = identityFingerprint(f);
          const toStdout = opts.out == null || opts.out === "-";
          const json = JSON.stringify(proof, null, opts.out === "-" ? 0 : 2);
          if (opts.out === "-") {
            process.stdout.write(json + "\n");
            note(true, `proved possession for "${proof.audience}" (fingerprint: ${fp})`);
          } else if (opts.out) {
            writeAtomic(opts.out, json + "\n", 0o644);
            if (opts.json) {
              console.log(JSON.stringify({
                proved: true,
                out: opts.out,
                suite: proof.v,
                kind: proof.kind,
                nonce: proof.nonce,
                audience: proof.audience,
                issuedAt: proof.issuedAt,
                expiresAt: proof.expiresAt,
                binding: proof.binding ?? null,
                fingerprint: fp,
              }, null, 2));
            } else {
              ok(`proved possession for "${proof.audience}" (fingerprint: ${fp}) → ${opts.out}`);
            }
          } else {
            console.log(json);
            note(toStdout, `proved possession for "${proof.audience}" (fingerprint: ${fp})`);
          }
          return;
        }

        case "verify-proof": {
          const proofSrc = pos[1];
          if (!proofSrc) die("id verify-proof needs a proof file (or - for stdin)");
          if (!opts.audience) die("id verify-proof requires --audience <AUD>");
          if (proofSrc === "-" && opts.challenge === "-") {
            die("cannot read both proof and challenge from stdin");
          }
          let clockSkewSec;
          if (opts["clock-skew"] != null) {
            clockSkewSec = Number(opts["clock-skew"]);
            if (!Number.isFinite(clockSkewSec)) die("--clock-skew must be a finite number in [0, 300]");
          }

          const resolvedExpect = resolveCliExpect(opts, "auth");
          const { isRevoked } = cliRevocationChecker(opts);
          const rawProof = readBoundedArtifact(proofSrc, ID_PROOF_MAX_BYTES, "identity proof");
          const rawChallenge = opts.challenge !== undefined
            ? readBoundedArtifact(opts.challenge, ID_CHALLENGE_MAX_BYTES, "identity challenge")
            : null;

          let res;
          try {
            res = verifyChallengeProof(rawProof, {
              audience: opts.audience,
              challenge: rawChallenge,
              expectedNonce: opts.nonce ?? null,
              ...(opts.binding !== undefined ? { binding: opts.binding } : {}),
              expectFingerprint: resolvedExpect?.fingerprint ?? null,
              expectIdentity: resolvedExpect?.identity ?? null,
              isRevoked,
              ...(clockSkewSec !== undefined ? { clockSkewSec } : {}),
            });
          } catch (e) { die(e?.message || String(e)); }

          const output = resolvedExpect?.alias
            ? { ...res, pinnedAlias: resolvedExpect.alias }
            : res;
          if (opts.json) {
            console.log(JSON.stringify(output, null, 2));
          } else {
            const pinNote = (resolvedExpect ? (resolvedExpect.alias ? `, pinned @${resolvedExpect.alias}` : ", pinned") : "; signer NOT pinned: pass --expect")
              + (rawChallenge == null && opts.nonce == null ? "; NOT checked against your challenge, so a recorded proof would pass too: pass --challenge" : "");
            const bindNote = res.binding ? `, binding: ${res.binding}` : "";
            ok(
              `verified identity proof for "${res.audience}" ` +
              `(suite v${res.suite}, fingerprint: ${res.fingerprint}${pinNote}${bindNote})`,
            );
          }
          return;
        }

        case "trust": {
          const alias = pos[1];
          const src = pos[2];
          if (!alias || (!src && !opts.rotation)) {
            die("id trust needs <alias> <card.id.json | -> (or <alias> --rotation <cert.rotate.json>)");
          }
          if (src === "-" && opts.rotation === "-") {
            die("cannot read both identity card and rotation certificate from stdin");
          }
          if (opts.scopes !== undefined && opts.scope !== undefined) {
            die("specify either --scopes or --scope, not both");
          }
          let scopes;
          const rawScopes = opts.scopes !== undefined ? opts.scopes : opts.scope;
          if (rawScopes !== undefined) {
            scopes = parseCsvFlag(rawScopes);
            if (!scopes || scopes.length === 0) {
              die(`--scopes must list at least one canonical scope (${TRUST_SCOPES.join(", ")})`);
            }
          }
          let expiresInDays;
          if (opts["expires-days"] != null) {
            expiresInDays = Number(opts["expires-days"]);
            if (!Number.isFinite(expiresInDays) || expiresInDays <= 0) {
              die("--expires-days must be a positive number");
            }
          }
          if (opts.expect != null && String(opts.expect).trim().startsWith("@")) {
            die("id trust --expect takes a raw 32-hex fingerprint for out-of-band confirmation, not @alias");
          }

          const storePath = trustStorePathFor(opts);
          const { crl, isRevoked } = cliRevocationChecker(opts);
          let store;
          try { store = loadTrustStore(storePath); }
          catch (e) { die(e?.message || String(e)); }

          const rawRotation = opts.rotation !== undefined
            ? readBoundedArtifact(opts.rotation, ID_ROTATE_MAX_BYTES, "rotation certificate")
            : null;

          let res;
          try {
            if (src) {
              const raw = readBoundedArtifact(src, ID_CARD_MAX_BYTES, "identity card");
              res = trustPeer(store, alias, raw, {
                ...(scopes !== undefined ? { scopes } : {}),
                ...(opts.expires !== undefined ? { expiresAt: opts.expires } : {}),
                ...(expiresInDays !== undefined ? { expiresInDays } : {}),
                ...(opts.note !== undefined ? { note: opts.note } : {}),
                expectFingerprint: opts.expect ?? null,
                force: !!opts.force,
                rotationCert: rawRotation,
                crl,
                isRevoked,
              });
            } else {
              res = rotateTrustedPeer(store, alias, rawRotation, {
                ...(scopes !== undefined ? { scopes } : {}),
                ...(opts.expires !== undefined ? { expiresAt: opts.expires } : {}),
                ...(expiresInDays !== undefined ? { expiresInDays } : {}),
                ...(opts.note !== undefined ? { note: opts.note } : {}),
                expectNewFingerprint: opts.expect ?? null,
                crl,
                isRevoked,
              });
            }
            saveTrustStore(storePath, res.store);
          } catch (e) { die(e?.message || String(e)); }

          if (opts.json) {
            console.log(JSON.stringify({
              action: res.action,
              alias: res.alias,
              previousFingerprint: res.previousFingerprint,
              storePath,
              peer: res.entry,
            }, null, 2));
          } else {
            ok(
              `${res.action} trusted peer @${res.alias} (${res.entry.fingerprint}, scopes: ${res.entry.scopes.join(",")}` +
              `${res.entry.expiresAt ? `, expires ${res.entry.expiresAt}` : ""}) → ${storePath}`,
            );
          }
          return;
        }

        case "list": {
          const storePath = trustStorePathFor(opts);
          const { isRevoked } = cliRevocationChecker(opts);
          let store, peers;
          try {
            store = loadTrustStore(storePath);
            peers = listTrustedPeers(store, { scope: opts.scope ?? null, isRevoked });
          } catch (e) { die(e?.message || String(e)); }

          if (opts.json) {
            console.log(JSON.stringify(peers, null, 2));
            return;
          }
          if (peers.length === 0) {
            ok(`no trusted peers in ${storePath}${opts.scope ? ` (scope: ${opts.scope})` : ""}`);
            return;
          }
          for (const p of peers) {
            const exp = p.expiresAt ? `${p.expiresAt}${p.expired ? " [EXPIRED]" : ""}` : "none";
            const revTag = p.revoked ? " [REVOKED]" : "";
            console.log(
              `@${p.alias}${revTag}\n` +
              `  fingerprint: ${p.fingerprint}\n` +
              `  suite:       v${p.suite}\n` +
              `  scopes:      ${p.scopes.join(", ")}\n` +
              `  addedAt:     ${p.addedAt}\n` +
              `  expiresAt:   ${exp}` +
              (p.note ? `\n  note:        ${p.note}` : ""),
            );
          }
          return;
        }

        case "untrust": {
          const alias = pos[1];
          if (!alias) die("id untrust needs <alias>");
          const storePath = trustStorePathFor(opts);
          let store, res;
          try {
            store = loadTrustStore(storePath);
            res = untrustPeer(store, alias);
            saveTrustStore(storePath, res.store);
          } catch (e) { die(e?.message || String(e)); }

          if (opts.json) {
            console.log(JSON.stringify({
              removed: true,
              alias: res.alias,
              fingerprint: res.removed.fingerprint,
              storePath,
            }, null, 2));
          } else {
            ok(`removed trusted peer @${res.alias} (${res.removed.fingerprint}) from ${storePath}`);
          }
          return;
        }

        case "revoke": {
          const reason = opts.reason !== undefined ? opts.reason : DEFAULT_REVOCATION_REASON;
          const prepare = !!opts.prepare;
          const pass = await promptHidden("Passphrase: ");
          const f = loadFlower(file, pass);

          let cert;
          try { cert = createRevocationCert(f, { reason }); }
          catch (e) { die(e?.message || String(e)); }

          const fp = identityFingerprint(f);
          const toStdout = opts.out == null || opts.out === "-";
          const json = JSON.stringify(cert, null, opts.out === "-" ? 0 : 2);
          if (opts.out === "-") {
            process.stdout.write(json + "\n");
            note(true, `signed revocation certificate for ${fp} (reason: ${cert.reason}${prepare ? ", prepared for offline safekeeping" : ""})`);
          } else if (opts.out) {
            const mode = prepare ? 0o600 : 0o644;
            writeAtomic(opts.out, json + "\n", mode);
            if (opts.json) {
              console.log(JSON.stringify({
                revoked: true,
                prepared: prepare,
                mode: `0${mode.toString(8)}`,
                out: opts.out,
                suite: cert.v,
                kind: cert.kind,
                fingerprint: fp,
                reason: cert.reason,
                revokedAt: cert.revokedAt,
              }, null, 2));
            } else {
              ok(
                `${prepare ? "prepared offline " : ""}revocation certificate for ${fp} ` +
                `(reason: ${cert.reason}, mode 0${mode.toString(8)}) → ${opts.out}`,
              );
            }
          } else {
            console.log(json);
            note(toStdout, `signed revocation certificate for ${fp} (reason: ${cert.reason}${prepare ? ", prepared for offline safekeeping" : ""})`);
          }
          return;
        }

        case "rotate": {
          const oldFile = opts.old ? resolve(opts.old) : file;
          const newFile = opts.new ? resolve(opts.new) : null;
          if (!newFile) die("id rotate requires --new <new.flower> (and optional --old <old.flower>, defaults to -f)");
          const reason = opts.reason !== undefined ? opts.reason : DEFAULT_ROTATE_REASON;

          const oldPass = await promptHidden("Old flower passphrase: ");
          const newPass = process.env.KEYFLOWER_NEW_PASSPHRASE != null
            ? process.env.KEYFLOWER_NEW_PASSPHRASE
            : (process.env.KEYFLOWER_PASSPHRASE != null
              ? process.env.KEYFLOWER_PASSPHRASE
              : await promptHiddenStrict("New flower passphrase: "));

          const oldFlower = loadFlower(oldFile, oldPass);
          const newFlower = loadFlower(newFile, newPass);

          let cert;
          try { cert = createRotationCert(oldFlower, newFlower, { reason }); }
          catch (e) { die(e?.message || String(e)); }

          const oldFp = identityFingerprint(oldFlower);
          const newFp = identityFingerprint(newFlower);
          const toStdout = opts.out == null || opts.out === "-";
          const json = JSON.stringify(cert, null, opts.out === "-" ? 0 : 2);
          if (opts.out === "-") {
            process.stdout.write(json + "\n");
            note(true, `signed dual rotation certificate ${oldFp} → ${newFp} (reason: ${cert.reason})`);
          } else if (opts.out) {
            writeAtomic(opts.out, json + "\n", 0o644);
            if (opts.json) {
              console.log(JSON.stringify({
                rotated: true,
                out: opts.out,
                suite: cert.v,
                kind: cert.kind,
                oldFingerprint: oldFp,
                newFingerprint: newFp,
                rotatedAt: cert.rotatedAt,
                reason: cert.reason ?? null,
              }, null, 2));
            } else {
              ok(`signed dual rotation certificate ${oldFp} → ${newFp} → ${opts.out}`);
            }
          } else {
            console.log(json);
            note(toStdout, `signed dual rotation certificate ${oldFp} → ${newFp} (reason: ${cert.reason})`);
          }
          return;
        }

        case "verify-rotation": {
          const src = pos[1];
          if (!src) die("id verify-rotation needs <cert.rotate.json | ->");
          const raw = readBoundedArtifact(src, ID_ROTATE_MAX_BYTES, "rotation certificate");
          const { crl } = cliRevocationChecker(opts);

          let expectOld = null;
          if (opts["expect-old"] != null) {
            try {
              expectOld = resolveExpectTarget(opts["expect-old"], {
                trustStorePath: trustStorePathFor(opts),
              });
            } catch (e) { die(e?.message || String(e)); }
          }
          let expectNew = null;
          if (opts["expect-new"] != null) {
            try {
              expectNew = resolveExpectTarget(opts["expect-new"], {
                trustStorePath: trustStorePathFor(opts),
              });
            } catch (e) { die(e?.message || String(e)); }
          }

          let res;
          try {
            res = verifyRotationCert(raw, {
              expectOldFingerprint: expectOld?.fingerprint ?? null,
              expectOldIdentity: expectOld?.identity ?? null,
              expectNewFingerprint: expectNew?.fingerprint ?? null,
              expectNewIdentity: expectNew?.identity ?? null,
              crl,
            });
          } catch (e) { die(e?.message || String(e)); }

          if (opts.json) {
            console.log(JSON.stringify(res, null, 2));
          } else {
            ok(
              `verified dual-signed rotation certificate (suite v${res.suite}): ` +
              `${res.oldFingerprint} → ${res.newFingerprint}` +
              (res.reason ? ` (reason: ${res.reason})` : ""),
            );
          }
          return;
        }

        case "crl": {
          const action = pos[1] || "list";
          const crlPath = crlPathFor(opts);
          if (action !== "import" && opts.crl && !existsSync(crlPath)) die(`no revocation list at ${crlPath} (--crl)`);

          if (action === "import") {
            const src = pos[2];
            if (!src) die("id crl import needs <cert.revoke.json | ->");
            if (opts.expect != null && String(opts.expect).trim().startsWith("@")) {
              die("id crl import --expect takes a raw 32-hex fingerprint, not @alias");
            }
            const raw = readBoundedArtifact(src, ID_REVOKE_MAX_BYTES, "revocation certificate");
            let crl, res;
            try {
              crl = loadCrl(crlPath);
              res = importRevocation(crl, raw, { expectFingerprint: opts.expect ?? null });
              saveCrl(crlPath, res.crl);
            } catch (e) { die(e?.message || String(e)); }

            if (opts.json) {
              console.log(JSON.stringify({
                action: res.action,
                fingerprint: res.fingerprint,
                reason: res.entry.reason,
                revokedAt: res.entry.revokedAt,
                importedAt: res.entry.importedAt,
                crlPath,
              }, null, 2));
            } else {
              ok(
                `${res.action} revocation for ${res.fingerprint} ` +
                `(reason: ${res.entry.reason}, revokedAt: ${res.entry.revokedAt}) → ${crlPath}`,
              );
            }
            return;
          }

          if (action === "verify") {
            const src = pos[2];
            if (!src) die("id crl verify needs <cert.revoke.json | ->");
            if (opts.expect != null && String(opts.expect).trim().startsWith("@")) {
              die("id crl verify --expect takes a raw 32-hex fingerprint, not @alias");
            }
            const raw = readBoundedArtifact(src, ID_REVOKE_MAX_BYTES, "revocation certificate");
            let res;
            try {
              res = verifyRevocationCert(raw, { expectFingerprint: opts.expect ?? null });
            } catch (e) { die(e?.message || String(e)); }

            if (opts.json) {
              console.log(JSON.stringify({
                valid: res.valid,
                suite: res.suite,
                kind: res.kind,
                fingerprint: res.fingerprint,
                identity: res.identity,
                reason: res.reason,
                revokedAt: res.revokedAt,
              }, null, 2));
            } else {
              ok(
                `verified revocation certificate for ${res.fingerprint} ` +
                `(suite v${res.suite}, reason: ${res.reason}, revokedAt: ${res.revokedAt})`,
              );
            }
            return;
          }

          if (action === "list") {
            let crl, entries;
            try {
              crl = loadCrl(crlPath);
              entries = listRevocations(crl);
            } catch (e) { die(e?.message || String(e)); }

            if (opts.json) {
              console.log(JSON.stringify(entries, null, 2));
              return;
            }
            if (entries.length === 0) {
              ok(`no revoked identities in ${crlPath}`);
              return;
            }
            for (const e of entries) {
              console.log(
                `${e.fingerprint}  [${e.reason}]\n` +
                `  suite:      v${e.suite}\n` +
                `  revokedAt:  ${e.revokedAt}\n` +
                `  importedAt: ${e.importedAt}`,
              );
            }
            return;
          }

          if (action === "check") {
            const target = pos[2];
            if (!target) die("id crl check needs <FPR | @alias>");
            let resolved;
            try {
              resolved = resolveExpectTarget(target, {
                trustStorePath: trustStorePathFor(opts),
              });
            } catch (e) { die(e?.message || String(e)); }

            let crl, entry;
            try {
              crl = loadCrl(crlPath);
              entry = getRevocationEntry(crl, resolved.fingerprint);
            } catch (e) { die(e?.message || String(e)); }

            const revoked = entry !== null;
            if (opts.json) {
              console.log(JSON.stringify({
                target,
                alias: resolved.alias,
                fingerprint: resolved.fingerprint,
                revoked,
                reason: entry?.reason ?? null,
                revokedAt: entry?.revokedAt ?? null,
                importedAt: entry?.importedAt ?? null,
                crlPath,
              }, null, 2));
            } else if (revoked) {
              console.log(
                `REVOKED: ${resolved.fingerprint}${resolved.alias ? ` (@${resolved.alias})` : ""} ` +
                `[${entry.reason}, revokedAt ${entry.revokedAt}]`,
              );
            } else {
              ok(`not revoked: ${resolved.fingerprint}${resolved.alias ? ` (@${resolved.alias})` : ""}`);
            }
            if (revoked) process.exitCode = 1;
            return;
          }

          die(`unknown id crl action "${action}" (try: import|list|check|verify)`);
        }

        default:
          die(`unknown id subcommand "${sub}" (try: kf id export|inspect|sign|verify|challenge|prove|verify-proof|trust|list|untrust|revoke|rotate|verify-rotation|crl)`);
      }
    }

    case "bouquet": {
      const { runBouquet } = await import("./stego-cli.mjs");
      await runBouquet(pos[0], { opts, pos: pos.slice(1), file, loadFlower, saveFlower, promptHidden, die });
      return;
    }

    case "erc3643": {
      await runErc3643(pos[0], {
        opts, pos: ["erc3643", ...pos], file, home: HOME, loadFlower, promptHidden, die, ok,
        resolveCliExpect, cliRevocationChecker,
      });
      return;
    }

    case "wallet": {
      await runWallet(pos[0], {
        opts, pos: ["wallet", ...pos], extra, file, home: HOME, loadFlower, promptHidden, die, ok,
        resolveCliExpect, cliRevocationChecker,
      });
      return;
    }

    default:
      die(`unknown command "${cmd}" (try: kf help)`);
  }
}

main().catch((e) => die(e?.message || String(e)));
