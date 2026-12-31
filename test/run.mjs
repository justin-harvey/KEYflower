// KEYflower test runner — `npm test`.
//
// Three layers, each a hard gate (any failure → non-zero exit):
//   1. the library self-test (keyflower.mjs) and the ratchet self-test
//      (ratchet.mjs), run as subprocesses so their pinned KATs and demos stay
//      untouched — we only assert they exit clean.
//   2. a scriptable CLI smoke test driving the real `kf` binary end-to-end in a
//      throwaway temp dir, via KEYFLOWER_PASSPHRASE / KEYFLOWER_NEW_PASSPHRASE
//      (no TTY needed).
//   3. CLI pollination between two flowers (out-of-band, no DH) with a real
//      cross-decrypt.
//
// Previously `npm test` ran only keyflower.mjs, so a ratchet or CLI regression
// (including the never-covered `passwd`) shipped green. This closes that gap.

import { spawnSync } from "node:child_process";
import {
  mkdtempSync, writeFileSync, readFileSync, statSync, existsSync, rmSync, readdirSync, copyFileSync,
} from "node:fs";
import { randomBytes, getFips } from "node:crypto";
import { identityFingerprint } from "../keyflower.mjs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
// CNSA-only mode (FIPS, or KEYFLOWER_REQUIRE_CNSA2=1): v1 must be REFUSED, so the
// v1-compatibility checks flip to refusal checks. `npm run test:cnsa-only`.
const CNSA_ONLY = getFips() === 1 || process.env.KEYFLOWER_REQUIRE_CNSA2 === "1";
if (CNSA_ONLY) console.log("(CNSA-only mode: suite v1 must be refused)");
const CLI = join(ROOT, "cli.mjs");

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
const section = (t) => console.log(`\n${t}`);

// ---------------------------------------------------------------------------
// 0. crypto agility: algorithms live ONLY in src/suite.mjs
// ---------------------------------------------------------------------------
// No other module may name an algorithm in a string literal or import from
// node:crypto. That keeps a future algorithm change to one file + a suite id.

section("0. Crypto agility (algorithm names only in src/suite.mjs)");
{
  const ALLOWED = new Set(["src/suite.mjs", "src/runtime.mjs"]); // runtime.mjs probes key types
  const ALGO = /(["'`])(sha-?(256|384|512)|sha3-\d+|aes-\d+-gcm|ml-kem-\d+|ml-dsa-\d+|scrypt|pbkdf2|x25519|x448|ed25519|ecdh)\1/i;
  const CRYPTO_IMPORT = /from\s+["'](node:)?crypto["']|require\(\s*["'](node:)?crypto["']\s*\)/;
  const files = ["keyflower.mjs", "ratchet.mjs", "living.mjs", "storage.mjs", "migration.mjs", "garden.mjs", "identity.mjs", "handshake.mjs", "cli.mjs", "session.mjs", "stego.mjs", "stego-cli.mjs"];
  for (const d of ["src", "scripts", "tunnel", "bench", "agent"]) {
    if (existsSync(join(ROOT, d))) for (const f of readdirSync(join(ROOT, d))) if (f.endsWith(".mjs")) files.push(`${d}/${f}`);
  }
  for (const f of files) {
    if (ALLOWED.has(f)) continue;
    const code = readFileSync(join(ROOT, f), "utf8").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
    const hit = code.match(ALGO) || code.match(CRYPTO_IMPORT);
    check(!hit, `${f} names no algorithm and imports no node:crypto${hit ? ` (found ${hit[0]})` : ""}`);
  }
}

// ---------------------------------------------------------------------------
// 1. library + ratchet self-tests + known-answer vectors (subprocesses)
// ---------------------------------------------------------------------------

section("1. Library, ratchet & living-flower self-tests, known-answer vectors (CRYPTO.md §6)");
for (const f of ["keyflower.mjs", "ratchet.mjs", "living.mjs", "storage.mjs", "migration.mjs", "garden.mjs", "src/hwkey.mjs", "test/kat.mjs", "test/intent-core.mjs", "test/wallet-agent.mjs", "test/wallet-desk.mjs", "test/card.mjs", "test/card-issuer.mjs", "test/card-auth.mjs", "test/erc3643-agent.mjs"]) {
  const r = spawnSync(process.execPath, [join(ROOT, f)], { encoding: "utf8" });
  check(r.status === 0, `${f} exits clean`);
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// shared CLI harness
// ---------------------------------------------------------------------------

const dir = mkdtempSync(join(tmpdir(), "kf-test-"));
const PASS = "correct horse battery staple";
const base = { KEYFLOWER_PASSPHRASE: PASS };
// Drop any ambient KEYFLOWER_NEW_PASSPHRASE so only tests that opt in set it.
const kf = (args, env = {}) => spawnSync(process.execPath, [CLI, ...args], {
  encoding: "utf8",
  env: { ...process.env, KEYFLOWER_NEW_PASSPHRASE: undefined, ...base, ...env },
});
// Raw variant: no encoding (stdout stays a Buffer) and feeds `input` on stdin —
// for the binary-safe stdin/stdout piping checks.
const kfRaw = (args, input, env = {}) => spawnSync(process.execPath, [CLI, ...args], {
  input,
  env: { ...process.env, KEYFLOWER_NEW_PASSPHRASE: undefined, ...base, ...env },
});

try {
  // -------------------------------------------------------------------------
  // 2. CLI lifecycle on a single flower
  // -------------------------------------------------------------------------
  section("2. CLI lifecycle (plant → info → file crypto → grow → passwd)");
  const flower = join(dir, "t.flower");

  let r = kf(["plant", "--label", "test", "-f", flower]);
  check(r.status === 0, "plant a new flower");
  check(existsSync(flower), "flower file created");
  check((statSync(flower).mode & 0o777) === 0o600, "flower file is mode 0600");

  r = kf(["plant", "--label", "test", "-f", flower]);
  check(r.status === 1, "re-plant without --force is refused");

  r = kf(["info", "-f", flower]);
  check(r.status === 0 && /label:\s+test/.test(r.stdout), "info shows the label");

  r = kf(["info", "-f", flower], { KEYFLOWER_PASSPHRASE: "wrong" });
  check(r.status === 1, "wrong passphrase is rejected");

  // binary-safe round-trip
  const plain = join(dir, "secret.bin");
  const data = randomBytes(5000);
  writeFileSync(plain, data);
  const sealed = join(dir, "secret.kf");
  r = kf(["encrypt", plain, "-o", sealed, "-f", flower]);
  check(r.status === 0 && existsSync(sealed), "encrypt a 5 KB binary file");
  const opened = join(dir, "secret.out");
  r = kf(["decrypt", sealed, "-o", opened, "-f", flower]);
  check(r.status === 0 && readFileSync(opened).equals(data), "decrypt round-trips byte-identical");

  // tamper rejection
  const t = readFileSync(sealed);
  t[t.length - 1] ^= 1;
  const tampered = join(dir, "tampered.kf");
  writeFileSync(tampered, t);
  r = kf(["decrypt", tampered, "-o", join(dir, "x"), "-f", flower]);
  check(r.status === 1, "tampered ciphertext is rejected");

  // Also seal an explicit --epoch (root-sealed) artifact to verify grow lockout
  const epochSealed = join(dir, "secret.epoch.kf");
  r = kf(["encrypt", "--epoch", plain, "-o", epochSealed, "-f", flower]);
  check(r.status === 0 && existsSync(epochSealed), "encrypt --epoch seals under the ratcheting root");

  // grow: storage-key file survives (L2); --epoch root-sealed file is locked out
  r = kf(["grow", "-n", "1", "-f", flower]);
  check(r.status === 0, "grow one generation");
  r = kf(["decrypt", sealed, "-o", join(dir, "y"), "-f", flower]);
  check(r.status === 0 && readFileSync(join(dir, "y")).equals(data),
    "a file sealed before grow still opens (sealed under the storage key, not the root — L2)");
  r = kf(["decrypt", epochSealed, "-o", join(dir, "y-epoch"), "-f", flower]);
  check(r.status === 1 && /forward secrecy/.test(r.stderr),
    "an --epoch file sealed before grow is locked out (forward secrecy)");

  // passwd re-wrap under a DIFFERENT passphrase (the previously uncovered path)
  const NEWPASS = "a brand new passphrase";
  r = kf(["passwd", "-f", flower], { KEYFLOWER_NEW_PASSPHRASE: NEWPASS });
  check(r.status === 0, "passwd re-wraps under a new passphrase");
  r = kf(["info", "-f", flower], { KEYFLOWER_PASSPHRASE: NEWPASS });
  check(r.status === 0, "the new passphrase opens the flower");
  r = kf(["info", "-f", flower], { KEYFLOWER_PASSPHRASE: PASS });
  check(r.status === 1, "the old passphrase no longer opens it");

  // -------------------------------------------------------------------------
  // 3. CLI pollination (two flowers, out-of-band, no DH)
  // -------------------------------------------------------------------------
  section("3. CLI pollination (two flowers share a root, cross-decrypt)");
  const aFile = join(dir, "alice.flower"), bFile = join(dir, "bob.flower");
  check(kf(["plant", "--label", "alice", "-f", aFile]).status === 0, "plant Alice");
  check(kf(["plant", "--label", "bob", "-f", bFile]).status === 0, "plant Bob");

  const aPollen = join(dir, "alice.pollen.json"), bPollen = join(dir, "bob.pollen.json");
  check(kf(["pollen", "-o", aPollen, "-f", aFile]).status === 0, "export Alice's pollen");
  check(kf(["pollen", "-o", bPollen, "-f", bFile]).status === 0, "export Bob's pollen");

  const signer = (f) => identityFingerprint(JSON.parse(readFileSync(f, "utf8")));
  check(kf(["pollinate", "--peer", bPollen, "--expect", signer(bPollen), "-f", aFile]).status === 0, "Alice pollinates with Bob");
  check(kf(["pollinate", "--peer", aPollen, "--expect", signer(aPollen), "-f", bFile]).status === 0, "Bob pollinates with Alice");

  const note = join(dir, "note.txt");
  writeFileSync(note, "shared secret note");
  const aSealed = join(dir, "note.kf");
  check(kf(["encrypt", note, "-o", aSealed, "-f", aFile]).status === 0, "Alice seals a note");
  const bOpened = join(dir, "note.bob.txt");
  const dr = kf(["decrypt", aSealed, "-o", bOpened, "-f", bFile]);
  check(dr.status === 0 && existsSync(bOpened) && readFileSync(bOpened, "utf8") === "shared secret note",
    "Bob opens Alice's note after pollination");

  // -------------------------------------------------------------------------
  // 4. binary-safe stdin/stdout piping  (`-`)
  // -------------------------------------------------------------------------
  section("4. stdin/stdout piping (-)");
  const pf = join(dir, "pipe.flower");
  check(kf(["plant", "--label", "pipe", "-f", pf]).status === 0, "plant a flower for piping");
  const pdata = randomBytes(2048);
  const enc = kfRaw(["encrypt", "-", "-f", pf], pdata);
  check(enc.status === 0 && enc.stdout.length > 0, "encrypt reads stdin → ciphertext on stdout");
  const dec = kfRaw(["decrypt", "-", "-f", pf], enc.stdout);
  check(dec.status === 0 && dec.stdout.equals(pdata), "decrypt reads stdin → plaintext round-trips byte-identical");

  // -------------------------------------------------------------------------
  // 5. suites: new flowers are v2; v1 flowers/files from the old code still open
  // -------------------------------------------------------------------------
  section("5. Suites (v2 by default, v1 fixtures from the pre-CNSA code still work)");
  const FIX = join(ROOT, "test", "fixtures");
  const V1PASS = { KEYFLOWER_PASSPHRASE: "fixture passphrase v1" };
  r = kf(["info", "-f", flower], { KEYFLOWER_PASSPHRASE: NEWPASS });
  check(/suite:\s+v2 \(CNSA 2\.0\)/.test(r.stdout), "a newly planted flower is suite v2 (CNSA 2.0)");
  check(readFileSync(flower, "utf8").startsWith("kf2:"), "its at-rest file is the v2 (PBKDF2-HMAC-SHA384) format");
  check(readFileSync(sealed)[4] === 2, "files sealed by a v2 flower carry version byte 2");

  const v1flower = join(dir, "v1.flower");
  copyFileSync(join(FIX, "v1.flower"), v1flower);
  r = kf(["info", "-f", v1flower], V1PASS);
  if (CNSA_ONLY) {
    check(r.status === 1 && /CNSA-only/.test(r.stderr), "CNSA-only mode refuses to open a v1 flower, with the reason");
    r = kf(["decrypt", join(FIX, "v1-file.kf"), "-o", join(dir, "v1.out"), "-f", flower], { KEYFLOWER_PASSPHRASE: NEWPASS });
    check(r.status === 1 && /CNSA-only/.test(r.stderr), "CNSA-only mode refuses a v1 sealed file, with the reason");
  } else {
    check(r.status === 0 && /suite:\s+v1/.test(r.stdout), "a v1 flower made by the old code still opens (reported as v1)");
    const v1out = join(dir, "v1.out");
    r = kf(["decrypt", join(FIX, "v1-file.kf"), "-o", v1out, "-f", v1flower], V1PASS);
    check(r.status === 0 && readFileSync(v1out).equals(readFileSync(join(FIX, "v1-file.txt"))),
      "a v1 file sealed by the old code still decrypts");
    const v1pol = join(dir, "v1.peer.json"), v1was = readFileSync(v1flower, "utf8");
    writeFileSync(v1pol, readFileSync(join(FIX, "v1.pollen.json")));
    r = kf(["pollinate", "--peer", v1pol, "-f", v1flower], V1PASS);
    check(r.status === 1 && /no identity to check/.test(r.stderr) && /kf migrate/.test(r.stderr) && readFileSync(v1flower, "utf8") === v1was,
      "a v1 flower has no identity to check, so pollinate refuses and says to migrate");
  }

  // v2 headers are authenticated: editing the label must break the file. Seal a
  // fresh file at the flower's current generation so only the edit can fail it.
  const fresh = join(dir, "fresh.kf");
  r = kf(["encrypt", plain, "-o", fresh, "-f", flower], { KEYFLOWER_PASSPHRASE: NEWPASS });
  r = kf(["decrypt", fresh, "-o", join(dir, "fresh.out"), "-f", flower], { KEYFLOWER_PASSPHRASE: NEWPASS });
  check(r.status === 0, "a fresh v2 file opens before tampering");
  const hdr = readFileSync(fresh);
  const at = hdr.indexOf(Buffer.from('"label":"test"'));
  hdr[at + 9] = "T".charCodeAt(0);
  const hdrTampered = join(dir, "hdr.kf");
  writeFileSync(hdrTampered, hdr);
  r = kf(["decrypt", hdrTampered, "-o", join(dir, "z"), "-f", flower], { KEYFLOWER_PASSPHRASE: NEWPASS });
  check(r.status === 1, "editing a v2 file's header is detected (header is AEAD-authenticated)");

  // cross-suite pollination is refused
  r = kf(["pollinate", "--peer", join(FIX, "v1.pollen.json"), "-f", aFile]);
  check(r.status === 1 && /suite/.test(r.stderr), "a v2 flower refuses v1 pollen (no silent downgrade)");

  // -------------------------------------------------------------------------
  // 6. ML-DSA-87 identity: signed pollen, fingerprint pinning, release signing
  // -------------------------------------------------------------------------
  section("6. Signatures (ML-DSA-87 identity, signed pollen, release signing)");
  const fpOf = (f) => (kf(["info", "-f", f]).stdout.match(/identity:\s+([0-9a-f ]{39})/) || [])[1];
  const aFp = fpOf(aFile), bFp = fpOf(bFile);
  check(/^([0-9a-f]{4} ){7}[0-9a-f]{4}$/.test(aFp ?? ""), "info shows an identity fingerprint");
  check((statSync(aPollen).mode & 0o777) === 0o600, "exported pollen is written mode 0600 (it is secret)");
  const bPollenJson = JSON.parse(readFileSync(bPollen, "utf8"));
  check(bPollenJson.v === 2 && typeof bPollenJson.sig === "string", "v2 pollen carries a signature");

  r = kf(["pollinate", "--peer", bPollen, "--expect", aFp, "-f", aFile]);
  check(r.status === 1 && /fingerprint/.test(r.stderr), "pollinate --expect with the wrong fingerprint is refused");
  r = kf(["pollinate", "--peer", bPollen, "--expect", bFp, "-f", aFile]);
  check(r.status === 0, "pollinate --expect with the right fingerprint succeeds");

  const evil = { ...bPollenJson, genome: { ...bPollenJson.genome, hue: bPollenJson.genome.hue + 1 } };
  const evilPollen = join(dir, "evil.pollen.json");
  writeFileSync(evilPollen, JSON.stringify(evil));
  r = kf(["pollinate", "--peer", evilPollen, "-f", aFile]);
  check(r.status === 1 && /signature/.test(r.stderr), "pollen altered after signing is refused");

  const REL = join(ROOT, "scripts", "release.mjs");
  const rel = (args) => spawnSync(process.execPath, [REL, ...args], { encoding: "utf8" });
  const relKey = join(dir, "release.key"), relPub = join(dir, "release.pub");
  r = rel(["keygen", "--key", join(ROOT, "should-not-exist.key"), "--pub", relPub]);
  check(r.status === 1 && !existsSync(join(ROOT, "should-not-exist.key")), "release keygen refuses a private key path inside the repo");
  r = rel(["keygen", "--key", relKey, "--pub", relPub]);
  check(r.status === 0 && (statSync(relKey).mode & 0o777) === 0o600, "release keygen writes the private key mode 0600");
  const artifact = join(dir, "keyflower-0.1.0.tgz");
  writeFileSync(artifact, randomBytes(4096));
  check(rel(["sign", artifact, "--key", relKey]).status === 0, "sign a release artifact");
  r = rel(["verify", artifact, "--pub", relPub]);
  check(r.status === 0 && /OK/.test(r.stdout), "the signature verifies against the release public key");
  const art = readFileSync(artifact); art[0] ^= 1; writeFileSync(artifact, art);
  check(rel(["verify", artifact, "--pub", relPub]).status === 1, "a modified artifact fails verification");
  art[0] ^= 1; writeFileSync(artifact, art);
  const otherPub = join(dir, "other.pub");
  rel(["keygen", "--key", join(dir, "other.key"), "--pub", otherPub]);
  check(rel(["verify", artifact, "--pub", otherPub]).status === 1, "a signature by a different key fails verification");

  // -------------------------------------------------------------------------
  // 7. migration: a v1 flower + file from the old code → v2, nothing lost
  // -------------------------------------------------------------------------
  section("7. Migration (kf migrate, kf reseal) from the pre-CNSA code");
  const mFlower = join(dir, "migrate.flower");
  copyFileSync(join(FIX, "v1.flower"), mFlower);
  if (CNSA_ONLY) {
    r = kf(["migrate", "-f", mFlower], V1PASS);
    check(r.status === 1 && /CNSA-only/.test(r.stderr), "CNSA-only mode refuses to migrate (migrate where the policy is off)");
  } else {
    const mFile = join(dir, "migrate.kf");
    copyFileSync(join(FIX, "v1-file.kf"), mFile);
    const original = readFileSync(join(FIX, "v1-file.txt"));

    r = kf(["info", "-f", mFlower], V1PASS);
    check(/not CNSA 2\.0.*kf migrate/.test(r.stderr), "loading a v1 flower prints a migrate hint");
    r = kf(["migrate", "-f", mFlower], V1PASS);
    check(r.status === 0 && /reseal/.test(r.stdout), "kf migrate upgrades the v1 flower and explains next steps");
    check(readFileSync(mFlower, "utf8").startsWith("kf2:"), "the migrated flower is re-wrapped in the v2 format");
    r = kf(["info", "-f", mFlower], V1PASS);
    check(/suite:\s+v2/.test(r.stdout) && /identity:\s+[0-9a-f]{4} /.test(r.stdout) && !/note:/.test(r.stderr),
      "it now reports suite v2 with an identity, and no warning");
    check(kf(["migrate", "-f", mFlower], V1PASS).status === 1, "migrating twice is refused");

    r = kf(["decrypt", mFile, "-o", join(dir, "m1.out"), "-f", mFlower], V1PASS);
    check(r.status === 0 && readFileSync(join(dir, "m1.out")).equals(original), "the migrated flower still opens its v1 file");
    r = kf(["reseal", mFile, "-f", mFlower], V1PASS);
    check(r.status === 0 && readFileSync(mFile)[4] === 2, "kf reseal rewrites the file in place as version 2");
    r = kf(["decrypt", mFile, "-o", join(dir, "m2.out"), "-f", mFlower], V1PASS);
    check(r.status === 0 && readFileSync(join(dir, "m2.out")).equals(original), "the resealed file decrypts to the same bytes");
    r = kf(["reseal", mFile, "-f", mFlower], V1PASS);
    check(r.status === 0 && /already suite v2/.test(r.stdout), "resealing a v2 file again is a no-op");
    check(kf(["grow", "-n", "1", "-f", mFlower], V1PASS).status === 0, "grow re-derives the root under v2");
    r = kf(["reseal", join(FIX, "v1-file.kf"), "-o", join(dir, "late.kf"), "-f", mFlower], V1PASS);
    check(r.status === 1 && /forward secrecy/.test(r.stderr), "a v1 file not resealed before grow is locked out (documented order)");
  }
  // -------------------------------------------------------------------------
  // 8. chat transport: ML-KEM double ratchet over persisted sessions, with the
  //    v2 responder's ML-DSA-87-signed prekey invite. Reuses the pollinated
  //    Alice/Bob flowers (and their fingerprints) from sections 3 and 6.
  // -------------------------------------------------------------------------
  section("8. chat transport (signed invite + ratchet over persisted sessions)");
  const aSession = join(dir, "alice.session"), bSession = join(dir, "bob.session");
  const invite = join(dir, "bob.invite.json");

  check(kf(["chat", "start", "--role", "responder", "-f", bFile, "-s", bSession, "--invite", invite, "--expect", aFp]).status === 0,
    "Bob starts a responder session + signed prekey invite");
  const inviteJson = JSON.parse(readFileSync(invite, "utf8"));
  check(inviteJson.v === 2 && typeof inviteJson.sig === "string" && typeof inviteJson.prekey === "string",
    "the invite is a signed v2 prekey bundle");
  check((statSync(bSession).mode & 0o777) === 0o600, "session file is mode 0600");

  // Alice (initiator) pins Bob's fingerprint: the wrong one is refused, the right one works.
  check(kf(["chat", "start", "--role", "initiator", "-f", aFile, "-s", aSession, "--invite", invite, "--expect", aFp]).status === 1,
    "initiator --expect with the wrong fingerprint is refused (before any session is written)");
  check(kf(["chat", "start", "--role", "initiator", "-f", aFile, "-s", aSession, "--invite", invite, "--expect", bFp]).status === 0,
    "Alice starts an initiator session, pinned to Bob's fingerprint");

  // A prekey swapped under Bob's signature must fail verification.
  const forged = { ...inviteJson, prekey: inviteJson.prekey.slice(0, -2) + (inviteJson.prekey.endsWith("AA") ? "BB" : "AA") };
  const forgedFile = join(dir, "forged.invite.json");
  writeFileSync(forgedFile, JSON.stringify(forged));
  check(kf(["chat", "start", "--role", "initiator", "-f", aFile, "-s", join(dir, "x.session"), "--invite", forgedFile]).status === 1,
    "an invite whose prekey was altered under the signature is refused");

  check(kf(["chat", "send", "--text", "too early", "-s", bSession]).status === 1,
    "Bob sending before receiving is refused (by design)");

  const sendTo = (session, text, outFile) => kf(["chat", "send", "--text", text, "-s", session, "-o", outFile]);
  const recvTo = (session, inFile, outFile) => kf(["chat", "recv", inFile, "-s", session, "-o", outFile]);
  const c1 = join(dir, "c1.kfmsg"), c2 = join(dir, "c2.kfmsg"), c3 = join(dir, "c3.kfmsg");
  const o1 = join(dir, "c1.txt"), o2 = join(dir, "c2.txt"), o3 = join(dir, "c3.txt");

  check(sendTo(aSession, "hello bob", c1).status === 0, "Alice sends message #1");
  check(sendTo(aSession, "still alice", c2).status === 0, "Alice sends message #2 (same chain)");
  check(recvTo(bSession, c1, o1).status === 0 && readFileSync(o1, "utf8") === "hello bob", "Bob receives #1");
  check(recvTo(bSession, c2, o2).status === 0 && readFileSync(o2, "utf8") === "still alice", "Bob receives #2");
  check(sendTo(bSession, "hi alice", c3).status === 0, "Bob replies (direction change → fresh KEM step)");
  check(recvTo(aSession, c3, o3).status === 0 && readFileSync(o3, "utf8") === "hi alice", "Alice receives the reply");

  check(kf(["chat", "recv", c1, "-s", bSession, "-o", join(dir, "replay")]).status === 1,
    "replaying a consumed message fails (forward secrecy)");

  const chatBlob = randomBytes(64);
  const sent = kfRaw(["chat", "send", "-", "-s", aSession], chatBlob);
  check(sent.status === 0 && sent.stdout.length > 0, "Alice sends raw bytes via stdin → wire on stdout");
  const got = kfRaw(["chat", "recv", "-", "-s", bSession], sent.stdout);
  check(got.status === 0 && got.stdout.equals(chatBlob), "Bob receives raw bytes byte-identical (binary-safe)");

  // -------------------------------------------------------------------------
  // 9. hybrid chat: --hybrid folds an X25519 leg into every root step. Reuses
  //    the same pollinated flowers, with fresh sessions.
  // -------------------------------------------------------------------------
  section("9. hybrid chat (--hybrid: X25519 + ML-KEM root step)");
  const haSession = join(dir, "alice.hybrid.session"), hbSession = join(dir, "bob.hybrid.session");
  const hInvite = join(dir, "bob.hybrid.invite.json");

  check(kf(["chat", "start", "--role", "responder", "-f", bFile, "-s", hbSession, "--invite", hInvite, "--expect", aFp, "--hybrid"]).status === 0,
    "Bob starts a hybrid responder session");
  const hInviteJson = JSON.parse(readFileSync(hInvite, "utf8"));
  check(hInviteJson.hybrid === true && typeof hInviteJson.dhPrekey === "string" && typeof hInviteJson.sig === "string",
    "the hybrid invite carries a signed X25519 prekey");

  // A swapped X25519 prekey must break the signature just like the ML-KEM one.
  const hForged = { ...hInviteJson, dhPrekey: hInviteJson.dhPrekey.slice(0, -2) + (hInviteJson.dhPrekey.endsWith("AA") ? "BB" : "AA") };
  const hForgedFile = join(dir, "forged.hybrid.invite.json");
  writeFileSync(hForgedFile, JSON.stringify(hForged));
  check(kf(["chat", "start", "--role", "initiator", "-f", aFile, "-s", join(dir, "hx.session"), "--invite", hForgedFile]).status === 1,
    "a hybrid invite whose X25519 prekey was altered under the signature is refused");

  check(kf(["chat", "start", "--role", "initiator", "-f", aFile, "-s", haSession, "--invite", hInvite, "--expect", bFp]).status === 0,
    "Alice starts a hybrid initiator session (auto-detected from the signed bundle)");

  const hc1 = join(dir, "hc1.kfmsg"), hc2 = join(dir, "hc2.kfmsg");
  const ho1 = join(dir, "hc1.txt"), ho2 = join(dir, "hc2.txt");
  check(sendTo(haSession, "hybrid hi", hc1).status === 0, "Alice sends a hybrid message");
  const hc1Json = JSON.parse(readFileSync(hc1, "utf8"));
  check(typeof hc1Json.header.dh === "string", "the wire header carries the sender's fresh X25519 key");
  check(recvTo(hbSession, hc1, ho1).status === 0 && readFileSync(ho1, "utf8") === "hybrid hi", "Bob receives the hybrid message");
  check(sendTo(hbSession, "hybrid reply", hc2).status === 0, "Bob replies (direction change → fresh ML-KEM + X25519)");
  check(recvTo(haSession, hc2, ho2).status === 0 && readFileSync(ho2, "utf8") === "hybrid reply", "Alice receives the hybrid reply across a KEM+DH step");

  // -------------------------------------------------------------------------
  // 10. chat live: a long-lived REPL holds ONE session in memory and advances
  //     the ratchet line by line. A typed line → wire on stdout; a pasted wire
  //     line → plaintext on stdout. Drives the loop end-to-end through the CLI
  //     and exercises out-of-order delivery (the skipped-key cache) over it.
  // -------------------------------------------------------------------------
  section("10. chat live (one in-memory session, multi-message + out-of-order)");
  const lvInvite = join(dir, "bob.live.invite.json");
  const lvB = join(dir, "bob.live.session"), lvA = join(dir, "alice.live.session");

  check(kf(["chat", "start", "--role", "responder", "-f", bFile, "-s", lvB, "--invite", lvInvite, "--expect", aFp]).status === 0,
    "Bob starts a live responder session");
  // Snapshot Bob's fresh responder session BEFORE it consumes anything, so a
  // second reader can take Alice's two wires in the opposite order.
  const lvB2 = join(dir, "bob.live.reorder.session");
  copyFileSync(lvB, lvB2);
  check(kf(["chat", "start", "--role", "initiator", "-f", aFile, "-s", lvA, "--invite", lvInvite, "--expect", bFp]).status === 0,
    "Alice starts a live initiator session");

  // Alice sends two messages in ONE live process; stdout is one wire per line.
  const aliceOut = kfRaw(["chat", "live", "-s", lvA], Buffer.from("first up\nsecond up\n:q\n"));
  const wires = aliceOut.stdout.toString("utf8").split("\n").filter((l) => l.startsWith("{"));
  check(aliceOut.status === 0 && wires.length === 2, "Alice's live session emits one wire per typed line");
  check(wires.every((w) => { try { return !!JSON.parse(w).header; } catch { return false; } }), "each emitted line is a valid chat wire message");

  // Bob reads both wires in ONE live process, in order → two plaintext lines.
  const bobIn = Buffer.from(wires.join("\n") + "\n:q\n");
  const bobOut = kfRaw(["chat", "live", "-s", lvB], bobIn);
  check(bobOut.status === 0 && bobOut.stdout.toString("utf8").trimEnd() === "first up\nsecond up",
    "Bob's live session receives both messages across invocations of one process");

  // Out-of-order: the snapshot Bob reads wire #2 before wire #1 and still decrypts
  // both (the ratchet's skipped-message-key cache), surfaced in received order.
  const reorderIn = Buffer.from(wires[1] + "\n" + wires[0] + "\n:q\n");
  const reorderOut = kfRaw(["chat", "live", "-s", lvB2], reorderIn);
  check(reorderOut.status === 0 && reorderOut.stdout.toString("utf8").trimEnd() === "second up\nfirst up",
    "a live session decrypts out-of-order messages (skipped-key cache over the REPL)");

  // Direction change in live mode: Bob replies, Alice receives it live.
  const bobReply = kfRaw(["chat", "live", "-s", lvB], Buffer.from("live reply\n:q\n"));
  const replyWire = bobReply.stdout.toString("utf8").split("\n").find((l) => l.startsWith("{"));
  check(bobReply.status === 0 && !!replyWire, "Bob replies live (direction change → fresh KEM step)");
  const aliceRecv = kfRaw(["chat", "live", "-s", lvA], Buffer.from(replyWire + "\n:q\n"));
  check(aliceRecv.status === 0 && aliceRecv.stdout.toString("utf8").trimEnd() === "live reply",
    "Alice receives Bob's reply in her live session");

  // -------------------------------------------------------------------------
  // 10b. storage keys (L2): stable file keys, rotation, pruning, tamper
  // -------------------------------------------------------------------------
  section("10b. Storage keys (L2: files survive growth; rotation, prune, tamper)");
  const sf = join(dir, "store.flower");
  check(kf(["plant", "--label", "store", "-f", sf]).status === 0, "plant a flower");
  const hdrOf = (b) => JSON.parse(b.subarray(9, 9 + b.readUInt32BE(5)).toString("utf8"));
  r = kf(["info", "-f", sf]);
  check(/storage:\s+key [0-9a-f]{16}, 0 of 365 days used/.test(r.stdout), "info shows the storage key and its cryptoperiod");
  const fileA = join(dir, "a.kf"), fileB = join(dir, "b.kf");
  kf(["encrypt", plain, "-o", fileA, "-f", sf]);
  kf(["encrypt", plain, "-o", fileB, "-f", sf]);
  const keyA = hdrOf(readFileSync(fileA)).keyId;
  check(/^[0-9a-f]{16}$/.test(keyA ?? ""), "sealed files name their storage key in the (authenticated) header");
  check(kf(["grow", "-n", "50", "-f", sf]).status === 0, "grow 50 generations");
  r = kf(["decrypt", fileA, "-o", join(dir, "a.out"), "-f", sf]);
  check(r.status === 0 && readFileSync(join(dir, "a.out")).equals(data), "a file still opens after 50 generations");

  r = kf(["storage", "rotate", "-f", sf]);
  check(r.status === 0, "kf storage rotate");
  r = kf(["storage", "list", "-f", sf]);
  check((r.stdout.match(/^\*/gm) || []).length === 1 && /retired/.test(r.stdout), "storage list shows one current key and the retired one");
  r = kf(["decrypt", fileA, "-o", join(dir, "a2.out"), "-f", sf]);
  check(r.status === 0, "files under the retired key still open");
  kf(["encrypt", plain, "-o", join(dir, "c.kf"), "-f", sf]);
  const keyC = hdrOf(readFileSync(join(dir, "c.kf"))).keyId;
  check(keyC !== keyA, "new files use the new key");
  r = kf(["reseal", fileA, "-f", sf]);
  check(r.status === 0 && hdrOf(readFileSync(fileA)).keyId === keyC, "kf reseal moves a file to the current key");
  check(kf(["storage", "prune", "-f", sf]).status === 1, "prune without --force is refused");
  check(kf(["storage", "prune", "--force", "-f", sf]).status === 0, "prune --force removes the retired key");
  r = kf(["decrypt", fileA, "-o", join(dir, "a3.out"), "-f", sf]);
  check(r.status === 0, "the resealed file still opens after pruning");
  r = kf(["decrypt", fileB, "-o", join(dir, "b.out"), "-f", sf]);
  check(r.status === 1 && /keyring/.test(r.stderr), "a file left on the pruned key is unreadable, with a clear reason");

  const forgedKey = readFileSync(join(dir, "c.kf"));
  const at2 = forgedKey.indexOf(Buffer.from(keyC));
  forgedKey[at2] = forgedKey[at2] === 0x30 ? 0x31 : 0x30;
  writeFileSync(join(dir, "forged.kf"), forgedKey);
  check(kf(["decrypt", join(dir, "forged.kf"), "-o", join(dir, "f.out"), "-f", sf]).status === 1, "editing the key id in a header is rejected");

  // -------------------------------------------------------------------------
  // 10c. Hardware binding (L4: plant --bind, bind, unbind, wrong-device, recovery)
  // -------------------------------------------------------------------------
  section("10c. Hardware binding (L4: mock provider CLI lifecycle & device lock)");
  const hwDirA = join(dir, "hw-machine-a");
  const hwDirB = join(dir, "hw-machine-b");
  const envA = { KEYFLOWER_MOCK_HW_DIR: hwDirA };
  const envB = { KEYFLOWER_MOCK_HW_DIR: hwDirB };
  const hwFlower = join(dir, "bound.flower");
  const hwRec = join(dir, "bound-recovery.flower");

  r = kf(["plant", "--label", "hw", "--bind", "--provider", "mock", "--recovery", hwRec, "-f", hwFlower], envA);
  check(r.status === 0 && existsSync(hwFlower) && existsSync(hwRec), "kf plant --bind --provider mock --recovery creates bound flower + recovery copy");
  check((statSync(hwFlower).mode & 0o777) === 0o600 && (statSync(hwRec).mode & 0o777) === 0o600, "bound flower and recovery copy are both mode 0600");

  r = kf(["info", "-f", hwFlower], envA);
  check(r.status === 0 && /bound to:\s+mock\b/.test(r.stdout), "kf info reports bound to: mock");

  const hwSealed = join(dir, "hw-secret.kf");
  r = kf(["encrypt", plain, "-o", hwSealed, "-f", hwFlower], envA);
  check(r.status === 0, "bound flower encrypts a file on its device");
  r = kf(["grow", "-n", "3", "-f", hwFlower], envA);
  check(r.status === 0, "kf grow preserves hardware binding on re-save");
  r = kf(["storage", "rotate", "-f", hwFlower], envA);
  check(r.status === 0, "kf storage rotate preserves hardware binding on re-save");
  r = kf(["passwd", "-f", hwFlower], { ...envA, KEYFLOWER_NEW_PASSPHRASE: "new hw pass" });
  check(r.status === 0, "kf passwd re-wraps outer passphrase while keeping hardware binding");

  // Wrong passphrase on the right device still says wrong passphrase.
  r = kf(["info", "-f", hwFlower], envA);
  check(r.status === 1 && /wrong passphrase/i.test(r.stderr), "wrong passphrase on the bound device fails with wrong passphrase");

  // Right passphrase on the right device still opens and decrypts the pre-rotation file.
  const hwOut = join(dir, "hw-secret.out");
  r = kf(["decrypt", hwSealed, "-o", hwOut, "-f", hwFlower], { ...envA, KEYFLOWER_PASSPHRASE: "new hw pass" });
  check(r.status === 0 && readFileSync(hwOut).equals(data), "bound flower decrypts its file after grow + rotate + passwd");

  // Copied flower + RIGHT passphrase on ANOTHER machine (envB) fails with a clear hardware error, NOT wrong passphrase.
  const copiedFlower = join(dir, "copied-to-b.flower");
  copyFileSync(hwFlower, copiedFlower);
  r = kf(["info", "-f", copiedFlower], { ...envB, KEYFLOWER_PASSPHRASE: "new hw pass" });
  check(r.status === 1 && /hardware-bound|not found on this machine/i.test(r.stderr) && !/wrong passphrase/i.test(r.stderr),
    "copied flower + right passphrase fails on another machine with a clear hardware error (not wrong passphrase)");

  // The offline recovery copy opens on machine B with just the original passphrase and decrypts the file.
  const recOut = join(dir, "hw-rec.out");
  r = kf(["info", "-f", hwRec], envB);
  check(r.status === 0 && /bound to:\s+none\b/.test(r.stdout), "offline recovery copy opens on another machine as passphrase-only");
  r = kf(["decrypt", hwSealed, "-o", recOut, "-f", hwRec], envB);
  check(r.status === 0 && readFileSync(recOut).equals(data), "offline recovery copy decrypts files sealed by the bound flower");

  // Unbind on the bound device -> copied flower now opens on machine B.
  r = kf(["unbind", "-f", hwFlower], { ...envA, KEYFLOWER_PASSPHRASE: "new hw pass" });
  check(r.status === 0, "kf unbind removes hardware binding on the bound device");
  r = kf(["info", "-f", hwFlower], { ...envB, KEYFLOWER_PASSPHRASE: "new hw pass" });
  check(r.status === 0 && /bound to:\s+none\b/.test(r.stdout), "unbound flower now opens on another machine");

  // Bind an existing unbound flower with `kf bind`; re-binding is refused; unknown provider is refused.
  r = kf(["bind", "--provider", "mock", "-f", hwFlower], { ...envA, KEYFLOWER_PASSPHRASE: "new hw pass" });
  check(r.status === 0, "kf bind binds an existing unbound v2 flower");
  r = kf(["bind", "--provider", "mock", "-f", hwFlower], { ...envA, KEYFLOWER_PASSPHRASE: "new hw pass" });
  check(r.status === 1 && /already hardware-bound/i.test(r.stderr), "binding an already-bound flower is refused");
  r = kf(["plant", "--bind", "--provider", "bogus", "-f", join(dir, "bogus.flower")], envA);
  check(r.status === 1 && /unknown hardware binding provider/i.test(r.stderr), "unknown hardware provider is refused");
  r = kf(["plant", "--recovery", join(dir, "nope.flower"), "-f", join(dir, "nope2.flower")], envA);
  check(r.status === 1 && /--recovery only applies with --bind/i.test(r.stderr), "--recovery without --bind is refused");
} finally {
  rmSync(dir, { recursive: true, force: true });
}

// ---------------------------------------------------------------------------
// 11. FIPS readiness (M6): the §M6 checklist is executable and self-consistent
// ---------------------------------------------------------------------------
// We can't give this host a FIPS provider, but we CAN prove the checklist script
// runs, exits clean when the required PQ-primitive probes pass, and reports a
// verdict that matches the host's actual FIPS state — so M6's readiness tooling
// can't silently rot.
section("11. FIPS readiness check (CRYPTO-INVENTORY.md §M6)");
{
  const r = spawnSync(process.execPath, [join(ROOT, "scripts", "fips-check.mjs")], { encoding: "utf8" });
  const out = r.stdout || "";
  check(r.status === 0, "fips:check exits clean when the PQ-primitive probes pass");
  check(/ml-kem-\d+ encapsulate\/decapsulate round-trip/.test(out), "fips:check proves the KEM primitive is usable");
  check(/ml-dsa-\d+ sign\/verify round-trip/.test(out), "fips:check proves the signature primitive is usable");
  check(/FIPS 140-3 IG C\.H/.test(out), "fips:check surfaces the external-IV (IG C.H) question");
  // Verdict must agree with this process's actual FIPS state.
  const verdictFips = /running under FIPS and all probes passed/.test(out);
  check(verdictFips === (getFips() === 1), "fips:check verdict matches the host's real FIPS state");
  if (r.status !== 0) process.stderr.write(out + (r.stderr || ""));

  // The graceful test:fips wrapper never crashes with the raw OpenSSL error.
  const w = spawnSync(process.execPath, [join(ROOT, "scripts", "test-fips.mjs")], { encoding: "utf8" });
  const wout = (w.stdout || "") + (w.stderr || "");
  check(w.status === 0 && (getFips() === 1 || /SKIPPED/.test(wout)), "test:fips skips cleanly on a non-FIPS build (no raw provider error)");
  check(!/requires an active OpenSSL provider/i.test(wout), "test:fips does not surface the cryptic OpenSSL FIPS error");
}

// ---------------------------------------------------------------------------
// 12. Tunnel session actor (M1): serialized mutex, fast checkpoints, bounds
// ---------------------------------------------------------------------------
section("12. Tunnel session actor (M1)");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "tunnel-session.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/tunnel-session.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 13. Reliable framing, reconnect & authenticated rekey (M3)
// ---------------------------------------------------------------------------
section("13. Reliable framing, reconnect & authenticated rekey (M3)");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "reliable-frame.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/reliable-frame.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 14. Concurrent stdio MCP bridge & fault injection (M2 + M3)
// ---------------------------------------------------------------------------
section("14. Concurrent stdio MCP bridge & fault injection (M2 + M3)");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "mcp-ratchet.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/mcp-ratchet.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 15. Policy boundary, fixed-bucket padding & task epoch rotation (M5)
// ---------------------------------------------------------------------------
section("15. Policy boundary, fixed-bucket padding & task epoch rotation (M5)");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "m5-policy-lifecycle.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/m5-policy-lifecycle.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 16. Living flower CLI (`kf live` & `kf live prekey`, L1 + L3 + L4)
// ---------------------------------------------------------------------------
section("16. Living flower CLI (`kf live` & air-gapped file-drop migration)");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "live-cli.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/live-cli.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 17. L5 genome-driven rendering & cryptoperiod wilting
// ---------------------------------------------------------------------------
section("17. L5 genome-driven rendering & cryptoperiod wilting");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "l5-render.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/l5-render.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 18. L6 Gardens (multi-flower orchestration, topologies & `kf garden` CLI)
// ---------------------------------------------------------------------------
section("18. L6 Gardens (multi-flower orchestration, topologies & `kf garden` CLI)");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "l6-garden.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/l6-garden.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 19. L7 Garden-backed MCP/tunnel, per-plot passphrases & live policy sync
// ---------------------------------------------------------------------------
section("19. L7 Garden-backed MCP/tunnel, per-plot passphrases & live policy sync");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "l7-garden-tunnel.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/l7-garden-tunnel.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 20. Quantum-resistant peer identity & pinning (ID1+)
// ---------------------------------------------------------------------------
section("20. Quantum-resistant peer identity & pinning (ID1+)");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "id-pinning.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/id-pinning.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 21. Deterministic fuzz & property tests (audit prep)
// ---------------------------------------------------------------------------
section("21. Deterministic fuzz & property tests (canonical, AEAD, padding, ratchet, containers, ID1–ID5, fountain)");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "fuzz-properties.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/fuzz-properties.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 22. Zero-dep pollination transport skins (LT fountain, QR-fountain, GGwave skin)
// ---------------------------------------------------------------------------
section("22. Zero-dep pollination transport skins (fountain, QR-fountain, GGwave skin)");
for (const f of ["test/fountain.mjs", "test/qr-fountain.mjs", "test/audio-transport.mjs"]) {
  const r = spawnSync(process.execPath, [join(ROOT, f)], { encoding: "utf8" });
  check(r.status === 0, `${f} exits clean`);
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

// ---------------------------------------------------------------------------
// 23. Online agent availability: ML-KEM-1024 handshake, blind WS relay & MCP-over-relay
// ---------------------------------------------------------------------------
section("23. Online agent handshake, zero-trust WS relay & package exports");
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "online-relay.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/online-relay.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "unpinned-peers.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/unpinned-peers.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "checks-run.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/checks-run.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "repair-replay.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/repair-replay.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}
{
  const r = spawnSync(process.execPath, [join(ROOT, "test", "relay-rooms.mjs")], { encoding: "utf8" });
  check(r.status === 0, "test/relay-rooms.mjs exits clean");
  if (r.status !== 0) process.stderr.write((r.stdout || "") + (r.stderr || ""));
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
