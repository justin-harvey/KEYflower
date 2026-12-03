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
  mkdtempSync, writeFileSync, readFileSync, statSync, existsSync, rmSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
const section = (t) => console.log(`\n${t}`);

// ---------------------------------------------------------------------------
// 1. library + ratchet self-tests (as subprocesses; exit code is the verdict)
// ---------------------------------------------------------------------------

section("1. Library & ratchet self-tests");
for (const f of ["keyflower.mjs", "ratchet.mjs"]) {
  const r = spawnSync(process.execPath, [join(ROOT, f)], { encoding: "utf8" });
  check(r.status === 0, `${f} self-test exits clean`);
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

  // forward-secrecy lockout after grow
  r = kf(["grow", "-n", "1", "-f", flower]);
  check(r.status === 0, "grow one generation");
  r = kf(["decrypt", sealed, "-o", join(dir, "y"), "-f", flower]);
  check(r.status === 1, "a file sealed before grow can no longer be opened (forward secrecy)");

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

  check(kf(["pollinate", "--peer", bPollen, "-f", aFile]).status === 0, "Alice pollinates with Bob");
  check(kf(["pollinate", "--peer", aPollen, "-f", bFile]).status === 0, "Bob pollinates with Alice");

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
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
