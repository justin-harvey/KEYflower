// Manual / real-hardware test for milestone L4 (hardware binding).
//
//   KEYFLOWER_HW=tpm2 npm run test:hw
//
// In CI (or whenever KEYFLOWER_HW is unset), this script prints a clear
// SKIPPED line and exits 0 so it never blocks hosts without hardware.
//
// When KEYFLOWER_HW=tpm2 is set on a Linux machine with TPM 2.0 (/dev/tpmrm0),
// `tpm2-tools` installed, and read/write access (e.g. user in the `tss` group),
// this drives the real `kf` CLI and library end-to-end against the real chip.

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { getProvider, HwKeyError } from "../src/hwkey.mjs";
import { suite as getSuite, open, randomBytes, stretch } from "../src/suite.mjs";
import { restore } from "../keyflower.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
const TARGET = process.env.KEYFLOWER_HW;

if (!TARGET) {
  console.log("test/hw-real.mjs: SKIPPED (set KEYFLOWER_HW=tpm2 to run against real hardware)");
  process.exit(0);
}

let pass = 0;
let fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}

console.log(`KEYflower L4 real-hardware test (provider: ${TARGET})\n`);

let prov;
try {
  prov = getProvider(TARGET);
} catch (err) {
  console.error(`FAIL: ${err.message}`);
  process.exit(1);
}

if (!prov.hardwareBound) {
  console.error(`FAIL: provider "${prov.id}" is NOT hardware-bound (use KEYFLOWER_HW=tpm2 for real hardware)`);
  process.exit(1);
}

const probe = prov.probe();
if (!probe.ok) {
  console.error(`FAIL: hardware provider "${prov.id}" is not ready: ${probe.reason}`);
  if (prov.id === "tpm2") {
    console.error("\nSetup checklist on Ubuntu/Debian Linux:");
    console.error("  1. sudo apt install tpm2-tools");
    console.error("  2. sudo usermod -aG tss $USER   (then log out & back in, or run: sg tss -c 'KEYFLOWER_HW=tpm2 npm run test:hw')");
    console.error("  3. Verify with: ls -l /dev/tpmrm0 && tpm2_getcap algorithms");
  }
  process.exit(1);
}

check(true, `provider "${prov.id}" probed ready (${probe.details?.tcti ?? "default"})`);

const dir = mkdtempSync(join(tmpdir(), "kf-hw-real-"));
const PASS = "real tpm hardware binding passphrase";
const kf = (args, env = {}) => spawnSync(process.execPath, [CLI, ...args], {
  encoding: "utf8",
  env: { ...process.env, KEYFLOWER_PASSPHRASE: PASS, KEYFLOWER_NEW_PASSPHRASE: undefined, ...env },
});

try {
  const flower = join(dir, "tpm.flower");
  const recovery = join(dir, "tpm-recovery.flower");
  const plain = join(dir, "secret.bin");
  const sealed = join(dir, "secret.kf");
  const opened = join(dir, "secret.out");
  const recOut = join(dir, "secret-rec.out");
  const data = randomBytes(4096);
  writeFileSync(plain, data);

  let r = kf(["plant", "--label", "real-tpm", "--bind", "--provider", prov.id, "--recovery", recovery, "-f", flower]);
  check(r.status === 0, `kf plant --bind --provider ${prov.id} --recovery succeeded`);
  if (r.status !== 0) process.stderr.write(r.stderr || "");
  check((statSync(flower).mode & 0o777) === 0o600, "bound flower file is mode 0600");

  r = kf(["info", "-f", flower]);
  check(r.status === 0 && /bound to:\s+tpm2 \(TPM 2\.0, .*aes256cfb/.test(r.stdout),
    "kf info reports TPM 2.0 with AES-256-CFB parent");
  if (r.status === 0) console.log(r.stdout.trim().split("\n").map((l) => `     ${l}`).join("\n"));

  // Inspect outer passphrase layer to prove no plaintext keys exist outside hw.blob.
  const blobStr = readFileSync(flower, "utf8").trim();
  const rawBuf = Buffer.from(blobStr.slice(4), "base64");
  const hlen = rawBuf.readUInt16BE(0);
  const aad = rawBuf.subarray(0, 2 + hlen);
  const hdr = JSON.parse(rawBuf.subarray(2, 2 + hlen).toString("utf8"));
  const s = getSuite(hdr.suite);
  let q = 2 + hlen;
  const salt = rawBuf.subarray(q, q + 32); q += 32;
  const nonce = rawBuf.subarray(q, q + 12); q += 12;
  const tag = rawBuf.subarray(q, q + 16); q += 16;
  const outer = JSON.parse(open(s, stretch(s, PASS, salt, hdr.kdf), nonce, rawBuf.subarray(q), tag, aad).toString("utf8"));
  check(outer.storage === undefined && outer.identity?.priv === undefined && outer.rootKey === undefined && outer.hw?.provider === "tpm2",
    "outer passphrase payload holds no plaintext storage, identity.priv, or rootKey");

  // Encrypt, grow, rotate, passwd, decrypt on the real TPM.
  r = kf(["encrypt", plain, "-o", sealed, "-f", flower]);
  check(r.status === 0, "encrypt file under TPM-bound flower");
  r = kf(["grow", "-n", "2", "-f", flower]);
  check(r.status === 0, "kf grow succeeds while TPM-bound");
  r = kf(["storage", "rotate", "-f", flower]);
  check(r.status === 0, "kf storage rotate succeeds while TPM-bound");
  r = kf(["decrypt", sealed, "-o", opened, "-f", flower]);
  check(r.status === 0 && readFileSync(opened).equals(data), "decrypt recovers exact bytes after grow + rotate");

  // Wrong passphrase still fails as wrong passphrase.
  r = kf(["info", "-f", flower], { KEYFLOWER_PASSPHRASE: "definitely wrong" });
  check(r.status === 1 && /wrong passphrase/i.test(r.stderr), "wrong passphrase rejected cleanly");

  // Corrupting the TPM sealed private blob simulates another TPM / cleared TPM.
  const fObj = restore(blobStr, PASS);
  const badHandle = { ...fObj.hw.handle, priv: Buffer.from(fObj.hw.handle.priv, "base64").map((b, i) => (i === 10 ? b ^ 0xff : b)).toString("base64") };
  let errWrongTpm = null;
  try { prov.unwrap(badHandle, outer.hw.blob); } catch (e) { errWrongTpm = e; }
  check(errWrongTpm instanceof HwKeyError && errWrongTpm.code === "HW_WRONG_DEVICE",
    "altered TPM sealed blob (wrong TPM / cleared chip) throws HW_WRONG_DEVICE");

  // Recovery copy decrypts the sealed file without touching the TPM.
  r = kf(["decrypt", sealed, "-o", recOut, "-f", recovery]);
  check(r.status === 0 && readFileSync(recOut).equals(data), "offline recovery copy opens and decrypts without TPM");

  // Unbind works on this machine.
  r = kf(["unbind", "-f", flower]);
  check(r.status === 0, "kf unbind removes TPM binding");
  r = kf(["info", "-f", flower]);
  check(r.status === 0 && /bound to:\s+none\b/.test(r.stdout), "unbound flower reports bound to: none");
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
