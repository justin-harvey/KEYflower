// KEYflower E2E test suite for `kf live` & `kf live prekey` (Living L1 + L3 CLI).
//
// Verifies:
//   1. Solo living flower (`kf live --ticks --json`): ticks on timer with fresh
//      view tags, reports storage cryptoperiod health, never mutates the on-disk
//      flower file, and cleanly wipes RAM on exit.
//   2. Interactive / piped REPL (`kf live --repl --json`): derives distinct
//      epoch keys by purpose and across `:tick`, exposes `:view` and `:status`,
//      and exits cleanly on `:q`.
//   3. Signal handling: `SIGTERM` triggers clean RAM-wipe shutdown (exit 0).
//   4. L4 hardware-bound flower (`--bind --provider mock`) unlocks into `kf live`
//      on its bound device and is refused on another device.
//   5. Air-gapped two-process L3 file-drop migration (`kf live prekey` →
//      `kf pollinate --own --peer --expect` → two concurrent `kf live` processes
//      swapping signed ML-KEM-1024 + ML-DSA-87 migrants over 0600 inbox/outbox
//      directories), forged migrant rejection, and security guardrails
//      (`--expect` mismatch, identical inbox/outbox, missing responder prekey).

import { spawn, spawnSync } from "node:child_process";
import {
  mkdtempSync, readFileSync, writeFileSync, statSync, existsSync, rmSync, mkdirSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { getFips } from "node:crypto";
import { plant, backup } from "../keyflower.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
const CNSA_ONLY = getFips() === 1 || process.env.KEYFLOWER_REQUIRE_CNSA2 === "1";

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
const section = (t) => console.log(`\n${t}`);

const PASS = "living flower test passphrase";
const envWith = (extra = {}) => ({
  ...process.env,
  KEYFLOWER_PASSPHRASE: PASS,
  KEYFLOWER_NEW_PASSPHRASE: undefined,
  ...extra,
});

const kfSync = (args, extraEnv = {}, input = undefined) => spawnSync(process.execPath, [CLI, ...args], {
  encoding: "utf8",
  input,
  env: envWith(extraEnv),
});

function spawnLive(args, extraEnv = {}, { stdinPipe = false } = {}) {
  const child = spawn(process.execPath, [CLI, ...args], {
    stdio: [stdinPipe ? "pipe" : "ignore", "pipe", "pipe"],
    env: envWith(extraEnv),
  });
  let stdout = "", stderr = "";
  const events = [];
  let lineBuf = "";
  const waiters = [];

  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    stdout += chunk;
    lineBuf += chunk;
    let idx;
    while ((idx = lineBuf.indexOf("\n")) !== -1) {
      const line = lineBuf.slice(0, idx).trim();
      lineBuf = lineBuf.slice(idx + 1);
      if (!line) continue;
      try {
        const ev = JSON.parse(line);
        events.push(ev);
        for (let i = waiters.length - 1; i >= 0; i--) {
          if (waiters[i].pred(ev, events)) {
            const w = waiters.splice(i, 1)[0];
            clearTimeout(w.timer);
            w.resolve(ev);
          }
        }
      } catch {
        // non-JSON stdout line
      }
    }
  });
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => { stderr += chunk; });

  const done = new Promise((resolve) => {
    child.on("close", (code, signal) => resolve({ code, signal, stdout, stderr, events }));
  });

  const waitFor = (pred, timeoutMs = 15_000) => new Promise((resolve, reject) => {
    const existing = events.find((e) => pred(e, events));
    if (existing) return resolve(existing);
    const timer = setTimeout(() => {
      reject(new Error(`timeout waiting for event (got ${events.length} events; stderr=${stderr})`));
    }, timeoutMs);
    waiters.push({ pred, resolve, timer });
  });

  return { child, done, waitFor, events };
}

function parseNdjson(text) {
  return text.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => JSON.parse(l));
}

const dir = mkdtempSync(join(tmpdir(), "kf-live-test-"));

try {
  // -------------------------------------------------------------------------
  // 1. Solo living flower (`--ticks --json`) & disk immutability
  // -------------------------------------------------------------------------
  section("1. Solo kf live (--ticks --json, RAM-only root, disk untouched)");
  const solo = join(dir, "solo.flower");
  let r = kfSync(["plant", "--label", "marigold", "-f", solo]);
  check(r.status === 0, "planted solo v2 flower");
  const diskBefore = readFileSync(solo);

  r = kfSync(["live", "-f", solo, "--interval", "20", "--ticks", "3", "--json"]);
  check(r.status === 0, "kf live --ticks 3 --json exited cleanly");
  const soloEvs = parseNdjson(r.stdout);
  const startEv = soloEvs.find((e) => e.event === "start");
  const tickEvs = soloEvs.filter((e) => e.event === "tick");
  const stopEv = soloEvs.find((e) => e.event === "stop");
  check(!!startEv && startEv.label === "marigold" && startEv.suite === 2 && typeof startEv.identity === "string",
    "start event reports label, suite 2, and ML-DSA-87 identity");
  check(startEv?.storage && startEv.storage.health > 0.99 && startEv.storage.expired === false,
    "start event includes storage cryptoperiod health");
  check(tickEvs.length === 3, `emitted exactly 3 tick events (got ${tickEvs.length})`);
  check(new Set(tickEvs.map((e) => e.view)).size === 3, "every tick produced a distinct public view tag");
  check(tickEvs[0].epoch === 1 && tickEvs[2].epoch === 3, "epochs advanced monotonically (1 → 3)");
  check(!!stopEv && stopEv.reason === "ticks" && stopEv.epoch === 3, "stop event fired cleanly on ticks completion");
  check(readFileSync(solo).equals(diskBefore), "on-disk flower file is byte-identical (living root never persisted)");

  // -------------------------------------------------------------------------
  // 2. Interactive / piped REPL (`--repl --json`)
  // -------------------------------------------------------------------------
  section("2. kf live --repl --json (epoch keys by purpose & across ticks)");
  const replInput = [
    ":key session",
    ":key auth",
    ":key short 16",
    ":view",
    ":tick",
    ":key session",
    ":status",
    ":q",
  ].join("\n") + "\n";

  r = kfSync(["live", "-f", solo, "--interval", "60000", "--repl", "--json"], {}, replInput);
  check(r.status === 0, "kf live --repl --json exited cleanly on :q");
  const replEvs = parseNdjson(r.stdout);
  const keyEvs = replEvs.filter((e) => e.event === "key");
  const viewEv = replEvs.find((e) => e.event === "view");
  const statusEv = replEvs.find((e) => e.event === "status");
  check(keyEvs.length === 4, `derived 4 epoch keys via :key (got ${keyEvs.length})`);
  check(keyEvs[0].purpose === "session" && keyEvs[0].key.length === 64, "default :key session is 32 bytes (64 hex chars)");
  check(keyEvs[1].purpose === "auth" && keyEvs[1].key !== keyEvs[0].key, "different purposes produce different epoch keys");
  check(keyEvs[2].purpose === "short" && keyEvs[2].bytes === 16 && keyEvs[2].key.length === 32, "custom byte length (16 B) respected");
  check(!!viewEv && !keyEvs[0].key.includes(viewEv.view), "public view tag is not a slice of any epoch key");
  check(keyEvs[3].epoch === keyEvs[0].epoch + 1 && keyEvs[3].key !== keyEvs[0].key,
    "after :tick, the same purpose produces a fresh epoch key");
  check(!!statusEv && statusEv.ticks >= 1 && statusEv.epoch === 1, ":status reports live epoch and tick count");
  check(replEvs.at(-1)?.event === "stop" && replEvs.at(-1)?.reason === "quit", "clean stop event on :q");

  // -------------------------------------------------------------------------
  // 3. Clean SIGTERM shutdown
  // -------------------------------------------------------------------------
  section("3. Clean SIGTERM shutdown & RAM wipe");
  {
    const proc = spawnLive(["live", "-f", solo, "--interval", "60000", "--json"]);
    await proc.waitFor((e) => e.event === "start");
    proc.child.kill("SIGTERM");
    const res = await proc.done;
    const st = res.events.find((e) => e.event === "stop");
    check(res.code === 0 && !!st && st.reason === "SIGTERM", "SIGTERM exits 0 with clean stop event");
  }

  // -------------------------------------------------------------------------
  // 4. L4 hardware-bound flower running in kf live
  // -------------------------------------------------------------------------
  section("4. Hardware-bound flower (L4 mock) running in kf live");
  {
    const hwDirA = join(dir, "hw-a");
    const hwDirB = join(dir, "hw-b");
    const boundF = join(dir, "bound.flower");
    r = kfSync(["plant", "--label", "tpm-live", "--bind", "--provider", "mock", "-f", boundF], { KEYFLOWER_MOCK_HW_DIR: hwDirA });
    check(r.status === 0, "planted mock-bound flower");

    r = kfSync(["live", "-f", boundF, "--interval", "20", "--ticks", "2", "--json"], { KEYFLOWER_MOCK_HW_DIR: hwDirA });
    check(r.status === 0, "hardware-bound flower runs kf live on its bound machine");
    const hwEvs = parseNdjson(r.stdout);
    check(hwEvs[0]?.bound === "mock" && hwEvs.filter((e) => e.event === "tick").length === 2,
      "start event reports bound: mock and completes 2 ticks");

    r = kfSync(["live", "-f", boundF, "--interval", "20", "--ticks", "1", "--json"], { KEYFLOWER_MOCK_HW_DIR: hwDirB });
    check(r.status === 1 && /hardware-bound|not found on this machine/i.test(r.stderr),
      "copied bound flower is refused by kf live on another machine");
  }

  // -------------------------------------------------------------------------
  // 5. Air-gapped two-process L3 file-drop migration
  // -------------------------------------------------------------------------
  section("5. Air-gapped two-process kf live migration (0600 file-drop spool)");
  const aliceF = join(dir, "alice.flower");
  const bobF = join(dir, "bob.flower");
  const alicePre = join(dir, "alice.prekey");
  const bobPre = join(dir, "bob.prekey");
  const alicePol = join(dir, "alice.pollen.json");
  const bobPol = join(dir, "bob.pollen.json");

  check(kfSync(["plant", "--label", "alice", "-f", aliceF]).status === 0, "planted Alice");
  check(kfSync(["plant", "--label", "bob", "-f", bobF]).status === 0, "planted Bob");

  r = kfSync(["live", "prekey", "-f", aliceF, "-o", alicePre, "--pollen", alicePol]);
  check(r.status === 0 && existsSync(alicePre) && existsSync(alicePol), "Alice minted sealed prekey + pollen with embedded prekey");
  check((statSync(alicePre).mode & 0o777) === 0o600 && (statSync(alicePol).mode & 0o777) === 0o600,
    "prekey and pollen files are mode 0600");
  check(readFileSync(alicePre, "utf8").startsWith("kf2pre:"), "prekey file uses sealed kf2pre: envelope (no plaintext key on disk)");
  check(kfSync(["live", "prekey", "-f", aliceF, "-o", alicePre]).status === 1, "kf live prekey refuses overwrite without --force");

  const aliceFp = (r.stdout.match(/identity fingerprint:\s*([0-9a-f ]+)/i) || [])[1]?.trim();

  r = kfSync(["live", "prekey", "-f", bobF, "-o", bobPre, "--pollen", bobPol]);
  check(r.status === 0 && existsSync(bobPre) && existsSync(bobPol), "Bob minted sealed prekey + pollen with embedded prekey");
  const bobFp = (r.stdout.match(/identity fingerprint:\s*([0-9a-f ]+)/i) || [])[1]?.trim();
  check(!!aliceFp && !!bobFp && aliceFp !== bobFp, "Alice and Bob have distinct ML-DSA-87 fingerprints");

  // Out-of-band pollination pinning each peer's fingerprint
  r = kfSync(["pollinate", "-f", aliceF, "--own", alicePol, "--peer", bobPol, "--expect", bobFp]);
  check(r.status === 0, "Alice pollinated with Bob's pollen (pinned with --expect)");
  r = kfSync(["pollinate", "-f", bobF, "--own", bobPol, "--peer", alicePol, "--expect", aliceFp]);
  check(r.status === 0, "Bob pollinated with Alice's pollen (pinned with --expect)");

  // Guardrails before launching live migration
  const spoolA = join(dir, "alice-in");
  const spoolB = join(dir, "bob-in");
  mkdirSync(spoolA, { recursive: true, mode: 0o700 });
  mkdirSync(spoolB, { recursive: true, mode: 0o700 });

  r = kfSync(["live", "-f", aliceF, "--peer", bobPol, "--expect", "0000 0000 0000 0000 0000 0000 0000 0000",
    "--prekey", alicePre, "--inbox", spoolA, "--outbox", spoolB]);
  check(r.status === 1 && /fingerprint/i.test(r.stderr), "--expect fingerprint mismatch is refused");

  r = kfSync(["live", "-f", aliceF, "--peer", bobPol, "--expect", bobFp,
    "--prekey", alicePre, "--inbox", spoolA, "--outbox", spoolA]);
  check(r.status === 1 && /different directories/i.test(r.stderr), "identical --inbox and --outbox is refused");

  // Drop a forged migrant into Alice's inbox before startup to verify rejection + resilience
  writeFileSync(
    join(spoolA, "000000000000000-000000-forged.migrant.json"),
    JSON.stringify({ v: 2, kind: "migrant", msg: { header: {}, ciphertext: "AA==", tag: "AA==" }, sig: "AAAA" }),
    { mode: 0o600 },
  );

  // Launch Alice & Bob concurrently over swapped file-drop directories.
  // Use a generous --resend-after so whichever side finishes PBKDF2 unlock
  // first does not flood same-chain resends into the peer's inbox before the
  // peer completes turn-taking; Alice auto-stops via `--migrations 3` (which
  // guarantees Bob has already absorbed >= 2 genuine turns in either role
  // split), and we wait for Bob's 2nd migrated event before SIGTERM.
  const procA = spawnLive([
    "live", "-f", aliceF,
    "--peer", bobPol, "--expect", bobFp, "--prekey", alicePre,
    "--inbox", spoolA, "--outbox", spoolB,
    "--interval", "60000", "--migrate-ms", "30", "--poll-ms", "15",
    "--resend-after", "100", "--migrations", "3", "--json",
  ]);
  const procB = spawnLive([
    "live", "-f", bobF,
    "--peer", alicePol, "--expect", aliceFp, "--prekey", bobPre,
    "--inbox", spoolB, "--outbox", spoolA,
    "--interval", "60000", "--migrate-ms", "30", "--poll-ms", "15",
    "--resend-after", "100", "--json",
  ]);

  const resA = await procA.done;
  await procB.waitFor((_, evs) => evs.filter((e) => e.event === "migrated").length >= 2, 10_000);
  procB.child.kill("SIGTERM");
  const resB = await procB.done;
  check(resA.code === 0 && resB.code === 0,
    `both air-gapped kf live processes migrated cleanly and exited 0 (A=${resA.code}, B=${resB.code})`);
  check(resA.events.at(-1)?.event === "stop" && resA.events.at(-1)?.reason === "migrations",
    "Alice auto-stopped cleanly upon reaching --migrations 3");

  const startA = resA.events.find((e) => e.event === "start");
  const startB = resB.events.find((e) => e.event === "start");
  check(
    (startA?.migration?.role === "initiator" && startB?.migration?.role === "responder")
    || (startA?.migration?.role === "responder" && startB?.migration?.role === "initiator"),
    `deterministic initiator/responder split agreed (A=${startA?.migration?.role}, B=${startB?.migration?.role})`,
  );
  check(startA?.migration?.pinned === true && startB?.migration?.pinned === true,
    "both peers report pinned ML-DSA-87 identity");

  const rejA = resA.events.filter((e) => e.event === "rejected");
  const rejB = resB.events.filter((e) => e.event === "rejected");
  check(rejA.length === 1 && /signature/i.test(rejA[0].reason),
    "pre-planted forged migrant in Alice's inbox was rejected by signature check");
  check(rejB.length === 0, "zero legitimate migrants rejected on Bob");

  const migA = resA.events.filter((e) => e.event === "migrated");
  const migB = resB.events.filter((e) => e.event === "migrated");
  check(migA.length >= 2 && migB.length >= 2,
    `both sides absorbed >= 2 authenticated migrants (A=${migA.length}, B=${migB.length})`);
  check(migA.at(-1).epoch >= 2 && migB.at(-1).epoch >= 2,
    `migrations advanced both living flowers' epochs (A=${migA.at(-1).epoch}, B=${migB.at(-1).epoch})`);

  // Verify responder without --prekey is rejected with a clear message
  const respFlower = startA?.migration?.role === "responder" ? aliceF : bobF;
  const respPeerPol = startA?.migration?.role === "responder" ? bobPol : alicePol;
  const respExpect = startA?.migration?.role === "responder" ? bobFp : aliceFp;
  r = kfSync(["live", "-f", respFlower, "--peer", respPeerPol, "--expect", respExpect,
    "--inbox", spoolA, "--outbox", spoolB]);
  check(r.status === 1 && /responder.*--prekey/i.test(r.stderr),
    "migration responder missing --prekey is refused with a clear message");

  // -------------------------------------------------------------------------
  // 6. Legacy v1 flower is refused by kf live (non-CNSA-only mode)
  // -------------------------------------------------------------------------
  if (!CNSA_ONLY) {
    section("6. Legacy v1 flower refused by kf live");
    const v1f = join(dir, "legacy.flower");
    writeFileSync(v1f, backup(plant({ label: "old", suite: 1 }), PASS), { mode: 0o600 });
    r = kfSync(["live", "-f", v1f, "--ticks", "1"]);
    check(r.status === 1 && /CNSA 2\.0|migrate/i.test(r.stderr), "v1 flower refused by kf live (must kf migrate first)");
    r = kfSync(["live", "prekey", "-f", v1f, "-o", join(dir, "old.prekey")]);
    check(r.status === 1 && /CNSA 2\.0|migrate/i.test(r.stderr), "v1 flower refused by kf live prekey");
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
