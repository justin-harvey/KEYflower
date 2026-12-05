// Tunnel session actor test & throughput benchmark (MILESTONES.md M1).
//
// Verifies:
//   1. parseWireFrame size bounds (enforced BEFORE JSON.parse) + shape checks
//   2. Fast checkpoint envelope (pure v2 + hybrid, tamper/passphrase/CNSA checks)
//   3. Single-writer queue serialization under concurrent send/recv bursts
//   4. Atomic rollback on failed recv (forged huge `n`) and oversized sendLine
//   5. Crash recovery via `.ckpt` and clean shutdown interoperability with `session.mjs`
//   6. Throughput gate: hundreds+ msg/s with persist="every" vs ~3 msg/s PBKDF2
//
// Run: node test/tunnel-session.mjs

import "../src/guard.mjs";
import { mkdtempSync, rmSync, existsSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  suite as getSuite, CURRENT, randomBytes, identityKeypair, cnsaOnly,
} from "../src/suite.mjs";
import {
  responderPrekey, prekeyBundle, initInitiator, initResponder,
} from "../ratchet.mjs";
import { openSession } from "../session.mjs";
import {
  DEFAULT_MAX_FRAME_BYTES,
  parseWireFrame,
  createCheckpointContext,
  sealCheckpoint,
  openCheckpoint,
  createTunnelActor,
  openTunnelSession,
} from "../src/tunnel-session.mjs";

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
async function rejects(fn, re, msg) {
  try {
    await fn();
    check(false, `${msg} (did not reject)`);
  } catch (err) {
    check(re ? re.test(err?.message || String(err)) : true, `${msg} (${err?.message})`);
  }
}
function throws(fn, re, msg) {
  try {
    fn();
    check(false, `${msg} (did not throw)`);
  } catch (err) {
    check(re ? re.test(err?.message || String(err)) : true, `${msg} (${err?.message})`);
  }
}

function makePair({ hybrid = false, suiteId = CURRENT } = {}) {
  const sharedRoot = randomBytes(32);
  const s = getSuite(suiteId);
  const bobId = s.sig ? identityKeypair(s) : null;
  const prekey = responderPrekey(suiteId, { hybrid });
  const peerPrekey = s.sig ? prekeyBundle(bobId, prekey, suiteId, { hybrid }) : prekey.publicKey;
  const alice = initInitiator(sharedRoot, peerPrekey, {
    suite: suiteId,
    ...(bobId ? { peerIdentity: bobId.pub } : {}),
  });
  const bob = initResponder(sharedRoot, prekey, { suite: suiteId });
  return [alice, bob];
}

const dir = mkdtempSync(join(tmpdir(), "kf-tunnel-m1-"));

try {
  // -------------------------------------------------------------------------
  // 1. Wire frame bounds & shape validation
  // -------------------------------------------------------------------------
  console.log("1. Wire frame size bounds & validation");
  throws(
    () => parseWireFrame("{not-json" + "x".repeat(200), 100),
    /exceeds 100 bytes/,
    "oversized invalid-JSON string fails on byte bound before JSON.parse"
  );
  throws(
    () => parseWireFrame(Buffer.alloc(101, 0x78), 100),
    /exceeds 100 bytes/,
    "oversized Buffer fails on byte bound before JSON.parse"
  );
  throws(() => parseWireFrame("   "), /empty wire frame/, "empty frame rejected");
  throws(() => parseWireFrame("[1,2,3]"), /JSON object/, "array frame rejected");
  throws(() => parseWireFrame({ header: { pub: "a", n: -1, pn: 0 }, ciphertext: "x", tag: "y" }),
    /non-negative integers/, "negative header.n rejected");
  throws(() => parseWireFrame({ header: { pub: "a", n: 0, pn: 0 }, ciphertext: "x" }),
    /missing ciphertext or tag/, "missing tag rejected");

  const validSample = { header: { v: 2, pub: "abc", ct: "def", pn: 0, n: 0 }, ciphertext: "c", tag: "t" };
  check(parseWireFrame(JSON.stringify(validSample) + "\n").header.pub === "abc", "valid JSON line parses");
  check(DEFAULT_MAX_FRAME_BYTES >= 64 * 1024, "default maxFrameBytes comfortably exceeds ~4.3 KB v2 headers");

  // -------------------------------------------------------------------------
  // 2. Fast checkpoint envelope (pure v2 + hybrid + tamper/CNSA checks)
  // -------------------------------------------------------------------------
  console.log("\n2. Fast checkpoint envelope (pure v2 + hybrid)");
  const PASS = "tunnel-test-passphrase";
  for (const hybrid of [false, true]) {
    const [a0, b0] = makePair({ hybrid });
    const actorA = createTunnelActor({ state: a0 });
    const actorB = createTunnelActor({ state: b0 });
    const wire1 = await actorA.sendLine(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }));
    check((await actorB.recv(wire1)).includes('"initialize"'), `round-trip initial turn (hybrid=${hybrid})`);
    const wire2 = await actorB.sendLine(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { ok: true } }));
    check((await actorA.recv(wire2)).includes('"ok":true'), `round-trip reply turn (hybrid=${hybrid})`);

    const ctx = createCheckpointContext(CURRENT, PASS);
    const snapA = sealCheckpoint(ctx, a0);
    // Test persisted actor + checkpoint round-trip on a fresh pair
    const [a1, b1] = makePair({ hybrid });
    const actorB2 = createTunnelActor({ state: b1 });
    const ckptFile = join(dir, `a-${hybrid}.ckpt`);
    const persistedA = openTunnelSession({
      sessionFile: join(dir, `a-${hybrid}.session`),
      checkpointFile: ckptFile,
      passphrase: PASS,
      initialState: a1,
      persist: "every",
    });
    const w3 = await persistedA.sendLine("after-ckpt-init");
    check((await actorB2.recv(w3)) === "after-ckpt-init", `persisted actor send works (hybrid=${hybrid})`);
    const opened = openCheckpoint(readFileSync(ckptFile, "utf8"), PASS);
    check(opened.state.hybrid === hybrid && opened.state.Ns === 1, `openCheckpoint restores hybrid=${hybrid} & Ns=1`);
    throws(() => openCheckpoint(readFileSync(ckptFile, "utf8"), "wrong-pass"), /./, "wrong passphrase rejected");

    // Header tamper detection
    const rawBuf = Buffer.from(snapA.slice("kf2ckpt:".length), "base64");
    const hlen = rawBuf.readUInt16BE(0);
    const hdrObj = JSON.parse(rawBuf.subarray(2, 2 + hlen).toString("utf8"));
    hdrObj.kdf.iterations = 50_000_000;
    const badHdr = Buffer.from(JSON.stringify(hdrObj), "utf8");
    const badLen = Buffer.alloc(2); badLen.writeUInt16BE(badHdr.length, 0);
    const tamperedHdrBlob = "kf2ckpt:" + Buffer.concat([badLen, badHdr, rawBuf.subarray(2 + hlen)]).toString("base64");
    throws(() => openCheckpoint(tamperedHdrBlob, PASS), /work factor/, "absurd KDF work factor refused before stretching");

    const ctFlip = Buffer.from(rawBuf);
    ctFlip[ctFlip.length - 1] ^= 1;
    throws(() => openCheckpoint("kf2ckpt:" + ctFlip.toString("base64"), PASS), /./, "tampered checkpoint ciphertext rejected");
    await persistedA.close();
  }

  if (cnsaOnly()) {
    throws(() => createCheckpointContext(1, PASS), /CNSA-only/, "CNSA-only mode refuses v1 checkpoint context");
  }

  // -------------------------------------------------------------------------
  // 3. Concurrent burst serialization & atomic rollback on error
  // -------------------------------------------------------------------------
  console.log("\n3. Concurrent send/recv serialization & atomic rollback");
  {
    const [a0, b0] = makePair();
    const alice = createTunnelActor({ state: a0 });
    const bob = createTunnelActor({ state: b0 });

    // Responder cannot send before receiving; error must not corrupt subsequent recv
    await rejects(() => bob.send("too early"), /no sending chain/, "responder send before recv rejects");

    // Burst 40 concurrent sends on Alice
    const N = 40;
    const frames = await Promise.all(
      Array.from({ length: N }, (_, i) => alice.sendLine(JSON.stringify({ id: i, seq: i })))
    );
    const stA = await alice.stats();
    check(stA.Ns === N, `Alice serialized all ${N} concurrent sends cleanly (Ns=${stA.Ns})`);

    // Shuffle delivery order on Bob (keep first frame anywhere, all gaps <= MAX_SKIP)
    const shuffled = frames.map((f, i) => ({ f, i })).sort((x, y) => ((x.i * 17) % N) - ((y.i * 17) % N));
    const received = await Promise.all(shuffled.map(({ f }) => bob.recv(f)));
    const stB = await bob.stats();
    const allMatch = received.every((txt, idx) => JSON.parse(txt).id === shuffled[idx].i);
    check(allMatch && stB.Nr === N && stB.skippedCount === 0,
      `Bob decrypted all ${N} concurrent/out-of-order frames cleanly (Nr=${stB.Nr}, skipped=${stB.skippedCount})`);

    // Atomic rollback: forged packet with huge n=500 must NOT advance Bob's Nr or skipped cache
    const sample = JSON.parse(frames[0]);
    const forged = {
      ...sample,
      header: { ...sample.header, n: 500 },
      ciphertext: Buffer.from("tampered").toString("base64"),
    };
    await rejects(() => bob.recv(forged), /./, "forged packet with n=500 rejects");
    const stBAfter = await bob.stats();
    check(stBAfter.Nr === N && stBAfter.skippedCount === 0,
      `failed recv leaves Nr (${stBAfter.Nr}) and skippedCount (${stBAfter.skippedCount}) untouched`);

    // Atomic rollback on oversized outbound sendLine
    const tiny = createTunnelActor({ state: a0, maxFrameBytes: 4096 });
    await rejects(() => tiny.sendLine("x".repeat(2000)), /exceeds 4096 bytes/, "oversized outbound sendLine rejects");
    check((await tiny.stats()).Ns === 0, "oversized sendLine leaves Ns=0 (atomic rollback)");

    await alice.close();
    await bob.close();
    await rejects(() => alice.send("after close"), /closed/, "send after close rejects");
    await alice.close(); // idempotent
    check(true, "close() is idempotent");
  }

  // -------------------------------------------------------------------------
  // 4. Persist policies, crash recovery (.ckpt), & session.mjs interop
  // -------------------------------------------------------------------------
  console.log("\n4. Persist policies, crash recovery, and session.mjs interop");
  {
    const [a0, b0] = makePair({ hybrid: true });
    const aSess = join(dir, "alice-crash.session");
    const aCkpt = `${aSess}.ckpt`;
    const bSess = join(dir, "bob-crash.session");

    const alice = openTunnelSession({ sessionFile: aSess, checkpointFile: aCkpt, passphrase: PASS, initialState: a0, persist: "every" });
    const bob = openTunnelSession({ sessionFile: bSess, passphrase: PASS, initialState: b0, persist: "turn" });

    check((statSync(aSess).mode & 0o777) === 0o600, "initial session file written mode 0600");
    const m1 = await alice.sendLine("turn1-msg1");
    const m2 = await alice.sendLine("turn1-msg2");
    check(existsSync(aCkpt) && (statSync(aCkpt).mode & 0o777) === 0o600, "live checkpoint written mode 0600");

    check((await bob.recv(m1)) === "turn1-msg1", "Bob receives turn1-msg1");
    check((await bob.recv(m2)) === "turn1-msg2", "Bob receives turn1-msg2");
    const m3 = await bob.sendLine("turn2-reply");
    check((await alice.recv(m3)) === "turn2-reply", "Alice receives turn2-reply");

    // Simulate process crash for Alice: DO NOT call alice.close(); reopen from disk
    const aliceRecovered = openTunnelSession({ sessionFile: aSess, checkpointFile: aCkpt, passphrase: PASS });
    const recStats = await aliceRecovered.stats();
    check(recStats.Nr === 1 && recStats.needSendStep === true && recStats.hybrid === true,
      "crash-reopened Alice recovers exact post-turn state from .ckpt");

    const m4 = await aliceRecovered.sendLine("post-crash-turn3");
    check((await bob.recv(m4)) === "post-crash-turn3", "Bob decrypts message from crash-recovered Alice");

    // Clean close writes canonical kf2sess: and removes .ckpt
    await aliceRecovered.close();
    await bob.close();
    check(!existsSync(aCkpt), "clean close removes .ckpt sidecar");
    const coldA = openSession(readFileSync(aSess, "utf8"), PASS);
    check(coldA.Ns === 1 && coldA.hybrid === true, "clean close writes valid kf2sess: readable by session.mjs");
  }

  // -------------------------------------------------------------------------
  // 5. Throughput exit gate (hundreds+ msg/s with fast checkpoints)
  // -------------------------------------------------------------------------
  console.log("\n5. Throughput gate (fast atomic checkpoints vs per-message PBKDF2)");
  {
    const [a0, b0] = makePair();
    const aSess = join(dir, "perf-a.session");
    const bSess = join(dir, "perf-b.session");
    const alice = openTunnelSession({ sessionFile: aSess, passphrase: PASS, initialState: a0, persist: "every" });
    const bob = openTunnelSession({ sessionFile: bSess, passphrase: PASS, initialState: b0, persist: "every" });

    // Warm first checkpoint context (one-time PBKDF2 unwrap) so measurement covers steady-state RPC traffic
    const warm = await alice.sendLine('{"jsonrpc":"2.0","id":0,"method":"ping"}');
    await bob.recv(warm);

    const COUNT = 200;
    const rpcPayload = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: "/workspace/src/tunnel-session.mjs" } },
    });

    const t0 = performance.now();
    for (let i = 1; i <= COUNT; i++) {
      const wire = await alice.sendLine(rpcPayload);
      await bob.recv(wire);
    }
    const elapsedMs = performance.now() - t0;
    // 2 * COUNT operations (COUNT encrypt+ckpt + COUNT decrypt+ckpt)
    const msgsPerSec = (COUNT / elapsedMs) * 1000;
    const opsPerSec = ((COUNT * 2) / elapsedMs) * 1000;
    console.log(`     steady-state persist="every": ${COUNT} round-trip frames (${COUNT * 2} atomic ckpts) in ${elapsedMs.toFixed(1)} ms → ${msgsPerSec.toFixed(0)} msg/s (${opsPerSec.toFixed(0)} ops/s)`);
    check(msgsPerSec >= 100, `sustained throughput >= 100 msg/s with per-message atomic checkpoints (got ${msgsPerSec.toFixed(0)} msg/s)`);

    await alice.close();
    await bob.close();
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\nDone. ${pass} passed, ${fail} failed.`);
