// Unit & protocol security tests for KEYflower reliable framing (MILESTONES.md M3).
//
// Verifies:
//   1. Envelope pre-JSON.parse byte bounds & schema validation
//   2. Outbound unacked ciphertext replay (byte-exact, zero key reuse) & ACK pruning
//   3. Out-of-order cumulative ACK tracking & maxUnacked atomic rollback
//   4. Duplicate (epoch, header.pub, header.n) suppression + forged-tag collision reject
//   5. Authenticated ML-DSA-87 3-way rekey (pure v2 & --hybrid):
//      tamper, wrong fingerprint, hybrid downgrade, old-epoch replay, confirm tamper,
//      and automatic MAX_SKIP recovery
//   6. Atomic .ckpt persistence & crash-restart hydration (zero plaintext on disk)
//
// Run: node test/reliable-frame.mjs

import "../src/guard.mjs";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { plant, pollen, pollinate, identityFingerprint } from "../keyflower.mjs";
import { openTunnelSession } from "../src/tunnel-session.mjs";
import {
  createResponderBridgeSession,
  createInitiatorBridgeSession,
} from "../tunnel/mcp-bridge.mjs";
import {
  parseEnvelopeLine,
  createReliableSession,
} from "../tunnel/reliable-frame.mjs";

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
function throws(fn, re, msg) {
  try {
    fn();
    check(false, `${msg} (did not throw)`);
  } catch (err) {
    check(re ? re.test(err?.message || String(err)) : true, `${msg} (${err?.message})`);
  }
}
async function rejects(fn, re, msg) {
  try {
    await fn();
    check(false, `${msg} (did not reject)`);
  } catch (err) {
    check(re ? re.test(err?.message || String(err)) : true, `${msg} (${err?.message})`);
  }
}

function makePollinatedPair() {
  const alice = plant({ label: "reliable-alice" });
  const bob = plant({ label: "reliable-bob" });
  const pA = pollen(alice);
  const pB = pollen(bob);
  pollinate(alice, pA, pB, { expectPeerFingerprint: identityFingerprint(bob) });
  pollinate(bob, pB, pA, { expectPeerFingerprint: identityFingerprint(alice) });
  return { alice, bob };
}

function makeReliablePair({ hybrid = false, sessionFiles = null, passphrase = null, ...opts } = {}) {
  const { alice, bob } = makePollinatedPair();
  const aliceFp = identityFingerprint(alice);
  const bobFp = identityFingerprint(bob);

  const resp = createResponderBridgeSession({
    flower: bob,
    expectPeerFingerprint: aliceFp,
    hybrid,
    ...(sessionFiles ? { sessionFile: sessionFiles.bob, passphrase, persist: "every" } : {}),
  });
  const init = createInitiatorBridgeSession({
    flower: alice,
    invite: resp.invite,
    expectPeerFingerprint: bobFp,
    ...(sessionFiles ? { sessionFile: sessionFiles.alice, passphrase, persist: "every" } : {}),
  });

  const relA = createReliableSession({
    actor: init.actor,
    role: "initiator",
    flower: alice,
    expectPeerFingerprint: bobFp,
    hybrid,
    ...opts,
  });
  const relB = createReliableSession({
    actor: resp.actor,
    role: "responder",
    flower: bob,
    expectPeerFingerprint: aliceFp,
    hybrid,
    ...opts,
  });

  return { alice, bob, aliceFp, bobFp, init, resp, relA, relB };
}

const dir = mkdtempSync(join(tmpdir(), "kf-reliable-m3-"));
const PASS = "reliable-m3-test-passphrase";

try {
  // -------------------------------------------------------------------------
  // 1. Envelope parsing & pre-JSON.parse bounds
  // -------------------------------------------------------------------------
  console.log("1. Envelope parsing & pre-JSON.parse size bounds");
  throws(
    () => parseEnvelopeLine("{not-json" + "x".repeat(200), 128),
    /exceeds 128 bytes/,
    "oversized invalid-JSON string fails before JSON.parse"
  );
  throws(
    () => parseEnvelopeLine(Buffer.alloc(130, 0x61), 128),
    /exceeds 128 bytes/,
    "oversized Buffer fails before JSON.parse"
  );
  throws(() => parseEnvelopeLine("   "), /empty envelope/, "empty envelope rejected");
  throws(() => parseEnvelopeLine(JSON.stringify({ v: 99, type: "ack", epoch: 0, ack: 0 })),
    /unsupported reliable envelope version/, "unknown envelope version rejected");
  throws(() => parseEnvelopeLine(JSON.stringify({ v: 1, type: "bogus", epoch: 0 })),
    /unknown envelope type/, "unknown envelope type rejected");
  throws(() => parseEnvelopeLine(JSON.stringify({ v: 1, type: "msg", epoch: 0, seq: 0, ack: 0, frame: {} })),
    /seq must be a positive integer/, "msg seq=0 rejected");
  throws(() => parseEnvelopeLine(JSON.stringify({ v: 1, type: "rekey", epoch: 0, phase: "request" })),
    /epoch must be >= 1/, "rekey epoch=0 rejected");
  throws(() => parseEnvelopeLine(JSON.stringify({ v: 1, type: "rekey", epoch: 1, phase: "evil" })),
    /unknown rekey phase/, "unknown rekey phase rejected");
  check(parseEnvelopeLine(JSON.stringify({ v: 1, type: "ack", epoch: 0, ack: 3 }) + "\n").ack === 3,
    "valid ack envelope parses cleanly");

  // -------------------------------------------------------------------------
  // 2. Unacked ciphertext replay, ACK pruning & out-of-order tracking
  // -------------------------------------------------------------------------
  for (const hybrid of [false, true]) {
    console.log(`\n2. Unacked ciphertext replay & ACK pruning (hybrid=${hybrid})`);
    const { relA, relB } = makeReliablePair({ hybrid });

    const m1 = await relA.send("first");
    const m2 = await relA.send("second");
    const m3 = await relA.send("third");
    const nsBeforeReplay = (await relA.actor.stats()).Ns;
    check(m1.seq === 1 && m2.seq === 2 && m3.seq === 3, `sequential seqs assigned (hybrid=${hybrid})`);
    check((await relA.stats()).unackedCount === 3, "3 outbound frames cached in unacked buffer");

    // Reconnect replays exact encrypted ciphertext with ZERO ratchet advance
    const rec = await relA.onReconnect();
    const nsAfterReplay = (await relA.actor.stats()).Ns;
    const replayedMsgs = rec.outboundLines.map((l) => JSON.parse(l)).filter((e) => e.type === "msg");
    check(nsAfterReplay === nsBeforeReplay, "onReconnect() does NOT advance Ns or reuse keys");
    check(
      replayedMsgs.length === 3 &&
      JSON.stringify(replayedMsgs[0].frame) === JSON.stringify(m1.envelope.frame) &&
      JSON.stringify(replayedMsgs[1].frame) === JSON.stringify(m2.envelope.frame) &&
      JSON.stringify(replayedMsgs[2].frame) === JSON.stringify(m3.envelope.frame),
      "replayed wire frames are byte-identical ciphertexts to originals"
    );

    // Out-of-order receive at Bob: m2 before m1 keeps cumulative ack at 0 until m1 arrives
    const r2 = await relB.recv(m2.line);
    check(r2.kind === "msg" && r2.plaintext === "second", "Bob decrypted out-of-order m2");
    check((await relB.stats()).lastPeerSeq === 0, "cumulative lastPeerSeq stays 0 while m1 is missing");

    const r1 = await relB.recv(m1.line);
    check(r1.kind === "msg" && r1.plaintext === "first", "Bob decrypted late m1 from skipped-key cache");
    check((await relB.stats()).lastPeerSeq === 2, "cumulative lastPeerSeq jumps to 2 once m1 fills gap");

    // Feed Bob's ACK(2) back to Alice -> prunes m1 & m2, keeps m3
    const ackRes = await relA.recv(r1.outboundLines[0]);
    check(ackRes.kind === "ack" && ackRes.pruned === 2 && (await relA.stats()).unackedCount === 1,
      "Alice pruned seq 1..2 on ACK(2), keeping unacked seq 3");

    const r3 = await relB.recv(m3.line);
    check(r3.kind === "msg" && r3.plaintext === "third", "Bob decrypted m3");
    await relA.recv(r3.outboundLines[0]);
    const stA = await relA.stats();
    check(stA.unackedCount === 0 && stA.unackedPlaintextCount === 0,
      "unacked ciphertext and volatile plaintext buffers both drained to 0 on ACK(3)");

    await relA.actor.close();
    await relB.actor.close();
  }

  // maxUnacked cap & atomic rollback
  {
    const { relA, relB } = makeReliablePair({ maxUnacked: 2 });
    await relA.send("one");
    await relA.send("two");
    const nsBefore = (await relA.actor.stats()).Ns;
    await rejects(() => relA.send("three"), /unacked outbound buffer reached limit/,
      "send beyond maxUnacked rejects cleanly");
    check((await relA.actor.stats()).Ns === nsBefore, "rejected send leaves Ns untouched");
    await relA.actor.close();
    await relB.actor.close();
  }

  // -------------------------------------------------------------------------
  // 3. Duplicate suppression & forged-tag collision rejection
  // -------------------------------------------------------------------------
  console.log("\n3. Duplicate suppression & forged-tag collision rejection");
  {
    const { relA, relB } = makeReliablePair();
    const m1 = await relA.send("idempotent-op");
    const m2 = await relA.send("second-op");

    const r1 = await relB.recv(m1.line);
    check(r1.kind === "msg" && r1.plaintext === "idempotent-op", "first delivery decrypts normally");

    // Replaying exact m1 suppresses duplicate and emits ACK
    const dup1 = await relB.recv(m1.line);
    check(dup1.kind === "duplicate" && dup1.duplicate === true && dup1.outboundLines.length === 1,
      "exact duplicate replay is suppressed and answered with ACK");
    check((await relB.stats()).duplicatesSuppressed === 1, "duplicatesSuppressed counter incremented");

    // Replaying m1 header with a tampered tag MUST fail (not silently suppressed!)
    const forgedDup = JSON.parse(m1.line);
    const badTag = Buffer.from(forgedDup.frame.tag, "base64");
    badTag[0] ^= 0xff;
    forgedDup.frame.tag = badTag.toString("base64");
    await rejects(
      () => relB.recv(JSON.stringify(forgedDup) + "\n"),
      /mismatched authentication tag/,
      "forged duplicate with altered GCM tag is rejected"
    );

    // Forged msg with fake piggybacked ack=999 must NOT prune Bob's unacked buffer
    const r2 = await relB.recv(m2.line);
    check(r2.plaintext === "second-op", "Bob receives m2 after rejected forged duplicate");
    const b1 = await relB.send("bob-reply");
    check((await relB.stats()).unackedCount === 1, "Bob has 1 unacked reply");

    const forgedAckMsg = JSON.parse(m2.line);
    forgedAckMsg.seq = 3;
    forgedAckMsg.ack = 999;
    forgedAckMsg.frame.header.n = 99;
    await rejects(() => relB.recv(JSON.stringify(forgedAckMsg) + "\n"), /./,
      "forged msg with inflated piggybacked ack fails decrypt");
    check((await relB.stats()).unackedCount === 1,
      "failed decrypt did NOT trust piggybacked ack=999 (unackedCount still 1)");

    const aGotB1 = await relA.recv(b1.line);
    check(aGotB1.plaintext === "bob-reply", "Alice decrypts Bob's reply cleanly");

    await relA.actor.close();
    await relB.actor.close();
  }

  // -------------------------------------------------------------------------
  // 4. Authenticated ML-DSA-87 3-way rekey security & MAX_SKIP recovery
  // -------------------------------------------------------------------------
  for (const hybrid of [false, true]) {
    console.log(`\n4. Authenticated ML-DSA-87 rekey security & recovery (hybrid=${hybrid})`);
    const { relA, relB, bob } = makeReliablePair({ hybrid });
    const rogue = plant({ label: "rogue-attacker" });

    // Establish epoch 0 traffic
    const m0 = await relA.send("epoch0-hello");
    const bGot0 = await relB.recv(m0.line);
    check(bGot0.plaintext === "epoch0-hello", `epoch 0 baseline decrypt works (hybrid=${hybrid})`);
    await relA.recv(bGot0.outboundLines[0]);

    // Queue an unacked plaintext on Alice to verify automatic re-encryption on rekey
    await relA.send("inflight-before-rekey");

    // Initiator requests rekey -> verify tamper / rogue signer / hybrid downgrade rejections
    const req = await relA.requestRekey("chain_loss");
    const reqObj = JSON.parse(req.line);

    const tamperedReq = { ...reqObj, challenge: Buffer.alloc(32, 7).toString("base64") };
    await rejects(() => relB.recv(JSON.stringify(tamperedReq) + "\n"), /signature is invalid/,
      "tampered rekey request signature rejected");

    const rogueReq = { ...reqObj, identity: rogue.identity.pub };
    await rejects(() => relB.recv(JSON.stringify(rogueReq) + "\n"), /identity fingerprint/,
      "rekey request from unpinned identity rejected");

    const downgradeReq = { ...reqObj, hybrid: !hybrid };
    await rejects(() => relB.recv(JSON.stringify(downgradeReq) + "\n"), /signature is invalid|hybrid mismatch/,
      "rekey request with flipped hybrid flag rejected");

    // Legitimate request -> Responder emits signed offer
    const offerRes = await relB.recv(req.line);
    check(offerRes.kind === "rekey_offer" && offerRes.epoch === 1 && offerRes.outboundLines.length === 1,
      `responder emitted ML-DSA-87 signed rekey offer for epoch 1 (hybrid=${hybrid})`);

    const offerObj = JSON.parse(offerRes.outboundLines[0]);
    const tamperedBundleOffer = {
      ...offerObj,
      bundle: { ...offerObj.bundle, prekey: offerObj.bundle.prekey.slice(0, -4) + "AAAA" },
    };
    await rejects(() => relA.recv(JSON.stringify(tamperedBundleOffer) + "\n"), /signature is invalid/,
      "rekey offer with altered prekey bundle rejected");

    const wrongIdentityOffer = { ...offerObj, identity: rogue.identity.pub };
    await rejects(() => relA.recv(JSON.stringify(wrongIdentityOffer) + "\n"), /identity fingerprint/,
      "rekey offer from wrong identity fingerprint rejected");

    // Initiator accepts legitimate offer -> emits [confirmLine, re-encrypted inflight-before-rekey]
    const commitA = await relA.recv(offerRes.outboundLines[0]);
    check(commitA.kind === "rekey_committed" && commitA.epoch === 1 && commitA.replayedCount === 1,
      "initiator committed epoch 1 and re-encrypted 1 in-flight unacked message");
    check(commitA.outboundLines.length === 2, "initiator emitted confirm + re-encrypted msg");

    // Tampered confirm MUST fail WITHOUT corrupting Bob's pendingRekey!
    const badConfirm = JSON.parse(commitA.outboundLines[0]);
    const badCt = Buffer.from(badConfirm.frame.ciphertext, "base64");
    badCt[0] ^= 0xff;
    badConfirm.frame.ciphertext = badCt.toString("base64");
    await rejects(() => relB.recv(JSON.stringify(badConfirm) + "\n"), /./,
      "tampered rekey confirm ciphertext rejected");

    // Real confirm still succeeds cleanly right after tampered confirm!
    const commitB = await relB.recv(commitA.outboundLines[0]);
    check(commitB.kind === "rekey_committed" && commitB.epoch === 1,
      "responder committed epoch 1 cleanly after rejected tampered confirm");

    // Responder can immediately send in epoch 1 (confirm already ran recvStep!)
    const bReply = await relB.send("responder-first-in-epoch1");
    const aGotB = await relA.recv(bReply.line);
    check(aGotB.plaintext === "responder-first-in-epoch1",
      "responder can send immediately after rekey confirm");

    // Re-encrypted in-flight message arrives at responder in epoch 1
    const bGotInflight = await relB.recv(commitA.outboundLines[1]);
    check(bGotInflight.kind === "msg" && bGotInflight.plaintext === "inflight-before-rekey",
      "in-flight unacked message delivered cleanly under epoch 1");

    // Replay of old epoch 0/1 offer or epoch 0 msg is ignored as stale
    const staleMsg = await relB.recv(m0.line);
    check(staleMsg.kind === "stale", "stale epoch-0 msg ignored on epoch 1");
    const dupOffer = await relA.recv(offerRes.outboundLines[0]);
    check(dupOffer.kind === "duplicate" || dupOffer.kind === "stale",
      "replayed epoch-1 offer cannot roll back or re-trigger epoch 1");

    // Verify hybrid flag preserved after rekey
    check((await relA.actor.stats()).hybrid === hybrid && (await relB.actor.stats()).hybrid === hybrid,
      `hybrid=${hybrid} preserved across authenticated rekey`);

    // Suppress unused warning on bob
    check(!!bob.identity?.pub, "responder flower identity intact");

    await relA.actor.close();
    await relB.actor.close();
  }

  // Automatic MAX_SKIP recovery
  console.log("\n5. Automatic authenticated rekey on gap > MAX_SKIP (1,024)");
  {
    const { relA, relB } = makeReliablePair({ maxUnacked: 2048 });
    const first = await relA.send("boot");
    const bBoot = await relB.recv(first.line);
    await relA.recv(bBoot.outboundLines[0]);

    // Drop 1,026 consecutive frames on the wire, then deliver frame #1027 (gap = 1026 > MAX_SKIP=1024)
    let latest;
    for (let i = 0; i < 1027; i++) {
      latest = await relA.send(`burst-${i}`);
    }
    const trig = await relB.recv(latest.line);
    check(trig.kind === "rekey_triggered" && trig.reason === "max_skip_exceeded" && trig.outboundLines.length === 1,
      "gap > MAX_SKIP automatically triggers signed rekey offer from responder");

    const commitA = await relA.recv(trig.outboundLines[0]);
    check(commitA.kind === "rekey_committed" && commitA.epoch === 1 && commitA.replayedCount === 1027,
      "initiator committed epoch 1 in response to MAX_SKIP rekey offer");
    const commitB = await relB.recv(commitA.outboundLines[0]);
    check(commitB.kind === "rekey_committed" && commitB.epoch === 1,
      "responder committed epoch 1 on confirm");

    // Deliver the re-encrypted epoch-1 backlog (just as the bridge writes all outboundLines)
    let replayedOk = 0;
    for (let i = 1; i < commitA.outboundLines.length; i++) {
      const r = await relB.recv(commitA.outboundLines[i]);
      if (r.kind === "msg" && r.plaintext === `burst-${i - 1}`) replayedOk++;
    }
    check(replayedOk === 1027, `all 1027 previously lost burst messages recovered cleanly in epoch 1 (${replayedOk}/1027)`);

    const afterHeal = await relA.send("after-max-skip-heal");
    const bAfterHeal = await relB.recv(afterHeal.line);
    check(bAfterHeal.plaintext === "after-max-skip-heal", "traffic flows cleanly after MAX_SKIP auto-rekey");

    await relA.actor.close();
    await relB.actor.close();
  }

  // -------------------------------------------------------------------------
  // 6. Atomic .ckpt persistence & crash-restart hydration (zero plaintext on disk)
  // -------------------------------------------------------------------------
  console.log("\n6. Atomic .ckpt persistence & crash-restart hydration");
  {
    const aSess = join(dir, "crash-a.session");
    const bSess = join(dir, "crash-b.session");
    const { alice, bob, bobFp, relA, relB } = makeReliablePair({
      sessionFiles: { alice: aSess, bob: bSess },
      passphrase: PASS,
    });

    const m1 = await relA.send("SECRET_MSG_ONE_DO_NOT_LEAK");
    const b1 = await relB.recv(m1.line);
    await relA.recv(b1.outboundLines[0]);

    const m2 = await relA.send("SECRET_UNACKED_MSG_TWO");
    // Drop m2 and inspect .ckpt on disk before crashing Alice
    const ckptRaw = readFileSync(`${aSess}.ckpt`, "utf8");
    check(ckptRaw.startsWith("kf2ckpt:"), "live checkpoint written in kf2ckpt format");
    check(!ckptRaw.includes("SECRET_MSG_ONE_DO_NOT_LEAK") && !ckptRaw.includes("SECRET_UNACKED_MSG_TWO"),
      "checkpoint file contains zero plaintext strings");

    // Simulate Alice crashing (do NOT call relA.actor.close()) and restarting from disk
    const reopenedActor = openTunnelSession({ sessionFile: aSess, passphrase: PASS, persist: "every" });
    const reopenedA = createReliableSession({
      actor: reopenedActor,
      role: "initiator",
      flower: alice,
      expectPeerFingerprint: bobFp,
    });

    const stReopened = await reopenedA.stats();
    check(stReopened.epoch === 0 && stReopened.nextSeq === 3 && stReopened.unackedCount === 1 && stReopened.unackedPlaintextCount === 0,
      `crash-reopened Alice hydrated epoch=0, nextSeq=3, unackedCount=1 (ciphertext only), unackedPlaintextCount=0`);

    // Reconnect replays exact cached ciphertext for m2 from .ckpt -> Bob decrypts it!
    const rec = await reopenedA.onReconnect();
    const replayedM2Line = rec.outboundLines.find((l) => JSON.parse(l).type === "msg");
    check(JSON.stringify(JSON.parse(replayedM2Line).frame) === JSON.stringify(m2.envelope.frame),
      "crash-reopened Alice replayed exact pre-crash encrypted ciphertext for m2");

    const b2 = await relB.recv(replayedM2Line);
    check(b2.plaintext === "SECRET_UNACKED_MSG_TWO",
      "Bob decrypted unacked m2 replayed by crash-restarted Alice");

    await reopenedA.recv(b2.outboundLines[0]);
    const m3 = await reopenedA.send("post-crash-msg-3");
    const b3 = await relB.recv(m3.line);
    check(b3.plaintext === "post-crash-msg-3", "Bob decrypted new post-crash msg 3");

    await reopenedActor.close();
    await relB.actor.close();
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\nDone. ${pass} passed, ${fail} failed.`);
