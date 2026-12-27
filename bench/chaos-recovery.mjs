// KEYflower Efficacy Harness - Pillar 2: Network Chaos, Fault Recovery & Self-Healing.
//
// Scenarios:
//   2A. Two-process TCP drop proxy (`kf mcp serve` <-> proxy <-> `kf mcp connect`):
//       abrupt mid-flight TCP severs, automatic reconnect + ciphertext replay, MTTR.
//   2B. Deterministic loss (20%) + reorder + duplicate channel over M3 reliable framing
//       plus authenticated ML-DSA-87 3-way rekey latency.
//   2C. Post-compromise self-healing window under L3 Migration with a stolen ratchet snapshot.
//   2D. Pollination LT fountain codec recovery across 0%, 15%, 30%, and 50% droplet loss.
//
// Zero external dependencies; zero node:crypto imports.

import net from "node:net";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { plant, pollen, pollinate, identityFingerprint } from "../keyflower.mjs";
import { responderPrekey, prekeyBundle, ratchetDecrypt } from "../ratchet.mjs";
import { serializeSession, deserializeSession } from "../session.mjs";
import { LivingFlower } from "../living.mjs";
import { Migration } from "../migration.mjs";
import {
  createResponderBridgeSession,
  createInitiatorBridgeSession,
} from "../tunnel/mcp-bridge.mjs";
import { createReliableSession } from "../tunnel/reliable-frame.mjs";
import { createEncoder, createDecoder } from "../site/lib/fountain.mjs";
import { gzip, gunzip } from "../site/lib/wire-codec.mjs";
import { nowNs, elapsedMs, summarize, makePrng } from "./stats.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
const MOCK_MCP = join(ROOT, "test", "fixtures", "mock-mcp-server.mjs");
const PASS = "chaos-harness-passphrase";

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  delete env.KEYFLOWER_NEW_PASSPHRASE;
  for (const k of Object.keys(env)) {
    if (k.startsWith("KEYFLOWER_PLOT_PASSPHRASE_")) delete env[k];
  }
  return { ...env, KEYFLOWER_PASSPHRASE: PASS, ...extra };
}

function kfSync(args, envExtra = {}) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    env: cleanEnv(envExtra),
  });
  if (r.status !== 0) {
    throw new Error(`kf ${args.join(" ")} failed (${r.status}): ${r.stderr || r.stdout}`);
  }
  return r;
}

function kfSpawn(args, envExtra = {}) {
  const child = spawn(process.execPath, [CLI, ...args], {
    stdio: ["pipe", "pipe", "pipe"],
    env: cleanEnv(envExtra),
  });
  let stderrBuf = "";
  const lines = [];
  let outBuf = "";
  const waiters = [];
  child.stdout.on("data", (d) => {
    outBuf += d.toString("utf8");
    let idx;
    while ((idx = outBuf.indexOf("\n")) !== -1) {
      const line = outBuf.slice(0, idx).replace(/\r$/, "");
      outBuf = outBuf.slice(idx + 1);
      if (waiters.length > 0) waiters.shift()(line);
      else lines.push(line);
    }
  });
  child.stderr.on("data", (d) => { stderrBuf += d.toString("utf8"); });
  const exit = new Promise((resolve) => {
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });
  return {
    child,
    exit,
    stderr: () => stderrBuf,
    waitStderr(re, timeoutMs = 15_000) {
      const deadline = Date.now() + timeoutMs;
      return new Promise((resolve, reject) => {
        const poll = () => {
          const m = stderrBuf.match(re);
          if (m) return resolve(m);
          if (Date.now() > deadline) {
            return reject(new Error(`timed out waiting for stderr ${re}; got:\n${stderrBuf}`));
          }
          setTimeout(poll, 15);
        };
        poll();
      });
    },
    nextLine(timeoutMs = 15_000) {
      if (lines.length > 0) return Promise.resolve(lines.shift());
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const i = waiters.indexOf(onLine);
          if (i !== -1) waiters.splice(i, 1);
          reject(new Error(`timed out waiting for stdout line (${timeoutMs}ms)`));
        }, timeoutMs);
        const onLine = (line) => { clearTimeout(timer); resolve(line); };
        waiters.push(onLine);
      });
    },
  };
}

function waitFor(fn, timeoutMs = 10_000, intervalMs = 15) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const tick = () => {
      try {
        const val = fn();
        if (val) return resolve(val);
      } catch (err) {
        return reject(err);
      }
      if (Date.now() > deadline) return reject(new Error(`timed out after ${timeoutMs}ms`));
      setTimeout(tick, intervalMs);
    };
    tick();
  });
}

// ---------------------------------------------------------------------------
// 2A. Two-process TCP drop proxy
// ---------------------------------------------------------------------------
async function runTcpDropProxy(workDir, { quick }) {
  const aliceF = join(workDir, "drop-alice.flower");
  const bobF = join(workDir, "drop-bob.flower");
  const aliceP = join(workDir, "drop-alice.pollen.json");
  const bobP = join(workDir, "drop-bob.pollen.json");
  const aliceSess = join(workDir, "drop-alice.session");
  const bobSess = join(workDir, "drop-bob.session");
  const inviteFile = join(workDir, "drop-bob.invite.json");

  kfSync(["plant", "-f", aliceF, "--label", "chaos-alice"]);
  kfSync(["plant", "-f", bobF, "--label", "chaos-bob"]);
  kfSync(["pollen", "-f", aliceF, "-o", aliceP]);
  kfSync(["pollen", "-f", bobF, "-o", bobP]);
  const aliceFp = identityFingerprint(JSON.parse(readFileSync(aliceP, "utf8")));
  const bobFp = identityFingerprint(JSON.parse(readFileSync(bobP, "utf8")));
  kfSync(["pollinate", "-f", aliceF, "--peer", bobP, "--expect", bobFp]);
  kfSync(["pollinate", "-f", bobF, "--peer", aliceP, "--expect", aliceFp]);

  const srv = kfSpawn([
    "mcp", "serve",
    "--listen", "tcp://127.0.0.1:0",
    "-f", bobF,
    "-s", bobSess,
    "--invite", inviteFile,
    "--expect", aliceFp,
    "--", process.execPath, MOCK_MCP,
  ]);
  const m = await srv.waitStderr(/listening on tcp:\/\/127\.0\.0\.1:(\d+)/);
  const serverPort = Number(m[1]);

  const activePairs = new Set();
  let proxyConns = 0;
  const proxy = net.createServer((cSock) => {
    proxyConns++;
    const sSock = net.createConnection({ host: "127.0.0.1", port: serverPort });
    const pair = { cSock, sSock };
    activePairs.add(pair);
    cSock.pipe(sSock);
    sSock.pipe(cSock);
    const cleanup = () => {
      activePairs.delete(pair);
      if (!cSock.destroyed) cSock.destroy();
      if (!sSock.destroyed) sSock.destroy();
    };
    cSock.on("error", cleanup);
    sSock.on("error", cleanup);
    cSock.on("close", cleanup);
    sSock.on("close", cleanup);
  });
  await new Promise((res) => proxy.listen(0, "127.0.0.1", res));
  const proxyPort = proxy.address().port;

  const cli = kfSpawn([
    "mcp", "connect",
    "--connect", `tcp://127.0.0.1:${proxyPort}`,
    "-f", aliceF,
    "-s", aliceSess,
    "--invite", inviteFile,
    "--expect", bobFp,
  ]);

  const dropsToInject = quick ? 2 : 3;
  const mttrSamples = [];
  const seenIds = new Set();
  let duplicates = 0;
  let sent = 0;
  let answered = 0;

  try {
    await cli.waitStderr(/connected to tcp:\/\//);

    // Initialize MCP
    cli.child.stdin.write(JSON.stringify({
      jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "chaos" } },
    }) + "\n");
    const initResp = JSON.parse(await cli.nextLine(10_000));
    if (initResp.id !== 1) throw new Error("unexpected init reply");

    // Pre-drop baseline call
    let reqId = 10;
    const sendCall = (text) => {
      const id = reqId++;
      sent++;
      cli.child.stdin.write(JSON.stringify({
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: { name: "echo", arguments: { text } },
      }) + "\n");
      return id;
    };

    const baselineId = sendCall("pre-chaos");
    const baseReply = JSON.parse(await cli.nextLine(10_000));
    if (baseReply.id === baselineId) { seenIds.add(baselineId); answered++; }

    // Inject abrupt TCP severs while requests are in flight
    for (let d = 0; d < dropsToInject; d++) {
      await waitFor(() => activePairs.size > 0, 10_000);
      const tSever = nowNs();
      // Sever all active proxy sockets abruptly
      for (const pair of [...activePairs]) {
        pair.cSock.destroy();
        pair.sSock.destroy();
      }
      // Send a pair of requests right across the drop boundary
      const idA = sendCall(`drop-${d}-a`);
      const idB = sendCall(`drop-${d}-b`);
      const wanted = new Set([idA, idB]);
      while (wanted.size > 0) {
        const msg = JSON.parse(await cli.nextLine(15_000));
        if (seenIds.has(msg.id)) {
          duplicates++;
        } else {
          seenIds.add(msg.id);
          answered++;
          wanted.delete(msg.id);
        }
      }
      mttrSamples.push(elapsedMs(tSever));
    }

    // Post-chaos verification burst
    const postCount = quick ? 4 : 8;
    const postWanted = new Set();
    for (let i = 0; i < postCount; i++) postWanted.add(sendCall(`post-${i}`));
    while (postWanted.size > 0) {
      const msg = JSON.parse(await cli.nextLine(10_000));
      if (seenIds.has(msg.id)) duplicates++;
      else {
        seenIds.add(msg.id);
        answered++;
        postWanted.delete(msg.id);
      }
    }
  } finally {
    cli.child.stdin.end();
    await Promise.race([cli.exit, new Promise((r) => setTimeout(r, 3000))]);
    if (cli.child.exitCode === null) cli.child.kill("SIGTERM");
    srv.child.kill("SIGTERM");
    await Promise.race([srv.exit, new Promise((r) => setTimeout(r, 3000))]);
    for (const pair of [...activePairs]) {
      pair.cSock.destroy();
      pair.sSock.destroy();
    }
    await new Promise((res) => proxy.close(res));
  }

  const mttrMs = summarize(mttrSamples);
  const ok = answered === sent && duplicates === 0 && proxyConns >= dropsToInject + 1;
  return {
    dropsInjected: dropsToInject,
    proxyConnections: proxyConns,
    sent,
    answered,
    duplicates,
    mttrMs,
    ok,
  };
}

// ---------------------------------------------------------------------------
// 2B. Loss + reorder + duplicate channel + M3 3-way authenticated rekey
// ---------------------------------------------------------------------------
async function runLossReorderRekey({ quick }) {
  const alice = plant({ label: "chaos-rel-a" });
  const bob = plant({ label: "chaos-rel-b" });
  const pA = pollen(alice);
  const pB = pollen(bob);
  const aliceFp = identityFingerprint(alice);
  const bobFp = identityFingerprint(bob);
  pollinate(alice, pA, pB, { expectPeerFingerprint: bobFp });
  pollinate(bob, pB, pA, { expectPeerFingerprint: aliceFp });

  const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: aliceFp, hybrid: false });
  const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: bobFp });
  const relA = createReliableSession({ actor: init.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp });
  const relB = createReliableSession({ actor: resp.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp });

  const rng = makePrng(0x20261206);
  const dropRate = 0.20;
  const dupRate = 0.15;
  const totalMsgs = quick ? 35 : 100;
  const sentLines = [];
  const deliveredSet = new Set();
  let dupPlaintext = 0;

  try {
    // 1. Encrypt batch at Alice
    for (let i = 0; i < totalMsgs; i++) {
      const m = await relA.send(`payload-${i}`);
      sentLines.push(m.line);
    }

    // 2. Build chaotic delivery queue: drop 20%, duplicate 15%, shuffle in windows of 8
    const wireQueue = [];
    for (const line of sentLines) {
      if (rng() < dropRate) continue;
      wireQueue.push(line);
      if (rng() < dupRate) wireQueue.push(line);
    }
    for (let i = 0; i < wireQueue.length; i += 8) {
      const end = Math.min(wireQueue.length, i + 8);
      for (let j = end - 1; j > i; j--) {
        const k = i + Math.floor(rng() * (j - i + 1));
        [wireQueue[j], wireQueue[k]] = [wireQueue[k], wireQueue[j]];
      }
    }

    const deliverAtBob = async (line) => {
      const r = await relB.recv(line);
      if (r.kind === "msg") {
        if (deliveredSet.has(r.plaintext)) dupPlaintext++;
        else deliveredSet.add(r.plaintext);
      }
      for (const ackLine of r.outboundLines || []) {
        await relA.recv(ackLine);
      }
    };

    for (const line of wireQueue) await deliverAtBob(line);

    // 3. Reconnect replay rounds until unacked drains to 0 (with bounded cap)
    let rounds = 0;
    while ((await relA.stats()).unackedCount > 0 && rounds < 10) {
      rounds++;
      const rec = await relA.onReconnect();
      for (const line of rec.outboundLines) {
        // Still inject 10% drop on first replay round to exercise multi-round recovery
        if (rounds === 1 && rng() < 0.10) continue;
        await deliverAtBob(line);
      }
    }

    // 4. Measure authenticated ML-DSA-87 3-way rekey with an in-flight unacked message
    await relA.send("inflight-across-rekey");
    const tRekey = nowNs();
    const req = await relA.requestRekey("chaos_rekey");
    const offer = await relB.recv(req.line);
    const commitA = await relA.recv(offer.outboundLines[0]);
    for (const line of commitA.outboundLines) {
      const r = await relB.recv(line);
      if (r.kind === "msg" && r.plaintext === "inflight-across-rekey") {
        deliveredSet.add(r.plaintext);
      }
      for (const out of r.outboundLines || []) await relA.recv(out);
    }
    const rekeyMs = elapsedMs(tRekey);

    // Verify post-rekey bidirectional message
    const afterB = await relB.send("post-rekey-bob");
    const gotAfterB = await relA.recv(afterB.line);
    const statsB = await relB.stats();
    const statsA = await relA.stats();

    const ok = (
      deliveredSet.size === totalMsgs + 1 &&
      dupPlaintext === 0 &&
      statsA.unackedCount === 0 &&
      statsA.epoch === 1 &&
      statsB.epoch === 1 &&
      gotAfterB.plaintext === "post-rekey-bob"
    );

    return {
      dropRate,
      dupRate,
      sent: totalMsgs + 1,
      delivered: deliveredSet.size,
      duplicatePlaintexts: dupPlaintext,
      duplicatesSuppressed: statsB.duplicatesSuppressed,
      replayRounds: rounds,
      rekeyMs,
      finalEpoch: statsA.epoch,
      ok,
    };
  } finally {
    await relA.actor.close();
    await relB.actor.close();
  }
}

// ---------------------------------------------------------------------------
// 2C. Post-compromise self-healing window (L3 Migration + stolen snapshot)
// ---------------------------------------------------------------------------
async function runSelfHealWindow() {
  const aliceF = plant({ label: "pcs-alice" });
  const bobF = plant({ label: "pcs-bob" });
  const pA = pollen(aliceF);
  const pB = pollen(bobF);
  pollinate(aliceF, pA, pB, { expectPeerFingerprint: identityFingerprint(bobF) });
  pollinate(bobF, pB, pA, { expectPeerFingerprint: identityFingerprint(aliceF) });

  const sharedRoot = Buffer.from(aliceF.rootKey);
  const preA = responderPrekey(2);
  const preB = responderPrekey(2);
  const bundleA = prekeyBundle(aliceF.identity, preA, 2);
  const bundleB = prekeyBundle(bobF.identity, preB, 2);

  const liveA = new LivingFlower(aliceF);
  const liveB = new LivingFlower(bobF);

  // Wire-tapping in-memory transport pair so an attacker observes every migrant on the wire.
  let cbA = null, cbB = null;
  const wireTap = [];
  const tA = {
    send: (m) => { wireTap.push({ from: "A", m }); if (cbB) cbB(m); },
    onMessage: (fn) => { cbA = fn; },
  };
  const tB = {
    send: (m) => { wireTap.push({ from: "B", m }); if (cbA) cbA(m); },
    onMessage: (fn) => { cbB = fn; },
  };

  const migA = new Migration({
    living: liveA, sharedRoot, ownPrekey: preA, peerBundle: bundleB,
    peerIdentity: bobF.identity.pub, transport: tA, intervalMs: 60_000,
  });
  const migB = new Migration({
    living: liveB, sharedRoot, ownPrekey: preB, peerBundle: bundleA,
    peerIdentity: aliceF.identity.pub, transport: tB, intervalMs: 60_000,
  });

  // Ensure initiator takes step 1 so both sides have active ratchet state, then attacker steals snapshot!
  const first = migA.role === "initiator" ? migA : migB;
  const second = first === migA ? migB : migA;
  first.step();

  // Attacker steals full serialized ratchet state of `first` right here.
  const stolenState = deserializeSession(serializeSession(first.sessionForTest()));
  const stolenLabel = first === migA ? "A" : "B";
  const peerLabel = stolenLabel === "A" ? "B" : "A";
  const tCompromise = nowNs();

  let turnsToHeal = 0;
  let stolenDecryptsBeforeHeal = 0;
  let lockedOut = false;
  let healTimeMs = 0;

  // Alternate migration steps:
  // Turn 1: `second` replies (steps to `first`'s current key -> stolen snapshot can still read it).
  // Turn 2: `first` generates a FRESH ML-KEM-1024 keypair and steps (attacker doesn't have new privkey!).
  // Turn 3: `second` encapsulates to `first`'s new pubkey -> stolen snapshot MUST fail decryption!
  for (let turn = 1; turn <= 6 && !lockedOut; turn++) {
    const startIdx = wireTap.length;
    if (turn % 2 === 1) second.step();
    else first.step();

    // Check every migrant sent BY the peer to the compromised side
    for (let i = startIdx; i < wireTap.length; i++) {
      if (wireTap[i].from !== peerLabel) continue;
      turnsToHeal = turn;
      try {
        ratchetDecrypt(stolenState, wireTap[i].m.msg);
        stolenDecryptsBeforeHeal++;
      } catch {
        lockedOut = true;
        healTimeMs = elapsedMs(tCompromise);
      }
    }
  }

  migA.stop();
  migB.stop();
  liveA.stop();
  liveB.stop();

  const ok = lockedOut && turnsToHeal <= 3 && stolenDecryptsBeforeHeal <= 1;
  return {
    turnsToHeal,
    stolenDecryptsBeforeHeal,
    healTimeMs,
    lockedOut,
    ok,
  };
}

// ---------------------------------------------------------------------------
// 2D. Pollination Fountain Codec Loss Efficacy
// ---------------------------------------------------------------------------
async function runFountainLoss({ quick }) {
  const f = plant({ label: "fountain-bench" });
  const grainBytes = new TextEncoder().encode(JSON.stringify(pollen(f)));
  const gz = await gzip(grainBytes);
  const blockSize = 580; // Shipping QR skin blockSize
  const lossRates = [0.0, 0.15, 0.30, 0.50];
  const trials = quick ? 4 : 10;
  const rows = [];

  for (const lossRate of lossRates) {
    const rng = makePrng(0x900d0000 ^ Math.round(lossRate * 1000));
    let recoveredTrials = 0;
    let totalDropletsUsed = 0;
    let K = 0;

    for (let t = 0; t < trials; t++) {
      const enc = createEncoder(gz, { blockSize, startSeed: 1000 + t * 97 });
      K = enc.K;
      const dec = createDecoder();
      let sent = 0;
      let received = 0;
      const maxSent = K * 12;
      while (!dec.done && sent < maxSent) {
        const droplet = enc.next();
        sent++;
        if (lossRate > 0 && rng() < lossRate) continue;
        received++;
        dec.push(droplet);
      }
      if (dec.done) {
        const out = await gunzip(dec.result());
        if (Buffer.compare(Buffer.from(out), Buffer.from(grainBytes)) === 0) {
          recoveredTrials++;
          totalDropletsUsed += received;
        }
      }
    }
    const meanDroplets = recoveredTrials > 0 ? totalDropletsUsed / recoveredTrials : 0;
    rows.push({
      grainBytes: grainBytes.length,
      gzipBytes: gz.length,
      blockSize,
      K,
      lossRate,
      trials,
      recoveredTrials,
      meanDroplets,
      overheadRatio: K > 0 ? meanDroplets / K : 0,
      ok: recoveredTrials === trials,
    });
  }
  return rows;
}

export async function runChaosRecovery({ quick = false } = {}) {
  const assertions = [];
  const assert = (cond, msg) => assertions.push({ ok: Boolean(cond), msg });
  const workDir = mkdtempSync(join(tmpdir(), "kf-bench-chaos-"));

  try {
    const tcpDropProxy = await runTcpDropProxy(workDir, { quick });
    assert(
      tcpDropProxy.ok,
      `TCP drop proxy (${tcpDropProxy.dropsInjected} severs): ${tcpDropProxy.answered}/${tcpDropProxy.sent} answered, 0 dupes, MTTR ${tcpDropProxy.mttrMs.mean.toFixed(1)} ms`,
    );

    const lossReorderRekey = await runLossReorderRekey({ quick });
    assert(
      lossReorderRekey.ok,
      `20% loss + reorder + dup + M3 rekey: ${lossReorderRekey.delivered}/${lossReorderRekey.sent} delivered, ${lossReorderRekey.duplicatesSuppressed} dupes suppressed, epoch ${lossReorderRekey.finalEpoch}`,
    );

    const selfHealWindow = await runSelfHealWindow();
    assert(
      selfHealWindow.ok,
      `L3 post-compromise self-heal: stolen snapshot locked out after ${selfHealWindow.turnsToHeal} turn(s) (${selfHealWindow.stolenDecryptsBeforeHeal} msg window)`,
    );

    const fountainLoss = await runFountainLoss({ quick });
    for (const row of fountainLoss) {
      assert(
        row.ok,
        `Fountain pollen recovery at ${(row.lossRate * 100).toFixed(0)}% loss: ${row.recoveredTrials}/${row.trials} byte-exact (${row.overheadRatio.toFixed(2)}x K)`,
      );
    }

    return {
      tcpDropProxy,
      lossReorderRekey,
      selfHealWindow,
      fountainLoss,
      assertions,
    };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}
