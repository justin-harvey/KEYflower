// End-to-end local harness for KEYflower's concurrent stdio MCP bridge (MILESTONES.md M2).
//
// Topology:
//   mock MCP host <-> host bridge (initiator) <-> relay streams <-> responder bridge <-> stock stdio MCP server
//
// Verifies:
//   1. Startup identity pinning (--expect) & signed prekey tamper rejection
//   2. Full MCP lifecycle (initialize -> tools/list -> rapid tools/call bursts ->
//      bidirectional notifications -> multi-turn KEM steps) in pure v2 AND --hybrid
//   3. Wire confidentiality, header AAD structure, and strict stderr isolation
//   4. Out-of-order wire frame delivery within MAX_SKIP
//   5. Tamper rejection (default fail-closed AND non-abort atomic rollback survival)
//   6. Pre-JSON.parse bounded line guard (including newline-less oversized input)
//   7. Responder-cannot-send-first guard
//   8. Stream backpressure with small highWaterMark and multi-KB payloads
//
// Run: node test/mcp-ratchet.mjs

import "../src/guard.mjs";
import { mkdtempSync, rmSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";
import { plant, pollen, pollinate, identityFingerprint } from "../keyflower.mjs";
import { openSession } from "../session.mjs";
import { openTunnelSession } from "../src/tunnel-session.mjs";
import {
  createResponderBridgeSession,
  createInitiatorBridgeSession,
  createReliableSession,
  startHostBridge,
  startResponderBridge,
  startReliableHostBridge,
  startReliableResponderBridge,
} from "../tunnel/mcp-bridge.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const MOCK_SERVER = join(HERE, "fixtures", "mock-mcp-server.mjs");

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

// Pollinate two fresh v2 flowers out-of-band with mutual fingerprint pinning.
function makePollinatedPair() {
  const alice = plant({ label: "agent-host" });
  const bob = plant({ label: "mcp-tool-server" });
  const pA = pollen(alice);
  const pB = pollen(bob);
  pollinate(alice, pA, pB, { expectPeerFingerprint: identityFingerprint(bob) });
  pollinate(bob, pB, pA, { expectPeerFingerprint: identityFingerprint(alice) });
  return { alice, bob };
}

// Minimal JSON-RPC client speaking newline-delimited MCP over hostIn / hostOut.
function createMockMcpHost(hostIn, hostOut) {
  const pending = new Map();
  const notifications = [];
  const notifWaiters = [];
  let nextId = 1;

  const rl = createInterface({ input: hostOut, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    const msg = JSON.parse(trimmed);
    if (msg.id !== undefined && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(msg.error.message || "RPC error"));
      else resolve(msg.result);
    } else if (msg.method) {
      notifications.push(msg);
      for (let i = notifWaiters.length - 1; i >= 0; i--) {
        if (notifWaiters[i].pred(msg)) {
          const w = notifWaiters.splice(i, 1)[0];
          w.resolve(msg);
        }
      }
    }
  });

  return {
    request(method, params = {}) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        hostIn.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      });
    },
    notify(method, params = {}) {
      hostIn.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
    },
    waitNotification(pred, timeoutMs = 5000) {
      const existing = notifications.find(pred);
      if (existing) return Promise.resolve(existing);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("timed out waiting for notification")), timeoutMs);
        notifWaiters.push({
          pred,
          resolve: (m) => { clearTimeout(timer); resolve(m); },
        });
      });
    },
    notifications,
    close() {
      hostIn.end();
    },
  };
}

// Relay helper that snoops every encrypted line passing in a direction and
// optionally applies a transform (reordering, tampering, injection).
function createLineRelay(src, dst, { onFrame = null } = {}) {
  const frames = [];
  let buf = "";
  src.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    let nl;
    while ((nl = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      if (!line.trim()) continue;
      frames.push(line);
      if (onFrame) onFrame(line, dst, frames.length - 1);
      else dst.write(line + "\n");
    }
  });
  src.on("end", () => {
    if (buf.trim()) {
      frames.push(buf);
      if (onFrame) onFrame(buf, dst, frames.length - 1);
      else dst.write(buf + "\n");
    }
    dst.end();
  });
  return frames;
}

const dir = mkdtempSync(join(tmpdir(), "kf-mcp-m2-"));
const PASS = "mcp-bridge-test-passphrase";

try {
  // -------------------------------------------------------------------------
  // 1. Startup identity pinning & signed prekey bundle verification
  // -------------------------------------------------------------------------
  console.log("1. Startup identity pinning & signed prekey verification");
  {
    const { alice, bob } = makePollinatedPair();
    const { invite, fingerprint: bobFp } = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice), hybrid: true });

    throws(
      () => createInitiatorBridgeSession({ flower: alice, invite, expectPeerFingerprint: "0000 1111 2222 3333" }),
      /expected 0000 1111 2222 3333/,
      "wrong --expect fingerprint is rejected before session start"
    );

    const tamperedPrekey = { ...invite, prekey: invite.prekey.slice(0, -4) + "AAAA" };
    throws(
      () => createInitiatorBridgeSession({ flower: alice, invite: tamperedPrekey, expectPeerFingerprint: bobFp }),
      /signature is invalid/,
      "prekey altered under ML-DSA-87 signature is rejected"
    );

    const tamperedDh = { ...invite, dhPrekey: invite.dhPrekey.slice(0, -4) + "BBBB" };
    throws(
      () => createInitiatorBridgeSession({ flower: alice, invite: tamperedDh, expectPeerFingerprint: bobFp }),
      /signature is invalid/,
      "hybrid dhPrekey altered under ML-DSA-87 signature is rejected"
    );

    // Normalized fingerprint (uppercase, no spaces) succeeds
    const init = createInitiatorBridgeSession({
      flower: alice,
      invite,
      expectPeerFingerprint: bobFp.replace(/\s+/g, "").toUpperCase(),
    });
    check(init.hybrid === true && init.peerFingerprint === bobFp,
      "valid signed hybrid invite with pinned fingerprint initializes cleanly");
    await init.actor.close();
  }

  // -------------------------------------------------------------------------
  // 2. Full MCP lifecycle (pure v2 AND --hybrid) with wire/stderr checks
  // -------------------------------------------------------------------------
  for (const hybrid of [false, true]) {
    console.log(`\n2. Full MCP E2E lifecycle (hybrid=${hybrid})`);
    const { alice, bob } = makePollinatedPair();
    const aSessFile = join(dir, `host-${hybrid}.session`);
    const bSessFile = join(dir, `resp-${hybrid}.session`);

    const resp = createResponderBridgeSession({
      flower: bob,
      expectPeerFingerprint: identityFingerprint(alice),
      hybrid,
      sessionFile: bSessFile,
      passphrase: PASS,
      persist: "every",
    });
    const init = createInitiatorBridgeSession({
      flower: alice,
      invite: resp.invite,
      expectPeerFingerprint: resp.fingerprint,
      sessionFile: aSessFile,
      passphrase: PASS,
      persist: "every",
    });

    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    const hostToRelay = new PassThrough();
    const relayToResp = new PassThrough();
    const respToRelay = new PassThrough();
    const relayToHost = new PassThrough();
    const respStderr = new PassThrough();
    const hostStderr = new PassThrough();
    let respErrText = "";
    let hostErrText = "";
    respStderr.on("data", (c) => { respErrText += c.toString("utf8"); });
    hostStderr.on("data", (c) => { hostErrText += c.toString("utf8"); });

    const c2sFrames = createLineRelay(hostToRelay, relayToResp);
    const s2cFrames = createLineRelay(respToRelay, relayToHost);

    const hostBridge = startHostBridge({
      actor: init.actor,
      hostIn,
      hostOut,
      transportIn: relayToHost,
      transportOut: hostToRelay,
      stderr: hostStderr,
      closeActorOnExit: true,
    });
    const respBridge = startResponderBridge({
      actor: resp.actor,
      command: process.execPath,
      args: [MOCK_SERVER],
      transportIn: relayToResp,
      transportOut: respToRelay,
      stderr: respStderr,
      closeActorOnExit: true,
    });

    const mcp = createMockMcpHost(hostIn, hostOut);

    // Turn 1: initialize -> tools/list
    const initRes = await mcp.request("initialize", {
      protocolVersion: "2025-03-26",
      clientInfo: { name: "keyflower-test-host", version: "0.1.0" },
    });
    check(initRes.serverInfo?.name === "mock-mcp-server", `initialize succeeded (hybrid=${hybrid})`);
    mcp.notify("notifications/initialized", {});

    const listRes = await mcp.request("tools/list");
    check(Array.isArray(listRes.tools) && listRes.tools.length === 4, `tools/list returned 4 tools (hybrid=${hybrid})`);

    // Turn 2: rapid concurrent burst of 25 tools/call requests (same-direction chain + concurrent responses)
    const BURST = 25;
    const SECRET_CANARY = `ULTRA_SECRET_AGENT_PAYLOAD_${hybrid ? "HYBRID" : "PURE"}`;
    const burstResults = await Promise.all(
      Array.from({ length: BURST }, (_, i) =>
        mcp.request("tools/call", { name: "echo", arguments: { text: `${SECRET_CANARY}:${i}` } })
      )
    );
    const burstOk = burstResults.every((r, i) => r.content?.[0]?.text === `${SECRET_CANARY}:${i}`);
    check(burstOk, `burst of ${BURST} concurrent tools/call round-tripped cleanly (hybrid=${hybrid})`);

    // Turn 3: server -> client progress notifications + client -> server notification triggering server pong
    const notifRes = await mcp.request("tools/call", {
      name: "emit_notifications",
      arguments: { token: "prog-1", count: 3 },
    });
    const progCount = mcp.notifications.filter((n) => n.method === "notifications/progress" && n.params?.token === "prog-1").length;
    check(notifRes.emitted === 3 && progCount === 3, `server->client progress notifications delivered (${progCount}/3)`);

    mcp.notify("notifications/client_ping", { token: "bi-dir-42" });
    const pong = await mcp.waitNotification((n) => n.method === "notifications/server_pong");
    check(pong.params?.token === "bi-dir-42", "bidirectional client->server->client notification round-trip works");

    // Another turn to guarantee multiple direction-change KEM steps
    const sumRes = await mcp.request("tools/call", { name: "add", arguments: { a: 19, b: 23 } });
    check(sumRes.sum === 42, `post-notification turn tools/call succeeded (19+23=${sumRes.sum})`);

    // Clean shutdown
    mcp.close();
    const [hMetrics, rMetrics] = await Promise.all([hostBridge.done, respBridge.done]);
    check(rMetrics.childExit.code === 0, `mock MCP child exited cleanly (code=${rMetrics.childExit.code})`);
    check(hMetrics.framesSent >= BURST + 5 && rMetrics.framesSent >= BURST + 5,
      `both sides transferred full frame counts (hostSent=${hMetrics.framesSent}, respSent=${rMetrics.framesSent})`);

    // Wire inspection: confidentiality, KEM direction steps, hybrid dh header
    const allWire = [...c2sFrames, ...s2cFrames];
    const leaked = allWire.some((line) =>
      line.includes(SECRET_CANARY) || line.includes("mock-mcp-server") || line.includes("tools/list")
    );
    check(!leaked, "wire frames contain zero plaintext RPC strings or child stderr");

    const parsedC2S = c2sFrames.map((l) => JSON.parse(l));
    const parsedS2C = s2cFrames.map((l) => JSON.parse(l));
    const c2sPubs = new Set(parsedC2S.map((f) => f.header.pub));
    const s2cPubs = new Set(parsedS2C.map((f) => f.header.pub));
    check(c2sPubs.size >= 3 && s2cPubs.size >= 3,
      `direction changes rotated ratchet KEM keys (c2s keys=${c2sPubs.size}, s2c keys=${s2cPubs.size})`);
    if (hybrid) {
      check(parsedC2S.every((f) => typeof f.header.dh === "string") && parsedS2C.every((f) => typeof f.header.dh === "string"),
        "hybrid wire headers carry X25519 dh key on every frame");
    } else {
      check(parsedC2S.every((f) => f.header.dh === undefined) && parsedS2C.every((f) => f.header.dh === undefined),
        "pure v2 wire headers omit classical dh key");
    }

    // Strict stderr isolation
    check(respErrText.includes("mock-mcp-server: starting stdio MCP server") && respErrText.includes("tools/call"),
      "child stderr diagnostics routed strictly to bridge stderr");
    check(hostErrText === "", "host stderr stayed clean during normal traffic");

    // Persistence interop
    check(existsSync(aSessFile) && !existsSync(`${aSessFile}.ckpt`), "host clean close persisted kf2sess and removed .ckpt");
    check(existsSync(bSessFile) && !existsSync(`${bSessFile}.ckpt`), "responder clean close persisted kf2sess and removed .ckpt");
    const coldHost = openSession(readFileSync(aSessFile, "utf8"), PASS);
    check(coldHost.hybrid === hybrid, `persisted host session reopens via session.mjs (hybrid=${hybrid})`);
  }

  // -------------------------------------------------------------------------
  // 3. Out-of-order wire frame delivery within MAX_SKIP
  // -------------------------------------------------------------------------
  console.log("\n3. Out-of-order wire frame delivery within MAX_SKIP");
  {
    const { alice, bob } = makePollinatedPair();
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice) });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: resp.fingerprint });

    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    const hostToRelay = new PassThrough();
    const relayToResp = new PassThrough();
    const respToRelay = new PassThrough();
    const relayToHost = new PassThrough();
    const sinkErr = new PassThrough();

    // Hold frames 1..6 (a 6-call burst after initialize) and flush them out of order
    const held = [];
    const ORDER = [3, 0, 5, 1, 4, 2];
    createLineRelay(hostToRelay, relayToResp, {
      onFrame(line, dst, idx) {
        if (idx >= 1 && idx <= 6) {
          held.push(line);
          if (held.length === 6) {
            for (const pos of ORDER) dst.write(held[pos] + "\n");
          }
        } else {
          dst.write(line + "\n");
        }
      },
    });
    createLineRelay(respToRelay, relayToHost);

    const hostBridge = startHostBridge({ actor: init.actor, hostIn, hostOut, transportIn: relayToHost, transportOut: hostToRelay, stderr: sinkErr });
    const respBridge = startResponderBridge({ actor: resp.actor, command: process.execPath, args: [MOCK_SERVER], transportIn: relayToResp, transportOut: respToRelay, stderr: sinkErr });
    const mcp = createMockMcpHost(hostIn, hostOut);

    await mcp.request("initialize", { clientInfo: { name: "ooo-test" } });
    const calls = await Promise.all(
      Array.from({ length: 6 }, (_, i) => mcp.request("tools/call", { name: "add", arguments: { a: i * 10, b: i } }))
    );
    check(calls.every((r, i) => r.sum === i * 11), "all 6 out-of-order frames decrypted and matched their RPC ids");
    const st = await resp.actor.stats();
    check(st.skippedCount === 0, `responder skipped-key cache drained cleanly after out-of-order burst (skipped=${st.skippedCount})`);

    mcp.close();
    await Promise.all([hostBridge.done, respBridge.done]);
    await init.actor.close();
    await resp.actor.close();
  }

  // -------------------------------------------------------------------------
  // 4. Tamper rejection (fail-closed default + non-abort atomic rollback)
  // -------------------------------------------------------------------------
  console.log("\n4. Tamper rejection & atomic rollback");
  {
    // 4a. Default fail-closed (abortOnDecryptError: true)
    const { alice, bob } = makePollinatedPair();
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice) });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: resp.fingerprint });

    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    const hostToRelay = new PassThrough();
    const relayToResp = new PassThrough();
    const respToRelay = new PassThrough();
    const relayToHost = new PassThrough();
    let respErr = "";
    const respStderr = new PassThrough();
    respStderr.on("data", (c) => { respErr += c.toString("utf8"); });

    // Tamper frame #1 (the tools/call right after initialize)
    createLineRelay(hostToRelay, relayToResp, {
      onFrame(line, dst, idx) {
        if (idx === 1) {
          const f = JSON.parse(line);
          const ct = Buffer.from(f.ciphertext, "base64");
          ct[0] ^= 0xff;
          f.ciphertext = ct.toString("base64");
          dst.write(JSON.stringify(f) + "\n");
        } else {
          dst.write(line + "\n");
        }
      },
    });
    createLineRelay(respToRelay, relayToHost);

    const hostBridge = startHostBridge({ actor: init.actor, hostIn, hostOut, transportIn: relayToHost, transportOut: hostToRelay, stderr: new PassThrough() });
    const respBridge = startResponderBridge({ actor: resp.actor, command: process.execPath, args: [MOCK_SERVER], transportIn: relayToResp, transportOut: respToRelay, stderr: respStderr });
    const mcp = createMockMcpHost(hostIn, hostOut);

    await mcp.request("initialize", { clientInfo: { name: "tamper-test" } });
    // Send a tools/call that the relay will corrupt; do not await a reply that will never arrive
    mcp.request("tools/call", { name: "echo", arguments: { text: "MUST_NOT_ARRIVE" } }).catch(() => {});

    let respFailed = false;
    try { await respBridge.done; } catch { respFailed = true; }
    hostBridge.stop();
    await hostBridge.done.catch(() => {});
    check(respFailed, "default fail-closed bridge rejects and aborts on tampered ciphertext");
    check(respErr.includes("decrypt rejected frame") && !respErr.includes("tools/call #1"),
      "tampered frame logged to stderr and never reached mock MCP server");
    await init.actor.close();
    await resp.actor.close();
  }

  {
    // 4b. Non-abort mode: forged huge-n frame injected mid-stream rolls back atomically
    const { alice, bob } = makePollinatedPair();
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice) });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: resp.fingerprint });

    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    const hostToRelay = new PassThrough();
    const relayToResp = new PassThrough();
    const respToRelay = new PassThrough();
    const relayToHost = new PassThrough();
    let respErr = "";
    const respStderr = new PassThrough();
    respStderr.on("data", (c) => { respErr += c.toString("utf8"); });

    createLineRelay(hostToRelay, relayToResp, {
      onFrame(line, dst, idx) {
        if (idx === 1) {
          // Inject (a) a forged frame with huge n=500 and (b) a header-AAD-tampered copy
          // right before the real frame #1
          const forged = JSON.parse(line);
          forged.header.n = 500;
          forged.ciphertext = Buffer.from("forged-payload").toString("base64");
          dst.write(JSON.stringify(forged) + "\n");

          const aadTampered = JSON.parse(line);
          aadTampered.header.pn = aadTampered.header.pn + 1; // mutates AAD only
          dst.write(JSON.stringify(aadTampered) + "\n");
        }
        dst.write(line + "\n");
      },
    });
    createLineRelay(respToRelay, relayToHost);

    const hostBridge = startHostBridge({ actor: init.actor, hostIn, hostOut, transportIn: relayToHost, transportOut: hostToRelay, stderr: new PassThrough() });
    const respBridge = startResponderBridge({
      actor: resp.actor,
      command: process.execPath,
      args: [MOCK_SERVER],
      transportIn: relayToResp,
      transportOut: respToRelay,
      stderr: respStderr,
      abortOnDecryptError: false,
    });
    const mcp = createMockMcpHost(hostIn, hostOut);

    await mcp.request("initialize", { clientInfo: { name: "rollback-test" } });
    const afterForge = await mcp.request("tools/call", { name: "echo", arguments: { text: "survived-forge" } });
    check(afterForge.content?.[0]?.text === "survived-forge", "valid frame after injected forged n=500 frame still succeeds");
    const st = await resp.actor.stats();
    check(st.skippedCount === 0 && respErr.includes("decrypt rejected frame"),
      `forged frame rolled back cleanly without polluting skipped cache (skipped=${st.skippedCount})`);

    mcp.close();
    const [, rMetrics] = await Promise.all([hostBridge.done, respBridge.done]);
    check(rMetrics.decryptErrors === 2, `responder recorded exact decryptErrors=2 (forged n=500 + AAD tamper; got ${rMetrics.decryptErrors})`);
    await init.actor.close();
    await resp.actor.close();
  }

  // -------------------------------------------------------------------------
  // 5. Bounded line guard (pre-JSON.parse & newline-less flood protection)
  // -------------------------------------------------------------------------
  console.log("\n5. Bounded line guard (pre-JSON.parse)");
  {
    const { alice, bob } = makePollinatedPair();
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice) });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: resp.fingerprint });

    const transportIn = new PassThrough();
    const transportOut = new PassThrough();
    const respBridge = startResponderBridge({
      actor: resp.actor,
      command: process.execPath,
      args: [MOCK_SERVER],
      transportIn,
      transportOut,
      maxFrameBytes: 8192,
      stderr: new PassThrough(),
    });

    // Flood 10 KiB with NO newline at all -> must reject immediately on byte bound
    transportIn.write("{" + "x".repeat(10_000));
    let rejectedMsg = "";
    try { await respBridge.done; } catch (err) { rejectedMsg = err.message; }
    check(/exceeds 8192 bytes/.test(rejectedMsg), `newline-less oversized wire flood rejected before JSON.parse (${rejectedMsg})`);
    await init.actor.close();
    await resp.actor.close();
  }

  // -------------------------------------------------------------------------
  // 6. Responder-cannot-send-first guard
  // -------------------------------------------------------------------------
  console.log("\n6. Responder-cannot-send-first guard");
  {
    const { alice, bob } = makePollinatedPair();
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice) });

    const transportIn = new PassThrough();
    const transportOut = new PassThrough();
    const respBridge = startResponderBridge({
      actor: resp.actor,
      command: process.execPath,
      args: [MOCK_SERVER, "--speak-first"],
      transportIn,
      transportOut,
      stderr: new PassThrough(),
    });

    let errMsg = "";
    try { await respBridge.done; } catch (err) { errMsg = err.message; }
    check(/no sending chain/.test(errMsg), `responder child speaking before initiator is refused (${errMsg})`);
    await resp.actor.close();
  }

  // -------------------------------------------------------------------------
  // 7. Stream backpressure with small highWaterMark and multi-KB payloads
  // -------------------------------------------------------------------------
  console.log("\n7. Backpressure under tight highWaterMark");
  {
    const { alice, bob } = makePollinatedPair();
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice) });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: resp.fingerprint });

    const small = { highWaterMark: 1024 };
    const hostIn = new PassThrough(small);
    const hostOut = new PassThrough(small);
    const c2s = new PassThrough(small);
    const s2c = new PassThrough(small);

    const hostBridge = startHostBridge({ actor: init.actor, hostIn, hostOut, transportIn: s2c, transportOut: c2s, stderr: new PassThrough() });
    const respBridge = startResponderBridge({ actor: resp.actor, command: process.execPath, args: [MOCK_SERVER], transportIn: c2s, transportOut: s2c, stderr: new PassThrough() });
    const mcp = createMockMcpHost(hostIn, hostOut);

    await mcp.request("initialize", { clientInfo: { name: "bp-test" } });
    const COUNT = 8;
    const SIZE = 24_000;
    const blobs = await Promise.all(
      Array.from({ length: COUNT }, (_, i) =>
        mcp.request("tools/call", { name: "big_blob", arguments: { size: SIZE, fill: String(i), seq: i } })
      )
    );
    const allIntact = blobs.every((b, i) => b.size === SIZE && b.seq === i && b.data === String(i).repeat(SIZE));
    check(allIntact, `${COUNT} x ${SIZE}-byte RPC responses survived highWaterMark=1024 backpressure intact`);

    mcp.close();
    await Promise.all([hostBridge.done, respBridge.done]);
    await init.actor.close();
    await resp.actor.close();
  }

  // -------------------------------------------------------------------------
  // 8. M3 Fault Injection: mid-turn stream drop & reconnect (ciphertext replay)
  // -------------------------------------------------------------------------
  for (const hybrid of [false, true]) {
    console.log(`\n8. M3 Fault Injection: mid-turn drop & reconnect (hybrid=${hybrid})`);
    const { alice, bob } = makePollinatedPair();
    const aliceFp = identityFingerprint(alice);
    const bobFp = identityFingerprint(bob);
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice), hybrid });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: bobFp });
    const relHost = createReliableSession({ actor: init.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp, hybrid });
    const relResp = createReliableSession({ actor: resp.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp, hybrid });

    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    let respErr = "";
    const respStderr = new PassThrough();
    respStderr.on("data", (c) => { respErr += c.toString("utf8"); });

    // Transport 1: drops host->resp msg frames after seq 3 (mid-turn during 6-call burst)
    const c2sOut1 = new PassThrough();
    const c2sIn1 = new PassThrough();
    const s2cOut1 = new PassThrough();
    const s2cIn1 = new PassThrough();

    const droppedWireBySeq = new Map();
    let droppedCount = 0;
    let resolveDropHit;
    const dropHit = new Promise((r) => { resolveDropHit = r; });

    createLineRelay(c2sOut1, c2sIn1, {
      onFrame(line, dst) {
        const env = JSON.parse(line);
        if (env.type === "msg" && env.seq >= 4) {
          droppedWireBySeq.set(env.seq, JSON.stringify(env.frame));
          droppedCount++;
          if (droppedCount === 4) {
            // Simulate abrupt socket drop mid-turn
            c2sIn1.end();
            s2cIn1.end();
            resolveDropHit();
          }
          return; // drop frame on the wire!
        }
        if (!dst.writableEnded && !dst.destroyed) dst.write(line + "\n");
      },
    });
    createLineRelay(s2cOut1, s2cIn1, {
      onFrame(line, dst) {
        if (!dst.writableEnded && !dst.destroyed) dst.write(line + "\n");
      },
    });

    const hostBridge = startReliableHostBridge({
      reliable: relHost,
      hostIn,
      hostOut,
      transportIn: s2cIn1,
      transportOut: c2sOut1,
      stderr: new PassThrough(),
      closeActorOnExit: true,
    });
    const respBridge = startReliableResponderBridge({
      reliable: relResp,
      command: process.execPath,
      args: [MOCK_SERVER],
      transportIn: c2sIn1,
      transportOut: s2cOut1,
      stderr: respStderr,
      closeActorOnExit: true,
    });
    const mcp = createMockMcpHost(hostIn, hostOut);

    await mcp.request("initialize", { clientInfo: { name: "m3-drop-test" } });
    await mcp.request("tools/list");

    // Fire a 6-call burst: seq 3 arrives, seq 4..7 are dropped and transport 1 dies!
    const burstPromises = Array.from({ length: 5 }, (_, i) =>
      mcp.request("tools/call", { name: "add", arguments: { a: (i + 1) * 10, b: i + 1 } })
    );
    await dropHit;

    // Attach fresh transport 2 and verify exact byte-for-byte ciphertext replay
    const c2sOut2 = new PassThrough();
    const c2sIn2 = new PassThrough();
    const s2cOut2 = new PassThrough();
    const s2cIn2 = new PassThrough();
    const replayedWireBySeq = new Map();
    createLineRelay(c2sOut2, c2sIn2, {
      onFrame(line, dst) {
        const env = JSON.parse(line);
        if (env.type === "msg" && droppedWireBySeq.has(env.seq) && !replayedWireBySeq.has(env.seq)) {
          replayedWireBySeq.set(env.seq, JSON.stringify(env.frame));
        }
        if (!dst.writableEnded && !dst.destroyed) dst.write(line + "\n");
      },
    });
    createLineRelay(s2cOut2, s2cIn2, {
      onFrame(line, dst) {
        if (!dst.writableEnded && !dst.destroyed) dst.write(line + "\n");
      },
    });

    hostBridge.attachTransport(s2cIn2, c2sOut2);
    respBridge.attachTransport(c2sIn2, s2cOut2);

    const burstRes = await Promise.all(burstPromises);
    check(burstRes.every((r, i) => r.sum === (i + 1) * 11),
      `all 5 mid-turn RPC calls recovered cleanly after drop+reconnect (hybrid=${hybrid})`);

    const exactReplay = [...droppedWireBySeq.entries()].every(
      ([seq, origFrame]) => replayedWireBySeq.get(seq) === origFrame
    );
    check(exactReplay && droppedWireBySeq.size === 4,
      `all 4 dropped frames replayed with byte-identical ciphertext (zero key reuse, hybrid=${hybrid})`);

    // Post-reconnect follow-up turn
    const post = await mcp.request("tools/call", { name: "echo", arguments: { text: "after-reconnect" } });
    check(post.content?.[0]?.text === "after-reconnect", `post-reconnect RPC succeeded (hybrid=${hybrid})`);

    await hostBridge.shutdown();
    await respBridge.shutdown();
    const [hM, rM] = await Promise.all([hostBridge.done, respBridge.done]);
    // Verify mock MCP server never double-executed any tools/call (checked via callNumber + drained stderr)
    check(post.callNumber === 6 && respErr.includes("stdin closed after 6 tool calls"),
      `mock MCP server executed exact 6 tools/call (zero double-exec; callNumber=${post.callNumber})`);
    check(hM.reconnects === 1 && rM.reconnects === 1 && rM.childExit.code === 0,
      `both bridges recorded 1 reconnect and child exited cleanly (code=${rM.childExit.code})`);
  }

  // -------------------------------------------------------------------------
  // 9. M3 Fault Injection: duplicate frame replay flood
  // -------------------------------------------------------------------------
  console.log("\n9. M3 Fault Injection: duplicate frame replay flood");
  {
    const { alice, bob } = makePollinatedPair();
    const aliceFp = identityFingerprint(alice);
    const bobFp = identityFingerprint(bob);
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice) });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: bobFp });
    const relHost = createReliableSession({ actor: init.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp });
    const relResp = createReliableSession({ actor: resp.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp });

    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    const c2sOut = new PassThrough();
    const c2sIn = new PassThrough();
    const s2cOut = new PassThrough();
    const s2cIn = new PassThrough();
    let respErr = "";
    const respStderr = new PassThrough();
    respStderr.on("data", (c) => { respErr += c.toString("utf8"); });

    // Duplicate every msg frame 3x in BOTH directions!
    const dupRelay = (src, dst) => createLineRelay(src, dst, {
      onFrame(line, target) {
        if (target.writableEnded || target.destroyed) return;
        const env = JSON.parse(line);
        target.write(line + "\n");
        if (env.type === "msg") {
          target.write(line + "\n");
          target.write(line + "\n");
        }
      },
    });
    dupRelay(c2sOut, c2sIn);
    dupRelay(s2cOut, s2cIn);

    const hostBridge = startReliableHostBridge({
      reliable: relHost,
      hostIn,
      hostOut,
      transportIn: s2cIn,
      transportOut: c2sOut,
      stderr: new PassThrough(),
      closeActorOnExit: true,
    });
    const respBridge = startReliableResponderBridge({
      reliable: relResp,
      command: process.execPath,
      args: [MOCK_SERVER],
      transportIn: c2sIn,
      transportOut: s2cOut,
      stderr: respStderr,
      closeActorOnExit: true,
    });
    const mcp = createMockMcpHost(hostIn, hostOut);

    await mcp.request("initialize", { clientInfo: { name: "m3-dup-test" } });
    const results = await Promise.all(
      Array.from({ length: 8 }, (_, i) => mcp.request("tools/call", { name: "add", arguments: { a: i, b: 100 } }))
    );
    check(results.every((r, i) => r.sum === i + 100), "all 8 RPCs succeeded under 3x duplicate wire flood");

    await hostBridge.shutdown();
    await respBridge.shutdown();
    const [hM, rM] = await Promise.all([hostBridge.done, respBridge.done]);
    const uniqueCallNums = new Set(results.map((r) => r.callNumber));
    check(uniqueCallNums.size === 8 && Math.max(...uniqueCallNums) === 8 && respErr.includes("stdin closed after 8 tool calls"),
      `mock MCP server executed each call exactly once (unique=${uniqueCallNums.size}/8, max=${Math.max(...uniqueCallNums)})`);
    check(hM.duplicatesSuppressed >= 16 && rM.duplicatesSuppressed >= 16,
      `both bridges suppressed 2x duplicate copies (host=${hM.duplicatesSuppressed}, resp=${rM.duplicatesSuppressed})`);
  }

  // -------------------------------------------------------------------------
  // 10. M3 Fault Injection: dropped initial chain -> authenticated ML-DSA-87 rekey
  // -------------------------------------------------------------------------
  console.log("\n10. M3 Fault Injection: dropped initial chain -> authenticated ML-DSA-87 rekey");
  {
    const { alice, bob } = makePollinatedPair();
    const aliceFp = identityFingerprint(alice);
    const bobFp = identityFingerprint(bob);
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice), hybrid: true });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: bobFp });
    const relHost = createReliableSession({ actor: init.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp, hybrid: true });
    const relResp = createReliableSession({ actor: resp.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp, hybrid: true });

    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    const c2sOut = new PassThrough();
    const c2sIn = new PassThrough();
    const s2cOut = new PassThrough();
    const s2cIn = new PassThrough();

    let droppedInitMsg = 0;
    let resolveInitDropped;
    const initDropped = new Promise((r) => { resolveInitDropped = r; });

    // Permanently drop ALL epoch-0 msg frames from initiator -> responder!
    createLineRelay(c2sOut, c2sIn, {
      onFrame(line, dst) {
        if (dst.writableEnded || dst.destroyed) return;
        const env = JSON.parse(line);
        if (env.type === "msg" && env.epoch === 0) {
          droppedInitMsg++;
          if (droppedInitMsg === 1) resolveInitDropped();
          return; // initial chain completely lost!
        }
        dst.write(line + "\n");
      },
    });
    createLineRelay(s2cOut, s2cIn, {
      onFrame(line, dst) {
        if (!dst.writableEnded && !dst.destroyed) dst.write(line + "\n");
      },
    });

    const hostBridge = startReliableHostBridge({
      reliable: relHost,
      hostIn,
      hostOut,
      transportIn: s2cIn,
      transportOut: c2sOut,
      stderr: new PassThrough(),
      closeActorOnExit: true,
    });
    const respBridge = startReliableResponderBridge({
      reliable: relResp,
      command: process.execPath,
      args: [MOCK_SERVER],
      transportIn: c2sIn,
      transportOut: s2cOut,
      stderr: new PassThrough(),
      closeActorOnExit: true,
    });
    const mcp = createMockMcpHost(hostIn, hostOut);

    const initPromise = mcp.request("initialize", { clientInfo: { name: "m3-init-loss" } });
    await initDropped;

    // Trigger authenticated ML-DSA-87 rekey to recover from lost initial chain
    await hostBridge.triggerRekey("initial_chain_lost");

    const initRes = await initPromise;
    check(initRes.serverInfo?.name === "mock-mcp-server",
      "initialize succeeded via epoch-1 authenticated rekey after initial chain was completely dropped");

    const callRes = await mcp.request("tools/call", { name: "echo", arguments: { text: "epoch1-alive" } });
    check(callRes.content?.[0]?.text === "epoch1-alive", "subsequent tools/call works cleanly on epoch 1");

    const stH = await relHost.stats();
    const stR = await relResp.stats();
    check(stH.epoch === 1 && stR.epoch === 1 && stH.rekeysCompleted === 1 && stR.rekeysCompleted === 1,
      `both sides advanced cleanly to epoch 1 (hybrid preserved: ${stH.hybrid && stR.hybrid})`);

    await hostBridge.shutdown();
    await respBridge.shutdown();
    await Promise.all([hostBridge.done, respBridge.done]);
  }

  // -------------------------------------------------------------------------
  // 11. M3 Fault Injection: gap > MAX_SKIP -> automatic authenticated rekey
  // -------------------------------------------------------------------------
  console.log("\n11. M3 Fault Injection: gap > MAX_SKIP -> automatic authenticated rekey");
  {
    const { alice, bob } = makePollinatedPair();
    const aliceFp = identityFingerprint(alice);
    const bobFp = identityFingerprint(bob);
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice) });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: bobFp });
    const relHost = createReliableSession({ actor: init.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp, maxUnacked: 2048 });
    const relResp = createReliableSession({ actor: resp.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp, maxUnacked: 2048 });

    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    const c2sOut = new PassThrough();
    const c2sIn = new PassThrough();
    const s2cOut = new PassThrough();
    const s2cIn = new PassThrough();

    let rekeyFired = false;
    createLineRelay(c2sOut, c2sIn, {
      onFrame(line, dst) {
        if (!dst.writableEnded && !dst.destroyed) dst.write(line + "\n");
      },
    });
    createLineRelay(s2cOut, s2cIn, {
      onFrame(line, dst) {
        if (!dst.writableEnded && !dst.destroyed) dst.write(line + "\n");
      },
    });

    const hostBridge = startReliableHostBridge({
      reliable: relHost,
      hostIn,
      hostOut,
      transportIn: s2cIn,
      transportOut: c2sOut,
      stderr: new PassThrough(),
      closeActorOnExit: true,
    });
    const respBridge = startReliableResponderBridge({
      reliable: relResp,
      command: process.execPath,
      args: [MOCK_SERVER],
      transportIn: c2sIn,
      transportOut: s2cOut,
      stderr: new PassThrough(),
      onRekey(res) {
        if (res.kind === "rekey_triggered" && res.reason === "max_skip_exceeded") rekeyFired = true;
      },
      closeActorOnExit: true,
    });
    const mcp = createMockMcpHost(hostIn, hostOut);

    await mcp.request("initialize", { clientInfo: { name: "m3-maxskip-test" } });

    // Advance host's ratchet chain by 1,026 frames WITHOUT delivering them to responder,
    // leaving responder's Nr > 1,024 behind on the very next delivered frame!
    for (let i = 0; i < 1026; i++) {
      await relHost.actor.send(`dropped-gap-${i}`);
    }

    // Next real MCP request triggers gap > MAX_SKIP at responder -> auto ML-DSA-87 rekey -> recovers!
    const healed = await mcp.request("tools/call", { name: "add", arguments: { a: 7, b: 35 } });
    check(healed.sum === 42 && rekeyFired,
      `gap > MAX_SKIP automatically triggered ML-DSA-87 rekey and delivered tools/call (7+35=${healed.sum})`);
    check((await relHost.stats()).epoch === 1 && (await relResp.stats()).epoch === 1,
      "both sides healed onto epoch 1 after MAX_SKIP breach");

    await hostBridge.shutdown();
    await respBridge.shutdown();
    await Promise.all([hostBridge.done, respBridge.done]);
  }

  // -------------------------------------------------------------------------
  // 12. M3 Fault Injection: crash-restart from atomic .ckpt (host & responder)
  // -------------------------------------------------------------------------
  console.log("\n12. M3 Fault Injection: crash-restart from atomic .ckpt");
  {
    const { alice, bob } = makePollinatedPair();
    const aliceFp = identityFingerprint(alice);
    const bobFp = identityFingerprint(bob);
    const aSessFile = join(dir, "m3-crash-host.session");
    const bSessFile = join(dir, "m3-crash-resp.session");

    const resp1 = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: identityFingerprint(alice), sessionFile: bSessFile, passphrase: PASS, persist: "every" });
    const init1 = createInitiatorBridgeSession({ flower: alice, invite: resp1.invite, expectPeerFingerprint: bobFp, sessionFile: aSessFile, passphrase: PASS, persist: "every" });
    const relHost1 = createReliableSession({ actor: init1.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp });
    const relResp1 = createReliableSession({ actor: resp1.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp });

    const hostIn1 = new PassThrough();
    const hostOut1 = new PassThrough();
    const c2sOut1 = new PassThrough();
    const c2sIn1 = new PassThrough();
    const s2cOut1 = new PassThrough();
    const s2cIn1 = new PassThrough();

    let resolveCrashFrameDropped;
    const crashFrameDropped = new Promise((r) => { resolveCrashFrameDropped = r; });

    // Deliver seq 1..2, then DROP seq 3 (host writes .ckpt before wire drop!)
    createLineRelay(c2sOut1, c2sIn1, {
      onFrame(line, dst) {
        if (dst.writableEnded || dst.destroyed) return;
        const env = JSON.parse(line);
        if (env.type === "msg" && env.seq === 3) {
          resolveCrashFrameDropped();
          return; // drop seq 3!
        }
        dst.write(line + "\n");
      },
    });
    createLineRelay(s2cOut1, s2cIn1, {
      onFrame(line, dst) {
        if (!dst.writableEnded && !dst.destroyed) dst.write(line + "\n");
      },
    });

    const hostBridge1 = startReliableHostBridge({
      reliable: relHost1,
      hostIn: hostIn1,
      hostOut: hostOut1,
      transportIn: s2cIn1,
      transportOut: c2sOut1,
      stderr: new PassThrough(),
      closeActorOnExit: false, // simulate hard crash: do NOT call actor.close()!
    });
    const respBridge1 = startReliableResponderBridge({
      reliable: relResp1,
      command: process.execPath,
      args: [MOCK_SERVER],
      transportIn: c2sIn1,
      transportOut: s2cOut1,
      stderr: new PassThrough(),
      closeActorOnExit: false,
    });
    const mcp1 = createMockMcpHost(hostIn1, hostOut1);

    await mcp1.request("initialize", { clientInfo: { name: "m3-crash-test" } });
    const preCrash = await mcp1.request("tools/call", { name: "echo", arguments: { text: "BEFORE_HOST_CRASH" } });
    check(preCrash.content?.[0]?.text === "BEFORE_HOST_CRASH", "pre-crash RPC succeeded");

    // Send seq 3 (dropped on wire) -> wait for drop -> hard-crash host bridge (leaving .ckpt!)
    mcp1.request("tools/call", { name: "echo", arguments: { text: "SURVIVED_HOST_CRASH_CKPT" } }).catch(() => {});
    await crashFrameDropped;
    hostBridge1.stop();
    await hostBridge1.done.catch(() => {});
    c2sIn1.end();

    const hostCkptRaw = readFileSync(`${aSessFile}.ckpt`, "utf8");
    check(hostCkptRaw.startsWith("kf2ckpt:") && !hostCkptRaw.includes("SURVIVED_HOST_CRASH_CKPT"),
      "host .ckpt exists on disk and leaks zero plaintext");

    // 12a. Restart host strictly from disk (.ckpt) and reconnect to the SAME live responder
    const reopenedHostActor = openTunnelSession({ sessionFile: aSessFile, passphrase: PASS, persist: "every" });
    const relHost2 = createReliableSession({ actor: reopenedHostActor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp });
    const hostIn2 = new PassThrough();
    const hostOut2 = new PassThrough();
    const c2sOut2 = new PassThrough();
    const c2sIn2 = new PassThrough();
    const s2cOut2 = new PassThrough();
    const s2cIn2 = new PassThrough();

    // Capture the response to the pre-crash seq 3 replayed from .ckpt
    let replayedReply = null;
    let resolveReplayedReply;
    const gotReplayedReply = new Promise((r) => { resolveReplayedReply = r; });
    const hostOut2Tap = new PassThrough();
    const hostOut2Rl = createInterface({ input: hostOut2, crlfDelay: Infinity });
    hostOut2Rl.on("line", (l) => {
      const m = JSON.parse(l);
      if (m.result?.content?.[0]?.text === "SURVIVED_HOST_CRASH_CKPT") {
        replayedReply = m.result;
        resolveReplayedReply();
      }
      hostOut2Tap.write(l + "\n");
    });

    createLineRelay(c2sOut2, c2sIn2);
    createLineRelay(s2cOut2, s2cIn2);

    const hostBridge2 = startReliableHostBridge({
      reliable: relHost2,
      hostIn: hostIn2,
      hostOut: hostOut2,
      transportIn: s2cIn2,
      transportOut: c2sOut2,
      stderr: new PassThrough(),
      closeActorOnExit: true,
    });
    respBridge1.attachTransport(c2sIn2, s2cOut2);

    await gotReplayedReply;
    check(replayedReply?.content?.[0]?.text === "SURVIVED_HOST_CRASH_CKPT",
      "crash-restarted host replayed cached ciphertext from .ckpt and received responder reply");

    const mcp2 = createMockMcpHost(hostIn2, hostOut2Tap);
    const afterHostRestart = await mcp2.request("tools/call", { name: "add", arguments: { a: 20, b: 22 } });
    check(afterHostRestart.sum === 42, "new RPC succeeded after host crash-restart");

    // 12b. Now hard-crash RESPONDER (leaving Bob's .ckpt on disk), restart responder from .ckpt, reconnect!
    respBridge1.stop();
    await respBridge1.done.catch(() => {});

    const reopenedRespActor = openTunnelSession({ sessionFile: bSessFile, passphrase: PASS, persist: "every" });
    const relResp2 = createReliableSession({ actor: reopenedRespActor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp });
    const c2sOut3 = new PassThrough();
    const c2sIn3 = new PassThrough();
    const s2cOut3 = new PassThrough();
    const s2cIn3 = new PassThrough();
    createLineRelay(c2sOut3, c2sIn3);
    createLineRelay(s2cOut3, s2cIn3);

    const respBridge2 = startReliableResponderBridge({
      reliable: relResp2,
      command: process.execPath,
      args: [MOCK_SERVER],
      transportIn: c2sIn3,
      transportOut: s2cOut3,
      stderr: new PassThrough(),
      closeActorOnExit: true,
    });
    hostBridge2.attachTransport(s2cIn3, c2sOut3);

    const afterRespRestart = await mcp2.request("tools/call", { name: "echo", arguments: { text: "SURVIVED_RESPONDER_CRASH" } });
    check(afterRespRestart.content?.[0]?.text === "SURVIVED_RESPONDER_CRASH",
      "RPC succeeded cleanly after responder crash-restart from .ckpt");

    await hostBridge2.shutdown();
    await respBridge2.shutdown();
    await Promise.all([hostBridge2.done, respBridge2.done]);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\nDone. ${pass} passed, ${fail} failed.`);
