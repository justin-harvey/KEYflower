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
import {
  createResponderBridgeSession,
  createInitiatorBridgeSession,
  startHostBridge,
  startResponderBridge,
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
    const { invite, fingerprint: bobFp } = createResponderBridgeSession({ flower: bob, hybrid: true });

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
    const resp = createResponderBridgeSession({ flower: bob });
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
    const resp = createResponderBridgeSession({ flower: bob });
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
    const resp = createResponderBridgeSession({ flower: bob });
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
    const resp = createResponderBridgeSession({ flower: bob });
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
    const { bob } = makePollinatedPair();
    const resp = createResponderBridgeSession({ flower: bob });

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
    const resp = createResponderBridgeSession({ flower: bob });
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
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\nDone. ${pass} passed, ${fail} failed.`);
