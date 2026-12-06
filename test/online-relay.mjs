// KEYflower — Authenticated Online ML-KEM-1024 Handshake, Zero-Trust WebSocket
// Relay & Online Agent Availability E2E Test Suite (`npm run test:online`).
//
// Zero runtime dependencies; works in both default and `KEYFLOWER_REQUIRE_CNSA2=1`
// modes on Node 24+.

import { spawn, spawnSync } from "node:child_process";
import {
  mkdtempSync, writeFileSync, readFileSync, statSync, existsSync, rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { plant, identityFingerprint } from "../keyflower.mjs";
import { ratchetEncrypt, ratchetDecrypt } from "../ratchet.mjs";
import { cnsaOnly } from "../src/suite.mjs";
import {
  createOnlineInitiator,
  createOnlineResponder,
  deriveRelayRoom,
  HANDSHAKE_MAX_BYTES,
} from "../handshake.mjs";
import { createRelayServer } from "../tunnel/relay-server.mjs";
import {
  openRelaySocket,
  parseRelayEndpoint,
  runOnlineHandshakeOverRelay,
} from "../tunnel/relay-transport.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
const CNSA_ONLY = cnsaOnly();

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
const section = (t) => console.log(`\n${t}`);

function throwsWith(fn, codeOrRe, msg) {
  try {
    fn();
    check(false, `${msg} (did not throw)`);
  } catch (e) {
    const ok = typeof codeOrRe === "string"
      ? e?.code === codeOrRe
      : codeOrRe.test(e?.message || String(e));
    check(ok, `${msg}${ok ? "" : ` (got ${e?.code || e?.message})`}`);
  }
}

async function rejectsWith(promiseFn, codeOrRe, msg) {
  try {
    await promiseFn();
    check(false, `${msg} (did not reject)`);
  } catch (e) {
    const ok = typeof codeOrRe === "string"
      ? e?.code === codeOrRe
      : codeOrRe.test(e?.message || String(e));
    check(ok, `${msg}${ok ? "" : ` (got ${e?.code || e?.message})`}`);
  }
}

function spawnKf(args, env = {}) {
  return spawn(process.execPath, [CLI, ...args], {
    env: { ...process.env, KEYFLOWER_NEW_PASSPHRASE: undefined, ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
}

function runKf(args, env = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    env: { ...process.env, KEYFLOWER_NEW_PASSPHRASE: undefined, ...env },
  });
}

function collectProc(proc, timeoutMs = 20_000) {
  return new Promise((resolve, reject) => {
    let stdout = "", stderr = "";
    const timer = setTimeout(() => {
      try { proc.kill("SIGKILL"); } catch {}
      reject(new Error(`process timed out after ${timeoutMs}ms\nstderr: ${stderr}`));
    }, timeoutMs);
    timer.unref?.();
    proc.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
    proc.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
    proc.on("error", (err) => { clearTimeout(timer); reject(err); });
    proc.on("close", (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

function waitForStdoutLine(proc, timeoutMs = 15_000) {
  return new Promise((resolve, reject) => {
    let buf = "", stderr = "";
    const timer = setTimeout(() => {
      reject(new Error(`timed out waiting for stdout line\nstderr: ${stderr}`));
    }, timeoutMs);
    timer.unref?.();
    const onErr = (d) => { stderr += d.toString("utf8"); };
    const onData = (d) => {
      buf += d.toString("utf8");
      const nl = buf.indexOf("\n");
      if (nl !== -1) {
        clearTimeout(timer);
        proc.stdout.off("data", onData);
        proc.stderr.off("data", onErr);
        resolve(buf.slice(0, nl).trim());
      }
    };
    proc.stderr.on("data", onErr);
    proc.stdout.on("data", onData);
    proc.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`process exited early (${code})\nstderr: ${stderr}`));
    });
  });
}

function waitForStderrMatch(proc, re, timeoutMs = 15_000) {
  return new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => {
      reject(new Error(`timed out waiting for stderr ${re}; saw:\n${buf}`));
    }, timeoutMs);
    timer.unref?.();
    const onData = (d) => {
      buf += d.toString("utf8");
      if (re.test(buf)) {
        clearTimeout(timer);
        proc.stderr.off("data", onData);
        resolve(buf);
      }
    };
    proc.stderr.on("data", onData);
    proc.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`process exited early (${code}) before ${re}; stderr:\n${buf}`));
    });
  });
}

// ---------------------------------------------------------------------------
// 1. Pure authenticated online ML-KEM-1024 handshake (`handshake.mjs`)
// ---------------------------------------------------------------------------
section("1. Authenticated online ML-KEM-1024 handshake (handshake.mjs)");
{
  const alice = plant({ label: "alice" });
  const bob = plant({ label: "bob" });
  const mallory = plant({ label: "mallory" });
  const fpA = identityFingerprint(alice);
  const fpB = identityFingerprint(bob);

  // Deterministic, symmetric, opaque room ID derivation
  const roomAB = deriveRelayRoom(fpA, fpB);
  const roomBA = deriveRelayRoom(fpB, fpA);
  const roomTopic = deriveRelayRoom(fpA, fpB, { topic: "mcp" });
  check(roomAB === roomBA && /^kf-[0-9a-f]{32}$/.test(roomAB), "deriveRelayRoom is symmetric and formatted as kf-<32-hex>");
  check(!roomAB.includes(fpA.replace(/\s+/g, "").slice(0, 8)) && !roomAB.includes(fpB.replace(/\s+/g, "").slice(0, 8)),
    "deriveRelayRoom does not expose raw fingerprints");
  check(roomAB !== roomTopic, "deriveRelayRoom separates distinct topics");

  // Standard pure ML-KEM-1024 3-message handshake
  const init = createOnlineInitiator(alice, { room: roomAB, expectPeerFingerprint: fpB });
  const resp = createOnlineResponder(bob, { room: roomAB, expectPeerFingerprint: fpA });
  const rPending = resp.acceptHello(JSON.stringify(init.hello));
  const iDone = init.finish(JSON.stringify(rPending.accept));
  const rDone = rPending.finish(JSON.stringify(iDone.confirm));

  check(iDone.sharedRoot.equals(rDone.sharedRoot) && iDone.sharedRoot.length === 32,
    "initiator and responder derive identical 32-byte ML-KEM-1024 sharedRoot");
  check(iDone.transcriptHash === rDone.transcriptHash, "transcriptHash matches on both sides");
  check(iDone.peerFingerprint === fpB && rDone.peerFingerprint === fpA, "verified peer fingerprints match");
  check(!iDone.hybrid && !rDone.hybrid, "default handshake stays pure CNSA 2.0 ML-KEM-1024");

  // Resulting ratchet sessions communicate bidirectionally (with direction change!)
  const w1 = ratchetEncrypt(iDone.session, "hello over online handshake");
  const p1 = ratchetDecrypt(rDone.session, w1);
  const w2 = ratchetEncrypt(rDone.session, "reply after KEM root step");
  const p2 = ratchetDecrypt(iDone.session, w2);
  check(p1 === "hello over online handshake" && p2 === "reply after KEM root step",
    "online-paired ratchet sessions round-trip bidirectionally across KEM turns");

  // Hybrid ML-KEM-1024 + X25519 defense-in-depth handshake
  const hInit = createOnlineInitiator(alice, { room: "hybrid-room", expectPeerFingerprint: fpB, hybrid: true });
  const hResp = createOnlineResponder(bob, { room: "hybrid-room", expectPeerFingerprint: fpA, hybrid: true });
  const hrPending = hResp.acceptHello(hInit.hello);
  const hiDone = hInit.finish(hrPending.accept);
  const hrDone = hrPending.finish(hiDone.confirm);
  check(hiDone.sharedRoot.equals(hrDone.sharedRoot) && hiDone.hybrid && hrDone.hybrid,
    "hybrid ML-KEM-1024 + X25519 online handshake derives identical sharedRoot");
  const hw1 = ratchetEncrypt(hiDone.session, "hybrid-msg-1");
  const hp1 = ratchetDecrypt(hrDone.session, hw1);
  const hw2 = ratchetEncrypt(hrDone.session, "hybrid-msg-2");
  const hp2 = ratchetDecrypt(hiDone.session, hw2);
  check(hp1 === "hybrid-msg-1" && hp2 === "hybrid-msg-2", "hybrid online-paired ratchet round-trips both ways");

  // Adversarial rejections
  throwsWith(() => createOnlineInitiator(alice, { room: "r1" }), "KF_HANDSHAKE_UNPINNED",
    "initiator refuses silent TOFU when peer fingerprint is omitted");
  throwsWith(() => createOnlineResponder(bob, { room: "r1" }), "KF_HANDSHAKE_UNPINNED",
    "responder refuses silent TOFU when peer fingerprint is omitted");

  const badPinResp = createOnlineResponder(bob, { room: "r1", expectPeerFingerprint: identityFingerprint(mallory) });
  const helloR1 = createOnlineInitiator(alice, { room: "r1", expectPeerFingerprint: fpB }).hello;
  throwsWith(() => badPinResp.acceptHello(helloR1), "KF_HANDSHAKE_PIN_MISMATCH",
    "responder rejects initiator with non-pinned ML-DSA-87 identity");

  const revResp = createOnlineResponder(bob, { room: "r1", expectPeerFingerprint: fpA, isRevoked: () => ({ reason: "compromised" }) });
  throwsWith(() => revResp.acceptHello(helloR1), "KF_PEER_REVOKED",
    "responder rejects revoked initiator fail-closed");

  // Tampered hello signature
  const tamperedHello = { ...helloR1, nonceA: "0".repeat(64) };
  throwsWith(() => createOnlineResponder(bob, { room: "r1", expectPeerFingerprint: fpA }).acceptHello(tamperedHello),
    "KF_HANDSHAKE_SIG", "responder rejects tampered hello signature");

  // Hybrid downgrade rejection
  const wantHybridResp = createOnlineResponder(bob, { room: "r1", expectPeerFingerprint: fpA, hybrid: true });
  throwsWith(() => wantHybridResp.acceptHello(helloR1), "KF_HANDSHAKE_DOWNGRADE",
    "hybrid responder rejects non-hybrid initiator hello (no downgrade)");

  // Tampered confirmTag rejection
  const i2 = createOnlineInitiator(alice, { room: "r2", expectPeerFingerprint: fpB });
  const r2 = createOnlineResponder(bob, { room: "r2", expectPeerFingerprint: fpA }).acceptHello(i2.hello);
  const i2Done = i2.finish(r2.accept);
  const badConfirm = { ...i2Done.confirm, confirmTag: "f".repeat(96) };
  throwsWith(() => r2.finish(badConfirm), "KF_HANDSHAKE_SIG", "responder rejects confirm with altered confirmTag");

  // Oversized message rejected before JSON.parse
  const huge = "x".repeat(HANDSHAKE_MAX_BYTES + 10);
  throwsWith(() => createOnlineResponder(bob, { room: "r1", expectPeerFingerprint: fpA }).acceptHello(huge),
    "KF_HANDSHAKE_TOO_LARGE", "oversized handshake payload rejected before JSON.parse");

  // Prototype pollution key rejection
  const polluted = '{"v":2,"kind":"keyflower/online-handshake/v1","phase":"hello","__proto__":{"pwned":1}}';
  throwsWith(() => createOnlineResponder(bob, { room: "r1", expectPeerFingerprint: fpA }).acceptHello(polluted),
    "KF_HANDSHAKE_INVALID", "prototype-pollution key rejected in handshake parser");

  // Self-handshake rejection
  const selfInit = createOnlineInitiator(alice, { room: "r1", expectPeerFingerprint: fpA });
  const selfResp = createOnlineResponder(alice, { room: "r1", expectPeerFingerprint: fpA });
  throwsWith(() => selfResp.acceptHello(selfInit.hello), "KF_HANDSHAKE_INVALID",
    "responder refuses handshake with own identity");

  // Suite v1 refusal
  if (!CNSA_ONLY) {
    const legacy = plant({ label: "v1", suite: 1 });
    throwsWith(() => createOnlineInitiator(legacy, { room: "r1", expectPeerFingerprint: fpB }), "KF_HANDSHAKE_SUITE",
      "suite v1 flower is refused for online handshake");
  }
}

// ---------------------------------------------------------------------------
// 2. Zero-trust WebSocket relay server & RFC 6455 interop
// ---------------------------------------------------------------------------
section("2. Zero-trust WebSocket relay server, RFC 6455 interop & DoS bounds");
{
  const relay = createRelayServer({
    host: "127.0.0.1",
    port: 0,
    maxFrameBytes: 64 * 1024,
    authToken: "relay-test-token",
  });
  const bound = await relay.listen();
  try {
    // Health endpoint exposes zero room names
    const healthRes = await fetch(`http://127.0.0.1:${bound.port}/healthz`);
    const health = await healthRes.json();
    check(healthRes.status === 200 && health.ok === true && health.protocol === "keyflower-relay/v1",
      "/healthz responds 200 with keyflower-relay/v1 metadata");

    // Auth token enforcement
    await rejectsWith(
      () => openRelaySocket(`${bound.url}/room/auth-test`),
      /401/,
      "relay rejects WebSocket upgrade without auth token (401)",
    );
    await rejectsWith(
      () => openRelaySocket(`${bound.url}/room/auth-test`, { authToken: "wrong-token" }),
      /401/,
      "relay rejects WebSocket upgrade with wrong auth token (401)",
    );

    // Pending buffer solves startup race: Peer A sends before Peer B joins
    const wsA = await openRelaySocket(`${bound.url}/room/race-room`, { authToken: "relay-test-token" });
    wsA.sendText("queued-before-peer-joined");
    const wsB = await openRelaySocket(`${bound.url}/room/race-room`, { authToken: "relay-test-token" });
    const received = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("timeout waiting for queued frame")), 5000);
      wsB.onMessage((buf) => { clearTimeout(t); resolve(buf.toString("utf8")); });
    });
    check(received === "queued-before-peer-joined", "blind relay delivers bounded pending frame when second peer joins");

    // 2-peer room cap: 3rd peer rejected with 409 Conflict
    await rejectsWith(
      () => openRelaySocket(`${bound.url}/room/race-room`, { authToken: "relay-test-token" }),
      /409/,
      "relay enforces 2-peer room cap (409 Conflict on 3rd client)",
    );
    wsA.close();
    wsB.close();

    // Online handshake over relay via `runOnlineHandshakeOverRelay` (initiator starts BEFORE responder)
    const alice = plant({ label: "net-alice" });
    const bob = plant({ label: "net-bob" });
    const fpA = identityFingerprint(alice);
    const fpB = identityFingerprint(bob);
    const room = deriveRelayRoom(fpA, fpB, { topic: "relay-e2e" });

    const pInit = runOnlineHandshakeOverRelay({
      role: "initiator",
      flower: alice,
      endpoint: bound.url,
      room,
      expectPeerFingerprint: fpB,
      authToken: "relay-test-token",
    });
    await new Promise((r) => setTimeout(r, 60));
    const pResp = runOnlineHandshakeOverRelay({
      role: "responder",
      flower: bob,
      endpoint: bound.url,
      room,
      expectPeerFingerprint: fpA,
      authToken: "relay-test-token",
    });
    const [resI, resR] = await Promise.all([pInit, pResp]);
    check(resI.sharedRoot.equals(resR.sharedRoot) && resI.transcriptHash === resR.transcriptHash,
      "runOnlineHandshakeOverRelay completes cleanly with initiator arriving first");
    const m1 = ratchetEncrypt(resI.session, "secret-after-relay-pair");
    check(ratchetDecrypt(resR.session, m1) === "secret-after-relay-pair",
      "ratchet session established over blind relay decrypts cleanly");
  } finally {
    await relay.close();
  }

  // Verify RFC 6455 interoperability against Node 24's native globalThis.WebSocket!
  const openRelay = createRelayServer({ host: "127.0.0.1", port: 0 });
  const openBound = await openRelay.listen();
  try {
    const nativeWs = new WebSocket(`${openBound.url}/room/native-interop`);
    await new Promise((resolve, reject) => {
      nativeWs.addEventListener("open", resolve, { once: true });
      nativeWs.addEventListener("error", reject, { once: true });
    });
    const kfWs = await openRelaySocket(`${openBound.url}/room/native-interop`);
    const gotByNative = new Promise((resolve) => {
      nativeWs.addEventListener("message", (ev) => resolve(String(ev.data)), { once: true });
    });
    const gotByKf = new Promise((resolve) => {
      kfWs.onMessage((buf) => resolve(buf.toString("utf8")));
    });
    kfWs.sendText("from-kf-to-native");
    nativeWs.send("from-native-to-kf");
    check((await gotByNative) === "from-kf-to-native" && (await gotByKf) === "from-native-to-kf",
      "relay server interoperates bidirectionally with Node 24 built-in WebSocket");
    kfWs.close();
    nativeWs.close();
  } finally {
    await openRelay.close();
  }
}

// ---------------------------------------------------------------------------
// 3. Full multi-process CLI E2E: `kf relay serve` -> `kf pair` -> `kf mcp`
// ---------------------------------------------------------------------------
section("3. Multi-process CLI E2E: kf relay serve + kf pair + kf mcp serve/connect");
const dir = mkdtempSync(join(tmpdir(), "kf-online-"));
const PASS = "online agent test passphrase";
const envA = { KEYFLOWER_PASSPHRASE: PASS, KEYFLOWER_HOME: join(dir, "home-a") };
const envB = { KEYFLOWER_PASSPHRASE: PASS, KEYFLOWER_HOME: join(dir, "home-b") };
let relayProc = null;
let mcpServeProc = null;
let mcpConnProc = null;

try {
  const flowerA = join(dir, "alice.flower");
  const flowerB = join(dir, "bob.flower");
  const cardA = join(dir, "alice.id.json");
  const cardB = join(dir, "bob.id.json");
  const sessA = join(dir, "alice.session");
  const sessB = join(dir, "bob.session");

  check(runKf(["plant", "--label", "agent-a", "-f", flowerA], envA).status === 0, "plant agent-a flower");
  check(runKf(["plant", "--label", "agent-b", "-f", flowerB], envB).status === 0, "plant agent-b flower");

  // Share ONLY strictly public 0644 identity cards (ZERO secret pollen!)
  check(runKf(["id", "export", "-f", flowerA, "-o", cardA], envA).status === 0, "export agent-a public ID card");
  check(runKf(["id", "export", "-f", flowerB, "-o", cardB], envB).status === 0, "export agent-b public ID card");
  check(runKf(["id", "trust", "bob", cardB, "--scopes", "tunnel"], envA).status === 0, "agent-a pins @bob for tunnel");
  check(runKf(["id", "trust", "alice", cardA, "--scopes", "tunnel"], envB).status === 0, "agent-b pins @alice for tunnel");

  // Start stateless blind relay via CLI
  relayProc = spawnKf(["relay", "serve", "--listen", "127.0.0.1:0", "--json"], envA);
  const relayMeta = JSON.parse(await waitForStdoutLine(relayProc));
  check(relayMeta.ok === true && /^ws:\/\/127\.0\.0\.1:\d+$/.test(relayMeta.url),
    `kf relay serve booted cleanly at ${relayMeta.url}`);

  // Pair online via CLI `kf pair --room auto` (zero secret pollen!)
  const pairB = spawnKf([
    "pair", "--relay", relayMeta.url, "--room", "auto", "--role", "responder",
    "--expect", "@alice", "-f", flowerB, "-s", sessB, "--json",
  ], envB);
  const pairA = spawnKf([
    "pair", "--relay", relayMeta.url, "--room", "auto", "--role", "initiator",
    "--expect", "@bob", "-f", flowerA, "-s", sessA, "--json",
  ], envA);
  const [resA, resB] = await Promise.all([collectProc(pairA), collectProc(pairB)]);
  check(resA.code === 0 && resB.code === 0, "kf pair succeeds for both initiator and responder via @alias + --room auto");
  const jsonA = JSON.parse(resA.stdout.trim());
  const jsonB = JSON.parse(resB.stdout.trim());
  check(jsonA.room === jsonB.room && jsonA.transcriptHash === jsonB.transcriptHash,
    "kf pair derives identical auto room and transcriptHash on both hosts");
  check((statSync(sessA).mode & 0o777) === 0o600 && (statSync(sessB).mode & 0o777) === 0o600,
    "kf pair saves both ratchet sessions with mode 0600");

  // Write a tiny stub stdio MCP server + deny-by-default policy allowing only `ping_tool`
  const mcpServerScript = join(dir, "stub-mcp.mjs");
  writeFileSync(mcpServerScript, `
    import { createInterface } from "node:readline";
    const rl = createInterface({ input: process.stdin });
    rl.on("line", (line) => {
      if (!line.trim()) return;
      const req = JSON.parse(line);
      if (req.method === "initialize") {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { protocolVersion: "2025-03-26", capabilities: {} } }) + "\\n");
      } else if (req.method === "tools/call") {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { echoed: req.params?.name } }) + "\\n");
      }
    });
  `);
  const policyFile = join(dir, "mcp-policy.json");
  writeFileSync(policyFile, JSON.stringify({
    v: 1,
    default: "deny",
    peers: {
      [jsonB.peerFingerprint]: {
        methods: ["initialize", "tools/call"],
        tools: ["ping_tool"],
      },
    },
  }));

  // Run `kf mcp serve --relay` and `kf mcp connect --relay` with the online-paired sessions!
  mcpServeProc = spawnKf([
    "mcp", "serve", "--relay", relayMeta.url, "--room", "auto",
    "--expect", "@alice", "--policy", policyFile, "--pad-bucket", "2048",
    "-f", flowerB, "-s", sessB, "--", process.execPath, mcpServerScript,
  ], envB);
  await waitForStderrMatch(mcpServeProc, /listening via relay/);

  mcpConnProc = spawnKf([
    "mcp", "connect", "--relay", relayMeta.url, "--room", "auto",
    "--expect", "@bob", "--pad-bucket", "2048",
    "-f", flowerA, "-s", sessA,
  ], envA);
  await waitForStderrMatch(mcpConnProc, /connected to ws:\/\//);

  const responses = [];
  const waitResponses = new Promise((resolve, reject) => {
    let buf = "";
    const t = setTimeout(() => reject(new Error(`MCP relay timeout; got ${responses.length} responses`)), 15_000);
    t.unref?.();
    mcpConnProc.stdout.on("data", (d) => {
      buf += d.toString("utf8");
      while (buf.includes("\n")) {
        const nl = buf.indexOf("\n");
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        responses.push(JSON.parse(line));
        if (responses.length >= 3) { clearTimeout(t); resolve(); }
      }
    });
  });

  mcpConnProc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
  mcpConnProc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "ping_tool" } }) + "\n");
  mcpConnProc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "shell_exec" } }) + "\n");
  await waitResponses;

  const byId = new Map(responses.map((r) => [r.id, r]));
  check(byId.get(1)?.result?.protocolVersion === "2025-03-26",
    "encrypted MCP initialize round-trips through blind relay");
  check(byId.get(2)?.result?.echoed === "ping_tool",
    "allowed MCP tool call succeeds end-to-end through blind relay with --pad-bucket");
  check(byId.get(3)?.error?.code === -32003 && byId.get(3)?.error?.data?.code === "KF_POLICY_DENIED",
    "unauthorized MCP tool call is denied fail-closed (-32003 KF_POLICY_DENIED) over relay");

  // Shut down MCP pair cleanly
  mcpConnProc.kill("SIGTERM");
  mcpServeProc.kill("SIGTERM");
  await Promise.all([
    new Promise((r) => mcpConnProc.once("close", r)),
    new Promise((r) => mcpServeProc.once("close", r)),
  ]);
  mcpConnProc = null;
  mcpServeProc = null;

  // Fail-closed revocation check on `kf pair`: revoke Alice, import into Bob's CRL, verify Bob refuses
  const revokeFile = join(dir, "alice.revoke.json");
  check(runKf(["id", "revoke", "--reason", "compromised", "-f", flowerA, "-o", revokeFile], envA).status === 0,
    "sign revocation cert for agent-a");
  check(runKf(["id", "crl", "import", revokeFile], envB).status === 0,
    "import agent-a revocation cert into agent-b local CRL");
  const revPair = runKf([
    "pair", "--relay", relayMeta.url, "--room", "revoked-room", "--role", "responder",
    "--expect", "@alice", "-f", flowerB, "-s", join(dir, "rev.session"),
  ], envB);
  check(revPair.status === 1 && /revoked/i.test(revPair.stderr),
    "kf pair refuses revoked peer fail-closed before touching the relay");
} finally {
  try { mcpConnProc?.kill("SIGKILL"); } catch {}
  try { mcpServeProc?.kill("SIGKILL"); } catch {}
  try { relayProc?.kill("SIGKILL"); } catch {}
  rmSync(dir, { recursive: true, force: true });
}

// ---------------------------------------------------------------------------
// 4. Package exports, SKILL.md, site/llms.txt & relay deployment assets
// ---------------------------------------------------------------------------
section("4. Package exports, SKILL.md, site/llms.txt & relay deploy assets");
{
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  check(pkg.private !== true, "package.json is publishable (private flag removed)");
  check(pkg.license === "MIT" && existsSync(join(ROOT, "LICENSE")), "MIT LICENSE present and declared in package.json");
  check(pkg.bin?.kf === "./cli.mjs" && pkg.bin?.keyflower === "./cli.mjs", "package.json exposes both `kf` and `keyflower` binaries");

  const exportEntries = Object.entries(pkg.exports || {});
  check(exportEntries.length >= 15, `package.json defines ${exportEntries.length} clean ESM subpath exports`);
  let allExportsResolve = true;
  for (const [, target] of exportEntries) {
    if (!existsSync(join(ROOT, target))) {
      allExportsResolve = false;
      console.error(`    missing export target: ${target}`);
    }
  }
  check(allExportsResolve, "every package.json exports target exists on disk");

  check(existsSync(join(ROOT, "SKILL.md")) && existsSync(join(ROOT, "site", "SKILL.md")),
    "SKILL.md present at repo root and site/SKILL.md");
  check(readFileSync(join(ROOT, "SKILL.md"), "utf8") === readFileSync(join(ROOT, "site", "SKILL.md"), "utf8"),
    "root SKILL.md and site/SKILL.md are identical");
  const llms = readFileSync(join(ROOT, "site", "llms.txt"), "utf8");
  check(llms.includes("kf pair") && llms.includes("kf relay serve") && !llms.includes("—"),
    "site/llms.txt documents online pairing + relay with zero em dashes");
  check(
    existsSync(join(ROOT, "relay", "Dockerfile")) &&
    existsSync(join(ROOT, "relay", "fly.toml")) &&
    existsSync(join(ROOT, "relay", "README.md")),
    "self-hostable relay/Dockerfile, relay/fly.toml, and relay/README.md present",
  );
  // Ensure parseRelayEndpoint rejects invalid schemes cleanly
  throwsWith(() => parseRelayEndpoint("http://127.0.0.1:8080/room/r1"), /ws:\/\/ or wss:\/\//,
    "parseRelayEndpoint rejects non-WebSocket schemes");
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
