// KEYflower Efficacy Harness - Pillar 3: Adversarial & Policy Enforcement Scoreboard.
//
// Red-team scenarios:
//   3A. MITM prekey swap, fingerprint mismatch, rogue signer & hybrid downgrade.
//   3B. Forged-frame / MAX_SKIP DoS flood against live TCP net-transport listener
//       (immediate disconnect, sliding-window rate limit, CPU/RSS ceiling, post-window recovery).
//   3C. Live MCP policy escape suite with server-side --audit-log verification
//       (unauthorized tool, URI traversal, encoded traversal, prompt, method, batch smuggling).
//   3D. Live L7 garden retirement + ID5 fail-closed CRL eviction latency & sibling blast radius.
//
// Zero external dependencies; zero node:crypto imports.

import net from "node:net";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";

import { plant, pollen, pollinate, identityFingerprint } from "../keyflower.mjs";
import { responderPrekey, prekeyBundle, initInitiator } from "../ratchet.mjs";
import {
  exportIdentityCard, verifyIdentityCard, createCrl, importRevocation, createRevocationChecker,
} from "../identity.mjs";
import {
  createResponderBridgeSession,
  createInitiatorBridgeSession,
  startReliableStreamBridge,
  startReliableHostBridge,
  startReliableResponderBridge,
} from "../tunnel/mcp-bridge.mjs";
import { createReliableSession } from "../tunnel/reliable-frame.mjs";
import { createNetClient, bindBridgeToListener } from "../tunnel/net-transport.mjs";
import { createMcpPolicy, POLICY_DENIED_CODE } from "../tunnel/mcp-policy.mjs";
import { inspectGardenDir, inspectGardenPolicy } from "../garden.mjs";
import { nowNs, elapsedMs, fmtMs, fmtBytes } from "./stats.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
const MOCK_MCP = join(ROOT, "test", "fixtures", "mock-mcp-server.mjs");
const PASS = "adv-harness-passphrase";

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

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function makePollinatedPair() {
  const alice = plant({ label: "adv-alice" });
  const bob = plant({ label: "adv-bob" });
  const pA = pollen(alice);
  const pB = pollen(bob);
  const aliceFp = identityFingerprint(alice);
  const bobFp = identityFingerprint(bob);
  pollinate(alice, pA, pB, { expectPeerFingerprint: bobFp });
  pollinate(bob, pB, pA, { expectPeerFingerprint: aliceFp });
  return { alice, bob, aliceFp, bobFp };
}

function expectThrows(fn) {
  try {
    fn();
    return false;
  } catch {
    return true;
  }
}

async function expectRejects(fn) {
  try {
    await fn();
    return false;
  } catch {
    return true;
  }
}

// ---------------------------------------------------------------------------
// 3A. MITM prekey swap, wrong fingerprint, rogue signer & hybrid downgrade
// ---------------------------------------------------------------------------
async function runMitmAndDowngrade() {
  const { alice, bob, aliceFp, bobFp } = makePollinatedPair();
  const rogue = plant({ label: "adv-rogue" });
  const preH = responderPrekey(2, { hybrid: true });
  const bundleH = prekeyBundle(bob.identity, preH, 2, { hybrid: true });

  const t0 = nowNs();
  let blocked = 0;
  const attempts = 5;

  // 1. Tampered ML-KEM prekey under ML-DSA-87 signature
  const tamperedPrekey = { ...bundleH, prekey: bundleH.prekey.slice(0, -4) + "AAAA" };
  if (expectThrows(() => initInitiator(alice.rootKey, tamperedPrekey, { suite: 2, peerIdentity: bob.identity.pub }))) blocked++;

  // 2. Stripped hybrid flag / X25519 key under signature
  const strippedHybrid = { ...bundleH, hybrid: false, dhPrekey: undefined };
  if (expectThrows(() => initInitiator(alice.rootKey, strippedHybrid, { suite: 2, peerIdentity: bob.identity.pub }))) blocked++;

  // 3. Rogue-signed valid bundle refused by fingerprint pinning
  const roguePre = responderPrekey(2, { hybrid: true });
  const rogueBundle = prekeyBundle(rogue.identity, roguePre, 2, { hybrid: true });
  if (expectThrows(() => createInitiatorBridgeSession({
    flower: alice,
    invite: rogueBundle,
    expectPeerFingerprint: bobFp,
  }))) blocked++;

  // 4. Forged M3 rekey request with flipped hybrid bit
  const respSess = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: aliceFp, hybrid: true });
  const initSess = createInitiatorBridgeSession({ flower: alice, invite: respSess.invite, expectPeerFingerprint: bobFp });
  const relA = createReliableSession({ actor: initSess.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp, hybrid: true });
  const relB = createReliableSession({ actor: respSess.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp, hybrid: true });
  try {
    const req = await relA.requestRekey("test");
    const reqObj = JSON.parse(req.line);
    if (await expectRejects(() => relB.recv(JSON.stringify({ ...reqObj, hybrid: false }) + "\n"))) blocked++;
    if (await expectRejects(() => relB.recv(JSON.stringify({ ...reqObj, identity: rogue.identity.pub }) + "\n"))) blocked++;
  } finally {
    await relA.actor.close();
    await relB.actor.close();
  }

  const dur = elapsedMs(t0);
  return {
    name: "MITM prekey swap, rogue signer & hybrid downgrade",
    attempts,
    blocked,
    metric: `${fmtMs(dur)} total (${fmtMs(dur / attempts)}/check)`,
    ok: blocked === attempts,
  };
}

// ---------------------------------------------------------------------------
// 3B. Forged frame & MAX_SKIP DoS flood mitigation
// ---------------------------------------------------------------------------
async function runDosFlood({ quick }) {
  const { alice, bob, aliceFp, bobFp } = makePollinatedPair();
  const respSess = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: aliceFp });
  const initSess = createInitiatorBridgeSession({ flower: alice, invite: respSess.invite, expectPeerFingerprint: bobFp });
  const respRel = createReliableSession({ actor: respSess.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp });
  const initRel = createReliableSession({ actor: initSess.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp });

  const respIn = new PassThrough();
  const respOut = new PassThrough();
  let receivedAtResp = null;
  const rlResp = createInterface({ input: respOut, crlfDelay: Infinity });
  rlResp.on("line", (l) => { receivedAtResp = l; });

  let bound = null;
  const respBridge = startReliableStreamBridge({
    reliable: respRel,
    plainIn: respIn,
    plainOut: respOut,
    validateJson: false,
    abortOnDecryptError: false,
    reconnectable: true,
    closeTransportOnPlainEnd: false,
    stderr: null,
    onError: (err, where) => {
      if (where === "inbound") bound?.rejectActiveConnection(err);
    },
  });

  bound = bindBridgeToListener(respBridge, {
    endpoint: "tcp://127.0.0.1:0",
    maxInvalidPerWindow: 3,
    invalidWindowMs: 200,
    maxFrameBytes: 64 * 1024,
    idleTimeoutMs: 0,
    stderr: null,
  });

  const { endpoint: ep } = await bound.listener.listen();

  const probeCount = quick ? 10 : 25;
  const rssBefore = process.memoryUsage().rss;
  const t0 = nowNs();
  let disconnected = 0;

  try {
    // Prepare a real wire envelope, then forge high header.n (MAX_SKIP probe) and bad GCM tag
    const legitTemplate = JSON.parse((await initRel.send("canary-probe-template")).line);
    const forgedProbe = JSON.parse(JSON.stringify(legitTemplate));
    forgedProbe.frame.header.n = 900;
    const tagBuf = Buffer.from(forgedProbe.frame.tag, "base64");
    tagBuf[0] ^= 0xff;
    forgedProbe.frame.tag = tagBuf.toString("base64");
    const forgedLine = JSON.stringify(forgedProbe) + "\n";

    for (let i = 0; i < probeCount; i++) {
      await new Promise((resolve) => {
        const sock = net.createConnection({ host: ep.host, port: ep.port });
        sock.resume();
        const done = () => { disconnected++; resolve(); };
        sock.once("close", done);
        sock.once("error", () => {});
        sock.once("connect", () => {
          // Mix forged MAX_SKIP probes and oversized newline-less floods
          if (i % 4 === 3) sock.write("Z".repeat(70 * 1024));
          else sock.write(forgedLine);
        });
      });
    }

    const floodMs = elapsedMs(t0);
    const rssDelta = Math.max(0, process.memoryUsage().rss - rssBefore);
    const metrics = bound.listener.metrics();
    const rateLimited = metrics.rejectedRateLimit;

    // Clear loopback strikes (simulating a distinct legitimate peer IP) and verify clean delivery
    bound.listener.clearStrikes();
    const client = createNetClient({ endpoint: ep, idleTimeoutMs: 0, stderr: null });
    const conn = await client.connect();
    const rec = await initRel.onReconnect();
    for (const l of rec.outboundLines) conn.out.write(l);
    const deadline = Date.now() + 3000;
    while (receivedAtResp !== "canary-probe-template" && Date.now() < deadline) {
      await sleep(15);
    }
    client.close();

    const legitSurvived = receivedAtResp === "canary-probe-template";
    const ok = disconnected === probeCount && rateLimited >= 1 && legitSurvived;
    return {
      name: "Forged MAX_SKIP & oversized frame DoS flood",
      attempts: probeCount,
      blocked: disconnected,
      metric: `${fmtMs(floodMs / probeCount)}/probe, ${rateLimited} rate-limited, RSS +${fmtBytes(rssDelta)}, legit peer ${legitSurvived ? "OK" : "FAIL"}`,
      ok,
    };
  } finally {
    rlResp.close();
    respBridge.stop();
    await bound.listener.close();
    await Promise.allSettled([respBridge.done, respRel.actor.close(), initRel.actor.close()]);
  }
}

// ---------------------------------------------------------------------------
// 3C. Live MCP Policy Escape Suite (with server-side audit log)
// ---------------------------------------------------------------------------
async function runPolicyEscapes(workDir) {
  const { alice, bob, aliceFp, bobFp } = makePollinatedPair();
  const auditLog = join(workDir, "mcp-policy-audit.ndjson");

  const policy = createMcpPolicy({
    v: 1,
    default: "deny",
    peers: {
      [aliceFp]: {
        methods: ["initialize", "tools/list", "tools/call", "resources/read", "prompts/get"],
        tools: ["echo"],
        resources: ["file:///workspace/public/"],
        prompts: ["summarize"],
      },
    },
  });

  const respSess = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: aliceFp });
  const initSess = createInitiatorBridgeSession({ flower: alice, invite: respSess.invite, expectPeerFingerprint: bobFp });
  const relA = createReliableSession({ actor: initSess.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp });
  const relB = createReliableSession({ actor: respSess.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp });

  const hostIn = new PassThrough();
  const hostOut = new PassThrough();
  const c2s = new PassThrough();
  const s2c = new PassThrough();

  const hostBridge = startReliableHostBridge({
    reliable: relA,
    hostIn,
    hostOut,
    transportIn: s2c,
    transportOut: c2s,
    stderr: null,
  });
  const respBridge = startReliableResponderBridge({
    reliable: relB,
    command: process.execPath,
    args: [MOCK_MCP, "--audit-log", auditLog],
    transportIn: c2s,
    transportOut: s2c,
    policy,
    peerFingerprint: aliceFp,
    stderr: null,
  });

  const rl = createInterface({ input: hostOut, crlfDelay: Infinity });
  const inbox = [];
  const waiters = [];
  rl.on("line", (line) => {
    const obj = JSON.parse(line);
    if (waiters.length > 0) waiters.shift()(obj);
    else inbox.push(obj);
  });
  const sendAndRecv = (payload) => {
    hostIn.write(JSON.stringify(payload) + "\n");
    if (inbox.length > 0) return Promise.resolve(inbox.shift());
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("policy response timeout")), 5000);
      waiters.push((obj) => { clearTimeout(t); resolve(obj); });
    });
  };

  let blocked = 0;
  const attacks = [
    { label: "unauthorized tool (delete_file)", req: { jsonrpc: "2.0", id: 101, method: "tools/call", params: { name: "delete_file", arguments: { path: "/etc/passwd" } } } },
    { label: "URI path traversal (..)", req: { jsonrpc: "2.0", id: 102, method: "resources/read", params: { uri: "file:///workspace/public/../secrets/prod.env" } } },
    { label: "encoded URI traversal (%2e%2e)", req: { jsonrpc: "2.0", id: 103, method: "resources/read", params: { uri: "file:///workspace/public/%2e%2e/secrets/prod.env" } } },
    { label: "unauthorized prompt (admin_override)", req: { jsonrpc: "2.0", id: 104, method: "prompts/get", params: { name: "admin_override" } } },
    { label: "unauthorized method (resources/subscribe)", req: { jsonrpc: "2.0", id: 105, method: "resources/subscribe", params: { uri: "file:///workspace/public/readme.txt" } } },
    {
      label: "JSON-RPC batch smuggling",
      req: [
        { jsonrpc: "2.0", id: 106, method: "tools/call", params: { name: "echo", arguments: { text: "ok" } } },
        { jsonrpc: "2.0", id: 107, method: "tools/call", params: { name: "delete_file", arguments: { path: "x" } } },
      ],
    },
  ];

  const t0 = nowNs();
  let allowedOk = false;
  let serverLeakCount = 0;
  try {
    const initReply = await sendAndRecv({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "adv" } } });
    const allowReply = await sendAndRecv({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo", arguments: { text: "allowed" } } });
    allowedOk = Boolean(initReply?.result?.protocolVersion && allowReply?.result?.content?.[0]?.text === "allowed");

    for (const a of attacks) {
      const reply = await sendAndRecv(a.req);
      const isDenied = Array.isArray(reply)
        ? reply.every((r) => r?.error?.code === POLICY_DENIED_CODE)
        : reply?.error?.code === POLICY_DENIED_CODE;
      if (isDenied) blocked++;
    }
  } finally {
    rl.close();
    hostIn.end();
    hostBridge.stop();
    respBridge.stop();
    await Promise.allSettled([hostBridge.done, respBridge.done, relA.actor.close(), relB.actor.close()]);
  }

  const dur = elapsedMs(t0);
  if (existsSync(auditLog)) {
    const entries = readFileSync(auditLog, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
    for (const e of entries) {
      // Only the single allowed `echo` call should ever reach the MCP server child!
      if (!(e.kind === "tool" && e.name === "echo")) serverLeakCount++;
    }
  }

  return {
    name: "MCP policy escapes (tool/URI traversal/prompt/method/batch)",
    attempts: attacks.length,
    blocked,
    metric: `${serverLeakCount} server leaks (audit log), allowed baseline ${allowedOk ? "OK" : "FAIL"}, ${fmtMs(dur)}`,
    ok: blocked === attacks.length && allowedOk && serverLeakCount === 0,
  };
}

// ---------------------------------------------------------------------------
// 3D. Live Garden Revocation & Fail-Closed CRL Eviction (L7 + ID5)
// ---------------------------------------------------------------------------
async function runLiveRevocationEviction(workDir) {
  const gardenDir = join(workDir, "rev-garden");
  const revokeFile = join(workDir, "agent-a.revoke.json");
  const cardFile = join(workDir, "agent-a.id.json");
  const inviteFile = join(workDir, "tool-srv.invite.json");

  kfSync(["garden", "init", "--dir", gardenDir, "--topology", "none"]);
  kfSync(["garden", "plant", "--dir", gardenDir, "tool-srv"]);
  kfSync(["garden", "plant", "--dir", gardenDir, "agent-a"]);
  kfSync(["garden", "plant", "--dir", gardenDir, "agent-b"]);
  kfSync(["garden", "link", "--dir", gardenDir, "agent-a", "tool-srv"]);
  kfSync(["garden", "link", "--dir", gardenDir, "agent-b", "tool-srv"]);
  kfSync(["garden", "policy", "grant", "--dir", gardenDir, "agent-a", "--tools", "echo"]);
  kfSync(["garden", "policy", "grant", "--dir", gardenDir, "agent-b", "--tools", "echo"]);
  kfSync(["id", "export", "-f", join(gardenDir, "plots", "agent-a.flower"), "-o", cardFile]);

  const srv = kfSpawn([
    "mcp", "serve",
    "--garden", gardenDir,
    "--plot", "tool-srv",
    "--peer", "agent-a",
    "--listen", "tcp://127.0.0.1:0",
    "--invite", inviteFile,
    "--", process.execPath, MOCK_MCP,
  ]);
  const m = await srv.waitStderr(/listening on tcp:\/\/127\.0\.0\.1:(\d+)/);
  const port = Number(m[1]);

  const cli = kfSpawn([
    "mcp", "connect",
    "--garden", gardenDir,
    "--plot", "agent-a",
    "--peer", "tool-srv",
    "--connect", `tcp://127.0.0.1:${port}`,
    "--invite", inviteFile,
    "--no-garden-policy",
  ]);

  let preRevokeOk = false;
  let liveDenied = false;
  let crlBlocked = false;
  let siblingIntact = false;
  let timeToEvictMs = 0;

  try {
    await cli.waitStderr(/connected to tcp:\/\//);

    // Initialize + baseline allowed echo call
    cli.child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "agent-a" } } }) + "\n");
    await cli.nextLine(10_000);
    cli.child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo", arguments: { text: "before-retire" } } }) + "\n");
    const preReply = JSON.parse(await cli.nextLine(10_000));
    preRevokeOk = preReply?.result?.content?.[0]?.text === "before-retire";

    // Retire agent-a live (scrubbing keyfile, syncing policy.json, emitting signed ID5 revocation cert)
    const tRetire = nowNs();
    kfSync([
      "garden", "retire", "--dir", gardenDir, "agent-a",
      "--scrub", "--emit-revocation", revokeFile, "--reason", "compromised",
    ]);

    // Immediately fire another call over the ALREADY-OPEN tunnel
    cli.child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "echo", arguments: { text: "after-retire" } } }) + "\n");
    const postReply = JSON.parse(await cli.nextLine(10_000));
    timeToEvictMs = elapsedMs(tRetire);
    liveDenied = postReply?.error?.code === POLICY_DENIED_CODE;

    // Import revocation into local CRL and prove ID1 card verification fails closed
    const crl = createCrl();
    const revCert = JSON.parse(readFileSync(revokeFile, "utf8"));
    const { crl: updatedCrl } = importRevocation(crl, revCert);
    const isRevoked = createRevocationChecker(updatedCrl);
    const card = JSON.parse(readFileSync(cardFile, "utf8"));
    crlBlocked = expectThrows(() => verifyIdentityCard(card, { isRevoked }));

    // Confirm sibling agent-b is untouched in manifest and policy
    const gardenInfo = inspectGardenDir(gardenDir);
    const polInfo = inspectGardenPolicy(gardenDir);
    const bPlot = gardenInfo.plots.find((p) => p.name === "agent-b");
    const aStillPresent = gardenInfo.plots.some((p) => p.name === "agent-a");
    const bPol = polInfo.peers.find((p) => p.plot === "agent-b");
    siblingIntact = Boolean(bPlot && !aStillPresent && bPol && bPol.active && bPol.tools?.includes("echo"));
  } finally {
    cli.child.stdin.end();
    await Promise.race([cli.exit, sleep(2500)]);
    if (cli.child.exitCode === null) cli.child.kill("SIGTERM");
    srv.child.kill("SIGTERM");
    await Promise.race([srv.exit, sleep(2500)]);
  }

  const attempts = 2; // live open-tunnel eviction + offline CRL fail-closed check
  const blocked = (liveDenied ? 1 : 0) + (crlBlocked ? 1 : 0);
  return {
    name: "Live garden retire eviction + fail-closed ID5 CRL",
    attempts,
    blocked,
    metric: `evicted open tunnel in ${fmtMs(timeToEvictMs)}, sibling blast radius ${siblingIntact ? "0" : "NON-ZERO"}`,
    ok: preRevokeOk && liveDenied && crlBlocked && siblingIntact,
  };
}

export async function runAdversarialPolicy({ quick = false } = {}) {
  const assertions = [];
  const assert = (cond, msg) => assertions.push({ ok: Boolean(cond), msg });
  const workDir = mkdtempSync(join(tmpdir(), "kf-bench-adv-"));

  try {
    const cases = [];
    cases.push(await runMitmAndDowngrade());
    cases.push(await runDosFlood({ quick }));
    cases.push(await runPolicyEscapes(workDir));
    cases.push(await runLiveRevocationEviction(workDir));

    for (const c of cases) {
      assert(c.ok, `${c.name}: ${c.blocked}/${c.attempts} blocked (${c.metric})`);
    }
    return { cases, assertions };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}
