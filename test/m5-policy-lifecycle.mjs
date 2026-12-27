// Milestone 5 tests: MCP authorization policy boundary, fixed-bucket inner
// frame padding, and `kf grow` task/tenant epoch rotation (MILESTONES.md M5).
//
// Run: node test/m5-policy-lifecycle.mjs  (also under KEYFLOWER_REQUIRE_CNSA2=1)

import "../src/guard.mjs";
import { spawn, spawnSync } from "node:child_process";
import {
  mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import { plant, pollen, pollinate, identityFingerprint } from "../keyflower.mjs";
import {
  POLICY_DENIED_CODE,
  MCP_HANDSHAKE_METHODS,
  normalizeFingerprint,
  formatFingerprint,
  createMcpPolicy,
  loadPolicyFile,
  buildPolicyDeniedResponse,
} from "../tunnel/mcp-policy.mjs";
import {
  PAD_HEADER_BYTES,
  validatePadBucket,
  padPlaintext,
  unpadPlaintext,
  isPaddedPayload,
} from "../tunnel/padding.mjs";
import { makeEpochTap, rotateTaskEpoch } from "../tunnel/lifecycle.mjs";
import {
  createResponderBridgeSession,
  createInitiatorBridgeSession,
  startReliableHostBridge,
  startReliableResponderBridge,
} from "../tunnel/mcp-bridge.mjs";
import { createReliableSession } from "../tunnel/reliable-frame.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
const MOCK_MCP = join(ROOT, "test", "fixtures", "mock-mcp-server.mjs");
const PASS = "m5-test-passphrase";

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
function section(title) {
  console.log(`\n${title}`);
}
function throws(fn, re, msg) {
  try {
    fn();
    check(false, `${msg} (did not throw)`);
  } catch (err) {
    check(re ? re.test(err?.message || String(err)) : true, `${msg} (${err?.message})`);
  }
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

function makeLineReader(stream) {
  const lines = [];
  let buf = "";
  const waiters = [];
  stream.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    let idx;
    while ((idx = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, idx).replace(/\r$/, "");
      buf = buf.slice(idx + 1);
      if (waiters.length > 0) waiters.shift()(line);
      else lines.push(line);
    }
  });
  return {
    next(timeoutMs = 10_000) {
      if (lines.length > 0) return Promise.resolve(lines.shift());
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const i = waiters.indexOf(onLine);
          if (i !== -1) waiters.splice(i, 1);
          reject(new Error(`timed out waiting for line (${timeoutMs}ms)`));
        }, timeoutMs);
        const onLine = (line) => {
          clearTimeout(timer);
          resolve(line);
        };
        waiters.push(onLine);
      });
    },
  };
}

function makePollinatedPair() {
  const alice = plant({ label: "alice-m5" });
  const bob = plant({ label: "bob-m5" });
  const ap = pollen(alice);
  const bp = pollen(bob);
  const aliceFp = identityFingerprint(alice);
  const bobFp = identityFingerprint(bob);
  pollinate(alice, ap, bp, { expectPeerFingerprint: bobFp });
  pollinate(bob, bp, ap, { expectPeerFingerprint: aliceFp });
  return { alice, bob, aliceFp, bobFp };
}

function kfSync(args, envExtra = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    env: { ...process.env, KEYFLOWER_PASSPHRASE: PASS, ...envExtra },
  });
}

function kfSpawn(args, envExtra = {}) {
  const child = spawn(process.execPath, [CLI, ...args], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, KEYFLOWER_PASSPHRASE: PASS, ...envExtra },
  });
  let stderrBuf = "";
  child.stderr.on("data", (c) => { stderrBuf += c.toString("utf8"); });
  const exit = new Promise((resolve) => {
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });
  return {
    child,
    exit,
    stderr: () => stderrBuf,
    waitStderr: (re, timeoutMs = 15_000) => waitFor(() => {
      const m = stderrBuf.match(re);
      return m || false;
    }, timeoutMs),
  };
}

const dir = mkdtempSync(join(tmpdir(), "kf-m5-"));

try {
  // -------------------------------------------------------------------------
  // 1. Deny-by-default MCP authorization policy (tunnel/mcp-policy.mjs)
  // -------------------------------------------------------------------------
  section("1. Deny-by-default MCP policy engine (tunnel/mcp-policy.mjs)");
  {
    const ALICE_FP = "a1b2 c3d4 e5f6 7890 1234 5678 9abc def0";
    const UNKNOWN_FP = "ffff eeee dddd cccc bbbb aaaa 9999 8888";

    check(normalizeFingerprint(ALICE_FP) === "a1b2c3d4e5f67890123456789abcdef0", "normalizes spaced fingerprint");
    check(formatFingerprint("A1B2C3D4E5F67890123456789ABCDEF0") === ALICE_FP, "formats compact uppercase fingerprint");
    check(normalizeFingerprint("not-a-fingerprint") === null, "rejects malformed fingerprint");

    throws(
      () => createMcpPolicy({ v: 1, default: "allow", peers: {} }),
      /must be "deny"/,
      "refuses non-deny default policy"
    );
    throws(
      () => createMcpPolicy({ v: 2, default: "deny", peers: {} }),
      /unsupported MCP policy version/,
      "refuses unknown policy version"
    );
    throws(
      () => createMcpPolicy({
        v: 1,
        default: "deny",
        peers: {
          [ALICE_FP]: { methods: ["ping"] },
          "a1b2c3d4e5f67890123456789abcdef0": { methods: ["tools/list"] },
        },
      }),
      /duplicate peer identity fingerprint/,
      "refuses duplicate normalized peer fingerprints"
    );

    const policy = createMcpPolicy({
      v: 1,
      default: "deny",
      peers: {
        [ALICE_FP]: {
          label: "research-agent",
          methods: [
            ...MCP_HANDSHAKE_METHODS,
            "tools/list",
            "tools/call",
            "resources/list",
            "resources/read",
            "prompts/get",
          ],
          tools: ["echo", "add", "read_*"],
          denyTools: ["read_secret", "delete_file"],
          resources: ["file:///workspace/public/*", "docs://team/*"],
          denyResources: ["file:///workspace/public/private/*"],
          prompts: ["summarize"],
        },
      },
    });

    // Fail-closed authentication prerequisites
    const noFp = policy.authorize(null, { jsonrpc: "2.0", id: 1, method: "initialize" });
    check(!noFp.allowed && /missing or invalid verified peer/.test(noFp.reason), "denies when peer fingerprint is missing");

    const unknown = policy.authorize(UNKNOWN_FP, { jsonrpc: "2.0", id: 1, method: "initialize" });
    check(!unknown.allowed && /not authorized/.test(unknown.reason), "denies unknown verified peer fingerprint");

    // Allowed methods/tools/resources/prompts
    check(policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 1, method: "initialize" }).allowed, "allows listed handshake method");
    check(policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } }).allowed, "allows listed tool");
    check(policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_metrics" } }).allowed, "allows wildcard-matched tool");
    check(policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 4, method: "resources/read", params: { uri: "file:///workspace/public/readme.txt" } }).allowed, "allows matching public resource URI");
    check(policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 5, method: "prompts/get", params: { name: "summarize" } }).allowed, "allows listed prompt");

    // Explicit denials and allowlist misses
    const deniedGlob = policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "read_secret" } });
    check(!deniedGlob.allowed && /explicitly denied/.test(deniedGlob.reason), "denyTools overrides tools wildcard allowlist");

    const unlistedTool = policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "big_blob" } });
    check(!unlistedTool.allowed && /not in peer allowlist/.test(unlistedTool.reason), "denies unlisted tool by default");

    const deniedRes = policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 8, method: "resources/read", params: { uri: "file:///workspace/public/private/key.txt" } });
    check(!deniedRes.allowed && /explicitly denied/.test(deniedRes.reason), "denyResources overrides resources wildcard allowlist");

    // URI path-traversal defenses
    const traversal1 = policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 9, method: "resources/read", params: { uri: "file:///workspace/public/../secrets/prod.env" } });
    check(!traversal1.allowed && /path-traversal/.test(traversal1.reason), "blocks raw ../ resource URI traversal");

    const traversal2 = policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 10, method: "resources/read", params: { uri: "file:///workspace/public/%2e%2e/secrets/prod.env" } });
    check(!traversal2.allowed && /path-traversal/.test(traversal2.reason), "blocks percent-encoded %2e%2e resource URI traversal");

    const traversal3 = policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 11, method: "resources/read", params: { uri: "file:///workspace/public/%252e%252e/secrets/prod.env" } });
    check(!traversal3.allowed && /path-traversal/.test(traversal3.reason), "blocks double-encoded %252e%252e resource URI traversal");

    // Prompt & method denials
    const badPrompt = policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 12, method: "prompts/get", params: { name: "admin_override" } });
    check(!badPrompt.allowed, "denies unlisted prompt");

    const badMethod = policy.authorize(ALICE_FP, { jsonrpc: "2.0", id: 13, method: "resources/subscribe", params: { uri: "file:///workspace/public/readme.txt" } });
    check(!badMethod.allowed, "denies unlisted method even for allowed resource URI");

    // Batch smuggling defense
    const batchReq = [
      { jsonrpc: "2.0", id: 14, method: "tools/call", params: { name: "echo" } },
      { jsonrpc: "2.0", id: 15, method: "tools/call", params: { name: "delete_file" } },
    ];
    const batchDenied = policy.authorize(ALICE_FP, batchReq);
    check(!batchDenied.allowed && /batch arrays are denied/.test(batchDenied.reason), "denies JSON-RPC batch arrays by default");

    const batchResp = buildPolicyDeniedResponse(batchReq, batchDenied);
    check(Array.isArray(batchResp) && batchResp.length === 2 && batchResp[0].error.code === POLICY_DENIED_CODE, "buildPolicyDeniedResponse handles batch request IDs");
    check(buildPolicyDeniedResponse({ jsonrpc: "2.0", method: "notifications/client_ping" }, badMethod) === null, "buildPolicyDeniedResponse returns null for notifications");

    // File loader check
    const policyPath = join(dir, "sample-policy.json");
    writeFileSync(policyPath, JSON.stringify({
      v: 1,
      default: "deny",
      peers: { [ALICE_FP]: { methods: ["ping"] } },
    }));
    const loaded = loadPolicyFile(policyPath);
    check(loaded.hasPeer(ALICE_FP) && loaded.authorize(ALICE_FP, { jsonrpc: "2.0", id: 1, method: "ping" }).allowed, "loadPolicyFile loads and compiles policy JSON");
  }

  // -------------------------------------------------------------------------
  // 2. Fixed-bucket inner frame padding (tunnel/padding.mjs + reliable-frame)
  // -------------------------------------------------------------------------
  section("2. Fixed-bucket inner frame padding (length quantization & atomicity)");
  {
    check(validatePadBucket(0) === 0 && validatePadBucket(null) === 0, "validatePadBucket accepts 0/null (disabled)");
    check(validatePadBucket(256) === 256 && validatePadBucket(4096) === 4096, "validatePadBucket accepts valid sizes");
    throws(() => validatePadBucket(32), /between 64 and 65536/, "rejects bucket < 64");
    throws(() => validatePadBucket(100_000), /between 64 and 65536/, "rejects bucket > 65536");

    const samples = [
      "",
      "hi",
      "🌼 KEYflower post-quantum 日本語 UTF-8 test",
      "x".repeat(256 - PAD_HEADER_BYTES),      // exact bucket boundary
      "x".repeat(256 - PAD_HEADER_BYTES + 1),  // rolls over to 512
      "y".repeat(600),
    ];
    let allRoundTripped = true;
    let allQuantized = true;
    for (const s of samples) {
      const padded = padPlaintext(s, 256);
      if (Buffer.byteLength(padded, "utf8") % 256 !== 0) allQuantized = false;
      if (!isPaddedPayload(padded)) allQuantized = false;
      if (unpadPlaintext(padded, { required: true, bucketSize: 256 }) !== s) allRoundTripped = false;
    }
    check(allQuantized, "all padded samples (empty, UTF-8, boundary, multi-bucket) quantize to exact 256-byte multiples");
    check(allRoundTripped, "all padded samples unpad byte-identically");

    // Disabled padding passes through even prefix-like plaintext untouched
    const literal = "kf2pad:1:not-really-padded";
    check(padPlaintext(literal, 0) === literal, "padBucket=0 leaves literal prefix string untouched");

    // Tamper / malformed padding rejection
    const validPadded = padPlaintext("hello", 128);
    const corruptedTail = validPadded.slice(0, -1) + "X";
    throws(() => unpadPlaintext(corruptedTail, { required: true, bucketSize: 128 }), /corrupted fixed-bucket padding/, "rejects corrupted padding byte");
    throws(() => unpadPlaintext("plain-unpadded", { required: true, bucketSize: 128 }), /expected fixed-bucket padded payload/, "rejects unpadded payload when required");
    throws(() => unpadPlaintext(validPadded, { required: true, bucketSize: 256 }), /not a multiple of bucket size/, "rejects wrong bucket multiple");

    // Live ratchet + reliable-frame ciphertext length quantization proof
    const { alice, bob, aliceFp, bobFp } = makePollinatedPair();
    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: aliceFp });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: bobFp });
    const relA = createReliableSession({ actor: init.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp, padBucket: 512 });
    const relB = createReliableSession({ actor: resp.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp, padBucket: 512 });

    const shortSent = await relA.send(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }));
    const medSent = await relA.send(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo", arguments: { text: "A".repeat(350) } } }));

    const shortCtBytes = Buffer.from(shortSent.envelope.frame.ciphertext, "base64").length;
    const medCtBytes = Buffer.from(medSent.envelope.frame.ciphertext, "base64").length;
    check(
      shortCtBytes === 512 && medCtBytes === 512 && shortSent.envelope.frame.ciphertext.length === medSent.envelope.frame.ciphertext.length,
      `short (42B) and medium (436B) messages produce identical 512-byte AES-GCM ciphertexts (got ${shortCtBytes}B and ${medCtBytes}B)`
    );

    const recv1 = await relB.recv(shortSent.line);
    const recv2 = await relB.recv(medSent.line);
    check(recv1.kind === "msg" && JSON.parse(recv1.plaintext).id === 1, "responder unpads short message cleanly");
    check(recv2.kind === "msg" && JSON.parse(recv2.plaintext).params.arguments.text === "A".repeat(350), "responder unpads medium message cleanly");

    // Atomic rollback if an unpadded message arrives on a padded session
    const unpaddedWire = await init.actor.send("raw-unpadded-injection");
    const badEnv = JSON.stringify({ v: 1, type: "msg", epoch: 0, seq: 3, ack: 0, frame: unpaddedWire });
    let rejectedUnpadded = false;
    try {
      await relB.recv(badEnv);
    } catch (err) {
      rejectedUnpadded = /expected fixed-bucket padded payload/.test(err.message);
    }
    check(rejectedUnpadded, "padded reliable session rejects unpadded decrypted payload");

    // Because onDecrypted threw before committing actor state, responder rolled back cleanly
    const afterSent = await relA.send("still-synced-after-unpadded-reject");
    const afterRecv = await relB.recv(afterSent.line);
    check(afterRecv.kind === "msg" && afterRecv.plaintext === "still-synced-after-unpadded-reject", "responder state rolled back atomically and decrypted next padded message");

    // Rekey preserves padding without double-padding
    const rq = await relA.requestRekey("task-rotation");
    const ro = await relB.recv(rq.line);
    const rc = await relA.recv(ro.outboundLines[0]);
    const rbCommit = await relB.recv(rc.outboundLines[0]);
    await relA.recv(rbCommit.outboundLines[0]);
    const postRekey = await relA.send("post-rekey-padded");
    const postRekeyCt = Buffer.from(postRekey.envelope.frame.ciphertext, "base64").length;
    const postRekeyRecv = await relB.recv(postRekey.line);
    check(postRekeyCt === 512 && postRekeyRecv.plaintext === "post-rekey-padded", "rekeyed epoch maintains 512-byte padding without double-padding");
  }

  // -------------------------------------------------------------------------
  // 3. Post-verification / pre-execution policy gate in live MCP bridge
  // -------------------------------------------------------------------------
  section("3. Post-verification / pre-execution policy gate in MCP bridge");
  {
    const { alice, bob, aliceFp, bobFp } = makePollinatedPair();
    const auditLog = join(dir, "bridge-audit.jsonl");

    const resp = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: aliceFp });
    const init = createInitiatorBridgeSession({ flower: alice, invite: resp.invite, expectPeerFingerprint: bobFp });
    const relA = createReliableSession({ actor: init.actor, role: "initiator", flower: alice, expectPeerFingerprint: bobFp, padBucket: 512 });
    const relB = createReliableSession({ actor: resp.actor, role: "responder", flower: bob, expectPeerFingerprint: aliceFp, padBucket: 512 });

    const policy = createMcpPolicy({
      v: 1,
      default: "deny",
      peers: {
        [aliceFp]: {
          label: "alice-agent",
          methods: [
            ...MCP_HANDSHAKE_METHODS,
            "tools/list",
            "tools/call",
            "resources/read",
            "prompts/get",
          ],
          tools: ["echo", "add"],
          denyTools: ["delete_file"],
          resources: ["file:///workspace/public/*"],
          prompts: ["summarize"],
        },
      },
    });

    const wireAtoB = new PassThrough();
    const wireBtoA = new PassThrough();
    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    const hostReader = makeLineReader(hostOut);
    const decisions = [];

    const hostBridge = startReliableHostBridge({
      reliable: relA,
      hostIn,
      hostOut,
      transportIn: wireBtoA,
      transportOut: wireAtoB,
      reconnectable: false,
      stderr: new PassThrough(),
    });
    const respBridge = startReliableResponderBridge({
      reliable: relB,
      command: process.execPath,
      args: [MOCK_MCP, "--audit-log", auditLog],
      transportIn: wireAtoB,
      transportOut: wireBtoA,
      reconnectable: false,
      policy,
      peerFingerprint: aliceFp,
      onPolicyDecision: (d) => decisions.push(d),
      stderr: new PassThrough(),
    });

    const rpc = async (obj) => {
      hostIn.write(JSON.stringify(obj) + "\n");
      return JSON.parse(await hostReader.next());
    };

    const initRes = await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "alice" } } });
    check(initRes.id === 1 && initRes.result?.serverInfo?.name === "mock-mcp-server", "allowed initialize succeeded");

    const echoRes = await rpc({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo", arguments: { text: "allowed-msg" } } });
    check(echoRes.id === 2 && echoRes.result?.content?.[0]?.text === "allowed-msg", "allowed tool (echo) executed");

    const pubRes = await rpc({ jsonrpc: "2.0", id: 3, method: "resources/read", params: { uri: "file:///workspace/public/readme.txt" } });
    check(pubRes.id === 3 && pubRes.result?.contents?.[0]?.text === "contents-of:file:///workspace/public/readme.txt", "allowed resource URI read succeeded");

    // Denied calls: must return -32003 and NEVER reach mock-mcp-server
    const delRes = await rpc({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "delete_file", arguments: { path: "/etc/important" } } });
    check(delRes.id === 4 && delRes.error?.code === POLICY_DENIED_CODE && delRes.error?.data?.code === "KF_POLICY_DENIED", "denied tool (delete_file) returned JSON-RPC -32003");

    const unlistedRes = await rpc({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "big_blob", arguments: { size: 128 } } });
    check(unlistedRes.id === 5 && unlistedRes.error?.code === POLICY_DENIED_CODE, "unlisted tool (big_blob) denied by default");

    const secretRes = await rpc({ jsonrpc: "2.0", id: 6, method: "resources/read", params: { uri: "file:///workspace/secrets/prod.env" } });
    check(secretRes.id === 6 && secretRes.error?.code === POLICY_DENIED_CODE, "unauthorized resource URI denied");

    const travRes = await rpc({ jsonrpc: "2.0", id: 7, method: "resources/read", params: { uri: "file:///workspace/public/../secrets/prod.env" } });
    check(travRes.id === 7 && travRes.error?.code === POLICY_DENIED_CODE, "path-traversal resource URI denied");

    const promptRes = await rpc({ jsonrpc: "2.0", id: 8, method: "prompts/get", params: { name: "admin_override" } });
    check(promptRes.id === 8 && promptRes.error?.code === POLICY_DENIED_CODE, "unauthorized prompt denied");

    // Denied notification: dropped silently (no server_pong emitted)
    hostIn.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/client_ping", params: { token: "blocked" } }) + "\n");

    // Follow-up allowed call proves tunnel stays healthy and no server_pong leaked ahead of id 9
    const addRes = await rpc({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "add", arguments: { a: 20, b: 22 } } });
    check(addRes.id === 9 && addRes.result?.sum === 42, "tunnel remains healthy after denials (add=42, denied notification suppressed)");

    await hostBridge.shutdown();
    await respBridge.shutdown();
    const [hostMetrics, respMetrics] = await Promise.all([hostBridge.done, respBridge.done]);
    check(hostMetrics.framesSent >= 9 && respMetrics.policyDenials === 6, `responder recorded 6 policy denials (got ${respMetrics.policyDenials})`);

    // Pre-execution guarantee: verify the child MCP server audit log has ZERO denied operations
    const executed = readFileSync(auditLog, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const executedTools = executed.filter((e) => e.kind === "tool").map((e) => e.name);
    const executedResources = executed.filter((e) => e.kind === "resource").map((e) => e.uri);
    const executedPrompts = executed.filter((e) => e.kind === "prompt").map((e) => e.name);
    const executedNotifs = executed.filter((e) => e.kind === "notification").map((e) => e.method);
    check(
      executedTools.join(",") === "echo,add"
      && executedResources.join(",") === "file:///workspace/public/readme.txt"
      && executedPrompts.length === 0
      && executedNotifs.length === 0,
      "pre-execution proof: mock MCP server NEVER saw any denied tool, resource, prompt, or notification"
    );
  }

  // -------------------------------------------------------------------------
  // 4. Task/tenant epoch rotation & session retirement (`kf grow`)
  // -------------------------------------------------------------------------
  section("4. Task/tenant epoch isolation (`kf grow --task --tenant --retire-session`)");
  {
    // Library-level randomness guarantee on makeEpochTap
    const t1 = makeEpochTap({ tenant: "acme", task: "task-1" });
    const t2 = makeEpochTap({ tenant: "acme", task: "task-1" });
    check(!t1.equals(t2) && t1.length > 32, "makeEpochTap mixes 32B fresh CSPRNG entropy with task/tenant label");

    // Library rotateTaskEpoch test
    const f = plant({ label: "worker" });
    const dummySess = join(dir, "lib-task-a.session");
    const dummyCkpt = `${dummySess}.ckpt`;
    writeFileSync(dummySess, "escrowed-session-data", { mode: 0o600 });
    writeFileSync(dummyCkpt, "escrowed-checkpoint-data", { mode: 0o600 });
    const rot = rotateTaskEpoch(f, {
      generations: 2,
      tenant: "tenant-b",
      task: "invoice-run",
      retireSessions: [dummySess],
    });
    check(rot.fromGeneration === 0 && rot.toGeneration === 2, "rotateTaskEpoch advances flower generations");
    check(!existsSync(dummySess) && !existsSync(dummyCkpt) && rot.retiredFiles.length === 2, "rotateTaskEpoch scrubs and removes retired session + checkpoint files");

    // CLI end-to-end task/tenant epoch isolation
    const agentFlower = join(dir, "agent.flower");
    const taskAPlain = join(dir, "task-a.txt");
    const taskASealed = join(dir, "task-a.txt.kf");
    const durableSealed = join(dir, "durable.txt.kf");
    const taskBPlain = join(dir, "task-b.txt");
    const taskBSealed = join(dir, "task-b.txt.kf");
    const taskBOut = join(dir, "task-b.out");
    const durableOut = join(dir, "durable.out");
    const taskASess = join(dir, "task-a.session");
    const taskACkpt = `${taskASess}.ckpt`;

    writeFileSync(taskAPlain, "tenant-a confidential artifact\n");
    writeFileSync(taskBPlain, "tenant-b new artifact\n");
    writeFileSync(taskASess, "task-a-session-blob", { mode: 0o600 });
    writeFileSync(taskACkpt, "task-a-ckpt-blob", { mode: 0o600 });

    check(kfSync(["plant", "--label", "agent-worker", "-f", agentFlower]).status === 0, "plant agent flower");
    check(kfSync(["encrypt", "--epoch", taskAPlain, "-o", taskASealed, "-f", agentFlower]).status === 0, "seal Task A ephemeral artifact under --epoch before rotation");
    check(kfSync(["encrypt", taskAPlain, "-o", durableSealed, "-f", agentFlower]).status === 0, "seal durable artifact under stable storage key (L2)");

    const growRes = kfSync([
      "grow", "--tenant", "tenant-b", "--task", "task-b",
      "--retire-session", taskASess, "-f", agentFlower,
    ]);
    check(
      growRes.status === 0 && /tenant=tenant-b, task=task-b/.test(growRes.stdout) && /retired 2 session file/.test(growRes.stdout),
      "kf grow rotates epoch with --tenant/--task and retires Task A session files"
    );
    check(!existsSync(taskASess) && !existsSync(taskACkpt), "retired Task A session and checkpoint files removed from disk");

    const openA = kfSync(["decrypt", taskASealed, "-o", join(dir, "task-a.out"), "-f", agentFlower]);
    check(openA.status === 1 && /forward secrecy/.test(openA.stderr), "Task A --epoch .kf artifact is permanently unrecoverable after epoch rotation");

    const openDurable = kfSync(["decrypt", durableSealed, "-o", durableOut, "-f", agentFlower]);
    check(openDurable.status === 0 && readFileSync(durableOut, "utf8") === "tenant-a confidential artifact\n", "durable storage-key .kf artifact survives epoch rotation (L2)");

    check(kfSync(["encrypt", "--epoch", taskBPlain, "-o", taskBSealed, "-f", agentFlower]).status === 0, "seal Task B artifact under rotated epoch");
    const openB = kfSync(["decrypt", taskBSealed, "-o", taskBOut, "-f", agentFlower]);
    check(openB.status === 0 && readFileSync(taskBOut, "utf8") === "tenant-b new artifact\n", "Task B artifact decrypts cleanly under rotated epoch");
  }

  // -------------------------------------------------------------------------
  // 5. Two-process CLI E2E: kf mcp serve --policy --pad-bucket <-> kf mcp connect
  // -------------------------------------------------------------------------
  section("5. Two-process CLI E2E: kf mcp --policy --expect --pad-bucket 512");
  {
    const aliceF = join(dir, "cli-alice.flower");
    const bobF = join(dir, "cli-bob.flower");
    const aliceP = join(dir, "cli-alice.pollen.json");
    const bobP = join(dir, "cli-bob.pollen.json");
    const invite = join(dir, "cli-bob.invite.json");
    const aliceS = join(dir, "cli-alice.session");
    const bobS = join(dir, "cli-bob.session");
    const policyPath = join(dir, "cli-policy.json");
    const auditLog = join(dir, "cli-audit.jsonl");

    check(kfSync(["plant", "--label", "cli-alice", "-f", aliceF]).status === 0, "plant CLI Alice");
    check(kfSync(["plant", "--label", "cli-bob", "-f", bobF]).status === 0, "plant CLI Bob");
    kfSync(["pollen", "-o", aliceP, "-f", aliceF]);
    kfSync(["pollen", "-o", bobP, "-f", bobF]);
    const aliceFp = kfSync(["info", "-f", aliceF]).stdout.match(/identity:\s+([0-9a-f ]+)/i)[1].trim();
    const bobFp = kfSync(["info", "-f", bobF]).stdout.match(/identity:\s+([0-9a-f ]+)/i)[1].trim();
    check(kfSync(["pollinate", "--peer", bobP, "--expect", bobFp, "-f", aliceF]).status === 0, "CLI Alice pollinates pinned to Bob");
    check(kfSync(["pollinate", "--peer", aliceP, "--expect", aliceFp, "-f", bobF]).status === 0, "CLI Bob pollinates pinned to Alice");

    writeFileSync(policyPath, JSON.stringify({
      v: 1,
      default: "deny",
      peers: {
        [aliceFp]: {
          label: "cli-alice",
          methods: ["initialize", "tools/call", "resources/read"],
          tools: ["echo", "add"],
          denyTools: ["delete_file"],
          resources: ["file:///workspace/public/*"],
        },
      },
    }, null, 2));

    // Fail-closed CLI check: --policy without --expect MUST refuse to start
    const noExpect = kfSync([
      "mcp", "serve", "--listen", "tcp://127.0.0.1:0",
      "-f", bobF, "-s", bobS, "--policy", policyPath,
      "--", process.execPath, MOCK_MCP,
    ]);
    check(noExpect.status === 1 && /--policy requires --expect/.test(noExpect.stderr), "kf mcp serve --policy without --expect fails closed");

    const srv = kfSpawn([
      "mcp", "serve",
      "--listen", "tcp://127.0.0.1:0",
      "-f", bobF, "-s", bobS,
      "--invite", invite,
      "--expect", aliceFp,
      "--policy", policyPath,
      "--pad-bucket", "512",
      "--no-reconnect",
      "--", process.execPath, MOCK_MCP, "--audit-log", auditLog,
    ]);
    const listenMatch = await srv.waitStderr(/listening on (tcp:\/\/[^\s]+)/);
    const endpoint = listenMatch[1];
    check(/pad-bucket=512/.test(srv.stderr()) && /policy=deny-by-default/.test(srv.stderr()), "kf mcp serve logs active policy & pad-bucket=512 on stderr");

    const cli = kfSpawn([
      "mcp", "connect",
      "--connect", endpoint,
      "-f", aliceF, "-s", aliceS,
      "--invite", invite,
      "--expect", bobFp,
      "--pad-bucket", "512",
      "--no-reconnect",
    ]);
    await cli.waitStderr(/connected to tcp:\/\//);
    const reader = makeLineReader(cli.child.stdout);

    const callCli = async (obj) => {
      cli.child.stdin.write(JSON.stringify(obj) + "\n");
      return JSON.parse(await reader.next());
    };

    const r1 = await callCli({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "cli-alice" } } });
    check(r1.id === 1 && r1.result?.serverInfo?.name === "mock-mcp-server", "two-process initialize succeeded under policy + pad-bucket=512");

    const r2 = await callCli({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo", arguments: { text: "ok" } } });
    check(r2.id === 2 && r2.result?.content?.[0]?.text === "ok", "two-process allowed tool (echo) succeeded");

    const r3 = await callCli({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "delete_file", arguments: { path: "/etc/passwd" } } });
    check(r3.id === 3 && r3.error?.code === POLICY_DENIED_CODE, "two-process denied tool (delete_file) blocked with -32003");

    const r4 = await callCli({ jsonrpc: "2.0", id: 4, method: "resources/read", params: { uri: "file:///workspace/public/../secrets/prod.env" } });
    check(r4.id === 4 && r4.error?.code === POLICY_DENIED_CODE, "two-process resource traversal blocked with -32003");

    const r5 = await callCli({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "add", arguments: { a: 7, b: 8 } } });
    check(r5.id === 5 && r5.result?.sum === 15, "two-process follow-up allowed tool (add=15) succeeded");

    cli.child.stdin.end();
    const [cliExit, srvExit] = await Promise.all([cli.exit, srv.exit]);
    check(cliExit.code === 0 && srvExit.code === 0, `both processes exited cleanly (client=${cliExit.code}, server=${srvExit.code})`);

    const executed = readFileSync(auditLog, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const toolNames = executed.filter((e) => e.kind === "tool").map((e) => e.name);
    const resUris = executed.filter((e) => e.kind === "resource").map((e) => e.uri);
    check(toolNames.join(",") === "echo,add" && resUris.length === 0, "two-process pre-execution proof: zero denied tools or traversal resources reached MCP server");
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\nDone. ${pass} passed, ${fail} failed.`);
