// KEYflower Efficacy Harness - Pillar 1: Crypto Primitive & MCP Transport Overhead.
//
// Measures:
//   1A. Suite v2 primitive & lifecycle latency (plant, pollinate, PBKDF2 backup/restore,
//       same-chain vs. KEM-step vs. --hybrid ratchet steps, kf2ckpt vs. sealSession,
//       ID1/ID3/ID4 identity ops).
//   1B. End-to-end MCP JSON-RPC latency, throughput, and wire overhead comparing:
//       plaintext stdio baseline vs. pure v2 ratchet vs. --hybrid vs. --pad-bucket 4096.
//
// Zero external dependencies; zero node:crypto imports (all crypto via suite/modules).

import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";

import { plant, pollen, pollinate, backup, restore, identityFingerprint } from "../keyflower.mjs";
import {
  responderPrekey, prekeyBundle, initInitiator, initResponder,
  ratchetEncrypt, ratchetDecrypt,
} from "../ratchet.mjs";
import { sealSession } from "../session.mjs";
import { createCheckpointContext, sealCheckpoint } from "../src/tunnel-session.mjs";
import {
  exportIdentityCard, verifyIdentityCard,
  signArtifact, verifyArtifact,
  createChallenge, proveChallenge, verifyChallengeProof,
} from "../identity.mjs";
import {
  createResponderBridgeSession,
  createInitiatorBridgeSession,
  createReliableSession,
  startReliableHostBridge,
  startReliableResponderBridge,
} from "../tunnel/mcp-bridge.mjs";
import {
  measureSync, measureAsync, nowNs, elapsedMs, summarize, fmtBytes,
} from "./stats.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const MOCK_SERVER = join(ROOT, "test", "fixtures", "mock-mcp-server.mjs");

function makePollinatedPair() {
  const alice = plant({ label: "bench-alice" });
  const bob = plant({ label: "bench-bob" });
  const pA = pollen(alice);
  const pB = pollen(bob);
  pollinate(alice, pA, pB, { expectPeerFingerprint: identityFingerprint(bob) });
  pollinate(bob, pB, pA, { expectPeerFingerprint: identityFingerprint(alice) });
  return { alice, bob };
}

function createMcpClient(inStream, outStream) {
  const pending = new Map();
  let nextId = 1;
  const rl = createInterface({ input: outStream, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    const msg = JSON.parse(trimmed);
    if (msg.id !== undefined && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(msg.error.message || "RPC error"));
      else resolve(msg.result);
    }
  });
  return {
    request(method, params = {}) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        inStream.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      });
    },
    close() {
      rl.close();
      inStream.end();
    },
  };
}

// Counting pass-through that records total wire bytes and checks for leaked markers.
function makeWireTap(secretMarker) {
  let bytes = 0;
  let leaked = false;
  const stream = new PassThrough();
  const origWrite = stream.write.bind(stream);
  stream.write = (chunk, enc, cb) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, typeof enc === "string" ? enc : "utf8");
    bytes += buf.length;
    if (secretMarker && buf.includes(secretMarker)) leaked = true;
    return origWrite(chunk, enc, cb);
  };
  return {
    stream,
    getBytes: () => bytes,
    resetBytes: () => { bytes = 0; },
    isLeaked: () => leaked,
  };
}

async function runPlaintextMcp(workloads) {
  const child = spawn(process.execPath, [MOCK_SERVER], { stdio: ["pipe", "pipe", "pipe"] });
  child.stderr.resume();
  const client = createMcpClient(child.stdin, child.stdout);
  const results = [];
  try {
    await client.request("initialize", { clientInfo: { name: "bench-plain" } });
    for (const w of workloads) {
      let wireBytes = 0;
      const onData = (buf) => { wireBytes += buf.length; };
      child.stdout.on("data", onData);
      const runCall = async (i) => {
        const reqBytes = Buffer.byteLength(JSON.stringify(w.params(i))) + 64;
        wireBytes += reqBytes;
        const res = await client.request("tools/call", w.params(i));
        w.verify(res, i);
      };
      const stats = await measureAsync(runCall, w.iters, w.warmup);
      child.stdout.off("data", onData);
      results.push({
        profile: "plaintext stdio",
        payloadLabel: w.label,
        stats,
        avgWireBytes: wireBytes / (w.iters + w.warmup),
        overheadFactor: null,
        leaked: false,
      });
    }
  } finally {
    client.close();
    child.kill("SIGTERM");
    await new Promise((res) => child.once("exit", res));
  }
  return results;
}

async function runEncryptedMcp({ profile, hybrid = false, padBucket = 0 }, workloads, workDir) {
  const { alice, bob } = makePollinatedPair();
  const secretMarker = Buffer.from("KF-SECRET-MARKER-99421");
  const resp = createResponderBridgeSession({
    flower: bob,
    expectPeerFingerprint: identityFingerprint(alice),
    hybrid,
    checkpointFile: join(workDir, `${profile.replace(/[^a-z0-9]/gi, "_")}-bob.ckpt`),
    passphrase: "bench-passphrase",
    checkpointEvery: 1,
  });
  const init = createInitiatorBridgeSession({
    flower: alice,
    invite: resp.invite,
    expectPeerFingerprint: identityFingerprint(bob),
    checkpointFile: join(workDir, `${profile.replace(/[^a-z0-9]/gi, "_")}-alice.ckpt`),
    passphrase: "bench-passphrase",
    checkpointEvery: 1,
  });

  const hostReliable = createReliableSession({
    actor: init.actor,
    role: "initiator",
    flower: alice,
    expectPeerFingerprint: identityFingerprint(bob),
    hybrid,
    padBucket,
  });
  const respReliable = createReliableSession({
    actor: resp.actor,
    role: "responder",
    flower: bob,
    expectPeerFingerprint: identityFingerprint(alice),
    hybrid,
    padBucket,
  });

  const hostIn = new PassThrough();
  const hostOut = new PassThrough();
  const c2s = makeWireTap(secretMarker);
  const s2c = makeWireTap(secretMarker);

  const hostBridge = startReliableHostBridge({
    reliable: hostReliable,
    hostIn,
    hostOut,
    transportIn: s2c.stream,
    transportOut: c2s.stream,
    padBucket,
    stderr: null,
  });
  const respBridge = startReliableResponderBridge({
    reliable: respReliable,
    command: process.execPath,
    args: [MOCK_SERVER],
    transportIn: c2s.stream,
    transportOut: s2c.stream,
    padBucket,
    stderr: null,
  });

  const client = createMcpClient(hostIn, hostOut);
  const results = [];
  try {
    await client.request("initialize", { clientInfo: { name: `bench-${profile}` } });
    // One confidential canary call to prove secretMarker never appears on wire.
    const canary = await client.request("tools/call", {
      name: "echo",
      arguments: { text: secretMarker.toString("utf8") },
    });
    if (canary?.content?.[0]?.text !== secretMarker.toString("utf8")) {
      throw new Error(`${profile}: canary echo mismatch`);
    }

    for (const w of workloads) {
      c2s.resetBytes();
      s2c.resetBytes();
      const runCall = async (i) => {
        const res = await client.request("tools/call", w.params(i));
        w.verify(res, i);
      };
      const stats = await measureAsync(runCall, w.iters, w.warmup);
      const totalWire = c2s.getBytes() + s2c.getBytes();
      results.push({
        profile,
        payloadLabel: w.label,
        stats,
        avgWireBytes: totalWire / (w.iters + w.warmup),
        overheadFactor: null,
        leaked: c2s.isLeaked() || s2c.isLeaked(),
      });
    }
  } finally {
    client.close();
    hostBridge.stop();
    respBridge.stop();
    await Promise.allSettled([hostBridge.done, respBridge.done]);
    await Promise.allSettled([hostReliable.actor.close(), respReliable.actor.close()]);
  }
  return results;
}

export async function runCryptoOverhead({ quick = false } = {}) {
  const assertions = [];
  const assert = (cond, msg) => assertions.push({ ok: Boolean(cond), msg });
  const workDir = mkdtempSync(join(tmpdir(), "kf-bench-crypto-"));

  try {
    const primitives = [];

    // 1. plant()
    const plantStats = measureSync(() => plant({ label: "bench" }), quick ? 5 : 15, 1);
    primitives.push({ name: "plant (suite v2: genome + ML-DSA-87 + L2 keyring)", stats: plantStats, notes: "cold keyfile creation" });

    // 2. pollen + pollinate (mutual ML-DSA-87 sign/verify + shared root)
    const fA = plant({ label: "p-alice" });
    const fB = plant({ label: "p-bob" });
    const fpA = identityFingerprint(fA);
    const fpB = identityFingerprint(fB);
    let pollenBytes = 0;
    const pollStats = measureSync(() => {
      const a = plant({ label: "a" });
      const b = plant({ label: "b" });
      const pA = pollen(a);
      const pB = pollen(b);
      pollenBytes = Buffer.byteLength(JSON.stringify(pA));
      pollinate(a, pA, pB, { expectPeerFingerprint: identityFingerprint(b) });
      pollinate(b, pB, pA, { expectPeerFingerprint: identityFingerprint(a) });
    }, quick ? 3 : 8, 1);
    primitives.push({ name: "full pair bootstrap (2x plant + signed pollen + mutual pollinate)", stats: pollStats, notes: `pollen ~${fmtBytes(pollenBytes)}` });

    // 3. PBKDF2 backup / restore (cold unlock)
    let backupBlob = "";
    const bkStats = measureSync(() => {
      backupBlob = backup(fA, "bench-passphrase-v2");
    }, quick ? 2 : 5, 1);
    const rsStats = measureSync(() => {
      restore(backupBlob, "bench-passphrase-v2");
    }, quick ? 2 : 5, 1);
    primitives.push({ name: "backup (PBKDF2-SHA384 600k + AES-256-GCM)", stats: bkStats, notes: `blob ${fmtBytes(Buffer.byteLength(backupBlob))}` });
    primitives.push({ name: "restore (PBKDF2-SHA384 600k + AES-256-GCM)", stats: rsStats, notes: "cold keyfile unlock" });

    // 4. Ratchet: same-chain vs. direction-change KEM vs. --hybrid
    const { alice, bob } = makePollinatedPair();
    const bobPre = responderPrekey(2, { hybrid: false });
    const bobBundle = prekeyBundle(bob.identity, bobPre, 2, { hybrid: false });
    const stA = initInitiator(alice.rootKey, bobBundle, { suite: 2, peerIdentity: bob.identity.pub });
    const stB = initResponder(bob.rootKey, bobPre, { suite: 2 });

    const payload1k = "X".repeat(1024);
    let sameChainWireBytes = 0;
    const sameChainStats = measureSync(() => {
      const w = ratchetEncrypt(stA, payload1k);
      sameChainWireBytes = Buffer.byteLength(JSON.stringify(w));
      const pt = ratchetDecrypt(stB, w);
      if (pt !== payload1k) throw new Error("ratchet same-chain mismatch");
    }, quick ? 40 : 200, 5);
    primitives.push({
      name: "ratchet encrypt+decrypt (same chain, 1 KiB)",
      stats: sameChainStats,
      notes: `wire ${fmtBytes(sameChainWireBytes)}`,
    });

    let kemStepWireBytes = 0;
    const kemStepStats = measureSync(() => {
      const w1 = ratchetEncrypt(stA, payload1k);
      kemStepWireBytes = Buffer.byteLength(JSON.stringify(w1));
      ratchetDecrypt(stB, w1);
      const w2 = ratchetEncrypt(stB, payload1k);
      ratchetDecrypt(stA, w2);
    }, quick ? 20 : 80, 3);
    primitives.push({
      name: "ratchet full round-trip (2x ML-KEM-1024 direction steps, 1 KiB)",
      stats: kemStepStats,
      notes: `wire ${fmtBytes(kemStepWireBytes)}`,
    });

    // Hybrid (--hybrid: ML-KEM-1024 + X25519)
    const bobPreH = responderPrekey(2, { hybrid: true });
    const bobBundleH = prekeyBundle(bob.identity, bobPreH, 2, { hybrid: true });
    const stAH = initInitiator(alice.rootKey, bobBundleH, { suite: 2, peerIdentity: bob.identity.pub });
    const stBH = initResponder(bob.rootKey, bobPreH, { suite: 2 });
    let hybridWireBytes = 0;
    const hybridStats = measureSync(() => {
      const w1 = ratchetEncrypt(stAH, payload1k);
      hybridWireBytes = Buffer.byteLength(JSON.stringify(w1));
      ratchetDecrypt(stBH, w1);
      const w2 = ratchetEncrypt(stBH, payload1k);
      ratchetDecrypt(stAH, w2);
    }, quick ? 20 : 80, 3);
    primitives.push({
      name: "ratchet full round-trip (--hybrid ML-KEM-1024 + X25519, 1 KiB)",
      stats: hybridStats,
      notes: `wire ${fmtBytes(hybridWireBytes)} (+${hybridWireBytes - kemStepWireBytes} B)`,
    });

    // 5. Fast kf2ckpt checkpoint vs. sealSession PBKDF2
    const ckptCtx = createCheckpointContext(2, "bench-passphrase");
    let ckptBytes = 0;
    const ckptStats = measureSync(() => {
      const blob = sealCheckpoint(ckptCtx, stA, { epoch: 0, unacked: [] });
      ckptBytes = Buffer.byteLength(blob);
    }, quick ? 40 : 200, 5);
    const sealSessStats = measureSync(() => {
      sealSession(stA, "bench-passphrase");
    }, quick ? 2 : 5, 1);
    const ckptSpeedup = ckptStats.p50 > 0 ? sealSessStats.p50 / ckptStats.p50 : 0;
    primitives.push({
      name: "M1 fast checkpoint (sealCheckpoint kf2ckpt:)",
      stats: ckptStats,
      notes: `${fmtBytes(ckptBytes)}, ${ckptSpeedup.toFixed(0)}x faster than PBKDF2 sealSession`,
    });
    primitives.push({
      name: "cold session save (sealSession PBKDF2-SHA384)",
      stats: sealSessStats,
      notes: "cold start / clean shutdown only",
    });
    assert(ckptSpeedup >= 10, `M1 fast checkpoint is >=10x faster than PBKDF2 sealSession (${ckptSpeedup.toFixed(1)}x)`);

    // 6. ID1 / ID3 / ID4 identity ops
    const idCardStats = measureSync(() => {
      const card = exportIdentityCard(fA, { claims: { role: "agent" } });
      verifyIdentityCard(card, { expectFingerprint: fpA });
    }, quick ? 10 : 30, 2);
    primitives.push({ name: "ID1 card export + verify (ML-DSA-87)", stats: idCardStats, notes: "zero-secret public card" });

    const artifact64k = Buffer.alloc(64 * 1024, 0x4b);
    const idSignStats = measureSync(() => {
      const sig = signArtifact(fA, artifact64k, { context: "bench" });
      verifyArtifact(sig, artifact64k, { expectedContext: "bench", expectFingerprint: fpA });
    }, quick ? 10 : 30, 2);
    primitives.push({ name: "ID3 detached sign + verify (64 KiB, SHA-384 + ML-DSA-87)", stats: idSignStats, notes: "streaming-compatible" });

    const idProofStats = measureSync(() => {
      const ch = createChallenge({ audience: "bench://verifier", ttlSec: 60 });
      const pr = proveChallenge(fA, ch, { expectAudience: "bench://verifier" });
      verifyChallengeProof(pr, { audience: "bench://verifier", challenge: ch, expectFingerprint: fpA });
    }, quick ? 10 : 30, 2);
    primitives.push({ name: "ID4 challenge + prove + verify (ML-DSA-87 PoP)", stats: idProofStats, notes: "single-use 32B nonce" });

    // Unused fpB guard (keep lint-clean)
    assert(fpA !== fpB, "bench flowers have distinct ML-DSA-87 fingerprints");

    // 1B. MCP Transport Comparison
    const workloads = [
      {
        label: "echo (~128 B)",
        iters: quick ? 20 : 80,
        warmup: 3,
        params: (i) => ({ name: "echo", arguments: { text: `msg-${i}-${"a".repeat(80)}` } }),
        verify: (res, i) => {
          if (!res?.content?.[0]?.text?.startsWith(`msg-${i}-`)) throw new Error("echo parity failed");
        },
      },
      {
        label: "big_blob (16 KiB)",
        iters: quick ? 15 : 50,
        warmup: 2,
        params: (i) => ({ name: "big_blob", arguments: { size: 16384, fill: "K", seq: i } }),
        verify: (res, i) => {
          if (res?.size !== 16384 || res?.data?.length !== 16384 || res?.seq !== i) {
            throw new Error("16KiB big_blob parity failed");
          }
        },
      },
      {
        label: "big_blob (64 KiB)",
        iters: quick ? 8 : 25,
        warmup: 2,
        params: (i) => ({ name: "big_blob", arguments: { size: 65536, fill: "Q", seq: i } }),
        verify: (res, i) => {
          if (res?.size !== 65536 || res?.data?.length !== 65536 || res?.seq !== i) {
            throw new Error("64KiB big_blob parity failed");
          }
        },
      },
    ];

    const plainRows = await runPlaintextMcp(workloads);
    const v2Rows = await runEncryptedMcp({ profile: "kf mcp (ML-KEM-1024)" }, workloads, workDir);
    const hybridRows = await runEncryptedMcp({ profile: "kf mcp (--hybrid)", hybrid: true }, workloads, workDir);
    const padRows = await runEncryptedMcp({ profile: "kf mcp (--pad-bucket 4096)", padBucket: 4096 }, workloads, workDir);

    const plainByLabel = new Map(plainRows.map((r) => [r.payloadLabel, r]));
    const mcpModes = [...plainRows, ...v2Rows, ...hybridRows, ...padRows].map((row) => {
      if (row.profile === "plaintext stdio") return row;
      const base = plainByLabel.get(row.payloadLabel);
      const overheadFactor = base && base.stats.p50 > 0 ? row.stats.p50 / base.stats.p50 : null;
      return { ...row, overheadFactor };
    });

    for (const row of [...v2Rows, ...hybridRows, ...padRows]) {
      assert(!row.leaked, `${row.profile} (${row.payloadLabel}) leaked zero plaintext markers on wire`);
      assert(row.stats.n > 0 && row.stats.opsPerSec > 0, `${row.profile} (${row.payloadLabel}) completed ${row.stats.n} parity-verified RPCs`);
    }

    // Verify padding actually increased small-payload wire size as designed
    const v2Small = v2Rows.find((r) => r.payloadLabel === "echo (~128 B)");
    const padSmall = padRows.find((r) => r.payloadLabel === "echo (~128 B)");
    assert(
      padSmall.avgWireBytes > v2Small.avgWireBytes + 3000,
      `--pad-bucket 4096 expands small echo frames to bucket boundary (${fmtBytes(v2Small.avgWireBytes)} -> ${fmtBytes(padSmall.avgWireBytes)})`,
    );

    return {
      primitives,
      mcpModes,
      ckptSpeedup,
      assertions,
    };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}
