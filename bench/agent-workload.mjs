// KEYflower Efficacy Harness - Pillar 4: Multi-Agent Garden & Pollination Telemetry Workload.
//
// Simulates a 3-plot agent garden (`coordinator`, `worker`, `auditor` in a ring)
// running live ticks and L3 peer migrations concurrently alongside an encrypted
// MCP workload between `coordinator` and `auditor`, then retires `worker` mid-flight
// and verifies sibling plots continue migrating and serving MCP requests with 0
// collateral failures.
//
// Zero external dependencies; zero node:crypto imports.

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";

import { plant, pollen, pollinate, identityFingerprint } from "../keyflower.mjs";
import { Garden } from "../garden.mjs";
import {
  createResponderBridgeSession,
  createInitiatorBridgeSession,
  startReliableHostBridge,
  startReliableResponderBridge,
} from "../tunnel/mcp-bridge.mjs";
import { createReliableSession } from "../tunnel/reliable-frame.mjs";
import { nowNs, elapsedMs, summarize } from "./stats.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const MOCK_SERVER = join(ROOT, "test", "fixtures", "mock-mcp-server.mjs");

function createMcpClient(inStream, outStream) {
  const pending = new Map();
  let notifications = 0;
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
    } else if (msg.method) {
      notifications++;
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
    getNotifications: () => notifications,
    close() {
      rl.close();
      inStream.end();
    },
  };
}

export async function runAgentWorkload({ quick = false } = {}) {
  const assertions = [];
  const assert = (cond, msg) => assertions.push({ ok: Boolean(cond), msg });

  // 1. Stand up a 3-plot ring garden (`coordinator`, `worker`, `auditor`)
  const coordF = plant({ label: "coordinator" });
  const workerF = plant({ label: "worker" });
  const auditorF = plant({ label: "auditor" });

  // Pollinate coordinator <-> auditor separately for the live MCP tunnel
  const mcpCoord = plant({ label: "mcp-coordinator" });
  const mcpAuditor = plant({ label: "mcp-auditor" });
  const pC = pollen(mcpCoord);
  const pA = pollen(mcpAuditor);
  const coordFp = identityFingerprint(mcpCoord);
  const auditorFp = identityFingerprint(mcpAuditor);
  pollinate(mcpCoord, pC, pA, { expectPeerFingerprint: auditorFp });
  pollinate(mcpAuditor, pA, pC, { expectPeerFingerprint: coordFp });

  const garden = Garden.fromFlowers(
    [
      { name: "coordinator", flower: coordF },
      { name: "worker", flower: workerF },
      { name: "auditor", flower: auditorF },
    ],
    {
      name: "agent-mesh",
      topology: "ring",
      intervalMs: 60_000,
      migrateMs: 60_000,
    },
  );

  // Operational pollination/migration telemetry collector (non-secret events only)
  let ticks = 0;
  let migrationsSent = 0;
  let migrationsReceived = 0;
  let migrationsRejected = 0;
  let postRetireSiblingMigrations = 0;
  let retired = false;

  garden.on("tick", () => { ticks++; });
  garden.on("migration-sent", () => { migrationsSent++; });
  garden.on("migrated", () => {
    migrationsReceived++;
    if (retired) postRetireSiblingMigrations++;
  });
  garden.on("rejected", () => { migrationsRejected++; });

  const respSess = createResponderBridgeSession({ flower: mcpAuditor, expectPeerFingerprint: coordFp });
  const initSess = createInitiatorBridgeSession({
    flower: mcpCoord,
    invite: respSess.invite,
    expectPeerFingerprint: auditorFp,
  });
  const relCoord = createReliableSession({
    actor: initSess.actor,
    role: "initiator",
    flower: mcpCoord,
    expectPeerFingerprint: auditorFp,
  });
  const relAuditor = createReliableSession({
    actor: respSess.actor,
    role: "responder",
    flower: mcpAuditor,
    expectPeerFingerprint: coordFp,
  });

  const hostIn = new PassThrough();
  const hostOut = new PassThrough();
  const c2s = new PassThrough();
  const s2c = new PassThrough();

  const hostBridge = startReliableHostBridge({
    reliable: relCoord,
    hostIn,
    hostOut,
    transportIn: s2c,
    transportOut: c2s,
    stderr: null,
  });
  const respBridge = startReliableResponderBridge({
    reliable: relAuditor,
    command: process.execPath,
    args: [MOCK_SERVER],
    transportIn: c2s,
    transportOut: s2c,
    stderr: null,
  });

  const client = createMcpClient(hostIn, hostOut);
  const rpcSamples = [];
  let mcpCompleted = 0;
  const rounds = quick ? 6 : 16;
  const mcpTotal = rounds * 3 + 2; // initialize + tools/list + 3 tool calls per round
  let retireMs = 0;

  const tStart = nowNs();
  try {
    const tInit = nowNs();
    const initRes = await client.request("initialize", { clientInfo: { name: "coordinator" } });
    rpcSamples.push(elapsedMs(tInit));
    if (initRes?.protocolVersion) mcpCompleted++;

    const tList = nowNs();
    const listRes = await client.request("tools/list");
    rpcSamples.push(elapsedMs(tList));
    if (Array.isArray(listRes?.tools) && listRes.tools.length >= 4) mcpCompleted++;

    const retireAtRound = Math.floor(rounds / 2);

    for (let r = 0; r < rounds; r++) {
      // Interleave live garden ticks and L3 peer migrations with concurrent MCP tool bursts
      garden.tickAll();
      garden.stepMigrations();
      await new Promise((res) => setImmediate(res));

      const tBurst = nowNs();
      const [echoRes, addRes, notifRes] = await Promise.all([
        client.request("tools/call", { name: "echo", arguments: { text: `round-${r}` } }),
        client.request("tools/call", { name: "add", arguments: { a: r, b: 100 } }),
        client.request("tools/call", { name: "emit_notifications", arguments: { count: 2, token: `t-${r}` } }),
      ]);
      const burstEach = elapsedMs(tBurst) / 3;
      rpcSamples.push(burstEach, burstEach, burstEach);

      if (echoRes?.content?.[0]?.text === `round-${r}`) mcpCompleted++;
      if (addRes?.sum === r + 100) mcpCompleted++;
      if (notifRes?.emitted === 2) mcpCompleted++;

      // Retire `worker` mid-flight and confirm remaining plots keep operating cleanly
      if (r === retireAtRound) {
        const tRet = nowNs();
        const summary = garden.retirePlot("worker");
        retireMs = elapsedMs(tRet);
        retired = true;
        assert(
          summary.removedLinks.length === 2 && garden.size === 2 && garden.linkCount === 1,
          `mid-flight retirement of worker removed 2 ring edges and preserved coordinator--auditor link`,
        );
      }
    }

    // Final migration turns after loop so post-retire turns advance both sides
    garden.stepMigrations();
    await new Promise((res) => setImmediate(res));
    garden.stepMigrations();
    await new Promise((res) => setImmediate(res));
  } finally {
    const elapsedSec = elapsedMs(tStart) / 1000;
    client.close();
    hostBridge.stop();
    respBridge.stop();
    garden.stop();
    await Promise.allSettled([hostBridge.done, respBridge.done, relCoord.actor.close(), relAuditor.actor.close()]);

    const mcpLatency = summarize(rpcSamples);
    const migrationsPerSec = elapsedSec > 0 ? migrationsReceived / elapsedSec : 0;

    assert(mcpCompleted === mcpTotal, `concurrent MCP workload parity: ${mcpCompleted}/${mcpTotal} calls verified`);
    assert(client.getNotifications() >= rounds * 2, `bidirectional MCP notifications received (${client.getNotifications()})`);
    assert(migrationsReceived >= 6 && migrationsRejected === 0, `garden pollination/migration health: ${migrationsReceived} completed, ${migrationsRejected} rejected`);
    assert(postRetireSiblingMigrations >= 2, `sibling plots completed ${postRetireSiblingMigrations} post-retire migration(s)`);

    return {
      plots: 3,
      topology: "ring",
      edges: 3,
      ticks,
      migrationsSent,
      migrationsReceived,
      migrationsRejected,
      migrationsPerSec,
      mcpTotal,
      mcpCompleted,
      notificationsReceived: client.getNotifications(),
      mcpLatency,
      retiredPlot: "worker",
      retireMs,
      postRetireSiblingMigrations,
      assertions,
    };
  }
}
