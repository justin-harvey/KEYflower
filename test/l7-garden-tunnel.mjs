// KEYflower E2E test suite for Milestone L7 — Garden-backed MCP/Tunnel,
// per-plot multi-operator passphrases & automatic policy sync on retire.
//
// Run: node test/l7-garden-tunnel.mjs (also under KEYFLOWER_REQUIRE_CNSA2=1)

import "../src/guard.mjs";
import { spawn, spawnSync } from "node:child_process";
import {
  mkdtempSync, readFileSync, writeFileSync, statSync, existsSync, rmSync, mkdirSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { plant, pollen, identityFingerprint } from "../keyflower.mjs";
import { responderPrekey, prekeyBundle } from "../ratchet.mjs";
import {
  deriveGardenTunnelRoot,
  openGardenTunnelEndpoint,
  inspectGardenDir,
  inspectGardenPolicy,
} from "../garden.mjs";
import {
  POLICY_DENIED_CODE,
  MCP_HANDSHAKE_METHODS,
  loadLivePolicyFile,
  writePolicyDocument,
} from "../tunnel/mcp-policy.mjs";
import { writeAtomic } from "../src/fs.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
const MOCK_MCP = join(ROOT, "test", "fixtures", "mock-mcp-server.mjs");

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
const section = (t) => console.log(`\n${t}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tries = (fn) => { try { return fn(); } catch { return null; } };

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  delete env.KEYFLOWER_PASSPHRASE;
  delete env.KEYFLOWER_NEW_PASSPHRASE;
  for (const k of Object.keys(env)) {
    if (k.startsWith("KEYFLOWER_PLOT_PASSPHRASE_")) delete env[k];
  }
  return { ...env, ...extra };
}

function kfSync(args, envExtra = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    env: cleanEnv(envExtra),
  });
}

function kfSpawn(args, envExtra = {}) {
  const child = spawn(process.execPath, [CLI, ...args], {
    stdio: ["pipe", "pipe", "pipe"],
    env: cleanEnv(envExtra),
  });
  let stderrBuf = "";
  const stdoutLines = [];
  let outBuf = "";
  const lineWaiters = [];
  child.stdout.on("data", (d) => {
    outBuf += d.toString("utf8");
    let idx;
    while ((idx = outBuf.indexOf("\n")) !== -1) {
      const line = outBuf.slice(0, idx).replace(/\r$/, "");
      outBuf = outBuf.slice(idx + 1);
      if (lineWaiters.length > 0) lineWaiters.shift()(line);
      else stdoutLines.push(line);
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
        const tick = () => {
          const m = stderrBuf.match(re);
          if (m) return resolve(m);
          if (Date.now() > deadline) return reject(new Error(`timed out waiting for ${re}; stderr:\n${stderrBuf}`));
          setTimeout(tick, 20);
        };
        tick();
      });
    },
    nextLine(timeoutMs = 15_000) {
      if (stdoutLines.length > 0) return Promise.resolve(stdoutLines.shift());
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const i = lineWaiters.indexOf(onLine);
          if (i !== -1) lineWaiters.splice(i, 1);
          reject(new Error(`timed out waiting for stdout line; stderr:\n${stderrBuf}`));
        }, timeoutMs);
        const onLine = (line) => { clearTimeout(timer); resolve(line); };
        lineWaiters.push(onLine);
      });
    },
  };
}

const rootDir = mkdtempSync(join(tmpdir(), "kf-l7-"));

try {
  // -------------------------------------------------------------------------
  // 1. Domain separation & strict per-plot passphrase isolation
  // -------------------------------------------------------------------------
  section("1. Domain-separated tunnel root & per-plot multi-operator isolation");
  {
    const sr = Buffer.alloc(32, 0x42);
    const t1 = deriveGardenTunnelRoot(2, sr, "hub--tenant-a");
    const t2 = deriveGardenTunnelRoot(2, sr, "hub--tenant-b");
    check(Buffer.isBuffer(t1) && t1.length === 32, "deriveGardenTunnelRoot returns 32-byte root");
    check(!t1.equals(sr), "tunnel root is domain-separated from raw edge sharedRoot");
    check(!t1.equals(t2), "distinct edge IDs derive distinct tunnel roots");

    const gdir = join(rootDir, "iso-garden");
    const PASS_HUB = "hub-operator-secret-1";
    const PASS_A = "tenant-a-operator-secret-2";
    const PASS_A_NEW = "tenant-a-rotated-secret-99";
    const PASS_B = "tenant-b-operator-secret-3";

    let r = kfSync(["garden", "init", "--name", "multi-op", "--topology", "star", "--hub", "hub", "--dir", gdir]);
    check(r.status === 0, "kf garden init star garden succeeds");

    // Plant 3 plots, each with its own independent operator passphrase (NO shared KEYFLOWER_PASSPHRASE)
    r = kfSync(["garden", "plant", "hub", "--tenant", "core", "--own-passphrase", "--dir", gdir], {
      KEYFLOWER_PLOT_PASSPHRASE_HUB: PASS_HUB,
    });
    check(r.status === 0 && /own-pass/.test(r.stdout), "plant hub with --own-passphrase");

    r = kfSync(["garden", "plant", "tenant-a", "--tenant", "acme", "--task", "billing", "--own-passphrase", "--dir", gdir], {
      KEYFLOWER_PLOT_PASSPHRASE_TENANT_A: PASS_A,
    });
    check(r.status === 0, "plant tenant-a with its own passphrase");

    r = kfSync(["garden", "plant", "tenant-b", "--tenant", "globex", "--task", "audit", "--own-passphrase", "--dir", gdir], {
      KEYFLOWER_PLOT_PASSPHRASE_TENANT_B: PASS_B,
    });
    check(r.status === 0, "plant tenant-b with its own passphrase");

    const info = inspectGardenDir(gdir);
    check(info.plots.every((p) => p.ownPassphrase === true), "manifest records ownPassphrase=true for isolated plots");

    // Wire star topology using ONLY per-plot passphrases (zero shared garden passphrase)
    r = kfSync(["garden", "wire", "--dir", gdir], {
      KEYFLOWER_PLOT_PASSPHRASE_HUB: PASS_HUB,
      KEYFLOWER_PLOT_PASSPHRASE_TENANT_A: PASS_A,
      KEYFLOWER_PLOT_PASSPHRASE_TENANT_B: PASS_B,
    });
    check(r.status === 0 && /2 created/.test(r.stdout), "kf garden wire links star edges with distinct per-plot passphrases");

    const epHubA = join(gdir, "edges", "hub--tenant-a.hub.link");
    const epTenA = join(gdir, "edges", "hub--tenant-a.tenant-a.link");
    const combinedA = join(gdir, "edges", "hub--tenant-a.link");
    check(existsSync(epHubA) && existsSync(epTenA), "isolated per-plot endpoint link files are written");
    check((statSync(epHubA).mode & 0o777) === 0o600 && (statSync(epTenA).mode & 0o777) === 0o600,
      "endpoint link files are mode 0600");
    check(!existsSync(combinedA), "no combined edge link file is written when plots have distinct passphrases and no shared secret");

    // Verify strict operator isolation: tenant-a can open ONLY tenant-a's side, never hub or tenant-b
    const epA = openGardenTunnelEndpoint(gdir, "tenant-a", "hub", PASS_A);
    const epH = openGardenTunnelEndpoint(gdir, "hub", "tenant-a", PASS_HUB);
    check(epA.tunnelRoot.equals(epH.tunnelRoot), "both isolated endpoints derive identical domain-separated tunnelRoot");
    check(tries(() => openGardenTunnelEndpoint(gdir, "hub", "tenant-a", PASS_A)) === null,
      "tenant-a passphrase cannot unlock hub's endpoint");
    check(tries(() => openGardenTunnelEndpoint(gdir, "tenant-b", "hub", PASS_A)) === null,
      "tenant-a passphrase cannot unlock tenant-b's endpoint");
    check(tries(() => openGardenTunnelEndpoint(gdir, "tenant-a", "tenant-b", PASS_A)) === null,
      "unlinked pair (tenant-a <-> tenant-b) fails closed");

    // Independent single-plot passphrase rotation (`kf garden passwd`)
    r = kfSync(["garden", "passwd", "tenant-a", "--dir", gdir], {
      KEYFLOWER_PLOT_PASSPHRASE_TENANT_A: PASS_A,
      KEYFLOWER_NEW_PASSPHRASE: PASS_A_NEW,
    });
    check(r.status === 0 && /1 edge endpoint\(s\) updated/.test(r.stdout),
      "kf garden passwd rotates tenant-a flower + endpoint link without touching sibling plots");
    check(tries(() => openGardenTunnelEndpoint(gdir, "tenant-a", "hub", PASS_A)) === null,
      "old tenant-a passphrase no longer unlocks flower or endpoint");
    const epARotated = openGardenTunnelEndpoint(gdir, "tenant-a", "hub", PASS_A_NEW);
    check(epARotated.tunnelRoot.equals(epH.tunnelRoot),
      "rotated tenant-a endpoint still derives identical tunnelRoot with hub");

    // Multi-operator `kf garden live` works with per-plot passphrases & zero shared secret
    r = kfSync([
      "garden", "live", "--dir", gdir,
      "--interval", "50", "--migrate-ms", "35", "--poll-ms", "15",
      "--ticks", "3", "--migrations", "2", "--transport", "filedrop", "--json",
    ], {
      KEYFLOWER_PLOT_PASSPHRASE_HUB: PASS_HUB,
      KEYFLOWER_PLOT_PASSPHRASE_TENANT_A: PASS_A_NEW,
      KEYFLOWER_PLOT_PASSPHRASE_TENANT_B: PASS_B,
    });
    check(r.status === 0 && /"event":"migrated"/.test(r.stdout) && /"wiped":true/.test(r.stdout),
      "kf garden live runs coordinated file-drop migrations across per-plot isolated passphrases");

    // -----------------------------------------------------------------------
    // 2. Garden-backed `kf tunnel listen|connect` (zero-invite + hybrid + guards)
    // -----------------------------------------------------------------------
    section("2. Garden-backed `kf tunnel listen|connect` (zero-invite, hybrid & pinning)");
    {
      const sock = join(rootDir, "garden-tun.sock");
      const listener = kfSpawn([
        "tunnel", "listen",
        "--garden", gdir, "--plot", "hub", "--peer", "tenant-a",
        "--listen", `unix://${sock}`, "--no-reconnect",
      ], { KEYFLOWER_PLOT_PASSPHRASE_HUB: PASS_HUB });
      await listener.waitStderr(/listening on unix:\/\//);

      // Conflicting --expect must fail closed
      const badExpect = kfSync([
        "tunnel", "connect",
        "--garden", gdir, "--plot", "tenant-a", "--peer", "hub",
        "--connect", `unix://${sock}`, "--expect", "0000 1111 2222 3333 4444 5555 6666 7777",
      ], { KEYFLOWER_PLOT_PASSPHRASE_TENANT_A: PASS_A_NEW });
      check(badExpect.status === 1 && /does not match garden edge/.test(badExpect.stderr),
        "conflicting --expect fingerprint is rejected against verified garden edge");

      // Zero-invite direct connection using ONLY tenant-a's own passphrase
      const client = kfSpawn([
        "tunnel", "connect",
        "--garden", gdir, "--plot", "tenant-a", "--peer", "hub",
        "--connect", `unix://${sock}`, "--no-reconnect",
      ], { KEYFLOWER_PLOT_PASSPHRASE_TENANT_A: PASS_A_NEW });
      await client.waitStderr(/connected to unix:\/\//);

      client.child.stdin.write("hello from tenant-a over garden tunnel\n");
      const gotAtServer = await listener.nextLine();
      check(gotAtServer === "hello from tenant-a over garden tunnel",
        "garden-backed tunnel delivers client -> server without manual --invite");

      listener.child.stdin.write("reply from hub over garden tunnel\n");
      const gotAtClient = await client.nextLine();
      check(gotAtClient === "reply from hub over garden tunnel",
        "garden-backed tunnel delivers server -> client cleanly");

      client.child.stdin.end();
      listener.child.stdin.end();
      const [cExit, lExit] = await Promise.all([client.exit, listener.exit]);
      check(cExit.code === 0 && lExit.code === 0, "garden-backed UDS tunnel shuts down cleanly");

      const hubSess = join(gdir, "sessions", "hub--tenant-a.session");
      const tenSess = join(gdir, "sessions", "tenant-a--hub.session");
      check(existsSync(hubSess) && existsSync(tenSess), "garden-managed session files persisted under <garden>/sessions/");
      check((statSync(hubSess).mode & 0o777) === 0o600 && (statSync(tenSess).mode & 0o777) === 0o600,
        "garden-managed session files are mode 0600");

      // Hybrid mode over TCP with explicit --invite on garden edge
      const hybridInvite = join(rootDir, "hybrid.invite.json");
      const hListener = kfSpawn([
        "tunnel", "listen",
        "--garden", gdir, "--plot", "hub", "--peer", "tenant-b",
        "--listen", "tcp://127.0.0.1:0", "--hybrid", "--invite", hybridInvite,
        "--framing", "length", "--no-reconnect",
      ], { KEYFLOWER_PLOT_PASSPHRASE_HUB: PASS_HUB });
      const m = await hListener.waitStderr(/listening on (tcp:\/\/127\.0\.0\.1:\d+)/);
      const tcpEp = m[1];
      check(existsSync(hybridInvite), "garden --hybrid listener writes signed hybrid invite");

      const hClient = kfSpawn([
        "tunnel", "connect",
        "--garden", gdir, "--plot", "tenant-b", "--peer", "hub",
        "--connect", tcpEp, "--invite", hybridInvite,
        "--framing", "length", "--no-reconnect",
      ], { KEYFLOWER_PLOT_PASSPHRASE_TENANT_B: PASS_B });
      await hClient.waitStderr(/connected to tcp:\/\//);
      hClient.child.stdin.write("hybrid garden ping\n");
      check((await hListener.nextLine()) === "hybrid garden ping",
        "garden-backed --hybrid TCP length-framed tunnel round-trips cleanly");
      hClient.child.stdin.end();
      hListener.child.stdin.end();
      await Promise.all([hClient.exit, hListener.exit]);
    }

    // -----------------------------------------------------------------------
    // 3. Garden MCP policy + LIVE hot revocation on `kf garden retire`
    // -----------------------------------------------------------------------
    section("3. Garden MCP policy (`kf garden policy`) & live hot-revocation on `kf garden retire`");
    {
      // Grant deny-by-default MCP rules by plot name (no manual fingerprint copying!)
      r = kfSync([
        "garden", "policy", "grant", "tenant-a",
        "--tools", "echo,add", "--deny-tools", "read_secret",
        "--dir", gdir,
      ]);
      check(r.status === 0 && /granted MCP policy for "tenant-a"/.test(r.stdout),
        "kf garden policy grant tenant-a succeeds without passphrase");

      r = kfSync([
        "garden", "policy", "grant", "tenant-b",
        "--tools", "echo",
        "--dir", gdir,
      ]);
      check(r.status === 0, "kf garden policy grant tenant-b succeeds");

      const polFile = join(gdir, "policy.json");
      check(existsSync(polFile) && (statSync(polFile).mode & 0o777) === 0o600,
        "garden policy.json created with mode 0600");

      // Also create an external policy file containing tenant-a + tenant-b to verify
      // `kf garden retire --policy <ext>` revokes external copies too.
      const extPolicy = join(rootDir, "external-policy.json");
      writeFileSync(extPolicy, readFileSync(polFile, "utf8"), { mode: 0o600 });

      r = kfSync(["garden", "policy", "show", "--json", "--dir", gdir]);
      const polInfo = JSON.parse(r.stdout);
      check(r.status === 0 && polInfo.exists && polInfo.peers.length === 2 && polInfo.staleCount === 0,
        "kf garden policy show --json reports 2 active peers and 0 stale");

      // Start garden-backed MCP server for hub <-> tenant-a (auto-loads garden policy.json!)
      const mcpSockA = join(rootDir, "mcp-a.sock");
      const mcpSrvA = kfSpawn([
        "mcp", "serve",
        "--garden", gdir, "--plot", "hub", "--peer", "tenant-a",
        "--listen", `unix://${mcpSockA}`, "--force", "--",
        process.execPath, MOCK_MCP,
      ], { KEYFLOWER_PLOT_PASSPHRASE_HUB: PASS_HUB });
      await mcpSrvA.waitStderr(/policy=deny-by-default\(garden\)/);

      const mcpCliA = kfSpawn([
        "mcp", "connect",
        "--garden", gdir, "--plot", "tenant-a", "--peer", "hub",
        "--connect", `unix://${mcpSockA}`, "--force", "--no-garden-policy",
      ], { KEYFLOWER_PLOT_PASSPHRASE_TENANT_A: PASS_A_NEW });
      await mcpCliA.waitStderr(/connected to unix:\/\//);

      const rpc = async (cliProc, msg) => {
        cliProc.child.stdin.write(JSON.stringify(msg) + "\n");
        return JSON.parse(await cliProc.nextLine());
      };

      const initRes = await rpc(mcpCliA, { jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
      check(initRes.id === 1 && initRes.result?.protocolVersion, "MCP initialize allowed for tenant-a");

      const echoRes = await rpc(mcpCliA, {
        jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo", arguments: { text: "before-retire" } },
      });
      check(echoRes.id === 2 && echoRes.result?.content?.[0]?.text === "before-retire",
        "MCP tools/call echo allowed for tenant-a before retirement");

      const denyRes = await rpc(mcpCliA, {
        jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "big_blob", arguments: {} },
      });
      check(denyRes.id === 3 && denyRes.error?.code === POLICY_DENIED_CODE && denyRes.error?.data?.code === "KF_POLICY_DENIED",
        "unlisted tool big_blob denied with -32003 KF_POLICY_DENIED");

      // HOT RETIRE tenant-a WHILE THE MCP TUNNEL IS STILL OPEN!
      const retRes = kfSync([
        "garden", "retire", "tenant-a", "--scrub", "--policy", extPolicy, "--dir", gdir,
      ], { KEYFLOWER_PLOT_PASSPHRASE_TENANT_A: PASS_A_NEW });
      check(retRes.status === 0 && /revoked from 2 policy file\(s\)/.test(retRes.stdout),
        "kf garden retire tenant-a --scrub --policy revokes from both garden & external policy files");
      check(!existsSync(join(gdir, "plots", "tenant-a.flower")), "retired plot flower scrubbed");
      check(!existsSync(epHubA) && !existsSync(epTenA), "retired plot edge endpoint links scrubbed");
      check(!existsSync(join(gdir, "sessions", "hub--tenant-a.session"))
        && !existsSync(join(gdir, "sessions", "tenant-a--hub.session")),
        "garden-managed sessions for retired plot scrubbed automatically");

      // Immediately invoke `echo` over the STILL-OPEN tunnel — must be denied live!
      const postRetireRes = await rpc(mcpCliA, {
        jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "echo", arguments: { text: "after-retire" } },
      });
      check(
        postRetireRes.id === 4
        && postRetireRes.error?.code === POLICY_DENIED_CODE
        && postRetireRes.error?.data?.code === "KF_POLICY_DENIED"
        && /not authorized/.test(postRetireRes.error?.message || ""),
        "LIVE MCP tunnel immediately denies retired tenant-a on its very next call (zero restart needed)",
      );

      mcpCliA.child.stdin.end();
      mcpSrvA.child.kill("SIGTERM");
      await Promise.all([mcpCliA.exit, mcpSrvA.exit]);

      // New tunnel attempt by retired tenant-a fails closed immediately
      const blocked = kfSync([
        "mcp", "connect",
        "--garden", gdir, "--plot", "tenant-a", "--peer", "hub",
        "--connect", `unix://${mcpSockA}`,
      ], { KEYFLOWER_PLOT_PASSPHRASE_TENANT_A: PASS_A_NEW });
      check(blocked.status === 1 && /retired/.test(blocked.stderr),
        "new kf mcp connect for retired plot fails closed");

      // Verify external policy also dropped tenant-a while keeping tenant-b
      const extDoc = JSON.parse(readFileSync(extPolicy, "utf8"));
      check(Object.keys(extDoc.peers).length === 1,
        "external policy kept sibling tenant-b and removed only retired tenant-a");

      // Verify sibling tenant-b STILL works over a garden-backed MCP tunnel!
      const mcpSockB = join(rootDir, "mcp-b.sock");
      const mcpSrvB = kfSpawn([
        "mcp", "serve",
        "--garden", gdir, "--plot", "hub", "--peer", "tenant-b",
        "--listen", `unix://${mcpSockB}`, "--force", "--",
        process.execPath, MOCK_MCP,
      ], { KEYFLOWER_PLOT_PASSPHRASE_HUB: PASS_HUB });
      await mcpSrvB.waitStderr(/policy=deny-by-default\(garden\)/);

      const mcpCliB = kfSpawn([
        "mcp", "connect",
        "--garden", gdir, "--plot", "tenant-b", "--peer", "hub",
        "--connect", `unix://${mcpSockB}`, "--force", "--no-garden-policy",
      ], { KEYFLOWER_PLOT_PASSPHRASE_TENANT_B: PASS_B });
      await mcpCliB.waitStderr(/connected to unix:\/\//);

      const bEcho = await rpc(mcpCliB, {
        jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "echo", arguments: { text: "sibling-ok" } },
      });
      check(bEcho.id === 10 && bEcho.result?.content?.[0]?.text === "sibling-ok",
        "sibling tenant-b MCP tunnel remains fully authorized after tenant-a retirement");

      mcpCliB.child.stdin.end();
      mcpSrvB.child.kill("SIGTERM");
      await Promise.all([mcpCliB.exit, mcpSrvB.exit]);

      // Policy sync prunes stale manually-added fingerprints
      const ghostFp = "dead beef cafe babe 0123 4567 89ab cdef";
      r = kfSync(["garden", "policy", "grant", ghostFp, "--tools", "echo", "--dir", gdir]);
      check(r.status === 0, "grant raw fingerprint to simulate stale peer");
      const beforeSync = inspectGardenPolicy(gdir);
      check(beforeSync.staleCount === 1, "inspectGardenPolicy detects 1 stale fingerprint");
      r = kfSync(["garden", "policy", "sync", "--dir", gdir]);
      check(r.status === 0 && /pruned 1 stale/.test(r.stdout), "kf garden policy sync prunes stale fingerprint");
      const afterSync = inspectGardenPolicy(gdir);
      check(afterSync.staleCount === 0 && afterSync.peers.length === 1, "policy retains only active tenant-b after sync");
    }

    // -----------------------------------------------------------------------
    // 4. Fail-closed live policy reload & external peer link revocation
    // -----------------------------------------------------------------------
    section("4. Fail-closed live policy reload & external peer tunnel/revocation");
    {
      const tmpPol = join(rootDir, "live-reload-test.json");
      const FP = "a1b2 c3d4 e5f6 7890 1234 5678 9abc def0";
      writePolicyDocument(tmpPol, {
        v: 1,
        default: "deny",
        peers: { [FP]: { methods: [...MCP_HANDSHAKE_METHODS], label: "peer" } },
      });
      const livePol = loadLivePolicyFile(tmpPol);
      check(livePol.authorize(FP, { jsonrpc: "2.0", id: 1, method: "ping" }).allowed,
        "live policy allows valid peer initially");

      // Corrupt policy file mid-flight -> MUST fail closed
      writeAtomic(tmpPol, "{not-valid-json", 0o600);
      const corruptDec = livePol.authorize(FP, { jsonrpc: "2.0", id: 2, method: "ping" });
      check(!corruptDec.allowed && /fail-closed/.test(corruptDec.reason),
        "live policy fails closed if policy file becomes corrupt");

      // Restore valid policy without peer -> remains denied
      writePolicyDocument(tmpPol, { v: 1, default: "deny", peers: {} });
      const revokedDec = livePol.authorize(FP, { jsonrpc: "2.0", id: 3, method: "ping" });
      check(!revokedDec.allowed && /not authorized/.test(revokedDec.reason),
        "live policy recovers cleanly on valid reload and denies removed peer");

      // External air-gapped peer linked to hub + policy granted + orphaned revocation
      const extFlower = plant({ label: "ext-agent" });
      const extPre = responderPrekey(2);
      const extBundle = prekeyBundle(extFlower.identity, extPre, 2);
      const extPollen = pollen(extFlower, { prekey: extBundle });
      const extFp = identityFingerprint(extFlower);
      const extPollenFile = join(rootDir, "ext-agent.pollen.json");
      writeAtomic(extPollenFile, JSON.stringify(extPollen, null, 2), 0o600);
      const inbox = join(rootDir, "ext-in");
      const outbox = join(rootDir, "ext-out");
      mkdirSync(inbox, { recursive: true, mode: 0o700 });
      mkdirSync(outbox, { recursive: true, mode: 0o700 });

      r = kfSync([
        "garden", "link", "--plot", "hub", "--peer", extPollenFile,
        "--peer-name", "ext-agent", "--expect", extFp,
        "--inbox", inbox, "--outbox", outbox, "--dir", gdir,
      ], { KEYFLOWER_PLOT_PASSPHRASE_HUB: PASS_HUB });
      check(r.status === 0, "external peer linked to hub using ONLY hub's plot passphrase");

      r = kfSync(["garden", "policy", "grant", "ext-agent", "--tools", "echo", "--dir", gdir]);
      check(r.status === 0 && r.stdout.includes(extFp), "kf garden policy grant resolves external peer name to verified fingerprint");

      const extEp = openGardenTunnelEndpoint(gdir, "hub", "ext-agent", PASS_HUB);
      check(extEp.mode === "external" && extEp.peerFingerprint === extFp && extEp.tunnelRoot.length === 32,
        "openGardenTunnelEndpoint unlocks external peer link for tunnel attachment");

      // Retiring hub revokes BOTH hub and orphaned ext-agent from policy
      r = kfSync(["garden", "retire", "hub", "--scrub", "--dir", gdir], {
        KEYFLOWER_PLOT_PASSPHRASE_HUB: PASS_HUB,
      });
      check(r.status === 0, "retiring hub with --scrub succeeds");
      const finalPol = inspectGardenPolicy(gdir);
      check(!finalPol.peers.some((p) => p.fingerprint === extFp),
        "retiring hub automatically revokes orphaned external peer fingerprint from policy");
    }
  }
} finally {
  rmSync(rootDir, { recursive: true, force: true });
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
