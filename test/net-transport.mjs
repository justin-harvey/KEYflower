// Network transport & two-process TCP/UDS E2E tests (MILESTONES.md M4).
//
// Verifies:
//   1. Endpoint parsing & formatting (unix://, tcp://, IPv6, validation)
//   2. Bounded line & length-prefixed framing over real TCP & UDS (partial chunks,
//      oversized frame DoS rejection, zero-length & embedded-newline rejection,
//      idle socket timeout, UDS 0600 perms & non-socket path safety)
//   3. Pre-AEAD MAX_SKIP probing mitigation: immediate disconnect on forged frame
//      + sliding-window peer rate limiting + legitimate peer recovery
//   4. Optional outer TLS hook (self-signed throwaway cert via openssl if present)
//   5. Two-process TCP E2E: `kf mcp serve` <-> `kf mcp connect` with `--expect`
//      pinning (pure v2 line framing + `--hybrid` length-prefixed framing, wrong
//      `--expect` rejection, clean session persistence)
//   6. Two-process UDS E2E: `kf tunnel listen` <-> `kf tunnel connect` with
//      `--expect` pinning, `kf pollen --prekey` / `kf pollinate --own` bootstrap,
//      bidirectional messaging, UDS 0600 mode & cleanup
//   7. Two-process TCP mid-session drop & automatic reconnect replay via proxy
//
// Run: node test/net-transport.mjs  (also under KEYFLOWER_REQUIRE_CNSA2=1)

import "../src/guard.mjs";
import net from "node:net";
import { spawn, spawnSync } from "node:child_process";
import {
  mkdtempSync, rmSync, readFileSync, writeFileSync, statSync, existsSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import { plant, pollen, pollinate, identityFingerprint } from "../keyflower.mjs";
import { openSession } from "../session.mjs";
import {
  createResponderBridgeSession,
  createInitiatorBridgeSession,
  startReliableStreamBridge,
} from "../tunnel/mcp-bridge.mjs";
import { createReliableSession } from "../tunnel/reliable-frame.mjs";
import {
  parseEndpoint,
  formatEndpoint,
  createNetListener,
  createNetClient,
  bindBridgeToListener,
} from "../tunnel/net-transport.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
const MOCK_MCP = join(ROOT, "test", "fixtures", "mock-mcp-server.mjs");
const PASS = "m4-test-passphrase";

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
          reject(new Error(`timed out waiting for stdout line (${timeoutMs}ms)`));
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

function makeCliPollinatedPair(dir, prefix = "") {
  const aliceF = join(dir, `${prefix}alice.flower`);
  const bobF = join(dir, `${prefix}bob.flower`);
  const aliceP = join(dir, `${prefix}alice.pollen.json`);
  const bobP = join(dir, `${prefix}bob.pollen.json`);

  if (kfSync(["plant", "--label", "alice", "-f", aliceF]).status !== 0) throw new Error("plant alice failed");
  if (kfSync(["plant", "--label", "bob", "-f", bobF]).status !== 0) throw new Error("plant bob failed");
  if (kfSync(["pollen", "-f", aliceF, "-o", aliceP]).status !== 0) throw new Error("pollen alice failed");
  if (kfSync(["pollen", "-f", bobF, "-o", bobP]).status !== 0) throw new Error("pollen bob failed");

  const aliceFp = identityFingerprint(JSON.parse(readFileSync(aliceP, "utf8")));
  const bobFp = identityFingerprint(JSON.parse(readFileSync(bobP, "utf8")));

  if (kfSync(["pollinate", "-f", aliceF, "--peer", bobP, "--expect", bobFp]).status !== 0) {
    throw new Error("pollinate alice failed");
  }
  if (kfSync(["pollinate", "-f", bobF, "--peer", aliceP, "--expect", aliceFp]).status !== 0) {
    throw new Error("pollinate bob failed");
  }
  return { aliceF, bobF, aliceP, bobP, aliceFp, bobFp };
}

function makeMemPollinatedPair() {
  const alice = plant({ label: "net-alice" });
  const bob = plant({ label: "net-bob" });
  const pA = pollen(alice);
  const pB = pollen(bob);
  pollinate(alice, pA, pB, { expectPeerFingerprint: identityFingerprint(bob) });
  pollinate(bob, pB, pA, { expectPeerFingerprint: identityFingerprint(alice) });
  return { alice, bob, aliceFp: identityFingerprint(alice), bobFp: identityFingerprint(bob) };
}

const workDir = mkdtempSync(join(tmpdir(), "kf-m4-net-"));

try {
  // -------------------------------------------------------------------------
  // 1. Endpoint parsing & formatting
  // -------------------------------------------------------------------------
  section("1. Endpoint parsing & formatting");
  {
    const u1 = parseEndpoint("unix:///tmp/a.sock");
    check(u1.kind === "unix" && u1.path === "/tmp/a.sock", "parses unix:///path");
    check(formatEndpoint(u1) === "unix:///tmp/a.sock", "formats unix:// endpoint");

    const u2 = parseEndpoint("./local.sock");
    check(u2.kind === "unix" && u2.path === "./local.sock", "parses relative unix path");

    const t1 = parseEndpoint("tcp://127.0.0.1:9443");
    check(t1.kind === "tcp" && t1.host === "127.0.0.1" && t1.port === 9443, "parses tcp://host:port");
    check(formatEndpoint(t1) === "tcp://127.0.0.1:9443", "formats tcp:// endpoint");

    const t2 = parseEndpoint("[::1]:8443");
    check(t2.kind === "tcp" && t2.host === "::1" && t2.port === 8443, "parses [ipv6]:port");
    check(formatEndpoint(t2) === "tcp://[::1]:8443", "formats IPv6 tcp:// endpoint");

    const t3 = parseEndpoint({ port: 0 });
    check(t3.kind === "tcp" && t3.host === "127.0.0.1" && t3.port === 0, "defaults TCP object host to 127.0.0.1");

    throws(() => parseEndpoint("ws://127.0.0.1:8080"), /unsupported endpoint scheme/, "rejects ws:// scheme");
    throws(() => parseEndpoint("tcp://127.0.0.1:70000"), /out of range/, "rejects port > 65535");
    throws(() => parseEndpoint("localhost"), /missing :port/, "rejects bare host without port");
  }

  // -------------------------------------------------------------------------
  // 2. Bounded line & length framing, idle timeouts, UDS 0600 safety
  // -------------------------------------------------------------------------
  section("2. Bounded line & length framing, idle timeouts & UDS permissions");
  for (const framing of ["line", "length"]) {
    const sockPath = join(workDir, `framing-${framing}.sock`);
    const received = [];
    let invalidHit = null;

    const listener = createNetListener({
      endpoint: `unix://${sockPath}`,
      framing,
      maxFrameBytes: 256,
      idleTimeoutMs: 0,
      maxInvalidPerWindow: 10,
      stderr: null,
      onInvalidFrame: (err) => { invalidHit = err; },
      onConnection: (conn) => {
        const reader = makeLineReader(conn.in);
        (async () => {
          try {
            while (!conn.isClosed()) {
              const line = await reader.next(2000);
              received.push(line);
              conn.out.write(`echo:${line}\n`);
            }
          } catch {}
        })();
      },
    });

    await listener.listen();
    const mode = statSync(sockPath).mode & 0o777;
    check(mode === 0o600, `UDS (${framing}) socket created with mode 0600 (got 0${mode.toString(8)})`);

    const client = createNetClient({
      endpoint: `unix://${sockPath}`,
      framing,
      maxFrameBytes: 256,
      idleTimeoutMs: 0,
      stderr: null,
    });
    const conn = await client.connect();
    const cReader = makeLineReader(conn.in);

    conn.out.write("alpha\nbeta\n");
    const r1 = await cReader.next(2000);
    const r2 = await cReader.next(2000);
    check(r1 === "echo:alpha" && r2 === "echo:beta", `UDS (${framing}) round-trips multi-frame writes`);
    check(received.length === 2 && received[0] === "alpha" && received[1] === "beta", `UDS (${framing}) decoded exact frames`);
    client.close();

    // Send oversized / malformed raw bytes directly to verify immediate disconnect.
    invalidHit = null;
    const raw = net.createConnection({ path: sockPath });
    raw.resume();
    await new Promise((res) => raw.once("connect", res));
    const rawClosed = new Promise((res) => raw.once("close", res));
    if (framing === "line") {
      raw.write("A".repeat(400)); // newline-less flood > 256 bytes
    } else {
      const hdr = Buffer.alloc(4);
      hdr.writeUInt32BE(400, 0); // declared > 256 bytes, body never even sent
      raw.write(hdr);
    }
    await rawClosed;
    await waitFor(() => invalidHit != null, 2000);
    check(invalidHit?.code === "KF_FRAME_TOO_LARGE", `UDS (${framing}) immediately disconnected oversized frame (${invalidHit?.code})`);

    if (framing === "length") {
      // Zero-length and embedded-newline frames must also be rejected immediately.
      invalidHit = null;
      const raw2 = net.createConnection({ path: sockPath });
      raw2.resume();
      await new Promise((res) => raw2.once("connect", res));
      const c2 = new Promise((res) => raw2.once("close", res));
      const payload = Buffer.from("bad\ninject", "utf8");
      const hdr = Buffer.alloc(4);
      hdr.writeUInt32BE(payload.length, 0);
      raw2.write(Buffer.concat([hdr, payload]));
      await c2;
      await waitFor(() => invalidHit != null, 2000);
      check(invalidHit?.code === "KF_FRAME_INVALID", `UDS (length) rejected embedded-newline smuggling (${invalidHit?.code})`);
    }

    await listener.close();
    check(!existsSync(sockPath), `UDS (${framing}) socket file unlinked on close`);
  }

  // Idle timeout & non-socket safety
  {
    const regularFile = join(workDir, "not-a-socket.txt");
    writeFileSync(regularFile, "keep me", "utf8");
    const badListener = createNetListener({ endpoint: `unix://${regularFile}`, stderr: null });
    let refused = false;
    try { await badListener.listen(); } catch (e) { refused = /non-socket/.test(e.message); }
    check(refused && readFileSync(regularFile, "utf8") === "keep me", "UDS listener refuses to unlink a regular file");

    let timedOut = false;
    const idleListener = createNetListener({
      endpoint: "tcp://127.0.0.1:0",
      idleTimeoutMs: 120,
      stderr: null,
      onTimeout: () => { timedOut = true; },
    });
    const { endpoint: bound } = await idleListener.listen();
    const silentSock = net.createConnection({ host: bound.host, port: bound.port });
    silentSock.resume();
    await new Promise((res) => silentSock.once("connect", res));
    const closed = new Promise((res) => silentSock.once("close", res));
    await closed;
    await waitFor(() => timedOut, 2000);
    check(timedOut && idleListener.metrics().timeouts === 1, "TCP listener reaps idle peer socket after idleTimeoutMs");
    await idleListener.close();
  }

  // -------------------------------------------------------------------------
  // 3. Pre-AEAD MAX_SKIP probing mitigation (immediate drop + peer rate limit)
  // -------------------------------------------------------------------------
  section("3. Pre-AEAD MAX_SKIP probing mitigation (disconnect + rate-limit)");
  {
    const { alice, bob, aliceFp, bobFp } = makeMemPollinatedPair();
    const respSess = createResponderBridgeSession({ flower: bob, expectPeerFingerprint: aliceFp });
    const initSess = createInitiatorBridgeSession({
      flower: alice,
      invite: respSess.invite,
      expectPeerFingerprint: bobFp,
    });
    const respRel = createReliableSession({
      actor: respSess.actor,
      role: "responder",
      flower: bob,
      expectPeerFingerprint: aliceFp,
    });
    const initRel = createReliableSession({
      actor: initSess.actor,
      role: "initiator",
      flower: alice,
      expectPeerFingerprint: bobFp,
    });

    const respIn = new PassThrough();
    const respOut = new PassThrough();
    const respReader = makeLineReader(respOut);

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
      maxInvalidPerWindow: 2,
      invalidWindowMs: 30_000,
      idleTimeoutMs: 0,
      stderr: null,
    });
    const { endpoint: ep } = await bound.listener.listen();

    // Attacker sends forged MAX_SKIP probe twice -> both dropped immediately.
    const forgedFrame = JSON.stringify({
      v: 1,
      type: "msg",
      epoch: 0,
      seq: 1,
      ack: 0,
      frame: {
        header: { v: 2, pub: "forged-pub", ct: "forged-ct", pn: 0, n: 500 },
        ciphertext: "AAAA",
        tag: "BBBBBBBBBBBBBBBBBBBBBB==",
      },
    }) + "\n";

    for (let i = 0; i < 2; i++) {
      const attacker = net.createConnection({ host: ep.host, port: ep.port });
      attacker.resume();
      attacker.on("error", () => {});
      await new Promise((res) => attacker.once("connect", res));
      const closed = new Promise((res) => attacker.once("close", res));
      attacker.write(forgedFrame);
      await closed;
    }

    await waitFor(() => bound.listener.metrics().invalidFrames === 2, 2000);
    check(bound.listener.metrics().invalidFrames === 2, "listener immediately disconnected 2 forged MAX_SKIP probes");

    // 3rd connection from same peer is rate-limited before reading a single byte.
    const blocked = net.createConnection({ host: ep.host, port: ep.port });
    blocked.resume();
    blocked.on("error", () => {});
    await new Promise((res) => blocked.once("close", res));
    await waitFor(() => bound.listener.metrics().rejectedRateLimit === 1, 2000);
    check(bound.listener.metrics().rejectedRateLimit === 1, "3rd probe from same peer rejected immediately by rate limiter");

    // Clear strikes and verify legitimate peer still works cleanly (atomic rollback held).
    bound.listener.clearStrikes();
    const initIn = new PassThrough();
    const initOut = new PassThrough();
    const initClient = createNetClient({ endpoint: ep, idleTimeoutMs: 0, stderr: null });
    const conn = await initClient.connect();
    const initBridge = startReliableStreamBridge({
      reliable: initRel,
      plainIn: initIn,
      plainOut: initOut,
      transportIn: conn.in,
      transportOut: conn.out,
      validateJson: false,
      reconnectable: false,
      stderr: null,
    });
    initIn.write("legit-after-probes\n");
    const got = await respReader.next(3000);
    check(got === "legit-after-probes", "legitimate peer delivers message cleanly after forged probes");

    initClient.close();
    await initBridge.shutdown();
    await bound.listener.close();
    await respBridge.shutdown();
  }

  // -------------------------------------------------------------------------
  // 4. Optional outer TLS hook (self-signed cert via openssl if installed)
  // -------------------------------------------------------------------------
  section("4. Optional outer TLS hook");
  {
    const hasOpenssl = spawnSync("openssl", ["version"], { encoding: "utf8" }).status === 0;
    if (!hasOpenssl) {
      check(true, "openssl absent — outer TLS hook check skipped");
    } else {
      const keyFile = join(workDir, "tls.key");
      const certFile = join(workDir, "tls.crt");
      const gen = spawnSync("openssl", [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", keyFile, "-out", certFile, "-days", "1",
        "-subj", "/CN=127.0.0.1",
        "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
      ], { encoding: "utf8" });

      if (gen.status !== 0) {
        check(true, "openssl req unavailable — outer TLS hook check skipped");
      } else {
        const key = readFileSync(keyFile);
        const cert = readFileSync(certFile);
        const tlsListener = createNetListener({
          endpoint: "tcp://127.0.0.1:0",
          framing: "length",
          tls: { key, cert },
          stderr: null,
          onConnection: (conn) => {
            const r = makeLineReader(conn.in);
            r.next(2000).then((line) => conn.out.write(`tls:${line}\n`)).catch(() => {});
          },
        });
        const { endpoint: ep } = await tlsListener.listen();

        // Untrusted CA must fail TLS verification.
        const badClient = createNetClient({
          endpoint: ep,
          framing: "length",
          tls: { rejectUnauthorized: true },
          stderr: null,
        });
        let tlsRejected = false;
        try { await badClient.connect(); } catch { tlsRejected = true; }
        check(tlsRejected, "outer TLS client rejects untrusted self-signed server cert");

        // Trusted CA succeeds cleanly.
        const okClient = createNetClient({
          endpoint: ep,
          framing: "length",
          tls: { ca: cert, rejectUnauthorized: true },
          stderr: null,
        });
        const conn = await okClient.connect();
        const r = makeLineReader(conn.in);
        conn.out.write("hello-tls\n");
        const reply = await r.next(2000);
        check(conn.tls === true && reply === "tls:hello-tls", "outer TLS client + length framing round-trip cleanly");
        okClient.close();
        await tlsListener.close();
      }
    }
  }

  // -------------------------------------------------------------------------
  // 5. Two-process TCP E2E: `kf mcp serve` <-> `kf mcp connect`
  // -------------------------------------------------------------------------
  for (const variant of [
    { name: "pure v2, line framing", hybrid: false, framing: "line", prefix: "mcp-v2-" },
    { name: "hybrid X25519+ML-KEM, length framing", hybrid: true, framing: "length", prefix: "mcp-hyb-" },
  ]) {
    section(`5. Two-process TCP E2E: kf mcp (${variant.name})`);
    const { aliceF, bobF, aliceFp, bobFp } = makeCliPollinatedPair(workDir, variant.prefix);
    const bobSess = join(workDir, `${variant.prefix}bob.session`);
    const aliceSess = join(workDir, `${variant.prefix}alice.session`);
    const inviteFile = join(workDir, `${variant.prefix}bob.invite.json`);

    const serveArgs = [
      "mcp", "serve",
      "--listen", "tcp://127.0.0.1:0",
      "-f", bobF,
      "-s", bobSess,
      "--invite", inviteFile,
      "--expect", aliceFp,
      "--framing", variant.framing,
      "--no-reconnect",
      ...(variant.hybrid ? ["--hybrid"] : []),
      "--", process.execPath, MOCK_MCP,
    ];
    const srv = kfSpawn(serveArgs);
    const m = await srv.waitStderr(/listening on (tcp:\/\/127\.0\.0\.1:\d+)/);
    const endpoint = m[1];
    check(existsSync(inviteFile), `mcp serve wrote signed invite (${variant.name})`);

    // Wrong --expect must fail fast BEFORE creating alice's session file.
    const wrongFp = "0000 0000 0000 0000 0000 0000 0000 0000";
    const badRun = kfSync([
      "mcp", "connect",
      "--connect", endpoint,
      "-f", aliceF,
      "-s", aliceSess,
      "--invite", inviteFile,
      "--expect", wrongFp,
      "--framing", variant.framing,
      "--no-reconnect",
    ]);
    check(badRun.status !== 0 && !existsSync(aliceSess), `mcp connect with wrong --expect refused before writing session (${variant.name})`);

    // Real two-process host client with pinned --expect.
    const cli = kfSpawn([
      "mcp", "connect",
      "--connect", endpoint,
      "-f", aliceF,
      "-s", aliceSess,
      "--invite", inviteFile,
      "--expect", bobFp,
      "--framing", variant.framing,
      "--no-reconnect",
    ]);
    await cli.waitStderr(/connected to tcp:\/\//);

    const outReader = makeLineReader(cli.child.stdout);

    // 1) initialize
    cli.child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "m4-e2e" } } }) + "\n");
    const initResp = JSON.parse(await outReader.next(5000));
    check(initResp.id === 1 && initResp.result?.serverInfo?.name === "mock-mcp-server", `two-process TCP initialize succeeded (${variant.name})`);

    // 2) tools/list
    cli.child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
    const listResp = JSON.parse(await outReader.next(5000));
    check(listResp.id === 2 && listResp.result?.tools?.length === 4, `two-process TCP tools/list returned 4 tools (${variant.name})`);

    // 3) burst of 10 tools/call
    for (let i = 0; i < 10; i++) {
      cli.child.stdin.write(JSON.stringify({
        jsonrpc: "2.0",
        id: 100 + i,
        method: "tools/call",
        params: { name: "add", arguments: { a: i, b: 100 } },
      }) + "\n");
    }
    let burstOk = true;
    for (let i = 0; i < 10; i++) {
      const resp = JSON.parse(await outReader.next(5000));
      if (resp.result?.sum !== (resp.id - 100) + 100) burstOk = false;
    }
    check(burstOk, `two-process TCP 10x tools/call burst succeeded (${variant.name})`);

    // Close client stdin -> graceful shutdown of both processes & session persistence.
    cli.child.stdin.end();
    const [cliExit, srvExit] = await Promise.all([cli.exit, srv.exit]);
    check(cliExit.code === 0 && srvExit.code === 0, `both processes exited cleanly (client=${cliExit.code}, server=${srvExit.code})`);
    check(existsSync(aliceSess) && !existsSync(`${aliceSess}.ckpt`), `client persisted kf2sess & removed .ckpt (${variant.name})`);
    check(existsSync(bobSess) && !existsSync(`${bobSess}.ckpt`), `server persisted kf2sess & removed .ckpt (${variant.name})`);
    const persisted = openSession(readFileSync(aliceSess, "utf8"), PASS);
    check(persisted.hybrid === variant.hybrid && persisted.Ns > 0, `persisted session reopens via session.mjs (hybrid=${persisted.hybrid})`);
  }

  // -------------------------------------------------------------------------
  // 6. Two-process UDS E2E: `kf tunnel listen` <-> `kf tunnel connect`
  //    + `kf pollen --prekey` / `kf pollinate --own` single-artifact bootstrap
  // -------------------------------------------------------------------------
  section("6. Two-process UDS E2E: kf tunnel + kf pollen --prekey");
  {
    const udsSock = join(workDir, "tunnel-e2e.sock");
    const aliceF = join(workDir, "uds-alice.flower");
    const bobF = join(workDir, "uds-bob.flower");
    const bobSess = join(workDir, "uds-bob.session");
    const aliceSess = join(workDir, "uds-alice.session");
    const bobInvite = join(workDir, "uds-bob.invite.json");
    const bobPollen = join(workDir, "uds-bob.pollen.json");
    const alicePollen = join(workDir, "uds-alice.pollen.json");

    check(kfSync(["plant", "--label", "uds-alice", "-f", aliceF]).status === 0, "plant UDS alice");
    check(kfSync(["plant", "--label", "uds-bob", "-f", bobF]).status === 0, "plant UDS bob");

    // Start a responder chat invite first, then embed it in Bob's pollen via `--prekey`
    // and pollinate using `--own` so both sides derive the exact same shared root.
    const tmpInviteSess = join(workDir, "uds-pre-bob.session");
    check(kfSync(["pollen", "-f", aliceF, "-o", alicePollen]).status === 0, "export alice pollen");
    // Generate a standalone signed prekey bundle via `chat start --role responder` on Bob's pre-pollinate flower,
    // then test `kf pollen --prekey <bundle>` + `kf pollinate --own` round-trip!
    check(kfSync(["chat", "start", "--role", "responder", "-f", bobF, "-s", tmpInviteSess, "--invite", bobInvite, "--expect", identityFingerprint(JSON.parse(readFileSync(alicePollen, "utf8")))]).status === 0,
      "mint Bob's signed prekey bundle");
    check(kfSync(["pollen", "--prekey", bobInvite, "-f", bobF, "-o", bobPollen]).status === 0,
      "kf pollen --prekey embeds signed prekey bundle in Bob's pollen");

    const bobPollenObj = JSON.parse(readFileSync(bobPollen, "utf8"));
    const alicePollenObj = JSON.parse(readFileSync(alicePollen, "utf8"));
    const bobFp = identityFingerprint(bobPollenObj);
    const aliceFp = identityFingerprint(alicePollenObj);
    check(bobPollenObj.prekey && typeof bobPollenObj.prekey.sig === "string", "pollen grain carries embedded signed prekey bundle");

    check(kfSync(["pollinate", "-f", bobF, "--own", bobPollen, "--peer", alicePollen, "--expect", aliceFp]).status === 0,
      "Bob pollinates with --own (matching prekey-bearing pollen body)");
    check(kfSync(["pollinate", "-f", aliceF, "--peer", bobPollen, "--expect", bobFp]).status === 0,
      "Alice pollinates with Bob's prekey-bearing pollen");

    // Now Bob listens on UDS (creates fresh responder session + invite) and Alice connects.
    const listenerInvite = join(workDir, "uds-live-bob.invite.json");
    const srv = kfSpawn([
      "tunnel", "listen",
      "--listen", `unix://${udsSock}`,
      "-f", bobF,
      "-s", bobSess,
      "--invite", listenerInvite,
      "--expect", aliceFp,
      "--no-reconnect",
    ]);
    await srv.waitStderr(/listening on unix:\/\//);
    const sockMode = statSync(udsSock).mode & 0o777;
    check(sockMode === 0o600, `kf tunnel listen UDS socket has mode 0600 (got 0${sockMode.toString(8)})`);

    // Also verify Alice can parse `bobPollen` directly as `--invite` (testing pollen-with-prekey extraction).
    const cliCheck = kfSync([
      "tunnel", "connect",
      "--connect", `unix://${udsSock}`,
      "-f", aliceF,
      "-s", join(workDir, "unused-alice.session"),
      "--invite", bobPollen,
      "--expect", "1111 1111 1111 1111 1111 1111 1111 1111",
      "--no-reconnect",
    ]);
    check(cliCheck.status !== 0 && /fingerprint/.test(cliCheck.stderr),
      "kf tunnel connect extracts prekey from pollen grain and enforces --expect");

    const cli = kfSpawn([
      "tunnel", "connect",
      "--connect", `unix://${udsSock}`,
      "-f", aliceF,
      "-s", aliceSess,
      "--invite", listenerInvite,
      "--expect", bobFp,
      "--no-reconnect",
    ]);
    await cli.waitStderr(/connected to unix:\/\//);

    const srvOut = makeLineReader(srv.child.stdout);
    const cliOut = makeLineReader(cli.child.stdout);

    // Bidirectional agent-to-agent lines (plain text, not JSON-RPC).
    cli.child.stdin.write("hello from agent A over UDS\n");
    const gotAtBob = await srvOut.next(5000);
    check(gotAtBob === "hello from agent A over UDS", "responder received initiator line over UDS");

    srv.child.stdin.write("ack from agent B (triggers KEM direction step)\n");
    const gotAtAlice = await cliOut.next(5000);
    check(gotAtAlice === "ack from agent B (triggers KEM direction step)", "initiator received responder reply over UDS");

    cli.child.stdin.write("second turn from A\n");
    const gotAtBob2 = await srvOut.next(5000);
    check(gotAtBob2 === "second turn from A", "second direction-change turn succeeded over UDS");

    cli.child.stdin.end();
    srv.child.stdin.end();
    const [cliExit, srvExit] = await Promise.all([cli.exit, srv.exit]);
    check(cliExit.code === 0 && srvExit.code === 0, `UDS tunnel processes exited cleanly (client=${cliExit.code}, server=${srvExit.code})`);
    check(!existsSync(udsSock), "UDS socket file removed after clean listener exit");
  }

  // -------------------------------------------------------------------------
  // 7. Two-process TCP mid-session drop & automatic reconnect replay
  // -------------------------------------------------------------------------
  section("7. Two-process TCP reconnect & ciphertext replay through drop proxy");
  {
    const { aliceF, bobF, aliceFp, bobFp } = makeCliPollinatedPair(workDir, "reconn-");
    const bobSess = join(workDir, "reconn-bob.session");
    const aliceSess = join(workDir, "reconn-alice.session");
    const inviteFile = join(workDir, "reconn-bob.invite.json");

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

    // Tiny TCP proxy that forwards client <-> server and lets us sever the link once.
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
    await cli.waitStderr(/connected to tcp:\/\//);
    const outReader = makeLineReader(cli.child.stdout);

    // First RPC succeeds.
    cli.child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
    const r1 = JSON.parse(await outReader.next(5000));
    check(r1.id === 1 && !!r1.result?.protocolVersion, "pre-drop initialize succeeded through proxy");

    // Sever the live TCP connection right before sending the next RPC!
    for (const pair of activePairs) {
      pair.cSock.destroy();
      pair.sSock.destroy();
    }
    await waitFor(() => activePairs.size === 0, 2000);

    // Send RPC while disconnected; client reconnects automatically and replays unacked ciphertext.
    cli.child.stdin.write(JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "add", arguments: { a: 19, b: 23 } },
    }) + "\n");

    const r2 = JSON.parse(await outReader.next(8000));
    check(r2.id === 2 && r2.result?.sum === 42, "post-drop tools/call recovered cleanly via automatic TCP reconnect (19+23=42)");
    check(proxyConns >= 2, `client re-established TCP connection automatically (connections=${proxyConns})`);

    // Clean shutdown of both processes & proxy.
    cli.child.kill("SIGTERM");
    srv.child.kill("SIGTERM");
    await Promise.all([cli.exit, srv.exit]);
    await new Promise((res) => proxy.close(() => res()));
  }
} finally {
  rmSync(workDir, { recursive: true, force: true });
}

console.log(`\nDone. ${pass} passed, ${fail} failed.`);
if (fail > 0) process.exit(1);
