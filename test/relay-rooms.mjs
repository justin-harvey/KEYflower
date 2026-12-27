// A relay room named after two identities can't be taken from them.
//   npm run test:relay-rooms
//
// An attacker who knows both public ID cards knows the name of the pair's room.
// Before, sitting in it was enough to keep them out (issue #5, C1).

import { spawn, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { deriveRelayRoom } from "../handshake.mjs";
import { identityFingerprint, plant } from "../keyflower.mjs";
import { RELAY_CLAIM, createRelayClaimer, verifyRelayClaim } from "../tunnel/relay-claim.mjs";
import { createRelayServer } from "../tunnel/relay-server.mjs";
import { createRelayClient, openRelaySocket, runOnlineHandshakeOverRelay } from "../tunnel/relay-transport.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(ROOT, "cli.mjs");
let pass = 0, fail = 0;
const check = (m, ok, d = "") => { ok ? pass++ : (fail++, process.exitCode = 1); console.log(`  ${ok ? "✓" : "✗"} ${m}${ok || !d ? "" : `: ${String(d).slice(0, 500)}`}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms = 8000) => { for (const t = Date.now(); Date.now() - t < ms && !f();) await sleep(20); return f(); };
const dir = mkdtempSync(join(tmpdir(), "kf-rooms-"));
const F = (n) => join(dir, n);

const ann = plant({ label: "ann" }), bob = plant({ label: "bob" }), eve = plant({ label: "eve" });
const A = identityFingerprint(ann), B = identityFingerprint(bob), E = identityFingerprint(eve);
const room = deriveRelayRoom(A, B);
const claimer = (flower, peerFingerprint, r = room, topic) => createRelayClaimer({ flower, peerFingerprint, room: r, topic });
const relay = createRelayServer({ port: 0, claimTimeoutMs: 700, maxConnsPerIp: 200 });

try {
  const { url } = await relay.listen();
  const join_ = async (claim = null, r = room) => {
    const ws = await openRelaySocket(url, { room: r, claim });
    const s = { ws, got: [], closed: null };
    ws.onMessage((p) => s.got.push(p.toString("utf8"))); ws.onClose((code, why) => { s.closed = `${code} ${why}`; });
    return s;
  };
  const talk = async (x, y) => { x.ws.sendText("ping-x"); y.ws.sendText("ping-y"); return until(() => y.got.includes("ping-x") && x.got.includes("ping-y"), 2000); };
  const leave = async (...all) => { for (const s of all) s.ws.close(); await until(() => relay.stats().rooms === 0); };

  console.log("\n1. What a claim proves");
  {
    const q = { relay: "relay.example", room, nonce: "ab".repeat(32) };
    const good = claimer(ann, B)(q);
    const j = (o) => RELAY_CLAIM + JSON.stringify({ ...JSON.parse(good.slice(RELAY_CLAIM.length)), ...o });
    check("either identity can prove its place", !!verifyRelayClaim(good, q) && !!verifyRelayClaim(claimer(bob, A)(q), q));
    check("nobody else gets a claimer for the room", claimer(eve, A) === null && claimer(eve, B) === null && claimer(ann, E) === null);
    check("a made-up claim fails, whatever is changed", [j({ identity: eve.identity.pub }), j({ peer: E.replace(/ /g, "") }), j({ topic: "x" }), j({ sig: "AAAA" }), j({ extra: 1 }), j({ v: 1 }), j({ v: "2" }), RELAY_CLAIM + "{", RELAY_CLAIM + "null", "", null].every((t) => verifyRelayClaim(t, q) === null));
    check("it works for that relay, room and question only", [{ relay: "other.example" }, { room: deriveRelayRoom(A, E) }, { nonce: "cd".repeat(32) }].every((o) => verifyRelayClaim(good, { ...q, ...o }) === null));
    const t = deriveRelayRoom(A, B, { topic: "work" });
    check("a topic has its own room and claim", claimer(ann, B, t) === null && !!verifyRelayClaim(claimer(ann, B, t, "work")({ ...q, room: t }), { ...q, room: t }));
  }

  console.log("\n2. Squatters are put out");
  {
    const e1 = await join_(), e2 = await join_(); // no claim: as an old version, or an attacker
    const a = await join_(claimer(ann, B));
    const b = await join_(claimer(bob, A));
    check("two silent squatters: both peers get in and can talk", await until(() => e1.closed && e2.closed) && await talk(a, b) && !a.closed && !b.closed, JSON.stringify([e1.closed, e2.closed, a.closed, b.closed]));
    check("the squatters got nothing of theirs", !e1.got.length && !e2.got.length);
    let again = null; try { again = await join_(); } catch (e) { again = e.message; }
    check("they can't come back while the room is taken", /409/.test(again));
    await leave(a, b);
  }
  {
    const lie = () => RELAY_CLAIM + JSON.stringify({ v: 2, relay: "x", room, nonce: "y", topic: "default", peer: "z", identity: eve.identity.pub, sig: "AAAA" });
    const e1 = await join_(lie), e2 = await join_(() => { throw new Error("never answers"); });
    const t = Date.now(), a = await join_(claimer(ann, B)), b = await join_(claimer(bob, A));
    check("squatters who say they can answer, and lie or stay silent", await until(() => e1.closed && e2.closed) && await talk(a, b), JSON.stringify([e1.closed, e2.closed]));
    check("that costs the peers no more than the time to answer", Date.now() - t < 3000);
    const e3 = await join_(lie);
    check("an outsider with a false claim is turned away", await until(() => e3.closed) && /room is full/.test(e3.closed) && !a.closed && !b.closed && await talk(a, b));
    await leave(a, b);
  }
  {
    const e = await join_(), a = await join_(claimer(ann, B));
    a.ws.sendText("lost to the squatter");
    const b = await join_(claimer(bob, A));
    check("one squatter beside a real peer: only the squatter goes", await until(() => e.closed) && !a.closed && await talk(a, b));
    const a2 = await join_(claimer(ann, B));
    check("a peer that comes back replaces its own dead connection", await until(() => a.closed) && /newer connection/.test(a.closed) && !b.closed && await talk(a2, b));
    await leave(a2, b);
  }
  {
    // A peer can't pretend to be the relay and collect a claim.
    const a = await join_(claimer(ann, B)), e = await join_();
    e.ws.sendText(RELAY_CLAIM + "ab".repeat(32)); e.ws.sendText("after");
    check("a question from the other peer is not passed on or answered", await until(() => a.got.includes("after")) && a.got.length === 1 && e.got.length === 0, JSON.stringify([a.got, e.got]));
    await leave(a, e);
  }
  {
    const old = [await join_(), await join_()]; let r = null;
    try { r = await join_(); } catch (x) { r = x.message; }
    check("clients that make no claim see the relay as before", /409/.test(r) && await talk(old[0], old[1]));
    await leave(...old);
    const named = [await join_(null, "team"), await join_(null, "team")]; r = null;
    try { r = await join_(claimer(ann, B), "team"); } catch (x) { r = x.message; }
    check("a room with a name of its own stays first come, first served", /409/.test(r));
    await leave(...named);
  }

  console.log("\n3. Pairing and tunnels through a squatted room");
  {
    const e = [await join_(), await join_()];
    const o = { endpoint: url, room, timeoutMs: 15000, resendIntervalMs: 200 };
    const [x, y] = await Promise.all([
      runOnlineHandshakeOverRelay({ ...o, role: "initiator", flower: ann, expectPeerFingerprint: B }),
      runOnlineHandshakeOverRelay({ ...o, role: "responder", flower: bob, expectPeerFingerprint: A }),
    ]).catch((err) => [err, err]);
    check("the online pairing goes through", x.peerFingerprint === B && y.peerFingerprint === A, x.message);
    e.forEach((s) => s.ws.close());
    await until(() => relay.stats().rooms === 0);
  }
  {
    let dials = 0;
    const e = await join_();
    const c = createRelayClient({ endpoint: url, room, claim: claimer(ann, B), reconnectBaseMs: 20, onConnect: (conn) => { dials++; conn.in.resume(); conn.out.write("hello\n"); } });
    await c.connect();
    const b = await join_(claimer(bob, A));
    check("a tunnel client whose peer was a squatter connects again and repeats itself", await until(() => dials === 2) && await until(() => b.got.includes("hello")) && !b.closed, `${dials} ${JSON.stringify(b.got)}`);
    c.close(); await leave(e, b);
  }

  console.log("\n4. The commands, and the relay's container image");
  const env = { ...process.env, KEYFLOWER_HOME: dir, KEYFLOWER_PASSPHRASE: "test pass phrase" };
  const must = (...a) => { const r = spawnSync(process.execPath, [CLI, ...a], { encoding: "utf8", env, input: "" }); if (r.status !== 0) throw new Error(`${a.join(" ")}: ${r.stderr}`); return r.stdout; };
  const id = {};
  for (const n of ["ann", "bob"]) { must("plant", "--label", n, "-f", F(`${n}.flower`)); must("id", "export", "-f", F(`${n}.flower`), "-o", F(`${n}.id`)); id[n] = JSON.parse(must("id", "inspect", F(`${n}.id`), "--json")).fingerprint; }
  const cliRoom = deriveRelayRoom(id.ann, id.bob, { topic: "work" });
  const squat = [await join_(null, cliRoom), await join_(null, cliRoom)];
  const pair = (me, peer, role, r) => new Promise((done) => {
    const p = spawn(process.execPath, [CLI, "pair", "--relay", url, "--room", ...r, "--role", role, "--expect", id[peer], "-f", F(`${me}.flower`), "-s", F(`${me}.${role}.${r[0]}`), "--timeout-ms", "20000"], { env, stdio: ["ignore", "ignore", "pipe"] });
    let err = ""; p.stderr.on("data", (d) => { err += d; }); p.on("exit", (code) => done({ code, err }));
  });
  const both = await Promise.all([pair("ann", "bob", "initiator", ["auto", "--topic", "work"]), pair("bob", "ann", "responder", ["auto", "--topic", "work"])]);
  check("kf pair --room auto gets through a squatted room", both.every((r) => r.code === 0) && !both.some((r) => /a name anyone can use/.test(r.err)), both.map((r) => r.err).join());
  squat.forEach((s) => s.ws.close());
  const named = await Promise.all([pair("ann", "bob", "initiator", ["team"]), pair("bob", "ann", "responder", ["team"])]);
  check("with a name of its own it works and says what that means", named.every((r) => r.code === 0 && /a name anyone can use/.test(r.err)), named.map((r) => r.err).join());
  {
    // The files the Dockerfile copies are enough to start the relay.
    const image = F("image"); mkdirSync(image);
    for (const line of readFileSync(join(ROOT, "relay", "Dockerfile"), "utf8").split("\n").filter((l) => l.startsWith("COPY "))) {
      const parts = line.slice(5).trim().split(/\s+/), to = parts.pop();
      for (const from of parts) cpSync(join(ROOT, from), to === "./" ? join(image, from) : join(image, to), { recursive: true });
    }
    const port = await new Promise((r) => { const s = net.createServer().listen(0, () => { const { port: p } = s.address(); s.close(() => r(p)); }); });
    const p = spawn(process.execPath, ["cli.mjs", "relay", "serve", "--listen", `127.0.0.1:${port}`], { cwd: image, env, stdio: ["ignore", "pipe", "pipe"] });
    let out = ""; p.stdout.on("data", (d) => { out += d; }); p.stderr.on("data", (d) => { out += d; });
    const health = await until(() => /listening/.test(out) || p.exitCode !== null) && p.exitCode === null ? await fetch(`http://127.0.0.1:${port}/healthz`).then((r) => r.json()).catch(() => null) : null;
    check("the container's files are enough to run the relay", health?.ok === true && existsSync(join(image, "tunnel", "relay-claim.mjs")), out);
    p.kill("SIGKILL");
  }
} finally { await relay.close(); rmSync(dir, { recursive: true, force: true }); }
console.log(`${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
process.exit(fail ? 1 : 0);
