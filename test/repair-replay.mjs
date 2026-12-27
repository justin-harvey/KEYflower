// Repairing a tunnel, refusing a recorded first message, and revoking a peer while
// a flower or garden is live (SECURITY-FINDINGS.md, SF-10 to SF-12).
//   npm run test:repair

import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createOnlineInitiator, createOnlineResponder } from "../handshake.mjs";
import { identityFingerprint, plant } from "../keyflower.mjs";
import { responderPrekey } from "../ratchet.mjs";
import { openSession, sealSession } from "../session.mjs";
import { createTunnelActor } from "../src/tunnel-session.mjs";
import { createInitiatorBridgeSession, createResponderBridgeSession } from "../tunnel/mcp-bridge.mjs";
import { usedMessageLog } from "../tunnel/lifecycle.mjs";
import { createReliableSession } from "../tunnel/reliable-frame.mjs";
import { randomBytes } from "../src/suite.mjs";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "cli.mjs");
let pass = 0, fail = 0;
const check = (m, ok, d = "") => { ok ? pass++ : (fail++, process.exitCode = 1); console.log(`  ${ok ? "✓" : "✗"} ${m}${ok || !d ? "" : `: ${String(d).slice(0, 600)}`}`); };
const tries = async (f) => { try { return { ok: await f() }; } catch (e) { return { err: e.message }; } };
const dir = mkdtempSync(join(tmpdir(), "kf-repair-"));
const F = (n) => join(dir, n);
const PASS = "test pass phrase";
const ann = plant({ label: "ann" }), bob = plant({ label: "bob" }); // never pollinated: kf pair only
const annFp = identityFingerprint(ann), bobFp = identityFingerprint(bob);
const ends = (a, b, hybrid = false) => ({
  a: createReliableSession({ actor: a, role: "initiator", flower: ann, expectPeerFingerprint: bobFp, hybrid }),
  b: createReliableSession({ actor: b, role: "responder", flower: bob, expectPeerFingerprint: annFp, hybrid }),
});
const paired = (hybrid = false) => {
  const o = { room: "repair-room", hybrid };
  const i = createOnlineInitiator(ann, { ...o, expectPeerFingerprint: bobFp }), r = createOnlineResponder(bob, { ...o, expectPeerFingerprint: annFp });
  const h = r.acceptHello(i.hello), fi = i.finish(h.accept);
  return [fi.session, h.finish(fi.confirm).session];
};
const say = async (from, to, text) => (await to.recv((await from.send(text)).line)).plaintext === text;
// The listener offers new keys to a peer that claims to be ahead; the initiator takes them up.
const repair = async ({ a, b }, epoch) => {
  const offer = (await b.recv({ v: 1, type: "ack", epoch, ack: 0 })).outboundLines[0];
  const took = await a.recv(offer);
  return { offer: JSON.parse(offer), took, done: await b.recv(took.outboundLines[0]) };
};

try {
  console.log("\n1. A tunnel made with kf pair can be repaired");
  for (const hybrid of [false, true]) {
    const h = hybrid ? " (hybrid)" : "";
    const [sa, sb] = paired(hybrid);
    const t = ends(createTunnelActor({ state: sa }), createTunnelActor({ state: sb }), hybrid);
    check(`it works before${h}`, await say(t.a, t.b, "one") && await say(t.b, t.a, "two"));
    const r1 = await tries(() => repair(t, 5));
    check(`repair succeeds${h}`, r1.ok?.done.kind === "rekey_committed" && r1.ok.offer.root === "session", JSON.stringify(r1.err));
    check(`and both ways work after it${h}`, await say(t.a, t.b, "three") && await say(t.b, t.a, "four"));
    const r2 = await tries(() => repair(t, 20));
    check(`and a second repair, and after${h}`, r2.ok?.done.kind === "rekey_committed" && await say(t.a, t.b, "five") && await say(t.b, t.a, "six"), r2.err);
  }
  {
    const [sa, sb] = paired();
    const again = (st) => createTunnelActor({ state: openSession(sealSession(st, PASS), PASS) });
    const t = ends(again(sa), again(sb));
    check("the repair secret survives saving the session", (await tries(() => repair(t, 3))).ok?.done.kind === "rekey_committed" && await say(t.a, t.b, "saved"));
  }
  {
    // The answer is lost and the listener restarts: it forgets the offer, the other end has moved on.
    const [sa, sb] = paired();
    const actor = createTunnelActor({ state: sb });
    const t = ends(createTunnelActor({ state: sa }), actor);
    await say(t.a, t.b, "one");
    await t.a.recv((await t.b.recv({ v: 1, type: "ack", epoch: 4, ack: 0 })).outboundLines[0]);
    const b2 = ends(createTunnelActor({ state: paired()[0] }), actor).b;
    const next = await b2.recv((await t.a.send("lost?")).line); // from an epoch b2 does not know
    const took = await t.a.recv(next.outboundLines[0]);
    check("an interrupted repair is repaired by the next one", (await b2.recv(took.outboundLines[0])).kind === "rekey_committed" && await say(t.a, b2, "found"));
  }
  {
    const [sa, sb] = paired(); sa.repair = null; sb.repair = null;
    const t = ends(createTunnelActor({ state: sa }), createTunnelActor({ state: sb }));
    const offer = (await t.b.recv({ v: 1, type: "ack", epoch: 5, ack: 0 })).outboundLines[0];
    check("a session from an older version still offers the old way", JSON.parse(offer).root === undefined);
    const [na, nb] = paired(); na.repair = null;
    const u = ends(createTunnelActor({ state: na }), createTunnelActor({ state: nb }));
    const r = await tries(() => repair(u, 5));
    check("an end without a repair secret says so and stays where it was", /pair again/.test(r.err || "") && await say(u.a, u.b, "still fine"), r.err);
  }
  {
    // Garden tunnels: the ends share only the link's root, never a flower's.
    const root = randomBytes(32);
    const r = createResponderBridgeSession({ flower: bob, sharedRoot: root, expectPeerFingerprint: annFp });
    const t = ends(createInitiatorBridgeSession({ flower: ann, sharedRoot: root, invite: r.invite, expectPeerFingerprint: bobFp }).actor, r.actor);
    await say(t.a, t.b, "hi");
    check("a garden tunnel can be repaired too", (await tries(() => repair(t, 2))).ok?.done.kind === "rekey_committed" && await say(t.a, t.b, "again"));
  }

  console.log("\n2. A recorded first message opens nothing");
  {
    const root = randomBytes(32), prekey = responderPrekey(2), log = usedMessageLog(F("used"));
    const listen = (o = {}) => createResponderBridgeSession({ flower: bob, sharedRoot: root, prekey, expectPeerFingerprint: annFp, onFirstMessage: log, ...o });
    const speak = (inv) => createInitiatorBridgeSession({ flower: ann, sharedRoot: root, invite: inv, expectPeerFingerprint: bobFp }).actor;
    const one = listen(), a = speak(one.invite);
    const m0 = await a.send("pay 5"), m1 = await a.send("pay 6");
    check("the first time it is accepted", await one.actor.recv(m0) === "pay 5" && await one.actor.recv(m1) === "pay 6");
    const two = listen();
    check("on a new session with the same prekey it is refused", /used before/.test((await tries(() => two.actor.recv(m0))).err || ""));
    check("and so is the one after it", /used before/.test((await tries(() => two.actor.recv(m1))).err || ""));
    check("a new conversation from the peer still opens it", await two.actor.recv(await speak(two.invite).send("hello")) === "hello");
    const f = { sessionFile: F("w.s"), passphrase: PASS };
    const w = listen(f), saved = readFileSync(F("w.s"), "utf8"), c = await speak(w.invite).send("once");
    await w.actor.recv(c);
    const back = createTunnelActor({ state: openSession(saved, PASS), onFirstMessage: log });
    check("the same waiting session may take it again (it stopped before it could save)", await back.recv(c) === "once");
    check("the notes hold no secret and are private", readdirSync(F("used")).length === 3 && readdirSync(F("used")).every((n) => /^[0-9a-f]{64}$/.test(n) && /^[0-9a-f]{32}$/.test(readFileSync(join(F("used"), n), "utf8"))));
  }

  console.log("\n3. Revoking a peer while a flower or a garden is live");
  const env = { ...process.env, KEYFLOWER_HOME: dir, KEYFLOWER_PASSPHRASE: PASS };
  const must = (...a) => { const r = spawnSync(process.execPath, [CLI, ...a], { encoding: "utf8", env, input: "" }); if (r.status !== 0) throw new Error(`${a.join(" ")}: ${r.stderr}`); return r.stdout; };
  const run = (args) => {
    const p = spawn(process.execPath, [CLI, ...args], { env, stdio: ["pipe", "pipe", "pipe"] });
    const s = { p, out: "", code: null }; p.stdout.on("data", (d) => { s.out += d; }); p.stderr.on("data", (d) => { s.out += d; }); p.on("exit", (c) => { s.code = c ?? "killed"; });
    s.until = async (f, ms = 15000) => { for (const t = Date.now(); Date.now() - t < ms && !f(s);) await new Promise((r) => setTimeout(r, 50)); return f(s); };
    return s;
  };
  for (const n of ["ann", "bob"]) { must("plant", "--label", n, "-f", F(`${n}.flower`)); must("live", "prekey", "-o", F(`${n}.pre`), "--pollen", F(`${n}.pol`), "-f", F(`${n}.flower`)); must("id", "revoke", "-f", F(`${n}.flower`), "--reason", "compromised", "-o", F(`${n}.rev`)); }
  const id = identityFingerprint(JSON.parse(readFileSync(F("bob.pol"), "utf8")));
  must("pollinate", "-f", F("ann.flower"), "--own", F("ann.pol"), "--peer", F("bob.pol"), "--expect", id);
  const live = run(["live", "--peer", F("bob.pol"), "--expect", id, "--prekey", F("ann.pre"), "--inbox", F("in"), "--outbox", F("out"), "--interval", "300", "--json", "-f", F("ann.flower")]);
  check("(kf live is running)", await live.until((s) => /"tick"/.test(s.out)), live.out);
  must("id", "crl", "import", F("bob.rev"));
  check("kf live stops within seconds, with an error", await live.until((s) => s.code !== null, 8000) && live.code === 1 && /was revoked/.test(live.out) && /"peer revoked"/.test(live.out), `${live.code} ${live.out.slice(-500)}`);
  live.p.kill("SIGKILL");

  const G = F("g"); must("garden", "init", "-d", G); for (const n of ["hub", "one", "two"]) must("garden", "plant", n, "-d", G);
  must("garden", "link", "hub", "one", "-d", G); must("garden", "link", "hub", "two", "-d", G);
  must("id", "revoke", "-f", join(G, "plots", "one.flower"), "--reason", "compromised", "-o", F("one.rev"));
  const garden = () => run(["garden", "live", "-d", G, "--json", "--transport", "memory", "--interval", "300", "--migrate-ms", "200"]);
  const g1 = garden();
  check("(the garden is live, with both links)", await g1.until((s) => /"migrated","link":"hub--one/.test(s.out) && /"migrated","link":"hub--two/.test(s.out)), g1.out.slice(-600));
  must("id", "crl", "import", F("one.rev"));
  check("kf garden live cuts the revoked link", await g1.until((s) => /"event":"revoked","link":"hub--one"/.test(s.out), 8000), g1.out.slice(-600));
  const at = g1.out.length; await g1.until((s) => /"migrated","link":"hub--two/.test(s.out.slice(at)));
  check("and the other link goes on", /"migrated","link":"hub--two/.test(g1.out.slice(at)) && !/"migrated","link":"hub--one/.test(g1.out.slice(at)) && g1.code === null);
  g1.p.kill("SIGKILL");
  const g2 = garden();
  await g2.until((s) => /"migrated","link":"hub--two/.test(s.out));
  check("started again, the revoked link is never used", /"event":"revoked","link":"hub--one"/.test(g2.out) && !/"(sent|migration-sent|migrated)","link":"hub--one/.test(g2.out), g2.out.slice(-600));
  g2.p.kill("SIGKILL");
  must("garden", "retire", "one", "-d", G);
  check("retiring a plot removes its notes of used messages", !existsSync(join(G, "sessions", "used", "hub--one")));
} finally { rmSync(dir, { recursive: true, force: true }); }
console.log(`${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
