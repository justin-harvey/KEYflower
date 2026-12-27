// Nobody connects to a peer they have not checked (issue #5, B1), nobody is let
// in without proving who they are, and a session is only resumed with the peer it
// was made with (SECURITY-FINDINGS.md, SF-1a and SF-1b).
//   npm run test:unpinned
//
// Every other test pins its peers, so for a long time nothing tested what
// happens without a pin. Here each command that starts trusting a peer runs
// without --expect: it must refuse, print the fingerprint to check, and leave
// nothing behind.

import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createInitiatorBridgeSession, createResponderBridgeSession } from "../tunnel/mcp-bridge.mjs";
import { createReliableSession } from "../tunnel/reliable-frame.mjs";
import { deriveSharedRoot, identityFingerprint, plant, pollen, pollenBody, pollinate } from "../keyflower.mjs";
import { openSession, sealSession } from "../session.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (m, ok, d = "") => { ok ? pass++ : (fail++, process.exitCode = 1); console.log(`  ${ok ? "✓" : "✗"} ${m}${ok || !d ? "" : `: ${String(d).slice(0, 300)}`}`); };
const dir = mkdtempSync(join(tmpdir(), "kf-unpinned-"));
const F = (n) => join(dir, n);
const kf = (args, extra = {}) => spawnSync(process.execPath, [join(ROOT, "cli.mjs"), ...args], { encoding: "utf8", timeout: 60_000, env: { ...process.env, KEYFLOWER_HOME: dir, KEYFLOWER_PASSPHRASE: "test pass phrase" }, ...extra });
const must = (...a) => { const r = kf(a); if (r.status !== 0) throw new Error(`${a.join(" ")}: ${r.stderr}`); return r; };

try {
  for (const n of ["ann", "bob"]) { must("plant", "--label", n, "-f", F(`${n}.flower`)); must("pollen", "-f", F(`${n}.flower`), "-o", F(`${n}.pol`)); }
  must("live", "prekey", "-o", F("ann.pre"), "--pollen", F("ann.live.pol"), "-f", F("ann.flower"));
  must("live", "prekey", "-o", F("bob.pre"), "--pollen", F("bob.live.pol"), "-f", F("bob.flower"));
  const bobId = (must("id", "export", "-f", F("bob.flower"), "-o", F("bob.id.json")), JSON.parse(must("id", "inspect", F("bob.id.json"), "--json").stdout).fingerprint);
  must("pollinate", "--peer", F("bob.pol"), "--own", F("ann.pol"), "--expect", bobId, "-f", F("ann.flower"));
  const annId = (must("id", "export", "-f", F("ann.flower"), "-o", F("ann.id.json")), JSON.parse(must("id", "inspect", F("ann.id.json"), "--json").stdout).fingerprint);
  {
    const args = ["pollinate", "--peer", F("ann.pol"), "--own", F("bob.pol"), "-f", F("bob.flower")];
    const before = readFileSync(F("bob.flower"), "utf8"), same = () => readFileSync(F("bob.flower"), "utf8") === before;
    const bare = kf(args);
    check("kf pollinate without --expect refuses and shows the fingerprint to check", bare.status === 1 && bare.stdout === "" && bare.stderr.includes(annId) && /needs --expect/.test(bare.stderr) && /--allow-unpinned/.test(bare.stderr), bare.stderr);
    const piped = kf(["pollinate", "--peer", "-", "--own", F("bob.pol"), "-f", F("bob.flower")], { input: readFileSync(F("ann.pol"), "utf8") });
    check("and when the pollen comes through a pipe", piped.status === 1 && piped.stderr.includes(annId), piped.stderr);
    const wrongOne = kf([...args, "--expect", bobId, "--allow-unpinned"]);
    check("kf pollinate --allow-unpinned does not switch off a wrong --expect", wrongOne.status === 1 && /expected/.test(wrongOne.stderr), wrongOne.stderr);
    writeFileSync(F("bent.pol"), JSON.stringify({ ...JSON.parse(readFileSync(F("ann.pol"), "utf8")), sig: JSON.parse(readFileSync(F("bob.pol"), "utf8")).sig }));
    const bent = kf(["pollinate", "--peer", F("bent.pol"), "-f", F("bob.flower")]);
    check("pollen whose signature is wrong is refused for that, and shows no fingerprint to trust", bent.status === 1 && /signature/.test(bent.stderr) && !bent.stderr.includes(annId), bent.stderr);
    check("none of these changed the flower", same());
    const old = join(ROOT, "test", "fixtures");
    const v1 = kf(["pollinate", "--peer", join(old, "v1.pollen.json"), "-f", F("bob.flower")]);
    check("old v1 pollen is refused as before", v1.status === 1 && /suite|CNSA/.test(v1.stderr) && same(), v1.stderr);
    writeFileSync(F("free.flower"), before, { mode: 0o600 });
    const free = kf([...args.slice(0, -1), F("free.flower"), "--allow-unpinned"]);
    check("kf pollinate --allow-unpinned goes on, and warns", free.status === 0 && /WARNING: pollinated without checking/.test(free.stderr) && free.stderr.includes(annId), free.stderr);
    must(...args, "--expect", annId);
  }
  const bobStart = ["chat", "start", "--role", "responder", "-f", F("bob.flower"), "-s", F("bob.session"), "--invite", F("bob.invite.json")];
  const LISTEN = {
    "kf chat start (responder)": bobStart,
    "kf tunnel listen": ["tunnel", "listen", "--listen", `unix://${F("l.sock")}`, "-f", F("bob.flower"), "-s", F("l.session")],
    "kf mcp serve": ["mcp", "serve", "--listen", `unix://${F("m.sock")}`, "-f", F("bob.flower"), "-s", F("m.session"), "--", "cat"],
  };
  for (const [name, args] of Object.entries(LISTEN)) {
    const r = kf(args, { input: "" });
    check(`${name} without --expect refuses: it must be told who may connect`, r.status === 1 && /needs --expect/.test(r.stderr) && /--allow-unpinned/.test(r.stderr), r.stderr);
    check(`${name} leaves no session or invite behind`, !existsSync(args[args.indexOf("-s") + 1]) && !existsSync(F("bob.invite.json")));
  }
  must(...bobStart, "--expect", annId);

  const ann = (s) => ["-f", F("ann.flower"), "-s", F(s)];
  const to = ["--connect", `unix://${F("nobody.sock")}`, "--invite", F("bob.invite.json")];
  const COMMANDS = {
    "kf tunnel connect": ["tunnel", "connect", ...to, "--no-reconnect", ...ann("tunnel.session")],
    "kf mcp connect": ["mcp", "connect", ...to, "--no-reconnect", ...ann("mcp.session")],
    "kf chat start": ["chat", "start", "--role", "initiator", "--invite", F("bob.invite.json"), ...ann("chat.session")],
    "kf live": ["live", "--peer", F("bob.live.pol"), "--prekey", F("ann.pre"), "--inbox", F("in"), "--outbox", F("out"), "--ticks", "1", "--interval", "100", "-f", F("ann.flower")],
  };
  must("garden", "init", "-d", F("garden")); must("garden", "plant", "rose", "-d", F("garden"));
  COMMANDS["kf garden link"] = ["garden", "link", "--plot", "rose", "--peer", F("bob.live.pol"), "--peer-name", "bob", "--inbox", F("gin"), "--outbox", F("gout"), "-d", F("garden")];
  for (const [name, args] of Object.entries(COMMANDS)) {
    const r = kf(args, { input: "" });
    check(`${name} without --expect refuses and shows the fingerprint to check`, r.status === 1 && r.stdout === "" && r.stderr.includes(bobId) && /needs --expect/.test(r.stderr) && /--allow-unpinned/.test(r.stderr), r.stderr);
    if (name === "kf garden link") { check("kf garden link adds no link", JSON.parse(readFileSync(F("garden/garden.json"), "utf8")).edges.length === 0); continue; }
    const s = args[args.indexOf("-s") + 1];
    check(`${name} leaves no session behind`, !args.includes("-s") || (!existsSync(s) && !existsSync(`${s}.ckpt`)));
  }
  const wrong = "0000 1111 2222 3333 4444 5555 6666 7777";
  for (const [name, args] of Object.entries(COMMANDS)) check(`${name} --allow-unpinned does not switch off a wrong --expect`, (() => { const r = kf([...args, "--expect", wrong, "--allow-unpinned"], { input: "" }); return r.status === 1 && /expected/.test(r.stderr); })());
  const open = kf([...COMMANDS["kf chat start"], "--allow-unpinned"]);
  check("--allow-unpinned goes on, and says so", open.status === 0 && /WARNING: started without checking/.test(open.stderr) && existsSync(F("chat.session")), `${open.status} ${open.stderr}`);
  check("with the right --expect it goes on without a warning", (() => { const r = kf([...COMMANDS["kf chat start"], "--force", "--expect", bobId]); return r.status === 0 && !/WARNING/.test(r.stderr); })());
  for (const c of ["pollinate", "chat", "tunnel", "mcp", "live", "garden"]) check(`kf ${c} --help shows --expect as needed and names the way round`, (() => { const h = kf([c, "--help"]).stdout; return /[^[]--expect FPR\|@alias/.test(h) && h.includes("--allow-unpinned"); })());
  const link = kf([...COMMANDS["kf garden link"], "--allow-unpinned"]);
  check("kf garden link --allow-unpinned links, and warns", link.status === 0 && /WARNING: linked without checking/.test(link.stderr), link.stderr);

  // chat: the first message proves who wrote it
  const say = (s, f, text) => { const r = kf(["chat", "send", "--text", text, "-s", F(s), "-o", F(f)]); if (r.status) throw new Error(r.stderr); return JSON.parse(readFileSync(F(f), "utf8")); };
  const hear = (s, f) => kf(["chat", "recv", F(f), "-s", F(s)]);
  const first = say("chat.session", "1.kfmsg", "it is ann");
  writeFileSync(F("bare.kfmsg"), JSON.stringify({ ...first, auth: undefined }));
  const bare = hear("bob.session", "bare.kfmsg");
  check("chat: a first message without proof is refused, and says why", bare.status === 1 && /did not prove who it is/.test(bare.stderr), bare.stderr);
  const got = hear("bob.session", "1.kfmsg");
  check("chat: the real one still opens after that", got.status === 0 && got.stdout === "it is ann", got.stderr);
  say("bob.session", "2.kfmsg", "hi ann"); hear("chat.session", "2.kfmsg");
  check("chat: once the peer has answered, messages carry no proof", first.auth && say("chat.session", "3.kfmsg", "again").auth === undefined);

  // a tunnel resumes only with the peer its session was made with
  const resume = (s, ...more) => kf(["tunnel", "connect", "--connect", `unix://${F("nobody.sock")}`, "--no-reconnect", ...ann(s), ...more], { input: "" });
  const past = (r) => /resumed initiator session/.test(r.stderr);
  const other = resume("chat.session", "--expect", wrong);
  check("resuming with another peer's fingerprint refuses and names both", other.status === 1 && !past(other) && other.stderr.includes(bobId) && other.stderr.includes(wrong), other.stderr);
  check("resuming with the right one, or with none, goes on", past(resume("chat.session", "--expect", bobId)) && past(resume("chat.session")));
  must("chat", "start", "--role", "initiator", "--invite", F("bob.invite.json"), ...ann("open.session"), "--allow-unpinned");
  const unchecked = resume("open.session");
  check("a session nobody checked refuses to resume without --expect", !past(unchecked) && unchecked.stderr.includes(bobId) && /nobody has checked/.test(unchecked.stderr), unchecked.stderr);
  check("--expect settles it for good", past(resume("open.session", "--expect", bobId)) && past(resume("open.session")));
  const st = openSession(readFileSync(F("chat.session"), "utf8"), "test pass phrase"); st.peer = null;
  writeFileSync(F("old.session"), sealSession(st, "test pass phrase"));
  const old = resume("old.session", "--expect", bobId);
  check("a session file from an older version refuses, and says what to do", !past(old) && /does not say who it is with/.test(old.stderr) && /--force/.test(old.stderr), old.stderr);
  const oldOpen = resume("old.session", "--allow-unpinned");
  check("unless --allow-unpinned, with a warning", past(oldOpen) && /WARNING: resuming without checking/.test(oldOpen.stderr), oldOpen.stderr);
  const waiting = kf(["tunnel", "listen", "--listen", `unix://${F("l.sock")}`, "-f", F("bob.flower"), "-s", F("w.session"), "--expect", "1111 " + wrong.slice(5)], { input: "", timeout: 4000 });
  const swapped = kf(["tunnel", "listen", "--listen", `unix://${F("l.sock")}`, "-f", F("bob.flower"), "-s", F("w.session"), "--expect", annId], { input: "", timeout: 4000 });
  check("a listener that waits for one peer is not resumed for another", /responder session ready/.test(waiting.stderr) && swapped.status === 1 && /is with 1111/.test(swapped.stderr), waiting.stderr + swapped.stderr);

  // the library underneath, for anyone calling it from code
  const a = plant({ label: "a" }), b = plant({ label: "b" });
  const pa = pollen(a), pb = pollen(b);
  pollinate(a, pa, pb, { expectPeerFingerprint: identityFingerprint(b) }); pollinate(b, pb, pa, { expectPeerFingerprint: identityFingerprint(a) });
  const aFp = identityFingerprint(a), bFp = identityFingerprint(b);
  const { invite } = createResponderBridgeSession({ flower: b, expectPeerFingerprint: aFp });
  check("createResponderBridgeSession refuses without a pin", (() => { try { createResponderBridgeSession({ flower: b }); return false; } catch (e) { return /requires expectPeerFingerprint/.test(e.message); } })());
  const call = (o) => { try { createInitiatorBridgeSession({ flower: a, invite, ...o }); return "ok"; } catch (e) { return e.message; } };
  check("createInitiatorBridgeSession refuses without a pin", /requires pinning the peer/.test(call({})), call({}));
  check("and takes a fingerprint, the public key, or an explicit allowUnpinned", call({ expectPeerFingerprint: identityFingerprint(b) }) === "ok" && call({ peerIdentity: b.identity.pub }) === "ok" && call({ allowUnpinned: true }) === "ok");

  // Eve recorded both pollen grains and the invite. That gives her the shared root.
  const eve = plant({ label: "eve" });
  const root = Buffer.from(deriveSharedRoot(b.suite, pollenBody(pa), pollenBody(pb)));
  check("(the two grains do give the shared root)", root.equals(Buffer.from(b.rootKey)));
  const tries = async (f) => { try { return { ok: await f() }; } catch (e) { return { err: e.message }; } };
  const listener = (o = {}) => createResponderBridgeSession({ flower: b, expectPeerFingerprint: aFp, ...o });
  const speak = (flower, inv, o = {}) => createInitiatorBridgeSession({ flower, sharedRoot: root, invite: inv, expectPeerFingerprint: bFp, ...o }).actor;
  for (const hybrid of [false, true]) {
    const h = hybrid ? " (hybrid)" : "";
    const r = listener({ hybrid });
    const e1 = await tries(async () => r.actor.recv(await speak(eve, r.invite).send("let me in")));
    check(`a stranger with both grains and the invite is refused${h}`, /the other side is .* expected/.test(e1.err || ""), JSON.stringify(e1));
    const forged = await speak(eve, r.invite).send("let me in"); const real = await speak(a, r.invite).send("hello");
    check(`and with the real peer's proof on their own message${h}`, /proof of identity is invalid/.test((await tries(() => r.actor.recv({ ...forged, auth: real.auth }))).err || ""));
    check(`and with the peer's public key and their own signature${h}`, /proof of identity is invalid/.test((await tries(() => r.actor.recv({ ...forged, auth: { identity: real.auth.identity, sig: forged.auth.sig } }))).err || ""));
    check(`and with junk for a proof${h}`, (await Promise.all([null, 1, {}, { identity: 1, sig: 2 }, { identity: "x", sig: "y" }].map((auth) => tries(() => r.actor.recv({ ...forged, auth }))))).every((x) => x.err));
    check(`the real peer gets in after all that${h}`, (await tries(() => r.actor.recv(real))).ok === "hello" && (await r.actor.stats()).peer.checked);
    const r2 = listener({ hybrid });
    check(`a proof made for one invite does not work on another${h}`, !!(await tries(() => r2.actor.recv(real))).err);
  }
  {
    const r = listener(); const s = speak(a, r.invite);
    const m = []; for (let i = 0; i < 18; i++) m.push(await s.send(`m${i}`));
    check("losing the first message does no harm: the next ones carry the proof too", (await tries(() => r.actor.recv(m[3]))).ok === "m3" && (await tries(() => r.actor.recv(m[0]))).ok === "m0" && (await tries(() => r.actor.recv(m[17]))).ok === "m17");
    check("the proof stops after 16 messages", m.filter((x) => x.auth).length === 16);
  }
  {
    const open = listener({ expectPeerFingerprint: null, allowUnpinned: true });
    const { auth, ...bareMsg } = await speak(a, open.invite).send("old version");
    check("allowUnpinned lets a peer without proof in, and records nothing as checked", auth && (await tries(() => open.actor.recv(bareMsg))).ok === "old version" && !(await open.actor.stats()).peer);
    const both = listener({ allowUnpinned: true });
    check("but never someone who proves to be somebody else", /expected/.test((await tries(async () => both.actor.recv(await speak(eve, both.invite).send("hi")))).err || ""));
  }
  {
    // Repair (rekey): the listener offers new keys to anyone who claims to be ahead.
    // Taking up that offer needs the peer's signature, not just the shared root.
    const r = listener(); const s = speak(a, r.invite);
    const relB = createReliableSession({ actor: r.actor, role: "responder", flower: b, expectPeerFingerprint: aFp });
    const relA = createReliableSession({ actor: s, role: "initiator", flower: a, expectPeerFingerprint: bFp });
    await relB.recv((await relA.send("one")).line);
    const offer = (await relB.recv({ v: 1, type: "ack", epoch: 5, ack: 0 })).outboundLines[0];
    const eveB = Object.assign(plant({ label: "eve2" }), { rootKey: Buffer.from(root) });
    const relE = createReliableSession({ actor: speak(eveB, r.invite), role: "initiator", flower: eveB, expectPeerFingerprint: bFp });
    const took = (await relE.recv(offer)).outboundLines;
    const e = await tries(() => relB.recv(took[0]));
    check("a stranger cannot take over a running tunnel through its repair step", /the other side is .* expected/.test(e.err || ""), JSON.stringify(e));
    const fixed = (await relA.recv(offer)).outboundLines;
    check("the real peer still can, and the tunnel goes on", (await tries(() => relB.recv(fixed[0]))).ok?.kind === "rekey_committed" && (await relB.recv((await relA.send("two")).line)).plaintext === "two" && (await r.actor.stats()).peer.checked);
  }
} finally { rmSync(dir, { recursive: true, force: true }); }
console.log(`${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
