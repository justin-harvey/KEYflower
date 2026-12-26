// Nobody connects to a peer they have not checked (issue #5, B1).
//   npm run test:unpinned
//
// Every other test pins its peers, so for a long time nothing tested what
// happens without a pin. Here each command that starts trusting a peer runs
// without --expect: it must refuse, print the fingerprint to check, and leave
// nothing behind.

import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createInitiatorBridgeSession, createResponderBridgeSession } from "../tunnel/mcp-bridge.mjs";
import { identityFingerprint, plant, pollen, pollinate } from "../keyflower.mjs";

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
  must("pollinate", "--peer", F("ann.pol"), "--own", F("bob.pol"), "-f", F("bob.flower"));
  must("chat", "start", "--role", "responder", "-f", F("bob.flower"), "-s", F("bob.session"), "--invite", F("bob.invite.json"));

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
    if (name === "kf garden link") { check("kf garden link adds no link", !/bob/.test(readFileSync(F("garden/garden.json"), "utf8"))); continue; }
    const s = args[args.indexOf("-s") + 1];
    check(`${name} leaves no session behind`, !args.includes("-s") || (!existsSync(s) && !existsSync(`${s}.ckpt`)));
  }
  const wrong = "0000 1111 2222 3333 4444 5555 6666 7777";
  for (const [name, args] of Object.entries(COMMANDS)) check(`${name} --allow-unpinned does not switch off a wrong --expect`, (() => { const r = kf([...args, "--expect", wrong, "--allow-unpinned"], { input: "" }); return r.status === 1 && /expected/.test(r.stderr); })());
  const open = kf([...COMMANDS["kf chat start"], "--allow-unpinned"]);
  check("--allow-unpinned goes on, and says so", open.status === 0 && /WARNING: started without checking/.test(open.stderr) && existsSync(F("chat.session")), `${open.status} ${open.stderr}`);
  check("with the right --expect it goes on without a warning", (() => { const r = kf([...COMMANDS["kf chat start"], "--force", "--expect", bobId]); return r.status === 0 && !/WARNING/.test(r.stderr); })());
  for (const c of ["chat", "tunnel", "mcp", "live", "garden"]) check(`kf ${c} --help shows --expect as needed and names the way round`, (() => { const h = kf([c, "--help"]).stdout; return /[^[]--expect FPR\|@alias/.test(h) && h.includes("--allow-unpinned"); })());
  const link = kf([...COMMANDS["kf garden link"], "--allow-unpinned"]);
  check("kf garden link --allow-unpinned links, and warns", link.status === 0 && /WARNING: linked without checking/.test(link.stderr), link.stderr);

  // the library underneath, for anyone calling it from code
  const a = plant({ label: "a" }), b = plant({ label: "b" });
  const pa = pollen(a), pb = pollen(b);
  pollinate(a, pa, pb, { expectPeerFingerprint: identityFingerprint(b) }); pollinate(b, pb, pa, { expectPeerFingerprint: identityFingerprint(a) });
  const { invite } = createResponderBridgeSession({ flower: b });
  const call = (o) => { try { createInitiatorBridgeSession({ flower: a, invite, ...o }); return "ok"; } catch (e) { return e.message; } };
  check("createInitiatorBridgeSession refuses without a pin", /requires pinning the peer/.test(call({})), call({}));
  check("and takes a fingerprint, the public key, or an explicit allowUnpinned", call({ expectPeerFingerprint: identityFingerprint(b) }) === "ok" && call({ peerIdentity: b.identity.pub }) === "ok" && call({ allowUnpinned: true }) === "ok");
} finally { rmSync(dir, { recursive: true, force: true }); }
console.log(`${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
