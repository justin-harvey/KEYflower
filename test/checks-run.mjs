// A check you asked for runs, or the command stops (SECURITY-FINDINGS.md, SF-2 to
// SF-5).
//   npm run test:checks
//
// The mistake these guard against: an option that asks for a check is misspelled,
// empty, given to a command that does not know it, or points at a file that is not
// there, and the command goes on as if nothing had been asked.

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(ROOT, "cli.mjs"), MOCK = join(ROOT, "test", "fixtures", "mock-mcp-server.mjs");
let pass = 0, fail = 0;
const check = (m, ok, d = "") => { ok ? pass++ : (fail++, process.exitCode = 1); console.log(`  ${ok ? "✓" : "✗"} ${m}${ok || !d ? "" : `: ${String(d).slice(0, 900)}`}`); };
const dir = mkdtempSync(join(tmpdir(), "kf-checks-"));
const F = (n) => join(dir, n);
const env = { ...process.env, KEYFLOWER_HOME: dir, KEYFLOWER_PASSPHRASE: "test pass phrase" };
const kf = (args, extra = {}) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 60_000, env, input: "", ...extra });
const must = (...a) => { const r = kf(a); if (r.status !== 0) throw new Error(`${a.join(" ")}: ${r.stderr}`); return r; };
const refused = (m, args, re) => { const r = kf(args); check(m, r.status === 1 && r.stdout === "" && re.test(r.stderr), `${r.status} ${r.stdout}${r.stderr}`); };

try {
  console.log("\n1. An option is read, or it is an error");
  const fpr = {};
  for (const n of ["ann", "bob"]) { must("plant", "--label", n, "-f", F(`${n}.flower`)); must("id", "export", "-f", F(`${n}.flower`), "-o", F(`${n}.id`)); fpr[n] = JSON.parse(must("id", "inspect", F(`${n}.id`), "--json").stdout).fingerprint; }
  writeFileSync(F("doc"), "hello"); must("id", "sign", F("doc"), "-f", F("ann.flower"), "-o", F("doc.kfsig"));
  const v = ["id", "verify", F("doc"), "--sig", F("doc.kfsig")];
  check("--expect=FPR works like --expect FPR", kf([...v, `--expect=${fpr.ann}`]).status === 0);
  refused("--expect=WRONG refuses", [...v, `--expect=${fpr.bob}`], /expected/);
  refused("a misspelled --expct refuses", [...v, "--expct", fpr.bob], /unknown option "--expct"/);
  refused("a single-dash -expect refuses", [...v, "-expect", fpr.bob], /unknown option "-expect"/);
  refused("--expect without a value refuses", [...v, "--expect"], /--expect needs a value/);
  refused("--expect with an empty value refuses", [...v, "--expect", ""], /--expect must be/);
  refused("--expect= refuses", [...v, "--expect="], /--expect must be/);
  refused("a check the command does not have refuses", ["info", "-f", F("ann.flower"), "--expect", fpr.bob], /does not use --expect/);
  refused("a switch given a value refuses", ["info", "-f", F("ann.flower"), "--json=yes"], /takes no value/);
  {
    // every option the code reads is in the help, so the check above can't refuse a real one
    const help = must("help").stdout;
    const listed = new Set([...help.matchAll(/--([a-z][a-z0-9-]*)/g)].map((m) => m[1]).concat("file", "out", "num", "label", "session", "dir", "help", "stall"));
    const used = new Set(["cli.mjs", "stego-cli.mjs", ...readdirSync(join(ROOT, "agent")).map((f) => join("agent", f))].flatMap((f) => [...readFileSync(join(ROOT, f), "utf8").matchAll(/\bopts(?:\.([a-zA-Z]\w*)|\["([a-z0-9-]+)"\])/g)].map((m) => m[1] ?? m[2])));
    const missing = [...used].filter((k) => !listed.has(k));
    check(`the help lists every option the code reads (${used.size})`, used.size > 80 && missing.length === 0, missing.join(", "));
  }

  console.log("\n2. What was checked is said, and a named list has to exist");
  check("id verify says when the signer is not pinned", /NOT pinned/.test(kf(v).stdout) && /NOT pinned/.test(kf(["id", "verify", F("ann.id")]).stdout));
  check("and not when it is", !/NOT pinned/.test(kf([...v, "--expect", fpr.ann]).stdout));
  must("id", "revoke", "-f", F("ann.flower"), "--reason", "compromised", "-o", F("ann.revoke.json"));
  must("id", "crl", "import", F("ann.revoke.json"), "--crl", F("list.json"));
  refused("--crl with the list refuses the revoked signer", [...v, "--crl", F("list.json")], /revoked/);
  refused("--crl with a name that is not there refuses", [...v, "--crl", F("lits.json")], /no revocation list at/);
  refused("so does asking that list", ["id", "crl", "list", "--crl", F("lits.json")], /no revocation list at/);
  check("without --crl, no list yet is fine", kf(v).status === 0);

  console.log("\n3. A garden's tool policy can't get lost");
  const G = F("garden");
  must("garden", "init", "-d", G); for (const p of ["hub", "acme"]) must("garden", "plant", p, "-d", G); must("garden", "link", "hub", "acme", "-d", G);
  const serve = async (more = [], { call = true, client: clientMore = ["--no-garden-policy"], wait = 200 } = {}) => {
    const sock = F("g.sock");
    const srv = spawn(process.execPath, [CLI, "mcp", "serve", "--garden", G, "--plot", "hub", "--peer", "acme", "--listen", `unix://${sock}`, "--no-reconnect", ...more, "--", process.execPath, MOCK], { env, stdio: ["ignore", "ignore", "pipe"] });
    let err = "", code = null; srv.stderr.on("data", (d) => { err += d; }); srv.on("exit", (c) => { code = c; });
    for (let i = 0; i < 200 && code === null && !/listening on/.test(err); i++) await new Promise((r) => setTimeout(r, 50));
    let out = "", cerr = "";
    if (code === null && call) {
      const c = spawn(process.execPath, [CLI, "mcp", "connect", "--garden", G, "--plot", "acme", "--peer", "hub", "--connect", `unix://${sock}`, "--no-reconnect", ...clientMore], { env, stdio: ["pipe", "pipe", "pipe"] });
      c.stderr.on("data", (d) => { cerr += d; });
      c.stdout.on("data", (d) => { out += d; });
      c.stdin.write('{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}\n');
      for (let i = 0; i < wait && !/"id":2/.test(out); i++) await new Promise((r) => setTimeout(r, 50));
      c.kill("SIGKILL");
    }
    srv.kill("SIGKILL"); await new Promise((r) => (srv.exitCode === null && srv.signalCode === null ? srv.on("exit", r) : r()));
    return { err, code, out, cerr };
  };
  const open = await serve();
  check("with no policy the listener says that every tool is open", /no policy: every tool is open/.test(open.err) && /"result"/.test(open.out), open.err + open.out);
  must("garden", "policy", "grant", "acme", "--tools", "other", "-d", G);
  const denied = await serve();
  check("with a policy the call is refused", /Policy denied/.test(denied.out), denied.err.slice(-600) + "|" + denied.out);
  const both = await serve([], { client: [], wait: 40 });
  check("when both ends refuse, they do not answer each other forever", both.cerr.split("policy denied").length === 2, both.cerr.split("policy denied").length - 1);
  renameSync(join(G, "policy.json"), join(G, "gone.json"));
  const lost = await serve();
  check("with the policy file missing nothing is served", lost.code === 1 && !/listening on/.test(lost.err) && lost.out === "", lost.err + lost.out);
  const waived = await serve(["--no-garden-policy"], { call: false });
  check("unless you say so", /listening on/.test(waived.err), waived.err);

  console.log("\n4. A revocation ends a tunnel that is already running");
  must("id", "export", "-f", join(G, "plots", "acme.flower"), "-o", F("acme.id")); must("id", "revoke", "-f", join(G, "plots", "acme.flower"), "--reason", "compromised", "-o", F("acme.revoke.json"));
  for (const crl of [[], ["--crl", F("list.json")]]) {
    const srv = spawn(process.execPath, [CLI, "mcp", "serve", "--garden", G, "--plot", "hub", "--peer", "acme", "--listen", `unix://${F("r.sock")}`, "--no-garden-policy", ...crl, "--", process.execPath, MOCK], { env, stdio: ["ignore", "ignore", "pipe"] });
    let err = ""; srv.stderr.on("data", (d) => { err += d; });
    for (let i = 0; i < 200 && !/listening on/.test(err); i++) await new Promise((r) => setTimeout(r, 50));
    const ended = new Promise((r) => srv.on("exit", r));
    must("id", "crl", "import", F("acme.revoke.json"), ...crl);
    const code = await Promise.race([ended, new Promise((r) => setTimeout(() => r("still running"), 8000))]);
    srv.kill("SIGKILL");
    check(`within seconds, with ${crl.length ? "a named" : "the default"} list`, code === 1 && /was revoked: closing the tunnel/.test(err), `${code} ${err}`);
    if (!crl.length) rmSync(join(dir, "revoked.json"));
  }
  must("id", "challenge", "--audience", "me", "-o", F("ch.json")); must("id", "prove", F("ch.json"), "-f", F("bob.flower"), "-o", F("proof.json"));
  const proof = ["id", "verify-proof", F("proof.json"), "--audience", "me"];
  check("id verify-proof says when it was not checked against your challenge", /recorded proof would pass/.test(kf(proof).stdout) && !/recorded proof|NOT/.test(kf([...proof, "--challenge", F("ch.json"), "--expect", fpr.bob]).stdout));

  console.log("\n5. --hybrid is hybrid");
  for (const n of ["ann", "bob"]) must("pollen", "-f", F(`${n}.flower`), "-o", F(`${n}.pol`));
  must("pollinate", "-f", F("ann.flower"), "--own", F("ann.pol"), "--peer", F("bob.pol"), "--expect", fpr.bob);
  must("chat", "start", "--role", "responder", "-f", F("bob.flower"), "-s", F("bob.s"), "--invite", F("inv"), "--expect", fpr.ann);
  refused("chat start --hybrid with an invite that is not refuses", ["chat", "start", "--role", "initiator", "-f", F("ann.flower"), "-s", F("ann.s"), "--invite", F("inv"), "--expect", fpr.bob, "--hybrid"], /not hybrid/);
  refused("tunnel connect --hybrid too", ["tunnel", "connect", "--connect", `unix://${F("x")}`, "-f", F("ann.flower"), "-s", F("ann.s"), "--invite", F("inv"), "--expect", fpr.bob, "--hybrid"], /not hybrid/);

  console.log("\n6. One bad line does not spoil a chat");
  must("pollinate", "-f", F("bob.flower"), "--own", F("bob.pol"), "--peer", F("ann.pol"), "--expect", fpr.ann);
  must("chat", "start", "--role", "responder", "-f", F("bob.flower"), "-s", F("bob.s"), "--invite", F("inv"), "--expect", fpr.ann, "--force");
  must("chat", "start", "--role", "initiator", "-f", F("ann.flower"), "-s", F("ann.s"), "--invite", F("inv"), "--expect", fpr.bob);
  const good = must("chat", "send", "--text", "still here", "-s", F("ann.s")).stdout.trim();
  const m = JSON.parse(good), bad = JSON.stringify({ ...m, tag: Buffer.alloc(16).toString("base64") });
  const live = kf(["chat", "live", "-s", F("bob.s")], { input: `${bad}\n${good}\n:q\n` });
  check("kf chat live opens the good line after a forged one", /cannot decrypt/.test(live.stderr) && live.stdout.trim() === "still here", live.stdout + live.stderr);
} finally { rmSync(dir, { recursive: true, force: true }); }
console.log(`${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
