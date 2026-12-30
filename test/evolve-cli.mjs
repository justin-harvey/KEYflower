// The evolving-genome commands, from planting to recovery with a real picture.
//
//   node test/evolve-cli.mjs      (about two minutes: it draws and reads pictures)
//
// Pictures need signed flower rules, so this runs in a copy of the program whose
// rules are signed with a throwaway key.

import { spawnSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync, cpSync, readFileSync, writeFileSync, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { identityKeypair, suite, CURRENT } from "../src/suite.mjs";
import { signPack } from "../pack-signature.mjs";
import { WORDS, newPhrase } from "../evolve/phrase.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const tmp = mkdtempSync(join(tmpdir(), "kf-evolve-cli-"));
const app = join(tmp, "app"), at = (f) => join(tmp, f);
let failed = 0;
const ok = (c, m, r) => { console.log(`  ${c ? "✓" : "✗"} ${m}`); if (!c) { failed++; process.exitCode = 1; if (r) console.log(r.stdout, r.stderr); } };
const env = { ...process.env, KEYFLOWER_PASSPHRASE: "flower pass" };
const run = (args, more = {}, cwd = app) => spawnSync(process.execPath, [join(cwd, "evolve/cli.mjs"), ...args], { env: { ...env, ...more }, encoding: "utf8" });

try {
  for (const f of ["src", "evolve", "site/lib", "site/flowers", "keys", "keyflower.mjs", "storage.mjs", "ratchet.mjs", "session.mjs", "stego.mjs", "stego-read-worker.mjs", "pack-signature.mjs", "package.json"]) cpSync(join(ROOT, f), join(app, f), { recursive: true });
  const F = at("flower");
  let r = run(["plant", F, "--label", "demo"]);
  const fpr = r.stdout.trim();
  ok(r.status === 0 && /^([0-9a-f]{4} ){7}[0-9a-f]{4}$/.test(fpr), "plant prints the flower's fingerprint", r);
  writeFileSync(at("note.txt"), "the note");
  r = run(["seal", F, at("note.txt")]);
  ok(r.status === 0 && !readFileSync(at("note.txt.kfx")).includes("the note"), "seal locks a file", r);
  r = run(["checkpoint", F, "--times", "3"]);
  ok(r.status === 0 && /^checkpoint 3,/.test(r.stdout), "checkpoint moves the key on", r);
  r = run(["open", F, at("note.txt.kfx"), "-o", at("back.txt")]);
  ok(r.status === 0 && readFileSync(at("back.txt"), "utf8") === "the note", "open gives it back, three keys later", r);
  ok(run(["open", F, at("note.txt.kfx"), "-o", at("back.txt")]).status === 1, "nothing is ever overwritten");
  ok(/recovery +off/.test(run(["status", F]).stdout), "status says that there is no recovery kit");
  ok(/wrong passphrase/.test(run(["status", F], { KEYFLOWER_PASSPHRASE: "x" }).stderr), "a wrong passphrase is refused");
  ok([["nope"], ["plant"], ["status", F, "--force"], ["checkpoint", F, "--times", "0"], ["picture", F], ["picture", F, "-o", "x.jpg"]].every((a) => run(a).status === 1), "mistyped commands are refused");

  r = run(["draw", F, "-o", at("f.png")]);
  ok(r.status === 0 && /family \d+/.test(r.stdout) && readFileSync(at("f.png")).subarray(1, 4).toString() === "PNG", "draw makes a portrait", r);
  r = run(["page", F, "-o", at("t.html")]);
  ok(r.status === 0 && /^<!DOCTYPE html>/.test(readFileSync(at("t.html"), "utf8")), "page makes a web page", r);

  // Two friends, by files only
  const [X, Y] = [at("x"), at("y")], fx = run(["plant", X]).stdout.trim(), fy = run(["plant", Y]).stdout.trim();
  ok(run(["invite", X, "yan", "-o", at("inv")]).status === 1 && !existsSync(at("inv")), "no invite without a fingerprint");
  r = run(["invite", X, "yan", "--expect", fy, "-o", at("inv")]);
  ok(r.status === 0 && r.stderr.includes(fx), "invite writes a file and says which fingerprint to pass on", r);
  r = run(["join", Y, "xia", at("inv"), "--expect", fx, "-o", at("ans")]);
  ok(r.status === 0 && run(["receive", X, at("ans")]).stderr.includes("paired with yan"), "join answers, receive pairs", r);
  writeFileSync(at("plan.txt"), "the plan");
  run(["send", X, "yan", at("plan.txt"), "-o", at("m1")]);
  r = run(["receive", Y, at("m1")]);
  ok(r.status === 1 && /"plan.txt", 8 bytes/.test(r.stderr), "a file is not dropped just because -o was forgotten", r);
  r = run(["receive", Y, at("m1"), "-o", at("plan2")]);
  ok(r.status === 0 && readFileSync(at("plan2"), "utf8") === "the plan", "send and receive carry a file", r);
  run(["send", Y, "xia", "-o", at("m2")]); run(["receive", X, at("m2")]);
  cpSync(X, at("xcopy"), { recursive: true });
  run(["send", at("xcopy"), "yan", "-o", at("m3")]); run(["send", X, "yan", "-o", at("m4")]);
  ok(run(["receive", Y, at("m3")]).status === 0, "a copy gets one message through");
  r = run(["receive", Y, at("m4")]);
  ok(r.status === 1 && /"xia" was cloned/.test(r.stderr) && /CLONED/.test(run(["friends", Y]).stdout), "...and the next one from the original raises the alert", r);
  run(["alert", Y, "xia", "-o", at("proof")]);
  ok(/^PROVEN/.test(run(["proof", at("proof")]).stdout) && /^NOT A PROOF/.test(run(["proof", at("inv")]).stdout), "the proof can be checked by anyone");
  ok(run(["forget", Y, "xia"]).status === 0 && run(["friends", Y]).stdout === "", "forget ends a pairing");
  // the owner's side of it
  const [V, W] = [at("v"), at("w")], fv = run(["plant", V]).stdout.trim(), fw = run(["plant", W]).stdout.trim();
  run(["invite", V, "wim", "--expect", fw, "-o", at("i2")]); run(["join", W, "vic", at("i2"), "--expect", fv, "-o", at("a2")]); run(["receive", V, at("a2")]);
  run(["send", V, "wim", "-o", at("b1m")]); run(["receive", W, at("b1m")]);
  cpSync(W, at("wcopy"), { recursive: true });
  run(["send", at("wcopy"), "vic", "-o", at("c1")]); run(["receive", V, at("c1")]); run(["send", V, "wim", "-o", at("c2")]);
  const told = run(["receive", W, at("c2")]);
  r = run(["status", W]);
  ok(/SOMEBODY ELSE HAS A COPY/.test(told.stderr) && r.status === 1 && /SOMEBODY ELSE HAS A COPY/.test(r.stderr), "an owner whose flower was copied is told by a friend's message, at once and in status", told);

  // Rules that are not signed: no picture is made at all.
  rmSync(join(app, "site/flowers/lib/bouquet-pack.sig.json"), { force: true });
  r = run(["picture", F, "-o", at("key.png")]);
  ok(r.status === 1 && /flower rules cannot be trusted/.test(r.stderr) && !existsSync(at("key.png")), "without signed flower rules no picture is made", r);
  const k = identityKeypair(suite(CURRENT)), pub = { suite: CURRENT, pub: k.pub };
  writeFileSync(join(app, "keys/release.pub"), JSON.stringify(pub));
  writeFileSync(join(app, "site/flowers/lib/bouquet-pack.sig.json"), JSON.stringify(signPack({ key: { suite: CURRENT, priv: k.priv }, pub })));

  r = run(["picture", F, "-o", at("key.png")]);
  const [six, code] = r.stdout.trim().split("\n");
  ok(r.status === 0 && /^(\w{4}-){3}\w{4}$/.test(code) && (statSync(at("key.png")).mode & 0o077) === 0, `picture draws a key (${code}) and checks that it reads back`, r);
  ok(six.split(" ").length === 6 && six.split(" ").every((w) => WORDS.includes(w)) && !readFileSync(join(F, "recovery.kfr")).includes(six), "...and gives six words, which are stored nowhere");
  writeFileSync(at("two.txt"), "sealed after the picture was made");
  run(["seal", F, at("two.txt")]); run(["checkpoint", F]);
  cpSync(join(F, "recovery.kfr"), at("kit.kfr")); cpSync(join(F, "trail.jsonl"), at("trail.jsonl"));
  ok(run(["kit", at("kit.kfr")]).stdout.includes(code), "kit says which picture it needs");

  rmSync(F, { recursive: true }); // the computer is gone
  const N = at("new");
  r = run(["recover", at("kit.kfr"), "--picture", at("key.png"), "--to", N], { KEYFLOWER_RECOVERY_PHRASE: newPhrase() });
  ok(r.status === 1 && /wrong recovery phrase/.test(r.stderr) && !existsSync(N), "the picture with six other words recovers nothing", r);
  r = run(["recover", at("kit.kfr"), "--picture", at("key.png"), "--to", N, "--trail", at("trail.jsonl")], { KEYFLOWER_PASSPHRASE: "new pass", KEYFLOWER_RECOVERY_PHRASE: six.toUpperCase() });
  ok(r.status === 0, "picture, kit and six words recover the flower", r);
  const E = { KEYFLOWER_PASSPHRASE: "new pass" };
  run(["open", N, at("note.txt.kfx"), "-o", at("b1")], E); run(["open", N, at("two.txt.kfx"), "-o", at("b2")], E);
  ok(readFileSync(at("b1"), "utf8") === "the note" && readFileSync(at("b2"), "utf8") === "sealed after the picture was made", "...with both files");

  const live = spawn(process.execPath, [join(app, "evolve/cli.mjs"), "live", N, "--every", "1"], { env: { ...env, ...E } });
  let lines = 0;
  await new Promise((done) => { live.stdout.on("data", (d) => { lines += String(d).split("\n").length - 1; if (lines >= 2) live.kill("SIGTERM"); }); live.on("exit", done); });
  r = run(["status", N], E);
  ok(lines >= 2 && live.exitCode === 0 && /trail +fine/.test(r.stdout) && !existsSync(join(N, "lock")), "live keeps evolving, and stops cleanly", r);
  r = run(["trail", join(N, "trail.jsonl"), "--owner", fpr]);
  ok(r.status === 0 && /^valid/.test(r.stdout), "anyone can check the trail", r);
  ok(run(["trail", join(N, "trail.jsonl"), "--owner", fpr.replace(/./, (c) => (c === "0" ? "1" : "0"))]).status === 1, "...and the wrong owner is caught");
  cpSync(N, at("clone"), { recursive: true });
  run(["checkpoint", N], E); run(["checkpoint", at("clone")], E);
  r = run(["compare", join(N, "trail.jsonl"), join(at("clone"), "trail.jsonl")]);
  ok(r.status === 1 && /^SPLIT/.test(r.stdout), "compare spots a clone", r);
} finally { rmSync(tmp, { recursive: true, force: true }); }
console.log(failed ? `\n${failed} check(s) FAILED` : "\nall evolving-genome command checks passed");
