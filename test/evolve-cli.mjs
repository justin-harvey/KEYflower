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
  for (const f of ["src", "evolve", "site/lib", "site/flowers", "keys", "keyflower.mjs", "storage.mjs", "stego.mjs", "stego-read-worker.mjs", "pack-signature.mjs", "package.json"]) cpSync(join(ROOT, f), join(app, f), { recursive: true });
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
