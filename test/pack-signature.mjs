// Signed rule packs (STEGO-PLAN.md, D8).
//   npm run test:pack-signature
// The shipped pack may be a draft or signed; both are checked as they are. The
// rest runs in a throwaway copy with finished rules and a throwaway key.

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as BOUQUET from "../site/flowers/lib/bouquet-pack.mjs";
import { checkShippedPack, describePack, isDraft, packDigest, signPack, verifyPack, PACK_SIGNATURE_FILE } from "../pack-signature.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const dir = mkdtempSync(join(tmpdir(), "kf-pack-"));
let pass = 0, fail = 0;
const check = (m, ok, d = "") => { ok ? pass++ : (fail++, process.exitCode = 1); console.log(`  ${ok ? "ok  " : "FAIL"} ${m}${ok || !d ? "" : `: ${String(d).slice(0, 300)}`}`); };
const throws = (f, re) => { try { f(); return false; } catch (e) { return re.test(e.message); } };
const run = (args, o = {}) => spawnSync(process.execPath, args, { encoding: "utf8", ...o, env: { ...process.env, KEYFLOWER_HOME: dir, KEYFLOWER_PASSPHRASE: "pack test", ...o.env } });

try {
  console.log("1. The pack in this copy");
  const here = checkShippedPack();
  check(`it is ${here.status}: a draft without a signature, or finished with a good one`, existsSync(PACK_SIGNATURE_FILE) ? here.status === "signed" : here.status === "draft" && isDraft(BOUQUET.PACK_ID), JSON.stringify(here));
  check("its description comes out the same every time", packDigest() === packDigest() && packDigest() === here.digest);

  console.log("2. Every rule is covered");
  const base = packDigest();
  const with_ = (over) => ({ ...BOUQUET, ...over });
  const feature = (id, change) => with_({ FEATURES: BOUQUET.FEATURES.map((f) => (f.id === id ? { ...f, ...change } : f)) });
  const pack = (over) => with_({ PACK: { ...BOUQUET.PACK, ...over } });
  const copy = (v) => JSON.parse(JSON.stringify(v));
  const T = copy(BOUQUET.TEMPLATES); T[7][0].reverse();
  const P = copy(BOUQUET.POOLS); [P.F8[0], P.F8[1]] = [P.F8[1], P.F8[0]];
  const S = copy(BOUQUET.SPECIES_FACTS); S.rose.palette++;
  const changed = {
    "a feature's tier": feature("head-tilt", { tier: "robust" }),
    "a feature's options": feature("head-size", { options: () => 4 }),
    "the order of features": with_({ FEATURES: [...BOUQUET.FEATURES].reverse() }),
    "a template": with_({ TEMPLATES: T }), "a species pool": with_({ POOLS: P }), "a species": with_({ SPECIES_FACTS: S }),
    "the size rule": with_({ STALL_RULE: { bouquets: [9], stems: [7] } }),
    "the heights": with_({ HEIGHT_SHAPES: ["dome", "fan", "crescent", "step"] }),
    "the id": pack({ id: "keyflower/bouquet-pack/v2-draft" }),
    "how sizes are drawn, tables untouched": pack({ drawShape: (r) => BOUQUET.drawStallShape(r).map(() => 7) }),
    "which features a bouquet offers, tables untouched": pack({ instancesAt: (l, v, s) => BOUQUET.instancesAt(l, v, s).filter((i) => !i.id.includes("leaf-side")) }),
    "the smallest room": pack({ minCapacity: () => ({ robust: 1, social: 1, file: 1 }) }),
  };
  const missed = Object.entries(changed).filter(([, src]) => { try { return packDigest(src) === base; } catch { return false; } }).map(([k]) => k);
  check(`changing any of ${Object.keys(changed).length} things changes the digest`, missed.length === 0, missed.join(", "));
  check("the description names every species and feature", (() => { const d = describePack(); return Object.keys(d.species).length === BOUQUET.PACK.speciesCount && d.features.length === BOUQUET.FEATURES.length; })());

  console.log("3. Signing");
  const K = join(dir, "test.key"), PUB = join(dir, "test.pub"), K2 = join(dir, "other.key"), PUB2 = join(dir, "other.pub");
  for (const [k, p] of [[K, PUB], [K2, PUB2]]) if (run([join(ROOT, "scripts/release.mjs"), "keygen", "--key", k, "--pub", p]).status !== 0) throw new Error("keygen");
  const J = (f) => JSON.parse(readFileSync(f, "utf8"));
  const done = pack({ id: "keyflower/bouquet-pack/v1" });
  const signed = signPack({ key: J(K), pub: J(PUB), src: done });
  const v = (signature, pub = J(PUB), src = done) => verifyPack({ signature, pub, src });
  check("finished rules sign and verify", v(signed).status === "signed");
  check("a draft is never signed", throws(() => signPack({ key: J(K), pub: J(PUB), src: pack({ id: "x/v1-draft" }) }), /is a draft/));
  check("a key that is not the project's is refused when signing", throws(() => signPack({ key: J(K2), pub: J(PUB), src: done }), /does not belong/));
  check("finished rules without a signature are refused", v(null).status === "unsigned");
  check("another key's signature is refused", v(signPack({ key: J(K2), pub: J(PUB2), src: done })).status === "bad");
  const bad = { "a changed digest": { ...signed, digest: signed.digest.replace(/^./, (c) => (c === "0" ? "1" : "0")) }, "a changed pack name": { ...signed, pack: "x" }, "an extra field": { ...signed, note: "hi" }, "a missing field": (({ suite, ...r }) => r)(signed), "a cut signature": { ...signed, sig: signed.sig.slice(0, -8) }, "no signature text": { ...signed, sig: null } };
  check(`${Object.keys(bad).length} damaged signature files are refused`, Object.values(bad).every((x) => v(x).status === "bad"));
  check("a good signature for other rules is refused", v(signed, J(PUB), { ...done, HEIGHT_SHAPES: ["dome", "fan", "crescent", "step"] }).reason === "the rules were changed after they were signed");
  check("a signed file does not carry over to a renamed pack", ["v2", "v1-draft"].every((n) => v(signed, J(PUB), pack({ id: `keyflower/bouquet-pack/${n}` })).status === "bad"));
  // the same bytes signed for another purpose must not pass
  const rel = join(dir, "f.txt"); writeFileSync(rel, "x");
  run([join(ROOT, "scripts/release.mjs"), "sign", rel, "--key", K]);
  check("a release signature cannot stand in for a pack signature", v({ ...signed, sig: J(`${rel}.sig`).sig }).status === "bad");

  console.log("4. The command, in a copy with finished rules");
  const C = join(dir, "copy");
  cpSync(ROOT, C, { recursive: true, filter: (p) => !["node_modules", ".git", "contracts", "wiki", "bench"].includes(basename(p)) });
  const packFile = join(C, "site/flowers/lib/bouquet-pack.mjs"), sigFile = join(C, "site/flowers/lib/bouquet-pack.sig.json");
  rmSync(sigFile, { force: true });
  writeFileSync(packFile, readFileSync(packFile, "utf8").replace(/PACK_ID = "[^"]+"/, 'PACK_ID = "keyflower/bouquet-pack/v1"'));
  writeFileSync(join(C, "keys/release.pub"), readFileSync(PUB));
  const kf = (...a) => run([join(C, "cli.mjs"), ...a]);
  const F = join(dir, "f.flower");
  if (kf("plant", "-f", F).status !== 0) throw new Error("plant");
  const hide = () => kf("bouquet", "hide", "--text", "hi", "-f", F);
  const before = hide();
  check("unsigned finished rules: hide refuses and prints nothing", before.status === 1 && before.stdout === "" && /cannot be trusted.*no signature/.test(before.stderr), before.stderr);
  check("so do reveal, serve and key import", [["reveal", "kfb1;x"], ["serve", "--with", "x"], ["key", "import", "x", "--name", "y"]].every((a) => /cannot be trusted/.test(kf("bouquet", ...a, "-f", F).stderr)));
  check("listing and removing keys still work", kf("bouquet", "key", "list", "-f", F).status === 0);
  const s1 = kf("bouquet", "pack", "sign", "--key", K);
  check("sign writes the signature where verify looks", s1.status === 0 && existsSync(sigFile) && (statSync(sigFile).mode & 0o777) === 0o644, s1.stderr);
  check("the private key is not in it", !readFileSync(sigFile, "utf8").includes(J(K).priv.slice(40, 120)));
  const ok = kf("bouquet", "pack", "verify");
  check("verify says signed, exit 0", ok.status === 0 && ok.stdout === "signed\n", ok.stderr);
  const h = hide();
  check("signed rules: hide and reveal work", h.status === 0 && kf("bouquet", "reveal", h.stdout.trim(), "-f", F).stdout === "hi\n", h.stderr);
  const clean = readFileSync(packFile, "utf8");
  writeFileSync(packFile, clean.replace('id: "head-tilt", scope: "stem", tier: "medium"', 'id: "head-tilt", scope: "stem", tier: "robust"'));
  const t = hide(), tv = kf("bouquet", "pack", "verify", "--json");
  check("one changed word in the rules stops it", readFileSync(packFile, "utf8") !== clean && t.status === 1 && t.stdout === "" && /changed after they were signed/.test(t.stderr) && tv.status === 1 && JSON.parse(tv.stdout).status === "bad", t.stderr);
  writeFileSync(packFile, clean); writeFileSync(sigFile, "not json");
  check("a broken signature file stops it with a plain error", hide().status === 1 && /not a pack signature/.test(hide().stderr) && !/\n\s+at /.test(hide().stderr));
  rmSync(sigFile);
  check("so does deleting it", hide().status === 1);
  if (isDraft(BOUQUET.PACK_ID)) {
    const d = run([join(ROOT, "cli.mjs"), "bouquet", "pack", "sign", "--key", K, "--pub", PUB, "-o", join(dir, "no.json")]);
    check("sign refuses this copy's draft and writes nothing", d.status === 1 && /is a draft/.test(d.stderr) && !existsSync(join(dir, "no.json")), d.stderr);
  }
} finally { rmSync(dir, { recursive: true, force: true }); }
console.log(`\npack-signature: ${pass} passed, ${fail} failed`);
