// `kf bouquet hide|reveal|capacity` end to end (STEGO-PLAN.md, S6), through
// the real CLI in child processes.
//   npm run test:stego-cli               compositions, keys, refusals, drawing
//   npm run test:stego-cli -- --picture  also reads one drawn PNG back (minutes)

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, statSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createEnvelope } from "../site/lib/stego/envelope.mjs";
import { webCryptoStegoProvider } from "../site/lib/stego/webcrypto.mjs";
import { PACK } from "../site/flowers/lib/bouquet-pack.mjs";
import { ordinaryStall } from "../stego.mjs";
import { restore } from "../keyflower.mjs";
import { currentStorageKey } from "../storage.mjs";
import { capacityReport } from "../stego-cli.mjs";
import { printableText } from "../site/lib/stego/text.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const PASS = "bouquet cli test";
const dir = mkdtempSync(join(tmpdir(), "kf-bouquet-"));
const at = (f) => join(dir, f);
let pass = 0, fail = 0;
const check = (msg, cond, extra = "") => { console.log(`  ${cond ? "ok  " : "FAIL"} ${msg}${cond || !extra ? "" : `: ${extra}`}`); cond ? pass++ : (fail++, process.exitCode = 1); };
const kf = (args, { input, encoding = "utf8" } = {}) => spawnSync(process.execPath, [join(ROOT, "cli.mjs"), ...args], {
  input, encoding, env: { ...process.env, KEYFLOWER_HOME: dir, KEYFLOWER_PASSPHRASE: PASS }, maxBuffer: 1 << 26,
});
const must = (args, o) => { const r = kf(args, o); if (r.status !== 0) throw new Error(`kf ${args.join(" ")}: ${r.stderr}`); return r; };

try {
  const A = at("a.flower"), B = at("b.flower"), C = at("c.flower");
  for (const [f, l] of [[A, "a"], [B, "b"], [C, "c"]]) must(["plant", "--label", l, "-f", f]);
  must(["pollen", "-o", at("a.json"), "-f", A]);
  must(["pollen", "-o", at("b.json"), "-f", B]);
  must(["pollinate", "--own", at("a.json"), "--peer", at("b.json"), "-f", A]);
  must(["pollinate", "--own", at("b.json"), "--peer", at("a.json"), "-f", B]);

  console.log("1. Hide and reveal between two paired flowers");
  for (const mode of ["social", "file"]) {
    const h = must(["bouquet", "hide", "--text", "meet at 9", "--mode", mode, "-f", A]);
    const comp = h.stdout.trim();
    check(`${mode}: stdout is one composition line and nothing else`, /^kfb1;[^\n]+\n$/.test(h.stdout));
    check(`${mode}: the message never appears in the output`, !`${h.stdout}${h.stderr}`.includes("meet at 9"));
    const r = kf(["bouquet", "reveal", comp, "-f", B]);
    check(`${mode}: the peer reveals it`, r.status === 0 && r.stdout === "meet at 9\n", r.stderr);
    const x = kf(["bouquet", "reveal", comp, "-f", C]);
    check(`${mode}: an unpaired flower finds nothing, exit 1, empty stdout`, x.status === 1 && x.stdout === "" && /nothing hidden/.test(x.stderr));
    const piped = kf(["bouquet", "reveal", "-", "-f", B], { input: h.stdout });
    check(`${mode}: hide pipes into reveal`, piped.stdout === "meet at 9\n", piped.stderr);
  }
  const o = await ordinaryStall();
  check("an ordinary stall holds nothing", kf(["bouquet", "reveal", PACK.toCompositionString(o.values, o.shape), "-f", A]).status === 1);

  console.log("2. CLI and browser agree");
  const web = createEnvelope({ pack: PACK, crypto: webCryptoStegoProvider() });
  const key = new Uint8Array(Buffer.from(currentStorageKey(restore(readFileSync(A, "utf8"), PASS)).key, "hex"));
  const wk = await web.deriveKeys(key);
  const fromCli = PACK.parseCompositionString(must(["bouquet", "hide", "--text", "to browser", "-f", A]).stdout.trim());
  const wo = await web.open(wk, fromCli.shape, fromCli.values);
  check("the browser's crypto opens what the CLI hid", wo.status === "ok" && Buffer.from(wo.payload).toString() === "to browser");
  const wh = await web.hide(wk, new TextEncoder().encode("to cli"), {});
  check("the CLI opens what the browser's crypto hid", kf(["bouquet", "reveal", PACK.toCompositionString(wh.values, wh.shape), "-f", B]).stdout === "to cli\n");

  console.log("3. Key rotation");
  const old = must(["bouquet", "hide", "--text", "old key", "-f", A]).stdout.trim();
  must(["storage", "rotate", "-f", A]);
  check("a rotated key still opens older pictures", kf(["bouquet", "reveal", old, "-f", A]).stdout === "old key\n");
  must(["storage", "prune", "--force", "-f", A]);
  check("a pruned key does not", kf(["bouquet", "reveal", old, "-f", A]).status === 1);

  console.log("4. Binary secrets and capacity");
  const bin = Buffer.from([0, 255, 27, 91, 50, 74, 10]);
  writeFileSync(at("in.bin"), bin);
  const bc = must(["bouquet", "hide", "--in", at("in.bin"), "-f", B]).stdout.trim();
  must(["bouquet", "reveal", bc, "-o", at("out.bin"), "-f", B]);
  check("binary round trip is byte exact and saved 0600", readFileSync(at("out.bin")).equals(bin) && (statSync(at("out.bin")).mode & 0o777) === 0o600);
  const raw = kf(["bouquet", "reveal", bc, "-f", B]);
  check("binary is never printed to the terminal", raw.status === 1 && raw.stdout === "" && /not plain text/.test(raw.stderr));
  check("--json gives it as hex", JSON.parse(kf(["bouquet", "reveal", bc, "--json", "-f", B]).stdout).hex === bin.toString("hex"));
  check("escape and bidi controls are not printable, accents are", printableText(Buffer.from("a\u001b[2J")) === null && printableText(Buffer.from("a\u202eb")) === null && printableText(Buffer.from("café 🌼")) === "café 🌼");
  const [s, f] = ["social", "file"].map(capacityReport);
  check(`capacity matches the plan: 12 and 21 bytes always fit (${s.always}, ${f.always}), a 128-bit key fits 85% and 100%`, s.always === 12 && f.always === 21 && Math.floor(s.fitsKey * 100) === 85 && f.fitsKey > 0.999999);
  check("capacity needs no flower or passphrase", kf(["bouquet", "capacity", "-f", at("none.flower")]).status === 0);

  console.log("5. Refusals");
  for (const [why, args, re] of [
    ["no message", ["hide", "-f", A], /exactly one of/],
    ["both --text and --in", ["hide", "--text", "x", "--in", at("in.bin"), "-f", A], /exactly one of/],
    ["an empty message", ["hide", "--text", "", "-f", A], /empty/],
    ["a message no picture holds", ["hide", "--text", "x".repeat(200), "-f", A], /too long/],
    ["a bad mode", ["hide", "--text", "x", "--mode", "best", "-f", A], /social or file/],
    ["a chosen stall size (D13)", ["hide", "--text", "x", "--stall", "9", "-f", A], /cannot be chosen/],
    ["--epoch", ["hide", "--text", "x", "--epoch", "-f", A], /not supported/],
    ["a broken composition", ["reveal", "kfb1;n5.t0", "-f", A], /not a readable composition/],
    ["a file that is not a picture", ["reveal", at("a.json"), "-f", A], /not a PNG/],
    ["a missing file", ["reveal", at("gone.png"), "-f", A], /cannot read/],
    ["an unknown verb", ["water", "-f", A], /hide\|reveal\|capacity/],
  ]) {
    const r = kf(["bouquet", ...args]);
    check(`${why} is refused with a plain error`, r.status === 1 && r.stdout === "" && re.test(r.stderr) && !/\n\s+at /.test(r.stderr), r.stderr);
  }

  console.log("6. Pictures");
  const j = JSON.parse(must(["bouquet", "hide", "--text", "in a picture", "--mode", "file", "-o", at("s.png"), "--json", "-f", B]).stdout);
  const png = readFileSync(at("s.png"));
  check(`-o draws a PNG (${j.bouquets} bouquets, ${(png.length / 1e6).toFixed(1)} MB)`, png.subarray(1, 4).toString() === "PNG" && png.length > 1e5);
  check("the viewer link carries the composition in the #fragment only", j.link === `flowers/stall.html#c=${encodeURIComponent(j.composition)}`);
  if (process.argv.includes("--picture")) {
    const t = Date.now();
    const r = kf(["bouquet", "reveal", at("s.png"), "-f", B]);
    check(`the peer's secret comes back from the PNG (${Math.round((Date.now() - t) / 1000)} s)`, r.status === 0 && r.stdout === "in a picture\n", r.stderr);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log(`\nstego-cli: ${pass} passed, ${fail} failed`);
