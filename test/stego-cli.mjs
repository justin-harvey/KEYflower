// `kf bouquet hide|reveal|capacity` end to end (STEGO-PLAN.md, S6), through
// the real CLI in child processes.
//   npm run test:stego-cli               compositions, keys, refusals, drawing
//   npm run test:stego-cli -- --picture  also reads one drawn PNG back (minutes)

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, statSync, rmSync, readdirSync } from "node:fs";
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
import { fromKeyFile } from "../site/lib/stego/sharedkey.mjs";
import { toSeedPacket } from "../site/flowers/lib/seedpacket.mjs";
import { nodeStegoCrypto } from "../stego.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const PASS = "bouquet cli test";
const dir = mkdtempSync(join(tmpdir(), "kf-bouquet-"));
const at = (f) => join(dir, f);
let pass = 0, fail = 0, relay = null;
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
  must(["pollinate", "--own", at("a.json"), "--peer", at("b.json"), "--allow-unpinned", "-f", A]);
  must(["pollinate", "--own", at("b.json"), "--peer", at("a.json"), "--allow-unpinned", "-f", B]);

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
  const shows = (t) => printableText(Buffer.from(t)) === t;
  check("invisible characters are not printable, emoji and other scripts are", ["ok\u{E0068}\u{E0069}", "a\u200bb", "a\u2028b", "a\u00adb", "\ufeffa", "a\u3164"].every((t) => !shows(t)) && ["👩\u200d🚀", "❤\ufe0f", "नमस्ते", "שלום", "a\tb\n"].every(shows));
  const long = kf(["bouquet", "hide", "--text", "x".repeat(12), "-f", A]);
  check("a message over the safe length is refused, and pointed at file mode", long.status === 1 && long.stdout === "" && /social mode safely holds 11.*--mode file/.test(long.stderr), long.stderr);
  const helps = { bouquet: /kf bouquet hide[^]*kf bouquet pack/, wallet: /kf wallet serve/, erc3643: /kf erc3643 prepare/, pair: /--room/, encrypt: /--epoch/, id: /kf id sign/ };
  const noHelp = Object.entries(helps).filter(([c, want]) => (["bouquet", "wallet", "erc3643"].includes(c) ? ["--help", "help"] : ["--help"]).some((h) => { const r = kf([c, h]); return r.status !== 0 || !want.test(r.stdout) || r.stdout.split("\n").some((l) => /^ {2,}kf /.test(l) && !l.includes(`kf ${c}`)); })).map(([c]) => c);
  check("kf COMMAND --help shows that command and no other", noHelp.length === 0, noHelp.join(", "));
  check("kf --version prints the package version", kf(["--version"]).stdout.trim() === JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version);
  check("file mode takes 20 bytes and not 21", kf(["bouquet", "hide", "--text", "x".repeat(20), "--mode", "file", "-f", A]).status === 0 && /safely holds 20/.test(kf(["bouquet", "hide", "--text", "x".repeat(21), "--mode", "file", "-f", A]).stderr));
  const large = kf(["bouquet", "hide", "--text", "x".repeat(12), "--large", "-f", A]);
  check("--large lifts that, and says what it costs", large.status === 0 && /easier to tell/.test(large.stderr) && kf(["bouquet", "reveal", large.stdout.trim(), "-f", A]).stdout === `${"x".repeat(12)}\n`);
  check("escape and bidi controls are not printable, accents are", printableText(Buffer.from("a\u001b[2J")) === null && printableText(Buffer.from("a\u202eb")) === null && printableText(Buffer.from("café 🌼")) === "café 🌼");
  const [s, f] = ["social", "file"].map(capacityReport);
  check(`capacity: 12 and 21 bytes fit every size (${s.always}, ${f.always}), and the safe lengths stay below that (${s.safe}, ${f.safe})`, s.always === 12 && f.always === 21 && s.safe === 11 && f.safe === 20 && f.fitsKey > 0.999999);
  check("capacity needs no flower or passphrase", kf(["bouquet", "capacity", "-f", at("none.flower")]).status === 0);

  console.log("5. Refusals");
  for (const [why, args, re] of [
    ["no message", ["hide", "-f", A], /exactly one of/],
    ["both --text and --in", ["hide", "--text", "x", "--in", at("in.bin"), "-f", A], /exactly one of/],
    ["an empty message", ["hide", "--text", "", "-f", A], /empty/],
    ["a message no picture holds", ["hide", "--text", "x".repeat(200), "--large", "-f", A], /too long/],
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

  console.log("6. Picture keys from online pairing");
  // Dana, Eve and Finn never swap a file: only public ID cards, then a relay
  // that sees ciphertext. Each has a home of their own, like separate machines.
  const homes = Object.fromEntries(["dana", "eve", "finn"].map((n) => [n, mkdtempSync(join(dir, `${n}-`))]));
  const flowerOf = (n) => join(homes[n], "f.flower");
  const envOf = (n) => ({ ...process.env, KEYFLOWER_HOME: homes[n], KEYFLOWER_PASSPHRASE: PASS });
  const as = (n, args, input) => spawnSync(process.execPath, [join(ROOT, "cli.mjs"), ...args, "-f", flowerOf(n)], { encoding: "utf8", env: envOf(n), input });
  const asOk = (n, args) => { const r = as(n, args); if (r.status !== 0) throw new Error(`${n}: kf ${args.join(" ")}: ${r.stderr}`); return r; };
  for (const n of Object.keys(homes)) { asOk(n, ["plant", "--label", n]); asOk(n, ["id", "export", "-o", at(`${n}.id.json`)]); }
  const trust = (n, peer) => { const r = spawnSync(process.execPath, [join(ROOT, "cli.mjs"), "id", "trust", peer, at(`${peer}.id.json`), "--scopes", "tunnel"], { encoding: "utf8", env: envOf(n) }); if (r.status !== 0) throw new Error(r.stderr); };
  trust("dana", "eve"); trust("eve", "dana"); trust("dana", "finn"); trust("finn", "dana");
  relay = spawn(process.execPath, [join(ROOT, "cli.mjs"), "relay", "serve", "--listen", "127.0.0.1:0", "--json"], { env: envOf("dana") });
  const url = await new Promise((res, rej) => { let b = ""; relay.stdout.on("data", (d) => { b += d; if (b.includes("\n")) res(JSON.parse(b).url); }); relay.on("exit", () => rej(new Error("relay stopped"))); });
  const pairOne = (n, peer, role, extra) => new Promise((res) => {
    const c = spawn(process.execPath, [join(ROOT, "cli.mjs"), "pair", "--relay", url, "--room", "auto", "--role", role, "--expect", `@${peer}`, "-f", flowerOf(n), "-s", join(homes[n], `${peer}.session`), "--json", ...extra], { env: envOf(n) });
    let out = "", err = ""; c.stdout.on("data", (d) => { out += d; }); c.stderr.on("data", (d) => { err += d; });
    c.on("close", (code) => res({ code, out, err }));
  });
  const pair = async (a, b, extra = []) => {
    const rs = await Promise.all([pairOne(b, a, "responder", extra), pairOne(a, b, "initiator", extra)]);
    for (const r of rs) if (r.code !== 0) throw new Error(`pair: ${r.err}`);
    return rs.map((r) => JSON.parse(r.out));
  };
  const flower = (n) => restore(readFileSync(flowerOf(n), "utf8"), PASS);
  const storageBefore = currentStorageKey(flower("dana")).id;
  const [e1, d1] = await pair("dana", "eve", ["--hybrid"]);
  check("kf pair leaves both sides with one picture key, named after the peer, same code", d1.pictureKey?.name === "eve" && e1.pictureKey?.name === "dana" && d1.pictureKey.code === e1.pictureKey.code);
  const kd = flower("dana").storage.pictures[0], ke = flower("eve").storage.pictures[0];
  check("the key is the same on both sides and appears in no output", kd.key === ke.key && kd.key.length === 64 && !JSON.stringify([e1, d1]).includes(kd.key));
  check("the storage key is untouched, so pairing shares no files", currentStorageKey(flower("dana")).id === storageBefore && currentStorageKey(flower("eve")).key !== currentStorageKey(flower("dana")).key);
  writeFileSync(at("private.txt"), "mine");
  asOk("dana", ["encrypt", at("private.txt"), "-o", at("private.kf")]);
  check("the peer cannot open a file sealed after pairing", as("eve", ["decrypt", at("private.kf"), "-o", at("leak.txt")]).status === 1 && !readdirSync(dir).includes("leak.txt"));
  const toEve = asOk("dana", ["bouquet", "hide", "--text", "hi eve"]);
  check("with one picture key, hide uses it and says who it is for", /for eve/.test(toEve.stderr));
  check("the peer reveals it", as("eve", ["bouquet", "reveal", toEve.stdout.trim()]).stdout === "hi eve\n");
  check("a third flower finds nothing", as("finn", ["bouquet", "reveal", toEve.stdout.trim()]).status === 1);

  await pair("dana", "finn");
  const which = as("dana", ["bouquet", "hide", "--text", "x"]);
  check("with two, hide asks who it is for instead of guessing", which.status === 1 && which.stdout === "" && /--to finn, or --to eve/.test(which.stderr), which.stderr);
  const toFinn = asOk("dana", ["bouquet", "hide", "--text", "hi finn", "--to", "@finn"]).stdout.trim();
  check("--to picks the person, and only they can read it", as("finn", ["bouquet", "reveal", toFinn]).stdout === "hi finn\n" && as("eve", ["bouquet", "reveal", toFinn]).status === 1);
  const mine = asOk("dana", ["bouquet", "hide", "--text", "note", "--to", "flower"]).stdout.trim();
  check("--to flower uses the flower's own key", as("dana", ["bouquet", "reveal", mine]).stdout === "note\n" && as("eve", ["bouquet", "reveal", mine]).status === 1);
  await pair("dana", "eve", ["--force"]);
  check("pairing again adds a newer key and older pictures still open", flower("eve").storage.pictures.length === 2 && as("eve", ["bouquet", "reveal", toEve.stdout.trim()]).stdout === "hi eve\n"
    && as("eve", ["bouquet", "reveal", asOk("dana", ["bouquet", "hide", "--text", "again", "--to", "eve"]).stdout.trim()]).stdout === "again\n");
  asOk("eve", ["storage", "rotate"]); asOk("eve", ["storage", "prune", "--force"]);
  check("rotating and pruning storage keys keeps picture keys", flower("eve").storage.pictures.length === 2);

  console.log("7. Key files, shared with the browser page");
  asOk("finn", ["bouquet", "key", "new", "gina"]);
  asOk("finn", ["bouquet", "key", "export", "gina", "-o", at("gina.json")]);
  const page = await fromKeyFile(webCryptoStegoProvider(), readFileSync(at("gina.json"), "utf8"));
  const listed = JSON.parse(asOk("finn", ["bouquet", "key", "list", "--json"]).stdout);
  check("the page opens an exported key and shows the same code", page.check === listed.find((x) => x.name === "gina").code && (statSync(at("gina.json")).mode & 0o777) === 0o600);
  check("listing keys never prints one", !JSON.stringify(listed).includes(Buffer.from(page.key).toString("hex")));
  const fromPage = await web.hide(await web.deriveKeys(page.key), new TextEncoder().encode("from page"), { mode: "file" });
  check("kf reads what the page hid with that key", as("finn", ["bouquet", "reveal", PACK.toCompositionString(fromPage.values, fromPage.shape)]).stdout === "from page\n");
  asOk("finn", ["bouquet", "key", "export", "gina", "-o", at("gina.png")]);
  check("a key exports as a picture too, 0600", readFileSync(at("gina.png")).subarray(1, 4).toString() === "PNG" && (statSync(at("gina.png")).mode & 0o777) === 0o600);
  const packet = await toSeedPacket(nodeStegoCrypto(), page.key);
  const mixed = as("finn", ["bouquet", "reveal", PACK.toCompositionString(packet.values, packet.shape)]);
  check("revealing a key picture explains itself and prints no key", mixed.status === 1 && mixed.stdout === "" && /is a key, not a message/.test(mixed.stderr));
  asOk("eve", ["bouquet", "key", "import", at("gina.json"), "--name", "finn"]);
  check("another flower imports it and reads the same picture", as("eve", ["bouquet", "reveal", PACK.toCompositionString(fromPage.values, fromPage.shape)]).stdout === "from page\n");
  asOk("eve", ["bouquet", "key", "import", at("gina.json"), "--name", "gina"]);
  check("importing the same key again only renames it", flower("eve").storage.pictures.length === 3 && flower("eve").storage.pictures.at(-1).name === "gina");
  writeFileSync(at("broken.json"), readFileSync(at("gina.json"), "utf8").replace(/"check": "./, '"check": "~'));
  for (const [why, args, re] of [
    ["a damaged key file", ["key", "import", at("broken.json"), "--name", "z"], /damaged/],
    ["a file that is not a key", ["key", "import", at("dana.id.json"), "--name", "z"], /not a KEYflower bouquet key/],
    ["the reserved name", ["key", "new", "flower"], /reserved/],
    ["a name with odd characters", ["key", "new", "a b"], /key name/],
    ["exporting over an existing file", ["key", "export", "gina", "-o", at("gina.json")], /already exists/],
    ["removing without --force", ["key", "remove", "gina"], /for good/],
    ["an unknown person", ["hide", "--text", "x", "--to", "nobody"], /no picture key called/],
  ]) {
    const r = as("eve", ["bouquet", ...args]);
    check(`${why} is refused with a plain error`, r.status === 1 && r.stdout === "" && re.test(r.stderr) && !/\n\s+at /.test(r.stderr), r.stderr);
  }
  asOk("eve", ["bouquet", "key", "remove", "gina", "--force"]);
  check("a removed key no longer reads its pictures", as("eve", ["bouquet", "reveal", PACK.toCompositionString(fromPage.values, fromPage.shape)]).status === 1);

  console.log("8. Pictures");
  const j = JSON.parse(must(["bouquet", "hide", "--text", "in a picture", "--mode", "file", "-o", at("s.png"), "--json", "-f", B]).stdout);
  const png = readFileSync(at("s.png"));
  check(`-o draws a PNG (${j.bouquets} bouquets, ${(png.length / 1e6).toFixed(1)} MB)`, png.subarray(1, 4).toString() === "PNG" && png.length > 1e5);
  check("the viewer link carries the composition in the #fragment only", j.link === `flowers/stall.html#c=${encodeURIComponent(j.composition)}`);
  if (process.argv.includes("--picture")) {
    const s0 = Date.now();
    const im = as("eve", ["bouquet", "key", "import", at("gina.png"), "--name", "gina"]);
    check(`a key picture imports as the same key (${Math.round((Date.now() - s0) / 1000)} s)`, im.status === 0 && im.stdout.trim() === page.check, im.stderr);
    const t = Date.now();
    const r = kf(["bouquet", "reveal", at("s.png"), "-f", B]);
    check(`the peer's secret comes back from the PNG (${Math.round((Date.now() - t) / 1000)} s)`, r.status === 0 && r.stdout === "in a picture\n", r.stderr);
  }
} finally {
  relay?.kill();
  rmSync(dir, { recursive: true, force: true });
}
console.log(`\nstego-cli: ${pass} passed, ${fail} failed`);
