// Hidden bouquets (STEGO-PLAN.md) S5: the robust reader, measured against the
// real sharing channel (test/stego-channel.mjs: headless Chromium's own
// resizer, JPEG codec and a phone-style screenshot).
//
//   npm run test:stego-robust [-- --stalls 8]
//
// Step 1, registration: random stalls of every size a sender draws (6 to 9
// bouquets) go through the 11-condition S5 matrix plus extra screenshots
// (other margins, bar heights, a white page, other scales). registerStall
// must name the bouquet count and place the stall to a fraction of a pixel:
// the found mapping may be off by at most MAX_ERR picture pixels anywhere on
// the stall (offset error plus scale error times the stall's size). Pictures
// that are not stalls must be refused.
//
// Step 2, the cell-means score (finding F23): on fixed stalls through the
// 11-condition matrix, every wrong value of a feature the picture shows
// (species, colorway, height shape, head size and tilt, leaf side, stem
// curve) must score worse than the truth, with the reader's fixed seed and
// expected ink (the search); and every wrong value of every feature must
// score worse when each candidate is drawn with its own scene seed (the
// proof signal). The JPEG clip weight is fitted on the truth here; the
// reader fits it on its own first guess.
//
// Steps 3 to 5, the robust reader end to end: a social-mode secret is hidden,
// drawn, sent through the channel (--read-conds, default the JPEG 75
// screenshot), read with readStallRobust (the S4 descent on the cell-means
// score, own-seed ratio proof) and revealed with the envelope (check value
// and MAC: the final word; an unread bouquet is an erasure for the parity).
// The wrong key must reveal nothing. About 5 minutes per condition.
// --read-conds none skips it.
//
// SKIPs (exit 0) when no browser is found.

import { openChannel, CONDITIONS } from "./stego-channel.mjs";
import { ordinaryStall } from "../stego.mjs";
import { REGISTRY } from "../site/flowers/lib/registry.mjs";
import { createStillRenderer } from "../site/flowers/lib/engine.mjs";
import { renderStallImage, stallPng } from "../site/flowers/lib/stall.mjs";
import { encodePng } from "../site/flowers/lib/png.mjs";
import { registerSentStall, tileMeans, prepareTarget, targetDistance, leakOf, predictMeans, clipMeans, fitClip, modelMeans, GLYPH_COVER } from "../site/flowers/lib/robust.mjs";
import { bouquetDefs, sceneSeed } from "../site/flowers/lib/composition.mjs";
import { instancesAt } from "../site/flowers/lib/bouquet-pack.mjs";
import { variants, featureOf } from "./stego-variants.mjs";
import { hide, open, deriveStegoKeys } from "../stego.mjs";
import { readStallRobust } from "../site/flowers/lib/robust.mjs";
import { revealFromRead } from "../site/flowers/lib/reader.mjs";
import { STALL_RULE } from "../site/flowers/lib/bouquet-pack.mjs";
import { createHash } from "node:crypto";

const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
const STALLS = Math.max(4, +arg("--stalls", 8));
const SCORE_STALLS = +arg("--score-stalls", 2);
const VISIBLE = new Set(["species", "colorway", "height-shape", "head-size", "head-tilt", "leaf-side", "stem-curve"]);
const MAX_ERR = 0.25;
const READ_CONDS = arg("--read-conds", "shotj75") === "none" ? [] : arg("--read-conds", "shotj75").split(",");

const EXTRA = {
  shotWhite: { scale: 0.37, shot: true, pad: 13, bar: 61, page: "#ffffff" },
  shotWide: { scale: 0.613, shot: true, pad: 51, bar: 120, jpeg: 0.6 },
  shotTiny: { scale: 0.28, shot: true, pad: 22, bar: 70, page: "#e8e8ea", jpeg: 0.75 },
  s33j75: { scale: 0.33, jpeg: 0.75 },
  s90j60: { scale: 0.9, jpeg: 0.6 },
};
const MATRIX = { ...CONDITIONS, ...EXTRA };

let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};

const ch = await openChannel();
if (!ch) { console.log("SKIP: no browser (playwright-core / chromium not found)"); process.exit(0); }
const renderer = await createStillRenderer(REGISTRY);
const t0 = Date.now();

console.log(`\n1. Registration: ${STALLS} stalls x ${Object.keys(MATRIX).length} conditions`);
// cover every stall size: draw until each of 6..9 appears, then at random
const want = new Set([6, 7, 8, 9]);
const stalls = [];
for (let tries = 0; stalls.length < STALLS && tries < 400; tries++) {
  const st = await ordinaryStall(null);
  const n = st.shape.length;
  if (want.size && !want.has(n) && stalls.length >= STALLS - want.size) continue;
  want.delete(n);
  stalls.push(st);
}
const perCond = Object.fromEntries(Object.keys(MATRIX).map((c) => [c, { n: 0, ok: 0, worst: 0 }]));
for (const [k, st] of stalls.entries()) {
  const img = (await renderStallImage(st.values, st.shape, { renderer })).image;
  const png = await stallPng(img);
  for (const [name, cond] of Object.entries(MATRIX)) {
    const d = await ch.degrade(png, cond);
    const s = perCond[name];
    s.n++;
    let reg = null, err = Infinity;
    try { reg = registerSentStall(d); } catch (e) { reg = { error: e.message }; }
    if (reg.count) {
      const ex = Math.abs(reg.offsetX - d.offsetX) + Math.abs(reg.scaleX - d.scaleX) * img.width;
      const ey = Math.abs(reg.offsetY - d.offsetY) + Math.abs(reg.scaleY - d.scaleY) * img.height;
      err = Math.max(ex, ey);
    }
    const ok = reg.count === st.shape.length && err <= MAX_ERR;
    if (ok) s.ok++;
    else console.log(`    miss: stall ${k} (${st.shape.length} bouquets) ${name}: ${reg.error ?? `count ${reg.count}, err ${err.toFixed(3)} px`}`);
    s.worst = Math.max(s.worst, err);
  }
  console.error(`  stall ${k + 1}/${stalls.length} (${st.shape.length} bouquets) ${((Date.now() - t0) / 1000).toFixed(0)} s`);
}
for (const [name, s] of Object.entries(perCond)) {
  check(`${name.padEnd(10)} ${s.ok}/${s.n} registered`, s.ok === s.n, `worst ${s.worst.toFixed(3)} px`);
}
const sizes = [...new Set(stalls.map((s) => s.shape.length))].sort();
check(`every stall size covered (${sizes.join(", ")})`, [6, 7, 8, 9].every((n) => sizes.includes(n)));

console.log("\n2. Not a stall: refused");
const refuse = (name, pic) => {
  let code = null;
  try { registerSentStall(pic); } catch (e) { code = e.code; }
  check(name, code === "STEGO_NO_STALL", code ?? "accepted");
};
const flat = (w, h, f) => { const data = new Uint8ClampedArray(w * h * 4); for (let p = 0; p < w * h; p++) { const [r, g, b] = f(p % w, Math.floor(p / w)); data.set([r, g, b, 255], p * 4); } return { width: w, height: h, data }; };
refuse("a black picture", flat(1200, 980, () => [0, 0, 0]));
refuse("a grey page", flat(1200, 980, () => [242, 242, 244]));
let seed = 7;
const rnd = () => (seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32;
refuse("noise", flat(900, 900, () => [rnd() * 255, rnd() * 255, rnd() * 255]));
{
  // a stall-shaped dark box with nothing in it, on a page
  const d = await ch.degrade(await encodePng(flat(3360, 2744, () => [0, 0, 0])), CONDITIONS.shot);
  refuse("an empty dark box of a stall's shape, screenshotted", d);
}
{
  // a real stall, cropped (its frame cut off on one side)
  const st = stalls[0];
  const img = (await renderStallImage(st.values, st.shape, { renderer })).image;
  const cw = Math.floor(img.width * 0.8);
  const crop = { width: cw, height: img.height, data: new Uint8ClampedArray(cw * img.height * 4) };
  for (let y = 0; y < img.height; y++) crop.data.set(img.data.subarray(y * img.width * 4, (y * img.width + cw) * 4), y * cw * 4);
  refuse("a stall cropped to 80% of its width", crop);
}

console.log(`\n3. Cell-means score: ${SCORE_STALLS} fixed stalls x ${Object.keys(CONDITIONS).length} conditions`);
{
  const conds = Object.keys(CONDITIONS);
  const tally = { search: { n: 0, wins: 0, min: Infinity }, proof: { n: 0, wins: 0, min: Infinity } };
  const misses = [];
  let seedState = 0x2545f491;
  const rnd = () => { seedState = (seedState * 1664525 + 1013904223) >>> 0; return seedState / 2 ** 32; };
  for (let k = 0; k < SCORE_STALLS; k++) {
    const st = await ordinaryStall(`5ec0de${k.toString(16).padStart(10, "0")}`);
    const { values, shape } = st;
    const png = await stallPng((await renderStallImage(values, shape, { renderer })).image);
    const pics = {};
    for (const c of conds) { const d = await ch.degrade(png, CONDITIONS[c]); const reg = registerSentStall(d); pics[c] = { d, reg, leak: leakOf(reg) }; }
    for (let b = 0; b < shape.length; b++) {
      const P = {};
      for (const c of conds) { const O = tileMeans(pics[c].d, pics[c].reg, b); P[c] = { O, T: prepareTarget(O) }; }
      const fixed = (v) => renderer.cells(bouquetDefs(v, shape, b), { seed: "kf-read", jitter: false }).cells;
      const own = (v) => renderer.cells(bouquetDefs(v, shape, b), { seed: sceneSeed(v, shape, b) }).cells;
      const tf = fixed(values), to = own(values);
      for (const c of conds) {
        const { O } = P[c], L = pics[c].leak;
        P[c].aF = fitClip(O, predictMeans(tf, L), clipMeans(tf, L));
        P[c].aO = fitClip(O, predictMeans(to, L, null, null, GLYPH_COVER), clipMeans(to, L, null, GLYPH_COVER));
        P[c].dF = targetDistance(P[c].T, modelMeans(tf, L, P[c].aF));
        P[c].dO = targetDistance(P[c].T, modelMeans(to, L, P[c].aO, { exact: true }));
      }
      const insts = [0, 1, 2].flatMap((lv) => instancesAt(lv, values, shape)).filter((i) => i.id.startsWith(`b${b}.`) && !i.id.endsWith(".template"));
      for (const inst of insts) {
        const f = featureOf(inst.id);
        for (const nv of variants(values, shape, b, inst, rnd)) {
          const cf = VISIBLE.has(f) ? fixed(nv) : null, co = own(nv);
          for (const c of conds) {
            const L = pics[c].leak;
            if (cf) {
              const m = (targetDistance(P[c].T, modelMeans(cf, L, P[c].aF)) - P[c].dF) / P[c].dF;
              tally.search.n++; if (m > 0) tally.search.wins++; else misses.push(`search ${inst.id} ${c} ${m.toFixed(3)}`);
              tally.search.min = Math.min(tally.search.min, m);
            }
            const m = (targetDistance(P[c].T, modelMeans(co, L, P[c].aO, { exact: true })) - P[c].dO) / P[c].dO;
            tally.proof.n++; if (m > 0) tally.proof.wins++; else misses.push(`proof ${inst.id} ${c} ${m.toFixed(3)}`);
            tally.proof.min = Math.min(tally.proof.min, m);
          }
        }
      }
    }
    console.error(`  score stall ${k + 1}/${SCORE_STALLS} (${shape.length} bouquets) ${((Date.now() - t0) / 1000).toFixed(0)} s`);
  }
  for (const m of misses.slice(0, 12)) console.log(`    miss: ${m}`);
  check(`search score (fixed seed, expected ink): truth beats every wrong value of the shown features (${tally.search.wins}/${tally.search.n})`,
    tally.search.wins === tally.search.n, `smallest margin ${(100 * tally.search.min).toFixed(2)}%`);
  check(`proof signal (own seed, exact ink): truth beats every wrong value of every feature (${tally.proof.wins}/${tally.proof.n})`,
    tally.proof.wins === tally.proof.n, `smallest margin ${(100 * tally.proof.min).toFixed(1)}%`);
}

console.log(`\n4. Robust read end to end: ${READ_CONDS.join(", ") || "skipped"}`);
for (const c of READ_CONDS) {
  // fixed keys and draws, so a failure reproduces
  const ikm = new Uint8Array(createHash("sha256").update(`kf-s5-read-${c}`).digest());
  const keys = await deriveStegoKeys(ikm, { epoch: 5 });
  let n = 0;
  const randomBelow = (k) => { n = (n * 1103515245 + 12345 + 0x9e37) >>> 0; return n % k; };
  const secret = new TextEncoder().encode("rose garden");
  const hidden = await hide(keys, secret, { mode: "social", randomBelow });
  const png = await stallPng((await renderStallImage(hidden.values, hidden.shape, { renderer })).image);
  const d = await ch.degrade(png, CONDITIONS[c]);
  const t1 = Date.now();
  const read = await readStallRobust(d, { renderer, counts: STALL_RULE.bouquets, yieldEvery: 0 });
  const back = await revealFromRead(open, keys, read);
  const got = back.status === "ok" ? new TextDecoder().decode(back.payload) : back.status;
  const wrong = read.bouquets.filter((x, b) => x.ok && [...hidden.values].some(([k, v]) => k.startsWith(`b${b}.`) && read.values.get(k) !== v)).length;
  console.log(`    ${c}: ${read.bouquets.filter((x) => x.ok).length}/${hidden.shape.length} bouquets read, ${wrong} wrong, ratios ${read.bouquets.map((x) => x.ratio.toFixed(2)).join(" ")}, ${read.renders} drawings, ${((Date.now() - t1) / 1000).toFixed(0)} s`);
  check(`${c}: a ${hidden.shape.length}-bouquet social-mode stall read and revealed`, got === "rose garden", got);
  check(`${c}: no bouquet read wrong`, wrong === 0, `${wrong}`);
  const other = await deriveStegoKeys(new Uint8Array(createHash("sha256").update("not the key").digest()), { epoch: 5 });
  const none = await revealFromRead(open, other, read);
  check(`${c}: the wrong key reveals nothing`, none.status !== "ok", none.status);
}

console.log(`\nstego-robust: ${pass} passed, ${fail} failed (${((Date.now() - t0) / 1000).toFixed(0)} s)`);
await ch.close();
renderer.destroy();
process.exit(fail ? 1 : 0);
