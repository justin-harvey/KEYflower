// KEYflower L5 test suite — genome-driven rendering & cryptoperiod wilting.
//
// Zero-dep Node test covering:
//   1. Species catalog parity (all 24 modules exist, import cleanly, zero Math.random)
//   2. Seed & view-tag determinism (phenotype.mjs: makePrng, phenotypeFromTag, buildRenderUrls)
//   3. Cryptoperiod wilting monotonicity & RGB desaturation/dimming (wiltingMetrics, applyWiltRgb)
//   4. Bouquet engine (site/flowers/lib/engine.mjs) determinism & wilting via a minimal PIXI shim
//   5. Core + CLI L5 bridge (viewTag === LivingFlower.view(), kf view --json, aged/expired wilting
//      + kf storage rotate revival without changing epoch/view, kf info, kf live --json)
//   6. Site hygiene (0 em dashes on bouquet.html/index.html, zero syntax errors in bundle/bouquet)

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { plant, grow, messageKey, viewTag, backup } from "../keyflower.mjs";
import { LivingFlower } from "../living.mjs";
import {
  ALL_SPECIES,
  SPECIES_KEYS,
  hashSeed,
  makePrng,
  phenotypeFromTag,
  clampHealth,
  wiltingMetrics,
  applyWiltRgb,
  buildRenderUrls,
} from "../site/flowers/lib/phenotype.mjs";
import { run as runEngine } from "../site/flowers/lib/engine.mjs";
import { PACK, bouquetSpecies } from "../site/flowers/lib/bouquet-pack.mjs";
import { bouquetDefs } from "../site/flowers/lib/composition.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
const FLOWERS_LIB = join(ROOT, "site", "flowers", "lib");

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
const section = (t) => console.log(`\n${t}`);

// ---------------------------------------------------------------------------
// 1. Species catalog parity & zero Math.random in species modules
// ---------------------------------------------------------------------------
section("1. Species catalog parity (24 modules, zero Math.random)");
{
  check(ALL_SPECIES.length === 24, `catalog has 24 species (got ${ALL_SPECIES.length})`);
  const registry = {};
  let missing = 0;
  let unseeded = 0;
  for (const key of SPECIES_KEYS) {
    const file = join(FLOWERS_LIB, `${key}.mjs`);
    if (!existsSync(file)) { missing++; continue; }
    const src = readFileSync(file, "utf8");
    if (/\bMath\.random\s*\(/.test(src)) unseeded++;
    const mod = await import(pathToFileURL(file).href);
    registry[key] = mod.default;
  }
  check(missing === 0, "all 24 species .mjs files exist");
  check(Object.keys(registry).length === 24 && Object.values(registry).every((m) => typeof m?.buildHead === "function" && typeof m?.updateHead === "function"), "all 24 species import cleanly with buildHead/updateHead");
  check(unseeded === 0, "zero Math.random() calls in any of the 24 species modules");

  // -------------------------------------------------------------------------
  // 2. Seed & view-tag determinism (phenotype.mjs)
  // -------------------------------------------------------------------------
  section("2. Seed & view-tag determinism (phenotype.mjs)");
  {
    check(hashSeed("marigold") === hashSeed("marigold"), "hashSeed is deterministic");
    check(hashSeed("marigold") !== hashSeed("sunflower"), "hashSeed distinguishes inputs");

    const r1 = makePrng("epoch-42");
    const r2 = makePrng("epoch-42");
    const seq1 = Array.from({ length: 8 }, () => r1());
    const seq2 = Array.from({ length: 8 }, () => r2());
    check(JSON.stringify(seq1) === JSON.stringify(seq2), "makePrng produces identical sequences for identical seeds");

    const r3 = makePrng("epoch-43");
    const seq3 = Array.from({ length: 8 }, () => r3());
    check(JSON.stringify(seq1) !== JSON.stringify(seq3), "makePrng diverges on different seeds");

    const tagHex = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const tagBytes = Buffer.from(tagHex, "hex");
    const pHex = phenotypeFromTag(tagHex);
    const pBytes = phenotypeFromTag(tagBytes);
    check(JSON.stringify(pHex.species) === JSON.stringify(pBytes.species), "phenotypeFromTag matches across hex string and byte array");
    check([3, 5, 7].includes(pHex.count) && pHex.species.length === pHex.count, `stem count is 3, 5 or 7 under the grammar (got ${pHex.count})`);
    check(new Set(pHex.species).size === pHex.count, "picked species are unique");
    check(pHex.species.every((k) => Boolean(registry[k])), "every picked species exists in registry");

    const pOther = phenotypeFromTag("00112233445566778899aabbccddeeff");
    check(JSON.stringify(pHex.species) !== JSON.stringify(pOther.species), "different view tags yield different bouquets");
    // D1 (Hidden bouquets S3): ordinary bouquets follow the grammar
    const parsed = PACK.parseCompositionString(pHex.composition);
    check(parsed.shape.join(",") === String(pHex.count) && PACK.toCompositionString(parsed.values, parsed.shape) === pHex.composition
      && bouquetSpecies(parsed.values, parsed.shape, 0).join(",") === pHex.species.join(","),
      "phenotypeFromTag returns a rule-following composition string whose species match (D1)");
    check(pHex.composition === phenotypeFromTag(tagBytes).composition, "the composition is the same for the hex string and the byte array");
    const counts = { 3: 0, 5: 0, 7: 0 };
    for (let i = 0; i < 3000; i++) counts[phenotypeFromTag(`${i.toString(16).padStart(8, "0")}cafe`).count]++;
    check(Object.values(counts).every((c) => c > 850 && c < 1150), `view tags spread over 3, 5 and 7 stems (${counts[3]} / ${counts[5]} / ${counts[7]})`);

    const urls = buildRenderUrls({ view: tagHex, health: 0.425, epoch: 7 });
    check(urls.bundle === `flowers/bundle.html?view=${tagHex}&health=0.425&epoch=7`, "buildRenderUrls formats bundle URL");
    check(urls.explainer === `bouquet.html#view=${tagHex}&health=0.425&epoch=7`, "buildRenderUrls formats explainer URL");
  }

  // -------------------------------------------------------------------------
  // 3. Cryptoperiod wilting math & RGB transform
  // -------------------------------------------------------------------------
  section("3. Cryptoperiod wilting metrics & RGB transform");
  {
    check(clampHealth(undefined) === 1 && clampHealth("") === 1 && clampHealth("nan") === 1, "clampHealth defaults to 1 on absent/invalid");
    check(clampHealth(1.7) === 1 && clampHealth(-0.4) === 0 && clampHealth("0.5") === 0.5, "clampHealth clamps to [0, 1]");

    const wFresh = wiltingMetrics(1.0);
    const wAging = wiltingMetrics(0.5);
    const wWilt = wiltingMetrics(0.15);
    const wExp = wiltingMetrics(0.0);

    check(wFresh.state === "fresh" && wAging.state === "aging" && wWilt.state === "wilting" && wExp.state === "expired",
      "wilting states progress fresh → aging → wilting → expired");
    check(wFresh.droopRad === 0 && wFresh.stemSagY === 0 && wFresh.bloomCap === 1 && wFresh.brightness === 1,
      "fresh key (health=1) applies zero droop/sag/dimming");
    check(wFresh.droopRad < wAging.droopRad && wAging.droopRad < wWilt.droopRad && wWilt.droopRad < wExp.droopRad,
      "head droop increases monotonically as health falls");
    check(wFresh.stemSagY < wAging.stemSagY && wAging.stemSagY < wWilt.stemSagY && wWilt.stemSagY < wExp.stemSagY,
      "stem sag increases monotonically as health falls");
    check(wFresh.bloomCap > wAging.bloomCap && wAging.bloomCap > wWilt.bloomCap && wWilt.bloomCap > wExp.bloomCap,
      "bloom openness cap decreases monotonically as health falls");
    check(wFresh.brightness > wAging.brightness && wAging.brightness > wWilt.brightness && wWilt.brightness > wExp.brightness,
      "brightness decreases monotonically as health falls");
    check(wExp.colorCycleSpeed === 0, "expired key halts color cycling");

    const vivid = [45, 220, 90];
    const unchanged = applyWiltRgb(...vivid, 1);
    check(unchanged[0] === vivid[0] && unchanged[1] === vivid[1] && unchanged[2] === vivid[2], "applyWiltRgb is identity at health=1");
    const wilted = applyWiltRgb(...vivid, 0);
    const spreadVivid = Math.max(...vivid) - Math.min(...vivid);
    const spreadWilt = Math.max(...wilted) - Math.min(...wilted);
    check(spreadWilt < spreadVivid * 0.5, "applyWiltRgb substantially desaturates vivid pixels when wilted");
    check(wilted[1] < vivid[1] * 0.7, "applyWiltRgb dims bright green channel when wilted");
    const black = applyWiltRgb(0, 0, 0, 0);
    check(black[0] === 0 && black[1] === 0 && black[2] === 0, "applyWiltRgb preserves black background");
  }

  // -------------------------------------------------------------------------
  // 4. Engine determinism & wilting via lightweight mock PIXI shim
  // -------------------------------------------------------------------------
  section("4. Bouquet engine (engine.mjs) determinism & wilting");
  {
    function makeMockEnv() {
      const tickerCallbacks = [];
      let fakeNow = 0;
      const drawCalls = [];

      class MockContainer {
        constructor() {
          this.children = [];
          this.x = 0; this.y = 0; this.rotation = 0; this.visible = true; this.tint = 0xffffff;
          this.scale = { x: 1, y: 1, set(sx, sy = sx) { this.x = sx; this.y = sy; } };
        }
        addChild(...items) { this.children.push(...items); return items[0]; }
        addChildAt(item, idx) { this.children.splice(idx, 0, item); return item; }
        removeChildren() { const old = this.children; this.children = []; return old; }
        destroy() {}
      }
      class MockGraphics extends MockContainer {
        constructor() { super(); this.ops = []; this.pts = []; }
        clear() { this.ops.length = 0; this.pts.length = 0; return this; }
        _pt(x, y) { this.pts.push([x, y]); }
        moveTo(x, y) { this._pt(x, y); this.ops.push(["M", Math.round(x * 100), Math.round(y * 100)]); return this; }
        lineTo(x, y) { this._pt(x, y); this.ops.push(["L", Math.round(x * 100), Math.round(y * 100)]); return this; }
        bezierCurveTo(a, b, c, d, e, f) { this._pt(a, b); this._pt(c, d); this._pt(e, f); this.ops.push(["C", Math.round(a), Math.round(b), Math.round(c), Math.round(d), Math.round(e), Math.round(f)]); return this; }
        quadraticCurveTo(a, b, c, d) { this._pt(a, b); this._pt(c, d); this.ops.push(["Q", Math.round(a), Math.round(b), Math.round(c), Math.round(d)]); return this; }
        closePath() { this.ops.push(["Z"]); return this; }
        circle(x, y, r) { this._pt(x - r, y - r); this._pt(x + r, y + r); this.ops.push(["O", Math.round(x), Math.round(y), Math.round(r)]); return this; }
        ellipse(x, y, rx, ry) { this._pt(x - rx, y - ry); this._pt(x + rx, y + ry); this.ops.push(["E", Math.round(x), Math.round(y), Math.round(rx), Math.round(ry)]); return this; }
        rect(x, y, w, h) { this._pt(x, y); this._pt(x + w, y + h); this.ops.push(["R", Math.round(x), Math.round(y), Math.round(w), Math.round(h)]); return this; }
        roundRect(x, y, w, h, r) { this._pt(x, y); this._pt(x + w, y + h); this.ops.push(["RR", Math.round(x), Math.round(y), Math.round(w), Math.round(h), Math.round(r)]); return this; }
        arc(x, y, r, s, e) { this._pt(x - r, y - r); this._pt(x + r, y + r); this.ops.push(["A", Math.round(x), Math.round(y), Math.round(r)]); return this; }
        poly(pts) { for (let i = 0; i < pts.length; i += 2) this._pt(pts[i], pts[i + 1]); this.ops.push(["P", pts.length]); return this; }
        fill(o) { this.ops.push(["F", o?.color ?? 0]); return this; }
        stroke(o) { this.ops.push(["S", o?.color ?? 0]); return this; }
      }
      class MockSprite extends MockContainer {
        constructor(tex) { super(); this.texture = tex; }
      }

      const pixels = new Uint8Array(260 * 260 * 4);
      // Seed a few vivid green pixels so drawAscii produces visible characters
      for (let i = 0; i < 40; i++) {
        const idx = (i * 260 + i) * 4;
        pixels[idx] = 40; pixels[idx + 1] = 210; pixels[idx + 2] = 60; pixels[idx + 3] = 255;
      }

      let lastRoot = null;
      const PIXI = {
        Container: MockContainer,
        Graphics: MockGraphics,
        Sprite: MockSprite,
        RenderTexture: { create: ({ width, height }) => ({ width, height }) },
        Texture: { from: () => ({ source: { update() {} } }) },
        Application: class {
          constructor() {
            this.stage = new MockContainer();
            this.canvas = {};
            this.ticker = { add: (fn) => tickerCallbacks.push(fn) };
            this.renderer = {
              render: ({ container }) => { lastRoot = container; },
              extract: { pixels: () => ({ pixels, width: 260, height: 260 }) },
            };
          }
          async init() {}
        },
      };

      const fakeCtx = {
        textBaseline: "",
        font: "",
        fillStyle: "",
        fillRect() {},
        fillText(ch, x, y) { if (ch !== ".") drawCalls.push({ ch, x, y, fill: this.fillStyle }); },
      };
      const prev = {
        PIXI: globalThis.PIXI,
        document: globalThis.document,
        window: globalThis.window,
        performance: globalThis.performance,
      };
      globalThis.PIXI = PIXI;
      globalThis.document = {
        body: { appendChild() {} },
        createElement: () => ({ width: 0, height: 0, getContext: () => fakeCtx }),
      };
      globalThis.window = { devicePixelRatio: 1, addEventListener() {} };
      globalThis.performance = { now: () => fakeNow };

      const snapshotScene = (timeMs) => {
        fakeNow = timeMs;
        drawCalls.length = 0;
        for (const fn of tickerCallbacks) fn();
        const world = lastRoot.children[0];
        const [stemLayer, leafLayer, flowerLayer] = world.children;
        return {
          stems: stemLayer.children.map((g) => g.ops.slice()),
          leaves: leafLayer.children.map((l) => ({
            x: Number(l.x.toFixed(3)),
            y: Number(l.y.toFixed(3)),
            rot: Number(l.rotation.toFixed(4)),
            sx: Number(l.scale.x.toFixed(4)),
            tint: l.tint,
          })),
          heads: flowerLayer.children.map((h) => ({
            x: Number(h.x.toFixed(3)),
            y: Number(h.y.toFixed(3)),
            rot: Number(h.rotation.toFixed(4)),
            sx: Number(h.children[0].scale.x.toFixed(4)),
            sy: Number(h.children[0].scale.y.toFixed(4)),
          })),
          asciiColors: drawCalls.slice(0, 5).map((d) => d.fill),
        };
      };
      const boundsOf = (node, m = [1, 0, 0, 1, 0, 0], out = { minX: 1e9, maxX: -1e9, minY: 1e9, maxY: -1e9 }) => {
        if (!node.visible) return out;
        const c = Math.cos(node.rotation), s = Math.sin(node.rotation);
        const a = c * node.scale.x, b = s * node.scale.x, d = -s * node.scale.y, e = c * node.scale.y;
        const nm = [
          m[0] * a + m[2] * b, m[1] * a + m[3] * b,
          m[0] * d + m[2] * e, m[1] * d + m[3] * e,
          m[0] * node.x + m[2] * node.y + m[4],
          m[1] * node.x + m[3] * node.y + m[5],
        ];
        if (node.pts) {
          for (const [x, y] of node.pts) {
            const wx = nm[0] * x + nm[2] * y + nm[4];
            const wy = nm[1] * x + nm[3] * y + nm[5];
            if (wx < out.minX) out.minX = wx; if (wx > out.maxX) out.maxX = wx;
            if (wy < out.minY) out.minY = wy; if (wy > out.maxY) out.maxY = wy;
          }
        }
        for (const ch of node.children) boundsOf(ch, nm, out);
        return out;
      };
      const headBounds = (timeMs) => {
        fakeNow = timeMs;
        for (const fn of tickerCallbacks) fn();
        return boundsOf(lastRoot.children[0].children[2]);
      };
      const restore = () => {
        globalThis.PIXI = prev.PIXI;
        globalThis.document = prev.document;
        globalThis.window = prev.window;
        globalThis.performance = prev.performance;
      };
      return { snapshotScene, headBounds, restore };
    }

    const defs = [
      { species: "rose", x: 260, y: 520, L: 185, d: 0 },
      { species: "babys-breath", x: 390, y: 490, L: 185, d: 0.45 },
      { species: "sunflower", x: 520, y: 520, L: 185, d: 0.9 },
    ];

    // Run 1 & Run 2 with the exact same seed -> must match identically
    const env1 = makeMockEnv();
    let snap1, snap1Wilted, snap1Replay;
    try {
      const c1 = await runEngine(defs, registry, { seed: "deadbeef01234567", health: 1 });
      snap1 = env1.snapshotScene(6000);
      c1.replay();
      snap1Replay = env1.snapshotScene(12000); // t = (12000 - 6000)/1000 = 6.0s again!
      c1.setHealth(0, { immediate: true });
      snap1Wilted = env1.snapshotScene(12000);
      c1.setDefs([{ species: "peony", x: 390, y: 500, L: 240, d: 0 }], { seed: "cafebabe", health: 0.5 });
      check(c1.getHealth() === 0.5, "engine.setDefs updates health cleanly");
    } finally {
      env1.restore();
    }

    const env2 = makeMockEnv();
    let snap2;
    try {
      await runEngine(defs, registry, { seed: "deadbeef01234567", health: 1 });
      snap2 = env2.snapshotScene(6000);
    } finally {
      env2.restore();
    }

    const env3 = makeMockEnv();
    let snap3;
    try {
      await runEngine(defs, registry, { seed: "9999999988888888", health: 1 });
      snap3 = env3.snapshotScene(6000);
    } finally {
      env3.restore();
    }

    check(JSON.stringify(snap1.stems) === JSON.stringify(snap2.stems) &&
          JSON.stringify(snap1.leaves) === JSON.stringify(snap2.leaves) &&
          JSON.stringify(snap1.heads) === JSON.stringify(snap2.heads),
      "identical ?seed reproduces exact stem curves, leaf placements, and head rotations");
    check(JSON.stringify(snap1.heads) === JSON.stringify(snap1Replay.heads) &&
          JSON.stringify(snap1.leaves) === JSON.stringify(snap1Replay.leaves),
      "replay() with ?seed reproduces identical geometry");
    check(JSON.stringify(snap1.heads) !== JSON.stringify(snap3.heads),
      "different ?seed produces distinct per-stem geometry");
    check(snap1Wilted.heads[0].y > snap1.heads[0].y + 80,
      "health=0 visibly sags flower head downward");
    check(Math.abs(snap1Wilted.heads[0].rot - snap1.heads[0].rot) > 0.5,
      "health=0 visibly droops flower head rotation");
    check(snap1Wilted.heads[0].sx < snap1.heads[0].sx * 0.85,
      "health=0 tightens bloom scale");
    check(snap1Wilted.leaves[0].sx < snap1.leaves[0].sx,
      "health=0 shrinks/curls leaves");
    check(snap1Wilted.asciiColors[0] !== snap1.asciiColors[0],
      "health=0 shifts ASCII output colors toward muted/dry tones");

    // Smoke-test all 24 species through the seeded/wilting engine
    const envAll = makeMockEnv();
    let allOk = true;
    try {
      const allDefs = SPECIES_KEYS.map((species, i) => ({
        species, x: 200 + (i % 5) * 95, y: 460 + (i % 3) * 35, L: 165, d: 0,
      }));
      const ctrlAll = await runEngine(allDefs, registry, { seed: "all-24-species", health: 0.3 });
      envAll.snapshotScene(5000);
      ctrlAll.setHealth(0, { immediate: true });
      envAll.snapshotScene(5200);
    } catch (err) {
      allOk = false;
      console.error(err);
    } finally {
      envAll.restore();
    }
    check(allOk, "all 24 species build & render cleanly under seeded engine + wilting");

    // Verify all 24 species stay inside the 780x1300 virtual frame in solo view
    // and non-radial species stay inside the frame across 5-stem bouquets too.
    const envBounds = makeMockEnv();
    const overruns = [];
    const NON_RADIAL = [
      "snapdragon", "delphinium", "orchid", "lily-of-the-valley",
      "mimosa", "babys-breath", "hydrangea", "calla-lily",
    ];
    try {
      let t = 0;
      const ctrlB = await runEngine([{ species: "rose", x: 390, y: 500, L: 275, d: 0 }], registry, { seed: "b0", health: 1 });
      for (const sp of SPECIES_KEYS) {
        ctrlB.setDefs([{ species: sp, x: 390, y: 500, L: 275, d: 0 }], { seed: `solo-${sp}`, health: 1 });
        t += 8000;
        const b = envBounds.headBounds(t);
        if (b.minX < 0 || b.maxX > 780 || b.minY < 0 || b.maxY > 1300) {
          overruns.push(`solo:${sp}(x:${Math.round(b.minX)}..${Math.round(b.maxX)},y:${Math.round(b.minY)}..${Math.round(b.maxY)})`);
        }
      }
      const n5 = 5, L5 = Math.max(135, 200 - (n5 - 2) * 16);
      const band5 = Math.min((n5 - 1) * L5 * 0.92, Math.max(0, 780 - 2 * L5 * 1.25));
      for (const sp of NON_RADIAL) {
        const defs5 = Array.from({ length: n5 }, (_, i) => {
          const frac = i / (n5 - 1) - 0.5;
          return { species: sp, x: 390 + frac * band5, y: 500 + frac * frac * 440 + (i % 2) * 46, L: L5, d: i * 0.45 };
        });
        ctrlB.setDefs(defs5, { seed: `bunch5-${sp}`, health: 1 });
        t += 8000;
        const b = envBounds.headBounds(t);
        if (b.minX < 0 || b.maxX > 780 || b.minY < 0 || b.maxY > 1300) {
          overruns.push(`5stem:${sp}(x:${Math.round(b.minX)}..${Math.round(b.maxX)},y:${Math.round(b.minY)}..${Math.round(b.maxY)})`);
        }
      }
    } finally {
      envBounds.restore();
    }
    check(overruns.length === 0, `all 24 solo + 8 non-radial 5-stem bouquets fit within 780x1300 frame${overruns.length ? ` (${overruns.join(", ")})` : ""}`);

    // D1: grammar bouquets (as bundle.html now lays them out), 7 stems and
    // every height shape, stay inside the frame, also as the key ages
    const env7 = makeMockEnv();
    const over7 = [];
    let n7 = 0, wiltWorst = 0, nWilt = 0;
    try {
      let t = 0;
      const ctrl7 = await runEngine([{ species: "rose", x: 390, y: 500, L: 275, d: 0 }], registry, { seed: "g7", health: 1 });
      for (let i = 0; i < 400; i++) {
        const tag = `${(0x7a000000 + i * 7919).toString(16)}00112233445566778899aabb`;
        const p = phenotypeFromTag(tag);
        if (p.count !== 7 && i % 3) continue;
        const defs = bouquetDefs(p.values, p.shape, 0).map((d, k) => ({ ...d, d: k * 0.45 }));
        const health = i % 4 === 3 ? 0 : 1;
        ctrl7.setDefs(defs, { seed: tag, health });
        ctrl7.setHealth(health, { immediate: true });
        t += 12000;
        const b = env7.headBounds(t);
        if (health === 0) {
          // wilting sags stems outward; the engine caps the sag at the frame
          // edge (the old free layout overran by up to 28 px before S3)
          nWilt++;
          wiltWorst = Math.max(wiltWorst, -b.minX, b.maxX - 780, -b.minY, b.maxY - 1300);
          continue;
        }
        n7++;
        if (b.minX < 0 || b.maxX > 780 || b.minY < 0 || b.maxY > 1300) over7.push(`${p.composition.slice(5, 50)} x ${b.minX | 0}..${b.maxX | 0} y ${b.minY | 0}..${b.maxY | 0}`);
      }
    } finally {
      env7.restore();
    }
    check(over7.length === 0 && n7 >= 150, `${n7} fresh grammar bouquets (mostly 7-stem, every height shape) fit within 780x1300 frame${over7.length ? ` (${over7.slice(0, 3).join(", ")})` : ""}`);
    check(nWilt >= 40 && wiltWorst <= 0, `${nWilt} wilted grammar bouquets stay inside the frame too (worst ${wiltWorst.toFixed(0)} px; the sag stops at the edge)`);
  }
}

// ---------------------------------------------------------------------------
// 5. Core + CLI L5 integration (viewTag, LivingFlower, kf view, kf info, kf live)
// ---------------------------------------------------------------------------
section("5. Core & CLI L5 integration (viewTag, kf view, wilting & rotation, kf live)");
{
  const f = plant({ label: "l5-core" });
  const tag0 = viewTag(f);
  check(/^[0-9a-f]{32}$/.test(tag0), "viewTag(flower) returns a 32-hex public tag");
  const msgK = messageKey(f, Buffer.alloc(12)).toString("hex");
  check(!msgK.includes(tag0), "viewTag is not a slice of messageKey");

  // Must match LivingFlower.view() byte-for-byte on the same flower
  const lf = new LivingFlower(f, { intervalMs: 1000 });
  const lfView0 = lf.view();
  check(lfView0 === tag0, "viewTag(flower) matches LivingFlower.view() byte-for-byte");
  const sessK = lf.epochKey("session", 32).toString("hex");
  check(!sessK.includes(lfView0), "LivingFlower.view() is independent of session epochKey");
  lf.tick();
  const lfView1 = lf.view();
  check(lfView1 !== lfView0, "LivingFlower.view() changes on tick");
  lf.stop();

  const f2 = plant({ label: "l5-grow" });
  const tBefore = viewTag(f2);
  grow(f2, [], 1);
  const tAfter = viewTag(f2);
  check(tBefore !== tAfter, "viewTag(flower) changes after grow()");

  // CLI tests in a throwaway temp dir
  const dir = mkdtempSync(join(tmpdir(), "kf-l5-test-"));
  const PASS = "l5 test passphrase";
  const kf = (args) => spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    env: { ...process.env, KEYFLOWER_PASSPHRASE: PASS, KEYFLOWER_NEW_PASSPHRASE: undefined },
  });

  try {
    const flw = join(dir, "bloom.flower");
    let r = kf(["plant", "--label", "iris", "-f", flw]);
    check(r.status === 0, "kf plant succeeds");

    r = kf(["info", "-f", flw]);
    check(r.status === 0 && /view:\s+[0-9a-f]{32}/.test(r.stdout), "kf info includes public L5 view tag & phenotype");

    r = kf(["view", "--json", "-f", flw]);
    check(r.status === 0, "kf view --json exits 0");
    const vFresh = JSON.parse(r.stdout);
    check(/^[0-9a-f]{32}$/.test(vFresh.view), "kf view --json returns 32-hex view tag");
    check(Array.isArray(vFresh.species) && [3, 5, 7].includes(vFresh.species.length), "kf view --json returns 3, 5 or 7 species (the grammar, D1)");
    check(vFresh.state === "fresh" && vFresh.health > 0.99, "fresh flower reports fresh health (~1.0)");
    check(vFresh.urls?.bundle?.includes(`view=${vFresh.view}`), "kf view --json provides bundle render URL");
    check(vFresh.urls?.explainer?.includes(`view=${vFresh.view}`), "kf view --json provides explainer URL");
    // Ensure zero secret fields leak in kf view --json
    const vRaw = r.stdout;
    check(!/rootKey|identity\.priv|"priv"|"key":/.test(vRaw), "kf view --json leaks zero secret key fields");

    // Human-readable kf view
    r = kf(["view", "-f", flw]);
    check(r.status === 0 && r.stdout.includes(vFresh.view) && /render:\s+flowers\/bundle\.html/.test(r.stdout),
      "kf view human output prints view tag and render URL");

    // Simulate an aged (wilting) storage key and an expired storage key
    const aged = plant({ label: "aged-iris" });
    aged.storage.keys[0].created = Date.now() - 330 * 86_400_000; // 330 days old -> ~9.6% health (wilting)
    const agedFile = join(dir, "aged.flower");
    writeFileSync(agedFile, backup(aged, PASS), { mode: 0o600 });

    r = kf(["view", "--json", "-f", agedFile]);
    const vWilt = JSON.parse(r.stdout);
    check(vWilt.state === "wilting" && vWilt.health > 0 && vWilt.health < 0.25,
      `330-day storage key reports wilting (${(vWilt.health * 100).toFixed(1)}%)`);

    // Expired storage key (400 days old) -> rotating storage key revives health to fresh WITHOUT changing epoch/view
    aged.storage.keys[0].created = Date.now() - 400 * 86_400_000;
    writeFileSync(agedFile, backup(aged, PASS), { mode: 0o600 });
    r = kf(["view", "--json", "-f", agedFile]);
    const vExp = JSON.parse(r.stdout);
    check(vExp.state === "expired" && vExp.health === 0, "400-day storage key reports expired (health=0)");

    r = kf(["storage", "rotate", "-f", agedFile]);
    check(r.status === 0, "kf storage rotate succeeds on expired flower");
    r = kf(["view", "--json", "-f", agedFile]);
    const vRevived = JSON.parse(r.stdout);
    check(vRevived.state === "fresh" && vRevived.health > 0.99, "rotating storage key revives flower health back to fresh");
    check(vRevived.view === vExp.view && vRevived.epoch === vExp.epoch,
      "rotating storage key leaves epoch and public view tag unchanged (L2+L5 key separation)");

    // kf live --ticks 1 --json exposes species & healthState on start and tick events
    r = kf(["live", "--interval", "20", "--ticks", "1", "--json", "-f", flw]);
    check(r.status === 0, "kf live --ticks 1 --json exits 0");
    const evs = r.stdout.trim().split("\n").map((l) => JSON.parse(l));
    const startEv = evs.find((e) => e.event === "start");
    const tickEv = evs.find((e) => e.event === "tick");
    check(Array.isArray(startEv?.species) && startEv.healthState === "fresh", "kf live start event includes species & healthState");
    check(Array.isArray(tickEv?.species) && tickEv.healthState === "fresh" && tickEv.view !== startEv.view,
      "kf live tick event includes updated view, species & healthState");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// 6. Site hygiene (0 em dashes on index/bouquet, module syntax check)
// ---------------------------------------------------------------------------
section("6. Site hygiene (zero em dashes, balanced script tags)");
{
  const EM_DASH = /\u2014|&mdash;|&#8212;|&#x2014;/i;
  for (const name of ["site/index.html", "site/bouquet.html", "site/agents.html", "site/identity.html", "site/files.html", "site/agent-gateway.html", "site/agent-wallet.html"]) {
    const html = readFileSync(join(ROOT, name), "utf8");
    check(!EM_DASH.test(html), `${name} has zero em dashes`);
    const opens = (html.match(/<script\b/gi) || []).length;
    const closes = (html.match(/<\/script>/gi) || []).length;
    check(opens === closes && opens > 0, `${name} has balanced <script> tags (${opens})`);
  }
  const bundleHtml = readFileSync(join(ROOT, "site", "flowers", "bundle.html"), "utf8");
  check(bundleHtml.includes("phenotypeFromTag") && bundleHtml.includes("kf:health"), "bundle.html wires phenotypeFromTag and kf:health postMessage");
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
