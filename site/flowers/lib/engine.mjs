// Shared ASCII-bouquet engine.
//
// Every flower in site/flowers/ was a copy of one template: a PIXI vector scene
// rendered down to an ASCII grid, with a stem that grows and a head that blooms.
// This module is that template factored out once. A *species* supplies only the
// parts that differ (what fills the flower head, and how those parts animate as
// the bloom opens); the engine owns everything shared: the PIXI app, the
// offscreen render target, the stem + leaves, the star field, and the ASCII pass.
//
// Because the engine draws any number of stems into ONE scene with ONE ASCII
// pass, a single frame can hold a mixed bunch: pass a `defs` array whose entries
// name different species and sit at different x positions, and they grow together
// as one tied bouquet instead of a grid of separate cards.
//
// PIXI is expected on the global (loaded via the CDN <script> tag in the host page).

import { makePrng, clampHealth, wiltingMetrics, applyWiltRgb, lerpRgbHex } from "./phenotype.mjs";
import * as DM from "./detmath.mjs";
import { DET_PIXI, rasterize, recordShapes, paintLists, GlyphCanvas } from "./raster.mjs";

const COLS = 130, ROWS = 130;        // ascii grid
const CW = 6, CH = 10;               // pixel size of one character cell
const SS = 2;                        // supersampling per cell
const W = COLS * CW, H = ROWS * CH;  // virtual scene size
const RAMP = ".,:;-~=+*#%@";
const BASE = { x: 390, y: 1235 };    // where every stem is tied together at the bottom

// bloom timing, shared across species
const STEM_TIME = 2.2, BLOOM_DELAY = 1.9, BLOOM_TIME = 2.6;
// colour-cycle schedule (most species drift colour after they open)
const FIRST_CHANGE = BLOOM_DELAY + BLOOM_TIME + 0.6;
const FADE_TIME = 1.2, HOLD_TIME = 1.2;

// The character jitter of a still: one draw from this stream per lit cell, in
// row order, nudging the ramp index down (j < 0.08) or up (j > 0.94). The S4
// reader replays it to tell apart compositions whose cells are identical.
export const asciiJitterSeed = (seed) => (seed != null && seed !== "" ? `${seed}:ascii` : "kf-still");
export function jitterStep(idx, j) {
  if (j < 0.08) return Math.max(0, idx - 1);
  if (j > 0.94) return Math.min(RAMP.length - 1, idx + 1);
  return idx;
}

// A 2D context that draws nothing (drawAscii with ctx = null).
const NULL_CTX = { fillRect() {}, fillText() {}, set fillStyle(_) {}, set font(_) {}, set textBaseline(_) {} };

/* ---------- shared math helpers (handed to every species) ---------- */
const clamp01 = (v) => Math.max(0, Math.min(1, v));
const lerp = (a, b, t) => a + (b - a) * t;
const easeOutCubic = (t) => 1 - DM.pow(1 - t, 3);
const easeInOut = (t) => (t < 0.5 ? 2 * t * t : 1 - DM.pow(-2 * t + 2, 2) / 2);
const easeOutBack = (t) => { const c1 = 1.4, c3 = c1 + 1; return 1 + c3 * DM.pow(t - 1, 3) + c1 * DM.pow(t - 1, 2); };
const deg = Math.PI / 180;
const normAngle = (a) => ((((a + Math.PI) % (2 * Math.PI)) + 2 * Math.PI) % (2 * Math.PI)) - Math.PI;
const mixColor = (a, b, m, shade = 1) => {
  const ch = (s) => Math.round(lerp((a >> s) & 255, (b >> s) & 255, m) * shade);
  return (ch(16) << 16) | (ch(8) << 8) | ch(0);
};

// Generic colour cycling, shared by every tint-based species. A species opts in
// by returning a handle with { palette: [[main,light,dark],...], parts: [g...] }
// where each part carries `role` (index into a palette entry) and optional `shade`.
// It may set `pulseAmt` for a small swell as the colour turns. The engine drives
// this every frame on each flower's own local clock, so a bunch cycles in parallel.
function paintParts(handle, m) {
  const from = handle.palette[handle.colorFrom], to = handle.palette[handle.colorTo];
  const wave = handle.wave || 0; // >0 makes the new colour travel across the head
  for (const part of handle.parts) {
    const mm = wave ? clamp01(m * (1 + wave) - (part.wave || 0) * wave) : m;
    part.tint = mixColor(from[part.role], to[part.role], mm, part.shade ?? 1);
  }
}
function colorTick(handle, local, rand, speed = 1) {
  if (!handle || !handle.palette || !handle.parts) return;
  const pal = handle.palette;
  if (handle._init === undefined) {
    if (handle.colorFrom === undefined) handle.colorFrom = (rand() * pal.length) | 0;
    handle.colorTo = handle.colorFrom;
    handle._nextChangeAt = FIRST_CHANGE;
    paintParts(handle, 1);
    handle._init = true;
  }
  if (speed <= 0) return;
  const effLocal = local * speed;
  if (!handle._changing && effLocal >= handle._nextChangeAt) {
    handle.colorFrom = handle.colorTo;
    do { handle.colorTo = (rand() * pal.length) | 0; }
    while (pal.length > 1 && handle.colorTo === handle.colorFrom);
    handle._changing = { start: effLocal };
  }
  if (handle._changing) {
    const raw = clamp01((effLocal - handle._changing.start) / FADE_TIME);
    paintParts(handle, easeInOut(raw));
    handle.pulse = DM.sin(raw * Math.PI) * (handle.pulseAmt || 0);
    if (raw >= 1) { handle.pulse = 0; handle._changing = null; handle._nextChangeAt = effLocal + HOLD_TIME; }
  }
}

// one leaf shape, reused by every species (they only vary its size/splay)
function makeLeaf(PIXI, len, wide = 0.17, color = 0x2f9a35, vein = 0xb6f08a) {
  const g = new PIXI.Graphics();
  g.moveTo(0, 0)
    .bezierCurveTo(len * wide, -len * 0.3, len * wide * 0.76, -len * 0.75, 0, -len)
    .bezierCurveTo(-len * wide * 0.76, -len * 0.75, -len * wide, -len * 0.3, 0, 0)
    .fill({ color });
  g.moveTo(0, -len * 0.05).lineTo(0, -len * 0.9).stroke({ width: 2.5, color: vein, alpha: 0.7 });
  return g;
}

// Leaf stops for a composition: the species' own stops, plus one more when
// the composition asks for an extra leaf (leaf-count feature).
function leafStops(stops, count) {
  if (count === undefined || count <= stops.length) return stops;
  const out = stops.slice();
  const step = stops.length > 1 ? stops[1] - stops[0] : 0.16;
  while (out.length < count) out.push(Math.min(0.78, (out.length ? out[out.length - 1] : 0.1) + step));
  return out;
}

// Full bloom for a still: every stem has grown and every head has opened.
export const STILL_SETTLE = BLOOM_DELAY + BLOOM_TIME + 1.5;

/*
 * One offscreen bouquet scene, shared by the live page (run) and still frames
 * (createStillRenderer). `defs` may carry composition-mode overrides (S3,
 * site/flowers/lib/composition.mjs): colorway, leafCount, leafSide, headTilt,
 * blossoms, stemWidth, leafLength, stemCurve. With none of them set, the scene
 * draws exactly as before (same PRNG draws in the same order).
 *
 * `stream` (S4): a def that names a stream draws its free detail (base offset,
 * stem bow, leaf side coin, tilt size, sway phase; leaf lengths; everything
 * the species draws for its head) from its own PRNGs keyed by that name,
 * instead of the one scene PRNG shared by every stem. Changing one stem's
 * features then changes only that stem's pixels, which is what lets the S4
 * reader decide one stem at a time. Composition mode always sets it.
 */
function createScene(PIXI, registry, renderer, { defs, seed = null, health, still = false, target = null, holder = null, jitter: jitterOn = true, firstIndex = 0 }) {
  let activeDefs = defs;
  let activeSeed = seed;
  let currentHealth = clampHealth(health);
  let targetHealth = currentHealth;

  let sceneRand = makePrng(activeSeed);
  const rnd = (a, b) => a + sceneRand() * (b - a);

  const api = {
    PIXI, clamp01, lerp, easeOutCubic, easeInOut, easeOutBack, rnd, deg, normAngle,
    mixColor, makeLeaf: (...a) => makeLeaf(PIXI, ...a),
    STEM_TIME, BLOOM_DELAY, BLOOM_TIME,
  };

  // the scene's render target: the caller's (still renderers share one), or
  // its own, made on first use
  let rt = target;
  const scene = new PIXI.Container();
  const world = new PIXI.Container();
  world.scale.set((COLS * SS) / W, (ROWS * SS) / H);
  scene.addChild(world);

  const stemLayer = new PIXI.Container();
  const leafLayer = new PIXI.Container();
  const flowerLayer = new PIXI.Container();
  world.addChild(stemLayer, leafLayer, flowerLayer);

  let flowers = [];

  function buildScene() {
    [stemLayer, leafLayer, flowerLayer].forEach((l) =>
      l.removeChildren().forEach((c) => c.destroy({ children: true, context: true })));
    flowers = [];

    // Re-seed per build so replay() and identical ?seed/?view inputs always
    // reproduce the exact same stems, leaves, head geometry, and colours.
    sceneRand = makePrng(activeSeed);

    // draw back-to-front: heads higher up (smaller y) sit behind
    const sorted = [...activeDefs].sort((a, b) => a.y - b.y);
    sorted.forEach((def, i) => {
      const idx = i + firstIndex;   // a stem drawn on its own keeps its place in the order
      const species = registry[def.species];
      if (!species) throw new Error(`unknown species: ${def.species}`);

      // free detail: the shared scene PRNG, or this stem's own streams (S4)
      const own = typeof def.stream === "string" && def.stream !== "";
      const geoRand = own ? makePrng(`${def.stream}:geo`) : sceneRand;
      const leafRand = own ? makePrng(`${def.stream}:leaf`) : sceneRand;
      const grnd = own ? (a, b) => a + geoRand() * (b - a) : rnd;

      const sx = BASE.x + grnd(-28, 28), sy = BASE.y;
      // stem curve: the jitter is always drawn; a composition only fixes its sign
      const jit = grnd(-20, 20);
      const bow = def.stemCurve === undefined ? jit : def.stemCurve * (8 + Math.abs(jit));
      const ctrl = { x: lerp(sx, def.x, 0.35) + bow, y: def.y + (sy - def.y) * 0.5 };
      const stemG = new PIXI.Graphics();
      stemLayer.addChild(stemG);

      // leaves along the stem (species picks size + splay)
      const lf = species.leaf || {};
      const stops = leafStops(lf.stops || [0.22, 0.4, 0.58], def.leafCount);
      const coin = geoRand();
      const firstSide = def.leafSide === undefined ? (coin < 0.5 ? 1 : -1) : def.leafSide;
      const lo = lf.lenMin ?? 170, hi = lf.lenMax ?? 230, mid = (lo + hi) / 2;
      const leafLens = [];
      const leaves = stops.map((t, i) => {
        const r = leafRand();
        const len = def.leafLength === undefined ? lo + r * (hi - lo)
          : def.leafLength ? mid + r * (hi - mid) : lo + r * (mid - lo);
        leafLens.push(len);
        const leaf = makeLeaf(PIXI, len, lf.wide ?? 0.26);
        leaf.t = t; leaf.side = i % 2 ? -firstSide : firstSide;
        leaf.scale.set(0);
        leafLayer.addChild(leaf);
        return leaf;
      });

      const head = new PIXI.Container();
      const inner = new PIXI.Container();
      head.addChild(inner);
      // head tilt: the magnitude is always drawn; a composition fixes the side
      const tilt = grnd(-0.35, 0.35);
      head.finalRot = def.headTilt === undefined || species.nod === false ? tilt
        : def.headTilt * (0.12 + Math.abs(tilt) * (0.23 / 0.35));
      head.visible = false;
      flowerLayer.addChild(head);

      // the species fills `inner` and returns its private handle (parts + state);
      // a composition may set the blossom count of spray species
      let headApi = api;
      if (own) {
        const headRand = makePrng(`${def.stream}:head`);
        headApi = { ...headApi, rnd: (a, b) => a + headRand() * (b - a) };
      }
      if (def.blossoms !== undefined) headApi = { ...headApi, blossoms: def.blossoms };
      const handle = species.buildHead(inner, def.L, headApi);
      if (def.colorway !== undefined && handle && handle.palette) handle.colorFrom = def.colorway % handle.palette.length;

      // Per-flower deterministic colour stream so palette transitions stay stable
      const colorRand = makePrng(activeSeed != null && activeSeed !== "" ? `${activeSeed}:color:${idx}` : null);
      const lean = def.x < BASE.x - 4 ? -1 : def.x > BASE.x + 4 ? 1 : (idx % 2 === 0 ? 1 : -1);
      const stemWidth = def.stemWidth ?? species.stemWidth ?? 16;

      flowers.push({
        def, species, sx, sy, ctrl, stemG, leaves, head, inner, handle, colorRand, lean,
        splay: (lf.splayDeg ?? 48) * deg,
        stemWidth,
        headScaleY: species.headScaleY ?? 0.92,
        swayPhase: grnd(0, 6.28),
        // what this stem was actually drawn with (tests and the S4 reader check it)
        applied: {
          species: def.species, x: def.x, y: def.y, L: def.L,
          leaves: stops.length, firstSide, leafLens,
          headRot: head.finalRot, stemWidth,
          bow: ctrl.x - lerp(sx, def.x, 0.35),
          colorway: handle && handle.palette ? handle.colorFrom ?? null : null,
          blossoms: def.blossoms ?? null,
        },
      });
    });
  }

  // Compute stem Bezier with optional cryptoperiod wilting sag.
  const stemShape = (f, wilt, p) => {
    const sag = p;
    // a wilting stem sags outward, but never so far that its head leaves the frame
    const room = Math.max(0, f.lean > 0 ? W - f.def.L * 1.2 - f.def.x : f.def.x - f.def.L * 1.2);
    const sagX = Math.min(wilt.stemSagX, room);
    const tx = f.def.x + f.lean * sagX * sag;
    const ty = f.def.y + wilt.stemSagY * sag;
    const cx = f.ctrl.x + f.lean * sagX * 0.45 * sag;
    const cy = f.ctrl.y + wilt.stemSagY * 0.35 * sag;
    return { tx, ty, cx, cy };
  };
  const bez = (f, t, sh) => {
    const u = 1 - t;
    return {
      x: u * u * f.sx + 2 * u * t * sh.cx + t * t * sh.tx,
      y: u * u * f.sy + 2 * u * t * sh.cy + t * t * sh.ty,
    };
  };
  const bezAngle = (f, t, sh) => {
    const u = 1 - t;
    const dx = 2 * u * (sh.cx - f.sx) + 2 * t * (sh.tx - sh.cx);
    const dy = 2 * u * (sh.cy - f.sy) + 2 * t * (sh.ty - sh.cy);
    return DM.atan2(dx, -dy);
  };

  function updateScene(t) {
    // Smoothly approach targetHealth when adjusted interactively via setHealth().
    const dh = targetHealth - currentHealth;
    if (Math.abs(dh) > 0.0005) currentHealth += dh * 0.14;
    else currentHealth = targetHealth;

    const wilt = wiltingMetrics(currentHealth);
    const leafTint = lerpRgbHex(0xffffff, 0xc8b878, wilt.wilt);
    // stills never cycle colour: the colorway is part of the picture
    const cycle = still ? 0 : wilt.colorCycleSpeed;

    flowers.forEach((f) => {
      const local = t - f.def.d;
      const p = easeInOut(clamp01(local / STEM_TIME));
      const rawO = easeOutBack(clamp01((local - BLOOM_DELAY) / BLOOM_TIME));
      const o = rawO * wilt.bloomCap;
      const oc = clamp01(rawO) * wilt.bloomCap;
      const sway = DM.sin(t * 1.3 + f.swayPhase) * 0.02 * wilt.swayAmp;
      const sh = stemShape(f, wilt, p);

      // generic colour drift (species that declare a palette), then any custom
      // per-frame state the species wants; either may set handle.pulse
      colorTick(f.handle, local, f.colorRand, cycle);
      f.species.tick?.(f.handle, local, api);
      const pulse = (f.handle.pulse || 0) * (1 - wilt.wilt * 0.8);

      // stem: polyline up to p
      f.stemG.clear();
      if (p > 0.001) {
        const N = 28, n = Math.max(2, Math.ceil(N * p));
        const pts = [];
        for (let i = 0; i <= n; i++) pts.push(bez(f, (i / n) * p, sh));
        f.stemG.moveTo(pts[0].x, pts[0].y);
        pts.forEach((q) => f.stemG.lineTo(q.x, q.y));
        f.stemG.stroke({ width: f.stemWidth, color: wilt.stemColor, cap: "round", join: "round" });
        f.stemG.moveTo(pts[0].x - 2, pts[0].y);
        pts.forEach((q) => f.stemG.lineTo(q.x - 2, q.y));
        f.stemG.stroke({ width: 3, color: wilt.stemHighlight, alpha: 0.7, cap: "round", join: "round" });
      }

      // leaves
      f.leaves.forEach((leaf) => {
        const g = easeOutCubic(clamp01((p - leaf.t) / 0.25));
        const q = bez(f, leaf.t, sh);
        leaf.x = q.x; leaf.y = q.y;
        leaf.rotation = bezAngle(f, leaf.t, sh) + leaf.side * (f.splay + wilt.leafDroopRad) + sway * 2;
        leaf.scale.set(g * wilt.leafScale);
        leaf.tint = leafTint;
      });

      // head: bud at stem tip, then bloom (+ gravity droop as storage key ages)
      const tip = bez(f, p, sh);
      f.head.visible = p > 0.05;
      f.head.x = tip.x; f.head.y = tip.y;
      const aligned = bezAngle(f, Math.max(p, 0.02), sh);
      const baseRot = f.species.nod === false ? aligned : lerp(aligned, f.head.finalRot, easeInOut(clamp01(rawO)));
      const droop = f.lean * (f.species.nod === false ? wilt.uprightDroopRad * easeInOut(p) : wilt.droopRad * easeInOut(clamp01(rawO)));
      f.head.rotation = baseRot + droop + sway;
      const budScale = lerp(f.species.budMin ?? 0.18, 1, o) * (1 + pulse);
      f.inner.scale.set(budScale, budScale * f.headScaleY);

      // species animates its own head parts from the bloom progress
      f.species.updateHead(f.handle, o, oc, local, api);
    });
  }

  let stars = null;     // drawn from their own PRNG, on first use
  function buildStars() {
    const starRand = makePrng(activeSeed != null && activeSeed !== "" ? `${activeSeed}:stars` : null);
    const srnd = (a, b) => a + starRand() * (b - a);
    stars = [...Array(90)].map(() => ({
      c: Math.floor(srnd(0, COLS)), r: Math.floor(srnd(0, ROWS)), ph: srnd(0, 6.28), sp: srnd(0.8, 2.4),
    }));
  }
  function readPixels() {
    const res = renderer.extract.pixels({ target: rt });
    return res && res.pixels ? res : { pixels: res, width: rt.width, height: rt.height };
  }
  // `holder` (still renderers): a long-lived root the scene is rendered
  // under. PIXI keeps batch buffers for every root container it has rendered,
  // so a fresh root per still would leak about 2 MB each.
  function renderOwn() {
    // the in-app renderer (D14): same bytes on every device
    if (renderer && renderer.rasterize) return renderer.rasterize(scene);
    if (!rt) rt = PIXI.RenderTexture.create({ width: COLS * SS, height: ROWS * SS });
    if (holder) holder.addChild(scene);
    renderer.render({ container: holder ?? scene, target: rt, clear: true, clearColor: [0, 0, 0, 1] });
    if (holder) holder.removeChild(scene);
    return readPixels();
  }

  // Render the scene through the ASCII pass into a 2D context (W x H pixels).
  // `cells` (optional, COLS * ROWS * 4 bytes) receives what every cell drew:
  // R, G, B of its character and the ramp index + 1 (0 = empty cell). With
  // ctx = null nothing is drawn and only `cells` is filled (the S4 reader's
  // fast path: it compares cell grids, not pixels).
  function drawAscii(ctx, t, cells = null) {
    const { pixels, width: pw } = renderOwn();
    // live pages jitter the character ramp at random; stills jitter from the
    // scene seed so the same composition always gives the same PNG
    const jitter = !jitterOn ? null : still ? makePrng(asciiJitterSeed(activeSeed)) : Math.random;
    if (cells) cells.fill(0);
    if (!ctx) ctx = NULL_CTX;

    ctx.textBaseline = "top";
    ctx.fillStyle = "#000";
    ctx.fillRect(0, 0, W, H);

    ctx.font = `${CH}px "SF Mono", Menlo, Consolas, monospace`;
    if (!stars && ctx !== NULL_CTX) buildStars();
    if (ctx !== NULL_CTX) stars.forEach((s) => {
      const a = 0.15 + 0.35 * (0.5 + 0.5 * DM.sin(t * s.sp + s.ph));
      ctx.fillStyle = `rgba(255,255,255,${a.toFixed(2)})`;
      ctx.fillText(".", s.c * CW, s.r * CH);
    });

    ctx.font = `bold ${CH + 1}px "SF Mono", Menlo, Consolas, monospace`;
    const inv = 1 / (SS * SS);
    for (let r = 0; r < ROWS; r++) {
      for (let c = 0; c < COLS; c++) {
        let R = 0, G = 0, B = 0;
        for (let sy = 0; sy < SS; sy++) {
          for (let sx = 0; sx < SS; sx++) {
            const i = ((r * SS + sy) * pw + (c * SS + sx)) * 4;
            R += pixels[i]; G += pixels[i + 1]; B += pixels[i + 2];
          }
        }
        R *= inv; G *= inv; B *= inv;
        const lum = 0.299 * R + 0.587 * G + 0.114 * B;
        if (lum < 14) continue;
        if (currentHealth < 0.999) {
          [R, G, B] = applyWiltRgb(R, G, B, currentHealth);
        }
        const postLum = 0.299 * R + 0.587 * G + 0.114 * B;
        let idx = Math.round(clamp01(postLum / 215) * (RAMP.length - 1));
        if (jitter) idx = jitterStep(idx, jitter());
        const k = 1.25;
        const cr = Math.min(255, R * k) | 0, cg = Math.min(255, G * k) | 0, cb = Math.min(255, B * k) | 0;
        if (cells) { const o = (r * COLS + c) * 4; cells[o] = cr; cells[o + 1] = cg; cells[o + 2] = cb; cells[o + 3] = idx + 1; }
        if (ctx === NULL_CTX) continue;
        if (ctx.setRGB) ctx.setRGB(cr, cg, cb); else ctx.fillStyle = `rgb(${cr},${cg},${cb})`;
        ctx.fillText(RAMP[idx], c * CW, r * CH);
      }
    }
  }

  function setHealth(nextHealth, { immediate = false } = {}) {
    targetHealth = clampHealth(nextHealth);
    if (immediate) currentHealth = targetHealth;
  }

  return {
    buildScene, updateScene, drawAscii, buildStars, setHealth,
    getHealth: () => targetHealth,
    setDefs(nextDefs) { if (Array.isArray(nextDefs) && nextDefs.length > 0) activeDefs = nextDefs; },
    setSeed(nextSeed) { activeSeed = nextSeed; buildStars(); },
    describe: () => flowers.map((f) => ({ ...f.applied })),
    layers: () => [stemLayer, leafLayer, flowerLayer],
    scene, world,
    destroy() {
      // context: true frees every Graphics' own context; without it PIXI keeps
      // them all (about 9 MB per bouquet, which the S4 reader's thousands of
      // stills would run out of)
      scene.destroy({ children: true, context: true });
      if (rt !== target) rt?.destroy?.(true);
    },
  };
}

/**
 * Grow a bouquet into the page.
 * @param {Array} defs   - [{ species, x, y, L, d }] : which flower, where its head sits, its radius, start delay
 *                         (plus optional composition-mode overrides, see createScene)
 * @param {Object} registry - { [name]: speciesModule }
 * @param {Object} [options] - { seed?: string|number|null, health?: number, still?: boolean }
 */
export async function run(defs, registry, options = {}) {
  const PIXI = globalThis.PIXI;
  if (!PIXI) throw new Error("PIXI global not found; load the pixi.js <script> before the engine.");

  /* ---------- display app ---------- */
  const app = new PIXI.Application();
  await app.init({
    width: W, height: H, background: 0x000000,
    antialias: false, resolution: Math.min(window.devicePixelRatio || 1, 2), autoDensity: true,
  });
  document.body.appendChild(app.canvas);

  const sc = createScene(PIXI, registry, app.renderer, {
    defs, seed: options.seed ?? null, health: options.health, still: !!options.still,
  });

  /* ---------- ascii canvas ---------- */
  const ascii = document.createElement("canvas");
  ascii.width = W; ascii.height = H;
  const ctx = ascii.getContext("2d");
  ctx.textBaseline = "top";
  ctx.font = `bold ${CH}px "SF Mono", Menlo, Consolas, monospace`;
  const sprite = new PIXI.Sprite(PIXI.Texture.from(ascii));
  app.stage.addChild(sprite);

  /* ---------- run / replay / live controls ---------- */
  let t0 = performance.now();
  function replay() { sc.buildScene(); t0 = performance.now(); }
  function setDefs(nextDefs, { seed: nextSeed, health: nextHealth } = {}) {
    sc.setDefs(nextDefs);
    if (nextSeed !== undefined) sc.setSeed(nextSeed);
    if (nextHealth !== undefined) sc.setHealth(nextHealth);
    replay();
  }
  sc.buildScene();

  app.ticker.add(() => {
    const t = (performance.now() - t0) / 1000;
    sc.updateScene(t);
    sc.drawAscii(ctx, t);
    sprite.texture.source.update();
  });

  window.addEventListener("keydown", (e) => { if (e.key.toLowerCase() === "r") replay(); });
  window.addEventListener("pointerdown", replay);

  return { app, replay, setHealth: sc.setHealth, getHealth: sc.getHealth, setDefs, describe: sc.describe };
}

/**
 * Still frames: full bloom, no colour cycling, seeded character jitter.
 * Since D14 (S4) stills are drawn by the in-app renderer (raster.mjs), not
 * PixiJS and the browser's fonts: the same defs and seed give the same bytes
 * in Node and in every browser, which is what lets the S4 reader prove a
 * picture by redrawing it. Needs no DOM, no WebGL and no PIXI global.
 *   const r = await createStillRenderer(registry);
 *   const { image, stems } = await r.render(defs, { seed });   // image: { width, height, data }
 * The image is W x H (780 x 1300) RGBA pixels: 130 x 130 character cells.
 */
export async function createStillRenderer(registry) {
  return createDetStillRenderer(registry);
}
// How many recorded pixels a renderer keeps (4 bytes each): 12 MB, some
// hundreds of flowers. Keeping more makes reading no faster.
const KEEP_PIXELS = 3e6;

export function createDetStillRenderer(registry) {
  let buf = null;
  let lists = null;      // recorded shapes to paint, in place of a scene
  const raster = {
    rasterize(scene) {
      const out = lists ? paintLists(lists, COLS * SS, ROWS * SS, buf) : rasterize(scene, COLS * SS, ROWS * SS, buf);
      buf = out.pixels;
      return out;
    },
  };

  // Each stem as it was last drawn. A composition stem draws its free detail
  // from its own streams, so its shapes are a function of its def alone, and a
  // reader trying one change after another redraws one flower, not all seven.
  const kept = new Map();
  let keptPixels = 0;
  function stemShapes(def, idx, seed, health, T) {
    const key = JSON.stringify([def, idx, health, T, def.colorway === undefined ? seed : null]);
    let e = kept.get(key);
    if (e) { kept.delete(key); kept.set(key, e); return e; }
    const sc = createScene(DET_PIXI, registry, raster, { defs: [def], seed, health, still: true, firstIndex: idx });
    sc.buildScene();
    sc.updateScene(T);
    const all = sc.layers();
    const layers = all.map((only) => {
      for (const l of all) l.visible = l === only;
      return recordShapes(sc.scene, COLS * SS, ROWS * SS);
    });
    e = { layers, stem: sc.describe()[0], size: layers.reduce((n, l) => n + l.size, 0) };
    sc.destroy();
    kept.set(key, e);
    keptPixels += e.size;
    for (const [k, old] of kept) { if (keptPixels <= KEEP_PIXELS || old === e) break; kept.delete(k); keptPixels -= old.size; }
    return e;
  }

  function frame(defs, seed, health, t, ctx, cells, jitter = true) {
    const T = t ?? Math.max(0, ...defs.map((d) => d.d || 0)) + STILL_SETTLE;
    const own = defs.every((d) => typeof d.stream === "string" && d.stream !== "");
    const sc = createScene(DET_PIXI, registry, raster, { defs, seed, health, still: true, jitter });
    let stems;
    if (own) {
      // back to front, all stems, then all leaves, then all heads (buildScene)
      const drawn = [...defs].sort((a, b) => a.y - b.y).map((d, i) => stemShapes(d, i, seed, health, T));
      lists = [0, 1, 2].flatMap((l) => drawn.map((e) => e.layers[l]));
      stems = drawn.map((e) => ({ ...e.stem }));
    } else {
      sc.buildScene();
      sc.updateScene(T);
      stems = sc.describe();
    }
    try { sc.drawAscii(ctx, T, cells); } finally { lists = null; }
    sc.destroy();
    return stems;
  }
  return {
    size: { width: W, height: H, cols: COLS, rows: ROWS, cellWidth: CW, cellHeight: CH },
    ramp: RAMP,
    deterministic: true,
    render(defs, { seed = null, health = 1, t, cells = false } = {}) {
      const g = new GlyphCanvas(W, H);
      const grid = cells ? new Uint8ClampedArray(COLS * ROWS * 4) : null;
      const stems = frame(defs, seed, health, t, g, grid);
      const image = g.image();
      return grid ? { image, stems, cells: grid } : { image, stems };
    },
    // The S4 reader's fast path: the cell grid only, no characters drawn.
    // `into` (COLS * ROWS * 4 bytes) is reused when given; jitter: false
    // leaves every ramp index as the light gave it (no character jitter).
    cells(defs, { seed = null, health = 1, t, into, jitter = true } = {}) {
      const grid = into ?? new Uint8ClampedArray(COLS * ROWS * 4);
      const stems = frame(defs, seed, health, t, null, grid, jitter);
      return { cells: grid, stems };
    },
    destroy() { buf = null; kept.clear(); keptPixels = 0; },
  };
}

/**
 * The PixiJS still path (WebGL, or a PIXI mock in tests). Not used for
 * stalls since D14: its pixels differ by device (F15). Kept for scene-level
 * tests (test/stego.mjs section 13 inspects the scene through a mock) and
 * for comparing the two renderers.
 */
export async function createPixiStillRenderer(registry, { PIXI = globalThis.PIXI } = {}) {
  if (!PIXI) throw new Error("PIXI global not found; load the pixi.js <script> before the engine.");
  const app = new PIXI.Application();
  await app.init({ width: COLS * SS, height: ROWS * SS, background: 0x000000, antialias: false, resolution: 1, autoDensity: false });
  const target = PIXI.RenderTexture.create({ width: COLS * SS, height: ROWS * SS });
  const holder = new PIXI.Container();
  function frame(defs, seed, health, t, ctx, cells) {
    const sc = createScene(PIXI, registry, app.renderer, { defs, seed, health, still: true, target, holder });
    sc.buildScene();
    const T = t ?? Math.max(0, ...defs.map((d) => d.d || 0)) + STILL_SETTLE;
    sc.updateScene(T);
    sc.drawAscii(ctx, T, cells);
    const stems = sc.describe();
    sc.destroy();
    // PIXI drops destroyed renderables on a timer; a reader drawing thousands
    // of stills in a burst has to let them go now
    app.renderer.renderableGC?.run?.();
    return stems;
  }
  return {
    size: { width: W, height: H, cols: COLS, rows: ROWS, cellWidth: CW, cellHeight: CH },
    ramp: RAMP,
    renderer: app.renderer,
    async render(defs, { seed = null, health = 1, t, cells = false } = {}) {
      const canvas = document.createElement("canvas");
      canvas.width = W; canvas.height = H;
      const grid = cells ? new Uint8ClampedArray(COLS * ROWS * 4) : null;
      const stems = frame(defs, seed, health, t, canvas.getContext("2d"), grid);
      return grid ? { canvas, stems, cells: grid } : { canvas, stems };
    },
    // The S4 reader's fast path: the cell grid only, no characters drawn.
    // `into` (COLS * ROWS * 4 bytes) is reused when given.
    cells(defs, { seed = null, health = 1, t, into } = {}) {
      const grid = into ?? new Uint8ClampedArray(COLS * ROWS * 4);
      const stems = frame(defs, seed, health, t, null, grid);
      return { cells: grid, stems };
    },
    destroy() { holder.destroy(); target.destroy(true); app.destroy(true, { children: true }); },
  };
}

export { createScene as __createScene };
