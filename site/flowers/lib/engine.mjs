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

/* ---------- shared math helpers (handed to every species) ---------- */
const clamp01 = (v) => Math.max(0, Math.min(1, v));
const lerp = (a, b, t) => a + (b - a) * t;
const easeOutCubic = (t) => 1 - Math.pow(1 - t, 3);
const easeInOut = (t) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);
const easeOutBack = (t) => { const c1 = 1.4, c3 = c1 + 1; return 1 + c3 * Math.pow(t - 1, 3) + c1 * Math.pow(t - 1, 2); };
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
    handle.pulse = Math.sin(raw * Math.PI) * (handle.pulseAmt || 0);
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

/**
 * Grow a bouquet into the page.
 * @param {Array} defs   - [{ species, x, y, L, d }] : which flower, where its head sits, its radius, start delay
 * @param {Object} registry - { [name]: speciesModule }
 * @param {Object} [options] - { seed?: string|number|null, health?: number }
 */
export async function run(defs, registry, options = {}) {
  const PIXI = globalThis.PIXI;
  if (!PIXI) throw new Error("PIXI global not found; load the pixi.js <script> before the engine.");

  let activeDefs = defs;
  let activeSeed = options.seed ?? null;
  let currentHealth = clampHealth(options.health);
  let targetHealth = currentHealth;

  let sceneRand = makePrng(activeSeed);
  const rnd = (a, b) => a + sceneRand() * (b - a);

  const api = {
    PIXI, clamp01, lerp, easeOutCubic, easeInOut, easeOutBack, rnd, deg, normAngle,
    mixColor, makeLeaf: (...a) => makeLeaf(PIXI, ...a),
    STEM_TIME, BLOOM_DELAY, BLOOM_TIME,
  };

  /* ---------- display app ---------- */
  const app = new PIXI.Application();
  await app.init({
    width: W, height: H, background: 0x000000,
    antialias: false, resolution: Math.min(window.devicePixelRatio || 1, 2), autoDensity: true,
  });
  document.body.appendChild(app.canvas);

  /* ---------- offscreen vector scene ---------- */
  const rt = PIXI.RenderTexture.create({ width: COLS * SS, height: ROWS * SS });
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
      l.removeChildren().forEach((c) => c.destroy({ children: true })));
    flowers = [];

    // Re-seed per build so replay() and identical ?seed/?view inputs always
    // reproduce the exact same stems, leaves, head geometry, and colours.
    sceneRand = makePrng(activeSeed);

    // draw back-to-front: heads higher up (smaller y) sit behind
    const sorted = [...activeDefs].sort((a, b) => a.y - b.y);
    sorted.forEach((def, idx) => {
      const species = registry[def.species];
      if (!species) throw new Error(`unknown species: ${def.species}`);

      const sx = BASE.x + rnd(-28, 28), sy = BASE.y;
      const ctrl = { x: lerp(sx, def.x, 0.35) + rnd(-20, 20), y: def.y + (sy - def.y) * 0.5 };
      const stemG = new PIXI.Graphics();
      stemLayer.addChild(stemG);

      // leaves along the stem (species picks size + splay)
      const lf = species.leaf || {};
      const stops = lf.stops || [0.22, 0.4, 0.58];
      const firstSide = sceneRand() < 0.5 ? 1 : -1;
      const leaves = stops.map((t, i) => {
        const leaf = makeLeaf(PIXI, rnd(lf.lenMin ?? 170, lf.lenMax ?? 230), lf.wide ?? 0.26);
        leaf.t = t; leaf.side = i % 2 ? -firstSide : firstSide;
        leaf.scale.set(0);
        leafLayer.addChild(leaf);
        return leaf;
      });

      const head = new PIXI.Container();
      const inner = new PIXI.Container();
      head.addChild(inner);
      head.finalRot = rnd(-0.35, 0.35);
      head.visible = false;
      flowerLayer.addChild(head);

      // the species fills `inner` and returns its private handle (parts + state)
      const handle = species.buildHead(inner, def.L, api);

      // Per-flower deterministic colour stream so palette transitions stay stable
      const colorRand = makePrng(activeSeed != null && activeSeed !== "" ? `${activeSeed}:color:${idx}` : null);
      const lean = def.x < BASE.x - 4 ? -1 : def.x > BASE.x + 4 ? 1 : (idx % 2 === 0 ? 1 : -1);

      flowers.push({
        def, species, sx, sy, ctrl, stemG, leaves, head, inner, handle, colorRand, lean,
        splay: (lf.splayDeg ?? 48) * deg,
        stemWidth: species.stemWidth ?? 16,
        headScaleY: species.headScaleY ?? 0.92,
        swayPhase: rnd(0, 6.28),
      });
    });
  }

  // Compute stem Bezier with optional cryptoperiod wilting sag.
  const stemShape = (f, wilt, p) => {
    const sag = p;
    const tx = f.def.x + f.lean * wilt.stemSagX * sag;
    const ty = f.def.y + wilt.stemSagY * sag;
    const cx = f.ctrl.x + f.lean * wilt.stemSagX * 0.45 * sag;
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
    return Math.atan2(dx, -dy);
  };

  function updateScene(t) {
    // Smoothly approach targetHealth when adjusted interactively via setHealth().
    const dh = targetHealth - currentHealth;
    if (Math.abs(dh) > 0.0005) currentHealth += dh * 0.14;
    else currentHealth = targetHealth;

    const wilt = wiltingMetrics(currentHealth);
    const leafTint = lerpRgbHex(0xffffff, 0xc8b878, wilt.wilt);

    flowers.forEach((f) => {
      const local = t - f.def.d;
      const p = easeInOut(clamp01(local / STEM_TIME));
      const rawO = easeOutBack(clamp01((local - BLOOM_DELAY) / BLOOM_TIME));
      const o = rawO * wilt.bloomCap;
      const oc = clamp01(rawO) * wilt.bloomCap;
      const sway = Math.sin(t * 1.3 + f.swayPhase) * 0.02 * wilt.swayAmp;
      const sh = stemShape(f, wilt, p);

      // generic colour drift (species that declare a palette), then any custom
      // per-frame state the species wants; either may set handle.pulse
      colorTick(f.handle, local, f.colorRand, wilt.colorCycleSpeed);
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

  /* ---------- ascii canvas ---------- */
  const ascii = document.createElement("canvas");
  ascii.width = W; ascii.height = H;
  const ctx = ascii.getContext("2d");
  ctx.textBaseline = "top";
  ctx.font = `bold ${CH}px "SF Mono", Menlo, Consolas, monospace`;
  const sprite = new PIXI.Sprite(PIXI.Texture.from(ascii));
  app.stage.addChild(sprite);

  let stars = [];
  function buildStars() {
    const starRand = makePrng(activeSeed != null && activeSeed !== "" ? `${activeSeed}:stars` : null);
    const srnd = (a, b) => a + starRand() * (b - a);
    stars = [...Array(90)].map(() => ({
      c: Math.floor(srnd(0, COLS)), r: Math.floor(srnd(0, ROWS)), ph: srnd(0, 6.28), sp: srnd(0.8, 2.4),
    }));
  }
  buildStars();

  function readPixels() {
    const res = app.renderer.extract.pixels({ target: rt });
    return res && res.pixels ? res : { pixels: res, width: rt.width, height: rt.height };
  }

  function drawAscii(t) {
    app.renderer.render({ container: scene, target: rt, clear: true, clearColor: [0, 0, 0, 1] });
    const { pixels, width: pw } = readPixels();

    ctx.fillStyle = "#000";
    ctx.fillRect(0, 0, W, H);

    ctx.font = `${CH}px "SF Mono", Menlo, Consolas, monospace`;
    stars.forEach((s) => {
      const a = 0.15 + 0.35 * (0.5 + 0.5 * Math.sin(t * s.sp + s.ph));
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
        const j = Math.random();
        if (j < 0.08) idx = Math.max(0, idx - 1); else if (j > 0.94) idx = Math.min(RAMP.length - 1, idx + 1);
        const k = 1.25;
        ctx.fillStyle = `rgb(${Math.min(255, R * k) | 0},${Math.min(255, G * k) | 0},${Math.min(255, B * k) | 0})`;
        ctx.fillText(RAMP[idx], c * CW, r * CH);
      }
    }
    sprite.texture.source.update();
  }

  /* ---------- run / replay / live controls ---------- */
  let t0 = performance.now();
  function replay() { buildScene(); t0 = performance.now(); }
  function setHealth(nextHealth, { immediate = false } = {}) {
    targetHealth = clampHealth(nextHealth);
    if (immediate) currentHealth = targetHealth;
  }
  function getHealth() { return targetHealth; }
  function setDefs(nextDefs, { seed: nextSeed, health: nextHealth } = {}) {
    if (Array.isArray(nextDefs) && nextDefs.length > 0) activeDefs = nextDefs;
    if (nextSeed !== undefined) {
      activeSeed = nextSeed;
      buildStars();
    }
    if (nextHealth !== undefined) setHealth(nextHealth);
    replay();
  }
  buildScene();

  app.ticker.add(() => {
    const t = (performance.now() - t0) / 1000;
    updateScene(t);
    drawAscii(t);
  });

  window.addEventListener("keydown", (e) => { if (e.key.toLowerCase() === "r") replay(); });
  window.addEventListener("pointerdown", replay);

  return { app, replay, setHealth, getHealth, setDefs };
}
