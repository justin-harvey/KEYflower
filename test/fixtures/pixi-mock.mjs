// A minimal PIXI + DOM shim for running site/flowers/lib/engine.mjs in Node.
//
// One shim for test/l5-render.mjs and test/stego.mjs (S4 moved l5 onto it): records
// the scene graph and every character the ASCII pass draws, so tests can check
// geometry and determinism without a browser. test/stego.mjs uses this one
// for the S3 composition-mode checks.
//
// Only the last scene is kept. Keeping every scene held about 3 GB by the end
// of test/stego.mjs, which is what ran a CI machine out of memory.
//
//   const env = installPixiMock();
//   try { ... engine calls ... } finally { env.restore(); }

export function installPixiMock() {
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
    removeChild(item) { const i = this.children.indexOf(item); if (i >= 0) this.children.splice(i, 1); return item; }
    destroy() {}
  }
  class MockGraphics extends MockContainer {
    constructor() { super(); this.ops = []; this.pts = []; }
    clear() { this.ops.length = 0; this.pts.length = 0; return this; }
    _pt(x, y) { this.pts.push([x, y]); }
    moveTo(x, y) { this._pt(x, y); this.ops.push(["M", Math.round(x * 100), Math.round(y * 100)]); return this; }
    lineTo(x, y) { this._pt(x, y); this.ops.push(["L", Math.round(x * 100), Math.round(y * 100)]); return this; }
    bezierCurveTo(a, b, c, d, e, f) { this._pt(a, b); this._pt(c, d); this._pt(e, f); this.ops.push(["C", a, b, c, d, e, f].map((v, i) => (i ? Math.round(v) : v))); return this; }
    quadraticCurveTo(a, b, c, d) { this._pt(a, b); this._pt(c, d); this.ops.push(["Q", Math.round(a), Math.round(b), Math.round(c), Math.round(d)]); return this; }
    closePath() { this.ops.push(["Z"]); return this; }
    circle(x, y, r) { this._pt(x - r, y - r); this._pt(x + r, y + r); this.ops.push(["O", Math.round(x), Math.round(y), Math.round(r)]); return this; }
    ellipse(x, y, rx, ry) { this._pt(x - rx, y - ry); this._pt(x + rx, y + ry); this.ops.push(["E", Math.round(x), Math.round(y), Math.round(rx), Math.round(ry)]); return this; }
    rect(x, y, w, h) { this._pt(x, y); this._pt(x + w, y + h); this.ops.push(["R", Math.round(x), Math.round(y), Math.round(w), Math.round(h)]); return this; }
    roundRect(x, y, w, h, r) { this._pt(x, y); this._pt(x + w, y + h); this.ops.push(["RR", Math.round(x), Math.round(y), Math.round(w), Math.round(h), Math.round(r)]); return this; }
    arc(x, y, r) { this._pt(x - r, y - r); this._pt(x + r, y + r); this.ops.push(["A", Math.round(x), Math.round(y), Math.round(r)]); return this; }
    poly(pts) { for (let i = 0; i < pts.length; i += 2) this._pt(pts[i], pts[i + 1]); this.ops.push(["P", pts.length]); return this; }
    fill(o) { this.ops.push(["F", o?.color ?? 0]); return this; }
    stroke(o) { this.ops.push(["S", o?.color ?? 0, o?.width ?? 0]); return this; }
  }
  class MockSprite extends MockContainer {
    constructor(tex) { super(); this.texture = tex; }
  }

  const pixels = new Uint8Array(260 * 260 * 4);
  for (let i = 0; i < 40; i++) {
    const idx = (i * 260 + i) * 4;
    pixels[idx] = 40; pixels[idx + 1] = 210; pixels[idx + 2] = 60; pixels[idx + 3] = 255;
  }

  let lastRoot = null;
  const PIXI = {
    Container: MockContainer,
    Graphics: MockGraphics,
    Sprite: MockSprite,
    RenderTexture: { create: ({ width, height }) => ({ width, height, destroy() {} }) },
    Texture: { from: () => ({ source: { update() {} } }) },
    Application: class {
      constructor() {
        this.stage = new MockContainer();
        this.canvas = {};
        this.ticker = { add: (fn) => tickerCallbacks.push(fn) };
        this.renderer = {
          // still renderers render each scene under one long-lived holder
          // (engine.mjs); record the scene itself
          render: ({ container }) => {
            // holder -> [scene]; scene -> [world]; world -> [stems, leaves, heads]
            const one = container.children.length === 1 ? container.children[0] : null;
            const scene = one && one.children.length === 1 && one.children[0].children?.length === 3 ? one : container;
            lastRoot = scene;
          },
          extract: { pixels: () => ({ pixels, width: 260, height: 260 }) },
        };
      }
      async init() {}
      destroy() {}
    },
  };

  const makeCtx = () => ({
    textBaseline: "",
    font: "",
    fillStyle: "",
    fillRect() {},
    fillText(ch, x, y) { if (ch !== ".") drawCalls.push({ ch, x, y, fill: this.fillStyle }); },
  });
  const prev = {
    PIXI: globalThis.PIXI,
    document: globalThis.document,
    window: globalThis.window,
    performance: globalThis.performance,
  };
  globalThis.PIXI = PIXI;
  globalThis.document = {
    body: { appendChild() {} },
    createElement: () => { const ctx = makeCtx(); return { width: 0, height: 0, getContext: () => ctx }; },
  };
  globalThis.window = { devicePixelRatio: 1, addEventListener() {} };
  globalThis.performance = { now: () => fakeNow };

  // world-space bounds of every visible point under a node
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

  return {
    PIXI,
    drawCalls,
    get lastRoot() { return lastRoot; },
    // the last rendered scene's layers: [stems, leaves, heads]
    layers() { return lastRoot.children[0].children; },
    headBounds() { return boundsOf(lastRoot.children[0].children[2]); },
    tick(ms) { fakeNow = ms; for (const fn of tickerCallbacks) fn(); },
    restore() {
      globalThis.PIXI = prev.PIXI;
      globalThis.document = prev.document;
      globalThis.window = prev.window;
      globalThis.performance = prev.performance;
    },
  };
}
