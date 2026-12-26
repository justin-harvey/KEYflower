// The in-app still renderer (D14): the same bytes on every device.
//
// Stall pictures used to be drawn by PixiJS on WebGL and their characters by
// the browser's font engine. Neither is specified to the bit: the same stall
// came out different on a software renderer and on a GPU (F15), and an exact
// reader can only prove a picture it can redraw exactly. So stills are drawn
// here instead, in plain JavaScript with only the operations every engine
// does identically (+ - * / sqrt, and detmath.mjs for trig):
//
//   - DET_PIXI: the small part of the PixiJS scene API the flowers use
//     (Container with x, y, rotation, scale, visible, alpha, tint; Graphics
//     with moveTo, lineTo, bezierCurveTo, quadraticCurveTo, closePath, circle,
//     ellipse, roundRect, fill, stroke, clear). The species modules draw into
//     it unchanged.
//   - rasterize(): walks the scene and fills every shape at pixel centres
//     (no antialiasing, like the WebGL path), non-zero winding for fills;
//     strokes are built as geometry (segments with round joins and caps) and
//     filled once each, so a see-through stroke never doubles up.
//   - GLYPHS and GlyphCanvas: the 12 ramp characters and the star dot as our
//     own 6 x 10 bitmaps, drawn through a canvas-like object the engine's
//     ASCII pass writes into. No system font is involved, and each character
//     is drawn in one flat colour on a cleared cell, so a reader can recover
//     every cell exactly (glyphCellAt).
//
// Zero DOM: runs the same in Node and in any browser.

import * as DM from "./detmath.mjs";

/* ---------------- scene graph ---------------- */

const CURVE_STEPS = 20;     // segments per cubic Bezier
const QUAD_STEPS = 16;      // segments per quadratic Bezier
const ROUND_STEPS = 32;     // segments per circle or ellipse
const JOIN_STEPS = 12;      // segments per round join or cap
const CORNER_STEPS = 6;     // segments per round-rect corner

const unitCircle = (n) => {
  const out = new Float64Array(n * 2);
  for (let k = 0; k < n; k++) { const a = (k * DM.TAU) / n; out[2 * k] = DM.cos(a); out[2 * k + 1] = DM.sin(a); }
  return out;
};
const CIRCLE = unitCircle(ROUND_STEPS);
const JOIN = unitCircle(JOIN_STEPS);

class Point2 {
  constructor(owner, x = 1, y = 1) { this.x = x; this.y = y; }
  set(x = 0, y = x) { this.x = x; this.y = y; }
}

class Container {
  constructor() {
    this.children = [];
    this.parent = null;
    this.x = 0; this.y = 0; this.rotation = 0;
    this.scale = new Point2(this, 1, 1);
    this.visible = true; this.alpha = 1; this.tint = 0xffffff;
    this.destroyed = false;
  }
  addChild(...items) {
    for (const c of items) { if (c.parent) c.parent.removeChild(c); c.parent = this; this.children.push(c); }
    return items[0];
  }
  addChildAt(c, i) {
    if (c.parent) c.parent.removeChild(c);
    c.parent = this; this.children.splice(i, 0, c);
    return c;
  }
  removeChild(c) {
    const i = this.children.indexOf(c);
    if (i >= 0) { this.children.splice(i, 1); c.parent = null; }
    return c;
  }
  removeChildren() {
    const out = this.children;
    this.children = [];
    for (const c of out) c.parent = null;
    return out;
  }
  destroy() { this.destroyed = true; this.children = []; }
}

class Graphics extends Container {
  constructor() {
    super();
    this.ops = [];          // [{ kind: "fill" | "stroke", rings, color, alpha, width, cap }]
    this._rings = [];       // the path being built: closed or open point lists
    this._cur = null;       // the open sub-path
    this._lx = 0; this._ly = 0;
    this._fresh = false;    // path commands since the last fill or stroke
    this._prev = null;      // the last path filled or stroked
  }
  _start() {
    if (!this._cur) { this._cur = { pts: [this._lx, this._ly], closed: false }; this._rings.push(this._cur); }
    this._fresh = true;
  }
  moveTo(x, y) {
    this._cur = { pts: [x, y], closed: false }; this._rings.push(this._cur);
    this._lx = x; this._ly = y; this._fresh = true;
    return this;
  }
  lineTo(x, y) {
    this._start(); this._cur.pts.push(x, y); this._lx = x; this._ly = y;
    return this;
  }
  bezierCurveTo(c1x, c1y, c2x, c2y, x, y) {
    this._start();
    const x0 = this._lx, y0 = this._ly, p = this._cur.pts;
    for (let i = 1; i <= CURVE_STEPS; i++) {
      const t = i / CURVE_STEPS, u = 1 - t;
      const a = u * u * u, b = 3 * u * u * t, c = 3 * u * t * t, d = t * t * t;
      p.push(a * x0 + b * c1x + c * c2x + d * x, a * y0 + b * c1y + c * c2y + d * y);
    }
    this._lx = x; this._ly = y;
    return this;
  }
  quadraticCurveTo(cx, cy, x, y) {
    this._start();
    const x0 = this._lx, y0 = this._ly, p = this._cur.pts;
    for (let i = 1; i <= QUAD_STEPS; i++) {
      const t = i / QUAD_STEPS, u = 1 - t;
      p.push(u * u * x0 + 2 * u * t * cx + t * t * x, u * u * y0 + 2 * u * t * cy + t * t * y);
    }
    this._lx = x; this._ly = y;
    return this;
  }
  closePath() {
    if (this._cur) {
      this._cur.closed = true;
      this._lx = this._cur.pts[0]; this._ly = this._cur.pts[1];
      this._cur = null;
    }
    return this;
  }
  _shape(pts) {
    this._rings.push({ pts, closed: true });
    this._cur = null; this._fresh = true;
    return this;
  }
  ellipse(x, y, rx, ry) {
    const pts = [];
    for (let k = 0; k < ROUND_STEPS; k++) pts.push(x + rx * CIRCLE[2 * k], y + ry * CIRCLE[2 * k + 1]);
    return this._shape(pts);
  }
  circle(x, y, r) { return this.ellipse(x, y, r, r); }
  roundRect(x, y, w, h, r = 0) {
    r = Math.max(0, Math.min(r, w / 2, h / 2));
    if (r === 0) return this._shape([x, y, x + w, y, x + w, y + h, x, y + h]);
    const pts = [];
    // corners clockwise from top-left, each a quarter circle
    const corners = [[x + r, y + r, 2], [x + w - r, y + r, 3], [x + w - r, y + h - r, 0], [x + r, y + h - r, 1]];
    for (const [cx, cy, q] of corners) {
      for (let i = 0; i <= CORNER_STEPS; i++) {
        const a = ((q + i / CORNER_STEPS) * DM.PI) / 2;
        pts.push(cx + r * DM.cos(a), cy + r * DM.sin(a));
      }
    }
    return this._shape(pts);
  }
  _take() {
    // a fill or stroke right after another one, with no new path, reuses it
    const rings = this._fresh ? this._rings.filter((r) => r.pts.length >= 4) : this._prev ?? [];
    this._prev = rings;
    this._rings = []; this._cur = null; this._fresh = false;
    return rings;
  }
  fill(style = {}) {
    const s = typeof style === "number" ? { color: style } : style;
    this.ops.push({ kind: "fill", rings: this._take(), color: s.color ?? 0x000000, alpha: s.alpha ?? 1 });
    return this;
  }
  stroke(style = {}) {
    const s = typeof style === "number" ? { color: style } : style;
    this.ops.push({ kind: "stroke", rings: this._take(), color: s.color ?? 0x000000, alpha: s.alpha ?? 1, width: s.width ?? 1, cap: s.cap ?? "butt" });
    return this;
  }
  clear() {
    this.ops = []; this._rings = []; this._cur = null; this._prev = null; this._fresh = false;
    this._lx = 0; this._ly = 0;
    return this;
  }
}

export const DET_PIXI = Object.freeze({ Container, Graphics });

/* ---------------- rasterising ---------------- */

// Filling (non-zero winding) at pixel centres. The reader draws thousands of
// stills, so each edge is walked over the rows it crosses, once, and the
// crossings are kept per row in flat arrays: nothing is allocated per shape.
// Every crossing is computed by the same expression in the same order as a
// row by row scan would, so the pixels are the same to the bit.
let ROOM = 16;                           // crossings per row before growing
let binX = new Float64Array(0), binD = new Int8Array(0), binN = new Int32Array(0);
let rowLo = 0, rowHi = -1;               // rows holding crossings
let mark = new Int32Array(0), stamp = 0; // pixels already in the current stroke
let hits = new Uint32Array(1024), hitN = 0;
let ringBuf = new Float64Array(256);

function prepare(W, H) {
  if (binN.length < H) { binN = new Int32Array(H); binX = new Float64Array(H * ROOM); binD = new Int8Array(H * ROOM); }
  if (mark.length < W * H) { mark = new Int32Array(W * H); stamp = 0; }
  if (stamp > 2e9) { mark.fill(0); stamp = 0; }
  if (hits.length < W * H) hits = new Uint32Array(W * H);
}
function growBins() {
  const H = binN.length, x = new Float64Array(H * ROOM * 2), d = new Int8Array(H * ROOM * 2);
  for (let y = 0; y < H; y++) for (let k = 0; k < binN[y]; k++) { x[y * ROOM * 2 + k] = binX[y * ROOM + k]; d[y * ROOM * 2 + k] = binD[y * ROOM + k]; }
  ROOM *= 2; binX = x; binD = d;
}

// Add one ring (n numbers [x0, y0, x1, y1, ...], implicitly closed) under the
// matrix M to the crossings.
function addRing(p, n, M, H) {
  if (ringBuf.length < n) ringBuf = new Float64Array(n * 2);
  const q = ringBuf, m0 = M[0], m1 = M[1], m2 = M[2], m3 = M[3], m4 = M[4], m5 = M[5];
  for (let i = 0; i < n; i += 2) {
    q[i] = m0 * p[i] + m2 * p[i + 1] + m4;
    q[i + 1] = m1 * p[i] + m3 * p[i + 1] + m5;
  }
  let ax = q[n - 2], ay = q[n - 1];
  for (let i = 0; i < n; i += 2) {
    const bx = q[i], by = q[i + 1];
    if (ay !== by) {
      const up = ay < by, lo = up ? ay : by, hi = up ? by : ay;
      // the rows y with lo <= y + 0.5 < hi
      let y = Math.ceil(lo - 0.5), e = Math.ceil(hi - 0.5);
      if (y < 0) y = 0;
      if (e > H) e = H;
      if (y < e) {
        if (y < rowLo) rowLo = y;
        if (e - 1 > rowHi) rowHi = e - 1;
        const dx = bx - ax, dy = by - ay, dir = up ? 1 : -1;
        for (; y < e; y++) {
          const k = binN[y];
          if (k === ROOM) growBins();
          binX[y * ROOM + k] = ax + ((y + 0.5 - ay) * dx) / dy;
          binD[y * ROOM + k] = dir;
          binN[y] = k + 1;
        }
      }
    }
    ax = bx; ay = by;
  }
}

// Turn the crossings into covered pixels, appended to `hits`, and clear them.
// st > 0: skip pixels already stamped with it (the pieces of one stroke).
function takeRows(W, st) {
  for (let y = rowLo; y <= rowHi; y++) {
    const m = binN[y];
    if (!m) continue;
    binN[y] = 0;
    const o = y * ROOM, row = y * W;
    if (m === 2) {
      if (binD[o] === binD[o + 1]) continue;
      const u = binX[o], v = binX[o + 1];
      span(u < v ? u : v, u < v ? v : u, row, W, st);
      continue;
    }
    // sort the crossings by x (insertion sort: few crossings, exact order)
    for (let i = 1; i < m; i++) {
      const vx = binX[o + i], vd = binD[o + i];
      let k = i - 1;
      while (k >= 0 && (binX[o + k] > vx || (binX[o + k] === vx && binD[o + k] > vd))) { binX[o + k + 1] = binX[o + k]; binD[o + k + 1] = binD[o + k]; k--; }
      binX[o + k + 1] = vx; binD[o + k + 1] = vd;
    }
    let wind = 0, start = 0;
    for (let i = 0; i < m; i++) {
      const was = wind;
      wind += binD[o + i];
      if (was === 0 && wind !== 0) start = binX[o + i];
      else if (was !== 0 && wind === 0) span(start, binX[o + i], row, W, st);
    }
  }
  rowLo = Infinity; rowHi = -1;
}
function span(from, to, row, W, st) {
  let a = Math.ceil(from - 0.5), b = Math.ceil(to - 0.5);
  if (a < 0) a = 0;
  if (b > W) b = W;
  if (st) { for (let x = row + a, e = row + b; x < e; x++) if (mark[x] !== st) { mark[x] = st; hits[hitN++] = x; } }
  else for (let x = row + a, e = row + b; x < e; x++) hits[hitN++] = x;
}

// Stroke outline pieces (in local space): one quad per segment, a round
// piece at every join and (cap "round") at both open ends, a longer segment
// for cap "square".
function strokePieces(ring, width, cap) {
  const p = ring.pts, h = width / 2, out = [];
  const n = p.length / 2;
  const segs = ring.closed ? n : n - 1;
  const disc = (x, y) => {
    const d = new Array(JOIN_STEPS * 2);
    for (let k = 0; k < JOIN_STEPS; k++) { d[2 * k] = x + h * JOIN[2 * k]; d[2 * k + 1] = y + h * JOIN[2 * k + 1]; }
    return d;
  };
  for (let s = 0; s < segs; s++) {
    let ax = p[2 * s], ay = p[2 * s + 1];
    const e = (s + 1) % n;
    let bx = p[2 * e], by = p[2 * e + 1];
    const dx = bx - ax, dy = by - ay, len = Math.sqrt(dx * dx + dy * dy);
    if (len === 0) continue;
    const ux = dx / len, uy = dy / len;
    if (cap === "square" && !ring.closed) {
      if (s === 0) { ax -= ux * h; ay -= uy * h; }
      if (s === segs - 1) { bx += ux * h; by += uy * h; }
    }
    const nx = -uy * h, ny = ux * h;
    out.push([ax + nx, ay + ny, bx + nx, by + ny, bx - nx, by - ny, ax - nx, ay - ny]);
  }
  for (let v = 0; v < n; v++) {
    const end = !ring.closed && (v === 0 || v === n - 1);
    if (end ? cap === "round" : n > 2 || ring.closed) out.push(disc(p[2 * v], p[2 * v + 1]));
  }
  return out;
}

const mulTint = (a, b) => {
  if (b === 0xffffff) return a;
  if (a === 0xffffff) return b;
  const ch = (s) => Math.round((((a >> s) & 255) * ((b >> s) & 255)) / 255);
  return (ch(16) << 16) | (ch(8) << 8) | ch(0);
};

// Walk a scene in drawing order and hand every painted shape to
// paint(hits, count, R, G, B, alpha): the pixels it covers, each once, and its
// colour. `hits` is reused by the next shape.
function walkScene(root, w, h, paint) {
  prepare(w, h);
  rowLo = Infinity; rowHi = -1;
  const send = (color, alpha, tint) => {
    if (!hitN) return;
    paint(hits, hitN,
      (((color >> 16) & 255) * ((tint >> 16) & 255)) / 255,
      (((color >> 8) & 255) * ((tint >> 8) & 255)) / 255,
      ((color & 255) * (tint & 255)) / 255, alpha);
  };
  const walk = (node, P, alpha, tint) => {
    if (!node.visible) return;
    const a = alpha * node.alpha;
    if (a <= 0) return;
    const r = node.rotation, sx = node.scale.x, sy = node.scale.y;
    if (sx === 0 || sy === 0) return;
    const c = r === 0 ? 1 : DM.cos(r), s = r === 0 ? 0 : DM.sin(r);
    const la = c * sx, lb = s * sx, lc = -s * sy, ld = c * sy;
    const M = [
      P[0] * la + P[2] * lb, P[1] * la + P[3] * lb,
      P[0] * lc + P[2] * ld, P[1] * lc + P[3] * ld,
      P[0] * node.x + P[2] * node.y + P[4], P[1] * node.x + P[3] * node.y + P[5],
    ];
    const t = mulTint(tint, node.tint);
    if (node.ops) {
      for (const op of node.ops) {
        const oa = a * op.alpha;
        if (oa <= 0) continue;
        hitN = 0;
        if (op.kind === "fill") {
          for (const rg of op.rings) addRing(rg.pts, rg.pts.length, M, h);
          takeRows(w, 0);
        } else {
          // the pieces of one stroke are one shape: mark each pixel once
          stamp++;
          for (const rg of op.rings) for (const q of strokePieces(rg, op.width, op.cap)) { addRing(q, q.length, M, h); takeRows(w, stamp); }
        }
        send(op.color, oa, t);
      }
    }
    for (const ch of node.children) walk(ch, M, a, t);
  };
  walk(root, [1, 0, 0, 1, 0, 0], 1, 0xffffff);
}

function blend(px, list, n, R, G, B, alpha) {
  if (alpha >= 1) {
    for (let j = 0; j < n; j++) { const o = list[j] * 4; px[o] = R; px[o + 1] = G; px[o + 2] = B; }
    return;
  }
  const k = 1 - alpha, r = R * alpha, g = G * alpha, b = B * alpha;
  for (let j = 0; j < n; j++) { const o = list[j] * 4; px[o] = r + px[o] * k; px[o + 1] = g + px[o + 1] * k; px[o + 2] = b + px[o + 2] * k; }
}
const canvasOf = (w, h, into) => {
  const px = into && into.length === w * h * 4 ? into : new Float64Array(w * h * 4);
  px.fill(0);
  return px;
};

/**
 * Draw a scene into an RGBA float buffer (w x h, cleared to black).
 * Returns { pixels, width, height }, the shape engine.mjs's ASCII pass reads.
 */
export function rasterize(root, w, h, into = null) {
  const px = canvasOf(w, h, into);
  walkScene(root, w, h, (list, n, R, G, B, alpha) => blend(px, list, n, R, G, B, alpha));
  return { pixels: px, width: w, height: h };
}

/** The shapes of a scene as a list that paintLists can draw again and again. */
export function recordShapes(root, w, h) {
  const shapes = [];
  let size = 0;
  walkScene(root, w, h, (list, n, R, G, B, alpha) => { shapes.push({ at: list.slice(0, n), R, G, B, alpha }); size += n; });
  return { shapes, size };
}
/** Draw recorded lists in order: the same bytes as rasterize() on their scenes. */
export function paintLists(lists, w, h, into = null) {
  const px = canvasOf(w, h, into);
  for (const { shapes } of lists) for (const s of shapes) blend(px, s.at, s.at.length, s.R, s.G, s.B, s.alpha);
  return { pixels: px, width: w, height: h };
}

/* ---------------- characters ---------------- */

// Our own 6 x 10 glyphs ("#" = drawn). Ramp order ".,:;-~=+*#%@" (light to
// dense); STAR is the background star, a single dot no ramp glyph shares.
const GLYPH_ART = {
  ".": ["......", "......", "......", "......", "......", "......", "......", ".##...", ".##...", "......"],
  ",": ["......", "......", "......", "......", "......", "......", ".##...", ".##...", "..#...", ".#...."],
  ":": ["......", "......", ".##...", ".##...", "......", "......", ".##...", ".##...", "......", "......"],
  ";": ["......", "......", ".##...", ".##...", "......", "......", ".##...", ".##...", "..#...", ".#...."],
  "-": ["......", "......", "......", "......", "#####.", "#####.", "......", "......", "......", "......"],
  "~": ["......", "......", "......", ".##...", "#####.", "#..##.", "......", "......", "......", "......"],
  "=": ["......", "......", "#####.", "#####.", "......", "......", "#####.", "#####.", "......", "......"],
  "+": ["......", ".##...", ".##...", ".##...", "#####.", "#####.", ".##...", ".##...", ".##...", "......"],
  "*": ["......", "..#...", "#.#.#.", ".###..", "#####.", ".###..", "#.#.#.", "..#...", "......", "......"],
  "#": ["......", ".#.#..", ".#.#..", "#####.", ".#.#..", ".#.#..", "#####.", ".#.#..", ".#.#..", "......"],
  "%": ["##..#.", "##..#.", "...#..", "..##..", "..#...", ".##...", ".#.##.", "#..##.", "#.....", "......"],
  "@": [".###..", "#...#.", "#.###.", "#.#.#.", "#.###.", "#.....", "#...#.", ".###..", "......", "......"],
};
const STAR_ART = ["......", "......", "......", "......", "......", "......", "......", "......", "..#...", "......"];
export const GLYPH_W = 6, GLYPH_H = 10;
const toMask = (art) => {
  const m = new Uint8Array(GLYPH_W * GLYPH_H);
  art.forEach((row, y) => [...row].forEach((ch, x) => { if (ch === "#") m[y * GLYPH_W + x] = 1; }));
  return m;
};
export const GLYPHS = Object.freeze(Object.fromEntries(Object.entries(GLYPH_ART).map(([k, v]) => [k, toMask(v)])));
export const STAR_GLYPH = toMask(STAR_ART);

function parseStyle(s) {
  if (typeof s !== "string") return [0, 0, 0, 1];
  if (s[0] === "#") {
    const h = s.length === 4 ? [...s.slice(1)].map((c) => c + c).join("") : s.slice(1);
    return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16), 1];
  }
  const m = s.match(/rgba?\(([^)]*)\)/);
  if (!m) return [0, 0, 0, 1];
  const v = m[1].split(",").map((x) => Number(x.trim()));
  return [v[0], v[1], v[2], v.length > 3 ? v[3] : 1];
}

/**
 * The 2D-context subset engine.mjs's ASCII pass uses, drawing our glyphs
 * into an RGBA byte buffer (w x h). `font` only picks the set: "bold" draws
 * ramp characters (each on a cleared cell), plain draws the star dot.
 */
export class GlyphCanvas {
  constructor(w, h) {
    this.width = w; this.height = h;
    this.data = new Uint8ClampedArray(w * h * 4);
    this._style = [0, 0, 0, 1];
    this._bold = false;
    this.textBaseline = "top";
  }
  set fillStyle(s) { this._style = parseStyle(s); }
  /** fillStyle = `rgb(r,g,b)` without building and parsing the string */
  setRGB(r, g, b) { this._style = [r, g, b, 1]; }
  set font(f) { this._bold = /\bbold\b/.test(String(f)); }
  fillRect(x, y, w, h) {
    const [R, G, B, A] = this._style;
    const x0 = Math.max(0, x), x1 = Math.min(this.width, x + w);
    for (let yy = Math.max(0, y); yy < Math.min(this.height, y + h); yy++) {
      if (A >= 1) {
        // opaque: the same bytes _put would write, without the call per pixel
        const d = this.data;
        for (let o = (yy * this.width + x0) * 4, e = (yy * this.width + x1) * 4; o < e; o += 4) { d[o] = R; d[o + 1] = G; d[o + 2] = B; d[o + 3] = 255; }
      } else {
        for (let xx = x0; xx < x1; xx++) this._put((yy * this.width + xx) * 4, R, G, B, A);
      }
    }
  }
  _put(o, R, G, B, A) {
    const d = this.data;
    if (A >= 1) { d[o] = R; d[o + 1] = G; d[o + 2] = B; }
    else { d[o] = R * A + d[o] * (1 - A); d[o + 1] = G * A + d[o + 1] * (1 - A); d[o + 2] = B * A + d[o + 2] * (1 - A); }
    d[o + 3] = 255;
  }
  fillText(ch, x, y) {
    const [R, G, B, A] = this._style;
    const mask = this._bold ? GLYPHS[ch] : ch === "." ? STAR_GLYPH : null;
    if (!mask) return;
    for (let gy = 0; gy < GLYPH_H; gy++) {
      const yy = y + gy;
      if (yy < 0 || yy >= this.height) continue;
      for (let gx = 0; gx < GLYPH_W; gx++) {
        const xx = x + gx;
        if (xx < 0 || xx >= this.width) continue;
        const o = (yy * this.width + xx) * 4;
        if (mask[gy * GLYPH_W + gx]) this._put(o, R, G, B, A);
        else if (this._bold) this._put(o, 0, 0, 0, 1);   // a character owns its cell
      }
    }
  }
  image() { return { width: this.width, height: this.height, data: this.data }; }
}

const RAMP_CHARS = Object.keys(GLYPH_ART);
const MASKS = RAMP_CHARS.map((c) => GLYPHS[c]);

/**
 * Read one character cell back from a picture: { idx, r, g, b } (idx = ramp
 * index + 1, 0 = no character), or null when the cell is not one this
 * renderer can draw (the picture was changed). A lone star dot reads as 0.
 */
export function glyphCellAt(data, W, x0, y0) {
  let R = -1, G = 0, B = 0, n = 0;
  const on = new Uint8Array(GLYPH_W * GLYPH_H);
  for (let gy = 0; gy < GLYPH_H; gy++) {
    let o = ((y0 + gy) * W + x0) * 4;
    for (let gx = 0; gx < GLYPH_W; gx++, o += 4) {
      const r = data[o], g = data[o + 1], b = data[o + 2];
      if (!(r | g | b)) continue;
      if (R < 0) { R = r; G = g; B = b; } else if (r !== R || g !== G || b !== B) return null;
      on[gy * GLYPH_W + gx] = 1; n++;
    }
  }
  if (n === 0) return { idx: 0, r: 0, g: 0, b: 0 };
  const same = (m) => { for (let i = 0; i < m.length; i++) if (m[i] !== on[i]) return false; return true; };
  for (let k = 0; k < MASKS.length; k++) if (same(MASKS[k])) return { idx: k + 1, r: R, g: G, b: B };
  if (same(STAR_GLYPH) && R === G && G === B) return { idx: 0, r: 0, g: 0, b: 0 };
  return null;
}
export const GLYPH_RAMP = RAMP_CHARS.join("");
