// Carnation ("pink"). Rings of saw-toothed fan frills in a green calyx tube;
// colour travels across the frills (wave) as it drifts.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf26a60, 0xffb0a0, 0xa82a30], // coral
  [0xf6a9bd, 0xffdce6, 0xc45c80], // baby pink
  [0xee3644, 0xff8488, 0x8a1420], // red
  [0xeee9dc, 0xffffff, 0xa89e88], // white
  [0xcc2f88, 0xf582c4, 0x710e4c], // magenta
];

export default {
  name: "carnation",
  stemWidth: 10,
  headScaleY: 1,
  budMin: 0.32,
  leaf: { stops: [0.22, 0.44, 0.66], lenMin: 135, lenMax: 185, wide: 0.05, splayDeg: 30 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, lerp } = api;
    const parts = [];
    const addPart = (g, role, shade = 1, wave = 0) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    function fanPath(g, len, spread, amp, teeth, sharp = false) {
      const phase = rnd(0, 6.28), steps = sharp ? teeth * 2 : teeth * 5;
      g.moveTo(0, 0);
      for (let i = 0; i <= steps; i++) {
        const u = i / steps, a = lerp(-spread, spread, u);
        const ripple = sharp ? (i % 2 ? 1 : 1 - amp) : 1 - amp * (0.5 + 0.5 * DM.sin(u * teeth * 6.283 + phase));
        const r = len * ripple * (1 - 0.1 * DM.pow(Math.abs(a) / spread, 3));
        g.lineTo(DM.sin(a) * r, -DM.cos(a) * r);
      }
      g.closePath();
      return g;
    }

    function makeFrill(len, spread, shade, wave) {
      const frill = new PIXI.Container();
      const add = (g, role, s = shade) => { addPart(g, role, s, wave); frill.addChild(g); };
      add(fanPath(new PIXI.Graphics(), len, spread, 0.17, 5, true).fill({ color: 0xffffff }), 0);
      add(fanPath(new PIXI.Graphics(), len * 0.8, spread * 0.8, 0.14, 5, true).fill({ color: 0xffffff, alpha: 0.7 }), 1);
      add(fanPath(new PIXI.Graphics(), len, spread, 0.17, 5, true).stroke({ width: 3, color: 0xffffff, alpha: 0.5, join: "round" }), 2, 1);
      return frill;
    }

    function makeCalyx(len) {
      const g = new PIXI.Graphics();
      g.moveTo(-len * 0.14, -len * 0.06)
        .lineTo(len * 0.14, -len * 0.06)
        .bezierCurveTo(len * 0.15, len * 0.14, len * 0.11, len * 0.3, len * 0.05, len * 0.38)
        .lineTo(-len * 0.05, len * 0.38)
        .bezierCurveTo(-len * 0.11, len * 0.3, -len * 0.15, len * 0.14, -len * 0.14, -len * 0.06)
        .fill({ color: 0x5fa882 });
      g.moveTo(-len * 0.05, -len * 0.04).lineTo(-len * 0.03, len * 0.34).stroke({ width: 5, color: 0xa8e0c0, alpha: 0.7 });
      return g;
    }

    const frills = [];
    [
      { n: 8, len: 1.0, spread: 24, shade: 0.84, arc: 76, wave: 1 },
      { n: 7, len: 0.86, spread: 24, shade: 0.92, arc: 68, wave: 0.8 },
      { n: 6, len: 0.7, spread: 26, shade: 1, arc: 58, wave: 0.55 },
      { n: 5, len: 0.54, spread: 26, shade: 1, arc: 44, wave: 0.3 },
      { n: 3, len: 0.36, spread: 30, shade: 0.86, arc: 24, wave: 0 },
    ].forEach((ring, ringIdx) => {
      for (let k = 0; k < ring.n; k++) {
        const fr = makeFrill(L * ring.len * rnd(0.95, 1.05), ring.spread * deg, ring.shade, ring.wave);
        fr.openAngle = (lerp(-ring.arc, ring.arc, (k + 0.5) / ring.n) + rnd(-5, 5)) * deg;
        fr.closedAngle = fr.openAngle * 0.14;
        fr.lag = (4 - ringIdx) * 0.05;
        inner.addChild(fr);
        frills.push(fr);
      }
    });
    inner.addChild(makeCalyx(L));

    return { frills, parts, palette: PALETTE, pulseAmt: 0.04, wave: 0.5 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp } = api;
    handle.frills.forEach((fr) => {
      const open = clamp01((oc - fr.lag) / (1 - fr.lag));
      fr.rotation = lerp(fr.closedAngle, fr.openAngle, open);
      fr.scale.set(lerp(0.4, 1, open), lerp(0.75, 1, open));
    });
  },
};
