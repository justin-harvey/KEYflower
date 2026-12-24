// Hydrangea species for the shared bouquet engine.
// Head = a mophead: a dome packed with ~60 small four-petalled florets over a
// pale backing disc, laid out outside-in so the middle sits on top. Florets are
// tinted via `palette`; `wave` drifts the colour across the head in one direction.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0x6f9fe8, 0xb8d4ff, 0x3a5eb0], // blue [main, light, dark]
  [0xa48fe6, 0xd8ccff, 0x6048a8], // lavender
  [0xf08cb4, 0xffc8dc, 0xa83a70], // pink
  [0xeef0e6, 0xffffff, 0xa8b294], // white
  [0xb6cf8e, 0xe4f0c0, 0x6a8a4a], // antique green
];

export default {
  name: "hydrangea",
  stemWidth: 16,
  headScaleY: 0.96,
  budMin: 0.14,
  leaf: { stops: [0.16, 0.32, 0.48], lenMin: 240, lenMax: 290, wide: 0.3, splayDeg: 62 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, lerp, clamp01 } = api;
    const parts = [];
    const addPart = (g, role, shade, wave) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    // adds one rounded petal to g, pointing along angle a
    function rotPetal(g, a, R, w, cx = 0, cy = 0) {
      const c = DM.cos(a), s = DM.sin(a);
      const X = (x, y) => cx + x * c - y * s, Y = (x, y) => cy + x * s + y * c;
      g.moveTo(cx, cy)
        .bezierCurveTo(X(w, -R * 0.25), Y(w, -R * 0.25), X(w * 1.05, -R * 0.95), Y(w * 1.05, -R * 0.95), X(0, -R), Y(0, -R))
        .bezierCurveTo(X(-w * 1.05, -R * 0.95), Y(-w * 1.05, -R * 0.95), X(-w, -R * 0.25), Y(-w, -R * 0.25), cx, cy);
      return g;
    }

    // one small four-petalled floret
    function makeHydFloret(s, shade, wave) {
      const c = new PIXI.Container();
      const spin = rnd(0, 1.57);
      const body = new PIXI.Graphics();
      for (let k = 0; k < 4; k++) rotPetal(body, spin + k * 90 * deg, s, s * 0.74).fill({ color: 0xffffff });
      addPart(body, 0, shade, wave);
      const sheen = new PIXI.Graphics();
      for (let k = 0; k < 4; k++) rotPetal(sheen, spin + k * 90 * deg, s * 0.68, s * 0.36).fill({ color: 0xffffff, alpha: 0.55 });
      addPart(sheen, 1, shade, wave);
      const seams = new PIXI.Graphics();
      for (let k = 0; k < 4; k++) {
        const a = spin + (k + 0.5) * 90 * deg;
        seams.moveTo(0, 0).lineTo(DM.sin(a) * s * 0.8, -DM.cos(a) * s * 0.8);
      }
      for (let k = 0; k < 4; k++) rotPetal(seams, spin + k * 90 * deg, s, s * 0.74);
      seams.stroke({ width: 5, color: 0xffffff, alpha: 0.9 });
      addPart(seams, 2, 1, wave);
      c.addChild(body, sheen, seams, new PIXI.Graphics().circle(0, 0, s * 0.13).fill({ color: 0xf2eeb8 }));
      return c;
    }

    const backing = new PIXI.Graphics().circle(0, 0, L * 0.94).fill({ color: 0xffffff });
    addPart(backing, 2, 0.34, 0.5);
    inner.addChild(backing);

    const florets = [];
    const N = 62, seedX = rnd(-1, 1), seedY = rnd(-1, 1);
    // laid out outside-in, so the middle of the dome sits on top
    for (let i = N; i >= 1; i--) {
      const u = Math.sqrt(i / N), a = i * 137.5 * deg;
      const x = DM.cos(a) * L * 0.92 * u, y = DM.sin(a) * L * 0.92 * u;
      // the colour drifts across the head in one direction, with a little scatter
      const wave = clamp01(0.5 + ((x * seedX + y * seedY) / L) * 0.42 + rnd(-0.14, 0.14));
      const fl = makeHydFloret(L * 0.2 * lerp(1, 0.72, u * u), lerp(1, 0.66, DM.pow(u, 2.4)) * rnd(0.93, 1), wave);
      fl.x = x; fl.y = y;
      fl.lag = u * 0.55 + rnd(0, 0.1);
      fl.scale.set(0);
      inner.addChild(fl);
      florets.push(fl);
    }

    return { florets, backing, parts, palette: PALETTE, wave: 1, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp, easeOutBack } = api;
    handle.backing.scale.set(lerp(0.3, 1, oc));
    handle.florets.forEach((fl) => {
      fl.scale.set(lerp(0.2, 1, easeOutBack(clamp01((oc - fl.lag) / 0.35))));
    });
  },
};
