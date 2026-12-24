// Snapdragon species for the shared bouquet engine.
// A snapdragon is a vertical spike of "dragon mouth" florets. The shared engine
// grows one head at the stem tip, so the florets form an upright spike in
// head-space: open mouths near the stem, shrinking to buds at the tip, opening
// from the bottom up. Each floret keeps a gold palate that stays put. Petals are
// tinted via `palette`; `wave` travels the colour up the spike. Head stays aligned
// to the stem (no nod).

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf184b2, 0xffc8df, 0xa52a6c], // pink [main, light, dark]
  [0xf7d44a, 0xfff2a0, 0xb88a10], // yellow
  [0xf4efd8, 0xffffff, 0xb4a988], // cream
  [0xd72a3c, 0xff7a80, 0x7a0a1e], // red
  [0xf7ab85, 0xffd8c0, 0xb65a2e], // peach
  [0xbc96e0, 0xe2cfff, 0x6a3ca0], // lilac
];

export default {
  name: "snapdragon",
  stemWidth: 12,
  headScaleY: 1,
  budMin: 0.3,
  nod: false,
  leaf: { stops: [0.07, 0.15, 0.23, 0.31, 0.39], lenMin: 135, lenMax: 190, wide: 0.11, splayDeg: 40 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, lerp } = api;
    const parts = [];
    const addPart = (g, role, shade, wave) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    // the "dragon mouth": two upper lobes, three lower lobes and a closed gold palate
    function makeSnap(S, side, shade, wave) {
      const c = new PIXI.Container();
      const tube = new PIXI.Graphics().ellipse(-S * 0.42, 0, S * 0.56, S * 0.38).fill({ color: 0xffffff });
      addPart(tube, 0, shade * 0.8, wave);
      const upper = new PIXI.Graphics()
        .ellipse(S * 0.1, -S * 0.46, S * 0.42, S * 0.42).fill({ color: 0xffffff })
        .ellipse(S * 0.5, -S * 0.42, S * 0.34, S * 0.36).fill({ color: 0xffffff });
      addPart(upper, 0, shade, wave);
      const lower = new PIXI.Graphics()
        .ellipse(-S * 0.04, S * 0.42, S * 0.38, S * 0.34).fill({ color: 0xffffff })
        .ellipse(S * 0.4, S * 0.46, S * 0.38, S * 0.34).fill({ color: 0xffffff })
        .ellipse(S * 0.76, S * 0.28, S * 0.3, S * 0.3).fill({ color: 0xffffff });
      addPart(lower, 1, shade, wave);
      const seam = new PIXI.Graphics().moveTo(-S * 0.12, 0).quadraticCurveTo(S * 0.4, -S * 0.04, S * 0.9, S * 0.06)
        .stroke({ width: S * 0.08, color: 0xffffff, alpha: 0.7, cap: "round" });
      addPart(seam, 2, 1, wave);
      const palate = new PIXI.Graphics().ellipse(S * 0.34, S * 0.16, S * 0.3, S * 0.17).fill({ color: 0xf6c62a });
      c.addChild(tube, upper, lower, seam, palate);
      c.scale.x = side;
      return c;
    }

    function makeSnapBud(S, shade, wave) {
      const c = new PIXI.Container();
      const g = new PIXI.Graphics().moveTo(0, S * 0.5)
        .bezierCurveTo(S * 0.6, S * 0.2, S * 0.4, -S * 0.5, 0, -S * 0.9)
        .bezierCurveTo(-S * 0.4, -S * 0.5, -S * 0.6, S * 0.2, 0, S * 0.5).fill({ color: 0xffffff });
      addPart(g, 0, shade * 0.88, wave);
      const sepal = new PIXI.Graphics().moveTo(0, S * 0.55).bezierCurveTo(S * 0.55, S * 0.3, S * 0.4, 0, 0, -S * 0.18)
        .bezierCurveTo(-S * 0.4, 0, -S * 0.55, S * 0.3, 0, S * 0.55).fill({ color: 0x4fb050 });
      c.addChild(g, sepal);
      return c;
    }

    const florets = [];
    const N = api.blossoms ?? 14;
    const base = L * 0.38, columnLen = L * 1.35, spread = L * 0.44;
    for (let i = 0; i < N; i++) {
      const u = i / (N - 1);                 // 0 = open mouth near stem, 1 = bud at tip
      const isBud = u > 0.76;
      const side = i % 2 ? 1 : -1;
      const size = base * lerp(1, 0.42, DM.pow(u, 1.2));
      const fl = isBud ? makeSnapBud(size * 0.9, rnd(0.9, 1), u) : makeSnap(size, side, rnd(0.88, 1), u);
      fl.u = u;
      fl.baseScale = isBud ? 1 : side;
      fl.x = isBud ? side * spread * 0.26 * (1 - u) : side * spread * lerp(1, 0.55, u);
      fl.y = -u * columnLen;                 // spike points up from the stem tip
      inner.addChild(fl);
      florets.push(fl);
    }

    return { florets, parts, palette: PALETTE, wave: 1, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp, easeOutBack } = api;
    // florets open from the bottom of the spike upward, as they do in the garden
    handle.florets.forEach((fl) => {
      const s = lerp(0.2, 1, easeOutBack(clamp01((oc * 1.5 - fl.u * 0.9) / 0.6)));
      fl.scale.set(s * fl.baseScale, s);
    });
  },
};
