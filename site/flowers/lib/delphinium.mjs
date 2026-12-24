// Delphinium species for the shared bouquet engine.
// A delphinium is a tall vertical raceme. The shared engine grows one head at the
// stem tip, so here the florets form an upright spire in head-space: open florets
// (five sepals + a pale "bee") near the stem, shrinking to buds at the tip, and
// they open from the bottom up. Sepals are tinted via `palette`; `wave` travels
// the colour up the spire. Head stays aligned to the stem (no nod) so it reads
// as a spike.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0x7fb2f0, 0xc8e0ff, 0x3d6ec0], // sky blue [main, light, dark]
  [0x3f68e0, 0x8aa6ff, 0x1c2f90], // cobalt
  [0x6c5ae0, 0xaea2ff, 0x322290], // indigo
  [0xb49af0, 0xe0d2ff, 0x6a50b0], // lavender
  [0xe8ecf2, 0xffffff, 0x8f9ab0], // white
];

export default {
  name: "delphinium",
  stemWidth: 12,
  headScaleY: 1,
  budMin: 0.3,
  nod: false,
  leaf: { stops: [0.1, 0.24], lenMin: 95, lenMax: 125, wide: 0.2, splayDeg: 70 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, lerp } = api;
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

    // an open floret: five sepals and a pale "bee" at the centre (three for a bud)
    function makeFloret(R, isBud, shade, wave) {
      const fl = new PIXI.Container();
      const n = isBud ? 3 : 5;
      const body = new PIXI.Graphics();
      for (let k = 0; k < n; k++) rotPetal(body, (k * 360 / n) * deg, R, R * 0.58).fill({ color: 0xffffff });
      addPart(body, 0, shade, wave); fl.addChild(body);
      if (!isBud) {
        const sheen = new PIXI.Graphics();
        for (let k = 0; k < 5; k++) rotPetal(sheen, (k * 72) * deg, R * 0.72, R * 0.24).fill({ color: 0xffffff, alpha: 0.6 });
        addPart(sheen, 1, shade, wave); fl.addChild(sheen);
        const rim = new PIXI.Graphics();
        for (let k = 0; k < 5; k++) { rotPetal(rim, (k * 72) * deg, R, R * 0.58); rim.stroke({ width: 3, color: 0xffffff, alpha: 0.75 }); }
        addPart(rim, 2, 1, wave); fl.addChild(rim);
        fl.addChild(new PIXI.Graphics().circle(0, 0, R * 0.3).fill({ color: 0xf4f2e4 }).circle(0, 0, R * 0.12).fill({ color: 0x3a3048 }));
      }
      return fl;
    }

    const florets = [];
    const N = api.blossoms ?? 34;
    const base = L * 0.27, columnLen = L * 1.32, spread = L * 0.4;
    for (let i = 0; i < N; i++) {
      const u = i / (N - 1);                 // 0 = open floret near stem, 1 = bud at tip
      const isBud = u > 0.8;
      const fl = makeFloret(base * lerp(1, 0.32, DM.pow(u, 1.25)) * rnd(0.92, 1.08), isBud, rnd(0.82, 1), u);
      fl.u = u;
      fl.x = DM.sin(i * 2.4) * spread * lerp(1, 0.08, DM.pow(u, 1.2));
      fl.y = -u * columnLen;                 // spire points up from the stem tip
      fl.baseRot = rnd(0, 6.28);
      fl.scale.set(0);
      inner.addChild(fl);
      florets.push(fl);
    }

    return { florets, parts, palette: PALETTE, wave: 0.6, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp, easeOutBack } = api;
    // florets open from the bottom of the spire upward, as they do in the garden
    handle.florets.forEach((fl) => {
      const open = easeOutBack(clamp01((oc * 1.5 - fl.u * 0.9) / 0.6));
      fl.scale.set(lerp(0.15, 1, open));
      fl.rotation = fl.baseRot;
    });
  },
};
