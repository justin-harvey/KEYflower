// Rose species for the shared bouquet engine.
// Head = four rings of white petals coloured by tint (so colour can drift without
// redrawing). Colour cycling is handled generically by the engine via `palette`.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xe4ddd4, 0xfaf6f0, 0x806c70], // white   [main, light, dark]
  [0xffa6c8, 0xffdbe9, 0xa83a72], // soft pink
  [0xf2559a, 0xffa2ca, 0x8f1c5e], // rose pink
];

export default {
  name: "rose",
  stemWidth: 16,
  headScaleY: 0.92,
  leaf: { stops: [0.22, 0.4, 0.58], lenMin: 170, lenMax: 230, wide: 0.26, splayDeg: 48 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, normAngle } = api;
    const parts = [];

    function makeRosePetal(len, w, shade) {
      const petal = new PIXI.Container();
      const addPart = (g, role) => { g.role = role; g.shade = shade; petal.addChild(g); parts.push(g); };

      addPart(new PIXI.Graphics()
        .moveTo(0, 0)
        .bezierCurveTo(w * 0.9, -len * 0.2, w * 1.25, -len * 0.95, 0, -len)
        .bezierCurveTo(-w * 1.25, -len * 0.95, -w * 0.9, -len * 0.2, 0, 0)
        .fill({ color: 0xffffff }), 0);
      addPart(new PIXI.Graphics()
        .moveTo(-w * 0.72, -len * 0.72)
        .bezierCurveTo(-w * 0.4, -len * 1.0, w * 0.4, -len * 1.0, w * 0.72, -len * 0.72)
        .bezierCurveTo(w * 0.3, -len * 0.78, -w * 0.3, -len * 0.78, -w * 0.72, -len * 0.72)
        .fill({ color: 0xffffff, alpha: 1 }), 1);
      addPart(new PIXI.Graphics()
        .moveTo(0, 0)
        .bezierCurveTo(w * 0.7, -len * 0.12, w * 0.55, -len * 0.35, 0, -len * 0.46)
        .bezierCurveTo(-w * 0.55, -len * 0.35, -w * 0.7, -len * 0.12, 0, 0)
        .fill({ color: 0xffffff, alpha: 0.5 }), 2);
      const edge = new PIXI.Graphics()
        .moveTo(0, 0)
        .bezierCurveTo(w * 0.9, -len * 0.2, w * 1.25, -len * 0.95, 0, -len)
        .bezierCurveTo(-w * 1.25, -len * 0.95, -w * 0.9, -len * 0.2, 0, 0)
        .stroke({ width: 9, color: 0xffffff, join: "round" });
      addPart(edge, 2);
      edge.shade = 1;
      return petal;
    }

    const petals = [];
    [
      { n: 5, r: 1.0, w: 0.74, shade: 1.0, off: 0 },
      { n: 5, r: 0.78, w: 0.72, shade: 0.95, off: 36 },
      { n: 4, r: 0.57, w: 0.72, shade: 0.9, off: 20 },
      { n: 3, r: 0.38, w: 0.8, shade: 0.85, off: 75 },
    ].forEach((ring, ringIdx) => {
      for (let k = 0; k < ring.n; k++) {
        const p = makeRosePetal(L * ring.r, L * ring.r * ring.w, ring.shade);
        p.openAngle = normAngle((ring.off + (k * 360) / ring.n + rnd(-7, 7)) * deg);
        p.closedAngle = (k - (ring.n - 1) / 2) * 7 * deg;
        p.lag = ringIdx * 0.09;
        inner.addChild(p);
        petals.push(p);
      }
    });

    const heart = new PIXI.Graphics().circle(0, 0, L * 0.21).fill({ color: 0xffffff });
    heart.role = 1; heart.shade = 0.92;
    inner.addChild(heart); parts.push(heart);

    const spiral = new PIXI.Graphics();
    for (let i = 0; i <= 40; i++) {
      const u = i / 40, a = u * Math.PI * 3.5, rad = L * (0.01 + 0.2 * u);
      const x = DM.cos(a) * rad, y = DM.sin(a) * rad;
      if (i === 0) spiral.moveTo(x, y); else spiral.lineTo(x, y);
    }
    spiral.stroke({ width: 11, color: 0xffffff, cap: "round", join: "round" });
    spiral.role = 2; spiral.shade = 1;
    inner.addChild(spiral); parts.push(spiral);

    return { petals, parts, palette: PALETTE, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp } = api;
    handle.petals.forEach((pt) => {
      const open = clamp01((oc - pt.lag) / (1 - pt.lag));
      pt.rotation = lerp(pt.closedAngle, pt.openAngle, open);
      pt.scale.set(lerp(0.55, 1, open), lerp(0.85, 1, open));
    });
  },
};
