// Lily. A six-petal trumpet (two rings of three) with a burst of stamens at the
// throat. Slightly foreshortened so it reads as opening toward the viewer.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xd8232a, 0xff6a5a, 0x5e0710], // red
  [0xd94fb5, 0xff9be0, 0x6a1257], // pink
  [0xf1e2cc, 0xffffff, 0x946b3a], // cream
  [0xe8c93a, 0xfff08a, 0x8a5a10], // gold
  [0x9c1632, 0xe0485f, 0x3a0510], // burgundy
  [0xe6a07a, 0xffd2b8, 0x8a3f1e], // peach
  [0xb0307f, 0xf07cc0, 0x4a0a35], // magenta
  [0xe8741e, 0xffb060, 0x7a2e08], // orange
  [0xf2a9c4, 0xffe0ea, 0x8a1f55], // blush
];

export default {
  name: "lilies",
  stemWidth: 10,
  headScaleY: 0.82,
  leaf: { stops: [0.28, 0.5, 0.7], lenMin: 85, lenMax: 135, wide: 0.1, splayDeg: 52 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, normAngle } = api;
    const parts = [];

    function makePetal(len, w, shade) {
      const petal = new PIXI.Container();
      const addPart = (g, role, partShade = 1) => { g.role = role; g.shade = partShade; petal.addChild(g); parts.push(g); };
      addPart(new PIXI.Graphics()
        .moveTo(0, 0)
        .bezierCurveTo(w * 0.95, -len * 0.25, w * 0.7, -len * 0.75, 0, -len)
        .bezierCurveTo(-w * 0.7, -len * 0.75, -w * 0.95, -len * 0.25, 0, 0)
        .fill({ color: 0xffffff }), 0, shade);
      addPart(new PIXI.Graphics()
        .moveTo(0, -len * 0.05)
        .bezierCurveTo(w * 0.38, -len * 0.3, w * 0.25, -len * 0.7, 0, -len * 0.92)
        .bezierCurveTo(-w * 0.25, -len * 0.7, -w * 0.38, -len * 0.3, 0, -len * 0.05)
        .fill({ color: 0xffffff, alpha: 0.55 }), 1);
      addPart(new PIXI.Graphics()
        .moveTo(0, -len * 0.08).lineTo(0, -len * 0.85).stroke({ width: 3, color: 0xffffff, alpha: 0.55 }), 2);
      const freckles = new PIXI.Graphics();
      for (let i = 0; i < 7; i++) {
        freckles.circle(rnd(-w * 0.28, w * 0.28), -rnd(len * 0.12, len * 0.5), rnd(1.6, 3)).fill({ color: 0xffffff, alpha: 0.8 });
      }
      addPart(freckles, 2);
      return petal;
    }

    const petals = [];
    const ww = L * 0.3;
    [0, 1].forEach((ring) => {
      for (let k = 0; k < 3; k++) {
        const idx = ring * 3 + k;
        const shade = ring === 0 ? 0xd8 / 0xff : 1;
        const p = makePetal(L * (ring ? 1 : 0.94), ww * (ring ? 1 : 0.95), shade);
        p.openAngle = normAngle((ring * 60 + k * 120 + rnd(-8, 8)) * deg);
        p.closedAngle = (idx - 2.5) * 4 * deg;
        inner.addChild(p);
        petals.push(p);
      }
    });
    const stamens = new PIXI.Graphics();
    inner.addChild(stamens);

    return {
      petals, parts, palette: PALETTE, pulseAmt: 0,
      stamens, stamenSeed: [...Array(6)].map(() => rnd(-1, 1)), L,
    };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp } = api;
    handle.petals.forEach((pt) => {
      pt.rotation = lerp(pt.closedAngle, pt.openAngle, oc);
      pt.scale.set(lerp(0.5, 1, oc), lerp(0.85, 1, oc));
    });

    handle.stamens.clear();
    if (oc > 0.45) {
      const s = clamp01((oc - 0.45) / 0.55);
      const L = handle.L * 0.55 * s;
      handle.stamenSeed.forEach((r, i) => {
        const a = (i / 6) * Math.PI * 2 + r * 0.4;
        const ex = DM.sin(a) * L * 0.9, ey = -DM.cos(a) * L * 0.9;
        handle.stamens.moveTo(0, 0).lineTo(ex, ey).stroke({ width: 3, color: 0xf5e7a0, alpha: 0.95 });
        handle.stamens.ellipse(ex, ey, 6 * s + 1, 9 * s + 1).fill({ color: 0x8a3a10 });
      });
      handle.stamens.circle(0, 0, 7 * s).fill({ color: 0xb8e060 });
    }
  },
};
