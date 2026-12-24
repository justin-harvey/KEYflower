// Zinnia. Four dense rows of rounded petals around a studded crown; colour waves
// out from the centre as it drifts.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xec44a4, 0xff98d4, 0x8a1a5e], // magenta
  [0xf23a3e, 0xff8a80, 0x8a1418], // red
  [0xf37a1e, 0xffb868, 0xa23e08], // orange
  [0xf4649e, 0xffb0d0, 0xa0205e], // hot pink
  [0xf4c82a, 0xfff090, 0xa8740a], // yellow
  [0xe8eebc, 0xfbffe0, 0x9aa860], // lime white
];

export default {
  name: "zinnia",
  stemWidth: 12,
  headScaleY: 0.94,
  leaf: { stops: [0.22, 0.42, 0.62], lenMin: 115, lenMax: 150, wide: 0.26, splayDeg: 62 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg } = api;
    const parts = [];
    const addPart = (g, role, shade = 1, wave = 0) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    function makeRowPetal(len, w, shade, wave) {
      const pet = new PIXI.Container();
      const add = (g, role, s = shade) => { addPart(g, role, s, wave); pet.addChild(g); };
      add(new PIXI.Graphics().moveTo(0, 0)
        .bezierCurveTo(w * 0.9, -len * 0.2, w * 1.05, -len * 0.88, w * 0.4, -len)
        .lineTo(0, -len * 0.94).lineTo(-w * 0.4, -len)
        .bezierCurveTo(-w * 1.05, -len * 0.88, -w * 0.9, -len * 0.2, 0, 0).fill({ color: 0xffffff }), 0);
      add(new PIXI.Graphics().moveTo(0, -len * 0.3).lineTo(0, -len * 0.88).stroke({ width: w * 0.55, color: 0xffffff, alpha: 0.5, cap: "round" }), 1);
      add(new PIXI.Graphics().moveTo(-w * 0.9, -len * 0.45).quadraticCurveTo(0, -len * 0.28, w * 0.9, -len * 0.45)
        .lineTo(w * 0.6, -len * 0.06).lineTo(0, 0).lineTo(-w * 0.6, -len * 0.06).closePath().fill({ color: 0xffffff, alpha: 0.5 }), 2);
      return pet;
    }

    function rotPetal(g, a, R, w, cx = 0, cy = 0) {
      const c = DM.cos(a), s = DM.sin(a);
      const X = (x, y) => cx + x * c - y * s, Y = (x, y) => cy + x * s + y * c;
      g.moveTo(cx, cy)
        .bezierCurveTo(X(w, -R * 0.25), Y(w, -R * 0.25), X(w * 1.05, -R * 0.95), Y(w * 1.05, -R * 0.95), X(0, -R), Y(0, -R))
        .bezierCurveTo(X(-w * 1.05, -R * 0.95), Y(-w * 1.05, -R * 0.95), X(-w, -R * 0.25), Y(-w, -R * 0.25), cx, cy);
      return g;
    }

    function makeCrown(R) {
      const g = new PIXI.Graphics();
      g.circle(0, 0, R).fill({ color: 0x3a1420 });
      for (let i = 0; i < 13; i++) {
        const a = (i * 360 / 13) * deg, r = R * 0.78;
        const cx = DM.cos(a) * r, cy = DM.sin(a) * r;
        for (let k = 0; k < 5; k++) rotPetal(g, k * 72 * deg, R * 0.24, R * 0.09, cx, cy).fill({ color: 0xf8cc2c });
      }
      g.circle(0, 0, R * 0.34).fill({ color: 0x6a2a22 });
      return g;
    }

    const petals = [];
    [
      { n: 14, r: 1.0, w: 0.2, shade: 0.72 },
      { n: 13, r: 0.8, w: 0.19, shade: 0.86 },
      { n: 11, r: 0.61, w: 0.17, shade: 0.96 },
      { n: 9, r: 0.43, w: 0.15, shade: 1 },
    ].forEach((ring, ringIdx) => {
      for (let k = 0; k < ring.n; k++) {
        const pet = makeRowPetal(L * ring.r, L * ring.w, ring.shade, 1 - ringIdx / 3);
        pet.openAngle = ((ringIdx * 360) / (ring.n * 2) + (k * 360) / ring.n + rnd(-2, 2)) * deg;
        pet.closedAngle = (k - (ring.n - 1) / 2) * 3 * deg;
        pet.lag = ringIdx * 0.1;
        inner.addChild(pet);
        petals.push(pet);
      }
    });
    const crown = makeCrown(L * 0.24);
    inner.addChild(crown);

    return { petals, crown, parts, palette: PALETTE, pulseAmt: 0.04, wave: 0.5 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp } = api;
    handle.crown.scale.set(lerp(0.6, 1, oc));
    handle.petals.forEach((pet) => {
      const open = clamp01((oc - pet.lag) / (1 - pet.lag));
      pet.rotation = lerp(pet.closedAngle, pet.openAngle, open);
      pet.scale.set(lerp(0.5, 1, open), lerp(0.85, 1, open));
    });
  },
};
