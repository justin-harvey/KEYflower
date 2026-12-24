// Ranunculus species for the shared bouquet engine.
// Head = many paper-thin cupped petals nested in seven tight rings around a green
// eye. Colour drifts generically via `palette`; `wave` makes the new colour travel
// from the outer ring inward.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf4785c, 0xffb8a0, 0xa93a24], // coral [main, light, dark]
  [0xfab48a, 0xffdcc4, 0xbb6f3e], // peach
  [0xf8dc6a, 0xfff3b0, 0xb69420], // butter
  [0xf5ecd6, 0xfffaf0, 0xb3a17a], // cream
  [0xf088a8, 0xffc4d6, 0xa23a64], // pink
  [0xf04448, 0xff9090, 0x8e1a20], // red
];

export default {
  name: "ranunculus",
  stemWidth: 11,
  headScaleY: 0.96,
  // feather foliage in the original; the shared engine draws a standard leaf
  leaf: { stops: [0.2, 0.38, 0.56], lenMin: 145, lenMax: 190, wide: 0.2, splayDeg: 50 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, lerp } = api;
    const parts = [];
    const addPart = (g, role, shade, wave) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    // paper-thin cupped petal; dozens nest in tight rings around a green eye
    function makeCup(len, w, shade, wave) {
      const pet = new PIXI.Container();
      const add = (g, role, s = shade) => { addPart(g, role, s, wave); pet.addChild(g); };
      add(new PIXI.Graphics().moveTo(0, 0)
        .bezierCurveTo(w, -len * 0.15, w * 1.15, -len * 0.98, 0, -len)
        .bezierCurveTo(-w * 1.15, -len * 0.98, -w, -len * 0.15, 0, 0).fill({ color: 0xffffff }), 0);
      add(new PIXI.Graphics().moveTo(-w * 0.82, -len * 0.82)
        .quadraticCurveTo(0, -len * 1.08, w * 0.82, -len * 0.82)
        .stroke({ width: Math.max(4, len * 0.055), color: 0xffffff, alpha: 0.85, cap: "round" }), 1);
      add(new PIXI.Graphics().moveTo(-w * 0.9, -len * 0.72)
        .quadraticCurveTo(0, -len * 0.88, w * 0.9, -len * 0.72)
        .stroke({ width: Math.max(4, len * 0.07), color: 0xffffff, alpha: 0.7, cap: "round" }), 2);
      return pet;
    }

    const petals = [];
    const RINGS = 7;
    for (let i = 0; i < RINGS; i++) {
      const r = lerp(1, 0.2, i / (RINGS - 1));
      const n = Math.round(lerp(9, 5, i / (RINGS - 1)));
      for (let k = 0; k < n; k++) {
        const pet = makeCup(L * r, L * r * 0.54, lerp(0.8, 1, DM.sin((i / (RINGS - 1)) * 2.4)), 1 - i / (RINGS - 1));
        pet.openAngle = (i * 19 + (k * 360) / n + rnd(-3, 3)) * deg;
        pet.closedAngle = (k - (n - 1) / 2) * 6 * deg;
        pet.lag = i * 0.055;
        inner.addChild(pet);
        petals.push(pet);
      }
    }
    inner.addChild(new PIXI.Graphics()
      .circle(0, 0, L * 0.085).fill({ color: 0x5f8a2c })
      .circle(0, 0, L * 0.04).fill({ color: 0x2c4a14 }));

    return { petals, parts, palette: PALETTE, wave: 0.6, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp } = api;
    handle.petals.forEach((pet) => {
      const open = clamp01((oc - pet.lag) / (1 - pet.lag));
      pet.rotation = lerp(pet.closedAngle, pet.openAngle, open);
      pet.scale.set(lerp(0.55, 1, open), lerp(0.85, 1, open));
    });
  },
};
