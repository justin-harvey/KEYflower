// Periwinkle species for the shared bouquet engine.
// Head = five blunt, off-centre petals that make a pinwheel, around a small pale
// star eye. The whole head unwinds (rotates) as it opens. Petals are tinted via
// `palette`; the eye keeps its own fixed colours.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xa0a0f0, 0xd2d0ff, 0x5a56c0], // lavender blue [main, light, dark]
  [0x7d64e0, 0xb8a8ff, 0x3e2aa0], // violet
  [0xf2f0f8, 0xffffff, 0xa4a0c8], // white
  [0x8e2a6e, 0xc864a4, 0x4a0a3a], // wine
];

export default {
  name: "periwinkle",
  stemWidth: 6,
  headScaleY: 0.97,
  leaf: { stops: [0.26, 0.46, 0.64], lenMin: 70, lenMax: 110, wide: 0.3, splayDeg: 44 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg } = api;
    const parts = [];
    const addPart = (g, role, shade) => { g.role = role; g.shade = shade; g.wave = 0; parts.push(g); return g; };

    // adds one rounded petal to g, pointing along angle a (used by the eye star)
    function rotPetal(g, a, R, w, cx = 0, cy = 0) {
      const c = DM.cos(a), s = DM.sin(a);
      const X = (x, y) => cx + x * c - y * s, Y = (x, y) => cy + x * s + y * c;
      g.moveTo(cx, cy)
        .bezierCurveTo(X(w, -R * 0.25), Y(w, -R * 0.25), X(w * 1.05, -R * 0.95), Y(w * 1.05, -R * 0.95), X(0, -R), Y(0, -R))
        .bezierCurveTo(X(-w * 1.05, -R * 0.95), Y(-w * 1.05, -R * 0.95), X(-w, -R * 0.25), Y(-w, -R * 0.25), cx, cy);
      return g;
    }

    // a blunt-tipped petal, off-centre, so that five make a pinwheel
    function makePinwheelPetal(len, shade) {
      const pet = new PIXI.Container();
      const add = (g, role, s = shade) => { addPart(g, role, s); pet.addChild(g); };
      add(new PIXI.Graphics().moveTo(0, 0)
        .bezierCurveTo(len * 0.14, -len * 0.26, len * 0.62, -len * 0.62, len * 0.36, -len * 0.98)
        .lineTo(-len * 0.08, -len * 1.0)
        .bezierCurveTo(-len * 0.46, -len * 0.82, -len * 0.28, -len * 0.3, 0, 0).fill({ color: 0xffffff }), 0);
      add(new PIXI.Graphics().moveTo(len * 0.02, -len * 0.28)
        .bezierCurveTo(len * 0.28, -len * 0.45, len * 0.32, -len * 0.75, len * 0.14, -len * 0.92)
        .bezierCurveTo(-len * 0.18, -len * 0.72, -len * 0.1, -len * 0.42, len * 0.02, -len * 0.28).fill({ color: 0xffffff, alpha: 0.5 }), 1);
      add(new PIXI.Graphics().moveTo(0, 0)
        .bezierCurveTo(len * 0.14, -len * 0.14, len * 0.12, -len * 0.3, 0.04 * len, -len * 0.42)
        .bezierCurveTo(-len * 0.12, -len * 0.28, -len * 0.14, -len * 0.14, 0, 0).fill({ color: 0xffffff, alpha: 0.6 }), 2);
      return pet;
    }

    // the small pale star at the centre, around a tiny dark throat (fixed colours)
    function makeEye(R) {
      const g = new PIXI.Graphics();
      for (let k = 0; k < 5; k++) rotPetal(g, k * 72 * deg, R, R * 0.36).fill({ color: 0xf6f2ff });
      g.circle(0, 0, R * 0.24).fill({ color: 0x2c2448 });
      return g;
    }

    const petals = [];
    for (let k = 0; k < 5; k++) {
      const pet = makePinwheelPetal(L * rnd(0.98, 1.02), 1);
      pet.openAngle = (k * 72) * deg;
      pet.closedAngle = (k - 2) * 8 * deg;
      inner.addChild(pet);
      petals.push(pet);
    }
    const eye = makeEye(L * 0.2);
    inner.addChild(eye);

    return { inner, petals, eye, parts, palette: PALETTE, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { lerp, easeInOut } = api;
    // the pinwheel unwinds as it opens
    handle.inner.rotation = lerp(-1.3, 0, easeInOut(oc));
    handle.eye.scale.set(lerp(0.3, 1, oc));
    handle.petals.forEach((pet) => {
      pet.rotation = lerp(pet.closedAngle, pet.openAngle, oc);
      pet.scale.set(lerp(0.5, 1, oc), lerp(0.85, 1, oc));
    });
  },
};
