// Lisianthus species for the shared bouquet engine.
// Head = four rings of thin, tissue-like petals with a soft rippled edge. Colour
// drifts generically via `palette`; `wave` travels the new colour inward. The
// original's two twisted side-buds attach along the stem, which the shared engine
// doesn't model per-species, so they're omitted here.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf8c8d2, 0xffe9ee, 0xcf8098], // blush [main, light, dark]
  [0xf4f1e6, 0xffffff, 0xb7ae94], // white
  [0xc4aeec, 0xe8dcff, 0x7c5eb8], // lavender
  [0x9050d8, 0xc8a0f4, 0x4c2088], // deep violet
  [0xec7ba6, 0xffbdd4, 0xa53068], // rose
];

export default {
  name: "lisianthus",
  stemWidth: 8,
  headScaleY: 0.88,
  leaf: { stops: [0.22, 0.4, 0.58], lenMin: 120, lenMax: 170, wide: 0.22, splayDeg: 46 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, lerp } = api;
    const parts = [];
    const addPart = (g, role, shade, wave) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    function fanPath(g, len, spread, amp, teeth) {
      const phase = rnd(0, 6.28), steps = teeth * 5;
      g.moveTo(0, 0);
      for (let i = 0; i <= steps; i++) {
        const u = i / steps, a = lerp(-spread, spread, u);
        const ripple = 1 - amp * (0.5 + 0.5 * DM.sin(u * teeth * 6.283 + phase));
        const r = len * ripple * (1 - 0.1 * DM.pow(Math.abs(a) / spread, 3));
        g.lineTo(DM.sin(a) * r, -DM.cos(a) * r);
      }
      g.closePath();
      return g;
    }

    function makeTissue(len, spread, shade, wave) {
      const pet = new PIXI.Container();
      const add = (g, role, s = shade) => { addPart(g, role, s, wave); pet.addChild(g); };
      add(fanPath(new PIXI.Graphics(), len, spread, 0.07, 7).fill({ color: 0xffffff }), 0);
      add(fanPath(new PIXI.Graphics(), len * 0.82, spread * 0.8, 0.05, 6).fill({ color: 0xffffff, alpha: 0.45 }), 1);
      add(fanPath(new PIXI.Graphics(), len, spread, 0.07, 7).stroke({ width: 5, color: 0xffffff, alpha: 0.65, join: "round" }), 2);
      return pet;
    }

    const petals = [];
    [
      { n: 5, r: 1.0, spread: 42, shade: 0.76, off: 0, closed: 8 },
      { n: 5, r: 0.82, spread: 40, shade: 0.9, off: 36, closed: 7 },
      { n: 4, r: 0.56, spread: 44, shade: 1, off: 12, closed: 7 },
      { n: 3, r: 0.32, spread: 56, shade: 0.84, off: 50, closed: 8 },
    ].forEach((ring, ringIdx) => {
      for (let k = 0; k < ring.n; k++) {
        const pet = makeTissue(L * ring.r * rnd(0.97, 1.03), ring.spread * deg, ring.shade, 1 - ringIdx / 3);
        pet.openAngle = (ring.off + (k * 360) / ring.n + rnd(-5, 5)) * deg;
        pet.closedAngle = (k - (ring.n - 1) / 2) * ring.closed * deg;
        pet.lag = ringIdx * 0.1;
        inner.addChild(pet);
        petals.push(pet);
      }
    });

    return { petals, parts, palette: PALETTE, wave: 0.6, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp } = api;
    handle.petals.forEach((pet) => {
      const open = clamp01((oc - pet.lag) / (1 - pet.lag));
      pet.rotation = lerp(pet.closedAngle, pet.openAngle, open);
      pet.scale.set(lerp(0.5, 1, open), lerp(0.85, 1, open));
    });
  },
};
