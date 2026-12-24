// Peony. Seven rings of ruffled fan petals packed into a full, blowsy dome;
// colour waves out from the centre.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf7c9d4, 0xffecef, 0xc4708f], // blush
  [0xef7fa6, 0xffc3d6, 0xa32e62], // rose pink
  [0xc7327a, 0xf27fb6, 0x6d0f43], // magenta
  [0xf3ead9, 0xfffaf0, 0xb59a78], // cream
  [0xf4876a, 0xffc4ae, 0xb04030], // coral
];

export default {
  name: "peony",
  stemWidth: 15,
  headScaleY: 0.94,
  leaf: { stops: [0.14, 0.3, 0.46], lenMin: 170, lenMax: 215, wide: 0.3, splayDeg: 56 },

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

    function makeRuffle(len, spread, shade, wave) {
      const pet = new PIXI.Container();
      const add = (g, role, s = shade) => { addPart(g, role, s, wave); pet.addChild(g); };
      add(fanPath(new PIXI.Graphics(), len, spread, 0.2, 3).fill({ color: 0xffffff }), 0);
      add(fanPath(new PIXI.Graphics(), len, spread, 0.2, 3).stroke({ width: 4, color: 0xffffff, alpha: 0.7, join: "round" }), 2, 1);
      add(fanPath(new PIXI.Graphics(), len * 0.9, spread * 0.82, 0.18, 3).stroke({ width: 9, color: 0xffffff, alpha: 0.85, join: "round" }), 1);
      add(fanPath(new PIXI.Graphics(), len * 0.42, spread * 0.7, 0.1, 2).fill({ color: 0xffffff, alpha: 0.35 }), 2);
      return pet;
    }

    const petals = [];
    [
      { n: 5, r: 1.0, spread: 74, shade: 0.8, off: 0 },
      { n: 6, r: 0.86, spread: 62, shade: 0.88, off: 30 },
      { n: 6, r: 0.7, spread: 56, shade: 0.94, off: 8 },
      { n: 7, r: 0.56, spread: 50, shade: 1, off: 38 },
      { n: 7, r: 0.43, spread: 48, shade: 1, off: 12 },
      { n: 7, r: 0.3, spread: 46, shade: 0.9, off: 40 },
      { n: 5, r: 0.18, spread: 56, shade: 0.74, off: 6 },
    ].forEach((ring, ringIdx) => {
      for (let k = 0; k < ring.n; k++) {
        const pet = makeRuffle(L * ring.r * rnd(0.86, 1.08), ring.spread * deg, ring.shade, 1 - ringIdx / 6);
        pet.openAngle = (ring.off + (k * 360) / ring.n + rnd(-15, 15)) * deg;
        pet.closedAngle = (k - (ring.n - 1) / 2) * 5 * deg;
        pet.lag = ringIdx * 0.07;
        inner.addChild(pet);
        petals.push(pet);
      }
    });

    return { petals, parts, palette: PALETTE, pulseAmt: 0.025, wave: 0.5 };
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
