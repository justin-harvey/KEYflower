// Scabiosa (pincushion flower) for the shared bouquet engine.
// Head = two rings of frilled, rippled outer petals around a domed pincushion of
// pale buds stuck with little pins. Petals are tinted via `palette`; the cushion
// keeps its own fixed colours.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xc8a8e8, 0xe8d8ff, 0x7a54ac], // lilac [main, light, dark]
  [0xe0b0d8, 0xffdcf0, 0x9c5a8c], // mauve
  [0xf0ecf2, 0xffffff, 0xaaa2b8], // white
  [0xa0b4e8, 0xd4dcff, 0x5666a0], // periwinkle blue
  [0xe49aa0, 0xffc8cc, 0x9c4a50], // dusky rose
];

export default {
  name: "scabiosa",
  stemWidth: 8,
  headScaleY: 0.95,
  budMin: 0.24,
  // feather foliage in the original; the shared engine draws a standard leaf
  leaf: { stops: [0.12, 0.26, 0.42], lenMin: 130, lenMax: 170, wide: 0.15, splayDeg: 40 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, lerp } = api;
    const parts = [];
    const addPart = (g, role, shade) => { g.role = role; g.shade = shade; g.wave = 0; parts.push(g); return g; };

    // a fan-shaped petal whose outer edge ripples: amp = depth, teeth = ripple count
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

    // the frilled outer petals, wider and looser than anything else
    function makeFrill(len, spread, shade) {
      const pet = new PIXI.Container();
      const add = (g, role, s = shade) => { addPart(g, role, s); pet.addChild(g); };
      add(fanPath(new PIXI.Graphics(), len, spread, 0.2, 3).fill({ color: 0xffffff }), 0);
      add(fanPath(new PIXI.Graphics(), len * 0.84, spread * 0.8, 0.14, 3).fill({ color: 0xffffff, alpha: 0.45 }), 1);
      const veins = new PIXI.Graphics();
      [-0.55, 0, 0.55].forEach((k) => veins.moveTo(0, 0)
        .lineTo(DM.sin(k * spread) * len * 0.84, -DM.cos(k * spread) * len * 0.84)
        .stroke({ width: 3, color: 0xffffff, alpha: 0.7 }));
      add(veins, 2, 1);
      return pet;
    }

    // the domed "pincushion": pale buds stuck with little pins (fixed colours)
    function makeCushion(R) {
      const g = new PIXI.Graphics();
      g.circle(0, 0, R).fill({ color: 0x5f7a50 });
      for (let i = 1; i <= 70; i++) {
        const u = Math.sqrt(i / 70), a = i * 137.5 * deg;
        g.circle(DM.cos(a) * R * 0.94 * u, DM.sin(a) * R * 0.94 * u, R * 0.088)
          .fill({ color: u < 0.55 ? 0xc4d49a : 0xeef0d8 });
      }
      for (let i = 3; i <= 70; i += 3) {
        const u = Math.sqrt(i / 70), a = i * 137.5 * deg;
        g.circle(DM.cos(a) * R * 0.94 * u, DM.sin(a) * R * 0.94 * u, R * 0.035).fill({ color: 0x38482e });
      }
      return g;
    }

    const petals = [];
    [
      { n: 8, len: 1.0, spread: 34, shade: 0.88, off: 0 },
      { n: 11, len: 0.78, spread: 22, shade: 1, off: 16 },
    ].forEach((ring) => {
      for (let k = 0; k < ring.n; k++) {
        const pet = makeFrill(L * ring.len * rnd(0.92, 1.06), ring.spread * deg, ring.shade);
        pet.openAngle = (ring.off + (k * 360) / ring.n + rnd(-4, 4)) * deg;
        pet.closedAngle = (k - (ring.n - 1) / 2) * 4 * deg;
        pet.lag = rnd(0, 0.2);
        inner.addChild(pet);
        petals.push(pet);
      }
    });
    const cushion = makeCushion(L * 0.44);
    inner.addChild(cushion);

    return { petals, cushion, parts, palette: PALETTE, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp } = api;
    handle.cushion.scale.set(lerp(0.75, 1, oc));
    handle.petals.forEach((pet) => {
      const open = clamp01((oc - pet.lag) / (1 - pet.lag));
      pet.rotation = lerp(pet.closedAngle, pet.openAngle, open);
      pet.scale.set(lerp(0.2, 1, open), lerp(0.4, 1, open));
    });
  },
};
