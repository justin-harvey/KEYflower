// Baby's breath species for the shared bouquet engine.
// An airy, finely branching spray that ends in dozens of tiny puffs. The shared
// engine grows one head at the stem tip, so the branch network fans up and out
// from the tip in head-space; branches are static green threads and the puffs pop
// open in a staggered sweep. Puffs are tinted via `palette`; `wave` drifts colour
// from the base of the spray outward.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf6f4ee, 0xffffff, 0xb8b0a8], // white [main, light, dark]
  [0xf9d6de, 0xffeef2, 0xc88a9e], // blush
  [0xf0b6c8, 0xfcdce6, 0xb56a86], // soft rose
];

export default {
  name: "babys-breath",
  stemWidth: 8,
  headScaleY: 1,
  budMin: 0.6,
  nod: false,
  leaf: { stops: [0.2, 0.36], lenMin: 90, lenMax: 130, wide: 0.08, splayDeg: 34 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, lerp, clamp01 } = api;
    const parts = [];
    const addPart = (g, role, shade, wave) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    // a tiny, slightly untidy puff of a flower
    function makePuff(r, shade, wave) {
      const puff = new PIXI.Container();
      const g = new PIXI.Graphics()
        .circle(0, 0, r).fill({ color: 0xffffff })
        .circle(r * 0.55, -r * 0.3, r * 0.62).fill({ color: 0xffffff })
        .circle(-r * 0.5, r * 0.35, r * 0.6).fill({ color: 0xffffff });
      addPart(g, 0, shade, wave);
      const eye = new PIXI.Graphics().circle(0, 0, r * 0.3).fill({ color: 0xffffff, alpha: 0.8 });
      addPart(eye, 2, 1, wave);
      puff.addChild(g, eye);
      return puff;
    }

    // a fine branching network that ends in puffs; `start` (0..1) staggers the pop
    const branchSegs = [], puffs = [];
    const grow = (x, y, ang, len, depth, start) => {
      const x1 = x + DM.sin(ang) * len, y1 = y - DM.cos(ang) * len;
      const end = start + 0.14;
      branchSegs.push({ x, y, x1, y1 });
      if (depth === 0 || rnd(0, 1) < 0.45) {
        const puff = makePuff(L * rnd(0.032, 0.05), rnd(0.88, 1), clamp01(DM.hypot(x1, y1) / (L * 1.6)));
        puff.x = x1; puff.y = y1; puff.start = clamp01(end);
        puff.scale.set(0);
        inner.addChild(puff);
        puffs.push(puff);
      }
      if (depth === 0) return;
      const kids = depth > 1 ? 3 : 2;
      for (let i = 0; i < kids; i++) {
        grow(x1, y1, ang + lerp(-0.78, 0.78, (i + 0.5) / kids) + rnd(-0.18, 0.18), len * rnd(0.54, 0.78), depth - 1, end);
      }
    };
    const base = L * 0.46;
    [
      { x: 0, y: 0, a: -0.08, len: base }, { x: 0, y: 0, a: -0.56, len: base * 0.82 }, { x: 0, y: 0, a: 0.52, len: base * 0.82 },
      { x: 0, y: L * 0.34, a: -0.92, len: base * 0.68 }, { x: 0, y: L * 0.34, a: 0.88, len: base * 0.68 },
      { x: 0, y: 0, a: -0.32, len: base * 0.52 }, { x: 0, y: 0, a: 0.28, len: base * 0.52 }, // shorter, fill the middle
    ].forEach((b) => grow(b.x, b.y, b.a, b.len, 3, 0));

    const branchG = new PIXI.Graphics();
    branchSegs.forEach((b) => branchG.moveTo(b.x, b.y).lineTo(b.x1, b.y1));
    branchG.stroke({ width: Math.max(2, L * 0.018), color: 0x8fd08a, cap: "round" });
    inner.addChildAt(branchG, 0); // threads behind the puffs

    return { puffs, parts, palette: PALETTE, wave: 1.1, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, easeOutBack } = api;
    handle.puffs.forEach((puff) => {
      puff.scale.set(easeOutBack(clamp01((oc * 1.1 - puff.start) / 0.2)));
    });
  },
};
