// Mimosa species for the shared bouquet engine.
// Mimosa carries fuzzy golden balls on twigs down an arching branch. The shared
// engine grows one head at the stem tip, so the twigs here fan up and out from the
// tip into a golden cluster, each bearing a run of puffs that swell from the base
// outward. Puffs are tinted via `palette` (always yellows); `wave` drifts colour
// across the fan. Twigs are static green threads.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf7c615, 0xffe85a, 0xb88a05], // golden [main, light, dark]
  [0xf8e35a, 0xfff6a8, 0xb8a02a], // lemon
  [0xf2a80e, 0xffd24a, 0xa96a04], // yolk
];

export default {
  name: "mimosa",
  stemWidth: 7,
  headScaleY: 1,
  budMin: 0.5,
  nod: false,
  leaf: { stops: [0.16, 0.27, 0.38, 0.5], lenMin: 135, lenMax: 185, wide: 0.1, splayDeg: 62 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, lerp } = api;
    const parts = [];
    const addPart = (g, role, shade, wave) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    // a fuzzy golden ball: a dense dot with stamens sticking out in every direction
    function makePuff(r, shade, wave) {
      const c = new PIXI.Container();
      const fuzz = new PIXI.Graphics();
      for (let i = 0; i < 16; i++) {
        const a = i * 137.5 * deg;
        fuzz.moveTo(0, 0).lineTo(DM.cos(a) * r * 1.35, DM.sin(a) * r * 1.35);
      }
      fuzz.stroke({ width: 3, color: 0xffffff, alpha: 0.9 });
      addPart(fuzz, 0, shade, wave);
      const ball = new PIXI.Graphics().circle(0, 0, r).fill({ color: 0xffffff });
      addPart(ball, 0, shade, wave);
      const lit = new PIXI.Graphics().circle(-r * 0.28, -r * 0.28, r * 0.48).fill({ color: 0xffffff, alpha: 0.8 });
      addPart(lit, 1, 1, wave);
      c.addChild(fuzz, ball, lit);
      return c;
    }

    // twigs fan up and out from the head origin, each carrying a run of puffs
    const twigLines = [], puffs = [];
    const TWIGS = api.blossoms ?? 9, puffR = L * 0.1;
    for (let i = 0; i < TWIGS; i++) {
      const u = i / (TWIGS - 1);
      const ang = lerp(-1.0, 1.0, u);                       // fan, 0 = straight up
      const len = L * lerp(0.78, 0.52, Math.abs(u - 0.5) * 2) * rnd(0.85, 1.1); // middle longest
      const dx = DM.sin(ang), dy = -DM.cos(ang);        // twig direction (up)
      const px = DM.cos(ang), py = DM.sin(ang);          // perpendicular
      twigLines.push({ x1: dx * len, y1: dy * len });
      const count = 4;
      for (let k = 0; k < count; k++) {
        const v = (k + 1) / count;
        const puff = makePuff(puffR * rnd(0.82, 1.05), rnd(0.86, 1), u);
        const off = (k % 2 ? 1 : -1) * puffR * 0.9;
        puff.x = dx * len * v + px * off;
        puff.y = dy * len * v + py * off;
        puff.u = u; puff.v = v;
        puff.scale.set(0);
        inner.addChild(puff);
        puffs.push(puff);
      }
    }

    const twigG = new PIXI.Graphics();
    twigLines.forEach((tw) => twigG.moveTo(0, 0).lineTo(tw.x1, tw.y1));
    twigG.stroke({ width: Math.max(2, L * 0.016), color: 0x8aa860, cap: "round" });
    inner.addChildAt(twigG, 0); // twigs behind the puffs

    return { puffs, parts, palette: PALETTE, wave: 1, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp, easeOutBack } = api;
    // the puffs nearest the branch swell first, then outward along each twig
    handle.puffs.forEach((puff) => {
      puff.scale.set(lerp(0.2, 1, easeOutBack(clamp01((oc * 1.5 - puff.u * 0.7 - puff.v * 0.1) / 0.7))));
    });
  },
};
