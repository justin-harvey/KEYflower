// Aster species for the shared bouquet engine.
// Head = two rings of needle-thin rays around a gold/rust disk. Rays are tinted
// (colour drifts generically via `palette`); the disk keeps its own fixed colours.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xb8a0f0, 0xe0d4ff, 0x6c52b8], // lavender [main, light, dark]
  [0x9c6cf0, 0xceb0ff, 0x4e2a9c], // violet
  [0x6a72e8, 0xaab0ff, 0x313aa0], // blue-violet
  [0xe86fa8, 0xffb4d4, 0x9c2a68], // rose
  [0xf0ecf2, 0xffffff, 0xaaa2b8], // white
];

export default {
  name: "aster",
  stemWidth: 7,
  headScaleY: 0.94,
  budMin: 0.3,
  leaf: { stops: [0.42, 0.62, 0.78], lenMin: 55, lenMax: 85, wide: 0.14, splayDeg: 46 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg } = api;
    const parts = [];
    const addPart = (g, role, shade = 1) => { g.role = role; g.shade = shade; parts.push(g); return g; };

    // needle-thin ray; an aster has dozens around a small disc
    function makeNeedle(len, w, shade) {
      const ray = new PIXI.Graphics().moveTo(0, 0)
        .bezierCurveTo(w, -len * 0.3, w * 1.1, -len * 0.8, 0, -len)
        .bezierCurveTo(-w * 1.1, -len * 0.8, -w, -len * 0.3, 0, 0).fill({ color: 0xffffff });
      addPart(ray, 0, shade);
      return ray;
    }
    // gold at first, ageing toward rust at the middle (fixed colours, not tinted)
    function makeAsterDisk(R) {
      const g = new PIXI.Graphics();
      g.circle(0, 0, R).fill({ color: 0xc27f12 });
      for (let i = 1; i <= 26; i++) {
        const u = Math.sqrt(i / 26), a = i * 137.5 * deg;
        g.circle(DM.cos(a) * R * 0.92 * u, DM.sin(a) * R * 0.92 * u, R * 0.13)
          .fill({ color: u < 0.45 ? 0xc55a20 : 0xf6c830 });
      }
      return g;
    }

    const rays = [];
    [{ n: 26, off: 7, shade: 0.76, len: 1 }, { n: 24, off: 0, shade: 1, len: 0.9 }].forEach((ring) => {
      for (let k = 0; k < ring.n; k++) {
        const ray = makeNeedle(L * ring.len * rnd(0.92, 1.05), L * 0.075, ring.shade);
        ray.rotation = (ring.off + (k * 360) / ring.n + rnd(-3, 3)) * deg;
        ray.lag = rnd(0, 0.35);
        ray.scale.set(0);
        inner.addChild(ray);
        rays.push(ray);
      }
    });
    const disk = makeAsterDisk(L * 0.27);
    inner.addChild(disk);

    return { rays, disk, parts, palette: PALETTE, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp, easeOutCubic } = api;
    handle.disk.scale.set(lerp(0.6, 1, oc));
    handle.rays.forEach((ray) => {
      const open = easeOutCubic(clamp01((oc - ray.lag) / (1 - ray.lag)));
      ray.scale.set(lerp(0.5, 1, open), open);
    });
  },
};
