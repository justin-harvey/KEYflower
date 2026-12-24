// Sunflower species for the shared bouquet engine.
// Head = two rings of golden rays over a seed-packed disk, opening with easeOutBack.

import * as DM from "./detmath.mjs";
export default {
  name: "sunflower",
  stemWidth: 20,
  headScaleY: 0.94,
  leaf: { stops: [0.2, 0.38, 0.56], lenMin: 190, lenMax: 250, wide: 0.38, splayDeg: 62 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg } = api;

    function makeRay(len, w, color, accent, base) {
      const g = new PIXI.Graphics();
      g.moveTo(0, 0)
        .bezierCurveTo(w * 1.3, -len * 0.35, w * 0.8, -len * 0.8, 0, -len)
        .bezierCurveTo(-w * 0.8, -len * 0.8, -w * 1.3, -len * 0.35, 0, 0)
        .fill({ color });
      g.moveTo(0, -len * 0.4)
        .bezierCurveTo(w * 0.42, -len * 0.55, w * 0.25, -len * 0.8, 0, -len * 0.92)
        .bezierCurveTo(-w * 0.25, -len * 0.8, -w * 0.42, -len * 0.55, 0, -len * 0.4)
        .fill({ color: accent, alpha: 0.7 });
      g.moveTo(0, 0)
        .bezierCurveTo(w * 1.05, -len * 0.2, w * 0.8, -len * 0.5, 0, -len * 0.62)
        .bezierCurveTo(-w * 0.8, -len * 0.5, -w * 1.05, -len * 0.2, 0, 0)
        .fill({ color: base, alpha: 0.55 });
      return g;
    }

    function makeDisk(R) {
      const g = new PIXI.Graphics();
      g.circle(0, 0, R).fill({ color: 0x4f2c10 });
      const SEEDS = 260;
      for (let i = 1; i <= SEEDS; i++) {
        const u = Math.sqrt(i / SEEDS), a = i * 137.5 * deg;
        g.circle(DM.cos(a) * R * 0.97 * u, DM.sin(a) * R * 0.97 * u, R * 0.035)
          .fill({ color: u > 0.72 ? 0xb9802a : 0x2c170a });
      }
      g.circle(0, 0, R * 0.2).fill({ color: 0x77702a });
      return g;
    }

    // green bracts behind the rays while it is a bud
    for (let k = 0; k < 18; k++) {
      const b = api.makeLeaf(L * 0.66, 0.2);
      b.rotation = (k * 360 / 18) * deg;
      inner.addChild(b);
    }

    const rays = [];
    [
      { color: 0xe89a10, accent: 0xffc93a, len: 1.0, off: 7.5 },
      { color: 0xffcc14, accent: 0xfff07a, len: 0.9, off: 0 },
    ].forEach((ring) => {
      for (let k = 0; k < 24; k++) {
        const ray = makeRay(L * ring.len * rnd(0.92, 1.05), L * 0.1, ring.color, ring.accent, 0xe07010);
        ray.rotation = (ring.off + (k * 360) / 24 + rnd(-2.5, 2.5)) * deg;
        ray.lag = rnd(0, 0.4);
        ray.scale.set(0);
        inner.addChild(ray);
        rays.push(ray);
      }
    });

    const disk = makeDisk(L * 0.42);
    inner.addChild(disk);

    return { rays, disk, pulse: 0 };
  },

  updateHead(handle, o, oc, t, api) {
    const { clamp01, lerp, easeOutCubic } = api;
    handle.disk.scale.set(lerp(0.45, 1, oc));
    handle.rays.forEach((ray) => {
      const open = easeOutCubic(clamp01((oc - ray.lag) / (1 - ray.lag)));
      ray.scale.set(lerp(0.4, 1, open), open);
    });
  },
};
