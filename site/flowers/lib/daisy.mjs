// Shasta daisy. Head = two rings of white rays over a gold dome, cream/butter tints.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf8f7f2, 0xffffff, 0xc3bdaf], // white
  [0xf6eed4, 0xfffbe8, 0xbdae82], // cream
  [0xf6e59c, 0xfff6c8, 0xb7a045], // butter
];

export default {
  name: "daisy",
  stemWidth: 8,
  headScaleY: 0.94,
  budMin: 0.3,
  leaf: { stops: [0.26, 0.48], lenMin: 95, lenMax: 145, wide: 0.14, splayDeg: 40 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg } = api;
    const parts = [];
    const addPart = (g, role, shade = 1) => { g.role = role; g.shade = shade; parts.push(g); return g; };

    function makeRay(len, w, shade) {
      const ray = new PIXI.Container();
      const body = new PIXI.Graphics().moveTo(0, 0)
        .bezierCurveTo(w * 0.9, -len * 0.3, w * 1.25, -len * 0.82, w * 0.5, -len * 0.98)
        .quadraticCurveTo(0, -len * 1.02, -w * 0.5, -len * 0.98)
        .bezierCurveTo(-w * 1.25, -len * 0.82, -w * 0.9, -len * 0.3, 0, 0).fill({ color: 0xffffff });
      addPart(body, 0, shade); ray.addChild(body);
      const groove = new PIXI.Graphics().moveTo(0, -len * 0.3).lineTo(0, -len * 0.9)
        .stroke({ width: 2.5, color: 0xffffff, alpha: 0.8 });
      addPart(groove, 2, 1); ray.addChild(groove);
      return ray;
    }

    function makeDome(R) {
      const g = new PIXI.Graphics();
      g.circle(0, 0, R).fill({ color: 0xb88408 });
      for (let i = 1; i <= 90; i++) {
        const u = Math.sqrt(i / 90), a = i * 137.5 * deg;
        g.circle(DM.cos(a) * R * 0.95 * u, DM.sin(a) * R * 0.95 * u, R * 0.07)
          .fill({ color: u < 0.45 ? 0xffe14a : u < 0.8 ? 0xf6c420 : 0xdda010 });
      }
      return g;
    }

    const rays = [];
    [{ n: 24, off: 7, shade: 0.8, len: 1 }, { n: 22, off: 0, shade: 1, len: 0.94 }].forEach((ring) => {
      for (let k = 0; k < ring.n; k++) {
        const ray = makeRay(L * ring.len * rnd(0.93, 1.04), L * 0.085, ring.shade);
        ray.rotation = (ring.off + (k * 360) / ring.n + rnd(-2, 2)) * deg;
        ray.lag = rnd(0, 0.3);
        ray.scale.set(0);
        inner.addChild(ray);
        rays.push(ray);
      }
    });
    const disk = makeDome(L * 0.34);
    inner.addChild(disk);

    return { rays, disk, parts, palette: PALETTE, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp, easeOutCubic } = api;
    handle.disk.scale.set(lerp(0.75, 1, oc));
    handle.rays.forEach((ray) => {
      const open = easeOutCubic(clamp01((oc - ray.lag) / (1 - ray.lag)));
      ray.scale.set(lerp(0.5, 1, open), open);
    });
  },
};
