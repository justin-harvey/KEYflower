// Gerbera daisy. Three rings of strap rays (two long, one fine inner fringe) over
// a dark eye ringed with gold florets. No stem leaves (it rises on a bare stem).

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xef3f8f, 0xff9cc8, 0x8f1458], // hot pink
  [0xf79ab8, 0xffd8e4, 0xb84a78], // soft pink
  [0xfbb593, 0xffe0cc, 0xc45f33], // peach
  [0xf5801e, 0xffc070, 0xa53e08], // orange
  [0xf6cd2a, 0xfff09a, 0xab7608], // yellow
  [0xf2efe6, 0xffffff, 0xa8a090], // white
  [0xf03a44, 0xff8e88, 0x8f1420], // red
];

export default {
  name: "gerbera",
  stemWidth: 9,
  headScaleY: 0.94,
  leaf: { stops: [] },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg, lerp } = api;
    const parts = [];
    const addPart = (g, role, shade = 1) => { g.role = role; g.shade = shade; parts.push(g); return g; };

    function makeRay(len, w, shade) {
      const ray = new PIXI.Container();
      const add = (g, role) => { addPart(g, role, shade); ray.addChild(g); };
      add(new PIXI.Graphics()
        .moveTo(0, 0)
        .bezierCurveTo(w * 1.15, -len * 0.2, w * 1.1, -len * 0.82, w * 0.4, -len * 0.97)
        .quadraticCurveTo(0, -len * 1.04, -w * 0.4, -len * 0.97)
        .bezierCurveTo(-w * 1.1, -len * 0.82, -w * 1.15, -len * 0.2, 0, 0)
        .fill({ color: 0xffffff }), 0);
      add(new PIXI.Graphics().moveTo(0, -len * 0.34).lineTo(0, -len * 0.92)
        .stroke({ width: w * 0.5, color: 0xffffff, alpha: 0.55, cap: "round" }), 1);
      add(new PIXI.Graphics()
        .moveTo(0, 0)
        .bezierCurveTo(w * 0.9, -len * 0.1, w * 0.7, -len * 0.3, 0, -len * 0.44)
        .bezierCurveTo(-w * 0.7, -len * 0.3, -w * 0.9, -len * 0.1, 0, 0)
        .fill({ color: 0xffffff, alpha: 0.6 }), 2);
      return ray;
    }

    function makeDisk(R) {
      const g = new PIXI.Graphics();
      g.circle(0, 0, R).fill({ color: 0x2a1a10 });
      for (let i = 0; i < 34; i++) {
        const a = i * 137.5 * deg, u = lerp(0.72, 1, ((i * 7) % 34) / 34);
        g.circle(DM.cos(a) * R * u, DM.sin(a) * R * u, R * 0.075).fill({ color: 0xf2c030 });
      }
      g.circle(0, 0, R * 0.42).fill({ color: 0x5a6a28 });
      return g;
    }

    // green bracts behind the rays while it is a bud
    for (let k = 0; k < 14; k++) {
      const b = api.makeLeaf(L * 0.5, 0.2);
      b.rotation = (k * 360 / 14) * deg;
      inner.addChild(b);
    }

    const rays = [];
    [
      { n: 22, len: 1.0, w: 0.1, shade: 0.72, off: 8 },
      { n: 22, len: 0.9, w: 0.1, shade: 1, off: 0 },
      { n: 28, len: 0.5, w: 0.032, shade: 0.9, off: 4 },
    ].forEach((ring) => {
      for (let k = 0; k < ring.n; k++) {
        const ray = makeRay(L * ring.len * rnd(0.96, 1.03), L * ring.w, ring.shade);
        ray.rotation = (ring.off + (k * 360) / ring.n + rnd(-1.5, 1.5)) * deg;
        ray.lag = rnd(0, 0.35);
        ray.scale.set(0);
        inner.addChild(ray);
        rays.push(ray);
      }
    });
    const disk = makeDisk(L * 0.26);
    inner.addChild(disk);

    return { rays, disk, parts, palette: PALETTE, pulseAmt: 0 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp, easeOutCubic } = api;
    handle.disk.scale.set(lerp(0.5, 1, oc));
    handle.rays.forEach((ray) => {
      const open = easeOutCubic(clamp01((oc - ray.lag) / (1 - ray.lag)));
      ray.scale.set(lerp(0.4, 1, open), open);
    });
  },
};
