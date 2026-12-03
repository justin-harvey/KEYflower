// Calla lily species for the shared bouquet engine.
// Head = one petal-like spathe wrapped into a funnel around a yellow spadix. It
// starts tightly rolled (narrow) and unfurls sideways as it opens. The spathe is
// tinted via `palette`; the spadix keeps its own gold.

const PALETTE = [
  [0xf5f2e6, 0xffffff, 0xbfc58a], // white [main, light, dark]
  [0xf6ca1e, 0xffe96a, 0xb07808], // yellow
  [0xf7a23e, 0xffd08a, 0xb0500e], // mango
  [0xf08cb0, 0xffc8dc, 0x9a2f62], // pink
  [0xa03c90, 0xd080c0, 0x4a1648], // plum
];

export default {
  name: "calla-lily",
  stemWidth: 17,
  headScaleY: 1,
  budMin: 0.3,
  leaf: { stops: [0.1, 0.22], lenMin: 200, lenMax: 260, wide: 0.2, splayDeg: 42 },

  buildHead(inner, L, api) {
    const { PIXI } = api;
    const parts = [];
    const addPart = (g, role, shade = 1) => { g.role = role; g.shade = shade; g.wave = 0; parts.push(g); return g; };

    function makeSpathe(len) {
      const c = new PIXI.Container();
      const back = new PIXI.Graphics().moveTo(0, 0)
        .bezierCurveTo(len * 0.52, -len * 0.34, len * 0.58, -len * 0.76, len * 0.14, -len * 1.08)
        .bezierCurveTo(-len * 0.28, -len * 0.94, -len * 0.56, -len * 0.64, -len * 0.42, -len * 0.42)
        .bezierCurveTo(-len * 0.28, -len * 0.16, 0, 0, 0, 0).fill({ color: 0xffffff });
      addPart(back, 0, 0.92);
      const throat = new PIXI.Graphics().moveTo(-len * 0.02, -len * 0.2)
        .bezierCurveTo(len * 0.34, -len * 0.36, len * 0.32, -len * 0.72, len * 0.04, -len * 0.82)
        .bezierCurveTo(-len * 0.24, -len * 0.72, -len * 0.3, -len * 0.48, -len * 0.02, -len * 0.2).fill({ color: 0xffffff, alpha: 0.6 });
      addPart(throat, 2);
      const spadix = new PIXI.Graphics()
        .roundRect(-len * 0.055, -len * 0.74, len * 0.11, len * 0.46, len * 0.05).fill({ color: 0xf2b61e })
        .roundRect(-len * 0.03, -len * 0.72, len * 0.03, len * 0.4, len * 0.015).fill({ color: 0xffe27a });
      const front = new PIXI.Graphics().moveTo(0, 0)
        .bezierCurveTo(len * 0.34, -len * 0.2, len * 0.46, -len * 0.42, len * 0.2, -len * 0.54)
        .bezierCurveTo(-len * 0.12, -len * 0.42, -len * 0.36, -len * 0.38, -len * 0.42, -len * 0.42)
        .bezierCurveTo(-len * 0.28, -len * 0.16, 0, 0, 0, 0).fill({ color: 0xffffff });
      addPart(front, 0, 1);
      const rim = new PIXI.Graphics().moveTo(len * 0.2, -len * 0.54)
        .bezierCurveTo(-len * 0.12, -len * 0.42, -len * 0.36, -len * 0.38, -len * 0.42, -len * 0.42)
        .stroke({ width: 8, color: 0xffffff, cap: "round" });
      addPart(rim, 1);
      const sheen = new PIXI.Graphics().moveTo(len * 0.02, -len * 0.04)
        .bezierCurveTo(len * 0.18, -len * 0.14, len * 0.26, -len * 0.28, len * 0.2, -len * 0.42)
        .stroke({ width: 10, color: 0xffffff, alpha: 0.55, cap: "round" });
      addPart(sheen, 1);
      c.addChild(back, throat, spadix, front, rim, sheen);
      return c;
    }

    inner.addChild(makeSpathe(L));
    return { inner, parts, palette: PALETTE, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { lerp } = api;
    // tightly rolled as a bud: narrow first, then it unfurls sideways. The engine
    // has already set inner.scale to (size, size); narrow the x until it opens.
    handle.inner.scale.x = handle.inner.scale.y * lerp(0.28, 1, oc);
  },
};
