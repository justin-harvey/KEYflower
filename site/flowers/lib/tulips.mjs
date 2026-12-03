// Tulip species. Head = a closed cup of six tinted petals that stays upright on
// the stem (no nod) and opens slightly as it blooms.

const PALETTE = [
  [0xff3a44, 0xff9a8e, 0x8f0f1e], // red
  [0xff74b8, 0xffc4e2, 0xa02470], // pink
  [0xf2cc30, 0xfff09a, 0xa86f08], // yellow
  [0xfa8428, 0xffc070, 0xa83c08], // orange
  [0xab70ff, 0xd8baff, 0x5428a8], // violet
  [0xd2cabb, 0xeee8db, 0x8a7f6a], // white
  [0xea2f9c, 0xff86cc, 0x7a0e52], // magenta
  [0x5da4ff, 0xb8d8ff, 0x2350a8], // blue
];

export default {
  name: "tulips",
  stemWidth: 10,
  headScaleY: 1,
  nod: false,
  leaf: { stops: [0.22], lenMin: 190, lenMax: 300, wide: 0.09, splayDeg: 24 },

  buildHead(inner, L, api) {
    const { PIXI, deg } = api;
    const parts = [];

    function makeTulipPetal(len, w, shade) {
      const petal = new PIXI.Container();
      const addPart = (g, role) => { g.role = role; g.shade = shade; petal.addChild(g); parts.push(g); };
      addPart(new PIXI.Graphics()
        .moveTo(0, 0)
        .bezierCurveTo(w * 1.1, -len * 0.1, w * 1.0, -len * 0.7, 0, -len)
        .bezierCurveTo(-w * 1.0, -len * 0.7, -w * 1.1, -len * 0.1, 0, 0)
        .fill({ color: 0xffffff }), 0);
      addPart(new PIXI.Graphics()
        .moveTo(0, -len * 0.2)
        .bezierCurveTo(w * 0.42, -len * 0.38, w * 0.3, -len * 0.72, 0, -len * 0.92)
        .bezierCurveTo(-w * 0.3, -len * 0.72, -w * 0.42, -len * 0.38, 0, -len * 0.2)
        .fill({ color: 0xffffff, alpha: 0.6 }), 1);
      addPart(new PIXI.Graphics()
        .moveTo(0, 0)
        .bezierCurveTo(w * 0.72, -len * 0.06, w * 0.5, -len * 0.28, 0, -len * 0.36)
        .bezierCurveTo(-w * 0.5, -len * 0.28, -w * 0.72, -len * 0.06, 0, 0)
        .fill({ color: 0xffffff, alpha: 0.65 }), 2);
      return petal;
    }

    const petals = [];
    const w = L * 0.24;
    [
      { dx: -0.07, closed: -2, open: -13, len: 0.98, shade: 0.55 },
      { dx: 0.07, closed: 2, open: 13, len: 0.98, shade: 0.55 },
      { dx: 0, closed: 0, open: 0, len: 1.0, shade: 0.62 },
      { dx: -0.14, closed: -3, open: -7, len: 0.9, shade: 0.78 },
      { dx: 0.14, closed: 3, open: 7, len: 0.9, shade: 0.78 },
      { dx: 0, closed: 0, open: 0, len: 0.76, shade: 1 },
    ].forEach((s) => {
      const p = makeTulipPetal(L * s.len, w, s.shade);
      p.x = s.dx * L;
      p.closedAngle = s.closed * deg;
      p.openAngle = s.open * deg;
      inner.addChild(p);
      petals.push(p);
    });

    return { petals, parts, palette: PALETTE, pulseAmt: 0.07 };
  },

  updateHead(handle, o, oc, local, api) {
    const { lerp } = api;
    handle.petals.forEach((pt) => {
      pt.rotation = lerp(pt.closedAngle, pt.openAngle, oc);
      pt.scale.set(lerp(0.55, 1, oc), lerp(0.85, 1, oc));
    });
  },
};
