// Chrysanthemum. Seven rings of slender florets packed into a tight pompon;
// colour waves out strongly from the centre.

const PALETTE = [
  [0xf06aa8, 0xffb8d8, 0xa3286e], // pink
  [0xc58ee0, 0xecd0fa, 0x7d3fa0], // lilac
  [0xf5c823, 0xfff08c, 0xa97808], // yellow
  [0xee8a3c, 0xffc488, 0x964a12], // bronze
  [0xeee9da, 0xffffff, 0xb0a578], // white
];

export default {
  name: "chrysanthemum",
  stemWidth: 14,
  headScaleY: 0.94,
  leaf: { stops: [0.16, 0.32, 0.48], lenMin: 180, lenMax: 230, wide: 0.32, splayDeg: 54 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg } = api;
    const parts = [];
    const addPart = (g, role, shade = 1, wave = 0) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    function makeFloret(len, w, shade, wave) {
      const fl = new PIXI.Container();
      const body = new PIXI.Graphics()
        .moveTo(0, 0)
        .bezierCurveTo(w, -len * 0.4, w * 1.2, -len * 0.92, 0, -len)
        .bezierCurveTo(-w * 1.2, -len * 0.92, -w, -len * 0.4, 0, 0)
        .fill({ color: 0xffffff });
      addPart(body, 0, shade, wave); fl.addChild(body);
      const rib = new PIXI.Graphics().moveTo(0, -len * 0.2).lineTo(0, -len * 0.94).stroke({ width: w * 0.55, color: 0xffffff, alpha: 0.65, cap: "round" });
      addPart(rib, 1, shade, wave); fl.addChild(rib);
      const edge = new PIXI.Graphics()
        .moveTo(0, 0)
        .bezierCurveTo(w, -len * 0.4, w * 1.2, -len * 0.92, 0, -len)
        .bezierCurveTo(-w * 1.2, -len * 0.92, -w, -len * 0.4, 0, 0)
        .stroke({ width: 3, color: 0xffffff, alpha: 0.8 });
      addPart(edge, 2, 1, wave); fl.addChild(edge);
      return fl;
    }

    const florets = [];
    [
      { n: 26, len: 1.0, w: 0.07, shade: 0.8, off: 0 },
      { n: 26, len: 0.86, w: 0.07, shade: 0.88, off: 7 },
      { n: 24, len: 0.72, w: 0.07, shade: 0.94, off: 2 },
      { n: 20, len: 0.58, w: 0.065, shade: 1, off: 9 },
      { n: 16, len: 0.44, w: 0.06, shade: 1, off: 3 },
      { n: 12, len: 0.3, w: 0.055, shade: 0.9, off: 14 },
      { n: 9, len: 0.17, w: 0.045, shade: 0.74, off: 6 },
    ].forEach((ring, ringIdx) => {
      for (let k = 0; k < ring.n; k++) {
        const fl = makeFloret(L * ring.len * rnd(0.93, 1.05), L * ring.w, ring.shade, 1 - ringIdx / 6);
        fl.openAngle = (ring.off + (k * 360) / ring.n + rnd(-3, 3)) * deg;
        fl.closedAngle = (k - ring.n / 2) * 2 * deg;
        fl.lag = ringIdx * 0.06;
        inner.addChild(fl);
        florets.push(fl);
      }
    });
    inner.addChild(new PIXI.Graphics().circle(0, 0, L * 0.05).fill({ color: 0x8a9a40 }));

    return { florets, parts, palette: PALETTE, pulseAmt: 0.02, wave: 0.7 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp } = api;
    handle.florets.forEach((fl) => {
      const open = clamp01((oc - fl.lag) / (1 - fl.lag));
      fl.rotation = lerp(fl.closedAngle, fl.openAngle, open);
      fl.scale.set(lerp(0.6, 1, open), lerp(0.7, 1, open));
    });
  },
};
