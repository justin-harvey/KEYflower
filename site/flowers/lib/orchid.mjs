// Moth orchid species for the shared bouquet engine.
// A phalaenopsis is a spray of moth-shaped blooms down an arching spike. The
// shared engine grows one head at the stem tip, so here the blooms hang as a
// short spray within the head container, opening from the top down with buds at
// the trailing tip. Petals are tinted via `palette`; "dark" colours the lip, which
// stays deeper, and `wave` travels the new colour along the spray.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf4f2ee, 0xffffff, 0xc04a8a], // white [main, light, dark=lip]
  [0xf0a0c8, 0xffd6ea, 0xa81868], // pink
  [0xc83a98, 0xf28acb, 0x6a0a50], // magenta
  [0xf4e6a0, 0xfff6cc, 0xb04a20], // pale yellow
  [0xc8a8e8, 0xe8d8ff, 0x6a2fa0], // lilac
];

export default {
  name: "orchid",
  stemWidth: 7,
  headScaleY: 0.96,
  budMin: 0.55, // the spray structure is present early; individual blooms pop open
  leaf: { stops: [0.1, 0.2], lenMin: 150, lenMax: 220, wide: 0.25, splayDeg: 54 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg } = api;
    const parts = [];
    const addPart = (g, role, shade, wave) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    // adds one rounded petal to g, pointing along angle a
    function rotPetal(g, a, R, w, cx = 0, cy = 0) {
      const c = DM.cos(a), s = DM.sin(a);
      const X = (x, y) => cx + x * c - y * s, Y = (x, y) => cy + x * s + y * c;
      g.moveTo(cx, cy)
        .bezierCurveTo(X(w, -R * 0.25), Y(w, -R * 0.25), X(w * 1.05, -R * 0.95), Y(w * 1.05, -R * 0.95), X(0, -R), Y(0, -R))
        .bezierCurveTo(X(-w * 1.05, -R * 0.95), Y(-w * 1.05, -R * 0.95), X(-w, -R * 0.25), Y(-w, -R * 0.25), cx, cy);
      return g;
    }

    // three narrow sepals behind two very broad petals, plus a patterned lip
    function makeMoth(S, wave) {
      const c = new PIXI.Container();
      const sepals = new PIXI.Graphics();
      [0, 128, -128].forEach((a) => rotPetal(sepals, a * deg, S * 0.98, S * 0.3).fill({ color: 0xffffff }));
      addPart(sepals, 0, 0.86, wave);
      const petals = new PIXI.Graphics();
      [-74, 74].forEach((a) => rotPetal(petals, a * deg, S * 1.04, S * 0.66).fill({ color: 0xffffff }));
      addPart(petals, 0, 1, wave);
      const sheen = new PIXI.Graphics();
      [-74, 74].forEach((a) => rotPetal(sheen, a * deg, S * 0.8, S * 0.3).fill({ color: 0xffffff, alpha: 0.6 }));
      addPart(sheen, 1, 1, wave);
      const lip = new PIXI.Graphics();
      rotPetal(lip, 180 * deg, S * 0.56, S * 0.22, 0, S * 0.05).fill({ color: 0xffffff });
      rotPetal(lip, 122 * deg, S * 0.36, S * 0.17, 0, S * 0.08).fill({ color: 0xffffff });
      rotPetal(lip, -122 * deg, S * 0.36, S * 0.17, 0, S * 0.08).fill({ color: 0xffffff });
      addPart(lip, 2, 1, wave);
      const throat = new PIXI.Graphics()
        .circle(0, S * 0.14, S * 0.11).fill({ color: 0xf0c020 })
        .ellipse(0, -S * 0.02, S * 0.1, S * 0.14).fill({ color: 0xfff6e8 });
      c.addChild(sepals, petals, sheen, lip, throat);
      return c;
    }

    function makeOrchidBud(S, wave) {
      const g = new PIXI.Graphics().ellipse(0, 0, S * 0.4, S * 0.5).fill({ color: 0xffffff });
      addPart(g, 0, 0.86, wave);
      return g;
    }

    // hang a short spray of blooms down from the head origin; largest on top, two
    // buds trailing at the tip
    const N = api.blossoms ?? 5;
    const base = L * 0.46, spacing = base * 0.66;
    const blooms = [];
    for (let i = 0; i < N; i++) {
      const u = i / (N - 1);
      const isBud = i >= N - 2;
      const size = base * (1 - 0.32 * u);
      const c = isBud ? makeOrchidBud(size * 0.6, u) : makeMoth(size, u);
      c.u = u;
      c.x = (i % 2 ? 1 : -1) * base * 0.42;
      c.y = i * spacing;
      c.baseRot = isBud ? 0 : rnd(-0.14, 0.14);
      c.scale.set(0);
      inner.addChild(c);
      blooms.push(c);
    }

    return { blooms, parts, palette: PALETTE, wave: 0.6, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp, easeOutBack } = api;
    // the blooms nearest the crown open first, the buds at the tip last
    handle.blooms.forEach((c) => {
      c.scale.set(lerp(0.18, 1, easeOutBack(clamp01((oc * 1.5 - c.u * 0.8) / 0.7))));
      c.rotation = c.baseRot;
    });
  },
};
