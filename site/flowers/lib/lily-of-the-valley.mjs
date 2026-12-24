// Lily of the valley species for the shared bouquet engine.
// A row of nodding bells hangs down an arching stem. The shared engine grows one
// head at the stem tip, so here the bells hang from pedicels along a raceme that
// runs down from the tip: largest and first to open at the bottom, shrinking to a
// tight tip near the origin. Each bell swings gently. Bells are tinted via
// `palette` (whites and pale pinks); `wave` drifts colour along the raceme.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf3f5ee, 0xffffff, 0xa9b49a], // white [main, light, dark]
  [0xf9d7e2, 0xffeef4, 0xc97f9d], // pale pink
  [0xf0b3ca, 0xfbd8e5, 0xb0607f], // soft pink
];

export default {
  name: "lily-of-the-valley",
  stemWidth: 7,
  headScaleY: 1,
  budMin: 0.5,
  nod: false,
  leaf: { stops: [0.1, 0.2], lenMin: 180, lenMax: 240, wide: 0.3, splayDeg: 30 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, lerp } = api;
    const parts = [];
    const addPart = (g, role, shade, wave) => { g.role = role; g.shade = shade; g.wave = wave; parts.push(g); return g; };

    // a nodding bell, hanging from (0, 0), with a flared and scalloped lip
    function makeBell(R, shade, wave) {
      const c = new PIXI.Container();
      const lip = 1.15 * R, flare = 1.02 * R, scallops = 5;
      const body = new PIXI.Graphics().moveTo(0, 0)
        .bezierCurveTo(R * 0.86, 0, R * 0.8, R * 0.72, flare, lip);
      for (let i = 0; i < scallops; i++) {
        const x0 = lerp(flare, -flare, i / scallops), x1 = lerp(flare, -flare, (i + 1) / scallops);
        body.quadraticCurveTo((x0 + x1) / 2, lip + R * 0.34, x1, lip);
      }
      body.bezierCurveTo(-R * 0.8, R * 0.72, -R * 0.86, 0, 0, 0).fill({ color: 0xffffff });
      addPart(body, 0, shade, wave);
      const glow = new PIXI.Graphics().ellipse(-R * 0.24, R * 0.46, R * 0.26, R * 0.42).fill({ color: 0xffffff, alpha: 0.75 });
      addPart(glow, 1, 1, wave);
      const mouth = new PIXI.Graphics().ellipse(0, lip + R * 0.02, flare * 0.72, R * 0.13).fill({ color: 0xffffff, alpha: 0.8 });
      addPart(mouth, 2, 1, wave);
      c.addChild(body, glow, mouth);
      return c;
    }

    const bells = [];
    const N = api.blossoms ?? 9, span = L * 1.25, size = L * 0.25;
    for (let i = 0; i < N; i++) {
      const u = i / (N - 1);                 // 0 = open bell at the bottom, 1 = tight tip
      const side = i % 2 ? 1 : -1;
      const bell = makeBell(size * lerp(1, 0.38, DM.pow(u, 1.3)), rnd(0.9, 1), u);
      const c = new PIXI.Container();
      const dx = side * L * 0.2 * lerp(1.15, 0.5, u), dy = L * 0.12 * lerp(0.55, 0.3, u);
      c.addChild(new PIXI.Graphics().moveTo(0, 0).quadraticCurveTo(dx * 0.7, -dy * 0.3, dx, dy).stroke({ width: 3.5, color: 0x6fbf6a, cap: "round" }));
      bell.x = dx; bell.y = dy;
      c.addChild(bell);
      c.bell = bell; c.u = u; c.phase = rnd(0, 6.28);
      c.x = 0; c.y = (1 - u) * span;          // tip near origin, base runs down
      c.scale.set(0);
      inner.addChild(c);
      bells.push(c);
    }

    return { bells, parts, palette: PALETTE, wave: 1, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp, easeOutBack } = api;
    // bells open from the lowest upward; the tip stays small and tight
    handle.bells.forEach((c) => {
      c.scale.set(lerp(0.2, 1, easeOutBack(clamp01((oc * 1.5 - c.u * 0.8) / 0.7))));
      c.bell.rotation = DM.sin(local * 1.5 + c.phase) * 0.05;
    });
  },
};
