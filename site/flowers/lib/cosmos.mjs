// Cosmos. Eight broad notched petals around a small gold seed disk.

import * as DM from "./detmath.mjs";
const PALETTE = [
  [0xf6f3ec, 0xffffff, 0xb8b0a0], // white
  [0xf8c6d6, 0xffe6ee, 0xc56f93], // blush
  [0xee6fa8, 0xffb0d2, 0xa02468], // pink
  [0xe03a78, 0xff86ae, 0x86163f], // crimson
];

export default {
  name: "cosmos",
  stemWidth: 8,
  headScaleY: 0.95,
  leaf: { stops: [0.16, 0.3, 0.44, 0.58, 0.72], lenMin: 150, lenMax: 210, wide: 0.08, splayDeg: 48 },

  buildHead(inner, L, api) {
    const { PIXI, rnd, deg } = api;
    const parts = [];
    const addPart = (g, role, shade = 1) => { g.role = role; g.shade = shade; parts.push(g); return g; };

    function makeCosmosPetal(len, w, shade) {
      const pet = new PIXI.Container();
      const add = (g, role, s = shade) => { addPart(g, role, s); pet.addChild(g); };
      const body = new PIXI.Graphics().moveTo(0, 0)
        .bezierCurveTo(w * 0.5, -len * 0.2, w * 1.1, -len * 0.6, w * 0.92, -len * 0.9)
        .lineTo(w * 0.56, -len * 0.97).lineTo(w * 0.32, -len * 0.91).lineTo(0, -len).lineTo(-w * 0.32, -len * 0.91).lineTo(-w * 0.56, -len * 0.97).lineTo(-w * 0.92, -len * 0.9)
        .bezierCurveTo(-w * 1.1, -len * 0.6, -w * 0.5, -len * 0.2, 0, 0).fill({ color: 0xffffff });
      add(body, 0);
      const sheen = new PIXI.Graphics().moveTo(0, -len * 0.3).lineTo(-w * 0.35, -len * 0.85).lineTo(w * 0.35, -len * 0.85).closePath().fill({ color: 0xffffff, alpha: 0.45 });
      add(sheen, 1);
      const pleats = new PIXI.Graphics();
      [-0.5, 0, 0.5].forEach((k) => pleats.moveTo(k * w * 0.2, -len * 0.14).lineTo(k * w, -len * 0.82).stroke({ width: 3.5, color: 0xffffff, alpha: 0.75 }));
      add(pleats, 2, 1);
      return pet;
    }

    function makeCosmosDisk(R) {
      const g = new PIXI.Graphics();
      g.circle(0, 0, R).fill({ color: 0xc98a10 });
      for (let i = 1; i <= 46; i++) {
        const u = Math.sqrt(i / 46), a = i * 137.5 * deg;
        g.circle(DM.cos(a) * R * 0.94 * u, DM.sin(a) * R * 0.94 * u, R * 0.085).fill({ color: u > 0.5 ? 0xffd93a : 0xe8b020 });
      }
      return g;
    }

    const petals = [];
    for (let k = 0; k < 8; k++) {
      const pet = makeCosmosPetal(L * rnd(0.96, 1.03), L * 0.31, k % 2 ? 0.92 : 1);
      pet.openAngle = (k * 45 + rnd(-3, 3)) * deg;
      pet.closedAngle = (k - 3.5) * 3 * deg;
      pet.lag = rnd(0, 0.18);
      inner.addChild(pet);
      petals.push(pet);
    }
    const disk = makeCosmosDisk(L * 0.2);
    inner.addChild(disk);

    return { petals, disk, parts, palette: PALETTE, pulseAmt: 0.04 };
  },

  updateHead(handle, o, oc, local, api) {
    const { clamp01, lerp } = api;
    handle.disk.scale.set(lerp(0.7, 1, oc));
    handle.petals.forEach((pet) => {
      const open = clamp01((oc - pet.lag) / (1 - pet.lag));
      pet.rotation = lerp(pet.closedAngle, pet.openAngle, open);
      pet.scale.set(lerp(0.45, 1, open), lerp(0.8, 1, open));
    });
  },
};
