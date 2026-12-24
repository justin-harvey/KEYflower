// Hidden bouquets (STEGO-PLAN.md), S3: the flower-stall still.
//
// Draws every bouquet of a stall as a full-bloom still (engine.mjs,
// createStillRenderer) and places them on one canvas (composition.mjs,
// stallGrid). Ordinary and hidden stalls go through this one function: both
// are a values Map and a shape.
//
// Browser only (canvas, WebGL through PIXI).

import { stallScenes, stallGrid } from "./composition.mjs";
import { createStillRenderer } from "./engine.mjs";
import { REGISTRY } from "./registry.mjs";

export async function renderStall(values, shape, { registry = REGISTRY, renderer, gap, margin } = {}) {
  const own = !renderer;
  const r = renderer ?? (await createStillRenderer(registry));
  try {
    const scenes = stallScenes(values, shape);
    const grid = stallGrid(shape.length, { gap, margin });
    const canvas = document.createElement("canvas");
    canvas.width = grid.width;
    canvas.height = grid.height;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#000";
    ctx.fillRect(0, 0, grid.width, grid.height);
    const stems = [];
    for (const sc of scenes) {
      const out = await r.render(sc.defs, { seed: sc.seed });
      const cell = grid.cells[sc.index];
      ctx.drawImage(out.canvas, cell.x, cell.y, cell.width, cell.height);
      stems.push(out.stems);
    }
    return { canvas, grid, scenes, stems };
  } finally {
    if (own) r.destroy();
  }
}

export function toPngBlob(canvas) {
  return new Promise((resolve, reject) => {
    canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("PNG export failed"))), "image/png");
  });
}
