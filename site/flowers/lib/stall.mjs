// Hidden bouquets (STEGO-PLAN.md): the flower-stall still.
//
// Draws every bouquet of a stall as a full-bloom still (engine.mjs,
// createStillRenderer) and places them on one picture (composition.mjs,
// stallGrid). Ordinary and hidden stalls go through this one function: both
// are a values Map and a shape.
//
// Since D14 the stills come from the in-app renderer (raster.mjs), so
// renderStallImage needs no DOM and gives the same bytes in Node and in every
// browser. renderStall wraps it in a canvas for the page.

import { stallScenes, stallGrid } from "./composition.mjs";
import { createStillRenderer } from "./engine.mjs";
import { REGISTRY } from "./registry.mjs";
import { encodePng } from "./png.mjs";

/** The stall as RGBA bytes: { image: { width, height, data }, grid, scenes, stems }. */
export async function renderStallImage(values, shape, { registry = REGISTRY, renderer, gap, margin } = {}) {
  const own = !renderer;
  const r = renderer ?? (await createStillRenderer(registry));
  try {
    const scenes = stallScenes(values, shape);
    const grid = stallGrid(shape.length, { gap, margin });
    const data = new Uint8ClampedArray(grid.width * grid.height * 4);
    for (let i = 3; i < data.length; i += 4) data[i] = 255;   // opaque black
    const stems = [];
    for (const sc of scenes) {
      const out = await r.render(sc.defs, { seed: sc.seed });
      const cell = grid.cells[sc.index];
      const src = out.image;
      for (let y = 0; y < src.height; y++) {
        data.set(src.data.subarray(y * src.width * 4, (y + 1) * src.width * 4), ((cell.y + y) * grid.width + cell.x) * 4);
      }
      stems.push(out.stems);
    }
    return { image: { width: grid.width, height: grid.height, data }, grid, scenes, stems };
  } finally {
    if (own) r.destroy();
  }
}

/** The stall on a canvas (browser): { canvas, image, grid, scenes, stems }. */
export async function renderStall(values, shape, opts = {}) {
  const out = await renderStallImage(values, shape, opts);
  const canvas = document.createElement("canvas");
  canvas.width = out.image.width;
  canvas.height = out.image.height;
  canvas.getContext("2d").putImageData(new ImageData(out.image.data, out.image.width, out.image.height), 0, 0);
  return { canvas, ...out };
}

/** The stall's PNG file, from our own encoder (D14), never canvas.toBlob. */
export async function stallPng(image) {
  return encodePng(image);
}
