// KEYflower evolving genome, milestone E7: the flower, drawn from its genomes.
//
// Until now KEYflower drew its bouquets from a hash of the key, so a mutation never
// changed the picture in a way that meant anything. Here every stem is a family line
// (lineage) that is alive in the garden right now:
//
//   place          the biggest family stands in the middle, smaller ones outward
//   how many       7, 5 or 3 stems, as many as there are families for
//   species        the channel that family signals on (it switches rarely)
//   colour         the family's hue gene, which drifts a little with every birth
//   head size      whether the family holds more than its even share of the garden
//   leaves, lean, curve, stem   controller and chemistry genes, see traits()
//   height shape   the season in the garden
//
// It is a summary, not a copy. The whole picture can say fewer than 128 bits about a
// garden whose newborns each hold over 10,000 (see EVOLUTION-PLAN.md), and the key
// also takes a fresh tap. So a portrait is meant to be shown. It holds no key: it is
// ONE bouquet. The recovery picture is SEVEN, and that one is secret.

import { OUT } from "../src/genome.js";
import { PACK, TEMPLATES, POOLS, bouquetSpecies } from "../site/flowers/lib/bouquet-pack.mjs";

const FEATURE = Object.fromEntries(PACK.features.map((f) => [f.id, f]));
// Slots from the middle outward: 3, 2, 4, 1, 5, 0, 6 for seven stems.
const middleOut = (n) => Array.from({ length: n }, (_, i) => ((n - 1) >> 1) + (i % 2 ? -1 : 1) * ((i + 1) >> 1));
const clampIndex = (x, n) => Math.min(n - 1, Math.max(0, Math.floor(x)));

// The families, biggest first. Each speaks through its strongest cell. A garden with
// fewer than three families shows more cells of the ones it has.
export function families(world) {
  const all = new Map();
  for (const p of world.particles) {
    const f = all.get(p.lineage) ?? { lineage: p.lineage, size: 0, cell: p };
    f.size++;
    if (p.energy > f.cell.energy || (p.energy === f.cell.energy && p.id < f.cell.id)) f.cell = p;
    all.set(p.lineage, f);
  }
  const list = [...all.values()].sort((a, b) => b.size - a.size || a.lineage - b.lineage);
  const rest = world.particles.filter((p) => !list.some((f) => f.cell === p)).sort((a, b) => b.energy - a.energy || a.id - b.id);
  while (list.length < 3) { const p = rest.shift() ?? list[0].cell; list.push({ lineage: p.lineage, size: 0, cell: p }); }
  return list;
}

const traits = (genome, big, k) => ({
  colorway: clampIndex((genome.hue / 360) * k, k),
  "leaf-count": +(genome.bo[OUT.ADHERE] > 0),
  "leaf-side": +(genome.bo[OUT.SHARE] > 0),
  "head-tilt": +(genome.bo[OUT.AX] > 0),
  "head-size": +big,
  "blossom-count": +(genome.bo[OUT.REPLICATE] > 0),
  "stem-width": +(genome.mutationRate > 0.035),
  "leaf-length": +(genome.chemGain[0] > 0.7),
  "stem-curve": +(genome.bo[OUT.AY] > 0),
});

/** { shape, values, stems }: what to draw, and which family each stem stands for. */
export function portrait(world) {
  const list = families(world);
  const n = list.length >= 7 ? 7 : list.length >= 5 ? 5 : 3;
  const shown = list.slice(0, n), order = middleOut(n), bySlot = [];
  order.forEach((slot, rank) => { bySlot[slot] = shown[rank]; });
  const template = (shown[0].cell.genome.writeChannel - 1) % TEMPLATES[n].length;
  const { seasonPeriod: period } = world.cfg;
  const values = new Map([["b0.template", template], ["b0.height-shape", period > 0 ? clampIndex(((world.field.t % period) / period) * 4, 4) : 0]]);
  TEMPLATES[n][template].forEach((pool, s) => { if (POOLS[pool].length > 1) values.set(`b0.species@${s}`, (bySlot[s].cell.genome.writeChannel - 1) % POOLS[pool].length); });
  const species = bouquetSpecies(values, [n], 0);
  const even = world.particles.length / list.length;
  species.forEach((sp, s) => {
    const t = traits(bySlot[s].cell.genome, bySlot[s].size > even, FEATURE.colorway.options(sp));
    for (const [id, v] of Object.entries(t)) if (FEATURE[id].options(sp) > 1) values.set(`b0.${id}@${s}`, v);
  });
  return { shape: [n], values, stems: species.map((sp, s) => ({ species: sp, lineage: bySlot[s].lineage, cells: bySlot[s].size })) };
}

/** The most that any portrait can say, in bits. */
export function portraitBits() {
  let most = 0;
  for (const n of [3, 5, 7]) for (const t of TEMPLATES[n]) {
    let bits = Math.log2(3 * TEMPLATES[n].length * 4);
    for (const pool of t) bits += Math.max(...POOLS[pool].map((sp) => Math.log2(POOLS[pool].length) + PACK.features.filter((f) => f.scope === "stem").reduce((x, f) => x + Math.log2(f.options(sp)), 0)));
    most = Math.max(most, bits);
  }
  return most;
}

export async function drawPortrait({ values, shape }) {
  const { renderStallImage, stallPng } = await import("../site/flowers/lib/stall.mjs");
  return Buffer.from(await stallPng((await renderStallImage(values, shape)).image));
}
