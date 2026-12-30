// Does the garden adapt, or only drift? Slow, so not part of `npm test`.
//
//   node test/evolve-selection.mjs [rounds]
//
// Thirty genomes from a garden that evolved for 6,000 ticks compete with thirty
// brand-new random ones in a fresh garden. With no adaptation they would hold
// half of it on average. The control sends in random genomes instead.

import { serializeGenome } from "../src/checkpoint.js";
import { plantGarden, growGarden, GARDEN_CFG } from "../evolve/world.mjs";

const rounds = Number(process.argv[2] ?? 20);

function contest(entrants) {
  const arena = plantGarden({ cfg: { ...GARDEN_CFG, initPop: 30 } });
  const first = arena.nextLineage;
  for (let i = 0; i < 30; i++) {
    const p = entrants.particles[arena.rng.int(entrants.particles.length)];
    arena.particles.push(arena.spawnGenome(serializeGenome(p.genome)));
  }
  growGarden(arena, 1500);
  return arena.particles.filter((p) => p.lineage >= first && p.lineage < first + 30).length / arena.particles.length;
}

const run = (ticks) => Array.from({ length: rounds }, () => contest(growGarden(plantGarden(), ticks)));
const mean = (a) => a.reduce((x, y) => x + y, 0) / a.length;
const show = (name, a) => console.log(`${name}: mean ${(100 * mean(a)).toFixed(0)}% of the garden, ahead in ${a.filter((x) => x > 0.5).length} of ${a.length}`);
const evolved = run(6000), control = run(0);
show("evolved genomes", evolved);
show("control (random genomes)", control);
if (mean(evolved) < 0.65) { console.log("✗ evolved genomes are not clearly ahead"); process.exitCode = 1; }
