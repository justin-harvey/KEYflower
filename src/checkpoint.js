// Pure, transport-ready genome helpers used by the worker when it checkpoints
// or publishes migrants. The actual network I/O lives in store.js.

import { paramCount } from "./genome.js";

// Compact JSON-safe representation of a genome.
export function serializeGenome(g) {
  return {
    channels: g.channels,
    hidden: g.hidden,
    writeChannel: g.writeChannel,
    hue: g.hue,
    Wxh: Array.from(g.Wxh),
    Whh: Array.from(g.Whh),
    bh: Array.from(g.bh),
    Woh: Array.from(g.Woh),
    bo: Array.from(g.bo),
    chemGain: Array.from(g.chemGain),
    mutationRate: g.mutationRate,
    params: paramCount(g),
  };
}

// Pick the K highest-energy particles as checkpoint / migration candidates.
// Purely intrinsic: energy is the only signal, no external fitness function.
export function topGenomes(world, k = 5) {
  return [...world.particles]
    .sort((a, b) => b.energy - a.energy)
    .slice(0, k)
    .map((p) => serializeGenome(p.genome));
}

// The dish's "champion": the top-energy living member of the lineage the energy
// economy propagated most. This is a REVEALED winner (read off who intrinsic
// selection favored), not a hand-scored fitness — so exporting it across dishes
// doesn't smuggle an external objective back into the model.
function findChampion(world) {
  const dom = world.dominantLineage();
  if (dom < 0) return { champ: null, dom, size: 0 };
  let champ = null;
  let size = 0;
  for (const p of world.particles) {
    if (p.lineage !== dom) continue;
    size++;
    if (!champ || p.energy > champ.energy) champ = p;
  }
  return { champ, dom, size };
}

// Bare serialized genome of the champion (back-compat with the migrant pool).
export function championGenome(world) {
  const { champ } = findChampion(world);
  return champ ? serializeGenome(champ.genome) : null;
}

// A PRESERVED champion: the genome plus the observables selection revealed about
// it, so the record is durable and reproducible instead of an anonymous blob.
// Everything here is read off the energy economy (ROI, lineage dominance, age) —
// it describes the winner, it does NOT re-score it, keeping the model intrinsic.
// `roi` is this individual's own lifetime energy return (gained/spent); the pool
// is later ranked by it so seeding pulls genomes the economy actually rewarded.
export function championRecord(world, islandId) {
  const { champ, dom, size } = findChampion(world);
  if (!champ) return null;
  const pop = world.particles.length || 1;
  const g = serializeGenome(champ.genome);
  return {
    island_id: islandId,
    tick: world.tick,
    lineage: dom,
    energy: champ.energy,
    age: champ.age,
    roi: champ.spent > 0 ? champ.gained / champ.spent : 0,
    lineage_size: size,
    dominant_share: size / pop,
    params: g.params,
    hue: g.hue,
    mutation_rate: g.mutationRate,
    seed: world.cfg.seed,
    cfg: world.cfg,
    genome: g,
  };
}
