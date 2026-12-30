// Evolving genome (EVOLUTION-PLAN.md): the tests behind each milestone's "done when".
//
//   node test/evolve.mjs

import { makeRng } from "../src/rng.js";
import { plantGarden, growGarden, encodeState, decodeState, secureRng, gardenStats, MIN_POP, GARDEN_CFG } from "../evolve/world.mjs";

let failed = 0;
const section = (t) => console.log(`\n${t}`);
const ok = (c, m) => { console.log(`  ${c ? "✓" : "✗"} ${m}`); if (!c) { failed++; process.exitCode = 1; } };
const refuses = (fn, re) => { try { fn(); return false; } catch (e) { return re ? re.test(e.message) : true; } };

// A repeatable stand-in for the secure generator, so two runs can be compared.
const replayRng = (seed) => ({ ...makeRng(seed), flush() {} });

section("E1. A population that evolves, without a seed, saved exactly");
{
  const a = plantGarden({ rng: replayRng(1) });
  growGarden(a, 400);
  const saved = encodeState(a);
  const b = decodeState(saved);
  ok(encodeState(b).equals(saved), `state survives save and load byte for byte (${(saved.length / 1024).toFixed(0)} KB, ${a.particles.length} cells)`);
  a.rng = a.field.rng = replayRng(2);
  b.rng = b.field.rng = replayRng(2);
  growGarden(a, 400); growGarden(b, 400);
  ok(encodeState(a).equals(encodeState(b)), "a resumed garden goes on exactly like one that never stopped");

  const c = decodeState(saved), d = decodeState(saved);
  growGarden(c, 1); growGarden(d, 1);
  ok(!encodeState(c).equals(encodeState(d)), "two copies differ after a single tick (no seed to follow)");
  growGarden(c, 300); growGarden(d, 300);
  const genes = (w) => new Set(w.particles.map((p) => Buffer.from(p.genome.Wxh.buffer).toString("base64")));
  const before = new Set(decodeState(saved).particles.map((p) => Buffer.from(p.genome.Wxh.buffer).toString("base64")));
  const gd = genes(d);
  const newC = [...genes(c)].filter((g) => !before.has(g));
  ok(newC.length > 20 && newC.every((g) => !gd.has(g)), `...and share no new genome after 300 (${newC.length} new genomes in one copy)`);

  // The old keyfile repeated one mutation after every load. This must not.
  const child = (w) => { const id = w.nextId; while (!w.particles.some((p) => p.id >= id)) growGarden(w, 1); return w.particles.find((p) => p.id >= id).genome; };
  const w1 = decodeState(saved), w2 = decodeState(saved);
  ok(Buffer.compare(Buffer.from(child(w1).Whh.buffer), Buffer.from(child(w2).Whh.buffer)) !== 0, "loading the same save twice does not repeat a mutation");

  const s = gardenStats(c);
  ok(s.births > 50 && s.deaths > 50, `cells are born and die (${s.births} births, ${s.deaths} deaths in ${s.tick} ticks)`);

  const doomed = plantGarden();
  growGarden(doomed, 5, { hazard: 1 });
  ok(doomed.particles.length >= MIN_POP, "a garden that loses every cell gets new founders");

  const draws = Array.from({ length: 200000 }, ((r) => () => r.gauss())(secureRng()));
  const mean = draws.reduce((x, y) => x + y) / draws.length, sd = Math.sqrt(draws.reduce((x, y) => x + (y - mean) ** 2, 0) / draws.length);
  ok(Math.abs(mean) < 0.02 && Math.abs(sd - 1) < 0.02, `secure Gaussian draws have mean ${mean.toFixed(3)} and spread ${sd.toFixed(3)}`);

  const flip = (at, v) => { const x = Buffer.from(saved); x[at] = v; return x; };
  ok(refuses(() => decodeState(flip(0, 0)), /wrong file type/) && refuses(() => decodeState(flip(4, 9)), /version 9/)
    && refuses(() => decodeState(saved.subarray(0, saved.length - 1)), /cut short/)
    && refuses(() => decodeState(Buffer.concat([saved, Buffer.alloc(1)])), /extra bytes/), "damaged states are refused");
  let crashes = 0;
  for (let i = 0; i < 300; i++) {
    const x = Buffer.from(saved);
    for (let k = 0; k < 3; k++) x[(Math.random() * Math.min(x.length, 3000)) | 0] = (Math.random() * 256) | 0;
    try { decodeState(x); } catch (e) { if (!/not a valid garden state/.test(e.message)) { crashes++; console.log("    ", e.message); } }
  }
  ok(crashes === 0, "300 randomly damaged states either load or are refused cleanly");
}

console.log(failed ? `\n${failed} check(s) FAILED` : "\nall evolving-genome checks passed");
