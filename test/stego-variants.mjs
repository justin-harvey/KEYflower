// Hidden bouquets (STEGO-PLAN.md) S5 test helper: the wrong values of one
// feature instance of a stall, as value maps with everything else true (a
// species change refits the slot's stem features to the new species). Used
// by test/stego-separability.mjs and test/stego-robust.mjs.

import { FEATURES, POOLS, TEMPLATES } from "../site/flowers/lib/bouquet-pack.mjs";

export const SPECIES_ALTS = 3;

// the wrong values of one instance, as value maps (everything else true)
export function variants(values, shape, b, inst, rnd, speciesAlts = SPECIES_ALTS) {
  const out = [];
  const cur = values.get(inst.id);
  const m = /^b\d+\.species@(\d+)$/.exec(inst.id);
  let alts = [];
  for (let v = 0; v < inst.options; v++) if (v !== cur) alts.push(v);
  if (m) alts = alts.sort(() => rnd() - 0.5).slice(0, speciesAlts);
  for (const v of alts) {
    const nv = new Map(values);
    nv.set(inst.id, v);
    if (m) {
      // the slot's stem features, refitted to the new species
      const s = +m[1], pool = TEMPLATES[shape[b]][values.get(`b${b}.template`)][s], sp = POOLS[pool][v];
      for (const f of FEATURES) {
        if (f.scope !== "stem") continue;
        const k = `b${b}.${f.id}@${s}`, n = f.options(sp);
        if (n < 2) nv.delete(k); else if (!nv.has(k) || nv.get(k) >= n) nv.set(k, 0);
      }
    }
    out.push(nv);
  }
  return out;
}

export const featureOf = (id) => id.replace(/^b\d+\./, "").replace(/@\d+$/, "");
