// Evolving genome (EVOLUTION-PLAN.md): the tests behind each milestone's "done when".
//
//   node test/evolve.mjs

import { makeRng } from "../src/rng.js";
import { plantGarden, growGarden, encodeState, decodeState, secureRng, gardenStats, MIN_POP, GARDEN_CFG } from "../evolve/world.mjs";
import { EvolvingFlower, deriveRoot } from "../evolve/flower.mjs";
import { verifyTrail, compareTrails, entryId, checkOpening, stateDigest, makeEntry } from "../evolve/trail.mjs";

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

section("E2. Checkpoints: a secret key and a public, signed trail");
{
  const f = EvolvingFlower.plant({ label: "a" });
  const trail = [f.entry], keys = [f.key("session")];
  for (let i = 0; i < 6; i++) { trail.push(f.checkpoint()); keys.push(f.key("session")); }
  const v = verifyTrail(trail, { expectIdentity: f.identity });
  ok(v.ok && v.length === 7 && v.flower === f.id && v.head === entryId(f.entry), "a trail of 7 checkpoints verifies with public information only");
  ok(new Set(keys.map(String)).size === 7, "every checkpoint has its own key");
  ok(!f.key("session").equals(f.key("files")), "different purposes get different keys");

  // Tampering
  const edit = (i, fn) => { const t = structuredClone(trail); fn(t[i], t); return t; };
  const bad = {
    "a changed count": edit(3, (e) => { e.stats.births++; }),
    "a changed time": edit(3, (e) => { e.time++; }),
    "a changed commitment": edit(3, (e) => { e.commit = "0".repeat(96); }),
    "an extra field": edit(3, (e) => { e.note = "hi"; }),
    "a removed entry": trail.filter((_, i) => i !== 3),
    "swapped entries": edit(3, (_, t) => { [t[3], t[4]] = [t[4], t[3]]; }),
    "a missing start": trail.slice(1),
    "junk instead of an entry": edit(3, (_, t) => { t[3] = null; }),
  };
  for (const [name, t] of Object.entries(bad)) ok(!verifyTrail(t).ok, `${name} is caught (${verifyTrail(t).why})`);
  // A forger with a key of their own who gets everything else about the entry right.
  const forger = EvolvingFlower.plant(), stranger = [forger.entry];
  const forgerKey = (() => { const b = forger.exportSecret(); return JSON.parse(b.subarray(4, 4 + b.readUInt32LE(0)).toString()).identity; })();
  const forged = [...trail.slice(0, 6), makeEntry({ previous: trail[5], identity: forgerKey, commit: trail[6].commit, stats: trail[6].stats, time: trail[6].time })];
  ok(/signature is not valid/.test(verifyTrail(forged).why), "an entry signed by someone else is caught");
  ok(verifyTrail(stranger).ok && /is signed by/.test(verifyTrail(stranger, { expectIdentity: f.identity }).why), "someone else's trail is refused when the owner's fingerprint is known");
  ok(verifyTrail(trail.slice(0, 4)).ok && !verifyTrail(trail.slice(0, 4), { expectHead: v.head }).ok, "a trail cut short is caught by someone who saw the newer entry (and only by them)");

  // Nothing secret in the trail
  const secret = f.exportSecret();
  const head = JSON.parse(secret.subarray(4, 4 + secret.readUInt32LE(0)).toString());
  const text = JSON.stringify(trail);
  const open = f.openCheckpoint();
  const leaks = [head.root, head.blind, head.identity.priv, stateDigest(open.state).toString("hex"), ...keys.map((k) => k.toString("hex"))];
  ok(leaks.every((x) => !text.includes(x)), "the trail holds no root, key, blind, private key or bare state hash");

  // Selective opening
  ok(checkOpening(f.entry, open), "the owner can open one checkpoint and an auditor can check it");
  const other = Buffer.from(open.state); other[other.length - 1] ^= 1;
  ok(!checkOpening(f.entry, { ...open, state: other }) && !checkOpening(trail[5], open), "...but not with other genomes, or for another checkpoint");
  f.grow(1);
  ok(refuses(() => f.openCheckpoint(), /has grown/), "...and not once the garden has grown on");
  ok(refuses(() => JSON.stringify(f), /never written out/), "a flower can't be turned into JSON by accident");

  // Clones
  const owner = EvolvingFlower.importSecret(secret), thief = EvolvingFlower.importSecret(secret);
  ok(owner.key("session").equals(thief.key("session")), "a stolen copy has the current key (theft works at that moment)");
  const ot = [...trail, owner.checkpoint()], tt = [...trail, thief.checkpoint()];
  ok(!owner.key("session").equals(thief.key("session")), "...and a different key from the next checkpoint on");
  const cmp = compareTrails(ot, tt);
  ok(verifyTrail(ot).ok && verifyTrail(tt).ok && cmp.relation === "split" && cmp.at === 7, `two copies that both go on give two valid trails that split (at entry ${cmp.at})`);
  ok(compareTrails(ot, trail).relation === "first is ahead" && compareTrails(ot, ot).relation === "same" && compareTrails(ot, stranger).relation === "different flowers", "an older or unrelated trail is not mistaken for a clone");

  // Each source is enough alone
  const zero = Buffer.alloc(32);
  const g1 = EvolvingFlower.importSecret(secret), g2 = EvolvingFlower.importSecret(secret);
  g1.checkpoint({ ticks: 1, tap: zero }); g2.checkpoint({ ticks: 1, tap: zero });
  ok(!g1.key("session").equals(g2.key("session")), "with the tap switched off, evolution alone keeps a copy from following");
  const h = stateDigest(open.state), r = Buffer.from(head.root, "hex");
  ok(!deriveRoot(r, Buffer.alloc(32, 1), h, 7).equals(deriveRoot(r, Buffer.alloc(32, 2), h, 7)), "with the genome known, the tap alone keeps a copy from following");

  const again = EvolvingFlower.importSecret(owner.exportSecret());
  ok(again.key("session").equals(owner.key("session")) && verifyTrail([...ot, again.checkpoint()]).ok, "a saved flower keeps its key and carries its trail on");
}

console.log(failed ? `\n${failed} check(s) FAILED` : "\nall evolving-genome checks passed");
