// KEYflower evolving genome, milestone E2: a flower whose key is its evolution.
//
//   root(0) = HKDF( tap(0) || H(state(0)) )
//   root(n) = HKDF( root(n-1) || tap(n) || H(state(n)) )
//
// HKDF is HKDF-SHA384 and H is SHA-384 (suite v2). state(n) is the whole encoded
// garden: every genome, cell and field value. tap(n) is 32 fresh random bytes that
// are used once and dropped. Both are unknown to anyone who only holds an older
// copy, and either is enough on its own (EVOLUTION-PLAN.md has the estimate).
//
// Old roots are overwritten. HKDF can't be run backwards, so today's flower does
// not give away yesterday's keys.

import { suite as getSuite, hkdf, randomBytes, identityKeypair, fingerprint } from "../src/suite.mjs";
import { plantGarden, growGarden, encodeState, decodeState, gardenStats, secureRng } from "./world.mjs";
import { TRAIL_SUITE, stateDigest, commitTo, makeEntry, entryId } from "./trail.mjs";

export const TICKS_PER_CHECKPOINT = 100;
const MAX_TICKS = 20_000;
const NONE = Buffer.alloc(0);

const S = () => getSuite(TRAIL_SUITE);
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };

export function deriveRoot(previousRoot, tap, stateHash, n) {
  return hkdf(S(), Buffer.concat([previousRoot ?? NONE, tap, stateHash]), u64(n), "evolve/root", 32);
}

export class EvolvingFlower {
  #garden; #root; #identity; #blind; #entry; #genesis; #mark; #label; #recovery; #bonds;

  constructor(parts) {
    ({ garden: this.#garden, root: this.#root, identity: this.#identity, blind: this.#blind, entry: this.#entry, genesis: this.#genesis, mark: this.#mark, label: this.#label, recovery: this.#recovery = null, bonds: this.#bonds = null } = parts);
  }

  static plant({ label = "flower" } = {}) {
    const garden = plantGarden();
    const identity = identityKeypair(S());
    const hash = stateDigest(encodeState(garden));
    const blind = randomBytes(32);
    const entry = makeEntry({ identity, commit: commitTo(blind, hash), stats: gardenStats(garden) });
    const root = deriveRoot(null, randomBytes(32), hash, 0);
    return new EvolvingFlower({ garden, root, identity, blind, entry, genesis: entryId(entry), mark: garden.nextId, label });
  }

  get label() { return this.#label; }
  get n() { return this.#entry.n; }
  get id() { return this.#genesis; }
  get identity() { return fingerprint(S(), this.#identity.pub); }
  get entry() { return this.#entry; } // the newest trail entry, public
  get recovery() { return this.#recovery; } // public half of the recovery kit's lock, or null (E4)
  set recovery(r) { this.#recovery = r; }
  get bonds() { return this.#bonds; } // SECRET: friends and their sessions, or null (E5, bonds.mjs)
  set bonds(b) { this.#bonds = b; }
  // For the recovery kit, which the flower signs: never handed further.
  withIdentity(use) { return use(this.#identity); }
  get stats() { return gardenStats(this.#garden); }

  portrait(draw) { return draw(this.#garden); }

  // Let the garden live. Keys don't change until the next checkpoint.
  grow(ticks) { growGarden(this.#garden, ticks); return this; }

  // Evolve, then move the key on. Returns the new public trail entry. `tap` is for
  // tests only: it is how they show that the genome is enough by itself.
  checkpoint({ ticks = TICKS_PER_CHECKPOINT, tap = randomBytes(32) } = {}) {
    if (!Number.isInteger(ticks) || ticks < 1) throw new Error("a checkpoint needs at least one tick");
    this.grow(ticks);
    // The estimate behind the key needs one genome that is new since last time: a
    // newborn, or a founder that arrived after a die-off.
    for (let extra = 0; !this.#garden.particles.some((p) => p.id >= this.#mark); extra++) {
      if (extra >= MAX_TICKS) throw new Error("no cell was born since the last checkpoint, so the key can't move on yet");
      this.grow(1);
    }
    const state = encodeState(this.#garden);
    const hash = stateDigest(state);
    const blind = randomBytes(32);
    const entry = makeEntry({ previous: this.#entry, identity: this.#identity, commit: commitTo(blind, hash), stats: gardenStats(this.#garden) });
    const root = deriveRoot(this.#root, tap, hash, entry.n);
    this.#root.fill(0); this.#blind.fill(0); hash.fill(0); state.fill(0);
    this.#garden.rng.flush();
    this.#root = root; this.#blind = blind; this.#entry = entry; this.#mark = this.#garden.nextId;
    return entry;
  }

  // A key for this checkpoint and one purpose. Other purposes and other
  // checkpoints give unrelated keys.
  key(purpose, len = 32) {
    if (typeof purpose !== "string" || !/^[a-z0-9-]{1,64}$/.test(purpose)) throw new Error("a key purpose is 1 to 64 of a-z, 0-9 and -");
    return hkdf(S(), this.#root, u64(this.n), `evolve/key/${purpose}`, len);
  }

  // Show an auditor the garden behind the NEWEST trail entry. This gives away
  // those genomes, but no key: the root also needs the tap and the root before it.
  // Only works straight after a checkpoint, before the garden grows on.
  openCheckpoint() {
    const state = encodeState(this.#garden);
    if (commitTo(this.#blind, stateDigest(state)) !== this.#entry.commit) throw new Error("the garden has grown since the checkpoint; make a new one to open it");
    return { n: this.n, blind: this.#blind.toString("hex"), state };
  }

  // SECRET. Everything needed to go on. Whoever has this has the flower.
  exportSecret() {
    const head = Buffer.from(JSON.stringify({
      label: this.#label, root: this.#root.toString("hex"), blind: this.#blind.toString("hex"),
      identity: this.#identity, entry: this.#entry, genesis: this.#genesis, mark: this.#mark, recovery: this.#recovery, bonds: this.#bonds,
    }), "utf8");
    const len = Buffer.alloc(4); len.writeUInt32LE(head.length);
    return Buffer.concat([len, head, encodeState(this.#garden)]);
  }

  static importSecret(buf) {
    const len = buf.length >= 4 ? buf.readUInt32LE(0) : Infinity;
    if (4 + len > buf.length) throw new Error("not a valid evolving flower");
    let h;
    try { h = JSON.parse(buf.subarray(4, 4 + len).toString("utf8")); } catch { throw new Error("not a valid evolving flower"); }
    const root = Buffer.from(h.root, "hex"), blind = Buffer.from(h.blind, "hex");
    if (root.length !== 32 || blind.length !== 32) throw new Error("not a valid evolving flower");
    return new EvolvingFlower({ garden: decodeState(buf.subarray(4 + len), { rng: secureRng() }), root, blind, identity: h.identity, entry: h.entry, genesis: h.genesis, mark: h.mark, label: h.label, recovery: h.recovery ?? null, bonds: h.bonds ?? null });
  }

  // Best effort: JavaScript can't promise that no copy is left in memory.
  wipe() {
    this.#root.fill(0); this.#blind.fill(0);
    this.#garden = null; this.#bonds = null; this.#identity = { pub: this.#identity.pub, priv: null };
  }

  toJSON() { throw new Error("an evolving flower is never written out as JSON; use the store"); }
}
