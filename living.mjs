// KEYflower — the LIVING flower (milestone L1 of the living-flower plan).
//
//   node living.mjs      # watch a living flower tick, then run its self-test
//
// Inspired by galapa-git, where an island evolves continuously in a Web Worker.
// A living flower does the same: it stays in memory and grows on a timer. Every
// tick it mutates its genome AND folds a fresh CSPRNG tap into its root key with
// HKDF-SHA384 (suite v2, CNSA 2.0). Each tick is an EPOCH with its own keys.
//
// What this buys (stated precisely, see CRYPTO.md / the living-flower plan):
//   • A stolen snapshot goes STALE. Whoever copies the flower at epoch E holds
//     epoch E's keys, but from the next tick on they can't follow it: the tap
//     they never saw is now in the root. (Forward progress / post-compromise
//     security for a single flower.)
//   • Earlier epochs stay sealed: HKDF is one-way (forward secrecy).
// What it does NOT buy:
//   • Unclonability. Constant change shortens how long a copy is useful; it
//     doesn't stop the copy. Only hardware (milestone L4) does that.
//   • Secrecy from speed or mutation. Those come from the seed, so anyone with
//     the state replays them exactly. They give the flower its life and looks.
//
// The living root is never written anywhere: there is no save method, and
// JSON serialization throws. Files belong under a separate stable storage key
// (milestone L2), because a ticking root would lock out every older file.

import { EventEmitter } from "node:events";
import { grow, identityFingerprint } from "./keyflower.mjs";
import { makeRng } from "./src/rng.js";
import { serializeGenome } from "./src/checkpoint.js";
import { suite as getSuite, hkdf, randomBytes, signWire } from "./src/suite.mjs";

const TAP_BYTES = 32;

const epochSalt = (epoch) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(epoch));
  return b;
};

export class LivingFlower extends EventEmitter {
  #flower;
  #timer = null;
  #alive = true;

  // `flower` is taken over by the living flower (callers should drop their
  // reference). Only CNSA 2.0 suites can live.
  constructor(flower, { intervalMs = 10_000 } = {}) {
    super();
    const s = getSuite(flower.suite);
    if (!s.cnsa2) throw new Error(`only CNSA 2.0 flowers can live (this one is suite v${s.id}; kf migrate first)`);
    if (!(intervalMs >= 10)) throw new Error("tick interval must be at least 10 ms");
    this.#flower = flower;
    this.intervalMs = intervalMs;
  }

  get epoch() { return this.#flower.generation; }
  get label() { return this.#flower.label; }
  get alive() { return this.#alive; }
  get identity() { return identityFingerprint(this.#flower); }
  get suite() { return this.#flower.suite; }
  get identityPub() { return this.#flower.identity?.pub ?? null; }

  // Sign with this flower's ML-DSA-87 identity (used to sign migrants, L3).
  signAsIdentity(message) {
    this.#need();
    if (!this.#flower.identity?.priv) throw new Error("this flower has no identity key");
    return signWire(getSuite(this.#flower.suite), this.#flower.identity.priv, message);
  }

  #need() { if (!this.#alive) throw new Error("this living flower has been stopped and its keys wiped"); }

  // One generation: genome mutates (looks, lineage) and a fresh 32-byte CSPRNG
  // tap is folded into the root via HKDF-SHA384 (the actual security).
  // `extra` lets a migration fold in a secret shared with the peer (L3) — the
  // galapa-git "migrant entering the dish", as key material instead of DNA.
  tick(extra = null) {
    this.#need();
    const tap = extra ? Buffer.concat([randomBytes(TAP_BYTES), Buffer.from(extra)]) : randomBytes(TAP_BYTES);
    grow(this.#flower, [tap], 1);
    const e = { epoch: this.epoch, view: this.view() };
    this.emit("tick", e);
    return e;
  }

  // Run on a timer, like a galapa-git island. The timer is unref'd so a living
  // flower never keeps a process alive on its own.
  start() {
    this.#need();
    if (!this.#timer) {
      this.#timer = setInterval(() => { try { this.tick(); } catch (err) { this.emit("error", err); } }, this.intervalMs);
      this.#timer.unref?.();
    }
    return this;
  }

  // Stop ticking and wipe the root key. JavaScript can't guarantee no copies
  // remain in memory (the runtime may hold some); this is best effort, and
  // hardware-held keys (milestone L4) are the real fix.
  stop() {
    if (this.#timer) { clearInterval(this.#timer); this.#timer = null; }
    if (this.#alive) {
      this.#flower.rootKey.fill(0);
      if (this.#flower.identity) this.#flower.identity = { pub: this.#flower.identity.pub, priv: null };
      this.#flower.storage = null; // files are the storage keyring's job (storage.mjs), not the living flower's
      this.#alive = false;
      this.emit("stop");
    }
  }

  // A key for this epoch and purpose (e.g. "session", "auth"). Distinct
  // purposes and epochs give independent keys; none reveals the root.
  epochKey(purpose = "session", len = 32) {
    this.#need();
    const s = getSuite(this.#flower.suite);
    return hkdf(s, this.#flower.rootKey, epochSalt(this.epoch), `living/epoch/${purpose}`, len);
  }

  // A public tag of the current state, for drawing the flower (milestone L5).
  // It's an HKDF output under its own label, so showing it reveals nothing
  // about the root or any epoch key.
  view() {
    this.#need();
    return this.epochKey("view", 16).toString("hex");
  }

  // Simulates a thief copying the live state (memory dump, debugger, core
  // file). For tests and demos only; a real attacker doesn't ask politely.
  stealSnapshotForTest() {
    this.#need();
    const f = this.#flower;
    // The thief gets their OWN mutation RNG (the seeded RNG keeps its state in a
    // closure and can't be copied here), so their growth can't disturb the
    // owner's stream. A real memory dump would carry the exact RNG state too;
    // demo 3 shows the genome then replays exactly — it carries no secret.
    return {
      ...f,
      rng: makeRng(f.seed ^ 0x7417),
      rootKey: Buffer.from(f.rootKey),
      genome: { ...f.genome, Wxh: f.genome.Wxh.slice(), Whh: f.genome.Whh.slice(), bh: f.genome.bh.slice(), Woh: f.genome.Woh.slice(), bo: f.genome.bo.slice(), chemGain: f.genome.chemGain.slice() },
      identity: f.identity && { ...f.identity },
    };
  }

  toJSON() { throw new Error("a living flower is never serialized; seal data under the storage key instead"); }
}

// The same epoch-key derivation, applied to a stolen snapshot, so tests can
// show exactly what a thief can and can't compute.
export function snapshotEpochKey(snapshot, purpose = "session", len = 32) {
  return hkdf(getSuite(snapshot.suite), snapshot.rootKey, epochSalt(snapshot.generation), `living/epoch/${purpose}`, len);
}

// ---------------------------------------------------------------------------
// demo + self-test
// ---------------------------------------------------------------------------

async function demo() {
  const { plant } = await import("./keyflower.mjs");
  const ok = (c, m) => { console.log(`  ${c ? "✓" : "✗"} ${m}`); if (!c) process.exitCode = 1; };
  const tries = (fn) => { try { return fn(); } catch { return null; } };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  console.log("KEYflower living flower — demonstration\n");

  // 1. It lives: a timer ticks it, each tick is a new epoch with new keys.
  console.log("1. A living flower ticks on its own (like a galapa-git island)");
  const lf = new LivingFlower(plant({ label: "living" }), { intervalMs: 20 });
  const seen = [];
  lf.on("tick", (e) => seen.push(e));
  lf.start();
  await sleep(150);
  ok(seen.length >= 3, `ticked ${seen.length} times in 150 ms on a 20 ms timer`);
  ok(new Set(seen.map((e) => e.view)).size === seen.length, "every epoch shows a different view tag");
  for (const e of seen.slice(0, 3)) console.log(`     epoch ${e.epoch}  view ${e.view}`);
  lf.stop();

  // 2. Stolen snapshot: valid at the moment of theft, stale one tick later.
  console.log("\n2. A stolen copy goes stale at the next tick");
  const owner = new LivingFlower(plant({ label: "owner" }));
  for (let i = 0; i < 5; i++) owner.tick();
  const stolen = owner.stealSnapshotForTest();
  ok(snapshotEpochKey(stolen).equals(owner.epochKey()), "at the moment of theft the copy holds the current epoch key (honest: theft works)");
  owner.tick();
  grow(stolen, [randomBytes(TAP_BYTES)], 1); // the thief grows their copy too
  ok(stolen.generation === owner.epoch, "the thief's copy is at the same epoch number...");
  ok(!snapshotEpochKey(stolen).equals(owner.epochKey()), "...but can't derive the owner's new epoch key (it never saw the tap)");

  // 3. Seed replay: same seed, same speed and mutation, no taps → no keys.
  console.log("\n3. Replaying the seed reproduces the genome, not the keys");
  const seed = 0x5eed;
  const a = new LivingFlower(plant({ label: "a", seed }));
  const replay = plant({ label: "replay", seed });
  for (let i = 0; i < 10; i++) { a.tick(); grow(replay, [randomBytes(TAP_BYTES)], 1); }
  const same = (x, y) => JSON.stringify(serializeGenome(x)) === JSON.stringify(serializeGenome(y));
  ok(same(a.stealSnapshotForTest().genome, replay.genome), "after 10 ticks the replayed genome matches EXACTLY (speed and mutation hide nothing)");
  ok(!snapshotEpochKey(replay).equals(a.epochKey()), "...yet the replay's epoch key is different (only the taps carry secrecy)");

  // 4. Keys per purpose and per epoch are independent.
  console.log("\n4. Epoch keys are separated by purpose and epoch");
  const k1 = owner.epochKey("session"), k2 = owner.epochKey("auth");
  ok(!k1.equals(k2), "different purposes → different keys");
  ok(owner.view() !== k1.subarray(0, 16).toString("hex"), "the public view tag is not a slice of any key");

  // 5. Never persisted; stop wipes.
  console.log("\n5. The living root is never serialized, and stop() wipes it");
  ok(tries(() => JSON.stringify(owner)) === null, "JSON.stringify(livingFlower) throws");
  owner.stop();
  ok(tries(() => owner.epochKey()) === null && !owner.alive, "after stop() no keys can be derived");

  // 6. Only CNSA 2.0 flowers can live.
  console.log("\n6. Only CNSA 2.0 (suite v2) flowers can live");
  ok(tries(() => new LivingFlower(plant({ suite: 2 }))) !== null, "a v2 flower can live");
  if (!(await import("./src/suite.mjs")).cnsaOnly()) {
    ok(tries(() => new LivingFlower(plant({ suite: 1 }))) === null, "a v1 flower is refused (kf migrate first)");
  }

  console.log(`\nDone.${process.exitCode ? " (some checks FAILED)" : " all checks passed."}`);
}

if (import.meta.url === `file://${process.argv[1]}`) demo();
