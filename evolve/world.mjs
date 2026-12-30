// KEYflower evolving genome, milestone E1: a population that really evolves.
//
// The galapa-git simulation (src/world.js, unchanged) run as a flower's garden:
// a population of genomes competes for energy, and the ones that manage it well
// leave more offspring. Three things differ from src/world.js on its own:
//
//   1. THERE IS NO SEED. src/rng.js expands a 32-bit seed, so whoever has the
//      seed can replay the whole history. Here every random draw (mutations,
//      drifting light, birthplaces) comes from the operating system's secure
//      generator. The path cannot be replayed, not even by its owner, so the
//      state itself has to be saved.
//   2. THE STATE IS SAVED EXACTLY, byte for byte, so evolution goes on where it
//      stopped. (keyflower.mjs restarts its mutation stream on every load.)
//   3. CELLS DIE AT RANDOM (HAZARD below), so evolution never freezes.
//
// The encoded state is SECRET: from E2 on, keys are derived from it.

import { Field } from "../src/field.js";
import { World, DEFAULT_CFG } from "../src/world.js";
import { inputSize, N_OUT } from "../src/genome.js";
import { randomBytes, canonical } from "../src/suite.mjs";

// A garden small enough to save at every checkpoint. EVOLUTION-PLAN.md has the
// measurements behind these numbers.
export const GARDEN_CFG = Object.freeze({
  ...DEFAULT_CFG,
  W: 48, H: 48, numSources: 2, sourceSigma: 5,
  initPop: 60, maxPop: 120,
  seed: 0, // unused: a garden has no seed
});

// Below this many living cells, new founders with fresh random genomes arrive.
// It keeps a run of bad luck from ending the flower.
export const MIN_POP = 8;

// Blind mortality: each tick every cell has this chance of dying, whatever its
// genome. The galapa-git simulation has no old age, so a full garden can freeze:
// nothing dies, so nothing is born. Random deaths keep room opening up. Who fills
// it is still decided only by the energy economy; nothing here scores a genome.
export const HAZARD = 1 / 400;

// Uniform and Gaussian draws straight from the CSPRNG, with the interface of
// src/rng.js. `flush()` forgets drawn-ahead bytes, so a copy of the memory taken
// before a checkpoint says nothing about the draws after it.
export function secureRng() {
  const POOL = 8192;
  let pool = null, at = POOL, spare = null;
  const next = () => {
    if (at + 8 > POOL) { pool = randomBytes(POOL); at = 0; }
    const hi = pool.readUInt32LE(at) >>> 5, lo = pool.readUInt32LE(at + 4) >>> 6;
    pool.fill(0, at, at + 8);
    at += 8;
    return (hi * 67108864 + lo) / 9007199254740992; // 53 random bits in [0, 1)
  };
  const gauss = (mean = 0, std = 1) => {
    if (spare !== null) { const v = spare; spare = null; return mean + std * v; }
    let u, v, s;
    do { u = next() * 2 - 1; v = next() * 2 - 1; s = u * u + v * v; } while (s >= 1 || s === 0);
    const m = Math.sqrt((-2 * Math.log(s)) / s);
    spare = v * m;
    return mean + std * (u * m);
  };
  const flush = () => { pool?.fill(0); at = POOL; spare = null; };
  return { next, gauss, int: (n) => Math.floor(next() * n), flush };
}

function emptyWorld(cfg, rng) {
  const w = new World({ ...cfg, initPop: 0 });
  w.cfg = { ...cfg };
  w.rng = rng;
  w.field = new Field(cfg.W, cfg.H, cfg.channels, rng, w.cfg);
  return w;
}

// A new garden with random founders. `rng` is for tests only.
export function plantGarden({ cfg = GARDEN_CFG, rng = secureRng() } = {}) {
  const w = emptyWorld(cfg, rng);
  for (let i = 0; i < cfg.initPop; i++) w.particles.push(w.spawnRandom());
  return w;
}

export function growGarden(world, ticks, { hazard = HAZARD } = {}) {
  for (let i = 0; i < ticks; i++) {
    for (const p of world.particles) if (world.rng.next() < hazard) p.energy = 0; // reaped by step()
    world.step();
    while (world.particles.length < MIN_POP) world.particles.push(world.spawnRandom());
  }
  return world;
}

// --- exact binary state ---------------------------------------------------------
//
//   "KFEG" | u8 version | u32 cfg length | cfg (canonical JSON) | world | field | cells
//
// Little-endian throughout. Everything step() reads next time is here; scratch
// buffers that step() overwrites before reading are not.

const MAGIC = Buffer.from("KFEG");
const VERSION = 1;
const CELL_F64 = ["x", "y", "vx", "vy", "ax", "ay", "energy", "age", "gained", "spent", "signal", "_share", "_bud"];
const CELL_INT = ["id", "lineage", "organismId"];
const GENE_ARRAYS = ["Wxh", "Whh", "bh", "Woh", "bo", "chemGain"];
const SOURCE_F64 = ["x", "y", "vx", "vy", "sigma", "strength", "life"];
const LIMITS = { cfgBytes: 8192, side: 256, channels: 64, hidden: 256, pop: 5000, sources: 64 };

const geneLengths = (C, H) => {
  const I = inputSize(C);
  return { Wxh: H * I, Whh: H * H, bh: H, Woh: N_OUT * H, bo: N_OUT, chemGain: C };
};

export function encodeState(world) {
  const { cfg, field } = world;
  const cfgBytes = Buffer.from(canonical(cfg), "utf8");
  const lens = geneLengths(cfg.channels, cfg.hidden);
  const genes = GENE_ARRAYS.reduce((n, k) => n + lens[k], 0);
  const cellBytes = 8 * (CELL_INT.length + CELL_F64.length + 3) + 4 * (genes + cfg.hidden);
  const size = 4 + 1 + 4 + cfgBytes.length + 8 * 5
    + 8 + 4 + field.sources.length * 8 * SOURCE_F64.length + 4 * field.data.length
    + 4 + world.particles.length * cellBytes;
  const out = Buffer.alloc(size);
  let o = MAGIC.copy(out, 0);
  o = out.writeUInt8(VERSION, o);
  o = out.writeUInt32LE(cfgBytes.length, o);
  o += cfgBytes.copy(out, o);
  const f64 = (v) => {
    if (!Number.isFinite(v)) throw new Error("garden state holds a number that is not finite");
    o = out.writeDoubleLE(v, o);
  };
  const f32s = (a, n) => {
    if (a.length !== n) throw new Error("garden state has an array of the wrong size");
    for (let i = 0; i < n; i++) {
      if (!Number.isFinite(a[i])) throw new Error("garden state holds a number that is not finite");
      o = out.writeFloatLE(a[i], o);
    }
  };
  for (const k of ["tick", "births", "deaths", "nextId", "nextLineage"]) f64(world[k]);
  f64(field.t);
  o = out.writeUInt32LE(field.sources.length, o);
  for (const s of field.sources) for (const k of SOURCE_F64) f64(s[k]);
  f32s(field.data, cfg.W * cfg.H * cfg.channels);
  o = out.writeUInt32LE(world.particles.length, o);
  for (const p of world.particles) {
    for (const k of CELL_INT) f64(p[k]);
    for (const k of CELL_F64) f64(p[k]);
    f64(p.genome.writeChannel); f64(p.genome.hue); f64(p.genome.mutationRate);
    f32s(p.h, cfg.hidden);
    for (const k of GENE_ARRAYS) f32s(p.genome[k], lens[k]);
  }
  if (o !== size) throw new Error("garden state size mismatch");
  return out;
}

export function decodeState(buf, { rng = secureRng() } = {}) {
  let o = 0;
  const bad = (why) => { throw new Error(`not a valid garden state: ${why}`); };
  const need = (n) => { if (o + n > buf.length) bad("it is cut short"); };
  const u32 = () => { need(4); const v = buf.readUInt32LE(o); o += 4; return v; };
  const f64 = () => { need(8); const v = buf.readDoubleLE(o); o += 8; if (!Number.isFinite(v)) bad("a number is not finite"); return v; };
  const int = (max = Number.MAX_SAFE_INTEGER) => { const v = f64(); if (!Number.isSafeInteger(v) || v < 0 || v > max) bad("a count is out of range"); return v; };
  const f32s = (n) => {
    need(4 * n);
    const a = new Float32Array(n);
    for (let i = 0; i < n; i++) { a[i] = buf.readFloatLE(o); o += 4; if (!Number.isFinite(a[i])) bad("a number is not finite"); }
    return a;
  };

  need(9);
  if (!buf.subarray(0, 4).equals(MAGIC)) bad("wrong file type");
  if (buf[4] !== VERSION) bad(`version ${buf[4]} is not supported`);
  o = 5;
  const cfgLen = u32();
  if (cfgLen > LIMITS.cfgBytes) bad("settings are too long");
  need(cfgLen);
  let cfg;
  try { cfg = JSON.parse(buf.subarray(o, o + cfgLen).toString("utf8")); } catch { bad("settings are unreadable"); }
  o += cfgLen;
  if (!cfg || typeof cfg !== "object") bad("settings are unreadable");
  if (Object.keys(cfg).sort().join() !== Object.keys(DEFAULT_CFG).sort().join()) bad("settings do not match this version");
  for (const k of Object.keys(DEFAULT_CFG)) if (typeof cfg[k] !== typeof DEFAULT_CFG[k]) bad(`setting ${k} has the wrong type`);
  const inRange = (k, max) => { if (!Number.isInteger(cfg[k]) || cfg[k] < 1 || cfg[k] > max) bad(`setting ${k} is out of range`); };
  inRange("W", LIMITS.side); inRange("H", LIMITS.side); inRange("channels", LIMITS.channels);
  inRange("hidden", LIMITS.hidden); inRange("maxPop", LIMITS.pop);

  const w = emptyWorld({ ...cfg, numSources: 0 }, rng);
  w.cfg.numSources = cfg.numSources;
  for (const k of ["tick", "births", "deaths", "nextId", "nextLineage"]) w[k] = int();
  w.field.t = int();
  const nSources = u32();
  if (nSources !== cfg.numSources || nSources > LIMITS.sources) bad("wrong number of light sources");
  w.field.sources = Array.from({ length: nSources }, () => Object.fromEntries(SOURCE_F64.map((k) => [k, f64()])));
  w.field.data = f32s(cfg.W * cfg.H * cfg.channels);
  const pop = u32();
  if (pop > LIMITS.pop) bad("too many cells");
  const lens = geneLengths(cfg.channels, cfg.hidden);
  for (let i = 0; i < pop; i++) {
    const p = {};
    for (const k of CELL_INT) p[k] = int();
    for (const k of CELL_F64) p[k] = f64();
    if (p.x < 0 || p.x > cfg.W || p.y < 0 || p.y > cfg.H) bad("a cell is outside the garden");
    const genome = { channels: cfg.channels, input: inputSize(cfg.channels), hidden: cfg.hidden, output: N_OUT };
    genome.writeChannel = int(cfg.channels - 1); genome.hue = f64(); genome.mutationRate = f64();
    p.h = f32s(cfg.hidden);
    p.hNext = new Float32Array(cfg.hidden);
    for (const k of GENE_ARRAYS) genome[k] = f32s(lens[k]);
    p.genome = genome;
    w.particles.push(p);
  }
  if (o !== buf.length) bad("there are extra bytes at the end");
  return w;
}

// What may be told about a garden in public: counts, never genomes.
export function gardenStats(world) {
  const lineages = new Set(world.particles.map((p) => p.lineage));
  return { tick: world.tick, births: world.births, deaths: world.deaths, founders: world.nextLineage - 1, population: world.particles.length, lineages: lineages.size };
}
