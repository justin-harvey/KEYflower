// KEYflower evolving genome, milestone E3: an evolving flower on disk.
//
//   <dir>/flower.kfe      the flower, sealed with your passphrase      SECRET
//   <dir>/locker-<n>.json file keys, sealed with the key of checkpoint n
//   <dir>/trail.jsonl     the signed trail, one entry per line         public
//   <dir>/recovery.kfr    the recovery kit, if there is one (recovery.mjs)
//   <dir>/lock            held while a program has the flower open
//
// CRASH SAFETY. A checkpoint replaces the only key that opens the locker, so the
// order of writes matters. Each one reaches the disk before the next starts:
//   1. locker n+1   (new file; locker n is still there)
//   2. flower n+1   (one atomic rename: this is the moment it moves on)
//   3. trail        (the entry is inside the flower as well, so it can be re-added)
//   4. recovery kit (made again on the next open if this step is missed)
//   5. delete locker n
// Whatever step it stops at, the flower on disk has a locker that it can open.

import { openSync, writeSync, fsyncSync, closeSync, renameSync, unlinkSync, mkdirSync, readFileSync, readdirSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { suite as getSuite, seal, open, stretch, randomBytes } from "../src/suite.mjs";
import { TRAIL_SUITE, verifyTrail, entryId } from "./trail.mjs";
import { EvolvingFlower } from "./flower.mjs";
import { setUpRecovery, sealKit, openKit } from "./recovery.mjs";
import { sealFile, openFile, readFileHeader, sealLocker, openLocker } from "./files.mjs";

const S = () => getSuite(TRAIL_SUITE);
const MAGIC = Buffer.from("KFEF\x01", "latin1");
const MAX_ITERATIONS = 20_000_000;
const SALT = 32, NONCE = 12, TAG = 16;
const HEAD = MAGIC.length + 4 + SALT + NONCE;

let seq = 0;
function writeAll(fd, data) { const b = Buffer.from(data); for (let o = 0; o < b.length;) o += writeSync(fd, b, o); }

// Replaceable so the tests can stop a write at any step.
export const diskIo = {
  write(file, data) { // atomic, and on the disk when it returns
    const tmp = `${file}.tmp-${process.pid}-${++seq}`;
    try {
      const fd = openSync(tmp, "wx", 0o600);
      try { writeAll(fd, data); fsyncSync(fd); } finally { closeSync(fd); }
      renameSync(tmp, file);
    } catch (e) { try { unlinkSync(tmp); } catch {} throw e; }
    try { const d = openSync(dirname(file), "r"); try { fsyncSync(d); } finally { closeSync(d); } } catch {} // not possible on Windows
  },
  append(file, data) {
    const fd = openSync(file, "a", 0o600);
    try { writeAll(fd, data); fsyncSync(fd); } finally { closeSync(fd); }
  },
  remove(file) { try { unlinkSync(file); } catch (e) { if (e.code !== "ENOENT") throw e; } },
};

function sealFlower({ key, salt, iterations }, secret) {
  const iter = Buffer.alloc(4); iter.writeUInt32LE(iterations);
  const nonce = randomBytes(NONCE);
  const head = Buffer.concat([MAGIC, iter, salt, nonce]);
  const { ciphertext, tag } = seal(S(), key, nonce, secret, head);
  return Buffer.concat([head, tag, ciphertext]);
}

const wrapKey = (passphrase, salt, iterations) => ({ key: stretch(S(), passphrase, salt, { ...S().stretch, iterations }), salt, iterations });

function unsealFlower(buf, passphrase) {
  if (buf.length < HEAD + TAG || !buf.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error("this is not an evolving flower");
  const iterations = buf.readUInt32LE(MAGIC.length);
  if (iterations < 100_000 || iterations > MAX_ITERATIONS) throw new Error("this flower's passphrase settings are out of range");
  const at = MAGIC.length + 4;
  const wrap = wrapKey(passphrase, Buffer.from(buf.subarray(at, at + SALT)), iterations);
  try {
    return { wrap, secret: open(S(), wrap.key, buf.subarray(at + SALT, HEAD), buf.subarray(HEAD + TAG), buf.subarray(HEAD, HEAD + TAG), buf.subarray(0, HEAD)) };
  } catch { throw new Error("wrong passphrase, or the flower file is damaged"); }
}

// Two programs moving one flower on would split its trail and lose a locker.
function takeLock(dir) {
  const file = join(dir, "lock");
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = openSync(file, "wx", 0o600);
      try { writeAll(fd, String(process.pid)); } finally { closeSync(fd); }
      return () => { try { unlinkSync(file); } catch {} };
    } catch (e) {
      if (e.code !== "EEXIST") throw e;
      let pid = NaN, alive = true;
      try { pid = Number(readFileSync(file, "utf8")); } catch { continue; }
      if (Number.isInteger(pid) && pid > 0) try { process.kill(pid, 0); } catch (k) { alive = k.code !== "ESRCH"; }
      if (alive) throw new Error(`this flower is already open in another program (process ${pid}). If that is not so, delete ${file}`);
      try { unlinkSync(file); } catch {}
    }
  }
  throw new Error("could not lock the flower");
}

// A line cut off by a crash is dropped; the flower holds its own newest entry.
function readTrail(file) {
  const text = existsSync(file) ? readFileSync(file, "utf8") : "";
  const lines = text.split("\n");
  const torn = lines.pop() !== "";
  let entries;
  try { entries = lines.map((l) => JSON.parse(l)); } catch { entries = null; }
  return { entries, torn };
}

function checkPassphrase(p) { if (typeof p !== "string" || p === "") throw new Error("a flower needs a passphrase"); }

const line = (e) => JSON.stringify(e) + "\n";

export class EvolvingStore {
  #dir; #flower; #files; #wrap; #release; #io; #stopped = null; #trailProblem = null;

  constructor(parts) { ({ dir: this.#dir, flower: this.#flower, files: this.#files, wrap: this.#wrap, release: this.#release, io: this.#io } = parts); }

  static create(dir, passphrase, { label, io = diskIo } = {}) {
    checkPassphrase(passphrase);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const release = takeLock(dir);
    try {
      if (existsSync(join(dir, "flower.kfe"))) throw new Error(`there is already a flower in ${dir}`);
      const flower = EvolvingFlower.plant({ label });
      const wrap = wrapKey(passphrase, randomBytes(SALT), S().stretch.iterations);
      const store = new EvolvingStore({ dir, flower, files: {}, wrap, release, io });
      store.#writeLocker();
      io.write(store.trailFile, line(flower.entry));
      store.#writeFlower(); // last: without it there is no flower here yet
      return store;
    } catch (e) { release(); throw e; }
  }

  static open(dir, passphrase, { io = diskIo } = {}) {
    if (!existsSync(join(dir, "flower.kfe"))) throw new Error(`there is no evolving flower in ${dir}`);
    const release = takeLock(dir);
    try {
      const { wrap, secret } = unsealFlower(readFileSync(join(dir, "flower.kfe")), passphrase);
      const flower = EvolvingFlower.importSecret(secret);
      secret.fill(0);
      const store = new EvolvingStore({ dir, flower, files: null, wrap, release, io });
      store.#checkTrail();
      const file = store.#lockerFile(flower.n);
      if (!existsSync(file)) throw new Error(`the locker for checkpoint ${flower.n} is missing${store.#trailProblem ? `; ${store.#trailProblem}` : ""}`);
      store.#files = openLocker(flower.id, flower.n, flower.key("files"), readFileSync(file, "utf8"));
      // Only OLDER lockers are leftovers. A newer one may mean that flower.kfe is an
      // old copy, and deleting it would lose files for good.
      for (const f of readdirSync(dir)) {
        const m = /^locker-(\d+)\.json$/.exec(f);
        if ((m && Number(m[1]) < flower.n) || /^(flower\.kfe|trail\.jsonl|recovery\.kfr|locker-\d+\.json)\.tmp-/.test(f)) io.remove(join(dir, f));
      }
      // Never from an old copy: its kit would replace a newer one.
      if (!store.#trailProblem) store.#writeKit();
      return store;
    } catch (e) { release(); throw e; }
  }

  // Bring a flower back from its recovery kit, into a new folder. `trail` is the
  // text of its trail.jsonl if that still exists; without it the trail starts at the
  // kit's checkpoint. Adds `newer`: how many entries of that trail came after the kit.
  static recover(kit, { pictureKey, code, recoveryPassphrase, dir, passphrase, trail = null, io = diskIo }) {
    checkPassphrase(passphrase);
    const k = openKit(kit, { pictureKey, code, passphrase: recoveryPassphrase });
    const flower = EvolvingFlower.importSecret(k.secret);
    k.secret.fill(0);
    if (flower.id !== k.flower || flower.n !== k.n || flower.withIdentity((i) => i.pub) !== k.identity) throw new Error("this recovery kit is damaged");
    let entries = [flower.entry], newer = 0;
    if (trail != null) {
      let all;
      try { all = trail.split("\n").filter(Boolean).map((l) => JSON.parse(l)); } catch { throw new Error("the trail can't be read"); }
      const v = verifyTrail(all, { expectIdentity: flower.identity, identity: k.identity });
      if (!v.ok) throw new Error(`the trail is not valid: ${v.why}`);
      const upTo = all.filter((e) => e.n <= flower.n);
      if (!upTo.length || entryId(upTo.at(-1)) !== entryId(flower.entry)) throw new Error("this trail does not lead to this kit");
      entries = upTo; newer = all.length - upTo.length;
    }
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const release = takeLock(dir);
    try {
      if (existsSync(join(dir, "flower.kfe"))) throw new Error(`there is already a flower in ${dir}`);
      const wrap = wrapKey(passphrase, randomBytes(SALT), S().stretch.iterations);
      const store = new EvolvingStore({ dir, flower, files: k.files, wrap, release, io });
      store.#writeLocker();
      io.write(store.trailFile, entries.map(line).join(""));
      store.#writeFlower();
      store.#writeKit();
      return { store, newer };
    } catch (e) { release(); throw e; }
  }

  get trailFile() { return join(this.#dir, "trail.jsonl"); }
  get flower() { return { id: this.#flower.id, n: this.#flower.n, label: this.#flower.label, identity: this.#flower.identity, stats: this.#flower.stats, files: Object.keys(this.#files).length, recovery: this.#flower.recovery?.picture ?? null }; }
  get trail() { return readTrail(this.trailFile).entries; }
  get trailProblem() { return this.#trailProblem; } // null when all is well
  #lockerFile(n) { return join(this.#dir, `locker-${n}.json`); }
  #writeLocker() { this.#io.write(this.#lockerFile(this.#flower.n), sealLocker(this.#flower.id, this.#flower.n, this.#flower.key("files"), this.#files)); }
  #writeFlower() { const secret = this.#flower.exportSecret(); try { this.#io.write(join(this.#dir, "flower.kfe"), sealFlower(this.#wrap, secret)); } finally { secret.fill(0); } }

  get kitFile() { return join(this.#dir, "recovery.kfr"); }
  #writeKit() {
    const recovery = this.#flower.recovery;
    if (!recovery) return;
    const secret = this.#flower.exportSecret();
    try {
      this.#io.write(this.kitFile, this.#flower.withIdentity((identity) => sealKit({ recovery, flower: this.#flower.id, identity, n: this.#flower.n, secret, files: this.#files })));
    } finally { secret.fill(0); }
  }

  #checkTrail() {
    const { entries, torn } = readTrail(this.trailFile);
    const mine = this.#flower.entry;
    const problem = (why) => { this.#trailProblem = why; };
    if (!entries) return problem("trail.jsonl can't be read");
    let fixed = entries;
    if (entries.length && entries.at(-1)?.n === mine.n - 1) fixed = [...entries, mine]; // stopped between steps 2 and 3
    const v = verifyTrail(fixed, { expectIdentity: this.#flower.identity, identity: this.#flower.withIdentity((i) => i.pub) });
    if (!v.ok) return problem(`trail.jsonl is not valid: ${v.why}`);
    if (v.from === 0 && v.flower !== this.#flower.id) return problem("trail.jsonl belongs to another flower");
    const last = fixed.at(-1).n;
    if (last > mine.n) return problem(`flower.kfe is at checkpoint ${mine.n} but the trail goes on to ${last}. This looks like a restored backup or a copy; going on from here would split the trail`);
    if (v.head !== entryId(mine)) return problem("trail.jsonl does not match this flower: they went separate ways");
    if (torn || fixed !== entries) this.#io.write(this.trailFile, fixed.map(line).join(""));
  }

  #ready({ moving = false } = {}) {
    if (this.#stopped) throw new Error(this.#stopped);
    if (moving && this.#trailProblem) throw new Error(this.#trailProblem);
  }

  // If a write fails the memory is ahead of the disk. Going on could split the trail,
  // so this object stops and the flower has to be opened again from the disk.
  #careful(step) {
    try { return step(); } catch (e) {
      this.#stopped = `a write failed (${e.message}); close this flower and open it again`;
      throw e;
    }
  }

  checkpoint({ ticks } = {}) {
    this.#ready({ moving: true });
    const old = this.#flower.n;
    const entry = this.#flower.checkpoint(ticks === undefined ? {} : { ticks });
    this.#careful(() => {
      this.#writeLocker();
      this.#writeFlower();
      this.#io.append(this.trailFile, line(entry));
      this.#writeKit();
      this.#io.remove(this.#lockerFile(old));
    });
    return entry;
  }

  // The file's key is on the disk before the sealed bytes are handed over.
  seal(plaintext) {
    this.#ready({ moving: true });
    const { id, key, sealed } = sealFile(this.#flower.id, Buffer.from(plaintext));
    this.#careful(() => { this.#files[id] = key; this.#writeLocker(); this.#writeKit(); });
    return sealed;
  }

  // Make a recovery kit that this picture and passphrase open, and keep it current
  // from now on. A picture chosen before stops opening new kits; old copies of the
  // kit still open with it.
  turnOnRecovery({ pictureKey, code, passphrase }) {
    this.#ready({ moving: true });
    const recovery = setUpRecovery({ flower: this.#flower.id, identity: this.#flower.withIdentity((i) => i.pub), pictureKey, code, passphrase });
    this.#careful(() => { this.#flower.recovery = recovery; this.#writeFlower(); this.#writeKit(); });
  }

  turnOffRecovery() {
    this.#ready({ moving: true });
    this.#careful(() => { this.#flower.recovery = null; this.#writeFlower(); this.#io.remove(this.kitFile); });
  }

  open(sealed) {
    this.#ready();
    const h = readFileHeader(sealed);
    if (h.flower !== this.#flower.id) throw new Error("this file belongs to another flower");
    if (!Object.hasOwn(this.#files, h.id)) throw new Error("this flower has no key for that file (it was sealed after this copy of the flower was made)");
    return openFile(this.#files[h.id], sealed);
  }

  close() {
    if (!this.#release) return;
    this.#stopped = "this flower is closed";
    this.#flower.wipe(); this.#wrap.key.fill(0); this.#files = {};
    this.#release(); this.#release = null;
  }
}
