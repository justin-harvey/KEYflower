// KEYflower — storage keys (milestone L2 of the living-flower plan).
//
//   node storage.mjs      # self-test
//
// A living flower's root changes every tick, so it can't protect stored files:
// each tick would lock out everything sealed before it. Files therefore go under
// a separate, STABLE storage key, and the living root only handles sessions,
// identity and epoch keys.
//
//   • A flower carries a small KEYRING of AES-256 storage keys, each with an id
//     and a creation time. Exactly one is current; older ones are kept (marked
//     retired) so files sealed under them still open until resealed.
//   • Every file gets its OWN key: HKDF-SHA384(storage key, salt = 32 random
//     bytes, info = "storage/file/<id>"). That keeps each AES-GCM key to one
//     message, so the random-nonce usage limit of a long-lived GCM key never
//     comes into play.
//   • Keys have a CRYPTOPERIOD (NIST SP 800-57's term for how long a key should
//     stay in use). Default 365 days; past it, the flower reports the key as
//     expired and `kf storage rotate` + `kf reseal` move files to a new key.
//
// Honest trade-off: the keyring lives inside the passphrase-wrapped flower
// file, so a thief with that file AND the passphrase can open stored files.
// That is the price of never losing your own data; sessions keep forward
// secrecy through the living root. Milestone L4 wraps the keyring in hardware.

import { suite as getSuite, hkdf, randomBytes, seal, open } from "./src/suite.mjs";

export const DEFAULT_CRYPTOPERIOD_DAYS = 365;
const DAY_MS = 86_400_000;

const newKeyId = () => randomBytes(8).toString("hex");

function need(flower) {
  const s = getSuite(flower.suite);
  if (!s.cnsa2) throw new Error(`storage keys need a CNSA 2.0 flower (this one is suite v${s.id}; kf migrate first)`);
  return s;
}

// Give a flower a keyring if it doesn't have one. Returns true if it changed
// (so the caller knows to save the flower).
export function ensureStorage(flower, { now = Date.now(), cryptoperiodDays = DEFAULT_CRYPTOPERIOD_DAYS } = {}) {
  need(flower);
  if (flower.storage?.keys?.length) return false;
  const id = newKeyId();
  flower.storage = {
    cryptoperiodDays,
    current: id,
    keys: [{ id, key: randomBytes(32).toString("hex"), created: now, retired: null }],
  };
  return true;
}

export function currentStorageKey(flower) {
  need(flower);
  const k = flower.storage?.keys?.find((x) => x.id === flower.storage.current);
  if (!k) throw new Error("this flower has no storage key yet");
  return k;
}

export function storageKeyById(flower, id) {
  need(flower);
  return flower.storage?.keys?.find((x) => x.id === id) ?? null;
}

// New current key; the old one is retired but kept so its files still open.
export function rotateStorageKey(flower, { now = Date.now() } = {}) {
  ensureStorage(flower, { now });
  const old = currentStorageKey(flower);
  old.retired = now;
  const id = newKeyId();
  flower.storage.keys.push({ id, key: randomBytes(32).toString("hex"), created: now, retired: null });
  flower.storage.current = id;
  return { retired: old.id, current: id };
}

// Drop retired keys. Files still sealed under them become unreadable, so the
// caller must have resealed first; `keep` lists ids to hold on to anyway.
export function pruneRetiredKeys(flower, { keep = [] } = {}) {
  need(flower);
  const before = flower.storage.keys.length;
  flower.storage.keys = flower.storage.keys.filter((k) => k.id === flower.storage.current || !k.retired || keep.includes(k.id));
  return before - flower.storage.keys.length;
}

// POLLINATION → shared storage key. Pollinating two flowers gives them the same
// root; from it both derive the SAME storage key and id, which becomes current,
// so files either one seals from now on open on the other — and keep opening
// after either flower grows. The previous key is retired (still opens its files).
export function adoptSharedStorageKey(flower, sharedRoot, { now = Date.now() } = {}) {
  const s = need(flower);
  ensureStorage(flower, { now });
  const id = hkdf(s, sharedRoot, Buffer.alloc(0), "storage/pair/id", 8).toString("hex");
  const key = hkdf(s, sharedRoot, Buffer.alloc(0), "storage/pair/key", 32).toString("hex");
  const existing = storageKeyById(flower, id);
  const old = currentStorageKey(flower);
  if (old.id !== id && !old.retired) old.retired = now;
  if (existing) { existing.retired = null; flower.storage.current = id; return id; }
  flower.storage.keys.push({ id, key, created: now, retired: null, shared: true });
  flower.storage.current = id;
  return id;
}

// Age and remaining cryptoperiod of the current key (feeds the L5 "wilting").
export function cryptoperiodStatus(flower, { now = Date.now() } = {}) {
  const k = currentStorageKey(flower);
  const period = flower.storage.cryptoperiodDays ?? DEFAULT_CRYPTOPERIOD_DAYS;
  const ageDays = (now - k.created) / DAY_MS;
  return { id: k.id, ageDays, cryptoperiodDays: period, remainingDays: period - ageDays, expired: ageDays >= period, health: Math.max(0, 1 - ageDays / period) };
}

function fileKey(s, storageKey, fileSalt, id) {
  return hkdf(s, Buffer.from(storageKey.key, "hex"), fileSalt, `storage/file/${id}`, 32);
}

// Seal bytes under the CURRENT storage key. `aad` binds a caller's header.
// Returns the pieces; the caller decides the container format.
export function storageSeal(flower, plaintext, aad = null) {
  const s = need(flower);
  const k = currentStorageKey(flower);
  const fileSalt = randomBytes(32);
  const nonce = randomBytes(12);
  const { ciphertext, tag } = seal(s, fileKey(s, k, fileSalt, k.id), nonce, plaintext, aad);
  return { keyId: k.id, fileSalt, nonce, ciphertext, tag };
}

// Open bytes sealed under any key still on the ring (current or retired).
export function storageOpen(flower, { keyId, fileSalt, nonce, ciphertext, tag }, aad = null) {
  const s = need(flower);
  const k = storageKeyById(flower, keyId);
  if (!k) throw new Error(`storage key ${keyId} is not on this flower's keyring (pruned, or a different flower)`);
  return open(s, fileKey(s, k, fileSalt, k.id), nonce, ciphertext, tag, aad);
}

// ---------------------------------------------------------------------------
// self-test
// ---------------------------------------------------------------------------

async function demo() {
  const { plant, grow, backup, restore } = await import("./keyflower.mjs");
  const ok = (c, m) => { console.log(`  ${c ? "✓" : "✗"} ${m}`); if (!c) process.exitCode = 1; };
  const tries = (fn) => { try { return fn(); } catch { return null; } };

  console.log("KEYflower storage keys — demonstration\n");

  console.log("1. Files survive growth (sealed under the stable storage key)");
  const f = plant({ label: "store" });
  ok(!!f.storage && currentStorageKey(f).key.length === 64, "a new v2 flower comes with a 256-bit storage key");
  const env = storageSeal(f, Buffer.from("kept across ticks"));
  grow(f, [], 1000);
  ok(storageOpen(f, env).toString() === "kept across ticks", "a file sealed before 1,000 ticks still opens");

  console.log("\n2. Each file gets its own key");
  const e1 = storageSeal(f, Buffer.from("same")), e2 = storageSeal(f, Buffer.from("same"));
  ok(!e1.fileSalt.equals(e2.fileSalt) && !e1.ciphertext.equals(e2.ciphertext), "two seals of the same bytes share no key or ciphertext");

  console.log("\n3. Tampering and wrong flowers are rejected");
  const bad = { ...env, ciphertext: Buffer.from(env.ciphertext) }; bad.ciphertext[0] ^= 1;
  ok(tries(() => storageOpen(f, bad)) === null, "flipped ciphertext byte → reject");
  ok(tries(() => storageOpen(f, env, Buffer.from("other header"))) === null, "different header (AAD) → reject");
  ok(tries(() => storageOpen(plant(), env)) === null, "another flower can't open it");

  console.log("\n4. Rotation keeps old files readable until pruned");
  const t0 = Date.now();
  const r = rotateStorageKey(f, { now: t0 });
  ok(currentStorageKey(f).id === r.current && r.current !== env.keyId, "rotation makes a new current key");
  ok(storageOpen(f, env).toString() === "kept across ticks", "files under the retired key still open");
  ok(storageSeal(f, Buffer.from("x")).keyId === r.current, "new files use the new key");
  ok(pruneRetiredKeys(f) === 1 && tries(() => storageOpen(f, env)) === null, "after pruning, the retired key's files are unreadable (reseal first)");

  console.log("\n4b. Pollinated flowers share a storage key");
  const { pollen, pollinate } = await import("./keyflower.mjs");
  const al = plant({ label: "al" }), bo = plant({ label: "bo" });
  const ap = pollen(al), bp = pollen(bo);
  pollinate(al, ap, bp); pollinate(bo, bp, ap);
  ok(currentStorageKey(al).id === currentStorageKey(bo).id, "both flowers derive the same storage key id");
  const shared = storageSeal(al, Buffer.from("for bo"));
  grow(al, [], 20); grow(bo, [], 7);
  ok(storageOpen(bo, shared).toString() === "for bo", "Bo opens Al's file even after both have grown");

  console.log("\n5. Cryptoperiod");
  const g = plant({ label: "aging" });
  ensureStorage(g, { now: t0 });
  g.storage.keys[0].created = t0; g.storage.cryptoperiodDays = 365;
  ok(!cryptoperiodStatus(g, { now: t0 + 100 * 86_400_000 }).expired, "100 days in: still within its cryptoperiod");
  const late = cryptoperiodStatus(g, { now: t0 + 400 * 86_400_000 });
  ok(late.expired && late.health === 0, "400 days in: expired (health 0, the flower should wilt)");

  console.log("\n6. The keyring travels inside the passphrase-wrapped flower");
  const h = plant({ label: "pressed" });
  const sealed = storageSeal(h, Buffer.from("pressed"));
  const revived = restore(backup(h, "pw for test"), "pw for test");
  ok(storageOpen(revived, sealed).toString() === "pressed", "a revived flower opens files sealed before pressing");

  console.log(`\nDone.${process.exitCode ? " (some checks FAILED)" : " all checks passed."}`);
}

if (import.meta.url === `file://${process.argv[1]}`) demo();
