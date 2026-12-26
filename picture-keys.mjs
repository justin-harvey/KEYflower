// KEYflower: picture keys (STEGO-PLAN.md, S6).
//
// A picture key is 32 bytes that two people share, used only for hidden
// bouquets. It is never a storage key: pairing with someone lets them read the
// pictures you make for them, and nothing you seal with `kf encrypt`.
//
// Where one comes from:
//   pair   both ends of `kf pair` derive it from the handshake's shared root
//          (ML-KEM-1024, both identities signed and pinned). It is computed on
//          each side, so the key itself never crosses the relay.
//   file   a key file, the same one the browser page saves and opens
//   made   `kf bouquet key new`
//
// They live in flower.storage beside the storage keys, so the passphrase and
// the hardware lock cover them. Rotating or pruning storage keys leaves them
// alone. Re-pairing with someone adds a newer key and keeps the old one, so
// older pictures still open.

import { suite as getSuite, hkdf } from "./src/suite.mjs";
import { ensureStorage } from "./storage.mjs";
import { nodeStegoCrypto } from "./stego.mjs";
import { describeKey } from "./site/lib/stego/sharedkey.mjs";

export const PAIR_LABEL = "picture/pair/key";
export const OWN_NAME = "flower"; // `--to flower`: this flower's own storage key
const MIN_CODE = 4;

const plain = (code) => String(code).toLowerCase().replaceAll("-", "");

export function pictureKeyName(name) {
  const n = String(name ?? "").replace(/^@/, "");
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/.test(n)) throw new Error("a key name is 1 to 40 letters, digits, dots, dashes or underscores");
  if (n.toLowerCase() === OWN_NAME) throw new Error(`"${OWN_NAME}" is reserved for this flower's own key; pick another name`);
  return n;
}

/** The picture key both ends of an online pairing derive. Never sent. */
export const picturePairKey = (suiteId, sharedRoot) =>
  new Uint8Array(hkdf(getSuite(suiteId), sharedRoot, Buffer.alloc(0), PAIR_LABEL, 32));

/** Every picture key, newest first. */
export const pictureKeys = (flower) => [...(flower.storage?.pictures ?? [])].reverse();

/** Add a key under a name. The same key twice only updates its name. */
export async function addPictureKey(flower, { key, name, from, peer = null, now = Date.now() }) {
  const n = pictureKeyName(name);
  const { check } = await describeKey(nodeStegoCrypto(), new Uint8Array(key));
  ensureStorage(flower, { now });
  const ring = (flower.storage.pictures ??= []);
  const same = ring.find((k) => k.code === check);
  if (same) { same.name = n; return { ...same, isNew: false }; }
  const entry = { name: n, code: check, key: Buffer.from(key).toString("hex"), from, peer, created: now };
  ring.push(entry);
  return { ...entry, isNew: true };
}

/** By name (the newest key under it) or by the start of its code. */
export function findPictureKey(flower, wanted) {
  const w = String(wanted ?? "").replace(/^@/, "");
  const all = pictureKeys(flower);
  const named = all.find((k) => k.name.toLowerCase() === w.toLowerCase());
  if (named) return named;
  const code = plain(w);
  const hits = code.length >= MIN_CODE ? all.filter((k) => plain(k.code).startsWith(code)) : [];
  return hits.length === 1 ? hits[0] : null;
}

export function removePictureKey(flower, code) {
  const before = flower.storage?.pictures?.length ?? 0;
  if (before) flower.storage.pictures = flower.storage.pictures.filter((k) => k.code !== code);
  return before - (flower.storage?.pictures?.length ?? 0);
}
