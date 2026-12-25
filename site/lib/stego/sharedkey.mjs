// Hidden bouquets (STEGO-PLAN.md), S6: the shared picture key.
//
// 32 random bytes that two people both hold, made in the page. The envelope
// treats it exactly like a flower pair's storage key (envelope.deriveKeys).
// However the key arrives (a key file today, a seed packet later), the page
// only ever deals with one of these. The kf command reads and writes the same
// key file and shows the same code (picture-keys.mjs).
//
//   check  4 groups of 4 letters or digits both people can read aloud
//   view   a public view tag: the single flower that stands for this key
// Both are HKDF outputs under their own labels, so showing them says nothing
// about the key. They are for telling keys apart, not for proving who sent
// one: `kf pair` does that, by pinning the other side's identity.

const KIND = "keyflower-bouquet-key";
const VERSION = 1;
export const KEY_BYTES = 32;
export const KEY_FILE_MAX = 4096;
const ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"; // 32 symbols; i, l, o and u are left out, so nothing reads as 0 or 1

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

export async function describeKey(provider, key) {
  if (!(key instanceof Uint8Array) || key.length !== KEY_BYTES) throw new TypeError("a shared key is 32 bytes");
  const none = new Uint8Array(0);
  const c = await provider.hkdf(key, none, "stego/portal/v1/check", 16);
  const view = await provider.hkdf(key, none, "stego/portal/v1/view", 16);
  const letters = Array.from(c, (b) => ALPHABET[b & 31]).join("");
  return Object.freeze({ key, check: letters.match(/.{4}/g).join("-"), view: hex(view) });
}

export const newSharedKey = (provider) => describeKey(provider, provider.randomBytes(KEY_BYTES));

export function toKeyFile({ key, check }) {
  return `${JSON.stringify({ kind: KIND, v: VERSION, key: hex(key), check }, null, 2)}\n`;
}

/** Parse a key file. Throws Error with a plain message on anything else. */
export async function fromKeyFile(provider, text) {
  let o = null;
  if (typeof text === "string" && text.length <= KEY_FILE_MAX) { try { o = JSON.parse(text); } catch { /* below */ } }
  if (!o || o.kind !== KIND) throw new Error("This is not a KEYflower bouquet key file.");
  if (o.v !== VERSION) throw new Error("This key file was made by a newer version of KEYflower.");
  if (typeof o.key !== "string" || !/^[0-9a-f]{64}$/.test(o.key)) throw new Error("This key file is damaged.");
  const out = await describeKey(provider, Uint8Array.from(o.key.match(/../g), (h) => parseInt(h, 16)));
  if (o.check !== out.check) throw new Error("This key file is damaged.");
  return out;
}
