// KEYflower evolving genome, milestone E4: a recovery kit that a picture opens.
//
// Two things open a kit, and neither is enough alone:
//   - a PICTURE KEY: 32 random bytes drawn as seven bouquets of flowers
//     (site/flowers/lib/seedpacket.mjs). It is not encrypted. Anyone with
//     KEYflower who sees the picture can read those bytes, which is why it must
//     never be enough by itself.
//   - a PHRASE of six random words (phrase.mjs), kept apart from the picture.
//
// The kit holds the whole flower as of the last checkpoint, genomes included, and
// the keys of every file. The flower keeps its kit up to date WITHOUT the picture:
// it only stores an ML-KEM-1024 public key, and the matching private key is inside
// the kit, locked by picture and phrase.
//
//   lock = HKDF( picture key || PBKDF2(phrase, salt) )       opens the private key
//   body = HKDF( ML-KEM shared secret )                      opens the flower
//
// The two layers are opened in one step on purpose. If the phrase opened the picture
// first and that step could tell right from wrong, a thief with only the picture could
// try phrases against it. This way there is nothing to test a guess on without the kit.
//
// The kit is signed by the flower, and the lock covers that identity, so nobody can
// swap in another flower.
//
// THE TRADE-OFF. The lock is a fixed key. Whoever has a kit, the picture and the
// phrase has the flower as it was at that kit's checkpoint, and every file key
// up to then, however far the genome has moved on since.

import {
  suite as getSuite, hkdf, seal, open, stretch, digest, canonical, randomBytes, signWire, verifyWire, fingerprint,
  kemKeypair, kemEncapsulate, kemDecapsulate, pubToWire, privToWire, privFromWire,
} from "../src/suite.mjs";
import { TRAIL_SUITE } from "./trail.mjs";
import { parsePhrase } from "./phrase.mjs";

const S = () => getSuite(TRAIL_SUITE);
const MAGIC = Buffer.from("KFER\x01", "latin1");
const MAX_HEAD = 64 * 1024, MAX_ITERATIONS = 20_000_000, TAG = 16;
const label = (name) => Buffer.from(`${S().domain}/evolve/recovery/${name}\n`, "utf8");
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };

function lockKey(pictureKey, phrase, salt, iterations) {
  if (pictureKey?.length !== 32) throw new Error("a picture key is 32 bytes");
  const stretched = stretch(S(), parsePhrase(phrase), salt, { ...S().stretch, iterations });
  return hkdf(S(), Buffer.concat([Buffer.from(pictureKey), stretched]), salt, "evolve/recovery/lock", 32);
}
const lockAad = (r, flower, identity) => Buffer.concat([label("lock"), Buffer.from(canonical({ flower, identity, iterations: r.iterations, picture: r.picture, pub: r.pub, salt: r.salt }), "utf8")]);

// What the flower keeps from now on. Public: it opens nothing. `code` is the short
// code of the picture (sharedkey.mjs), to tell one picture from another.
export function setUpRecovery({ flower, identity, pictureKey, code, phrase }) {
  const { publicKey, privateKey } = kemKeypair(S());
  const salt = randomBytes(32), nonce = randomBytes(12);
  const r = { iterations: S().stretch.iterations, picture: code, pub: pubToWire(publicKey), salt: salt.toString("hex") };
  const { ciphertext, tag } = seal(S(), lockKey(pictureKey, phrase, salt, r.iterations), nonce, Buffer.from(privToWire(privateKey), "utf8"), lockAad(r, flower, identity));
  return { ...r, lock: { nonce: nonce.toString("hex"), tag: tag.toString("hex"), key: ciphertext.toString("base64") } };
}

const bodyKey = (shared, kem) => hkdf(S(), shared, digest(S(), kem), "evolve/recovery/body", 32);
const signedBytes = (head, tag, body) => Buffer.concat([label("kit"), digest(S(), Buffer.concat([u32(head.length), head, tag, body]))]);

// "KFER" | u8 1 | u32 head length | head (JSON) | tag | u32 signature length | signature | body
export function sealKit({ recovery, flower, identity, n, secret, files }) {
  const { sharedKey, ciphertext: kem } = kemEncapsulate(S(), recovery.pub);
  const nonce = randomBytes(12);
  const head = Buffer.from(canonical({ v: 1, flower, identity: identity.pub, n, recovery, kem: Buffer.from(kem).toString("base64"), nonce: nonce.toString("hex") }), "utf8");
  const plain = Buffer.concat([u32(secret.length), secret, Buffer.from(canonical(files), "utf8")]);
  const { ciphertext, tag } = seal(S(), bodyKey(sharedKey, kem), nonce, plain, head);
  plain.fill(0);
  const sig = Buffer.from(signWire(S(), identity.priv, signedBytes(head, tag, ciphertext)), "base64");
  return Buffer.concat([MAGIC, u32(head.length), head, tag, u32(sig.length), sig, ciphertext]);
}

function parseKit(buf) {
  const bad = () => { throw new Error("this is not a recovery kit, or it is damaged"); };
  if (buf.length < MAGIC.length + 4 || !buf.subarray(0, MAGIC.length).equals(MAGIC)) bad();
  let o = MAGIC.length;
  const take = (n) => { if (o + n > buf.length) bad(); const b = buf.subarray(o, o + n); o += n; return b; };
  const headLen = take(4).readUInt32LE(0);
  if (headLen > MAX_HEAD) bad();
  const headBytes = take(headLen), tag = take(TAG), sigLen = take(4).readUInt32LE(0);
  if (sigLen > MAX_HEAD) bad();
  const sig = take(sigLen), body = buf.subarray(o);
  let head;
  try { head = JSON.parse(headBytes.toString("utf8")); } catch { bad(); }
  const r = head?.recovery;
  if (head?.v !== 1 || !r || !Number.isSafeInteger(head.n) || typeof head.flower !== "string" || typeof head.identity !== "string"
    || !Number.isInteger(r.iterations) || r.iterations < 100_000 || r.iterations > MAX_ITERATIONS || !/^[0-9a-f]{64}$/.test(r.salt)
    || typeof r.pub !== "string" || typeof r.picture !== "string" || typeof r.lock !== "object") bad();
  if (!verifyWire(S(), head.identity, signedBytes(headBytes, tag, body), sig.toString("base64"))) bad();
  return { head, headBytes, tag, body };
}

// What a kit says about itself, readable by anyone.
export function describeKit(buf) {
  const { head } = parseKit(buf);
  return { flower: head.flower, identity: fingerprint(S(), head.identity), n: head.n, picture: head.recovery.picture };
}

// Returns { n, flower, identity, secret, files }. The caller checks that the flower
// inside is the one named here.
export function openKit(buf, { pictureKey, code, phrase }) {
  const { head, headBytes, tag, body } = parseKit(buf);
  const r = head.recovery;
  if (code != null && code !== r.picture) throw new Error(`this kit opens with picture ${r.picture}, and this is picture ${code}`);
  const key = lockKey(pictureKey, phrase, Buffer.from(r.salt, "hex"), r.iterations);
  let priv;
  try {
    priv = open(S(), key, Buffer.from(r.lock.nonce, "hex"), Buffer.from(r.lock.key, "base64"), Buffer.from(r.lock.tag, "hex"), lockAad(r, head.flower, head.identity)).toString("utf8");
  } catch { throw new Error("wrong recovery phrase, or the kit was tampered with"); }
  const kem = Buffer.from(head.kem, "base64");
  try {
    const plain = open(S(), bodyKey(kemDecapsulate(privFromWire(priv), kem), kem), Buffer.from(head.nonce, "hex"), body, tag, headBytes);
    const n = plain.readUInt32LE(0);
    return { n: head.n, flower: head.flower, identity: head.identity, secret: Buffer.from(plain.subarray(4, 4 + n)), files: JSON.parse(plain.subarray(4 + n).toString("utf8")) };
  } catch { throw new Error("this recovery kit is damaged"); }
}
