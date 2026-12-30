// KEYflower evolving genome, milestone E3: files that follow the evolution.
//
// Every file is sealed under its own random key and never has to be rewritten. The
// file keys sit together in a LOCKER, sealed under the flower's key for the current
// checkpoint. Each checkpoint seals the locker again under the new key.
//
// So a root stolen at checkpoint n opens locker n and no later one. The limits:
//   - A thief who has the locker of that same moment as well keeps the file keys
//     that were in it. Files sealed later stay closed to them.
//   - Old lockers have to be deleted for this to mean anything. A cloud folder that
//     keeps past versions keeps them too.

import { suite as getSuite, seal, open, randomBytes, canonical } from "../src/suite.mjs";
import { TRAIL_SUITE } from "./trail.mjs";

const S = () => getSuite(TRAIL_SUITE);
const MAGIC = Buffer.from("KFEX\x01", "latin1");
const FLOWER = 48, ID = 16, NONCE = 12, TAG = 16;
const HEAD = MAGIC.length + FLOWER + ID + NONCE;

// "KFEX" | u8 1 | flower id (48) | file id (16) | nonce (12) | tag (16) | ciphertext
// Everything before the tag is authenticated along with the content.
export function sealFile(flowerId, plaintext) {
  const id = randomBytes(ID), key = randomBytes(32), nonce = randomBytes(NONCE);
  const head = Buffer.concat([MAGIC, Buffer.from(flowerId, "hex"), id, nonce]);
  const { ciphertext, tag } = seal(S(), key, nonce, plaintext, head);
  return { id: id.toString("hex"), key: key.toString("hex"), sealed: Buffer.concat([head, tag, ciphertext]) };
}

export function readFileHeader(buf) {
  if (buf.length < HEAD + TAG || !buf.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error("this file was not sealed by an evolving flower");
  const at = MAGIC.length + FLOWER;
  return { flower: buf.subarray(MAGIC.length, at).toString("hex"), id: buf.subarray(at, at + ID).toString("hex"), nonce: buf.subarray(at + ID, HEAD) };
}

export function openFile(keyHex, buf) {
  const { nonce } = readFileHeader(buf);
  try {
    return open(S(), Buffer.from(keyHex, "hex"), nonce, buf.subarray(HEAD + TAG), buf.subarray(HEAD, HEAD + TAG), buf.subarray(0, HEAD));
  } catch { throw new Error("this file was changed or damaged"); }
}

const lockerAad = (flower, n) => Buffer.from(`${S().domain}/evolve/locker\n${canonical({ flower, n })}`, "utf8");

export function sealLocker(flowerId, n, key, files) {
  const nonce = randomBytes(NONCE);
  const { ciphertext, tag } = seal(S(), key, nonce, Buffer.from(canonical(files), "utf8"), lockerAad(flowerId, n));
  return JSON.stringify({ v: 1, flower: flowerId, n, nonce: nonce.toString("hex"), tag: tag.toString("hex"), files: ciphertext.toString("base64") });
}

export function openLocker(flowerId, n, key, text) {
  try {
    const l = JSON.parse(text);
    const plain = open(S(), key, Buffer.from(l.nonce, "hex"), Buffer.from(l.files, "base64"), Buffer.from(l.tag, "hex"), lockerAad(flowerId, n));
    return JSON.parse(plain.toString("utf8"));
  } catch { throw new Error(`this locker does not open with the key of checkpoint ${n}`); }
}
