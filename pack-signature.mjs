// KEYflower: signed rule packs (STEGO-PLAN.md, D8).
//
// A rule pack decides which features of a picture carry bits. A tampered one
// could make hidden pictures easy to spot, or quietly weaken them. So a
// finished pack is signed with the project's release key (keys/release.pub),
// under a signing label of its own, and `kf bouquet` refuses to work with a
// pack that is unsigned or does not match its signature.
//
// What is signed: every table of the pack, written out in full from the code
// that is actually running, plus a digest of 256 fixed sample stalls. The
// samples catch a change in the code that turns tables into pictures even when
// the tables look right.
//
// A draft (an id ending in "-draft") cannot be signed and does not have to be.
// Naming the pack without "-draft" is what turns enforcement on. The id goes
// into every picture's check value, so pictures made with a renamed pack do
// not open anywhere else: calling a tampered pack a draft gains nothing.
//
// Pack v1 is finished (2026-12-26). Any change to the rules needs a new id and a
// new signature. To finish a pack (maintainer): make every change to the rules
// first; drop "-draft" from PACK_ID; refresh the three stego vectors that
// contain the id (tag, prp and composition in test/kat.mjs); run every gate; then
//   kf bouquet pack sign --key RELEASE_PRIVATE.key
// and commit the .sig.json file.
//
// What this does not do: whoever can change the program can change this check
// too. The program itself is covered by the signed release (scripts/release.mjs).
//
// Names no algorithm.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { suite as getSuite, CURRENT, canonical, digest, fingerprint, signWire, verifyWire } from "./src/suite.mjs";
import * as BOUQUET from "./site/flowers/lib/bouquet-pack.mjs";
import { sampleOrdinary } from "./site/lib/stego/core.mjs";
import { randomBelowFrom } from "./site/lib/stego/envelope.mjs";

export const PACK_SIGNATURE_KIND = "keyflower/stego-pack-signature/v1";
export const PACK_PURPOSE = "stego-pack";
export const PACK_SIGNATURE_FILE = fileURLToPath(new URL("./site/flowers/lib/bouquet-pack.sig.json", import.meta.url));
export const RELEASE_KEY_FILE = fileURLToPath(new URL("./keys/release.pub", import.meta.url));
const MAX_BYTES = 64 * 1024;
const SAMPLES = 256;

export const isDraft = (id) => /-draft$/.test(id);

// The same endless byte stream everywhere, for the sample stalls.
function fixedStream(s, id) {
  let n = 0;
  return (len) => {
    const out = Buffer.alloc(len);
    for (let o = 0; o < len;) { const d = digest(s, Buffer.from(`${PACK_PURPOSE}/samples\n${id}\n${n++}`)); d.copy(out, o); o += d.length; }
    return new Uint8Array(out);
  };
}

/** Everything the pack's rules say, as plain data. */
export function describePack(src = BOUQUET, s = getSuite(CURRENT)) {
  const species = Object.keys(src.SPECIES_FACTS).sort();
  const plain = (v) => JSON.parse(JSON.stringify(v));
  const rnd = randomBelowFrom(fixedStream(s, src.PACK.id));
  const samples = Array.from({ length: SAMPLES }, () => { const { shape, values } = sampleOrdinary(src.PACK, rnd); return src.PACK.toCompositionString(values, shape); });
  return {
    id: src.PACK.id,
    levels: src.PACK.levels,
    widestRobustCarrier: src.PACK.maxRobustCarrierBits,
    roles: plain(src.ROLES),
    species: plain(src.SPECIES_FACTS),
    pools: plain(src.POOLS),
    templates: plain(src.TEMPLATES),
    heights: plain(src.HEIGHT_SHAPES),
    sizes: plain(src.STALL_RULE),
    // in order, since the order is part of the rules
    features: src.FEATURES.map((f) => ({ id: f.id, scope: f.scope, tier: f.tier, options: f.scope === "bouquet" ? f.options() : Object.fromEntries(species.map((sp) => [sp, f.options(sp)])) })),
    room: Object.fromEntries(src.STEM_COUNTS.map((n) => [String(n), plain(src.PACK.minCapacity([n]))])),
    samples: digest(s, Buffer.from(samples.join("\n"))).toString("hex"),
  };
}

export function packDigest(src = BOUQUET, s = getSuite(CURRENT)) {
  return digest(s, Buffer.from(canonical(describePack(src, s)))).toString("hex");
}

const message = (s, body) => Buffer.from(`${s.domain}/${PACK_PURPOSE}\n${canonical(body)}`, "utf8");

/** Sign a finished pack. key: { suite, priv } as scripts/release.mjs writes it. */
export function signPack({ key, pub, src = BOUQUET }) {
  if (isDraft(src.PACK.id)) throw new Error(`${src.PACK.id} is a draft. Finish the rules and drop "-draft" from PACK_ID first: a signature on a draft would have to be thrown away`);
  const s = getSuite(key?.suite);
  if (s.id !== CURRENT || pub?.suite !== s.id) throw new Error("the key and this build use different suites");
  const body = { v: 1, kind: PACK_SIGNATURE_KIND, suite: s.id, pack: src.PACK.id, digest: packDigest(src, s) };
  const signed = { ...body, sig: signWire(s, key.priv, message(s, body)) };
  if (!verifyWire(s, pub.pub, message(s, body), signed.sig)) throw new Error("this private key does not belong to the public key given (keys/release.pub, or --pub)");
  return signed;
}

/**
 * Check the running pack: { status, pack, digest, signer?, reason? }.
 *   signed    matches a signature by the given key
 *   draft     unsigned, and named a draft
 *   unsigned  finished but has no signature
 *   bad       has a signature that does not check out
 */
export function verifyPack({ signature, pub, src = BOUQUET }) {
  const s = getSuite(CURRENT), pack = src.PACK.id, now = packDigest(src, s);
  const out = (status, reason) => ({ status, pack, digest: now, ...(pub?.pub ? { signer: fingerprint(s, pub.pub) } : {}), ...(reason ? { reason } : {}) });
  if (signature == null) return isDraft(pack) ? out("draft") : out("unsigned", `${pack} has no signature`);
  const { sig, ...body } = signature;
  if (body.v !== 1 || body.kind !== PACK_SIGNATURE_KIND || body.suite !== s.id || typeof sig !== "string") return out("bad", "the signature file is not one this version understands");
  if (Object.keys(body).sort().join() !== "digest,kind,pack,suite,v") return out("bad", "the signature file holds unexpected fields");
  if (pub?.suite !== s.id || !verifyWire(s, pub.pub, message(s, body), sig)) return out("bad", "the signature was not made by the trusted key");
  if (body.pack !== pack) return out("bad", `the signature is for ${body.pack}, not ${pack}`);
  if (body.digest !== now) return out("bad", "the rules were changed after they were signed");
  return out("signed");
}

function readJson(path, what) {
  let buf;
  try { buf = readFileSync(path); } catch (e) { if (e.code === "ENOENT") return null; throw new Error(`cannot read ${what} ${path}: ${e.code || e.message}`); }
  if (buf.length > MAX_BYTES) throw new Error(`${path} is too large to be ${what}`);
  let o = null;
  try { o = JSON.parse(buf.toString("utf8")); } catch { /* below */ }
  if (!o || typeof o !== "object" || Array.isArray(o)) throw new Error(`${path} is not ${what}`);
  return o;
}

/** Check the pack that ships with this copy of KEYflower, from its files. */
export function checkShippedPack({ signatureFile = PACK_SIGNATURE_FILE, pubFile = RELEASE_KEY_FILE } = {}) {
  const pub = readJson(pubFile, "a public key file");
  if (!pub) throw new Error(`no public key at ${pubFile}`);
  return verifyPack({ signature: readJson(signatureFile, "a pack signature"), pub });
}

/** The pack may be used. Throws a plain Error when it may not. */
export function requireUsablePack(options) {
  const r = checkShippedPack(options);
  if (r.status === "signed" || r.status === "draft") return r;
  throw new Error(`the flower rules cannot be trusted: ${r.reason}. Reinstall KEYflower, and see: kf bouquet pack verify`);
}
