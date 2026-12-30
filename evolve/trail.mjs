// KEYflower evolving genome, milestone E2: the public audit trail.
//
// One signed entry per checkpoint, each naming the one before it. Anyone can check
// the trail with no secret. An entry says THAT the genome moved on, when (by the
// owner's clock), and how much was born and died. The genome itself appears only
// as a blinded commitment, which tells a reader nothing until the owner opens it.
//
// What a valid trail proves: whoever holds this identity key signed these steps in
// this order. It does not prove the clock was right, and it can't show steps that
// were left off the end; compare the newest entry with one you saw before.

import { suite as getSuite, digest, canonical, signWire, verifyWire, fingerprint } from "../src/suite.mjs";

export const TRAIL_SUITE = 2;
const S = () => getSuite(TRAIL_SUITE);
const label = (name) => Buffer.from(`${S().domain}/evolve/${name}\n`, "utf8");
const HEX = (n) => new RegExp(`^[0-9a-f]{${2 * n}}$`);
const STATS = ["births", "deaths", "founders", "lineages", "population", "tick"];

export const ENTRY_LABEL = label("entry").toString("utf8"); // page.mjs does the same hash in the browser
export const ENTRY_HASH = S().hash.replace(/^sha/, "SHA-"); // the suite's hash, by its name in browsers
export const entryBody = ({ sig, ...body }) => body;
export const entryId = (entry) => digest(S(), Buffer.concat([label("entry"), Buffer.from(canonical(entryBody(entry)), "utf8")])).toString("hex");
const signedBytes = (body) => Buffer.concat([label("trail"), Buffer.from(canonical(body), "utf8")]);

export const stateDigest = (state) => digest(S(), Buffer.concat([label("state"), state]));

// blind is 32 secret bytes, so equal states give unrelated commitments and nobody
// can test a guess at the state against the trail.
export function commitTo(blind, stateHash) {
  if (blind.length !== 32 || stateHash.length !== 48) throw new Error("wrong commitment input size");
  return digest(S(), Buffer.concat([label("commit"), blind, stateHash])).toString("hex");
}

export function makeEntry({ previous = null, identity, commit, stats, time = Date.now() }) {
  const body = {
    v: 1,
    suite: TRAIL_SUITE,
    n: previous ? previous.n + 1 : 0,
    prev: previous ? entryId(previous) : null,
    // Never step back behind the previous entry if the clock was set back.
    time: previous ? Math.max(time, previous.time) : time,
    commit,
    stats: Object.fromEntries(STATS.map((k) => [k, stats[k]])),
    ...(previous ? {} : { identity: identity.pub }),
  };
  return { ...body, sig: signWire(S(), identity.priv, signedBytes(body)) };
}

const count = (v) => Number.isSafeInteger(v) && v >= 0;

function checkShape(e) {
  if (!e || typeof e !== "object" || Array.isArray(e)) return "it is not an entry";
  const want = ["commit", "n", "prev", "sig", "stats", "suite", "time", "v", ...(e.n === 0 ? ["identity"] : [])].sort().join();
  if (Object.keys(e).sort().join() !== want) return "it has missing or unknown fields";
  if (e.v !== 1 || e.suite !== TRAIL_SUITE) return "its version is not supported";
  if (!count(e.n) || !count(e.time)) return "a number is out of range";
  if (typeof e.commit !== "string" || !HEX(48).test(e.commit)) return "its commitment is malformed";
  if (!e.stats || typeof e.stats !== "object" || Object.keys(e.stats).sort().join() !== STATS.join() || !STATS.every((k) => count(e.stats[k]))) return "its counts are malformed";
  return null;
}

// Check a whole trail. Never throws on bad input: { ok: false, at, why }.
//   expectIdentity  the owner's fingerprint, read to you some other way. Without it
//                   you learn that one key signed the trail, not whose key it is.
//   expectHead      the newest entry id you saw before; a trail without it was cut
//                   short or rewritten.
//   identity        the owner's public key. Only needed for a trail whose first part
//                   is missing; the steps that are there are then checked with it.
export function verifyTrail(entries, { expectIdentity = null, expectHead = null, identity: known = null } = {}) {
  const no = (at, why) => ({ ok: false, at, why: at == null ? why : `entry ${at}: ${why}` });
  if (!Array.isArray(entries) || entries.length === 0) return no(null, "the trail is empty");
  const from = count(entries[0]?.n) ? entries[0].n : 0;
  const pub = from === 0 ? entries[0]?.identity : known;
  let previous = null, seen = expectHead == null;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const shape = checkShape(e);
    if (shape) return no(i, shape);
    if (e.n !== from + i) return no(i, `it says it is number ${e.n}`);
    if (i === 0 && from > 0 && !pub) return no(null, `entries 0 to ${from - 1} are missing`);
    const id = entryId(e);
    if (i === 0 && from > 0 ? typeof e.prev !== "string" || !HEX(48).test(e.prev) : e.prev !== (previous ? previous.id : null)) return no(i, "it does not follow the entry before it");
    if (previous && e.time < previous.e.time) return no(i, "its time is before the entry before it");
    if (previous && ["tick", "births", "deaths", "founders"].some((k) => e.stats[k] < previous.e.stats[k])) return no(i, "its counts go backwards");
    // A new genome is a birth or, after a die-off, a new founder.
    if (previous && (e.stats.tick === previous.e.stats.tick || e.stats.births + e.stats.founders === previous.e.stats.births + previous.e.stats.founders)) return no(i, "nothing evolved since the entry before it");
    if (!verifyWire(S(), pub, signedBytes(entryBody(e)), e.sig)) return no(i, "its signature is not valid");
    previous = { e, id };
    if (id === expectHead) seen = true;
  }
  const identity = fingerprint(S(), pub);
  const norm = (x) => String(x).replace(/\s+/g, "").toLowerCase();
  if (expectIdentity != null && norm(expectIdentity) !== norm(identity)) return no(null, `the trail is signed by ${identity}, not by ${expectIdentity}`);
  if (!seen) return no(null, "the trail does not contain the entry you saw before");
  return { ok: true, flower: from === 0 ? entryId(entries[0]) : null, identity, from, length: entries.length, head: previous.id };
}

// Compare two trails that claim to be one flower. A split means the flower was used
// from one saved state twice: a clone, or a backup that was restored. It does not
// say which side is the original.
export function compareTrails(a, b) {
  for (const [who, t] of [["first", a], ["second", b]]) {
    const r = verifyTrail(t);
    if (!r.ok) throw new Error(`the ${who} trail is not valid: ${r.why}`);
  }
  if (entryId(a[0]) !== entryId(b[0])) return { relation: "different flowers" };
  const n = Math.min(a.length, b.length);
  for (let i = 1; i < n; i++) if (entryId(a[i]) !== entryId(b[i])) return { relation: "split", at: i };
  return { relation: a.length === b.length ? "same" : a.length > b.length ? "first is ahead" : "second is ahead" };
}

// Check a checkpoint the owner opened: is `state` what this entry committed to?
export function checkOpening(entry, { blind, state }) {
  try { return commitTo(Buffer.from(blind, "hex"), stateDigest(state)) === entry.commit; } catch { return false; }
}
