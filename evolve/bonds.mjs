// KEYflower evolving genome, milestone E5: paired flowers that notice clones.
//
// PAIRING takes two files, over any channel, and no genome is ever in them:
//   invite   B to A: B's signed ML-KEM-1024 prekey, and B's newest trail entry
//   answer   A to B: A's first message, which proves A's identity
// Each side has to give the other's fingerprint beforehand; there is no "trust
// whoever answers". From then on the two share a ratchet session (ratchet.mjs, used
// as it is): new keys for every message, a new ML-KEM exchange at every change of
// direction. All its secrecy comes from ML-KEM. The starting root is public.
//
// CLONES. A trail entry is signed, so two entries that can't both be true prove that
// one flower was used twice. Two rules bring that to light:
//   1. Every message is sent from a checkpoint of its own (the store sees to it), and
//      carries the sender's trail since the last entry the receiver is known to have.
//      So two copies that both write to one friend must show two different trails.
//   2. Every message gives back the newest entry its sender has seen of the RECEIVER.
//      If that is one you never made, somebody has your flower.
// Neither works on a clone that never talks to anyone you talk to.
//
// REUSED STATE. A restored backup would use the same ratchet key twice. So the
// ratchet only carries a fresh random content key: reuse then never exposes content.
// Recovery also drops all sessions, and the friends pair again.

import {
  suite as getSuite, hkdf, digest, canonical, seal, open, randomBytes, fingerprint, signWire, verifyWire,
  pubToWire, pubFromWire, privToWire, privFromWire,
} from "../src/suite.mjs";
import { responderPrekey, prekeyBundle, initInitiator, initResponder, ratchetEncrypt, ratchetDecrypt } from "../ratchet.mjs";
import { serializeSession, deserializeSession } from "../session.mjs";
import { TRAIL_SUITE, verifyTrail, entryId } from "./trail.mjs";

const S = () => getSuite(TRAIL_SUITE);
const MAGIC = Buffer.from("KFEM\x01", "latin1");
const TAG = 16, MAX_HEAD = 64 * 1024 * 1024, USED_KEPT = 1024;
const label = (name) => Buffer.from(`${S().domain}/evolve/bond/${name}\n`, "utf8");
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const plainFpr = (f) => String(f ?? "").replace(/\s+/g, "").toLowerCase();
export const sameFpr = (a, b) => plainFpr(a) !== "" && plainFpr(a) === plainFpr(b);
const fprOf = (pub) => fingerprint(S(), pub);

export const newBonds = () => ({ peers: {}, invites: {}, alarm: null });

export function checkName(name) {
  if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name ?? "") || name === "me") throw new Error('a friend\'s name is 1 to 32 of a-z, 0-9, - and _ (and not "me")');
  return name;
}
function checkFpr(f) {
  if (!/^[0-9a-f]{32}$/.test(plainFpr(f))) throw new Error("pairing needs the other flower's fingerprint, given to you in person or on a call: 8 groups of 4 characters");
  return plainFpr(f);
}
function checkNew(bonds, name, fpr) {
  checkName(name);
  if (Object.hasOwn(bonds.peers, name)) throw new Error(`you already have a friend called "${name}"`);
  const twin = Object.entries(bonds.peers).find(([, p]) => sameFpr(fprOf(p.identity), fpr));
  if (twin) throw new Error(`you are already paired with that flower, as "${twin[0]}"`);
}

// Public and the same on both ends: it ties a session to these two flowers and this
// invite. It is NOT a secret.
const startingRoot = (inviteId, inviter, guestFpr) => hkdf(S(), digest(S(), Buffer.concat([label("start"), Buffer.from(canonical({ guest: guestFpr, invite: inviteId, inviter }), "utf8")])), Buffer.alloc(0), "evolve/bond/start", 32);

// --- pairing ----------------------------------------------------------------------

export function makeInvite(bonds, { name, expect, identity, entry }) {
  const guest = checkFpr(expect);
  checkNew(bonds, name, guest);
  if (sameFpr(guest, fprOf(identity.pub))) throw new Error("that is this flower's own fingerprint");
  const prekey = responderPrekey(TRAIL_SUITE);
  const id = randomBytes(16).toString("hex");
  const body = { v: 1, kind: "invite", id, to: guest, identity: identity.pub, prekey: prekeyBundle(identity, prekey, TRAIL_SUITE), entry };
  for (const [k, i] of Object.entries(bonds.invites)) if (i.name === name) delete bonds.invites[k]; // a new invite replaces the old one
  bonds.invites[id] = { name, guest, since: entry.n, pub: pubToWire(prekey.publicKey), priv: privToWire(prekey.privateKey) };
  return Buffer.from(JSON.stringify({ ...body, sig: signWire(S(), identity.priv, Buffer.concat([label("invite"), Buffer.from(canonical(body), "utf8")])) }), "utf8");
}

export function takeInvite(bonds, buf, { name, expect, identity }) {
  const from = checkFpr(expect);
  checkNew(bonds, name, from);
  let i;
  try { i = JSON.parse(buf.toString("utf8")); } catch { throw new Error("this is not an invite"); }
  const { sig, ...body } = i ?? {};
  if (body.v !== 1 || body.kind !== "invite" || typeof body.identity !== "string" || typeof body.id !== "string" || !/^[0-9a-f]{32}$/.test(body.id)) throw new Error("this is not an invite");
  let good = false;
  try { good = verifyWire(S(), body.identity, Buffer.concat([label("invite"), Buffer.from(canonical(body), "utf8")]), sig); } catch { /* not valid JSON for signing */ }
  if (!good) throw new Error("this invite was changed or damaged");
  if (!sameFpr(fprOf(body.identity), from)) throw new Error(`this invite is from ${fprOf(body.identity)}, not from the flower you expected`);
  if (!sameFpr(body.to, fprOf(identity.pub))) throw new Error("this invite is for another flower");
  const v = verifyTrail([body.entry], { identity: body.identity, expectIdentity: from });
  if (!v.ok) throw new Error(`the trail in this invite is not valid: ${v.why}`);
  const session = initInitiator(startingRoot(body.id, body.identity, plainFpr(fprOf(identity.pub))), body.prekey, { suite: TRAIL_SUITE, peerIdentity: body.identity, identity });
  bonds.peers[name] = { identity: body.identity, session: serializeSession(session), head: body.entry, theyHave: null, since: null, used: [], answers: body.id, split: null };
}

// --- trails of friends --------------------------------------------------------------

// Do these two signed entries contradict each other? Either both claim the same
// number, or one says it follows something other than the entry before it.
export function verifyProof(proof) {
  const { identity, a, b } = proof ?? {};
  if (typeof identity !== "string") return { ok: false, why: "it names no flower" };
  for (const e of [a, b]) { const v = verifyTrail([e], { identity, expectIdentity: safeFpr(identity) }); if (!v.ok) return { ok: false, why: v.why }; }
  if (a.n === b.n && entryId(a) !== entryId(b)) return { ok: true, identity: fprOf(identity), at: a.n };
  if (b.n === a.n + 1 && b.prev !== entryId(a)) return { ok: true, identity: fprOf(identity), at: a.n };
  return { ok: false, why: "these two entries can both be true" };
}
const safeFpr = (pub) => { try { return fprOf(pub); } catch { return "-"; } };

// Add what a friend sent to the copy of their trail. `copy` is never empty.
export function follow(copy, entries, identity) {
  const v = verifyTrail(entries, { identity, expectIdentity: fprOf(identity) });
  if (!v.ok) throw new Error(`the sender's trail is not valid: ${v.why}`);
  const start = copy[0].n, trail = [...copy];
  for (const e of entries) {
    const at = e.n - start;
    if (at < 0) continue; // from before we met
    if (at < trail.length) { if (entryId(trail[at]) !== entryId(e)) return { split: { identity, a: trail[at], b: e } }; continue; }
    if (at > trail.length) throw new Error(`the sender's trail skips entries ${start + trail.length} to ${e.n - 1}; ask for a new message`);
    if (e.prev !== entryId(trail.at(-1))) return { split: { identity, a: trail.at(-1), b: e } };
    const step = verifyTrail([trail.at(-1), e], { identity });
    if (!step.ok) throw new Error(`the sender's trail is not valid: ${step.why}`);
    trail.push(e);
  }
  return { trail };
}

// Is this entry, signed with our own key, one that we made?
export function checkOwn(own, entry, identity) {
  const v = verifyTrail([entry], { identity, expectIdentity: fprOf(identity) });
  if (!v.ok) throw new Error("the message quotes an entry of ours that is not valid");
  if (entry.n > own.at(-1).n) return { stranger: { ahead: true, entry } };
  const mine = own[entry.n - own[0].n];
  if (mine && entryId(mine) !== entryId(entry)) return { stranger: { ahead: false, entry, mine } };
  return { known: entry.n };
}

// --- messages -----------------------------------------------------------------------

// "KFEM" | u8 1 | u32 head length | head (JSON) | tag | sealed( u32 | info (JSON) | data )
//
// `petal` is a key drawn from the sender's genome at this checkpoint. With 32 fresh
// random bytes it makes the content key; as everywhere here, either one is enough.
export function writeMessage(peer, { own, petal, identity, info, data }) {
  // Until they say what they have: everything since the first thing we sent them, so
  // that a lost message leaves no hole.
  peer.since ??= own.at(-1).n;
  const since = peer.theyHave ?? peer.since;
  const session = deserializeSession(peer.session);
  const contentKey = hkdf(S(), Buffer.concat([randomBytes(32), petal]), Buffer.alloc(0), "evolve/bond/content", 32);
  const nonce = randomBytes(12);
  const head = Buffer.from(canonical({
    v: 1, from: plainFpr(fprOf(identity.pub)), to: plainFpr(fprOf(peer.identity)),
    ...(peer.answers ? { answers: peer.answers, identity: identity.pub } : {}),
    trail: own.filter((e) => e.n >= since),
    saw: peer.head,
    key: JSON.stringify(ratchetEncrypt(session, contentKey.toString("base64"))),
    nonce: nonce.toString("hex"),
  }), "utf8");
  const meta = Buffer.from(JSON.stringify(info), "utf8");
  const { ciphertext, tag } = seal(S(), contentKey, nonce, Buffer.concat([u32(meta.length), meta, data ?? Buffer.alloc(0)]), head);
  contentKey.fill(0);
  peer.session = serializeSession(session);
  return Buffer.concat([MAGIC, u32(head.length), head, tag, ciphertext]);
}

export function readHead(buf) {
  const bad = () => { throw new Error("this is not a message from an evolving flower, or it is damaged"); };
  if (buf.length < MAGIC.length + 4 || !buf.subarray(0, MAGIC.length).equals(MAGIC)) bad();
  const len = buf.readUInt32LE(MAGIC.length), at = MAGIC.length + 4;
  if (len > MAX_HEAD || at + len + TAG > buf.length) bad();
  const bytes = buf.subarray(at, at + len);
  let h;
  try { h = JSON.parse(bytes.toString("utf8")); } catch { bad(); }
  if (h?.v !== 1 || typeof h.from !== "string" || typeof h.to !== "string" || !Array.isArray(h.trail) || !h.trail.length || typeof h.key !== "string"
    || !/^[0-9a-f]{24}$/.test(h.nonce ?? "") || (h.answers !== undefined && (typeof h.answers !== "string" || typeof h.identity !== "string"))) bad();
  return { ...h, bytes, tag: buf.subarray(at + len, at + len + TAG), body: buf.subarray(at + len + TAG) };
}

// An answer to one of our invites becomes a friend, if it opens. The invite is used
// up by the caller, together with everything else, once it did.
export function friendFromAnswer(bonds, h, identity) {
  const i = Object.hasOwn(bonds.invites, h.answers) ? bonds.invites[h.answers] : null;
  if (!i) return null;
  if (safeFpr(h.identity).replaceAll(" ", "") !== i.guest) throw new Error("this answer is not from the flower you invited");
  const session = initResponder(startingRoot(h.answers, identity.pub, i.guest), { publicKey: pubFromWire(i.pub), privateKey: privFromWire(i.priv) }, { suite: TRAIL_SUITE, peer: { self: identity.pub, expect: i.guest } });
  return { name: i.name, peer: { identity: h.identity, session: serializeSession(session), head: h.trail[0], theyHave: null, since: i.since, used: [], answers: null, split: null } };
}

// Open it with the session. Returns the new session; nothing is changed yet.
export function openMessage(peer, h) {
  if (!peer.session) throw new Error("this friend has to pair with you again (one of you was recovered from a kit)");
  const session = deserializeSession(peer.session);
  let key;
  try { key = Buffer.from(ratchetDecrypt(session, JSON.parse(h.key)), "base64"); } catch (e) {
    throw Object.assign(new Error(`this message does not open: it was read before, it is damaged, or it was not written for this flower as it is now (${e.message})`), { sealed: true });
  }
  let plain;
  try { plain = open(S(), key, Buffer.from(h.nonce, "hex"), h.body, h.tag, h.bytes); } catch { throw Object.assign(new Error("this message was changed on the way"), { sealed: true }); }
  const n = plain.readUInt32LE(0);
  return { session: serializeSession(session), info: JSON.parse(plain.subarray(4, 4 + n).toString("utf8")), data: Buffer.from(plain.subarray(4 + n)) };
}

export const markUsed = (peer, n) => { peer.used = [...peer.used, n].slice(-USED_KEPT); };

// After recovery: keep who our friends are, never their sessions.
export function dropSessions(bonds) {
  for (const p of Object.values(bonds.peers)) { p.session = null; p.answers = null; }
  bonds.invites = {};
  return bonds;
}
