// KEYflower: holding on to a relay room.
//
// A relay room has two places and takes whoever comes first, so anyone who knows
// its name could sit in it and keep the real peers out. `--room auto` names a room
// after the two identities (`deriveRelayRoom`), which makes the name checkable:
// someone who shows one identity, names the other and gives the topic can be
// compared with it. So when such a room is full, the relay asks. Whoever can prove
// to be one of the two gets in, and whoever sits there and can't is put out.
//
//   relay  -> client   WebSocket ping   "kf-claim/1 <nonce>"
//   client -> relay    text message     "kf-claim/1 " + JSON of the signed claim
//
// The question is a ping because the relay sends those itself: the other peer in
// the room can't make one up and collect the answer. The relay never passes a
// message that starts like an answer on to anybody. The signature covers the
// relay's host name, the room and the relay's fresh nonce, so an answer is no use
// at another relay or a second time.
//
// Privacy: a claim shows the relay both fingerprints. It is only sent when the room
// is full; otherwise the relay learns no more than before. The relay still sees no
// message, holds no key and stores nothing.
//
// A room with a name of your own can't be checked this way.

import { canonical, fingerprint, signWire, suite as getSuite, verifyWire } from "../src/suite.mjs";
import { deriveRelayRoom } from "../handshake.mjs";

export const RELAY_CLAIM = "kf-claim/1 ";
// A ping that tells a peer that somebody else took the other place: what it sent
// before may be lost, so a tunnel connects again and repeats what was not confirmed.
export const RELAY_PEER_CHANGED = "kf-peer-changed/1";
export const RELAY_CLAIM_HEADER = "x-keyflower-claims";
export const MAX_RELAY_CLAIM_BYTES = 16 * 1024;

const claimMessage = (s, body) => Buffer.from(`${s.domain}/relay-claim\n${canonical(body)}`, "utf8");
const norm = (fp) => String(fp ?? "").replace(/\s+/g, "").toLowerCase();

/**
 * The client's side: a function that answers the relay's question, or null when
 * `room` is not the one named after this flower and that peer.
 */
export function createRelayClaimer({ flower, peerFingerprint, topic = "default", room }) {
  if (!flower?.identity?.priv || !peerFingerprint || !room) return null;
  const s = getSuite(flower.suite);
  if (!s.sig) return null;
  const own = fingerprint(s, flower.identity.pub);
  if (deriveRelayRoom(own, peerFingerprint, { topic, suite: s.id }) !== room) return null;
  return ({ nonce, relay }) => {
    const body = { v: s.id, relay, room, nonce, topic: String(topic), peer: norm(peerFingerprint), identity: flower.identity.pub };
    return RELAY_CLAIM + JSON.stringify({ ...body, sig: signWire(s, flower.identity.priv, claimMessage(s, body)) });
  };
}

/**
 * The relay's side: the fingerprint of whoever made the claim, or null if it does
 * not prove a place in `room`. Never throws.
 */
export function verifyRelayClaim(text, { relay, room, nonce }) {
  try {
    if (typeof text !== "string" || !text.startsWith(RELAY_CLAIM) || Buffer.byteLength(text, "utf8") > MAX_RELAY_CLAIM_BYTES) return null;
    const claim = JSON.parse(text.slice(RELAY_CLAIM.length));
    const { sig, ...body } = claim;
    if (Object.keys(body).sort().join() !== "identity,nonce,peer,relay,room,topic,v") return null;
    if (Object.entries(body).some(([k, v]) => typeof v !== (k === "v" ? "number" : "string"))) return null;
    if (body.relay !== relay || body.room !== room || body.nonce !== nonce) return null;
    const s = getSuite(body.v);
    if (!s.sig) return null;
    const own = fingerprint(s, body.identity);
    // the cheap comparison first: only then is a signature worth checking
    if (deriveRelayRoom(own, body.peer, { topic: body.topic, suite: s.id }) !== room) return null;
    return verifyWire(s, body.identity, claimMessage(s, body), sig) ? norm(own) : null;
  } catch {
    return null;
  }
}

/** Can the name of this room be checked at all? */
export const isClaimableRoom = (room) => /^kf-[0-9a-f]{32}$/.test(room);
