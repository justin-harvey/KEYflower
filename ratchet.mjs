// KEYflower — the self-healing KEM double ratchet.
//
//   node ratchet.mjs      # runs the self-test / demonstration below
//
// A post-quantum analog of the Signal Double Ratchet. Two intertwined ratchets:
//
//   • symmetric chain ratchet  — advances per message (HKDF), gives FORWARD
//     SECRECY: a stolen flower can't recover a spent message key.
//   • KEM root ratchet         — fires on every direction change, folding a FRESH
//     ML-KEM shared secret into the root chain, giving POST-COMPROMISE SECURITY
//     (self-healing): after a state theft, one clean round-trip locks the
//     attacker back out.
//
// The asymmetric step is FIPS 203 ML-KEM (native in Node 24 / OpenSSL 3.5) —
// NOT Diffie-Hellman. That is the whole point: there is no Shor-breakable
// trapdoor, so the post-quantum claim in CRYPTO.md stays unqualified.
//
// OPTIONAL HYBRID: a session can also fold an X25519 ECDH secret into each root
// step, ALONGSIDE the ML-KEM secret (concatenated, never XORed). This is strictly
// stronger defense-in-depth — the root survives unless BOTH the lattice KEM and
// X25519 fall — and does NOT void the PQ claim, since the ML-KEM leg still carries
// it alone. It is opt-in (a hybrid responder advertises it in its SIGNED prekey
// bundle, so both ends agree over an authenticated channel); the default is pure
// ML-KEM. When off, the wire is byte-for-byte what it was before hybrid existed.
// Algorithms
// come from the session's SUITE (src/suite.mjs): v2 (the default, CNSA 2.0) uses
// ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM; v1 (legacy) uses ML-KEM-768 +
// HKDF-SHA256. Both ends must run the same suite; a message from another suite
// is refused. See RATCHET-DESIGN.md for the full design and honest caveats (this
// implements a known pattern; it is not audited).

import {
  suite as getSuite, CURRENT, hkdf as suiteHkdf, seal, open, randomBytes,
  kemKeypair, kemEncapsulate, kemDecapsulate, pubToWire, keyAlgorithm,
  canonical, signWire, verifyWire, identityKeypair, cnsaOnly,
  dhKeypair, dhDerive, fingerprint,
} from "./src/suite.mjs"; // also asserts the runtime (Node 24+, ML-KEM)

const MAX_SKIP = 1024; // cap the skipped-message-key cache (memory-exhaustion guard)
const MAX_SKIP_CHAINS = 4; // retain skipped keys across at most 4 receiving-chain generations

// --- primitives -------------------------------------------------------------

const hkdf = (s, ikm, salt, info, len) => suiteHkdf(s, ikm, salt, info, len, s.ratchetDomain);

// Root ratchet: fold a fresh KEM secret into the root chain, emit the next root
// and a new chain key. HKDF is one-way, so a stolen root can't rewind.
function rootKDF(s, rootKey, kemSecret) {
  const okm = hkdf(s, kemSecret, rootKey, "root", 64);
  return { rootKey: okm.subarray(0, 32), chainKey: okm.subarray(32, 64) };
}

// Symmetric chain ratchet: one message key + the next chain key. Distinct info
// strings keep the two outputs independent.
function chainKDF(s, chainKey) {
  return { messageKey: hkdf(s, chainKey, Buffer.alloc(0), "msg", 32), next: hkdf(s, chainKey, Buffer.alloc(0), "chain", 32) };
}

// A message key is used exactly once; derive both the AEAD key and its nonce
// from it, so the (key, nonce) pair is unique by construction (no reuse risk).
function aead(s, messageKey) {
  const okm = hkdf(s, messageKey, Buffer.alloc(0), "aead", 44);
  return { key: okm.subarray(0, 32), nonce: okm.subarray(32, 44) };
}

const pubWire = pubToWire;

// --- state ------------------------------------------------------------------
// A ratchet session. `self` is our current KEM keypair (peers encapsulate TO it);
// `peerPubWire` is the peer's latest ratchet public key (we encapsulate to it).
//
//   initInitiator(sharedRoot, peerPrekeyPubWire, { suite }) — the side that sends
//     first; it holds the responder's out-of-band prekey public key and has no
//     sending chain until its first send performs a KEM step.
//   initResponder(sharedRoot, prekeyKeypair, { suite })     — the side that
//     published the prekey; it cannot send until it has received once.
//
// `sharedRoot` is the symmetric root from pollinate() (out-of-band, already PQ).
// The responder's prekey public half rides out-of-band in the same pollen.
// `suite` defaults to the current one (v2, ML-KEM-1024); both ends must agree.

// A one-time prekey the responder publishes. `hybrid` also mints an X25519 half
// (attached as `.dh`) so the first root step can carry both legs; the pure-KEM
// shape (`.publicKey`/`.privateKey`) is unchanged, so non-hybrid callers see no
// difference.
export function responderPrekey(suiteId = CURRENT, { hybrid = false } = {}) {
  const kp = kemKeypair(getSuite(suiteId));
  if (hybrid) kp.dh = dhKeypair();
  return kp;
}

function newSession(s, fields) {
  return {
    suite: s.id, CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0, skipped: new Map(),
    hybrid: false, peerDhPubWire: null, sendDhPub: null, peer: null, gate: null, auth: null, repair: null, ...fields,
  };
}

// SIGNED PREKEYS (suite v2+). The responder signs its prekey with its ML-DSA-87
// identity (the same identity that signs its pollen), and a v2 initiator only
// accepts a prekey whose bundle verifies — optionally pinned to the identity it
// expects (e.g. the one in the peer's verified pollen). This stops a swapped
// prekey from silently routing the first KEM step to someone else. Only the
// bundle is signed, not each turn: per-turn ML-DSA-87 would add 4,627 bytes to
// every direction change (decision recorded in the CNSA 2.0 milestone plan).
const prekeyMessage = (s, body) => Buffer.from(`${s.ratchetDomain}/prekey\n${canonical(body)}`, "utf8");

export function prekeyBundle(identity, prekeyKeypair, suiteId = CURRENT, { hybrid = false } = {}) {
  const s = getSuite(suiteId);
  if (!s.sig) throw new Error(`suite v${s.id} has no signed prekeys; pass the prekey public key directly`);
  if (hybrid && !prekeyKeypair.dh) throw new Error("hybrid prekey bundle needs a prekey from responderPrekey(.., { hybrid: true })");
  const body = { v: s.id, prekey: pubWire(prekeyKeypair.publicKey), identity: identity.pub };
  // The hybrid intent and the X25519 prekey ride INSIDE the signed body, so both
  // ends agree on hybrid over an authenticated channel and a swap is caught.
  if (hybrid) { body.hybrid = true; body.dhPrekey = pubWire(prekeyKeypair.dh.publicKey); }
  return { ...body, sig: signWire(s, identity.priv, prekeyMessage(s, body)) };
}

export function verifyPrekeyBundle(bundle, suiteId = CURRENT) {
  const s = getSuite(suiteId);
  if (!bundle || typeof bundle !== "object" || bundle.v !== s.id) return false;
  const { sig, ...body } = bundle;
  return verifyWire(s, body.identity, prekeyMessage(s, body), sig);
}

// WHO SPEAKS FIRST (suite v2+). The signed prekey tells the initiator who the
// responder is. The other way round, the shared root alone is no proof: after an
// offline pairing it can be worked out from the two pollen grains, so whoever
// recorded both could speak first in the peer's place. An initiator that has its
// identity key therefore signs its first ratchet key, and a responder that was
// told whom to expect (`peer`) opens nothing until that signature checks out.
//
// Signed: who it is for (the responder's identity and prekey) and the initiator's
// first ratchet key and KEM ciphertext. Only the holder of that ratchet key can
// go on, so the signature is worthless to anyone who copies it. It rides beside
// the header as `auth` on the first messages (until the peer answers, at most
// PROOF_MESSAGES of them, so losing one does no harm). Older versions ignore it.
export const PROOF_MESSAGES = 16;
const firstMessage = (s, body) => Buffer.from(`${s.ratchetDomain}/first-message\n${canonical(body)}`, "utf8");
const firstMessageBody = (s, to, prekey, { pub, ct, dh }) => ({ v: s.id, to, prekey, pub, ct, ...(dh ? { dh } : {}) });
const sameFpr = (a, b) => a != null && b != null && String(a).replace(/\s+/g, "").toLowerCase() === String(b).replace(/\s+/g, "").toLowerCase();

// Who is at the other end of a session, as far as this side has checked:
//   { fingerprint, checked: true }   compared with a fingerprint you gave
//   { fingerprint, checked: false }  seen, but nobody compared it
//   { fingerprint, waiting: true }   whom this side waits for; nobody spoke yet
//   null                             not known (v1, or made by an older version)
export function sessionPeer(st) {
  if (st.peer) return { fingerprint: st.peer.fingerprint, checked: !!st.peer.checked, waiting: false };
  if (st.gate?.expect) return { fingerprint: st.gate.expect, checked: !!st.gate.required, waiting: true };
  return null;
}

// REPAIR. When too much is lost, a tunnel starts over from a fresh signed prekey
// (rekey, tunnel/reliable-frame.mjs) and mixes in a secret both ends still hold.
// That is `repair`, set apart from the shared root when the session starts and
// kept until it ends. It used to be the flower's own root, which the two ends only
// share after `kf pollinate`: after `kf pair`, or between garden plots, a repair
// could never succeed. It opens no messages, and on its own it does not let anyone
// repair: that takes the peer's signature and a new ML-KEM exchange.
const repairSecret = (s, sharedRoot) => hkdf(s, sharedRoot, Buffer.alloc(0), "repair", 32);

// The root for a repaired session, or null when this session has no repair secret
// (v1, or made by a version before 0.4.0).
export function repairRoot(st, salt, epoch) {
  return st.repair ? hkdf(getSuite(st.suite), st.repair, salt, `repair/epoch/${epoch}`, 32) : null;
}

// Record a comparison made outside this file (kf pair, a pin given later).
export function markPeerChecked(st, peerFingerprint) {
  if (st.peer && !sameFpr(st.peer.fingerprint, peerFingerprint)) {
    throw new Error(`this session is with ${st.peer.fingerprint}, not ${peerFingerprint}`);
  }
  st.peer = { fingerprint: peerFingerprint, checked: true };
  return st;
}

// Checked before anything is decrypted, so a refusal leaves the session as it was.
function checkFirstMessage(s, st, msg) {
  const { gate } = st;
  const { auth, header } = msg;
  if (!auth) {
    if (gate.required) throw new Error("the other side did not prove who it is (it may run a KEYflower older than 0.4.0); refusing");
    return null;
  }
  if (typeof auth !== "object" || typeof auth.identity !== "string" || typeof auth.sig !== "string") {
    throw new Error("the other side's proof of identity is malformed");
  }
  let fpr = null;
  try { fpr = fingerprint(s, auth.identity); } catch { /* not a key */ }
  if (gate.expect && !sameFpr(fpr, gate.expect)) {
    throw new Error(`the other side is ${fpr ?? "an unknown identity"}, expected ${gate.expect}`);
  }
  const body = firstMessageBody(s, gate.self, pubWire(st.self.publicKey), header);
  let good = false;
  try { good = verifyWire(s, auth.identity, firstMessage(s, body), auth.sig); } catch { /* not a valid key or signature */ }
  if (!good) throw new Error("the other side's proof of identity is invalid");
  return { fingerprint: fpr, checked: !!gate.expect };
}

// `peerPrekey`: v1 = the prekey public wire string; v2+ = a signed bundle.
// `identity`: this side's identity keypair; signs the first message (see above).
// `peerChecked`: the caller compared the bundle's signer with a pin of its own.
export function initInitiator(sharedRoot, peerPrekey, { suite = CURRENT, peerIdentity, identity = null, peerChecked = false } = {}) {
  const s = getSuite(suite);
  let peerPubWire = peerPrekey, hybrid = false, peerDhPubWire = null;
  if (s.sig) {
    if (!verifyPrekeyBundle(peerPrekey, s.id)) throw new Error("peer prekey bundle is missing or its signature is invalid");
    if (peerIdentity != null && peerPrekey.identity !== peerIdentity) throw new Error("peer prekey is signed by an unexpected identity");
    peerPubWire = peerPrekey.prekey;
    if (peerPrekey.hybrid) { // the responder asked for a hybrid session (authenticated)
      if (!peerPrekey.dhPrekey) throw new Error("hybrid prekey bundle is missing its X25519 prekey");
      hybrid = true; peerDhPubWire = peerPrekey.dhPrekey;
    }
  }
  const st = newSession(s, {
    rootKey: Buffer.from(sharedRoot), self: null, peerPubWire, peerPrekeyPriv: null, needSendStep: true,
    hybrid, peerDhPubWire,
    ...(s.sig ? { repair: repairSecret(s, sharedRoot) } : {}),
  });
  if (!s.sig) return st;
  st.peer = { fingerprint: fingerprint(s, peerPrekey.identity), checked: peerIdentity != null || !!peerChecked };
  if (identity) {
    // The first KEM step is taken now, because the session keeps no identity key
    // to sign with later.
    sendStep(s, st); st.needSendStep = false;
    const body = firstMessageBody(s, peerPrekey.identity, peerPrekey.prekey, { pub: pubWire(st.self.publicKey), ct: st.sendCt, dh: st.hybrid ? st.sendDhPub : null });
    st.auth = { identity: identity.pub, sig: signWire(s, identity.priv, firstMessage(s, body)) };
  }
  return st;
}

// `peer` (suite v2+): { self, expect, required }: this side's own identity public
// key, the fingerprint to accept, and whether a first message without proof is
// refused (the default). Without `peer` the caller does its own checking.
export function initResponder(sharedRoot, prekeyKeypair, { suite = CURRENT, peer = null } = {}) {
  const s = getSuite(suite);
  if (keyAlgorithm(prekeyKeypair.privateKey) !== s.kem) {
    throw new Error(`prekey is ${keyAlgorithm(prekeyKeypair.privateKey)}, suite v${s.id} requires ${s.kem}`);
  }
  return newSession(s, {
    rootKey: Buffer.from(sharedRoot), self: prekeyKeypair, peerPubWire: null, peerPrekeyPriv: prekeyKeypair.privateKey, needSendStep: false,
    hybrid: !!prekeyKeypair.dh, // the X25519 half rides on the prekey (self.dh)
    ...(s.sig ? { repair: repairSecret(s, sharedRoot) } : {}),
    ...(s.sig && peer ? { gate: { id: randomBytes(16).toString("hex"), self: peer.self, expect: peer.expect ?? null, required: peer.required !== false } } : {}),
  });
}

// v1 headers carry no version (legacy wire format); v2+ headers carry `v`.
const headerSuite = (header) => header.v ?? 1;
const aadOf = (header) => Buffer.from(JSON.stringify(header), "utf8");

// --- sending ----------------------------------------------------------------

function sendStep(s, st) {
  // Encapsulate a fresh secret to the peer's current key; re-seed the root into a
  // new sending chain; publish a fresh keypair for the peer to answer against.
  // The KEM ciphertext is stashed and then carried on EVERY message of this chain
  // (not just the first), so any surviving message can drive the receiver's step
  // — reordering and small losses within a chain stay decryptable.
  // kemEncapsulate refuses a peer key that isn't this suite's KEM (no downgrade).
  const { sharedKey, ciphertext } = kemEncapsulate(s, st.peerPubWire);
  st.self = kemKeypair(s);
  let secret = sharedKey;
  if (st.hybrid) {
    // Fold a fresh X25519 ECDH secret in ALONGSIDE the KEM secret (concatenated,
    // never XORed): DH our new private half against the peer's current public one,
    // and publish our new public half for the peer to answer on the next turn.
    const dh = dhKeypair();
    secret = Buffer.concat([sharedKey, dhDerive(dh.privateKey, st.peerDhPubWire)]);
    st.self.dh = dh;
    st.sendDhPub = pubToWire(dh.publicKey);
  }
  const r = rootKDF(s, st.rootKey, secret);
  st.rootKey = r.rootKey; st.CKs = r.chainKey;
  st.sendCt = ciphertext.toString("base64");
  st.PN = st.Ns; st.Ns = 0;
}

export function ratchetEncrypt(st, plaintext) {
  const s = getSuite(st.suite);
  // Guard the message contract explicitly: Buffer.from() would silently coerce a
  // number into zero-filled bytes or throw opaquely on an object. Callers pass a
  // utf8 string or raw bytes (the CLI base64-wraps arbitrary payloads).
  if (typeof plaintext !== "string" && !Buffer.isBuffer(plaintext) && !(plaintext instanceof Uint8Array)) {
    throw new TypeError("ratchetEncrypt: plaintext must be a string, Buffer, or Uint8Array");
  }
  if (st.needSendStep) { sendStep(s, st); st.needSendStep = false; } // direction change → KEM step
  if (!st.CKs) throw new Error("no sending chain (responder must receive before it can send)");
  const { messageKey, next } = chainKDF(s, st.CKs);
  st.CKs = next;
  const base = { pub: pubWire(st.self.publicKey), ct: st.sendCt, pn: st.PN, n: st.Ns };
  if (st.hybrid) base.dh = st.sendDhPub; // our fresh X25519 public half (bound by the GCM tag via AAD)
  const header = s.id === 1 ? base : { v: s.id, ...base };
  st.Ns++;
  const { key, nonce } = aead(s, messageKey);
  const { ciphertext, tag } = seal(s, key, nonce, Buffer.from(plaintext), aadOf(header));
  return {
    header, ciphertext: ciphertext.toString("base64"), tag: tag.toString("base64"),
    ...(st.auth && header.n < PROOF_MESSAGES ? { auth: st.auth } : {}),
  };
}

// --- receiving --------------------------------------------------------------

function tryDecrypt(s, messageKey, msg) {
  const { key, nonce } = aead(s, messageKey);
  return open(s, key, nonce, Buffer.from(msg.ciphertext, "base64"), Buffer.from(msg.tag, "base64"), aadOf(msg.header)); // throws on tamper/wrong key
}

const skipKey = (pubWireStr, n) => `${pubWireStr}:${n}`;

// Prune skipped keys from receiving chains older than MAX_SKIP_CHAINS generations
// so stale chain keys don't linger indefinitely across long-lived sessions.
function pruneSkippedChains(st) {
  const chains = [];
  const seen = new Set();
  for (const k of st.skipped.keys()) {
    const pub = k.slice(0, k.lastIndexOf(":"));
    if (!seen.has(pub)) { seen.add(pub); chains.push(pub); }
  }
  if (chains.length <= MAX_SKIP_CHAINS) return;
  const evict = new Set(chains.slice(0, chains.length - MAX_SKIP_CHAINS));
  for (const [k, mk] of st.skipped) {
    if (evict.has(k.slice(0, k.lastIndexOf(":")))) {
      if (Buffer.isBuffer(mk)) mk.fill(0);
      st.skipped.delete(k);
    }
  }
}

// Advance the receiving chain, caching keys for messages numbered before `until`
// that we haven't seen (out-of-order / small gaps).
function skipRecv(s, st, until) {
  if (!st.CKr) return;
  if (until - st.Nr > MAX_SKIP) throw new Error("too many skipped messages");
  while (st.Nr < until) {
    const { messageKey, next } = chainKDF(s, st.CKr);
    st.skipped.set(skipKey(st.peerPubWire, st.Nr), messageKey);
    if (st.skipped.size > MAX_SKIP) {
      const oldestKey = st.skipped.keys().next().value;
      const oldestVal = st.skipped.get(oldestKey);
      if (Buffer.isBuffer(oldestVal)) oldestVal.fill(0);
      st.skipped.delete(oldestKey);
    }
    st.CKr = next; st.Nr++;
  }
}

function recvStep(s, st, header) {
  // Decapsulate with the private half of the key WE last published; re-seed the
  // root into a new receiving chain; adopt the sender's fresh public key.
  skipRecv(s, st, header.pn); // finish out the previous receiving chain
  pruneSkippedChains(st);
  const privKey = st.self ? st.self.privateKey : st.peerPrekeyPriv;
  const sharedKey = kemDecapsulate(privKey, Buffer.from(header.ct, "base64"));
  let secret = sharedKey;
  if (st.hybrid) {
    // Mirror of sendStep: DH our last-published private half (self.dh) against the
    // sender's fresh public half. A hybrid session refuses a step with no X25519
    // key — there is no silent fallback to KEM-only.
    if (!header.dh) throw new Error("hybrid ratchet step is missing its X25519 public key");
    secret = Buffer.concat([sharedKey, dhDerive(st.self.dh.privateKey, header.dh)]);
    st.peerDhPubWire = header.dh;
  }
  const r = rootKDF(s, st.rootKey, secret);
  st.rootKey = r.rootKey; st.CKr = r.chainKey;
  st.peerPubWire = header.pub;
  st.Nr = 0;
  st.needSendStep = true; // our next send must take its own KEM step
  st.auth = null;         // the peer answered, so it has our proof
}

// A message that does not open leaves the session exactly as it was: the work is
// done on a copy, which only replaces the session when the message was genuine.
// Otherwise one replayed or damaged message could make the real ones after it fail.
export function ratchetDecrypt(st, msg) {
  const next = cloneState(st);
  for (const [id, key] of next.skipped) next.skipped.set(id, Buffer.from(key)); // used keys are zeroed
  const plain = decryptInPlace(next, msg);
  for (const key of st.skipped.values()) key.fill(0);
  Object.assign(st, next);
  return plain;
}

function decryptInPlace(st, msg) {
  const s = getSuite(st.suite);
  const { header } = msg;
  // Refuse cross-suite traffic up front: a v1 peer can't talk to a v2 session.
  if (headerSuite(header) !== s.id) {
    throw new Error(`message is ratchet suite v${headerSuite(header)}, this session is v${s.id}; both ends must use the same suite`);
  }
  if (!Number.isInteger(header?.n) || header.n < 0 || !Number.isInteger(header?.pn) || header.pn < 0) {
    throw new Error("ratchet header counters must be non-negative integers");
  }
  if (st.gate) {
    // Nobody has spoken yet: settle who this is, then open the message.
    const { gate } = st;
    const who = checkFirstMessage(s, st, msg);
    st.gate = null;
    try {
      const plain = decryptInPlace(st, msg);
      st.peer = who;
      return plain;
    } catch (e) { st.gate = gate; throw e; }
  }
  const keyId = skipKey(header.pub, header.n);
  const cached = st.skipped.get(keyId);
  if (cached) {
    const plain = tryDecrypt(s, cached, msg).toString("utf8");
    if (Buffer.isBuffer(cached)) cached.fill(0);
    st.skipped.delete(keyId);
    return plain;
  }

  if (header.pub !== st.peerPubWire) {           // new peer key ⇒ direction change
    if (!header.ct) throw new Error("ratchet step message is missing its KEM ciphertext");
    recvStep(s, st, header);
  }
  if (header.n < st.Nr) throw new Error("stale or replayed message");
  skipRecv(s, st, header.n);                       // catch up to this message in the chain
  const { messageKey, next } = chainKDF(s, st.CKr);
  st.CKr = next; st.Nr++;
  return tryDecrypt(s, messageKey, msg).toString("utf8");
}

// --- helpers for automatic migration (migration.mjs) -------------------------

// True when our next send takes a fresh KEM step (we've heard from the peer
// since we last stepped). Turn-taking matters: this KEM ratchet keeps only our
// CURRENT keypair, so if both sides stepped at once, one step would be
// encapsulated to a key the other side had already replaced.
export const turnIsMine = (st) => st.needSendStep;
export const canSend = (st) => st.needSendStep || !!st.CKs;

// A key both ends share after the same root step, for mixing into something
// else (the living flower's root). Domain-separated; never used for messages.
export function exportKey(st, label, len = 32) {
  return hkdf(getSuite(st.suite), st.rootKey, Buffer.alloc(0), `export/${label}`, len);
}

export const cloneStateForTest = (st) => cloneState(st);

// ---------------------------------------------------------------------------
// self-test / demonstration
// ---------------------------------------------------------------------------

function demo() {
  const ok = (c, m) => { console.log(`  ${c ? "✓" : "✗"} ${m}`); if (!c) process.exitCode = 1; };
  const tries = (fn) => { try { return fn(); } catch { return null; } };

  console.log("KEYflower ratchet — demonstration\n");

  // Handshake: a shared root from pollinate (here just shared bytes) + Bob's
  // out-of-band KEM prekey. Alice initiates.
  const sharedRoot = randomBytes(32);
  const prekey = responderPrekey();
  const bobId = identityKeypair(getSuite(CURRENT)); // Bob's ML-DSA-87 identity (from his flower)
  const bundle = prekeyBundle(bobId, prekey);
  const makePair = () => [initInitiator(sharedRoot, bundle, { peerIdentity: bobId.pub }), initResponder(sharedRoot, prekey)];

  // 1. Multi-turn conversation, both directions, multiple messages per turn.
  console.log("1. A back-and-forth conversation round-trips");
  let [alice, bob] = makePair();
  ok(ratchetDecrypt(bob, ratchetEncrypt(alice, "hello bob")) === "hello bob", "A→B  #1");
  ok(ratchetDecrypt(bob, ratchetEncrypt(alice, "still alice")) === "still alice", "A→B  #2 (same chain, no KEM step)");
  ok(ratchetDecrypt(alice, ratchetEncrypt(bob, "hi alice")) === "hi alice", "B→A  #1 (direction change → KEM step)");
  ok(ratchetDecrypt(alice, ratchetEncrypt(bob, "how are you")) === "how are you", "B→A  #2");
  ok(ratchetDecrypt(bob, ratchetEncrypt(alice, "good, thanks")) === "good, thanks", "A→B  #3 (turn back)");

  // 2. The responder cannot speak first (no peer key until it has received).
  console.log("\n2. Responder cannot send before it has received");
  const [, freshBob] = makePair();
  ok(tries(() => ratchetEncrypt(freshBob, "too early")) === null, "Bob sending first throws (by design)");

  // 3. Forward secrecy — a message key is spent and gone.
  console.log("\n3. Forward secrecy (a captured later state cannot reopen an earlier message)");
  [alice, bob] = makePair();
  const m1 = ratchetEncrypt(alice, "burn after reading");
  ratchetDecrypt(bob, m1);                 // Bob consumes #1 (advances his chain past it)
  ratchetDecrypt(bob, ratchetEncrypt(alice, "second message")); // chain moves on
  ok(tries(() => ratchetDecrypt(bob, m1)) === null, "replaying the first message fails — its key was spent");

  // 4. POST-COMPROMISE SECURITY — the self-healing property.
  console.log("\n4. Self-healing after a FULL state compromise");
  [alice, bob] = makePair();
  ratchetDecrypt(bob, ratchetEncrypt(alice, "pre-compromise"));
  // Attacker clones Bob's ENTIRE state right now (deep-ish copy of the live session).
  const stolen = cloneState(bob);
  // One clean round-trip injects fresh ML-KEM secrets the attacker never saw.
  const reply = ratchetEncrypt(bob, "my turn");            // Bob→Alice: KEM step (fresh keypair)
  ratchetDecrypt(alice, reply);
  const healed = ratchetEncrypt(alice, "post-heal secret"); // Alice→Bob: KEM step to Bob's NEW key
  ok(ratchetDecrypt(bob, healed) === "post-heal secret", "the real Bob still follows the conversation");
  ok(tries(() => ratchetDecrypt(stolen, healed)) === null,
     "the attacker's stolen snapshot CANNOT decrypt after the heal (post-compromise security)");

  // 5. Tamper rejection — header and ciphertext are both bound by the GCM tag.
  console.log("\n5. Authentication (tampering is rejected)");
  [alice, bob] = makePair();
  const good = ratchetEncrypt(alice, "authentic");
  const flipBody = { ...good, ciphertext: Buffer.from(good.ciphertext, "base64") };
  flipBody.ciphertext[0] ^= 1; flipBody.ciphertext = flipBody.ciphertext.toString("base64");
  ok(tries(() => ratchetDecrypt(cloneState(bob), flipBody)) === null, "flipped ciphertext byte → reject");
  const forgeHeader = { ...good, header: { ...good.header, n: good.header.n + 1 } };
  ok(tries(() => ratchetDecrypt(cloneState(bob), forgeHeader)) === null, "edited header (AAD) → reject");

  // 6. Out-of-order delivery within a chain (skipped-key cache).
  console.log("\n6. Out-of-order delivery is handled");
  [alice, bob] = makePair();
  const a = ratchetEncrypt(alice, "msg A");
  const b = ratchetEncrypt(alice, "msg B");
  const c = ratchetEncrypt(alice, "msg C");
  ok(ratchetDecrypt(bob, c) === "msg C", "receive #3 first (cache #1,#2)");
  ok(ratchetDecrypt(bob, a) === "msg A", "then #1 from cache");
  ok(ratchetDecrypt(bob, b) === "msg B", "then #2 from cache");

  // 7. Suites: v2 (default) is ML-KEM-1024; v1 still works on its own; no mixing.
  console.log("\n7. Suite separation (v2 = ML-KEM-1024, v1 legacy, no cross-talk)");
  [alice, bob] = makePair();
  const v2msg = ratchetEncrypt(alice, "cnsa");
  ok(v2msg.header.v === 2 && Buffer.from(v2msg.header.ct, "base64").length === 1568,
     "default session is suite v2 (ML-KEM-1024 ciphertext = 1568 bytes)");
  if (cnsaOnly()) {
    ok(tries(() => responderPrekey(1)) === null, "CNSA-only mode: suite v1 sessions are refused");
  } else {
    const preV1 = responderPrekey(1);
    const a1 = initInitiator(sharedRoot, pubWire(preV1.publicKey), { suite: 1 });
    const b1 = initResponder(sharedRoot, preV1, { suite: 1 });
    const v1msg = ratchetEncrypt(a1, "legacy");
    ok(ratchetDecrypt(b1, v1msg) === "legacy" && v1msg.header.v === undefined, "a v1 session still round-trips (legacy wire format)");
    ok(tries(() => ratchetDecrypt(cloneState(bob), v1msg)) === null, "a v2 session refuses a v1 message");
    const badBundle = prekeyBundle(bobId, preV1); // validly signed, but a 768 key
    const downgrade = initInitiator(sharedRoot, badBundle); // v2 session, v1 (768) prekey
    ok(tries(() => ratchetEncrypt(downgrade, "x")) === null, "a v2 session refuses to encapsulate to an ML-KEM-768 key");
    ok(tries(() => initResponder(sharedRoot, preV1)) === null, "a v2 responder refuses an ML-KEM-768 prekey");
  }

  // 8. Signed prekeys (ML-DSA-87): an unsigned, altered or foreign prekey is refused.
  console.log("\n8. Signed prekeys (ML-DSA-87)");
  ok(verifyPrekeyBundle(bundle), "Bob's prekey bundle verifies under his identity");
  ok(tries(() => initInitiator(sharedRoot, pubWire(prekey.publicKey))) === null, "a bare (unsigned) prekey is refused in v2");
  const evilPre = responderPrekey();
  const swappedPre = { ...bundle, prekey: pubWire(evilPre.publicKey) };
  ok(tries(() => initInitiator(sharedRoot, swappedPre)) === null, "a prekey swapped after signing is refused");
  const malId = identityKeypair(getSuite(CURRENT));
  const malBundle = prekeyBundle(malId, evilPre); // validly signed by Mallory
  ok(tries(() => initInitiator(sharedRoot, malBundle, { peerIdentity: bobId.pub })) === null,
     "a validly signed prekey from the wrong identity is refused when Bob's identity is pinned");

  // 9. Hybrid root step (X25519 + ML-KEM): opt-in, authenticated, strictly stronger.
  console.log("\n9. Hybrid X25519 + ML-KEM root step (opt-in defense-in-depth)");
  const hPrekey = responderPrekey(CURRENT, { hybrid: true });
  const hBundle = prekeyBundle(bobId, hPrekey, CURRENT, { hybrid: true });
  ok(hBundle.hybrid === true && typeof hBundle.dhPrekey === "string", "a hybrid prekey bundle carries a signed X25519 prekey");
  ok(verifyPrekeyBundle(hBundle), "the hybrid bundle verifies under Bob's identity");
  const makeHybrid = () => [initInitiator(sharedRoot, hBundle, { peerIdentity: bobId.pub }), initResponder(sharedRoot, hPrekey)];
  let [ha, hb] = makeHybrid();
  ok(ha.hybrid && hb.hybrid, "both ends negotiated hybrid from the signed bundle");
  const hm = ratchetEncrypt(ha, "hybrid hello");
  ok(typeof hm.header.dh === "string", "a hybrid message header carries the sender's fresh X25519 key");
  ok(ratchetDecrypt(hb, hm) === "hybrid hello", "A→B hybrid round-trips");
  ok(ratchetDecrypt(ha, ratchetEncrypt(hb, "hi back")) === "hi back", "B→A hybrid (direction change → fresh ML-KEM + X25519)");

  // Self-healing still holds with both legs.
  [ha, hb] = makeHybrid();
  ratchetDecrypt(hb, ratchetEncrypt(ha, "pre-compromise"));
  const hStolen = cloneState(hb);
  ratchetDecrypt(ha, ratchetEncrypt(hb, "my turn"));
  const hHealed = ratchetEncrypt(ha, "post-heal secret");
  ok(ratchetDecrypt(hb, hHealed) === "post-heal secret", "the real Bob follows the hybrid conversation after the heal");
  ok(tries(() => ratchetDecrypt(hStolen, hHealed)) === null, "a stolen hybrid snapshot cannot decrypt after the heal");

  // No silent downgrade: a step with its X25519 key stripped is refused.
  [ha, hb] = makeHybrid();
  const good9 = ratchetEncrypt(ha, "x");
  const noDh = { ...good9, header: { ...good9.header } }; delete noDh.header.dh;
  ok(tries(() => ratchetDecrypt(cloneState(hb), noDh)) === null, "a hybrid step with its X25519 key removed is refused (no KEM-only fallback)");

  // 10. Skipped-key cache survives a direction change (cross-chain late delivery).
  //     A message from chain 1 can arrive AFTER the conversation has turned around
  //     into chain 2; because the cache is keyed by the sender's public key, not a
  //     per-session counter, the late message still decrypts from the cache. This
  //     exercises the skipped lookup before the `header.pub !== peerPubWire` branch
  //     across a KEM step.
  console.log("\n10. Skipped-key cache survives a direction change (cross-chain late delivery)");
  [alice, bob] = makePair();
  const a0 = ratchetEncrypt(alice, "chain1 #0");
  const a1 = ratchetEncrypt(alice, "chain1 #1");
  const a2 = ratchetEncrypt(alice, "chain1 #2");
  ok(ratchetDecrypt(bob, a2) === "chain1 #2", "Bob receives chain-1 #2 first (caches #0,#1)");
  ratchetDecrypt(alice, ratchetEncrypt(bob, "turn")); // direction change → chain 2 is coming
  const b0 = ratchetEncrypt(alice, "chain2 #0");       // fresh sending chain (new pub)
  ok(ratchetDecrypt(bob, b0) === "chain2 #0", "Bob follows the turn into chain 2");
  ok(ratchetDecrypt(bob, a0) === "chain1 #0", "a late chain-1 message still decrypts from the cache after the direction change");
  ok(ratchetDecrypt(bob, a1) === "chain1 #1", "and the second late chain-1 message too");

  // 11. Message contract: a non-string / non-bytes plaintext is rejected cleanly.
  console.log("\n11. Plaintext type guard");
  [alice] = makePair();
  ok(tries(() => ratchetEncrypt(alice, 1234)) === null, "a numeric plaintext is refused (no silent Buffer coercion)");
  ok(tries(() => ratchetEncrypt(alice, { not: "bytes" })) === null, "an object plaintext is refused");
  ok(ratchetEncrypt(alice, Buffer.from("raw bytes")) != null, "a Buffer plaintext is accepted");

  // 12. Per-receiving-chain skipped-key pruning & 12-byte AEAD nonce guard.
  console.log("\n12. Per-chain skipped-key pruning & AEAD nonce guard");
  [alice, bob] = makePair();
  const ancientSkipped = [];
  for (let gen = 0; gen < MAX_SKIP_CHAINS + 2; gen++) {
    const dropped = ratchetEncrypt(alice, `gen${gen}-dropped`);
    const delivered = ratchetEncrypt(alice, `gen${gen}-delivered`);
    ancientSkipped.push(dropped);
    ok(ratchetDecrypt(bob, delivered) === `gen${gen}-delivered`, `gen ${gen} delivered (caches skipped #0)`);
    ratchetDecrypt(alice, ratchetEncrypt(bob, `turn-${gen}`));
  }
  ok(tries(() => ratchetDecrypt(cloneState(bob), ancientSkipped[0])) === null,
    "skipped key older than MAX_SKIP_CHAINS generations is pruned");
  ok(ratchetDecrypt(bob, ancientSkipped[ancientSkipped.length - 1]) === `gen${MAX_SKIP_CHAINS + 1}-dropped`,
    "recent skipped key within MAX_SKIP_CHAINS still decrypts");
  const curSuite = getSuite(CURRENT);
  const k32 = randomBytes(32);
  ok(tries(() => seal(curSuite, k32, Buffer.alloc(8), Buffer.from("x"))) === null, "seal() rejects 8-byte nonce");
  ok(tries(() => seal(curSuite, k32, "123456789012", Buffer.from("x"))) === null, "seal() rejects string nonce");
  ok(tries(() => open(curSuite, k32, Buffer.alloc(16), Buffer.alloc(1), Buffer.alloc(16))) === null, "open() rejects 16-byte nonce");

  console.log(`\nDone.${process.exitCode ? " (some checks FAILED)" : " all checks passed."}`);
}

// Deep-enough copy of a session for the compromise demo (KeyObjects are
// immutable, so they can be shared; everything else is cloned).
function cloneState(st) {
  return {
    ...st,
    rootKey: Buffer.from(st.rootKey), CKs: st.CKs && Buffer.from(st.CKs), CKr: st.CKr && Buffer.from(st.CKr),
    skipped: new Map(st.skipped),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) demo();
