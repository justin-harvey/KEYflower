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
// trapdoor, so the post-quantum claim in CRYPTO.md stays unqualified. Algorithms
// come from the session's SUITE (src/suite.mjs): v2 (the default, CNSA 2.0) uses
// ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM; v1 (legacy) uses ML-KEM-768 +
// HKDF-SHA256. Both ends must run the same suite; a message from another suite
// is refused. See RATCHET-DESIGN.md for the full design and honest caveats (this
// implements a known pattern; it is not audited).

import {
  suite as getSuite, CURRENT, hkdf as suiteHkdf, seal, open, randomBytes,
  kemKeypair, kemEncapsulate, kemDecapsulate, pubToWire, keyAlgorithm,
  canonical, signWire, verifyWire, identityKeypair, cnsaOnly,
} from "./src/suite.mjs"; // also asserts the runtime (Node 24+, ML-KEM)

const MAX_SKIP = 1024; // cap the skipped-message-key cache (memory-exhaustion guard)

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

export function responderPrekey(suiteId = CURRENT) { return kemKeypair(getSuite(suiteId)); }

function newSession(s, fields) {
  return {
    suite: s.id, CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0, skipped: new Map(), ...fields,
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

export function prekeyBundle(identity, prekeyKeypair, suiteId = CURRENT) {
  const s = getSuite(suiteId);
  if (!s.sig) throw new Error(`suite v${s.id} has no signed prekeys; pass the prekey public key directly`);
  const body = { v: s.id, prekey: pubWire(prekeyKeypair.publicKey), identity: identity.pub };
  return { ...body, sig: signWire(s, identity.priv, prekeyMessage(s, body)) };
}

export function verifyPrekeyBundle(bundle, suiteId = CURRENT) {
  const s = getSuite(suiteId);
  if (!bundle || typeof bundle !== "object" || bundle.v !== s.id) return false;
  const { sig, ...body } = bundle;
  return verifyWire(s, body.identity, prekeyMessage(s, body), sig);
}

// `peerPrekey`: v1 = the prekey public wire string; v2+ = a signed bundle.
export function initInitiator(sharedRoot, peerPrekey, { suite = CURRENT, peerIdentity } = {}) {
  const s = getSuite(suite);
  let peerPubWire = peerPrekey;
  if (s.sig) {
    if (!verifyPrekeyBundle(peerPrekey, s.id)) throw new Error("peer prekey bundle is missing or its signature is invalid");
    if (peerIdentity != null && peerPrekey.identity !== peerIdentity) throw new Error("peer prekey is signed by an unexpected identity");
    peerPubWire = peerPrekey.prekey;
  }
  return newSession(s, {
    rootKey: Buffer.from(sharedRoot), self: null, peerPubWire, peerPrekeyPriv: null, needSendStep: true,
  });
}

export function initResponder(sharedRoot, prekeyKeypair, { suite = CURRENT } = {}) {
  const s = getSuite(suite);
  if (keyAlgorithm(prekeyKeypair.privateKey) !== s.kem) {
    throw new Error(`prekey is ${keyAlgorithm(prekeyKeypair.privateKey)}, suite v${s.id} requires ${s.kem}`);
  }
  return newSession(s, {
    rootKey: Buffer.from(sharedRoot), self: prekeyKeypair, peerPubWire: null, peerPrekeyPriv: prekeyKeypair.privateKey, needSendStep: false,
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
  const r = rootKDF(s, st.rootKey, sharedKey);
  st.rootKey = r.rootKey; st.CKs = r.chainKey;
  st.self = kemKeypair(s);
  st.sendCt = ciphertext.toString("base64");
  st.PN = st.Ns; st.Ns = 0;
}

export function ratchetEncrypt(st, plaintext) {
  const s = getSuite(st.suite);
  if (st.needSendStep) { sendStep(s, st); st.needSendStep = false; } // direction change → KEM step
  if (!st.CKs) throw new Error("no sending chain (responder must receive before it can send)");
  const { messageKey, next } = chainKDF(s, st.CKs);
  st.CKs = next;
  const base = { pub: pubWire(st.self.publicKey), ct: st.sendCt, pn: st.PN, n: st.Ns };
  const header = s.id === 1 ? base : { v: s.id, ...base };
  st.Ns++;
  const { key, nonce } = aead(s, messageKey);
  const { ciphertext, tag } = seal(s, key, nonce, Buffer.from(plaintext), aadOf(header));
  return { header, ciphertext: ciphertext.toString("base64"), tag: tag.toString("base64") };
}

// --- receiving --------------------------------------------------------------

function tryDecrypt(s, messageKey, msg) {
  const { key, nonce } = aead(s, messageKey);
  return open(s, key, nonce, Buffer.from(msg.ciphertext, "base64"), Buffer.from(msg.tag, "base64"), aadOf(msg.header)); // throws on tamper/wrong key
}

const skipKey = (pubWireStr, n) => `${pubWireStr}:${n}`;

// Advance the receiving chain, caching keys for messages numbered before `until`
// that we haven't seen (out-of-order / small gaps).
function skipRecv(s, st, until) {
  if (!st.CKr) return;
  if (until - st.Nr > MAX_SKIP) throw new Error("too many skipped messages");
  while (st.Nr < until) {
    const { messageKey, next } = chainKDF(s, st.CKr);
    st.skipped.set(skipKey(st.peerPubWire, st.Nr), messageKey);
    if (st.skipped.size > MAX_SKIP) st.skipped.delete(st.skipped.keys().next().value);
    st.CKr = next; st.Nr++;
  }
}

function recvStep(s, st, header) {
  // Decapsulate with the private half of the key WE last published; re-seed the
  // root into a new receiving chain; adopt the sender's fresh public key.
  skipRecv(s, st, header.pn); // finish out the previous receiving chain
  const privKey = st.self ? st.self.privateKey : st.peerPrekeyPriv;
  const sharedKey = kemDecapsulate(privKey, Buffer.from(header.ct, "base64"));
  const r = rootKDF(s, st.rootKey, sharedKey);
  st.rootKey = r.rootKey; st.CKr = r.chainKey;
  st.peerPubWire = header.pub;
  st.Nr = 0;
  st.needSendStep = true; // our next send must take its own KEM step
}

export function ratchetDecrypt(st, msg) {
  const s = getSuite(st.suite);
  const { header } = msg;
  // Refuse cross-suite traffic up front: a v1 peer can't talk to a v2 session.
  if (headerSuite(header) !== s.id) {
    throw new Error(`message is ratchet suite v${headerSuite(header)}, this session is v${s.id}; both ends must use the same suite`);
  }
  const cached = st.skipped.get(skipKey(header.pub, header.n));
  if (cached) { st.skipped.delete(skipKey(header.pub, header.n)); return tryDecrypt(s, cached, msg).toString("utf8"); }

  if (header.pub !== st.peerPubWire) {           // new peer key ⇒ direction change
    if (!header.ct) throw new Error("ratchet step message is missing its KEM ciphertext");
    recvStep(s, st, header);
  }
  skipRecv(s, st, header.n);                       // catch up to this message in the chain
  const { messageKey, next } = chainKDF(s, st.CKr);
  st.CKr = next; st.Nr++;
  return tryDecrypt(s, messageKey, msg).toString("utf8");
}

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
