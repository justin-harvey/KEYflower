// KEYflower — chat session persistence.
//
// The ratchet (`ratchet.mjs`) keeps its session in memory. The CLI is one-shot
// per command, so to carry a conversation across `kf chat send` / `kf chat recv`
// invocations we press the LIVE session to disk between them — the same
// recoverability-vs-forward-secrecy trade-off as a flower `backup()`, sealed with
// the SAME envelope: the session's suite stretch (v2 = PBKDF2-SHA384) + AEAD, with
// an authenticated header so the suite marker can't be swapped.
//
// All algorithms come from the session's SUITE (`src/suite.mjs`); this module
// names none and imports no node:crypto, so a suite change stays a one-file edit.
// It only reflects a session's fields in and out of a JSON-able shape:
//   • Buffers (rootKey / CKs / CKr)              → hex
//   • KEM KeyObjects (self, peerPrekeyPriv)      → DER base64 (SPKI pub / PKCS8 priv)
//   • the skipped-message-key cache (Map)        → an array of [key, hex] pairs
// everything else (suite id, counters, flags, wire strings) is already JSON-safe.

import {
  suite as getSuite, stretch, seal, open, randomBytes,
  pubToWire, pubFromWire, privToWire, privFromWire,
} from "./src/suite.mjs";

const PREFIX = "kf2sess:"; // marks a session blob (distinct from a flower backup)
const PREKEY_PREFIX = "kf2pre:"; // marks a sealed ML-KEM prekey pair (for kf live migration)
const EDGE_PREFIX = "kf2edge:"; // marks a sealed garden migration link (L6)
const MAX_ITERATIONS = 10_000_000; // upper bound on a stored PBKDF2 work factor (DoS guard)

// --- session <-> JSON -------------------------------------------------------

export function serializeSession(st) {
  return {
    suite: st.suite,
    rootKey: st.rootKey.toString("hex"),
    CKs: st.CKs ? st.CKs.toString("hex") : null,
    CKr: st.CKr ? st.CKr.toString("hex") : null,
    Ns: st.Ns, Nr: st.Nr, PN: st.PN,
    needSendStep: st.needSendStep,
    peerPubWire: st.peerPubWire ?? null,
    sendCt: st.sendCt ?? null,
    self: st.self
      ? {
          pub: pubToWire(st.self.publicKey), priv: privToWire(st.self.privateKey),
          // the X25519 half (hybrid sessions only) rides on the same keypair
          ...(st.self.dh ? { dhPub: pubToWire(st.self.dh.publicKey), dhPriv: privToWire(st.self.dh.privateKey) } : {}),
        }
      : null,
    peerPrekeyPriv: st.peerPrekeyPriv ? privToWire(st.peerPrekeyPriv) : null,
    skipped: [...st.skipped.entries()].map(([k, v]) => [k, v.toString("hex")]),
    // hybrid (X25519 + ML-KEM) root-step state; absent/false on a pure-KEM session
    hybrid: !!st.hybrid,
    peerDhPubWire: st.peerDhPubWire ?? null,
    sendDhPub: st.sendDhPub ?? null,
    // who is at the other end (ratchet.mjs, WHO SPEAKS FIRST); all public values
    ...(st.peer ? { peer: st.peer } : {}),
    ...(st.gate ? { gate: st.gate } : {}),
    ...(st.auth ? { auth: st.auth } : {}),
    ...(st.repair ? { repair: st.repair.toString("hex") } : {}), // secret, like rootKey
  };
}

export function deserializeSession(o) {
  return {
    suite: o.suite,
    rootKey: Buffer.from(o.rootKey, "hex"),
    CKs: o.CKs ? Buffer.from(o.CKs, "hex") : null,
    CKr: o.CKr ? Buffer.from(o.CKr, "hex") : null,
    Ns: o.Ns, Nr: o.Nr, PN: o.PN,
    needSendStep: o.needSendStep,
    peerPubWire: o.peerPubWire ?? null,
    sendCt: o.sendCt ?? undefined,
    self: o.self
      ? {
          publicKey: pubFromWire(o.self.pub), privateKey: privFromWire(o.self.priv),
          ...(o.self.dhPub ? { dh: { publicKey: pubFromWire(o.self.dhPub), privateKey: privFromWire(o.self.dhPriv) } } : {}),
        }
      : null,
    peerPrekeyPriv: o.peerPrekeyPriv ? privFromWire(o.peerPrekeyPriv) : null,
    skipped: new Map((o.skipped ?? []).map(([k, v]) => [k, Buffer.from(v, "hex")])),
    hybrid: !!o.hybrid,
    peerDhPubWire: o.peerDhPubWire ?? null,
    sendDhPub: o.sendDhPub ?? null,
    peer: o.peer ?? null,
    gate: o.gate ?? null,
    auth: o.auth ?? null,
    repair: o.repair ? Buffer.from(o.repair, "hex") : null,
  };
}

// --- at-rest envelope (mirrors keyflower.mjs backup()/restore() v2 layout) ----
// PREFIX + base64( hlen(2) | header{v,kdf} | salt(32) | nonce(12) | tag(16) | ct )
// where `hlen(2) | header` is AEAD AAD, so the suite id and work factor are bound.

function sealEnvelope(prefix, suiteId, payloadObj, passphrase) {
  const s = getSuite(suiteId);
  const payload = Buffer.from(JSON.stringify(payloadObj), "utf8");
  const header = Buffer.from(JSON.stringify({ v: s.id, kdf: s.stretch }), "utf8");
  const hlen = Buffer.alloc(2); hlen.writeUInt16BE(header.length, 0);
  const aad = Buffer.concat([hlen, header]);
  const salt = randomBytes(32);
  const nonce = randomBytes(12);
  const { ciphertext, tag } = seal(s, stretch(s, passphrase, salt), nonce, payload, aad);
  return prefix + Buffer.concat([aad, salt, nonce, tag, ciphertext]).toString("base64");
}

function openEnvelope(prefix, label, blob, passphrase) {
  blob = blob.trim();
  if (!blob.startsWith(prefix)) throw new Error(`not a KEYflower ${label}`);
  const buf = Buffer.from(blob.slice(prefix.length), "base64");
  const hlen = buf.readUInt16BE(0);
  const aad = buf.subarray(0, 2 + hlen);
  const header = JSON.parse(buf.subarray(2, 2 + hlen).toString("utf8"));
  const s = getSuite(header.v); // also enforces CNSA-only policy
  const kdf = header.kdf ?? {};
  // The header may tune the work factor, never the algorithm (same discipline as
  // restore()): anything but this suite's KDF/hash is refused before any work.
  // Checks are driven off the suite's own stretch params, so this file names no
  // algorithm: a hash-bearing KDF must match the suite hash; an iteration-bearing
  // one must stay within a sane bound.
  if (kdf.kind !== s.stretch.kind) throw new Error(`${label} header names an unexpected passphrase KDF`);
  if (s.stretch.hash != null && kdf.hash !== s.stretch.hash) throw new Error(`${label} header names an unexpected KDF hash`);
  if (s.stretch.iterations != null && !(kdf.iterations <= MAX_ITERATIONS)) throw new Error(`${label} header work factor out of range`);
  let q = 2 + hlen;
  const salt = buf.subarray(q, q + 32); q += 32;
  const nonce = buf.subarray(q, q + 12); q += 12;
  const tag = buf.subarray(q, q + 16); q += 16;
  const ct = buf.subarray(q);
  const payload = JSON.parse(open(s, stretch(s, passphrase, salt, kdf), nonce, ct, tag, aad).toString("utf8"));
  if (payload.suite !== s.id) throw new Error(`${label} payload suite does not match its header`);
  return payload;
}

export function sealSession(st, passphrase) {
  return sealEnvelope(PREFIX, st.suite, serializeSession(st), passphrase);
}

export function openSession(blob, passphrase) {
  return deserializeSession(openEnvelope(PREFIX, "chat session", blob, passphrase));
}

// --- sealed migration prekey pair (for `kf live prekey` / `kf live`) --------
// Keeps the responder's private KEM prekey passphrase-wrapped on disk (0600)
// using the same suite envelope as chat sessions.

export function sealPrekey(prekey, { suite, bundle = null }, passphrase) {
  const s = getSuite(suite);
  if (!s.cnsa2) throw new Error(`migration prekeys require a CNSA 2.0 suite (got suite v${s.id})`);
  return sealEnvelope(PREKEY_PREFIX, s.id, {
    suite: s.id,
    pub: pubToWire(prekey.publicKey),
    priv: privToWire(prekey.privateKey),
    ...(bundle ? { bundle } : {}),
  }, passphrase);
}

export function openPrekey(blob, passphrase) {
  const p = openEnvelope(PREKEY_PREFIX, "migration prekey", blob, passphrase);
  if (typeof p.pub !== "string" || typeof p.priv !== "string") throw new Error("migration prekey payload is incomplete");
  return {
    suite: p.suite,
    prekey: { publicKey: pubFromWire(p.pub), privateKey: privFromWire(p.priv) },
    bundle: p.bundle ?? null,
  };
}

// --- sealed garden migration link (L6) --------------------------------------
// Holds pairwise bootstrap state (sharedRoot + per-edge ML-KEM prekeys + signed
// bundles + pinned peer ML-DSA-87 identities) passphrase-wrapped on disk (0600)
// using the same authenticated suite envelope.

const encodePrekey = (pk) => ({ pub: pubToWire(pk.publicKey), priv: privToWire(pk.privateKey) });
const decodePrekey = (o) => ({ publicKey: pubFromWire(o.pub), privateKey: privFromWire(o.priv) });

export function sealEdge(edge, passphrase) {
  const s = getSuite(edge.suite);
  if (!s.cnsa2) throw new Error(`garden links require a CNSA 2.0 suite (got suite v${s.id})`);
  if (!Buffer.isBuffer(edge.sharedRoot) && !(edge.sharedRoot instanceof Uint8Array)) {
    throw new TypeError("garden link requires a binary sharedRoot");
  }
  const mode = edge.mode === "external"
    ? "external"
    : edge.mode === "endpoint"
      ? "endpoint"
      : "local";
  const payload = mode === "local"
    ? {
        suite: s.id,
        mode,
        a: edge.a,
        b: edge.b,
        sharedRoot: Buffer.from(edge.sharedRoot).toString("hex"),
        prekeyA: encodePrekey(edge.prekeyA),
        prekeyB: encodePrekey(edge.prekeyB),
        bundleA: edge.bundleA,
        bundleB: edge.bundleB,
        identityA: edge.identityA,
        identityB: edge.identityB,
      }
    : mode === "endpoint"
      ? {
          suite: s.id,
          mode,
          edgeId: edge.edgeId,
          plot: edge.plot,
          peer: edge.peer,
          sharedRoot: Buffer.from(edge.sharedRoot).toString("hex"),
          ownPrekey: encodePrekey(edge.ownPrekey),
          peerBundle: edge.peerBundle,
          peerIdentity: edge.peerIdentity,
          ...(edge.peerFingerprint ? { peerFingerprint: edge.peerFingerprint } : {}),
        }
      : {
          suite: s.id,
          mode,
          plot: edge.plot,
          peerName: edge.peerName,
          sharedRoot: Buffer.from(edge.sharedRoot).toString("hex"),
          ownPrekey: encodePrekey(edge.ownPrekey),
          peerBundle: edge.peerBundle,
          peerIdentity: edge.peerIdentity,
        };
  return sealEnvelope(EDGE_PREFIX, s.id, payload, passphrase);
}

export function openEdge(blob, passphrase) {
  const p = openEnvelope(EDGE_PREFIX, "garden link", blob, passphrase);
  if (typeof p.sharedRoot !== "string") throw new Error("garden link payload is incomplete");
  const sharedRoot = Buffer.from(p.sharedRoot, "hex");
  if (p.mode === "external") {
    if (!p.ownPrekey?.pub || !p.ownPrekey?.priv) throw new Error("external garden link prekey is incomplete");
    return {
      suite: p.suite,
      mode: "external",
      plot: p.plot,
      peerName: p.peerName,
      sharedRoot,
      ownPrekey: decodePrekey(p.ownPrekey),
      peerBundle: p.peerBundle,
      peerIdentity: p.peerIdentity,
    };
  }
  if (p.mode === "endpoint") {
    if (!p.ownPrekey?.pub || !p.ownPrekey?.priv) throw new Error("endpoint garden link prekey is incomplete");
    return {
      suite: p.suite,
      mode: "endpoint",
      edgeId: p.edgeId,
      plot: p.plot,
      peer: p.peer,
      sharedRoot,
      ownPrekey: decodePrekey(p.ownPrekey),
      peerBundle: p.peerBundle,
      peerIdentity: p.peerIdentity,
      peerFingerprint: p.peerFingerprint ?? null,
    };
  }
  if (!p.prekeyA?.pub || !p.prekeyA?.priv || !p.prekeyB?.pub || !p.prekeyB?.priv) {
    throw new Error("local garden link prekeys are incomplete");
  }
  return {
    suite: p.suite,
    mode: "local",
    a: p.a,
    b: p.b,
    sharedRoot,
    prekeyA: decodePrekey(p.prekeyA),
    prekeyB: decodePrekey(p.prekeyB),
    bundleA: p.bundleA,
    bundleB: p.bundleB,
    identityA: p.identityA,
    identityB: p.identityB,
  };
}
