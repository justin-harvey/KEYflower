// KEYflower — automatic migration between paired flowers (living-flower L3).
//
//   node migration.mjs      # self-test
//
// In galapa-git, islands trade migrants through a public pool. Here a MIGRANT is
// a private, authenticated key exchange between two pollinated flowers:
//
//   • one step of the KEM double ratchet (ratchet.mjs): ML-KEM-1024 to the
//     peer's latest ratchet key, folding a fresh shared secret into the session;
//   • signed with the sender's ML-DSA-87 identity, checked against the identity
//     pinned from the peer's verified pollen;
//   • sent on a TIMER, even when nobody is sending messages, so a stolen session
//     goes stale on its own. A thief holding a full snapshot can follow at most
//     until the snapshot's side takes its next step and the peer answers it —
//     one round, about two migration intervals.
//   • each migration also feeds a secret both ends now share into each living
//     flower's root (the "migrant entering the dish").
//
// TURN-TAKING. This KEM ratchet keeps only its CURRENT keypair, so the two sides
// must never take a KEM step at the same moment. A side steps only on its turn
// (after hearing from the peer). If its migrant seems lost, it re-sends within
// the same chain (no new step), which is always safe and lets the peer catch up.
//
// Signing every migrant costs 4,627 bytes; migrants are infrequent (default one
// a minute), so that is cheap, and it stops someone who learns the shared root
// but not an identity key from injecting steps.

import { EventEmitter } from "node:events";
import { readdirSync, readFileSync, writeFileSync, renameSync, unlinkSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import {
  initInitiator, initResponder, ratchetEncrypt, ratchetDecrypt, turnIsMine, canSend, exportKey,
} from "./ratchet.mjs";
import { suite as getSuite, CURRENT, canonical, verifyWire, randomBytes } from "./src/suite.mjs";

const KIND = "migrant";
const migrantMessage = (s, body) => Buffer.from(`${s.domain}/${KIND}\n${canonical(body)}`, "utf8");

// Which side starts: the lower identity key (deterministic, both ends agree).
export const isInitiator = (ownIdentityPub, peerIdentityPub) => ownIdentityPub < peerIdentityPub;

export class Migration extends EventEmitter {
  #session; #living; #peerIdentity; #transport; #timer = null; #s;
  #ticksWaiting = 0;

  // living:       this side's LivingFlower (signs migrants, absorbs migrations)
  // sharedRoot:   the root from pollination, captured BEFORE the flower lives
  // ownPrekey:    this side's ML-KEM prekey keypair (used if we're the responder)
  // peerBundle:   the peer's signed prekey bundle, from its verified pollen
  // peerIdentity: the peer's ML-DSA-87 identity public key (wire), pinned
  constructor({ living, sharedRoot, ownPrekey, peerBundle, peerIdentity, transport, intervalMs = 60_000, resendAfter = 3, suite = CURRENT }) {
    super();
    this.#s = getSuite(suite);
    if (!this.#s.sig) throw new Error("migration needs a suite with signatures (v2)");
    if (!living.identityPub || !peerIdentity) throw new Error("both flowers need identities");
    if (living.identityPub === peerIdentity) throw new Error("a flower can't migrate with itself");
    this.#living = living;
    this.#peerIdentity = peerIdentity;
    this.#transport = transport;
    this.intervalMs = intervalMs;
    this.resendAfter = resendAfter;
    this.role = isInitiator(living.identityPub, peerIdentity) ? "initiator" : "responder";
    this.#session = this.role === "initiator"
      ? initInitiator(sharedRoot, peerBundle, { suite: this.#s.id, peerIdentity })
      : initResponder(sharedRoot, ownPrekey, { suite: this.#s.id });
    this.sent = 0;
    this.received = 0;
    transport.onMessage((m) => this.#receive(m));
  }

  get turnIsMine() { return turnIsMine(this.#session); }
  sessionForTest() { return this.#session; }

  // One timer tick: step if it's our turn; otherwise, if we've waited too long
  // since our last migrant, re-send within the same chain (no new KEM step).
  step() {
    const st = this.#session;
    if (turnIsMine(st)) return this.#send("step");
    if (canSend(st) && ++this.#ticksWaiting >= this.resendAfter) return this.#send("resend");
    return null;
  }

  #send(why) {
    const stepping = turnIsMine(this.#session);
    const msg = ratchetEncrypt(this.#session, JSON.stringify({ kind: KIND, n: this.sent + 1, why }));
    const body = { v: this.#s.id, kind: KIND, msg };
    const migrant = { ...body, sig: this.#living.signAsIdentity(migrantMessage(this.#s, body)) };
    this.#ticksWaiting = 0;
    this.sent++;
    // After our own step, both ends will share this export once the peer
    // receives it; fold it into our living flower now, the peer does on receipt.
    if (stepping) this.#living.tick(exportKey(this.#session, "living"));
    this.#transport.send(migrant);
    this.emit("sent", { why, stepped: stepping, bytes: JSON.stringify(migrant).length });
    return migrant;
  }

  #receive(migrant) {
    try {
      const { sig, ...body } = migrant ?? {};
      if (body.v !== this.#s.id || body.kind !== KIND) throw new Error("not a migrant for this suite");
      if (!verifyWire(this.#s, this.#peerIdentity, migrantMessage(this.#s, body), sig)) throw new Error("bad signature (not from the pinned peer identity)");
      const before = turnIsMine(this.#session);
      ratchetDecrypt(this.#session, body.msg); // throws on tamper, replay, stale key
      this.received++;
      this.#ticksWaiting = 0;
      if (!before && turnIsMine(this.#session)) this.#living.tick(exportKey(this.#session, "living"));
      this.emit("migrated", { received: this.received, epoch: this.#living.epoch, view: this.#living.view() });
    } catch (e) {
      this.emit("rejected", e.message);
    }
  }

  start() {
    if (!this.#timer) {
      this.#timer = setInterval(() => { try { this.step(); } catch (e) { this.emit("rejected", e.message); } }, this.intervalMs);
      this.#timer.unref?.();
    }
    return this;
  }

  stop() { if (this.#timer) { clearInterval(this.#timer); this.#timer = null; } }
}

// --- transports ---------------------------------------------------------------

// Two connected in-memory endpoints. `tap` sees every migrant (an eavesdropper);
// `drop(fn)` lets tests lose migrants on purpose.
export function memoryTransportPair() {
  const make = () => ({ handler: null, peer: null, dropIf: null, taps: [] });
  const a = make(), b = make();
  a.peer = b; b.peer = a;
  const ep = (me) => ({
    send(m) {
      for (const t of me.taps) t(m);
      if (me.dropIf?.(m)) return;
      const copy = JSON.parse(JSON.stringify(m)); // nothing shared by reference
      queueMicrotask(() => me.peer.handler?.(copy));
    },
    onMessage(fn) { me.handler = fn; },
    tap(fn) { me.taps.push(fn); },
    drop(fn) { me.dropIf = fn; },
  });
  return [ep(a), ep(b)];
}

// File drop: each side writes migrants as JSON files (mode 0600) into the
// peer's inbox directory and polls its own. Atomic: temp file, then rename.
// Works over any synced folder; the files are signed and encrypted.
export function fileDropTransport({ inbox, outbox, pollMs = 1000 }) {
  mkdirSync(inbox, { recursive: true, mode: 0o700 });
  mkdirSync(outbox, { recursive: true, mode: 0o700 });
  let handler = null, timer = null, seq = 0;
  const poll = () => {
    let names;
    try { names = readdirSync(inbox).filter((n) => n.endsWith(".migrant.json")).sort(); } catch { return; }
    for (const n of names) {
      const p = join(inbox, n);
      let m = null;
      try { m = JSON.parse(readFileSync(p, "utf8")); } catch { /* partial or junk: drop */ }
      try { unlinkSync(p); } catch { /* already gone */ }
      if (m) handler?.(m);
    }
  };
  return {
    send(m) {
      const name = `${Date.now().toString().padStart(15, "0")}-${String(++seq).padStart(6, "0")}-${randomBytes(4).toString("hex")}.migrant.json`;
      const tmp = join(outbox, `.${name}.tmp`);
      writeFileSync(tmp, JSON.stringify(m), { mode: 0o600 });
      renameSync(tmp, join(outbox, name));
    },
    onMessage(fn) {
      handler = fn;
      if (!timer) { timer = setInterval(poll, pollMs); timer.unref?.(); }
    },
    pollNow: poll,
    close() { if (timer) { clearInterval(timer); timer = null; } },
  };
}

// ---------------------------------------------------------------------------
// self-test
// ---------------------------------------------------------------------------

async function demo() {
  const { plant, pollen, pollinate, verifyPollen } = await import("./keyflower.mjs");
  const { LivingFlower } = await import("./living.mjs");
  const { responderPrekey, prekeyBundle, cloneStateForTest } = await import("./ratchet.mjs");
  const { mkdtempSync, rmSync, statSync, readdirSync: ls } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const ok = (c, m) => { console.log(`  ${c ? "✓" : "✗"} ${m}`); if (!c) process.exitCode = 1; };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const settle = () => new Promise((r) => setImmediate(r));

  // Pair two flowers the way the CLI will: each publishes a signed prekey in its
  // pollen; both pollinate (verifying signatures); THEN they come alive.
  function pairUp(transports) {
    const fa = plant({ label: "alice" }), fb = plant({ label: "bob" });
    const preA = responderPrekey(), preB = responderPrekey();
    const pa = pollen(fa, { prekey: prekeyBundle(fa.identity, preA) });
    const pb = pollen(fb, { prekey: prekeyBundle(fb.identity, preB) });
    if (!verifyPollen(pa) || !verifyPollen(pb)) throw new Error("pollen did not verify");
    const root = Buffer.from(pollinate(fa, pa, pb));
    pollinate(fb, pb, pa);
    const la = new LivingFlower(fa, { intervalMs: 1_000_000 }), lb = new LivingFlower(fb, { intervalMs: 1_000_000 });
    const [ta, tb] = transports ?? memoryTransportPair();
    const ma = new Migration({ living: la, sharedRoot: root, ownPrekey: preA, peerBundle: pb.prekey, peerIdentity: pb.identity, transport: ta, intervalMs: 20 });
    const mb = new Migration({ living: lb, sharedRoot: root, ownPrekey: preB, peerBundle: pa.prekey, peerIdentity: pa.identity, transport: tb, intervalMs: 20 });
    // Who starts is decided by comparing identity keys (random), so always hand
    // back the initiator first: "alice" below means "the side that starts".
    return ma.role === "initiator" ? { ma, mb, la, lb, ta, tb } : { ma: mb, mb: ma, la: lb, lb: la, ta: tb, tb: ta };
  }

  console.log("KEYflower automatic migration — demonstration\n");

  // 1. On timers, with no messages, the flowers keep re-keying each other.
  console.log("1. Paired flowers migrate on their own timers");
  {
    const { ma, mb, la, lb } = pairUp();
    const rejected = [];
    ma.on("rejected", (r) => rejected.push(r)); mb.on("rejected", (r) => rejected.push(r));
    let bytes = 0; ma.on("sent", (e) => { bytes = e.bytes; });
    ma.start(); mb.start();
    await sleep(400);
    ma.stop(); mb.stop();
    const steps = ma.received + mb.received;
    ok(ma.received >= 3 && mb.received >= 3, `both sides received migrants (alice ${ma.received}, bob ${mb.received})`);
    ok(rejected.length === 0, "no migrant was rejected (turn-taking held)");
    ok(la.epoch >= 3 && lb.epoch >= 3, `each migration grew the living flowers (epochs ${la.epoch}, ${lb.epoch})`);
    console.log(`     ${steps} migrations; one migrant ≈ ${(bytes / 1024).toFixed(1)} KB (ML-KEM-1024 key + ciphertext + ML-DSA-87 signature)`);
  }

  // 2. Only the pinned peer can migrate with you.
  console.log("\n2. Migrants are authenticated");
  {
    const { ma, mb, ta } = pairUp();
    const rej = []; mb.on("rejected", (r) => rej.push(r));
    const good = ma.step(); await settle();
    ok(mb.received === 1, "a genuine migrant is accepted");
    const mal = new LivingFlower(plant({ label: "mallory" }));
    const { sig, ...body } = good; void sig; // Alice's genuine migrant, re-signed by Mallory
    const { suite: gs, canonical: can } = await import("./src/suite.mjs");
    const forged = { ...body, sig: mal.signAsIdentity(Buffer.from(`${gs(2).domain}/${KIND}\n${can(body)}`)) };
    ta.send(forged); await settle();
    ok(rej.some((r) => /signature/.test(r)), "a migrant signed by another identity is rejected");
    const tampered = JSON.parse(JSON.stringify(good)); tampered.msg.ciphertext = Buffer.from("x").toString("base64") + tampered.msg.ciphertext.slice(4);
    ta.send(tampered); await settle();
    ok(rej.length >= 2, "a tampered migrant is rejected");
    ta.send(good); await settle();
    ok(rej.length >= 3, "a replayed migrant is rejected");
  }

  // 3. The point of L3: a full snapshot is locked out after one round.
  console.log("\n3. A stolen session is locked out after one migration round");
  {
    const { ma, mb, ta, tb } = pairUp();
    for (let i = 0; i < 4; i++) { ma.step(); await settle(); mb.step(); await settle(); }
    const stolen = cloneStateForTest(mb.sessionForTest()); // full theft of Bob's session at time T
    const fromAlice = []; ta.tap((m) => fromAlice.push(m)); // the thief also watches the wire
    const thiefReads = () => { try { ratchetDecrypt(stolen, fromAlice.at(-1).msg); return true; } catch { return false; } };
    ma.step(); await settle();
    ok(thiefReads(), "right after the theft, the thief CAN follow Alice's next migrant (honest: theft works)");
    mb.step(); await settle(); // Bob steps with a fresh keypair the thief never saw
    ma.step(); await settle(); // Alice answers, encapsulating to Bob's NEW key
    ok(!thiefReads(), "one round later the stolen session can no longer follow (post-compromise security)");
    void tb;
  }

  // 4. Lost migrants are recovered by a same-chain re-send.
  console.log("\n4. A lost migrant is recovered");
  {
    const { ma, mb, ta } = pairUp();
    let dropNext = true; ta.drop(() => { const d = dropNext; dropNext = false; return d; });
    ma.step(); await settle();
    ok(mb.received === 0, "alice's first migrant is lost in transit");
    for (let i = 0; i < 3; i++) { ma.step(); await settle(); }
    ok(mb.received === 1, "after waiting 3 ticks alice re-sends in the same chain and bob catches up");
    mb.step(); await settle();
    ok(ma.received === 1, "and the exchange carries on");
  }

  // 5. File-drop transport (any shared or synced folder).
  console.log("\n5. Migration over a file drop");
  {
    const root = mkdtempSync(join(tmpdir(), "kf-mig-"));
    try {
      const aIn = join(root, "alice-inbox"), bIn = join(root, "bob-inbox");
      const t1 = fileDropTransport({ inbox: aIn, outbox: bIn, pollMs: 1_000_000 });
      const t2 = fileDropTransport({ inbox: bIn, outbox: aIn, pollMs: 1_000_000 });
      const { ma, mb } = pairUp([t1, t2]); // ma = whichever side starts
      const migrants = () => [aIn, bIn].flatMap((d) => ls(d).filter((n) => n.endsWith(".migrant.json")).map((n) => join(d, n)));
      const pollBoth = () => { t1.pollNow(); t2.pollNow(); };
      ma.step();
      const files = migrants();
      ok(files.length === 1 && (statSync(files[0]).mode & 0o777) === 0o600, "a migrant lands in the peer's inbox as a 0600 file");
      pollBoth();
      ok(mb.received === 1 && migrants().length === 0, "the peer picks it up and the inbox is emptied");
      mb.step(); pollBoth();
      ok(ma.received === 1, "and the answer comes back the same way");
      t1.close(); t2.close();
    } finally { rmSync(root, { recursive: true, force: true }); }
  }

  console.log(`\nDone.${process.exitCode ? " (some checks FAILED)" : " all checks passed."}`);
}

if (import.meta.url === `file://${process.argv[1]}`) demo();
