// Evolving genome (EVOLUTION-PLAN.md): the tests behind each milestone's "done when".
//
//   node test/evolve.mjs

import { mkdtempSync, rmSync, cpSync, readdirSync, readFileSync, writeFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes, createHash, webcrypto } from "node:crypto";
import { makeRng } from "../src/rng.js";
import { plantGarden, growGarden, encodeState, decodeState, secureRng, gardenStats, MIN_POP, GARDEN_CFG } from "../evolve/world.mjs";
import { EvolvingFlower, deriveRoot } from "../evolve/flower.mjs";
import { verifyTrail, compareTrails, entryId, checkOpening, stateDigest, makeEntry } from "../evolve/trail.mjs";
import { EvolvingStore, diskIo } from "../evolve/store.mjs";
import { sealLocker, openLocker } from "../evolve/files.mjs";
import { verifyProof, writeMessage, follow } from "../evolve/bonds.mjs";
import { suite, stretch, open, canonical } from "../src/suite.mjs";
import { initInitiator } from "../ratchet.mjs";
import { portrait, families, portraitBits } from "../evolve/portrait.mjs";
import { trailPage } from "../evolve/page.mjs";
import { PACK } from "../site/flowers/lib/bouquet-pack.mjs";
import { serializeSession } from "../session.mjs";
import { sealKit, openKit, describeKit } from "../evolve/recovery.mjs";
import { newPhrase, parsePhrase, WORDS } from "../evolve/phrase.mjs";

let failed = 0;
const section = (t) => console.log(`\n${t}`);
const ok = (c, m) => { console.log(`  ${c ? "✓" : "✗"} ${m}`); if (!c) { failed++; process.exitCode = 1; } };
const refuses = (fn, re) => { try { fn(); return false; } catch (e) { return re ? re.test(e.message) : true; } };

// A repeatable stand-in for the secure generator, so two runs can be compared.
const replayRng = (seed) => ({ ...makeRng(seed), flush() {} });

section("E1. A population that evolves, without a seed, saved exactly");
{
  const a = plantGarden({ rng: replayRng(1) });
  growGarden(a, 400);
  const saved = encodeState(a);
  const b = decodeState(saved);
  ok(encodeState(b).equals(saved), `state survives save and load byte for byte (${(saved.length / 1024).toFixed(0)} KB, ${a.particles.length} cells)`);
  a.rng = a.field.rng = replayRng(2);
  b.rng = b.field.rng = replayRng(2);
  growGarden(a, 400); growGarden(b, 400);
  ok(encodeState(a).equals(encodeState(b)), "a resumed garden goes on exactly like one that never stopped");

  const c = decodeState(saved), d = decodeState(saved);
  growGarden(c, 1); growGarden(d, 1);
  ok(!encodeState(c).equals(encodeState(d)), "two copies differ after a single tick (no seed to follow)");
  growGarden(c, 300); growGarden(d, 300);
  const genes = (w) => new Set(w.particles.map((p) => Buffer.from(p.genome.Wxh.buffer).toString("base64")));
  const before = new Set(decodeState(saved).particles.map((p) => Buffer.from(p.genome.Wxh.buffer).toString("base64")));
  const gd = genes(d);
  const newC = [...genes(c)].filter((g) => !before.has(g));
  ok(newC.length > 20 && newC.every((g) => !gd.has(g)), `...and share no new genome after 300 (${newC.length} new genomes in one copy)`);

  // The old keyfile repeated one mutation after every load. This must not.
  const child = (w) => { const id = w.nextId; while (!w.particles.some((p) => p.id >= id)) growGarden(w, 1); return w.particles.find((p) => p.id >= id).genome; };
  const w1 = decodeState(saved), w2 = decodeState(saved);
  ok(Buffer.compare(Buffer.from(child(w1).Whh.buffer), Buffer.from(child(w2).Whh.buffer)) !== 0, "loading the same save twice does not repeat a mutation");

  const s = gardenStats(c);
  ok(s.births > 50 && s.deaths > 50, `cells are born and die (${s.births} births, ${s.deaths} deaths in ${s.tick} ticks)`);

  const doomed = plantGarden();
  growGarden(doomed, 5, { hazard: 1 });
  ok(doomed.particles.length >= MIN_POP, "a garden that loses every cell gets new founders");

  const draws = Array.from({ length: 200000 }, ((r) => () => r.gauss())(secureRng()));
  const mean = draws.reduce((x, y) => x + y) / draws.length, sd = Math.sqrt(draws.reduce((x, y) => x + (y - mean) ** 2, 0) / draws.length);
  ok(Math.abs(mean) < 0.02 && Math.abs(sd - 1) < 0.02, `secure Gaussian draws have mean ${mean.toFixed(3)} and spread ${sd.toFixed(3)}`);

  const flip = (at, v) => { const x = Buffer.from(saved); x[at] = v; return x; };
  ok(refuses(() => decodeState(flip(0, 0)), /wrong file type/) && refuses(() => decodeState(flip(4, 9)), /version 9/)
    && refuses(() => decodeState(saved.subarray(0, saved.length - 1)), /cut short/)
    && refuses(() => decodeState(Buffer.concat([saved, Buffer.alloc(1)])), /extra bytes/), "damaged states are refused");
  let crashes = 0;
  for (let i = 0; i < 300; i++) {
    const x = Buffer.from(saved);
    for (let k = 0; k < 3; k++) x[(Math.random() * Math.min(x.length, 3000)) | 0] = (Math.random() * 256) | 0;
    try { decodeState(x); } catch (e) { if (!/not a valid garden state/.test(e.message)) { crashes++; console.log("    ", e.message); } }
  }
  ok(crashes === 0, "300 randomly damaged states either load or are refused cleanly");
}

section("E2. Checkpoints: a secret key and a public, signed trail");
{
  const f = EvolvingFlower.plant({ label: "a" });
  const trail = [f.entry], keys = [f.key("session")];
  for (let i = 0; i < 6; i++) { trail.push(f.checkpoint()); keys.push(f.key("session")); }
  const v = verifyTrail(trail, { expectIdentity: f.identity });
  ok(v.ok && v.length === 7 && v.flower === f.id && v.head === entryId(f.entry), "a trail of 7 checkpoints verifies with public information only");
  ok(new Set(keys.map(String)).size === 7, "every checkpoint has its own key");
  ok(!f.key("session").equals(f.key("files")), "different purposes get different keys");

  // Tampering
  const edit = (i, fn) => { const t = structuredClone(trail); fn(t[i], t); return t; };
  const bad = {
    "a changed count": edit(3, (e) => { e.stats.births++; }),
    "a changed time": edit(3, (e) => { e.time++; }),
    "a changed commitment": edit(3, (e) => { e.commit = "0".repeat(96); }),
    "an extra field": edit(3, (e) => { e.note = "hi"; }),
    "a removed entry": trail.filter((_, i) => i !== 3),
    "swapped entries": edit(3, (_, t) => { [t[3], t[4]] = [t[4], t[3]]; }),
    "a missing start": trail.slice(1),
    "junk instead of an entry": edit(3, (_, t) => { t[3] = null; }),
  };
  for (const [name, t] of Object.entries(bad)) ok(!verifyTrail(t).ok, `${name} is caught (${verifyTrail(t).why})`);
  // A forger with a key of their own who gets everything else about the entry right.
  const forger = EvolvingFlower.plant(), stranger = [forger.entry];
  const forgerKey = (() => { const b = forger.exportSecret(); return JSON.parse(b.subarray(4, 4 + b.readUInt32LE(0)).toString()).identity; })();
  const forged = [...trail.slice(0, 6), makeEntry({ previous: trail[5], identity: forgerKey, commit: trail[6].commit, stats: trail[6].stats, time: trail[6].time })];
  ok(/signature is not valid/.test(verifyTrail(forged).why), "an entry signed by someone else is caught");
  ok(verifyTrail(stranger).ok && /is signed by/.test(verifyTrail(stranger, { expectIdentity: f.identity }).why), "someone else's trail is refused when the owner's fingerprint is known");
  ok(verifyTrail(trail.slice(0, 4)).ok && !verifyTrail(trail.slice(0, 4), { expectHead: v.head }).ok, "a trail cut short is caught by someone who saw the newer entry (and only by them)");

  // A die-off can bring new founders and no births. That is still evolution, and
  // about 1 young flower in 250 goes through it.
  const id0 = forgerKey, st = (births, founders, tick) => ({ births, deaths: 53, founders, lineages: 8, population: 8, tick });
  const e0 = makeEntry({ identity: id0, commit: trail[0].commit, stats: st(0, 60, 0) });
  const e1 = (b, fo) => makeEntry({ previous: e0, identity: id0, commit: trail[1].commit, stats: st(b, fo, 100) });
  ok(verifyTrail([e0, e1(0, 61)]).ok && verifyTrail([e0, e1(1, 60)]).ok && /nothing evolved/.test(verifyTrail([e0, e1(0, 60)]).why), "new founders count as new genomes; a checkpoint with neither founder nor birth is refused");

  // Nothing secret in the trail
  const secret = f.exportSecret();
  const head = JSON.parse(secret.subarray(4, 4 + secret.readUInt32LE(0)).toString());
  const text = JSON.stringify(trail);
  const open = f.openCheckpoint();
  const leaks = [head.root, head.blind, head.identity.priv, stateDigest(open.state).toString("hex"), ...keys.map((k) => k.toString("hex"))];
  ok(leaks.every((x) => !text.includes(x)), "the trail holds no root, key, blind, private key or bare state hash");

  // Selective opening
  ok(checkOpening(f.entry, open), "the owner can open one checkpoint and an auditor can check it");
  const other = Buffer.from(open.state); other[other.length - 1] ^= 1;
  ok(!checkOpening(f.entry, { ...open, state: other }) && !checkOpening(trail[5], open), "...but not with other genomes, or for another checkpoint");
  f.grow(1);
  ok(refuses(() => f.openCheckpoint(), /has grown/), "...and not once the garden has grown on");
  ok(refuses(() => JSON.stringify(f), /never written out/), "a flower can't be turned into JSON by accident");

  // Clones
  const owner = EvolvingFlower.importSecret(secret), thief = EvolvingFlower.importSecret(secret);
  ok(owner.key("session").equals(thief.key("session")), "a stolen copy has the current key (theft works at that moment)");
  const ot = [...trail, owner.checkpoint()], tt = [...trail, thief.checkpoint()];
  ok(!owner.key("session").equals(thief.key("session")), "...and a different key from the next checkpoint on");
  const cmp = compareTrails(ot, tt);
  ok(verifyTrail(ot).ok && verifyTrail(tt).ok && cmp.relation === "split" && cmp.at === 7, `two copies that both go on give two valid trails that split (at entry ${cmp.at})`);
  ok(compareTrails(ot, trail).relation === "first is ahead" && compareTrails(ot, ot).relation === "same" && compareTrails(ot, stranger).relation === "different flowers", "an older or unrelated trail is not mistaken for a clone");

  // Each source is enough alone
  const zero = Buffer.alloc(32);
  const g1 = EvolvingFlower.importSecret(secret), g2 = EvolvingFlower.importSecret(secret);
  g1.checkpoint({ ticks: 1, tap: zero }); g2.checkpoint({ ticks: 1, tap: zero });
  ok(!g1.key("session").equals(g2.key("session")), "with the tap switched off, evolution alone keeps a copy from following");
  const h = stateDigest(open.state), r = Buffer.from(head.root, "hex");
  ok(!deriveRoot(r, Buffer.alloc(32, 1), h, 7).equals(deriveRoot(r, Buffer.alloc(32, 2), h, 7)), "with the genome known, the tap alone keeps a copy from following");

  const again = EvolvingFlower.importSecret(owner.exportSecret());
  ok(again.key("session").equals(owner.key("session")) && verifyTrail([...ot, again.checkpoint()]).ok, "a saved flower keeps its key and carries its trail on");
}

section("E3. Files that follow the evolution, and survive a crash");
{
  const tmp = mkdtempSync(join(tmpdir(), "kf-evolve-"));
  const PASS = "correct horse", SIX = newPhrase(), dir = join(tmp, "a"), bak = join(tmp, "backup");
  try {
    let s = EvolvingStore.create(dir, PASS, { label: "a" });
    const first = s.seal("planted on day one");
    for (let i = 0; i < 5; i++) s.checkpoint();
    const later = s.seal("written later");
    ok(s.open(first).toString() === "planted on day one", "a file opens after 5 checkpoints, without being rewritten");
    ok(refuses(() => EvolvingStore.open(dir, PASS), /already open/), "a second program can't open the same flower");
    s.close();
    s = EvolvingStore.open(dir, PASS);
    ok(s.open(first).toString() === "planted on day one" && s.open(later).toString() === "written later" && s.flower.n === 5, "both files open after closing and opening the flower");
    ok(readdirSync(dir).filter((f) => f.startsWith("locker")).join() === "locker-5.json", "only the newest locker is kept");
    s.close();
    ok(refuses(() => EvolvingStore.open(dir, "wrong"), /wrong passphrase/), "a wrong passphrase is refused");
    ok(process.platform === "win32" || readdirSync(dir).every((f) => (statSync(join(dir, f)).mode & 0o077) === 0), "no file is readable by other users");

    // A thief copies the whole folder and knows the passphrase.
    cpSync(dir, bak, { recursive: true });
    s = EvolvingStore.open(dir, PASS);
    s.checkpoint();
    const fresh = s.seal("after the theft");
    s.checkpoint();
    const thief = EvolvingStore.open(bak, PASS);
    ok(thief.open(first).toString() === "planted on day one", "a thief with folder and passphrase keeps the files that were in it (honest limit)");
    ok(refuses(() => thief.open(fresh), /no key for that file/), "...but can't open a file sealed after the theft");
    thief.checkpoint(); thief.checkpoint();
    ok(compareTrails(s.trail, thief.trail).relation === "split", "...and going on gives the clone away: the trails split");
    ok(entryId(thief.trail.at(-1)) !== entryId(s.trail.at(-1)), "...even at the same checkpoint number");
    thief.close();

    // A stolen root against later lockers of the SAME flower
    const own = EvolvingFlower.plant(), stolenKey = own.key("files"), stolenAt = own.n;
    ok(openLocker(own.id, 0, stolenKey, sealLocker(own.id, 0, own.key("files"), { a: "b" })).a === "b", "a root stolen at checkpoint 0 opens the locker of checkpoint 0");
    own.checkpoint();
    const next = sealLocker(own.id, own.n, own.key("files"), { a: "b" });
    ok(refuses(() => openLocker(own.id, own.n, stolenKey, next), /does not open/) && refuses(() => openLocker(own.id, stolenAt, stolenKey, next), /does not open/), "...but not the locker of checkpoint 1");
    s.close();

    // Damage
    const cut = Buffer.from(first); cut[cut.length - 1] ^= 1;
    const moved = Buffer.from(first); moved[60] ^= 1; // the file id
    s = EvolvingStore.open(dir, PASS);
    ok(refuses(() => s.open(cut), /changed or damaged/) && refuses(() => s.open(moved), /no key/), "a changed file is refused");
    s.close();

    // Putting back an old flower.kfe next to a newer trail
    const early = join(tmp, "early");
    {
      const e = EvolvingStore.create(early, PASS);
      cpSync(join(early, "flower.kfe"), join(tmp, "old.kfe"));
      cpSync(join(early, "locker-0.json"), join(tmp, "old-locker.json"));
      e.checkpoint(); e.checkpoint(); e.close();
    }
    cpSync(join(tmp, "old.kfe"), join(early, "flower.kfe"));
    ok(refuses(() => EvolvingStore.open(early, PASS), /restored backup or a copy/), "an old flower put back beside a newer trail is recognised");
    ok(readdirSync(early).includes("locker-2.json"), "...without deleting the newer locker");
    cpSync(join(tmp, "old-locker.json"), join(early, "locker-0.json"));
    { const e = EvolvingStore.open(early, PASS); ok(refuses(() => e.checkpoint(), /would split the trail/), "...and it won't go on and split the trail"); e.close(); }

    // Stop at every write of a checkpoint and of a seal, also halfway through one.
    const base = join(tmp, "base");
    { const b = EvolvingStore.create(base, PASS); b.turnOnRecovery({ pictureKey: Buffer.alloc(32, 7), code: "x", phrase: SIX }); writeFileSync(join(tmp, "f1"), b.seal("keep me")); b.checkpoint(); b.close(); }
    const keep = readFileSync(join(tmp, "f1"));
    let runs = 0, good = 0;
    for (const [action, writes] of [["checkpoint", 5], ["seal", 2]]) for (const torn of [false, true]) for (let stopAt = 0; stopAt < writes; stopAt++) {
      const d = join(tmp, `crash-${runs}`);
      cpSync(base, d, { recursive: true });
      let step = 0, armed = false;
      const io = {};
      for (const k of Object.keys(diskIo)) io[k] = (file, data) => {
        if (armed && step++ === stopAt) {
          if (torn && k === "append") diskIo.append(file, data.slice(0, data.length >> 1));
          if (torn && k === "write") writeFileSync(`${file}.tmp-crash`, data.slice(0, data.length >> 1));
          throw new Error("power cut");
        }
        return diskIo[k](file, data);
      };
      const c = EvolvingStore.open(d, PASS, { io });
      armed = true;
      let stopped = false;
      try { action === "seal" ? c.seal("new") : c.checkpoint(); } catch (e) { stopped = /power cut/.test(e.message); }
      const blocked = stopped && refuses(() => c.checkpoint(), /open it again/);
      c.close();
      runs++;
      try {
        const again = EvolvingStore.open(d, PASS);
        const kit = openKit(readFileSync(join(d, "recovery.kfr")), { pictureKey: Buffer.alloc(32, 7), phrase: SIX });
        const alive = again.open(keep).toString() === "keep me" && kit.n === again.flower.n && Object.keys(kit.files).length === again.flower.files;
        again.checkpoint();
        const v = verifyTrail(again.trail, { expectIdentity: again.flower.identity });
        const tidy = !readdirSync(d).some((f) => f.includes(".tmp-")) && readdirSync(d).filter((f) => f.startsWith("locker")).length === 1;
        if (alive && blocked && tidy && !again.trailProblem && v.ok && v.length === again.flower.n + 1 && again.open(keep).toString() === "keep me") good++;
        else console.log("    ", action, torn, stopAt, again.trailProblem, v);
        again.close();
      } catch (e) { console.log("    ", action, torn, stopAt, e.message); }
    }
    ok(good === runs, `after a crash at any step, nothing is lost and the trail carries on (${good} of ${runs} cases)`);
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}

section("E4. A recovery kit that a picture and six words open");
{
  ok(createHash("sha384").update(readFileSync(new URL("../evolve/words.txt", import.meta.url))).digest("hex") === "ef4fbba826778123274fb468fe8ebbc5c62239fab749b3f6cc64a67defc135603de99285daf5e5385c51ad8ec4f3c3f8", "the word list is the EFF's, unchanged");
  const many = Array.from({ length: 20000 }, newPhrase), used = new Set(many.flatMap((p) => p.split(" ")));
  const counts = new Map(); for (const p of many) for (const w of p.split(" ")) counts.set(w, (counts.get(w) ?? 0) + 1);
  const chi = WORDS.reduce((x, w) => x + ((counts.get(w) ?? 0) - 120000 / 7776) ** 2 / (120000 / 7776), 0);
  ok(new Set(many).size === many.length && used.size > 7770 && Math.abs(chi - 7775) < 6 * Math.sqrt(2 * 7775), `phrases use every word equally often (chi-square ${chi.toFixed(0)}, expected about 7775)`);
  ok(parsePhrase("  Abacus, ABDOMEN  t-shirt yo-yo\nzoom zesty ") === "abacus abdomen t-shirt yo-yo zoom zesty", "capitals, commas and spacing don't matter");
  ok(refuses(() => parsePhrase("abacus abdomne zoom zesty zoom zoom"), /word 2 is not on the word list; did you mean abdomen/), "a typo is pointed out, with what it might have been");
  const tmp = mkdtempSync(join(tmpdir(), "kf-evolve-"));
  const PASS = "correct horse", RP = newPhrase(), OTHER = newPhrase(), pic = randomBytes(32), code = "aaaa-bbbb-cccc-dddd";
  const dir = join(tmp, "a");
  try {
    let s = EvolvingStore.create(dir, PASS, { label: "a" });
    const one = s.seal("before the kit");
    ok(!readdirSync(dir).includes("recovery.kfr"), "there is no kit unless you ask for one");
    s.turnOnRecovery({ pictureKey: pic, code, phrase: RP });
    const early = readFileSync(s.kitFile);
    s.checkpoint(); s.checkpoint();
    const two = s.seal("after two more checkpoints");
    const kit = readFileSync(s.kitFile), trailText = readFileSync(s.trailFile, "utf8");
    ok(describeKit(kit).n === 2 && describeKit(kit).flower === s.flower.id && describeKit(kit).picture === code, "the kit keeps up with the flower without needing the picture");

    const get = (o) => EvolvingStore.recover(kit, { pictureKey: pic, code, phrase: RP, passphrase: "new pass", dir: join(tmp, "r"), ...o });
    ok(refuses(() => get({ phrase: OTHER }), /wrong recovery phrase/), "the picture without the right six words opens nothing");
    ok(refuses(() => get({ pictureKey: randomBytes(32) }), /wrong recovery phrase/), "the six words without the picture open nothing");
    ok(refuses(() => get({ pictureKey: randomBytes(32), code: "zzzz-zzzz-zzzz-zzzz" }), /opens with picture aaaa/), "another picture is recognised by its code");
    ok(refuses(() => get({ phrase: "" }), /is 6 words/) && refuses(() => s.turnOnRecovery({ pictureKey: pic, code, phrase: "letmein" }), /is 6 words/), "a phrase of your own choosing is refused, on both ends");
    ok([pic, Buffer.from(RP)].every((x) => !kit.includes(x) && !kit.toString("latin1").includes(Buffer.from(x).toString("hex"))), "neither of them is in the kit");
    let swallowed = 0;
    for (const at of [6, 40, 400, 3000, kit.length - 9000, kit.length - 1]) { const k = Buffer.from(kit); k[at] ^= 1; if (!refuses(() => openKit(k, { pictureKey: pic, phrase: RP }))) swallowed++; }
    ok(swallowed === 0 && refuses(() => openKit(kit.subarray(0, 100), { pictureKey: pic, phrase: RP }), /not a recovery kit/), "a changed or cut kit is refused");

    // Someone else signs a kit of their own around our lock
    const evil = EvolvingFlower.plant(), mine = s.flower.id;
    const lockOfOurs = JSON.parse(kit.subarray(9, 9 + kit.readUInt32LE(5)).toString()).recovery;
    const swapped = evil.withIdentity((identity) => sealKit({ recovery: lockOfOurs, flower: mine, identity, n: 2, secret: evil.exportSecret(), files: {} }));
    ok(refuses(() => openKit(swapped, { pictureKey: pic, phrase: RP }), /tampered/), "a kit with someone else's flower swapped in is refused");
    s.close();

    // The computer is gone. Only kit, picture and words are left.
    const { store: r, newer } = get({});
    ok(r.flower.id === mine && r.flower.n === 2 && newer === 0 && r.open(one).toString() === "before the kit" && r.open(two).toString() === "after two more checkpoints", "kit, picture and six words bring back the flower and every file");
    r.checkpoint();
    const three = r.seal("after recovery");
    ok(!r.trailProblem && r.trail[0].n === 2 && describeKit(readFileSync(r.kitFile)).n === 3, "...and it lives on: new checkpoints, a trail from there, a current kit");
    r.close();
    const again = EvolvingStore.open(join(tmp, "r"), "new pass");
    ok(again.open(three).toString() === "after recovery" && again.trailProblem === null, "...also after closing it and opening it again");
    ok(!verifyTrail(again.trail).ok && verifyTrail(again.trail, { identity: verifyTrail(trailText.split("\n").filter(Boolean).map((l) => JSON.parse(l))).ok ? JSON.parse(trailText.split("\n")[0]).identity : null }).from === 2, "a trail without its first part says so, and checks with the owner's public key");
    again.close();

    const full = get({ dir: join(tmp, "full"), trail: trailText }).store;
    full.checkpoint();
    ok(verifyTrail(full.trail, { expectIdentity: full.flower.identity }).ok && full.trail.length === 4, "with the old trail at hand, the recovered trail is whole");
    full.close();
    const stale = EvolvingStore.recover(early, { pictureKey: pic, code, phrase: RP, passphrase: "p", dir: join(tmp, "stale"), trail: trailText });
    ok(stale.newer === 2 && stale.store.open(one).toString() === "before the kit" && refuses(() => stale.store.open(two), /no key/), "an old kit brings back what it had, and says how far behind it is");
    stale.store.close();

    // A new picture, and turning it off
    s = EvolvingStore.open(dir, PASS);
    const pic2 = randomBytes(32);
    s.turnOnRecovery({ pictureKey: pic2, code: "eeee-ffff-gggg-hhhh", phrase: RP });
    const kit2 = readFileSync(s.kitFile);
    ok(refuses(() => openKit(kit2, { pictureKey: pic, phrase: RP })) && openKit(kit2, { pictureKey: pic2, phrase: RP }).n === 2, "after a new picture is chosen, the old one opens no new kit");
    s.close(); rmSync(join(dir, "recovery.kfr")); s = EvolvingStore.open(dir, PASS);
    ok(readdirSync(dir).includes("recovery.kfr"), "a kit that was deleted or moved is made again");
    s.turnOffRecovery(); s.checkpoint(); s.close(); s = EvolvingStore.open(dir, PASS); s.close();
    ok(!readdirSync(dir).includes("recovery.kfr"), "recovery can be turned off");
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}

section("E5. Pairing without sending a genome, and friends who notice clones");
{
  const tmp = mkdtempSync(join(tmpdir(), "kf-evolve-"));
  const P = "p", at = (n) => join(tmp, n);
  const reopen = (n) => EvolvingStore.open(at(n), P);
  const text = (r) => r.got?.toString();
  const get = (s, m) => { let got = null; const r = s.receive(m, { deliver: ({ data }) => { got = data; } }); return { ...r, got }; };
  const secretOf = (dir) => { // what a thief with folder and passphrase reads
    const b = readFileSync(join(dir, "flower.kfe")), key = stretch(suite(2), P, b.subarray(9, 41), { ...suite(2).stretch, iterations: b.readUInt32LE(5) });
    return open(suite(2), key, b.subarray(41, 53), b.subarray(69), b.subarray(53, 69), b.subarray(0, 53));
  };
  try {
    let ann = EvolvingStore.create(at("ann"), P), bob = EvolvingStore.create(at("bob"), P), eve = EvolvingStore.create(at("eve"), P);
    const A = ann.flower.identity, B = bob.flower.identity;
    const invite = bob.invite("ann", A);
    ok(refuses(() => bob.invite("ann"), /needs the other flower's fingerprint/) && refuses(() => ann.join("bob", invite), /needs the other flower's fingerprint/), "neither side can pair without the other's fingerprint");
    ok(refuses(() => ann.join("bob", invite, eve.flower.identity), /not from the flower you expected/), "an invite from someone else is refused");
    ok(refuses(() => eve.join("bob", invite, B), /for another flower/), "someone else can't use the invite");
    const forgedInvite = JSON.parse(invite); forgedInvite.to = eve.flower.identity.replaceAll(" ", "");
    ok(refuses(() => eve.join("bob", Buffer.from(JSON.stringify(forgedInvite)), B), /changed or damaged/), "a rewritten invite is refused");
    const answer = ann.join("bob", invite, B);

    // Eve has the invite (it is public) and her own key, and answers as herself, with a
    // program that skips every check on her side.
    const eves = secretOf(at("eve")), eveId = JSON.parse(eves.subarray(4, 4 + eves.readUInt32LE(0))).identity;
    const inv = JSON.parse(invite), eveSide = { head: inv.entry, identity: inv.identity, answers: inv.id, used: [], theyHave: null };
    eveSide.session = serializeSession(initInitiator(randomBytes(32), inv.prekey, { suite: 2, peerIdentity: inv.identity, identity: eveId }));
    const intruder = writeMessage(eveSide, { own: eve.trail, petal: randomBytes(32), identity: eveId, info: {}, data: null });
    ok(refuses(() => bob.receive(intruder), /not from the flower you invited/) && bob.friends.length === 0, "someone who intercepts the invite can't answer it");
    // The same, but claiming to be Ann: her public key and her real, public trail.
    const annPub = JSON.parse(readFileSync(ann.trailFile, "utf8").split("\n")[0]).identity;
    const posing = { ...eveSide, session: serializeSession(initInitiator(randomBytes(32), inv.prekey, { suite: 2, peerIdentity: inv.identity, identity: eveId })) };
    const posed = writeMessage(posing, { own: ann.trail, petal: randomBytes(32), identity: { pub: annPub, priv: eveId.priv }, info: {}, data: null });
    ok(refuses(() => bob.receive(posed), /does not open.*expected/) && bob.friends.length === 0, "...not even by showing Ann's public key and her real trail");
    ok(refuses(() => bob.receive(Buffer.concat([answer.subarray(0, answer.length - 1), Buffer.from([answer.at(-1) ^ 1])])), /changed on the way/) && bob.friends.length === 0, "a changed answer pairs nobody");

    const paired = get(bob, answer);
    ok(paired.isNew && paired.from === "ann" && bob.friends[0].identity === A && ann.friends[0].identity === B, "two files pair two flowers, each knowing who the other is");
    ok(refuses(() => bob.receive(answer), /read before/), "the answer can't be used twice");

    // No genome in anything that was sent
    const genes = ["ann", "bob"].flatMap((n) => { const b = secretOf(at(n)); return EvolvingFlower.importSecret(b).openCheckpoint().state; });
    const chunks = genes.flatMap((g) => Array.from({ length: 400 }, (_, i) => g.subarray(3000 + i * 640, 3008 + i * 640))).filter((c) => c.length === 8 && new Set(c).size > 4);
    ok(chunks.length > 400 && [invite, answer].every((m) => chunks.every((c) => !m.includes(c) && !m.includes(c.toString("hex")) && !m.includes(c.toString("base64").slice(0, 10)))) && invite.length + answer.length < 80_000, `neither file holds any part of a genome (${invite.length >> 10} and ${answer.length >> 10} KB, against ${genes[0].length >> 10} KB for one garden)`);

    // Talking
    const m1 = bob.send("ann", Buffer.from("hello ann"));
    ok(text(get(ann, m1)) === "hello ann" && !m1.includes("hello ann"), "a file sent to a friend opens for that friend");
    ok(refuses(() => eve.receive(m1), /for another flower/), "...and for nobody else");
    const m2 = ann.send("bob", Buffer.from("one")), m3 = ann.send("bob", Buffer.from("two")), m4 = ann.send("bob", Buffer.from("three"));
    ok(text(get(bob, m4)) === "three" && text(get(bob, m2)) === "one", "messages may arrive out of order, or not at all");
    void m3; // lost
    ann.checkpoint(); ann.checkpoint(); ann.checkpoint();
    ok(text(get(bob, ann.send("bob", Buffer.from("later")))) === "later", "...with many checkpoints between them");
    ann.close(); bob.close(); ann = reopen("ann"); bob = reopen("bob");
    ok(text(get(ann, bob.send("ann", Buffer.from("again")))) === "again", "and after both were closed and opened");
    ok(verifyTrail(readFileSync(join(at("bob"), "friend-ann.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)), { identity: JSON.parse(readFileSync(ann.trailFile, "utf8").split("\n")[0]).identity }).ok, "Bob holds a checked copy of Ann's trail since they met");
    const refusedFirst = ann.send("bob", Buffer.from("no room"));
    ok(refuses(() => bob.receive(refusedFirst, { deliver() { throw new Error("disk full"); } }), /disk full/) && text(get(bob, refusedFirst)) === "no room", "a message that could not be saved can be read again");

    // Tampering on the way
    const cut = ann.send("bob", Buffer.from("x".repeat(500)));
    const hl = cut.readUInt32LE(5), h = JSON.parse(cut.subarray(9, 9 + hl));
    const rebuilt = (change) => { const c = structuredClone(h); change(c); const b = Buffer.from(canonical(c)); const l = Buffer.alloc(4); l.writeUInt32LE(b.length); return Buffer.concat([cut.subarray(0, 5), l, b, cut.subarray(9 + hl)]); };
    ok(refuses(() => bob.receive(rebuilt((c) => { c.trail = c.trail.slice(0, 1); }))) && refuses(() => bob.receive(rebuilt((c) => { c.saw = null; })), /changed on the way/), "a message whose trail was shortened, or whose warning was removed, is refused");
    ok(refuses(() => bob.receive(rebuilt((c) => { c.trail.at(-1).stats.births++; })), /signature is not valid/) && bob.friends.find((f) => f.name === "ann").state === "fine" && !bob.flower.alarm, "...and forged entries can't raise a false alarm");
    let odd = 0;
    for (let i = 0; i < 250; i++) {
      const c = Buffer.from(cut); c[i % 2 ? (Math.random() * c.length) | 0 : 9 + ((Math.random() * hl) | 0)] ^= 1 << (i % 8);
      try { bob.receive(c); odd++; } catch (e) { if (e.clone || e instanceof TypeError || e instanceof RangeError) { odd++; console.log("    ", e.stack.split("\n").slice(0, 3).join(" ")); } }
    }
    ok(odd === 0 && bob.friends.find((f) => f.name === "ann").state === "fine" && !bob.flower.alarm, "250 messages with one damaged bit are all refused, without crashes or alarms");
    ok(get(bob, cut).size === 500, "the untouched message still opens after all that");

    // CLONE 1: a thief copies Ann and writes to Bob; then the real Ann does.
    get(ann, bob.send("ann", null)); // both up to date
    ann.close(); cpSync(at("ann"), at("thief"), { recursive: true }); ann = reopen("ann");
    let thief = reopen("thief");
    ok(text(get(bob, thief.send("bob", Buffer.from("I am Ann")))) === "I am Ann", "a thief with a full copy can write as Ann, once (honest limit)");
    const real = ann.send("bob", Buffer.from("this is Ann"));
    let caught = null; try { bob.receive(real); } catch (e) { caught = e; }
    ok(caught?.clone === "ann" && bob.friends.find((f) => f.name === "ann").state === "split", "when the real Ann writes, Bob sees two trails and is warned");
    const proof = JSON.parse(JSON.stringify(bob.proof("ann")));
    ok(verifyProof(proof).ok && verifyProof(proof).identity === A, "Bob has a proof that anyone can check");
    ok(!verifyProof({ ...proof, b: proof.a }).ok && !verifyProof({ ...proof, identity: JSON.parse(invite).identity }).ok && !verifyProof({ identity: proof.identity, a: ann.trail[2], b: ann.trail[3] }).ok && !verifyProof(null).ok, "...and an honest trail can't be turned into one");
    const t1 = ann.trail, t2 = thief.trail, k = t1.findIndex((e, i) => t2[i] && entryId(e) !== entryId(t2[i]));
    thief.checkpoint();
    const next = { identity: annPub, a: t1[k], b: thief.trail[k + 1] };
    ok(verifyProof(next).ok && follow([t1[k - 1], t1[k]], [thief.trail[k + 1]], annPub).split && !verifyProof({ ...next, a: t2[k] }).ok, "two entries in a row that don't fit together are proof as well");
    ok(refuses(() => bob.receive(thief.send("bob", Buffer.from("more"))), /was cloned/) && refuses(() => bob.send("ann", null), /was cloned/), "from then on Bob neither opens nor sends anything there");
    bob.close(); bob = reopen("bob");
    ok(bob.friends.find((f) => f.name === "ann").state === "split", "the warning survives a restart");

    // CLONE 2: the owner finds out from the friend's reply.
    const cat = EvolvingStore.create(at("cat"), P); let dan = EvolvingStore.create(at("dan"), P);
    get(cat, dan.join("cat", cat.invite("dan", dan.flower.identity), cat.flower.identity)); get(dan, cat.send("dan", null));
    dan.close(); cpSync(at("dan"), at("dan2"), { recursive: true }); dan = reopen("dan");
    const copy = reopen("dan2"); get(cat, copy.send("cat", Buffer.from("from the copy")));
    const reply = cat.send("dan", Buffer.from("thanks for the message"));
    let r = null; try { r = get(dan, reply); } catch { /* expected: see below */ }
    ok(dan.flower.alarm?.from === "cat" && dan.flower.alarm.ahead === true, `the owner learns of the copy from a friend's reply, ${r ? "and reads it" : "even though the reply itself does not open"}`);
    ok(refuses(() => dan.send("cat", null), /somebody else is using a copy/) && refuses(() => dan.invite("zed", B), /somebody else/), "...and the flower refuses to write to anyone after that");
    dan.checkpoint();
    dan.close(); dan = reopen("dan");
    ok(dan.flower.alarm !== null, "...also after a restart");

    // CLONE 3: a doctored program that sends without making a checkpoint first.
    const gil = EvolvingStore.create(at("gil"), P), hal = EvolvingStore.create(at("hal"), P);
    get(gil, hal.join("gil", gil.invite("hal", hal.flower.identity), gil.flower.identity)); get(hal, gil.send("hal", null));
    const first = hal.send("gil", Buffer.from("normal")); hal.close();
    const raw = secretOf(at("hal")), f2 = EvolvingFlower.importSecret(raw);
    const sneaky = f2.withIdentity((identity) => writeMessage(f2.bonds.peers.gil, { own: readFileSync(join(at("hal"), "trail.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)), petal: Buffer.alloc(32), identity, info: { file: true }, data: Buffer.from("sneaky") }));
    get(gil, first);
    caught = null; try { gil.receive(sneaky); } catch (e) { caught = e; }
    ok(caught?.clone === "hal" && /two messages from checkpoint/.test(caught.message), "a copy that hides by not making a checkpoint is caught too");
    ok(refuses(() => gil.proof("hal"), /can't be proven to others/), "...though that can't be proven to others, and it says so");
    gil.forget("hal");
    ok(gil.friends.length === 0 && !readdirSync(at("gil")).includes("friend-hal.jsonl"), "a friend can be forgotten, to pair again");

    // Recovery: no session is ever used twice
    const ivy = EvolvingStore.create(at("ivy"), P); const jo = EvolvingStore.create(at("jo"), P);
    const pic = randomBytes(32), six = newPhrase();
    ivy.turnOnRecovery({ pictureKey: pic, code: "c", phrase: six });
    get(jo, ivy.join("jo", jo.invite("ivy", ivy.flower.identity), jo.flower.identity)); get(ivy, jo.send("ivy", null));
    const kit = readFileSync(ivy.kitFile);
    const back = EvolvingStore.recover(kit, { pictureKey: pic, phrase: six, dir: at("ivy2"), passphrase: P }).store;
    ok(back.friends[0].state === "pair again" && refuses(() => back.send("jo", null), /again first/), "a recovered flower knows its friends but has to pair again");
    back.forget("jo"); jo.forget("ivy");
    get(jo, back.join("jo", jo.invite("ivy", back.flower.identity), jo.flower.identity));
    ok(text(get(back, jo.send("ivy", Buffer.from("welcome back")))) === "welcome back", "...which works, under the same fingerprint");

    // The same ratchet key used twice (a restored backup) never exposes content.
    const kim = EvolvingStore.create(at("kim"), P); const lee = EvolvingStore.create(at("lee"), P);
    get(kim, lee.join("kim", kim.invite("lee", lee.flower.identity), kim.flower.identity)); get(lee, kim.send("lee", null)); lee.close();
    cpSync(at("lee"), at("lee2"), { recursive: true });
    const l1 = reopen("lee"), l2 = reopen("lee2");
    const kOf = (m) => { const x = JSON.parse(JSON.parse(m.subarray(9, 9 + m.readUInt32LE(5))).key); return x; };
    l1.send("kim", null); l2.send("kim", null);
    const same = Buffer.from("same words, same length"), s1 = l1.send("kim", same), s2 = l2.send("kim", same);
    ok(!kOf(s1).ciphertext.includes(kOf(s2).ciphertext) && !s1.subarray(-same.length).equals(s2.subarray(-same.length)), "two copies that send the same thing give unrelated messages");

    // A crash at any step of sending or reading
    ann.close(); bob.close(); eve.close(); thief.close();
    const x0 = EvolvingStore.create(at("x"), P), y0 = EvolvingStore.create(at("y"), P);
    get(y0, x0.join("yy", y0.invite("xx", x0.flower.identity), y0.flower.identity)); get(x0, y0.send("xx", null));
    x0.turnOnRecovery({ pictureKey: pic, code: "c", phrase: six }); y0.turnOnRecovery({ pictureKey: pic, code: "c", phrase: six });
    const waiting = y0.send("xx", Buffer.from("waiting"));
    x0.close(); y0.close();
    let runs = 0, good = 0;
    for (const [action, writes] of [["send", 7], ["receive", 3]]) for (let stopAt = 0; stopAt < writes; stopAt++) {
      const dx = at(`x${runs}`), dy = at(`y${runs}`); cpSync(at("x"), dx, { recursive: true }); cpSync(at("y"), dy, { recursive: true });
      let step = 0, armed = false; const io = {};
      for (const k of Object.keys(diskIo)) io[k] = (file, data) => {
        if (armed && step++ === stopAt) { if (k === "append") diskIo.append(file, data.slice(0, data.length >> 1)); throw new Error("power cut"); }
        return diskIo[k](file, data);
      };
      const c = EvolvingStore.open(dx, P, { io }); armed = true;
      let stopped = false, saved = null;
      try { action === "send" ? c.send("yy", Buffer.from("lost")) : c.receive(waiting, { deliver: ({ data }) => { saved = data; } }); } catch (e) { stopped = /power cut/.test(e.message); }
      c.close(); runs++;
      try {
        const xs = EvolvingStore.open(dx, P), ys = EvolvingStore.open(dy, P);
        let read = action === "send" ? "waiting" : null;
        if (action === "receive") { try { read = text(get(xs, waiting)); } catch (e) { if (/read before/.test(e.message)) read = saved?.toString(); } }
        const there = text(get(ys, xs.send("yy", Buffer.from("after the crash")))), here = text(get(xs, ys.send("xx", Buffer.from("fine"))));
        if (stopped && read === "waiting" && there === "after the crash" && here === "fine" && !xs.flower.alarm && ys.friends[0].state === "fine") good++;
        else console.log("    ", action, stopAt, stopped, read, there, here);
        xs.close(); ys.close();
      } catch (e) { console.log("    ", action, stopAt, e.message); }
    }
    ok(good === runs, `after a crash at any step, no message is lost and nobody is called a clone (${good} of ${runs} cases)`);
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}

section("E7. A portrait and a public page");
{
  const f = EvolvingFlower.plant({ label: "zq7-private-name" }), trail = [f.entry];
  const look = () => { const p = f.portrait(portrait); return PACK.toCompositionString(p.values, p.shape); };
  const w = plantGarden({ rng: replayRng(5) }); growGarden(w, 300);
  const before = portrait(w), same = portrait(decodeState(encodeState(w)));
  ok(PACK.toCompositionString(before.values, before.shape) === PACK.toCompositionString(same.values, same.shape), "the same garden always gives the same portrait");
  const mid = before.stems[(before.stems.length - 1) / 2];
  ok(mid.cells === Math.max(...before.stems.map((x) => x.cells)), `the biggest family stands in the middle (${mid.species}, ${mid.cells} cells)`);
  const slot = (before.stems.length - 1) / 2, fam = families(w)[0].cell;
  const hue = fam.genome.hue; fam.genome.hue = (hue + 180) % 360;
  const dyed = portrait(w); fam.genome.hue = hue;
  const differ = [...dyed.values].filter(([k, v]) => before.values.get(k) !== v).map(([k]) => k);
  ok(differ.length === 0 ? PACK.features.find((x) => x.id === "colorway").options(mid.species) === 1 : differ.join() === `b0.colorway@${slot}`, "changing one family's hue gene changes the colour of that flower, and nothing else");
  let valid = 0, changed = 0, last = look();
  for (let i = 0; i < 40; i++) { trail.push(f.checkpoint()); const now = look(); if (now !== last) changed++; last = now; try { PACK.parseCompositionString(now); valid++; } catch { /* counted */ } }
  ok(valid === 40 && changed > 25, `it follows the evolution (changed at ${changed} of 40 checkpoints), always a drawable bouquet`);
  ok(portraitBits() < 128, `a portrait can say at most ${portraitBits().toFixed(0)} bits, against over 10,000 in one newborn`);
  const lone = plantGarden(); lone.particles.length = 1;
  ok(portrait(lone).shape[0] === 3, "even a garden with one cell can be drawn");

  const secret = f.exportSecret(), h = JSON.parse(secret.subarray(4, 4 + secret.readUInt32LE(0)).toString());
  const html = trailPage(trail);
  ok([h.root, h.blind, h.identity.priv, stateDigest(f.openCheckpoint().state).toString("hex"), "zq7-private-name"].every((x) => !html.includes(x)), "the page holds no key, no state hash and not the flower's private name");
  ok(!/https?:|src="(?!data:)|url\(|@import/.test(html) && /default-src 'none'/.test(html), "...and loads nothing from anywhere");
  ok(refuses(() => trailPage([...trail.slice(0, 5), ...trail.slice(6)]), /not valid/) && refuses(() => trailPage(trail.slice(3)), /missing/), "no page is made of a broken trail");
  const part = trailPage(trail.slice(3), { identity: trail[0].identity });
  ok(/starts at entry 3/.test(part) && !/starts at entry/.test(html), "a page of part of a trail says so");
  // Run the page's own hashing code against the real thing.
  const js = html.match(/<script>([^]*)<\/script>/)[1];
  const [canon, hasher] = [js.match(/const canonical=[^\n]*/)[0], js.match(/const hash=[^\n]*/)[0]];
  const ids = await new Function("crypto", `${js.match(/const DATA=[^\n]*?;(?=\n|const )/)?.[0] ?? js.slice(0, js.indexOf("};") + 2)}\n${canon}\n${hasher}\nreturn Promise.all(DATA.entries.map(hash));`)(webcrypto);
  ok(ids.length === trail.length && ids.every((x, i) => x === entryId(trail[i])), "the page's own hashing agrees with the program's, for every entry");
}

console.log(failed ? `\n${failed} check(s) FAILED` : "\nall evolving-genome checks passed");
