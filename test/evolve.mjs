// Evolving genome (EVOLUTION-PLAN.md): the tests behind each milestone's "done when".
//
//   node test/evolve.mjs

import { mkdtempSync, rmSync, cpSync, readdirSync, readFileSync, writeFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes, createHash } from "node:crypto";
import { makeRng } from "../src/rng.js";
import { plantGarden, growGarden, encodeState, decodeState, secureRng, gardenStats, MIN_POP, GARDEN_CFG } from "../evolve/world.mjs";
import { EvolvingFlower, deriveRoot } from "../evolve/flower.mjs";
import { verifyTrail, compareTrails, entryId, checkOpening, stateDigest, makeEntry } from "../evolve/trail.mjs";
import { EvolvingStore, diskIo } from "../evolve/store.mjs";
import { sealLocker, openLocker } from "../evolve/files.mjs";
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

console.log(failed ? `\n${failed} check(s) FAILED` : "\nall evolving-genome checks passed");
