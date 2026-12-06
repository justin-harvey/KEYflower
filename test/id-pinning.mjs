// KEYflower E2E & unit test suite for Peer Identity & Pinning (ID1+).
//
// Run: node test/id-pinning.mjs (also under KEYFLOWER_REQUIRE_CNSA2=1)

import "../src/guard.mjs";
import { spawnSync } from "node:child_process";
import {
  mkdtempSync, readFileSync, writeFileSync, statSync, existsSync, rmSync,
} from "node:fs";
import { getFips } from "node:crypto";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  plant, pollen, backup, identityFingerprint, bindFlower,
} from "../keyflower.mjs";
import {
  suite as getSuite, CURRENT, canonical, signWire, kemKeypair, dhKeypair, pubToWire,
} from "../src/suite.mjs";
import {
  ID_CARD_KIND,
  ID_CARD_MAX_BYTES,
  FORBIDDEN_SECRET_KEYS,
  exportIdentityCard,
  verifyIdentityCard,
  inspectIdentityCard,
} from "../identity.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
const CNSA_ONLY = getFips() === 1 || process.env.KEYFLOWER_REQUIRE_CNSA2 === "1";

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
const section = (t) => console.log(`\n${t}`);

function throws(fn, pattern = null) {
  try {
    fn();
    return false;
  } catch (e) {
    if (!pattern) return true;
    return pattern.test(e?.message || String(e));
  }
}

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  delete env.KEYFLOWER_PASSPHRASE;
  delete env.KEYFLOWER_NEW_PASSPHRASE;
  return { ...env, ...extra };
}

function kf(args, { env = {}, input } = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    input,
    env: cleanEnv(env),
  });
}

const dir = mkdtempSync(join(tmpdir(), "kf-id-test-"));

try {
  // -------------------------------------------------------------------------
  // 1. ID1 Pure API — export, zero-secret invariant, claims, timestamps
  // -------------------------------------------------------------------------
  section("1. ID1 API — public identity card export, zero-secret & verification");
  {
    const alice = plant({ label: "alice-hub" });
    const bob = plant({ label: "bob-peer" });
    const aliceFp = identityFingerprint(alice);
    const bobFp = identityFingerprint(bob);

    const card = exportIdentityCard(alice);
    const cardJson = JSON.stringify(card);

    check(card.v === CURRENT, "exported card uses suite v2");
    check(card.kind === ID_CARD_KIND, `exported card kind is ${ID_CARD_KIND}`);
    check(card.label === "alice-hub", "exported card defaults to flower label");
    check(card.identity === alice.identity.pub, "exported card carries ML-DSA-87 SPKI public key");
    check(!Object.hasOwn(card, "expiresAt") && !Object.hasOwn(card, "claims"),
      "optional expiresAt and claims are omitted when unset (never null/undefined)");
    check(!Object.hasOwn(card, "fingerprint"),
      "signed body omits redundant fingerprint field (always recomputed from identity)");

    // Zero-secret invariant
    const hasForbiddenKey = FORBIDDEN_SECRET_KEYS.some((k) => Object.hasOwn(card, k));
    check(!hasForbiddenKey, "exported card contains zero forbidden secret keys");
    check(!cardJson.includes(alice.identity.priv), "exported card does not contain identity.priv");
    check(!cardJson.includes(alice.rootKey.toString("hex")), "exported card does not contain rootKey");
    check(!cardJson.includes(alice.storage.keys[0].key), "exported card does not contain storage key");

    const v = verifyIdentityCard(card);
    check(v.valid === true && v.suite === CURRENT && v.label === "alice-hub",
      "verifyIdentityCard accepts valid card");
    check(v.fingerprint === aliceFp, "recomputed canonical fingerprint matches identityFingerprint(flower)");
    check(v.expired === false && v.expiresAt === null, "non-expiring card reports expired=false, expiresAt=null");

    // --expect matching (grouped, compact, uppercase) and mismatch
    const compactUpper = aliceFp.replace(/\s+/g, "").toUpperCase();
    check(verifyIdentityCard(card, { expectFingerprint: aliceFp }).valid,
      "verifyIdentityCard accepts matching grouped expectFingerprint");
    check(verifyIdentityCard(card, { expectFingerprint: compactUpper }).valid,
      "verifyIdentityCard accepts matching compact uppercase expectFingerprint");
    check(throws(() => verifyIdentityCard(card, { expectFingerprint: bobFp }), /expected/),
      "verifyIdentityCard rejects mismatched expectFingerprint");
    check(throws(() => verifyIdentityCard(card, { expectFingerprint: "not-a-fp" }), /invalid identity fingerprint/),
      "verifyIdentityCard rejects malformed expectFingerprint");

    // Custom label, expiresInDays, claims
    const baseNow = Date.parse("2026-12-06T00:00:00.000Z");
    const rich = exportIdentityCard(alice, {
      label: "mcp-hub-prod",
      expiresInDays: 30,
      claims: { role: "mcp-hub", tenant: "core" },
      now: baseNow,
    });
    const vr = verifyIdentityCard(rich, { now: baseNow + 1000 });
    check(vr.label === "mcp-hub-prod" && vr.claims.role === "mcp-hub" && vr.claims.tenant === "core",
      "custom label and flat string claims survive round-trip verification");
    check(vr.expiresAt === "2027-01-05T00:00:00.000Z", "expiresInDays computes exact UTC ISO-8601 expiresAt");

    // Argument & claims validation
    check(throws(() => exportIdentityCard(alice, { expiresAt: "2027-01-01T00:00:00.000Z", expiresInDays: 10, now: baseNow }), /not both/),
      "export refuses specifying both expiresAt and expiresInDays");
    check(throws(() => exportIdentityCard(alice, { expiresAt: "2026-12-05T00:00:00.000Z", now: baseNow }), /strictly after/),
      "export refuses expiresAt <= createdAt");
    check(throws(() => exportIdentityCard(alice, { expiresAt: "2027-02-30T00:00:00.000Z", now: baseNow }), /out-of-range/),
      "export refuses invalid calendar date (Feb 30)");
    check(throws(() => exportIdentityCard(alice, { expiresAt: "2027-01-01T00:00:00+02:00", now: baseNow }), /ending in Z/),
      "export refuses non-Z timezone offset");
    check(throws(() => exportIdentityCard(alice, { expiresAt: null, now: baseNow }), /never null/),
      "export refuses explicit null expiresAt");
    check(throws(() => exportIdentityCard(alice, { claims: null, now: baseNow }), /never null/),
      "export refuses explicit null claims");

    const tooManyClaims = {};
    for (let i = 0; i < 17; i++) tooManyClaims[`k${i}`] = "v";
    check(throws(() => exportIdentityCard(alice, { claims: tooManyClaims }), /at most 16/),
      "export refuses >16 claims");
    check(throws(() => exportIdentityCard(alice, { claims: { ["a".repeat(129)]: "v" } }), /1\.\.128/),
      "export refuses claim key >128 chars");
    check(throws(() => exportIdentityCard(alice, { claims: { k: "v".repeat(513) } }), /512/),
      "export refuses claim value >512 chars");
    check(throws(() => exportIdentityCard(alice, { claims: { nested: { a: "b" } } }), /must be a string/),
      "export refuses non-string claim value");
    check(throws(() => exportIdentityCard(alice, { claims: { rootKey: "oops" } }), /forbidden secret field/),
      "export refuses forbidden secret key inside claims");
  }

  // -------------------------------------------------------------------------
  // 2. Tamper, key substitution, domain separation, expiry, bounds, v1 & L4
  // -------------------------------------------------------------------------
  section("2. Tamper, key-type substitution, domain separation, expiry, bounds, v1 & L4");
  {
    const s = getSuite(CURRENT);
    const alice = plant({ label: "alice" });
    const baseNow = Date.parse("2026-12-06T00:00:00.000Z");
    const card = exportIdentityCard(alice, {
      expiresAt: "2026-12-07T00:00:00.000Z",
      claims: { role: "agent" },
      now: baseNow,
    });

    // Tamper each signed field
    check(throws(() => verifyIdentityCard({ ...card, label: "mallory" }, { now: baseNow }), /signature is invalid/),
      "tampered label is rejected");
    check(throws(() => verifyIdentityCard({ ...card, claims: { role: "admin" } }, { now: baseNow }), /signature is invalid/),
      "tampered claim value is rejected");
    check(throws(() => verifyIdentityCard({ ...card, expiresAt: "2030-01-01T00:00:00.000Z" }, { now: baseNow }), /signature is invalid/),
      "tampered expiresAt is rejected");
    check(throws(() => verifyIdentityCard({ ...card, extra: "unauthenticated" }, { now: baseNow }), /signature is invalid/),
      "unauthenticated extra field appended to card is rejected");

    // Flip a bit in sig
    const sigBuf = Buffer.from(card.sig, "base64");
    sigBuf[0] ^= 0xff;
    check(throws(() => verifyIdentityCard({ ...card, sig: sigBuf.toString("base64") }, { now: baseNow }), /signature is invalid/),
      "bit-flipped signature is rejected");

    // Inspect reports invalid signature cleanly
    const badInspect = inspectIdentityCard({ ...card, label: "tampered" }, { now: baseNow });
    check(badInspect.valid === false && badInspect.signatureValid === false && /invalid/i.test(badInspect.error),
      "inspectIdentityCard flags tampered card with signatureValid=false");

    // Redundant fingerprint field is refused even if validly signed
    const fpBody = {
      v: CURRENT,
      kind: ID_CARD_KIND,
      label: "alice",
      identity: alice.identity.pub,
      fingerprint: identityFingerprint(alice),
      createdAt: "2026-12-06T00:00:00.000Z",
    };
    const fpSigned = {
      ...fpBody,
      sig: signWire(s, alice.identity.priv, Buffer.from(`${s.domain}/id-card\n${canonical(fpBody)}`, "utf8")),
    };
    check(throws(() => verifyIdentityCard(fpSigned, { now: baseNow }), /redundant fingerprint/),
      "card carrying redundant fingerprint field is rejected even when signed");

    // Cross-domain signature replay (signed under pollen domain, presented as id-card)
    const { sig: _drop, ...plainBody } = card;
    const pollenDomainSig = signWire(
      s,
      alice.identity.priv,
      Buffer.from(`${s.domain}/pollen\n${canonical(plainBody)}`, "utf8"),
    );
    check(throws(() => verifyIdentityCard({ ...plainBody, sig: pollenDomainSig }, { now: baseNow }), /signature is invalid/),
      "domain separation rejects signature generated under keyflower/v2/pollen");

    // Pollen grain passed as identity card must be rejected (zero-secret guard)
    const grain = pollen(alice);
    check(throws(() => verifyIdentityCard(grain), /forbidden secret field "genome"/),
      "verifyIdentityCard rejects a secret pollen grain");
    check(throws(() => inspectIdentityCard(grain), /forbidden secret field "genome"/),
      "inspectIdentityCard rejects a secret pollen grain");

    // Every forbidden secret key rejected
    let allSecretsRejected = true;
    for (const secretKey of FORBIDDEN_SECRET_KEYS) {
      const poisoned = { ...card, [secretKey]: "leaked" };
      if (!throws(() => verifyIdentityCard(poisoned, { now: baseNow }), /forbidden secret field/)) {
        allSecretsRejected = false;
      }
    }
    check(allSecretsRejected, `all ${FORBIDDEN_SECRET_KEYS.length} forbidden secret keys are rejected`);

    // Key-type substitution (ML-KEM-1024 and X25519 public keys substituted into identity)
    const kemPub = pubToWire(kemKeypair(s).publicKey);
    const dhPub = pubToWire(dhKeypair().publicKey);
    check(throws(() => verifyIdentityCard({ ...card, identity: kemPub }, { now: baseNow }), /signature is invalid/),
      "ML-KEM-1024 public key substituted into identity is rejected");
    check(throws(() => verifyIdentityCard({ ...card, identity: dhPub }, { now: baseNow }), /signature is invalid/),
      "X25519 public key substituted into identity is rejected");

    // Expiration checks
    const afterExpiry = Date.parse("2026-12-07T00:00:01.000Z");
    check(throws(() => verifyIdentityCard(card, { now: afterExpiry }), /expired at/),
      "verifyIdentityCard rejects expired card");
    const allowExp = verifyIdentityCard(card, { now: afterExpiry, allowExpired: true });
    check(allowExp.valid === true && allowExp.expired === true,
      "verifyIdentityCard({ allowExpired: true }) succeeds with expired=true");
    const expInspect = inspectIdentityCard(card, { now: afterExpiry });
    check(expInspect.signatureValid === true && expInspect.expired === true && expInspect.valid === false,
      "inspectIdentityCard reports signatureValid=true, expired=true, valid=false");

    // Pre-JSON.parse 64 KiB ceiling (even on malformed JSON!)
    const huge = "{" + "x".repeat(ID_CARD_MAX_BYTES + 10);
    check(throws(() => verifyIdentityCard(huge), /exceeds maximum size/),
      "oversized string (>64 KiB) is rejected before JSON.parse");
    check(throws(() => verifyIdentityCard(Buffer.alloc(ID_CARD_MAX_BYTES + 1, 0x20)), /exceeds maximum size/),
      "oversized Buffer (>64 KiB) is rejected before JSON.parse");

    // Prototype pollution JSON guards
    const protoTop = `{"__proto__":{"polluted":true},"v":2,"kind":"${ID_CARD_KIND}"}`;
    const protoNested = JSON.stringify({ ...card }).replace('"claims":{"role":"agent"}', '"claims":{"constructor":"bad"}');
    check(throws(() => verifyIdentityCard(protoTop), /forbidden property "__proto__"/),
      "__proto__ key in JSON is rejected");
    check(throws(() => verifyIdentityCard(protoNested), /forbidden property "constructor"/),
      "constructor key in nested claims JSON is rejected");
    check(({}).polluted === undefined, "Object.prototype was not polluted");

    // Suite v1 refusal (both default and CNSA-only modes)
    const v1Card = { ...card, v: 1 };
    check(throws(() => verifyIdentityCard(v1Card, { now: baseNow }), CNSA_ONLY ? /CNSA-only/ : /no identity signature/),
      `suite v1 card is refused (${CNSA_ONLY ? "CNSA-only" : "default"} mode)`);
    if (!CNSA_ONLY) {
      const legacy = plant({ label: "legacy-v1", suite: 1 });
      check(throws(() => exportIdentityCard(legacy), /kf migrate/),
        "exportIdentityCard refuses a suite v1 flower with kf migrate hint");
    }

    // L4 hardware-bound flower exports a clean zero-secret card
    const bound = plant({ label: "tpm-bound-agent" });
    bindFlower(bound, { provider: "mock" });
    check(throws(() => exportIdentityCard(bound, { claims: { hw: "tpm2" } }), /forbidden secret field "hw"/),
      "forbidden key 'hw' is refused even as a claim key");
    const cleanBoundCard = exportIdentityCard(bound, { claims: { binding: "tpm2" } });
    check(!Object.hasOwn(cleanBoundCard, "hw") && verifyIdentityCard(cleanBoundCard).fingerprint === identityFingerprint(bound),
      "L4 hardware-bound flower exports a valid zero-secret card without leaking hw metadata");
  }

  // -------------------------------------------------------------------------
  // 3. CLI end-to-end (`kf id export | inspect | verify`)
  // -------------------------------------------------------------------------
  section("3. CLI end-to-end (`kf id export | inspect | verify`)");
  {
    const pass = "id1-test-passphrase";
    const flowerFile = join(dir, "alice.flower");
    const cardFile = join(dir, "alice.id.json");
    const pollenFile = join(dir, "alice.pollen.json");

    let r = kf(["plant", "--label", "alice-cli", "-f", flowerFile], { env: { KEYFLOWER_PASSPHRASE: pass } });
    check(r.status === 0, "kf plant alice-cli");

    r = kf(["info", "-f", flowerFile], { env: { KEYFLOWER_PASSPHRASE: pass } });
    const fpMatch = r.stdout.match(/identity:\s+([0-9a-f ]{39})/);
    const infoFp = fpMatch ? fpMatch[1].trim() : null;
    check(!!infoFp, "kf info prints ML-DSA-87 fingerprint");

    // Export public ID card with claims and expiry
    r = kf([
      "id", "export",
      "-f", flowerFile,
      "-o", cardFile,
      "--claim", "role=mcp-hub",
      "--claim", "tenant=core",
      "--expires-days", "30",
    ], { env: { KEYFLOWER_PASSPHRASE: pass } });
    check(r.status === 0 && existsSync(cardFile), "kf id export writes card file");
    check((statSync(cardFile).mode & 0o777) === 0o644, "exported identity card is mode 0644 (public)");

    const rawCardText = readFileSync(cardFile, "utf8");
    const parsedCard = JSON.parse(rawCardText);
    check(
      parsedCard.kind === ID_CARD_KIND
      && parsedCard.label === "alice-cli"
      && parsedCard.claims?.role === "mcp-hub"
      && parsedCard.claims?.tenant === "core"
      && typeof parsedCard.expiresAt === "string"
      && !FORBIDDEN_SECRET_KEYS.some((k) => Object.hasOwn(parsedCard, k)),
      "CLI exported card matches ID1 schema with zero secret fields",
    );

    // Inspect WITHOUT passphrase
    r = kf(["id", "inspect", cardFile]);
    check(
      r.status === 0
      && r.stdout.includes(`fingerprint: ${infoFp}`)
      && r.stdout.includes("signature:   valid")
      && r.stdout.includes("status:      valid")
      && r.stdout.includes("role=mcp-hub"),
      "kf id inspect verifies and displays card without passphrase",
    );

    r = kf(["id", "inspect", cardFile, "--json"]);
    const inspJson = r.status === 0 ? JSON.parse(r.stdout) : null;
    check(inspJson?.valid === true && inspJson?.fingerprint === infoFp,
      "kf id inspect --json outputs valid machine-readable summary");

    // Verify WITHOUT passphrase (no --expect, right --expect, wrong --expect)
    r = kf(["id", "verify", cardFile]);
    check(r.status === 0 && r.stdout.includes(infoFp), "kf id verify succeeds without passphrase");

    r = kf(["id", "verify", cardFile, "--expect", infoFp, "--json"]);
    const verJson = r.status === 0 ? JSON.parse(r.stdout) : null;
    check(verJson?.valid === true && verJson?.fingerprint === infoFp,
      "kf id verify --expect <right> --json succeeds");

    r = kf(["id", "verify", cardFile, "--expect", "0000 1111 2222 3333 4444 5555 6666 7777"]);
    check(r.status === 1 && /expected/.test(r.stderr),
      "kf id verify --expect <wrong> fails closed");

    // Pipe stdout/stdin (`kf id export -o -` | `kf id verify -`)
    const piped = kf(["id", "export", "-f", flowerFile, "-o", "-"], { env: { KEYFLOWER_PASSPHRASE: pass } });
    check(piped.status === 0 && piped.stderr.includes(infoFp),
      "kf id export -o - writes JSON to stdout and fingerprint note to stderr");
    const verifyPiped = kf(["id", "verify", "-", "--expect", infoFp, "--json"], { input: piped.stdout });
    check(verifyPiped.status === 0 && JSON.parse(verifyPiped.stdout).fingerprint === infoFp,
      "kf id verify - reads and verifies piped identity card from stdin");

    // Tampered card rejected by CLI
    const tamperedFile = join(dir, "tampered.id.json");
    writeFileSync(tamperedFile, JSON.stringify({ ...parsedCard, label: "evil" }, null, 2));
    r = kf(["id", "verify", tamperedFile]);
    check(r.status === 1 && /signature is invalid/.test(r.stderr), "kf id verify rejects tampered card");
    r = kf(["id", "inspect", tamperedFile, "--json"]);
    check(r.status === 1 && JSON.parse(r.stdout).signatureValid === false,
      "kf id inspect exits 1 on tampered card with diagnostic JSON");

    // Expired card via CLI (verify fails, inspect fails, inspect --allow-expired succeeds)
    const expFlower = plant({ label: "expired-peer" });
    const pastNow = Date.now() - 60_000;
    const expCard = exportIdentityCard(expFlower, {
      now: pastNow,
      expiresAt: new Date(pastNow + 1000).toISOString(),
    });
    const expFile = join(dir, "expired.id.json");
    writeFileSync(expFile, JSON.stringify(expCard, null, 2));

    r = kf(["id", "verify", expFile]);
    check(r.status === 1 && /expired/.test(r.stderr), "kf id verify rejects expired card");
    r = kf(["id", "inspect", expFile]);
    check(r.status === 1 && /signature:\s+valid/.test(r.stdout) && /EXPIRED/.test(r.stdout),
      "kf id inspect exits 1 on expired card while printing valid signature diagnostic");
    r = kf(["id", "inspect", expFile, "--allow-expired", "--json"]);
    const expInsp = r.status === 0 ? JSON.parse(r.stdout) : null;
    check(expInsp?.signatureValid === true && expInsp?.expired === true && expInsp?.valid === false,
      "kf id inspect --allow-expired exits 0 for diagnostics on expired card");

    // Pollen grain rejected by CLI `id verify` and `id inspect`
    r = kf(["pollen", "-f", flowerFile, "-o", pollenFile], { env: { KEYFLOWER_PASSPHRASE: pass } });
    check(r.status === 0 && (statSync(pollenFile).mode & 0o777) === 0o600, "kf pollen still writes secret grain 0600");
    r = kf(["id", "verify", pollenFile]);
    check(r.status === 1 && /forbidden secret field/.test(r.stderr),
      "kf id verify refuses a secret pollen grain");
    r = kf(["id", "inspect", pollenFile]);
    check(r.status === 1 && /forbidden secret field/.test(r.stderr),
      "kf id inspect refuses a secret pollen grain");

    // Oversized file (>64 KiB) rejected by CLI before parsing
    const bigFile = join(dir, "huge.id.json");
    writeFileSync(bigFile, Buffer.alloc(ID_CARD_MAX_BYTES + 100, 0x41));
    r = kf(["id", "verify", bigFile]);
    check(r.status === 1 && /exceeds maximum size/.test(r.stderr),
      "kf id verify refuses >64 KiB file before parsing");

    // Duplicate --claim rejected
    r = kf(["id", "export", "-f", flowerFile, "--claim", "a=1", "--claim", "a=2"], { env: { KEYFLOWER_PASSPHRASE: pass } });
    check(r.status === 1 && /duplicate --claim/.test(r.stderr), "duplicate --claim key is refused");

    // L4 hardware-bound flower CLI export + verify
    const boundFile = join(dir, "bound.flower");
    const boundCardFile = join(dir, "bound.id.json");
    r = kf(["plant", "--label", "bound-cli", "--bind", "--provider", "mock", "-f", boundFile], {
      env: { KEYFLOWER_PASSPHRASE: pass },
    });
    check(r.status === 0, "kf plant --bind --provider mock succeeds");
    r = kf(["id", "export", "-f", boundFile, "-o", boundCardFile], {
      env: { KEYFLOWER_PASSPHRASE: pass },
    });
    check(r.status === 0 && existsSync(boundCardFile), "kf id export works on L4 hardware-bound flower");
    const boundParsed = JSON.parse(readFileSync(boundCardFile, "utf8"));
    check(!Object.hasOwn(boundParsed, "hw"), "L4 bound flower card contains no hw metadata");
    r = kf(["id", "verify", boundCardFile]);
    check(r.status === 0, "kf id verify succeeds on card exported from L4 bound flower");

    // Legacy v1 flower refused by CLI `kf id export`
    if (!CNSA_ONLY) {
      const v1Flower = plant({ label: "v1-legacy", suite: 1 });
      const v1File = join(dir, "v1.flower");
      writeFileSync(v1File, backup(v1Flower, pass), { mode: 0o600 });
      r = kf(["id", "export", "-f", v1File], { env: { KEYFLOWER_PASSPHRASE: pass } });
      check(r.status === 1 && /kf migrate/.test(r.stderr),
        "kf id export refuses legacy v1 flower with kf migrate error");
    }
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
if (fail) process.exit(1);
