// KEYflower E2E & unit test suite for Peer Identity & Pinning (ID1+).
//
// Run: node test/id-pinning.mjs (also under KEYFLOWER_REQUIRE_CNSA2=1)

import "../src/guard.mjs";
import { spawnSync } from "node:child_process";
import {
  mkdtempSync, readFileSync, writeFileSync, statSync, existsSync, rmSync,
} from "node:fs";
import { getFips, randomBytes } from "node:crypto";
import { Readable } from "node:stream";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  plant, pollen, backup, restore, identityFingerprint, bindFlower,
} from "../keyflower.mjs";
import {
  suite as getSuite, CURRENT, digest, canonical, signWire, kemKeypair, dhKeypair, pubToWire,
} from "../src/suite.mjs";
import {
  ID_CARD_KIND,
  ID_CARD_MAX_BYTES,
  DETACHED_SIG_KIND,
  DETACHED_SIG_MAX_BYTES,
  DEFAULT_SIGN_CONTEXT,
  TRUST_STORE_VERSION,
  TRUST_STORE_KIND,
  TRUST_STORE_MAX_BYTES,
  TRUST_SCOPES,
  FORBIDDEN_SECRET_KEYS,
  exportIdentityCard,
  verifyIdentityCard,
  inspectIdentityCard,
  validateAlias,
  validateScopes,
  validateSignContext,
  digestPayload,
  digestPayloadStream,
  signArtifactDigest,
  signArtifact,
  signArtifactStream,
  verifyArtifactDigest,
  verifyArtifact,
  verifyArtifactStream,
  createTrustStore,
  parseTrustStore,
  serializeTrustStore,
  loadTrustStore,
  saveTrustStore,
  trustPeer,
  untrustPeer,
  listTrustedPeers,
  resolveTrustedPeer,
  resolveExpectTarget,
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

async function throwsAsync(fn, pattern = null) {
  try {
    await fn();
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

  // -------------------------------------------------------------------------
  // 4. ID2 Pure API — local trust store, alias grammar, scopes, silent-TOFU
  // -------------------------------------------------------------------------
  section("4. ID2 API — trust store CRUD, alias/scope validation, hardening & silent-TOFU refusal");
  {
    const alice = plant({ label: "alice-id2" });
    const bob = plant({ label: "bob-id2" });
    const carol = plant({ label: "carol-id2" });
    const aliceFp = identityFingerprint(alice);
    const bobFp = identityFingerprint(bob);
    const baseNow = Date.parse("2026-12-06T00:00:00.000Z");

    const aliceCard = exportIdentityCard(alice, { now: baseNow, expiresInDays: 30 });
    const bobCard = exportIdentityCard(bob, { now: baseNow });
    const carolCard = exportIdentityCard(carol, { now: baseNow });

    // Alias grammar validation
    check(validateAlias("alice") === "alice", "valid simple alias accepted");
    check(validateAlias("hub-01.prod_east") === "hub-01.prod_east", "valid alias with . _ - accepted");
    for (const bad of ["", "@alice", "alice bob", "a..b", "../etc", "foo/bar", "foo\\bar", "-lead", ".lead", "a".repeat(65), "__proto__", "constructor", "prototype"]) {
      check(throws(() => validateAlias(bad), /invalid alias/), `invalid alias ${JSON.stringify(bad)} rejected`);
    }

    // Scope validation & canonical ordering
    const defScopes = validateScopes(undefined);
    check(JSON.stringify(defScopes) === JSON.stringify([...TRUST_SCOPES]),
      "omitted scopes default to all four canonical scopes");
    const ordered = validateScopes(["auth", "sign", "pollen", "sign"]);
    check(JSON.stringify(ordered) === JSON.stringify(["pollen", "sign", "auth"]),
      "validateScopes deduplicates and sorts into canonical order");
    check(throws(() => validateScopes([]), /non-empty/), "empty scopes array rejected");
    check(throws(() => validateScopes(["admin"]), /unknown trust scope/), "unknown trust scope rejected");

    // Empty store + trustPeer + inherit card expiry + note
    const empty = createTrustStore();
    check(empty.v === TRUST_STORE_VERSION && empty.kind === TRUST_STORE_KIND, "createTrustStore produces v1 schema");

    const t1 = trustPeer(empty, "alice", aliceCard, {
      scopes: ["pollen", "sign"],
      note: "verified in person",
      expectFingerprint: aliceFp,
      now: baseNow,
    });
    check(t1.action === "added" && t1.entry.fingerprint === aliceFp && t1.entry.expiresAt === aliceCard.expiresAt,
      "trustPeer pins verified card and inherits card expiresAt");
    check(JSON.stringify(t1.entry.scopes) === JSON.stringify(["pollen", "sign"]) && t1.entry.note === "verified in person",
      "trustPeer records normalized scopes and note");

    // Silent-TOFU refusal: different key under same alias refused without force
    check(
      throws(() => trustPeer(t1.store, "alice", bobCard, { now: baseNow }), /already pinned.*refusing silent overwrite/),
      "trustPeer refuses silent overwrite of existing alias with different fingerprint",
    );
    // Same key update (changing scopes/note) succeeds without force
    const tSame = trustPeer(t1.store, "alice", aliceCard, {
      scopes: ["pollen", "tunnel", "sign"],
      note: "expanded scopes",
      now: baseNow + 1000,
    });
    check(tSame.action === "updated" && tSame.entry.scopes.includes("tunnel") && tSame.entry.note === "expanded scopes",
      "trustPeer updates scopes/note for the same identity key without --force");
    // Explicit force replaces key and reports previousFingerprint
    const tForce = trustPeer(t1.store, "alice", bobCard, { force: true, now: baseNow + 2000 });
    check(tForce.action === "replaced" && tForce.previousFingerprint === aliceFp && tForce.entry.fingerprint === bobFp,
      "trustPeer with force:true replaces alias key and reports previousFingerprint");

    // Reject pollen grain, tampered card, expired card, wrong expectFingerprint
    check(throws(() => trustPeer(empty, "leak", pollen(alice), { now: baseNow }), /forbidden secret field/),
      "trustPeer refuses secret pollen grain");
    check(throws(() => trustPeer(empty, "bad", { ...aliceCard, label: "tampered" }, { now: baseNow }), /signature is invalid/),
      "trustPeer refuses tampered identity card");
    check(throws(() => trustPeer(empty, "exp", aliceCard, { now: baseNow + 31 * 86_400_000 }), /expired at/),
      "trustPeer refuses expired identity card");
    check(throws(() => trustPeer(empty, "wrongfp", aliceCard, { expectFingerprint: bobFp, now: baseNow }), /expected/),
      "trustPeer refuses mismatched out-of-band expectFingerprint");

    // Add second peer, serialize, save atomically 0600, reload
    const t2 = trustPeer(t1.store, "bob", bobCard, { scopes: ["tunnel"], expiresInDays: 1, now: baseNow });
    const t3 = trustPeer(t2.store, "carol", carolCard, { scopes: ["auth"], now: baseNow });
    const storePath = join(dir, "api-trusted.json");
    check(Object.keys(loadTrustStore(storePath).peers).length === 0,
      "loadTrustStore returns empty store when file does not exist yet");
    saveTrustStore(storePath, t3.store);
    check((statSync(storePath).mode & 0o777) === 0o600, "saveTrustStore writes trusted.json with mode 0600");
    const reloaded = loadTrustStore(storePath);
    check(Object.keys(reloaded.peers).join(",") === "alice,bob,carol",
      "saveTrustStore -> loadTrustStore round-trips peers in sorted order");

    // Listing & scope/expiry filtering
    const tunnelOnly = listTrustedPeers(reloaded, { scope: "tunnel", now: baseNow });
    check(tunnelOnly.length === 1 && tunnelOnly[0].alias === "bob",
      "listTrustedPeers filters by canonical scope");
    const afterBobExp = baseNow + 2 * 86_400_000;
    const allAfter = listTrustedPeers(reloaded, { now: afterBobExp });
    check(allAfter.find((p) => p.alias === "bob")?.expired === true && allAfter.find((p) => p.alias === "alice")?.expired === false,
      "listTrustedPeers flags expired entries accurately");
    const activeOnly = listTrustedPeers(reloaded, { includeExpired: false, now: afterBobExp });
    check(!activeOnly.some((p) => p.alias === "bob") && activeOnly.length === 2,
      "listTrustedPeers({ includeExpired: false }) excludes expired entries");

    // untrustPeer
    const u1 = untrustPeer(reloaded, "carol");
    check(!Object.hasOwn(u1.store.peers, "carol") && u1.removed.fingerprint === identityFingerprint(carol),
      "untrustPeer removes peer and returns removed entry");
    check(throws(() => untrustPeer(u1.store, "missing"), /unknown trusted alias/),
      "untrustPeer fails closed on unknown alias");

    // resolveTrustedPeer & resolveExpectTarget (scope, expiry, revocation hook, raw fp)
    const rPol = resolveExpectTarget("@alice", { scope: "pollen", trustStore: reloaded, now: baseNow });
    check(rPol.source === "alias" && rPol.alias === "alice" && rPol.fingerprint === aliceFp && rPol.identity === alice.identity.pub,
      "resolveExpectTarget resolves @alice for allowed scope 'pollen'");
    check(throws(() => resolveExpectTarget("@alice", { scope: "tunnel", trustStore: reloaded, now: baseNow }), /does not allow scope "tunnel"/),
      "resolveExpectTarget fails closed when alias lacks required scope");
    check(throws(() => resolveExpectTarget("@bob", { scope: "tunnel", trustStore: reloaded, now: afterBobExp }), /expired at/),
      "resolveExpectTarget fails closed on expired alias");
    check(throws(() => resolveExpectTarget("@nobody", { scope: "pollen", trustStore: reloaded, now: baseNow }), /unknown trusted alias/),
      "resolveExpectTarget fails closed on unknown alias");
    check(throws(() => resolveExpectTarget("@alice", { scope: "pollen", trustStore: reloaded, now: baseNow, isRevoked: () => true }), /is revoked/),
      "resolveExpectTarget fails closed when isRevoked hook flags alias fingerprint");

    const rRaw = resolveExpectTarget(aliceFp.replace(/\s+/g, "").toUpperCase(), { scope: "tunnel" });
    check(rRaw.source === "fingerprint" && rRaw.fingerprint === aliceFp,
      "resolveExpectTarget normalizes compact uppercase raw fingerprint");
    check(throws(() => resolveExpectTarget("alice", { scope: "pollen", trustStore: reloaded }), /invalid identity fingerprint/),
      "resolveExpectTarget refuses bare alias without leading @");
    check(throws(() => resolveExpectTarget(aliceFp, { isRevoked: () => true }), /is revoked/),
      "resolveExpectTarget fails closed when raw fingerprint is revoked");

    // Store hardening: tampered fingerprint, substituted key algorithm, forbidden secret, proto pollution, >2 MiB
    const badFpStore = structuredClone(reloaded);
    badFpStore.peers.alice.fingerprint = bobFp;
    check(throws(() => parseTrustStore(badFpStore), /does not match its identity key/),
      "parseTrustStore rejects entry whose fingerprint diverges from identity key");

    const s = getSuite(CURRENT);
    const badAlgStore = structuredClone(reloaded);
    badAlgStore.peers.alice.identity = pubToWire(kemKeypair(s).publicKey);
    check(throws(() => parseTrustStore(badAlgStore), /incompatible with suite/),
      "parseTrustStore rejects ML-KEM public key substituted into trusted peer");

    const secretStore = structuredClone(reloaded);
    secretStore.peers.alice.rootKey = "deadbeef";
    check(throws(() => parseTrustStore(secretStore), /forbidden secret field/),
      "parseTrustStore rejects forbidden secret fields");

    const protoStoreJson = `{"v":1,"kind":"${TRUST_STORE_KIND}","peers":{"__proto__":{"polluted":true}}}`;
    check(throws(() => parseTrustStore(protoStoreJson), /forbidden property "__proto__"/),
      "parseTrustStore rejects __proto__ key in JSON");

    check(throws(() => parseTrustStore(Buffer.alloc(TRUST_STORE_MAX_BYTES + 1, 0x20)), /exceeds maximum size/),
      "parseTrustStore rejects >2 MiB input before JSON.parse");

    const oversizedStorePath = join(dir, "huge-trusted.json");
    writeFileSync(oversizedStorePath, Buffer.alloc(TRUST_STORE_MAX_BYTES + 16, 0x20));
    check(throws(() => loadTrustStore(oversizedStorePath), /exceeds maximum size/),
      "loadTrustStore rejects >2 MiB file before reading");
    check(throws(() => resolveTrustedPeer(reloaded, "@alice", { scope: "bogus" }), /unknown trust scope/),
      "resolveTrustedPeer rejects unknown scope name");
  }

  // -------------------------------------------------------------------------
  // 5. ID2 CLI E2E — `kf id trust|list|untrust` & `--expect @alias` across CLI
  // -------------------------------------------------------------------------
  section("5. ID2 CLI E2E — trust store commands, silent-TOFU & @alias scope enforcement");
  {
    const pass = "id2-cli-passphrase";
    const kfHome = join(dir, "kf-home");
    const customStore = join(dir, "custom-trusted.json");

    const aliceF = join(dir, "id2-alice.flower");
    const bobF = join(dir, "id2-bob.flower");
    const carolF = join(dir, "id2-carol.flower");
    const aliceCardF = join(dir, "id2-alice.id.json");
    const bobCardF = join(dir, "id2-bob.id.json");
    const carolCardF = join(dir, "id2-carol.id.json");
    const alicePollenF = join(dir, "id2-alice.pollen.json");
    const bobPollenF = join(dir, "id2-bob.pollen.json");
    const carolPollenF = join(dir, "id2-carol.pollen.json");

    const envHome = { KEYFLOWER_PASSPHRASE: pass, KEYFLOWER_HOME: kfHome };

    check(kf(["plant", "--label", "alice2", "-f", aliceF], { env: envHome }).status === 0, "plant alice2");
    check(kf(["plant", "--label", "bob2", "-f", bobF], { env: envHome }).status === 0, "plant bob2");
    check(kf(["plant", "--label", "carol2", "-f", carolF], { env: envHome }).status === 0, "plant carol2");

    check(kf(["id", "export", "-f", aliceF, "-o", aliceCardF], { env: envHome }).status === 0, "export alice2 card");
    check(kf(["id", "export", "-f", bobF, "-o", bobCardF], { env: envHome }).status === 0, "export bob2 card");
    check(kf(["id", "export", "-f", carolF, "-o", carolCardF], { env: envHome }).status === 0, "export carol2 card");

    const aliceFp = JSON.parse(kf(["id", "verify", aliceCardF, "--json"]).stdout).fingerprint;
    const bobFp = JSON.parse(kf(["id", "verify", bobCardF, "--json"]).stdout).fingerprint;
    const carolFp = JSON.parse(kf(["id", "verify", carolCardF, "--json"]).stdout).fingerprint;

    // Empty `kf id list` on fresh KEYFLOWER_HOME
    let r = kf(["id", "list", "--json"], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 0 && JSON.stringify(JSON.parse(r.stdout)) === "[]",
      "kf id list --json returns [] when trusted.json does not exist yet");

    // Trust bob with limited scope (`sign` only) in default KEYFLOWER_HOME/trusted.json
    r = kf([
      "id", "trust", "bob", bobCardF,
      "--scopes", "sign",
      "--note", "release signer",
      "--expect", bobFp,
      "--json",
    ], { env: { KEYFLOWER_HOME: kfHome } });
    const trustRes = r.status === 0 ? JSON.parse(r.stdout) : null;
    const defaultStorePath = join(kfHome, "trusted.json");
    check(r.status === 0 && trustRes?.action === "added" && trustRes?.peer?.fingerprint === bobFp,
      "kf id trust pins bob with --scopes sign and --expect confirmation");
    check((statSync(defaultStorePath).mode & 0o777) === 0o600,
      "default <KEYFLOWER_HOME>/trusted.json is created with mode 0600");

    // Silent-TOFU refusal via CLI: trying to overwrite @bob with carol's card fails without --force
    r = kf(["id", "trust", "bob", carolCardF], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 1 && /already pinned.*refusing silent overwrite/.test(r.stderr),
      "kf id trust refuses silent overwrite of @bob with a different key");

    // Pin from stdin (`-`) into custom --trust-store
    r = kf(["id", "trust", "carol", "-", "--scopes", "pollen,tunnel", "--trust-store", customStore], {
      input: readFileSync(carolCardF, "utf8"),
    });
    check(r.status === 0 && (statSync(customStore).mode & 0o777) === 0o600,
      "kf id trust accepts stdin (-) and writes custom --trust-store 0600");

    // Verify `kf id list` and `--scope` filter
    r = kf(["id", "list", "--scope", "sign", "--json"], { env: { KEYFLOWER_HOME: kfHome } });
    const signPeers = r.status === 0 ? JSON.parse(r.stdout) : [];
    check(signPeers.length === 1 && signPeers[0].alias === "bob",
      "kf id list --scope sign returns @bob");
    r = kf(["id", "list", "--scope", "pollen", "--json"], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 0 && JSON.parse(r.stdout).length === 0,
      "kf id list --scope pollen excludes sign-only @bob");

    // 5a. `kf id verify --expect @alias` (requires scope `sign`)
    r = kf(["id", "verify", bobCardF, "--expect", "@bob", "--json"], { env: { KEYFLOWER_HOME: kfHome } });
    const verAlias = r.status === 0 ? JSON.parse(r.stdout) : null;
    check(r.status === 0 && verAlias?.valid === true && verAlias?.pinnedAlias === "bob",
      "kf id verify --expect @bob succeeds when @bob has scope 'sign'");

    // Substitution: carol's valid card presented against --expect @bob fails
    r = kf(["id", "verify", carolCardF, "--expect", "@bob"], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 1 && /expected/.test(r.stderr),
      "kf id verify --expect @bob rejects carol's card (substitution blocked)");

    // Scope enforcement: @carol in customStore has pollen,tunnel (NOT sign)
    r = kf(["id", "verify", carolCardF, "--expect", "@carol", "--trust-store", customStore]);
    check(r.status === 1 && /does not allow scope "sign"/.test(r.stderr),
      "kf id verify --expect @carol fails closed when @carol lacks scope 'sign'");

    // 5b. `kf pollinate --expect @alias` (requires scope `pollen`)
    check(kf(["pollen", "-f", aliceF, "-o", alicePollenF], { env: envHome }).status === 0, "export alice2 pollen");
    check(kf(["pollen", "-f", bobF, "-o", bobPollenF], { env: envHome }).status === 0, "export bob2 pollen");
    check(kf(["pollen", "-f", carolF, "-o", carolPollenF], { env: envHome }).status === 0, "export carol2 pollen");

    // Refused: @bob only has `sign`, not `pollen`
    r = kf(["pollinate", "-f", aliceF, "--own", alicePollenF, "--peer", bobPollenF, "--expect", "@bob"], { env: envHome });
    check(r.status === 1 && /does not allow scope "pollen"/.test(r.stderr),
      "kf pollinate --expect @bob fails closed when @bob lacks scope 'pollen'");

    // Expand @bob to pollen,sign (same key -> allowed without --force)
    r = kf(["id", "trust", "bob", bobCardF, "--scopes", "pollen,sign"], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 0 && /updated trusted peer @bob/.test(r.stdout),
      "kf id trust updates @bob scopes for the same key without --force");

    // Refused: substitution — carol's pollen against --expect @bob
    r = kf(["pollinate", "-f", aliceF, "--own", alicePollenF, "--peer", carolPollenF, "--expect", "@bob"], { env: envHome });
    check(r.status === 1 && /does not match pinned alias "@bob"/.test(r.stderr),
      "kf pollinate --expect @bob blocks substituted carol pollen");

    // Succeeded: bob's pollen with @bob (scope `pollen`)
    r = kf(["pollinate", "-f", aliceF, "--own", alicePollenF, "--peer", bobPollenF, "--expect", "@bob"], { env: envHome });
    check(r.status === 0, "kf pollinate --expect @bob succeeds with scope 'pollen'");

    // Pin alice in default store (pollen,tunnel) so Bob can pollinate and chat with @alice
    r = kf(["id", "trust", "alice", aliceCardF, "--scopes", "pollen,tunnel"], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 0, "kf id trust pins @alice with scopes pollen,tunnel");
    r = kf(["pollinate", "-f", bobF, "--own", bobPollenF, "--peer", alicePollenF, "--expect", "@alice"], { env: envHome });
    check(r.status === 0, "bob pollinates with alice using --expect @alice");

    // 5c. `kf chat start --expect @alias` (requires scope `tunnel`)
    const bobChatSess = join(dir, "id2-bob.session");
    const aliceChatSess = join(dir, "id2-alice.session");
    const bobInvite = join(dir, "id2-bob.invite.json");
    check(kf(["chat", "start", "--role", "responder", "-f", bobF, "-s", bobChatSess, "--invite", bobInvite], { env: envHome }).status === 0,
      "bob creates signed chat invite");

    // Refused: @bob only has pollen,sign (NO tunnel) -> must fail before writing session
    r = kf(["chat", "start", "--role", "initiator", "-f", aliceF, "-s", aliceChatSess, "--invite", bobInvite, "--expect", "@bob"], { env: envHome });
    check(r.status === 1 && /does not allow scope "tunnel"/.test(r.stderr) && !existsSync(aliceChatSess),
      "kf chat start --expect @bob fails closed without 'tunnel' scope (no session written)");

    // Refused: @alice has tunnel, but invite is signed by Bob -> substitution blocked
    r = kf(["chat", "start", "--role", "initiator", "-f", aliceF, "-s", aliceChatSess, "--invite", bobInvite, "--expect", "@alice"], { env: envHome });
    check(r.status === 1 && /expected/.test(r.stderr) && !existsSync(aliceChatSess),
      "kf chat start --expect @alice blocks Bob's invite (substitution blocked)");

    // Grant tunnel scope to @bob and succeed
    check(kf(["id", "trust", "bob", bobCardF, "--scopes", "pollen,tunnel,sign"], { env: { KEYFLOWER_HOME: kfHome } }).status === 0,
      "expand @bob scopes to include tunnel");
    r = kf(["chat", "start", "--role", "initiator", "-f", aliceF, "-s", aliceChatSess, "--invite", bobInvite, "--expect", "@bob"], { env: envHome });
    check(r.status === 0 && existsSync(aliceChatSess),
      "kf chat start --expect @bob succeeds when @bob has scope 'tunnel'");

    // 5d. `kf live --peer ... --expect @alias` (requires scope `tunnel`)
    const inbox = join(dir, "live-in");
    const outbox = join(dir, "live-out");
    const aliceMigPollen = join(dir, "id2-alice-mig.pollen.json");
    const aliceMigPrekey = join(dir, "id2-alice-mig.prekey");
    const bobMigPollen = join(dir, "id2-bob-mig.pollen.json");
    const bobMigPrekey = join(dir, "id2-bob-mig.prekey");
    check(kf(["live", "prekey", "-f", aliceF, "-o", aliceMigPrekey, "--pollen", aliceMigPollen], { env: envHome }).status === 0,
      "alice mints living prekey + signed pollen");
    check(kf(["live", "prekey", "-f", bobF, "-o", bobMigPrekey, "--pollen", bobMigPollen], { env: envHome }).status === 0,
      "bob mints living prekey + signed pollen");

    // Pin a pollen-only alias for bob and verify `kf live` refuses it (needs `tunnel`)
    check(kf(["id", "trust", "bob-pollen-only", bobCardF, "--scopes", "pollen"], { env: { KEYFLOWER_HOME: kfHome } }).status === 0,
      "pin @bob-pollen-only with scope pollen only");
    r = kf([
      "live", "-f", aliceF, "--peer", bobMigPollen, "--prekey", aliceMigPrekey, "--inbox", inbox, "--outbox", outbox,
      "--expect", "@bob-pollen-only", "--ticks", "1", "--interval", "20",
    ], { env: envHome });
    check(r.status === 1 && /does not allow scope "tunnel"/.test(r.stderr),
      "kf live --expect @bob-pollen-only fails closed without 'tunnel' scope");

    // Substitution: bob's pollen presented against --expect @alice fails
    r = kf([
      "live", "-f", aliceF, "--peer", bobMigPollen, "--prekey", aliceMigPrekey, "--inbox", inbox, "--outbox", outbox,
      "--expect", "@alice", "--ticks", "1", "--interval", "20",
    ], { env: envHome });
    check(r.status === 1 && /expected/.test(r.stderr),
      "kf live --expect @alice blocks Bob's migration pollen (substitution blocked)");

    // Positive: `kf live --expect @bob` succeeds with `tunnel` scope and reports pinned=true
    r = kf([
      "live", "-f", aliceF, "--peer", bobMigPollen, "--prekey", aliceMigPrekey, "--inbox", inbox, "--outbox", outbox,
      "--expect", "@bob", "--ticks", "1", "--interval", "20", "--json",
    ], { env: envHome });
    const liveStartEvent = r.status === 0
      ? r.stdout.trim().split("\n").map((line) => JSON.parse(line)).find((e) => e.event === "start")
      : null;
    check(r.status === 0 && liveStartEvent?.migration?.pinned === true && liveStartEvent?.migration?.peer === bobFp,
      "kf live --expect @bob succeeds with scope 'tunnel' and pins peer fingerprint");

    // 5e. `kf tunnel connect` & `kf mcp serve` (requires scope `tunnel`)
    r = kf([
      "tunnel", "connect", "--connect", `unix://${join(dir, "nonexistent.sock")}`,
      "-f", aliceF, "-s", join(dir, "tun.session"), "--invite", bobInvite,
      "--expect", "@bob-pollen-only",
    ], { env: envHome });
    check(r.status === 1 && /does not allow scope "tunnel"/.test(r.stderr),
      "kf tunnel connect --expect @bob-pollen-only fails closed without 'tunnel' scope");

    const dummyPolicy = join(dir, "policy.json");
    writeFileSync(dummyPolicy, JSON.stringify({ peers: { [bobFp]: { methods: ["tools/list"] } } }));
    r = kf([
      "mcp", "serve", "--listen", `unix://${join(dir, "mcp.sock")}`,
      "-f", aliceF, "-s", join(dir, "mcp.session"),
      "--policy", dummyPolicy, "--expect", "@bob-pollen-only", "--", process.execPath, "-e", "",
    ], { env: envHome });
    check(r.status === 1 && /does not allow scope "tunnel"/.test(r.stderr),
      "kf mcp serve --policy --expect @bob-pollen-only fails closed without 'tunnel' scope");

    // 5f. `kf garden link --peer ... --expect @alias` (requires scope `pollen`)
    const gDir = join(dir, "id2-garden");
    check(kf(["garden", "init", "-d", gDir, "--name", "id2g"], { env: envHome }).status === 0, "init garden for ID2 link test");
    check(kf(["garden", "plant", "alpha", "-d", gDir], { env: envHome }).status === 0, "plant garden plot alpha");
    // Pin sign-only alias for bob and verify garden link refuses it (needs `pollen`)
    check(kf(["id", "trust", "bob-sign-only", bobCardF, "--scopes", "sign"], { env: { KEYFLOWER_HOME: kfHome } }).status === 0,
      "pin @bob-sign-only with scope sign only");
    r = kf([
      "garden", "link", "-d", gDir, "--plot", "alpha", "--peer", bobMigPollen, "--peer-name", "bob-ext",
      "--inbox", join(dir, "g-in"), "--outbox", join(dir, "g-out"), "--expect", "@bob-sign-only",
    ], { env: envHome });
    check(r.status === 1 && /does not allow scope "pollen"/.test(r.stderr),
      "kf garden link --expect @bob-sign-only fails closed without 'pollen' scope");
    r = kf([
      "garden", "link", "-d", gDir, "--plot", "alpha", "--peer", bobMigPollen, "--peer-name", "bob-ext",
      "--inbox", join(dir, "g-in"), "--outbox", join(dir, "g-out"), "--expect", "@bob",
    ], { env: envHome });
    check(r.status === 0 && r.stdout.includes(bobFp),
      "kf garden link --expect @bob succeeds with scope 'pollen'");

    // 5g. Expired trust store entry rejected via CLI `--expect @alias`
    const expStorePath = join(dir, "expired-trusted.json");
    const pastAdded = "2020-01-01T00:00:00.000Z";
    const pastExp = "2020-01-02T00:00:00.000Z";
    const expStore = {
      v: 1,
      kind: TRUST_STORE_KIND,
      peers: {
        expiredbob: {
          suite: CURRENT,
          identity: JSON.parse(readFileSync(bobCardF, "utf8")).identity,
          fingerprint: bobFp,
          scopes: [...TRUST_SCOPES],
          addedAt: pastAdded,
          expiresAt: pastExp,
        },
      },
    };
    saveTrustStore(expStorePath, expStore);
    r = kf(["id", "verify", bobCardF, "--expect", "@expiredbob", "--trust-store", expStorePath]);
    check(r.status === 1 && /expired at/.test(r.stderr),
      "kf id verify --expect @expiredbob fails closed on expired trust pin");
    r = kf(["id", "list", "--trust-store", expStorePath]);
    check(r.status === 0 && /\[EXPIRED\]/.test(r.stdout),
      "kf id list displays [EXPIRED] marker for expired trust pins");

    // 5h. `--force` overwrite & `kf id untrust`
    r = kf(["id", "trust", "bob", carolCardF, "--force", "--json"], { env: { KEYFLOWER_HOME: kfHome } });
    const forcedRes = r.status === 0 ? JSON.parse(r.stdout) : null;
    check(r.status === 0 && forcedRes?.action === "replaced" && forcedRes?.peer?.fingerprint === carolFp,
      "kf id trust --force explicitly replaces @bob with carol's key");

    r = kf(["id", "untrust", "bob", "--json"], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 0 && JSON.parse(r.stdout).removed === true,
      "kf id untrust removes @bob from trust store");
    r = kf(["id", "verify", carolCardF, "--expect", "@bob"], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 1 && /unknown trusted alias "@bob"/.test(r.stderr),
      "removed alias @bob immediately fails closed on subsequent --expect @bob");
    r = kf(["id", "untrust", "bob"], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 1 && /unknown trusted alias/.test(r.stderr),
      "kf id untrust fails closed when alias does not exist");

    // 5i. Reject invalid inputs on `kf id trust`
    r = kf(["id", "trust", "@bob", bobCardF], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 1 && /invalid alias/.test(r.stderr),
      "kf id trust rejects @-prefixed alias name");
    r = kf(["id", "trust", "leak", bobPollenF], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 1 && /forbidden secret field/.test(r.stderr),
      "kf id trust refuses secret pollen grain");
    r = kf(["id", "trust", "badref", bobCardF, "--expect", "@alice"], { env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 1 && /raw 32-hex fingerprint/.test(r.stderr),
      "kf id trust --expect refuses @alias (requires raw out-of-band fingerprint)");

    // Tampered trusted.json on disk (fingerprint altered vs identity) fails closed via CLI
    const tamperedStorePath = join(dir, "tampered-trusted.json");
    const tamperedObj = JSON.parse(readFileSync(customStore, "utf8"));
    tamperedObj.peers.carol.fingerprint = aliceFp;
    writeFileSync(tamperedStorePath, JSON.stringify(tamperedObj, null, 2), { mode: 0o600 });
    r = kf(["id", "list", "--trust-store", tamperedStorePath]);
    check(r.status === 1 && /does not match its identity key/.test(r.stderr),
      "kf id list fails closed on tampered trusted.json");
  }

  // -------------------------------------------------------------------------
  // 6. ID3 Pure API — Detached Artifact Signatures (`*.kfsig`)
  // -------------------------------------------------------------------------
  section("6. ID3 API — detached artifact signatures, context binding, streams, tamper & L4");
  {
    const s = getSuite(CURRENT);
    const alice = plant({ label: "alice-signer" });
    const bob = plant({ label: "bob-signer" });
    const aliceFp = identityFingerprint(alice);
    const bobFp = identityFingerprint(bob);
    const baseNow = Date.parse("2026-12-06T07:30:00.000Z");

    // 6a. Basic UTF-8 string, empty buffer, binary buffer, and offset Uint8Array
    const textPayload = "deploy: mcp-hub v2.1.0\n";
    const sigDoc = signArtifact(alice, textPayload, { now: baseNow });
    const sigJson = JSON.stringify(sigDoc);
    const expectedDigest = digest(s, Buffer.from(textPayload, "utf8")).toString("hex");

    check(sigDoc.v === CURRENT, "detached signature uses suite v2");
    check(sigDoc.kind === DETACHED_SIG_KIND, `detached signature kind is ${DETACHED_SIG_KIND}`);
    check(sigDoc.context === DEFAULT_SIGN_CONTEXT, `default sign context is "${DEFAULT_SIGN_CONTEXT}"`);
    check(sigDoc.digest === expectedDigest && sigDoc.digest.length === 96,
      "detached signature carries exact 96-hex SHA-384 digest of payload");
    check(sigDoc.identity === alice.identity.pub, "detached signature carries ML-DSA-87 SPKI public key");
    check(sigDoc.signedAt === "2026-12-06T07:30:00.000Z", "detached signature carries strict UTC ISO-8601 signedAt");
    check(!Object.hasOwn(sigDoc, "fingerprint"), "detached signature omits redundant fingerprint field");
    check(!FORBIDDEN_SECRET_KEYS.some((k) => Object.hasOwn(sigDoc, k)),
      "detached signature contains zero forbidden secret keys");
    check(!sigJson.includes(alice.identity.priv) && !sigJson.includes(alice.rootKey.toString("hex")),
      "detached signature leaks no private key or rootKey");

    const vRes = verifyArtifact(sigDoc, textPayload);
    check(vRes.valid === true && vRes.suite === CURRENT && vRes.context === "file"
      && vRes.digest === expectedDigest && vRes.fingerprint === aliceFp,
      "verifyArtifact accepts valid signature and recomputes canonical fingerprint");

    // Empty payload (0 bytes)
    const emptySig = signArtifact(alice, Buffer.alloc(0), { now: baseNow });
    check(verifyArtifact(emptySig, Buffer.alloc(0)).valid === true
      && verifyArtifact(emptySig, "").valid === true,
      "empty 0-byte payload signs and verifies cleanly");

    // Binary payload with all 256 byte values + random bytes, and Uint8Array slice with byteOffset > 0
    const allBytes = Buffer.alloc(256);
    for (let i = 0; i < 256; i++) allBytes[i] = i;
    const binPayload = Buffer.concat([allBytes, randomBytes(8192)]);
    const binSig = signArtifact(alice, binPayload, { context: "binary-blob", now: baseNow });
    check(verifyArtifact(binSig, binPayload, { expectedContext: "binary-blob" }).valid === true,
      "binary payload with all byte values (0x00..0xFF) signs and verifies cleanly");
    const padded = Buffer.concat([Buffer.from([0xaa, 0xbb, 0xcc]), binPayload, Buffer.from([0xdd])]);
    const slicedView = new Uint8Array(padded.buffer, padded.byteOffset + 3, binPayload.length);
    check(verifyArtifact(binSig, slicedView, { expectedContext: "binary-blob" }).valid === true,
      "Uint8Array view with non-zero byteOffset verifies byte-identically");

    // Non-Buffer/Uint8Array/string payloads rejected
    check(throws(() => signArtifact(alice, 12345), /Buffer, Uint8Array, or string/),
      "signArtifact rejects numeric payload (no silent coercion)");
    check(throws(() => signArtifact(alice, { raw: true }), /Buffer, Uint8Array, or string/),
      "signArtifact rejects plain object payload");
    check(throws(() => verifyArtifact(sigDoc, null), /Buffer, Uint8Array, or string/),
      "verifyArtifact rejects null payload");

    // 6b. Streaming API (`signArtifactStream` / `verifyArtifactStream`) & cross-compat
    const chunks = [binPayload.subarray(0, 100), binPayload.subarray(100, 3000), binPayload.subarray(3000)];
    const streamSig = await signArtifactStream(alice, Readable.from(chunks), {
      context: "binary-blob",
      now: baseNow,
    });
    check(streamSig.digest === binSig.digest, "streaming hash digest is byte-identical to buffered digest");
    const streamVer = await verifyArtifactStream(streamSig, Readable.from(chunks), {
      expectedContext: "binary-blob",
      expectFingerprint: aliceFp,
      expectIdentity: alice.identity.pub,
    });
    check(streamVer.valid === true && streamVer.fingerprint === aliceFp,
      "verifyArtifactStream verifies multi-chunk binary stream with full pinning");
    check(verifyArtifact(streamSig, binPayload, { expectedContext: "binary-blob" }).valid === true,
      "stream-signed artifact verifies with buffered verifyArtifact");
    check((await verifyArtifactStream(binSig, Readable.from(chunks), { expectedContext: "binary-blob" })).valid === true,
      "buffer-signed artifact verifies with streaming verifyArtifactStream");
    const emptyStreamSig = await signArtifactStream(alice, Readable.from([]), { now: baseNow });
    check((await verifyArtifactStream(emptyStreamSig, Readable.from([]))).valid === true,
      "empty stream signs and verifies cleanly");
    check(await throwsAsync(() => signArtifactStream(alice, "not-a-stream"), /must be an async iterable|chunks/),
      "signArtifactStream rejects non-binary/invalid stream cleanly");
    check(await throwsAsync(() => verifyArtifactStream(sigDoc, 42), /async iterable/),
      "verifyArtifactStream rejects non-iterable stream");
    check(await throwsAsync(
      () => digestPayloadStream(s, Readable.from([123], { objectMode: true })),
      /Buffer, Uint8Array, or string/,
    ), "digestPayloadStream rejects non-binary/string stream chunks");

    // Direct digest API
    const directDigest = digestPayload(s, textPayload);
    const directSig = signArtifactDigest(alice, directDigest, { context: "deploy-manifest", now: baseNow });
    check(verifyArtifactDigest(directSig, directDigest, { expectedContext: "deploy-manifest" }).valid === true,
      "signArtifactDigest / verifyArtifactDigest round-trip succeeds");
    check(throws(() => signArtifactDigest(alice, directDigest.toUpperCase()), /lowercase hex/),
      "signArtifactDigest rejects uppercase hex digest");
    check(throws(() => signArtifactDigest(alice, "a".repeat(64)), /96 lowercase hex/),
      "signArtifactDigest rejects wrong-length digest (64-hex SHA-256)");

    // 6c. Mandatory context binding & validation
    const ctxSig = signArtifact(alice, textPayload, { context: "mcp-config", now: baseNow });
    check(verifyArtifact(ctxSig, textPayload, { expectedContext: "mcp-config" }).valid === true,
      "custom context verifies when expectedContext matches");
    check(throws(() => verifyArtifact(ctxSig, textPayload), /context is "mcp-config", expected "file"/),
      "verifyArtifact rejects signature when context mismatches default 'file'");
    check(throws(() => verifyArtifact(ctxSig, textPayload, { expectedContext: "deploy-manifest" }), /expected "deploy-manifest"/),
      "verifyArtifact rejects cross-context substitution");
    for (const badCtx of ["", "   ", "a".repeat(129), "bad\nctx", "bad\x00ctx", "caf\u00e9", null, 123]) {
      check(throws(() => validateSignContext(badCtx), /printable ASCII/),
        `validateSignContext rejects invalid context ${JSON.stringify(badCtx)}`);
    }
    check(throws(() => verifyArtifact(ctxSig, textPayload, { expectedContext: "" }), /printable ASCII/),
      "verifyArtifact rejects empty expectedContext");

    // 6d. Payload bit-flip, truncation, append & signature tampering
    const flipped = Buffer.from(binPayload);
    flipped[4096] ^= 0x01;
    check(throws(() => verifyArtifact(binSig, flipped, { expectedContext: "binary-blob" }), /payload digest does not match/),
      "1-bit flip in binary payload is rejected");
    check(throws(() => verifyArtifact(binSig, binPayload.subarray(0, binPayload.length - 1), { expectedContext: "binary-blob" }), /payload digest does not match/),
      "1-byte truncated payload is rejected");
    check(throws(() => verifyArtifact(binSig, Buffer.concat([binPayload, Buffer.from([0])]), { expectedContext: "binary-blob" }), /payload digest does not match/),
      "1-byte extended payload is rejected");
    check(await throwsAsync(
      () => verifyArtifactStream(binSig, Readable.from([flipped]), { expectedContext: "binary-blob" }),
      /payload digest does not match/,
    ), "1-bit flip in streamed payload is rejected");

    check(throws(() => verifyArtifact({ ...ctxSig, context: "file" }, textPayload), /signature is invalid/),
      "tampered context field in .kfsig fails signature check");
    check(throws(() => verifyArtifact({ ...ctxSig, digest: digestPayload(s, "other") }, "other", { expectedContext: "mcp-config" }), /signature is invalid/),
      "tampered digest field in .kfsig fails signature check");
    check(throws(() => verifyArtifact({ ...ctxSig, signedAt: "2026-12-07T00:00:00.000Z" }, textPayload, { expectedContext: "mcp-config" }), /signature is invalid/),
      "tampered signedAt field in .kfsig fails signature check");
    check(throws(() => verifyArtifact({ ...ctxSig, extra: "unauthenticated" }, textPayload, { expectedContext: "mcp-config" }), /signature is invalid/),
      "unauthenticated extra field appended to .kfsig is rejected");
    const flippedSigBuf = Buffer.from(ctxSig.sig, "base64");
    flippedSigBuf[0] ^= 0xff;
    check(throws(() => verifyArtifact({ ...ctxSig, sig: flippedSigBuf.toString("base64") }, textPayload, { expectedContext: "mcp-config" }), /signature is invalid/),
      "bit-flipped ML-DSA-87 signature is rejected");

    // 6e. Domain separation (id-card, pollen, release domains must not verify as id-sign)
    const { sig: _dropSig, ...sigBody } = sigDoc;
    for (const wrongDomain of ["id-card", "pollen", "release"]) {
      const wrongPayload = wrongDomain === "release"
        ? Buffer.from(`${s.domain}/release\n${sigBody.digest}`, "utf8")
        : Buffer.from(`${s.domain}/${wrongDomain}\n${canonical(sigBody)}`, "utf8");
      const forgedSig = signWire(s, alice.identity.priv, wrongPayload);
      check(throws(() => verifyArtifact({ ...sigBody, sig: forgedSig }, textPayload), /signature is invalid/),
        `domain separation rejects signature generated under keyflower/v2/${wrongDomain}`);
    }

    // 6f. Redundant fingerprint, forbidden secrets, prototype pollution, size bounds, key substitution
    const fpBody = { ...sigBody, fingerprint: aliceFp };
    const fpSigned = {
      ...fpBody,
      sig: signWire(s, alice.identity.priv, Buffer.from(`${s.domain}/id-sign\n${canonical(fpBody)}`, "utf8")),
    };
    check(throws(() => verifyArtifact(fpSigned, textPayload), /redundant fingerprint/),
      ".kfsig carrying redundant fingerprint field is rejected even when validly signed");

    check(throws(() => verifyArtifact(pollen(alice), textPayload), /forbidden secret field "genome"/),
      "verifyArtifact rejects secret pollen grain");
    let allSigSecretsRejected = true;
    for (const secretKey of FORBIDDEN_SECRET_KEYS) {
      if (!throws(() => verifyArtifact({ ...sigDoc, [secretKey]: "leaked" }, textPayload), /forbidden secret field/)) {
        allSigSecretsRejected = false;
      }
    }
    check(allSigSecretsRejected, `all ${FORBIDDEN_SECRET_KEYS.length} forbidden secret keys rejected in .kfsig`);

    check(throws(() => verifyArtifact(`{"__proto__":{"polluted":true},"v":2}`, textPayload), /forbidden property "__proto__"/),
      "verifyArtifact rejects __proto__ prototype pollution");
    const oversizedSig = " ".repeat(DETACHED_SIG_MAX_BYTES + 1);
    check(throws(() => verifyArtifact(oversizedSig, textPayload), /exceeds maximum size of 32768/),
      "verifyArtifact enforces 32 KiB ceiling before JSON.parse");

    const kemPub = pubToWire(kemKeypair(s).publicKey);
    const dhPub = pubToWire(dhKeypair().publicKey);
    check(throws(() => verifyArtifact({ ...sigDoc, identity: kemPub }, textPayload), /signature is invalid/),
      "ML-KEM-1024 public key substituted into .kfsig identity is rejected");
    check(throws(() => verifyArtifact({ ...sigDoc, identity: dhPub }, textPayload), /signature is invalid/),
      "X25519 public key substituted into .kfsig identity is rejected");
    check(throws(() => verifyArtifact({ ...sigDoc, identity: bob.identity.pub }, textPayload), /signature is invalid/),
      "wrong peer identity substituted into .kfsig is rejected");

    // Signer pinning & CRL hook
    check(throws(() => verifyArtifact(sigDoc, textPayload, { expectFingerprint: bobFp }), /expected/),
      "verifyArtifact rejects mismatched expectFingerprint");
    check(throws(() => verifyArtifact(sigDoc, textPayload, { expectIdentity: bob.identity.pub }), /does not match pinned identity/),
      "verifyArtifact rejects mismatched expectIdentity");
    check(throws(() => verifyArtifact(sigDoc, textPayload, { isRevoked: (fp) => fp === aliceFp }), /revoked/),
      "verifyArtifact fails closed when isRevoked CRL hook flags signer");

    // 6g. Suite v1 refusal (both default and CNSA-only)
    if (!CNSA_ONLY) {
      const legacy = plant({ label: "v1-flower", suite: 1 });
      check(throws(() => signArtifact(legacy, textPayload), /kf migrate/),
        "signArtifact refuses suite v1 flower with kf migrate guidance");
      check(await throwsAsync(() => signArtifactStream(legacy, Readable.from(["hi"])), /kf migrate/),
        "signArtifactStream refuses suite v1 flower with kf migrate guidance");
      check(throws(() => verifyArtifact({ ...sigDoc, v: 1 }, textPayload), /kf migrate/),
        "verifyArtifact refuses suite v1 detached signature");
    } else {
      check(throws(() => verifyArtifact({ ...sigDoc, v: 1 }, textPayload), /CNSA-only/),
        "verifyArtifact refuses suite v1 detached signature in CNSA-only mode");
    }

    // 6h. L4 hardware-bound flower (`mock` provider) signs cleanly after backup/restore
    const hwFlower = plant({ label: "hw-signer" });
    bindFlower(hwFlower, { provider: "mock" });
    const hwRestored = restore(backup(hwFlower, "hw-pass"), "hw-pass");
    const hwSig = signArtifact(hwRestored, binPayload, { context: "firmware-image", now: baseNow });
    check(!Object.hasOwn(hwSig, "hw") && !JSON.stringify(hwSig).includes("mock"),
      "L4 hardware-bound flower produces clean .kfsig with zero hw metadata");
    check(verifyArtifact(hwSig, binPayload, {
      expectedContext: "firmware-image",
      expectFingerprint: identityFingerprint(hwFlower),
    }).valid === true,
      "detached signature from L4 hardware-bound flower verifies cleanly");
  }

  // -------------------------------------------------------------------------
  // 7. ID3 CLI E2E — `kf id sign` & `kf id verify` (files, stdin, L4, @alias)
  // -------------------------------------------------------------------------
  section("7. ID3 CLI E2E — kf id sign & verify (binary, streams, context, @alias & L4)");
  {
    const pass = "id3-cli-passphrase";
    const kfHome = join(dir, "id3-home");
    const envHome = { KEYFLOWER_HOME: kfHome, KEYFLOWER_PASSPHRASE: pass };
    const aliceF = join(dir, "id3-alice.flower");
    const bobF = join(dir, "id3-bob.flower");
    const aliceCardF = join(dir, "id3-alice.id.json");
    const bobCardF = join(dir, "id3-bob.id.json");

    check(kf(["plant", "--label", "alice-id3", "-f", aliceF], { env: envHome }).status === 0,
      "plant alice flower for ID3 CLI tests");
    check(kf(["plant", "--label", "bob-id3", "-f", bobF], { env: envHome }).status === 0,
      "plant bob flower for ID3 CLI tests");
    check(kf(["id", "export", "-f", aliceF, "-o", aliceCardF], { env: envHome }).status === 0,
      "export alice card for ID3 CLI tests");
    check(kf(["id", "export", "-f", bobF, "-o", bobCardF], { env: envHome }).status === 0,
      "export bob card for ID3 CLI tests");

    const aliceFp = JSON.parse(kf(["id", "verify", aliceCardF, "--json"]).stdout).fingerprint;
    const bobFp = JSON.parse(kf(["id", "verify", bobCardF, "--json"]).stdout).fingerprint;

    check(kf(["id", "trust", "alice", aliceCardF], { env: { KEYFLOWER_HOME: kfHome } }).status === 0,
      "trust @alice with all canonical scopes");
    check(kf(["id", "trust", "alice-tunnel-only", aliceCardF, "--scopes", "tunnel"], { env: { KEYFLOWER_HOME: kfHome } }).status === 0,
      "trust @alice-tunnel-only without sign scope");
    check(kf(["id", "trust", "bob", bobCardF], { env: { KEYFLOWER_HOME: kfHome } }).status === 0,
      "trust @bob for wrong-signer checks");

    // 7a. Binary file default output (`<file>.kfsig`, mode 0644) + verify (`--sig`, positional, `--json`, `--expect @alias`)
    const binFile = join(dir, "payload.bin");
    const binData = Buffer.concat([Buffer.from([0x00, 0x01, 0xfe, 0xff]), randomBytes(65_536)]);
    writeFileSync(binFile, binData);

    let r = kf(["id", "sign", binFile, "-f", aliceF], { env: envHome });
    const defaultSigFile = `${binFile}.kfsig`;
    check(r.status === 0 && existsSync(defaultSigFile),
      "kf id sign <file> creates default <file>.kfsig");
    check((statSync(defaultSigFile).mode & 0o777) === 0o644,
      "detached signature file is written mode 0644");

    r = kf(["id", "verify", binFile, "--sig", defaultSigFile, "--expect", "@alice", "--json"], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    const verJson = r.status === 0 ? JSON.parse(r.stdout) : null;
    check(r.status === 0 && verJson?.valid === true && verJson?.fingerprint === aliceFp
      && verJson?.pinnedAlias === "alice" && verJson?.context === "file",
      "kf id verify <file> --sig <kfsig> --expect @alice --json succeeds with pinnedAlias");

    // Positional shorthand `kf id verify <file> <sig.kfsig>`
    r = kf(["id", "verify", binFile, defaultSigFile, "--expect", aliceFp]);
    check(r.status === 0 && r.stdout.includes(aliceFp),
      "kf id verify <file> <sig.kfsig> --expect <fpr> succeeds");

    // Scope & signer pinning checks
    r = kf(["id", "verify", binFile, "--sig", defaultSigFile, "--expect", "@alice-tunnel-only"], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 1 && /does not allow scope "sign"/.test(r.stderr),
      "kf id verify --sig --expect @alice-tunnel-only fails closed without 'sign' scope");

    r = kf(["id", "verify", binFile, "--sig", defaultSigFile, "--expect", "@bob"], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 1 && /expected/.test(r.stderr),
      "kf id verify --sig --expect @bob rejects signature made by @alice");

    // 1-bit flip in payload file fails verification
    const flippedFile = join(dir, "payload-flipped.bin");
    const flippedData = Buffer.from(binData);
    flippedData[12345] ^= 0x80;
    writeFileSync(flippedFile, flippedData);
    r = kf(["id", "verify", flippedFile, "--sig", defaultSigFile, "--expect", "@alice"], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 1 && /payload digest does not match/.test(r.stderr),
      "kf id verify rejects 1-bit flipped payload file");

    // 7b. Custom `--context` enforcement + auto-detected `<file>.kfsig`
    const manifestFile = join(dir, "deploy.json");
    writeFileSync(manifestFile, JSON.stringify({ service: "mcp-hub", rev: 7 }) + "\n");
    r = kf(["id", "sign", manifestFile, "--context", "deploy-manifest", "-f", aliceF, "--json"], { env: envHome });
    const signSummary = r.status === 0 ? JSON.parse(r.stdout) : null;
    check(r.status === 0 && signSummary?.signed === true && signSummary?.context === "deploy-manifest",
      "kf id sign --context deploy-manifest --json emits structured summary");

    r = kf(["id", "verify", manifestFile, "--context", "deploy-manifest", "--expect", "@alice"], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 0 && r.stdout.includes("deploy-manifest"),
      "kf id verify <file> --context <ctx> auto-loads <file>.kfsig and verifies");

    r = kf(["id", "verify", manifestFile, "--sig", `${manifestFile}.kfsig`, "--expect", "@alice"], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 1 && /context is "deploy-manifest", expected "file"/.test(r.stderr),
      "kf id verify fails closed when --context is omitted for non-default context signature");

    r = kf(["id", "verify", manifestFile, "--sig", `${manifestFile}.kfsig`, "--context", "other-ctx"], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 1 && /expected "other-ctx"/.test(r.stderr),
      "kf id verify fails closed on mismatched --context");

    // 7c. Binary stdin / stdout piping
    const stdinSigFile = join(dir, "stdin-bin.kfsig");
    r = spawnSync(process.execPath, [CLI, "id", "sign", "-", "--context", "pipe-stream", "-o", stdinSigFile, "-f", aliceF], {
      input: binData,
      encoding: "utf8",
      env: cleanEnv(envHome),
    });
    check(r.status === 0 && existsSync(stdinSigFile),
      "kf id sign - -o <file.kfsig> signs binary stdin stream");

    r = spawnSync(process.execPath, [CLI, "id", "verify", "-", "--sig", stdinSigFile, "--context", "pipe-stream", "--expect", "@alice"], {
      input: binData,
      encoding: "utf8",
      env: cleanEnv({ KEYFLOWER_HOME: kfHome }),
    });
    check(r.status === 0 && r.stdout.includes("verified detached signature for stdin"),
      "kf id verify - --sig <file.kfsig> verifies binary stdin stream");

    // Pipe signature JSON out via `-o -` and directly into `kf id verify <file> --sig -`
    r = kf(["id", "sign", binFile, "--context", "stdout-sig", "-o", "-", "-f", aliceF], { env: envHome });
    check(r.status === 0 && r.stderr.includes("signed") && JSON.parse(r.stdout).kind === DETACHED_SIG_KIND,
      "kf id sign <file> -o - emits clean .kfsig JSON on stdout and status on stderr");
    const pipedSigText = r.stdout;
    r = kf(["id", "verify", binFile, "--sig", "-", "--context", "stdout-sig", "--expect", "@alice"], {
      input: pipedSigText,
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 0 && r.stdout.includes(aliceFp),
      "kf id verify <file> --sig - verifies piped signature from stdin");

    // Empty stdin round-trip (stdin -> stdout sig -> verify empty stdin)
    const emptySigOut = kf(["id", "sign", "-", "-f", aliceF], { input: "", env: envHome });
    check(emptySigOut.status === 0 && JSON.parse(emptySigOut.stdout).kind === DETACHED_SIG_KIND,
      "kf id sign - with empty stdin outputs valid .kfsig to stdout");
    const emptySigFile = join(dir, "empty.kfsig");
    writeFileSync(emptySigFile, emptySigOut.stdout);
    r = kf(["id", "verify", "-", "--sig", emptySigFile, "--expect", "@alice"], {
      input: "",
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 0, "kf id verify - verifies 0-byte stdin payload");

    // Error handling: stdin without passphrase, both stdin, oversized .kfsig, wrong single-arg usage
    r = kf(["id", "sign", "-", "-f", aliceF], { input: "hello", env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 1 && /KEYFLOWER_PASSPHRASE/.test(r.stderr),
      "kf id sign - fails cleanly when KEYFLOWER_PASSPHRASE is unset");

    r = kf(["id", "verify", "-", "--sig", "-"], { input: "hello" });
    check(r.status === 1 && /both payload and detached signature from stdin/.test(r.stderr),
      "kf id verify - --sig - refuses reading both payload and signature from stdin");

    const bigSigFile = join(dir, "oversized.kfsig");
    writeFileSync(bigSigFile, " ".repeat(DETACHED_SIG_MAX_BYTES + 10));
    r = kf(["id", "verify", binFile, "--sig", bigSigFile]);
    check(r.status === 1 && /exceeds maximum size of 32768/.test(r.stderr),
      "kf id verify rejects >32 KiB detached signature file before reading/parsing");

    r = kf(["id", "verify", defaultSigFile]);
    check(r.status === 1 && /--sig/.test(r.stderr),
      "single-arg kf id verify <file.kfsig> gives clear --sig usage hint");

    // 7d. L4 hardware-bound flower CLI sign + verify
    const hwCliFlower = join(dir, "id3-hw.flower");
    const hwCliSig = join(dir, "id3-hw.kfsig");
    r = kf(["plant", "--label", "hw-id3", "--bind", "--provider", "mock", "-f", hwCliFlower], {
      env: { ...envHome, KEYFLOWER_HW: "mock" },
    });
    check(r.status === 0, "kf plant --bind --provider mock succeeds for ID3");
    r = kf(["id", "sign", binFile, "--context", "hw-attested", "-o", hwCliSig, "-f", hwCliFlower], {
      env: { ...envHome, KEYFLOWER_HW: "mock" },
    });
    check(r.status === 0 && existsSync(hwCliSig), "kf id sign works on L4 hardware-bound flower");
    const hwCliSigObj = JSON.parse(readFileSync(hwCliSig, "utf8"));
    check(!Object.hasOwn(hwCliSigObj, "hw"), "L4 bound flower CLI .kfsig contains no hw metadata");
    const hwInfoFp = kf(["info", "-f", hwCliFlower], { env: { ...envHome, KEYFLOWER_HW: "mock" } })
      .stdout.match(/identity:\s+([0-9a-f ]{39})/i)?.[1]?.trim();
    r = kf(["id", "verify", binFile, "--sig", hwCliSig, "--context", "hw-attested", "--expect", hwInfoFp]);
    check(r.status === 0, "kf id verify succeeds on detached signature from L4 hardware-bound flower");

    // 7e. Suite v1 flower refused by CLI `kf id sign`
    if (!CNSA_ONLY) {
      const v1Flower = plant({ label: "v1-cli", suite: 1 });
      const v1File = join(dir, "id3-v1.flower");
      writeFileSync(v1File, backup(v1Flower, pass), { mode: 0o600 });
      r = kf(["id", "sign", binFile, "-f", v1File], { env: envHome });
      check(r.status === 1 && /kf migrate/.test(r.stderr),
        "kf id sign refuses legacy suite v1 flower with kf migrate guidance");
    }
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
if (fail) process.exit(1);
