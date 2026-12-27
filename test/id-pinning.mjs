// KEYflower E2E & unit test suite for Peer Identity & Pinning (ID1+).
//
// Run: node test/id-pinning.mjs (also under KEYFLOWER_REQUIRE_CNSA2=1)

import "../src/guard.mjs";
import { spawnSync } from "node:child_process";
import {
  mkdtempSync, mkdirSync, readFileSync, writeFileSync, statSync, existsSync, rmSync,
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
  ID_CHALLENGE_KIND,
  ID_PROOF_KIND,
  ID_CHALLENGE_MAX_BYTES,
  ID_PROOF_MAX_BYTES,
  ID_REVOKE_KIND,
  ID_REVOKE_MAX_BYTES,
  REVOCATION_REASONS,
  ID_ROTATE_KIND,
  ID_ROTATE_MAX_BYTES,
  CRL_VERSION,
  CRL_KIND,
  CRL_MAX_BYTES,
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
  validateAudience,
  validateChannelBinding,
  validateRevocationReason,
  validateRotateReason,
  digestPayload,
  digestPayloadStream,
  signArtifactDigest,
  signArtifact,
  signArtifactStream,
  verifyArtifactDigest,
  verifyArtifact,
  verifyArtifactStream,
  createChallenge,
  parseChallenge,
  proveChallenge,
  verifyChallengeProof,
  createChallengeVerifier,
  createTrustStore,
  parseTrustStore,
  serializeTrustStore,
  loadTrustStore,
  saveTrustStore,
  trustPeer,
  rotateTrustedPeer,
  untrustPeer,
  listTrustedPeers,
  resolveTrustedPeer,
  resolveExpectTarget,
  createRevocationCert,
  verifyRevocationCert,
  createRotationCert,
  verifyRotationCert,
  createCrl,
  parseCrl,
  serializeCrl,
  loadCrl,
  saveCrl,
  importRevocation,
  getRevocationEntry,
  isFingerprintRevoked,
  isFingerprintCompromised,
  createRevocationChecker,
  listRevocations,
} from "../identity.mjs";
import { retireInGarden } from "../garden.mjs";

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
    check(kf(["chat", "start", "--role", "responder", "-f", bobF, "-s", bobChatSess, "--invite", bobInvite, "--expect", aliceFp], { env: envHome }).status === 0,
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

  // -------------------------------------------------------------------------
  // 8. ID4 — Challenge-Response Proof of Possession (Library API)
  // -------------------------------------------------------------------------
  section("8. ID4 library API — challenge-response proof of possession (ID-DESIGN.md §4.4)");
  {
    const s = getSuite(CURRENT);
    const alice = plant({ label: "alice-id4" });
    const bob = plant({ label: "bob-id4" });
    const aliceFp = identityFingerprint(alice);
    const bobFp = identityFingerprint(bob);
    const t0 = Date.parse("2026-12-06T08:00:00.000Z");
    const aud = "mcp-hub:unix:///tmp/hub.sock";

    // 8a. Basic challenge -> prove -> stateless verify round-trip
    const ch1 = createChallenge({ audience: aud, now: t0 });
    const ch2 = createChallenge({ audience: aud, now: t0 });
    check(ch1.v === CURRENT && ch1.kind === ID_CHALLENGE_KIND && ch1.audience === aud,
      "createChallenge produces valid v2 keyflower/id-challenge/v1");
    check(/^[0-9a-f]{64}$/.test(ch1.nonce) && ch1.nonce !== ch2.nonce,
      "createChallenge mints unique 32-byte (64 lowercase hex) CSPRNG nonces");
    check(Date.parse(ch1.expiresAt) - Date.parse(ch1.issuedAt) === 60_000 && !Object.hasOwn(ch1, "binding"),
      "createChallenge defaults to 60s TTL and omits optional binding when unset");

    const proof1 = proveChallenge(alice, ch1, { now: t0 + 5_000 });
    check(proof1.v === CURRENT && proof1.kind === ID_PROOF_KIND && proof1.nonce === ch1.nonce && proof1.audience === aud,
      "proveChallenge produces valid v2 keyflower/id-proof/v1 bound to challenge");
    check(!Object.hasOwn(proof1, "fingerprint") && !Object.hasOwn(proof1, "binding"),
      "proof omits redundant fingerprint and unset optional binding");
    check(FORBIDDEN_SECRET_KEYS.every((k) => !Object.hasOwn(proof1, k)),
      "proof carries zero secret keys");

    const ver1 = verifyChallengeProof(proof1, {
      audience: aud,
      challenge: ch1,
      expectFingerprint: aliceFp,
      expectIdentity: alice.identity.pub,
      now: t0 + 10_000,
    });
    check(ver1.valid === true && ver1.fingerprint === aliceFp && ver1.nonce === ch1.nonce && ver1.binding === null,
      "verifyChallengeProof verifies valid proof with exact audience, challenge & full SPKI pin");

    // 8b. Channel binding round-trip & mismatch enforcement
    const chanBind = "tls-exporter:e3b0c44298fc1c149afbf4c8996fb924";
    const boundCh = createChallenge({ audience: aud, ttlSec: 30, binding: chanBind, now: t0 });
    check(boundCh.binding === chanBind, "createChallenge includes optional channel binding");
    const boundProof = proveChallenge(alice, boundCh, { expectAudience: aud, expectBinding: chanBind, now: t0 + 1_000 });
    check(boundProof.binding === chanBind, "proveChallenge copies channel binding into signed proof");
    const boundVer = verifyChallengeProof(boundProof, {
      audience: aud,
      binding: chanBind,
      expectFingerprint: aliceFp,
      now: t0 + 2_000,
    });
    check(boundVer.valid === true && boundVer.binding === chanBind,
      "verifyChallengeProof succeeds when channel binding matches");

    check(throws(() => verifyChallengeProof(boundProof, { audience: aud, binding: "tls-exporter:wrong", now: t0 + 2_000 }), /binding/),
      "verifyChallengeProof rejects mismatched channel binding");
    check(throws(() => verifyChallengeProof(boundProof, { audience: aud, now: t0 + 2_000 }), /channel binding/),
      "stateless verifyChallengeProof rejects bound proof when verifier omits expected binding");
    check(throws(() => verifyChallengeProof(proof1, { audience: aud, binding: chanBind, now: t0 + 2_000 }), /binding is missing/),
      "verifyChallengeProof rejects unbound proof when verifier expects channel binding");
    check(throws(() => proveChallenge(alice, boundCh, { expectAudience: "other-svc", now: t0 + 1_000 }), /expected "other-svc"/),
      "proveChallenge enforces prover-side expectAudience guard");
    check(throws(() => proveChallenge(alice, boundCh, { expectBinding: "other-binding", now: t0 + 1_000 }), /expected "other-binding"/),
      "proveChallenge enforces prover-side expectBinding guard");

    // 8c. TTL bounds (1s..300s) & clock-skew checks
    check(createChallenge({ audience: aud, ttlSec: 1, now: t0 }).expiresAt === new Date(t0 + 1_000).toISOString(),
      "createChallenge accepts minimum 1s TTL");
    check(createChallenge({ audience: aud, ttlSec: 300, now: t0 }).expiresAt === new Date(t0 + 300_000).toISOString(),
      "createChallenge accepts maximum 300s TTL");
    for (const badTtl of [0, 0.5, -5, 301, 3600, NaN, Infinity]) {
      check(throws(() => createChallenge({ audience: aud, ttlSec: badTtl, now: t0 }), /ttlSec/),
        `createChallenge rejects out-of-range TTL (${badTtl})`);
    }

    const tooLongCh = { ...ch1, expiresAt: new Date(t0 + 301_000).toISOString() };
    check(throws(() => parseChallenge(tooLongCh), /TTL must be between 1s and 300s/),
      "parseChallenge rejects crafted challenge with TTL > 300s");
    check(throws(() => parseChallenge({ ...ch1, expiresAt: new Date(t0 + 500).toISOString() }), /TTL must be between 1s and 300s/),
      "parseChallenge rejects crafted challenge with TTL < 1s");
    check(throws(() => proveChallenge(alice, tooLongCh, { now: t0 }), /TTL must be between 1s and 300s/),
      "proveChallenge refuses challenge exceeding 300s TTL");

    // Expiry & clock skew
    check(verifyChallengeProof(proof1, { audience: aud, now: t0 + 60_000 + 29_000 }).valid === true,
      "verifyChallengeProof allows proof within default 30s clock skew");
    check(throws(() => verifyChallengeProof(proof1, { audience: aud, now: t0 + 60_000 + 31_000 }), /expired/),
      "verifyChallengeProof rejects proof beyond default 30s clock skew");
    check(throws(() => verifyChallengeProof(proof1, { audience: aud, now: t0 + 60_001, clockSkewSec: 0 }), /expired/),
      "verifyChallengeProof with clockSkewSec=0 rejects proof 1ms past expiresAt");
    check(throws(() => verifyChallengeProof(proof1, { audience: aud, now: t0 - 31_000 }), /in the future/),
      "verifyChallengeProof rejects future-dated proof beyond clock skew");
    check(throws(() => proveChallenge(alice, ch1, { now: t0 + 91_000 }), /expired/),
      "proveChallenge refuses to sign an expired challenge");
    check(throws(() => proveChallenge(alice, ch1, { now: t0 - 31_000 }), /in the future/),
      "proveChallenge refuses to sign a far-future challenge");

    // 8d. Audience & relay defense + validation
    for (const badAud of ["", "   ", "svc\nline", "a".repeat(257), "svc\u00e9"]) {
      check(throws(() => validateAudience(badAud), /audience/),
        `validateAudience rejects invalid audience (${JSON.stringify(badAud.slice(0, 16))})`);
    }
    for (const badBind of ["", "   ", "b\t1", "b".repeat(513)]) {
      check(throws(() => validateChannelBinding(badBind), /binding/),
        `validateChannelBinding rejects invalid binding (${JSON.stringify(badBind.slice(0, 16))})`);
    }
    check(throws(() => verifyChallengeProof(proof1, { audience: "service-B", now: t0 + 1_000 }), /expected "service-B"/),
      "stateless verifyChallengeProof rejects proof minted for another audience (relay defense)");
    check(throws(() => verifyChallengeProof(proof1, { audience: aud, challenge: ch2, now: t0 + 1_000 }), /nonce does not match/),
      "verifyChallengeProof rejects proof whose nonce does not match supplied challenge");

    // 8e. Stateful createChallengeVerifier: single-use nonce, DoS safety, sweep, maxPending, CRL
    const verifierA = createChallengeVerifier({ audience: "service-A", defaultTtlSec: 30, clockSkewSec: 5 });
    const verifierB = createChallengeVerifier({ audience: "service-B", defaultTtlSec: 30, clockSkewSec: 5 });
    const vCh = verifierA.issue({ binding: "chan-42", now: t0 });
    check(verifierA.pendingCount() === 1, "createChallengeVerifier tracks issued pending nonce");

    const aliceVProof = proveChallenge(alice, vCh, { now: t0 + 1_000 });
    const bobVProof = proveChallenge(bob, vCh, { now: t0 + 1_000 });

    // Cross-audience relay to verifierB fails without touching verifierA
    check(throws(() => verifierB.verify(aliceVProof, { now: t0 + 2_000 }), /expected "service-B"/),
      "createChallengeVerifier rejects cross-audience proof relay");

    // Forged/wrong-signer/revoked/wrong-binding attempts MUST NOT burn pending nonce
    const forgedSigBuf = Buffer.from(aliceVProof.sig, "base64");
    forgedSigBuf[0] ^= 0xff;
    check(throws(() => verifierA.verify({ ...aliceVProof, sig: forgedSigBuf.toString("base64") }, { now: t0 + 2_000 }), /signature is invalid/),
      "verifierA rejects forged signature");
    check(verifierA.pendingCount() === 1, "forged proof attempt does not burn pending nonce");

    check(throws(() => verifierA.verify(bobVProof, { expectFingerprint: aliceFp, now: t0 + 2_000 }), /expected/),
      "verifierA rejects wrong signer when expectFingerprint is pinned");
    check(verifierA.pendingCount() === 1, "wrong-signer attempt does not burn pending nonce");

    check(throws(() => verifierA.verify(aliceVProof, { isRevoked: (fp) => fp === aliceFp, now: t0 + 2_000 }), /revoked/),
      "verifierA fails closed when call-level CRL hook flags signer");
    check(verifierA.pendingCount() === 1, "revoked attempt does not burn pending nonce");

    check(throws(() => verifierA.verify(aliceVProof, { binding: "chan-99", now: t0 + 2_000 }), /expected "chan-99"/),
      "verifierA rejects mismatched channel binding");
    check(verifierA.pendingCount() === 1, "binding mismatch does not burn pending nonce");

    // Legitimate proof succeeds once and immediately deletes nonce
    const okV = verifierA.verify(aliceVProof, { expectFingerprint: aliceFp, expectIdentity: alice.identity.pub, now: t0 + 3_000 });
    check(okV.valid === true && okV.fingerprint === aliceFp && okV.binding === "chan-42",
      "verifierA accepts legitimate proof after prior failed attempts");
    check(verifierA.pendingCount() === 0, "verifierA immediately deletes nonce after valid verification");

    // Exact replay is rejected!
    check(throws(() => verifierA.verify(aliceVProof, { now: t0 + 4_000 }), /unknown, expired, or already-used/),
      "single-use verifier rejects exact replay of valid proof");

    // Expiry & automatic sweep
    const expCh = verifierA.issue({ ttlSec: 10, now: t0 });
    const expProof = proveChallenge(alice, expCh, { now: t0 + 1_000 });
    const oldCh = verifierA.issue({ ttlSec: 10, now: t0 });
    check(verifierA.pendingCount() === 2, "verifierA holds two pending challenges");
    check(throws(() => verifierA.verify(expProof, { now: t0 + 16_000 }), /expired/),
      "verifierA rejects expired pending challenge with clear expired error");
    check(verifierA.pendingCount() === 0, "verifierA sweeps expired pending entries on verify()");
    check(oldCh.nonce !== expCh.nonce, "each issued challenge has a distinct nonce");

    // maxPending cap & verifier-level isRevoked
    const capped = createChallengeVerifier({
      audience: "capped-svc",
      maxPending: 2,
      clockSkewSec: 0,
      isRevoked: (fp) => fp === bobFp,
    });
    const cap1 = capped.issue({ ttlSec: 5, now: t0 });
    const cap2 = capped.issue({ ttlSec: 5, now: t0 });
    check(throws(() => capped.issue({ ttlSec: 5, now: t0 + 1_000 }), /maximum pending challenges/),
      "createChallengeVerifier enforces maxPending bound while nonces are unexpired");
    check(capped.sweep(t0 + 6_000) === 2 && capped.pendingCount() === 0,
      "sweep() removes expired challenges and frees capacity");
    const cap3 = capped.issue({ ttlSec: 5, now: t0 + 6_000 });
    const bobCapProof = proveChallenge(bob, cap3, { now: t0 + 6_500 });
    check(throws(() => capped.verify(bobCapProof, { now: t0 + 7_000 }), /revoked/),
      "constructor-level isRevoked CRL hook fails closed in createChallengeVerifier");
    check(cap1.nonce !== cap2.nonce && cap3.nonce !== cap1.nonce, "reissued challenges keep distinct nonces");

    // 8f. Tamper, domain separation, redundant fingerprint, secrets, proto-pollution, size bounds, key substitution, v1, L4
    const { sig: _pSig, ...proofBody } = proof1;
    check(throws(() => verifyChallengeProof({ ...proof1, audience: "other-aud" }, { audience: "other-aud", now: t0 + 1_000 }), /signature is invalid/),
      "tampered audience in proof fails signature verification");
    check(throws(() => verifyChallengeProof({ ...proof1, nonce: ch2.nonce }, { audience: aud, now: t0 + 1_000 }), /signature is invalid/),
      "tampered nonce in proof fails signature verification");
    check(throws(() => verifyChallengeProof({ ...proof1, expiresAt: new Date(t0 + 120_000).toISOString() }, { audience: aud, now: t0 + 1_000 }), /signature is invalid/),
      "tampered expiresAt in proof fails signature verification");
    check(throws(() => verifyChallengeProof({ ...proof1, extra: "injected" }, { audience: aud, now: t0 + 1_000 }), /signature is invalid/),
      "unauthenticated extra field appended to proof is rejected");

    // Validly signed proof with unexpected extra field is also rejected
    const extraBody = { ...proofBody, extra: "signed-extra" };
    const extraSigned = {
      ...extraBody,
      sig: signWire(s, alice.identity.priv, Buffer.from(`${s.domain}/id-proof\n${canonical(extraBody)}`, "utf8")),
    };
    check(throws(() => verifyChallengeProof(extraSigned, { audience: aud, now: t0 + 1_000 }), /unexpected property "extra"/),
      "proof carrying an unexpected signed field is rejected");

    // Domain separation: id-card, id-sign, pollen, release must not verify as id-proof
    for (const wrongDomain of ["id-card", "id-sign", "pollen", "release"]) {
      const wrongMsg = Buffer.from(`${s.domain}/${wrongDomain}\n${canonical(proofBody)}`, "utf8");
      const wrongSig = signWire(s, alice.identity.priv, wrongMsg);
      check(throws(() => verifyChallengeProof({ ...proofBody, sig: wrongSig }, { audience: aud, now: t0 + 1_000 }), /signature is invalid/),
        `domain separation rejects proof signed under keyflower/v2/${wrongDomain}`);
    }

    // Redundant fingerprint rejected even when validly signed
    const fpProofBody = { ...proofBody, fingerprint: aliceFp };
    const fpProofSigned = {
      ...fpProofBody,
      sig: signWire(s, alice.identity.priv, Buffer.from(`${s.domain}/id-proof\n${canonical(fpProofBody)}`, "utf8")),
    };
    check(throws(() => verifyChallengeProof(fpProofSigned, { audience: aud, now: t0 + 1_000 }), /redundant fingerprint/),
      "proof carrying redundant fingerprint field is rejected even when validly signed");

    // Zero-secret & prototype-pollution & size-bound enforcement
    check(throws(() => verifyChallengeProof(pollen(alice), { audience: aud, now: t0 }), /forbidden secret field "genome"/),
      "verifyChallengeProof rejects secret pollen grain");
    check(throws(() => parseChallenge(pollen(alice)), /exceeds maximum size of 16384/),
      "parseChallenge rejects ~23 KiB secret pollen grain at 16 KiB pre-parse ceiling");
    let allChallengeSecretsRejected = true;
    for (const secretKey of FORBIDDEN_SECRET_KEYS) {
      if (!throws(() => parseChallenge({ ...ch1, [secretKey]: "leaked" }), /forbidden secret field/)) {
        allChallengeSecretsRejected = false;
      }
    }
    check(allChallengeSecretsRejected, `all ${FORBIDDEN_SECRET_KEYS.length} forbidden secret keys rejected in challenge`);
    let allProofSecretsRejected = true;
    for (const secretKey of FORBIDDEN_SECRET_KEYS) {
      if (!throws(() => verifyChallengeProof({ ...proof1, [secretKey]: "leaked" }, { audience: aud, now: t0 }), /forbidden secret field/)) {
        allProofSecretsRejected = false;
      }
    }
    check(allProofSecretsRejected, `all ${FORBIDDEN_SECRET_KEYS.length} forbidden secret keys rejected in proof`);

    check(throws(() => parseChallenge(`{"__proto__":{"polluted":true},"v":2}`), /forbidden property "__proto__"/),
      "parseChallenge rejects __proto__ prototype pollution");
    check(throws(() => verifyChallengeProof(`{"__proto__":{"polluted":true},"v":2}`, { audience: aud, now: t0 }), /forbidden property "__proto__"/),
      "verifyChallengeProof rejects __proto__ prototype pollution");
    check(throws(() => parseChallenge(" ".repeat(ID_CHALLENGE_MAX_BYTES + 1)), /exceeds maximum size of 16384/),
      "parseChallenge enforces 16 KiB ceiling before JSON.parse");
    check(throws(() => verifyChallengeProof(" ".repeat(ID_PROOF_MAX_BYTES + 1), { audience: aud, now: t0 }), /exceeds maximum size of 32768/),
      "verifyChallengeProof enforces 32 KiB ceiling before JSON.parse");

    // Key substitution (ML-KEM, X25519, wrong peer)
    const kemPub = pubToWire(kemKeypair(s).publicKey);
    const dhPub = pubToWire(dhKeypair().publicKey);
    check(throws(() => verifyChallengeProof({ ...proof1, identity: kemPub }, { audience: aud, now: t0 + 1_000 }), /signature is invalid/),
      "ML-KEM-1024 public key substituted into proof identity is rejected");
    check(throws(() => verifyChallengeProof({ ...proof1, identity: dhPub }, { audience: aud, now: t0 + 1_000 }), /signature is invalid/),
      "X25519 public key substituted into proof identity is rejected");
    check(throws(() => verifyChallengeProof({ ...proof1, identity: bob.identity.pub }, { audience: aud, now: t0 + 1_000 }), /signature is invalid/),
      "wrong peer identity substituted into proof is rejected");
    check(throws(() => verifyChallengeProof(proof1, { audience: aud, expectIdentity: bob.identity.pub, now: t0 + 1_000 }), /does not match pinned identity/),
      "verifyChallengeProof rejects mismatched expectIdentity");

    // Suite v1 refusal
    if (!CNSA_ONLY) {
      const legacy = plant({ label: "v1-id4", suite: 1 });
      check(throws(() => createChallenge({ audience: aud, suite: 1, now: t0 }), /kf migrate/),
        "createChallenge refuses suite v1");
      check(throws(() => proveChallenge(legacy, ch1, { now: t0 + 1_000 }), /kf migrate/),
        "proveChallenge refuses suite v1 flower with kf migrate guidance");
      check(throws(() => verifyChallengeProof({ ...proof1, v: 1 }, { audience: aud, now: t0 + 1_000 }), /kf migrate/),
        "verifyChallengeProof refuses suite v1 proof");
    } else {
      check(throws(() => createChallenge({ audience: aud, suite: 1, now: t0 }), /CNSA-only/),
        "createChallenge refuses suite v1 in CNSA-only mode");
      check(throws(() => verifyChallengeProof({ ...proof1, v: 1 }, { audience: aud, now: t0 + 1_000 }), /CNSA-only/),
        "verifyChallengeProof refuses suite v1 proof in CNSA-only mode");
    }

    // L4 hardware-bound flower proves cleanly with zero hw metadata
    const hwFlower = plant({ label: "hw-prover" });
    bindFlower(hwFlower, { provider: "mock" });
    const hwRestored = restore(backup(hwFlower, "hw-pass"), "hw-pass");
    const hwVerifier = createChallengeVerifier({ audience: "hw-service" });
    const hwCh = hwVerifier.issue({ now: t0 });
    const hwProof = proveChallenge(hwRestored, hwCh, { now: t0 + 1_000 });
    check(!Object.hasOwn(hwProof, "hw") && !JSON.stringify(hwProof).includes("mock"),
      "L4 hardware-bound flower produces clean proof with zero hw metadata");
    check(hwVerifier.verify(hwProof, { expectFingerprint: identityFingerprint(hwFlower), now: t0 + 2_000 }).valid === true,
      "proof from L4 hardware-bound flower verifies cleanly through createChallengeVerifier");
  }

  // -------------------------------------------------------------------------
  // 9. ID4 CLI E2E — `kf id challenge`, `kf id prove`, `kf id verify-proof`
  // -------------------------------------------------------------------------
  section("9. ID4 CLI E2E — kf id challenge, prove & verify-proof (files, pipes, auth scope & L4)");
  {
    const pass = "id4-cli-passphrase";
    const kfHome = join(dir, "id4-home");
    const envHome = { KEYFLOWER_HOME: kfHome, KEYFLOWER_PASSPHRASE: pass };
    const aliceF = join(dir, "id4-alice.flower");
    const bobF = join(dir, "id4-bob.flower");
    const aliceCardF = join(dir, "id4-alice.id.json");
    const bobCardF = join(dir, "id4-bob.id.json");

    check(kf(["plant", "--label", "alice-id4", "-f", aliceF], { env: envHome }).status === 0,
      "plant alice flower for ID4 CLI tests");
    check(kf(["plant", "--label", "bob-id4", "-f", bobF], { env: envHome }).status === 0,
      "plant bob flower for ID4 CLI tests");
    check(kf(["id", "export", "-f", aliceF, "-o", aliceCardF], { env: envHome }).status === 0,
      "export alice card for ID4 CLI tests");
    check(kf(["id", "export", "-f", bobF, "-o", bobCardF], { env: envHome }).status === 0,
      "export bob card for ID4 CLI tests");

    const aliceFp = JSON.parse(kf(["id", "verify", aliceCardF, "--json"]).stdout).fingerprint;
    const bobFp = JSON.parse(kf(["id", "verify", bobCardF, "--json"]).stdout).fingerprint;

    check(kf(["id", "trust", "alice", aliceCardF], { env: { KEYFLOWER_HOME: kfHome } }).status === 0,
      "trust @alice with all canonical scopes");
    check(kf(["id", "trust", "alice-sign-only", aliceCardF, "--scopes", "sign"], { env: { KEYFLOWER_HOME: kfHome } }).status === 0,
      "trust @alice-sign-only without auth scope");
    check(kf(["id", "trust", "bob", bobCardF], { env: { KEYFLOWER_HOME: kfHome } }).status === 0,
      "trust @bob for wrong-signer checks");

    // 9a. File-based round-trip with --ttl & --binding
    const chFile = join(dir, "hub.challenge.json");
    const proofFile = join(dir, "alice.proof.json");
    const aud = "mcp-hub:unix:///tmp/id4.sock";
    const bindStr = "tls-exporter:99aabbcc";

    let r = kf(["id", "challenge", "--audience", aud, "--ttl", "45", "--binding", bindStr, "-o", chFile]);
    check(r.status === 0 && existsSync(chFile), "kf id challenge writes challenge file");
    check((statSync(chFile).mode & 0o777) === 0o644, "challenge file is written mode 0644");

    r = kf(["id", "prove", chFile, "--audience", aud, "--binding", bindStr, "-o", proofFile, "-f", aliceF, "--json"], {
      env: envHome,
    });
    const proveSummary = r.status === 0 ? JSON.parse(r.stdout) : null;
    check(r.status === 0 && existsSync(proofFile) && proveSummary?.proved === true && proveSummary?.fingerprint === aliceFp,
      "kf id prove writes proof file and emits structured --json summary");
    check((statSync(proofFile).mode & 0o777) === 0o644, "proof file is written mode 0644");

    r = kf([
      "id", "verify-proof", proofFile,
      "--audience", aud,
      "--challenge", chFile,
      "--binding", bindStr,
      "--expect", "@alice",
      "--json",
    ], { env: { KEYFLOWER_HOME: kfHome } });
    const verJson = r.status === 0 ? JSON.parse(r.stdout) : null;
    check(r.status === 0 && verJson?.valid === true && verJson?.fingerprint === aliceFp
      && verJson?.pinnedAlias === "alice" && verJson?.binding === bindStr && verJson?.audience === aud,
      "kf id verify-proof verifies file-based proof with --challenge, --binding & --expect @alice");

    // 9b. Stdin/stdout pipeline: challenge -> prove -> verify-proof
    const pipeCh = kf(["id", "challenge", "--audience", "pipe-svc", "-o", "-"]);
    check(pipeCh.status === 0 && JSON.parse(pipeCh.stdout).kind === ID_CHALLENGE_KIND && pipeCh.stderr.includes("issued challenge"),
      "kf id challenge -o - emits pure JSON challenge to stdout and status to stderr");

    const pipeProof = kf(["id", "prove", "-", "-o", "-", "-f", aliceF], {
      input: pipeCh.stdout,
      env: envHome,
    });
    check(pipeProof.status === 0 && JSON.parse(pipeProof.stdout).kind === ID_PROOF_KIND && pipeProof.stderr.includes("proved possession"),
      "kf id prove - -o - signs piped challenge from stdin to stdout");

    const pipeVer = kf(["id", "verify-proof", "-", "--audience", "pipe-svc", "--expect", "@alice"], {
      input: pipeProof.stdout,
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(pipeVer.status === 0 && pipeVer.stdout.includes(aliceFp) && pipeVer.stdout.includes("@alice"),
      "kf id verify-proof - verifies piped proof from stdin with @alice pin");

    // 9c. Fail-closed CLI enforcement: auth scope, wrong signer, wrong audience, wrong binding, wrong challenge, expired
    r = kf(["id", "verify-proof", proofFile, "--audience", aud, "--binding", bindStr, "--expect", "@alice-sign-only"], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 1 && /does not allow scope "auth"/.test(r.stderr),
      "kf id verify-proof --expect @alice-sign-only fails closed without 'auth' scope");

    r = kf(["id", "verify-proof", proofFile, "--audience", aud, "--binding", bindStr, "--expect", "@bob"], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 1 && /expected/.test(r.stderr),
      "kf id verify-proof --expect @bob rejects proof signed by @alice");

    r = kf(["id", "verify-proof", proofFile, "--audience", "wrong-service", "--binding", bindStr], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 1 && /expected "wrong-service"/.test(r.stderr),
      "kf id verify-proof fails closed on wrong --audience");

    r = kf(["id", "verify-proof", proofFile, "--audience", aud, "--binding", "wrong-binding"], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 1 && /expected "wrong-binding"/.test(r.stderr),
      "kf id verify-proof fails closed on mismatched --binding");

    r = kf(["id", "verify-proof", proofFile, "--audience", aud], {
      env: { KEYFLOWER_HOME: kfHome },
    });
    check(r.status === 1 && /channel binding/.test(r.stderr),
      "kf id verify-proof fails closed when proof has channel binding but --binding is omitted");

    const otherChFile = join(dir, "other.challenge.json");
    kf(["id", "challenge", "--audience", aud, "--binding", bindStr, "-o", otherChFile]);
    r = kf(["id", "verify-proof", proofFile, "--audience", aud, "--challenge", otherChFile, "--binding", bindStr]);
    check(r.status === 1 && /nonce does not match/.test(r.stderr),
      "kf id verify-proof fails closed when --challenge has a different nonce");

    // Expired challenge / proof via CLI
    const expiredChFile = join(dir, "expired.challenge.json");
    const pastT0 = Date.parse("2020-01-01T00:00:00.000Z");
    const expiredChObj = createChallenge({ audience: aud, ttlSec: 10, now: pastT0 });
    writeFileSync(expiredChFile, JSON.stringify(expiredChObj));
    r = kf(["id", "prove", expiredChFile, "-f", aliceF], { env: envHome });
    check(r.status === 1 && /expired/.test(r.stderr),
      "kf id prove refuses an expired challenge");

    const expiredProofFile = join(dir, "expired.proof.json");
    const aliceMem = restore(readFileSync(aliceF, "utf8").trim(), pass);
    const expiredProofObj = proveChallenge(aliceMem, expiredChObj, { now: pastT0 + 1_000 });
    writeFileSync(expiredProofFile, JSON.stringify(expiredProofObj));
    r = kf(["id", "verify-proof", expiredProofFile, "--audience", aud, "--clock-skew", "0"]);
    check(r.status === 1 && /expired/.test(r.stderr),
      "kf id verify-proof rejects an expired proof");

    // Input & size-limit guards
    r = kf(["id", "prove", "-", "-f", aliceF], { input: pipeCh.stdout, env: { KEYFLOWER_HOME: kfHome } });
    check(r.status === 1 && /KEYFLOWER_PASSPHRASE/.test(r.stderr),
      "kf id prove - fails cleanly when KEYFLOWER_PASSPHRASE is unset");

    r = kf(["id", "verify-proof", "-", "--challenge", "-", "--audience", aud], { input: "{}" });
    check(r.status === 1 && /both proof and challenge from stdin/.test(r.stderr),
      "kf id verify-proof refuses reading both proof and challenge from stdin");

    const bigChFile = join(dir, "oversized.challenge.json");
    writeFileSync(bigChFile, " ".repeat(ID_CHALLENGE_MAX_BYTES + 10));
    r = kf(["id", "prove", bigChFile, "-f", aliceF], { env: envHome });
    check(r.status === 1 && /exceeds maximum size of 16384/.test(r.stderr),
      "kf id prove rejects >16 KiB challenge before reading/parsing");

    const bigProofFile = join(dir, "oversized.proof.json");
    writeFileSync(bigProofFile, " ".repeat(ID_PROOF_MAX_BYTES + 10));
    r = kf(["id", "verify-proof", bigProofFile, "--audience", aud]);
    check(r.status === 1 && /exceeds maximum size of 32768/.test(r.stderr),
      "kf id verify-proof rejects >32 KiB proof before reading/parsing");

    // 9d. L4 hardware-bound flower CLI prove + verify-proof
    const hwCliFlower = join(dir, "id4-hw.flower");
    const hwCliProof = join(dir, "id4-hw.proof.json");
    r = kf(["plant", "--label", "hw-id4", "--bind", "--provider", "mock", "-f", hwCliFlower], {
      env: { ...envHome, KEYFLOWER_HW: "mock" },
    });
    check(r.status === 0, "kf plant --bind --provider mock succeeds for ID4");
    r = kf(["id", "prove", chFile, "--audience", aud, "--binding", bindStr, "-o", hwCliProof, "-f", hwCliFlower], {
      env: { ...envHome, KEYFLOWER_HW: "mock" },
    });
    check(r.status === 0 && existsSync(hwCliProof), "kf id prove works on L4 hardware-bound flower");
    const hwProofObj = JSON.parse(readFileSync(hwCliProof, "utf8"));
    check(!Object.hasOwn(hwProofObj, "hw"), "L4 bound flower CLI proof contains no hw metadata");
    const hwInfoFp = kf(["info", "-f", hwCliFlower], { env: { ...envHome, KEYFLOWER_HW: "mock" } })
      .stdout.match(/identity:\s+([0-9a-f ]{39})/i)?.[1]?.trim();
    r = kf(["id", "verify-proof", hwCliProof, "--audience", aud, "--challenge", chFile, "--binding", bindStr, "--expect", hwInfoFp]);
    check(r.status === 0 && bobFp.length > 0, "kf id verify-proof succeeds on proof from L4 hardware-bound flower");

    // 9e. Suite v1 flower refused by CLI `kf id prove`
    if (!CNSA_ONLY) {
      const v1Flower = plant({ label: "v1-id4-cli", suite: 1 });
      const v1File = join(dir, "id4-v1.flower");
      writeFileSync(v1File, backup(v1Flower, pass), { mode: 0o600 });
      r = kf(["id", "prove", chFile, "-f", v1File], { env: envHome });
      check(r.status === 1 && /kf migrate/.test(r.stderr),
        "kf id prove refuses legacy suite v1 flower with kf migrate guidance");
    }
  }

  // -------------------------------------------------------------------------
  // 10. ID5 Pure API — Revocation Certificates (`*.revoke.json`) & Local CRL
  // -------------------------------------------------------------------------
  section("10. ID5 Pure API — revocation certificates & local fail-closed CRL");
  {
    const s2 = getSuite(CURRENT);
    const alice = plant({ label: "id5-alice" });
    const bob = plant({ label: "id5-bob" });
    const aliceFp = identityFingerprint(alice);
    const bobFp = identityFingerprint(bob);
    const t0 = Date.parse("2026-12-06T01:00:00.000Z");

    check(REVOCATION_REASONS.length === 4
      && REVOCATION_REASONS.includes("compromised")
      && REVOCATION_REASONS.includes("retired")
      && REVOCATION_REASONS.includes("superseded")
      && REVOCATION_REASONS.includes("unspecified"),
      "REVOCATION_REASONS contains all 4 canonical ID5 reasons");

    for (const reason of REVOCATION_REASONS) {
      check(validateRevocationReason(reason) === reason, `validateRevocationReason accepts "${reason}"`);
    }
    check(throws(() => validateRevocationReason("stolen"), /invalid revocation reason/),
      "validateRevocationReason rejects unknown reasons");
    check(throws(() => validateRevocationReason(""), /invalid revocation reason/),
      "validateRevocationReason rejects empty reason");

    // Create & verify revocation cert
    const defaultCert = createRevocationCert(alice, { now: t0 });
    check(defaultCert.v === CURRENT && defaultCert.kind === ID_REVOKE_KIND
      && defaultCert.reason === "unspecified"
      && defaultCert.revokedAt === "2026-12-06T01:00:00.000Z"
      && !Object.hasOwn(defaultCert, "fingerprint"),
      "createRevocationCert defaults to unspecified reason with canonical schema and no redundant fingerprint");
    for (const secretKey of FORBIDDEN_SECRET_KEYS) {
      check(!Object.hasOwn(defaultCert, secretKey), `revocation cert omits secret key "${secretKey}"`);
    }

    const compCert = createRevocationCert(alice, { reason: "compromised", now: t0 + 5_000 });
    const verObj = verifyRevocationCert(compCert);
    check(verObj.valid === true && verObj.suite === CURRENT && verObj.fingerprint === aliceFp
      && verObj.reason === "compromised" && verObj.identity === alice.identity.pub,
      "verifyRevocationCert validates plain object and derives canonical fingerprint");
    check(verifyRevocationCert(JSON.stringify(compCert)).fingerprint === aliceFp,
      "verifyRevocationCert validates JSON string");
    check(verifyRevocationCert(Buffer.from(JSON.stringify(compCert))).fingerprint === aliceFp,
      "verifyRevocationCert validates Buffer");
    check(verifyRevocationCert(compCert, {
      expectFingerprint: aliceFp,
      expectIdentity: alice.identity.pub,
    }).valid === true,
      "verifyRevocationCert enforces matching expectFingerprint and expectIdentity");
    check(throws(() => verifyRevocationCert(compCert, { expectFingerprint: bobFp }), /expected/),
      "verifyRevocationCert rejects mismatched expectFingerprint");
    check(throws(() => verifyRevocationCert(compCert, { expectIdentity: bob.identity.pub }), /does not match pinned identity/),
      "verifyRevocationCert rejects mismatched expectIdentity");

    // Tamper, extra field, redundant fingerprint, secrets, proto pollution, size cap
    check(throws(() => verifyRevocationCert({ ...compCert, reason: "retired" }), /signature is invalid/),
      "verifyRevocationCert rejects tampered reason");
    check(throws(() => verifyRevocationCert({ ...compCert, revokedAt: "2026-12-06T02:00:00.000Z" }), /signature is invalid/),
      "verifyRevocationCert rejects tampered revokedAt");
    check(throws(() => verifyRevocationCert({ ...compCert, identity: bob.identity.pub }), /signature is invalid/),
      "verifyRevocationCert rejects swapped identity");
    check(throws(() => verifyRevocationCert({ ...compCert, extra: "sneaky" }), /signature is invalid/),
      "verifyRevocationCert rejects injected extra property");
    check(throws(() => verifyRevocationCert({ ...compCert, fingerprint: aliceFp }), /redundant fingerprint/),
      "verifyRevocationCert rejects redundant fingerprint field");
    check(throws(() => verifyRevocationCert({ ...compCert, priv: "leak" }), /forbidden secret field/),
      "verifyRevocationCert rejects forbidden secret field");
    const protoRev = `{"v":2,"kind":"${ID_REVOKE_KIND}","__proto__":{"polluted":true}}`;
    check(throws(() => verifyRevocationCert(protoRev), /forbidden property "__proto__"/),
      "verifyRevocationCert blocks prototype pollution");
    const hugeRev = " ".repeat(ID_REVOKE_MAX_BYTES + 1);
    check(throws(() => verifyRevocationCert(hugeRev), /exceeds maximum size of 32768/),
      "verifyRevocationCert enforces 32 KiB pre-JSON.parse ceiling");

    // Cross-domain separation: a signature over id-card or id-sign cannot verify as id-revoke
    const { sig: _dropSig, ...revBody } = compCert;
    const wrongDomainSig = signWire(
      s2,
      alice.identity.priv,
      Buffer.from(`${s2.domain}/id-card\n${canonical(revBody)}`, "utf8"),
    );
    check(throws(() => verifyRevocationCert({ ...revBody, sig: wrongDomainSig }), /signature is invalid/),
      "signature issued under keyflower/v2/id-card cannot verify as id-revoke");
    const wrongDomainRot = signWire(
      s2,
      alice.identity.priv,
      Buffer.from(`${s2.domain}/id-rotate-old\n${canonical(revBody)}`, "utf8"),
    );
    check(throws(() => verifyRevocationCert({ ...revBody, sig: wrongDomainRot }), /signature is invalid/),
      "signature issued under keyflower/v2/id-rotate-old cannot verify as id-revoke");

    // Key-type substitution (ML-KEM / X25519) rejected
    const kemPub = pubToWire(kemKeypair(s2).publicKey);
    const dhPub = pubToWire(dhKeypair().publicKey);
    check(throws(() => verifyRevocationCert({ ...compCert, identity: kemPub }), /signature is invalid/),
      "verifyRevocationCert rejects substituted ML-KEM key");
    check(throws(() => verifyRevocationCert({ ...compCert, identity: dhPub }), /signature is invalid/),
      "verifyRevocationCert rejects substituted X25519 key");

    // Suite v1 refused (when not CNSA-only)
    if (!CNSA_ONLY) {
      const v1Flower = plant({ label: "v1-rev", suite: 1 });
      check(throws(() => createRevocationCert(v1Flower), /kf migrate/),
        "createRevocationCert refuses suite v1 flower");
    }

    // L4 mock hardware-bound flower can sign revocation cert with zero hw leakage
    const hwFlower = plant({ label: "hw-id5" });
    bindFlower(hwFlower, { provider: "mock" });
    const hwRev = createRevocationCert(hwFlower, { reason: "retired", now: t0 });
    check(verifyRevocationCert(hwRev).fingerprint === identityFingerprint(hwFlower) && !Object.hasOwn(hwRev, "hw"),
      "L4 hardware-bound flower signs valid revocation cert without hw metadata");

    // Local CRL operations & fail-closed persistence
    const crlPath = join(dir, "unit-revoked.json");
    const emptyCrl = loadCrl(crlPath);
    check(emptyCrl.v === CRL_VERSION && emptyCrl.kind === CRL_KIND && Object.keys(emptyCrl.revoked).length === 0,
      "loadCrl returns empty CRL on ENOENT");

    const retiredCert = createRevocationCert(alice, { reason: "retired", now: t0 });
    let imp = importRevocation(emptyCrl, retiredCert, { now: t0 + 1_000 });
    check(imp.action === "added" && isFingerprintRevoked(imp.crl, aliceFp)
      && !isFingerprintCompromised(imp.crl, aliceFp) && !isFingerprintRevoked(imp.crl, bobFp),
      "importRevocation adds retired tombstone and checks revocation accurately");

    // Idempotent re-import
    const impSame = importRevocation(imp.crl, retiredCert, { now: t0 + 2_000 });
    check(impSame.action === "already-revoked", "re-importing identical cert returns already-revoked");

    // Upgrade retired -> compromised
    const impUp = importRevocation(imp.crl, compCert, { now: t0 + 6_000 });
    check(impUp.action === "upgraded" && isFingerprintCompromised(impUp.crl, aliceFp),
      "importRevocation upgrades retired tombstone to compromised");

    // Never downgrade compromised -> retired!
    const laterRetired = createRevocationCert(alice, { reason: "retired", now: t0 + 10_000 });
    const impNoDown = importRevocation(impUp.crl, laterRetired, { now: t0 + 11_000 });
    check(impNoDown.action === "kept-compromised"
      && getRevocationEntry(impNoDown.crl, aliceFp)?.reason === "compromised",
      "importRevocation refuses to downgrade a compromised tombstone to retired");

    saveCrl(crlPath, impNoDown.crl);
    check((statSync(crlPath).mode & 0o777) === 0o600, "saveCrl writes mode 0600 atomically");
    const reloadedCrl = loadCrl(crlPath);
    check(isFingerprintRevoked(reloadedCrl, aliceFp) && isFingerprintCompromised(reloadedCrl, aliceFp)
      && listRevocations(reloadedCrl).length === 1,
      "loadCrl re-verifies persisted tombstones cleanly");

    // Tampered CRL fails closed on load (reason downgrade attack in revoked.json)
    const tamperedCrlObj = JSON.parse(readFileSync(crlPath, "utf8"));
    const normAlice = Object.keys(tamperedCrlObj.revoked)[0];
    tamperedCrlObj.revoked[normAlice].reason = "retired";
    const badCrlPath = join(dir, "tampered-revoked.json");
    writeFileSync(badCrlPath, JSON.stringify(tamperedCrlObj), { mode: 0o600 });
    check(throws(() => loadCrl(badCrlPath), /does not match its signed certificate/),
      "loadCrl fails closed if CRL reason is tampered against signed tombstone");

    // Tampered cert sig inside CRL fails closed
    const badSigCrlObj = JSON.parse(readFileSync(crlPath, "utf8"));
    badSigCrlObj.revoked[normAlice].cert.reason = "retired";
    badSigCrlObj.revoked[normAlice].reason = "retired";
    check(throws(() => parseCrl(badSigCrlObj), /signature is invalid/),
      "parseCrl fails closed if embedded revocation cert signature is invalid");

    // Oversized CRL fails closed before JSON.parse
    const bigCrlPath = join(dir, "oversized-revoked.json");
    writeFileSync(bigCrlPath, " ".repeat(CRL_MAX_BYTES + 16));
    check(throws(() => loadCrl(bigCrlPath), /exceeds maximum size of 2097152/),
      "loadCrl enforces 2 MiB ceiling before JSON.parse");

    // Fail-closed CRL hooks across ID1–ID4 APIs
    const isRevoked = createRevocationChecker(reloadedCrl);
    const aliceCard = exportIdentityCard(alice, { now: t0 });
    const aliceSig = signArtifact(alice, "payload", { now: t0 });
    const ch = createChallenge({ audience: "svc:test", now: t0 });
    const aliceProof = proveChallenge(alice, ch, { now: t0 + 500 });

    check(throws(() => verifyIdentityCard(aliceCard, { now: t0, isRevoked }), /is revoked/),
      "verifyIdentityCard fails closed when signer is in CRL");
    const revInsp = inspectIdentityCard(aliceCard, { now: t0, isRevoked });
    check(revInsp.valid === false && revInsp.signatureValid === true && revInsp.revoked === true,
      "inspectIdentityCard flags revoked card as valid=false, revoked=true");
    check(throws(() => verifyArtifact(aliceSig, "payload", { isRevoked }), /is revoked/),
      "verifyArtifact fails closed when signer is in CRL");
    check(throws(() => verifyChallengeProof(aliceProof, { audience: "svc:test", challenge: ch, now: t0 + 1_000, isRevoked }), /is revoked/),
      "verifyChallengeProof fails closed when prover is in CRL");
    const chVerifier = createChallengeVerifier({ audience: "svc:test", isRevoked });
    const ch2 = chVerifier.issue({ now: t0 });
    const aliceProof2 = proveChallenge(alice, ch2, { now: t0 + 500 });
    check(throws(() => chVerifier.verify(aliceProof2, { now: t0 + 1_000 }), /is revoked/),
      "createChallengeVerifier fails closed when prover is in CRL");

    let store = createTrustStore();
    store = trustPeer(store, "alice", aliceCard, { now: t0 }).store;
    check(throws(() => resolveTrustedPeer(store, "@alice", { now: t0, isRevoked }), /is revoked/),
      "resolveTrustedPeer fails closed when pinned alias is in CRL");
    check(throws(() => resolveExpectTarget("@alice", { trustStore: store, now: t0, isRevoked }), /is revoked/),
      "resolveExpectTarget(@alias) fails closed when pinned alias is in CRL");
    check(throws(() => resolveExpectTarget(aliceFp, { isRevoked }), /is revoked/),
      "resolveExpectTarget(raw-fp) fails closed when fingerprint is in CRL");
    check(listTrustedPeers(store, { now: t0, isRevoked })[0].revoked === true,
      "listTrustedPeers annotates revoked=true when CRL reports peer revoked");
    check(throws(() => trustPeer(createTrustStore(), "alice", aliceCard, { crl: reloadedCrl, now: t0 }), /is revoked/),
      "trustPeer refuses pinning an identity that is already revoked in CRL");
  }

  // -------------------------------------------------------------------------
  // 11. ID5 Pure API — Dual-Signed Rotation (`*.rotate.json`) & Pin Rotation
  // -------------------------------------------------------------------------
  section("11. ID5 Pure API — dual-signed rotation certificates & role separation");
  {
    const s2 = getSuite(CURRENT);
    const aliceOld = plant({ label: "alice-v1-key" });
    const aliceNew = plant({ label: "alice-v2-key" });
    const bob = plant({ label: "bob-other" });
    const oldFp = identityFingerprint(aliceOld);
    const newFp = identityFingerprint(aliceNew);
    const bobFp = identityFingerprint(bob);
    const t0 = Date.parse("2026-12-06T02:00:00.000Z");

    check(validateRotateReason("scheduled-rotation") === "scheduled-rotation",
      "validateRotateReason accepts printable ASCII reason");
    check(throws(() => validateRotateReason("   "), /rotation reason/),
      "validateRotateReason rejects blank reason");
    check(throws(() => validateRotateReason("bad\nline"), /rotation reason/),
      "validateRotateReason rejects control characters");

    const rotCert = createRotationCert(aliceOld, aliceNew, { reason: "annual-key-roll", now: t0 });
    check(rotCert.v === CURRENT && rotCert.kind === ID_ROTATE_KIND
      && rotCert.oldIdentity === aliceOld.identity.pub
      && rotCert.newIdentity === aliceNew.identity.pub
      && rotCert.reason === "annual-key-roll"
      && !Object.hasOwn(rotCert, "fingerprint")
      && !Object.hasOwn(rotCert, "oldFingerprint")
      && !Object.hasOwn(rotCert, "newFingerprint"),
      "createRotationCert builds canonical dual-signed rotation cert without redundant fingerprints");
    for (const secretKey of FORBIDDEN_SECRET_KEYS) {
      check(!Object.hasOwn(rotCert, secretKey), `rotation cert omits secret key "${secretKey}"`);
    }

    const verRot = verifyRotationCert(rotCert);
    check(verRot.valid === true && verRot.oldFingerprint === oldFp && verRot.newFingerprint === newFp
      && verRot.reason === "annual-key-roll",
      "verifyRotationCert verifies both ML-DSA-87 signatures and derives both fingerprints");
    check(verifyRotationCert(JSON.stringify(rotCert), {
      expectOldFingerprint: oldFp,
      expectOldIdentity: aliceOld.identity.pub,
      expectNewFingerprint: newFp,
      expectNewIdentity: aliceNew.identity.pub,
    }).valid === true,
      "verifyRotationCert enforces matching expectOld/expectNew fingerprints and SPKIs");

    // Self-rotation refused (oldIdentity === newIdentity)
    check(throws(() => createRotationCert(aliceOld, aliceOld, { now: t0 }), /distinct oldIdentity and newIdentity/),
      "createRotationCert rejects oldIdentity === newIdentity");
    const selfBody = {
      v: CURRENT,
      kind: ID_ROTATE_KIND,
      oldIdentity: aliceOld.identity.pub,
      newIdentity: aliceOld.identity.pub,
      rotatedAt: new Date(t0).toISOString(),
      reason: "self",
    };
    const selfRot = {
      ...selfBody,
      oldSig: signWire(s2, aliceOld.identity.priv, Buffer.from(`${s2.domain}/id-rotate-old\n${canonical(selfBody)}`, "utf8")),
      newSig: signWire(s2, aliceOld.identity.priv, Buffer.from(`${s2.domain}/id-rotate-new\n${canonical(selfBody)}`, "utf8")),
    };
    check(throws(() => verifyRotationCert(selfRot), /identical oldIdentity and newIdentity/),
      "verifyRotationCert rejects oldIdentity === newIdentity even when both signatures verify");

    // Role separation: swapping oldSig and newSig fails; signing under opposite prefix fails
    check(throws(() => verifyRotationCert({ ...rotCert, oldSig: rotCert.newSig, newSig: rotCert.oldSig }), /oldSig is invalid/),
      "verifyRotationCert rejects swapped oldSig / newSig");
    const { oldSig: _o, newSig: _n, ...rotBody } = rotCert;
    const swappedPrefixOld = signWire(s2, aliceOld.identity.priv, Buffer.from(`${s2.domain}/id-rotate-new\n${canonical(rotBody)}`, "utf8"));
    const swappedPrefixNew = signWire(s2, aliceNew.identity.priv, Buffer.from(`${s2.domain}/id-rotate-old\n${canonical(rotBody)}`, "utf8"));
    check(throws(() => verifyRotationCert({ ...rotBody, oldSig: swappedPrefixOld, newSig: rotCert.newSig }), /oldSig is invalid/),
      "signature under id-rotate-new prefix cannot verify as oldSig");
    check(throws(() => verifyRotationCert({ ...rotBody, oldSig: rotCert.oldSig, newSig: swappedPrefixNew }), /newSig is invalid/),
      "signature under id-rotate-old prefix cannot verify as newSig");

    // Tamper, extra field, redundant fp, secrets, proto pollution, size cap
    check(throws(() => verifyRotationCert({ ...rotCert, reason: "tampered" }), /oldSig is invalid/),
      "verifyRotationCert rejects tampered reason");
    check(throws(() => verifyRotationCert({ ...rotCert, newIdentity: bob.identity.pub }), /oldSig is invalid/),
      "verifyRotationCert rejects substituted newIdentity");
    check(throws(() => verifyRotationCert({ ...rotCert, oldFingerprint: oldFp }), /redundant oldFingerprint/),
      "verifyRotationCert rejects redundant oldFingerprint");
    check(throws(() => verifyRotationCert({ ...rotCert, rootKey: "deadbeef" }), /forbidden secret field/),
      "verifyRotationCert rejects forbidden secret field");
    check(throws(() => verifyRotationCert(" ".repeat(ID_ROTATE_MAX_BYTES + 1)), /exceeds maximum size of 65536/),
      "verifyRotationCert enforces 64 KiB pre-JSON.parse ceiling");

    // CRL interaction: superseded/retired old key still allows rotation; compromised old key invalidates it; revoked new key rejected
    const supersededCrl = importRevocation(
      createCrl(),
      createRevocationCert(aliceOld, { reason: "superseded", now: t0 }),
      { now: t0 },
    ).crl;
    check(verifyRotationCert(rotCert, { crl: supersededCrl }).valid === true,
      "verifyRotationCert allows rotation when outgoing key is revoked as superseded (non-compromised)");

    const compromisedOldCrl = importRevocation(
      createCrl(),
      createRevocationCert(aliceOld, { reason: "compromised", now: t0 }),
      { now: t0 },
    ).crl;
    check(throws(() => verifyRotationCert(rotCert, { crl: compromisedOldCrl }), /outgoing identity .* is revoked as compromised/),
      "verifyRotationCert invalidates rotation when outgoing key is revoked as compromised");

    const revokedNewCrl = importRevocation(
      createCrl(),
      createRevocationCert(aliceNew, { reason: "retired", now: t0 }),
      { now: t0 },
    ).crl;
    check(throws(() => verifyRotationCert(rotCert, { crl: revokedNewCrl }), /incoming identity .* is revoked/),
      "verifyRotationCert rejects rotation into an already-revoked incoming key");

    // Trust store rotation via trustPeer(..., { rotationCert }) AND rotateTrustedPeer(...)
    const oldCard = exportIdentityCard(aliceOld, { now: t0 });
    const newCard = exportIdentityCard(aliceNew, { now: t0 });
    let store = trustPeer(createTrustStore(), "alice", oldCard, {
      scopes: ["sign", "auth"],
      note: "pinned in person",
      now: t0,
    }).store;

    check(throws(() => trustPeer(store, "alice", newCard, { now: t0 + 1_000 }), /refusing silent overwrite/),
      "trustPeer refuses overwriting @alice with aliceNew without force or rotationCert");

    const rotatedViaTrust = trustPeer(store, "alice", newCard, {
      scopes: ["sign", "auth", "tunnel"],
      rotationCert: rotCert,
      crl: supersededCrl,
      now: t0 + 1_000,
    });
    check(rotatedViaTrust.action === "rotated"
      && rotatedViaTrust.previousFingerprint === oldFp
      && rotatedViaTrust.entry.fingerprint === newFp
      && rotatedViaTrust.entry.identity === aliceNew.identity.pub,
      "trustPeer rotates @alice without force when given a valid rotationCert");

    // Wrong rotation cert (bob -> aliceNew) cannot rotate @alice (pinned to aliceOld)
    const bobToNew = createRotationCert(bob, aliceNew, { now: t0 });
    check(throws(() => trustPeer(store, "alice", newCard, { rotationCert: bobToNew, now: t0 + 1_000 }), /outgoing fingerprint/),
      "trustPeer rejects rotationCert whose oldIdentity does not match the currently pinned key");

    // Compromised old key in CRL blocks trustPeer rotation
    check(throws(() => trustPeer(store, "alice", newCard, {
      rotationCert: rotCert,
      crl: compromisedOldCrl,
      now: t0 + 1_000,
    }), /revoked as compromised/),
      "trustPeer refuses rotation when outgoing key is compromised in CRL");

    // Direct cardless rotation via rotateTrustedPeer preserves scopes & note
    const directRot = rotateTrustedPeer(store, "alice", rotCert, { crl: supersededCrl, now: t0 + 2_000 });
    check(directRot.action === "rotated"
      && directRot.entry.fingerprint === newFp
      && directRot.entry.scopes.join(",") === "sign,auth"
      && directRot.entry.note === "pinned in person",
      "rotateTrustedPeer rotates @alice directly from rotation cert and preserves scopes & note");

    // Suite v1 refused (when not CNSA-only)
    if (!CNSA_ONLY) {
      const v1Flower = plant({ label: "v1-rot", suite: 1 });
      check(throws(() => createRotationCert(v1Flower, aliceNew), /kf migrate/),
        "createRotationCert refuses suite v1 outgoing flower");
      check(throws(() => createRotationCert(aliceOld, v1Flower), /kf migrate/),
        "createRotationCert refuses suite v1 incoming flower");
    }
  }

  // -------------------------------------------------------------------------
  // 12. ID5 CLI End-to-End — revoke, rotate, crl & fail-closed precedence
  // -------------------------------------------------------------------------
  section("12. ID5 CLI E2E — revoke/rotate/crl & fail-closed revocation precedence");
  {
    const pass = "id5-cli-passphrase";
    const newPass = "id5-new-flower-passphrase";
    const kfHome = join(dir, "kf-home-id5");
    const envHome = { KEYFLOWER_PASSPHRASE: pass, KEYFLOWER_HOME: kfHome };

    const aliceOldF = join(dir, "id5-alice-old.flower");
    const aliceNewF = join(dir, "id5-alice-new.flower");
    const bobF = join(dir, "id5-bob.flower");
    const carolF = join(dir, "id5-carol.flower");
    check(kf(["plant", "--label", "alice-old", "-f", aliceOldF], { env: envHome }).status === 0,
      "plant alice-old flower for ID5 CLI");
    check(kf(["plant", "--label", "alice-new", "-f", aliceNewF], { env: { ...envHome, KEYFLOWER_PASSPHRASE: newPass } }).status === 0,
      "plant alice-new flower (separate passphrase) for ID5 CLI");
    check(kf(["plant", "--label", "bob", "-f", bobF], { env: envHome }).status === 0,
      "plant bob flower for ID5 CLI");
    check(kf(["plant", "--label", "carol", "-f", carolF], { env: envHome }).status === 0,
      "plant carol flower for ID5 CLI");

    const oldCardFile = join(dir, "id5-alice-old.id.json");
    const newCardFile = join(dir, "id5-alice-new.id.json");
    const bobCardFile = join(dir, "id5-bob.id.json");
    kf(["id", "export", "-f", aliceOldF, "-o", oldCardFile], { env: envHome });
    kf(["id", "export", "-f", aliceNewF, "-o", newCardFile], { env: { ...envHome, KEYFLOWER_PASSPHRASE: newPass } });
    kf(["id", "export", "-f", bobF, "-o", bobCardFile], { env: envHome });

    const oldFp = verifyIdentityCard(readFileSync(oldCardFile, "utf8")).fingerprint;
    const newFp = verifyIdentityCard(readFileSync(newCardFile, "utf8")).fingerprint;
    const bobFp = verifyIdentityCard(readFileSync(bobCardFile, "utf8")).fingerprint;

    // 12a. Dual-signed rotation via CLI (separate passphrases via KEYFLOWER_PASSPHRASE + KEYFLOWER_NEW_PASSPHRASE)
    const rotFile = join(dir, "alice.rotate.json");
    let r = kf(
      ["id", "rotate", "--old", aliceOldF, "--new", aliceNewF, "--reason", "planned-roll", "-o", rotFile, "--json"],
      { env: { ...envHome, KEYFLOWER_NEW_PASSPHRASE: newPass } },
    );
    check(r.status === 0 && existsSync(rotFile) && (statSync(rotFile).mode & 0o777) === 0o644,
      "kf id rotate writes mode 0644 dual-signed rotation cert");
    const rotOut = JSON.parse(r.stdout);
    check(rotOut.rotated === true && rotOut.oldFingerprint === oldFp && rotOut.newFingerprint === newFp,
      "kf id rotate --json reports old and new fingerprints");

    // Pin @alice to aliceOld, then rotate via `kf id trust alice <newCard> --rotation` WITHOUT --force
    r = kf(["id", "trust", "alice", oldCardFile, "--scopes", "pollen,tunnel,sign,auth"], { env: envHome });
    check(r.status === 0, "kf id trust pins @alice to alice-old");
    r = kf(["id", "trust", "alice", newCardFile], { env: envHome });
    check(r.status === 1 && /refusing silent overwrite/.test(r.stderr),
      "kf id trust refuses silent overwrite of @alice without --force or --rotation");

    r = kf(["id", "verify-rotation", rotFile, "--expect-old", "@alice", "--expect-new", newFp, "--json"], { env: envHome });
    check(r.status === 0 && JSON.parse(r.stdout).valid === true,
      "kf id verify-rotation verifies dual-signed cert against @alice and newFp");

    r = kf(["id", "trust", "alice", newCardFile, "--rotation", rotFile, "--json"], { env: envHome });
    check(r.status === 0 && JSON.parse(r.stdout).action === "rotated"
      && JSON.parse(r.stdout).peer.fingerprint === newFp,
      "kf id trust @alice <new.id.json> --rotation rotates pin without --force");

    // Also test cardless rotation on a second alias `@alice-direct`
    kf(["id", "trust", "alice-direct", oldCardFile, "--scopes", "sign,auth", "--note", "keep-me"], { env: envHome });
    r = kf(["id", "trust", "alice-direct", "--rotation", rotFile, "--json"], { env: envHome });
    const directOut = r.status === 0 ? JSON.parse(r.stdout) : null;
    check(directOut?.action === "rotated" && directOut?.peer?.fingerprint === newFp
      && directOut?.peer?.scopes?.join(",") === "sign,auth" && directOut?.peer?.note === "keep-me",
      "kf id trust <alias> --rotation performs cardless rotation and preserves scopes & note");

    // 12b. Offline pre-generated revocation (`--prepare` -> mode 0600) & published revocation (`0644`)
    const preparedRevFile = join(dir, "bob-prepared.revoke.json");
    r = kf(["id", "revoke", "--prepare", "--reason", "compromised", "-o", preparedRevFile, "-f", bobF, "--json"], { env: envHome });
    check(r.status === 0 && existsSync(preparedRevFile) && (statSync(preparedRevFile).mode & 0o777) === 0o600,
      "kf id revoke --prepare writes mode 0600 offline revocation cert");
    check(JSON.parse(r.stdout).prepared === true && JSON.parse(r.stdout).mode === "0600",
      "kf id revoke --prepare --json reports prepared=true, mode=0600");

    const pubRevFile = join(dir, "alice-old.revoke.json");
    r = kf(["id", "revoke", "--reason", "compromised", "-o", pubRevFile, "-f", aliceOldF], { env: envHome });
    check(r.status === 0 && (statSync(pubRevFile).mode & 0o777) === 0o644,
      "kf id revoke (published) writes mode 0644 revocation cert");

    r = kf(["id", "crl", "verify", preparedRevFile, "--expect", bobFp, "--json"], { env: envHome });
    check(r.status === 0 && JSON.parse(r.stdout).valid === true && JSON.parse(r.stdout).reason === "compromised",
      "kf id crl verify validates revocation certificate");

    // Prepare bob's artifacts BEFORE revoking bob in CRL
    kf(["id", "trust", "bob", bobCardFile, "--scopes", "pollen,tunnel,sign,auth"], { env: envHome });
    const bobPayload = join(dir, "bob-msg.txt");
    writeFileSync(bobPayload, "hello from bob");
    const bobSigFile = join(dir, "bob-msg.txt.kfsig");
    kf(["id", "sign", bobPayload, "--context", "deploy", "-o", bobSigFile, "-f", bobF], { env: envHome });
    const bobChFile = join(dir, "bob.challenge.json");
    const bobProofFile = join(dir, "bob.proof.json");
    kf(["id", "challenge", "--audience", "svc:id5", "-o", bobChFile], { env: envHome });
    kf(["id", "prove", bobChFile, "-o", bobProofFile, "-f", bobF], { env: envHome });
    const bobPollenFile = join(dir, "bob.pollen.json");
    const bobPrekeyFile = join(dir, "bob.prekey");
    kf(["live", "prekey", "-f", bobF, "-o", bobPrekeyFile, "--pollen", bobPollenFile], { env: envHome });
    const bobChatSession = join(dir, "bob-chat.session");
    const bobInviteFile = join(dir, "bob-chat.invite.json");
    kf(["chat", "start", "--role", "responder", "-f", bobF, "-s", bobChatSession, "--invite", bobInviteFile, "--allow-unpinned"], { env: envHome });

    // Confirm bob is NOT revoked yet
    r = kf(["id", "crl", "check", "@bob", "--json"], { env: envHome });
    check(r.status === 0 && JSON.parse(r.stdout).revoked === false,
      "kf id crl check @bob exits 0 before revocation is imported");

    // Import bob's prepared revocation cert via stdin (`-`) into `<KEYFLOWER_HOME>/revoked.json`
    r = kf(["id", "crl", "import", "-", "--expect", bobFp, "--json"], {
      env: envHome,
      input: readFileSync(preparedRevFile, "utf8"),
    });
    const crlFile = join(kfHome, "revoked.json");
    check(r.status === 0 && existsSync(crlFile) && (statSync(crlFile).mode & 0o777) === 0o600
      && JSON.parse(r.stdout).action === "added",
      "kf id crl import - writes mode 0600 revoked.json");

    r = kf(["id", "crl", "list", "--json"], { env: envHome });
    check(r.status === 0 && JSON.parse(r.stdout).length === 1 && JSON.parse(r.stdout)[0].fingerprint === bobFp,
      "kf id crl list --json lists imported revocation");

    r = kf(["id", "crl", "check", "@bob", "--json"], { env: envHome });
    check(r.status === 1 && JSON.parse(r.stdout).revoked === true && JSON.parse(r.stdout).reason === "compromised",
      "kf id crl check @bob exits 1 and reports revoked=true after import");

    // Also import alice-old compromised cert and verify it invalidates rotFile in CLI
    kf(["id", "crl", "import", pubRevFile], { env: envHome });
    r = kf(["id", "verify-rotation", rotFile], { env: envHome });
    check(r.status === 1 && /revoked as compromised/.test(r.stderr),
      "kf id verify-rotation fails closed once outgoing key is compromised in CRL");

    // 12c. Fail-closed revocation precedence across ALL CLI commands (overrides trusted.json & --expect)
    r = kf(["id", "verify", bobCardFile], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf id verify <card> fails closed for revoked signer (without --expect)");
    r = kf(["id", "verify", bobCardFile, "--expect", "@bob"], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf id verify <card> --expect @bob fails closed (CRL overrides trusted.json)");
    r = kf(["id", "inspect", bobCardFile, "--allow-expired", "--json"], { env: envHome });
    check(r.status === 1 && JSON.parse(r.stdout).revoked === true && JSON.parse(r.stdout).valid === false,
      "kf id inspect flags revoked card and exits 1 even with --allow-expired");
    r = kf(["id", "list"], { env: envHome });
    check(r.status === 0 && /@bob \[REVOKED\]/.test(r.stdout),
      "kf id list annotates revoked peer with [REVOKED]");
    r = kf(["id", "trust", "bob-again", bobCardFile], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf id trust refuses to pin a revoked identity card");

    r = kf(["id", "verify", bobPayload, "--sig", bobSigFile, "--context", "deploy"], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf id verify --sig fails closed for revoked signer (without --expect)");
    r = kf(["id", "verify", bobPayload, "--sig", bobSigFile, "--context", "deploy", "--expect", "@bob"], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf id verify --sig --expect @bob fails closed (CRL overrides trusted.json)");

    r = kf(["id", "verify-proof", bobProofFile, "--audience", "svc:id5", "--challenge", bobChFile], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf id verify-proof fails closed for revoked prover (without --expect)");
    r = kf(["id", "verify-proof", bobProofFile, "--audience", "svc:id5", "--expect", "@bob"], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf id verify-proof --expect @bob fails closed (CRL overrides trusted.json)");

    r = kf(["pollinate", "--peer", bobPollenFile, "-f", carolF], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf pollinate fails closed on revoked peer pollen (without --expect)");
    r = kf(["pollinate", "--peer", bobPollenFile, "--expect", "@bob", "-f", carolF], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf pollinate --expect @bob fails closed (CRL overrides trusted.json)");
    r = kf(["pollinate", "--peer", bobPollenFile, "--expect", bobFp, "-f", carolF], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf pollinate --expect <raw-fp> fails closed (CRL overrides raw --expect)");

    const carolChatSession = join(dir, "carol-chat.session");
    r = kf(["chat", "start", "--role", "initiator", "--invite", bobInviteFile, "-f", carolF, "-s", carolChatSession], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr) && !existsSync(carolChatSession),
      "kf chat start fails closed on revoked invite signer (without --expect; no session written)");
    r = kf(["chat", "start", "--role", "initiator", "--invite", bobInviteFile, "--expect", "@bob", "-f", carolF, "-s", carolChatSession], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf chat start --expect @bob fails closed (CRL overrides trusted.json)");

    const liveInbox = join(dir, "id5-live-in");
    const liveOutbox = join(dir, "id5-live-out");
    mkdirSync(liveInbox, { recursive: true });
    mkdirSync(liveOutbox, { recursive: true });
    r = kf([
      "live", "-f", carolF, "--peer", bobPollenFile,
      "--inbox", liveInbox, "--outbox", liveOutbox, "--ticks", "1",
    ], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf live --peer fails closed on revoked peer pollen");

    const tunnelSession = join(dir, "carol-tunnel.session");
    r = kf([
      "tunnel", "connect", "--connect", "tcp://127.0.0.1:1",
      "--invite", bobInviteFile, "-f", carolF, "-s", tunnelSession,
    ], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr) && !existsSync(tunnelSession),
      "kf tunnel connect fails closed on revoked invite signer (without --expect)");

    r = kf([
      "mcp", "connect", "--connect", "tcp://127.0.0.1:1",
      "--invite", bobInviteFile, "--expect", "@bob", "-f", carolF, "-s", tunnelSession,
    ], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf mcp connect --expect @bob fails closed on revoked peer");
  }

  // -------------------------------------------------------------------------
  // 13. ID5 L7 Garden Bridge — `kf garden retire --emit-revocation` & CRL override
  // -------------------------------------------------------------------------
  section("13. ID5 L7 Garden Bridge — garden retire --emit-revocation & CRL override");
  {
    const pass = "id5-garden-pass";
    const kfHome = join(dir, "kf-home-garden-id5");
    const envHome = { KEYFLOWER_PASSPHRASE: pass, KEYFLOWER_HOME: kfHome };
    const gdir = join(dir, "id5-garden");

    check(kf(["garden", "init", "--name", "id5-g", "--topology", "mesh", "-d", gdir], { env: envHome }).status === 0,
      "kf garden init succeeds for ID5");
    check(kf(["garden", "plant", "alpha", "-d", gdir], { env: envHome }).status === 0,
      "kf garden plant alpha succeeds");
    check(kf(["garden", "plant", "beta", "-d", gdir], { env: envHome }).status === 0,
      "kf garden plant beta succeeds");
    check(kf(["garden", "link", "alpha", "beta", "-d", gdir], { env: envHome }).status === 0,
      "kf garden link alpha beta succeeds");
    check(kf(["garden", "policy", "grant", "beta", "--tools", "search", "-d", gdir], { env: envHome }).status === 0,
      "kf garden policy grant beta succeeds");

    // Export beta's public card and detached signature BEFORE retiring beta
    const betaFlowerPath = join(gdir, "plots", "beta.flower");
    const betaCardFile = join(dir, "beta-garden.id.json");
    const betaPayload = join(dir, "beta-art.txt");
    const betaSigFile = join(dir, "beta-art.txt.kfsig");
    writeFileSync(betaPayload, "signed by garden plot beta");
    kf(["id", "export", "-f", betaFlowerPath, "-o", betaCardFile], { env: envHome });
    kf(["id", "sign", betaPayload, "-o", betaSigFile, "-f", betaFlowerPath], { env: envHome });
    const betaFp = verifyIdentityCard(readFileSync(betaCardFile, "utf8")).fingerprint;
    kf(["id", "trust", "beta", betaCardFile, "--scopes", "pollen,tunnel,sign,auth"], { env: envHome });

    // Confirm beta's card & sig currently verify
    check(kf(["id", "verify", betaCardFile, "--expect", "@beta"], { env: envHome }).status === 0,
      "beta card verifies against @beta before garden retirement");

    // First verify CRL overrides garden.json for `kf mcp connect --garden` BEFORE retiring!
    const preRevCert = createRevocationCert(restore(readFileSync(betaFlowerPath, "utf8").trim(), pass), { reason: "retired" });
    const customCrlPath = join(dir, "garden-override-crl.json");
    saveCrl(customCrlPath, importRevocation(createCrl(), preRevCert).crl);
    let r = kf([
      "mcp", "connect", "--connect", "tcp://127.0.0.1:1",
      "--garden", gdir, "--plot", "alpha", "--peer", "beta",
      "--crl", customCrlPath,
    ], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "kf mcp connect --garden fails closed when peer is in local CRL (overrides garden.json)");

    // Fail closed if retireInGarden --emit-revocation is called without passphrase
    check(throws(() => retireInGarden(gdir, "beta", null, {
      scrub: true,
      emitRevocation: join(dir, "should-not-exist.revoke.json"),
    }), /requires the plot passphrase/),
      "retireInGarden refuses --emit-revocation without passphrase before scrubbing");
    check(existsSync(betaFlowerPath),
      "failed retireInGarden with --emit-revocation leaves plot flower intact");

    // Now retire beta with --scrub --emit-revocation --reason compromised
    const emittedRevFile = join(dir, "beta-retired.revoke.json");
    r = kf([
      "garden", "retire", "beta", "--scrub",
      "--emit-revocation", emittedRevFile,
      "--reason", "compromised",
      "-d", gdir,
    ], { env: envHome });
    check(r.status === 0 && existsSync(emittedRevFile) && !existsSync(betaFlowerPath),
      "kf garden retire --scrub --emit-revocation writes cert before scrubbing plot flower");
    check((statSync(emittedRevFile).mode & 0o777) === 0o644,
      "emitted garden revocation cert is mode 0644");

    const verEmitted = verifyRevocationCert(readFileSync(emittedRevFile, "utf8"));
    check(verEmitted.valid === true && verEmitted.fingerprint === betaFp && verEmitted.reason === "compromised",
      "emitted garden revocation cert verifies under beta's fingerprint and reason");

    // External peer imports the emitted revocation cert -> beta's card & detached sig fail closed
    r = kf(["id", "crl", "import", emittedRevFile], { env: envHome });
    check(r.status === 0, "external peer imports garden-emitted revocation cert into local CRL");
    r = kf(["id", "verify", betaCardFile, "--expect", "@beta"], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "beta card is rejected fail-closed after importing garden-emitted revocation");
    r = kf(["id", "verify", betaPayload, "--sig", betaSigFile, "--expect", "@beta"], { env: envHome });
    check(r.status === 1 && /is revoked/.test(r.stderr),
      "beta detached signature is rejected fail-closed after importing garden-emitted revocation");

    // Confirm garden MCP policy also revoked beta
    const polInfo = JSON.parse(kf(["garden", "policy", "show", "--json", "-d", gdir], { env: envHome }).stdout);
    check(polInfo.peers.every((p) => p.fingerprint !== betaFp),
      "garden retire simultaneously revoked beta from garden MCP policy");
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
if (fail) process.exit(1);
