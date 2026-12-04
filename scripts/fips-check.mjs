#!/usr/bin/env node
// KEYflower FIPS readiness check — the executable form of CRYPTO-INVENTORY.md
// §M6. It turns that prose checklist into three probes you can run on any host,
// including a real FIPS host, and prints a verdict you can paste back into the
// inventory.
//
//   npm run fips:check
//
// What it canNOT do: tell you a module is CMVP-validated. Validation belongs to
// the crypto provider's vendor (OpenSSL), not to KEYflower, and the only
// authority is the module's certificate. These probes confirm the primitives
// KEYflower needs are USABLE under whatever provider is active, and surface the
// two design questions a FIPS deployment has to answer (provider boundary and
// externally-supplied AES-GCM IVs). Everything is pulled from src/suite.mjs so
// this script names no algorithm and imports no node:crypto (the crypto-agility
// gate scans scripts/ too).

import "../src/guard.mjs";
import { spawnSync } from "node:child_process";
import {
  suite as getSuite, CURRENT, fipsEnabled, cnsaOnly,
  kemKeypair, kemEncapsulate, kemDecapsulate,
  sigKeypair, sign, verify, pubToWire,
  seal, open, randomBytes,
} from "../src/suite.mjs";

const s = getSuite(CURRENT);

let hardFail = false;
const line = (sym, msg) => console.log(`  ${sym} ${msg}`);
const ok = (msg) => line("✓", msg);
const warn = (msg) => line("!", msg);
const bad = (msg) => { line("✗", msg); hardFail = true; };

console.log(`KEYflower FIPS readiness (CRYPTO-INVENTORY.md §M6)`);
console.log(`Node ${process.versions.node}, OpenSSL ${process.versions.openssl}, suite v${CURRENT}`);

// ---------------------------------------------------------------------------
// Check 0: FIPS mode status (informational)
// ---------------------------------------------------------------------------
// getFips() reports whether a FIPS provider is active in THIS process.
// cnsaOnly() is the policy KEYflower applies in that case (v1 refused).
console.log(`\n0. FIPS mode status`);
const fipsNow = fipsEnabled();
if (fipsNow) ok(`this process is in FIPS mode; CNSA-only policy is ${cnsaOnly() ? "ON" : "OFF"}`);
else line("·", `this process is NOT in FIPS mode (CNSA-only policy ${cnsaOnly() ? "forced ON via env" : "off"})`);

// Can this Node build enter FIPS mode at all? Ask a child with --force-fips.
// Official Node 24 binaries statically link OpenSSL without a FIPS provider, so
// this exits non-zero with "requires an active OpenSSL provider named fips".
const probe = spawnSync(process.execPath, ["--force-fips", "-p", "1"], { encoding: "utf8" });
const providerErr = `${probe.stderr || ""}`.toLowerCase();
const canForceFips = probe.status === 0;
if (canForceFips) ok(`this build CAN enter FIPS mode (node --force-fips succeeds) — run: npm run test:fips`);
else if (providerErr.includes("fips")) warn(`this build CANNOT enter FIPS mode: no OpenSSL FIPS provider is linked`);
else warn(`node --force-fips exited ${probe.status}; FIPS provider state unknown`);

// ---------------------------------------------------------------------------
// Check 1: the PQ primitives are usable under the active provider
// ---------------------------------------------------------------------------
// §M6 check 1 asks whether ML-KEM and ML-DSA are inside the validated boundary.
// We cannot read a certificate, but we CAN prove they run under the current
// provider with a real round-trip. On a FIPS host, a provider that excludes
// them would throw here — which is the signal to re-check the boundary.
console.log(`\n1. CNSA 2.0 PQ primitives usable under the active provider`);
try {
  const { publicKey, privateKey } = kemKeypair(s);
  const { sharedKey, ciphertext } = kemEncapsulate(s, pubToWire(publicKey));
  const back = kemDecapsulate(privateKey, ciphertext);
  if (Buffer.from(sharedKey).equals(Buffer.from(back))) ok(`${s.kem} encapsulate/decapsulate round-trip`);
  else bad(`${s.kem} shared secret mismatch`);
} catch (e) { bad(`${s.kem} unavailable under this provider: ${e.message}`); }
try {
  const { publicKey, privateKey } = sigKeypair(s);
  const msg = Buffer.from("keyflower fips-check");
  const sig = sign(s, privateKey, msg);
  if (verify(s, publicKey, msg, sig)) ok(`${s.sig} sign/verify round-trip`);
  else bad(`${s.sig} verify failed on a fresh signature`);
} catch (e) { bad(`${s.sig} unavailable under this provider: ${e.message}`); }

// ---------------------------------------------------------------------------
// Check 2: externally-supplied AES-GCM IVs (FIPS 140-3 SP 800-38D / IG C.H)
// ---------------------------------------------------------------------------
// KEYflower supplies GCM IVs itself (random for files/backups, HKDF-derived in
// the ratchet). FIPS expects IVs generated inside the module or by an approved
// construction; some providers reject an externally supplied IV as non-approved.
// This probe seals + opens with an external nonce: if a FIPS provider refuses
// it, the fix is provider-generated IVs — recorded here so the question is not
// lost.
console.log(`\n2. Externally-supplied ${s.aead} IV (FIPS 140-3 IG C.H)`);
try {
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const pt = Buffer.from("probe");
  const { ciphertext, tag } = seal(s, key, nonce, pt);
  const rt = open(s, key, nonce, ciphertext, tag);
  if (!rt.equals(pt)) bad(`${s.aead} round-trip corrupted plaintext`);
  else if (fipsNow) ok(`${s.aead} accepts an external IV under the active FIPS provider (no IG C.H change needed)`);
  else ok(`${s.aead} external-IV round-trip (non-FIPS; re-run on a FIPS host to confirm the provider accepts it)`);
} catch (e) {
  if (fipsNow) bad(`active FIPS provider REJECTS externally-supplied ${s.aead} IVs — switch to provider-generated IVs (IG C.H): ${e.message}`);
  else bad(`${s.aead} external-IV round-trip failed on a non-FIPS build (unexpected): ${e.message}`);
}

// ---------------------------------------------------------------------------
console.log(`\nVerdict`);
if (hardFail) {
  bad(`one or more required primitive checks FAILED on this host`);
} else if (fipsNow && canForceFips) {
  ok(`running under FIPS and all probes passed — paste this output into CRYPTO-INVENTORY.md §M6`);
} else {
  line("·", `primitive probes passed. FIPS mode is not active on this host, so checks 1 and 2 are`);
  line(" ", `not yet proven against a validated boundary. Re-run on a FIPS host (npm run test:fips).`);
}
console.log(`\nValidation of the crypto module itself belongs to its vendor (OpenSSL), not KEYflower.`);
process.exit(hardFail ? 1 : 0);
