// KEYflower shared agent intent core — zero-dependency tests (`npm run test:intent-core`).
//
// Pinned EIP-712 vectors below were produced independently with ethers v6
// `TypedDataEncoder` and exercise every supported field type (address, uint*,
// bytes*, bytes, string, bool) plus salted EIP712Domain.

import { plant, identityFingerprint } from "../keyflower.mjs";
import {
  ZERO_ADDRESS,
  ZERO_BYTES32,
  UINT64_MAX,
  UINT256_MAX,
  L1_PQ_SPKI_BYTES,
  L1_PQ_SIG_BYTES,
  padWord,
  uintWord,
  addrWord,
  functionSelector,
  normalizeAddress,
  normalizeUint,
  assertBytes32,
  assertSig65,
  normalizeHexBytes,
  validateReason,
  validateEvidence,
  evidenceDigest,
  fingerprintToBytes16,
  encodeDynamicTailArgs,
  eip712TypeString,
  eip712TypeHash,
  encodeEip712Word,
  eip712DomainSeparator,
  eip712StructHash,
  eip712Digest,
  eip712TypedData,
  safeDomainSeparator,
  safeMessageTypedData,
  safeMessageHash,
  packSafeSignatures,
  attestationOf,
  signPqDocument,
  verifyPqDocument,
  matchOnChainEvent,
  verifyRelayerBundle,
  identityPqKeyDigest,
  l1PqMessage,
  signL1PqAuth,
  verifyL1PqAuth,
  encodeVerifyKeyflowerCalldata,
  encodeKeyflowerDigestCalldata,
} from "../agent/intent-core.mjs";
import { suite as getSuite, CURRENT } from "../src/suite.mjs";

let pass = 0, fail = 0;
const check = (cond, msg) => {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
};
const section = (t) => console.log(`\n${t}`);
const throws = (fn, re, msg) => {
  try { fn(); check(false, `${msg} (did not throw)`); }
  catch (e) { check(re.test(e.message), `${msg}${re.test(e.message) ? "" : ` (got: ${e.message})`}`); }
};

const A = (n) => `0x${String(n).repeat(40)}`;

// ---------------------------------------------------------------------------
section("1. Generic EIP-712 encoder vectors (independent: ethers v6)");
{
  const domain = {
    name: "KEYflower Spend Module",
    version: "1",
    chainId: "43113",
    verifyingContract: A(1),
  };
  const domainWithSalt = { ...domain, salt: `0x${"77".repeat(32)}` };
  const fields = [
    { name: "account", type: "address" },
    { name: "action", type: "uint8" },
    { name: "selector", type: "bytes4" },
    { name: "amount", type: "uint256" },
    { name: "memo", type: "string" },
    { name: "data", type: "bytes" },
    { name: "urgent", type: "bool" },
    { name: "pqAttestation", type: "bytes32" },
    { name: "nonce", type: "uint64" },
  ];
  const msg = {
    account: A(2),
    action: 2,
    selector: "0xa9059cbb",
    amount: "250000000",
    memo: "api invoice #42",
    data: "0xdeadbeef",
    urgent: true,
    pqAttestation: `0x${"ef".repeat(32)}`,
    nonce: "9",
  };

  const ts = eip712TypeString("SampleIntent", fields);
  check(
    ts === "SampleIntent(address account,uint8 action,bytes4 selector,uint256 amount,string memo,bytes data,bool urgent,bytes32 pqAttestation,uint64 nonce)",
    "eip712TypeString formats canonical EIP-712 type string",
  );
  check(/^0x[0-9a-f]{64}$/.test(eip712TypeHash(ts)), "eip712TypeHash returns 32-byte hex hash");

  const domSep = eip712DomainSeparator(domain);
  const domSaltSep = eip712DomainSeparator(domainWithSalt);
  const sh = eip712StructHash("SampleIntent", fields, msg);
  const dig = eip712Digest(domSep, sh);
  const digSalt = eip712Digest(domSaltSep, sh);

  check(domSep === "0x7b2ede0a3772de493346039954fc7c5d5de403ffb6711a38755d236680e2da48", "eip712DomainSeparator matches ethers v6");
  check(domSaltSep === "0xc5f78cc8fae2300e4158b734580509f494ae18896c532c83bd2ef7d20835f8c0", "salted eip712DomainSeparator matches ethers v6");
  check(sh === "0x80d61d8a6b1cb854e77e95b25930dd64c8fe7230312f3a4c96d14cfa5021bbd1", "eip712StructHash (mixed types incl. bytes4/string/bytes/bool) matches ethers v6");
  check(dig === "0x5ba3ffeda88e18200b57482348e6b9d6233c0cc4b31d01eeacb278dfcb39ee2d", "eip712Digest matches ethers v6");
  check(digSalt === "0x348b163097322746e5bf3233028e464992a83ea9e163430c35ec814343d1afb1", "salted eip712Digest matches ethers v6");

  const td = eip712TypedData({ domain, primaryType: "SampleIntent", fields, message: msg });
  check(td.primaryType === "SampleIntent" && td.types.SampleIntent.length === 9 && td.domain.chainId === "43113", "eip712TypedData builds ethers/viem shape");

  // Error guards
  throws(() => eip712DomainSeparator({}), /at least one field/, "empty EIP-712 domain rejected");
  throws(() => encodeEip712Word("uint8", 256, "x"), /out of range/, "uint8 overflow rejected");
  throws(() => encodeEip712Word("bytes4", "0x1234", "sel"), /exactly 4 bytes/, "wrong bytes4 length rejected");
  throws(() => encodeEip712Word("bool", "true", "flag"), /boolean/, "non-boolean rejected");
  throws(() => encodeEip712Word("int256", "1", "signed"), /unsupported/, "unsupported EIP-712 type rejected");
  throws(() => eip712StructHash("SampleIntent", fields, { account: A(2) }), /missing/, "missing EIP-712 message field rejected");
}

// ---------------------------------------------------------------------------
section("2. Validators, ABI helpers & Safe ERC-1271 helpers");
{
  check(normalizeAddress(`0x${"AB".repeat(20)}`) === `0x${"ab".repeat(20)}`, "normalizeAddress lowercases");
  check(normalizeUint(42n, "n", UINT64_MAX) === "42" && normalizeUint(UINT256_MAX, "n") === UINT256_MAX.toString(), "normalizeUint handles bigint & max bounds");
  check(assertBytes32(ZERO_BYTES32, "z", { allowZero: true }) === ZERO_BYTES32, "assertBytes32 allowZero accepts zero");
  throws(() => assertBytes32(ZERO_BYTES32, "z"), /non-zero/, "assertBytes32 rejects zero by default");
  const sig65 = `0x${"11".repeat(32)}${"22".repeat(32)}1b`;
  check(assertSig65(sig65) === sig65, "assertSig65 accepts 65-byte sig");
  throws(() => assertSig65("0x1234"), /65-byte/, "assertSig65 rejects short sig");
  check(normalizeHexBytes("0xABCD", "b", { exactLen: 2 }) === "abcd", "normalizeHexBytes strips 0x and lowercases");
  throws(() => normalizeHexBytes("0xabc", "b"), /even-length/, "odd-length hex rejected");
  throws(() => normalizeHexBytes("0xabcd", "b", { maxLen: 1 }), /exceeds/, "maxLen enforced");
  check(padWord("ff").length === 64 && uintWord(16) === "0".repeat(62) + "10" && addrWord(A(3)) === "0".repeat(24) + "3".repeat(40), "padWord/uintWord/addrWord");
  check(functionSelector("transfer(address,uint256)") === "a9059cbb", "functionSelector matches ERC-20 transfer selector");
  check(encodeDynamicTailArgs(1, ["deadbeef"]).startsWith(uintWord(64)), "encodeDynamicTailArgs computes head offset");
  check(validateReason("line1\nline2") === "line1\nline2", "validateReason allows printable ASCII + newlines");
  throws(() => validateReason("bad\x00null"), /printable ASCII/, "validateReason rejects NUL");
  const s = getSuite(CURRENT);
  const d = evidenceDigest("invoice-42");
  check(validateEvidence(s, [{ label: "invoice", digest: d }]).length === 1, "validateEvidence accepts suite digest");
  throws(() => validateEvidence(s, [{ label: "x", digest: "deadbeef" }]), /lowercase hex/, "validateEvidence rejects short digest");
  check(safeDomainSeparator({ chainId: 43113, safe: A(8) }) === "0xb3af05bdffff818f29c949b47c52d228f44a92193e1bd85bcdede827d07e66a0", "safeDomainSeparator matches ethers");
  const tdSafe = safeMessageTypedData({ chainId: 43113, safe: A(8), digest: `0x${"aa".repeat(32)}` });
  check(tdSafe.primaryType === "SafeMessage" && /^0x[0-9a-f]{64}$/.test(safeMessageHash({ chainId: 43113, safe: A(8), digest: `0x${"aa".repeat(32)}` })), "safeMessageTypedData / safeMessageHash");
  const packed = packSafeSignatures([
    { signer: A(9), signature: `0x${"aa".repeat(32)}${"bb".repeat(32)}1c` },
    { signer: A(1), signature: sig65 },
  ]);
  check(packed.startsWith(sig65) && packed.length === 2 + 260, "packSafeSignatures sorts ascending by owner address");
}

// ---------------------------------------------------------------------------
section("3. Parameterized PQ document sign/verify & cross-domain isolation");
const flower = plant({ label: "wallet-agent" });
const FP = identityFingerprint(flower);
const TEST_KIND = "keyflower/test-profile/v1";
const TEST_PURPOSE = "test-profile-intent";
const TEST_BODY_KEYS = new Set(["v", "kind", "chainId", "account", "target", "amount", "deadline", "identity", "issuedAt", "reason", "evidence"]);
const normalizeTestFields = (f) => ({
  chainId: normalizeUint(f.chainId, "chainId", UINT256_MAX),
  account: normalizeAddress(f.account, "account"),
  target: normalizeAddress(f.target, "target"),
  amount: normalizeUint(f.amount, "amount", UINT256_MAX),
  deadline: normalizeUint(f.deadline, "deadline", UINT64_MAX),
});

let signedDoc;
{
  const fields = normalizeTestFields({ chainId: 43113, account: A(1), target: A(2), amount: "500000", deadline: 4_000_000_000 });
  const ev = evidenceDigest("api-bill-2026-12");
  signedDoc = signPqDocument(flower, {
    kind: TEST_KIND,
    purpose: TEST_PURPOSE,
    fields,
    reason: "Pay monthly RPC invoice",
    evidence: [{ label: "invoice", digest: ev }],
    now: Date.UTC(2026, 11, 20),
    label: "spend intent",
  });
  check(signedDoc.fingerprint === FP && signedDoc.doc.kind === TEST_KIND, "signPqDocument signs custom kind & purpose");
  check(attestationOf(signedDoc.doc) === signedDoc.attestation, "attestationOf is deterministic keccak256(canonical(doc))");

  const v = verifyPqDocument(signedDoc.doc, {
    kind: TEST_KIND,
    purpose: TEST_PURPOSE,
    bodyKeys: TEST_BODY_KEYS,
    normalizeFields: normalizeTestFields,
    label: "spend intent",
    expectFingerprint: FP,
    expectIdentity: flower.identity.pub,
    requireUnexpired: true,
    now: Date.UTC(2026, 11, 20),
  });
  check(v.valid === true && v.attestation === signedDoc.attestation && v.fields.amount === "500000", "verifyPqDocument verifies valid doc");

  // Cross-purpose domain separation: same doc MUST fail under a different purpose!
  throws(() => verifyPqDocument(signedDoc.doc, {
    kind: TEST_KIND,
    purpose: "erc3643-intent",
    bodyKeys: TEST_BODY_KEYS,
    normalizeFields: normalizeTestFields,
    label: "spend intent",
  }), /signature is invalid/, "domain separation rejects verification under a different purpose");

  // Cross-kind rejection
  throws(() => verifyPqDocument(signedDoc.doc, {
    kind: "keyflower/other/v1",
    purpose: TEST_PURPOSE,
    bodyKeys: TEST_BODY_KEYS,
    normalizeFields: normalizeTestFields,
    label: "spend intent",
  }), /unexpected spend intent kind/, "mismatched kind rejected");

  // Tamper, unknown field, missing field, non-canonical casing, expiry, CRL, pinned identity
  throws(() => verifyPqDocument({ ...signedDoc.doc, amount: "500001" }, { kind: TEST_KIND, purpose: TEST_PURPOSE, bodyKeys: TEST_BODY_KEYS, normalizeFields: normalizeTestFields, label: "spend intent" }), /signature is invalid/, "tampered field rejected");
  throws(() => verifyPqDocument({ ...signedDoc.doc, injected: 1 }, { kind: TEST_KIND, purpose: TEST_PURPOSE, bodyKeys: TEST_BODY_KEYS, normalizeFields: normalizeTestFields, label: "spend intent" }), /unknown field/, "unknown field rejected");
  const missing = { ...signedDoc.doc }; delete missing.target;
  throws(() => verifyPqDocument(missing, { kind: TEST_KIND, purpose: TEST_PURPOSE, bodyKeys: TEST_BODY_KEYS, normalizeFields: normalizeTestFields, label: "spend intent" }), /missing "target"/, "missing required field rejected");
  throws(() => verifyPqDocument({ ...signedDoc.doc, account: `0x${"1".repeat(38)}AA` }, { kind: TEST_KIND, purpose: TEST_PURPOSE, bodyKeys: TEST_BODY_KEYS, normalizeFields: normalizeTestFields, label: "spend intent" }), /canonical form/, "non-canonical address casing rejected");
  throws(() => verifyPqDocument(signedDoc.doc, { kind: TEST_KIND, purpose: TEST_PURPOSE, bodyKeys: TEST_BODY_KEYS, normalizeFields: normalizeTestFields, label: "spend intent", requireUnexpired: true, now: 4_000_000_001_000 }), /deadline/, "expired doc rejected");
  throws(() => verifyPqDocument(signedDoc.doc, { kind: TEST_KIND, purpose: TEST_PURPOSE, bodyKeys: TEST_BODY_KEYS, normalizeFields: normalizeTestFields, label: "spend intent", isRevoked: (fp) => fp === FP }), /revoked/, "revoked signer rejected");
  throws(() => verifyPqDocument(signedDoc.doc, { kind: TEST_KIND, purpose: TEST_PURPOSE, bodyKeys: TEST_BODY_KEYS, normalizeFields: normalizeTestFields, label: "spend intent", expectFingerprint: identityFingerprint(plant()) }), /expected/, "wrong pinned fingerprint rejected");
}

// ---------------------------------------------------------------------------
section("4. Generic matchOnChainEvent & verifyRelayerBundle");
{
  const ev = {
    pqAttestation: signedDoc.attestation.toUpperCase().replace("0X", "0x"),
    account: A(1),
    pqFingerprint: fingerprintToBytes16(FP),
    amount: 500000n,
  };
  check(
    matchOnChainEvent(
      ev,
      [["pqAttestation", signedDoc.attestation], ["account", A(1)], ["pqFingerprint", fingerprintToBytes16(FP)]],
      { optionalChecks: [["amount", "500000"], ["missingOptional", "123"]], label: "spend intent" },
    ) === true,
    "matchOnChainEvent matches required & present optional fields (case/bigint safe)",
  );
  throws(
    () => matchOnChainEvent({ account: A(1) }, [["pqAttestation", signedDoc.attestation]], { label: "spend intent" }),
    /missing "pqAttestation"/,
    "matchOnChainEvent rejects missing required field",
  );
  throws(
    () => matchOnChainEvent({ ...ev, amount: 500001n }, [["pqAttestation", signedDoc.attestation]], { optionalChecks: [["amount", "500000"]], label: "spend intent" }),
    /on-chain amount/,
    "matchOnChainEvent rejects mismatched optional field when present",
  );

  const bundle = {
    kind: "keyflower/test-bundle/v1",
    attestation: signedDoc.attestation,
    doc: signedDoc.doc,
  };
  const verifyFn = (doc) => verifyPqDocument(doc, {
    kind: TEST_KIND,
    purpose: TEST_PURPOSE,
    bodyKeys: TEST_BODY_KEYS,
    normalizeFields: normalizeTestFields,
    label: "spend intent",
    expectFingerprint: FP,
    requireUnexpired: true,
    now: Date.UTC(2026, 11, 20),
  });
  const ok = verifyRelayerBundle(bundle, {
    expectedKind: "keyflower/test-bundle/v1",
    expectFingerprint: FP,
    verifyDoc: verifyFn,
    headerMatches: (v) => [[bundle.attestation, v.attestation]],
    label: "test bundle",
    signerRole: "agent",
  });
  check(ok.valid === true && ok.attestation === signedDoc.attestation, "verifyRelayerBundle accepts valid bundle");
  throws(() => verifyRelayerBundle({ ...bundle, kind: "wrong" }, { expectedKind: "keyflower/test-bundle/v1", expectFingerprint: FP, verifyDoc: verifyFn, label: "test bundle" }), /not a test bundle/, "verifyRelayerBundle rejects wrong kind");
  throws(() => verifyRelayerBundle(bundle, { expectedKind: "keyflower/test-bundle/v1", expectFingerprint: null, verifyDoc: verifyFn, label: "test bundle", signerRole: "agent" }), /pinned agent fingerprint/, "verifyRelayerBundle refuses missing pinned fingerprint");
  throws(() => verifyRelayerBundle({ ...bundle, attestation: ZERO_BYTES32 }, { expectedKind: "keyflower/test-bundle/v1", expectFingerprint: FP, verifyDoc: verifyFn, headerMatches: (v) => [[ZERO_BYTES32, v.attestation]], label: "test bundle" }), /header does not match/, "verifyRelayerBundle refuses tampered header");
}

// ---------------------------------------------------------------------------
section("5. Generic Avalanche L1 PQ key digest, auth & precompile calldata");
{
  const keyInfo = identityPqKeyDigest(flower.identity.pub);
  check(
    keyInfo.pqFingerprint === FP
      && keyInfo.pqFingerprintBytes16 === fingerprintToBytes16(FP)
      && /^0x[0-9a-f]{64}$/.test(keyInfo.pqKeyHashTail)
      && (keyInfo.spkiHex.length - 2) / 2 === L1_PQ_SPKI_BYTES,
    "identityPqKeyDigest splits 48-byte SHA-384(SPKI) into bytes16 + bytes32 tail",
  );
  const digest = `0x${"42".repeat(32)}`;
  const msg = l1PqMessage({ purpose: "test-l1-spend", digest, actor: A(5), pqFingerprint: FP });
  const auth = signL1PqAuth(flower, { purpose: "test-l1-spend", digest, actor: A(5), digestField: "intentId", actorField: "agent" });
  check((auth.pqSig.length - 2) / 2 === L1_PQ_SIG_BYTES && auth.messageHex === `0x${msg.toString("hex")}`, "signL1PqAuth produces exact FIPS 204 signature");

  const ver = verifyL1PqAuth({
    purpose: "test-l1-spend",
    digest,
    actor: A(5),
    pqPubKey: auth.pqPubKey,
    pqSig: auth.pqSig,
    expectFingerprint: FP,
    expectKeyTail: keyInfo.pqKeyHashTail,
    label: "L1 test spend",
  });
  check(ver.valid === true && ver.pqKeyHashTail === keyInfo.pqKeyHashTail, "verifyL1PqAuth verifies valid L1 signature + key tail");

  throws(() => verifyL1PqAuth({ purpose: "other-l1-purpose", digest, actor: A(5), pqPubKey: auth.pqPubKey, pqSig: auth.pqSig, label: "L1 test spend" }), /invalid/, "L1 auth rejects wrong purpose");
  throws(() => verifyL1PqAuth({ purpose: "test-l1-spend", digest, actor: A(6), pqPubKey: auth.pqPubKey, pqSig: auth.pqSig, label: "L1 test spend" }), /invalid/, "L1 auth rejects wrong actor");
  throws(() => verifyL1PqAuth({ purpose: "test-l1-spend", digest, actor: A(5), pqPubKey: auth.pqPubKey, pqSig: auth.pqSig, expectKeyTail: `0x${"ff".repeat(32)}`, label: "L1 test spend" }), /tail/, "L1 auth rejects mismatched key tail");
  throws(() => verifyL1PqAuth({ purpose: "test-l1-spend", digest, actor: A(5), pqPubKey: auth.pqPubKey, pqSig: auth.pqSig, isRevoked: () => true, label: "L1 test spend" }), /revoked/, "L1 auth rejects revoked signer");

  const cdVerify = encodeVerifyKeyflowerCalldata(auth.pqPubKey, msg, auth.pqSig);
  const cdDigest = encodeKeyflowerDigestCalldata(auth.pqPubKey);
  check(cdVerify.startsWith("0x57a2a098") && cdDigest.startsWith("0x4b71b037"), "precompile calldata selectors match IMlDsa87Verifier");
}

console.log(`\nintent-core: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
