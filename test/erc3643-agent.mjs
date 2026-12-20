// ERC-3643 agent gateway — zero-dependency tests (`npm run test:erc3643`).
//
// Pinned vectors below were produced by an independent implementation (ethers
// v6 TypedDataEncoder / Interface) and are re-checked against the deployed
// Solidity contract by contracts/test/gateway.test.mjs. This file needs no EVM.

import { spawnSync, spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { plant, identityFingerprint } from "../keyflower.mjs";
import { keccak256 } from "../src/suite.mjs";
import { createMcpPolicy } from "../tunnel/mcp-policy.mjs";
import {
  ACTIONS, GUARDIAN_DECISIONS, INTENT_TYPEHASH, APPROVAL_TYPEHASH, APPROVAL_BUNDLE_KIND,
  SAFE_MSG_TYPEHASH, ERC1271_MAGIC, L1_PQ_VERIFIER_ADDRESS, L1_PQ_SPKI_BYTES, L1_PQ_SIG_BYTES,
  domainSeparator, intentDigest, encodeSubmitCalldata, signAgentIntent, verifyAgentIntent,
  matchExecutedEvent, preflight, attestationOf, fingerprintToBytes16, evidenceDigest,
  normalizeIntentFields, intentTypedData, ZERO_ADDRESS,
  approvalDigest, approvalTypedData, encodeApprovePqCalldata, encodeVetoPqCalldata,
  encodeApproveBySigCalldata, signGuardianApproval, verifyGuardianApproval, matchApprovalEvent,
  safeDomainSeparator, safeMessageTypedData, safeMessageHash, packSafeSignatures,
  identityPqKeyDigest, l1IntentPqMessage, l1ApprovalPqMessage,
  signL1IntentAuth, verifyL1IntentAuth, signL1ApprovalAuth, verifyL1ApprovalAuth,
  encodeSubmitPqCalldata, encodeSubmitWithPqCalldata,
  encodeApproveByPqSigCalldata, encodeApproveBySigWithPqCalldata,
  encodeVerifyKeyflowerCalldata, encodeKeyflowerDigestCalldata,
} from "../agent/erc3643.mjs";
import { createIntentDesk, deskTools, handleRpc, BUNDLE_KIND } from "../agent/erc3643-mcp.mjs";
import {
  GATEWAY_EVENTS, EVENT_BY_NAME, AUDIT_RECORD_KIND, ZERO_BYTES32, ZERO_BYTES16,
  bytes16ToFingerprint, decodeGatewayLog, loadAuditDocuments, buildAuditRecord,
  loadAuditStore, indexGatewayEvents, buildIntentTimelines, queryAuditRecords,
  explainAudit, formatZgresNote, parseZgresRecallSse, createZgresSink,
} from "../agent/erc3643-audit.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");
let pass = 0, fail = 0;
const check = (cond, msg) => { console.log(`  ${cond ? "✓" : "✗"} ${msg}`); if (cond) pass++; else { fail++; process.exitCode = 1; } };
const section = (t) => console.log(`\n${t}`);
const throws = (fn, re, msg) => {
  try { fn(); check(false, `${msg} (did not throw)`); }
  catch (e) { check(re.test(e.message), `${msg}${re.test(e.message) ? "" : ` (got: ${e.message})`}`); }
};

const A = (n) => `0x${String(n).repeat(40)}`;
const base = { chainId: 43113, gateway: A(1), token: A(2), operator: A(5), nonce: 0, deadline: 4_000_000_000 };

// ---------------------------------------------------------------------------
section("1. Keccak-256 + EIP-712 + calldata vectors (independent: ethers v6)");
{
  check(keccak256(Buffer.alloc(0)).toString("hex") === "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", "keccak256('') KAT");
  check(keccak256(Buffer.from("abc")).toString("hex") === "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45", "keccak256('abc') KAT (Ethereum Keccak, not SHA3-256)");
  const v = { chainId: 43113, gateway: A(1), token: A(2), action: "FORCED_TRANSFER", from: A(3), to: A(4), amount: "1000000000000000000000", operator: A(5), nonce: 7, deadline: 1_800_000_000 };
  const att = `0x${"ab".repeat(32)}`;
  check(domainSeparator(v) === "0x528bf290276f55b545c04ae8338ea691210620947423fa7251b477956d9f9cd1", "domain separator vector");
  check(intentDigest(v, att) === "0x4b2333876d60d18f9d146009abac8a449e66c92aa1404f228b043f9549dd7249", "EIP-712 intent digest vector");
  const cd = encodeSubmitCalldata(v, att, `0x${"11".repeat(32)}${"22".repeat(32)}1b`);
  check(cd === "0x0d26bb90000000000000000000000000222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000000060000000000000000000000003333333333333333333333333333333333333333000000000000000000000000444444444444444444444444444444444444444400000000000000000000000000000000000000000000003635c9adc5dea000000000000000000000000000000000000000000000000000000000000000000000abababababababababababababababababababababababababababababababab0000000000000000000000000000000000000000000000000000000000000007000000000000000000000000000000000000000000000000000000006b49d20000000000000000000000000000000000000000000000000000000000000001400000000000000000000000000000000000000000000000000000000000000041111111111111111111111111111111111111111111111111111111111111111122222222222222222222222222222222222222222222222222222222222222221b00000000000000000000000000000000000000000000000000000000000000",
    "submit() calldata is byte-identical to ethers Interface.encodeFunctionData");
  check(INTENT_TYPEHASH === `0x${keccak256(Buffer.from("AgentIntent(address token,uint8 action,address from,address to,uint256 amount,address onchainId,bytes32 pqAttestation,uint64 nonce,uint64 deadline)")).toString("hex")}`, "INTENT_TYPEHASH");
  check(intentTypedData(v, att).message.action === 6 && ACTIONS.length === 10 && ACTIONS.every((a, i) => a.id === i), "action ids are the Solidity enum order");

  // GuardianApproval EIP-712 + calldata + Safe ERC-1271 vectors (independent: ethers v6)
  const ap = {
    chainId: 43113, gateway: A(1), guardian: A(8),
    intentId: "0x4b2333876d60d18f9d146009abac8a449e66c92aa1404f228b043f9549dd7249",
    decision: "APPROVE", deadline: 1_800_000_000,
  };
  const apAtt = `0x${"cd".repeat(32)}`;
  const apSig = `0x${"33".repeat(32)}${"44".repeat(32)}1c`;
  const apSig130 = `${apSig}${"55".repeat(32)}${"66".repeat(32)}1b`;
  check(APPROVAL_TYPEHASH === `0x${keccak256(Buffer.from("GuardianApproval(address guardian,bytes32 intentId,uint8 decision,bytes32 pqApprovalAttestation,uint64 deadline)")).toString("hex")}`, "APPROVAL_TYPEHASH");
  check(ERC1271_MAGIC === "0x1626ba7e" && SAFE_MSG_TYPEHASH === `0x${keccak256(Buffer.from("SafeMessage(bytes message)")).toString("hex")}`, "ERC-1271 magic & SafeMessage typehash");
  check(approvalDigest(ap, apAtt) === "0x7f5a863c402e4f96492bdc1617e3c7055470000e055b02bc6fc35be3135e2e2b", "EIP-712 GuardianApproval digest vector");
  check(encodeApprovePqCalldata(ap.intentId, apAtt) === "0x5399e00d4b2333876d60d18f9d146009abac8a449e66c92aa1404f228b043f9549dd7249cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "approveWithPq() calldata matches ethers");
  check(encodeVetoPqCalldata(ap.intentId, apAtt) === "0xf6837c754b2333876d60d18f9d146009abac8a449e66c92aa1404f228b043f9549dd7249cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "vetoWithPq() calldata matches ethers");
  check(encodeApproveBySigCalldata(ap, apAtt, apSig) === "0x77ce84f000000000000000000000000088888888888888888888888888888888888888884b2333876d60d18f9d146009abac8a449e66c92aa1404f228b043f9549dd72490000000000000000000000000000000000000000000000000000000000000000cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000000000000000000000000000000000000000000000000006b49d20000000000000000000000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000000000000000000041333333333333333333333333333333333333333333333333333333333333333344444444444444444444444444444444444444444444444444444444444444441c00000000000000000000000000000000000000000000000000000000000000", "approveBySig() 65-byte EOA calldata matches ethers");
  check(encodeApproveBySigCalldata(ap, apAtt, apSig130) === "0x77ce84f000000000000000000000000088888888888888888888888888888888888888884b2333876d60d18f9d146009abac8a449e66c92aa1404f228b043f9549dd72490000000000000000000000000000000000000000000000000000000000000000cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000000000000000000000000000000000000000000000000006b49d20000000000000000000000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000000000000000000082333333333333333333333333333333333333333333333333333333333333333344444444444444444444444444444444444444444444444444444444444444441c555555555555555555555555555555555555555555555555555555555555555566666666666666666666666666666666666666666666666666666666666666661b000000000000000000000000000000000000000000000000000000000000", "approveBySig() 130-byte Safe multisig calldata matches ethers");
  check(encodeApproveBySigCalldata(ap, apAtt, "0x") === "0x77ce84f000000000000000000000000088888888888888888888888888888888888888884b2333876d60d18f9d146009abac8a449e66c92aa1404f228b043f9549dd72490000000000000000000000000000000000000000000000000000000000000000cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000000000000000000000000000000000000000000000000006b49d20000000000000000000000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000000000000000000000", "approveBySig() empty-sig (Safe SignMessageLib) calldata matches ethers");
  check(safeDomainSeparator({ chainId: 43113, safe: A(8) }) === "0xb3af05bdffff818f29c949b47c52d228f44a92193e1bd85bcdede827d07e66a0", "Safe domainSeparator vector matches ethers");
  check(safeMessageHash({ chainId: 43113, safe: A(8), digest: approvalDigest(ap, apAtt) }) === "0x6fabc057e5c5ad9c5ce62032ea70b6183726f63006aa4dcf35a893a5bbdaf494", "Safe SafeMessage hash vector matches ethers");
  check(packSafeSignatures([{ signer: A(9), signature: `0x${"55".repeat(32)}${"66".repeat(32)}1b` }, { signer: A(2), signature: apSig }]) === apSig130, "packSafeSignatures sorts owners strictly ascending");
  throws(() => packSafeSignatures([{ signer: A(2), signature: apSig }, { signer: A(2).toUpperCase().replace("0X", "0x"), signature: apSig }]), /duplicate/, "packSafeSignatures rejects duplicate Safe owners");
  check(approvalTypedData(ap, apAtt).message.decision === 0 && approvalTypedData(ap, apAtt).message.guardian === A(8) && GUARDIAN_DECISIONS.length === 2 && GUARDIAN_DECISIONS.every((d, i) => d.id === i), "guardian decision ids and guardian address match Solidity");
}

// ---------------------------------------------------------------------------
section("2. Intent shape rules (mirrors the contract's _checkShape)");
{
  for (const a of ACTIONS) {
    const f = { ...base, action: a.name };
    if (a.shape.from) f.from = A(3);
    if (a.shape.to) f.to = A(4);
    if (a.shape.amount) f.amount = "10";
    if (a.shape.onchainId) f.onchainId = A(6);
    let ok = true;
    try { normalizeIntentFields(f); } catch { ok = false; }
    check(ok, `${a.name} accepts its exact shape`);
  }
  throws(() => normalizeIntentFields({ ...base, action: "FREEZE_ADDRESS", from: A(3), amount: 1 }), /does not take amount/, "extra field refused");
  throws(() => normalizeIntentFields({ ...base, action: "FORCED_TRANSFER", from: A(3), to: A(3), amount: 1 }), /must differ/, "from == to refused");
  throws(() => normalizeIntentFields({ ...base, action: "MINT", amount: 1 }), /requires a non-zero to/, "missing field refused");
  throws(() => normalizeIntentFields({ ...base, action: "SELFDESTRUCT" }), /unknown ERC-3643 agent action/, "unknown action refused");
  throws(() => normalizeIntentFields({ ...base, action: "PAUSE", amount: -1 }), /non-negative/, "negative amount refused");
  throws(() => normalizeIntentFields({ ...base, action: "PAUSE", nonce: (1n << 64n).toString() }), /out of range/, "uint64 overflow refused");
}

// ---------------------------------------------------------------------------
section("3. ML-DSA-87 intent documents: sign, verify, tamper, pin, revoke");
const flower = plant({ label: "agent" });
const FP = identityFingerprint(flower);
let signed;
{
  const ev = evidenceDigest("oracle: 0.91 LTV");
  signed = signAgentIntent(flower, { ...base, action: "FREEZE_PARTIAL", from: A(3), amount: "400" }, {
    reason: "Margin call: LTV above maintenance", evidence: [{ label: "risk", digest: ev }], now: Date.UTC(2026, 11, 18),
  });
  check(signed.fingerprint === FP, "fingerprint is the flower's KEYflower identity");
  check(signed.pqAttestation === attestationOf(signed.doc) && signed.typedData.message.pqAttestation === signed.pqAttestation, "attestation commits to the full signed doc and sits in the EIP-712 struct");
  check(fingerprintToBytes16(FP) === `0x${FP.replace(/ /g, "")}` && fingerprintToBytes16(FP).length === 34, "fingerprint → bytes16");
  const v = verifyAgentIntent(JSON.stringify(signed.doc), { expectFingerprint: FP, expectChainId: 43113, expectGateway: A(1), expectOperator: A(5) });
  check(v.valid && v.digest === signed.digest && v.evidence[0].digest === ev, "round-trip verifies with all pins");
  throws(() => verifyAgentIntent({ ...signed.doc, amount: "4000" }), /signature is invalid/, "edited amount fails the ML-DSA-87 signature");
  throws(() => verifyAgentIntent({ ...signed.doc, extra: 1 }), /unknown field/, "unknown field refused");
  throws(() => verifyAgentIntent({ ...signed.doc, action: "freeze_partial" }), /canonical form/, "non-canonical field (lower-case action) refused, not silently fixed");
  const mixed = signAgentIntent(flower, { ...base, token: `0x${"ab".repeat(20)}`, action: "PAUSE" });
  throws(() => verifyAgentIntent({ ...mixed.doc, token: `0x${"AB".repeat(20)}` }), /canonical form/, "checksum-cased address refused (signed bytes are lower-case)");
  throws(() => verifyAgentIntent(signed.doc, { expectFingerprint: identityFingerprint(plant()) }), /expected/, "wrong pinned fingerprint refused");
  throws(() => verifyAgentIntent(signed.doc, { isRevoked: (fp) => fp === FP }), /revoked/, "CRL-revoked signer refused");
  throws(() => verifyAgentIntent(signed.doc, { expectChainId: 43114 }), /chain/, "wrong chain refused (Fuji intent replayed to C-Chain)");
  throws(() => verifyAgentIntent({ ...signed.doc }, { requireUnexpired: true, now: 4_000_000_001_000 }), /deadline/, "expired intent refused when required");
  throws(() => signAgentIntent(flower, { ...base, action: "PAUSE" }, { reason: "bad\u0007bell" }), /printable ASCII/, "control characters in reason refused");
  const big = Array.from({ length: 17 }, (_, i) => ({ label: `e${i}`, digest: evidenceDigest(String(i)) }));
  throws(() => signAgentIntent(flower, { ...base, action: "PAUSE" }, { evidence: big }), /at most 16/, "more than 16 evidence items refused");
}

// ---------------------------------------------------------------------------
section("4. Matching on-chain events");
{
  const v = verifyAgentIntent(signed.doc);
  const ev = {
    intentId: signed.digest, operator: A(5), pqFingerprint: fingerprintToBytes16(FP), token: A(2), action: 2n,
    from: A(3), to: ZERO_ADDRESS, amount: 400n, onchainId: ZERO_ADDRESS, pqAttestation: signed.pqAttestation,
  };
  check(matchExecutedEvent(v, ev), "AgentActionExecuted args match");
  const proposed = { intentId: ev.intentId, operator: ev.operator, pqFingerprint: ev.pqFingerprint, token: ev.token, action: 2, pqAttestation: ev.pqAttestation };
  check(matchExecutedEvent(v, proposed), "IntentProposed args (no per-field values) match");
  throws(() => matchExecutedEvent(v, { ...ev, amount: 401n }), /amount/, "different on-chain amount detected");
  throws(() => matchExecutedEvent(v, { ...ev, pqFingerprint: fingerprintToBytes16(identityFingerprint(plant())) }), /pqFingerprint/, "operator bound to another PQ identity detected");
  throws(() => matchExecutedEvent(v, { ...ev, pqAttestation: `0x${"00".repeat(31)}01` }), /pqAttestation/, "swapped attestation detected");
}

// ---------------------------------------------------------------------------
section("5. Local desk preflight");
{
  const f = { ...base, action: "FORCED_TRANSFER", from: A(3), to: A(4), amount: "5000" };
  throws(() => preflight(f, { actions: ["FREEZE_ADDRESS", "FREEZE_PARTIAL"] }), /not allowed/, "action outside the desk's allowlist");
  throws(() => preflight(f, { tokens: [A(7)] }), /allowlist/, "token outside the desk's allowlist");
  throws(() => preflight(f, { maxAmount: "1000" }), /local cap/, "amount above the desk's cap");
  throws(() => preflight(f, { requireReason: true }, { reason: "  " }), /reason/, "blank reason refused");
  check(preflight(f, { actions: ["FORCED_TRANSFER"], maxAmount: "5000", tokens: [A(2)] }).amount === "5000", "allowed intent passes");
}

// ---------------------------------------------------------------------------
section("6. Intent desk (MCP tools) and policy scoping");
const dir = mkdtempSync(join(tmpdir(), "kf-erc3643-"));
{
  const desk = createIntentDesk({
    flower, chainId: 43113, gateway: A(1), operator: A(5), statePath: join(dir, "state.json"), outbox: join(dir, "outbox"),
    localPolicy: { actions: ["FREEZE_ADDRESS", "FREEZE_PARTIAL", "FORCED_TRANSFER"], requireReason: true },
  });
  const tools = deskTools();
  check(tools.length === ACTIONS.length + 2 && tools.every((t) => t.inputSchema?.type === "object"), "one MCP tool per action + info + verify");
  const r1 = desk.callTool("erc3643_freeze_address", { token: A(2), from: A(3), reason: "sanctions hit, case 4411", evidence: [{ label: "screening", content: "OFAC SDN match 0.97" }] });
  const r2 = desk.callTool("erc3643_freeze_partial", { token: A(2), from: A(3), amount: "10", reason: "margin call" });
  check(r1.doc.nonce === "0" && r2.doc.nonce === "1" && desk.info().nextNonce === "2", "desk assigns sequential nonces and persists them");
  check(r1.evidenceContent[0].digest === evidenceDigest("OFAC SDN match 0.97") && r1.doc.evidence[0].digest === r1.evidenceContent[0].digest, "evidence content is stored and bound by digest");
  check(existsSync(r1.bundlePath) && JSON.parse(readFileSync(r1.bundlePath, "utf8")).intentId === r1.intentId, "bundle written to the outbox");
  check(verifyAgentIntent(JSON.parse(readFileSync(r1.bundlePath, "utf8")).doc, { expectFingerprint: FP }).valid, "outbox bundle verifies");
  throws(() => desk.callTool("erc3643_mint", { token: A(2), to: A(4), amount: "1", reason: "x" }), /not allowed/, "desk policy blocks MINT");
  throws(() => desk.callTool("erc3643_freeze_address", { token: A(2), from: A(3), reason: "" }), /needs a reason/, "reason is mandatory");
  throws(() => desk.callTool("erc3643_freeze_address", { token: A(2), from: A(3), reason: "x", amount: "5" }), /does not take "amount"/, "undeclared tool argument refused");
  const other = createIntentDesk({ flower, chainId: 43114, gateway: A(1), operator: A(5), statePath: join(dir, "state.json"), outbox: join(dir, "outbox") });
  throws(() => other.callTool("erc3643_freeze_address", { token: A(2), from: A(3), reason: "x" }), /refusing to reuse its nonces/, "state file bound to its chain/gateway/operator");
  const revokedDesk = createIntentDesk({ flower, chainId: 43113, gateway: A(1), operator: A(5), statePath: join(dir, "s2.json"), outbox: join(dir, "outbox"), isRevoked: () => true });
  throws(() => revokedDesk.callTool("erc3643_pause", { token: A(2), reason: "x" }), /revoked/, "a desk whose own identity is revoked refuses to sign");

  const rpc = handleRpc(desk, { jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "erc3643_burn", arguments: { token: A(2), from: A(3), amount: "1", reason: "x" } } });
  check(rpc.result.isError === true && /refused/.test(rpc.result.content[0].text), "refusals come back as MCP tool errors, not crashes");

  // KEYflower's M5 policy decides which verified agent may request which action.
  const monitor = identityFingerprint(plant());
  const policy = createMcpPolicy({ v: 1, default: "deny", peers: { [monitor.replace(/ /g, "")]: { label: "monitor", methods: ["initialize", "notifications/*", "tools/list", "tools/call"], tools: ["erc3643_freeze_*", "erc3643_desk_info"] } } });
  const ask = (tool) => policy.authorize(monitor, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: {} } }).allowed;
  check(ask("erc3643_freeze_address") && ask("erc3643_freeze_partial"), "monitoring agent: freeze tools allowed");
  check(!ask("erc3643_forced_transfer") && !ask("erc3643_unfreeze_address") && !ask("erc3643_mint"), "monitoring agent: value and release tools denied before reaching the desk");
}

// ---------------------------------------------------------------------------
section("7. CLI: kf erc3643 info | prepare | verify | serve (stdio MCP)");
{
  const env = { ...process.env, KEYFLOWER_PASSPHRASE: "erc3643 test passphrase", KEYFLOWER_HOME: dir };
  const kf = (...args) => spawnSync(process.execPath, [CLI, ...args], { env, encoding: "utf8" });
  const ff = join(dir, "op.flower");
  check(kf("plant", "-f", ff, "--label", "op").status === 0, "kf plant");
  const info = kf("erc3643", "info", "-f", ff, "--json");
  const fpb = JSON.parse(info.stdout || "{}").pqFingerprintBytes16;
  check(info.status === 0 && /^0x[0-9a-f]{32}$/.test(fpb), "kf erc3643 info --json prints the bytes16 fingerprint");
  const evFile = join(dir, "risk.txt");
  writeFileSync(evFile, "LTV 0.91");
  const prep = kf("erc3643", "prepare", "freeze_partial", "-f", ff, "--chain-id", "43113", "--gateway", A(1), "--operator", A(5),
    "--token", A(2), "--from", A(3), "--amount", "250", "--reason", "margin call", "--evidence", `risk=${evFile}`, "--json");
  const bundle = JSON.parse(prep.stdout || "{}");
  check(prep.status === 0 && bundle.doc?.action === "FREEZE_PARTIAL" && bundle.doc.evidence[0].label === "risk", "kf erc3643 prepare writes a signed bundle");
  const fpHex = fpb.slice(2);
  const ver = kf("erc3643", "verify", bundle.bundlePath, "--expect", fpHex, "--chain-id", "43113", "--gateway", A(1), "--sig", `0x${"11".repeat(32)}${"22".repeat(32)}1c`, "--json");
  const vo = JSON.parse(ver.stdout || "{}");
  check(ver.status === 0 && vo.valid && vo.intentId === bundle.intentId && vo.submitCalldata?.startsWith("0x0d26bb90"), "kf erc3643 verify (pinned) + relayer calldata");
  const evPath = join(dir, "event.json");
  writeFileSync(evPath, JSON.stringify({ intentId: bundle.intentId, operator: A(5), pqFingerprint: fpb, token: A(2), action: "2", from: A(3), to: ZERO_ADDRESS, amount: "250", onchainId: ZERO_ADDRESS, pqAttestation: bundle.pqAttestation }));
  check(kf("erc3643", "verify", bundle.bundlePath, "--event", evPath, "--json").status === 0, "kf erc3643 verify --event proves the on-chain log");
  writeFileSync(evPath, JSON.stringify({ intentId: bundle.intentId, operator: A(5), pqFingerprint: fpb, token: A(2), action: "2", from: A(3), to: ZERO_ADDRESS, amount: "999", onchainId: ZERO_ADDRESS, pqAttestation: bundle.pqAttestation }));
  check(kf("erc3643", "verify", bundle.bundlePath, "--event", evPath).status !== 0, "a mismatched event fails");
  const tampered = join(dir, "tampered.json");
  writeFileSync(tampered, JSON.stringify({ ...bundle, doc: { ...bundle.doc, reason: "routine" } }));
  check(kf("erc3643", "verify", tampered).status !== 0, "a tampered bundle fails");

  // stdio MCP: initialize → tools/list → tools/call
  const srv = spawn(process.execPath, [CLI, "erc3643", "serve", "-f", ff, "--chain-id", "43113", "--gateway", A(1), "--operator", A(5), "--outbox", join(dir, "mcp-outbox"), "--state", join(dir, "mcp.state.json")], { env, stdio: ["pipe", "pipe", "pipe"] });
  const lines = [];
  let buf = "";
  srv.stdout.on("data", (d) => { buf += d; let i; while ((i = buf.indexOf("\n")) >= 0) { lines.push(JSON.parse(buf.slice(0, i))); buf = buf.slice(i + 1); } });
  const send = (o) => srv.stdin.write(`${JSON.stringify(o)}\n`);
  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } } });
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
  send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "erc3643_pause", arguments: { token: A(2), reason: "oracle outage: no price for 20 min" } } });
  const deadline = Date.now() + 15_000;
  while (lines.length < 3 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
  srv.stdin.end();
  await new Promise((r) => srv.on("close", r));
  const byId = Object.fromEntries(lines.map((l) => [l.id, l]));
  check(byId[1]?.result?.serverInfo?.name === "keyflower-erc3643" && byId[1].result.capabilities.tools, "MCP initialize");
  check(byId[2]?.result?.tools?.length === ACTIONS.length + 2, "MCP tools/list");
  const call = byId[3]?.result;
  check(call?.isError === false && call.structuredContent?.doc?.action === "PAUSE" && readdirSync(join(dir, "mcp-outbox")).length === 1, "MCP tools/call signs a PAUSE intent into the outbox");
}

// ---------------------------------------------------------------------------
section("8. PQ-signed guardian approvals & vetoes (ML-DSA-87 + event matching)");
{
  const gFlower = plant({ label: "guardian-1" });
  const gFp = identityFingerprint(gFlower);
  const ev = evidenceDigest("compliance review ticket #901");
  const signedAp = signGuardianApproval(
    gFlower,
    { chainId: 43113, gateway: A(1), guardian: A(8), intentId: signed.digest, decision: "APPROVE", deadline: 4_000_000_000 },
    { reason: "Verified margin call cure elapsed", evidence: [{ label: "ticket", digest: ev }], now: Date.UTC(2026, 11, 18) },
  );
  check(signedAp.fingerprint === gFp && signedAp.pqApprovalAttestation === attestationOf(signedAp.doc), "guardian approval attestation commits to canonical signed doc");
  check(signedAp.directCalldata.startsWith("0x5399e00d"), "directCalldata encodes approveWithPq for APPROVE");
  const va = verifyGuardianApproval(JSON.stringify(signedAp.doc), {
    expectFingerprint: gFp, expectChainId: 43113, expectGateway: A(1), expectGuardian: A(8), expectIntentId: signed.digest, expectDecision: "APPROVE",
  });
  check(va.valid && va.digest === signedAp.digest && va.evidence[0].digest === ev, "guardian approval verifies with all pins");
  throws(() => verifyGuardianApproval({ ...signedAp.doc, decision: "VETO" }), /signature is invalid/, "flipping APPROVE to VETO breaks ML-DSA-87 signature");
  throws(() => verifyGuardianApproval({ ...signedAp.doc, decision: "approve" }), /canonical form/, "non-canonical decision casing refused");
  throws(() => verifyGuardianApproval({ ...signedAp.doc, extra: 1 }), /unknown field/, "unknown field in approval refused");
  throws(() => verifyGuardianApproval(signedAp.doc, { isRevoked: (fp) => fp === gFp }), /revoked/, "CRL-revoked guardian signer refused");
  throws(() => verifyGuardianApproval(signedAp.doc, { requireUnexpired: true, now: 4_000_000_001_000 }), /deadline/, "expired guardian approval refused");
  throws(() => verifyGuardianApproval(signed.doc), /unknown field|missing|kind/, "operator intent doc cannot verify as guardian approval");
  throws(() => verifyAgentIntent(signedAp.doc), /unknown field|missing|kind/, "guardian approval doc cannot verify as operator intent");

  const apEv = {
    intentId: signed.digest, guardian: A(8), pqFingerprint: fingerprintToBytes16(gFp),
    pqApprovalAttestation: signedAp.pqApprovalAttestation, approvals: 1n,
  };
  check(matchApprovalEvent(va, apEv) === true, "IntentApproved event matches verified PQ guardian approval");
  throws(() => matchApprovalEvent(va, { ...apEv, pqApprovalAttestation: `0x${"00".repeat(31)}01` }), /pqApprovalAttestation/, "swapped approval attestation detected");
  throws(() => matchApprovalEvent(va, { ...apEv, pqFingerprint: fingerprintToBytes16(FP) }), /pqFingerprint/, "mismatched guardian PQ fingerprint detected");

  const signedVeto = signGuardianApproval(
    gFlower,
    { chainId: 43113, gateway: A(1), guardian: A(8), intentId: signed.digest, decision: "VETO", deadline: 4_000_000_000 },
    { reason: "False positive screening hit confirmed", now: Date.UTC(2026, 11, 18) },
  );
  check(signedVeto.directCalldata.startsWith("0xf6837c75"), "directCalldata encodes vetoWithPq for VETO");
  const vv = verifyGuardianApproval(signedVeto.doc, { expectFingerprint: gFp, expectDecision: "VETO" });
  const vetoEv = {
    intentId: signed.digest, guardian: A(8), pqFingerprint: fingerprintToBytes16(gFp),
    pqVetoAttestation: signedVeto.pqApprovalAttestation,
  };
  check(matchApprovalEvent(vv, vetoEv) === true, "IntentVetoed event matches verified PQ guardian veto");
  throws(() => matchApprovalEvent(vv, apEv), /VETO.*IntentApproved/, "VETO doc cannot match an IntentApproved event");
  throws(() => matchApprovalEvent(va, vetoEv), /APPROVE.*IntentVetoed/, "APPROVE doc cannot match an IntentVetoed event");
}

// ---------------------------------------------------------------------------
section("9. CLI: kf erc3643 approve | verify-approval");
{
  const env = { ...process.env, KEYFLOWER_PASSPHRASE: "erc3643 test passphrase", KEYFLOWER_HOME: dir };
  const kf = (...args) => spawnSync(process.execPath, [CLI, ...args], { env, encoding: "utf8" });
  const opFile = join(dir, "op.flower");
  const gFile = join(dir, "guardian.flower");
  check(kf("plant", "-f", gFile, "--label", "guardian").status === 0, "kf plant guardian flower");
  const gInfo = JSON.parse(kf("erc3643", "info", "-f", gFile, "--json").stdout || "{}");
  check(/^0x[0-9a-f]{32}$/.test(gInfo.pqFingerprintBytes16) && gInfo.approvalTypehash === APPROVAL_TYPEHASH, "kf erc3643 info outputs guardian bytes16 + approvalTypehash");

  const prep = kf("erc3643", "prepare", "forced_transfer", "-f", opFile, "--chain-id", "43113", "--gateway", A(1), "--operator", A(5),
    "--token", A(2), "--from", A(3), "--to", A(4), "--amount", "500", "--reason", "margin shortfall", "--json");
  const intentBundle = JSON.parse(prep.stdout || "{}");
  const apPath = join(dir, "g1-approve.json");
  const evFile = join(dir, "ticket.txt");
  writeFileSync(evFile, "credit committee sign-off");
  const app = kf("erc3643", "approve", intentBundle.bundlePath, "-f", gFile, "--guardian", A(8),
    "--reason", "committee approved", "--evidence", `ticket=${evFile}`, "-o", apPath, "--json");
  const apBundle = JSON.parse(app.stdout || "{}");
  check(app.status === 0 && apBundle.kind === APPROVAL_BUNDLE_KIND && apBundle.intentId === intentBundle.intentId && apBundle.decision === "APPROVE",
    "kf erc3643 approve verifies intent bundle and writes PQ approval bundle");

  const gFpHex = gInfo.pqFingerprintBytes16.slice(2);
  const verAp = kf("erc3643", "verify-approval", apPath, "--expect", gFpHex, "--chain-id", "43113", "--gateway", A(1),
    "--guardian", A(8), "--intent-id", intentBundle.intentId, "--decision", "APPROVE",
    "--sig", `0x${"33".repeat(32)}${"44".repeat(32)}1c`, "--json");
  const vao = JSON.parse(verAp.stdout || "{}");
  check(verAp.status === 0 && vao.valid && vao.directCalldata?.startsWith("0x5399e00d") && vao.approveBySigCalldata?.startsWith("0x77ce84f0") && /^0x[0-9a-f]{64}$/.test(vao.safeMessageHash),
    "kf erc3643 verify-approval (pinned) + direct & approveBySig calldata + safeMessageHash");
  const verSafeEmpty = kf("erc3643", "verify-approval", apPath, "--sig", "0x", "--json");
  const vso = JSON.parse(verSafeEmpty.stdout || "{}");
  check(verSafeEmpty.status === 0 && vso.approveBySigCalldata?.startsWith("0x77ce84f0") && vso.approveBySigCalldata.endsWith("0".repeat(64)),
    "kf erc3643 verify-approval --sig 0x encodes Safe SignMessageLib empty signature");

  const evApPath = join(dir, "ap-event.json");
  writeFileSync(evApPath, JSON.stringify({
    intentId: intentBundle.intentId, guardian: A(8), pqFingerprint: gInfo.pqFingerprintBytes16,
    pqApprovalAttestation: apBundle.pqApprovalAttestation, approvals: "1",
  }));
  check(kf("erc3643", "verify-approval", apPath, "--event", evApPath, "--json").status === 0,
    "kf erc3643 verify-approval --event proves on-chain IntentApproved log");

  const vetoPath = join(dir, "g1-veto.json");
  const vetoRun = kf("erc3643", "approve", intentBundle.bundlePath, "-f", gFile, "--guardian", A(8),
    "--veto", "--reason", "borrower cured shortfall", "-o", vetoPath, "--json");
  const vetoBundle = JSON.parse(vetoRun.stdout || "{}");
  check(vetoRun.status === 0 && vetoBundle.decision === "VETO" && vetoBundle.directCalldata?.startsWith("0xf6837c75"),
    "kf erc3643 approve --veto signs PQ veto bundle");
  check(kf("erc3643", "verify-approval", vetoPath, "--event", evApPath).status !== 0,
    "kf erc3643 verify-approval refuses VETO against IntentApproved event");

  const badIntent = join(dir, "bad-intent.json");
  writeFileSync(badIntent, JSON.stringify({ ...intentBundle, doc: { ...intentBundle.doc, amount: "999999" } }));
  check(kf("erc3643", "approve", badIntent, "-f", gFile, "--guardian", A(8), "--reason", "blind?").status !== 0,
    "kf erc3643 approve refuses tampered intent bundle before signing");

  // Revoking guardian in local CRL blocks kf erc3643 approve and verify-approval
  const gRevCrl = join(dir, "guardian-revoked.json");
  const revCert = join(dir, "g-revoke.json");
  check(kf("id", "revoke", "-f", gFile, "--reason", "compromised", "-o", revCert).status === 0, "kf id revoke guardian");
  check(kf("id", "crl", "import", revCert, "--crl", gRevCrl).status === 0, "kf id crl import guardian revocation");
  check(kf("erc3643", "approve", intentBundle.bundlePath, "-f", gFile, "--guardian", A(8), "--crl", gRevCrl).status !== 0,
    "kf erc3643 approve refuses when guardian is revoked in CRL");
  check(kf("erc3643", "verify-approval", apPath, "--crl", gRevCrl).status !== 0,
    "kf erc3643 verify-approval refuses revoked guardian signer");
}

// ---------------------------------------------------------------------------
section("10. Event indexer, local JSONL audit store, citations & zgres sink (Roadmap #5)");
{
  const word = (h) => h.replace(/^0x/, "").toLowerCase().padStart(64, "0");
  const addrTopic = (a) => `0x${word(a)}`;
  const b16Topic = (b16) => `0x${b16.replace(/^0x/, "").toLowerCase().padEnd(64, "0")}`;
  const uWord = (n) => BigInt(n).toString(16).padStart(64, "0");
  const tx = (n) => `0x${String(n).repeat(64)}`;

  // 10a. Event catalog + ABI decoder
  const uniqueTopics = new Set(GATEWAY_EVENTS.map((e) => e.topic0));
  check(GATEWAY_EVENTS.length === 24 && uniqueTopics.size === 24, "all 24 KeyflowerAgentGateway events have unique topic0 hashes");
  const opFl = plant({ label: "audit-op" });
  const gFl = plant({ label: "audit-g1" });
  const opFp = identityFingerprint(opFl);
  const gFp = identityFingerprint(gFl);
  const opB16 = fingerprintToBytes16(opFp);
  const gB16 = fingerprintToBytes16(gFp);
  check(bytes16ToFingerprint(opB16) === opFp && bytes16ToFingerprint(ZERO_BYTES16) === null, "bytes16ToFingerprint round-trips and maps zero to null");

  const freezeEvidence = [{ label: "sanctions-hit", digest: evidenceDigest("OFAC SDN match 0.99") }];
  const freezeSigned = signAgentIntent(
    opFl,
    { chainId: 43113, gateway: A(1), token: A(2), action: "FREEZE_ADDRESS", from: A(3), operator: A(5), nonce: 0, deadline: 4_000_000_000 },
    { reason: "Sanctions screening match (case #9021)", evidence: freezeEvidence },
  );
  const unfreezeSigned = signAgentIntent(
    opFl,
    { chainId: 43113, gateway: A(1), token: A(2), action: "UNFREEZE_ADDRESS", from: A(3), operator: A(5), nonce: 1, deadline: 4_000_000_000 },
    { reason: "False positive confirmed by compliance", evidence: [{ label: "clearance", digest: evidenceDigest("ticket-9021-cleared") }] },
  );
  const unfreezeApproval = signGuardianApproval(
    gFl,
    { chainId: 43113, gateway: A(1), guardian: A(8), intentId: unfreezeSigned.digest, decision: "APPROVE", deadline: 4_000_000_000 },
    { reason: "Compliance sign-off verified", evidence: [{ label: "review", digest: evidenceDigest("signed-memo-42") }] },
  );

  const makeExecLog = (signed, blockNumber, txHash, logIndex) => ({
    address: A(1),
    blockNumber: `0x${blockNumber.toString(16)}`,
    blockHash: tx("a"),
    transactionHash: txHash,
    transactionIndex: "0x0",
    logIndex: `0x${logIndex.toString(16)}`,
    topics: [
      EVENT_BY_NAME.get("AgentActionExecuted").topic0,
      signed.digest,
      addrTopic(signed.doc.operator),
      b16Topic(opB16),
    ],
    data: `0x${[
      word(signed.doc.token),
      uWord(ACTIONS.find((x) => x.name === signed.doc.action).id),
      word(signed.doc.from),
      word(signed.doc.to),
      uWord(signed.doc.amount),
      word(signed.doc.onchainId),
      word(signed.pqAttestation),
    ].join("")}`,
  });

  const makeProposedLog = (signed, blockNumber, txHash, logIndex) => ({
    address: A(1),
    blockNumber: `0x${blockNumber.toString(16)}`,
    blockHash: tx("b"),
    transactionHash: txHash,
    transactionIndex: "0x0",
    logIndex: `0x${logIndex.toString(16)}`,
    topics: [
      EVENT_BY_NAME.get("IntentProposed").topic0,
      signed.digest,
      addrTopic(signed.doc.operator),
      b16Topic(opB16),
    ],
    data: `0x${[
      word(signed.doc.token),
      uWord(ACTIONS.find((x) => x.name === signed.doc.action).id),
      word(signed.pqAttestation),
      uWord(4_000_050_000),
    ].join("")}`,
  });

  const makeApprovedLog = (approval, blockNumber, txHash, logIndex, approvalsCount = 1, classical = false) => ({
    address: A(1),
    blockNumber: `0x${blockNumber.toString(16)}`,
    blockHash: tx("c"),
    transactionHash: txHash,
    transactionIndex: "0x0",
    logIndex: `0x${logIndex.toString(16)}`,
    topics: [
      EVENT_BY_NAME.get("IntentApproved").topic0,
      approval.doc.intentId,
      addrTopic(approval.doc.guardian),
      b16Topic(classical ? ZERO_BYTES16 : gB16),
    ],
    data: `0x${[
      word(classical ? ZERO_BYTES32 : approval.pqApprovalAttestation),
      uWord(approvalsCount),
    ].join("")}`,
  });

  const freezeLog = makeExecLog(freezeSigned, 10, tx("1"), 0);
  const propLog = makeProposedLog(unfreezeSigned, 11, tx("2"), 0);
  const appLog = makeApprovedLog(unfreezeApproval, 12, tx("3"), 0, 1, false);
  const appClassicalLog = makeApprovedLog(
    { doc: { intentId: unfreezeSigned.digest, guardian: A(9) }, pqApprovalAttestation: ZERO_BYTES32 },
    12, tx("4"), 0, 2, true,
  );
  const unfreezeExecLog = makeExecLog(unfreezeSigned, 15, tx("5"), 0);

  const decFreeze = decodeGatewayLog(freezeLog);
  check(
    decFreeze.event === "AgentActionExecuted"
    && decFreeze.actionName === "FREEZE_ADDRESS"
    && decFreeze.args.from === A(3)
    && decFreeze.args.pqFingerprint === opB16
    && decFreeze.args.pqAttestation === freezeSigned.pqAttestation,
    "decodeGatewayLog decodes AgentActionExecuted topics & static ABI words",
  );
  check(decodeGatewayLog({ topics: [`0x${"ff".repeat(32)}`], data: "0x" }) === null, "decodeGatewayLog ignores non-gateway topics");
  throws(() => decodeGatewayLog({ ...freezeLog, removed: true }), /reorged\/removed/, "decodeGatewayLog refuses removed/reorged logs");
  throws(
    () => decodeGatewayLog({ ...freezeLog, topics: [...freezeLog.topics.slice(0, 3), `0x${opB16.slice(2)}${"00".repeat(15)}01`] }),
    /non-zero trailing padding/,
    "decodeGatewayLog rejects dirty trailing bits in bytes16 topic",
  );

  // 10b. Mock RPC indexer + late PQ document upgrade + idempotency + state binding
  const adir = mkdtempSync(join(tmpdir(), "kf-erc3643-audit-"));
  const docsDir = join(adir, "docs");
  const storePath = join(adir, "audit.jsonl");
  const allLogs = [freezeLog, propLog, appLog, appClassicalLog, unfreezeExecLog];
  let rpcLogCalls = 0;
  const mockRpc = {
    async request({ method, params }) {
      if (method === "eth_chainId") return "0xa869"; // 43113
      if (method === "eth_blockNumber") return "0x14"; // 20
      if (method === "eth_getLogs") {
        rpcLogCalls++;
        const lo = Number(BigInt(params[0].fromBlock));
        const hi = Number(BigInt(params[0].toBlock));
        return allLogs.filter((l) => {
          const b = Number(BigInt(l.blockNumber));
          return b >= lo && b <= hi;
        });
      }
      if (method === "eth_getBlockByNumber") {
        const b = Number(BigInt(params[0]));
        return { timestamp: `0x${(1_700_000_000 + b * 12).toString(16)}` };
      }
      throw new Error(`unexpected RPC ${method}`);
    },
  };

  // Pass 1: index before PQ docs arrive -> unmatched (except classical approval)
  const pass1 = await indexGatewayEvents({
    rpc: mockRpc, gateway: A(1), docs: [docsDir], storePath, chunkSize: 10, confirmations: 2,
  });
  check(pass1.indexed === 5 && pass1.toBlock === 18 && rpcLogCalls === 2, "indexGatewayEvents paginates eth_getLogs with confirmations cap");
  const stored1 = loadAuditStore(storePath);
  check(
    stored1.length === 5
    && stored1[0].pqStatus === "unmatched"
    && stored1[0].timestamp === 1_700_000_120
    && stored1[3].pqStatus === "classical",
    "pass 1 records unmatched PQ events, classical approval, and block timestamps",
  );

  // Pass 2: idempotent re-run skips everything
  const pass2 = await indexGatewayEvents({ rpc: mockRpc, gateway: A(1), docs: [docsDir], storePath, fromBlock: 0 });
  check(pass2.indexed === 0 && pass2.upgraded === 0 && pass2.skipped === 5, "re-indexing same range is idempotent (0 dupes)");

  // Pass 3: PQ docs arrive (plus one tampered file) -> upgrades unmatched -> verified
  const bundleWrite = (name, obj) => writeFileSync(join(docsDir, name), JSON.stringify(obj, null, 2));
  const fsMkdir = await import("node:fs");
  fsMkdir.mkdirSync(docsDir, { recursive: true });
  bundleWrite("freeze.intent.json", {
    kind: BUNDLE_KIND, intentId: freezeSigned.digest, pqAttestation: freezeSigned.pqAttestation, doc: freezeSigned.doc,
  });
  bundleWrite("unfreeze.intent.json", unfreezeSigned.doc);
  bundleWrite("unfreeze.approval.json", {
    kind: APPROVAL_BUNDLE_KIND, intentId: unfreezeSigned.digest, decision: "APPROVE",
    pqApprovalAttestation: unfreezeApproval.pqApprovalAttestation, approvalDigest: unfreezeApproval.digest,
    doc: unfreezeApproval.doc,
  });
  bundleWrite("tampered.intent.json", { ...freezeSigned.doc, reason: "back-filled lie" });

  const pass3 = await indexGatewayEvents({ rpc: mockRpc, gateway: A(1), docs: [docsDir], storePath });
  check(pass3.indexed === 0 && pass3.upgraded === 4 && pass3.diagnostics.length === 1,
    "late-arriving ML-DSA-87 docs upgrade unmatched records to verified while rejecting tampered doc");

  const stored3 = loadAuditStore(storePath);
  check(
    stored3.length === 5
    && stored3.find((r) => r.txHash === tx("1")).pqStatus === "verified"
    && stored3.find((r) => r.txHash === tx("1")).pqDoc.reason === "Sanctions screening match (case #9021)"
    && stored3.find((r) => r.txHash === tx("3")).pqStatus === "verified"
    && stored3.find((r) => r.txHash === tx("3")).pqDoc.reason === "Compliance sign-off verified",
    "JSONL store resolves latest verified revisions without duplicating eventKeys",
  );

  // State binding refuses mixing gateways
  let mixErr = "";
  try { await indexGatewayEvents({ rpc: mockRpc, gateway: A(2), storePath }); } catch (e) { mixErr = e.message; }
  check(/refusing to mix/.test(mixErr), "audit state file refuses mixing another gateway into the same store");

  // 10c. "Why was this frozen?" query engine with citations
  const timelines = buildIntentTimelines(stored3);
  check(timelines.length === 2 && timelines[1].approvals.length === 2 && timelines[1].status === "executed",
    "buildIntentTimelines correlates proposal, PQ + classical approvals, and execution");

  const report = explainAudit(stored3, { question: `why was ${A(3)} frozen?` });
  check(
    report.cases.length === 2
    && report.freezeState?.addressFrozen === false
    && report.citations.length >= 4
    && report.summary.includes("Sanctions screening match (case #9021)")
    && report.summary.includes("Compliance sign-off verified")
    && report.summary.includes("[1]"),
    'explainAudit answers "why was <addr> frozen?" with full timeline, freezeState, and numbered citations',
  );
  const filtered = queryAuditRecords(stored3, { text: "sanctions-hit", fingerprint: opFp });
  check(filtered.length === 1 && filtered[0].intentId === freezeSigned.digest, "queryAuditRecords filters by evidence label & PQ fingerprint");

  // 10d. zgres format + strict schema + real HTTP mock server (ingest + SSE recall)
  const note = formatZgresNote(stored3[0]);
  const allowedZgresKeys = new Set(["content", "summary", "source_uri", "initial_tags", "tier_hint", "ring_hint"]);
  check(
    Object.keys(note).every((k) => allowedZgresKeys.has(k))
    && note.source_uri.startsWith("keyflower://erc3643/43113/")
    && note.initial_tags.length <= 32
    && note.initial_tags.every((t) => t.length >= 1 && t.length <= 64)
    && note.summary.length <= 500
    && note.content.includes("Sanctions screening match (case #9021)"),
    "formatZgresNote matches zgres strict IngestRequest schema",
  );

  const ingestedNotes = [];
  const zgresToken = "zg_test_secret_token";
  const zgresSrv = createServer((req, res) => {
    if (req.headers.authorization !== `Bearer ${zgresToken}`) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const data = JSON.parse(body || "{}");
      if (req.url === "/v1/memories/ingest" && req.method === "POST") {
        const extraKeys = Object.keys(data).filter((k) => !allowedZgresKeys.has(k));
        if (extraKeys.length > 0 || !data.content) {
          res.writeHead(400, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_request", extraKeys }));
          return;
        }
        const id = `00000000-0000-4000-8000-${String(ingestedNotes.length + 1).padStart(12, "0")}`;
        ingestedNotes.push({ id, ...data });
        res.writeHead(201, { "content-type": "application/json" });
        res.end(JSON.stringify({ note_id: id, action_taken: "inserted", assigned_ring: data.ring_hint ?? "core" }));
        return;
      }
      if (req.url === "/v1/memories/recall" && req.method === "POST") {
        res.writeHead(200, { "content-type": "text/event-stream; charset=utf-8" });
        const hit = ingestedNotes.find((n) => n.content.includes(A(3)));
        res.write(`event: traversal_trace\ndata: ${JSON.stringify({ hops: 1, matched: hit ? [hit.id] : [] })}\n\n`);
        res.write(`event: delta\ndata: ${JSON.stringify({ token: `Address ${A(3)} was frozen due to Sanctions screening match (case #9021) [${hit?.id}].` })}\n\n`);
        res.write(`event: governance_status\ndata: ${JSON.stringify({ post_check: "pass" })}\n\n`);
        res.write(`event: complete\ndata: ${JSON.stringify({ citation_ids: hit ? [hit.id] : [], context_note_ids: hit ? [hit.id] : [], finish_reason: "stop" })}\n\n`);
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((r) => zgresSrv.listen(0, "127.0.0.1", r));
  const zgresUrl = `http://127.0.0.1:${zgresSrv.address().port}`;
  try {
    const zSink = createZgresSink({ baseUrl: zgresUrl, apiKey: zgresToken, ringHint: "core", tierHint: 2 });
    const pass4 = await indexGatewayEvents({ rpc: mockRpc, gateway: A(1), docs: [docsDir], storePath, sink: zSink });
    check(pass4.sinkIngested === 5 && pass4.sinkErrors.length === 0 && ingestedNotes.length === 5,
      "indexGatewayEvents files every audit record into zgres /v1/memories/ingest");
    const pass5 = await indexGatewayEvents({ rpc: mockRpc, gateway: A(1), docs: [docsDir], storePath, sink: zSink });
    check(pass5.sinkIngested === 0 && ingestedNotes.length === 5,
      "zgres sink tracks synced eventKeys in state and never double-ingests");

    const recalled = await zSink.recall(`Why was ${A(3)} frozen?`);
    check(
      recalled.answer.includes("Sanctions screening match (case #9021)")
      && recalled.citationIds.length === 1
      && recalled.governanceStatus?.post_check === "pass"
      && recalled.finishReason === "stop",
      "createZgresSink.recall parses zgres SSE stream and citations",
    );

    // 10e. CLI end-to-end: kf erc3643 index --logs ... --zgres ... & kf erc3643 audit
    const kfAsync = (args, env = {}) => new Promise((resolveP) => {
      const p = spawn(process.execPath, [CLI, ...args], { env: { ...process.env, ...env } });
      let stdout = "", stderr = "";
      p.stdout.on("data", (d) => { stdout += d; });
      p.stderr.on("data", (d) => { stderr += d; });
      p.on("close", (status) => resolveP({ status, stdout, stderr }));
    });
    const logsFile = join(adir, "logs.json");
    const cliStore = join(adir, "cli-audit.jsonl");
    writeFileSync(logsFile, JSON.stringify(allLogs));
    const idxCli = await kfAsync([
      "erc3643", "index", "--logs", logsFile, "--chain-id", "43113", "--gateway", A(1),
      "--docs", docsDir, "--store", cliStore, "--zgres", zgresUrl, "--json",
    ], { KEYFLOWER_HOME: adir, ZGRES_API_KEY: zgresToken });
    const idxOut = JSON.parse(idxCli.stdout || "{}");
    check(idxCli.status === 0 && idxOut.indexed === 5 && idxOut.sinkIngested === 5,
      "kf erc3643 index --logs indexes, verifies PQ docs, persists JSONL, and files into zgres");

    const audLocal = await kfAsync([
      "erc3643", "audit", `why was ${A(3)} frozen?`, "--store", cliStore, "--json",
    ], { KEYFLOWER_HOME: adir });
    const audOut = JSON.parse(audLocal.stdout || "{}");
    check(audLocal.status === 0 && audOut.cases?.length === 2 && audOut.citations?.length >= 4,
      "kf erc3643 audit answers local JSONL query with citations");

    const audZgres = await kfAsync([
      "erc3643", "audit", `why was ${A(3)} frozen?`, "--zgres", zgresUrl, "--json",
    ], { KEYFLOWER_HOME: adir, ZGRES_API_KEY: zgresToken });
    const audZOut = JSON.parse(audZgres.stdout || "{}");
    check(audZgres.status === 0 && audZOut.answer?.includes("Sanctions screening match") && audZOut.citationIds?.length === 1,
      "kf erc3643 audit --zgres recalls governed answer + citations from zgres");
  } finally {
    await new Promise((r) => zgresSrv.close(r));
  }
}

// ----------------------------------------------------------------------- 11
section("11. Avalanche L1 on-chain ML-DSA-87 auth, SHA-384 key binding & CLI --l1");
{
  const opFlower = plant({ label: "l1-op" });
  const gFlower = plant({ label: "l1-guardian" });
  const opKey = identityPqKeyDigest(opFlower.identity.pub);
  check(
    opKey.pqFingerprint === identityFingerprint(opFlower)
    && opKey.pqFingerprintBytes16 === fingerprintToBytes16(opKey.pqFingerprint)
    && /^0x[0-9a-f]{64}$/.test(opKey.pqKeyHashTail)
    && (opKey.spkiHex.length - 2) / 2 === L1_PQ_SPKI_BYTES,
    "identityPqKeyDigest splits 48-byte SHA-384(SPKI DER) into bytes16 fp + bytes32 tail",
  );

  // Reject non-canonical SPKI DER header
  throws(
    () => identityPqKeyDigest(`0x00${opKey.spkiHex.slice(4)}`),
    /canonical/,
    "identityPqKeyDigest refuses tampered SPKI DER prefix",
  );

  const l1Intent = signAgentIntent(
    opFlower,
    { ...base, chainId: 431130, action: "FREEZE_PARTIAL", from: A(3), amount: "50000" },
    { reason: "L1 precompile enforcement check", l1Auth: true },
  );
  const plainIntent = signAgentIntent(
    opFlower,
    { ...base, chainId: 431130, action: "FREEZE_PARTIAL", from: A(3), amount: "50000" },
    { reason: "L1 precompile enforcement check", l1Auth: false },
  );
  check(
    l1Intent.l1Auth
    && (l1Intent.l1Auth.pqPubKey.length - 2) / 2 === L1_PQ_SPKI_BYTES
    && (l1Intent.l1Auth.pqSig.length - 2) / 2 === L1_PQ_SIG_BYTES
    && Buffer.from(l1Intent.l1Auth.messageHex.slice(2), "hex").length === 99
    && plainIntent.l1Auth === undefined,
    "signAgentIntent({ l1Auth: true }) signs 99-byte L1 intent message without altering doc schema",
  );

  const vL1 = verifyL1IntentAuth({
    intentId: l1Intent.digest,
    operator: base.operator,
    pqPubKey: l1Intent.l1Auth.pqPubKey,
    pqSig: l1Intent.l1Auth.pqSig,
    expectFingerprint: opKey.pqFingerprint,
    expectKeyTail: opKey.pqKeyHashTail,
  });
  check(vL1.valid && vL1.pqKeyHashTail === opKey.pqKeyHashTail, "verifyL1IntentAuth verifies ML-DSA-87 sig + full 48-byte SHA-384 key");

  // Tampering sig, operator, intentId, tail, or revoking must fail closed
  const flippedSig = `0x${(parseInt(l1Intent.l1Auth.pqSig.slice(2, 4), 16) ^ 1).toString(16).padStart(2, "0")}${l1Intent.l1Auth.pqSig.slice(4)}`;
  throws(() => verifyL1IntentAuth({ ...l1Intent.l1Auth, pqSig: flippedSig }), /invalid/, "1-bit L1 intent sig flip rejected");
  throws(() => verifyL1IntentAuth({ ...l1Intent.l1Auth, operator: A(6) }), /invalid/, "cross-operator L1 intent replay rejected");
  throws(() => verifyL1IntentAuth({ ...l1Intent.l1Auth, expectKeyTail: `0x${"ff".repeat(32)}` }), /tail/, "mismatched L1 key tail rejected");
  throws(() => verifyL1IntentAuth({ ...l1Intent.l1Auth, isRevoked: () => true }), /revoked/, "revoked L1 operator rejected");

  // Approval L1 auth (101-byte domain-separated message)
  const l1Ap = signGuardianApproval(
    gFlower,
    { chainId: 431130, gateway: A(1), guardian: A(8), intentId: l1Intent.digest, decision: "APPROVE", deadline: base.deadline },
    { reason: "L1 guardian sign-off", l1Auth: true },
  );
  const gKey = identityPqKeyDigest(gFlower.identity.pub);
  check(
    l1Ap.l1Auth && Buffer.from(l1Ap.l1Auth.messageHex.slice(2), "hex").length === 101,
    "signGuardianApproval({ l1Auth: true }) signs 101-byte L1 approval message",
  );
  const vApL1 = verifyL1ApprovalAuth({
    approvalDigest: l1Ap.digest,
    guardian: A(8),
    pqPubKey: l1Ap.l1Auth.pqPubKey,
    pqSig: l1Ap.l1Auth.pqSig,
    expectFingerprint: gKey.pqFingerprint,
    expectKeyTail: gKey.pqKeyHashTail,
  });
  check(vApL1.valid && vApL1.pqFingerprint === gKey.pqFingerprint, "verifyL1ApprovalAuth verifies guardian L1 signature + key tail");
  // Cross-domain separation: intent sig cannot verify as approval sig even for same bytes32
  throws(() => verifyL1ApprovalAuth({
    approvalDigest: l1Intent.digest,
    guardian: base.operator,
    pqPubKey: l1Intent.l1Auth.pqPubKey,
    pqSig: l1Intent.l1Auth.pqSig,
  }), /invalid/, "intent L1 signature cannot verify in approval L1 domain");

  // Zero-dep calldata selectors match Solidity ABI
  const fakeSig65 = `0x${"33".repeat(32)}${"44".repeat(32)}1c`;
  check(encodeSubmitPqCalldata(l1Intent.doc, l1Intent.pqAttestation, base.operator, l1Intent.l1Auth.pqPubKey, l1Intent.l1Auth.pqSig).startsWith("0x"),
    "encodeSubmitPqCalldata encodes valid calldata");
  check(encodeSubmitWithPqCalldata(l1Intent.doc, l1Intent.pqAttestation, fakeSig65, l1Intent.l1Auth.pqPubKey, l1Intent.l1Auth.pqSig).startsWith("0x"),
    "encodeSubmitWithPqCalldata encodes valid calldata");
  check(encodeApproveByPqSigCalldata(l1Ap.doc, l1Ap.pqApprovalAttestation, l1Ap.l1Auth.pqPubKey, l1Ap.l1Auth.pqSig).startsWith("0x"),
    "encodeApproveByPqSigCalldata encodes valid calldata");
  check(encodeApproveBySigWithPqCalldata(l1Ap.doc, l1Ap.pqApprovalAttestation, fakeSig65, l1Ap.l1Auth.pqPubKey, l1Ap.l1Auth.pqSig).startsWith("0x"),
    "encodeApproveBySigWithPqCalldata encodes valid calldata");
  check(encodeVerifyKeyflowerCalldata(l1Intent.l1Auth.pqPubKey, l1Intent.l1Auth.messageHex, l1Intent.l1Auth.pqSig).startsWith("0x57a2a098"),
    "encodeVerifyKeyflowerCalldata uses exact 0x57a2a098 selector");
  check(encodeKeyflowerDigestCalldata(l1Intent.l1Auth.pqPubKey).startsWith("0x4b71b037"),
    "encodeKeyflowerDigestCalldata uses exact 0x4b71b037 selector");

  // Cross-language KAT fixture check
  const katPath = join(ROOT, "contracts", "avalanche-l1", "precompile", "mldsa87", "testdata", "keyflower_kat.json");
  if (existsSync(katPath)) {
    const kat = JSON.parse(readFileSync(katPath, "utf8"));
    const katDigest = identityPqKeyDigest(kat.spkiHex);
    check(
      katDigest.pqFingerprintBytes16 === kat.pqFingerprintBytes16
      && katDigest.pqKeyHashTail === kat.pqKeyHashTail
      && kat.spkiHex.length === 2 + L1_PQ_SPKI_BYTES * 2
      && kat.sigHex.length === 2 + L1_PQ_SIG_BYTES * 2,
      "cross-language Avalanche L1 Go/JS KAT vector matches SPKI SHA-384 digest & FIPS 204 sizes",
    );
  }

  // CLI: kf erc3643 info (outputs pqKeyHashTail + verifier), prepare --l1, approve --l1
  const l1Dir = mkdtempSync(join(tmpdir(), "kf-erc3643-l1-"));
  const l1Env = { KEYFLOWER_PASSPHRASE: "l1-test-pass", KEYFLOWER_HOME: l1Dir };
  const kfSync = (args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { ...process.env, ...l1Env } });
  const opFile = join(l1Dir, "op.flower");
  const gFile = join(l1Dir, "g.flower");
  kfSync(["plant", "-f", opFile, "--label", "l1-cli-op"]);
  kfSync(["plant", "-f", gFile, "--label", "l1-cli-g"]);
  const infoR = kfSync(["erc3643", "info", "-f", opFile, "--json"]);
  const infoJson = JSON.parse(infoR.stdout || "{}");
  check(
    infoR.status === 0
    && /^0x[0-9a-f]{64}$/.test(infoJson.pqKeyHashTail)
    && infoJson.l1VerifierAddress === L1_PQ_VERIFIER_ADDRESS,
    "kf erc3643 info --json outputs pqKeyHashTail and canonical L1 verifier address",
  );
  const prepR = kfSync([
    "erc3643", "prepare", "PAUSE", "--chain-id", "431130", "--gateway", A(1), "--operator", A(5), "--token", A(2),
    "--reason", "L1 CLI pause", "--l1", "-f", opFile, "--outbox", join(l1Dir, "outbox"), "--state", join(l1Dir, "state.json"), "--json",
  ]);
  const prepJson = JSON.parse(prepR.stdout || "{}");
  check(
    prepR.status === 0 && prepJson.l1Auth?.pqKeyHashTail === infoJson.pqKeyHashTail,
    "kf erc3643 prepare --l1 writes bundle with verified l1Auth",
  );
  const apR = kfSync([
    "erc3643", "approve", prepJson.bundlePath, "--guardian", A(8), "--reason", "L1 CLI approve",
    "--l1", "-f", gFile, "-o", join(l1Dir, "ap.json"), "--json",
  ]);
  const apJson = JSON.parse(apR.stdout || "{}");
  check(
    apR.status === 0 && apJson.l1Auth && verifyL1ApprovalAuth({
      approvalDigest: apJson.approvalDigest,
      guardian: A(8),
      pqPubKey: apJson.l1Auth.pqPubKey,
      pqSig: apJson.l1Auth.pqSig,
    }).valid,
    "kf erc3643 approve --l1 writes approval bundle with verifiable l1Auth",
  );
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
