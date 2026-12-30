// KEYflower Agent Wallet M1 — spend intents + local spend policy (`npm run test:wallet`).
//
// Zero-dependency. Pinned EIP-712 / ABI vectors below were produced
// independently with ethers v6 (`TypedDataEncoder`, `Interface`,
// `solidityPacked`) and must never be regenerated from this module's output.

import { plant, identityFingerprint } from "../keyflower.mjs";
import { suite as getSuite, CURRENT } from "../src/suite.mjs";
import { pqDocMessage, verifyPqDocument, ZERO_ADDRESS, ZERO_BYTES32 } from "../agent/intent-core.mjs";
import { verifyAgentIntent, signGuardianApproval, verifyGuardianApproval } from "../agent/erc3643.mjs";
import {
  SPEND_KIND,
  SPEND_PURPOSE,
  POLICY_KIND,
  NATIVE_ASSET,
  ZERO_SELECTOR,
  SPEND_TYPE_STRING,
  SPEND_TYPEHASH,
  ERC7579_MODE_SINGLE_DEFAULT,
  SPEND_ACTIONS,
  spendActionByName,
  normalizeSpendFields,
  chargeOf,
  executionCall,
  erc7579SingleExecution,
  encodeErc7579ExecuteCalldata,
  spendDomainSeparator,
  spendStructHash,
  spendDigest,
  spendTypedData,
  signSpendIntent,
  verifySpendIntent,
  normalizeSpendPolicy,
  spendPolicyHash,
  spentInWindow,
  evaluateSpend,
  preflightSpend,
  SPEND_USEROP_TYPE_STRING,
  SPEND_USEROP_TYPEHASH,
  SPEND_APPROVAL_TYPE_STRING,
  SPEND_APPROVAL_TYPEHASH,
  SPEND_VIOLATIONS,
  APPROVABLE_VIOLATION_MASK,
  violationMask,
  violationsFromMask,
  encodeExecuteUserOpSpendCalldata,
  encodeSpendUserOpCallData,
  encodeExecuteSpendCalldata,
  spendUserOpDigest,
  spendApprovalDigest,
  spendSessionConfig,
  userOpMaxGasCost,
  APPROVAL_KIND,
  APPROVAL_PURPOSE,
  SPEND_DECISIONS,
  SPEND_DECISION_TYPE_STRING,
  SPEND_DECISION_TYPEHASH,
  spendDecisionDigest,
  spendDecisionTypedData,
  encodeDecideWithPqCalldata,
  encodeDecideBySigCalldata,
  encodeExecuteApprovedCalldata,
  normalizeSpendApprovalFields,
  signSpendApproval,
  verifySpendApproval,
} from "../agent/wallet.mjs";
import { keccak256 } from "../src/suite.mjs";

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
const ATT = `0x${"ab".repeat(32)}`;
const CALL_DATA = "0xbb5f44e30000000000000000000000009999999999999999999999999999999999999999000000000000000000000000000000000000000000000000000000000000303900000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000004deadbeef00000000000000000000000000000000000000000000000000000000";

const base = { chainId: "43113", module: A(1), account: A(2), agent: A(3) };
const PAY = { ...base, action: "PAY", to: A(4), amount: "1000000000000000000", nonce: 0, deadline: 1900000000 };
const TRANSFER = { ...base, action: "TRANSFER", asset: A(5), to: A(4), amount: "25000000", nonce: 1, deadline: 1900000000 };
const CALL = { ...base, action: "CALL", to: A(6), amount: "5", data: CALL_DATA, nonce: 2, deadline: 1900000000 };

// ---------------------------------------------------------------------------
section("1. SpendIntent EIP-712 vectors (independent: ethers v6)");
{
  check(SPEND_TYPE_STRING === "SpendIntent(address account,address agent,uint8 action,address asset,address to,uint256 amount,bytes4 selector,bytes32 dataHash,bytes32 pqAttestation,uint64 nonce,uint64 deadline)", "SpendIntent type string is the M2 Solidity struct");
  check(SPEND_TYPEHASH === "0x5bb8e530cd782c92d4d08661a7a0f597a105b8d19b19894765554053c5ee51b7", "SPEND_TYPEHASH matches ethers v6");
  check(spendDomainSeparator(base) === "0x7b2ede0a3772de493346039954fc7c5d5de403ffb6711a38755d236680e2da48", "spend module domain separator matches ethers v6");
  check(spendStructHash(PAY, ATT) === "0x3b867f7ca175113283a2988fef85bf04669d8a954d74e29ca6e8645bbe440f26", "PAY struct hash matches ethers v6");
  check(spendDigest(PAY, ATT) === "0x14b6c8acee6b8ae439ebbb7e059c14c0071b9593beb0f40aff7fc341c87d7c4f", "PAY digest (intent id) matches ethers v6");
  check(spendStructHash(TRANSFER, ATT) === "0xfb48b36834b096640c417a07e8af485341a7aad0f2d20e89dbb322b818dbe873", "TRANSFER struct hash matches ethers v6");
  check(spendDigest(TRANSFER, ATT) === "0xe24cb18a7baaab7187a04506406a63ef215c3784fac583bc42f6a2678eaacd2a", "TRANSFER digest matches ethers v6");
  check(normalizeSpendFields(CALL).dataHash === "0xa6c0401f15b122479b7194a688e23d54a1d84a418dbab6f4d00b40e16b3fe85d", "CALL dataHash = keccak256(calldata) matches ethers v6");
  check(normalizeSpendFields(CALL).selector === "0xbb5f44e3", "CALL selector derived from calldata");
  check(spendStructHash(CALL, ATT) === "0x3f2ae7c1e2f16d19c8db6e88a110a7d0499895f88108c074f33f75218b215001", "CALL struct hash matches ethers v6");
  check(spendDigest(CALL, ATT) === "0x2c1372288c55536c21e2dcc64329185dbe0f8cbd15026331f882e3e967b40f09", "CALL digest matches ethers v6");
  const td = spendTypedData(CALL, ATT);
  check(td.primaryType === "SpendIntent" && td.types.SpendIntent.length === 11 && td.message.action === 2 && td.domain.verifyingContract === A(1), "spendTypedData builds the ethers / viem shape");
  check(spendDigest({ ...PAY, chainId: "43114" }, ATT) !== spendDigest(PAY, ATT), "digest binds chainId");
  check(spendDigest({ ...PAY, account: A(7) }, ATT) !== spendDigest(PAY, ATT), "digest binds the smart account (singleton module isolation)");
  check(spendDigest({ ...PAY, agent: A(7) }, ATT) !== spendDigest(PAY, ATT), "digest binds the agent session key");
  check(spendDigest(PAY, `0x${"cd".repeat(32)}`) !== spendDigest(PAY, ATT), "digest binds pqAttestation");
  check(SPEND_ACTIONS.map((a) => `${a.id}:${a.name}`).join(",") === "0:PAY,1:TRANSFER,2:CALL", "SpendAction enum order is PAY, TRANSFER, CALL");
  check(spendActionByName("transfer").id === 1 && spendActionByName(2).name === "CALL", "spendActionByName accepts names and ids");
  throws(() => spendActionByName("SWAP"), /unknown spend action/, "SWAP is not a v1 action (M6 deferred)");
}

// ---------------------------------------------------------------------------
section("2. ERC-7579 execution encoding (independent: ethers v6)");
{
  const pay = executionCall(PAY);
  const tr = executionCall(TRANSFER);
  const call = executionCall(CALL);
  check(pay.target === A(4) && pay.value === "1000000000000000000" && pay.data === "0x", "PAY executes as a plain value transfer to the payee");
  check(tr.target === A(5) && tr.value === "0" && tr.data === "0xa9059cbb000000000000000000000000444444444444444444444444444444444444444400000000000000000000000000000000000000000000000000000000017d7840", "TRANSFER executes ERC-20 transfer(to, amount), matches ethers v6");
  check(call.target === A(6) && call.value === "5" && call.data === CALL_DATA, "CALL executes the bound calldata with its value");
  check(erc7579SingleExecution(pay) === "0x44444444444444444444444444444444444444440000000000000000000000000000000000000000000000000de0b6b3a7640000", "ERC-7579 packed single execution (PAY) matches ethers solidityPacked");
  check(erc7579SingleExecution(tr) === "0x55555555555555555555555555555555555555550000000000000000000000000000000000000000000000000000000000000000a9059cbb000000000000000000000000444444444444444444444444444444444444444400000000000000000000000000000000000000000000000000000000017d7840", "ERC-7579 packed single execution (TRANSFER) matches ethers solidityPacked");
  check(ERC7579_MODE_SINGLE_DEFAULT === ZERO_BYTES32, "ERC-7579 single/default mode is bytes32(0)");
  check(encodeErc7579ExecuteCalldata(pay) === "0xe9ae5c5300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000003444444444444444444444444444444444444444440000000000000000000000000000000000000000000000000de0b6b3a7640000000000000000000000000000", "execute(bytes32,bytes) calldata (PAY) matches ethers v6");
  check(encodeErc7579ExecuteCalldata(tr) === "0xe9ae5c5300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000007855555555555555555555555555555555555555550000000000000000000000000000000000000000000000000000000000000000a9059cbb000000000000000000000000444444444444444444444444444444444444444400000000000000000000000000000000000000000000000000000000017d78400000000000000000", "execute(bytes32,bytes) calldata (TRANSFER) matches ethers v6");
  check(encodeErc7579ExecuteCalldata(call) === "0xe9ae5c530000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000d866666666666666666666666666666666666666660000000000000000000000000000000000000000000000000000000000000005bb5f44e30000000000000000000000009999999999999999999999999999999999999999000000000000000000000000000000000000000000000000000000000000303900000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000004deadbeef000000000000000000000000000000000000000000000000000000000000000000000000", "execute(bytes32,bytes) calldata (CALL) matches ethers v6");
  const c1 = chargeOf(TRANSFER), c2 = chargeOf(CALL);
  check(c1.asset === A(5) && c1.amount === "25000000" && c2.asset === NATIVE_ASSET && c2.amount === "5", "chargeOf: TRANSFER charges the token, CALL charges native value");
}

// ---------------------------------------------------------------------------
section("3. Spend intent shape checks (fail before signing)");
{
  const p = normalizeSpendFields({ ...PAY, asset: "native" });
  check(p.asset === ZERO_ADDRESS && p.selector === ZERO_SELECTOR && p.dataHash === ZERO_BYTES32 && p.data === "0x", "PAY normalizes to native asset, zero selector / dataHash / data");
  check(normalizeSpendFields({ ...PAY, to: `0x${"C".repeat(40)}` }).to === A("c"), "addresses are lowercased");
  throws(() => normalizeSpendFields({ ...PAY, asset: A(5) }), /native/, "PAY refuses an ERC-20 asset");
  throws(() => normalizeSpendFields({ ...PAY, amount: "0" }), /non-zero amount/, "PAY refuses a zero amount");
  throws(() => normalizeSpendFields({ ...PAY, data: "0xdeadbeef" }), /calldata/, "PAY refuses calldata");
  throws(() => normalizeSpendFields({ ...PAY, selector: "0xdeadbeef" }), /selector/, "PAY refuses a selector");
  throws(() => normalizeSpendFields({ ...TRANSFER, asset: "native" }), /non-zero ERC-20/, "TRANSFER refuses the native asset");
  throws(() => normalizeSpendFields({ ...TRANSFER, to: A(5) }), /own contract/, "TRANSFER refuses sending a token to itself");
  throws(() => normalizeSpendFields({ ...CALL, data: "0x" }), /at least 4 bytes/, "CALL refuses empty calldata");
  throws(() => normalizeSpendFields({ ...CALL, asset: A(5) }), /native value/, "CALL refuses an ERC-20 asset");
  throws(() => normalizeSpendFields({ ...CALL, selector: "0x12345678" }), /selector does not match/, "CALL refuses a selector that disagrees with calldata");
  throws(() => normalizeSpendFields({ ...CALL, dataHash: `0x${"11".repeat(32)}` }), /dataHash does not match/, "CALL refuses a dataHash that disagrees with calldata");
  throws(() => normalizeSpendFields({ ...CALL, data: `0x095ea7b3${"00".repeat(64)}` }), /approve/, "CALL never allows approve()");
  throws(() => normalizeSpendFields({ ...CALL, data: `0xa22cb465${"00".repeat(64)}` }), /setApprovalForAll/, "CALL never allows setApprovalForAll()");
  throws(() => normalizeSpendFields({ ...CALL, data: `0x23b872dd${"00".repeat(96)}` }), /transferFrom/, "CALL never allows transferFrom()");
  throws(() => normalizeSpendFields({ ...CALL, data: `0x${"ab".repeat(8 * 1024 + 1)}` }), /exceeds/, "CALL calldata is size-bounded");
  throws(() => normalizeSpendFields({ ...PAY, to: A(2) }), /smart account or the spend module/, "no action may target the smart account itself");
  throws(() => normalizeSpendFields({ ...CALL, to: A(1) }), /smart account or the spend module/, "no action may target the spend module (no self-uninstall)");
  throws(() => normalizeSpendFields({ ...PAY, agent: A(2) }), /agent session key must differ/, "agent session key may not be the account");
  throws(() => normalizeSpendFields({ ...PAY, chainId: "0" }), /chainId/, "zero chainId refused");
  throws(() => normalizeSpendFields({ ...PAY, deadline: 0 }), /deadline/, "zero deadline refused");
  throws(() => normalizeSpendFields({ ...PAY, nonce: "18446744073709551616" }), /out of range/, "nonce is uint64");
  throws(() => normalizeSpendFields({ ...PAY, memo: "hi" }), /unknown field "memo"/, "unknown fields refused");
}

// ---------------------------------------------------------------------------
section("4. ML-DSA-87 spend intent documents (19th domain keyflower/v2/agent-spend)");
const flower = plant({ label: "wallet-agent" });
const FP = identityFingerprint(flower);
const NOW = 1_800_000_000_000;
const NOW_S = NOW / 1000;
const live = (f) => ({ ...f, deadline: NOW_S + 600 });
{
  const s = getSuite(CURRENT);
  check(pqDocMessage(s, SPEND_PURPOSE, {}).toString("utf8").startsWith("keyflower/v2/agent-spend\n"), "spend docs sign under keyflower/v2/agent-spend\\n");
  check(SPEND_KIND === "keyflower/agent-spend/v1", "spend doc kind is keyflower/agent-spend/v1");
  throws(() => signSpendIntent(flower, live(PAY), { now: NOW }), /non-empty reason/, "signing refuses a missing reason");
  throws(() => signSpendIntent(flower, live(PAY), { reason: "   ", now: NOW }), /non-empty reason/, "signing refuses a blank reason");

  const signed = signSpendIntent(flower, live(CALL), { reason: "Top up the API credit vault for this month", now: NOW });
  check(signed.fingerprint === FP && signed.doc.kind === SPEND_KIND && signed.doc.dataHash === normalizeSpendFields(CALL).dataHash, "signSpendIntent returns doc, fingerprint and derived dataHash");
  check(signed.digest === spendDigest(live(CALL), signed.pqAttestation), "signed digest commits to the doc's pqAttestation");
  check(signed.call.target === A(6) && signed.call.data === CALL_DATA, "signed result carries the execution call");

  const v = verifySpendIntent(signed.doc, { expectFingerprint: FP, expectChainId: 43113, expectModule: A(1), expectAccount: A(2), expectAgent: A(3), requireUnexpired: true, now: NOW });
  check(v.valid && v.digest === signed.digest && v.pqAttestation === signed.pqAttestation && v.action.name === "CALL", "verifySpendIntent round-trips with every pin");
  check(verifySpendIntent(JSON.stringify(signed.doc)).valid, "verifySpendIntent accepts the JSON wire form");

  const tamper = (patch) => ({ ...signed.doc, ...patch });
  throws(() => verifySpendIntent(tamper({ amount: "6" })), /invalid/, "tampered amount breaks the PQ signature");
  throws(() => verifySpendIntent(tamper({ to: A(7) })), /invalid/, "tampered target breaks the PQ signature");
  throws(() => verifySpendIntent(tamper({ data: `${CALL_DATA.slice(0, -2)}ff` })), /dataHash does not match|canonical/, "tampered calldata is caught by the dataHash binding");
  throws(() => verifySpendIntent(tamper({ selector: "0xBB5F44E3" })), /canonical/, "non-canonical hex encoding (uppercase selector) rejected");
  throws(() => verifySpendIntent(tamper({ extra: 1 })), /unknown field "extra"/, "unknown doc field rejected");
  throws(() => verifySpendIntent(tamper({ kind: "keyflower/erc3643-intent/v1" })), /unexpected spend intent kind/, "wrong kind rejected");
  throws(() => verifySpendIntent(signed.doc, { isRevoked: (fp) => fp === FP }), /revoked/, "revoked agent rejected");
  throws(() => verifySpendIntent(signed.doc, { expectFingerprint: identityFingerprint(plant()) }), /expected/, "wrong pinned agent fingerprint rejected");
  throws(() => verifySpendIntent(signed.doc, { expectAccount: A(7) }), /account/, "wrong account pin rejected");
  throws(() => verifySpendIntent(signed.doc, { expectAgent: A(7) }), /agent/, "wrong agent pin rejected");
  throws(() => verifySpendIntent(signed.doc, { expectModule: A(7) }), /module/, "wrong module pin rejected");
  throws(() => verifySpendIntent(signed.doc, { expectChainId: 43114 }), /chain/, "wrong chain pin rejected");
  throws(() => verifySpendIntent(signed.doc, { requireUnexpired: true, now: NOW + 601_000 }), /deadline .* has passed/, "expired intent rejected when requireUnexpired");

  // Domain separation: the same doc does not verify under any other purpose,
  // and an ERC-3643 intent verifier refuses a spend doc outright.
  throws(() => verifyPqDocument(signed.doc, {
    kind: SPEND_KIND, purpose: "erc3643-intent",
    bodyKeys: Object.keys(signed.doc).filter((k) => k !== "sig"),
    normalizeFields: (b) => { const { v: _v, kind: _k, identity: _i, issuedAt: _t, reason: _r, evidence: _e, ...f } = b; return normalizeSpendFields(f); },
  }), /invalid/, "spend signature does not verify under the erc3643-intent domain");
  throws(() => verifyAgentIntent(signed.doc), /unknown field|unexpected/, "ERC-3643 verifier refuses a spend doc");

  // A blank reason cannot be smuggled in by re-signing the body directly.
  const blank = signSpendIntent(flower, live(PAY), { reason: "x", now: NOW });
  throws(() => verifySpendIntent({ ...blank.doc, reason: "" }), /invalid|reason/, "verify refuses a doc with an empty reason");
}

// ---------------------------------------------------------------------------
section("5. Spend policy schema (owner-authored)");
const POLICY = {
  kind: POLICY_KIND,
  ...base,
  expiresAt: NOW_S + 30 * 24 * 3600,
  assets: [
    { asset: "native", perTx: "1000000000000000000", perWindow: "2000000000000000000", windowSeconds: 86400, label: "AVAX" },
    { asset: A(5), perTx: "50000000", perWindow: "100000000", windowSeconds: 86400, label: "USDC (Fuji)" },
  ],
  payees: [A(4), A(8)],
  calls: [{ target: A(6), selector: "0xbb5f44e3", maxValue: "10", label: "router.swapExact" }],
};
{
  const n = normalizeSpendPolicy(POLICY);
  check(n.assets[0].asset === NATIVE_ASSET && n.maxIntentTtlSeconds === "3600" && n.calls[0].maxValue === "10", "policy normalizes (native asset, default TTL, call maxValue)");
  check(spendPolicyHash(POLICY) === spendPolicyHash(n) && /^0x[0-9a-f]{64}$/.test(spendPolicyHash(POLICY)), "spendPolicyHash is stable across normalization");
  check(spendPolicyHash({ ...POLICY, payees: [A(4)] }) !== spendPolicyHash(POLICY), "spendPolicyHash changes when the policy changes");
  const bad = (patch, re, msg) => throws(() => normalizeSpendPolicy({ ...POLICY, ...patch }), re, msg);
  bad({ kind: "nope" }, /kind/, "wrong policy kind refused");
  bad({ extra: true }, /unknown field "extra"/, "unknown policy field refused");
  bad({ assets: [] }, /1\.\.16 assets/, "policy needs at least one asset");
  bad({ assets: [POLICY.assets[0], POLICY.assets[0]] }, /twice/, "duplicate asset refused");
  bad({ assets: [{ ...POLICY.assets[0], perTx: "3000000000000000000" }] }, /perTx may not exceed perWindow/, "perTx above perWindow refused");
  bad({ assets: [{ ...POLICY.assets[0], perTx: "0" }] }, /perTx must be non-zero/, "zero perTx refused");
  bad({ assets: [{ ...POLICY.assets[0], windowSeconds: 30 }] }, /windowSeconds/, "too-short window refused");
  bad({ assets: [{ ...POLICY.assets[0], asset: A(2) }] }, /account or module/, "budgeting the account itself refused");
  bad({ payees: [A(2)] }, /account or the module/, "account as payee refused");
  bad({ payees: [A(4), A(4)] }, /twice/, "duplicate payee refused");
  bad({ calls: [{ target: A(5), selector: "0xa9059cbb" }] }, /budgeted asset; use TRANSFER/, "CALL on a budgeted token refused (no budget bypass)");
  bad({ calls: [{ target: A(9), selector: "0x095ea7b3" }] }, /grants spending power/, "allowlisting approve() refused");
  bad({ calls: [{ target: A(1), selector: "0xbb5f44e3" }] }, /account or the module/, "allowlisting a call to the module refused");
  bad({ calls: [{ target: A(6), selector: "0x00000000" }] }, /selector must be non-zero/, "zero selector refused");
  bad({ maxIntentTtlSeconds: 0 }, /maxIntentTtlSeconds/, "zero intent TTL refused");
  bad({ expiresAt: 0 }, /expiresAt/, "zero session expiry refused");
}

// ---------------------------------------------------------------------------
section("6. Local spend preflight (allow / needs-approval / refuse)");
{
  const ev = (fields, opts = {}) => evaluateSpend(fields, POLICY, { reason: "pay the invoice", now: NOW, ...opts });
  const codes = (v) => v.violations.map((x) => x.code).sort().join(",");

  const ok = ev(live(PAY));
  check(ok.decision === "allow" && ok.violations.length === 0 && ok.budget.remaining === "2000000000000000000", "in-limit PAY to a listed payee is allowed");
  check(ev(live(TRANSFER)).decision === "allow", "in-limit TRANSFER of the budgeted stablecoin is allowed");
  check(ev(live(CALL)).decision === "allow", "allowlisted CALL with value under its max is allowed");
  check(preflightSpend(live(PAY), POLICY, { reason: "ok", now: NOW }).decision === "allow", "preflightSpend returns the verdict when allowed");

  // approvable (owner proposal) cases
  const overTx = ev({ ...live(PAY), amount: "1500000000000000000" });
  check(overTx.decision === "needs-approval" && codes(overTx) === "OVER_PER_TX", "over the per-tx cap needs owner approval");
  const spent = [
    { asset: "native", amount: "900000000000000000", at: NOW_S - 60 },
    { asset: "native", amount: "900000000000000000", at: NOW_S - 120 },
  ];
  const overWin = ev(live(PAY), { spent });
  check(overWin.decision === "needs-approval" && codes(overWin) === "OVER_WINDOW" && overWin.budget.spent === "1800000000000000000", "over the window cap (with earlier spends) needs owner approval");
  const yesterday = [{ asset: "native", amount: "1900000000000000000", at: NOW_S - 86400 }];
  check(ev(live(PAY), { spent: yesterday }).decision === "allow", "spends from the previous aligned window do not count");
  check(ev(live(PAY), { spent: [{ asset: A(5), amount: "99999999", at: NOW_S }] }).decision === "allow", "spends of another asset do not count");
  check(spentInWindow(spent, "native", 86400, NOW_S) === 1800000000000000000n, "spentInWindow sums the current aligned window");
  const newPayee = ev({ ...live(TRANSFER), to: A(9) });
  check(newPayee.decision === "needs-approval" && codes(newPayee) === "PAYEE_NOT_ALLOWED", "a new payee needs owner approval");
  const callValue = ev({ ...live(CALL), amount: "11" });
  check(callValue.decision === "needs-approval" && codes(callValue) === "CALL_VALUE_OVER_MAX", "call value over its max needs owner approval");
  check(ev({ ...live(PAY), to: A(9), amount: "1500000000000000000" }).decision === "needs-approval", "several approvable violations stay needs-approval");

  // hard refusals
  const refuse = (fields, opts, code, msg) => {
    const v = ev(fields, opts);
    check(v.decision === "refuse" && v.violations.some((x) => x.code === code && !x.approvable), `${msg} → refuse (${code})`);
  };
  refuse(live(PAY), { reason: "" }, "REASON_REQUIRED", "missing reason");
  refuse({ ...live(PAY), account: A(7) }, {}, "ACCOUNT_MISMATCH", "intent for another smart account");
  refuse({ ...live(PAY), agent: A(7) }, {}, "AGENT_MISMATCH", "intent from another agent session");
  refuse({ ...live(PAY), module: A(7) }, {}, "MODULE_MISMATCH", "intent for another module");
  refuse({ ...live(PAY), chainId: 43114 }, {}, "CHAINID_MISMATCH", "intent for another chain");
  refuse(live(PAY), { now: (POLICY.expiresAt + 1) * 1000 }, "SESSION_EXPIRED", "expired agent session");
  refuse({ ...live(PAY), deadline: NOW_S - 1 }, {}, "DEADLINE_PASSED", "past intent deadline");
  refuse({ ...live(PAY), deadline: NOW_S + 3601 }, {}, "DEADLINE_TOO_FAR", "intent deadline beyond the TTL");
  refuse({ ...live(TRANSFER), asset: A(9) }, {}, "ASSET_NOT_ALLOWED", "unbudgeted token");
  refuse({ ...live(CALL), to: A(9) }, {}, "CALL_NOT_ALLOWED", "call target not on the allowlist");
  refuse({ ...live(CALL), data: `0x12345678${"00".repeat(32)}` }, {}, "CALL_NOT_ALLOWED", "call selector not on the allowlist");
  refuse(live(PAY), { expectNonce: 5 }, "NONCE_MISMATCH", "out-of-order nonce");
  const mixed = ev({ ...live(PAY), amount: "1500000000000000000" }, { reason: "" });
  check(mixed.decision === "refuse", "a hard violation wins over approvable ones");

  const noNative = { ...POLICY, assets: [POLICY.assets[1]] };
  check(evaluateSpend(live(CALL), noNative, { reason: "r", now: NOW }).violations.some((x) => x.code === "ASSET_NOT_ALLOWED"), "CALL value needs a native budget");
  check(evaluateSpend({ ...live(CALL), amount: "0" }, noNative, { reason: "r", now: NOW }).decision === "allow", "zero-value CALL needs no native budget");

  try { preflightSpend({ ...live(PAY), amount: "1500000000000000000" }, POLICY, { reason: "r", now: NOW }); check(false, "preflightSpend throws on needs-approval"); }
  catch (e) { check(/needs owner approval/.test(e.message) && e.verdict?.decision === "needs-approval", "preflightSpend throws on needs-approval and carries the verdict"); }
  throws(() => preflightSpend({ ...live(PAY), agent: A(7) }, POLICY, { reason: "r", now: NOW }), /refused: AGENT_MISMATCH/, "preflightSpend throws on refuse");
  throws(() => evaluateSpend(live(PAY), POLICY, { reason: "r", now: NOW, spent: [{ asset: "native", amount: "-1", at: NOW_S }] }), /amount/, "malformed ledger entries are rejected, not ignored");
}

// ---------------------------------------------------------------------------
section("7. KeyflowerSpendModule wire surface (Agent Wallet M2; independent: ethers v6)");
{
  const kh = (hex) => `0x${keccak256(Buffer.from(hex.slice(2), "hex")).toString("hex")}`;
  const SIG = `0x${"11".repeat(32)}${"22".repeat(32)}1b`;
  const UOH = `0x${"5a".repeat(32)}`;
  const PAY_ID = spendDigest(PAY, ATT);
  check(SPEND_USEROP_TYPE_STRING === "SpendUserOperation(bytes32 intentId,bytes32 userOpHash)" && SPEND_USEROP_TYPEHASH === "0xe39dbb73fb601c4793c35084f6be1b15c532a6b10b9ae11e52698710a92f6990", "SpendUserOperation typehash matches ethers v6");
  check(SPEND_APPROVAL_TYPE_STRING === "SpendApproval(address account,bytes32 intentId)" && SPEND_APPROVAL_TYPEHASH === "0x091b091e5dd1f023e2389c8b760959a0ec9aab447ee4fdcba94b5bef13ee9012", "SpendApproval typehash matches ethers v6");
  check(spendUserOpDigest(base, PAY_ID, UOH) === "0x7df8bb08b56c62f9dabed76daf09f85a73eff83c52933bdd3f05a46f14612a2d", "UserOp session-key digest (binds intent id + userOpHash) matches ethers TypedDataEncoder");
  check(spendApprovalDigest({ ...base }, PAY_ID) === "0x58bf4986990cdd77e1b107942f55ae0b6cda886e977b07381651cea26ba0c747", "owner SpendApproval digest matches ethers TypedDataEncoder");
  check(spendUserOpDigest(base, PAY_ID, `0x${"5b".repeat(32)}`) !== spendUserOpDigest(base, PAY_ID, UOH), "UserOp digest binds the userOpHash (gas fields), not just the intent");
  check(spendApprovalDigest({ ...base, account: A(7) }, PAY_ID) !== spendApprovalDigest(base, PAY_ID), "approval digest binds the account");
  const payInner = encodeExecuteUserOpSpendCalldata(PAY, ATT);
  check(payInner.length === 2 + 420 * 2 && kh(payInner) === "0x92be47d70e7875ea1a803a58487a4522874031b4967fb7a8fc7631cc0466f94d", "executeUserOpSpend(PAY) calldata matches ethers Interface");
  check(kh(encodeSpendUserOpCallData(PAY, ATT)) === "0x605128e1ecc9c803273f820d26a8a07c2f9cd67aa8533b9e7aae4e6571fefcc2", "UserOp callData account.execute(0, module ‖ 0 ‖ executeUserOpSpend) matches ethers");
  check(kh(encodeExecuteUserOpSpendCalldata(CALL, ATT)) === "0x88ba43e7f4b371f08fad5946d7143dc0381c75ea6962ba15a32b81f0547d4f6d", "executeUserOpSpend(CALL, data) calldata matches ethers Interface");
  check(kh(encodeExecuteSpendCalldata(PAY, ATT, SIG)) === "0xc965c36a6929db6b195e3cdcccfc5d800d0d3b2712449246fc7837f356a19685", "relayer executeSpend(PAY, 0x, sig) calldata matches ethers Interface");
  check(kh(encodeExecuteSpendCalldata(CALL, ATT, SIG)) === "0xf6f4bf208820aac691ad01fe91c57a5523758f45d1c59bc3569ff0dcf09e98cf", "relayer executeSpend(CALL, data, sig) calldata matches ethers Interface");
  throws(() => encodeExecuteSpendCalldata(PAY, ATT, "0x1234"), /65-byte/, "relayer calldata refuses a malformed agent signature");

  check(SPEND_VIOLATIONS.length === 22 && SPEND_VIOLATIONS.every((v, i) => v.bit === i), "22 verdict codes, bit = index (KeyflowerSpendModule V_* constants)");
  check(SPEND_VIOLATIONS.slice(0, 16).map((v) => v.code).join(",") === "CHAINID_MISMATCH,MODULE_MISMATCH,ACCOUNT_MISMATCH,AGENT_MISMATCH,SESSION_EXPIRED,DEADLINE_PASSED,DEADLINE_TOO_FAR,DEADLINE_AFTER_SESSION,REASON_REQUIRED,NONCE_MISMATCH,CALL_NOT_ALLOWED,CALL_VALUE_OVER_MAX,PAYEE_NOT_ALLOWED,ASSET_NOT_ALLOWED,OVER_PER_TX,OVER_WINDOW", "the 16 M1 verdict codes keep their order");
  check(APPROVABLE_VIOLATION_MASK === 0x20d800n, "approvable mask = CALL_VALUE_OVER_MAX | PAYEE_NOT_ALLOWED | OVER_PER_TX | OVER_WINDOW | OVER_ACCOUNT_WINDOW (0x20d800)");
  check(SPEND_VIOLATIONS.slice(16).map((x) => x.code).join(",") === "NO_SESSION,SESSION_SUSPENDED,PQ_REVOKED,ACCOUNT_PAUSED,PQ_ATTESTATION_MISSING,OVER_ACCOUNT_WINDOW", "the module's own codes keep their order; the shared cap comes last");
  {
    const NAT = "0x0000000000000000000000000000000000000000";
    const at = (spent, asset = NAT, windowSeconds = 86400) => evaluateSpend({ ...live(PAY), amount: "10" }, POLICY, { reason: "r", now: NOW, accountCaps: [{ asset, perWindow: "100", windowSeconds, spent }] });
    check(at("90").decision === "allow" && at("91").decision === "needs-approval" && at("91").violations.map((x) => x.code).join() === "OVER_ACCOUNT_WINDOW", "a cap all agents share: up to it allowed, one unit past it needs the owner [OVER_ACCOUNT_WINDOW]");
    check(at("100", `0x${"77".repeat(20)}`).decision === "allow" && at("100", NAT, 0).decision === "allow", "another asset's cap, or a cap that was removed, holds nobody");
  }
  const v = evaluateSpend({ ...live(PAY), to: A(8), amount: "1500000000000000000" }, POLICY, { reason: "r", now: NOW });
  check(violationsFromMask(violationMask(v)).join(",") === v.violations.map((x) => x.code).join(","), "violationMask / violationsFromMask round-trip a verdict");
  check(violationMask(["REASON_REQUIRED", "OVER_PER_TX"], { onChainOnly: true }) === 1n << 14n, "onChainOnly drops codes the module cannot see (REASON_REQUIRED)");
  throws(() => violationsFromMask(1n << 22n), /unknown bits/, "unknown verdict bits are rejected");
  throws(() => violationMask(["NOPE"]), /unknown spend violation/, "unknown verdict codes are rejected");

  const FP16 = `0x${"ab".repeat(16)}`;
  const sc = spendSessionConfig(POLICY, { pqFingerprint: FP16 });
  check(sc.agent === A(3) && sc.config.pqFingerprint === FP16 && sc.config.policyHash === spendPolicyHash(POLICY), "spendSessionConfig binds agent, PQ fingerprint and spendPolicyHash");
  check(sc.config.assets.length === POLICY.assets.length && sc.config.assets.every((a) => !("label" in a)) && sc.config.calls.every((c) => !("label" in c)), "labels stay off-chain; budgets and call rules carry over 1:1");
  check(String(sc.config.maxIntentTtl) === String(normalizeSpendPolicy(POLICY).maxIntentTtlSeconds), "maxIntentTtl carries over");
  throws(() => spendSessionConfig(POLICY, { pqFingerprint: `0x${"00".repeat(16)}` }), /non-zero/, "a zero PQ fingerprint is refused");
  throws(() => spendSessionConfig(POLICY, {}), /pqFingerprint/, "a session needs a PQ fingerprint");

  // M7: gas allowance (worst-case EntryPoint prefund the agent's UserOps may commit).
  check(sc.config.gasAllowance === "0" && !("gasAllowance" in normalizeSpendPolicy(POLICY)), "no gasAllowance in the policy: the session gets 0 and the normalized policy (and its hash) is unchanged");
  const PG = { ...POLICY, gasAllowance: "50000000000000000" };
  check(spendSessionConfig(PG, { pqFingerprint: FP16 }).config.gasAllowance === "50000000000000000" && spendPolicyHash(PG) !== spendPolicyHash(POLICY), "gasAllowance carries into setSession and into spendPolicyHash");
  check(normalizeSpendPolicy({ ...POLICY, gasAllowance: ((1n << 128n) - 1n).toString() }).gasAllowance === ((1n << 128n) - 1n).toString(), "gasAllowance up to uint128 max accepted");
  throws(() => normalizeSpendPolicy({ ...POLICY, gasAllowance: (1n << 128n).toString() }), /out of range/, "gasAllowance over uint128 refused");
  throws(() => normalizeSpendPolicy({ ...POLICY, gasAllowance: "-1" }), /non-negative/, "negative gasAllowance refused");
  check(userOpMaxGasCost({ verificationGasLimit: 1_500_000n, callGasLimit: 1_500_000n, preVerificationGas: 60_000n, maxFeePerGas: 3_000_000_000n }) === 9_180_000_000_000_000n,
    "userOpMaxGasCost = (vgl + cgl + pvg) * maxFeePerGas (3.06M gas at 3 gwei = 0.00918)");
  check(userOpMaxGasCost({ verificationGasLimit: 1_500_000n, callGasLimit: 1_500_000n, preVerificationGas: 3_000_000n, maxFeePerGas: 1_000_000_000_000n }) === 6n * 10n ** 18n,
    "the fee-extraction shape the module refuses costs 6 AVAX worst case");
}

// ---------------------------------------------------------------------------
section("8. M4 owner decisions: 20th domain keyflower/v2/agent-spend-approval, SpendDecision vectors");
{
  const kh = (hex) => `0x${keccak256(Buffer.from(hex.slice(2), "hex")).toString("hex")}`;
  const s = getSuite(CURRENT);
  const ID = `0x${"c3".repeat(32)}`;
  const SIG = `0x${"11".repeat(32)}${"22".repeat(32)}1b`;
  check(pqDocMessage(s, APPROVAL_PURPOSE, {}).toString("utf8").startsWith("keyflower/v2/agent-spend-approval\n"), "owner decisions sign under keyflower/v2/agent-spend-approval\\n");
  check(!pqDocMessage(s, APPROVAL_PURPOSE, {}).toString("utf8").startsWith("keyflower/v2/agent-spend\n"), "the approval prefix never collides with the spend-intent prefix");
  check(APPROVAL_KIND === "keyflower/agent-spend-approval/v1" && SPEND_DECISIONS.join(",") === "APPROVE,DENY", "kind keyflower/agent-spend-approval/v1, decisions APPROVE | DENY");

  // Pinned from ethers v6 (TypedDataEncoder / Interface), never from this module.
  check(SPEND_DECISION_TYPE_STRING === "SpendDecision(address account,bytes32 intentId,bool approve,bytes32 pqApprovalAttestation)"
    && SPEND_DECISION_TYPEHASH === "0xbe78b64476840b7aa0d41b6b462b333c701c65f2737231d539fe90964daf81b6", "SpendDecision typehash matches ethers v6");
  check(spendDecisionDigest(base, ID, true, ATT) === "0x61f17a5b08ccada8d5ba71355a93c98b2d2bb4eefc002c3b9d6dbfd4e74013ef", "APPROVE SpendDecision digest matches ethers TypedDataEncoder");
  check(spendDecisionDigest(base, ID, false, ATT) === "0x9dd7a975bb3c42e568bda813d580c60fb728292e092ae926e3357c4313b111b3", "DENY SpendDecision digest matches ethers TypedDataEncoder (approve flag is bound)");
  check(spendDecisionDigest(base, ID, true, `0x${"ac".repeat(32)}`) !== spendDecisionDigest(base, ID, true, ATT), "the owner's EVM signature binds the PQ approval attestation");
  const td = spendDecisionTypedData(base, ID, true, ATT);
  check(td.primaryType === "SpendDecision" && td.domain.verifyingContract === A(1) && td.message.approve === true && td.message.pqApprovalAttestation === ATT, "SpendDecision typed data for typed-data-only signers");
  check(kh(encodeDecideWithPqCalldata(ID, true, ATT)) === "0x54f0ef8baa0e5a157f6b91ff4058414dc418a040de0a8d44b24bd289909ef77f", "decideProposalWithPq calldata matches ethers Interface");
  check(kh(encodeDecideBySigCalldata(A(2), ID, false, ATT, SIG)) === "0x742156cc16ca71a4e39efa5215a77eb228ee575529be9fb9803ee3de8a862bc0", "decideProposalBySig (65-byte ECDSA) calldata matches ethers Interface");
  check(kh(encodeDecideBySigCalldata(A(2), ID, true, ATT, `0x${"ee".repeat(130)}`)) === "0xea4d9bae613c10bd535f37b9ac16cfb5b16505c684c811d70d7dbbbe1fe4fa1a", "decideProposalBySig (130-byte Safe-style signature) calldata matches ethers");
  check(kh(encodeExecuteApprovedCalldata(A(2), ID)) === "0x7b92bafe295df44b1f42f166089d692c53884bdb46a2c51581b24aa7460792fc", "executeApproved(account, id, 0x) calldata matches ethers");
  check(kh(encodeExecuteApprovedCalldata(A(2), ID, `0xbb5f44e3${"00".repeat(40)}`)) === "0xa7bb177a989cbf176e5f8c8a022e7f17efd4b02de0b66f61e7b9e4e2c5bf817c", "executeApproved(account, id, calldata) matches ethers");
  throws(() => encodeDecideWithPqCalldata(ID, true, ZERO_BYTES32), /non-zero/, "a zero PQ approval attestation is refused before it reaches the chain");
  throws(() => encodeDecideBySigCalldata(A(2), ID, true, ATT, "0x"), /empty/, "an empty owner signature is refused");
  throws(() => spendDecisionDigest(base, ID, "yes", ATT), /boolean/, "approve must be a real boolean");

  const owner = plant({ label: "wallet-owner" });
  const OWNER_FP = identityFingerprint(owner);
  const AP = { ...base, intentId: ID, decision: "APPROVE", deadline: NOW_S + 300 };
  throws(() => normalizeSpendApprovalFields({ ...AP, decision: "MAYBE" }), /APPROVE, DENY/, "unknown decisions refused");
  throws(() => normalizeSpendApprovalFields({ ...AP, intentId: ZERO_BYTES32 }), /non-zero/, "a zero intent id refused");
  throws(() => normalizeSpendApprovalFields({ ...AP, guardian: A(9) }), /unknown field "guardian"/, "ERC-3643 guardian fields are not spend-approval fields");
  const signed = signSpendApproval(owner, AP, { reason: "domain renewal is expected", now: NOW });
  check(signed.fingerprint === OWNER_FP && signed.doc.kind === APPROVAL_KIND && signed.approve === true, "signSpendApproval: owner-signed APPROVE doc");
  check(signed.digest === spendDecisionDigest(base, ID, true, signed.pqApprovalAttestation) && signed.directCalldata === encodeDecideWithPqCalldata(ID, true, signed.pqApprovalAttestation),
    "its digest / direct calldata cite the doc's own pqApprovalAttestation");
  const v = verifySpendApproval(signed.doc, { expectFingerprint: OWNER_FP, expectChainId: 43113, expectModule: A(1), expectAccount: A(2), expectAgent: A(3), expectIntentId: ID, expectDecision: "APPROVE", requireUnexpired: true, now: NOW });
  check(v.valid && v.pqApprovalAttestation === signed.pqApprovalAttestation && v.digest === signed.digest && v.reason === "domain renewal is expected", "verifySpendApproval round-trips with every pin");
  throws(() => verifySpendApproval(signed.doc, { expectFingerprint: FP }), /expected/, "pinned to another identity (the agent's): rejected");
  throws(() => verifySpendApproval({ ...signed.doc, decision: "DENY" }), /invalid/, "APPROVE edited to DENY breaks the PQ signature");
  throws(() => verifySpendApproval({ ...signed.doc, intentId: `0x${"c4".repeat(32)}` }), /invalid/, "edited intent id breaks the PQ signature");
  throws(() => verifySpendApproval(signed.doc, { requireUnexpired: true, now: (NOW_S + 301) * 1000 }), /expired|deadline/, "an expired decision is rejected");
  throws(() => verifySpendApproval(signed.doc, { isRevoked: (fp) => fp === OWNER_FP }), /revoked/, "a revoked owner identity is rejected");
  for (const [k, val] of [["expectModule", A(7)], ["expectAccount", A(7)], ["expectAgent", A(7)], ["expectIntentId", `0x${"c4".repeat(32)}`], ["expectDecision", "DENY"], ["expectChainId", 1]]) {
    throws(() => verifySpendApproval(signed.doc, { [k]: val }), /expected/, `${k} mismatch rejected`);
  }
  const deny = signSpendApproval(owner, { ...AP, decision: "DENY" }, { now: NOW });
  check(deny.approve === false && verifySpendApproval(deny.doc).approval.decision === "DENY" && deny.pqApprovalAttestation !== signed.pqApprovalAttestation, "DENY docs verify; a reason is optional for the owner");

  // Domain separation: none of the three PQ document kinds can stand in for another.
  const spend = signSpendIntent(flower, live(PAY), { reason: "r", now: NOW });
  throws(() => verifySpendApproval(spend.doc), /unknown field|unexpected/, "a spend intent is not an owner approval");
  throws(() => verifySpendIntent(signed.doc), /unknown field|unexpected/, "an owner approval is not a spend intent");
  const g = signGuardianApproval(owner, { chainId: 43113, gateway: A(1), guardian: A(2), intentId: ID, decision: "APPROVE", deadline: NOW_S + 300 }, { now: NOW });
  throws(() => verifySpendApproval(g.doc), /unknown field|unexpected/, "an ERC-3643 guardian approval is not a spend approval");
  throws(() => verifyGuardianApproval(signed.doc), /unknown field|unexpected/, "a spend approval is not an ERC-3643 guardian approval");
  const relabeled = { ...g.doc, kind: APPROVAL_KIND };
  throws(() => verifyPqDocument(relabeled, { kind: APPROVAL_KIND, purpose: APPROVAL_PURPOSE, bodyKeys: Object.keys(relabeled).filter((k) => k !== "sig"), normalizeFields: (b) => b }), /invalid/,
    "an erc3643-approval signature re-labelled as agent-spend-approval fails: different signing prefix");
}

console.log(`\nwallet-agent: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
