// End-to-end: KEYflower ML-DSA-87 intents  ->  EIP-712 operator signature  ->
// KeyflowerAgentGateway  ->  ERC-3643 token, on an in-process EVM (ganache).
//
//   cd contracts && npm install && npm test
//
// Uses the real agent/erc3643.mjs and keyflower.mjs (Node 24+ for ML-DSA-87).

import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import ganache from "ganache";
import { ethers } from "ethers";
import { plant, identityFingerprint } from "../../keyflower.mjs";
import {
  ACTIONS, INTENT_TYPEHASH, APPROVAL_TYPEHASH, APPROVAL_BUNDLE_KIND, ERC1271_MAGIC,
  signAgentIntent, verifyAgentIntent, matchExecutedEvent, intentDigest,
  domainSeparator, encodeSubmitCalldata, fingerprintToBytes16, evidenceDigest, attestationOf, preflight,
  signGuardianApproval, verifyGuardianApproval, matchApprovalEvent,
  encodeApprovePqCalldata, encodeVetoPqCalldata, encodeApproveBySigCalldata,
  safeDomainSeparator, safeMessageTypedData, safeMessageHash, packSafeSignatures,
} from "../../agent/erc3643.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const art = (n) => JSON.parse(readFileSync(join(ROOT, "out", `${n}.json`), "utf8"));

let pass = 0, fail = 0;
const check = (cond, msg) => { console.log(`  ${cond ? "✓" : "✗"} ${msg}`); if (cond) pass++; else { fail++; process.exitCode = 1; } };
const section = (t) => console.log(`\n${t}`);
// ganache reports revert data under info.error.data.result; ethers expects e.data.
let gatewayIface = null;
function revertName(e) {
  if (e.revert?.name) return e.revert.name;
  const data = e.data ?? e.info?.error?.data?.result ?? e.info?.error?.data;
  if (typeof data === "string" && data.startsWith("0x") && data.length >= 10 && gatewayIface) {
    try { return gatewayIface.parseError(data)?.name ?? data; } catch { return data; }
  }
  return e.reason ?? e.shortMessage ?? e.message;
}
async function reverts(p, name, msg) {
  try { await (await p).wait?.(); check(false, `${msg} (expected ${name}, but it succeeded)`); }
  catch (e) {
    const got = revertName(e);
    check(String(got).includes(name), `${msg} → reverts ${name}${String(got).includes(name) ? "" : ` (got ${got})`}`);
  }
}
const throwsSync = (fn, re, msg) => {
  try { fn(); check(false, `${msg} (did not throw)`); } catch (e) { check(re.test(e.message), `${msg} → ${e.message.slice(0, 90)}`); }
};

const bit = (...names) => names.reduce((m, n) => m | (1 << ACTIONS.find((a) => a.name === n).id), 0);

// ---------------------------------------------------------------- chain setup
const provider = new ethers.BrowserProvider(ganache.provider({
  logging: { quiet: true },
  chain: { chainId: 43113, hardfork: "merge" }, // Avalanche Fuji's chain id, for realism
  wallet: { totalAccounts: 10, defaultBalance: 1000 },
}), undefined, { cacheTimeout: -1 });
const signers = await Promise.all([0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map((i) => provider.getSigner(i)));
const [deployer, gov, g1, g2, g3, alice, bob, lender, relayer, recovered] = signers;
const addr = async (s) => (await s.getAddress()).toLowerCase();
const { chainId } = await provider.getNetwork();
const now = async () => (await provider.getBlock("latest")).timestamp;
const warp = async (sec) => { await provider.send("evm_increaseTime", [sec]); await provider.send("evm_mine", []); };

const deploy = async (name, from, ...args) => {
  const a = art(name);
  const c = await new ethers.ContractFactory(a.abi, a.bytecode, from).deploy(...args);
  await c.waitForDeployment();
  return c;
};

const token = await deploy("MockERC3643Token", deployer);
const gateway = await deploy("KeyflowerAgentGateway", deployer, await gov.getAddress(),
  [await g1.getAddress(), await g2.getAddress(), await g3.getAddress()], 2);
gatewayIface = gateway.interface;
const T = (await token.getAddress()).toLowerCase();
const G = (await gateway.getAddress()).toLowerCase();
for (const s of [alice, bob, lender]) await (await token.setVerified(await s.getAddress(), true)).wait();
await (await token.addAgent(await deployer.getAddress())).wait();
await (await token.mint(await alice.getAddress(), 1000n)).wait();
await (await token.addAgent(G)).wait();
await (await token.removeAgent(await deployer.getAddress())).wait(); // only the gateway is an agent now
await (await gateway.connect(gov).setTokenAllowed(T, true)).wait();

// The AI operator: a KEYflower flower (ML-DSA-87 identity) + an EVM key.
const flower = plant({ label: "collateral-agent" });
const opWallet = ethers.Wallet.createRandom().connect(provider);
const OP = opWallet.address.toLowerCase();
const signed0 = signAgentIntent(flower, {
  chainId, gateway: G, token: T, action: "PAUSE", nonce: 0, deadline: 1, operator: OP,
});
const FP = signed0.fingerprint;

await (await gateway.connect(gov).setOperator(OP, fingerprintToBytes16(FP),
  bit("FREEZE_ADDRESS", "FREEZE_PARTIAL", "FORCED_TRANSFER"), 0, 3600, 10, 1000n)).wait();

let nonce = 0n;
async function intent(action, f = {}, opts = {}) {
  const fields = { chainId, gateway: G, token: T, action, operator: OP, nonce: f.nonce ?? nonce, deadline: (await now()) + 600, ...f };
  const out = signAgentIntent(opts.flower ?? flower, fields, { reason: opts.reason ?? `test ${action}`, evidence: opts.evidence });
  const sig = await (opts.wallet ?? opWallet).signTypedData(out.typedData.domain, out.typedData.types, out.typedData.message);
  return { ...out, fields, sig, tuple: { ...out.typedData.message } };
}
const eventArgs = (rc, name) => {
  for (const log of rc.logs) {
    try { const p = gateway.interface.parseLog(log); if (p?.name === name) return Object.fromEntries(p.fragment.inputs.map((inp, i) => [inp.name, p.args[i]])); } catch {}
  }
  return null;
};

// ----------------------------------------------------------------------- 1
section("1. Hash agreement: KEYflower JS ≡ Solidity ≡ ethers EIP-712");
{
  check((await gateway.INTENT_TYPEHASH()) === INTENT_TYPEHASH, "INTENT_TYPEHASH matches");
  check((await gateway.APPROVAL_TYPEHASH()) === APPROVAL_TYPEHASH, "APPROVAL_TYPEHASH matches");
  check((await gateway.domainSeparator()) === domainSeparator({ chainId, gateway: G }), "domain separator matches");
  const i = await intent("FREEZE_ADDRESS", { from: await addr(bob) });
  check((await gateway.intentDigest(i.tuple)) === i.digest, "intentDigest matches the contract");
  check(ethers.TypedDataEncoder.hash(i.typedData.domain, i.typedData.types, i.typedData.message) === i.digest, "intentDigest matches ethers TypedDataEncoder");
  check(ethers.recoverAddress(i.digest, i.sig).toLowerCase() === OP, "operator signature recovers to the registered operator");
  check(attestationOf(i.doc) === i.pqAttestation && i.tuple.pqAttestation === i.pqAttestation, "pqAttestation = keccak256(canonical PQ doc) and is inside the signed struct");
  const gTmp = plant({ label: "g-hash-check" });
  const ap0 = signGuardianApproval(gTmp, {
    chainId, gateway: G, guardian: await addr(g1), intentId: i.digest, decision: "APPROVE", deadline: (await now()) + 600,
  }, { reason: "hash vector check" });
  check((await gateway.approvalDigest(ap0.typedData.message)) === ap0.digest, "approvalDigest matches the contract");
  check(ethers.TypedDataEncoder.hash(ap0.typedData.domain, ap0.typedData.types, ap0.typedData.message) === ap0.digest, "approvalDigest matches ethers TypedDataEncoder");
}

// ----------------------------------------------------------------------- 2
section("2. Containment executes immediately; PQ doc proves the on-chain event");
{
  const report = "LTV 0.91 > 0.85 maintenance threshold; oracle round 88123";
  const i = await intent("FREEZE_PARTIAL", { from: await addr(alice), amount: 400 }, {
    reason: "Margin call: collateral value fell below maintenance. Freezing pledged units pending top-up.",
    evidence: [{ label: "risk-report", digest: evidenceDigest(report) }],
  });
  // Relayed as raw calldata by a third party with no ABI library.
  const tx = await relayer.sendTransaction({ to: G, data: encodeSubmitCalldata(i.fields, i.pqAttestation, i.sig) });
  const rc = await tx.wait();
  nonce++;
  const ev = eventArgs(rc, "AgentActionExecuted");
  check(ev !== null, "AgentActionExecuted emitted (relayed by a third party via encodeSubmitCalldata)");
  check((await token.getFrozenTokens(await alice.getAddress())) === 400n, "token: 400 of alice's units are frozen");
  const v = verifyAgentIntent(JSON.stringify(i.doc), { expectFingerprint: FP, expectChainId: chainId, expectGateway: G, expectOperator: OP });
  check(v.valid && v.reason.startsWith("Margin call"), "verifyAgentIntent: ML-DSA-87 signature, pinned fingerprint, chain & gateway OK");
  check(matchExecutedEvent(v, ev) === true, "matchExecutedEvent: event fields, attestation and bound fingerprint all match");
  check(v.evidence[0].digest === evidenceDigest(report), "evidence digest re-derives from the original risk report");

  await reverts(gateway.connect(relayer).submit.staticCall(i.tuple, i.sig), "BadNonce", "replaying the same signed intent");
}

// ----------------------------------------------------------------------- 3
section("3. Deny by default: scope, token, expiry, shape, unknown signer");
{
  const p = await intent("PAUSE");
  await reverts(gateway.connect(relayer).submit.staticCall(p.tuple, p.sig), "ActionNotInScope", "PAUSE outside the operator's scope");
  const other = await deploy("MockERC3643Token", deployer);
  const t = await intent("FREEZE_ADDRESS", { from: await addr(bob), token: (await other.getAddress()).toLowerCase() });
  await reverts(gateway.connect(relayer).submit.staticCall(t.tuple, t.sig), "TokenNotAllowed", "a token that is not allow-listed");
  const e = await intent("FREEZE_ADDRESS", { from: await addr(bob), deadline: (await now()) - 1 });
  await reverts(gateway.connect(relayer).submit.staticCall(e.tuple, e.sig), "IntentExpired", "an intent past its deadline");
  // Bypass the JS shape check by hand-building the struct: the chain checks too.
  const ok = await intent("FREEZE_ADDRESS", { from: await addr(bob) });
  const bad = { ...ok.tuple, amount: 5n };
  const badSig = await opWallet.signTypedData(ok.typedData.domain, ok.typedData.types, bad);
  await reverts(gateway.connect(relayer).submit.staticCall(bad, badSig), "BadShape", "FREEZE_ADDRESS carrying an amount (hand-built)");
  throwsSync(() => signAgentIntent(flower, { ...ok.fields, amount: 5 }), /does not take amount/, "the JS module refuses the same shape before signing");
  const stranger = ethers.Wallet.createRandom();
  const s = await intent("FREEZE_ADDRESS", { from: await addr(bob) }, { wallet: stranger });
  await reverts(gateway.connect(relayer).submit.staticCall(s.tuple, s.sig), "UnknownOperator", "a signature from an unregistered key");
  throwsSync(() => preflight({ ...ok.fields, action: "FORCED_TRANSFER", to: ok.fields.from, from: OP, amount: 5 }, { actions: ["FREEZE_ADDRESS"] }),
    /not allowed by this desk/, "local preflight refuses an action the desk does not allow");
}

// ----------------------------------------------------------------------- 4
section("4. Value action: proposal → 2-of-3 guardians → delay → execute");
let ftId;
{
  const i = await intent("FORCED_TRANSFER", { from: await addr(alice), to: await addr(lender), amount: 500 }, {
    reason: "Default: no top-up within the cure period. Transfer pledged collateral to the secured lender.",
  });
  const rc = await (await gateway.connect(relayer).submit(i.tuple, i.sig)).wait();
  nonce++;
  ftId = i.digest;
  const ev = eventArgs(rc, "IntentProposed");
  check(ev?.intentId === ftId, "IntentProposed emitted; nothing moved yet");
  check((await token.balanceOf(await lender.getAddress())) === 0n, "lender balance still 0");
  matchExecutedEvent(verifyAgentIntent(i.doc, { expectFingerprint: FP }), ev);
  check(true, "proposal event matches the PQ intent");

  await reverts(gateway.connect(alice).approve.staticCall(ftId), "NotGuardian", "a non-guardian approving");
  await (await gateway.connect(g1).approve(ftId)).wait();
  await reverts(gateway.connect(g1).approve.staticCall(ftId), "AlreadyApproved", "the same guardian approving twice");
  await reverts(gateway.connect(relayer).executeApproved.staticCall(ftId), "NotApprovedYet", "executing with 1 of 2 approvals");
  await (await gateway.connect(g2).approve(ftId)).wait();
  await reverts(gateway.connect(relayer).executeApproved.staticCall(ftId), "DelayNotElapsed", "executing before the 1 h value delay");
  await warp(3601);
  const rc2 = await (await gateway.connect(relayer).executeApproved(ftId)).wait();
  const ex = eventArgs(rc2, "AgentActionExecuted");
  check((await token.balanceOf(await lender.getAddress())) === 500n, "token: 500 units force-transferred to the lender");
  check(matchExecutedEvent(verifyAgentIntent(i.doc, { expectFingerprint: FP }), ex), "executed event matches the PQ intent");
  await reverts(gateway.connect(relayer).executeApproved.staticCall(ftId), "ProposalNotPending", "executing twice");
  await reverts(gateway.connect(gov).setActionPolicy.staticCall(6, false, 0), "InvalidConfig", "governance trying to make FORCED_TRANSFER immediate");
}

// ----------------------------------------------------------------------- 5
section("5. Budgets and tamper evidence");
{
  // window: 10 calls / 1000 units per hour; the warp reset it, so spend 900 then try 200.
  const a = await intent("FREEZE_PARTIAL", { from: await addr(alice), amount: 50 });
  await (await gateway.connect(relayer).submit(a.tuple, a.sig)).wait(); nonce++;
  const b = await intent("FORCED_TRANSFER", { from: await addr(alice), to: await addr(lender), amount: 450 });
  await (await gateway.connect(relayer).submit(b.tuple, b.sig)).wait(); nonce++;
  const c = await intent("FREEZE_PARTIAL", { from: await addr(alice), amount: 501 });
  await reverts(gateway.connect(relayer).submit.staticCall(c.tuple, c.sig), "AmountBudgetExceeded", "exceeding the per-hour amount budget");

  // Same on-chain fields, different (validly signed) story: the commitment differs.
  const honest = await intent("FREEZE_ADDRESS", { from: await addr(bob) }, { reason: "sanctions screening hit, case 4411" });
  const rc = await (await gateway.connect(relayer).submit(honest.tuple, honest.sig)).wait(); nonce++;
  const ev = eventArgs(rc, "AgentActionExecuted");
  const rewritten = signAgentIntent(flower, honest.fields, { reason: "routine maintenance" });
  throwsSync(() => matchExecutedEvent(verifyAgentIntent(rewritten.doc), ev), /pqAttestation/, "a re-signed doc with a rewritten reason no longer matches the chain");
  const edited = { ...honest.doc, reason: "routine maintenance" };
  throwsSync(() => verifyAgentIntent(edited), /signature is invalid/, "an edited doc fails ML-DSA-87 verification");
  const other = plant({ label: "impostor" });
  const forged = signAgentIntent(other, honest.fields, { reason: honest.doc.reason });
  throwsSync(() => verifyAgentIntent(forged.doc, { expectFingerprint: FP }), /expected/, "a doc signed by a different PQ identity fails the pin");
}

// ----------------------------------------------------------------------- 6
section("6. Fail closed: suspension, PQ revocation, gateway pause");
{
  const i = await intent("FORCED_TRANSFER", { from: await addr(alice), to: await addr(lender), amount: 10 });
  await (await gateway.connect(relayer).submit(i.tuple, i.sig)).wait(); nonce++;
  await (await gateway.connect(g1).approve(i.digest)).wait();
  await (await gateway.connect(g2).approve(i.digest)).wait();
  await warp(3601);
  await (await gateway.connect(g3).suspendOperator(OP)).wait();
  await reverts(gateway.connect(relayer).executeApproved.staticCall(i.digest), "OperatorInactive", "an approved proposal after one guardian suspends the operator");
  const n = await intent("FREEZE_ADDRESS", { from: await addr(bob) });
  await reverts(gateway.connect(relayer).submit.staticCall(n.tuple, n.sig), "OperatorInactive", "new intents from a suspended operator");

  await (await gateway.connect(g3).revokePqIdentity(fingerprintToBytes16(FP))).wait();
  await reverts(gateway.connect(gov).setOperator.staticCall(OP, fingerprintToBytes16(FP), bit("FREEZE_ADDRESS"), 0, 3600, 10, 1000n),
    "PqIdentityIsRevoked", "governance re-binding a revoked PQ fingerprint");

  // A fresh operator identity after the incident.
  const flower2 = plant({ label: "collateral-agent-v2" });
  const w2 = ethers.Wallet.createRandom().connect(provider);
  const fp2 = signAgentIntent(flower2, { chainId, gateway: G, token: T, action: "PAUSE", nonce: 0, deadline: 1, operator: w2.address }).fingerprint;
  await (await gateway.connect(gov).setOperator(w2.address, fingerprintToBytes16(fp2), bit("PAUSE", "RECOVER"), 0, 3600, 10, 1000n)).wait();
  await (await gateway.connect(g1).pauseGateway()).wait();
  const fields = { chainId, gateway: G, token: T, action: "PAUSE", operator: w2.address.toLowerCase(), nonce: 0, deadline: (await now()) + 600 };
  const p = signAgentIntent(flower2, fields, { reason: "oracle outage" });
  const sig = await w2.signTypedData(p.typedData.domain, p.typedData.types, p.typedData.message);
  await reverts(gateway.connect(relayer).submit.staticCall(p.typedData.message, sig), "GatewayIsPaused", "any intent while a guardian has paused the gateway");
  await (await gateway.connect(gov).unpauseGateway()).wait();
  await (await gateway.connect(relayer).submit(p.typedData.message, sig)).wait();
  check(await token.paused(), "after governance unpauses the gateway, the v2 operator's PAUSE executes");

  // Wallet recovery (value tier) by the v2 operator: lost wallet -> new wallet.
  const lost = await addr(alice);
  const r = signAgentIntent(flower2, { ...fields, action: "RECOVER", nonce: 1, from: lost, to: await addr(recovered), onchainId: "0x00000000000000000000000000000000000000aa" },
    { reason: "Investor lost keys; KYC re-verified, ticket R-77" });
  const rsig = await w2.signTypedData(r.typedData.domain, r.typedData.types, r.typedData.message);
  await (await gateway.connect(relayer).submit(r.typedData.message, rsig)).wait();
  await (await gateway.connect(g2).approve(r.digest)).wait();
  await (await gateway.connect(g3).approve(r.digest)).wait();
  await warp(3601);
  const before = await token.balanceOf(lost);
  await (await gateway.connect(relayer).executeApproved(r.digest)).wait();
  check((await token.balanceOf(await recovered.getAddress())) === before && (await token.balanceOf(lost)) === 0n, "RECOVER moved the lost wallet's balance to the new wallet");
}

// ----------------------------------------------------------------------- 6b
section("6b. Raising the threshold mid-flight restarts the value delay");
{
  const fl = plant({ label: "t" });
  const w = ethers.Wallet.createRandom().connect(provider);
  const fp = signAgentIntent(fl, { chainId, gateway: G, token: T, action: "PAUSE", nonce: 0, deadline: 1, operator: w.address }).fingerprint;
  await (await gateway.connect(gov).setOperator(w.address, fingerprintToBytes16(fp), bit("MINT"), 0, 3600, 10, 1000n)).wait();
  const m = signAgentIntent(fl, { chainId, gateway: G, token: T, action: "MINT", to: await addr(bob), amount: 1, nonce: 0, deadline: (await now()) + 600, operator: w.address }, { reason: "subscription settled" });
  await (await gateway.connect(relayer).submit(m.typedData.message, await w.signTypedData(m.typedData.domain, m.typedData.types, m.typedData.message))).wait();
  await (await gateway.connect(g1).approve(m.digest)).wait();
  await (await gateway.connect(g2).approve(m.digest)).wait(); // 2-of-3 met: delay starts
  await warp(3000);
  await (await gateway.connect(gov).setApprovalThreshold(3)).wait();
  await reverts(gateway.connect(relayer).executeApproved.staticCall(m.digest), "NotApprovedYet", "after the threshold rises to 3, two approvals are not enough");
  await (await gateway.connect(g3).approve(m.digest)).wait(); // new bar met: delay restarts
  await warp(700); // 3700 s since the 2nd approval, only 700 s since the 3rd
  await reverts(gateway.connect(relayer).executeApproved.staticCall(m.digest), "DelayNotElapsed", "the delay counts from the approval that met the new threshold");
  await warp(3000);
  await (await gateway.connect(relayer).executeApproved(m.digest)).wait();
  check((await token.balanceOf(await bob.getAddress())) === 1n, "executes once the full delay has passed under the new threshold");
  await (await gateway.connect(gov).setApprovalThreshold(2)).wait();
}

// ----------------------------------------------------------------------- 6c
section("6c. Lowering the threshold mid-flight unstrands proposals without skipping delay");
{
  const tok = await deploy("MockERC3643Token", deployer);
  const gw = await deploy("KeyflowerAgentGateway", deployer, await gov.getAddress(),
    [await g1.getAddress(), await g2.getAddress(), await g3.getAddress()], 3);
  const TK = (await tok.getAddress()).toLowerCase(), GW = (await gw.getAddress()).toLowerCase();
  await (await tok.setVerified(await bob.getAddress(), true)).wait();
  await (await tok.addAgent(GW)).wait();
  await (await gw.connect(gov).setTokenAllowed(TK, true)).wait();
  const fl = plant({ label: "lower-thresh" });
  const w = ethers.Wallet.createRandom().connect(provider);
  const fp = signAgentIntent(fl, { chainId, gateway: GW, token: TK, action: "PAUSE", nonce: 0, deadline: 1, operator: w.address }).fingerprint;
  await (await gw.connect(gov).setOperator(w.address, fingerprintToBytes16(fp),
    bit("MINT", "FREEZE_ADDRESS", "UNFREEZE_ADDRESS"), 0, 3600, 10, 1000n)).wait();

  // Value action (1h delay): 2 of 3 approve, then g3 is lost and threshold drops 3 -> 2.
  const m = signAgentIntent(fl, { chainId, gateway: GW, token: TK, action: "MINT", to: await addr(bob), amount: 25,
    nonce: 0, deadline: (await now()) + 600, operator: w.address }, { reason: "subscription settled" });
  await (await gw.connect(relayer).submit(m.typedData.message, await w.signTypedData(m.typedData.domain, m.typedData.types, m.typedData.message))).wait();
  await (await gw.connect(g1).approve(m.digest)).wait();
  await (await gw.connect(g2).approve(m.digest)).wait();
  check((await gw.getProposal(m.digest)).approvedAt === 0n, "approvedAt stays 0 while below threshold 3");
  await (await gw.connect(gov).setApprovalThreshold(2)).wait();
  const loweredAt = await gw.thresholdLoweredAt();
  check(loweredAt > 0n, "lowering threshold records thresholdLoweredAt");
  await reverts(gw.connect(relayer).executeApproved.staticCall(m.digest), "DelayNotElapsed",
    "lowering threshold does not bypass the 1 h value delay");
  await warp(3601);
  await (await gw.connect(relayer).executeApproved(m.digest)).wait();
  check((await tok.balanceOf(await bob.getAddress())) === 25n, "previously-stranded value proposal executes after delay");
  check((await gw.getProposal(m.digest)).approvedAt === loweredAt, "executed proposal records effective approvedAt");

  // Release action (0 delay): raise back to 3, freeze bob, propose unfreeze, 2 approve, lower to 2 -> executes immediately.
  await (await gw.connect(gov).setApprovalThreshold(3)).wait();
  const fr = signAgentIntent(fl, { chainId, gateway: GW, token: TK, action: "FREEZE_ADDRESS", from: await addr(bob),
    nonce: 1, deadline: (await now()) + 600, operator: w.address }, { reason: "hold" });
  await (await gw.connect(relayer).submit(fr.typedData.message, await w.signTypedData(fr.typedData.domain, fr.typedData.types, fr.typedData.message))).wait();
  const uf = signAgentIntent(fl, { chainId, gateway: GW, token: TK, action: "UNFREEZE_ADDRESS", from: await addr(bob),
    nonce: 2, deadline: (await now()) + 600, operator: w.address }, { reason: "cleared" });
  await (await gw.connect(relayer).submit(uf.typedData.message, await w.signTypedData(uf.typedData.domain, uf.typedData.types, uf.typedData.message))).wait();
  await (await gw.connect(g1).approve(uf.digest)).wait();
  await (await gw.connect(g2).approve(uf.digest)).wait();
  await (await gw.connect(gov).setApprovalThreshold(2)).wait();
  await (await gw.connect(relayer).executeApproved(uf.digest)).wait();
  check(!(await tok.isFrozen(await bob.getAddress())), "0-delay release proposal executes immediately after threshold lowers");

  // Adversarial check: an old thresholdLoweredAt cannot shorten the delay on a newer proposal.
  await warp(4000);
  const m2 = signAgentIntent(fl, { chainId, gateway: GW, token: TK, action: "MINT", to: await addr(bob), amount: 5,
    nonce: 3, deadline: (await now()) + 600, operator: w.address }, { reason: "second sub" });
  await (await gw.connect(relayer).submit(m2.typedData.message, await w.signTypedData(m2.typedData.domain, m2.typedData.types, m2.typedData.message))).wait();
  await (await gw.connect(g1).approve(m2.digest)).wait();
  await reverts(gw.connect(relayer).executeApproved.staticCall(m2.digest), "NotApprovedYet",
    "1 of 2 approvals is still rejected even with non-zero thresholdLoweredAt");
  await (await gw.connect(g2).approve(m2.digest)).wait();
  await reverts(gw.connect(relayer).executeApproved.staticCall(m2.digest), "DelayNotElapsed",
    "stale thresholdLoweredAt cannot shorten a new proposal's delay");
}

// ----------------------------------------------------------------------- 7
section("7. Full pipeline: MCP intent desk → outbox bundle → PQ-gated relayer → chain");
{
  const { createIntentDesk } = await import("../../agent/erc3643-mcp.mjs");
  const { relayBundle, deployGateway } = await import("../scripts/relay.mjs");
  const { mkdtempSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const tdir = mkdtempSync(join(tmpdir(), "kf-relay-"));

  const gw = await deployGateway(deployer, { governance: await gov.getAddress(), guardians: [await g1.getAddress(), await g2.getAddress()], threshold: 1 });
  const GW = (await gw.getAddress()).toLowerCase();
  const tok = await deploy("MockERC3643Token", deployer);
  const TK = (await tok.getAddress()).toLowerCase();
  await (await tok.setVerified(await bob.getAddress(), true)).wait();
  await (await tok.addAgent(GW)).wait();
  await (await gw.connect(gov).setTokenAllowed(TK, true)).wait();

  const deskFlower = plant({ label: "desk" });
  const opKey = ethers.Wallet.createRandom().connect(provider);
  // This test warps the chain clock, so the desk and relayer read time from the chain.
  let chainNowMs = (await now()) * 1000;
  const deskAtChainTime = createIntentDesk({
    flower: deskFlower, chainId, gateway: GW, operator: opKey.address, statePath: join(tdir, "s.json"), outbox: join(tdir, "out"),
    localPolicy: { actions: ["FREEZE_ADDRESS"], requireReason: true }, now: () => chainNowMs,
  });
  await (await gw.connect(gov).setOperator(opKey.address, fingerprintToBytes16(deskAtChainTime.fingerprint), bit("FREEZE_ADDRESS"), 0, 3600, 5, 0n)).wait();

  const b = deskAtChainTime.callTool("erc3643_freeze_address", { token: TK, from: await addr(bob), reason: "Sanctions screening hit (case 4411)", evidence: [{ label: "screen", content: "SDN 0.97" }] });
  const r = await relayBundle(JSON.parse(readFileSync(b.bundlePath, "utf8")), {
    operatorSigner: opKey, sender: relayer, gateway: GW, chainId, expectFingerprint: deskAtChainTime.fingerprint, now: chainNowMs,
  });
  check(r.receipt.status === 1 && await tok.isFrozen(await bob.getAddress()), "desk-signed bundle relayed; bob is frozen on-chain");
  const ev = (() => { for (const l of r.receipt.logs) { try { const p = gw.interface.parseLog(l); if (p?.name === "AgentActionExecuted") return Object.fromEntries(p.fragment.inputs.map((x, i) => [x.name, p.args[i]])); } catch {} } return null; })();
  check(matchExecutedEvent(r.verified, ev), "on-chain event matches the desk's PQ document");

  const b2 = deskAtChainTime.callTool("erc3643_freeze_address", { token: TK, from: await addr(lender), reason: "test" });
  const raw = JSON.parse(readFileSync(b2.bundlePath, "utf8"));
  const tamperedTd = { ...raw, typedData: { ...raw.typedData, message: { ...raw.typedData.message, from: await addr(alice) } } };
  const r2 = await relayBundle(tamperedTd, { operatorSigner: opKey, sender: relayer, gateway: GW, chainId, expectFingerprint: deskAtChainTime.fingerprint, now: chainNowMs });
  check(r2.verified.intent.from === await addr(lender) && await tok.isFrozen(await lender.getAddress()) && !(await tok.isFrozen(await alice.getAddress())),
    "relayer ignores a tampered typedData and signs only what the PQ document says");
  const b3 = deskAtChainTime.callTool("erc3643_freeze_address", { token: TK, from: await addr(alice), reason: "test" });
  const raw3 = JSON.parse(readFileSync(b3.bundlePath, "utf8"));
  let refused = null;
  try { await relayBundle({ ...raw3, doc: { ...raw3.doc, reason: "edited" } }, { operatorSigner: opKey, sender: relayer, gateway: GW, chainId, expectFingerprint: deskAtChainTime.fingerprint, now: chainNowMs }); } catch (e) { refused = e.message; }
  check(/signature is invalid/.test(refused ?? ""), "relayer refuses an edited PQ document (never reaches the EVM signer)");
  refused = null;
  try { await relayBundle(raw3, { operatorSigner: opKey, sender: relayer, gateway: GW, chainId, expectFingerprint: signed0.fingerprint, now: chainNowMs }); } catch (e) { refused = e.message; }
  check(/expected/.test(refused ?? ""), "relayer refuses a bundle from an identity other than the pinned one");
}

// ----------------------------------------------------------------------- 8
section("8. Proposal ids are write-once (no cross-operator overwrite or replay)");
{
  // The intent id is the EIP-712 digest, which does not name the signer, so two
  // operators that sign the same struct at the same nonce produce the same id.
  // A second (compromised) operator key must not be able to reset an Executed
  // or Vetoed proposal to Pending and inherit its guardian approvals.
  const tok = await deploy("MockERC3643Token", deployer);
  const gw = await deploy("KeyflowerAgentGateway", deployer, await gov.getAddress(),
    [await g1.getAddress(), await g2.getAddress(), await g3.getAddress()], 2);
  const TK = (await tok.getAddress()).toLowerCase(), GW = (await gw.getAddress()).toLowerCase();
  await (await tok.setVerified(await alice.getAddress(), true)).wait();
  await (await tok.addAgent(GW)).wait();
  await (await gw.connect(gov).setTokenAllowed(TK, true)).wait();
  const flA = plant({ label: "op-a" }), flB = plant({ label: "op-b" });
  const wA = ethers.Wallet.createRandom(), wB = ethers.Wallet.createRandom();
  const fpOf = (fl) => signAgentIntent(fl, { chainId, gateway: GW, token: TK, action: "PAUSE", nonce: 0, deadline: 1, operator: wA.address }).fingerprint;
  for (const [w, fl] of [[wA, flA], [wB, flB]]) {
    await (await gw.connect(gov).setOperator(w.address, fingerprintToBytes16(fpOf(fl)), bit("MINT"), 0, 3600, 10, 10_000n)).wait();
  }
  const a = signAgentIntent(flA, { chainId, gateway: GW, token: TK, action: "MINT", to: await addr(alice), amount: 100,
    operator: wA.address.toLowerCase(), nonce: 0, deadline: (await now()) + 86_400 }, { reason: "subscription settled" });
  const sigA = await wA.signTypedData(a.typedData.domain, a.typedData.types, a.typedData.message);
  await (await gw.connect(relayer).submit(a.typedData.message, sigA)).wait();
  await (await gw.connect(g1).approve(a.digest)).wait();
  await (await gw.connect(g2).approve(a.digest)).wait();
  await warp(3601);
  await (await gw.connect(relayer).executeApproved(a.digest)).wait();
  check((await tok.balanceOf(await alice.getAddress())) === 100n, "operator A's approved MINT executed once");

  // Operator B signs A's exact struct (same nonce 0, same pqAttestation).
  const sigB = await wB.signTypedData(a.typedData.domain, a.typedData.types, a.typedData.message);
  await reverts(gw.connect(relayer).submit.staticCall(a.typedData.message, sigB), "ProposalExists",
    "a second operator re-submitting an executed proposal's struct");
  check((await gw.getProposal(a.digest)).status === 2n, "the executed proposal stays Executed");

  // Same for a vetoed proposal: B must not resurrect it with A's approvals.
  const a2 = signAgentIntent(flA, { chainId, gateway: GW, token: TK, action: "MINT", to: await addr(alice), amount: 7,
    operator: wA.address.toLowerCase(), nonce: 1, deadline: (await now()) + 86_400 }, { reason: "second subscription" });
  await (await gw.connect(relayer).submit(a2.typedData.message, await wA.signTypedData(a2.typedData.domain, a2.typedData.types, a2.typedData.message))).wait();
  await (await gw.connect(g1).approve(a2.digest)).wait();
  await (await gw.connect(g2).approve(a2.digest)).wait();
  await (await gw.connect(g3).veto(a2.digest)).wait();
  // Advance B's nonce to 1 with a throwaway proposal so it can sign A's nonce-1 struct.
  const b0 = signAgentIntent(flB, { chainId, gateway: GW, token: TK, action: "MINT", to: await addr(alice), amount: 1,
    operator: wB.address.toLowerCase(), nonce: 0, deadline: (await now()) + 86_400 }, { reason: "nonce bump" });
  await (await gw.connect(relayer).submit(b0.typedData.message, await wB.signTypedData(b0.typedData.domain, b0.typedData.types, b0.typedData.message))).wait();
  const sigB2 = await wB.signTypedData(a2.typedData.domain, a2.typedData.types, a2.typedData.message);
  await reverts(gw.connect(relayer).submit.staticCall(a2.typedData.message, sigB2), "ProposalExists",
    "a second operator resurrecting a vetoed proposal");
  check((await gw.getProposal(a2.digest)).status === 3n, "the vetoed proposal stays Vetoed");
}

// ----------------------------------------------------------------------- 9
section("9. Relayer CRL enforcement (live reload, fail-closed corrupt CRL, CLI)");
{
  const { createIntentDesk } = await import("../../agent/erc3643-mcp.mjs");
  const { relayBundle, processOutbox, createLiveCrlChecker, deployGateway } = await import("../scripts/relay.mjs");
  const { createRevocationCert, createCrl, importRevocation, saveCrl } = await import("../../identity.mjs");
  const { mkdtempSync, writeFileSync, existsSync } = await import("node:fs");
  const { spawnSync } = await import("node:child_process");
  const { tmpdir } = await import("node:os");
  const tdir = mkdtempSync(join(tmpdir(), "kf-relay-crl-"));
  const outbox = join(tdir, "out");
  const crlPath = join(tdir, "revoked.json");

  const gw = await deployGateway(deployer, { governance: await gov.getAddress(), guardians: [await g1.getAddress(), await g2.getAddress()], threshold: 1 });
  const GW = (await gw.getAddress()).toLowerCase();
  const tok = await deploy("MockERC3643Token", deployer);
  const TK = (await tok.getAddress()).toLowerCase();
  await (await tok.setVerified(await bob.getAddress(), true)).wait();
  await (await tok.setVerified(await alice.getAddress(), true)).wait();
  await (await tok.addAgent(GW)).wait();
  await (await gw.connect(gov).setTokenAllowed(TK, true)).wait();

  const deskFlower = plant({ label: "crl-desk" });
  const opKey = ethers.Wallet.createRandom().connect(provider);
  const chainNowMs = () => now().then((t) => t * 1000);
  let nowMs = await chainNowMs();
  const desk = createIntentDesk({
    flower: deskFlower, chainId, gateway: GW, operator: opKey.address, statePath: join(tdir, "s.json"), outbox,
    localPolicy: { actions: ["FREEZE_ADDRESS"], requireReason: true }, now: () => nowMs,
  });
  await (await gw.connect(gov).setOperator(opKey.address, fingerprintToBytes16(desk.fingerprint), bit("FREEZE_ADDRESS"), 0, 3600, 5, 0n)).wait();

  // Create one live checker BEFORE any revocation exists (missing CRL = empty).
  const isRevoked = createLiveCrlChecker(crlPath);
  const b1 = desk.callTool("erc3643_freeze_address", { token: TK, from: await addr(bob), reason: "screening hit 1" });
  const res1 = await processOutbox({
    outbox, operatorSigner: opKey, sender: relayer, gateway: GW, chainId, expectFingerprint: desk.fingerprint, isRevoked, now: () => nowMs,
    log: () => {}, error: () => {},
  });
  check(res1.length === 1 && res1[0].status === "sent" && await tok.isFrozen(await bob.getAddress()),
    "processOutbox relays valid bundle when operator is not in the CRL");

  // Prepare a second bundle, then revoke the operator in the CRL file on disk.
  const b2 = desk.callTool("erc3643_freeze_address", { token: TK, from: await addr(alice), reason: "screening hit 2" });
  const cert = createRevocationCert(deskFlower, { reason: "compromised" });
  saveCrl(crlPath, importRevocation(createCrl(), cert).crl);

  // Same live checker picks up the revocation without restarting the relayer.
  const res2 = await processOutbox({
    outbox, operatorSigner: opKey, sender: relayer, gateway: GW, chainId, expectFingerprint: desk.fingerprint, isRevoked, now: () => nowMs,
    log: () => {}, error: () => {},
  });
  check(res2.length === 1 && res2[0].status === "rejected" && /revoked/i.test(res2[0].reason) && !(await tok.isFrozen(await alice.getAddress())),
    "live CRL reload rejects newly revoked operator before EVM signing");
  check(existsSync(join(outbox, "rejected", `${res2[0].file}.why`)), "rejected bundle and .why note written to outbox/rejected");

  // Direct relayBundle({ crlPath }) also enforces the CRL.
  let crlErr = null;
  try {
    await relayBundle(JSON.parse(readFileSync(join(outbox, "rejected", res2[0].file), "utf8")), {
      operatorSigner: opKey, sender: relayer, gateway: GW, chainId, expectFingerprint: desk.fingerprint, crlPath, now: nowMs,
    });
  } catch (e) { crlErr = e.message; }
  check(/revoked/i.test(crlErr ?? ""), "relayBundle({ crlPath }) refuses revoked signer");

  // Corrupt CRL fails closed both in library and on CLI startup.
  const badCrl = join(tdir, "bad-revoked.json");
  writeFileSync(badCrl, "{not json");
  throwsSync(() => createLiveCrlChecker(badCrl), /JSON|parse|revocation/i, "createLiveCrlChecker fails closed on corrupt CRL");
  const cliRun = spawnSync(process.execPath, [
    join(ROOT, "scripts", "relay.mjs"),
    "--rpc", "http://127.0.0.1:1", "--gateway", GW, "--expect", desk.fingerprint, "--outbox", outbox, "--crl", badCrl,
  ], { env: { ...process.env, OPERATOR_KEY: opKey.privateKey }, encoding: "utf8" });
  check(cliRun.status !== 0 && /invalid CRL/i.test(cliRun.stderr), "relay.mjs CLI fails fast on corrupt --crl");
}

// ----------------------------------------------------------------------- 10
section("10. PQ-signed guardian approvals & vetoes (direct + EIP-712 relay + fail-closed)");
{
  const { relayApprovalBundle, deployGateway } = await import("../scripts/relay.mjs");
  const { createRevocationCert, createCrl, importRevocation, saveCrl } = await import("../../identity.mjs");
  const { mkdtempSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const tdir = mkdtempSync(join(tmpdir(), "kf-pq-guardian-"));
  const crlPath = join(tdir, "revoked.json");

  // Use dedicated wallets for guardians so they can also sign EIP-712 GuardianApproval.
  const gw1 = ethers.Wallet.createRandom().connect(provider);
  const gw2 = ethers.Wallet.createRandom().connect(provider);
  const gw3 = ethers.Wallet.createRandom().connect(provider);
  const gw4 = ethers.Wallet.createRandom().connect(provider);
  for (const w of [gw1, gw2, gw3, gw4]) {
    await (await deployer.sendTransaction({ to: w.address, value: ethers.parseEther("5") })).wait();
  }
  const gw = await deployGateway(deployer, {
    governance: await gov.getAddress(),
    guardians: [gw1.address, gw2.address, gw3.address],
    threshold: 2,
  });
  const GW = (await gw.getAddress()).toLowerCase();
  const tok = await deploy("MockERC3643Token", deployer);
  const TK = (await tok.getAddress()).toLowerCase();
  await (await tok.setVerified(await alice.getAddress(), true)).wait();
  await (await tok.setVerified(await lender.getAddress(), true)).wait();
  await (await tok.addAgent(await deployer.getAddress())).wait();
  await (await tok.mint(await alice.getAddress(), 1000n)).wait();
  await (await tok.addAgent(GW)).wait();
  await (await tok.removeAgent(await deployer.getAddress())).wait();
  await (await gw.connect(gov).setTokenAllowed(TK, true)).wait();

  const opFl = plant({ label: "pq-ap-op" });
  const opW = ethers.Wallet.createRandom().connect(provider);
  const opSigned = signAgentIntent(opFl, { chainId, gateway: GW, token: TK, action: "PAUSE", nonce: 0, deadline: 1, operator: opW.address });
  const opFpB16 = fingerprintToBytes16(opSigned.fingerprint);
  await (await gw.connect(gov).setOperator(opW.address, opFpB16, bit("FORCED_TRANSFER", "MINT"), 0, 3600, 10, 5000n)).wait();

  const gFl1 = plant({ label: "guardian-1" });
  const gFl2 = plant({ label: "guardian-2" });
  const gFl3 = plant({ label: "guardian-3" });
  const gFp1 = signGuardianApproval(gFl1, { chainId, gateway: GW, guardian: gw1.address, intentId: opSigned.digest, decision: "APPROVE", deadline: 1 }).fingerprint;
  const gFp2 = signGuardianApproval(gFl2, { chainId, gateway: GW, guardian: gw2.address, intentId: opSigned.digest, decision: "APPROVE", deadline: 1 }).fingerprint;
  const gFp3 = signGuardianApproval(gFl3, { chainId, gateway: GW, guardian: gw3.address, intentId: opSigned.digest, decision: "APPROVE", deadline: 1 }).fingerprint;

  // Disjointness between operator and guardian PQ fingerprints.
  await reverts(gw.connect(gov).setGuardianPqIdentity.staticCall(gw1.address, opFpB16), "FingerprintInUse",
    "binding an operator's PQ fingerprint to a guardian");
  await (await gw.connect(gov).setGuardianPqIdentity(gw1.address, fingerprintToBytes16(gFp1))).wait();
  await (await gw.connect(gov).setGuardianPqIdentity(gw2.address, fingerprintToBytes16(gFp2))).wait();
  // Leave gw3 unbound temporarily to test GuardianPqNotBound.
  await reverts(gw.connect(gov).setGuardianPqIdentity.staticCall(gw3.address, fingerprintToBytes16(gFp1)), "FingerprintInUse",
    "binding one guardian's PQ fingerprint to a second guardian");
  const opW2 = ethers.Wallet.createRandom().connect(provider);
  await reverts(gw.connect(gov).setOperator.staticCall(opW2.address, fingerprintToBytes16(gFp1), bit("PAUSE"), 0, 3600, 5, 0n), "FingerprintInUse",
    "binding a guardian's PQ fingerprint to an operator");

  let opNonce = 0n;
  const propose = async (action, extra) => {
    const f = { chainId, gateway: GW, token: TK, action, operator: opW.address, nonce: opNonce++, deadline: (await now()) + 600, ...extra };
    const s = signAgentIntent(opFl, f, { reason: `pq-approval ${action}` });
    const sig = await opW.signTypedData(s.typedData.domain, s.typedData.types, s.typedData.message);
    await (await gw.connect(relayer).submit(s.typedData.message, sig)).wait();
    return s;
  };
  const makeApBundle = (fl, gWallet, intentId, decision = "APPROVE", reason = "approved after review", deadlineOffset = 600) =>
    now().then((t) => {
      const s = signGuardianApproval(fl, {
        chainId, gateway: GW, guardian: gWallet.address, intentId, decision, deadline: t + deadlineOffset,
      }, { reason });
      return {
        signed: s,
        bundle: {
          kind: APPROVAL_BUNDLE_KIND,
          intentId: s.doc.intentId,
          decision,
          pqApprovalAttestation: s.pqApprovalAttestation,
          approvalDigest: s.digest,
          pqFingerprint: s.fingerprint,
          doc: s.doc,
          typedData: s.typedData,
          directCalldata: s.directCalldata,
        },
      };
    });
  const gwEvent = (rc, name) => {
    for (const log of rc.logs) {
      try { const p = gw.interface.parseLog(log); if (p?.name === name) return Object.fromEntries(p.fragment.inputs.map((inp, i) => [inp.name, p.args[i]])); } catch {}
    }
    return null;
  };

  // Turn on mandatory PQ approvals.
  await (await gw.connect(gov).setRequirePqApprovals(true)).wait();
  const ft = await propose("FORCED_TRANSFER", { from: await addr(alice), to: await addr(lender), amount: 250 });

  await reverts(gw.connect(gw1).approve.staticCall(ft.digest), "PqApprovalRequired",
    "classical approve() when requirePqApprovals is enabled");
  await reverts(gw.connect(gw3).approveWithPq.staticCall(ft.digest, `0x${"aa".repeat(32)}`), "GuardianPqNotBound",
    "approveWithPq() from guardian with no bound PQ fingerprint");
  await reverts(gw.connect(gw1).approveWithPq.staticCall(ft.digest, `0x${"00".repeat(32)}`), "MissingPqAttestation",
    "approveWithPq() with zero attestation");

  // Approval #1: direct PQ approval via relayApprovalBundle (mode: "direct"), tampering convenience calldata to prove it is ignored.
  const ap1 = await makeApBundle(gFl1, gw1, ft.digest, "APPROVE", "credit desk verified shortfall");
  const r1 = await relayApprovalBundle({ ...ap1.bundle, directCalldata: "0xdeadbeef" }, {
    guardianSigner: gw1, gateway: GW, chainId, expectFingerprint: gFp1, mode: "direct", now: (await now()) * 1000,
  });
  const ev1 = gwEvent(r1.receipt, "IntentApproved");
  check(ev1 !== null && matchApprovalEvent(r1.verified, ev1) === true,
    "direct approveWithPq emits IntentApproved matching the ML-DSA-87 guardian doc (ignoring tampered directCalldata)");
  check((await gw.approvalPqAttestation(ft.digest, gw1.address)) === ap1.signed.pqApprovalAttestation
    && (await gw.approvalPqFingerprint(ft.digest, gw1.address)) === fingerprintToBytes16(gFp1),
    "gateway stores guardian pqApprovalAttestation and pqFingerprint on-chain");

  // Approval #2: gasless relayed EIP-712 approval via relayApprovalBundle (mode: "sig"), tampering typedData to prove rebuild.
  const ap2 = await makeApBundle(gFl2, gw2, ft.digest, "APPROVE", "custodian confirmed cure elapsed");
  const badTyped = { ...ap2.bundle.typedData, message: { ...ap2.bundle.typedData.message, decision: 1 } };
  const r2 = await relayApprovalBundle({ ...ap2.bundle, typedData: badTyped }, {
    guardianSigner: gw2, sender: relayer, gateway: GW, chainId, expectFingerprint: gFp2, mode: "sig", now: (await now()) * 1000,
  });
  const ev2 = gwEvent(r2.receipt, "IntentApproved");
  check(ev2 !== null && matchApprovalEvent(r2.verified, ev2) === true && ev2.approvals === 2n,
    "relayed approveBySig emits IntentApproved matching the ML-DSA-87 guardian doc (rebuilt EIP-712)");
  check((await gw.getProposal(ft.digest)).pqApprovals === 2n, "proposal records 2 PQ approvals");

  await reverts(gw.executeApproved.staticCall(ft.digest), "DelayNotElapsed", "PQ-approved value proposal still respects 1 h delay");
  await warp(3601);
  await (await gw.connect(relayer).executeApproved(ft.digest)).wait();
  check((await tok.balanceOf(await lender.getAddress())) === 250n, "2-of-3 PQ-approved FORCED_TRANSFER executed after delay");

  // Relayer refuses tampered guardian doc and wrong pinned fingerprint.
  let errMsg = null;
  try {
    await relayApprovalBundle({ ...ap2.bundle, doc: { ...ap2.bundle.doc, reason: "altered" } }, {
      guardianSigner: gw2, sender: relayer, gateway: GW, chainId, expectFingerprint: gFp2, now: (await now()) * 1000,
    });
  } catch (e) { errMsg = e.message; }
  check(/signature is invalid/.test(errMsg ?? ""), "relayApprovalBundle refuses tampered guardian PQ doc");
  errMsg = null;
  try {
    await relayApprovalBundle(ap2.bundle, {
      guardianSigner: gw2, sender: relayer, gateway: GW, chainId, expectFingerprint: gFp1, now: (await now()) * 1000,
    });
  } catch (e) { errMsg = e.message; }
  check(/expected/.test(errMsg ?? ""), "relayApprovalBundle refuses wrong pinned guardian fingerprint");

  // Relayed PQ veto via approveBySig (decision = VETO) + plain emergency veto still works when requirePqApprovals is true.
  const m1 = await propose("MINT", { to: await addr(alice), amount: 100 });
  const v1 = await makeApBundle(gFl1, gw1, m1.digest, "VETO", "duplicate subscription order");
  const rv1 = await relayApprovalBundle(v1.bundle, {
    guardianSigner: gw1, sender: relayer, gateway: GW, chainId, expectFingerprint: gFp1, mode: "sig", now: (await now()) * 1000,
  });
  const evVeto = gwEvent(rv1.receipt, "IntentVetoed");
  check(evVeto !== null && matchApprovalEvent(rv1.verified, evVeto) === true
    && (await gw.vetoPqAttestation(m1.digest)) === v1.signed.pqApprovalAttestation
    && (await gw.vetoPqFingerprint(m1.digest)) === fingerprintToBytes16(gFp1),
    "relayed approveBySig(VETO) vetoes proposal and commits PQ veto attestation + fingerprint");

  const m2 = await propose("MINT", { to: await addr(alice), amount: 50 });
  await (await gw.connect(gw3).veto(m2.digest)).wait();
  check((await gw.getProposal(m2.digest)).status === 3n, "emergency plain veto() still works without PQ binding even when requirePqApprovals is true");

  // Expired approveBySig and invalid decision revert cleanly.
  const m3 = await propose("MINT", { to: await addr(alice), amount: 75 });
  const expiredAp = await makeApBundle(gFl1, gw1, m3.digest, "APPROVE", "stale", -10);
  const expiredSig = await gw1.signTypedData(expiredAp.signed.typedData.domain, expiredAp.signed.typedData.types, expiredAp.signed.typedData.message);
  await reverts(gw.connect(relayer).approveBySig.staticCall(expiredAp.signed.typedData.message, expiredSig), "ApprovalExpired",
    "expired approveBySig");
  await reverts(gw.connect(relayer).approveBySig.staticCall({ ...expiredAp.signed.typedData.message, decision: 2, deadline: (await now()) + 600 }, expiredSig), "InvalidDecision",
    "out-of-range GuardianDecision in approveBySig");

  // Switching requirePqApprovals ON mid-flight refuses proposals that only have classical approvals.
  await (await gw.connect(gov).setGuardianPqIdentity(gw3.address, fingerprintToBytes16(gFp3))).wait();
  await (await gw.connect(gov).setRequirePqApprovals(false)).wait();
  const m4 = await propose("MINT", { to: await addr(alice), amount: 60 });
  await (await gw.connect(gw1).approve(m4.digest)).wait(); // classical
  const ap4_2 = await makeApBundle(gFl2, gw2, m4.digest, "APPROVE", "pq #1");
  await (await gw.connect(gw2).approveWithPq(m4.digest, ap4_2.signed.pqApprovalAttestation)).wait(); // PQ #1 (total=2, pq=1)
  await (await gw.connect(gov).setRequirePqApprovals(true)).wait();
  await warp(3601);
  await reverts(gw.executeApproved.staticCall(m4.digest), "PqApprovalRequired",
    "enabling requirePqApprovals mid-flight blocks execution when pqApprovals < threshold");
  const ap4_3 = await makeApBundle(gFl3, gw3, m4.digest, "APPROVE", "pq #2");
  await (await gw.connect(gw3).approveWithPq(m4.digest, ap4_3.signed.pqApprovalAttestation)).wait(); // PQ #2 restarts delay
  await reverts(gw.executeApproved.staticCall(m4.digest), "DelayNotElapsed",
    "reaching PQ threshold restarts the value delay");
  await warp(3601);
  await (await gw.connect(relayer).executeApproved(m4.digest)).wait();
  check((await tok.balanceOf(await alice.getAddress())) === 810n, "proposal executes once PQ approval threshold and delay are both met");

  // Revoking a guardian's PQ identity fails closed both off-chain (CRL) and on-chain (revokePqIdentity).
  const g1RevCert = createRevocationCert(gFl1, { reason: "compromised" });
  saveCrl(crlPath, importRevocation(createCrl(), g1RevCert).crl);
  const m5 = await propose("MINT", { to: await addr(alice), amount: 25 });
  const ap5_1 = await makeApBundle(gFl1, gw1, m5.digest, "APPROVE", "post-compromise");
  let gCrlErr = null;
  try {
    await relayApprovalBundle(ap5_1.bundle, {
      guardianSigner: gw1, sender: relayer, gateway: GW, chainId, expectFingerprint: gFp1, crlPath, now: (await now()) * 1000,
    });
  } catch (e) { gCrlErr = e.message; }
  check(/revoked/i.test(gCrlErr ?? ""), "relayApprovalBundle({ crlPath }) blocks CRL-revoked guardian before EVM signing");

  await (await gw.connect(gw2).revokePqIdentity(fingerprintToBytes16(gFp1))).wait();
  await reverts(gw.connect(gw1).approveWithPq.staticCall(m5.digest, ap5_1.signed.pqApprovalAttestation), "PqIdentityIsRevoked",
    "revoked guardian calling approveWithPq");
  const ap5Sig = await gw1.signTypedData(ap5_1.signed.typedData.domain, ap5_1.signed.typedData.types, ap5_1.signed.typedData.message);
  await reverts(gw.connect(relayer).approveBySig.staticCall(ap5_1.signed.typedData.message, ap5Sig), "PqIdentityIsRevoked",
    "revoked guardian relayed via approveBySig");
  await (await gw.connect(gov).setRequirePqApprovals(false)).wait();
  await reverts(gw.connect(gw1).approve.staticCall(m5.digest), "PqIdentityIsRevoked",
    "revoked guardian calling classical approve()");
  await reverts(gw.connect(gov).setGuardianPqIdentity.staticCall(gw3.address, fingerprintToBytes16(gFp1)), "PqIdentityIsRevoked",
    "governance re-binding a revoked guardian PQ fingerprint");

  // Removing an uncompromised guardian frees its PQ fingerprint for rotation to a new guardian EVM key.
  await (await gw.connect(gov).setGuardian(gw4.address, true)).wait();
  await (await gw.connect(gov).setGuardian(gw2.address, false)).wait();
  check((await gw.guardianPqFingerprint(gw2.address)) === `0x${"00".repeat(16)}`, "removing a guardian clears its PQ binding");
  await (await gw.connect(gov).setGuardianPqIdentity(gw4.address, fingerprintToBytes16(gFp2))).wait();
  check((await gw.guardianOfFingerprint(fingerprintToBytes16(gFp2))).toLowerCase() === gw4.address.toLowerCase(),
    "uncompromised guardian PQ fingerprint can be re-bound to rotated guardian wallet");
}

// ----------------------------------------------------------------------- 11
section("11. ERC-1271 Safe multisig guardians (off-chain threshold, SignMessageLib, direct exec, fail-closed)");
{
  const { relayApprovalBundle, deployGateway } = await import("../scripts/relay.mjs");
  const { createRevocationCert, createCrl, importRevocation, saveCrl } = await import("../../identity.mjs");
  const { mkdtempSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const tdir = mkdtempSync(join(tmpdir(), "kf-erc1271-"));
  const crlPath = join(tdir, "revoked.json");

  check((await gateway.ERC1271_MAGIC()) === ERC1271_MAGIC, "gateway.ERC1271_MAGIC === 0x1626ba7e");

  // Create owners for two 2-of-3 Safe multisigs + one unbound Safe + one EOA guardian.
  const mkWallet = async () => {
    const w = ethers.Wallet.createRandom().connect(provider);
    await (await deployer.sendTransaction({ to: w.address, value: ethers.parseEther("2") })).wait();
    return w;
  };
  const wallets = [];
  for (let i = 0; i < 9; i++) wallets.push(await mkWallet());
  const [o1, o2, o3, o4, o5, o6, o7, o8, eoaG] = wallets;
  const safe1 = await deploy("MockSafe", deployer, [o1.address, o2.address, o3.address], 2);
  const safe2 = await deploy("MockSafe", deployer, [o4.address, o5.address, o6.address], 2);
  const safe3 = await deploy("MockSafe", deployer, [o7.address, o8.address], 2);
  const unregisteredSafe = await deploy("MockSafe", deployer, [o1.address, o2.address], 2);
  const badContract = await deploy("MockBadERC1271", deployer);
  const S1 = (await safe1.getAddress()).toLowerCase();
  const S2 = (await safe2.getAddress()).toLowerCase();
  const S3 = (await safe3.getAddress()).toLowerCase();
  const UNREG = (await unregisteredSafe.getAddress()).toLowerCase();
  const BAD = (await badContract.getAddress()).toLowerCase();

  const gw = await deployGateway(deployer, {
    governance: await gov.getAddress(),
    guardians: [S1, S2, eoaG.address],
    threshold: 2,
  });
  const GW = (await gw.getAddress()).toLowerCase();
  const tok = await deploy("MockERC3643Token", deployer);
  const TK = (await tok.getAddress()).toLowerCase();
  await (await tok.setVerified(await alice.getAddress(), true)).wait();
  await (await tok.setVerified(await lender.getAddress(), true)).wait();
  await (await tok.addAgent(await deployer.getAddress())).wait();
  await (await tok.mint(await alice.getAddress(), 2000n)).wait();
  await (await tok.addAgent(GW)).wait();
  await (await tok.removeAgent(await deployer.getAddress())).wait();
  await (await gw.connect(gov).setTokenAllowed(TK, true)).wait();

  const opFl = plant({ label: "safe-gw-op" });
  const opW = await mkWallet();
  const opInit = signAgentIntent(opFl, { chainId, gateway: GW, token: TK, action: "PAUSE", nonce: 0, deadline: 1, operator: opW.address });
  await (await gw.connect(gov).setOperator(opW.address, fingerprintToBytes16(opInit.fingerprint),
    bit("FORCED_TRANSFER", "MINT", "FREEZE_ADDRESS"), 0, 3600, 20, 10_000n)).wait();

  const s1Fl = plant({ label: "safe-guardian-1" });
  const s2Fl = plant({ label: "safe-guardian-2" });
  const eoaFl = plant({ label: "eoa-guardian" });
  const fpOf = (fl, gAddr) => signGuardianApproval(fl, {
    chainId, gateway: GW, guardian: gAddr, intentId: opInit.digest, decision: "APPROVE", deadline: 1,
  }).fingerprint;
  const s1Fp = fpOf(s1Fl, S1);
  const s2Fp = fpOf(s2Fl, S2);
  const eoaFp = fpOf(eoaFl, eoaG.address);
  await (await gw.connect(gov).setGuardianPqIdentity(S1, fingerprintToBytes16(s1Fp))).wait();
  await (await gw.connect(gov).setGuardianPqIdentity(S2, fingerprintToBytes16(s2Fp))).wait();
  await (await gw.connect(gov).setGuardianPqIdentity(eoaG.address, fingerprintToBytes16(eoaFp))).wait();
  await (await gw.connect(gov).setRequirePqApprovals(true)).wait();

  // Safe hash agreement: JS ≡ MockSafe ≡ ethers TypedDataEncoder
  check((await safe1.domainSeparator()) === safeDomainSeparator({ chainId, safe: S1 }), "Safe domainSeparator: JS ≡ MockSafe");
  const sampleAp = signGuardianApproval(s1Fl, {
    chainId, gateway: GW, guardian: S1, intentId: opInit.digest, decision: "APPROVE", deadline: (await now()) + 600,
  }, { reason: "hash check" });
  check((await safe1.getMessageHash(sampleAp.digest)) === sampleAp.safeMessageHash, "Safe getMessageHash(approvalDigest): JS ≡ MockSafe");
  check(ethers.TypedDataEncoder.hash(
    sampleAp.safeMessageTypedData.domain, sampleAp.safeMessageTypedData.types, sampleAp.safeMessageTypedData.message,
  ) === sampleAp.safeMessageHash, "SafeMessage hash: JS ≡ ethers TypedDataEncoder");

  let opNonce = 0n;
  const propose = async (action, extra) => {
    const f = { chainId, gateway: GW, token: TK, action, operator: opW.address, nonce: opNonce++, deadline: (await now()) + 600, ...extra };
    const s = signAgentIntent(opFl, f, { reason: `safe-test ${action}` });
    const sig = await opW.signTypedData(s.typedData.domain, s.typedData.types, s.typedData.message);
    await (await gw.connect(relayer).submit(s.typedData.message, sig)).wait();
    return s;
  };
  const makeApBundle = async (fl, gAddr, intentId, decision = "APPROVE", reason = "committee approved", ttl = 600) => {
    const s = signGuardianApproval(fl, {
      chainId, gateway: GW, guardian: gAddr, intentId, decision, deadline: (await now()) + ttl,
    }, { reason });
    return {
      signed: s,
      bundle: {
        kind: APPROVAL_BUNDLE_KIND,
        intentId: s.doc.intentId,
        decision,
        pqApprovalAttestation: s.pqApprovalAttestation,
        approvalDigest: s.digest,
        safeMessageHash: s.safeMessageHash,
        pqFingerprint: s.fingerprint,
        doc: s.doc,
        typedData: s.typedData,
        safeMessageTypedData: s.safeMessageTypedData,
        directCalldata: s.directCalldata,
      },
    };
  };
  const signSafeOwners = async (safeAddr, digest, ownerWallets) => {
    const td = safeMessageTypedData({ chainId, safe: safeAddr, digest });
    const entries = await Promise.all(ownerWallets.map(async (w) => ({
      signer: w.address,
      signature: await w.signTypedData(td.domain, td.types, td.message),
    })));
    return packSafeSignatures(entries);
  };
  const gwEvent = (rc, name) => {
    for (const log of rc.logs) {
      try { const p = gw.interface.parseLog(log); if (p?.name === name) return Object.fromEntries(p.fragment.inputs.map((inp, i) => [inp.name, p.args[i]])); } catch {}
    }
    return null;
  };

  // --- A. 2-of-3 Safe #1 (off-chain threshold ERC-1271) + 2-of-3 Safe #2 (SignMessageLib empty sig) ---
  const ft = await propose("FORCED_TRANSFER", { from: await addr(alice), to: await addr(lender), amount: 300 });
  const ap1 = await makeApBundle(s1Fl, S1, ft.digest, "APPROVE", "credit committee Safe #1 sign-off");

  // Tamper convenience typedData/safeMessageTypedData and pass out-of-order signers [o3, o1]:
  // relayer must rebuild SafeMessage from the verified PQ doc and sort owners ascending.
  const tamperedBundle = {
    ...ap1.bundle,
    typedData: { ...ap1.bundle.typedData, message: { ...ap1.bundle.typedData.message, decision: 1 } },
    safeMessageTypedData: { ...ap1.bundle.safeMessageTypedData, message: { message: `0x${"ff".repeat(32)}` } },
  };
  const r1 = await relayApprovalBundle(tamperedBundle, {
    guardian: S1, safeOwnerSigners: [o3, o1], sender: relayer, gateway: GW, chainId, expectFingerprint: s1Fp,
    mode: "erc1271", now: (await now()) * 1000,
  });
  const ev1 = gwEvent(r1.receipt, "IntentApproved");
  check(ev1 !== null && ev1.guardian.toLowerCase() === S1 && matchApprovalEvent(r1.verified, ev1) === true,
    "Safe #1 2-of-3 off-chain ERC-1271 approveBySig succeeds (rebuilt from PQ doc, out-of-order owners sorted)");

  // Replay of Safe #1's ERC-1271 approval reverts AlreadyApproved.
  await reverts(gw.connect(relayer).approveBySig.staticCall(ap1.signed.typedData.message, r1.sig), "AlreadyApproved",
    "replaying Safe #1 ERC-1271 approval");

  // Under-threshold (1-of-2), wrong owners, and cross-guardian replay all revert BadSignature.
  const ap2 = await makeApBundle(s2Fl, S2, ft.digest, "APPROVE", "custodian Safe #2 sign-off");
  const underSig = await signSafeOwners(S2, ap2.signed.digest, [o4]);
  await reverts(gw.connect(relayer).approveBySig.staticCall(ap2.signed.typedData.message, underSig), "BadSignature",
    "1-of-2 under-threshold Safe signature");
  const wrongOwnersSig = await signSafeOwners(S2, ap2.signed.digest, [o1, o2]);
  await reverts(gw.connect(relayer).approveBySig.staticCall(ap2.signed.typedData.message, wrongOwnersSig), "BadSignature",
    "non-owner Safe signatures");
  await reverts(gw.connect(relayer).approveBySig.staticCall(ap2.signed.typedData.message, r1.sig), "BadSignature",
    "cross-guardian replay of Safe #1 signature against Safe #2");

  // Safe #2 on-chain SignMessageLib path: empty 0x sig fails before signMessageHash, succeeds after.
  await reverts(gw.connect(relayer).approveBySig.staticCall(ap2.signed.typedData.message, "0x"), "BadSignature",
    "Safe empty 0x signature before SignMessageLib pre-approval");
  await (await safe2.connect(o4).signMessageHash(ap2.signed.digest)).wait();
  const r2 = await relayApprovalBundle(ap2.bundle, {
    guardian: S2, signature: "0x", sender: relayer, gateway: GW, chainId, expectFingerprint: s2Fp,
    mode: "erc1271", now: (await now()) * 1000,
  });
  const ev2 = gwEvent(r2.receipt, "IntentApproved");
  check(ev2 !== null && ev2.guardian.toLowerCase() === S2 && ev2.approvals === 2n && matchApprovalEvent(r2.verified, ev2) === true,
    "Safe #2 SignMessageLib (empty 0x sig) ERC-1271 approveBySig succeeds and matches PQ doc");

  await warp(3601);
  await (await gw.connect(relayer).executeApproved(ft.digest)).wait();
  check((await tok.balanceOf(await lender.getAddress())) === 300n,
    "2-of-3 Safe-multisig PQ-approved FORCED_TRANSFER executes after delay");

  // --- B. Mixed Safe v=1 approvedHash + off-chain ECDSA signature ---
  const mMix = await propose("MINT", { to: await addr(alice), amount: 111 });
  const apMix = await makeApBundle(s1Fl, S1, mMix.digest, "APPROVE", "hybrid v=1 + ECDSA Safe approval");
  await (await safe1.connect(o1).approveHash(apMix.signed.safeMessageHash)).wait();
  const v1Sig = `0x${o1.address.slice(2).toLowerCase().padStart(64, "0")}${"00".repeat(32)}01`;
  const o2Td = safeMessageTypedData({ chainId, safe: S1, digest: apMix.signed.digest });
  const o2Sig = await o2.signTypedData(o2Td.domain, o2Td.types, o2Td.message);
  const mixPacked = packSafeSignatures([{ signer: o1.address, signature: v1Sig }, { signer: o2.address, signature: o2Sig }]);
  const rMix = await relayApprovalBundle(apMix.bundle, {
    guardian: S1, signature: mixPacked, sender: relayer, gateway: GW, chainId, expectFingerprint: s1Fp,
    mode: "erc1271", now: (await now()) * 1000,
  });
  check(gwEvent(rMix.receipt, "IntentApproved")?.guardian.toLowerCase() === S1,
    "Safe mixed v=1 approvedHash + off-chain ECDSA signature accepted");

  // --- C. Relayed ERC-1271 PQ veto & emergency classical ERC-1271 veto ---
  const vSafe = await makeApBundle(s2Fl, S2, mMix.digest, "VETO", "duplicate mint order");
  const rVeto = await relayApprovalBundle(vSafe.bundle, {
    guardian: S2, safeOwnerSigners: [o4, o6], sender: relayer, gateway: GW, chainId, expectFingerprint: s2Fp,
    mode: "erc1271", now: (await now()) * 1000,
  });
  const evVeto = gwEvent(rVeto.receipt, "IntentVetoed");
  check(evVeto !== null && evVeto.guardian.toLowerCase() === S2 && matchApprovalEvent(rVeto.verified, evVeto) === true
    && (await gw.getProposal(mMix.digest)).status === 3n,
    "Safe #2 relayed ERC-1271 PQ veto vetoes proposal and matches ML-DSA-87 doc");

  // Emergency classical ERC-1271 veto (pqApprovalAttestation == 0) works even with requirePqApprovals == true.
  const mEmerg = await propose("MINT", { to: await addr(alice), amount: 50 });
  const emergTuple = {
    guardian: S2, intentId: mEmerg.digest, decision: 1, pqApprovalAttestation: `0x${"00".repeat(32)}`, deadline: (await now()) + 600,
  };
  const emergDigest = await gw.approvalDigest(emergTuple);
  const emergSig = await signSafeOwners(S2, emergDigest, [o5, o6]);
  await (await gw.connect(relayer).approveBySig(emergTuple, emergSig)).wait();
  check((await gw.getProposal(mEmerg.digest)).status === 3n,
    "Safe #2 emergency classical ERC-1271 veto (zero attestation) works even when requirePqApprovals is true");

  // --- D. Unbound Safe in mandatory-PQ vs classical mode ---
  await (await gw.connect(gov).setGuardian(S3, true)).wait();
  const mClass = await propose("MINT", { to: await addr(alice), amount: 40 });
  const s3Classical = {
    guardian: S3, intentId: mClass.digest, decision: 0, pqApprovalAttestation: `0x${"00".repeat(32)}`, deadline: (await now()) + 600,
  };
  const s3Digest = await gw.approvalDigest(s3Classical);
  const s3Sig = await signSafeOwners(S3, s3Digest, [o7, o8]);
  await reverts(gw.connect(relayer).approveBySig.staticCall(s3Classical, s3Sig), "PqApprovalRequired",
    "unbound Safe classical ERC-1271 approveBySig refused while requirePqApprovals is true");
  const s3FakePq = { ...s3Classical, pqApprovalAttestation: `0x${"aa".repeat(32)}` };
  await reverts(gw.connect(relayer).approveBySig.staticCall(s3FakePq, await signSafeOwners(S3, await gw.approvalDigest(s3FakePq), [o7, o8])),
    "GuardianPqNotBound", "unbound Safe non-zero attestation approveBySig reverts GuardianPqNotBound");
  await (await gw.connect(gov).setRequirePqApprovals(false)).wait();
  await (await gw.connect(relayer).approveBySig(s3Classical, s3Sig)).wait();
  check(await gw.hasApproved(mClass.digest, S3),
    "unbound Safe classical ERC-1271 approveBySig succeeds when requirePqApprovals is false");

  // --- E. Direct Safe execTransaction calls (approveWithPq + pauseGateway) ---
  const apDirect = await makeApBundle(s1Fl, S1, mClass.digest, "APPROVE", "direct Safe exec approval");
  const rcDirect = await (await safe1.connect(o1).exec(GW, apDirect.signed.directCalldata)).wait();
  check(gwEvent(rcDirect, "IntentApproved")?.guardian.toLowerCase() === S1 && (await gw.hasApproved(mClass.digest, S1)),
    "Safe #1 direct exec(approveWithPq) records PQ approval");
  const pauseData = gw.interface.encodeFunctionData("pauseGateway", []);
  await (await safe1.connect(o1).exec(GW, pauseData)).wait();
  check(await gw.gatewayPaused(), "Safe #1 direct exec(pauseGateway) pauses gateway");
  await (await gw.connect(gov).unpauseGateway()).wait();

  // --- F. Safe owner rotation & PQ/CRL revocation fail closed ---
  const mRot = await propose("MINT", { to: await addr(alice), amount: 25 });
  const apRot = await makeApBundle(s1Fl, S1, mRot.digest, "APPROVE", "pre-rotation sig");
  const preRotSig = await signSafeOwners(S1, apRot.signed.digest, [o1, o2]);
  await (await safe1.connect(o1).removeOwner(o2.address, 2)).wait(); // o2 removed before relay!
  await reverts(gw.connect(relayer).approveBySig.staticCall(apRot.signed.typedData.message, preRotSig), "BadSignature",
    "removing a Safe owner immediately invalidates previously signed ERC-1271 approval");
  const postRotSig = await signSafeOwners(S1, apRot.signed.digest, [o1, o3]);
  await (await gw.connect(relayer).approveBySig(apRot.signed.typedData.message, postRotSig)).wait();
  check(await gw.hasApproved(mRot.digest, S1), "remaining active Safe owners [o1, o3] still pass ERC-1271");

  // Safe CRL revocation in relayApprovalBundle + on-chain revokePqIdentity
  saveCrl(crlPath, importRevocation(createCrl(), createRevocationCert(s2Fl, { reason: "compromised" })).crl);
  const apRev = await makeApBundle(s2Fl, S2, mRot.digest, "APPROVE", "post-compromise");
  let safeCrlErr = null;
  try {
    await relayApprovalBundle(apRev.bundle, {
      guardian: S2, safeOwnerSigners: [o4, o5], sender: relayer, gateway: GW, chainId, expectFingerprint: s2Fp,
      mode: "erc1271", crlPath, now: (await now()) * 1000,
    });
  } catch (e) { safeCrlErr = e.message; }
  check(/revoked/i.test(safeCrlErr ?? ""), "relayApprovalBundle(mode: erc1271, crlPath) blocks CRL-revoked Safe before signing");
  await (await gw.connect(eoaG).revokePqIdentity(fingerprintToBytes16(s2Fp))).wait();
  const revSig = await signSafeOwners(S2, apRev.signed.digest, [o4, o5]);
  await reverts(gw.connect(relayer).approveBySig.staticCall(apRev.signed.typedData.message, revSig), "PqIdentityIsRevoked",
    "on-chain revokePqIdentity blocks Safe #2 ERC-1271 PQ approval");
  const s2RevClassical = {
    guardian: S2, intentId: mRot.digest, decision: 0, pqApprovalAttestation: `0x${"00".repeat(32)}`, deadline: (await now()) + 600,
  };
  await reverts(gw.connect(relayer).approveBySig.staticCall(s2RevClassical, await signSafeOwners(S2, await gw.approvalDigest(s2RevClassical), [o4, o5])),
    "PqIdentityIsRevoked", "on-chain revokePqIdentity also blocks Safe #2 classical ERC-1271 approval");

  // --- G. Adversarial ERC-1271 contracts, non-guardian short-circuit, EOA mismatch ---
  const unregTuple = {
    guardian: UNREG, intentId: mRot.digest, decision: 0, pqApprovalAttestation: `0x${"00".repeat(32)}`, deadline: (await now()) + 600,
  };
  await reverts(gw.connect(relayer).approveBySig.staticCall(unregTuple, "0x"), "NotGuardian",
    "unregistered Safe contract reverts NotGuardian before any ERC-1271 staticcall");

  // EOA guardian with wrong EOA signer or empty sig reverts BadSignature.
  const eoaTuple = {
    guardian: eoaG.address, intentId: mRot.digest, decision: 0, pqApprovalAttestation: `0x${"00".repeat(32)}`, deadline: (await now()) + 600,
  };
  const eoaWrongSig = await o1.signTypedData(
    { name: "KEYflower Agent Gateway", version: "1", chainId, verifyingContract: GW },
    { GuardianApproval: [{ name: "guardian", type: "address" }, { name: "intentId", type: "bytes32" }, { name: "decision", type: "uint8" }, { name: "pqApprovalAttestation", type: "bytes32" }, { name: "deadline", type: "uint64" }] },
    eoaTuple,
  );
  await reverts(gw.connect(relayer).approveBySig.staticCall(eoaTuple, eoaWrongSig), "BadSignature",
    "EOA guardian with a different EOA's signature");
  await reverts(gw.connect(relayer).approveBySig.staticCall(eoaTuple, "0x"), "BadSignature",
    "EOA guardian with empty 0x signature");

  await (await gw.connect(gov).setGuardian(BAD, true)).wait();
  const badTuple = {
    guardian: BAD, intentId: mRot.digest, decision: 0, pqApprovalAttestation: `0x${"00".repeat(32)}`, deadline: (await now()) + 600,
  };
  for (const [m, desc] of [
    [1, "invalid magic 0xffffffff"],
    [2, "dirty trailing bits in bytes4 word"],
    [3, "empty 0-byte returndata"],
    [4, "reverting isValidSignature"],
    [6, "state-mutating isValidSignature (blocked by STATICCALL)"],
  ]) {
    await (await badContract.setMode(m)).wait();
    await reverts(gw.connect(relayer).approveBySig.staticCall(badTuple, "0x1234"), "BadSignature",
      `adversarial ERC-1271: ${desc}`);
  }
  check((await badContract.counter()) === 0n, "STATICCALL prevented adversarial ERC-1271 state mutation");
  await (await badContract.setMode(5)).wait(); // 64 KB return-bomb starting with valid magic
  await (await gw.connect(relayer).approveBySig(badTuple, "0x1234")).wait();
  check(await gw.hasApproved(mRot.digest, BAD),
    "bounded 32-byte returndata copy survives 64 KB ERC-1271 return-bomb without OOG");
}

// ----------------------------------------------------------------------- 12
section("12. End-to-end EVM event indexer, PQ correlation, citations & zgres sink (Roadmap #5)");
{
  const { createServer } = await import("node:http");
  const { mkdtempSync, mkdirSync, writeFileSync, readFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { createIntentDesk } = await import("../../agent/erc3643-mcp.mjs");
  const { relayBundle, relayApprovalBundle } = await import("../scripts/relay.mjs");
  const {
    decodeGatewayLog, indexGatewayEvents, loadAuditStore, explainAudit, createZgresSink,
  } = await import("../../agent/erc3643-audit.mjs");

  const tdir = mkdtempSync(join(tmpdir(), "kf-evm-audit-"));
  const outboxDir = join(tdir, "outbox");
  const approvalsDir = join(tdir, "approvals");
  mkdirSync(approvalsDir, { recursive: true });
  const storePath = join(tdir, "audit.jsonl");

  const tok = await deploy("MockERC3643Token", deployer);
  const TK = (await tok.getAddress()).toLowerCase();
  const [o1, o2, o3] = [ethers.Wallet.createRandom(), ethers.Wallet.createRandom(), ethers.Wallet.createRandom()];
  const safeG = await deploy("MockSafe", deployer, [o1.address, o2.address, o3.address], 2);
  const SG = (await safeG.getAddress()).toLowerCase();
  const eoaG = ethers.Wallet.createRandom().connect(provider);
  await (await deployer.sendTransaction({ to: eoaG.address, value: ethers.parseEther("1") })).wait();

  const gw = await deploy("KeyflowerAgentGateway", deployer, await gov.getAddress(), [eoaG.address, SG], 2);
  const GW = (await gw.getAddress()).toLowerCase();
  await (await tok.setVerified(await bob.getAddress(), true)).wait();
  await (await tok.setVerified(await lender.getAddress(), true)).wait();
  await (await tok.addAgent(await deployer.getAddress())).wait();
  await (await tok.mint(await bob.getAddress(), 5000n)).wait();
  await (await tok.addAgent(GW)).wait();
  await (await tok.removeAgent(await deployer.getAddress())).wait();
  await (await gw.connect(gov).setTokenAllowed(TK, true)).wait();

  const opFl = plant({ label: "audit-evm-op" });
  const g1Fl = plant({ label: "audit-evm-g1" });
  const g2Fl = plant({ label: "audit-evm-safe" });
  const opKey = ethers.Wallet.createRandom().connect(provider);
  const opFp = identityFingerprint(opFl);
  const g1Fp = identityFingerprint(g1Fl);
  const g2Fp = identityFingerprint(g2Fl);

  const scopes = bit("FREEZE_ADDRESS") | bit("UNFREEZE_ADDRESS") | bit("FORCED_TRANSFER");
  await (await gw.connect(gov).setOperator(opKey.address, fingerprintToBytes16(opFp), scopes, 0, 3600, 10, 10_000n)).wait();
  await (await gw.connect(gov).setGuardianPqIdentity(eoaG.address, fingerprintToBytes16(g1Fp))).wait();
  await (await gw.connect(gov).setGuardianPqIdentity(SG, fingerprintToBytes16(g2Fp))).wait();
  await (await gw.connect(gov).setRequirePqApprovals(true)).wait();

  let chainNowMs = (await now()) * 1000;
  const desk = createIntentDesk({
    flower: opFl, chainId, gateway: GW, operator: opKey.address,
    statePath: join(tdir, "desk.state.json"), outbox: outboxDir,
    localPolicy: { requireReason: true }, now: () => chainNowMs,
  });

  const BOB = (await addr(bob)).toLowerCase();
  const LENDER = (await addr(lender)).toLowerCase();

  // 1. Instant containment: FREEZE_ADDRESS on bob
  const freezeRes = desk.callTool("erc3643_freeze_address", {
    token: TK, from: BOB, reason: "Sanctions screening hit (OFAC case 7701)",
    evidence: [{ label: "sdn-report", content: "OFAC SDN match score 0.99" }],
  });
  const freezeRelay = await relayBundle(JSON.parse(readFileSync(freezeRes.bundlePath, "utf8")), {
    operatorSigner: opKey, sender: relayer, gateway: GW, chainId, expectFingerprint: opFp, now: chainNowMs,
  });

  // 2. Value action: FORCED_TRANSFER bob -> lender (proposal + EOA PQ approval + Safe ERC-1271 PQ approval + exec)
  const ftRes = desk.callTool("erc3643_forced_transfer", {
    token: TK, from: BOB, to: LENDER, amount: "1500",
    reason: "Margin cure period elapsed (LTV 94%)",
    evidence: [{ label: "oracle-snapshot", content: "TBILL=98.12 LTV=0.94" }],
  });
  await relayBundle(JSON.parse(readFileSync(ftRes.bundlePath, "utf8")), {
    operatorSigner: opKey, sender: relayer, gateway: GW, chainId, expectFingerprint: opFp, now: chainNowMs,
  });
  const writeAp = (name, flower, guardian, intentId, decision, reason) => {
    const signed = signGuardianApproval(
      flower,
      { chainId, gateway: GW, guardian, intentId, decision, deadline: Math.floor(chainNowMs / 1000) + 7200 },
      { reason, now: chainNowMs },
    );
    const bundle = {
      kind: APPROVAL_BUNDLE_KIND, intentId, decision,
      pqApprovalAttestation: signed.pqApprovalAttestation, approvalDigest: signed.digest,
      safeMessageHash: signed.safeMessageHash, pqFingerprint: signed.fingerprint,
      doc: signed.doc, typedData: signed.typedData, safeMessageTypedData: signed.safeMessageTypedData,
      directCalldata: signed.directCalldata,
    };
    writeFileSync(join(approvalsDir, name), JSON.stringify(bundle, null, 2));
    return bundle;
  };
  const ap1 = writeAp("g1-ft.approval.json", g1Fl, eoaG.address, ftRes.intentId, "APPROVE", "Ops lead verified cure expiry");
  const ap2 = writeAp("safe-ft.approval.json", g2Fl, SG, ftRes.intentId, "APPROVE", "Custodian Safe 2-of-3 sign-off");
  await relayApprovalBundle(ap1, {
    guardianSigner: eoaG, sender: relayer, gateway: GW, chainId, expectFingerprint: g1Fp, mode: "sig", now: chainNowMs,
  });
  await relayApprovalBundle(ap2, {
    guardian: SG, safeOwnerSigners: [o1, o2], sender: relayer, gateway: GW, chainId, expectFingerprint: g2Fp, mode: "erc1271", now: chainNowMs,
  });
  await warp(3601);
  chainNowMs = (await now()) * 1000;
  await (await gw.connect(relayer).executeApproved(ftRes.intentId)).wait();

  // 3. Release proposal + PQ Veto: UNFREEZE_ADDRESS on bob vetoed by EOA guardian
  const unfreezeRes = desk.callTool("erc3643_unfreeze_address", {
    token: TK, from: BOB, reason: "Automated retry unfreeze request",
  });
  await relayBundle(JSON.parse(readFileSync(unfreezeRes.bundlePath, "utf8")), {
    operatorSigner: opKey, sender: relayer, gateway: GW, chainId, expectFingerprint: opFp, now: chainNowMs,
  });
  const vetoBundle = writeAp("g1-veto.approval.json", g1Fl, eoaG.address, unfreezeRes.intentId, "VETO", "OFAC case 7701 still under legal hold");
  await relayApprovalBundle(vetoBundle, {
    guardianSigner: eoaG, gateway: GW, chainId, expectFingerprint: g1Fp, mode: "direct", now: chainNowMs,
  });

  // 4. Safety kill-switch: suspend operator
  await (await gw.connect(eoaG).suspendOperator(opKey.address)).wait();

  // Cross-check zero-dep decodeGatewayLog against ethers Interface.parseLog on ALL live Ganache logs for GW
  const rawGanacheLogs = await provider.send("eth_getLogs", [{ address: GW, fromBlock: "0x0", toBlock: "latest" }]);
  let decodeMatches = 0;
  let decodeMismatches = 0;
  for (const l of rawGanacheLogs) {
    const ethersParsed = gw.interface.parseLog(l);
    const kfDecoded = decodeGatewayLog(l);
    if (!kfDecoded || kfDecoded.event !== ethersParsed.name) { decodeMismatches++; continue; }
    let okArgs = true;
    for (let i = 0; i < ethersParsed.fragment.inputs.length; i++) {
      const inp = ethersParsed.fragment.inputs[i];
      const evVal = ethersParsed.args[i];
      const kfVal = kfDecoded.args[inp.name];
      const wantStr = typeof evVal === "bigint" ? evVal.toString() : String(evVal).toLowerCase();
      const gotStr = String(kfVal).toLowerCase();
      if (wantStr !== gotStr) okArgs = false;
    }
    if (okArgs) decodeMatches++; else decodeMismatches++;
  }
  check(decodeMatches >= 15 && decodeMismatches === 0,
    `zero-dep decodeGatewayLog matches ethers Interface.parseLog on all ${decodeMatches} live Ganache logs`);

  // Index live Ganache RPC -> JSONL store + mock zgres HTTP server
  const zNotes = [];
  const zSrv = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const data = JSON.parse(body || "{}");
      if (req.url === "/v1/memories/ingest") {
        const id = `11111111-1111-4111-8111-${String(zNotes.length + 1).padStart(12, "0")}`;
        zNotes.push({ id, ...data });
        res.writeHead(201, { "content-type": "application/json" });
        res.end(JSON.stringify({ note_id: id, action_taken: "inserted" }));
        return;
      }
      if (req.url === "/v1/memories/recall") {
        const hit = zNotes.find((n) => n.content.includes("OFAC case 7701") && n.content.includes(BOB));
        res.writeHead(200, { "content-type": "text/event-stream; charset=utf-8" });
        res.write(`event: delta\ndata: ${JSON.stringify({ token: `Frozen via ${hit?.source_uri}: Sanctions screening hit (OFAC case 7701).` })}\n\n`);
        res.write(`event: complete\ndata: ${JSON.stringify({ citation_ids: hit ? [hit.id] : [], context_note_ids: hit ? [hit.id] : [], finish_reason: "stop" })}\n\n`);
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });
  await new Promise((r) => zSrv.listen(0, "127.0.0.1", r));
  try {
    const zSink = createZgresSink({ baseUrl: `http://127.0.0.1:${zSrv.address().port}`, apiKey: "zg_evm_test" });
    const res = await indexGatewayEvents({
      rpc: provider, gateway: GW, docs: [outboxDir, approvalsDir], storePath, sink: zSink,
    });
    check(res.indexed === decodeMatches && res.sinkIngested === decodeMatches && res.sinkErrors.length === 0 && res.diagnostics.length === 0,
      "indexGatewayEvents indexes live Ganache chain, verifies all PQ docs, and files into zgres");

    const records = loadAuditStore(storePath);
    const pqActionRecords = records.filter((r) => ["IntentProposed", "IntentApproved", "IntentVetoed", "AgentActionExecuted"].includes(r.event));
    check(pqActionRecords.length === 7 && pqActionRecords.every((r) => r.pqStatus === "verified"),
      "all 7 intent/approval/veto/execution on-chain events are cryptographically PQ-verified");

    // "Why was bob frozen?" query with citations
    const freezeReport = explainAudit(records, { question: `why was ${BOB} frozen?` });
    check(
      freezeReport.freezeState?.addressFrozen === true
      && freezeReport.cases.length === 2
      && freezeReport.summary.includes("Sanctions screening hit (OFAC case 7701)")
      && freezeReport.summary.includes("OFAC case 7701 still under legal hold")
      && freezeReport.citations.some((c) => c.txHash === freezeRelay.txHash.toLowerCase() && c.pqStatus === "verified"),
      'explainAudit("why was <bob> frozen?") cites verified freeze tx + vetoed unfreeze reason',
    );

    // Forced transfer query shows both EOA and Safe multisig PQ approvals
    const ftReport = explainAudit(records, { question: `why was ${BOB} forced transfer executed?` });
    check(
      ftReport.cases.length === 1
      && ftReport.cases[0].status === "executed"
      && ftReport.cases[0].approvals.length === 2
      && ftReport.summary.includes("Ops lead verified cure expiry")
      && ftReport.summary.includes("Custodian Safe 2-of-3 sign-off"),
      "explainAudit forced transfer timeline cites both EOA and Safe ERC-1271 PQ guardian approvals",
    );

    // Safety suspension query
    const suspReport = explainAudit(records, { question: `was ${opKey.address} suspended?` });
    check(suspReport.governanceEvents.some((e) => e.event === "OperatorSuspended"),
      "explainAudit surfaces OperatorSuspended kill-switch event with citation");

    // zgres recall check
    const zRecall = await zSink.recall(`Why was ${BOB} frozen?`);
    check(zRecall.answer.includes("OFAC case 7701") && zRecall.citationIds.length === 1 && zNotes.some((n) => n.initial_tags.includes(`from:${BOB}`)),
      "zgres sink ingested tagged notes and answers recall with citation");
  } finally {
    await new Promise((r) => zSrv.close(r));
  }
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
