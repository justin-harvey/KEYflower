// KEYflower Agent Wallet M2: KeyflowerSpendModule end to end
// (`cd contracts && npm run test:wallet`).
//
// Real ERC-4337 EntryPoint v0.7.0 (eth-infinitism, unmodified) + a real
// ERC-7579 smart account (OpenZeppelin Contracts 5.4 AccountERC7579 with an
// ECDSA owner) on an in-process Hardhat Network (EDR) chain: chainId 43113
// (Avalanche Fuji), Cancun EVM. Agent intents carry real ML-DSA-87
// `keyflower/agent-spend/v1` documents (pqAttestation), and every byte the chain
// sees (UserOp callData, digests, session config) is built by agent/wallet.mjs,
// so this suite is also the JS <-> Solidity cross-language check.
import { ethers } from "ethers";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { plant, identityFingerprint } from "../../keyflower.mjs";
import { fingerprintToBytes16 } from "../../agent/intent-core.mjs";
import * as W from "../../agent/wallet.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
process.chdir(ROOT); // hardhat.config.cjs lives here
process.env.HARDHAT_NETWORK = "hardhat";
process.env.HARDHAT_DISABLE_TELEMETRY_PROMPT = "true";
const hre = (await import("hardhat")).default;
// cacheTimeout -1: ethers v6 otherwise caches identical reads for 250 ms (stale balances / time on a fast local chain)
const provider = new ethers.BrowserProvider(hre.network.provider, undefined, { cacheTimeout: -1 });

let pass = 0, fail = 0;
const check = (cond, msg) => {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
};
const section = (t) => console.log(`\n${t}`);

const art = (name) => JSON.parse(readFileSync(join(ROOT, "out", "wallet", `${name}.json`), "utf8"));
async function deploy(name, args, signer) {
  const a = art(name);
  const c = await new ethers.ContractFactory(a.abi, a.bytecode, signer).deploy(...args);
  await c.waitForDeployment();
  return c;
}

const CHAIN_ID = 43113n;
const E = (x) => ethers.parseEther(String(x));
const USD = (x) => BigInt(Math.round(x * 1e6));
const now = async () => BigInt((await provider.getBlock("latest")).timestamp);
async function setTime(ts) {
  await provider.send("evm_setNextBlockTimestamp", [Number(ts)]);
  await provider.send("evm_mine", []);
}
const bit = (code) => 1n << BigInt(W.SPEND_VIOLATIONS.find((v) => v.code === code).bit);

// ----------------------------------------------------------------- deploy
const signers = await Promise.all([0, 1, 2, 3, 4].map((i) => provider.getSigner(i)));
const [deployer, bundler, relayer, outsider] = signers;
const ownerA = ethers.Wallet.createRandom();
const ownerB = ethers.Wallet.createRandom();
const agent1 = ethers.Wallet.createRandom();
const agent2 = ethers.Wallet.createRandom();
const P = [1, 2, 3, 4].map(() => ethers.Wallet.createRandom().address); // payees P[0], P[1] allowlisted

const ep = await deploy("EntryPoint", [], deployer);
const mod = await deploy("KeyflowerSpendModule", [], deployer);
const acctA = await deploy("TestERC7579Account", [ep.target, ownerA.address], deployer);
const acctB = await deploy("TestERC7579Account", [ep.target, ownerB.address], deployer);
const usd = await deploy("MockStablecoin", [], deployer);
const usd2 = await deploy("MockStablecoin", [], deployer);
const merchant = await deploy("MockMerchant", [], deployer);
const evil = await deploy("ReentrantPayee", [], deployer);
const M = mod.target.toLowerCase();
const A = acctA.target.toLowerCase();
const B = acctB.target.toLowerCase();
const OWNER = { [A]: ownerA, [B]: ownerB };
const ACCT = { [A]: acctA, [B]: acctB };
for (const a of [A, B]) {
  await (await deployer.sendTransaction({ to: a, value: E(100) })).wait();
  await (await usd.mint(a, USD(10_000))).wait();
  await (await usd2.mint(a, USD(10_000))).wait();
}
const BUY = merchant.interface.getFunction("buy").selector;

// ---------------------------------------------------------- error decoding
const IFACES = [mod.interface, ep.interface, acctA.interface, usd.interface];
function decode(data) {
  if (typeof data !== "string" || data.length < 10) return null;
  for (const i of IFACES) {
    try { const e = i.parseError(data); if (e) return e; } catch {}
  }
  if (data.startsWith("0x08c379a0")) return { name: "Error", args: ethers.AbiCoder.defaultAbiCoder().decode(["string"], `0x${data.slice(10)}`) };
  return null;
}
// Flatten nested reverts: FailedOpWithRevert(i, "AA23 reverted", inner) -> [FailedOpWithRevert, inner...]
function chainOf(data) {
  const out = [];
  let d = data;
  while (d) {
    const e = decode(d);
    if (!e) break;
    out.push({ name: e.name, args: e.args });
    d = e.name === "FailedOpWithRevert" ? e.args[2] : null;
  }
  return out;
}
const revertDataOf = (e) => e?.data ?? e?.info?.error?.data ?? e?.error?.data ?? e?.revert?.data ?? null;
async function rejects(fn, want, msg) {
  try {
    await fn();
    check(false, `${msg} (did not revert)`);
    return null;
  } catch (e) {
    const chain = e.chain ?? chainOf(revertDataOf(e));
    const text = chain.map((c) => (c.name === "FailedOp" || c.name === "FailedOpWithRevert" ? `${c.name}:${c.args[1]}` : c.name)).join(" > ");
    const ok = typeof want === "function" ? want(chain, text) : text.includes(want);
    check(ok, `${msg}${ok ? "" : ` (got: ${text || e.shortMessage || e.message})`}`);
    return chain;
  }
}
const refusedWith = (code) => (chain) => chain.some((c) => c.name === "SpendRefused" && (BigInt(c.args[0]) & bit(code)) !== 0n);

// -------------------------------------------------------------- receipts
const LOG_IFACES = [mod.interface, ep.interface, usd.interface, merchant.interface];
function logsOf(rcpt) {
  const out = [];
  for (const l of rcpt.logs) {
    for (const i of LOG_IFACES) {
      try { const p = i.parseLog(l); if (p) { out.push({ address: l.address.toLowerCase(), name: p.name, args: p.args }); break; } } catch {}
    }
  }
  return out;
}
const ledger = []; // M1 spent ledger { asset, amount, at } rebuilt from on-chain events
async function record(rcpt) {
  const at = (await provider.getBlock(rcpt.blockNumber)).timestamp;
  const logs = logsOf(rcpt);
  for (const l of logs) {
    if (l.address === M && (l.name === "SpendExecuted" || l.name === "ProposalExecuted") && l.args.account.toLowerCase() === A
      && l.args.agent.toLowerCase() === agent1.address.toLowerCase() && l.args.amount !== 0n) {
      ledger.push({ asset: l.args.asset.toLowerCase(), amount: l.args.amount.toString(), at: String(at) });
    }
  }
  return logs;
}

// ------------------------------------------------------------- UserOps
const u128pair = (hi, lo) => ethers.toBeHex((BigInt(hi) << 128n) | BigInt(lo), 32);
const MODULE_NONCE_KEY = BigInt(M) << 32n; // OZ AccountERC7579: validator = top 20 bytes of the nonce
async function makeOp(sender, callData, nonceKey, gas = {}) {
  return {
    sender,
    nonce: await ep.getNonce(sender, nonceKey),
    initCode: "0x",
    callData,
    accountGasLimits: u128pair(gas.vgl ?? 1_500_000, gas.cgl ?? 1_500_000),
    preVerificationGas: gas.pvg ?? 60_000n,
    gasFees: u128pair(gas.prio ?? 1_000_000_000n, gas.maxFee ?? 3_000_000_000n),
    paymasterAndData: "0x",
    signature: "0x",
  };
}
async function handleOps(ops) {
  const rcpt = await (await ep.connect(bundler).handleOps(ops, await bundler.getAddress())).wait();
  return { rcpt, logs: await record(rcpt) };
}
// UserOperationEvent.success + decoded UserOperationRevertReason for the op.
function opOutcome(logs, sender) {
  const ev = logs.find((l) => l.name === "UserOperationEvent" && l.args.sender.toLowerCase() === sender);
  const rr = logs.find((l) => l.name === "UserOperationRevertReason" && l.args.sender.toLowerCase() === sender);
  return { success: ev?.args.success === true, chain: rr ? chainOf(rr.args.revertReason) : [] };
}

// Owner: a native-signed UserOp (nonce key 0 = no validator module = owner ECDSA).
async function ownerCall(account, callData) {
  const op = await makeOp(account, callData, 0n);
  op.signature = OWNER[account].signingKey.sign(await ep.getUserOpHash(op)).serialized;
  const { rcpt, logs } = await handleOps([op]);
  const o = opOutcome(logs, account);
  if (!o.success) {
    const err = new Error(`owner op failed: ${o.chain.map((c) => c.name).join(" > ")}`);
    err.chain = o.chain;
    throw err;
  }
  return { rcpt, logs };
}
const exec1 = (target, value, data) => acctA.interface.encodeFunctionData("execute", [ethers.ZeroHash, ethers.solidityPacked(["address", "uint256", "bytes"], [target, value, data])]);
const ownerExec = (account, target, value, data) => ownerCall(account, exec1(target, value, data));
const ownerModule = (account, fn, args) => ownerExec(account, M, 0, mod.interface.encodeFunctionData(fn, args));

// ------------------------------------------------------- agent intents
const flower1 = plant({ label: "wallet-m2-agent-1" });
const flower2 = plant({ label: "wallet-m2-agent-2" });
const FP1 = fingerprintToBytes16(identityFingerprint(flower1));
const FP2 = fingerprintToBytes16(identityFingerprint(flower2));
const FLOWER = { [agent1.address.toLowerCase()]: flower1, [agent2.address.toLowerCase()]: flower2 };

function fieldsOf({ account = A, agent = agent1, action = "PAY", asset, to, amount, data, nonce, deadline }) {
  return { chainId: CHAIN_ID.toString(), module: M, account, agent: agent.address, action, asset, to, amount: String(amount), data, nonce: String(nonce), deadline: String(deadline) };
}
// The agent's ML-DSA-87 spend document; returns its keccak commitment (pqAttestation).
function pqSign(fields, reason = "pay the invoice the owner asked for") {
  return W.signSpendIntent(FLOWER[fields.agent.toLowerCase()], fields, { reason });
}
function tupleOf(fields, att) {
  const it = W.normalizeSpendFields(fields);
  return {
    account: it.account, agent: it.agent, action: W.spendActionByName(it.action).id, asset: it.asset, to: it.to,
    amount: it.amount, selector: it.selector, dataHash: it.dataHash, pqAttestation: att, nonce: it.nonce, deadline: it.deadline,
  };
}
const dataOf = (fields) => W.normalizeSpendFields(fields).data;
const nonceOf = async (account, agent) => (await mod.getSession(account, agent.address)).nonce;

async function agentOp(fields, signer, { att, gas, paymasterAndData } = {}) {
  const pq = att ? null : pqSign(fields);
  const pqAttestation = att ?? pq.pqAttestation;
  const op = await makeOp(fields.account, W.encodeSpendUserOpCallData(fields, pqAttestation), MODULE_NONCE_KEY, gas);
  if (paymasterAndData) op.paymasterAndData = paymasterAndData;
  const userOpHash = await ep.getUserOpHash(op);
  const id = W.spendDigest(fields, pqAttestation);
  op.signature = signer.signingKey.sign(W.spendUserOpDigest({ chainId: CHAIN_ID, module: M }, id, userOpHash)).serialized;
  return { op, id, userOpHash, pqAttestation, doc: pq?.doc };
}
async function relayerSpend(fields, signer, { att, from = relayer } = {}) {
  const pqAttestation = att ?? pqSign(fields).pqAttestation;
  const id = W.spendDigest(fields, pqAttestation);
  const sig = signer.signingKey.sign(id).serialized;
  const rcpt = await (await from.sendTransaction({ to: M, data: W.encodeExecuteSpendCalldata(fields, pqAttestation, sig) })).wait();
  return { rcpt, logs: await record(rcpt), id, pqAttestation, sig };
}
const bal = (a) => provider.getBalance(a);

// Fixed clock: start at a day boundary + 1000 s so every window is predictable.
const T0 = ((await now()) / 86400n + 2n) * 86400n + 1000n;
await setTime(T0);

// ===========================================================================
section("1. Install: real EntryPoint v0.7 + OZ ERC-7579 account + KeyflowerSpendModule");
{
  check((await mod.isModuleType(1)) && (await mod.isModuleType(2)) && !(await mod.isModuleType(3)), "module is an ERC-7579 validator (1) + executor (2), nothing else");
  for (const a of [A, B]) {
    await ownerCall(a, acctA.interface.encodeFunctionData("installModule", [1, M, "0x"]));
    await ownerCall(a, acctA.interface.encodeFunctionData("installModule", [2, M, "0x"]));
  }
  check(await acctA.isModuleInstalled(1, M, "0x") && await acctA.isModuleInstalled(2, M, "0x"), "account A installed the module as validator + executor through an owner UserOp");
  check(await mod.isInitialized(A) && await mod.isInitialized(B), "module initialized for accounts A and B (one singleton, many accounts)");
  check((await acctA.accountId()).includes("openzeppelin"), `account is OpenZeppelin AccountERC7579 (${await acctA.accountId()})`);
  check((await acctA.entryPoint()).toLowerCase() === ep.target.toLowerCase(), "account trusts the local EntryPoint v0.7 instance");
  const code = await provider.getCode(M);
  check((code.length - 2) / 2 <= 24576, `module runtime ${(code.length - 2) / 2} bytes is within EIP-170`);
}

// ===========================================================================
section("2. Cross-language: agent/wallet.mjs bytes == KeyflowerSpendModule");
const policyA1 = {
  kind: W.POLICY_KIND, chainId: CHAIN_ID.toString(), module: M, account: A, agent: agent1.address,
  expiresAt: String(T0 + 30n * 86400n), maxIntentTtlSeconds: 3600, gasAllowance: E(10).toString(),
  assets: [
    { asset: "native", perTx: E(1).toString(), perWindow: E(3).toString(), windowSeconds: 3600, label: "AVAX" },
    { asset: usd.target, perTx: USD(100).toString(), perWindow: USD(250).toString(), windowSeconds: 86400, label: "tUSD" },
  ],
  payees: [P[0], P[1], evil.target],
  calls: [{ target: merchant.target, selector: BUY, maxValue: E(0.5).toString(), label: "merchant.buy" }],
};
{
  check(await mod.SPEND_TYPEHASH() === W.SPEND_TYPEHASH, "SPEND_TYPEHASH matches");
  check(await mod.USEROP_TYPEHASH() === W.SPEND_USEROP_TYPEHASH, "USEROP_TYPEHASH (SpendUserOperation) matches");
  check(await mod.APPROVAL_TYPEHASH() === W.SPEND_APPROVAL_TYPEHASH, "APPROVAL_TYPEHASH (SpendApproval) matches");
  check(await mod.DOMAIN_SEPARATOR() === W.spendDomainSeparator({ chainId: CHAIN_ID, module: M }), "EIP-712 domain separator matches (KEYflower Spend Module / 1 / 43113 / module)");
  const eip5267 = await mod.eip712Domain();
  check(eip5267.name === W.MODULE_NAME && eip5267.version === W.MODULE_VERSION && eip5267.chainId === CHAIN_ID, "ERC-5267 eip712Domain() reports the M1 name / version / chain");

  const deadline = T0 + 600n;
  const samples = [
    fieldsOf({ action: "PAY", to: P[0], amount: E(0.25), nonce: 0, deadline }),
    fieldsOf({ action: "TRANSFER", asset: usd.target, to: P[1], amount: USD(40), nonce: 7, deadline }),
    fieldsOf({ action: "CALL", to: merchant.target, amount: E(0.1), data: merchant.interface.encodeFunctionData("buy", [42, "0xdeadbeef"]), nonce: 9, deadline }),
  ];
  for (const f of samples) {
    const att = ethers.hexlify(ethers.randomBytes(32));
    const t = tupleOf(f, att);
    const id = W.spendDigest(f, att);
    check(await mod.hashSpendIntent(t) === id, `${f.action}: on-chain intent id == spendDigest`);
    const ethersCd = acctA.interface.encodeFunctionData("execute", [ethers.ZeroHash, ethers.solidityPacked(["address", "uint256", "bytes"], [M, 0, mod.interface.encodeFunctionData("executeUserOpSpend", [t, dataOf(f)])])]);
    check(W.encodeSpendUserOpCallData(f, att) === ethersCd, `${f.action}: UserOp callData == ethers ABI encoding`);
    const sig = agent1.signingKey.sign(id).serialized;
    check(W.encodeExecuteSpendCalldata(f, att, sig) === mod.interface.encodeFunctionData("executeSpend", [t, dataOf(f), sig]), `${f.action}: relayer executeSpend calldata == ethers ABI encoding`);
    const uoh = ethers.hexlify(ethers.randomBytes(32));
    check(await mod.hashUserOpSpend(id, uoh) === W.spendUserOpDigest({ chainId: CHAIN_ID, module: M }, id, uoh), `${f.action}: SpendUserOperation digest matches`);
    check(await mod.hashApproval(A, id) === W.spendApprovalDigest({ chainId: CHAIN_ID, module: M, account: A }, id), `${f.action}: SpendApproval digest matches`);
  }
  let codesOk = true;
  for (const v of W.SPEND_VIOLATIONS.filter((x) => x.onChain)) {
    if ((await mod[`V_${v.code}`]()) !== 1n << BigInt(v.bit)) codesOk = false;
  }
  check(codesOk, `all ${W.SPEND_VIOLATIONS.filter((x) => x.onChain).length} on-chain verdict bits match SPEND_VIOLATIONS order`);
  check(await mod.APPROVABLE_MASK() === W.APPROVABLE_VIOLATION_MASK, "APPROVABLE_MASK == M1 approvable codes (CALL_VALUE_OVER_MAX, PAYEE_NOT_ALLOWED, OVER_PER_TX, OVER_WINDOW)");
  check(await mod.MAX_CALL_DATA_BYTES() === BigInt(W.MAX_CALL_DATA_BYTES) && await mod.MAX_INTENT_TTL_SECONDS() === BigInt(W.MAX_INTENT_TTL_SECONDS)
    && await mod.MIN_WINDOW_SECONDS() === BigInt(W.MIN_WINDOW_SECONDS) && await mod.MAX_WINDOW_SECONDS() === BigInt(W.MAX_WINDOW_SECONDS)
    && await mod.MAX_POLICY_ASSETS() === BigInt(W.MAX_POLICY_ASSETS) && await mod.MAX_POLICY_PAYEES() === BigInt(W.MAX_POLICY_PAYEES)
    && await mod.MAX_POLICY_CALLS() === BigInt(W.MAX_POLICY_CALLS), "limits (calldata, TTL, window, list sizes) match M1");

  // Register agent1 on A from the M1 policy, byte for byte.
  const { agent, config } = W.spendSessionConfig(policyA1, { pqFingerprint: FP1 });
  const { logs } = await ownerModule(A, "setSession", [agent, config]);
  const ev = logs.find((l) => l.name === "SessionSet");
  check(ev && ev.args.pqFingerprint === FP1 && ev.args.policyHash === W.spendPolicyHash(policyA1), "setSession from spendSessionConfig: SessionSet binds the ML-DSA-87 fingerprint + spendPolicyHash");
  const s = await mod.getSession(A, agent1.address);
  check(s.active && s.expiresAt === T0 + 30n * 86400n && s.maxIntentTtl === 3600n && s.nonce === 0n, "session stored: active, expiry, TTL, nonce 0");
  const b = await mod.getBudget(A, agent1.address, ethers.ZeroAddress);
  check(b.perTx === E(1) && b.perWindow === E(3) && b.windowSeconds === 3600n && b.spentThisWindow === 0n, "native budget stored (1 / 3 per hour)");
  check(await mod.isPayeeAllowed(A, agent1.address, P[0]) && !(await mod.isPayeeAllowed(A, agent1.address, P[2])), "payee allowlist stored");
  const cr = await mod.getCallRule(A, agent1.address, merchant.target, BUY);
  check(cr.allowed && cr.maxValue === E(0.5), "call allowlist stored (merchant.buy, max 0.5)");

  // agent1 on B (different owner, tighter budget) and agent2 on A.
  const polB = { ...policyA1, account: B, assets: [{ asset: "native", perTx: E(0.2).toString(), perWindow: E(0.4).toString(), windowSeconds: 3600 }], payees: [P[0]], calls: [] };
  const sB = W.spendSessionConfig(polB, { pqFingerprint: FP1 });
  await ownerModule(B, "setSession", [sB.agent, sB.config]);
  const polA2 = { ...policyA1, agent: agent2.address, assets: [{ asset: "native", perTx: E(0.3).toString(), perWindow: E(0.6).toString(), windowSeconds: 3600 }], payees: [P[1]], calls: [] };
  const sA2 = W.spendSessionConfig(polA2, { pqFingerprint: FP2 });
  await ownerModule(A, "setSession", [sA2.agent, sA2.config]);
  check((await mod.getSession(B, agent1.address)).active && (await mod.getSession(A, agent2.address)).active, "agent1@B and agent2@A sessions registered");
}

// ===========================================================================
section("3. On-chain verdicts == M1 evaluateSpend (cross-language policy check)");
async function sameVerdict(label, fields, expectDecision) {
  const att = pqSign(fields).pqAttestation;
  const t = await now();
  const js = W.evaluateSpend(fields, policyA1, { reason: "x", spent: ledger, expectNonce: (await nonceOf(A, agent1)).toString(), now: Number(t) * 1000 });
  const onchain = await mod.previewSpend(tupleOf(fields, att), dataOf(fields));
  const jsMask = W.violationMask(js, { onChainOnly: true });
  const onDecision = onchain === 0n ? "allow" : (onchain & ~W.APPROVABLE_VIOLATION_MASK) === 0n ? "needs-approval" : "refuse";
  check(onchain === jsMask && js.decision === onDecision && onDecision === expectDecision,
    `${label}: ${onDecision} [${W.violationsFromMask(onchain).join(", ") || "-"}]${onchain === jsMask ? "" : ` (JS: ${W.violationsFromMask(jsMask).join(", ")})`}`);
}
{
  const t = await now();
  const n = await nonceOf(A, agent1);
  const d = t + 600n;
  await sameVerdict("PAY 0.5 to allowlisted payee", fieldsOf({ to: P[0], amount: E(0.5), nonce: n, deadline: d }), "allow");
  await sameVerdict("PAY 2 (over per-tx 1)", fieldsOf({ to: P[0], amount: E(2), nonce: n, deadline: d }), "needs-approval");
  await sameVerdict("PAY 4 (over per-tx and window)", fieldsOf({ to: P[0], amount: E(4), nonce: n, deadline: d }), "needs-approval");
  await sameVerdict("PAY to a new payee", fieldsOf({ to: P[2], amount: E(0.1), nonce: n, deadline: d }), "needs-approval");
  await sameVerdict("TRANSFER 50 tUSD", fieldsOf({ action: "TRANSFER", asset: usd.target, to: P[1], amount: USD(50), nonce: n, deadline: d }), "allow");
  await sameVerdict("TRANSFER an unbudgeted token", fieldsOf({ action: "TRANSFER", asset: usd2.target, to: P[1], amount: USD(1), nonce: n, deadline: d }), "refuse");
  await sameVerdict("CALL merchant.buy with 0.1", fieldsOf({ action: "CALL", to: merchant.target, amount: E(0.1), data: merchant.interface.encodeFunctionData("buy", [1, "0x"]), nonce: n, deadline: d }), "allow");
  await sameVerdict("CALL merchant.buy with 0.8 (over call max)", fieldsOf({ action: "CALL", to: merchant.target, amount: E(0.8), data: merchant.interface.encodeFunctionData("buy", [1, "0x"]), nonce: n, deadline: d }), "needs-approval");
  await sameVerdict("CALL a non-allowlisted selector", fieldsOf({ action: "CALL", to: merchant.target, amount: 0, data: "0x12345678", nonce: n, deadline: d }), "refuse");
  await sameVerdict("deadline beyond the 1h TTL", fieldsOf({ to: P[0], amount: E(0.1), nonce: n, deadline: t + 7200n }), "refuse");
  await sameVerdict("deadline already passed", fieldsOf({ to: P[0], amount: E(0.1), nonce: n, deadline: t - 10n }), "refuse");
  await sameVerdict("wrong nonce", fieldsOf({ to: P[0], amount: E(0.1), nonce: n + 5n, deadline: d }), "refuse");
  await sameVerdict("new payee + over per-tx + wrong nonce", fieldsOf({ to: P[3], amount: E(1.5), nonce: n + 1n, deadline: d }), "refuse");
}

// ===========================================================================
section("4. In-limit agent UserOps execute immediately (PAY / TRANSFER / CALL)");
{
  const t = await now();
  const f1 = fieldsOf({ to: P[0], amount: E(0.5), nonce: await nonceOf(A, agent1), deadline: t + 600n });
  const before = await bal(P[0]);
  const u = await agentOp(f1, agent1);
  // Relayer-side PQ gate (M3 will do this before forwarding): doc verifies, binds the same intent, fingerprint == session's.
  const v = W.verifySpendIntent(u.doc, { expectModule: M, expectAccount: A, expectAgent: agent1.address, expectChainId: CHAIN_ID.toString() });
  check(v.pqAttestation === u.pqAttestation && fingerprintToBytes16(v.fingerprint) === (await mod.getSession(A, agent1.address)).pqFingerprint,
    "relayer PQ gate: ML-DSA-87 doc verifies and its fingerprint is the session's bound fingerprint");
  const { logs } = await handleOps([u.op]);
  const o = opOutcome(logs, A);
  const ex = logs.find((l) => l.name === "SpendExecuted");
  check(o.success && (await bal(P[0])) - before === E(0.5), "PAY 0.5 AVAX: UserOp succeeded and the payee received it");
  check(ex && ex.args.intentId === u.id && ex.args.pqAttestation === u.pqAttestation && ex.args.pqFingerprint === FP1 && ex.args.nonce === 0n,
    "SpendExecuted carries intent id, pqAttestation, PQ fingerprint, nonce");
  check(await nonceOf(A, agent1) === 1n, "agent nonce advanced to 1");
  check((await mod.getBudget(A, agent1.address, ethers.ZeroAddress)).spentThisWindow === E(0.5), "native window spend = 0.5");

  const f2 = fieldsOf({ action: "TRANSFER", asset: usd.target, to: P[1], amount: USD(80), nonce: 1, deadline: t + 600n });
  const usdBefore = await usd.balanceOf(P[1]);
  const r2 = await handleOps([(await agentOp(f2, agent1)).op]);
  check(opOutcome(r2.logs, A).success && (await usd.balanceOf(P[1])) - usdBefore === USD(80), "TRANSFER 80 tUSD via account.executeFromExecutor(transfer)");

  const memo = ethers.hexlify(ethers.toUtf8Bytes("order #42"));
  const f3 = fieldsOf({ action: "CALL", to: merchant.target, amount: E(0.2), data: merchant.interface.encodeFunctionData("buy", [42, memo]), nonce: 2, deadline: t + 600n });
  const r3 = await handleOps([(await agentOp(f3, agent1)).op]);
  const bought = r3.logs.find((l) => l.name === "Bought");
  check(opOutcome(r3.logs, A).success && bought && bought.args.buyer.toLowerCase() === A && bought.args.value === E(0.2) && bought.args.memo === memo,
    "CALL merchant.buy(42, memo) with 0.2 AVAX: the account is the buyer");
  check((await mod.getBudget(A, agent1.address, ethers.ZeroAddress)).spentThisWindow === E(0.7), "CALL value is charged to the native budget (0.7)");
}

// ===========================================================================
section("5. Relayer path: anyone submits an agent-signed intent");
{
  const t = await now();
  const f = fieldsOf({ to: P[1], amount: E(0.3), nonce: await nonceOf(A, agent1), deadline: t + 600n });
  const before = await bal(P[1]);
  const r = await relayerSpend(f, agent1, { from: outsider });
  check(r.rcpt.status === 1 && (await bal(P[1])) - before === E(0.3), "an unrelated EOA relays a signed PAY; the account pays, the relayer pays gas");
  check(r.logs.some((l) => l.name === "SpendExecuted" && l.args.intentId === r.id), "SpendExecuted emitted for the relayed intent");
  await rejects(() => relayerSpend(f, agent1, { att: r.pqAttestation }), refusedWith("NONCE_MISMATCH"), "replaying the same relayed intent: NONCE_MISMATCH");
}

// ===========================================================================
section("6. Budget exhaustion: window cap, over-limit proposals, next window resets");
{
  // spent this hour: 0.5 + 0.2 + 0.3 = 1.0 of 3.0
  let t = await now();
  for (const amt of [1, 1]) {
    const f = fieldsOf({ to: P[0], amount: E(amt), nonce: await nonceOf(A, agent1), deadline: t + 600n });
    await handleOps([(await agentOp(f, agent1)).op]);
  }
  check((await mod.getBudget(A, agent1.address, ethers.ZeroAddress)).spentThisWindow === E(3), "window spend reached the 3 AVAX cap exactly");
  // Proposals get a long deadline (within the 1h TTL) so they outlive the hour change below.
  const f = fieldsOf({ to: P[0], amount: E(0.01), nonce: await nonceOf(A, agent1), deadline: t + 3500n });
  await sameVerdict("PAY 0.01 after the window cap", f, "needs-approval");
  const before = await bal(P[0]);
  const u = await agentOp(f, agent1);
  const { logs } = await handleOps([u.op]);
  const prop = logs.find((l) => l.name === "SpendProposed");
  check(opOutcome(logs, A).success && prop && (prop.args.violations & bit("OVER_WINDOW")) !== 0n && (await bal(P[0])) === before,
    "over the window cap: no funds move, a SpendProposed(OVER_WINDOW) is written instead");
  const p = await mod.getProposal(A, u.id);
  check(p.status === 1n && p.agent.toLowerCase() === agent1.address.toLowerCase() && p.amount === E(0.01), "proposal stored as Pending with the intent's payload");
  check(await nonceOf(A, agent1) === BigInt(f.nonce) + 1n, "a proposal consumes the agent nonce (the agent moves on)");
  globalThis.windowProposal = { id: u.id, fields: f };

  // tUSD: 80 spent today of 250; a 100 cap per tx.
  const ft = fieldsOf({ action: "TRANSFER", asset: usd.target, to: P[1], amount: USD(150), nonce: await nonceOf(A, agent1), deadline: t + 3500n });
  const rt = await relayerSpend(ft, agent1);
  const pt = rt.logs.find((l) => l.name === "SpendProposed");
  check(pt && (pt.args.violations & bit("OVER_PER_TX")) !== 0n && (pt.args.violations & bit("OVER_WINDOW")) === 0n, "TRANSFER 150 tUSD (per-tx 100): proposal with OVER_PER_TX only");
  globalThis.perTxProposal = { id: rt.id, fields: ft };

  // Next hour: the native window resets (fixed, aligned windows).
  t = await now();
  await setTime((t / 3600n + 1n) * 3600n + 5n);
  check((await mod.getBudget(A, agent1.address, ethers.ZeroAddress)).spentThisWindow === 0n, "next aligned hour: native window spend reads 0");
  const fn = fieldsOf({ to: P[0], amount: E(1), nonce: await nonceOf(A, agent1), deadline: (await now()) + 600n });
  await sameVerdict("PAY 1 in the next window", fn, "allow");
  const before2 = await bal(P[0]);
  await handleOps([(await agentOp(fn, agent1)).op]);
  check((await bal(P[0])) - before2 === E(1), "in-limit spending resumes in the new window");
  check((await mod.getBudget(A, agent1.address, usd.target)).spentThisWindow === USD(80), "the daily tUSD window was not reset by the hour change");
}

// ===========================================================================
section("7. Owner approval of over-limit proposals (direct and ERC-1271), write-once");
{
  const wp = globalThis.windowProposal;
  await rejects(() => mod.connect(relayer).executeApproved(A, wp.id, "0x"), "ProposalNotApproved", "a pending proposal cannot execute before approval");
  await rejects(() => mod.connect(relayer).approveProposal(wp.id), "ProposalNotPending", "a stranger cannot approve (their own empty proposal slot)");
  const { logs } = await ownerModule(A, "approveProposal", [wp.id]);
  check(logs.some((l) => l.name === "ProposalApproved" && l.args.intentId === wp.id && l.args.bySignature === false), "owner approves directly (UserOp from the account)");
  const before = await bal(P[0]);
  const r = await (await mod.connect(outsider).executeApproved(A, wp.id, "0x")).wait();
  await record(r);
  check((await bal(P[0])) - before === E(0.01) && (await mod.getProposal(A, wp.id)).status === 4n, "anyone executes the approved proposal; status Executed");
  await rejects(() => mod.connect(outsider).executeApproved(A, wp.id, "0x"), "ProposalNotApproved", "an executed proposal cannot execute again");
  await rejects(() => ownerModule(A, "approveProposal", [wp.id]), "ProposalNotPending", "an executed proposal cannot be re-approved (write-once lifecycle)");

  const pt = globalThis.perTxProposal;
  const agentSig = agent1.signingKey.sign(W.spendApprovalDigest({ chainId: CHAIN_ID, module: M, account: A }, pt.id)).serialized;
  await rejects(() => mod.connect(relayer).approveProposalBySig(A, pt.id, agentSig), "BadOwnerSignature", "the agent cannot approve its own proposal by signature");
  const wrongAcct = ownerA.signingKey.sign(W.spendApprovalDigest({ chainId: CHAIN_ID, module: M, account: B }, pt.id)).serialized;
  await rejects(() => mod.connect(relayer).approveProposalBySig(A, pt.id, wrongAcct), "BadOwnerSignature", "an owner signature bound to another account is rejected");
  const ownerSig = ownerA.signingKey.sign(W.spendApprovalDigest({ chainId: CHAIN_ID, module: M, account: A }, pt.id)).serialized;
  const ra = await (await mod.connect(relayer).approveProposalBySig(A, pt.id, ownerSig)).wait();
  check(logsOf(ra).some((l) => l.name === "ProposalApproved" && l.args.bySignature === true), "owner approval by EIP-712 signature, checked through the account's ERC-1271");
  const usdBefore = await usd.balanceOf(P[1]);
  await record(await (await mod.connect(relayer).executeApproved(A, pt.id, "0x")).wait());
  check((await usd.balanceOf(P[1])) - usdBefore === USD(150), "approved 150 tUSD transfer executed");
  check((await mod.getBudget(A, agent1.address, usd.target)).spentThisWindow === USD(230), "approved spends still count against the window (80 + 150)");

  // Reject path, and approval of a proposal whose deadline passed.
  let t = await now();
  const fr = fieldsOf({ to: P[2], amount: E(0.1), nonce: await nonceOf(A, agent1), deadline: t + 120n });
  const rr = await relayerSpend(fr, agent1);
  check(rr.logs.some((l) => l.name === "SpendProposed" && (l.args.violations & bit("PAYEE_NOT_ALLOWED")) !== 0n), "PAY to a new payee: PAYEE_NOT_ALLOWED proposal");
  await ownerModule(A, "rejectProposal", [rr.id]);
  check((await mod.getProposal(A, rr.id)).status === 3n, "owner rejects it");
  await rejects(() => mod.connect(relayer).executeApproved(A, rr.id, "0x"), "ProposalNotApproved", "a rejected proposal never executes");
  const fe = fieldsOf({ to: P[2], amount: E(0.1), nonce: await nonceOf(A, agent1), deadline: (await now()) + 60n });
  const re = await relayerSpend(fe, agent1);
  await setTime((await now()) + 120n);
  await rejects(() => ownerModule(A, "approveProposal", [re.id]), "ProposalExpired", "approving after the intent deadline: ProposalExpired");
}

// ===========================================================================
section("7b. M4: owner decisions that cite a PQ approval (decideProposalWithPq / decideProposalBySig)");
{
  const ownerFlower = plant({ label: "wallet-m4-owner" });
  const propose = async (to = P[2], amount = E(0.05)) => {
    const f = fieldsOf({ to, amount, nonce: await nonceOf(A, agent1), deadline: (await now()) + 900n });
    const r = await relayerSpend(f, agent1);
    if (!r.logs.some((l) => l.name === "SpendProposed")) throw new Error("expected a proposal");
    return { id: r.id, fields: f };
  };
  const pqApproval = (id, decision) => W.signSpendApproval(ownerFlower, { chainId: CHAIN_ID, module: M, account: A, agent: agent1.address, intentId: id, decision, deadline: String(Number(T0) + 30 * 86400) }, { now: Date.now() });
  const where = { chainId: CHAIN_ID, module: M, account: A };
  check(await mod.DECISION_TYPEHASH() === W.SPEND_DECISION_TYPEHASH, "DECISION_TYPEHASH == agent/wallet.mjs SPEND_DECISION_TYPEHASH");

  const a = await propose();
  const pa = pqApproval(a.id, "APPROVE");
  check(await mod.hashDecision(A, a.id, true, pa.pqApprovalAttestation) === pa.digest && await mod.hashDecision(A, a.id, false, pa.pqApprovalAttestation) === W.spendDecisionDigest(where, a.id, false, pa.pqApprovalAttestation),
    "hashDecision (approve and deny) == the JS SpendDecision digest of a real ML-DSA-87 approval doc");
  const ownerSig = ownerA.signingKey.sign(pa.digest).serialized;
  await rejects(() => mod.connect(relayer).decideProposalBySig(A, a.id, true, pa.pqApprovalAttestation, agent1.signingKey.sign(pa.digest).serialized), "BadOwnerSignature", "the agent's key cannot decide its own proposal");
  await rejects(() => mod.connect(relayer).decideProposalBySig(A, a.id, true, `0x${"ac".repeat(32)}`, ownerSig), "BadOwnerSignature", "an owner signature over one PQ attestation cannot cite another");
  await rejects(() => mod.connect(relayer).decideProposalBySig(A, a.id, false, pa.pqApprovalAttestation, ownerSig), "BadOwnerSignature", "an APPROVE signature cannot be replayed as DENY");
  await rejects(() => mod.connect(relayer).decideProposalBySig(B, a.id, true, pa.pqApprovalAttestation, ownerSig), "BadOwnerSignature", "an owner signature for account A cannot decide on account B");
  const zeroSig = ownerA.signingKey.sign(await mod.hashDecision(A, a.id, true, ethers.ZeroHash)).serialized;
  await rejects(() => mod.connect(relayer).decideProposalBySig(A, a.id, true, ethers.ZeroHash, zeroSig), "PqApprovalAttestationMissing", "a decision citing no PQ approval (zero attestation) is refused, even when owner-signed");

  // Cross-language: the relayer sends the JS-encoded calldata as-is.
  const rcpt = await (await relayer.sendTransaction({ to: M, data: W.encodeDecideBySigCalldata(A, a.id, true, pa.pqApprovalAttestation, ownerSig) })).wait();
  const lg = logsOf(rcpt);
  const dec = lg.find((l) => l.name === "ProposalDecided");
  check(lg.some((l) => l.name === "ProposalApproved" && l.args.bySignature === true) && dec && dec.args.approve === true && dec.args.pqApprovalAttestation === pa.pqApprovalAttestation && dec.args.bySignature === true,
    "JS-encoded decideProposalBySig: ProposalApproved + ProposalDecided citing the PQ approval attestation");
  check((await mod.getProposal(A, a.id)).status === 2n, "proposal Approved");
  await rejects(() => mod.connect(relayer).decideProposalBySig(A, a.id, true, pa.pqApprovalAttestation, ownerSig), "ProposalNotPending", "the same decision replayed: ProposalNotPending");
  const before = await bal(P[2]);
  await record(await (await relayer.sendTransaction({ to: M, data: W.encodeExecuteApprovedCalldata(A, a.id) })).wait());
  check((await bal(P[2])) - before === E(0.05) && (await mod.getProposal(A, a.id)).status === 4n, "JS-encoded executeApproved: the payee is paid, proposal Executed");

  // DENY by signature: rejected for good.
  const d = await propose();
  const pd = pqApproval(d.id, "DENY");
  const rd = await (await mod.connect(relayer).decideProposalBySig(A, d.id, false, pd.pqApprovalAttestation, ownerA.signingKey.sign(pd.digest).serialized)).wait();
  const dd = logsOf(rd).find((l) => l.name === "ProposalDecided");
  check(logsOf(rd).some((l) => l.name === "ProposalRejected") && dd.args.approve === false && dd.args.pqApprovalAttestation === pd.pqApprovalAttestation && (await mod.getProposal(A, d.id)).status === 3n,
    "DENY by signature: ProposalRejected + ProposalDecided(approve=false, PQ attestation); status Rejected");
  await rejects(() => mod.connect(relayer).executeApproved(A, d.id, "0x"), "ProposalNotApproved", "a denied proposal never executes");
  const late = pqApproval(d.id, "APPROVE");
  await rejects(() => mod.connect(relayer).decideProposalBySig(A, d.id, true, late.pqApprovalAttestation, ownerA.signingKey.sign(late.digest).serialized), "ProposalNotPending", "approving after a denial: ProposalNotPending");

  // As the account itself (the owner's own transaction), with JS-encoded calldata.
  const o = await propose();
  const po = pqApproval(o.id, "APPROVE");
  await rejects(() => mod.connect(outsider).decideProposalWithPq(o.id, true, po.pqApprovalAttestation), "ProposalNotPending", "a stranger's decideProposalWithPq only reaches their own (empty) slot");
  const { logs } = await ownerExec(A, M, 0, po.directCalldata);
  check(logs.some((l) => l.name === "ProposalDecided" && l.args.bySignature === false && l.args.pqApprovalAttestation === po.pqApprovalAttestation) && (await mod.getProposal(A, o.id)).status === 2n,
    "decideProposalWithPq from the account (signSpendApproval's directCalldata): Approved, citing the PQ attestation");
  const pdo = pqApproval(o.id, "DENY");
  await ownerExec(A, M, 0, pdo.directCalldata);
  check((await mod.getProposal(A, o.id)).status === 3n, "the owner can still DENY an approved proposal before it executes");
  await rejects(() => ownerExec(A, M, 0, W.encodeDecideWithPqCalldata(o.id, true, po.pqApprovalAttestation)), "ProposalNotPending", "and it cannot be approved again afterwards");
}

// ===========================================================================
section("7c. F4: scoped decision co-signer (deny always, approve within an allowance, no account power)");
{
  const ownerFlower = plant({ label: "wallet-f4-owner" });
  const coSigner = ethers.Wallet.createRandom();
  const NATIVE = ethers.ZeroAddress;
  const where = { chainId: CHAIN_ID, module: M, account: A };
  const propose = async (amount) => {
    const f = fieldsOf({ to: P[2], amount, nonce: await nonceOf(A, agent1), deadline: (await now()) + 900n });
    const r = await relayerSpend(f, agent1);
    if (!r.logs.some((l) => l.name === "SpendProposed")) throw new Error("expected a proposal");
    return r.id;
  };
  const pq = (id, decision) => W.signSpendApproval(ownerFlower, { chainId: CHAIN_ID, module: M, account: A, agent: agent1.address, intentId: id, decision, deadline: String(Number(T0) + 30 * 86400) }, { now: Date.now() });
  const csSign = (key, id, approve, att, serial) => key.signingKey.sign(W.spendCoSignerDecisionDigest(where, id, approve, att, serial)).serialized;
  const decide = (id, approve, att, sig) => relayer.sendTransaction({ to: M, data: W.encodeDecideByCoSignerCalldata(A, id, approve, att, sig) });

  check(await mod.COSIGNER_DECISION_TYPEHASH() === W.SPEND_COSIGNER_DECISION_TYPEHASH, "COSIGNER_DECISION_TYPEHASH == agent/wallet.mjs SPEND_COSIGNER_DECISION_TYPEHASH");
  const a = await propose(E(0.05));
  const pa = pq(a, "APPROVE");
  await rejects(async () => (await decide(a, true, pa.pqApprovalAttestation, csSign(coSigner, a, true, pa.pqApprovalAttestation, 1n))).wait(), "NoCoSigner", "no co-signer registered: refused");

  await rejects(() => mod.connect(outsider).setDecisionCoSigner(coSigner.address, [NATIVE], [E(1)]), "NotInitialized", "only an account with the module installed can register a co-signer");
  await rejects(() => ownerModule(A, "setDecisionCoSigner", [agent1.address, [NATIVE], [E(1)]]), "InvalidCoSignerConfig", "an agent session key can never be the co-signer");
  await rejects(() => ownerModule(A, "setDecisionCoSigner", [A, [NATIVE], [E(1)]]), "InvalidCoSignerConfig", "the account itself cannot be its co-signer");
  await rejects(() => ownerModule(A, "setDecisionCoSigner", [coSigner.address, [NATIVE], []]), "InvalidCoSignerConfig", "assets and allowances must pair up");
  await rejects(() => ownerModule(A, "setDecisionCoSigner", [coSigner.address, [NATIVE], [0n]]), "InvalidCoSignerConfig", "a zero allowance is refused (remove the asset instead)");
  await rejects(() => ownerModule(A, "setDecisionCoSigner", [coSigner.address, [NATIVE, NATIVE], [E(1), E(1)]]), "InvalidCoSignerConfig", "a duplicate asset is refused");

  const reg = await ownerModule(A, "setDecisionCoSigner", [coSigner.address, [NATIVE], [E(0.08)]]);
  const set = reg.logs.find((l) => l.name === "DecisionCoSignerSet");
  const cs = await mod.getCoSigner(A);
  const serial = cs.serial;
  check(set && cs.signer.toLowerCase() === coSigner.address.toLowerCase() && set.args.serial === serial && await mod.coSignerAllowance(A, NATIVE) === E(0.08) && await mod.coSignerAllowance(A, usd.target) === 0n,
    "owner registers the co-signer with a 0.08 AVAX approval allowance (and none for tUSD)");
  await rejects(() => ownerModule(A, "setSession", [coSigner.address, W.spendSessionConfig({ ...policyA1, agent: coSigner.address }, { pqFingerprint: FP2 }).config]), "InvalidSessionConfig", "the live co-signer can never become an agent session key");

  check(await mod.hashCoSignerDecision(A, a, true, pa.pqApprovalAttestation, serial) === W.spendCoSignerDecisionDigest(where, a, true, pa.pqApprovalAttestation, serial),
    "hashCoSignerDecision == the JS SpendCoSignerDecision digest");
  const td = W.spendCoSignerDecisionTypedData(where, a, true, pa.pqApprovalAttestation, serial);
  check(ethers.TypedDataEncoder.hash(td.domain, td.types, td.message) === W.spendCoSignerDecisionDigest(where, a, true, pa.pqApprovalAttestation, serial), "the typed data hashes (ethers) to the same digest");
  await rejects(async () => (await decide(a, true, pa.pqApprovalAttestation, csSign(agent1, a, true, pa.pqApprovalAttestation, serial))).wait(), "BadCoSignerSignature", "the agent's key cannot decide as co-signer");
  await rejects(async () => (await decide(a, true, pa.pqApprovalAttestation, csSign(ownerA, a, true, pa.pqApprovalAttestation, serial))).wait(), "BadCoSignerSignature", "the co-signer path accepts only the registered co-signer (not even the owner key)");
  await rejects(async () => (await decide(a, true, pa.pqApprovalAttestation, csSign(coSigner, a, false, pa.pqApprovalAttestation, serial))).wait(), "BadCoSignerSignature", "a DENY signature cannot be replayed as APPROVE");
  check((() => { try { W.encodeDecideByCoSignerCalldata(A, a, true, ethers.ZeroHash, csSign(coSigner, a, true, pa.pqApprovalAttestation, serial)); return false; } catch { return true; } })(), "the JS encoder refuses a zero PQ attestation before any transaction");
  await rejects(async () => mod.connect(relayer).decideProposalByCoSigner(A, a, true, ethers.ZeroHash, coSigner.signingKey.sign(await mod.hashCoSignerDecision(A, a, true, ethers.ZeroHash, serial)).serialized), "PqApprovalAttestationMissing", "and so does the module: a co-signer decision must cite a PQ approval");

  const r1 = await (await decide(a, true, pa.pqApprovalAttestation, csSign(coSigner, a, true, pa.pqApprovalAttestation, serial))).wait();
  const l1 = logsOf(r1);
  const byCs = l1.find((l) => l.name === "ProposalDecidedByCoSigner");
  check(l1.some((l) => l.name === "ProposalDecided" && l.args.pqApprovalAttestation === pa.pqApprovalAttestation) && byCs && byCs.args.allowanceLeft === E(0.03) && await mod.coSignerAllowance(A, NATIVE) === E(0.03),
    "co-signer APPROVE: ProposalDecided (PQ attestation) + ProposalDecidedByCoSigner; allowance 0.08 -> 0.03");
  const before = await bal(P[2]);
  await record(await (await relayer.sendTransaction({ to: M, data: W.encodeExecuteApprovedCalldata(A, a) })).wait());
  check((await bal(P[2])) - before === E(0.05), "the co-signed proposal executes: payee paid 0.05");

  const b = await propose(E(0.05));
  const pb = pq(b, "APPROVE");
  await rejects(async () => (await decide(b, true, pb.pqApprovalAttestation, csSign(coSigner, b, true, pb.pqApprovalAttestation, serial))).wait(), "CoSignerAllowanceExceeded", "0.05 over the remaining 0.03: the co-signer cannot approve, the owner must");
  const pbd = pq(b, "DENY");
  await (await decide(b, false, pbd.pqApprovalAttestation, csSign(coSigner, b, false, pbd.pqApprovalAttestation, serial))).wait();
  check((await mod.getProposal(A, b)).status === 3n && await mod.coSignerAllowance(A, NATIVE) === E(0.03), "the co-signer can always DENY, which costs no allowance");

  // Rotation: a new registration voids the old serial's signatures and allowance.
  const c = await propose(E(0.02));
  const pc = pq(c, "APPROVE");
  const oldSig = csSign(coSigner, c, true, pc.pqApprovalAttestation, serial);
  await ownerModule(A, "setDecisionCoSigner", [coSigner.address, [NATIVE], [E(0.5)]]);
  const serial2 = (await mod.getCoSigner(A)).serial;
  await rejects(async () => (await decide(c, true, pc.pqApprovalAttestation, oldSig)).wait(), "BadCoSignerSignature", "after re-registration, a signature over the old serial is void");
  await (await decide(c, true, pc.pqApprovalAttestation, csSign(coSigner, c, true, pc.pqApprovalAttestation, serial2))).wait();
  check(serial2 > serial && (await mod.getProposal(A, c)).status === 2n && await mod.coSignerAllowance(A, NATIVE) === E(0.48), "the new serial's signature approves; allowance is the new 0.5 minus 0.02");
  await (await relayer.sendTransaction({ to: M, data: W.encodeExecuteApprovedCalldata(A, c) })).wait();

  // Removal.
  await ownerModule(A, "setDecisionCoSigner", [ethers.ZeroAddress, [], []]);
  const d = await propose(E(0.01));
  const pd = pq(d, "APPROVE");
  check((await mod.getCoSigner(A)).signer === ethers.ZeroAddress && await mod.coSignerAllowance(A, NATIVE) === 0n, "owner removes the co-signer");
  await rejects(async () => (await decide(d, true, pd.pqApprovalAttestation, csSign(coSigner, d, true, pd.pqApprovalAttestation, serial2))).wait(), "NoCoSigner", "a removed co-signer cannot decide");
  await ownerModule(A, "rejectProposal", [d]);
  await ownerModule(A, "setDecisionCoSigner", [coSigner.address, [NATIVE], [E(0.1)]]); // for section 14
  globalThis.f4CoSigner = coSigner.address;
}

// ===========================================================================
section("8. Replay protection");
{
  const t = await now();
  const f = fieldsOf({ to: P[0], amount: E(0.05), nonce: await nonceOf(A, agent1), deadline: t + 600n });
  const u = await agentOp(f, agent1);
  await handleOps([u.op]);
  // EntryPoint v0.7 runs account validation before its own nonce check, so the
  // module's intent nonce refuses the replay first (EntryPoint's AA25 is the backstop).
  await rejects(() => handleOps([u.op]), (c) => refusedWith("NONCE_MISMATCH")(c) || c.some((x) => String(x.args?.[1] ?? "").startsWith("AA25")), "the same UserOp twice: refused in validation (intent nonce consumed)");
  await rejects(() => relayerSpend(f, agent1, { att: u.pqAttestation }), refusedWith("NONCE_MISMATCH"), "the executed intent replayed through the relayer path: NONCE_MISMATCH");
  const fB = { ...f, account: B };
  const sig = agent1.signingKey.sign(W.spendDigest(f, u.pqAttestation)).serialized;
  await rejects(() => mod.connect(relayer).executeSpend(tupleOf(fB, u.pqAttestation), "0x", sig), "BadAgentSignature", "an intent for account A replayed on account B: signature no longer matches");
  const u2 = await agentOp({ ...f, nonce: String(await nonceOf(A, agent1)) }, agent1);
  u2.op.signature = agent1.signingKey.sign(u2.id).serialized; // relayer-style: over the SpendIntent digest itself
  await rejects(() => handleOps([u2.op]), "AA24 signature error", "a relayer-path signature cannot authorize a UserOp (separate EIP-712 types)");
}

// ===========================================================================
section("9. Cross-account and cross-agent isolation");
{
  const t = await now();
  // agent2 may not spend agent1's budget or use agent1's intents.
  const f1 = fieldsOf({ to: P[0], amount: E(0.1), nonce: await nonceOf(A, agent1), deadline: t + 600n });
  const forged = await agentOp(f1, agent2);
  await rejects(() => handleOps([forged.op]), "AA24 signature error", "agent2 signing agent1's intent: AA24");
  const f2 = fieldsOf({ agent: agent2, to: P[0], amount: E(0.1), nonce: await nonceOf(A, agent2), deadline: t + 600n });
  const v2 = await mod.previewSpend(tupleOf(f2, ethers.id("x")), "0x");
  check((v2 & bit("PAYEE_NOT_ALLOWED")) !== 0n, "agent2 has its own allowlist on A (P[0] is not on it)");
  const f2ok = fieldsOf({ agent: agent2, to: P[1], amount: E(0.3), nonce: await nonceOf(A, agent2), deadline: t + 600n });
  const before1 = (await mod.getBudget(A, agent1.address, ethers.ZeroAddress)).spentThisWindow;
  await handleOps([(await agentOp(f2ok, agent2)).op]);
  check((await mod.getBudget(A, agent2.address, ethers.ZeroAddress)).spentThisWindow === E(0.3)
    && (await mod.getBudget(A, agent1.address, ethers.ZeroAddress)).spentThisWindow === before1, "agent2's spend is charged to agent2's budget only");

  // agent1 on B: B's tighter policy, B's funds, independent nonce.
  const fB = { ...fieldsOf({ to: P[0], amount: E(0.15), nonce: await nonceOf(B, agent1), deadline: t + 600n }), account: B };
  check(await nonceOf(B, agent1) === 0n, "agent1's nonce on B is independent of A");
  const aBefore = await bal(A);
  await handleOps([(await agentOp(fB, agent1)).op]);
  check((await mod.getBudget(B, agent1.address, ethers.ZeroAddress)).spentThisWindow === E(0.15) && (await bal(A)) === aBefore, "spend on B charges B's budget and B's funds; A is untouched");
  const fB2 = { ...fieldsOf({ to: P[0], amount: E(0.3), nonce: await nonceOf(B, agent1), deadline: t + 600n }), account: B };
  const pB = await mod.previewSpend(tupleOf(fB2, ethers.id("x")), "0x");
  check((pB & bit("OVER_PER_TX")) !== 0n, "0.3 is within A's per-tx cap but over B's (0.2): B's own policy applies");
  // An agent UserOp for A submitted with sender B.
  const fA = fieldsOf({ to: P[0], amount: E(0.1), nonce: await nonceOf(A, agent1), deadline: t + 600n });
  const uA = await agentOp(fA, agent1);
  const opB = { ...(await makeOp(B, uA.op.callData, MODULE_NONCE_KEY)) };
  opB.signature = agent1.signingKey.sign(W.spendUserOpDigest({ chainId: CHAIN_ID, module: M }, uA.id, await ep.getUserOpHash(opB))).serialized;
  await rejects(() => handleOps([opB]), "NotAccount", "account B cannot execute an intent naming account A (NotAccount)");
  // B's owner cannot touch A's proposals or sessions: all state is keyed by msg.sender.
  await ownerModule(B, "suspendAgent", [agent1.address]);
  check((await mod.getSession(A, agent1.address)).active && !(await mod.getSession(B, agent1.address)).active, "B suspending agent1 leaves agent1's session on A untouched");
}

// ===========================================================================
section("10. Tampered bundles");
{
  const t = await now();
  const n = await nonceOf(A, agent1);
  const f = fieldsOf({ to: P[0], amount: E(0.1), nonce: n, deadline: t + 600n });
  const u = await agentOp(f, agent1);
  const tamperedAmount = W.encodeSpendUserOpCallData({ ...f, amount: E(0.9).toString() }, u.pqAttestation);
  await rejects(() => handleOps([{ ...u.op, callData: tamperedAmount }]), "AA24 signature error", "callData amount tampered after signing: AA24");
  const tamperedTo = W.encodeSpendUserOpCallData({ ...f, to: P[1] }, u.pqAttestation);
  await rejects(() => handleOps([{ ...u.op, callData: tamperedTo }]), "AA24 signature error", "callData payee swapped after signing: AA24");
  const tamperedAtt = W.encodeSpendUserOpCallData(f, ethers.id("another document"));
  await rejects(() => handleOps([{ ...u.op, callData: tamperedAtt }]), "AA24 signature error", "pqAttestation swapped (different PQ document): AA24");
  await rejects(() => handleOps([{ ...u.op, gasFees: u128pair(50_000_000_000n, 500_000_000_000n) }]), "AA24 signature error", "bundler inflates the gas fees: AA24 (the session key signed the userOpHash)");
  const v = ethers.getBytes(u.op.signature)[64];
  const badSig = ethers.concat([ethers.dataSlice(u.op.signature, 0, 64), v === 27 ? "0x1c" : "0x1b"]); // flip 27 <-> 28
  await rejects(() => handleOps([{ ...u.op, signature: badSig }]), "AA24", "flipped signature recovery byte: rejected");
  const sneaky = exec1(P[0], E(1), "0x"); // agent tries a raw account.execute through its validator
  await rejects(() => handleOps([{ ...u.op, callData: sneaky }]), "InvalidUserOpCallData", "agent UserOp that does not route through executeUserOpSpend: refused in validation");
  const viaOther = exec1(usd.target, 0, usd.interface.encodeFunctionData("transfer", [P[0], USD(1)]));
  await rejects(() => handleOps([{ ...u.op, callData: viaOther }]), "InvalidUserOpCallData", "agent UserOp calling a token directly: refused in validation");
  // Relayer-path tampering.
  const sig = agent1.signingKey.sign(u.id).serialized;
  await rejects(() => mod.connect(relayer).executeSpend(tupleOf({ ...f, amount: E(0.9).toString() }, u.pqAttestation), "0x", sig), "BadAgentSignature", "relayer bundle with tampered amount: BadAgentSignature");
  await rejects(() => mod.connect(relayer).executeSpend(tupleOf(f, ethers.id("x")), "0x", sig), "BadAgentSignature", "relayer bundle with swapped pqAttestation: BadAgentSignature");
  const fc = fieldsOf({ action: "CALL", to: merchant.target, amount: 0, data: merchant.interface.encodeFunctionData("buy", [1, "0x"]), nonce: n, deadline: t + 600n });
  const attC = pqSign(fc).pqAttestation;
  const sigC = agent1.signingKey.sign(W.spendDigest(fc, attC)).serialized;
  await rejects(() => mod.connect(relayer).executeSpend(tupleOf(fc, attC), merchant.interface.encodeFunctionData("buy", [999, "0x"]), sigC), "InvalidIntent", "relayer swaps CALL calldata (dataHash no longer matches): InvalidIntent");
  check(await nonceOf(A, agent1) === n, "no tampered bundle consumed the agent nonce");
  // Session keys never produce ERC-1271 signatures for the account.
  check(await mod.isValidSignatureWithSender(A, u.id, "0x") === "0xffffffff", "module never validates ERC-1271 signatures for the account");
  const asAgent = ethers.concat([M, agent1.signingKey.sign(u.id).serialized]);
  check(await acctA.isValidSignature(u.id, asAgent) === "0xffffffff", "account.isValidSignature routed to the module with an agent signature: invalid (no Permit2-style escapes)");
}

// ===========================================================================
section("11. Refused shapes and hard violations (fail closed)");
{
  const t = await now();
  const n = await nonceOf(A, agent1);
  for (const [sig, name] of W.FORBIDDEN_CALL_SELECTORS) {
    const raw = { account: A, agent: agent1.address, action: 2, asset: ethers.ZeroAddress, to: merchant.target, amount: 0, selector: sig, dataHash: ethers.keccak256(sig), pqAttestation: ethers.id("x"), nonce: n, deadline: t + 600n };
    await rejects(() => mod.previewSpend(raw, sig), "InvalidIntent", `CALL with forbidden ${name.split("(")[0]}: InvalidIntent`);
  }
  const rawPay = (o) => ({ account: A, agent: agent1.address, action: 0, asset: ethers.ZeroAddress, to: P[0], amount: E(0.1), selector: "0x00000000", dataHash: ethers.ZeroHash, pqAttestation: ethers.id("x"), nonce: n, deadline: t + 600n, ...o });
  await rejects(() => mod.previewSpend(rawPay({ to: A }), "0x"), "InvalidIntent", "PAY to the smart account itself: InvalidIntent");
  await rejects(() => mod.previewSpend(rawPay({ to: M }), "0x"), "InvalidIntent", "PAY to the module: InvalidIntent");
  await rejects(() => mod.previewSpend(rawPay({ amount: 0 }), "0x"), "InvalidIntent", "PAY of zero: InvalidIntent");
  await rejects(() => mod.previewSpend(rawPay({ asset: usd.target }), "0x"), "InvalidIntent", "PAY with a token asset: InvalidIntent");
  await rejects(() => mod.previewSpend(rawPay({ action: 1, asset: usd.target, to: usd.target }), "0x"), "InvalidIntent", "TRANSFER a token to its own contract: InvalidIntent");
  await rejects(() => mod.previewSpend(rawPay({ action: 3 }), "0x"), "InvalidIntent", "unknown action 3: InvalidIntent");
  await rejects(() => mod.previewSpend(rawPay({ agent: A }), "0x"), "InvalidIntent", "agent == account: InvalidIntent");
  const zeroAtt = rawPay({ pqAttestation: ethers.ZeroHash });
  check(((await mod.previewSpend(zeroAtt, "0x")) & bit("PQ_ATTESTATION_MISSING")) !== 0n, "an intent without a pqAttestation is refused (PQ_ATTESTATION_MISSING)");
  // Hard violation in validation never charges the account: the whole bundle reverts.
  const fbad = fieldsOf({ action: "CALL", to: merchant.target, amount: 0, data: "0x12345678", nonce: n, deadline: t + 600n });
  const before = await bal(A);
  await rejects(async () => handleOps([(await agentOp(fbad, agent1)).op]), refusedWith("CALL_NOT_ALLOWED"), "non-allowlisted CALL refused in validation (AA23 SpendRefused)");
  check(await bal(A) === before, "refused in validation: the account paid no gas");
  // Time rules run in the execution phase (no TIMESTAMP in validation, ERC-7562),
  // but M7 hands the EntryPoint the same window (validAfter = deadline - TTL,
  // validUntil = min(deadline, expiresAt - 1)), so a too-far deadline fails
  // validation for free instead of reverting in execution at the account's cost
  // (before M7 that was a repeatable gas drain: the nonce was never consumed).
  const ffar = fieldsOf({ to: P[0], amount: E(0.1), nonce: n, deadline: t + 3n * 3600n });
  const pBefore = await bal(P[0]);
  const gBefore = (await mod.getSession(A, agent1.address)).gasAllowance;
  const totBefore = (await bal(A)) + (await ep.balanceOf(A));
  await rejects(async () => handleOps([(await agentOp(ffar, agent1)).op]), "AA22 expired or not due", "deadline beyond the TTL: the EntryPoint refuses it in validation (AA22, validAfter)");
  check((await bal(A)) + (await ep.balanceOf(A)) === totBefore && (await bal(P[0])) === pBefore && (await nonceOf(A, agent1)) === n
    && (await mod.getSession(A, agent1.address)).gasAllowance === gBefore,
    "too-far deadline: nothing moves, no gas paid, gas allowance and nonce untouched");
  check(((await mod.previewSpend(tupleOf(ffar, ethers.id("x")), "0x")) & bit("DEADLINE_TOO_FAR")) !== 0n, "previewSpend still names it DEADLINE_TOO_FAR (relayer path refuses it the same way)");
  // ERC-20 that returns false is not treated as paid.
  await (await usd.setFailMode(true)).wait();
  const ft = fieldsOf({ action: "TRANSFER", asset: usd.target, to: P[1], amount: USD(1), nonce: n, deadline: t + 600n });
  await rejects(() => relayerSpend(ft, agent1), "TokenTransferFailed", "token transfer returning false: TokenTransferFailed, whole spend reverts");
  await (await usd.setFailMode(false)).wait();
  check(await nonceOf(A, agent1) === n, "failed transfer did not consume the nonce");
}

// ===========================================================================
section("12. Re-entrancy: a hostile payee cannot double-spend");
{
  const t = await now();
  const n = await nonceOf(A, agent1);
  const f = fieldsOf({ to: evil.target, amount: E(0.1), nonce: n, deadline: t + 600n });
  const att = pqSign(f).pqAttestation;
  const sig = agent1.signingKey.sign(W.spendDigest(f, att)).serialized;
  const replay = W.encodeExecuteSpendCalldata(f, att, sig);
  await (await evil.arm(M, replay)).wait();
  const before = await bal(evil.target);
  await record(await (await relayer.sendTransaction({ to: M, data: replay })).wait());
  check(await evil.reentered() && !(await evil.reentrySucceeded()), "payee re-entered executeSpend with the same intent during payment and was refused");
  check((await bal(evil.target)) - before === E(0.1), "the payee was paid exactly once");
}

// ===========================================================================
section("13. Revocation mid-flight (suspend / PQ revoke / pause / expiry)");
{
  let t = await now();
  // Owner suspends in the SAME bundle, ahead of an already-validated agent op.
  const f = fieldsOf({ to: P[0], amount: E(0.1), nonce: await nonceOf(A, agent1), deadline: t + 600n });
  const u = await agentOp(f, agent1);
  const susp = await makeOp(A, exec1(M, 0, mod.interface.encodeFunctionData("suspendAgent", [agent1.address])), 0n);
  susp.signature = ownerA.signingKey.sign(await ep.getUserOpHash(susp)).serialized;
  const before = await bal(P[0]);
  const { logs } = await handleOps([susp, u.op]);
  const agentEv = logs.filter((l) => l.name === "UserOperationEvent");
  const agentRr = logs.find((l) => l.name === "UserOperationRevertReason");
  check(agentEv.length === 2 && agentEv[0].args.success && !agentEv[1].args.success && (await bal(P[0])) === before,
    "suspension lands after the agent op validated: execution re-checks and refuses, no funds move");
  check(agentRr && refusedWith("SESSION_SUSPENDED")(chainOf(agentRr.args.revertReason)), "revert reason: SpendRefused(SESSION_SUSPENDED)");
  const f2 = fieldsOf({ to: P[0], amount: E(0.1), nonce: await nonceOf(A, agent1), deadline: t + 600n });
  await rejects(async () => handleOps([(await agentOp(f2, agent1)).op]), refusedWith("SESSION_SUSPENDED"), "suspended agent: later UserOps refused in validation");
  await rejects(() => relayerSpend(f2, agent1), refusedWith("SESSION_SUSPENDED"), "suspended agent: relayer path refused");

  // Re-enable via setSession (same nonce), then revoke the PQ fingerprint.
  const { agent, config } = W.spendSessionConfig(policyA1, { pqFingerprint: FP1 });
  await ownerModule(A, "setSession", [agent, config]);
  check((await mod.getSession(A, agent1.address)).nonce === BigInt(f2.nonce), "re-registering the session keeps the agent nonce (old intents cannot replay)");
  // An approved proposal is voided by re-registration (new serial).
  const fp = fieldsOf({ to: P[2], amount: E(0.05), nonce: await nonceOf(A, agent1), deadline: (await now()) + 600n });
  const rp = await relayerSpend(fp, agent1);
  await ownerModule(A, "approveProposal", [rp.id]);
  await ownerModule(A, "revokePqFingerprint", [FP1]);
  check(await mod.pqRevoked(FP1, A), "owner revoked agent1's ML-DSA-87 fingerprint on A");
  await rejects(() => mod.connect(relayer).executeApproved(A, rp.id, "0x"), (c) => c.some((x) => x.name === "ApprovalVoid" && (BigInt(x.args[1]) & bit("PQ_REVOKED")) !== 0n), "approved proposal of a PQ-revoked agent: ApprovalVoid(PQ_REVOKED)");
  const f3 = fieldsOf({ to: P[0], amount: E(0.1), nonce: await nonceOf(A, agent1), deadline: (await now()) + 600n });
  await rejects(() => relayerSpend(f3, agent1), refusedWith("PQ_REVOKED"), "PQ-revoked agent: spends refused");
  await rejects(() => ownerModule(A, "setSession", [agent, config]), (c) => c.some((x) => x.name === "InvalidSessionConfig" && x.args[0] === 3n), "a revoked fingerprint cannot be re-bound (InvalidSessionConfig 3)");
  check((await mod.getSession(B, agent1.address)).pqFingerprint === FP1 && !(await mod.pqRevoked(FP1, B)), "the revocation is A's: B's view of the fingerprint is unchanged");

  // agent2: pause the account.
  t = await now();
  const g = fieldsOf({ agent: agent2, to: P[1], amount: E(0.1), nonce: await nonceOf(A, agent2), deadline: t + 600n });
  await ownerModule(A, "setPaused", [true]);
  await rejects(() => relayerSpend(g, agent2), refusedWith("ACCOUNT_PAUSED"), "paused account: every agent is refused");
  await ownerModule(A, "setPaused", [false]);
  await relayerSpend(g, agent2);
  check(true, "unpaused: agent2 spends again");

  // Session expiry: agent1 on B (re-enabled with a short expiry).
  const polB = { ...policyA1, account: B, expiresAt: String((await now()) + 900n), assets: [{ asset: "native", perTx: E(0.2).toString(), perWindow: E(0.4).toString(), windowSeconds: 3600 }], payees: [P[0]], calls: [] };
  const sB = W.spendSessionConfig(polB, { pqFingerprint: FP1 });
  await ownerModule(B, "setSession", [sB.agent, sB.config]);
  const h = { ...fieldsOf({ to: P[0], amount: E(0.1), nonce: await nonceOf(B, agent1), deadline: (await now()) + 600n }), account: B };
  const uh = await agentOp(h, agent1);
  await setTime((await now()) + 1000n);
  await rejects(() => handleOps([uh.op]), "AA22 expired or not due", "session expired: EntryPoint refuses the op via validUntil (AA22)");
  await rejects(() => relayerSpend(h, agent1, { att: uh.pqAttestation }), refusedWith("SESSION_EXPIRED"), "session expired: relayer path refused (SESSION_EXPIRED)");
}

// ===========================================================================
section("14. Uninstall cleanup and reinstall");
{
  // Fresh agent2 proposal on A, approved, then uninstall before execution.
  const t = await now();
  const f = fieldsOf({ agent: agent2, to: P[2], amount: E(0.05), nonce: await nonceOf(A, agent2), deadline: t + 3000n });
  const rp = await relayerSpend(f, agent2);
  await ownerModule(A, "approveProposal", [rp.id]);
  const genBefore = await mod.accountGeneration(A);
  await ownerCall(A, acctA.interface.encodeFunctionData("uninstallModule", [1, M, "0x"]));
  check(!(await acctA.isModuleInstalled(1, M, "0x")) && !(await mod.isInitialized(A)) && (await mod.accountGeneration(A)) === genBefore + 1n, "uninstall validator: module deinitialized, account generation bumped");
  const g = fieldsOf({ agent: agent2, to: P[1], amount: E(0.1), nonce: await nonceOf(A, agent2), deadline: t + 600n });
  await rejects(async () => handleOps([(await agentOp(g, agent2)).op]), "AA24 signature error", "agent UserOps fall through to the owner signer and fail (AA24)");
  await rejects(() => relayerSpend(g, agent2), refusedWith("NO_SESSION"), "relayer path: every session of A is void (NO_SESSION) even with the executor still installed");
  await rejects(() => mod.connect(relayer).executeApproved(A, rp.id, "0x"), "ApprovalVoid", "an approved proposal from before the uninstall is void");
  await ownerCall(A, acctA.interface.encodeFunctionData("uninstallModule", [2, M, "0x"]));
  check(!(await acctA.isModuleInstalled(2, M, "0x")), "executor uninstalled too");
  await rejects(() => ownerModule(A, "setSession", [agent2.address, W.spendSessionConfig({ ...policyA1, agent: agent2.address }, { pqFingerprint: FP2 }).config]), "NotInitialized", "no new sessions while uninstalled");

  await ownerCall(A, acctA.interface.encodeFunctionData("installModule", [1, M, "0x"]));
  await ownerCall(A, acctA.interface.encodeFunctionData("installModule", [2, M, "0x"]));
  check(await mod.isInitialized(A) && !(await mod.paused(A)), "reinstalled: initialized, not paused");
  check((await mod.getCoSigner(A)).signer === ethers.ZeroAddress && await mod.coSignerAllowance(A, ethers.ZeroAddress) === 0n, "F4: the pre-uninstall decision co-signer is void after reinstall (generation)");
  check(((await mod.previewSpend(tupleOf(g, ethers.id("x")), "0x")) & bit("NO_SESSION")) !== 0n, "old sessions stay void after reinstall (generation)");
  check(await mod.pqRevoked(FP1, A), "PQ revocations survive uninstall / reinstall");
  const polA2 = { ...policyA1, agent: agent2.address, expiresAt: String((await now()) + 86400n), assets: [{ asset: "native", perTx: E(0.3).toString(), perWindow: E(0.6).toString(), windowSeconds: 3600 }], payees: [P[1]], calls: [] };
  const sA2 = W.spendSessionConfig(polA2, { pqFingerprint: FP2 });
  await ownerModule(A, "setSession", [sA2.agent, sA2.config]);
  check((await mod.getSession(A, agent2.address)).nonce === BigInt(g.nonce), "agent2 re-registered: nonce carried over the uninstall");
  await rejects(() => mod.connect(relayer).executeApproved(A, rp.id, "0x"), "ApprovalVoid", "the pre-uninstall approval stays void after re-registration");
  check((await mod.getBudget(A, agent2.address, ethers.ZeroAddress)).spentThisWindow === 0n, "fresh session: fresh budgets");
  const before = await bal(P[1]);
  await handleOps([(await agentOp({ ...g, deadline: String((await now()) + 600n) }, agent2)).op]);
  check((await bal(P[1])) - before === E(0.1), "agent2 spends under the new session");
}

// ===========================================================================
section("15. Session config validation (mirrors normalizeSpendPolicy)");
{
  const base = W.spendSessionConfig({ ...policyA1, agent: agent2.address, expiresAt: String((await now()) + 86400n) }, { pqFingerprint: FP2 }).config;
  const bad = async (cfg, code, msg, agent = agent2.address) => rejects(() => ownerModule(A, "setSession", [agent, cfg]), (c) => c.some((x) => x.name === "InvalidSessionConfig" && x.args[0] === BigInt(code)), msg);
  await bad(base, 1, "agent == account refused", A);
  await bad({ ...base, pqFingerprint: "0x" + "00".repeat(16) }, 2, "zero PQ fingerprint refused");
  await bad({ ...base, expiresAt: (await now()) - 1n }, 4, "already-expired session refused");
  await bad({ ...base, maxIntentTtl: 8n * 86400n }, 5, "TTL over 7 days refused");
  await bad({ ...base, assets: [] }, 6, "no budgeted asset refused");
  await bad({ ...base, assets: [{ ...base.assets[0], asset: A }] }, 7, "budgeting the account itself refused");
  await bad({ ...base, assets: [base.assets[0], base.assets[0]] }, 8, "duplicate asset refused");
  await bad({ ...base, assets: [{ ...base.assets[0], perTx: E(5).toString() }] }, 9, "perTx > perWindow refused");
  await bad({ ...base, assets: [{ ...base.assets[0], windowSeconds: 59 }] }, 10, "window under 60 s refused");
  await bad({ ...base, payees: [M] }, 12, "the module as a payee refused");
  await bad({ ...base, payees: [P[0], P[0]] }, 13, "duplicate payee refused");
  await bad({ ...base, calls: [{ target: A, selector: BUY, maxValue: 0 }] }, 15, "a call into the account refused");
  await bad({ ...base, calls: [{ target: usd.target, selector: BUY, maxValue: 0 }] }, 16, "a CALL rule on a budgeted token refused (use TRANSFER)");
  for (const [sel, name] of W.FORBIDDEN_CALL_SELECTORS) {
    await bad({ ...base, calls: [{ target: merchant.target, selector: sel, maxValue: 0 }] }, 17, `${name.split("(")[0]} is never agent-callable`);
  }
  await bad({ ...base, calls: [base.calls[0], base.calls[0]] }, 18, "duplicate call rule refused");
  await rejects(() => mod.connect(outsider).setSession(agent2.address, base), "NotInitialized", "an address without the module installed cannot create sessions");
}

// ===========================================================================
section("16. M7 gas allowance: the session key cannot spend the account on gas");
{
  // Fresh account C (owner B), so the accounting below is exact.
  const acctC = await deploy("TestERC7579Account", [ep.target, ownerB.address], deployer);
  const C = acctC.target.toLowerCase();
  OWNER[C] = ownerB;
  await (await deployer.sendTransaction({ to: C, value: E(20) })).wait();
  await (await usd.mint(C, USD(1_000))).wait();
  for (const ty of [1, 2]) await ownerCall(C, acctA.interface.encodeFunctionData("installModule", [ty, M, "0x"]));
  const total = async () => (await bal(C)) + (await ep.balanceOf(C)); // refunds of unused prefund land in the EntryPoint deposit
  const allowanceOf = async () => (await mod.getSession(C, agent1.address)).gasAllowance;
  const t = await now();
  const expiresAt = t + 7200n;
  const grant = E(0.05);
  const polC = { ...policyA1, account: C, agent: agent1.address, expiresAt: String(expiresAt), gasAllowance: grant.toString(), payees: [P[0], P[1]], calls: [] };
  const { gasAllowance: _omit, ...polNoGas } = polC;
  check(W.spendSessionConfig(polNoGas, { pqFingerprint: FP1 }).config.gasAllowance === "0", "a policy without gasAllowance registers 0 (no agent UserOps until the owner grants gas)");
  check(W.spendPolicyHash(polNoGas) !== W.spendPolicyHash(polC), "gasAllowance is part of spendPolicyHash when set");
  const { logs: sl } = await ownerModule(C, "setSession", [agent1.address, W.spendSessionConfig(polC, { pqFingerprint: FP1 }).config]);
  check(sl.some((l) => l.name === "SessionSet") && (await allowanceOf()) === grant, "setSession stores the policy's gas allowance (0.05 AVAX)");
  const atGrant = await total();
  const fld = (o) => fieldsOf({ account: C, to: P[0], amount: E(0.001), deadline: t + 600n, ...o });

  // The pre-M7 exploit: an in-policy 0.001 AVAX payment whose gas fields
  // (chosen by the session-key holder) send ~6 AVAX to a colluding bundler.
  const thief = ethers.Wallet.createRandom().address;
  const greedy = { pvg: 3_000_000n, prio: 1_000_000_000_000n, maxFee: 1_000_000_000_000n };
  const n0 = await nonceOf(C, agent1);
  const x = await agentOp(fld({ nonce: n0 }), agent1, { gas: greedy });
  const xCost = W.userOpMaxGasCost({ verificationGasLimit: 1_500_000n, callGasLimit: 1_500_000n, preVerificationGas: greedy.pvg, maxFeePerGas: greedy.maxFee });
  check(await mod.maxGasCost(x.op) === xCost && xCost === E(6), "maxGasCost == userOpMaxGasCost (JS) == (vgl + cgl + pvg) * maxFeePerGas = 6 AVAX");
  let before = await total();
  await rejects(() => ep.connect(bundler).handleOps([x.op], thief), (c) => c.some((e) => e.name === "GasAllowanceExceeded" && e.args[0] === xCost && e.args[1] === grant),
    "fee-extraction UserOp refused in validation: GasAllowanceExceeded(6 AVAX, 0.05 AVAX)");
  check((await total()) === before && (await bal(thief)) === 0n && (await allowanceOf()) === grant, "the account paid nothing, the bundler's beneficiary got nothing, allowance untouched");

  // An honest op: debit == its worst-case prefund; the real charge is lower.
  const h = await agentOp(fld({ nonce: n0 }), agent1);
  const hCost = await mod.maxGasCost(h.op);
  before = await total();
  const { logs: hl } = await handleOps([h.op]);
  const ev = hl.find((l) => l.name === "UserOperationEvent" && l.args.sender.toLowerCase() === C);
  check(ev?.args.success && (await allowanceOf()) === grant - hCost, `honest PAY executed; allowance debited by exactly its max cost (${ethers.formatEther(hCost)} AVAX)`);
  check(ev.args.actualGasCost <= hCost && before - (await total()) === ev.args.actualGasCost + E(0.001), "the account lost exactly actualGasCost (<= the debit) + the 0.001 payment");

  // Execution-phase reverts still burn the allowance (the debit is a validation
  // write, which an execution revert does not undo), so a revert loop is bounded.
  await (await usd.setFailMode(true)).wait();
  const n1 = await nonceOf(C, agent1);
  const ft = (o) => fld({ action: "TRANSFER", asset: usd.target, to: P[1], amount: USD(1), nonce: n1, ...o });
  const loopStart = await total();
  const left0 = await allowanceOf();
  let reverted = 0, refused = false;
  for (let i = 0; i < 12 && !refused; i++) {
    const op = await agentOp(ft(), agent1);
    try {
      const { logs } = await handleOps([op.op]);
      if (!opOutcome(logs, C).success) reverted++;
    } catch (e) {
      refused = chainOf(revertDataOf(e)).some((c) => c.name === "GasAllowanceExceeded");
    }
  }
  await (await usd.setFailMode(false)).wait();
  check(reverted >= 3 && refused, `revert loop: ${reverted} execution-phase reverts (TokenTransferFailed), then GasAllowanceExceeded`);
  check(await nonceOf(C, agent1) === n1 && loopStart - (await total()) <= left0, `the loop cost the account ${ethers.formatEther(loopStart - (await total()))} AVAX <= the ${ethers.formatEther(left0)} AVAX left; nonce never consumed`);
  const lost = atGrant - (await total());
  check(lost <= grant - (await allowanceOf()) + E(0.001),
    `since the grant the account lost ${ethers.formatEther(lost)} AVAX <= allowance debited ${ethers.formatEther(grant - (await allowanceOf()))} + the 0.001 payment`);

  // Relayer path is unaffected: the submitter pays its own gas.
  const r = await relayerSpend(fld({ nonce: n1 }), agent1);
  check(r.logs.some((l) => l.name === "SpendExecuted"), "with the allowance spent, the relayer path still works (the relayer pays gas, not the account)");

  // Owner controls: set (not add), only for a registered session, only its own account.
  await rejects(() => ownerModule(C, "setGasAllowance", [agent2.address, E(1)]), (c) => c.some((e) => e.name === "InvalidSessionConfig" && e.args[0] === 1n), "setGasAllowance for an agent without a session: InvalidSessionConfig(1)");
  await rejects(() => mod.connect(outsider).setGasAllowance(agent1.address, E(1)), (c) => c.some((e) => e.name === "InvalidSessionConfig"), "an outsider's setGasAllowance only touches its own (empty) sessions");
  const { logs: gl } = await ownerModule(C, "setGasAllowance", [agent1.address, E(0.02)]);
  const gEv = gl.find((l) => l.name === "GasAllowanceSet");
  check(gEv && gEv.args.gasAllowance === E(0.02) && (await allowanceOf()) === E(0.02), "owner sets the allowance to 0.02 AVAX (absolute); GasAllowanceSet emitted");
  const n2 = await nonceOf(C, agent1);
  const ok2 = await handleOps([(await agentOp(fld({ nonce: n2 }), agent1)).op]);
  check(opOutcome(ok2.logs, C).success, "agent UserOps work again after the top-up");

  // No paymaster: a sponsor's postOp could charge the account outside the allowance.
  const pm = ethers.concat([ethers.Wallet.createRandom().address, ethers.toBeHex(100_000n, 16), ethers.toBeHex(100_000n, 16)]);
  const n3 = await nonceOf(C, agent1);
  await rejects(async () => handleOps([(await agentOp(fld({ nonce: n3 }), agent1, { paymasterAndData: pm })).op]), "PaymasterNotAllowed", "an agent UserOp with a paymaster: PaymasterNotAllowed");

  // Session expiry is enforced by validUntil = expiresAt - 1, not by an execution revert.
  const s0 = await allowanceOf();
  await setTime(expiresAt - 1n); // the next block is at expiresAt
  before = await total();
  await rejects(async () => handleOps([(await agentOp(fld({ nonce: n3, deadline: expiresAt }), agent1)).op]), "AA22 expired or not due", "at the session's expiry second the EntryPoint refuses the op (AA22, validUntil)");
  check((await total()) === before && (await allowanceOf()) === s0, "expired-session op: no gas paid, allowance untouched");

  // Replacing the session resets the allowance to the new policy's value.
  await ownerModule(C, "setSession", [agent1.address, W.spendSessionConfig({ ...polNoGas, expiresAt: String((await now()) + 3600n) }, { pqFingerprint: FP1 }).config]);
  check((await allowanceOf()) === 0n, "a replaced session starts with its own policy's allowance (here 0)");
  const n4 = await nonceOf(C, agent1);
  await rejects(async () => handleOps([(await agentOp(fld({ nonce: n4, deadline: (await now()) + 600n }), agent1)).op]), "GasAllowanceExceeded", "allowance 0: every agent UserOp is refused in validation");
}

section("17. F3 paymaster allowlist: sponsored agent UserOps only through a paymaster the owner allowed");
{
  const acctD = await deploy("TestERC7579Account", [ep.target, ownerB.address], deployer);
  const D = acctD.target.toLowerCase();
  OWNER[D] = ownerB;
  await (await deployer.sendTransaction({ to: D, value: E(5) })).wait();
  for (const ty of [1, 2]) await ownerCall(D, acctA.interface.encodeFunctionData("installModule", [ty, M, "0x"]));
  const sponsor = await deploy("MockSponsorPaymaster", [ep.target], deployer);
  const rogue = await deploy("MockSponsorPaymaster", [ep.target], deployer);
  for (const p of [sponsor, rogue]) await (await p.deposit({ value: E(5) })).wait();
  const SP = sponsor.target.toLowerCase();
  const total = async () => (await bal(D)) + (await ep.balanceOf(D));
  const t = await now();
  const grant = E(0.05);
  const polD = { ...policyA1, account: D, agent: agent1.address, expiresAt: String(t + 7200n), gasAllowance: grant.toString(), payees: [P[0]], calls: [] };
  await ownerModule(D, "setSession", [agent1.address, W.spendSessionConfig(polD, { pqFingerprint: FP1 }).config]);
  const allowanceOf = async () => (await mod.getSession(D, agent1.address)).gasAllowance;
  const fld = (o) => fieldsOf({ account: D, to: P[0], amount: E(0.001), deadline: t + 600n, ...o });
  const pad = (pm, o = {}) => W.encodePaymasterAndData({ paymaster: pm, verificationGasLimit: o.pvgl ?? 100_000n, postOpGasLimit: o.ppogl ?? 50_000n, data: o.data ?? "0x" });

  // Not allowed yet: refused in validation, before any gas is charged.
  check(!(await mod.isAgentPaymaster(D, SP)), "a fresh account allows no paymaster");
  let n = await nonceOf(D, agent1);
  let before = await total();
  await rejects(async () => handleOps([(await agentOp(fld({ nonce: n }), agent1, { paymasterAndData: pad(SP) })).op]), "PaymasterNotAllowed", "agent UserOp through a paymaster the owner never allowed: PaymasterNotAllowed");
  check((await total()) === before && (await allowanceOf()) === grant, "refused op: no gas paid, allowance untouched");

  // Owner config: only as the account, only real addresses, only while installed.
  await rejects(() => ownerModule(D, "setAgentPaymaster", [ethers.ZeroAddress, true]), "InvalidPaymaster", "setAgentPaymaster(0): InvalidPaymaster");
  await rejects(() => ownerModule(D, "setAgentPaymaster", [D, true]), "InvalidPaymaster", "the account itself as a paymaster: InvalidPaymaster");
  await rejects(() => ownerModule(D, "setAgentPaymaster", [M, true]), "InvalidPaymaster", "the module as a paymaster: InvalidPaymaster");
  await rejects(() => mod.connect(outsider).setAgentPaymaster(SP, true), "NotInitialized", "an outsider (no module installed) cannot allow paymasters");
  const { logs: al } = await ownerModule(D, "setAgentPaymaster", [SP, true]);
  const aEv = al.find((l) => l.name === "AgentPaymasterSet");
  check(aEv && aEv.args.account.toLowerCase() === D && aEv.args.paymaster.toLowerCase() === SP && aEv.args.allowed === true && (await mod.isAgentPaymaster(D, SP)), "owner allows the sponsor; AgentPaymasterSet emitted; isAgentPaymaster true");
  check(!(await mod.isAgentPaymaster(A, SP)), "the allowance is per account (account A does not inherit it)");
  check(W.encodeSetAgentPaymasterCalldata(SP, true) === mod.interface.encodeFunctionData("setAgentPaymaster", [SP, true]), "JS encodeSetAgentPaymasterCalldata == ABI encoding");

  // Sponsored: the account pays nothing; the allowance is debited incl. the paymaster gas limits.
  const s = await agentOp(fld({ nonce: n }), agent1, { paymasterAndData: pad(SP) });
  const sCost = await mod.maxGasCost(s.op);
  const jsCost = W.userOpMaxGasCost({ verificationGasLimit: 1_500_000n, callGasLimit: 1_500_000n, preVerificationGas: 60_000n, maxFeePerGas: 3_000_000_000n, paymasterVerificationGasLimit: 100_000n, paymasterPostOpGasLimit: 50_000n });
  check(sCost === jsCost && sCost === (3_060_000n + 150_000n) * 3_000_000_000n, "maxGasCost counts the paymaster's verification + postOp limits (== JS userOpMaxGasCost)");
  before = await total();
  const spBefore = await ep.balanceOf(SP);
  const { logs: sl } = await handleOps([s.op]);
  const ev = sl.find((l) => l.name === "UserOperationEvent" && l.args.sender.toLowerCase() === D);
  check(ev?.args.success && ev.args.paymaster.toLowerCase() === SP && sl.some((l) => l.name === "SpendExecuted"), "sponsored agent PAY executed through the allowed paymaster");
  check(before - (await total()) === E(0.001), "the account lost exactly the 0.001 payment: no gas");
  check(spBefore - (await ep.balanceOf(SP)) === ev.args.actualGasCost && ev.args.actualGasCost <= sCost, "the sponsor's deposit paid actualGasCost (<= the debit)");
  check((await allowanceOf()) === grant - sCost, "the session's gas allowance was still debited by the op's max cost (a leaked key cannot drain the sponsor either)");

  // Malformed / other paymasters.
  n = await nonceOf(D, agent1);
  await rejects(async () => handleOps([(await agentOp(fld({ nonce: n }), agent1, { paymasterAndData: pad(rogue.target) })).op]), "PaymasterNotAllowed", "a different (not allowed) paymaster: PaymasterNotAllowed");
  {
    const short = await agentOp(fld({ nonce: n }), agent1, { paymasterAndData: SP });
    let reason = "";
    try { await handleOps([short.op]); } catch (e) {
      const d = revertDataOf(e);
      try { reason = ethers.AbiCoder.defaultAbiCoder().decode(["string"], ethers.dataSlice(d, 4))[0]; } catch { reason = e.shortMessage ?? e.message; }
    }
    check(/AA93/.test(reason), `a 20-byte paymasterAndData (no gas limits): the EntryPoint refuses it (${reason || "no revert"})`);
    await rejects(() => provider.call({ from: D, to: M, data: mod.interface.encodeFunctionData("validateUserOp", [short.op, short.userOpHash]) }), "PaymasterNotAllowed", "and the module itself refuses a paymasterAndData shorter than 52 bytes: PaymasterNotAllowed");
  }
  const greedy = await agentOp(fld({ nonce: n }), agent1, { paymasterAndData: pad(SP, { pvgl: 20_000_000n }) });
  await rejects(() => handleOps([greedy.op]), (c) => c.some((e) => e.name === "GasAllowanceExceeded"), "a greedy paymaster gas limit counts against the allowance: GasAllowanceExceeded");

  // Disallow, then re-allow; uninstall + reinstall voids it.
  await ownerModule(D, "setAgentPaymaster", [SP, false]);
  check(!(await mod.isAgentPaymaster(D, SP)), "owner disallows the sponsor");
  await rejects(async () => handleOps([(await agentOp(fld({ nonce: n }), agent1, { paymasterAndData: pad(SP) })).op]), "PaymasterNotAllowed", "after disallowing: PaymasterNotAllowed");
  await ownerModule(D, "setAgentPaymaster", [SP, true]);
  for (const ty of [1, 2]) await ownerCall(D, acctA.interface.encodeFunctionData("uninstallModule", [ty, M, "0x"]));
  check(!(await mod.isAgentPaymaster(D, SP)), "uninstall voids the paymaster allowance");
  for (const ty of [1, 2]) await ownerCall(D, acctA.interface.encodeFunctionData("installModule", [ty, M, "0x"]));
  check(!(await mod.isAgentPaymaster(D, SP)), "a reinstall does not revive it (generation-bound)");
  check((await sponsor.sponsored()) === 1n && (await rogue.sponsored()) === 0n, "the sponsor validated exactly one op; the rogue paymaster none");
}

section("18. Account cap: what all agents of the account together may spend");
{
  const acctF = await deploy("TestERC7579Account", [ep.target, ownerB.address], deployer);
  const F = acctF.target.toLowerCase();
  OWNER[F] = ownerB;
  await (await deployer.sendTransaction({ to: F, value: E(5) })).wait();
  await (await usd.mint(F, USD(1000))).wait();
  const NATIVE = ethers.ZeroAddress, DAY = 86400n;
  const cap = async (asset = NATIVE) => (await mod.getAccountCap(F, asset)).toArray().map(String).join();
  const badCap = (c) => c.some((e) => e.name === "InvalidAccountCap");
  await rejects(() => ownerModule(F, "setAccountCap", [NATIVE, E(1), DAY]), "NotInitialized", "setAccountCap before the module is installed: NotInitialized");
  for (const ty of [1, 2]) await ownerCall(F, acctA.interface.encodeFunctionData("installModule", [ty, M, "0x"]));

  // Two agents, 0.1 a day each, on one account.
  await setTime(((await now()) / DAY + 1n) * DAY + 100n);
  const sess = async (agent, fp) => ownerModule(F, "setSession", [agent.address, W.spendSessionConfig({
    kind: W.POLICY_KIND, chainId: CHAIN_ID.toString(), module: M, account: F, agent: agent.address, expiresAt: String((await now()) + 20n * DAY), maxIntentTtlSeconds: 86400,
    gasAllowance: E(0.5).toString(), assets: [{ asset: "native", perTx: E(0.1).toString(), perWindow: E(0.1).toString(), windowSeconds: 86400 }, { asset: usd.target, perTx: "100000000", perWindow: "100000000", windowSeconds: 86400 }], payees: [P[0]],
  }, { pqFingerprint: fp }).config]);
  await sess(agent1, FP1); await sess(agent2, FP2);
  const pay = async (agent, amount, o = {}) => relayerSpend(fieldsOf({ account: F, agent, to: P[0], amount, nonce: await nonceOf(F, agent), deadline: (await now()) + 3600n, ...o }), agent);
  const outcome = (r) => (r.logs.some((l) => l.name === "SpendExecuted") ? "executed" : r.logs.some((l) => l.name === "SpendProposed") ? "proposed" : "?");

  check(await cap() === "0,0,0", "no cap until the owner sets one");
  check(outcome(await pay(agent1, E(0.1))) === "executed" && outcome(await pay(agent2, E(0.1))) === "executed", "without a cap both agents spend their own 0.1 the same day: 0.2 leaves the account (the gap)");

  // The owner's control.
  await rejects(() => ownerModule(F, "setAccountCap", [NATIVE, 0n, DAY]), badCap, "a cap of 0 with a window: InvalidAccountCap");
  await rejects(() => ownerModule(F, "setAccountCap", [NATIVE, E(1), 0n]), badCap, "an amount without a window: InvalidAccountCap");
  await rejects(() => ownerModule(F, "setAccountCap", [NATIVE, E(1), 59n]), badCap, "a window under a minute: InvalidAccountCap");
  await rejects(() => ownerModule(F, "setAccountCap", [NATIVE, E(1), 366n * DAY + 1n]), badCap, "a window over 366 days: InvalidAccountCap");
  await rejects(() => ownerModule(F, "setAccountCap", [F, E(1), DAY]), badCap, "the account as the asset: InvalidAccountCap");
  await rejects(() => ownerModule(F, "setAccountCap", [M, E(1), DAY]), badCap, "the module as the asset: InvalidAccountCap");
  await rejects(() => mod.connect(outsider).setAccountCap(NATIVE, E(1), DAY), "NotInitialized", "an outsider cannot set a cap");
  await setTime(((await now()) / DAY + 1n) * DAY + 100n);
  const { logs } = await ownerModule(F, "setAccountCap", [NATIVE, E(0.12), DAY]);
  const ev = logs.find((l) => l.name === "AccountCapSet");
  check(ev && ev.args.account.toLowerCase() === F && ev.args.asset === NATIVE && ev.args.perWindow === E(0.12) && ev.args.windowSeconds === DAY && await cap() === `${E(0.12)},${DAY},0`, "owner caps all agents at 0.12 AVAX a day; AccountCapSet emitted");
  check(W.encodeSetAccountCapCalldata("native", E(0.12), DAY) === mod.interface.encodeFunctionData("setAccountCap", [NATIVE, E(0.12), DAY]), "JS encodeSetAccountCapCalldata == ABI encoding");
  check((await mod.getAccountCap(A, NATIVE)).perWindow === 0n, "the cap is per account (account A has none)");

  // Two agents under one cap.
  check(outcome(await pay(agent1, E(0.1))) === "executed", "agent 1 spends 0.1");
  const over = await pay(agent2, E(0.1));
  const prop = over.logs.find((l) => l.name === "SpendProposed");
  check(prop && prop.args.violations === bit("OVER_ACCOUNT_WINDOW"), "agent 2, inside its own budget, would make it 0.2: only a proposal [OVER_ACCOUNT_WINDOW], no money moves");
  check(outcome(await pay(agent2, E(0.02))) === "executed" && await cap() === `${E(0.12)},${DAY},${E(0.12)}`, "exactly up to the cap: executed, 0.12 of 0.12 used");
  check(outcome(await pay(agent2, 1n)) === "proposed", "one wei more: a proposal");
  check(outcome(await pay(agent1, USD(50), { action: "TRANSFER", asset: usd.target })) === "executed", "the AVAX cap leaves the stablecoin alone");

  // Same rule on the UserOp path.
  const n = await nonceOf(F, agent2);
  const op = await agentOp(fieldsOf({ account: F, agent: agent2, to: P[0], amount: E(0.01), nonce: n, deadline: (await now()) + 600n }), agent2);
  const { logs: ol } = await handleOps([op.op]);
  check(ol.some((l) => l.name === "SpendProposed" && (l.args.violations & bit("OVER_ACCOUNT_WINDOW")) !== 0n) && !ol.some((l) => l.name === "SpendExecuted"), "an agent UserOp over the cap becomes a proposal too");

  // No way round it.
  await sess(agent2, FP2);
  check(outcome(await pay(agent2, E(0.01))) === "proposed" && (await cap()).endsWith(`,${E(0.12)}`), "a fresh session resets that agent's budget, not the shared count");
  await ownerModule(F, "setAccountCap", [NATIVE, E(0.13), DAY]);
  check(await cap() === `${E(0.13)},${DAY},${E(0.12)}`, "a new amount keeps the day's count");
  for (const ty of [1, 2]) await ownerCall(F, acctA.interface.encodeFunctionData("uninstallModule", [ty, M, "0x"]));
  for (const ty of [1, 2]) await ownerCall(F, acctA.interface.encodeFunctionData("installModule", [ty, M, "0x"]));
  check(await cap() === `${E(0.13)},${DAY},${E(0.12)}`, "uninstalling and reinstalling the module neither lifts the cap nor resets the count");
  await sess(agent1, FP1); await sess(agent2, FP2);

  // The owner can still say yes; that payment counts.
  const ask = await pay(agent2, E(0.1));
  await ownerModule(F, "approveProposal", [ask.id]);
  const done = await (await mod.connect(relayer).executeApproved(F, ask.id, "0x")).wait();
  check(logsOf(done).some((l) => l.name === "ProposalExecuted") && await cap() === `${E(0.13)},${DAY},${E(0.22)}`, "a payment over the cap goes through once the owner approves it, and counts");
  check(outcome(await pay(agent1, 1n)) === "proposed", "after that nothing more moves without the owner");

  // A failed payment is not counted; the next day starts at 0; removing lifts it.
  await ownerModule(F, "setAccountCap", [usd.target, USD(80), DAY]);
  await (await usd.setFailMode(true)).wait();
  await rejects(() => pay(agent1, USD(50), { action: "TRANSFER", asset: usd.target }), "TokenTransferFailed", "a token that fails: the payment reverts");
  await (await usd.setFailMode(false)).wait();
  check(await cap(usd.target) === `${USD(80)},${DAY},0`, "and is not counted");
  check(outcome(await pay(agent1, USD(50), { action: "TRANSFER", asset: usd.target })) === "executed"
    && outcome(await pay(agent2, USD(50), { action: "TRANSFER", asset: usd.target })) === "proposed", "a stablecoin cap holds both agents too: 50 goes, another 50 of 80 waits");
  await setTime(((await now()) / DAY + 1n) * DAY + 100n);
  check(await cap() === `${E(0.13)},${DAY},0` && outcome(await pay(agent1, E(0.1))) === "executed", "the next day the count starts at 0");
  await ownerModule(F, "setAccountCap", [NATIVE, 0n, 0n]);
  check(await cap() === "0,0,0" && outcome(await pay(agent2, E(0.1))) === "executed", "0 and 0 removes the cap");
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
