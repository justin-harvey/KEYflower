// KEYflower Agent Wallet: two agents, one account, one owner who takes his time.
// (`cd contracts && npm run test:account-cap`)
//
// The shipped desk, relayer and owner code against the real module on an
// in-process chain. Two desks spend from the same smart account:
//
//   1. without a shared cap each spends its own budget: twice the money leaves
//   2. with setAccountCap the second needs the owner, whatever its own budget says
//   3. both sign at the same moment: the later one still ends with the owner, and
//      the owner sees it although the desk had signed it as within every limit
//   4. the owner answers 50 minutes later, and the payment goes through
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ethers } from "ethers";
import { deployWorld } from "../health/wallet-fuzz.mjs";
import { openChain } from "../agent-harness/run.mjs";
import { processWalletOutbox, processDecisionOutbox } from "../scripts/wallet-relay.mjs";
import { plant, identityFingerprint } from "../../keyflower.mjs";
import { fingerprintToBytes16 } from "../../agent/intent-core.mjs";
import * as W from "../../agent/wallet.mjs";
import { createWalletDesk } from "../../agent/wallet-mcp.mjs";
import { createSpendModuleReader } from "../../agent/wallet-chain.mjs";
import { signOwnerDecision } from "../../agent/wallet-owner.mjs";

let pass = 0, fail = 0;
const check = (cond, msg) => { console.log(`  ${cond ? "✓" : "✗"} ${msg}`); if (cond) pass++; else fail++; };
const section = (t) => console.log(`\n${t}`);
const E = (x) => ethers.parseEther(String(x));
const DAY = 86400;

const { provider, request } = await openChain();
const dir = mkdtempSync(join(tmpdir(), "kf-cap-"));
const w = await deployWorld(provider, { seed: "account-cap" });
const { ep, mod, M, relayer, bundler } = w;
const acct = w.accounts[0], chainId = w.chainId.toString();
const ownerFlower = plant({ label: "owner" }), OWNER_FP = identityFingerprint(ownerFlower);
const chainNow = async () => (await provider.getBlock("latest")).timestamp;
const setTime = async (t) => { await request({ method: "evm_setNextBlockTimestamp", params: [t] }); await request({ method: "evm_mine", params: [] }); };
const nextDay = async () => setTime((Math.floor((await chainNow()) / DAY) + 1) * DAY + 100);

async function ownerCall(callData) {
  const u128pair = (hi, lo) => ethers.toBeHex((BigInt(hi) << 128n) | BigInt(lo), 32);
  const op = {
    sender: acct.addr, nonce: await ep.getNonce(acct.addr, 0n), initCode: "0x", callData, accountGasLimits: u128pair(1_500_000, 1_500_000),
    preVerificationGas: 60_000n, gasFees: u128pair(1_000_000_000n, 3_000_000_000n), paymasterAndData: "0x", signature: "0x",
  };
  op.signature = acct.owner.signingKey.sign(await ep.getUserOpHash(op)).serialized;
  await (await ep.connect(bundler).handleOps([op], await bundler.getAddress())).wait();
}
const account = acct.contract.interface;
const ownerModule = (fn, args) => ownerCall(account.encodeFunctionData("execute", [ethers.ZeroHash, ethers.solidityPacked(["address", "uint256", "bytes"], [M, 0, mod.interface.encodeFunctionData(fn, args)])]));
for (const t of [1, 2]) await ownerCall(account.encodeFunctionData("installModule", [t, M, "0x"]));
await nextDay();

// Two agents, each with its own desk, session key, relayer folder and 0.1 a day.
const reader = createSpendModuleReader({ module: M, request });
let nowMs = 0;
const tick = async () => { nowMs = (await chainNow()) * 1000; };
async function agentWithDesk(i) {
  const flower = plant({ label: `desk-${i}` }), session = w.agents[i], outbox = join(dir, `outbox-${i}`), fp = identityFingerprint(flower);
  const policy = {
    kind: W.POLICY_KIND, chainId, module: M, account: acct.addr, agent: session.address, expiresAt: String((await chainNow()) + 30 * DAY), maxIntentTtlSeconds: DAY,
    assets: [{ asset: "native", perTx: E(0.1).toString(), perWindow: E(0.1).toString(), windowSeconds: DAY }], payees: [w.payees[0]],
  };
  const { agent, config } = W.spendSessionConfig(policy, { pqFingerprint: fingerprintToBytes16(fp) });
  await ownerModule("setSession", [agent, config]);
  const desk = createWalletDesk({ flower, policy, statePath: join(dir, `state-${i}.json`), outbox, chain: reader, ownerFingerprint: OWNER_FP, now: () => nowMs,
    guards: { repeatWindowSeconds: 0 } }); // the same bill every day here; the repeat guard has its own tests
  const quiet = { log: () => {}, error: () => {} };
  return {
    desk, fp,
    pay: async (amount, reason) => { await tick(); return desk.callTool("wallet_pay", { to: w.payees[0], amount: E(amount).toString(), reason }); },
    relay: async () => { const r = await processWalletOutbox({ outbox, sessionSigner: session, sender: relayer, chainId, module: M, expectFingerprint: fp, ...quiet }); await tick(); return r; },
    relayDecisions: async () => { const r = await processDecisionOutbox({ outbox, ownerSigner: acct.owner, sender: relayer, chainId, module: M, expectOwnerFingerprint: OWNER_FP, expectAgentFingerprint: fp, ...quiet }); await tick(); return r; },
  };
}
const a = await agentWithDesk(0), b = await agentWithDesk(1);
const paid = async (fn) => { const before = await provider.getBalance(w.payees[0]); const r = await fn(); return { r, got: (await provider.getBalance(w.payees[0])) - before }; };

section("1. Without a shared cap");
{
  const { got } = await paid(async () => { await a.pay(0.1, "bill"); await b.pay(0.1, "bill"); await a.relay(); await b.relay(); });
  check(got === E(0.2), "two agents with 0.1 a day each: 0.2 leaves the account the same day");
}

section("2. The owner caps both together at 0.12 a day");
await nextDay();
await ownerModule("setAccountCap", [ethers.ZeroAddress, E(0.12), DAY]);
{
  const first = await a.pay(0.1, "bill");
  const { got } = await paid(() => a.relay());
  check(first.decision === "allow" && got === E(0.1), "the first agent pays its 0.1");
  await tick();
  const st = (await b.desk.status()).budgets[0];
  check(st.remaining === E(0.1).toString() && st.allAgents.remaining === E(0.02).toString() && st.maxNextSpend === E(0.02).toString(), "the second agent sees that only 0.02 is left for all, before it asks");
  const second = await b.pay(0.1, "bill");
  check(second.decision === "needs-approval" && second.violations.join() === "OVER_ACCOUNT_WINDOW", "its 0.1 needs the owner [OVER_ACCOUNT_WINDOW]");
  const after = await paid(() => b.relay());
  check(after.r[0].status === "proposed" && after.got === 0n, "on-chain it is a proposal; no money moves");
}

section("3. Both sign at the same moment");
await nextDay();
let raced;
{
  const p1 = await a.pay(0.08, "signed first"), p2 = await b.pay(0.08, "signed at the same time");
  check(p1.decision === "allow" && p2.decision === "allow", "neither desk can know of the other: both sign 0.08 as within the limits");
  const { r, got } = await paid(async () => [(await a.relay())[0], (await b.relay())[0]]);
  check(r[0].status === "executed" && r[1].status === "proposed" && got === E(0.08), "the module lets one through and makes the other a proposal: 0.08 paid, not 0.16");
  const list = (await b.desk.callTool("wallet_approvals")).requests;
  raced = list.find((q) => q.intentId === p2.intentId);
  check(raced?.onChainStatus === "Pending" && raced.violations.join() === "OVER_ACCOUNT_WINDOW", "the owner finds it in the list, with the reason");
  const d = signOwnerDecision({ flower: ownerFlower, request: raced, decision: "APPROVE", expectAgentFingerprint: b.fp, now: nowMs });
  const done = await paid(async () => { await b.desk.callTool("wallet_decide", { approval: d.approval }); return b.relayDecisions(); });
  check(done.got === E(0.08), "and approves it: now it is paid");
}

section("4. An owner who answers 50 minutes later");
await nextDay();
{
  await a.pay(0.1, "bill"); await a.relay();
  const q = await b.pay(0.09, "needs the owner"); await b.relay();
  await setTime((await chainNow()) + 50 * 60); await tick();
  const req = (await b.desk.callTool("wallet_approvals")).requests.find((x) => x.intentId === q.intentId);
  check(!!req, "after 50 minutes the request is still there (it used to lapse after 5)");
  const d = signOwnerDecision({ flower: ownerFlower, request: req, decision: "APPROVE", expectAgentFingerprint: b.fp, now: nowMs });
  const { got } = await paid(async () => { await b.desk.callTool("wallet_decide", { approval: d.approval }); return b.relayDecisions(); });
  check(got === E(0.09), "approved, recorded and paid on-chain");
  await setTime((await chainNow()) + DAY + 100); await tick();
  check((await b.desk.callTool("wallet_approvals")).requests.length === 0, "requests nobody answered are gone after a day");
}

rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
