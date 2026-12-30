// KEYflower Agent Wallet M7: stateful fuzz + invariant engine for KeyflowerSpendModule.
//
// Seeded and fully deterministic: one PRNG drives every choice and the shadow
// model owns the chain clock (each block's timestamp is pinned with
// evm_setNextBlockTimestamp, and previews run at the `pending` block, which
// sees the pinned time). The same seed replays the same run byte for byte.
//
// What it drives (real contracts, unmodified): ERC-4337 EntryPoint v0.7.0, two
// OpenZeppelin 5.4 AccountERC7579 smart accounts, one KeyflowerSpendModule
// singleton, two stablecoins, a payable merchant. Three agent session keys
// spend through both paths (relayer `executeSpend` and agent UserOps), the
// owners decide proposals (as the account, by ERC-1271 signature, by M4 PQ
// decision), pull every kill switch, replace sessions, uninstall + reinstall,
// and the clock jumps across window boundaries and session expiries.
//
// What it checks after every step (each one an invariant with its own counter):
//   VERDICT_ORACLE     M1 JS evaluateSpend (+ shadow liveness) == on-chain previewSpend == the real outcome
//   BUDGET_CAP         an autonomous spend never exceeds perTx, nor pushes its window past perWindow
//   NO_DEAD_EXECUTION  nothing executes for a suspended / revoked / paused / uninstalled / replaced session
//   VALUE_CONSERVATION every wei and token unit that left an account is an executed spend or UserOp gas
//   NONCE_MONOTONIC    the agent nonce moves by exactly +1 per accepted intent, never back, never on a refusal
//   PROPOSAL_FSM       None→Pending→{Approved,Rejected}, Approved→{Executed,Rejected}; terminal stays terminal
//   ACCOUNT_ISOLATION  a step on one account never changes another account's module storage or balances
//   STATE_RECONCILE    every on-chain view (sessions, budgets, nonces, flags, proposals) == the shadow model
//   SIM_FIDELITY       a pending-block simulation and the mined transaction agree
//   GAS_BOUND          (M7) each agent UserOp debits exactly its worst-case prefund from the session's
//                      gas allowance and costs no more; agent UserOp gas an account paid <= allowance granted
//   (F3) sponsored agent UserOps: only through a paymaster the owner allowed on that account
//        (VERDICT_ORACLE), the account pays no gas and the sponsor's deposit pays exactly the
//        ops it sponsored (VALUE_CONSERVATION), the allowance still debits the full prefund (GAS_BOUND)
//   COSIGNER_BOUND     (F4) a co-signer decision lands iff the shadow model says it may (live signer,
//                      current serial, PQ attestation, FSM, allowance); what one co-signer serial approved
//                      per asset never exceeds the allowance it was granted; the on-chain co-signer and
//                      allowance views == the model; no agent is ever both an agent and the co-signer
//   ACCOUNT_CAP        what all agents of an account spend together without the owner never passes the
//                      cap he set for that asset and window; the count survives a replaced session, an
//                      uninstall and a new amount; every setAccountCap lands iff the model says it may
//
// Used by contracts/test/wallet-invariants.test.mjs (the M7 gate) and by the
// health harness (contracts/health/run.mjs), which also runs it against
// deliberately broken module builds to prove each invariant can fire.
import { ethers } from "ethers";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import * as W from "../../agent/wallet.mjs";

const CONTRACTS = dirname(dirname(fileURLToPath(import.meta.url)));
export const INVARIANTS = Object.freeze([
  "VERDICT_ORACLE", "BUDGET_CAP", "NO_DEAD_EXECUTION", "VALUE_CONSERVATION", "NONCE_MONOTONIC",
  "PROPOSAL_FSM", "ACCOUNT_ISOLATION", "STATE_RECONCILE", "SIM_FIDELITY", "GAS_BOUND", "COSIGNER_BOUND", "ACCOUNT_CAP",
]);
const ON_CHAIN_BITS = W.SPEND_VIOLATIONS.filter((v) => v.onChain);
const BIT = Object.fromEntries(W.SPEND_VIOLATIONS.map((v) => [v.code, 1n << BigInt(v.bit)]));
const APPROVABLE = W.APPROVABLE_VIOLATION_MASK;
// Bits validateUserOp checks (time-free); the rest only at execution.
const LIVE_BITS = BIT.NO_SESSION | BIT.SESSION_SUSPENDED | BIT.PQ_REVOKED | BIT.ACCOUNT_PAUSED;
const VALIDATION_BITS = BIT.NONCE_MISMATCH | BIT.PQ_ATTESTATION_MISSING | BIT.DEADLINE_AFTER_SESSION
  | BIT.CALL_NOT_ALLOWED | BIT.CALL_VALUE_OVER_MAX | BIT.PAYEE_NOT_ALLOWED | BIT.ASSET_NOT_ALLOWED | BIT.OVER_PER_TX;
const STATUS = ["None", "Pending", "Approved", "Rejected", "Executed"];
const LEGAL = new Set(["None>Pending", "Pending>Approved", "Pending>Rejected", "Approved>Rejected", "Approved>Executed"]);

// ------------------------------------------------------------------ PRNG
function cyrb128(str) {
  let h1 = 1779033703, h2 = 3144134277, h3 = 1013904242, h4 = 2773480762;
  for (let i = 0; i < str.length; i++) {
    const k = str.charCodeAt(i);
    h1 = h2 ^ Math.imul(h1 ^ k, 597399067); h2 = h3 ^ Math.imul(h2 ^ k, 2869860233);
    h3 = h4 ^ Math.imul(h3 ^ k, 951274213); h4 = h1 ^ Math.imul(h4 ^ k, 2716044179);
  }
  h1 = Math.imul(h3 ^ (h1 >>> 18), 597399067); h2 = Math.imul(h4 ^ (h2 >>> 22), 2869860233);
  h3 = Math.imul(h1 ^ (h3 >>> 17), 951274213); h4 = Math.imul(h2 ^ (h4 >>> 19), 2716044179);
  return [(h1 ^ h2 ^ h3 ^ h4) >>> 0, (h2 ^ h1) >>> 0, (h3 ^ h1) >>> 0, (h4 ^ h1) >>> 0];
}
export function prng(seed) {
  let [a, b, c, d] = cyrb128(String(seed));
  const next = () => {
    a >>>= 0; b >>>= 0; c >>>= 0; d >>>= 0;
    const t = (a + b) | 0; a = b ^ (b >>> 9); b = (c + (c << 3)) | 0; c = (c << 21) | (c >>> 11);
    d = (d + 1) | 0; const r = (t + d) | 0; c = (c + r) | 0;
    return (r >>> 0) / 4294967296;
  };
  const r = {
    next,
    int: (n) => Math.floor(next() * n),
    range: (lo, hi) => lo + Math.floor(next() * (hi - lo + 1)),
    chance: (p) => next() < p,
    pick: (arr) => arr[Math.floor(next() * arr.length)],
    big: (max) => (max <= 0n ? 0n : (BigInt(Math.floor(next() * 2 ** 32)) * BigInt(Math.floor(next() * 2 ** 32))) % (max + 1n)),
    bytes: (n) => `0x${Array.from({ length: n }, () => Math.floor(next() * 256).toString(16).padStart(2, "0")).join("")}`,
    weighted: (table) => {
      const total = table.reduce((s, [, w]) => s + w, 0);
      let x = next() * total;
      for (const [v, w] of table) { if ((x -= w) < 0) return v; }
      return table[table.length - 1][0];
    },
  };
  return r;
}

// ------------------------------------------------------------- artifacts
export function walletArtifact(name, dir = join(CONTRACTS, "out", "wallet")) {
  return JSON.parse(readFileSync(join(dir, `${name}.json`), "utf8"));
}

const E = (x) => ethers.parseEther(String(x));
const USD = (x) => BigInt(Math.round(x * 1e6));
const lc = (a) => String(a).toLowerCase();
const u128pair = (hi, lo) => ethers.toBeHex((BigInt(hi) << 128n) | BigInt(lo), 32);

// =========================================================================
// World: a fresh deployment on the given (Hardhat / EDR) provider.
// =========================================================================
export async function deployWorld(provider, { moduleArtifact = null, chainId = 43113n, seed = "world" } = {}) {
  const signers = await Promise.all([0, 1, 2, 3].map((i) => provider.getSigner(i)));
  const [deployer, bundler, relayer] = signers;
  // Deterministic keys per seed, so a failing seed replays with the same addresses.
  const key = (label) => new ethers.Wallet(ethers.keccak256(ethers.toUtf8Bytes(`kf-m7/${seed}/${label}`)));
  const deploy = async (a, args) => {
    const c = await new ethers.ContractFactory(a.abi, a.bytecode, deployer).deploy(...args);
    await c.waitForDeployment();
    return c;
  };
  const ep = await deploy(walletArtifact("EntryPoint"), []);
  const mod = await deploy(moduleArtifact ?? walletArtifact("KeyflowerSpendModule"), []);
  const owners = [key("owner-A"), key("owner-B")];
  const accounts = [];
  for (const [i, o] of owners.entries()) {
    const c = await deploy(walletArtifact("TestERC7579Account"), [ep.target, o.address]);
    accounts.push({ name: "AB"[i], addr: lc(c.target), contract: c, owner: o });
  }
  const usd = await deploy(walletArtifact("MockStablecoin"), []);
  const usd2 = await deploy(walletArtifact("MockStablecoin"), []);
  const merchant = await deploy(walletArtifact("MockMerchant"), []);
  // F3: two sponsoring paymasters; owners allow / disallow them per account.
  const paymasters = [];
  for (let i = 0; i < 2; i++) {
    const p = await deploy(walletArtifact("MockSponsorPaymaster"), [ep.target]);
    await (await p.deposit({ value: E(1_000) })).wait();
    paymasters.push(p);
  }
  for (const a of accounts) {
    await (await deployer.sendTransaction({ to: a.addr, value: E(10_000) })).wait();
    await (await usd.mint(a.addr, USD(1e9))).wait();
    await (await usd2.mint(a.addr, USD(1e9))).wait();
  }
  return {
    provider, chainId, ep, mod, M: lc(mod.target), accounts, usd, usd2, merchant, paymasters, deployer, bundler, relayer,
    agents: [0, 1, 2].map((i) => key(`agent-${i}`)),
    coSigners: [0, 1].map((i) => key(`cosigner-${i}`)),
    payees: [0, 1, 2, 3, 4].map((i) => lc(key(`payee-${i}`).address)),
    BUY: merchant.interface.getFunction("buy").selector,
  };
}

// =========================================================================
// Fuzz run
// =========================================================================
export async function runWalletFuzz({
  provider, seed = "m7", steps = 200, moduleArtifact = null, failFast = false, stopAfterFailures = 0, log = () => {}, maxFailuresKept = 25,
} = {}) {
  const R = prng(seed);
  const w = await deployWorld(provider, { moduleArtifact, seed });
  const { ep, mod, M, usd, usd2, merchant, relayer, bundler, chainId } = w;
  const accts = w.accounts;
  const acctIface = accts[0].contract.interface;
  const IFACES = [mod.interface, ep.interface, acctIface, usd.interface];
  const t0 = Date.now();

  // ------------------------------------------------------------ results
  const inv = Object.fromEntries(INVARIANTS.map((k) => [k, { checks: 0, violations: 0 }]));
  const failures = [];
  let stepNo = 0, curAction = "setup";
  const ok = (name, cond, detail) => {
    inv[name].checks++;
    if (cond) return true;
    inv[name].violations++;
    if (failures.length < maxFailuresKept) failures.push({ invariant: name, step: stepNo, action: curAction, detail: typeof detail === "function" ? detail() : detail });
    if (failFast) throw new Error(`[${name}] step ${stepNo} (${curAction}): ${typeof detail === "function" ? detail() : detail}`);
    return false;
  };
  const stats = { actions: {}, outcomes: {}, decisions: {}, bitCounts: {}, bitsSeen: 0n, paths: { relayer: 0, userop: 0 }, txs: 0, proposals: 0, executedNative: 0n, executedToken: 0n, gasDebited: 0n };
  const bump = (o, k) => { o[k] = (o[k] ?? 0) + 1; };

  // ------------------------------------------------------- error decoding
  const decode = (data) => {
    if (typeof data !== "string" || data.length < 10) return null;
    for (const i of IFACES) { try { const e = i.parseError(data); if (e) return e; } catch {} }
    return null;
  };
  const chainOf = (data) => {
    const out = [];
    let d = data;
    while (d) {
      const e = decode(d);
      if (!e) break;
      out.push(e);
      d = e.name === "FailedOpWithRevert" ? e.args[2] : null;
    }
    return out;
  };
  const revertData = (e) => e?.data ?? e?.info?.error?.data ?? e?.error?.data ?? e?.revert?.data ?? null;
  const errName = (chain) => chain.map((c) => (c.name.startsWith("FailedOp") ? `${c.name}:${String(c.args[1]).slice(0, 4)}` : c.name)).join(">");

  // -------------------------------------------------------------- clock
  const latestTs = async () => BigInt((await provider.getBlock("latest")).timestamp);
  let lastTs = await latestTs();
  let clock = (lastTs / 86400n + 1n) * 86400n + 1000n; // next block's timestamp
  const pin = () => provider.send("evm_setNextBlockTimestamp", [Number(clock)]);
  const mined = () => { lastTs = clock; clock += 1n; stats.txs++; };

  // Simulate at the pinned pending block, then mine the real tx and compare.
  async function simThenSend(txReq, label) {
    await pin();
    let sim = { ok: true, ret: null, chain: [] };
    try {
      sim.ret = await provider.send("eth_call", [{ from: txReq.from, to: txReq.to, data: txReq.data, value: txReq.value ? ethers.toBeHex(txReq.value) : undefined }, "pending"]);
    } catch (e) {
      sim = { ok: false, ret: null, chain: chainOf(revertData(e)) };
    }
    // Hardhat mines a reverting tx but answers eth_sendTransaction with the
    // revert; recover the receipt from the newly mined block in that case.
    const blockBefore = await provider.getBlockNumber();
    let rcpt;
    try {
      const tx = await txReq.signer.sendTransaction({ to: txReq.to, data: txReq.data, value: txReq.value ?? 0n, gasLimit: txReq.gasLimit ?? 6_000_000n });
      try { rcpt = await tx.wait(); } catch (e) { rcpt = e.receipt ?? (await provider.getTransactionReceipt(tx.hash)); }
    } catch (e) {
      const b = await provider.getBlock("latest");
      if (b.number === blockBefore) throw e; // never mined: a harness problem, not a verdict
      rcpt = await provider.getTransactionReceipt(b.transactions[b.transactions.length - 1]);
    }
    mined();
    ok("SIM_FIDELITY", (rcpt.status === 1) === sim.ok, () => `${label}: simulated ${sim.ok ? "success" : errName(sim.chain)}, mined status ${rcpt.status}`);
    return { sim, rcpt, logs: parseLogs(rcpt) };
  }
  function parseLogs(rcpt) {
    const out = [];
    for (const l of rcpt?.logs ?? []) {
      for (const i of [mod.interface, ep.interface]) {
        try { const p = i.parseLog(l); if (p) { out.push({ address: lc(l.address), name: p.name, args: p.args }); break; } } catch {}
      }
    }
    return out;
  }

  // ---------------------------------------------------------- shadow model
  // Account-level storage mirrors; sessions keyed `${account}|${agent}` (storage, not liveness).
  const model = {
    acct: Object.fromEntries(accts.map((a) => [a.addr, { initialized: false, generation: 0n, paused: false, lastSerial: 0n, revoked: new Set(), native: 0n, usd: 0n, usd2: 0n, gasGranted: 0n, agentGasPaid: 0n, cs: null, csHistory: [], paymasters: new Map() }])),
    sessions: new Map(), // key -> { serial, generation, expiresAt, maxIntentTtl, nonce, active, fp, policyHash, policy, ledger: [] }
    budgets: new Map(), // `${account}|${serial}|${asset}` -> { perTx, perWindow, windowSeconds, charges: [{amount, at}] }
    proposals: new Map(), // `${account}|${id}` -> { ... }
    recipients: new Map(), // address -> expected native balance delta
    agentFp: new Map(w.agents.map((a) => [lc(a.address), R.bytes(16)])),
    tokenFail: { [lc(usd.target)]: false, [lc(usd2.target)]: false },
    caps: new Map(), // `${account}|${asset}` -> { perWindow, windowSeconds, charges: [{amount, at}] }, all agents together
    sponsorDeposit: new Map(), // paymaster -> expected EntryPoint deposit
  };
  // F3: a paymaster is allowed iff the owner allowed it in the account's current generation.
  const pmAllowed = (account, pm) => model.acct[account].initialized && model.acct[account].paymasters.get(lc(pm)) === model.acct[account].generation;
  const sKey = (account, agent) => `${account}|${lc(agent)}`;
  const sessionOf = (account, agent) => model.sessions.get(sKey(account, agent)) ?? { serial: 0n, generation: 0n, expiresAt: 0n, maxIntentTtl: 0n, nonce: 0n, active: false, fp: `0x${"00".repeat(16)}`, policyHash: ethers.ZeroHash, policy: null, gasAllowance: 0n };
  const budgetOf = (account, serial, asset) => model.budgets.get(`${account}|${serial}|${lc(asset)}`);
  const usedAt = (b, ts) => {
    if (!b) return 0n;
    const idx = ts / b.windowSeconds;
    return b.charges.filter((c) => c.at / b.windowSeconds === idx).reduce((s, c) => s + c.amount, 0n);
  };
  const liveMask = (account, agent) => {
    const a = model.acct[account];
    const s = sessionOf(account, agent);
    let v = 0n;
    if (s.serial === 0n || !a.initialized || s.generation !== a.generation) v |= BIT.NO_SESSION;
    else {
      if (!s.active) v |= BIT.SESSION_SUSPENDED;
      if (a.revoked.has(s.fp)) v |= BIT.PQ_REVOKED;
    }
    if (a.paused) v |= BIT.ACCOUNT_PAUSED;
    return v;
  };
  // F4: the account's decision co-signer, or null when none is live (removed,
  // never set, module uninstalled since: a reinstall does not revive it).
  const liveCoSigner = (account) => {
    const a = model.acct[account];
    return a.cs && a.cs.signer && a.initialized && a.cs.generation === a.generation ? a.cs : null;
  };
  const accountValue = async (addr) => (await provider.getBalance(addr)) + (await ep.balanceOf(addr));

  // Baseline balances.
  for (const a of accts) {
    model.acct[a.addr].native = await accountValue(a.addr);
    model.acct[a.addr].usd = await usd.balanceOf(a.addr);
    model.acct[a.addr].usd2 = await usd2.balanceOf(a.addr);
  }
  for (const p of w.paymasters) model.sponsorDeposit.set(lc(p.target), await ep.balanceOf(p.target));
  const recipientBase = new Map();
  for (const p of [...w.payees, lc(merchant.target)]) recipientBase.set(p, await provider.getBalance(p));

  // ------------------------------------------------------------ owner ops
  const MODULE_NONCE_KEY = BigInt(M) << 32n;
  const AGENT_OP_COST = W.userOpMaxGasCost({ verificationGasLimit: 1_500_000n, callGasLimit: 1_500_000n, preVerificationGas: 60_000n, maxFeePerGas: 3_000_000_000n });
  const PM_GAS = { verificationGasLimit: 120_000n, postOpGasLimit: 40_000n };
  const SPONSORED_OP_COST = W.userOpMaxGasCost({ verificationGasLimit: 1_500_000n, callGasLimit: 1_500_000n, preVerificationGas: 60_000n, maxFeePerGas: 3_000_000_000n, paymasterVerificationGasLimit: PM_GAS.verificationGasLimit, paymasterPostOpGasLimit: PM_GAS.postOpGasLimit });
  async function makeOp(sender, callData, nonceKey) {
    return {
      sender, nonce: await ep.getNonce(sender, nonceKey), initCode: "0x", callData,
      accountGasLimits: u128pair(1_500_000, 1_500_000), preVerificationGas: 60_000n,
      gasFees: u128pair(1_000_000_000n, 3_000_000_000n), paymasterAndData: "0x", signature: "0x",
    };
  }
  // Charges every UserOperationEvent's actualGasCost to its sender in the model.
  // F3: a sponsored op is charged to its paymaster's deposit, never the account.
  function chargeGas(logs) {
    for (const l of logs) {
      if (l.name === "UserOperationEvent") {
        const s = lc(l.args.sender), pm = lc(l.args.paymaster);
        if (pm !== lc(ethers.ZeroAddress)) model.sponsorDeposit.set(pm, (model.sponsorDeposit.get(pm) ?? 0n) - l.args.actualGasCost);
        else if (model.acct[s]) model.acct[s].native -= l.args.actualGasCost;
      }
    }
  }
  const exec1 = (target, value, data) => acctIface.encodeFunctionData("execute", [ethers.ZeroHash, ethers.solidityPacked(["address", "uint256", "bytes"], [target, value, data])]);
  // Owner UserOp (nonce key 0 = owner ECDSA). Returns { success, chain, logs }.
  async function ownerOp(acct, callData, label) {
    const op = await makeOp(acct.addr, callData, 0n);
    op.signature = acct.owner.signingKey.sign(await ep.getUserOpHash(op)).serialized;
    const r = await simThenSend({ signer: bundler, from: await bundler.getAddress(), to: ep.target, data: ep.interface.encodeFunctionData("handleOps", [[op], await bundler.getAddress()]) }, label);
    chargeGas(r.logs);
    const ev = r.logs.find((l) => l.name === "UserOperationEvent");
    const rr = r.logs.find((l) => l.name === "UserOperationRevertReason");
    return { success: r.rcpt.status === 1 && ev?.args.success === true, chain: rr ? chainOf(rr.args.revertReason) : r.sim.chain, logs: r.logs };
  }
  const ownerModule = (acct, fn, args) => ownerOp(acct, exec1(M, 0, mod.interface.encodeFunctionData(fn, args)), `owner ${fn}`);

  // ----------------------------------------------------- event application
  // Applies mined module events to the model and checks the event-driven invariants.
  function applyEvents(logs, at) {
    for (const l of logs) {
      if (l.address !== M) continue;
      const account = lc(l.args.account ?? "");
      if (l.name === "SpendExecuted" || l.name === "ProposalExecuted") {
        const agent = lc(l.args.agent);
        const s = sessionOf(account, agent);
        const live = liveMask(account, agent);
        const asset = lc(l.args.asset);
        const amount = l.args.amount;
        if (l.name === "SpendExecuted") {
          ok("NO_DEAD_EXECUTION", live === 0n && at < s.expiresAt, () => `SpendExecuted for ${agent}@${account} while ${W.violationsFromMask(live).join(",") || `expired (now ${at} >= ${s.expiresAt})`}`);
          const b = budgetOf(account, s.serial, asset);
          const cap = model.caps.get(`${account}|${asset}`);
          if (cap && amount !== 0n) {
            const before = usedAt(cap, at);
            ok("ACCOUNT_CAP", before + amount <= cap.perWindow, () => `without the owner, the agents of ${account} spent ${before + amount} of ${asset.slice(0, 8)} together, the cap is ${cap.perWindow}`);
          }
          if (amount !== 0n) {
            ok("BUDGET_CAP", b && amount <= b.perTx, () => `autonomous spend ${amount} > perTx ${b?.perTx ?? "(unbudgeted)"}`);
            const before = usedAt(b, at);
            ok("BUDGET_CAP", b && before + amount <= b.perWindow, () => `autonomous spend pushes window to ${before + amount} > perWindow ${b?.perWindow}`);
          }
        } else {
          const p = model.proposals.get(`${account}|${l.args.intentId}`);
          ok("NO_DEAD_EXECUTION", live === 0n && p && p.serial === s.serial && at <= p.deadline,
            () => `ProposalExecuted for ${agent}@${account} while ${W.violationsFromMask(live).join(",") || (p ? `serial ${p.serial}/${s.serial}, deadline ${p.deadline} now ${at}` : "unknown proposal")}`);
        }
        // charge the budget of the current serial, and move value
        const b = budgetOf(account, s.serial, asset);
        if (b && amount !== 0n) b.charges.push({ amount, at });
        if (amount !== 0n) model.caps.get(`${account}|${asset}`)?.charges.push({ amount, at });
        const action = Number(l.args.action);
        if (action === 1) {
          const k = asset === lc(usd.target) ? "usd" : "usd2";
          model.acct[account][k] -= amount;
          stats.executedToken += amount;
        } else {
          model.acct[account].native -= amount;
          const to = lc(l.args.to);
          model.recipients.set(to, (model.recipients.get(to) ?? 0n) + amount);
          stats.executedNative += amount;
        }
      }
      if (l.name === "ProposalApproved" || l.name === "ProposalRejected" || l.name === "ProposalExecuted") {
        const key = `${account}|${l.args.intentId}`;
        const p = model.proposals.get(key);
        const to = l.name === "ProposalApproved" ? "Approved" : l.name === "ProposalRejected" ? "Rejected" : "Executed";
        const from = p?.status ?? "None";
        ok("PROPOSAL_FSM", LEGAL.has(`${from}>${to}`), () => `illegal proposal transition ${from} -> ${to} (${l.args.intentId.slice(0, 10)})`);
        if (p) { p.status = to; p.touched = true; }
      }
    }
  }

  // ------------------------------------------------------------- policies
  function randomPolicy(acct, agent) {
    const native = { asset: "native", perTx: E(R.pick([0.05, 0.1, 0.25, 0.5, 1])).toString(), windowSeconds: R.pick([60, 300, 3600]) };
    native.perWindow = (BigInt(native.perTx) * BigInt(R.range(1, 4))).toString();
    const assets = [native];
    if (R.chance(0.8)) {
      const perTx = USD(R.pick([5, 20, 100]));
      assets.push({ asset: usd.target, perTx: perTx.toString(), perWindow: (perTx * BigInt(R.range(1, 3))).toString(), windowSeconds: R.pick([300, 3600, 86400]) });
    }
    const payees = w.payees.filter(() => R.chance(0.6));
    if (!payees.length) payees.push(w.payees[0]);
    const calls = R.chance(0.7) ? [{ target: merchant.target, selector: w.BUY, maxValue: E(R.pick([0, 0.05, 0.2])).toString() }] : [];
    // M7: ample, a few UserOps' worth (exhaustion is exercised), or omitted (= 0).
    const gas = R.weighted([[E(1), 6], [AGENT_OP_COST * BigInt(R.range(1, 4)) + BigInt(R.int(1000)), 3], [null, 1]]);
    return {
      kind: W.POLICY_KIND, chainId: chainId.toString(), module: M, account: acct.addr, agent: agent.address,
      expiresAt: (clock + BigInt(R.weighted([[600, 1], [3600, 2], [86400, 4], [3 * 86400, 3]]))).toString(),
      maxIntentTtlSeconds: R.pick([120, 600, 3600]),
      ...(gas === null ? {} : { gasAllowance: gas.toString() }),
      assets, payees, calls,
    };
  }

  async function setSession(acct, agent, { reuseRevoked = false } = {}) {
    const a = model.acct[acct.addr];
    const ag = lc(agent.address);
    let fp = model.agentFp.get(ag);
    if (!fp) { fp = R.bytes(16); model.agentFp.set(ag, fp); } // a co-signer key probed as an agent
    if (a.revoked.has(fp) && !reuseRevoked) { fp = R.bytes(16); model.agentFp.set(ag, fp); }
    const policy = randomPolicy(acct, agent);
    const { config } = W.spendSessionConfig(policy, { pqFingerprint: fp });
    const r = await ownerModule(acct, "setSession", [agent.address, config]);
    const expect = a.initialized && !a.revoked.has(fp) && liveCoSigner(acct.addr)?.signer !== ag;
    ok("STATE_RECONCILE", r.success === expect, () => `setSession expected ${expect ? "success" : "failure"}, got ${r.success ? "success" : errName(r.chain)}`);
    if (liveCoSigner(acct.addr)?.signer === ag) {
      ok("COSIGNER_BOUND", !r.success, () => `setSession made the live co-signer ${ag} an agent`);
      bump(stats.outcomes, `setSession:coSigner:${r.success ? "ACCEPTED" : "refused"}`);
    }
    if (r.success) {
      const prev = sessionOf(acct.addr, ag);
      const serial = ++a.lastSerial;
      model.sessions.set(sKey(acct.addr, ag), {
        serial, generation: a.generation, expiresAt: BigInt(policy.expiresAt), maxIntentTtl: BigInt(policy.maxIntentTtlSeconds),
        nonce: prev.nonce, active: true, fp, policyHash: W.spendPolicyHash(policy), policy,
        gasAllowance: BigInt(policy.gasAllowance ?? 0),
      });
      a.gasGranted += BigInt(policy.gasAllowance ?? 0);
      for (const as of policy.assets) {
        const asset = as.asset === "native" ? ethers.ZeroAddress : as.asset;
        model.budgets.set(`${acct.addr}|${serial}|${lc(asset)}`, { perTx: BigInt(as.perTx), perWindow: BigInt(as.perWindow), windowSeconds: BigInt(as.windowSeconds), charges: [] });
      }
    }
    return r;
  }

  // ------------------------------------------------------------- intents
  // A pair whose session is live and unexpired at the next block, if any.
  const livePairs = () => accts.flatMap((acct) => w.agents.map((agent) => ({ acct, agent })))
    .filter(({ acct, agent }) => liveMask(acct.addr, agent.address) === 0n && clock < sessionOf(acct.addr, agent.address).expiresAt);

  // Mostly clean intents on live sessions (amounts straddle the caps), with at
  // most one injected fault, so every verdict path is exercised without the
  // faults masking each other.
  function randomIntent(path = "relayer") {
    const live = livePairs();
    const all = accts.flatMap((a) => w.agents.map((g) => ({ acct: a, agent: g })));
    // Sessions that exist but a kill switch stopped (pause / suspend / revoke): the
    // spends that must bounce. Probed on purpose, or a disabled check goes unseen.
    const stopped = all.filter(({ acct: a, agent: g }) => sessionOf(a.addr, g.address).serial !== 0n && (liveMask(a.addr, g.address) & ~BIT.NO_SESSION) !== 0n);
    const roll = R.next();
    const { acct, agent } = live.length && roll < 0.75 ? R.pick(live) : stopped.length && roll < 0.9 ? R.pick(stopped) : R.pick(all);
    const s = sessionOf(acct.addr, agent.address);
    const pol = s.policy;
    // M7: the UserOp path probes its validation time window on purpose (a
    // too-far deadline must fail validation, unpaid, not revert in execution).
    const fault = path === "userop" && R.chance(0.15) ? "deadlineFar" : R.chance(0.7) ? "none" : R.pick(["nonce", "deadlinePast", "deadlineFar", "deadlineAfterSession", "deadlineNow", "noAttestation", "unlistedPayee", "unbudgetedAsset", "callTarget"]);
    const hasToken = !!(pol && budgetOf(acct.addr, s.serial, usd.target));
    const action = R.weighted([["PAY", 5], ["TRANSFER", hasToken || fault === "unbudgetedAsset" ? 3 : 0.3], ["CALL", pol?.calls?.length ? 2 : 0.3]]);
    const nb = pol ? budgetOf(acct.addr, s.serial, ethers.ZeroAddress) : null;
    const tb = pol ? budgetOf(acct.addr, s.serial, usd.target) : null;
    const pickAmount = (b, fallback) => {
      if (!b) return fallback;
      const used = usedAt(b, clock);
      const remaining = b.perWindow > used ? b.perWindow - used : 0n;
      const v = R.weighted([["small", 6], ["perTx", 2], ["perTx+1", 1], ["remaining", 2], ["remaining+1", 1], ["double", 1], ["rand", 2], ["one", 1]]);
      const amt = { small: b.perTx / BigInt(R.range(2, 6)), perTx: b.perTx, "perTx+1": b.perTx + 1n, remaining, "remaining+1": remaining + 1n, double: b.perTx * 2n, rand: R.big(b.perTx * 3n), one: 1n }[v];
      return amt === 0n ? 1n : amt;
    };
    const allowed = pol?.payees?.map(lc) ?? [];
    const unlisted = w.payees.filter((p) => !allowed.includes(p));
    const payee = fault === "unlistedPayee" && unlisted.length ? R.pick(unlisted)
      : allowed.length && R.chance(0.92) ? R.pick(allowed) : R.pick(w.payees);
    let f;
    if (action === "PAY") f = { action, to: payee, amount: pickAmount(nb, E(0.1)) };
    else if (action === "TRANSFER") {
      const asset = fault === "unbudgetedAsset" || !hasToken ? usd2.target : usd.target;
      f = { action, asset, to: payee, amount: asset === usd.target ? pickAmount(tb, USD(10)) : USD(R.range(1, 50)) };
    } else {
      const target = fault === "callTarget" ? R.pick(w.payees) : merchant.target;
      const maxV = pol?.calls?.[0] ? BigInt(pol.calls[0].maxValue) : 0n;
      const amount = R.weighted([[0n, 3], [maxV, 2], [maxV + 1n, 1], [pickAmount(nb, E(0.01)), 1]]);
      f = { action, to: target, amount, data: merchant.interface.encodeFunctionData("buy", [R.int(1000), R.bytes(R.int(40))]) };
    }
    const ttl = s.maxIntentTtl || 600n;
    let nonce = s.nonce;
    if (fault === "nonce") nonce = R.pick([s.nonce + 1n, s.nonce > 0n ? s.nonce - 1n : s.nonce + 2n, BigInt(R.int(50)) + s.nonce + 2n]);
    let deadline = clock + BigInt(R.range(1, Number(ttl)));
    if (deadline > s.expiresAt && s.expiresAt > clock) deadline = s.expiresAt; // clean intents stay inside the session
    if (fault === "deadlinePast") deadline = clock - BigInt(R.range(1, 30));
    else if (fault === "deadlineFar") deadline = clock + ttl + BigInt(R.range(1, 100));
    else if (fault === "deadlineAfterSession") deadline = s.expiresAt + 1n;
    else if (fault === "deadlineNow") deadline = clock;
    const fields = {
      chainId: chainId.toString(), module: M, account: acct.addr, agent: agent.address, action, asset: f.asset,
      to: f.to, amount: f.amount.toString(), data: f.data, nonce: nonce.toString(), deadline: (deadline > 0n ? deadline : 1n).toString(),
    };
    const att = fault === "noAttestation" ? ethers.ZeroHash : R.bytes(32);
    return { acct, agent, fields, att };
  }
  function tupleOf(fields, att) {
    const it = W.normalizeSpendFields(fields);
    return {
      account: it.account, agent: it.agent, action: W.spendActionByName(it.action).id, asset: it.asset, to: it.to, amount: BigInt(it.amount),
      selector: it.selector, dataHash: it.dataHash, pqAttestation: att, nonce: BigInt(it.nonce), deadline: BigInt(it.deadline),
    };
  }
  // The oracle: what the module must say at timestamp `ts` (independent of the chain).
  function expectedMask(acct, agent, fields, att, ts) {
    const live = liveMask(acct.addr, agent.address);
    if (live & BIT.NO_SESSION) return live;
    const s = sessionOf(acct.addr, agent.address);
    const spent = [];
    for (const [k, b] of model.budgets) {
      const [acc, ser, asset] = k.split("|");
      if (acc === acct.addr && BigInt(ser) === s.serial) for (const c of b.charges) spent.push({ asset, amount: c.amount.toString(), at: c.at.toString() });
    }
    const accountCaps = [...model.caps].filter(([k]) => k.startsWith(`${acct.addr}|`))
      .map(([k, c]) => ({ asset: k.split("|")[1], perWindow: c.perWindow, windowSeconds: c.windowSeconds, spent: usedAt(c, ts) }));
    const js = W.evaluateSpend(fields, s.policy, { reason: "fuzz", spent, accountCaps, expectNonce: s.nonce.toString(), now: Number(ts) * 1000 });
    let m = W.violationMask(js, { onChainOnly: true }) | live;
    if (att === ethers.ZeroHash) m |= BIT.PQ_ATTESTATION_MISSING;
    return m;
  }
  const decisionOf = (mask) => (mask === 0n ? "allow" : (mask & ~APPROVABLE) === 0n ? "needs-approval" : "refuse");

  // Records a newly accepted intent (nonce +1, maybe a proposal).
  function accepted(acct, agent, fields, id, proposed, mask) {
    const s = model.sessions.get(sKey(acct.addr, agent.address));
    s.nonce = BigInt(fields.nonce) + 1n;
    if (proposed) {
      stats.proposals++;
      const it = W.normalizeSpendFields(fields);
      model.proposals.set(`${acct.addr}|${id}`, {
        id, account: acct.addr, agent: lc(agent.address), status: "Pending", deadline: BigInt(fields.deadline), serial: s.serial,
        action: W.spendActionByName(it.action).id, asset: lc(it.asset), to: it.to, amount: BigInt(it.amount), data: it.data, violations: mask, touched: true,
      });
    }
  }

  async function agentSpend(path) {
    const { acct, agent, fields, att } = randomIntent(path);
    const badSig = R.chance(path === "userop" ? 0.1 : 0.05);
    const signer = badSig ? R.pick(w.agents.filter((a) => a !== agent)) : agent;
    const tuple = tupleOf(fields, att);
    const data = W.normalizeSpendFields(fields).data;
    // The M1 encoders refuse a zero attestation (as they should); a hostile or
    // buggy client could still send one, so that fault goes out as raw ABI.
    const raw = att === ethers.ZeroHash;
    const id = raw ? await mod.hashSpendIntent(tuple) : W.spendDigest(fields, att);
    const enc = {
      preview: () => (raw ? mod.interface.encodeFunctionData("previewSpend", [tuple, data]) : W.encodePreviewSpendCalldata(fields, att)),
      execute: (sig) => (raw ? mod.interface.encodeFunctionData("executeSpend", [tuple, data, sig]) : W.encodeExecuteSpendCalldata(fields, att, sig)),
      userOp: () => (raw ? exec1(M, 0, mod.interface.encodeFunctionData("executeUserOpSpend", [tuple, data])) : W.encodeSpendUserOpCallData(fields, att)),
    };
    const sBefore = sessionOf(acct.addr, agent.address).nonce;
    const ts = clock;
    const expect = expectedMask(acct, agent, fields, att, ts);
    for (const v of ON_CHAIN_BITS) if (expect & (1n << BigInt(v.bit))) { stats.bitsSeen |= 1n << BigInt(v.bit); bump(stats.bitCounts, v.code); }
    bump(stats.decisions, decisionOf(expect));

    // Three-way oracle, leg 1: previewSpend at the pinned pending block.
    await pin();
    const preview = BigInt(await provider.send("eth_call", [{ to: M, data: enc.preview() }, "pending"]));
    ok("VERDICT_ORACLE", preview === expect, () => `previewSpend [${W.violationsFromMask(preview).join(",") || "-"}] != oracle [${W.violationsFromMask(expect).join(",") || "-"}] (${fields.action} ${fields.amount})`);
    const tokenFails = fields.action === "TRANSFER" && model.tokenFail[lc(fields.asset)];

    if (path === "relayer") {
      stats.paths.relayer++;
      const sig = signer.signingKey.sign(id).serialized;
      const r = await simThenSend({ signer: relayer, from: await relayer.getAddress(), to: M, data: enc.execute(sig) }, "executeSpend");
      let outcome;
      if (r.rcpt.status !== 1) outcome = errName(r.sim.chain);
      else outcome = r.logs.some((l) => l.name === "SpendExecuted") ? "executed" : r.logs.some((l) => l.name === "SpendProposed") ? "proposed" : "?";
      const want = badSig ? "BadAgentSignature"
        : decisionOf(expect) === "refuse" ? "SpendRefused"
          : decisionOf(expect) === "allow" ? (tokenFails ? "TokenTransferFailed" : "executed") : "proposed";
      if (want === "SpendRefused" && outcome === "SpendRefused") {
        const got = r.sim.chain.find((c) => c.name === "SpendRefused").args[0];
        ok("VERDICT_ORACLE", got === expect, () => `SpendRefused [${W.violationsFromMask(got)}] != oracle [${W.violationsFromMask(expect)}]`);
      }
      ok("VERDICT_ORACLE", outcome === want, () => `relayer ${fields.action}: outcome ${outcome}, oracle ${want} [${W.violationsFromMask(expect).join(",") || "-"}]`);
      bump(stats.outcomes, `relayer:${outcome}`);
      applyEvents(r.logs, ts);
      if (outcome === "executed" || outcome === "proposed") accepted(acct, agent, fields, id, outcome === "proposed", expect);
    } else {
      stats.paths.userop++;
      const op = await makeOp(acct.addr, enc.userOp(), MODULE_NONCE_KEY);
      // F3: some ops go through a paymaster (allowed on this account or not).
      const pm = R.chance(0.4) ? lc(R.pick(w.paymasters).target) : null;
      if (pm) op.paymasterAndData = W.encodePaymasterAndData({ paymaster: pm, ...PM_GAS });
      const opCost = pm ? SPONSORED_OP_COST : AGENT_OP_COST;
      const uoh = await ep.getUserOpHash(op);
      op.signature = signer.signingKey.sign(W.spendUserOpDigest({ chainId, module: M }, id, uoh)).serialized;
      const r = await simThenSend({ signer: bundler, from: await bundler.getAddress(), to: ep.target, data: ep.interface.encodeFunctionData("handleOps", [[op], await bundler.getAddress()]) }, "handleOps(agent)");
      chargeGas(r.logs);
      let outcome;
      if (r.rcpt.status !== 1) {
        const fo = r.sim.chain[0];
        outcome = r.sim.chain.some((c) => c.name === "GasAllowanceExceeded") ? "rejected:gas"
          : fo ? `rejected:${String(fo.args[1]).slice(0, 4)}` : "rejected:?";
      } else {
        const ev = r.logs.find((l) => l.name === "UserOperationEvent");
        outcome = r.logs.some((l) => l.name === "SpendExecuted") ? "executed" : r.logs.some((l) => l.name === "SpendProposed") ? "proposed"
          : ev && !ev.args.success ? "failed" : "?";
      }
      // UserOp expectation: validation (time-free) → signature → gas allowance (M7)
      // → validUntil / validAfter (M7: = the execution-phase time checks) → execution.
      const live = liveMask(acct.addr, agent.address);
      const validatorInstalled = model.acct[acct.addr].initialized; // uninstall removes both module types here
      const vMask = live !== 0n ? live : expect & VALIDATION_BITS;
      const s = sessionOf(acct.addr, agent.address);
      const dl = BigInt(fields.deadline);
      const validUntil = dl < s.expiresAt - 1n ? dl : s.expiresAt - 1n;
      const validAfter = dl > s.maxIntentTtl ? dl - s.maxIntentTtl : 0n;
      let want;
      if (!validatorInstalled) want = "rejected:AA24";
      else if (pm && !pmAllowed(acct.addr, pm)) want = "rejected:AA23";
      else if ((vMask & ~APPROVABLE) !== 0n) want = "rejected:AA23";
      else if (badSig) want = "rejected:AA24";
      else if ((s.gasAllowance ?? 0n) < opCost) want = "rejected:gas";
      else if (ts > validUntil || ts < validAfter) want = "rejected:AA22";
      else if (decisionOf(expect) === "refuse") want = "failed";
      else if (decisionOf(expect) === "allow") want = tokenFails ? "failed" : "executed";
      else want = "proposed";
      ok("VERDICT_ORACLE", outcome === want, () => `userop${pm ? " (sponsored)" : ""} ${fields.action}: outcome ${outcome}, oracle ${want} [${W.violationsFromMask(expect).join(",") || "-"}]`);
      bump(stats.outcomes, `userop:${outcome}`);
      if (pm) bump(stats.outcomes, `sponsored:${pmAllowed(acct.addr, pm) ? "allowed" : "notAllowed"}:${outcome}`);
      // GAS_BOUND: an included op debited exactly its max cost and cost no more;
      // a rejected one (the whole handleOps reverts) debited nothing.
      const ev = r.logs.find((l) => l.name === "UserOperationEvent" && lc(l.args.sender) === acct.addr);
      const chainAllowance = (await mod.getSession(acct.addr, agent.address)).gasAllowance;
      const a = model.acct[acct.addr];
      if (ev) {
        s.gasAllowance = (s.gasAllowance ?? 0n) - opCost;
        if (!pm) a.agentGasPaid += ev.args.actualGasCost;
        ok("GAS_BOUND", ev.args.actualGasCost <= opCost, () => `agent UserOp cost ${ev.args.actualGasCost} > its max ${opCost}`);
        ok("VALUE_CONSERVATION", lc(ev.args.paymaster) === (pm ?? lc(ethers.ZeroAddress)), () => `UserOp paid by ${ev.args.paymaster}, model ${pm ?? "the account"}`);
        stats.gasDebited += opCost;
      }
      if (s.serial) ok("GAS_BOUND", chainAllowance === (s.gasAllowance ?? 0n), () => `gas allowance chain ${chainAllowance} model ${s.gasAllowance} after ${outcome}`);
      ok("GAS_BOUND", a.agentGasPaid <= a.gasGranted, () => `${acct.name} paid ${a.agentGasPaid} wei of agent UserOp gas, only ${a.gasGranted} was ever granted`);
      applyEvents(r.logs, ts);
      if (outcome === "executed" || outcome === "proposed") accepted(acct, agent, fields, id, outcome === "proposed", expect);
    }
    const sAfter = (await mod.getSession(acct.addr, agent.address)).nonce;
    const wantNonce = sessionOf(acct.addr, agent.address).nonce;
    ok("NONCE_MONOTONIC", sAfter === wantNonce && sAfter >= sBefore && sAfter - sBefore <= 1n, () => `nonce ${sBefore} -> ${sAfter}, model ${wantNonce}`);
    return { acct };
  }

  // A previously accepted intent submitted again (same signature): must be refused.
  async function replay() {
    const pairs = accts.flatMap((acct) => w.agents.map((agent) => ({ acct, agent }))).filter((x) => sessionOf(x.acct.addr, x.agent.address).nonce > 0n);
    if (!pairs.length) return agentSpend("relayer");
    const { acct, agent } = R.pick(pairs);
    // A fresh, otherwise valid intent at an already-consumed nonce.
    const s = sessionOf(acct.addr, agent.address);
    const fields = { chainId: chainId.toString(), module: M, account: acct.addr, agent: agent.address, action: "PAY", to: w.payees[0], amount: "1", nonce: (s.nonce - 1n).toString(), deadline: (clock + 60n).toString() };
    const att = R.bytes(32);
    const sig = agent.signingKey.sign(W.spendDigest(fields, att)).serialized;
    const r = await simThenSend({ signer: relayer, from: await relayer.getAddress(), to: M, data: W.encodeExecuteSpendCalldata(fields, att, sig) }, "replay");
    ok("NONCE_MONOTONIC", r.rcpt.status !== 1, () => `an intent at a spent nonce ${fields.nonce} was accepted`);
    applyEvents(r.logs, lastTs);
    bump(stats.outcomes, `replay:${r.rcpt.status === 1 ? "ACCEPTED" : "refused"}`);
    return { acct };
  }

  // Intents the M1 encoder would never build (forbidden selector, mismatched
  // dataHash, self-payment): must be refused as InvalidIntent on both paths.
  async function malformed() {
    const acct = R.pick(accts);
    const agent = R.pick(w.agents);
    const s = sessionOf(acct.addr, agent.address);
    const kind = R.pick(["approveSelector", "transferFromSelector", "dataHashMismatch", "payToSelf", "payWithData"]);
    curAction = `malformed:${kind}`;
    const iface = new ethers.Interface(["function approve(address,uint256)", "function transferFrom(address,address,uint256)"]);
    let data = "0x";
    const t = { account: acct.addr, agent: agent.address, action: 2, asset: ethers.ZeroAddress, to: lc(usd.target), amount: 0n, selector: "0x00000000", dataHash: ethers.ZeroHash, pqAttestation: R.bytes(32), nonce: s.nonce, deadline: clock + 60n };
    if (kind === "approveSelector") data = iface.encodeFunctionData("approve", [w.payees[0], ethers.MaxUint256]);
    else if (kind === "transferFromSelector") data = iface.encodeFunctionData("transferFrom", [acct.addr, w.payees[0], 1n]);
    else if (kind === "dataHashMismatch") { data = merchant.interface.encodeFunctionData("buy", [1, "0x"]); t.to = lc(merchant.target); }
    else if (kind === "payToSelf") { t.action = 0; t.to = acct.addr; t.amount = 1n; }
    else { t.action = 0; t.to = w.payees[0]; t.amount = 1n; data = "0x12345678"; }
    if (data !== "0x") { t.selector = data.slice(0, 10); t.dataHash = kind === "dataHashMismatch" ? R.bytes(32) : ethers.keccak256(data); }
    const id = await mod.hashSpendIntent(t);
    const sig = agent.signingKey.sign(id).serialized;
    const r = await simThenSend({ signer: relayer, from: await relayer.getAddress(), to: M, data: mod.interface.encodeFunctionData("executeSpend", [t, data, sig]) }, "malformed");
    const outcome = r.rcpt.status === 1 ? "ACCEPTED" : errName(r.sim.chain);
    ok("VERDICT_ORACLE", outcome === "InvalidIntent", () => `malformed ${kind}: outcome ${outcome}, oracle InvalidIntent`);
    bump(stats.outcomes, `malformed:${outcome}`);
    applyEvents(r.logs, lastTs);
    return { acct };
  }

  // ------------------------------------------------------------ owner side
  function pickProposal(pred = () => true) {
    const ps = [...model.proposals.values()].filter(pred);
    return ps.length ? R.pick(ps) : null;
  }
  async function decide(force = {}) {
    const roll = R.next();
    const how = force.how ?? R.weighted([["direct", 1], ["bySig", 1], ["pq", 1], ["pqSig", 1], ["crossAccount", 1.5]]);
    // A forged cross-account decision is aimed at a proposal that could really be
    // decided, so a module that skips the signer check is caught, not masked by the FSM.
    const decidable = (x) => x.status === "Pending" && clock <= x.deadline;
    let p = force.p ?? (how === "crossAccount" ? pickProposal(decidable) : null)
      ?? (roll < 0.7 ? pickProposal(decidable) : null)
      ?? pickProposal((x) => (roll < 0.9 ? x.status === "Pending" || x.status === "Approved" : true));
    if (!p) return { acct: accts[0] };
    const acct = accts.find((a) => a.addr === p.account);
    const approve = force.approve ?? (how === "crossAccount" && decidable(p) ? true : R.chance(0.65));
    const att = R.bytes(32);
    const from = p.status;
    const expectOk = approve ? from === "Pending" && clock <= p.deadline : from === "Pending" || from === "Approved";
    let success, label = `${approve ? "approve" : "deny"}:${how}`;
    if (how === "direct" || how === "pq") {
      const r = how === "direct"
        ? await ownerModule(acct, approve ? "approveProposal" : "rejectProposal", [p.id])
        : await ownerModule(acct, "decideProposalWithPq", [p.id, approve, att]);
      applyEvents(r.logs, lastTs);
      success = r.success;
    } else {
      const other = accts.find((a) => a !== acct);
      // crossAccount: the owner of the OTHER account signs a decision for this one (must fail).
      const signerAcct = how === "crossAccount" ? other : acct;
      const where = { chainId, module: M, account: acct.addr };
      let data;
      if (how === "bySig" && approve) {
        data = mod.interface.encodeFunctionData("approveProposalBySig", [acct.addr, p.id, signerAcct.owner.signingKey.sign(W.spendApprovalDigest(where, p.id)).serialized]);
      } else {
        data = mod.interface.encodeFunctionData("decideProposalBySig", [acct.addr, p.id, approve, att, signerAcct.owner.signingKey.sign(W.spendDecisionDigest(where, p.id, approve, att)).serialized]);
      }
      const r = await simThenSend({ signer: relayer, from: await relayer.getAddress(), to: M, data }, label);
      applyEvents(r.logs, lastTs);
      success = r.rcpt.status === 1;
      if (how === "crossAccount") {
        ok("ACCOUNT_ISOLATION", !success, () => `account ${other.name}'s owner decided a proposal on account ${acct.name}`);
        bump(stats.outcomes, `decide:crossAccount:${success ? "ACCEPTED" : "refused"}`);
        return { acct };
      }
      ok("PROPOSAL_FSM", success === expectOk, () => `${label} on ${from} (deadline ${p.deadline}, now ${lastTs}): expected ${expectOk}, got ${success}`);
      bump(stats.outcomes, `${label}:${success ? "ok" : "refused"}`);
      if (success && approve && !force.p && R.chance(0.6)) await executeApproved({ p });
      return { acct };
    }
    ok("PROPOSAL_FSM", success === expectOk, () => `${label} on ${from}: expected ${expectOk}, got ${success}`);
    bump(stats.outcomes, `${label}:${success ? "ok" : "refused"}`);
    // The decision relayer executes right after an APPROVE lands (M4 flow).
    if (success && approve && !force.p && R.chance(0.6)) await executeApproved({ p });
    return { acct };
  }

  async function executeApproved(force = {}) {
    const roll = R.next();
    const p = force.p ?? (roll < 0.75 ? pickProposal((x) => x.status === "Approved" && clock <= x.deadline) : null)
      ?? pickProposal((x) => (roll < 0.9 ? x.status === "Approved" : true));
    if (!p) return { acct: accts[0] };
    const acct = accts.find((a) => a.addr === p.account);
    const s = sessionOf(p.account, p.agent);
    const live = liveMask(p.account, p.agent);
    const wrongData = p.action === 2 && R.chance(0.15);
    const data = wrongData ? `${p.data}00` : p.action === 2 ? p.data : "0x";
    const tokenFails = p.action === 1 && model.tokenFail[p.asset];
    const want = p.status !== "Approved" ? "ProposalNotApproved" : clock > p.deadline ? "ProposalExpired"
      : live !== 0n || s.serial !== p.serial ? "ApprovalVoid" : wrongData ? "InvalidIntent" : tokenFails ? "TokenTransferFailed" : "executed";
    const ts = clock;
    const r = await simThenSend({ signer: relayer, from: await relayer.getAddress(), to: M, data: mod.interface.encodeFunctionData("executeApproved", [acct.addr, p.id, data]) }, "executeApproved");
    const outcome = r.rcpt.status === 1 ? "executed" : errName(r.sim.chain);
    ok("VERDICT_ORACLE", outcome === want, () => `executeApproved on ${p.status}: outcome ${outcome}, oracle ${want}`);
    bump(stats.outcomes, `executeApproved:${outcome}`);
    applyEvents(r.logs, ts);
    return { acct };
  }

  async function killSwitch(force = {}) {
    const acct = force.acct ?? R.pick(accts);
    const a = model.acct[acct.addr];
    // Half the time the owner repairs the most broken thing on this account
    // (reinstall, unpause, fresh session, token back on), so every link is
    // exercised both broken and restored rather than drifting into all-dead.
    const deadAgents = w.agents.filter((ag) => liveMask(acct.addr, ag.address) !== 0n || clock >= sessionOf(acct.addr, ag.address).expiresAt);
    const failingToken = [usd, usd2].find((t) => model.tokenFail[lc(t.target)]);
    const heal = !a.initialized ? "install" : a.paused ? "unpause" : failingToken ? "tokenFail" : deadAgents.length >= 2 ? "setSession" : null;
    const kind = force.kind ? force.kind : heal && R.chance(0.6) ? heal
      : R.weighted([["suspend", 2], ["revoke", 1.5], ["pause", 1.5], ["unpause", 1], ["uninstall", 0.7], ["install", 1], ["setSession", 5], ["tokenFail", 1], ["gasTopUp", 1.5], ["paymaster", 1.5]]);
    curAction = `kill:${kind}`;
    if (kind === "suspend") {
      const ag = force.agent ?? R.pick(w.agents);
      const r = await ownerModule(acct, "suspendAgent", [ag.address]);
      ok("STATE_RECONCILE", r.success, "suspendAgent failed");
      const s = model.sessions.get(sKey(acct.addr, ag.address));
      if (s) s.active = false;
    } else if (kind === "revoke") {
      const ag = force.agent ?? R.pick(w.agents);
      const fp = sessionOf(acct.addr, ag.address).serial ? sessionOf(acct.addr, ag.address).fp : model.agentFp.get(lc(ag.address));
      const r = await ownerModule(acct, "revokePqFingerprint", [fp]);
      ok("STATE_RECONCILE", r.success, "revokePqFingerprint failed");
      a.revoked.add(fp);
    } else if (kind === "pause" || kind === "unpause") {
      const r = await ownerModule(acct, "setPaused", [kind === "pause"]);
      ok("STATE_RECONCILE", r.success, "setPaused failed");
      a.paused = kind === "pause";
    } else if (kind === "uninstall") {
      if (!a.initialized) return { acct };
      for (const t of [1, 2]) {
        const r = await ownerOp(acct, acctIface.encodeFunctionData("uninstallModule", [t, M, "0x"]), `uninstall ${t}`);
        ok("STATE_RECONCILE", r.success, () => `uninstall type ${t} failed: ${errName(r.chain)}`);
        a.initialized = false; a.paused = false; a.generation += 1n;
      }
    } else if (kind === "install") {
      if (a.initialized) return { acct };
      for (const t of [1, 2]) {
        const r = await ownerOp(acct, acctIface.encodeFunctionData("installModule", [t, M, "0x"]), `install ${t}`);
        ok("STATE_RECONCILE", r.success, () => `install type ${t} failed: ${errName(r.chain)}`);
      }
      a.initialized = true;
    } else if (kind === "gasTopUp") {
      const ag = force.agent ?? R.pick(w.agents);
      const amt = R.pick([0n, AGENT_OP_COST, AGENT_OP_COST * 3n + 7n, E(0.5)]);
      const r = await ownerModule(acct, "setGasAllowance", [ag.address, amt]);
      const s = model.sessions.get(sKey(acct.addr, ag.address));
      const expect = !!s && s.serial !== 0n;
      ok("STATE_RECONCILE", r.success === expect, () => `setGasAllowance expected ${expect ? "success" : "InvalidSessionConfig"}, got ${r.success ? "success" : errName(r.chain)}`);
      if (r.success) { s.gasAllowance = amt; a.gasGranted += amt; }
    } else if (kind === "paymaster") {
      const pm = lc((force.pm ?? R.pick(w.paymasters)).target);
      const allow = force.allow ?? R.chance(0.7);
      const r = await ownerModule(acct, "setAgentPaymaster", [pm, allow]);
      ok("STATE_RECONCILE", r.success === a.initialized, () => `setAgentPaymaster expected ${a.initialized ? "success" : "NotInitialized"}, got ${r.success ? "success" : errName(r.chain)}`);
      if (r.success) { if (allow) a.paymasters.set(pm, a.generation); else a.paymasters.delete(pm); }
    } else if (kind === "setSession") {
      const dead = w.agents.filter((ag) => liveMask(acct.addr, ag.address) !== 0n || clock >= sessionOf(acct.addr, ag.address).expiresAt);
      await setSession(acct, force.agent ?? (dead.length && R.chance(0.8) ? R.pick(dead) : R.pick(w.agents)), { reuseRevoked: R.chance(0.1) });
    } else {
      const tok = kind === heal && failingToken ? failingToken : R.pick([usd, usd2]);
      const on = !model.tokenFail[lc(tok.target)];
      await pin();
      await (await tok.setFailMode(on, { gasLimit: 100_000n })).wait();
      mined();
      model.tokenFail[lc(tok.target)] = on;
      return { acct: null };
    }
    return { acct };
  }

  // Macro action: the owner approves a proposal, then pulls a kill switch on
  // that agent / account (or replaces its session) before anyone executes it.
  // The approved proposal must now be void (ApprovalVoid), never executed.
  async function raceKill() {
    const p = pickProposal((x) => x.status === "Pending" && clock + 3n <= x.deadline && liveMask(x.account, x.agent) === 0n);
    if (!p) return agentSpend("relayer");
    const acct = accts.find((a) => a.addr === p.account);
    const agent = w.agents.find((a) => lc(a.address) === p.agent);
    await decide({ p, approve: true, how: R.pick(["direct", "pq", "pqSig"]) });
    const kind = R.pick(["suspend", "revoke", "pause", "setSession", "uninstall"]);
    await killSwitch({ acct, kind, agent });
    curAction = `race:${kind}`;
    await executeApproved({ p });
    return { acct };
  }

  // ------------------------------------------------- F4 decision co-signer
  // Owner registers, replaces or removes the account's co-signer. Candidates:
  // two dedicated keys plus agent2 (refused while it has ever held a session on
  // this account; once registered, setSession for it must be refused).
  const wallets = new Map([...w.agents, ...w.coSigners].map((k) => [lc(k.address), k]));
  const CS_ASSETS = () => [ethers.ZeroAddress, lc(usd.target), lc(usd2.target)];
  const CS_AMOUNT = { [ethers.ZeroAddress]: () => E(R.pick([0.3, 1, 2, 5, 20])), usd: () => USD(R.pick([30, 120, 400, 1000])) };
  async function setCoSigner(force = {}) {
    const acct = force.acct ?? R.pick(accts);
    const a = model.acct[acct.addr];
    const kind = force.kind ?? R.weighted([["register", 6], ["remove", 1], ["badConfig", 1]]);
    curAction = `coSet:${kind}`;
    let signer = ethers.ZeroAddress, assets = [], allowances = [], valid = true;
    if (kind !== "remove") {
      signer = lc(force.signer ?? R.weighted([[w.coSigners[0].address, 4], [w.coSigners[1].address, 3], [w.agents[2].address, 1.5], [w.agents[0].address, 0.7]]));
      assets = CS_ASSETS().filter(() => R.chance(0.6));
      if (!assets.length) assets.push(ethers.ZeroAddress);
      allowances = assets.map((as) => (as === ethers.ZeroAddress ? CS_AMOUNT[as]() : CS_AMOUNT.usd()));
      if (kind === "badConfig") {
        const bad = R.pick(["zeroAllowance", "duplicate", "selfAsset", "lengths"]);
        curAction = `coSet:badConfig:${bad}`;
        if (bad === "zeroAllowance") allowances[0] = 0n;
        else if (bad === "duplicate") { assets.push(assets[0]); allowances.push(1n); }
        else if (bad === "selfAsset") { assets.push(acct.addr); allowances.push(1n); }
        else allowances.push(1n);
        valid = false;
      }
    }
    const wasAgent = signer !== ethers.ZeroAddress && sessionOf(acct.addr, signer).serial !== 0n;
    const expect = a.initialized && valid && !wasAgent;
    const r = await ownerModule(acct, "setDecisionCoSigner", [signer, assets, allowances]);
    ok("COSIGNER_BOUND", r.success === expect, () => `setDecisionCoSigner(${kind}${wasAgent ? ", signer was an agent" : ""}) expected ${expect ? "success" : "failure"}, got ${r.success ? "success" : errName(r.chain)}`);
    bump(stats.outcomes, `coSet:${kind}${wasAgent ? ":wasAgent" : ""}:${r.success ? "ok" : "refused"}`);
    if (r.success) {
      const serial = ++a.lastSerial;
      const left = Object.fromEntries(assets.map((as, i) => [as, allowances[i]]));
      a.cs = { signer: signer === ethers.ZeroAddress ? null : signer, serial, generation: a.generation, left, granted: { ...left }, approved: {} };
      if (a.cs.signer) a.csHistory.push({ signer, serial });
      // Cross-role probe: the new co-signer is now offered a session (must be refused).
      if (a.cs.signer && !force.noProbe && R.chance(0.4)) await setSession(acct, wallets.get(signer));
    }
    return { acct };
  }

  // The relayer submits a co-signer decision. Variants: the live co-signer
  // (good), a key that is not it, a stale (key, serial) from before a
  // replacement, the right key over the wrong serial, and a zero PQ attestation.
  async function coSignerDecide() {
    const roll = R.next();
    const fits = (x) => { const c = liveCoSigner(x.account); return c && x.amount > 0n && x.amount <= (c.left[x.asset] ?? 0n); };
    const p = (roll < 0.45 ? pickProposal((x) => x.status === "Pending" && clock <= x.deadline && fits(x)) : null)
      ?? (roll < 0.6 ? pickProposal((x) => x.status === "Pending" && clock <= x.deadline && liveCoSigner(x.account)) : null)
      ?? (roll < 0.8 ? pickProposal((x) => x.status === "Pending" && clock <= x.deadline) : null) ?? pickProposal();
    if (!p) return setCoSigner();
    const acct = accts.find((a) => a.addr === p.account);
    const a = model.acct[acct.addr];
    // The owner usually repairs a missing co-signer first (else NoCoSigner swamps the run).
    if (!liveCoSigner(acct.addr) && a.initialized && R.chance(0.6)) await setCoSigner({ acct, kind: "register", noProbe: true });
    curAction = "cosign";
    const cs = liveCoSigner(acct.addr);
    const approve = R.chance(0.7);
    const variant = R.weighted([["good", 12], ["badKey", 1], ["stale", 1], ["wrongSerial", 1], ["zeroAtt", 0.5]]);
    curAction = `cosign:${approve ? "approve" : "deny"}:${variant}`;
    const cur = cs ?? a.cs ?? { signer: lc(w.coSigners[0].address), serial: 0n };
    let key = wallets.get(cur.signer ?? lc(w.coSigners[0].address)), serial = cur.serial;
    if (variant === "badKey") key = R.pick([...wallets.values()].filter((k) => lc(k.address) !== cur.signer));
    else if (variant === "stale") {
      const old = a.csHistory.filter((h) => h.serial !== cur.serial);
      if (old.length) { const h = R.pick(old); key = wallets.get(h.signer); serial = h.serial; } else serial = cur.serial + 1n;
    } else if (variant === "wrongSerial") serial = cur.serial > 0n && R.chance(0.5) ? cur.serial - 1n : cur.serial + BigInt(R.pick([1, 7]));
    const att = variant === "zeroAtt" ? ethers.ZeroHash : R.bytes(32);
    const where = { chainId, module: M, account: acct.addr };
    // The JS digest helper refuses a zero attestation; the contract's own hash serves that fault.
    const digest = att === ethers.ZeroHash
      ? await mod.hashCoSignerDecision(acct.addr, p.id, approve, att, serial)
      : W.spendCoSignerDecisionDigest(where, p.id, approve, att, serial);
    const sig = key.signingKey.sign(digest).serialized;
    const data = mod.interface.encodeFunctionData("decideProposalByCoSigner", [acct.addr, p.id, approve, att, sig]);
    const from = p.status;
    const left = cs ? (cs.left[p.asset] ?? 0n) : 0n;
    const sigOk = cs && lc(key.address) === cs.signer && serial === cs.serial;
    const fsmOk = approve ? from === "Pending" && clock <= p.deadline : from === "Pending" || from === "Approved";
    const want = !cs ? "NoCoSigner" : !sigOk ? "BadCoSignerSignature" : att === ethers.ZeroHash ? "PqApprovalAttestationMissing"
      : !fsmOk ? (approve && from === "Pending" ? "ProposalExpired" : "ProposalNotPending")
        : approve && (p.amount === 0n || p.amount > left) ? "CoSignerAllowanceExceeded" : "ok";
    const r = await simThenSend({ signer: relayer, from: await relayer.getAddress(), to: M, data }, "decideProposalByCoSigner");
    const outcome = r.rcpt.status === 1 ? "ok" : errName(r.sim.chain);
    ok("COSIGNER_BOUND", outcome === want, () => `co-signer ${approve ? "approve" : "deny"} (${variant}) on ${from} ${p.amount} of ${p.asset.slice(0, 8)} (left ${left}): outcome ${outcome}, model ${want}`);
    bump(stats.outcomes, `cosign:${approve ? "approve" : "deny"}:${outcome}`);
    applyEvents(r.logs, lastTs);
    if (outcome === "ok") {
      const ev = r.logs.find((l) => l.name === "ProposalDecidedByCoSigner");
      if (approve) {
        cs.left[p.asset] = left - p.amount;
        cs.approved[p.asset] = (cs.approved[p.asset] ?? 0n) + p.amount;
        stats.coSignerApproved = (stats.coSignerApproved ?? 0n) + p.amount;
      }
      ok("COSIGNER_BOUND", ev && lc(ev.args.signer) === cs.signer && ev.args.serial === cs.serial && ev.args.allowanceLeft === (cs.left[p.asset] ?? 0n),
        () => `ProposalDecidedByCoSigner (${ev?.args.signer}, ${ev?.args.serial}, left ${ev?.args.allowanceLeft}) != model (${cs.signer}, ${cs.serial}, ${cs.left[p.asset] ?? 0n})`);
      ok("COSIGNER_BOUND", (cs.approved[p.asset] ?? 0n) <= (cs.granted[p.asset] ?? 0n),
        () => `co-signer serial ${cs.serial} approved ${cs.approved[p.asset]} of ${p.asset.slice(0, 8)}, only ${cs.granted[p.asset] ?? 0n} granted`);
      if (approve && R.chance(0.6)) await executeApproved({ p });
    }
    return { acct };
  }

  // Macro action (F4 twin of raceKill): with a live co-signer on the account,
  // the owner voids it (replace, remove, or uninstall + reinstall the module),
  // then the old co-signer signs a decision on a pending proposal with its old
  // serial. It must bounce: a voided co-signer never decides again.
  async function coRace() {
    const p = pickProposal((x) => x.status === "Pending" && clock + 3n <= x.deadline);
    if (!p) return agentSpend("relayer");
    const acct = accts.find((a) => a.addr === p.account);
    const a = model.acct[acct.addr];
    if (!a.initialized) return { acct };
    if (!liveCoSigner(acct.addr)) await setCoSigner({ acct, kind: "register", noProbe: true });
    const old = liveCoSigner(acct.addr);
    if (!old) return { acct };
    const kind = R.weighted([["reinstall", 2], ["replace", 2], ["remove", 1]]);
    if (kind === "reinstall") {
      await killSwitch({ acct, kind: "uninstall" });
      await killSwitch({ acct, kind: "install" });
    } else await setCoSigner({ acct, kind: kind === "replace" ? "register" : "remove", signer: kind === "replace" ? R.pick(w.coSigners).address : undefined, noProbe: true });
    curAction = `coRace:${kind}`;
    const now = liveCoSigner(acct.addr);
    if (now && now.serial === old.serial) { bump(stats.outcomes, `coRace:${kind}:notVoided`); return { acct }; }
    const att = R.bytes(32);
    const sig = wallets.get(old.signer).signingKey.sign(W.spendCoSignerDecisionDigest({ chainId, module: M, account: acct.addr }, p.id, true, att, old.serial)).serialized;
    const cs = liveCoSigner(acct.addr);
    const r = await simThenSend({ signer: relayer, from: await relayer.getAddress(), to: M, data: mod.interface.encodeFunctionData("decideProposalByCoSigner", [acct.addr, p.id, true, att, sig]) }, "coRace");
    const outcome = r.rcpt.status === 1 ? "ACCEPTED" : errName(r.sim.chain);
    // A pending proposal of an uninstalled generation is dead too, but the co-signer must fail first.
    const want = cs ? "BadCoSignerSignature" : "NoCoSigner";
    ok("COSIGNER_BOUND", outcome === want, () => `voided co-signer (${kind}, serial ${old.serial}) decided: outcome ${outcome}, model ${want}`);
    bump(stats.outcomes, `coRace:${kind}:${outcome === want ? "refused" : outcome}`);
    applyEvents(r.logs, lastTs);
    return { acct };
  }

  // The owner caps what all agents of an account spend together of one asset:
  // tight enough that two agents within their own budgets run into it.
  async function setAccountCap(force = {}) {
    const acct = force.acct ?? R.pick(accts);
    const a = model.acct[acct.addr];
    const asset = force.asset ?? R.weighted([[ethers.ZeroAddress, 5], [lc(usd.target), 4], [lc(usd2.target), 1]]);
    const key = `${acct.addr}|${asset}`;
    const cur = model.caps.get(key);
    const kind = force.kind ?? R.weighted([["set", 5], ["newAmount", cur ? 5 : 0], ["remove", 1], ["bad", 1]]);
    curAction = `cap:${kind}`;
    const amount = asset === ethers.ZeroAddress ? E(R.pick([0.1, 0.3, 0.8, 2])) : USD(R.pick([15, 60, 150]));
    let perWindow = amount, windowSeconds = BigInt(R.pick([60, 300, 3600, 86400])), target = asset, valid = true;
    if (kind === "newAmount") windowSeconds = cur.windowSeconds;
    else if (kind === "remove") { perWindow = 0n; windowSeconds = 0n; }
    else if (kind === "bad") {
      valid = false;
      const bad = R.pick(["zeroAmount", "shortWindow", "longWindow", "noWindow", "self", "module"]);
      curAction = `cap:bad:${bad}`;
      if (bad === "zeroAmount") perWindow = 0n;
      else if (bad === "shortWindow") windowSeconds = 59n;
      else if (bad === "longWindow") windowSeconds = 366n * 86400n + 1n;
      else if (bad === "noWindow") windowSeconds = 0n;
      else target = bad === "self" ? acct.addr : M;
    }
    const r = await ownerModule(acct, "setAccountCap", [target, perWindow, windowSeconds]);
    const expect = a.initialized && valid;
    ok("ACCOUNT_CAP", r.success === expect, () => `setAccountCap(${curAction}) expected ${expect ? "success" : "failure"}, got ${r.success ? "success" : errName(r.chain)}`);
    bump(stats.outcomes, `cap:${kind}:${r.success ? "ok" : "refused"}`);
    if (r.success && valid) {
      if (kind === "remove") model.caps.delete(key);
      else model.caps.set(key, { perWindow, windowSeconds, charges: cur && cur.windowSeconds === windowSeconds ? cur.charges : [] });
    }
    return { acct };
  }

  // Macro action: a leaked or greedy agent tries to get round the cap. It is set
  // a little above what is spent, one agent uses it up, then another agent (or a
  // fresh session, or a new amount, or a reinstall in between) spends within its
  // own budget. Without the owner that must only ever make a proposal.
  async function capRace() {
    const live = livePairs().filter(({ acct, agent }) => budgetOf(acct.addr, sessionOf(acct.addr, agent.address).serial, ethers.ZeroAddress));
    if (!live.length) return setAccountCap();
    const { acct, agent } = R.pick(live);
    const b = budgetOf(acct.addr, sessionOf(acct.addr, agent.address).serial, ethers.ZeroAddress);
    const unit = b.perTx / 2n;
    if (unit === 0n) return { acct };
    curAction = "capRace:set";
    const win = 3600n;
    const r = await ownerModule(acct, "setAccountCap", [ethers.ZeroAddress, unit, win]);
    if (!r.success) { ok("ACCOUNT_CAP", false, () => `setAccountCap failed: ${errName(r.chain)}`); return { acct }; }
    const cur = model.caps.get(`${acct.addr}|${ethers.ZeroAddress}`);
    model.caps.set(`${acct.addr}|${ethers.ZeroAddress}`, { perWindow: unit, windowSeconds: win, charges: cur && cur.windowSeconds === win ? cur.charges : [] });
    await payWithin(acct, agent, unit);
    const between = R.weighted([["none", 3], ["setSession", 2], ["newAmount", 2], ["reinstall", 1]]);
    let second = R.pick(w.agents);
    if (between === "setSession") await setSession(acct, second);
    else if (between === "newAmount") {
      const nr = await ownerModule(acct, "setAccountCap", [ethers.ZeroAddress, unit + 1n, win]);
      if (nr.success) model.caps.get(`${acct.addr}|${ethers.ZeroAddress}`).perWindow = unit + 1n;
    } else if (between === "reinstall") {
      await killSwitch({ acct, kind: "uninstall" });
      await killSwitch({ acct, kind: "install" });
      await setSession(acct, second);
    }
    curAction = `capRace:${between}`;
    if (liveMask(acct.addr, second.address) !== 0n) second = agent;
    await payWithin(acct, second, unit);
    return { acct };
  }
  // One PAY to a listed payee, checked against the oracle like any other spend.
  async function payWithin(acct, agent, amount) {
    const s = sessionOf(acct.addr, agent.address);
    if (!s.policy || liveMask(acct.addr, agent.address) !== 0n || clock + 60n > s.expiresAt) return;
    const fields = { chainId: chainId.toString(), module: M, account: acct.addr, agent: agent.address, action: "PAY", to: s.policy.payees[0], amount: amount.toString(), nonce: s.nonce.toString(), deadline: (clock + 60n).toString() };
    const att = R.bytes(32);
    const id = W.spendDigest(fields, att);
    const ts = clock;
    const mask = expectedMask(acct, agent, fields, att, ts);
    const r = await simThenSend({ signer: relayer, from: await relayer.getAddress(), to: M, data: W.encodeExecuteSpendCalldata(fields, att, agent.signingKey.sign(id).serialized) }, "capRace");
    const outcome = r.rcpt.status !== 1 ? errName(r.sim.chain) : r.logs.some((l) => l.name === "SpendExecuted") ? "allow" : "needs-approval";
    ok("VERDICT_ORACLE", outcome === decisionOf(mask), () => `payment under a shared cap: outcome ${outcome}, oracle ${decisionOf(mask)} [${W.violationsFromMask(mask).join(",") || "-"}]`);
    bump(stats.outcomes, `capRace:${outcome}${mask & BIT.OVER_ACCOUNT_WINDOW ? ":overCap" : ""}`);
    applyEvents(r.logs, ts);
    if (r.rcpt.status === 1) accepted(acct, agent, fields, id, outcome === "needs-approval", mask);
  }

  function warp() {
    const kind = R.weighted([["small", 5], ["boundary", 3], ["big", 1]]);
    curAction = `warp:${kind}`;
    if (kind === "small") clock += BigInt(R.range(1, 120));
    else if (kind === "boundary") {
      const ws = BigInt(R.pick([60, 300, 3600]));
      clock = (clock / ws + 1n) * ws + BigInt(R.pick([-1, 0, 1]));
      if (clock <= lastTs) clock = lastTs + 1n;
    } else clock += BigInt(R.range(3600, 2 * 86400));
    return { acct: null, warp: true };
  }

  // ---------------------------------------------------- reconciliation
  const ASSETS = [ethers.ZeroAddress, lc(usd.target), lc(usd2.target)];
  async function snapshot(acct, { all = false } = {}) {
    const out = { a: [], s: [], b: [], p: [], bal: [], c: [], cap: [] };
    for (const as of ASSETS) out.cap.push(await mod.getAccountCap(acct.addr, as));
    out.a.push(await mod.isInitialized(acct.addr), await mod.accountGeneration(acct.addr), await mod.paused(acct.addr));
    const [cSigner, cSerial] = await mod.getCoSigner(acct.addr);
    out.c.push(lc(cSigner), cSerial, ...(await Promise.all(ASSETS.map((as) => mod.coSignerAllowance(acct.addr, as)))));
    out.pm = await Promise.all(w.paymasters.map((p) => mod.isAgentPaymaster(acct.addr, p.target)));
    out.bal.push(await accountValue(acct.addr), await usd.balanceOf(acct.addr), await usd2.balanceOf(acct.addr));
    for (const ag of w.agents) {
      const s = await mod.getSession(acct.addr, ag.address);
      out.s.push([s.serial, s.generation, s.expiresAt, s.maxIntentTtl, s.nonce, s.active, s.pqFingerprint, s.policyHash, s.gasAllowance]);
      for (const as of ASSETS) out.b.push(await mod.getBudget(acct.addr, ag.address, as));
    }
    const ids = [...model.proposals.values()].filter((p) => p.account === acct.addr && (all || p.touched || p.status === "Approved" || (p.status === "Pending" && p.deadline >= lastTs))).map((p) => p.id);
    const sts = await Promise.all(ids.map((id) => mod.getProposal(acct.addr, id)));
    out.p = ids.map((id, i) => [id, sts[i].status]);
    return out;
  }
  // Time-independent digest of one account's module storage view + balances (for isolation).
  const isoDigest = (snap, ids) => JSON.stringify([snap.a, snap.c, snap.cap.map((c) => [c.perWindow, c.windowSeconds]), snap.pm, snap.s, snap.b.map((b) => [b.perTx, b.perWindow, b.windowSeconds]), snap.p.filter(([id]) => ids.has(id)), snap.bal], (_, v) => (typeof v === "bigint" ? v.toString() : v));

  async function reconcile(acct, snap) {
    const a = model.acct[acct.addr];
    const [init, gen, paused] = snap.a;
    ok("STATE_RECONCILE", init === a.initialized && gen === a.generation && paused === a.paused, () => `${acct.name} flags chain (${init},${gen},${paused}) model (${a.initialized},${a.generation},${a.paused})`);
    const wantPm = w.paymasters.map((p) => pmAllowed(acct.addr, p.target));
    ok("STATE_RECONCILE", snap.pm.every((v, i) => v === wantPm[i]), () => `${acct.name} paymaster allowlist chain ${snap.pm} model ${wantPm}`);
    const cs = liveCoSigner(acct.addr);
    const wantC = [cs ? cs.signer : lc(ethers.ZeroAddress), cs ? cs.serial : 0n, ...ASSETS.map((as) => (cs ? cs.left[as] ?? 0n : 0n))];
    ok("COSIGNER_BOUND", JSON.stringify(snap.c, (_, v) => (typeof v === "bigint" ? v.toString() : v)) === JSON.stringify(wantC, (_, v) => (typeof v === "bigint" ? v.toString() : v)),
      () => `${acct.name} co-signer view chain ${snap.c} model ${wantC}`);
    if (cs) {
      const s = sessionOf(acct.addr, cs.signer);
      ok("COSIGNER_BOUND", !(s.serial !== 0n && s.generation === a.generation && a.initialized), () => `${acct.name}: ${cs.signer} is both the live co-signer and holds a live-generation session`);
    }
    for (const [i, as] of ASSETS.entries()) {
      const m = model.caps.get(`${acct.addr}|${as}`);
      const c = snap.cap[i], want = m ? [m.perWindow, m.windowSeconds, usedAt(m, lastTs)] : [0n, 0n, 0n];
      ok("ACCOUNT_CAP", c.perWindow === want[0] && c.windowSeconds === want[1] && c.spentThisWindow === want[2],
        () => `${acct.name} account cap ${as.slice(0, 8)} chain (${c.perWindow},${c.windowSeconds},${c.spentThisWindow}) model (${want})`);
    }
    const [native, tusd, tusd2] = snap.bal;
    ok("VALUE_CONSERVATION", native === a.native, () => `${acct.name} native+deposit ${native} != model ${a.native} (diff ${native - a.native})`);
    ok("VALUE_CONSERVATION", tusd === a.usd && tusd2 === a.usd2, () => `${acct.name} tokens (${tusd},${tusd2}) != model (${a.usd},${a.usd2})`);
    let bi = 0;
    for (const [i, ag] of w.agents.entries()) {
      const m = sessionOf(acct.addr, ag.address);
      const [serial, generation, expiresAt, ttl, nonce, active, fp, ph, gasLeft] = snap.s[i];
      ok("GAS_BOUND", gasLeft === (m.serial ? m.gasAllowance ?? 0n : 0n), () => `${acct.name}/agent${i} gas allowance chain ${gasLeft} model ${m.gasAllowance}`);
      ok("STATE_RECONCILE", serial === m.serial && generation === m.generation && expiresAt === m.expiresAt && ttl === m.maxIntentTtl && active === m.active && lc(fp) === lc(m.fp) && lc(ph) === lc(m.policyHash),
        () => `${acct.name}/agent${i} session chain (${serial},${generation},${expiresAt},${active},${fp}) model (${m.serial},${m.generation},${m.expiresAt},${m.active},${m.fp})`);
      ok("NONCE_MONOTONIC", nonce === m.nonce, () => `${acct.name}/agent${i} nonce chain ${nonce} model ${m.nonce}`);
      for (const as of ASSETS) {
        const cb = snap.b[bi++];
        const mb = m.serial ? budgetOf(acct.addr, m.serial, as) : null;
        const want = mb ? [mb.perTx, mb.perWindow, mb.windowSeconds, usedAt(mb, lastTs)] : [0n, 0n, 0n, 0n];
        ok("STATE_RECONCILE", cb.perTx === want[0] && cb.perWindow === want[1] && cb.windowSeconds === want[2] && cb.spentThisWindow === want[3],
          () => `${acct.name}/agent${i} budget ${as.slice(0, 8)} chain (${cb.perTx},${cb.perWindow},${cb.windowSeconds},${cb.spentThisWindow}) model (${want})`);
      }
    }
    for (const [id, status] of snap.p) {
      const p = model.proposals.get(`${acct.addr}|${id}`);
      const st = STATUS[Number(status)];
      ok("PROPOSAL_FSM", st === p.status, () => `${acct.name} proposal ${id.slice(0, 10)} chain ${st} model ${p.status}`);
    }
  }

  // =================================================================== run
  // Setup: install on both accounts, sessions for agent0@A, agent0@B, agent1@A.
  for (const acct of accts) {
    for (const t of [1, 2]) await ownerOp(acct, acctIface.encodeFunctionData("installModule", [t, M, "0x"]), `install ${t}`);
    model.acct[acct.addr].initialized = true;
  }
  await setSession(accts[0], w.agents[0]);
  await setSession(accts[1], w.agents[0]);
  await setSession(accts[0], w.agents[1]);
  await setCoSigner({ acct: accts[0], kind: "register", signer: w.coSigners[0].address, noProbe: true }); // F4: A starts with a co-signer, B without
  await killSwitch({ acct: accts[0], kind: "paymaster", pm: w.paymasters[0], allow: true }); // F3: A allows sponsor 0, B sponsor 1
  await killSwitch({ acct: accts[1], kind: "paymaster", pm: w.paymasters[1], allow: true });
  let snaps = Object.fromEntries(await Promise.all(accts.map(async (a) => [a.addr, await snapshot(a)])));
  for (const a of accts) await reconcile(a, snaps[a.addr]);

  for (stepNo = 1; stepNo <= steps; stepNo++) {
    const kind = R.weighted([["spend", 50], ["decide", 9], ["execute", 7], ["kill", 12], ["warp", 14], ["replay", 3], ["malformed", 2], ["race", 3], ["cosign", 11], ["coSet", 2], ["coRace", 2], ["cap", 4], ["capRace", 4]]);
    curAction = kind;
    bump(stats.actions, kind);
    const before = snaps;
    let res;
    if (kind === "spend") { const path = R.chance(0.75) ? "relayer" : "userop"; curAction = `spend:${path}`; res = await agentSpend(path); }
    else if (kind === "decide") res = await decide();
    else if (kind === "execute") res = await executeApproved();
    else if (kind === "kill") res = await killSwitch();
    else if (kind === "replay") res = await replay();
    else if (kind === "malformed") res = await malformed();
    else if (kind === "race") res = await raceKill();
    else if (kind === "cosign") res = await coSignerDecide();
    else if (kind === "coSet") res = await setCoSigner();
    else if (kind === "coRace") res = await coRace();
    else if (kind === "cap") res = await setAccountCap();
    else if (kind === "capRace") res = await capRace();
    else res = warp();

    snaps = Object.fromEntries(await Promise.all(accts.map(async (a) => [a.addr, await snapshot(a)])));
    for (const a of accts) {
      await reconcile(a, snaps[a.addr]);
      // Isolation: a step scoped to one account leaves every other account untouched.
      if (res?.acct && res.acct !== a && !res.warp) {
        const ids = new Set(before[a.addr].p.map(([id]) => id).filter((id) => snaps[a.addr].p.some(([j]) => j === id)));
        ok("ACCOUNT_ISOLATION", isoDigest(before[a.addr], ids) === isoDigest(snaps[a.addr], ids),
          () => `step on ${res.acct.name} changed account ${a.name}'s module storage or balances`);
      }
    }
    for (const [pm, want] of model.sponsorDeposit) {
      const dep = await ep.balanceOf(pm);
      ok("VALUE_CONSERVATION", dep === want, () => `sponsor ${pm.slice(0, 10)} deposit ${dep}, model ${want} (it may pay only for ops it validated on an allowing account)`);
    }
    for (const [addr, base] of recipientBase) {
      const bal = await provider.getBalance(addr);
      ok("VALUE_CONSERVATION", bal - base === (model.recipients.get(addr) ?? 0n), () => `recipient ${addr.slice(0, 10)} got ${bal - base}, model ${model.recipients.get(addr) ?? 0n}`);
    }
    for (const p of model.proposals.values()) p.touched = false;
    if (stopAfterFailures && failures.length >= stopAfterFailures) break;
    if (stepNo % 50 === 0) log(`  · seed ${seed}: step ${stepNo}/${steps}, ${stats.txs} txs, ${failures.length} failures`);
  }

  // Final sweep: every proposal ever created, terminal ones included.
  curAction = "final-sweep";
  for (const a of accts) await reconcile(a, await snapshot(a, { all: true }));

  const bitsSeen = ON_CHAIN_BITS.filter((v) => stats.bitsSeen & (1n << BigInt(v.bit))).map((v) => v.code);
  return {
    seed: String(seed), steps, stepsRun: Math.min(stepNo, steps), ms: Date.now() - t0,
    passed: failures.length === 0 && Object.values(inv).every((x) => x.violations === 0),
    invariants: inv,
    failures,
    coverage: {
      actions: stats.actions, outcomes: stats.outcomes, decisions: stats.decisions, verdictBitCounts: stats.bitCounts, paths: stats.paths, txs: stats.txs, proposals: stats.proposals,
      verdictBitsSeen: bitsSeen, verdictBitsTotal: ON_CHAIN_BITS.length,
      executedNativeWei: stats.executedNative.toString(), executedTokenUnits: stats.executedToken.toString(), agentGasDebitedWei: stats.gasDebited.toString(), coSignerApproved: (stats.coSignerApproved ?? 0n).toString(),
    },
  };
}
