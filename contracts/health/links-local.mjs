// KEYflower Agent Wallet health harness: local link probes.
//
// One pass through the real pipeline on an in-process chain, link by link,
// using the shipped code (agent/wallet-mcp.mjs desk, agent/wallet-owner.mjs,
// contracts/scripts/wallet-relay.mjs, `kf wallet serve` behind the real
// ML-KEM-1024 tunnel bridge), with a should-pass and a should-refuse check per
// link. Nothing here re-implements the system: if a probe fails, a shipped
// component is broken (or its contract with its neighbour changed).
import { ethers } from "ethers";
import { readFileSync, writeFileSync, mkdtempSync, rmSync, existsSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { PassThrough } from "node:stream";
import { plant, backup, pollen, pollinate, identityFingerprint } from "../../keyflower.mjs";
import { fingerprintToBytes16 } from "../../agent/intent-core.mjs";
import * as W from "../../agent/wallet.mjs";
import { createWalletDesk, DECISION_BUNDLE_KIND } from "../../agent/wallet-mcp.mjs";
import { signOwnerDecision, verifyApprovalRequest, mcpClientFromStreams } from "../../agent/wallet-owner.mjs";
import { createSpendModuleReader } from "../../agent/wallet-chain.mjs";
import { createMcpPolicy } from "../../tunnel/mcp-policy.mjs";
import { createResponderBridgeSession, createInitiatorBridgeSession, startHostBridge, startResponderBridge } from "../../tunnel/mcp-bridge.mjs";
import { relaySpendBundle, relayDecisionBundle } from "../scripts/wallet-relay.mjs";
import { deployWorld } from "./wallet-fuzz.mjs";
import { LOCAL_LINKS, createLinkRecorder } from "./links.mjs";

const CONTRACTS = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(dirname(CONTRACTS), "cli.mjs");
const E = (x) => ethers.parseEther(String(x));
const USD = (x) => BigInt(Math.round(x * 1e6));
const u128pair = (hi, lo) => ethers.toBeHex((BigInt(hi) << 128n) | BigInt(lo), 32);
const lc = (a) => String(a).toLowerCase();

// Interfaces used to name custom-error reverts (ethers leaves them "unknown"
// when the call did not go through the contract object that declares them).
const ERROR_IFACES = [];
function revertName(e) {
  const data = e?.data ?? e?.info?.error?.data ?? e?.error?.data ?? e?.revert?.data;
  if (e?.revert?.name) return e.revert.name;
  if (typeof data !== "string") return "";
  for (const i of ERROR_IFACES) { try { const p = i.parseError(data); if (p) return p.name; } catch {} }
  return "";
}
async function expectThrow(fn, re) {
  try { await fn(); return { threw: false, message: "did not throw" }; } catch (e) {
    const m = `${revertName(e)} ${String(e?.message ?? e)}`.trim();
    return { threw: re ? re.test(m) : true, message: m.slice(0, 200) };
  }
}

export async function probeLocalLinks({ provider, request, log = () => {} } = {}) {
  const rec = createLinkRecorder(LOCAL_LINKS);
  const { probe } = rec;
  const tmp = mkdtempSync(join(tmpdir(), "kf-health-"));
  const cleanups = [];
  try {
    // ------------------------------------------------------------- setup
    const w = await deployWorld(provider, { seed: `links-${Date.now()}` });
    const { ep, mod, M, usd, usd2, merchant, relayer, bundler, chainId } = w;
    const A = w.accounts[0];
    const EP = lc(ep.target);
    ERROR_IFACES.splice(0, ERROR_IFACES.length, mod.interface, ep.interface, A.contract.interface);
    const sessionKey = w.agents[0];
    const [P0, P1, P2] = w.payees;
    const latest = async () => BigInt((await provider.getBlock("latest")).timestamp);
    let chainNowMs = Number(await latest()) * 1000;
    const tick = async () => { chainNowMs = Number(await latest()) * 1000; };

    async function ownerCall(callData) {
      const op = {
        sender: A.addr, nonce: await ep.getNonce(A.addr, 0n), initCode: "0x", callData,
        accountGasLimits: u128pair(1_500_000, 1_500_000), preVerificationGas: 60_000n,
        gasFees: u128pair(1_000_000_000n, 3_000_000_000n), paymasterAndData: "0x", signature: "0x",
      };
      op.signature = A.owner.signingKey.sign(await ep.getUserOpHash(op)).serialized;
      const rcpt = await (await ep.connect(bundler).handleOps([op], await bundler.getAddress())).wait();
      const okOp = rcpt.logs.some((l) => { try { const p = ep.interface.parseLog(l); return p?.name === "UserOperationEvent" && p.args.success; } catch { return false; } });
      if (!okOp) throw new Error("owner UserOp failed");
      return rcpt;
    }
    const exec1 = (target, value, data) => A.contract.interface.encodeFunctionData("execute", [ethers.ZeroHash, ethers.solidityPacked(["address", "uint256", "bytes"], [target, value, data])]);
    const ownerModule = (fn, args) => ownerCall(exec1(M, 0, mod.interface.encodeFunctionData(fn, args)));

    const deskFlower = plant({ label: "health-desk" });
    const ownerFlower = plant({ label: "health-owner" });
    const DESK_FP = identityFingerprint(deskFlower);
    const OWNER_FP = identityFingerprint(ownerFlower);
    const policy = {
      kind: W.POLICY_KIND, chainId: chainId.toString(), module: M, account: A.addr, agent: sessionKey.address,
      expiresAt: String((await latest()) + 30n * 86400n), maxIntentTtlSeconds: 3600, gasAllowance: E(1).toString(),
      assets: [
        { asset: "native", perTx: E(1).toString(), perWindow: E(3).toString(), windowSeconds: 3600, label: "AVAX" },
        { asset: usd.target, perTx: USD(100).toString(), perWindow: USD(250).toString(), windowSeconds: 86400, label: "tUSD" },
      ],
      payees: [P0, P1],
      calls: [{ target: merchant.target, selector: w.BUY, maxValue: E(0.5).toString(), label: "merchant.buy" }],
    };
    const policyFile = join(tmp, "policy.json");
    writeFileSync(policyFile, JSON.stringify(policy, null, 2));
    const reader = createSpendModuleReader({ module: M, request });
    const OUTBOX = join(tmp, "outbox");
    const desk = createWalletDesk({ flower: deskFlower, policy, statePath: join(tmp, "desk.json"), outbox: OUTBOX, chain: reader, ownerFingerprint: OWNER_FP, now: () => chainNowMs });
    const relayOpts = { sessionSigner: sessionKey, sender: relayer, chainId: chainId.toString(), module: M, expectFingerprint: DESK_FP };
    const bundleOf = (r) => JSON.parse(readFileSync(r.bundlePath, "utf8"));
    const txCount = () => provider.getTransactionCount(relayer.getAddress());

    // ------------------------------------------------- module ↔ account
    await probe("module-account", async (check) => {
      await ownerCall(A.contract.interface.encodeFunctionData("installModule", [1, M, "0x"]));
      await ownerCall(A.contract.interface.encodeFunctionData("installModule", [2, M, "0x"]));
      check("installed as validator + executor", "pass", (await A.contract.isModuleInstalled(1, M, "0x")) && (await A.contract.isModuleInstalled(2, M, "0x")));
      const { agent, config } = W.spendSessionConfig(policy, { pqFingerprint: fingerprintToBytes16(DESK_FP) });
      await ownerModule("setSession", [agent, config]);
      const s = await mod.getSession(A.addr, sessionKey.address);
      check("owner registers the desk-bound session", "pass", s.active && lc(s.policyHash) === W.spendPolicyHash(policy));
      const r = await expectThrow(() => mod.connect(relayer).setSession(sessionKey.address, config), /NotInitialized/);
      check("a stranger cannot register a session on someone else's behalf", "refuse", r.threw, r.message);
      check("the module never signs ERC-1271 for the account", "refuse", (await mod.isValidSignatureWithSender(ethers.ZeroAddress, ethers.ZeroHash, "0x")) === "0xffffffff");
    });

    // ------------------------------------------------------- wire format
    await probe("wire-format", async (check) => {
      check("EIP-712 domain separator", "pass", (await mod.DOMAIN_SEPARATOR()) === W.spendDomainSeparator({ chainId, module: M }));
      check("SpendIntent / SpendUserOperation / SpendDecision typehashes", "pass",
        (await mod.SPEND_TYPEHASH()) === W.SPEND_TYPEHASH && (await mod.USEROP_TYPEHASH()) === W.SPEND_USEROP_TYPEHASH && (await mod.DECISION_TYPEHASH()) === W.SPEND_DECISION_TYPEHASH);
      let bits = true;
      for (const v of W.SPEND_VIOLATIONS.filter((x) => x.onChain)) if ((await mod[`V_${v.code}`]()) !== 1n << BigInt(v.bit)) bits = false;
      check("verdict bit table", "pass", bits && (await mod.APPROVABLE_MASK()) === W.APPROVABLE_VIOLATION_MASK);
      const f = { chainId: chainId.toString(), module: M, account: A.addr, agent: sessionKey.address, action: "PAY", to: P0, amount: "7", nonce: "3", deadline: String(await latest() + 60n) };
      const att = ethers.hexlify(ethers.randomBytes(32));
      const it = W.normalizeSpendFields(f);
      const tuple = { account: it.account, agent: it.agent, action: 0, asset: it.asset, to: it.to, amount: it.amount, selector: it.selector, dataHash: it.dataHash, pqAttestation: att, nonce: it.nonce, deadline: it.deadline };
      check("intent id (JS spendDigest == on-chain hashSpendIntent)", "pass", (await mod.hashSpendIntent(tuple)) === W.spendDigest(f, att));
      const other = { ...tuple, amount: tuple.amount + 1n };
      check("a one-wei change gives a different intent id", "refuse", (await mod.hashSpendIntent(other)) === W.spendDigest(f, att) ? false : true);
    });

    // ----------------------------------------------- desk on-chain gate
    await probe("desk-chain-gate", async (check) => {
      await tick();
      const st = await desk.callTool("wallet_status");
      check("desk sees its session on-chain (active, fingerprint + policy match)", "pass", st.source === "chain" && st.onChain.active && st.onChain.fingerprintMatches && st.onChain.policyHashMatches, JSON.stringify(st.onChain ?? {}).slice(0, 160));
      const rogue = createWalletDesk({ flower: plant({ label: "rogue" }), policy, statePath: join(tmp, "rogue.json"), outbox: join(tmp, "rogue-out"), chain: reader, now: () => chainNowMs });
      const r = await expectThrow(() => rogue.callTool("wallet_pay", { to: P0, amount: "1", reason: "x" }), /refusing to sign/);
      check("a desk with an unbound identity refuses to sign", "refuse", r.threw, r.message);
    });

    // --------------------------------------------- desk signs, relayer gate
    let payBundle;
    await probe("desk-sign", async (check) => {
      await tick();
      payBundle = await desk.callTool("wallet_pay", { to: P0, amount: E(0.5).toString(), reason: "health probe: in-policy payment" });
      check("in-policy PAY is signed as allow into the outbox", "pass", payBundle.decision === "allow" && existsSync(payBundle.bundlePath));
      const b = bundleOf(payBundle);
      const v = W.verifySpendIntent(b.doc, { expectFingerprint: DESK_FP, now: chainNowMs });
      check("the bundle's ML-DSA-87 document verifies against the pinned desk", "pass", v.digest === payBundle.intentId);
      const bad = await expectThrow(() => W.verifySpendIntent({ ...b.doc, amount: E(0.9).toString() }, { expectFingerprint: DESK_FP, now: chainNowMs }), /signature/);
      check("an edited amount breaks the PQ signature", "refuse", bad.threw, bad.message);
      const refused = await expectThrow(() => desk.callTool("wallet_transfer", { asset: usd2.target, to: P1, amount: "1", reason: "unbudgeted" }), /ASSET_NOT_ALLOWED/);
      check("desk refuses to sign an unbudgeted asset", "refuse", refused.threw, refused.message);
    });

    await probe("relayer-gate", async (check) => {
      const raw = bundleOf(payBundle);
      const n0 = await txCount();
      const a = await expectThrow(() => relaySpendBundle(raw, { ...relayOpts, expectFingerprint: OWNER_FP }), /expected/);
      check("a bundle from an unpinned identity is refused", "refuse", a.threw, a.message);
      const b = await expectThrow(() => relaySpendBundle({ ...raw, doc: { ...raw.doc, to: P2 } }, relayOpts), /signature is invalid/);
      check("a re-pointed payee is refused (PQ signature)", "refuse", b.threw, b.message);
      const c = await expectThrow(() => relaySpendBundle(raw, { ...relayOpts, isRevoked: (fp) => fp === DESK_FP }), /revoked/);
      check("a CRL-revoked desk is refused", "refuse", c.threw, c.message);
      check("no refusal cost gas", "pass", (await txCount()) === n0);
    });

    // ---------------------------------------- userop path → funds delivered
    await probe("userop-path", async (check, m) => {
      const before = await provider.getBalance(P0);
      const r = await relaySpendBundle(bundleOf(payBundle), { ...relayOpts, sender: bundler, mode: "userop", entryPoint: EP });
      m.gasUsed = Number(r.receipt?.gasUsed ?? 0);
      check("UserOp executes the PAY", "pass", r.status === "executed", r.status);
      check("payee received exactly 0.5", "pass", (await provider.getBalance(P0)) - before === E(0.5));
      const again = await expectThrow(() => relaySpendBundle(bundleOf(payBundle), { ...relayOpts, sender: bundler, mode: "userop", entryPoint: EP }), /nonce/);
      check("replaying the executed bundle is refused before gas", "refuse", again.threw, again.message);
    });

    await probe("entrypoint-module", async (check) => {
      await tick();
      const f = { chainId: chainId.toString(), module: M, account: A.addr, agent: sessionKey.address, action: "PAY", to: P0, amount: "1", nonce: (await mod.getSession(A.addr, sessionKey.address)).nonce.toString(), deadline: String(BigInt(chainNowMs / 1000) + 300n) };
      const att = ethers.hexlify(ethers.randomBytes(32));
      const op = {
        sender: A.addr, nonce: await ep.getNonce(A.addr, BigInt(M) << 32n), initCode: "0x", callData: W.encodeSpendUserOpCallData(f, att),
        accountGasLimits: u128pair(1_500_000, 1_500_000), preVerificationGas: 60_000n, gasFees: u128pair(1_000_000_000n, 3_000_000_000n), paymasterAndData: "0x", signature: "0x",
      };
      const uoh = await ep.getUserOpHash(op);
      const wrongKey = w.agents[1];
      op.signature = wrongKey.signingKey.sign(W.spendUserOpDigest({ chainId, module: M }, W.spendDigest(f, att), uoh)).serialized;
      const r = await expectThrow(() => ep.connect(bundler).handleOps.staticCall([op], bundler.getAddress()), /./);
      check("a UserOp signed by a key that is not the session key fails validation", "refuse", r.threw, r.message);
      op.signature = sessionKey.signingKey.sign(W.spendUserOpDigest({ chainId, module: M }, W.spendDigest(f, att), uoh)).serialized;
      const ok = await expectThrow(() => ep.connect(bundler).handleOps.staticCall([op], bundler.getAddress()));
      check("the same UserOp signed by the session key validates", "pass", !ok.threw, ok.message);
      // M7: gas fields chosen by the session-key holder are bounded by the session's gas allowance.
      const greedy = { ...op, preVerificationGas: 3_000_000n, gasFees: u128pair(10_000_000_000_000n, 10_000_000_000_000n) }; // 60 AVAX worst case, allowance 1
      greedy.signature = sessionKey.signingKey.sign(W.spendUserOpDigest({ chainId, module: M }, W.spendDigest(f, att), await ep.getUserOpHash(greedy))).serialized;
      let inner = "did not throw";
      try { await ep.connect(bundler).handleOps.staticCall([greedy], bundler.getAddress()); } catch (e) {
        const outer = e?.revert?.name === "FailedOpWithRevert" ? e.revert.args : null;
        inner = outer ? `${outer[1]} ${mod.interface.parseError(outer[2])?.name ?? outer[2]}` : revertName(e) || String(e?.message ?? e).slice(0, 120);
      }
      check("a session-key UserOp whose gas fees exceed the gas allowance fails validation (M7)", "refuse", /^AA23 .*GasAllowanceExceeded$/.test(inner), inner);
    });

    // --------------------------------------------- relayer path → token
    await probe("relayer-path", async (check, m) => {
      await tick();
      const tb = await desk.callTool("wallet_transfer", { asset: "tUSD", to: P1, amount: USD(80).toString(), reason: "health probe: supplier" });
      const before = await usd.balanceOf(P1);
      const acctBefore = await usd.balanceOf(A.addr);
      const r = await relaySpendBundle(bundleOf(tb), { ...relayOpts, mode: "relayer" });
      m.gasUsed = Number(r.receipt?.gasUsed ?? 0);
      check("executeSpend executes the TRANSFER", "pass", r.status === "executed", r.status);
      await probe("token", async (c2) => {
        c2("payee received exactly 80 tUSD", "pass", (await usd.balanceOf(P1)) - before === USD(80));
        c2("account paid exactly 80 tUSD", "pass", acctBefore - (await usd.balanceOf(A.addr)) === USD(80));
        await usd.setFailMode(true);
        await tick();
        const fb = await desk.callTool("wallet_transfer", { asset: "tUSD", to: P1, amount: USD(1).toString(), reason: "health probe: failing token" });
        const fr = await expectThrow(() => relaySpendBundle(bundleOf(fb), { ...relayOpts, mode: "relayer" }), /TokenTransferFailed|revert|simulat/i);
        await usd.setFailMode(false);
        c2("a token that returns false is caught (TokenTransferFailed), not counted as paid", "refuse", fr.threw, fr.message);
        // that nonce is now dead: let the desk reuse it
        mkdirSync(join(OUTBOX, "rejected"), { recursive: true });
        try { writeFileSync(join(OUTBOX, "rejected", `${fb.bundlePath.split("/").pop()}`), readFileSync(fb.bundlePath)); rmSync(fb.bundlePath); } catch {}
      });
    });

    // ----------------------------------------------- funds: over-limit stays put
    let overBundle;
    await probe("funds", async (check) => {
      await tick();
      overBundle = await desk.callTool("wallet_pay", { to: P2, amount: E(2).toString(), reason: "health probe: over the per-tx cap, new payee" });
      check("over-limit PAY is signed as needs-approval", "pass", overBundle.decision === "needs-approval", overBundle.decision);
      const before = await provider.getBalance(P2);
      const acctBefore = await provider.getBalance(A.addr);
      const r = await relaySpendBundle(bundleOf(overBundle), { ...relayOpts, mode: "relayer" });
      check("it lands as a proposal", "pass", r.status === "proposed", r.status);
      check("no value moves for a proposal (payee and account unchanged)", "refuse", (await provider.getBalance(P2)) === before && (await provider.getBalance(A.addr)) === acctBefore);
    });

    // ------------------------------------------- owner sees, decides, executes
    let approvalReq;
    await probe("approval-request", async (check) => {
      await tick();
      const list = await desk.callTool("wallet_approvals");
      approvalReq = list.requests.find((q) => q.intentId === overBundle.intentId);
      check("the owner's view lists the proposal as Pending", "pass", approvalReq?.onChainStatus === "Pending", approvalReq?.onChainStatus);
      const v = verifyApprovalRequest(approvalReq, { expectAgentFingerprint: DESK_FP, now: chainNowMs });
      check("the request verifies against the pinned agent desk", "pass", v.intent.to === P2 && v.intent.amount === E(2).toString());
      const bad = await expectThrow(() => verifyApprovalRequest(approvalReq, { expectAgentFingerprint: OWNER_FP, now: chainNowMs }), /expected/);
      check("a request from an unpinned desk is not trusted", "refuse", bad.threw, bad.message);
    });

    await probe("owner-decision", async (check, m) => {
      await tick();
      const approve = signOwnerDecision({ flower: ownerFlower, request: approvalReq, decision: "APPROVE", expectAgentFingerprint: DESK_FP, reason: "health probe: approved", now: chainNowMs });
      const q = await desk.callTool("wallet_decide", { approval: approve.approval });
      check("desk queues the pinned owner's APPROVE", "pass", q.status === "queued", q.status);
      const dopts = { sender: relayer, ownerSigner: A.owner, chainId: chainId.toString(), module: M, expectOwnerFingerprint: OWNER_FP, expectAgentFingerprint: DESK_FP };
      // The agent's own desk identity signs an APPROVE for its own proposal.
      const sa = W.signSpendApproval(deskFlower, { chainId: chainId.toString(), module: M, account: A.addr, agent: sessionKey.address, intentId: overBundle.intentId, decision: "APPROVE", deadline: String(Math.floor(chainNowMs / 1000) + 600) });
      const forged = { kind: DECISION_BUNDLE_KIND, intentId: overBundle.intentId, decision: "APPROVE", pqApprovalAttestation: sa.pqApprovalAttestation, decisionDigest: sa.digest, ownerFingerprint: sa.fingerprint, doc: sa.doc };
      const n0 = await txCount();
      const f = await expectThrow(() => relayDecisionBundle(forged, dopts), /expected/);
      check("a decision signed by the agent's own desk is refused", "refuse", f.threw && (await txCount()) === n0, f.message);
      const before = await provider.getBalance(P2);
      const r = await relayDecisionBundle(JSON.parse(readFileSync(q.decisionPath, "utf8")), dopts);
      m.gasUsed = Number(r.receipt?.gasUsed ?? 0);
      check("decision lands on-chain and the proposal executes", "pass", r.executed === true && (await mod.getProposal(A.addr, overBundle.intentId)).status === 4n);
      check("payee received exactly the approved 2", "pass", (await provider.getBalance(P2)) - before === E(2));
    });

    // ------------------------------------------------------- kill switches
    await probe("kill-switch", async (check) => {
      await ownerModule("suspendAgent", [sessionKey.address]);
      await tick();
      const d = await expectThrow(() => desk.callTool("wallet_pay", { to: P0, amount: "1", reason: "after suspend" }), /./);
      check("after suspend, the desk refuses to sign", "refuse", d.threw, d.message);
      const f = { chainId: chainId.toString(), module: M, account: A.addr, agent: sessionKey.address, action: "PAY", to: P0, amount: "1", nonce: (await mod.getSession(A.addr, sessionKey.address)).nonce.toString(), deadline: String(BigInt(chainNowMs / 1000) + 300n) };
      const att = ethers.hexlify(ethers.randomBytes(32));
      const sig = sessionKey.signingKey.sign(W.spendDigest(f, att)).serialized;
      const direct = await expectThrow(() => relayer.call({ to: M, data: W.encodeExecuteSpendCalldata(f, att, sig) }), /./);
      check("after suspend, the module refuses a validly signed intent", "refuse", direct.threw, direct.message);
      await ownerModule("setPaused", [true]);
      const { config } = W.spendSessionConfig(policy, { pqFingerprint: fingerprintToBytes16(DESK_FP) });
      await ownerModule("setSession", [sessionKey.address, config]);
      const paused = await expectThrow(() => relayer.call({ to: M, data: W.encodeExecuteSpendCalldata(f, att, sig) }), /./);
      check("a paused account refuses even with a fresh session", "refuse", paused.threw, paused.message);
      await ownerModule("setPaused", [false]);
      await tick();
      const ok = await desk.callTool("wallet_pay", { to: P0, amount: E(0.01).toString(), reason: "after restore" });
      const r = await relaySpendBundle(bundleOf(ok), { ...relayOpts, mode: "relayer" });
      check("after the owner restores, spending resumes", "pass", r.status === "executed", r.status);
    });

    // ---------------------------------------------- agent ↔ desk over tunnel
    await probe("tunnel", async (check, m) => {
      const HOME = join(tmp, "home");
      const ENV = { ...process.env, KEYFLOWER_HOME: HOME, KEYFLOWER_PASSPHRASE: "health probe passphrase", KEYFLOWER_NEW_PASSPHRASE: undefined };
      const deskFile = join(tmp, "desk.flower");
      writeFileSync(deskFile, backup(deskFlower, ENV.KEYFLOWER_PASSPHRASE, { hw: false }));
      const agentFlower = plant({ label: "health-agent" });
      const tunnelFlower = plant({ label: "health-tunnel" });
      const pa = pollen(agentFlower), pb = pollen(tunnelFlower);
      pollinate(agentFlower, pa, pb, { expectPeerFingerprint: identityFingerprint(tunnelFlower) });
      pollinate(tunnelFlower, pb, pa, { expectPeerFingerprint: identityFingerprint(agentFlower) });
      const AGENT_FP = identityFingerprint(agentFlower);
      const tpol = createMcpPolicy({ v: 1, default: "deny", peers: { [AGENT_FP.replace(/ /g, "")]: { label: "agent", methods: ["initialize", "notifications/*", "tools/list", "tools/call", "ping"], tools: ["wallet_status", "wallet_pay"] } } });
      const resp = createResponderBridgeSession({ flower: tunnelFlower, expectPeerFingerprint: AGENT_FP, hybrid: true });
      const init = createInitiatorBridgeSession({ flower: agentFlower, invite: resp.invite, expectPeerFingerprint: resp.fingerprint });
      const hostIn = new PassThrough(), hostOut = new PassThrough(), h2r = new PassThrough(), r2h = new PassThrough(), toResp = new PassThrough(), toHost = new PassThrough();
      const wire = [];
      const tap = (src, dst) => { src.on("data", (c) => { wire.push(c.toString("utf8")); dst.write(c); }); src.on("end", () => dst.end()); };
      tap(h2r, toResp); tap(r2h, toHost);
      const sink = new PassThrough(); sink.resume();
      const t0 = performance.now();
      const hb = startHostBridge({ actor: init.actor, hostIn, hostOut, transportIn: toHost, transportOut: h2r, stderr: sink, closeActorOnExit: true });
      const rb = startResponderBridge({
        actor: resp.actor, command: process.execPath,
        args: [CLI, "wallet", "serve", "--policy", policyFile, "-f", deskFile, "--state", join(tmp, "tdesk.json"), "--outbox", join(tmp, "toutbox")],
        spawnOptions: { env: ENV }, transportIn: toResp, transportOut: r2h, stderr: sink, closeActorOnExit: true, policy: tpol, peerFingerprint: AGENT_FP,
      });
      cleanups.push(() => { try { hb.stop?.(); } catch {} try { rb.stop?.(); } catch {} });
      const client = mcpClientFromStreams({ input: hostOut, output: hostIn, clientName: "health-agent" });
      const ini = await client.initialize();
      m.handshakeMs = Math.round(performance.now() - t0);
      check("handshake + initialize reaches the keyflower-wallet desk", "pass", ini.serverInfo?.name === "keyflower-wallet");
      const st = await client.callTool("wallet_status");
      check("an allowed tool answers over the tunnel", "pass", typeof st.nextNonce === "string");
      const secret = `health-canary-${Math.random().toString(36).slice(2)}`;
      await client.callTool("wallet_pay", { to: P0, amount: "1", reason: secret });
      const denied = await expectThrow(() => client.callTool("wallet_call", { target: merchant.target, data: merchant.interface.encodeFunctionData("buy", [1, "0x"]), reason: "x" }), /denied|policy/i);
      check("a tool outside the peer's policy is denied at the tunnel", "refuse", denied.threw, denied.message);
      check("no reason text or payee crosses the wire in clear", "refuse", !wire.some((f) => f.includes(secret) || f.includes(P0.slice(2))));
      client.close();
    });
  } finally {
    for (const c of cleanups) c();
    try { rmSync(tmp, { recursive: true, force: true }); } catch {}
  }
  return rec.finish();
}
