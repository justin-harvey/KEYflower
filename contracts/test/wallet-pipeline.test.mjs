// KEYflower Agent Wallet M3: the full pipeline
// (`cd contracts && npm run test:wallet-pipeline`, also in `npm run test:wallet`).
//
//   agent (MCP host) ──ML-KEM-1024 ratchet tunnel, ML-DSA-87-pinned, tool policy──►
//   `kf wallet serve --rpc` (a real child process: policy preflight, on-chain
//   session gate, ML-DSA-87 spend bundle in the outbox) ──► PQ-gated relayer /
//   bundler (contracts/scripts/wallet-relay.mjs, holds the session key) ──►
//   real ERC-4337 EntryPoint v0.7 / KeyflowerSpendModule ──► OpenZeppelin 5.4
//   AccountERC7579 smart account pays ──► balance changes.
//
// Agent Wallet M4 (section 6b): the owner reaches the same desk over their own
// tunnel (tool policy: wallet_status / wallet_approvals / wallet_decide only),
// verifies each over-limit request against the pinned agent desk, signs APPROVE
// / DENY with their ML-DSA-87 identity, and the PQ-gated decision relayer
// records it on-chain (decideProposalBySig, citing the PQ attestation) and
// executes; plus the CLI path (kf wallet approve → hardware-wallet signature →
// kf wallet review --submit).
//
// Hardhat Network (EDR) in-process, chainId 43113, Cancun; the desk child
// reaches it through a tiny local HTTP JSON-RPC bridge.
import { ethers } from "ethers";
import { readFileSync, existsSync, mkdtempSync, writeFileSync, rmSync, mkdirSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, dirname, basename } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync, spawn } from "node:child_process";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";
import { plant, pollen, pollinate, identityFingerprint, restore } from "../../keyflower.mjs";
import * as W from "../../agent/wallet.mjs";
import { createWalletDesk, OUTBOX_DIRS, DECISION_DIRS, DECISION_BUNDLE_KIND } from "../../agent/wallet-mcp.mjs";
import { signOwnerDecision, verifyApprovalRequest, mcpClientFromStreams } from "../../agent/wallet-owner.mjs";
import { createSpendModuleReader } from "../../agent/wallet-chain.mjs";
import { runWalletAudit, WALLET_EVENTS } from "../../agent/wallet-audit.mjs";
import { createMcpPolicy, POLICY_DENIED_CODE } from "../../tunnel/mcp-policy.mjs";
import {
  createResponderBridgeSession, createInitiatorBridgeSession, startHostBridge, startResponderBridge,
} from "../../tunnel/mcp-bridge.mjs";
import { relaySpendBundle, processWalletOutbox, relayDecisionBundle, processDecisionOutbox, sessionGasAllowance, DEFAULT_USEROP_GAS, padGasEstimate } from "../scripts/wallet-relay.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(dirname(ROOT), "cli.mjs");
process.chdir(ROOT); // hardhat.config.cjs lives here
process.env.HARDHAT_NETWORK = "hardhat";
process.env.HARDHAT_DISABLE_TELEMETRY_PROMPT = "true";
const hre = (await import("hardhat")).default;
const provider = new ethers.BrowserProvider(hre.network.provider, undefined, { cacheTimeout: -1 });

let pass = 0, fail = 0;
const check = (cond, msg) => {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
};
const section = (t) => console.log(`\n${t}`);
async function rejects(fn, re, msg) {
  try { await fn(); check(false, `${msg} (did not throw)`); return null; } catch (e) {
    const ok = re.test(e?.message ?? "");
    check(ok, `${msg}${ok ? "" : ` (got: ${e?.message})`}`);
    return e;
  }
}

const art = (name) => JSON.parse(readFileSync(join(ROOT, "out", "wallet", `${name}.json`), "utf8"));
async function deploy(name, args, signer) {
  const a = art(name);
  const c = await new ethers.ContractFactory(a.abi, a.bytecode, signer).deploy(...args);
  await c.waitForDeployment();
  return c;
}
const E = (x) => ethers.parseEther(String(x));
const USD = (x) => BigInt(Math.round(x * 1e6));
const CHAIN_ID = 43113n;
const bal = (a) => provider.getBalance(a);
const tmp = mkdtempSync(join(tmpdir(), "kf-wallet-pipeline-"));

// ------------------------------------------------- JSON-RPC bridge for the desk child
const rpcServer = createServer(async (req, res) => {
  let body = "";
  for await (const c of req) body += c;
  let msg;
  try { msg = JSON.parse(body); } catch { res.writeHead(400).end(); return; }
  try {
    const result = await hre.network.provider.request({ method: msg.method, params: msg.params ?? [] });
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
  } catch (e) {
    res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: { code: -32000, message: e.message } }));
  }
});
await new Promise((r) => rpcServer.listen(0, "127.0.0.1", r));
const RPC_URL = `http://127.0.0.1:${rpcServer.address().port}`;

// ------------------------------------------------------------------ deploy
const signers = await Promise.all([0, 1, 2, 3].map((i) => provider.getSigner(i)));
const [deployer, bundler, relayer, outsider] = signers;
const owner = ethers.Wallet.createRandom();
const sessionKey = ethers.Wallet.createRandom(); // the agent's EVM session key: held by the relayer only
const P = [1, 2, 3].map(() => ethers.Wallet.createRandom().address.toLowerCase()); // P[0], P[1] allowlisted

const ep = await deploy("EntryPoint", [], deployer);
const mod = await deploy("KeyflowerSpendModule", [], deployer);
const acct = await deploy("TestERC7579Account", [ep.target, owner.address], deployer);
const usd = await deploy("MockStablecoin", [], deployer);
const usd2 = await deploy("MockStablecoin", [], deployer);
const merchant = await deploy("MockMerchant", [], deployer);
const M = mod.target.toLowerCase();
const A = acct.target.toLowerCase();
const EP = ep.target.toLowerCase();
await (await deployer.sendTransaction({ to: A, value: E(100) })).wait();
await (await usd.mint(A, USD(10_000))).wait();
await (await usd2.mint(A, USD(10_000))).wait();
const BUY = merchant.interface.getFunction("buy").selector;

const u128pair = (hi, lo) => ethers.toBeHex((BigInt(hi) << 128n) | BigInt(lo), 32);
async function ownerCall(callData) {
  const op = {
    sender: A, nonce: await ep.getNonce(A, 0n), initCode: "0x", callData,
    accountGasLimits: u128pair(1_500_000, 1_500_000), preVerificationGas: 60_000n,
    gasFees: u128pair(1_000_000_000n, 3_000_000_000n), paymasterAndData: "0x", signature: "0x",
  };
  op.signature = owner.signingKey.sign(await ep.getUserOpHash(op)).serialized;
  const rcpt = await (await ep.connect(bundler).handleOps([op], await bundler.getAddress())).wait();
  const ok = rcpt.logs.some((l) => { try { const p = ep.interface.parseLog(l); return p?.name === "UserOperationEvent" && p.args.success; } catch { return false; } });
  if (!ok) throw new Error("owner UserOp failed");
  return rcpt;
}
const exec1 = (target, value, data) => acct.interface.encodeFunctionData("execute", [ethers.ZeroHash, ethers.solidityPacked(["address", "uint256", "bytes"], [target, value, data])]);
const ownerModule = (fn, args) => ownerCall(exec1(M, 0, mod.interface.encodeFunctionData(fn, args)));
await ownerCall(acct.interface.encodeFunctionData("installModule", [1, M, "0x"]));
await ownerCall(acct.interface.encodeFunctionData("installModule", [2, M, "0x"]));

// ---------------------------------------------------- the agent's desk identity
const HOME = join(tmp, "home");
const ENV = { ...process.env, KEYFLOWER_HOME: HOME, KEYFLOWER_PASSPHRASE: "wallet pipeline passphrase", KEYFLOWER_NEW_PASSPHRASE: undefined };
const kf = (...args) => spawnSync(process.execPath, [CLI, ...args], { env: ENV, encoding: "utf8" });
// Async child for commands that use --rpc: the JSON-RPC bridge lives in this
// process, so a blocking spawnSync would deadlock it.
function kfAsync(args, input = "", env = {}) {
  return new Promise((resolve) => {
    const c = spawn(process.execPath, [CLI, ...args], { env: { ...ENV, ...env }, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    c.stdout.on("data", (d) => { stdout += d; });
    c.stderr.on("data", (d) => { stderr += d; });
    c.on("close", (status) => resolve({ status, stdout, stderr }));
    c.stdin.end(input);
  });
}
const deskFlowerFile = join(tmp, "desk.flower");
kf("plant", "-f", deskFlowerFile, "--label", "wallet-desk");
const deskInfo = JSON.parse(kf("wallet", "info", "-f", deskFlowerFile, "--json").stdout);
const DESK_FP = deskInfo.pqFingerprint;
const DESK_FP16 = deskInfo.pqFingerprintBytes16;
// The owner's KEYflower identity (M4): one flower file for the CLI and the tunnel.
const ownerFlowerFile = join(tmp, "owner.flower");
kf("plant", "-f", ownerFlowerFile, "--label", "wallet-owner");
const ownerFlower = restore(readFileSync(ownerFlowerFile, "utf8").trim(), ENV.KEYFLOWER_PASSPHRASE);
const OWNER_FP = identityFingerprint(ownerFlower);

const latest = async () => BigInt((await provider.getBlock("latest")).timestamp);
// A decision bundle signed by any flower (for the relayer's refusal tests).
function signSpendApprovalLike(fl, intentId, decision = "APPROVE") {
  const sa = W.signSpendApproval(fl, { chainId: CHAIN_ID.toString(), module: M, account: A, agent: sessionKey.address, intentId, decision, deadline: String(Math.floor(Date.now() / 1000) + 600) });
  return { kind: DECISION_BUNDLE_KIND, intentId, decision, pqApprovalAttestation: sa.pqApprovalAttestation, decisionDigest: sa.digest, ownerFingerprint: sa.fingerprint, doc: sa.doc };
}
const policy = {
  kind: W.POLICY_KIND, chainId: CHAIN_ID.toString(), module: M, account: A, agent: sessionKey.address,
  expiresAt: String((await latest()) + 30n * 86400n), maxIntentTtlSeconds: 3600, gasAllowance: E(10).toString(),
  assets: [
    { asset: "native", perTx: E(1).toString(), perWindow: E(3).toString(), windowSeconds: 3600, label: "AVAX" },
    { asset: usd.target, perTx: USD(100).toString(), perWindow: USD(250).toString(), windowSeconds: 86400, label: "tUSD" },
  ],
  payees: [P[0], P[1]],
  calls: [{ target: merchant.target, selector: BUY, maxValue: E(0.5).toString(), label: "merchant.buy" }],
};
const policyFile = join(tmp, "policy.json");
writeFileSync(policyFile, JSON.stringify(policy, null, 2));
const OUTBOX = join(tmp, "outbox");
const STATE = join(tmp, "desk-state.json");

// ===========================================================================
section("1. Owner registers the agent session from `kf wallet policy` output");
{
  const r = kf("wallet", "policy", policyFile, "-f", deskFlowerFile, "--json");
  const out = JSON.parse(r.stdout);
  check(r.status === 0 && out.setSession.config.pqFingerprint === DESK_FP16, "kf wallet policy prints setSession(agent, config) bound to the desk's ML-DSA-87 fingerprint");
  await ownerModule("setSession", [out.setSession.agent, out.setSession.config]);
  const s = await mod.getSession(A, sessionKey.address);
  check(s.active && s.pqFingerprint === DESK_FP16 && s.policyHash === out.policyHash, "on-chain session: active, PQ fingerprint + policyHash committed");

  // The zero-dep JSON-RPC reader decodes what ethers decodes (cross-language check).
  const rd = createSpendModuleReader({ module: M, request: (a) => hre.network.provider.request(a) });
  const rs = await rd.session(A, sessionKey.address);
  check(rs.nonce === s.nonce.toString() && rs.active === s.active && rs.pqFingerprint === s.pqFingerprint && rs.policyHash === s.policyHash
    && rs.serial === s.serial.toString() && rs.expiresAt === s.expiresAt.toString(), "agent/wallet-chain.mjs getSession == ethers getSession");
  const rb = await rd.budget(A, sessionKey.address, usd.target);
  const eb = await mod.getBudget(A, sessionKey.address, usd.target);
  check(rb.perTx === eb.perTx.toString() && rb.perWindow === eb.perWindow.toString() && rb.windowSeconds === eb.windowSeconds.toString(), "reader getBudget == ethers getBudget");
  check(await rd.chainId() === CHAIN_ID.toString() && await rd.paused(A) === false && await rd.pqRevoked(DESK_FP16, A) === false, "reader chainId / paused / pqRevoked");
  const f = { chainId: CHAIN_ID.toString(), module: M, account: A, agent: sessionKey.address, action: "CALL", asset: "native", to: merchant.target, amount: "7", data: merchant.interface.encodeFunctionData("buy", [9, "0xbeef"]), nonce: "0", deadline: String((await latest()) + 600n) };
  const att = ethers.hexlify(ethers.randomBytes(32));
  const it = W.normalizeSpendFields(f);
  const tuple = { account: it.account, agent: it.agent, action: 2, asset: it.asset, to: it.to, amount: it.amount, selector: it.selector, dataHash: it.dataHash, pqAttestation: att, nonce: it.nonce, deadline: it.deadline };
  check(W.encodePreviewSpendCalldata(f, att) === mod.interface.encodeFunctionData("previewSpend", [tuple, it.data]), "encodePreviewSpendCalldata == ethers ABI encoding");
  check(await rd.previewSpend(f, att) === await mod.previewSpend(tuple, it.data), "reader previewSpend == ethers previewSpend");
}

// ===========================================================================
section("2. Agent → encrypted tunnel (tool policy) → `kf wallet serve --rpc`");
const agentFlower = plant({ label: "shopping-agent" });
const tunnelFlower = plant({ label: "wallet-tunnel" });
{
  const pa = pollen(agentFlower), pb = pollen(tunnelFlower);
  pollinate(agentFlower, pa, pb, { expectPeerFingerprint: identityFingerprint(tunnelFlower) });
  pollinate(tunnelFlower, pb, pa, { expectPeerFingerprint: identityFingerprint(agentFlower) });
}
const AGENT_FP = identityFingerprint(agentFlower);
const tunnelPolicy = createMcpPolicy({
  v: 1, default: "deny",
  peers: { [AGENT_FP.replace(/ /g, "")]: { label: "shopping-agent", methods: ["initialize", "notifications/*", "tools/list", "tools/call", "ping"], tools: ["wallet_status", "wallet_pay", "wallet_transfer"] } },
});
const resp = createResponderBridgeSession({ flower: tunnelFlower, expectPeerFingerprint: AGENT_FP, hybrid: true });
const init = createInitiatorBridgeSession({ flower: agentFlower, invite: resp.invite, expectPeerFingerprint: resp.fingerprint });
const hostIn = new PassThrough(), hostOut = new PassThrough();
const h2r = new PassThrough(), r2h = new PassThrough();
const wire = []; // every ciphertext frame, both directions
const tap = (src, dst) => { src.on("data", (c) => { wire.push(c.toString("utf8")); dst.write(c); }); src.on("end", () => dst.end()); };
const toResp = new PassThrough(), toHost = new PassThrough();
tap(h2r, toResp);
tap(r2h, toHost);
let deskStderr = "";
const errSink = new PassThrough();
errSink.on("data", (c) => { deskStderr += c.toString("utf8"); });
const hostBridge = startHostBridge({ actor: init.actor, hostIn, hostOut, transportIn: toHost, transportOut: h2r, stderr: errSink, closeActorOnExit: true });
const respBridge = startResponderBridge({
  actor: resp.actor, command: process.execPath,
  args: [CLI, "wallet", "serve", "--policy", policyFile, "--rpc", RPC_URL, "-f", deskFlowerFile, "--state", STATE, "--outbox", OUTBOX, "--owner", OWNER_FP],
  spawnOptions: { env: ENV },
  transportIn: toResp, transportOut: r2h, stderr: errSink, closeActorOnExit: true,
  policy: tunnelPolicy, peerFingerprint: AGENT_FP,
});
const pending = new Map();
let nextId = 1;
createInterface({ input: hostOut }).on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  const p = pending.get(msg.id);
  if (!p) return;
  pending.delete(msg.id);
  p(msg);
});
const rpc = (method, params = {}) => new Promise((resolve) => {
  const id = nextId++;
  pending.set(id, resolve);
  hostIn.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
});
const tool = async (name, args = {}) => {
  const r = await rpc("tools/call", { name, arguments: args });
  if (r.error) return { denied: r.error };
  return r.result.isError ? { refused: r.result.content[0].text, verdict: r.result.structuredContent } : r.result.structuredContent;
};
const deskState = () => JSON.parse(readFileSync(STATE, "utf8"));

let payBundle, transferBundle;
{
  const ini = await rpc("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "shopping-agent", version: "1" } });
  check(ini.result?.serverInfo?.name === "keyflower-wallet", "initialize over the tunnel reaches the keyflower-wallet desk");
  const list = await rpc("tools/list");
  check(list.result?.tools?.length === 6, "tools/list over the tunnel: 6 wallet tools (the desk pins an owner, so it also lists the owner tools)");
  const st = await tool("wallet_status");
  check(st.source === "chain" && st.onChain.active && st.onChain.fingerprintMatches && st.onChain.policyHashMatches && st.nextNonce === "0",
    "wallet_status: on-chain session active, bound to this desk's fingerprint + policy, nonce 0");
  check(st.budgets.find((b) => b.label === "AVAX").remaining === E(3).toString(), "wallet_status: 3 AVAX left this hour");

  payBundle = await tool("wallet_pay", { to: P[0], amount: E(0.5).toString(), reason: "pay the March hosting invoice", evidence: [{ label: "invoice", content: "INV-2026-03: 0.5 AVAX" }] });
  check(payBundle.decision === "allow" && payBundle.nonce === "0" && existsSync(payBundle.bundlePath), "wallet_pay 0.5 AVAX: allow, signed bundle in the outbox (nonce 0)");
  transferBundle = await tool("wallet_transfer", { asset: "tUSD", to: P[1], amount: USD(80).toString(), reason: "pay supplier for 80 widgets" });
  check(transferBundle.decision === "allow" && transferBundle.nonce === "1", "wallet_transfer 80 tUSD by label: allow (nonce 1)");

  const denied = await tool("wallet_call", { target: merchant.target, data: merchant.interface.encodeFunctionData("buy", [1, "0x"]), reason: "x" });
  check(denied.denied?.code === POLICY_DENIED_CODE && deskState().nextNonce === "2", "wallet_call: denied by the tunnel's tool policy, never reaches the desk (nonce unchanged)");
  const refused = await tool("wallet_transfer", { asset: usd2.target, to: P[1], amount: "1", reason: "unbudgeted token" });
  check(/ASSET_NOT_ALLOWED/.test(refused.refused ?? "") && deskState().nextNonce === "2", "unbudgeted token: refused by the desk, nothing signed");
  check(!wire.some((f) => f.includes("pay the March hosting invoice") || f.includes(P[0].slice(2))), "no reason text or payee address crosses the wire in clear (only ratchet ciphertext)");
}

// ===========================================================================
section("3. PQ-gated relayer/bundler executes the outbox: balances change");
{
  const before0 = await bal(P[0]);
  const usdBefore = await usd.balanceOf(P[1]);
  const relayerBefore = await bal(await relayer.getAddress());
  const opts = { sessionSigner: sessionKey, sender: bundler, chainId: CHAIN_ID.toString(), module: M, expectFingerprint: DESK_FP, crlPath: join(HOME, "revoked.json") };
  // nonce 0 as an ERC-4337 UserOp through the EntryPoint, nonce 1 through executeSpend.
  const r0 = await relaySpendBundle(JSON.parse(readFileSync(payBundle.bundlePath, "utf8")), { ...opts, mode: "userop", entryPoint: EP });
  check(r0.status === "executed" && r0.mode === "userop" && (await bal(P[0])) - before0 === E(0.5), "UserOp path: PAY 0.5 AVAX executed, payee received it");
  check(r0.event.intentId === payBundle.intentId && r0.event.pqAttestation === payBundle.pqAttestation && r0.event.pqFingerprint === DESK_FP16,
    "SpendExecuted carries the desk's intent id, pqAttestation and PQ fingerprint");
  const moved = await processWalletOutbox({ outbox: OUTBOX, ...opts, sender: relayer, mode: "relayer", log: () => {}, error: () => {} });
  check(moved.length === 2 && moved[0].status === "rejected" && /expects nonce 1, bundle has nonce 0/.test(moved[0].reason) && moved[1].status === "executed",
    "outbox pass: the already-executed nonce-0 bundle is rejected before gas, nonce 1 executes via executeSpend");
  check((await usd.balanceOf(P[1])) - usdBefore === USD(80), "relayer path: TRANSFER 80 tUSD executed");
  check(existsSync(join(OUTBOX, OUTBOX_DIRS.sent, basename(transferBundle.bundlePath))) && existsSync(join(OUTBOX, OUTBOX_DIRS.sent, `${basename(transferBundle.bundlePath)}.tx`)),
    "executed bundle moved to outbox/sent with its tx hash");
  check(relayerBefore > (await bal(await relayer.getAddress())), "the relayer paid gas; the account paid the 0.5 AVAX + 80 tUSD");

  const st = await tool("wallet_status");
  const nat = st.budgets.find((b) => b.label === "AVAX");
  const tu = st.budgets.find((b) => b.label === "tUSD");
  check(st.nextNonce === "2" && st.onChain.nonce === "2" && nat.onChainSpent === E(0.5).toString() && nat.remaining === E(2.5).toString() && tu.remaining === USD(170).toString(),
    "wallet_status (back over the tunnel): chain nonce 2, 2.5 AVAX and 170 tUSD left");
}

// ===========================================================================
section("4. Over-limit: needs-approval → on-chain proposal → owner approves → executes");
let proposal;
{
  proposal = await tool("wallet_pay", { to: P[0], amount: E(2).toString(), reason: "pay the annual domain renewal" });
  check(proposal.decision === "needs-approval" && proposal.violations.includes("OVER_PER_TX"), "wallet_pay 2 AVAX (per-tx cap 1): signed as needs-approval [OVER_PER_TX]");
  const before = await bal(P[0]);
  const moved = await processWalletOutbox({ outbox: OUTBOX, sessionSigner: sessionKey, sender: relayer, chainId: CHAIN_ID.toString(), module: M, expectFingerprint: DESK_FP, mode: "relayer", policy, log: () => {}, error: () => {} });
  check(moved.length === 1 && moved[0].status === "proposed" && existsSync(join(OUTBOX, OUTBOX_DIRS.proposed, basename(proposal.bundlePath))), "relayer submits it; the module writes a proposal; bundle → outbox/proposed");
  check((await bal(P[0])) === before && (await mod.getProposal(A, proposal.intentId)).status === 1n, "no funds moved; proposal Pending on-chain");
  const st = await tool("wallet_status");
  check(st.pendingApprovals.length === 1 && st.pendingApprovals[0].intentId === proposal.intentId && st.pendingApprovals[0].onChainStatus === "Pending" && st.nextNonce === "3",
    "wallet_status: one pending approval (on-chain Pending), nonce consumed (3)");
  await ownerModule("approveProposal", [proposal.intentId]);
  await (await mod.connect(outsider).executeApproved(A, proposal.intentId, "0x")).wait();
  check((await bal(P[0])) - before === E(2), "owner approves (as the account); anyone executes; the payee receives 2 AVAX");
  const st2 = await tool("wallet_status");
  check(st2.pendingApprovals.length === 0 && st2.budgets.find((b) => b.label === "AVAX").onChainSpent === E(2.5).toString(), "wallet_status: no pending approvals; the approved spend counts against the window (2.5)");
}

// ===========================================================================
section("5. The relayer's PQ + on-chain gates refuse before any gas is spent");
{
  const b = await tool("wallet_pay", { to: P[1], amount: E(0.1).toString(), reason: "coffee for the team" });
  const raw = JSON.parse(readFileSync(b.bundlePath, "utf8"));
  const base = { sessionSigner: sessionKey, sender: relayer, chainId: CHAIN_ID.toString(), module: M, expectFingerprint: DESK_FP, mode: "relayer" };
  const nonceBefore = await provider.getTransactionCount(await relayer.getAddress());
  await rejects(() => relaySpendBundle({ ...raw, doc: { ...raw.doc, amount: E(0.9).toString() } }, base), /signature is invalid/, "edited amount in the PQ document: refused");
  await rejects(() => relaySpendBundle({ ...raw, doc: { ...raw.doc, to: P[2] } }, base), /signature is invalid/, "edited payee in the PQ document: refused");
  await rejects(() => relaySpendBundle({ ...raw, intentId: ethers.ZeroHash }, base), /header does not match/, "bundle header that lies about its document: refused");
  await rejects(() => relaySpendBundle(raw, { ...base, expectFingerprint: AGENT_FP }), /expected/, "pinned to another identity: refused");
  await rejects(() => relaySpendBundle(raw, { ...base, sessionSigner: ethers.Wallet.createRandom() }), /names agent .* expected/, "a different session key: refused (document names another agent)");
  await rejects(() => relaySpendBundle(raw, { ...base, isRevoked: (fp) => fp === DESK_FP }), /revoked/, "desk identity revoked in the CRL: refused");
  await rejects(() => relaySpendBundle(raw, { ...base, policy: { ...policy, payees: [P[1]] } }), /commits to policy/, "relayer given a different policy than the session commits to: refused");
  await rejects(() => relaySpendBundle(raw, { ...base, now: (Number(BigInt(raw.doc.deadline)) + 1) * 1000 }), /expired|deadline/, "past its deadline: refused");

  // A desk with another PQ identity (not the one the owner bound) signs a valid-looking bundle.
  const rogue = plant({ label: "rogue-desk" });
  const rogueDesk = createWalletDesk({ flower: rogue, policy, statePath: join(tmp, "rogue-state.json"), outbox: join(tmp, "rogue-outbox") });
  const rb = await rogueDesk.callTool("wallet_pay", { to: P[1], amount: "1", reason: "looks legit" });
  const rogueRaw = JSON.parse(readFileSync(rb.bundlePath, "utf8"));
  await rejects(() => relaySpendBundle(rogueRaw, { ...base, expectFingerprint: identityFingerprint(rogue) }), /on-chain session is bound to PQ fingerprint/, "a bundle from an identity the owner did not bind: refused by the on-chain session gate");
  const withChain = createWalletDesk({ flower: rogue, policy, statePath: join(tmp, "rogue2.json"), outbox: join(tmp, "rogue2"), chain: createSpendModuleReader({ module: M, request: (a) => hre.network.provider.request(a) }) });
  await rejects(() => withChain.callTool("wallet_pay", { to: P[1], amount: "1", reason: "x" }), /refusing to sign/, "and a desk with --rpc refuses to even sign as the wrong identity");
  check((await provider.getTransactionCount(await relayer.getAddress())) === nonceBefore, "none of these refusals sent a transaction");

  // The bundle's typedData is unauthenticated convenience: the relayer re-derives what it signs.
  const before = await bal(P[1]);
  const lying = { ...raw, typedData: { ...raw.typedData, message: { ...raw.typedData.message, to: P[2], amount: E(1).toString() } } };
  const ok = await relaySpendBundle(lying, base);
  check(ok.status === "executed" && (await bal(P[1])) - before === E(0.1) && (await bal(P[2])) === 0n, "tampered typedData is ignored: only what the PQ document says executes");
  await rejects(() => relaySpendBundle(raw, base), /expects nonce/, "replaying the executed bundle: refused before gas (nonce)");
}

// ===========================================================================
section("6. CALL from a local stdio session of the same desk, relayed as a UserOp");
{
  // wallet_call is denied on the tunnel for this agent, so the owner's operator
  // calls the same desk (same flower, state and outbox) over plain stdio.
  const memo = ethers.hexlify(ethers.toUtf8Bytes("order #77"));
  const st0 = await tool("wallet_status");
  const r = await kfAsync(["wallet", "serve", "--policy", policyFile, "--rpc", RPC_URL, "-f", deskFlowerFile, "--state", STATE, "--outbox", OUTBOX],
    `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "wallet_call", arguments: { target: merchant.target, data: merchant.interface.encodeFunctionData("buy", [77, memo]), value: E(0.2).toString(), reason: "buy SKU 77 for the owner" } } })}\n`);
  const out = JSON.parse(r.stdout.trim().split("\n")[0]).result;
  check(!out.isError && out.structuredContent.decision === "allow" && out.structuredContent.nonce === st0.nextNonce, "wallet_call over a local stdio session: allow, continues the same nonce sequence");
  const rr = await relaySpendBundle(JSON.parse(readFileSync(out.structuredContent.bundlePath, "utf8")), {
    sessionSigner: sessionKey, sender: bundler, chainId: CHAIN_ID.toString(), module: M, expectFingerprint: DESK_FP, mode: "userop", entryPoint: EP,
  });
  const bought = rr.receipt.logs.map((l) => { try { return merchant.interface.parseLog(l); } catch { return null; } }).find((p) => p?.name === "Bought");
  check(rr.status === "executed" && bought && bought.args.buyer.toLowerCase() === A && bought.args.value === E(0.2) && bought.args.memo === memo,
    "UserOp CALL merchant.buy(77, memo) with 0.2 AVAX: the smart account is the buyer");
}

// ===========================================================================
section("6x. Per-bundle UserOp gas estimate (estimateGas / --estimate-gas)");
{
  const b = await tool("wallet_pay", { to: P[0], amount: E(0.01).toString(), reason: "estimated-gas micro-payment" });
  const raw = JSON.parse(readFileSync(b.bundlePath, "utf8"));
  const opts = { sessionSigner: sessionKey, sender: bundler, chainId: CHAIN_ID.toString(), module: M, expectFingerprint: DESK_FP, mode: "userop", entryPoint: EP };
  const fee = await provider.getFeeData();
  const maxFee = fee.maxFeePerGas ?? fee.gasPrice;
  const defaultCost = (DEFAULT_USEROP_GAS.verificationGasLimit + DEFAULT_USEROP_GAS.callGasLimit + DEFAULT_USEROP_GAS.preVerificationGas) * maxFee;
  const agentAddr = (await sessionKey.getAddress()).toLowerCase();
  const allowanceBefore = await sessionGasAllowance(provider, M, A, agentAddr);
  // An allowance a third of the default worst case: the fixed limits cannot fit, a measured op can.
  await ownerModule("setGasAllowance", [agentAddr, defaultCost / 3n]);
  await rejects(() => relaySpendBundle(raw, opts), /gas allowance: this UserOp may cost up to/, "fixed default gas limits: refused before signing (allowance too small for the worst case)");
  await rejects(() => relaySpendBundle(raw, { ...opts, mode: "relayer", estimateGas: true }), /applies to mode "userop"/, "estimateGas on the relayer path: refused");
  const before = await bal(P[0]);
  const r = await relaySpendBundle(raw, { ...opts, estimateGas: true });
  const got = (await bal(P[0])) - before;
  check(r.status === "executed" && got === E(0.01), "estimateGas: the same bundle executes within the small allowance");
  check(r.gasEstimate && r.userOpGas.verificationGasLimit === padGasEstimate(r.gasEstimate.verificationGasLimit) && r.userOpGas.callGasLimit === padGasEstimate(r.gasEstimate.callGasLimit),
    "limits = measurement + margin (25% + 15k) for both halves");
  check(r.userOpGas.verificationGasLimit < DEFAULT_USEROP_GAS.verificationGasLimit && r.userOpGas.callGasLimit < DEFAULT_USEROP_GAS.callGasLimit && r.userOpGas.maxCost < defaultCost / 3n,
    "both limits well under the fixed defaults; the worst-case prefund fits the allowance");
  const ev = r.receipt.logs.map((l) => { try { return ep.interface.parseLog(l); } catch { return null; } }).find((x) => x?.name === "UserOperationEvent");
  check(ev?.args.success === true && ev.args.actualGasUsed <= r.userOpGas.verificationGasLimit + r.userOpGas.callGasLimit + r.userOpGas.preVerificationGas,
    "UserOperationEvent: success, actual gas within the estimated limits");
  await ownerModule("setGasAllowance", [agentAddr, allowanceBefore]);
}

// The same payment a second time, on purpose: the desk refuses it as a repeat (H4)
// and takes it once it names the earlier one.
async function payAgain(name, args) {
  const r = await tool(name, args);
  const earlier = r.verdict?.earlier?.intentId;
  check(r.verdict?.violations?.[0] === "LOOKS_LIKE_REPEAT" && Boolean(earlier), `${name} again: refused as a repeat, naming the earlier payment`);
  return tool(name, { ...args, notDuplicateOf: earlier });
}

// ===========================================================================
section("6a. F3: a sponsored agent UserOp, only through a paymaster the owner allowed");
{
  const sponsor = await deploy("MockSponsorPaymaster", [ep.target], deployer);
  await (await sponsor.deposit({ value: E(1) })).wait();
  const PM = sponsor.target.toLowerCase();
  const b = await payAgain("wallet_pay", { to: P[0], amount: E(0.01).toString(), reason: "sponsored micro-payment" });
  check(b.decision === "allow" && existsSync(b.bundlePath), "wallet_pay 0.01 AVAX over the tunnel: allow, signed bundle");
  const bundle = JSON.parse(readFileSync(b.bundlePath, "utf8"));
  const opts = { sessionSigner: sessionKey, sender: bundler, chainId: CHAIN_ID.toString(), module: M, expectFingerprint: DESK_FP, mode: "userop", entryPoint: EP, paymaster: { address: PM } };
  await rejects(() => relaySpendBundle(bundle, opts), /paymaster .* is not allowed .*setAgentPaymaster/, "relayer refuses a paymaster the owner has not allowed, before signing or gas");
  await rejects(() => relaySpendBundle(bundle, { ...opts, mode: "relayer" }), /only applies to mode "userop"/, "a paymaster on the relayer path is refused (the relayer pays its own gas)");
  await ownerModule("setAgentPaymaster", [PM, true]);

  // M3 follow-up: `kf wallet relay` runs the same relayer from the main CLI
  // (here over a copy of the bundle in its own outbox, so the shared one is untouched).
  const relayOut = join(tmp, "relay-outbox");
  mkdirSync(relayOut, { recursive: true });
  writeFileSync(join(relayOut, basename(b.bundlePath)), readFileSync(b.bundlePath));
  const gasPayer = ethers.Wallet.createRandom();
  await (await deployer.sendTransaction({ to: gasPayer.address, value: E(1) })).wait();
  const relayArgs = ["wallet", "relay", "--rpc", RPC_URL, "--policy", policyFile, "--expect", DESK_FP, "--outbox", relayOut, "--mode", "userop", "--entry-point", EP, "--paymaster", PM, "--json"];
  const noKey = await kfAsync(relayArgs);
  check(noKey.status !== 0 && /needs SESSION_KEY/.test(noKey.stderr), "kf wallet relay without SESSION_KEY: refused (keys only from the environment)");
  const noPin = await kfAsync(relayArgs.filter((a, i, arr) => a !== "--expect" && arr[i - 1] !== "--expect"), "", { SESSION_KEY: sessionKey.privateKey });
  check(noPin.status !== 0 && /pin the agent desk's identity with --expect/.test(noPin.stderr), "kf wallet relay without --expect: refused (the desk must be pinned)");
  const acctBefore = (await bal(A)) + (await ep.balanceOf(A));
  const pmBefore = await ep.balanceOf(PM);
  const payeeBefore = await bal(P[0]);
  const run = await kfAsync(relayArgs, "", { SESSION_KEY: sessionKey.privateKey, RELAYER_KEY: gasPayer.privateKey });
  let out = null;
  try { out = JSON.parse(run.stdout); } catch {}
  const tx = out?.spends?.[0]?.txHash;
  const rcpt = tx ? await provider.getTransactionReceipt(tx) : null;
  const ev = rcpt?.logs.map((l) => { try { return ep.interface.parseLog(l); } catch { return null; } }).find((x) => x?.name === "UserOperationEvent");
  check(run.status === 0 && out?.spends?.length === 1 && out.spends[0].status === "executed" && existsSync(join(relayOut, OUTBOX_DIRS.sent, basename(b.bundlePath))),
    `kf wallet relay --mode userop --paymaster: bundle verified, executed, moved to sent/${run.status ? ` (exit ${run.status}: ${out?.spends?.[0]?.reason ?? run.stderr.trim()})` : ""}`);
  check(ev?.args.paymaster.toLowerCase() === PM && (await bal(P[0])) - payeeBefore === E(0.01), "sponsored UserOp executed through the allowed paymaster; payee +0.01 AVAX");
  check(acctBefore - ((await bal(A)) + (await ep.balanceOf(A))) === E(0.01) && pmBefore - (await ep.balanceOf(PM)) === ev.args.actualGasCost,
    "the account paid only the 0.01 AVAX; the sponsor's deposit paid the gas");
  const again = await kfAsync(relayArgs, "", { SESSION_KEY: sessionKey.privateKey, RELAYER_KEY: gasPayer.privateKey });
  check(again.status === 0 && JSON.parse(again.stdout).spends.length === 0, "a second pass finds nothing queued (exit 0)");

  // The same relayer with the desk on another machine: it reaches the desk only
  // through its MCP tools. It tells it about the spend above, and fetches a new one.
  const c = await payAgain("wallet_pay", { to: P[0], amount: E(0.01).toString(), reason: "relayed from another machine" });
  const deskCmd = [process.execPath, CLI, "wallet", "serve", "--policy", policyFile, "--rpc", RPC_URL, "-f", deskFlowerFile, "--state", STATE, "--outbox", OUTBOX];
  const far = ["wallet", "relay", "--rpc", RPC_URL, "--policy", policyFile, "--expect", DESK_FP, "--outbox", relayOut, "--json", "--"];
  const keys = { SESSION_KEY: sessionKey.privateKey, RELAYER_KEY: gasPayer.privateKey };
  const off = await kfAsync([...far, ...deskCmd], "", keys);
  check(off.status === 1 && /no remote relayer/.test(off.stderr), "a desk without --remote-relayer refuses a remote relayer");
  const farRun = await kfAsync([...far, ...deskCmd, "--remote-relayer"], "", keys);
  const farOut = JSON.parse(farRun.stdout || "{}");
  // Bundles that the tests above submitted by hand still lie in the desk's outbox.
  const spent = (farOut.spends ?? []).find((x) => x.intentId === c.intentId), old = (farOut.spends ?? []).filter((x) => x !== spent);
  check(spent?.status === "executed" && !farOut.spends.some((x) => x.file === basename(b.bundlePath)) && old.every((x) => x.status === "rejected" && /expects nonce/.test(x.reason)),
    `kf wallet relay -- <mcp cmd>: the new spend executes; nothing is submitted twice${spent ? "" : ` (${farRun.stderr.trim() || farRun.stdout.trim()})`}`);
  check([b, c].every((x) => existsSync(join(OUTBOX, OUTBOX_DIRS.sent, basename(x.bundlePath)))) && readFileSync(join(OUTBOX, OUTBOX_DIRS.sent, `${basename(c.bundlePath)}.tx`), "utf8").trim() === spent?.txHash,
    "the desk's own outbox shows both as sent, with the transaction");
  await ownerModule("setAgentPaymaster", [PM, false]);
}

// ===========================================================================
section("6b. M4: owner approves / denies over their own tunnel; PQ-gated decision relayer");
let ownerHostIn, ownerBridges = [];
const ownerWire = [];
{
  // The agent's tunnel peer may not even ask for the owner tools.
  const agentDecide = await tool("wallet_decide", { approval: { kind: "keyflower/agent-spend-approval/v1" } });
  const agentList = await tool("wallet_approvals");
  check(agentDecide.denied?.code === POLICY_DENIED_CODE && agentList.denied?.code === POLICY_DENIED_CODE, "the agent's tunnel peer is denied wallet_decide and wallet_approvals by the tool policy");

  // Two over-limit requests from the agent: a new payee (PAY) and a new payee (TRANSFER).
  const payReq = await tool("wallet_pay", { to: P[2], amount: E(0.05).toString(), reason: "pay the new caterer deposit" });
  const xferReq = await tool("wallet_transfer", { asset: "tUSD", to: P[2], amount: USD(10).toString(), reason: "tip the caterer in tUSD" });
  check(payReq.decision === "needs-approval" && payReq.violations.join() === "PAYEE_NOT_ALLOWED" && xferReq.decision === "needs-approval", "agent: two needs-approval requests (PAYEE_NOT_ALLOWED)");
  const relayOpts = { sessionSigner: sessionKey, sender: relayer, chainId: CHAIN_ID.toString(), module: M, expectFingerprint: DESK_FP, mode: "relayer", log: () => {}, error: () => {} };
  const moved = await processWalletOutbox({ outbox: OUTBOX, ...relayOpts });
  const mine = moved.filter((m) => m.intentId === payReq.intentId || m.intentId === xferReq.intentId);
  check(mine.length === 2 && mine.every((m) => m.status === "proposed"), `relayer: both become on-chain proposals (outbox/proposed)${mine.length === 2 ? "" : ` ${JSON.stringify(moved)}`}`);

  // The owner's own tunnel to the same desk command.
  {
    const po = pollen(ownerFlower), pt = pollen(tunnelFlower);
    pollinate(ownerFlower, po, pt, { expectPeerFingerprint: identityFingerprint(tunnelFlower) });
    pollinate(tunnelFlower, pt, po, { expectPeerFingerprint: OWNER_FP });
  }
  const ownerPolicy = createMcpPolicy({
    v: 1, default: "deny",
    peers: { [OWNER_FP.replace(/ /g, "")]: { label: "wallet-owner", methods: ["initialize", "notifications/*", "tools/list", "tools/call", "ping"], tools: ["wallet_status", "wallet_approvals", "wallet_decide"] } },
  });
  const oresp = createResponderBridgeSession({ flower: tunnelFlower, expectPeerFingerprint: OWNER_FP, hybrid: true });
  const oinit = createInitiatorBridgeSession({ flower: ownerFlower, invite: oresp.invite, expectPeerFingerprint: oresp.fingerprint });
  ownerHostIn = new PassThrough();
  const ownerHostOut = new PassThrough();
  const oh2r = new PassThrough(), or2h = new PassThrough(), otoResp = new PassThrough(), otoHost = new PassThrough();
  const otap = (src, dst) => { src.on("data", (c) => { ownerWire.push(c.toString("utf8")); dst.write(c); }); src.on("end", () => dst.end()); };
  otap(oh2r, otoResp);
  otap(or2h, otoHost);
  ownerBridges = [
    startHostBridge({ actor: oinit.actor, hostIn: ownerHostIn, hostOut: ownerHostOut, transportIn: otoHost, transportOut: oh2r, stderr: errSink, closeActorOnExit: true }),
    startResponderBridge({
      actor: oresp.actor, command: process.execPath,
      args: [CLI, "wallet", "serve", "--policy", policyFile, "--rpc", RPC_URL, "-f", deskFlowerFile, "--state", STATE, "--outbox", OUTBOX, "--owner", OWNER_FP],
      spawnOptions: { env: ENV }, transportIn: otoResp, transportOut: or2h, stderr: errSink, closeActorOnExit: true,
      policy: ownerPolicy, peerFingerprint: OWNER_FP,
    }),
  ];
  const owner_ = mcpClientFromStreams({ input: ownerHostOut, output: ownerHostIn, clientName: "wallet-owner" });
  const oi = await owner_.initialize();
  check(oi.serverInfo.name === "keyflower-wallet", "owner: initialize over their own ML-KEM-1024 / ML-DSA-87-pinned tunnel");
  await rejects(() => owner_.callTool("wallet_pay", { to: P[0], amount: "1", reason: "owner peer tries to spend as the agent" }), /policy|denied/i, "the owner's tunnel peer is denied the agent's spend tools");

  const list = await owner_.callTool("wallet_approvals");
  const byId = new Map(list.requests.map((q) => [q.intentId, q]));
  check(list.requests.length === 2 && byId.get(payReq.intentId)?.onChainStatus === "Pending" && byId.get(xferReq.intentId)?.onChainStatus === "Pending",
    "owner: wallet_approvals lists both requests, on-chain Pending");
  const vr = verifyApprovalRequest(byId.get(payReq.intentId), { expectAgentFingerprint: DESK_FP });
  check(vr.reason === "pay the new caterer deposit" && vr.intent.to === P[2] && vr.intent.amount === E(0.05).toString(), "owner: the request verifies against the pinned agent desk (reason, payee, amount)");

  const approveDoc = signOwnerDecision({ flower: ownerFlower, request: byId.get(payReq.intentId), decision: "APPROVE", expectAgentFingerprint: DESK_FP, reason: "yes, the caterer is booked" });
  const denyDoc = signOwnerDecision({ flower: ownerFlower, request: byId.get(xferReq.intentId), decision: "DENY", expectAgentFingerprint: DESK_FP, reason: "no tips in tUSD" });
  const qa = await owner_.callTool("wallet_decide", { approval: approveDoc.approval });
  const qd = await owner_.callTool("wallet_decide", { approval: denyDoc.approval });
  check(qa.status === "queued" && qd.status === "queued" && qa.decision === "APPROVE" && qd.decision === "DENY", "owner: APPROVE and DENY accepted by the desk (pinned owner) and queued");
  check(!ownerWire.some((f) => f.includes("caterer") || f.includes(P[2].slice(2))), "no request or decision text crosses the owner's tunnel in clear");

  // The decision relayer's gates: everything below is refused before any gas.
  const aBundle = JSON.parse(readFileSync(qa.decisionPath, "utf8"));
  const dBundle = JSON.parse(readFileSync(qd.decisionPath, "utf8"));
  const dopts = { sender: relayer, ownerSigner: owner, chainId: CHAIN_ID.toString(), module: M, expectOwnerFingerprint: OWNER_FP, expectAgentFingerprint: DESK_FP };
  const nonceBefore = await provider.getTransactionCount(await relayer.getAddress());
  await rejects(() => relayDecisionBundle(aBundle, { ...dopts, expectOwnerFingerprint: null }), /pinned owner/, "no pinned owner fingerprint: refused");
  await rejects(() => relayDecisionBundle(aBundle, { ...dopts, expectOwnerFingerprint: AGENT_FP }), /expected/, "pinned to another identity: refused");
  await rejects(() => relayDecisionBundle({ ...aBundle, doc: { ...aBundle.doc, intentId: xferReq.intentId } }, dopts), /signature is invalid/, "approval re-pointed at the other intent: PQ signature invalid");
  await rejects(() => relayDecisionBundle({ ...dBundle, decision: "APPROVE" }, dopts), /header does not match/, "a DENY doc whose header claims APPROVE: refused");
  await rejects(() => relayDecisionBundle({ ...aBundle, pqApprovalAttestation: denyDoc.pqApprovalAttestation }, dopts), /header does not match/, "a header citing another PQ attestation: refused");
  await rejects(() => relayDecisionBundle(aBundle, { ...dopts, isRevoked: (fp) => fp === OWNER_FP }), /revoked/, "owner identity revoked in the CRL: refused");
  await rejects(() => relayDecisionBundle(aBundle, { ...dopts, now: (Number(aBundle.doc.deadline) + 1) * 1000 }), /expired|deadline/, "an expired owner decision: refused");
  await rejects(() => relayDecisionBundle(aBundle, { ...dopts, ownerSigner: null }), /no ownerSignature and no coSigner or ownerSigner/, "no owner EVM signature available: refused");
  await rejects(() => relayDecisionBundle(aBundle, { ...dopts, ownerSigner: ethers.Wallet.createRandom() }), /BadOwnerSignature/, "a co-signer that is not the account's owner: the simulation catches BadOwnerSignature, nothing sent");
  const forged = signSpendApprovalLike(agentFlower, payReq.intentId);
  await rejects(() => relayDecisionBundle(forged, dopts), /expected/, "a decision signed by the agent's tunnel identity: refused");
  const deskFlower = restore(readFileSync(deskFlowerFile, "utf8").trim(), ENV.KEYFLOWER_PASSPHRASE);
  const selfApproved = signSpendApprovalLike(deskFlower, payReq.intentId);
  await rejects(() => relayDecisionBundle(selfApproved, { ...dopts, expectOwnerFingerprint: DESK_FP }), /agent session's own/, "a relayer misconfigured to trust the agent desk as owner still refuses self-approval");
  const ghost = signSpendApprovalLike(ownerFlower, `0x${"99".repeat(32)}`);
  await rejects(() => relayDecisionBundle(ghost, dopts), /no on-chain proposal/, "a decision for an intent with no on-chain proposal: refused");
  check((await provider.getTransactionCount(await relayer.getAddress())) === nonceBefore, "none of these refusals sent a transaction");

  // The relayer pass: the PQ-gated co-signer signs SpendDecision, the module records and executes.
  const before = await bal(P[2]);
  const usdBefore = await usd.balanceOf(P[2]);
  const done = await processDecisionOutbox({ outbox: OUTBOX, ...dopts, log: () => {}, error: () => {} });
  check(done.length === 2 && done.every((d) => d.status === "done"), "decision relayer: both decisions land (outbox/decisions/done)");
  check((await bal(P[2])) - before === E(0.05) && (await usd.balanceOf(P[2])) === usdBefore, "APPROVE: the new payee receives 0.05 AVAX; DENY: no tUSD moves");
  check((await mod.getProposal(A, payReq.intentId)).status === 4n && (await mod.getProposal(A, xferReq.intentId)).status === 3n, "on-chain: the approved proposal is Executed, the denied one Rejected");
  const decidedLogs = await mod.queryFilter(mod.filters.ProposalDecided(A));
  const evA = decidedLogs.find((l) => l.args.intentId === payReq.intentId);
  const evD = decidedLogs.find((l) => l.args.intentId === xferReq.intentId);
  check(evA?.args.pqApprovalAttestation === approveDoc.pqApprovalAttestation && evA.args.approve === true && evD?.args.pqApprovalAttestation === denyDoc.pqApprovalAttestation && evD.args.approve === false,
    "ProposalDecided events cite the owner's ML-DSA-87 approval attestations (audit link chain → PQ doc)");
  check(existsSync(join(OUTBOX, DECISION_DIRS.done, basename(qa.decisionPath))) && existsSync(join(OUTBOX, DECISION_DIRS.done, `${basename(qa.decisionPath)}.tx`)), "decision bundles moved to decisions/done with their tx hashes");
  check((await owner_.callTool("wallet_approvals")).requests.length === 0, "owner: nothing left to decide");
  const st = await tool("wallet_status");
  check(st.pendingApprovals.length === 0, "agent: wallet_status shows no pending approvals");
  owner_.close();

  // CLI end to end, hardware-wallet style: kf wallet approve (offline) → the owner's
  // device signs the SpendDecision typed data → kf wallet review --submit → relayer.
  const memo = ethers.hexlify(ethers.toUtf8Bytes("order #88"));
  const deskCmd = [process.execPath, CLI, "wallet", "serve", "--policy", policyFile, "--rpc", RPC_URL, "-f", deskFlowerFile, "--state", STATE, "--outbox", OUTBOX, "--owner", OWNER_FP];
  const callReq = await kfAsync(deskCmd.slice(2), `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "wallet_call", arguments: { target: merchant.target, data: merchant.interface.encodeFunctionData("buy", [88, memo]), value: E(0.6).toString(), reason: "buy SKU 88 (pricier than usual)" } } })}\n`);
  const cr = JSON.parse(callReq.stdout.trim().split("\n")[0]).result.structuredContent;
  check(cr.decision === "needs-approval" && cr.violations.includes("CALL_VALUE_OVER_MAX"), "wallet_call with 0.6 AVAX (max 0.5): needs-approval [CALL_VALUE_OVER_MAX]");
  await processWalletOutbox({ outbox: OUTBOX, ...relayOpts });
  const decFile = join(tmp, "call-decision.json");
  const apr = kf("wallet", "approve", join(OUTBOX, OUTBOX_DIRS.proposed, basename(cr.bundlePath)), "-f", ownerFlowerFile, "--expect", DESK_FP, "--reason", "ok, SKU 88 is worth it", "-o", decFile);
  const dec = JSON.parse(readFileSync(decFile, "utf8"));
  check(apr.status === 0 && dec.decision === "APPROVE" && dec.intentId === cr.intentId, "kf wallet approve: the owner signs APPROVE offline over the saved request");
  const td = dec.typedData;
  const hwSig = await owner.signTypedData(td.domain, td.types, td.message); // the owner's hardware wallet
  const sub = await kfAsync(["wallet", "review", "--submit", decFile, "--owner-signature", hwSig, "--json", "--", ...deskCmd]);
  const so = JSON.parse(sub.stdout || "{}");
  check(sub.status === 0 && so.status === "queued", `kf wallet review --submit (with the device signature) queues it at the desk${sub.status ? `: ${sub.stderr}` : ""}`);
  const qb = JSON.parse(readFileSync(so.decisionPath, "utf8"));
  check(qb.kind === DECISION_BUNDLE_KIND && qb.ownerSignature === hwSig.toLowerCase(), "the queued decision carries the owner-device signature");
  const r = await processDecisionOutbox({ outbox: OUTBOX, ...dopts, ownerSigner: null, log: () => {}, error: () => {} });
  const ex = r.find((x) => x.intentId === cr.intentId);
  const rcpt = await provider.getTransactionReceipt(ex?.executeTxHash ?? ethers.ZeroHash);
  const bought = rcpt?.logs.map((l) => { try { return merchant.interface.parseLog(l); } catch { return null; } }).find((x) => x?.name === "Bought");
  check(ex?.status === "done" && ex.executed && bought && bought.args.buyer.toLowerCase() === A && bought.args.value === E(0.6) && bought.args.memo === memo,
    "relayer without a co-signer key: the device signature decides, and the approved CALL runs with the agent's calldata (merchant.buy(88) for 0.6 AVAX)");
}

// ===========================================================================
section("6c. F4: the decision relayer uses a scoped co-signer, not an owner key");
{
  const coSigner = ethers.Wallet.createRandom();
  await ownerModule("setDecisionCoSigner", [coSigner.address, [ethers.ZeroAddress], [E(0.04)]]);
  const relayOpts = { sessionSigner: sessionKey, sender: relayer, chainId: CHAIN_ID.toString(), module: M, expectFingerprint: DESK_FP, mode: "relayer", policy, log: () => {}, error: () => {} };
  const req = await tool("wallet_pay", { to: P[2], amount: E(0.03).toString(), reason: "co-signed: one-off courier" });
  const big = await payAgain("wallet_pay", { to: P[2], amount: E(0.05).toString(), reason: "co-signed: over the co-signer allowance" });
  check(req.decision === "needs-approval" && big.decision === "needs-approval", "two PAYs to a new payee: needs-approval");
  const moved = await processWalletOutbox({ outbox: OUTBOX, ...relayOpts });
  check(moved.length === 2 && moved.every((x) => x.status === "proposed"), "both become on-chain proposals");
  const queue = (id) => {
    const b = signSpendApprovalLike(ownerFlower, id);
    const path = join(OUTBOX, DECISION_DIRS.queue, `cosign-${id.slice(2, 10)}.decision.json`);
    writeFileSync(path, JSON.stringify(b, null, 2));
    return { b, path };
  };
  const copts = { sender: relayer, coSigner, chainId: CHAIN_ID.toString(), module: M, expectOwnerFingerprint: OWNER_FP, expectAgentFingerprint: DESK_FP };
  const bigBundle = signSpendApprovalLike(ownerFlower, big.intentId);
  const nonceBefore = await provider.getTransactionCount(await relayer.getAddress());
  await rejects(() => relayDecisionBundle(bigBundle, copts), /co-signer allowance .* cannot cover/, "0.05 over the 0.04 co-signer allowance: refused before gas, the owner must decide");
  await rejects(() => relayDecisionBundle(bigBundle, { ...copts, coSigner: ethers.Wallet.createRandom() }), /no live co-signer/, "a key that is not the account's registered co-signer: refused before gas");
  check((await provider.getTransactionCount(await relayer.getAddress())) === nonceBefore, "neither refusal sent a transaction");
  const q = queue(req.intentId);
  const before = await bal(P[2]);
  const done = await processDecisionOutbox({ outbox: OUTBOX, ...copts, log: () => {}, error: () => {} });
  const rec = await provider.getTransactionReceipt(done[0].decideTxHash);
  check(done.length === 1 && done[0].status === "done" && existsSync(join(OUTBOX, DECISION_DIRS.done, basename(q.path))), "decision relayer (CO_SIGNER_KEY, no owner key): the owner's PQ APPROVE lands, bundle -> decisions/done");
  check((await bal(P[2])) - before === E(0.03) && await mod.coSignerAllowance(A, ethers.ZeroAddress) === E(0.01), "the payee gets 0.03 AVAX; co-signer allowance 0.04 -> 0.01");
  check(rec.logs.some((l) => { try { return mod.interface.parseLog(l)?.name === "ProposalDecidedByCoSigner"; } catch { return false; } }), "the decision is recorded as ProposalDecidedByCoSigner");
  // The owner denies the big one with their PQ key; the co-signer may always relay a DENY.
  writeFileSync(join(OUTBOX, DECISION_DIRS.queue, `cosign-${big.intentId.slice(2, 10)}.decision.json`), JSON.stringify(signSpendApprovalLike(ownerFlower, big.intentId, "DENY"), null, 2));
  const d2 = await processDecisionOutbox({ outbox: OUTBOX, ...copts, log: () => {}, error: () => {} });
  check(d2.length === 1 && d2[0].status === "done" && (await mod.getProposal(A, big.intentId)).status === 3n && await mod.coSignerAllowance(A, ethers.ZeroAddress) === E(0.01),
    "the co-signer relays the owner's PQ DENY for the big one: Rejected, allowance untouched");
}

// ===========================================================================
section("7. Kill switch: owner suspends the agent; desk and relayer both stop");
{
  const queued = await tool("wallet_transfer", { asset: "tUSD", to: P[0], amount: "1000", reason: "queued before the suspension" });
  check(queued.decision === "allow", "a spend is queued before the owner acts");
  await ownerModule("suspendAgent", [sessionKey.address]);
  const after = await tool("wallet_transfer", { asset: "tUSD", to: P[0], amount: "1000", reason: "after the suspension" });
  check(/no active on-chain session/.test(after.refused ?? ""), "the desk (--rpc) refuses to sign once the session is suspended");
  await rejects(() => relaySpendBundle(JSON.parse(readFileSync(queued.bundlePath, "utf8")), {
    sessionSigner: sessionKey, sender: relayer, chainId: CHAIN_ID.toString(), module: M, expectFingerprint: DESK_FP, mode: "relayer",
  }), /no active session/, "the relayer refuses the already-queued bundle before gas");
  const st = await tool("wallet_status");
  check(st.onChain.active === false, "wallet_status reports the suspended session");
}

// ===========================================================================
section("8. `kf wallet serve --rpc` fails fast on a session that does not match");
{
  const drift = join(tmp, "drift.json");
  writeFileSync(drift, JSON.stringify({ ...policy, payees: [P[0]] }));
  const r = await kfAsync(["wallet", "serve", "--policy", drift, "--rpc", RPC_URL, "-f", deskFlowerFile, "--state", join(tmp, "s3.json"), "--outbox", join(tmp, "o3")]);
  check(r.status === 1 && /does not match this desk/.test(r.stderr) && r.stdout === "", "a desk started with a policy the owner never registered exits before serving MCP");
}

// ===========================================================================
section("9. F5/F8 audit: every on-chain spend cross-checked against the PQ outbox");
{
  const rpc = (method, params) => hre.network.provider.request({ method, params });
  const abiEvents = mod.interface.fragments.filter((f) => f.type === "event" && f.name !== "EIP712DomainChanged"); // OZ EIP712 base, never emitted
  check(abiEvents.length === WALLET_EVENTS.length && abiEvents.every((f) => WALLET_EVENTS.some((e) => e.name === f.name && e.topic0 === f.topicHash)),
    `the zero-dep indexer knows all ${abiEvents.length} module events with the compiled ABI's topic hashes`);
  const store = join(tmp, "audit", "events.jsonl");
  const base = { rpc, chainId: CHAIN_ID.toString(), module: M, account: A, outbox: OUTBOX, store, deskFingerprint: DESK_FP, ownerFingerprint: OWNER_FP };
  const clean = await runWalletAudit({ ...base, fromBlock: 0, span: 7 });
  const decided = clean.records.filter((r) => r.name === "ProposalDecided");
  const direct = clean.warnings.filter((w) => w.code === "APPROVED_WITHOUT_PQ_DECISION");
  check(clean.clean && clean.spends >= 5 && clean.attestedSpends === clean.spends - 1,
    `audit of the whole pipeline is clean: ${clean.attestedSpends}/${clean.spends} executed spends fully attested by ML-DSA-87 documents`);
  check(direct.length === 1 && direct[0].args.intentId === proposal.intentId,
    "the one exception is section 4's owner approval made directly as the account (no PQ decision document): a warning, not an alert");
  check(decided.length >= 1 && decided.every((r) => r.code === "ATTESTED"), "every on-chain owner decision matches a verified ML-DSA-87 owner decision document");
  check(clean.records.filter((r) => r.name === "ProposalExecuted").every((r) => r.code === "EXECUTED_AFTER_APPROVAL" || (r.code === "APPROVED_WITHOUT_PQ_DECISION" && r.args.intentId === proposal.intentId)),
    "every executed proposal follows an on-chain approval");
  check(clean.scan.caughtUp && clean.scan.newEvents === clean.records.length && existsSync(store), "scan walked the chain in 7-block chunks into the append-only event cache");

  // Threat model F5: a leaked session key spends with no PQ document at all.
  const r = kf("wallet", "policy", policyFile, "-f", deskFlowerFile, "--json");
  const out = JSON.parse(r.stdout);
  await ownerModule("setSession", [out.setSession.agent, out.setSession.config]); // owner re-enables the agent
  const rd = createSpendModuleReader({ module: M, request: (a) => hre.network.provider.request(a) });
  const nonce = (await rd.session(A, sessionKey.address)).nonce;
  const fields = { chainId: CHAIN_ID.toString(), module: M, account: A, agent: sessionKey.address, action: "PAY", asset: "native", to: P[1], amount: E(0.001).toString(), nonce, deadline: String((await latest()) + 600n) };
  const fakeAttestation = ethers.hexlify(ethers.randomBytes(32)); // non-zero is all the module checks
  const td = W.spendTypedData(W.normalizeSpendFields(fields), fakeAttestation);
  const sig = await sessionKey.signTypedData(td.domain, td.types, td.message);
  const before = await bal(P[1]);
  await (await outsider.sendTransaction({ to: M, data: W.encodeExecuteSpendCalldata(W.normalizeSpendFields(fields), fakeAttestation, sig) })).wait();
  check(await bal(P[1]) - before === E(0.001), "attack: the leaked session key alone moved 0.001 AVAX (in budget, so the chain accepts it)");

  const after = await runWalletAudit(base);
  check(!after.clean && after.alerts.length === 1 && after.alerts[0].code === "UNATTESTED_SPEND" && after.alerts[0].args.pqAttestation === fakeAttestation,
    "incremental audit flags exactly that spend: UNATTESTED_SPEND, citing the fake attestation");
  check(after.scan.newEvents >= 2 && after.records.length === clean.records.length + after.scan.newEvents, "incremental run resumed from the cursor and reused the cached events");

  // A document with tampered fields is not accepted as cover for an event.
  const victim = clean.records.find((x) => x.name === "SpendExecuted");
  const docPath = join(OUTBOX, victim.document);
  const original = readFileSync(docPath, "utf8");
  const tampered = JSON.parse(original);
  tampered.doc.amount = (BigInt(tampered.doc.amount) + 1n).toString();
  writeFileSync(docPath, JSON.stringify(tampered));
  const t = await runWalletAudit(base);
  check(t.alerts.some((x) => x.code === "UNATTESTED_SPEND" && x.eventKey === victim.eventKey) && t.warnings.some((w) => w.code === "OUTBOX_DOCUMENT_INVALID"),
    "a tampered outbox document fails ML-DSA-87 verification: its spend turns into an alert, the file into a warning");
  writeFileSync(docPath, original);

  // CLI: exit 2 while the alert stands, JSON summary for cron / health.
  const c = await kfAsync(["wallet", "audit", "--rpc", RPC_URL, "--policy", policyFile, "--outbox", OUTBOX, "--expect", DESK_FP, "--owner", OWNER_FP, "--store", join(tmp, "audit-cli.jsonl"), "--from", "0", "--json"]);
  const cj = JSON.parse(c.stdout || "{}");
  check(c.status === 2 && cj.clean === false && cj.alerts?.length === 1 && cj.alerts[0].code === "UNATTESTED_SPEND", "kf wallet audit --json exits 2 and reports the one UNATTESTED_SPEND");
}

// ----------------------------------------------------------------- teardown
hostIn.end();
ownerHostIn?.end();
await Promise.allSettled([hostBridge.done, respBridge.done, ...ownerBridges.map((b) => b.done)]);
check(/policy denied \(.*method=tools\/call, target=wallet_call\)/.test(deskStderr) && !wire.some((f) => f.includes("Policy denied")), "the tunnel logged the wallet_call denial on stderr; the wire carried it only as ciphertext");
rpcServer.close();
rmSync(tmp, { recursive: true, force: true });
console.log(`\nwallet-pipeline: ${pass} passed, ${fail} failed`);
process.exit(process.exitCode ?? 0);
