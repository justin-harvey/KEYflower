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
// Hardhat Network (EDR) in-process, chainId 43113, Cancun; the desk child
// reaches it through a tiny local HTTP JSON-RPC bridge.
import { ethers } from "ethers";
import { readFileSync, existsSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, dirname, basename } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync, spawn } from "node:child_process";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";
import { plant, pollen, pollinate, identityFingerprint } from "../../keyflower.mjs";
import * as W from "../../agent/wallet.mjs";
import { createWalletDesk, OUTBOX_DIRS } from "../../agent/wallet-mcp.mjs";
import { createSpendModuleReader } from "../../agent/wallet-chain.mjs";
import { createMcpPolicy, POLICY_DENIED_CODE } from "../../tunnel/mcp-policy.mjs";
import {
  createResponderBridgeSession, createInitiatorBridgeSession, startHostBridge, startResponderBridge,
} from "../../tunnel/mcp-bridge.mjs";
import { relaySpendBundle, processWalletOutbox } from "../scripts/wallet-relay.mjs";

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
function kfAsync(args, input = "") {
  return new Promise((resolve) => {
    const c = spawn(process.execPath, [CLI, ...args], { env: ENV, stdio: ["pipe", "pipe", "pipe"] });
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

const latest = async () => BigInt((await provider.getBlock("latest")).timestamp);
const policy = {
  kind: W.POLICY_KIND, chainId: CHAIN_ID.toString(), module: M, account: A, agent: sessionKey.address,
  expiresAt: String((await latest()) + 30n * 86400n), maxIntentTtlSeconds: 3600,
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
const resp = createResponderBridgeSession({ flower: tunnelFlower, hybrid: true });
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
  args: [CLI, "wallet", "serve", "--policy", policyFile, "--rpc", RPC_URL, "-f", deskFlowerFile, "--state", STATE, "--outbox", OUTBOX],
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
  check(list.result?.tools?.length === 4, "tools/list over the tunnel: 4 wallet tools");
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
section("7. Kill switch: owner suspends the agent; desk and relayer both stop");
{
  const queued = await tool("wallet_pay", { to: P[0], amount: "1000", reason: "queued before the suspension" });
  check(queued.decision === "allow", "a spend is queued before the owner acts");
  await ownerModule("suspendAgent", [sessionKey.address]);
  const after = await tool("wallet_pay", { to: P[0], amount: "1000", reason: "after the suspension" });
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

// ----------------------------------------------------------------- teardown
hostIn.end();
await Promise.allSettled([hostBridge.done, respBridge.done]);
check(/policy denied \(.*method=tools\/call, target=wallet_call\)/.test(deskStderr) && !wire.some((f) => f.includes("Policy denied")), "the tunnel logged the wallet_call denial on stderr; the wire carried it only as ciphertext");
rpcServer.close();
rmSync(tmp, { recursive: true, force: true });
console.log(`\nwallet-pipeline: ${pass} passed, ${fail} failed`);
process.exit(process.exitCode ?? 0);
