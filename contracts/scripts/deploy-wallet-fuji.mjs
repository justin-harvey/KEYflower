// KEYflower Agent Wallet M5: Avalanche Fuji testnet pilot (dev toolchain, ethers).
// Deploys and configures a spend-limited agent wallet, step by step, so the
// pilot can be reproduced from contracts/WALLET-FUJI-RUNBOOK.md alone.
//
//   plan             read-only: chain, canonical EntryPoint v0.7, deployer balance, what deploy will do
//   deploy           DEPLOYER_KEY: KeyflowerSpendModule + ERC-7579 account (owner = --owner)
//                    + testnet stablecoin (or --stablecoin 0x…), funds the account → manifest
//   install          OWNER_KEY: owner UserOps install the module as validator (1) + executor (2)
//   policy-template  write a starter keyflower/agent-spend-policy/v1 for this deployment
//   session          OWNER_KEY: register the agent session from `kf wallet policy … --json` output
//   verify           read-only: every deployment + session check, exit 1 on any failure
//   sign-decision    OWNER_KEY: sign a `kf wallet approve|deny` decision's SpendDecision typed
//                    data (stands in for the owner's device; the relayer never needs OWNER_KEY)
//   gas-allowance    OWNER_KEY: set the agent session's UserOp gas allowance (M7)
//   co-signer        OWNER_KEY: register / rotate / remove the decision co-signer (F4): it can
//                    deny any proposal and approve within a per-asset allowance, nothing else
//   account-cap      OWNER_KEY: cap what all agents of the account together spend per window
//   paymaster        OWNER_KEY: allow / disallow a sponsoring paymaster for agent UserOps (F3)
//   kill-switch      OWNER_KEY: --suspend-agent 0x… | --pause | --unpause | --revoke-pq 0x<bytes16>
//
// Owner UserOps are self-bundled: the submitter (BUNDLER_KEY, else DEPLOYER_KEY)
// calls EntryPoint.handleOps directly and the account pays the prefund. A public
// bundler (and its ERC-7562 validation-rule trace) is a separate, human step.
//
// Testnet only, unaudited: refuses Avalanche C-Chain mainnet (43114).

import { readFileSync, writeFileSync, renameSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import { normalizeSpendPolicy, spendPolicyHash } from "../../agent/wallet.mjs";
import { ENTRYPOINT_IFACE, explainRevert, walletArtifact, readSession } from "./wallet-relay.mjs";

export const WALLET_MANIFEST_KIND = "keyflower/agent-wallet-deployment/v1";
export const FUJI_CHAIN_ID = 43113;
export const AVALANCHE_MAINNET_CHAIN_ID = 43114;
export const FUJI_DEFAULT_RPC = "https://api.avax-test.network/ext/bc/C/rpc";
export const FUJI_EXPLORER_BASE = "https://testnet.snowtrace.io";
// The canonical ERC-4337 EntryPoint v0.7 (same address on every chain that has it).
export const CANONICAL_ENTRYPOINT_V07 = "0x0000000071727de22e5e9d8baf0edac6f37da032";
// Circle's testnet USDC on Fuji (6 decimals), usable via --stablecoin.
export const FUJI_USDC = "0x5425890298aed601595a70ab815c96711a31bc65";
export const MODULE_TYPE_VALIDATOR = 1n;
export const MODULE_TYPE_EXECUTOR = 2n;
export const OWNER_USEROP_GAS = Object.freeze({ verificationGasLimit: 500_000n, callGasLimit: 1_000_000n, preVerificationGas: 60_000n });
// Defaults sized for faucet AVAX: the account's float + a little deployer headroom.
export const DEFAULT_FUND_AVAX = "0.2";
export const DEFAULT_MINT_USD = "1000";
const DEPLOY_HEADROOM_AVAX = "0.05";

const ERC20_ABI = [
  "function balanceOf(address) view returns (uint256)",
  "function decimals() view returns (uint8)",
  "function symbol() view returns (string)",
];

const isLocalRpc = (rpc) => /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(\/|$)/i.test(rpc ?? "");
const addr = (v, what) => {
  if (typeof v !== "string" || !ethers.isAddress(v)) throw new Error(`${what} must be a 0x address, got ${v}`);
  return ethers.getAddress(v).toLowerCase();
};
const u128pair = (hi, lo) => ethers.toBeHex((BigInt(hi) << 128n) | BigInt(lo), 32);

export function assertPilotChain(chainId, { allowChainId = null } = {}) {
  const id = Number(chainId);
  if (id === AVALANCHE_MAINNET_CHAIN_ID) throw new Error("refusing Avalanche C-Chain mainnet (43114): the Agent Wallet is unaudited, testnet only (M7 gates)");
  if (id !== FUJI_CHAIN_ID && id !== Number(allowChainId)) {
    throw new Error(`chain ${id} is not Avalanche Fuji (${FUJI_CHAIN_ID}); pass --allow-chain-id ${id} for another testnet`);
  }
  return id;
}

export function explorerLink(manifest, kind, value) {
  if (manifest.network !== "fuji") return null;
  return `${FUJI_EXPLORER_BASE}/${kind}/${value}`;
}

export function writeAtomicJson(path, obj) {
  const p = resolve(path);
  writeFileSync(`${p}.tmp`, `${JSON.stringify(obj, null, 2)}\n`);
  renameSync(`${p}.tmp`, p);
}

export function readManifest(path) {
  const m = JSON.parse(readFileSync(resolve(path), "utf8"));
  if (m?.kind !== WALLET_MANIFEST_KIND) throw new Error(`${path} is not a ${WALLET_MANIFEST_KIND} manifest`);
  return m;
}

async function hasCode(provider, a) {
  return (await provider.getCode(a)) !== "0x";
}

// ------------------------------------------------------------------ plan
export async function planWalletPilot(provider, { deployer = null, entryPoint = CANONICAL_ENTRYPOINT_V07, deployEntryPoint = false, stablecoin = null, fundAvax = DEFAULT_FUND_AVAX, allowChainId = null } = {}) {
  const chainId = assertPilotChain((await provider.getNetwork()).chainId, { allowChainId });
  const ep = addr(entryPoint, "entry point");
  const epLive = await hasCode(provider, ep);
  const steps = [];
  const problems = [];
  if (deployEntryPoint) steps.push("deploy a private EntryPoint v0.7.0 (local rehearsal only: public bundlers will not serve it)");
  else if (!epLive) problems.push(`no EntryPoint v0.7 code at ${ep} on chain ${chainId} (pass --deploy-entry-point for a local rehearsal)`);
  steps.push("deploy KeyflowerSpendModule", "deploy TestERC7579Account(entryPoint, owner)");
  if (stablecoin) {
    const sc = addr(stablecoin, "--stablecoin");
    if (!(await hasCode(provider, sc))) problems.push(`no contract at --stablecoin ${sc}`);
    steps.push(`use existing stablecoin ${sc} (fund the account yourself, e.g. faucet.circle.com)`);
  } else steps.push("deploy PilotStablecoin (tUSD, owner-only mint) and mint to the account");
  steps.push(`send ${fundAvax} AVAX to the account (its float: agent payments + UserOp prefunds)`);
  let deployerBalance = null;
  const need = ethers.parseEther(fundAvax) + ethers.parseEther(DEPLOY_HEADROOM_AVAX);
  if (deployer) {
    deployerBalance = await provider.getBalance(deployer);
    if (deployerBalance < need) problems.push(`deployer ${deployer} has ${ethers.formatEther(deployerBalance)} AVAX, needs about ${ethers.formatEther(need)} (faucet: https://core.app/tools/testnet-faucet/?subnet=c&token=c)`);
  }
  const fee = await provider.getFeeData();
  return {
    chainId, entryPoint: ep, entryPointLive: epLive, deployer: deployer ? deployer.toLowerCase() : null,
    deployerBalanceAvax: deployerBalance === null ? null : ethers.formatEther(deployerBalance),
    deployerNeedsAvax: ethers.formatEther(need),
    maxFeePerGasGwei: fee.maxFeePerGas === null ? null : ethers.formatUnits(fee.maxFeePerGas, "gwei"),
    steps, problems, ok: problems.length === 0,
  };
}

// ------------------------------------------------------------------ deploy
async function deployArtifact(name, args, signer, log) {
  const a = walletArtifact(name);
  const c = await new ethers.ContractFactory(a.abi, a.bytecode, signer).deploy(...args);
  const rcpt = await c.deploymentTransaction().wait();
  log(`deployed ${name} at ${c.target} (tx ${rcpt.hash})`);
  return { contract: c, txHash: rcpt.hash };
}

export async function deployWalletPilot(deployer, {
  owner, entryPoint = CANONICAL_ENTRYPOINT_V07, deployEntryPoint = false, stablecoin = null,
  fundAvax = DEFAULT_FUND_AVAX, mintUsd = DEFAULT_MINT_USD, rpc = null, allowChainId = null,
}, { log = () => {} } = {}) {
  const provider = deployer.provider;
  const ownerAddr = addr(owner, "--owner");
  const deployerAddr = (await deployer.getAddress()).toLowerCase();
  const plan = await planWalletPilot(provider, { deployer: deployerAddr, entryPoint, deployEntryPoint, stablecoin, fundAvax, allowChainId });
  if (!plan.ok) throw new Error(`deploy plan has problems:\n  - ${plan.problems.join("\n  - ")}`);
  const txs = {};
  let ep = plan.entryPoint;
  if (deployEntryPoint) {
    const d = await deployArtifact("EntryPoint", [], deployer, log);
    ep = d.contract.target.toLowerCase();
    txs.entryPoint = d.txHash;
  }
  const mod = await deployArtifact("KeyflowerSpendModule", [], deployer, log);
  txs.module = mod.txHash;
  const acct = await deployArtifact("TestERC7579Account", [ep, ownerAddr], deployer, log);
  txs.account = acct.txHash;
  const A = acct.contract.target.toLowerCase();
  let sc;
  if (stablecoin) {
    const c = new ethers.Contract(addr(stablecoin, "--stablecoin"), ERC20_ABI, provider);
    sc = { address: c.target.toLowerCase(), symbol: await c.symbol(), decimals: Number(await c.decimals()), deployed: false };
  } else {
    const d = await deployArtifact("PilotStablecoin", [deployerAddr], deployer, log);
    txs.stablecoin = d.txHash;
    const amount = ethers.parseUnits(mintUsd, 6);
    const mt = await (await d.contract.mint(A, amount)).wait();
    txs.mint = mt.hash;
    log(`minted ${mintUsd} tUSD to the account (tx ${mt.hash})`);
    sc = { address: d.contract.target.toLowerCase(), symbol: "tUSD", decimals: 6, deployed: true };
  }
  const fund = await (await deployer.sendTransaction({ to: A, value: ethers.parseEther(fundAvax) })).wait();
  txs.fund = fund.hash;
  log(`sent ${fundAvax} AVAX to the account (tx ${fund.hash})`);
  const manifest = {
    kind: WALLET_MANIFEST_KIND,
    network: isLocalRpc(rpc) ? "local" : plan.chainId === FUJI_CHAIN_ID ? "fuji" : "testnet",
    chainId: String(plan.chainId),
    entryPoint: ep,
    entryPointCanonical: ep === CANONICAL_ENTRYPOINT_V07,
    module: mod.contract.target.toLowerCase(),
    account: A,
    accountImpl: "TestERC7579Account (OpenZeppelin 5.4 AccountERC7579 + ECDSA owner; pilot only)",
    owner: ownerAddr,
    deployer: deployerAddr,
    stablecoin: sc,
    deployedAtBlock: String(fund.blockNumber),
    deployedAt: new Date().toISOString(),
    txs,
  };
  manifest.explorer = manifest.network === "fuji"
    ? { module: explorerLink(manifest, "address", manifest.module), account: explorerLink(manifest, "address", A), stablecoin: explorerLink(manifest, "address", sc.address) }
    : null;
  return { manifest, plan };
}

// ------------------------------------------------------------------ owner UserOps
export async function ownerUserOp({ manifest, ownerSigner, submitter, callData, gas = {} }) {
  const provider = submitter.provider;
  const ep = new ethers.Contract(manifest.entryPoint, ENTRYPOINT_IFACE, submitter);
  const fee = await provider.getFeeData();
  const maxFee = gas.maxFeePerGas ?? fee.maxFeePerGas ?? fee.gasPrice;
  const maxPriority = gas.maxPriorityFeePerGas ?? fee.maxPriorityFeePerGas ?? maxFee;
  const op = {
    sender: manifest.account,
    nonce: await ep.getNonce(manifest.account, 0n), // key 0: no validator module, the account's native owner check
    initCode: "0x",
    callData,
    accountGasLimits: u128pair(gas.verificationGasLimit ?? OWNER_USEROP_GAS.verificationGasLimit, gas.callGasLimit ?? OWNER_USEROP_GAS.callGasLimit),
    preVerificationGas: gas.preVerificationGas ?? OWNER_USEROP_GAS.preVerificationGas,
    gasFees: u128pair(maxPriority, maxFee),
    paymasterAndData: "0x",
    signature: "0x",
  };
  const userOpHash = await ep.getUserOpHash(op);
  op.signature = ownerSigner.signingKey.sign(userOpHash).serialized;
  let rcpt;
  try {
    rcpt = await (await ep.handleOps([op], await submitter.getAddress())).wait();
  } catch (e) {
    throw new Error(`handleOps reverted: ${explainRevert(e?.data ?? e?.info?.error?.data) ?? e.shortMessage ?? e.message}`);
  }
  let success = false, revert = null;
  for (const l of rcpt.logs) {
    let p = null;
    try { p = ENTRYPOINT_IFACE.parseLog(l); } catch {}
    if (p?.name === "UserOperationEvent" && p.args.userOpHash === userOpHash) success = p.args.success;
    if (p?.name === "UserOperationRevertReason" && p.args.userOpHash === userOpHash) revert = explainRevert(p.args.revertReason) ?? p.args.revertReason;
  }
  if (!success) throw new Error(`owner UserOp ${userOpHash} did not succeed${revert ? `: ${revert}` : ""} (tx ${rcpt.hash})`);
  return { userOpHash, txHash: rcpt.hash };
}

const accountIface = () => new ethers.Interface(walletArtifact("TestERC7579Account").abi);
const moduleIface = () => new ethers.Interface(walletArtifact("KeyflowerSpendModule").abi);
const execSingle = (target, value, data) => accountIface().encodeFunctionData("execute", [
  ethers.ZeroHash, ethers.solidityPacked(["address", "uint256", "bytes"], [target, value, data]),
]);
export const encodeModuleCall = (manifest, fn, args) => execSingle(manifest.module, 0n, moduleIface().encodeFunctionData(fn, args));

async function checkOwnerKey(manifest, ownerSigner) {
  const a = (await ownerSigner.getAddress()).toLowerCase();
  if (a !== manifest.owner) throw new Error(`OWNER_KEY is ${a}, but the account's owner is ${manifest.owner}`);
}

export async function installSpendModule({ manifest, ownerSigner, submitter, log = () => {} }) {
  await checkOwnerKey(manifest, ownerSigner);
  const acct = new ethers.Contract(manifest.account, accountIface(), submitter);
  const done = [];
  for (const [type, label] of [[MODULE_TYPE_VALIDATOR, "validator"], [MODULE_TYPE_EXECUTOR, "executor"]]) {
    if (await acct.isModuleInstalled(type, manifest.module, "0x")) { log(`module already installed as ${label}`); continue; }
    const r = await ownerUserOp({ manifest, ownerSigner, submitter, callData: accountIface().encodeFunctionData("installModule", [type, manifest.module, "0x"]) });
    log(`installed module as ${label} (userOp ${r.userOpHash}, tx ${r.txHash})`);
    done.push({ type: label, ...r });
  }
  return done;
}

// Cross-check `kf wallet policy … --json` output against the manifest before the owner signs anything.
export function checkSetSession(manifest, out) {
  if (!out?.setSession?.config || !out.policy) throw new Error("expected the JSON from `kf wallet policy <policy.json> -f <desk flower> --json`");
  const pol = normalizeSpendPolicy(out.policy);
  const want = { chainId: manifest.chainId, module: manifest.module, account: manifest.account };
  for (const [k, v] of Object.entries(want)) if (String(pol[k]).toLowerCase() !== v) throw new Error(`policy ${k} ${pol[k]} is not this deployment's ${v}`);
  if (out.setSession.agent.toLowerCase() !== pol.agent) throw new Error("setSession.agent does not match policy.agent");
  const ph = spendPolicyHash(pol);
  if (out.policyHash !== ph || out.setSession.config.policyHash !== ph) throw new Error(`policyHash mismatch (recomputed ${ph})`);
  return pol;
}

export async function registerAgentSession({ manifest, ownerSigner, submitter, setSessionOut, log = () => {} }) {
  await checkOwnerKey(manifest, ownerSigner);
  const pol = checkSetSession(manifest, setSessionOut);
  const r = await ownerUserOp({ manifest, ownerSigner, submitter, callData: encodeModuleCall(manifest, "setSession", [setSessionOut.setSession.agent, setSessionOut.setSession.config]) });
  log(`registered agent ${pol.agent} (pq ${setSessionOut.setSession.config.pqFingerprint}, policy ${setSessionOut.policyHash}) userOp ${r.userOpHash}, tx ${r.txHash}`);
  return r;
}

export async function killSwitch({ manifest, ownerSigner, submitter, suspendAgent = null, pause = null, revokePq = null }) {
  await checkOwnerKey(manifest, ownerSigner);
  let callData;
  if (suspendAgent) callData = encodeModuleCall(manifest, "suspendAgent", [addr(suspendAgent, "--suspend-agent")]);
  else if (pause !== null) callData = encodeModuleCall(manifest, "setPaused", [Boolean(pause)]);
  else if (revokePq) {
    if (!/^0x[0-9a-fA-F]{32}$/.test(revokePq)) throw new Error("--revoke-pq needs a 0x bytes16 fingerprint (kf wallet info)");
    callData = encodeModuleCall(manifest, "revokePqFingerprint", [revokePq]);
  } else throw new Error("kill-switch needs one of --suspend-agent 0x…, --pause, --unpause, --revoke-pq 0x…");
  return ownerUserOp({ manifest, ownerSigner, submitter, callData });
}

// M7: set (not add) the agent session's remaining UserOp gas allowance.
export async function setAgentGasAllowance({ manifest, ownerSigner, submitter, agent, avax }) {
  await checkOwnerKey(manifest, ownerSigner);
  const wei = ethers.parseEther(String(avax));
  if (wei >= 1n << 128n) throw new Error("--avax is out of range");
  return ownerUserOp({ manifest, ownerSigner, submitter, callData: encodeModuleCall(manifest, "setGasAllowance", [addr(agent, "--agent"), wei]) });
}

// F4: register (or rotate, or with signer 0x0 remove) the account's decision co-signer.
// `allowances`: { avax?: "0.1", stable?: "50" } in whole units (the stablecoin has 6 decimals).
export async function setDecisionCoSigner({ manifest, ownerSigner, submitter, signer, avax = null, stable = null }) {
  await checkOwnerKey(manifest, ownerSigner);
  const who = addr(signer, "--signer");
  const assets = [], amounts = [];
  if (avax != null) { assets.push(ethers.ZeroAddress); amounts.push(ethers.parseEther(String(avax))); }
  if (stable != null) { assets.push(manifest.stablecoin.address); amounts.push(ethers.parseUnits(String(stable), manifest.stablecoin.decimals ?? 6)); }
  if (who === ethers.ZeroAddress ? assets.length : !assets.length) throw new Error("co-signer: give --avax and/or --stable for a signer, neither to remove it (--signer 0x0…0)");
  return ownerUserOp({ manifest, ownerSigner, submitter, callData: encodeModuleCall(manifest, "setDecisionCoSigner", [who, assets, amounts]) });
}

// Cap what all agents of the account together spend per window, of AVAX or the
// stablecoin (`avax` or `stable` in whole units), or with remove, lift that cap.
export async function setAccountCap({ manifest, ownerSigner, submitter, avax = null, stable = null, windowSeconds = 86400, remove = false }) {
  await checkOwnerKey(manifest, ownerSigner);
  if ((avax == null) === (stable == null)) throw new Error("account-cap: give either --avax or --stable (one cap per asset)");
  const native = avax != null;
  const amount = remove ? 0n : native ? ethers.parseEther(String(avax)) : ethers.parseUnits(String(stable), manifest.stablecoin.decimals ?? 6);
  if (!remove && amount <= 0n) throw new Error("account-cap: the cap must be more than 0 (--remove lifts it, kill-switch --pause stops every agent)");
  const seconds = remove ? 0 : Number(windowSeconds);
  if (!remove && !(Number.isInteger(seconds) && seconds >= 60 && seconds <= 366 * 86400)) throw new Error("account-cap: --window must be 60 to 31622400 seconds");
  const code = await submitter.provider.getCode(manifest.module);
  if (!code.includes(moduleIface().getFunction("setAccountCap").selector.slice(2))) throw new Error("account-cap: this module was deployed before account caps existed; redeploy it first");
  return ownerUserOp({ manifest, ownerSigner, submitter, callData: encodeModuleCall(manifest, "setAccountCap", [native ? ethers.ZeroAddress : manifest.stablecoin.address, amount, seconds]) });
}

// F3: allow (or with remove, disallow) a paymaster for the account's agent UserOps.
// Allow only a pure sponsor: its postOp could otherwise charge the account.
export async function setAgentPaymaster({ manifest, ownerSigner, submitter, paymaster, remove = false }) {
  await checkOwnerKey(manifest, ownerSigner);
  const pm = addr(paymaster, "--address");
  if (pm === ethers.ZeroAddress) throw new Error("paymaster: --address must be the paymaster contract");
  const code = await submitter.provider.getCode(pm);
  if (!remove && code === "0x") throw new Error(`paymaster: no contract at ${pm} on this chain`);
  return ownerUserOp({ manifest, ownerSigner, submitter, callData: encodeModuleCall(manifest, "setAgentPaymaster", [pm, !remove]) });
}

// ------------------------------------------------------------------ policy template
export async function policyTemplate(provider, manifest, {
  agent, payees = [], nativePerTx = "0.01", nativePerWindow = "0.03", nativeWindowSeconds = 3600,
  usdPerTx = "10", usdPerWindow = "25", usdWindowSeconds = 86400, days = 7, maxIntentTtlSeconds = 86400, // a day: how long a request can wait for the owner
  gasAllowance = "0.05",
}) {
  const now = BigInt((await provider.getBlock("latest")).timestamp);
  const dec = manifest.stablecoin.decimals;
  const policy = {
    kind: "keyflower/agent-spend-policy/v1",
    chainId: manifest.chainId, module: manifest.module, account: manifest.account, agent: addr(agent, "--agent"),
    expiresAt: String(now + BigInt(Math.round(days * 86400))), maxIntentTtlSeconds,
    // M7: worst-case AVAX the agent's UserOps may commit to gas over the whole session
    gasAllowance: ethers.parseEther(gasAllowance).toString(),
    assets: [
      { asset: "native", perTx: ethers.parseEther(nativePerTx).toString(), perWindow: ethers.parseEther(nativePerWindow).toString(), windowSeconds: nativeWindowSeconds, label: "AVAX" },
      { asset: manifest.stablecoin.address, perTx: ethers.parseUnits(usdPerTx, dec).toString(), perWindow: ethers.parseUnits(usdPerWindow, dec).toString(), windowSeconds: usdWindowSeconds, label: manifest.stablecoin.symbol },
    ],
    payees: payees.map((p) => addr(p, "--payees")),
    calls: [],
  };
  normalizeSpendPolicy(policy); // throws on anything the desk would refuse
  return policy;
}

// ------------------------------------------------------------------ sign-decision
export async function signDecisionFile(decision, ownerSigner, manifest = null) {
  const td = decision?.typedData;
  if (!td?.domain || !td?.types || !td?.message) throw new Error("not a `kf wallet approve|deny` decision (no SpendDecision typedData)");
  if (manifest) {
    await checkOwnerKey(manifest, ownerSigner);
    if (String(td.domain.chainId) !== manifest.chainId || String(td.domain.verifyingContract).toLowerCase() !== manifest.module) {
      throw new Error("decision typed data is not for this deployment's chain / module");
    }
    if (String(td.message.account).toLowerCase() !== manifest.account) throw new Error("decision is for a different account");
  }
  if (decision.intentId && String(td.message.intentId).toLowerCase() !== decision.intentId.toLowerCase()) throw new Error("typed data intentId does not match the decision header");
  const { EIP712Domain, ...types } = td.types; // ethers derives the domain type itself
  return ownerSigner.signTypedData(td.domain, types, td.message);
}

// ------------------------------------------------------------------ verify
export async function verifyWalletDeployment(provider, manifest, { policy = null, agent = null } = {}) {
  const checks = [];
  const check = (name, ok, detail = "") => checks.push({ name, ok: Boolean(ok), detail });
  const { chainId } = await provider.getNetwork();
  check("chain id matches the manifest", String(chainId) === manifest.chainId, `rpc ${chainId}, manifest ${manifest.chainId}`);
  for (const k of ["entryPoint", "module", "account"]) check(`${k} has code`, await hasCode(provider, manifest[k]), manifest[k]);
  check("stablecoin has code", await hasCode(provider, manifest.stablecoin.address), manifest.stablecoin.address);
  const acct = new ethers.Contract(manifest.account, accountIface(), provider);
  const mod = new ethers.Contract(manifest.module, moduleIface(), provider);
  check("account.entryPoint() is the manifest's EntryPoint", (await acct.entryPoint()).toLowerCase() === manifest.entryPoint);
  check("module installed as validator", await acct.isModuleInstalled(MODULE_TYPE_VALIDATOR, manifest.module, "0x"));
  check("module installed as executor", await acct.isModuleInstalled(MODULE_TYPE_EXECUTOR, manifest.module, "0x"));
  check("account not paused", !(await mod.paused(manifest.account)));
  const native = await provider.getBalance(manifest.account);
  const usd = await new ethers.Contract(manifest.stablecoin.address, ERC20_ABI, provider).balanceOf(manifest.account);
  check("account holds AVAX", native > 0n, `${ethers.formatEther(native)} AVAX`);
  check(`account holds ${manifest.stablecoin.symbol}`, usd > 0n, ethers.formatUnits(usd, manifest.stablecoin.decimals));
  let session = null;
  const who = policy ? normalizeSpendPolicy(policy).agent : agent ? addr(agent, "--agent") : null;
  if (who) {
    const s = await readSession(provider, manifest.module, manifest.account, who);
    session = {
      agent: who, active: s.active, nonce: s.nonce.toString(), expiresAt: s.expiresAt.toString(), pqFingerprint: s.pqFingerprint, policyHash: s.policyHash,
      gasAllowance: s.gasAllowance === null ? null : ethers.formatEther(s.gasAllowance),
    };
    check(`session for ${who} is active`, s.active);
    check("module bounds agent UserOp gas (M7 gas allowance)", s.gasAllowance !== null, s.gasAllowance === null ? "pre-M7 module: agent UserOp gas is unbounded, redeploy" : `${ethers.formatEther(s.gasAllowance)} AVAX left`);
    if (policy) check("on-chain policyHash matches --policy", s.policyHash.toLowerCase() === spendPolicyHash(normalizeSpendPolicy(policy)), s.policyHash);
  }
  return { ok: checks.every((c) => c.ok), checks, balances: { avax: ethers.formatEther(native), [manifest.stablecoin.symbol]: ethers.formatUnits(usd, manifest.stablecoin.decimals) }, session };
}

// ------------------------------------------------------------------ CLI
const USAGE = `usage: node scripts/deploy-wallet-fuji.mjs <command> [options]   (Fuji RPC default ${FUJI_DEFAULT_RPC})
  plan            [--rpc URL] [--entry-point 0x… | --deploy-entry-point] [--stablecoin 0x…] [--fund-avax N]
  deploy          --owner 0x… [--rpc URL] [--deploy-entry-point] [--stablecoin 0x…] [--fund-avax N] [--mint-usd N] --out manifest.json   (DEPLOYER_KEY)
  install         --manifest M [--rpc URL]                                         (OWNER_KEY; BUNDLER_KEY or DEPLOYER_KEY submits)
  policy-template --manifest M --agent 0x<session key addr> [--payees 0x…,0x…] [--days N] [--gas-allowance AVAX] [--out policy.json] [--rpc URL]
  session         --manifest M --set-session kf-wallet-policy.json [--rpc URL]     (OWNER_KEY; BUNDLER_KEY or DEPLOYER_KEY submits)
  verify          --manifest M [--policy policy.json | --agent 0x…] [--rpc URL] [--json]
  sign-decision   <decision.json> [--manifest M]                                   (OWNER_KEY)
  gas-allowance   --manifest M --agent 0x… --avax N [--rpc URL]                     (OWNER_KEY; sets, not adds, the session's UserOp gas allowance)
  co-signer       --manifest M --signer 0x… [--avax N] [--stable N] [--rpc URL]      (OWNER_KEY; F4 decision co-signer + approval allowance; --signer 0x000…0 removes)
  account-cap     --manifest M (--avax N | --stable N) [--window SECONDS | --remove] [--rpc URL]   (OWNER_KEY; what all agents together may spend per window, default a day; --remove: give any amount)
  paymaster       --manifest M --address 0x… [--remove] [--rpc URL]                 (OWNER_KEY; F3 allow / disallow a sponsoring paymaster for agent UserOps)
  kill-switch     --manifest M (--suspend-agent 0x… | --pause | --unpause | --revoke-pq 0x<bytes16>) [--rpc URL]   (OWNER_KEY)
  common: [--allow-chain-id N] for a testnet other than Fuji; mainnet 43114 is always refused`;

async function cli() {
  const args = process.argv.slice(2);
  const cmd = args[0];
  const has = (k) => args.includes(`--${k}`);
  const opt = (k) => {
    const i = args.indexOf(`--${k}`);
    if (i < 0) return undefined;
    const v = args[i + 1];
    if (v === undefined || v.startsWith("--")) throw new Error(`--${k} requires a value`);
    return v;
  };
  const env = (k) => {
    const v = process.env[k];
    if (!v) throw new Error(`${k} environment variable is required for ${cmd}`);
    return v;
  };
  const rpc = opt("rpc") ?? FUJI_DEFAULT_RPC;
  const provider = new ethers.JsonRpcProvider(rpc);
  const allowChainId = opt("allow-chain-id") ?? null;
  const log = (m) => console.error(m);
  const env2 = (k) => {
    const v = opt(k);
    if (!v) throw new Error(`${cmd} needs --${k}`);
    return v;
  };
  const manifest = () => readManifest(env2("manifest"));
  const owner = () => new ethers.Wallet(env("OWNER_KEY"), provider);
  // NonceManager: back-to-back transactions from one key must not reuse a cached nonce.
  const submitter = () => new ethers.NonceManager(new ethers.Wallet(process.env.BUNDLER_KEY || env("DEPLOYER_KEY"), provider));
  const out = (obj) => console.log(JSON.stringify(obj, null, 2));
  const chainGuard = async () => assertPilotChain((await provider.getNetwork()).chainId, { allowChainId });

  switch (cmd) {
    case "plan": {
      const deployer = process.env.DEPLOYER_KEY ? new ethers.Wallet(process.env.DEPLOYER_KEY).address : null;
      const p = await planWalletPilot(provider, {
        deployer, entryPoint: opt("entry-point") ?? CANONICAL_ENTRYPOINT_V07, deployEntryPoint: has("deploy-entry-point"),
        stablecoin: opt("stablecoin") ?? null, fundAvax: opt("fund-avax") ?? DEFAULT_FUND_AVAX, allowChainId,
      });
      out(p);
      if (!p.ok) process.exitCode = 1;
      return;
    }
    case "deploy": {
      const deployer = new ethers.NonceManager(new ethers.Wallet(env("DEPLOYER_KEY"), provider));
      const outPath = env2("out");
      const { manifest: m } = await deployWalletPilot(deployer, {
        owner: env2("owner"), entryPoint: opt("entry-point") ?? CANONICAL_ENTRYPOINT_V07, deployEntryPoint: has("deploy-entry-point"),
        stablecoin: opt("stablecoin") ?? null, fundAvax: opt("fund-avax") ?? DEFAULT_FUND_AVAX, mintUsd: opt("mint-usd") ?? DEFAULT_MINT_USD,
        rpc, allowChainId,
      }, { log });
      writeAtomicJson(outPath, m);
      log(`wrote ${resolve(outPath)}`);
      out(m);
      return;
    }
    case "install": {
      const m = manifest();
      await chainGuard();
      out(await installSpendModule({ manifest: m, ownerSigner: owner(), submitter: submitter(), log }));
      return;
    }
    case "policy-template": {
      const m = manifest();
      await chainGuard();
      const payees = (opt("payees") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
      const p = await policyTemplate(provider, m, { agent: env2("agent"), payees, days: Number(opt("days") ?? 7), gasAllowance: opt("gas-allowance") ?? undefined });
      if (opt("out")) { writeAtomicJson(opt("out"), p); log(`wrote ${resolve(opt("out"))}`); }
      out(p);
      return;
    }
    case "session": {
      const m = manifest();
      await chainGuard();
      const s = JSON.parse(readFileSync(resolve(env2("set-session")), "utf8"));
      out(await registerAgentSession({ manifest: m, ownerSigner: owner(), submitter: submitter(), setSessionOut: s, log }));
      return;
    }
    case "verify": {
      const m = manifest();
      const policy = opt("policy") ? JSON.parse(readFileSync(resolve(opt("policy")), "utf8")) : null;
      const r = await verifyWalletDeployment(provider, m, { policy, agent: opt("agent") ?? null });
      if (has("json")) out(r);
      else {
        for (const c of r.checks) console.log(`  ${c.ok ? "✓" : "✗"} ${c.name}${c.detail ? `  (${c.detail})` : ""}`);
        console.log(`  balances: ${Object.entries(r.balances).map(([k, v]) => `${v} ${k}`).join(", ")}`);
        if (r.session) console.log(`  session: nonce ${r.session.nonce}, expires ${r.session.expiresAt}, pq ${r.session.pqFingerprint}, gas allowance ${r.session.gasAllowance ?? "n/a (pre-M7)"} AVAX`);
      }
      if (!r.ok) process.exitCode = 1;
      return;
    }
    case "sign-decision": {
      const file = args[1];
      if (!file || file.startsWith("--")) throw new Error("sign-decision needs <decision.json> (from kf wallet approve|deny -o)");
      const d = JSON.parse(readFileSync(resolve(file), "utf8"));
      const m = opt("manifest") ? readManifest(opt("manifest")) : null;
      console.log(await signDecisionFile(d, new ethers.Wallet(env("OWNER_KEY")), m));
      return;
    }
    case "gas-allowance": {
      const m = manifest();
      await chainGuard();
      out(await setAgentGasAllowance({ manifest: m, ownerSigner: owner(), submitter: submitter(), agent: env2("agent"), avax: env2("avax") }));
      return;
    }
    case "co-signer": {
      const m = manifest();
      await chainGuard();
      out(await setDecisionCoSigner({ manifest: m, ownerSigner: owner(), submitter: submitter(), signer: env2("signer"), avax: opt("avax") ?? null, stable: opt("stable") ?? null }));
      return;
    }
    case "account-cap": {
      const m = manifest();
      await chainGuard();
      out(await setAccountCap({ manifest: m, ownerSigner: owner(), submitter: submitter(), avax: opt("avax") ?? null, stable: opt("stable") ?? null, windowSeconds: opt("window") ?? 86400, remove: has("remove") }));
      return;
    }
    case "paymaster": {
      const m = manifest();
      await chainGuard();
      out(await setAgentPaymaster({ manifest: m, ownerSigner: owner(), submitter: submitter(), paymaster: env2("address"), remove: args.includes("--remove") }));
      return;
    }
    case "kill-switch": {
      const m = manifest();
      await chainGuard();
      out(await killSwitch({
        manifest: m, ownerSigner: owner(), submitter: submitter(), suspendAgent: opt("suspend-agent") ?? null,
        pause: has("pause") ? true : has("unpause") ? false : null, revokePq: opt("revoke-pq") ?? null,
      }));
      return;
    }
    default:
      console.error(USAGE);
      process.exitCode = 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  cli().catch((e) => {
    console.error(e.shortMessage ?? e.message);
    process.exit(1);
  });
}
