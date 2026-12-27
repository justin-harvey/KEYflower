// Reference PQ-gated relayer / bundler for KEYflower Agent Wallet spend bundles
// (Agent Wallet M3; dev toolchain: uses ethers, KEYflower itself stays
// dependency-free). Generalized from the ERC-3643 relayer (scripts/relay.mjs):
// same fail-closed gate (agent/intent-core.mjs verifyRelayerBundle), wallet profile.
//
// The relayer holds the agent's EVM SESSION key (swap in a KMS/HSM signer in
// prod). The session key is leashed on-chain by KeyflowerSpendModule, and the
// relayer adds a post-quantum gate in front of it. For each bundle it:
//   1. verifies the ML-DSA-87 spend document against the PINNED agent
//      fingerprint, chain, module, the session key's address, the deadline and
//      a live CRL, and that every bundle header matches the signed document;
//   2. reads the on-chain session: it must be active, bound to that same PQ
//      fingerprint (bytes16), not paused / PQ-revoked, and expect this nonce
//      (optionally: committed to a given policy file's policyHash);
//   3. asks the module for its verdict (previewSpend) and refuses any hard
//      violation BEFORE spending gas (allow and needs-approval go through:
//      the module executes the first and writes an owner proposal for the second);
//   4. REBUILDS the EIP-712 data from the verified document (it never signs the
//      bundle's own typedData) and submits either
//        mode "relayer": module.executeSpend(intent, data, sig(SpendIntent)), or
//        mode "userop":  EntryPoint.handleOps([UserOp]) with the session key's
//                        sig(SpendUserOperation(intentId, userOpHash)), which binds
//                        the gas fields so the bundler cannot inflate fees.
//
// Library:  relaySpendBundle(bundle, { sessionSigner, sender, chainId, module, expectFingerprint, mode, entryPoint, … })
//           processWalletOutbox({ outbox, … })  → sent/ | proposed/ | rejected/
//
// Agent Wallet M4, owner decisions: relayDecisionBundle(bundle, { ownerSigner?, sender,
// chainId, module, expectOwnerFingerprint, expectAgentFingerprint?, spendBundle?, … })
//   1. verifies the owner's ML-DSA-87 approval document (keyflower/agent-spend-approval/v1)
//      against the PINNED owner fingerprint, chain, module, deadline and a live
//      CRL, and that every bundle header matches the signed document;
//   2. reads the on-chain proposal: it must exist for that agent, be Pending
//      (Approved is also accepted for a DENY), not past its deadline, and the
//      owner's PQ identity must not be the agent session's own;
//   3. takes the owner's EVM signature from the bundle (collected on the owner's
//      device), else asks `coSigner` (F4: the account's scoped decision co-signer,
//      registered with setDecisionCoSigner; it can deny anything and approve only
//      within its per-asset allowance, and has no power over the account) to sign
//      SpendCoSignerDecision, else asks `ownerSigner` (a hot owner key: avoid) to
//      sign SpendDecision; always over typed data REBUILT from the verified
//      document; simulates the decide call, then sends it;
//   4. for APPROVE, executes the spend (executeApproved; a CALL's calldata comes
//      from the agent's verified spend bundle).
//           processDecisionOutbox({ outbox, … })  → decisions/done | decisions/rejected
// CLI:      SESSION_KEY=0x… [RELAYER_KEY=0x…] node scripts/wallet-relay.mjs \
//             --rpc https://api.avax-test.network/ext/bc/C/rpc --module 0x… \
//             --expect "<kf fingerprint>" --outbox ~/.keyflower/wallet-outbox \
//             [--mode relayer|userop --entry-point 0x… [--paymaster 0x… [--paymaster-data 0x…] [--paymaster-gas V,P]] [--estimate-gas]] [--policy FILE] [--crl FILE] [--watch]

import { readFileSync, readdirSync, renameSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import { verifyRelayerBundle, fingerprintToBytes16 } from "../../agent/intent-core.mjs";
import {
  verifySpendIntent, spendTypedData, spendUserOpTypedData, spendUserOpDigest, spendActionByName,
  encodeExecuteSpendCalldata, encodeSpendUserOpCallData, normalizeSpendPolicy, spendPolicyHash,
  evaluateSpend, decisionOfMask, violationsFromMask, userOpMaxGasCost, encodePaymasterAndData,
  verifySpendApproval, spendDecisionTypedData, encodeDecideBySigCalldata, encodeExecuteApprovedCalldata,
  spendCoSignerDecisionTypedData, spendCoSignerDecisionDigest, encodeDecideByCoSignerCalldata,
} from "../../agent/wallet.mjs";
import {
  SPEND_BUNDLE_KIND, SPEND_BUNDLE_SUFFIX, OUTBOX_DIRS, DECISION_BUNDLE_KIND, DECISION_BUNDLE_SUFFIX, DECISION_DIRS,
} from "../../agent/wallet-mcp.mjs";
import { createLiveCrlChecker, defaultCrlPath } from "./relay.mjs";

const ARTIFACTS = resolve(fileURLToPath(new URL("../out/wallet", import.meta.url)));
const MODULE_ABI = [
  "function getSession(address account, address agent) view returns ((uint64 serial, uint64 generation, uint64 expiresAt, uint64 maxIntentTtl, uint64 nonce, bool active, bytes16 pqFingerprint, bytes32 policyHash))",
  "function paused(address account) view returns (bool)",
  "function pqRevoked(bytes16 pqFingerprint, address account) view returns (bool)",
  "function previewSpend((address account, address agent, uint8 action, address asset, address to, uint256 amount, bytes4 selector, bytes32 dataHash, bytes32 pqAttestation, uint64 nonce, uint64 deadline) it, bytes data) view returns (uint256)",
  "event SpendExecuted(address indexed account, address indexed agent, bytes32 indexed intentId, bytes16 pqFingerprint, uint8 action, address asset, address to, uint256 amount, bytes32 pqAttestation, uint64 nonce)",
  "function getProposal(address account, bytes32 intentId) view returns ((uint8 status, uint8 action, uint64 deadline, uint64 serial, address agent, address asset, address to, uint256 amount, bytes32 dataHash, uint256 violations))",
  "event ProposalDecided(address indexed account, bytes32 indexed intentId, bool approve, bytes32 pqApprovalAttestation, bool bySignature)",
  "event ProposalExecuted(address indexed account, bytes32 indexed intentId, address indexed agent, uint8 action, address asset, address to, uint256 amount)",
  "error BadOwnerSignature()",
  "error ProposalNotPending(bytes32 intentId)",
  "error ProposalNotApproved(bytes32 intentId)",
  "error ProposalExpired(bytes32 intentId)",
  "error ApprovalVoid(bytes32 intentId, uint256 violations)",
  "error PqApprovalAttestationMissing()",
  "event SpendProposed(address indexed account, address indexed agent, bytes32 indexed intentId, bytes16 pqFingerprint, uint256 violations, uint8 action, address asset, address to, uint256 amount, bytes32 pqAttestation, uint64 nonce, uint64 deadline)",
  "error SpendRefused(uint256 violations)",
  "error InvalidIntent()",
  "error BadAgentSignature()",
  "error GasAllowanceExceeded(uint256 maxGasCost, uint256 gasAllowance)",
  "error PaymasterNotAllowed()",
  "error InvalidPaymaster()",
  "function isAgentPaymaster(address account, address paymaster) view returns (bool)",
  "function getCoSigner(address account) view returns (address signer, uint64 serial)",
  "function coSignerAllowance(address account, address asset) view returns (uint256)",
  "event ProposalDecidedByCoSigner(address indexed account, bytes32 indexed intentId, address indexed signer, uint64 serial, address asset, uint256 allowanceLeft)",
  "error NoCoSigner(address account)",
  "error BadCoSignerSignature()",
  "error CoSignerAllowanceExceeded(address asset, uint256 amount, uint256 allowance)",
];
const ENTRYPOINT_ABI = [
  "function getNonce(address sender, uint192 key) view returns (uint256)",
  "function getUserOpHash((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp) view returns (bytes32)",
  "function handleOps((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature)[] ops, address beneficiary)",
  "event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster, uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed)",
  "event UserOperationRevertReason(bytes32 indexed userOpHash, address indexed sender, uint256 nonce, bytes revertReason)",
  "error FailedOp(uint256 opIndex, string reason)",
  "error FailedOpWithRevert(uint256 opIndex, string reason, bytes inner)",
];
export const MODULE_IFACE = new ethers.Interface(MODULE_ABI);
export const ENTRYPOINT_IFACE = new ethers.Interface(ENTRYPOINT_ABI);

export const DEFAULT_USEROP_GAS = Object.freeze({
  verificationGasLimit: 1_500_000n,
  callGasLimit: 1_500_000n,
  preVerificationGas: 60_000n,
});
// Opt-in per-bundle estimate (estimateGas / --estimate-gas): measured gas plus
// this margin, instead of the fixed defaults above. The M7 gas allowance debits
// the worst-case prefund, so tight limits let a small allowance cover more ops.
export const USEROP_GAS_MARGIN = Object.freeze({ percent: 25n, extra: 15_000n });
export const padGasEstimate = (g) => g + (g * USEROP_GAS_MARGIN.percent) / 100n + USEROP_GAS_MARGIN.extra;
const ACCOUNT_VALIDATE_IFACE = new ethers.Interface([
  "function validateUserOp((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp, bytes32 userOpHash, uint256 missingAccountFunds) returns (uint256)",
]);
// F3: default paymaster gas limits for a sponsored agent UserOp (a verifying sponsor).
export const DEFAULT_PAYMASTER_GAS = Object.freeze({ verificationGasLimit: 150_000n, postOpGasLimit: 50_000n });

// Why a spend reverted, in M1 vocabulary where possible.
export function explainRevert(data) {
  if (typeof data !== "string" || data.length < 10) return null;
  for (const iface of [MODULE_IFACE, ENTRYPOINT_IFACE]) {
    try {
      const e = iface.parseError(data);
      if (!e) continue;
      if (e.name === "SpendRefused") return `SpendRefused [${violationsFromMask(e.args[0]).join(", ")}]`;
      if (e.name === "GasAllowanceExceeded") return `GasAllowanceExceeded (UserOp may cost ${e.args[0]} wei, session gas allowance ${e.args[1]} wei; owner: setGasAllowance)`;
      if (e.name === "FailedOpWithRevert") return `${e.args[1]}: ${explainRevert(e.args[2]) ?? e.args[2]}`;
      if (e.name === "FailedOp") return e.args[1];
      return e.name;
    } catch {}
  }
  return null;
}

function tupleOf(it, pqAttestation) {
  return {
    account: it.account, agent: it.agent, action: spendActionByName(it.action).id, asset: it.asset, to: it.to,
    amount: it.amount, selector: it.selector, dataHash: it.dataHash, pqAttestation, nonce: it.nonce, deadline: it.deadline,
  };
}
const u128pair = (hi, lo) => ethers.toBeHex((BigInt(hi) << 128n) | BigInt(lo), 32);

// getSession for any module version: M7 modules append gasAllowance (word 9),
// pre-M7 deployments (the first Fuji pilot) return 8 words and gasAllowance null.
export async function readSession(provider, mod, account, agent) {
  const raw = await provider.call({ to: mod, data: MODULE_IFACE.encodeFunctionData("getSession", [account, agent]) });
  const [s] = MODULE_IFACE.decodeFunctionResult("getSession", raw);
  const hex = String(raw).replace(/^0x/, "");
  return {
    serial: s.serial, generation: s.generation, expiresAt: s.expiresAt, maxIntentTtl: s.maxIntentTtl, nonce: s.nonce,
    active: s.active, pqFingerprint: s.pqFingerprint, policyHash: s.policyHash,
    gasAllowance: hex.length >= 9 * 64 ? BigInt(`0x${hex.slice(8 * 64, 9 * 64)}`) : null,
  };
}
export const sessionGasAllowance = async (...a) => (await readSession(...a)).gasAllowance;

// What happened on-chain, from the module's (and EntryPoint's) logs.
function outcomeOf(receipt, { module, account, intentId }) {
  let executed = null, proposed = null, opFailed = null;
  for (const l of receipt.logs) {
    const addr = l.address.toLowerCase();
    if (addr === module) {
      let p = null;
      try { p = MODULE_IFACE.parseLog(l); } catch {}
      if (p?.name === "SpendExecuted" && p.args.intentId === intentId) executed = p.args;
      if (p?.name === "SpendProposed" && p.args.intentId === intentId) proposed = p.args;
      continue;
    }
    let p = null;
    try { p = ENTRYPOINT_IFACE.parseLog(l); } catch {}
    if (p?.name === "UserOperationEvent" && p.args.sender.toLowerCase() === account && !p.args.success) opFailed = opFailed ?? "UserOp execution reverted";
    if (p?.name === "UserOperationRevertReason" && p.args.sender.toLowerCase() === account) opFailed = explainRevert(p.args.revertReason) ?? p.args.revertReason;
  }
  if (executed) return { status: "executed", event: executed };
  if (proposed) return { status: "proposed", event: proposed, violations: violationsFromMask(proposed.violations) };
  return { status: "failed", reason: opFailed ?? "no SpendExecuted / SpendProposed event for this intent" };
}

export async function relaySpendBundle(
  bundle,
  {
    sessionSigner,
    sender = sessionSigner,
    chainId,
    module,
    expectFingerprint,
    mode = "relayer",
    entryPoint = null,
    beneficiary = null,
    policy = null,
    isRevoked = null,
    crlPath = null,
    gas = {},
    estimateGas = false, // userop mode: measure verification + call gas for this bundle
    paymaster = null, // F3: { address, verificationGasLimit?, postOpGasLimit?, data? } (userop mode)
    now = null,
  },
) {
  if (!bundle || bundle.kind !== SPEND_BUNDLE_KIND) throw new Error("not a KEYflower Agent Wallet spend bundle");
  if (!expectFingerprint) throw new Error("refusing to relay without a pinned agent fingerprint");
  if (mode !== "relayer" && mode !== "userop") throw new Error(`unknown relay mode "${mode}" (expected "relayer" or "userop")`);
  if (!sessionSigner) throw new Error("relaySpendBundle needs sessionSigner (the agent's EVM session key)");
  if (!sender) throw new Error("relaySpendBundle needs sender (an EVM account that pays gas)");
  if (mode === "userop" && !entryPoint) throw new Error('mode "userop" needs entryPoint (the ERC-4337 EntryPoint v0.7 address)');
  if (paymaster && mode !== "userop") throw new Error('a paymaster only applies to mode "userop" (the relayer path pays its own gas)');
  const provider = sender.provider ?? sessionSigner.provider;
  if (!provider) throw new Error("sender has no provider");
  let checkRevoked = isRevoked;
  if (crlPath) {
    const crlCheck = createLiveCrlChecker(crlPath);
    checkRevoked = checkRevoked ? (fp) => Boolean(isRevoked(fp)) || crlCheck(fp) : crlCheck;
  }
  const agent = (await sessionSigner.getAddress()).toLowerCase();
  const mod = String(module).toLowerCase();
  const chainNowMs = now ?? Number((await provider.getBlock("latest")).timestamp) * 1000;

  // 1. Post-quantum gate (never reaches the EVM signer on failure).
  const v = verifyRelayerBundle(bundle, {
    expectedKind: SPEND_BUNDLE_KIND,
    expectFingerprint,
    label: "KEYflower Agent Wallet spend bundle",
    signerRole: "agent",
    verifyDoc: (doc) => verifySpendIntent(doc, {
      expectFingerprint, expectChainId: chainId, expectModule: mod, expectAgent: agent,
      requireUnexpired: true, isRevoked: checkRevoked, now: chainNowMs,
    }),
    headerMatches: (ver) => [
      [bundle.intentId, ver.digest],
      [bundle.pqAttestation, ver.pqAttestation],
    ],
  });
  const it = v.intent;
  const fp16 = fingerprintToBytes16(v.fingerprint);

  // 2. On-chain session gate.
  const m = new ethers.Contract(mod, MODULE_ABI, provider);
  const s = await m.getSession(it.account, it.agent);
  if (!s.active) throw new Error(`no active session for agent ${it.agent} on account ${it.account}`);
  if (s.pqFingerprint.toLowerCase() !== fp16) {
    throw new Error(`on-chain session is bound to PQ fingerprint ${s.pqFingerprint}, the document is signed by ${fp16}`);
  }
  if (await m.paused(it.account)) throw new Error(`account ${it.account} has paused its agents`);
  if (await m.pqRevoked(fp16, it.account)) throw new Error(`PQ fingerprint ${fp16} is revoked on account ${it.account}`);
  if (s.nonce !== BigInt(it.nonce)) throw new Error(`session expects nonce ${s.nonce}, bundle has nonce ${it.nonce}`);
  if (policy) {
    const pol = normalizeSpendPolicy(policy);
    if (s.policyHash.toLowerCase() !== spendPolicyHash(pol)) throw new Error(`on-chain session commits to policy ${s.policyHash}, not the one this relayer was given`);
    const local = evaluateSpend(it, pol, { reason: v.reason, now: chainNowMs });
    if (local.decision === "refuse") throw new Error(`local policy refuses: ${local.violations.map((x) => x.code).join(", ")}`);
  }

  // 3. The module's verdict, before any gas is spent.
  const mask = await m.previewSpend(tupleOf(it, v.pqAttestation), it.data);
  const decision = decisionOfMask(mask);
  if (decision === "refuse") throw new Error(`module would refuse: ${violationsFromMask(mask).join(", ")}`);

  // 4. Rebuild, sign, submit.
  let tx, sig, userOpHash = null, gasEstimate = null, userOpGas = null;
  if (estimateGas && mode !== "userop") throw new Error('estimateGas applies to mode "userop" (the relayer path is an ordinary transaction)');
  if (mode === "relayer") {
    const td = spendTypedData(it, v.pqAttestation); // rebuilt, never taken from the bundle
    sig = await sessionSigner.signTypedData(td.domain, td.types, td.message);
    if (ethers.recoverAddress(v.digest, sig).toLowerCase() !== agent) throw new Error("session signer produced a signature for a different digest");
    tx = await sender.sendTransaction({ to: mod, data: encodeExecuteSpendCalldata(it, v.pqAttestation, sig) });
  } else {
    const ep = new ethers.Contract(entryPoint, ENTRYPOINT_ABI, sender);
    const fee = await provider.getFeeData();
    const maxFee = gas.maxFeePerGas ?? fee.maxFeePerGas ?? fee.gasPrice;
    const maxPriority = gas.maxPriorityFeePerGas ?? fee.maxPriorityFeePerGas ?? maxFee;
    const nonceKey = BigInt(mod) << 32n; // ERC-7579 accounts route validation by the nonce key's top 20 bytes
    // M7: the module debits the worst-case prefund from the session's gas
    // allowance in validation; refuse here, before signing, if it cannot cover it.
    const opGas = {
      verificationGasLimit: gas.verificationGasLimit ?? DEFAULT_USEROP_GAS.verificationGasLimit,
      callGasLimit: gas.callGasLimit ?? DEFAULT_USEROP_GAS.callGasLimit,
      preVerificationGas: gas.preVerificationGas ?? DEFAULT_USEROP_GAS.preVerificationGas,
      maxFeePerGas: maxFee,
    };
    // F3: a sponsored op only through a paymaster the owner allowed on this account.
    let paymasterAndData = "0x";
    if (paymaster) {
      const pm = String(paymaster.address ?? "").toLowerCase();
      let allowed;
      try { allowed = await m.isAgentPaymaster(it.account, pm); } catch {
        throw new Error("this module predates the F3 paymaster allowlist (no isAgentPaymaster): agent UserOps cannot use a paymaster");
      }
      if (!allowed) throw new Error(`paymaster ${pm} is not allowed for agent UserOps on account ${it.account} (owner: setAgentPaymaster)`);
      opGas.paymasterVerificationGasLimit = paymaster.verificationGasLimit ?? DEFAULT_PAYMASTER_GAS.verificationGasLimit;
      opGas.paymasterPostOpGasLimit = paymaster.postOpGasLimit ?? DEFAULT_PAYMASTER_GAS.postOpGasLimit;
      paymasterAndData = encodePaymasterAndData({ paymaster: pm, verificationGasLimit: opGas.paymasterVerificationGasLimit, postOpGasLimit: opGas.paymasterPostOpGasLimit, data: paymaster.data ?? "0x" });
    }
    const opNonce = await ep.getNonce(it.account, nonceKey);
    const callData = encodeSpendUserOpCallData(it, v.pqAttestation);
    const signOp = async (op) => {
      const hash = await ep.getUserOpHash(op);
      const otd = spendUserOpTypedData({ chainId: it.chainId, module: mod }, v.digest, hash);
      return { hash, signature: await sessionSigner.signTypedData(otd.domain, otd.types, otd.message) };
    };
    if (estimateGas && (gas.verificationGasLimit === undefined || gas.callGasLimit === undefined)) {
      // Measure both halves as the EntryPoint would call them. The probe op
      // carries zero gas fees, so the module's allowance debit is 0 and a small
      // allowance cannot make the probe itself revert; it is signed for real,
      // so validation takes the full path (signature + allowance write).
      const probe = {
        sender: it.account, nonce: opNonce, initCode: "0x", callData,
        accountGasLimits: u128pair(opGas.verificationGasLimit, opGas.callGasLimit),
        preVerificationGas: opGas.preVerificationGas, gasFees: u128pair(0n, 0n), paymasterAndData, signature: "0x",
      };
      const ps = await signOp(probe);
      probe.signature = ps.signature;
      const measure = async (what, data) => {
        try { return await provider.estimateGas({ from: entryPoint, to: it.account, data }); } catch (e) {
          throw new Error(`gas estimate (${what}) failed: ${explainRevert(e?.data ?? e?.info?.error?.data) ?? e.shortMessage ?? e.message}`);
        }
      };
      const est = {
        verificationGasLimit: await measure("validateUserOp", ACCOUNT_VALIDATE_IFACE.encodeFunctionData("validateUserOp", [probe, ps.hash, 0n])),
        callGasLimit: await measure("execute", callData),
      };
      if (gas.verificationGasLimit === undefined) opGas.verificationGasLimit = padGasEstimate(est.verificationGasLimit);
      if (gas.callGasLimit === undefined) opGas.callGasLimit = padGasEstimate(est.callGasLimit);
      gasEstimate = est;
    }
    const maxCost = userOpMaxGasCost(opGas);
    const allowance = await sessionGasAllowance(provider, mod, it.account, it.agent);
    if (allowance !== null && maxCost > allowance) {
      throw new Error(`gas allowance: this UserOp may cost up to ${maxCost} wei, the session has ${allowance} wei left (owner: setGasAllowance, or use --mode relayer)`);
    }
    const op = {
      sender: it.account,
      nonce: opNonce,
      initCode: "0x",
      callData,
      accountGasLimits: u128pair(opGas.verificationGasLimit, opGas.callGasLimit),
      preVerificationGas: opGas.preVerificationGas,
      gasFees: u128pair(maxPriority, maxFee),
      paymasterAndData,
      signature: "0x",
    };
    userOpHash = await ep.getUserOpHash(op);
    const td = spendUserOpTypedData({ chainId: it.chainId, module: mod }, v.digest, userOpHash);
    sig = await sessionSigner.signTypedData(td.domain, td.types, td.message);
    const want = spendUserOpDigest({ chainId: it.chainId, module: mod }, v.digest, userOpHash);
    if (ethers.recoverAddress(want, sig).toLowerCase() !== agent) throw new Error("session signer produced a UserOp signature for a different digest");
    op.signature = sig;
    userOpGas = { verificationGasLimit: opGas.verificationGasLimit, callGasLimit: opGas.callGasLimit, preVerificationGas: opGas.preVerificationGas, maxCost };
    tx = await ep.handleOps([op], beneficiary ?? (await sender.getAddress()));
  }
  const receipt = await tx.wait();
  const out = outcomeOf(receipt, { module: mod, account: it.account, intentId: v.digest });
  return { verified: v, mode, decision, sig, userOpHash, ...(userOpGas ? { userOpGas, gasEstimate } : {}), txHash: tx.hash, receipt, ...out };
}

// Process every *.spend.json in the outbox, in nonce order:
//   executed → sent/, proposal written → proposed/, anything else → rejected/ (+ .why).
// The wallet desk reads these folders to know which nonces are consumed.
export async function processWalletOutbox({ outbox, log = console.log, error = console.error, ...opts }) {
  const dir = resolve(outbox);
  for (const d of Object.values(OUTBOX_DIRS)) mkdirSync(join(dir, d), { recursive: true });
  const results = [];
  for (const f of readdirSync(dir).filter((n) => n.endsWith(SPEND_BUNDLE_SUFFIX)).sort()) {
    const p = join(dir, f);
    try {
      const r = await relaySpendBundle(JSON.parse(readFileSync(p, "utf8")), opts);
      if (r.status === "failed") throw new Error(`submitted (${r.txHash}) but did not execute: ${r.reason}`);
      const to = r.status === "executed" ? OUTBOX_DIRS.sent : OUTBOX_DIRS.proposed;
      renameSync(p, join(dir, to, f));
      writeFileSync(join(dir, to, `${f}.tx`), `${r.txHash}\n`);
      log(`${r.status} ${f} → ${r.txHash}`);
      const g = r.userOpGas ? { userOpGas: Object.fromEntries(Object.entries(r.userOpGas).map(([k, x]) => [k, x.toString()])), gasSource: r.gasEstimate ? "estimate" : "default" } : {};
      results.push({ file: f, status: r.status, txHash: r.txHash, intentId: r.verified.digest, ...g });
    } catch (e) {
      const reason = explainRevert(e?.data ?? e?.info?.error?.data) ?? e.shortMessage ?? e.message;
      renameSync(p, join(dir, OUTBOX_DIRS.rejected, f));
      writeFileSync(join(dir, OUTBOX_DIRS.rejected, `${f}.why`), `${reason}\n`);
      error(`rejected ${f}: ${reason}`);
      results.push({ file: f, status: "rejected", reason });
    }
  }
  return results;
}

// ------------------------------------------------------------ M4: owner decisions

const PROPOSAL_STATUS = ["None", "Pending", "Approved", "Rejected", "Executed"];

async function simulateThenSend(sender, to, data) {
  try {
    await sender.call({ to, data });
  } catch (e) {
    const why = explainRevert(e?.data ?? e?.info?.error?.data) ?? e.shortMessage ?? e.message;
    throw new Error(`module would revert: ${why}`);
  }
  const tx = await sender.sendTransaction({ to, data });
  return { tx, receipt: await tx.wait() };
}

export async function relayDecisionBundle(
  bundle,
  {
    ownerSigner = null,
    coSigner = null,
    sender,
    chainId,
    module,
    expectOwnerFingerprint,
    expectAgentFingerprint = null,
    spendBundle = null,
    execute = true,
    isRevoked = null,
    crlPath = null,
    now = null,
  },
) {
  if (!bundle || bundle.kind !== DECISION_BUNDLE_KIND) throw new Error("not a KEYflower Agent Wallet decision bundle");
  if (!expectOwnerFingerprint) throw new Error("refusing to relay a decision without a pinned owner fingerprint");
  if (!sender) throw new Error("relayDecisionBundle needs sender (an EVM account that pays gas)");
  const provider = sender.provider;
  if (!provider) throw new Error("sender has no provider");
  let checkRevoked = isRevoked;
  if (crlPath) {
    const crlCheck = createLiveCrlChecker(crlPath);
    checkRevoked = checkRevoked ? (fp) => Boolean(isRevoked(fp)) || crlCheck(fp) : crlCheck;
  }
  const mod = String(module).toLowerCase();
  const chainNowMs = now ?? Number((await provider.getBlock("latest")).timestamp) * 1000;

  // 1. Post-quantum gate: the owner's ML-DSA-87 decision, pinned.
  const v = verifyRelayerBundle(bundle, {
    expectedKind: DECISION_BUNDLE_KIND,
    expectFingerprint: expectOwnerFingerprint,
    label: "KEYflower Agent Wallet decision bundle",
    signerRole: "owner",
    verifyDoc: (doc) => verifySpendApproval(doc, {
      expectFingerprint: expectOwnerFingerprint, expectChainId: chainId, expectModule: mod,
      requireUnexpired: true, isRevoked: checkRevoked, now: chainNowMs,
    }),
    headerMatches: (ver) => [
      [bundle.intentId, ver.approval.intentId],
      [bundle.decision, ver.approval.decision],
      [bundle.pqApprovalAttestation, ver.pqApprovalAttestation],
      [bundle.decisionDigest, ver.digest],
    ],
  });
  const ap = v.approval;
  const ownerFp16 = fingerprintToBytes16(v.fingerprint);

  // 2. On-chain proposal gate.
  const m = new ethers.Contract(mod, MODULE_ABI, provider);
  const p = await m.getProposal(ap.account, ap.intentId);
  const status = PROPOSAL_STATUS[Number(p.status)] ?? `Unknown(${p.status})`;
  if (status === "None") throw new Error(`no on-chain proposal ${ap.intentId} on account ${ap.account}`);
  if (p.agent.toLowerCase() !== ap.agent) throw new Error(`on-chain proposal belongs to agent ${p.agent.toLowerCase()}, the decision names ${ap.agent}`);
  if (ap.decision === "APPROVE" && status !== "Pending") throw new Error(`proposal ${ap.intentId} is ${status}, not Pending`);
  if (ap.decision === "DENY" && status !== "Pending" && status !== "Approved") throw new Error(`proposal ${ap.intentId} is ${status}; nothing to deny`);
  if (ap.decision === "APPROVE" && BigInt(Math.floor(chainNowMs / 1000)) > p.deadline) throw new Error(`proposal ${ap.intentId} passed its deadline ${p.deadline}`);
  const s = await m.getSession(ap.account, ap.agent);
  if (s.pqFingerprint.toLowerCase() === ownerFp16) {
    throw new Error("the owner's PQ identity is the agent session's own: an agent must never approve its own spends");
  }

  // 3. An EVM signature over the decision REBUILT from the verified doc.
  const approve = ap.decision === "APPROVE";
  let sig = bundle.ownerSignature ?? null;
  let data;
  if (sig == null && coSigner) {
    const cs = await m.getCoSigner(ap.account);
    const me = (await coSigner.getAddress()).toLowerCase();
    if (cs.signer.toLowerCase() !== me) throw new Error(`account ${ap.account} has no live co-signer ${me} (on-chain: ${cs.signer.toLowerCase()})`);
    if (approve) {
      const left = await m.coSignerAllowance(ap.account, p.asset);
      if (p.amount > left) throw new Error(`co-signer allowance ${left} for asset ${p.asset.toLowerCase()} cannot cover this ${p.amount} approval; the owner must decide`);
    }
    const td = spendCoSignerDecisionTypedData({ chainId: ap.chainId, module: mod, account: ap.account }, ap.intentId, approve, v.pqApprovalAttestation, cs.serial);
    const csSig = await coSigner.signTypedData(td.domain, td.types, td.message);
    const digest = spendCoSignerDecisionDigest({ chainId: ap.chainId, module: mod, account: ap.account }, ap.intentId, approve, v.pqApprovalAttestation, cs.serial);
    if (ethers.recoverAddress(digest, csSig).toLowerCase() !== me) throw new Error("co-signer produced a signature for a different digest");
    data = encodeDecideByCoSignerCalldata(ap.account, ap.intentId, approve, v.pqApprovalAttestation, csSig);
  } else if (sig == null) {
    if (!ownerSigner) throw new Error("the bundle carries no ownerSignature and no coSigner or ownerSigner was given");
    const td = spendDecisionTypedData({ chainId: ap.chainId, module: mod, account: ap.account }, ap.intentId, approve, v.pqApprovalAttestation);
    sig = await ownerSigner.signTypedData(td.domain, td.types, td.message);
    if (ethers.recoverAddress(v.digest, sig).toLowerCase() !== (await ownerSigner.getAddress()).toLowerCase()) {
      throw new Error("owner signer produced a signature for a different digest");
    }
  }
  data ??= encodeDecideBySigCalldata(ap.account, ap.intentId, approve, v.pqApprovalAttestation, sig);
  const decided = await simulateThenSend(sender, mod, data);
  let decidedEvent = null;
  for (const l of decided.receipt.logs) {
    if (l.address.toLowerCase() !== mod) continue;
    let e = null;
    try { e = MODULE_IFACE.parseLog(l); } catch {}
    if (e?.name === "ProposalDecided" && e.args.intentId === ap.intentId) decidedEvent = e.args;
  }
  if (!decidedEvent || decidedEvent.pqApprovalAttestation !== v.pqApprovalAttestation) throw new Error("no ProposalDecided event citing this PQ approval");
  const out = { verified: v, decision: ap.decision, decideTxHash: decided.tx.hash, decidedEvent, executed: false };
  if (!approve || !execute) return out;

  // 4. Execute the approved spend (a CALL's calldata from the agent's verified bundle).
  let callData = "0x";
  if (Number(p.action) === spendActionByName("CALL").id) {
    if (!spendBundle) throw new Error("approved CALL: pass spendBundle (the agent's request) to execute it");
    // The module binds the calldata by dataHash; the agent's signature is checked
    // here too (pinned when expectAgentFingerprint is given) so a wrong file fails early.
    if (!spendBundle || spendBundle.kind !== SPEND_BUNDLE_KIND) throw new Error("spendBundle is not a KEYflower Agent Wallet spend bundle");
    const sv = verifySpendIntent(spendBundle.doc, {
      expectFingerprint: expectAgentFingerprint, expectChainId: ap.chainId, expectModule: mod, expectAccount: ap.account, expectAgent: ap.agent, isRevoked: checkRevoked,
    });
    if (sv.digest !== ap.intentId) throw new Error("spendBundle is for a different intent");
    callData = sv.intent.data;
  }
  const ex = await simulateThenSend(sender, mod, encodeExecuteApprovedCalldata(ap.account, ap.intentId, callData));
  return { ...out, executed: true, executeTxHash: ex.tx.hash, receipt: ex.receipt };
}

// Process every queued decision (outbox/decisions/*.decision.json):
//   recorded on-chain (and executed, for APPROVE) → decisions/done (+ .tx),
//   anything else → decisions/rejected (+ .why).
export async function processDecisionOutbox({ outbox, log = console.log, error = console.error, ...opts }) {
  const dir = resolve(outbox);
  for (const d of Object.values(DECISION_DIRS)) mkdirSync(join(dir, d), { recursive: true });
  const q = join(dir, DECISION_DIRS.queue);
  const results = [];
  for (const f of readdirSync(q).filter((n) => n.endsWith(DECISION_BUNDLE_SUFFIX)).sort()) {
    const p = join(q, f);
    try {
      const bundle = JSON.parse(readFileSync(p, "utf8"));
      let spendBundle = null;
      // The header is unauthenticated: accept only a plain *.spend.json basename (no paths).
      const sf = typeof bundle.spendBundle === "string" && /^[\w-][\w.-]*\.spend\.json$/.test(bundle.spendBundle) ? bundle.spendBundle : null;
      for (const d of sf ? [OUTBOX_DIRS.proposed, ""] : []) {
        try { spendBundle = JSON.parse(readFileSync(join(dir, d, sf), "utf8")); break; } catch {}
      }
      if (sf && readdirSync(dir).includes(sf)) {
        // The spend itself is still queued (no proposal yet): decide on a later pass.
        results.push({ file: f, status: "waiting", reason: "the spend bundle has not been relayed yet" });
        continue;
      }
      const r = await relayDecisionBundle(bundle, { ...opts, spendBundle });
      renameSync(p, join(dir, DECISION_DIRS.done, f));
      writeFileSync(join(dir, DECISION_DIRS.done, `${f}.tx`), `${[r.decideTxHash, r.executeTxHash].filter(Boolean).join("\n")}\n`);
      log(`${r.decision}${r.executed ? " + executed" : ""} ${f} → ${r.decideTxHash}`);
      results.push({ file: f, status: "done", decision: r.decision, executed: r.executed, decideTxHash: r.decideTxHash, executeTxHash: r.executeTxHash ?? null, intentId: r.verified.approval.intentId });
    } catch (e) {
      const reason = explainRevert(e?.data ?? e?.info?.error?.data) ?? e.shortMessage ?? e.message;
      renameSync(p, join(dir, DECISION_DIRS.rejected, f));
      writeFileSync(join(dir, DECISION_DIRS.rejected, `${f}.why`), `${reason}\n`);
      error(`rejected decision ${f}: ${reason}`);
      results.push({ file: f, status: "rejected", reason });
    }
  }
  return results;
}

export function walletArtifact(name) {
  return JSON.parse(readFileSync(join(ARTIFACTS, `${name}.json`), "utf8"));
}

// ------------------------------------------------------- relayer loop
// One relayer, shared by this script's CLI and `kf wallet relay`: drains the
// spend outbox (and, with an owner pin, the decision outbox) once, or every
// `intervalMs` with `watch`. Keys come from `keys` (hex private keys):
// session (required), relayer (pays gas; default the session key), coSigner
// (F4) or owner (legacy, discouraged). `remote` is a desk on another machine
// (remoteOutbox in agent/wallet-remote.mjs). Returns { passes, stop }.
export async function runRelayer({
  rpc, module, expectFingerprint, outbox, mode = "relayer", entryPoint = null, paymaster = null, estimateGas = false,
  policy = null, ownerFingerprint = null, isRevoked = null, keys = {}, remote = null, watch = false, intervalMs = 3000,
  log = console.log, error = console.error,
}) {
  if (!rpc || !module || !expectFingerprint || !outbox) throw new Error("runRelayer needs rpc, module, expectFingerprint and outbox");
  if (!keys.session) throw new Error("runRelayer needs the agent's EVM session key (SESSION_KEY)");
  if (mode === "userop" && !entryPoint) throw new Error('mode "userop" needs --entry-point (the ERC-4337 EntryPoint v0.7 address)');
  if (paymaster && mode !== "userop") throw new Error('--paymaster only applies to --mode userop (the relayer path pays its own gas)');
  if (estimateGas && mode !== "userop") throw new Error("--estimate-gas only applies to --mode userop");
  // One request per HTTP call: some public RPCs (and simple proxies) refuse JSON-RPC batches.
  const provider = new ethers.JsonRpcProvider(rpc, undefined, { batchMaxCount: 1 });
  const { chainId } = await provider.getNetwork();
  const sessionSigner = new ethers.Wallet(keys.session, provider);
  // NonceManager: an owner decision sends decide then executeApproved back to
  // back; a cached pending nonce would make the second one collide.
  const sender = new ethers.NonceManager(keys.relayer ? new ethers.Wallet(keys.relayer, provider) : sessionSigner);
  // F4: prefer a scoped decision co-signer (setDecisionCoSigner) to a hot owner key.
  // Leave both unset when owners sign on their own device (ownerSignature in the bundle).
  const coSigner = keys.coSigner ? new ethers.Wallet(keys.coSigner, provider) : null;
  const ownerSigner = keys.owner ? new ethers.Wallet(keys.owner, provider) : null;
  const passes = [];
  let running = false, timer = null;
  const pass = async () => {
    if (running) return null;
    running = true;
    try {
      // A desk on another machine: tell it what an earlier run left unsaid, then fetch.
      if (remote) { await remote.report(); await remote.pull(); }
      const spends = await processWalletOutbox({ outbox, sessionSigner, sender, chainId: chainId.toString(), module, expectFingerprint, mode, entryPoint, paymaster, estimateGas, policy, isRevoked, log, error });
      // M4: owner decisions, only with a pinned owner identity.
      const decisions = ownerFingerprint
        ? await processDecisionOutbox({ outbox, sender, ownerSigner, coSigner, chainId: chainId.toString(), module, expectOwnerFingerprint: ownerFingerprint, expectAgentFingerprint: expectFingerprint, isRevoked, log, error })
        : [];
      if (remote) await remote.report();
      const r = { at: new Date().toISOString(), spends, decisions };
      passes.push(r);
      return r;
    } finally {
      running = false;
    }
  };
  await pass();
  if (watch) timer = setInterval(() => pass().catch((e) => error(`relayer pass failed: ${e?.message ?? e}`)), intervalMs);
  return { chainId: chainId.toString(), passes, pass, stop: () => { if (timer) clearInterval(timer); provider.destroy?.(); } };
}

// ---------------------------------------------------------------- CLI
async function cli() {
  const args = process.argv.slice(2);
  const opt = (k) => {
    const i = args.indexOf(`--${k}`);
    if (i < 0) return undefined;
    const v = args[i + 1];
    if (v === undefined || v.startsWith("--")) {
      console.error(`--${k} requires a value`);
      process.exit(2);
    }
    return v;
  };
  const rpc = opt("rpc"), module = opt("module"), expect = opt("expect"), outbox = resolve(opt("outbox") ?? ".");
  const mode = opt("mode") ?? "relayer", entryPoint = opt("entry-point");
  const crlPath = resolve(opt("crl") ?? defaultCrlPath());
  if (!rpc || !module || !expect || !process.env.SESSION_KEY || (mode === "userop" && !entryPoint)) {
    console.error("usage: SESSION_KEY=0x… [RELAYER_KEY=0x…] [CO_SIGNER_KEY=0x… | OWNER_KEY=0x…] node scripts/wallet-relay.mjs --rpc URL --module 0x… --expect FPR --outbox DIR [--mode relayer|userop --entry-point 0x… [--paymaster 0x… [--paymaster-data 0x…] [--paymaster-gas V,P]] [--estimate-gas]] [--policy FILE] [--owner FPR] [--crl FILE] [--watch]");
    process.exit(2);
  }
  let isRevoked;
  try { isRevoked = createLiveCrlChecker(crlPath); } catch (e) {
    console.error(`invalid CRL at ${crlPath}: ${e.message}`);
    process.exit(1);
  }
  const policyFile = opt("policy");
  try {
    await runRelayer({
      rpc, module, expectFingerprint: expect, outbox, mode, entryPoint, paymaster: paymasterFromFlags(opt), estimateGas: args.includes("--estimate-gas"),
      policy: policyFile ? JSON.parse(readFileSync(resolve(policyFile), "utf8")) : null,
      ownerFingerprint: opt("owner") ?? null, isRevoked, watch: args.includes("--watch"),
      keys: { session: process.env.SESSION_KEY, relayer: process.env.RELAYER_KEY, coSigner: process.env.CO_SIGNER_KEY, owner: process.env.OWNER_KEY },
    });
  } catch (e) {
    console.error(e?.message ?? e);
    process.exit(1);
  }
}

// F3: --paymaster 0x… [--paymaster-data 0x…] [--paymaster-gas VERIFICATION,POSTOP] (userop mode).
// `opt(name)` returns a flag's value or undefined.
export function paymasterFromFlags(opt) {
  const address = opt("paymaster");
  if (!address) return null;
  const g = opt("paymaster-gas");
  const gas = g ? g.split(",").map((x) => BigInt(x.trim())) : null;
  return { address, data: opt("paymaster-data") ?? "0x", ...(gas ? { verificationGasLimit: gas[0], postOpGasLimit: gas[1] ?? 0n } : {}) };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) cli();
