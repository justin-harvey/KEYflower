// Reference EVM signer + relayer for KEYflower intent bundles (dev toolchain:
// uses ethers; KEYflower itself stays dependency-free).
//
// The relayer is the post-quantum gate in front of the chain. For each bundle
// it:
//   1. verifies the ML-DSA-87 intent document against the PINNED operator
//      fingerprint, chain, gateway and operator address, and its deadline;
//   2. REBUILDS the EIP-712 typed data from the verified document (it never
//      signs the bundle's own typedData, which is unauthenticated convenience);
//   3. signs with the operator's EVM key (swap in a KMS/HSM signer in prod)
//      and submits raw submit() calldata.
//
// Library:  relayBundle(bundle, { operatorSigner, sender, gateway, chainId, expectFingerprint, isRevoked, crlPath })
//           relayApprovalBundle(bundle, { guardianSigner, sender, gateway, chainId, expectFingerprint, isRevoked, crlPath, mode })
//           createLiveCrlChecker(crlPath)
// CLI:      OPERATOR_KEY=0x… [RELAYER_KEY=0x…] node scripts/relay.mjs \
//             --rpc https://api.avax-test.network/ext/bc/C/rpc --gateway 0x… \
//             --expect "<kf fingerprint>" --outbox ~/.keyflower/erc3643-outbox \
//             [--crl ~/.keyflower/revoked.json] [--watch]

import { readFileSync, readdirSync, renameSync, mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import { loadCrl, isFingerprintRevoked } from "../../identity.mjs";
import { verifyRelayerBundle } from "../../agent/intent-core.mjs";
import {
  verifyAgentIntent, intentTypedData, encodeSubmitCalldata,
  encodeSubmitPqCalldata, encodeSubmitWithPqCalldata, verifyL1IntentAuth,
  APPROVAL_BUNDLE_KIND, verifyGuardianApproval, approvalTypedData,
  encodeApprovePqCalldata, encodeVetoPqCalldata, encodeApproveBySigCalldata,
  encodeApproveByPqSigCalldata, encodeApproveBySigWithPqCalldata, verifyL1ApprovalAuth,
  safeMessageTypedData, safeMessageHash, packSafeSignatures, normalizeAddress,
} from "../../agent/erc3643.mjs";
import { BUNDLE_KIND } from "../../agent/erc3643-mcp.mjs";

export function defaultCrlPath() {
  const home = process.env.KEYFLOWER_HOME || join(homedir(), ".keyflower");
  return join(home, "revoked.json");
}

// Fail-closed live CRL checker: validates the CRL immediately on creation and
// re-reads + re-verifies every tombstone on each check so revocations imported
// via `kf id crl import` while `--watch` is running take effect on the next pass.
export function createLiveCrlChecker(crlPath = defaultCrlPath()) {
  const p = resolve(crlPath);
  loadCrl(p);
  return (fp) => isFingerprintRevoked(loadCrl(p), fp);
}

export async function relayBundle(
  bundle,
  {
    operatorSigner = null,
    operator: operatorAddress = null,
    sender = operatorSigner,
    gateway,
    chainId,
    expectFingerprint,
    expectKeyTail = null,
    isRevoked = null,
    crlPath = null,
    mode = "ecdsa",
    now = Date.now(),
  },
) {
  if (!bundle || bundle.kind !== BUNDLE_KIND) throw new Error("not a KEYflower ERC-3643 intent bundle");
  if (!expectFingerprint) throw new Error("refusing to relay without a pinned operator fingerprint");
  if (mode !== "ecdsa" && mode !== "pq" && mode !== "dual") {
    throw new Error(`unknown relay mode "${mode}" (expected "ecdsa", "pq", or "dual")`);
  }
  let checkRevoked = isRevoked;
  if (crlPath) {
    const crlCheck = createLiveCrlChecker(crlPath);
    checkRevoked = checkRevoked ? (fp) => Boolean(checkRevoked(fp)) || crlCheck(fp) : crlCheck;
  }
  let operator;
  if (mode === "pq") {
    if (!sender) throw new Error('mode "pq" requires sender (an EVM account to broadcast the tx)');
    operator = operatorAddress
      ? normalizeAddress(operatorAddress, "operator")
      : (operatorSigner ? (await operatorSigner.getAddress()).toLowerCase() : normalizeAddress(bundle.doc?.operator, "operator"));
  } else {
    if (!operatorSigner) throw new Error(`mode "${mode}" requires operatorSigner`);
    if (!sender) sender = operatorSigner;
    operator = (await operatorSigner.getAddress()).toLowerCase();
  }
  const v = verifyRelayerBundle(bundle, {
    expectedKind: BUNDLE_KIND,
    expectFingerprint,
    label: "KEYflower ERC-3643 intent bundle",
    signerRole: "operator",
    verifyDoc: (doc) => verifyAgentIntent(doc, {
      expectFingerprint, expectChainId: chainId, expectGateway: gateway, expectOperator: operator,
      requireUnexpired: true, isRevoked: checkRevoked, now,
    }),
    headerMatches: (ver) => [
      [bundle.intentId, ver.digest],
      [bundle.pqAttestation, ver.pqAttestation],
    ],
  });
  if (mode === "pq" || mode === "dual") {
    if (!bundle.l1Auth || typeof bundle.l1Auth !== "object") {
      throw new Error(`mode "${mode}" requires bundle.l1Auth (sign with --l1 or { l1Auth: true })`);
    }
    const l1 = verifyL1IntentAuth({
      intentId: v.digest,
      operator: v.intent.operator,
      pqPubKey: bundle.l1Auth.pqPubKey,
      pqSig: bundle.l1Auth.pqSig,
      expectFingerprint: v.fingerprint,
      expectKeyTail,
      isRevoked: checkRevoked,
      suiteId: v.suite,
    });
    if (mode === "pq") {
      const data = encodeSubmitPqCalldata(v.intent, v.pqAttestation, v.intent.operator, l1.spkiHex, bundle.l1Auth.pqSig);
      const tx = await sender.sendTransaction({ to: v.intent.gateway, data });
      const receipt = await tx.wait();
      return { verified: v, l1Verified: l1, sig: null, txHash: tx.hash, receipt };
    }
    const td = intentTypedData(v.intent, v.pqAttestation);
    const sig = await operatorSigner.signTypedData(td.domain, td.types, td.message);
    if (ethers.recoverAddress(v.digest, sig).toLowerCase() !== operator) {
      throw new Error("EVM signer produced a signature for a different digest");
    }
    const data = encodeSubmitWithPqCalldata(v.intent, v.pqAttestation, sig, l1.spkiHex, bundle.l1Auth.pqSig);
    const tx = await sender.sendTransaction({ to: v.intent.gateway, data });
    const receipt = await tx.wait();
    return { verified: v, l1Verified: l1, sig, txHash: tx.hash, receipt };
  }
  const td = intentTypedData(v.intent, v.pqAttestation); // rebuilt, never taken from the bundle
  const sig = await operatorSigner.signTypedData(td.domain, td.types, td.message);
  if (ethers.recoverAddress(v.digest, sig).toLowerCase() !== operator) throw new Error("EVM signer produced a signature for a different digest");
  const tx = await sender.sendTransaction({ to: v.intent.gateway, data: encodeSubmitCalldata(v.intent, v.pqAttestation, sig) });
  const receipt = await tx.wait();
  return { verified: v, sig, txHash: tx.hash, receipt };
}

// PQ-gated guardian approval/veto relayer:
//   1. verifies the guardian's ML-DSA-87 approval doc against the pinned
//      guardian fingerprint, chain, gateway, guardian EVM address, deadline,
//      and live CRL;
//   2. rebuilds EIP-712 typed data (mode "sig" -> EOA approveBySig, or mode
//      "erc1271" -> Safe/contract ERC-1271 approveBySig via pre-collected
//      `signature` or `safeOwnerSigners`) or direct calldata (mode "direct"
//      -> approveWithPq/vetoWithPq) from the verified doc — never trusting the
//      bundle's unauthenticated convenience copies.
export async function relayApprovalBundle(
  bundle,
  {
    guardianSigner = null,
    guardian: guardianAddress = null,
    safeOwnerSigners = null,
    signature = null,
    sender = guardianSigner,
    gateway,
    chainId,
    expectFingerprint,
    expectKeyTail = null,
    expectIntentId = null,
    expectDecision = null,
    isRevoked = null,
    crlPath = null,
    mode = "sig",
    now = Date.now(),
  },
) {
  if (!bundle || bundle.kind !== APPROVAL_BUNDLE_KIND) throw new Error("not a KEYflower ERC-3643 guardian approval bundle");
  if (!expectFingerprint) throw new Error("refusing to relay approval without a pinned guardian fingerprint");
  const validModes = new Set(["sig", "direct", "erc1271", "pq", "dual", "erc1271-pq"]);
  if (!validModes.has(mode)) {
    throw new Error(`unknown approval relay mode "${mode}" (expected sig, direct, erc1271, pq, dual, or erc1271-pq)`);
  }
  let checkRevoked = isRevoked;
  if (crlPath) {
    const crlCheck = createLiveCrlChecker(crlPath);
    checkRevoked = checkRevoked ? (fp) => Boolean(checkRevoked(fp)) || crlCheck(fp) : crlCheck;
  }
  let guardian;
  if (mode === "erc1271" || mode === "erc1271-pq") {
    if (!guardianAddress) throw new Error(`mode "${mode}" requires guardian (the ERC-1271 / Safe contract address)`);
    if (!sender) throw new Error(`mode "${mode}" requires sender (an EVM account to broadcast the tx)`);
    guardian = normalizeAddress(guardianAddress, "guardian");
  } else if (mode === "pq") {
    if (!sender) throw new Error('mode "pq" requires sender (an EVM account to broadcast the tx)');
    guardian = guardianAddress
      ? normalizeAddress(guardianAddress, "guardian")
      : (guardianSigner ? (await guardianSigner.getAddress()).toLowerCase() : normalizeAddress(bundle.doc?.guardian, "guardian"));
  } else {
    if (!guardianSigner) throw new Error(`mode "${mode}" requires guardianSigner`);
    if (!sender) sender = guardianSigner;
    guardian = (await guardianSigner.getAddress()).toLowerCase();
  }
  const v = verifyRelayerBundle(bundle, {
    expectedKind: APPROVAL_BUNDLE_KIND,
    expectFingerprint,
    label: "KEYflower ERC-3643 guardian approval bundle",
    signerRole: "guardian",
    verifyDoc: (doc) => verifyGuardianApproval(doc, {
      expectFingerprint,
      expectChainId: chainId,
      expectGateway: gateway,
      expectGuardian: guardian,
      expectIntentId,
      expectDecision,
      requireUnexpired: true,
      isRevoked: checkRevoked,
      now,
    }),
    headerMatches: (ver) => [
      [bundle.pqApprovalAttestation, ver.pqApprovalAttestation],
      [bundle.approvalDigest, ver.digest],
      [bundle.intentId, ver.approval.intentId],
      [bundle.decision, ver.approval.decision],
    ],
  });
  if (mode === "direct") {
    const data = v.approval.decision === "VETO"
      ? encodeVetoPqCalldata(v.approval.intentId, v.pqApprovalAttestation)
      : encodeApprovePqCalldata(v.approval.intentId, v.pqApprovalAttestation);
    const tx = await guardianSigner.sendTransaction({ to: v.approval.gateway, data });
    const receipt = await tx.wait();
    return { verified: v, sig: null, txHash: tx.hash, receipt };
  }
  let l1Verified = null;
  if (mode === "pq" || mode === "dual" || mode === "erc1271-pq") {
    if (!bundle.l1Auth || typeof bundle.l1Auth !== "object") {
      throw new Error(`mode "${mode}" requires bundle.l1Auth (sign with --l1 or { l1Auth: true })`);
    }
    l1Verified = verifyL1ApprovalAuth({
      approvalDigest: v.digest,
      guardian: v.approval.guardian,
      pqPubKey: bundle.l1Auth.pqPubKey,
      pqSig: bundle.l1Auth.pqSig,
      expectFingerprint: v.fingerprint,
      expectKeyTail,
      isRevoked: checkRevoked,
      suiteId: v.suite,
    });
    if (mode === "pq") {
      const data = encodeApproveByPqSigCalldata(v.approval, v.pqApprovalAttestation, l1Verified.spkiHex, bundle.l1Auth.pqSig);
      const tx = await sender.sendTransaction({ to: v.approval.gateway, data });
      const receipt = await tx.wait();
      return { verified: v, l1Verified, sig: null, txHash: tx.hash, receipt };
    }
  }
  if (mode === "erc1271" || mode === "erc1271-pq") {
    let sig = signature;
    if (sig == null) {
      if (!Array.isArray(safeOwnerSigners) || safeOwnerSigners.length === 0) {
        throw new Error(`mode "${mode}" requires either signature (0x… hex bytes) or safeOwnerSigners`);
      }
      // Rebuild SafeMessage EIP-712 typed data from the verified PQ approval digest.
      const safeTd = safeMessageTypedData({ chainId: v.approval.chainId, safe: guardian, digest: v.digest });
      const msgHash = safeMessageHash({ chainId: v.approval.chainId, safe: guardian, digest: v.digest });
      const entries = [];
      for (const ownerSigner of safeOwnerSigners) {
        const signerAddr = (await ownerSigner.getAddress()).toLowerCase();
        const ownerSig = await ownerSigner.signTypedData(safeTd.domain, safeTd.types, safeTd.message);
        if (ethers.recoverAddress(msgHash, ownerSig).toLowerCase() !== signerAddr) {
          throw new Error(`Safe owner signer ${signerAddr} produced a signature for a different SafeMessage hash`);
        }
        entries.push({ signer: signerAddr, signature: ownerSig });
      }
      sig = packSafeSignatures(entries);
    }
    const data = mode === "erc1271-pq"
      ? encodeApproveBySigWithPqCalldata(v.approval, v.pqApprovalAttestation, sig, l1Verified.spkiHex, bundle.l1Auth.pqSig)
      : encodeApproveBySigCalldata(v.approval, v.pqApprovalAttestation, sig);
    const tx = await sender.sendTransaction({ to: v.approval.gateway, data });
    const receipt = await tx.wait();
    return { verified: v, ...(l1Verified ? { l1Verified } : {}), sig, txHash: tx.hash, receipt };
  }
  const td = approvalTypedData(v.approval, v.pqApprovalAttestation); // rebuilt from verified doc
  const sig = await guardianSigner.signTypedData(td.domain, td.types, td.message);
  if (ethers.recoverAddress(v.digest, sig).toLowerCase() !== guardian) {
    throw new Error("guardian EVM signer produced a signature for a different approval digest");
  }
  const data = mode === "dual"
    ? encodeApproveBySigWithPqCalldata(v.approval, v.pqApprovalAttestation, sig, l1Verified.spkiHex, bundle.l1Auth.pqSig)
    : encodeApproveBySigCalldata(v.approval, v.pqApprovalAttestation, sig);
  const tx = await sender.sendTransaction({ to: v.approval.gateway, data });
  const receipt = await tx.wait();
  return { verified: v, ...(l1Verified ? { l1Verified } : {}), sig, txHash: tx.hash, receipt };
}

export async function processOutbox({ outbox, operatorSigner, sender, gateway, chainId, expectFingerprint, isRevoked = null, crlPath = null, now = () => Date.now(), log = console.log, error = console.error }) {
  const dir = resolve(outbox);
  for (const d of ["sent", "rejected"]) mkdirSync(join(dir, d), { recursive: true });
  const results = [];
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".intent.json")).sort()) {
    const p = join(dir, f);
    try {
      const r = await relayBundle(JSON.parse(readFileSync(p, "utf8")), {
        operatorSigner, sender, gateway, chainId, expectFingerprint, isRevoked, crlPath,
        now: typeof now === "function" ? now() : now,
      });
      renameSync(p, join(dir, "sent", f));
      writeFileSync(join(dir, "sent", `${f}.tx`), `${r.txHash}\n`);
      log(`sent ${f} → ${r.txHash}`);
      results.push({ file: f, status: "sent", txHash: r.txHash });
    } catch (e) {
      const reason = e.shortMessage ?? e.message;
      renameSync(p, join(dir, "rejected", f));
      writeFileSync(join(dir, "rejected", `${f}.why`), `${reason}\n`);
      error(`rejected ${f}: ${reason}`);
      results.push({ file: f, status: "rejected", reason });
    }
  }
  return results;
}

export async function deployGateway(deployer, { governance, guardians, threshold, artifactsDir = resolve(fileURLToPath(new URL("../out", import.meta.url))) }) {
  const a = JSON.parse(readFileSync(join(artifactsDir, "KeyflowerAgentGateway.json"), "utf8"));
  const c = await new ethers.ContractFactory(a.abi, a.bytecode, deployer).deploy(governance, guardians, threshold);
  await c.waitForDeployment();
  return c;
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
  const rpc = opt("rpc"), gateway = opt("gateway"), expect = opt("expect"), outbox = resolve(opt("outbox") ?? ".");
  const crlPath = resolve(opt("crl") ?? defaultCrlPath());
  if (!rpc || !gateway || !expect || !process.env.OPERATOR_KEY) {
    console.error("usage: OPERATOR_KEY=0x… [RELAYER_KEY=0x…] node scripts/relay.mjs --rpc URL --gateway 0x… --expect FPR --outbox DIR [--crl FILE] [--watch]");
    process.exit(2);
  }
  let isRevoked;
  try {
    isRevoked = createLiveCrlChecker(crlPath);
  } catch (e) {
    console.error(`invalid CRL at ${crlPath}: ${e.message}`);
    process.exit(1);
  }
  const provider = new ethers.JsonRpcProvider(rpc);
  const { chainId } = await provider.getNetwork();
  const operatorSigner = new ethers.Wallet(process.env.OPERATOR_KEY, provider);
  const sender = process.env.RELAYER_KEY ? new ethers.Wallet(process.env.RELAYER_KEY, provider) : operatorSigner;
  let running = false;
  const pass = async () => {
    if (running) return;
    running = true;
    try {
      await processOutbox({ outbox, operatorSigner, sender, gateway, chainId, expectFingerprint: expect, isRevoked });
    } finally {
      running = false;
    }
  };
  await pass();
  if (args.includes("--watch")) setInterval(pass, 3000);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) cli();
