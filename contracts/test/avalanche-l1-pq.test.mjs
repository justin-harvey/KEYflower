// End-to-end Avalanche L1 on-chain ML-DSA-87 precompile verification tests
// (ERC-3643 Roadmap #2).
//
// Runs KeyflowerAgentGateway + real Tokeny T-REX v4.1.6 + MockSafe +
// MockBadMlDsaVerifier on an in-process Avalanche L1 EVM (chainId 431130)
// with the real FIPS 204 ML-DSA-87 + SHA-384 custom precompile active at
// 0x0300000000000000000000000000000000000087.
//
//   cd contracts && npm run test:l1

import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import { plant } from "../../keyflower.mjs";
import {
  ACTIONS,
  L1_PQ_VERIFIER_ADDRESS,
  APPROVAL_BUNDLE_KIND,
  signAgentIntent,
  signGuardianApproval,
  identityPqKeyDigest,
  l1IntentPqMessage,
  l1ApprovalPqMessage,
  signL1IntentAuth,
  signL1ApprovalAuth,
  encodeSubmitPqCalldata,
  encodeSubmitWithPqCalldata,
  encodeApproveByPqSigCalldata,
  encodeApproveBySigWithPqCalldata,
  encodeVerifyKeyflowerCalldata,
  encodeKeyflowerDigestCalldata,
  fingerprintToBytes16,
  evidenceDigest,
} from "../../agent/erc3643.mjs";
import { BUNDLE_KIND } from "../../agent/erc3643-mcp.mjs";
import { indexGatewayEvents, buildIntentTimelines, explainAudit } from "../../agent/erc3643-audit.mjs";
import {
  createAvalancheL1Provider,
  executeMlDsa87Precompile,
  VERIFY_BASE_GAS,
  VERIFY_PER_WORD_GAS,
  DIGEST_GAS,
} from "../scripts/l1-precompile-sim.mjs";
import { relayBundle, relayApprovalBundle } from "../scripts/relay.mjs";
import { deployPilotStack, verifyDeployment } from "../scripts/deploy-fuji.mjs";
import { onboardInvestor } from "../scripts/trex.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const art = (n) => JSON.parse(readFileSync(join(ROOT, "out", `${n}.json`), "utf8"));

let pass = 0, fail = 0;
const check = (cond, msg) => { console.log(`  ${cond ? "✓" : "✗"} ${msg}`); if (cond) pass++; else { fail++; process.exitCode = 1; } };
const section = (t) => console.log(`\n${t}`);

const bit = (...names) => names.reduce((m, n) => m | (1 << ACTIONS.find((a) => a.name === n).id), 0);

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

const l1 = await createAvalancheL1Provider({ chainId: 431130 });
const { provider, chainId, verifierAddress } = l1;
const signers = await Promise.all([0, 1, 2, 3, 4, 5].map((i) => provider.getSigner(i)));
const [deployer, gov, alice, bob, relayer, attacker] = signers;
const mkWallet = async () => {
  const w = ethers.Wallet.createRandom().connect(provider);
  await (await deployer.sendTransaction({ to: w.address, value: ethers.parseEther("5") })).wait();
  return w;
};
const [g1, g2, sOwner1, sOwner2, sOwner3, claimSigner] = await Promise.all([
  mkWallet(), mkWallet(), mkWallet(), mkWallet(), mkWallet(), mkWallet(),
]);
const addr = async (s) => (await s.getAddress()).toLowerCase();
const now = async () => (await provider.getBlock("latest")).timestamp;
const warp = async (sec) => { await provider.send("evm_increaseTime", [sec]); await provider.send("evm_mine", []); };

const deploy = async (name, from, ...args) => {
  const a = art(name);
  const c = await new ethers.ContractFactory(a.abi, a.bytecode, from).deploy(...args);
  await c.waitForDeployment();
  return c;
};

try {
  // ----------------------------------------------------------------------- 1
  section("1. Direct Avalanche L1 ML-DSA-87 precompile calls (0x0300...0087)");
  {
    const katPath = join(ROOT, "avalanche-l1", "precompile", "mldsa87", "testdata", "keyflower_kat.json");
    const kat = JSON.parse(readFileSync(katPath, "utf8"));
    const coder = ethers.AbiCoder.defaultAbiCoder();
    const preIface = new ethers.Interface([
      "function verify(bytes publicKey, bytes message, bytes signature) view returns (bool)",
      "function verifyKeyflower(bytes spkiPublicKey, bytes message, bytes signature) view returns (bool, bytes16, bytes32)",
      "function keyflowerDigest(bytes spkiPublicKey) view returns (bool, bytes16, bytes32)",
    ]);

    // 1a. verifyKeyflower with cross-language OpenSSL 3.5 / CIRCL KAT
    const vkData = encodeVerifyKeyflowerCalldata(kat.spkiHex, kat.messageHex, kat.sigHex);
    check(vkData === preIface.encodeFunctionData("verifyKeyflower", [kat.spkiHex, kat.messageHex, kat.sigHex]),
      "encodeVerifyKeyflowerCalldata is byte-identical to ethers Interface");
    const vkRet = await provider.call({ to: verifierAddress, data: vkData });
    const [vkOk, vkFp, vkTail] = coder.decode(["bool", "bytes16", "bytes32"], vkRet);
    check(vkOk === true && vkFp === kat.pqFingerprintBytes16 && vkTail === kat.pqKeyHashTail,
      "precompile verifyKeyflower verifies real FIPS 204 ML-DSA-87 + returns 48-byte SHA-384 (fp, tail)");

    // 1b. verify() accepts BOTH raw 2,592-byte pk and 2,614-byte SPKI DER
    const rawPubHex = `0x${kat.spkiHex.slice(2 + 44)}`;
    const vRawRet = await provider.call({
      to: verifierAddress,
      data: preIface.encodeFunctionData("verify", [rawPubHex, kat.messageHex, kat.sigHex]),
    });
    const vSpkiRet = await provider.call({
      to: verifierAddress,
      data: preIface.encodeFunctionData("verify", [kat.spkiHex, kat.messageHex, kat.sigHex]),
    });
    check(coder.decode(["bool"], vRawRet)[0] === true && coder.decode(["bool"], vSpkiRet)[0] === true,
      "precompile verify() accepts both raw 2,592 B public keys and canonical 2,614 B SPKI DER keys");

    // 1c. keyflowerDigest() matches SHA-384 split and rejects malformed SPKI
    const kdData = encodeKeyflowerDigestCalldata(kat.spkiHex);
    const kdRet = await provider.call({ to: verifierAddress, data: kdData });
    const [kdOk, kdFp, kdTail] = coder.decode(["bool", "bytes16", "bytes32"], kdRet);
    check(kdOk === true && kdFp === kat.pqFingerprintBytes16 && kdTail === kat.pqKeyHashTail,
      "precompile keyflowerDigest() matches KEYflower SHA-384(SPKI DER) byte-for-byte");

    const badPrefix = `0x31${kat.spkiHex.slice(4)}`;
    const kdBadRet = await provider.call({ to: verifierAddress, data: encodeKeyflowerDigestCalldata(badPrefix) });
    check(coder.decode(["bool", "bytes16", "bytes32"], kdBadRet)[0] === false,
      "precompile rejects non-canonical SPKI DER header without reverting");

    // 1d. 1-bit flip in signature or message returns false (no revert)
    const flipByte = (hexStr) => `0x${(parseInt(hexStr.slice(2, 4), 16) ^ 1).toString(16).padStart(2, "0")}${hexStr.slice(4)}`;
    const badSigRet = await provider.call({ to: verifierAddress, data: encodeVerifyKeyflowerCalldata(kat.spkiHex, kat.messageHex, flipByte(kat.sigHex)) });
    const badMsgRet = await provider.call({ to: verifierAddress, data: encodeVerifyKeyflowerCalldata(kat.spkiHex, flipByte(kat.messageHex), kat.sigHex) });
    check(coder.decode(["bool", "bytes16", "bytes32"], badSigRet)[0] === false
      && coder.decode(["bool", "bytes16", "bytes32"], badMsgRet)[0] === false,
      "precompile returns false on 1-bit signature or message tamper");

    // 1e. Exact Subnet-EVM gas metering & OOG
    const msgBytes = (kat.messageHex.length - 2) / 2;
    const expectedGas = VERIFY_BASE_GAS + BigInt(Math.ceil(msgBytes / 32)) * VERIFY_PER_WORD_GAS;
    const resOk = executeMlDsa87Precompile({ data: Buffer.from(vkData.slice(2), "hex"), gasLimit: 100_000n });
    const resOog = executeMlDsa87Precompile({ data: Buffer.from(vkData.slice(2), "hex"), gasLimit: expectedGas - 1n });
    const resDig = executeMlDsa87Precompile({ data: Buffer.from(kdData.slice(2), "hex"), gasLimit: DIGEST_GAS });
    check(resOk.executionGasUsed === expectedGas && !resOk.exceptionError
      && resOog.exceptionError?.error === "out of gas"
      && resDig.executionGasUsed === DIGEST_GAS && !resDig.exceptionError,
      `precompile enforces exact Subnet-EVM gas schedule (verify=${expectedGas}, digest=${DIGEST_GAS}, OOG on shortfall)`);
  }

  // Deploy Gateway + MockERC3643Token + 2-of-3 Safe guardian
  const safeGuardian = await deploy("MockSafe", deployer, [await sOwner1.getAddress(), await sOwner2.getAddress(), await sOwner3.getAddress()], 2);
  const SAFE = (await safeGuardian.getAddress()).toLowerCase();
  const token = await deploy("MockERC3643Token", deployer);
  const gateway = await deploy("KeyflowerAgentGateway", deployer, await gov.getAddress(),
    [await g1.getAddress(), await g2.getAddress(), SAFE], 2);
  gatewayIface = gateway.interface;
  const T = (await token.getAddress()).toLowerCase();
  const G = (await gateway.getAddress()).toLowerCase();
  for (const s of [alice, bob]) await (await token.setVerified(await s.getAddress(), true)).wait();
  await (await token.addAgent(await deployer.getAddress())).wait();
  await (await token.mint(await alice.getAddress(), 10_000n)).wait();
  await (await token.addAgent(G)).wait();
  await (await token.removeAgent(await deployer.getAddress())).wait();
  await (await gateway.connect(gov).setTokenAllowed(T, true)).wait();

  const opFlower = plant({ label: "l1-operator" });
  const opFlower2 = plant({ label: "l1-operator-rotated" });
  const g1Flower = plant({ label: "l1-g1" });
  const g2Flower = plant({ label: "l1-g2" });
  const safeFlower = plant({ label: "l1-safe" });
  const opKey = identityPqKeyDigest(opFlower.identity.pub);
  const opKey2 = identityPqKeyDigest(opFlower2.identity.pub);
  const g1Key = identityPqKeyDigest(g1Flower.identity.pub);
  const g2Key = identityPqKeyDigest(g2Flower.identity.pub);
  const safeKey = identityPqKeyDigest(safeFlower.identity.pub);

  const opWallet = ethers.Wallet.createRandom().connect(provider);
  const OP = opWallet.address.toLowerCase();

  // ----------------------------------------------------------------------- 2
  section("2. Gateway message-binding & ABI calldata agreement (JS ≡ Solidity ≡ ethers)");
  {
    const sampleId = `0x${"ab".repeat(32)}`;
    const solIntentMsg = await gateway.intentPqMessage(sampleId, OP, opKey.pqFingerprintBytes16);
    const jsIntentMsg = `0x${l1IntentPqMessage({ intentId: sampleId, operator: OP, pqFingerprint: opKey.pqFingerprint }).toString("hex")}`;
    check(solIntentMsg === jsIntentMsg && (solIntentMsg.length - 2) / 2 === 99,
      "intentPqMessage (99 B) matches Solidity byte-for-byte");

    const solApMsg = await gateway.approvalPqMessage(sampleId, SAFE, safeKey.pqFingerprintBytes16);
    const jsApMsg = `0x${l1ApprovalPqMessage({ approvalDigest: sampleId, guardian: SAFE, pqFingerprint: safeKey.pqFingerprint }).toString("hex")}`;
    check(solApMsg === jsApMsg && (solApMsg.length - 2) / 2 === 101,
      "approvalPqMessage (101 B) matches Solidity byte-for-byte");

    const sIntent = signAgentIntent(opFlower, {
      chainId, gateway: G, token: T, action: "FREEZE_PARTIAL", from: await addr(alice), amount: 500, operator: OP, nonce: 0, deadline: (await now()) + 600,
    }, { reason: "ABI parity", l1Auth: true });
    const ecdsaSig = await opWallet.signTypedData(sIntent.typedData.domain, sIntent.typedData.types, sIntent.typedData.message);
    check(
      encodeSubmitPqCalldata(sIntent.doc, sIntent.pqAttestation, OP, sIntent.l1Auth.pqPubKey, sIntent.l1Auth.pqSig)
      === gateway.interface.encodeFunctionData("submitPq", [sIntent.typedData.message, OP, sIntent.l1Auth.pqPubKey, sIntent.l1Auth.pqSig]),
      "encodeSubmitPqCalldata matches ethers Interface byte-for-byte",
    );
    check(
      encodeSubmitWithPqCalldata(sIntent.doc, sIntent.pqAttestation, ecdsaSig, sIntent.l1Auth.pqPubKey, sIntent.l1Auth.pqSig)
      === gateway.interface.encodeFunctionData("submitWithPq", [sIntent.typedData.message, ecdsaSig, sIntent.l1Auth.pqPubKey, sIntent.l1Auth.pqSig]),
      "encodeSubmitWithPqCalldata matches ethers Interface byte-for-byte",
    );

    const sAp = signGuardianApproval(g1Flower, {
      chainId, gateway: G, guardian: await addr(g1), intentId: sIntent.digest, decision: "APPROVE", deadline: (await now()) + 600,
    }, { reason: "ABI parity approval", l1Auth: true });
    const gSig = await g1.signTypedData(sAp.typedData.domain, sAp.typedData.types, sAp.typedData.message);
    check(
      encodeApproveByPqSigCalldata(sAp.doc, sAp.pqApprovalAttestation, sAp.l1Auth.pqPubKey, sAp.l1Auth.pqSig)
      === gateway.interface.encodeFunctionData("approveByPqSig", [sAp.typedData.message, sAp.l1Auth.pqPubKey, sAp.l1Auth.pqSig]),
      "encodeApproveByPqSigCalldata matches ethers Interface byte-for-byte",
    );
    check(
      encodeApproveBySigWithPqCalldata(sAp.doc, sAp.pqApprovalAttestation, gSig, sAp.l1Auth.pqPubKey, sAp.l1Auth.pqSig)
      === gateway.interface.encodeFunctionData("approveBySigWithPq", [sAp.typedData.message, gSig, sAp.l1Auth.pqPubKey, sAp.l1Auth.pqSig]),
      "encodeApproveBySigWithPqCalldata matches ethers Interface byte-for-byte",
    );
  }

  // ----------------------------------------------------------------------- 3
  section("3. Governance configuration, fail-closed guards & key-rotation tail clearing");
  {
    await reverts(gateway.connect(gov).setMlDsaVerifier("0x0000000000000000000000000000000000000004"), "InvalidConfig",
      "setMlDsaVerifier rejects standard EVM identity precompile 0x04");
    await reverts(gateway.connect(gov).setOnChainPqPolicy(true, false), "MlDsaVerifierNotSet",
      "setOnChainPqPolicy refuses enabling before verifier is set");
    await reverts(gateway.connect(attacker).setMlDsaVerifier(verifierAddress), "NotGovernance",
      "non-governance cannot set verifier");

    await (await gateway.connect(gov).setOperator(OP, opKey.pqFingerprintBytes16,
      bit("FREEZE_ADDRESS", "FREEZE_PARTIAL", "UNFREEZE_PARTIAL", "FORCED_TRANSFER", "MINT", "PAUSE"), 0, 3600, 50, 100_000n)).wait();
    await (await gateway.connect(gov).setMlDsaVerifier(verifierAddress)).wait();
    check((await gateway.mlDsaVerifier()).toLowerCase() === L1_PQ_VERIFIER_ADDRESS,
      "governance registered canonical Avalanche L1 ML-DSA-87 precompile 0x0300...0087");

    // Operator submitPq fails closed before full 48-byte SHA-384 key tail is registered
    const preTail = signAgentIntent(opFlower, {
      chainId, gateway: G, token: T, action: "FREEZE_PARTIAL", from: await addr(alice), amount: 100, operator: OP, nonce: 0, deadline: (await now()) + 600,
    }, { reason: "before tail registration", l1Auth: true });
    await reverts(
      gateway.connect(relayer).submitPq(preTail.typedData.message, OP, preTail.l1Auth.pqPubKey, preTail.l1Auth.pqSig),
      "PqKeyNotRegistered",
      "submitPq fails closed when 256-bit SHA-384 key tail is not registered",
    );

    // Register tail, then rotate operator PQ identity -> old tail MUST be cleared!
    await (await gateway.connect(gov).setOperatorPqKeyTail(OP, opKey.pqKeyHashTail)).wait();
    check((await gateway.operatorPqKeyTail(OP)).toLowerCase() === opKey.pqKeyHashTail,
      "setOperatorPqKeyTail binds full 48-byte SHA-384 public key commitment");
    await (await gateway.connect(gov).setOperator(OP, opKey2.pqFingerprintBytes16,
      bit("FREEZE_ADDRESS", "FREEZE_PARTIAL", "UNFREEZE_PARTIAL", "FORCED_TRANSFER", "MINT", "PAUSE"), 0, 3600, 50, 100_000n)).wait();
    check((await gateway.operatorPqKeyTail(OP)) === ethers.ZeroHash,
      "rotating operator pqFingerprint automatically clears stale pqKeyHashTail");

    // Restore opFlower + tail, bind all 3 guardians + tails
    await (await gateway.connect(gov).setOperator(OP, opKey.pqFingerprintBytes16,
      bit("FREEZE_ADDRESS", "FREEZE_PARTIAL", "UNFREEZE_PARTIAL", "FORCED_TRANSFER", "MINT", "PAUSE"), 0, 3600, 50, 100_000n)).wait();
    await (await gateway.connect(gov).setOperatorPqKeyTail(OP, opKey.pqKeyHashTail)).wait();
    for (const [gAddr, gK] of [[await g1.getAddress(), g1Key], [await g2.getAddress(), g2Key], [SAFE, safeKey]]) {
      await (await gateway.connect(gov).setGuardianPqIdentity(gAddr, gK.pqFingerprintBytes16)).wait();
      await (await gateway.connect(gov).setGuardianPqKeyTail(gAddr, gK.pqKeyHashTail)).wait();
    }

    // Submit one classical proposal BEFORE enabling on-chain PQ enforcement (to test retroactive guard)
    const legacyProp = signAgentIntent(opFlower, {
      chainId, gateway: G, token: T, action: "UNFREEZE_PARTIAL", from: await addr(alice), amount: 100, operator: OP, nonce: 0, deadline: (await now()) + 600,
    }, { reason: "classical proposal before L1 policy activation" });
    const legacySig = await opWallet.signTypedData(legacyProp.typedData.domain, legacyProp.typedData.types, legacyProp.typedData.message);
    await (await gateway.connect(relayer).submit(legacyProp.typedData.message, legacySig)).wait();
    await (await gateway.connect(g1).approve(legacyProp.digest)).wait();
    await (await gateway.connect(g2).approve(legacyProp.digest)).wait();

    // Enable strict on-chain PQ enforcement for BOTH intents and approvals
    await (await gateway.connect(gov).setOnChainPqPolicy(true, true)).wait();
    await reverts(gateway.connect(gov).setMlDsaVerifier(ethers.ZeroAddress), "InvalidConfig",
      "cannot clear mlDsaVerifier while on-chain PQ enforcement is active");
    await reverts(gateway.connect(relayer).executeApproved(legacyProp.digest), "OnChainPqRequired",
      "pre-existing classical proposal cannot execute after on-chain PQ policy is enabled");
  }

  // ----------------------------------------------------------------------- 4
  section("4. Pure PQ (submitPq), Dual-Auth (submitWithPq) & Quantum-ECDSA Forgery Defense");
  {
    let nonce = 1n;
    const makeBundle = async (action, extra = {}, reason = `L1 ${action}`) => {
      const fields = { chainId, gateway: G, token: T, action, operator: OP, nonce: nonce++, deadline: (await now()) + 600, ...extra };
      const signed = signAgentIntent(opFlower, fields, { reason, l1Auth: true });
      return {
        bundle: {
          kind: BUNDLE_KIND,
          intentId: signed.digest,
          pqAttestation: signed.pqAttestation,
          pqFingerprint: signed.fingerprint,
          tier: ACTIONS.find((a) => a.name === action).tier,
          doc: signed.doc,
          typedData: signed.typedData,
          l1Auth: signed.l1Auth,
          evidenceContent: [],
        },
        signed,
      };
    };

    // 4a. Quantum attacker has compromised opWallet's ECDSA private key!
    // Classical submit() MUST fail with OnChainPqRequired.
    const forged = signAgentIntent(opFlower, {
      chainId, gateway: G, token: T, action: "FREEZE_ADDRESS", from: await addr(bob), operator: OP, nonce, deadline: (await now()) + 600,
    }, { reason: "forged via broken ECDSA", l1Auth: true });
    const stolenEcdsaSig = await opWallet.signTypedData(forged.typedData.domain, forged.typedData.types, forged.typedData.message);
    await reverts(gateway.connect(attacker).submit(forged.typedData.message, stolenEcdsaSig), "OnChainPqRequired",
      "quantum attacker with compromised ECDSA key blocked from classical submit()");

    // Attacker tries submitWithPq with stolen ECDSA + their OWN ML-DSA-87 key
    const attackerL1 = signL1IntentAuth(opFlower2, { intentId: forged.digest, operator: OP });
    await reverts(
      gateway.connect(attacker).submitWithPq(forged.typedData.message, stolenEcdsaSig, attackerL1.pqPubKey, attackerL1.pqSig),
      "BadPqSignature",
      "quantum attacker with stolen ECDSA + different ML-DSA-87 key rejected on-chain",
    );

    // Attacker tries submitWithPq with stolen ECDSA + 1-bit flipped operator ML-DSA-87 sig
    const badPqSig = `0x${(parseInt(forged.l1Auth.pqSig.slice(2, 4), 16) ^ 1).toString(16).padStart(2, "0")}${forged.l1Auth.pqSig.slice(4)}`;
    await reverts(
      gateway.connect(attacker).submitWithPq(forged.typedData.message, stolenEcdsaSig, forged.l1Auth.pqPubKey, badPqSig),
      "BadPqSignature",
      "quantum attacker with stolen ECDSA + tampered ML-DSA-87 sig rejected on-chain",
    );

    // 4b. Pure PQ containment via relayBundle({ mode: "pq" }) — NO ECDSA key passed!
    const { bundle: bFreeze, signed: sFreeze } = await makeBundle("FREEZE_PARTIAL", { from: await addr(alice), amount: 2500 }, "Pure PQ L1 freeze");
    const rPq = await relayBundle(bFreeze, {
      sender: relayer,
      operator: OP,
      gateway: G,
      chainId,
      expectFingerprint: opKey.pqFingerprint,
      expectKeyTail: opKey.pqKeyHashTail,
      mode: "pq",
    });
    check(
      rPq.receipt.status === 1
      && (await token.getFrozenTokens(await alice.getAddress())) === 2500n
      && (await gateway.intentPqVerified(sFreeze.digest)) === true,
      "pure on-chain ML-DSA-87 submitPq() executed FREEZE_PARTIAL with zero ECDSA key",
    );

    // 4c. Dual-auth (ECDSA + on-chain ML-DSA-87) value proposal via relayBundle({ mode: "dual" })
    const { bundle: bTransfer, signed: sTransfer } = await makeBundle(
      "FORCED_TRANSFER",
      { from: await addr(alice), to: await addr(bob), amount: 1500 },
      "Dual-auth L1 collateral liquidation",
    );
    const rDual = await relayBundle(bTransfer, {
      operatorSigner: opWallet,
      sender: relayer,
      gateway: G,
      chainId,
      expectFingerprint: opKey.pqFingerprint,
      expectKeyTail: opKey.pqKeyHashTail,
      mode: "dual",
    });
    check(
      rDual.receipt.status === 1
      && (await gateway.intentPqVerified(sTransfer.digest)) === true
      && (await gateway.getProposal(sTransfer.digest)).status === 1n,
      "dual-auth submitWithPq() verified BOTH ECDSA + ML-DSA-87 on-chain and opened proposal",
    );

    // ----------------------------------------------------------------------- 5
    section("5. On-chain PQ guardian approvals (pure PQ, EOA dual, Safe ERC-1271 + PQ) & emergency veto");

    // Classical approve / approveWithPq / approveBySig MUST fail under requireOnChainPqApprovals
    await reverts(gateway.connect(g1).approve(sTransfer.digest), "OnChainPqRequired",
      "classical approve() blocked when requireOnChainPqApprovals is enabled");
    await reverts(gateway.connect(g1).approveWithPq(sTransfer.digest, `0x${"aa".repeat(32)}`), "OnChainPqRequired",
      "attestation-only approveWithPq() blocked when on-chain PQ verification is required");

    const g1ApSigned = signGuardianApproval(g1Flower, {
      chainId, gateway: G, guardian: await addr(g1), intentId: sTransfer.digest, decision: "APPROVE", deadline: (await now()) + 600,
    }, { reason: "G1 pure PQ L1 approval", l1Auth: true });
    const g1Ecdsa = await g1.signTypedData(g1ApSigned.typedData.domain, g1ApSigned.typedData.types, g1ApSigned.typedData.message);
    await reverts(gateway.connect(relayer).approveBySig(g1ApSigned.typedData.message, g1Ecdsa), "OnChainPqRequired",
      "classical ECDSA approveBySig() blocked when on-chain PQ approvals are required");

    // Quantum attacker with stolen g1 ECDSA key + wrong ML-DSA-87 sig fails on-chain
    const wrongG1L1 = signL1ApprovalAuth(g2Flower, { approvalDigest: g1ApSigned.digest, guardian: await addr(g1) });
    await reverts(
      gateway.connect(attacker).approveBySigWithPq(g1ApSigned.typedData.message, g1Ecdsa, wrongG1L1.pqPubKey, wrongG1L1.pqSig),
      "BadPqSignature",
      "quantum attacker with compromised guardian ECDSA key cannot forge on-chain PQ approval",
    );

    // Guardian 1 approves via pure PQ (approveByPqSig, zero ECDSA key!)
    const g1Bundle = {
      kind: APPROVAL_BUNDLE_KIND,
      intentId: sTransfer.digest,
      decision: "APPROVE",
      pqApprovalAttestation: g1ApSigned.pqApprovalAttestation,
      approvalDigest: g1ApSigned.digest,
      pqFingerprint: g1ApSigned.fingerprint,
      doc: g1ApSigned.doc,
      typedData: g1ApSigned.typedData,
      l1Auth: g1ApSigned.l1Auth,
    };
    const rG1 = await relayApprovalBundle(g1Bundle, {
      sender: relayer,
      guardian: await addr(g1),
      gateway: G,
      chainId,
      expectFingerprint: g1Key.pqFingerprint,
      expectKeyTail: g1Key.pqKeyHashTail,
      mode: "pq",
    });
    check(
      rG1.receipt.status === 1
      && (await gateway.approvalPqVerified(sTransfer.digest, await g1.getAddress())) === true
      && (await gateway.proposalOnChainPqApprovals(sTransfer.digest)) === 1n,
      "guardian 1 approved via pure on-chain ML-DSA-87 approveByPqSig() (zero ECDSA key)",
    );

    // Guardian 3 (2-of-3 Safe multisig!) approves via ERC-1271 + on-chain ML-DSA-87 (approveBySigWithPq)!
    const safeApSigned = signGuardianApproval(safeFlower, {
      chainId, gateway: G, guardian: SAFE, intentId: sTransfer.digest, decision: "APPROVE", deadline: (await now()) + 600,
    }, { reason: "2-of-3 Safe + L1 ML-DSA-87 approval", l1Auth: true });
    const safeBundle = {
      kind: APPROVAL_BUNDLE_KIND,
      intentId: sTransfer.digest,
      decision: "APPROVE",
      pqApprovalAttestation: safeApSigned.pqApprovalAttestation,
      approvalDigest: safeApSigned.digest,
      pqFingerprint: safeApSigned.fingerprint,
      doc: safeApSigned.doc,
      typedData: safeApSigned.typedData,
      l1Auth: safeApSigned.l1Auth,
    };
    const rSafe = await relayApprovalBundle(safeBundle, {
      guardian: SAFE,
      safeOwnerSigners: [sOwner3, sOwner1], // intentionally unsorted to prove packSafeSignatures sorting
      sender: relayer,
      gateway: G,
      chainId,
      expectFingerprint: safeKey.pqFingerprint,
      expectKeyTail: safeKey.pqKeyHashTail,
      mode: "erc1271-pq",
    });
    check(
      rSafe.receipt.status === 1
      && (await gateway.approvalPqVerified(sTransfer.digest, SAFE)) === true
      && (await gateway.proposalOnChainPqApprovals(sTransfer.digest)) === 2n,
      "Safe multisig guardian approved via dual ERC-1271 + on-chain ML-DSA-87 (approveBySigWithPq)",
    );

    // Wait out 1h value delay and execute
    await warp(3601);
    await (await gateway.connect(relayer).executeApproved(sTransfer.digest)).wait();
    check((await token.balanceOf(await bob.getAddress())) === 1500n,
      "FORCED_TRANSFER executed after on-chain PQ intent + 2 on-chain PQ guardian approvals + delay");

    // Emergency classical veto() remains unconditionally available even when requireOnChainPqApprovals = true!
    const { bundle: bMint, signed: sMint } = await makeBundle("MINT", { to: await addr(bob), amount: 500 }, "Proposal to emergency-veto");
    await relayBundle(bMint, { sender: relayer, operator: OP, gateway: G, chainId, expectFingerprint: opKey.pqFingerprint, mode: "pq" });
    await (await gateway.connect(g2).veto(sMint.digest)).wait();
    check((await gateway.getProposal(sMint.digest)).status === 3n,
      "emergency classical veto() stays unconditionally available as kill switch under strict L1 PQ policy");

    // On-chain PQ veto via approveBySigWithPq (EOA dual mode)
    const { bundle: bMint2, signed: sMint2 } = await makeBundle("MINT", { to: await addr(bob), amount: 600 }, "Proposal for dual PQ veto");
    await relayBundle(bMint2, { sender: relayer, operator: OP, gateway: G, chainId, expectFingerprint: opKey.pqFingerprint, mode: "pq" });
    const g2VetoSigned = signGuardianApproval(g2Flower, {
      chainId, gateway: G, guardian: await addr(g2), intentId: sMint2.digest, decision: "VETO", deadline: (await now()) + 600,
    }, { reason: "Dual ECDSA + on-chain ML-DSA-87 veto", l1Auth: true });
    const g2VetoBundle = {
      kind: APPROVAL_BUNDLE_KIND,
      intentId: sMint2.digest,
      decision: "VETO",
      pqApprovalAttestation: g2VetoSigned.pqApprovalAttestation,
      approvalDigest: g2VetoSigned.digest,
      pqFingerprint: g2VetoSigned.fingerprint,
      doc: g2VetoSigned.doc,
      typedData: g2VetoSigned.typedData,
      l1Auth: g2VetoSigned.l1Auth,
    };
    const rVetoDual = await relayApprovalBundle(g2VetoBundle, {
      guardianSigner: g2,
      sender: relayer,
      gateway: G,
      chainId,
      expectFingerprint: g2Key.pqFingerprint,
      expectKeyTail: g2Key.pqKeyHashTail,
      mode: "dual",
    });
    check(
      rVetoDual.receipt.status === 1 && (await gateway.getProposal(sMint2.digest)).status === 3n,
      "dual EOA + on-chain ML-DSA-87 veto succeeded via relayApprovalBundle({ mode: 'dual' })",
    );
  }

  // ----------------------------------------------------------------------- 6
  section("6. Adversarial verifier fixtures (return-bomb, dirty bits, SSTORE, 384-bit tail mismatch)");
  {
    const badModes = [
      [0, "reverting verifier"],
      [1, "short returndata (32 B)"],
      [2, "64 KiB return-bomb"],
      [3, "non-canonical bool word (2)"],
      [4, "dirty low bits in bytes16 fingerprint"],
      [5, "SSTORE state mutation under STATICCALL"],
      [6, "128-bit fp collision with tampered 256-bit SHA-384 tail"],
      [7, "empty returndata (EOA / unactivated precompile)"],
    ];
    const opNonce = (await gateway.getOperator(OP)).nonce;
    const probe = signAgentIntent(opFlower, {
      chainId, gateway: G, token: T, action: "PAUSE", operator: OP, nonce: opNonce, deadline: (await now()) + 600,
    }, { reason: "adversarial verifier probe", l1Auth: true });

    for (const [m, label] of badModes) {
      const badVer = await deploy("MockBadMlDsaVerifier", deployer, m, opKey.pqFingerprintBytes16, opKey.pqKeyHashTail);
      await (await gateway.connect(gov).setMlDsaVerifier(await badVer.getAddress())).wait();
      await reverts(
        gateway.connect(relayer).submitPq(probe.typedData.message, OP, probe.l1Auth.pqPubKey, probe.l1Auth.pqSig),
        "BadPqSignature",
        `adversarial verifier mode ${m} (${label})`,
      );
      if (m === 5) {
        check((await badVer.touched()) === 0n, "STATICCALL prevented state mutation in adversarial verifier");
      }
    }
    // Restore real precompile
    await (await gateway.connect(gov).setMlDsaVerifier(verifierAddress)).wait();
  }

  // ----------------------------------------------------------------------- 7
  section("7. Full Avalanche L1 + Real Tokeny T-REX v4.1.6 + deployPilotStack + 24-event Audit Indexer");
  {
    const l1OpFlower = plant({ label: "trex-l1-op" });
    const l1G1Flower = plant({ label: "trex-l1-g1" });
    const l1G2Flower = plant({ label: "trex-l1-g2" });
    const l1OpKey = identityPqKeyDigest(l1OpFlower.identity.pub);
    const l1G1Key = identityPqKeyDigest(l1G1Flower.identity.pub);
    const l1G2Key = identityPqKeyDigest(l1G2Flower.identity.pub);
    const l1OpAddr = await ethers.Wallet.createRandom().getAddress();

    const { manifest, gateway: l1Gw, trexSuite } = await deployPilotStack(deployer, {
      deployTrex: true,
      tokenName: "KEYflower L1 Post-Quantum T-Bill",
      tokenSymbol: "KFPQ",
      tokenDecimals: 6,
      claimTopics: [1],
      claimSigner,
      governance: await deployer.getAddress(),
      guardians: [await g1.getAddress(), await g2.getAddress()],
      threshold: 2,
      requirePqApprovals: true,
      l1Verifier: verifierAddress,
      requireOnChainPqIntents: true,
      requireOnChainPqApprovals: true,
      guardianPqBindings: [
        { guardian: await g1.getAddress(), pqFingerprint: l1G1Key.pqFingerprint, pqKeyHashTail: l1G1Key.pqKeyHashTail },
        { guardian: await g2.getAddress(), pqFingerprint: l1G2Key.pqFingerprint, pqKeyHashTail: l1G2Key.pqKeyHashTail },
      ],
      operator: {
        address: l1OpAddr,
        pqFingerprint: l1OpKey.pqFingerprint,
        pqKeyHashTail: l1OpKey.pqKeyHashTail,
        scopes: "all",
      },
      unpauseToken: true,
    });

    const vDeploy = await verifyDeployment(provider, manifest);
    check(vDeploy.ok && vDeploy.checks.length >= 24,
      `deployPilotStack + verifyDeployment validated full Avalanche L1 T-REX + ML-DSA-87 precompile stack (${vDeploy.checks.length} checks)`);

    // Onboard Alice with real ONCHAINID KYC claim
    await onboardInvestor({
      deployer,
      identityAuthority: trexSuite.identityAuthority,
      identityRegistry: trexSuite.identityRegistry,
      claimIssuer: trexSuite.claimIssuer,
      claimSigner,
      walletSigner: alice,
      country: 840,
    });

    const l1GwAddr = (await l1Gw.getAddress()).toLowerCase();
    const l1TokAddr = manifest.token.address.toLowerCase();
    const docsDir = mkdtempSync(join(tmpdir(), "kf-l1-audit-"));

    try {
      // 1. Pure PQ MINT proposal on real T-REX (zero ECDSA operator key!)
      const mintSigned = signAgentIntent(l1OpFlower, {
        chainId, gateway: l1GwAddr, token: l1TokAddr, action: "MINT", to: await addr(alice), amount: 250_000,
        operator: l1OpAddr, nonce: 0, deadline: (await now()) + 600,
      }, { reason: "L1 subscription settlement wire #L1-77", evidence: [{ label: "wire", digest: evidenceDigest("wire-77") }], l1Auth: true });
      const mintBundle = {
        kind: BUNDLE_KIND, intentId: mintSigned.digest, pqAttestation: mintSigned.pqAttestation,
        pqFingerprint: mintSigned.fingerprint, tier: "value", doc: mintSigned.doc,
        typedData: mintSigned.typedData, l1Auth: mintSigned.l1Auth, evidenceContent: [],
      };
      writeFileSync(join(docsDir, "mint.intent.json"), JSON.stringify(mintBundle));
      await relayBundle(mintBundle, {
        sender: relayer, operator: l1OpAddr, gateway: l1GwAddr, chainId,
        expectFingerprint: l1OpKey.pqFingerprint, expectKeyTail: l1OpKey.pqKeyHashTail, mode: "pq",
      });

      // 2. Both guardians approve via pure PQ (zero ECDSA guardian keys!)
      for (const [gSigner, gFlower, gKey, label] of [
        [g1, l1G1Flower, l1G1Key, "g1"],
        [g2, l1G2Flower, l1G2Key, "g2"],
      ]) {
        const gAddr = await addr(gSigner);
        const apS = signGuardianApproval(gFlower, {
          chainId, gateway: l1GwAddr, guardian: gAddr, intentId: mintSigned.digest, decision: "APPROVE", deadline: (await now()) + 600,
        }, { reason: `${label} verified L1 wire #L1-77`, l1Auth: true });
        const apB = {
          kind: APPROVAL_BUNDLE_KIND, intentId: mintSigned.digest, decision: "APPROVE",
          pqApprovalAttestation: apS.pqApprovalAttestation, approvalDigest: apS.digest,
          pqFingerprint: apS.fingerprint, doc: apS.doc, typedData: apS.typedData, l1Auth: apS.l1Auth,
        };
        writeFileSync(join(docsDir, `${label}.approval.json`), JSON.stringify(apB));
        await relayApprovalBundle(apB, {
          sender: relayer, guardian: gAddr, gateway: l1GwAddr, chainId,
          expectFingerprint: gKey.pqFingerprint, expectKeyTail: gKey.pqKeyHashTail, mode: "pq",
        });
      }
      await warp(3601);
      await (await l1Gw.connect(relayer).executeApproved(mintSigned.digest)).wait();
      check((await trexSuite.token.balanceOf(await alice.getAddress())) === 250_000n,
        "pure post-quantum end-to-end MINT (zero ECDSA operator or guardian keys!) minted 250,000 on real T-REX v4.1.6");

      // 3. Pure PQ FREEZE_PARTIAL on real T-REX
      const frzSigned = signAgentIntent(l1OpFlower, {
        chainId, gateway: l1GwAddr, token: l1TokAddr, action: "FREEZE_PARTIAL", from: await addr(alice), amount: 50_000,
        operator: l1OpAddr, nonce: 1, deadline: (await now()) + 600,
      }, { reason: "L1 margin call freeze", l1Auth: true });
      const frzBundle = {
        kind: BUNDLE_KIND, intentId: frzSigned.digest, pqAttestation: frzSigned.pqAttestation,
        pqFingerprint: frzSigned.fingerprint, tier: "containment", doc: frzSigned.doc,
        typedData: frzSigned.typedData, l1Auth: frzSigned.l1Auth, evidenceContent: [],
      };
      writeFileSync(join(docsDir, "freeze.intent.json"), JSON.stringify(frzBundle));
      await relayBundle(frzBundle, {
        sender: relayer, operator: l1OpAddr, gateway: l1GwAddr, chainId,
        expectFingerprint: l1OpKey.pqFingerprint, expectKeyTail: l1OpKey.pqKeyHashTail, mode: "pq",
      });
      check((await trexSuite.token.getFrozenTokens(await alice.getAddress())) === 50_000n,
        "pure post-quantum FREEZE_PARTIAL executed immediately on real T-REX v4.1.6");

      // 4. Index all on-chain events with zero-dep audit indexer
      const rawLogs = await provider.send("eth_getLogs", [{ address: l1GwAddr, fromBlock: "0x0", toBlock: "latest" }]);
      const storePath = join(docsDir, "audit.jsonl");
      const idx = await indexGatewayEvents({
        rawLogs,
        chainId: Number(chainId),
        gateway: l1GwAddr,
        docs: [docsDir],
        storePath,
      });
      const timelines = buildIntentTimelines(idx.records);
      const mintTl = timelines.find((t) => t.intentId === mintSigned.digest);
      const frzTl = timelines.find((t) => t.intentId === frzSigned.digest);
      const ans = explainAudit(idx.records, { address: await addr(alice) });
      check(
        idx.indexed > 0
        && idx.records.some((r) => r.event === "MlDsaVerifierSet")
        && idx.records.some((r) => r.event === "OnChainPqPolicySet")
        && idx.records.some((r) => r.event === "IntentPqVerified")
        && idx.records.some((r) => r.event === "ApprovalPqVerified")
        && mintTl?.onChainPqVerified === true
        && mintTl?.approvals.length === 2
        && mintTl.approvals.every((a) => a.onChainPqVerified === true && a.onChainPqDualAuth === false)
        && frzTl?.onChainPqVerified === true
        && ans.citations.length >= 2,
        `zero-dep audit indexer decoded all Avalanche L1 PQ events (indexed=${idx.indexed}) & marked intents/approvals onChainPqVerified=true`,
      );
    } finally {
      rmSync(docsDir, { recursive: true, force: true });
    }
  }
} finally {
  await l1.disconnect();
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
