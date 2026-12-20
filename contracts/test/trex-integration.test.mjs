// End-to-end integration tests of KeyflowerAgentGateway against REAL Tokeny
// T-REX v4.1.6 (@tokenysolutions/t-rex) + ONCHAINID v2.2.1 (@onchain-id/solidity)
// contracts on an in-process EVM configured with Avalanche Fuji's chainId (43113).
//
// Run: cd contracts && npm run test:trex

import { readFileSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { spawnSync, execFile } from "node:child_process";
import { promisify } from "node:util";
const execFileAsync = promisify(execFile);
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import ganache from "ganache";
import { ethers } from "ethers";

import { plant, identityFingerprint } from "../../keyflower.mjs";
import {
  APPROVAL_BUNDLE_KIND,
  fingerprintToBytes16,
  signGuardianApproval,
  evidenceDigest,
} from "../../agent/erc3643.mjs";
import { createIntentDesk } from "../../agent/erc3643-mcp.mjs";
import {
  indexGatewayEvents,
  loadAuditStore,
  explainAudit,
} from "../../agent/erc3643-audit.mjs";
import { relayBundle, relayApprovalBundle } from "../scripts/relay.mjs";
import {
  encodeAddressKey,
  onboardInvestor,
  issueAndAddClaim,
  KEY_PURPOSE,
  KEY_TYPE,
} from "../scripts/trex.mjs";
import {
  deployPilotStack,
  verifyDeployment,
  FUJI_CHAIN_ID,
} from "../scripts/deploy-fuji.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, "..", "out");
const DEPLOY_CLI = join(HERE, "..", "scripts", "deploy-fuji.mjs");
const loadArtifact = (name) => JSON.parse(readFileSync(join(OUT, `${name}.json`), "utf8"));

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
const section = (t) => console.log(`\n${t}`);

function decodeRevert(e) {
  const data = e.data ?? e.info?.error?.data?.result ?? e.info?.error?.data;
  if (typeof data === "string" && data.startsWith("0x08c379a0") && data.length >= 138) {
    try {
      return ethers.AbiCoder.defaultAbiCoder().decode(["string"], `0x${data.slice(10)}`)[0];
    } catch {}
  }
  return `${e.reason ?? ""} ${e.shortMessage ?? ""} ${e.message ?? ""} ${typeof data === "string" ? data : ""}`;
}

async function expectRevert(promise, substr) {
  try {
    const tx = await promise;
    if (tx && typeof tx.wait === "function") await tx.wait();
  } catch (e) {
    const msg = decodeRevert(e);
    if (substr && !msg.includes(substr)) {
      throw new Error(`reverted with unexpected error (wanted "${substr}"): ${msg.slice(0, 240)}`);
    }
    return true;
  }
  throw new Error(`expected revert${substr ? ` (${substr})` : ""}, but call succeeded`);
}

// Start in-process Ganache chain with Avalanche Fuji chainId (43113)
const providerRaw = ganache.provider({
  chain: { chainId: FUJI_CHAIN_ID, hardfork: "merge" },
  wallet: { totalAccounts: 14, defaultBalance: 1000 },
  miner: { blockGasLimit: 30_000_000 },
  logging: { quiet: true },
});
const provider = new ethers.BrowserProvider(providerRaw, undefined, { cacheTimeout: -1 });

async function advanceTime(seconds) {
  await providerRaw.request({ method: "evm_increaseTime", params: [seconds] });
  await providerRaw.request({ method: "evm_mine", params: [] });
}
async function latestTs() {
  return Number((await provider.getBlock("latest")).timestamp);
}

const signers = [];
for (let i = 0; i < 8; i++) signers.push(await provider.getSigner(i));
const [
  deployer,       // 0: governance + T-REX owner + onboarding agent + claim issuer manager
  relayerSigner,  // 1: gas relayer
  aliceSigner,    // 2: investor Alice (US = 840)
  bobSigner,      // 3: investor Bob (France = 250)
  charlieSigner,  // 4: investor Charlie (Germany = 276, blocked by CountryAllowModule)
  daveSigner,     // 5: unverified wallet (no ONCHAINID)
  aliceNewSigner, // 6: Alice's recovery wallet
] = signers;

// Off-chain signing keys (ethers.Wallet supports signMessage & signTypedData locally)
const claimSigner = ethers.Wallet.createRandom();
const operatorSigner = ethers.Wallet.createRandom();
const guardian1Signer = ethers.Wallet.createRandom();
const safeOwner1 = ethers.Wallet.createRandom();
const safeOwner2 = ethers.Wallet.createRandom();
const safeOwner3 = ethers.Wallet.createRandom();

const addr = async (s) => await s.getAddress();
const deployerAddr = await addr(deployer);
const operatorAddr = await addr(operatorSigner);
const guardian1Addr = await addr(guardian1Signer);
const safeOwner1Addr = await addr(safeOwner1);
const safeOwner2Addr = await addr(safeOwner2);
const safeOwner3Addr = await addr(safeOwner3);
const aliceAddr = await addr(aliceSigner);
const bobAddr = await addr(bobSigner);
const charlieAddr = await addr(charlieSigner);
const daveAddr = await addr(daveSigner);
const aliceNewAddr = await addr(aliceNewSigner);

// Plant real ML-DSA-87 KEYflower identities
const opFlower = plant("trex-op-agent", 6);
const g1Flower = plant("trex-guardian-eoa", 6);
const safeFlower = plant("trex-guardian-safe", 6);
const opFp = identityFingerprint(opFlower);
const g1Fp = identityFingerprint(g1Flower);
const safeFp = identityFingerprint(safeFlower);
const opFpBytes16 = fingerprintToBytes16(opFp);
const g1FpBytes16 = fingerprintToBytes16(g1Fp);
const safeFpBytes16 = fingerprintToBytes16(safeFp);

const tmp = mkdtempSync(join(tmpdir(), "kf-trex-"));
const outboxDir = join(tmp, "outbox");
const approvalsDir = join(tmp, "approvals");
mkdirSync(outboxDir, { recursive: true });
mkdirSync(approvalsDir, { recursive: true });
const statePath = join(tmp, "desk-state.json");
const storePath = join(tmp, "audit.jsonl");

try {
  // -------------------------------------------------------------------------
  // 1. Deploy MockSafe guardian + real Tokeny T-REX v4.1.6 + KeyflowerAgentGateway
  // -------------------------------------------------------------------------
  section("1. Deploy real Tokeny T-REX v4.1.6 suite + KeyflowerAgentGateway via deployPilotStack");

  const safeArt = loadArtifact("MockSafe");
  const safeGuardian = await new ethers.ContractFactory(safeArt.abi, safeArt.bytecode, deployer).deploy(
    [safeOwner1Addr, safeOwner2Addr, safeOwner3Addr],
    2,
  );
  await safeGuardian.waitForDeployment();
  const safeGuardianAddr = await safeGuardian.getAddress();

  const SUPPLY_LIMIT = 2_000_000n;
  const { manifest, gateway, trexSuite } = await deployPilotStack(deployer, {
    governance: deployerAddr,
    guardians: [guardian1Addr, safeGuardianAddr],
    threshold: 2,
    deployTrex: true,
    tokenName: "KEYflower Fuji T-Bill",
    tokenSymbol: "KFTB",
    decimals: 6,
    claimSigner,
    supplyLimit: SUPPLY_LIMIT,
    allowedCountries: [840, 250], // US & France allowed; Germany (276) disallowed
    unpauseToken: false, // keep real T-REX default paused state and unpause through gateway!
    guardianPqBindings: [
      { guardian: guardian1Addr, pqFingerprint: g1Fp },
      { guardian: safeGuardianAddr, pqFingerprint: safeFp },
    ],
    requirePqApprovals: true,
    operator: {
      address: operatorAddr,
      pqFingerprint: opFp,
      scopes: "all",
      windowSeconds: 86400,
      maxCallsPerWindow: 50,
      maxAmountPerWindow: "50000000",
      expiresAt: 0,
    },
  });

  const gatewayAddr = manifest.gateway.address;
  const tokenAddr = manifest.token.address;
  const { token, identityRegistry, identityAuthority, claimIssuer } = trexSuite;

  check(manifest.chainId === FUJI_CHAIN_ID, `deployed on chainId ${FUJI_CHAIN_ID} (${manifest.network})`);
  check(manifest.pendingGovernanceActions.length === 0, "all governance setup applied atomically");
  check((await token.name()) === "KEYflower Fuji T-Bill" && (await token.symbol()) === "KFTB", "real T-REX TokenProxy initialized with name & symbol");
  check((await token.version()).startsWith("4.1."), `real T-REX token version is ${await token.version()}`);
  check((await token.paused()) === true, "real T-REX token starts paused by default (Token.init)");
  check((await token.isAgent(gatewayAddr)) === true, "KeyflowerAgentGateway holds ERC-3643 agent role");
  check((await token.isAgent(deployerAddr)) === false, "deployer does NOT hold token agent role (gateway is sole agent)");
  check((await identityRegistry.isAgent(tokenAddr)) === true, "T-REX token is IdentityRegistry agent (enables recoveryAddress)");

  const verification = await verifyDeployment(provider, manifest);
  check(verification.ok && verification.checks.length >= 16, `verifyDeployment passes all ${verification.checks.length} live on-chain checks`);

  // -------------------------------------------------------------------------
  // 2. Real ONCHAINID investor onboarding & KYC claim enforcement
  // -------------------------------------------------------------------------
  section("2. Real ONCHAINID investor onboarding, ERC-735 KYC claims & revocation");

  const aliceOnboard = await onboardInvestor({
    deployer, identityAuthority, identityRegistry, claimIssuer, claimSigner,
    wallet: aliceAddr, walletSigner: aliceSigner, country: 840,
  });
  const bobOnboard = await onboardInvestor({
    deployer, identityAuthority, identityRegistry, claimIssuer, claimSigner,
    wallet: bobAddr, walletSigner: bobSigner, country: 250,
  });
  const charlieOnboard = await onboardInvestor({
    deployer, identityAuthority, identityRegistry, claimIssuer, claimSigner,
    wallet: charlieAddr, walletSigner: charlieSigner, country: 276,
  });

  check(await identityRegistry.isVerified(aliceAddr), "Alice (US=840) verified via real ONCHAINID + ClaimIssuer");
  check(await identityRegistry.isVerified(bobAddr), "Bob (FR=250) verified via real ONCHAINID + ClaimIssuer");
  check(await identityRegistry.isVerified(charlieAddr), "Charlie (DE=276) verified in IdentityRegistry (will be blocked by CountryAllowModule)");
  check(!(await identityRegistry.isVerified(daveAddr)), "Dave (no ONCHAINID) is NOT verified");

  // Revoking a KYC claim on ClaimIssuer immediately invalidates verification
  const charlieSig = charlieOnboard.claims[0].signature;
  await (await claimIssuer.revokeClaimBySignature(charlieSig)).wait();
  check(!(await identityRegistry.isVerified(charlieAddr)), "ClaimIssuer.revokeClaimBySignature immediately un-verifies investor");

  // Re-issue a fresh claim with different data so Charlie is verified again for the CountryAllowModule test
  await issueAndAddClaim({
    identity: charlieOnboard.identity,
    identityManager: charlieSigner,
    claimIssuer,
    claimSigner,
    topic: 1,
    data: "0x4b59432d5245495353554544",
  });
  check(await identityRegistry.isVerified(charlieAddr), "re-issued ERC-735 claim restores IdentityRegistry verification");

  // -------------------------------------------------------------------------
  // Helper: create intent via desk, relay, PQ-approve (EOA + Safe ERC-1271)
  // -------------------------------------------------------------------------
  let chainNowMs = (await latestTs()) * 1000;
  const desk = createIntentDesk({
    flower: opFlower,
    chainId: FUJI_CHAIN_ID,
    gateway: gatewayAddr,
    operator: operatorAddr,
    outbox: outboxDir,
    statePath,
    localPolicy: { tokens: [tokenAddr], requireReason: true },
    now: () => chainNowMs,
  });

  let apCounter = 0;
  function writeApprovalBundle(prefix, flower, guardian, intentId, decision, reason, deadlineSec) {
    const signed = signGuardianApproval(
      flower,
      { chainId: FUJI_CHAIN_ID, gateway: gatewayAddr, guardian, intentId, decision, deadline: deadlineSec },
      {
        reason,
        evidence: [{ label: "review-ticket", digest: evidenceDigest(`${decision}:${intentId}:${reason}`) }],
        now: chainNowMs,
      },
    );
    const bundle = {
      kind: APPROVAL_BUNDLE_KIND,
      intentId,
      decision,
      pqApprovalAttestation: signed.pqApprovalAttestation,
      approvalDigest: signed.digest,
      safeMessageHash: signed.safeMessageHash,
      pqFingerprint: signed.fingerprint,
      doc: signed.doc,
      typedData: signed.typedData,
      safeMessageTypedData: signed.safeMessageTypedData,
      directCalldata: signed.directCalldata,
    };
    writeFileSync(join(approvalsDir, `${String(++apCounter).padStart(3, "0")}-${prefix}.approval.json`), JSON.stringify(bundle, null, 2));
    return bundle;
  }

  async function submitIntent(toolName, args) {
    chainNowMs = (await latestTs()) * 1000;
    const res = desk.callTool(toolName, { ...args, token: tokenAddr, ttlSeconds: 3600 });
    const bundle = JSON.parse(readFileSync(res.bundlePath, "utf8"));
    const relayed = await relayBundle(bundle, {
      operatorSigner,
      sender: relayerSigner,
      gateway: gatewayAddr,
      chainId: FUJI_CHAIN_ID,
      expectFingerprint: opFp,
      now: chainNowMs,
    });
    return { bundle, intentId: bundle.intentId, relayed };
  }

  async function pqApproveBoth(intentId, reason) {
    chainNowMs = (await latestTs()) * 1000;
    const deadline = Math.floor(chainNowMs / 1000) + 3600;

    // Guardian 1: EOA PQ-signed approveBySig
    const g1Bundle = writeApprovalBundle("g1-approve", g1Flower, guardian1Addr, intentId, "APPROVE", reason, deadline);
    await relayApprovalBundle(g1Bundle, {
      guardianSigner: guardian1Signer,
      sender: relayerSigner,
      gateway: gatewayAddr,
      chainId: FUJI_CHAIN_ID,
      expectFingerprint: g1Fp,
      mode: "sig",
      now: chainNowMs,
    });

    // Guardian 2: 2-of-3 Safe multisig ERC-1271 PQ-signed approveBySig
    const safeBundle = writeApprovalBundle("safe-approve", safeFlower, safeGuardianAddr, intentId, "APPROVE", reason, deadline);
    await relayApprovalBundle(safeBundle, {
      guardian: safeGuardianAddr,
      safeOwnerSigners: [safeOwner3, safeOwner1], // intentionally unsorted to exercise packSafeSignatures
      sender: relayerSigner,
      gateway: gatewayAddr,
      chainId: FUJI_CHAIN_ID,
      expectFingerprint: safeFp,
      mode: "erc1271",
      now: chainNowMs,
    });
  }

  async function pqVeto(intentId, reason) {
    chainNowMs = (await latestTs()) * 1000;
    const deadline = Math.floor(chainNowMs / 1000) + 3600;
    const vetoBundle = writeApprovalBundle("g1-veto", g1Flower, guardian1Addr, intentId, "VETO", reason, deadline);
    await relayApprovalBundle(vetoBundle, {
      guardianSigner: guardian1Signer,
      sender: relayerSigner,
      gateway: gatewayAddr,
      chainId: FUJI_CHAIN_ID,
      expectFingerprint: g1Fp,
      mode: "sig",
      now: chainNowMs,
    });
  }

  // -------------------------------------------------------------------------
  // 3. Value tier MINT + real T-REX IdentityRegistry & ModularCompliance checks
  // -------------------------------------------------------------------------
  section("3. Real T-REX MINT + IdentityRegistry, CountryAllowModule & SupplyLimitModule enforcement");

  // 3a. Valid mint to verified US investor Alice
  const mintAlice = await submitIntent("erc3643_mint", {
    to: aliceAddr,
    amount: "500000",
    reason: "Subscription wire settled for Alice (US qualified purchaser)",
    evidence: [{ label: "wire-receipt", content: "wire-2026-001" }],
  });
  check((await token.balanceOf(aliceAddr)) === 0n, "MINT does not execute before guardian approvals + delay");
  await pqApproveBoth(mintAlice.intentId, "Verified cash settlement for Alice subscription");
  await advanceTime(3601);
  await (await gateway.connect(relayerSigner).executeApproved(mintAlice.intentId)).wait();
  check((await token.balanceOf(aliceAddr)) === 500_000n, "MINT executed on real T-REX token (Alice balance = 500,000)");
  check((await token.totalSupply()) === 500_000n, "real T-REX totalSupply updated to 500,000");

  // 3b. Mint to unverified Dave reverts inside real T-REX IdentityRegistry
  const mintDave = await submitIntent("erc3643_mint", {
    to: daveAddr,
    amount: "1000",
    reason: "Attempt mint to unverified wallet Dave (should revert on-chain)",
  });
  await pqApproveBoth(mintDave.intentId, "Approving to confirm T-REX IdentityRegistry enforces KYC");
  await advanceTime(3601);
  check(
    await expectRevert(gateway.connect(relayerSigner).executeApproved(mintDave.intentId), "Identity is not verified"),
    'real T-REX reverts MINT to unverified wallet ("Identity is not verified")',
  );
  await pqVeto(mintDave.intentId, "Vetoing unexecutable mint to unverified wallet Dave");

  // 3c. Mint to verified German investor Charlie reverts inside real CountryAllowModule
  const mintCharlie = await submitIntent("erc3643_mint", {
    to: charlieAddr,
    amount: "1000",
    reason: "Attempt mint to DE investor outside CountryAllowModule",
  });
  await pqApproveBoth(mintCharlie.intentId, "Approving to confirm CountryAllowModule enforces jurisdiction");
  await advanceTime(3601);
  check(
    await expectRevert(gateway.connect(relayerSigner).executeApproved(mintCharlie.intentId), "Compliance not followed"),
    'real T-REX CountryAllowModule blocks mint to disallowed country DE=276 ("Compliance not followed")',
  );
  await pqVeto(mintCharlie.intentId, "Vetoing mint blocked by CountryAllowModule");

  // 3d. Mint exceeding real SupplyLimitModule (2,000,000) reverts inside ModularCompliance
  const mintOverCap = await submitIntent("erc3643_mint", {
    to: bobAddr,
    amount: "1600000", // 500k + 1.6M = 2.1M > 2.0M cap
    reason: "Attempt mint above SupplyLimitModule cap",
  });
  await pqApproveBoth(mintOverCap.intentId, "Approving to confirm SupplyLimitModule enforces cap");
  await advanceTime(3601);
  check(
    await expectRevert(gateway.connect(relayerSigner).executeApproved(mintOverCap.intentId), "Compliance not followed"),
    'real T-REX SupplyLimitModule blocks mint above 2,000,000 cap ("Compliance not followed")',
  );
  await pqVeto(mintOverCap.intentId, "Vetoing mint blocked by SupplyLimitModule");

  // -------------------------------------------------------------------------
  // 4. Release & Containment tiers: UNPAUSE, transfers, FREEZE_PARTIAL, FREEZE_ADDRESS,
  //    UNFREEZE_PARTIAL, UNFREEZE_ADDRESS, PAUSE
  // -------------------------------------------------------------------------
  section("4. Real T-REX UNPAUSE, investor transfer, FREEZE_PARTIAL, FREEZE_ADDRESS, UNFREEZE_* & PAUSE");

  // Token starts paused in real T-REX -> Alice cannot transfer yet
  check(
    await expectRevert(token.connect(aliceSigner).transfer(bobAddr, 50_000n), "Pausable: paused"),
    'real T-REX blocks investor transfer while paused ("Pausable: paused")',
  );

  // UNPAUSE (release tier: requires PQ guardian approvals, delay = 0)
  const unpause1 = await submitIntent("erc3643_unpause", {
    reason: "Launch secondary trading after initial compliance checks",
  });
  await pqApproveBoth(unpause1.intentId, "Ops & Safe multisig approve token unpause");
  await (await gateway.connect(relayerSigner).executeApproved(unpause1.intentId)).wait();
  check((await token.paused()) === false, "UNPAUSE via gateway unpaused real T-REX token");

  // Investor-to-investor transfer works once unpaused (Alice US -> Bob FR, both verified & allowed)
  await (await token.connect(aliceSigner).transfer(bobAddr, 50_000n)).wait();
  check(
    (await token.balanceOf(aliceAddr)) === 450_000n && (await token.balanceOf(bobAddr)) === 50_000n,
    "verified investor transfer Alice -> Bob succeeded (450k / 50k)",
  );

  // FREEZE_PARTIAL (containment: immediate!)
  await submitIntent("erc3643_freeze_partial", {
    from: aliceAddr,
    amount: "100000",
    reason: "Collateral pledge lock: LTV crossed 82% maintenance threshold",
    evidence: [{ label: "ltv-oracle", content: "ltv=0.824" }],
  });
  check((await token.getFrozenTokens(aliceAddr)) === 100_000n, "FREEZE_PARTIAL executed immediately on real T-REX (100,000 frozen)");
  check(
    await expectRevert(token.connect(aliceSigner).transfer(bobAddr, 360_000n), "Insufficient Balance"),
    "real T-REX prevents Alice from spending partially frozen tokens",
  );
  await (await token.connect(aliceSigner).transfer(bobAddr, 50_000n)).wait();
  check((await token.balanceOf(aliceAddr)) === 400_000n && (await token.balanceOf(bobAddr)) === 100_000n, "Alice can still transfer unfrozen balance (400k / 100k)");

  // FREEZE_ADDRESS (containment: immediate!)
  await submitIntent("erc3643_freeze_address", {
    from: aliceAddr,
    reason: "OFAC screening match pending manual compliance review",
    evidence: [{ label: "sanctions-hit", content: "ofac-alert-991" }],
  });
  check((await token.isFrozen(aliceAddr)) === true, "FREEZE_ADDRESS executed immediately on real T-REX");
  check(
    await expectRevert(token.connect(aliceSigner).transfer(bobAddr, 1n), "wallet is frozen"),
    'real T-REX blocks all transfers from frozen wallet ("wallet is frozen")',
  );

  // UNFREEZE_PARTIAL (release tier)
  const unfreezePartial = await submitIntent("erc3643_unfreeze_partial", {
    from: aliceAddr,
    amount: "40000",
    reason: "Borrower posted partial cash top-up; release 40,000 pledged shares",
  });
  await pqApproveBoth(unfreezePartial.intentId, "Collateral desk confirms cash top-up");
  await (await gateway.connect(relayerSigner).executeApproved(unfreezePartial.intentId)).wait();
  check((await token.getFrozenTokens(aliceAddr)) === 60_000n, "UNFREEZE_PARTIAL reduced frozen balance to 60,000");

  // UNFREEZE_ADDRESS (release tier)
  const unfreezeAddr = await submitIntent("erc3643_unfreeze_address", {
    from: aliceAddr,
    reason: "Sanctions alert cleared as false positive by compliance officer",
  });
  await pqApproveBoth(unfreezeAddr.intentId, "Compliance confirms false positive");
  await (await gateway.connect(relayerSigner).executeApproved(unfreezeAddr.intentId)).wait();
  check((await token.isFrozen(aliceAddr)) === false, "UNFREEZE_ADDRESS cleared wallet freeze on real T-REX");

  // PAUSE (containment: immediate!)
  await submitIntent("erc3643_pause", {
    reason: "Circuit breaker: oracle heartbeat stale > 120s",
    evidence: [{ label: "oracle-watchdog", content: "heartbeat-gap-142s" }],
  });
  check((await token.paused()) === true, "PAUSE executed immediately on real T-REX");
  check(
    await expectRevert(token.connect(bobSigner).transfer(aliceAddr, 1n), "Pausable: paused"),
    "real T-REX halts transfers while paused",
  );

  // Re-unpause via gateway
  const unpause2 = await submitIntent("erc3643_unpause", {
    reason: "Oracle heartbeat restored; resume market",
  });
  await pqApproveBoth(unpause2.intentId, "Oracle recovery verified");
  await (await gateway.connect(relayerSigner).executeApproved(unpause2.intentId)).wait();
  check((await token.paused()) === false, "second UNPAUSE resumed real T-REX trading");

  // -------------------------------------------------------------------------
  // 5. Real T-REX FORCED_TRANSFER & BURN (verifying auto-unfreeze semantics)
  // -------------------------------------------------------------------------
  section("5. Real T-REX FORCED_TRANSFER & BURN (with automatic partial-freeze unfreezing)");

  // Alice has 400,000 total, 60,000 frozen -> 340,000 free.
  // Forced transfer of 370,000 must auto-unfreeze 30,000 in real T-REX Token.sol!
  const forced = await submitIntent("erc3643_forced_transfer", {
    from: aliceAddr,
    to: bobAddr,
    amount: "370000",
    reason: "Cure period expired; liquidate pledged shares to secured lender Bob",
    evidence: [{ label: "cure-notice", content: "cure-expired-2026-12-19" }],
  });
  await pqApproveBoth(forced.intentId, "Lender ops + Safe approve forced liquidation");
  await advanceTime(3601);
  await (await gateway.connect(relayerSigner).executeApproved(forced.intentId)).wait();
  check(
    (await token.balanceOf(aliceAddr)) === 30_000n && (await token.balanceOf(bobAddr)) === 470_000n,
    "FORCED_TRANSFER moved 370,000 Alice -> Bob (balances 30k / 470k)",
  );
  check(
    (await token.getFrozenTokens(aliceAddr)) === 30_000n,
    "real T-REX auto-unfroze 30,000 partial frozen tokens during FORCED_TRANSFER",
  );

  // BURN 20,000 from Alice (whose entire 30,000 remaining balance is frozen)
  const burn = await submitIntent("erc3643_burn", {
    from: aliceAddr,
    amount: "20000",
    reason: "Redemption order #44 settled in fiat; burn 20,000 shares",
    evidence: [{ label: "redemption-44", content: "redemption-44-fiat-settled" }],
  });
  await pqApproveBoth(burn.intentId, "Transfer agent approves redemption burn");
  await advanceTime(3601);
  await (await gateway.connect(relayerSigner).executeApproved(burn.intentId)).wait();
  check(
    (await token.balanceOf(aliceAddr)) === 10_000n
      && (await token.getFrozenTokens(aliceAddr)) === 10_000n
      && (await token.totalSupply()) === 480_000n,
    "BURN auto-unfroze & burned 20,000 from Alice (balance 10k, frozen 10k, supply 480k)",
  );

  // -------------------------------------------------------------------------
  // 6. Real T-REX RECOVER (recoveryAddress) + ONCHAINID management key + state preservation
  // -------------------------------------------------------------------------
  section("6. Real T-REX RECOVER (recoveryAddress) with ONCHAINID management key proof");

  // Also freeze Alice's lost wallet so we verify T-REX preserves BOTH address freeze & partial frozen tokens!
  await submitIntent("erc3643_freeze_address", {
    from: aliceAddr,
    reason: "Investor reported compromised key; freeze lost wallet prior to recovery",
  });
  check((await token.isFrozen(aliceAddr)) === true, "lost wallet frozen before recovery");

  const recover = await submitIntent("erc3643_recover_wallet", {
    from: aliceAddr,
    to: aliceNewAddr,
    onchainId: aliceOnboard.onchainId,
    reason: "KYC re-verification complete; recover Alice lost wallet to replacement hardware key",
    evidence: [{ label: "kyc-recheck", content: "kyc-reverify-alice-2026" }],
  });
  await pqApproveBoth(recover.intentId, "Transfer agent + Safe approve wallet recovery");
  await advanceTime(3601);

  // Before aliceNew is registered as a purpose-1 MANAGEMENT key on Alice's ONCHAINID,
  // real T-REX Token.recoveryAddress MUST revert!
  check(
    await expectRevert(gateway.connect(relayerSigner).executeApproved(recover.intentId), "Recovery not possible"),
    'real T-REX refuses recovery until replacement wallet is ONCHAINID management key ("Recovery not possible")',
  );

  // Alice adds aliceNew as purpose-1 MANAGEMENT key on her real ONCHAINID
  await (await aliceOnboard.identity.connect(aliceSigner).addKey(
    encodeAddressKey(aliceNewAddr),
    KEY_PURPOSE.MANAGEMENT,
    KEY_TYPE.ECDSA,
  )).wait();

  // Re-executing the SAME approved proposal now succeeds on real T-REX!
  await (await gateway.connect(relayerSigner).executeApproved(recover.intentId)).wait();

  check(
    (await token.balanceOf(aliceAddr)) === 0n && (await token.balanceOf(aliceNewAddr)) === 10_000n,
    "RECOVER transferred full 10,000 balance from lost wallet to replacement wallet",
  );
  check(
    (await token.getFrozenTokens(aliceNewAddr)) === 10_000n && (await token.isFrozen(aliceNewAddr)) === true,
    "real T-REX preserved both partial frozen tokens (10,000) and address freeze flag on replacement wallet",
  );
  check(
    !(await identityRegistry.contains(aliceAddr))
      && (await identityRegistry.contains(aliceNewAddr))
      && (await identityRegistry.identity(aliceNewAddr)).toLowerCase() === aliceOnboard.onchainId.toLowerCase()
      && Number(await identityRegistry.investorCountry(aliceNewAddr)) === 840,
    "real T-REX IdentityRegistry deleted lost wallet and bound replacement wallet to same ONCHAINID & country (840)",
  );

  // -------------------------------------------------------------------------
  // 7. Audit indexer & citation query over the full 10-action T-REX history
  // -------------------------------------------------------------------------
  section("7. Audit indexer & citation queries over live T-REX + Gateway logs");

  const idxSummary = await indexGatewayEvents({
    rpc: provider,
    gateway: gatewayAddr,
    docs: [outboxDir, approvalsDir],
    storePath,
  });

  const records = loadAuditStore(storePath);
  const executedRecords = records.filter((r) => r.event === "AgentActionExecuted");
  const executedActions = new Set(executedRecords.map((r) => r.args.actionName ?? r.args.action));
  const pqActionRecords = records.filter((r) =>
    ["IntentProposed", "IntentApproved", "IntentVetoed", "AgentActionExecuted"].includes(r.event),
  );
  const allVerified = pqActionRecords.every((r) => r.pqStatus === "verified");

  check(executedActions.size === 10, `all 10 ERC-3643 actions executed & indexed on real T-REX (${executedActions.size}/10)`);
  check(
    idxSummary.diagnostics.length === 0 && pqActionRecords.length >= 40 && allVerified,
    `100% ML-DSA-87 PQ correlation verified across ${pqActionRecords.length} intent/approval/veto/execution events (indexed=${idxSummary.indexed})`,
  );

  const explanation = explainAudit(records, { question: `why was ${aliceAddr} frozen?` });
  check(
    explanation.freezeState?.addressFrozen === true
      && explanation.citations.length >= 2
      && explanation.summary.includes("OFAC screening match")
      && explanation.summary.includes("compromised key"),
    `audit citation query explains Alice's real T-REX freezes with ${explanation.citations.length} citations`,
  );

  // -------------------------------------------------------------------------
  // 8. Fuji deploy script CLI (--dry-run) & non-governance multisig deploy path
  // -------------------------------------------------------------------------
  section("8. Fuji deploy CLI (--dry-run) & separate-governance Safe deployment path");

  const dry = spawnSync(
    process.execPath,
    [
      DEPLOY_CLI, "--dry-run", "--deploy-trex",
      "--governance", safeGuardianAddr,
      "--guardians", `${guardian1Addr},${safeGuardianAddr}`,
      "--threshold", "2",
      "--guardian-pq", `${guardian1Addr}=${g1Fp},${safeGuardianAddr}=${safeFp}`,
      "--require-pq-approvals",
      "--operator", operatorAddr,
      "--operator-pq", opFp,
      "--scopes", "FREEZE_ADDRESS,FREEZE_PARTIAL,PAUSE",
    ],
    { encoding: "utf8" },
  );
  check(dry.status === 0, `deploy-fuji.mjs --dry-run exits cleanly${dry.status ? `: ${dry.stderr}` : ""}`);
  const plan = JSON.parse(dry.stdout);
  check(
    plan.dryRun === true
      && plan.chainId === FUJI_CHAIN_ID
      && plan.network === "avalanche-fuji"
      && plan.operator.scopes === (1 | 4 | 16)
      && plan.guardianPqBindings.length === 2,
    "dry-run plan produces Fuji chainId 43113, exact scope bitmask & PQ bindings",
  );

  // Separate-governance deploy: deployer != governance -> records pendingGovernanceActions cleanly
  const sep = await deployPilotStack(deployer, {
    governance: safeGuardianAddr,
    guardians: [guardian1Addr, safeGuardianAddr],
    threshold: 2,
    tokenAddress: tokenAddr,
    bindTokenAgent: false,
    guardianPqBindings: [
      { guardian: guardian1Addr, pqFingerprint: g1FpBytes16 },
      { guardian: safeGuardianAddr, pqFingerprint: safeFpBytes16 },
    ],
    requirePqApprovals: true,
    operator: {
      address: operatorAddr,
      pqFingerprint: opFpBytes16,
      scopes: "containment",
    },
  });
  check(
    sep.manifest.pendingGovernanceActions.length === 5,
    `separate-governance deploy defers ${sep.manifest.pendingGovernanceActions.length} governance calls for multisig execution`,
  );
  const sepVerify = await verifyDeployment(provider, sep.manifest);
  const nonAgentChecksOk = sepVerify.checks
    .filter((c) => c.name !== "gateway holds ERC-3643 agent role on token")
    .every((c) => c.ok);
  check(nonAgentChecksOk, "verifyDeployment validates separate-governance manifest cleanly");

  // CLI --verify end-to-end over real HTTP JSON-RPC against the live T-REX + Gateway deployment
  const manifestFile = join(tmp, "fuji-manifest.json");
  writeFileSync(manifestFile, JSON.stringify(manifest, null, 2));
  const rpcSrv = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", async () => {
      try {
        const parsed = JSON.parse(body);
        const batch = Array.isArray(parsed) ? parsed : [parsed];
        const out = await Promise.all(batch.map(async (item) => {
          try {
            const result = await providerRaw.request({ method: item.method, params: item.params ?? [] });
            return { jsonrpc: "2.0", id: item.id, result };
          } catch (err) {
            return { jsonrpc: "2.0", id: item.id, error: { code: err.code ?? -32000, message: err.message } };
          }
        }));
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(Array.isArray(parsed) ? out : out[0]));
      } catch (err) {
        res.writeHead(500);
        res.end(String(err.message));
      }
    });
  });
  await new Promise((r) => rpcSrv.listen(0, "127.0.0.1", r));
  try {
    const rpcUrl = `http://127.0.0.1:${rpcSrv.address().port}`;
    const { stdout: verOut } = await execFileAsync(
      process.execPath,
      [DEPLOY_CLI, "--verify", "--rpc", rpcUrl, "--manifest", manifestFile],
      { encoding: "utf8" },
    );
    check(
      verOut.includes("verified 20/20 checks on chainId 43113"),
      "deploy-fuji.mjs --verify CLI validates live deployment over HTTP RPC (20/20 checks)",
    );
  } finally {
    await new Promise((r) => rpcSrv.close(r));
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
  await providerRaw.disconnect();
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail > 0) process.exit(1);
