// Avalanche Fuji (chainId 43113) & local EVM deployment + post-deploy verification
// script for KEYflower ERC-3643 Agent Gateway (+ optional real Tokeny T-REX v4.1.6 stack).
//
// Library exports:
//   deployPilotStack(deployer, config)
//   verifyDeployment(provider, manifest)
//   parseScopes(spec), parsePqBytes16(fp), explorerUrl(chainId, kind, value)
//
// CLI examples:
//   # 1. Dry-run config validation (no key or broadcast needed)
//   node scripts/deploy-fuji.mjs --dry-run --deploy-trex \
//     --governance 0x… --guardians 0x…,0x… --threshold 2 \
//     --guardian-pq 0x…="<kf fp>",0x…="<kf fp>" --require-pq-approvals
//
//   # 2. Deploy full T-REX v4.1.6 + KeyflowerAgentGateway pilot on Avalanche Fuji
//   DEPLOYER_KEY=0x… node scripts/deploy-fuji.mjs \
//     --rpc https://api.avax-test.network/ext/bc/C/rpc --deploy-trex \
//     --governance 0x… --guardians 0x…,0x… --threshold 2 \
//     --guardian-pq 0x…="<kf fp>",0x…="<kf fp>" --require-pq-approvals \
//     --operator 0x… --operator-pq "<kf fp>" --scopes all \
//     --out fuji-deployment.json
//
//   # 3. Attach gateway to an existing T-REX token on Fuji
//   DEPLOYER_KEY=0x… node scripts/deploy-fuji.mjs \
//     --rpc https://api.avax-test.network/ext/bc/C/rpc --token 0x… \
//     --governance 0x… --guardians 0x…,0x… --threshold 2 --out fuji-deployment.json
//
//   # 4. Read-only live verification of a deployment manifest
//   node scripts/deploy-fuji.mjs --verify \
//     --rpc https://api.avax-test.network/ext/bc/C/rpc --manifest fuji-deployment.json

import { readFileSync, writeFileSync, renameSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import {
  ACTIONS,
  actionByName,
  fingerprintToBytes16,
} from "../../agent/erc3643.mjs";
import { deployGateway } from "./relay.mjs";
import { deployTrexSuite, loadTrexArtifacts } from "./trex.mjs";

export const DEPLOYMENT_MANIFEST_KIND = "keyflower/erc3643-deployment/v1";
export const FUJI_CHAIN_ID = 43113;
export const AVALANCHE_MAINNET_CHAIN_ID = 43114;
export const FUJI_DEFAULT_RPC = "https://api.avax-test.network/ext/bc/C/rpc";
export const FUJI_EXPLORER_BASE = "https://testnet.snowtrace.io";
export const AVALANCHE_EXPLORER_BASE = "https://snowtrace.io";

const BYTES16_RE = /^0x[0-9a-fA-F]{32}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const DEFAULT_ARTIFACTS_DIR = resolve(fileURLToPath(new URL("../out", import.meta.url)));

function parseBytes32(val, field) {
  if (typeof val !== "string" || !BYTES32_RE.test(val.trim()) || /^0x0{64}$/i.test(val.trim())) {
    throw new Error(`${field} must be a non-zero 0x-prefixed 32-byte hex string`);
  }
  return val.trim().toLowerCase();
}

export function networkName(chainId) {
  const id = Number(chainId);
  if (id === FUJI_CHAIN_ID) return "avalanche-fuji";
  if (id === AVALANCHE_MAINNET_CHAIN_ID) return "avalanche-mainnet";
  return `evm-${id}`;
}

export function explorerUrl(chainId, kind, value) {
  if (!value) return null;
  const id = Number(chainId);
  const base = id === FUJI_CHAIN_ID
    ? FUJI_EXPLORER_BASE
    : id === AVALANCHE_MAINNET_CHAIN_ID
      ? AVALANCHE_EXPLORER_BASE
      : null;
  if (!base) return null;
  return `${base}/${kind}/${value}`;
}

export function parsePqBytes16(fp) {
  if (typeof fp !== "string" || !fp.trim()) {
    throw new Error("PQ fingerprint must be a non-empty string (0x<32 hex> or KEYflower fingerprint)");
  }
  const trimmed = fp.trim();
  if (BYTES16_RE.test(trimmed)) return trimmed.toLowerCase();
  return fingerprintToBytes16(trimmed).toLowerCase();
}

export function parseScopes(spec) {
  if (typeof spec === "number" && Number.isInteger(spec) && spec > 0 && spec <= 0x3ff) return spec;
  if (typeof spec !== "string" || !spec.trim()) {
    throw new Error("scopes must be a non-empty bitmask or comma-separated action list");
  }
  const raw = spec.trim();
  if (/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(raw)) {
    const n = Number(raw);
    if (!Number.isInteger(n) || n <= 0 || n > 0x3ff) {
      throw new Error(`scope bitmask out of range (1..1023): ${spec}`);
    }
    return n;
  }
  const lower = raw.toLowerCase();
  if (lower === "all") return (1 << ACTIONS.length) - 1;
  if (lower === "containment" || lower === "release" || lower === "value") {
    let mask = 0;
    for (const a of ACTIONS) if (a.tier === lower) mask |= (1 << a.id);
    return mask;
  }
  let mask = 0;
  for (const part of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
    const pLower = part.toLowerCase();
    if (pLower === "containment" || pLower === "release" || pLower === "value") {
      for (const a of ACTIONS) if (a.tier === pLower) mask |= (1 << a.id);
    } else {
      const a = actionByName(part);
      mask |= (1 << a.id);
    }
  }
  if (mask === 0) throw new Error(`empty scope specification: ${spec}`);
  return mask;
}

export function decodeScopeNames(mask) {
  return ACTIONS.filter((a) => (mask & (1 << a.id)) !== 0).map((a) => a.name);
}

function normalizeConfig(config) {
  const governance = ethers.getAddress(config.governance);
  if (!Array.isArray(config.guardians) || config.guardians.length === 0) {
    throw new Error("guardians must be a non-empty array of addresses");
  }
  const guardians = config.guardians.map((g) => ethers.getAddress(g));
  const guardianSet = new Set(guardians.map((g) => g.toLowerCase()));
  if (guardianSet.size !== guardians.length) throw new Error("duplicate guardian address");
  const threshold = Number(config.threshold);
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > guardians.length) {
    throw new Error(`threshold must be 1..${guardians.length} (got ${config.threshold})`);
  }

  const deployTrex = Boolean(config.deployTrex);
  const tokenAddress = config.tokenAddress ? ethers.getAddress(config.tokenAddress) : null;
  if (!deployTrex && !tokenAddress) {
    throw new Error("specify either deployTrex: true or tokenAddress: 0x…");
  }
  if (deployTrex && tokenAddress) {
    throw new Error("deployTrex and tokenAddress are mutually exclusive");
  }

  const guardianPqBindings = (config.guardianPqBindings ?? []).map(({ guardian, pqFingerprint, pqKeyHashTail }) => {
    const g = ethers.getAddress(guardian);
    if (!guardianSet.has(g.toLowerCase())) {
      throw new Error(`guardian PQ binding address ${g} is not in guardians list`);
    }
    return {
      guardian: g,
      pqFingerprint: parsePqBytes16(pqFingerprint),
      ...(pqKeyHashTail ? { pqKeyHashTail: parseBytes32(pqKeyHashTail, `guardianPqBindings[${g}].pqKeyHashTail`) } : {}),
    };
  });
  const requirePqApprovals = Boolean(config.requirePqApprovals);
  if (requirePqApprovals && guardianPqBindings.length < threshold) {
    throw new Error(`requirePqApprovals needs at least ${threshold} bound guardian PQ identities (got ${guardianPqBindings.length})`);
  }

  const l1Verifier = config.l1Verifier ? ethers.getAddress(config.l1Verifier) : null;
  const requireOnChainPqIntents = Boolean(config.requireOnChainPqIntents);
  const requireOnChainPqApprovals = Boolean(config.requireOnChainPqApprovals);
  if ((requireOnChainPqIntents || requireOnChainPqApprovals) && !l1Verifier) {
    throw new Error("requireOnChainPqIntents / requireOnChainPqApprovals require l1Verifier (Avalanche L1 precompile address)");
  }
  if (requireOnChainPqApprovals) {
    const tails = guardianPqBindings.filter((b) => Boolean(b.pqKeyHashTail)).length;
    if (tails < threshold) {
      throw new Error(`requireOnChainPqApprovals needs at least ${threshold} guardian pqKeyHashTail bindings (got ${tails})`);
    }
  }

  let operator = null;
  if (config.operator) {
    const opAddr = ethers.getAddress(config.operator.address);
    if (guardianSet.has(opAddr.toLowerCase())) {
      throw new Error(`operator ${opAddr} cannot also be a guardian`);
    }
    const opFp = parsePqBytes16(config.operator.pqFingerprint);
    if (guardianPqBindings.some((b) => b.pqFingerprint === opFp)) {
      throw new Error(`operator PQ fingerprint ${opFp} collides with a guardian PQ fingerprint`);
    }
    const scopes = parseScopes(config.operator.scopes ?? "all");
    const windowSeconds = Number(config.operator.windowSeconds ?? 86400);
    const maxCallsPerWindow = Number(config.operator.maxCallsPerWindow ?? 50);
    const maxAmountPerWindow = BigInt(config.operator.maxAmountPerWindow ?? "1000000000000"); // 1M @ 6 dec
    const expiresAt = Number(config.operator.expiresAt ?? 0);
    if (!Number.isInteger(windowSeconds) || windowSeconds < 60) throw new Error("operator.windowSeconds must be >= 60");
    if (!Number.isInteger(maxCallsPerWindow) || maxCallsPerWindow < 1) throw new Error("operator.maxCallsPerWindow must be >= 1");
    if (maxAmountPerWindow < 0n) throw new Error("operator.maxAmountPerWindow must be >= 0");
    if (!Number.isInteger(expiresAt) || expiresAt < 0) throw new Error("operator.expiresAt must be >= 0");
    operator = {
      address: opAddr,
      pqFingerprint: opFp,
      ...(config.operator.pqKeyHashTail
        ? { pqKeyHashTail: parseBytes32(config.operator.pqKeyHashTail, "operator.pqKeyHashTail") }
        : {}),
      scopes,
      scopeNames: decodeScopeNames(scopes),
      expiresAt,
      windowSeconds,
      maxCallsPerWindow,
      maxAmountPerWindow: maxAmountPerWindow.toString(),
    };
  }

  return {
    governance,
    guardians,
    threshold,
    deployTrex,
    tokenAddress,
    bindTokenAgent: Boolean(config.bindTokenAgent ?? deployTrex),
    trexOptions: {
      name: config.tokenName ?? "KEYflower Regulated T-Bill",
      symbol: config.tokenSymbol ?? "KFTB",
      decimals: Number(config.tokenDecimals ?? 6),
      claimTopics: config.claimTopics ?? [1],
      claimSigner: config.claimSigner ?? null,
      supplyLimit: config.supplyLimit ?? null,
      allowedCountries: config.allowedCountries ?? null,
      unpause: Boolean(config.unpauseToken ?? false),
    },
    guardianPqBindings,
    requirePqApprovals,
    l1Verifier,
    requireOnChainPqIntents,
    requireOnChainPqApprovals,
    operator,
    artifactsDir: config.artifactsDir ?? DEFAULT_ARTIFACTS_DIR,
  };
}

export function buildDeploymentPlan(config, { chainId = FUJI_CHAIN_ID, deployer = null } = {}) {
  const norm = normalizeConfig(config);
  const id = Number(chainId);
  return {
    dryRun: true,
    kind: DEPLOYMENT_MANIFEST_KIND,
    chainId: id,
    network: networkName(id),
    deployer: deployer ? ethers.getAddress(deployer) : null,
    governance: norm.governance,
    guardians: norm.guardians,
    threshold: norm.threshold,
    requirePqApprovals: norm.requirePqApprovals,
    guardianPqBindings: norm.guardianPqBindings,
    operator: norm.operator,
    deployTrex: norm.deployTrex,
    tokenAddress: norm.tokenAddress,
    bindTokenAgent: norm.bindTokenAgent,
    trexOptions: norm.deployTrex ? norm.trexOptions : null,
    postDeployGovernanceActionsRequired: deployer
      ? ethers.getAddress(deployer).toLowerCase() !== norm.governance.toLowerCase()
      : null,
  };
}

async function sendTx(txPromise) {
  const tx = await txPromise;
  const receipt = await tx.wait();
  return { tx, receipt, hash: tx.hash };
}

/**
 * Deploy KeyflowerAgentGateway (and optionally a real Tokeny T-REX v4.1.6 token stack),
 * wire governance/token/operator/PQ bindings when deployer is governance, and return a
 * signed-ready deployment manifest object.
 */
export async function deployPilotStack(deployer, config, { log = () => {} } = {}) {
  const norm = normalizeConfig(config);
  const provider = deployer.provider;
  if (!provider) throw new Error("deployer signer must be connected to an ethers provider");
  const { chainId } = await provider.getNetwork();
  const chainIdNum = Number(chainId);
  const deployerAddr = await deployer.getAddress();
  const txHashes = {};

  // 1. Deploy KeyflowerAgentGateway
  const gateway = await deployGateway(deployer, {
    governance: norm.governance,
    guardians: norm.guardians,
    threshold: norm.threshold,
    artifactsDir: norm.artifactsDir,
  });
  const gatewayAddr = await gateway.getAddress();
  txHashes.gateway = gateway.deploymentTransaction()?.hash ?? null;
  log(`deployed KeyflowerAgentGateway at ${gatewayAddr} (chainId ${chainIdNum})`);

  // 2. Deploy real T-REX v4.1.6 suite or attach to existing token
  let trexSuite = null;
  let tokenAddr = norm.tokenAddress;
  let tokenMeta = { name: null, symbol: null, decimals: null, isTrexProxy: false };

  if (norm.deployTrex) {
    trexSuite = await deployTrexSuite(deployer, {
      ...norm.trexOptions,
      gateway: gatewayAddr,
      addDeployerAsTokenAgent: false,
      log,
    });
    tokenAddr = trexSuite.addresses.token;
    tokenMeta = {
      name: norm.trexOptions.name,
      symbol: norm.trexOptions.symbol,
      decimals: norm.trexOptions.decimals,
      isTrexProxy: true,
    };
    Object.assign(txHashes, Object.fromEntries(
      Object.entries(trexSuite.txHashes).map(([k, v]) => [`trex.${k}`, v]),
    ));
  } else if (norm.bindTokenAgent) {
    const tokenAbi = ["function addAgent(address _agent) external", "function isAgent(address _agent) external view returns (bool)"];
    const tok = new ethers.Contract(tokenAddr, tokenAbi, deployer);
    if (!(await tok.isAgent(gatewayAddr))) {
      txHashes.tokenAddGatewayAgent = (await sendTx(tok.addAgent(gatewayAddr))).hash;
      log(`registered gateway as agent on existing token ${tokenAddr}`);
    }
  }

  // 3. Governance configuration (executed immediately when deployer === governance;
  //    otherwise recorded as pending manual governance calls e.g. via Safe multisig)
  const deployerIsGovernance = deployerAddr.toLowerCase() === norm.governance.toLowerCase();
  const pendingGovernanceActions = [];

  if (deployerIsGovernance) {
    txHashes.setTokenAllowed = (await sendTx(gateway.setTokenAllowed(tokenAddr, true))).hash;
    for (const b of norm.guardianPqBindings) {
      txHashes[`setGuardianPq.${b.guardian}`] = (await sendTx(
        gateway.setGuardianPqIdentity(b.guardian, b.pqFingerprint),
      )).hash;
      if (b.pqKeyHashTail) {
        txHashes[`setGuardianPqKeyTail.${b.guardian}`] = (await sendTx(
          gateway.setGuardianPqKeyTail(b.guardian, b.pqKeyHashTail),
        )).hash;
      }
    }
    if (norm.requirePqApprovals) {
      txHashes.setRequirePqApprovals = (await sendTx(gateway.setRequirePqApprovals(true))).hash;
    }
    if (norm.operator) {
      const op = norm.operator;
      txHashes.setOperator = (await sendTx(
        gateway.setOperator(
          op.address,
          op.pqFingerprint,
          op.scopes,
          op.expiresAt,
          op.windowSeconds,
          op.maxCallsPerWindow,
          BigInt(op.maxAmountPerWindow),
        ),
      )).hash;
      if (op.pqKeyHashTail) {
        txHashes.setOperatorPqKeyTail = (await sendTx(
          gateway.setOperatorPqKeyTail(op.address, op.pqKeyHashTail),
        )).hash;
      }
    }
    if (norm.l1Verifier) {
      txHashes.setMlDsaVerifier = (await sendTx(gateway.setMlDsaVerifier(norm.l1Verifier))).hash;
    }
    if (norm.requireOnChainPqIntents || norm.requireOnChainPqApprovals) {
      txHashes.setOnChainPqPolicy = (await sendTx(
        gateway.setOnChainPqPolicy(norm.requireOnChainPqIntents, norm.requireOnChainPqApprovals),
      )).hash;
    }
    log("completed gateway governance setup");
  } else {
    pendingGovernanceActions.push({ fn: "setTokenAllowed", args: [tokenAddr, true] });
    for (const b of norm.guardianPqBindings) {
      pendingGovernanceActions.push({ fn: "setGuardianPqIdentity", args: [b.guardian, b.pqFingerprint] });
      if (b.pqKeyHashTail) {
        pendingGovernanceActions.push({ fn: "setGuardianPqKeyTail", args: [b.guardian, b.pqKeyHashTail] });
      }
    }
    if (norm.requirePqApprovals) {
      pendingGovernanceActions.push({ fn: "setRequirePqApprovals", args: [true] });
    }
    if (norm.operator) {
      const op = norm.operator;
      pendingGovernanceActions.push({
        fn: "setOperator",
        args: [
          op.address, op.pqFingerprint, op.scopes, op.expiresAt,
          op.windowSeconds, op.maxCallsPerWindow, op.maxAmountPerWindow,
        ],
      });
      if (op.pqKeyHashTail) {
        pendingGovernanceActions.push({ fn: "setOperatorPqKeyTail", args: [op.address, op.pqKeyHashTail] });
      }
    }
    if (norm.l1Verifier) {
      pendingGovernanceActions.push({ fn: "setMlDsaVerifier", args: [norm.l1Verifier] });
    }
    if (norm.requireOnChainPqIntents || norm.requireOnChainPqApprovals) {
      pendingGovernanceActions.push({
        fn: "setOnChainPqPolicy",
        args: [norm.requireOnChainPqIntents, norm.requireOnChainPqApprovals],
      });
    }
  }

  const manifest = {
    kind: DEPLOYMENT_MANIFEST_KIND,
    deployedAt: new Date().toISOString(),
    chainId: chainIdNum,
    network: networkName(chainIdNum),
    deployer: deployerAddr,
    governance: norm.governance,
    guardians: norm.guardians,
    threshold: norm.threshold,
    requirePqApprovals: norm.requirePqApprovals,
    ...(norm.l1Verifier ? {
      l1Verifier: norm.l1Verifier,
      requireOnChainPqIntents: norm.requireOnChainPqIntents,
      requireOnChainPqApprovals: norm.requireOnChainPqApprovals,
    } : {}),
    guardianPqBindings: norm.guardianPqBindings,
    operator: norm.operator,
    gateway: {
      address: gatewayAddr,
      txHash: txHashes.gateway,
      explorerUrl: explorerUrl(chainIdNum, "address", gatewayAddr),
    },
    token: {
      address: tokenAddr,
      ...tokenMeta,
      explorerUrl: explorerUrl(chainIdNum, "address", tokenAddr),
    },
    trex: trexSuite
      ? {
          version: "4.1.6",
          claimTopics: trexSuite.claimTopics,
          ...trexSuite.addresses,
        }
      : null,
    pendingGovernanceActions,
    txHashes,
  };

  return { manifest, gateway, trexSuite };
}

/**
 * Read-only live verification of a deployed KeyflowerAgentGateway (+ T-REX token)
 * against a deployment manifest JSON.
 */
export async function verifyDeployment(provider, manifest, { artifactsDir = DEFAULT_ARTIFACTS_DIR } = {}) {
  if (!manifest || manifest.kind !== DEPLOYMENT_MANIFEST_KIND) {
    throw new Error(`invalid manifest kind (expected ${DEPLOYMENT_MANIFEST_KIND})`);
  }
  const checks = [];
  const rec = (name, ok, detail = "") => checks.push({ name, ok: Boolean(ok), detail });

  const net = await provider.getNetwork();
  const liveChainId = Number(net.chainId);
  rec("chainId matches manifest", liveChainId === Number(manifest.chainId), `live=${liveChainId} manifest=${manifest.chainId}`);

  const gwAddr = ethers.getAddress(manifest.gateway.address);
  const gwCode = await provider.getCode(gwAddr);
  rec("gateway bytecode deployed", gwCode && gwCode !== "0x", `${(gwCode.length - 2) / 2} bytes`);
  if (!gwCode || gwCode === "0x") {
    return { ok: false, chainId: liveChainId, checks };
  }

  const gwArtifact = JSON.parse(readFileSync(resolve(artifactsDir, "KeyflowerAgentGateway.json"), "utf8"));
  const gateway = new ethers.Contract(gwAddr, gwArtifact.abi, provider);

  const liveGov = await gateway.governance();
  rec("gateway governance matches", liveGov.toLowerCase() === manifest.governance.toLowerCase(), liveGov);

  const liveThreshold = Number(await gateway.approvalThreshold());
  rec("approval threshold matches", liveThreshold === Number(manifest.threshold), `${liveThreshold}`);

  const liveGuardianCount = Number(await gateway.guardianCount());
  rec("guardian count matches", liveGuardianCount === manifest.guardians.length, `${liveGuardianCount}`);

  const livePaused = await gateway.gatewayPaused();
  rec("gateway not paused", livePaused === false, `paused=${livePaused}`);

  for (const g of manifest.guardians) {
    const isG = await gateway.isGuardian(g);
    rec(`guardian registered (${g})`, isG === true, String(isG));
  }

  const pending = new Set((manifest.pendingGovernanceActions ?? []).map((a) => a.fn));

  if (!pending.has("setRequirePqApprovals")) {
    const liveReqPq = await gateway.requirePqApprovals();
    rec("requirePqApprovals matches", liveReqPq === Boolean(manifest.requirePqApprovals), String(liveReqPq));
  }

  if (!pending.has("setGuardianPqIdentity")) {
    for (const b of manifest.guardianPqBindings ?? []) {
      const liveFp = (await gateway.guardianPqFingerprint(b.guardian)).toLowerCase();
      const revoked = await gateway.pqRevoked(liveFp);
      rec(
        `guardian PQ fingerprint bound (${b.guardian})`,
        liveFp === b.pqFingerprint.toLowerCase() && !revoked,
        `fp=${liveFp} revoked=${revoked}`,
      );
    }
  }

  const tokenAddr = ethers.getAddress(manifest.token.address);
  const tokCode = await provider.getCode(tokenAddr);
  rec("token bytecode deployed", tokCode && tokCode !== "0x", `${(tokCode.length - 2) / 2} bytes`);

  if (!pending.has("setTokenAllowed")) {
    const allowed = await gateway.tokenAllowed(tokenAddr);
    rec("token allow-listed on gateway", allowed === true, String(allowed));
  }

  if (manifest.operator && !pending.has("setOperator")) {
    const op = await gateway.getOperator(manifest.operator.address);
    const okOp = op.active === true
      && op.pqFingerprint.toLowerCase() === manifest.operator.pqFingerprint.toLowerCase()
      && Number(op.scopes) === Number(manifest.operator.scopes)
      && Number(op.expiresAt) === Number(manifest.operator.expiresAt)
      && Number(op.windowSeconds) === Number(manifest.operator.windowSeconds)
      && Number(op.maxCallsPerWindow) === Number(manifest.operator.maxCallsPerWindow)
      && op.maxAmountPerWindow.toString() === String(manifest.operator.maxAmountPerWindow);
    rec("operator configured on gateway", okOp, `active=${op.active} fp=${op.pqFingerprint} scopes=${op.scopes}`);
    if (manifest.operator.pqKeyHashTail && !pending.has("setOperatorPqKeyTail")) {
      const liveTail = (await gateway.operatorPqKeyTail(manifest.operator.address)).toLowerCase();
      rec("operator L1 PQ key hash tail matches", liveTail === manifest.operator.pqKeyHashTail.toLowerCase(), liveTail);
    }
  }

  if (manifest.l1Verifier && !pending.has("setMlDsaVerifier")) {
    const liveVerifier = (await gateway.mlDsaVerifier()).toLowerCase();
    rec("Avalanche L1 ML-DSA-87 precompile verifier matches", liveVerifier === manifest.l1Verifier.toLowerCase(), liveVerifier);
  }
  if (manifest.l1Verifier && !pending.has("setOnChainPqPolicy")) {
    const liveReqIntents = await gateway.requireOnChainPqIntents();
    const liveReqApprovals = await gateway.requireOnChainPqApprovals();
    rec(
      "Avalanche L1 on-chain PQ policy matches",
      liveReqIntents === Boolean(manifest.requireOnChainPqIntents)
        && liveReqApprovals === Boolean(manifest.requireOnChainPqApprovals),
      `intents=${liveReqIntents} approvals=${liveReqApprovals}`,
    );
  }
  if (!pending.has("setGuardianPqKeyTail")) {
    for (const b of manifest.guardianPqBindings ?? []) {
      if (!b.pqKeyHashTail) continue;
      const liveTail = (await gateway.guardianPqKeyTail(b.guardian)).toLowerCase();
      rec(`guardian L1 PQ key hash tail matches (${b.guardian})`, liveTail === b.pqKeyHashTail.toLowerCase(), liveTail);
    }
  }

  if (tokCode && tokCode !== "0x") {
    const { trex } = loadTrexArtifacts();
    const token = new ethers.Contract(tokenAddr, trex.contracts.Token.abi, provider);
    const isAgent = await token.isAgent(gwAddr);
    rec("gateway holds ERC-3643 agent role on token", isAgent === true, String(isAgent));

    if (manifest.trex) {
      const liveIr = await token.identityRegistry();
      const liveMc = await token.compliance();
      const liveVersion = await token.version();
      rec("T-REX token identityRegistry matches", liveIr.toLowerCase() === manifest.trex.identityRegistry.toLowerCase(), liveIr);
      rec("T-REX token compliance matches", liveMc.toLowerCase() === manifest.trex.compliance.toLowerCase(), liveMc);
      rec("T-REX token version readable", typeof liveVersion === "string" && liveVersion.length > 0, liveVersion);

      const ir = new ethers.Contract(liveIr, trex.contracts.IdentityRegistry.abi, provider);
      const tokIsIrAgent = await ir.isAgent(tokenAddr);
      rec("T-REX token is IdentityRegistry agent (enables recoveryAddress)", tokIsIrAgent === true, String(tokIsIrAgent));

      if (manifest.trex.trustedIssuersRegistry && manifest.trex.claimIssuer) {
        const tir = new ethers.Contract(manifest.trex.trustedIssuersRegistry, trex.contracts.TrustedIssuersRegistry.abi, provider);
        const trusted = await tir.isTrustedIssuer(manifest.trex.claimIssuer);
        rec("ONCHAINID ClaimIssuer registered as trusted issuer", trusted === true, String(trusted));
      }
    }
  }

  return { ok: checks.every((c) => c.ok), chainId: liveChainId, checks };
}

function writeAtomicJson(outPath, obj) {
  const target = resolve(outPath);
  mkdirSync(dirname(target), { recursive: true });
  const tmp = `${target}.tmp.${process.pid}`;
  writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, { mode: 0o644 });
  renameSync(tmp, target);
}

// ---------------------------------------------------------------- CLI
function usage() {
  console.error([
    "usage:",
    "  Deploy / dry-run:",
    "    [DEPLOYER_KEY=0x…] node scripts/deploy-fuji.mjs [--dry-run] [--rpc URL]",
    "      (--deploy-trex [--name STR] [--symbol STR] [--decimals N] [--unpause] | --token 0x… [--bind-token-agent])",
    "      --governance 0x… --guardians 0x…,0x… --threshold N",
    "      [--guardian-pq 0x…=<fp>,0x…=<fp>] [--require-pq-approvals]",
    "      [--operator 0x… --operator-pq <fp> [--scopes all|containment|…] [--window-seconds N] [--max-calls N] [--max-amount N] [--expires-at UNIX]]",
    "      [--out deployment.json]",
    "",
    "  Verify live deployment (read-only):",
    "    node scripts/deploy-fuji.mjs --verify --rpc URL --manifest deployment.json",
  ].join("\n"));
}

async function cli() {
  const args = process.argv.slice(2);
  if (args.includes("-h") || args.includes("--help") || args.length === 0) {
    usage();
    process.exit(args.length === 0 ? 2 : 0);
  }
  const has = (k) => args.includes(`--${k}`);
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

  if (has("verify")) {
    const rpc = opt("rpc") ?? FUJI_DEFAULT_RPC;
    const manifestPath = opt("manifest");
    if (!manifestPath) {
      console.error("--verify requires --manifest <file>");
      process.exit(2);
    }
    const manifest = JSON.parse(readFileSync(resolve(manifestPath), "utf8"));
    const provider = new ethers.JsonRpcProvider(rpc);
    const res = await verifyDeployment(provider, manifest);
    for (const c of res.checks) {
      console.log(`  ${c.ok ? "✓" : "✗"} ${c.name}${c.detail ? ` (${c.detail})` : ""}`);
    }
    console.log(res.ok ? `verified ${res.checks.length}/${res.checks.length} checks on chainId ${res.chainId}` : "VERIFICATION FAILED");
    process.exit(res.ok ? 0 : 1);
  }

  const guardiansRaw = opt("guardians");
  const governance = opt("governance");
  const threshold = opt("threshold");
  if (!guardiansRaw || !governance || !threshold) {
    usage();
    process.exit(2);
  }

  const guardianPqBindings = [];
  const gPqRaw = opt("guardian-pq");
  if (gPqRaw) {
    for (const entry of gPqRaw.split(",").map((s) => s.trim()).filter(Boolean)) {
      const eq = entry.indexOf("=");
      if (eq <= 0) {
        console.error(`invalid --guardian-pq entry "${entry}" (expected 0xAddr=<fingerprint>)`);
        process.exit(2);
      }
      guardianPqBindings.push({
        guardian: entry.slice(0, eq).trim(),
        pqFingerprint: entry.slice(eq + 1).trim(),
      });
    }
  }

  const opAddr = opt("operator");
  let operator = null;
  if (opAddr) {
    const opPq = opt("operator-pq");
    if (!opPq) {
      console.error("--operator requires --operator-pq <fingerprint>");
      process.exit(2);
    }
    operator = {
      address: opAddr,
      pqFingerprint: opPq,
      scopes: opt("scopes") ?? "all",
      windowSeconds: Number(opt("window-seconds") ?? 86400),
      maxCallsPerWindow: Number(opt("max-calls") ?? 50),
      maxAmountPerWindow: opt("max-amount") ?? "1000000000000",
      expiresAt: Number(opt("expires-at") ?? 0),
    };
  }

  const config = {
    governance,
    guardians: guardiansRaw.split(",").map((s) => s.trim()).filter(Boolean),
    threshold: Number(threshold),
    deployTrex: has("deploy-trex"),
    tokenAddress: opt("token") ?? null,
    bindTokenAgent: has("bind-token-agent") || has("deploy-trex"),
    tokenName: opt("name"),
    tokenSymbol: opt("symbol"),
    tokenDecimals: opt("decimals") !== undefined ? Number(opt("decimals")) : undefined,
    unpauseToken: has("unpause"),
    supplyLimit: opt("supply-limit"),
    guardianPqBindings,
    requirePqApprovals: has("require-pq-approvals"),
    operator,
  };

  const rpc = opt("rpc");
  const outPath = opt("out");

  if (has("dry-run")) {
    let chainId = Number(opt("chain-id") ?? FUJI_CHAIN_ID);
    if (rpc) {
      const provider = new ethers.JsonRpcProvider(rpc);
      chainId = Number((await provider.getNetwork()).chainId);
    }
    const deployerAddr = process.env.DEPLOYER_KEY ? new ethers.Wallet(process.env.DEPLOYER_KEY).address : null;
    const plan = buildDeploymentPlan(config, { chainId, deployer: deployerAddr });
    console.log(JSON.stringify(plan, null, 2));
    return;
  }

  if (!process.env.DEPLOYER_KEY) {
    console.error("DEPLOYER_KEY environment variable is required (or pass --dry-run)");
    process.exit(2);
  }
  const provider = new ethers.JsonRpcProvider(rpc ?? FUJI_DEFAULT_RPC);
  const deployer = new ethers.Wallet(process.env.DEPLOYER_KEY, provider);
  const { manifest } = await deployPilotStack(deployer, config, { log: (m) => console.error(m) });
  if (outPath) {
    writeAtomicJson(outPath, manifest);
    console.error(`wrote deployment manifest to ${resolve(outPath)}`);
  }
  console.log(JSON.stringify(manifest, null, 2));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  cli().catch((e) => {
    console.error(e.shortMessage ?? e.message);
    process.exit(1);
  });
}
