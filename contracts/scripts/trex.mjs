// Real Tokeny T-REX v4.1.6 (ERC-3643) + ONCHAINID v2.2.1 deployment & onboarding
// helpers for integration testing and Avalanche Fuji testnet pilots.
//
// Uses the upstream compiled artifacts shipped in devDependencies
// (`@tokenysolutions/t-rex` and `@onchain-id/solidity`); KEYflower core stays
// zero-dependency.

import { createRequire } from "node:module";
import { ethers } from "ethers";

const require = createRequire(import.meta.url);

export function loadTrexArtifacts() {
  const trex = require("@tokenysolutions/t-rex");
  const onchainid = require("@onchain-id/solidity");
  return { trex, onchainid };
}

export const KEY_PURPOSE = Object.freeze({
  MANAGEMENT: 1,
  ACTION: 2,
  CLAIM: 3,
  ENCRYPTION: 4,
});

export const KEY_TYPE = Object.freeze({
  ECDSA: 1,
  RSA: 2,
});

export const CLAIM_SCHEME = Object.freeze({
  ECDSA: 1,
});

export const DEFAULT_CLAIM_TOPIC = 1; // KYC

export function encodeAddressKey(addr) {
  return ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(["address"], [ethers.getAddress(addr)]));
}

async function deployContract(artifact, signer, ...args) {
  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, signer);
  const contract = await factory.deploy(...args);
  await contract.waitForDeployment();
  const tx = contract.deploymentTransaction();
  return { contract, address: await contract.getAddress(), txHash: tx?.hash ?? null };
}

async function sendTx(txPromise) {
  const tx = await txPromise;
  const receipt = await tx.wait();
  return { tx, receipt, hash: tx.hash };
}

/**
 * Deploy a full Tokeny T-REX v4.1.6 proxy suite + ONCHAINID infrastructure.
 *
 * The deployed token starts paused (standard T-REX `Token.init` semantics).
 * `token` is automatically registered as an agent on `identityRegistry` so
 * `recoveryAddress` works out of the box when called via `KeyflowerAgentGateway`.
 */
export async function deployTrexSuite(
  deployer,
  {
    name = "KEYflower Regulated T-Bill",
    symbol = "KFTB",
    decimals = 6,
    claimTopics = [DEFAULT_CLAIM_TOPIC],
    claimSigner = null,
    gateway = null,
    addDeployerAsTokenAgent = false,
    supplyLimit = null,
    allowedCountries = null,
    unpause = false,
    log = () => {},
  } = {},
) {
  const { trex, onchainid } = loadTrexArtifacts();
  const deployerAddr = await deployer.getAddress();
  const txHashes = {};

  // 1. T-REX logic implementations
  const ctrImpl = await deployContract(trex.contracts.ClaimTopicsRegistry, deployer);
  const tirImpl = await deployContract(trex.contracts.TrustedIssuersRegistry, deployer);
  const irsImpl = await deployContract(trex.contracts.IdentityRegistryStorage, deployer);
  const irImpl = await deployContract(trex.contracts.IdentityRegistry, deployer);
  const mcImpl = await deployContract(trex.contracts.ModularCompliance, deployer);
  const tokenImpl = await deployContract(trex.contracts.Token, deployer);
  log(`deployed T-REX v4.1.6 implementations (token impl ${tokenImpl.address})`);

  // 2. Implementation authority registered with v4.1.6
  const authority = await deployContract(
    trex.contracts.TREXImplementationAuthority,
    deployer,
    true,
    ethers.ZeroAddress,
    ethers.ZeroAddress,
  );
  txHashes.authority = authority.txHash;
  const addVer = await sendTx(
    authority.contract.addAndUseTREXVersion(
      { major: 4, minor: 1, patch: 6 },
      {
        tokenImplementation: tokenImpl.address,
        ctrImplementation: ctrImpl.address,
        irImplementation: irImpl.address,
        irsImplementation: irsImpl.address,
        tirImplementation: tirImpl.address,
        mcImplementation: mcImpl.address,
      },
    ),
  );
  txHashes.addAndUseTREXVersion = addVer.hash;

  // 3. T-REX proxies
  const ctrProxy = await deployContract(trex.contracts.ClaimTopicsRegistryProxy, deployer, authority.address);
  const tirProxy = await deployContract(trex.contracts.TrustedIssuersRegistryProxy, deployer, authority.address);
  const irsProxy = await deployContract(trex.contracts.IdentityRegistryStorageProxy, deployer, authority.address);
  const mcProxy = await deployContract(trex.contracts.ModularComplianceProxy, deployer, authority.address);
  const irProxy = await deployContract(
    trex.contracts.IdentityRegistryProxy,
    deployer,
    authority.address,
    tirProxy.address,
    ctrProxy.address,
    irsProxy.address,
  );

  // 4. ONCHAINID library + ImplementationAuthority + token ONCHAINID proxy
  const oidImpl = await deployContract(onchainid.contracts.Identity, deployer, deployerAddr, true);
  const oidAuth = await deployContract(onchainid.contracts.ImplementationAuthority, deployer, oidImpl.address);
  const tokenOidProxy = await deployContract(onchainid.contracts.IdentityProxy, deployer, oidAuth.address, deployerAddr);

  // 5. T-REX TokenProxy
  const tokenProxy = await deployContract(
    trex.contracts.TokenProxy,
    deployer,
    authority.address,
    irProxy.address,
    mcProxy.address,
    name,
    symbol,
    decimals,
    tokenOidProxy.address,
  );

  txHashes.claimTopicsRegistry = ctrProxy.txHash;
  txHashes.trustedIssuersRegistry = tirProxy.txHash;
  txHashes.identityRegistryStorage = irsProxy.txHash;
  txHashes.modularCompliance = mcProxy.txHash;
  txHashes.identityRegistry = irProxy.txHash;
  txHashes.identityAuthority = oidAuth.txHash;
  txHashes.tokenOnchainId = tokenOidProxy.txHash;
  txHashes.token = tokenProxy.txHash;

  // Bind implementation ABIs to proxy addresses
  const claimTopicsRegistry = new ethers.Contract(ctrProxy.address, trex.contracts.ClaimTopicsRegistry.abi, deployer);
  const trustedIssuersRegistry = new ethers.Contract(tirProxy.address, trex.contracts.TrustedIssuersRegistry.abi, deployer);
  const identityRegistryStorage = new ethers.Contract(irsProxy.address, trex.contracts.IdentityRegistryStorage.abi, deployer);
  const identityRegistry = new ethers.Contract(irProxy.address, trex.contracts.IdentityRegistry.abi, deployer);
  const compliance = new ethers.Contract(mcProxy.address, trex.contracts.ModularCompliance.abi, deployer);
  const token = new ethers.Contract(tokenProxy.address, trex.contracts.Token.abi, deployer);
  const tokenOnchainId = new ethers.Contract(tokenOidProxy.address, onchainid.contracts.Identity.abi, deployer);

  // 6. Wire registries and agent roles
  txHashes.bindIdentityRegistry = (await sendTx(identityRegistryStorage.bindIdentityRegistry(irProxy.address))).hash;
  txHashes.irAddDeployerAgent = (await sendTx(identityRegistry.addAgent(deployerAddr))).hash;
  // Token MUST be an agent on IdentityRegistry so `Token.recoveryAddress()` can
  // register the replacement wallet and delete the lost wallet.
  txHashes.irAddTokenAgent = (await sendTx(identityRegistry.addAgent(tokenProxy.address))).hash;

  // 7. Claim topics + ONCHAINID ClaimIssuer
  const topics = claimTopics.map((t) => BigInt(t));
  for (const topic of topics) {
    await sendTx(claimTopicsRegistry.addClaimTopic(topic));
  }
  const claimIssuerDeploy = await deployContract(onchainid.contracts.ClaimIssuer, deployer, deployerAddr);
  txHashes.claimIssuer = claimIssuerDeploy.txHash;
  const claimIssuer = claimIssuerDeploy.contract;
  const claimSignerAddr = claimSigner ? await claimSigner.getAddress() : deployerAddr;
  await sendTx(claimIssuer.addKey(encodeAddressKey(claimSignerAddr), KEY_PURPOSE.CLAIM, KEY_TYPE.ECDSA));
  if (topics.length > 0) {
    txHashes.addTrustedIssuer = (await sendTx(trustedIssuersRegistry.addTrustedIssuer(claimIssuerDeploy.address, topics))).hash;
  }

  // 8. Optional real T-REX compliance modules
  const modules = {};
  if (supplyLimit != null) {
    const mod = await deployContract(trex.contracts.SupplyLimitModule, deployer);
    await sendTx(mod.contract.initialize());
    await sendTx(compliance.addModule(mod.address));
    const callData = mod.contract.interface.encodeFunctionData("setSupplyLimit", [BigInt(supplyLimit)]);
    await sendTx(compliance.callModuleFunction(callData, mod.address));
    modules.supplyLimit = mod.contract;
    txHashes.supplyLimitModule = mod.txHash;
  }
  if (Array.isArray(allowedCountries) && allowedCountries.length > 0) {
    const mod = await deployContract(trex.contracts.CountryAllowModule, deployer);
    await sendTx(mod.contract.initialize());
    await sendTx(compliance.addModule(mod.address));
    const callData = mod.contract.interface.encodeFunctionData("batchAllowCountries", [allowedCountries]);
    await sendTx(compliance.callModuleFunction(callData, mod.address));
    modules.countryAllow = mod.contract;
    txHashes.countryAllowModule = mod.txHash;
  }

  // 9. Token agent binding
  if (unpause) {
    // Temporarily grant deployer agent only to unpause if requested, then revoke unless asked to keep.
    await sendTx(token.addAgent(deployerAddr));
    txHashes.unpause = (await sendTx(token.unpause())).hash;
    if (!addDeployerAsTokenAgent) {
      await sendTx(token.removeAgent(deployerAddr));
    }
  } else if (addDeployerAsTokenAgent) {
    txHashes.tokenAddDeployerAgent = (await sendTx(token.addAgent(deployerAddr))).hash;
  }

  if (gateway) {
    txHashes.tokenAddGatewayAgent = (await sendTx(token.addAgent(ethers.getAddress(gateway)))).hash;
  }

  const addresses = {
    authority: authority.address,
    claimTopicsRegistry: ctrProxy.address,
    trustedIssuersRegistry: tirProxy.address,
    identityRegistryStorage: irsProxy.address,
    identityRegistry: irProxy.address,
    compliance: mcProxy.address,
    token: tokenProxy.address,
    tokenOnchainId: tokenOidProxy.address,
    identityAuthority: oidAuth.address,
    claimIssuer: claimIssuerDeploy.address,
    ...(modules.supplyLimit ? { supplyLimitModule: await modules.supplyLimit.getAddress() } : {}),
    ...(modules.countryAllow ? { countryAllowModule: await modules.countryAllow.getAddress() } : {}),
  };

  log(`deployed T-REX token ${name} (${symbol}) at ${addresses.token}`);

  return {
    authority: authority.contract,
    claimTopicsRegistry,
    trustedIssuersRegistry,
    identityRegistryStorage,
    identityRegistry,
    compliance,
    token,
    tokenOnchainId,
    identityAuthority: oidAuth.contract,
    claimIssuer,
    modules,
    claimTopics: topics.map((t) => Number(t)),
    addresses,
    txHashes,
  };
}

/**
 * Deploy an investor ONCHAINID proxy pointing at `identityAuthority`.
 */
export async function deployOnchainIdentity(deployer, { identityAuthority, managementKey }) {
  const { onchainid } = loadTrexArtifacts();
  const proxy = await deployContract(
    onchainid.contracts.IdentityProxy,
    deployer,
    ethers.getAddress(identityAuthority),
    ethers.getAddress(managementKey),
  );
  const identity = new ethers.Contract(proxy.address, onchainid.contracts.Identity.abi, deployer);
  return { identity, address: proxy.address, txHash: proxy.txHash };
}

/**
 * Sign an ERC-735 claim with `claimSigner` and attach it to `identity`.
 */
export async function issueAndAddClaim({
  identity,
  identityManager,
  claimIssuer,
  claimSigner,
  topic = DEFAULT_CLAIM_TOPIC,
  data = "0x4b59432d5645524946494544", // "KYC-VERIFIED"
  uri = "",
}) {
  const identityAddr = typeof identity === "string" ? ethers.getAddress(identity) : await identity.getAddress();
  const issuerAddr = typeof claimIssuer === "string" ? ethers.getAddress(claimIssuer) : await claimIssuer.getAddress();
  const dataHash = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(["address", "uint256", "bytes"], [identityAddr, BigInt(topic), data]),
  );
  const signature = await claimSigner.signMessage(ethers.getBytes(dataHash));
  const idContract = typeof identity === "string"
    ? new ethers.Contract(identityAddr, loadTrexArtifacts().onchainid.contracts.Identity.abi, identityManager)
    : identity.connect(identityManager);
  const { receipt, hash } = await sendTx(
    idContract.addClaim(BigInt(topic), CLAIM_SCHEME.ECDSA, issuerAddr, signature, data, uri),
  );
  const claimId = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(["address", "uint256"], [issuerAddr, BigInt(topic)]),
  );
  return { claimId, signature, dataHash, txHash: hash, receipt };
}

/**
 * End-to-end investor onboarding on a real T-REX suite:
 *  1. Deploy ONCHAINID proxy with `wallet` as initial management key
 *  2. Issue & add valid ERC-735 KYC claim(s) signed by `claimSigner`
 *  3. Register `(wallet, onchainId, country)` in `IdentityRegistry`
 *  4. Confirm `identityRegistry.isVerified(wallet) === true`
 */
export async function onboardInvestor({
  deployer,
  identityAuthority,
  identityRegistry,
  claimIssuer,
  claimSigner,
  wallet,
  walletSigner,
  country = 840, // ISO 3166-1 numeric: US
  topics = [DEFAULT_CLAIM_TOPIC],
  claimData = "0x4b59432d5645524946494544",
}) {
  const walletAddr = ethers.getAddress(wallet ?? await walletSigner.getAddress());
  const oidAuthAddr = typeof identityAuthority === "string" ? identityAuthority : await identityAuthority.getAddress();
  const { identity, address: onchainId } = await deployOnchainIdentity(deployer, {
    identityAuthority: oidAuthAddr,
    managementKey: walletAddr,
  });
  const claims = [];
  for (const topic of topics) {
    claims.push(await issueAndAddClaim({
      identity,
      identityManager: walletSigner,
      claimIssuer,
      claimSigner,
      topic,
      data: claimData,
    }));
  }
  const regTx = await sendTx(identityRegistry.connect(deployer).registerIdentity(walletAddr, onchainId, country));
  const verified = await identityRegistry.isVerified(walletAddr);
  if (!verified) {
    throw new Error(`investor ${walletAddr} failed IdentityRegistry.isVerified after onboarding`);
  }
  return { wallet: walletAddr, onchainId, identity, country, claims, registerTxHash: regTx.hash, verified };
}
