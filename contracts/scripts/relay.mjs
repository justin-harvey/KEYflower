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
// Library:  relayBundle(bundle, { operatorSigner, sender, gateway, chainId, expectFingerprint, isRevoked })
// CLI:      OPERATOR_KEY=0x… [RELAYER_KEY=0x…] node scripts/relay.mjs \
//             --rpc https://api.avax-test.network/ext/bc/C/rpc --gateway 0x… \
//             --expect "<kf fingerprint>" --outbox ~/.keyflower/erc3643-outbox [--watch]

import { readFileSync, readdirSync, renameSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import { verifyAgentIntent, intentTypedData, encodeSubmitCalldata } from "../../agent/erc3643.mjs";
import { BUNDLE_KIND } from "../../agent/erc3643-mcp.mjs";

export async function relayBundle(bundle, { operatorSigner, sender, gateway, chainId, expectFingerprint, isRevoked = null, now = Date.now() }) {
  if (!bundle || bundle.kind !== BUNDLE_KIND) throw new Error("not a KEYflower ERC-3643 intent bundle");
  if (!expectFingerprint) throw new Error("refusing to relay without a pinned operator fingerprint");
  const operator = (await operatorSigner.getAddress()).toLowerCase();
  const v = verifyAgentIntent(bundle.doc, {
    expectFingerprint, expectChainId: chainId, expectGateway: gateway, expectOperator: operator,
    requireUnexpired: true, isRevoked, now,
  });
  if (v.digest !== bundle.intentId || v.pqAttestation !== bundle.pqAttestation) {
    throw new Error("bundle header does not match its signed document");
  }
  const td = intentTypedData(v.intent, v.pqAttestation); // rebuilt, never taken from the bundle
  const sig = await operatorSigner.signTypedData(td.domain, td.types, td.message);
  if (ethers.recoverAddress(v.digest, sig).toLowerCase() !== operator) throw new Error("EVM signer produced a signature for a different digest");
  const tx = await sender.sendTransaction({ to: v.intent.gateway, data: encodeSubmitCalldata(v.intent, v.pqAttestation, sig) });
  const receipt = await tx.wait();
  return { verified: v, sig, txHash: tx.hash, receipt };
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
  const opt = (k) => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : undefined; };
  const rpc = opt("rpc"), gateway = opt("gateway"), expect = opt("expect"), outbox = resolve(opt("outbox") ?? ".");
  if (!rpc || !gateway || !expect || !process.env.OPERATOR_KEY) {
    console.error("usage: OPERATOR_KEY=0x… [RELAYER_KEY=0x…] node scripts/relay.mjs --rpc URL --gateway 0x… --expect FPR --outbox DIR [--watch]");
    process.exit(2);
  }
  const provider = new ethers.JsonRpcProvider(rpc);
  const { chainId } = await provider.getNetwork();
  const operatorSigner = new ethers.Wallet(process.env.OPERATOR_KEY, provider);
  const sender = process.env.RELAYER_KEY ? new ethers.Wallet(process.env.RELAYER_KEY, provider) : operatorSigner;
  for (const d of ["sent", "rejected"]) mkdirSync(join(outbox, d), { recursive: true });
  const pass = async () => {
    for (const f of readdirSync(outbox).filter((n) => n.endsWith(".intent.json")).sort()) {
      const p = join(outbox, f);
      try {
        const r = await relayBundle(JSON.parse(readFileSync(p, "utf8")), { operatorSigner, sender, gateway, chainId, expectFingerprint: expect });
        renameSync(p, join(outbox, "sent", f));
        writeFileSync(join(outbox, "sent", `${f}.tx`), `${r.txHash}\n`);
        console.log(`sent ${f} → ${r.txHash}`);
      } catch (e) {
        renameSync(p, join(outbox, "rejected", f));
        writeFileSync(join(outbox, "rejected", `${f}.why`), `${e.shortMessage ?? e.message}\n`);
        console.error(`rejected ${f}: ${e.shortMessage ?? e.message}`);
      }
    }
  };
  await pass();
  if (args.includes("--watch")) setInterval(pass, 3000);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) cli();
