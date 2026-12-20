// In-process Avalanche L1 Subnet-EVM custom ML-DSA-87 precompile simulator.
//
// Registers the exact IMlDsa87Verifier precompile ABI at the canonical
// Avalanche L1 custom precompile address (0x0300000000000000000000000000000000000087)
// inside a local Ganache EVM, backed by REAL FIPS 204 ML-DSA-87 + SHA-384
// verification from KEYflower's src/suite.mjs (Node 24 / OpenSSL 3.5).
//
// Matches contracts/avalanche-l1/precompile/mldsa87/contract.go byte-for-byte:
//   - verify(bytes,bytes,bytes)          -> 0xde8f50a1 -> (bool)
//   - verifyKeyflower(bytes,bytes,bytes) -> 0x57a2a098 -> (bool,bytes16,bytes32)
//   - keyflowerDigest(bytes)             -> 0x4b71b037 -> (bool,bytes16,bytes32)
//   - Gas schedule: 25,000 + 50/word (verify/verifyKeyflower), 3,000 (keyflowerDigest)
//   - Max message size: 65,536 bytes

import ganache from "ganache";
import { ethers } from "ethers";
import { suite as getSuite, CURRENT, verifyWire, digest as suiteDigest } from "../../src/suite.mjs";
import {
  L1_PQ_VERIFIER_ADDRESS,
  L1_PQ_RAW_PUBKEY_BYTES,
  L1_PQ_SPKI_BYTES,
  L1_PQ_SIG_BYTES,
  L1_PQ_SPKI_PREFIX_HEX,
} from "../../agent/erc3643.mjs";

export const VERIFY_BASE_GAS = 25_000n;
export const VERIFY_PER_WORD_GAS = 50n;
export const DIGEST_GAS = 3_000n;
export const MAX_MESSAGE_BYTES = 65_536;

const SPKI_PREFIX_BUF = Buffer.from(L1_PQ_SPKI_PREFIX_HEX, "hex");
const ABI_CODER = ethers.AbiCoder.defaultAbiCoder();

export const SELECTOR_VERIFY = "de8f50a1";
export const SELECTOR_VERIFY_KEYFLOWER = "57a2a098";
export const SELECTOR_KEYFLOWER_DIGEST = "4b71b037";

const ZERO_B16 = `0x${"00".repeat(16)}`;
const ZERO_B32 = `0x${"00".repeat(32)}`;

function evmError(name) {
  const err = new Error(name);
  err.error = name;
  err.errorType = "EvmError";
  return err;
}

function verifyGasCost(msgLen) {
  const words = BigInt(Math.ceil(msgLen / 32));
  return VERIFY_BASE_GAS + words * VERIFY_PER_WORD_GAS;
}

function toSpkiBuffer(pubBuf) {
  if (pubBuf.length === L1_PQ_RAW_PUBKEY_BYTES) {
    return Buffer.concat([SPKI_PREFIX_BUF, pubBuf]);
  }
  if (pubBuf.length === L1_PQ_SPKI_BYTES && pubBuf.subarray(0, 22).equals(SPKI_PREFIX_BUF)) {
    return pubBuf;
  }
  return null;
}

function isCanonicalSpki(buf) {
  return buf.length === L1_PQ_SPKI_BYTES && buf.subarray(0, 22).equals(SPKI_PREFIX_BUF);
}

function computeKeyflowerDigest(spkiBuf) {
  if (!isCanonicalSpki(spkiBuf)) return { valid: false, fp: ZERO_B16, tail: ZERO_B32 };
  const s = getSuite(CURRENT);
  const full = suiteDigest(s, spkiBuf);
  return {
    valid: true,
    fp: `0x${full.subarray(0, 16).toString("hex")}`,
    tail: `0x${full.subarray(16, 48).toString("hex")}`,
  };
}

function verifyMlDsa87(spkiBuf, msgBuf, sigBuf) {
  if (!spkiBuf || sigBuf.length !== L1_PQ_SIG_BYTES) return false;
  const s = getSuite(CURRENT);
  return verifyWire(s, spkiBuf.toString("base64"), msgBuf, sigBuf.toString("base64"));
}

// Execute one IMlDsa87Verifier precompile call with exact Subnet-EVM ABI & gas semantics.
export function executeMlDsa87Precompile({ data, gasLimit }) {
  const input = Buffer.from(data);
  const limit = BigInt(gasLimit);
  if (input.length < 4) {
    return { returnValue: Buffer.alloc(0), executionGasUsed: limit, exceptionError: evmError("revert") };
  }
  const selector = input.subarray(0, 4).toString("hex");
  const argsBytes = input.subarray(4);

  if (selector === SELECTOR_VERIFY) {
    let pubHex, msgHex, sigHex;
    try {
      [pubHex, msgHex, sigHex] = ABI_CODER.decode(["bytes", "bytes", "bytes"], argsBytes);
    } catch {
      return { returnValue: Buffer.alloc(0), executionGasUsed: limit, exceptionError: evmError("revert") };
    }
    const pubBuf = Buffer.from(pubHex.slice(2), "hex");
    const msgBuf = Buffer.from(msgHex.slice(2), "hex");
    const sigBuf = Buffer.from(sigHex.slice(2), "hex");
    if (msgBuf.length > MAX_MESSAGE_BYTES) {
      return { returnValue: Buffer.alloc(0), executionGasUsed: limit, exceptionError: evmError("revert") };
    }
    const cost = verifyGasCost(msgBuf.length);
    if (limit < cost) {
      return { returnValue: Buffer.alloc(0), executionGasUsed: limit, exceptionError: evmError("out of gas") };
    }
    const spkiBuf = toSpkiBuffer(pubBuf);
    const ok = Boolean(spkiBuf) && verifyMlDsa87(spkiBuf, msgBuf, sigBuf);
    const ret = Buffer.from(ABI_CODER.encode(["bool"], [ok]).slice(2), "hex");
    return { executionGasUsed: cost, returnValue: ret };
  }

  if (selector === SELECTOR_VERIFY_KEYFLOWER) {
    let spkiHex, msgHex, sigHex;
    try {
      [spkiHex, msgHex, sigHex] = ABI_CODER.decode(["bytes", "bytes", "bytes"], argsBytes);
    } catch {
      return { returnValue: Buffer.alloc(0), executionGasUsed: limit, exceptionError: evmError("revert") };
    }
    const spkiBuf = Buffer.from(spkiHex.slice(2), "hex");
    const msgBuf = Buffer.from(msgHex.slice(2), "hex");
    const sigBuf = Buffer.from(sigHex.slice(2), "hex");
    if (msgBuf.length > MAX_MESSAGE_BYTES) {
      return { returnValue: Buffer.alloc(0), executionGasUsed: limit, exceptionError: evmError("revert") };
    }
    const cost = verifyGasCost(msgBuf.length);
    if (limit < cost) {
      return { returnValue: Buffer.alloc(0), executionGasUsed: limit, exceptionError: evmError("out of gas") };
    }
    const dig = computeKeyflowerDigest(spkiBuf);
    const ok = dig.valid && verifyMlDsa87(spkiBuf, msgBuf, sigBuf);
    const ret = Buffer.from(
      ABI_CODER.encode(["bool", "bytes16", "bytes32"], ok ? [true, dig.fp, dig.tail] : [false, ZERO_B16, ZERO_B32]).slice(2),
      "hex",
    );
    return { executionGasUsed: cost, returnValue: ret };
  }

  if (selector === SELECTOR_KEYFLOWER_DIGEST) {
    let spkiHex;
    try {
      [spkiHex] = ABI_CODER.decode(["bytes"], argsBytes);
    } catch {
      return { returnValue: Buffer.alloc(0), executionGasUsed: limit, exceptionError: evmError("revert") };
    }
    const spkiBuf = Buffer.from(spkiHex.slice(2), "hex");
    if (limit < DIGEST_GAS) {
      return { returnValue: Buffer.alloc(0), executionGasUsed: limit, exceptionError: evmError("out of gas") };
    }
    const dig = computeKeyflowerDigest(spkiBuf);
    const ret = Buffer.from(
      ABI_CODER.encode(["bool", "bytes16", "bytes32"], [dig.valid, dig.fp, dig.tail]).slice(2),
      "hex",
    );
    return { executionGasUsed: DIGEST_GAS, returnValue: ret };
  }

  return { returnValue: Buffer.alloc(0), executionGasUsed: limit, exceptionError: evmError("revert") };
}

// Active in-process custom precompile registry (ref-counted so every Ganache
// `vm.copy()` for `eth_call` / `eth_estimateGas` / `eth_sendTransaction` gets
// the precompile, and `disconnect()` restores `Map.prototype.set` cleanly).
const ACTIVE_PRECOMPILES = new Map();
let ORIG_MAP_SET = null;

function installPrecompileHook(addrHex, fn) {
  const prev = ACTIVE_PRECOMPILES.get(addrHex);
  if (prev) {
    prev.count += 1;
    prev.fn = fn;
  } else {
    ACTIVE_PRECOMPILES.set(addrHex, { fn, count: 1 });
  }
  if (!ORIG_MAP_SET) {
    ORIG_MAP_SET = Map.prototype.set;
    Map.prototype.set = function patchedMapSet(k, v) {
      const res = ORIG_MAP_SET.call(this, k, v);
      if (k === "0000000000000000000000000000000000000001" && typeof v === "function") {
        for (const [hex, entry] of ACTIVE_PRECOMPILES) {
          ORIG_MAP_SET.call(this, hex, entry.fn);
        }
      }
      return res;
    };
  }
}

function uninstallPrecompileHook(addrHex) {
  const entry = ACTIVE_PRECOMPILES.get(addrHex);
  if (entry) {
    entry.count -= 1;
    if (entry.count <= 0) ACTIVE_PRECOMPILES.delete(addrHex);
  }
  if (ACTIVE_PRECOMPILES.size === 0 && ORIG_MAP_SET) {
    Map.prototype.set = ORIG_MAP_SET;
    ORIG_MAP_SET = null;
  }
}

// Create an in-process Ganache EVM configured as a permissioned Avalanche L1
// with the real ML-DSA-87 precompile active at `verifierAddress`.
export async function createAvalancheL1Provider({
  chainId = 431130,
  verifierAddress = L1_PQ_VERIFIER_ADDRESS,
  totalAccounts = 12,
  defaultBalance = 1000,
  gasLimit = 15_000_000,
} = {}) {
  const addrHex = verifierAddress.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(addrHex)) {
    throw new Error(`invalid verifierAddress "${verifierAddress}"`);
  }
  installPrecompileHook(addrHex, executeMlDsa87Precompile);
  let ganacheProvider;
  try {
    ganacheProvider = ganache.provider({
      logging: { quiet: true },
      chain: { chainId, hardfork: "merge" },
      miner: { blockGasLimit: gasLimit },
      wallet: { totalAccounts, defaultBalance },
    });
  } catch (err) {
    uninstallPrecompileHook(addrHex);
    throw err;
  }
  const provider = new ethers.BrowserProvider(ganacheProvider, undefined, { cacheTimeout: -1 });
  let closed = false;
  return {
    provider,
    ganacheProvider,
    chainId: BigInt(chainId),
    verifierAddress: `0x${addrHex}`,
    async disconnect() {
      if (closed) return;
      closed = true;
      try {
        await ganacheProvider.disconnect();
      } finally {
        uninstallPrecompileHook(addrHex);
      }
    },
  };
}
