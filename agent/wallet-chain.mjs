// KEYflower — read-only view of KeyflowerSpendModule over JSON-RPC (Agent Wallet M3).
//
// The wallet desk (agent/wallet-mcp.mjs) uses this to check, before it signs
// anything, that the on-chain session still binds THIS desk's ML-DSA-87
// fingerprint and THIS policy (policyHash), to take the agent's next nonce from
// the chain, and to report real remaining budgets and proposal status in
// `wallet_status`. Only eth_call / eth_getBlockByNumber / eth_chainId: it never
// sends a transaction and holds no EVM key.
//
// Transport: an EIP-1193 `request({ method, params })` function (an in-process
// provider in tests) or an HTTP(S) JSON-RPC URL (global fetch).
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithm.

import {
  ZERO_ADDRESS,
  addrWord,
  functionSelector,
  normalizeAddress,
  normalizeHexBytes,
  assertBytes32,
} from "./intent-core.mjs";
import { encodePreviewSpendCalldata, normalizeSpendFields } from "./wallet.mjs";

export const PROPOSAL_STATUS = Object.freeze(["None", "Pending", "Approved", "Rejected", "Executed"]);
const RPC_TIMEOUT_MS = 15_000;

const SEL = Object.freeze({
  getSession: functionSelector("getSession(address,address)"),
  getBudget: functionSelector("getBudget(address,address,address)"),
  getAccountCap: functionSelector("getAccountCap(address,address)"),
  getProposal: functionSelector("getProposal(address,bytes32)"),
  paused: functionSelector("paused(address)"),
  pqRevoked: functionSelector("pqRevoked(bytes16,address)"),
  accountGeneration: functionSelector("accountGeneration(address)"),
  isInitialized: functionSelector("isInitialized(address)"),
});

function words(hex, want, label) {
  const clean = String(hex ?? "").replace(/^0x/, "");
  if (!/^[0-9a-f]*$/i.test(clean) || clean.length < want * 64) {
    throw new Error(`${label}: short or malformed eth_call result (module not deployed at this address?)`);
  }
  return Array.from({ length: want }, (_, i) => clean.slice(i * 64, (i + 1) * 64).toLowerCase());
}
const asUint = (w) => BigInt(`0x${w}`).toString();
const asAddr = (w) => `0x${w.slice(24)}`;
const asBool = (w) => BigInt(`0x${w}`) !== 0n;
const asBytes32 = (w) => `0x${w}`;
const asBytes16 = (w) => `0x${w.slice(0, 32)}`;

// HTTP JSON-RPC transport with a timeout; errors carry the node's message.
export function httpJsonRpc(url, { timeoutMs = RPC_TIMEOUT_MS, fetchImpl = globalThis.fetch } = {}) {
  if (typeof url !== "string" || !/^https?:\/\//.test(url)) throw new Error(`--rpc must be an http(s) URL (got "${url}")`);
  if (typeof fetchImpl !== "function") throw new Error("this Node has no global fetch");
  let id = 0;
  return async ({ method, params = [] }) => {
    const res = await fetchImpl(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) throw new Error(`RPC ${method}: HTTP ${res.status}`);
    const body = await res.json();
    if (body.error) throw new Error(`RPC ${method}: ${body.error.message ?? JSON.stringify(body.error)}`);
    return body.result;
  };
}

export function createSpendModuleReader({ module, request = null, url = null } = {}) {
  const mod = normalizeAddress(module, "module");
  if (mod === ZERO_ADDRESS) throw new Error("module must be a non-zero address");
  const rpc = request ?? (url ? httpJsonRpc(url) : null);
  if (typeof rpc !== "function") throw new Error("spend module reader needs an EIP-1193 request function or an RPC url");
  const call = (data) => rpc({ method: "eth_call", params: [{ to: mod, data }, "latest"] });

  return {
    module: mod,

    async chainId() {
      return BigInt(await rpc({ method: "eth_chainId", params: [] })).toString();
    },

    // Seconds, from the latest block: the clock the module's checks run on.
    async blockTimestamp() {
      const b = await rpc({ method: "eth_getBlockByNumber", params: ["latest", false] });
      return BigInt(b.timestamp).toString();
    },

    async session(account, agent) {
      const raw = await call(`0x${SEL.getSession}${addrWord(normalizeAddress(account, "account"))}${addrWord(normalizeAddress(agent, "agent"))}`);
      const w = words(raw, 8, "getSession");
      // M7 modules append gasAllowance (word 9); pre-M7 deployments return 8 words.
      const w9 = String(raw).replace(/^0x/, "").length >= 9 * 64 ? words(raw, 9, "getSession")[8] : null;
      return {
        serial: asUint(w[0]),
        generation: asUint(w[1]),
        expiresAt: asUint(w[2]),
        maxIntentTtl: asUint(w[3]),
        nonce: asUint(w[4]),
        active: asBool(w[5]),
        pqFingerprint: asBytes16(w[6]),
        policyHash: asBytes32(w[7]),
        gasAllowance: w9 === null ? null : asUint(w9),
      };
    },

    async budget(account, agent, asset) {
      const w = words(await call(`0x${SEL.getBudget}${addrWord(normalizeAddress(account, "account"))}${addrWord(normalizeAddress(agent, "agent"))}${addrWord(normalizeAddress(asset, "asset"))}`), 4, "getBudget");
      return { perTx: asUint(w[0]), perWindow: asUint(w[1]), windowSeconds: asUint(w[2]), spentThisWindow: asUint(w[3]) };
    },

    // The cap all agents of the account share for an asset, or null: none is set, or
    // the module was deployed before caps existed (the call reverts there). Any
    // other failure throws, so a broken RPC never reads as "no cap".
    async accountCap(account, asset) {
      let raw;
      try { raw = await call(`0x${SEL.getAccountCap}${addrWord(normalizeAddress(account, "account"))}${addrWord(normalizeAddress(asset, "asset"))}`); }
      catch (e) { if (/revert/i.test(e?.message ?? "")) return null; throw e; }
      if (raw === "0x") return null;
      const w = words(raw, 3, "getAccountCap");
      const cap = { perWindow: asUint(w[0]), windowSeconds: asUint(w[1]), spentThisWindow: asUint(w[2]) };
      return cap.windowSeconds === "0" ? null : cap;
    },

    async proposal(account, intentId) {
      const w = words(await call(`0x${SEL.getProposal}${addrWord(normalizeAddress(account, "account"))}${assertBytes32(intentId, "intentId").slice(2)}`), 10, "getProposal");
      const status = Number(BigInt(`0x${w[0]}`));
      return {
        status: PROPOSAL_STATUS[status] ?? `Unknown(${status})`,
        action: Number(BigInt(`0x${w[1]}`)),
        deadline: asUint(w[2]),
        serial: asUint(w[3]),
        agent: asAddr(w[4]),
        asset: asAddr(w[5]),
        to: asAddr(w[6]),
        amount: asUint(w[7]),
        dataHash: asBytes32(w[8]),
        violations: asUint(w[9]),
      };
    },

    async paused(account) {
      return asBool(words(await call(`0x${SEL.paused}${addrWord(normalizeAddress(account, "account"))}`), 1, "paused")[0]);
    },

    async pqRevoked(pqFingerprint16, account) {
      const fp = normalizeHexBytes(pqFingerprint16, "pqFingerprint", { exactLen: 16 });
      return asBool(words(await call(`0x${SEL.pqRevoked}${fp.padEnd(64, "0")}${addrWord(normalizeAddress(account, "account"))}`), 1, "pqRevoked")[0]);
    },

    async isInitialized(account) {
      return asBool(words(await call(`0x${SEL.isInitialized}${addrWord(normalizeAddress(account, "account"))}`), 1, "isInitialized")[0]);
    },

    // The module's verdict bitmask for an intent at the latest block (bit i = SPEND_VIOLATIONS[i]).
    async previewSpend(fields, pqAttestation) {
      const it = normalizeSpendFields(fields);
      if (it.module !== mod) throw new Error(`intent is for module ${it.module}, reader is bound to ${mod}`);
      return BigInt(`0x${words(await call(encodePreviewSpendCalldata(it, pqAttestation)), 1, "previewSpend")[0]}`);
    },
  };
}

// Exposed for tests: the selector words the reader sends.
export const READER_SELECTORS = SEL;
