// KEYflower — ERC-3643 "intent desk": a stdio MCP server that lets AI agents
// request permissioned-token actions without ever holding an EVM key or the
// token's agent role.
//
//   agent (LLM) ──MCP──► kf mcp serve --policy …  (ML-KEM-1024 double ratchet,
//                        ML-DSA-87-pinned peer, deny-by-default tool allowlist)
//                ──stdio──► kf erc3643 serve      (this module: preflight, nonce,
//                                                  ML-DSA-87-signed intent bundle)
//                ──outbox──► EVM signer/relayer   (KMS/HSM/hardware wallet; verifies
//                                                  the PQ doc BEFORE signing EIP-712)
//                ──tx──► KeyflowerAgentGateway ──agent role──► ERC-3643 token
//
// One MCP tool per action (erc3643_freeze_address, erc3643_forced_transfer, …),
// so KEYflower's existing deny-by-default MCP policy (tunnel/mcp-policy.mjs)
// decides which verified agent may request which action — e.g. a monitoring
// agent may only call erc3643_freeze_*; only a collateral agent may propose
// erc3643_forced_transfer, and that still waits for human guardians on-chain.
//
// Every tool requires a `reason`, and evidence can be attached by digest or by
// content (stored next to the bundle, bound by its digest in the signed doc).
//
// Zero runtime dependencies; no node:crypto, no algorithm names.

import { readFileSync, mkdirSync, existsSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { writeAtomic } from "../src/fs.mjs";
import { identityFingerprint } from "../keyflower.mjs";
import {
  ACTIONS, ZERO_ADDRESS, actionByName, normalizeAddress, normalizeIntentFields, signAgentIntent,
  verifyAgentIntent, preflight, evidenceDigest, fingerprintToBytes16, identityPqKeyDigest, INTENT_TYPEHASH, MAX_REASON_LEN,
} from "./erc3643.mjs";

export const DESK_SERVER_NAME = "keyflower-erc3643";
export const DESK_STATE_KIND = "keyflower/erc3643-desk-state/v1";
export const BUNDLE_KIND = "keyflower/erc3643-bundle/v1";
export const DEFAULT_TTL_SEC = 300;
export const MAX_TTL_SEC = 86_400;
const MCP_PROTOCOL_VERSION = "2025-06-18";
const MAX_EVIDENCE_CONTENT = 64 * 1024;

const TIER_TEXT = {
  containment: "executes immediately on-chain if within the operator's scope and budget",
  release: "becomes an on-chain proposal; guardians must approve before it executes",
  value: "becomes an on-chain proposal; needs the guardian threshold AND a time delay (cannot be made immediate)",
};

function toolSchema(action) {
  const props = {
    token: { type: "string", description: "ERC-3643 token address (must be allow-listed on the gateway)" },
    reason: { type: "string", maxLength: MAX_REASON_LEN, description: "Why this action is needed. Signed and committed on-chain by hash. Required." },
    evidence: {
      type: "array",
      maxItems: 16,
      description: "Supporting evidence, by {label, digest} (suite digest hex) or {label, content} (the desk stores the content and signs its digest).",
      items: { type: "object", properties: { label: { type: "string" }, digest: { type: "string" }, content: { type: "string" } }, required: ["label"] },
    },
    nonce: { type: "string", description: "Override the desk's next nonce (decimal). Normally omitted." },
    ttlSeconds: { type: "integer", minimum: 30, maximum: MAX_TTL_SEC, description: "How long the signed intent stays submittable." },
  };
  const required = ["token", "reason"];
  const add = (k, desc) => { props[k] = { type: "string", description: desc }; required.push(k); };
  if (action.shape.from) add("from", action.name === "RECOVER" ? "Lost wallet address" : "Holder address");
  if (action.shape.to) add("to", action.name === "RECOVER" ? "New wallet address" : "Recipient address");
  if (action.shape.amount) add("amount", "Token amount in base units (decimal string)");
  if (action.shape.onchainId) add("onchainId", "Investor ONCHAINID contract address");
  return { type: "object", properties: props, required, additionalProperties: false };
}

export function deskTools() {
  const tools = ACTIONS.map((a) => ({
    name: a.tool,
    description: `Request ERC-3643 ${a.call} via the KEYflower Agent Gateway. Tier: ${a.tier} — ${TIER_TEXT[a.tier]}.`,
    inputSchema: toolSchema(a),
  }));
  tools.push({
    name: "erc3643_desk_info",
    description: "Show this desk's chain, gateway, operator, post-quantum fingerprint, next nonce, local policy and action tiers.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  });
  tools.push({
    name: "erc3643_verify_intent",
    description: "Verify a KEYflower ERC-3643 intent document (ML-DSA-87 signature, chain, gateway) and return its on-chain commitment.",
    inputSchema: {
      type: "object",
      properties: { doc: { type: "object" }, expectFingerprint: { type: "string" } },
      required: ["doc"],
      additionalProperties: false,
    },
  });
  return tools;
}

// ---------------------------------------------------------------------------
// the desk (transport-independent; serveStdio wraps it as MCP)
// ---------------------------------------------------------------------------

export function createIntentDesk({
  flower,
  chainId,
  gateway,
  operator,
  statePath,
  outbox,
  localPolicy = {},
  ttlSec = DEFAULT_TTL_SEC,
  l1Auth = false,
  isRevoked = null,
  now = () => Date.now(),
} = {}) {
  if (!flower) throw new Error("intent desk needs the operator's flower");
  if (typeof statePath !== "string" || typeof outbox !== "string") throw new Error("intent desk needs statePath and outbox");
  if (!Number.isInteger(ttlSec) || ttlSec < 30 || ttlSec > MAX_TTL_SEC) throw new Error(`ttl must be 30..${MAX_TTL_SEC} seconds`);
  // Validates chainId/gateway/operator once, with a harmless probe intent.
  const base = normalizeIntentFields({ chainId, gateway, token: gateway, action: "PAUSE", nonce: 0, deadline: 0, operator });
  const fp = identityFingerprint(flower);
  mkdirSync(outbox, { recursive: true });

  function loadState() {
    if (!existsSync(statePath)) return { v: 1, kind: DESK_STATE_KIND, chainId: base.chainId, gateway: base.gateway, operator: base.operator, nextNonce: "0" };
    const st = JSON.parse(readFileSync(statePath, "utf8"));
    if (st.kind !== DESK_STATE_KIND) throw new Error(`${statePath} is not an intent desk state file`);
    if (st.chainId !== base.chainId || st.gateway !== base.gateway || st.operator !== base.operator) {
      throw new Error(`${statePath} belongs to chain ${st.chainId} / gateway ${st.gateway} / operator ${st.operator}; refusing to reuse its nonces`);
    }
    return st;
  }

  const keyDigest = flower.identity?.pub ? identityPqKeyDigest(flower.identity.pub, { suiteId: flower.suite }) : null;

  const info = () => ({
    chainId: base.chainId,
    gateway: base.gateway,
    operator: base.operator,
    pqFingerprint: fp,
    pqFingerprintBytes16: fingerprintToBytes16(fp),
    pqKeyHashTail: keyDigest?.pqKeyHashTail ?? null,
    l1Auth: Boolean(l1Auth),
    intentTypehash: INTENT_TYPEHASH,
    nextNonce: loadState().nextNonce,
    localPolicy,
    actions: ACTIONS.map((a) => ({ name: a.name, tool: a.tool, tier: a.tier, call: a.call })),
  });

  function prepare(actionRef, args = {}) {
    const action = actionByName(actionRef);
    if (typeof isRevoked === "function" && isRevoked(fp)) throw new Error(`this desk's own identity ${fp} is revoked; refusing to sign`);
    if (typeof args.reason !== "string" || args.reason.trim().length === 0) throw new Error("every agent action needs a reason");
    const ttl = args.ttlSeconds === undefined ? ttlSec : args.ttlSeconds;
    if (!Number.isInteger(ttl) || ttl < 30 || ttl > MAX_TTL_SEC) throw new Error(`ttlSeconds must be 30..${MAX_TTL_SEC}`);

    const contents = [];
    const evidence = (args.evidence ?? []).map((e, i) => {
      if (!e || typeof e !== "object") throw new Error(`evidence[${i}] must be an object`);
      if (typeof e.content === "string") {
        if (e.digest !== undefined) throw new Error(`evidence[${i}]: give digest or content, not both`);
        if (Buffer.byteLength(e.content, "utf8") > MAX_EVIDENCE_CONTENT) throw new Error(`evidence[${i}].content exceeds ${MAX_EVIDENCE_CONTENT} bytes`);
        const digest = evidenceDigest(e.content, { suiteId: flower.suite });
        contents.push({ label: e.label, digest, content: e.content });
        return { label: e.label, digest };
      }
      return { label: e.label, digest: e.digest };
    });

    const state = loadState();
    const nonce = args.nonce !== undefined ? String(args.nonce) : state.nextNonce;
    const fields = {
      chainId: base.chainId, gateway: base.gateway, operator: base.operator, token: args.token, action: action.name,
      from: args.from ?? ZERO_ADDRESS, to: args.to ?? ZERO_ADDRESS, amount: args.amount ?? "0", onchainId: args.onchainId ?? ZERO_ADDRESS,
      nonce, deadline: Math.floor(now() / 1000) + ttl,
    };
    preflight(fields, localPolicy, { reason: args.reason });
    const wantL1 = args.l1Auth ?? l1Auth;
    const signed = signAgentIntent(flower, fields, { reason: args.reason, evidence, now: now(), l1Auth: Boolean(wantL1) });

    const bundle = {
      kind: BUNDLE_KIND,
      intentId: signed.digest,
      pqAttestation: signed.pqAttestation,
      pqFingerprint: signed.fingerprint,
      tier: action.tier,
      doc: signed.doc,
      typedData: signed.typedData,
      ...(signed.l1Auth ? { l1Auth: signed.l1Auth } : {}),
      evidenceContent: contents,
    };
    const name = `${signed.doc.nonce.padStart(8, "0")}-${action.name.toLowerCase()}-${signed.digest.slice(2, 10)}.intent.json`;
    const path = join(outbox, name);
    writeAtomic(path, `${JSON.stringify(bundle, null, 2)}\n`, 0o644); // public: no secrets inside
    if (args.nonce === undefined || BigInt(nonce) >= BigInt(state.nextNonce)) {
      writeAtomic(statePath, `${JSON.stringify({ ...state, nextNonce: (BigInt(nonce) + 1n).toString() }, null, 2)}\n`, 0o600);
    }
    return { ...bundle, bundlePath: path, next: TIER_TEXT[action.tier] };
  }

  function verify(doc, { expectFingerprint } = {}) {
    const v = verifyAgentIntent(doc, { expectFingerprint, expectChainId: base.chainId, expectGateway: base.gateway, isRevoked });
    return { valid: true, action: v.intent.action, tier: v.action.tier, intent: v.intent, fingerprint: v.fingerprint, reason: v.reason, evidence: v.evidence, pqAttestation: v.pqAttestation, intentId: v.digest };
  }

  function callTool(name, args = {}) {
    if (name === "erc3643_desk_info") return info();
    if (name === "erc3643_verify_intent") return verify(args.doc, { expectFingerprint: args.expectFingerprint });
    const action = ACTIONS.find((a) => a.tool === name);
    if (!action) throw new Error(`unknown tool "${name}"`);
    const allowed = new Set(Object.keys(toolSchema(action).properties));
    for (const k of Object.keys(args)) if (!allowed.has(k)) throw new Error(`${name} does not take "${k}"`);
    for (const k of ["from", "to", "onchainId", "token"]) if (args[k] !== undefined) normalizeAddress(args[k], k);
    return prepare(action.name, args);
  }

  return { info, prepare, verify, callTool, fingerprint: fp };
}

// ---------------------------------------------------------------------------
// MCP over stdio (newline-delimited JSON-RPC 2.0)
// ---------------------------------------------------------------------------

export function handleRpc(desk, msg, { version = "0" } = {}) {
  if (!msg || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return msg && msg.id !== undefined ? { jsonrpc: "2.0", id: msg.id, error: { code: -32600, message: "invalid request" } } : null;
  }
  if (msg.id === undefined) return null; // notifications need no reply
  const reply = (result) => ({ jsonrpc: "2.0", id: msg.id, result });
  switch (msg.method) {
    case "initialize":
      return reply({
        protocolVersion: typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: DESK_SERVER_NAME, version },
        instructions: "Each tool asks the KEYflower Agent Gateway for one ERC-3643 action. Always give a specific reason and evidence. Containment acts immediately; release and value actions wait for human guardians.",
      });
    case "ping":
      return reply({});
    case "tools/list":
      return reply({ tools: deskTools() });
    case "tools/call": {
      const name = msg.params?.name;
      try {
        const out = desk.callTool(name, msg.params?.arguments ?? {});
        return reply({ content: [{ type: "text", text: JSON.stringify(out, null, 2) }], structuredContent: out, isError: false });
      } catch (e) {
        return reply({ content: [{ type: "text", text: `refused: ${e?.message ?? e}` }], isError: true });
      }
    }
    default:
      return { jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: `method not found: ${msg.method}` } };
  }
}

export function serveStdio(desk, { input = process.stdin, output = process.stdout, version = "0" } = {}) {
  const rl = createInterface({ input, crlfDelay: Infinity });
  rl.on("line", (raw) => {
    const line = raw.trim();
    if (!line) return;
    let msg;
    try { msg = JSON.parse(line); } catch {
      output.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } })}\n`);
      return;
    }
    const res = handleRpc(desk, msg, { version });
    if (res) output.write(`${JSON.stringify(res)}\n`);
  });
  return new Promise((resolveDone) => rl.on("close", resolveDone));
}
