// KEYflower — deny-by-default MCP authorization policy keyed by verified
// ML-DSA-87 identity fingerprint (MILESTONES.md M5).
//
// Core boundary:
//   ML-DSA-87 proves *which* agent signed a message (authentication), NOT *what*
//   tools, resources, or prompts that agent may invoke (authorization).
//   This module enforces a fail-closed, deny-by-default scope map AFTER
//   cryptographic verification/decryption and BEFORE execution in the MCP host.
//
// Honesty:
//   - This is an application-layer JSON-RPC authorization gate, NOT an OS sandbox
//     or login/SSO/RBAC server. Combine with OS/container isolation for untrusted
//     tool processes.
//   - The underlying ratchet (ratchet.mjs) is an unaudited implementation of a
//     known pattern, and stock Node 24 has no FIPS 140-3 validated module.
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithms.

import { readFileSync, statSync } from "node:fs";
import { writeAtomic } from "../src/fs.mjs";

export const POLICY_VERSION = 1;
export const POLICY_DENIED_CODE = -32003; // JSON-RPC 2.0 server error range (-32000..-32099)
export const MCP_HANDSHAKE_METHODS = Object.freeze([
  "initialize",
  "notifications/initialized",
  "ping",
]);

const HEX_FINGERPRINT_RE = /^[0-9a-f]{32}$/;
const RESOURCE_URI_METHODS = new Set([
  "resources/read",
  "resources/subscribe",
  "resources/unsubscribe",
]);

export function normalizeFingerprint(fp) {
  if (typeof fp !== "string") return null;
  const compact = fp.replace(/\s+/g, "").toLowerCase();
  if (!HEX_FINGERPRINT_RE.test(compact)) return null;
  return compact;
}

export function formatFingerprint(fp) {
  const norm = normalizeFingerprint(fp);
  if (!norm) return null;
  return norm.match(/.{1,4}/g).join(" ");
}

function compilePattern(pattern, label) {
  if (typeof pattern !== "string" || !pattern.length) {
    throw new TypeError(`${label} pattern must be a non-empty string`);
  }
  if (!pattern.includes("*")) {
    return (value) => value === pattern;
  }
  const escaped = pattern
    .split("*")
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  const re = new RegExp(`^${escaped}$`);
  return (value) => re.test(value);
}

function compilePatternList(list, label) {
  if (list == null) return [];
  if (!Array.isArray(list)) {
    throw new TypeError(`${label} must be an array of strings`);
  }
  return list.map((item) => compilePattern(item, label));
}

function matchesAny(matchers, value) {
  for (const fn of matchers) {
    if (fn(value)) return true;
  }
  return false;
}

// Reject URI path-traversal tricks (raw or percent-encoded `..`, null bytes,
// backslashes) so a pattern like `file:///workspace/public/*` cannot be bypassed
// by `file:///workspace/public/../secrets/key` or `%2e%2e`.
function hasUnsafeUriTraversal(uri) {
  if (typeof uri !== "string" || !uri.length) return true;
  if (uri.includes("\0") || uri.includes("\\")) return true;
  let decoded = uri;
  try {
    // Decode up to two rounds to catch double-encoding (%252e%252e).
    for (let i = 0; i < 2; i++) {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    }
  } catch {
    return true; // malformed percent-encoding fails closed
  }
  if (decoded.includes("\0") || decoded.includes("\\")) return true;
  // Inspect path segments after scheme://authority (or scheme:)
  const schemeIdx = decoded.indexOf("://");
  const pathPart = schemeIdx !== -1
    ? decoded.slice(schemeIdx + 3)
    : decoded.slice(decoded.indexOf(":") + 1);
  const withoutQuery = pathPart.split(/[?#]/, 1)[0];
  const segments = withoutQuery.split("/");
  return segments.some((seg) => seg === ".." || seg === ".");
}

function validatePeerRule(rawKey, rule) {
  const normFp = normalizeFingerprint(rawKey);
  if (!normFp) {
    throw new Error(`invalid peer identity fingerprint in policy: "${rawKey}" (expected 32 hex chars)`);
  }
  if (!rule || typeof rule !== "object" || Array.isArray(rule)) {
    throw new TypeError(`policy rule for peer ${rawKey} must be a plain object`);
  }
  if (rule.label != null && typeof rule.label !== "string") {
    throw new TypeError(`policy peer.label for ${rawKey} must be a string`);
  }
  if (rule.allowBatch != null && typeof rule.allowBatch !== "boolean") {
    throw new TypeError(`policy peer.allowBatch for ${rawKey} must be a boolean`);
  }
  if (rule.allowResponses != null && typeof rule.allowResponses !== "boolean") {
    throw new TypeError(`policy peer.allowResponses for ${rawKey} must be a boolean`);
  }
  return {
    fingerprint: normFp,
    formattedFingerprint: formatFingerprint(normFp),
    label: rule.label ?? null,
    allowBatch: rule.allowBatch === true,
    allowResponses: rule.allowResponses !== false,
    methods: compilePatternList(rule.methods, `peers[${rawKey}].methods`),
    denyMethods: compilePatternList(rule.denyMethods, `peers[${rawKey}].denyMethods`),
    tools: compilePatternList(rule.tools, `peers[${rawKey}].tools`),
    denyTools: compilePatternList(rule.denyTools, `peers[${rawKey}].denyTools`),
    resources: compilePatternList(rule.resources, `peers[${rawKey}].resources`),
    denyResources: compilePatternList(rule.denyResources, `peers[${rawKey}].denyResources`),
    prompts: compilePatternList(rule.prompts, `peers[${rawKey}].prompts`),
    denyPrompts: compilePatternList(rule.denyPrompts, `peers[${rawKey}].denyPrompts`),
  };
}

export function createMcpPolicy(doc) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    throw new TypeError("MCP policy document must be a JSON object");
  }
  if (doc.v !== undefined && doc.v !== POLICY_VERSION) {
    throw new Error(`unsupported MCP policy version: ${doc.v} (expected ${POLICY_VERSION})`);
  }
  const defaultAction = doc.default ?? "deny";
  if (defaultAction !== "deny") {
    throw new Error(`MCP policy default must be "deny" (got "${defaultAction}"); fail-closed deny-by-default is required`);
  }
  if (doc.peers != null && (typeof doc.peers !== "object" || Array.isArray(doc.peers))) {
    throw new TypeError("MCP policy peers must be an object mapping identity fingerprints to scope rules");
  }

  const peerMap = new Map();
  for (const [rawKey, rawRule] of Object.entries(doc.peers || {})) {
    const compiled = validatePeerRule(rawKey, rawRule);
    if (peerMap.has(compiled.fingerprint)) {
      throw new Error(`duplicate peer identity fingerprint in policy: ${compiled.formattedFingerprint}`);
    }
    peerMap.set(compiled.fingerprint, compiled);
  }

  const evaluateSingle = (peerRule, rpc) => {
    const peer = peerRule.formattedFingerprint;
    const label = peerRule.label;

    if (!rpc || typeof rpc !== "object" || Array.isArray(rpc)) {
      return { allowed: false, peer, label, method: null, target: null, reason: "invalid JSON-RPC message object" };
    }

    // JSON-RPC response (no method field, carries result or error)
    if (rpc.method === undefined) {
      const isResponse = Object.prototype.hasOwnProperty.call(rpc, "result")
        || Object.prototype.hasOwnProperty.call(rpc, "error");
      if (!isResponse) {
        return { allowed: false, peer, label, method: null, target: null, reason: "JSON-RPC message has neither method nor result/error" };
      }
      if (!peerRule.allowResponses) {
        return { allowed: false, peer, label, method: null, target: null, reason: "JSON-RPC responses are not permitted for this peer" };
      }
      return { allowed: true, peer, label, method: null, target: null, kind: "response" };
    }

    if (typeof rpc.method !== "string" || !rpc.method.length) {
      return { allowed: false, peer, label, method: null, target: null, reason: "JSON-RPC method must be a non-empty string" };
    }

    const method = rpc.method;
    const params = (rpc.params && typeof rpc.params === "object" && !Array.isArray(rpc.params))
      ? rpc.params
      : {};

    if (matchesAny(peerRule.denyMethods, method)) {
      return { allowed: false, peer, label, method, target: null, reason: `method "${method}" is explicitly denied` };
    }
    if (!matchesAny(peerRule.methods, method)) {
      return { allowed: false, peer, label, method, target: null, reason: `method "${method}" is not in peer allowlist` };
    }

    if (method === "tools/call") {
      const toolName = params.name;
      if (typeof toolName !== "string" || !toolName.length) {
        return { allowed: false, peer, label, method, target: null, reason: "tools/call is missing a valid params.name" };
      }
      if (matchesAny(peerRule.denyTools, toolName)) {
        return { allowed: false, peer, label, method, target: toolName, reason: `tool "${toolName}" is explicitly denied` };
      }
      if (!matchesAny(peerRule.tools, toolName)) {
        return { allowed: false, peer, label, method, target: toolName, reason: `tool "${toolName}" is not in peer allowlist` };
      }
      return { allowed: true, peer, label, method, target: toolName, kind: "tool" };
    }

    if (RESOURCE_URI_METHODS.has(method)) {
      const uri = params.uri;
      if (typeof uri !== "string" || !uri.length) {
        return { allowed: false, peer, label, method, target: null, reason: `${method} is missing a valid params.uri` };
      }
      if (hasUnsafeUriTraversal(uri)) {
        return { allowed: false, peer, label, method, target: uri, reason: `resource URI "${uri}" failed path-traversal safety check` };
      }
      if (matchesAny(peerRule.denyResources, uri)) {
        return { allowed: false, peer, label, method, target: uri, reason: `resource "${uri}" is explicitly denied` };
      }
      if (!matchesAny(peerRule.resources, uri)) {
        return { allowed: false, peer, label, method, target: uri, reason: `resource "${uri}" is not in peer allowlist` };
      }
      return { allowed: true, peer, label, method, target: uri, kind: "resource" };
    }

    if (method === "prompts/get") {
      const promptName = params.name;
      if (typeof promptName !== "string" || !promptName.length) {
        return { allowed: false, peer, label, method, target: null, reason: "prompts/get is missing a valid params.name" };
      }
      if (matchesAny(peerRule.denyPrompts, promptName)) {
        return { allowed: false, peer, label, method, target: promptName, reason: `prompt "${promptName}" is explicitly denied` };
      }
      if (!matchesAny(peerRule.prompts, promptName)) {
        return { allowed: false, peer, label, method, target: promptName, reason: `prompt "${promptName}" is not in peer allowlist` };
      }
      return { allowed: true, peer, label, method, target: promptName, kind: "prompt" };
    }

    return { allowed: true, peer, label, method, target: null, kind: "method" };
  };

  return {
    version: POLICY_VERSION,
    defaultAction: "deny",

    hasPeer(fp) {
      const norm = normalizeFingerprint(fp);
      return norm ? peerMap.has(norm) : false;
    },

    peers() {
      return [...peerMap.values()].map((p) => ({
        fingerprint: p.formattedFingerprint,
        label: p.label,
      }));
    },

    authorize(peerFingerprint, lineOrObj) {
      const normFp = normalizeFingerprint(peerFingerprint);
      if (!normFp) {
        return {
          allowed: false,
          peer: peerFingerprint ?? null,
          label: null,
          method: null,
          target: null,
          reason: "missing or invalid verified peer identity fingerprint",
        };
      }
      const peerRule = peerMap.get(normFp);
      if (!peerRule) {
        return {
          allowed: false,
          peer: formatFingerprint(normFp),
          label: null,
          method: null,
          target: null,
          reason: "peer identity fingerprint is not authorized in policy",
        };
      }

      let parsed;
      if (typeof lineOrObj === "string") {
        try {
          parsed = JSON.parse(lineOrObj);
        } catch {
          return {
            allowed: false,
            peer: peerRule.formattedFingerprint,
            label: peerRule.label,
            method: null,
            target: null,
            reason: "JSON-RPC payload could not be parsed for policy evaluation",
          };
        }
      } else {
        parsed = lineOrObj;
      }

      if (Array.isArray(parsed)) {
        if (!peerRule.allowBatch) {
          return {
            allowed: false,
            peer: peerRule.formattedFingerprint,
            label: peerRule.label,
            method: "batch",
            target: null,
            reason: "JSON-RPC batch arrays are denied by default",
          };
        }
        if (parsed.length === 0) {
          return {
            allowed: false,
            peer: peerRule.formattedFingerprint,
            label: peerRule.label,
            method: "batch",
            target: null,
            reason: "empty JSON-RPC batch array",
          };
        }
        for (let i = 0; i < parsed.length; i++) {
          const itemDecision = evaluateSingle(peerRule, parsed[i]);
          if (!itemDecision.allowed) {
            return {
              ...itemDecision,
              batchIndex: i,
              reason: `batch[${i}]: ${itemDecision.reason}`,
            };
          }
        }
        return {
          allowed: true,
          peer: peerRule.formattedFingerprint,
          label: peerRule.label,
          method: "batch",
          target: null,
          kind: "batch",
          count: parsed.length,
        };
      }

      return evaluateSingle(peerRule, parsed);
    },
  };
}

export function readPolicyDocument(filePath) {
  if (typeof filePath !== "string" || !filePath.trim()) {
    throw new TypeError("readPolicyDocument requires a policy file path");
  }
  let raw;
  try {
    raw = readFileSync(filePath, "utf8");
  } catch (err) {
    throw new Error(`cannot read MCP policy file at ${filePath}: ${err?.message || String(err)}`);
  }
  let doc;
  try {
    doc = JSON.parse(raw);
  } catch (err) {
    throw new Error(`invalid JSON in MCP policy file ${filePath}: ${err?.message || String(err)}`);
  }
  createMcpPolicy(doc); // validate fail-closed schema before returning
  return {
    v: POLICY_VERSION,
    default: "deny",
    peers: { ...(doc.peers || {}) },
  };
}

export function writePolicyDocument(filePath, doc, { mode = 0o600 } = {}) {
  if (typeof filePath !== "string" || !filePath.trim()) {
    throw new TypeError("writePolicyDocument requires a policy file path");
  }
  createMcpPolicy(doc); // never persist an invalid or non-deny policy
  const normalized = {
    v: POLICY_VERSION,
    default: "deny",
    peers: { ...(doc.peers || {}) },
  };
  writeAtomic(filePath, JSON.stringify(normalized, null, 2) + "\n", mode);
  return normalized;
}

export function upsertPolicyPeer(doc, fingerprint, rule) {
  const norm = normalizeFingerprint(fingerprint);
  if (!norm) {
    throw new Error(`invalid peer identity fingerprint: "${fingerprint}" (expected 32 hex chars)`);
  }
  const formatted = formatFingerprint(norm);
  const base = doc
    ? { v: doc.v ?? POLICY_VERSION, default: doc.default ?? "deny", peers: { ...(doc.peers || {}) } }
    : { v: POLICY_VERSION, default: "deny", peers: {} };
  const nextPeers = {};
  for (const [k, v] of Object.entries(base.peers)) {
    if (normalizeFingerprint(k) === norm) continue;
    nextPeers[k] = v;
  }
  nextPeers[formatted] = rule;
  const nextDoc = { v: POLICY_VERSION, default: "deny", peers: nextPeers };
  createMcpPolicy(nextDoc);
  return { doc: nextDoc, fingerprint: formatted };
}

export function revokePolicyPeer(doc, fingerprint) {
  const norm = normalizeFingerprint(fingerprint);
  if (!norm) {
    throw new Error(`invalid peer identity fingerprint: "${fingerprint}" (expected 32 hex chars)`);
  }
  const formatted = formatFingerprint(norm);
  const base = doc
    ? { v: doc.v ?? POLICY_VERSION, default: doc.default ?? "deny", peers: { ...(doc.peers || {}) } }
    : { v: POLICY_VERSION, default: "deny", peers: {} };
  const nextPeers = {};
  let revoked = false;
  for (const [k, v] of Object.entries(base.peers)) {
    if (normalizeFingerprint(k) === norm) {
      revoked = true;
      continue;
    }
    nextPeers[k] = v;
  }
  const nextDoc = { v: POLICY_VERSION, default: "deny", peers: nextPeers };
  createMcpPolicy(nextDoc);
  return { doc: nextDoc, revoked, fingerprint: formatted };
}

export function prunePolicyPeers(doc, allowedFingerprints) {
  const allowed = new Set();
  for (const fp of allowedFingerprints || []) {
    const norm = normalizeFingerprint(fp);
    if (norm) allowed.add(norm);
  }
  const base = doc
    ? { v: doc.v ?? POLICY_VERSION, default: doc.default ?? "deny", peers: { ...(doc.peers || {}) } }
    : { v: POLICY_VERSION, default: "deny", peers: {} };
  const nextPeers = {};
  const removed = [];
  for (const [k, v] of Object.entries(base.peers)) {
    const norm = normalizeFingerprint(k);
    if (!norm || !allowed.has(norm)) {
      removed.push(norm ? formatFingerprint(norm) : k);
      continue;
    }
    nextPeers[k] = v;
  }
  const nextDoc = { v: POLICY_VERSION, default: "deny", peers: nextPeers };
  createMcpPolicy(nextDoc);
  return { doc: nextDoc, removed };
}

export function loadPolicyFile(filePath) {
  return createMcpPolicy(readPolicyDocument(filePath));
}

// Fail-closed live policy wrapper: reloads from disk whenever the policy file
// changes atomically (checked by ino/mtimeMs/size). Used by `kf mcp serve` /
// `kf mcp connect` so `kf garden retire` revokes an already-running tunnel on
// its very next JSON-RPC message without requiring a process restart.
export function loadLivePolicyFile(filePath) {
  let compiled = loadPolicyFile(filePath);
  const readSig = () => {
    const st = statSync(filePath);
    return `${st.ino}:${st.size}:${st.mtimeMs}`;
  };
  let lastSig = readSig();
  let loadError = null;

  const refresh = () => {
    try {
      const sig = readSig();
      if (sig === lastSig && !loadError) return;
      compiled = loadPolicyFile(filePath);
      lastSig = sig;
      loadError = null;
    } catch (err) {
      compiled = null;
      loadError = err?.message || String(err);
    }
  };

  return {
    version: POLICY_VERSION,
    defaultAction: "deny",
    filePath,
    reload() {
      lastSig = null;
      refresh();
      if (loadError) throw new Error(loadError);
      return this;
    },
    hasPeer(fp) {
      refresh();
      return compiled ? compiled.hasPeer(fp) : false;
    },
    peers() {
      refresh();
      return compiled ? compiled.peers() : [];
    },
    authorize(peerFingerprint, lineOrObj) {
      refresh();
      if (!compiled) {
        return {
          allowed: false,
          peer: formatFingerprint(peerFingerprint) ?? peerFingerprint ?? null,
          label: null,
          method: null,
          target: null,
          reason: `MCP policy reload failed (fail-closed): ${loadError || "policy unavailable"}`,
        };
      }
      return compiled.authorize(peerFingerprint, lineOrObj);
    },
  };
}

// Build a standard JSON-RPC 2.0 error response for a denied request (returns
// `null` for notifications, which carry no `id`, and for replies: answering a
// refused reply with another reply makes two ends answer each other forever).
export function buildPolicyDeniedResponse(lineOrObj, decision) {
  let parsed = lineOrObj;
  if (typeof lineOrObj === "string") {
    try { parsed = JSON.parse(lineOrObj); } catch { return null; }
  }
  if (!parsed || typeof parsed !== "object") return null;

  const isReply = (m) => m.method === undefined && ("result" in m || "error" in m);
  const makeError = (id) => ({
    jsonrpc: "2.0",
    id,
    error: {
      code: POLICY_DENIED_CODE,
      message: `Policy denied: ${decision?.reason || "unauthorized"}`,
      data: {
        code: "KF_POLICY_DENIED",
        peer: decision?.peer ?? null,
        method: decision?.method ?? null,
        target: decision?.target ?? null,
        reason: decision?.reason || "unauthorized",
      },
    },
  });

  if (Array.isArray(parsed)) {
    const replies = [];
    for (const item of parsed) {
      if (item && typeof item === "object" && item.id !== undefined && item.id !== null && !isReply(item)) {
        replies.push(makeError(item.id));
      }
    }
    return replies.length > 0 ? replies : null;
  }

  if (parsed.id === undefined || parsed.id === null || isReply(parsed)) return null;
  return makeError(parsed.id);
}
