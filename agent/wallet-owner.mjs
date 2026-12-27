// KEYflower — Agent Wallet owner side (Agent Wallet M4): review the agent's
// over-limit spends and approve or deny them with the owner's own ML-DSA-87
// identity, over the same KEYflower tunnel the agent uses.
//
//   owner (kf wallet review -f owner.flower --expect <agent desk>)
//     ──MCP──► kf mcp connect … ══ ML-KEM-1024 ratchet, ML-DSA-87-pinned peers,
//                                  tool policy: this peer gets wallet_approvals
//                                  + wallet_decide only ══► kf mcp serve
//     ──stdio──► kf wallet serve --owner <owner fingerprint>   (agent/wallet-mcp.mjs)
//     ──outbox/decisions──► decision relayer (contracts/scripts/wallet-relay.mjs)
//     ──decideProposalBySig(…, pqApprovalAttestation) + executeApproved──► module
//
// What the owner checks before signing (`verifyApprovalRequest`): the request is
// the agent's own `keyflower/agent-spend/v1` document, signed by the PINNED agent
// desk identity, its bundle header matches it, and it has not expired. Only
// then does `signOwnerDecision` sign APPROVE / DENY over that exact intent id.
// The owner's key never leaves the owner's machine; the desk and the relayer
// only verify.
//
// Zero runtime dependencies; no node:crypto, no algorithm names.

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { normalizeFingerprint } from "../identity.mjs";
import { identityFingerprint } from "../keyflower.mjs";
import { verifySpendIntent, signSpendApproval, SPEND_DECISIONS, NATIVE_ASSET } from "./wallet.mjs";
import { MCP_PROTOCOL_VERSION } from "./mcp-stdio.mjs";
import { SPEND_BUNDLE_KIND } from "./wallet-mcp.mjs";

export const DEFAULT_DECISION_TTL_SEC = 600;

// Accepts a spend bundle, or one entry of wallet_approvals (`{ request: bundle }`).
export function verifyApprovalRequest(input, { expectAgentFingerprint, isRevoked = null, now = Date.now() } = {}) {
  if (!expectAgentFingerprint) throw new Error("pin the agent desk's identity (--expect) before reviewing its requests");
  const bundle = input && input.kind === SPEND_BUNDLE_KIND ? input : input?.request;
  if (!bundle || bundle.kind !== SPEND_BUNDLE_KIND) throw new Error("not an Agent Wallet spend request (keyflower/agent-spend-bundle/v1)");
  const v = verifySpendIntent(bundle.doc, { expectFingerprint: expectAgentFingerprint, isRevoked, requireUnexpired: true, now });
  if (bundle.intentId !== v.digest || bundle.pqAttestation !== v.pqAttestation) {
    throw new Error("spend request header does not match its signed document");
  }
  return v;
}

// A short human summary of a verified request.
export function describeRequest(v) {
  const it = v.intent;
  const asset = it.asset === NATIVE_ASSET ? "native" : it.asset;
  const what = it.action === "CALL" ? `CALL ${it.to} selector ${it.selector} value ${it.amount}` : `${it.action} ${it.amount} ${asset} → ${it.to}`;
  return { intentId: v.digest, what, reason: v.reason, evidence: v.evidence, nonce: it.nonce, deadline: it.deadline, signer: v.fingerprint };
}

export function signOwnerDecision({
  flower,
  request,
  decision,
  expectAgentFingerprint,
  reason,
  ttlSec = DEFAULT_DECISION_TTL_SEC,
  isRevoked = null,
  now = Date.now(),
}) {
  if (!SPEND_DECISIONS.includes(decision)) throw new Error(`decision must be one of ${SPEND_DECISIONS.join(", ")}`);
  if (!Number.isInteger(ttlSec) || ttlSec < 30) throw new Error("decision ttl must be an integer >= 30 seconds");
  const v = verifyApprovalRequest(request, { expectAgentFingerprint, isRevoked, now });
  const ownerFp = identityFingerprint(flower);
  if (!ownerFp) throw new Error("the owner's flower has no ML-DSA-87 identity (run kf migrate)");
  if (normalizeFingerprint(ownerFp) === normalizeFingerprint(v.fingerprint)) {
    throw new Error("the owner's identity is the agent desk's: an agent must never approve its own spends");
  }
  const it = v.intent;
  const nowSec = BigInt(Math.floor(now / 1000));
  const cap = BigInt(it.deadline);
  const deadline = nowSec + BigInt(ttlSec) < cap ? nowSec + BigInt(ttlSec) : cap; // pointless past the spend's own deadline
  const signed = signSpendApproval(flower, {
    chainId: it.chainId, module: it.module, account: it.account, agent: it.agent, intentId: v.digest, decision, deadline: deadline.toString(),
  }, { reason, now });
  return {
    approval: signed.doc,
    decision,
    intentId: v.digest,
    pqApprovalAttestation: signed.pqApprovalAttestation,
    decisionDigest: signed.digest,
    typedData: signed.typedData,
    directCalldata: signed.directCalldata,
    ownerFingerprint: signed.fingerprint,
    request: describeRequest(v),
  };
}

// ---------------------------------------------------------------------------
// A minimal MCP client over a child's stdio (e.g. `kf mcp connect …`, or a local
// `kf wallet serve …`). Requests are answered by id; one call at a time is enough.
// ---------------------------------------------------------------------------

export function mcpClientFromStreams({ input, output, clientName = "kf-wallet-owner", clientVersion = "0" }) {
  const pending = new Map();
  let nextId = 1;
  let closed = false;
  const rl = createInterface({ input });
  rl.on("line", (line) => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
    const p = pending.get(msg.id);
    if (!p) return;
    pending.delete(msg.id);
    p.resolve(msg);
  });
  const fail = (why) => {
    closed = true;
    for (const p of pending.values()) p.reject(new Error(why));
    pending.clear();
  };
  rl.on("close", () => fail("the MCP connection closed before replying"));
  output.on("error", (e) => fail(`the MCP connection broke: ${e.message}`));
  const request = (method, params = {}) => new Promise((resolve, reject) => {
    if (closed) { reject(new Error("the MCP connection is closed")); return; }
    const id = nextId++;
    pending.set(id, { resolve, reject });
    output.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });
  return {
    async initialize() {
      const r = await request("initialize", { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: clientName, version: clientVersion } });
      if (r.error) throw new Error(`initialize failed: ${r.error.message}`);
      output.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
      return r.result;
    },
    async callTool(name, args = {}) {
      const r = await request("tools/call", { name, arguments: args });
      if (r.error) throw new Error(`${name}: ${r.error.message}`);
      if (r.result?.isError) throw new Error(`${name}: ${r.result.content?.[0]?.text ?? "refused"}`);
      return r.result?.structuredContent ?? JSON.parse(r.result?.content?.[0]?.text ?? "null");
    },
    request,
    fail,
    get closed() { return closed; },
    close() { output.end(); },
  };
}

export function spawnMcpClient(command, args = [], { env = process.env, stderr = "inherit" } = {}) {
  const child = spawn(command, args, { env, stdio: ["pipe", "pipe", stderr] });
  const client = mcpClientFromStreams({ input: child.stdout, output: child.stdin });
  child.on("error", (e) => client.fail(`cannot run ${command}: ${e.message}`));
  const exited = new Promise((resolve) => child.on("close", (code) => resolve(code)));
  return {
    initialize: client.initialize, callTool: client.callTool, request: client.request, get closed() { return client.closed; },
    child, exited, close: () => { child.stdin.end(); return exited; },
  };
}

// The same, for a program that keeps running: when the command has ended or stops
// answering, the call fails, and the next call starts the command again.
export function lastingMcpClient(command, args = [], { timeoutMs = 60_000, ...options } = {}) {
  let current = null;
  const drop = (c) => {
    if (current === c) current = null;
    c.child.stdin.end();
    setTimeout(() => c.child.kill("SIGKILL"), 3000).unref();
  };
  return {
    async callTool(name, toolArgs = {}) {
      const fresh = current === null;
      const c = current ??= spawnMcpClient(command, args, options);
      let timer;
      const late = new Promise((_, reject) => { timer = setTimeout(() => { drop(c); reject(new Error(`no answer within ${timeoutMs / 1000} s`)); }, timeoutMs); });
      const call = (async () => { if (fresh) await c.initialize(); return c.callTool(name, toolArgs); })();
      try { return await Promise.race([call, late]); }
      catch (e) { if (c.closed || fresh) drop(c); throw e; }
      finally { clearTimeout(timer); call.catch(() => {}); }
    },
    async close() { const c = current; current = null; if (c) await c.close(); },
  };
}

// Every request that waits for the owner: wallet_approvals is paged.
export async function pendingApprovals(client) {
  const list = await client.callTool("wallet_approvals");
  const seen = new Set();
  for (let page = list; page.nextCursor;) {
    if (seen.has(page.nextCursor)) throw new Error("the desk repeated a wallet_approvals cursor; refusing to loop");
    seen.add(page.nextCursor);
    page = await client.callTool("wallet_approvals", { cursor: page.nextCursor });
    list.requests.push(...page.requests);
  }
  return list;
}

// Runs the owner's own program for one request, which it gets as JSON on its
// standard input. No shell, and nothing the agent wrote is in the arguments.
export function runOwnerProgram(program, request, { timeoutMs = 30_000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(program, [], { stdio: ["pipe", 2, 2] }); // stdout is for the caller's own output
    const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error(`${program} did not finish within ${timeoutMs / 1000} s`)); }, timeoutMs);
    child.on("error", (e) => { clearTimeout(timer); reject(new Error(`cannot run ${program}: ${e.message}`)); });
    child.on("close", (code) => { clearTimeout(timer); if (code === 0) resolve(); else reject(new Error(`${program} ended with ${code}`)); });
    child.stdin.on("error", () => {}); // it may not read its input
    child.stdin.end(`${JSON.stringify(request)}\n`);
  });
}

/**
 * Watches the desk and calls tell(event) for each new request, once:
 *   { event: "request", intentId, what, reason, violations, deadline, … }  verified
 *   { event: "unverified", intentId, error }     not signed by the pinned desk
 *   { event: "unreachable", error } / { event: "reachable" }   once per outage
 * A request whose tell() fails is told again, three times at most.
 */
export function watchApprovals({ client, expectAgentFingerprint, isRevoked = null, tell, intervalMs = 10_000, error = () => {} }) {
  if (!expectAgentFingerprint) throw new Error("pin the agent desk's identity (--expect) before reviewing its requests");
  const told = new Map(); // intentId -> tries, Infinity when done
  let stopped = false, away = false, timer = null;
  async function look() {
    let list;
    try { list = await pendingApprovals(client); }
    catch (e) {
      if (!away && !stopped) await tell({ event: "unreachable", error: e.message });
      away = true;
      return;
    }
    if (away) { away = false; await tell({ event: "reachable" }); }
    const open = new Set(list.requests.map((q) => q.intentId));
    for (const id of told.keys()) if (!open.has(id)) told.delete(id);
    for (const q of list.requests) {
      const tries = told.get(q.intentId) ?? 0;
      if (q.ownerDecision || tries >= 3) continue;
      let event;
      try {
        const v = verifyApprovalRequest(q, { expectAgentFingerprint, isRevoked });
        if (v.digest !== q.intentId) throw new Error("the request's id is not the signed document's");
        event = { event: "request", ...describeRequest(v), violations: q.violations ?? [] };
      } catch (e) { event = { event: "unverified", intentId: String(q.intentId).slice(0, 80), error: e.message }; }
      try { await tell(event); told.set(q.intentId, Infinity); }
      catch (e) { told.set(q.intentId, tries + 1); error(e.message); }
    }
  }
  const loop = async () => {
    await look().catch((e) => error(e.message));
    if (!stopped) timer = setTimeout(loop, intervalMs);
  };
  const running = loop();
  return { running, stop() { stopped = true; clearTimeout(timer); } };
}
