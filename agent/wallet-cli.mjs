// `kf wallet …` — CLI wiring for the Agent Wallet desk (Agent Wallet M3).
// cli.mjs dispatches here so the main CLI stays small. Names no algorithm; no node:crypto.

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve, basename } from "node:path";
import { createInterface } from "node:readline";
import { identityFingerprint } from "../keyflower.mjs";
import { fingerprintToBytes16, normalizeHexBytes } from "./intent-core.mjs";
import {
  SPEND_ACTIONS, SPEND_TYPEHASH, SPEND_USEROP_TYPEHASH, SPEND_APPROVAL_TYPEHASH, SPEND_DECISION_TYPEHASH, APPROVAL_KIND,
  normalizeSpendPolicy, spendPolicyHash, spendSessionConfig, verifySpendIntent, verifySpendApproval,
} from "./wallet.mjs";
import { createWalletDesk, serveWalletStdio, DEFAULT_TTL_SEC, DEFAULT_APPROVAL_TTL_SEC, SPEND_BUNDLE_KIND, DECISION_BUNDLE_KIND } from "./wallet-mcp.mjs";
import { signOwnerDecision, verifyApprovalRequest, describeRequest, spawnMcpClient, lastingMcpClient, pendingApprovals, watchApprovals, runOwnerProgram, DEFAULT_DECISION_TTL_SEC } from "./wallet-owner.mjs";
import { remoteOutbox } from "./wallet-remote.mjs";
import { createSpendModuleReader } from "./wallet-chain.mjs";
import { runWalletAudit, defaultAuditStorePath } from "./wallet-audit.mjs";
import { runCard, CARD_USAGE } from "./card-cli.mjs";

export const WALLET_USAGE = `
Agent Wallet (an AI agent spends from your ERC-4337 / ERC-7579 smart account, within your limits):
  kf wallet info [-f FLOWER] [--json]                       agent PQ fingerprint (bytes16 for setSession), tools
  kf wallet policy <policy.json> (-f FLOWER | --pq-fingerprint 0x..) [--json]
                                                            validate a spend policy; print its policyHash and the
                                                            exact setSession(agent, config) arguments for the owner
  kf wallet serve --policy FILE [--rpc URL] [--state FILE] [--outbox DIR] [--ttl SEC] [--approval-ttl SEC]
                  [-f FLOWER] [--crl FILE]
                  [--owner FPR|@alias] [--remote-relayer]
                  [--repeat-window SEC] [--max-open-requests N] [--max-requests-hour N]
                                                            stdio MCP "wallet desk": wallet_pay, wallet_transfer,
                                                            wallet_call, wallet_status (+ wallet_approvals and
                                                            wallet_decide with --owner, the owner's pinned identity);
                                                            run it behind:
                                                            kf mcp serve --policy … -- kf wallet serve …
                                                            (--remote-relayer: also wallet_relay_pull and
                                                            wallet_relay_report, for a relayer on another machine;
                                                            allow them to the relayer's peer only)
                                                            (guards, also on without these flags: the same payment
                                                            within --repeat-window needs a second step, default
                                                            86400, 0 = off; at most --max-open-requests wait for
                                                            the owner, default 10, and --max-requests-hour new
                                                            ones an hour, default 20)
                                                            (--approval-ttl: how long a spend over a limit
                                                            waits for the owner, default 86400 = a day, never
                                                            longer than the policy's maxIntentTtlSeconds)
                                                            (--rpc: refuse unless the on-chain session binds this
                                                            flower + policy; nonce, budgets from the chain)
  kf wallet status --policy FILE [--rpc URL] [--state FILE] [--outbox DIR] [-f FLOWER] [--json]
                                                            remaining budgets, next nonce, pending approvals
  kf wallet audit --rpc URL (--policy FILE | --module 0x.. [--account 0x..]) [--outbox DIR] [--expect FPR|@alias]
                  [--owner FPR|@alias] [--from BLOCK] [--to BLOCK] [--span N] [--store FILE] [--crl FILE] [--json [--full]]
                                                            index the module's events and check every on-chain
                                                            spend and owner decision against a verified ML-DSA-87
                                                            document in the outbox; exit 2 on any alert (a spend
                                                            with no PQ document = leaked session key)
  kf wallet relay --rpc URL --policy FILE --expect FPR|@alias [--outbox DIR] [--owner FPR|@alias]
                  [--mode relayer|userop --entry-point 0x.. [--paymaster 0x.. [--paymaster-data 0x..]
                  [--paymaster-gas V,P]] [--estimate-gas]] [--crl FILE] [--watch [--interval SEC]] [--json]
                  [-- <mcp cmd…>]
                                                            the PQ-gated relayer: verify each queued ML-DSA-87
                                                            bundle against the pinned desk + the on-chain session,
                                                            then submit it (and, with --owner, the owner's
                                                            decisions). Same outbox as kf wallet serve by default.
                                                            --estimate-gas sizes each UserOp's gas limits from a
                                                            measurement (+25% +15k) instead of fixed defaults.
                                                            Keys from the environment only: SESSION_KEY (agent
                                                            session key), RELAYER_KEY (pays gas), CO_SIGNER_KEY (F4).
                                                            Needs the contracts/ EVM deps (cd contracts && npm i).
                                                            One pass exits 1 if any bundle was rejected.
                                                            <mcp cmd> reaches a desk on another machine, e.g.
                                                            -- kf mcp connect --connect … --session relay.kf2sess
                                                            (own outbox folder: wallet-relay-outbox)
  kf wallet verify <bundle.json|doc.json> [--expect FPR|@alias] [--policy FILE] [--crl FILE] [--json]
                                                            verify an ML-DSA-87 spend intent or owner decision
                                                            (and its bundle header)
${CARD_USAGE}Owner approvals (over-limit spends wait for you; you sign with YOUR flower, on your machine):
  kf wallet review -f OWNER --expect AGENT_FPR [--json] -- <mcp cmd…>
                                                            list pending requests, each verified against the
                                                            pinned agent desk; <mcp cmd> reaches the desk, e.g.
                                                            -- kf mcp connect --connect … --session owner.kf2sess
  kf wallet review -f OWNER --expect AGENT_FPR (--approve ID | --deny ID) [--reason TEXT] [--ttl SEC]
                   [--owner-signature 0x..] -- <mcp cmd…>   sign APPROVE / DENY and submit it (wallet_decide)
  kf wallet review -f OWNER --expect AGENT_FPR --interactive [--ttl SEC] -- <mcp cmd…>
                                                            step through every pending request: approve, deny,
                                                            skip or quit at each prompt (asks the passphrase once)
  kf wallet review --expect AGENT_FPR --watch [--interval SEC] [--on-request PROGRAM] [--json] -- <mcp cmd…>
                                                            stay connected and tell you when a request arrives;
                                                            PROGRAM (your own notifier) runs once per verified
                                                            request, with the request as JSON on its input
  kf wallet review --submit DECISION.json [--owner-signature 0x..] -- <mcp cmd…>
                                                            submit a decision signed earlier with approve|deny
  kf wallet approve|deny <request.json> -f OWNER --expect AGENT_FPR [--reason TEXT] [--ttl SEC] [-o FILE]
                                                            offline: sign a decision on a saved request (prints
                                                            the doc + the SpendDecision typed data for an owner
                                                            hardware wallet)
  relay bundles:  cd contracts && SESSION_KEY=0x.. node scripts/wallet-relay.mjs --rpc URL --module 0x..
                  --expect FPR --outbox DIR [--mode relayer|userop --entry-point 0x..] [--watch]
                  [--owner OWNER_FPR]  (+ OWNER_KEY=0x.. for a PQ-gated owner co-signer) relays owner decisions
`;

// One line reader for the whole interactive session (a fresh readline per
// question would drop lines a script piped in ahead of the prompt).
function lineReader() {
  const rl = createInterface({ input: process.stdin, terminal: false });
  const it = rl[Symbol.asyncIterator]();
  return {
    async ask(q) { process.stdout.write(q); const r = await it.next(); return r.done ? null : r.value.trim(); },
    close() { rl.close(); },
  };
}

// kf wallet review --interactive: one prompt per verified, undecided request.
// Unverified requests are shown and never offered; a request that already has an
// owner decision is skipped (decisions are write-once). EOF or "q" stops.
async function reviewInteractively({ rows, list, agentFp, isRevoked, client, file, loadFlower, promptHidden, decisionTtl, ok, die }) {
  const open = rows.filter((r) => !r.error && !r.ownerDecision);
  ok(`${rows.length} pending request${rows.length === 1 ? "" : "s"} on account ${list.account} (agent desk pinned to ${agentFp}), ${open.length} to decide`);
  for (const r of rows) {
    if (r.error) console.log(`  ✗ ${r.intentId}  UNVERIFIED, not offered: ${r.error}`);
    else if (r.ownerDecision) console.log(`  · ${r.intentId}  ${r.verified.what}  already decided (${r.ownerDecision})`);
  }
  if (open.length === 0) return;
  const ttlSec = decisionTtl();
  // Ask for the passphrase before the line reader takes stdin.
  const flower = loadFlower(file, await promptHidden("Owner passphrase: "));
  const tally = { APPROVE: 0, DENY: 0, skipped: 0 };
  const lines = lineReader();
  try {
    for (let i = 0; i < open.length; i++) {
      const r = open[i];
      console.log(`\n[${i + 1}/${open.length}] ${r.intentId}`);
      console.log(`  ${r.verified.what}  [${(r.violations ?? []).join(", ")}]`);
      console.log(`  reason:   ${r.verified.reason}`);
      console.log(`  deadline: ${new Date(Number(r.deadline) * 1000).toISOString()}${r.onChainStatus ? `   on-chain ${r.onChainStatus}` : ""}`);
      let choice = null;
      while (choice === null) {
        const a = await lines.ask("  approve, deny, skip or quit? [a/d/s/q] ");
        if (a === null) { choice = "q"; break; }
        const c = a.toLowerCase();
        if (["a", "approve"].includes(c)) choice = "a";
        else if (["d", "deny"].includes(c)) choice = "d";
        else if (["s", "skip", ""].includes(c)) choice = "s";
        else if (["q", "quit"].includes(c)) choice = "q";
        else console.log("  answer a, d, s or q");
      }
      if (choice === "q") { tally.skipped += open.length - i; break; }
      if (choice === "s") { tally.skipped++; continue; }
      const reason = (await lines.ask("  your reason (optional): ")) || undefined;
      const decision = choice === "a" ? "APPROVE" : "DENY";
      let signed;
      try {
        signed = signOwnerDecision({ flower, request: r.request, decision, expectAgentFingerprint: agentFp, reason, ttlSec, isRevoked });
      } catch (e) { console.log(`  ✗ not signed: ${e.message}`); tally.skipped++; continue; }
      try {
        const res = await client.callTool("wallet_decide", { approval: signed.approval });
        tally[decision]++;
        ok(`${res.decision} ${signed.request.what} (${res.intentId})`);
        console.log(`  next: ${res.next}`);
      } catch (e) { console.log(`  ✗ the desk refused it: ${e.message}`); tally.skipped++; }
    }
  } finally {
    lines.close();
  }
  console.log(`\n${tally.APPROVE} approved, ${tally.DENY} denied, ${tally.skipped} left for later`);
}

function readJson(path, what, die) {
  try { return JSON.parse(readFileSync(resolve(path), "utf8")); } catch (e) { return die(`cannot read ${what} ${path}: ${e.message}`); }
}

// The relayer needs ethers (EVM signing + RPC), which lives with the contracts/
// tooling; the rest of kf stays zero-dependency. Load it only for `wallet relay`.
async function loadWalletRelayer(die) {
  const url = new URL("../contracts/scripts/wallet-relay.mjs", import.meta.url);
  const dir = fileURLToPath(new URL("../contracts/", import.meta.url));
  if (!existsSync(fileURLToPath(url))) return die(`wallet relay: the relayer is not installed (${fileURLToPath(url)} is missing)`);
  try {
    return await import(url.href);
  } catch (e) {
    if (e?.code === "ERR_MODULE_NOT_FOUND" && /ethers/.test(e.message)) {
      return die(`wallet relay needs the relayer's EVM dependency (ethers), which ships with the contracts/ tooling. Run  cd ${dir} && npm install --no-audit --no-fund`);
    }
    return die(`wallet relay: cannot load the relayer: ${e?.message ?? e}`);
  }
}

export async function runWallet(sub, { opts, pos, extra = [], file, home, loadFlower, promptHidden, die, ok, resolveCliExpect, cliRevocationChecker, version = "0" }) {
  const statePath = resolve(opts.state || `${home}/wallet-desk.state.json`);
  const outbox = resolve(opts.outbox || `${home}/wallet-outbox`);
  const ttl = opts.ttl === undefined ? DEFAULT_TTL_SEC : Number(opts.ttl);
  const approvalTtl = opts["approval-ttl"] === undefined ? DEFAULT_APPROVAL_TTL_SEC : Number(opts["approval-ttl"]);
  const guard = (fn) => { try { return fn(); } catch (e) { return die(e?.message || String(e)); } };
  const loadPolicy = () => {
    if (!opts.policy) die(`wallet ${sub} needs --policy FILE (the owner's keyflower/agent-spend-policy/v1)`);
    const raw = readJson(opts.policy, "--policy", die);
    return guard(() => normalizeSpendPolicy(raw));
  };
  const makeDesk = (flower, policy) => {
    const { isRevoked } = cliRevocationChecker(opts);
    const chain = opts.rpc ? guard(() => createSpendModuleReader({ module: policy.module, url: opts.rpc })) : null;
    const ownerFingerprint = opts.owner ? resolveCliExpect({ ...opts, expect: opts.owner }, "sign").fingerprint : null;
    const guards = {};
    for (const [flag, key] of [["repeat-window", "repeatWindowSeconds"], ["max-open-requests", "maxOpenRequests"], ["max-requests-hour", "maxRequestsPerHour"]]) {
      if (opts[flag] !== undefined) guards[key] = /^\d+$/.test(String(opts[flag])) ? Number(opts[flag]) : NaN;
    }
    return guard(() => createWalletDesk({ flower, policy, statePath, outbox, ttlSec: ttl, approvalTtlSec: approvalTtl, chain, isRevoked, ownerFingerprint, guards, remoteRelayer: Boolean(opts["remote-relayer"]) }));
  };
  const decisionTtl = () => {
    const t = opts.ttl === undefined ? DEFAULT_DECISION_TTL_SEC : Number(opts.ttl);
    if (!Number.isInteger(t) || t < 30) die("--ttl must be an integer >= 30 seconds");
    return t;
  };
  const requireAgentPin = () => {
    const expect = resolveCliExpect(opts, "sign");
    if (!expect) die("pin the agent desk's identity with --expect FPR|@alias (the fingerprint the owner bound on-chain)");
    return expect.fingerprint;
  };

  switch (sub) {
    case "info": {
      const flower = loadFlower(file, await promptHidden("Passphrase: "));
      const fp = identityFingerprint(flower);
      if (!fp) die("this flower has no ML-DSA-87 identity (run kf migrate)");
      const out = {
        pqFingerprint: fp,
        pqFingerprintBytes16: fingerprintToBytes16(fp),
        spendTypehash: SPEND_TYPEHASH,
        userOpTypehash: SPEND_USEROP_TYPEHASH,
        approvalTypehash: SPEND_APPROVAL_TYPEHASH,
        decisionTypehash: SPEND_DECISION_TYPEHASH,
        tools: [...SPEND_ACTIONS.map((a) => ({ id: a.id, action: a.name, tool: a.tool, call: a.call })), { tool: "wallet_status" }],
      };
      if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }
      ok(`agent identity ${fp}`);
      console.log(`  bind it on-chain:   setSession(<agent session key>, { pqFingerprint: ${out.pqFingerprintBytes16}, … })`);
      console.log(`  (kf wallet policy <policy.json> -f <this flower> prints the full setSession arguments)`);
      for (const t of out.tools) console.log(`    ${t.tool.padEnd(16)} ${t.call ?? "budgets, nonce, pending approvals"}`);
      return;
    }

    case "policy": {
      const src = pos[2];
      if (!src) die("wallet policy needs a <policy.json>");
      const raw = readJson(src, "policy", die);
      const policy = guard(() => normalizeSpendPolicy(raw));
      let fp16;
      if (opts["pq-fingerprint"]) {
        fp16 = `0x${guard(() => normalizeHexBytes(opts["pq-fingerprint"], "--pq-fingerprint", { exactLen: 16 }))}`;
      } else {
        const flower = loadFlower(file, await promptHidden("Passphrase: "));
        const fp = identityFingerprint(flower);
        if (!fp) die("this flower has no ML-DSA-87 identity (run kf migrate)");
        fp16 = fingerprintToBytes16(fp);
      }
      const session = guard(() => spendSessionConfig(policy, { pqFingerprint: fp16 }));
      const out = { policyHash: spendPolicyHash(policy), policy, setSession: session };
      if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }
      ok(`valid spend policy for agent ${policy.agent} on account ${policy.account} (chain ${policy.chainId})`);
      console.log(`  policyHash:      ${out.policyHash}`);
      console.log(`  pqFingerprint:   ${fp16}`);
      console.log(`  session expires: ${policy.expiresAt}  (max intent TTL ${policy.maxIntentTtlSeconds}s)`);
      for (const a of policy.assets) console.log(`  budget:          ${a.label ?? a.asset}  perTx ${a.perTx}  perWindow ${a.perWindow} / ${a.windowSeconds}s`);
      console.log(`  payees:          ${policy.payees.length}   calls: ${policy.calls.length}`);
      console.log("  the account owner calls (as the account):");
      console.log(`    module.setSession(${session.agent}, ${JSON.stringify(session.config)})`);
      return;
    }

    case "serve": {
      const policy = loadPolicy();
      // stdout is the MCP channel, so never prompt on it.
      if (process.env.KEYFLOWER_PASSPHRASE == null) die("wallet serve needs KEYFLOWER_PASSPHRASE (stdout carries MCP, so it cannot prompt)");
      const flower = loadFlower(file, process.env.KEYFLOWER_PASSPHRASE);
      const desk = makeDesk(flower, policy);
      if (opts.rpc) {
        // Fail fast on a misconfigured desk instead of on the agent's first spend.
        try {
          const st = await desk.status();
          const c = st.onChain;
          if (!c.active || !c.fingerprintMatches || !c.policyHashMatches) {
            die(`on-chain session does not match this desk (active=${c.active}, fingerprint ${c.fingerprintMatches ? "ok" : `${c.onChainFingerprint} != ${desk.fingerprintBytes16}`}, policyHash ${c.policyHashMatches ? "ok" : `${c.onChainPolicyHash} != ${desk.policyHash}`})`);
          }
        } catch (e) { die(`cannot read the spend module over --rpc: ${e.message}`); }
      }
      process.stderr.write(`kf wallet: desk for ${desk.fingerprint} spending from ${policy.account} on chain ${policy.chainId} (${opts.rpc ? "on-chain checks" : "local policy only"}, outbox ${outbox}${desk.ownerFingerprint ? `, owner approvals from ${desk.ownerFingerprint}` : ""})\n`);
      await serveWalletStdio(desk, { version });
      return;
    }

    case "status": {
      const policy = loadPolicy();
      const flower = loadFlower(file, await promptHidden("Passphrase: "));
      const desk = makeDesk(flower, policy);
      let st;
      try { st = await desk.status(); } catch (e) { die(e.message); }
      if (opts.json) { console.log(JSON.stringify(st, null, 2)); return; }
      ok(`wallet ${st.account} · agent ${st.agent} · source ${st.source}`);
      if (st.onChain) {
        const c = st.onChain;
        console.log(`  on-chain:     session ${c.active ? "active" : "INACTIVE"}, nonce ${c.nonce}, fingerprint ${c.fingerprintMatches ? "matches" : "MISMATCH"}, policy ${c.policyHashMatches ? "matches" : "MISMATCH"}${c.paused ? ", PAUSED" : ""}${c.pqRevoked ? ", PQ REVOKED" : ""}`);
      }
      console.log(`  next nonce:   ${st.nextNonce}   session expires ${st.sessionExpiresAt}${st.sessionExpired ? " (EXPIRED)" : ""}`);
      for (const b of st.budgets) {
        console.log(`  budget:       ${(b.label ?? b.asset).padEnd(10)} remaining ${b.remaining} of ${b.perWindow} (max next ${b.maxNextSpend}), window ends ${b.windowEndsAt}`);
        if (b.allAgents) console.log(`                all agents remaining ${b.allAgents.remaining} of ${b.allAgents.perWindow}, window ends ${b.allAgents.windowEndsAt}`);
      }
      console.log(`  pending approvals: ${st.pendingApprovals.length}`);
      for (const p of st.pendingApprovals) console.log(`    ${p.intentId}  ${p.action} ${p.amount} → ${p.to}  (${p.onChainStatus ?? p.fate})`);
      return;
    }

    case "approve":
    case "deny": {
      const src = pos[2];
      if (!src) die(`wallet ${sub} needs a <request.json> (a spend bundle, or one wallet_approvals entry)`);
      const request = readJson(src, "request", die);
      const agentFp = requireAgentPin();
      const { isRevoked } = cliRevocationChecker(opts);
      const flower = loadFlower(file, await promptHidden("Owner passphrase: "));
      const out = guard(() => signOwnerDecision({
        flower, request, decision: sub === "approve" ? "APPROVE" : "DENY", expectAgentFingerprint: agentFp,
        reason: opts.reason, ttlSec: decisionTtl(), isRevoked,
      }));
      const json = `${JSON.stringify(out, null, 2)}\n`;
      if (opts.out) {
        writeFileSync(resolve(opts.out), json, { mode: 0o644 });
        ok(`${out.decision} signed for ${out.intentId} → ${opts.out}`);
        console.log(`  request:  ${out.request.what}  (reason: ${out.request.reason})`);
        console.log(`  submit:   kf wallet review --submit ${opts.out} -- <mcp cmd…>`);
      } else process.stdout.write(json);
      return;
    }

    case "review": {
      if (extra.length === 0) die("wallet review needs the command that reaches the desk after -- (e.g. -- kf mcp connect --connect … --session …)");
      const { isRevoked } = cliRevocationChecker(opts);
      const nActions = ["approve", "deny", "submit", "interactive", "watch"].filter((k) => opts[k] !== undefined).length;
      if (nActions > 1) die("give at most one of --approve, --deny, --submit, --interactive, --watch");
      if (opts["on-request"] !== undefined && !opts.watch) die("--on-request goes with --watch");
      if (opts.interactive && opts.json) die("--interactive prompts on the terminal, so it takes no --json");
      if (opts.interactive && (opts.reason !== undefined || opts["owner-signature"] !== undefined)) die("--interactive asks for a reason per request and takes no --reason / --owner-signature");
      let submit = null;
      if (opts.submit) {
        const raw = readJson(opts.submit, "--submit", die);
        submit = raw?.approval ?? (raw?.kind === APPROVAL_KIND ? raw : null);
        if (!submit) die(`${opts.submit} is not a signed owner decision (from kf wallet approve|deny)`);
      }
      const agentFp = submit ? null : requireAgentPin();
      if (opts.watch) {
        const interval = opts.interval === undefined ? 10 : Number(opts.interval);
        if (!Number.isFinite(interval) || interval < 1) die("--interval must be >= 1 second");
        const say = (event, text) => console.log(opts.json ? JSON.stringify(event) : text);
        if (!opts.json) ok(`watching for requests every ${interval}s (agent desk pinned to ${agentFp}; Ctrl-C to stop)`);
        const told = new Set();
        watchApprovals({
          client: lastingMcpClient(extra[0], extra.slice(1)), expectAgentFingerprint: agentFp, intervalMs: interval * 1000,
          isRevoked: (fp) => cliRevocationChecker(opts).isRevoked(fp),
          error: (m) => console.error(`kf: ${m}`),
          tell: async (e) => {
            if (e.event === "unreachable") return say(e, `⚠  cannot reach the desk (${e.error}); trying again`);
            if (e.event === "reachable") return say(e, "✓ reached the desk again");
            if (e.event === "unverified") return say(e, `✗ ${e.intentId}  UNVERIFIED, do not approve: ${e.error}`);
            if (!told.has(e.intentId)) {
              told.add(e.intentId);
              const left = Math.max(0, Math.round((Number(e.deadline) - Date.now() / 1000) / 60));
              say(e, `${process.stdout.isTTY ? "\x07" : ""}● new request ${e.intentId}\n    ${e.what}  [${e.violations.join(", ")}]\n    reason: ${e.reason}\n    ${left} min left. To decide, run the same command with --interactive instead of --watch, and -f your flower`);
            }
            if (opts["on-request"]) await runOwnerProgram(resolve(opts["on-request"]), e);
          },
        });
        await new Promise(() => {}); // until Ctrl-C
      }
      let flower = null;
      if (opts.approve || opts.deny) flower = loadFlower(file, await promptHidden("Owner passphrase: "));
      const client = spawnMcpClient(extra[0], extra.slice(1));
      try {
        await client.initialize();
        if (submit) {
          const r = await client.callTool("wallet_decide", { approval: submit, ...(opts["owner-signature"] ? { ownerSignature: opts["owner-signature"] } : {}) });
          if (opts.json) console.log(JSON.stringify(r, null, 2));
          else ok(`${r.decision} for ${r.intentId} queued at the desk: ${r.next}`);
          return;
        }
        const list = await pendingApprovals(client);
        const rows = list.requests.map((q) => {
          try { return { ...q, verified: describeRequest(verifyApprovalRequest(q, { expectAgentFingerprint: agentFp, isRevoked })), error: null }; } catch (e) { return { ...q, verified: null, error: e.message }; }
        });
        if (opts.interactive) {
          await reviewInteractively({ rows, list, agentFp, isRevoked, client, file, loadFlower, promptHidden, decisionTtl, ok, die });
          return;
        }
        const target = opts.approve ?? opts.deny;
        if (!target) {
          if (opts.json) { console.log(JSON.stringify(rows.map(({ request, ...r }) => r), null, 2)); return; }
          ok(`${rows.length} pending request${rows.length === 1 ? "" : "s"} on account ${list.account} (agent desk pinned to ${agentFp})`);
          for (const r of rows) {
            if (r.error) { console.log(`  ✗ ${r.intentId}  UNVERIFIED: ${r.error}`); continue; }
            console.log(`  ${r.intentId}  ${r.verified.what}  [${(r.violations ?? []).join(", ")}]${r.ownerDecision ? `  (decision ${r.ownerDecision})` : ""}`);
            console.log(`      reason: ${r.verified.reason}`);
          }
          return;
        }
        const t = String(target).toLowerCase();
        const matches = rows.filter((r) => r.intentId === t || (t.length >= 10 && r.intentId.startsWith(t)));
        if (matches.length !== 1) die(matches.length === 0 ? `no pending request ${target}` : `${target} matches ${matches.length} requests; give more of the intent id`);
        const row = matches[0];
        if (row.error) die(`refusing to decide on an unverified request: ${row.error}`);
        const signed = guard(() => signOwnerDecision({
          flower, request: row.request, decision: opts.approve ? "APPROVE" : "DENY", expectAgentFingerprint: agentFp,
          reason: opts.reason, ttlSec: decisionTtl(), isRevoked,
        }));
        const r = await client.callTool("wallet_decide", { approval: signed.approval, ...(opts["owner-signature"] ? { ownerSignature: opts["owner-signature"] } : {}) });
        if (opts.json) { console.log(JSON.stringify({ ...r, request: signed.request }, null, 2)); return; }
        ok(`${r.decision} ${signed.request.what} (${r.intentId})`);
        console.log(`  pqApprovalAttestation: ${r.pqApprovalAttestation}`);
        console.log(`  next: ${r.next}`);
      } catch (e) {
        die(e.message);
      } finally {
        await client.close();
      }
      return;
    }

    case "relay": {
      if (!opts.rpc) die("wallet relay needs --rpc URL");
      const policy = opts.policy ? loadPolicy() : null;
      const module = policy?.module ?? opts.module;
      if (!module) die("wallet relay needs --policy FILE (the session's spend policy; the relayer checks its on-chain hash)");
      const expectFingerprint = requireAgentPin();
      const ownerFingerprint = opts.owner ? resolveCliExpect({ ...opts, expect: opts.owner }, "sign").fingerprint : null;
      const mode = opts.mode ?? "relayer";
      if (mode !== "relayer" && mode !== "userop") die('--mode must be "relayer" or "userop"');
      if (mode === "userop" && !opts["entry-point"]) die("--mode userop needs --entry-point 0x.. (the ERC-4337 EntryPoint v0.7)");
      if (opts["estimate-gas"] && mode !== "userop") die("--estimate-gas only applies to --mode userop");
      const env = process.env;
      if (!env.SESSION_KEY) die("wallet relay needs SESSION_KEY=0x… in the environment (the agent's EVM session key; keys are never taken as flags)");
      if (env.OWNER_KEY && !env.CO_SIGNER_KEY) console.error("warning: OWNER_KEY puts an owner key on this host; prefer a scoped decision co-signer (CO_SIGNER_KEY, threat model F4)");
      const interval = opts.interval === undefined ? 3 : Number(opts.interval);
      if (!Number.isFinite(interval) || interval < 1) die("--interval must be >= 1 second");
      const relay = await loadWalletRelayer(die);
      const quiet = Boolean(opts.json);
      const log = quiet ? () => {} : (m) => console.log(m), error = quiet ? () => {} : (m) => console.error(m);
      // The desk is elsewhere. The command that reaches it has no use for the keys.
      const { SESSION_KEY, RELAYER_KEY, CO_SIGNER_KEY, OWNER_KEY, ...noKeys } = env;
      const client = extra.length ? lastingMcpClient(extra[0], extra.slice(1), { env: noKeys }) : null;
      const outbox = resolve(opts.outbox || `${home}/${client ? "wallet-relay-outbox" : "wallet-outbox"}`);
      const r = await relay.runRelayer({
        remote: client && remoteOutbox({ client, outbox, log, error }),
        rpc: opts.rpc, module, expectFingerprint, outbox, mode, entryPoint: opts["entry-point"] ?? null,
        paymaster: guard(() => relay.paymasterFromFlags((k) => opts[k])), estimateGas: Boolean(opts["estimate-gas"]), policy, ownerFingerprint,
        // re-read the CRL on every check, so a long --watch run sees new revocations
        isRevoked: (fp) => cliRevocationChecker(opts).isRevoked(fp),
        keys: { session: env.SESSION_KEY, relayer: env.RELAYER_KEY, coSigner: env.CO_SIGNER_KEY, owner: env.OWNER_KEY },
        watch: Boolean(opts.watch), intervalMs: interval * 1000,
        log, error,
      }).catch((e) => die(`wallet relay: ${e?.message ?? e}`));
      if (opts.watch) {
        if (!quiet) ok(`relaying ${outbox} every ${interval}s (Ctrl-C to stop)`);
        return;
      }
      r.stop();
      await client?.close();
      const p = r.passes[0];
      const rejected = [...p.spends, ...p.decisions].filter((x) => x.status === "rejected");
      if (opts.json) console.log(JSON.stringify({ chainId: r.chainId, module, outbox, mode, ...p }, null, 2));
      else ok(`relayed ${outbox}: ${p.spends.length} spend bundle(s)${ownerFingerprint ? `, ${p.decisions.length} decision(s)` : ""}, ${rejected.length} rejected`);
      if (rejected.length) process.exitCode = 1;
      return;
    }

    case "audit": {
      if (!opts.rpc) die("wallet audit needs --rpc URL");
      let chainId = null, module = opts.module, account = opts.account ?? null;
      if (opts.policy) ({ chainId, module, account } = loadPolicy());
      if (!module) die("wallet audit needs --policy FILE or --module 0x.. [--account 0x..]");
      const desk = resolveCliExpect(opts, "sign")?.fingerprint ?? null;
      const ownerFp = opts.owner ? resolveCliExpect({ ...opts, expect: opts.owner }, "sign").fingerprint : null;
      const { isRevoked } = cliRevocationChecker(opts);
      const intOpt = (k) => {
        if (opts[k] === undefined) return null;
        const n = Number(opts[k]);
        if (!Number.isInteger(n) || n < 0) die(`--${k} must be a non-negative integer`);
        return n;
      };
      let report;
      try {
        const remote = opts["chain-id"] ?? chainId;
        report = await runWalletAudit({
          rpc: { url: opts.rpc }, chainId: remote, module, account, outbox,
          store: opts.store ?? defaultAuditStorePath(home, { chainId: remote ?? "chain", module, account }),
          fromBlock: intOpt("from"), toBlock: intOpt("to"), span: intOpt("span") ?? undefined,
          deskFingerprint: desk, ownerFingerprint: ownerFp, isRevoked,
        });
      } catch (e) {
        return die(`wallet audit: ${e?.message ?? e}`);
      }
      if (opts.json) {
        const { records, ...summary } = report;
        console.log(JSON.stringify(opts.full ? report : summary, null, 2));
      } else {
        const s = report.scan;
        (report.clean ? ok : (m) => console.log(`⚠  ${m}`))(
          report.clean
            ? `wallet audit clean: ${report.attestedSpends}/${report.spends} executed spends match a verified ML-DSA-87 document`
            : `wallet audit found ${report.alerts.length} alert(s): spends or decisions with no matching ML-DSA-87 document`,
        );
        console.log(`  module ${report.module} on chain ${report.chainId}${report.account ? `, account ${report.account}` : ""}`);
        console.log(`  scanned blocks ${s.from}..${s.to} (head ${s.head}${s.caughtUp ? "" : ", NOT caught up, run again"}${s.throttled ? `, RPC throttled: ${s.throttled}` : ""}), ${s.newEvents} new events`);
        console.log(`  outbox ${report.outbox.path}: ${report.outbox.spends} spend + ${report.outbox.decisions} decision documents verified, ${report.outbox.invalid} invalid`);
        if (!desk) console.log("  note: no --expect pin; spend documents are checked against the session's on-chain PQ fingerprint only");
        if (!ownerFp) console.log("  note: no --owner pin; any validly signed decision document counts");
        for (const r of report.alerts) console.log(`  ALERT ${r.code} ${r.name} block ${r.blockNumber} tx ${r.txHash}\n        ${r.detail}`);
        for (const r of report.warnings) console.log(`  warn  ${r.code}${r.blockNumber != null ? ` block ${r.blockNumber}` : ""}${r.document ? ` ${r.document}` : ""}: ${r.detail}`);
      }
      if (!report.clean) process.exitCode = 2;
      return;
    }

    case "verify": {
      const src = pos[2];
      if (!src) die("wallet verify needs a bundle or spend document");
      const raw = readJson(src, "bundle", die);
      if (raw && (raw.kind === DECISION_BUNDLE_KIND || raw.kind === APPROVAL_KIND || raw.approval?.kind === APPROVAL_KIND)) {
        const doc = raw.kind === APPROVAL_KIND ? raw : (raw.doc ?? raw.approval);
        const expect = resolveCliExpect(opts, "sign");
        const { isRevoked } = cliRevocationChecker(opts);
        let policy = null;
        if (opts.policy) policy = guard(() => normalizeSpendPolicy(readJson(opts.policy, "--policy", die)));
        const v = guard(() => verifySpendApproval(doc, {
          expectFingerprint: expect?.fingerprint ?? null, isRevoked,
          expectChainId: policy?.chainId ?? null, expectModule: policy?.module ?? null, expectAccount: policy?.account ?? null, expectAgent: policy?.agent ?? null,
        }));
        if (raw.kind === DECISION_BUNDLE_KIND && (raw.pqApprovalAttestation !== v.pqApprovalAttestation || raw.intentId !== v.approval.intentId || raw.decision !== v.approval.decision || raw.decisionDigest !== v.digest)) {
          die(`${basename(src)}: decision bundle header does not match its signed document`);
        }
        const out = { valid: true, kind: APPROVAL_KIND, decision: v.approval.decision, signer: v.fingerprint, issuedAt: v.issuedAt, reason: v.reason, ...v.approval, pqApprovalAttestation: v.pqApprovalAttestation, decisionDigest: v.digest };
        if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }
        ok(`valid owner ${out.decision} signed by ${out.signer} at ${out.issuedAt}${expect ? " (pinned)" : " (signer NOT pinned: pass --expect)"}`);
        console.log(`  intent id:              ${out.intentId}`);
        console.log(`  account / agent:        ${out.account} / ${out.agent}  (valid until ${out.deadline})`);
        console.log(`  pqApprovalAttestation:  ${out.pqApprovalAttestation}`);
        return;
      }
      const isBundle = raw && raw.kind === SPEND_BUNDLE_KIND;
      const doc = isBundle ? raw.doc : raw;
      const expect = resolveCliExpect(opts, "sign");
      const { isRevoked } = cliRevocationChecker(opts);
      let policy = null;
      if (opts.policy) policy = guard(() => normalizeSpendPolicy(readJson(opts.policy, "--policy", die)));
      const v = guard(() => verifySpendIntent(doc, {
        expectFingerprint: expect?.fingerprint ?? null,
        expectChainId: policy?.chainId ?? null,
        expectModule: policy?.module ?? null,
        expectAccount: policy?.account ?? null,
        expectAgent: policy?.agent ?? null,
        isRevoked,
      }));
      if (isBundle && (raw.pqAttestation !== v.pqAttestation || raw.intentId !== v.digest)) {
        die(`${basename(src)}: bundle header does not match its signed document`);
      }
      const out = {
        valid: true, action: v.intent.action, signer: v.fingerprint, issuedAt: v.issuedAt, reason: v.reason, evidence: v.evidence,
        chainId: v.intent.chainId, module: v.intent.module, account: v.intent.account, agent: v.intent.agent,
        asset: v.intent.asset, to: v.intent.to, amount: v.intent.amount, nonce: v.intent.nonce, deadline: v.intent.deadline,
        intentId: v.digest, pqAttestation: v.pqAttestation, call: v.call,
      };
      if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }
      ok(`valid ${out.action} spend intent signed by ${out.signer} at ${out.issuedAt}${expect ? " (pinned)" : " (signer NOT pinned: pass --expect)"}`);
      console.log(`  reason:         ${out.reason}`);
      console.log(`  ${out.action} ${out.amount} ${out.asset === "0x0000000000000000000000000000000000000000" ? "native" : out.asset} → ${out.to}  (nonce ${out.nonce}, deadline ${out.deadline})`);
      console.log(`  intent id:      ${out.intentId}`);
      console.log(`  pqAttestation:  ${out.pqAttestation}`);
      return;
    }

    case "card":
      return runCard(pos[2], { opts, pos, home, die, ok, resolveCliExpect, cliRevocationChecker });

    default:
      die(`unknown wallet subcommand "${sub}" (try: kf wallet info|policy|serve|status|verify|review|approve|deny|card)`);
  }
}
