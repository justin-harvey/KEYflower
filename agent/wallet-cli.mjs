// `kf wallet …` — CLI wiring for the Agent Wallet desk (Agent Wallet M3).
// cli.mjs dispatches here so the main CLI stays small. Names no algorithm; no node:crypto.

import { readFileSync } from "node:fs";
import { resolve, basename } from "node:path";
import { identityFingerprint } from "../keyflower.mjs";
import { fingerprintToBytes16, normalizeHexBytes } from "./intent-core.mjs";
import {
  SPEND_ACTIONS, SPEND_TYPEHASH, SPEND_USEROP_TYPEHASH, SPEND_APPROVAL_TYPEHASH,
  normalizeSpendPolicy, spendPolicyHash, spendSessionConfig, verifySpendIntent,
} from "./wallet.mjs";
import { createWalletDesk, serveWalletStdio, DEFAULT_TTL_SEC, SPEND_BUNDLE_KIND } from "./wallet-mcp.mjs";
import { createSpendModuleReader } from "./wallet-chain.mjs";

export const WALLET_USAGE = `
Agent Wallet (an AI agent spends from your ERC-4337 / ERC-7579 smart account, within your limits):
  kf wallet info [-f FLOWER] [--json]                       agent PQ fingerprint (bytes16 for setSession), tools
  kf wallet policy <policy.json> (-f FLOWER | --pq-fingerprint 0x..) [--json]
                                                            validate a spend policy; print its policyHash and the
                                                            exact setSession(agent, config) arguments for the owner
  kf wallet serve --policy FILE [--rpc URL] [--state FILE] [--outbox DIR] [--ttl SEC] [-f FLOWER] [--crl FILE]
                                                            stdio MCP "wallet desk": wallet_pay, wallet_transfer,
                                                            wallet_call, wallet_status; run it behind:
                                                            kf mcp serve --policy … -- kf wallet serve …
                                                            (--rpc: refuse unless the on-chain session binds this
                                                            flower + policy; nonce, budgets from the chain)
  kf wallet status --policy FILE [--rpc URL] [--state FILE] [--outbox DIR] [-f FLOWER] [--json]
                                                            remaining budgets, next nonce, pending approvals
  kf wallet verify <bundle.json|doc.json> [--expect FPR|@alias] [--policy FILE] [--crl FILE] [--json]
                                                            verify an ML-DSA-87 spend intent (and its bundle header)
  relay bundles:  cd contracts && SESSION_KEY=0x.. node scripts/wallet-relay.mjs --rpc URL --module 0x..
                  --expect FPR --outbox DIR [--mode relayer|userop --entry-point 0x..] [--watch]
`;

function readJson(path, what, die) {
  try { return JSON.parse(readFileSync(resolve(path), "utf8")); } catch (e) { return die(`cannot read ${what} ${path}: ${e.message}`); }
}

export async function runWallet(sub, { opts, pos, file, home, loadFlower, promptHidden, die, ok, resolveCliExpect, cliRevocationChecker, version = "0" }) {
  const statePath = resolve(opts.state || `${home}/wallet-desk.state.json`);
  const outbox = resolve(opts.outbox || `${home}/wallet-outbox`);
  const ttl = opts.ttl === undefined ? DEFAULT_TTL_SEC : Number(opts.ttl);
  const guard = (fn) => { try { return fn(); } catch (e) { return die(e?.message || String(e)); } };
  const loadPolicy = () => {
    if (!opts.policy) die(`wallet ${sub} needs --policy FILE (the owner's keyflower/agent-spend-policy/v1)`);
    const raw = readJson(opts.policy, "--policy", die);
    return guard(() => normalizeSpendPolicy(raw));
  };
  const makeDesk = (flower, policy) => {
    const { isRevoked } = cliRevocationChecker(opts);
    const chain = opts.rpc ? guard(() => createSpendModuleReader({ module: policy.module, url: opts.rpc })) : null;
    return guard(() => createWalletDesk({ flower, policy, statePath, outbox, ttlSec: ttl, chain, isRevoked }));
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
      process.stderr.write(`kf wallet: desk for ${desk.fingerprint} spending from ${policy.account} on chain ${policy.chainId} (${opts.rpc ? "on-chain checks" : "local policy only"}, outbox ${outbox})\n`);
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
      for (const b of st.budgets) console.log(`  budget:       ${(b.label ?? b.asset).padEnd(10)} remaining ${b.remaining} of ${b.perWindow} (max next ${b.maxNextSpend}), window ends ${b.windowEndsAt}`);
      console.log(`  pending approvals: ${st.pendingApprovals.length}`);
      for (const p of st.pendingApprovals) console.log(`    ${p.intentId}  ${p.action} ${p.amount} → ${p.to}  (${p.onChainStatus ?? p.fate})`);
      return;
    }

    case "verify": {
      const src = pos[2];
      if (!src) die("wallet verify needs a bundle or spend document");
      const raw = readJson(src, "bundle", die);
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

    default:
      die(`unknown wallet subcommand "${sub}" (try: kf wallet info|policy|serve|status|verify)`);
  }
}
