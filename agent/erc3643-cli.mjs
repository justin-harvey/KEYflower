// `kf erc3643 …` — CLI wiring for the ERC-3643 agent gateway (cli.mjs dispatches
// here so the main CLI stays small). Names no algorithm; no node:crypto.

import { readFileSync, mkdirSync, writeFileSync } from "node:fs";
import { resolve, basename, dirname, join } from "node:path";
import { identityFingerprint } from "../keyflower.mjs";
import {
  ACTIONS, actionByName, verifyAgentIntent, matchExecutedEvent, fingerprintToBytes16, identityPqKeyDigest,
  INTENT_TYPEHASH, APPROVAL_TYPEHASH, APPROVAL_BUNDLE_KIND, L1_PQ_VERIFIER_ADDRESS,
  signGuardianApproval, verifyGuardianApproval, matchApprovalEvent,
  evidenceDigest, encodeSubmitCalldata, encodeApprovePqCalldata, encodeVetoPqCalldata, encodeApproveBySigCalldata,
  safeMessageHash, ZERO_ADDRESS,
} from "./erc3643.mjs";
import { createIntentDesk, serveStdio, DEFAULT_TTL_SEC, BUNDLE_KIND } from "./erc3643-mcp.mjs";
import {
  indexGatewayEvents, loadAuditStore, explainAudit, createZgresSink,
} from "./erc3643-audit.mjs";

export const ERC3643_USAGE = `
ERC-3643 agent gateway (AI agents act on permissioned tokens through dual-signed intents):
  kf erc3643 info [-f FLOWER] [--json]                      PQ fingerprint (bytes16 for setOperator / setGuardianPqIdentity), actions & tiers
  kf erc3643 prepare <ACTION> --chain-id N --gateway 0x.. --operator 0x.. --token 0x..
        [--from 0x..] [--to 0x..] [--amount N] [--onchain-id 0x..] --reason TEXT
        [--evidence label=FILE ...] [--nonce N] [--ttl SEC] [--l1] [--state FILE] [--outbox DIR] [-f FLOWER]
                                                            sign one intent with ML-DSA-87; writes a bundle
                                                            (doc + EIP-712 typed data, plus --l1 precompile auth)
  kf erc3643 verify <bundle.json|doc.json> [--expect FPR|@alias] [--chain-id N] [--gateway 0x..]
        [--operator 0x..] [--event event.json] [--sig 0x..] [--crl FILE] [--json]
                                                            verify the PQ doc; with --event prove it matches the
                                                            on-chain AgentActionExecuted/IntentProposed log;
                                                            with --sig print submit() calldata for a relayer
  kf erc3643 approve [<bundle.json|doc.json>] --guardian 0x..
        [--intent-id 0x.. --chain-id N --gateway 0x..] [--veto] [--l1] [--reason TEXT]
        [--evidence label=FILE ...] [--ttl SEC] [--expect FPR|@alias] [-o OUT.json]
        [--outbox DIR] [-f FLOWER] [--crl FILE] [--json]
                                                            guardian (EOA or Safe multisig) signs an ML-DSA-87
                                                            approval (or --veto) document; outputs
                                                            pqApprovalAttestation, EIP-712 typed data (EOA & Safe
                                                            ERC-1271 approveBySig), direct calldata & optional --l1 auth
  kf erc3643 verify-approval <approval.json> [--expect FPR|@alias] [--chain-id N] [--gateway 0x..]
        [--guardian 0x..] [--intent-id 0x..] [--decision APPROVE|VETO] [--event event.json]
        [--sig 0x..] [--crl FILE] [--json]
                                                            verify a guardian PQ approval/veto; with --event
                                                            prove it matches on-chain IntentApproved/IntentVetoed;
                                                            with --sig (EOA, Safe ERC-1271, or 0x) print
                                                            approveBySig() calldata
  kf erc3643 serve --chain-id N --gateway 0x.. --operator 0x.. [--state FILE] [--outbox DIR]
        [--desk-policy FILE] [--ttl SEC] [--l1] [-f FLOWER] [--crl FILE]
                                                            stdio MCP "intent desk" (one tool per action); run it
                                                            behind: kf mcp serve --policy … -- kf erc3643 serve …
  kf erc3643 index (--rpc URL | --logs FILE --chain-id N) --gateway 0x..
        [--docs PATH ...] [--store FILE] [--state FILE] [--from-block N] [--to-block N]
        [--confirmations N] [--crl FILE] [--zgres URL] [--zgres-token TOKEN]
        [--ring core|connective|exterior] [--tier 0|1|2] [--watch] [--interval MS] [--json]
                                                            index KeyflowerAgentGateway events, verify & attach
                                                            ML-DSA-87 intent/approval docs, append to JSONL store,
                                                            and optionally file into zgres
  kf erc3643 audit [<question>] [--store FILE] [--address 0x..] [--token 0x..]
        [--intent-id 0x..] [--action ACTION] [--fingerprint FPR] [--zgres URL]
        [--zgres-token TOKEN] [--json]
                                                            answer "why was <0x..> frozen?" queries with
                                                            verifiable on-chain + PQ citations (local JSONL or zgres); alias: query
  ACTION: ${ACTIONS.map((a) => a.name).join(" | ")}
`;

export async function runErc3643(sub, { opts, pos, file, home, loadFlower, promptHidden, die, ok, resolveCliExpect, cliRevocationChecker }) {
  const statePath = resolve(opts.state || `${home}/erc3643-desk.state.json`);
  const outbox = resolve(opts.outbox || `${home}/erc3643-outbox`);
  const ttl = opts.ttl === undefined ? DEFAULT_TTL_SEC : Number(opts.ttl);
  const guard = (fn) => { try { return fn(); } catch (e) { return die(e?.message || String(e)); } };

  switch (sub) {
    case "info": {
      const flower = loadFlower(file, await promptHidden("Passphrase: "));
      const fp = identityFingerprint(flower);
      if (!fp) die("this flower has no ML-DSA-87 identity (run kf migrate)");
      const keyDigest = guard(() => identityPqKeyDigest(flower.identity.pub, { suiteId: flower.suite }));
      const out = {
        pqFingerprint: fp,
        pqFingerprintBytes16: fingerprintToBytes16(fp),
        pqKeyHashTail: keyDigest.pqKeyHashTail,
        l1VerifierAddress: L1_PQ_VERIFIER_ADDRESS,
        intentTypehash: INTENT_TYPEHASH,
        approvalTypehash: APPROVAL_TYPEHASH,
        actions: ACTIONS.map((a) => ({ id: a.id, name: a.name, tier: a.tier, tool: a.tool, call: a.call })),
      };
      if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }
      ok(`identity ${fp}`);
      console.log(`  register operator:  setOperator(<evm operator>, ${out.pqFingerprintBytes16}, <scopes>, …)`);
      console.log(`  register guardian:  setGuardianPqIdentity(<evm guardian>, ${out.pqFingerprintBytes16})`);
      console.log(`  L1 operator tail:   setOperatorPqKeyTail(<evm operator>, ${out.pqKeyHashTail})`);
      console.log(`  L1 guardian tail:   setGuardianPqKeyTail(<evm guardian>, ${out.pqKeyHashTail})`);
      console.log(`  L1 verifier addr:   ${out.l1VerifierAddress}`);
      console.log("  actions (scope bit = id):");
      for (const a of out.actions) console.log(`    ${String(a.id).padStart(2)}  ${a.name.padEnd(17)} ${a.tier.padEnd(12)} ${a.call}`);
      return;
    }

    case "prepare": {
      const actionName = pos[2];
      if (!actionName) die("erc3643 prepare needs an ACTION (try: kf erc3643 info)");
      const action = guard(() => actionByName(actionName));
      const flower = loadFlower(file, await promptHidden("Passphrase: "));
      const { isRevoked } = cliRevocationChecker(opts);
      const desk = guard(() => createIntentDesk({ flower, chainId: opts["chain-id"], gateway: opts.gateway, operator: opts.operator, statePath, outbox, ttlSec: DEFAULT_TTL_SEC, l1Auth: Boolean(opts.l1), isRevoked }));
      const evidence = (opts.evidence ?? []).map((spec) => {
        const eq = spec.indexOf("=");
        if (eq < 1) die(`--evidence must be label=FILE (got "${spec}")`);
        const label = spec.slice(0, eq);
        const path = resolve(spec.slice(eq + 1));
        let content;
        try { content = readFileSync(path); } catch { die(`cannot read evidence file ${path}`); }
        return { label, digest: evidenceDigest(content, { suiteId: flower.suite }) };
      });
      const out = guard(() => desk.prepare(action.name, {
        token: opts.token, from: opts.from, to: opts.to, amount: opts.amount, onchainId: opts["onchain-id"],
        reason: opts.reason, evidence, nonce: opts.nonce, ttlSeconds: ttl,
      }));
      if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }
      ok(`${action.name} intent signed by ${out.pqFingerprint} (nonce ${out.doc.nonce}, tier ${out.tier})`);
      console.log(`  bundle:         ${out.bundlePath}`);
      console.log(`  intent id:      ${out.intentId}   (EIP-712 digest your EVM signer must sign)`);
      console.log(`  pqAttestation:  ${out.pqAttestation}`);
      console.log(`  next:           ${out.next}`);
      return;
    }

    case "verify": {
      const src = pos[2];
      if (!src) die("erc3643 verify needs a bundle or intent document");
      let raw;
      try { raw = JSON.parse(readFileSync(resolve(src), "utf8")); } catch (e) { die(`cannot read ${src}: ${e.message}`); }
      const isBundle = raw && raw.kind === BUNDLE_KIND;
      const doc = isBundle ? raw.doc : raw;
      const expect = resolveCliExpect(opts, "sign");
      const { isRevoked } = cliRevocationChecker(opts);
      const v = guard(() => verifyAgentIntent(doc, {
        expectFingerprint: expect?.fingerprint ?? null,
        expectChainId: opts["chain-id"] ?? null,
        expectGateway: opts.gateway ?? null,
        expectOperator: opts.operator ?? null,
        isRevoked,
      }));
      if (isBundle && (raw.pqAttestation !== v.pqAttestation || raw.intentId !== v.digest)) {
        die(`${basename(src)}: bundle header does not match its signed document`);
      }
      let matched = null;
      if (opts.event) {
        let ev;
        try { ev = JSON.parse(readFileSync(resolve(opts.event), "utf8")); } catch (e) { die(`cannot read --event: ${e.message}`); }
        matched = guard(() => matchExecutedEvent(v, ev));
      }
      const calldata = opts.sig ? guard(() => encodeSubmitCalldata(v.intent, v.pqAttestation, opts.sig)) : null;
      const out = {
        valid: true, action: v.intent.action, tier: v.action.tier, signer: v.fingerprint, issuedAt: v.issuedAt,
        chainId: v.intent.chainId, gateway: v.intent.gateway, operator: v.intent.operator, token: v.intent.token,
        from: v.intent.from, to: v.intent.to, amount: v.intent.amount,
        onchainId: v.intent.onchainId === ZERO_ADDRESS ? null : v.intent.onchainId,
        nonce: v.intent.nonce, deadline: v.intent.deadline, reason: v.reason, evidence: v.evidence,
        intentId: v.digest, pqAttestation: v.pqAttestation, eventMatched: matched, submitCalldata: calldata,
      };
      if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }
      ok(`valid ${out.action} intent signed by ${out.signer} at ${out.issuedAt}${expect ? " (pinned)" : " (signer NOT pinned: pass --expect)"}`);
      console.log(`  reason:         ${out.reason || "(none)"}`);
      console.log(`  intent id:      ${out.intentId}`);
      console.log(`  pqAttestation:  ${out.pqAttestation}`);
      if (matched) console.log("  on-chain event: MATCHES (fields, attestation and bound fingerprint)");
      if (calldata) console.log(`  submit calldata: ${calldata}`);
      return;
    }

    case "approve": {
      const src = pos[2];
      const { isRevoked } = cliRevocationChecker(opts);
      let chainId = opts["chain-id"];
      let gateway = opts.gateway;
      let intentId = opts["intent-id"];
      if (src) {
        let raw;
        try { raw = JSON.parse(readFileSync(resolve(src), "utf8")); } catch (e) { die(`cannot read ${src}: ${e.message}`); }
        const isBundle = raw && raw.kind === BUNDLE_KIND;
        const doc = isBundle ? raw.doc : raw;
        const expectOp = resolveCliExpect(opts, "sign");
        const v = guard(() => verifyAgentIntent(doc, {
          expectFingerprint: expectOp?.fingerprint ?? null,
          expectChainId: chainId ?? null,
          expectGateway: gateway ?? null,
          expectOperator: opts.operator ?? null,
          isRevoked,
        }));
        if (isBundle && (raw.pqAttestation !== v.pqAttestation || raw.intentId !== v.digest)) {
          die(`${basename(src)}: bundle header does not match its signed document`);
        }
        chainId = v.intent.chainId;
        gateway = v.intent.gateway;
        intentId = v.digest;
      }
      if (!intentId || !chainId || !gateway || !opts.guardian) {
        die("erc3643 approve needs --guardian 0x.. and either a <bundle.json|doc.json> or --intent-id 0x.. --chain-id N --gateway 0x..");
      }
      if (!Number.isInteger(ttl) || ttl < 60 || ttl > 30 * 86400) {
        die("ttl must be an integer between 60 and 2592000 seconds");
      }
      const flower = loadFlower(file, await promptHidden("Passphrase: "));
      const fp = identityFingerprint(flower);
      if (!fp) die("this flower has no ML-DSA-87 identity (run kf migrate)");
      if (isRevoked(fp)) die(`guardian identity ${fp} is revoked in the local CRL`);
      const evidence = (opts.evidence ?? []).map((spec) => {
        const eq = spec.indexOf("=");
        if (eq < 1) die(`--evidence must be label=FILE (got "${spec}")`);
        const label = spec.slice(0, eq);
        const path = resolve(spec.slice(eq + 1));
        let content;
        try { content = readFileSync(path); } catch { die(`cannot read evidence file ${path}`); }
        return { label, digest: evidenceDigest(content, { suiteId: flower.suite }) };
      });
      const nowMs = Date.now();
      const decision = opts.veto ? "VETO" : "APPROVE";
      const deadline = String(Math.floor(nowMs / 1000) + ttl);
      const signed = guard(() => signGuardianApproval(
        flower,
        { chainId, gateway, guardian: opts.guardian, intentId, decision, deadline },
        { reason: opts.reason, evidence, now: nowMs, l1Auth: Boolean(opts.l1) },
      ));
      const bundle = {
        kind: APPROVAL_BUNDLE_KIND,
        intentId: signed.doc.intentId,
        decision,
        pqApprovalAttestation: signed.pqApprovalAttestation,
        approvalDigest: signed.digest,
        safeMessageHash: signed.safeMessageHash,
        pqFingerprint: signed.fingerprint,
        doc: signed.doc,
        typedData: signed.typedData,
        safeMessageTypedData: signed.safeMessageTypedData,
        directCalldata: signed.directCalldata,
        ...(signed.l1Auth ? { l1Auth: signed.l1Auth } : {}),
      };
      const outPath = opts.out
        ? resolve(opts.out)
        : join(outbox, `${Date.now()}-${decision.toLowerCase()}-${signed.doc.intentId.slice(2, 10)}.approval.json`);
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, `${JSON.stringify(bundle, null, 2)}\n`, { mode: 0o644 });
      const out = { ...bundle, bundlePath: outPath };
      if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }
      ok(`${decision} signed by guardian ${out.pqFingerprint} for intent ${out.intentId}`);
      console.log(`  bundle:                ${outPath}`);
      console.log(`  pqApprovalAttestation: ${out.pqApprovalAttestation}`);
      console.log(`  approval digest:       ${out.approvalDigest}   (EIP-712 digest for approveBySig)`);
      console.log(`  direct calldata:       ${out.directCalldata}`);
      return;
    }

    case "verify-approval": {
      const src = pos[2];
      if (!src) die("erc3643 verify-approval needs an approval bundle or document");
      let raw;
      try { raw = JSON.parse(readFileSync(resolve(src), "utf8")); } catch (e) { die(`cannot read ${src}: ${e.message}`); }
      const isBundle = raw && raw.kind === APPROVAL_BUNDLE_KIND;
      const doc = isBundle ? raw.doc : raw;
      const expect = resolveCliExpect(opts, "sign");
      const { isRevoked } = cliRevocationChecker(opts);
      const v = guard(() => verifyGuardianApproval(doc, {
        expectFingerprint: expect?.fingerprint ?? null,
        expectChainId: opts["chain-id"] ?? null,
        expectGateway: opts.gateway ?? null,
        expectGuardian: opts.guardian ?? null,
        expectIntentId: opts["intent-id"] ?? null,
        expectDecision: opts.decision ?? null,
        isRevoked,
      }));
      if (isBundle && (
        raw.pqApprovalAttestation !== v.pqApprovalAttestation
        || raw.approvalDigest !== v.digest
        || raw.intentId !== v.approval.intentId
        || raw.decision !== v.approval.decision
      )) {
        die(`${basename(src)}: approval bundle header does not match its signed document`);
      }
      let matched = null;
      if (opts.event) {
        let ev;
        try { ev = JSON.parse(readFileSync(resolve(opts.event), "utf8")); } catch (e) { die(`cannot read --event: ${e.message}`); }
        matched = guard(() => matchApprovalEvent(v, ev));
      }
      const directCalldata = v.approval.decision === "VETO"
        ? encodeVetoPqCalldata(v.approval.intentId, v.pqApprovalAttestation)
        : encodeApprovePqCalldata(v.approval.intentId, v.pqApprovalAttestation);
      const approveBySigCalldata = opts.sig != null
        ? guard(() => encodeApproveBySigCalldata(v.approval, v.pqApprovalAttestation, opts.sig))
        : null;
      const out = {
        valid: true,
        decision: v.approval.decision,
        signer: v.fingerprint,
        issuedAt: v.issuedAt,
        chainId: v.approval.chainId,
        gateway: v.approval.gateway,
        guardian: v.approval.guardian,
        intentId: v.approval.intentId,
        deadline: v.approval.deadline,
        reason: v.reason,
        evidence: v.evidence,
        pqApprovalAttestation: v.pqApprovalAttestation,
        approvalDigest: v.digest,
        safeMessageHash: safeMessageHash({ chainId: v.approval.chainId, safe: v.approval.guardian, digest: v.digest }),
        eventMatched: matched,
        directCalldata,
        approveBySigCalldata,
      };
      if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }
      ok(`valid ${out.decision} approval signed by guardian ${out.signer} at ${out.issuedAt}${expect ? " (pinned)" : " (signer NOT pinned: pass --expect)"}`);
      console.log(`  intent id:             ${out.intentId}`);
      console.log(`  reason:                ${out.reason || "(none)"}`);
      console.log(`  pqApprovalAttestation: ${out.pqApprovalAttestation}`);
      if (matched) console.log("  on-chain event:        MATCHES (intentId, guardian, attestation and bound fingerprint)");
      if (approveBySigCalldata) console.log(`  approveBySig calldata: ${approveBySigCalldata}`);
      return;
    }

    case "serve": {
      let localPolicy = {};
      if (opts["desk-policy"]) {
        try { localPolicy = JSON.parse(readFileSync(resolve(opts["desk-policy"]), "utf8")); } catch (e) { die(`cannot read --desk-policy: ${e.message}`); }
      }
      // stdout is the MCP channel, so never prompt on it.
      if (process.env.KEYFLOWER_PASSPHRASE == null) die("erc3643 serve needs KEYFLOWER_PASSPHRASE (stdout carries MCP, so it cannot prompt)");
      const flower = loadFlower(file, process.env.KEYFLOWER_PASSPHRASE);
      const { isRevoked } = cliRevocationChecker(opts);
      const desk = guard(() => createIntentDesk({ flower, chainId: opts["chain-id"], gateway: opts.gateway, operator: opts.operator, statePath, outbox, localPolicy, ttlSec: ttl, l1Auth: Boolean(opts.l1), isRevoked }));
      process.stderr.write(`kf erc3643: intent desk for ${desk.fingerprint} on chain ${opts["chain-id"]} (outbox ${outbox})\n`);
      await serveStdio(desk);
      return;
    }

    case "index": {
      if (!opts.gateway) die("erc3643 index needs --gateway 0x..");
      if (!opts.rpc && !opts.logs) die("erc3643 index needs --rpc URL or --logs FILE");
      const storePath = resolve(opts.store || `${home}/erc3643-audit.jsonl`);
      const indexStatePath = opts.state ? resolve(opts.state) : null;
      const docs = opts.docs && opts.docs.length > 0 ? opts.docs : [outbox];
      const { isRevoked } = cliRevocationChecker(opts);
      const confirmations = opts.confirmations === undefined ? 0 : Number(opts.confirmations);
      const fromBlock = opts["from-block"] === undefined ? null : Number(opts["from-block"]);
      const toBlock = opts["to-block"] === undefined ? null : Number(opts["to-block"]);
      const intervalMs = opts.interval === undefined ? 5000 : Number(opts.interval);
      if (!Number.isInteger(intervalMs) || intervalMs < 200) die("--interval must be an integer >= 200 ms");

      let rawLogs = null;
      if (opts.logs) {
        try { rawLogs = JSON.parse(readFileSync(resolve(opts.logs), "utf8")); }
        catch (e) { die(`cannot read --logs ${opts.logs}: ${e.message}`); }
        if (!Array.isArray(rawLogs)) die("--logs file must contain a JSON array of raw RPC log objects");
      }

      let sink = null;
      if (opts.zgres) {
        const apiKey = opts["zgres-token"] ?? process.env.ZGRES_API_KEY;
        if (!apiKey) die("--zgres requires --zgres-token TOKEN or ZGRES_API_KEY env var");
        const ringHint = opts.ring ?? "core";
        const tierHint = opts.tier === undefined ? 2 : Number(opts.tier);
        sink = guard(() => createZgresSink({ baseUrl: opts.zgres, apiKey, ringHint, tierHint }));
      }

      const runPass = async () => {
        try {
          return await indexGatewayEvents({
            rpc: opts.rpc ?? null,
            rawLogs,
            gateway: opts.gateway,
            chainId: opts["chain-id"] ?? null,
            fromBlock,
            toBlock,
            confirmations,
            docs,
            isRevoked,
            storePath,
            statePath: indexStatePath,
            sink,
          });
        } catch (e) {
          die(e?.message || String(e));
        }
      };

      const printSummary = (res) => {
        if (opts.json) {
          console.log(JSON.stringify({ ...res, storePath }, null, 2));
          return;
        }
        ok(`indexed ${res.indexed} new, ${res.upgraded} upgraded, ${res.skipped} skipped (blocks ${res.fromBlock}..${res.toBlock}, total ${res.totalRecords})`);
        console.log(`  store:  ${storePath}`);
        if (sink) console.log(`  zgres:  ${res.sinkIngested} ingested${res.sinkErrors.length ? `, ${res.sinkErrors.length} error(s)` : ""}`);
        if (res.diagnostics.length > 0) {
          console.log(`  doc diagnostics: ${res.diagnostics.length} file(s) rejected/unreadable`);
        }
      };

      const first = await runPass();
      printSummary(first);
      if (opts.watch) {
        if (!opts.rpc) die("--watch requires --rpc URL");
        let busy = false;
        const timer = setInterval(async () => {
          if (busy) return;
          busy = true;
          try {
            const res = await indexGatewayEvents({
              rpc: opts.rpc,
              gateway: opts.gateway,
              chainId: opts["chain-id"] ?? null,
              confirmations,
              docs,
              isRevoked,
              storePath,
              statePath: indexStatePath,
              sink,
            });
            if (res.indexed > 0 || res.upgraded > 0 || res.sinkIngested > 0 || res.sinkErrors.length > 0) {
              printSummary(res);
            }
          } catch (e) {
            process.stderr.write(`kf erc3643 index error: ${e?.message || String(e)}\n`);
          } finally {
            busy = false;
          }
        }, intervalMs);
        await new Promise((done) => {
          const stop = () => { clearInterval(timer); done(); };
          process.once("SIGINT", stop);
          process.once("SIGTERM", stop);
        });
      }
      return;
    }

    case "audit":
    case "query": {
      const question = pos.slice(2).join(" ").trim() || null;
      if (opts.zgres) {
        if (!question) die("erc3643 audit --zgres requires a question argument");
        const apiKey = opts["zgres-token"] ?? process.env.ZGRES_API_KEY;
        if (!apiKey) die("--zgres requires --zgres-token TOKEN or ZGRES_API_KEY env var");
        const z = guard(() => createZgresSink({ baseUrl: opts.zgres, apiKey }));
        let res;
        try { res = await z.recall(question); }
        catch (e) { die(e?.message || String(e)); }
        if (opts.json) { console.log(JSON.stringify(res, null, 2)); return; }
        console.log(res.answer || "(no answer)");
        if (res.citationIds.length > 0) console.log(`\nCitations (zgres note ids): ${res.citationIds.join(", ")}`);
        return;
      }
      const storePath = resolve(opts.store || `${home}/erc3643-audit.jsonl`);
      const records = guard(() => loadAuditStore(storePath));
      const report = guard(() => explainAudit(records, {
        question,
        address: opts.address ?? null,
        token: opts.token ?? null,
        intentId: opts["intent-id"] ?? null,
        action: opts.action ?? null,
        fingerprint: opts.fingerprint ?? null,
      }));
      if (opts.json) { console.log(JSON.stringify(report, null, 2)); return; }
      console.log(report.summary);
      if (report.freezeState) {
        console.log(`\nCurrent freeze state: addressFrozen=${report.freezeState.addressFrozen}, partialFrozenAmount=${report.freezeState.partialFrozenAmount}`);
      }
      if (report.citations.length > 0) {
        console.log("\nCitations:");
        for (const c of report.citations) {
          console.log(`  ${c.id} ${c.sourceUri}`);
          console.log(`      event=${c.event} block=${c.blockNumber} pq=${c.pqStatus}${c.pqFingerprint ? ` signer=${c.pqFingerprint}` : ""}`);
          if (c.pqAttestation) console.log(`      pqAttestation=${c.pqAttestation}`);
        }
      }
      return;
    }

    default:
      die(`unknown erc3643 subcommand "${sub}" (try: kf erc3643 info|prepare|verify|approve|verify-approval|serve|index|audit)`);
  }
}
