// KEYflower Agent Wallet health harness: live link probes (read-only).
//
// Points at a deployed pilot (the `keyflower/agent-wallet-deployment/v1`
// manifest from contracts/scripts/deploy-wallet-fuji.mjs) and checks every link
// it can without a key: RPC, EntryPoint, install, wire format, session,
// what the module would decide for a spend right now (and whether that agrees
// with the M1 JS policy engine), budget headroom, funds, the owner approval
// loop (from an incremental event scan) and, if given, the desk outbox.
// It never signs, never sends a transaction, and never reads a key file.
import { ethers } from "ethers";
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import * as W from "../../agent/wallet.mjs";
import { walletArtifact } from "./wallet-fuzz.mjs";
import { readSession } from "../scripts/wallet-relay.mjs";
import { runWalletAudit } from "../../agent/wallet-audit.mjs";
import { LIVE_LINKS, createLinkRecorder, THROTTLED } from "./links.mjs";

export const CANONICAL_ENTRYPOINT_V07 = "0x0000000071727de22e5e9d8baf0edac6f37da032";
const LOG_CHUNK = 2048; // first try; shrinks to the RPC's advertised cap (public Fuji: 100 blocks)
const MAX_CHUNKS_PER_RUN = 300;
const PACE_MS = 350; // stay under public RPC rate limits
const sleep = (ms) => new Promise((r) => setTimeout(r, ms)); // the cursor persists, so a long backlog finishes over several runs
const STATUS = ["None", "Pending", "Approved", "Rejected", "Executed"];

export const LIVE_THRESHOLDS = Object.freeze({
  rpcLatencyMs: 2500, // slower than this: degraded
  headAgeSec: 180, // chain head older than this: degraded
  sessionWarnSec: 3 * 86400, // session expires within this: degraded
  ownerResponseSec: 30 * 60, // a live proposal waiting longer than this: degraded
  outboxStuckSec: 15 * 60, // a queued bundle older than this: degraded
});

export async function probeLiveLinks({
  manifest, policy = null, outbox = null, rpc, stateDir, thresholds = LIVE_THRESHOLDS, log = () => {},
} = {}) {
  const rec = createLinkRecorder(LIVE_LINKS);
  const { probe, skip } = rec;
  if (!manifest) {
    for (const l of LIVE_LINKS) skip(l.id, "no deployment manifest given (--manifest)");
    return { links: rec.finish(), facts: {} };
  }
  const m = manifest;
  const chainId = BigInt(m.chainId);
  const provider = new ethers.JsonRpcProvider(rpc, Number(chainId), { staticNetwork: true, cacheTimeout: -1 });
  const mod = new ethers.Contract(m.module, walletArtifact("KeyflowerSpendModule").abi, provider);
  const acct = new ethers.Contract(m.account, walletArtifact("TestERC7579Account").abi, provider);
  const erc20 = new ethers.Contract(m.stablecoin.address, ["function balanceOf(address) view returns (uint256)"], provider);
  const pol = policy ? W.normalizeSpendPolicy(policy) : null;
  const facts = { network: m.network, chainId: m.chainId, module: m.module, account: m.account };
  let head = null;

  await probe("live-rpc", async (check, met) => {
    const t = performance.now();
    const net = await provider.send("eth_chainId", []);
    met.latencyMs = Math.round(performance.now() - t);
    check("RPC answers on the manifest's chain", "pass", BigInt(net) === chainId, `rpc ${BigInt(net)}, manifest ${chainId}`);
    head = await provider.getBlock("latest");
    met.headBlock = head.number;
    met.headAgeSec = Math.max(0, Math.round(Date.now() / 1000 - head.timestamp));
    check(`RPC latency under ${thresholds.rpcLatencyMs} ms`, "soft", met.latencyMs < thresholds.rpcLatencyMs, `${met.latencyMs} ms`);
    check(`chain head fresher than ${thresholds.headAgeSec}s`, "soft", met.headAgeSec < thresholds.headAgeSec, `${met.headAgeSec}s`);
  });
  // The desk outbox is local: measurable even when the RPC is not.
  async function probeOutbox() {
  if (!outbox) skip("live-outbox", "no desk outbox given (--outbox)");
  else {
    await probe("live-outbox", async (check, met) => {
      check("outbox directory exists", "pass", existsSync(outbox), outbox);
      const list = (d, suffix) => (existsSync(d) ? readdirSync(d).filter((f) => f.endsWith(suffix)) : []);
      const queued = list(outbox, ".spend.json");
      met.queued = queued.length;
      met.sent = list(join(outbox, "sent"), ".spend.json").length;
      met.proposed = list(join(outbox, "proposed"), ".spend.json").length;
      met.rejected = list(join(outbox, "rejected"), ".spend.json").length;
      met.decisionsQueued = list(join(outbox, "decisions"), ".decision.json").length;
      met.decisionsDone = list(join(outbox, "decisions", "done"), ".decision.json").length;
      met.decisionsRejected = list(join(outbox, "decisions", "rejected"), ".decision.json").length;
      const ages = [...queued.map((f) => join(outbox, f)), ...list(join(outbox, "decisions"), ".decision.json").map((f) => join(outbox, "decisions", f))]
        .map((f) => Date.now() / 1000 - statSync(f).mtimeMs / 1000);
      met.oldestQueuedSec = ages.length ? Math.round(Math.max(...ages)) : 0;
      check(`nothing queued longer than ${thresholds.outboxStuckSec / 60} min (relayer is draining)`, "soft", met.oldestQueuedSec <= thresholds.outboxStuckSec, `${met.queued + met.decisionsQueued} queued, oldest ${Math.round(met.oldestQueuedSec / 60)} min`);
    });
  }
  }
  if (!head) {
    for (const l of LIVE_LINKS) if (l.id !== "live-rpc" && l.id !== "live-outbox") skip(l.id, "RPC unreachable");
    await probeOutbox();
    return { links: rec.finish(), facts };
  }
  const nowSec = BigInt(head.timestamp);

  await probe("live-entrypoint", async (check) => {
    check("EntryPoint has code", "pass", (await provider.getCode(m.entryPoint)) !== "0x", m.entryPoint);
    check("EntryPoint is the canonical v0.7 address", "soft", m.entryPoint.toLowerCase() === CANONICAL_ENTRYPOINT_V07, m.entryPoint);
    check("account trusts that EntryPoint", "pass", (await acct.entryPoint()).toLowerCase() === m.entryPoint.toLowerCase());
  });

  await probe("live-install", async (check, met) => {
    check("module has code", "pass", (await provider.getCode(m.module)) !== "0x");
    check("installed as validator", "pass", await acct.isModuleInstalled(1, m.module, "0x"));
    check("installed as executor", "pass", await acct.isModuleInstalled(2, m.module, "0x"));
    check("module initialized for the account", "pass", await mod.isInitialized(m.account));
    met.paused = await mod.paused(m.account);
    met.generation = Number(await mod.accountGeneration(m.account));
    check("account not paused by the owner", "soft", !met.paused, met.paused ? "paused (owner kill switch)" : "");
  });

  await probe("live-wire", async (check, met) => {
    met.codeHash = ethers.keccak256(await provider.getCode(m.module));
    facts.moduleCodeHash = met.codeHash;
    check("EIP-712 domain separator == M1", "pass", (await mod.DOMAIN_SEPARATOR()) === W.spendDomainSeparator({ chainId, module: m.module }));
    check("typehashes == M1", "pass", (await mod.SPEND_TYPEHASH()) === W.SPEND_TYPEHASH && (await mod.USEROP_TYPEHASH()) === W.SPEND_USEROP_TYPEHASH && (await mod.DECISION_TYPEHASH()) === W.SPEND_DECISION_TYPEHASH);
    // A module from before account caps has every other bit, but not that one.
    const capBit = BigInt(W.violationMask(["OVER_ACCOUNT_WINDOW"]));
    const hasCaps = await mod.V_OVER_ACCOUNT_WINDOW().then(() => true, () => false);
    check("approvable verdict mask == M1", "pass", (await mod.APPROVABLE_MASK()) === (hasCaps ? W.APPROVABLE_VIOLATION_MASK : W.APPROVABLE_VIOLATION_MASK & ~capBit));
    check("module can cap all agents together (setAccountCap)", "soft", hasCaps, hasCaps ? "" : "deployed before account caps: redeploy to use them");
  });

  let session = null;
  if (!pol) {
    for (const id of ["live-session", "live-verdict", "live-budget"]) skip(id, "no spend policy given (--policy)");
  } else {
    await probe("live-session", async (check, met) => {
      const s = await readSession(provider, m.module, m.account, pol.agent);
      session = s;
      met.gasAllowanceWei = s.gasAllowance === null ? null : s.gasAllowance.toString();
      met.nonce = s.nonce.toString();
      met.expiresInSec = Number(s.expiresAt - nowSec);
      check("session registered and active", "pass", s.serial !== 0n && s.active, s.active ? "" : "suspended or never set");
      check("session generation is the account's current one", "pass", s.generation === (await mod.accountGeneration(m.account)));
      check("on-chain policyHash == the policy file", "pass", s.policyHash.toLowerCase() === W.spendPolicyHash(pol), s.policyHash);
      check("PQ fingerprint not revoked", "pass", !(await mod.pqRevoked(s.pqFingerprint, m.account)), s.pqFingerprint);
      check("module refuses agent UserOps beyond a gas allowance (M7)", "refuse", s.gasAllowance !== null, s.gasAllowance === null ? "pre-M7 module: the session key can spend the whole account on gas fees; redeploy" : `${ethers.formatEther(s.gasAllowance)} AVAX left`);
      check("session not expired", "pass", s.expiresAt > nowSec, `expires ${new Date(Number(s.expiresAt) * 1000).toISOString()}`);
      check(`session valid for more than ${Math.round(thresholds.sessionWarnSec / 86400)} days`, "soft", met.expiresInSec > thresholds.sessionWarnSec, `${(met.expiresInSec / 86400).toFixed(1)} days left`);
    });

    await probe("live-verdict", async (check, met) => {
      const s = session ?? await readSession(provider, m.module, m.account, pol.agent);
      const native = pol.assets.find((a) => a.asset === W.NATIVE_ASSET);
      const payee = pol.payees[0];
      if (!payee || !native) { check("policy has an allowlisted payee and a native budget", "soft", false); return; }
      const base = { chainId: m.chainId, module: m.module, account: m.account, agent: pol.agent, action: "PAY", to: payee, nonce: s.nonce.toString(), deadline: String(nowSec + 60n) };
      const att = ethers.hexlify(ethers.randomBytes(32));
      const used = (await mod.getBudget(m.account, pol.agent, W.NATIVE_ASSET)).spentThisWindow;
      const spent = used > 0n ? [{ asset: W.NATIVE_ASSET, amount: used.toString(), at: nowSec.toString() }] : [];
      // A cap the owner set for all agents counts too (null on a module without caps).
      const cap = await mod.getAccountCap(m.account, W.NATIVE_ASSET).catch(() => null);
      const accountCaps = cap && cap.windowSeconds > 0n ? [{ asset: W.NATIVE_ASSET, perWindow: cap.perWindow, windowSeconds: cap.windowSeconds, spent: cap.spentThisWindow }] : [];
      const verdict = async (fields) => {
        const onchain = BigInt(await provider.call({ to: m.module, data: W.encodePreviewSpendCalldata(fields, att) }));
        const js = W.evaluateSpend(fields, pol, { reason: "health probe", spent, accountCaps, expectNonce: s.nonce.toString(), now: Number(nowSec) * 1000 });
        return { onchain, js: W.violationMask(js, { onChainOnly: true }), codes: W.violationsFromMask(onchain) };
      };
      const small = await verdict({ ...base, amount: "1" });
      met.smallSpend = small.codes.join(",") || "allow";
      check("a 1-wei in-policy PAY would execute right now", "pass", small.onchain === 0n, small.codes.join(","));
      const stranger = await verdict({ ...base, to: ethers.Wallet.createRandom().address, amount: "1" });
      check("a PAY to a non-allowlisted payee would NOT execute autonomously", "refuse", (stranger.onchain & (1n << 12n)) !== 0n, stranger.codes.join(","));
      const big = await verdict({ ...base, amount: (BigInt(native.perTx) + 1n).toString() });
      check("a PAY over the per-tx cap would NOT execute autonomously", "refuse", (big.onchain & (1n << 14n)) !== 0n, big.codes.join(","));
      check("on-chain verdicts == M1 JS policy engine (all three)", "pass", small.onchain === small.js && stranger.onchain === stranger.js && big.onchain === big.js,
        `chain [${[small, stranger, big].map((v) => v.onchain)}] js [${[small, stranger, big].map((v) => v.js)}]`);
    });

    await probe("live-budget", async (check, met) => {
      met.assets = [];
      for (const a of pol.assets) {
        const b = await mod.getBudget(m.account, pol.agent, a.asset);
        const remaining = b.perWindow > b.spentThisWindow ? b.perWindow - b.spentThisWindow : 0n;
        met.assets.push({ asset: a.label ?? a.asset, perTx: b.perTx.toString(), perWindow: b.perWindow.toString(), spent: b.spentThisWindow.toString(), remaining: remaining.toString(), windowSeconds: Number(b.windowSeconds) });
        check(`${a.label ?? a.asset}: on-chain budget == policy`, "pass", b.perTx === BigInt(a.perTx) && b.perWindow === BigInt(a.perWindow) && b.windowSeconds === BigInt(a.windowSeconds));
        check(`${a.label ?? a.asset}: a full per-tx payment still fits this window`, "soft", remaining >= b.perTx, `${remaining} of ${b.perWindow} left`);
      }
    });
  }

  await probe("live-funds", async (check, met) => {
    const native = await provider.getBalance(m.account);
    const deposit = await new ethers.Contract(m.entryPoint, ["function balanceOf(address) view returns (uint256)"], provider).balanceOf(m.account);
    const tok = await erc20.balanceOf(m.account);
    met.native = ethers.formatEther(native);
    met.entryPointDeposit = ethers.formatEther(deposit);
    met[m.stablecoin.symbol] = ethers.formatUnits(tok, m.stablecoin.decimals);
    const nPerTx = pol ? BigInt(pol.assets.find((a) => a.asset === W.NATIVE_ASSET)?.perTx ?? 0) : 0n;
    const tPerTx = pol ? BigInt(pol.assets.find((a) => a.asset === m.stablecoin.address.toLowerCase())?.perTx ?? 0) : 0n;
    check("account holds native coin", "pass", native > 0n, met.native);
    check("native covers one full per-tx payment", "soft", native >= nPerTx, `${met.native} vs perTx ${ethers.formatEther(nPerTx)}`);
    check(`account holds ${m.stablecoin.symbol}`, "soft", tok > 0n, met[m.stablecoin.symbol]);
    check(`${m.stablecoin.symbol} covers one full per-tx payment`, "soft", tok >= tPerTx, `${met[m.stablecoin.symbol]} vs perTx ${ethers.formatUnits(tPerTx, m.stablecoin.decimals)}`);
  });

  // Owner approval loop: incremental scan of the module's events for this account.
  await probe("live-owner-loop", async (check, met) => {
    const cursorFile = stateDir ? join(stateDir, `events-${m.chainId}-${m.module}-${m.account}.json`) : null;
    const st = cursorFile && existsSync(cursorFile) ? JSON.parse(readFileSync(cursorFile, "utf8"))
      : { from: Number(m.deployedAtBlock ?? head.number - 10_000), events: [] };
    const topics = [null, ethers.zeroPadValue(m.account, 32)];
    let from = st.from, chunks = 0, span = st.span ?? LOG_CHUNK;
    const EVENTS = new Set(["SpendExecuted", "SpendProposed", "ProposalApproved", "ProposalRejected", "ProposalDecided", "ProposalExecuted", "AgentSuspended", "AccountPaused", "SessionSet", "PqFingerprintRevoked"]);
    while (from <= head.number && chunks < MAX_CHUNKS_PER_RUN) {
      const to = Math.min(from + span - 1, head.number);
      let logs;
      try {
        if (chunks) await sleep(PACE_MS);
        logs = await provider.getLogs({ address: m.module, fromBlock: from, toBlock: to, topics });
      } catch (e) {
        const msg = String(e?.error?.message ?? e?.message ?? "");
        const cap = msg.match(/maximum of (\d+) blocks/i);
        if (cap && Number(cap[1]) < span) { span = Number(cap[1]); continue; }
        // Throttled by a public RPC: keep what we have, resume next run.
        if (THROTTLED.test(msg)) { met.throttled = msg.slice(0, 80); break; }
        throw e;
      }
      const found = [];
      for (const l of logs) {
        let p; try { p = mod.interface.parseLog(l); } catch { continue; }
        if (!p || !EVENTS.has(p.name)) continue;
        const ts = (await provider.getBlock(l.blockNumber)).timestamp;
        found.push({ name: p.name, block: l.blockNumber, ts, tx: l.transactionHash, intentId: p.args.intentId ?? null });
      }
      st.events.push(...found);
      from = to + 1; chunks++;
      st.from = from; st.span = span;
      if (cursorFile && (found.length || chunks % 20 === 0)) { mkdirSync(dirname(cursorFile), { recursive: true }); writeFileSync(cursorFile, JSON.stringify(st, null, 2)); }
    }
    st.from = from;
    st.span = span;
    met.logSpan = span;
    met.scannedTo = from - 1;
    met.behindBlocks = Math.max(0, head.number - (from - 1));
    if (cursorFile) { mkdirSync(dirname(cursorFile), { recursive: true }); writeFileSync(cursorFile, JSON.stringify(st, null, 2)); }
    const count = (n) => st.events.filter((e) => e.name === n).length;
    met.events = Object.fromEntries([...EVENTS].map((n) => [n, count(n)]).filter(([, c]) => c));
    const proposed = st.events.filter((e) => e.name === "SpendProposed");
    const decidedAt = new Map(st.events.filter((e) => ["ProposalApproved", "ProposalRejected"].includes(e.name)).map((e) => [e.intentId, e.ts]));
    const lat = proposed.filter((p) => decidedAt.has(p.intentId)).map((p) => decidedAt.get(p.intentId) - p.ts).sort((a, b) => a - b);
    met.approvalLatencySec = lat.length ? { median: lat[Math.floor(lat.length / 2)], max: lat[lat.length - 1], n: lat.length } : null;
    let waiting = 0, oldest = 0, expiredUndecided = 0;
    for (const p of proposed) {
      const pr = await mod.getProposal(m.account, p.intentId);
      const s = STATUS[Number(pr.status)];
      if (s !== "Pending") continue;
      if (BigInt(pr.deadline) < nowSec) { expiredUndecided++; continue; }
      waiting++; oldest = Math.max(oldest, Number(nowSec) - p.ts);
    }
    met.waitingOnOwner = waiting;
    met.expiredUndecided = expiredUndecided;
    check("event scan caught up with the chain head", "soft", met.behindBlocks === 0, `${met.behindBlocks} blocks behind (continues next run)`);
    check(`no live proposal waiting on the owner longer than ${thresholds.ownerResponseSec / 60} min`, "soft", waiting === 0 || oldest <= thresholds.ownerResponseSec, `${waiting} waiting, oldest ${Math.round(oldest / 60)} min`);
    check("every executed approval was approved first", "refuse", st.events.filter((e) => e.name === "ProposalExecuted").every((e) => st.events.some((a) => a.name === "ProposalApproved" && a.intentId === e.intentId && a.block <= e.block)));
  });

  await probeOutbox();

  // Threat model F5/F8: the module does not verify ML-DSA-87 on-chain, so a
  // leaked session key could spend with no PQ document. Cross-check every
  // spend and owner decision against the desk outbox (agent/wallet-audit.mjs).
  if (!outbox) skip("live-pq-attestation", "no desk outbox given (--outbox)");
  else {
    await probe("live-pq-attestation", async (check, met) => {
      const store = stateDir ? join(stateDir, `audit-${m.chainId}-${m.module}-${m.account}.events.jsonl`.toLowerCase()) : null;
      const firstRun = !store || !existsSync(`${store}.state.json`);
      const a = await runWalletAudit({
        rpc: (method, params) => provider.send(method, params), chainId: m.chainId, module: m.module, account: m.account,
        outbox, store, fromBlock: firstRun ? Number(m.deployedAtBlock ?? head.number - 10_000) : null, span: LOG_CHUNK,
      });
      met.spends = a.spends;
      met.attestedSpends = a.attestedSpends;
      met.alerts = a.alerts.map((r) => ({ code: r.code, tx: r.txHash, block: r.blockNumber }));
      met.invalidOutboxDocs = a.outbox.invalid;
      met.behindBlocks = Math.max(0, a.scan.head - a.scan.to);
      check("every on-chain spend and owner decision cites a verified ML-DSA-87 document", "refuse", a.clean,
        a.clean ? `${a.attestedSpends}/${a.spends} spends attested` : a.alerts.map((r) => `${r.code} ${r.txHash}`).join("; "));
      check("every outbox document verifies", "soft", a.outbox.invalid === 0, `${a.outbox.invalid} invalid`);
      check("attestation scan caught up with the chain head", "soft", a.scan.caughtUp, `${met.behindBlocks} blocks behind${a.scan.throttled ? " (RPC throttled)" : ""}`);
    });
  }
  return { links: rec.finish(), facts };
}
