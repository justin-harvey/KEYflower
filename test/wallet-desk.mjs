// KEYflower Agent Wallet M3 — the wallet desk (`npm run test:wallet-desk`).
//
// Zero-dependency. Covers the MCP tool surface, M1 verdicts at the desk
// (refuse signs nothing and keeps the nonce; needs-approval is signed and
// queued), nonce recovery from the relayer's outbox folders, the strict
// on-chain session gate (with a scripted chain reader), the JSON-RPC reader's
// decoding, MCP JSON-RPC handling, the tunnel tool policy, and the real
// `kf wallet` CLI including `kf wallet serve` over stdio. The EVM end-to-end
// pipeline (tunnel → desk → relayer → module → balance) is
// contracts/test/wallet-pipeline.test.mjs.

import { mkdtempSync, writeFileSync, readFileSync, existsSync, mkdirSync, renameSync, rmSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, basename } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync, spawn } from "node:child_process";
import { plant, identityFingerprint } from "../keyflower.mjs";
import { fingerprintToBytes16, functionSelector, ZERO_ADDRESS } from "../agent/intent-core.mjs";
import { createMcpPolicy } from "../tunnel/mcp-policy.mjs";
import {
  POLICY_KIND, NATIVE_ASSET, SPEND_ACTIONS, SPEND_VIOLATIONS, spendDigest, verifySpendIntent, spendPolicyHash,
  decisionOfMask, encodePreviewSpendCalldata, spendUserOpTypedData, spendUserOpDigest, APPROVABLE_VIOLATION_MASK,
} from "../agent/wallet.mjs";
import {
  createWalletDesk, walletTools, handleWalletRpc, SPEND_BUNDLE_KIND, OUTBOX_DIRS, WALLET_DESK_SERVER_NAME,
  DECISION_BUNDLE_KIND, DECISION_DIRS, OWNER_TOOL_NAMES, RELAYER_TOOL_NAMES,
} from "../agent/wallet-mcp.mjs";
import { signSpendApproval, verifySpendApproval, APPROVAL_KIND } from "../agent/wallet.mjs";
import { remoteOutbox } from "../agent/wallet-remote.mjs";
import { signOwnerDecision, verifyApprovalRequest, describeRequest, mcpClientFromStreams } from "../agent/wallet-owner.mjs";
import { PassThrough } from "node:stream";
import { createSpendModuleReader, READER_SELECTORS } from "../agent/wallet-chain.mjs";
import { eip712Digest, eip712DomainSeparator, eip712StructHash } from "../agent/intent-core.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");

let pass = 0, fail = 0;
const check = (cond, msg) => {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
};
const section = (t) => console.log(`\n${t}`);
async function rejects(fn, re, msg) {
  try { await fn(); check(false, `${msg} (did not throw)`); return null; } catch (e) {
    const ok = re.test(e?.message ?? "");
    check(ok, `${msg}${ok ? "" : ` (got: ${e?.message})`}`);
    return e;
  }
}

const A = (n) => `0x${n.toString(16).padStart(40, "0")}`;
const MODULE = A(0x5157), ACCOUNT = A(0xacc7), AGENT = A(0xa6e7), TOKEN = A(0x70c3), TOKEN2 = A(0x70c4), MERCHANT = A(0x3e7c);
const PAYEE1 = A(0xb001), PAYEE2 = A(0xb002), STRANGER = A(0xb0ff);
const BUY = `0x${functionSelector("buy(uint256,bytes)")}`;
const APPROVE = `0x${functionSelector("approve(address,uint256)")}`;
const E18 = 10n ** 18n;
const dir = mkdtempSync(join(tmpdir(), "kf-wallet-desk-"));
const T0 = 1_900_000_800; // seconds; 800 s into an hour window
let clockMs = T0 * 1000;
const now = () => clockMs;

const flower = plant({ label: "wallet-desk-agent" });
const other = plant({ label: "someone-else" });
const FP = identityFingerprint(flower);
const FP16 = fingerprintToBytes16(FP);

const policy = {
  kind: POLICY_KIND, chainId: "43113", module: MODULE, account: ACCOUNT, agent: AGENT,
  expiresAt: String(T0 + 7 * 86400), maxIntentTtlSeconds: 3600,
  assets: [
    { asset: "native", perTx: (1n * E18).toString(), perWindow: (3n * E18).toString(), windowSeconds: 3600, label: "AVAX" },
    { asset: TOKEN, perTx: "100000000", perWindow: "250000000", windowSeconds: 86400, label: "tUSD" },
  ],
  payees: [PAYEE1, PAYEE2],
  calls: [{ target: MERCHANT, selector: BUY, maxValue: (E18 / 2n).toString(), label: "merchant.buy" }],
};
const POLICY_HASH = spendPolicyHash(policy);
const buyData = (n) => `${BUY}${n.toString(16).padStart(64, "0")}${(64).toString(16).padStart(64, "0")}${"0".repeat(64)}`;

// Most sections repeat payments and pile up requests to get at something else, so
// their desks have the H4 guards off. Section H4 uses the defaults that ship.
const GUARDS_OFF = { repeatWindowSeconds: 0, maxOpenRequests: 1_000_000, maxRequestsPerHour: 1_000_000 };
function newDesk(name, extra = {}) {
  const d = join(dir, name);
  return createWalletDesk({ flower, policy, statePath: join(d, "state.json"), outbox: join(d, "outbox"), now, guards: GUARDS_OFF, ...extra });
}
const readBundle = (p) => JSON.parse(readFileSync(p, "utf8"));
const state = (name) => JSON.parse(readFileSync(join(dir, name, "state.json"), "utf8"));
function relayerMoves(name, bundlePath, to) {
  const d = join(dir, name, "outbox", to);
  mkdirSync(d, { recursive: true });
  renameSync(bundlePath, join(d, basename(bundlePath)));
}

// ===========================================================================
section("1. MCP tool surface");
{
  const tools = walletTools();
  const names = tools.map((t) => t.name);
  check(names.join(",") === "wallet_pay,wallet_transfer,wallet_call,wallet_status", `four tools: ${names.join(", ")}`);
  check(SPEND_ACTIONS.every((a) => names.includes(a.tool)), "every SPEND_ACTIONS tool is served");
  check(tools.filter((t) => t.name !== "wallet_status").every((t) => t.inputSchema.required.includes("reason") && t.inputSchema.additionalProperties === false),
    "every spend tool requires a reason and rejects unknown arguments (schema)");
  check(!tools.some((t) => JSON.stringify(t.inputSchema).includes("nonce")), "no tool lets the agent pick its nonce");
}

// ===========================================================================
section("2. In-limit spends are signed and queued (PAY / TRANSFER by label / CALL)");
{
  const desk = newDesk("d2");
  const r = await desk.callTool("wallet_pay", { to: PAYEE1, amount: (E18 / 2n).toString(), reason: "pay invoice INV-7", evidence: [{ label: "invoice", content: "INV-7: 0.5 AVAX" }] });
  check(r.status === "signed" && r.decision === "allow" && r.nonce === "0" && r.violations.length === 0, "wallet_pay 0.5 AVAX to an allowlisted payee: allow, nonce 0");
  const b = readBundle(r.bundlePath);
  check(b.kind === SPEND_BUNDLE_KIND && b.policyHash === POLICY_HASH && b.intentId === r.intentId && b.evidenceContent[0].content === "INV-7: 0.5 AVAX",
    "bundle written to the outbox with kind, policyHash, evidence content");
  const v = verifySpendIntent(b.doc, { expectFingerprint: FP, expectModule: MODULE, expectAccount: ACCOUNT, expectAgent: AGENT, expectChainId: 43113 });
  check(v.digest === r.intentId && v.pqAttestation === r.pqAttestation && v.reason === "pay invoice INV-7" && v.evidence[0].label === "invoice",
    "the bundle's ML-DSA-87 doc verifies (pinned) and binds the same intent id + reason + evidence digest");
  check(spendDigest(v.intent, v.pqAttestation) === r.intentId, "intentId == spendDigest(intent, pqAttestation) (the module's intent id)");
  check(BigInt(r.deadline) === BigInt(T0 + 300), "default deadline = now + 300 s");

  const r2 = await desk.callTool("wallet_transfer", { asset: "tusd", to: PAYEE2, amount: "40000000", reason: "pay supplier" });
  check(r2.decision === "allow" && r2.asset === TOKEN && r2.nonce === "1", "wallet_transfer by policy label (case-insensitive) resolves the token; nonce 1");
  const r3 = await desk.callTool("wallet_call", { target: MERCHANT, data: buyData(42), value: (E18 / 10n).toString(), reason: "buy item 42" });
  check(r3.decision === "allow" && r3.action === "CALL" && r3.nonce === "2", "wallet_call merchant.buy with 0.1 AVAX: allow, nonce 2");
  const r4 = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "tip", ttlSeconds: 3600 });
  check(BigInt(r4.deadline) === BigInt(T0 + 3600), "ttlSeconds up to the policy cap sets the deadline");
  check(state("d2").nextNonce === "4" && state("d2").bundles.length === 4, "state: nextNonce 4, four bundles tracked");
}

// ===========================================================================
section("3. Out-of-policy: refuse signs nothing; over-limit is signed as needs-approval");
{
  const desk = newDesk("d3");
  const e1 = await rejects(() => desk.callTool("wallet_transfer", { asset: TOKEN2, to: PAYEE1, amount: "1", reason: "x" }), /refused: ASSET_NOT_ALLOWED/, "unbudgeted token: refused (ASSET_NOT_ALLOWED)");
  check(e1?.verdict?.decision === "refuse", "refusal carries the verdict");
  await rejects(() => desk.callTool("wallet_call", { target: MERCHANT, data: "0x12345678", reason: "x" }), /CALL_NOT_ALLOWED/, "non-allowlisted selector: refused (CALL_NOT_ALLOWED)");
  await rejects(() => desk.callTool("wallet_call", { target: MERCHANT, data: `${APPROVE}${"0".repeat(128)}`, reason: "x" }), /never grant spending power/, "approve() calldata: refused before any policy check");
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "  " }), /reason/, "blank reason: refused");
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "1" }), /needs "reason"/, "missing reason: refused");
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "x", nonce: "9" }), /does not take "nonce"/, "agent-supplied nonce: refused");
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "1e18", reason: "x" }), /decimal string/, "non-decimal amount: refused");
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "0", reason: "x" }), /non-zero amount/, "zero amount: refused");
  await rejects(() => desk.callTool("wallet_pay", { to: ZERO_ADDRESS, amount: "1", reason: "x" }), /non-zero address/, "zero payee: refused");
  await rejects(() => desk.callTool("wallet_pay", { to: ACCOUNT, amount: "1", reason: "x" }), /may not target the smart account/, "paying the account itself: refused");
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "x", ttlSeconds: 7200 }), /ttlSeconds must be 30\.\.3600/, "ttl beyond the policy cap: refused");
  await rejects(() => desk.callTool("wallet_transfer", { asset: "native", to: PAYEE1, amount: "1", reason: "x" }), /use wallet_pay/, "wallet_transfer of the native coin: refused");
  await rejects(() => desk.callTool("wallet_freeze", {}), /unknown tool/, "unknown tool: refused");
  check(!existsSync(join(dir, "d3", "state.json")), "nothing signed, no nonce consumed by any refusal");

  const r1 = await desk.callTool("wallet_pay", { to: PAYEE1, amount: (2n * E18).toString(), reason: "deposit" });
  check(r1.decision === "needs-approval" && r1.violations.includes("OVER_PER_TX") && r1.nonce === "0", "PAY 2 AVAX (over per-tx 1): signed as needs-approval [OVER_PER_TX]");
  const r2 = await desk.callTool("wallet_pay", { to: STRANGER, amount: "5", reason: "new vendor" });
  check(r2.decision === "needs-approval" && r2.violations.join() === "PAYEE_NOT_ALLOWED" && r2.nonce === "1", "PAY a new payee: needs-approval [PAYEE_NOT_ALLOWED]");
  const r3 = await desk.callTool("wallet_call", { target: MERCHANT, data: buyData(1), value: (E18).toString(), reason: "big order" });
  check(r3.decision === "needs-approval" && r3.violations.join() === "CALL_VALUE_OVER_MAX", "CALL with value over the call max: needs-approval [CALL_VALUE_OVER_MAX]");
  const st = await desk.status();
  check(st.pendingApprovals.length === 3 && st.pendingApprovals.every((p) => p.fate === "queued"), "wallet_status lists the 3 queued approvals");
  check(st.budgets[0].spent === "0", "needs-approval spends are not charged to the window");
}

// ===========================================================================
section("4. Window budgets accumulate at the desk; wallet_status reports them");
{
  const desk = newDesk("d4");
  for (let i = 0; i < 3; i++) await desk.callTool("wallet_pay", { to: PAYEE1, amount: E18.toString(), reason: `rent part ${i}` });
  let st = await desk.status();
  const nat = st.budgets.find((b) => b.label === "AVAX");
  check(st.source === "local" && nat.spent === (3n * E18).toString() && nat.remaining === "0" && nat.maxNextSpend === "0", "three 1-AVAX payments: window spent 3/3, remaining 0");
  check(nat.windowEndsAt === String(Math.floor(T0 / 3600) * 3600 + 3600), "windowEndsAt is the aligned hour boundary");
  const r = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "one more wei" });
  check(r.decision === "needs-approval" && r.violations.join() === "OVER_WINDOW", "a 4th payment in the same hour: needs-approval [OVER_WINDOW]");
  clockMs = (Math.floor(T0 / 3600) * 3600 + 3600 + 5) * 1000; // next window
  const r2 = await desk.callTool("wallet_pay", { to: PAYEE1, amount: E18.toString(), reason: "next hour" });
  check(r2.decision === "allow", "the next aligned window resets the budget: allow");
  st = await desk.status();
  check(st.budgets[0].spent === E18.toString(), "status in the new window: spent 1");
  clockMs = T0 * 1000;
}

// ===========================================================================
section("5. Nonce recovery from the relayer's outbox folders (no chain)");
{
  const desk = newDesk("d5");
  const b0 = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "10", reason: "a" });
  const b1 = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "11", reason: "b" });
  const b2 = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "12", reason: "c" });
  relayerMoves("d5", b0.bundlePath, OUTBOX_DIRS.sent);
  relayerMoves("d5", b1.bundlePath, OUTBOX_DIRS.rejected);
  const r = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "13", reason: "d" });
  check(r.nonce === "1", "nonce 0 executed, nonce 1 rejected by the relayer: the next spend reuses nonce 1 (2 can never land)");
  check(state("d5").bundles.filter((x) => x.nonce === "1").length === 1 && state("d5").nextNonce === "2", "the dead nonce's entry is replaced; nextNonce 2");
  let st = await desk.status();
  check(st.recent.find((x) => x.nonce === "0").fate === "executed" && st.recent.find((x) => x.nonce === "2").fate === "queued", "status shows each bundle's fate (executed / queued)");
  check(st.budgets[0].spent === String(10 + 13 + 12), "dead bundles drop out of the local window ledger");
  relayerMoves("d5", r.bundlePath, OUTBOX_DIRS.sent);
  clockMs = (T0 + 400) * 1000; // b2 (nonce 2, 300 s TTL) has now expired unsubmitted
  const r2 = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "14", reason: "e" });
  check(r2.nonce === "2", "an expired, never-submitted bundle's nonce is reused");
  st = await desk.status();
  check(st.recent.filter((x) => x.nonce === "2").length === 1 && st.recent.find((x) => x.nonce === "2").fate === "queued", "status replaced the expired bundle with the new one");
  clockMs = T0 * 1000;
  check(existsSync(b2.bundlePath), "the expired bundle file itself is left for the relayer to reject");
}

// ===========================================================================
section("6. On-chain session gate (scripted chain reader)");
function fakeChain(over = {}) {
  const calls = [];
  const s = { session: { serial: "1", generation: "1", expiresAt: policy.expiresAt, maxIntentTtl: "3600", nonce: "7", active: true, pqFingerprint: FP16, policyHash: POLICY_HASH }, paused: false, pqRevoked: false, mask: 0n, spent: {}, proposals: {}, ...over };
  return {
    s, calls,
    module: MODULE,
    async session(acct, agent) { calls.push(["session", acct, agent]); return { ...s.session }; },
    async paused() { return s.paused; },
    async pqRevoked(fp16) { calls.push(["pqRevoked", fp16]); return s.pqRevoked; },
    async budget(acct, agent, asset) { return { perTx: "0", perWindow: "0", windowSeconds: "0", spentThisWindow: s.spent[asset] ?? "0" }; },
    async accountCap(acct, asset) { return s.caps?.[asset] ?? null; },
    async proposal(acct, id) { return { status: s.proposals[id] ?? "None", ...(s.proposalViolations ? { violations: s.proposalViolations } : {}) }; },
    async previewSpend(fields) { calls.push(["preview", fields.nonce]); return s.mask; },
  };
}
{
  const chain = fakeChain();
  const desk = newDesk("d6", { chain });
  const r = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "100", reason: "chain nonce" });
  check(r.nonce === "7" && r.decision === "allow", "nonce comes from the chain (session nonce 7)");
  check(chain.calls.some((c) => c[0] === "pqRevoked" && c[1] === FP16), "the desk asks the module whether its own PQ fingerprint is revoked");
  const r2 = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "100", reason: "queued behind 7" });
  check(r2.nonce === "8" && chain.calls.filter((c) => c[0] === "preview").every((c) => c[1] === "7"), "a queued bundle advances the desk to 8; the module preview runs at the chain's nonce (7)");
  chain.s.session.nonce = "9"; // relayer landed both
  check((await desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "after landing" })).nonce === "9", "after both land on-chain the desk continues at 9");

  chain.s.spent[NATIVE_ASSET] = (3n * E18 - 50n).toString();
  const r3 = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "100", reason: "near cap" });
  check(r3.decision === "needs-approval" && r3.violations.includes("OVER_WINDOW"), "on-chain window spend counts: 100 wei over the remaining 50 → needs-approval [OVER_WINDOW]");
  chain.s.spent[NATIVE_ASSET] = "0";
  chain.s.proposals[r3.intentId] = "Pending";
  const st = await desk.status();
  check(st.source === "chain" && st.onChain.fingerprintMatches && st.onChain.policyHashMatches && st.onChain.nonce === "9", "status: source chain, fingerprint + policyHash match");
  check(st.pendingApprovals.length === 1 && st.pendingApprovals[0].onChainStatus === "Pending", "status: pending approval with its on-chain proposal status");

  chain.s.mask = 1n << BigInt(SPEND_VIOLATIONS.find((v) => v.code === "ACCOUNT_PAUSED").bit);
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "paused" }), /ACCOUNT_PAUSED/, "module verdict ACCOUNT_PAUSED: refused at the desk");
  chain.s.mask = 0n;
  chain.s.session.pqFingerprint = fingerprintToBytes16(identityFingerprint(other));
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "x" }), /bound to PQ fingerprint .* refusing to sign/, "on-chain session bound to another PQ identity: refused before signing");
  chain.s.session.pqFingerprint = FP16;
  chain.s.session.policyHash = `0x${"ab".repeat(32)}`;
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "x" }), /commits to policy/, "on-chain session commits to a different policy: refused");
  const st2 = await desk.status();
  check(st2.onChain.policyHashMatches === false, "status still answers (and reports the policy mismatch)");
  chain.s.session.policyHash = POLICY_HASH;
  chain.s.session.active = false;
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "x" }), /no active on-chain session/, "suspended / unregistered session: refused");
  const nonceBefore = state("d6").nextNonce;
  check(nonceBefore === "11", "refusals at the chain gate consumed no nonce");

  const revoked = newDesk("d6r", { isRevoked: (fp) => fp === FP });
  await rejects(() => revoked.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "x" }), /revoked/, "desk whose own identity is in the CRL refuses to sign");
  let threw = null;
  try { newDesk("d6m", { chain: { ...fakeChain(), module: A(0xdead) } }); } catch (e) { threw = e.message; }
  check(/chain reader is bound to module/.test(threw ?? ""), "a reader bound to another module is rejected at startup");
}

// ===========================================================================
section("7. State file binding");
{
  const d = join(dir, "d7");
  mkdirSync(d, { recursive: true });
  writeFileSync(join(d, "state.json"), JSON.stringify({ v: 1, kind: "keyflower/wallet-desk-state/v1", chainId: "43113", module: MODULE, account: A(0xbad), agent: AGENT, nextNonce: "5", bundles: [] }));
  const desk = createWalletDesk({ flower, policy, statePath: join(d, "state.json"), outbox: join(d, "outbox"), now });
  await rejects(() => desk.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "x" }), /refusing to reuse its nonces/, "a state file from another account is never reused");
  let threw = null;
  try { createWalletDesk({ flower, policy: { ...policy, maxIntentTtlSeconds: 10 }, statePath: join(d, "s2.json"), outbox: join(d, "o2"), now }); } catch (e) { threw = e.message; }
  check(/below the desk minimum/.test(threw ?? ""), "a policy whose TTL cap is below the desk minimum is rejected");
}

// ===========================================================================
section("8. JSON-RPC reader decoding + new wallet.mjs helpers");
{
  const words = (...ws) => `0x${ws.map((w) => w.padStart(64, "0")).join("")}`;
  const seen = [];
  const request = async ({ method, params }) => {
    seen.push({ method, params });
    if (method === "eth_chainId") return "0xa869";
    if (method === "eth_getBlockByNumber") return { timestamp: "0x713fb340" };
    const data = params[0].data;
    if (data.startsWith(`0x${READER_SELECTORS.getSession}`)) return words("3", "2", (T0 + 100).toString(16), "e10", "2a", "1", `${FP16.slice(2)}${"0".repeat(32)}`, POLICY_HASH.slice(2));
    if (data.startsWith(`0x${READER_SELECTORS.getBudget}`)) return words("de0b6b3a7640000", "29a2241af62c0000", "e10", "6f05b59d3b20000");
    if (data.startsWith(`0x${READER_SELECTORS.getProposal}`)) return words("1", "0", "64", "3", AGENT.slice(2), "0", PAYEE1.slice(2), "5", "0", "1000");
    if (data.startsWith(`0x${READER_SELECTORS.paused}`)) return words("1");
    if (data.startsWith(`0x${READER_SELECTORS.getAccountCap}`)) return data.endsWith(TOKEN.slice(2)) ? words("64", "15180", "a") : words("0", "0", "0");
    return words("0");
  };
  const rd = createSpendModuleReader({ module: MODULE, request });
  check(await rd.chainId() === "43113" && await rd.blockTimestamp() === String(0x713fb340), "eth_chainId and the latest block timestamp");
  const s = await rd.session(ACCOUNT, AGENT);
  check(s.nonce === "42" && s.active === true && s.pqFingerprint === FP16 && s.policyHash === POLICY_HASH && s.maxIntentTtl === "3600" && s.serial === "3",
    "getSession: 8 words → serial, nonce, active, bytes16 fingerprint, policyHash");
  check(seen.at(-1).params[0].to === MODULE && seen.at(-1).params[1] === "latest" && seen.at(-1).params[0].data.length === 2 + 8 + 128, "eth_call is addressed to the module at latest, with 2 ABI words");
  const b = await rd.budget(ACCOUNT, AGENT, NATIVE_ASSET);
  check(b.perTx === E18.toString() && b.perWindow === (3n * E18).toString() && b.spentThisWindow === (E18 / 2n).toString(), "getBudget: perTx / perWindow / spentThisWindow");
  const p = await rd.proposal(ACCOUNT, `0x${"11".repeat(32)}`);
  check(p.status === "Pending" && p.agent === AGENT && p.to === PAYEE1 && p.amount === "5", "getProposal: status Pending, agent, payee, amount");
  check(await rd.paused(ACCOUNT) === true && await rd.pqRevoked(FP16, ACCOUNT) === false, "paused / pqRevoked booleans");
  const cap = await rd.accountCap(ACCOUNT, TOKEN);
  check(cap.perWindow === "100" && cap.windowSeconds === "86400" && cap.spentThisWindow === "10" && await rd.accountCap(ACCOUNT, NATIVE_ASSET) === null, "getAccountCap: the cap all agents share; null when none is set");
  const failing = (message) => createSpendModuleReader({ module: MODULE, request: async () => { throw new Error(message); } }).accountCap(ACCOUNT, TOKEN);
  check(await failing("RPC eth_call: execution reverted") === null, "a module from before account caps: no cap");
  await rejects(() => failing("RPC eth_call: HTTP 502"), /502/, "a broken RPC is an error, never \"no cap\"");
  const bad = createSpendModuleReader({ module: MODULE, request: async () => "0x" });
  await rejects(() => bad.session(ACCOUNT, AGENT), /short or malformed/, "an empty eth_call result (no contract) is an error, not a zero session");
  let threw = null;
  try { createSpendModuleReader({ module: MODULE, url: "ftp://x" }); } catch (e) { threw = e.message; }
  check(/http\(s\) URL/.test(threw ?? ""), "only http(s) RPC URLs are accepted");

  check(decisionOfMask(0n) === "allow" && decisionOfMask(APPROVABLE_VIOLATION_MASK) === "needs-approval" && decisionOfMask(APPROVABLE_VIOLATION_MASK | 1n << 9n) === "refuse",
    "decisionOfMask: 0 → allow, approvable bits → needs-approval, any hard bit → refuse");
  const f = { chainId: "43113", module: MODULE, account: ACCOUNT, agent: AGENT, action: "PAY", asset: "native", to: PAYEE1, amount: "1", nonce: "0", deadline: "99" };
  const cd = encodePreviewSpendCalldata(f, `0x${"22".repeat(32)}`);
  check(cd.startsWith(`0x${functionSelector("previewSpend((address,address,uint8,address,address,uint256,bytes4,bytes32,bytes32,uint64,uint64),bytes)")}`) && (cd.length - 10) / 64 === 11 + 2,
    "encodePreviewSpendCalldata: previewSpend selector, 11 tuple words + empty bytes");
  const id = `0x${"33".repeat(32)}`, uoh = `0x${"44".repeat(32)}`;
  const td = spendUserOpTypedData({ chainId: 43113, module: MODULE }, id, uoh);
  const dom = eip712DomainSeparator({ name: td.domain.name, version: td.domain.version, chainId: td.domain.chainId, verifyingContract: td.domain.verifyingContract });
  const viaTd = eip712Digest(dom, eip712StructHash(td.primaryType, td.types.SpendUserOperation, td.message));
  check(viaTd === spendUserOpDigest({ chainId: 43113, module: MODULE }, id, uoh), "spendUserOpTypedData hashes to spendUserOpDigest");
}

// ===========================================================================
section("9. MCP JSON-RPC + tunnel tool policy");
{
  const desk = newDesk("d9");
  const init = await handleWalletRpc(desk, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } });
  check(init.result.serverInfo.name === WALLET_DESK_SERVER_NAME && init.result.capabilities.tools, "initialize: keyflower-wallet with tools capability");
  const list = await handleWalletRpc(desk, { jsonrpc: "2.0", id: 2, method: "tools/list" });
  check(list.result.tools.length === 4, "tools/list: 4 tools");
  const okCall = await handleWalletRpc(desk, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "wallet_pay", arguments: { to: PAYEE1, amount: "5", reason: "rpc" } } });
  check(okCall.result.isError === false && okCall.result.structuredContent.decision === "allow", "tools/call wallet_pay: structured result, isError false");
  const bad = await handleWalletRpc(desk, { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "wallet_call", arguments: { target: MERCHANT, data: "0x12345678", reason: "x" } } });
  check(bad.result.isError === true && /refused/.test(bad.result.content[0].text) && bad.result.structuredContent.violations.includes("CALL_NOT_ALLOWED"),
    "a refused spend: isError true with the violation codes");
  check(await handleWalletRpc(desk, { jsonrpc: "2.0", method: "notifications/initialized" }) === null, "notifications get no reply");
  check((await handleWalletRpc(desk, { jsonrpc: "2.0", id: 5, method: "resources/list" })).error.code === -32601, "unknown method: -32601");

  const host = identityFingerprint(other);
  const pol = createMcpPolicy({ v: 1, default: "deny", peers: { [host.replace(/ /g, "")]: { label: "shopping-agent", methods: ["initialize", "notifications/*", "tools/list", "tools/call"], tools: ["wallet_status", "wallet_pay"] } } });
  const ask = (tool) => pol.authorize(host, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: {} } }).allowed;
  check(ask("wallet_status") && ask("wallet_pay"), "policy: this agent may read status and pay");
  check(!ask("wallet_call") && !ask("wallet_transfer"), "policy: wallet_call / wallet_transfer denied before reaching the desk");
  check(!pol.authorize(FP, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "wallet_status" } }).allowed, "policy: an unknown peer gets nothing (deny by default)");
}

// ===========================================================================
section("10. CLI: kf wallet info | policy | serve (stdio MCP) | status | verify");
{
  const home = join(dir, "home");
  const env = { ...process.env, KEYFLOWER_PASSPHRASE: "wallet desk test passphrase", KEYFLOWER_HOME: home, KEYFLOWER_NEW_PASSPHRASE: undefined };
  const kf = (...args) => spawnSync(process.execPath, [CLI, ...args], { env, encoding: "utf8" });
  const ff = join(dir, "agent.flower");
  check(kf("plant", "-f", ff, "--label", "wallet-agent").status === 0, "kf plant");
  const info = kf("wallet", "info", "-f", ff, "--json");
  const io = JSON.parse(info.stdout || "{}");
  check(info.status === 0 && /^0x[0-9a-f]{32}$/.test(io.pqFingerprintBytes16) && io.tools.length === 4, "kf wallet info --json: bytes16 fingerprint + 4 tools");
  const pf = join(dir, "policy.json");
  const livePolicy = { ...policy, expiresAt: String(Math.floor(Date.now() / 1000) + 86400) };
  writeFileSync(pf, JSON.stringify(livePolicy));
  const pr = kf("wallet", "policy", pf, "-f", ff, "--json");
  const po = JSON.parse(pr.stdout || "{}");
  check(pr.status === 0 && po.policyHash === spendPolicyHash(livePolicy) && po.setSession.config.pqFingerprint === io.pqFingerprintBytes16 && po.setSession.agent === AGENT,
    "kf wallet policy: policyHash + setSession(agent, config) bound to the flower's fingerprint");
  const pr2 = kf("wallet", "policy", pf, "--pq-fingerprint", `0x${"0a".repeat(16)}`, "--json");
  check(pr2.status === 0 && JSON.parse(pr2.stdout).setSession.config.pqFingerprint === `0x${"0a".repeat(16)}`, "kf wallet policy --pq-fingerprint (no passphrase needed)");
  writeFileSync(join(dir, "bad-policy.json"), JSON.stringify({ ...policy, calls: [{ target: MERCHANT, selector: APPROVE }] }));
  const pr3 = kf("wallet", "policy", join(dir, "bad-policy.json"), "--pq-fingerprint", `0x${"0a".repeat(16)}`);
  check(pr3.status === 1 && /never agent-callable/.test(pr3.stderr), "kf wallet policy rejects a policy that allowlists approve()");

  // kf wallet serve over stdio, driven like an MCP host.
  const child = spawn(process.execPath, [CLI, "wallet", "serve", "--policy", pf, "-f", ff], { env, stdio: ["pipe", "pipe", "pipe"] });
  let out = "", err = "";
  child.stdout.on("data", (c) => { out += c; });
  child.stderr.on("data", (c) => { err += c; });
  const msgs = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", clientInfo: { name: "t", version: "0" } } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "wallet_pay", arguments: { to: PAYEE1, amount: "1000", reason: "cli serve pay" } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "wallet_pay", arguments: { to: PAYEE1, amount: "1001", reason: "same burst, next nonce" } } },
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "wallet_status", arguments: {} } },
  ];
  child.stdin.write(msgs.map((m) => JSON.stringify(m)).join("\n") + "\n");
  child.stdin.end();
  const code = await new Promise((r) => child.on("close", r));
  const replies = out.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const byId = new Map(replies.map((r) => [r.id, r]));
  check(code === 0 && replies.length === 5, `kf wallet serve answered 5 requests and exited cleanly (code ${code})`);
  check(/desk for .*\(local policy only/.test(err) && !out.includes("desk for"), "diagnostics on stderr only; stdout carries just JSON-RPC");
  const pay = byId.get(3)?.result?.structuredContent;
  const pay2 = byId.get(4)?.result?.structuredContent;
  check(pay?.decision === "allow" && pay.nonce === "0" && pay2?.nonce === "1", "two pipelined wallet_pay calls get nonces 0 and 1 (serialized, no race)");
  const st = byId.get(5)?.result?.structuredContent;
  check(st?.budgets?.[0]?.spent === "2001" && st.nextNonce === "2", "wallet_status over stdio: spent 2001 wei, next nonce 2");

  const ver = kf("wallet", "verify", pay.bundlePath, "--expect", io.pqFingerprintBytes16.slice(2), "--policy", pf, "--json");
  const vo = JSON.parse(ver.stdout || "{}");
  check(ver.status === 0 && vo.intentId === pay.intentId && vo.reason === "cli serve pay" && vo.agent === AGENT, "kf wallet verify (pinned, against the policy)");
  const raw = readBundle(pay.bundlePath);
  writeFileSync(join(dir, "tampered.json"), JSON.stringify({ ...raw, doc: { ...raw.doc, amount: "999999" } }));
  const tv = kf("wallet", "verify", join(dir, "tampered.json"), "--expect", io.pqFingerprintBytes16.slice(2));
  check(tv.status === 1 && /signature is invalid/.test(tv.stderr), "kf wallet verify rejects an edited amount");
  writeFileSync(join(dir, "hdr.json"), JSON.stringify({ ...raw, intentId: `0x${"00".repeat(32)}` }));
  const hv = kf("wallet", "verify", join(dir, "hdr.json"));
  check(hv.status === 1 && /header does not match/.test(hv.stderr), "kf wallet verify rejects a bundle whose header lies about its document");
  const sj = kf("wallet", "status", "--policy", pf, "-f", ff, "--json");
  check(sj.status === 0 && JSON.parse(sj.stdout).nextNonce === "2", "kf wallet status --json reads the same desk state");
  const noPass = spawnSync(process.execPath, [CLI, "wallet", "serve", "--policy", pf, "-f", ff], { env: { ...env, KEYFLOWER_PASSPHRASE: undefined }, encoding: "utf8", input: "" });
  check(noPass.status === 1 && /needs KEYFLOWER_PASSPHRASE/.test(noPass.stderr), "kf wallet serve without KEYFLOWER_PASSPHRASE fails closed (never prompts on the MCP channel)");
  const noPol = kf("wallet", "serve", "-f", ff);
  check(noPol.status === 1 && /needs --policy/.test(noPol.stderr), "kf wallet serve without --policy fails closed");
  const help = kf("help");
  check(/kf wallet serve --policy FILE/.test(help.stdout + help.stderr), "kf help documents kf wallet");
}

// ===========================================================================
section("11. M4 owner approvals at the desk: wallet_approvals + wallet_decide (pinned owner)");
const ownerFlower = plant({ label: "wallet-owner" });
const OWNER_FP = identityFingerprint(ownerFlower);
{
  const plain = newDesk("d11a");
  check(!plain.tools().some((t) => OWNER_TOOL_NAMES.includes(t.name)), "a desk without --owner does not offer the owner tools");
  await rejects(() => plain.callTool("wallet_approvals"), /no pinned owner/, "and refuses wallet_approvals");
  await rejects(() => newDesk("d11x", { ownerFingerprint: FP }).callTool("wallet_status"), /must differ/, "a desk whose owner is its own identity is refused (no self-approval)");
  try { newDesk("d11y", { ownerFingerprint: FP }); check(false, "self-owner desk constructed"); } catch (e) { check(/must differ/.test(e.message), "createWalletDesk throws for owner == desk identity"); }

  const desk = newDesk("d11", { ownerFingerprint: OWNER_FP });
  const names = desk.tools().map((t) => t.name);
  check(names.join(",") === "wallet_pay,wallet_transfer,wallet_call,wallet_status,wallet_approvals,wallet_decide", "with --owner: six tools (four agent + two owner)");
  const rl = await handleWalletRpc(desk, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  check(rl.result.tools.length === 6, "tools/list over MCP reflects the owner tools");

  const allow = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "10", reason: "small" });
  const over = await desk.callTool("wallet_pay", { to: PAYEE1, amount: (2n * E18).toString(), reason: "annual domain renewal" });
  const newPayee = await desk.callTool("wallet_pay", { to: STRANGER, amount: "5", reason: "new vendor" });
  check(over.decision === "needs-approval" && newPayee.decision === "needs-approval", "two needs-approval requests queued");
  const ap = await desk.callTool("wallet_approvals");
  check(ap.owner === OWNER_FP.replace(/\s+/g, "").toLowerCase() && ap.requests.length === 2 && ap.requests.every((q) => q.request.kind === SPEND_BUNDLE_KIND)
    && !ap.requests.some((q) => q.intentId === allow.intentId), "wallet_approvals: the two needs-approval requests (not the allowed spend), each with the agent's signed bundle");
  const req = ap.requests.find((q) => q.intentId === over.intentId);
  check(req.violations.includes("OVER_PER_TX") && req.fate === "queued", "a request carries its violations and outbox fate");

  // The owner verifies the request against the PINNED agent desk, then signs.
  const vr = verifyApprovalRequest(req, { expectAgentFingerprint: FP, now: now() });
  check(vr.digest === over.intentId && vr.reason === "annual domain renewal", "owner side: request verified against the pinned agent desk");
  await rejects(async () => verifyApprovalRequest(req, { expectAgentFingerprint: identityFingerprint(other), now: now() }), /expected/, "a request from an unpinned identity is refused by the owner");
  await rejects(async () => verifyApprovalRequest({ request: { ...req.request, doc: { ...req.request.doc, amount: "1" } } }, { expectAgentFingerprint: FP, now: now() }), /invalid/, "a request whose amount was edited in transit is refused");
  await rejects(async () => verifyApprovalRequest({ request: { ...req.request, intentId: newPayee.intentId } }, { expectAgentFingerprint: FP, now: now() }), /header does not match/, "a request whose header points at another intent is refused");
  await rejects(async () => verifyApprovalRequest(req, { now: now() }), /pin the agent/, "the owner must pin the agent desk");
  await rejects(async () => signOwnerDecision({ flower, request: req, decision: "APPROVE", expectAgentFingerprint: FP, now: now() }), /never approve its own/, "the agent's own flower cannot sign the owner decision");

  const signed = signOwnerDecision({ flower: ownerFlower, request: req, decision: "APPROVE", expectAgentFingerprint: FP, reason: "expected renewal", ttlSec: 600, now: now() });
  check(signed.approval.kind === APPROVAL_KIND && signed.intentId === over.intentId && BigInt(signed.approval.deadline) <= BigInt(over.deadline), "signOwnerDecision: APPROVE over the intent id, valid no longer than the spend itself");

  // Every forgery is refused by the desk.
  const agentSigned = signSpendApproval(flower, { chainId: policy.chainId, module: MODULE, account: ACCOUNT, agent: AGENT, intentId: over.intentId, decision: "APPROVE", deadline: String(T0 + 600) }, { now: now() });
  await rejects(() => desk.callTool("wallet_decide", { approval: agentSigned.doc }), /expected/, "an approval signed by the agent's own identity: refused");
  const otherSigned = signSpendApproval(other, { chainId: policy.chainId, module: MODULE, account: ACCOUNT, agent: AGENT, intentId: over.intentId, decision: "APPROVE", deadline: String(T0 + 600) }, { now: now() });
  await rejects(() => desk.callTool("wallet_decide", { approval: otherSigned.doc }), /expected/, "an approval from an unpinned identity: refused");
  await rejects(() => desk.callTool("wallet_decide", { approval: { ...signed.approval, intentId: newPayee.intentId } }), /invalid/, "an owner approval re-pointed at another intent: signature invalid");
  await rejects(() => desk.callTool("wallet_decide", { approval: { ...signed.approval, sig: undefined } }), /sig|missing/, "an unsigned approval: refused");
  const wrongAcct = signSpendApproval(ownerFlower, { chainId: policy.chainId, module: MODULE, account: A(0xdead), agent: AGENT, intentId: over.intentId, decision: "APPROVE", deadline: String(T0 + 600) }, { now: now() });
  await rejects(() => desk.callTool("wallet_decide", { approval: wrongAcct.doc }), /expected/, "an owner approval for another account: refused");
  const forAllow = signSpendApproval(ownerFlower, { chainId: policy.chainId, module: MODULE, account: ACCOUNT, agent: AGENT, intentId: allow.intentId, decision: "APPROVE", deadline: String(T0 + 600) }, { now: now() });
  await rejects(() => desk.callTool("wallet_decide", { approval: forAllow.doc }), /needs no owner decision/, "an approval for an already-allowed spend: refused");
  const unknown = signSpendApproval(ownerFlower, { chainId: policy.chainId, module: MODULE, account: ACCOUNT, agent: AGENT, intentId: `0x${"77".repeat(32)}`, decision: "APPROVE", deadline: String(T0 + 600) }, { now: now() });
  await rejects(() => desk.callTool("wallet_decide", { approval: unknown.doc }), /no spend/, "an approval for an intent this desk never signed: refused");
  const stale = signSpendApproval(ownerFlower, { chainId: policy.chainId, module: MODULE, account: ACCOUNT, agent: AGENT, intentId: over.intentId, decision: "APPROVE", deadline: String(T0 - 1) }, { now: now() });
  await rejects(() => desk.callTool("wallet_decide", { approval: stale.doc }), /expired|deadline/, "an expired owner approval: refused");
  await rejects(() => newDesk("d11", { ownerFingerprint: OWNER_FP, isRevoked: (fp) => fp === OWNER_FP }).callTool("wallet_decide", { approval: signed.approval }), /revoked/, "a revoked owner identity: refused");
  await rejects(() => desk.callTool("wallet_decide", { approval: signed.approval, extra: 1 }), /does not take/, "unknown wallet_decide arguments: refused");
  await rejects(() => desk.callTool("wallet_decide", { approval: signed.approval, ownerSignature: "nothex" }), /0x hex/, "a malformed ownerSignature: refused");
  const qdir = join(dir, "d11", "outbox", DECISION_DIRS.queue);
  check(!existsSync(qdir) || readdirSync(qdir).length === 0, "none of the refusals queued a decision");

  const ok = await desk.callTool("wallet_decide", { approval: signed.approval });
  const qb = readBundle(ok.decisionPath);
  check(ok.status === "queued" && ok.decision === "APPROVE" && qb.kind === DECISION_BUNDLE_KIND && qb.pqApprovalAttestation === signed.pqApprovalAttestation && qb.decisionDigest === signed.decisionDigest
    && qb.spendBundle === basename(over.bundlePath), "the pinned owner's APPROVE is queued as a decision bundle (attestation, decision digest, spend file)");
  check(verifySpendApproval(qb.doc, { expectFingerprint: OWNER_FP }).valid, "the queued bundle carries the owner's verbatim signed doc");
  await rejects(() => desk.callTool("wallet_decide", { approval: signed.approval }), /write-once/, "deciding the same spend twice: refused (write-once)");
  const deny2 = signOwnerDecision({ flower: ownerFlower, request: ap.requests.find((q) => q.intentId === newPayee.intentId), decision: "DENY", expectAgentFingerprint: FP, now: now() });
  const dn = await desk.callTool("wallet_decide", { approval: deny2.approval, ownerSignature: `0x${"ab".repeat(65)}` });
  check(dn.decision === "DENY" && readBundle(dn.decisionPath).ownerSignature === `0x${"ab".repeat(65)}`, "DENY with an owner-device EVM signature is queued with it");
  const ap2 = await desk.callTool("wallet_approvals");
  check(ap2.requests.every((q) => q.ownerDecision === "queued"), "wallet_approvals shows both as decision queued");
  const st = await desk.callTool("wallet_status");
  check(st.owner && st.pendingApprovals.length === 2 && st.pendingApprovals.every((p) => p.ownerDecision === "queued"), "wallet_status shows the owner and the queued decisions");
  // The relayer finishes the approval: it leaves the request list.
  mkdirSync(join(dir, "d11", "outbox", DECISION_DIRS.done), { recursive: true });
  renameSync(ok.decisionPath, join(dir, "d11", "outbox", DECISION_DIRS.done, basename(ok.decisionPath)));
  check((await desk.callTool("wallet_approvals")).requests.length === 1, "once the relayer moves a decision to decisions/done it leaves wallet_approvals");

  // With a chain: on-chain proposal status gates decisions.
  const chain = fakeChain({ session: { ...fakeChain().s.session, nonce: "0" } });
  const cdesk = newDesk("d11c", { chain, ownerFingerprint: OWNER_FP });
  const cr = await cdesk.callTool("wallet_pay", { to: PAYEE1, amount: (2n * E18).toString(), reason: "chain approval" });
  const creq = (await cdesk.callTool("wallet_approvals")).requests[0];
  const csigned = signOwnerDecision({ flower: ownerFlower, request: creq, decision: "APPROVE", expectAgentFingerprint: FP, now: now() });
  chain.s.proposals[cr.intentId] = "Executed";
  check((await cdesk.callTool("wallet_approvals")).requests.length === 0, "an on-chain Executed proposal is not offered for approval");
  await rejects(() => cdesk.callTool("wallet_decide", { approval: csigned.approval }), /already Executed/, "nor accepted for a decision");
  chain.s.proposals[cr.intentId] = "Pending";
  check((await cdesk.callTool("wallet_decide", { approval: csigned.approval })).status === "queued", "Pending on-chain: decision accepted");

  // A minimal MCP client (the owner side) against the desk over in-memory streams.
  const toDesk = new PassThrough(), fromDesk = new PassThrough();
  const { serveWalletStdio } = await import("../agent/wallet-mcp.mjs");
  const served = serveWalletStdio(newDesk("d11", { ownerFingerprint: OWNER_FP }), { input: toDesk, output: fromDesk });
  const client = mcpClientFromStreams({ input: fromDesk, output: toDesk });
  const init = await client.initialize();
  const viaClient = await client.callTool("wallet_approvals");
  check(init.serverInfo.name === WALLET_DESK_SERVER_NAME && viaClient.requests.length === 1, "mcpClientFromStreams: initialize + wallet_approvals");
  await rejects(() => client.callTool("wallet_decide", { approval: signed.approval }), /write-once/, "tool errors surface as client errors");
  client.close();
  await served;
}

// ===========================================================================
section("12. CLI: kf wallet approve | deny (offline), review (over an MCP command), verify decisions");
{
  const home = join(dir, "home12");
  const env = { ...process.env, KEYFLOWER_PASSPHRASE: "wallet owner test passphrase", KEYFLOWER_HOME: home, KEYFLOWER_NEW_PASSPHRASE: undefined };
  const kf = (...args) => spawnSync(process.execPath, [CLI, ...args], { env, encoding: "utf8" });
  const af = join(dir, "agent12.flower"), of = join(dir, "owner12.flower");
  kf("plant", "-f", af, "--label", "agent12");
  kf("plant", "-f", of, "--label", "owner12");
  const AFP = JSON.parse(kf("wallet", "info", "-f", af, "--json").stdout).pqFingerprint;
  const OFP = JSON.parse(kf("wallet", "info", "-f", of, "--json").stdout).pqFingerprint;
  const pf = join(dir, "policy12.json");
  writeFileSync(pf, JSON.stringify({ ...policy, expiresAt: String(Math.floor(Date.now() / 1000) + 86400) }));
  const st = join(dir, "s12.json"), ob = join(dir, "o12");
  const desk = [process.execPath, CLI, "wallet", "serve", "--policy", pf, "-f", af, "--state", st, "--outbox", ob, "--owner", OFP];
  // The agent asks for two over-limit spends through the same desk.
  const ask = (id, args) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "wallet_pay", arguments: args } });
  const sv = spawnSync(desk[0], desk.slice(1), { env, encoding: "utf8", input: `${[ask(1, { to: PAYEE1, amount: (2n * E18).toString(), reason: "cli: annual renewal" }), ask(2, { to: STRANGER, amount: "7", reason: "cli: new vendor" })].map((m) => JSON.stringify(m)).join("\n")}\n` });
  const [r1, r2] = sv.stdout.trim().split("\n").map((l) => JSON.parse(l).result.structuredContent);
  check(sv.status === 0 && r1.decision === "needs-approval" && r2.decision === "needs-approval" && /owner approvals from/.test(sv.stderr), "kf wallet serve --owner: two needs-approval requests; stderr names the pinned owner");

  const list = kf("wallet", "review", "-f", of, "--expect", AFP, "--json", "--", ...desk);
  const rows = JSON.parse(list.stdout || "[]");
  check(list.status === 0 && rows.length === 2 && rows.every((r) => r.verified && !r.error) && rows.some((r) => r.verified.reason === "cli: annual renewal"), "kf wallet review --json: both requests listed, verified against the pinned agent desk");
  const human = kf("wallet", "review", "-f", of, "--expect", AFP, "--", ...desk);
  check(human.status === 0 && /2 pending requests/.test(human.stdout) && /OVER_PER_TX/.test(human.stdout) && /reason: cli: new vendor/.test(human.stdout), "kf wallet review (human): amounts, violations, reasons");
  const unpinned = kf("wallet", "review", "-f", of, "--", ...desk);
  check(unpinned.status === 1 && /pin the agent desk/.test(unpinned.stderr), "kf wallet review refuses to run without pinning the agent desk");
  const wrongPin = kf("wallet", "review", "-f", of, "--expect", OFP, "--approve", r1.intentId, "--", ...desk);
  check(wrongPin.status === 1 && /unverified request/.test(wrongPin.stderr), "pinned to the wrong agent: the owner refuses to sign an unverified request");
  const noOwnerDesk = kf("wallet", "review", "-f", of, "--expect", AFP, "--", process.execPath, CLI, "wallet", "serve", "--policy", pf, "-f", af, "--state", st, "--outbox", ob);
  check(noOwnerDesk.status === 1 && /no pinned owner/.test(noOwnerDesk.stderr), "a desk without --owner refuses wallet_approvals over MCP");

  // Offline: approve a saved request, verify it, submit it.
  const decFile = join(dir, "decision12.json");
  const selfAp = kf("wallet", "approve", r1.bundlePath, "-f", af, "--expect", AFP, "-o", decFile);
  check(selfAp.status === 1 && /never approve its own/.test(selfAp.stderr), "kf wallet approve with the agent's own flower: refused");
  const apNoPin = kf("wallet", "approve", r1.bundlePath, "-f", of);
  check(apNoPin.status === 1 && /pin the agent desk/.test(apNoPin.stderr), "kf wallet approve without --expect: refused");
  const ap = kf("wallet", "approve", r1.bundlePath, "-f", of, "--expect", AFP, "--reason", "renewal is expected", "-o", decFile);
  const dec = JSON.parse(readFileSync(decFile, "utf8"));
  check(ap.status === 0 && dec.decision === "APPROVE" && dec.intentId === r1.intentId && dec.typedData.primaryType === "SpendDecision" && dec.approval.reason === "renewal is expected",
    "kf wallet approve (offline): signed doc + SpendDecision typed data for a hardware wallet");
  const vd = kf("wallet", "verify", decFile, "--expect", OFP, "--policy", pf, "--json");
  check(vd.status === 0 && JSON.parse(vd.stdout).decision === "APPROVE" && JSON.parse(vd.stdout).pqApprovalAttestation === dec.pqApprovalAttestation, "kf wallet verify: an owner decision, pinned, against the policy");
  const vdWrong = kf("wallet", "verify", decFile, "--expect", AFP);
  check(vdWrong.status === 1 && /expected/.test(vdWrong.stderr), "kf wallet verify: a decision checked against the agent's pin fails");
  const sub = kf("wallet", "review", "--submit", decFile, "--json", "--", ...desk);
  const so = JSON.parse(sub.stdout || "{}");
  check(sub.status === 0 && so.status === "queued" && so.decision === "APPROVE" && existsSync(so.decisionPath), "kf wallet review --submit: the desk queues it for the decision relayer");
  const again = kf("wallet", "review", "--submit", decFile, "--", ...desk);
  check(again.status === 1 && /write-once/.test(again.stderr), "submitting it twice: refused (write-once)");

  // Over the MCP command in one step: deny by intent-id prefix.
  const dn = kf("wallet", "review", "-f", of, "--expect", AFP, "--deny", r2.intentId.slice(0, 14), "--reason", "unknown vendor", "--", ...desk);
  check(dn.status === 0 && /DENY PAY 7 native/.test(dn.stdout), "kf wallet review --deny <prefix>: signs and submits in one step");
  const qd = join(ob, DECISION_DIRS.queue);
  const files = readdirSync(qd).filter((f) => f.endsWith(".decision.json"));
  check(files.length === 2, "two decision bundles queued in outbox/decisions");
  const qb = readBundle(join(qd, files.find((f) => readBundle(join(qd, f)).decision === "DENY")));
  const vq = kf("wallet", "verify", join(qd, files[0]), "--expect", OFP);
  check(vq.status === 0 && qb.doc.reason === "unknown vendor", "kf wallet verify accepts a queued decision bundle");
  writeFileSync(join(dir, "lying-decision.json"), JSON.stringify({ ...qb, decision: "APPROVE" }));
  const lv = kf("wallet", "verify", join(dir, "lying-decision.json"), "--expect", OFP);
  check(lv.status === 1 && /header does not match/.test(lv.stderr), "a decision bundle whose header says APPROVE over a DENY doc: rejected");

  // Interactive review: one prompt per undecided request, scripted over stdin.
  const sv2 = spawnSync(desk[0], desk.slice(1), { env, encoding: "utf8", input: `${[ask(3, { to: STRANGER, amount: "8", reason: "cli: third" }), ask(4, { to: STRANGER, amount: "9", reason: "cli: fourth" })].map((m) => JSON.stringify(m)).join("\n")}\n` });
  const [r3, r4] = sv2.stdout.trim().split("\n").map((l) => JSON.parse(l).result.structuredContent);
  check(sv2.status === 0 && r3.decision === "needs-approval" && r4.decision === "needs-approval", "two more needs-approval requests for the interactive review");
  const kfIn = (input, ...args) => spawnSync(process.execPath, [CLI, ...args], { env, encoding: "utf8", input });
  const iv = ["wallet", "review", "-f", of, "--expect", AFP, "--interactive", "--", ...desk];
  const i1 = kfIn("maybe\na\nlooks fine\ns\n", ...iv);
  check(i1.status === 0 && /4 pending requests/.test(i1.stdout) && /2 to decide/.test(i1.stdout) && (i1.stdout.match(/already decided \(queued\)/g) ?? []).length === 2,
    "kf wallet review --interactive: lists all four, offers only the two without a decision");
  check(/answer a, d, s or q/.test(i1.stdout) && /APPROVE PAY 8 native/.test(i1.stdout) && /1 approved, 0 denied, 1 left for later/.test(i1.stdout),
    "an unknown answer re-prompts; approve the first with a reason, skip the second");
  const q3 = readdirSync(qd).map((f) => readBundle(join(qd, f))).find((b) => b.intentId === r3.intentId);
  check(q3?.decision === "APPROVE" && q3.doc.reason === "looks fine", "the interactive approval is queued with the typed reason");
  const i2 = kfIn("q\n", ...iv);
  check(i2.status === 0 && /\[1\/1\]/.test(i2.stdout) && /0 approved, 0 denied, 1 left for later/.test(i2.stdout), "q stops: nothing signed");
  const i3 = kfIn("", ...iv);
  check(i3.status === 0 && /0 approved, 0 denied, 1 left for later/.test(i3.stdout), "end of input stops cleanly");
  const i4 = kfIn("deny\n\n", ...iv);
  check(i4.status === 0 && /DENY PAY 9 native/.test(i4.stdout) && /0 approved, 1 denied, 0 left for later/.test(i4.stdout), "deny with no reason");
  const i5 = kfIn("", ...iv);
  check(i5.status === 0 && /0 to decide/.test(i5.stdout) && !/approve, deny, skip/.test(i5.stdout), "nothing left to decide: no prompt, no passphrase");
  const ij = kfIn("", "wallet", "review", "-f", of, "--expect", AFP, "--interactive", "--json", "--", ...desk);
  check(ij.status === 1 && /takes no --json/.test(ij.stderr), "--interactive with --json: refused");
  const ia = kfIn("", "wallet", "review", "-f", of, "--expect", AFP, "--interactive", "--approve", r3.intentId, "--", ...desk);
  check(ia.status === 1 && /at most one of/.test(ia.stderr), "--interactive with --approve: refused");

  const help = kf("help");
  check(/kf wallet review -f OWNER --expect AGENT_FPR/.test(help.stdout + help.stderr) && /--interactive/.test(help.stdout + help.stderr), "kf help documents the owner approval commands, incl. --interactive");
}

section("13. wallet_approvals paging + the desk never trims a spend still waiting for the owner");
{
  clockMs = T0 * 1000;
  const desk = newDesk("d13", { ownerFingerprint: OWNER_FP });
  const ids = [];
  for (let i = 0; i < 5; i++) ids.push((await desk.callTool("wallet_pay", { to: STRANGER, amount: String(11 + i), reason: `page ${i}` })).intentId);
  const p1 = await desk.callTool("wallet_approvals", { limit: 2 });
  check(p1.requests.length === 2 && typeof p1.nextCursor === "string", "limit 2: two requests and a nextCursor");
  const all = [...p1.requests];
  let cur = p1.nextCursor, pages = 1;
  while (cur) { const p = await desk.callTool("wallet_approvals", { limit: 2, cursor: cur }); all.push(...p.requests); cur = p.nextCursor; pages++; }
  check(pages === 3 && all.map((r) => r.intentId).join() === ids.join(), "following nextCursor returns all five once, oldest first, in three pages");
  const full = await desk.callTool("wallet_approvals");
  check(full.requests.length === 5 && full.nextCursor === undefined, "the default page holds them all; no nextCursor on the last page");
  const exact = await desk.callTool("wallet_approvals", { limit: 5 });
  check(exact.requests.length === 5 && exact.nextCursor === undefined, "a page that ends exactly at the last request has no nextCursor");
  await rejects(() => desk.callTool("wallet_approvals", { limit: 0 }), /limit must be/, "limit 0: refused");
  await rejects(() => desk.callTool("wallet_approvals", { limit: 101 }), /limit must be/, "limit over the max: refused");
  await rejects(() => desk.callTool("wallet_approvals", { cursor: "nope" }), /cursor must be/, "a malformed cursor: refused");
  await rejects(() => desk.callTool("wallet_approvals", { page: 2 }), /does not take "page"/, "an unknown argument: refused");
  const schema = desk.tools().find((t) => t.name === "wallet_approvals").inputSchema;
  check(schema.properties.limit.maximum === 100 && schema.properties.cursor && schema.additionalProperties === false, "the tool schema advertises limit + cursor");

  // Retention: pad the state past 512 with old, finished entries, then sign once more.
  const sp = join(dir, "d13", "state.json");
  const raw = JSON.parse(readFileSync(sp, "utf8"));
  const pad = Array.from({ length: 600 }, (_, i) => ({ file: `pad-${i}.spend.json`, intentId: `0x${i.toString(16).padStart(64, "0")}`, nonce: String(100000 + i), action: "PAY", asset: NATIVE_ASSET, to: PAYEE1, amount: "1", decision: i % 2 ? "allow" : "needs-approval", deadline: String(T0 - 10), issuedAt: T0 - 400 }));
  writeFileSync(sp, JSON.stringify({ ...raw, bundles: [...raw.bundles, ...pad] }));
  await desk.callTool("wallet_pay", { to: STRANGER, amount: "99", reason: "after the pad" });
  const after = state("d13").bundles;
  check(ids.every((id) => after.some((b) => b.intentId === id)), "the five live requests survive the trim although they are older than the newest 512");
  check(after.length === 512 + 5 && !after.some((b) => b.file === "pad-0.spend.json"), "everything else beyond the newest 512 is trimmed, incl. old expired needs-approval entries");
  const live = await desk.callTool("wallet_approvals");
  check(ids.every((id) => live.requests.some((r) => r.intentId === id)), "and wallet_approvals still offers them");
}

const waitFor = async (what, ms = 20_000) => { const end = Date.now() + ms; while (Date.now() < end) { if (await what()) return true; await new Promise((r) => setTimeout(r, 50)); } return false; };
const answerSize = async (desk, name, args = {}) => Buffer.byteLength(JSON.stringify(await handleWalletRpc(desk, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })));

section("14. Pages fit through a tunnel (one line holds 512 KiB)");
{
  clockMs = T0 * 1000;
  const desk = newDesk("d14", { ownerFingerprint: OWNER_FP, remoteRelayer: true });
  const ids = [];
  for (let i = 0; i < 40; i++) ids.push((await desk.callTool("wallet_pay", { to: STRANGER, amount: String(11 + i), reason: `request ${i}` })).intentId);
  // Hostile evidence: as much as is allowed, of a character that JSON writes as six.
  const big = await desk.callTool("wallet_pay", { to: STRANGER, amount: "77", reason: "a very long invoice", evidence: Array.from({ length: 16 }, (_, i) => ({ label: `part-${i}`, content: "\u0001".repeat(64 * 1024) })) });
  ids.push(big.intentId);
  const got = [], sizes = [];
  let cursor;
  do {
    const args = cursor ? { cursor } : {};
    sizes.push(await answerSize(desk, "wallet_approvals", args));
    const page = await desk.callTool("wallet_approvals", args);
    got.push(...page.requests); cursor = page.nextCursor;
  } while (cursor);
  check(Math.max(...sizes) < 500 * 1024, `41 requests, one with 1 MiB of evidence: no page is over the limit (${sizes.length} pages, largest ${Math.round(Math.max(...sizes) / 1024)} KiB)`);
  check(got.map((r) => r.intentId).join() === ids.join(), "and every request is there, once, in order");
  const last = got.at(-1);
  check(last.evidenceOmitted === true && describeRequest(verifyApprovalRequest(last, { expectAgentFingerprint: FP, now: now() })).evidence.length === 16, "the big one comes without its evidence, says so, and still verifies");
  const pulled = [], psizes = [];
  let after;
  do { const args = after ? { after } : {}; psizes.push(await answerSize(desk, "wallet_relay_pull", args)); const p = await desk.callTool("wallet_relay_pull", args); pulled.push(...p.items); after = p.next; } while (after);
  check(pulled.length === 41 && new Set(pulled.map((x) => x.file)).size === 41 && Math.max(...psizes) < 500 * 1024, `the relayer's pages too (${psizes.length} pages, largest ${Math.round(Math.max(...psizes) / 1024)} KiB)`);
  const long = await handleWalletRpc({ tools: () => [], callTool: async () => ({ x: "y".repeat(600 * 1024) }) }, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "x" } });
  check(long.result.isError && /too long to send/.test(long.result.content[0].text), "an answer that would still be too long is refused, not sent");
}

section("15. A relayer on another machine");
{
  clockMs = T0 * 1000;
  const desk = newDesk("d15", { ownerFingerprint: OWNER_FP, remoteRelayer: true });
  const plain = newDesk("d15p", { ownerFingerprint: OWNER_FP });
  check(RELAYER_TOOL_NAMES.join() === "wallet_relay_pull,wallet_relay_report" && desk.tools().length === 8 && !plain.tools().some((t) => RELAYER_TOOL_NAMES.includes(t.name)), "the relayer's two tools are only there with --remote-relayer");
  await rejects(() => plain.callTool("wallet_relay_pull"), /no remote relayer/, "and refused without it");
  const deskOut = join(dir, "d15", "outbox"), relayOut = join(dir, "r15");
  let down = false;
  const client = { callTool: async (n, a) => { if (down) throw new Error("the tunnel is down"); return desk.callTool(n, a); } };
  const errors = [];
  const remote = remoteOutbox({ client, outbox: relayOut, error: (m) => errors.push(m) });
  const relayed = (file, to, tx) => { mkdirSync(join(relayOut, to), { recursive: true }); renameSync(join(relayOut, to.startsWith("decisions") ? "decisions" : "", file), join(relayOut, to, file)); if (tx) writeFileSync(join(relayOut, to, `${file}.tx`), `${tx}\n`); };
  const H = (n) => `0x${n.repeat(64)}`;

  const one = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "5", reason: "allowed", evidence: [{ label: "invoice", content: "private" }] });
  const two = await desk.callTool("wallet_pay", { to: STRANGER, amount: "6", reason: "new payee" });
  const three = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "7", reason: "will fail" });
  const [f1, f2, f3] = [one, two, three].map((r) => basename(r.bundlePath));
  check(await remote.pull() === 3 && await remote.pull() === 0, "it copies the three spends, once");
  const copy = readBundle(join(relayOut, f1));
  check(copy.evidenceContent.length === 0 && verifySpendIntent(copy.doc, { expectFingerprint: FP }).digest === one.intentId, "each still verifies; the evidence stays at the desk");
  relayed(f1, OUTBOX_DIRS.sent, H("a")); relayed(f2, OUTBOX_DIRS.proposed, H("b")); relayed(f3, OUTBOX_DIRS.rejected);
  writeFileSync(join(relayOut, OUTBOX_DIRS.rejected, `${f3}.why`), "bad \u001b[31mnonce\n");
  // The relayer stops here, before it could report: nothing may be submitted twice.
  check(await remote.pull() === 0 && !existsSync(join(relayOut, f1)), "stopped before it could report, it does not fetch them again");
  check(await remote.report() === 3 && await remote.report() === 0, "it reports each result once");
  const st = await desk.callTool("wallet_status");
  check(st.recent.map((r) => r.fate).join() === "executed,proposed,rejected", "the desk knows what became of each");
  check(readFileSync(join(deskOut, OUTBOX_DIRS.sent, `${f1}.tx`), "utf8") === `${H("a")}\n` && readFileSync(join(deskOut, OUTBOX_DIRS.rejected, `${f3}.why`), "utf8") === "bad  [31mnonce\n", "with the transaction, and the reason without control characters");

  // The owner approves: the decision takes the same road, with its spend.
  const req = (await desk.callTool("wallet_approvals")).requests[0];
  await desk.callTool("wallet_decide", { approval: signOwnerDecision({ flower: ownerFlower, request: req, decision: "APPROVE", expectAgentFingerprint: FP, now: now() }).approval });
  const newFolder = join(dir, "r15b"), again = remoteOutbox({ client, outbox: newFolder });
  const df = f2.replace(".spend.json", ".decision.json");
  check(await again.pull() === 1 && existsSync(join(newFolder, "decisions", df)) && existsSync(join(newFolder, OUTBOX_DIRS.proposed, f2)), "a decision comes with its spend, also to a relayer with a new folder");
  check(await again.report() === 0, "which reports nothing it did not do itself");
  await remote.pull(); relayed(df, DECISION_DIRS.done, `${H("c")}\n${H("d")}`); await remote.report();
  check((await desk.callTool("wallet_approvals")).requests.length === 0 && readFileSync(join(deskOut, DECISION_DIRS.done, `${df}.tx`), "utf8").trim().split("\n").length === 2, "once done, the request leaves the owner's list");

  await desk.callTool("wallet_pay", { to: STRANGER, amount: "8", reason: "decided early" });
  const early = (await desk.callTool("wallet_approvals")).requests[0];
  await desk.callTool("wallet_decide", { approval: signOwnerDecision({ flower: ownerFlower, request: early, decision: "DENY", expectAgentFingerprint: FP, now: now() }).approval });
  check((await desk.callTool("wallet_relay_pull")).items.every((x) => x.kind === "spend"), "a decision waits until its spend has been relayed");
  clockMs += 4000 * 1000;
  check((await desk.callTool("wallet_relay_pull")).items.length === 0, "a spend past its deadline is not handed out");
  clockMs = T0 * 1000;

  for (const [args, re, what] of [
    [{ kind: "spend", file: "../state.json", status: "executed" }, /must be a name/, "a path instead of a name"],
    [{ kind: "spend", file: "..spend.json/../x.spend.json", status: "executed" }, /must be a name/, "a path that ends well"],
    [{ kind: "decision", file: f1, status: "done" }, /must be a name/, "a spend as a decision"],
    [{ kind: "spend", file: f1, status: "done" }, /can be executed, proposed, rejected/, "a result that a spend can't have"],
    [{ kind: "spend", file: f1, status: "executed", txs: ["x"] }, /transaction hashes/, "something that is no transaction"],
    [{ kind: "spend", file: f1, status: "executed", to: "x" }, /does not take/, "an unknown argument"],
  ]) await rejects(() => desk.callTool("wallet_relay_report", args), re, `refused: ${what}`);
  check((await desk.callTool("wallet_relay_report", { kind: "spend", file: f1, status: "rejected" })).status === "already executed" && existsSync(join(deskOut, OUTBOX_DIRS.sent, f1)), "a result can't be changed afterwards");
  check((await desk.callTool("wallet_relay_report", { kind: "spend", file: "9-pay-0.spend.json", status: "executed" })).status === "unknown", "one it never had is unknown");
  const liar = remoteOutbox({ client: { callTool: async () => ({ items: [{ kind: "spend", file: "../../x.spend.json", bundle: {} }] }) }, outbox: join(dir, "r15c") });
  await rejects(() => liar.pull(), /bad file name/, "a desk can't make the relayer write outside its folder");
  down = true;
  await rejects(() => remote.pull(), /tunnel is down/, "with the tunnel down, the pass fails and says why");
}

section("16. The owner is told when a request arrives: kf wallet review --watch");
{
  const home = join(dir, "home16"), env = { ...process.env, KEYFLOWER_PASSPHRASE: "wallet watch test passphrase", KEYFLOWER_HOME: home, KEYFLOWER_NEW_PASSPHRASE: undefined };
  const kf = (...args) => spawnSync(process.execPath, [CLI, ...args], { env, encoding: "utf8" });
  const af = join(dir, "agent16.flower"), pf = join(dir, "policy16.json"), st = join(dir, "s16.json"), ob = join(dir, "o16");
  kf("plant", "-f", af, "--label", "agent16");
  const AFP = JSON.parse(kf("wallet", "info", "-f", af, "--json").stdout).pqFingerprint;
  writeFileSync(pf, JSON.stringify({ ...policy, expiresAt: String(Math.floor(Date.now() / 1000) + 86400) }));
  const serve = [process.execPath, CLI, "wallet", "serve", "--policy", pf, "-f", af, "--state", st, "--outbox", ob, "--owner", OWNER_FP];
  const ask = (amount, reason) => JSON.parse(spawnSync(serve[0], serve.slice(1), { env, encoding: "utf8", input: `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "wallet_pay", arguments: { to: STRANGER, amount, reason } } })}\n` }).stdout).result.structuredContent;
  // The way to the desk fails while this file exists.
  const cut = join(dir, "cut16"), notes = join(dir, "notes16"), prog = join(dir, "notify16.mjs"), road = join(dir, "road16.mjs");
  writeFileSync(prog, `#!${process.execPath}\nimport { appendFileSync, readFileSync, existsSync, writeFileSync } from "node:fs";\nconst t = readFileSync(0, "utf8");\nif (!existsSync(${JSON.stringify(`${notes}.once`)})) { writeFileSync(${JSON.stringify(`${notes}.once`)}, ""); process.exit(1); }\nconsole.log("the notifier's own output");\nappendFileSync(${JSON.stringify(notes)}, JSON.stringify({ args: process.argv.length, ...JSON.parse(t) }) + "\\n");\n`, { mode: 0o755 });
  writeFileSync(road, `import { existsSync } from "node:fs"; import { spawn } from "node:child_process";\nif (existsSync(${JSON.stringify(cut)})) process.exit(1);\nconst c = spawn(${JSON.stringify(serve[0])}, ${JSON.stringify(serve.slice(1))}, { stdio: "inherit" });\nsetInterval(() => { if (existsSync(${JSON.stringify(cut)})) { c.kill("SIGKILL"); process.exit(1); } }, 50); c.on("close", () => process.exit(0));\n`);
  const first = ask("7", "there before the watch");
  const w = spawn(process.execPath, [CLI, "wallet", "review", "--expect", AFP, "--watch", "--interval", "1", "--on-request", prog, "--json", "--", process.execPath, road], { env, stdio: ["ignore", "pipe", "pipe"] });
  let out = "", err = "";
  w.stdout.on("data", (d) => { out += d; }); w.stderr.on("data", (d) => { err += d; });
  const events = () => out.split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return { event: "not json" }; } });
  const has = (event, id) => events().filter((e) => e.event === event && (!id || e.intentId === id));
  const noted = () => { try { return readFileSync(notes, "utf8").trim().split("\n").map((l) => JSON.parse(l)); } catch { return []; } };
  check(await waitFor(() => has("request", first.intentId).length === 1), "a request that was waiting is told at once");
  check(await waitFor(() => noted().length === 1) && noted()[0].intentId === first.intentId && noted()[0].args === 2 && noted()[0].reason === "there before the watch" && /ended with 1/.test(err), "the owner's program gets it as JSON, tried again after a failure, with nothing in its arguments");
  const second = ask("8", "came later");
  check(await waitFor(() => has("request", second.intentId).length === 1 && noted().length === 2), "a new one is told when it arrives");
  writeFileSync(cut, "");
  check(await waitFor(() => has("unreachable").length === 1), "when the desk can't be reached, the owner is told, once");
  const third = ask("9", "during the outage");
  await new Promise((r) => setTimeout(r, 2500));
  rmSync(cut);
  check(await waitFor(() => has("reachable").length === 1 && has("request", third.intentId).length === 1), "when it can be again, the watch goes on and tells what came meanwhile");
  check(has("unreachable").length === 1 && has("request").length === 3 && has("not json").length === 0, "nothing is told twice, and standard output holds only JSON");
  w.kill("SIGKILL");
  const wrong = spawn(process.execPath, [CLI, "wallet", "review", "--expect", OWNER_FP, "--watch", "--interval", "1", "--on-request", prog, "--json", "--", ...serve], { env, stdio: ["ignore", "pipe", "ignore"] });
  out = ""; wrong.stdout.on("data", (d) => { out += d; });
  check(await waitFor(() => has("unverified").length === 3) && has("request").length === 0 && noted().length === 3, "a desk that is not the pinned one: told as unverified, and the program does not run");
  wrong.kill("SIGKILL");
  const both = kf("wallet", "review", "--expect", AFP, "--watch", "--interactive", "--", ...serve), alone = kf("wallet", "review", "--expect", AFP, "--on-request", prog, "--", ...serve);
  check(both.status === 1 && /at most one/.test(both.stderr) && alone.status === 1 && /goes with --watch/.test(alone.stderr), "--watch goes alone, and --on-request only with it");
  const gone = kf("wallet", "review", "--expect", AFP, "--", join(dir, "no-such-program"));
  check(gone.status === 1 && /cannot run/.test(gone.stderr), "a command that can't be run: a plain error");
}

// ===========================================================================
section("H4. Desk guards: the same payment twice, and too many requests");
{
  const guardedDesk = (name, extra = {}) => newDesk(name, { guards: {}, ...extra });
  const HALF = (E18 / 2n).toString();
  const bill = { to: PAYEE1, amount: HALF, reason: "hosting bill" };
  const queued = (name) => readdirSync(join(dir, name, "outbox")).filter((f) => f.endsWith(".spend.json")).length;

  // O3: the same invoice, sent again word for word.
  clockMs = T0 * 1000;
  const desk = guardedDesk("h4a");
  const first = await desk.callTool("wallet_pay", bill);
  const e = await rejects(() => desk.callTool("wallet_pay", bill), /not signed.*already/is, "the same payee, asset and amount again: not signed");
  check(e?.message.includes(first.intentId) && e?.message.includes("queued") && e?.verdict?.violations[0].code === "LOOKS_LIKE_REPEAT" && e?.verdict?.earlier?.intentId === first.intentId, "the answer names the earlier payment and what became of it");
  check(queued("h4a") === 1 && state("h4a").nextNonce === "1", "nothing was queued and no nonce was used");
  relayerMoves("h4a", first.bundlePath, OUTBOX_DIRS.sent);
  const rpc = (await handleWalletRpc(desk, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "wallet_pay", arguments: bill } })).result;
  check(rpc.isError && rpc.structuredContent.violations[0] === "LOOKS_LIKE_REPEAT" && rpc.structuredContent.earlier.fate === "executed", "a retry after a lost answer learns that the payment went through");
  await rejects(() => desk.callTool("wallet_pay", { ...bill, reason: "another reason", evidence: [{ label: "x", content: "y" }], invoiceId: "INV-2" }), /not signed/, "another reason, evidence or a new invoice ID does not get it past");
  await rejects(() => desk.callTool("wallet_pay", { ...bill, notDuplicateOf: `0x${"11".repeat(32)}` }), /not signed/, "naming some other payment does not either");
  const second = await desk.callTool("wallet_pay", { ...bill, notDuplicateOf: first.intentId });
  check(second.decision === "allow", "a real second payment goes through once it names the first");
  await rejects(() => desk.callTool("wallet_pay", { ...bill, notDuplicateOf: first.intentId }), new RegExp(second.intentId), "a third must name the second: one name is good for one payment");
  await rejects(() => desk.callTool("wallet_pay", { ...bill, notDuplicateOf: "yes" }), /notDuplicateOf/, "notDuplicateOf must be an intent id");
  check((await desk.callTool("wallet_transfer", { asset: "tUSD", to: PAYEE1, amount: HALF.slice(0, 7), reason: "r" })).decision === "allow"
    && (await desk.callTool("wallet_pay", { ...bill, to: PAYEE2, amount: "7" })).decision === "allow", "another payee, asset or amount is not held up");
  const call = { target: MERCHANT, data: buyData(1), reason: "buy" };
  await desk.callTool("wallet_call", call);
  check((await desk.callTool("wallet_call", { ...call, data: buyData(2) })).decision === "allow", "a call with other data is another call");
  await rejects(() => desk.callTool("wallet_call", call), /not signed/, "the same call again is not signed");

  // An invoice ID is remembered for good.
  clockMs = T0 * 1000;
  const inv = guardedDesk("h4b");
  const paid = await inv.callTool("wallet_pay", { ...bill, invoiceId: "BH-1201" });
  relayerMoves("h4b", paid.bundlePath, OUTBOX_DIRS.sent);
  clockMs = (T0 + 5 * 86400) * 1000;
  for (const [args, msg] of [
    [{ invoiceId: "BH-1201" }, "the same invoice ID five days later: refused"],
    [{ invoiceId: " bh-1201 ", amount: "1" }, "also with another amount, case or spaces"],
    [{ invoiceId: "BH-1201", notDuplicateOf: paid.intentId }, "and there is no second step past an invoice ID"],
  ]) await rejects(() => inv.callTool("wallet_pay", { ...bill, ...args }), /BH-1201.*already/is, msg);
  check((await inv.callTool("wallet_pay", { ...bill, invoiceId: "BH-1301" })).decision === "allow", "the next bill of the same amount goes through, without a second step");
  check((await inv.callTool("wallet_pay", { ...bill, to: PAYEE2, invoiceId: "BH-1201" })).decision === "allow", "another payee may use the same number");
  for (const bad of ["", "   ", 7, "x".repeat(129)]) await rejects(() => inv.callTool("wallet_pay", { ...bill, amount: "3", invoiceId: bad }), /invoiceId/, `invoiceId ${JSON.stringify(bad).slice(0, 12)} is refused`);
  check((await inv.callTool("wallet_status")).recent.some((r) => r.invoiceId === "BH-1201"), "wallet_status shows invoice IDs");

  // Restart and trim.
  clockMs = T0 * 1000;
  const old = guardedDesk("h4c");
  const kept = await old.callTool("wallet_pay", { ...bill, invoiceId: "KEEP-1" });
  relayerMoves("h4c", kept.bundlePath, OUTBOX_DIRS.sent);
  for (let i = 0; i < 2; i++) await old.callTool("wallet_pay", { ...bill, amount: String(100 + i) });
  const st = state("h4c");
  const filler = Array.from({ length: 600 }, (_, i) => ({ ...st.bundles[1], nonce: String(1000 + i), file: `${1000 + i}-x.spend.json`, intentId: `0x${(i + 1).toString(16).padStart(64, "0")}`, amount: "0", deadline: "1" }));
  writeFileSync(join(dir, "h4c", "state.json"), JSON.stringify({ ...st, bundles: [...st.bundles, ...filler] }));
  const again = guardedDesk("h4c");
  await again.callTool("wallet_pay", { ...bill, amount: "5" });
  check(!state("h4c").bundles.some((b) => b.intentId === kept.intentId), "(the paid bundle was trimmed from the list)");
  await rejects(() => guardedDesk("h4c").callTool("wallet_pay", { ...bill, invoiceId: "KEEP-1" }), /KEEP-1/, "the invoice is still remembered after the trim and a restart");
  rmSync(join(dir, "h4c", "outbox"), { recursive: true });
  clockMs += 3600_000; // past every deadline: only the memory of the payment is left
  await rejects(() => guardedDesk("h4c").callTool("wallet_pay", { ...bill, invoiceId: "KEEP-1" }), /KEEP-1/, "and when the outbox was cleaned out");
  const legacy = guardedDesk("h4d");
  await legacy.callTool("wallet_pay", bill);
  const { guard, ...before } = state("h4d");
  writeFileSync(join(dir, "h4d", "state.json"), JSON.stringify(before));
  await rejects(() => guardedDesk("h4d").callTool("wallet_pay", bill), /not signed/, "payments from before this version count too");

  // What never went through may be tried again.
  const retry = guardedDesk("h4e");
  const lost = await retry.callTool("wallet_pay", { ...bill, invoiceId: "R-1" });
  relayerMoves("h4e", lost.bundlePath, OUTBOX_DIRS.rejected);
  const ok = await retry.callTool("wallet_pay", { ...bill, invoiceId: "R-1" });
  check(ok.decision === "allow", "after a rejection the same invoice goes through");
  clockMs += 301_000;
  check((await retry.callTool("wallet_pay", { ...bill, invoiceId: "R-1" })).decision === "allow", "and after it expired unsent");

  // The chain knows better than a folder: a relayer that lost its answer files a payment as rejected.
  clockMs = T0 * 1000;
  let nonce = "0", proposalStatus = "Pending";
  const chain = {
    module: MODULE, session: async () => ({ active: true, nonce, expiresAt: policy.expiresAt, pqFingerprint: FP16, policyHash: POLICY_HASH }),
    paused: async () => false, pqRevoked: async () => false, budget: async () => ({ spentThisWindow: "0" }), accountCap: async () => null, previewSpend: async () => 0n,
    proposal: async () => ({ status: proposalStatus }),
  };
  const linked = guardedDesk("h4f", { chain });
  const landed = await linked.callTool("wallet_pay", { ...bill, invoiceId: "C-1" });
  relayerMoves("h4f", landed.bundlePath, OUTBOX_DIRS.rejected);
  nonce = "1";
  await rejects(() => linked.callTool("wallet_pay", { ...bill, invoiceId: "C-1" }), /C-1/, "filed as rejected, but its nonce was used on-chain: it still counts");
  const asked = await linked.callTool("wallet_pay", { to: STRANGER, amount: HALF, invoiceId: "C-2", reason: "new payee" });
  relayerMoves("h4f", asked.bundlePath, OUTBOX_DIRS.proposed);
  nonce = "2";
  await rejects(() => linked.callTool("wallet_pay", { to: STRANGER, amount: HALF, invoiceId: "C-2", reason: "new payee" }), /waiting for the owner/, "a request that waits for the owner is not asked twice");
  proposalStatus = "Rejected";
  await rejects(() => linked.callTool("wallet_pay", { to: STRANGER, amount: HALF, invoiceId: "C-2", reason: "please" }), /the owner said no/, "one the owner denied is not simply asked again");
  check((await linked.callTool("wallet_pay", { to: STRANGER, amount: "9", invoiceId: "C-2", reason: "corrected" })).decision === "needs-approval", "but the invoice may come back with a corrected amount");

  // O4: a flood of requests to the owner.
  clockMs = T0 * 1000;
  const ask = (d, n, more = {}) => d.callTool("wallet_pay", { to: STRANGER, amount: String(1000 + n), reason: `request ${n}`, ...more });
  const flood = async (d, from, count, more = { ttlSeconds: 300 }) => { let signed = 0; for (let i = 0; i < count; i++) { try { await ask(d, from + i, more); signed++; } catch (x) { if (x.verdict?.violations[0].code !== "TOO_MANY_REQUESTS") throw x; } } return signed; };
  const f = guardedDesk("h4g");
  check(await flood(f, 0, 100) === 10 && queued("h4g") === 10 && state("h4g").nextNonce === "10", "100 requests in a row: 10 signed, 90 refused before signing");
  check((await f.callTool("wallet_pay", bill)).decision === "allow", "a payment within the limits still goes through");
  check((await guardedDesk("h4g").callTool("wallet_status")).guards.openRequests === 10, "wallet_status says how many are open, also after a restart");
  clockMs += 301_000;
  check(await flood(guardedDesk("h4g"), 200, 100) === 10, "once those expired, 10 more: the second cap, 20 an hour, is full");
  clockMs += 301_000;
  check(await flood(f, 400, 50) === 0, "expired requests make no room in the hour: short deadlines are no way round");
  clockMs = (T0 + 3602) * 1000;
  check(await flood(f, 500, 50) === 10, "an hour after the first ten, ten more");

  // The settings are the desk's own.
  clockMs = T0 * 1000;
  const own = guardedDesk("h4h", { guards: { repeatWindowSeconds: 0, maxOpenRequests: 2, maxRequestsPerHour: 3 } });
  check(own.policyHash === POLICY_HASH, "guard settings do not change the policy hash");
  await own.callTool("wallet_pay", bill);
  check((await own.callTool("wallet_pay", bill)).decision === "allow", "repeatWindowSeconds 0 turns the look-alike check off");
  check(await flood(own, 0, 5) === 2, "maxOpenRequests 2 is kept to");
  for (const g of [{ maxOpenRequests: 0 }, { maxRequestsPerHour: 1.5 }, { repeatWindowSeconds: -1 }, { typo: 1 }]) await rejects(async () => guardedDesk("h4i", { guards: g }), /guard/i, `guards ${JSON.stringify(g)} are refused`);
}

// ===========================================================================
section("13. A request to the owner stays open long enough to be answered");
{
  clockMs = T0 * 1000;
  const HOUR = 3600, DAY = 86400;
  const dayPolicy = { ...policy, maxIntentTtlSeconds: 7 * DAY };
  const desk = newDesk("ttl1", { policy: dayPolicy, ownerFingerprint: OWNER_FP });
  const small = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "10", reason: "within the limits" });
  const over = await desk.callTool("wallet_pay", { to: STRANGER, amount: "10", reason: "new supplier" });
  check(BigInt(small.deadline) === BigInt(T0 + 300), "a payment within the limits still lapses after 5 minutes");
  check(over.decision === "needs-approval" && BigInt(over.deadline) === BigInt(T0 + DAY), "one that needs the owner waits a day");
  check((await desk.status()).approvalTtlSeconds === String(DAY), "wallet_status says how long that is");
  clockMs += 20 * HOUR * 1000;
  const open = await desk.callTool("wallet_approvals");
  check(open.requests.length === 1 && open.requests[0].intentId === over.intentId, "20 hours later the owner still sees it (before: gone after 5 minutes)");
  const yes = signOwnerDecision({ flower: ownerFlower, request: open.requests[0], decision: "APPROVE", expectAgentFingerprint: FP, now: now() });
  check((await desk.callTool("wallet_decide", { approval: yes.approval })).status === "queued", "and can approve it");
  clockMs = (T0 + DAY + 1) * 1000;
  check((await desk.callTool("wallet_approvals")).requests.length === 0, "after a day it is gone");

  clockMs = T0 * 1000;
  const strict = newDesk("ttl2", { ownerFingerprint: OWNER_FP });
  check(BigInt((await strict.callTool("wallet_pay", { to: STRANGER, amount: "10", reason: "x" })).deadline) === BigInt(T0 + 3600 - 60), "never past the owner's policy (1 hour here), less a minute for clocks that differ");
  check(BigInt((await strict.callTool("wallet_pay", { to: STRANGER, amount: "11", reason: "quote ends soon", ttlSeconds: 120 })).deadline) === BigInt(T0 + 120), "an agent that names a time gets that time");
  const tiny = newDesk("ttl3", { policy: { ...policy, maxIntentTtlSeconds: 45 } });
  check(BigInt((await tiny.callTool("wallet_pay", { to: STRANGER, amount: "10", reason: "x" })).deadline) === BigInt(T0 + 45), "a policy shorter than the margin: the ordinary time, never less");
  const ending = newDesk("ttl4", { policy: { ...dayPolicy, expiresAt: String(T0 + 2 * HOUR) } });
  check(BigInt((await ending.callTool("wallet_pay", { to: STRANGER, amount: "10", reason: "x" })).deadline) === BigInt(T0 + 2 * HOUR), "nor past the end of the agent's session");
  const set = newDesk("ttl5", { policy: dayPolicy, approvalTtlSec: 2 * HOUR });
  check(BigInt((await set.callTool("wallet_pay", { to: STRANGER, amount: "10", reason: "x" })).deadline) === BigInt(T0 + 2 * HOUR), "--approval-ttl sets it");
  for (const bad of [10, 1.5, NaN]) await rejects(async () => newDesk("ttl6", { approvalTtlSec: bad }), /approval ttl/, `approval ttl ${bad}: refused`);
  check(spendPolicyHash(policy) === POLICY_HASH && spendPolicyHash(dayPolicy) !== POLICY_HASH, "the policy hash changes only when the owner changes the policy");

  // A chain whose clock is so far behind that it refuses the later deadline.
  const lag = fakeChain();
  lag.previewSpend = async (f) => (BigInt(f.deadline) > BigInt(T0 + 600) ? 1n << BigInt(SPEND_VIOLATIONS.find((v) => v.code === "DEADLINE_TOO_FAR").bit) : 0n);
  const behind = newDesk("ttl7", { chain: lag });
  const kept = await behind.callTool("wallet_pay", { to: STRANGER, amount: "10", reason: "x" });
  check(kept.decision === "needs-approval" && BigInt(kept.deadline) === BigInt(T0 + 300), "if the chain refuses the longer time, the request goes out with the short one instead of failing");
}

// ===========================================================================
section("14. A cap that all agents of the account share");
{
  clockMs = T0 * 1000;
  const chain = fakeChain({ caps: { [NATIVE_ASSET]: { perWindow: "1000", windowSeconds: "86400", spentThisWindow: "700" } } });
  const desk = newDesk("cap1", { chain, ownerFingerprint: OWNER_FP });
  const b = (await desk.status()).budgets.find((x) => x.asset === "native");
  check(b.allAgents.perWindow === "1000" && b.allAgents.spent === "700" && b.allAgents.remaining === "300" && b.maxNextSpend === "300", "wallet_status: what all agents have left, and the next payment held to it");
  check(!(await desk.status()).budgets.find((x) => x.asset !== "native").allAgents, "no cap on the stablecoin: none shown");
  const one = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "200", reason: "first" });
  check(one.decision === "allow" && (await desk.status()).budgets[0].allAgents.remaining === "100", "200 of the 300 left: allowed, and counted before the chain has seen it");
  const two = await desk.callTool("wallet_pay", { to: PAYEE1, amount: "101", reason: "second" });
  check(two.decision === "needs-approval" && two.violations.join() === "OVER_ACCOUNT_WINDOW", "101 more: needs the owner [OVER_ACCOUNT_WINDOW], although this agent's own budget has room");
  check(BigInt(two.deadline) > BigInt(T0 + 3000), "and that request waits for the owner too, not 5 minutes");
  const broken = newDesk("cap2", { chain: { ...fakeChain(), accountCap: async () => { throw new Error("RPC eth_call: HTTP 502"); } } });
  await rejects(() => broken.callTool("wallet_pay", { to: PAYEE1, amount: "1", reason: "x" }), /502/, "a cap that cannot be read: nothing is signed");

  // The race: signed within every limit, but another agent used up the cap first.
  const raced = newDesk("cap3", { chain, ownerFingerprint: OWNER_FP });
  const p = await raced.callTool("wallet_pay", { to: PAYEE1, amount: "300", reason: "signed in time" });
  check(p.decision === "allow" && (await raced.callTool("wallet_approvals")).requests.length === 0, "signed as within every limit: nothing for the owner yet");
  relayerMoves("cap3", p.bundlePath, OUTBOX_DIRS.proposed); // the module made it a proposal
  chain.s.session.nonce = "8";
  chain.s.proposals[p.intentId] = "Pending";
  chain.s.proposalViolations = String(1n << BigInt(SPEND_VIOLATIONS.find((v) => v.code === "OVER_ACCOUNT_WINDOW").bit));
  const list = (await raced.callTool("wallet_approvals")).requests;
  check(list.length === 1 && list[0].intentId === p.intentId && list[0].violations.join() === "OVER_ACCOUNT_WINDOW", "once the module made it a proposal the owner sees it, with the reason (before: hidden)");
  check((await raced.status()).pendingApprovals.length === 1, "and the agent sees that it waits");
  const ok = signOwnerDecision({ flower: ownerFlower, request: list[0], decision: "APPROVE", expectAgentFingerprint: FP, now: now() });
  check((await raced.callTool("wallet_decide", { approval: ok.approval })).status === "queued", "the owner can approve it (before: \"needs no owner decision\")");
}

rmSync(dir, { recursive: true, force: true });
console.log(`\nwallet-desk: ${pass} passed, ${fail} failed`);
