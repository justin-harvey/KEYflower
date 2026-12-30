// KEYflower Agent Wallet M5: local rehearsal of contracts/WALLET-FUJI-RUNBOOK.md
// (`cd contracts && npm run test:wallet-fuji`).
//
// Runs the runbook's own commands as child processes against a real JSON-RPC
// node (`hardhat node`, chainId 43113, Cancun), the way an operator would run
// them against Fuji. The only differences from the live pilot: the RPC URL,
// prefunded dev accounts instead of faucet AVAX, and a private EntryPoint
// (--deploy-entry-point) because the canonical v0.7 address has no code locally.
import { ethers } from "ethers";
import { readFileSync, writeFileSync, mkdtempSync, rmSync, readdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { assertPilotChain, CANONICAL_ENTRYPOINT_V07, WALLET_MANIFEST_KIND, checkSetSession } from "../scripts/deploy-wallet-fuji.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const REPO = dirname(ROOT);
const CLI = join(REPO, "cli.mjs");
const PILOT = join(ROOT, "scripts", "deploy-wallet-fuji.mjs");
const RELAY = join(ROOT, "scripts", "wallet-relay.mjs");

let pass = 0, fail = 0;
const check = (cond, msg) => {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
};
const section = (t) => console.log(`\n${t}`);

const tmp = mkdtempSync(join(tmpdir(), "kf-wallet-fuji-"));
const f = (n) => join(tmp, n);

// ------------------------------------------------------------ hardhat node
const port = 18545 + Math.floor(Math.random() * 1000);
const RPC = `http://127.0.0.1:${port}`;
const node = spawn(process.execPath, [join(ROOT, "node_modules", "hardhat", "internal", "cli", "bootstrap.js"), "node", "--hostname", "127.0.0.1", "--port", String(port)], {
  cwd: ROOT, env: { ...process.env, HARDHAT_DISABLE_TELEMETRY_PROMPT: "true" }, stdio: ["ignore", "pipe", "pipe"],
});
let nodeLog = "";
await new Promise((res, rej) => {
  const t = setTimeout(() => rej(new Error(`hardhat node did not start:\n${nodeLog}`)), 60_000);
  const on = (d) => { nodeLog += d; if (/Started HTTP and WebSocket JSON-RPC server/.test(nodeLog)) { clearTimeout(t); res(); } };
  node.stdout.on("data", on);
  node.stderr.on("data", on);
  node.on("exit", (c) => rej(new Error(`hardhat node exited ${c}:\n${nodeLog}`)));
});
node.removeAllListeners("exit");
const provider = new ethers.JsonRpcProvider(RPC, undefined, { cacheTimeout: -1 });
const dev = (i) => ethers.HDNodeWallet.fromPhrase("test test test test test test test test test test test junk", undefined, `m/44'/60'/0'/0/${i}`);

const DEPLOYER = dev(0), RELAYER = dev(1);
const OWNER = ethers.Wallet.createRandom(); // owns the account; needs no AVAX (owner UserOps are prefunded by the account)
const SESSION = ethers.Wallet.createRandom(); // the agent's EVM session key: held by the relayer only
const PAYEE = ethers.Wallet.createRandom().address.toLowerCase();

const KF_ENV = { KEYFLOWER_HOME: f("kfhome"), KEYFLOWER_PASSPHRASE: "fuji rehearsal passphrase" };
function run(file, args, { env = {}, input = "" } = {}) {
  return new Promise((resolve) => {
    const c = spawn(process.execPath, [file, ...args], { cwd: ROOT, env: { ...process.env, ...KF_ENV, ...env }, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    c.stdout.on("data", (d) => { stdout += d; });
    c.stderr.on("data", (d) => { stderr += d; });
    c.on("close", (status) => resolve({ status, stdout, stderr }));
    c.stdin.end(input);
  });
}
const pilot = (args, env) => run(PILOT, [...args, "--rpc", RPC], { env });
const kf = (args, opts) => run(CLI, args, opts);
const relay = (extraArgs = []) => run(RELAY, ["--rpc", RPC, "--module", M.module, "--expect", DESK_FP, "--outbox", f("outbox"), "--policy", f("policy.json"), ...extraArgs],
  { env: { SESSION_KEY: SESSION.privateKey, RELAYER_KEY: RELAYER.privateKey } });
const json = (r) => { try { return JSON.parse(r.stdout); } catch { return null; } };
const toolCall = (name, args) => `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })}\n`;
let M, DESK_FP, OWNER_FP;
const deskArgs = () => ["wallet", "serve", "--policy", f("policy.json"), "--rpc", RPC, "-f", f("desk.flower"), "--state", f("desk-state.json"), "--outbox", f("outbox"), "--owner", OWNER_FP];

try {
  // =========================================================================
  section("0. Guards");
  {
    let threw = null;
    try { assertPilotChain(43114); } catch (e) { threw = e.message; }
    check(/refusing Avalanche C-Chain mainnet/.test(threw ?? ""), "mainnet 43114 is always refused");
    threw = null;
    try { assertPilotChain(1); } catch (e) { threw = e.message; }
    check(/--allow-chain-id 1/.test(threw ?? "") && assertPilotChain(5, { allowChainId: 5 }) === 5, "other chains need an explicit --allow-chain-id");
  }

  // =========================================================================
  section("1. Runbook step 2: plan (read-only)");
  {
    const r = await pilot(["plan"], { DEPLOYER_KEY: DEPLOYER.privateKey });
    const p = json(r);
    check(r.status === 1 && p && !p.entryPointLive && p.problems.some((x) => x.includes(CANONICAL_ENTRYPOINT_V07)),
      "plan without --deploy-entry-point on a chain with no canonical EntryPoint v0.7: flags it, exit 1");
    const r2 = await pilot(["plan", "--deploy-entry-point"], { DEPLOYER_KEY: DEPLOYER.privateKey });
    const p2 = json(r2);
    check(r2.status === 0 && p2.ok && p2.chainId === 43113 && Number(p2.deployerBalanceAvax) > 1, "plan --deploy-entry-point: ok, chain 43113, deployer funded");
    const poor = ethers.Wallet.createRandom();
    const r3 = await pilot(["plan", "--deploy-entry-point"], { DEPLOYER_KEY: poor.privateKey });
    check(r3.status === 1 && json(r3)?.problems.some((x) => /faucet/.test(x)), "an unfunded deployer is caught before any broadcast, with the faucet link");
  }

  // =========================================================================
  section("2. Runbook step 3: deploy");
  {
    const r = await pilot(["deploy", "--owner", OWNER.address, "--deploy-entry-point", "--fund-avax", "0.2", "--mint-usd", "1000", "--out", f("manifest.json")], { DEPLOYER_KEY: DEPLOYER.privateKey });
    check(r.status === 0, `deploy exits 0${r.status ? `: ${r.stderr}` : ""}`);
    M = JSON.parse(readFileSync(f("manifest.json"), "utf8"));
    check(M.kind === WALLET_MANIFEST_KIND && M.network === "local" && M.chainId === "43113" && M.owner === OWNER.address.toLowerCase() && !M.entryPointCanonical,
      "manifest: kind, network local, chain 43113, owner, private EntryPoint flagged");
    check(M.stablecoin.deployed && M.stablecoin.symbol === "tUSD" && M.stablecoin.decimals === 6 && M.explorer === null, "pilot tUSD deployed, no explorer links for a local chain");
    const v = json(await pilot(["verify", "--manifest", f("manifest.json"), "--json"]));
    const byName = Object.fromEntries(v.checks.map((c) => [c.name, c.ok]));
    check(!v.ok && byName["module installed as validator"] === false && byName["account holds AVAX"] && byName["account holds tUSD"],
      "verify before install: fails on the module checks only; balances 0.2 AVAX / 1000 tUSD");
    check(v.balances.avax === "0.2" && v.balances.tUSD === "1000.0", "account float exactly as requested");
  }

  // =========================================================================
  section("3. Runbook step 4: install the module (owner UserOps, self-bundled)");
  {
    const wrong = await pilot(["install", "--manifest", f("manifest.json")], { OWNER_KEY: RELAYER.privateKey, DEPLOYER_KEY: DEPLOYER.privateKey });
    check(wrong.status === 1 && /OWNER_KEY is .* but the account's owner is/.test(wrong.stderr), "install refuses an OWNER_KEY that is not the account's owner");
    const r = await pilot(["install", "--manifest", f("manifest.json")], { OWNER_KEY: OWNER.privateKey, DEPLOYER_KEY: DEPLOYER.privateKey });
    const done = json(r);
    check(r.status === 0 && done?.length === 2 && done.map((d) => d.type).join() === "validator,executor", `install: validator + executor${r.status ? `: ${r.stderr}` : ""}`);
    const again = json(await pilot(["install", "--manifest", f("manifest.json")], { OWNER_KEY: OWNER.privateKey, DEPLOYER_KEY: DEPLOYER.privateKey }));
    check(Array.isArray(again) && again.length === 0, "install is idempotent (already installed: no UserOps)");
  }

  // =========================================================================
  section("4. Runbook steps 5-6: identities, policy, session");
  {
    await kf(["plant", "-f", f("desk.flower"), "--label", "fuji-wallet-desk"]);
    await kf(["plant", "-f", f("owner.flower"), "--label", "fuji-wallet-owner"]);
    DESK_FP = json(await kf(["wallet", "info", "-f", f("desk.flower"), "--json"])).pqFingerprint;
    OWNER_FP = json(await kf(["wallet", "info", "-f", f("owner.flower"), "--json"])).pqFingerprint;
    check(Boolean(DESK_FP && OWNER_FP && DESK_FP !== OWNER_FP), "desk and owner ML-DSA-87 identities planted (distinct fingerprints)");

    const r = await pilot(["policy-template", "--manifest", f("manifest.json"), "--agent", SESSION.address, "--payees", PAYEE, "--out", f("policy.json")]);
    const pol = JSON.parse(readFileSync(f("policy.json"), "utf8"));
    check(r.status === 0 && pol.account === M.account && pol.module === M.module && pol.agent === SESSION.address.toLowerCase()
      && pol.assets[0].perTx === ethers.parseEther("0.01").toString() && pol.assets[1].asset === M.stablecoin.address && pol.payees[0] === PAYEE,
      "policy-template: bound to the deployment; 0.01 AVAX / 10 tUSD per tx; one payee");

    const ps = await kf(["wallet", "policy", f("policy.json"), "-f", f("desk.flower"), "--json"]);
    writeFileSync(f("set-session.json"), ps.stdout);
    let cross = true;
    try { checkSetSession(M, json(ps)); } catch { cross = false; }
    check(ps.status === 0 && cross, "kf wallet policy --json output cross-checks against the manifest");
    const tampered = { ...json(ps), policyHash: ethers.ZeroHash };
    writeFileSync(f("set-session-bad.json"), JSON.stringify(tampered));
    const bad = await pilot(["session", "--manifest", f("manifest.json"), "--set-session", f("set-session-bad.json")], { OWNER_KEY: OWNER.privateKey, DEPLOYER_KEY: DEPLOYER.privateKey });
    check(bad.status === 1 && /policyHash mismatch/.test(bad.stderr), "session refuses a setSession whose policyHash does not recompute");

    const s = await pilot(["session", "--manifest", f("manifest.json"), "--set-session", f("set-session.json")], { OWNER_KEY: OWNER.privateKey, DEPLOYER_KEY: DEPLOYER.privateKey });
    check(s.status === 0, `session registered${s.status ? `: ${s.stderr}` : ""}`);
    const v = await pilot(["verify", "--manifest", f("manifest.json"), "--policy", f("policy.json")]);
    check(v.status === 0 && /✓ session for .* is active/.test(v.stdout) && /✓ on-chain policyHash matches --policy/.test(v.stdout) && !/✗/.test(v.stdout), "verify --policy: every check passes");
  }

  // =========================================================================
  section("5. Runbook step 7: one in-limit payment (desk → relayer → chain)");
  {
    const r = await kf(deskArgs(), { input: toolCall("wallet_pay", { to: PAYEE, amount: ethers.parseEther("0.005").toString(), reason: "fuji pilot: in-limit payment" }) });
    const out = JSON.parse(r.stdout.trim().split("\n")[0]).result.structuredContent;
    check(out.decision === "allow" && out.nonce === "0", `desk: wallet_pay 0.005 AVAX → allow, nonce 0${out.decision !== "allow" ? `: ${r.stderr}` : ""}`);
    const before = await provider.getBalance(PAYEE);
    const rl = await relay();
    check(rl.status === 0 && /^executed /m.test(rl.stdout), `relayer: executed${rl.status ? `: ${rl.stderr}` : ""}`);
    check((await provider.getBalance(PAYEE)) - before === ethers.parseEther("0.005"), "payee received exactly 0.005 AVAX from the smart account");
  }

  // =========================================================================
  section("6. Runbook step 8: one over-limit payment, approved by the owner");
  {
    const r = await kf(deskArgs(), { input: toolCall("wallet_pay", { to: PAYEE, amount: ethers.parseEther("0.02").toString(), reason: "fuji pilot: over the per-tx cap" }) });
    const out = JSON.parse(r.stdout.trim().split("\n")[0]).result.structuredContent;
    check(out.decision === "needs-approval" && out.violations.join() === "OVER_PER_TX", "desk: wallet_pay 0.02 AVAX → needs-approval [OVER_PER_TX]");
    const rl = await relay();
    check(rl.status === 0 && /^proposed /m.test(rl.stdout), "relayer: the module records an on-chain proposal (no funds move)");

    const list = await kf(["wallet", "review", "-f", f("owner.flower"), "--expect", DESK_FP, "--json", "--", process.execPath, CLI, ...deskArgs()]);
    const rows = json(list);
    check(list.status === 0 && rows?.length === 1 && rows[0].intentId === out.intentId && !rows[0].error, "owner: kf wallet review lists the request, verified against the pinned desk");

    const proposed = readdirSync(f("outbox/proposed")).find((n) => n.endsWith(".spend.json") && JSON.parse(readFileSync(f(`outbox/proposed/${n}`), "utf8")).intentId === out.intentId);
    const apr = await kf(["wallet", "approve", f(`outbox/proposed/${proposed}`), "-f", f("owner.flower"), "--expect", DESK_FP, "--reason", "pilot: approved", "-o", f("decision.json")]);
    check(apr.status === 0 && existsSync(f("decision.json")), "owner: kf wallet approve signs APPROVE (ML-DSA-87) offline");

    const wrongSig = await pilot(["sign-decision", f("decision.json"), "--manifest", f("manifest.json")], { OWNER_KEY: RELAYER.privateKey });
    check(wrongSig.status === 1, "sign-decision refuses a key that is not the account's owner");
    const sg = await pilot(["sign-decision", f("decision.json"), "--manifest", f("manifest.json")], { OWNER_KEY: OWNER.privateKey });
    const sig = sg.stdout.trim();
    check(sg.status === 0 && /^0x[0-9a-f]{130}$/.test(sig), "sign-decision: the owner's EIP-712 SpendDecision signature (owner-device stand-in)");

    const sub = await kf(["wallet", "review", "--submit", f("decision.json"), "--owner-signature", sig, "--json", "--", process.execPath, CLI, ...deskArgs()]);
    check(sub.status === 0 && json(sub)?.status === "queued", `owner: kf wallet review --submit queues the decision at the desk${sub.status ? `: ${sub.stderr}` : ""}`);

    const before = await provider.getBalance(PAYEE);
    const rd = await relay(["--owner", OWNER_FP]);
    check(rd.status === 0 && /^APPROVE \+ executed /m.test(rd.stdout) && !/rejected/.test(rd.stdout + rd.stderr), `decision relayer (no OWNER_KEY): records + executes${rd.status ? `: ${rd.stderr}` : ""}`);
    check((await provider.getBalance(PAYEE)) - before === ethers.parseEther("0.02"), "payee received the approved 0.02 AVAX");
    const done = readdirSync(f("outbox/decisions/done")).filter((n) => !n.endsWith(".tx"));
    check(done.length === 1, "decision bundle moved to decisions/done");
  }

  // =========================================================================
  section("6b. F4: register a decision co-signer instead of putting OWNER_KEY on the relayer");
  {
    const keys = { OWNER_KEY: OWNER.privateKey, DEPLOYER_KEY: DEPLOYER.privateKey };
    const man = JSON.parse(readFileSync(f("manifest.json"), "utf8"));
    const mod = new ethers.Contract(man.module, ["function getCoSigner(address) view returns (address signer, uint64 serial)", "function coSignerAllowance(address,address) view returns (uint256)"], provider);
    const cosigner = ethers.Wallet.createRandom().address;
    const bad = await pilot(["co-signer", "--manifest", f("manifest.json"), "--signer", cosigner], keys);
    check(bad.status !== 0 && /--avax and\/or --stable/.test(bad.stderr), "co-signer without an allowance is refused before any UserOp");
    const c = await pilot(["co-signer", "--manifest", f("manifest.json"), "--signer", cosigner, "--avax", "0.01", "--stable", "5"], keys);
    const cs = await mod.getCoSigner(man.account);
    check(c.status === 0 && cs.signer.toLowerCase() === cosigner.toLowerCase()
      && await mod.coSignerAllowance(man.account, ethers.ZeroAddress) === ethers.parseEther("0.01")
      && await mod.coSignerAllowance(man.account, man.stablecoin.address) === 5_000_000n, `co-signer: registered with 0.01 AVAX + 5 tUSD approval allowance${c.status ? `: ${c.stderr}` : ""}`);
    const r = await pilot(["co-signer", "--manifest", f("manifest.json"), "--signer", ethers.ZeroAddress], keys);
    check(r.status === 0 && (await mod.getCoSigner(man.account)).signer === ethers.ZeroAddress, "co-signer --signer 0x0: removed");
  }

  // =========================================================================
  section("6c. F3: allow a sponsoring paymaster for agent UserOps");
  {
    const keys = { OWNER_KEY: OWNER.privateKey, DEPLOYER_KEY: DEPLOYER.privateKey };
    const man = JSON.parse(readFileSync(f("manifest.json"), "utf8"));
    const mod = new ethers.Contract(man.module, ["function isAgentPaymaster(address,address) view returns (bool)"], provider);
    const a = JSON.parse(readFileSync(join(ROOT, "out", "wallet", "MockSponsorPaymaster.json"), "utf8"));
    const pm = await new ethers.ContractFactory(a.abi, a.bytecode, DEPLOYER.connect(provider)).deploy(man.entryPoint);
    await pm.waitForDeployment();
    const PM = pm.target.toLowerCase();
    const none = await pilot(["paymaster", "--manifest", f("manifest.json"), "--address", ethers.Wallet.createRandom().address], keys);
    check(none.status !== 0 && /no contract at/.test(none.stderr), "paymaster --address <an EOA>: refused before any UserOp");
    const on = await pilot(["paymaster", "--manifest", f("manifest.json"), "--address", PM], keys);
    check(on.status === 0 && (await mod.isAgentPaymaster(man.account, PM)), `paymaster: allowed for agent UserOps${on.status ? `: ${on.stderr}` : ""}`);
    const off = await pilot(["paymaster", "--manifest", f("manifest.json"), "--address", PM, "--remove"], keys);
    check(off.status === 0 && !(await mod.isAgentPaymaster(man.account, PM)), "paymaster --remove: disallowed again");
  }

  // =========================================================================
  section("6d. A cap that all agents of the account share");
  {
    const keys = { OWNER_KEY: OWNER.privateKey, DEPLOYER_KEY: DEPLOYER.privateKey };
    const man = JSON.parse(readFileSync(f("manifest.json"), "utf8"));
    const mod = new ethers.Contract(man.module, ["function getAccountCap(address,address) view returns (uint256 perWindow, uint64 windowSeconds, uint256 spentThisWindow)"], provider);
    const capOf = async (asset) => (await mod.getAccountCap(man.account, asset)).toArray().slice(0, 2).map(String).join();
    const cap = (...more) => pilot(["account-cap", "--manifest", f("manifest.json"), ...more], keys);
    const both = await cap("--avax", "1", "--stable", "1");
    check(both.status !== 0 && /either --avax or --stable/.test(both.stderr), "account-cap with two assets at once is refused before any UserOp");
    const zero = await cap("--avax", "0");
    check(zero.status !== 0 && /more than 0/.test(zero.stderr), "account-cap of 0 is refused (use the kill switch)");
    const short = await cap("--avax", "1", "--window", "5");
    check(short.status !== 0 && /--window must be/.test(short.stderr), "account-cap with a 5 second window is refused");
    const on = await cap("--avax", "0.05");
    check(on.status === 0 && await capOf(ethers.ZeroAddress) === `${ethers.parseEther("0.05")},86400`, `account-cap --avax 0.05: set, per day${on.status ? `: ${on.stderr}` : ""}`);
    const st = await cap("--stable", "40", "--window", "3600");
    check(st.status === 0 && await capOf(man.stablecoin.address) === "40000000,3600", "account-cap --stable 40 --window 3600: 40 tUSD an hour");
    const status = await kf(["wallet", "status", "--policy", f("policy.json"), "--rpc", RPC, "-f", f("desk.flower"), "--state", f("desk-state.json"), "--outbox", f("outbox")]);
    check(status.status === 0 && /all agents remaining \d+ of 50000000000000000/.test(status.stdout), `kf wallet status shows what all agents have left${status.status ? `: ${status.stderr}` : ""}`);
    const off = await cap("--avax", "1", "--remove");
    check(off.status === 0 && await capOf(ethers.ZeroAddress) === "0,0" && await capOf(man.stablecoin.address) === "40000000,3600", "account-cap --avax 1 --remove: lifted, the stablecoin cap stays");
  }

  // =========================================================================
  section("7. Runbook incident response: kill switch");
  {
    const k = await pilot(["kill-switch", "--manifest", f("manifest.json"), "--suspend-agent", SESSION.address], { OWNER_KEY: OWNER.privateKey, DEPLOYER_KEY: DEPLOYER.privateKey });
    check(k.status === 0, `kill-switch --suspend-agent${k.status ? `: ${k.stderr}` : ""}`);
    const v = await pilot(["verify", "--manifest", f("manifest.json"), "--policy", f("policy.json")]);
    check(v.status === 1 && /✗ session for .* is active/.test(v.stdout), "verify now fails on the suspended session");
    const d = await kf(deskArgs());
    check(d.status !== 0 && /on-chain session does not match this desk \(active=false/.test(d.stderr), "kf wallet serve --rpc refuses to start for a suspended agent");
  }
} catch (e) {
  check(false, `rehearsal crashed: ${e.stack ?? e.message}`);
} finally {
  node.kill();
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n${pass} passed, ${fail} failed`);
