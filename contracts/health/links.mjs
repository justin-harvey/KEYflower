// KEYflower Agent Wallet health harness: the network as a graph of links.
//
// Every probe result attaches to one link. A link is "performing as designed"
// only when it does BOTH halves of its job: what should pass passes (liveness)
// and what should be refused is refused (safety). The two failure modes are
// reported differently because they mean different things:
//   ok        every check as designed
//   degraded  works, but a soft limit is near (session expiring, budget or
//             funds low, a proposal waiting on the owner, slow RPC)
//   down      a should-pass check failed: the link is broken, nothing flows
//   unsafe    a should-refuse check passed: the link lets through what it must
//             stop (the worst state; always outranks down)
//   skipped   not measurable in this run (no manifest, no RPC, no outbox)

export const THROTTLED = /retry limit|rate limit|too many requests|\b429\b/i;
export const STATUS_RANK = Object.freeze({ unsafe: 4, down: 3, degraded: 2, ok: 1, skipped: 0 });

export const NODES = Object.freeze({
  agent: { label: "AI agent", sub: "holds no key" },
  tunnel: { label: "PQ tunnel", sub: "ML-KEM-1024 + tool policy" },
  desk: { label: "Wallet desk", sub: "ML-DSA-87 identity" },
  relayer: { label: "PQ-gated relayer", sub: "session key" },
  entrypoint: { label: "EntryPoint v0.7", sub: "ERC-4337" },
  module: { label: "Spend module", sub: "KeyflowerSpendModule" },
  account: { label: "Smart account", sub: "ERC-7579" },
  payee: { label: "Payees", sub: "native + merchant" },
  token: { label: "Stablecoin", sub: "ERC-20" },
  owner: { label: "Owner", sub: "own ML-DSA-87 + EVM key" },
  rpc: { label: "Chain RPC", sub: "Avalanche Fuji" },
});

// Local links: the full pipeline on an in-process chain (design conformance).
export const LOCAL_LINKS = Object.freeze([
  { id: "tunnel", from: "agent", to: "desk", label: "agent tools over the encrypted tunnel", via: "tunnel" },
  { id: "desk-sign", from: "desk", to: "relayer", label: "desk signs ML-DSA-87 spend bundles" },
  { id: "desk-chain-gate", from: "desk", to: "module", label: "desk refuses to sign for an unbound session" },
  { id: "relayer-gate", from: "relayer", to: "module", label: "relayer PQ gate (pinned desk, before gas)" },
  { id: "relayer-path", from: "relayer", to: "module", label: "executeSpend (relayer pays gas)" },
  { id: "userop-path", from: "relayer", to: "entrypoint", label: "agent UserOp (account pays gas)" },
  { id: "entrypoint-module", from: "entrypoint", to: "module", label: "validateUserOp session-key + gas allowance check" },
  { id: "funds", from: "account", to: "payee", label: "exact value delivered, nothing else moves" },
  { id: "token", from: "account", to: "token", label: "ERC-20 transfer, result checked" },
  { id: "approval-request", from: "module", to: "owner", label: "over-limit becomes a proposal the owner sees" },
  { id: "owner-decision", from: "owner", to: "module", label: "PQ-signed decision relayed, then executed" },
  { id: "kill-switch", from: "owner", to: "account", label: "kill switches stop spending, restore resumes it" },
  { id: "wire-format", from: "desk", to: "module", label: "JS and Solidity agree byte for byte" },
  { id: "module-account", from: "module", to: "account", label: "module installed, executes as the account" },
]);

// Live links: a deployed pilot (read-only; no keys, no gas).
export const LIVE_LINKS = Object.freeze([
  { id: "live-rpc", from: "rpc", to: "module", label: "RPC reachable, right chain, fresh head" },
  { id: "live-entrypoint", from: "rpc", to: "entrypoint", label: "canonical EntryPoint has code" },
  { id: "live-install", from: "module", to: "account", label: "module installed (validator + executor)" },
  { id: "live-wire", from: "desk", to: "module", label: "deployed module speaks the M1 wire format" },
  { id: "live-session", from: "desk", to: "module", label: "agent session live, bound, policy matches" },
  { id: "live-verdict", from: "relayer", to: "module", label: "a small in-policy spend would execute now" },
  { id: "live-budget", from: "module", to: "payee", label: "budget headroom this window" },
  { id: "live-funds", from: "account", to: "token", label: "account funded (native + stablecoin)" },
  { id: "live-owner-loop", from: "module", to: "owner", label: "proposals get decided (no stale queue)" },
  { id: "live-outbox", from: "desk", to: "relayer", label: "desk outbox drains (no stuck bundles)" },
  { id: "live-pq-attestation", from: "module", to: "desk", label: "every on-chain spend cites a verified ML-DSA-87 document" },
]);

// Graph layout (SVG coordinates) for the dashboard.
export const LAYOUT = Object.freeze({
  agent: [70, 60], tunnel: [70, 170], desk: [70, 300], relayer: [320, 300], entrypoint: [320, 170],
  module: [570, 300], account: [570, 440], payee: [820, 440], token: [820, 560], owner: [820, 170], rpc: [570, 60],
});

// Checks: { name, expect: "pass" | "refuse" | "soft", ok, detail }
export function linkStatus(checks) {
  if (!checks.length) return "skipped";
  if (checks.some((c) => c.expect === "refuse" && !c.ok)) return "unsafe";
  if (checks.some((c) => c.expect === "pass" && !c.ok)) return "down";
  if (checks.some((c) => c.expect === "soft" && !c.ok)) return "degraded";
  return "ok";
}

// A tiny recorder: probe(id, async (check) => {...}) times the probe and turns
// any thrown error into a failed should-pass check (the link is down).
export function createLinkRecorder(catalog) {
  const results = new Map(catalog.map((l) => [l.id, { ...l, checks: [], ms: 0, metrics: {} }]));
  async function probe(id, fn) {
    const r = results.get(id);
    if (!r) throw new Error(`unknown link ${id}`);
    const t = performance.now();
    const check = (name, expect, ok, detail = "") => { r.checks.push({ name, expect, ok: Boolean(ok), detail: String(detail ?? "") }); return Boolean(ok); };
    try {
      await fn(check, r.metrics);
    } catch (e) {
      // ethers wraps JSON-RPC errors ("could not coalesce error"); keep the node's own text.
      const detail = String(e?.error?.message ?? e?.info?.error?.message ?? e?.shortMessage ?? e?.message ?? e);
      // A rate-limited public RPC is an operational limit of the probe, not a
      // broken link: degraded, and the next run measures again.
      if (THROTTLED.test(detail)) r.checks.push({ name: "RPC did not throttle the probe", expect: "soft", ok: false, detail: detail.slice(0, 120) });
      else r.checks.push({ name: "probe ran to completion", expect: "pass", ok: false, detail: detail.slice(0, 300) });
    }
    r.ms += performance.now() - t;
  }
  const skip = (id, why) => { const r = results.get(id); r.skipped = why; };
  const finish = () => [...results.values()].map((r) => ({
    id: r.id, from: r.from, to: r.to, label: r.label,
    status: r.skipped && !r.checks.length ? "skipped" : linkStatus(r.checks),
    ms: Math.round(r.ms), checks: r.checks, metrics: r.metrics, ...(r.skipped ? { skipped: r.skipped } : {}),
  }));
  return { probe, skip, finish };
}
