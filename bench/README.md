# KEYflower Efficacy & Benchmark Harness (`bench/`)

Zero-dependency, reproducible Node 24+ harness that quantifies KEYflower's operational efficacy across four pillars: cryptographic overhead, chaos recovery, adversarial defense, and multi-agent garden workloads.

## Quick Start

```bash
npm run bench:quick                     # fast verification (~15-25 s) with --check gate
npm run bench                           # full scorecard run
node bench/run.mjs --out ./bench-out    # write scorecard.json + scorecard.md
node bench/run.mjs --suite chaos --json # run one pillar and emit JSON to stdout
KEYFLOWER_REQUIRE_CNSA2=1 npm run bench:quick
```

## Pillars

1. **Crypto Primitive & MCP Transport Overhead (`bench/crypto-overhead.mjs`)**
   - Suite v2 microbenchmarks: `plant()`, full pair bootstrap, PBKDF2-HMAC-SHA384 `backup`/`restore`, same-chain vs. `ML-KEM-1024` direction-step vs. `--hybrid` (`ML-KEM-1024` + `X25519`) ratchet latency and wire size, M1 fast `kf2ckpt:` checkpoint speedup vs. PBKDF2 `sealSession`, and ID1/ID3/ID4 identity ops.
   - End-to-end MCP transport comparison against `test/fixtures/mock-mcp-server.mjs`: plaintext `stdio` baseline vs. pure v2 ratchet vs. `--hybrid` vs. `--pad-bucket 4096` across ~128 B, 16 KiB, and 64 KiB payloads (p50/p95/p99 latency, throughput, wire expansion, zero plaintext canary leaks).
2. **Network Chaos, Fault Recovery & Self-Healing (`bench/chaos-recovery.mjs`)**
   - Two-process `kf mcp serve` / `kf mcp connect` over a live TCP drop proxy injecting abrupt mid-flight socket severs: verifies 100% delivery, 0 duplicates, and measures mean/max MTTR.
   - Deterministic 20% drop + reorder + 15% duplicate channel over M3 reliable framing plus ML-DSA-87 3-way authenticated `rekey` latency and epoch advance.
   - Post-compromise self-healing window under L3 `Migration`: captures a stolen serialized ratchet snapshot and counts exact turns/messages until the attacker is permanently locked out.
   - Pollination LT fountain codec (`site/lib/fountain.mjs`) byte-exact recovery across 0%, 15%, 30%, and 50% droplet loss on a real ~23 KiB v2 pollen grain.
3. **Adversarial & Policy Enforcement Scoreboard (`bench/adversarial-policy.mjs`)**
   - MITM prekey swap, wrong `--expect` fingerprint, rogue signer, and hybrid downgrade attempts.
   - Forged `MAX_SKIP` and oversized frame DoS flood against a live `tunnel/net-transport.mjs` TCP listener: measures immediate disconnect rate, sliding-window rate limiting, CPU/RSS cost, and post-window legitimate peer recovery.
   - Live MCP policy escape suite with server-side `--audit-log` inspection (unauthorized tool, URI path traversal, encoded traversal, unauthorized prompt/method, JSON-RPC batch smuggling): verifies 100% `-32003 KF_POLICY_DENIED` replies and 0 server leaks.
   - Live L7 garden retirement + ID5 fail-closed CRL eviction latency on an open tunnel and sibling plot blast radius (0).
4. **Multi-Agent Garden & Pollination Telemetry Workload (`bench/agent-workload.mjs`)**
   - 3-plot `ring` garden (`coordinator`, `worker`, `auditor`) running live ticks and L3 peer migrations concurrently alongside encrypted MCP tool bursts, with mid-flight retirement of `worker` and continuous operational telemetry counters (`ticks`, `migrationsSent`, `migrationsReceived`, `migrationsRejected`, `postRetireSiblingMigrations`).

## Measured Local Baseline (`Node 24.23.0` / `OpenSSL 3.5.9`, loopback)

| Pillar | Metric | Measured Result |
|---|---|---|
| **1. Crypto & MCP** | M1 `kf2ckpt:` vs. PBKDF2 `sealSession` | ~3,150× faster per save |
| **1. Crypto & MCP** | Encrypted MCP RPC latency (p50) | ~6–11 ms (0 plaintext canary leaks) |
| **2. Chaos & Recovery** | Live TCP-sever proxy MTTR | ~235 ms (100% delivery, 0 dupes, 0 loss) |
| **2. Chaos & Recovery** | 20% drop + reorder + 15% dup + M3 rekey | ~6.7 ms authenticated rekey |
| **2. Chaos & Recovery** | L3 PCS self-healing after state theft | 3 turns / 1-message lockout window |
| **2. Chaos & Recovery** | LT fountain recovery on ~23 KiB pollen | 100% byte-exact up to 50% droplet loss |
| **3. Adversarial & Policy** | Red-team MITM, DoS & MCP policy escapes | 100% blocked (0 MCP server leaks) |
| **3. Adversarial & Policy** | Live L7 `kf garden retire` + CRL eviction | ~433 ms on open tunnel, 0 sibling blast radius |
| **4. Multi-Agent Workload** | 3-plot ring garden + mid-flight retire | 0 collateral failures on surviving siblings |

## Honest Boundaries

- Benchmarks run locally on loopback and reflect Node 24 / OpenSSL 3.5 software execution without wide-area internet RTT.
- The `v0.3.0` online handshake (`handshake.mjs`) and WebSocket relay (`tunnel/relay-*.mjs`) are covered by the dedicated E2E gate (`npm run test:online`, 55 checks) and are not yet a separate throughput pillar in `bench/`.
- Passing efficacy checks does not substitute for the external pre-production gates in `tunnel/PRODUCTION-GATES.md` (independent cryptographic audit, real FIPS 140-3 host validation via `npm run test:fips`, and operational key/RAM hygiene review).
