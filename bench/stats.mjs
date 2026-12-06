// KEYflower Efficacy Harness - statistical helpers & scorecard formatting.
//
// Zero external dependencies, zero node:crypto imports.

import os from "node:os";

export function nowNs() {
  return process.hrtime.bigint();
}

export function elapsedMs(startNs) {
  return Number(process.hrtime.bigint() - startNs) / 1e6;
}

export function percentile(sorted, p) {
  if (!sorted.length) return 0;
  if (sorted.length === 1) return sorted[0];
  const idx = (p / 100) * (sorted.length - 1);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  if (lo === hi) return sorted[lo];
  const frac = idx - lo;
  return sorted[lo] * (1 - frac) + sorted[hi] * frac;
}

export function summarize(samples) {
  if (!samples || samples.length === 0) {
    return { n: 0, min: 0, p50: 0, p95: 0, p99: 0, max: 0, mean: 0, stddev: 0, total: 0 };
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const n = sorted.length;
  let total = 0;
  for (let i = 0; i < n; i++) total += sorted[i];
  const mean = total / n;
  let sq = 0;
  for (let i = 0; i < n; i++) {
    const d = sorted[i] - mean;
    sq += d * d;
  }
  const stddev = Math.sqrt(sq / n);
  return {
    n,
    min: sorted[0],
    p50: percentile(sorted, 50),
    p95: percentile(sorted, 95),
    p99: percentile(sorted, 99),
    max: sorted[n - 1],
    mean,
    stddev,
    total,
  };
}

export function measureSync(fn, iters = 50, warmup = 5) {
  for (let i = 0; i < warmup; i++) fn(i);
  const samples = new Array(iters);
  const t0 = nowNs();
  for (let i = 0; i < iters; i++) {
    const s = nowNs();
    fn(i);
    samples[i] = elapsedMs(s);
  }
  const wallMs = elapsedMs(t0);
  const stats = summarize(samples);
  const opsPerSec = wallMs > 0 ? (iters * 1000) / wallMs : 0;
  return { ...stats, wallMs, opsPerSec };
}

export async function measureAsync(fn, iters = 50, warmup = 5) {
  for (let i = 0; i < warmup; i++) await fn(i);
  const samples = new Array(iters);
  const t0 = nowNs();
  for (let i = 0; i < iters; i++) {
    const s = nowNs();
    await fn(i);
    samples[i] = elapsedMs(s);
  }
  const wallMs = elapsedMs(t0);
  const stats = summarize(samples);
  const opsPerSec = wallMs > 0 ? (iters * 1000) / wallMs : 0;
  return { ...stats, wallMs, opsPerSec };
}

// Deterministic PRNG (mulberry32) so chaos schedules are reproducible.
export function makePrng(seed = 0x51a7c0de) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function collectEnvInfo() {
  const cpus = os.cpus() || [];
  return {
    timestamp: new Date().toISOString(),
    node: process.version,
    openssl: process.versions.openssl || "unknown",
    platform: `${process.platform}/${process.arch}`,
    cpuModel: cpus[0]?.model || "unknown",
    cpuCores: cpus.length,
    cnsaOnly: process.env.KEYFLOWER_REQUIRE_CNSA2 === "1",
  };
}

export function fmtMs(v) {
  if (!Number.isFinite(v)) return "n/a";
  if (v >= 100) return `${v.toFixed(1)} ms`;
  if (v >= 10) return `${v.toFixed(2)} ms`;
  return `${v.toFixed(3)} ms`;
}

export function fmtNum(v, digits = 1) {
  if (!Number.isFinite(v)) return "n/a";
  return v.toLocaleString("en-US", { maximumFractionDigits: digits, minimumFractionDigits: digits });
}

export function fmtPct(v) {
  if (!Number.isFinite(v)) return "n/a";
  return `${(v * 100).toFixed(1)}%`;
}

export function fmtBytes(b) {
  if (!Number.isFinite(b)) return "n/a";
  if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MiB`;
  if (b >= 1024) return `${(b / 1024).toFixed(2)} KiB`;
  return `${Math.round(b)} B`;
}

export function formatScorecardMd(report) {
  const lines = [];
  const { env, mode, summary, pillars } = report;
  lines.push("# KEYflower Efficacy & Benchmark Scorecard");
  lines.push("");
  lines.push(`- **Generated:** ${env.timestamp}`);
  lines.push(`- **Mode:** \`${mode}\`${env.cnsaOnly ? " (CNSA-only enforced)" : ""}`);
  lines.push(`- **Runtime:** Node ${env.node}, OpenSSL ${env.openssl}, ${env.platform} (${env.cpuCores}x ${env.cpuModel})`);
  lines.push(`- **Overall assertions:** **${summary.passed}/${summary.total} passed** (${summary.failed} failed) in ${fmtMs(summary.durationMs)}`);
  lines.push("");

  // Pillar 1: Crypto & MCP overhead
  if (pillars.crypto) {
    const c = pillars.crypto;
    lines.push("## 1. Crypto Primitive & MCP Transport Overhead");
    lines.push("");
    lines.push("### 1A. Suite v2 Primitive & Lifecycle Latency");
    lines.push("");
    lines.push("| Operation | Iterations | p50 | p95 | p99 | Throughput | Notes |");
    lines.push("|---|---:|---:|---:|---:|---:|---|");
    for (const row of c.primitives) {
      lines.push(
        `| ${row.name} | ${row.stats.n} | ${fmtMs(row.stats.p50)} | ${fmtMs(row.stats.p95)} | ${fmtMs(row.stats.p99)} | ${fmtNum(row.stats.opsPerSec, 1)} ops/s | ${row.notes || ""} |`,
      );
    }
    lines.push("");
    lines.push("### 1B. MCP Transport Comparison (Plaintext vs. Encrypted Ratchet)");
    lines.push("");
    lines.push("| Profile | Payload | RPCs | p50 | p95 | p99 | Throughput | Overhead vs. Plaintext | Avg Wire/RPC |");
    lines.push("|---|---|---:|---:|---:|---:|---:|---:|---:|");
    for (const row of c.mcpModes) {
      const delta = row.overheadFactor != null ? `${row.overheadFactor.toFixed(2)}x` : "baseline";
      lines.push(
        `| ${row.profile} | ${row.payloadLabel} | ${row.stats.n} | ${fmtMs(row.stats.p50)} | ${fmtMs(row.stats.p95)} | ${fmtMs(row.stats.p99)} | ${fmtNum(row.stats.opsPerSec, 1)} rpc/s | ${delta} | ${fmtBytes(row.avgWireBytes)} |`,
      );
    }
    lines.push("");
  }

  // Pillar 2: Chaos & Recovery
  if (pillars.chaos) {
    const ch = pillars.chaos;
    lines.push("## 2. Network Chaos, Fault Recovery & Self-Healing");
    lines.push("");
    lines.push("| Scenario | Delivery / Recovery | Key Metric | Status |");
    lines.push("|---|---|---|---|");
    if (ch.tcpDropProxy) {
      const t = ch.tcpDropProxy;
      lines.push(
        `| Two-process TCP drop proxy (${t.dropsInjected} sever(s)) | ${t.answered}/${t.sent} answered (${t.duplicates} dupes) | MTTR mean ${fmtMs(t.mttrMs.mean)}, max ${fmtMs(t.mttrMs.max)} | ${t.ok ? "PASS" : "FAIL"} |`,
      );
    }
    if (ch.lossReorderRekey) {
      const r = ch.lossReorderRekey;
      lines.push(
        `| Loss (${fmtPct(r.dropRate)}) + reorder + duplicate + M3 rekey | ${r.delivered}/${r.sent} delivered (${r.duplicatesSuppressed} dupes suppressed) | Rekey latency ${fmtMs(r.rekeyMs)}, epochs 0->${r.finalEpoch} | ${r.ok ? "PASS" : "FAIL"} |`,
      );
    }
    if (ch.selfHealWindow) {
      const h = ch.selfHealWindow;
      lines.push(
        `| Post-compromise self-healing (L3 migration) | Attacker locked out after ${h.turnsToHeal} turn(s) | Heal time ${fmtMs(h.healTimeMs)} (${h.stolenDecryptsBeforeHeal} msg window before lockout) | ${h.ok ? "PASS" : "FAIL"} |`,
      );
    }
    if (ch.fountainLoss) {
      for (const f of ch.fountainLoss) {
        lines.push(
          `| Pollination fountain (~${fmtBytes(f.grainBytes)} grain, ${fmtPct(f.lossRate)} loss) | ${f.recoveredTrials}/${f.trials} exact | Mean ${f.meanDroplets.toFixed(1)} droplets (K=${f.K}, ${f.overheadRatio.toFixed(2)}x) | ${f.ok ? "PASS" : "FAIL"} |`,
        );
      }
    }
    lines.push("");
  }

  // Pillar 3: Adversarial & Policy
  if (pillars.adversarial) {
    const a = pillars.adversarial;
    lines.push("## 3. Adversarial & Policy Enforcement Scoreboard");
    lines.push("");
    lines.push("| Attack / Boundary | Blocked / Total | Resource / Timing Metric | Status |");
    lines.push("|---|---:|---|---|");
    for (const row of a.cases) {
      lines.push(
        `| ${row.name} | ${row.blocked}/${row.attempts} (${fmtPct(row.attempts ? row.blocked / row.attempts : 0)}) | ${row.metric} | ${row.ok ? "PASS" : "FAIL"} |`,
      );
    }
    lines.push("");
  }

  // Pillar 4: Multi-Agent Workload & Telemetry
  if (pillars.workload) {
    const w = pillars.workload;
    lines.push("## 4. Multi-Agent Garden & Pollination Telemetry Workload");
    lines.push("");
    lines.push(`- **Topology:** ${w.plots} plots (${w.topology}), ${w.edges} pairwise edge(s)`);
    lines.push(`- **Pollination / Migration telemetry:** ${w.migrationsSent} sent, ${w.migrationsReceived} completed (${fmtNum(w.migrationsPerSec, 2)} migrations/s), ${w.migrationsRejected} rejected, ${w.ticks} living ticks`);
    lines.push(`- **Concurrent MCP workload:** ${w.mcpCompleted}/${w.mcpTotal} calls parity-verified (p50 ${fmtMs(w.mcpLatency.p50)}, p95 ${fmtMs(w.mcpLatency.p95)})`);
    lines.push(`- **Mid-flight plot retirement:** retired \`${w.retiredPlot}\` in ${fmtMs(w.retireMs)}; sibling plots completed ${w.postRetireSiblingMigrations} post-retire migration(s) with 0 collateral failures`);
    lines.push("");
  }

  lines.push("## Honest Boundaries");
  lines.push("");
  lines.push("- Local/loopback benchmarks measure Node 24 / OpenSSL 3.5 software execution and exclude wide-area internet RTT.");
  lines.push("- Quantitative efficacy does not substitute for the external gates in `tunnel/PRODUCTION-GATES.md` (independent crypto audit, FIPS 140-3 host validation, operational key/RAM hygiene review).");
  lines.push("");

  return lines.join("\n");
}
