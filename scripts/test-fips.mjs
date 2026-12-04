#!/usr/bin/env node
// `npm run test:fips` — run the whole test gate under a FIPS provider.
//
// Official Node 24 binaries statically link OpenSSL WITHOUT a FIPS provider, so
// a bare `node --force-fips` exits with a cryptic "requires an active OpenSSL
// provider named fips". This wrapper probes for the provider first and, when it
// is absent, prints a clear SKIPPED line and exits 0 (a host that can't do FIPS
// should not fail CI) instead of surfacing that raw error. On a real FIPS host
// it runs `node --force-fips test/run.mjs` and forwards its exit code, so the
// gate runs in CNSA-only mode (getFips() === 1 flips the v1 checks to refusal).

import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

const probe = spawnSync(process.execPath, ["--force-fips", "-p", "1"], { encoding: "utf8" });
if (probe.status !== 0) {
  console.log("SKIPPED: this Node build has no OpenSSL FIPS provider, so it cannot enter FIPS mode.");
  console.log("Run this on a Node built against an OpenSSL FIPS provider. The code is ready:");
  console.log("CNSA-only mode turns on automatically under FIPS. See CRYPTO-INVENTORY.md §M6 and");
  console.log("`npm run fips:check` for the per-primitive readiness probes.");
  process.exit(0);
}

const run = spawnSync(process.execPath, ["--force-fips", join(ROOT, "test", "run.mjs")], { stdio: "inherit" });
process.exit(run.status ?? 1);
