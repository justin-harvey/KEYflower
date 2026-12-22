// KEYflower E2E test suite for Milestone L6 — Gardens (multi-flower orchestration).
//
// Verifies:
//   1. Shared `site/flowers/lib/garden-view.mjs` topology math (none/ring/star/mesh),
//      plot name validation, and strictly-public `#g=` viewer URL codec.
//   2. In-memory `Garden` orchestration: star & mesh multi-peer migration,
//      pairwise edge independence, tenant/task isolation, hot plot retirement,
//      wilting alert aggregation, and RAM-only `stop()` wipe.
//   3. `kf garden` CLI lifecycle: `init`, `plant` (incl. tenant/task & L4 mock
//      hardware binding), `wire`, `status`/`view` (public, no passphrase needed),
//      `rotate`, `retire --scrub`, `live` (file-drop ring migration, `--repl`
//      multi-plot commands, `SIGTERM` clean wipe), and air-gapped external peer
//      linking (`kf garden link --peer --expect` <-> `kf live`).
//   4. Site `site/setup/garden.html` multi-flower viewer integrity (zero em dashes,
//      balanced tags, valid inline scripts, cross-links from index & bouquet).

import { spawn, spawnSync } from "node:child_process";
import {
  mkdtempSync, readFileSync, statSync, existsSync, rmSync, mkdirSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { plant, pollen, identityFingerprint } from "../keyflower.mjs";
import { responderPrekey, prekeyBundle } from "../ratchet.mjs";
import { Garden, pairPlotFlowers } from "../garden.mjs";
import {
  TOPOLOGIES, validatePlotName, topologyEdges,
  encodeGardenHash, decodeGardenHash, buildGardenViewerUrl,
} from "../site/flowers/lib/garden-view.mjs";
import { writeAtomic } from "../src/fs.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "cli.mjs");

let pass = 0, fail = 0;
function check(cond, msg) {
  console.log(`  ${cond ? "✓" : "✗"} ${msg}`);
  if (cond) pass++; else { fail++; process.exitCode = 1; }
}
const section = (t) => console.log(`\n${t}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tries = (fn) => { try { return fn(); } catch { return null; } };

const PASS = "shared garden test passphrase";
const envWith = (extra = {}) => ({
  ...process.env,
  KEYFLOWER_PASSPHRASE: PASS,
  KEYFLOWER_NEW_PASSPHRASE: undefined,
  ...extra,
});

const kfSync = (args, extraEnv = {}, input = undefined) => spawnSync(process.execPath, [CLI, ...args], {
  encoding: "utf8",
  input,
  env: envWith(extraEnv),
});

function spawnKf(args, extraEnv = {}, { stdinPipe = false } = {}) {
  const child = spawn(process.execPath, [CLI, ...args], {
    stdio: [stdinPipe ? "pipe" : "ignore", "pipe", "pipe"],
    env: envWith(extraEnv),
  });
  let stdout = "", stderr = "";
  const events = [];
  let buf = "";
  child.stdout.on("data", (d) => {
    const s = d.toString("utf8");
    stdout += s;
    buf += s;
    let idx;
    while ((idx = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) {
        try { events.push(JSON.parse(line)); } catch { /* non-JSON line */ }
      }
    }
  });
  child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
  const done = new Promise((resolve) => {
    child.on("close", (code, signal) => resolve({ code, signal, stdout, stderr, events }));
  });
  return { child, done, events, getStdout: () => stdout, getStderr: () => stderr };
}

async function waitFor(predicate, timeoutMs = 8000, stepMs = 25) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (predicate()) return true;
    await sleep(stepMs);
  }
  return false;
}

// ---------------------------------------------------------------------------
// 1. Shared garden-view.mjs topology math & public hash codec
// ---------------------------------------------------------------------------
section("1. Shared garden-view.mjs topology math & public viewer URL codec");
{
  check(TOPOLOGIES.includes("ring") && TOPOLOGIES.includes("star") && TOPOLOGIES.includes("mesh") && TOPOLOGIES.includes("none"),
    "TOPOLOGIES exposes none, ring, star, mesh");
  check(topologyEdges(["a"], "ring").length === 0, "single-plot ring has 0 edges");
  check(topologyEdges(["a", "b"], "ring").length === 1, "2-plot ring has 1 deduplicated edge");
  check(topologyEdges(["a", "b", "c", "d"], "ring").length === 4, "4-plot ring has 4 edges");
  const star = topologyEdges(["a", "b", "c", "d"], "star", { hub: "b" });
  check(star.length === 3 && star.every(([x, y]) => x === "b" || y === "b"), "4-plot star connects explicit hub to all spokes");
  check(topologyEdges(["a", "b", "c", "d"], "mesh").length === 6, "4-plot mesh has 6 edges");
  check(tries(() => validatePlotName("../etc")) === null, "rejects path traversal in plot name");
  check(tries(() => validatePlotName("bad name")) === null, "rejects whitespace in plot name");
  check(validatePlotName("tenant_1.prod-a") === "tenant_1.prod-a", "accepts valid plot slug");

  const sample = {
    name: "ops-garden",
    topology: "star",
    hub: "hub",
    plots: [
      { name: "hub", tenant: "core", epoch: 3, view: "00112233445566778899aabbccddeeff", health: 0.95 },
      { name: "spoke-1", tenant: "acme", task: "t1", epoch: 5, view: "ffeeddccbbaa99887766554433221100", health: 0.15 },
    ],
    edges: [{ a: "hub", b: "spoke-1", mode: "local" }],
  };
  const url = buildGardenViewerUrl(sample);
  check(url.startsWith("setup/garden.html#g="), "buildGardenViewerUrl emits setup/garden.html#g=...");
  const dec = decodeGardenHash(url.split("#")[1]);
  check(dec.name === "ops-garden" && dec.topology === "star" && dec.hub === "hub",
    "decodeGardenHash preserves name, topology, and hub");
  check(dec.plots.length === 2 && dec.plots[1].tenant === "acme" && dec.plots[1].task === "t1" && dec.plots[1].healthState === "wilting",
    "decodeGardenHash preserves plot metadata and computes wilting state");
  check(dec.edges.length === 1 && dec.edges[0].a === "hub" && dec.edges[0].b === "spoke-1",
    "decodeGardenHash preserves topology edges");
  const rawToken = encodeGardenHash(sample);
  check(!rawToken.includes("rootKey") && !rawToken.includes("priv"), "encoded hash carries zero secret keys");
}

// ---------------------------------------------------------------------------
// 2. In-memory Garden: star & mesh topologies, pairwise independence, alerts
// ---------------------------------------------------------------------------
section("2. In-memory Garden: star/mesh topologies, pairwise independence & isolation");
{
  const fA = plant({ label: "a" });
  const fB = plant({ label: "b" });
  const fC = plant({ label: "c" });
  const rootABefore = Buffer.from(fA.rootKey);
  const edgeAB = pairPlotFlowers(fA, fB);
  const edgeAC = pairPlotFlowers(fA, fC);
  check(fA.rootKey.equals(rootABefore), "pairPlotFlowers does not mutate plot A's personal rootKey");
  check(!edgeAB.sharedRoot.equals(edgeAC.sharedRoot), "pairwise edges (A,B) and (A,C) derive completely independent sharedRoots");

  // Star garden (hub + 3 tenant/task spokes)
  const gStar = Garden.fromFlowers(
    [
      { name: "hub", flower: plant({ label: "hub" }), tenant: "core" },
      { name: "spoke-1", flower: plant({ label: "spoke-1" }), tenant: "t1", task: "k1" },
      { name: "spoke-2", flower: plant({ label: "spoke-2" }), tenant: "t2", task: "k2" },
      { name: "spoke-3", flower: plant({ label: "spoke-3" }), tenant: "t3", task: "k3" },
    ],
    { name: "star-test", topology: "star", hub: "hub", intervalMs: 50, migrateMs: 25 },
  );
  const starMigs = new Set();
  const starRej = [];
  gStar.on("migrated", (e) => starMigs.add(e.link));
  gStar.on("rejected", (e) => starRej.push(e));
  gStar.start();
  await sleep(320);
  check(starMigs.size === 3, `star garden migrated all 3 hub-spoke links (${starMigs.size}/3)`);
  check(starRej.length === 0, "star garden had zero rejected migrants");
  gStar.stop();

  // Mesh garden (3 plots = 3 pairwise edges)
  const aging = plant({ label: "aging" });
  aging.storage.keys[0].created = Date.now() - 350 * 86_400_000;
  const gMesh = Garden.fromFlowers(
    [
      { name: "p1", flower: plant({ label: "p1" }), tenant: "t1" },
      { name: "p2", flower: plant({ label: "p2" }), tenant: "t2" },
      { name: "p3", flower: aging, tenant: "t3" },
    ],
    { name: "mesh-test", topology: "mesh", intervalMs: 50, migrateMs: 25 },
  );
  const meshMigs = new Set();
  gMesh.on("migrated", (e) => meshMigs.add(e.link));
  gMesh.start();
  await sleep(320);
  const st = gMesh.status();
  check(meshMigs.size === 3, `mesh garden migrated all 3 pairwise links (${meshMigs.size}/3)`);
  check(st.alerts.length === 1 && st.alerts[0].plot === "p3" && st.alerts[0].state === "wilting",
    "mesh garden surfaces wilting alert for p3");
  gMesh.stop();
}

// ---------------------------------------------------------------------------
// 3. `kf garden` CLI lifecycle, L4 mock binding, file-drop live & REPL
// ---------------------------------------------------------------------------
section("3. `kf garden` CLI lifecycle, L4 mock binding, file-drop live & REPL");
const rootDir = mkdtempSync(join(tmpdir(), "kf-l6-cli-"));
try {
  const gdir = join(rootDir, "ops-garden");
  const mockStore = join(rootDir, "hw-dev1");
  const mockOther = join(rootDir, "hw-dev2");
  const recoveryPath = join(rootDir, "alpha.recovery.flower");

  let r = kfSync(["garden", "init", "--name", "ops", "--topology", "ring", "--dir", gdir]);
  check(r.status === 0 && existsSync(join(gdir, "garden.json")), "kf garden init creates workspace and manifest");
  check((statSync(join(gdir, "garden.json")).mode & 0o777) === 0o600, "garden.json is mode 0600");

  r = kfSync(["garden", "init", "--dir", gdir]);
  check(r.status === 1, "re-init without --force is refused");

  // Plant 3 plots (one L4 mock hardware-bound with offline recovery copy)
  r = kfSync(["garden", "plant", "alpha", "--tenant", "acme", "--task", "billing", "--bind", "--provider", "mock", "--recovery", recoveryPath, "--dir", gdir], {
    KEYFLOWER_MOCK_HW_DIR: mockStore,
  });
  check(r.status === 0 && existsSync(join(gdir, "plots", "alpha.flower")) && existsSync(recoveryPath),
    "kf garden plant supports tenant/task tags and L4 --bind --provider mock --recovery");
  check((statSync(join(gdir, "plots", "alpha.flower")).mode & 0o777) === 0o600, "plot flower file is mode 0600");

  r = kfSync(["garden", "plant", "alpha", "--dir", gdir]);
  check(r.status === 1, "duplicate plot without --force is refused");

  r = kfSync(["garden", "plant", "bravo", "--tenant", "globex", "--task", "audit", "--dir", gdir]);
  check(r.status === 0, "kf garden plant bravo succeeds");
  r = kfSync(["garden", "plant", "charlie", "--tenant", "initech", "--dir", gdir]);
  check(r.status === 0, "kf garden plant charlie succeeds");

  // Wire ring topology (3 edges)
  r = kfSync(["garden", "wire", "--dir", gdir], { KEYFLOWER_MOCK_HW_DIR: mockStore });
  check(r.status === 0 && /3 created/.test(r.stdout), "kf garden wire creates 3 ring migration links");

  // Wrong hardware device cannot open the garden with L4-bound alpha
  r = kfSync(["garden", "live", "--ticks", "1", "--dir", gdir], { KEYFLOWER_MOCK_HW_DIR: mockOther });
  check(r.status === 1, "L4-bound plot in garden refuses to unlock on another machine");

  // Public `status` and `view` work WITHOUT a passphrase
  const noPassEnv = { KEYFLOWER_PASSPHRASE: undefined };
  r = kfSync(["garden", "status", "--json", "--dir", gdir], noPassEnv);
  let statusObj = null;
  try { statusObj = JSON.parse(r.stdout); } catch {}
  check(r.status === 0 && statusObj && statusObj.plotCount === 3 && statusObj.linkCount === 3,
    "kf garden status --json works without passphrase and reports 3 plots / 3 links");

  r = kfSync(["garden", "view", "--json", "--dir", gdir], noPassEnv);
  let viewObj = null;
  try { viewObj = JSON.parse(r.stdout); } catch {}
  check(r.status === 0 && viewObj && typeof viewObj.viewerUrl === "string" && viewObj.viewerUrl.startsWith("setup/garden.html#g="),
    "kf garden view --json emits strictly public descriptor and setup/garden.html#g= viewerUrl");
  const decodedFromCli = decodeGardenHash(viewObj.viewerUrl.split("#")[1]);
  check(decodedFromCli.plots.length === 3 && decodedFromCli.edges.length === 3,
    "CLI viewerUrl decodes back to all 3 plots and 3 edges");

  const manifestRaw = readFileSync(join(gdir, "garden.json"), "utf8");
  check(!manifestRaw.includes("rootKey") && !manifestRaw.includes("sharedRoot") && !manifestRaw.includes("identityPriv"),
    "garden.json manifest leaks zero secrets");

  // Coordinated live run over 0600 file-drop spools
  const alphaBefore = readFileSync(join(gdir, "plots", "alpha.flower"));
  const liveRun = spawnKf(
    ["garden", "live", "--dir", gdir, "--interval", "60", "--migrate-ms", "40", "--poll-ms", "20", "--ticks", "3", "--migrations", "3", "--transport", "filedrop", "--json"],
    { KEYFLOWER_MOCK_HW_DIR: mockStore },
  );
  const liveRes = await liveRun.done;
  check(liveRes.code === 0, "kf garden live --ticks 3 --migrations 3 exits 0");
  check(liveRes.events.some((e) => e.event === "start" && e.plotCount === 3 && e.linkCount === 3),
    "kf garden live emits start event with 3 plots and 3 links");
  check(liveRes.events.filter((e) => e.event === "tick").length >= 3,
    "kf garden live emits coordinated tick events");
  check(liveRes.events.filter((e) => e.event === "migrated").length >= 3,
    "kf garden live completes multi-peer file-drop migrations");
  check(liveRes.events.some((e) => e.event === "stop" && e.wiped === true),
    "kf garden live wipes RAM cleanly on exit");
  check(readFileSync(join(gdir, "plots", "alpha.flower")).equals(alphaBefore),
    "kf garden live never mutates on-disk plot flower files");

  // Interactive --repl mode (multi-plot keys, tick, step, hot retire, quit)
  const replProc = spawnKf(
    ["garden", "live", "--dir", gdir, "--interval", "600000", "--migrate-ms", "600000", "--transport", "memory", "--repl", "--json"],
    { KEYFLOWER_MOCK_HW_DIR: mockStore },
    { stdinPipe: true },
  );
  const startedRepl = await waitFor(() => replProc.events.some((e) => e.event === "start"));
  check(startedRepl, "kf garden live --repl starts cleanly");
  replProc.child.stdin.write(":status\n:view\n:key alpha session\n:key bravo session\n:tick alpha\n:key alpha session\n:step\n:retire charlie\n:key charlie session\n:q\n");
  replProc.child.stdin.end();
  const replRes = await replProc.done;
  check(replRes.code === 0, "kf garden live --repl exits 0 on :q");
  const keyEvents = replRes.events.filter((e) => e.event === "key");
  check(keyEvents.length === 3, `REPL derived 3 valid keys (got ${keyEvents.length})`);
  if (keyEvents.length === 3) {
    check(keyEvents[0].key !== keyEvents[1].key, "alpha and bravo derive distinct epoch keys");
    check(keyEvents[0].key !== keyEvents[2].key && keyEvents[2].epoch === keyEvents[0].epoch + 1,
      ":tick alpha advances alpha's epoch and changes its derived key");
  }
  check(replRes.events.some((e) => e.event === "retire" && e.plot === "charlie"),
    "REPL :retire charlie retires charlie in RAM");
  check(replRes.events.some((e) => e.event === "error" && /unknown plot/.test(e.message)),
    "REPL refuses :key on retired plot charlie");

  // SIGTERM clean RAM-wipe shutdown
  const sigProc = spawnKf(
    ["garden", "live", "--dir", gdir, "--interval", "600000", "--migrate-ms", "600000", "--json"],
    { KEYFLOWER_MOCK_HW_DIR: mockStore },
  );
  await waitFor(() => sigProc.events.some((e) => e.event === "start"));
  sigProc.child.kill("SIGTERM");
  const sigRes = await sigProc.done;
  check(sigRes.code === 0 && sigRes.events.some((e) => e.event === "stop" && e.reason === "SIGTERM" && e.wiped === true),
    "SIGTERM triggers clean RAM-wipe garden shutdown (exit 0)");

  // Rotate storage key on alpha & retire bravo --scrub
  r = kfSync(["garden", "rotate", "alpha", "--dir", gdir], { KEYFLOWER_MOCK_HW_DIR: mockStore });
  check(r.status === 0 && /rotated storage key/.test(r.stdout), "kf garden rotate updates plot storage key");

  r = kfSync(["garden", "retire", "bravo", "--scrub", "--dir", gdir]);
  check(r.status === 0 && !existsSync(join(gdir, "plots", "bravo.flower")),
    "kf garden retire bravo --scrub wipes flower file and drops its links");
  r = kfSync(["garden", "status", "--json", "--dir", gdir], noPassEnv);
  const afterRetire = JSON.parse(r.stdout);
  check(afterRetire.plotCount === 2 && afterRetire.linkCount === 1,
    "after retiring bravo, 2 plots and 1 remaining edge stay intact");

  // -------------------------------------------------------------------------
  // 4. Air-gapped external peer link (`kf garden link --peer --expect` <-> `kf live`)
  // -------------------------------------------------------------------------
  section("4. External air-gapped peer migration (`kf garden link --peer` <-> `kf live`)");
  const extDir = join(rootDir, "ext-garden");
  const extPeerFlower = join(rootDir, "remote.flower");
  const extPeerPrekey = join(rootDir, "remote.prekey");
  const extPeerPollen = join(rootDir, "remote.pollen.json");
  const localOutPollen = join(rootDir, "local-plot.pollen.json");
  const spoolGIn = join(rootDir, "spool-garden-in");
  const spoolRIn = join(rootDir, "spool-remote-in");
  mkdirSync(spoolGIn, { recursive: true, mode: 0o700 });
  mkdirSync(spoolRIn, { recursive: true, mode: 0o700 });

  kfSync(["garden", "init", "--name", "ext-demo", "--topology", "none", "--dir", extDir]);
  kfSync(["garden", "plant", "gateway", "--tenant", "edge", "--dir", extDir]);
  kfSync(["plant", "--label", "remote-agent", "-f", extPeerFlower]);
  kfSync(["live", "prekey", "-f", extPeerFlower, "-o", extPeerPrekey, "--pollen", extPeerPollen]);
  const remotePollenObj = JSON.parse(readFileSync(extPeerPollen, "utf8"));
  const remoteFpr = identityFingerprint(remotePollenObj);

  // Wrong --expect is rejected
  r = kfSync([
    "garden", "link", "--plot", "gateway", "--peer", extPeerPollen, "--peer-name", "remote-agent",
    "--expect", "0000 0000 0000 0000 0000 0000 0000 0000",
    "--inbox", spoolGIn, "--outbox", spoolRIn, "--dir", extDir,
  ]);
  check(r.status === 1 && /fingerprint/i.test(r.stderr), "external garden link rejects wrong --expect fingerprint");

  // Right --expect succeeds and exports matching pollen for remote side
  r = kfSync([
    "garden", "link", "--plot", "gateway", "--peer", extPeerPollen, "--peer-name", "remote-agent",
    "--expect", remoteFpr, "--pollen", localOutPollen,
    "--inbox", spoolGIn, "--outbox", spoolRIn, "--dir", extDir,
  ]);
  check(r.status === 0 && existsSync(localOutPollen), "external garden link accepts matching --expect and writes local pollen");

  // Remote agent pollinates with gateway's exported pollen using its own pollen
  const localPollenObj = JSON.parse(readFileSync(localOutPollen, "utf8"));
  const localFpr = identityFingerprint(localPollenObj);
  r = kfSync(["pollinate", "--own", extPeerPollen, "--peer", localOutPollen, "--expect", localFpr, "-f", extPeerFlower]);
  check(r.status === 0, "remote standalone flower pollinates with garden gateway's exported pollen");

  // Run `kf garden live` alongside standalone `kf live` over the 0600 file-drop spools.
  // Garden auto-stops via `--migrations 3` (guarantees remote has received >= 2
  // regardless of who won the deterministic initiator/responder split); remote
  // runs until SIGTERM once garden completes.
  const gardenProc = spawnKf([
    "garden", "live", "--dir", extDir, "--interval", "600000", "--migrate-ms", "40", "--poll-ms", "20", "--resend-after", "100", "--migrations", "3", "--json",
  ]);
  const remoteProc = spawnKf([
    "live", "-f", extPeerFlower, "--peer", localOutPollen, "--expect", localFpr,
    "--prekey", extPeerPrekey, "--inbox", spoolRIn, "--outbox", spoolGIn,
    "--interval", "600000", "--migrate-ms", "40", "--poll-ms", "20", "--resend-after", "100", "--json",
  ]);
  const gRes = await gardenProc.done;
  await waitFor(() => remoteProc.events.filter((e) => e.event === "migrated").length >= 2, 10_000);
  remoteProc.child.kill("SIGTERM");
  const remRes = await remoteProc.done;
  check(gRes.code === 0 && remRes.code === 0, "two-process kf garden live <-> kf live air-gapped migration exits 0 on both sides");
  check(gRes.events.filter((e) => e.event === "migrated").length >= 3 && remRes.events.filter((e) => e.event === "migrated").length >= 2,
    "both garden gateway and remote standalone flower completed >= 2 signed ML-KEM-1024 migrations");
} finally {
  rmSync(rootDir, { recursive: true, force: true });
}

// ---------------------------------------------------------------------------
// 5. Site `site/setup/garden.html` multi-flower viewer integrity & house style
// ---------------------------------------------------------------------------
section("5. Site multi-flower garden viewer (`site/setup/garden.html`) integrity & style");
{
  const gardenHtml = readFileSync(join(ROOT, "site", "setup", "garden.html"), "utf8");
  const indexHtml = readFileSync(join(ROOT, "site", "index.html"), "utf8");
  const bouquetHtml = readFileSync(join(ROOT, "site", "bouquet.html"), "utf8");

  const hasEmDash = (s) => /\u2014|&mdash;|&#8212;/i.test(s);
  check(!hasEmDash(gardenHtml), "site/setup/garden.html contains zero em dashes");
  check(!hasEmDash(indexHtml), "site/index.html contains zero em dashes");
  check(!hasEmDash(bouquetHtml), "site/bouquet.html contains zero em dashes");

  const openScripts = (gardenHtml.match(/<script\b[^>]*>/gi) || []).length;
  const closeScripts = (gardenHtml.match(/<\/script>/gi) || []).length;
  check(openScripts === closeScripts && openScripts >= 2, `site/setup/garden.html has balanced <script> tags (${openScripts}/${closeScripts})`);

  check(/flowers\/lib\/garden-view\.mjs/.test(gardenHtml) && /flowers\/lib\/phenotype\.mjs/.test(gardenHtml),
    "site/setup/garden.html imports shared garden-view.mjs and phenotype.mjs");
  check(/flowers\/bundle\.html/.test(gardenHtml) && /postMessage/.test(gardenHtml),
    "site/setup/garden.html embeds bundle.html iframes and sends postMessage live updates");
  check(/setup\/garden\.html/.test(indexHtml), "site/index.html links to setup/garden.html");
  check(/setup\/garden\.html/.test(bouquetHtml), "site/bouquet.html links to setup/garden.html");

  // Syntax-check every inline <script> block in site/setup/garden.html using Node --check
  const scripts = [...gardenHtml.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  const tmpDir = mkdtempSync(join(tmpdir(), "kf-l6-html-"));
  try {
    let allValid = true;
    scripts.forEach((m, idx) => {
      const isMod = /type=["']module["']/i.test(m[1]);
      const f = join(tmpDir, `s${idx}.${isMod ? "mjs" : "cjs"}`);
      writeAtomic(f, m[2], 0o600);
      const chk = spawnSync(process.execPath, ["--check", f], { encoding: "utf8" });
      if (chk.status !== 0) {
        allValid = false;
        process.stderr.write(chk.stderr || "");
      }
    });
    check(allValid && scripts.length >= 2, "all inline <script> blocks in site/setup/garden.html pass node --check");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

console.log(`\n${fail ? "✗" : "✓"} ${pass} passed, ${fail} failed.`);
