// KEYflower — Gardens: multi-flower orchestration (living-flower milestone L6).
//
//   node garden.mjs      # self-test
//
// A Garden orchestrates a coordinated set of LivingFlowers (L1), their stable
// storage keyrings & cryptoperiod health (L2/L5), optional hardware-bound
// keyfiles (L4), and pairwise ML-KEM-1024 + ML-DSA-87 automatic migrations (L3)
// across a multi-peer topology (ring, star, mesh, or explicit edges).
//
// Security properties:
//   • Tenant/task isolation: each plot has its own flower, identity, living
//     root, and storage keyring. Retiring a plot wipes its RAM state, tears
//     down only its migration links, and leaves sibling plots untouched.
//   • Pairwise edge independence: each link (A, B) mints fresh per-edge
//     responder prekeys and derives its own pairwise sharedRoot from the two
//     verified ML-DSA-87 signed pollen grains (without mutating either flower's
//     personal root or sharing tenant storage keyrings). A third plot C in the
//     same garden cannot decrypt or forge A<->B migrants.
//   • RAM-only living state: like LivingFlower, a running Garden is never
//     serialized (`toJSON()` throws) and `stop()` stops every timer and wipes
//     every plot's living root and private identity reference in RAM.
//   • At-rest workspace model: `garden.json` holds strictly PUBLIC metadata
//     (names, tenant/task tags, identity fingerprints, view tags, storage
//     cryptoperiod timestamps, edge topology). Secrets stay exclusively inside
//     `plots/<name>.flower` (0600, standard backup() blob, optionally L4 TPM-
//     bound) and `edges/<edge>.link` (0600, kf2edge: suite envelope).
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithms.

import { EventEmitter } from "node:events";
import {
  existsSync, mkdirSync, readdirSync, readFileSync, rmSync,
} from "node:fs";
import { basename, join, resolve } from "node:path";
import {
  plant, grow, pollen, verifyPollen, pollenBody, deriveSharedRoot,
  identityFingerprint, viewTag, backup, restore, bindFlower,
} from "./keyflower.mjs";
import { LivingFlower } from "./living.mjs";
import { Migration, memoryTransportPair, fileDropTransport } from "./migration.mjs";
import {
  ensureStorage, cryptoperiodStatus, rotateStorageKey, DEFAULT_CRYPTOPERIOD_DAYS,
} from "./storage.mjs";
import { responderPrekey, prekeyBundle, verifyPrekeyBundle } from "./ratchet.mjs";
import { sealEdge, openEdge } from "./session.mjs";
import { suite as getSuite, CURRENT, hkdf } from "./src/suite.mjs";
import { writeAtomic } from "./src/fs.mjs";
import { createRevocationCert } from "./identity.mjs";
import { rotateTaskEpoch, scrubAndUnlink, usedMessageLog } from "./tunnel/lifecycle.mjs";
import {
  readPolicyDocument,
  writePolicyDocument,
  upsertPolicyPeer,
  revokePolicyPeer,
  prunePolicyPeers,
  normalizeFingerprint,
  formatFingerprint,
} from "./tunnel/mcp-policy.mjs";
import { phenotypeFromTag, wiltingMetrics } from "./site/flowers/lib/phenotype.mjs";
import {
  TOPOLOGIES, validatePlotName, edgeKey, topologyEdges,
  normalizeGardenView, encodeGardenHash, decodeGardenHash, buildGardenViewerUrl,
} from "./site/flowers/lib/garden-view.mjs";

export {
  TOPOLOGIES, validatePlotName, edgeKey, topologyEdges,
  normalizeGardenView, encodeGardenHash, decodeGardenHash, buildGardenViewerUrl,
};

const DAY_MS = 86_400_000;
const MANIFEST_VERSION = 1;
const WILTING_ALERT_THRESHOLD = 0.25;

const normFpr = (fp) => String(fp).replace(/\s+/g, "").toLowerCase();

function storageHealthFromMeta(meta, now = Date.now()) {
  if (!meta) return null;
  const period = meta.cryptoperiodDays ?? DEFAULT_CRYPTOPERIOD_DAYS;
  const ageDays = Math.max(0, (now - meta.created) / DAY_MS);
  const remainingDays = period - ageDays;
  const expired = ageDays >= period;
  const health = Math.max(0, Math.min(1, 1 - ageDays / period));
  return { id: meta.id, ageDays, cryptoperiodDays: period, remainingDays, expired, health };
}

function snapshotStorageMeta(flower) {
  if (!getSuite(flower.suite).cnsa2) return null;
  ensureStorage(flower);
  const k = flower.storage.keys.find((x) => x.id === flower.storage.current);
  if (!k) return null;
  return {
    id: k.id,
    created: k.created,
    cryptoperiodDays: flower.storage.cryptoperiodDays ?? DEFAULT_CRYPTOPERIOD_DAYS,
  };
}

// ---------------------------------------------------------------------------
// Pairwise edge bootstrap (independent per edge; does not mutate roots)
// ---------------------------------------------------------------------------

// Pair two CNSA 2.0 flowers for a single migration edge (A <-> B).
// Each edge gets fresh ML-KEM prekeys and its own pairwise sharedRoot derived
// from the two ML-DSA-87 signed pollen grains (with embedded prekey bundles),
// without overwriting either flower's rootKey or sharing storage keyrings.
export function pairPlotFlowers(flowerA, flowerB, { suite = CURRENT } = {}) {
  const s = getSuite(suite);
  if (!s.cnsa2 || !s.sig) throw new Error(`garden edges require a CNSA 2.0 suite with signatures (got suite v${s.id})`);
  if (flowerA.suite !== s.id || flowerB.suite !== s.id) {
    throw new Error(`both flowers must be suite v${s.id} (got v${flowerA.suite} and v${flowerB.suite})`);
  }
  if (!flowerA.identity?.priv || !flowerB.identity?.priv) {
    throw new Error("both flowers need identity keys");
  }
  if (flowerA.identity.pub === flowerB.identity.pub) {
    throw new Error("a flower cannot be linked to itself");
  }

  const prekeyA = responderPrekey(s.id);
  const prekeyB = responderPrekey(s.id);
  const bundleA = prekeyBundle(flowerA.identity, prekeyA, s.id);
  const bundleB = prekeyBundle(flowerB.identity, prekeyB, s.id);
  const pa = pollen(flowerA, { prekey: bundleA });
  const pb = pollen(flowerB, { prekey: bundleB });
  if (!verifyPollen(pa) || !verifyPollen(pb)) {
    throw new Error("generated plot pollen failed signature verification");
  }
  const sharedRoot = Buffer.from(deriveSharedRoot(s.id, pollenBody(pa), pollenBody(pb)));
  return {
    suite: s.id,
    sharedRoot,
    prekeyA,
    prekeyB,
    bundleA,
    bundleB,
    identityA: pa.identity,
    identityB: pb.identity,
    fingerprintA: identityFingerprint(pa),
    fingerprintB: identityFingerprint(pb),
  };
}

// Pair one local flower with an external peer's signed pollen grain (carrying
// a signed prekey bundle) without mutating the local flower's root or storage.
export function pairExternalPeer(flower, peerPollen, {
  ownPrekey = null,
  expectPeerFingerprint = null,
  allowUnpinned = false,
} = {}) {
  const s = getSuite(flower.suite);
  if (!s.cnsa2 || !s.sig) throw new Error(`external garden links require a CNSA 2.0 suite (got suite v${s.id})`);
  if (!flower.identity?.priv) throw new Error("local flower needs an identity key");
  if (!peerPollen || typeof peerPollen !== "object") throw new Error("peer pollen is missing or invalid");
  if (!verifyPollen(peerPollen)) throw new Error("peer pollen signature is invalid");
  if (!peerPollen.prekey) throw new Error("peer pollen does not carry a signed prekey bundle (export with: kf live prekey --pollen)");
  if (peerPollen.identity === flower.identity.pub) throw new Error("cannot link a flower to itself");

  const peerFp = identityFingerprint(peerPollen);
  if (expectPeerFingerprint == null && !allowUnpinned) {
    throw new Error(`external garden links require pinning the peer via expectPeerFingerprint (refusing silent TOFU); this pollen is signed by ${peerFp}`);
  }
  if (expectPeerFingerprint != null && normFpr(peerFp) !== normFpr(expectPeerFingerprint)) {
    throw new Error(`peer identity fingerprint is ${peerFp}, expected ${expectPeerFingerprint}`);
  }

  const prekey = ownPrekey || responderPrekey(s.id);
  const ownBundle = prekeyBundle(flower.identity, prekey, s.id);
  const ownPollen = pollen(flower, { prekey: ownBundle });
  const sharedRoot = Buffer.from(deriveSharedRoot(s.id, pollenBody(ownPollen), pollenBody(peerPollen)));

  return {
    suite: s.id,
    sharedRoot,
    ownPrekey: prekey,
    ownBundle,
    ownPollen,
    peerBundle: peerPollen.prekey,
    peerIdentity: peerPollen.identity,
    peerFingerprint: peerFp,
  };
}

// ---------------------------------------------------------------------------
// Garden — in-memory multi-flower orchestrator
// ---------------------------------------------------------------------------

export class Garden extends EventEmitter {
  #plots = new Map();       // name -> { name, label, tenant, task, living, storageMeta, bound, ticks }
  #links = new Map();       // linkId -> { id, mode, a, b, migrations: [Migration, ...], transports: [...], started }
  #alive = true;
  #running = false;

  constructor({
    name = "garden",
    topology = "none",
    hub = null,
    intervalMs = 10_000,
    migrateMs = 60_000,
    resendAfter = 3,
  } = {}) {
    super();
    if (!TOPOLOGIES.includes(topology)) {
      throw new Error(`unknown garden topology "${topology}" (expected one of: ${TOPOLOGIES.join(", ")})`);
    }
    if (!(intervalMs >= 10)) throw new Error("tick interval must be at least 10 ms");
    if (!(migrateMs >= 10)) throw new Error("migration interval must be at least 10 ms");
    this.name = String(name || "garden");
    this.topology = topology;
    this.hub = hub ?? null;
    this.intervalMs = intervalMs;
    this.migrateMs = migrateMs;
    this.resendAfter = resendAfter;
  }

  get alive() { return this.#alive; }
  get running() { return this.#running; }
  get size() { return this.#plots.size; }
  get linkCount() { return this.#links.size; }

  plotNames() { return [...this.#plots.keys()].sort(); }
  linkIds() { return [...this.#links.keys()].sort(); }

  #need() {
    if (!this.#alive) throw new Error("this garden has been stopped and all living keys wiped");
  }

  // Add an existing CNSA 2.0 flower to the garden as a living plot.
  // The garden's LivingFlower takes ownership of `flower`.
  addPlot(name, flower, { tenant = null, task = null, intervalMs = this.intervalMs } = {}) {
    this.#need();
    validatePlotName(name);
    if (this.#plots.has(name)) throw new Error(`plot "${name}" already exists in garden "${this.name}"`);
    const s = getSuite(flower.suite);
    if (!s.cnsa2) throw new Error(`only CNSA 2.0 flowers can join a garden (plot "${name}" is suite v${s.id})`);

    const storageMeta = snapshotStorageMeta(flower);
    const bound = flower.hw?.provider ?? null;
    const label = flower.label || name;
    const living = new LivingFlower(flower, { intervalMs });

    const entry = {
      name,
      label,
      tenant: tenant ? String(tenant) : null,
      task: task ? String(task) : null,
      living,
      storageMeta,
      bound,
      ticks: 0,
    };

    living.on("tick", (e) => {
      entry.ticks++;
      this.emit("tick", {
        plot: name,
        label: entry.label,
        tenant: entry.tenant,
        task: entry.task,
        epoch: e.epoch,
        view: e.view,
      });
    });
    living.on("error", (err) => {
      this.emit("error", { plot: name, error: err });
    });

    this.#plots.set(name, entry);
    if (this.#running) living.start();
    return this.#plotStatus(entry);
  }

  // Convenience factory: take raw flowers, pair all edges for `topology`,
  // wrap every flower into a LivingFlower, and connect every edge.
  static fromFlowers(plotSpecs, {
    name = "garden",
    topology = "ring",
    hub = null,
    intervalMs = 10_000,
    migrateMs = 60_000,
    resendAfter = 3,
    transportFactory = null,
  } = {}) {
    if (!Array.isArray(plotSpecs) || plotSpecs.length === 0) {
      throw new Error("Garden.fromFlowers requires at least one plot spec");
    }
    const byName = new Map();
    for (const spec of plotSpecs) {
      const n = validatePlotName(spec.name);
      if (byName.has(n)) throw new Error(`duplicate plot name "${n}"`);
      if (!spec.flower) throw new Error(`plot "${n}" is missing a flower`);
      byName.set(n, spec);
    }

    const names = [...byName.keys()].sort();
    const edges = topologyEdges(names, topology, { hub });
    const resolvedHub = topology === "star" && names.length >= 2 ? (hub ?? names[0]) : null;

    // Pair all edges BEFORE LivingFlower takes ownership of the raw flowers.
    const paired = edges.map(([a, b]) => ({
      a,
      b,
      material: pairPlotFlowers(byName.get(a).flower, byName.get(b).flower),
    }));

    const garden = new Garden({
      name,
      topology,
      hub: resolvedHub,
      intervalMs,
      migrateMs,
      resendAfter,
    });

    for (const n of names) {
      const spec = byName.get(n);
      garden.addPlot(n, spec.flower, {
        tenant: spec.tenant ?? null,
        task: spec.task ?? null,
        intervalMs: spec.intervalMs ?? intervalMs,
      });
    }

    for (const { a, b, material } of paired) {
      const transports = transportFactory ? transportFactory(a, b) : memoryTransportPair();
      garden.connect(a, b, {
        ...material,
        transportA: transports[0],
        transportB: transports[1],
        migrateMs,
        resendAfter,
      });
    }

    return garden;
  }

  // Connect two plots inside this garden with a pairwise L3 Migration link.
  connect(plotA, plotB, {
    sharedRoot,
    prekeyA,
    prekeyB,
    bundleA,
    bundleB,
    identityA = null,
    identityB = null,
    transportA = null,
    transportB = null,
    migrateMs = this.migrateMs,
    resendAfter = this.resendAfter,
    suite = CURRENT,
    onFirstMessage = null, // see Migration; for links that others can write to
  }) {
    this.#need();
    if (plotA === plotB) throw new Error("cannot connect a plot to itself");
    const ea = this.#plots.get(plotA);
    const eb = this.#plots.get(plotB);
    if (!ea) throw new Error(`unknown plot "${plotA}"`);
    if (!eb) throw new Error(`unknown plot "${plotB}"`);

    const id = edgeKey(plotA, plotB);
    if (this.#links.has(id)) throw new Error(`migration link "${id}" already exists`);

    const [ta, tb] = (transportA && transportB) ? [transportA, transportB] : memoryTransportPair();
    const idA = identityA ?? ea.living.identityPub;
    const idB = identityB ?? eb.living.identityPub;

    const mA = new Migration({
      living: ea.living,
      sharedRoot,
      ownPrekey: prekeyA,
      peerBundle: bundleB,
      peerIdentity: idB,
      transport: ta,
      intervalMs: migrateMs,
      resendAfter,
      suite,
      onFirstMessage,
    });
    const mB = new Migration({
      living: eb.living,
      sharedRoot,
      ownPrekey: prekeyB,
      peerBundle: bundleA,
      peerIdentity: idA,
      transport: tb,
      intervalMs: migrateMs,
      resendAfter,
      suite,
      onFirstMessage,
    });

    this.#wireMigrationEvents(id, plotA, plotB, mA);
    this.#wireMigrationEvents(id, plotB, plotA, mB);

    const link = {
      id,
      mode: "local",
      a: plotA,
      b: plotB,
      migrations: [
        { from: plotA, to: plotB, migration: mA },
        { from: plotB, to: plotA, migration: mB },
      ],
      transports: [ta, tb],
      fingerprints: [idA, idB].map((identity) => identityFingerprint({ v: suite, identity })),
    };
    this.#links.set(id, link);
    if (this.#running) {
      mA.start();
      mB.start();
    }
    return { id, mode: "local", a: plotA, b: plotB, roles: { [plotA]: mA.role, [plotB]: mB.role } };
  }

  // Connect one plot in this garden to an external peer over a transport
  // (e.g. fileDropTransport for air-gapped cross-host migration).
  connectPeer(plotName, {
    peerName,
    sharedRoot,
    ownPrekey,
    peerBundle,
    peerIdentity,
    transport,
    migrateMs = this.migrateMs,
    resendAfter = this.resendAfter,
    suite = CURRENT,
    onFirstMessage = null, // see Migration; for links that others can write to
  }) {
    this.#need();
    const entry = this.#plots.get(plotName);
    if (!entry) throw new Error(`unknown plot "${plotName}"`);
    validatePlotName(peerName);
    if (!transport) throw new Error("connectPeer requires a transport");

    const id = `ext:${plotName}--${peerName}`;
    if (this.#links.has(id)) throw new Error(`external link "${id}" already exists`);

    const m = new Migration({
      living: entry.living,
      sharedRoot,
      ownPrekey,
      peerBundle,
      peerIdentity,
      transport,
      intervalMs: migrateMs,
      resendAfter,
      suite,
      onFirstMessage,
    });
    this.#wireMigrationEvents(id, plotName, peerName, m);

    const link = {
      id,
      mode: "external",
      a: plotName,
      b: peerName,
      migrations: [{ from: plotName, to: peerName, migration: m }],
      transports: [transport],
      fingerprints: [identityFingerprint({ v: suite, identity: peerIdentity })],
    };
    this.#links.set(id, link);
    if (this.#running) m.start();
    return { id, mode: "external", a: plotName, b: peerName, role: m.role };
  }

  #wireMigrationEvents(linkId, from, to, m) {
    m.on("sent", (e) => {
      this.emit("migration-sent", { link: linkId, from, to, ...e });
    });
    m.on("migrated", (e) => {
      this.emit("migrated", { link: linkId, plot: from, peer: to, ...e });
    });
    m.on("rejected", (reason) => {
      this.emit("rejected", { link: linkId, plot: from, peer: to, reason });
    });
    m.on("restarted", (e) => {
      this.emit("restarted", { link: linkId, plot: from, peer: to, ...e });
    });
  }

  getPlot(name) {
    this.#need();
    const entry = this.#plots.get(name);
    if (!entry) throw new Error(`unknown plot "${name}"`);
    return entry;
  }

  // Derive an epoch key for a specific plot and purpose.
  epochKey(name, purpose = "session", len = 32) {
    return this.getPlot(name).living.epochKey(purpose, len);
  }

  // Tick one plot immediately.
  tick(name, extra = null) {
    const entry = this.getPlot(name);
    const e = entry.living.tick(extra);
    return { plot: name, ...e };
  }

  // Tick every active plot in deterministic sorted name order.
  tickAll() {
    this.#need();
    const out = [];
    for (const name of this.plotNames()) {
      out.push(this.tick(name));
    }
    return out;
  }

  // Step every active migration link once (only sides whose turn it is will send).
  stepMigrations() {
    this.#need();
    let sent = 0;
    for (const link of this.#links.values()) {
      for (const ep of link.migrations) {
        if (ep.migration.step()) sent++;
      }
    }
    return sent;
  }

  // Cut every link whose other end is revoked. `isRevoked(fingerprint)` decides;
  // returns what was cut and emits "revoked" for each.
  dropRevoked(isRevoked) {
    this.#need();
    const cut = [];
    for (const [id, link] of [...this.#links.entries()]) {
      const fingerprint = link.fingerprints.find((fp) => isRevoked(fp));
      if (!fingerprint) continue;
      for (const ep of link.migrations) ep.migration.wipe();
      for (const t of link.transports) t?.close?.();
      this.#links.delete(id);
      cut.push({ link: id, a: link.a, b: link.b, fingerprint });
      this.emit("revoked", cut.at(-1));
    }
    return cut;
  }

  // Start timers for all plots and all migration links.
  start() {
    this.#need();
    this.#running = true;
    for (const entry of this.#plots.values()) entry.living.start();
    for (const link of this.#links.values()) {
      for (const ep of link.migrations) ep.migration.start();
    }
    return this;
  }

  // Retire a single tenant/task plot: stop and remove all migration links
  // touching it, stop & wipe its LivingFlower, and optionally scrub files.
  // Sibling plots and unrelated links stay alive.
  retirePlot(name, { scrubPaths = [] } = {}) {
    this.#need();
    const entry = this.#plots.get(name);
    if (!entry) throw new Error(`unknown plot "${name}"`);

    const removedLinks = [];
    for (const [id, link] of [...this.#links.entries()]) {
      if (link.a === name || link.b === name) {
        for (const ep of link.migrations) ep.migration.wipe();
        for (const t of link.transports) t?.close?.();
        this.#links.delete(id);
        removedLinks.push(id);
      }
    }

    entry.living.stop();
    this.#plots.delete(name);

    const scrubbed = [];
    for (const p of scrubPaths) {
      if (scrubAndUnlink(p)) scrubbed.push(p);
    }

    const summary = {
      plot: name,
      tenant: entry.tenant,
      task: entry.task,
      removedLinks,
      scrubbed,
    };
    this.emit("retire", summary);
    return summary;
  }

  // Stop every migration link, close transports, and wipe every LivingFlower.
  stop() {
    this.#running = false;
    for (const link of this.#links.values()) {
      for (const ep of link.migrations) ep.migration.wipe();
      for (const t of link.transports) t?.close?.();
    }
    this.#links.clear();
    if (this.#alive) {
      for (const entry of this.#plots.values()) entry.living.stop();
      this.#plots.clear();
      this.#alive = false;
      this.emit("stop");
    }
  }

  #plotStatus(entry, now = Date.now()) {
    const view = entry.living.alive ? entry.living.view() : "";
    const pheno = phenotypeFromTag(view || entry.name);
    const cp = storageHealthFromMeta(entry.storageMeta, now);
    const wilt = wiltingMetrics(cp ? cp.health : 1);
    return {
      name: entry.name,
      label: entry.label,
      tenant: entry.tenant,
      task: entry.task,
      identity: entry.living.identity,
      epoch: entry.living.epoch,
      ticks: entry.ticks,
      view,
      species: pheno.species,
      labels: pheno.labels,
      health: wilt.health,
      healthState: wilt.state,
      ageDays: cp ? cp.ageDays : 0,
      cryptoperiodDays: cp ? cp.cryptoperiodDays : DEFAULT_CRYPTOPERIOD_DAYS,
      expired: cp ? cp.expired : false,
      bound: entry.bound,
      alive: entry.living.alive,
    };
  }

  // Compact strictly PUBLIC view descriptor (for `kf garden view --json` and
  // `site/setup/garden.html`). Contains zero secrets.
  publicView({ now = Date.now() } = {}) {
    const plots = this.plotNames().map((n) => this.#plotStatus(this.#plots.get(n), now));
    const edges = this.linkIds().map((id) => {
      const l = this.#links.get(id);
      return { id: l.id, a: l.a, b: l.b, mode: l.mode };
    });
    const descriptor = normalizeGardenView({
      name: this.name,
      topology: this.topology,
      hub: this.hub,
      plots,
      edges,
    });
    return {
      ...descriptor,
      viewerUrl: buildGardenViewerUrl(descriptor),
    };
  }

  // Full operational status across all plots, migration links, and health alerts.
  status({ now = Date.now() } = {}) {
    const plots = this.plotNames().map((n) => this.#plotStatus(this.#plots.get(n), now));
    const links = this.linkIds().map((id) => {
      const l = this.#links.get(id);
      return {
        id: l.id,
        mode: l.mode,
        a: l.a,
        b: l.b,
        endpoints: l.migrations.map((ep) => ({
          from: ep.from,
          to: ep.to,
          role: ep.migration.role,
          turnIsMine: ep.migration.turnIsMine,
          sent: ep.migration.sent,
          received: ep.migration.received,
        })),
      };
    });
    const alerts = plots
      .filter((p) => p.expired || p.health < WILTING_ALERT_THRESHOLD)
      .map((p) => ({
        plot: p.name,
        state: p.healthState,
        health: p.health,
        expired: p.expired,
        action: `kf garden rotate ${p.name}`,
      }));
    const pub = this.publicView({ now });
    return {
      name: this.name,
      alive: this.#alive,
      running: this.#running,
      topology: this.topology,
      hub: this.hub,
      plotCount: plots.length,
      linkCount: links.length,
      plots,
      links,
      alerts,
      viewerUrl: pub.viewerUrl,
    };
  }

  toJSON() {
    throw new Error("a living garden is never serialized; save individual plot flowers under passphrase/hardware protection");
  }
}

// ---------------------------------------------------------------------------
// On-disk Garden Workspace Helpers (used by `kf garden`, `kf tunnel`, `kf mcp`)
// ---------------------------------------------------------------------------
// Layout inside <gardenDir> (mode 0700):
//   garden.json                    — mode 0600, strictly PUBLIC manifest (no secrets)
//   policy.json                    — mode 0600, optional deny-by-default MCP policy (L7)
//   plots/<name>.flower            — mode 0600, standard backup() flower blob
//   edges/<edgeId>.<plot>.link     — mode 0600, per-plot isolated endpoint link (L7)
//   edges/<edgeId>.link            — mode 0600, combined local or external link blob
//   sessions/<plot>--<peer>.session— mode 0600, garden-backed tunnel/MCP session (L7)
//   spools/<edgeId>/<a-in|b-in>    — mode 0700, 0600 file-drop migrant directories

const manifestPath = (dir) => join(dir, "garden.json");
const plotFilePath = (dir, name) => join(dir, "plots", `${validatePlotName(name)}.flower`);
const edgeFilePath = (dir, id) => join(dir, "edges", `${id}.link`);
const edgeEndpointFilePath = (dir, id, plotName) => join(dir, "edges", `${id}.${validatePlotName(plotName)}.link`);
const sessionsDirPath = (dir) => join(dir, "sessions");
const usedMessagesPath = (dir, edgeId) => join(sessionsDirPath(dir), "used", edgeId);
const gardenSessionFilePath = (dir, plotName, peerName) =>
  join(sessionsDirPath(dir), `${validatePlotName(plotName)}--${validatePlotName(peerName)}.session`);

// Resolve a passphrase for a plot, edge, or garden from either a single shared
// string (L6 compatible), a structured map `{ garden?, default?, plots?, edges? }`,
// or a callback `(kind, id) => string` (L7 multi-operator isolation).
export function resolvePassphrase(passSpec, kind, id) {
  if (typeof passSpec === "string") {
    if (!passSpec) throw new Error(`empty passphrase for ${kind} "${id}"`);
    return passSpec;
  }
  if (typeof passSpec === "function") {
    const val = passSpec(kind, id);
    if (typeof val !== "string" || !val) {
      throw new Error(`missing passphrase for ${kind} "${id}"`);
    }
    return val;
  }
  if (passSpec && typeof passSpec === "object") {
    let val = null;
    if (kind === "plot") {
      val = passSpec.plots?.[id] ?? passSpec.default ?? passSpec.garden ?? null;
    } else if (kind === "edge") {
      val = passSpec.edges?.[id] ?? passSpec.garden ?? passSpec.default ?? null;
    } else {
      val = passSpec.garden ?? passSpec.default ?? null;
    }
    if (typeof val === "string" && val.length > 0) return val;
  }
  throw new Error(`missing passphrase for ${kind} "${id}"`);
}

function resolveOptionalEdgePassphrase(passSpec, edgeId, passA, passB) {
  if (typeof passSpec === "string") return passSpec;
  if (typeof passSpec === "function") {
    try {
      const val = passSpec("edge", edgeId);
      if (typeof val === "string" && val.length > 0) return val;
    } catch { /* no shared edge passphrase in strict multi-operator mode */ }
    return passA === passB ? passA : null;
  }
  if (passSpec && typeof passSpec === "object") {
    const explicit = passSpec.edges?.[edgeId] ?? passSpec.garden ?? passSpec.default ?? null;
    if (typeof explicit === "string" && explicit.length > 0) return explicit;
    return passA === passB ? passA : null;
  }
  return null;
}

// Derive a domain-separated 32-byte tunnel root from a garden edge's pairwise
// sharedRoot so L7 tunnel/MCP sessions are cryptographically independent of L3
// migration ratchets running on the same edge.
export function deriveGardenTunnelRoot(suiteId, sharedRoot, edgeId) {
  const s = getSuite(suiteId);
  if (!s.cnsa2) throw new Error(`garden tunnels require a CNSA 2.0 suite (got suite v${s.id})`);
  if (!Buffer.isBuffer(sharedRoot) && !(sharedRoot instanceof Uint8Array)) {
    throw new TypeError("deriveGardenTunnelRoot requires a binary sharedRoot");
  }
  if (typeof edgeId !== "string" || !edgeId.length) {
    throw new TypeError("deriveGardenTunnelRoot requires a non-empty edgeId");
  }
  return hkdf(
    s,
    Buffer.from(sharedRoot),
    Buffer.from("keyflower/garden-tunnel/v1", "utf8"),
    `edge:${edgeId}`,
    32,
  );
}

export function loadGardenManifest(dir) {
  const p = manifestPath(dir);
  if (!existsSync(p)) {
    throw new Error(`no garden manifest at ${p} (initialize one with: kf garden init --dir ${dir})`);
  }
  const m = JSON.parse(readFileSync(p, "utf8"));
  if (!m || typeof m !== "object" || m.v !== MANIFEST_VERSION || typeof m.plots !== "object") {
    throw new Error(`invalid or unsupported garden manifest at ${p}`);
  }
  return m;
}

export function saveGardenManifest(dir, manifest) {
  writeAtomic(manifestPath(dir), JSON.stringify(manifest, null, 2) + "\n", 0o600);
}

export function initGardenDir(dir, {
  name = null,
  topology = "ring",
  hub = null,
  force = false,
} = {}) {
  if (!TOPOLOGIES.includes(topology)) {
    throw new Error(`unknown garden topology "${topology}" (expected one of: ${TOPOLOGIES.join(", ")})`);
  }
  if (existsSync(manifestPath(dir)) && !force) {
    throw new Error(`garden already exists at ${dir} (use --force to re-initialize)`);
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  mkdirSync(join(dir, "plots"), { recursive: true, mode: 0o700 });
  mkdirSync(join(dir, "edges"), { recursive: true, mode: 0o700 });
  mkdirSync(join(dir, "spools"), { recursive: true, mode: 0o700 });
  mkdirSync(sessionsDirPath(dir), { recursive: true, mode: 0o700 });

  const manifest = {
    v: MANIFEST_VERSION,
    name: name || basename(dir) || "garden",
    topology,
    hub: hub ?? null,
    policy: null,
    created: Date.now(),
    plots: {},
    edges: [],
  };
  saveGardenManifest(dir, manifest);
  return manifest;
}

function manifestPlotMeta(name, flower, { tenant = null, task = null, ownPassphrase = false } = {}) {
  ensureStorage(flower);
  return {
    name,
    label: flower.label || name,
    file: `plots/${name}.flower`,
    tenant: tenant ?? null,
    task: task ?? null,
    ownPassphrase: !!ownPassphrase,
    suite: flower.suite,
    epoch: flower.generation,
    identity: identityFingerprint(flower),
    identityPub: flower.identity?.pub ?? null,
    view: viewTag(flower),
    bound: flower.hw?.provider ?? null,
    storage: snapshotStorageMeta(flower),
    created: Date.now(),
  };
}

export function plantInGarden(dir, name, passphrase, {
  label = null,
  tenant = null,
  task = null,
  growN = 0,
  bind = false,
  provider = null,
  recovery = null,
  ownPassphrase = false,
  force = false,
} = {}) {
  validatePlotName(name);
  const manifest = loadGardenManifest(dir);
  const pf = plotFilePath(dir, name);
  if ((manifest.plots[name] || existsSync(pf)) && !force) {
    throw new Error(`plot "${name}" already exists in garden "${manifest.name}" (use --force to replace)`);
  }
  const plotPass = resolvePassphrase(passphrase, "plot", name);
  const flower = plant({ label: label || name });
  if (growN > 0) grow(flower, [], growN);

  let boundInfo = null;
  if (bind) {
    boundInfo = bindFlower(flower, provider ? { provider } : {});
  }
  if (recovery) {
    if (!bind) throw new Error("--recovery only applies with --bind");
    writeAtomic(recovery, backup(flower, plotPass, { hw: false }), 0o600);
  }
  writeAtomic(pf, backup(flower, plotPass), 0o600);

  const meta = manifestPlotMeta(name, flower, { tenant, task, ownPassphrase });
  manifest.plots[name] = meta;
  saveGardenManifest(dir, manifest);
  return { meta, file: pf, boundInfo };
}

// Rotate a single plot's passphrase independently (L7 multi-operator isolation).
// Re-seals the plot's flower file, its isolated endpoint link files, and any
// external links owned by this plot without touching sibling plots.
export function passwdPlotInGarden(dir, name, oldPassphrase, newPassphrase) {
  validatePlotName(name);
  const manifest = loadGardenManifest(dir);
  const plotRec = manifest.plots[name];
  if (!plotRec) throw new Error(`unknown plot "${name}"`);
  const oldPass = resolvePassphrase(oldPassphrase, "plot", name);
  const newPass = resolvePassphrase(newPassphrase, "plot", name);

  const pf = plotFilePath(dir, name);
  const flower = restore(readFileSync(pf, "utf8").trim(), oldPass);

  // Prepare re-sealed edge blobs in memory BEFORE writing anything so an
  // unreadable edge fails cleanly before mutating disk state.
  const pendingWrites = [];
  const rekeyedEdges = [];

  for (const e of manifest.edges) {
    if (e.mode === "local" && (e.a === name || e.b === name)) {
      const isA = e.a === name;
      const peer = isA ? e.b : e.a;
      const epRel = isA ? e.endpointA : e.endpointB;
      const epPath = epRel ? join(dir, epRel) : edgeEndpointFilePath(dir, e.id, name);
      if (existsSync(epPath)) {
        const ep = openEdge(readFileSync(epPath, "utf8").trim(), oldPass);
        pendingWrites.push({ path: epPath, blob: sealEdge(ep, newPass) });
        if (isA) e.endpointA = `edges/${e.id}.${name}.link`;
        else e.endpointB = `edges/${e.id}.${name}.link`;
        rekeyedEdges.push(e.id);
      } else if (e.file && existsSync(join(dir, e.file))) {
        // Legacy L6 local edge without endpoint files: extract ONLY this plot's
        // side into its own isolated endpoint file under newPass.
        const full = openEdge(readFileSync(join(dir, e.file), "utf8").trim(), oldPass);
        const epObj = {
          suite: full.suite,
          mode: "endpoint",
          edgeId: e.id,
          plot: name,
          peer,
          sharedRoot: full.sharedRoot,
          ownPrekey: isA ? full.prekeyA : full.prekeyB,
          peerBundle: isA ? full.bundleB : full.bundleA,
          peerIdentity: isA ? full.identityB : full.identityA,
          peerFingerprint: manifest.plots[peer]?.identity ?? identityFingerprint(isA ? full.bundleB : full.bundleA),
        };
        pendingWrites.push({ path: epPath, blob: sealEdge(epObj, newPass) });
        if (isA) e.endpointA = `edges/${e.id}.${name}.link`;
        else e.endpointB = `edges/${e.id}.${name}.link`;
        rekeyedEdges.push(e.id);
      }
    } else if (e.mode === "external" && e.a === name && e.file && existsSync(join(dir, e.file))) {
      const fullPath = join(dir, e.file);
      const ext = openEdge(readFileSync(fullPath, "utf8").trim(), oldPass);
      pendingWrites.push({ path: fullPath, blob: sealEdge(ext, newPass) });
      rekeyedEdges.push(e.id);
    }
  }

  writeAtomic(pf, backup(flower, newPass), 0o600);
  for (const w of pendingWrites) {
    writeAtomic(w.path, w.blob, 0o600);
  }
  plotRec.ownPassphrase = true;
  saveGardenManifest(dir, manifest);
  return { plot: name, rekeyedEdges };
}

export function linkInGarden(dir, plotA, plotB, passphrase, { force = false } = {}) {
  validatePlotName(plotA);
  validatePlotName(plotB);
  if (plotA === plotB) throw new Error("cannot link a plot to itself");
  const manifest = loadGardenManifest(dir);
  if (!manifest.plots[plotA]) throw new Error(`unknown plot "${plotA}"`);
  if (!manifest.plots[plotB]) throw new Error(`unknown plot "${plotB}"`);

  const [a, b] = plotA < plotB ? [plotA, plotB] : [plotB, plotA];
  const id = edgeKey(a, b);
  const existingIdx = manifest.edges.findIndex((e) => e.id === id);
  if (existingIdx !== -1 && !force) {
    throw new Error(`edge "${id}" already exists (use --force to re-key it)`);
  }

  const passA = resolvePassphrase(passphrase, "plot", a);
  const passB = resolvePassphrase(passphrase, "plot", b);
  const fA = restore(readFileSync(plotFilePath(dir, a), "utf8").trim(), passA);
  const fB = restore(readFileSync(plotFilePath(dir, b), "utf8").trim(), passB);
  const material = pairPlotFlowers(fA, fB);

  // Always write per-plot isolated endpoint files so each operator can open
  // their own side of the edge (and garden-backed tunnels) using ONLY their
  // own plot passphrase without ever seeing the peer's private prekey.
  const epPathA = edgeEndpointFilePath(dir, id, a);
  const epPathB = edgeEndpointFilePath(dir, id, b);
  writeAtomic(epPathA, sealEdge({
    suite: material.suite,
    mode: "endpoint",
    edgeId: id,
    plot: a,
    peer: b,
    sharedRoot: material.sharedRoot,
    ownPrekey: material.prekeyA,
    peerBundle: material.bundleB,
    peerIdentity: material.identityB,
    peerFingerprint: material.fingerprintB,
  }, passA), 0o600);
  writeAtomic(epPathB, sealEdge({
    suite: material.suite,
    mode: "endpoint",
    edgeId: id,
    plot: b,
    peer: a,
    sharedRoot: material.sharedRoot,
    ownPrekey: material.prekeyB,
    peerBundle: material.bundleA,
    peerIdentity: material.identityA,
    peerFingerprint: material.fingerprintA,
  }, passB), 0o600);

  // Write the combined L6 edge file only when a shared garden/edge passphrase
  // is in effect (avoid combining both private prekeys under one secret in
  // strict multi-operator mode).
  const edgePass = resolveOptionalEdgePassphrase(passphrase, id, passA, passB);
  const ef = edgeFilePath(dir, id);
  if (edgePass) {
    writeAtomic(ef, sealEdge({
      suite: material.suite,
      mode: "local",
      a,
      b,
      sharedRoot: material.sharedRoot,
      prekeyA: material.prekeyA,
      prekeyB: material.prekeyB,
      bundleA: material.bundleA,
      bundleB: material.bundleB,
      identityA: material.identityA,
      identityB: material.identityB,
    }, edgePass), 0o600);
  } else if (existsSync(ef)) {
    scrubAndUnlink(ef);
  }

  const spoolBase = join(dir, "spools", id);
  const inboxA = join(spoolBase, `${a}-in`);
  const inboxB = join(spoolBase, `${b}-in`);
  mkdirSync(inboxA, { recursive: true, mode: 0o700 });
  mkdirSync(inboxB, { recursive: true, mode: 0o700 });

  const edgeRec = {
    id,
    mode: "local",
    a,
    b,
    ...(edgePass ? { file: `edges/${id}.link` } : {}),
    endpointA: `edges/${id}.${a}.link`,
    endpointB: `edges/${id}.${b}.link`,
    inboxA: `spools/${id}/${a}-in`,
    inboxB: `spools/${id}/${b}-in`,
    created: Date.now(),
  };
  if (existingIdx !== -1) manifest.edges[existingIdx] = edgeRec;
  else manifest.edges.push(edgeRec);
  saveGardenManifest(dir, manifest);
  return edgeRec;
}

export function wireTopologyInGarden(dir, passphrase, {
  topology = null,
  hub = null,
  force = false,
} = {}) {
  const manifest = loadGardenManifest(dir);
  const topo = topology ?? manifest.topology;
  const names = Object.keys(manifest.plots).sort();
  const desired = topologyEdges(names, topo, { hub: hub ?? manifest.hub });

  manifest.topology = topo;
  manifest.hub = topo === "star" && names.length >= 2 ? (hub ?? manifest.hub ?? names[0]) : null;
  saveGardenManifest(dir, manifest);

  const created = [];
  const skipped = [];
  for (const [a, b] of desired) {
    const id = edgeKey(a, b);
    const exists = manifest.edges.some((e) => e.id === id);
    if (exists && !force) {
      skipped.push(id);
      continue;
    }
    created.push(linkInGarden(dir, a, b, passphrase, { force }));
  }
  return { topology: topo, hub: manifest.hub, created, skipped };
}

export function linkExternalInGarden(dir, plotName, peerPollen, passphrase, {
  peerName,
  expectPeerFingerprint = null,
  allowUnpinned = false,
  ownPrekey = null,
  inbox,
  outbox,
  force = false,
} = {}) {
  validatePlotName(plotName);
  validatePlotName(peerName);
  if (!inbox || !outbox) throw new Error("external garden link requires --inbox and --outbox directories");
  if (inbox === outbox) throw new Error("--inbox and --outbox must be distinct directories");

  const manifest = loadGardenManifest(dir);
  if (!manifest.plots[plotName]) throw new Error(`unknown plot "${plotName}"`);

  const id = `ext-${plotName}--${peerName}`;
  const existingIdx = manifest.edges.findIndex((e) => e.id === id);
  if (existingIdx !== -1 && !force) {
    throw new Error(`external link "${id}" already exists (use --force to replace)`);
  }

  const plotPass = resolvePassphrase(passphrase, "plot", plotName);
  const flower = restore(readFileSync(plotFilePath(dir, plotName), "utf8").trim(), plotPass);
  const paired = pairExternalPeer(flower, peerPollen, { ownPrekey, expectPeerFingerprint, allowUnpinned });

  const ef = edgeFilePath(dir, id);
  writeAtomic(ef, sealEdge({
    suite: paired.suite,
    mode: "external",
    plot: plotName,
    peerName,
    sharedRoot: paired.sharedRoot,
    ownPrekey: paired.ownPrekey,
    peerBundle: paired.peerBundle,
    peerIdentity: paired.peerIdentity,
  }, plotPass), 0o600);

  mkdirSync(inbox, { recursive: true, mode: 0o700 });
  mkdirSync(outbox, { recursive: true, mode: 0o700 });

  const edgeRec = {
    id,
    mode: "external",
    a: plotName,
    b: peerName,
    file: `edges/${id}.link`,
    peerFingerprint: paired.peerFingerprint,
    inbox,
    outbox,
    created: Date.now(),
  };
  if (existingIdx !== -1) manifest.edges[existingIdx] = edgeRec;
  else manifest.edges.push(edgeRec);
  saveGardenManifest(dir, manifest);
  return { edge: edgeRec, ownPollen: paired.ownPollen, peerFingerprint: paired.peerFingerprint };
}

export function rotatePlotStorageInGarden(dir, name, passphrase, { now = Date.now() } = {}) {
  validatePlotName(name);
  const manifest = loadGardenManifest(dir);
  if (!manifest.plots[name]) throw new Error(`unknown plot "${name}"`);
  const plotPass = resolvePassphrase(passphrase, "plot", name);
  const pf = plotFilePath(dir, name);
  const flower = restore(readFileSync(pf, "utf8").trim(), plotPass);
  const rot = rotateStorageKey(flower, { now });
  writeAtomic(pf, backup(flower, plotPass), 0o600);
  manifest.plots[name].storage = snapshotStorageMeta(flower);
  saveGardenManifest(dir, manifest);
  return rot;
}

// ---------------------------------------------------------------------------
// Garden-backed MCP/Tunnel Endpoints & Policy Sync (L7)
// ---------------------------------------------------------------------------

function resolveGardenPeerIdentity(manifest, peerOrFp) {
  if (typeof peerOrFp !== "string" || !peerOrFp.trim()) {
    throw new Error("expected a garden plot name, external peer name, or 32-hex identity fingerprint");
  }
  const normFp = normalizeFingerprint(peerOrFp);
  if (normFp) {
    const formatted = formatFingerprint(normFp);
    const plotMatch = Object.values(manifest.plots).find((p) => p.identity && normalizeFingerprint(p.identity) === normFp);
    const extMatch = manifest.edges.find((e) => e.mode === "external" && e.peerFingerprint && normalizeFingerprint(e.peerFingerprint) === normFp);
    return {
      fingerprint: formatted,
      label: plotMatch?.name ?? extMatch?.b ?? null,
      kind: plotMatch ? "plot" : extMatch ? "external" : "fingerprint",
    };
  }
  const plotRec = manifest.plots[peerOrFp];
  if (plotRec) {
    if (!plotRec.identity) throw new Error(`plot "${peerOrFp}" has no identity fingerprint in manifest`);
    const parts = [peerOrFp];
    if (plotRec.tenant) parts.push(`tenant:${plotRec.tenant}`);
    if (plotRec.task) parts.push(`task:${plotRec.task}`);
    return {
      fingerprint: formatFingerprint(plotRec.identity) ?? plotRec.identity,
      label: parts.join(" "),
      kind: "plot",
    };
  }
  const extEdge = manifest.edges.find((e) => e.mode === "external" && e.b === peerOrFp && e.peerFingerprint);
  if (extEdge) {
    return {
      fingerprint: formatFingerprint(extEdge.peerFingerprint) ?? extEdge.peerFingerprint,
      label: `ext:${peerOrFp}`,
      kind: "external",
    };
  }
  throw new Error(`unknown garden plot, external peer, or fingerprint "${peerOrFp}"`);
}

function defaultGardenPolicyFile(dir, manifest) {
  return join(dir, manifest.policy || "policy.json");
}

function activeGardenFingerprints(manifest) {
  const fps = new Set();
  for (const p of Object.values(manifest.plots)) {
    const norm = normalizeFingerprint(p.identity);
    if (norm) fps.add(norm);
  }
  for (const e of manifest.edges) {
    if (e.mode === "external" && e.peerFingerprint) {
      const norm = normalizeFingerprint(e.peerFingerprint);
      if (norm) fps.add(norm);
    }
  }
  return [...fps].map((f) => formatFingerprint(f));
}

// Grant or update a deny-by-default MCP policy rule for a garden plot, external
// peer, or raw ML-DSA-87 identity fingerprint.
export function grantGardenPolicy(dir, peerOrFp, rule = {}, { policyPath = null } = {}) {
  const manifest = loadGardenManifest(dir);
  const resolved = resolveGardenPeerIdentity(manifest, peerOrFp);
  const targetFile = policyPath ? resolve(policyPath) : defaultGardenPolicyFile(dir, manifest);
  const baseDoc = existsSync(targetFile)
    ? readPolicyDocument(targetFile)
    : { v: 1, default: "deny", peers: {} };
  const mergedRule = {
    ...(resolved.label && rule.label == null ? { label: resolved.label } : {}),
    ...rule,
  };
  const { doc: nextDoc, fingerprint } = upsertPolicyPeer(baseDoc, resolved.fingerprint, mergedRule);
  writePolicyDocument(targetFile, nextDoc, { mode: 0o600 });

  if (!policyPath && !manifest.policy) {
    manifest.policy = "policy.json";
    saveGardenManifest(dir, manifest);
  }
  return { file: targetFile, fingerprint, peer: peerOrFp, kind: resolved.kind, doc: nextDoc };
}

// Revoke a plot, external peer, or raw fingerprint from the garden (or explicit)
// MCP policy file atomically.
export function revokeGardenPolicy(dir, peerOrFp, { policyPath = null } = {}) {
  const manifest = loadGardenManifest(dir);
  const resolved = resolveGardenPeerIdentity(manifest, peerOrFp);
  const targetFile = policyPath ? resolve(policyPath) : defaultGardenPolicyFile(dir, manifest);
  if (!existsSync(targetFile)) {
    return { file: targetFile, fingerprint: resolved.fingerprint, revoked: false, doc: null };
  }
  const baseDoc = readPolicyDocument(targetFile);
  const { doc: nextDoc, revoked, fingerprint } = revokePolicyPeer(baseDoc, resolved.fingerprint);
  writePolicyDocument(targetFile, nextDoc, { mode: 0o600 });
  return { file: targetFile, fingerprint, revoked, doc: nextDoc };
}

// Synchronize an MCP policy file with the active garden manifest, pruning any
// fingerprints that no longer belong to an active plot or external link.
export function syncGardenPolicy(dir, { policyPath = null } = {}) {
  const manifest = loadGardenManifest(dir);
  const targetFile = policyPath ? resolve(policyPath) : defaultGardenPolicyFile(dir, manifest);
  const active = activeGardenFingerprints(manifest);
  const baseDoc = existsSync(targetFile)
    ? readPolicyDocument(targetFile)
    : { v: 1, default: "deny", peers: {} };
  const { doc: nextDoc, removed } = prunePolicyPeers(baseDoc, active);
  writePolicyDocument(targetFile, nextDoc, { mode: 0o600 });
  if (!policyPath && !manifest.policy) {
    manifest.policy = "policy.json";
    saveGardenManifest(dir, manifest);
  }
  return { file: targetFile, activeCount: active.length, removed, doc: nextDoc };
}

// Inspect a garden's MCP policy file alongside active garden plot/peer status.
export function inspectGardenPolicy(dir, { policyPath = null } = {}) {
  const manifest = loadGardenManifest(dir);
  const targetFile = policyPath ? resolve(policyPath) : defaultGardenPolicyFile(dir, manifest);
  const activeSet = new Set(activeGardenFingerprints(manifest).map((f) => normalizeFingerprint(f)));
  if (!existsSync(targetFile)) {
    return { exists: false, file: targetFile, peers: [], staleCount: 0, doc: null };
  }
  const doc = readPolicyDocument(targetFile);
  const peers = Object.entries(doc.peers || {}).map(([fp, rule]) => {
    const norm = normalizeFingerprint(fp);
    const plotMatch = Object.values(manifest.plots).find((p) => p.identity && normalizeFingerprint(p.identity) === norm);
    const extMatch = manifest.edges.find((e) => e.mode === "external" && e.peerFingerprint && normalizeFingerprint(e.peerFingerprint) === norm);
    return {
      fingerprint: formatFingerprint(norm) ?? fp,
      label: rule.label ?? null,
      plot: plotMatch?.name ?? null,
      externalPeer: extMatch?.b ?? null,
      active: !!(norm && activeSet.has(norm)),
      methods: rule.methods ?? [],
      tools: rule.tools ?? [],
      denyTools: rule.denyTools ?? [],
      resources: rule.resources ?? [],
      denyResources: rule.denyResources ?? [],
      prompts: rule.prompts ?? [],
      denyPrompts: rule.denyPrompts ?? [],
      allowBatch: rule.allowBatch === true,
    };
  });
  return {
    exists: true,
    file: targetFile,
    peers,
    staleCount: peers.filter((p) => !p.active).length,
    doc,
  };
}

// Unlock one plot and its pairwise edge material for direct `kf tunnel` /
// `kf mcp` attachment (L7). Uses ONLY `plotName`'s own passphrase and isolated
// endpoint edge file so sibling plots' passphrases and private keys are never
// touched. Fails closed if the plot is retired or unlinked.
export function openGardenTunnelEndpoint(
  dir,
  plotName,
  peerName,
  passphrase,
  { isRevoked = null } = {},
) {
  validatePlotName(plotName);
  validatePlotName(peerName);
  const manifest = loadGardenManifest(dir);
  const plotRec = manifest.plots[plotName];
  if (!plotRec) {
    throw new Error(`plot "${plotName}" does not exist or has been retired from garden "${manifest.name}"`);
  }

  const localId = edgeKey(plotName, peerName);
  const extId = `ext-${plotName}--${peerName}`;
  const edgeRec = manifest.edges.find((e) => (
    (e.mode === "local" && e.id === localId)
    || (e.mode === "external" && e.id === extId)
  ));
  if (!edgeRec) {
    throw new Error(`no garden link between plot "${plotName}" and peer "${peerName}" (link with: kf garden link ${plotName} ${peerName})`);
  }

  const plotPass = resolvePassphrase(passphrase, "plot", plotName);
  const flower = restore(readFileSync(plotFilePath(dir, plotName), "utf8").trim(), plotPass);

  let suiteId, sharedRoot, ownPrekey, peerBundle, peerIdentity, manifestPeerFp;
  if (edgeRec.mode === "local") {
    const isA = edgeRec.a === plotName;
    const epRel = isA ? edgeRec.endpointA : edgeRec.endpointB;
    const epPath = epRel ? join(dir, epRel) : null;
    if (epPath && existsSync(epPath)) {
      const ep = openEdge(readFileSync(epPath, "utf8").trim(), plotPass);
      suiteId = ep.suite;
      sharedRoot = ep.sharedRoot;
      ownPrekey = ep.ownPrekey;
      peerBundle = ep.peerBundle;
      peerIdentity = ep.peerIdentity;
      manifestPeerFp = manifest.plots[peerName]?.identity ?? ep.peerFingerprint ?? null;
    } else if (edgeRec.file && existsSync(join(dir, edgeRec.file))) {
      let edgePass;
      try { edgePass = resolvePassphrase(passphrase, "edge", edgeRec.id); }
      catch { edgePass = plotPass; }
      const full = openEdge(readFileSync(join(dir, edgeRec.file), "utf8").trim(), edgePass);
      suiteId = full.suite;
      sharedRoot = full.sharedRoot;
      ownPrekey = isA ? full.prekeyA : full.prekeyB;
      peerBundle = isA ? full.bundleB : full.bundleA;
      peerIdentity = isA ? full.identityB : full.identityA;
      manifestPeerFp = manifest.plots[peerName]?.identity ?? null;
    } else {
      throw new Error(`garden link file for "${edgeRec.id}" is missing`);
    }
  } else {
    const extPath = join(dir, edgeRec.file);
    if (!existsSync(extPath)) throw new Error(`external garden link file for "${edgeRec.id}" is missing`);
    const ext = openEdge(readFileSync(extPath, "utf8").trim(), plotPass);
    suiteId = ext.suite;
    sharedRoot = ext.sharedRoot;
    ownPrekey = ext.ownPrekey;
    peerBundle = ext.peerBundle;
    peerIdentity = ext.peerIdentity;
    manifestPeerFp = edgeRec.peerFingerprint ?? null;
  }

  if (!verifyPrekeyBundle(peerBundle, suiteId)) {
    throw new Error(`garden edge "${edgeRec.id}" peer prekey bundle failed signature verification`);
  }
  const verifiedPeerFp = identityFingerprint(peerBundle);
  if (manifestPeerFp && normalizeFingerprint(manifestPeerFp) !== normalizeFingerprint(verifiedPeerFp)) {
    throw new Error(`garden edge "${edgeRec.id}" peer fingerprint mismatch (${verifiedPeerFp} != ${manifestPeerFp})`);
  }
  if (typeof isRevoked === "function" && isRevoked(verifiedPeerFp)) {
    throw new Error(`garden edge "${edgeRec.id}" peer identity ${verifiedPeerFp} is revoked`);
  }

  const tunnelRoot = deriveGardenTunnelRoot(suiteId, sharedRoot, edgeRec.id);
  mkdirSync(sessionsDirPath(dir), { recursive: true, mode: 0o700 });
  const sessionFile = gardenSessionFilePath(dir, plotName, peerName);
  // A garden that has a policy keeps it: if the file is gone, loading it fails and
  // the tunnel does not start (it must not run with every tool open).
  const policyFile = manifest.policy ? join(dir, manifest.policy) : null;

  return {
    dir,
    gardenName: manifest.name,
    plot: plotName,
    peer: peerName,
    edgeId: edgeRec.id,
    mode: edgeRec.mode,
    suite: suiteId,
    flower,
    passphrase: plotPass,
    tunnelRoot,
    ownPrekey,
    peerBundle,
    peerIdentity,
    peerFingerprint: verifiedPeerFp,
    sessionFile,
    policyFile,
    usedMessages: usedMessagesPath(dir, edgeRec.id),
  };
}

function discoverGardenPlotSessions(dir, plotName) {
  const sdir = sessionsDirPath(dir);
  if (!existsSync(sdir)) return { sessionFiles: [], inviteFiles: [] };
  const prefix = `${plotName}--`;
  const suffix = `--${plotName}.session`;
  const inviteSuffix = `--${plotName}.session.invite.json`;
  const sessionFiles = [];
  const inviteFiles = [];
  for (const entry of readdirSync(sdir)) {
    const full = join(sdir, entry);
    if (entry.endsWith(".session") && (entry.startsWith(prefix) || entry.endsWith(suffix))) {
      sessionFiles.push(full);
    } else if (entry.endsWith(".session.invite.json") && (entry.startsWith(prefix) || entry.endsWith(inviteSuffix))) {
      inviteFiles.push(full);
    }
  }
  return { sessionFiles, inviteFiles };
}

export function retireInGarden(dir, name, passphrase, {
  scrub = false,
  retireSessions = [],
  policyPaths = [],
  emitRevocation = null,
  revocationReason = "retired",
  now = Date.now(),
} = {}) {
  validatePlotName(name);
  const manifest = loadGardenManifest(dir);
  const plotRec = manifest.plots[name];
  if (!plotRec) throw new Error(`unknown plot "${name}"`);

  const emitRevPath = emitRevocation != null ? String(emitRevocation).trim() : "";
  if (emitRevocation != null && emitRevPath.length === 0) {
    throw new Error("emitRevocation must be a non-empty file path");
  }

  const discovered = discoverGardenPlotSessions(dir, name);
  const allRetireSessions = [...new Set([...retireSessions, ...discovered.sessionFiles])];

  const pf = plotFilePath(dir, name);
  if (emitRevPath) {
    if (!existsSync(pf)) {
      throw new Error(`cannot emit revocation certificate for plot "${name}": plot flower file is missing`);
    }
    if (passphrase == null) {
      throw new Error(`emitting a revocation certificate for plot "${name}" requires the plot passphrase`);
    }
  }

  let rotation = null;
  let revocationCert = null;
  let revocationFile = null;
  const scrubbedSessions = [];

  if (existsSync(pf)) {
    if (passphrase != null) {
      const plotPass = resolvePassphrase(passphrase, "plot", name);
      const flower = restore(readFileSync(pf, "utf8").trim(), plotPass);
      if (emitRevPath) {
        // Sign and persist the revocation tombstone BEFORE rotating or scrubbing the plot.
        revocationCert = createRevocationCert(flower, { reason: revocationReason, now });
        revocationFile = resolve(emitRevPath);
        writeAtomic(revocationFile, JSON.stringify(revocationCert, null, 2) + "\n", 0o644);
      }
      rotation = rotateTaskEpoch(flower, {
        generations: 1,
        tenant: plotRec.tenant,
        task: plotRec.task || `retire:${name}`,
        retireSessions: allRetireSessions,
      });
      scrubbedSessions.push(...rotation.retiredFiles);
      if (scrub) {
        scrubAndUnlink(pf);
      } else {
        writeAtomic(pf, backup(flower, plotPass), 0o600);
      }
    } else if (scrub) {
      scrubAndUnlink(pf);
      for (const sPath of allRetireSessions) {
        for (const candidate of [sPath, `${sPath}.ckpt`]) {
          if (scrubAndUnlink(candidate)) scrubbedSessions.push(candidate);
        }
      }
    } else {
      throw new Error(`retiring plot "${name}" without --scrub requires the plot passphrase`);
    }
  } else {
    for (const sPath of allRetireSessions) {
      for (const candidate of [sPath, `${sPath}.ckpt`]) {
        if (scrubAndUnlink(candidate)) scrubbedSessions.push(candidate);
      }
    }
  }

  for (const inv of discovered.inviteFiles) {
    if (scrubAndUnlink(inv)) scrubbedSessions.push(inv);
  }

  const removedEdges = [];
  const removedExternalFps = [];
  const keptEdges = [];
  for (const e of manifest.edges) {
    if (e.a === name || e.b === name) {
      if (e.file) scrubAndUnlink(join(dir, e.file));
      if (e.endpointA) scrubAndUnlink(join(dir, e.endpointA));
      if (e.endpointB) scrubAndUnlink(join(dir, e.endpointB));
      rmSync(usedMessagesPath(dir, e.id), { recursive: true, force: true });
      if (e.mode === "local") {
        rmSync(join(dir, "spools", e.id), { recursive: true, force: true });
      } else if (e.mode === "external" && e.peerFingerprint) {
        removedExternalFps.push(e.peerFingerprint);
      }
      removedEdges.push(e.id);
    } else {
      keptEdges.push(e);
    }
  }

  delete manifest.plots[name];
  manifest.edges = keptEdges;
  if (manifest.hub === name) {
    const remaining = Object.keys(manifest.plots).sort();
    manifest.hub = manifest.topology === "star" && remaining.length >= 2 ? remaining[0] : null;
  }
  saveGardenManifest(dir, manifest);

  // Sync / revoke retired identity (and any orphaned external peer identities)
  // from the garden policy file and any explicit external policy files.
  const stillActive = new Set(activeGardenFingerprints(manifest).map((f) => normalizeFingerprint(f)));
  const toRevoke = [];
  if (plotRec.identity && normalizeFingerprint(plotRec.identity)) {
    toRevoke.push(plotRec.identity);
  }
  for (const extFp of removedExternalFps) {
    const norm = normalizeFingerprint(extFp);
    if (norm && !stillActive.has(norm)) toRevoke.push(extFp);
  }

  const targetPolicies = new Set();
  if (manifest.policy) targetPolicies.add(resolve(join(dir, manifest.policy)));
  const defaultPol = resolve(join(dir, "policy.json"));
  if (existsSync(defaultPol)) targetPolicies.add(defaultPol);
  for (const p of policyPaths || []) {
    if (typeof p === "string" && p.trim()) targetPolicies.add(resolve(p));
  }

  const revokedPolicies = [];
  for (const polFile of targetPolicies) {
    if (!existsSync(polFile) || toRevoke.length === 0) continue;
    let doc = readPolicyDocument(polFile);
    const revokedFps = [];
    for (const fp of toRevoke) {
      const r = revokePolicyPeer(doc, fp);
      doc = r.doc;
      if (r.revoked) revokedFps.push(r.fingerprint);
    }
    if (revokedFps.length > 0) {
      writePolicyDocument(polFile, doc, { mode: 0o600 });
      revokedPolicies.push({ file: polFile, fingerprints: revokedFps });
    }
  }

  return {
    plot: name,
    identity: plotRec.identity ?? null,
    tenant: plotRec.tenant,
    task: plotRec.task,
    scrubbedFlower: scrub,
    removedEdges,
    scrubbedSessions,
    revokedPolicies,
    rotation,
    revocationFile,
    revocationCert,
  };
}

// Inspect a garden on disk WITHOUT unlocking secrets (reads strictly PUBLIC
// manifest metadata: plot names, tenant/task tags, view tags, storage age).
export function inspectGardenDir(dir, { now = Date.now() } = {}) {
  const manifest = loadGardenManifest(dir);
  const plotNames = Object.keys(manifest.plots).sort();
  const plots = plotNames.map((n) => {
    const p = manifest.plots[n];
    const cp = storageHealthFromMeta(p.storage, now);
    const wilt = wiltingMetrics(cp ? cp.health : 1);
    const pheno = phenotypeFromTag(p.view || n);
    return {
      name: n,
      label: p.label || n,
      tenant: p.tenant ?? null,
      task: p.task ?? null,
      ownPassphrase: !!p.ownPassphrase,
      identity: p.identity ?? null,
      epoch: p.epoch ?? 0,
      view: p.view ?? "",
      species: pheno.species,
      labels: pheno.labels,
      health: wilt.health,
      healthState: wilt.state,
      ageDays: cp ? cp.ageDays : 0,
      cryptoperiodDays: cp ? cp.cryptoperiodDays : DEFAULT_CRYPTOPERIOD_DAYS,
      expired: cp ? cp.expired : false,
      bound: p.bound ?? null,
      file: p.file,
    };
  });

  const edges = manifest.edges.map((e) => ({
    id: e.id,
    mode: e.mode,
    a: e.a,
    b: e.b,
    ...(e.peerFingerprint ? { peerFingerprint: e.peerFingerprint } : {}),
  }));

  const alerts = plots
    .filter((p) => p.expired || p.health < WILTING_ALERT_THRESHOLD)
    .map((p) => ({
      plot: p.name,
      state: p.healthState,
      health: p.health,
      expired: p.expired,
      action: `kf garden rotate ${p.name}`,
    }));

  const descriptor = normalizeGardenView({
    name: manifest.name,
    topology: manifest.topology,
    hub: manifest.hub,
    plots,
    edges,
  });

  return {
    dir,
    name: manifest.name,
    topology: manifest.topology,
    hub: manifest.hub,
    policy: manifest.policy ?? null,
    plotCount: plots.length,
    linkCount: edges.length,
    plots,
    edges,
    alerts,
    publicView: descriptor,
    viewerUrl: buildGardenViewerUrl(descriptor),
  };
}

// Unlock all plots and migration edges from a garden directory under either a
// single shared passphrase or a per-plot passphrase map/resolver, and return a
// ready-to-run in-memory Garden.
export function openGardenRuntime(dir, passphrase, {
  intervalMs = 10_000,
  migrateMs = 60_000,
  resendAfter = 3,
  pollMs = 200,
  transport = "filedrop",
} = {}) {
  const manifest = loadGardenManifest(dir);
  const garden = new Garden({
    name: manifest.name,
    topology: manifest.topology,
    hub: manifest.hub,
    intervalMs,
    migrateMs,
    resendAfter,
  });

  const names = Object.keys(manifest.plots).sort();
  for (const n of names) {
    const rec = manifest.plots[n];
    const pf = plotFilePath(dir, n);
    const plotPass = resolvePassphrase(passphrase, "plot", n);
    const flower = restore(readFileSync(pf, "utf8").trim(), plotPass);
    garden.addPlot(n, flower, {
      tenant: rec.tenant ?? null,
      task: rec.task ?? null,
      intervalMs,
    });
  }

  for (const e of manifest.edges) {
    if (e.mode === "local") {
      let edge;
      const epPathA = e.endpointA ? join(dir, e.endpointA) : null;
      const epPathB = e.endpointB ? join(dir, e.endpointB) : null;
      if (epPathA && epPathB && existsSync(epPathA) && existsSync(epPathB)) {
        const epA = openEdge(readFileSync(epPathA, "utf8").trim(), resolvePassphrase(passphrase, "plot", e.a));
        const epB = openEdge(readFileSync(epPathB, "utf8").trim(), resolvePassphrase(passphrase, "plot", e.b));
        edge = {
          suite: epA.suite,
          mode: "local",
          a: e.a,
          b: e.b,
          sharedRoot: epA.sharedRoot,
          prekeyA: epA.ownPrekey,
          prekeyB: epB.ownPrekey,
          bundleA: epB.peerBundle,
          bundleB: epA.peerBundle,
          identityA: epB.peerIdentity,
          identityB: epA.peerIdentity,
        };
      } else {
        const raw = readFileSync(join(dir, e.file), "utf8").trim();
        edge = openEdge(raw, resolvePassphrase(passphrase, "edge", e.id));
      }
      let tA, tB;
      if (transport === "memory") {
        [tA, tB] = memoryTransportPair();
      } else {
        const inboxA = join(dir, e.inboxA);
        const inboxB = join(dir, e.inboxB);
        tA = fileDropTransport({ inbox: inboxA, outbox: inboxB, pollMs });
        tB = fileDropTransport({ inbox: inboxB, outbox: inboxA, pollMs });
      }
      garden.connect(edge.a, edge.b, {
        ...edge,
        transportA: tA,
        transportB: tB,
        migrateMs,
        resendAfter,
        onFirstMessage: transport === "memory" ? null : usedMessageLog(usedMessagesPath(dir, e.id)),
      });
    } else {
      const raw = readFileSync(join(dir, e.file), "utf8").trim();
      let extPass;
      try { extPass = resolvePassphrase(passphrase, "plot", e.a); }
      catch { extPass = resolvePassphrase(passphrase, "edge", e.id); }
      const edge = openEdge(raw, extPass);
      const t = fileDropTransport({ inbox: e.inbox, outbox: e.outbox, pollMs });
      garden.connectPeer(edge.plot, {
        peerName: edge.peerName,
        sharedRoot: edge.sharedRoot,
        ownPrekey: edge.ownPrekey,
        peerBundle: edge.peerBundle,
        peerIdentity: edge.peerIdentity,
        transport: t,
        migrateMs,
        resendAfter,
        suite: edge.suite,
        onFirstMessage: usedMessageLog(usedMessagesPath(dir, e.id)),
      });
    }
  }

  return garden;
}

// ---------------------------------------------------------------------------
// self-test
// ---------------------------------------------------------------------------

async function demo() {
  const { mkdtempSync, statSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const ok = (c, m) => { console.log(`  ${c ? "✓" : "✗"} ${m}`); if (!c) process.exitCode = 1; };
  const tries = (fn) => { try { return fn(); } catch { return null; } };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const settle = () => new Promise((r) => setImmediate(r));

  console.log("KEYflower gardens (L6) — self-test\n");

  // 1. Topology edge generation (none, ring, star, mesh)
  console.log("1. Multi-peer topology edge math (none, ring, star, mesh)");
  {
    const names = ["delta", "alpha", "charlie", "bravo"];
    ok(topologyEdges(names, "none").length === 0, "none topology produces 0 edges");
    const ring = topologyEdges(names, "ring");
    ok(ring.length === 4, `ring(4) produces 4 edges (got ${ring.length})`);
    const star = topologyEdges(names, "star", { hub: "charlie" });
    ok(star.length === 3 && star.every(([a, b]) => a === "charlie" || b === "charlie"),
      "star(4, hub=charlie) connects hub to all 3 spokes");
    const mesh = topologyEdges(names, "mesh");
    ok(mesh.length === 6, `mesh(4) produces 6 all-pairs edges (got ${mesh.length})`);
    ok(tries(() => topologyEdges(names, "star", { hub: "ghost" })) === null, "unknown hub is rejected");
    ok(tries(() => validatePlotName("../escape")) === null, "path traversal plot names are rejected");
  }

  // 2. Ring garden: coordinated live ticks + multi-peer L3 migration
  console.log("\n2. Ring garden (3 plots): live ticks + pairwise L3 migration");
  {
    const g = Garden.fromFlowers(
      [
        { name: "alpha", flower: plant({ label: "alpha" }), tenant: "acme" },
        { name: "bravo", flower: plant({ label: "bravo" }), tenant: "beta" },
        { name: "charlie", flower: plant({ label: "charlie" }), tenant: "gamma" },
      ],
      { name: "ring-demo", topology: "ring", intervalMs: 40, migrateMs: 25 },
    );
    const ticks = new Set();
    const migratedLinks = new Set();
    const rejected = [];
    g.on("tick", (e) => ticks.add(e.plot));
    g.on("migrated", (e) => migratedLinks.add(e.link));
    g.on("rejected", (e) => rejected.push(e));

    g.start();
    await sleep(320);
    const st = g.status();
    ok(ticks.size === 3, "all 3 plots ticked on coordinated timers");
    ok(migratedLinks.size === 3, `all 3 ring edges migrated (${migratedLinks.size}/3)`);
    ok(rejected.length === 0, `zero rejected migrants across the ring (got ${rejected.length})`);
    ok(st.plots.every((p) => p.epoch >= 2), "every plot advanced through ticks + migrations");
    ok(tries(() => JSON.stringify(g)) === null, "JSON.stringify(garden) throws (RAM-only)");

    g.stop();
    ok(!g.alive && g.size === 0 && g.linkCount === 0, "stop() tears down links and wipes every plot");
    ok(tries(() => g.epochKey("alpha")) === null, "epochKey() refuses after stop()");
  }

  // 3. Per-tenant / per-task isolation + retiring a single plot cleanly
  console.log("\n3. Per-tenant / per-task isolation and hot plot retirement");
  {
    const g = Garden.fromFlowers(
      [
        { name: "hub", flower: plant({ label: "hub" }), tenant: "core" },
        { name: "task-a", flower: plant({ label: "task-a" }), tenant: "acme", task: "invoice-1" },
        { name: "task-b", flower: plant({ label: "task-b" }), tenant: "globex", task: "audit-2" },
      ],
      { name: "star-iso", topology: "star", hub: "hub", intervalMs: 1_000_000, migrateMs: 1_000_000 },
    );
    const ka = g.epochKey("task-a", "session");
    const kb = g.epochKey("task-b", "session");
    const kh = g.epochKey("hub", "session");
    ok(!ka.equals(kb) && !ka.equals(kh) && !kb.equals(kh), "tenant/task plots derive completely independent epoch keys");

    const ret = g.retirePlot("task-a");
    ok(ret.removedLinks.length === 1 && g.size === 2 && g.linkCount === 1,
      "retiring task-a removes only its link and keeps hub + task-b intact");
    ok(tries(() => g.epochKey("task-a")) === null, "retired plot can no longer derive keys");

    g.stepMigrations();
    await settle();
    const st = g.status();
    const hubToB = st.links.find((l) => l.id === "hub--task-b");
    const totalReceived = hubToB.endpoints.reduce((acc, ep) => acc + ep.received, 0);
    ok(totalReceived >= 1, "remaining hub--task-b migration link continues working after task-a retirement");
    g.stop();
  }

  // 4. Aggregated cryptoperiod wilting alerts + public viewer URL codec
  console.log("\n4. Garden-wide cryptoperiod wilting alerts & public viewer URL");
  {
    const fresh = plant({ label: "fresh-one" });
    const old = plant({ label: "aging-one" });
    old.storage.keys[0].created = Date.now() - 340 * DAY_MS; // ~7% health (wilting)
    const g = Garden.fromFlowers(
      [
        { name: "fresh-one", flower: fresh, tenant: "core" },
        { name: "aging-one", flower: old, tenant: "legacy" },
      ],
      { name: "health-demo", topology: "ring", intervalMs: 1_000_000, migrateMs: 1_000_000 },
    );
    const st = g.status();
    ok(st.alerts.length === 1 && st.alerts[0].plot === "aging-one" && st.alerts[0].state === "wilting",
      "status() surfaces wilting alert for the aging storage key");
    ok(st.viewerUrl.startsWith("setup/garden.html#g="), "status() builds a setup/garden.html#g= public viewer URL");
    const decoded = decodeGardenHash(st.viewerUrl.split("#")[1]);
    ok(decoded.name === "health-demo" && decoded.plots.length === 2 && decoded.edges.length === 1,
      "public viewer URL round-trips garden name, plots, and topology edges");
    const rawHashStr = st.viewerUrl;
    ok(!rawHashStr.includes("rootKey") && !rawHashStr.includes("priv"), "viewer URL contains zero secret fields");
    g.stop();
  }

  // 5. On-disk workspace + 0600 file-drop multi-peer migration + retire --scrub
  console.log("\n5. On-disk garden workspace (0600 files, file-drop spools, retire --scrub)");
  {
    const root = mkdtempSync(join(tmpdir(), "kf-garden-"));
    const pass = "shared garden test passphrase";
    try {
      initGardenDir(root, { name: "disk-garden", topology: "ring" });
      ok((statSync(join(root, "garden.json")).mode & 0o777) === 0o600, "garden.json is mode 0600");
      plantInGarden(root, "node-a", pass, { tenant: "t1" });
      plantInGarden(root, "node-b", pass, { tenant: "t2" });
      plantInGarden(root, "node-c", pass, { tenant: "t3" });
      const wired = wireTopologyInGarden(root, pass);
      ok(wired.created.length === 3, `wireTopologyInGarden created 3 ring edges (got ${wired.created.length})`);
      ok((statSync(join(root, "edges", wired.created[0].id + ".link")).mode & 0o777) === 0o600,
        "sealed edge link file is mode 0600");

      const manifestText = readFileSync(join(root, "garden.json"), "utf8");
      ok(!manifestText.includes("rootKey") && !manifestText.includes("sharedRoot") && !manifestText.includes("priv"),
        "garden.json manifest contains zero secret material");

      const rt = openGardenRuntime(root, pass, { intervalMs: 1_000_000, migrateMs: 30, pollMs: 15, transport: "filedrop" });
      const migs = new Set();
      rt.on("migrated", (e) => migs.add(e.link));
      rt.start();
      await sleep(350);
      rt.stop();
      ok(migs.size === 3, `all 3 file-drop ring links migrated (${migs.size}/3)`);

      const rot = rotatePlotStorageInGarden(root, "node-a", pass);
      ok(rot.current && rot.retired && rot.current !== rot.retired, "rotatePlotStorageInGarden rotates plot storage key");

      const ret = retireInGarden(root, "node-c", pass, { scrub: true });
      ok(ret.scrubbedFlower && !existsSync(join(root, "plots", "node-c.flower")) && ret.removedEdges.length === 2,
        "retireInGarden --scrub wipes plot flower and removes its 2 ring edges");
      const after = inspectGardenDir(root);
      ok(after.plotCount === 2 && after.linkCount === 1, "inspectGardenDir reflects remaining 2 plots and 1 link");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }

  // 6. Only CNSA 2.0 flowers can join a garden
  console.log("\n6. CNSA 2.0 enforcement");
  {
    const g = new Garden({ name: "cnsa-check" });
    if (!(await import("./src/suite.mjs")).cnsaOnly()) {
      ok(tries(() => g.addPlot("old", plant({ suite: 1 }))) === null, "suite v1 flower is refused");
    }
    ok(g.addPlot("new", plant({ suite: 2 })).name === "new", "suite v2 flower joins cleanly");
    g.stop();
  }

  console.log(`\nDone.${process.exitCode ? " (some checks FAILED)" : " all checks passed."}`);
}

if (import.meta.url === `file://${process.argv[1]}`) demo();
