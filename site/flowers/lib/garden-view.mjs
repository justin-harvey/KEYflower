// Shared L6 multi-flower garden topology & public view-descriptor helpers.
//
// Zero DOM, zero PIXI, zero node:crypto dependencies so the exact same topology
// math and public viewer-link codec run in both Node (garden.mjs / cli.mjs /
// tests) and the browser (site/setup/garden.html).
//
// Security note: descriptors encoded here contain strictly PUBLIC visual and
// structural metadata (plot names, tenant/task labels, public 16-byte view()
// tags, epoch numbers, non-secret storage-key health ratios, and edge pairs).
// No root keys, identity private keys, storage keys, or shared secrets ever
// enter this module or any viewer URL.

import { phenotypeFromTag, clampHealth, wiltingMetrics, buildRenderUrls } from "./phenotype.mjs";

export const TOPOLOGIES = Object.freeze(["none", "ring", "star", "mesh"]);

const PLOT_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

export function validatePlotName(name) {
  if (typeof name !== "string" || !PLOT_NAME_RE.test(name) || name.includes("..")) {
    throw new Error(`invalid plot name "${name}" (use 1-64 chars: letters, digits, ., _, -; no "..")`);
  }
  return name;
}

export function edgeKey(a, b) {
  const [x, y] = a <= b ? [a, b] : [b, a];
  return `${x}--${y}`;
}

// Compute canonical unique undirected edge pairs [a, b] for a set of plot names
// under the requested migration topology ("none", "ring", "star", "mesh").
export function topologyEdges(plotNames, topology = "ring", { hub = null } = {}) {
  if (!TOPOLOGIES.includes(topology)) {
    throw new Error(`unknown garden topology "${topology}" (expected one of: ${TOPOLOGIES.join(", ")})`);
  }
  const names = [...new Set(plotNames.map((n) => validatePlotName(n)))].sort();
  if (names.length < 2 || topology === "none") return [];

  const edges = [];
  const seen = new Set();
  const add = (a, b) => {
    if (a === b) return;
    const [x, y] = a < b ? [a, b] : [b, a];
    const k = `${x}--${y}`;
    if (!seen.has(k)) {
      seen.add(k);
      edges.push([x, y]);
    }
  };

  if (topology === "ring") {
    for (let i = 0; i < names.length; i++) {
      add(names[i], names[(i + 1) % names.length]);
    }
  } else if (topology === "star") {
    const center = hub ?? names[0];
    if (!names.includes(center)) {
      throw new Error(`star topology hub "${center}" is not in garden plots (${names.join(", ")})`);
    }
    for (const n of names) {
      if (n !== center) add(center, n);
    }
  } else if (topology === "mesh") {
    for (let i = 0; i < names.length; i++) {
      for (let j = i + 1; j < names.length; j++) {
        add(names[i], names[j]);
      }
    }
  }

  edges.sort(([a1, b1], [a2, b2]) => (a1 === a2 ? (b1 < b2 ? -1 : b1 > b2 ? 1 : 0) : (a1 < a2 ? -1 : 1)));
  return edges;
}

// Normalize a public garden descriptor (used by both CLI output and the
// browser garden viewer). Enriches each plot with deterministic L5 phenotype
// species/labels, wilting state, and individual bundle URLs.
export function normalizeGardenView(raw = {}) {
  const name = typeof raw.name === "string" && raw.name.trim() ? raw.name.trim().slice(0, 64) : "garden";
  const topology = TOPOLOGIES.includes(raw.topology) ? raw.topology : "none";
  const hub = typeof raw.hub === "string" && raw.hub.trim() ? raw.hub.trim() : null;
  const rawPlots = Array.isArray(raw.plots) ? raw.plots : [];

  const plots = [];
  const seenNames = new Set();
  for (const p of rawPlots) {
    if (!p || typeof p !== "object") continue;
    let pName;
    try { pName = validatePlotName(String(p.name ?? "").trim()); } catch { continue; }
    if (seenNames.has(pName)) continue;
    seenNames.add(pName);

    const view = typeof p.view === "string" ? p.view.trim() : "";
    const epoch = Number.isFinite(Number(p.epoch)) && Number(p.epoch) >= 0 ? Math.floor(Number(p.epoch)) : 0;
    const health = clampHealth(p.health);
    const wilt = wiltingMetrics(health);
    const pheno = phenotypeFromTag(view || pName);
    const urls = buildRenderUrls({ view: view || pName, health: wilt.health, epoch });

    plots.push({
      name: pName,
      label: typeof p.label === "string" && p.label.trim() ? p.label.trim().slice(0, 64) : pName,
      tenant: p.tenant ? String(p.tenant).trim().slice(0, 64) : null,
      task: p.task ? String(p.task).trim().slice(0, 64) : null,
      identity: typeof p.identity === "string" ? p.identity.trim() : null,
      epoch,
      view,
      species: pheno.species,
      labels: pheno.labels,
      health: wilt.health,
      healthState: wilt.state,
      bound: p.bound ? String(p.bound).trim() : null,
      urls,
    });
  }

  const rawEdges = Array.isArray(raw.edges) ? raw.edges : [];
  const edges = [];
  const seenEdges = new Set();
  for (const e of rawEdges) {
    let a = null, b = null, mode = "local";
    if (Array.isArray(e) && e.length >= 2) {
      a = String(e[0]); b = String(e[1]);
    } else if (e && typeof e === "object" && e.a && e.b) {
      a = String(e.a); b = String(e.b);
      if (e.mode === "external") mode = "external";
    }
    if (!a || !b || a === b) continue;
    if (!seenNames.has(a) && !seenNames.has(b)) continue;
    if (mode === "local" && (!seenNames.has(a) || !seenNames.has(b))) continue;
    const k = edgeKey(a, b);
    if (seenEdges.has(k)) continue;
    seenEdges.add(k);
    const [x, y] = a < b ? [a, b] : [b, a];
    edges.push({ id: k, a: x, b: y, mode });
  }

  return {
    name,
    topology,
    hub: hub && seenNames.has(hub) ? hub : null,
    plots,
    edges,
  };
}

// Compact UTF-8 <-> base64url helpers that work identically in Node and browsers.
function utf8ToBase64Url(str) {
  const bytes = new TextEncoder().encode(str);
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToUtf8(b64u) {
  const s = String(b64u).replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
  if (typeof Buffer !== "undefined") {
    return Buffer.from(s + pad, "base64").toString("utf8");
  }
  const bin = atob(s + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

// Encode strictly PUBLIC garden view metadata into a compact URL hash token.
export function encodeGardenHash(descriptor) {
  const norm = normalizeGardenView(descriptor);
  const compact = {
    v: 1,
    n: norm.name,
    t: norm.topology,
    ...(norm.hub ? { h: norm.hub } : {}),
    p: norm.plots.map((pl) => ({
      n: pl.name,
      ...(pl.label !== pl.name ? { l: pl.label } : {}),
      ...(pl.tenant ? { tn: pl.tenant } : {}),
      ...(pl.task ? { tk: pl.task } : {}),
      e: pl.epoch,
      v: pl.view,
      h: Number(pl.health.toFixed(3)),
      ...(pl.bound ? { b: pl.bound } : {}),
    })),
    x: norm.edges.map((ed) => (ed.mode === "external" ? [ed.a, ed.b, "ext"] : [ed.a, ed.b])),
  };
  return utf8ToBase64Url(JSON.stringify(compact));
}

export function decodeGardenHash(tokenOrHash) {
  let token = String(tokenOrHash ?? "").trim();
  if (!token) return null;
  if (token.startsWith("#")) token = token.slice(1);
  if (token.includes("=")) {
    const params = new URLSearchParams(token);
    token = params.get("g") || "";
  }
  if (!token) return null;
  const obj = JSON.parse(base64UrlToUtf8(token));
  if (!obj || typeof obj !== "object" || obj.v !== 1 || !Array.isArray(obj.p)) {
    throw new Error("invalid garden view payload");
  }
  return normalizeGardenView({
    name: obj.n,
    topology: obj.t,
    hub: obj.h ?? null,
    plots: obj.p.map((pl) => ({
      name: pl.n,
      label: pl.l ?? pl.n,
      tenant: pl.tn ?? null,
      task: pl.tk ?? null,
      epoch: pl.e ?? 0,
      view: pl.v ?? "",
      health: pl.h ?? 1,
      bound: pl.b ?? null,
    })),
    edges: (obj.x ?? []).map((ed) => ({
      a: ed[0],
      b: ed[1],
      mode: ed[2] === "ext" ? "external" : "local",
    })),
  });
}

export function buildGardenViewerUrl(descriptor) {
  return `setup/garden.html#g=${encodeGardenHash(descriptor)}`;
}
