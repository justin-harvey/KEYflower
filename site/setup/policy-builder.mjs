// policy-builder.mjs: the setup portal's Tool policy builder.
//
// Turns a small form into the policy.json that `kf mcp serve --policy` and
// `kf mcp connect --policy` enforce (schema: tunnel/mcp-policy.mjs, reference:
// wiki/pages/tool-policy.md). Client-side only: no network, no keys, no
// crypto. The pure `buildPolicy()` is also imported by test/setup-build.mjs,
// which feeds its output to the real policy loader.
//
// When `methods` is left empty, the builder adds exactly what
// `kf garden policy grant` adds (cli.mjs, "garden policy grant"): the MCP
// handshake, plus the list/call, list/read or list/get methods for each of
// tools, resources and prompts that has at least one pattern.

export const HANDSHAKE_METHODS = Object.freeze(["initialize", "notifications/initialized", "ping"]);
const FPR_RE = /^[0-9a-f]{32}$/;

/** "a, b ,,c" -> ["a", "b", "c"]; empty -> null (field left out). */
export function parseList(text) {
  if (Array.isArray(text)) return text.length ? text : null;
  const items = String(text ?? "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  return items.length ? items : null;
}

export function normalizeFingerprint(fp) {
  const compact = String(fp ?? "").replace(/\s+/g, "").toLowerCase();
  return FPR_RE.test(compact) ? compact : null;
}

/** Default methods, mirroring `kf garden policy grant` when --methods is absent. */
export function defaultMethods({ tools, resources, prompts }) {
  const auto = new Set(HANDSHAKE_METHODS);
  if (tools && tools.length) { auto.add("tools/list"); auto.add("tools/call"); }
  if (resources && resources.length) { auto.add("resources/list"); auto.add("resources/read"); }
  if (prompts && prompts.length) { auto.add("prompts/list"); auto.add("prompts/get"); }
  return [...auto];
}

/**
 * Build a policy document from form rows.
 * @param {Array<object>} peers rows with fingerprint, label and the list fields
 *   (strings or arrays): methods, denyMethods, tools, denyTools, resources,
 *   denyResources, prompts, denyPrompts; plus allowBatch (boolean).
 * @returns {{ doc: object, errors: string[] }}
 */
export function buildPolicy(peers) {
  const errors = [];
  const out = {};
  (peers || []).forEach((row, i) => {
    const n = i + 1;
    const fp = normalizeFingerprint(row.fingerprint);
    if (!fp) { errors.push(`Peer ${n}: the fingerprint must be 32 hex characters (spaces are fine), as kf info or kf id list prints it.`); return; }
    if (out[fp]) { errors.push(`Peer ${n}: this fingerprint is already listed above.`); return; }
    const lists = {};
    for (const k of ["methods", "denyMethods", "tools", "denyTools", "resources", "denyResources", "prompts", "denyPrompts"]) {
      lists[k] = parseList(row[k]);
    }
    const methods = lists.methods || defaultMethods(lists);
    const rule = {
      ...(row.label && String(row.label).trim() ? { label: String(row.label).trim() } : {}),
      methods,
      ...(lists.denyMethods ? { denyMethods: lists.denyMethods } : {}),
      ...(lists.tools ? { tools: lists.tools } : {}),
      ...(lists.denyTools ? { denyTools: lists.denyTools } : {}),
      ...(lists.resources ? { resources: lists.resources } : {}),
      ...(lists.denyResources ? { denyResources: lists.denyResources } : {}),
      ...(lists.prompts ? { prompts: lists.prompts } : {}),
      ...(lists.denyPrompts ? { denyPrompts: lists.denyPrompts } : {}),
      ...(row.allowBatch ? { allowBatch: true } : {}),
    };
    if (!lists.tools && !lists.resources && !lists.prompts && !lists.methods) {
      errors.push(`Peer ${n}: no tools, resources or prompts listed, so this peer can only connect and ping.`);
    }
    out[fp] = rule;
  });
  return { doc: { v: 1, default: "deny", peers: out }, errors };
}

/** Errors that make the file unusable (warnings start with "Peer N: no tools"). */
export const isBlocking = (msg) => !/no tools, resources or prompts listed/.test(msg);

// ---------------------------------------------------------------------------
// Browser wiring (skipped under Node)
// ---------------------------------------------------------------------------

if (typeof document !== "undefined") {
  const root = document.getElementById("policy-builder");
  if (root) wire(root);
}

function wire(root) {
  const list = root.querySelector("[data-peers]");
  const tpl = root.querySelector("#policy-peer-template");
  const out = root.querySelector("#policy-out pre");
  const notes = root.querySelector("[data-policy-notes]");
  const dl = root.querySelector("[data-policy-download]");

  function addPeer(focus = true) {
    const node = tpl.content.firstElementChild.cloneNode(true);
    list.appendChild(node);
    renumber();
    if (focus) node.querySelector('[name="fingerprint"]').focus();
    update();
  }
  function renumber() {
    list.querySelectorAll("[data-peer]").forEach((el, i) => {
      el.querySelector("[data-peer-n]").textContent = String(i + 1);
      el.querySelector("[data-remove]").hidden = list.children.length < 2;
    });
  }
  function rows() {
    return [...list.querySelectorAll("[data-peer]")].map((el) => {
      const row = {};
      el.querySelectorAll("input[name]").forEach((inp) => { row[inp.name] = inp.type === "checkbox" ? inp.checked : inp.value; });
      return row;
    });
  }
  function update() {
    const { doc, errors } = buildPolicy(rows());
    out.textContent = JSON.stringify(doc, null, 2);
    notes.replaceChildren(...errors.map((e) => {
      const li = document.createElement("li");
      li.textContent = e;
      li.className = isBlocking(e) ? "bad" : "warn";
      return li;
    }));
    root.dataset.valid = String(!errors.some(isBlocking) && Object.keys(doc.peers).length > 0);
    dl.disabled = root.dataset.valid !== "true";
  }

  root.addEventListener("input", update);
  root.addEventListener("change", update);
  root.addEventListener("click", (e) => {
    const t = e.target;
    if (!(t instanceof Element)) return;
    if (t.closest("[data-add-peer]")) { e.preventDefault(); addPeer(); }
    const rm = t.closest("[data-remove]");
    if (rm) { e.preventDefault(); rm.closest("[data-peer]").remove(); renumber(); update(); }
  });
  dl.addEventListener("click", () => {
    const blob = new Blob([out.textContent + "\n"], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "policy.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  addPeer(false);
}
