// card-policy-builder.mjs: the setup portal's Card policy builder.
//
// Turns a small form into the card policy that `kf wallet card policy` checks
// and `kf wallet card issue --policy` enforces (schema: agent/card.mjs,
// normalizeCardPolicy). The merchant categories are picked from the card
// company's own list (card-categories.mjs, a byte-identical copy of
// agent/card-categories.mjs), so a policy can't name a category that fails
// later without an explanation. Client-side only: no network, no keys, no
// crypto. The pure `buildCardPolicy()` is also imported by
// test/setup-build.mjs, which feeds its output to the real policy check.

import { STRIPE_CATEGORIES, categoryInfo, isStripeCategory, searchCategories } from "./card-categories.mjs";

export const CARD_POLICY_KIND = "keyflower/agent-card-policy/v1";
export const WINDOWS = Object.freeze(["daily", "weekly", "monthly"]);
const FPR_RE = /^[0-9a-f]{32}$/;
const MAX_PER_PURCHASE_CENTS = 1_000_000;   // the card company's cap on one charge: $10,000.00
const MAX_WINDOW_CENTS = 100_000_000;        // $1,000,000.00
const MAX_WAIT_MINUTES = 7 * 24 * 60;
const MAX_CATEGORIES = 64;
const MAX_MERCHANTS = 256;
const NAME_RE = /^[\x20-\x7e]{1,100}$/;
const NETWORK_ID_RE = /^[A-Za-z0-9]{1,32}$/;

// Quick picks: a starting point an owner can change, never a hidden default.
export const QUICK_PICKS = Object.freeze({
  "Software and cloud": ["computer_software_stores", "computer_network_services", "digital_goods_applications"],
  "Developer services": ["computer_programming", "computer_network_services"],
  "Advertising": ["advertising_services"],
});

/** "e4fe 68ec ..." -> the spaced form normalizeCardPolicy prints, or null. */
export function normalizeFingerprint(fp) {
  const compact = String(fp ?? "").replace(/\s+/g, "").toLowerCase();
  return FPR_RE.test(compact) ? compact.match(/.{4}/g).join(" ") : null;
}

/** "19.99", "$1,200", "20" -> cents (integer) or null. */
export function dollarsToCents(text) {
  const s = String(text ?? "").trim().replace(/^\$/, "").replace(/,/g, "");
  if (!/^\d{1,9}(\.\d{1,2})?$/.test(s)) return null;
  const [whole, frac = ""] = s.split(".");
  return Number(whole) * 100 + Number(frac.padEnd(2, "0"));
}

const dollars = (cents) => `$${(cents / 100).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

/** "Acme Cloud" or "Acme Cloud | 1234567890", one per line. */
export function parseMerchants(text) {
  return String(text ?? "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean).map((line) => {
    const [name, id] = line.split("|").map((x) => x.trim());
    return id ? { name: name.replace(/\s+/g, " "), networkId: id } : { name: name.replace(/\s+/g, " ") };
  });
}

/** End of the chosen day (UTC) as unix seconds; "2027-03-31" -> 1806537599. */
export function endOfDayUtc(dateText) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateText ?? ""));
  if (!m) return null;
  const t = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59);
  return Number.isFinite(t) ? Math.floor(t / 1000) : null;
}

/**
 * Build a card policy from the form.
 * @param {object} f owner, agent (fingerprints), perTx, perWindow (dollars as
 *   typed), window, endsOn ("YYYY-MM-DD"), waitMinutes, merchants (text, one
 *   per line), categories (array of names), now (ms, for the "already ended"
 *   check).
 * @returns {{ doc: object, errors: string[], warnings: string[] }}
 */
export function buildCardPolicy(f = {}) {
  const errors = [];
  const warnings = [];
  const owner = normalizeFingerprint(f.owner);
  const agent = normalizeFingerprint(f.agent);
  if (!owner) errors.push("Owner: the fingerprint must be 32 hex characters (spaces are fine), as kf info prints it for your own identity.");
  if (!agent) errors.push("Agent: the fingerprint must be 32 hex characters (spaces are fine), as kf info prints it on the agent desk.");
  if (owner && agent && owner === agent) errors.push("Owner and agent must be two different identities, so the agent can never approve its own spending.");

  const perTx = dollarsToCents(f.perTx);
  const perWindow = dollarsToCents(f.perWindow);
  if (perTx === null || perTx === 0) errors.push("Per purchase: enter an amount in dollars above zero, like 50 or 19.99.");
  else if (perTx > MAX_PER_PURCHASE_CENTS) errors.push(`Per purchase: the card company caps one charge at ${dollars(MAX_PER_PURCHASE_CENTS)}.`);
  if (perWindow === null || perWindow === 0) errors.push("Per period: enter an amount in dollars above zero, like 200.");
  else if (perWindow > MAX_WINDOW_CENTS) errors.push(`Per period: the most a policy can allow is ${dollars(MAX_WINDOW_CENTS)}.`);
  if (perTx && perWindow && perTx > perWindow) errors.push(`Per purchase (${dollars(perTx)}) can't be more than the period total (${dollars(perWindow)}).`);

  const window = WINDOWS.includes(f.window) ? f.window : null;
  if (!window) errors.push("Period: choose daily, weekly or monthly.");

  const expiresAt = endOfDayUtc(f.endsOn);
  if (expiresAt === null) errors.push("Ends on: choose the last day this policy is valid.");
  else if (Number.isFinite(f.now) && expiresAt * 1000 <= f.now) errors.push("Ends on: that day has already passed, so every purchase would be refused.");

  const wait = f.waitMinutes === undefined || f.waitMinutes === "" ? 60 : Number(f.waitMinutes);
  if (!Number.isInteger(wait) || wait < 1 || wait > MAX_WAIT_MINUTES) errors.push(`Longest wait: 1 to ${MAX_WAIT_MINUTES} minutes (7 days).`);

  const merchants = parseMerchants(f.merchants);
  const seen = new Set();
  merchants.forEach((m, i) => {
    if (!NAME_RE.test(m.name)) errors.push(`Shop ${i + 1}: the name must be 1 to 100 plain characters.`);
    if (m.networkId !== undefined && !NETWORK_ID_RE.test(m.networkId)) errors.push(`Shop ${i + 1}: after the | comes the network id, 1 to 32 letters or digits.`);
    const key = m.networkId ? `id:${m.networkId}` : `name:${m.name.toUpperCase().replace(/[^A-Z0-9]/g, "")}`;
    if (seen.has(key)) errors.push(`Shop ${i + 1} (${m.name}) is listed twice.`);
    seen.add(key);
  });
  if (merchants.length > MAX_MERCHANTS) errors.push(`Shops: at most ${MAX_MERCHANTS}.`);
  if (merchants.length === 0) warnings.push("No shops listed: every purchase will wait for your approval. List the shops the agent may pay without asking.");

  const cats = [...new Set((f.categories ?? []).filter(isStripeCategory))];
  if (cats.length === 0) errors.push("Categories: choose at least one kind of shop below. A charge from any other kind is always refused.");
  if (cats.length > MAX_CATEGORIES) errors.push(`Categories: at most ${MAX_CATEGORIES}.`);

  const doc = {
    kind: CARD_POLICY_KIND,
    owner: owner ?? "",
    agent: agent ?? "",
    expiresAt: expiresAt ?? 0,
    maxIntentTtlSeconds: (Number.isInteger(wait) ? wait : 60) * 60,
    perTx: perTx ?? 0,
    perWindow: perWindow ?? 0,
    window: window ?? "daily",
    categories: cats,
    merchants,
  };
  return { doc, errors, warnings };
}

export { STRIPE_CATEGORIES, categoryInfo, searchCategories };

// ---------------------------------------------------------------------------
// Browser wiring (skipped under Node)
// ---------------------------------------------------------------------------

if (typeof document !== "undefined") {
  const root = document.getElementById("card-policy-builder");
  if (root) wire(root);
}

function wire(root) {
  const $ = (sel) => root.querySelector(sel);
  const chosen = new Set();
  const search = $('[name="categorySearch"]');
  const results = $("[data-cat-results]");
  const picked = $("[data-cat-chosen]");
  const count = $("[data-cat-count]");
  const out = $("#card-policy-out pre");
  const notes = $("[data-policy-notes]");
  const dl = $("[data-policy-download]");
  const ends = $('[name="endsOn"]');
  if (!ends.value) {
    const d = new Date(Date.now() + 30 * 86_400_000);
    ends.value = d.toISOString().slice(0, 10);
  }

  const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids); return n; };

  function renderResults() {
    const q = search.value.trim();
    const hits = searchCategories(q, { limit: 40 });
    const total = q ? searchCategories(q).length : STRIPE_CATEGORIES.length;
    results.replaceChildren(...hits.map((c) => {
      const box = el("input", { type: "checkbox", value: c.name, checked: chosen.has(c.name) });
      return el("li", {}, el("label", { className: "check" }, box, el("span", {}, c.label, " ", el("small", {}, `${c.name}, MCC ${c.mcc}`))));
    }));
    count.textContent = q
      ? (total === 0 ? `No kind of shop matches "${q}". Try a shorter word, or the 4-digit code.` : `${total} match${total === 1 ? "" : "es"}${total > hits.length ? `, showing the first ${hits.length}` : ""}.`)
      : `Showing ${hits.length} of ${STRIPE_CATEGORIES.length}. Type to search.`;
  }
  function renderChosen() {
    picked.replaceChildren(...[...chosen].map((name) => {
      const c = categoryInfo(name);
      return el("li", {}, el("span", {}, c.label, " ", el("small", {}, c.name)),
        el("button", { type: "button", className: "setup-btn quiet", textContent: "Remove", ariaLabel: `Remove ${c.label}` }, ));
    }));
    picked.querySelectorAll("li").forEach((li, i) => { li.dataset.name = [...chosen][i]; });
    if (chosen.size === 0) picked.replaceChildren(el("li", { className: "empty" }, "None yet."));
  }
  function form() {
    const v = (n) => root.querySelector(`[name="${n}"]`)?.value ?? "";
    return {
      owner: v("owner"), agent: v("agent"), perTx: v("perTx"), perWindow: v("perWindow"), window: v("window"),
      endsOn: v("endsOn"), waitMinutes: v("waitMinutes"), merchants: v("merchants"), categories: [...chosen], now: Date.now(),
    };
  }
  function update() {
    const { doc, errors, warnings } = buildCardPolicy(form());
    out.textContent = JSON.stringify(doc, null, 2);
    notes.replaceChildren(
      ...errors.map((e) => el("li", { className: "bad", textContent: e })),
      ...warnings.map((w) => el("li", { className: "warn", textContent: w })),
    );
    root.dataset.valid = String(errors.length === 0);
    dl.disabled = errors.length !== 0;
  }

  root.addEventListener("input", (e) => {
    if (e.target === search) renderResults();
    update();
  });
  root.addEventListener("change", (e) => {
    const t = e.target;
    if (t instanceof HTMLInputElement && t.type === "checkbox" && results.contains(t)) {
      if (t.checked) chosen.add(t.value); else chosen.delete(t.value);
      renderChosen();
    }
    update();
  });
  root.addEventListener("click", (e) => {
    const t = e.target;
    if (!(t instanceof Element)) return;
    const pick = t.closest("[data-quick-pick]");
    if (pick) {
      e.preventDefault();
      for (const name of QUICK_PICKS[pick.dataset.quickPick] ?? []) chosen.add(name);
      renderChosen(); renderResults(); update();
    }
    const rm = t.closest("[data-cat-chosen] button");
    if (rm) {
      e.preventDefault();
      chosen.delete(rm.closest("li").dataset.name);
      renderChosen(); renderResults(); update();
    }
  });
  search.addEventListener("keydown", (e) => { if (e.key === "Enter") e.preventDefault(); });
  dl.addEventListener("click", () => {
    const blob = new Blob([out.textContent + "\n"], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "card-policy.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  $("[data-quick-picks]").replaceChildren(...Object.keys(QUICK_PICKS).map((k) =>
    el("button", { type: "button", className: "setup-btn quiet", textContent: `+ ${k}` }, )));
  $("[data-quick-picks]").querySelectorAll("button").forEach((b, i) => { b.dataset.quickPick = Object.keys(QUICK_PICKS)[i]; });
  renderResults(); renderChosen(); update();
}
