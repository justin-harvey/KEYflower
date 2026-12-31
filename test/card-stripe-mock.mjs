// A local mock of the few Stripe Issuing endpoints the card rail uses
// (Card Rail C2 tests). node:http only, zero-dependency. Dev-only.
//
//   POST /v1/issuing/cardholders          GET|POST /v1/issuing/cardholders/:id
//   POST /v1/issuing/cards                GET|POST /v1/issuing/cards/:id
//
// It behaves like Stripe where the tests depend on it: Bearer test keys only,
// a Stripe-Version header, idempotency (same key + same body = the stored
// answer with `Idempotent-Replayed: true`; same key + another body = 400
// idempotency_error), nested form bodies. Faults can be queued: an error
// status, or "drop" (do the work, then cut the connection before answering,
// i.e. a lost response). `authorize()` applies Stripe's card + cardholder
// spending controls the way Stripe documents them (per_authorization,
// all_time, a daily / weekly-from-Sunday / monthly UTC cardholder interval,
// categories, single-use cancel_after) so a test can see whether a real
// authorization would be approved. It never returns a card number or CVC.
//
// Card Rail C3: `POST /v1/test_helpers/issuing/authorizations` (and
// `createAuthorization()`) behave like Stripe's test helper with real-time
// authorizations on: the card + cardholder controls run first; if they pass,
// a signed `issuing_authorization.request` goes to the webhook set with
// `setWebhook()`, and the reply decides, unless it is late (> timeoutMs) or
// malformed, in which case the "timeout setting" decides (`fallback`:
// "decline", or "approve" to play Autopilot) and `request_history` records
// `webhook_timeout` / `webhook_error`. Then it sends
// `issuing_authorization.created` (and `.updated` for an increment).

import { createServer } from "node:http";
import { formDecode } from "../agent/card-stripe.mjs";
import { stripeSignatureHeader } from "../agent/card-auth.mjs";

const DAY = 86_400;
const intervalStart = (interval, t) => {
  if (interval === "daily") return Math.floor(t / DAY) * DAY;
  if (interval === "weekly") return Math.floor((t - 3 * DAY) / (7 * DAY)) * 7 * DAY + 3 * DAY;
  if (interval === "monthly") { const d = new Date(t * 1000); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 1000; }
  return null;
};
const toLimits = (sc) => (Array.isArray(sc?.spending_limits) ? sc.spending_limits : []).map((l) => ({ amount: Number(l.amount), interval: l.interval }));
const toCats = (sc) => (Array.isArray(sc?.allowed_categories) ? sc.allowed_categories : []);

export async function startMockStripe({ apiVersion = null } = {}) {
  const requests = [];
  const faults = [];
  const idem = new Map();
  const cardholders = new Map();
  const cards = new Map();
  const auths = [];
  let seq = 0;
  let liveAnswer = false;
  let leakSecrets = false;

  const send = (res, status, body, headers = {}) => {
    res.writeHead(status, { "content-type": "application/json", "request-id": `req_mock${++seq}`, ...headers });
    res.end(JSON.stringify(body));
  };
  const err = (res, status, type, message, code) => send(res, status, { error: { type, message, ...(code ? { code } : {}) } });

  function cardJson(c) {
    const h = cardholders.get(c.cardholder);
    return {
      id: c.id, object: "issuing.card", livemode: liveAnswer, type: c.type, currency: c.currency, status: c.status,
      last4: c.last4, exp_month: 12, exp_year: 2030, brand: "Visa",
      cardholder: h ? holderJson(h) : c.cardholder,
      spending_controls: { allowed_categories: c.categories, spending_limits: c.limits },
      lifecycle_controls: c.cancelAfter ? { cancel_after: { payment_count: c.cancelAfter } } : null,
      metadata: c.metadata, financial_account_v2: c.financialAccount ?? null,
      ...(leakSecrets ? { number: "4242424242424242", cvc: "123" } : {}),
    };
  }
  function holderJson(h) {
    return {
      id: h.id, object: "issuing.cardholder", livemode: liveAnswer, name: h.name, type: h.type, status: h.status,
      spending_controls: { allowed_categories: h.categories, spending_limits: h.limits }, metadata: h.metadata,
    };
  }

  function route(method, path, p) {
    let m;
    if (method === "POST" && path === "/v1/issuing/cardholders") {
      if (!p.name || !p.billing?.address) return [400, { error: { type: "invalid_request_error", message: "Missing required param: billing[address]." } }];
      const h = {
        id: `ich_mock${++seq}`, name: p.name, type: p.type ?? "individual", status: p.status ?? "inactive",
        categories: toCats(p.spending_controls), limits: toLimits(p.spending_controls), metadata: p.metadata ?? {},
      };
      cardholders.set(h.id, h);
      return [200, holderJson(h)];
    }
    if ((m = path.match(/^\/v1\/issuing\/cardholders\/([A-Za-z0-9_]+)$/))) {
      const h = cardholders.get(m[1]);
      if (!h) return [404, { error: { type: "invalid_request_error", code: "resource_missing", message: `No such cardholder: '${m[1]}'` } }];
      if (method === "POST") {
        if (p.spending_controls !== undefined) {
          if (p.spending_controls.allowed_categories !== undefined) h.categories = toCats(p.spending_controls);
          if (p.spending_controls.spending_limits !== undefined) h.limits = toLimits(p.spending_controls);
        }
        if (p.status) h.status = p.status;
      }
      return [200, holderJson(h)];
    }
    if (method === "POST" && path === "/v1/issuing/cards") {
      if (!cardholders.has(p.cardholder)) return [400, { error: { type: "invalid_request_error", message: `No such cardholder: '${p.cardholder}'` } }];
      if (p.currency !== "usd" || !p.type) return [400, { error: { type: "invalid_request_error", message: "Missing required param: currency." } }];
      const n = ++seq;
      const c = {
        id: `ic_mock${n}`, cardholder: p.cardholder, type: p.type, currency: p.currency, status: p.status ?? "inactive",
        last4: String(4000 + (n % 1000)).padStart(4, "0"), categories: toCats(p.spending_controls), limits: toLimits(p.spending_controls),
        cancelAfter: p.lifecycle_controls?.cancel_after?.payment_count ? Number(p.lifecycle_controls.cancel_after.payment_count) : null,
        metadata: p.metadata ?? {}, financialAccount: p.financial_account_v2 ?? null, payments: 0,
      };
      cards.set(c.id, c);
      return [200, cardJson(c)];
    }
    if ((m = path.match(/^\/v1\/issuing\/cards\/([A-Za-z0-9_]+)$/))) {
      const c = cards.get(m[1]);
      if (!c) return [404, { error: { type: "invalid_request_error", code: "resource_missing", message: `No such card: '${m[1]}'` } }];
      if (method === "POST" && p.status) c.status = p.status;
      return [200, cardJson(c)];
    }
    return [404, { error: { type: "invalid_request_error", message: `Unrecognized request URL (${method}: ${path})` } }];
  }

  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (d) => chunks.push(d));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const u = new URL(req.url, "http://mock");
      const entry = {
        method: req.method, path: u.pathname, query: u.search.slice(1), body: raw,
        auth: req.headers.authorization ?? null, version: req.headers["stripe-version"] ?? null,
        idempotencyKey: req.headers["idempotency-key"] ?? null, contentType: req.headers["content-type"] ?? null,
      };
      requests.push(entry);
      if (!/^Bearer (sk|rk)_test_/.test(entry.auth ?? "")) return err(res, 401, "invalid_request_error", "Invalid API Key provided");
      if (!entry.version || (apiVersion && entry.version !== apiVersion)) return err(res, 400, "invalid_request_error", "Stripe-Version missing or unexpected");
      const fi = faults.findIndex((f) => (!f.method || f.method === req.method) && (!f.path || f.path.test(u.pathname)));
      const fault = fi >= 0 ? faults.splice(fi, 1)[0] : null;
      if (fault?.kind === "status") return send(res, fault.status, fault.body ?? { error: { type: "api_error", message: "mock fault" } }, fault.headers ?? {});
      let params;
      try { params = formDecode(req.method === "GET" ? entry.query : raw); } catch { return err(res, 400, "invalid_request_error", "bad form body"); }
      let status, body;
      const key = req.method === "POST" ? entry.idempotencyKey : null;
      const prior = key ? idem.get(key) : null;
      if (prior) {
        if (prior.raw !== raw || prior.path !== u.pathname) {
          return err(res, 400, "idempotency_error", "Keys for idempotent requests can only be used with the same parameters they were first used with.");
        }
        if (fault?.kind === "drop") { req.socket.destroy(); return; }
        return send(res, prior.status, prior.body, { "idempotent-replayed": "true" });
      }
      if (req.method === "POST" && u.pathname === "/v1/test_helpers/issuing/authorizations") {
        if (!cards.has(params.card)) return err(res, 400, "invalid_request_error", `No such card: '${params.card}'`);
        createAuthorization({ card: params.card, amount: params.amount, merchant_data: params.merchant_data ?? {} }).then((a) => {
          const { _reply, ...out } = a;
          if (key) idem.set(key, { raw, path: u.pathname, status: 200, body: out });
          send(res, 200, out);
        }, (e) => err(res, 500, "api_error", e.message));
        return;
      }
      [status, body] = route(req.method, u.pathname, params);
      if (key) idem.set(key, { raw, path: u.pathname, status, body });
      if (fault?.kind === "drop") { req.socket.destroy(); return; }
      send(res, status, body);
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();

  // Would Stripe's controls let an authorization of `amount` cents on this
  // card at unix time `at` through? Applies the card's and the cardholder's
  // controls (Stripe runs these before the real-time webhook). Returns a
  // decline reason, or null.
  function controlsCheck(cardId, amount, { at, category }) {
    const c = cards.get(cardId);
    if (!c) return "card_missing";
    const h = cardholders.get(c.cardholder);
    if (c.status !== "active") return c.status === "canceled" ? "card_canceled" : "card_inactive";
    if (!h || h.status !== "active") return "cardholder_inactive";
    if (c.categories.length && !c.categories.includes(category)) return "spending_controls";
    if (h.categories.length && !h.categories.includes(category)) return "spending_controls";
    const approvedOn = (pred) => auths.filter((a) => a.approved && pred(a)).reduce((s, a) => s + a.amount, 0);
    for (const l of c.limits) {
      if (l.interval === "per_authorization" && amount > l.amount) return "spending_controls";
      if (l.interval === "all_time" && approvedOn((a) => a.cardId === cardId) + amount > l.amount) return "spending_controls";
    }
    for (const l of h.limits) {
      const s = intervalStart(l.interval, at);
      if (s === null) continue;
      const holderCards = new Set([...cards.values()].filter((x) => x.cardholder === h.id).map((x) => x.id));
      if (approvedOn((a) => holderCards.has(a.cardId) && intervalStart(l.interval, a.at) === s) + amount > l.amount) return "cardholder_spending_controls";
    }
    return null;
  }
  function commit(cardId, amount, at) {
    const c = cards.get(cardId);
    auths.push({ cardId, amount, at, approved: true });
    c.payments++;
    if (c.cancelAfter && c.payments >= c.cancelAfter) c.status = "canceled";
  }
  // The C2 shortcut: controls only, no webhook.
  function authorize(cardId, amount, { at, category }) {
    const reason = controlsCheck(cardId, amount, { at, category });
    if (reason) { auths.push({ cardId, amount, at, approved: false, reason }); return { approved: false, reason }; }
    commit(cardId, amount, at);
    return { approved: true };
  }

  // ----------------------------------------------------------- C3: real-time authorizations
  let hook = null;
  const authorizations = new Map();
  const deliveries = [];
  function setWebhook(opts) {
    hook = opts ? { timeoutMs: 2000, fallback: "decline", now: Date.now, ...opts } : null;
  }
  // Signs and POSTs one event. Returns { status, headers, json, ms, timedOut, error }.
  async function deliver(type, object, { tamper = null } = {}) {
    if (!hook) return null;
    const event = {
      id: `evt_mock${++seq}`, object: "event", type, livemode: liveAnswer, api_version: apiVersion ?? "2026-12-16.endive",
      created: Math.floor(hook.now() / 1000), data: { object: structuredClone(object) },
    };
    let body = JSON.stringify(event);
    const sig = stripeSignatureHeader(hook.secret, body, Math.floor(hook.now() / 1000));
    if (tamper === "body") body = body.replace('"livemode":false', '"livemode":false ');
    const t0 = Date.now();
    const out = { event, status: null, headers: {}, json: null, ms: 0, timedOut: false, error: null };
    try {
      const res = await fetch(hook.url, {
        method: "POST", body, signal: AbortSignal.timeout(hook.timeoutMs),
        headers: { "content-type": "application/json", "stripe-signature": tamper === "signature" ? sig.replace(/v1=./, "v1=0") : sig },
      });
      out.status = res.status;
      out.headers = Object.fromEntries(res.headers);
      const text = await res.text();
      try { out.json = JSON.parse(text); } catch { out.json = null; }
    } catch (e) {
      out.timedOut = e?.name === "TimeoutError" || e?.name === "AbortError";
      out.error = e?.message ?? String(e);
    }
    out.ms = Date.now() - t0;
    deliveries.push(out);
    return out;
  }
  // Stripe's reading of the real-time reply.
  function readReply(r) {
    if (!r) return { reason: "webhook_error", approved: null };
    if (r.timedOut) return { reason: "webhook_timeout", approved: null };
    if (r.status !== 200 || !r.headers["stripe-version"] || typeof r.json?.approved !== "boolean") return { reason: "webhook_error", approved: null };
    if (r.json.amount !== undefined) return { reason: "webhook_error", approved: null }; // amount only if controllable
    return { reason: r.json.approved ? "webhook_approved" : "webhook_declined", approved: r.json.approved };
  }
  function authJson(a) {
    const c = cards.get(a.card);
    return {
      id: a.id, object: "issuing.authorization", livemode: liveAnswer, amount: a.amount, approved: a.approved, status: a.status,
      currency: "usd", merchant_amount: a.amount, merchant_currency: "usd", created: a.created,
      card: c ? cardJson(c) : a.card, cardholder: c?.cardholder ?? null,
      merchant_data: { ...a.merchant }, pending_request: a.pending ? { ...a.pending } : null,
      request_history: a.history.map((h) => ({ ...h })), metadata: {},
    };
  }
  async function decide(a, amount, at) {
    const blocked = controlsCheck(a.card, amount, { at, category: a.merchant.category });
    if (blocked) return { approved: false, reason: blocked === "cardholder_spending_controls" ? "spending_controls" : blocked };
    if (!hook) return { approved: false, reason: "webhook_error" };
    a.pending = { amount, currency: "usd", merchant_amount: amount, merchant_currency: "usd", is_amount_controllable: false };
    const r = await deliver("issuing_authorization.request", authJson(a), { tamper: hook.tamper ?? null });
    a.pending = null;
    const got = readReply(r);
    if (got.approved === null) return { approved: hook.fallback === "approve", reason: got.reason, reply: r };
    return { approved: got.approved, reason: got.reason, reply: r };
  }
  // Like POST /v1/test_helpers/issuing/authorizations.
  async function createAuthorization({ card, amount, merchant_data = {}, at = Math.floor(Date.now() / 1000) }) {
    const amt = Number(amount);
    const a = {
      id: `iauth_mock${++seq}`, card, amount: 0, approved: false, status: "pending", created: at, pending: null, history: [],
      merchant: { name: "ACME CLOUD", category: "computer_software_stores", category_code: "5734", city: "Portland", country: "US", network_id: "1234567890", ...merchant_data },
    };
    authorizations.set(a.id, a);
    const d = await decide(a, amt, at);
    a.history.push({ amount: amt, approved: d.approved, created: at, currency: "usd", merchant_amount: amt, merchant_currency: "usd", reason: d.reason, reason_message: null });
    if (d.approved) { commit(card, amt, at); a.amount = amt; a.approved = true; } else { a.status = "closed"; }
    await deliver("issuing_authorization.created", authJson(a));
    return { ...authJson(a), _reply: d.reply ?? null };
  }
  // Like POST /v1/test_helpers/issuing/authorizations/:id/increment.
  async function incrementAuthorization(id, increment, { at = Math.floor(Date.now() / 1000) } = {}) {
    const a = authorizations.get(id);
    if (!a || !a.approved) throw new Error(`no approved authorization ${id}`);
    const amt = Number(increment);
    a.pending = { amount: amt, currency: "usd", merchant_amount: amt, merchant_currency: "usd", is_amount_controllable: false };
    const r = hook ? await deliver("issuing_authorization.request", authJson(a)) : null;
    a.pending = null;
    const got = readReply(r);
    const approved = got.approved === null ? hook?.fallback === "approve" : got.approved;
    a.history.push({ amount: a.amount + amt, approved, created: at, currency: "usd", merchant_amount: a.amount + amt, merchant_currency: "usd", reason: got.reason, reason_message: null });
    if (approved) { a.amount += amt; auths.push({ cardId: a.card, amount: amt, at, approved: true }); }
    await deliver("issuing_authorization.updated", authJson(a));
    return { ...authJson(a), _reply: r };
  }

  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    cardholders,
    cards,
    auths,
    fault: (f) => faults.push(f),
    setLiveAnswer: (v) => { liveAnswer = v; },
    setLeakSecrets: (v) => { leakSecrets = v; },
    authorize,
    controlsCheck,
    setWebhook,
    deliver,
    deliveries,
    authorizations,
    createAuthorization,
    incrementAuthorization,
    reset: () => { requests.length = 0; },
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }),
  };
}
