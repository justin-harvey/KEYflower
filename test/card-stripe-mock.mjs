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

import { createServer } from "node:http";
import { formDecode } from "../agent/card-stripe.mjs";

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
      [status, body] = route(req.method, u.pathname, params);
      if (key) idem.set(key, { raw, path: u.pathname, status, body });
      if (fault?.kind === "drop") { req.socket.destroy(); return; }
      send(res, status, body);
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();

  // Would Stripe approve an authorization of `amount` cents on this card at
  // unix time `at`? Applies the card's and the cardholder's controls (Stripe
  // runs these before the real-time webhook).
  function authorize(cardId, amount, { at, category }) {
    const c = cards.get(cardId);
    if (!c) return { approved: false, reason: "card_missing" };
    const h = cardholders.get(c.cardholder);
    const decline = (reason) => { auths.push({ cardId, amount, at, approved: false, reason }); return { approved: false, reason }; };
    if (c.status !== "active") return decline("card_inactive");
    if (!h || h.status !== "active") return decline("cardholder_inactive");
    if (c.categories.length && !c.categories.includes(category)) return decline("spending_controls");
    if (h.categories.length && !h.categories.includes(category)) return decline("spending_controls");
    const approvedOn = (pred) => auths.filter((a) => a.approved && pred(a)).reduce((s, a) => s + a.amount, 0);
    for (const l of c.limits) {
      if (l.interval === "per_authorization" && amount > l.amount) return decline("spending_controls");
      if (l.interval === "all_time" && approvedOn((a) => a.cardId === cardId) + amount > l.amount) return decline("spending_controls");
    }
    for (const l of h.limits) {
      const s = intervalStart(l.interval, at);
      if (s === null) continue;
      const holderCards = new Set([...cards.values()].filter((x) => x.cardholder === h.id).map((x) => x.id));
      if (approvedOn((a) => holderCards.has(a.cardId) && intervalStart(l.interval, a.at) === s) + amount > l.amount) return decline("cardholder_spending_controls");
    }
    auths.push({ cardId, amount, at, approved: true });
    c.payments++;
    if (c.cancelAfter && c.payments >= c.cancelAfter) c.status = "canceled";
    return { approved: true };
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
    reset: () => { requests.length = 0; },
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }),
  };
}
