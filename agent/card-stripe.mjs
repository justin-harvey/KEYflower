// KEYflower — zero-dependency Stripe REST client for the card rail (Card Rail C2).
//
// Just enough of Stripe's v1 API for the card issuer (`agent/card-issuer.mjs`):
// Issuing cardholders and cards. No Stripe SDK. Node's `fetch`, form-encoded
// bodies with Stripe's nested bracket keys
// (`spending_controls[spending_limits][0][amount]=500`), a pinned
// `Stripe-Version`, an `Idempotency-Key` on every write, retries on network
// errors / 429 / 5xx with the SAME key, and a timeout per attempt.
//
// Safety rules (CARD-RAIL-PLAN decision 2 and "Where credentials live"):
//   * test mode only: a live key (`sk_live_`, `rk_live_`) is refused when the
//     client is made and again before every request, and a response that says
//     `livemode: true` is refused;
//   * the secret key, a card number and a CVC never reach a log line or an
//     error message (`redactSecrets`); the client never asks Stripe to expand
//     `number` or `cvc`;
//   * plain http only to a loopback host (the local mock Stripe in tests).
//
// Names no algorithm and imports no node:crypto (test/run.mjs §0).

export const STRIPE_API_BASE = "https://api.stripe.com";
// The version the sandbox "KEYflower card rail" answered with on 2026-12-31.
export const STRIPE_API_VERSION = "2026-12-16.endive";
export const DEFAULT_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_RETRIES = 2;
const MAX_BACKOFF_MS = 8_000;
const MAX_FORM_DEPTH = 8;
const MAX_BODY_BYTES = 64 * 1024;

const TEST_KEY_RE = /^(sk|rk)_test_[A-Za-z0-9]{8,247}$/;
const LIVE_KEY_RE = /^(sk|rk)_live_/;
const KEY_ANYWHERE_RE = /\b(?:sk|rk|pk)_(?:test|live)_[A-Za-z0-9]+/g;
const FORM_KEY_RE = /^[A-Za-z0-9_]{1,64}$/;
const PATH_RE = /^\/v1\/[A-Za-z0-9_/]{1,200}$/;
const ID_RE = /^[A-Za-z0-9_]{1,128}$/;
const IDEMPOTENCY_RE = /^[\x21-\x7e]{1,255}$/;
const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

// ---------------------------------------------------------------------------
// secrets: keys, card numbers, CVCs
// ---------------------------------------------------------------------------

export class StripeKeyError extends Error {}

// Throws unless `key` is a Stripe TEST secret or restricted key.
export function assertTestKey(key) {
  if (typeof key !== "string" || key.length === 0) throw new StripeKeyError("no Stripe key: set a test-mode secret or restricted key");
  if (LIVE_KEY_RE.test(key)) throw new StripeKeyError("refusing a live Stripe key: the card rail runs in test mode only (sk_test_ / rk_test_)");
  if (!TEST_KEY_RE.test(key)) throw new StripeKeyError("not a Stripe test secret or restricted key (want sk_test_… or rk_test_…; publishable keys can't issue cards)");
  return key;
}

function luhn(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}

// Masks every Stripe key and every Luhn-valid 13 to 19 digit run (spaces or
// dashes allowed) in a string, and the value of any `cvc` field. Used on every
// log line and error message the client makes.
export function redactSecrets(text) {
  if (typeof text !== "string") return text;
  let out = text.replace(KEY_ANYWHERE_RE, (m) => `${m.slice(0, m.indexOf("_", 3) + 1)}[redacted]`);
  out = out.replace(/\d(?:[ -]?\d){12,18}/g, (m) => (luhn(m.replace(/[ -]/g, "")) ? "[card number redacted]" : m));
  out = out.replace(/("?cvc"?\s*[:=]\s*"?)\d{3,4}/gi, "$1[redacted]");
  return out;
}

// A copy of a Stripe object without `number` / `cvc` anywhere in it, so a
// caller can store or print what Stripe returned.
export function scrubCardSecrets(value, depth = 0) {
  if (depth > 16 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((v) => scrubCardSecrets(v, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (k === "number" || k === "cvc") continue;
    out[k] = scrubCardSecrets(v, depth + 1);
  }
  return out;
}

// ---------------------------------------------------------------------------
// form encoding (Stripe's nested bracket keys)
// ---------------------------------------------------------------------------
//
// { a: 1, b: { c: [ { d: "x" } ] }, e: [] }  ->  a=1&b[c][0][d]=x&e=
// An empty array is sent as `key=` (Stripe: "unset"), null / undefined are
// left out, booleans are "true" / "false". Keys are restricted to letters,
// digits and "_" so a caller can't smuggle "&" or "[" into a key.
export function formEncode(params) {
  if (params === null || params === undefined) return "";
  if (typeof params !== "object" || Array.isArray(params)) throw new TypeError("Stripe params must be a plain object");
  const pairs = [];
  const enc = (s) => encodeURIComponent(s).replace(/%20/g, "+");
  const walk = (prefix, value, depth) => {
    if (depth > MAX_FORM_DEPTH) throw new RangeError("Stripe params nest too deep");
    if (value === null || value === undefined) return;
    if (Array.isArray(value)) {
      if (value.length === 0) { pairs.push(`${enc(prefix)}=`); return; }
      value.forEach((v, i) => walk(`${prefix}[${i}]`, v, depth + 1));
      return;
    }
    if (typeof value === "object") {
      const keys = Object.keys(value);
      if (keys.length === 0) { pairs.push(`${enc(prefix)}=`); return; }
      for (const k of keys) {
        if (!FORM_KEY_RE.test(k)) throw new Error(`bad Stripe param name "${k}"`);
        walk(`${prefix}[${k}]`, value[k], depth + 1);
      }
      return;
    }
    if (typeof value === "number") {
      if (!Number.isSafeInteger(value)) throw new RangeError(`Stripe param ${prefix} must be a safe integer`);
      pairs.push(`${enc(prefix)}=${value}`);
      return;
    }
    if (typeof value === "boolean") { pairs.push(`${enc(prefix)}=${value}`); return; }
    if (typeof value === "string") { pairs.push(`${enc(prefix)}=${enc(value)}`); return; }
    if (typeof value === "bigint") { pairs.push(`${enc(prefix)}=${value}`); return; }
    throw new TypeError(`Stripe param ${prefix} has an unsupported type`);
  };
  for (const k of Object.keys(params)) {
    if (!FORM_KEY_RE.test(k)) throw new Error(`bad Stripe param name "${k}"`);
    walk(k, params[k], 1);
  }
  return pairs.join("&");
}

// The inverse, for the mock server and tests: `a[b][0]=x` -> { a: { b: ["x"] } }.
// Values stay strings (what Stripe receives); `key=` becomes "".
export function formDecode(body) {
  const root = {};
  if (!body) return root;
  for (const part of body.split("&")) {
    if (part === "") continue;
    const eq = part.indexOf("=");
    const rawKey = decodeURIComponent((eq < 0 ? part : part.slice(0, eq)).replace(/\+/g, " "));
    const val = eq < 0 ? "" : decodeURIComponent(part.slice(eq + 1).replace(/\+/g, " "));
    const m = rawKey.match(/^([^[\]]+)((?:\[[^[\]]*\])*)$/);
    if (!m) throw new Error(`bad form key "${rawKey}"`);
    const path = [m[1], ...[...m[2].matchAll(/\[([^[\]]*)\]/g)].map((x) => x[1])];
    let node = root;
    for (let i = 0; i < path.length; i++) {
      const k = path[i];
      if (k === "__proto__" || k === "constructor" || k === "prototype") throw new Error("bad form key");
      if (i === path.length - 1) { node[k] = val; break; }
      const nextIsIndex = /^\d+$/.test(path[i + 1]);
      if (node[k] === undefined || node[k] === "") node[k] = nextIsIndex ? [] : {};
      node = node[k];
    }
  }
  return root;
}

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

export class StripeError extends Error {
  constructor(message, { status = null, type = null, code = null, requestId = null, retryable = false } = {}) {
    super(redactSecrets(message));
    this.name = "StripeError";
    this.status = status;
    this.type = type;
    this.code = code;
    this.requestId = requestId;
    this.retryable = retryable;
  }
}

function checkBaseUrl(baseUrl) {
  let u;
  try { u = new URL(baseUrl); } catch { throw new Error("Stripe base URL is not a URL"); }
  if (u.username || u.password) throw new Error("Stripe base URL must not carry credentials");
  if (u.protocol === "https:") return u.origin;
  if (u.protocol === "http:" && LOOPBACK.has(u.hostname)) return u.origin;
  throw new Error("Stripe base URL must be https (plain http only to a loopback mock)");
}

const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------------------
// the client
// ---------------------------------------------------------------------------
//
// createStripeClient({ apiKey, ... }): `apiKey` is a string or a function that
// returns one (a keystore lookup); either way it is checked by `assertTestKey`
// now and before every request.
export function createStripeClient({
  apiKey,
  baseUrl = STRIPE_API_BASE,
  apiVersion = STRIPE_API_VERSION,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxRetries = DEFAULT_MAX_RETRIES,
  fetchImpl = globalThis.fetch,
  sleep = sleepMs,
  log = null,
} = {}) {
  const getKey = typeof apiKey === "function" ? apiKey : () => apiKey;
  assertTestKey(getKey());
  const origin = checkBaseUrl(baseUrl);
  if (typeof apiVersion !== "string" || !/^\d{4}-\d{2}-\d{2}(\.[a-z]+)?$/.test(apiVersion)) throw new Error("apiVersion must look like 2026-12-16.endive");
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1) throw new Error("timeoutMs must be a positive integer");
  if (!Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 5) throw new Error("maxRetries must be 0..5");
  if (typeof fetchImpl !== "function") throw new Error("no fetch available (Node 18+ or pass fetchImpl)");
  const say = (line) => { if (typeof log === "function") log(redactSecrets(line)); };

  function backoff(attempt, retryAfter) {
    const ra = Number(retryAfter);
    if (Number.isFinite(ra) && ra >= 0) return Math.min(ra * 1000, MAX_BACKOFF_MS);
    const base = Math.min(500 * 2 ** attempt, MAX_BACKOFF_MS);
    return base / 2 + Math.random() * (base / 2);
  }

  // One Stripe call. Writes (POST) need an idempotency key: without one a
  // retry could create a second card, so the client refuses to send it.
  async function request(method, path, { params = null, idempotencyKey = null } = {}) {
    if (method !== "GET" && method !== "POST") throw new Error(`unsupported method ${method}`);
    if (typeof path !== "string" || !PATH_RE.test(path)) throw new Error("Stripe path must look like /v1/issuing/cards");
    if (method === "POST") {
      if (typeof idempotencyKey !== "string" || !IDEMPOTENCY_RE.test(idempotencyKey)) {
        throw new Error("every Stripe write needs an Idempotency-Key (1..255 printable characters)");
      }
    }
    const form = formEncode(params);
    if (form.length > MAX_BODY_BYTES) throw new RangeError("Stripe request body too large");
    const url = method === "GET" && form ? `${origin}${path}?${form}` : `${origin}${path}`;
    let lastErr = null;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      const key = assertTestKey(getKey());
      const headers = {
        Authorization: `Bearer ${key}`,
        "Stripe-Version": apiVersion,
        Accept: "application/json",
      };
      if (method === "POST") {
        headers["Content-Type"] = "application/x-www-form-urlencoded";
        headers["Idempotency-Key"] = idempotencyKey;
      }
      let res;
      try {
        res = await fetchImpl(url, {
          method,
          headers,
          body: method === "POST" ? form : undefined,
          signal: AbortSignal.timeout(timeoutMs),
          redirect: "error",
        });
      } catch (e) {
        const timedOut = e?.name === "TimeoutError" || e?.name === "AbortError";
        lastErr = new StripeError(`Stripe ${method} ${path}: ${timedOut ? `no answer in ${timeoutMs} ms` : "network error"}`, { retryable: true });
        say(`stripe ${method} ${path} attempt ${attempt + 1}: ${timedOut ? "timeout" : "network error"}`);
        if (attempt < maxRetries) { await sleep(backoff(attempt)); continue; }
        throw lastErr;
      }
      const requestId = res.headers.get("request-id");
      let body = null;
      const text = await res.text();
      try { body = text ? JSON.parse(text) : null; } catch { body = null; }
      say(`stripe ${method} ${path} attempt ${attempt + 1}: ${res.status}${requestId ? ` (${requestId})` : ""}`);
      if (res.ok) {
        if (!body || typeof body !== "object") throw new StripeError(`Stripe ${method} ${path}: answer is not JSON`, { status: res.status, requestId });
        if (body.livemode === true) throw new StripeError("Stripe answered in live mode; the card rail refuses live mode", { status: res.status, requestId });
        return body;
      }
      const err = body?.error ?? {};
      const should = res.headers.get("stripe-should-retry");
      const retryable = should === "true" || (should !== "false" && (res.status === 429 || res.status >= 500 || res.status === 409));
      lastErr = new StripeError(`Stripe ${method} ${path}: ${res.status} ${err.type ?? "error"}${err.code ? ` ${err.code}` : ""}: ${err.message ?? "no message"}`, {
        status: res.status, type: err.type ?? null, code: err.code ?? null, requestId, retryable,
      });
      if (retryable && attempt < maxRetries) { await sleep(backoff(attempt, res.headers.get("retry-after"))); continue; }
      throw lastErr;
    }
    throw lastErr;
  }

  const id = (v, what) => {
    if (typeof v !== "string" || !ID_RE.test(v)) throw new Error(`${what} must be a Stripe id`);
    return v;
  };

  return Object.freeze({
    apiVersion,
    origin,
    request,
    createCardholder: (params, { idempotencyKey }) => request("POST", "/v1/issuing/cardholders", { params, idempotencyKey }),
    updateCardholder: (cardholderId, params, { idempotencyKey }) => request("POST", `/v1/issuing/cardholders/${id(cardholderId, "cardholder id")}`, { params, idempotencyKey }),
    retrieveCardholder: (cardholderId) => request("GET", `/v1/issuing/cardholders/${id(cardholderId, "cardholder id")}`),
    createCard: (params, { idempotencyKey }) => request("POST", "/v1/issuing/cards", { params, idempotencyKey }),
    updateCard: (cardId, params, { idempotencyKey }) => request("POST", `/v1/issuing/cards/${id(cardId, "card id")}`, { params, idempotencyKey }),
    retrieveCard: (cardId) => request("GET", `/v1/issuing/cards/${id(cardId, "card id")}`),
    // C3: sandbox-only test helper; it fires the real-time webhook.
    createTestAuthorization: (params, { idempotencyKey }) => request("POST", "/v1/test_helpers/issuing/authorizations", { params, idempotencyKey }),
    retrieveAuthorization: (authId) => request("GET", `/v1/issuing/authorizations/${id(authId, "authorization id")}`),
  });
}
