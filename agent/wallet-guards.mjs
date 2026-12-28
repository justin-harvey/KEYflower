// KEYflower Agent Wallet: the desk's own guards (H4).
//
// The owner's limits say how much an agent may spend. They say nothing about
// paying one invoice twice, or about asking the owner a hundred times an hour.
// The desk checks that here, before it signs, so nothing is queued and no nonce
// is used.
//
//   repeats   The same payee and invoice ID: refused for good. The same payee,
//             asset, amount and call data within a window: refused, unless the
//             agent names the earlier payment (notDuplicateOf). Both answers say
//             what became of the earlier one, so a retry after a lost answer
//             learns that it went through.
//   requests  At most so many open requests to the owner, and so many an hour.
//
// These are settings of the desk, not part of the owner's policy: the policy hash
// that the on-chain session commits to does not change. Somebody who has the
// session key does not pass through here; the on-chain limits still hold them.

export const DEFAULT_GUARDS = Object.freeze({ repeatWindowSeconds: 86400, maxOpenRequests: 10, maxRequestsPerHour: 20 });
export const MAX_INVOICE_ID_LEN = 128;
const HOUR = 3600;
// Payments remembered at most. Only invoices are kept longer than the window.
const MAX_REMEMBERED = 10_000;

export function normalizeGuards(guards = {}) {
  if (!guards || typeof guards !== "object" || Array.isArray(guards)) throw new Error("guards must be an object");
  for (const k of Object.keys(guards)) if (!Object.hasOwn(DEFAULT_GUARDS, k)) throw new Error(`unknown guard setting "${k}"`);
  const g = { ...DEFAULT_GUARDS, ...guards };
  for (const [k, min] of [["repeatWindowSeconds", 0], ["maxOpenRequests", 1], ["maxRequestsPerHour", 1]]) {
    if (!Number.isSafeInteger(g[k]) || g[k] < min) throw new Error(`guard setting ${k} must be an integer >= ${min}`);
  }
  return Object.freeze(g);
}

/** The agent's invoiceId and notDuplicateOf, checked. */
export function guardArgs({ invoiceId, notDuplicateOf }) {
  if (invoiceId !== undefined && !(typeof invoiceId === "string" && invoiceId.trim() && invoiceId.length <= MAX_INVOICE_ID_LEN)) {
    throw new Error(`invoiceId must be 1 to ${MAX_INVOICE_ID_LEN} characters`);
  }
  if (notDuplicateOf !== undefined && !(typeof notDuplicateOf === "string" && /^0x[0-9a-f]{64}$/i.test(notDuplicateOf))) {
    throw new Error("notDuplicateOf must be the intentId of the earlier payment");
  }
  return { invoiceId: invoiceId?.trim(), notDuplicateOf: notDuplicateOf?.toLowerCase() };
}
// "BH-1201", " bh-1201 " and full-width letters are one invoice.
const invoiceKey = (id) => id.normalize("NFKC").toLowerCase().replace(/\s+/g, "");

/** The guard part of a desk's state; a state from before H4 starts from its bundles. */
export function guardState(st) {
  if (st.guard && Array.isArray(st.guard.payments) && Array.isArray(st.guard.requests)) return st.guard;
  return {
    payments: st.bundles.map((b) => ({ ...b })),
    requests: st.bundles.filter((b) => b.decision === "needs-approval").map((b) => b.issuedAt),
  };
}

const FATE_TEXT = {
  executed: "it went through",
  queued: "it is signed and on its way",
  waiting: "it is waiting for the owner",
  denied: "the owner said no",
};
const refusal = (code, message, more = {}) => Object.assign(new Error(message), { verdict: { decision: "refuse", violations: [{ code, message, approvable: false }], ...more } });

/**
 * What became of each remembered payment: "executed", "queued", "waiting" (for the
 * owner), "denied" (by the owner) or null when it can no longer land. `fateOf(b)` reads the relayer's
 * folders, `decisionOf(b)` a decision that is done, `proposalStatus(id)` the chain.
 */
export async function guardFates(guard, { tSec, chainNonce = null, fateOf, decisionOf, proposalStatus = null }) {
  const fates = new Map();
  for (const p of guard.payments) {
    if (p.settled) { fates.set(p, "executed"); continue; }
    const fate = fateOf(p);
    const late = BigInt(p.deadline) < BigInt(tSec);
    let is;
    if (fate === "executed") is = "executed";
    else if (fate === "proposed" || p.decision === "needs-approval") {
      const s = proposalStatus ? await proposalStatus(p.intentId) : null;
      if (s === "Executed") is = "executed";
      else if (s === "Rejected") is = "denied";
      else {
        const d = decisionOf(p);
        if (!proposalStatus && d === "DENY") is = "denied";
        else if (!proposalStatus && d === "APPROVE") is = "executed";
        else is = late || fate === "rejected" ? null : "waiting";
      }
    } else if (fate === "rejected" || fate === "expired") {
      // A relayer that lost its answer files a payment as rejected although it went
      // through. A nonce is used only once, so the chain settles it.
      is = chainNonce != null && BigInt(chainNonce) > BigInt(p.nonce) ? "executed" : null;
    } else is = "queued";
    fates.set(p, is);
  }
  return fates;
}

export const openRequests = (fates) => [...fates.values()].filter((f) => f === "waiting").length;

const ago = (s) => (s < 120 ? `${s} seconds` : s < 7200 ? `${Math.round(s / 60)} minutes` : s < 172800 ? `${Math.round(s / 3600)} hours` : `${Math.round(s / 86400)} days`);

/** Throws when this payment repeats an earlier one, or asks the owner once too often. */
export function checkGuards({ guards, guard, fates, tSec, spend, decision, invoiceId, notDuplicateOf }) {
  const same = (p) => p.to === spend.to && fates.get(p) !== null;
  const earlier = (p) => ({ intentId: p.intentId, fate: fates.get(p), amount: p.amount, issuedAt: p.issuedAt, ...(p.invoiceId ? { invoiceId: p.invoiceId } : {}) });
  const about = (p) => `${ago(Math.max(0, tSec - p.issuedAt))} ago (${p.intentId}): ${FATE_TEXT[fates.get(p)] ?? fates.get(p)} [${fates.get(p)}]`;
  const newestFirst = [...guard.payments].reverse();
  if (invoiceId) {
    // A denied invoice may come back corrected, with another amount.
    const p = newestFirst.find((x) => same(x) && fates.get(x) !== "denied" && x.invoiceId && invoiceKey(x.invoiceId) === invoiceKey(invoiceId));
    if (p) throw refusal("DUPLICATE_INVOICE", `not signed: invoice ${invoiceId} of this payee was already paid or requested ${about(p)}. If you were retrying, stop here. If the payee uses one number for many bills, add the month to invoiceId.`, { earlier: earlier(p) });
  }
  const p = guards.repeatWindowSeconds && newestFirst.find((x) => same(x) && x.issuedAt > tSec - guards.repeatWindowSeconds
    && x.action === spend.action && x.asset === spend.asset && x.amount === spend.amount && (x.dataDigest ?? null) === (spend.dataDigest ?? null));
  if (p && p.intentId !== notDuplicateOf) {
    throw refusal("LOOKS_LIKE_REPEAT", `not signed: the same payment to this payee was already made or asked for ${about(p)}. If you were retrying, stop here. Only if this is really another payment, call again with notDuplicateOf "${p.intentId}".`, { earlier: earlier(p) });
  }
  if (decision !== "needs-approval") return;
  const open = openRequests(fates), hour = guard.requests.filter((t) => t > tSec - HOUR).length;
  if (open >= guards.maxOpenRequests) throw refusal("TOO_MANY_REQUESTS", `not signed: this needs the owner's approval, and ${open} requests already wait for the owner (at most ${guards.maxOpenRequests}). Do not try again until some are decided.`);
  if (hour >= guards.maxRequestsPerHour) throw refusal("TOO_MANY_REQUESTS", `not signed: this needs the owner's approval, and the owner was already asked ${hour} times in the last hour (at most ${guards.maxRequestsPerHour}). Try again later.`);
}

/** The guard state after signing `entry`. */
export function rememberSpend({ guards, guard, fates, tSec, entry }) {
  const keepFrom = tSec - Math.max(guards.repeatWindowSeconds, HOUR);
  const payments = guard.payments
    // A nonce is given out again only when its payment can't land any more.
    .filter((p) => !(fates.get(p) === null && (p.nonce === entry.nonce || Number(p.deadline) < tSec - HOUR)))
    // Once seen as paid it stays paid, also when the outbox is cleaned out.
    .map((p) => (fates.get(p) === "executed" ? { ...p, settled: true } : p))
    .filter((p) => p.invoiceId || p.issuedAt > keepFrom || fates.get(p) === "waiting" || fates.get(p) === "queued");
  return {
    payments: [...payments, entry].slice(-MAX_REMEMBERED),
    requests: [...guard.requests.filter((t) => t > tSec - HOUR), ...(entry.decision === "needs-approval" ? [entry.issuedAt] : [])],
  };
}
