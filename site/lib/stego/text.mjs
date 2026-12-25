// Hidden bouquets (STEGO-PLAN.md), S6: is a revealed message safe to show?
// Shared by `kf bouquet reveal` and the portal page.

/** The payload as printable text, or null if it is not safe to print. */
export function printableText(payload) {
  let text;
  try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(payload); } catch { return null; }
  // Control characters (tab and newline aside) could drive a terminal. Bidi
  // controls could reorder what a person sees. Invisible characters could say
  // something to an AI agent that the person reading along never sees. The
  // zero-width joiner stays: emoji such as families are built with it.
  return /[^\P{Cc}\t\n]|[^\P{Cf}\u200d]|[\u2028\u2029\u034f\u115f\u1160\u3164\uffa0]/u.test(text) ? null : text;
}
