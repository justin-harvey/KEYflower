// Hidden bouquets (STEGO-PLAN.md), S6: is a revealed message safe to show?
// Shared by `kf bouquet reveal` and the portal page.

/** The payload as printable text, or null if it is not safe to print. */
export function printableText(payload) {
  let text;
  try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(payload); } catch { return null; }
  // Control characters (tab and newline aside) could drive a terminal, and
  // bidi controls could reorder what the reader sees.
  return /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(text) ? null : text;
}
