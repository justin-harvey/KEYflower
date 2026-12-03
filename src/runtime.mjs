// KEYflower runtime guard — fail fast, with a readable message, on a Node build
// that lacks the primitives KEYflower needs.
//
// Without this, an old Node (e.g. 22) dies deep inside the ratchet with
// "The argument 'type' must be a supported key type", which says nothing about
// the real fix (upgrade to Node 24 / OpenSSL 3.5).

import { getHashes, getCiphers, generateKeyPairSync } from "node:crypto";

export const MIN_NODE_MAJOR = 24;

let checked = null;

// Returns a list of human-readable problems (empty = OK). Cached after the
// first call because the key-type probes generate real keypairs.
export function runtimeProblems() {
  if (checked) return checked;
  const problems = [];
  const major = Number(process.versions.node.split(".")[0]);
  if (major < MIN_NODE_MAJOR) problems.push(`Node ${process.versions.node} is too old (need ${MIN_NODE_MAJOR}+)`);
  const hashes = new Set(getHashes());
  for (const h of ["sha256", "sha384"]) if (!hashes.has(h)) problems.push(`hash ${h} unavailable`);
  if (!new Set(getCiphers()).has("aes-256-gcm")) problems.push("cipher aes-256-gcm unavailable");
  for (const t of ["ml-kem-768", "ml-kem-1024", "ml-dsa-87"]) {
    try { generateKeyPairSync(t); } catch { problems.push(`key type ${t} unavailable`); }
  }
  return (checked = problems);
}

export function assertRuntime() {
  const p = runtimeProblems();
  if (p.length) {
    throw new Error(
      `KEYflower needs Node ${MIN_NODE_MAJOR}+ with OpenSSL 3.5 (ML-KEM / ML-DSA support). ` +
      `This runtime: Node ${process.versions.node}, OpenSSL ${process.versions.openssl}. Problems: ${p.join("; ")}.`
    );
  }
}
