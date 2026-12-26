// Known-answer tests: every vector in CRYPTO.md §6 must reproduce from the code.
// Exits non-zero on any mismatch. Run by test/run.mjs (and directly: node test/kat.mjs).
//
// Suite v1 vectors are the ORIGINAL pinned values and must never change.
// Suite v2 vectors pin the CNSA 2.0 suite (SHA-384 / HKDF-SHA384).

import { plant, grow, messageKey, encrypt, decrypt, pollinate, pollen, pollenBody, deriveSharedRoot } from "../keyflower.mjs";
import { suite, hkdf, cnsaOnly } from "../src/suite.mjs";

const hex = (b) => Buffer.from(b).toString("hex");

export const VECTORS = {
  1: {
    hkdf: "c09adba326f6fe702d918630aaa7cb5cc8fac2147f6c8d9d08e2459e9d8cdd2c",
    gen0: "70fb2b4e707d81ec42deea4788e75277f643a8f881b60f83846c880e3b09784b",
    gen3: "4eae504d7a1296022180de0bff14c96945c3e7da6114940c096873f67cb2541b",
    messageKey: "0aab32b81a059cb49dd15042bad507d9d8ad7bd6651fe444b123b52ddb7ac2d7",
    ciphertext: "70bc5e8fecc5aed1b76f05d17e83",
    tag: "3373664e5d5fd5091f2e4ec7f89185a6",
    shared: "71b10ed561ee034ae895f734b38a1c469ea388f75934a36e5bc9f02d28471eea",
  },
  // v2 hkdf cross-checked against an independent HKDF-SHA384 (Python hmac/hashlib).
  2: {
    hkdf: "74625b94f17b32dd8820b3637b600317fa1edd664c8b391ae01254ad8c68bfb2",
    gen0: "26af4fefa31bc9ac66e336fa6ed57324afcea254c95045c1936470e33326102a",
    gen3: "34fc3a6d37f12f220d11689c9fce462feaddf1b30fe21aeb8c8b20cd6bb090cd",
    messageKey: "dfb29b210618a8b73d8ac85806993f834a4f5cfbe636499bf8ea8cdfb0efae90",
    ciphertext: "b54ba786853e9e9967aaf4c9692d",
    tag: "50f3ff19b19ecfcba7c39391dcdc42bb",
    shared: "7a1688902d05816631c93b8877abe5fdd863881e509618db14f4b3ac2bb6c525",
  },
};

// Compute every §6 value for a suite, exactly as CRYPTO.md §6.6 describes.
export function compute(suiteId) {
  const s = suite(suiteId);
  const out = {};
  out.hkdf = hex(hkdf(s, Buffer.alloc(32, 0x01), Buffer.alloc(32, 0x02), "root", 32));
  const f = plant({ label: "kat", seed: 0x1234, entropy: Buffer.alloc(32, 0x42), suite: suiteId });
  out.gen0 = hex(f.rootKey);
  grow(f, [Buffer.alloc(16, 0xaa), Buffer.alloc(16, 0xbb), Buffer.alloc(16, 0xcc)], 3);
  out.gen3 = hex(f.rootKey);
  const nonce = Buffer.alloc(12, 0x07);
  out.messageKey = hex(messageKey(f, nonce));
  const env = encrypt(f, "attack at dawn", nonce);
  out.ciphertext = hex(env.ciphertext);
  out.tag = hex(env.tag);
  out.roundTrip = decrypt(f, env) === "attack at dawn";
  const a = plant({ seed: 0x1, entropy: Buffer.alloc(32, 0x11), suite: suiteId });
  const b = plant({ seed: 0x2, entropy: Buffer.alloc(32, 0x22), suite: suiteId });
  let ra, rb;
  if (suiteId === 1) {
    const ap = pollen(a), bp = pollen(b);
    ra = hex(pollinate(a, ap, bp)); rb = hex(pollinate(b, bp, ap));
  } else {
    // v2 pollen carries a random identity key + randomized signature, so the
    // vector pins the root derivation on genome-only bodies { v, genome }.
    // Signature checks are covered by the self-tests, not by fixed vectors.
    const body = (f) => ({ v: suiteId, genome: pollenBody(pollen(f)).genome });
    ra = hex(deriveSharedRoot(suiteId, body(a), body(b))); rb = hex(deriveSharedRoot(suiteId, body(b), body(a)));
  }
  out.shared = ra === rb ? ra : `MISMATCH ${ra} ${rb}`;
  return out;
}

// Hidden bouquets (STEGO-PLAN.md S2) vectors, suite v2 only. The browser
// twin (site/lib/stego/webcrypto.mjs) must reproduce every one of them:
// test/stego.mjs runs computeStego() with both providers.
// enc, mac, wheel, tag and prp cross-checked against an independent
// HKDF-SHA384 / HMAC-SHA384 / Feistel in Python (hmac, hashlib), 2026-12-23,
// and again for the finished rule pack v1 (tag, prp), 2026-12-26.
export const STEGO_VECTORS = {
  enc: "09db302372e89d0292c775c7d5b499d43113943a2a011810c5534c9c3bdf2bb0",
  mac: "b127c2cf80f5d627418042d0305086acadca8cf3e09fcfe44303ff427ade9f4e",
  wheel: "0a51ba2b674de300a1bbaa655aafd55be32d69fede0bc464cbd40b85f54e7add",
  tag: "2e965350",
  prp: "983cafe7",
  // first 128 bits of SHA-384 over the kfb1 composition string
  composition: "f1670985ec3b8c18dc9a3e3df3e41f71",
  opened: "social:dawn",
};

// A fixed byte stream (xorshift32) standing in for fresh randomness, so the
// sealed stall is a fixed vector. Never used outside tests.
export function fixedBytes(seed = 0x2468ace1) {
  let x = seed >>> 0;
  return (n) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; out[i] = x & 255; }
    return out;
  };
}

export async function computeStego(envelope) {
  const { createHash } = await import("node:crypto");
  const { randomBelowFrom } = await import("../site/lib/stego/envelope.mjs");
  const keys = await envelope.deriveKeys(new Uint8Array(32).fill(0x5e), { epoch: 7 });
  const shape = [7, 7, 5, 7], mode = "social", set = 3;
  const payload = new TextEncoder().encode("dawn");
  // the check value over len || "dawn" || zero pad (seal pads with fresh randomness)
  const { bytesToBits } = await import("../site/lib/stego/envelope.mjs");
  const plain = [...bytesToBits(new Uint8Array([payload.length])), ...bytesToBits(payload)];
  while (plain.length < envelope.layout(shape, mode).dataBits) plain.push(0);
  const tag = await envelope.tagOf(keys, { set, mode, shape }, plain);
  const values = await envelope.seal(keys, payload, { shape, mode, set, randomBelow: randomBelowFrom(fixedBytes()) });
  const composition = envelope.pack.toCompositionString(values, shape);
  const back = envelope.pack.parseCompositionString(composition);
  const r = await envelope.open(keys, back.shape, back.values, { set });
  return {
    enc: hex(keys.enc), mac: hex(keys.mac), wheel: hex(keys.wheel),
    tag: hex(tag), prp: hex(await envelope.prp(keys, tag)),
    composition: createHash("sha384").update(composition).digest("hex").slice(0, 32),
    opened: r.status === "ok" ? `${r.mode}:${Buffer.from(r.payload).toString()}` : r.status,
  };
}

export async function checkStego(log = console.log) {
  const { envelope } = await import("../stego.mjs");
  const got = await computeStego(envelope);
  let failed = 0;
  for (const [k, v] of Object.entries(STEGO_VECTORS)) {
    const ok = got[k] === v;
    if (!ok) failed++;
    log(`  ${ok ? "✓" : "✗"} stego ${k}${ok ? "" : ` — got ${got[k]}`}`);
  }
  return failed;
}

export function check(log = console.log) {
  let failed = 0;
  for (const [id, want] of Object.entries(VECTORS)) {
    if (!want) continue;
    if (Number(id) === 1 && cnsaOnly()) { log("  - v1 vectors skipped (CNSA-only mode refuses suite v1)"); continue; }
    const got = compute(Number(id));
    for (const [k, v] of Object.entries(want)) {
      const ok = got[k] === v;
      if (!ok) failed++;
      log(`  ${ok ? "✓" : "✗"} v${id} ${k}${ok ? "" : ` — got ${got[k]}`}`);
    }
    if (!got.roundTrip) { failed++; log(`  ✗ v${id} round-trip`); }
  }
  return failed;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  if (process.argv[2] === "--print") {
    for (const id of cnsaOnly() ? [2] : [1, 2]) console.log(`v${id}`, JSON.stringify(compute(id), null, 2));
    const { envelope } = await import("../stego.mjs");
    console.log("stego", JSON.stringify(await computeStego(envelope), null, 2));
  } else {
    const failed = check() + (await checkStego());
    process.exitCode = failed ? 1 : 0;
  }
}
