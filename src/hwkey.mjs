// KEYflower — hardware key-encryption-key (KEK) providers (milestone L4).
//
//   node src/hwkey.mjs    # self-test (mock + simulated TPM 2.0 orchestration)
//
// A flower file on disk is passphrase-wrapped (PBKDF2 + AES-GCM). Without L4,
// anyone who copies the file AND knows the passphrase can open it on another
// machine. L4 adds an inner hardware lock: a random 256-bit KEK sealed to this
// device wraps the flower's sensitive keys (`storage`, `identity.priv`,
// `rootKey`) via suite v2 AEAD (`src/suite.mjs` seal/open).
//
// Provider interface:
//   {
//     id: string,
//     hardwareBound: boolean,         // false for software mock; true for TPM
//     available(): boolean,
//     probe(): { ok: boolean, reason?: string, details?: object },
//     createKek(): object,            // JSON-serializable handle
//     wrap(handle, bytes, aad?): object,   // JSON-serializable wrapped blob
//     unwrap(handle, blob, aad?): Buffer,  // throws HwKeyError on wrong device/tamper
//     destroy(handle): void,
//   }
//
// Ground rules preserved:
//   • Zero new npm dependencies; talks to TPM 2.0 via `tpm2-tools`.
//   • Secrets (the 32-byte KEK) are passed ONLY on stdin and read ONLY from
//     stdout — never on argv (visible in `ps`) and never written to temp files.
//   • Algorithm names live strictly in `src/suite.mjs` (`TPM_PARENT_PROFILES`).

import { spawnSync } from "node:child_process";
import {
  accessSync, constants as fsConstants, existsSync, mkdirSync, mkdtempSync,
  readFileSync, rmSync, writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import {
  CURRENT, TPM_PARENT_PROFILES, cnsaOnly, open, randomBytes, seal,
  suite as getSuite,
} from "./suite.mjs";
import { unlinkIfExists, writeAtomic } from "./fs.mjs";

const DEFAULT_TPM_DEVICE = "/dev/tpmrm0";
const REQUIRED_TPM_TOOLS = [
  "tpm2_getcap",
  "tpm2_createprimary",
  "tpm2_create",
  "tpm2_load",
  "tpm2_unseal",
];
const KEY_ID_RE = /^[0-9a-f]{32}$/;
const B64_RE = /^[A-Za-z0-9+/=]+$/;

export class HwKeyError extends Error {
  constructor(code, message, { cause } = {}) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "HwKeyError";
    this.code = code;
  }
}

function zeroBuf(buf) {
  if (Buffer.isBuffer(buf) || buf instanceof Uint8Array) buf.fill(0);
}

function assertBytes(bytes, label) {
  if (!(Buffer.isBuffer(bytes) || bytes instanceof Uint8Array)) {
    throw new TypeError(`${label} must be a Buffer or Uint8Array`);
  }
  return Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
}

function assertAad(aad) {
  if (aad == null) return null;
  if (typeof aad === "string") return Buffer.from(aad, "utf8");
  return assertBytes(aad, "aad");
}

function wrapWithKek(kek, bytes, aad = null) {
  const s = getSuite(CURRENT);
  const nonce = randomBytes(12);
  const { ciphertext, tag } = seal(s, kek, nonce, assertBytes(bytes, "plaintext"), assertAad(aad));
  return {
    v: 1,
    suite: s.id,
    nonce: nonce.toString("base64"),
    tag: tag.toString("base64"),
    ct: ciphertext.toString("base64"),
  };
}

function unwrapWithKek(kek, blob, aad = null) {
  if (!blob || typeof blob !== "object" || blob.v !== 1) {
    throw new HwKeyError("HW_TAMPERED", "hardware-bound payload blob is malformed or unsupported");
  }
  const s = getSuite(blob.suite);
  if (!s.cnsa2) {
    throw new HwKeyError("HW_UNSUPPORTED_ALGO", `hardware-bound payload cannot use legacy suite v${s.id}`);
  }
  if (
    typeof blob.nonce !== "string" || typeof blob.tag !== "string" || typeof blob.ct !== "string"
    || !B64_RE.test(blob.nonce) || !B64_RE.test(blob.tag) || (blob.ct.length > 0 && !B64_RE.test(blob.ct))
  ) {
    throw new HwKeyError("HW_TAMPERED", "hardware-bound payload blob contains invalid encoding");
  }
  const nonce = Buffer.from(blob.nonce, "base64");
  const tag = Buffer.from(blob.tag, "base64");
  const ct = Buffer.from(blob.ct, "base64");
  if (nonce.length !== 12 || tag.length !== 16) {
    throw new HwKeyError("HW_TAMPERED", "hardware-bound payload blob has invalid nonce or tag length");
  }
  try {
    return open(s, kek, nonce, ct, tag, assertAad(aad));
  } catch (err) {
    throw new HwKeyError(
      "HW_TAMPERED",
      "hardware-bound payload failed authentication — the flower file was tampered with or is corrupt",
      { cause: err },
    );
  }
}

// ---------------------------------------------------------------------------
// 1. Software mock provider (CI & unit tests ONLY — NOT hardware-bound)
// ---------------------------------------------------------------------------
// Two modes:
//   • storeDir set (CLI default when --provider mock is requested): stores
//     hex KEKs as mode-0600 files under `storeDir` so separate `kf` processes
//     on the same simulated machine can unlock flowers, while a different
//     `KEYFLOWER_MOCK_HW_DIR` simulates a different machine / user account.
//   • storeDir null (in-process tests): keeps KEKs in a private in-memory Map
//     so two mock provider instances cannot open each other's flowers.

function defaultMockStoreDir() {
  if (process.env.KEYFLOWER_MOCK_HW_DIR) return process.env.KEYFLOWER_MOCK_HW_DIR;
  const home = process.env.KEYFLOWER_HOME || join(homedir(), ".keyflower");
  return join(home, ".mock-hw-keys");
}

export function createMockProvider({ storeDir = null } = {}) {
  const mem = storeDir ? null : new Map();

  function keyPath(id) {
    if (typeof id !== "string" || !KEY_ID_RE.test(id)) {
      throw new HwKeyError("HW_TAMPERED", "mock hardware key handle has an invalid key id");
    }
    return join(storeDir, `${id}.kek`);
  }

  function loadKek(handle) {
    if (!handle || typeof handle !== "object" || handle.v !== 1 || typeof handle.keyId !== "string") {
      throw new HwKeyError("HW_TAMPERED", "mock hardware key handle is malformed");
    }
    if (!KEY_ID_RE.test(handle.keyId)) {
      throw new HwKeyError("HW_TAMPERED", "mock hardware key handle has an invalid key id");
    }
    if (mem) {
      const k = mem.get(handle.keyId);
      if (!k) {
        throw new HwKeyError(
          "HW_WRONG_DEVICE",
          `cannot unlock hardware-bound flower: mock key ${handle.keyId} is not present in this provider instance (bound to a different machine or destroyed)`,
        );
      }
      return Buffer.from(k);
    }
    const p = keyPath(handle.keyId);
    if (!existsSync(p)) {
      throw new HwKeyError(
        "HW_WRONG_DEVICE",
        `cannot unlock hardware-bound flower: mock key ${handle.keyId} was not found on this machine (bound to a different device or user account)`,
      );
    }
    const raw = readFileSync(p, "utf8").trim();
    const kek = Buffer.from(raw, "hex");
    if (kek.length !== 32) {
      zeroBuf(kek);
      throw new HwKeyError("HW_TAMPERED", `mock key ${handle.keyId} on disk is corrupt`);
    }
    return kek;
  }

  return {
    id: "mock",
    hardwareBound: false,
    probe() {
      return {
        ok: true,
        details: {
          hardwareBound: false,
          mode: storeDir ? "directory" : "memory",
          ...(storeDir ? { storeDir } : {}),
        },
      };
    },
    available() {
      return true;
    },
    createKek() {
      const keyId = randomBytes(16).toString("hex");
      const kek = randomBytes(32);
      try {
        if (mem) {
          mem.set(keyId, Buffer.from(kek));
        } else {
          mkdirSync(storeDir, { recursive: true, mode: 0o700 });
          writeAtomic(keyPath(keyId), kek.toString("hex") + "\n", 0o600);
        }
        return { v: 1, keyId };
      } finally {
        zeroBuf(kek);
      }
    },
    wrap(handle, bytes, aad = null) {
      const kek = loadKek(handle);
      try {
        return wrapWithKek(kek, bytes, aad);
      } finally {
        zeroBuf(kek);
      }
    },
    unwrap(handle, blob, aad = null) {
      const kek = loadKek(handle);
      try {
        return unwrapWithKek(kek, blob, aad);
      } finally {
        zeroBuf(kek);
      }
    },
    destroy(handle) {
      if (!handle || typeof handle !== "object" || !KEY_ID_RE.test(handle.keyId || "")) return;
      if (mem) {
        const existing = mem.get(handle.keyId);
        if (existing) zeroBuf(existing);
        mem.delete(handle.keyId);
      } else {
        unlinkIfExists(keyPath(handle.keyId));
      }
    },
  };
}

// ---------------------------------------------------------------------------
// 2. Linux TPM 2.0 provider (`tpm2-tools` over `/dev/tpmrm0` or TCTI)
// ---------------------------------------------------------------------------
// Seals a random 256-bit KEK as a TPM 2.0 sealed-data child object under a
// deterministic Owner-hierarchy storage primary key configured with 256-bit
// AES symmetric wrapping (`aes256cfb`, from `src/suite.mjs` TPM_PARENT_PROFILES).
//
// • No TPM persistent NV handle is consumed: `tpm2_createprimary -C o` with the
//   same template deterministically recreates the same primary key on THIS TPM
//   (from the chip's internal Owner Primary Seed) until the TPM is cleared.
// • The sealed child object is created with `fixedtpm|fixedparent|userwithauth`,
//   so it cannot be duplicated to another TPM. Its `pub` + `priv` blobs travel
//   inside `flower.hw.handle` and can only be loaded/unsealed by the same TPM.
// • Non-PCR-bound by default (survives BIOS/kernel updates; bound strictly to
//   this TPM chip).

function allowedTpmProfiles() {
  return cnsaOnly()
    ? TPM_PARENT_PROFILES.filter((p) => p.cnsa2Hash)
    : TPM_PARENT_PROFILES;
}

function findAllowedProfile(hash, spec) {
  return allowedTpmProfiles().find((p) => p.hash === hash && p.spec === spec) ?? null;
}

function defaultRunner(cmd, args, opts) {
  return spawnSync(cmd, args, opts);
}

export function createTpm2Provider({
  tcti = null,
  device = DEFAULT_TPM_DEVICE,
  runner = defaultRunner,
  skipDeviceCheck = false,
} = {}) {
  function effectiveTcti() {
    return tcti ?? process.env.KEYFLOWER_TPM_TCTI ?? process.env.TPM2TOOLS_TCTI ?? `device:${device}`;
  }

  function runTpm(cmd, args, { input = undefined } = {}) {
    const res = runner(cmd, args, {
      input,
      env: { ...process.env, TPM2TOOLS_TCTI: effectiveTcti() },
      maxBuffer: 4 * 1024 * 1024,
    });
    if (res?.error) {
      if (res.error.code === "ENOENT") {
        throw new HwKeyError(
          "HW_UNAVAILABLE",
          `TPM 2.0 tool "${cmd}" not found (install tpm2-tools to use hardware binding)`,
          { cause: res.error },
        );
      }
      throw new HwKeyError("HW_FAILED", `failed to run ${cmd}: ${res.error.message}`, { cause: res.error });
    }
    return {
      status: res?.status ?? 1,
      stdout: Buffer.isBuffer(res?.stdout) ? res.stdout : Buffer.from(res?.stdout ?? ""),
      stderr: Buffer.isBuffer(res?.stderr) ? res.stderr.toString("utf8") : String(res?.stderr ?? ""),
    };
  }

  function withWorkDir(fn) {
    const dir = mkdtempSync(join(tmpdir(), "kf-tpm-"));
    try {
      return fn(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  function checkDeviceAccess() {
    if (skipDeviceCheck) return null;
    const eff = effectiveTcti();
    if (!eff.startsWith("device:")) return null;
    const devPath = eff.slice("device:".length);
    if (!existsSync(devPath)) {
      return `TPM 2.0 device ${devPath} not found on this machine`;
    }
    try {
      accessSync(devPath, fsConstants.R_OK | fsConstants.W_OK);
    } catch {
      return `no read/write permission on ${devPath} (add your user to the "tss" group and re-login)`;
    }
    return null;
  }

  function probe() {
    const devErr = checkDeviceAccess();
    if (devErr) return { ok: false, reason: devErr };

    for (const tool of REQUIRED_TPM_TOOLS) {
      const check = runner(tool, ["--version"], {
        env: { ...process.env, TPM2TOOLS_TCTI: effectiveTcti() },
        maxBuffer: 256 * 1024,
      });
      if (check?.error?.code === "ENOENT") {
        return { ok: false, reason: `TPM 2.0 tool "${tool}" not found (install tpm2-tools)` };
      }
    }

    let cap;
    try {
      cap = runTpm("tpm2_getcap", ["algorithms"]);
    } catch (err) {
      return { ok: false, reason: err.message };
    }
    if (cap.status !== 0) {
      const msg = cap.stderr.trim() || `tpm2_getcap exited with status ${cap.status}`;
      return { ok: false, reason: `TPM 2.0 capability probe failed: ${msg}` };
    }
    const text = cap.stdout.toString("utf8");
    const hasAes = /\baes\s*:/i.test(text) || /\bvalue:\s*0x6\b/i.test(text);
    if (!hasAes) {
      return { ok: false, reason: "TPM 2.0 does not report AES support" };
    }
    return { ok: true, details: { hardwareBound: true, tcti: effectiveTcti() } };
  }

  function validateHandle(handle) {
    if (!handle || typeof handle !== "object" || handle.v !== 1) {
      throw new HwKeyError("HW_TAMPERED", "TPM 2.0 handle is malformed or unsupported");
    }
    if (handle.hierarchy !== "o") {
      throw new HwKeyError("HW_TAMPERED", `unsupported TPM 2.0 hierarchy "${handle.hierarchy}"`);
    }
    const profile = findAllowedProfile(handle.hash, handle.spec);
    if (!profile) {
      const rawMatch = TPM_PARENT_PROFILES.find((p) => p.hash === handle.hash && p.spec === handle.spec);
      if (rawMatch && cnsaOnly()) {
        throw new HwKeyError(
          "HW_UNSUPPORTED_ALGO",
          `TPM 2.0 handle uses non-CNSA hash "${handle.hash}", which is refused in CNSA-only mode`,
        );
      }
      throw new HwKeyError(
        "HW_UNSUPPORTED_ALGO",
        `TPM 2.0 handle uses an unsupported or disallowed parent profile (${handle.spec} / ${handle.hash})`,
      );
    }
    if (
      typeof handle.pub !== "string" || typeof handle.priv !== "string"
      || handle.pub.length === 0 || handle.priv.length === 0
      || !B64_RE.test(handle.pub) || !B64_RE.test(handle.priv)
    ) {
      throw new HwKeyError("HW_TAMPERED", "TPM 2.0 handle has invalid sealed object encoding");
    }
    return profile;
  }

  function unsealKek(handle) {
    const devErr = checkDeviceAccess();
    if (devErr) throw new HwKeyError("HW_UNAVAILABLE", `cannot unlock hardware-bound flower: ${devErr}`);

    const profile = validateHandle(handle);

    return withWorkDir((dir) => {
      const primaryCtx = join(dir, "primary.ctx");
      const pubFile = join(dir, "sealed.pub");
      const privFile = join(dir, "sealed.priv");
      const sealedCtx = join(dir, "sealed.ctx");

      writeFileSync(pubFile, Buffer.from(handle.pub, "base64"), { mode: 0o600 });
      writeFileSync(privFile, Buffer.from(handle.priv, "base64"), { mode: 0o600 });

      const prim = runTpm("tpm2_createprimary", [
        "-Q", "-C", "o", "-g", profile.hash, "-G", profile.spec, "-c", primaryCtx,
      ]);
      if (prim.status !== 0) {
        const detail = prim.stderr.trim();
        throw new HwKeyError(
          "HW_UNAVAILABLE",
          `cannot unlock hardware-bound flower: TPM 2.0 failed to recreate its storage parent (${profile.spec} / ${profile.hash})${detail ? `: ${detail}` : ""}`,
        );
      }

      const load = runTpm("tpm2_load", [
        "-Q", "-C", primaryCtx, "-u", pubFile, "-r", privFile, "-c", sealedCtx,
      ]);
      if (load.status !== 0) {
        throw new HwKeyError(
          "HW_WRONG_DEVICE",
          "cannot unlock hardware-bound flower: this machine's TPM 2.0 rejected the sealed key (bound to a different machine, or the TPM was cleared)",
        );
      }

      const unsealed = runTpm("tpm2_unseal", ["-c", sealedCtx]);
      if (unsealed.status !== 0) {
        throw new HwKeyError(
          "HW_WRONG_DEVICE",
          "cannot unlock hardware-bound flower: TPM 2.0 failed to unseal the device key (bound to a different machine, or the TPM was cleared)",
        );
      }
      if (unsealed.stdout.length !== 32) {
        zeroBuf(unsealed.stdout);
        throw new HwKeyError(
          "HW_TAMPERED",
          `TPM 2.0 unsealed ${unsealed.stdout.length} bytes instead of a 32-byte KEK`,
        );
      }
      return unsealed.stdout;
    });
  }

  return {
    id: "tpm2",
    hardwareBound: true,
    probe,
    available() {
      return probe().ok;
    },
    createKek() {
      const devErr = checkDeviceAccess();
      if (devErr) throw new HwKeyError("HW_UNAVAILABLE", devErr);

      const profiles = allowedTpmProfiles();
      return withWorkDir((dir) => {
        const primaryCtx = join(dir, "primary.ctx");
        const pubFile = join(dir, "sealed.pub");
        const privFile = join(dir, "sealed.priv");

        let chosen = null;
        let lastErr = "";
        for (const profile of profiles) {
          const prim = runTpm("tpm2_createprimary", [
            "-Q", "-C", "o", "-g", profile.hash, "-G", profile.spec, "-c", primaryCtx,
          ]);
          if (prim.status === 0) {
            chosen = profile;
            break;
          }
          lastErr = prim.stderr.trim() || `exit ${prim.status}`;
        }
        if (!chosen) {
          throw new HwKeyError(
            "HW_UNSUPPORTED_ALGO",
            `TPM 2.0 did not accept any 256-bit AES storage parent profile (refusing to downgrade below 256-bit symmetric wrapping; last error: ${lastErr})`,
          );
        }

        const kek = randomBytes(32);
        try {
          // Pass the 32-byte KEK strictly on stdin (`-i -`), never on argv.
          const created = runTpm(
            "tpm2_create",
            [
              "-Q", "-C", primaryCtx,
              "-g", chosen.hash,
              "-a", "fixedtpm|fixedparent|userwithauth",
              "-i", "-",
              "-u", pubFile,
              "-r", privFile,
            ],
            { input: kek },
          );
          if (created.status !== 0) {
            const detail = created.stderr.trim();
            throw new HwKeyError(
              "HW_FAILED",
              `TPM 2.0 failed to seal the 256-bit KEK${detail ? `: ${detail}` : ""}`,
            );
          }
          const pub = readFileSync(pubFile).toString("base64");
          const priv = readFileSync(privFile).toString("base64");
          return {
            v: 1,
            hierarchy: "o",
            hash: chosen.hash,
            spec: chosen.spec,
            pub,
            priv,
          };
        } finally {
          zeroBuf(kek);
        }
      });
    },
    wrap(handle, bytes, aad = null) {
      const kek = unsealKek(handle);
      try {
        return wrapWithKek(kek, bytes, aad);
      } finally {
        zeroBuf(kek);
      }
    },
    unwrap(handle, blob, aad = null) {
      const kek = unsealKek(handle);
      try {
        return unwrapWithKek(kek, blob, aad);
      } finally {
        zeroBuf(kek);
      }
    },
    destroy() {
      // Transient Owner-hierarchy primary + sealed child blobs occupy no TPM NV
      // handle, so there is no persistent chip state to erase.
    },
  };
}

// ---------------------------------------------------------------------------
// Provider resolution & display helpers
// ---------------------------------------------------------------------------

export function defaultProviderId() {
  return process.env.KEYFLOWER_HW_PROVIDER || "tpm2";
}

export function listProviders() {
  return ["tpm2", "mock"];
}

export function getProvider(idOrProvider = defaultProviderId()) {
  if (idOrProvider && typeof idOrProvider === "object" && typeof idOrProvider.wrap === "function") {
    return idOrProvider;
  }
  const id = String(idOrProvider);
  if (id === "tpm2") return createTpm2Provider();
  if (id === "mock") return createMockProvider({ storeDir: defaultMockStoreDir() });
  throw new HwKeyError(
    "HW_UNKNOWN_PROVIDER",
    `unknown hardware binding provider "${id}" (supported: ${listProviders().join(", ")})`,
  );
}

export function formatBindingInfo(hw) {
  if (!hw || !hw.provider) {
    return "none (passphrase-only keyfile; run kf bind to bind to hardware)";
  }
  if (hw.provider === "tpm2") {
    const detail = hw.handle?.spec && hw.handle?.hash
      ? `TPM 2.0, ${hw.handle.spec} / ${hw.handle.hash}`
      : "TPM 2.0";
    return `tpm2 (${detail})`;
  }
  if (hw.provider === "mock") {
    return "mock (software mock — NOT hardware-bound; for testing only)";
  }
  return hw.provider;
}

// ---------------------------------------------------------------------------
// self-test
// ---------------------------------------------------------------------------

function makeFakeTpmRunner(chipSecret) {
  // Simulates a single TPM 2.0 chip with its own unique Owner Primary Seed.
  // Verifies that `tpm2_create` passes the KEK only on stdin (never argv).
  const contexts = new Map();
  let nextCtx = 1;
  return (cmd, args, { input } = {}) => {
    if (args.includes("--version")) {
      return { status: 0, stdout: Buffer.from("tool=\"tpm2\" version=\"5.6\"\n"), stderr: Buffer.alloc(0) };
    }
    if (cmd === "tpm2_getcap") {
      return { status: 0, stdout: Buffer.from("aes:\n  value: 0x6\n"), stderr: Buffer.alloc(0) };
    }
    if (cmd === "tpm2_createprimary") {
      const gIdx = args.indexOf("-g");
      const GIdx = args.indexOf("-G");
      const cIdx = args.indexOf("-c");
      const hash = args[gIdx + 1];
      const spec = args[GIdx + 1];
      const ctxPath = args[cIdx + 1];
      const id = `prim-${nextCtx++}`;
      contexts.set(id, { kind: "primary", hash, spec, seed: chipSecret });
      writeFileSync(ctxPath, id);
      return { status: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) };
    }
    if (cmd === "tpm2_create") {
      // Security assertion: secret must arrive on stdin, never in argv.
      if (!Buffer.isBuffer(input) || input.length !== 32) {
        return { status: 1, stdout: Buffer.alloc(0), stderr: Buffer.from("expected 32-byte secret on stdin") };
      }
      const hexSecret = input.toString("hex");
      for (const a of args) {
        if (a.includes(hexSecret)) {
          return { status: 1, stdout: Buffer.alloc(0), stderr: Buffer.from("secret leaked into argv") };
        }
      }
      const CIdx = args.indexOf("-C");
      const uIdx = args.indexOf("-u");
      const rIdx = args.indexOf("-r");
      const primId = readFileSync(args[CIdx + 1], "utf8");
      const prim = contexts.get(primId);
      if (!prim) return { status: 1, stdout: Buffer.alloc(0), stderr: Buffer.from("bad primary ctx") };
      const s = getSuite(CURRENT);
      const nonce = randomBytes(12);
      const { ciphertext, tag } = seal(s, prim.seed, nonce, input, Buffer.from(`${prim.hash}|${prim.spec}`));
      writeFileSync(args[uIdx + 1], JSON.stringify({ hash: prim.hash, spec: prim.spec }));
      writeFileSync(args[rIdx + 1], Buffer.concat([nonce, tag, ciphertext]));
      return { status: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) };
    }
    if (cmd === "tpm2_load") {
      const CIdx = args.indexOf("-C");
      const uIdx = args.indexOf("-u");
      const rIdx = args.indexOf("-r");
      const cIdx = args.indexOf("-c");
      const prim = contexts.get(readFileSync(args[CIdx + 1], "utf8"));
      const pub = JSON.parse(readFileSync(args[uIdx + 1], "utf8"));
      const priv = readFileSync(args[rIdx + 1]);
      const s = getSuite(CURRENT);
      try {
        const kek = open(
          s,
          prim.seed,
          priv.subarray(0, 12),
          priv.subarray(28),
          priv.subarray(12, 28),
          Buffer.from(`${pub.hash}|${pub.spec}`),
        );
        const id = `obj-${nextCtx++}`;
        contexts.set(id, { kind: "sealed", kek });
        writeFileSync(args[cIdx + 1], id);
        return { status: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) };
      } catch {
        return { status: 1, stdout: Buffer.alloc(0), stderr: Buffer.from("TPM2_Load integrity check failed") };
      }
    }
    if (cmd === "tpm2_unseal") {
      const cIdx = args.indexOf("-c");
      const obj = contexts.get(readFileSync(args[cIdx + 1], "utf8"));
      if (!obj || obj.kind !== "sealed") {
        return { status: 1, stdout: Buffer.alloc(0), stderr: Buffer.from("bad sealed ctx") };
      }
      return { status: 0, stdout: Buffer.from(obj.kek), stderr: Buffer.alloc(0) };
    }
    return { status: 1, stdout: Buffer.alloc(0), stderr: Buffer.from(`unknown tool ${cmd}`) };
  };
}

function demo() {
  const ok = (c, m) => { console.log(`  ${c ? "✓" : "✗"} ${m}`); if (!c) process.exitCode = 1; };
  const catchErr = (fn) => { try { fn(); return null; } catch (e) { return e; } };

  console.log("KEYflower hardware key providers (L4) — self-test\n");

  console.log("1. Mock provider (in-memory)");
  const m1 = createMockProvider();
  const m2 = createMockProvider();
  ok(m1.id === "mock" && m1.hardwareBound === false && m1.available(), "mock provider reports hardwareBound=false and available");
  const h = m1.createKek();
  const aad = Buffer.from("flower-aad");
  const blob = m1.wrap(h, Buffer.from("top secret storage keyring"), aad);
  ok(m1.unwrap(h, blob, aad).toString("utf8") === "top secret storage keyring", "wrap → unwrap round-trips");

  const eOther = catchErr(() => m2.unwrap(h, blob, aad));
  ok(eOther instanceof HwKeyError && eOther.code === "HW_WRONG_DEVICE", "different mock instance (other machine) throws HW_WRONG_DEVICE");

  const badBlob = { ...blob, ct: Buffer.from("tampered").toString("base64") };
  const eTamper = catchErr(() => m1.unwrap(h, badBlob, aad));
  ok(eTamper instanceof HwKeyError && eTamper.code === "HW_TAMPERED", "tampered blob throws HW_TAMPERED");

  const eAad = catchErr(() => m1.unwrap(h, blob, Buffer.from("wrong-aad")));
  ok(eAad instanceof HwKeyError && eAad.code === "HW_TAMPERED", "mismatched AAD throws HW_TAMPERED");

  m1.destroy(h);
  const eGone = catchErr(() => m1.unwrap(h, blob, aad));
  ok(eGone instanceof HwKeyError && eGone.code === "HW_WRONG_DEVICE", "destroyed handle can no longer unwrap");

  console.log("\n2. TPM 2.0 provider orchestration (simulated two-chip test)");
  const tpmA = createTpm2Provider({ runner: makeFakeTpmRunner(randomBytes(32)), skipDeviceCheck: true, tcti: "sim:A" });
  const tpmB = createTpm2Provider({ runner: makeFakeTpmRunner(randomBytes(32)), skipDeviceCheck: true, tcti: "sim:B" });
  ok(tpmA.id === "tpm2" && tpmA.hardwareBound === true && tpmA.available(), "tpm2 provider probes available with AES support");
  const th = tpmA.createKek();
  ok(th.spec.includes("aes256cfb") && th.hash === getSuite(CURRENT).hash, `selected CNSA-aligned parent (${th.spec} / ${th.hash})`);
  const tBlob = tpmA.wrap(th, Buffer.from("tpm-bound secrets"), aad);
  ok(tpmA.unwrap(th, tBlob, aad).toString("utf8") === "tpm-bound secrets", "same TPM unseals KEK and unwraps payload");

  const eOtherTpm = catchErr(() => tpmB.unwrap(th, tBlob, aad));
  ok(eOtherTpm instanceof HwKeyError && eOtherTpm.code === "HW_WRONG_DEVICE", "different TPM chip fails with HW_WRONG_DEVICE");

  const eBadProfile = catchErr(() => tpmA.unwrap({ ...th, spec: "rsa2048:aes128cfb" }, tBlob, aad));
  ok(eBadProfile instanceof HwKeyError && eBadProfile.code === "HW_UNSUPPORTED_ALGO", "disallowed AES-128 parent profile is rejected");

  const eInject = catchErr(() => tpmA.unwrap({ ...th, hash: "sha1; rm -rf /" }, tBlob, aad));
  ok(eInject instanceof HwKeyError && eInject.code === "HW_UNSUPPORTED_ALGO", "malicious profile injection in handle is rejected");

  console.log(`\nDone.${process.exitCode ? " (some checks FAILED)" : " all checks passed."}`);
}

if (import.meta.url === `file://${process.argv[1]}`) demo();
