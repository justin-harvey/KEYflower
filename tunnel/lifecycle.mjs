// KEYflower — task/tenant epoch rotation & session retirement helpers
// (MILESTONES.md M5).
//
// Purpose:
//   When an agent completes a sensitive task or switches tenants/contexts:
//     1. Advance the flower via `grow()` with fresh CSPRNG entropy PLUS an
//        optional task/tenant context tag so all prior `--epoch` / root-sealed
//        `.kf` artifacts become permanently unrecoverable (forward secrecy),
//        while durable storage-key files (L2) remain readable until rotated
//        and pruned via `kf storage rotate` / `kf storage prune --force`.
//     2. Retire/purge any task-scoped tunnel session files (`*.session` and
//        `*.session.ckpt`) so a later endpoint compromise cannot recover the
//        previous task's escrowed ratchet session state.
//
// Honesty:
//   - Best-effort zero-overwrite before unlink helps on simple filesystems, but
//     modern SSD wear leveling, journaling, and copy-on-write filesystems (APFS,
//     btrfs, ZFS) may retain prior disk blocks. Use full-disk encryption and
//     ephemeral tmpfs/ramfs mounts when strict physical erasure is required.
//   - Growing a pollinated flower diverges its local rootKey from the peer's
//     until peers re-pollinate or establish a fresh task root.
//
// Zero runtime dependencies; imports no `node:crypto` and names no algorithms.

import { existsSync, statSync, openSync, writeSync, fsyncSync, closeSync } from "node:fs";
import { grow } from "../keyflower.mjs";
import { randomBytes } from "../src/suite.mjs";
import { unlinkIfExists } from "../src/fs.mjs";

// Best-effort overwrite of a regular file with zero bytes prior to unlinking.
// Never throws if the file does not exist; refuses non-regular files.
export function scrubAndUnlink(filePath) {
  if (!filePath || !existsSync(filePath)) return false;
  const st = statSync(filePath);
  if (!st.isFile()) {
    throw new Error(`refusing to scrub non-regular path: ${filePath}`);
  }
  if (st.size > 0) {
    let fd = null;
    try {
      fd = openSync(filePath, "r+");
      const zeros = Buffer.alloc(Math.min(st.size, 64 * 1024));
      let remaining = st.size;
      let offset = 0;
      while (remaining > 0) {
        const chunk = remaining >= zeros.length ? zeros : zeros.subarray(0, remaining);
        writeSync(fd, chunk, 0, chunk.length, offset);
        offset += chunk.length;
        remaining -= chunk.length;
      }
      fsyncSync(fd);
    } finally {
      if (fd !== null) closeSync(fd);
    }
  }
  unlinkIfExists(filePath);
  return true;
}

// Build a domain-separated epoch rotation tap that ALWAYS includes 32 bytes of
// fresh CSPRNG entropy alongside the optional task/tenant label so a predictable
// label never replaces fresh randomness.
export function makeEpochTap({ task = null, tenant = null } = {}) {
  const parts = [randomBytes(32)];
  if (tenant != null && String(tenant).length > 0) {
    parts.push(Buffer.from(`tenant:${String(tenant)}\0`, "utf8"));
  }
  if (task != null && String(task).length > 0) {
    parts.push(Buffer.from(`task:${String(task)}\0`, "utf8"));
  }
  return Buffer.concat(parts);
}

// Rotate a flower forward between sensitive agent tasks or tenants and retire
// any specified task-scoped session + checkpoint files.
export function rotateTaskEpoch(flower, {
  generations = 1,
  task = null,
  tenant = null,
  retireSessions = [],
} = {}) {
  if (!flower || !Buffer.isBuffer(flower.rootKey)) {
    throw new TypeError("rotateTaskEpoch requires a flower object");
  }
  if (!Number.isInteger(generations) || generations <= 0) {
    throw new RangeError("generations must be a positive integer");
  }
  if (!Array.isArray(retireSessions)) {
    throw new TypeError("retireSessions must be an array of session file paths");
  }

  const fromGeneration = flower.generation;
  const taps = [makeEpochTap({ task, tenant })];
  for (let i = 1; i < generations; i++) taps.push(randomBytes(32));
  grow(flower, taps, generations);

  const retiredFiles = [];
  for (const sessionPath of retireSessions) {
    if (typeof sessionPath !== "string" || !sessionPath.trim()) continue;
    for (const candidate of [sessionPath, `${sessionPath}.ckpt`]) {
      if (scrubAndUnlink(candidate)) retiredFiles.push(candidate);
    }
  }

  return {
    fromGeneration,
    toGeneration: flower.generation,
    task: task ?? null,
    tenant: tenant ?? null,
    retiredFiles,
  };
}
