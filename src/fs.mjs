// Shared filesystem helpers. No crypto here — this module names no algorithms
// and imports no `node:crypto`, so it is safe for both library and CLI code
// under the crypto-agility gate (test/run.mjs §0: only src/suite.mjs may touch
// node:crypto or algorithm literals).

import { writeFileSync, mkdirSync, renameSync, unlinkSync } from "node:fs";
import { dirname } from "node:path";

// Crash-safe write: stage the bytes in a sibling temp file in the SAME directory,
// then renameSync over the target. On any POSIX filesystem the rename is atomic,
// so `file` is only ever the previous complete blob or the new complete blob —
// never a truncated half-write. The temp name carries the pid so two processes
// touching one path don't collide, and it is unlinked on error so a failed write
// leaves no stray file. Callers that hold live key material pass mode 0600; the
// default stays 0600 even when `file` did not exist before.
export function writeAtomic(file, data, mode = 0o600) {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  try {
    writeFileSync(tmp, data, { mode });
    renameSync(tmp, file);
  } catch (err) {
    try { unlinkSync(tmp); } catch {}
    throw err;
  }
}
