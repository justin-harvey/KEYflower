// Reading hidden bouquets on several cores in Node (kf bouquet reveal).
// This file is both sides: imported, it gives nodeReaderPool(); started as a
// worker thread, it reads one bouquet at a time. It sees the picture, no key.

import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { availableParallelism } from "node:os";
import { createReaderPool, readersFor, serveReader } from "./site/lib/stego/reader-pool.mjs";

const ROLE = "kf-bouquet-reader";

/** A pool for readPicture({ pool }), or null where one reader is all that fits. */
export function nodeReaderPool({ size = readersFor(availableParallelism()) } = {}) {
  if (size < 2) return null;
  return createReaderPool({
    size,
    spawn() {
      const w = new Worker(new URL(import.meta.url), { workerData: ROLE, resourceLimits: { maxOldGenerationSizeMb: 512, maxYoungGenerationSizeMb: 24 } });
      let stopped = false;
      return {
        post: (m) => w.postMessage(m),
        listen(onMessage, onFailure) { w.on("message", onMessage); w.on("error", () => { if (!stopped) onFailure(); }); w.on("exit", () => { if (!stopped) onFailure(); }); },
        stop() { stopped = true; w.terminate(); },
      };
    },
  });
}

if (!isMainThread && workerData === ROLE) {
  const handle = serveReader((m) => parentPort.postMessage(m));
  parentPort.on("message", handle);
}
