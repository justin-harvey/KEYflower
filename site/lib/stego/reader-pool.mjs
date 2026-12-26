// Hidden bouquets: read several bouquets of one picture at once.
//
// A picture holds 6 to 9 bouquets and each is read on its own, so a device
// with several cores can share them out. The helper threads run
// serveReader() below: site/setup/hidden-bouquet-reader.mjs in a browser,
// stego-read-worker.mjs in Node. `spawn` starts one:
//   spawn() -> { post(message), listen(onMessage, onFailure), stop() }
// A device that cannot start helpers reads one bouquet after another instead
// (picture.mjs), with the same result.

import { createStillRenderer } from "../../flowers/lib/engine.mjs";
import { REGISTRY } from "../../flowers/lib/registry.mjs";
import { exactStall, withinDrawings } from "../../flowers/lib/reader.mjs";
import { robustStall } from "../../flowers/lib/robust.mjs";

// Each helper holds the picture and its own drawings (about 150 MB), so
// the number is capped however many cores there are.
export const MAX_READERS = 4;
/** Helpers to use on a device with `cores` cores: one is left free, if there are more than two. */
export const readersFor = (cores) => Math.min(MAX_READERS, cores > 2 ? cores - 1 : Math.max(1, cores | 0));

export function createReaderPool({ size, spawn }) {
  return {
    size,
    /** results[b] for every bouquet read; stops early past maxUnread unread ones,
     *  or with one bouquet still open when enough(results) says so. */
    read({ count, maxUnread, maxRenders, report, enough, ...job }) {
      const results = new Array(count), drawn = new Array(count).fill(0), helpers = [];
      let next = 0, finished = 0, unread = 0;
      return new Promise((resolve, reject) => {
        const tell = () => report(finished, drawn.reduce((a, b) => a + b, 0));
        const give = (h) => { if (next < count) h.post({ type: "read", b: next++, maxRenders }); };
        const onMessage = (h, m) => {
          if (m.type === "progress") { drawn[m.b] = m.renders; tell(); return; }
          if (m.type === "error") { reject(Object.assign(new Error(m.message), { code: m.code })); return; }
          results[m.b] = m.res; drawn[m.b] = m.res.renders; finished++;
          if (!m.res.ok) unread++;
          if (finished === count || unread > maxUnread) resolve(results);
          else {
            tell(); give(h);
            if (enough && !unread && finished === count - 1) Promise.resolve(enough(results.slice())).then((yes) => { if (yes) resolve(results.slice()); }, reject);
          }
        };
        const onFailure = () => reject(Object.assign(new Error("a reading helper stopped"), { code: "STEGO_POOL" }));
        try {
          for (let i = 0; i < Math.min(size, count); i++) {
            const h = spawn();
            helpers.push(h);
            h.listen((m) => onMessage(h, m), onFailure);
            h.post({ type: "open", job });
            give(h);
          }
        } catch { onFailure(); }
      }).finally(() => { for (const h of helpers) h.stop(); });
    },
  };
}

const PROGRESS_EVERY = 25;   // drawings between two progress messages

/** The helper's side: answer "open" and "read" messages with post(). */
export function serveReader(post) {
  let stall = null;
  return async ({ type, job, b, maxRenders }) => {
    try {
      if (type === "open") {
        const { kind, img, stems, counts, opts } = job;
        stall = createStillRenderer(REGISTRY).then((renderer) => (kind === "exact" ? exactStall(img, { renderer, stems }) : robustStall(img, { renderer, stems, counts, ...opts })));
        stall.catch(() => {});   // reported by the read that follows
        return;
      }
      const s = await stall;
      const res = await withinDrawings(maxRenders, (k) => { if (k % PROGRESS_EVERY === 0) post({ type: "progress", b, renders: k }); }, (onRender) => s.read(b, onRender));
      post({ type: "done", b, res });
    } catch (e) {
      post({ type: "error", message: e?.message || String(e), code: e?.code });
    }
  };
}
