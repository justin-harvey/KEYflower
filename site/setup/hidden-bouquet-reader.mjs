// A helper of hidden-bouquet-worker.mjs: reads one bouquet at a time while
// others read the rest (site/lib/stego/reader-pool.mjs). It sees the picture
// and no key, and makes no network request beyond loading the site's modules.

import { serveReader } from "../lib/stego/reader-pool.mjs";

const handle = serveReader((m) => self.postMessage(m));
self.addEventListener("message", ({ data }) => handle(data));
