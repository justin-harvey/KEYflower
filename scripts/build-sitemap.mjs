// Writes site/sitemap.xml and site/robots.txt from the pages in site/.
// A page with <meta name="robots" content="noindex"> is left out. It stays
// allowed in robots.txt, because a search engine has to read the page to see that.
//
//   node scripts/build-sitemap.mjs           (part of wiki:build and setup:build)
//   node scripts/build-sitemap.mjs --check   (part of wiki:check and setup:check)

import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
export const ORIGIN = "https://keyf1ower.netlify.app";
const DIRS = ["", "setup", "wiki"]; // site/flowers/ holds scenes that other pages embed

export function buildSitemap(root = ROOT) {
  const urls = [], hidden = [];
  for (const dir of DIRS) {
    for (const f of readdirSync(join(root, "site", dir)).filter((n) => n.endsWith(".html")).sort()) {
      const page = [dir, f === "index.html" ? "" : f.slice(0, -5)].filter((x, i) => x || i).join("/"); // the site's own links have no .html
      const noindex = /<meta\s+name="robots"\s+content="[^"]*noindex/i.test(readFileSync(join(root, "site", dir, f), "utf8"));
      (noindex ? hidden : urls).push(`${ORIGIN}/${page}`);
    }
  }
  return {
    urls, hidden,
    files: new Map([
      ["sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.map((u) => `  <url><loc>${u}</loc></url>`).join("\n")}\n</urlset>\n`],
      ["robots.txt", `User-agent: *\nAllow: /\n\nSitemap: ${ORIGIN}/sitemap.xml\n`],
    ]),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { files, urls } = buildSitemap();
  const stale = [...files].filter(([f, text]) => { const p = join(ROOT, "site", f); return !existsSync(p) || readFileSync(p, "utf8") !== text; });
  if (process.argv.includes("--check")) {
    for (const [f] of stale) console.error(`site/${f} is out of date: run npm run wiki:build and commit the result.`);
    if (stale.length) process.exit(1);
    console.log(`sitemap:check ok (${urls.length} pages)`);
  } else {
    for (const [f, text] of stale) writeFileSync(join(ROOT, "site", f), text);
    console.log(`sitemap: ${urls.length} pages`);
  }
}
