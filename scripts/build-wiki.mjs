#!/usr/bin/env node
// build-wiki.mjs: render the KEYflower wiki (`site/wiki/`) from repo markdown.
//
//   npm run wiki:build    write site/wiki/ (and delete files it no longer makes)
//   npm run wiki:check    exit 1 if site/wiki/ is stale versus its sources
//
// Zero dependencies. The page list, nav order and sources live in
// wiki/manifest.json. The masthead and footer are lifted from site/index.html,
// so the wiki never drifts from the marketing nav (and a nav change shows up
// as a stale wiki in `wiki:check`). Output is committed, so Netlify keeps
// serving `site/` with no build step.
//
// Page status: "stub" renders a coming-soon body that still links to the
// source material; "live" renders the page's `sources` through wiki-md.mjs.
// Links between repo docs are rewritten to wiki URLs: a doc's "home" is the
// page that lists it in `sources` (or the override in manifest `homes`).
// Links to repo files with no wiki home go to GitHub.
//
// A source written `gen:<name>` is generated from the code by wiki-gen.mjs at
// build time (CLI reference, glossary, library API), so `wiki:check` also
// catches a page whose code changed under it.

import { readFileSync, writeFileSync, mkdirSync, readdirSync, existsSync, statSync, rmSync } from "node:fs";
import { join, dirname, posix } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { renderMarkdown, escapeHtml, escapeAttr } from "./wiki-md.mjs";
import { GENERATORS } from "./wiki-gen.mjs";

export const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT_DIR = "site/wiki";
const SLUG_RE = /^[a-z0-9][a-z0-9-]*$/;

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

export function loadManifest(root = ROOT) {
  return JSON.parse(readFileSync(join(root, "wiki", "manifest.json"), "utf8"));
}

/** Flatten sections into pages, each carrying its section title. */
export function pagesOf(manifest) {
  return manifest.sections.flatMap((s) => s.pages.map((p) => ({ ...p, section: s.title })));
}

/** Validate the manifest; returns a list of problems (empty when clean). */
export function validateManifest(manifest, root = ROOT) {
  const errs = [];
  const pages = pagesOf(manifest);
  const seen = new Set();
  if (!pages.some((p) => p.slug === "index")) errs.push('no page with slug "index"');
  for (const p of pages) {
    if (!SLUG_RE.test(p.slug || "")) errs.push(`bad slug ${JSON.stringify(p.slug)}`);
    if (seen.has(p.slug)) errs.push(`duplicate slug ${p.slug}`);
    seen.add(p.slug);
    if (!p.title) errs.push(`${p.slug}: missing title`);
    if (!p.summary) errs.push(`${p.slug}: missing summary`);
    if (!["stub", "live"].includes(p.status)) errs.push(`${p.slug}: status must be "stub" or "live"`);
    if (p.status === "live" && !(p.sources || []).length) errs.push(`${p.slug}: a live page needs sources`);
    for (const s of p.sources || []) {
      if (isGen(s)) { if (!GENERATORS[s.slice(4)]) errs.push(`${p.slug}: unknown generator ${s}`); }
      else if (!existsSync(join(root, s))) errs.push(`${p.slug}: source ${s} does not exist`);
    }
  }
  for (const [file, slug] of Object.entries(manifest.homes || {})) {
    if (!seen.has(slug)) errs.push(`homes: ${file} points at unknown page ${slug}`);
  }
  try { buildLinkMap(manifest); } catch (e) { errs.push(e.message); }
  return errs;
}

export const isGen = (s) => s.startsWith("gen:");

/** Map each repo doc to the wiki page that is its home. */
export function buildLinkMap(manifest) {
  const map = new Map(Object.entries(manifest.homes || {}));
  for (const p of pagesOf(manifest)) {
    for (const s of p.sources || []) {
      if (isGen(s) || (manifest.homes && s in manifest.homes)) continue;
      if (map.has(s) && map.get(s) !== p.slug) {
        throw new Error(`${s} is a source of both ${map.get(s)} and ${p.slug}; pick one in manifest "homes"`);
      }
      map.set(s, p.slug);
    }
  }
  return map;
}

export const pageFile = (slug) => `${slug}.html`;

/**
 * Build the href resolver for links found inside one source doc.
 * @param {string} sourcePath repo-relative path of the doc being rendered
 * @returns {{ resolve: (href: string) => string, broken: string[] }}
 */
export function makeResolver(sourcePath, manifest, linkMap = buildLinkMap(manifest), root = ROOT) {
  const broken = [];
  const base = `${manifest.repo}`;
  const branch = manifest.branch || "main";
  function resolve(href) {
    if (!href || href.startsWith("#") || href.startsWith("//")) return href;
    const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(href)?.[1].toLowerCase();
    if (scheme) {
      // setup:SLUG only means something in the setup guides (build-setup.mjs)
      if (!["https", "http", "mailto"].includes(scheme)) broken.push(href);
      return href;
    }
    const hashAt = href.indexOf("#");
    const path = hashAt < 0 ? href : href.slice(0, hashAt);
    const hash = hashAt < 0 ? "" : href.slice(hashAt);
    const target = posix.normalize(posix.join(posix.dirname(sourcePath), decodeURIComponent(path))).replace(/\/$/, "");
    if (target.startsWith("..")) { broken.push(href); return href; }
    if (linkMap.has(target)) return pageFile(linkMap.get(target)) + hash;
    // A hand-written page may link a sibling wiki page by its slug
    // (`keys-and-files.md`) before that page has a source file of its own.
    const sibling = /^wiki\/pages\/([a-z0-9-]+)\.md$/.exec(target);
    if (sibling && pagesOf(manifest).some((p) => p.slug === sibling[1])) return pageFile(sibling[1]) + hash;
    const abs = join(root, target);
    if (!existsSync(abs)) { broken.push(href); return `${base}/blob/${branch}/${target}${hash}`; }
    if (target.startsWith("site/") && statSync(abs).isFile()) return `../${target.slice(5)}${hash}`;
    return `${base}/${statSync(abs).isDirectory() ? "tree" : "blob"}/${branch}/${target}${hash}`;
  }
  return { resolve, broken };
}

// ---------------------------------------------------------------------------
// Page chrome (lifted from the marketing landing page)
// ---------------------------------------------------------------------------

function relink(html) {
  return html
    .replace(/\saria-current="page"/g, "")
    .replace(/href="([^"]+)"/g, (m, h) => {
      if (/^([a-z][a-z0-9+.-]*:|#|\/\/)/i.test(h)) return m;
      if (h.startsWith("wiki/")) return `href="${h.slice(5)}"`;
      return `href="../${h}"`;
    });
}

export function extractChrome(root = ROOT) {
  const landing = readFileSync(join(root, "site", "index.html"), "utf8");
  const nav = landing.match(/<nav class="kf-nav"[\s\S]*?<\/nav>/);
  const foot = landing.match(/<footer class="kf-foot">[\s\S]*?<\/footer>/);
  if (!nav || !foot) throw new Error("site/index.html: masthead or footer not found");
  const docs = '<a href="index.html">Docs</a>';
  const navHtml = relink(nav[0]);
  if (!navHtml.includes(docs)) throw new Error('site/index.html: masthead has no Docs link to "wiki/index.html"');
  return {
    nav: navHtml.replace(docs, '<a href="index.html" aria-current="page">Docs</a>'),
    footer: relink(foot[0]),
  };
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

function sideNav(manifest, current) {
  return manifest.sections.map((s) => {
    const items = s.pages.map((p) => {
      const cur = p.slug === current ? ' aria-current="page"' : "";
      const tag = p.status === "stub" ? ' <span class="wiki-soon" title="Coming soon">soon</span>' : "";
      return `        <li><a href="${pageFile(p.slug)}"${cur}>${escapeHtml(p.title)}</a>${tag}</li>`;
    }).join("\n");
    return `      <p class="wiki-side-title">${escapeHtml(s.title)}</p>\n      <ul>\n${items}\n      </ul>`;
  }).join("\n");
}

function sourceLink(manifest, file) {
  return `${manifest.repo}/blob/${manifest.branch || "main"}/${file}`;
}

function stubBody(page, manifest) {
  const parts = [
    '<div class="wiki-callout">',
    '  <p class="wiki-tag">Coming soon</p>',
    "  <p>This page is being written. Until it lands, the material it will be built from is linked below, so nothing here is a dead end.</p>",
    "</div>",
  ];
  if ((page.sources || []).length) {
    parts.push('<h2 id="source-material">Source material<a class="anchor" href="#source-material" aria-label="Link to this section">#</a></h2>', "<ul>");
    for (const s of page.sources.flatMap(genFiles)) parts.push(`  <li><a href="${escapeAttr(sourceLink(manifest, s))}" rel="noopener"><code>${escapeHtml(s)}</code></a> on GitHub</li>`);
    parts.push("</ul>");
  }
  if ((page.from || []).length) {
    parts.push('<h2 id="on-the-site-today">On the site today<a class="anchor" href="#on-the-site-today" aria-label="Link to this section">#</a></h2>', "<ul>");
    for (const f of page.from) {
      const ext = /^https?:/.test(f.href) ? ' rel="noopener"' : "";
      parts.push(`  <li><a href="${escapeAttr(f.href)}"${ext}>${escapeHtml(f.label)}</a></li>`);
    }
    parts.push("</ul>");
  }
  return parts.join("\n");
}

// True when a markdown source has an H1 outside fenced code (a `# comment`
// line inside a bash block is not a heading).
export function hasH1(md) {
  return /^#\s/m.test(md.replace(/^(```|~~~)[^\n]*\n[\s\S]*?^\1[^\n]*$/gm, ""));
}

// The files a source stands for on GitHub: itself, or a generator's inputs.
const genFiles = (s) => (isGen(s) ? [...GENERATORS[s.slice(4)].from.filter((f) => !f.includes("*")), "scripts/wiki-gen.mjs"] : [s]);

function liveBody(page, manifest, linkMap, root, problems) {
  const ids = new Map();
  const headings = [];
  const multi = page.sources.length > 1;
  const html = page.sources.map((src) => {
    // A generated source renders as if it were the page's own markdown file,
    // so its relative links resolve like a hand-written page's.
    const file = isGen(src) ? `wiki/pages/${page.slug}.md` : src;
    let md = isGen(src) ? GENERATORS[src.slice(4)].render(root) : readFileSync(join(root, file), "utf8");
    // One source: its H1 is the page title, so drop it. Several: each source's
    // H1 becomes a section heading (everything shifts down one level).
    if (!multi) md = md.replace(/^(---\n[\s\S]*?\n---\n)?\s*# [^\n]*\n/, "$1");
    const { resolve, broken } = makeResolver(file, manifest, linkMap, root);
    const out = renderMarkdown(md, {
      resolveHref: resolve,
      headingOffset: multi && hasH1(md) ? 1 : 0,
      ids,
      onHeading: (h) => headings.push(h),
    });
    for (const b of broken) problems.push(`${page.slug}: ${file} links to missing ${b}`);
    return `<div class="wiki-source" data-source="${escapeAttr(src)}">\n${out}\n</div>`;
  }).join("\n");
  // List H2s; a page with fewer than three (typically several sources, whose
  // H1s became H2s) lists H3s under them too, so long pages still get a map.
  let toc = headings.filter((h) => h.level === 2);
  if (toc.length < 3) toc = headings.filter((h) => h.level === 2 || h.level === 3);
  const tocHtml = toc.length >= 3
    ? `<nav class="wiki-toc" aria-label="On this page"><p class="wiki-side-title">On this page</p><ul>\n${toc.map((h) => `  <li${h.level === 3 ? ' class="sub"' : ""}><a href="#${escapeAttr(h.id)}">${escapeHtml(h.text)}</a></li>`).join("\n")}\n</ul></nav>\n`
    : "";
  const files = [...new Set(page.sources.flatMap(genFiles))];
  const src = files.map((s) => `<a href="${escapeAttr(sourceLink(manifest, s))}" rel="noopener"><code>${escapeHtml(s)}</code></a>`).join(", ");
  const verb = page.sources.some(isGen) ? "Generated from" : "Rendered from";
  return `${tocHtml}${html}\n<p class="wiki-from">${verb} ${src} on GitHub.</p>`;
}

function wikiMap(manifest) {
  const blocks = manifest.sections.map((s) => {
    const items = s.pages.filter((p) => p.slug !== "index").map((p) =>
      `    <li><a href="${pageFile(p.slug)}">${escapeHtml(p.title)}</a><span>${escapeHtml(p.summary)}</span></li>`).join("\n");
    return items ? `  <div class="wiki-map-group">\n    <h3>${escapeHtml(s.title)}</h3>\n    <ul>\n${items}\n    </ul>\n  </div>` : "";
  }).filter(Boolean).join("\n");
  return `<h2 id="wiki-map">Everything in the wiki<a class="anchor" href="#wiki-map" aria-label="Link to this section">#</a></h2>\n<div class="wiki-map">\n${blocks}\n</div>`;
}

// Wrap every code block so kf-page.js can give it a Copy button.
function addCopyButtons(html) {
  let n = 0;
  return html.replace(/<pre>([\s\S]*?)<\/pre>/g, (_, body) => {
    const id = `code-${++n}`;
    return `<div class="wiki-code" id="${id}"><button class="copy" type="button" data-copy-target="${id}">Copy</button><pre>${body}</pre></div>`;
  });
}

export function renderPage(page, manifest, { chrome, linkMap, root = ROOT, problems = [] }) {
  const pages = pagesOf(manifest);
  const idx = pages.findIndex((p) => p.slug === page.slug);
  const prev = pages[idx - 1], next = pages[idx + 1];
  let body = page.status === "live" ? liveBody(page, manifest, linkMap, root, problems) : stubBody(page, manifest);
  if (page.layout === "home") body += `\n${wikiMap(manifest)}`;
  body = addCopyButtons(body);
  const pager = [
    prev ? `<a class="prev" href="${pageFile(prev.slug)}"><span>Previous</span>${escapeHtml(prev.title)}</a>` : "<span></span>",
    next ? `<a class="next" href="${pageFile(next.slug)}"><span>Next</span>${escapeHtml(next.title)}</a>` : "<span></span>",
  ].join("\n    ");
  const title = page.slug === "index" ? manifest.title : `${page.title} · ${manifest.title}`;
  const crumb = page.slug === "index"
    ? '<a href="../index.html">KEYflower</a> / Wiki'
    : `<a href="../index.html">KEYflower</a> / <a href="index.html">Wiki</a> / ${escapeHtml(page.section)}`;
  const side = sideNav(manifest, page.slug);

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(title)}</title>
<meta name="description" content="${escapeAttr(page.summary)}" />
${page.noindex ? '<meta name="robots" content="noindex" />\n' : ""}<meta name="generator" content="scripts/build-wiki.mjs (do not edit by hand, run npm run wiki:build)" />
<link rel="icon" type="image/svg+xml" href="../favicon.svg" />
<link rel="stylesheet" href="../brand.css" />
<link rel="stylesheet" href="../kf-page.css" />
<link rel="stylesheet" href="../wiki.css" />
<script src="../kf-page.js" defer></script>
</head>
<body class="wiki" data-wiki-page="${escapeAttr(page.slug)}" data-wiki-status="${escapeAttr(page.status)}">

  <div class="scrollrail" id="scrollrail" aria-hidden="true"><div class="thumb"></div></div>

  ${chrome.nav}

  <header class="page-hero wiki-hero">
    <div class="page-hero-inner">
      <p class="crumb">${crumb}</p>
      <h1>${escapeHtml(page.title)}</h1>
      <p class="lede">${escapeHtml(page.summary)}</p>
    </div>
  </header>

  <div class="wiki-shell">
    <details class="wiki-menu">
      <summary>Wiki menu</summary>
      <nav class="wiki-nav" aria-label="Wiki pages (compact)">
${side}
      </nav>
    </details>
    <aside class="wiki-side">
      <nav class="wiki-nav" aria-label="Wiki pages">
${side}
      </nav>
    </aside>
    <main class="wiki-main">
      <article class="wiki-doc">
${body}
      </article>
      <nav class="wiki-pager" aria-label="Previous and next page">
    ${pager}
      </nav>
    </main>
  </div>

  ${chrome.footer}
</body>
</html>
`;
}

/** Render the whole wiki in memory: Map of path under site/wiki/ → HTML. */
export function buildWiki(root = ROOT, manifest = loadManifest(root)) {
  const problems = validateManifest(manifest, root);
  if (problems.length) return { files: new Map(), problems };
  const chrome = extractChrome(root);
  const linkMap = buildLinkMap(manifest);
  const files = new Map();
  for (const page of pagesOf(manifest)) {
    files.set(pageFile(page.slug), renderPage(page, manifest, { chrome, linkMap, root, problems }));
  }
  return { files, problems };
}

function listOut(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { recursive: true }).filter((f) => statSync(join(dir, f)).isFile()).map((f) => f.split("\\").join("/"));
}

/** Compare a build against site/wiki/ on disk. */
export function diffWiki(files, root = ROOT) {
  const dir = join(root, OUT_DIR);
  const onDisk = listOut(dir);
  const missing = [...files.keys()].filter((f) => !onDisk.includes(f));
  const stale = [...files.keys()].filter((f) => onDisk.includes(f) && readFileSync(join(dir, f), "utf8") !== files.get(f));
  const orphans = onDisk.filter((f) => !files.has(f));
  return { missing, stale, orphans, clean: !missing.length && !stale.length && !orphans.length };
}

function main(argv) {
  const check = argv.includes("--check");
  const { files, problems } = buildWiki();
  if (problems.length) {
    for (const p of problems) console.error(`wiki: ${p}`);
    process.exit(1);
  }
  const dir = join(ROOT, OUT_DIR);
  if (check) {
    const d = diffWiki(files);
    if (d.clean) { console.log(`wiki:check ok (${files.size} pages up to date)`); return; }
    for (const f of d.missing) console.error(`wiki:check missing  site/wiki/${f}`);
    for (const f of d.stale) console.error(`wiki:check stale    site/wiki/${f}`);
    for (const f of d.orphans) console.error(`wiki:check orphan   site/wiki/${f}`);
    console.error("site/wiki/ is out of date: run npm run wiki:build and commit the result.");
    process.exit(1);
  }
  mkdirSync(dir, { recursive: true });
  const { orphans } = diffWiki(files);
  for (const f of orphans) rmSync(join(dir, f));
  for (const [f, html] of files) writeFileSync(join(dir, f), html);
  console.log(`wiki:build wrote ${files.size} pages to ${OUT_DIR}/${orphans.length ? `, removed ${orphans.length} orphan(s)` : ""}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main(process.argv.slice(2));
