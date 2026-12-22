#!/usr/bin/env node
// build-setup.mjs: render the KEYflower setup portal (`site/setup/`) from
// task guides written in markdown.
//
//   npm run setup:build    write the guide pages under site/setup/
//   npm run setup:check    exit 1 if a guide page is stale versus its source
//
// Zero dependencies. Same idea as build-wiki.mjs (whose markdown renderer it
// reuses), with an app-like shell instead of the reading layout: a numbered
// task list on the left, one task per page, "Mark as done" progress kept in
// the browser, and a Next button.
//
// setup/manifest.json lists the tasks. A task is either a `guide` (rendered
// from `setup/pages/<slug>.md`, optionally followed by a trusted widget from
// `setup/widgets/`) or a `tool`: a hand-written interactive page that already
// lives in site/setup/ (the pairing tool, the garden view). Tools appear in
// the task list but the build never writes or deletes them.
//
// Links inside a guide use short schemes, checked at build time:
//   wiki:SLUG[#id]   a wiki page (must exist in wiki/manifest.json)
//   setup:SLUG[#id]  another portal task
//   site:PAGE[#id]   a marketing page or file under site/
//   repo:PATH[#id]   a file or folder in the repo, linked on GitHub
// Plain http(s) links pass through. Anything else is a build error, so a
// guide can never ship a dead link.

import { readFileSync, writeFileSync, mkdirSync, readdirSync, existsSync, statSync, rmSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { renderMarkdown, escapeHtml, escapeAttr } from "./wiki-md.mjs";
import { loadManifest as loadWikiManifest, pagesOf as wikiPagesOf } from "./build-wiki.mjs";

export const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT_DIR = "site/setup";
const SLUG_RE = /^[a-z0-9][a-z0-9-]*$/;

export function loadManifest(root = ROOT) {
  return JSON.parse(readFileSync(join(root, "setup", "manifest.json"), "utf8"));
}

/** Flatten sections into tasks, numbered in order, each carrying its section. */
export function tasksOf(manifest) {
  let n = 0;
  return manifest.sections.flatMap((s) => s.tasks.map((t) => ({ ...t, section: s.title, n: t.slug === "index" ? 0 : ++n })));
}

export const taskFile = (t) => (t.kind === "tool" ? t.file : `${t.slug}.html`);
export const guideSource = (t) => `setup/pages/${t.slug}.md`;

export function validateManifest(manifest, root = ROOT) {
  const errs = [];
  const tasks = tasksOf(manifest);
  const seen = new Set();
  const files = new Set();
  if (!tasks.some((t) => t.slug === "index")) errs.push('no task with slug "index"');
  for (const t of tasks) {
    if (!SLUG_RE.test(t.slug || "")) errs.push(`bad slug ${JSON.stringify(t.slug)}`);
    if (seen.has(t.slug)) errs.push(`duplicate slug ${t.slug}`);
    seen.add(t.slug);
    if (!t.title) errs.push(`${t.slug}: missing title`);
    if (!t.summary) errs.push(`${t.slug}: missing summary`);
    if (!["guide", "tool"].includes(t.kind)) errs.push(`${t.slug}: kind must be "guide" or "tool"`);
    const file = taskFile(t);
    if (files.has(file)) errs.push(`${t.slug}: ${file} is used twice`);
    files.add(file);
    if (t.kind === "tool") {
      if (!/^[a-z0-9-]+\.html$/.test(t.file || "")) errs.push(`${t.slug}: a tool needs file: "<name>.html"`);
      else if (!existsSync(join(root, OUT_DIR, t.file))) errs.push(`${t.slug}: tool page site/setup/${t.file} does not exist`);
    } else if (!existsSync(join(root, guideSource(t)))) {
      errs.push(`${t.slug}: guide source ${guideSource(t)} does not exist`);
    }
    if (t.widget && !existsSync(join(root, "setup", "widgets", t.widget))) errs.push(`${t.slug}: widget setup/widgets/${t.widget} does not exist`);
    for (const need of t.needs || []) if (!tasks.some((x) => x.slug === need)) errs.push(`${t.slug}: needs unknown task ${need}`);
  }
  return errs;
}

// ---------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------

const hasId = (file, id) => existsSync(file) && readFileSync(file, "utf8").includes(`id="${id}"`);

export function makeResolver(manifest, root = ROOT, wiki = loadWikiManifest(root)) {
  const broken = [];
  const wikiLive = new Set(wikiPagesOf(wiki).filter((p) => p.status === "live").map((p) => p.slug));
  const tasks = new Map(tasksOf(manifest).map((t) => [t.slug, t]));
  const repo = `${manifest.repo}`;
  const branch = manifest.branch || "main";
  function split(rest) {
    const at = rest.indexOf("#");
    return at < 0 ? [rest, ""] : [rest.slice(0, at), rest.slice(at)];
  }
  function resolve(href) {
    if (!href || href.startsWith("#") || /^https?:\/\//.test(href)) return href;
    const m = /^(wiki|setup|site|repo):(.*)$/.exec(href);
    if (!m) { broken.push(href); return href; }
    const [path, hash] = split(m[2]);
    if (m[1] === "wiki") {
      if (!wikiLive.has(path)) broken.push(href);
      else if (hash && !hasId(join(root, "site", "wiki", `${path}.html`), hash.slice(1))) broken.push(href);
      return `../wiki/${path}.html${hash}`;
    }
    if (m[1] === "setup") {
      const t = tasks.get(path);
      if (!t) { broken.push(href); return href; }
      return `${taskFile(t)}${hash}`;
    }
    if (m[1] === "site") {
      if (!existsSync(join(root, "site", path))) broken.push(href);
      return `../${path}${hash}`;
    }
    const abs = join(root, path);
    if (!existsSync(abs)) { broken.push(href); return href; }
    return `${repo}/${statSync(abs).isDirectory() ? "tree" : "blob"}/${branch}/${path}${hash}`;
  }
  return { resolve, broken };
}

// ---------------------------------------------------------------------------
// Chrome (masthead + footer lifted from the landing page)
// ---------------------------------------------------------------------------

function relink(html) {
  return html
    .replace(/\saria-current="page"/g, "")
    .replace(/href="([^"]+)"/g, (m, h) => {
      if (/^([a-z][a-z0-9+.-]*:|#|\/\/)/i.test(h)) return m;
      if (h.startsWith("setup/")) return `href="${h.slice(6)}"`;
      return `href="../${h}"`;
    });
}

export function extractChrome(root = ROOT) {
  const landing = readFileSync(join(root, "site", "index.html"), "utf8");
  const nav = landing.match(/<nav class="kf-nav"[\s\S]*?<\/nav>/);
  const foot = landing.match(/<footer class="kf-foot">[\s\S]*?<\/footer>/);
  if (!nav || !foot) throw new Error("site/index.html: masthead or footer not found");
  const link = '<a href="index.html">Set up</a>';
  const navHtml = relink(nav[0]);
  if (!navHtml.includes(link)) throw new Error('site/index.html: masthead has no Set up link to "setup/index.html"');
  return { nav: navHtml.replace(link, '<a href="index.html" aria-current="page">Set up</a>'), footer: relink(foot[0]) };
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

const pad = (n) => String(n).padStart(2, "0");
/** Tasks a reader can tick off: every guide except the home page. */
const countable = (t) => t.kind === "guide" && t.n > 0;

function taskList(manifest, current) {
  const all = tasksOf(manifest);
  return manifest.sections.map((s) => {
    const items = s.tasks.map((t) => {
      const full = all.find((x) => x.slug === t.slug);
      const cur = t.slug === current ? ' aria-current="page"' : "";
      const num = full.n ? `<span class="setup-n">${pad(full.n)}</span>` : '<span class="setup-n">&#8962;</span>';
      const tag = t.kind === "tool" ? ' <span class="setup-tag">tool</span>' : "";
      return `        <li data-task="${escapeAttr(t.slug)}"${countable(full) ? ' data-count="true"' : ""}><a href="${escapeAttr(taskFile(t))}"${cur}><span class="setup-check${countable(full) ? "" : " none"}" aria-hidden="true"></span>${num}<span class="setup-t">${escapeHtml(t.title)}</span>${tag}</a></li>`;
    }).join("\n");
    return `      <p class="setup-rail-title">${escapeHtml(s.title)}</p>\n      <ol class="setup-tasks">\n${items}\n      </ol>`;
  }).join("\n");
}

function addCopyButtons(html) {
  let n = 0;
  return html.replace(/<pre>([\s\S]*?)<\/pre>/g, (_, body) => {
    const id = `cmd-${++n}`;
    return `<div class="wiki-code" id="${id}"><button class="copy" type="button" data-copy-target="${id}">Copy</button><pre>${body}</pre></div>`;
  });
}

function taskMap(manifest) {
  const groups = manifest.sections.map((s) => {
    const items = s.tasks.filter((t) => t.slug !== "index").map((t) => {
      const full = tasksOf(manifest).find((x) => x.slug === t.slug);
      const tag = t.kind === "tool" ? ' <span class="setup-tag">tool</span>' : "";
      return `    <li data-task="${escapeAttr(t.slug)}"${countable(full) ? ' data-count="true"' : ""}><a href="${escapeAttr(taskFile(t))}"><span class="setup-check${countable(full) ? "" : " none"}" aria-hidden="true"></span><span class="setup-n">${pad(full.n)}</span>${escapeHtml(t.title)}</a>${tag}<span>${escapeHtml(t.summary)}</span></li>`;
    }).join("\n");
    return items ? `  <div class="setup-map-group">\n    <h3>${escapeHtml(s.title)}</h3>\n    <ul>\n${items}\n    </ul>\n  </div>` : "";
  }).filter(Boolean).join("\n");
  return `<h2 id="all-tasks">All tasks<a class="anchor" href="#all-tasks" aria-label="Link to this section">#</a></h2>\n<div class="setup-map">\n${groups}\n</div>`;
}

export function renderTask(task, manifest, { chrome, root = ROOT, problems = [], wiki } = {}) {
  const tasks = tasksOf(manifest);
  const idx = tasks.findIndex((t) => t.slug === task.slug);
  const next = tasks.slice(idx + 1).find(Boolean);
  const prev = idx > 0 ? tasks[idx - 1] : null;
  const { resolve, broken } = makeResolver(manifest, root, wiki);
  let body = renderMarkdown(readFileSync(join(root, guideSource(task)), "utf8").replace(/^\s*# [^\n]*\n/, ""), { resolveHref: resolve });
  for (const b of broken) problems.push(`${task.slug}: bad link ${b}`);
  // A trusted widget goes where the guide writes {{widget}} on its own line,
  // or at the end.
  if (task.widget) {
    const w = readFileSync(join(root, "setup", "widgets", task.widget), "utf8").trim();
    body = body.includes("<p>{{widget}}</p>") ? body.replace("<p>{{widget}}</p>", w) : `${body}\n${w}`;
  } else if (body.includes("{{widget}}")) problems.push(`${task.slug}: {{widget}} marker but no widget in the manifest`);
  if (task.slug === "index") body += `\n${taskMap(manifest)}`;
  body = addCopyButtons(body);

  const needs = (task.needs || []).map((s) => tasks.find((t) => t.slug === s));
  const meta = [
    task.time ? `<span><b>Time</b> ${escapeHtml(task.time)}</span>` : "",
    needs.length ? `<span><b>Do first</b> ${needs.map((t) => `<a href="${escapeAttr(taskFile(t))}">${escapeHtml(t.title)}</a>`).join(", ")}</span>` : "",
  ].filter(Boolean).join("\n        ");
  const step = task.n ? `Task ${pad(task.n)} of ${pad(tasks.filter((t) => t.n).length)} · ${escapeHtml(task.section)}` : "Setup portal";
  const title = task.slug === "index" ? manifest.title : `${task.title} · ${manifest.title}`;
  const total = tasks.filter(countable).length;
  const done = countable(task) ? `<button class="setup-done" type="button" data-task="${escapeAttr(task.slug)}" aria-pressed="false">Mark as done</button>` : "";
  const actions = [
    prev ? `<a class="setup-prev" href="${escapeAttr(taskFile(prev))}"><span>Previous</span>${escapeHtml(prev.title)}</a>` : "<span></span>",
    done || "<span></span>",
    next ? `<a class="setup-next" href="${escapeAttr(taskFile(next))}"><span>Next</span>${escapeHtml(next.title)} &rarr;</a>` : "<span></span>",
  ].join("\n        ");
  const rail = taskList(manifest, task.slug);

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(title)}</title>
<meta name="description" content="${escapeAttr(task.summary)}" />
${task.noindex ? '<meta name="robots" content="noindex" />\n' : ""}<meta name="generator" content="scripts/build-setup.mjs (do not edit by hand, run npm run setup:build)" />
<link rel="icon" type="image/svg+xml" href="../favicon.svg" />
<link rel="stylesheet" href="../brand.css" />
<link rel="stylesheet" href="../kf-page.css" />
<link rel="stylesheet" href="../wiki.css" />
<link rel="stylesheet" href="../setup.css" />
<script src="../kf-page.js" defer></script>
<script src="../setup.js" defer></script>
${task.script ? `<script type="module" src="${escapeAttr(task.script)}"></script>\n` : ""}</head>
<body class="setup" data-setup-task="${escapeAttr(task.slug)}" data-setup-kind="guide">

  ${chrome.nav}

  <div class="setup-app">
    <details class="setup-menu">
      <summary>Setup tasks <span class="setup-progress" data-setup-progress>0 of ${total} done</span></summary>
      <nav class="setup-rail-nav" aria-label="Setup tasks (compact)">
${rail}
      </nav>
    </details>
    <aside class="setup-rail">
      <p class="setup-rail-head"><a href="index.html">Setup portal</a> <span class="setup-progress" data-setup-progress>0 of ${total} done</span></p>
      <nav class="setup-rail-nav" aria-label="Setup tasks">
${rail}
      </nav>
    </aside>
    <main class="setup-main">
      <header class="setup-head">
        <p class="setup-step">${step}</p>
        <h1>${escapeHtml(task.title)}</h1>
        <p class="lede">${escapeHtml(task.summary)}</p>
        ${meta ? `<p class="setup-meta">\n        ${meta}\n        </p>` : ""}
      </header>
      <article class="wiki-doc setup-doc">
${body}
      </article>
      <nav class="setup-actions" aria-label="Task navigation">
        ${actions}
      </nav>
    </main>
  </div>

  ${chrome.footer}
</body>
</html>
`;
}

/** Render every guide in memory: Map of file name under site/setup/ → HTML. */
export function buildSetup(root = ROOT, manifest = loadManifest(root)) {
  const problems = validateManifest(manifest, root);
  if (problems.length) return { files: new Map(), problems };
  const chrome = extractChrome(root);
  const wiki = loadWikiManifest(root);
  const files = new Map();
  for (const t of tasksOf(manifest)) {
    if (t.kind === "guide") files.set(taskFile(t), renderTask(t, manifest, { chrome, root, problems, wiki }));
  }
  return { files, problems };
}

/** Generated files carry the generator meta tag; tools and widgets' scripts do not. */
const isGenerated = (html) => html.includes('content="scripts/build-setup.mjs');

export function diffSetup(files, root = ROOT) {
  const dir = join(root, OUT_DIR);
  const onDisk = existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith(".html")) : [];
  const missing = [...files.keys()].filter((f) => !onDisk.includes(f));
  const stale = [...files.keys()].filter((f) => onDisk.includes(f) && readFileSync(join(dir, f), "utf8") !== files.get(f));
  const orphans = onDisk.filter((f) => !files.has(f) && isGenerated(readFileSync(join(dir, f), "utf8")));
  return { missing, stale, orphans, clean: !missing.length && !stale.length && !orphans.length };
}

function main(argv) {
  const check = argv.includes("--check");
  const { files, problems } = buildSetup();
  if (problems.length) {
    for (const p of problems) console.error(`setup: ${p}`);
    process.exit(1);
  }
  const dir = join(ROOT, OUT_DIR);
  if (check) {
    const d = diffSetup(files);
    if (d.clean) { console.log(`setup:check ok (${files.size} guides up to date)`); return; }
    for (const f of d.missing) console.error(`setup:check missing  site/setup/${f}`);
    for (const f of d.stale) console.error(`setup:check stale    site/setup/${f}`);
    for (const f of d.orphans) console.error(`setup:check orphan   site/setup/${f}`);
    console.error("site/setup/ is out of date: run npm run setup:build and commit the result.");
    process.exit(1);
  }
  mkdirSync(dir, { recursive: true });
  const { orphans } = diffSetup(files);
  for (const f of orphans) rmSync(join(dir, f));
  for (const [f, html] of files) writeFileSync(join(dir, f), html);
  console.log(`setup:build wrote ${files.size} guides to ${OUT_DIR}/${orphans.length ? `, removed ${orphans.length} orphan(s)` : ""}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main(process.argv.slice(2));
