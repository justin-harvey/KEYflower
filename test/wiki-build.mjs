// wiki-build.mjs: checks for the zero-dependency wiki engine
// (scripts/wiki-md.mjs + scripts/build-wiki.mjs). `npm run test:wiki`.
//
//   1. Converter unit cases: every markdown feature the repo docs use.
//   2. Every repo doc renders without throwing, keeps its headings and tables,
//      escapes raw HTML, and leaves no unrendered `**`.
//   3. Manifest: valid, covers the whole SITE-WIKI-SPLIT wiki tree, link homes
//      are unambiguous.
//   4. Output: deterministic, `wiki:check` clean, every relative link in every
//      page resolves to a file under site/, no em dashes, chrome matches the
//      landing page.

import { readFileSync, readdirSync, existsSync } from "node:fs";
import { join, dirname, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { renderMarkdown, renderInline, slugify } from "../scripts/wiki-md.mjs";
import {
  loadManifest, validateManifest, pagesOf, buildLinkMap, makeResolver, buildWiki, diffWiki,
} from "../scripts/build-wiki.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
let pass = 0, fail = 0;
function check(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; console.error(`  FAIL ${name}${detail ? `: ${detail}` : ""}`); }
}
const md = (s, ctx) => renderMarkdown(s, ctx);

// ---------------------------------------------------------------------------
console.log("1. Converter");
{
  const h = md("# Title\n\n## 1. What we have, and the gap\n\n## Same\n\n## Same");
  check("ATX headings get GitHub-style ids", h.includes('<h1 id="title">') && h.includes('<h2 id="1-what-we-have-and-the-gap">'));
  check("duplicate heading ids are suffixed -1", h.includes('id="same"') && h.includes('id="same-1"'));
  check("headings carry a # anchor link", h.includes('<a class="anchor" href="#title"'));
  check("slugify keeps underscores, drops punctuation", slugify("`kf_pair` & --flags!") === "kf_pair----flags");
  check("heading offset demotes levels", md("# A", { headingOffset: 1 }).startsWith('<h2 id="a">'));

  check("front matter is stripped", !md("---\nname: x\n---\n\n# Hi").includes("name: x"));
  check("paragraph lines join into one <p>", md("one\ntwo\n\nthree") === "<p>one\ntwo</p>\n<p>three</p>");

  const ul = md("- a\n- b\n  - b1\n  - b2\n- c");
  check("nested bullet list", /<ul>\n<li>a<\/li>\n<li>b\n<ul>\n<li>b1<\/li>\n<li>b2<\/li>\n<\/ul><\/li>\n<li>c<\/li>\n<\/ul>/.test(ul), ul);
  check("tight list items have no <p>", !ul.includes("<p>"));
  const loose = md("- a\n\n- b");
  check("loose list items get <p>", loose.includes("<li><p>a</p></li>"), loose);
  const ol = md("3. three\n4. four");
  check("ordered list keeps its start number", ol.startsWith('<ol start="3">') && ol.includes("<li>four</li>"));
  const cont = md("1. Step one\n   continued here\n\n   ```bash\n   kf plant\n   ```\n2. Step two");
  check("list item holds a fenced block at its content column", cont.includes('<pre><code class="language-bash">kf plant</code></pre>') && (cont.match(/<li>/g) || []).length === 2 && cont.includes("<p>Step two</p>"), cont);
  const task = md("- [ ] todo\n- [x] done");
  check("task list items render disabled checkboxes", task.includes('<input type="checkbox" disabled /> todo') && task.includes('disabled checked /> done'));

  const tbl = md("| Name | Size |\n|:---|---:|\n| `a\\|b` | 1 |\n| **c** | 2 |");
  check("GFM table with alignment", tbl.includes('<th style="text-align:left">Name</th>') && tbl.includes('<td style="text-align:right">1</td>'), tbl);
  check("escaped pipe stays inside its cell", tbl.includes("><code>a|b</code></td>"), tbl);
  check("tables are wrapped so they scroll on phones", tbl.startsWith('<div class="wiki-table"><table>'));

  const code = md("```js\nconst x = a < b && c;\n```");
  check("fenced code escapes HTML and keeps the language", code === '<pre><code class="language-js">const x = a &lt; b &amp;&amp; c;</code></pre>', code);
  check("indented code block", md("text\n\n    raw <b>\n    two").includes("<pre><code>raw &lt;b&gt;\ntwo</code></pre>"));
  check("blockquote", md("> quoted *text*\n> more") === "<blockquote>\n<p>quoted <em>text</em>\nmore</p>\n</blockquote>");
  check("horizontal rule", md("a\n\n---\n\nb").includes("<hr />"));

  check("raw HTML is escaped, never passed through", md("<script>alert(1)</script> <b>x</b>") === "<p>&lt;script&gt;alert(1)&lt;/script&gt; &lt;b&gt;x&lt;/b&gt;</p>");
  check("existing entities are kept", renderInline("A &amp; B & C") === "A &amp; B &amp; C");
  check("bold, italic, strikethrough", renderInline("**b** *i* _u_ ~~s~~") === "<strong>b</strong> <em>i</em> <em>u</em> <del>s</del>");
  check("snake_case and 2*3*4 are not emphasis", renderInline("kf_pair_bundle and 2*3*4") === "kf_pair_bundle and 2*3*4");
  check("code spans are literal", renderInline("`**not bold** <x>`") === "<code>**not bold** &lt;x&gt;</code>");
  check("double-backtick code span", renderInline("`` a`b ``") === "<code>a`b</code>");
  check("backslash escapes", renderInline("\\*not\\* \\_x\\_") === "*not* _x_");
  check("link with title", renderInline('[a](https://x.test "T")') === '<a href="https://x.test" title="T" rel="noopener">a</a>');
  check("link text is rendered inline", renderInline("[`kf` **now**](#x)") === '<a href="#x"><code>kf</code> <strong>now</strong></a>');
  check("image inside a link (badge)", renderInline("[![npm](https://img.test/b.svg)](https://npm.test)") ===
    '<a href="https://npm.test" rel="noopener"><img src="https://img.test/b.svg" alt="npm" loading="lazy" /></a>');
  check("URL with parentheses", renderInline("[w](https://en.test/A_(b))").includes('href="https://en.test/A_(b)"'));
  check("bare URL autolink, trailing period excluded", renderInline("see https://x.test/a.") === 'see <a href="https://x.test/a" rel="noopener">https://x.test/a</a>.');
  check("angle autolink", renderInline("<https://x.test>") === '<a href="https://x.test" rel="noopener">https://x.test</a>');
  check("attribute values are escaped", renderInline('[x](a"b)').includes('href="a&quot;b"'));
}

// ---------------------------------------------------------------------------
console.log("\n2. Link rewriting");
{
  const manifest = loadManifest();
  const r = makeResolver("ERC3643-AGENT.md", manifest).resolve;
  check("doc link → its wiki home", r("./WIRE-FORMAT.md") === "wire-format.html");
  check("doc link keeps its #hash", r("CRYPTO.md#6-test-vectors") === "audit-pack.html#6-test-vectors");
  check("manifest homes override wins (CRYPTO.md → audit-pack)", r("CRYPTO.md") === "audit-pack.html");
  const sub = makeResolver("contracts/WALLET-FUJI-RUNBOOK.md", manifest).resolve;
  check("../ from a subfolder resolves against the source", sub("../AGENT-WALLET-THREAT-MODEL.md") === "agent-wallet-limits.html");
  check("unhomed repo file → GitHub blob", r("./LICENSE") === "https://github.com/justin-harvey/KEYflower/blob/main/LICENSE");
  check("repo folder → GitHub tree", r("./contracts/") === "https://github.com/justin-harvey/KEYflower/tree/main/contracts");
  check("file served from site/ → relative site link", r("./site/BRAND-GUIDE.md") === "../BRAND-GUIDE.md");
  check("absolute URLs and #anchors untouched", r("https://x.test/a.md") === "https://x.test/a.md" && r("#top") === "#top");
  const hand = makeResolver("wiki/pages/index.md", manifest);
  check("hand-written page links a sibling page by slug, even a stub", hand.resolve("relay.md#top") === "relay.html#top" && hand.broken.length === 0);
  hand.resolve("not-a-page.md");
  check("an unknown sibling slug is still reported as broken", hand.broken.includes("not-a-page.md"));
  const bad = makeResolver("README.md", manifest);
  bad.resolve("./NOPE.md");
  check("missing targets are reported as broken", bad.broken.includes("./NOPE.md"));
  const html = md("See [wire](./WIRE-FORMAT.md#prefixes).", { resolveHref: r });
  check("rewritten link lands in rendered HTML", html.includes('<a href="wire-format.html#prefixes">wire</a>'), html);
}

// ---------------------------------------------------------------------------
console.log("\n3. Every repo doc renders");
{
  const skip = new Set(["node_modules", ".git", "dist", "contracts/node_modules"]);
  const docs = [];
  (function walk(dir) {
    for (const e of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
      const rel = dir ? `${dir}/${e.name}` : e.name;
      if (skip.has(rel) || e.name === "node_modules" || e.name.startsWith(".")) continue;
      if (e.isDirectory()) walk(rel);
      else if (e.name.endsWith(".md")) docs.push(rel);
    }
  })("");
  const manifest = loadManifest();
  const linkMap = buildLinkMap(manifest);
  let ok = 0;
  const problems = [];
  for (const d of docs) {
    try {
      const src = readFileSync(join(ROOT, d), "utf8");
      const { resolve } = makeResolver(d, manifest, linkMap);
      let headings = 0;
      const html = renderMarkdown(src, { resolveHref: resolve, onHeading: () => headings++ });
      // Count what should have rendered, outside fenced code and front matter.
      const body = src.replace(/^---\n[\s\S]*?\n---\n/, "").split("\n");
      let inFence = false, wantH = 0, wantT = 0;
      body.forEach((l, i) => {
        if (/^\s*(```|~~~)/.test(l)) { inFence = !inFence; return; }
        if (inFence) return;
        if (/^ {0,3}#{1,6}(\s|$)/.test(l)) wantH++;
        if (/^\s*\|?\s*:?-{3,}:?\s*\|/.test(l) && i && body[i - 1].includes("|")) wantT++;
      });
      const gotT = (html.match(/<table>/g) || []).length;
      const prose = html.replace(/<pre>[\s\S]*?<\/pre>/g, "").replace(/<code>[\s\S]*?<\/code>/g, "");
      if (headings !== wantH) problems.push(`${d}: ${headings}/${wantH} headings`);
      else if (gotT !== wantT) problems.push(`${d}: ${gotT}/${wantT} tables`);
      else if (/<(script|style|iframe)/i.test(prose)) problems.push(`${d}: raw tag leaked`);
      else if (prose.includes("**")) problems.push(`${d}: unrendered ** in prose`);
      else ok++;
    } catch (e) {
      problems.push(`${d}: threw ${e.message}`);
    }
  }
  check(`all ${docs.length} repo docs render with headings + tables intact`, ok === docs.length && docs.length > 20, problems.join("; "));
}

// ---------------------------------------------------------------------------
console.log("\n4. Manifest");
{
  const manifest = loadManifest();
  const errs = validateManifest(manifest);
  check("manifest validates", errs.length === 0, errs.join("; "));
  const titles = pagesOf(manifest).map((p) => p.title);
  // The wiki tree from SITE-WIKI-SPLIT.md "Proposed wiki structure".
  const tree = [
    "Start here", "Why post-quantum", "The flower metaphor & mechanics", "Key roles", "Architecture",
    "Gardens & topologies", "Keys & files", "Hardware binding", "Living keys", "Key health",
    "Pairing transports", "Encrypted chat & the ratchet", "Agent tunnels", "Tool policy reference", "Relay",
    "Identity", "Agent Wallet: how it works", "Agent Wallet: status & limits", "Agent Wallet: roadmap",
    "Agent Gateway: how it works", "Agent Gateway: status & limits", "Security model & limits",
    "Cryptography at a glance", "CNSA 2.0 & FIPS status", "Wire format", "Audit pack", "Benchmarks",
    "CLI reference", "Library API", "Glossary", "Comparisons", "For AI agents", "Releases & changelog",
  ];
  const missing = tree.filter((t) => !titles.includes(t));
  check(`every page in the planned wiki tree is in the nav (${tree.length})`, missing.length === 0, missing.join(", "));
  check("module pages are noindex", pagesOf(manifest).filter((p) => p.section === "Modules (preview)").every((p) => p.noindex) && pagesOf(manifest).filter((p) => p.noindex).length === 5);
  const amb = { ...manifest, homes: {}, sections: [{ title: "x", pages: [
    { slug: "a", title: "A", summary: "a", status: "stub", sources: ["CRYPTO.md"] },
    { slug: "b", title: "B", summary: "b", status: "stub", sources: ["CRYPTO.md"] },
    { slug: "index", title: "I", summary: "i", status: "stub", sources: [] },
  ] }] };
  check("a doc claimed by two pages without a homes entry is rejected", validateManifest(amb).some((e) => /pick one/.test(e)));
  const live = { ...manifest, sections: [{ title: "x", pages: [{ slug: "index", title: "I", summary: "i", status: "live", sources: [] }] }] };
  check("a live page with no sources is rejected", validateManifest(live).some((e) => /needs sources/.test(e)));
}

// ---------------------------------------------------------------------------
console.log("\n5. Built output");
{
  const a = buildWiki(), b = buildWiki();
  check("build has no problems", a.problems.length === 0, a.problems.join("; "));
  check("build is deterministic", [...a.files].every(([k, v]) => b.files.get(k) === v));
  const d = diffWiki(a.files);
  check("site/wiki/ is up to date (wiki:check)", d.clean, JSON.stringify(d));

  const manifest = loadManifest();
  const pages = pagesOf(manifest);
  check("one HTML file per manifest page", a.files.size === pages.length && pages.every((p) => a.files.has(`${p.slug}.html`)));

  const broken = [];
  let links = 0;
  for (const [f, html] of a.files) {
    for (const [, href] of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
      if (/^([a-z][a-z0-9+.-]*:|#|\/\/)/i.test(href)) continue;
      links++;
      const target = posix.normalize(posix.join("site/wiki", href.split("#")[0]));
      if (!existsSync(join(ROOT, target))) broken.push(`${f} → ${href}`);
    }
  }
  check(`every relative link in the wiki resolves (${links} links)`, broken.length === 0, broken.slice(0, 8).join("; "));

  const em = [...a.files].filter(([, h]) => h.includes("\u2014")).map(([f]) => f);
  check("no em dashes in any wiki page", em.length === 0, em.join(", "));

  const home = a.files.get("index.html");
  check("wiki home lists every other page", pages.filter((p) => p.slug !== "index").every((p) => home.includes(`<a href="${p.slug}.html">`)));
  const idPage = a.files.get("identity.html");
  check("side nav marks the current page", idPage.includes('<a href="identity.html" aria-current="page">Identity</a>'));
  check("masthead marks Docs as current, links back to the site", idPage.includes('<a href="index.html" aria-current="page">Docs</a>') && idPage.includes('<a href="../agents.html">Agents</a>'));
  // Pick stubs dynamically so flipping pages live in W1..W5 never breaks these.
  const stubWithSource = pages.find((p) => p.status === "stub" && (p.sources || []).length);
  if (stubWithSource) {
    const sp = a.files.get(`${stubWithSource.slug}.html`);
    check(`stub pages say coming soon and link their sources on GitHub (${stubWithSource.slug})`,
      sp.includes('class="wiki-callout"') && sp.includes(`https://github.com/justin-harvey/KEYflower/blob/main/${stubWithSource.sources[0]}`));
  }
  check("module pages carry robots noindex", a.files.get("agent-wallet.html").includes('<meta name="robots" content="noindex" />') && !idPage.includes("noindex"));
  check("pager links previous and next", idPage.includes('class="prev" href="relay.html"') && idPage.includes('class="next" href="agent-wallet.html"'));

  // A live page renders its source, rewrites links, and adds copy buttons + a TOC.
  {
    const wf = a.files.get("wire-format.html") || "";
    check("wire-format is live", pages.find((p) => p.slug === "wire-format").status === "live");
    check("live pages build without problems (no broken repo links)", a.problems.length === 0, a.problems.join("; "));
    check("live page renders its source and credits it", wf.includes('data-source="WIRE-FORMAT.md"') && wf.includes("Rendered from") && !wf.includes('class="wiki-callout"'));
    check("live page drops the source H1 (the page title is the H1)", (wf.match(/<h1[ >]/g) || []).length === 1);
    check("live page gets copy buttons on code blocks", /<div class="wiki-code" id="code-1"><button class="copy" type="button" data-copy-target="code-1">/.test(wf));
    check("live page gets an on-this-page list", wf.includes('aria-label="On this page"'));
    check("side nav drops the soon tag once a page is live", wf.includes('<a href="wire-format.html" aria-current="page">Wire format</a></li>'));
    if (stubWithSource) {
      const m = structuredClone(manifest);
      for (const s of m.sections) for (const p of s.pages) if (p.slug === stubWithSource.slug) p.status = "live";
      const { files, problems } = buildWiki(ROOT, m);
      check(`a stub flipped to live builds without problems (${stubWithSource.slug})`, problems.length === 0, problems.join("; "));
      const d2 = diffWiki(files);
      check("wiki:check flags the flipped page as stale", d2.stale.includes(`${stubWithSource.slug}.html`) && !d2.clean);
    }
    const fewer = new Map(a.files);
    fewer.delete("glossary.html");
    check("wiki:check flags orphan files", diffWiki(fewer).orphans.includes("glossary.html"));
  }
}

// ---------------------------------------------------------------------------
console.log("\n6. W1: security + crypto pages");
{
  const manifest = loadManifest();
  const pages = pagesOf(manifest);
  const { files } = buildWiki();
  const w1 = ["cryptography", "cnsa-fips", "security-model", "wire-format", "audit-pack", "encrypted-chat", "identity"];
  check("all seven W1 pages are live", w1.every((s) => pages.find((p) => p.slug === s)?.status === "live"),
    w1.filter((s) => pages.find((p) => p.slug === s)?.status !== "live").join(", "));
  check("cryptography page carries the spec table and the full inventory",
    /ML-KEM-1024 \(FIPS 203\)/.test(files.get("cryptography.html")) && files.get("cryptography.html").includes('data-source="CRYPTO-INVENTORY.md"'));
  check("audit pack renders both CRYPTO.md and the production gates",
    files.get("audit-pack.html").includes('data-source="CRYPTO.md"') && files.get("audit-pack.html").includes('data-source="tunnel/PRODUCTION-GATES.md"'));
  check("CNSA & FIPS page documents all three fips:check probes",
    ["FIPS mode status", "Post-quantum primitives usable", "Externally supplied AES-GCM nonces"].every((t) => files.get("cnsa-fips.html").includes(t)));

  // Done-when for W1: every "Honest boundaries" / "Honest limits" bullet on a
  // marketing page appears on the merged page, by its bold lead.
  const plain = (h) => h.replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&#39;|&rsquo;/g, "'").replace(/\s+/g, " ").trim();
  const merged = plain(files.get("security-model.html")).toLowerCase();
  const missing = [];
  let leads = 0;
  for (const f of readdirSync(join(ROOT, "site")).filter((n) => n.endsWith(".html"))) {
    const html = readFileSync(join(ROOT, "site", f), "utf8");
    for (const sec of html.matchAll(/<section id="(?:boundaries|honest)">([\s\S]*?)<\/section>|<h3>Honest boundaries<\/h3>([\s\S]*?)<\/ul>/g)) {
      for (const [, b] of (sec[1] || sec[2]).matchAll(/<b>([\s\S]*?)<\/b>/g)) {
        leads++;
        const lead = plain(b).replace(/[:.]$/, "").toLowerCase();
        if (!merged.includes(lead)) missing.push(`${f}: ${lead}`);
      }
    }
  }
  check(`security model covers every marketing boundary bullet (${leads} bullets)`, leads >= 20 && missing.length === 0, missing.join("; "));
}

// ---------------------------------------------------------------------------
console.log("\n7. W2: concepts pages");
{
  const manifest = loadManifest();
  const pages = pagesOf(manifest);
  const { files } = buildWiki();
  const w2 = ["index", "why-post-quantum", "flower-mechanics", "key-roles", "architecture", "gardens"];
  check("all six W2 pages are live", w2.every((s) => pages.find((p) => p.slug === s)?.status === "live"),
    w2.filter((s) => pages.find((p) => p.slug === s)?.status !== "live").join(", "));
  // Done-when for W2: each links to the matching feature pages and to a
  // hands-on page (the site tools today, the setup portal once W6 lands).
  const features = new Set(manifest.sections.find((s) => s.title === "Features").pages.map((p) => `${p.slug}.html`));
  const body = (h) => h.slice(h.indexOf('<main'), h.indexOf('<nav class="wiki-pager"') > 0 ? h.indexOf('<nav class="wiki-pager"') : undefined);
  for (const slug of w2) {
    const hrefs = [...body(files.get(`${slug}.html`) || "").matchAll(/href="([^"]+)"/g)].map((m) => m[1].split("#")[0]);
    const feat = hrefs.filter((h) => features.has(h));
    const tool = hrefs.filter((h) => /^\.\.\/(setup\/[\w-]+|bouquet|garden|pollinate)\.html$/.test(h));
    check(`${slug} links feature pages (${new Set(feat).size}) and a hands-on page (${new Set(tool).size})`, feat.length >= 1 && tool.length >= 1);
  }
  const fm = files.get("flower-mechanics.html");
  check("mechanics page carries all six mechanics and both lessons",
    [1, 2, 3, 4, 5, 6].every((n) => fm.includes(`Mechanic ${n}:`)) && fm.includes("The pattern is public; the randomness is the secret") && fm.includes("We never use the flower itself as the key"));
  check("mechanics grow formula steps forward (n+1), matching keyflower.mjs grow()",
    fm.includes("root\u2099\u208a\u2081 = HKDF-SHA384(") && fm.includes("keyflower/v2/ratchet/n+1") && readFileSync(join(ROOT, "keyflower.mjs"), "utf8").includes("`ratchet/${flower.generation + 1}`"));
  check("mechanics page says pollen is a secret, not a public bundle", /pollen is a secret/.test(fm));
  check("key roles page covers the four roles from the mechanics page",
    ["Role 1: Identity", "Role 2: Ratcheting root", "Role 3: Storage keyring", "Role 4: Session ratchet"].every((t) => files.get("key-roles.html").includes(t)));
  // The architecture page's domain count must match the identity spec's
  // shipped (non-"unreleased") registry rows.
  const reg = readFileSync(join(ROOT, "ID-DESIGN.md"), "utf8").split("## 3.")[1].split("\n---")[0];
  const shipped = [...reg.matchAll(/^\| [^\n]*`(?:\$\{s\.domain\}|keyflower)\/[^`]+\\n`[^\n]*$/gm)].filter((m) => !/unreleased/.test(m[0])).length;
  const arch = files.get("architecture.html");
  check(`architecture page domain count matches ID-DESIGN.md (${shipped} shipped)`, shipped === 14 && arch.includes(`<strong>${shipped}</strong> domains`));
  check("architecture page names all four planes", ["01 Bootstrap", "02 Keystore", "03 Channels", "04 Identity"].every((t) => arch.includes(t)));
  check("gardens page covers ring, star, mesh and none", ["ring", "star", "mesh", "none"].every((t) => files.get("gardens.html").includes(`<code>${t}</code>`)));
  const home = files.get("index.html");
  check("start here keeps the wiki map and the honest limits", home.includes('id="wiki-map"') && home.includes("Not yet independently audited"));
}

console.log(`\nwiki-build: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
