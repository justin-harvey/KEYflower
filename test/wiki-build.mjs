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
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { renderMarkdown, renderInline, slugify } from "../scripts/wiki-md.mjs";
import {
  loadManifest, validateManifest, pagesOf, buildLinkMap, makeResolver, buildWiki, diffWiki, hasH1,
} from "../scripts/build-wiki.mjs";
import {
  GENERATORS, harvestTooltips, glossaryEntries, libraryExports, llmsPurposes, RELEASED, preRewritePage, archiveDirs,
} from "../scripts/wiki-gen.mjs";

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
    "Identity", "Agentic payments: the two paths", "On-chain wallet (Avalanche): how it works", "On-chain wallet: status & limits", "On-chain wallet: roadmap",
    "Payment cards (Stripe): how it works", "Payment cards: status & limits", "Payment cards: roadmap",
    "Agent Gateway: how it works", "Agent Gateway: status & limits", "Security model & limits",
    "Cryptography at a glance", "CNSA 2.0 & FIPS status", "Wire format", "Audit pack", "Benchmarks",
    "CLI reference", "Library API", "Glossary", "Comparisons", "For AI agents", "Releases & changelog",
  ];
  const missing = tree.filter((t) => !titles.includes(t));
  check(`every page in the planned wiki tree is in the nav (${tree.length})`, missing.length === 0, missing.join(", "));
  const previewSections = ["Agentic payments", "On-chain wallet (Avalanche)", "Payment cards (Stripe)", "Modules (preview)"];
  check("module and payment pages are noindex", pagesOf(manifest).filter((p) => previewSections.includes(p.section)).every((p) => p.noindex) && pagesOf(manifest).filter((p) => p.noindex).length === 10);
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
  check("pager links previous and next", idPage.includes('class="prev" href="relay.html"') && idPage.includes('class="next" href="payments.html"'));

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
  // Rewritten pages are read as they stood before the rewrite (wiki/archive/).
  for (const f of readdirSync(join(ROOT, "site")).filter((n) => n.endsWith(".html"))) {
    const html = preRewritePage(ROOT, f);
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
  check(`architecture page domain count matches ID-DESIGN.md (${shipped} shipped)`, shipped === 23 && arch.includes(`<strong>${shipped}</strong> domains`));
  check("architecture page names all four planes", ["01 Bootstrap", "02 Keystore", "03 Channels", "04 Identity"].every((t) => arch.includes(t)));
  check("gardens page covers ring, star, mesh and none", ["ring", "star", "mesh", "none"].every((t) => files.get("gardens.html").includes(`<code>${t}</code>`)));
  const home = files.get("index.html");
  check("start here keeps the wiki map and the honest limits", home.includes('id="wiki-map"') && home.includes("Not yet independently audited"));
}

// ---------------------------------------------------------------------------
console.log("\n8. W3: feature pages");
{
  const manifest = loadManifest();
  const pages = pagesOf(manifest);
  const { files } = buildWiki();
  const w3 = ["keys-and-files", "hardware-binding", "living-keys", "key-health", "pairing-transports", "agent-tunnels", "tool-policy", "relay"];
  // A multi-source intro with no H1 keeps its H2s, even when its bash blocks
  // hold "# comment" lines (they once demoted the whole intro to H3).
  check("hasH1 ignores # comments inside fenced code", hasH1("# T\n") && !hasH1("## A\n\n```bash\n# not a heading\n```\n"));
  for (const [slug, first] of [["pairing-transports", "pollen-is-a-secret"], ["agent-tunnels", "wrap-an-mcp-server"]]) {
    check(`${slug} intro sections stay H2 above the shifted repo doc`, (files.get(`${slug}.html`) || "").includes(`<h2 id="${first}">`));
  }
  check("all eight W3 pages are live", w3.every((s) => pages.find((p) => p.slug === s)?.status === "live"),
    w3.filter((s) => pages.find((p) => p.slug === s)?.status !== "live").join(", "));
  const features = new Set(manifest.sections.find((s) => s.title === "Features").pages.map((p) => `${p.slug}.html`));
  const body = (h) => h.slice(h.indexOf("<main"), h.indexOf('<nav class="wiki-pager"') > 0 ? h.indexOf('<nav class="wiki-pager"') : undefined);
  for (const slug of w3) {
    const b = body(files.get(`${slug}.html`) || "");
    const hrefs = [...b.matchAll(/href="([^"]+)"/g)].map((m) => m[1].split("#")[0]);
    const feat = new Set(hrefs.filter((h) => features.has(h) && h !== `${slug}.html`));
    const tool = new Set(hrefs.filter((h) => /^\.\.\/(setup\/[\w-]+|bouquet|garden|pollinate|agents|files|identity)\.html$/.test(h)));
    const h2s = [...b.matchAll(/<h2 id="([^"]+)"/g)].map((m) => m[1]);
    check(`${slug} ends with "Where next", linking feature pages (${feat.size}) and a hands-on page (${tool.size})`,
      h2s.at(-1) === "where-next" && feat.size >= 1 && tool.size >= 1, `last h2: ${h2s.at(-1)}`);
  }

  // Done-when for W3: every "How it works" card on agents / identity / files,
  // and every role card, mechanic and the L5 block on bouquet, has its
  // mechanism on a live wiki page: each <code> term in the card (commands
  // split on "a|b" into "kf x a", "kf x b"; formulas, already pinned in
  // section 7, skipped) appears in the text of some live page.
  const ent = (t) => t.replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n)).replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&");
  const plainText = (h) => ent(h.replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ");
  const live = new Set(pages.filter((p) => p.status === "live").map((p) => `${p.slug}.html`));
  const corpus = [...files].filter(([f]) => live.has(f)).map(([, h]) => plainText(h)).join("\n");
  const cardsOf = (f, html) => {
    if (f !== "bouquet.html") return html.slice(html.indexOf('<div class="cards">')).split('<div class="card"').slice(1).map((c) => c.split("</section>")[0]);
    const out = [...html.matchAll(/<div class="arch-card"[\s\S]*?<\/div>/g)].map((m) => m[0]);
    const learn = html.slice(html.indexOf('<div class="learn">'));
    out.push(...[...learn.matchAll(/<section>[\s\S]*?<\/section>/g)].map((m) => m[0]));
    const l5 = html.indexOf("Visual model (L5)");
    out.push(html.slice(l5, html.indexOf('<div class="lineage"', l5)));
    return out;
  };
  for (const [f, minCards] of [["agents.html", 6], ["identity.html", 6], ["files.html", 6], ["bouquet.html", 11]]) {
    const cards = cardsOf(f, preRewritePage(ROOT, f));
    const missing = new Set();
    let terms = 0;
    for (const c of cards) {
      for (const [, code] of c.matchAll(/<code>([\s\S]*?)<\/code>/g)) {
        const t = plainText(code).trim().replace(/^"(.*)"$/, "$1");
        const alt = t.match(/^(.*?)(\S+\|\S+)$/);
        for (const term of alt ? alt[2].split("|").map((p) => alt[1] + p) : [t]) {
          if (/ = /.test(term)) continue;
          terms++;
          if (!corpus.includes(term)) missing.add(term);
        }
      }
    }
    check(`${f}: every card's mechanism is on the wiki (${cards.length} cards, ${terms} terms)`,
      cards.length >= minCards && terms >= 20 && missing.size === 0, [...missing].join("; "));
  }

  // The policy examples must actually let an MCP client start: the agents page
  // example once omitted initialize, so a real client was refused.
  const { createMcpPolicy, POLICY_DENIED_CODE } = await import("../tunnel/mcp-policy.mjs");
  const FP = "0123456789abcdef0123456789abcdef";
  const tp = readFileSync(join(ROOT, "wiki/pages/tool-policy.md"), "utf8");
  const wikiDoc = JSON.parse(tp.match(/```json\n([\s\S]*?)```/)[1].replace("<alice fingerprint>", FP));
  const agents = preRewritePage(ROOT, "agents.html");
  const siteDoc = JSON.parse(ent(agents.match(/(\{ "v": 1, "default": "deny",[\s\S]*?\} \} \})<\/pre>/)[1]).replace("<alice fingerprint>", FP));
  for (const [name, doc] of [["tool-policy page", wikiDoc], ["agents page", siteDoc]]) {
    const pol = createMcpPolicy(doc);
    const ok = ["initialize", "notifications/initialized", "tools/list"].every((method) => pol.authorize(FP, { jsonrpc: "2.0", id: 1, method }).allowed)
      && pol.authorize(FP, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "search_web" } }).allowed
      && !pol.authorize(FP, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "delete_all" } }).allowed
      && !pol.authorize("f".repeat(32), { jsonrpc: "2.0", id: 4, method: "initialize" }).allowed;
    check(`${name} policy example lets a client start, calls search_*, refuses the rest`, ok);
  }
  check("tool-policy page denial code matches mcp-policy.mjs", tp.includes(`\`${POLICY_DENIED_CODE}\``) && tp.includes("KF_POLICY_DENIED"));

  // Numbers on the pages match the code they describe.
  const src = (f) => readFileSync(join(ROOT, f), "utf8");
  const plainPage = (slug) => plainText(files.get(`${slug}.html`));
  const iters = Number(src("src/suite.mjs").match(/PBKDF2_ITERATIONS = ([\d_]+)/)[1].replace(/_/g, ""));
  check(`keys & files states the PBKDF2 work factor (${iters.toLocaleString("en-US")})`, plainPage("keys-and-files").includes(`${iters.toLocaleString("en-US")} iterations`));
  const period = Number(src("storage.mjs").match(/DEFAULT_CRYPTOPERIOD_DAYS = (\d+)/)[1]);
  const kh = plainPage("key-health");
  check(`key health states the ${period}-day cryptoperiod and the wilting thresholds in phenotype.mjs`,
    kh.includes(`**${period} days**`.replace(/\*/g, "")) && /health < 0\.6\) state = "aging"/.test(src("site/flowers/lib/phenotype.mjs"))
    && /health < 0\.25\) state = "wilting"/.test(src("site/flowers/lib/phenotype.mjs")) && kh.includes("0.25 to 0.6") && kh.includes("0.6 and up"));
  const skip = Number(src("ratchet.mjs").match(/const MAX_SKIP = (\d+)/)[1]);
  check(`agent tunnels states MAX_SKIP (${skip})`, plainPage("agent-tunnels").includes(`(${skip.toLocaleString("en-US")})`));
  const cli = src("cli.mjs");
  check("living keys states the kf live defaults (10 s ticks, 60 s migrations, 3 resends)",
    cli.includes('parseOptionalInt(opts.interval, "--interval", 10_000') && cli.includes("let migrateMs = 60_000, pollMs = 1_000, resendAfter = 3")
    && /10 seconds by default/.test(plainPage("living-keys")) && /60 seconds by default/.test(plainPage("living-keys")));

  // Pollen is a secret, so the transports must not be described as untrusted
  // pipes: anyone who records both grains can derive the shared root.
  check("TRANSPORTS.md no longer says a transport only has to move bytes", !/only has to move bytes/.test(src("site/lib/TRANSPORTS.md")));
  check("pairing page and marketing copy say both grains together are secret",
    /records \*\*both\*\* grains/.test(src("site/lib/TRANSPORTS.md")) && plainPage("pairing-transports").includes("Whoever holds both grains can derive the shared root")
    && preRewritePage(ROOT, "files.html").includes("Both grains") && src("site/setup/pair.html").includes("records <b>both</b> grains"));
}

// ---------------------------------------------------------------------------
console.log("\n9. W4: reference pages");
{
  const manifest = loadManifest();
  const pages = pagesOf(manifest);
  const { files, problems } = buildWiki();
  const src = (f) => readFileSync(join(ROOT, f), "utf8");
  const ent = (t) => t.replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n)).replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&");
  const plainText = (h) => ent(h.replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ");
  const main = (h) => h.slice(h.indexOf("<main"), h.indexOf('<nav class="wiki-pager"'));
  const page = (slug) => files.get(`${slug}.html`) || "";
  const w4 = ["cli", "library-api", "glossary", "benchmarks", "comparisons", "for-ai-agents", "releases"];
  check("all seven W4 pages are live", w4.every((s) => pages.find((p) => p.slug === s)?.status === "live"),
    w4.filter((s) => pages.find((p) => p.slug === s)?.status !== "live").join(", "));
  check("W4 pages build without problems", problems.length === 0, problems.join("; "));
  for (const slug of ["cli", "glossary", "library-api"]) {
    check(`${slug} is generated from the code (gen:${slug} source, credited)`,
      pages.find((p) => p.slug === slug).sources.includes(`gen:${slug}`) && page(slug).includes("Generated from") && page(slug).includes(`data-source="gen:${slug}"`));
  }

  // Drift: if the code a generated page comes from changes, wiki:check fails.
  {
    const orig = GENERATORS.cli.render;
    GENERATORS.cli.render = (root) => `${orig(root)}\n\nA new line of help.\n`;
    try { check("wiki:check flags the CLI page when the help text changes", diffWiki(buildWiki().files).stale.includes("cli.html")); }
    finally { GENERATORS.cli.render = orig; }
  }

  // Done-when 1: the CLI page lists every kf verb. The verbs come from the
  // dispatch switches in the code (not from the help it is generated from),
  // so a command the help forgot shows up here. Fall-through labels
  // (`case "audit": case "query":`) are one command; any label will do.
  {
    const cases = (code, indent) => {
      const groups = [];
      let cur = null;
      for (const line of code.split("\n")) {
        const m = new RegExp(`^ {${indent}}case "([a-z0-9-]+)":(.*)$`).exec(line);
        if (m) {
          if (!cur) groups.push(cur = []);
          cur.push(m[1]);
          if (m[2].trim()) cur = null;
        } else cur = null;
      }
      return groups;
    };
    const cli = src("cli.mjs");
    const mainSwitch = cli.slice(cli.indexOf("  switch (cmd) {"));
    const verbs = [];
    const blocks = mainSwitch.split(/\n(?=    case ")/);
    for (const b of blocks) {
      const top = /^    case "([a-z0-9-]+)":/.exec(b);
      if (!top || top[1] === "help") continue;
      const subs = cases(b, 8);
      if (subs.length) for (const g of subs) verbs.push(g.map((x) => `kf ${top[1]} ${x}`));
      else verbs.push([`kf ${top[1]}`]);
    }
    for (const [verb, file] of [["erc3643", "agent/erc3643-cli.mjs"], ["wallet", "agent/wallet-cli.mjs"]]) {
      for (const g of cases(src(file), 4)) verbs.push(g.map((x) => `kf ${verb} ${x}`));
    }
    const text = plainText(main(page("cli")));
    const has = (v) => text.includes(`${v} `) || text.includes(`${v}|`) || new RegExp(`kf ${v.split(" ").slice(1, -1).join(" ")} [a-z-]+\\|${v.split(" ").pop()}\\b`).test(text);
    const missing = verbs.filter((g) => !g.some(has)).map((g) => g.join("/"));
    check(`CLI reference lists every kf verb in the code (${verbs.length} commands)`, verbs.length >= 60 && missing.length === 0, missing.join(", "));
    const help = spawnSync(process.execPath, [join(ROOT, "cli.mjs"), "--help"], { encoding: "utf8", env: { PATH: process.env.PATH, KEYFLOWER_HOME: "~/.keyflower" } }).stdout;
    const synopses = help.split("\n").filter((l) => /^ {2}kf /.test(l)).map((l) => l.slice(2).split(/ {2,}/)[0].trim());
    const absent = synopses.filter((s) => !text.includes(s));
    check(`every synopsis line of kf --help is on the page verbatim (${synopses.length})`, synopses.length >= 70 && absent.length === 0, absent.slice(0, 3).join(" | "));
    check("CLI reference leaks no home directory", !/\/home\/|\/Users\//.test(page("cli")) && text.includes("~/.keyflower/default.flower"));
    check("CLI page's KEYFLOWER_HOME note matches cli.mjs (default garden too)",
      cli.includes('const HOME = process.env.KEYFLOWER_HOME || join(homedir(), ".keyflower")') && cli.includes('DEFAULT_GARDEN = join(HOME, "garden")'));
  }

  // Done-when 2: the glossary has every tooltip term. Counted independently of
  // the harvester: every data-tip on site/*.html and on the portal's two
  // hand-written tools (W6 moved them to site/setup/), and each tooltip's word.
  {
    // Archived pre-rewrite pages (wiki/archive/) count too, so a rewrite that
    // cuts tooltips never drops them from the glossary; a tooltip the live page
    // still carries word for word is one tooltip, not two.
    const pagesHtml = readdirSync(join(ROOT, "site")).filter((f) => f.endsWith(".html")).map((f) => [f, src(`site/${f}`)])
      .concat(["setup/pair.html", "setup/garden.html"].map((f) => [f, src(`site/${f}`)]))
      .concat(archiveDirs(ROOT).flatMap((d) => readdirSync(d).filter((f) => f.endsWith(".html")).map((f) => [f, readFileSync(join(d, f), "utf8")])));
    const raw = new Set();
    let archived = 0;
    for (const [f, h] of pagesHtml) {
      for (const m of h.matchAll(/data-tip="([^"]*)"[^>]*>([\s\S]*?)<\//g)) raw.add(`${f}|${m[1].replace(/\s+/g, " ")}|${m[2].replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim()}`);
    }
    for (const d of archiveDirs(ROOT)) for (const f of readdirSync(d).filter((x) => x.endsWith(".html"))) archived += (readFileSync(join(d, f), "utf8").match(/data-tip="/g) || []).length;
    const total = raw.size;
    const tips = harvestTooltips(ROOT);
    check(`harvester finds every data-tip on the site and its archive (${tips.length} of ${total})`, tips.length === total && total >= 110);
    check(`archived pre-rewrite pages keep their tooltips in the glossary (${archived})`, archiveDirs(ROOT).length >= 1 && archived >= 55);
    const text = plainText(main(page("glossary"))).toLowerCase();
    const missing = [...new Set(tips.map((t) => t.term))].filter((t) => !text.includes(t.toLowerCase()));
    check(`glossary has every tooltip term (${new Set(tips.map((t) => t.term.toLowerCase())).size} distinct)`, missing.length === 0, missing.join(", "));
    const entries = glossaryEntries(tips);
    const ids = entries.map((e) => slugify(e.term));
    check(`each glossary term has its own anchor (${entries.length})`, new Set(ids).size === ids.length && ids.every((id) => page("glossary").includes(`<h3 id="${id}">`)));
    check("glossary merges spellings and reused definitions (CRLs, sound, authenticated)",
      !ids.includes("crls") && !ids.includes("sound") && !ids.includes("authenticated") && text.includes("also tooltipped as: sound"));
  }

  // Library API: one section per package export, the names really exported,
  // the released list matching the tag, and the example on the page runs.
  {
    const pkg = JSON.parse(src("package.json"));
    const list = libraryExports(ROOT);
    const lib = page("library-api");
    check(`library API has a section for every package export (${list.length})`,
      list.length === Object.keys(pkg.exports).length && list.every((e) => lib.includes(`<h3 id="${slugify(e.spec)}">`)));
    const wrong = [];
    for (const e of list.filter((x) => x.path.endsWith(".mjs"))) {
      const real = Object.keys(await import(join(ROOT, e.path))).sort().join();
      if (real !== [...e.names].sort().join()) wrong.push(e.spec);
    }
    check("every module's listed exports match what it really exports", wrong.length === 0, wrong.join(", "));
    const llms = [...llmsPurposes(ROOT).keys()];
    const specs = list.map((e) => e.spec);
    check(`every entry point llms.txt names exists in package.json (${llms.length})`, llms.length >= 20 && llms.every((s) => specs.includes(s)), llms.filter((s) => !specs.includes(s)).join(", "));
    const tag = spawnSync("git", ["show", `v${RELEASED.version}:package.json`], { cwd: ROOT, encoding: "utf8" });
    if (tag.status === 0) {
      const rel = Object.keys(JSON.parse(tag.stdout).exports);
      check(`RELEASED matches git tag v${RELEASED.version} (${rel.length} exports)`, rel.join() === RELEASED.exports.join());
    } else console.log(`  skip RELEASED vs tag v${RELEASED.version} (tag not in this clone)`);
    const md = src("wiki/pages/library-api.md");
    const code = md.match(/```js\n([\s\S]*?)```/)[1]
      .replace(/from "keyflower"/g, `from ${JSON.stringify(pathToFileURL(join(ROOT, "keyflower.mjs")).href)}`)
      .replace(/from "keyflower\/storage"/g, `from ${JSON.stringify(pathToFileURL(join(ROOT, "storage.mjs")).href)}`);
    const run = spawnSync(process.execPath, ["--input-type=module", "-e", code], { encoding: "utf8" });
    check("the library API example runs and prints what its comments say", run.status === 0 && run.stdout === "hello\ntrue\n", run.stderr.slice(0, 200));
  }

  // Agent docs never tell an agent to run a command that does not exist.
  {
    const known = plainText(main(page("cli")));
    const bad = [];
    for (const f of ["SKILL.md", "site/llms.txt", "skills/hidden-bouquets/SKILL.md"]) {
      for (const [, cmd] of src(f).matchAll(/\bkf ([a-z][a-z0-9-]*(?: [a-z][a-z0-9-]*)?)/g)) {
        const [verb, sub] = cmd.split(" ");
        if (!known.includes(`kf ${verb}`)) bad.push(`${f}: kf ${verb}`);
        else if (sub && !known.includes(`kf ${verb} ${sub}`) && /^(id|garden|chat|tunnel|mcp|relay|erc3643|wallet|live|storage|bouquet)$/.test(verb)
          && !new RegExp(`kf ${verb} [^\\s]*\\b${sub}\\b`).test(known) && !/^(--|-)/.test(sub)) bad.push(`${f}: kf ${cmd}`);
      }
    }
    check("every kf command in the skill files and llms.txt is in the CLI reference", bad.length === 0, [...new Set(bad)].join(", "));
  }

  // llms.txt points machines at pages: each site link must exist, and every
  // `code` term an entry promises must be on the page it links to (W7 made the
  // marketing pages plain, so their entries once promised commands they no
  // longer carry).
  {
    const site = join(ROOT, "site");
    const entries = [...src("site/llms.txt").matchAll(/^- \[([^\]]+)\]\(https:\/\/keyf1ower\.netlify\.app\/([^)]*)\): (.*)$/gm)];
    const dead = [], unkept = [];
    for (const [, title, path, desc] of entries) {
      const file = join(site, path === "" || path.endsWith("/") ? `${path}index.html` : path);
      if (!existsSync(file)) { dead.push(path || "/"); continue; }
      if (!file.endsWith(".html")) continue;
      const text = plainText(readFileSync(file, "utf8"));
      for (const [, term] of desc.matchAll(/`([^`]+)`/g)) if (!text.includes(term)) unkept.push(`${title}: ${term}`);
    }
    check(`every site page llms.txt links exists (${entries.length} links)`, entries.length >= 15 && dead.length === 0, dead.join(", "));
    check("every command or file an llms.txt entry promises is on the page it links", unkept.length === 0, unkept.join("; "));
    const plainPages = ["agents.html", "identity.html", "files.html"];
    check("llms.txt sends machines to the wiki and portal, not the plain marketing pages, for commands",
      entries.every(([, , path, desc]) => !plainPages.includes(path) || !/`/.test(desc)) && entries.some(([, , p]) => p === "wiki/") && entries.some(([, , p]) => p === "setup/"));
  }

  // Numbers and facts on the hand-written pages match their sources.
  {
    const [agents, landing, filesPage] = ["agents.html", "index.html", "files.html"].map((f) => preRewritePage(ROOT, f));
    const bench = plainText(main(page("benchmarks")));
    for (const [claim, where] of [["~6 to 11 ms", agents], ["~3,150x", agents], ["~235 ms", agents], ["~6.7 ms", agents], ["~433 ms", agents], ["3 turns", agents], ["~6 to 11 ms", landing], ["~235 ms", landing], ["50% frame loss", filesPage]]) {
      check(`benchmarks page quotes the site's "${claim}"`, where.includes(claim) && bench.includes(claim));
    }
    for (const cmd of ["npm run bench:quick", "npm run bench", "npm run test:fuzz", "node keyflower.mjs"]) {
      const script = cmd.match(/npm run ([\w:]+)/)?.[1];
      check(`benchmarks page's "${cmd}" exists`, bench.includes(cmd) && (!script || !!JSON.parse(src("package.json")).scripts[script]));
    }
    const { suite: getSuite, CURRENT, fingerprint } = await import("../src/suite.mjs");
    const fp = fingerprint(getSuite(CURRENT), JSON.parse(src("keys/release.pub")).pub);
    const rel = plainText(main(page("releases")));
    check(`releases page shows the release key fingerprint (${fp})`, rel.includes(fp) && rel.includes("keyflower/v2/release"));
    check("releases page's verify script exists", !!JSON.parse(src("package.json")).scripts["release:verify"]);
    const domains = (src("CRYPTO-INVENTORY.md").split("### 3.1")[1].split("### 3.2")[0].match(/^\| `keyflower\/[^`]+\\n` \|[^\n]*$/gm) || []).filter((row) => !/Unreleased/.test(row)).length;
    check(`releases page and CRYPTO-INVENTORY agree on ${domains} signing domains`,
      rel.includes(`${domains} in all`) && src("CRYPTO-INVENTORY.md").includes(`${domains} Disjoint Contexts`));
    const cmp = plainText(main(page("comparisons")));
    check("comparisons page says that neither way of pairing runs without a pin", /Neither online pairing \( ?kf pair ?\) nor offline pairing \( ?kf pollinate ?\) runs without a pin/.test(cmp)
      && src("cli.mjs").includes('requirePin(!!opts["allow-unpinned"], "pollinate"')
      && src("cli.mjs").includes('if (!opts.expect) die("pair requires --expect'));
  }

  // Every W4 page ends with "Where next", linking other wiki pages and a
  // hands-on page on the site.
  const wikiPages = new Set(pages.map((p) => `${p.slug}.html`));
  for (const slug of w4) {
    const b = main(page(slug));
    const hrefs = [...b.matchAll(/href="([^"]+)"/g)].map((m) => m[1].split("#")[0]);
    const tail = b.slice(b.lastIndexOf('<h2 id="where-next">'));
    const tailHrefs = [...tail.matchAll(/href="([^"]+)"/g)].map((m) => m[1].split("#")[0]);
    const wiki = new Set(tailHrefs.filter((h) => wikiPages.has(h) && h !== `${slug}.html`));
    const tool = tailHrefs.filter((h) => /^\.\.\/(setup\/[\w-]+|bouquet|garden|pollinate|agents|files|identity|index)\.html$/.test(h));
    const h2s = [...b.matchAll(/<h2 id="([^"]+)"/g)].map((m) => m[1]);
    check(`${slug} ends with "Where next" (${wiki.size} wiki pages, ${tool.length} hands-on)`,
      h2s.at(-1) === "where-next" && wiki.size >= 2 && tool.length >= 1 && hrefs.length > 0, `last h2: ${h2s.at(-1)}`);
  }
}

console.log("\n10. W5: module pages (preview)");
{
  const manifest = loadManifest();
  const pages = pagesOf(manifest);
  const { files, problems } = buildWiki();
  const src = (f) => readFileSync(join(ROOT, f), "utf8");
  const ent = (t) => t.replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n)).replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&rarr;/g, "→").replace(/&amp;/g, "&");
  const plainText = (h) => ent(h.replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ");
  const main = (h) => h.slice(h.indexOf("<main"), h.indexOf('<nav class="wiki-pager"'));
  const page = (slug) => files.get(`${slug}.html`) || "";
  const w5 = ["agent-wallet", "agent-wallet-limits", "agent-wallet-roadmap", "agent-gateway", "agent-gateway-limits"];
  check("all five W5 pages are live", w5.every((s) => pages.find((p) => p.slug === s)?.status === "live"),
    w5.filter((s) => pages.find((p) => p.slug === s)?.status !== "live").join(", "));
  check("W5 pages build without problems", problems.length === 0, problems.join("; "));
  check("W5 pages stay noindex, like their marketing twins",
    w5.every((s) => pages.find((p) => p.slug === s).noindex && page(s).includes('<meta name="robots" content="noindex" />')));
  for (const f of ["site/agent-wallet.html", "site/agent-gateway.html"]) {
    check(`${f} is still noindex`, src(f).includes("noindex"));
  }

  // Done-when: all technical text on both marketing pages exists in the wiki.
  // Text is compared normalized (case, punctuation, "the", "..." vs "…").
  const norm = (t) => ` ${t.toLowerCase().replace(/…/g, "...").replace(/\bthe\b/g, " ").replace(/[^a-z0-9.@~\/_:x-]+/g, " ").replace(/[.:]+(?=\s|$)/g, " ").replace(/\s+/g, " ").trim()} `;
  const live = new Set(pages.filter((p) => p.status === "live").map((p) => `${p.slug}.html`));
  const corpusRaw = [...files].filter(([f]) => live.has(f)).map(([, h]) => plainText(main(h))).join("\n");
  const corpus = norm(corpusRaw);
  // Renamed on purpose in the wiki (marketing text was inexact); fix the card in W7.
  const renamed = new Map([["three independent gates", "independent gates"]]);
  // W8 rewrote both pages in plain language: check the copy they had before it
  // (wiki/archive/pre-w8/), so the wiki must keep holding everything they said.
  for (const f of ["agent-wallet.html", "agent-gateway.html"]) {
    const html = preRewritePage(ROOT, f);
    const body = html.slice(html.indexOf("<main") > 0 ? html.indexOf("<main") : html.indexOf("<body"), html.lastIndexOf("<footer") > 0 ? html.lastIndexOf("<footer") : undefined);
    const missing = [];
    let n = 0;
    const want = (t, kind) => {
      const k = norm(renamed.get(norm(t).trim()) || t);
      if (k.trim().length < 2) return;
      n++;
      if (!corpus.includes(k)) missing.push(`${kind}: ${t}`);
    };
    for (const [, c] of body.matchAll(/<code>([\s\S]*?)<\/code>/g)) want(plainText(c).trim(), "code");
    for (const [, c] of body.matchAll(/<h3[^>]*>([\s\S]*?)<\/h3>/g)) want(plainText(c).trim(), "card");
    for (const [, r] of body.matchAll(/<tr>\s*<td>([\s\S]*?)<\/td>/g)) want(plainText(r).trim(), "row");
    for (const [, pre] of body.matchAll(/<pre[^>]*>([\s\S]*?)<\/pre>/g)) {
      for (const line of plainText(pre.replace(/\n/g, "<br>")).split(/\s*<br>\s*|\n/)) if (line.trim()) want(line.trim(), "command");
      for (const line of ent(pre.replace(/<[^>]+>/g, "")).split("\n")) if (line.trim()) want(line.trim(), "command");
    }
    check(`${f}: every code term, card title, table row label and command is in the wiki (${n} items)`,
      n >= 20 && missing.length === 0, missing.join("; "));
  }

  // Facts on the wallet page, pinned to the code.
  const wallet = await import("../agent/wallet.mjs");
  const walletMd = src("wiki/pages/agent-wallet.md");
  const module_ = src("contracts/src/wallet/KeyflowerSpendModule.sol");
  const approvable = wallet.SPEND_VIOLATIONS.filter((v) => v.approvable).map((v) => v.code);
  check(`wallet page names exactly the approvable violations (${approvable.join(", ")})`,
    walletMd.includes(`Only ${["zero", "one", "two", "three", "four", "five"][approvable.length]} violations can become proposals`)
      && approvable.every((c) => walletMd.includes(`\`${c}\``)));
  check("wallet page's never-agent-callable list matches the module's forbidden selectors",
    ["SEL_APPROVE", "SEL_INCREASE_ALLOWANCE", "SEL_SET_APPROVAL_FOR_ALL", "SEL_PERMIT", "SEL_TRANSFER_FROM"].every((c) => module_.includes(`sel == ${c}`))
      && ["approve", "increaseAllowance", "setApprovalForAll", "permit", "transferFrom"].every((c) => walletMd.includes(`\`${c}\``)));
  check("wallet kill switches exist on the module, which has no guardian role",
    ["suspendAgent", "revokePqFingerprint", "setPaused", "onUninstall"].every((f) => module_.includes(`function ${f}(`) && walletMd.includes(`\`${f}\``))
      && !/guardian/i.test(module_) && walletMd.includes("no separate guardian role")
      && !/any listed guardian/.test(src("AGENT-WALLET-PLAN.md")));
  const mcp = src("agent/wallet-mcp.mjs");
  const tools = ["wallet_pay", "wallet_transfer", "wallet_call", "wallet_status", "wallet_approvals", "wallet_decide"];
  check("wallet page's desk tools are the desk's tools", tools.every((t) => mcp.includes(`${t}`) && walletMd.includes(`\`${t}\``)));
  const { WALLET_EVENTS } = await import("../agent/wallet-audit.mjs");
  const { GATEWAY_EVENTS } = await import("../agent/erc3643-audit.mjs");
  const gwEvents = (src("contracts/src/KeyflowerAgentGateway.sol").match(/^\s*event /gm) || []).length;
  const modEvents = (module_.match(/^\s*event /gm) || []).length;
  check(`event counts agree with the code (wallet ${WALLET_EVENTS.length}, gateway ${GATEWAY_EVENTS.length})`,
    WALLET_EVENTS.length === modEvents && GATEWAY_EVENTS.length === gwEvents
      && src("AGENT-WALLET-PLAN.md").includes(`${WALLET_EVENTS.length} since`)
      && src("ERC3643-AGENT.md").includes(`all ${GATEWAY_EVENTS.length} \`KeyflowerAgentGateway\` events`)
      && src("contracts/FUJI-RUNBOOK.md").includes(`all ${GATEWAY_EVENTS.length} \`KeyflowerAgentGateway\` events`));
  const fuzz = src("contracts/health/wallet-fuzz.mjs");
  const invariants = ["VERDICT_ORACLE", "BUDGET_CAP", "NO_DEAD_EXECUTION", "VALUE_CONSERVATION", "NONCE_MONOTONIC", "PROPOSAL_FSM",
    "ACCOUNT_ISOLATION", "STATE_RECONCILE", "SIM_FIDELITY", "GAS_BOUND", "COSIGNER_BOUND", "ACCOUNT_CAP"];
  const mutants = (src("contracts/health/mutants.mjs").match(/^\s*id: "/gm) || []).length;
  const limits = src("wiki/pages/agent-wallet-limits.md");
  check(`limits page's twelve invariants and nineteen mutants match the fuzzer (${mutants} mutants)`,
    invariants.every((i) => fuzz.includes(`"${i}"`)) && mutants === 19
      && limits.includes("twelve invariants") && limits.includes("nineteen realistic mutants"));
  const pilot = limits.match(/module\s+`(0x[0-9a-f]{40})`/)?.[1];
  check("limits page's Fuji pilot module is the one recorded in the backlog", !!pilot && src("BACKLOG.md").includes(pilot));
  const plan = src("AGENT-WALLET-PLAN.md");
  check("wallet docs agree on the 19th and 20th signing domains",
    src("wiki/pages/agent-wallet-roadmap.md").includes("19th ML-DSA-87 signing domain") && plan.includes("19th ML-DSA-87 domain")
      && /20th\) ML-DSA-87/.test(src("agent/wallet.mjs")));

  // Facts on the gateway pages, pinned to the contract and the precompile.
  const gw = src("contracts/src/KeyflowerAgentGateway.sol");
  const gwMd = src("wiki/pages/agent-gateway.md");
  check("value tier: 1 hour default delay, at most 30 days, approval can never be dropped",
    gw.includes("uint64 delay = _isValue(a) ? 1 hours : 0;") && gw.includes("if (_isValue(action) && !needsApproval) revert InvalidConfig();")
      && gw.includes("if (delay > 30 days) revert InvalidConfig();") && gwMd.includes("1 hour by default, at most 30 days"));
  check("any single guardian can suspend, revoke, pause and veto; only governance unpauses",
    ["suspendOperator(address operator)", "revokePqIdentity(bytes16 pqFingerprint)", "pauseGateway()", "veto(bytes32 intentId)"]
      .every((f) => new RegExp(`function ${f.replace(/[()]/g, "\\$&")} external onlyGuardian`).test(gw))
      && /function unpauseGateway\(\) external onlyGovernance/.test(gw));
  check("gateway docs no longer say a single guardian can reverse a freeze",
    !/any guardian can reverse/.test(src("ERC3643-AGENT.md")) && gwMd.includes("guardian threshold"));
  const { keccak256 } = await import("../src/suite.mjs");
  const sel = (s) => `0x${Buffer.from(keccak256(Buffer.from(s))).subarray(0, 4).toString("hex")}`;
  const l1 = src("contracts/AVALANCHE-L1-MLDSA87.md");
  const go = src("contracts/avalanche-l1/precompile/mldsa87/contract.go");
  check("L1 precompile selectors in the spec are the real ABI selectors",
    [["verify(bytes,bytes,bytes)", "verify(bytes publicKey"], ["verifyKeyflower(bytes,bytes,bytes)", "verifyKeyflower(bytes spkiPublicKey"], ["keyflowerDigest(bytes)", "keyflowerDigest(bytes spkiPublicKey"]]
      .every(([sig, row]) => l1.split("\n").find((l) => l.includes(row))?.includes(`\`${sel(sig)}\``)));
  check("L1 precompile gas schedule and message cap match the Go code",
    /VerifyBaseGasCost\s+uint64 = 25000/.test(go) && /VerifyPerWordGasCost uint64 = 50/.test(go) && /DigestGasCost\s+uint64 = 3000/.test(go)
      && /MaxMessageSize\s+= 65536/.test(go) && l1.includes("`25,000 + 50 * ceil(len(msg)/32)`") && l1.includes("`3,000`") && l1.includes("`65,536` bytes"));
  const domains = src("CRYPTO-INVENTORY.md").split("### 3.1")[1].split("### 3.2")[0].match(/^\| `keyflower\/[^`]+\\n`/gm).map((r) => r.slice(3, -3));
  const nth = (p) => domains.indexOf(p) + 1;
  check("17th and 18th L1 signing domains match CRYPTO-INVENTORY order",
    nth("keyflower/v2/erc3643-l1-intent") === 17 && nth("keyflower/v2/erc3643-l1-approval") === 18
      && nth("keyflower/v2/agent-spend") === 19 && nth("keyflower/v2/agent-spend-approval") === 20
      && l1.includes("99 bytes, 17th") && l1.includes("101 bytes, 18th"));
  const help = spawnSync(process.execPath, [join(ROOT, "cli.mjs"), "--help"], { encoding: "utf8", env: { PATH: process.env.PATH, KEYFLOWER_HOME: "/nonexistent" } }).stdout;
  const verbs = new Set([...help.matchAll(/^\s+kf (erc3643|wallet) ([a-z-]+(?:\|[a-z-]+)?)/gm)].flatMap((m) => m[2].split("|").map((v) => `${m[1]} ${v}`)));
  const used = [];
  for (const s of w5) for (const m of src(`wiki/pages/${s}.md`).matchAll(/kf (erc3643|wallet) ([a-z-]+)/g)) used.push(`${m[1]} ${m[2]}`);
  const unknown = [...new Set(used)].filter((v) => !verbs.has(v));
  check(`W5 pages name only real kf wallet / kf erc3643 commands (${new Set(used).size} used)`, used.length >= 8 && unknown.length === 0, unknown.join(", "));
  check("no W5 page or rendered repo doc carries raw LaTeX", w5.every((s) => !/\$2\^\{/.test(page(s))));

  // Every W5 page ends with "Where next": other wiki pages and a hands-on link.
  const wikiPages = new Set(pages.map((p) => `${p.slug}.html`));
  for (const slug of w5) {
    const b = main(page(slug));
    const tail = b.slice(b.lastIndexOf('<h2 id="where-next">'));
    const hrefs = [...tail.matchAll(/href="([^"]+)"/g)].map((m) => m[1].split("#")[0]);
    const wiki = new Set(hrefs.filter((h) => wikiPages.has(h) && h !== `${slug}.html`));
    const tool = hrefs.filter((h) => /^\.\.\/(agents|agent-wallet|agent-gateway)\.html$/.test(h) || /\/(contracts\/(WALLET-)?FUJI-RUNBOOK\.md)$/.test(h));
    const h2s = [...b.matchAll(/<h2 id="([^"]+)"/g)].map((m) => m[1]);
    check(`${slug} ends with "Where next" (${wiki.size} wiki pages, ${tool.length} hands-on)`,
      h2s.at(-1) === "where-next" && wiki.size >= 2 && tool.length >= 1, `last h2: ${h2s.at(-1)}`);
  }
}

console.log("\n11. Hidden bouquets: plan page (S0, planned module)");
{
  const pages = pagesOf(loadManifest());
  const { files } = buildWiki();
  const src = (f) => readFileSync(join(ROOT, f), "utf8");
  const entry = pages.find((p) => p.slug === "hidden-bouquets");
  const html = files.get("hidden-bouquets.html") || "";
  const plan = src("STEGO-PLAN.md");
  check("hidden-bouquets is a noindex page in Modules (preview)",
    entry?.section === "Modules (preview)" && entry.noindex && html.includes('<meta name="robots" content="noindex" />'));
  check("the page says up front that it is a preview, not audited, and which npm release has it",
    ["Preview, not audited", "in the npm package since 0.4.0"].every((t) => (src("wiki/pages/hidden-bouquets.md").split("\n").slice(0, 6).join(" ")).includes(t)));
  const rows = [...plan.matchAll(/^\| (S\d) \| [^|]+\| ([^|]+)\| ([^|]+)\|$/gm)];
  check(`STEGO-PLAN milestone table lists S0 to S7 with an effort each (${rows.length})`,
    rows.map((r) => r[1]).join(",") === "S0,S1,S2,S3,S4,S5,S6,S7" && rows.every((r) => /session/.test(r[2])));
  // Milestones marked Done must have their code in the repo.
  const doneCode = {
    S0: [],
    S1: ["site/flowers/lib/bouquet-pack.mjs", "site/lib/stego/core.mjs", "test/stego.mjs"],
    S2: ["site/lib/stego/envelope.mjs", "site/lib/stego/webcrypto.mjs", "stego.mjs", "test/kat.mjs"],
    S3: ["site/flowers/lib/composition.mjs", "site/flowers/lib/stall.mjs", "site/flowers/stall.html", "site/lib/stego/ordinary.mjs", "test/stego-browser.mjs"],
    S4: ["site/flowers/lib/reader.mjs", "site/flowers/lib/raster.mjs", "site/flowers/lib/detmath.mjs", "site/flowers/lib/png.mjs", "test/stego-read-soak.mjs", "test/stego-engines.mjs"],
    S5: ["site/flowers/lib/robust.mjs", "test/stego-robust.mjs", "test/stego-channel.mjs", "test/stego-robust-soak.mjs"],
    S6: ["stego-cli.mjs", "site/lib/stego/picture.mjs", "site/setup/hidden-bouquet.html", "agent/bouquet-mcp.mjs", "skills/hidden-bouquets/SKILL.md", "pack-signature.mjs", "site/flowers/lib/bouquet-pack.sig.json"],
  };
  const done = rows.filter((r) => /Done/.test(r[3])).map((r) => r[1]);
  check(`only milestones whose code exists are marked done (${done.join(", ")})`,
    done.every((m) => doneCode[m] && doneCode[m].every((f) => { try { src(f); return true; } catch { return false; } }))
      && rows.filter((r) => !doneCode[r[1]]).every((r) => !/Done/.test(r[3])));
  check("every planned milestone has a done-when", ["S1", "S2", "S3", "S4", "S5", "S6", "S7"].every((s) => {
    const body = plan.split(`### ${s}:`)[1]?.split("\n### ")[0] || "";
    return /\*\*(Done|Go) when/.test(body);
  }));
  check("decisions D1 to D12 are listed", Array.from({ length: 12 }, (_, i) => i + 1).every((n) => plan.includes(`| D${n} |`)));
  check("honest limit: hides the message, not the use of KEYflower",
    /hide the message, not the fact that you use KEYflower/i.test(plan) && /Not the fact that you use KEYflower/.test(src("wiki/pages/hidden-bouquets.md")));
  // The plan builds on real code: every repo path it names in backticks exists.
  const paths = [...new Set([...plan.matchAll(/`((?:site|src|test)\/[\w./-]+\.mjs|[A-Z-]+\.md)`/g)].map((m) => m[1]))];
  const missing = paths.filter((f) => { try { src(f); return false; } catch { return true; } });
  const planned = ["site/lib/stego/core.mjs"];
  check(`repo paths named in the plan exist, apart from the planned core module (${paths.length})`,
    missing.filter((f) => !planned.includes(f)).length === 0, missing.join(", "));
  check("the plan's species count matches the bouquet engine (24)", /24 species/.test(plan)
    && readFileSync(join(ROOT, "site/flowers/lib/species-list.mjs"), "utf8").match(/^\s+\["[a-z-]+", "/gm).length === 24);
  check("kf --help lists the three bouquet commands, marked preview (D6)", (() => {
    const help = spawnSync(process.execPath, [join(ROOT, "cli.mjs"), "--help"], { encoding: "utf8", env: { PATH: process.env.PATH, KEYFLOWER_HOME: "/nonexistent" } }).stdout;
    return ["hide", "reveal", "capacity"].every((v) => help.includes(`  kf bouquet ${v}`)) && /preview: hide a short secret/.test(help);
  })());
}

console.log(`\nwiki-build: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
