// plain-copy.mjs: the plain-language rules for KEYflower's marketing pages
// (SITE-WIKI-SPLIT.md, "The rule" and "Acronym budget"). Zero dependencies.
//
// A marketing page says what the product does for you. How it is built lives
// in the wiki (site/wiki/), and what to type lives in the setup portal
// (site/setup/). So the copy a reader sees, including tooltips, the <title>,
// the meta description and image labels, must carry no commands, flags, file
// names, file modes, module names or milestone codes, and only the acronyms
// on the budget.
//
// Used by test/site-browser.mjs. Run it directly to lint pages:
//   node scripts/plain-copy.mjs site/index.html site/agents.html

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** Acronyms a marketing page may use, each explained the first time. MIT is
 * the license name, MCP belongs on the agents page only, and ERC (named once,
 * as "ERC-3643, the standard for regulated tokens", which its buyers search
 * for) on the Agent Gateway page only. */
export const ACRONYM_BUDGET = ["AI", "QR", "MCP", "MIT", "ERC"];
export const ACRONYM_PAGES = { MCP: ["agents.html"], ERC: ["agent-gateway.html"] };
/** Upper-case words that are not acronyms: the brand wordmark (KEY<span>flower</span>). */
const NOT_ACRONYMS = new Set(["KEY"]);

const decode = (s) => s.replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
  .replace(/&quot;/g, '"').replace(/&#39;|&rsquo;/g, "'").replace(/&[a-z]+;|&#\d+;/g, " ");

/** Everything on the page a reader can see or hear: body text (no style,
 * script or comments), tooltips, title, meta description, aria labels and
 * iframe titles. */
export function readerText(html) {
  const attrs = [...html.matchAll(/<title>([\s\S]*?)<\/title>|<meta name="description" content="([^"]*)"|\b(?:data-tip|aria-label|title)="([^"]*)"/g)]
    .map((m) => m[1] ?? m[2] ?? m[3]);
  const body = html.slice(Math.max(0, html.indexOf("<body"))).replace(/<style[\s\S]*?<\/style>/g, "")
    .replace(/<script[\s\S]*?<\/script>/g, "").replace(/<!--[\s\S]*?-->/g, "").replace(/<[^>]+>/g, " ");
  return decode([...attrs, body].join("\n")).replace(/[ \t]+/g, " ");
}

const RULES = [
  ["a kf command", /\bkf\s/],
  ["a --flag", /--/],
  ["a module name (.mjs)", /\.mjs\b/],
  ["a file mode", /\b0[0-7]{3}\b/],
  ["a milestone code (ID1, L4, M5, W7)", /\b(?:ID|L|M|W)\d\b/],
  ["a file name (.json, .md, .txt, .kfsig)", /\w\.(?:json|md|txt|kfsig|asc|env)\b/],
  ["an npm script (test:..., bench:...)", /\b(?:test|bench|wiki|setup|fips):[a-z]/],
  ["an em dash", /\u2014/],
];

/** Problems with one marketing page's copy: [] when it is plain. */
export function plainCopyFindings(html, file = "") {
  const text = readerText(html);
  const out = [];
  for (const [what, re] of RULES) {
    const m = text.match(re);
    if (m) out.push(`${what}: "...${text.slice(Math.max(0, m.index - 30), m.index + 30).replace(/\s+/g, " ").trim()}..."`);
  }
  for (const a of acronymsIn(text)) {
    if (!ACRONYM_BUDGET.includes(a)) out.push(`acronym off the budget: ${a}`);
    else if (ACRONYM_PAGES[a] && !ACRONYM_PAGES[a].includes(file.split("/").pop())) out.push(`acronym ${a} belongs on ${ACRONYM_PAGES[a].join(", ")} only`);
  }
  return out;
}

/** Distinct upper-case tokens of two or more letters or digits ("AI", "QR"). */
export function acronymsIn(text) {
  return [...new Set(text.match(/\b[A-Z][A-Z0-9]+\b/g) || [])].filter((t) => !NOT_ACRONYMS.has(t) && /[A-Z]{2}/.test(t));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  let bad = 0;
  for (const f of process.argv.slice(2)) {
    const found = plainCopyFindings(readFileSync(f, "utf8"), f);
    bad += found.length;
    console.log(found.length ? `${f}\n  ${found.join("\n  ")}` : `${f}: plain`);
  }
  process.exit(bad ? 1 : 0);
}
