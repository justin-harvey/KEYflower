// wiki-md.mjs: the zero-dependency markdown to HTML converter behind the
// KEYflower wiki (`npm run wiki:build`).
//
// Deliberately small. It covers what the repo docs actually use, and nothing
// else: YAML front matter (stripped), ATX headings with GitHub-style anchors,
// paragraphs, nested bullet / ordered / task lists, GFM tables (alignment and
// escaped pipes), fenced and indented code, blockquotes, horizontal rules,
// inline code, links, images, autolinks, bold, italic and strikethrough.
//
// Raw HTML in the source is always escaped, never passed through, so a doc can
// never inject markup into the site. Every link goes through `resolveHref`,
// which is how `CRYPTO.md#vectors` becomes `audit-pack.html#vectors`.

const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" };

/** Escape text for HTML. Keeps entities the author already wrote (`&amp;`). */
export function escapeHtml(s) {
  return String(s)
    .replace(/&(?![a-zA-Z][a-zA-Z0-9]{1,31};|#\d{1,7};|#x[0-9a-fA-F]{1,6};)/g, "&amp;")
    .replace(/[<>"]/g, (c) => ESC[c]);
}

/** Escape for an attribute value, including every `&`. */
export function escapeAttr(s) {
  return String(s).replace(/[&<>"]/g, (c) => ESC[c]);
}

/** GitHub's heading anchor rule: lowercase, drop punctuation, spaces to `-`. */
export function slugify(text) {
  return String(text)
    .toLowerCase()
    .trim()
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .replace(/\s/g, "-");
}

/** Plain text of an inline markdown string (for anchors and titles). */
export function inlineText(src) {
  return String(src)
    .replace(/`+([^`]*)`+/g, "$1")
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\\([\\`*_{}\[\]()#+\-.!|~<>])/g, "$1")
    .replace(/(\*\*|__|~~)(.+?)\1/g, "$2")
    .replace(/(^|\W)[*_](\S(?:.*?\S)?)[*_](?=\W|$)/g, "$1$2");
}

// ---------------------------------------------------------------------------
// Inline
// ---------------------------------------------------------------------------

const PH = "\u0000";

function makeStore() {
  const items = [];
  return {
    put(html) { items.push(html); return `${PH}${items.length - 1}${PH}`; },
    restore(s) {
      let out = s, prev;
      do { prev = out; out = out.replace(/\u0000(\d+)\u0000/g, (_, i) => items[+i]); } while (out !== prev);
      return out;
    },
  };
}

// Find the index of the bracket that closes the one at `open`, or -1.
function matchClose(s, open, oc, cc) {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    const ch = s[i];
    if (ch === "\\") { i++; continue; }
    if (ch === oc) depth++;
    else if (ch === cc && --depth === 0) return i;
  }
  return -1;
}

/**
 * Render one line (or a joined paragraph) of inline markdown.
 * @param {string} src
 * @param {{ resolveHref?: (href: string) => string }} [ctx]
 */
export function renderInline(src, ctx = {}, store = makeStore()) {
  const resolve = ctx.resolveHref || ((h) => h);
  let s = String(src);

  // 1. Code spans first: nothing inside them is markdown.
  s = s.replace(/(`+)([\s\S]*?[^`])\1(?!`)/g, (_, ticks, body) => {
    let code = body;
    if (/^ .* $/.test(code) && code.trim()) code = code.slice(1, -1);
    return store.put(`<code>${escapeAttr(code)}</code>`);
  });

  // 2. Backslash escapes become literal characters.
  s = s.replace(/\\([\\`*_{}\[\]()#+\-.!|~<>])/g, (_, c) => store.put(escapeAttr(c)));

  // 3. Images and links, scanned by hand so `[![badge](img)](url)` and URLs
  //    with parentheses both work.
  let out = "";
  for (let i = 0; i < s.length; ) {
    const isImg = s[i] === "!" && s[i + 1] === "[";
    if (s[i] === "[" || isImg) {
      const open = isImg ? i + 1 : i;
      const close = matchClose(s, open, "[", "]");
      if (close > 0 && s[close + 1] === "(") {
        const pend = matchClose(s, close + 1, "(", ")");
        if (pend > 0) {
          const label = s.slice(open + 1, close);
          const m = s.slice(close + 2, pend).trim().match(/^<?([^\s>]*)>?(?:\s+["'](.*)["'])?$/);
          if (m) {
            const [, url, title] = m;
            const t = title ? ` title="${escapeAttr(store.restore(title))}"` : "";
            if (isImg) {
              const src2 = resolve(store.restore(url), { image: true });
              out += store.put(`<img src="${escapeAttr(src2)}" alt="${escapeAttr(inlineText(store.restore(label)))}"${t} loading="lazy" />`);
            } else {
              const href = resolve(store.restore(url));
              const ext = /^https?:\/\//i.test(href) ? ' rel="noopener"' : "";
              out += store.put(`<a href="${escapeAttr(href)}"${t}${ext}>${renderInline(label, ctx, store)}</a>`);
            }
            i = pend + 1;
            continue;
          }
        }
      }
    }
    out += s[i++];
  }
  s = out;

  // 4. Autolinks: <https://...> and bare URLs.
  s = s.replace(/<(https?:\/\/[^\s>]+)>/g, (_, u) => store.put(`<a href="${escapeAttr(u)}" rel="noopener">${escapeAttr(u)}</a>`));
  s = s.replace(/(^|[\s(])(https?:\/\/[^\s<\u0000]*[^\s<\u0000.,;:!?)'"])/g,
    (_, pre, u) => pre + store.put(`<a href="${escapeAttr(u)}" rel="noopener">${escapeAttr(u)}</a>`));

  // 5. Everything left is text: escape it, then apply emphasis.
  s = escapeHtml(s);
  s = s.replace(/\*\*(?=\S)([\s\S]*?\S)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/(^|[^\p{L}\p{N}_])__(?=\S)([\s\S]*?\S)__(?![\p{L}\p{N}_])/gu, "$1<strong>$2</strong>");
  s = s.replace(/~~(?=\S)([\s\S]*?\S)~~/g, "<del>$1</del>");
  s = s.replace(/(^|[^*\p{L}\p{N}])\*(?=[^\s*])([\s\S]*?[^\s*])\*(?![*\p{L}\p{N}])/gu, "$1<em>$2</em>");
  s = s.replace(/(^|[^\p{L}\p{N}_])_(?=\S)([\s\S]*?\S)_(?![\p{L}\p{N}_])/gu, "$1<em>$2</em>");

  return store.restore(s);
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

const RE = {
  fence: /^( {0,3})(`{3,}|~{3,})\s*([^`\s]*)[^`]*$/,
  heading: /^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$/,
  hr: /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/,
  quote: /^ {0,3}> ?/,
  bullet: /^( *)([-*+])( +|$)(.*)$/,
  ordered: /^( *)(\d{1,9})([.)])( +|$)(.*)$/,
  tableSep: /^ {0,3}\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$/,
};

const indentOf = (line) => line.match(/^ */)[0].length;
const isBlank = (line) => /^\s*$/.test(line);

function listMarker(line) {
  let m = line.match(RE.bullet);
  if (m && !RE.hr.test(line)) return { indent: m[1].length, ordered: false, width: m[1].length + 1 + Math.min(m[3].length || 1, 4), rest: m[4] };
  m = line.match(RE.ordered);
  if (m) return { indent: m[1].length, ordered: true, start: +m[2], width: m[1].length + m[2].length + 1 + Math.min(m[4].length || 1, 4), rest: m[5] };
  return null;
}

function splitRow(line) {
  let row = line.trim();
  if (row.startsWith("|")) row = row.slice(1);
  if (row.endsWith("|") && !row.endsWith("\\|")) row = row.slice(0, -1);
  const cells = [];
  let cur = "";
  for (let i = 0; i < row.length; i++) {
    if (row[i] === "\\" && row[i + 1] === "|") { cur += "|"; i++; continue; }
    if (row[i] === "|") { cells.push(cur.trim()); cur = ""; continue; }
    cur += row[i];
  }
  cells.push(cur.trim());
  return cells;
}

function startsBlock(line) {
  return RE.fence.test(line) || RE.heading.test(line) || RE.hr.test(line) ||
    RE.quote.test(line) || !!listMarker(line);
}

/**
 * Convert a markdown document to HTML.
 * @param {string} md
 * @param {{ resolveHref?: (href: string, opts?: object) => string, headingOffset?: number,
 *           ids?: Map<string, number>, onHeading?: (h: {level:number,text:string,id:string}) => void }} [ctx]
 */
export function renderMarkdown(md, ctx = {}) {
  let src = String(md).replace(/\r\n?/g, "\n").replace(/\t/g, "    ");
  src = src.replace(/^---\n[\s\S]*?\n---\n/, "");
  const ids = ctx.ids || new Map();
  return renderBlocks(src.split("\n"), { ...ctx, ids });
}

function uniqueId(ids, base) {
  const b = base || "section";
  const n = ids.get(b);
  if (n === undefined) { ids.set(b, 0); return b; }
  ids.set(b, n + 1);
  return `${b}-${n + 1}`;
}

function renderBlocks(lines, ctx, tight = false) {
  const html = [];
  let i = 0;
  const inline = (s) => renderInline(s, ctx);

  while (i < lines.length) {
    const line = lines[i];
    if (isBlank(line)) { i++; continue; }

    // Fenced code.
    let m = line.match(RE.fence);
    if (m) {
      const [, ind, fence, lang] = m;
      const body = [];
      i++;
      while (i < lines.length && !new RegExp(`^ {0,3}${fence[0]}{${fence.length},}\\s*$`).test(lines[i])) {
        body.push(lines[i].replace(new RegExp(`^ {0,${ind.length}}`), ""));
        i++;
      }
      i++;
      const cls = lang ? ` class="language-${escapeAttr(lang)}"` : "";
      html.push(`<pre><code${cls}>${escapeAttr(body.join("\n"))}</code></pre>`);
      continue;
    }

    // Indented code (four spaces, not inside a paragraph).
    if (indentOf(line) >= 4) {
      const body = [];
      while (i < lines.length && (indentOf(lines[i]) >= 4 || isBlank(lines[i]))) { body.push(lines[i].slice(4)); i++; }
      while (body.length && isBlank(body[body.length - 1])) body.pop();
      html.push(`<pre><code>${escapeAttr(body.join("\n"))}</code></pre>`);
      continue;
    }

    // Heading.
    m = line.match(RE.heading);
    if (m) {
      const level = Math.min(6, m[1].length + (ctx.headingOffset || 0));
      const text = (m[2] || "").trim();
      const id = uniqueId(ctx.ids, slugify(inlineText(text)));
      if (ctx.onHeading) ctx.onHeading({ level, text: inlineText(text), id });
      html.push(`<h${level} id="${escapeAttr(id)}">${inline(text)}<a class="anchor" href="#${escapeAttr(id)}" aria-label="Link to this section">#</a></h${level}>`);
      i++;
      continue;
    }

    // Horizontal rule.
    if (RE.hr.test(line)) { html.push("<hr />"); i++; continue; }

    // Blockquote.
    if (RE.quote.test(line)) {
      const body = [];
      while (i < lines.length && !isBlank(lines[i])) {
        if (RE.quote.test(lines[i])) body.push(lines[i].replace(RE.quote, ""));
        else if (body.length && !startsBlock(lines[i])) body.push(lines[i]);
        else break;
        i++;
      }
      html.push(`<blockquote>\n${renderBlocks(body, ctx)}\n</blockquote>`);
      continue;
    }

    // Table: a row, then a separator row.
    if (line.includes("|") && i + 1 < lines.length && RE.tableSep.test(lines[i + 1]) && lines[i + 1].includes("-")) {
      const head = splitRow(line);
      const align = splitRow(lines[i + 1]).map((c) =>
        c.startsWith(":") && c.endsWith(":") ? "center" : c.endsWith(":") ? "right" : c.startsWith(":") ? "left" : "");
      i += 2;
      const rows = [];
      while (i < lines.length && !isBlank(lines[i]) && lines[i].includes("|")) rows.push(splitRow(lines[i++]));
      const cell = (tag, c, k) => `<${tag}${align[k] ? ` style="text-align:${align[k]}"` : ""}>${inline(c ?? "")}</${tag}>`;
      html.push(
        `<div class="wiki-table"><table>\n<thead><tr>${head.map((c, k) => cell("th", c, k)).join("")}</tr></thead>\n` +
        `<tbody>\n${rows.map((r) => `<tr>${head.map((_, k) => cell("td", r[k], k)).join("")}</tr>`).join("\n")}\n</tbody>\n</table></div>`,
      );
      continue;
    }

    // List.
    const lm = listMarker(line);
    if (lm) { i = renderList(lines, i, lm, ctx, html); continue; }

    // Paragraph: runs until a blank line or the start of another block.
    const para = [line.trim()];
    i++;
    while (i < lines.length && !isBlank(lines[i]) && !startsBlock(lines[i]) &&
           !(lines[i].includes("|") && i + 1 < lines.length && RE.tableSep.test(lines[i + 1]) && lines[i + 1].includes("-"))) {
      para.push(lines[i].trim());
      i++;
    }
    const body = inline(para.join("\n"));
    html.push(tight ? body : `<p>${body}</p>`);
  }
  return html.join("\n");
}

function renderList(lines, i, first, ctx, html) {
  const ordered = first.ordered;
  const base = first.indent;
  const items = [];
  let loose = false;

  while (i < lines.length) {
    const lm = listMarker(lines[i]);
    if (!lm || lm.indent !== base || lm.ordered !== ordered) break;
    const content = [lm.rest];
    const col = lm.width;
    i++;
    let sawBlank = false;
    while (i < lines.length) {
      const l = lines[i];
      if (isBlank(l)) { sawBlank = true; content.push(""); i++; continue; }
      const ind = indentOf(l);
      if (ind >= col || (ind > base && listMarker(l))) {
        if (sawBlank && content.some((c) => c && !listMarker(c))) loose = loose || !listMarker(l.slice(Math.min(ind, col)));
        content.push(l.slice(Math.min(ind, col)));
        sawBlank = false;
        i++;
        continue;
      }
      if (!sawBlank && !startsBlock(l)) { content.push(l.trim()); i++; continue; } // lazy continuation
      break;
    }
    // Trailing blanks belong between items: a blank then a sibling makes it loose.
    while (content.length && content[content.length - 1] === "") {
      content.pop();
      const next = i < lines.length ? listMarker(lines[i]) : null;
      if (next && next.indent === base && next.ordered === ordered) loose = true;
    }
    items.push(content);
  }

  const out = items.map((content) => {
    let task = "";
    const t = content[0].match(/^\[( |x|X)\]\s+(.*)$/);
    if (t) {
      task = `<input type="checkbox" disabled${t[1] === " " ? "" : " checked"} /> `;
      content = [t[2], ...content.slice(1)];
    }
    return `<li${task ? ' class="task"' : ""}>${task}${renderBlocks(content, ctx, !loose)}</li>`;
  });
  const start = ordered && first.start !== 1 ? ` start="${first.start}"` : "";
  html.push(ordered ? `<ol${start}>\n${out.join("\n")}\n</ol>` : `<ul>\n${out.join("\n")}\n</ul>`);
  return i;
}
