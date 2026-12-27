// wiki-gen.mjs: generated wiki pages (`npm run wiki:build`).
//
// A manifest source written `gen:<name>` is not a file: build-wiki.mjs calls
// the generator here, which reads the code itself and returns markdown. Because
// `wiki:check` rebuilds every page in memory and compares it with site/wiki/,
// a change to the CLI help, a site tooltip or a package export makes the wiki
// stale until it is rebuilt. That is the drift check.
//
//   gen:cli          every `kf` command, from `node cli.mjs --help`
//   gen:glossary     every `data-tip` tooltip on site/*.html, deduplicated
//   gen:library-api  every subpath in package.json `exports`, with its names
//
// Zero dependencies, deterministic (no clocks, no machine paths).

import { readFileSync, readdirSync, existsSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

// Markdown-escape plain text (wiki-md.mjs honours these backslash escapes).
export function mdText(s) {
  return String(s).replace(/([\\`*_{}\[\]<>|~])/g, "\\$1").replace(/^([-+#>])/, "\\$1");
}

// The wiki has no em dashes (test:wiki enforces it), so generated text drops
// them the way the hand-written pages do.
const noDash = (s) => String(s).replace(/\s*\u2014\s*/g, ": ");

// ---------------------------------------------------------------------------
// gen:cli
// ---------------------------------------------------------------------------

/** Run `kf --help` with a fixed home so no machine path leaks into the page. */
export function cliHelp(root) {
  const r = spawnSync(process.execPath, [join(root, "cli.mjs"), "--help"], {
    cwd: root,
    encoding: "utf8",
    env: { PATH: process.env.PATH || "", KEYFLOWER_HOME: "~/.keyflower" },
  });
  if (r.status !== 0) throw new Error(`gen:cli: kf --help exited ${r.status}: ${r.stderr}`);
  return r.stdout;
}

/** The command name of a synopsis line: words up to the first flag or placeholder. */
export function commandName(line) {
  const words = [];
  for (const w of line.trim().split(/\s+/)) {
    if (/^[\[<(-]/.test(w) || /^[A-Z][A-Z0-9_.]*$/.test(w)) break;
    words.push(w);
  }
  return words.join(" ");
}

/**
 * Parse `kf --help` into groups of entries.
 * @returns {{ groups: { title: string, entries: object[] }[], footer: string[] }}
 */
export function parseHelp(text) {
  const lines = text.replace(/\s+$/, "").split("\n").slice(1); // line 0 is the banner
  // The description column: where text starts on description-only lines.
  const counts = new Map();
  for (const l of lines) {
    const m = /^( {20,})\S/.exec(l);
    if (m) counts.set(m[1].length, (counts.get(m[1].length) || 0) + 1);
  }
  const col = [...counts].sort((a, b) => b[1] - a[1])[0][0];
  // A line holds a description when text starts exactly at the column after
  // at least two spaces (synopsis words are single-spaced).
  const split = (l) => {
    if (l.length > col && /\S/.test(l[col]) && / {2}$/.test(l.slice(0, col))) return [l.slice(0, col).trimEnd(), l.slice(col)];
    return [l.trimEnd(), ""];
  };
  const groups = [{ title: "", entries: [] }];
  const footer = [];
  let cur = null;
  let seenCommand = false;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (!l.trim()) { cur = null; continue; }
    if (/^\S/.test(l)) {
      const next = lines.slice(i + 1).find((x) => x.trim());
      if (seenCommand && /:$/.test(l) && next && /^ /.test(next)) {
        groups.push({ title: l.replace(/:$/, ""), entries: [] });
        cur = null;
      } else if (seenCommand) {
        footer.push(l);
      }
      continue;
    }
    const [left, right] = split(l);
    const g = groups[groups.length - 1];
    if (/^ {2}kf /.test(l)) {
      seenCommand = true;
      if (cur && cur.kind === "cmd" && !cur.desc.length) cur.synopsis.push(left.slice(2));
      else { cur = { kind: "cmd", synopsis: [left.slice(2)], desc: [], notes: [] }; g.entries.push(cur); }
    } else if (/^ {2}\S/.test(l)) {
      cur = { kind: "note", synopsis: [left.slice(2)], desc: [], notes: [] };
      g.entries.push(cur);
    } else if (cur) {
      if (left.trim() && cur.desc.length && cur.kind === "cmd") cur.notes.push(left.trim());
      else if (left.trim()) cur.synopsis.push(left.slice(2));
    }
    if (right && cur) cur.desc.push(right);
  }
  for (const g of groups) {
    for (const e of g.entries) {
      if (e.kind !== "cmd") continue;
      const names = e.synopsis.filter((s) => /^kf /.test(s)).map(commandName);
      // Several stacked synopsis lines share one description: name the entry
      // by what they have in common (`kf id crl import|list|…` -> `kf id crl`).
      let common = names[0].split(" ");
      for (const n of names.slice(1)) {
        const w = n.split(" ");
        let k = 0;
        while (k < common.length && common[k] === w[k]) k++;
        common = common.slice(0, k);
      }
      e.name = common.join(" ");
      e.verb = e.name.split(" ").slice(0, 2).join(" ");
    }
  }
  return { groups: groups.filter((g) => g.entries.length), footer };
}

const joinDesc = (lines) => noDash(lines.map((s) => s.trim()).join(" ").replace(/\s+/g, " "));

// Help prose as markdown: flags, environment variables and file names become
// code; everything else is escaped text. The first letter is capitalized.
// `kf X Y` keeps its second word only when `known` lists it as a command.
const CODE_RE = /(?<=^|[\s(,])(--?[a-z][a-z0-9-]*|[A-Z][A-Z0-9]*_[A-Z0-9_]+|[\w*./-]+\.(?:json|mjs|md|kfsig|kf2sess|html#g=|flower)|kf [a-z][a-z0-9-]*(?: [a-z][a-z0-9-]*)?)(?=$|[\s),;:.])/g;
export function proseMd(text, known = new Set()) {
  const t = noDash(text).replace(/^[a-z]/, (c) => c.toUpperCase());
  let out = "", at = 0;
  for (const m of t.matchAll(CODE_RE)) {
    let code = m[1];
    if (/^kf \S+ \S+$/.test(code) && !known.has(code)) code = code.split(" ").slice(0, 2).join(" ");
    out += mdText(t.slice(at, m.index)) + "`" + code + "`";
    at = m.index + code.length;
  }
  return out + mdText(t.slice(at));
}

function entryMd(e, known) {
  const out = ["```text", ...e.synopsis.map(noDash), "```", ""];
  if (e.desc.length) out.push(proseMd(joinDesc(e.desc), known), "");
  for (const n of e.notes) out.push(proseMd(n, known), "");
  return out;
}

export function renderCli(root) {
  const { groups, footer } = parseHelp(cliHelp(root));
  const all = groups.flatMap((g) => g.entries.map((e) => ({ ...e, group: g.title })));
  const verbs = [];
  for (const e of all) if (e.kind === "cmd" && !verbs.includes(e.verb)) verbs.push(e.verb);
  const known = new Set(all.filter((e) => e.kind === "cmd").flatMap((e) => e.name.split("|").length > 1
    ? [e.name, ...e.name.split(" ").pop().split("|").map((w) => e.name.split(" ").slice(0, -1).concat(w).join(" "))]
    : [e.name]));
  const anchor = (name) => name.replace(/[^a-z0-9 -]/gi, "").trim().replace(/\s+/g, "-").toLowerCase();

  const md = [
    "This page is generated from `kf --help` by `scripts/wiki-gen.mjs` every time",
    "the wiki is built, so it always matches the CLI that ships in the repo. If the",
    "help text changes and the wiki is not rebuilt, `npm run wiki:check` fails.",
    "",
    "Every command also prints this help with `--help`. `kf` and `keyflower` are",
    "the same program.",
    "",
    "## All commands",
    "",
    "| Command | What it does |",
    "|---|---|",
  ];
  for (const v of verbs) {
    const subs = [...new Set(all.filter((e) => e.kind === "cmd" && e.verb === v && e.name !== v)
      .map((e) => e.name.split(" ")[2]).filter(Boolean))];
    const top = all.find((e) => e.kind === "cmd" && e.name === v);
    const short = top ? proseMd(joinDesc(top.desc).split(/;|\s\(/)[0], known) : "";
    const subList = subs.map((s) => `\`${s}\``).join(", ");
    const what = !subs.length ? short : top ? `${short}; also ${subList}` : subList;
    md.push(`| [\`${v}\`](#${anchor(v)}) | ${what.replace(/\|/g, "\\|")} |`);
  }
  md.push("");

  // A titled help group introduces the verb it starts with; a second titled
  // group on the same verb (Owner approvals) becomes a sub-heading there.
  const intro = new Map(), groupVerb = new Map();
  for (const g of groups) if (g.title) {
    const v = g.entries.find((e) => e.kind === "cmd")?.verb;
    groupVerb.set(g.title, v);
    if (v && !intro.has(v)) intro.set(v, g.title);
  }
  for (const v of verbs) {
    md.push(`## \`${v}\``, "");
    if (intro.has(v)) md.push(mdText(noDash(intro.get(v))) + ".", "");
    const mine = [];
    // Notes (`ACTION: …`, the contracts relayer line) stay with the command
    // printed just before them.
    let owner = null;
    for (const e of all) {
      if (e.kind === "cmd") owner = e.verb;
      if (owner === v) mine.push(e);
    }
    const top = mine.filter((e) => e.kind === "cmd" && e.name === v);
    for (const e of top) md.push(...entryMd(e, known));
    let lastName = null;
    let lastGroup = top.length ? top[top.length - 1].group : null;
    for (const e of mine) {
      if (top.includes(e)) continue;
      if (e.group !== lastGroup && e.group && e.group !== intro.get(v) && groupVerb.get(e.group) === v) md.push(`*${mdText(noDash(e.group))}:*`, "");
      lastGroup = e.group;
      if (e.kind === "cmd" && e.name !== lastName) md.push(`### \`${e.name}\``, "");
      if (e.kind === "cmd") lastName = e.name;
      md.push(...entryMd(e, known));
    }
  }

  md.push("## Defaults and environment", "");
  // One paragraph per default line, per "Label:" line, and per sentence run.
  const paras = [];
  for (const l of footer) {
    const prev = paras[paras.length - 1];
    if (!prev || /^Default /.test(l) || /^Default /.test(prev[0]) || /^[A-Z][\w -]{0,30}: /.test(l) || /\.$/.test(prev[prev.length - 1])) paras.push([l]);
    else prev.push(l);
  }
  const defaults = paras.filter((p) => /^Default /.test(p[0]));
  if (defaults.length) {
    md.push("| Default | Path | Override |", "|---|---|---|");
    for (const [l] of defaults) {
      const m = /^Default ([^:]+):\s+(\S+)\s+\(override with ([^)]+)\)/.exec(l);
      if (m) md.push(`| ${mdText(m[1])} | \`${m[2]}\` | \`${m[3]}\` |`);
    }
    md.push("", "Set `KEYFLOWER_HOME` to move all of them at once (and the default garden",
      "folder, `~/.keyflower/garden`, which `kf garden` takes with `-d`).", "");
  }
  for (const p of paras.filter((x) => !/^Default /.test(x[0]))) md.push(`- ${proseMd(p.join(" "), known)}`);
  md.push("");
  return md.join("\n");
}

// ---------------------------------------------------------------------------
// gen:glossary
// ---------------------------------------------------------------------------

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
const decode = (s) => String(s)
  .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n))
  .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
  .replace(/&([a-z]+);/gi, (m, n) => ENTITIES[n.toLowerCase()] ?? m);

/** Folders of frozen marketing pages (wiki/archive/<name>/*.html), oldest
 * first: copies taken just before a plain-language rewrite cut their tooltips. */
export function archiveDirs(root) {
  const dir = join(root, "wiki", "archive");
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort()
    .map((name) => join(dir, name));
}

/** A marketing page as it stood before its rewrite (the newest archived copy),
 * or the live page if it was never rewritten. `file` is relative to site/. */
export function preRewritePage(root, file) {
  for (const d of archiveDirs(root).reverse()) if (existsSync(join(d, file))) return readFileSync(join(d, file), "utf8");
  return readFileSync(join(root, "site", file), "utf8");
}

const tipsIn = (file, html) => {
  const out = [];
  const re = /<(\w+)\b[^>]*\bdata-tip="([^"]*)"[^>]*>([\s\S]*?)<\/\1>/g;
  for (const m of html.matchAll(re)) {
    out.push({
      file,
      term: decode(m[3].replace(/<[^>]+>/g, "")).replace(/\s+/g, " ").trim(),
      tip: noDash(decode(m[2]).replace(/\s+/g, " ").trim()),
    });
  }
  return out;
};

/** Every tooltip on the marketing pages, the portal's hand-written tools
 * (site/setup/, skipping guides that build-setup.mjs generates) and the
 * archived pre-rewrite pages (wiki/archive/), so no tooltip written for an old
 * page is ever lost: { file, term, tip }, in page order, an archived tooltip
 * listed once unless the live page still carries it. `file` is relative to site/. */
export function harvestTooltips(root) {
  const seen = new Set();
  const out = [];
  for (const t of [...liveTooltips(root), ...archiveDirs(root).flatMap((d) =>
    readdirSync(d).filter((f) => f.endsWith(".html")).sort().flatMap((f) => tipsIn(f, readFileSync(join(d, f), "utf8"))))]) {
    const k = `${t.file}\n${t.term}\n${t.tip}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(t);
  }
  return out;
}

/** Tooltips on the live pages only. */
export function liveTooltips(root) {
  const dir = join(root, "site");
  const setup = join(dir, "setup");
  const files = readdirSync(dir).filter((f) => f.endsWith(".html")).sort();
  if (existsSync(setup)) {
    for (const f of readdirSync(setup).filter((f) => f.endsWith(".html")).sort()) {
      if (!readFileSync(join(setup, f), "utf8").includes('content="scripts/build-setup.mjs')) files.push(`setup/${f}`);
    }
  }
  return files.flatMap((file) => tipsIn(file, readFileSync(join(dir, file), "utf8")));
}

/** The key two spellings of one term share ("Harvest now, decrypt later"). */
export const termKey = (t) => t.toLowerCase().replace(/[-,]/g, " ").replace(/\s+/g, " ").trim();

const PAGE_LABEL = {
  "index.html": "Landing page", "agents.html": "Agents", "files.html": "Keys & files",
  "identity.html": "Identity", "bouquet.html": "Mechanics", "setup/garden.html": "Garden view",
  "setup/pair.html": "Pairing tool", "agent-gateway.html": "Agent Gateway", "agent-wallet.html": "Agent Wallet",
};

/** Deduplicate tooltips into sorted glossary entries. */
export function glossaryEntries(tips) {
  const byKey = new Map();
  for (const t of tips) {
    const k = termKey(t.term);
    if (!byKey.has(k)) byKey.set(k, []);
    byKey.get(k).push(t);
  }
  // A plural with a singular entry folds into it ("CRLs" into "CRL").
  for (const k of [...byKey.keys()]) {
    if (k.endsWith("s") && byKey.has(k.slice(0, -1))) {
      byKey.get(k.slice(0, -1)).push(...byKey.get(k));
      byKey.delete(k);
    }
  }
  // A word whose tooltip repeats another term's definition word for word
  // ("sound" carries the GGwave tip) folds into the more common term.
  for (const [k, list] of [...byKey]) {
    if (!byKey.has(k)) continue;
    for (const [k2, list2] of [...byKey]) {
      if (k2 === k || !byKey.has(k2) || list2.length > list.length) continue;
      if (list2.some((t) => list.some((u) => u.tip === t.tip))) { list.push(...list2); byKey.delete(k2); }
    }
  }
  // Sentence-start capitals are not part of the term ("Symmetric").
  const display = (t) => (/^[A-Z][a-z]+(?:-[a-z]+)*(?: [a-z]+)*$/.test(t) && !/^(?:Unix|Linux)\b/.test(t) ? t[0].toLowerCase() + t.slice(1) : t);
  const entries = [...byKey].map(([key, list]) => {
    const defs = [...new Set(list.map((t) => t.tip))];
    // The longest definition is the most complete one; ties go to page order.
    const def = defs.reduce((a, b) => (b.length > a.length ? b : a));
    // Of the spellings of the term itself, the most capitalized wins ("GPG").
    const caps = (t) => (t.term.match(/[A-Z]/g) || []).length;
    const base = list.filter((t) => termKey(t.term) === key).sort((a, b) => caps(b) - caps(a))[0] || list[0];
    return {
      key,
      term: display(base.term),
      spellings: [...new Set(list.map((t) => display(t.term)))],
      def,
      pages: [...new Set(list.map((t) => t.file))],
    };
  });
  const sortKey = (e) => e.term.toLowerCase().replace(/^[^a-z0-9]+/, "");
  return entries.sort((a, b) => (sortKey(a) < sortKey(b) ? -1 : sortKey(a) > sortKey(b) ? 1 : 0));
}

export function renderGlossary(root) {
  const tips = harvestTooltips(root);
  const entries = glossaryEntries(tips);
  const md = [
    `Every term the site explains in a tooltip, in one place: ${tips.length} tooltips`,
    `across ${new Set(tips.map((t) => t.file)).size} pages, ${entries.length} terms once duplicates are merged.`,
    "This page is generated by `scripts/wiki-gen.mjs` from the `data-tip` text on",
    "`site/*.html` and on the pre-rewrite copies of the marketing pages in",
    "`wiki/archive/`, so a new tooltip shows up here on the next wiki build and",
    "none is lost when a page is rewritten in plain language. Where a",
    "term is explained differently on different pages, the fullest wording is",
    "shown. Each term has its own anchor, so you can link straight to it.",
    "",
  ];
  let letter = null;
  for (const e of entries) {
    const first = (e.term.match(/[a-z0-9]/i)?.[0] || "#").toUpperCase();
    const head = /[0-9]/.test(first) ? "0-9" : first;
    if (head !== letter) { md.push(`## ${head}`, ""); letter = head; }
    md.push(`### ${mdText(e.term)}`, "");
    md.push(mdText(e.def), "");
    const also = e.spellings.filter((s) => s.toLowerCase() !== e.term.toLowerCase());
    const where = e.pages.map((f) => `[${PAGE_LABEL[f] || f}](../../site/${f})`).join(", ");
    md.push(`*Explained on:* ${where}.${also.length ? ` *Also tooltipped as:* ${also.map(mdText).join(", ")}.` : ""}`, "");
  }
  return md.join("\n");
}

// ---------------------------------------------------------------------------
// gen:library-api
// ---------------------------------------------------------------------------

// The subpaths in the newest npm release. test:wiki checks this list against
// `git show v<version>:package.json` whenever the tag is available.
export const RELEASED = {
  version: "0.4.0",
  exports: [".", "./handshake", "./ratchet", "./identity", "./session", "./living", "./storage", "./migration",
    "./garden", "./suite", "./hwkey", "./tunnel/session", "./tunnel/reliable", "./tunnel/net",
    "./tunnel/relay", "./tunnel/relay-server", "./tunnel/mcp", "./tunnel/policy", "./tunnel/padding",
    "./tunnel/lifecycle", "./agent/intent-core", "./agent/wallet", "./agent/wallet-mcp",
    "./agent/wallet-chain", "./agent/wallet-owner", "./agent/wallet-audit", "./agent/erc3643",
    "./agent/erc3643-mcp", "./agent/erc3643-audit", "./package.json"],
};

/** Named exports of an ES module, read from its source (no import, no side effects). */
export function exportedNames(src) {
  const names = [];
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  for (const m of code.matchAll(/^export\s+(?:async\s+)?(?:function\*?|class|const|let|var)\s+([A-Za-z_$][\w$]*)/gm)) names.push(m[1]);
  for (const m of code.matchAll(/^export\s+(?:const|let|var)\s+\{([^}]*)\}/gm)) {
    for (const p of m[1].split(",")) { const n = p.split(":").pop().trim(); if (n) names.push(n); }
  }
  for (const m of code.matchAll(/^export\s*\{([^}]*)\}/gm)) {
    for (const p of m[1].split(",")) {
      const n = p.trim().split(/\s+as\s+/).pop().trim();
      if (n) names.push(n);
    }
  }
  if (/^export\s+default\b/m.test(code)) names.push("default");
  return [...new Set(names)];
}

/** The one-line purpose llms.txt gives each subpath, if any. */
export function llmsPurposes(root) {
  const txt = readFileSync(join(root, "site", "llms.txt"), "utf8");
  const sec = txt.split(/^## /m).find((s) => /^Programmatic ESM Entrypoints/.test(s)) || "";
  const map = new Map();
  for (const m of sec.matchAll(/^- `(keyflower(?:\/[\w./-]+)?)`: (.+)$/gm)) map.set(m[1], m[2]);
  return map;
}

function headerPurpose(src) {
  const lines = [];
  for (const l of src.split("\n")) {
    if (l.startsWith("#!")) continue;
    if (!/^\/\//.test(l) || /^\/\/\s*$/.test(l)) { if (lines.length) break; else continue; }
    lines.push(l.replace(/^\/\/\s?/, ""));
  }
  return noDash(lines.join(" ").replace(/^KEYflower(?: [a-z ]+)?\s*\u2014\s*/, "")).replace(/\s+/g, " ").trim();
}

export function libraryExports(root) {
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  const purposes = llmsPurposes(root);
  return Object.entries(pkg.exports).map(([sub, file]) => {
    const spec = sub === "." ? "keyflower" : `keyflower/${sub.slice(2)}`;
    const path = file.replace(/^\.\//, "");
    const isJs = path.endsWith(".mjs");
    const src = isJs ? readFileSync(join(root, path), "utf8") : "";
    return {
      sub, spec, path,
      released: RELEASED.exports.includes(sub),
      purpose: purposes.get(spec) || (isJs ? headerPurpose(src) : "Package metadata."),
      fromLlms: purposes.has(spec),
      names: isJs ? exportedNames(src) : [],
    };
  });
}

export function renderLibraryApi(root) {
  const list = libraryExports(root);
  const released = list.filter((e) => e.released).length;
  const md = [
    "## Every entry point",
    "",
    ...(released === list.length
      ? [`The package exports **${list.length}** subpaths, all in the npm release`, `\`keyflower@${RELEASED.version}\`. The table and the sections below are generated from`]
      : [`The package exports **${list.length}** subpaths on \`main\`; **${released}** of them are in the`,
        `published npm release \`keyflower@${RELEASED.version}\`. The rest are on \`main\` only and will ship in`,
        "the next release. The table and the sections below are generated from"]),
    "`package.json` and the module sources by `scripts/wiki-gen.mjs`, so they",
    "cannot drift from the code.",
    "",
    "| Import | File | In npm |",
    "|---|---|---|",
  ];
  const checks = [
    "## Checks you have to ask for",
    "",
    "The commands always check a peer and the revocation list. From code, some checks",
    "refuse when you leave them out, and some only run when you ask:",
    "",
    "| Function | If you leave it out |",
    "|---|---|",
    "| `createInitiatorBridgeSession`, `createResponderBridgeSession`, `createOnlineInitiator`, `createOnlineResponder`, `pairExternalPeer`, `linkExternalInGarden` without a pin | throws, unless `allowUnpinned: true` |",
    "| `pollinate` without `expectPeerFingerprint` | **accepts any signed pollen**; compare `identityFingerprint(peer)` yourself |",
    "| `initResponder` without `peer` | **does not check who speaks first** |",
    "| `verifyIdentityCard`, `verifyArtifact`, `verifyChallengeProof`, `verifyAgentIntent`, `verifySpendIntent` without `expectFingerprint` | **a good signature from anyone passes**; the result carries the fingerprint |",
    "| `verifyChallengeProof` without `challenge` or `expectedNonce` | **a recorded proof passes** until it expires; `createChallengeVerifier` takes each nonce once |",
    "| `isRevoked` anywhere, and `Garden` without `dropRevoked` | **revocations are not looked at**; use `createRevocationChecker(loadCrl(path))` |",
    "| the bridges without `policy` | **every tool is open** to the peer |",
    "| `createResponderBridgeSession` with a `prekey` you use again, without `onFirstMessage` | **a recorded first message opens a new session**; use `usedMessageLog(dir)` |",
    "",
  ];
  const anchor = (spec) => spec.replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "").toLowerCase();
  for (const e of list) {
    md.push(`| [\`${e.spec}\`](#${anchor(e.spec)}) | \`${e.path}\` | ${e.released ? RELEASED.version : "main only"} |`);
  }
  md.push("", ...checks, "## The entry points one by one", "");
  for (const e of list) {
    md.push(`### ${e.spec}`, "");
    md.push(`\`import … from "${e.spec}"\` loads [\`${e.path}\`](../../${e.path}). ${e.released ? `In \`keyflower@${RELEASED.version}\`.` : "On `main` only, not yet in an npm release."}`, "");
    // llms.txt purposes are markdown already; module headers are plain text.
    md.push(e.fromLlms ? noDash(e.purpose) : mdText(e.purpose), "");
    if (e.names.length) md.push(`**Exports (${e.names.length}):** ${e.names.map((n) => `\`${n}\``).join(", ")}`, "");
  }
  return md.join("\n");
}

// ---------------------------------------------------------------------------

/** name -> { from: files the page is generated from, render(root) -> markdown } */
export const GENERATORS = {
  cli: { from: ["cli.mjs"], render: renderCli },
  glossary: { from: ["site/*.html", "site/setup/*.html", "wiki/archive/*/*.html"], render: renderGlossary },
  "library-api": { from: ["package.json", "site/llms.txt"], render: renderLibraryApi },
};
