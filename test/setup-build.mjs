// setup-build.mjs: checks for the setup portal (scripts/build-setup.mjs,
// setup/manifest.json, setup/pages/*.md, site/setup/). `npm run test:setup`.
//
//   1. Manifest and build: valid, deterministic, `setup:check` clean, every
//      guide ends in wiki links, no em dashes, the tools live in site/setup/.
//   2. W6 done-when: every command line in every command block on the
//      marketing site (and the two moved tools) exists in a portal guide, and
//      every inline `kf` / `npm` / `node` command the site names is in the
//      portal too.
//   3. Verify against the code: every `kf` command in the portal names a real
//      verb, and every flag it passes is in that verb's `kf --help` synopsis
//      (or is a short alias the parser maps to one). npm scripts and repo
//      paths the guides use exist.
//   4. The move: old tool pages are gone, site/_redirects 301s both old URLs,
//      and no doc outside the history files still points at the old paths.
//   5. Tool policy builder: its output passes the real policy loader
//      (tunnel/mcp-policy.mjs) and enforces what it says, and its default
//      methods match `kf garden policy grant` in cli.mjs.

import { readFileSync, readdirSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import {
  loadManifest, validateManifest, tasksOf, taskFile, buildSetup, diffSetup, guideSource,
} from "../scripts/build-setup.mjs";
import { buildPolicy, defaultMethods, parseList, isBlocking } from "../site/setup/policy-builder.mjs";
import { buildCardPolicy, dollarsToCents, endOfDayUtc, parseMerchants, QUICK_PICKS } from "../site/setup/card-policy-builder.mjs";
import { normalizeCardPolicy, cardPolicyHash } from "../agent/card.mjs";
import { isStripeCategory } from "../agent/card-categories.mjs";
import { createMcpPolicy } from "../tunnel/mcp-policy.mjs";
import { preRewritePage } from "../scripts/wiki-gen.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
let pass = 0, fail = 0;
function check(name, cond, detail = "") {
  if (cond) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; console.error(`  FAIL ${name}${detail ? `: ${detail}` : ""}`); }
}
const read = (f) => readFileSync(join(ROOT, f), "utf8");
const EM = /\u2014|&mdash;|&#8212;/;
const decode = (s) => s.replace(/<[^>]+>/g, "").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
  .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&");

/** Command lines of a code block: continuations joined, comments dropped, spaces collapsed. */
function commandLines(block) {
  const out = [];
  let cur = "";
  for (const raw of block.split("\n")) {
    let line = raw.replace(/\s+$/, "");
    if (/^\s*#/.test(line)) continue;
    line = line.replace(/\s+#\s.*$/, "");
    if (line.endsWith("\\")) { cur += line.slice(0, -1) + " "; continue; }
    cur += line;
    const norm = cur.replace(/\s+/g, " ").trim();
    if (norm) out.push(norm);
    cur = "";
  }
  return out;
}
const preBlocks = (html) => [...html.matchAll(/<pre[^>]*>([\s\S]*?)<\/pre>/g)].map((m) => decode(m[1]));

const manifest = loadManifest();
const tasks = tasksOf(manifest);
const guides = tasks.filter((t) => t.kind === "guide");
const { files, problems } = buildSetup();

// ---------------------------------------------------------------------------
console.log("1. Manifest and build");
{
  check("manifest is valid", validateManifest(manifest).length === 0, validateManifest(manifest).join("; "));
  check("build reports no problems (every link resolves, every wiki anchor exists)", problems.length === 0, problems.join("; "));
  check(`one page per guide (${guides.length})`, files.size === guides.length && guides.every((t) => files.has(taskFile(t))));
  check("build is deterministic", [...buildSetup().files].every(([f, h]) => files.get(f) === h));
  const d = diffSetup(files);
  check("setup:check is clean (committed pages match the sources)", d.clean, JSON.stringify(d));
  const spec = ["Install", "Plant your first key", "Lock it to this computer", "Pair two devices", "Encrypted chat", "Living keys",
    "Connect two agents", "Tool policy builder", "Run your own relay", "Multi-tenant garden", "Identity: share, sign, prove, rotate, revoke",
    "Agent Gateway setup", "Check your install", "Pairing tool", "Garden view"];
  const titles = new Set(tasks.map((t) => t.title));
  check("portal has every task in the W6 spec", spec.every((t) => titles.has(t)), spec.filter((t) => !titles.has(t)).join(", "));
  const tools = tasks.filter((t) => t.kind === "tool").map((t) => t.file).sort();
  check("tools are the two moved pages and the hidden bouquet page, served from site/setup/", JSON.stringify(tools) === '["garden.html","hidden-bouquet.html","pair.html"]' && tools.every((f) => existsSync(join(ROOT, "site/setup", f))));
  const noLearn = guides.filter((t) => t.slug !== "index" && !/## Learn how it works\n[\s\S]*\]\(wiki:/.test(read(guideSource(t))));
  check("every guide ends with a Learn how it works section that links the wiki", noLearn.length === 0, noLearn.map((t) => t.slug).join(", "));
  const dashSrc = guides.filter((t) => EM.test(read(guideSource(t))));
  const dashOut = [...files].filter(([, h]) => EM.test(h)).map(([f]) => f);
  const dashAssets = ["site/setup.css", "site/setup.js", "site/setup/policy-builder.mjs", "setup/widgets/policy-builder.html", "site/setup/card-policy-builder.mjs", "setup/widgets/card-policy-builder.html", "site/setup/card-categories.mjs"].filter((f) => EM.test(read(f)));
  check("no em dashes in guide sources, built pages or portal assets", !dashSrc.length && !dashOut.length && !dashAssets.length, [...dashSrc.map((t) => t.slug), ...dashOut, ...dashAssets].join(", "));
  const noindex = guides.filter((t) => t.noindex).map((t) => t.slug).sort();
  check("module previews (Agent Gateway, payment paths, Hidden bouquets) stay noindex",
    JSON.stringify(noindex) === '["agent-gateway","agent-wallet","card-policy","card-rail","card-rail-try","hide-a-message","payments"]' && noindex.every((s) => files.get(`${s}.html`).includes('<meta name="robots" content="noindex" />')));
  check("every guide page carries the build-setup generator tag", [...files.values()].every((h) => h.includes('content="scripts/build-setup.mjs')));
  check("tool pages are hand-written (never touched by the build)", tools.every((f) => !read(`site/setup/${f}`).includes('content="scripts/build-setup.mjs')));
}

// ---------------------------------------------------------------------------
console.log("\n2. Done-when: every command on the marketing site is in the portal");
const portalLines = new Set([...files.values()].flatMap(preBlocks).flatMap(commandLines));
const portalText = [...portalLines].join("\n");
{
  // Rewritten marketing pages count as they stood before the rewrite
  // (wiki/archive/), so the portal must keep every command they ever showed.
  const marketing = readdirSync(join(ROOT, "site")).filter((f) => f.endsWith(".html")).concat(["setup/garden.html", "setup/pair.html"]);
  const page = (f) => (f.startsWith("setup/") ? read(`site/${f}`) : preRewritePage(ROOT, f));
  // Lines that no longer work as they stood, and the guide line that replaced them.
  const CHANGED = new Map([["kf chat start --role responder", 'kf chat start --role responder --expect "<alice fingerprint>"']]); // 0.4.0: refuses without --expect
  let blocks = 0, lines = 0;
  const missing = [];
  for (const f of marketing) {
    for (const b of preBlocks(page(f))) {
      const ls = commandLines(b);
      if (!ls.length) continue;
      blocks++;
      for (const l of ls) { lines++; if (!portalLines.has(CHANGED.get(l) ?? l)) missing.push(`${f}: ${l}`); }
    }
  }
  check(`every line of all ${blocks} marketing command blocks (${lines} lines) is in a portal guide`, missing.length === 0 && blocks >= 15, missing.join(" | "));

  // Inline commands the marketing copy names (`kf garden init|plant|wire`,
  // `npm run bench:quick`, `node ratchet.mjs`): each command path is in the portal.
  const inline = new Set();
  for (const f of marketing) {
    for (const m of page(f).matchAll(/<code[^>]*>([\s\S]*?)<\/code>/g)) {
      const c = decode(m[1]).trim();
      if (!/^(kf|npm|node) /.test(c)) continue;
      const words = [];
      for (const w of c.split(/\s+/)) { if (/^[-"'<@]|^wss?:/.test(w)) break; words.push(w); }
      // expand a|b alternatives into separate commands
      let alts = [[]];
      for (const w of words) alts = alts.flatMap((a) => w.split("|").map((x) => [...a, x]));
      for (const a of alts) inline.add(a.join(" "));
    }
  }
  const missingInline = [...inline].filter((c) => !portalLines.has(c) && !new RegExp(`(^|\\n| -- )${c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}( |$)`, "m").test(portalText));
  check(`every inline command the marketing pages name (${inline.size}) is run in a portal guide`, missingInline.length === 0 && inline.size >= 40, missingInline.join(", "));
}

// ---------------------------------------------------------------------------
console.log("\n3. Verify against the code");
{
  const help = spawnSync(process.execPath, [join(ROOT, "cli.mjs"), "--help"], { encoding: "utf8", env: { ...process.env, KEYFLOWER_HOME: "/nonexistent-kf-home" } });
  const text = help.stdout + help.stderr;
  // Split the help into entries: each starts at a "  kf ..." line.
  const entries = [];
  for (const line of text.split("\n")) {
    if (/^ {2}kf /.test(line)) entries.push({ head: line.trim(), text: line });
    else if (entries.length && /^ {3,}\S/.test(line)) entries[entries.length - 1].text += `\n${line}`;
  }
  for (const e of entries) {
    const words = [];
    for (const w of e.head.split(/\s+/).slice(1)) { if (/^[[<(\-A-Z]/.test(w)) break; words.push(w.split("|")); }
    e.path = words;
  }
  check(`kf --help parses into command entries (${entries.length})`, entries.length >= 70);
  const aliasSrc = /const alias = \{([^}]*)\}/.exec(read("cli.mjs"))[1];
  const alias = Object.fromEntries([...aliasSrc.matchAll(/(\w):\s*"([\w-]+)"/g)].map((m) => [m[1], m[2]]));
  check("cli.mjs short-flag aliases found (-f -o -s -d ...)", alias.f === "file" && alias.d === "dir" && alias.s === "session");

  const flagIn = (flag, t) => new RegExp(`(^|[\\s\\[|(,])${flag.replace(/[-]/g, "\\-")}(?![\\w-])`).test(t);
  const unknown = [], badFlags = [];
  let checked = 0;
  function verify(cmd, where) {
    const toks = cmd.split(/\s+/);
    if (toks[0] !== "kf") return;
    const sep = toks.indexOf("--");
    const own = sep < 0 ? toks : toks.slice(0, sep);
    if (sep >= 0) verify(toks.slice(sep + 1).join(" "), where);
    const args = own.slice(1);
    if (args.length === 1 && ["--help", "-h"].includes(args[0])) { checked++; return; }
    // A bare command group in prose (`kf tunnel`, `kf garden policy`) is fine
    // when some real verb starts with it.
    if (args.length && args.every((a) => !a.startsWith("-")) && entries.some((e) => e.path.length > args.length && args.every((a, i) => e.path[i].includes(a)))) { checked++; return; }
    let best = 0, matches = [];
    for (const e of entries) {
      let n = 0;
      while (n < e.path.length && n < args.length && e.path[n].includes(args[n])) n++;
      if (n < e.path.length) continue;
      if (n > best) { best = n; matches = [e]; } else if (n === best && n > 0) matches.push(e);
    }
    if (!best) { unknown.push(`${where}: ${cmd}`); return; }
    checked++;
    const syn = matches.map((e) => e.text).join("\n");
    for (const t of args.slice(best)) {
      if (!/^-[\w-]/.test(t)) continue;
      const long = t.startsWith("--") ? t : `--${alias[t[1]] || t[1]}`;
      const short = Object.entries(alias).find(([, v]) => `--${v}` === long)?.[0];
      if (!(flagIn(t, syn) || flagIn(long, syn) || (short && flagIn(`-${short}`, syn)))) badFlags.push(`${where}: ${t} in "${cmd}"`);
    }
  }
  // The checker itself must catch mistakes: a made-up flag, a made-up verb,
  // a flag from a different verb, and a real flag after `--` on the inner command.
  verify("kf plant --label x --no-such-flag", "self-test");
  verify("kf chat send --listen tcp://x", "self-test");
  verify("kf mcp serve --listen unix:///s -- kf erc3643 serve --bogus 1", "self-test");
  verify("kf frobnicate --x", "self-test");
  check("the flag checker catches made-up flags, wrong-verb flags and made-up verbs",
    badFlags.length === 3 && unknown.length === 1 && badFlags.every((b) => b.startsWith("self-test")), JSON.stringify({ badFlags, unknown }));
  badFlags.length = 0; unknown.length = 0; checked = 0;
  for (const [f, html] of files) for (const l of preBlocks(html).flatMap(commandLines)) verify(l.replace(/^(\w+=\S+\s+)+/, ""), f);
  check(`every kf command in the portal names a real verb (${checked} commands)`, unknown.length === 0 && checked >= 80, unknown.join(" | "));
  check("every flag a portal command passes is in that verb's kf --help synopsis", badFlags.length === 0, badFlags.join(" | "));

  // Inline `kf ...` code in guide prose (not just code blocks) names real verbs too.
  const prose = [];
  for (const t of guides) for (const m of read(guideSource(t)).matchAll(/`(kf [^`]+)`/g)) prose.push(m[1].replace(/\.\.\..*$/, "").trim());
  const before = unknown.length;
  for (const c of prose) verify(c, "prose");
  check(`inline kf commands in guide prose name real verbs (${prose.length})`, unknown.length === before, unknown.slice(before).join(" | "));

  const scripts = JSON.parse(read("package.json")).scripts;
  const npmRuns = [...portalText.matchAll(/npm run ([\w:-]+)/g)].map((m) => m[1]);
  check(`every npm run script a guide uses exists (${new Set(npmRuns).size})`, npmRuns.length >= 5 && npmRuns.every((s) => scripts[s]), npmRuns.filter((s) => !scripts[s]).join(", "));
  const paths = ["relay/Dockerfile", "relay/fly.toml", "keyflower.mjs", "ratchet.mjs"];
  check("repo paths the guides run (Dockerfile, fly.toml, self-tests) exist", paths.every((p) => existsSync(join(ROOT, p)) && portalText.includes(p)));
  check("chat send is never given bare text (its positional is a file: use --text)",
    ![...portalLines].some((l) => /^kf chat send "/.test(l)) && !/kf chat send "/.test(read("wiki/pages/encrypted-chat.md")));
}

// ---------------------------------------------------------------------------
console.log("\n4. The move: old URLs redirect, references updated");
{
  check("site/pollinate.html and site/garden.html are gone (moved, not copied)", !existsSync(join(ROOT, "site/pollinate.html")) && !existsSync(join(ROOT, "site/garden.html")));
  const rules = read("site/_redirects").split("\n").filter((l) => l.trim() && !l.startsWith("#")).map((l) => l.trim().split(/\s+/).join(" "));
  for (const r of ["/pollinate.html /setup/pair.html 301", "/garden.html /setup/garden.html 301"]) check(`_redirects: ${r}`, rules.includes(r));
  check("_redirects has no rewrite of /setup (relative links need the real /setup/ path)", !rules.some((r) => r.startsWith("/setup ")));
  // --untracked: the same answer before and after a commit (W6 bug: the new
  // portal files were untracked when this first passed, so it never saw them).
  const grep = (re, paths) => spawnSync("git", ["grep", "--untracked", "-n", "-E", re, "--", ...paths], { cwd: ROOT, encoding: "utf8" }).stdout.split("\n").filter(Boolean);
  // Outside the portal folder, a bare or site/-prefixed tool name is the old
  // path (a hyphen before it is another name, e.g. multi-tenant-garden.html).
  const stale = grep("(^|[^/\\w-])(site/)?(pollinate|garden)\\.html", [".", ":!BACKLOG.md", ":!SITE-WIKI-SPLIT.md", ":!site/_redirects", ":!test/setup-build.mjs", ":!test/site-browser.mjs", ":!site/wiki", ":!site/setup", ":!setup"])
    .filter((l) => !/setup\/(pair|garden)\.html|"setup", "(pair|garden)\.html"/.test(l));
  check("no doc, script or page outside the history files points at the old tool paths", stale.length === 0, stale.slice(0, 6).join(" | "));
  // Inside it, garden.html IS the new tool; the old paths are one level up.
  const staleIn = grep("pollinate\\.html|\\.\\./(site/)?garden\\.html", ["site/setup", "setup"]);
  check("no portal page or source points at the old tool paths (pollinate.html, ../garden.html)", staleIn.length === 0, staleIn.slice(0, 6).join(" | "));
  const nav = read("site/index.html").match(/<div class="kf-links">[\s\S]*?<\/div>/)[0];
  check("landing masthead links Set up and no longer the old tool pages", nav.includes('href="setup/index.html">Set up<') && !/pollinate\.html|"garden\.html/.test(nav));
}

// ---------------------------------------------------------------------------
console.log("\n5. Tool policy builder");
{
  const fp = "e4fe 68ec b59c 38ae 0a77 6c1b 5f40 a400";
  const { doc, errors } = buildPolicy([{ fingerprint: fp, label: "alice", tools: "search_*, add", denyTools: "search_admin" }]);
  let policy = null, loadErr = "";
  try { policy = createMcpPolicy(doc); } catch (e) { loadErr = e.message; }
  check("builder output loads in the real policy engine (tunnel/mcp-policy.mjs)", !!policy && errors.length === 0, loadErr || errors.join("; "));
  const ask = (rpc) => policy.authorize("e4fe68ecb59c38ae0a776c1b5f40a400", rpc).allowed;
  check("built policy allows the handshake and listed tools", ask({ method: "initialize" }) && ask({ method: "tools/list" }) && ask({ method: "tools/call", params: { name: "search_docs" } }) && ask({ method: "tools/call", params: { name: "add" } }));
  check("built policy refuses denied, unlisted and unlisted-method calls", !ask({ method: "tools/call", params: { name: "search_admin" } }) && !ask({ method: "tools/call", params: { name: "rm" } }) && !ask({ method: "resources/read", params: { uri: "file:///x" } }));
  check("an unknown peer gets nothing", !policy.authorize("00000000000000000000000000000000", { method: "initialize" }).allowed);
  const src = read("cli.mjs");
  check("default methods mirror kf garden policy grant (cli.mjs source)",
    src.includes("const auto = new Set(MCP_HANDSHAKE_METHODS);")
    && src.includes('if (tools && tools.length) { auto.add("tools/list"); auto.add("tools/call"); }')
    && src.includes('if (resources && resources.length) { auto.add("resources/list"); auto.add("resources/read"); }')
    && src.includes('if (prompts && prompts.length) { auto.add("prompts/list"); auto.add("prompts/get"); }'));
  check("resources and prompts get their list/read and list/get methods",
    JSON.stringify(defaultMethods({ resources: ["file:///w/*"], prompts: ["p"] })) === JSON.stringify(["initialize", "notifications/initialized", "ping", "resources/list", "resources/read", "prompts/list", "prompts/get"]));
  const explicit = buildPolicy([{ fingerprint: fp, methods: "ping", allowBatch: true }]).doc.peers["e4fe68ecb59c38ae0a776c1b5f40a400"];
  check("explicit methods replace the defaults; allowBatch is carried", JSON.stringify(explicit.methods) === '["ping"]' && explicit.allowBatch === true);
  const bad = buildPolicy([{ fingerprint: "nope" }, { fingerprint: fp, tools: "a" }, { fingerprint: fp.toUpperCase(), tools: "b" }]);
  check("bad and duplicate fingerprints are blocking errors", bad.errors.filter(isBlocking).length === 2 && Object.keys(bad.doc.peers).length === 1, bad.errors.join("; "));
  const bare = buildPolicy([{ fingerprint: fp }]);
  check("a peer with nothing listed is a warning, not an error, and still loads", bare.errors.length === 1 && !isBlocking(bare.errors[0]) && !!createMcpPolicy(bare.doc));
  check("parseList splits on commas and spaces and drops empties", JSON.stringify(parseList(" a, b ,,c d ")) === '["a","b","c","d"]' && parseList("  ") === null);
  check("builder has no network, storage or crypto calls", !/\bfetch\(|XMLHttpRequest|localStorage|sessionStorage|crypto\.(subtle|getRandomValues|randomUUID)|WebSocket|sendBeacon/.test(read("site/setup/policy-builder.mjs")));
}

console.log("\n5b. Card policy builder (categories picked from the card company's list)");
{
  const NOW = Date.UTC(2027, 0, 15);
  const form = {
    owner: "8d91 c7d0 dfd9 6b2a 0000 1111 2222 3333", agent: "5832792a21944e10aaaabbbbccccdddd",
    perTx: "50", perWindow: "$1,200.50", window: "weekly", endsOn: "2027-03-31", waitMinutes: "90",
    merchants: "Acme Cloud\nWidget  Hosting | 1234567890", categories: ["computer_software_stores", "computer_network_services"], now: NOW,
  };
  const { doc, errors, warnings } = buildCardPolicy(form);
  let pol = null, polErr = "";
  try { pol = normalizeCardPolicy(doc); } catch (e) { polErr = e.message; }
  check("builder output passes the real card policy check (agent/card.mjs)", !!pol && errors.length === 0 && warnings.length === 0, polErr || errors.join("; "));
  check("amounts become cents, the window and the categories carry through",
    pol?.perTx === "5000" && pol.perWindow === "120050" && pol.window === "weekly" && pol.maxIntentTtlSeconds === "5400" && pol.categories.join(",") === "computer_software_stores,computer_network_services");
  check("ends on = the last second of that day, UTC", pol?.expiresAt === String(Date.UTC(2027, 2, 31, 23, 59, 59) / 1000) && endOfDayUtc("nope") === null);
  check("shops: one per line, '| id' pins a network id", JSON.stringify(parseMerchants("Acme Cloud\n\n Widget  Hosting | 1234567890 ")) === '[{"name":"Acme Cloud"},{"name":"Widget Hosting","networkId":"1234567890"}]');
  check("the built policy hashes like the CLI would", /^[0-9a-f]{96}$/.test(cardPolicyHash(doc)));
  check("dollars parse strictly", dollarsToCents("19.99") === 1999 && dollarsToCents("$1,000") === 100000 && dollarsToCents("1.999") === null && dollarsToCents("-5") === null && dollarsToCents("") === null);
  const e = (over) => buildCardPolicy({ ...form, ...over }).errors.join(" | ");
  check("a made-up category never reaches the file (only the card company's names are kept)", buildCardPolicy({ ...form, categories: ["cloud_services", "computer_software_stores"] }).doc.categories.join(",") === "computer_software_stores");
  check("no category: a blocking error that says what happens otherwise", /choose at least one kind of shop.*always refused/.test(e({ categories: [] })));
  check("per purchase above the period total: an error naming both amounts", /Per purchase \(\$50\.00\) can't be more than the period total \(\$20\.00\)/.test(e({ perWindow: "20" })));
  check("per purchase above the card company's $10,000 cap: refused", /caps one charge at \$10,000\.00/.test(e({ perTx: "10000.01", perWindow: "20000" })));
  check("owner = agent: refused, with the reason", /two different identities/.test(e({ agent: form.owner })));
  check("a day already passed: refused", /already passed/.test(e({ endsOn: "2027-01-01" })));
  check("no shops: allowed, with a warning that every purchase waits for approval", buildCardPolicy({ ...form, merchants: "" }).errors.length === 0 && /every purchase will wait for your approval/.test(buildCardPolicy({ ...form, merchants: "" }).warnings.join(" ")));
  check("a shop listed twice is caught", /listed twice/.test(e({ merchants: "Acme Cloud\nACME CLOUD" })));
  check("every quick pick is a real category", Object.values(QUICK_PICKS).flat().every(isStripeCategory));
  check("card builder has no network, storage or crypto calls", !/\bfetch\(|XMLHttpRequest|localStorage|sessionStorage|crypto\.(subtle|getRandomValues|randomUUID)|WebSocket|sendBeacon/.test(read("site/setup/card-policy-builder.mjs") + read("site/setup/card-categories.mjs")));
  check("the portal's category list is byte-identical to the rail's", read("site/setup/card-categories.mjs") === read("agent/card-categories.mjs"));
  check("the card policy guide loads the builder script", files.get("card-policy.html")?.includes('<script type="module" src="card-policy-builder.mjs">') && files.get("card-policy.html").includes('id="card-policy-builder"'));
}

console.log("\n6. Sitemap and robots.txt");
{
  const { buildSitemap, ORIGIN } = await import("../scripts/build-sitemap.mjs");
  const { files, urls, hidden } = buildSitemap();
  check("site/sitemap.xml and site/robots.txt are up to date", [...files].every(([f, text]) => read(`site/${f}`) === text), "run npm run wiki:build");
  check(`the map has the start page, the wiki and the guides (${urls.length} pages)`, ["/", "/wiki/", "/setup/", "/wiki/cli", "/setup/install", "/agents"].every((p) => urls.includes(ORIGIN + p)) && urls.length > 40 && new Set(urls).size === urls.length, urls.join(" "));
  check(`pages marked noindex are not in it (${hidden.length})`, ["/agent-wallet", "/agent-gateway", "/setup/hidden-bouquet"].every((p) => hidden.includes(ORIGIN + p)) && !hidden.some((u) => read("site/sitemap.xml").includes(`<loc>${u}</loc>`)), hidden.join(" "));
  check("robots.txt points at the map and blocks nothing", /^Sitemap: https:\/\/\S+\/sitemap\.xml$/m.test(read("site/robots.txt")) && !/Disallow/.test(read("site/robots.txt")));
  for (const f of ["README.md", "SKILL.md"]) check(`${f} points at the wiki and the setup guides`, read(f).includes(`${ORIGIN}/wiki/`) && read(f).includes(`${ORIGIN}/setup/`));
}

console.log(`\nsetup-build: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
