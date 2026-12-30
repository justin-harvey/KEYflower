// KEYflower evolving genome, milestone E7: an audit trail as a web page.
//
// One file, nothing loaded from anywhere. It holds only what trail.jsonl says in
// public, and it does the hashing AGAIN in the reader's browser, so that the links
// of the chain are not taken on trust. Signatures are checked here, when the page is
// made: browsers can't check ML-DSA yet, and the page says so.

import { verifyTrail, entryBody, entryId, ENTRY_LABEL, ENTRY_HASH } from "./trail.mjs";

export const PAGE_ENTRIES = 500; // the newest ones; a longer trail says what is left out
const esc = (t) => String(t).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const num = (n) => n.toLocaleString("en-US");
const when = (t) => new Date(t).toISOString().slice(0, 16).replace("T", " ");

const CSS = `
:root{color-scheme:dark;--bg:#070a08;--plate:#101612;--plate2:#151d18;--line:rgba(216,226,214,.12);--line2:rgba(216,226,214,.24);--ink:#eef0ea;--body:#c7cec4;--muted:#98a396;--gold:#e7be4d;--leaf:#7ed684;--bad:#ea7867;
--serif:"Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif;--sans:system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;--mono:"SF Mono",Menlo,Consolas,ui-monospace,monospace}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--body);font:16px/1.6 var(--sans)}
main{max-width:880px;margin:0 auto;padding:28px 18px 64px}h1,h2{font-family:var(--serif);color:var(--ink);font-weight:500;letter-spacing:-.01em;line-height:1.2;text-wrap:balance}
h1{font-size:34px;margin:0 0 10px}h2{font-size:23px;margin:48px 0 8px}p{margin:0 0 14px;max-width:62ch}.mono{font-family:var(--mono);font-size:14px;overflow-wrap:anywhere}
.top{display:grid;gap:24px}@media(min-width:720px){.top{grid-template-columns:1fr 250px;align-items:start}}
.verdict{display:flex;gap:10px;align-items:baseline;color:var(--ink)}.good::before{content:"\\2713";color:var(--leaf);font-weight:700}.wrong::before{content:"\\2717";color:var(--bad);font-weight:700}.wait::before{content:"\\2026";color:var(--muted)}
.facts{display:flex;flex-wrap:wrap;gap:6px 32px;margin:18px 0 0;padding:14px 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}.facts div{display:flex;flex-direction:column}.facts dt{order:2;font-size:14px;color:var(--muted)}.facts dd{margin:0;font-size:24px;color:var(--ink)}
figure{margin:0}figure img{display:block;width:100%;height:auto;border:1px solid var(--line)}figcaption{font-size:14px;color:var(--muted);margin-top:8px}
ol.chain{list-style:none;margin:18px 0 0;padding:0;display:grid}.link{background:var(--plate);border:1px solid var(--line2);border-radius:5px;padding:12px 14px;display:grid;gap:2px 18px;grid-template-columns:auto 1fr}
.link b{grid-column:1/-1;color:var(--ink);font-weight:600;display:flex;justify-content:space-between;gap:12px}.link span{color:var(--muted);font-size:14px}.link code{font:14px var(--mono);color:var(--ink)}.link.edited{border-color:var(--gold)}
.joint{height:34px;margin-left:26px;padding-left:16px;border-left:2px solid var(--leaf);display:flex;align-items:center;font-size:14px;color:var(--muted)}.joint.broken{border-left:2px dashed var(--bad);color:var(--bad)}
.sig.broken{color:var(--bad)}.sig{font-weight:400;font-size:14px;color:var(--muted)}
.controls{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0 10px}button{font:inherit;min-height:44px;padding:8px 16px;border-radius:5px;border:1px solid var(--line2);background:var(--plate2);color:var(--ink);cursor:pointer}button:hover:not(:disabled){border-color:var(--gold)}button:disabled{opacity:.45;cursor:default}button:focus-visible,summary:focus-visible,.scroll:focus-visible{outline:2px solid var(--gold);outline-offset:2px}
#say{min-height:4.8em;color:var(--ink)}svg{display:block;width:100%;height:auto;touch-action:pan-y}svg text{font-size:23px}@media(min-width:720px){svg text{font-size:19px}.charts{grid-template-columns:1fr 1fr}}.charts{display:grid;gap:28px}.charts h3{font:600 16px var(--sans);color:var(--ink);margin:12px 0 0}.read{font-size:14px;color:var(--muted);min-height:1.6em}
.scroll{overflow:auto;max-height:420px;border:1px solid var(--line);margin-top:12px}table{border-collapse:collapse;width:100%;font-size:14px;font-variant-numeric:tabular-nums}th,td{padding:7px 12px;text-align:right;white-space:nowrap;border-bottom:1px solid var(--line)}th{position:sticky;top:0;background:var(--plate);color:var(--ink);font-weight:600}td:nth-child(2),th:nth-child(2),td:last-child,th:last-child{text-align:left}td:last-child{font-family:var(--mono)}
summary{cursor:pointer;padding:10px 0;color:var(--ink)}pre{overflow:auto;background:var(--plate);border:1px solid var(--line);padding:12px 14px;font:14px/1.6 var(--mono);color:var(--ink)}`;

// Runs in the page. DATA = { hash, label, entries (without signatures), ids }.
const SCRIPT = `
const canonical=v=>v===null?"null":Array.isArray(v)?"["+v.map(canonical).join(",")+"]":typeof v==="object"?"{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canonical(v[k])).join(",")+"}":JSON.stringify(v);
const hash=async e=>[...new Uint8Array(await crypto.subtle.digest(DATA.hash,new TextEncoder().encode(DATA.label+canonical(e))))].map(b=>b.toString(16).padStart(2,"0")).join("");
const $=i=>document.getElementById(i),put=(el,cls,t)=>{el.className=cls;el.textContent=t};
const shown=DATA.entries.slice(-5);let work=structuredClone(shown);const at=1;
async function recheck(){
  if(!globalThis.crypto||!crypto.subtle){put($("live"),"verdict wait","This browser can't redo the hashing here. Open the page over https or from a file.");return}
  let bad=-1;
  for(let i=0;i<DATA.entries.length&&bad<0;i++){const id=await hash(DATA.entries[i]);if(id!==DATA.ids[i]||(i+1<DATA.entries.length&&DATA.entries[i+1].prev!==id))bad=DATA.entries[i].n}
  put($("live"),"verdict "+(bad<0?"good":"wrong"),bad<0?"Hashed again just now on this device: all "+DATA.entries.length.toLocaleString("en-US")+" entries link up.":"Entry "+bad+" does not link up on this device.");
  if(shown.length>=3){$("try").hidden=false;draw()}
}
async function draw(){
  const ids=[];for(const e of work)ids.push(await hash(e));let brokenLinks=0,brokenSigs=0;
  work.forEach((e,i)=>{const card=$("c"+i),real=DATA.ids[DATA.ids.length-shown.length+i];
    card.querySelector(".births").textContent=e.stats.births.toLocaleString("en-US");card.querySelector(".prev").textContent=e.prev?e.prev.slice(0,12):"nothing";card.querySelector(".own").textContent=ids[i].slice(0,12);
    card.classList.toggle("edited",i===at&&e.stats.births!==shown[i].stats.births);
    const signed=ids[i]===real;if(!signed)brokenSigs++;const s=card.querySelector(".sig");s.className="sig"+(signed?"":" broken");s.textContent=signed?"\\u2713 signed":"\\u2717 signature is for something else";
    if(i+1<work.length){const ok=work[i+1].prev===ids[i];if(!ok)brokenLinks++;const j=$("j"+i);j.className="joint"+(ok?"":" broken");j.textContent=ok?"these match":"\\u2717 broken: the next entry follows "+work[i+1].prev.slice(0,12)}});
  const edited=work[at].stats.births!==shown[at].stats.births;
  $("edit").disabled=edited;$("redo").disabled=!edited||!brokenLinks;$("undo").disabled=!edited;
  $("say").textContent=!edited?"Each entry names the hash of the one before it. Try changing one number in the past.":
    brokenLinks?"One birth was added to entry "+work[at].n+". Its hash is now completely different, so the next entry points at something that no longer exists. Could a cheat repair that?":
    "The cheat redid every later hash, and the links match again. But "+brokenSigs+" signatures no longer fit, and new ones need the flower's private key. That is why the trail has both: hashes fix the order, signatures fix the author.";
}
$("edit").onclick=()=>{work[at].stats.births++;draw()};
$("redo").onclick=async()=>{for(let i=at;i+1<work.length;i++)work[i+1].prev=await hash(work[i]);draw()};
$("undo").onclick=()=>{work=structuredClone(shown);draw()};
for(const svg of document.querySelectorAll("svg[data-p]")){const pts=JSON.parse(svg.dataset.p),out=svg.nextElementSibling,mark=svg.querySelector(".mark"),rest=out.textContent;let k=pts.length-1;
  const show=i=>{k=Math.max(0,Math.min(pts.length-1,i));const[x,y,t]=pts[k];mark.setAttribute("cx",x);mark.setAttribute("cy",y);mark.style.display="";out.textContent=t};
  svg.addEventListener("pointermove",e=>{const r=svg.getBoundingClientRect(),x=(e.clientX-r.left)/r.width*600;let b=0;pts.forEach((p,i)=>{if(Math.abs(p[0]-x)<Math.abs(pts[b][0]-x))b=i});show(b)});
  svg.addEventListener("pointerleave",()=>{mark.style.display="none";out.textContent=rest});
  svg.addEventListener("keydown",e=>{if(e.key==="ArrowLeft"||e.key==="ArrowRight"){e.preventDefault();show(k+(e.key==="ArrowLeft"?-1:1))}})}
recheck();`;

function chart(title, entries, value, unit, note) {
  const W = 600, H = 250, L = 58, R = 12, T = 14, B = 36;
  const ys = entries.map(value), top = Math.max(1, ...ys);
  const step = [1, 2, 5, 10, 20, 25, 50, 100, 200, 500, 1000, 5000].find((s) => top / s <= 4) ?? Math.ceil(top / 4);
  const max = Math.ceil(top / step) * step;
  const x = (i) => +(L + (entries.length === 1 ? 0.5 : i / (entries.length - 1)) * (W - L - R)).toFixed(1), y = (v) => +(T + (1 - v / max) * (H - T - B)).toFixed(1);
  const grid = []; for (let v = 0; v <= max; v += step) grid.push(`<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="rgba(216,226,214,.12)"/><text x="${L - 8}" y="${y(v) + 7}" text-anchor="end">${num(v)}</text>`);
  const pts = entries.map((e, i) => [x(i), y(ys[i]), `Checkpoint ${num(e.n)}: ${num(ys[i])} ${ys[i] === 1 ? unit[0] : unit[1]}`]);
  return `<div><h3>${esc(title)}</h3><svg viewBox="0 0 ${W} ${H}" role="img" tabindex="0" aria-label="${esc(title)}. ${esc(note)}" data-p="${esc(JSON.stringify(pts))}"><g fill="#98a396" font-family="system-ui,sans-serif">${grid.join("")}<text x="${L}" y="${H - 4}">${num(entries[0].n)}</text><text x="${W - R}" y="${H - 4}" text-anchor="end">checkpoint ${num(entries.at(-1).n)}</text></g>
<polyline points="${pts.map((p) => `${p[0]},${p[1]}`).join(" ")}" fill="none" stroke="#7ed684" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/><circle class="mark" r="5" fill="#7ed684" stroke="#070a08" stroke-width="2" style="display:none"/></svg><div class="read" aria-live="polite">${esc(note)}</div></div>`;
}

/**
 * The page for a checked trail. `identity`: the owner's public key, only needed when
 * the start of the trail is missing. `picture`: { png, stems } from portrait.mjs.
 */
export function trailPage(entries, { identity = null, picture = null, made = Date.now() } = {}) {
  const v = verifyTrail(entries, { identity });
  if (!v.ok) throw new Error(`no page is made of a trail that is not valid: ${v.why}`);
  const kept = entries.slice(-PAGE_ENTRIES), ids = kept.map(entryId), last = entries.at(-1), five = kept.slice(-5), fiveIds = ids.slice(-5);
  const born = kept.slice(1).map((e, i) => ({ n: e.n, v: e.stats.births - kept[i].stats.births }));
  const data = JSON.stringify({ hash: ENTRY_HASH, label: ENTRY_LABEL, entries: kept.map(entryBody), ids }).replace(/</g, "\\u003c");
  const cards = five.map((e, i) => `<li><div class="link" id="c${i}"><b><span style="color:inherit;font-size:inherit">Entry ${num(e.n)}</span><span class="sig">\u2713 signed</span></b><span>births so far</span><code class="births">${num(e.stats.births)}</code><span>follows</span><code class="prev">${e.prev ? e.prev.slice(0, 12) : "nothing"}</code><span>its own hash</span><code class="own">${fiveIds[i].slice(0, 12)}</code></div>${i + 1 < five.length ? `<div class="joint" id="j${i}">these match</div>` : ""}</li>`).join("\n");
  const range = v.from > 0 ? `This trail starts at entry ${num(v.from)}; the part before it is missing.` : kept.length < entries.length ? `This page holds the newest ${num(kept.length)} of ${num(entries.length)} entries.` : "";
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:"><title>Flower ${esc(v.identity.slice(0, 9))} audit trail</title><style>${CSS}</style></head>
<body><main>
<div class="top"><header><h1>The life of one flower</h1>
<p>This is the public record of an evolving KEYflower. Every checkpoint moved its secret key on and left one signed line here. No key and no genome is on this page.</p>
<p class="verdict good">${num(entries.length)} ${entries.length === 1 ? "signature" : "signatures"} checked when this page was made, ${when(made)} UTC.</p>
<p class="verdict wait" id="live">Turn on JavaScript to have this device hash the chain again.</p>
<p class="mono">Fingerprint: ${esc(v.identity)}</p>${range ? `<p>${range}</p>` : ""}
<dl class="facts"><div><dt>checkpoints</dt><dd>${num(last.n)}</dd></div><div><dt>cells born</dt><dd>${num(last.stats.births)}</dd></div><div><dt>cells died</dt><dd>${num(last.stats.deaths)}</dd></div><div><dt>${last.stats.lineages === 1 ? "family" : "families"} alive</dt><dd>${num(last.stats.lineages)}</dd></div></dl></header>
${picture ? `<figure><img alt="A bouquet of ${picture.stems.length} flowers drawn from the living genomes" src="data:image/png;base64,${picture.png.toString("base64")}"><figcaption>Drawn from the living genomes, the biggest family in the middle. ${new Set(picture.stems.map((x) => x.lineage)).size === picture.stems.length ? "Each flower is one family." : "Fewer than three families are left, so some flowers show other cells of the same one."}</figcaption></figure>` : ""}</div>

<h2>Try to change the past</h2>
<p>These are the newest entries. A hash is a short code worked out from everything in an entry. Change anything, and the code changes completely.</p>
<div id="try" hidden><div class="controls"><button id="edit">Add one birth to entry ${five[1] ? num(five[1].n) : ""}</button><button id="redo" disabled>Redo the later hashes</button><button id="undo" disabled>Undo</button></div><p id="say" aria-live="polite"></p></div>
<ol class="chain">${cards}</ol>

${born.length > 1 ? `<h2>How it evolved</h2><div class="charts">${chart("Cells born between checkpoints", born, (b) => b.v, ["birth", "births"], `${num(Math.min(...born.map((b) => b.v)))} to ${num(Math.max(...born.map((b) => b.v)))} per checkpoint.`)}
${chart("Families still alive", kept, (e) => e.stats.lineages, ["family", "families"], `From ${num(kept[0].stats.lineages)} at the start to ${num(last.stats.lineages)} now. Fitness decides which lines go on, with some luck.`)}</div>` : ""}

<h2>Every entry</h2>
<details><summary>Show the table</summary><div class="scroll" tabindex="0"><table><thead><tr><th>Entry</th><th>Time (UTC, by the owner's clock)</th><th>Tick</th><th>Born</th><th>Died</th><th>Alive</th><th>Families</th><th>Hash</th></tr></thead><tbody>${kept.map((e, i) => `<tr><td>${num(e.n)}</td><td>${when(e.time)}</td><td>${num(e.stats.tick)}</td><td>${num(e.stats.births)}</td><td>${num(e.stats.deaths)}</td><td>${num(e.stats.population)}</td><td>${num(e.stats.lineages)}</td><td>${ids[i].slice(0, 16)}</td></tr>`).join("")}</tbody></table></div></details>

<h2>Don't take this page's word for it</h2>
<p>Whoever made a page can write anything on it, and browsers can't check this kind of signature yet. To be sure, get the trail file, get the owner's fingerprint from the owner, and run:</p>
<pre>node evolve/cli.mjs trail trail.jsonl --owner "${esc(v.identity)}"</pre>
<p>Newest entry: <span class="mono">${esc(v.head)}</span></p>
<p>A valid trail shows that one key signed these steps in this order. It does not show that the clock was right, that nothing newer exists, or who holds the key.</p>
</main><script>const DATA=${data};${SCRIPT}</script></body></html>
`;
}
