// KEYflower Agent Wallet: a relayer on another machine than the wallet desk.
//
//   kf wallet relay … -- kf mcp connect …            (relayer's machine: session key)
//     ══ KEYflower tunnel, pinned both ways, tool policy: this peer gets
//        wallet_relay_pull + wallet_relay_report only ══►
//   kf mcp serve --policy … -- kf wallet serve --remote-relayer   (desk's machine)
//
// The relayer keeps its own outbox folder. Before each pass it copies in what waits
// at the desk; after it, it tells the desk what became of each one. What it copies
// is checked like any other bundle: the ML-DSA-87 document against the pinned desk
// (and the pinned owner), so a wrong bundle is rejected, not submitted.
//
// It never submits a bundle twice: one that already has a result here is reported
// again, not copied again, also when the relayer stopped before it could report.
//
// Zero runtime dependencies; no node:crypto, no algorithm names.

import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { writeAtomic } from "../src/fs.mjs";
import { DECISION_BUNDLE_SUFFIX, DECISION_DIRS, OUTBOX_DIRS, SPEND_BUNDLE_SUFFIX, isBundleName } from "./wallet-mcp.mjs";

const REPORTED = ".reported";
const RESULTS = [
  { kind: "spend", dir: OUTBOX_DIRS.sent, suffix: SPEND_BUNDLE_SUFFIX, status: "executed" },
  { kind: "spend", dir: OUTBOX_DIRS.proposed, suffix: SPEND_BUNDLE_SUFFIX, status: "proposed" },
  { kind: "spend", dir: OUTBOX_DIRS.rejected, suffix: SPEND_BUNDLE_SUFFIX, status: "rejected" },
  { kind: "decision", dir: DECISION_DIRS.done, suffix: DECISION_BUNDLE_SUFFIX, status: "done" },
  { kind: "decision", dir: DECISION_DIRS.rejected, suffix: DECISION_BUNDLE_SUFFIX, status: "rejected" },
];
const read = (p) => { try { return readFileSync(p, "utf8").trim(); } catch { return ""; } };

// client: { callTool(name, args) }, an MCP client that reaches the desk.
export function remoteOutbox({ client, outbox, log = () => {}, error = () => {} }) {
  const root = resolve(outbox);
  for (const d of [...Object.values(OUTBOX_DIRS), ...Object.values(DECISION_DIRS)]) mkdirSync(join(root, d), { recursive: true });
  const write = (dir, file, bundle) => writeAtomic(join(root, dir, file), `${JSON.stringify(bundle, null, 2)}\n`, 0o644);

  // Copy one bundle in, unless it is here already.
  function take(kind, file, bundle) {
    if (!isBundleName(kind, file)) throw new Error(`the desk sent a ${kind} with a bad file name`);
    const done = RESULTS.find((r) => r.kind === kind && existsSync(join(root, r.dir, file)));
    if (done) { // the desk doesn't know the result yet
      rmSync(join(root, done.dir, `${file}${REPORTED}`), { force: true });
      return false;
    }
    const dir = kind === "spend" ? "" : DECISION_DIRS.queue;
    if (existsSync(join(root, dir, file))) return false;
    write(dir, file, bundle);
    return true;
  }

  async function pull() {
    let after = null, taken = 0;
    const seen = new Set();
    do {
      const page = await client.callTool("wallet_relay_pull", after ? { after } : {});
      for (const item of page.items ?? []) {
        // A decision needs its spend, which a relayer with a new folder doesn't have.
        if (item.kind === "decision" && item.spend) {
          const { file, bundle } = item.spend;
          if (!isBundleName("spend", file)) throw new Error("the desk sent a spend with a bad file name");
          if (!existsSync(join(root, file)) && !RESULTS.some((r) => r.kind === "spend" && existsSync(join(root, r.dir, file)))) {
            writeAtomic(join(root, OUTBOX_DIRS.proposed, `${file}${REPORTED}`), "from the desk\n", 0o644);
            write(OUTBOX_DIRS.proposed, file, bundle);
          }
        }
        if (take(item.kind, item.file, item.bundle)) { taken++; log(`from the desk: ${item.file}`); }
      }
      after = page.next ?? null;
      if (after && seen.has(after)) throw new Error("the desk repeated a page; refusing to loop");
      seen.add(after);
    } while (after);
    return taken;
  }

  async function report() {
    let reported = 0;
    for (const { kind, dir, suffix, status } of RESULTS) {
      for (const file of readdirSync(join(root, dir)).filter((n) => n.endsWith(suffix)).sort()) {
        const base = join(root, dir, file);
        if (existsSync(`${base}${REPORTED}`)) continue;
        const txs = read(`${base}.tx`).split("\n").filter(Boolean);
        const reason = read(`${base}.why`);
        const r = await client.callTool("wallet_relay_report", { kind, file, status, ...(txs.length ? { txs } : {}), ...(reason ? { reason: reason.slice(0, 500) } : {}) });
        if (r.status !== "recorded") error(`the desk did not record ${status} for ${file}: ${r.status}`);
        writeAtomic(`${base}${REPORTED}`, `${r.status}\n`, 0o644);
        reported++;
      }
    }
    return reported;
  }
  return { pull, report };
}
