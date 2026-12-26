// KEYflower: the owner's log of what an agent did with hidden bouquets
// (STEGO-PLAN.md, decision D9).
//
// A hidden bouquet hides a message from outsiders, never from the person
// running the agent. Every tool call is written here, message included,
// before the agent gets its answer. If the log cannot be written, the call
// fails and the agent gets nothing.
//
// One sealed JSON line per call. The messages are secrets, so they are
// encrypted under a key inside the passphrase-wrapped flower
// (flower.storage.logKey; storage key rotation never touches it). Each line is
// bound to its number and to the line before it, so changing, reordering,
// inserting or removing a line in the middle is detected.
//
// Not detected from the file alone: lines cut off the END, or the whole file
// deleted. Run the server where the agent cannot write to the owner's files
// (for example behind `kf mcp serve`), and compare the count.

import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, unlinkSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { suite as getSuite, digest, open, randomBytes, seal } from "../src/suite.mjs";
import { ensureStorage } from "../storage.mjs";

const LABEL = "keyflower/bouquet-log/v1";
const START = "0".repeat(32);

/** Give the flower a log key if it has none. True when the flower changed. */
export function ensureLogKey(flower) {
  ensureStorage(flower);
  if (flower.storage.logKey) return false;
  flower.storage.logKey = randomBytes(32).toString("hex");
  return true;
}

function sealer(flower) {
  const hex = flower.storage?.logKey;
  if (!hex) throw new Error("this flower has no bouquet log yet (kf bouquet serve starts one)");
  const s = getSuite(flower.suite), key = Buffer.from(hex, "hex");
  const aad = (n, prev) => Buffer.from(`${LABEL}\n${n}\n${prev}`);
  return {
    link: (line) => digest(s, Buffer.from(line)).toString("hex").slice(0, 32),
    write(n, prev, entry) {
      const nonce = randomBytes(12);
      const { ciphertext, tag } = seal(s, key, nonce, Buffer.from(JSON.stringify(entry)), aad(n, prev));
      return JSON.stringify({ v: 1, n, box: Buffer.concat([nonce, tag, ciphertext]).toString("base64") });
    },
    read(n, prev, line) {
      const o = JSON.parse(line);
      if (o.v !== 1 || o.n !== n || typeof o.box !== "string") throw new Error("bad line");
      const b = Buffer.from(o.box, "base64");
      return JSON.parse(open(s, key, b.subarray(0, 12), b.subarray(28), b.subarray(12, 28), aad(n, prev)).toString("utf8"));
    },
  };
}

/** Every entry, oldest first: { entries, head }. Throws if the log was changed. */
export function readBouquetLog(flower, path) {
  const box = sealer(flower);
  const text = existsSync(path) ? readFileSync(path, "utf8") : "";
  const lines = text.split("\n");
  if (lines.pop() !== "") throw new Error(`${path} ends in the middle of line ${lines.length + 1}`);
  let prev = START;
  const entries = lines.map((line, i) => {
    let e;
    try { e = box.read(i + 1, prev, line); }
    catch { throw new Error(`${path} was changed, or belongs to another flower: line ${i + 1} does not check out`); }
    prev = box.link(line);
    return { n: i + 1, ...e };
  });
  return { entries, head: prev };
}

const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };

/** Open the log for one server. Two writers would break the chain, so one at a time. */
export function openBouquetLog(flower, path, { now = Date.now } = {}) {
  const box = sealer(flower), lock = `${path}.lock`;
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const claim = () => { const fd = openSync(lock, "wx", 0o600); writeSync(fd, String(process.pid)); closeSync(fd); };
  try { claim(); } catch (e) {
    if (e.code !== "EEXIST") throw e;
    const pid = Number(readFileSync(lock, "utf8"));
    if (pid && alive(pid)) throw new Error(`another kf bouquet serve (process ${pid}) is using ${path}`);
    unlinkSync(lock);
    claim();
  }
  let fd, n, prev;
  try {
    const { entries, head } = readBouquetLog(flower, path);
    n = entries.length;
    prev = head;
    fd = openSync(path, "a", 0o600);
  } catch (e) { unlinkSync(lock); throw e; }
  return {
    append(entry) {
      if (fd == null) throw new Error("the log is closed");
      const line = box.write(n + 1, prev, { at: new Date(now()).toISOString(), ...entry });
      const buf = Buffer.from(`${line}\n`);
      // A short write would leave a broken line: stop for good rather than go on.
      let ok = false;
      try { ok = writeSync(fd, buf) === buf.length; fsyncSync(fd); } finally { if (!ok) { closeSync(fd); fd = null; } }
      if (!ok) throw new Error("the log could not be written");
      n++;
      prev = box.link(line);
      return n;
    },
    close() {
      if (fd != null) closeSync(fd);
      fd = null;
      try { unlinkSync(lock); } catch { /* already gone */ }
    },
  };
}
