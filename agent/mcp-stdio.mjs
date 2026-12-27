// KEYflower: the one MCP server loop that the desks share (wallet desk, ERC-3643
// gateway desk, bouquet tools). Newline-delimited JSON-RPC 2.0 over stdio.
//
// A server is { name, instructions, tools(), callTool(name, args) }, plus an
// optional detail(error), whose result goes with a refusal as structuredContent.
//
// Zero runtime dependencies; no node:crypto, no algorithm names.

import { createInterface } from "node:readline";

export const MCP_PROTOCOL_VERSION = "2025-06-18";
// A tunnel (tunnel/mcp-bridge.mjs) ends when one line is over 512 KiB. An answer
// that long is refused instead, so one big answer can't cut everybody off.
export const MAX_REPLY_BYTES = 500 * 1024;
export const MAX_REQUEST_CHARS = 8 * 1024 * 1024;

const failure = (id, code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });

/** Answers one message: the reply, a promise of it (when the tool is async), or null for a notification. */
export function answerMcp(server, msg, { version = "0" } = {}) {
  if (!msg || typeof msg !== "object" || Array.isArray(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return failure(msg?.id ?? null, -32600, "invalid request");
  }
  if (msg.id === undefined) return null; // notifications need no reply
  const reply = (result) => ({ jsonrpc: "2.0", id: msg.id, result });
  switch (msg.method) {
    case "initialize":
      return reply({
        protocolVersion: typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: server.name, version },
        instructions: server.instructions,
      });
    case "ping":
      return reply({});
    case "tools/list":
      return reply({ tools: server.tools() });
    case "tools/call": {
      const refused = (e) => {
        const detail = server.detail?.(e);
        return reply({ content: [{ type: "text", text: `refused: ${e?.message ?? e}` }], ...(detail ? { structuredContent: detail } : {}), isError: true });
      };
      const done = (out) => {
        const r = reply({ content: [{ type: "text", text: JSON.stringify(out, null, 2) }], structuredContent: out, isError: false });
        const bytes = Buffer.byteLength(JSON.stringify(r), "utf8");
        return bytes <= MAX_REPLY_BYTES ? r : refused(new Error(`the answer is too long to send (${bytes} bytes, at most ${MAX_REPLY_BYTES})`));
      };
      try {
        const out = server.callTool(msg.params?.name, msg.params?.arguments ?? {});
        return typeof out?.then === "function" ? out.then(done).catch(refused) : done(out);
      } catch (e) { return refused(e); }
    }
    default:
      return failure(msg.id, -32601, `method not found: ${msg.method}`);
  }
}

/**
 * Serves `answer(msg)` over a pair of streams. Requests are answered strictly one
 * at a time, in the order they came, so two calls never race for the same state.
 * Resolves when the input has closed and the last answer is out.
 */
export function serveMcpStdio(answer, { input = process.stdin, output = process.stdout, maxLine = MAX_REQUEST_CHARS } = {}) {
  const rl = createInterface({ input, crlfDelay: Infinity });
  const send = (o) => output.write(`${JSON.stringify(o)}\n`);
  let queue = Promise.resolve();
  rl.on("line", (raw) => {
    const line = raw.trim();
    if (!line) return;
    queue = queue.then(async () => {
      let msg;
      try { if (line.length > maxLine) throw new Error("too long"); msg = JSON.parse(line); }
      catch { send(failure(null, -32700, "parse error")); return; }
      const res = await answer(msg);
      if (res) send(res);
    });
  });
  return new Promise((done) => rl.on("close", () => queue.then(done)));
}
