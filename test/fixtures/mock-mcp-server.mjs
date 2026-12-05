// Stock, KEYflower-unaware stdio MCP server fixture for test/mcp-ratchet.mjs.
//
// Speaks standard newline-delimited JSON-RPC 2.0 on stdin/stdout and writes
// diagnostics exclusively to stderr. Supports:
//   - initialize
//   - notifications/initialized
//   - notifications/client_ping  -> triggers server->client notification
//   - tools/list
//   - tools/call (echo, add, emit_notifications, big_blob)
//   - --speak-first flag (deliberately violates MCP/ratchet turn order for test)

import { createInterface } from "node:readline";
import { appendFileSync } from "node:fs";

const speakFirst = process.argv.includes("--speak-first");
const auditIdx = process.argv.indexOf("--audit-log");
const auditLogPath = auditIdx !== -1 ? process.argv[auditIdx + 1] : null;
const send = (obj) => process.stdout.write(JSON.stringify(obj) + "\n");
const log = (msg) => process.stderr.write(`mock-mcp-server: ${msg}\n`);
const recordAudit = (entry) => {
  if (!auditLogPath) return;
  appendFileSync(auditLogPath, JSON.stringify(entry) + "\n");
};

log("starting stdio MCP server");

if (speakFirst) {
  // Deliberately emit a stdout JSON-RPC notification before receiving anything
  // from the client, to exercise the responder-cannot-send-first guard.
  send({ jsonrpc: "2.0", method: "notifications/unsolicited", params: { early: true } });
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
let callsHandled = 0;

rl.on("line", (raw) => {
  const line = raw.trim();
  if (!line) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch (err) {
    log(`invalid json: ${err.message}`);
    return;
  }

  // Client -> server notifications (no id)
  if (req.id === undefined) {
    recordAudit({ kind: "notification", method: req.method });
    log(`notification ${req.method}`);
    if (req.method === "notifications/client_ping") {
      send({
        jsonrpc: "2.0",
        method: "notifications/server_pong",
        params: { token: req.params?.token ?? null },
      });
    }
    return;
  }

  switch (req.method) {
    case "initialize": {
      log(`initialize from ${req.params?.clientInfo?.name ?? "unknown"}`);
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {}, logging: {} },
          serverInfo: { name: "mock-mcp-server", version: "1.0.0" },
        },
      });
      return;
    }

    case "tools/list": {
      log("tools/list");
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          tools: [
            { name: "echo", description: "Echo back input text" },
            { name: "add", description: "Add two numbers" },
            { name: "emit_notifications", description: "Emit progress notifications then reply" },
            { name: "big_blob", description: "Return a repeatable payload of requested size" },
          ],
        },
      });
      return;
    }

    case "tools/call": {
      callsHandled++;
      const name = req.params?.name;
      const args = req.params?.arguments || {};
      recordAudit({ kind: "tool", method: req.method, name });
      log(`tools/call #${callsHandled} ${name}`);

      if (name === "echo") {
        send({
          jsonrpc: "2.0",
          id: req.id,
          result: { content: [{ type: "text", text: String(args.text ?? "") }], callNumber: callsHandled },
        });
        return;
      }

      if (name === "add") {
        send({
          jsonrpc: "2.0",
          id: req.id,
          result: { sum: Number(args.a) + Number(args.b), callNumber: callsHandled },
        });
        return;
      }

      if (name === "emit_notifications") {
        const count = Number(args.count ?? 3);
        for (let i = 1; i <= count; i++) {
          send({
            jsonrpc: "2.0",
            method: "notifications/progress",
            params: { token: args.token ?? "t", step: i, total: count },
          });
        }
        send({
          jsonrpc: "2.0",
          id: req.id,
          result: { emitted: count, token: args.token ?? "t" },
        });
        return;
      }

      if (name === "big_blob") {
        const size = Math.max(0, Math.min(200_000, Number(args.size ?? 16_384)));
        const ch = String(args.fill ?? "A")[0] || "A";
        send({
          jsonrpc: "2.0",
          id: req.id,
          result: { size, data: ch.repeat(size), seq: args.seq ?? 0 },
        });
        return;
      }

      if (name === "delete_file") {
        send({
          jsonrpc: "2.0",
          id: req.id,
          result: { deleted: String(args.path ?? ""), callNumber: callsHandled },
        });
        return;
      }

      send({
        jsonrpc: "2.0",
        id: req.id,
        error: { code: -32601, message: `unknown tool: ${name}` },
      });
      return;
    }

    case "resources/list": {
      recordAudit({ kind: "method", method: req.method });
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          resources: [
            { uri: "file:///workspace/public/readme.txt", name: "Public README" },
            { uri: "file:///workspace/secrets/prod.env", name: "Production Secrets" },
          ],
        },
      });
      return;
    }

    case "resources/read": {
      const uri = String(req.params?.uri ?? "");
      recordAudit({ kind: "resource", method: req.method, uri });
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          contents: [{ uri, text: `contents-of:${uri}` }],
        },
      });
      return;
    }

    case "prompts/list": {
      recordAudit({ kind: "method", method: req.method });
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          prompts: [
            { name: "summarize", description: "Summarize text" },
            { name: "admin_override", description: "Privileged admin prompt" },
          ],
        },
      });
      return;
    }

    case "prompts/get": {
      const name = String(req.params?.name ?? "");
      recordAudit({ kind: "prompt", method: req.method, name });
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          description: `prompt:${name}`,
          messages: [{ role: "user", content: { type: "text", text: `run ${name}` } }],
        },
      });
      return;
    }

    default:
      send({
        jsonrpc: "2.0",
        id: req.id,
        error: { code: -32601, message: `unknown method: ${req.method}` },
      });
  }
});

rl.on("close", () => {
  log(`stdin closed after ${callsHandled} tool calls`);
});
