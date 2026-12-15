// Demo TypeScript MCP server: vuln* tools should be flagged, safe* tools should not.
// Never deploy this file.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec, execFile } from "node:child_process";
import { promisify } from "node:util";
import * as fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";

const execAsync = promisify(exec);
const server = new McpServer({ name: "ts-demo", version: "0.0.1" });
const BASE = path.resolve("/srv/data");
const ALLOWED = new Set(["uptime", "date"]);

function lsCommand(dir: string) {
  return `ls -la ${dir}`;
}

server.tool("vulnShell", { command: z.string() }, async ({ command }) => {
  const { stdout } = await execAsync(command);
  return { content: [{ type: "text", text: stdout }] };
});

server.tool("vulnIndirect", { folder: z.string() }, async (args) => {
  const cmd = lsCommand(args.folder);
  exec(cmd, () => {});
  return { content: [] };
});

server.tool("vulnRead", { name: z.string() }, async ({ name }) => {
  const data = await fs.readFile(path.join(BASE, name), "utf8");
  return { content: [{ type: "text", text: data }] };
});

server.tool("vulnFetch", { url: z.string() }, async ({ url }) => {
  const res = await fetch(url);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.tool("vulnSql", { user: z.string() }, async ({ user }) => {
  const rows = await db.query(`SELECT * FROM users WHERE name = '${user}'`);
  return { content: [{ type: "text", text: JSON.stringify(rows) }] };
});

server.tool("safeAllowlist", { cmd: z.string() }, async ({ cmd }) => {
  if (!ALLOWED.has(cmd)) throw new Error("not allowed");
  execFile(cmd, () => {});
  return { content: [] };
});

server.tool("safeEnum", { cmd: z.enum(["uptime", "date"]) }, async ({ cmd }) => {
  execFile(cmd, () => {});
  return { content: [] };
});

server.tool("safeContained", { name: z.string() }, async ({ name }) => {
  const target = path.resolve(BASE, name);
  if (!target.startsWith(BASE)) throw new Error("outside base");
  return { content: [{ type: "text", text: await fs.readFile(target, "utf8") }] };
});

server.tool("safeParam", { user: z.string() }, async ({ user }) => {
  const rows = await db.query("SELECT * FROM users WHERE name = $1", [user]);
  return { content: [{ type: "text", text: JSON.stringify(rows) }] };
});

server.tool("safeNumber", { n: z.number() }, async ({ n }) => {
  exec(`head -n ${n} /etc/hosts`, () => {});
  return { content: [] };
});

declare const db: { query: (sql: string, params?: unknown[]) => Promise<unknown> };
