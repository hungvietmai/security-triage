// Synthetic case: McpServer.tool and McpServer.registerTool handlers. Never executed.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { exec } from "node:child_process";
import { runCommand } from "./helper.js";

const server = new McpServer({ name: "synthetic", version: "0.0.1" });

server.registerTool(
  "convert",
  { description: "Convert a file", inputSchema: { file: z.string() } },
  async ({ file }) => {
    exec(`convert ${file} out.png`); // expect: mcp
    return { content: [{ type: "text", text: "queued" }] };
  },
);

server.tool("search", "Search a folder", { folder: z.string() }, async ({ folder }) => {
  const output = await runCommand("grep -r TODO " + folder);
  return { content: [{ type: "text", text: output }] };
});

server.tool("status", "A fixed command", async () => {
  exec("git status"); // no-alert
  return { content: [{ type: "text", text: "ok" }] };
});

// Not an MCP server: a method with the same name on an unrelated object.
const registry = { registerTool(name, config, handler) {} };
registry.registerTool("other", {}, async ({ file }) => {
  exec(`cat ${file}`); // no-alert
});
