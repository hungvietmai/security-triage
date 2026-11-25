// Synthetic case: McpServer.tool and McpServer.registerTool handlers. Never executed.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as http from "node:http";

const server = new McpServer({ name: "synthetic", version: "0.0.1" });

server.registerTool(
  "fetch_page",
  { description: "Fetch a page", inputSchema: { url: z.string().url() } },
  async ({ url }) => {
    const res = await fetch(url); // expect: mcp
    return { content: [{ type: "text", text: await res.text() }] };
  },
);

server.tool("ping_host", "Ping a host", { host: z.string() }, async ({ host }) => {
  http.get(`http://${host}/health`); // expect: mcp
  return { content: [{ type: "text", text: "sent" }] };
});

server.tool("constant", "A fixed request", async () => {
  const res = await fetch("https://api.example.com/fixed"); // no-alert
  return { content: [{ type: "text", text: await res.text() }] };
});

// Not an MCP server: a method with the same name on an unrelated object.
const registry = { registerTool(name: string, config: object, handler: (a: { url: string }) => void) {} };
registry.registerTool("other", {}, async ({ url }) => {
  await fetch(url); // no-alert
});
