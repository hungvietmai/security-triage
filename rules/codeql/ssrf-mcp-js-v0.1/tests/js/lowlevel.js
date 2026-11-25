// Synthetic case: the low-level Server with a CallToolRequestSchema handler. Never executed.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import axios from "axios";

const server = new Server({ name: "synthetic", version: "0.0.1" }, { capabilities: { tools: {} } });

async function download(address) {
  const response = await axios.get(address); // expect: mcp
  return response.data;
}

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { url } = request.params.arguments;
  if (request.params.name === "read") {
    const page = await fetch(url); // expect: mcp
    return { content: [{ type: "text", text: await page.text() }] };
  }
  if (request.params.name === "download") {
    return { content: [{ type: "text", text: await download(request.params.arguments.target) }] };
  }
  const fixed = await fetch("https://api.example.com/status"); // no-alert
  return { content: [{ type: "text", text: await fixed.text() }] };
});

server.setRequestHandler(ListToolsRequestSchema, async (request) => {
  const listed = await fetch(request.params.cursor); // no-alert
  return { tools: [], next: await listed.text() };
});
