import { exec } from 'node:child_process';
import { CallToolRequestSchema as ToolCall } from '@modelcontextprotocol/sdk/types.js';
import escape from 'shell-escape';
server.setRequestHandler(ToolCall, async (input: any) => {
  const command = input.params.arguments.command;
  // ruleid: st-og-js-mcp-cmd
  exec(command);
  // ok: st-og-js-mcp-cmd
  exec(escape([command]));
});
server.registerTool('typed', { inputSchema: { command: schema.string() } }, async ({ command }: { command: string }) => {
  // ruleid: st-og-js-mcp-cmd
  exec(command);
});

// Fix round 3: low-level CallTool argument bindings.
server.setRequestHandler(ToolCall, async (request: any) => {
  const { arguments: args } = request.params;
  // ruleid: st-og-js-mcp-cmd
  exec(args.command);
});
server.setRequestHandler(ToolCall, async (request: any) => {
  const { name, arguments: args } = request.params;
  // ruleid: st-og-js-mcp-cmd
  exec(args.command);
  const commands = { status: 'git status', version: 'git --version' };
  // ok: st-og-js-mcp-cmd
  exec(commands[name]);
});
server.setRequestHandler(ToolCall, async (request: any) => {
  const { params: { arguments: args } } = request;
  // ruleid: st-og-js-mcp-cmd
  exec(args.command);
});
server.setRequestHandler(ToolCall, async (request: any) => {
  const params = request.params;
  // ruleid: st-og-js-mcp-cmd
  exec(params.arguments.command);
});
