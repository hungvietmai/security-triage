const cp = require('child_process');
const { quote } = require('shell-quote');
function decorate(value) { return 'echo ' + value; }
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  // ruleid: st-og-js-mcp-cmd
  cp.exec(request.params.arguments.command);
  // ruleid: st-og-js-mcp-cmd
  cp.exec(decorate(request.params.arguments.command));
  // ruleid: st-og-js-mcp-cmd
  cp.spawn('printf', [request.params.arguments.command], { shell: true });
  // ok: st-og-js-mcp-cmd
  cp.exec(quote([request.params.arguments.command]));
  // ok: st-og-js-mcp-cmd
  cp.exec('echo constant');
  // ok: st-og-js-mcp-cmd
  cp.spawn('printf', [request.params.arguments.command]);
});
server.tool('run', { command: schema.string() }, async (args) => {
  // ruleid: st-og-js-mcp-cmd
  cp.exec(args.command);
});
server.tool('run-described', 'Synthetic description', { command: schema.string() }, async ({ command }) => {
  // ruleid: st-og-js-mcp-cmd
  cp.exec(command);
});
server.registerTool('run-new', { inputSchema: { command: schema.string() } }, async (args, extra) => {
  // ruleid: st-og-js-mcp-cmd
  cp.exec(args.command);
  // ruleid: st-og-js-mcp-cmd
  cp.exec(JSON.stringify(args.command));
  // ok: st-og-js-mcp-cmd
  cp.exec(extra.sessionId);
});
server.setRequestHandler(ListToolsRequestSchema, async (request) => {
  // ok: st-og-js-mcp-cmd
  cp.exec(request.params.arguments.command);
});
async function namedLowLevel(input) {
  // ruleid: st-og-js-mcp-cmd
  cp.exec(input.params.arguments.command);
}
server.setRequestHandler(CallToolRequestSchema, namedLowLevel);
async function namedTool(args, extra) {
  // ruleid: st-og-js-mcp-cmd
  cp.exec(args.command);
  // ok: st-og-js-mcp-cmd
  cp.exec(extra.sessionId);
}
server.registerTool('named', {}, namedTool);

// Fix round 3: shell command construction from tool arguments.
server.tool('constructed', {}, async (args) => {
  const x = args.command;
  // ruleid: st-og-js-mcp-cmd
  cp.exec(`git log ${x}`);
  // ruleid: st-og-js-mcp-cmd
  cp.execSync('rm -rf ' + x);
  // ruleid: st-og-js-mcp-cmd
  cp.spawn(`tar ${x}`, { shell: true });
  let builtCommand = 'git log ';
  builtCommand += x;
  // ruleid: st-og-js-mcp-cmd
  cp.exec(builtCommand);
  // ok: st-og-js-mcp-cmd
  cp.exec(`git log ${'--oneline'}`);
});

// Fix round 3: low-level CallTool argument bindings.
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { arguments: args } = request.params;
  // ruleid: st-og-js-mcp-cmd
  cp.exec(args.command);
});
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  // ruleid: st-og-js-mcp-cmd
  cp.exec(args.command);
  const commands = { status: 'git status', version: 'git --version' };
  // ok: st-og-js-mcp-cmd
  cp.exec(commands[name]);
});
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { params: { arguments: args } } = request;
  // ruleid: st-og-js-mcp-cmd
  cp.exec(args.command);
});
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const params = request.params;
  // ruleid: st-og-js-mcp-cmd
  cp.exec(params.arguments.command);
});

// The same bindings must work in locally named, registered handlers.
async function argumentsOnlyHandler(request) {
  const { arguments: args } = request.params;
  // ruleid: st-og-js-mcp-cmd
  cp.exec(args.command);
}
server.setRequestHandler(CallToolRequestSchema, argumentsOnlyHandler);
async function nameAndArgumentsHandler(request) {
  const { name, arguments: args } = request.params;
  // ruleid: st-og-js-mcp-cmd
  cp.exec(args.command);
  const commands = { status: 'git status', version: 'git --version' };
  // ok: st-og-js-mcp-cmd
  cp.exec(commands[name]);
}
server.setRequestHandler(CallToolRequestSchema, nameAndArgumentsHandler);
async function nestedArgumentsHandler(request) {
  const { params: { arguments: args } } = request;
  // ruleid: st-og-js-mcp-cmd
  cp.exec(args.command);
}
server.setRequestHandler(CallToolRequestSchema, nestedArgumentsHandler);
async function paramsAliasHandler(request) {
  const params = request.params;
  // ruleid: st-og-js-mcp-cmd
  cp.exec(params.arguments.command);
}
server.setRequestHandler(CallToolRequestSchema, paramsAliasHandler);
server.setRequestHandler(ListToolsRequestSchema, async (request) => {
  {
    const { arguments: args } = request.params;
    // ok: st-og-js-mcp-cmd
    cp.exec(args.command);
  }
  {
    const { name, arguments: args } = request.params;
    // ok: st-og-js-mcp-cmd
    cp.exec(args.command);
  }
  {
    const { params: { arguments: args } } = request;
    // ok: st-og-js-mcp-cmd
    cp.exec(args.command);
  }
  {
    const params = request.params;
    // ok: st-og-js-mcp-cmd
    cp.exec(params.arguments.command);
  }
});
