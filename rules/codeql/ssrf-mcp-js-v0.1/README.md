# ssrf-mcp-js-v0.1

CodeQL pack of the CWE-918 member `ssrf-v0.2` (profile `multi-cwe-v0.11`) for JavaScript/TypeScript.

| Query | ID | What it is |
|---|---|---|
| `queries/RequestForgery.ql` | `js/request-forgery` | Byte copy of `codeql/javascript-queries` 2.4.6 `Security/CWE-918/RequestForgery.ql` (SHA-256 `935b8e54…`, the hash `ssrf-v0.1` pins). |
| `queries/McpRequestForgery.ql` | `st/cwe-918-js/mcp-request-forgery` | The input of an MCP tool call reaching the URL of a request. |

`McpTool.qll` names the input of a tool call in the MCP TypeScript SDK:

- the first parameter of the handler of `server.setRequestHandler(CallToolRequestSchema, handler)`, with
  `CallToolRequestSchema` imported from `@modelcontextprotocol/sdk/types(.js)`;
- the first parameter of the last argument of `McpServer.tool(...)` and `McpServer.registerTool(...)`, with
  `McpServer` from `@modelcontextprotocol/sdk/server/mcp(.js)`.

Sinks, sanitizers and extra steps are those of the standard query (`RequestForgeryCustomizations.qll`,
`RequestForgeryQuery.qll`). Each pattern cites the SDK's public API or a development repository of the MCP SSRF
study (`artifacts/cwe918-mcp-eval/`); no project-specific name is used. The pack depends on
`codeql/javascript-all` 2.10.2, the version of the pinned bundle; the lock file is the one of
`parser-differential-js-v0.1`. Do not edit: a change needs a new directory and profile.

**Limits:** a handler that is not the literal last argument (a variable, a bound method) is found only through
the callback's data flow; tool inputs validated by a schema object reach the handler unchanged (the SDK parses
them) and are not treated as sanitized; requests made by an SDK or a browser that the standard library does not
model as a client request (other than Puppeteer's `page.goto`) are not sinks.
