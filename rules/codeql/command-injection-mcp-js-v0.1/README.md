# command-injection-mcp-js-v0.1

CodeQL pack of the CWE-78 JavaScript/TypeScript member `command-injection-js-v0.1` (experimental profile
`multi-cwe-v0.28`). Design: `docs/plans/pipeline-js.md`.

| Query | ID | What it is |
|---|---|---|
| `queries/CommandInjection.ql` | `js/command-line-injection` | Byte copy of `codeql/javascript-queries` 2.4.6 `Security/CWE-078/CommandInjection.ql` (SHA-256 `bb85242c…`, the hash `command-injection-v0.11` pins). |
| `queries/UnsafeShellCommandConstruction.ql` | `js/shell-command-constructed-from-input` | Byte copy of `Security/CWE-078/UnsafeShellCommandConstruction.ql` of the same pack (SHA-256 `77c3cfa9…`, the hash `command-injection-v0.11` pins). |
| `queries/McpCommandInjection.ql` | `st/cwe-78-js/mcp-command-injection` | The input of an MCP tool call reaching a command line. |

`McpTool.qll` is a byte copy of the library of `ssrf-mcp-js-v0.1` (same SHA-256): the first parameter of the
handler of `server.setRequestHandler(CallToolRequestSchema, handler)` and of the last argument of
`McpServer.tool(...)` / `McpServer.registerTool(...)` in the MCP TypeScript SDK.

The MCP query takes its sinks, the place it reports (`isSinkWithHighlight`) and its sanitizers from the standard
query's library (`CommandInjectionQuery.qll`); only the source differs. An alert therefore lies on the command
argument of the call that runs it, like an alert of `js/command-line-injection`, and maps to the same located
call. The pack depends on `codeql/javascript-all` 2.10.2, the version of the pinned bundle; the lock file is the
one of `ssrf-mcp-js-v0.1`.

`tests/check.py` runs the synthetic cases of `tests/js` in the worker image (see its docstring). The cases were
written for this pack and are only extracted, never run.

**Development data only.** The draft of the MCP query was tried on stored pre-patch snapshots of seven MCP-related
cases of the H3-JS set (development data since 2026-11-26): it reported the labelled calls of the four cases whose
calls the project's Semgrep rule alone had found, and nothing in the three cases no tool had found
(`artifacts/cwe78-js-flow/spike-mcp/`). Nothing was measured on new data.

**Limits:** those of `ssrf-mcp-js-v0.1`: a handler that is not the literal last argument is found only through
the callback's data flow; tool inputs validated by a schema object are not treated as sanitized; a server built
without the SDK's `Server` or `McpServer` (its own JSON-RPC loop, another SDK) has no source here. Do not edit: a
change needs a new directory and profile.
