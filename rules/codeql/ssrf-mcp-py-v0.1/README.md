# ssrf-mcp-py-v0.1

CodeQL pack of the CWE-918 member `ssrf-v0.2` (profile `multi-cwe-v0.11`) for Python.

| Query | ID | What it is |
|---|---|---|
| `queries/FullServerSideRequestForgery.ql` | `py/full-ssrf` | Byte copy of `codeql/python-queries` 1.8.11 `Security/CWE-918/FullServerSideRequestForgery.ql` (SHA-256 `f48ee50c…`, the hash `ssrf-v0.1` pins). |
| `queries/PartialServerSideRequestForgery.ql` | `py/partial-ssrf` | Byte copy of `Security/CWE-918/PartialServerSideRequestForgery.ql` (SHA-256 `799f1218…`). |
| `queries/McpRequestForgery.ql` | `st/cwe-918-py/mcp-request-forgery` | A parameter of an MCP tool handler reaching the URL of a request (full or partial control). |

`McpTool.qll` names the input of a tool call in the MCP Python SDK and FastMCP: a parameter (not `self`) of a
function decorated with `@<FastMCP>.tool()` or `@<FastMCP>.tool` (`mcp.server.fastmcp.FastMCP`, `fastmcp.FastMCP`)
or with `@<Server>.call_tool()` (`mcp.server.lowlevel.Server`, `mcp.server.Server`).

Sinks and sanitizers are those of the standard queries (`ServerSideRequestForgeryCustomizations.qll`). Each
pattern cites the SDK's public API or a development repository of the MCP SSRF study
(`artifacts/cwe918-mcp-eval/`). The pack depends on `codeql/python-all` 7.2.6, the version of the pinned bundle;
the lock file lists the bundle's versions of its dependencies. Do not edit: a change needs a new directory and
profile.

**Limits:** a server object the API graph does not reach (built by a factory the library does not follow) is not
recognised; tools registered with `add_tool(function)` instead of a decorator are not sources.
