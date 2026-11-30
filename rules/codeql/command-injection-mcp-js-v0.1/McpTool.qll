/**
 * Inputs an MCP server receives in a tool call (MCP TypeScript SDK), as data-flow nodes.
 *
 * Every pattern cites the public API it models or a development repository of the MCP SSRF round:
 * - `server.setRequestHandler(CallToolRequestSchema, handler)`: low-level `Server` of
 *   `@modelcontextprotocol/sdk/server/index.js` with the `CallToolRequestSchema` export of
 *   `@modelcontextprotocol/sdk/types.js` (typescript-sdk README, "Low-Level Server"); development:
 *   a11y-mcp src/index.js:83.
 * - `server.tool(name, ..., handler)` and `server.registerTool(name, config, handler)`: `McpServer` of
 *   `@modelcontextprotocol/sdk/server/mcp.js` (typescript-sdk README, "Tools"); development:
 *   ckan-mcp-server src/tools/sparql.ts:143 (`server.registerTool`).
 * The first parameter of the handler is the request (low level) or the tool's arguments (McpServer).
 */

import javascript

module Mcp {
  private string typesModule() { result = ["@modelcontextprotocol/sdk/types.js", "@modelcontextprotocol/sdk/types"] }

  private string mcpModule() {
    result = ["@modelcontextprotocol/sdk/server/mcp.js", "@modelcontextprotocol/sdk/server/mcp"]
  }

  /** The `CallToolRequestSchema` export of the SDK's types module. */
  private API::Node callToolRequestSchema() {
    result = API::moduleImport(typesModule()).getMember("CallToolRequestSchema")
  }

  /** An `McpServer` instance. */
  API::Node mcpServer() { result = API::moduleImport(mcpModule()).getMember("McpServer").getInstance() }

  /** A handler parameter that holds the input of a tool call. */
  class ToolInput extends DataFlow::SourceNode {
    ToolInput() {
      exists(DataFlow::MethodCallNode call |
        call.getMethodName() = "setRequestHandler" and
        call.getArgument(0) = callToolRequestSchema().getAValueReachableFromSource() and
        this = call.getABoundCallbackParameter(1, 0)
      )
      or
      exists(API::CallNode call |
        call = mcpServer().getMember(["tool", "registerTool"]).getACall() and
        this = call.getABoundCallbackParameter(call.getNumArgument() - 1, 0)
      )
    }
  }
}
