/**
 * Inputs an MCP server receives in a tool call (Python MCP SDK and FastMCP), as data-flow nodes.
 *
 * Every pattern cites the public API it models or a development repository of the MCP SSRF round:
 * - `FastMCP(...).tool(...)` decorator, `mcp.server.fastmcp.FastMCP` (python-sdk README, "Tools") and
 *   `fastmcp.FastMCP` (fastmcp docs, "Tools"); development: facebook-ads-mcp-server server.py
 *   (`@mcp.tool()`), meta-ads-mcp core/ads.py (`@mcp_server.tool()`).
 * - `Server(...).call_tool()` decorator, `mcp.server.lowlevel.Server` (python-sdk README, "Low-Level Server").
 * A parameter of a decorated function is the tool's input; the SDK fills it from the client's request.
 */

import python
import semmle.python.ApiGraphs
import semmle.python.dataflow.new.DataFlow

module Mcp {
  /** A FastMCP server instance. */
  API::Node fastMcpServer() {
    result = API::moduleImport("mcp").getMember("server").getMember("fastmcp").getMember("FastMCP").getReturn()
    or
    result = API::moduleImport("fastmcp").getMember("FastMCP").getReturn()
  }

  /** A low-level MCP server instance. */
  API::Node lowLevelServer() {
    result =
      API::moduleImport("mcp")
          .getMember("server")
          .getMember(["lowlevel", "Server"])
          .getMember(["Server"])
          .getReturn()
    or
    result = API::moduleImport("mcp").getMember("server").getMember("Server").getReturn()
  }

  /** A decorator expression that registers the decorated function as a tool handler. */
  private Expr toolDecorator() {
    // @mcp.tool() and @mcp.tool(name=..., description=...)
    result = fastMcpServer().getMember("tool").getACall().asExpr()
    or
    // @mcp.tool without a call
    result = fastMcpServer().getMember("tool").getAValueReachableFromSource().asExpr()
    or
    // @server.call_tool()
    result = lowLevelServer().getMember("call_tool").getACall().asExpr()
  }

  /** A parameter of a tool handler: input chosen by the MCP client. */
  class ToolParameter extends DataFlow::ParameterNode {
    ToolParameter() {
      exists(Function f |
        f.getADecorator() = toolDecorator() and
        this.getParameter() = f.getAnArg() and
        not this.getParameter().getName() = "self"
      )
    }
  }
}
