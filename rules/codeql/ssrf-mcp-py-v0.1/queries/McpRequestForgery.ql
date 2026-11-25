/**
 * @name MCP tool input reaches the URL of an outbound request
 * @description A parameter of an MCP tool handler flows to the URL of an HTTP request the server sends.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.1
 * @precision medium
 * @id st/cwe-918-py/mcp-request-forgery
 * @tags security
 *       external/cwe/cwe-918
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.Concepts
import semmle.python.security.dataflow.ServerSideRequestForgeryCustomizations
import McpTool

module McpRequestForgeryConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node instanceof Mcp::ToolParameter }

  predicate isSink(DataFlow::Node node) { node instanceof ServerSideRequestForgery::Sink }

  predicate isBarrier(DataFlow::Node node) { node instanceof ServerSideRequestForgery::Sanitizer }
}

module McpRequestForgeryFlow = TaintTracking::Global<McpRequestForgeryConfig>;

import McpRequestForgeryFlow::PathGraph

from McpRequestForgeryFlow::PathNode source, McpRequestForgeryFlow::PathNode sink, Http::Client::Request request
where
  McpRequestForgeryFlow::flowPath(source, sink) and
  request = sink.getNode().(ServerSideRequestForgery::Sink).getRequest()
select request, source, sink, "The URL of this request depends on an $@.", source.getNode(), "MCP tool input"
