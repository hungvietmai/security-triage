/**
 * @name MCP tool input reaches the URL of an outbound request
 * @description The input of an MCP tool call flows to the URL of a request the server sends.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.1
 * @precision medium
 * @id st/cwe-918-js/mcp-request-forgery
 * @tags security
 *       external/cwe/cwe-918
 */

import javascript
import semmle.javascript.security.dataflow.RequestForgeryCustomizations
import McpTool

module McpRequestForgeryConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node instanceof Mcp::ToolInput }

  predicate isSink(DataFlow::Node node) { node instanceof RequestForgery::Sink }

  predicate isBarrier(DataFlow::Node node) { node instanceof RequestForgery::Sanitizer }

  // The standard query's extra steps (js/request-forgery, RequestForgeryQuery.qll).
  predicate isAdditionalFlowStep(DataFlow::Node pred, DataFlow::Node succ) {
    RequestForgery::isAdditionalRequestForgeryStep(pred, succ)
  }
}

module McpRequestForgeryFlow = TaintTracking::Global<McpRequestForgeryConfig>;

import McpRequestForgeryFlow::PathGraph

from McpRequestForgeryFlow::PathNode source, McpRequestForgeryFlow::PathNode sink, DataFlow::Node request
where
  McpRequestForgeryFlow::flowPath(source, sink) and
  request = sink.getNode().(RequestForgery::Sink).getARequest()
select request, source, sink, "The URL of this request depends on an $@.", source.getNode(), "MCP tool input"
