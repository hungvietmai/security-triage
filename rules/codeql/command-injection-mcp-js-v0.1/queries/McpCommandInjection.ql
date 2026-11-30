/**
 * @name MCP tool input reaches a command line
 * @description The input of an MCP tool call flows to a command the server runs.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision medium
 * @id st/cwe-78-js/mcp-command-injection
 * @tags security
 *       external/cwe/cwe-078
 *       external/cwe/cwe-088
 */

import javascript
import semmle.javascript.security.dataflow.CommandInjectionQuery
import McpTool

// The sinks, the highlight and the sanitizers of the standard query js/command-line-injection
// (CommandInjectionQuery.qll); only the source differs.
module McpCommandInjectionConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node instanceof Mcp::ToolInput }

  predicate isSink(DataFlow::Node node) { isSinkWithHighlight(node, _) }

  predicate isBarrier(DataFlow::Node node) { node instanceof Sanitizer }
}

module McpCommandInjectionFlow = TaintTracking::Global<McpCommandInjectionConfig>;

import McpCommandInjectionFlow::PathGraph

from
  McpCommandInjectionFlow::PathNode source, McpCommandInjectionFlow::PathNode sink,
  DataFlow::Node highlight
where
  McpCommandInjectionFlow::flowPath(source, sink) and
  (
    if isSinkWithHighlight(sink.getNode(), _)
    then isSinkWithHighlight(sink.getNode(), highlight)
    else highlight = sink.getNode()
  )
select highlight, source, sink, "This command line depends on an $@.", source.getNode(),
  "MCP tool input"
