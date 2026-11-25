/**
 * @name Uncontrolled data used in path expression, prefix check needs a separator
 * @description `js/path-injection` (javascript-queries 2.4.6) with the same sources, sinks and steps,
 *              except that a prefix check (`StartsWithDirSanitizer`) contains a path only when the
 *              directory it compares with provably ends with a separator: `dir + path.sep`,
 *              `dir + '/'`, a template literal or a constant ending with `/`, or `path.join` /
 *              `path.normalize` of such a value. `startsWith(root)` alone also admits a sibling
 *              directory whose name begins with the root's name (`/srv/files-other`).
 * @kind path-problem
 * @problem.severity error
 * @precision medium
 * @id st/cwe-22-js/path-injection-strict-prefix
 * @tags security
 *       external/cwe/cwe-022
 */

import javascript
private import semmle.javascript.security.dataflow.TaintedPathCustomizations
private import semmle.javascript.security.dataflow.TaintedPathCustomizations::TaintedPath

/** A string value ending with a path separator. */
bindingset[s]
private predicate endsWithSeparator(string s) { s.regexpMatch("(?s).*[/\\\\]") }

/** `e` is `path.sep` (or `require('path').sep`, `posix.sep`, `win32.sep`). */
private predicate isSep(Expr e) { e.(PropAccess).getPropertyName() = "sep" }

/** `node` provably ends with a path separator. */
private predicate separatorTerminated(DataFlow::Node node) {
  endsWithSeparator(node.getStringValue())
  or
  exists(AddExpr add | add = node.asExpr() |
    isSep(add.getRightOperand()) or
    endsWithSeparator(add.getRightOperand().getStringValue())
  )
  or
  exists(TemplateLiteral t, int last | t = node.asExpr() |
    last = max(int i | exists(t.getElement(i))) and
    endsWithSeparator(t.getElement(last).(TemplateElement).getValue())
  )
  or
  exists(DataFlow::CallNode call | call = node |
    call = NodeJSLib::Path::moduleMember(["join", "normalize"]).getACall() and
    (
      separatorTerminated(call.getLastArgument())
      or
      isSep(call.getLastArgument().asExpr())
    )
  )
  or
  // A variable holding such a value, in the same function.
  exists(DataFlow::Node source | source = node.getALocalSource() and source != node |
    separatorTerminated(source)
  )
  or
  // A variable (also one of the module, read in a closure) whose every assignment is such a value.
  exists(Variable v | node.asExpr() = v.getAnAccess() |
    forex(Expr assigned | assigned = v.getAnAssignedExpr() |
      separatorTerminated(DataFlow::valueNode(assigned))
    )
  )
}

/** Every barrier guard of `js/path-injection`, but a prefix check only with a separator. */
class StrictGuard extends TaintedPath::BarrierGuard {
  StrictGuard() {
    not this instanceof TaintedPath::StartsWithDirSanitizer
    or
    separatorTerminated(this.(StringOps::StartsWith).getSubstring())
  }
}

module StrictConfig implements DataFlow::StateConfigSig {
  class FlowState = TaintedPath::FlowState;

  predicate isSource(DataFlow::Node source, FlowState state) {
    state = source.(Source).getAFlowState()
  }

  predicate isSink(DataFlow::Node sink, FlowState state) { state = sink.(Sink).getAFlowState() }

  predicate isBarrier(DataFlow::Node node, FlowState state) {
    node instanceof Sanitizer and exists(state)
    or
    node = DataFlow::MakeStateBarrierGuard<FlowState, StrictGuard>::getABarrierNode(state)
  }

  predicate isBarrier(DataFlow::Node node) {
    node = DataFlow::MakeBarrierGuard<StrictGuard>::getABarrierNode()
  }

  predicate isAdditionalFlowStep(
    DataFlow::Node node1, FlowState state1, DataFlow::Node node2, FlowState state2
  ) {
    TaintedPath::isAdditionalFlowStep(node1, state1, node2, state2)
  }
}

module StrictFlow = DataFlow::GlobalWithState<StrictConfig>;

import StrictFlow::PathGraph

from StrictFlow::PathNode source, StrictFlow::PathNode sink
where StrictFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "This path depends on a $@.", source.getNode(),
  "user-provided value"
