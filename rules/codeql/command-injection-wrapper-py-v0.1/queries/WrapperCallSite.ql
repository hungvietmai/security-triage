/**
 * @name Non-literal command passed to a project wrapper
 * @description A function of the project passes one of its parameters, by local data flow, to the
 *              command of a call that runs an operating-system command, and this call of the
 *              function supplies for that parameter a non-literal value. A self-call forwarding
 *              the value already held for the same parameter slot is excluded.
 * @kind problem
 * @problem.severity warning
 * @security-severity 8.1
 * @precision medium
 * @id st/cwe-78-py/wrapper-call-site
 * @tags security
 *       external/cwe/cwe-078
 */

import python
import semmle.python.ApiGraphs
import semmle.python.Concepts
import semmle.python.dataflow.new.DataFlow
// Internal module of codeql/python-all: the call graph and argument binding of global data flow,
// the ones the two standard queries of this pack compute. Valid for the pinned 7.2.6 only.
import semmle.python.dataflow.new.internal.DataFlowDispatch as Dispatch

/** Calls of `anyio.run_process` and `anyio.open_process`, which the library does not model. */
private API::CallNode anyioProcessCall() {
  result = API::moduleImport("anyio").getMember(["run_process", "open_process"]).getACall()
}

/**
 * `command` is the command argument of the command-execution call `sink`: the command of a
 * `SystemCommandExecution` of the library, or the first argument of an anyio process call.
 */
private predicate commandArgument(CallNode sink, DataFlow::Node command) {
  exists(SystemCommandExecution execution |
    execution.asCfgNode() = sink and command = execution.getCommand()
  )
  or
  exists(API::CallNode call | call = anyioProcessCall() |
    call.asCfgNode() = sink and command = call.getParameter(0, "command").asSink()
  )
}

/**
 * `spread` is the value unpacked as the first positional argument of `sink`, as in
 * `subprocess.run(*args)`, when no keyword names the command: element 0 of `spread` is the
 * command. The library models have no command node for this form. Only callees whose command is
 * their first parameter are listed, by API identity, never by method name.
 */
private predicate unpackedCommand(CallNode sink, DataFlow::Node spread) {
  exists(API::CallNode call, string keyword |
    (
      call =
        API::moduleImport("subprocess")
            .getMember(["Popen", "run", "call", "check_call", "check_output"])
            .getACall() and
      keyword = "args"
      or
      call = API::moduleImport("os").getMember("system").getACall() and keyword = "command"
      or
      call = API::moduleImport("asyncio").getMember("create_subprocess_shell").getACall() and
      keyword = "cmd"
      or
      call = API::moduleImport("asyncio").getMember("create_subprocess_exec").getACall() and
      keyword = "program"
      or
      call = anyioProcessCall() and keyword = "command"
      or
      call = API::moduleImport("pexpect").getMember(["run", "spawn"]).getACall() and
      keyword = "command"
    ) and
    call.asCfgNode() = sink and
    spread.asCfgNode().getNode() = sink.getNode().getPositionalArg(0).(Starred).getValue() and
    not exists(call.getArgByName(keyword))
  )
}

/** `command` of the command-execution call `sink` in `wrapper`; `unpacked` for `*value`. */
private predicate commandSite(Function wrapper, CallNode sink, DataFlow::Node command, boolean unpacked) {
  sink.getScope() = wrapper and
  (
    commandArgument(sink, command) and unpacked = false
    or
    unpackedCommand(sink, command) and unpacked = true
  )
}

/**
 * `node` holds, by value-preserving local flow inside `wrapper`, the value of `parameter`
 * (`slot = -1`) or element `slot` of the `*args` tuple `parameter`, read as `parameter[slot]`.
 * Only functions that contain a command-execution call are followed.
 */
private predicate holds(Function wrapper, Parameter parameter, int slot, DataFlow::Node node) {
  commandSite(wrapper, _, _, _) and
  node.(DataFlow::ParameterNode).getParameter() = parameter and
  node.getScope() = wrapper and
  not parameter.isKwargs() and
  slot = -1
  or
  exists(DataFlow::Node previous |
    holds(wrapper, parameter, slot, previous) and
    DataFlow::localFlowStep(previous, node)
  )
  or
  parameter.isVarargs() and
  exists(DataFlow::Node tuple, SubscriptNode item |
    holds(wrapper, parameter, -1, tuple) and
    item.getObject() = tuple.asCfgNode() and
    item.isLoad() and
    slot = item.getIndex().getNode().(IntegerLiteral).getValue() and
    slot >= 0 and
    node.asCfgNode() = item
  )
}

/**
 * `parameter` of `wrapper` reaches the command of `sink`. For a `*args` parameter `slot` is the
 * element of the tuple that is the command: the read `args[slot]`, or 0 when the whole tuple is
 * the command or is unpacked into it. For any other parameter `slot = -1`. A sink in a nested
 * function does not qualify its parent: local flow stays in one function.
 */
private predicate wrapperParameter(Function wrapper, Parameter parameter, int slot, CallNode sink) {
  exists(DataFlow::Node command, boolean unpacked, int held |
    commandSite(wrapper, sink, command, unpacked) and
    holds(wrapper, parameter, held, command)
  |
    not parameter.isVarargs() and held = -1 and slot = -1
    or
    parameter.isVarargs() and held = -1 and slot = 0
    or
    parameter.isVarargs() and unpacked = false and held >= 0 and slot = held
  )
}

/** `parameter` is the receiver (`self` or `cls`) of `callable`; receivers are not followed. */
private predicate isReceiver(Dispatch::DataFlowFunction callable, Parameter parameter) {
  exists(Dispatch::ParameterPosition position |
    position.isSelf() and callable.getParameter(position).getParameter() = parameter
  )
}

/**
 * Gets the argument the resolved call `call` of `target` writes out for `parameter`
 * (`slot = -1`), or, for a `*args` parameter, for element `slot` of the tuple. Argument binding
 * (the receiver of method calls, `Class.method(obj, ...)`, static and class methods, keywords)
 * is the one of global data flow.
 */
private Expr explicitArgument(CallNode call, Function target, Parameter parameter, int slot) {
  wrapperParameter(target, parameter, slot, _) and
  exists(
    Dispatch::CallType type, Dispatch::DataFlowFunction callable,
    Dispatch::ParameterPosition parameterPosition, Dispatch::ArgumentPosition argumentPosition,
    DataFlow::Node argument
  |
    Dispatch::resolveCall(call, target, type) and
    callable.getScope() = target and
    not isReceiver(callable, parameter) and
    callable.getParameter(parameterPosition).getParameter() = parameter and
    Dispatch::getCallArg(call, target, type, argument, argumentPosition) and
    result = argument.asExpr()
  |
    slot = -1 and
    not parameterPosition.isStarArgs(_) and
    Dispatch::parameterMatch(parameterPosition, argumentPosition)
    or
    slot >= 0 and
    exists(int star |
      parameterPosition.isStarArgs(star) and argumentPosition.isPositional(star + slot)
    )
  )
}

/**
 * Gets the argument position (receiver already bound) that supplies `parameter` of `callable`
 * (`slot = -1`) or element `slot` of its `*args` tuple.
 */
private int positionFor(Dispatch::DataFlowFunction callable, Parameter parameter, int slot) {
  wrapperParameter(callable.getScope(), parameter, slot, _) and
  not isReceiver(callable, parameter) and
  exists(Dispatch::ParameterPosition position |
    callable.getParameter(position).getParameter() = parameter
  |
    slot = -1 and position.isPositional(result)
    or
    slot >= 0 and exists(int star | position.isStarArgs(star) and result = star + slot)
  )
}

/**
 * Gets element `index` of the value `spread` unpacked at a call: an element of a list or tuple
 * display, or `spread` itself when the element is not known (a name, or a display with an
 * unpacked element before it).
 */
bindingset[spread, index]
private Expr spreadElement(Expr spread, int index) {
  index >= 0 and
  (
    (spread instanceof List or spread instanceof Tuple) and
    (
      not exists(int i | i <= index and displayElement(spread, i) instanceof Starred) and
      result = displayElement(spread, index)
      or
      exists(int i | i <= index and displayElement(spread, i) instanceof Starred) and
      result = spread
    )
    or
    not spread instanceof List and not spread instanceof Tuple and result = spread
  )
}

private Expr displayElement(Expr display, int index) {
  result = display.(List).getElt(index) or result = display.(Tuple).getElt(index)
}

/**
 * Gets the argument of a resolved call `call` of `target` for `parameter` (or element `slot`
 * of `*args`) when no argument is written out for it and the first `*value` of the call covers
 * its position, as in `exec_cmd(*[cmd])` or `forward(*args)`. `index` is the element of that spread.
 */
private Expr unpackedArgument(CallNode call, Function target, Parameter parameter, int slot, int index) {
  exists(
    Dispatch::CallType type, Dispatch::DataFlowFunction callable, int wanted, int star, int ast,
    Starred starred
  |
    Dispatch::resolveCall(call, target, type) and
    callable.getScope() = target and
    wanted = positionFor(callable, parameter, slot) and
    not exists(explicitArgument(call, target, parameter, slot)) and
    starred = call.getNode().getPositionalArg(ast) and
    not exists(int before | before < ast and call.getNode().getPositionalArg(before) instanceof Starred) and
    // `Class.method(obj, ...)`: the first argument is the receiver.
    (if type instanceof Dispatch::CallTypeMethodAsPlainFunction then star = ast - 1 else star = ast) and
    star <= wanted and
    index = wanted - star and
    result = spreadElement(starred.getValue(), index)
  )
}

private Expr argumentFor(CallNode call, Function target, Parameter parameter, int slot) {
  result = explicitArgument(call, target, parameter, slot)
  or
  result = unpackedArgument(call, target, parameter, slot, _)
}

/** A scalar literal, or a list/tuple display containing only literals, recursively. */
private predicate isLiteral(Expr argument) {
  argument instanceof StringLiteral
  or
  argument instanceof Num
  or
  argument instanceof NameConstant
  or
  argument.(UnaryExpr).getOperand() instanceof Num and
  (argument.(UnaryExpr).getOp() instanceof UAdd or argument.(UnaryExpr).getOp() instanceof USub)
  or
  (argument instanceof List or argument instanceof Tuple) and
  forall(Expr element | element = displayElement(argument, _) | isLiteral(element))
}

/** Callee expressions of command-execution calls and their attribute prefixes. */
private predicate calleePart(Expr callee) {
  exists(CallNode sink | commandSite(_, sink, _, _) and callee = sink.getNode().getFunc())
  or
  exists(Attribute attribute | calleePart(attribute) and callee = attribute.getObject())
}

/** The dotted text of a callee, e.g. `subprocess.check_output`; `(...)` for other expressions. */
private string calleeText(Expr callee) {
  calleePart(callee) and
  (
    result = callee.(Name).getId()
    or
    result = calleeText(callee.(Attribute).getObject()) + "." + callee.(Attribute).getName()
    or
    not callee instanceof Name and not callee instanceof Attribute and result = "(...)"
  )
}

bindingset[parameter, slot]
private string parameterText(Parameter parameter, int slot) {
  slot = -1 and result = parameter.getName()
  or
  slot >= 0 and result = "*" + parameter.getName() + " element " + slot
}

/**
 * `site` calls a wrapper with a non-literal value for a parameter that reaches a command.
 * Self-calls forwarding the same slot (including a whole `*args` tuple at the same offset) are excluded;
 * calls forwarding a different slot, mutual recursion and forwarders remain eligible.
 */
private predicate wrapperCall(Call site, string detail) {
  exists(CallNode call, Function target, Parameter parameter, int slot, CallNode sink, Expr argument |
    wrapperParameter(target, parameter, slot, sink) and
    argument = argumentFor(call, target, parameter, slot) and
    not isLiteral(argument) and
    not exists(DataFlow::Node held |
      call.getScope() = target and
      held.asExpr() = argument and
      (
        holds(target, parameter, slot, held)
        or
        parameter.isVarargs() and slot >= 0 and
        argument = unpackedArgument(call, target, parameter, slot, slot) and
        holds(target, parameter, -1, held)
      )
    ) and
    site = call.getNode() and
    detail =
      target.getQualifiedName() + "(" + parameterText(parameter, slot) + ") -> " +
        calleeText(sink.getNode().getFunc()) + " (" + sink.getLocation().getFile().getShortName()
        + ":" + sink.getLocation().getStartLine() + ")"
  )
}

// One result per call expression: parameters, targets, sinks and control-flow splits of the
// call are aggregated into its message.
from Call site
where wrapperCall(site, _)
select site,
  "Non-literal value passed to a command wrapper: " +
    concat(string detail | wrapperCall(site, detail) | detail, "; " order by detail) + "."
