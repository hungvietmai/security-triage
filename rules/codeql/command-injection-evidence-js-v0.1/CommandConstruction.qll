/**
 * Proof that the command line of a shell call is built only from compile-time constants and
 * numbers, for CWE-78 in JavaScript and TypeScript (evidence pack js-0.1).
 *
 * The analysis fails closed. `mayBeUnsafe` holds for every value that the rules below do not
 * explain: call results, property reads, globals, parameters of a function that can be called
 * from somewhere this file does not show, variables written from another function, and any
 * expression kind not listed here. A call is proven only when no part of its command line may be
 * unsafe in that sense, its file has no direct `eval` or `with`, and no code in the database
 * replaces a built-in the rules rely on. A proof says nothing about the call's options (`cwd`,
 * `env`, `shell`).
 */

import javascript

module CommandConstruction {
  private API::Node childProcess() {
    result = API::moduleImport(["child_process", "node:child_process"])
  }

  /** A `child_process.exec` or `execSync` call: its first argument is the whole shell command line. */
  class ShellStringCall extends DataFlow::CallNode {
    ShellStringCall() {
      this = childProcess().getMember(["exec", "execSync"]).getACall()
      or
      // const run = util.promisify(require('child_process').exec); run(command)
      exists(API::CallNode promisify |
        promisify = API::moduleImport(["util", "node:util"]).getMember("promisify").getACall() and
        promisify.getArgument(0) = childProcess().getMember("exec").getAValueReachableFromSource() and
        this = promisify.getReturn().getACall()
      )
    }

    /** The command line; none when it is passed through a spread argument. */
    DataFlow::Node getCommand() {
      result = this.getArgument(0) and not exists(this.getASpreadArgument())
    }
  }

  /** Built-ins whose behaviour the rules rely on. */
  private string builtin() {
    result =
      [
        "Math", "Number", "String", "Array", "Object", "Date", "process", "Symbol", "Boolean",
        "Reflect", "Function", "JSON", "RegExp", "parseInt", "parseFloat", "globalThis", "global",
        "window", "self", "eval"
      ]
  }

  /** The global objects that hold the built-ins. */
  private string globalObject() { result = ["globalThis", "global", "window", "self"] }

  /** A reference to the global object, also as `Function('return this')()` returns it. */
  private DataFlow::SourceNode globalObjectRef() {
    result = DataFlow::globalVarRef(globalObject())
    or
    exists(DataFlow::CallNode make |
      make = DataFlow::globalVarRef("Function").getACall() and
      make.getNumArgument() = 1 and
      make.getArgument(0).getStringValue().regexpMatch("\\s*return\\s+this\\s*;?\\s*") and
      result = make.getACall()
    )
  }

  /** A reference to the built-in `name`, directly or through the global object. */
  private DataFlow::SourceNode builtinRef(string name) {
    name = builtin() and
    (
      result = DataFlow::globalVarRef(name)
      or
      result = globalObjectRef().getAPropertyRead(name)
    )
  }

  /** Holds if the rules rely on the member `member` of the built-in `name`. */
  private predicate reliedMember(string name, string member) {
    name = "Math" and member = numericMathFunction()
    or
    name = "Number" and member = ["parseInt", "parseFloat", "prototype"]
    or
    name = "Date" and member = "now"
    or
    name = "process" and member = "pid"
    or
    name = ["String", "Array", "Object", "Boolean", "Symbol"] and member = "prototype"
    or
    name = globalObject() and member = builtin()
  }

  /** Holds if the rules rely on the member `member` of the prototype of the built-in `name`. */
  private predicate reliedPrototypeMember(string name, string member) {
    name = "Array" and
    member =
      [
        "map", "filter", "forEach", "join", "sort", "slice", "some", "every", "indexOf",
        "includes", "find", "findIndex", "reverse", "toString", "valueOf", "constructor"
      ]
    or
    name = "String" and
    member =
      [
        "toString", "valueOf", "toLowerCase", "toUpperCase", "toLocaleLowerCase",
        "toLocaleUpperCase", "trim", "trimStart", "trimEnd", "split", "constructor"
      ]
    or
    name = "Number" and member = ["toString", "valueOf", "toFixed", "toPrecision", "constructor"]
    or
    name = ["Object", "Boolean"] and member = ["toString", "valueOf", "constructor"]
  }

  /**
   * Holds if writing `member` (none when the name is not known) on `object` changes something the
   * rules rely on; `what` names it.
   */
  bindingset[member]
  private predicate reliedTarget(DataFlow::SourceNode object, string member, string what) {
    exists(string name |
      object = builtinRef(name) and
      (reliedMember(name, member) or member = "") and
      what = name
      or
      object = builtinRef(name).getAPropertyRead("prototype") and
      (
        reliedPrototypeMember(name, member)
        or
        member = ""
        or
        // an element an array literal with a hole would read
        name = ["Array", "Object"] and member.regexpMatch("[0-9]+")
      ) and
      what = name + ".prototype"
    )
  }

  /** The property name a write or definition targets, or "" when it is computed. */
  private string targetName(DataFlow::Node name) {
    result = name.getStringValue()
    or
    not exists(name.getStringValue()) and result = ""
  }

  /** Holds if `f` is in the scanned source, not one of CodeQL's own extern files. */
  private predicate inSource(DataFlow::Node n) { exists(n.getFile().getRelativePath()) }

  /**
   * Holds if `n` makes the pack give up, for the reason `why`: in the whole database when the
   * reason starts with "database", in its file when it starts with "file".
   */
  predicate guardTrip(DataFlow::Node n, string why) {
    inSource(n) and
    (
      exists(DataFlow::PropWrite w, DataFlow::SourceNode object, string what, string member |
        w = n and
        w = object.getAPropertyWrite() and
        (
          member = w.getPropertyName()
          or
          not exists(w.getPropertyName()) and member = ""
        ) and
        reliedTarget(object, member, what)
      |
        member != "" and why = "database: writes " + what + "." + member
        or
        member = "" and why = "database: writes a computed member of " + what
      )
      or
      exists(Assignment a | a.flow() = n and a.getLhs().(GlobalVarAccess).getName() = builtin() |
        why = "database: assigns the global " + a.getLhs().(GlobalVarAccess).getName()
      )
      or
      exists(DataFlow::CallNode c, DataFlow::SourceNode object, string what |
        c = n and
        c =
          DataFlow::globalVarRef(["Object", "Reflect"])
              .getAMemberCall(["defineProperty", "__defineGetter__", "__defineSetter__"]) and
        c.getArgument(0).getALocalSource() = object and
        reliedTarget(object, targetName(c.getArgument(1)), what)
        or
        c = n and
        c =
          DataFlow::globalVarRef(["Object", "Reflect"])
              .getAMemberCall(["defineProperties", "setPrototypeOf", "assign", "set"]) and
        c.getArgument(0).getALocalSource() = object and
        reliedTarget(object, "", what)
        or
        c = n and
        c = object.getAMethodCall(["__defineGetter__", "__defineSetter__"]) and
        reliedTarget(object, targetName(c.getArgument(0)), what)
      |
        why = "database: redefines a member of " + what
      )
      or
      exists(DataFlow::InvokeNode c | c = n |
        // Indirect eval and new code from a string run at global scope.
        c = DataFlow::globalVarRef("eval").getAnInvocation() and
        not c.asExpr() instanceof DirectEval and
        why = "database: indirect eval"
        or
        c = DataFlow::globalVarRef("eval").getAnInvocation() and
        c.asExpr() instanceof DirectEval and
        not c.getArgument(0).asExpr() instanceof StringLiteral and
        why = "database: direct eval of a computed string"
        or
        c = DataFlow::globalVarRef("Function").getAnInvocation() and
        not (
          c.getNumArgument() = 1 and
          c.getArgument(0).getStringValue().regexpMatch("\\s*return\\s+this\\s*;?\\s*")
        ) and
        why = "database: new Function"
      )
      or
      n.asExpr() instanceof DirectEval and why = "file: direct eval"
      or
      exists(WithStmt w | n.asExpr() = w.getExpr() | why = "file: with statement")
    )
  }

  /** Holds if some code in the database may replace a built-in the rules rely on. */
  predicate builtinsMayBeReplaced() {
    exists(string why | guardTrip(_, why) and why.matches("database:%"))
  }

  /** Holds if `f` has a direct `eval` or a `with` statement anywhere: its scopes are not static. */
  predicate dynamicScopes(File f) {
    exists(DataFlow::Node n, string why | guardTrip(n, why) and why.matches("file:%") and n.getFile() = f)
  }

  /** Holds if `n` is a literal or another expression whose value never depends on input. */
  predicate isConstant(DataFlow::Node n) {
    exists(Expr e | e = n.asExpr().getUnderlyingValue() |
      e instanceof StringLiteral
      or
      e instanceof BooleanLiteral
      or
      e instanceof NullLiteral
      or
      e instanceof TemplateElement
      or
      e instanceof TemplateLiteral and
      forall(Expr part | part = e.(TemplateLiteral).getAnElement() | part instanceof TemplateElement)
      or
      e instanceof VoidExpr
      or
      e.(GlobalVarAccess).getName() = "undefined"
    )
  }

  /** The `Math` functions that always return a number. */
  private string numericMathFunction() {
    result =
      [
        "abs", "acos", "acosh", "asin", "asinh", "atan", "atan2", "atanh", "cbrt", "ceil", "clz32",
        "cos", "cosh", "exp", "expm1", "floor", "fround", "hypot", "imul", "log", "log10",
        "log1p", "log2", "max", "min", "pow", "random", "round", "sign", "sin", "sinh", "sqrt",
        "tan", "tanh", "trunc"
      ]
  }

  /**
   * Holds if `n` always evaluates to a number or a BigInt, whatever its operands are. Written in
   * decimal, such a value holds only digits, `.`, `-`, `+`, `e`, `Infinity` or `NaN`.
   */
  predicate isNumber(DataFlow::Node n) {
    exists(Expr e | e = n.asExpr().getUnderlyingValue() |
      e instanceof NumberLiteral or
      e instanceof BigIntLiteral or
      e instanceof NegExpr or
      e instanceof PlusExpr or
      e instanceof BitNotExpr or
      e instanceof UpdateExpr or
      e instanceof SubExpr or
      e instanceof MulExpr or
      e instanceof DivExpr or
      e instanceof ModExpr or
      e instanceof ExpExpr or
      e instanceof BitAndExpr or
      e instanceof BitOrExpr or
      e instanceof XOrExpr or
      e instanceof LShiftExpr or
      e instanceof RShiftExpr or
      e instanceof URShiftExpr
    )
    or
    n = DataFlow::globalVarRef(["Number", "parseInt", "parseFloat"]).getACall()
    or
    n = DataFlow::globalVarRef("Number").getAMemberCall(["parseInt", "parseFloat"])
    or
    n = DataFlow::globalVarRef("Math").getAMemberCall(numericMathFunction())
    or
    n = DataFlow::globalVarRef("Date").getAMemberCall("now")
    or
    n = DataFlow::globalVarRef("process").getAPropertyRead("pid")
  }

  /** The receiver or argument whose characters a string method passes on, if `n` is one. */
  DataFlow::Node derivedFrom(DataFlow::Node n) {
    exists(DataFlow::MethodCallNode m | m = n |
      m.getMethodName() =
        [
          "toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase", "trim",
          "trimStart", "trimEnd", "toFixed", "toPrecision"
        ] and
      result = m.getReceiver()
      or
      // toString(36) of a number writes letters a to z
      m.getMethodName() = "toString" and m.getNumArgument() = 0 and result = m.getReceiver()
    )
    or
    exists(DataFlow::CallNode c | c = n and c = DataFlow::globalVarRef("String").getACall() |
      result = c.getArgument(0)
    )
  }

  /** A `join` call: its result is the elements of its receiver and its separator. */
  predicate isJoin(DataFlow::MethodCallNode m) {
    m.getMethodName() = "join" and m.getNumArgument() <= 1
  }

  /** The variable a closed-function candidate `f` is bound to by its declaration. */
  private LocalVariable boundTo(Function f) {
    f.(FunctionDeclStmt).getVariable() = result
    or
    exists(VariableDeclarator d | d.getBindingPattern().(VarDecl).getVariable() = result |
      d.getInit().getUnderlyingValue() = f
    )
  }

  /**
   * Holds if `f` can be called only from the direct calls in its own file: it is declared once,
   * never reassigned, every other reference to it is the callee of a call, at least one such call
   * exists, it is not exported, it has no name of its own (a named function expression could call
   * itself under that name), and it does not use `arguments`.
   */
  predicate isClosed(Function f) {
    exists(LocalVariable v | v = boundTo(f) |
      count(v.getADefinition()) = 1 and
      forall(VarAccess a | a.getVariable() = v |
        exists(CallExpr c | c.getCallee().getUnderlyingReference() = a)
      ) and
      exists(VarAccess a, CallExpr c | a.getVariable() = v |
        c.getCallee().getUnderlyingReference() = a
      ) and
      not exists(ExportDeclaration e | e.exportsAs(v, _))
    ) and
    not exists(f.(FunctionExpr).getIdentifier()) and
    not f.usesArgumentsObject()
  }

  /** A direct call of the closed function `f`. */
  CallExpr closedCall(Function f) {
    isClosed(f) and
    exists(VarAccess a | a.getVariable() = boundTo(f) |
      result.getCallee().getUnderlyingReference() = a
    )
  }

  /** Holds if `p` is the `i`th parameter of a closed function `f`, neither rest nor pattern. */
  predicate closedParameter(DataFlow::ParameterNode p, Function f, int i) {
    isClosed(f) and
    p = DataFlow::parameterNode(f.getParameter(i)) and
    f.getParameter(i) instanceof SimpleParameter and
    not f.getParameter(i).(SimpleParameter).isRestParameter()
  }

  /** Holds if the `i`th parameter of `callback` is plain: neither rest nor pattern. */
  private predicate plainParameter(DataFlow::FunctionNode callback, int i) {
    callback.getFunction().getParameter(i) instanceof SimpleParameter and
    not callback.getFunction().getParameter(i).(SimpleParameter).isRestParameter()
  }

  /** The array methods whose callback gets an element, its index and the array. */
  private string iterationMethod() {
    result = ["forEach", "map", "filter", "some", "every", "find", "findIndex"]
  }

  /**
   * Holds if `param` is the first parameter of a function literal passed straight to an iteration
   * over `array`, so it holds the elements of `array` and nothing else.
   */
  predicate elementParameter(DataFlow::ParameterNode param, DataFlow::Node array) {
    exists(DataFlow::MethodCallNode m, DataFlow::FunctionNode callback |
      m.getMethodName() = iterationMethod() and
      callback = m.getArgument(0) and
      array = m.getReceiver() and
      plainParameter(callback, 0) and
      param = callback.getParameter(0)
    )
    or
    exists(API::CallNode c, DataFlow::FunctionNode callback, int iteratee |
      (
        c =
          API::moduleImport("async")
              .getMember([
                  "each", "eachSeries", "forEach", "forEachSeries", "map", "mapSeries", "filter",
                  "filterSeries"
                ])
              .getACall() and
        iteratee = 1
        or
        c =
          API::moduleImport("async")
              .getMember(["eachLimit", "forEachLimit", "mapLimit", "filterLimit"])
              .getACall() and
        iteratee = 2
      ) and
      callback = c.getArgument(iteratee) and
      array = c.getArgument(0) and
      plainParameter(callback, 0) and
      param = callback.getParameter(0)
    )
  }

  /**
   * Holds if `param` is the index parameter of a callback passed to an array method on a real
   * array: always a number.
   */
  predicate indexParameter(DataFlow::ParameterNode param) {
    exists(DataFlow::MethodCallNode m, DataFlow::FunctionNode callback |
      m.getMethodName() = iterationMethod() and
      callback = m.getArgument(0) and
      plainParameter(callback, 1) and
      param = callback.getParameter(1) and
      not mayNotBeArray(m.getReceiver()) and
      not receiverMayBeChanged(m.getReceiver())
    )
  }

  /**
   * The value a read of a variable with exactly one definition holds, also when the read is in a
   * nested function: the parameter, or the initializer of the declaration.
   */
  DataFlow::Node singleDefinitionValue(DataFlow::Node read) {
    exists(LocalVariable v, VarAccess a |
      a = read.asExpr() and
      a.getVariable() = v and
      count(v.getADefinition()) = 1
    |
      exists(SimpleParameter p | p.getVariable() = v | result = DataFlow::parameterNode(p))
      or
      exists(VariableDeclarator d | d.getBindingPattern().(VarDecl).getVariable() = v |
        result = d.getInit().flow()
      )
    )
  }

  /**
   * Holds if `read` reads a variable that another function may write: the read cannot be
   * explained by local flow alone.
   */
  predicate writtenElsewhere(DataFlow::Node read) {
    exists(LocalVariable v, VarAccess a |
      a = read.asExpr() and a.getVariable() = v and count(v.getADefinition()) > 1
    |
      v.isCaptured()
    )
    or
    exists(VarAccess a | a = read.asExpr() | a.getVariable().isGlobal())
  }

  /** Holds if no rule of this module says where the value of `n` comes from. */
  predicate unexplained(DataFlow::Node n) {
    not isConstant(n) and
    not isNumber(n) and
    not exists(StringConcatenation::getAnOperand(n)) and
    not exists(derivedFrom(n)) and
    not isJoin(n) and
    not exists(n.getAPredecessor()) and
    not exists(singleDefinitionValue(n)) and
    not closedParameter(n, _, _) and
    not elementParameter(n, _) and
    not indexParameter(n)
  }

  /** Holds if `n` may hold a value that is neither a compile-time constant nor a number. */
  predicate mayBeUnsafe(DataFlow::Node n) {
    not isConstant(n) and
    not isNumber(n) and
    not indexParameter(n) and
    (
      unexplained(n)
      or
      writtenElsewhere(n)
      or
      // A parameter of a function that may be called from elsewhere: a default value gives it a
      // local predecessor, but callers can still pass anything.
      n instanceof DataFlow::ParameterNode and
      not closedParameter(n, _, _) and
      not elementParameter(n, _)
      or
      mayBeUnsafe(StringConcatenation::getAnOperand(n))
      or
      mayBeUnsafe(derivedFrom(n))
      or
      exists(DataFlow::MethodCallNode join | join = n and isJoin(join) |
        mayBeUnsafe(join.getArgument(0)) or
        mayHoldUnsafeElements(join.getReceiver()) or
        mayNotBeArray(join.getReceiver()) or
        receiverMayBeChanged(join.getReceiver())
      )
      or
      // A variable defined once holds the value of that definition; its local predecessor can be
      // an SSA node for the capture, which says nothing more.
      not exists(singleDefinitionValue(n)) and mayBeUnsafe(n.getAPredecessor())
      or
      mayBeUnsafe(singleDefinitionValue(n))
      or
      exists(Function f, int i | closedParameter(n, f, i) |
        exists(CallExpr c | c = closedCall(f) |
          mayBeUnsafe(c.getArgument(i).flow())
          or
          exists(int j | j <= i and c.getArgument(j) instanceof SpreadElement)
        )
        or
        // An explicit `undefined` argument takes the default too, so a default must be safe.
        mayBeUnsafe(f.getParameter(i).(SimpleParameter).getDefault().flow())
      )
      or
      exists(DataFlow::Node array | elementParameter(n, array) |
        mayHoldUnsafeElements(array) or mayNotBeArray(array) or receiverMayBeChanged(array)
      )
    )
  }

  /** Holds if `n` is a string literal or a template: always a string. */
  private predicate isStringLiteral(DataFlow::Node n) {
    exists(Expr e | e = n.asExpr().getUnderlyingValue() |
      e instanceof StringLiteral or e instanceof TemplateLiteral
    )
  }

  /** Holds if `n` is a string literal, a template, or a `String(...)` call: always a string. */
  predicate isStringKind(DataFlow::Node n) {
    isStringLiteral(n)
    or
    n = DataFlow::globalVarRef("String").getACall()
    or
    isStringLiteral(StringConcatenation::getAnOperand(n))
  }

  /** Holds if `n` may be something other than a string, so its methods may be anyone's. */
  predicate mayNotBeString(DataFlow::Node n) {
    not isStringKind(n) and
    (
      n instanceof DataFlow::ParameterNode
      or
      not exists(n.getAPredecessor()) and not exists(singleDefinitionValue(n))
      or
      writtenElsewhere(n)
      or
      not exists(singleDefinitionValue(n)) and mayNotBeString(n.getAPredecessor())
      or
      mayNotBeString(singleDefinitionValue(n))
    )
  }

  /** The array methods whose result is a new array this module explains. */
  private string arrayMethod() { result = ["map", "filter", "sort", "slice", "reverse", "split"] }

  /** Holds if `n` may be something other than an array, so its methods may be anyone's. */
  predicate mayNotBeArray(DataFlow::Node n) {
    not n instanceof DataFlow::ArrayLiteralNode and
    (
      n instanceof DataFlow::ParameterNode
      or
      not n.(DataFlow::MethodCallNode).getMethodName() = arrayMethod() and
      not exists(n.getAPredecessor()) and
      not exists(singleDefinitionValue(n))
      or
      writtenElsewhere(n)
      or
      exists(DataFlow::MethodCallNode m |
        m = n and m.getMethodName() = ["map", "filter", "sort", "slice", "reverse"]
      |
        mayNotBeArray(m.getReceiver())
      )
      or
      exists(DataFlow::MethodCallNode m | m = n and m.getMethodName() = "split" |
        mayNotBeString(m.getReceiver())
      )
      or
      not exists(singleDefinitionValue(n)) and mayNotBeArray(n.getAPredecessor())
      or
      mayNotBeArray(singleDefinitionValue(n))
    )
  }

  /**
   * A use of the array `source`: a node it flows to locally, or a read of the variable it is the
   * only definition of, also from a nested function.
   */
  private DataFlow::Node arrayUse(DataFlow::SourceNode source) {
    result = source.getALocalUse()
    or
    exists(LocalVariable v, VariableDeclarator d, VarAccess a |
      d.getBindingPattern().(VarDecl).getVariable() = v and
      d.getInit().flow() = source and
      count(v.getADefinition()) = 1 and
      a.getVariable() = v and
      result = a.flow()
    )
  }

  /** The non-mutating array methods an array may be the receiver of. */
  private string readOnlyArrayMethod() {
    result =
      [
        "map", "filter", "forEach", "join", "sort", "slice", "some", "every", "indexOf",
        "includes", "find", "findIndex", "reverse"
      ]
  }

  /**
   * Holds if the array `source` may change or escape after it is made: a property write on it, a
   * method other than a read-only one, a callback that gets the array itself, or a use as an
   * argument other than the array of an iteration this module understands, as a stored value or
   * as a return value.
   */
  predicate mayChange(DataFlow::SourceNode source) {
    // CodeQL models the elements of an array literal as writes on it; those are not changes.
    exists(DataFlow::PropWrite w |
      w = source.getAPropertyWrite() or w.getBase() = arrayUse(source)
    |
      not w.getRhs() = source.(DataFlow::ArrayLiteralNode).getAnElement()
    )
    or
    exists(DataFlow::MethodCallNode m | m.getReceiver() = arrayUse(source) |
      not m.getMethodName() = readOnlyArrayMethod()
      or
      // forEach(function (value, index, array) {...}) gets the array itself to change
      m.getMethodName() = [iterationMethod(), "sort"] and
      not narrowCallback(m.getArgument(0))
      or
      exists(DataFlow::FunctionNode callback | callback = m.getAnArgument() |
        callback.getNumParameter() >= 3 or
        callback.getFunction().usesArgumentsObject() or
        callback.getFunction().hasRestParameter()
      )
    )
    or
    exists(DataFlow::InvokeNode c, DataFlow::Node use |
      use = arrayUse(source) and c.getAnArgument() = use
    |
      not elementParameter(_, use)
    )
    or
    exists(DataFlow::PropWrite w | w.getRhs() = arrayUse(source))
    or
    exists(Function f | f.getAReturnedExpr().flow() = arrayUse(source))
  }

  /**
   * Holds if `callback` is a function literal passed straight as the argument, whose parameters
   * are at most two plain ones and which does not use `arguments`: it cannot get the array itself.
   */
  private predicate narrowCallback(DataFlow::Node callback) {
    narrowFunction(callback)
    or
    // a function reached by local flow, or declared once and never reassigned
    forex(DataFlow::SourceNode source | source = callback.getALocalSource() | narrowFunction(source))
    or
    exists(Function f, VarAccess a |
      a = callback.asExpr() and a.getVariable() = boundTo(f) and count(boundTo(f).getADefinition()) = 1
    |
      narrowFunction(f.flow())
    )
    or
    // built-ins the guard protects, which take one value and return a new one
    callback = DataFlow::globalVarRef(["Boolean", "Number", "String"])
  }

  /** Holds if `f` is a function with at most two plain parameters that does not use `arguments`. */
  private predicate narrowFunction(DataFlow::Node f) {
    exists(DataFlow::FunctionNode function | function = f |
      function.getNumParameter() <= 2 and
      not function.getFunction().hasRestParameter() and
      not function.getFunction().usesArgumentsObject() and
      forall(int i | i in [0 .. function.getNumParameter() - 1] | plainParameter(function, i))
    )
  }

  /**
   * Holds if the array `n` reaches may have been given own properties or methods after it was made
   * (`values.map = ...`, `values.forEach = ...`, `values.constructor = ...`), so its methods are not
   * the built-in ones.
   */
  predicate receiverMayBeChanged(DataFlow::Node n) {
    exists(DataFlow::SourceNode source |
      source.flowsTo(n)
      or
      source = singleDefinitionValue(n)
      or
      source.flowsTo(singleDefinitionValue(n))
    |
      mayChange(source)
    )
  }

  /** Holds if `callback` returns its values directly: not async, not a generator. */
  private predicate returnsDirectly(DataFlow::FunctionNode callback) {
    not callback.getFunction().isAsync() and not callback.getFunction().isGenerator()
  }

  /** Holds if `m` is a `split` whose separator cannot run code: none, a string or a regex literal. */
  private predicate plainSplit(DataFlow::MethodCallNode m) {
    m.getMethodName() = "split" and
    (
      m.getNumArgument() = 0
      or
      exists(Expr e | e = m.getArgument(0).asExpr().getUnderlyingValue() |
        e instanceof StringLiteral or e instanceof RegExpLiteral
      )
    )
  }

  /** Holds if the array `array` may hold an element that is neither a constant nor a number. */
  predicate mayHoldUnsafeElements(DataFlow::Node array) {
    array instanceof DataFlow::ParameterNode
    or
    // an array this module cannot explain
    not array instanceof DataFlow::ArrayLiteralNode and
    not array.(DataFlow::MethodCallNode).getMethodName() = arrayMethod() and
    not exists(array.getAPredecessor()) and
    not exists(singleDefinitionValue(array))
    or
    writtenElsewhere(array)
    or
    exists(DataFlow::ArrayLiteralNode literal | literal = array |
      mayBeUnsafe(literal.getAnElement()) or
      literal.getAnElement().asExpr() instanceof SpreadElement or
      mayChange(literal)
    )
    or
    exists(DataFlow::MethodCallNode m | m = array and m.getMethodName() = "map" |
      not m.getArgument(0) instanceof DataFlow::FunctionNode or
      not returnsDirectly(m.getArgument(0)) or
      mayBeUnsafe(m.getArgument(0).(DataFlow::FunctionNode).getAReturn()) or
      mayNotBeArray(m.getReceiver()) or
      receiverMayBeChanged(m.getReceiver()) or
      mayChange(m)
    )
    or
    exists(DataFlow::MethodCallNode m |
      m = array and m.getMethodName() = ["filter", "sort", "slice", "reverse"]
    |
      mayHoldUnsafeElements(m.getReceiver()) or
      mayNotBeArray(m.getReceiver()) or
      receiverMayBeChanged(m.getReceiver()) or
      mayChange(m)
    )
    or
    exists(DataFlow::MethodCallNode m | m = array and m.getMethodName() = "split" |
      mayBeUnsafe(m.getReceiver()) or
      mayNotBeString(m.getReceiver()) or
      not plainSplit(m) or
      mayChange(m)
    )
    or
    not exists(singleDefinitionValue(array)) and mayHoldUnsafeElements(array.getAPredecessor())
    or
    mayHoldUnsafeElements(singleDefinitionValue(array))
  }

  /** Holds if the command line of `call` is proven to be built from constants and numbers only. */
  predicate isProven(ShellStringCall call) {
    not builtinsMayBeReplaced() and
    not dynamicScopes(call.getFile()) and
    exists(DataFlow::Node command | command = call.getCommand() | not mayBeUnsafe(command))
  }
}
