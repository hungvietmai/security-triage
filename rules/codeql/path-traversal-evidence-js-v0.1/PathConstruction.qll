/**
 * Proof that the path a `js/path-injection` alert names is chosen by the server, for CWE-22 in
 * JavaScript and TypeScript (evidence pack js-0.1 for CWE-22).
 *
 * The proof is the fail-closed construction proof of the CWE-78 pack
 * (rules/codeql/command-injection-evidence-js-v0.1/CommandConstruction.qll), copied and given leaves
 * of its own: `path` functions of explained arguments, places the server's process or operator
 * chooses (`__dirname`, `process.cwd()`, `os.tmpdir()`, `process.env`), random names, and the
 * location multer stored an uploaded file at (`req.file.path`), when every multer configuration in
 * the database is proven to store files under a fixed directory with a one-segment name. Anything
 * the rules do not explain may be unsafe. The proof is about the value of the alerted argument
 * only; it says nothing about what the call does with the file.
 *
 * Library behaviour relied on (multer 1.4.5-lts.2 and 2.0.2, busboy 0.2.14 and 1.6.0 read):
 * multer's disk storage stores a file at `path.join(destination, filename)` and reports that as
 * `file.path`; its default name is 16 random bytes in hex and its default directory `os.tmpdir()`;
 * `multer({ dest })` is disk storage with that directory; without `preservePath` busboy gives
 * `originalname` with no `/` or `\`.
 */

import javascript
import semmle.javascript.security.dataflow.TaintedPathQuery

module PathConstruction {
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
    name = "process" and member = ["pid", "cwd"]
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
        "toLocaleUpperCase", "trim", "trimStart", "trimEnd", "split", "constructor", "slice",
        "substring", "substr", "padStart", "padEnd", "replace", "replaceAll", "concat",
        "normalize"
      ]
    or
    name = "Number" and member = ["toString", "valueOf", "toFixed", "toPrecision", "constructor"]
    or
    name = ["Object", "Boolean"] and member = ["toString", "valueOf", "constructor"]
  }

  /** The modules whose members the rules rely on. */
  private string reliedModule() {
    result =
      [
        "path", "node:path", "os", "node:os", "url", "node:url", "crypto", "node:crypto",
        "process", "node:process", "multer", "uuid", "nanoid"
      ]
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
      or
      // any member of a module the rules rely on, `path.posix` and `path.win32` included
      object = API::moduleImport(name).getAValueReachableFromSource() and
      name = reliedModule() and
      what = "module " + name
      or
      object = API::moduleImport(name).getMember(_).getAValueReachableFromSource() and
      name = ["path", "node:path", "multer"] and
      what = "module " + name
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

  /** Holds if some code in the database may replace a built-in or module member the rules rely on. */
  predicate builtinsMayBeReplaced() {
    exists(string why | guardTrip(_, why) and why.matches("database:%"))
  }

  /** Holds if `f` has a direct `eval` or a `with` statement anywhere: its scopes are not static. */
  predicate dynamicScopes(File f) {
    exists(DataFlow::Node n, string why |
      guardTrip(n, why) and why.matches("file:%") and n.getFile() = f
    )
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
      e instanceof RegExpLiteral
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

  /** A `crypto`, `uuid` or `nanoid` value: letters, digits, `-` and `_` only, never a separator. */
  predicate isRandomToken(DataFlow::Node n) {
    n = API::moduleImport(["crypto", "node:crypto"]).getMember("randomUUID").getACall()
    or
    exists(DataFlow::MethodCallNode m | m = n |
      m.getMethodName() = "toString" and
      m.getArgument(0).getStringValue() = ["hex", "base64url"] and
      m.getReceiver().getALocalSource() =
        API::moduleImport(["crypto", "node:crypto"])
            .getMember(["randomBytes", "pseudoRandomBytes"])
            .getACall() and
      m.getReceiver().getALocalSource().(DataFlow::CallNode).getNumArgument() = 1
    )
    or
    n = API::moduleImport("uuid").getMember(["v1", "v4", "v6", "v7"]).getACall()
    or
    n = API::moduleImport("nanoid").getMember("nanoid").getACall()
  }

  /** The `path` module and its `posix` and `win32` forms. */
  private API::Node pathModule() {
    result = API::moduleImport(["path", "node:path"])
    or
    result = API::moduleImport(["path", "node:path"]).getMember(["posix", "win32", "default"])
  }

  /** A call whose result is built from its arguments only: a `path` function or `fileURLToPath`. */
  predicate isPathCall(DataFlow::CallNode c) {
    c =
      pathModule()
          .getMember([
              "join", "resolve", "normalize", "dirname", "basename", "extname", "relative",
              "toNamespacedPath"
            ])
          .getACall()
    or
    c = API::moduleImport(["url", "node:url"]).getMember("fileURLToPath").getACall()
  }

  /** The argument of `path.parse` a part of its result (`name`, `ext`...) is built from. */
  DataFlow::Node parsedFrom(DataFlow::Node n) {
    exists(DataFlow::CallNode parse, DataFlow::PropRead r |
      parse = pathModule().getMember("parse").getACall() and
      r = n and
      r.getBase().getALocalSource() = parse and
      r.getPropertyName() = ["name", "base", "ext", "dir", "root"] and
      not exists(parse.getAPropertyWrite()) and
      result = parse.getArgument(0)
    )
  }

  /** Holds if some code may write `process.env`, so reading it may give a request's data. */
  predicate envMayBeWritten() {
    exists(DataFlow::PropWrite w | inSource(w) |
      w.getBase().getALocalSource() = builtinRef("process").getAPropertyRead("env")
      or
      w.getBase().getALocalSource() = builtinRef("process") and
      (w.getPropertyName() = "env" or not exists(w.getPropertyName()))
    )
    or
    exists(DataFlow::CallNode c |
      inSource(c) and
      c = DataFlow::globalVarRef(["Object", "Reflect"]).getAMemberCall(_) and
      c.getArgument(0).getALocalSource() = builtinRef("process").getAPropertyRead("env")
    )
  }

  /** A place the server's process, its files or its operator choose: no request sets it. */
  predicate isServerLocation(DataFlow::Node n) {
    exists(VarAccess a | a = n.asExpr().getUnderlyingValue() |
      a.getName() = ["__dirname", "__filename"] and
      not exists(a.getVariable().getADeclaration())
    )
    or
    n = DataFlow::globalVarRef("process").getAMemberCall("cwd")
    or
    n = API::moduleImport(["process", "node:process"]).getMember("cwd").getACall()
    or
    n = API::moduleImport(["os", "node:os"]).getMember(["tmpdir", "homedir"]).getACall()
    or
    n = DataFlow::globalVarRef("process").getAPropertyRead("env").getAPropertyRead() and
    not envMayBeWritten()
    or
    n = pathModule().getMember(["sep", "delimiter"]).asSource()
    or
    exists(PropAccess a | a = n.asExpr().getUnderlyingValue() |
      a.getBase() instanceof ImportMetaExpr and a.getPropertyName() = ["url", "dirname", "filename"]
    )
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
      or
      // these pass on characters of the receiver and of their arguments only
      m.getMethodName() =
        [
          "slice", "substring", "substr", "padStart", "padEnd", "replace", "replaceAll", "concat",
          "normalize"
        ] and
      (result = m.getReceiver() or result = m.getAnArgument())
    )
    or
    exists(DataFlow::CallNode c | c = n and c = DataFlow::globalVarRef("String").getACall() |
      result = c.getArgument(0)
    )
  }

  /** Holds if a string method of `n` gets a spread argument or a function (`replace(re, f)`). */
  predicate derivedWithUnknownArgument(DataFlow::MethodCallNode m) {
    exists(derivedFrom(m)) and
    (
      exists(m.getASpreadArgument())
      or
      m.getAnArgument().getALocalSource() instanceof DataFlow::FunctionNode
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
    forex(DataFlow::SourceNode source | source = callback.getALocalSource() |
      narrowFunction(source)
    )
    or
    exists(Function f, VarAccess a |
      a = callback.asExpr() and
      a.getVariable() = boundTo(f) and
      count(boundTo(f).getADefinition()) = 1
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
  predicate returnsDirectly(DataFlow::FunctionNode callback) {
    not callback.getFunction().isAsync() and not callback.getFunction().isGenerator()
  }

  /** Holds if `m` is a `split` whose separator cannot run code: none, a string or a regex literal. */
  predicate plainSplit(DataFlow::MethodCallNode m) {
    m.getMethodName() = "split" and
    (
      m.getNumArgument() = 0
      or
      exists(Expr e | e = m.getArgument(0).asExpr().getUnderlyingValue() |
        e instanceof StringLiteral or e instanceof RegExpLiteral
      )
    )
  }

  /** Holds if `n` is explained by a leaf every instance shares: a constant, a number, a place. */
  predicate isBaseLeaf(DataFlow::Node n) {
    isConstant(n) or
    isNumber(n) or
    isServerLocation(n) or
    isRandomToken(n) or
    indexParameter(n)
  }

  /* ---------------------------------------------------------------------------------------- */
  /* Uploaded files                                                                             */
  /* ---------------------------------------------------------------------------------------- */
  /** Holds if `n` reads `req.file` or `req.files` (`name`): CodeQL's source for uploaded files. */
  predicate uploadObjectRead(DataFlow::Node n, string name) {
    n instanceof Http::RequestInputAccess and
    n.(DataFlow::PropRead).getPropertyName() = name and
    name = ["file", "files"]
  }

  /** Holds if `r` reads one element of a list: `list[0]`, `list[i]`. */
  private predicate isElementRead(DataFlow::PropRead r) {
    not exists(r.getPropertyName())
    or
    r.getPropertyName().regexpMatch("[0-9]+")
  }

  /** Holds if `r` reads a named field: `req.files.avatar`. */
  private predicate isFieldRead(DataFlow::PropRead r) {
    exists(r.getPropertyName()) and not r.getPropertyName().regexpMatch("[0-9]+")
  }

  /** Holds if `n` may hold something other than `req.files` (multer's `fields` object or list). */
  predicate mayNotBeFilesObject(DataFlow::Node n) {
    not uploadObjectRead(n, "files") and
    (
      not exists(n.getAPredecessor()) and not exists(singleDefinitionValue(n))
      or
      writtenElsewhere(n)
      or
      n instanceof DataFlow::ParameterNode
      or
      not exists(singleDefinitionValue(n)) and mayNotBeFilesObject(n.getAPredecessor())
      or
      mayNotBeFilesObject(singleDefinitionValue(n))
    )
  }

  /** Holds if `n` may hold something other than a list of uploaded files. */
  predicate mayNotBeUploadList(DataFlow::Node n) {
    not uploadObjectRead(n, "files") and
    (
      exists(DataFlow::PropRead r | r = n |
        isFieldRead(r) and mayNotBeFilesObject(r.getBase())
        or
        not isFieldRead(r)
      )
      or
      not n instanceof DataFlow::PropRead and
      not exists(n.getAPredecessor()) and
      not exists(singleDefinitionValue(n))
      or
      writtenElsewhere(n)
      or
      n instanceof DataFlow::ParameterNode
      or
      not exists(singleDefinitionValue(n)) and mayNotBeUploadList(n.getAPredecessor())
      or
      mayNotBeUploadList(singleDefinitionValue(n))
    )
  }

  /** Holds if `n` may hold something other than the object multer describes an upload with. */
  predicate mayNotBeUploadFile(DataFlow::Node n) {
    not uploadObjectRead(n, "file") and
    (
      exists(DataFlow::PropRead r | r = n |
        isElementRead(r) and mayNotBeUploadList(r.getBase())
        or
        not isElementRead(r)
      )
      or
      exists(DataFlow::Node array | elementParameter(n, array) | mayNotBeUploadList(array))
      or
      not n instanceof DataFlow::PropRead and
      not elementParameter(n, _) and
      not exists(n.getAPredecessor()) and
      not exists(singleDefinitionValue(n))
      or
      writtenElsewhere(n)
      or
      n instanceof DataFlow::ParameterNode and not elementParameter(n, _)
      or
      not exists(singleDefinitionValue(n)) and mayNotBeUploadFile(n.getAPredecessor())
      or
      mayNotBeUploadFile(singleDefinitionValue(n))
    )
  }

  /** The properties of an upload that multer's disk storage sets from its own configuration. */
  string storedLocationProperty() { result = ["path", "destination", "filename"] }

  /* ---------------------------------------------------------------------------------------- */
  /* The construction proof, with or without upload locations as leaves                         */
  /* ---------------------------------------------------------------------------------------- */
  signature predicate leafSig(DataFlow::Node n);

  /** The construction proof; `extraLeaf` explains further values on its own. */
  module Explain<leafSig/1 extraLeaf> {
    /** Holds if no rule of this module says where the value of `n` comes from. */
    predicate unexplained(DataFlow::Node n) {
      not isBaseLeaf(n) and
      not extraLeaf(n) and
      not exists(StringConcatenation::getAnOperand(n)) and
      not exists(derivedFrom(n)) and
      not isJoin(n) and
      not isPathCall(n) and
      not exists(parsedFrom(n)) and
      not exists(n.getAPredecessor()) and
      not exists(singleDefinitionValue(n)) and
      not closedParameter(n, _, _) and
      not elementParameter(n, _)
    }

    /** Holds if `n` may hold a value that the server does not choose. */
    predicate mayBeUnsafe(DataFlow::Node n) {
      not isBaseLeaf(n) and
      not extraLeaf(n) and
      (
        unexplained(n)
        or
        writtenElsewhere(n)
        or
        // A parameter of a function that may be called from elsewhere: a default value gives it
        // a local predecessor, but callers can still pass anything.
        n instanceof DataFlow::ParameterNode and
        not closedParameter(n, _, _) and
        not elementParameter(n, _)
        or
        mayBeUnsafe(StringConcatenation::getAnOperand(n))
        or
        mayBeUnsafe(derivedFrom(n))
        or
        derivedWithUnknownArgument(n)
        or
        exists(DataFlow::CallNode c | c = n and isPathCall(c) |
          mayBeUnsafe(c.getAnArgument()) or exists(c.getASpreadArgument())
        )
        or
        mayBeUnsafe(parsedFrom(n))
        or
        exists(DataFlow::MethodCallNode join | join = n and isJoin(join) |
          mayBeUnsafe(join.getArgument(0)) or
          mayHoldUnsafeElements(join.getReceiver()) or
          mayNotBeArray(join.getReceiver()) or
          receiverMayBeChanged(join.getReceiver())
        )
        or
        // A variable defined once holds the value of that definition; its local predecessor can
        // be an SSA node for the capture, which says nothing more.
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

    /** Holds if the array `array` may hold an element the server does not choose. */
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
  }

  /** No further leaf: the proof for multer's own configuration. */
  predicate noLeaf(DataFlow::Node n) { none() }

  /** The proof without upload locations, for multer's configuration. */
  module ConfigValue = Explain<noLeaf/1>;

  /* ---------------------------------------------------------------------------------------- */
  /* multer's configuration                                                                     */
  /* ---------------------------------------------------------------------------------------- */
  private API::Node multerModule() {
    result = API::moduleImport("multer")
    or
    result = API::moduleImport("multer").getMember("default")
  }

  /** A call that makes a multer instance: `multer(options)`. */
  class MulterInstanceCall extends DataFlow::InvokeNode {
    MulterInstanceCall() { this = multerModule().getAnInvocation() and inSource(this) }
  }

  /** A `multer.diskStorage(options)` call. */
  class DiskStorageCall extends DataFlow::CallNode {
    DiskStorageCall() {
      this = multerModule().getMember("diskStorage").getACall() and inSource(this)
    }
  }

  /** A `multer.memoryStorage()` call: files are kept in memory and have no path. */
  class MemoryStorageCall extends DataFlow::CallNode {
    MemoryStorageCall() { this = multerModule().getMember("memoryStorage").getACall() }
  }

  /** The object literal `n` is, if it is one this module can read: no spread, no accessor. */
  private ObjectExpr plainObject(DataFlow::Node n) {
    result = n.getALocalSource().asExpr() and
    count(n.getALocalSource()) = 1 and
    not exists(Property p | p = result.getAProperty() |
      p instanceof SpreadProperty or p instanceof PropertyAccessor or not exists(p.getName())
    ) and
    not exists(DataFlow::PropWrite w |
      w = n.getALocalSource().getAPropertyWrite() and
      not w.getRhs().asExpr() = result.getAProperty().getInit()
    )
  }

  /** The value of the property `name` of the object literal `o`. */
  private Expr propertyValue(ObjectExpr o, string name) {
    exists(Property p | p = o.getAProperty() and p.getName() = name | result = p.getInit())
  }

  /** The function a configuration property names, if it is one this module can read. */
  private Function callbackOf(Expr value) {
    result = value.getUnderlyingValue()
    or
    exists(DataFlow::FunctionNode f |
      f = value.flow().getALocalSource() and
      count(value.flow().getALocalSource()) = 1 and
      result = f.getFunction()
    )
  }

  /** The value a multer callback hands to multer: the second argument of each call of `cb`. */
  private DataFlow::Node handedValue(Function f) {
    exists(SimpleParameter cb, VarAccess a, CallExpr c |
      cb = f.getParameter(2) and
      a.getVariable() = cb.getVariable() and
      c.getCallee().getUnderlyingReference() = a and
      result = c.getArgument(1).flow()
    )
  }

  /**
   * Holds if the multer callback `f` (destination or filename) may hand multer something this
   * module cannot follow: `cb` used other than by a direct call, not called at all, called with a
   * spread argument, or `arguments` used.
   */
  private predicate callbackMayEscape(Function f) {
    not f.getParameter(2) instanceof SimpleParameter
    or
    f.usesArgumentsObject()
    or
    exists(SimpleParameter cb | cb = f.getParameter(2) |
      count(cb.getVariable().getADefinition()) != 1
      or
      exists(VarAccess a | a.getVariable() = cb.getVariable() |
        not exists(CallExpr c | c.getCallee().getUnderlyingReference() = a)
      )
      or
      not exists(VarAccess a, CallExpr c |
        a.getVariable() = cb.getVariable() and c.getCallee().getUnderlyingReference() = a
      )
      or
      exists(VarAccess a, CallExpr c |
        a.getVariable() = cb.getVariable() and
        c.getCallee().getUnderlyingReference() = a and
        c.getAnArgument() instanceof SpreadElement
      )
    )
  }

  /** A declaration of multer's version in a package.json of the scanned source. */
  private predicate multerDeclared(string version) {
    exists(PackageJson p, PackageDependencies d |
      exists(p.getFile().getRelativePath()) and
      (d = p.getADependenciesObject(_) or d = p.getPeerDependencies()) and
      d.getADependency("multer", version)
    )
  }

  /**
   * Holds if every package.json that declares multer pins a version whose busboy (1.x) keeps only the
   * part of the client's name after its last `/` or `\`: exactly 1.4.4-lts.N, 1.4.5-lts.N or a
   * release from 2.0.0 on, optionally with `^` or `~` (which then never reach multer 1.4.4 or the
   * 2.0.0 pre-releases, whose busboy 0.2 or 0.3 keeps a `\` after a `/`).
   */
  predicate busboyStripsBothSeparators() {
    exists(string v | multerDeclared(v)) and
    forall(string v | multerDeclared(v) |
      v.regexpMatch("\\s*=?\\s*v?1\\.4\\.4-lts\\.[0-9]+\\s*")
      or
      v.regexpMatch("\\s*[\\^~]?\\s*=?\\s*v?(1\\.4\\.5-lts\\.[0-9]+|([2-9]|[1-9][0-9]+)\\.[0-9]+\\.[0-9]+)\\s*")
    )
  }

  /** The `file` parameter of a filename callback whose `originalname` busboy reduced to a name. */
  private predicate originalNameRead(DataFlow::Node n, Function f) {
    exists(DataFlow::PropRead r, DataFlow::ParameterNode file |
      r = n and
      file = DataFlow::parameterNode(f.getParameter(1)) and
      f.getParameter(1) instanceof SimpleParameter and
      count(f.getParameter(1).(SimpleParameter).getVariable().getADefinition()) = 1 and
      r.getBase().getALocalSource() = file and
      r.getPropertyName() = "originalname" and
      not exists(file.getAPropertyWrite())
    ) and
    busboyStripsBothSeparators()
  }

  /** A `path` function or `path.parse` part that keeps only the last segment of its argument. */
  private DataFlow::Node lastSegmentOf(DataFlow::Node n) {
    exists(DataFlow::CallNode c | c = n |
      c = pathModule().getMember(["basename", "extname"]).getACall() and
      result = c.getArgument(0)
    )
    or
    exists(DataFlow::PropRead r | r = n and r.getPropertyName() = ["name", "base", "ext"] |
      result = parsedFrom(r)
    )
  }

  /** Holds if `n` is a part of a file name that cannot be empty, `.` or `..` and has no separator. */
  predicate isAnchor(DataFlow::Node n) {
    isNumber(n)
    or
    isRandomToken(n)
    or
    exists(string s | s = n.getStringValue() |
      s.regexpMatch(".*[^./\\\\].*") and not s.regexpMatch(".*[/\\\\].*")
    )
    or
    isAnchor(singleDefinitionValue(n))
    or
    isAnchor(derivedFrom(n)) and n.(DataFlow::MethodCallNode).getMethodName() = "toString"
    or
    // a concatenation with an anchored part, also when CodeQL nests `(a + b) + c`
    isAnchor(StringConcatenation::getAnOperand(n))
  }

  /** The string methods whose result keeps no separator its receiver does not have. */
  private string caseMethod() {
    result = ["toLowerCase", "toUpperCase", "trim", "trimStart", "trimEnd", "toString"]
  }

  /**
   * Holds if the part `n` of a file name made in the callback `f` may contain `/` or `\`. The
   * client's `originalname` has none (busboy keeps its last segment), and neither has the result
   * of `path.basename`, `path.extname` or a `path.parse` part, whatever their argument is.
   */
  predicate mayHaveSeparator(DataFlow::Node n, Function f) {
    exists(handedValue(f)) and
    (
      n.getStringValue().regexpMatch(".*[/\\\\].*")
      or
      not exists(n.getStringValue()) and
      not isNumber(n) and
      not isRandomToken(n) and
      not originalNameRead(n, f) and
      not exists(lastSegmentOf(n)) and
      not exists(StringConcatenation::getAnOperand(n)) and
      not n.(DataFlow::MethodCallNode).getMethodName() = caseMethod() and
      not exists(n.getAPredecessor()) and
      not exists(singleDefinitionValue(n))
      or
      writtenElsewhere(n)
      or
      n instanceof DataFlow::ParameterNode
      or
      mayHaveSeparator(StringConcatenation::getAnOperand(n), f)
      or
      exists(DataFlow::MethodCallNode m |
        m = n and m.getMethodName() = caseMethod() and not isRandomToken(m)
      |
        m.getNumArgument() > 0 and m.getMethodName() != "toString"
        or
        mayHaveSeparator(m.getReceiver(), f)
      )
      or
      not exists(singleDefinitionValue(n)) and mayHaveSeparator(n.getAPredecessor(), f)
      or
      mayHaveSeparator(singleDefinitionValue(n), f)
    )
  }

  /**
   * Holds if the file name the callback `f` hands multer may not be one plain segment: it may
   * contain a separator, or nothing in it guarantees a character other than `.`.
   */
  predicate nameMayNotBeSegment(Function f) {
    callbackMayEscape(f)
    or
    exists(DataFlow::Node name | name = handedValue(f) |
      mayHaveSeparator(name, f)
      or
      not isAnchor(name)
    )
  }

  /** Holds if the destination callback `f` may hand multer a directory the server does not choose. */
  predicate destinationMayBeUnsafe(Function f) {
    callbackMayEscape(f)
    or
    ConfigValue::mayBeUnsafe(handedValue(f))
  }

  /** Holds if the disk storage made by `call` may store a file outside a fixed directory. */
  predicate diskStorageMayBeUnsafe(DiskStorageCall call) {
    call.getNumArgument() != 1
    or
    exists(call.getASpreadArgument())
    or
    not exists(plainObject(call.getArgument(0)))
    or
    exists(ObjectExpr o | o = plainObject(call.getArgument(0)) |
      exists(Property p | p = o.getAProperty() | not p.getName() = ["destination", "filename"])
      or
      exists(Expr d | d = propertyValue(o, "destination") |
        exists(Function f | f = callbackOf(d) | destinationMayBeUnsafe(f))
        or
        not exists(callbackOf(d)) and ConfigValue::mayBeUnsafe(d.flow())
      )
      or
      exists(Expr n | n = propertyValue(o, "filename") |
        not exists(callbackOf(n))
        or
        exists(Function f | f = callbackOf(n) | nameMayNotBeSegment(f))
      )
    )
  }

  /** Holds if the multer instance made by `call` may store a file other than a proven storage does. */
  predicate instanceMayBeUnsafe(MulterInstanceCall call) {
    call.getNumArgument() > 1
    or
    exists(call.getASpreadArgument())
    or
    call.getNumArgument() = 1 and not exists(plainObject(call.getArgument(0)))
    or
    exists(ObjectExpr o | o = plainObject(call.getArgument(0)) |
      exists(Property p | p = o.getAProperty() |
        not p.getName() =
          ["dest", "storage", "limits", "fileFilter", "preservePath", "defParamCharset"]
      )
      or
      ConfigValue::mayBeUnsafe(propertyValue(o, "dest").flow())
      or
      exists(Expr s | s = propertyValue(o, "storage") |
        not (
          count(s.flow().getALocalSource()) = 1 and
          (
            s.flow().getALocalSource() instanceof DiskStorageCall or
            s.flow().getALocalSource() instanceof MemoryStorageCall
          )
        )
      )
      or
      exists(Expr p | p = propertyValue(o, "preservePath") |
        not p.getUnderlyingValue().(BooleanLiteral).getBoolValue() = false
      )
    )
  }

  /** Middleware other than multer that may set `req.file` or `req.files`. */
  private string otherUploadModule() {
    result =
      [
        "express-fileupload", "connect-multiparty", "multiparty", "formidable",
        "express-formidable", "connect-busboy", "busboy", "@fastify/multipart",
        "fastify-multipart", "koa-body", "@koa/multer", "koa-multer", "express-busboy",
        "multer-s3", "multer-gridfs-storage", "multer-storage-cloudinary"
      ]
  }

  /**
   * Holds if some code passes multer options the pack does not check: a `preservePath` property
   * other than literal `false` anywhere, or an object with `destination` or `filename` and the
   * other disk-storage key that is not the argument of a `diskStorage` call the pack recognises.
   */
  predicate unrecognisedMulterOptions() {
    exists(Property p | exists(p.getFile().getRelativePath()) |
      p.getName() = "preservePath" and
      not p.getInit().getUnderlyingValue().(BooleanLiteral).getBoolValue() = false
    )
    or
    exists(DataFlow::PropWrite w | inSource(w) |
      w.getPropertyName() = "preservePath" and
      not w.getRhs().asExpr().getUnderlyingValue().(BooleanLiteral).getBoolValue() = false
    )
    or
    exists(ObjectExpr o | exists(o.getFile().getRelativePath()) |
      exists(Property p | p = o.getAProperty() and p.getName() = "filename") and
      exists(Property p | p = o.getAProperty() and p.getName() = ["destination", "storage"]) and
      not o = any(DiskStorageCall d).getArgument(0).getALocalSource().asExpr() and
      not o = any(MulterInstanceCall d).getArgument(0).getALocalSource().asExpr()
    )
  }

  /**
   * Holds if, for the whole database, `req.file.path` is the place a proven multer storage chose:
   * multer is used, every multer instance and disk storage is proven, no other upload middleware is
   * imported, and no code sets `req.file`, `req.files` or the location of an upload.
   */
  predicate multerStorageProven() {
    exists(MulterInstanceCall c) and
    not exists(MulterInstanceCall c | instanceMayBeUnsafe(c)) and
    not exists(DiskStorageCall d | diskStorageMayBeUnsafe(d)) and
    not exists(API::moduleImport(otherUploadModule()).asSource()) and
    not unrecognisedMulterOptions() and
    not exists(DataFlow::PropWrite w |
      inSource(w) and
      w.getPropertyName() = ["file", "files"] and
      w.getBase().getALocalSource() = any(Http::Servers::RequestSource r).ref()
    ) and
    not exists(DataFlow::PropWrite w |
      inSource(w) and
      w.getPropertyName() = storedLocationProperty() and
      not mayNotBeUploadFile(w.getBase())
    )
  }

  /** Holds if `n` reads where multer stored an upload, under a proven storage. */
  predicate storedUploadLocation(DataFlow::Node n) {
    exists(DataFlow::PropRead r | r = n |
      r.getPropertyName() = storedLocationProperty() and
      not mayNotBeUploadFile(r.getBase())
    ) and
    multerStorageProven()
  }

  /** The proof with upload locations as leaves, for the alerted argument. */
  module SinkValue = Explain<storedUploadLocation/1>;

  /** Holds if `sink` is where `js/path-injection` reports a path. */
  predicate isReportedSink(DataFlow::Node sink) { TaintedPathFlow::flowTo(sink) }

  /**
   * The call the reported path `sink` is an argument of, or `sink` itself when it is none: alerts
   * in one call are kept or filtered together.
   */
  DataFlow::Node enclosingCall(DataFlow::Node sink) {
    isReportedSink(sink) and
    (
      result = any(DataFlow::InvokeNode c | c.getAnArgument() = sink)
      or
      not exists(DataFlow::InvokeNode c | c.getAnArgument() = sink) and result = sink
    )
  }

  /**
   * Holds if the path at the reported sink `sink` is proven chosen by the server, and every source
   * CodeQL reports for it is an uploaded file, which the proof explains.
   */
  predicate isProven(DataFlow::Node sink) {
    isReportedSink(sink) and
    not builtinsMayBeReplaced() and
    not dynamicScopes(sink.getFile()) and
    not SinkValue::mayBeUnsafe(sink) and
    forex(DataFlow::Node source | TaintedPathFlow::flow(source, sink) |
      uploadObjectRead(source, _)
    )
  }

  /** The multer configurations a proof relies on, for the evidence message. */
  string configurations() {
    result =
      concat(string place |
        exists(DataFlow::Node c |
          (c instanceof MulterInstanceCall or c instanceof DiskStorageCall) and
          place = c.getFile().getRelativePath() + ":" + c.getStartLine()
        )
      |
        place, ", " order by place
      )
  }
}
