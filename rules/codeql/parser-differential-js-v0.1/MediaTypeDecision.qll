/**
 * Decisions that two steps of one package take on the same request `Content-Type` value.
 *
 * A *gate* is a validation or security step that only applies to the media types it recognises: it
 * either skips reading and validating when it does not recognise the value (a `break` or bare return
 * before the body is read and handed to a validation callback), or it rejects the request only when it
 * recognises the value (a throw or a returned response). A *reader* reads the request body when it
 * recognises the value. A gate and a reader that name the same media type interpret the same input; if
 * the gate does not recognise a value that the reader accepts, the check is skipped while the body is
 * still read (CWE-1471, parser differential).
 *
 * Each decision is described as a small expression (`describe`) that the cross-check of the scan worker
 * evaluates on probe values. Anything this library cannot describe is written `(unknown)`, which the
 * cross-check treats as undetermined.
 */

import javascript

/** Holds if `n` is on the response side: a value read from `res`, `response` or a `Response`. */
private predicate isResponseSide(DataFlow::Node n) {
  exists(DataFlow::Node src | src = n.getALocalSource() |
    src.(DataFlow::PropRead).getPropertyName() = ["res", "response"]
    or
    exists(DataFlow::PropRead read | read = src |
      read.getPropertyName() = "headers" and isResponseSide(read.getBase())
    )
    or
    src.asExpr().(VarAccess).getName().regexpMatch("(?i)res|resp|response")
    or
    src.(DataFlow::ParameterNode).getName().regexpMatch("(?i)res|resp|response")
    or
    src.(DataFlow::NewNode).getCalleeName() = "Response"
  )
}

/** Holds if `n` refers to a headers object: `<x>.headers` or a variable named `headers`. */
private predicate isHeaders(DataFlow::Node n) {
  exists(DataFlow::Node src | src = n.getALocalSource() |
    src.(DataFlow::PropRead).getPropertyName() = "headers"
    or
    src.asExpr().(VarAccess).getName() = "headers"
    or
    src.(DataFlow::ParameterNode).getName() = "headers"
  )
  or
  n.asExpr().(VarAccess).getName() = "headers"
}

/** A read of the request's `Content-Type` value. */
class ContentTypeRead extends DataFlow::SourceNode {
  ContentTypeRead() {
    exists(DataFlow::MethodCallNode call, string name |
      this = call and
      call.getNumArgument() = 1 and
      call.getArgument(0).mayHaveStringValue(name) and
      name.toLowerCase() = "content-type" and
      not isResponseSide(call.getReceiver())
    |
      call.getMethodName() = "header"
      or
      call.getMethodName() = "get" and isHeaders(call.getReceiver())
    )
    or
    exists(DataFlow::PropRead read |
      this = read and
      read.getPropertyName().toLowerCase() = "content-type" and
      isHeaders(read.getBase()) and
      not isResponseSide(read.getBase())
    )
  }
}

/** Escapes `s` as a double-quoted string literal of the description language. */
bindingset[s]
private string quote(string s) { result = "\"" + s.replaceAll("\\", "\\\\").replaceAll("\"", "\\\"") + "\"" }

/** The one expression assigned to the variable that `va` reads, if there is exactly one. */
private Expr singleAssigned(VarAccess va) {
  strictcount(va.getVariable().getAnAssignedExpr()) = 1 and
  result = va.getVariable().getAnAssignedExpr()
}

/** Strips parentheses and TypeScript type assertions. */
private Expr strip(Expr e) {
  if e instanceof ParExpr
  then result = strip(e.(ParExpr).getExpression())
  else
    if e instanceof TypeAssertion
    then result = strip(e.(TypeAssertion).getExpression())
    else
      if e instanceof AsTypeAssertion
      then result = strip(e.(AsTypeAssertion).getExpression())
      else
        if e instanceof NonNullAssertion
        then result = strip(e.(NonNullAssertion).getExpression())
        else
          if e instanceof SatisfiesExpr
          then result = strip(e.(SatisfiesExpr).getExpression())
          else result = e
}

/** Holds if `e` evaluates to the request's `Content-Type` value read at `read`. */
predicate isContentTypeValue(Expr e, ContentTypeRead read) {
  read.flowsTo(strip(e).flow())
  or
  isContentTypeValue(singleAssigned(strip(e)), read)
}

/**
 * The description of a string value derived from the `Content-Type` value, read at `read`:
 * `(ct)`, `(default "s" v)`, `(split "sep" v)`, `(split-re "src" "flags" v)`, `(index n v)`,
 * `(trim v)`, `(trim-start v)`, `(trim-end v)`, `(lower v)`, `(upper v)`, `(slice a b v)`.
 */
string valueOf(Expr e, ContentTypeRead read) {
  exists(Expr s | s = strip(e) |
    read.flowsTo(s.flow()) and result = "(ct)"
    or
    not read.flowsTo(s.flow()) and
    (
      result = valueOf(singleAssigned(s), read)
      or
      exists(LogicalOrExpr orE | orE = s and orE.getRightOperand() instanceof StringLiteral |
        result =
          "(default " + quote(orE.getRightOperand().(StringLiteral).getValue()) + " " +
            valueOf(orE.getLeftOperand(), read) + ")"
      )
      or
      exists(MethodCallExpr m, string v | m = s and v = valueOf(m.getReceiver(), read) |
        m.getMethodName() = "split" and
        m.getArgument(0) instanceof StringLiteral and
        result = "(split " + quote(m.getArgument(0).(StringLiteral).getValue()) + " " + v + ")"
        or
        m.getMethodName() = "split" and
        exists(RegExpLiteral re | re = m.getArgument(0) |
          result =
            "(split-re " + quote(re.getRoot().getRawValue()) + " " + quote(re.getFlags()) + " " + v +
              ")"
        )
        or
        m.getMethodName() = "trim" and m.getNumArgument() = 0 and result = "(trim " + v + ")"
        or
        m.getMethodName() = "trimStart" and m.getNumArgument() = 0 and result = "(trim-start " + v + ")"
        or
        m.getMethodName() = "trimEnd" and m.getNumArgument() = 0 and result = "(trim-end " + v + ")"
        or
        m.getMethodName() = "toLowerCase" and m.getNumArgument() = 0 and result = "(lower " + v + ")"
        or
        m.getMethodName() = "toUpperCase" and m.getNumArgument() = 0 and result = "(upper " + v + ")"
        or
        m.getMethodName() = ["slice", "substring"] and
        m.getNumArgument() = 2 and
        result =
          "(slice " + m.getArgument(0).getIntValue() + " " + m.getArgument(1).getIntValue() + " " + v +
            ")"
      )
      or
      exists(IndexExpr ix, string v | ix = s and v = valueOf(ix.getBase(), read) |
        result = "(index " + ix.getIndex().getIntValue() + " " + v + ")"
      )
    )
  )
}

/** The regular expression literal that `e` denotes, directly or through a variable assigned once. */
private RegExpLiteral regexpOf(Expr e) {
  result = strip(e)
  or
  result = regexpOf(singleAssigned(strip(e)))
}

/** The description of an atomic test of the `Content-Type` value. */
private string atomOf(Expr e, ContentTypeRead read) {
  exists(MethodCallExpr m, RegExpLiteral re |
    m = e and m.getMethodName() = "test" and re = regexpOf(m.getReceiver())
  |
    result =
      "(test " + quote(re.getRoot().getRawValue()) + " " + quote(re.getFlags()) + " " +
        valueOf(m.getArgument(0), read) + ")"
  )
  or
  exists(MethodCallExpr m, RegExpLiteral re |
    m = e and m.getMethodName() = "match" and re = regexpOf(m.getArgument(0))
  |
    result =
      "(test " + quote(re.getRoot().getRawValue()) + " " + quote(re.getFlags()) + " " +
        valueOf(m.getReceiver(), read) + ")"
  )
  or
  exists(MethodCallExpr m, string name |
    m = e and
    name = m.getMethodName() and
    name = ["startsWith", "endsWith", "includes"] and
    m.getArgument(0) instanceof StringLiteral
  |
    result =
      "(" + name.replaceAll("startsWith", "starts").replaceAll("endsWith", "ends") + " " +
        quote(m.getArgument(0).(StringLiteral).getValue()) + " " + valueOf(m.getReceiver(), read) + ")"
  )
  or
  exists(EqualityTest eq, StringLiteral lit, Expr other |
    eq = e and
    (
      lit = strip(eq.getLeftOperand()) and other = eq.getRightOperand()
      or
      lit = strip(eq.getRightOperand()) and other = eq.getLeftOperand()
    )
  |
    eq.getPolarity() = true and
    result = "(eq " + quote(lit.getValue()) + " " + valueOf(other, read) + ")"
    or
    eq.getPolarity() = false and
    result = "(not (eq " + quote(lit.getValue()) + " " + valueOf(other, read) + "))"
  )
  or
  exists(EqualityTest eq, MethodCallExpr m, int n |
    eq = e and
    m = strip(eq.getLeftOperand()) and
    m.getMethodName() = "indexOf" and
    m.getArgument(0) instanceof StringLiteral and
    n = eq.getRightOperand().getIntValue()
  |
    n = 0 and
    eq.getPolarity() = true and
    result =
      "(starts " + quote(m.getArgument(0).(StringLiteral).getValue()) + " " +
        valueOf(m.getReceiver(), read) + ")"
    or
    n = -1 and
    eq.getPolarity() = false and
    result =
      "(includes " + quote(m.getArgument(0).(StringLiteral).getValue()) + " " +
        valueOf(m.getReceiver(), read) + ")"
  )
  or
  // `contentType` or `!contentType` used as a condition: whether the header is present
  exists(string v | v = valueOf(e, read) | result = "(present " + v + ")")
}

/** Holds if `e` mentions the `Content-Type` value read at `read`. */
predicate mentions(Expr e, ContentTypeRead read) {
  exists(atomOf(e, read))
  or
  mentions(strip(e).(LogicalBinaryExpr).getAnOperand(), read)
  or
  mentions(strip(e).(LogNotExpr).getOperand(), read)
}

/**
 * The description of a condition over the `Content-Type` value read at `read`: atoms combined by
 * `(and a b)`, `(or a b)` and `(not a)`. Any other operand is `(other)`: a test of something else, such
 * as the method or the origin.
 */
string conditionOf(Expr e, ContentTypeRead read) {
  mentions(e, read) and
  exists(Expr s | s = strip(e) |
    result = atomOf(s, read)
    or
    not exists(atomOf(s, read)) and
    (
      exists(LogicalOrExpr orE | orE = s |
        result =
          "(or " + operandOf(orE.getLeftOperand(), read) + " " + operandOf(orE.getRightOperand(), read) + ")"
      )
      or
      exists(LogicalAndExpr andE | andE = s |
        result =
          "(and " + operandOf(andE.getLeftOperand(), read) + " " + operandOf(andE.getRightOperand(), read) + ")"
      )
      or
      exists(LogNotExpr not_ | not_ = s | result = "(not " + operandOf(not_.getOperand(), read) + ")")
      or
      not s instanceof LogicalOrExpr and
      not s instanceof LogicalAndExpr and
      not s instanceof LogNotExpr and
      result = "(unknown)"
    )
  )
}

private string operandOf(Expr e, ContentTypeRead read) {
  result = conditionOf(e, read)
  or
  not mentions(e, read) and result = "(other)"

}

/** Holds if `f` reads the request body, directly or through functions of the database it calls. */
private predicate readsBodyFn(Function f) {
  exists(MethodCallExpr inner | inner.getEnclosingFunction() = f |
    inner.getMethodName() = ["formData", "arrayBuffer", "json", "text", "blob"]
  )
  or
  exists(CallExpr c | c.getEnclosingFunction() = f |
    readsBodyFn(c.flow().(DataFlow::InvokeNode).getACallee())
  )
}

/** A call that reads the request body, directly or through functions of the database. */
private predicate readsBody(CallExpr c) {
  c.(MethodCallExpr).getMethodName() = ["formData", "arrayBuffer", "json", "text", "blob", "parseBody"]
  or
  readsBodyFn(c.flow().(DataFlow::InvokeNode).getACallee())
}

/** Holds if `s` only leaves the current step: a `break`, `continue`, bare return, or `return next()`. */
private predicate skips(Stmt s) {
  s instanceof BreakStmt
  or
  s instanceof ContinueStmt
  or
  s instanceof ReturnStmt and not exists(s.(ReturnStmt).getExpr())
  or
  exists(Expr e | e = s.(ReturnStmt).getExpr() |
    strip(e).(CallExpr).getCalleeName() = "next" or
    strip(e).(AwaitExpr).getOperand().(CallExpr).getCalleeName() = "next"
  )
  or
  skips(s.(BlockStmt).getStmt(0)) and s.(BlockStmt).getNumStmt() = 1
}

/** Holds if `s` rejects the request: it throws, or returns something other than `next()`. */
private predicate rejects(Stmt s) {
  s instanceof ThrowStmt
  or
  exists(s.(ReturnStmt).getExpr()) and not skips(s)
  or
  exists(Stmt inner | inner = s.(BlockStmt).getAStmt() | rejects(inner))
}

/** Holds if a call after `ifs` in its function hands an argument to a parameter of an enclosing function. */
private predicate validatesAfter(IfStmt ifs) {
  exists(CallExpr call, SimpleParameter p, Function f |
    call.getContainer() = ifs.getContainer() and
    call.getLocation().getStartLine() > ifs.getLocation().getEndLine() and
    call.getNumArgument() > 0 and
    call.getCallee().(VarAccess).getVariable() = p.getVariable() and
    p = f.getAParameter() and
    (f = ifs.getContainer() or f = ifs.getContainer().(Function).getEnclosingContainer+())
  )
}

/** Holds if a body read follows `ifs` in its function. */
private predicate readsAfter(IfStmt ifs) {
  exists(CallExpr call |
    call.getContainer() = ifs.getContainer() and
    call.getLocation().getStartLine() > ifs.getLocation().getEndLine() and
    readsBody(call)
  )
}

/** Holds if the then-branch of `ifs` reads the body. */
private predicate readsInThen(IfStmt ifs) {
  exists(CallExpr call | call.getParent+() = ifs.getThen() | readsBody(call))
}

newtype TRole =
  TSkipGate() or
  TRejectGate() or
  TReader()

/** A decision of one step on the `Content-Type` value. */
class MediaTypeDecision extends IfStmt {
  ContentTypeRead read;
  TRole role;

  MediaTypeDecision() {
    mentions(this.getCondition(), read) and
    (
      skips(this.getThen()) and readsAfter(this) and validatesAfter(this) and role = TSkipGate()
      or
      rejects(this.getThen()) and not readsInThen(this) and role = TRejectGate()
      or
      readsInThen(this) and not skips(this.getThen()) and role = TReader()
    )
  }

  ContentTypeRead getRead() { result = read }

  /** `skip-gate`, `reject-gate` or `reader`. */
  string getRole() {
    role = TSkipGate() and result = "skip-gate"
    or
    role = TRejectGate() and result = "reject-gate"
    or
    role = TReader() and result = "reader"
  }

  predicate isGate() { role = TSkipGate() or role = TRejectGate() }

  /** The description of the condition of this `if`. */
  string getCondition_() { result = conditionOf(this.getCondition(), read) }

  /** A media type this decision names, lowercase. */
  string getAMediaType() {
    exists(string text |
      text = this.getCondition_().replaceAll("\\\\/", "/").replaceAll("\\/", "/").toLowerCase() and
      result = text.regexpFind("(application|multipart|text)/[a-z0-9.+-]*[a-z0-9]", _, _)
    )
  }
}

/** Holds if `f` is a test, a spec, a fixture or a benchmark rather than code of the package. */
predicate isTestFile(File f) {
  f.getRelativePath()
      .regexpMatch("(?i)(.*/)?(test|tests|__tests__|spec|specs|fixtures?|benchmarks?|e2e)/.*|.*\\.(test|spec|bench)\\.[cm]?[jt]sx?")
}

/** The folder of the nearest `package.json` above `f`, if any. */
Folder packageRoot(File f) {
  result = f.getParentContainer+() and
  exists(result.getFile("package.json")) and
  not exists(Folder deeper |
    deeper = f.getParentContainer+() and
    deeper.getParentContainer+() = result and
    exists(deeper.getFile("package.json"))
  )
}

/** Holds if `a` and `b` are in the same package: the same nearest `package.json`, or none for both. */
predicate samePackage(File a, File b) {
  packageRoot(a) = packageRoot(b)
  or
  not exists(packageRoot(a)) and not exists(packageRoot(b))
}

/** A gate and a reader of the same package that name the same media type. */
predicate interpretationPair(MediaTypeDecision gate, MediaTypeDecision reader, string media) {
  gate.isGate() and
  reader.getRole() = "reader" and
  gate != reader and
  not isTestFile(gate.getFile()) and
  not isTestFile(reader.getFile()) and
  samePackage(gate.getFile(), reader.getFile()) and
  media = gate.getAMediaType() and
  media = reader.getAMediaType()
}
