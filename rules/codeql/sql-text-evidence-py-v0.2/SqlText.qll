/**
 * Development-only structural SQL text evidence, measured nowhere.
 * Unknown syntax is a defect. Unproven dependencies propagate positively;
 * evidence negates that relation only at the outer boundary.
 */

import python
import semmle.python.dataflow.new.internal.DataFlowDispatch as Dispatch

/** Holds if `c` is `<x>.format(...)` or `<x>.join(...)`. */
predicate textCall(Call c) { c.getFunc().(Attribute).getName() = ["format", "join"] }

/** Holds if `b` is the operation of an augmented assignment (`name += value`), which builds nothing itself. */
private predicate augmented(BinaryExpr b) { exists(AugAssign a | a.getOperation() = b) }

/** Holds if `e` is a collection display or comprehension. */
private predicate collection(Expr e) {
  e instanceof Tuple or
  e instanceof List or
  e instanceof Set or
  e instanceof Dict or
  e instanceof ListComp or
  e instanceof GeneratorExp or
  e instanceof SetComp
}

/** Holds if the collection `c` feeds a text: the right operand of `%`, an operand of `*`, or an argument of a text call. */
private predicate collectionOfText(Expr c) {
  collection(c) and
  (
    exists(BinaryExpr b | not augmented(b) |
      b.getOp() instanceof Mod and b.getRight() = c
      or
      b.getOp() instanceof Mult and c = [b.getLeft(), b.getRight()]
    )
    or
    exists(Call call | textCall(call) and c = call.getAPositionalArg())
  )
}

/** Holds if `parent` builds a longer text from `child`. */
predicate builds(Expr child, Expr parent) {
  exists(BinaryExpr b | b = parent and not augmented(b) |
    (b.getOp() instanceof Add or b.getOp() instanceof Mod or b.getOp() instanceof Mult) and
    child = [b.getLeft(), b.getRight()]
  )
  or
  child = parent.(Fstring).getAValue()
  or
  child = parent.(FormattedValue).getValue()
  or
  child = parent.(FormattedValue).getFormatSpec()
  or
  child = [parent.(IfExp).getBody(), parent.(IfExp).getOrelse()]
  or
  exists(Call c | c = parent and textCall(c) |
    child = c.getFunc().(Attribute).getObject()
    or
    child = c.getAPositionalArg()
    or
    c.getFunc().(Attribute).getName() = "format" and child = c.getANamedArg().(Keyword).getValue()
  )
  or
  collectionOfText(parent) and
  (
    child = parent.(Tuple).getAnElt() or
    child = parent.(List).getAnElt() or
    child = parent.(Set).getAnElt() or
    child = parent.(Dict).getAValue() or
    child = parent.(Dict).getAKey() or
    child = parent.(ListComp).getElt() or
    child = parent.(GeneratorExp).getElt() or
    child = parent.(SetComp).getElt()
  )
}

/** A string literal that reads like SQL. */
class SqlString extends StringLiteral {
  SqlString() { this.getText().regexpMatch("(?is).*\\b(select|insert|update|delete)\\b.*") }
}

/** The whole text-building expression around a string that reads like SQL. */
class SqlText extends Expr {
  SqlText() { exists(SqlString s | builds*(s, this)) and not builds(this, _) }
}

// --- the values put into the text -------------------------------------------------------------------
private string conversionAt(StringLiteral s, int i) {
  result =
    s.getText()
        .regexpFind("%%|%(\\([^)]*\\))?[#0\\- +]*(\\*|[0-9]+)?(\\.(\\*|[0-9]+))?[hlL]?[a-zA-Z]", i, _)
}

/** The `k`-th conversion of the `%` template `s` that takes a value (`%%` takes none). */
private string slot(StringLiteral s, int k) {
  exists(int i |
    result = conversionAt(s, i) and
    result != "%%" and
    k = count(int j | j < i and conversionAt(s, j) != "%%")
  )
}

/** Holds if the `k`-th value of template `s` is formatted as a number. `%c` is not: it takes a character. */
private predicate numericSlot(StringLiteral s, int k) {
  slot(s, k).regexpMatch("%[#0\\- +]*[0-9]*(\\.[0-9]+)?[hlL]?[diouxXeEfFgG]")
}

/** Holds if no conversion of `s` names a mapping key or takes its width from a value. */
private predicate plainSlots(StringLiteral s) { not slot(s, _).regexpMatch(".*[(*].*") }

/** The `k`-th value on the right of `%`. */
private Expr percentItem(BinaryExpr b, int k) {
  b.getOp() instanceof Mod and
  (
    result = b.getRight().(Tuple).getElt(k)
    or
    not b.getRight() instanceof Tuple and k = 0 and result = b.getRight()
  )
}

/** Holds if the `k`-th value on the right of `%` can only enter the text as a number. */
private predicate numericItem(BinaryExpr b, int k) {
  exists(StringLiteral s |
    s = b.getLeft() and
    plainSlots(s) and
    count(int i | exists(slot(s, i))) = count(int i | exists(percentItem(b, i))) and
    numericSlot(s, k)
  )
}

/** Holds if `f` names a builtin: the name has no definition at all. */
private predicate builtin(Name f, string id) {
  f.getId() = id and not exists(Name d | d.defines(f.getVariable()))
}

/** Holds if `c` is `int(...)`, `float(...)` or `len(...)`. */
private predicate numericCall(Call c) { builtin(c.getFunc(), ["int", "float", "len"]) }

/** Holds if `c` is `str(<number>)` or `repr(<number>)`. */
private predicate textOfNumber(Call c) {
  builtin(c.getFunc(), ["str", "repr"]) and
  count(c.getAPositionalArg()) = 1 and
  not exists(c.getANamedArg()) and
  numericCall(c.getPositionalArg(0))
}

/** Holds if `e` is a non-empty list or tuple of literals. */
private predicate literalSequence(Expr e) {
  exists(e.(List).getAnElt()) and
  forall(Expr elt | elt = e.(List).getAnElt() | elt instanceof ImmutableLiteral)
  or
  exists(e.(Tuple).getAnElt()) and
  forall(Expr elt | elt = e.(Tuple).getAnElt() | elt instanceof ImmutableLiteral)
}

/** Holds if `b` repeats a literal: `"?" * n`, `["%s"] * n`. */
private predicate repeatsLiteral(BinaryExpr b) {
  b.getOp() instanceof Mult and
  exists(Expr side | side = [b.getLeft(), b.getRight()] |
    side instanceof StringLiteral or literalSequence(side)
  )
}

/** The value of the one definition of the variable `use` reads, when that is a plain assignment. */
Expr singleValue(Name use) {
  exists(Variable v, Name def |
    use.uses(v) and
    not v.getScope() instanceof Class and
    count(Name d | d.defines(v)) = 1 and
    not exists(Name d | d.deletes(v)) and
    def.defines(v)
  |
    exists(AssignStmt a |
      a.getATarget() = def and count(a.getATarget()) = 1 and result = a.getValue()
    )
    or
    exists(AnnAssign a | a.getTarget() = def and result = a.getValue())
  )
}

/** Plain assignment values, including all branches; other definition kinds have no value here. */
private Expr assignedValue(Name def) {
  exists(AssignStmt a |
    a.getATarget() = def and count(a.getATarget()) = 1 and result = a.getValue()
  )
  or
  exists(AnnAssign a | a.getTarget() = def and result = a.getValue())
  or
  exists(For loop |
    loop.getTarget() = def and literalSequence(loop.getIter()) and
    (result = loop.getIter().(List).getAnElt() or result = loop.getIter().(Tuple).getAnElt())
  )
}

/** A flat tuple target bound from a call (nested/starred unpacking stays unproven). */
private predicate unpackedCall(Name def, Call c, int size) {
  exists(AssignStmt a, Tuple target |
    a.getATarget() = target and count(a.getATarget()) = 1 and
    def = target.getAnElt() and c = a.getValue() and
    size = count(target.getAnElt()) and
    forall(Expr elt | elt = target.getAnElt() | elt instanceof Name)
  )
}

private predicate variableMentions(Variable v, Variable w) {
  exists(Name def, Name inner |
    def.defines(v) and inner = assignedValue(def).getASubExpression*() and inner.uses(w)
  )
}

/** A write through a name, including method mutation and item/attribute stores. */
private predicate mutated(Variable v) {
  exists(Name use, Call c |
    use.uses(v) and use = c.getFunc().(Attribute).getObject() and
    // Unknown receiver methods can mutate; only the established text operations are exempt.
    not textCall(c)
  )
  or
  exists(Name use, AssignStmt a |
    use.uses(v) and use = a.getATarget().getASubExpression*()
  )
  or
  exists(Name use, AnnAssign a |
    use.uses(v) and use = a.getTarget().getASubExpression*()
  )
  or
  exists(Name use, AugAssign a |
    use.getVariable() = v and use = a.getTarget().getASubExpression*()
  )
}

/** Source function targets resolved by the pinned Python library's data-flow dispatch. */
private Function callee(Call c) { Dispatch::resolveCall(c.getAFlowNode(), result, _) }

/** Only plain functions, or self/cls methods with no competing class definition. */
private predicate allowedCallForm(Call c) {
  forall(Dispatch::CallType callType |
    Dispatch::resolveCall(c.getAFlowNode(), _, callType)
  |
    callType = Dispatch::CallTypePlainFunction() and c.getFunc() instanceof Name
    or
    (
      callType instanceof Dispatch::CallTypeNormalMethod or
      callType instanceof Dispatch::CallTypeClassMethod or
      callType instanceof Dispatch::CallTypeStaticMethod
    ) and
    exists(Attribute attr, Name receiver, Function enclosing |
      attr = c.getFunc() and receiver = attr.getObject() and
      receiver.getId() = ["self", "cls"] and enclosing = c.getScope() and
      receiver.getVariable() = enclosing.getArg(0).getVariable() and
      forall(Function f | f = callee(c) |
        f.getScope() instanceof Class and
        not exists(Function other |
          other.getScope() instanceof Class and other.getName() = attr.getName() and
          other.getScope() != f.getScope()
        )
      )
    )
  )
}

/** A numeric conversion may consume a parameter, just as in v0.1. */
private predicate numericParameterUse(Name use) {
  exists(Call c | numericCall(c) |
    use = c.getAPositionalArg().getASubExpression*() or
    use = c.getANamedArg().(Keyword).getValue().getASubExpression*()
  )
  or
  exists(BinaryExpr b, int k |
    numericItem(b, k) and use = percentItem(b, k).getASubExpression*()
  )
}

/** A source function must have explicit valued returns and no nonnumeric parameter reads. */
private predicate calleeDefect(Call c, int depth) {
  depth = [0 .. 2] and
  (
  depth >= 2
  or
  not allowedCallForm(c)
  or
  not exists(callee(c))
  or
  exists(Function f | f = callee(c) |
    // A resolved Function must have an extracted source file and an explicit body return.
    // Summary-only/builtin targets do not supply such a source Function.
    not exists(f.getLocation().getFile())
    or
    not exists(Return r | r.getScope() = f)
    or
    exists(Return r | r.getScope() = f | not exists(r.getValue()))
    or
    exists(Name use, int i |
      use.uses(f.getArg(i).getVariable()) and not numericParameterUse(use)
    )
  )
  )
}

/** Structural defects of a variable, independent of the values assigned to it. */
private predicate nameDefect(Name use, int depth) {
  depth = [0 .. 2] and
  (
  exists(Variable v | use.uses(v) |
    v.getScope() instanceof Class
    or
    not exists(Name def | def.defines(v))
    or
    exists(Name def | def.deletes(v))
    or
    mutated(v)
    or
    variableMentions+(v, v)
    or
    // Several definitions are allowed only for locals; retain v0.1 module constants.
    count(Name def | def.defines(v)) > 1 and
    (not v instanceof LocalVariable or not v.getScope() instanceof Function)
    or
    exists(Name def | def.defines(v) |
      not exists(assignedValue(def)) and not unpackedCall(def, _, _)
      or
      exists(Call c, int size | unpackedCall(def, c, size) |
        calleeDefect(c, depth)
        or
        exists(Function f, Return r | f = callee(c) and r.getScope() = f |
          not r.getValue() instanceof Tuple
          or
          count(r.getValue().(Tuple).getAnElt()) != size
          or
          r.getValue().(Tuple).getAnElt() instanceof Starred
        )
      )
    )
  )
  or
  not exists(Variable v | use.uses(v))
  )
}

/** Holds if `e` is a collection `"sep".join` may take: literals, a repeated literal, proven elements. */
private predicate joinable(Expr e) {
  e instanceof List or
  e instanceof Tuple or
  e instanceof Set or
  e instanceof StringLiteral or
  repeatsLiteral(e) or
  e.(ListComp).getElt() instanceof ImmutableLiteral or
  e.(GeneratorExp).getElt() instanceof ImmutableLiteral or
  e.(SetComp).getElt() instanceof ImmutableLiteral
}

/** The collection a `join` call reads: its argument, or the one value of the name it is given. */
private Expr joinedCollection(Call c) {
  c.getFunc().(Attribute).getName() = "join" and
  (
    result = c.getPositionalArg(0) and not result instanceof Name
    or
    exists(Name n | n = c.getPositionalArg(0) |
      result = singleValue(n) and
      // A collection can change through any other read (append, an alias, a callee).
      count(Name u | u.uses(n.getVariable())) = 1
    )
  )
}

/** Holds if `part` must be proven for `e` to be proven. */
private predicate requires(Expr e, int depth, Expr part, int nextDepth) {
  depth = [0 .. 2] and nextDepth = depth and
  (
    part = e.(Fstring).getAValue()
    or
    part = e.(FormattedValue).getValue()
    or
    exists(BinaryExpr b | b = e |
      b.getOp() instanceof Add and part = [b.getLeft(), b.getRight()]
      or
      b.getOp() instanceof Mod and
      (
        part = b.getLeft()
        or
        part = b.getRight().(Dict).getAValue()
        or
        not b.getRight() instanceof Dict and
        exists(int k | part = percentItem(b, k) and not numericItem(b, k))
      )
    )
    or
    part = [e.(IfExp).getBody(), e.(IfExp).getOrelse()]
    or
    exists(Call c | c = e |
      c.getFunc().(Attribute).getName() = "format" and
      (
        part = c.getFunc().(Attribute).getObject() or
        part = c.getAPositionalArg() or
        part = c.getANamedArg().(Keyword).getValue()
      )
      or
      exists(Expr joined | joined = joinedCollection(c) |
        part = joined.(List).getAnElt() or
        part = joined.(Tuple).getAnElt() or
        part = joined.(Set).getAnElt()
      )
    )
    or
    exists(Name use, Name def |
      use = e and use.uses(def.getVariable()) and def.defines(use.getVariable()) and
      part = assignedValue(def)
    )
  )
  or
  depth = [0 .. 1] and nextDepth = depth + 1 and
  (
    exists(Call c, Function f, Return r |
      c = e and not textCall(c) and not numericCall(c) and not textOfNumber(c) and
      f = callee(c) and r.getScope() = f and part = r.getValue()
    )
    or
    exists(Name use, Name def, Call c, int size, Function f, Return r |
      use = e and use.uses(def.getVariable()) and def.defines(use.getVariable()) and
      unpackedCall(def, c, size) and f = callee(c) and r.getScope() = f and
      // All tuple elements must be proven, not merely the selected target's element.
      part = r.getValue().(Tuple).getAnElt()
    )
    or
    exists(Call c, Function f, Call inner |
      (
        c = e and not textCall(c) and not numericCall(c) and not textOfNumber(c)
        or
        exists(Name use, Name def, int size |
          use = e and use.uses(def.getVariable()) and def.defines(use.getVariable()) and
          unpackedCall(def, c, size)
        )
      ) and f = callee(c) and inner.getScope() = f and part = inner
    )
  )
}

/** Holds if `e` has a form these rules never prove, or breaks a rule that needs no other part. */
private predicate defect(Expr e, int depth) {
  depth = [0 .. 2] and
  (
  not (
    e instanceof ImmutableLiteral or
    e instanceof Fstring or
    e instanceof FormattedValue or
    e.(BinaryExpr).getOp() instanceof Add or
    e.(BinaryExpr).getOp() instanceof Mod or
    e.(BinaryExpr).getOp() instanceof Mult or
    e instanceof IfExp or
    textCall(e) or
    numericCall(e) or
    textOfNumber(e) or
    e instanceof Call or
    e instanceof Name
  )
  or
  exists(FormattedValue inner | inner = e.(FormattedValue).getFormatSpec().getAValue())
  or
  e.(BinaryExpr).getOp() instanceof Mult and not repeatsLiteral(e)
  or
  exists(BinaryExpr b | b = e and b.getOp() instanceof Mod |
    exists(DictItem item | item = b.getRight().(Dict).getAnItem() |
      not item.(KeyValuePair).getKey() instanceof ImmutableLiteral
    )
    or
    b.getRight().(Tuple).getAnElt() instanceof Starred
  )
  or
  exists(Call c | c = e and textCall(c) |
    c.getAPositionalArg() instanceof Starred
    or
    c.getANamedArg() instanceof DictUnpacking
    or
    c.getFunc().(Attribute).getName() = "join" and
    (
      not c.getFunc().(Attribute).getObject() instanceof StringLiteral
      or
      count(c.getAPositionalArg()) != 1
      or
      exists(c.getANamedArg())
      or
      not joinable(joinedCollection(c))
    )
  )
  or
  exists(Name n | n = e | nameDefect(n, depth))
  or
  exists(Call c |
    c = e and not textCall(c) and not numericCall(c) and not textOfNumber(c) and
    calleeDefect(c, depth)
  )
  )
}

/** Positive recursive failure at bounded interprocedural depth. Unknown syntax is a base failure. */
private predicate unprovenAt(Expr e, int depth) {
  depth = [0 .. 2] and
  (
    defect(e, depth)
    or
    exists(Expr part, int nextDepth |
      requires(e, depth, part, nextDepth) and unprovenAt(part, nextDepth)
    )
  )
}

predicate unproven(Expr e) { unprovenAt(e, 0) }

// --- where the text goes -----------------------------------------------------------------------------
private predicate argumentOf(Expr e, Call c) {
  e = c.getAPositionalArg() or e = c.getANamedArg().(Keyword).getValue()
}

/** Holds if `c` puts its argument into a container: a mutating method, or a method of a name bound to a collection. */
predicate containerCall(Call c) {
  c.getFunc().(Attribute).getName() =
    [
      "append", "extend", "insert", "add", "appendleft", "extendleft", "update", "setdefault", "put",
      "put_nowait"
    ]
  or
  exists(Expr value | value = singleValue(c.getFunc().(Attribute).getObject()) |
    collection(value)
    or
    builtin(value.(Call).getFunc(), ["list", "dict", "set", "tuple"])
  )
}

/** The value a definition `def` of `v` binds, for the three binding forms a text holder may have. */
private Expr bindingValue(Variable v, Name def) {
  def.defines(v) and
  (
    exists(AssignStmt a |
      a.getATarget() = def and count(a.getATarget()) = 1 and result = a.getValue()
    )
    or
    exists(AnnAssign a | a.getTarget() = def and result = a.getValue())
    or
    exists(AugAssign a |
      a.getTarget() = def and a.getOperation().getOp() instanceof Add and result = a.getValue()
    )
  )
}

/** Holds if the text `t` is bound to the variable `v` by an assignment. */
predicate holder(SqlText t, Variable v) { t = bindingValue(v, _) }

/** Holds if `v` cannot be shown to hold only proven text that is only handed to calls. */
private predicate unprovenHolder(Variable v) {
  not v.getScope() instanceof Function
  or
  not v instanceof LocalVariable
  or
  exists(Name d | d.deletes(v))
  or
  exists(Name def | def.defines(v) |
    not exists(bindingValue(v, def))
    or
    unproven(bindingValue(v, def))
  )
  or
  exists(Name use | use.uses(v) |
    not use.getScope() = v.getScope()
    or
    not exists(AugAssign a | a.getTarget() = use) and
    not exists(Call c | argumentOf(use, c) and not containerCall(c))
  )
}

/** Holds if the text `t` holds no data and goes only where these rules can see. */
predicate provenText(SqlText t) {
  not unproven(t) and
  (
    exists(Call c | argumentOf(t, c) and not containerCall(c))
    or
    exists(Variable v | holder(t, v) and not unprovenHolder(v))
  )
}


// --- execution calls -------------------------------------------------------------------------------
/** All named execution APIs examined, independently of whether their argument reads like SQL. */
class SqlCall extends Call {
  SqlCall() {
    exists(string name |
      name = this.getFunc().(Name).getId() or name = this.getFunc().(Attribute).getName()
    |
      name = [
        "execute", "executemany", "executescript", "raw", "extra", "RawSQL", "text", "read_sql",
        "read_sql_query", "sql", "query", "_query", "_update"
      ]
    ) and exists(sqlArgument(this))
  }
}

/** SQL arguments explicitly present at the call; unpacking is never treated as text. */
Expr sqlArgument(Call c) {
  result = c.getPositionalArg(0)
  or
  exists(Keyword keyword |
    keyword = c.getANamedArg() and keyword.getArg() = ["sql", "query", "statement", "operation"] and
    result = keyword.getValue()
  )
}

/** Unwrap exactly one syntactic text(...) or sqlalchemy.text(...) layer. */
private Expr unwrapped(Expr arg) {
  exists(Call wrapper |
    wrapper = arg and
    (
      wrapper.getFunc().(Name).getId() = "text"
      or
      wrapper.getFunc().(Attribute).getName() = "text" and
      wrapper.getFunc().(Attribute).getObject().(Name).getId() = "sqlalchemy"
    ) and result = sqlArgument(wrapper)
  )
  or
  not exists(Call wrapper |
    wrapper = arg and
    (
      wrapper.getFunc().(Name).getId() = "text"
      or
      wrapper.getFunc().(Attribute).getName() = "text" and
      wrapper.getFunc().(Attribute).getObject().(Name).getId() = "sqlalchemy"
    )
  ) and result = arg
}

/** Execution evidence retains the destination boundary: returned/stored/augmented names fail. */
private predicate callHolderDefect(Name n) {
  exists(Name use | use.uses(n.getVariable()) |
    use.getScope() != n.getVariable().getScope()
    or
    not exists(Call c | argumentOf(use, c) and not containerCall(c))
  )
}

predicate provenSqlCall(SqlCall c) {
  not exists(Expr arg | arg = sqlArgument(c) |
    not exists(unwrapped(arg))
    or
    unproven(unwrapped(arg))
    or
    exists(Name n | n = unwrapped(arg) | callHolderDefect(n))
  )
}
