// Second source for the constant-origin proof: Joern's own reading of each located call.
//
//   joern --script confirm.sc --param cpgFile=<cpg> --param seedsFile=<seeds.json> --param outFile=<out.json>
//
// seeds.json is a list of [path, line, sink] (sink as the application names it, e.g. "os.system").
// A seed is "confirmed" when Joern, on its own graph of the same file, finds that the command is
// built from constants only and that no parameter of the surrounding function reaches it. Anything
// else is "not_confirmed" with a reason, or "not_located". Written apart from the Python prover on
// purpose: it shares no code with it.
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.joern.dataflowengineoss.language.*

val Inert = Set("stdin", "stdout", "stderr", "capture_output", "text", "universal_newlines", "check", "cwd",
  "timeout", "encoding", "errors", "bufsize", "close_fds", "start_new_session", "input")
val CommandNames = Set("args", "command", "cmd")
val ExecSinks = Set("os.execv", "os.execvp", "os.execl", "os.execlp")
val Covered = Set("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "subprocess.run",
  "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen") ++ ExecSinks
val ConstantOperators = Set("<operator>.listLiteral", "<operator>.tupleLiteral", "<operator>.addition",
  "<operator>.modulo", "<operator>.formatString", "<operator>.formattedValue")

def isAssignment(c: Call): Boolean = c.name.startsWith("<operator>.assignment")

def assignmentsTo(m: Method, name: String): List[Call] =
  m.call.filter(isAssignment).filter(_.argument.argumentIndex(1).isIdentifier.nameExact(name).nonEmpty).l

def enclosing(m: Method): List[Method] = {
  // The function itself and every function of the same file whose lines contain it.
  val start = m.lineNumber.getOrElse(-1)
  val end = m.lineNumberEnd.getOrElse(-1)
  m :: cpg.method.filter(o => o.filename == m.filename && o != m && o.name != "<module>")
    .filter(o => o.lineNumber.exists(_ <= start) && o.lineNumberEnd.exists(_ >= end)).l
}

def nested(m: Method): List[Method] = {
  val start = m.lineNumber.getOrElse(-1)
  val end = m.lineNumberEnd.getOrElse(-1)
  cpg.method.filter(o => o.filename == m.filename && o != m && o.name != "<module>")
    .filter(o => o.lineNumber.exists(_ >= start) && o.lineNumberEnd.exists(_ <= end)).l
}

def constant(e: Expression, m: Method, direct: Boolean, depth: Int): Option[String] = {
  // None when `e` is a constant expression, else the reason.
  if (depth > 6) return Some("too_deep")
  e match {
    case _: Literal => None
    case c: Call if c.name == "<operator>.conditional" =>
      c.argument.filter(_.argumentIndex >= 2).flatMap(a => constant(a, m, false, depth + 1)).headOption
    case c: Call if ConstantOperators.contains(c.name) =>
      if (c.name == "<operator>.listLiteral" || c.name == "<operator>.tupleLiteral") {
        if (c.argument.isCall.name("<operator>.starredUnpack").nonEmpty) return Some("starred_element")
      }
      c.argument.flatMap(a => constant(a, m, false, depth + 1)).headOption
    case c: Call if c.name == "<operator>.fieldAccess" =>
      if (c.code == "sys.executable" && enclosing(m).forall(_.parameter.nameExact("sys").isEmpty)) None
      else Some("attribute")
    case c: Call if (c.name == "format" || c.name == "join") && c.argument.argumentIndex(0).isLiteral.nonEmpty =>
      if (c.argument.exists(_.argumentName.isDefined)) Some("call")
      else c.argument.filter(_.argumentIndex >= 1).flatMap(a => constant(a, m, false, depth + 1)).headOption
    case c: Call if c.name == "split" && c.argument.argumentIndex(0).isIdentifier.nameExact("shlex").nonEmpty =>
      if (c.argument.exists(_.argumentName.isDefined)) Some("call")
      else c.argument.filter(_.argumentIndex >= 1).flatMap(a => constant(a, m, false, depth + 1)).headOption
    case _: Call => Some("call")
    case i: Identifier => constantName(i, m, direct, depth)
    case _ => Some("unsupported_expression")
  }
}

def constantName(i: Identifier, m: Method, direct: Boolean, depth: Int): Option[String] = {
  val name = i.name
  if (enclosing(m).exists(_.parameter.nameExact(name).nonEmpty)) return Some("parameter")
  if (nested(m).exists(o => assignmentsTo(o, name).nonEmpty)) return Some("name_assigned_in_a_nested_function")
  val local = enclosing(m).flatMap(o => assignmentsTo(o, name))
  val module = cpg.method.nameExact("<module>").filter(_.filename == m.filename).l
  val (scope, found) =
    if (local.nonEmpty || m.name == "<module>") (enclosing(m), local)
    else {
      // No binding around the call: the module's, and then no other function may assign the name.
      val elsewhere = cpg.method.filter(o => o.filename == m.filename && o.name != "<module>")
        .exists(o => assignmentsTo(o, name).nonEmpty)
      if (elsewhere) return Some("name_assigned_in_another_function")
      (module, module.flatMap(o => assignmentsTo(o, name)))
    }
  if (found.size != 1 || found.head.name != "<operator>.assignment") return Some("name_not_bound_exactly_once")
  val source = found.head.argument.argumentIndex(2).headOption
  if (source.isEmpty) return Some("name_not_bound_exactly_once")
  val reason = constant(source.get, found.head.method, false, depth + 1)
  if (reason.isDefined) return reason
  val isList = source.get match {
    case c: Call => c.name == "<operator>.listLiteral"
    case _ => false
  }
  if (isList) {
    // A list can change through any other read; it counts only when the command is its one read.
    val reads = cpg.method.filter(_.filename == m.filename).ast.isIdentifier.nameExact(name).size
    if (reads != 2 || !direct) return Some("list_read_elsewhere")
  }
  None
}

def check(c: Call, sink: String): Option[String] = {
  if (!Covered.contains(sink)) return Some("call_not_covered")
  val named = c.argument.filter(_.argumentName.isDefined).l
  val positional = c.argument.filter(a => a.argumentName.isEmpty && a.argumentIndex >= 1).l
  if (positional.isCall.name("<operator>.starredUnpack").nonEmpty) return Some("command_argument_not_unique")
  val commands: List[Expression] =
    if (ExecSinks.contains(sink)) {
      if (named.nonEmpty || positional.isEmpty) return Some("command_argument_not_unique")
      positional
    } else {
      for (a <- named) {
        val key = a.argumentName.get
        if (key == "shell") {
          val literal = a match {
            case l: Literal => l.code == "True" || l.code == "False"
            case i: Identifier => i.name == "True" || i.name == "False"
            case _ => false
          }
          if (!literal) return Some("shell_not_a_literal")
        } else if (!Inert.contains(key) && !CommandNames.contains(key)) return Some("keyword_can_change_the_command")
      }
      val byName = named.filter(a => CommandNames.contains(a.argumentName.get))
      if (positional.size > 1) return Some("extra_positional_argument")
      if (positional.size + byName.size != 1) return Some("command_argument_not_unique")
      positional ++ byName
    }
  val method = c.method
  for (command <- commands) {
    val direct = command.isInstanceOf[Identifier]
    val reason = constant(command, method, direct, 0)
    if (reason.isDefined) return reason
  }
  // Joern's data-flow engine, on its own: no parameter of the surrounding functions reaches the command.
  val parameters = enclosing(method).flatMap(_.parameter.l)
  if (parameters.nonEmpty && commands.exists(command => command.reachableBy(parameters).nonEmpty))
    return Some("parameter_reaches_the_command")
  None
}

@main def exec(cpgFile: String, seedsFile: String, outFile: String) = {
  importCpg(cpgFile)
  val seeds = ujson.read(java.nio.file.Files.readString(java.nio.file.Paths.get(seedsFile))).arr
  val rows = seeds.map { seed =>
    val path = seed(0).str
    val line = seed(1).num.toInt
    val sink = seed(2).str
    val callee = sink.split('.').last
    val calls = cpg.call.nameExact(callee).filter(_.lineNumber.contains(line))
      .filter(c => c.file.name.headOption.exists(n => n == path || n.endsWith("/" + path))).l
    val (status, reason) =
      if (calls.size != 1) ("not_located", s"${calls.size}_calls_on_the_line")
      else check(calls.head, sink) match {
        case None => ("confirmed", "")
        case Some(why) => ("not_confirmed", why)
      }
    ujson.Obj("path" -> path, "line" -> line, "sink" -> sink, "status" -> status, "reason" -> reason)
  }
  java.nio.file.Files.writeString(java.nio.file.Paths.get(outFile), ujson.write(ujson.Arr.from(rows), indent = 1))
  println(s"seeds ${rows.size} confirmed ${rows.count(_("status").str == "confirmed")}")
}
