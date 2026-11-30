# command-injection-wrapper-py-v0.1

CodeQL pack of item B2 of the CWE-78 Python plan (`docs/plans/cwe78-py-both.md`, section 5): the call sites of
project functions that run one of their parameters as a command. Written for the Python CWE-78 member
`command-injection-py-v0.1` of that plan, so that one CodeQL step runs the two standard queries and this query.

| Query | ID | What it is |
|---|---|---|
| `queries/CommandInjection.ql` | `py/command-line-injection` | Byte copy of `codeql/python-queries` 1.8.11 `Security/CWE-078/CommandInjection.ql` (SHA-256 `aaa9684e…`, the hash `command-injection-v0.9` pins). |
| `queries/UnsafeShellCommandConstruction.ql` | `py/shell-command-constructed-from-input` | Byte copy of `Security/CWE-078/UnsafeShellCommandConstruction.ql` of the same pack (SHA-256 `d3e2a5c4…`, the hash `command-injection-v0.9` pins). |
| `queries/WrapperCallSite.ql` | `st/cwe-78-py/wrapper-call-site` | A call of a project wrapper whose argument for a parameter that reaches a command is non-literal. |

**Wrapper.** A function of the database with a parameter that reaches, by value-preserving local data flow inside
the function (assignments and their SSA uses, `DataFlow::localFlowStep`), the command of a command-execution call
in the same function. Command-execution calls are the `SystemCommandExecution` concept of the library (`subprocess`,
`os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `asyncio`, `pexpect`, ...) plus the first argument (or
`command=`) of `anyio.run_process` and `anyio.open_process`, which the library does not model. For a `*args`
parameter the command is the element read as `args[i]` (integer index), or element 0 when the whole tuple is the
command or is unpacked into the callee as `callee(*args)`. That form is followed only for callees whose command is
their first parameter: `subprocess.Popen`, `run`, `call`, `check_call`, `check_output`, `os.system`,
`asyncio.create_subprocess_shell`, `asyncio.create_subprocess_exec`, `anyio.run_process`, `anyio.open_process`,
`pexpect.run`, `pexpect.spawn`. The starred value must be the first positional argument, and no keyword may name
the command. The library gives no command node for this form.

**Call sites.** Calls that the call graph of global data flow resolves to the wrapper
(`DataFlowDispatch::resolveCall`): in the same file, through imports and aliases in other files, methods through
an instance, `self`, the class (`Class.method(obj, x)`), static and class methods, constructors (`__init__`), and
recursive calls. A wrapper's own self-call is excluded when it forwards the value held for the same parameter
slot, including forwarding the whole tuple as `f(*args)` only when the spread's element index equals
the command slot. Thus `same_spread(prefix, *args)` keeps the same offset and is excluded, while
`shifted_spread("echo fixed", *args)` into a wrapper using `args[1]` remains reported. Passing a different
slot (`f(args[1])` into slot 0), mutual recursion and forwarders remain reported: the query is not transitive.
Arguments are bound as global data flow binds them (`getCallArg`, `parameterMatch`). When no
argument is written out for the parameter, the first `*value` of the call that covers its position supplies it:
an element of a list or tuple display, otherwise the value itself.

**Result.** One result per call expression, located at the call, when its argument for at least one such parameter
is non-literal (see Limits). The message lists, for each such
parameter, `wrapper(parameter) -> callee (file:line of the command-execution call)`. The query is not transitive:
a function that passes its parameter to a wrapper is not a wrapper. In `def forward(*args): exec_cmd(*args)` the
call of `exec_cmd` is reported, a call of `forward` is not.

The pack depends on `codeql/python-all` 7.2.6, the version of the pinned bundle (CodeQL 2.27.1); the lock file
lists the bundle's versions of its dependencies (the same as `ssrf-mcp-py-v0.1`). The wrapper query imports the
internal module `semmle.python.dataflow.new.internal.DataFlowDispatch`: the call graph and argument binding that
the two standard queries compute in the same analysis. It holds for that library version only.

`tests/check.py` runs the synthetic cases of `tests/python` in the worker image (see its docstring) and compares
every result of the wrapper query with the marked `(file, line)` pairs and the names in the message.
`tests/test_check.py` tests that comparison. The cases were written for this pack; they are only extracted, never
run.

**Synthetic cases only.** The query was run on `tests/python` and nothing else. Nothing was measured on the three
cases behind B2 (`run` of OpenHands, `exec_cmd` of modoboa, `Cmd.onetime_shell` of openvpn-cms-flask) or on any
other stored or new data.

**Limits:**

- String building inside the wrapper (`"sudo " + cmd`, an f-string, `shlex.split(cmd)`) is not followed: the
  parameter must reach the command unchanged. A parameter that reaches the command through an attribute
  (`self.cmd`), a closure, a nested function or a second wrapper does not count.
- "Literal" is syntactic: strings (including bytes), numbers (with an optional sign), `None`, `True`, `False`,
  and list or tuple displays whose elements are all literal, recursively, are excluded. Empty displays are
  literal too. A list or tuple containing a non-literal element remains eligible. A name bound to a constant,
  a constant expression and an f-string are reported.
- Arguments supplied through `**mapping` at a call site and commands passed to the callee through `**kwargs` are not
  followed. The receiver (`self`, `cls`) is never a command parameter.
- Calls that the data-flow call graph of the pinned library does not resolve have no result.

Do not edit: a change needs a new directory and profile.
