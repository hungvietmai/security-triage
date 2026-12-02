"""What a constant command hands control to: the forms of exec-forms-v1; no I/O.

A proof that a command is constant (rules G2, G8) fixes the text the code runs. Whether that text
also fixes *what runs* depends on the form of the command, decided here from the program's basename
and its arguments only, never from a repository, a file name or a known case:

- **Direct.** The program runs its own code. Named by an absolute path it needs no condition; named
  without a path it is found through the executable search path (assumption
  `program_search_path`). A program named by a relative path is found from the working directory,
  which no stored proof records (gap `target_relative_to_working_directory`).
- **Through the runtime.** `sys.executable` is the interpreter the process runs under
  (`interpreter_path`); `-m module`, `-r lib` and `import` in inline code find code through the
  module search path (`module_search_path`, which for `python -m` includes the working directory);
  a package installed by name (also `npm install -g name`) comes from a configured index or
  registry (`package_source_trusted`); a script
  named by an absolute path is a file whose content is trusted (`executed_file_trusted`).
- **Indirect execution.** The command hands control to a target it names but does not contain,
  and the proof never reads that target:
  * a task, script or hook defined in project configuration found through the working directory:
    package.json scripts (`npm run`, `npm install`, `yarn`, `pnpm`, `bun`, `npx`), Makefile and
    similar targets (`make`, `ninja`, `just`, `rake`, `invoke`, `tox`, `nox`, `cmake`), build
    backends and setup hooks (`python -m build`, `pip install .`, `pip install -r file`), test
    collection (`pytest`, `node --test`, `go test`, `cargo test`), compose files
    (gap `indirect_configured_task`);
  * a script given to an interpreter by a relative path (`python tools/x.py`, `bash run.sh`)
    (gap `target_relative_to_working_directory`);
  * a program read from standard input: an interpreter or shell with no program argument, `-`,
    `sh -s`, and `xargs`, whose arguments come from standard input (gap `program_from_stdin`);
  * inline code that itself starts processes (gap `inline_code_runs_commands`): its commands are
    in the text, but this classifier does not follow them.

Wrappers (`sudo`, `env`, `nohup`, `setsid`, `timeout`, `nice`, ...) are looked through; shell text
(`sh -c`, `os.system`, `shell=True`) is split into simple commands and each is classified the same
way. Shell builtins count as builtins only inside shell text. A form this module cannot read keeps
a gap (`command_not_classified`, `shell_text_not_classified`); nothing unread is called safe.

The working directory, the environment and standard input are not in the proofs of G2 and G8, so
no form is judged by them: a form whose target depends on the working directory or on standard
input is a gap whatever value they had. Git's repository configuration and hooks, and plugins that
linters load from configuration, are execution configuration outside this definition.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Sequence
from typing import Final, Literal, TypedDict

FORMS_VERSION: Final = "exec-forms-v1"
Reading = Literal["posix", "strict"]

# Assumptions: what runs is fixed by the command, under a condition on the runtime.
PROGRAM_SEARCH_PATH: Final = "program_search_path"
INTERPRETER_PATH: Final = "interpreter_path"
MODULE_SEARCH_PATH: Final = "module_search_path"
EXECUTED_FILE: Final = "executed_file_trusted"
PACKAGE_SOURCE: Final = "package_source_trusted"
ENVIRONMENT: Final = "environment_trusted"
SHELL_RUNTIME: Final = "shell_runtime"
# Gaps: what runs is not fixed by the command, or the command could not be read.
INDIRECT_CONFIGURED_TASK: Final = "indirect_configured_task"
TARGET_RELATIVE_TO_WORKING_DIRECTORY: Final = "target_relative_to_working_directory"
PROGRAM_FROM_STDIN: Final = "program_from_stdin"
INLINE_CODE_RUNS_COMMANDS: Final = "inline_code_runs_commands"
SHELL_EXPANSION: Final = "shell_expansion_at_run_time"
SHELL_TEXT_NOT_CLASSIFIED: Final = "shell_text_not_classified"
COMMAND_NOT_CLASSIFIED: Final = "command_not_classified"
# Only with the closed table (`programs=CLOSED_TABLE`): a program none of the tables below
# names. The default reading (exec-forms-v1) takes such a program for a direct program and
# does not read its arguments; the closed table says instead that nothing is known of it.
PROGRAM_NOT_IN_TABLE: Final = "program_not_in_table"
OPEN_TABLE: Final = "open"
CLOSED_TABLE: Final = "closed"
CLOSED_FORMS_VERSION: Final = "exec-forms-closed-v1"
# Only with the closed table: a module an interpreter is told to run by name (`python -m x`).
# The command names the module but does not contain it, and the module search path begins
# with the working directory, so what runs is not fixed by the command.
MODULE_RUN_FROM_SEARCH_PATH: Final = "module_run_from_search_path"
Programs = Literal["open", "closed"]

SYS_EXECUTABLE: Final = "sys.executable"
LITERAL: Final = "literal"
# One element of an argument list: ("literal", text) or ("sys.executable", "sys.executable").
Word = tuple[str, str]


class Item(TypedDict):
    id: str
    applies_to: str


class FormResult(TypedDict):
    forms: list[str]
    assumptions: list[Item]
    gaps: list[Item]


_MAX_DEPTH: Final = 8
_INFO_ONLY: Final = frozenset({"--version", "-version", "-v", "-V", "--help", "-help", "-h", "-?"})

# Interpreters, by basename. Python's version-suffixed names are matched by pattern.
_PYTHON = re.compile(r"^(?:python|pypy)(?:\d+(?:\.\d+)*)?(?:w)?$|^py$")
_SHELLS: Final = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "yash", "fish"})
_NODES: Final = frozenset({"node", "nodejs"})
# Interpreters with one inline-code option, a module option and the options that take a value.
_OTHER_INTERPRETERS: Final[dict[str, tuple[frozenset[str], frozenset[str], frozenset[str]]]] = {
    "ruby": (frozenset({"-e"}), frozenset({"-r"}), frozenset({"-I", "-C", "-E", "-F", "-x"})),
    "perl": (frozenset({"-e", "-E"}), frozenset({"-M", "-m"}), frozenset({"-I", "-x"})),
    "php": (frozenset({"-r"}), frozenset(), frozenset({"-c", "-d", "-z"})),
    "osascript": (frozenset({"-e"}), frozenset(), frozenset({"-l", "-s"})),
    "rscript": (frozenset({"-e"}), frozenset(), frozenset()),
    "lua": (frozenset({"-e"}), frozenset({"-l"}), frozenset()),
    "tclsh": (frozenset(), frozenset(), frozenset()),
}
_PWSH: Final = frozenset({"pwsh", "powershell"})
# Task runners and build tools whose every run (apart from version and help) executes what the
# project's configuration defines.
_TASK_RUNNERS: Final = frozenset(
    {
        "make", "gmake", "bmake", "nmake", "mingw32-make", "ninja", "just", "task", "mage",
        "rake", "invoke", "inv", "fab", "tox", "nox", "pytest", "py.test", "pre-commit",
        "meson", "gradle", "gradlew", "mvn", "mvnw", "ant", "sbt", "bazel", "bazelisk", "buck",
        "buck2", "scons", "waf", "ansible-playbook", "sphinx-build", "docker-compose", "npx",
        "pnpx", "bunx", "yarn", "pnpm", "bun", "behave", "nose2", "cmake",
    }
)  # fmt: skip
# Tools that run project configuration only for some subcommands.
_TASK_SUBCOMMANDS: Final[dict[str, frozenset[str]]] = {
    "npm": frozenset(
        {
            "run", "run-script", "rum", "urn", "test", "tst", "t", "start", "stop", "restart",
            "install", "i", "in", "add", "ci", "clean-install", "ic", "install-clean", "rebuild",
            "rb", "exec", "x", "pack", "publish", "install-test", "it", "install-ci-test", "cit",
            "link", "ln", "update", "up", "upgrade", "explore",
        }
    ),
    "cargo": frozenset({"build", "b", "run", "r", "test", "t", "bench", "check", "c", "clippy"}),
    "go": frozenset({"run", "generate", "test"}),
    "dotnet": frozenset({"run", "build", "test", "publish", "pack", "msbuild"}),
    "docker": frozenset({"build", "buildx", "compose"}),
    "podman": frozenset({"build", "compose"}),
    "deno": frozenset({"task", "test", "bench"}),
    "poetry": frozenset({"run", "install", "build"}),
    "pipenv": frozenset({"run", "install", "sync"}),
    "pdm": frozenset({"run", "install", "build", "sync"}),
    "hatch": frozenset({"run", "build", "test", "shell"}),
    "rye": frozenset({"run", "sync", "build"}),
    "uv": frozenset({"run", "sync", "build"}),
    "conda": frozenset({"run"}),
    "mamba": frozenset({"run"}),
}  # fmt: skip
# Python modules that build, test or run project code from the working directory.
_PYTHON_TASK_MODULES: Final = frozenset(
    {
        "build", "pytest", "tox", "nox", "invoke", "unittest", "doctest", "sphinx", "pdb",
        "cProfile", "profile", "trace", "coverage", "pre_commit", "behave", "nose2", "hatch",
        "poetry", "flit", "setuptools",
    }
)  # fmt: skip
_PIP: Final = re.compile(r"^pip(?:\d+(?:\.\d+)*)?$")
_PIP_BUILDS: Final = frozenset({"install", "wheel", "download"})
# System package managers: installing by name runs code fetched from a configured repository.
_PACKAGE_MANAGERS: Final = frozenset(
    {
        "apt", "apt-get", "aptitude", "dnf", "yum", "zypper", "apk", "pacman", "brew", "choco",
        "winget", "scoop", "snap", "port", "gem",
    }
)  # fmt: skip
_PACKAGE_INSTALLS: Final = frozenset({"install", "reinstall", "upgrade", "add", "-S", "-Syu"})
# Wrappers that run the command after their options: options taking a value, and how many
# positional words come before the command.
_WRAPPERS: Final[dict[str, tuple[frozenset[str], int]]] = {
    "sudo": (frozenset({"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"}), 0),
    "doas": (frozenset({"-u", "-C"}), 0),
    "env": (frozenset({"-u", "-C", "--unset", "--chdir"}), 0),
    "nohup": (frozenset(), 0),
    "setsid": (frozenset(), 0),
    "nice": (frozenset({"-n"}), 0),
    "ionice": (frozenset({"-c", "-n"}), 0),
    "timeout": (frozenset({"-s", "-k", "--signal", "--kill-after"}), 1),
    "stdbuf": (frozenset({"-i", "-o", "-e"}), 0),
    "time": (frozenset({"-f", "-o"}), 0),
    "chroot": (frozenset(), 1),
    "taskset": (frozenset(), 1),
    "chrt": (frozenset(), 1),
    "unbuffer": (frozenset(), 0),
    "xvfb-run": (frozenset({"-n", "-s", "-f", "-e"}), 0),
    "systemd-run": (frozenset({"-p", "-u", "--unit", "--property"}), 0),
    "runuser": (frozenset({"-u", "-g"}), 0),
    "strace": (frozenset({"-o", "-e", "-p", "-s"}), 0),
    "valgrind": (frozenset(), 0),
    "command": (frozenset(), 0),
    "exec": (frozenset({"-a"}), 0),
    "builtin": (frozenset(), 0),
}
_STDIN_ARGUMENTS: Final = frozenset({"xargs", "parallel"})
# Direct programs of the closed table. Criterion (never a list of observed commands): a
# utility of POSIX.1-2017 "Shell and Utilities" or of GNU coreutils whose specification gives
# it NO option or operand that names a program, a script, a command string, a plug-in or a
# configuration file to execute or load, that reads no project or user configuration file,
# and that does not interpret its input as a program. Every run of such a program executes
# its own code only, so a constant argument list fixes what runs. Left out on that criterion:
# `sort` (--compress-program), `split` (--filter), `install` (--strip-program), `find`
# (-exec), `tar` (--to-command), `sed` and `awk` (their operand is a program), pagers and
# editors (shell escapes), and every wrapper above. A program in no table is not judged.
_DIRECT_PROGRAMS: Final = frozenset(
    {
        "arch", "basename", "cat", "chgrp", "chmod", "chown", "cksum", "comm", "cp", "cut",
        "date", "df", "dirname", "du", "echo", "expand", "false", "fold", "groups", "head",
        "hostname", "id", "link", "ln", "logname", "ls", "md5sum", "mkdir", "mkfifo",
        "mktemp", "mv", "nl", "nproc", "paste", "printf", "pwd", "readlink", "realpath", "rm",
        "rmdir", "seq", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum",
        "sleep", "stat", "sum", "sync", "tac", "tail", "tee", "touch", "tr", "true",
        "truncate", "tty", "uname", "unexpand", "uniq", "unlink", "uptime", "users", "wc",
        "who", "whoami", "yes",
    }
)  # fmt: skip
_NODE_PACKAGE_MANAGERS: Final = frozenset({"npm", "pnpm", "yarn", "bun"})
# POSIX shell builtins that run no other program (inside shell text only).
_BUILTINS: Final = frozenset(
    {
        "echo", "printf", "exit", "true", "false", ":", "cd", "pwd", "export", "unset", "set",
        "test", "[", "read", "return", "shift", "times", "trap", "type", "ulimit", "umask",
        "wait", "kill", "alias", "unalias", "getopts", "hash", "jobs", "readonly", "break",
        "continue", "local", "declare", "typeset", "let", "shopt",
    }
)  # fmt: skip
_PREFIX_KEYWORDS: Final = frozenset(
    {"if", "then", "elif", "else", "while", "until", "do", "!", "{"}
)
_END_KEYWORDS: Final = frozenset({"fi", "done", "}", "esac"})
_COMPLEX_KEYWORDS: Final = frozenset({"for", "case", "select", "function", "[[", "((", "coproc"})
# Builtins and keywords that run the command after them (`exec`, `command`, `builtin`, `time`).
_PASS_THROUGH: Final = frozenset({"exec", "command", "builtin", "time"})
_OPERATORS: Final = re.compile(r"^[;&|()\n]+$")
_REDIRECT: Final = re.compile(r"^[<>&|]*[<>][<>&|]*$")
# Inline code that starts processes or evaluates more code.
_SPAWNS: Final = re.compile(
    r"\b(?:subprocess|os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|pty\.spawn|child_process|"
    r"execSync|spawnSync|exec\(|eval\(|system\(|Process\.Start|Start-Process|Invoke-Expression)"
)
_PY_IMPORTS: Final = re.compile(r"\b(?:import|__import__|importlib)\b")
_JS_IMPORTS: Final = re.compile(r"\b(?:require|import)\b")


class _Result:
    def __init__(self, reading: Reading, programs: Programs = OPEN_TABLE) -> None:
        self.reading = reading
        self.programs = programs
        self.forms: list[str] = []
        self.assumptions: list[Item] = []
        self.gaps: list[Item] = []

    def form(self, name: str) -> None:
        if name not in self.forms:
            self.forms.append(name)

    def assume(self, kind: str, applies_to: str) -> None:
        item: Item = {"id": kind, "applies_to": applies_to}
        if item not in self.assumptions:
            self.assumptions.append(item)

    def gap(self, kind: str, applies_to: str) -> None:
        item: Item = {"id": kind, "applies_to": applies_to}
        if item not in self.gaps:
            self.gaps.append(item)

    def result(self) -> FormResult:
        return {"forms": self.forms, "assumptions": self.assumptions, "gaps": self.gaps}


def _location(path: str) -> str:
    """'absolute', 'relative' or 'search' for a program or script name."""
    if path.startswith(("/", "\\\\")) or re.match(r"^[A-Za-z]:[\\/]", path):
        return "absolute"
    if "/" in path or "\\" in path:
        return "relative"
    return "search"


def _basename(path: str) -> str:
    name = re.split(r"[\\/]", path)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _literal(word: Word) -> str:
    return word[1] if word[0] == LITERAL else SYS_EXECUTABLE


def _info_only(args: Sequence[Word]) -> bool:
    return bool(args) and all(_literal(word) in _INFO_ONLY for word in args)


def _script(path: str, result: _Result) -> None:
    """A file an interpreter is given to run."""
    result.form("interpreter_script")
    if path.startswith(("http://", "https://")):
        result.assume(PACKAGE_SOURCE, path)
    elif _location(path) == "absolute":
        result.assume(EXECUTED_FILE, path)
    else:
        result.gap(TARGET_RELATIVE_TO_WORKING_DIRECTORY, path)


def _inline(code: str, result: _Result, applies: str, imports: re.Pattern[str] | None) -> None:
    result.form("interpreter_inline_code")
    if _SPAWNS.search(code):
        result.gap(INLINE_CODE_RUNS_COMMANDS, applies)
    if imports is not None and imports.search(code):
        result.assume(MODULE_SEARCH_PATH, applies)


def _pip(args: Sequence[Word], result: _Result, applies: str) -> None:
    words = [_literal(word) for word in args]
    command = next((word for word in words if not word.startswith("-")), None)
    if command not in _PIP_BUILDS:
        return
    rest = words[words.index(command) + 1 :]
    local = any(
        word in {".", "..", "-e", "--editable", "-r", "--requirement"}
        or word.startswith(("-e", "-r", "--editable=", "--requirement=", ".", "~"))
        or ("/" in word and "://" not in word)
        or ("\\" in word)
        for word in rest
    )
    result.form("package_install")
    if local:
        result.gap(INDIRECT_CONFIGURED_TASK, f"{applies} {command}")
    else:
        result.assume(PACKAGE_SOURCE, f"{applies} {command}")


def _python(args: Sequence[Word], result: _Result, applies: str) -> None:
    """CPython's command line: -c code, -m module, a script, '-' or nothing (standard input)."""
    index = 0
    while index < len(args):
        word = _literal(args[index])
        if word in {"-h", "-?", "--help", "-V", "--version"} or word.startswith("--help"):
            result.form("interpreter_info_only")
            return
        if word == "-":
            result.gap(PROGRAM_FROM_STDIN, applies)
            return
        if word == "--":
            index += 1
            break
        if word.startswith("--"):
            index += 2 if word == "--check-hash-based-pycs" else 1
            continue
        if word.startswith("-") and len(word) > 1:
            consumed = 1
            for position, flag in enumerate(word[1:], start=1):
                attached = word[position + 1 :]
                if flag in "cm":
                    value = attached or (_literal(args[index + 1]) if index + 1 < len(args) else "")
                    rest = args[index + (1 if attached else 2) :]
                    if flag == "c":
                        _inline(value, result, "-c", _PY_IMPORTS)
                    else:
                        _python_module(value, rest, result)
                    return
                if flag in "WX":
                    consumed = 1 if attached else 2
                    break
                if flag in "hV?":
                    result.form("interpreter_info_only")
                    return
            index += consumed
            continue
        break
    if index < len(args):
        _script(_literal(args[index]), result)
    else:
        result.gap(PROGRAM_FROM_STDIN, applies)


def _python_module(module: str, rest: Sequence[Word], result: _Result) -> None:
    result.form("interpreter_module")
    top = module.split(".")[0]
    result.assume(MODULE_SEARCH_PATH, f"-m {module}")
    if result.programs == CLOSED_TABLE:
        result.gap(MODULE_RUN_FROM_SEARCH_PATH, f"-m {module}")
    if module in _PYTHON_TASK_MODULES or top in _PYTHON_TASK_MODULES:
        result.form("task_runner")
        result.gap(INDIRECT_CONFIGURED_TASK, f"-m {module}")
    elif top == "pip":
        _pip(rest, result, f"-m {module}")


def _option_interpreter(
    name: str,
    args: Sequence[Word],
    result: _Result,
    *,
    code: frozenset[str],
    modules: frozenset[str],
    valued: frozenset[str],
    imports: re.Pattern[str] | None = None,
    stdin_flags: frozenset[str] = frozenset({"-"}),
    script_flags: frozenset[str] = frozenset(),
    task_flags: frozenset[str] = frozenset(),
) -> None:
    """An interpreter whose options are single words: inline code, a script, or standard input."""
    index = 0
    while index < len(args):
        word = _literal(args[index])
        if word in _INFO_ONLY:
            result.form("interpreter_info_only")
            return
        if word in stdin_flags:
            result.gap(PROGRAM_FROM_STDIN, f"{name} {word}")
            return
        if word in task_flags:
            result.form("task_runner")
            result.gap(INDIRECT_CONFIGURED_TASK, f"{name} {word}")
            return
        if word == "--":
            index += 1
            break
        match = next((flag for flag in code if word == flag or word.startswith(flag)), None)
        if match is not None and word.startswith("-"):
            text = word[len(match) :] or (
                _literal(args[index + 1]) if index + 1 < len(args) else ""
            )
            _inline(text, result, f"{name} {match}", imports)
            return
        if word in script_flags:
            if index + 1 < len(args):
                _script(_literal(args[index + 1]), result)
            else:
                result.gap(PROGRAM_FROM_STDIN, name)
            return
        module = next((flag for flag in modules if word == flag or word.startswith(flag)), None)
        if module is not None:
            result.form("interpreter_module")
            result.assume(MODULE_SEARCH_PATH, f"{name} {word}")
            index += 1 if word != module else 2
            continue
        if word in valued:
            index += 2
            continue
        if word.startswith("-") and len(word) > 1:
            index += 1
            continue
        break
    if index < len(args):
        _script(_literal(args[index]), result)
    else:
        result.gap(PROGRAM_FROM_STDIN, name)


def _shell(name: str, args: Sequence[Word], result: _Result, depth: int) -> None:
    """A POSIX shell: -c text, -s or nothing (standard input), or a script."""
    index = 0
    while index < len(args):
        word = _literal(args[index])
        if word in {"--version", "--help"}:
            result.form("interpreter_info_only")
            return
        if word in {"-", "--"}:
            index += 1
            break
        if word in {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}:
            index += 2
            continue
        if word.startswith(("-", "+")) and len(word) > 1 and not word.startswith("--"):
            if "c" in word[1:]:
                text = _literal(args[index + 1]) if index + 1 < len(args) else ""
                result.form("interpreter_inline_code")
                _shell_text(text, result, depth + 1)
                return
            if "s" in word[1:]:
                result.gap(PROGRAM_FROM_STDIN, f"{name} -s")
                return
            index += 1
            continue
        if word.startswith("--"):
            index += 1
            continue
        break
    if index < len(args):
        _script(_literal(args[index]), result)
    else:
        result.gap(PROGRAM_FROM_STDIN, name)


def _pwsh(args: Sequence[Word], result: _Result) -> None:
    words = [_literal(word) for word in args]
    lowered = [word.lower() for word in words]
    for index, word in enumerate(lowered):
        if word in {"-version", "-v", "-help", "-?", "/?"}:
            result.form("interpreter_info_only")
            return
        if word in {"-command", "-c", "-encodedcommand", "-ec", "-e"}:
            _inline(" ".join(words[index + 1 :]), result, f"pwsh {words[index]}", None)
            return
        if word in {"-file", "-f"}:
            if index + 1 < len(words):
                _script(words[index + 1], result)
            else:
                result.gap(PROGRAM_FROM_STDIN, "pwsh")
            return
    first = next((word for word in words if not word.startswith("-")), None)
    if first is None:
        result.gap(PROGRAM_FROM_STDIN, "pwsh")
    else:
        _script(first, result)


def _wrapper(name: str, args: Sequence[Word], result: _Result, depth: int) -> None:
    valued, positional = _WRAPPERS[name]
    result.form("wrapper")
    index = 0
    while index < len(args):
        word = _literal(args[index])
        if word == "--":
            index += 1
            break
        if name == "env" and "=" in word and not word.startswith("-"):
            index += 1
            continue
        if word in valued:
            index += 2
            continue
        if word.startswith("-") and len(word) > 1:
            index += 1
            continue
        break
    index += positional
    if index < len(args):
        _command(args[index:], result, depth + 1)


def _package_manager(name: str, args: Sequence[Word], result: _Result) -> None:
    if any(_literal(word) in _PACKAGE_INSTALLS for word in args):
        result.form("package_install")
        result.assume(PACKAGE_SOURCE, f"{name} install")


def _startup(result: _Result, name: str, *, python: bool) -> None:
    """Closed table only: what an interpreter loads before the program it is given.

    Python imports `site` and what `.pth` files and `sitecustomize` name through its module
    search path; other interpreters and shells read start-up options and files named by the
    environment (NODE_OPTIONS, RUBYOPT, PERL5OPT, BASH_ENV, ENV).
    """
    if result.programs != CLOSED_TABLE or result.forms[-1:] == ["interpreter_info_only"]:
        return
    if python:
        result.assume(MODULE_SEARCH_PATH, f"{name}: mô-đun nạp lúc khởi động")
    else:
        result.assume(ENVIRONMENT, f"{name}: tùy chọn khởi động lấy từ môi trường")


def _unread(result: _Result, mark: tuple[int, int, int], args: Sequence[Word], what: str) -> None:
    """Closed table only: a tool some of whose subcommands a table reads was given another one.

    The default reading takes such a call for a direct program; the closed table says nothing
    is known of it, unless it only asks for the version or the help text.
    """
    if result.programs != CLOSED_TABLE or _info_only(args):
        return
    if mark == (len(result.forms), len(result.assumptions), len(result.gaps)):
        result.form("program_not_in_table")
        result.gap(PROGRAM_NOT_IN_TABLE, what)


def _command(words: Sequence[Word], result: _Result, depth: int = 0) -> None:
    """Classify one command given as a program and its arguments."""
    if not words or depth > _MAX_DEPTH:
        result.gap(COMMAND_NOT_CLASSIFIED, " ".join(_literal(w) for w in words)[:80] or "(trống)")
        return
    first, args = words[0], words[1:]
    if first[0] == SYS_EXECUTABLE:
        result.form("runtime_interpreter")
        result.assume(INTERPRETER_PATH, SYS_EXECUTABLE)
        _python(args, result, SYS_EXECUTABLE)
        _startup(result, SYS_EXECUTABLE, python=True)
        return
    program = first[1]
    if not program.strip():
        result.gap(COMMAND_NOT_CLASSIFIED, "(trống)")
        return
    where = _location(program)
    if where == "absolute":
        result.form("program_absolute_path")
    elif where == "relative":
        result.form("program_relative_path")
        result.gap(TARGET_RELATIVE_TO_WORKING_DIRECTORY, program)
    else:
        result.form("program_search_path")
        result.assume(PROGRAM_SEARCH_PATH, program)
    name = _basename(program)
    mark = (len(result.forms), len(result.assumptions), len(result.gaps))
    if name in _WRAPPERS:
        _wrapper(name, args, result, depth)
    elif name in _STDIN_ARGUMENTS:
        result.gap(PROGRAM_FROM_STDIN, name)
    elif _PYTHON.match(name):
        _python(args, result, name)
        _startup(result, name, python=True)
    elif name in _SHELLS:
        _shell(name, args, result, depth)
        _startup(result, name, python=False)
    elif name in _NODES:
        _option_interpreter(
            name,
            args,
            result,
            code=frozenset({"-e", "--eval", "-p", "--print"}),
            modules=frozenset({"-r", "--require", "--import", "--loader"}),
            valued=frozenset({"--input-type", "--conditions", "-C"}),
            imports=_JS_IMPORTS,
            task_flags=frozenset({"--test"}),
        )
        _startup(result, name, python=False)
    elif name in _OTHER_INTERPRETERS:
        code, modules, valued = _OTHER_INTERPRETERS[name]
        _option_interpreter(
            name,
            args,
            result,
            code=code,
            modules=modules,
            valued=valued,
            imports=None,
            script_flags=frozenset({"-f"}) if name == "php" else frozenset(),
        )
        _startup(result, name, python=False)
    elif name in _PWSH:
        _pwsh(args, result)
        _startup(result, name, python=False)
    elif _PIP.match(name):
        _pip(args, result, name)
        _unread(result, mark, args, program)
    elif name in _PACKAGE_MANAGERS:
        _package_manager(name, args, result)
        _unread(result, mark, args, program)
    elif name in _TASK_RUNNERS or name in _TASK_SUBCOMMANDS:
        _task(name, args, result)
        _unread(result, mark, args, program)
    elif result.programs == CLOSED_TABLE and name in _DIRECT_PROGRAMS:
        # Runs its own code only (the criterion of `_DIRECT_PROGRAMS`).
        result.form("direct_program")
    elif result.programs == CLOSED_TABLE:
        # No table names the program: what it does with its arguments was not read.
        result.form("program_not_in_table")
        result.gap(PROGRAM_NOT_IN_TABLE, program)


def _task(name: str, args: Sequence[Word], result: _Result) -> None:
    words = [_literal(word) for word in args]
    if _info_only(args) or (name == "cmake" and "-E" in words):
        return
    if name in _NODE_PACKAGE_MANAGERS and _global_install(words):
        # A global install of named packages reads no project configuration: like any install
        # by name, its code comes from the configured registry.
        result.form("package_install")
        result.assume(PACKAGE_SOURCE, f"{name} install -g")
        return
    if name in _TASK_SUBCOMMANDS:
        command = next((word for word in words if not word.startswith("-")), None)
        if command not in _TASK_SUBCOMMANDS[name]:
            if name == "uv" and command == "pip":
                _pip(args[words.index("pip") + 1 :], result, "uv pip")
            return
        applies = f"{name} {command}"
    else:
        applies = name
    result.form("task_runner")
    result.gap(INDIRECT_CONFIGURED_TASK, applies)


def _global_install(words: Sequence[str]) -> bool:
    """`npm install -g a b`, `pnpm add --global a`, `yarn global add a`: named packages only."""
    if words[:2] == ["global", "add"]:
        names = [word for word in words[2:] if not word.startswith("-")]
    elif any(word in {"-g", "--global"} for word in words):
        command = next((word for word in words if not word.startswith("-")), None)
        if command not in {"install", "i", "in", "add"}:
            return False
        names = [word for word in words[words.index(command) + 1 :] if not word.startswith("-")]
    else:
        return False
    return bool(names) and not any(
        word.startswith((".", "/", "~", "file:")) or "\\" in word for word in names
    )


def _expansions(text: str) -> tuple[bool, bool, bool]:
    """(variable expansion, command substitution, file-name expansion) outside single quotes."""
    variable = substitution = glob = False
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\" and quote != "'":
            index += 2
            continue
        if quote is None and char in "'\"":
            quote = char
        elif char == quote:
            quote = None
        elif quote != "'":
            if char == "`" or text.startswith("$(", index):
                substitution = True
            elif char == "$":
                variable = True
            elif quote is None and char in "*?":
                glob = True
            elif quote is None and char == "~" and (index == 0 or text[index - 1] in " \t=:"):
                variable = True
        index += 1
    return variable, substitution, glob


def _simple_commands(text: str) -> list[list[str]] | None:
    """The simple commands of shell text, redirections removed; None when it cannot be read."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:
        return None
    commands: list[list[str]] = [[]]
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if _REDIRECT.match(token):
            index += 2
            continue
        if _OPERATORS.match(token):
            commands.append([])
        elif token.isdigit() and index + 1 < len(tokens) and _REDIRECT.match(tokens[index + 1]):
            pass
        else:
            commands[-1].append(token)
        index += 1
    return [command for command in commands if command]


def _shell_text(text: str, result: _Result, depth: int) -> None:
    """Shell text, split into simple commands; each classified like an argument list."""
    result.form("shell_text")
    commands = _simple_commands(text)
    if commands is None or any(
        word in _COMPLEX_KEYWORDS for command in commands for word in command[:1]
    ):
        result.gap(SHELL_TEXT_NOT_CLASSIFIED, text[:80])
        return
    variable, substitution, glob = _expansions(text)
    if substitution:
        # Part of the command is the output of another command: its words are not in the text.
        result.gap(SHELL_EXPANSION, text[:80])
        return
    if glob:
        result.gap(SHELL_EXPANSION, text[:80])
    if variable:
        result.assume(ENVIRONMENT, text[:80])
    for command in commands:
        words = list(command)
        while words and (
            words[0] in _PREFIX_KEYWORDS
            or words[0] in _END_KEYWORDS
            or words[0] in _PASS_THROUGH
            or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0])
        ):
            words.pop(0)
        if not words:
            continue
        head = words[0]
        if head in {".", "source"}:
            if len(words) > 1:
                _script(words[1], result)
            continue
        if head == "eval":
            _shell_text(" ".join(words[1:]), result, depth + 1)
            continue
        if head in _BUILTINS:
            result.form("shell_builtin")
            continue
        _command([(LITERAL, word) for word in words], result, depth + 1)


def classify_argv(
    argv: Sequence[Word], *, reading: Reading = "posix", programs: Programs = OPEN_TABLE
) -> FormResult:
    """Classify a constant argument list (program first), as rule G8 proves it.

    `programs=CLOSED_TABLE` makes a program outside every table a gap
    (`program_not_in_table`) instead of a direct program.
    """
    result = _Result(reading, programs)
    _command(list(argv), result)
    return result.result()


def classify_shell_text(
    text: str, *, reading: Reading = "posix", programs: Programs = OPEN_TABLE
) -> FormResult:
    """Classify a constant command string that a shell runs (rule G2, `sh -c`, `shell=True`).

    In the POSIX reading the shell is `/bin/sh`, an absolute path, and needs no assumption; the
    strict reading also counts the shell a platform chooses (COMSPEC on Windows).
    """
    result = _Result(reading, programs)
    if reading == "strict":
        result.assume(SHELL_RUNTIME, "/bin/sh hoặc COMSPEC")
    _shell_text(text, result, 0)
    return result.result()
