"""The operational definition of indirect execution for a constant command (exec-forms-v1).

Each case is a command form, written for this test, mostly with programs that occur in no stored
measurement: the classifier must decide by the program's basename and its arguments, never by a
known case. A gap means what runs is not determined by the command text; an assumption means it is,
under a stated condition on the runtime.
"""

from typing import Any

import pytest

from app.triage import exec_forms as ef


def _argv(*words: str) -> list[tuple[str, str]]:
    return [("sys.executable", "sys.executable") if w == "<sys>" else ("literal", w) for w in words]


def _ids(result: Any, key: str) -> set[str]:
    return {item["id"] for item in result[key]}


@pytest.mark.parametrize(
    ("argv", "gap"),
    [
        # Task runners and build tools: configuration in the working directory names what runs.
        (("deno", "task", "dev"), ef.INDIRECT_CONFIGURED_TASK),
        (("rake", "db:migrate"), ef.INDIRECT_CONFIGURED_TASK),
        (("yarn", "lint"), ef.INDIRECT_CONFIGURED_TASK),
        (("pnpm", "test"), ef.INDIRECT_CONFIGURED_TASK),
        (("bun", "run", "dev"), ef.INDIRECT_CONFIGURED_TASK),
        (("npx", "eslint", "."), ef.INDIRECT_CONFIGURED_TASK),
        (("go", "run", "."), ef.INDIRECT_CONFIGURED_TASK),
        (("cargo", "test"), ef.INDIRECT_CONFIGURED_TASK),
        (("docker", "compose", "up", "-d"), ef.INDIRECT_CONFIGURED_TASK),
        (("invoke", "release"), ef.INDIRECT_CONFIGURED_TASK),
        (("/opt/bin/tox", "-e", "py312"), ef.INDIRECT_CONFIGURED_TASK),
        (("node", "--test"), ef.INDIRECT_CONFIGURED_TASK),
        (("cmake", "--build", "out"), ef.INDIRECT_CONFIGURED_TASK),
        (("poetry", "run", "serve"), ef.INDIRECT_CONFIGURED_TASK),
        (("<sys>", "-m", "build", "--wheel"), ef.INDIRECT_CONFIGURED_TASK),
        (("pip3", "install", "-r", "requirements.txt"), ef.INDIRECT_CONFIGURED_TASK),
        (("npm", "install", "-g", "."), ef.INDIRECT_CONFIGURED_TASK),
        (("npm", "install"), ef.INDIRECT_CONFIGURED_TASK),
        # Interpreters given a script by a relative path.
        (("ruby", "scripts/seed.rb"), ef.TARGET_RELATIVE_TO_WORKING_DIRECTORY),
        (("perl", "-w", "tools/check.pl"), ef.TARGET_RELATIVE_TO_WORKING_DIRECTORY),
        (("php", "-f", "artisan"), ef.TARGET_RELATIVE_TO_WORKING_DIRECTORY),
        (("pwsh", "-File", "build.ps1"), ef.TARGET_RELATIVE_TO_WORKING_DIRECTORY),
        (("bin/tool", "--fast"), ef.TARGET_RELATIVE_TO_WORKING_DIRECTORY),
        # Programs read from standard input, or arguments read from it.
        (("python3",), ef.PROGRAM_FROM_STDIN),
        (("bash", "-s", "--", "x"), ef.PROGRAM_FROM_STDIN),
        (("ruby", "-"), ef.PROGRAM_FROM_STDIN),
        (("xargs", "rm"), ef.PROGRAM_FROM_STDIN),
        # Inline code that itself starts processes is not followed.
        (("<sys>", "-c", "import os; os.system('ls')"), ef.INLINE_CODE_RUNS_COMMANDS),
        (("node", "-e", "require('child_process').execSync('ls')"), ef.INLINE_CODE_RUNS_COMMANDS),
    ],
)
def test_indirect_forms_leave_a_gap(argv: tuple[str, ...], gap: str):
    result = ef.classify_argv(_argv(*argv))
    assert gap in _ids(result, "gaps")


@pytest.mark.parametrize(
    ("argv", "assumptions"),
    [
        (("/usr/sbin/ip", "addr"), set()),
        (("ip", "addr"), {ef.PROGRAM_SEARCH_PATH}),
        (("perl", "-e", "print 1"), {ef.PROGRAM_SEARCH_PATH}),
        (("ruby", "-rjson", "-e", "p 1"), {ef.PROGRAM_SEARCH_PATH, ef.MODULE_SEARCH_PATH}),
        (("/usr/bin/php", "-r", "echo 1;"), set()),
        (("/usr/bin/node", "/srv/app/main.js"), {ef.EXECUTED_FILE}),
        (("<sys>", "-W", "ignore", "/opt/x/run.py"), {ef.INTERPRETER_PATH, ef.EXECUTED_FILE}),
        (("<sys>", "-mjson.tool", "--sort-keys"), {ef.INTERPRETER_PATH, ef.MODULE_SEARCH_PATH}),
        (("node", "--version"), {ef.PROGRAM_SEARCH_PATH}),
        (("make", "--version"), {ef.PROGRAM_SEARCH_PATH}),
        (("timeout", "5", "/bin/true"), {ef.PROGRAM_SEARCH_PATH}),
        (("nice", "-n", "10", "/usr/bin/du", "-s"), {ef.PROGRAM_SEARCH_PATH}),
        (("env", "LANG=C", "/usr/bin/sort"), {ef.PROGRAM_SEARCH_PATH}),
        (("apt-get", "install", "-y", "curl"), {ef.PROGRAM_SEARCH_PATH, ef.PACKAGE_SOURCE}),
        (("gem", "install", "rails"), {ef.PROGRAM_SEARCH_PATH, ef.PACKAGE_SOURCE}),
        # A global install of named packages reads no project configuration.
        (("npm", "install", "-g", "typescript"), {ef.PROGRAM_SEARCH_PATH, ef.PACKAGE_SOURCE}),
        (("yarn", "global", "add", "serve"), {ef.PROGRAM_SEARCH_PATH, ef.PACKAGE_SOURCE}),
        (("pip", "show", "requests"), {ef.PROGRAM_SEARCH_PATH}),
        (("git", "-C", "/srv/repo", "log"), {ef.PROGRAM_SEARCH_PATH}),
    ],
)
def test_direct_forms_rest_only_on_the_stated_assumptions(argv, assumptions):
    result = ef.classify_argv(_argv(*argv))
    assert result["gaps"] == []
    assert _ids(result, "assumptions") == assumptions


@pytest.mark.parametrize(
    ("text", "assumptions", "gaps"),
    [
        ("echo a; exit 0", set(), set()),
        ("cd /tmp && pwd", set(), set()),
        ("true || false", set(), set()),
        ("ls -l | grep x > out.txt 2>&1", {ef.PROGRAM_SEARCH_PATH}, set()),
        ("LANG=C sort data.txt", {ef.PROGRAM_SEARCH_PATH}, set()),
        ("echo $HOME", {ef.ENVIRONMENT}, set()),
        ("echo '$HOME'", set(), set()),
        ("rm -f *.tmp", {ef.PROGRAM_SEARCH_PATH}, {ef.SHELL_EXPANSION}),
        ("echo $(date)", set(), {ef.SHELL_EXPANSION}),
        (
            "make -j4 && ./dist/app",
            {ef.PROGRAM_SEARCH_PATH},
            {
                ef.INDIRECT_CONFIGURED_TASK,
                ef.TARGET_RELATIVE_TO_WORKING_DIRECTORY,
            },
        ),
        (". ./env.sh", set(), {ef.TARGET_RELATIVE_TO_WORKING_DIRECTORY}),
        ("source /etc/profile.d/app.sh", {ef.EXECUTED_FILE}, set()),
        ("exec /usr/bin/sleep 1", set(), set()),
        ("eval 'npm start'", {ef.PROGRAM_SEARCH_PATH}, {ef.INDIRECT_CONFIGURED_TASK}),
        ("for f in a b; do echo $f; done", set(), {ef.SHELL_TEXT_NOT_CLASSIFIED}),
        ("echo 'unterminated", set(), {ef.SHELL_TEXT_NOT_CLASSIFIED}),
    ],
)
def test_shell_text_is_classified_command_by_command(text, assumptions, gaps):
    result = ef.classify_shell_text(text)
    assert _ids(result, "assumptions") == assumptions
    assert _ids(result, "gaps") == gaps


def test_the_shell_itself_counts_only_in_the_strict_reading():
    assert ef.classify_shell_text("echo hi")["assumptions"] == []
    strict = ef.classify_shell_text("echo hi", reading="strict")
    assert _ids(strict, "assumptions") == {ef.SHELL_RUNTIME}


def test_forms_name_what_was_recognised():
    result = ef.classify_argv(_argv("sudo", "env", "A=1", "npm", "run", "x"))
    assert {"wrapper", "task_runner"} <= set(result["forms"])
    assert ef.classify_argv(_argv("/bin/true"))["forms"] == ["program_absolute_path"]


def test_an_empty_or_unreadable_command_is_not_classified():
    assert _ids(ef.classify_argv([]), "gaps") == {ef.COMMAND_NOT_CLASSIFIED}
    deep = _argv(*(["sudo"] * 20), "ls")
    assert _ids(ef.classify_argv(deep), "gaps") == {ef.COMMAND_NOT_CLASSIFIED}
