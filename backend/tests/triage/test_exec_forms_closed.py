"""The closed-table reading of the command classifier (exec-forms-closed-v1).

The default reading (exec-forms-v1, tests/triage/test_exec_forms.py) is unchanged: every
difference below needs `programs=CLOSED_TABLE`.
"""

import pytest

from app.triage import exec_forms as ef


def argv(*words: str, programs: ef.Programs = ef.CLOSED_TABLE) -> ef.FormResult:
    return ef.classify_argv([(ef.LITERAL, word) for word in words], programs=programs)


def ids(items: list[ef.Item]) -> list[str]:
    return [item["id"] for item in items]


def test_the_direct_table_shares_no_name_with_a_table_of_another_form():
    other = (
        set(ef._WRAPPERS)
        | ef._STDIN_ARGUMENTS
        | ef._SHELLS
        | ef._NODES
        | set(ef._OTHER_INTERPRETERS)
        | ef._PWSH
        | ef._PACKAGE_MANAGERS
        | ef._TASK_RUNNERS
        | set(ef._TASK_SUBCOMMANDS)
    )
    assert not ef._DIRECT_PROGRAMS & other
    assert not any(ef._PYTHON.match(name) or ef._PIP.match(name) for name in ef._DIRECT_PROGRAMS)
    # Left out by the table's criterion: an option or operand names a program to run.
    assert not ef._DIRECT_PROGRAMS & {"sort", "split", "install", "find", "tar", "sed", "awk"}
    assert (ef.FORMS_VERSION, ef.CLOSED_FORMS_VERSION) == ("exec-forms-v1", "exec-forms-closed-v1")


def test_a_direct_program_needs_the_search_path_only_when_it_is_named_without_a_path():
    absolute = argv("/usr/bin/uname", "-r")
    assert (absolute["assumptions"], absolute["gaps"]) == ([], [])
    assert absolute["forms"] == ["program_absolute_path", "direct_program"]
    bare = argv("uname", "-r")
    assert (ids(bare["assumptions"]), bare["gaps"]) == ([ef.PROGRAM_SEARCH_PATH], [])
    relative = argv("bin/uname")
    assert ids(relative["gaps"]) == [ef.TARGET_RELATIVE_TO_WORKING_DIRECTORY]


@pytest.mark.parametrize(
    "words",
    [
        ("frobnicate",),
        ("/opt/x/frobnicate", "--now"),
        ("git", "status"),
        ("ssh", "host", "uptime"),
        ("cmd", "/k", "build.bat"),
        ("docker", "ps"),
        ("go", "version"),
        ("apt", "list"),
        ("pip", "list"),
        ("sudo", "frobnicate"),
    ],
)
def test_a_program_or_subcommand_no_table_reads_is_a_gap_only_in_the_closed_reading(words):
    assert ef.PROGRAM_NOT_IN_TABLE in ids(argv(*words)["gaps"])
    assert argv(*words, programs=ef.OPEN_TABLE)["gaps"] == []


def test_asking_a_known_tool_for_its_version_stays_a_direct_form():
    for words in (("npm", "--version"), ("docker", "--version"), ("pip", "--version")):
        assert argv(*words)["gaps"] == []
    assert ids(argv("pip", "install", "requests")["assumptions"]) == [
        ef.PROGRAM_SEARCH_PATH,
        ef.PACKAGE_SOURCE,
    ]


def test_a_module_run_by_name_is_not_fixed_by_the_command():
    words = [
        (ef.SYS_EXECUTABLE, ef.SYS_EXECUTABLE),
        (ef.LITERAL, "-m"),
        (ef.LITERAL, "tasks.build"),
    ]
    closed = ef.classify_argv(words, programs=ef.CLOSED_TABLE)
    assert ids(closed["gaps"]) == [ef.MODULE_RUN_FROM_SEARCH_PATH]
    default = ef.classify_argv(words)
    assert default["gaps"] == []
    assert ids(default["assumptions"]) == [ef.INTERPRETER_PATH, ef.MODULE_SEARCH_PATH]


def test_an_interpreter_start_rests_on_what_it_loads_first():
    inline = [(ef.SYS_EXECUTABLE, ef.SYS_EXECUTABLE), (ef.LITERAL, "-c"), (ef.LITERAL, "print(1)")]
    assert ids(ef.classify_argv(inline, programs=ef.CLOSED_TABLE)["assumptions"]) == [
        ef.INTERPRETER_PATH,
        ef.MODULE_SEARCH_PATH,
    ]
    assert ids(ef.classify_argv(inline)["assumptions"]) == [ef.INTERPRETER_PATH]
    assert ids(argv("/usr/bin/python3", "--version")["assumptions"]) == []
    node = argv("/usr/bin/node", "-e", "console.log(1)")
    assert ids(node["assumptions"]) == [ef.ENVIRONMENT]
    shell = argv("/bin/sh", "-c", "/usr/bin/id")
    assert (ids(shell["assumptions"]), shell["gaps"]) == ([ef.ENVIRONMENT], [])


def test_shell_text_is_read_command_by_command_with_the_closed_table():
    text = ef.classify_shell_text("id -u && frobnicate", reading="strict", programs=ef.CLOSED_TABLE)
    assert ids(text["gaps"]) == [ef.PROGRAM_NOT_IN_TABLE]
    known = ef.classify_shell_text("id -u; echo done", reading="strict", programs=ef.CLOSED_TABLE)
    assert known["gaps"] == []
    assert ids(known["assumptions"]) == [ef.SHELL_RUNTIME, ef.PROGRAM_SEARCH_PATH]
