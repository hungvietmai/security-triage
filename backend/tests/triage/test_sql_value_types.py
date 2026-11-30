"""Port the synthetic Pyright research workflows; fake only the process boundary."""

import ast
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from app.triage import sql_value_types

SOURCE = '''from helper import imported_count

TABLE = "books"
execute(TABLE)  # value: module

def custom_column(num):
    return "custom_column_%d" % num, 0

def count_values(ids):
    return len(ids)

def wrapper(value):
    return value

def escaped(value: str):
    return value.replace("'", "''")

def cases(flag: bool, ids: list[int], name: str):
    table, lt = custom_column(len(ids))
    execute(table)  # value: calibre
    if flag:
        branch = "title"
    else:
        branch = "author_sort"
    execute(branch)  # value: branch
    direction = "ASC" if flag else "DESC"
    execute(direction)  # value: conditional
    number = count_values(ids)
    execute(number)  # value: helper_len
    execute(imported_count(ids))  # value: imported_helper
    execute(int(name))  # value: int
    execute(float(name))  # value: float
    execute(bool(name))  # value: bool
    concatenated = "author_" + "sort"
    execute(concatenated)  # value: concatenation
    formatted = f"{TABLE}"
    execute(formatted)  # value: fstring
    placeholders = ",".join("?" * len(ids))
    execute(placeholders)  # value: placeholders
    execute(wrapper(name))  # value: wrapper
    execute(escaped(name))  # value: escaped
    execute(name)  # value: parameter
    execute(
        branch,  # value: multiline_statement
    )
    execute("café", branch)  # value: unicode
    execute(branch, direction)  # value: shared_statement
    execute([item for item in ids])  # value: comprehension
    execute(lambda item: item)  # value: lambda
    execute(f"""prefix
{branch}
suffix""")  # value: multiline_string
    sql = f"""
SELECT {branch}
FROM {TABLE}
"""

@decorate(TABLE)  # value: decorator
def decorated():
    pass

def defaulted(item=TABLE):  # value: default
    pass

def keyword_defaulted(*, item=TABLE):  # value: keyword_default
    pass

class Derived(base_factory(TABLE)):  # value: class_base
    pass

def inline(): execute(TABLE)  # value: inline
'''

SHAPES = {
    "module": ("TABLE", True),
    "calibre": ("table", False),
    "branch": ("branch", True),
    "conditional": ("direction", True),
    "helper_len": ("number", True),
    "imported_helper": ("imported_count(ids)", True),
    "int": ("int(name)", True),
    "float": ("float(name)", True),
    "bool": ("bool(name)", True),
    "concatenation": ("concatenated", True),
    "fstring": ("formatted", True),
    "placeholders": ("placeholders", False),
    "wrapper": ("wrapper(name)", False),
    "escaped": ("escaped(name)", False),
    "parameter": ("name", False),
    "multiline_statement": ("branch", True),
    "unicode": ("branch", True),
    "shared_statement": ("branch", True),
    "comprehension": ("item", False),
    "lambda": ("lambda item: item", False),
    "decorator": ("TABLE", False),
    "default": ("TABLE", False),
    "keyword_default": ("TABLE", False),
    "class_base": ("TABLE", False),
    "inline": ("TABLE", False),
}

# Canned Pyright types from the research workflow, independent of confirms_type.
TYPES = {
    "TABLE": 'Literal["books"]',
    "table": "str",
    "branch": 'Literal["title", "author_sort"]',
    "direction": 'Literal["ASC", "DESC"]',
    "number": "int",
    "imported_count(ids)": "int",
    "int(name)": "int",
    "float(name)": "float",
    "bool(name)": "bool",
    "concatenated": 'Literal["author_sort"]',
    "formatted": 'Literal["books"]',
    "placeholders": "str",
    "wrapper(name)": "str",
    "escaped(name)": "str",
    "name": "str",
    "42": "Literal[42]",
}


def make_value(source: str, marker: str, text: str) -> dict[str, Any]:
    lines = source.splitlines()
    index = next(
        index
        for index, line in enumerate(lines)
        if f"# value: {marker}" == line[line.find("# value:") :]
    )
    column = lines[index].index(text)
    return {
        "line": index + 1,
        "col": len(lines[index][:column].encode("utf-8")),
        "end_line": index + 1,
        "end_col": len(lines[index][: column + len(text)].encode("utf-8")),
        "text": text,
    }


@pytest.fixture
def probe_workflow(tmp_path):
    root = tmp_path / "synthetic"
    root.mkdir()
    (root / "snippets.py").write_text(SOURCE, encoding="utf-8")
    execution_marker = tmp_path / "source-executed"
    (root / "helper.py").write_text(
        f'open({str(execution_marker)!r}, "w", encoding="utf-8").write("executed")\n'
        "def imported_count(ids) -> int:\n    return len(ids)\n",
        encoding="utf-8",
    )
    excluded = {
        "pyrightconfig.json": '{"exclude": ["**"], "pythonVersion": "invalid"}',
        "pyproject.toml": "invalid TOML [",
        "setup.cfg": "invalid configuration",
        "helper.pyi": "def imported_count(ids) -> str: ...\n",
    }
    for name, content in excluded.items():
        (root / name).write_text(content, encoding="utf-8")
    expected = dict(SHAPES)
    values = [make_value(SOURCE, marker, text) for marker, (text, _) in expected.items()]
    values.append(make_value(SOURCE, "shared_statement", "direction"))
    expected["shared_direction"] = ("direction", True)
    string_line = SOURCE.splitlines().index("{branch}") + 1
    values.append(
        {"line": string_line, "col": 1, "end_line": string_line, "end_col": 7, "text": "branch"}
    )
    expected["multiline_string"] = ("branch", True)
    for marker, text, contents in (
        ("multiline_sql_column", "branch", "SELECT {branch}"),
        ("multiline_sql_table", "TABLE", "FROM {TABLE}"),
    ):
        line = SOURCE.splitlines().index(contents) + 1
        col = contents.index(text)
        values.append(
            {"line": line, "col": col, "end_line": line, "end_col": col + len(text), "text": text}
        )
        expected[marker] = (text, True)
    units = [{"unit_id": "shapes", "source_root": "synthetic", "path": "snippets.py"}]
    origins = [
        {
            "unit_id": "shapes",
            "unit_class": "synthetic",
            "alerts": [
                {"raw_id": "shapes-alert", "delivered": True, "values": values},
                {
                    "raw_id": "second-alert",
                    "delivered": False,
                    "values": [make_value(SOURCE, "branch", "branch")],
                },
                {"raw_id": "empty-alert", "delivered": False, "values": []},
            ],
        }
    ]
    broken = 'safe = "books"\nexecute(safe)  # value: broken\nif (\n'
    (root / "broken.py").write_text(broken, encoding="utf-8")
    units.append({"unit_id": "broken", "source_root": "synthetic", "path": "unused-report.json"})
    origins.append(
        {
            "unit_id": "broken",
            "unit_class": "synthetic",
            "alerts": [
                {
                    "raw_id": "broken-alert",
                    "file": "broken.py",
                    "delivered": True,
                    "values": [make_value(broken, "broken", "safe")],
                }
            ],
        }
    )
    other = tmp_path / "other"
    other.mkdir()
    other_source = "execute(42)  # value: other\n"
    (other / "snippets.py").write_text(other_source, encoding="utf-8")
    units.append({"unit_id": "other", "source_root": "other", "path": "other/snippets.py"})
    origins.append(
        {
            "unit_id": "other",
            "unit_class": "synthetic",
            "alerts": [
                {
                    "raw_id": "other-alert",
                    "delivered": True,
                    "values": [make_value(other_source, "other", "42")],
                }
            ],
        }
    )
    mirrors: list[Path] = []

    def run(argv: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
        assert timeout == 600
        if argv == ["pyright", "--version"]:
            return 0, "pyright 1.1.414\n"
        assert argv == ["pyright", "-p", str(cwd / "pyrightconfig.json"), "--outputjson"]
        config = json.loads((cwd / "pyrightconfig.json").read_text(encoding="utf-8"))
        assert config == {
            "typeCheckingMode": "basic",
            "pythonVersion": "3.12",
            "reportMissingImports": False,
            "reportMissingModuleSource": False,
            "useLibraryCodeForTypes": False,
            "include": ["snippets.py", "broken.py"] if not mirrors else ["snippets.py"],
        }
        assert not any((cwd / name).exists() for name in excluded if name != "pyrightconfig.json")
        mirrors.append(cwd)
        diagnostics = []
        for name in config["include"]:
            source = (cwd / name).read_text(encoding="utf-8")
            if name == "broken.py":
                assert source == broken
                continue
            # Read inserted probes as syntax; never execute any snippet or helper.
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    if node.func.id == "reveal_type":
                        text = ast.get_source_segment(source, node.args[0])
                        assert isinstance(text, str) and text in TYPES
                        diagnostics.append(
                            {
                                "severity": "information",
                                "file": str(cwd / name),
                                "range": {"start": {"line": node.lineno - 1, "character": 0}},
                                "message": f'Type of "{text}" is "{TYPES[text]}"',
                            }
                        )
        # Unrelated diagnostics must not overwrite real probe results.
        diagnostics.extend(
            [
                {"severity": "error"},
                {"severity": "information", "file": str(tmp_path / "outside.py")},
                {
                    "severity": "information",
                    "file": str(cwd / "snippets.py"),
                    "range": {"start": {"line": 9999}},
                    "message": 'Type of "noise" is "str"',
                },
                {**diagnostics[0], "message": "unrelated information"},
            ]
        )
        return 1, json.dumps({"generalDiagnostics": diagnostics})

    result = sql_value_types.confirm(
        tmp_path, units, origins, work_dir=tmp_path / "work", run=run, timeout_seconds=600
    )
    assert len(mirrors) == 2
    assert not any(path.exists() for path in mirrors)
    return result, expected, root, excluded, execution_marker


def test_probe_shapes_positions_and_excluded_contexts(probe_workflow):
    result, expected, _, _, _ = probe_workflow
    actual = result[0]["alerts"][0]["values"]
    assert len(actual) == len(expected)
    for (_, (text, confirms)), value in zip(expected.items(), actual, strict=True):
        assert value["text"] == text
        assert value["confirms"] is confirms
        assert set(value) == {"line", "col", "text", "pyright_type", "confirms", "note"}
        if confirms:
            assert isinstance(value["pyright_type"], str)
            assert value["note"] == ""
    by_shape = dict(zip(expected, actual, strict=True))
    for shape, reason in {
        "comprehension": "comprehension",
        "lambda": "lambda",
        "decorator": "decorator",
        "default": "default argument",
        "keyword_default": "default argument",
        "class_base": "class base list",
        "inline": "inline suite",
    }.items():
        assert by_shape[shape]["pyright_type"] is None
        assert "no_probe" in by_shape[shape]["note"]
        assert reason in by_shape[shape]["note"]
    for shape in ("multiline_string", "multiline_sql_column", "multiline_sql_table"):
        assert "Literal[" in by_shape[shape]["pyright_type"]
        assert by_shape[shape]["note"] == ""
    assert by_shape["comprehension"]["note"] == "no_probe: comprehension"


def test_syntax_error_order_duplicate_probes_and_separate_roots(probe_workflow):
    result, _, _, _, _ = probe_workflow
    assert [unit["unit_id"] for unit in result] == ["shapes", "broken", "other"]
    alerts = result[0]["alerts"]
    assert [alert["raw_id"] for alert in alerts] == ["shapes-alert", "second-alert", "empty-alert"]
    assert alerts[1]["values"][0]["confirms"] is True
    assert alerts[2]["values"] == []
    value = result[1]["alerts"][0]["values"][0]
    assert value["confirms"] is False
    assert value["pyright_type"] is None
    assert "unparseable file" in value["note"]
    assert result[2]["alerts"][0]["values"][0]["pyright_type"] == "Literal[42]"


def test_source_and_tree_configuration_unchanged(probe_workflow):
    _, _, root, excluded, marker = probe_workflow
    assert (root / "snippets.py").read_text(encoding="utf-8") == SOURCE
    for name, contents in excluded.items():
        assert (root / name).read_text(encoding="utf-8") == contents
    assert list(root.parent.rglob("__pycache__")) == []
    assert not marker.exists()


@pytest.mark.parametrize(
    "inferred",
    [
        "int",
        "float",
        "bool",
        "LiteralString",
        "((int))",
        "Literal['x', -1, True]",
        "Literal['a|b', 'a,b', 'a]b']",
        "(Literal['x'] | Literal[2])",
        "Literal[False] | Literal[1]",
    ],
)
def test_only_allowed_types_confirm(inferred):
    assert sql_value_types.confirms_type(inferred) is True


@pytest.mark.parametrize(
    "inferred",
    [
        None,
        "",
        "str",
        "Unknown",
        "Any",
        "None",
        "int | str",
        "Literal['x'] | None",
        "Literal[1.0]",
        "Literal[b'x']",
        "Literal[None]",
        "Literal[Color.RED]",
        "Literal[()]",
        "Literal[]",
        "Literal[1,]",
        "Literal[...]",
        "int | float",
        "Literal[False] | int",
        "LiteralString | Literal['x']",
    ],
)
def test_other_types_do_not_confirm(inferred):
    assert sql_value_types.confirms_type(inferred) is False


def test_timeout_raises_instead_of_returning_unconfirmed_notes(tmp_path):
    (tmp_path / "sample.py").write_text("execute(42)\n", encoding="utf-8")

    def run(argv: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
        if argv == ["pyright", "--version"]:
            return 0, "pyright 1.1.414"
        raise subprocess.TimeoutExpired(argv, timeout)

    with pytest.raises(sql_value_types.PyrightFailed, match="Pyright failed"):
        sql_value_types.confirm(
            tmp_path,
            [{"unit_id": "timeout", "source_root": ".", "path": "sample.py"}],
            [
                {
                    "unit_id": "timeout",
                    "alerts": [
                        {
                            "raw_id": "a",
                            "values": [
                                {"line": 1, "col": 8, "end_line": 1, "end_col": 10, "text": "42"},
                            ],
                        }
                    ],
                }
            ],
            work_dir=tmp_path / "work",
            run=run,
            timeout_seconds=600,
        )
