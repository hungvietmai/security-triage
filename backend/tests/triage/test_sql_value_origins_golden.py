"""Replay synthetic research inputs against pinned v2.3 golden decisions."""

import json
from pathlib import Path

import pytest

from app.triage import sql_value_origins

GOLDEN = json.loads(
    (Path(__file__).parent / "fixtures/sql_value_origins_golden.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", GOLDEN["cases"], ids=lambda case: case["id"])
def test_classify_source_matches_pinned_v2_3(case):
    assert sql_value_origins.classify_source(case["source"], case["unit"]) == case["expected"]


@pytest.mark.parametrize("case", GOLDEN["tree_cases"], ids=lambda case: case["id"])
def test_classify_tree_matches_pinned_v2_3(case, tmp_path):
    files = {**case["files"], case["path"]: case["source"]}
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    unit = {**case["unit"], "source_root": ".", "path": case["path"]}
    assert sql_value_origins.classify([unit], tmp_path) == [case["expected"]]


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ("class Other:\n    def g(self):\n        pass", "literal"),
        ("class Child:\n    def f(self):\n        pass", "call_other"),
        ("broken syntax (", "call_other"),
    ],
)
def test_tree_method_index_requires_unique_definition_and_parseable_files(
    tmp_path, extra, expected
):
    (tmp_path / "base.py").write_text(
        'class Store:\n    def f(self):\n        return "books"\n'
        '    def query(self):\n        cursor.execute(f"SELECT {self.f()}")\n',
        encoding="utf-8",
    )
    (tmp_path / "other.py").write_text(extra, encoding="utf-8")
    unit = {
        "unit_id": "synthetic",
        "source_root": ".",
        "path": "base.py",
        "callee": "cursor.execute",
        "alerts": [{"raw_id": "a", "tool": "semgrep", "region": {"startLine": 5}}],
    }
    result = sql_value_origins.classify([unit], tmp_path)
    assert result[0]["unit_class"] == expected
