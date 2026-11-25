"""The review scope in both families that run pattern tools: multi-cwe-v0.23 and multi-cwe-v0.24.

They are the scan modes multi-cwe-v0.21 and multi-cwe-v0.22 whose sql-injection member is
sql-injection-v0.6 / sql-injection-v0.7 instead of v0.4 / v0.5: the mode's member plus its declared
file scope. Nothing else is new: both members were built and tested with multi-cwe-v0.15 / v0.16
(test_review_scope_scan) and with multi-cwe-v0.21 / v0.22 (test_cwe78_review_scope).

- The manifests differ from the scan modes only by the CWE-89 member, and that member's Python
  config is the mode's plus the two scope keys.
- On the SQL input of test_review_scope_scan (db.py and its twin in tests/test_db.py) only the
  sql-injection units in tests/ change disposition against the scan mode.
- On the command input of test_cwe78_review_scope (build.py and its twin in tests/) every unit is
  decided as in the scan mode: the composite keeps the CWE-78 scope it already had.
"""

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from app.core.config import get_settings
from app.scanners.profile import CompositeProfile, load_any_profile
from app.workflows.scans import task as scan_task
from tests.workflows.scans import test_cwe78_review_scope as command_scope
from tests.workflows.scans import test_review_scope_scan as sql_scope
from tests.workflows.scans.test_constant_origin_scan import HOSTNAME, SCRIPT, joern
from tests.workflows.scans.test_scan_modes import no_object_store  # noqa: F401
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

# new composite -> (the scan mode it extends, its CWE-89 member, the mode's CWE-89 member)
COMPOSITES = {
    "multi-cwe-v0.23": ("multi-cwe-v0.21", "sql-injection-v0.6", "sql-injection-v0.4"),
    "multi-cwe-v0.24": ("multi-cwe-v0.22", "sql-injection-v0.7", "sql-injection-v0.5"),
}
SQL = "sql-injection"


def _load(profile_id: str) -> CompositeProfile:
    settings = get_settings()
    profile = load_any_profile(settings.triage_root, settings.scan_profiles[profile_id])
    assert isinstance(profile, CompositeProfile)
    return profile


def _member(profile: CompositeProfile, family: str) -> Any:
    return next(member for name, member in profile.members if name == family)


@pytest.mark.parametrize("new", COMPOSITES)
def test_the_composite_is_the_scan_mode_with_the_scoped_cwe_89_member(new: str):
    old, member_id, old_member_id = COMPOSITES[new]
    mine, theirs = _load(new), _load(old)
    assert mine.composition == theirs.composition
    assert [(f, m.profile_id, m.manifest_sha256) for f, m in mine.members if f != SQL] == [
        (f, m.profile_id, m.manifest_sha256) for f, m in theirs.members if f != SQL
    ]
    member, before = _member(mine, SQL), _member(theirs, SQL)
    assert (member.profile_id, before.profile_id) == (member_id, old_member_id)
    config, old_config = dict(member.configs["python"]), dict(before.configs["python"])
    assert config.pop("semgrep_target_selection") == "worker-controlled-v1"
    assert config.pop("review_scope") == "review-scope-v1"
    for key in ("config_id", "purpose"):
        del config[key], old_config[key]
    assert config == old_config
    assert member.configs["javascript"] == before.configs["javascript"]
    # The primary member already declares the scope for CWE-78 Python.
    assert mine.members[0][1].configs["python"]["review_scope"] == "review-scope-v1"
    assert scan_task.worst_case_seconds(mine) == scan_task.worst_case_seconds(theirs)


@pytest.mark.usefixtures("no_object_store")
@pytest.mark.parametrize("new", COMPOSITES)
def test_sql_units_in_test_code_leave_the_review_list_and_nothing_else_changes(
    client: TestClient, engine: Engine, new: str
):
    old = COMPOSITES[new][0]
    scoped, unscoped = sql_scope._scan(engine, new), sql_scope._scan(engine, old)
    assert client.get(f"/api/v1/scans/{scoped}").json()["status"] == "completed"
    sql_scope._same_scan_moving_twins(client, unscoped, scoped)
    outside = sql_scope._units(client, scoped, disposition="out_of_scope")
    assert outside and {u["path"] for u in outside} == {sql_scope.TEST_FILE}
    assert {u["analysis_family"] for u in outside} == {SQL}
    detail = client.get(f"/api/v1/scans/{scoped}/units/{outside[0]['id']}").json()
    assert detail["decision_id"] == "S1_OUTSIDE_REVIEW_SCOPE"
    read, old_read = (client.get(f"/api/v1/scans/{s}").json() for s in (scoped, unscoped))
    sql = next(f for f in read["families"] if f["family"] == SQL)
    old_sql = next(f for f in old_read["families"] if f["family"] == SQL)
    assert (sql["out_of_scope"], old_sql["out_of_scope"]) == (len(outside), 0)
    assert sql["review"] == old_sql["review"] - len(outside)
    assert sql["filtered"] == old_sql["filtered"] == 0


@pytest.mark.parametrize("new", COMPOSITES)
def test_the_cwe_78_family_decides_as_in_the_scan_mode(
    client: TestClient, engine: Engine, new: str
):
    old = COMPOSITES[new][0]
    scoped = command_scope._scan(engine, new, joern(HOSTNAME, SCRIPT))
    mode = command_scope._scan(engine, old, joern(HOSTNAME, SCRIPT))
    mine = command_scope._by_place(command_scope._units(client, scoped))
    theirs = command_scope._by_place(command_scope._units(client, mode))
    assert set(mine) == set(theirs)
    for place, unit in mine.items():
        assert (unit["unit_key"], unit["disposition"], unit["filter_rule"]) == (
            theirs[place]["unit_key"],
            theirs[place]["disposition"],
            theirs[place]["filter_rule"],
        )
    # The mode already moves the CWE-78 twins still under review out of scope; so does this one.
    assert any(unit["disposition"] == "out_of_scope" for unit in mine.values())
