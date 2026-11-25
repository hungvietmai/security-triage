"""sql-call-site-v3: a B608 alert v2 leaves alone joins the CodeQL or Semgrep unit at that point.

On one synthetic module, through `detection.keep_detected_v2` and the real locators:

- line 3: Semgrep reports the query expression inside `pd.read_sql_query(...)`, a call the
  locator does not know, and Bandit reports the string that starts it: the same expression, so v3
  puts both alerts in Semgrep's unit;
- lines 5-6: the query is assigned to `statement` and run by `cur.execute(statement)` (a located
  call Semgrep reports); `statement` is bound again later, so v2 does not link it, but its one
  definition reaches that one call, so v3 joins the call's unit;
- lines 10-12: the query is appended to (`+=`) before it runs: v3 leaves the B608 alert alone.

v2 is unchanged; every raw ID stays in exactly one unit; a joined unit keeps its v2 identity.
"""

from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.workflows.scans.detection import LINKED_RULES, keep_detected_v2
from app.workflows.scans.sql_points import (
    APPENDED,
    CONSUMER_CALL,
    SAME_EXPRESSION,
    SEVERAL_PARTNERS,
)
from app.workflows.scans.sql_sites import LINK_LOCATOR_VERSION, locate_all, locate_all_strings
from tests.workflows.scans.test_review_scope_scan import _scan, _units
from tests.workflows.scans.test_scan_modes import (
    _load,
    _member,
    _sql,
    no_object_store,  # noqa: F401
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

SOURCE = (
    "import pandas as pd\n"
    "def tasks(workflow_id, db):\n"
    "    return pd.read_sql_query(\"SELECT * FROM t WHERE id='%s'\" % workflow_id, db)\n"
    "def check(cur, table):\n"
    "    statement = \"SELECT c FROM cols WHERE t = '{}'\".format(table)\n"
    "    cur.execute(statement)\n"
    '    statement = "SELECT 1"\n'
    "    cur.execute(statement)\n"
    "def grow(cur, where):\n"
    '    sql = "SELECT * FROM t WHERE {}".format(where)\n'
    '    sql += " LIMIT 1"\n'
    "    cur.execute(sql)\n"
)
LINES = SOURCE.splitlines()
RULES = {"B608": ["CWE-89"], "tainted-sql-string": ["CWE-89"], "py/sql-injection": ["CWE-89"]}
SEMGREP = "semgrep-sql-injection"
BANDIT = "bandit-sql-injection"


def _region(line: int, text: str) -> dict[str, int]:
    column = LINES[line - 1].index(text) + 1
    end = column + len(text)
    return {"startLine": line, "startColumn": column, "endLine": line, "endColumn": end}


def _alert(raw_id: str, tool: str, rule: str, region: dict[str, int]) -> dict[str, Any]:
    return {
        "raw_id": raw_id,
        "tool": tool,
        "snapshot_sha256": "0" * 64,
        "rule_id": rule,
        "reported_path": "db.py",
        "reported_region": region,
        "reported_cwes": ["CWE-89"],
        "message": "sql",
        "sink_identity": None,
        "mapping_status": "unresolved",
        "technical_verdict": "unresolved",
        "scope_verdict": "unresolved",
        "raw_result": {},
    }


# What Semgrep's tainted-sql-string reports on line 3: the whole query expression.
QUERY3 = _region(3, "\"SELECT * FROM t WHERE id='%s'\" % workflow_id")
ALERTS = [
    _alert(f"{SEMGREP}:0:0", "semgrep", "tainted-sql-string", QUERY3),
    _alert(f"{SEMGREP}:0:1", "semgrep", "tainted-sql-string", _region(6, "statement")),
    _alert(f"{SEMGREP}:0:2", "semgrep", "tainted-sql-string", _region(12, "sql")),
    _alert(f"{BANDIT}:0:0", "bandit", "B608", _region(3, "\"SELECT * FROM t WHERE id='%s'\"")),
    _alert(f"{BANDIT}:0:1", "bandit", "B608", _region(5, "\"SELECT c FROM cols WHERE t = '{}'\"")),
    _alert(f"{BANDIT}:0:2", "bandit", "B608", _region(10, '"SELECT * FROM t WHERE {}"')),
]


def _merge(
    alerts: list[dict[str, Any]], same_point: bool
) -> tuple[list[Any], list[dict[str, Any]]]:
    sources = {"db.py": SOURCE}
    sites, unparsed = locate_all(sources)
    assert not unparsed
    return keep_detected_v2(
        alerts,
        snapshot_sha256="0" * 64,
        family="sql-injection",
        rules=RULES,
        canonical_of=lambda finding: str(finding["rule_id"]),
        sites=sites,
        priority="U",
        complete=True,
        provenance={},
        strings=locate_all_strings(sources),
        link_rules=LINKED_RULES,
        locator=LINK_LOCATOR_VERSION,
        same_point=same_point,
        sources=sources if same_point else None,
    )


def _sets(units: list[Any]) -> list[list[str]]:
    return sorted(sorted(u["raw_finding_ids"]) for u in units)


def _evidence(assessments: list[dict[str, Any]], raw_id: str) -> dict[str, Any]:
    found = [e for a in assessments for e in a["finding_evidence"] if e["raw_id"] == raw_id]
    assert len(found) == 1
    return dict(found[0])


def test_v2_leaves_the_three_bandit_alerts_alone():
    units, assessments = _merge(ALERTS, same_point=False)
    assert len(units) == 6
    assert all("same_point" not in e for a in assessments for e in a["finding_evidence"])
    assert all("same_point_linked" not in a["predicate_values"] for a in assessments)


def test_v3_joins_the_same_expression_and_the_one_consumer_call():
    v2, _ = _merge(ALERTS, same_point=False)
    v3, assessments = _merge(ALERTS, same_point=True)
    assert _sets(v3) == sorted(
        [
            sorted([f"{SEMGREP}:0:0", f"{BANDIT}:0:0"]),
            sorted([f"{SEMGREP}:0:1", f"{BANDIT}:0:1"]),
            [f"{SEMGREP}:0:2"],
            [f"{BANDIT}:0:2"],
        ]
    )
    # Every raw ID in exactly one unit.
    placed = sorted(r for u in v3 for r in u["raw_finding_ids"])
    assert placed == sorted(a["raw_id"] for a in ALERTS)
    # A joined unit keeps the identity, region and status of its v2 unit; the others are v2's.
    v2_by_id = {u["unit_id"]: u for u in v2}
    for unit in v3:
        old = v2_by_id[unit["unit_id"]]
        assert unit["reported_region"] == old["reported_region"]
        assert unit["mapping_status"] == old["mapping_status"]
    expression = _evidence(assessments, f"{BANDIT}:0:0")["same_point"]
    assert expression["kind"] == SAME_EXPRESSION
    assert expression["partners"] == [f"{SEMGREP}:0:0"]
    call = _evidence(assessments, f"{BANDIT}:0:1")["same_point"]
    consumer = call["consumer"]
    assert call["kind"] == CONSUMER_CALL
    assert (consumer["callee"], consumer["variable"]) == ("cur.execute", "statement")
    assert consumer["span"]["startLine"] == 6
    alone = _evidence(assessments, f"{BANDIT}:0:2")["same_point"]
    assert alone["reason"] == APPENDED and "partners" not in alone
    joined = [a for a in assessments if a["predicate_values"]["same_point_linked"]]
    assert len(joined) == 2
    for assessment in joined:
        assert "Cảnh báo Bandit B608" in assessment["reason"]
    mappings = {m["raw_id"]: m for u in v3 for m in u["mappings"]}
    assert mappings[f"{BANDIT}:0:0"]["mapping_method"] == "explicit_link"
    assert mappings[f"{BANDIT}:0:1"]["mapping_status"] == "mapped"


def test_two_units_at_the_same_point_leave_the_bandit_alert_alone():
    codeql = _alert("codeql-sql-injection:0:0", "codeql", "py/sql-injection", QUERY3)
    units, assessments = _merge([*ALERTS, codeql], same_point=True)
    alone = _evidence(assessments, f"{BANDIT}:0:0")["same_point"]
    assert alone["reason"] == SEVERAL_PARTNERS
    assert [f"{BANDIT}:0:0"] in _sets(units)


def test_v0_17_differs_from_v0_16_only_by_the_cwe89_unit_merge():
    mine, theirs = _load("multi-cwe-v0.17"), _load("multi-cwe-v0.16")
    assert [(f, m.profile_id) for f, m in mine.members if f != "sql-injection"] == [
        (f, m.profile_id) for f, m in theirs.members if f != "sql-injection"
    ]
    member, before = _member(mine, "sql-injection"), _member(theirs, "sql-injection")
    assert (member.unit_merge, before.unit_merge) == ("sql-call-site-v3", "sql-call-site-v2")
    assert member.configs == before.configs and member.rules == before.rules


@pytest.mark.usefixtures("no_object_store")
def test_a_scan_without_a_same_point_alert_keeps_every_v0_16_unit(client: TestClient, engine):
    old, new = _scan(engine, "multi-cwe-v0.16"), _scan(engine, "multi-cwe-v0.17")
    before = {u["unit_key"]: u for u in _units(client, old)}
    after = {u["unit_key"]: u for u in _units(client, new)}
    assert before.keys() == after.keys()
    for key, unit in after.items():
        old_unit = before[key]
        assert (unit["tools"], unit["disposition"]) == (old_unit["tools"], old_unit["disposition"])
    sql = _sql(client.get(f"/api/v1/scans/{new}/compare/{old}").json())
    assert sql["unchanged"] == sql["scan_units"] == sql["baseline_units"]
    assert (sql["new"], sql["merged"], sql["removed"]) == ([], [], [])
