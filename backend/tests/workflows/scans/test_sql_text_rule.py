"""Rule G10 in a scan: multi-cwe-v0.25 is multi-cwe-v0.24 whose CWE-89 member also filters.

`sql-injection-v0.9` reads the config files of `sql-injection-v0.7` and adds an evidence pack. The
scan holds db.py of test_sql_multitool and store.py, whose five lines Bandit reports as B608:

- line 3: the one value goes through `%d`; the evidence query confirms it -> filtered by G10;
- line 4: a parameter goes through `%s` -> kept, not proven;
- line 5: a module constant; the proof holds but the evidence query is silent -> kept, not
  confirmed;
- line 6: the text is appended to a list -> kept, not proven (the hole of the gated version);
- line 7: literals only, confirmed by the evidence query -> kept: that reason may not filter.

tests/test_store.py is a copy: G10 decides first, the review scope moves only what is still under
review. Units, alerts and keys are those of multi-cwe-v0.24; only G10's decisions differ.
"""

import dataclasses
import hashlib
import json
import shutil
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners.profile import DetectionProfile, ProfileError, load_member_profile
from app.triage.sql_text_evidence import FILTERED_DECISION, SQL_TEXT_ADJUDICATION_VERSION
from app.workflows.scans import task as scan_task
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _never_invoked
from tests.workflows.scans.test_families import STEP, _finding
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_scan_modes import (
    LINE3,
    LITERAL5,
    ModeTools,
    _load,
    _member,
    no_object_store,  # noqa: F401
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_sql_multitool import FILES, LINE4, LINE7

NEW, OLD = "multi-cwe-v0.25", "multi-cwe-v0.24"
SQL = "sql-injection"
RULE = "G10_SQL_TEXT_NOT_DATA"
CONTROL, EVIDENCE = "st/cwe-89-py/sql-text-examined", "st/cwe-89-py/sql-text-not-data"
EVIDENCE_PASS = "codeql-evidence-sql-injection"
STORE, TEST_STORE = "store.py", "tests/test_store.py"
# The expression each B608 alert of store.py reports, by line.
EXPRESSIONS = {
    3: "'SELECT * FROM items LIMIT %d' % limit",
    4: "'SELECT * FROM items WHERE name = \"%s\"' % name",
    5: "'SELECT * FROM ' + TABLE + ' WHERE id = ?'",
    6: "'DELETE FROM items WHERE id < %d' % limit",
    7: "'SELECT * FROM items ' + 'WHERE id = ?'",
}
STORE_SOURCE = (
    "TABLE = 'items'\n"
    "def page(cur, limit, name, log):\n"
    f"    cur.execute({EXPRESSIONS[3]})\n"
    f"    cur.execute({EXPRESSIONS[4]})\n"
    f"    cur.execute({EXPRESSIONS[5]}, (1,))\n"
    f"    log.append({EXPRESSIONS[6]})\n"
    f"    cur.execute({EXPRESSIONS[7]}, (1,))\n"
)
ALL_FILES = {**FILES, STORE: STORE_SOURCE, TEST_STORE: STORE_SOURCE}


def _region(line: int) -> dict[str, Any]:
    text = EXPRESSIONS[line]
    column = STORE_SOURCE.splitlines()[line - 1].index(text) + 1
    return {
        "startLine": line,
        "startColumn": column,
        "endLine": line,
        "endColumn": column + len(text),
    }


def _at(path: str, raw_id: str, tool: str, rule: str, line: int) -> Any:
    finding = _finding(raw_id, tool, rule, _region(line), ["CWE-89"])
    finding["reported_path"] = path
    return finding


@dataclasses.dataclass
class TextTools(ModeTools):
    """ModeTools, plus Bandit's alerts in store.py and its copy, and the evidence pass."""

    evidence_pass: str = "completed"
    examined: tuple[int, ...] = (3, 4, 5, 6, 7)
    confirmed: tuple[int, ...] = (3, 7)

    def member_pass(self, tool: str, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        record, found, complete = super().member_pass(tool, **kwargs)
        if tool != "bandit":
            return record, found, complete
        name = kwargs["name"]
        extra = [
            _at(path, f"{name}:0:{len(found) + offset * len(EXPRESSIONS) + index}", name, "B608", n)
            for offset, path in enumerate((STORE, TEST_STORE))
            for index, n in enumerate(EXPRESSIONS)
        ]
        for finding in extra:
            finding["tool"] = "bandit"
        found = found + extra
        return {**record, "raw_findings": len(found)}, found, complete

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        name = kwargs["name"]
        if name != EVIDENCE_PASS:
            return super().analyze(**kwargs)
        assert kwargs["query_pack"].as_posix().endswith("rules/codeql/sql-text-evidence-py-v0.1")
        assert sorted(kwargs["queries"]) == [
            "queries/SqlTextExamined.ql",
            "queries/SqlTextNotData.ql",
        ]
        assert kwargs["timeout_seconds"] == 120
        if self.evidence_pass == "failed":
            raise RuntimeError("Evidence queries produced no SARIF output")
        found = [
            _at(path, f"{name}:{run}:{index}", name, rule, line)
            for run, (rule, lines) in enumerate(
                ((CONTROL, self.examined), (EVIDENCE, self.confirmed))
            )
            for index, (path, line) in enumerate(
                (path, line) for path in (STORE, TEST_STORE) for line in lines
            )
        ]
        (kwargs["output"] / f"{name}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
        return {**STEP, "status": "completed", "raw_findings": len(found)}, found, True


def _tools(**options: Any) -> TextTools:
    return TextTools(bandit_regions=(LINE4, LITERAL5, LINE7, LINE3), **options)


def _scan(engine: Engine, profile: str, tools: TextTools | None = None) -> str:
    storage = FakeStorage()
    archive = fixed_archive(ALL_FILES)
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="SQL text")
        session.add(project)
        session.flush()
        snapshot = SourceSnapshot(
            project_id=project.id,
            bucket="sources",
            object_key="snapshots/s.tgz",
            sha256=hashlib.sha256(archive).hexdigest(),
            status="ready",
        )
        session.add(snapshot)
        session.flush()
        scan = Scan(snapshot_id=snapshot.id, config={"profile": profile})
        session.add(scan)
        session.commit()
        scan_id = scan.id
    tools = tools or _tools()
    scan_task.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=tools.pipeline,
        invoke_fn=_never_invoked,
        analyze_fn=tools.analyze,
        pass_fn=tools.member_pass,
    )
    return str(scan_id)


def _units(client: TestClient, scan_id: str, **query: str) -> list[dict[str, Any]]:
    response = client.get(f"/api/v1/scans/{scan_id}/units", params={"size": 100, **query})
    assert response.status_code == 200
    return list(response.json()["items"])


def _store_units(client: TestClient, scan_id: str, path: str = STORE) -> dict[int, dict[str, Any]]:
    """The scan's CWE-89 units of `path`, each with its detail, by line."""
    found = {}
    for unit in _units(client, scan_id):
        if unit["analysis_family"] == SQL and unit["path"] == path:
            detail = client.get(f"/api/v1/scans/{scan_id}/units/{unit['id']}").json()
            found[unit["start_line"]] = {**unit, **detail}
    return found


def _kept(unit: dict[str, Any]) -> list[str]:
    return list(unit["adjudication"]["kept_because"])


def test_the_composite_is_the_deep_mode_with_the_filtering_cwe_89_member():
    mine, theirs = _load(NEW), _load(OLD)
    assert mine.composition == theirs.composition
    assert [(f, m.profile_id, m.manifest_sha256) for f, m in mine.members if f != SQL] == [
        (f, m.profile_id, m.manifest_sha256) for f, m in theirs.members if f != SQL
    ]
    member, before = _member(mine, SQL), _member(theirs, SQL)
    assert (member.profile_id, before.profile_id) == ("sql-injection-v0.9", "sql-injection-v0.7")
    # Detection is the old member's: the same config files, rules and merge.
    assert member.configs == before.configs
    assert (member.rules, member.unit_merge) == (before.rules, before.unit_merge)
    assert before.evidence is None
    evidence = member.evidence
    assert evidence is not None
    assert (evidence.rule, evidence.languages, evidence.filterable_rules) == (
        RULE,
        ("python",),
        ("B608",),
    )
    assert (evidence.control_rule, evidence.evidence_rule) == (CONTROL, EVIDENCE)
    worst = scan_task.worst_case_seconds(mine)
    assert worst == scan_task.worst_case_seconds(theirs) + 120
    assert worst < scan_task.SOFT_TIME_LIMIT < scan_task.TIME_LIMIT


def test_a_schema_2_member_may_name_an_evidence_pack_only_for_rule_g10_and_python(tmp_path):
    root = get_settings().triage_root
    manifest = json.loads(
        (root / "profiles/sql-injection-v0.9/profile.json").read_text(encoding="utf-8")
    )
    for change in ({"rule": "G6_JS_SERVER_CHOSEN_PATH"}, {"languages": ["javascript"]}):
        work = tmp_path / next(iter(change))
        for path in manifest["files"]:
            target = work / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / path, target)
        changed = {**manifest, "evidence": {**manifest["evidence"], **change}}
        target = work / "profiles/sql-injection-v0.9/profile.json"
        target.write_text(json.dumps(changed), encoding="utf-8")
        with pytest.raises(ProfileError, match="schema-2 detection profile"):
            load_member_profile(work, "profiles/sql-injection-v0.9/profile.json")
    loaded = load_member_profile(root, "profiles/sql-injection-v0.9/profile.json")
    assert isinstance(loaded, DetectionProfile)


@pytest.mark.usefixtures("no_object_store")
def test_g10_filters_what_both_sources_prove_and_keeps_the_rest_with_its_reason(
    client: TestClient, engine: Engine
):
    new, old = _scan(engine, NEW), _scan(engine, OLD)
    assert client.get(f"/api/v1/scans/{new}").json()["status"] == "completed"
    before = {u["unit_key"]: u for u in _units(client, old)}
    after = {u["unit_key"]: u for u in _units(client, new)}
    # The same units and alerts; only G10's decisions differ.
    assert set(before) == set(after)
    changed = set()
    for key, unit in after.items():
        assert (unit["path"], unit["tools"], unit["analysis_family"]) == (
            before[key]["path"],
            before[key]["tools"],
            before[key]["analysis_family"],
        )
        if unit["disposition"] != before[key]["disposition"]:
            changed.add((unit["path"], unit["start_line"], unit["disposition"]))
    # Line 3 is filtered in both files: in tests/ it was out of scope, and G10 decides first.
    assert changed == {(STORE, 3, "filtered"), (TEST_STORE, 3, "filtered")}

    units = _store_units(client, new)
    assert sorted(units) == [3, 4, 5, 6, 7]
    filtered = units[3]
    assert (filtered["disposition"], filtered["filter_rule"]) == ("filtered", RULE)
    assert (filtered["decision_id"], filtered["evidence_state"]) == (FILTERED_DECISION, "refuted")
    assert filtered["tools"] == ["bandit"]
    record = filtered["adjudication"]
    assert (record["version"], record["rules"]) == (SQL_TEXT_ADJUDICATION_VERSION, [RULE])
    evidence = record["evidence"][0]
    assert evidence["pass"] == EVIDENCE_PASS and evidence["evidence_status"] == "completed"
    assert evidence["refuted_raw_ids"] and len(evidence["evidence_raw_ids"]) == 1
    proof = evidence["proofs"][0]["proof"]
    assert (proof["reason"], proof["used"]) == ("values_not_data", ["literal", "numeric"])
    assert proof["expression"] == _region(3)
    # The reason no longer says the family has no filter condition.
    assert "chưa có điều kiện gạn" not in filtered["reason"]
    assert "chưa có điều kiện lọc" not in filtered["reason"]
    # The API serves the stored "Đã gạn" as "Đã lọc" (app.workflows.scans.terms).
    assert "Đã lọc khỏi danh sách rà chính" in filtered["reason"]

    assert _kept(units[4]) == ["sql_text_not_proven"]
    assert units[4]["adjudication"]["examined"]["proofs"][0]["not_proven"] == "parameter"
    assert _kept(units[5]) == ["sql_text_not_confirmed_by_second_source"]
    assert _kept(units[6]) == ["sql_text_not_proven"]
    assert (
        units[6]["adjudication"]["examined"]["proofs"][0]["not_proven"]
        == "destination_container_method"
    )
    assert _kept(units[7]) == ["sql_text_proven_for_a_reason_that_does_not_filter"]
    for line in (4, 5, 6, 7):
        assert (units[line]["disposition"], units[line]["evidence_state"]) == (
            "review",
            "insufficient",
        )
        assert units[line]["filter_rule"] is None

    # A unit holding a CodeQL or Semgrep alert is never G10's to decide.
    others = [
        u
        for u in _units(client, new)
        if u["analysis_family"] == SQL and u["path"] == "db.py" and u["tools"] != ["bandit"]
    ]
    assert others
    for unit in others:
        detail = client.get(f"/api/v1/scans/{new}/units/{unit['id']}").json()
        assert detail["adjudication"]["kept_because"] == ["rule_without_sql_text_evidence"]

    # In tests/: the unit G10 filtered keeps that record; the others leave by scope, as before.
    twins = _store_units(client, new, TEST_STORE)
    assert (twins[3]["disposition"], twins[3]["decision_id"]) == ("filtered", FILTERED_DECISION)
    assert {twins[line]["disposition"] for line in (4, 5, 6, 7)} == {"out_of_scope"}

    read, old_read = (client.get(f"/api/v1/scans/{s}").json() for s in (new, old))
    sql = next(f for f in read["families"] if f["family"] == SQL)
    old_sql = next(f for f in old_read["families"] if f["family"] == SQL)
    assert (sql["filtered"], old_sql["filtered"]) == (2, 0)
    assert sql["review"] == old_sql["review"] - 1
    assert sql["out_of_scope"] == old_sql["out_of_scope"] - 1


@pytest.mark.parametrize(
    ("options", "reason", "state"),
    [
        ({"evidence_pass": "failed"}, "evidence_step_failed", "unavailable"),
        ({"bandit_pass": "partial"}, "run_incomplete", "unavailable"),
        ({"examined": (4, 5, 6, 7)}, "sql_text_query_did_not_examine_this_text", "insufficient"),
        ({"confirmed": (7,)}, "sql_text_not_confirmed_by_second_source", "insufficient"),
    ],
)
def test_nothing_is_filtered_without_a_complete_run_and_both_queries(
    client: TestClient, engine: Engine, options: dict[str, Any], reason: str, state: str
):
    scan_id = _scan(engine, NEW, _tools(**options))
    unit = _store_units(client, scan_id)[3]
    assert (unit["disposition"], unit["filter_rule"]) == ("review", None)
    assert reason in _kept(unit)
    assert unit["evidence_state"] == state
    read = client.get(f"/api/v1/scans/{scan_id}").json()
    assert next(f for f in read["families"] if f["family"] == SQL)["filtered"] == 0


def test_a_filtered_result_stays_in_the_sarif_export_with_its_rule(
    client: TestClient, engine: Engine
):
    scan_id = _scan(engine, NEW)
    key = _store_units(client, scan_id)[3]["unit_key"]
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    marked = [
        result
        for run in sarif["runs"]
        for result in run["results"]
        if result["properties"]["securityTriage"].get("unitKey") == key
    ]
    assert len(marked) == 1
    triage = marked[0]["properties"]["securityTriage"]
    assert triage["disposition"] == "filtered"
    assert marked[0]["ruleId"] == "B608"
    assert triage["filterRule"] == RULE
    assert marked[0]["suppressions"]
