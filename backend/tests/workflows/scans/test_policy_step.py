"""The safety-policy step and the evidence dossier, without the scan task.

Scripted tools at their boundary; the member's own entry point, the step, the providers and the
policy are the product's own code.

- The step decides every unit as the trial's cautious cell of the same member did.
- No removal without a traceable dossier: an emptied proof and an unrecorded step are refused.
- The log of a member's pass on the shared database is found where that pass writes it.
- Every unit of a composite result gets a dossier: those of a failed member and held ones too.
"""

from pathlib import Path
from types import SimpleNamespace
from typing import Any

from app.core.config import get_settings
from app.scanners import cells
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import SafetyPolicySpec, load_member_profile
from app.triage import dossier
from app.triage import evidence_providers as ep
from app.triage import safety_policy as sp
from app.workflows.scans import cell_core, policy_step
from app.workflows.scans.analysis import scan_language
from app.workflows.scans.families import CompositeResult, FamilyResult, HeldUnits
from app.workflows.scans.results import LanguageResult
from tests.workflows.scans.test_cell_core import ROOT, SNAPSHOT, pipeline, refuse, tree

SPEC = SafetyPolicySpec(version="shared-safety-v1", mode="cautious")
MEMBER = "profiles/command-injection-py-min-v0.1/profile.json"
CELL = "profiles/cells/cell-cwe78-python-minimal-v0.1/cell.json"
FAMILY = "command-injection"


def member_result(tmp_path: Path) -> tuple[Any, LanguageResult, Path, Path]:
    member = load_member_profile(ROOT, MEMBER)
    source, files = tree(tmp_path)
    output = tmp_path / "out"
    output.mkdir()
    ranked = scan_language(
        "python",
        profile=member,  # type: ignore[arg-type]
        settings=get_settings(),
        source=source,
        files=files,
        output=output,
        snapshot_sha256=SNAPSHOT,
        run_pipeline_fn=pipeline,
        invoke_fn=refuse,
    )
    return member, ranked, source, output


def step(member: Any, source: Path | None) -> policy_step.PolicyStep:
    return policy_step.PolicyStep(
        SPEC, members={FAMILY: member}, language="python", source=source, files=["app.py"]
    )


def by_line(result: LanguageResult) -> dict[int, dict[str, Any]]:
    lines = {unit["unit_id"]: unit["sink_span"]["startLine"] for unit in result.units}  # type: ignore[index]
    return {lines[a["unit_id"]]: a for a in result.assessments}


def test_the_step_decides_every_unit_as_the_trials_cautious_cell_did(tmp_path):
    member, ranked, source, output = member_result(tmp_path)
    assert {a["disposition"] for a in ranked.assessments} == {"review", "filtered"}
    plain = step(member, source).after_adjudication(FAMILY, ranked, output)
    cell = cells.load_cell(ROOT, CELL)
    through_cell = cell_core.apply_cell_decisions(
        ranked, cell, folder=output, source=source, files=["app.py"]
    )
    assert len(plain.assessments) == len(through_cell.assessments) > 0
    for mine, theirs in zip(plain.assessments, through_cell.assessments, strict=True):
        assert mine["disposition"] == theirs["disposition"]
        assert mine.get("policy_decision") == theirs.get("cell_policy")
        # The member's own record is never changed.
        assert mine["adjudication"] == theirs["adjudication"]
    decided = by_line(plain)
    # Line 5: a constant argument list starting a program no table names. Line 7: a literal
    # shell command. Both were filtered by the member's rules; neither stays filtered.
    assert {line: a["disposition"] for line, a in decided.items()} == dict.fromkeys(
        decided, "review"
    )
    assert decided[5]["policy_decision"]["code"] == sp.PROGRAM_NOT_CLASSIFIED
    assert decided[5]["adjudication"]["status"] == "filtered"
    assert "policy_decision" not in decided[8]


class Safe:
    """A provider that calls every filtered unit safe on evidence, whatever is stored."""

    name = "test-safe"

    def derive(
        self, assessment: Any, *, steps: Any, file_analysed: Any, context: Any = None
    ) -> sp.UnitEvidence:
        return sp.UnitEvidence(
            unit_id=assessment["unit_id"],
            rule_decision=sp.rule_decision_of(assessment),
            rules=sp.filtering_rules(assessment),
            state=sp.SAFE_ON_EVIDENCE,
            proof_stored=True,
            command_recorded=True,
            program_classified=True,
        )


def test_no_unit_is_removed_without_traceable_code_evidence_and_recorded_coverage(tmp_path):
    member, ranked, source, output = member_result(tmp_path)
    ep.register(FAMILY, "python", Safe())
    try:
        # With the member's stored proof (its constants, each with a line) the filter stands.
        stands = by_line(step(member, source).after_adjudication(FAMILY, ranked, output))
        assert stands[5]["disposition"] == "filtered"
        assert stands[5]["policy_decision"]["code"] == sp.SAFE
        # The same decision with the proof's places removed: nothing traces it to a line.
        emptied = [
            {**a, "adjudication": {**a["adjudication"], "evidence": []}} for a in ranked.assessments
        ]
        bare = LanguageResult(
            ranked.language, ranked.pipeline, ranked.tool_versions, ranked.units, emptied
        )
        refused = by_line(step(member, source).after_adjudication(FAMILY, bare, output))
        record = refused[5]["policy_decision"]
        assert refused[5]["disposition"] == "review"
        assert (record["decision"], record["code"], record["state"]) == (
            "kept",
            sp.EVIDENCE_NOT_TRACEABLE,
            sp.NOT_ENOUGH_EVIDENCE,
        )
        # A step the rule reads has no recorded status: the coverage behind the decision is
        # not known, so the unit is not removed either.
        steps = {k: v for k, v in ranked.pipeline.steps.items() if k != "semgrep-evidence"}
        unrecorded = LanguageResult(
            ranked.language,
            PipelineResult(
                status=ranked.pipeline.status,
                steps=steps,
                findings=ranked.pipeline.findings,
                codeql_query_files=None,
                codeql_pack_manifest=None,
            ),
            ranked.tool_versions,
            ranked.units,
            ranked.assessments,
        )
        kept = by_line(step(member, source).after_adjudication(FAMILY, unrecorded, output))
        assert kept[5]["disposition"] == "review"
        assert kept[5]["policy_decision"]["code"] == sp.COVERAGE_NOT_KNOWN
        # Every step the rule reads is complete, but another step of the member's run failed:
        # the coverage of the run behind the unit is not known, so it is not removed.
        broken = {
            name: ({**record, "status": "failed"} if name == "semgrep" else record)
            for name, record in ranked.pipeline.steps.items()
        }
        assert broken["semgrep-evidence"]["status"] == "completed"
        failed = LanguageResult(
            ranked.language,
            PipelineResult(
                status="partial",
                steps=broken,  # type: ignore[arg-type]
                findings=ranked.pipeline.findings,
                codeql_query_files=None,
                codeql_pack_manifest=None,
            ),
            ranked.tool_versions,
            ranked.units,
            ranked.assessments,
        )
        hook = step(member, source)
        blocked = by_line(hook.after_adjudication(FAMILY, failed, output))
        assert blocked[5]["disposition"] == "review"
        assert blocked[5]["policy_decision"]["code"] == sp.COVERAGE_NOT_KNOWN
        assert hook._coverage[blocked[5]["unit_id"]]["state"] == "failed"
        # A refused unit is never counted as filtered on evidence.
        for decided in (refused, kept, blocked):
            counts = policy_step.summary(SPEC, list(decided.values()))["counts"]
            assert "filtered_on_evidence" not in counts and counts["kept_by_policy"] >= 1
        assert sp.EVIDENCE_NOT_TRACEABLE in sp.KEPT_CODES
        assert sp.COVERAGE_NOT_KNOWN in sp.KEPT_CODES
    finally:
        ep.unregister(FAMILY, "python")


def test_the_log_of_a_pass_on_the_shared_database_is_read_where_the_pass_writes_it(
    tmp_path, monkeypatch
):
    """A non-primary member's folder is `<output>/families/<family>`; its CodeQL pass writes
    `<output>/codeql-<family>.sarif`. A partial pass must be read there, not taken as unknown."""
    output = tmp_path / "python"
    folder = output / "families" / "path-traversal"
    folder.mkdir(parents=True)
    (output / "codeql-path-traversal.sarif").write_text("{}", encoding="utf-8")
    asked: list[Path] = []

    def reading(path: Path, **kwargs: Any) -> Any:
        asked.append(path)
        state = {"app.py": "analysed", "other.py": "failed"}
        return SimpleNamespace(coverage=SimpleNamespace(state=lambda name: state[name]))

    monkeypatch.setattr(policy_step, "read_run_file", reading)
    units = [
        {"unit_id": "u1", "path": "app.py", "raw_finding_ids": [], "sink_span": {"startLine": 2}},
        {"unit_id": "u2", "path": "other.py", "raw_finding_ids": [], "sink_span": {"startLine": 3}},
    ]
    kept = {"status": "kept", "rules": [], "kept_because": ["evidence_query_still_reports_flow"]}
    assessments = [
        {
            "unit_id": unit["unit_id"],
            "disposition": "review",
            "adjudication": kept,
            "priority": "P1",
        }
        for unit in units
    ]
    result = LanguageResult(
        "python",
        PipelineResult(
            status="partial",
            steps={"codeql-create": {"status": "completed"}, "codeql": {"status": "partial"}},
            findings=[],
            codeql_query_files=None,
            codeql_pack_manifest=None,
        ),
        {},
        units,  # type: ignore[arg-type]
        assessments,
    )
    hook = policy_step.PolicyStep(SPEC, members={}, language="python", source=None)
    hook.after_adjudication("path-traversal", result, folder)
    assert set(asked) == {output / "codeql-path-traversal.sarif"} and len(asked) == 1
    assert hook._coverage["u1"] == {
        "state": "partial",
        "steps": {"codeql-create": "completed", "codeql": "partial"},
        "files": {"codeql": "analysed"},
        "file_complete": True,
    }
    assert hook._coverage["u2"]["files"] == {"codeql": "failed"}
    assert hook._coverage["u2"]["file_complete"] is False


def test_every_unit_of_a_composite_result_gets_a_dossier(tmp_path):
    member, ranked, source, output = member_result(tmp_path)
    hook = step(member, source)
    decided = hook.after_adjudication(FAMILY, ranked, output)
    held_unit = {
        "unit_id": "held-1",
        "path": "views.py",
        "raw_finding_ids": ["codeql-ssrf:0:0"],
        "reported_region": {"startLine": 12},
        "tools": ["codeql"],
    }
    held_assessment = {
        "unit_id": "held-1",
        "disposition": "review",
        "priority": "U",
        "reason": "the member failed",
        "adjudication": {"status": "kept", "rules": [], "kept_because": ["not_ranked"]},
    }
    finding = {
        "raw_id": "codeql-ssrf:0:0",
        "tool": "codeql",
        "rule_id": "py/full-ssrf",
        "reported_path": "views.py",
        "reported_region": {"startLine": 12},
    }
    steps = {
        name: {**record, "kind": "detection", "serves": [FAMILY]}
        for name, record in ranked.pipeline.steps.items()
    }
    steps["codeql-ssrf"] = {"status": "failed", "kind": "detection", "serves": ["ssrf"]}
    composite = CompositeResult(
        language="python",
        status="partial",
        steps=steps,
        findings=[*ranked.pipeline.findings, finding],  # type: ignore[list-item]
        classification=[],
        families=[
            FamilyResult(FAMILY, member.profile_id, "completed", None, decided, []),
            FamilyResult("ssrf", "ssrf-v0.1", "failed", "RuntimeError: codeql", None, []),
        ],
        held=[HeldUnits("ssrf", [held_unit], [held_assessment])],  # type: ignore[list-item]
        conservation={},
    )
    done = hook.with_dossiers(composite)
    ranked_part = done.families[0].result
    assert ranked_part is not None and done.families[1].result is None
    stored = [*ranked_part.assessments, *done.held[0].assessments]
    assert len(stored) == len(decided.assessments) + 1
    for assessment in stored:
        record = assessment["dossier"]
        assert record["schema"] == dossier.SCHEMA and set(dossier.PARTS) <= set(record)
        for part in ("sources", "location", "code_evidence", "coverage", "priority", "decision"):
            assert dossier.present(record, part), (assessment["unit_id"], part)
    held = done.held[0].assessments[0]["dossier"]
    assert (held["family"], held["member"]) == ("ssrf", None)
    assert held["sources"] == [
        {
            "raw_id": "codeql-ssrf:0:0",
            "tool": "codeql",
            "rule_id": "py/full-ssrf",
            "origin": "upstream",
            "kind": "flow",
            "audit_oriented": None,
            "query": None,
        }
    ]
    # The step never saw this unit: the language's steps, with the failed pass, are its coverage
    # and no file state is claimed.
    assert held["coverage"]["state"] == "failed" and held["coverage"]["file_complete"] is None
    assert held["coverage"]["steps"]["codeql-ssrf"] == "failed"
    assert held["decision"]["policy"]["code"] == "rule_kept"
    assert held["conditions"] == [] and held["assumptions"] == []
    # A unit the policy kept against the rule's proposal says so in parts 4, 5 and 8.
    kept = next(
        a["dossier"]
        for a in ranked_part.assessments
        if a["dossier"]["decision"]["differs_from_rule_proposal"]
    )
    assert kept["decision"]["rule_proposal"]["decision"] == "filter"
    assert kept["decision"]["final"] == "review"
    assert dossier.present(kept, "conditions")
    assert any(item["kind"] in dossier.PROOF_KINDS for item in kept["code_evidence"])
    assert all(item["path"] == "app.py" for item in kept["code_evidence"])


def test_a_rule_identifier_loses_the_scans_work_folder_and_keeps_its_origin():
    work = "tmp.scan-c2475a5c-691f-4e10-8f0e-64d4f9fca2ef-z97wo9sy."
    assert (
        dossier.rule_name(work + "python.subprocess-shell-true") == "python.subprocess-shell-true"
    )
    assert dossier.rule_name("py/command-line-injection") == "py/command-line-injection"
    assert dossier.rule_name(None) is None
    assert dossier.origin_of("st/cwe-78-py/wrapper-call-site") == "project"
    assert dossier.origin_of("javascript.st-js-promisified-exec") == "project"
    assert dossier.origin_of("B603") == "upstream"
    assert dossier.origin_of("py/sql-injection") == "upstream"
