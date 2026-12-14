"""CF-10: `command-injection-js-min-v0.2` and `minimal-v0.3` against their predecessors.

A located JavaScript call whose argument list holds a comment, a string or a regular expression
with a bracket (the reviewer's `cp.exec(req.query.cmd /* ) */, done)`) is left out by sink reader
v1: the member's run becomes partial, the call's alerts fall apart into units of their own, and
under `minimal-v0.2` both go to the reference list. The new member reads the locator's output with
reader v2 (`javascript_locator: javascript-sinks-v2`); `minimal-v0.3` is `minimal-v0.2` with that
member. The old member and `minimal-v0.2` must keep the old (partial) result, for reproducibility.

Reader v2 can turn a partial run complete, and an alert inside a callback is still attributed to
the enclosing located call (not fixed). So reader v2 is refused, when a profile is loaded and
again before the reader runs, on any config whose rules could filter.

Tools are scripted at their process boundary; snapshot handling, the locator's reader, the merge,
rule claims, the priority policy, adjudication, the scope and list steps, the safety-policy step,
the dossiers, persistence and the API are the product's own code. The sources are synthetic.
"""

import dataclasses
import hashlib
import json
import shutil
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners import eslint
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import (
    CompositeProfile,
    ProfileError,
    ScanProfile,
    check_javascript_locator,
    load_composite_profile,
    load_profile,
)
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage import sinks_javascript, sinks_javascript_v2
from app.workflows.scans import task as scan_module
from app.workflows.scans.analysis import scan_language
from app.workflows.scans.families import FAMILY_OF_PROFILE
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_families import STEP
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

ROOT = get_settings().triage_root
OLD_MEMBER, MEMBER = "command-injection-js-min-v0.1", "command-injection-js-min-v0.2"
OLD_COMPOSITE, COMPOSITE = "minimal-v0.2", "minimal-v0.3"
MANIFESTS = {
    name: f"profiles/{name}/profile.json" for name in (OLD_MEMBER, MEMBER, OLD_COMPOSITE, COMPOSITE)
}
PREDECESSOR_HASHES = {
    OLD_MEMBER: "d7739e359fedbe389c1cabde472bebd76c74c1f37b0e367c01e99e98cc797302",
    OLD_COMPOSITE: "676de2fdddc7456d554c9155aefd75f40f6cd86e4983c87eb7a3a7b3940474d0",
}
# Reader v1, which every profile without the key reads with: byte for byte as at the release tag.
V1_READER = "backend/app/triage/sinks_javascript.py"
V1_READER_SHA256 = "96f0bf2bbb3ee1689938260937ca0a943a0756385cd7c7ea26eba9dfc39279d3"
# Reader v2 after the differential check against @babel/parser of 2026-12-15 (cf10 doc section 13;
# before: c8b7776b..., section 12): the reader of the default minimal-v0.3.
# Changing it changes what the default profile reports; record the change and update this pin.
V2_READER_SHA256 = "0b244270d5cc8bcb6c06e9cfc58c8e07eea7b8094d4bfb4c597bc1d7d948b6f3"
FAMILY = "command-injection"
PATH_FAMILY = "path-traversal"
G6 = "G6_JS_SERVER_CHOSEN_PATH"
# The reviewer's inputs (Codex checks 5, 6, 8) and the shapes asked for, each a located call whose
# argument `req.query.cmd` a Semgrep audit rule reports and whose whole span ESLint reports.
CALLS = [
    "cp.exec(req.query.cmd /* ) */, done)",
    "cp.exec(req.query.cmd /* ( */, done)",
    "cp.exec(req.query.cmd /* \") ' */, done)",
    'cp.exec(req.query.cmd.replace(/[)]/g, ""), done)',
    "cp.exec(`${req.query.cmd} ${`)`}`, done)",
    "cp.exec(req.query.cmd // )\n    , done)",
    "cp.exec(build(req.query.cmd /* ) */), done)",
    "(0, cp.exec)(req.query.cmd /* ) */, done)",
    # Review of 15/12: an optional call keeps its sink kind and the shell-command role.
    "cp.exec?.(req.query.cmd /* ) */, done)",
]
TAINTED = "req.query.cmd"


# ----------------------------------------------------------------------------- scripted tools


def _position(source: str, offset: int) -> dict[str, int]:
    before = source[:offset]
    return {
        "line": before.count("\n") + 1,
        "col": len(before.rsplit("\n", 1)[-1]) + 1,
        "offset": offset,
    }


def _region(source: str, text: str, after: int = 0) -> dict[str, int]:
    offset = source.index(text, after)
    start, end = _position(source, offset), _position(source, offset + len(text))
    return {
        "startLine": start["line"],
        "startColumn": start["col"],
        "endLine": end["line"],
        "endColumn": end["col"],
    }


def _finding(raw_id: str, rule_id: str, region: Any, snapshot: str, tool: str = "") -> Any:
    return {
        "raw_id": raw_id,
        "tool": tool or raw_id.split(":")[0],
        "snapshot_sha256": snapshot,
        "rule_id": rule_id,
        "reported_path": "index.js",
        "reported_region": region,
        "reported_cwes": ["cwe-022"] if rule_id == "js/path-injection" else ["CWE-78"],
        "message": "command injection",
        "sink_identity": None,
        "mapping_status": "unresolved",
        "technical_verdict": "unresolved",
        "scope_verdict": "unresolved",
        "raw_result": {},
    }


@dataclasses.dataclass
class Tools:
    """The scanners and the locator for one source.

    `calls` are the located calls (by text, first occurrence after `after`); `alerts` are
    (tool, rule, reported text, start offset) and keep their order, so a test can swap it.
    `path_place` is the text (searched from `path_after`) of a js/path-injection alert that the
    CWE-22 evidence pass proves server-chosen (rule G6).
    """

    source: str
    calls: list[tuple[str, int]]
    alerts: list[tuple[str, str, str, int]]
    path_place: str | None = None
    path_after: int = 0
    located: list[Any] = dataclasses.field(default_factory=list)

    def pipeline(self, **kwargs: Any) -> PipelineResult:
        output: Path = kwargs["output"]
        snapshot: str = kwargs["snapshot_sha256"]
        root: Path = kwargs["repository_root"]
        for index, rule in enumerate(kwargs["semgrep_rules"]):
            stage_rule(rule, output / f"rule-{index}.yaml", repository_root=root)
        shutil.copyfile(
            pinned_file(kwargs["eslint"]["config"], root), output / eslint.STAGED_CONFIG
        )
        steps = {
            name: dict(STEP)
            for name in ("semgrep", "eslint", "codeql-version", "codeql-create", "codeql")
        }
        findings = [
            _finding(f"{tool}:0:{number}", rule, _region(self.source, text, after), snapshot)
            for number, (tool, rule, text, after) in enumerate(self.alerts)
        ]
        return PipelineResult(
            status="completed",
            steps=steps,  # type: ignore[arg-type]
            findings=findings,
            codeql_query_files=kwargs["codeql_query_sha256"],
            codeql_pack_manifest="name: codeql/queries\n",
            evidence_findings=[],
        )

    def locator(
        self, argv: Any, cwd: Path, output: Path, name: str, timeout: float, env: Any = None
    ) -> Any:
        results = []
        for call, after in self.calls:
            offset = self.source.index(call, after)
            results.append(
                {
                    "check_id": "rules.sink-locator-v2-child-process-namespace",
                    "path": "index.js",
                    "start": _position(self.source, offset),
                    "end": _position(self.source, offset + len(call)),
                }
            )
        self.located.append(results)
        (output / "sink-locator-v0.json").write_text(
            json.dumps({"results": results}), encoding="utf-8"
        )
        return {"status": "completed", "exit_code": 0}

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        """Other members' CodeQL passes on the shared database; only CWE-22's may report."""
        name, snapshot = kwargs["name"], kwargs["snapshot_sha256"]
        (kwargs["output"] / f"{name}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
        found: list[Any] = []
        if self.path_place is not None and name == "codeql-path-traversal":
            region = _region(self.source, self.path_place, self.path_after)
            found = [_finding(f"{name}:0:0", "js/path-injection", region, snapshot, "codeql")]
        elif self.path_place is not None and name == "codeql-evidence-path-traversal":
            region = _region(self.source, self.path_place, self.path_after)
            control = _finding(f"{name}:0:0", "st/cwe-22-js/reported-path", region, snapshot)
            call = {**region, "startColumn": 1}
            control["raw_result"] = {
                "relatedLocations": [
                    {"physicalLocation": {"artifactLocation": {"uri": "index.js"}, "region": call}}
                ]
            }
            proof = _finding(f"{name}:1:0", "st/cwe-22-js/server-chosen-path", region, snapshot)
            proof["message"] = "This path is built only from values the server chooses."
            found = [control, proof]
        return {**STEP, "raw_findings": len(found)}, found, True

    def member_pass(self, tool: str, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        (kwargs["output"] / f"{kwargs['name']}.sarif").write_text(
            '{"runs": []}\n', encoding="utf-8"
        )
        return {**STEP, "raw_findings": 0}, [], True


def _source(*lines: str) -> str:
    body = "".join(f"  {line};\n" for line in lines)
    return (
        "const cp = require('child_process');\n"
        "const other = require('child_process');\n"
        "const fs = require('fs');\n"
        f"function handler(req, done) {{\n{body}}}\n"
    )


def _codex_tools(call: str) -> Tools:
    source = _source(call)
    start = source.index(call)
    return Tools(
        source=source,
        calls=[(call, 0)],
        alerts=[
            ("eslint", "security/detect-child-process", call, 0),
            ("semgrep", "tmp.detect-child-process", TAINTED, start),
        ],
    )


@pytest.fixture
def profiles(monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Settings that also name the two members, for the scan task only (they are unregistered)."""
    settings = get_settings()
    extended = settings.model_copy(
        update={"scan_profiles": {**settings.scan_profiles, **MANIFESTS}}
    )
    monkeypatch.setattr(scan_module, "get_settings", lambda: extended)
    return extended


@dataclasses.dataclass
class Stored:
    scan_id: str
    status: str
    run: Any
    units: list[Any]
    assessments: list[Any]

    def cwe78(self) -> list[tuple[Any, Any]]:
        """(unit, assessment) of every unit holding a command-injection alert."""
        units = {unit["unit_id"]: unit for unit in self.units}
        return [
            (units[a["unit_id"]], a)
            for a in self.assessments
            if any(
                raw.startswith(("eslint:", "semgrep:"))
                for raw in units[a["unit_id"]]["raw_finding_ids"]
            )
        ]

    def family(self, prefix: str) -> list[tuple[Any, Any]]:
        units = {unit["unit_id"]: unit for unit in self.units}
        return [
            (units[a["unit_id"]], a)
            for a in self.assessments
            if any(raw.startswith(prefix) for raw in units[a["unit_id"]]["raw_finding_ids"])
        ]


def _scan(engine: Engine, profile: str, tools: Tools) -> Stored:
    storage = FakeStorage()
    archive = fixed_archive({"index.js": tools.source})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name=f"CF-10 {profile}")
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
        scan_id: uuid.UUID = scan.id
    status = scan_module.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=tools.pipeline,
        invoke_fn=tools.locator,
        analyze_fn=tools.analyze,
        pass_fn=tools.member_pass,
    )
    with Session(engine) as session:
        stored = session.get_one(Scan, scan_id)
        assert stored.status == status, stored.error_message
        artifacts = stored.artifacts
    bucket = get_settings().s3_bucket

    def read(name: str) -> Any:
        return json.loads(storage.objects[(bucket, artifacts[f"javascript/{name}"]["key"])])

    units, findings = read("units.json"), read("findings.json")
    # Every alert is kept, in exactly one unit.
    assert sorted(f["raw_id"] for f in findings) == sorted(
        raw for unit in units for raw in unit["raw_finding_ids"]
    )
    return Stored(str(scan_id), status, read("run.json"), units, read("assessments.json"))


def _locator_step(stored: Stored) -> Any:
    return stored.run["steps"]["sink-locator"]


def _member_status(stored: Stored) -> str:
    if "members" not in stored.run:
        return cast(str, stored.run["status"])
    return cast(str, next(m["status"] for m in stored.run["members"] if m["family"] == FAMILY))


def _placement(assessment: Any) -> str:
    entry = assessment.get("review_list") or {}
    return cast(str, entry.get("list", assessment["disposition"]))


# ----------------------------------------------------------------------------- the profiles


@pytest.mark.parametrize("name", PREDECESSOR_HASHES)
def test_predecessor_manifests_remain_byte_identical(name: str) -> None:
    data = (ROOT / MANIFESTS[name]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == PREDECESSOR_HASHES[name]


def test_reader_v1_is_byte_identical_so_every_old_profile_reads_as_before() -> None:
    # Located through the imported module, not `triage_root`: in the test container the code
    # lives under /app while triage_root is /.
    data = Path(sinks_javascript.__file__).read_bytes()
    assert Path(sinks_javascript.__file__).as_posix().endswith(V1_READER.removeprefix("backend/"))
    assert hashlib.sha256(data).hexdigest() == V1_READER_SHA256


def test_reader_v2_is_the_reviewed_reader_of_the_default_profile() -> None:
    data = Path(sinks_javascript_v2.__file__).read_bytes()
    assert hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest() == V2_READER_SHA256


def test_the_member_is_js_min_v0_1_with_only_the_reader_key_added() -> None:
    new, old = load_profile(ROOT, MANIFESTS[MEMBER]), load_profile(ROOT, MANIFESTS[OLD_MEMBER])
    settings = get_settings()
    assert MEMBER not in settings.scan_profiles and OLD_MEMBER not in settings.scan_profiles
    assert FAMILY_OF_PROFILE[MEMBER] == FAMILY_OF_PROFILE[OLD_MEMBER] == FAMILY
    assert new.policy == old.policy and new.policy_sha256 == old.policy_sha256
    assert new.rule_claims == old.rule_claims and new.sink_locators == old.sink_locators
    assert new.semgrep_rule_ids == old.semgrep_rule_ids
    javascript, before = new.configs["javascript"], old.configs["javascript"]
    changed = {k for k in javascript.keys() | before.keys() if javascript.get(k) != before.get(k)}
    assert changed == {"config_id", "purpose", "javascript_locator"}
    assert javascript["javascript_locator"] == "javascript-sinks-v2"
    assert javascript["adjudication"] == before["adjudication"] == {}

    before_bytes = (ROOT / f"profiles/{OLD_MEMBER}/javascript.json").read_bytes()
    after_bytes = (ROOT / f"profiles/{MEMBER}/javascript.json").read_bytes()
    assert (
        after_bytes.replace(b'  "javascript_locator": "javascript-sinks-v2",\n', b"")
        .replace(MEMBER.encode(), OLD_MEMBER.encode())
        .replace(json.dumps(javascript["purpose"]).encode(), json.dumps(before["purpose"]).encode())
        == before_bytes
    )

    expected = json.loads((ROOT / MANIFESTS[OLD_MEMBER]).read_bytes())
    expected["profile_id"] = MEMBER
    expected["languages"]["javascript"]["config"] = f"profiles/{MEMBER}/javascript.json"
    expected["specification"] = f"profiles/{MEMBER}/PROFILE.md"
    for name in ("javascript.json", "PROFILE.md"):
        del expected["files"][f"profiles/{OLD_MEMBER}/{name}"]
        path = f"profiles/{MEMBER}/{name}"
        expected["files"][path] = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
    assert json.loads((ROOT / MANIFESTS[MEMBER]).read_bytes()) == expected


def test_the_composite_is_minimal_v0_2_with_only_the_javascript_cwe_78_member_replaced() -> None:
    settings = get_settings()
    assert settings.scan_profiles[COMPOSITE] == MANIFESTS[COMPOSITE]
    new = load_composite_profile(ROOT, MANIFESTS[COMPOSITE])
    old = load_composite_profile(ROOT, MANIFESTS[OLD_COMPOSITE])
    assert new.safety_policy == old.safety_policy and new.composition == old.composition
    assert new.review_order == old.review_order
    changed = [
        (family, before.profile_id, member.profile_id)
        for (family, member), (_, before) in zip(new.members, old.members, strict=True)
        if member != before
    ]
    assert changed == [(FAMILY, OLD_MEMBER, MEMBER)]
    assert scan_module.worst_case_seconds(new) == scan_module.worst_case_seconds(old)

    expected = json.loads((ROOT / MANIFESTS[OLD_COMPOSITE]).read_bytes())
    expected["profile_id"] = COMPOSITE
    (entry,) = [m for m in expected["members"] if m["profile_id"] == OLD_MEMBER]
    entry["profile_id"], entry["profile"] = MEMBER, MANIFESTS[MEMBER]
    expected["specification"] = f"profiles/{COMPOSITE}/COMPOSITION.md"
    for before_path, after in (
        (MANIFESTS[OLD_MEMBER], MANIFESTS[MEMBER]),
        (f"profiles/{OLD_COMPOSITE}/COMPOSITION.md", expected["specification"]),
    ):
        del expected["files"][before_path]
        expected["files"][after] = hashlib.sha256((ROOT / after).read_bytes()).hexdigest()
    assert json.loads((ROOT / MANIFESTS[COMPOSITE]).read_bytes()) == expected


def test_no_other_profile_names_a_javascript_locator() -> None:
    named = []
    for manifest in sorted((ROOT / "profiles").glob("*/profile.json")):
        raw = json.loads(manifest.read_bytes())
        for entry in (raw.get("languages") or {}).values():
            if not isinstance(entry, dict) or "config" not in entry:
                continue
            config = json.loads((ROOT / entry["config"]).read_bytes())
            if "javascript_locator" in config:
                named.append(raw["profile_id"])
    assert named == [MEMBER]


# ----------------------------------------------------------------------------- fail closed


def _config(name: str) -> dict[str, Any]:
    return cast(
        dict[str, Any], json.loads((ROOT / f"profiles/{name}/javascript.json").read_bytes())
    )


G4_EVIDENCE = _config("command-injection-js-v0.2")["adjudication"]
G5_EVIDENCE = json.loads((ROOT / "profiles/command-injection-v0.4/javascript.json").read_bytes())[
    "adjudication"
]
FILTER_BLOCKS = {
    "G4 (Semgrep constant command)": G4_EVIDENCE,
    "G4 and G5 (CodeQL construction evidence)": G5_EVIDENCE,
    "G1 (CodeQL safety evidence)": {"codeql_evidence": {"version": "x"}},
    "per-reason ledger": {"reasons": "per-reason-v1"},
    "partial runs per candidate (G2)": {"partial_runs": "per-candidate-v1"},
    "a stored assumption record": {"assumption_record": "assumption-record-v1"},
}


@pytest.mark.parametrize("name", sorted(FILTER_BLOCKS))
def test_reader_v2_is_refused_with_any_rule_that_can_filter(name: str) -> None:
    config = {**_config(MEMBER), "adjudication": FILTER_BLOCKS[name]}
    with pytest.raises(ProfileError, match="refused with a rule that can filter"):
        check_javascript_locator(config)


def test_reader_v2_is_refused_on_other_languages_versions_and_tools() -> None:
    config = _config(MEMBER)
    check_javascript_locator(config)
    with pytest.raises(ProfileError, match="Unknown JavaScript locator"):
        check_javascript_locator({**config, "javascript_locator": "javascript-sinks-v3"})
    with pytest.raises(ProfileError, match="JavaScript configs only"):
        check_javascript_locator({**config, "language": "python"})
    with pytest.raises(ProfileError, match="only with Semgrep, ESLint and CodeQL"):
        check_javascript_locator({**config, "scanners": [*config["scanners"], "bandit"]})
    # Without the key nothing is checked: every existing config loads as before.
    check_javascript_locator({**_config(OLD_MEMBER), "adjudication": G4_EVIDENCE})


def _copy_pinned(target: Path, manifest: str) -> None:
    for relative in json.loads((ROOT / manifest).read_bytes())["files"]:
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((ROOT / relative).read_bytes())


def _member_with_g4(target: Path) -> bytes:
    """The new member in `target`, its config given rule G4's evidence step; the member's bytes."""
    _copy_pinned(target, MANIFESTS[MEMBER])
    config = {**_config(MEMBER), "adjudication": G4_EVIDENCE}
    config_path = f"profiles/{MEMBER}/javascript.json"
    config_bytes = (json.dumps(config, indent=2) + "\n").encode()
    (target / config_path).write_bytes(config_bytes)
    raw = json.loads((ROOT / MANIFESTS[MEMBER]).read_bytes())
    rule = G4_EVIDENCE["semgrep_evidence"]["rules"]
    (target / rule["path"]).parent.mkdir(parents=True, exist_ok=True)
    (target / rule["path"]).write_bytes((ROOT / rule["path"]).read_bytes())
    raw["files"][rule["path"]] = rule["sha256"]
    raw["files"][config_path] = hashlib.sha256(config_bytes).hexdigest()
    member = (json.dumps(raw, indent=2) + "\n").encode()
    (target / MANIFESTS[MEMBER]).write_bytes(member)
    return member


def test_a_member_and_a_composite_that_combine_reader_v2_with_g4_do_not_load(tmp_path) -> None:
    member = _member_with_g4(tmp_path)
    with pytest.raises(ProfileError, match="refused with a rule that can filter"):
        load_profile(tmp_path, MANIFESTS[MEMBER])
    raw = json.loads((ROOT / MANIFESTS[COMPOSITE]).read_bytes())
    for entry in raw["members"]:
        if entry["profile_id"] != MEMBER:
            _copy_pinned(tmp_path, entry["profile"])
    _copy_pinned(tmp_path, MANIFESTS[COMPOSITE])
    (tmp_path / MANIFESTS[MEMBER]).write_bytes(member)
    raw["files"][MANIFESTS[MEMBER]] = hashlib.sha256(member).hexdigest()
    (tmp_path / "composite.json").write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ProfileError, match="refused with a rule that can filter"):
        load_composite_profile(tmp_path, "composite.json")


def test_a_config_rebuilt_after_loading_is_refused_before_the_reader_runs(tmp_path) -> None:
    """A loaded member whose config gains G4 later (as a cell can rebuild one) does not run."""
    loaded = load_profile(ROOT, MANIFESTS[MEMBER])
    rebuilt = dataclasses.replace(
        loaded,
        configs={"javascript": {**loaded.configs["javascript"], "adjudication": G4_EVIDENCE}},
    )
    tools = _codex_tools(CALLS[0])
    source, output = tmp_path / "source", tmp_path / "output"
    source.mkdir()
    output.mkdir()
    (source / "index.js").write_text(tools.source, encoding="utf-8", newline="")
    with pytest.raises(ProfileError, match="refused with a rule that can filter"):
        scan_language(
            "javascript",
            profile=rebuilt,
            settings=SimpleNamespace(codeql_home=Path("/opt/codeql"), scanner_workers=1),  # type: ignore[arg-type]
            source=source,
            files=["index.js"],
            output=output,
            snapshot_sha256="a" * 64,
            run_pipeline_fn=tools.pipeline,
            invoke_fn=tools.locator,
        )
    assert not (output / "assessments.json").exists()


# ----------------------------------------------------------------------------- member level


@pytest.mark.usefixtures("profiles")
@pytest.mark.parametrize("call", CALLS)
def test_the_new_member_keeps_the_call_one_merged_review_unit_on_a_complete_run(
    engine: Engine, call: str
) -> None:
    tools = _codex_tools(call)
    stored = _scan(engine, MEMBER, tools)
    assert stored.status == "completed" and _locator_step(stored)["status"] == "completed"
    ((unit, assessment),) = stored.cwe78()
    assert unit["tools"] == ["eslint", "semgrep"] and unit["mapping_status"] == "mapped"
    assert unit["sink_span"] == _region(tools.source, call)
    assert unit["sink_kind"] == "child_process.exec" and unit["argument_role"] == "shell_command"
    assert "arguments_unknown" not in unit
    assert assessment["disposition"] == "review" and _placement(assessment) == "review"
    assert (
        assessment["adjudication"]["rules"] == [] and assessment["adjudication"]["evidence"] == []
    )
    assert not [a for a in stored.assessments if a["disposition"] == "filtered"]


@pytest.mark.usefixtures("profiles")
@pytest.mark.parametrize("call", CALLS)
def test_the_old_member_still_leaves_the_call_out_and_its_run_partial(
    engine: Engine, call: str
) -> None:
    stored = _scan(engine, OLD_MEMBER, _codex_tools(call))
    assert stored.status == "partial"
    step = _locator_step(stored)
    assert step["status"] == "partial" and step["error"].startswith("1 located JavaScript call(s)")
    found = stored.cwe78()
    # The two alerts fall apart into units of their own, without a sink.
    assert sorted(tuple(unit["tools"]) for unit, _ in found) == [("eslint",), ("semgrep",)]
    assert all(unit["sink_span"] is None for unit, _ in found)
    assert not [a for a in stored.assessments if a["disposition"] == "filtered"]


@pytest.mark.usefixtures("profiles")
def test_rule_g2_cannot_filter_under_the_new_member_even_with_a_literal_proof(
    engine: Engine,
) -> None:
    """G2 has no adjudication key: its second source is a Bandit rating, which no JavaScript run
    of the new member has (Bandit is refused with reader v2). A proven literal stays kept. Only
    ESLint's audit alert here, so no flow claim stops G2 before it asks for its second source."""
    call = 'cp.exec("ls -l")'
    tools = Tools(
        source=_source(call),
        calls=[(call, 0)],
        alerts=[("eslint", "security/detect-child-process", call, 0)],
    )
    stored = _scan(engine, MEMBER, tools)
    assert stored.status == "completed"
    ((_, assessment),) = stored.cwe78()
    assert assessment["blocker_proof"]["resolved_command"] == "ls -l"
    assert assessment["disposition"] == "review" and assessment["adjudication"]["rules"] == []
    assert "literal_proof_without_second_source" in assessment["adjudication"]["kept_because"]


@pytest.mark.usefixtures("profiles")
def test_a_recovered_call_gets_no_literal_proof_from_text_v1_could_not_read(
    engine: Engine,
) -> None:
    call = 'cp.exec("ls -l" /* ) */)'
    tools = Tools(
        source=_source(call),
        calls=[(call, 0)],
        alerts=[
            ("eslint", "security/detect-child-process", call, 0),
            ("semgrep", "tmp.detect-child-process", '"ls -l"', 0),
        ],
    )
    stored = _scan(engine, MEMBER, tools)
    assert stored.status == "completed"
    ((unit, assessment),) = stored.cwe78()
    assert unit["sink_span"] == _region(tools.source, call)
    assert unit["tools"] == ["eslint", "semgrep"] and "arguments_unknown" not in unit
    assert assessment["blocker_proof"] is None
    assert assessment["predicate_values"]["verified_blocker"] is False
    assert assessment["disposition"] == "review" and assessment["adjudication"]["rules"] == []


CALLBACKS = [
    'cp.exec("echo ok", () => other.execFile("sh", ["-c", req.query.x]))',
    # Codex check 8, item 2: a comment before the callback.
    'cp.exec("echo ok", /* callback */ () => other.execFile("sh", ["-c", req.query.x]))',
    'cp.exec("echo ok", (function () { other.execFile("sh", ["-c", req.query.x]); }))',
]


@pytest.mark.usefixtures("profiles")
@pytest.mark.parametrize("callback_first", [True, False])
@pytest.mark.parametrize("second", CALLBACKS)
def test_the_reviewers_pair_keeps_the_callback_alert_on_review_in_both_orders(
    engine: Engine, callback_first: bool, second: str
) -> None:
    """Codex checks 6 and 8: only the two outer calls are located; the callback holds an audit
    alert. With the new member nothing can filter, so the alert stays on the review list; it is
    merged into the second outer call's unit by containment (the attribution defect, kept)."""
    pair = ["cp.exec(req.query.cmd /* ) */, done)", second]
    source = _source(*pair)
    callback = ("semgrep", "tmp.detect-child-process", "req.query.x", source.index(second))
    outer = [
        ("eslint", "security/detect-child-process", pair[0], 0),
        ("semgrep", "tmp.detect-child-process", TAINTED, 0),
        ("eslint", "security/detect-child-process", pair[1], 0),
    ]
    tools = Tools(
        source=source,
        calls=[(pair[0], 0), (pair[1], 0)],
        alerts=[callback, *outer] if callback_first else [*outer, callback],
    )
    stored = _scan(engine, MEMBER, tools)
    assert stored.status == "completed"
    assert not [a for a in stored.assessments if a["disposition"] == "filtered"]
    by_call = {unit["sink_span"]["startLine"]: (unit, a) for unit, a in stored.cwe78()}
    first_line, second_line = (_region(source, text)["startLine"] for text in pair)
    assert sorted(by_call) == [first_line, second_line]
    unit, assessment = by_call[second_line]
    callback_raw = "semgrep:0:0" if callback_first else "semgrep:0:3"
    assert callback_raw in unit["raw_finding_ids"] and unit["tools"] == ["eslint", "semgrep"]
    assert [m["mapping_method"] for m in unit["mappings"] if m["raw_id"] == callback_raw] == [
        "containment"
    ]
    assert assessment["disposition"] == "review" and _placement(assessment) == "review"
    assert all(_placement(a) == "review" for _, a in by_call.values())


# ----------------------------------------------------------------------------- composite level


LONE = "cp.exec(req.query.y)"


READ_FILE = "fs.readFile(name, done)"


def _composite_tools(call: str, *, path: bool = False) -> Tools:
    """The reviewer's call, a second call only Semgrep reports, and optionally a CWE-22 place
    (`name` in a file read) that the CWE-22 evidence pass proves server-chosen."""
    lines = [call, LONE] + ([READ_FILE] if path else [])
    source = _source(*lines)
    start = source.index(call)
    return Tools(
        source=source,
        calls=[(call, 0), (LONE, 0)],
        alerts=[
            ("eslint", "security/detect-child-process", call, 0),
            ("semgrep", "tmp.detect-child-process", TAINTED, start),
            ("semgrep", "tmp.detect-child-process", "req.query.y", 0),
        ],
        path_place="name" if path else None,
        path_after=source.index(READ_FILE) if path else 0,
    )


@pytest.mark.parametrize("call", [CALLS[0], CALLS[2], CALLS[7]])
def test_minimal_v0_3_keeps_the_call_merged_on_review_and_filters_nothing(
    client: TestClient, engine: Engine, call: str
) -> None:
    tools = _composite_tools(call)
    stored = _scan(engine, COMPOSITE, tools)
    assert stored.status == "completed" and _member_status(stored) == "completed"
    units = {unit["sink_span"]["startLine"]: (unit, a) for unit, a in stored.cwe78()}
    unit, assessment = units[_region(tools.source, call)["startLine"]]
    assert unit["tools"] == ["eslint", "semgrep"] and unit["sink_span"] == _region(
        tools.source, call
    )
    assert assessment["disposition"] == "review" and _placement(assessment) == "review"
    assert not [a for a in stored.assessments if a["disposition"] == "filtered"]
    served = client.get(f"/api/v1/scans/{stored.scan_id}/policy").json()
    assert served["profile"] == COMPOSITE and served["complete"] is True
    assert set(served["filtered_counts"].values()) == {0}
    listed = client.get(f"/api/v1/scans/{stored.scan_id}/units", params={"limit": 100}).json()
    assert len(listed["items"]) == len(stored.assessments)
    for item in listed["items"]:
        answer = client.get(f"/api/v1/scans/{stored.scan_id}/units/{item['id']}/dossier")
        assert answer.status_code == 200, answer.text


@pytest.mark.parametrize("call", [CALLS[0], CALLS[2], CALLS[7]])
def test_minimal_v0_2_keeps_the_old_partial_result(engine: Engine, call: str) -> None:
    tools = _composite_tools(call)
    stored = _scan(engine, OLD_COMPOSITE, tools)
    assert stored.status == "partial" and _member_status(stored) == "partial"
    found = stored.cwe78()
    lone_line = _region(tools.source, LONE)["startLine"]
    apart = [unit for unit, _ in found if unit["sink_span"] is None]
    assert sorted(tuple(unit["tools"]) for unit in apart) == [("eslint",), ("semgrep",)]
    assert all(_placement(a) == "reference" for unit, a in found if unit["sink_span"] is None)
    assert not [a for a in stored.assessments if a["disposition"] == "filtered"]
    # On a partial run evidence-list-v2 keeps v1's placement: the lone P2 call stays on review.
    (lone,) = [a for unit, a in found if (unit["sink_span"] or {}).get("startLine") == lone_line]
    assert lone["review_list"]["run_complete"] is False and _placement(lone) == "review"


# Review of 15/12: `<!--` begins a line comment in a script, so the real argument is
# `req.query.cmd`; both readers took `("ls"` inside the comment for the argument list, and the
# literal proof made the call P4 on the reference list. v2 now keeps the call located without
# arguments; v1 (every old profile, `minimal-v0.2` included) keeps its reading, for
# reproducibility.
HTML_LIKE = 'cp.exec(req.query.cmd <!-- ).exec("ls"\n    )'


def test_an_html_like_comment_gives_no_literal_proof_under_minimal_v0_3(engine: Engine) -> None:
    tools = _composite_tools(HTML_LIKE)
    line = _region(tools.source, HTML_LIKE)["startLine"]
    results = {}
    for profile in (OLD_COMPOSITE, COMPOSITE):
        stored = _scan(engine, profile, _composite_tools(HTML_LIKE))
        assert stored.status == "completed" and _member_status(stored) == "completed", profile
        ((unit, assessment),) = [
            (u, a) for u, a in stored.cwe78() if (u["sink_span"] or {}).get("startLine") == line
        ]
        assert unit["tools"] == ["eslint", "semgrep"] and unit["sink_kind"] == "child_process.exec"
        assert not [a for a in stored.assessments if a["disposition"] == "filtered"], profile
        results[profile] = (unit, assessment)

    unit, assessment = results[COMPOSITE]
    assert (assessment["priority"], _placement(assessment)) != ("P4", "reference")
    assert assessment["blocker_proof"] is None
    assert assessment["predicate_values"]["verified_blocker"] is False
    assert assessment["priority"] != "P4" and "D10" not in json.dumps(assessment)
    assert assessment["disposition"] == "review" and _placement(assessment) == "review"
    assert unit["sink_span"] == _region(tools.source, HTML_LIKE)
    assert unit["arguments_unknown"] is True

    # The old reading, kept in v1 on purpose: the comment's literal is the proven command.
    _, old = results[OLD_COMPOSITE]
    assert old["blocker_proof"]["resolved_command"] == "ls" and old["priority"] == "P4"


# Differential check of 15/12 (cf10 doc section 13): v1 takes the quote inside the template's
# `${}` for the end of the template and cuts the one argument of this `spawn` in two. v2 used v1's
# split (its callee is a locator shape), so the audit alert on `req.query.cmd` fell into the second
# piece and the unit took the role `argument_list` from the wrong split. v2 now splits where a
# JavaScript parser does: one argument, the executable. v1 keeps its reading (old profiles).
TEMPLATE_SPAWN = "cp.spawn(`${'`,`' + req.query.cmd}`)"


def test_a_quote_in_a_template_substitution_does_not_decide_the_argument_role(
    engine: Engine,
) -> None:
    results = {}
    for profile in (OLD_COMPOSITE, COMPOSITE):
        tools = _composite_tools(TEMPLATE_SPAWN)
        stored = _scan(engine, profile, tools)
        assert stored.status == "completed" and _member_status(stored) == "completed", profile
        assert not [a for a in stored.assessments if a["disposition"] == "filtered"], profile
        # The Semgrep alert on `req.query.cmd` (the second scripted alert).
        ((unit, assessment),) = [
            (u, a) for u, a in stored.cwe78() if "semgrep:0:1" in u["raw_finding_ids"]
        ]
        assert unit["sink_span"] == _region(tools.source, TEMPLATE_SPAWN), profile
        assert unit["sink_kind"] == "child_process.spawn", profile
        assert assessment["blocker_proof"] is None, profile
        assert "D10" not in json.dumps(assessment), profile
        results[profile] = unit

    unit = results[COMPOSITE]
    assert "arguments_unknown" not in unit
    assert unit["argument_role"] == "executable" and unit["mapping_status"] == "mapped"
    # The old reading, kept in v1 on purpose.
    assert results[OLD_COMPOSITE]["argument_role"] == "argument_list"


def test_a_complete_run_lists_a_lone_single_tool_call_for_reference(engine: Engine) -> None:
    """The expected list move of CF-10: corroboration applies once the run is complete."""
    tools = _composite_tools(CALLS[0])
    lone_line = _region(tools.source, LONE)["startLine"]
    for profile, placement in ((OLD_COMPOSITE, "review"), (COMPOSITE, "reference")):
        stored = _scan(engine, profile, _composite_tools(CALLS[0]))
        (lone,) = [
            a
            for unit, a in stored.cwe78()
            if (unit["sink_span"] or {}).get("startLine") == lone_line
        ]
        assert lone["disposition"] == "review" and _placement(lone) == placement, profile


def test_rule_g6_decides_alike_whether_the_command_injection_run_is_partial_or_complete(
    engine: Engine,
) -> None:
    """The JavaScript CWE-22 member (G6) reads only its own run: reader v2 cannot move it."""
    results = {}
    for profile in (OLD_COMPOSITE, COMPOSITE):
        stored = _scan(engine, profile, _composite_tools(CALLS[0], path=True))
        part = stored.family("codeql-path-traversal")
        assert part, "the CWE-22 alert must be a unit"
        results[profile] = (_member_status(stored), part)
    assert results[OLD_COMPOSITE][0] == "partial" and results[COMPOSITE][0] == "completed"

    # Units, assessments, the policy's decisions and the dossiers: all the same.
    assert results[OLD_COMPOSITE][1] == results[COMPOSITE][1]
    assert {a["adjudication"].get("rule") for _, a in results[COMPOSITE][1]} == {G6}


def test_the_composite_is_a_scan_profile_with_the_new_member_first_for_javascript() -> None:
    composite = load_composite_profile(ROOT, MANIFESTS[COMPOSITE])
    assert isinstance(composite, CompositeProfile)
    javascript = [m for f, m in composite.members if f == FAMILY and "javascript" in m.configs]
    assert [m.profile_id for m in javascript] == [MEMBER]
    assert isinstance(javascript[0], ScanProfile)
