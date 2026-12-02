"""The `sarif_reader` key through a composite scan and through the Python review list.

A composite scan of three members (CWE-78 priority member, CWE-22 safety-evidence member, CWE-89
detection member with Semgrep, Bandit and CodeQL passes) with scripted tools, as in
`test_sql_multitool`. With the key in every member's config, every tool run is told of the
reader: the primary pipeline, each CodeQL pass on the shared database, each member's own Semgrep
and Bandit pass. Without it none is, and the scan's units and assessments are the same.
"""

import dataclasses
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from app.core.config import get_settings
from app.scanners.profile import load_member_profile
from app.scanners.sarif_reader import READER_V2
from app.workflows.scans.families import CompositeResult, compose, scan_language_families
from app.workflows.scans.results import LanguageResult
from app.workflows.scans.scope_step import _py_v2_incomplete_files
from tests.workflows.scans.test_composite_scan import _never_invoked
from tests.workflows.scans.test_families import COMMAND, PATH, SNAPSHOT, _profile, _workspace
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_sql_multitool import FILES, SQL2, MultiTools

ABSENT = "not passed"


@dataclasses.dataclass
class Recording(MultiTools):
    """MultiTools that notes, per tool run, the reader it was told of."""

    told: dict[str, Any] = dataclasses.field(default_factory=dict)

    def pipeline(self, **kwargs: Any) -> Any:
        self.told["primary pipeline"] = kwargs.pop("sarif_reader", ABSENT)
        return super().pipeline(**kwargs)

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        self.told[kwargs["name"]] = kwargs.pop("sarif_reader", ABSENT)
        return super().analyze(**kwargs)

    def member_pass(self, tool: str, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        # `passes.run_member_pass` reads the key from the member's config.
        self.told[kwargs["name"]] = kwargs["config"].get("sarif_reader", ABSENT)
        return super().member_pass(tool, **kwargs)


def _members(reader: str | None) -> list[Any]:
    settings = get_settings()
    profiles = [
        _profile(COMMAND),
        _profile(PATH),
        load_member_profile(settings.triage_root, f"profiles/{SQL2}/profile.json"),
    ]
    if reader is None:
        return profiles
    return [
        dataclasses.replace(
            profile,
            configs={
                language: {**config, "sarif_reader": reader}
                for language, config in profile.configs.items()
            },
        )
        for profile in profiles
    ]


def _scan(tmp_path: Path, name: str, reader: str | None) -> tuple[CompositeResult, dict[str, Any]]:
    tools = Recording()
    source, output = _workspace(tmp_path, name, FILES)
    result = scan_language_families(
        "python",
        members=compose(_members(reader)),
        settings=get_settings(),
        source=source,
        files=sorted(FILES),
        output=output,
        snapshot_sha256=SNAPSHOT,
        run_pipeline_fn=tools.pipeline,
        invoke_fn=_never_invoked,
        analyze_fn=tools.analyze,
        pass_fn=tools.member_pass,
    )
    return result, tools.told


def test_every_tool_run_of_a_composite_scan_is_told_of_the_reader_or_none_is(
    tmp_path,
    standard_pack,  # noqa: F811
):
    off, told_off = _scan(tmp_path, "off", None)
    on, told_on = _scan(tmp_path, "on", READER_V2)
    runs = {
        "primary pipeline",
        "codeql-path-traversal",
        "codeql-sql-injection",
        "semgrep-sql-injection",
        "bandit-sql-injection",
    }
    assert set(told_off) == set(told_on) == runs
    assert set(told_off.values()) == {ABSENT}
    assert set(told_on.values()) == {READER_V2}
    # The key alone moves nothing: same statuses, units and assessments from the same tool output.
    assert on.status == off.status
    for with_key, without in zip(on.families, off.families, strict=True):
        assert (with_key.family, with_key.status) == (without.family, without.status)
        assert with_key.units == without.units
        assert with_key.assessments == without.assessments


SKIPPED = {
    "level": "error",
    "message": {"text": "syntax error while parsing AST from file"},
    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "pkg/broken.py"}}}],
}
UNLOCATED = {"level": "error", "message": {"text": "exception while scanning file"}}


def _bandit_log(folder: Path, **invocation: Any) -> None:
    run = {
        "tool": {"driver": {"name": "Bandit", "rules": []}},
        "invocations": [{"executionSuccessful": True, **invocation}],
        "results": [],
    }
    (folder / "bandit.sarif").write_text(
        json.dumps({"version": "2.1.0", "runs": [run]}), encoding="utf-8"
    )


def _incomplete_files(folder: Path, reader: str | None) -> frozenset[str] | None:
    steps = {
        "bandit-version": {"status": "completed"},
        "bandit": {"status": "partial"},
        "sink-locator": {"status": "completed"},
    }
    result = SimpleNamespace(pipeline=SimpleNamespace(status="partial", steps=steps))
    config: dict[str, Any] = {"scanners": ["bandit"]}
    if reader is not None:
        config["sarif_reader"] = reader
    return _py_v2_incomplete_files(cast(LanguageResult, result), config, folder)


def test_review_list_coverage_of_a_partial_step_comes_from_the_named_reader(tmp_path):
    """`evidence-list-py-v2`: the rule stays; the files of the partial step are the reader's."""
    # Skipped files as Bandit's own formatter writes them: v1 reads no file, so coverage is unknown.
    _bandit_log(tmp_path, toolConfigurationNotifications=[SKIPPED])
    assert _incomplete_files(tmp_path, None) is None
    assert _incomplete_files(tmp_path, READER_V2) == frozenset({"pkg/broken.py"})
    # One located error and one that names no file: v1 lists the one, v2 knows the list is short.
    _bandit_log(tmp_path, toolExecutionNotifications=[SKIPPED, UNLOCATED])
    assert _incomplete_files(tmp_path, None) == frozenset({"pkg/broken.py"})
    assert _incomplete_files(tmp_path, READER_V2) is None
