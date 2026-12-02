"""Named Semgrep and Bandit passes for a member of a composite scan.

The primary member of a composite scan runs Semgrep and Bandit under their own names
(`semgrep.sarif`, `bandit.sarif`, `rule-N.yaml`, `bandit.ini`); `app.scanners.semgrep` and
`app.scanners.bandit` write those names and the research registrations pin the Semgrep
adapter. A second member that runs the same tools with its own pinned rules gets a pass of its
own here, named after it (for example `semgrep-sql-injection`): its SARIF, logs, staged rules
and raw IDs carry that name, so nothing collides with the primary member's run. The command
lines are the adapters' own, with two differences for Semgrep:

- every rule file is staged in a folder of its own (`<name>-rules/r<index>/rule.yaml`), because
  Semgrep names a rule by the folder of its file plus the rule's ID, and several pinned files
  may define the same ID: the folder makes each reported rule traceable to one pinned file;
- the dataflow traces flag is kept, as in `run_semgrep`.
"""

from __future__ import annotations

import re
import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

from app.scanners import bandit_report
from app.scanners.process import InvokeCallable, ProcessRecord, invoke
from app.scanners.provenance import digest, pinned_file
from app.scanners.sarif import Finding, sarif_findings
from app.scanners.sarif_reader import reader_kwargs, step_complete
from app.scanners.semgrep import TARGET_SELECTIONS, control_semgrep_targets, stage_rule

# The staged folder of a rule file, as it appears in Semgrep's rule ID: `...r<index>.<rule id>`.
STAGED_RULE_ID = re.compile(r"(?:^|\.)r(\d+)\.([A-Za-z0-9_-]+)$")


def rules_folder(name: str) -> str:
    return f"{name}-rules"


def run_semgrep_pass(
    *,
    name: str,
    binary: str,
    source: Path,
    output: Path,
    snapshot_sha256: str,
    repository_root: Path,
    rules: Sequence[Mapping[str, object]],
    jobs: int,
    timeout_seconds: float,
    invoke_fn: InvokeCallable = invoke,
    sarif_reader: str | None = None,
) -> tuple[ProcessRecord, list[Finding], bool]:
    """Run a member's pinned Semgrep rules as the pass `name`; raw IDs start with `name`."""
    if not rules:
        raise ValueError("A Semgrep pass needs at least one pinned rule")
    sarif = output / f"{name}.sarif"
    argv: list[str | Path] = [
        binary,
        "scan",
        "--metrics=off",
        "--disable-version-check",
        "--disable-nosem",
        "--no-git-ignore",
        "--dataflow-traces",
        "--jobs",
        str(jobs),
        "--sarif",
        "--output",
        str(sarif),
    ]
    staged = output / rules_folder(name)
    for index, rule in enumerate(rules):
        folder = staged / f"r{index:02d}"
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / "rule.yaml"
        stage_rule(rule, target, repository_root=repository_root)
        argv += ["--config", str(target)]
    argv += ["."]
    record = invoke_fn(argv, source, output, name, timeout_seconds)
    require_report(sarif, record, output, name, "semgrep")
    findings, complete = sarif_findings(sarif, name, snapshot_sha256)
    complete = step_complete(sarif, record, complete, reader=sarif_reader)
    for finding in findings:
        # The pass name stays in the raw ID; the tool is Semgrep, as when run alone.
        finding["tool"] = "semgrep"
    record["raw_findings"] = len(findings)
    record["sarif_sha256"] = digest(sarif)
    if record["status"] == "completed" and not complete:
        record["status"] = "partial"
    return record, findings, complete


def require_report(
    report: Path, record: ProcessRecord, output: Path, name: str, tool: str, kind: str = "SARIF"
) -> None:
    """Stop the pass when the tool left no readable report, saying why as far as its logs tell.

    A tool can crash while writing its report and leave an empty file behind (Bandit 1.9.4's
    SARIF formatter does on some multi-line strings); the error then names the exit status and
    the last line the tool wrote to stderr, so the missing data is explained where it is shown.
    """
    if report.exists() and report.stat().st_size > 0:
        return
    stderr = output / f"{name}.stderr.log"
    lines = (
        [line.strip() for line in stderr.read_text(encoding="utf-8", errors="replace").splitlines()]
        if stderr.is_file()
        else []
    )
    last = next((line for line in reversed(lines) if line), "")[:300]
    what = f"an empty {kind} file" if report.exists() else f"no {kind} output"
    reason = f"{tool} exit status {record.get('exit_code')}"
    raise RuntimeError(f"Scanner produced {what} ({reason})" + (f": {last}" if last else ""))


def run_bandit_pass(
    *,
    name: str,
    binary: str,
    source: Path,
    output: Path,
    snapshot_sha256: str,
    repository_root: Path,
    config: Mapping[str, object],
    tests: Sequence[str],
    timeout_seconds: float,
    invoke_fn: InvokeCallable = invoke,
    report: str = bandit_report.SARIF,
    version: str | None = None,
    sarif_reader: str | None = None,
) -> tuple[ProcessRecord, list[Finding], bool]:
    """Run a member's pinned Bandit tests as the pass `name`; raw IDs start with `name`.

    `report` is how the pass gets its SARIF log: Bandit's own SARIF formatter, or (for a profile
    that names `json-to-sarif-v1`) Bandit's JSON report, kept as `<name>.json`, written out as SARIF
    by `app.scanners.bandit_report` (see there for why and how).
    """
    if not tests or any(not isinstance(test, str) or not test for test in tests):
        raise ValueError("Bandit needs a non-empty list of test IDs")
    if report not in bandit_report.REPORTS:
        raise ValueError(f"Unknown Bandit report: {report!r}")
    ini = output / f"{name}.ini"
    shutil.copyfile(pinned_file(config, repository_root), ini)
    sarif = output / f"{name}.sarif"
    from_json = report == bandit_report.JSON_TO_SARIF
    written = output / f"{name}.json" if from_json else sarif
    argv: list[str | Path] = [
        binary,
        "--recursive",
        ".",
        "--format",
        "json" if from_json else "sarif",
        "--output",
        written,
        # An explicit ini stops Bandit from loading a .bandit file found in the scanned source.
        "--ini",
        ini,
        "--tests",
        ",".join(tests),
        # The scanned source must not be able to silence a test with a "# nosec" comment.
        "--ignore-nosec",
        # Without this Bandit exits 1 whenever it reports an issue.
        "--exit-zero",
        "--quiet",
    ]
    record = invoke_fn(argv, source, output, name, timeout_seconds)
    require_report(written, record, output, name, "bandit", "JSON" if from_json else "SARIF")
    if from_json:
        bandit_report.convert_json_report(
            written, sarif, version=version, exit_code=record.get("exit_code")
        )
        # The step names the report its SARIF was written from, and that report's hash. (Extra keys
        # of the record: `ProcessRecord` in app.scanners.process is pinned by a study's manifest.)
        record = cast(ProcessRecord, {**record, "report": report, "report_sha256": digest(written)})
    findings, complete = sarif_findings(sarif, name, snapshot_sha256)
    complete = step_complete(sarif, record, complete, reader=sarif_reader)
    for finding in findings:
        finding["tool"] = "bandit"
    record["raw_findings"] = len(findings)
    record["sarif_sha256"] = digest(sarif)
    if record["status"] == "completed" and not complete:
        record["status"] = "partial"
    return record, findings, complete


def apply_target_selection(source: Path, selection: str) -> None:
    """Make `source` hold exactly the worker's ignore file of `selection`, and nothing else.

    When it already does (the composite's first member wrote it), the folder is left as it is, so no
    tool ever sees it without the file.
    """
    present = sorted(source.rglob(".semgrepignore"))
    root_file = source / ".semgrepignore"
    if (
        present == [root_file]
        and root_file.read_text(encoding="utf-8") == TARGET_SELECTIONS[selection]
    ):
        return
    control_semgrep_targets(source, selection)


def _pass_timeout(config: Mapping[str, Any], tool: str) -> float:
    """The pass's own time limit when the config names one (`pass_timeout_seconds`), else the
    config's `timeout_seconds`, as for every profile without the key."""
    limits = config.get("pass_timeout_seconds") or {}
    return cast(float, limits.get(tool, config["timeout_seconds"]))


def run_member_pass(
    tool: str,
    *,
    name: str,
    config: Mapping[str, Any],
    source: Path,
    output: Path,
    snapshot_sha256: str,
    repository_root: Path,
    invoke_fn: InvokeCallable = invoke,
) -> tuple[ProcessRecord, list[Finding], bool]:
    """A member's own pass of `tool` ("semgrep" or "bandit"), configured by its language config.

    A config that declares `semgrep_target_selection` applies it to `source` before its Semgrep
    pass, and the step records it: the pass then reads the same files alone and inside a composite
    (whose first member wrote the same selection, `profile.check_member_target_selections`). A
    config without one reads whatever the folder holds, as every profile measured before did.
    """
    if tool == "semgrep":
        selection = config.get("semgrep_target_selection")
        if selection is not None:
            apply_target_selection(source, selection)
        record, findings, complete = run_semgrep_pass(
            name=name,
            binary="semgrep",
            source=source,
            output=output,
            snapshot_sha256=snapshot_sha256,
            repository_root=repository_root,
            rules=config["semgrep_rules"],
            jobs=config["jobs"],
            timeout_seconds=_pass_timeout(config, tool),
            invoke_fn=invoke_fn,
            **reader_kwargs(config),
        )
        if selection is not None:
            record = cast(ProcessRecord, {**record, "target_selection": selection})
        return record, findings, complete
    if tool == "bandit":
        bandit = config["bandit"]
        return run_bandit_pass(
            name=name,
            binary="bandit",
            source=source,
            output=output,
            snapshot_sha256=snapshot_sha256,
            repository_root=repository_root,
            config=bandit["config"],
            tests=bandit["rules"],
            timeout_seconds=_pass_timeout(config, tool),
            invoke_fn=invoke_fn,
            report=bandit.get("report", bandit_report.SARIF),
            version=bandit.get("version"),
            **reader_kwargs(config),
        )
    raise ValueError(f"No member pass for {tool}")
