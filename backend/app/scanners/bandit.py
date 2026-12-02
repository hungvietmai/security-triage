"""Bandit subprocess adapter: a Python screening scanner that reports call-site patterns.

`report` selects how the SARIF log is produced: Bandit's own SARIF formatter (the default, and the
only path of every profile up to command-injection-v0.4), or Bandit's JSON report written out as
SARIF by `app.scanners.bandit_report` (`json-to-sarif-v1`, command-injection-v0.5), which keeps the
run when Bandit's SARIF formatter crashes and marks the pass partial when Bandit skipped a file.
"""

from __future__ import annotations

import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import cast

from app.scanners import bandit_report
from app.scanners.passes import require_report
from app.scanners.process import InvokeCallable, ProcessRecord, invoke
from app.scanners.provenance import digest, pinned_file
from app.scanners.sarif import Finding, sarif_findings
from app.scanners.sarif_reader import step_complete

STAGED_CONFIG = "bandit.ini"


def run_bandit(
    *,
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
    """Run the configured Bandit tests on the whole source tree and return its SARIF results."""
    if not tests or any(not isinstance(test, str) or not test for test in tests):
        raise ValueError("Bandit needs a non-empty list of test IDs")
    if report not in bandit_report.REPORTS:
        raise ValueError(f"Unknown Bandit report: {report!r}")
    ini = output / STAGED_CONFIG
    shutil.copyfile(pinned_file(config, repository_root), ini)
    sarif = output / "bandit.sarif"
    from_json = report == bandit_report.JSON_TO_SARIF
    written = output / "bandit.json" if from_json else sarif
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
    record = invoke_fn(argv, source, output, "bandit", timeout_seconds)
    if from_json:
        require_report(written, record, output, "bandit", "bandit", "JSON")
        bandit_report.convert_json_report(
            written, sarif, version=version, exit_code=record.get("exit_code")
        )
        # The step names the report its SARIF was written from, and that report's hash.
        record = cast(ProcessRecord, {**record, "report": report, "report_sha256": digest(written)})
    elif not sarif.exists():
        raise RuntimeError("Scanner produced no SARIF output")
    findings, complete = sarif_findings(sarif, "bandit", snapshot_sha256)
    complete = step_complete(sarif, record, complete, reader=sarif_reader)
    record["raw_findings"] = len(findings)
    record["sarif_sha256"] = digest(sarif)
    if record["status"] == "completed" and not complete:
        record["status"] = "partial"
    return record, findings, complete
