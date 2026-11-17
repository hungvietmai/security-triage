"""Inside a container of the worker image: run the CWE-918 member's queries on every job's snapshot.

    python /ghsa/ghsa_runner.py /ghsa/JOBS.json /out

Each job names a snapshot archive (top folder `src/`), its SHA-256 and the languages to analyze, in
order: the case language first, then every other profile language present in the snapshot (the
application analyzes every profile language that has a file in the snapshot). The archive is
unpacked with the application's own `unpack` and limits; then, for each language, the application's
own adapter `app.scanners.codeql.run_codeql` runs with the configuration of ssrf-v0.1 for that
language, read from the image (/srv/triage/profiles/ssrf-v0.1/LANGUAGE.json): database creation
and analysis, `jobs` threads, 2048 MB (the value the application passes), `timeout_seconds` each,
the pinned queries with their hashes checked. No other query runs. Section 26.5 showed that this
gives the same CWE-918 alerts as the `codeql-ssrf` pass of a multi-cwe-v0.6 scan.

The source is never executed. For each job, OUT/<name>/<language>/ holds the SARIF and the tool's
logs, and OUT/<name>/result.json the outcome:

- `preparation_error`: the archive differs from its recorded hash, or `unpack` refuses it;
- per language `status`: `completed` or `partial` as the adapter reports them, `failed` when database
  creation or analysis fails or times out (or no SARIF is written), with each process record (status,
  exit code, seconds) kept;
- `infrastructure_error`: any other exception (disk, container, Docker), recorded with its traceback.

A job whose result.json exists is skipped, so a stopped run resumes without running a tool twice.
Rerunning a job after an infrastructure error is done by rerun_infrastructure.py, which first moves
the earlier output aside.
"""

import hashlib
import json
import shutil
import sys
import tempfile
import time
import traceback
import zipfile
from pathlib import Path

from app.scanners.acquisition import MAX_FILES, MAX_UNPACKED, unpack
from app.scanners.codeql import run_codeql
from app.scanners.process import invoke

PACKS = {
    "javascript": Path("/opt/codeql/qlpacks/codeql/javascript-queries/2.4.6"),
    "python": Path("/opt/codeql/qlpacks/codeql/python-queries/1.8.11"),
}
PROFILES = {language: json.loads(Path(f"/srv/triage/profiles/ssrf-v0.1/{language}.json").read_text(encoding="utf-8"))
            for language in PACKS}
RAM_MB = 2048


def slim(finding):
    return {key: finding[key] for key in ("raw_id", "tool", "rule_id", "reported_path", "reported_region",
                                          "reported_cwes", "message")}


def run_language(language, source, sha256, out):
    profile = PROFILES[language]
    records = []

    def recording_invoke(*args, **kwargs):
        record = invoke(*args, **kwargs)
        records.append({k: record.get(k) for k in ("name", "status", "exit_code", "seconds", "error")}
                       | {"step": args[3] if len(args) > 3 else kwargs.get("name")})
        return record

    work = Path(tempfile.mkdtemp())
    started = time.monotonic()
    try:
        run = run_codeql(
            binary="codeql", language=language, source=source, output=work, snapshot_sha256=sha256,
            query_pack=PACKS[language], queries=profile["codeql_queries"],
            expected_query_sha256=profile["codeql_query_sha256"], jobs=profile["jobs"], ram_mb=RAM_MB,
            timeout_seconds=profile["timeout_seconds"], invoke_fn=recording_invoke,
        )
        result = {"status": run.analyze_record["status"], "complete": run.complete,
                  "query_files": run.query_files, "findings": [slim(f) for f in run.findings]}
        if result["status"] not in ("completed", "partial"):
            # Analysis failed or timed out but wrote SARIF: the application records the pass as
            # failed (its alerts are kept, not ranked). Here: failed, alerts kept, never "missed".
            result["status_detail"] = result["status"]
            result["status"] = "failed"
    except (RuntimeError, ValueError) as exc:
        result = {"status": "failed", "error": repr(exc)[:300], "findings": []}
    result["seconds"] = round(time.monotonic() - started, 1)
    result["processes"] = records
    out.mkdir(parents=True, exist_ok=True)
    # The files the extractor put in the database (its source archive), kept for the review of
    # missed cases: the database itself is deleted with the work folder.
    source_archive = work / "codeql-db" / "src.zip"
    if source_archive.exists():
        with zipfile.ZipFile(source_archive) as bundle:
            names = sorted(name for name in bundle.namelist() if not name.endswith("/"))
        (out / "extracted-files.txt").write_text("\n".join(names) + "\n", encoding="utf-8")
        result["extracted_files"] = len(names)
    for path in work.iterdir():
        if path.is_file() and path.suffix in (".sarif", ".log", ".json"):
            shutil.copyfile(path, out / path.name)
    shutil.rmtree(work, ignore_errors=True)
    return result


def main(jobs_path, out_root):
    jobs = json.loads(Path(jobs_path).read_text(encoding="utf-8"))
    for job in jobs:
        out = Path(out_root) / job["name"]
        if (out / "result.json").exists():
            continue
        out.mkdir(parents=True, exist_ok=True)
        result = {"name": job["name"], "sha256": job["sha256"], "languages": {}, "started_at": time.time()}
        work = Path(tempfile.mkdtemp())
        try:
            archive = Path(job["archive"])
            try:
                if hashlib.sha256(archive.read_bytes()).hexdigest() != job["sha256"]:
                    raise ValueError("archive hash differs from the job")
                source = unpack(archive, work / "source", "src", max_unpacked_bytes=MAX_UNPACKED,
                                max_files=MAX_FILES)
            except ValueError as exc:
                result["preparation_error"] = repr(exc)[:300]
            else:
                for language in job["languages"]:
                    result["languages"][language] = run_language(language, source, job["sha256"], out / language)
        except Exception:  # anything else is the infrastructure's, not the tool's
            result["infrastructure_error"] = traceback.format_exc()[-1500:]
        finally:
            shutil.rmtree(work, ignore_errors=True)
        result["finished_at"] = time.time()
        (out / "result.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
        print(job["name"], {lang: (r["status"], len(r["findings"]), r["seconds"])
                            for lang, r in result["languages"].items()},
              result.get("preparation_error", ""), "INFRA" if "infrastructure_error" in result else "", flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
