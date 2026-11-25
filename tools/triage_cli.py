"""Security Triage on the command line: scan a commit in a scan mode, compare two modes, and write
the report, the SARIF export and a Markdown summary (for a pull request or a CI job summary).

Standard library only; it talks to a running Security Triage API.

    python tools/triage_cli.py scan --api http://localhost:8000 --github OWNER/REPO@COMMIT \
        --mode standard --output out/standard
    python tools/triage_cli.py compare --api http://localhost:8000 --scan DEEP_ID \
        --baseline STANDARD_ID --output out/compare
    python tools/triage_cli.py modes --api http://localhost:8000 --github OWNER/REPO@COMMIT \
        --output out

Scan modes (CWE-89 Python; every other family is the same in both):

    standard  multi-cwe-v0.12  CodeQL + Semgrep on the same file selection, merged by SQL call
    deep      multi-cwe-v0.13  also Bandit (JSON report converted to SARIF), and its B608 alerts
                               joined to the call that runs the SQL

multi-cwe-v0.9 is the measured deep-review profile (Bandit writing SARIF itself); --profile runs it.

`--profile` names any other profile of the API instead of a mode. `modes` scans the commit in both
modes, then compares the deep scan with the standard one: which items only the deep mode has (the
extra items to review), which items took Bandit alerts into an item the standard mode already had,
and what data is missing when a tool did not complete. Each listed alert names its result in the
deep scan's report.sarif.

Outputs: scan.json, report.json, report.sarif, summary.md per scan; comparison.json and
comparison.md for a comparison. Exit status 0 when every scan finished (completed or partial), 1
otherwise, 2 for usage errors; with --fail-on-review N, 3 when the standard scan's review list holds
more than N items.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

MODES = {"standard": "multi-cwe-v0.12", "deep": "multi-cwe-v0.13"}
# The measured deep-review profile reads as the deep mode in summaries of its scans.
MODE_OF_PROFILE = {"multi-cwe-v0.9": "deep"} | {profile: mode for mode, profile in MODES.items()}
FINISHED = {"completed", "partial", "failed"}
STATE = {"completed": "xong", "partial": "dở", "failed": "lỗi"}
# Steps that run no analysis of their own (the shared CodeQL database, the sink locator): they show
# only when incomplete. Every other step of a family is listed as what ran.
QUIET_STEPS = {"shared", "locator"}
FAMILY = {
    "command-injection": "CWE-78",
    "path-traversal": "CWE-22",
    "sql-injection": "CWE-89",
    "cross-site-scripting": "CWE-79",
    "ssrf": "CWE-918",
    "parser-differential": "CWE-1471",
}

Request = Callable[[str, str, Any], Any]


def http_client(api: str) -> Request:
    """A JSON client for the API at `api` (raw bytes for the SARIF export)."""
    base = api.rstrip("/") + "/api/v1"

    def request(method: str, path: str, body: Any = None) -> Any:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            base + path, data=data, method=method, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=120) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
            raise SystemExit(f"{method} {path}: HTTP {exc.code}: {detail[:400]}") from None

    return request


def _write(folder: Path, name: str, value: Any) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    text = value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=False)
    (folder / name).write_bytes((text.rstrip("\n") + "\n").encode("utf-8"))


def _parse_github(value: str) -> dict[str, str]:
    try:
        owner_repo, commit = value.split("@")
        owner, repo = owner_repo.split("/")
    except ValueError:
        raise SystemExit("--github takes OWNER/REPO@COMMIT (40 hex characters)") from None
    return {"kind": "github", "owner": owner, "repo": repo, "commit": commit}


def scan(
    request: Request,
    source: dict[str, str],
    profile: str,
    output: Path,
    *,
    project_id: str | None = None,
    timeout: float = 4 * 3600,
    poll: float = 10.0,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Create one scan, wait for it; store scan.json, report.json, report.sarif and summary.md."""
    if project_id is None:
        name = (
            f"triage-cli {source.get('owner')}/{source.get('repo')}@{source.get('commit', '')[:12]}"
        )
        project_id = request("POST", "/projects", {"name": name})["id"]
    accepted = request(
        "POST", f"/projects/{project_id}/scans", {"source": source, "profile": profile}
    )
    scan_id = accepted["scan_id"]
    waited = 0.0
    while (state := request("GET", f"/scans/{scan_id}", None))["status"] not in FINISHED:
        if waited >= timeout:
            raise SystemExit(f"scan {scan_id} still {state['status']} after {timeout:.0f} s")
        sleep(poll)
        waited += poll
    _write(output, "scan.json", state)
    report: dict[str, Any] | None = None
    if state["status"] in {"completed", "partial"}:
        report = request("GET", f"/scans/{scan_id}/report", None)
        _write(output, "report.json", report)
        _write(output, "report.sarif", request("GET", f"/scans/{scan_id}/report.sarif", None))
    _write(output, "summary.md", render_scan(state, report))
    return {"scan": state, "report": report, "project_id": project_id}


def compare(request: Request, scan_id: str, baseline_id: str, output: Path) -> dict[str, Any]:
    """GET /scans/{scan}/compare/{baseline}; store comparison.json and comparison.md."""
    doc = request("GET", f"/scans/{scan_id}/compare/{baseline_id}", None)
    _write(output, "comparison.json", doc)
    _write(output, "comparison.md", render_comparison(doc))
    return doc


def _mode(profile: str | None) -> str:
    mode = MODE_OF_PROFILE.get(profile or "")
    return (
        f"{profile} ({'quét thường' if mode == 'standard' else 'rà sâu'})" if mode else str(profile)
    )


def render_scan(state: dict[str, Any], report: dict[str, Any] | None) -> str:
    """A Markdown summary of one scan: what ran, what is to review, what did not complete."""
    lines = [
        f"## Security Triage: {_mode(state.get('profile'))}",
        "",
        f"- Lượt quét `{state['id']}`, trạng thái "
        f"**{STATE.get(state['status'], state['status'])}**.",
        f"- Snapshot `{(state.get('snapshot') or {}).get('sha256')}`.",
    ]
    if state.get("error_message"):
        lines.append(f"- Lỗi: {state['error_message']}")
    if report is None:
        return "\n".join(lines)
    stages = report["stages"]
    lines += [
        f"- Cảnh báo gốc {stages['detection_alerts']} → ứng viên {stages['candidates']} → "
        f"danh sách rà chính {stages['main_list']} (đã gạn {stages['filtered']}).",
        "",
        "| Nhóm | Ngôn ngữ | Thành viên | Đã chạy | Ứng viên | Rà chính | Đã gạn |",
        "|---|---|---|---|---|---|---|",
    ]
    for family in report["families"]:
        for row in family["languages"]:
            ran = ", ".join(
                s["name"]
                + (
                    ""
                    if s["status"] == "completed"
                    else f" ({STATE.get(s['status'], s['status'])})"
                )
                for s in row.get("steps", [])
                if s["kind"] not in QUIET_STEPS or s["status"] != "completed"
            )
            lines.append(
                f"| {FAMILY.get(family['family'], family['family'])} | {row['language']} | "
                f"{row['profile_id'] or '—'} | {ran or '—'} | {row['candidates']} | "
                f"{row['main_list']} | {row['filtered']} |"
            )
    incomplete = [
        (language, name, step["status"])
        for language, steps in (report.get("steps") or {}).items()
        for name, step in steps.items()
        if step.get("status") not in (None, "completed")
    ]
    if incomplete:
        lines += ["", "**Bước chưa hoàn tất** (dữ liệu của bước đó có thể thiếu):", ""]
        lines += [
            f"- {language} · `{name}`: {STATE.get(st, st)}" for language, name, st in incomplete
        ]
    return "\n".join(lines)


def _where(unit: dict[str, Any]) -> str:
    return f"`{unit['path']}:{unit['start_line']}`"


def _alerts(unit: dict[str, Any], only_new: bool) -> str:
    parts = []
    for alert in unit["alerts"]:
        if only_new and alert.get("in_baseline"):
            continue
        parts.append(
            f"{alert['tool_pass']} `{alert['rule_id'].rsplit('.', 1)[-1]}` "
            f"dòng {alert['start_line']} (SARIF run {alert['sarif_run_index']}, "
            f"kết quả {alert['sarif_result_index']})"
        )
    return "; ".join(parts)


def render_comparison(doc: dict[str, Any], limit: int = 50) -> str:
    """A Markdown summary of what the scan adds to the baseline, family by family."""
    lines = [
        f"## So sánh: {_mode(doc['scan_profile'])} với {_mode(doc['baseline_profile'])}",
        "",
        f"- Cùng snapshot `{doc['snapshot_sha256']}`.",
        "- **Mục mới:** chỉ có ở lượt sau, phải rà thêm. **Mục đã gộp:** mục lượt trước đã có, "
        "nay thêm cảnh báo mới. Mỗi cảnh báo ghi vị trí của nó trong `report.sarif` của lượt sau.",
        "",
        "| Nhóm | Ngôn ngữ | Mục (trước → sau) | Không đổi | Đã gộp | Mới (phải rà thêm) "
        "| Cảnh báo mới | Đủ dữ liệu |",
        "|---|---|---|---|---|---|---|---|",
    ]
    changed, empty = [], []
    for f in doc["families"]:
        if f["baseline_units"] == f["scan_units"] == 0 and f["complete"]:
            empty.append(f"{FAMILY.get(f['family'], f['family'])} {f['language']}")
            continue
        lines.append(
            f"| {FAMILY.get(f['family'], f['family'])} | {f['language']} | {f['baseline_units']} → "
            f"{f['scan_units']} | {f['unchanged']} | {len(f['merged'])} | "
            f"{f['extra_review_items']} | {f['new_alerts']} | "
            f"{'có' if f['complete'] else '**không**'} |"
        )
        if f["merged"] or f["new"] or f["regrouped"] or f["removed"] or f["missing"]:
            changed.append(f)
    if empty:
        lines += ["", f"Không có mục ở cả hai lượt, đủ dữ liệu: {', '.join(empty)}."]
    for f in changed:
        title = f"{FAMILY.get(f['family'], f['family'])} · {f['language']}"
        lines += ["", f"### {title}", ""]
        lines.append(
            f"- {f['new_alerts']} cảnh báo mới: {f['new_alerts_in_merged']} vào mục đã có, "
            f"{f['new_alerts_in_new_units']} thành {f['extra_review_items']} mục mới."
        )
        if not f["invariant_holds"]:
            lines.append(
                f"- Cảnh báo cũ bị chia lại: {len(f['regrouped'])} mục; "
                f"mất {len(f['removed'])} mục."
            )
        for m in f["missing"]:
            files = m.get("unanalysed_files")
            extra = f" Tệp không phân tích được: {', '.join(files)}." if files else ""
            lines.append(
                f"- **Thiếu dữ liệu** ({'lượt sau' if m['scan'] == 'scan' else 'lượt trước'}): "
                f"`{m['step']}` {STATE.get(m['status'], m['status'])}; {m['meaning']}.{extra}"
            )
        if f["new"]:
            lines += ["", "**Mục mới, phải rà thêm:**", ""]
            for unit in f["new"][:limit]:
                lines.append(
                    f"- {_where(unit)} (`{unit['unit_key']}`): {_alerts(unit, only_new=False)}"
                )
            if len(f["new"]) > limit:
                lines.append(f"- … và {len(f['new']) - limit} mục nữa (xem comparison.json).")
        if f["merged"]:
            lines += ["", "**Mục đã gộp thêm cảnh báo:**", ""]
            for unit in f["merged"][:limit]:
                lines.append(
                    f"- {_where(unit)} (`{unit['unit_key']}`): thêm {_alerts(unit, only_new=True)}"
                )
            if len(f["merged"]) > limit:
                lines.append(f"- … và {len(f['merged']) - limit} mục nữa (xem comparison.json).")
    return "\n".join(lines)


def main(
    argv: list[str] | None = None, request_factory: Callable[[str], Request] = http_client
) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("scan", "modes"):
        p = sub.add_parser(name)
        p.add_argument("--api", required=True)
        p.add_argument("--github", required=True, help="OWNER/REPO@COMMIT")
        p.add_argument("--output", required=True, type=Path)
        p.add_argument("--project-id")
        p.add_argument("--timeout", type=float, default=4 * 3600)
        p.add_argument("--fail-on-review", type=int, default=None)
        if name == "scan":
            group = p.add_mutually_exclusive_group(required=True)
            group.add_argument("--mode", choices=sorted(MODES))
            group.add_argument("--profile")
    p = sub.add_parser("compare")
    p.add_argument("--api", required=True)
    p.add_argument("--scan", required=True)
    p.add_argument("--baseline", required=True)
    p.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    request = request_factory(args.api)
    if args.command == "compare":
        compare(request, args.scan, args.baseline, args.output)
        print(f"wrote {args.output / 'comparison.md'}")
        return 0
    source = _parse_github(args.github)
    if args.command == "scan":
        profile = MODES[args.mode] if args.mode else args.profile
        done = scan(
            request, source, profile, args.output, project_id=args.project_id, timeout=args.timeout
        )
        status = done["scan"]["status"]
        print(f"{profile}: {status} -> {args.output}")
        return _exit(status, done["report"], args.fail_on_review)
    standard = scan(
        request,
        source,
        MODES["standard"],
        args.output / "standard",
        project_id=args.project_id,
        timeout=args.timeout,
    )
    deep = scan(
        request,
        source,
        MODES["deep"],
        args.output / "deep",
        project_id=standard["project_id"],
        timeout=args.timeout,
    )
    code = max(
        _exit(standard["scan"]["status"], standard["report"], args.fail_on_review),
        _exit(deep["scan"]["status"], deep["report"], None),
    )
    if standard["report"] is not None and deep["report"] is not None:
        compare(request, deep["scan"]["id"], standard["scan"]["id"], args.output / "compare")
    print(f"standard {standard['scan']['status']}, deep {deep['scan']['status']} -> {args.output}")
    return code


def _exit(status: str, report: dict[str, Any] | None, fail_on_review: int | None) -> int:
    if status == "failed" or report is None:
        return 1
    if fail_on_review is not None and report["stages"]["main_list"] > fail_on_review:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
