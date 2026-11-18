"""Decide the development units with the application's own code: keep_detected, then rule G6.

    cd backend && uv run python ../artifacts/cwe22js-eval/rule/emulate_g6.py SCAN_JSON EVIDENCE_DIR OUT_JSON

SCAN_JSON is a dev-scan file (rule/dev_scan.py: the two standard queries' alerts with their raw SARIF
results); EVIDENCE_DIR holds the evidence pack's SARIF per database (rule/run_pack.py). For every snapshot
the alerts become findings as the worker's SARIF reader makes them, `detection.keep_detected` makes the
units of path-traversal-js-v0.3, and `path_evidence.adjudicate_server_chosen_paths` decides them with the
pack's results and the profile's evidence specification. A snapshot whose detection or evidence run did not
complete is decided as the worker would: nothing filtered. Writes one row per unit.
"""

import json
import sys
from pathlib import Path

from app.core.config import get_settings
from app.scanners.profile import load_member_profile
from app.scanners.sarif import sarif_findings
from app.triage.path_evidence import adjudicate_server_chosen_paths
from app.workflows.scans.detection import DETECTION_UNIT_VERSION, keep_detected

FAMILY = "path-traversal"


def main(scan_json, evidence_dir, out_json):
    member = load_member_profile(get_settings().triage_root, "profiles/path-traversal-js-v0.3/profile.json")
    evidence = member.evidence
    scans = json.loads(Path(scan_json).read_text(encoding="utf-8"))["snapshots"]
    summary = json.loads((Path(evidence_dir) / "summary.json").read_text(encoding="utf-8"))
    rows = []
    for key, entry in scans.items():
        if not entry.get("alerts"):
            continue
        name = key.replace("|", "@")
        findings = []
        for index, alert in enumerate(entry["alerts"]):
            result = alert["raw_result"]
            region = result["locations"][0]["physicalLocation"]["region"]
            findings.append({
                "raw_id": f"codeql-path-traversal:0:{index}", "tool": "codeql", "snapshot_sha256": "dev",
                "rule_id": alert["rule"], "reported_path": alert["path"], "reported_region": region,
                "reported_cwes": [], "message": result["message"]["text"], "raw_result": result,
            })
        complete = entry.get("analysis") == "completed" and bool(entry.get("complete"))
        units, assessments = keep_detected(findings, snapshot_sha256="dev", family=FAMILY,
                                           rules=member.rules["javascript"], priority=member.priority,
                                           complete=complete, provenance={"reconciler_version": DETECTION_UNIT_VERSION})
        sarif = Path(evidence_dir) / f"{name}.sarif"
        ran = summary.get(name, {}).get("returncode") == 0 and sarif.is_file()
        evidence_findings = sarif_findings(sarif, "codeql-evidence-path-traversal", "dev")[0] if ran else []
        decided = adjudicate_server_chosen_paths(
            units, assessments, findings=findings, evidence_findings=evidence_findings,
            evidence_status="completed" if ran else None, complete=complete, rule=evidence.rule,
            control_rule=evidence.control_rule, evidence_rule=evidence.evidence_rule,
            filterable_rules=evidence.filterable_rules, query_sha256=evidence.queries,
            evidence_pass="codeql-evidence-path-traversal")
        case, role = key.split("|")
        for unit, assessment in zip(units, decided, strict=True):
            region = unit["reported_region"]
            rows.append({
                "unit": f"{case}|{role}|{unit['path']}|{region['startLine']}:{region.get('startColumn')}",
                "rules": sorted({f["rule_id"] for f in findings if f["raw_id"] in unit["raw_finding_ids"]}),
                "disposition": assessment["disposition"],
                "kept_because": assessment["adjudication"]["kept_because"],
                "evidence_message": (assessment["adjudication"]["evidence"] or [{}])[0].get("message"),
            })
    Path(out_json).write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    filtered = sum(r["disposition"] == "filtered" for r in rows)
    print(len(rows), "units,", filtered, "filtered")


if __name__ == "__main__":
    main(*sys.argv[1:4])
