"""Completeness of the evidence dossiers in stored output of a scan with a safety policy.

    python -m scripts.dossier_completeness <assessments.json | folder> [...] [--json]

Each argument is an `assessments.json` (or `.json.gz`) a scan stored for one language
(the artifact `<language>/assessments.json`), or a folder that is searched for such files.
For every weakness group and language the script counts, per part of the dossier
(`app.triage.dossier.PARTS`), the units whose part is PRESENT AND NOT EMPTY by the rule of
`app.triage.dossier.present`:

    sources        at least one source with a tool and a rule
    location       a path and a start line
    code_evidence  at least one item with a path and a line
    conditions     a non-empty list
    assumptions    a non-empty list
    coverage       at least one step with its status, and a state
    priority       a list rule and a tier
    decision       a final decision and the policy's code

`conditions` and `assumptions` are empty BY DESIGN for a unit no rule proposed to filter: the
table therefore also gives both rates over the units a rule proposed to filter (`*_of_proposals`).
A unit without any dossier counts as absent in every part. The script reads files only; it checks
that a part is present, not that what it cites is correct.
"""

import argparse
import gzip
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from app.triage import dossier

PROPOSAL_PARTS = ("conditions", "assumptions")


def stored_files(arguments: list[str]) -> list[Path]:
    found: list[Path] = []
    for argument in arguments:
        path = Path(argument)
        if path.is_dir():
            # The scan's own file per language; a member's or a held part's file below
            # `families/` or `held/` holds the same units before the dossiers were attached.
            found.extend(
                sorted(
                    item
                    for name in ("assessments.json", "assessments.json.gz")
                    for item in path.rglob(name)
                    if not {"families", "held"} & set(item.relative_to(path).parts)
                )
            )
        elif path.is_file():
            found.append(path)
    return found


def read(path: Path) -> list[dict[str, Any]]:
    data = path.read_bytes()
    if path.suffix == ".gz":
        data = gzip.decompress(data)
    rows: list[dict[str, Any]] = json.loads(data)
    return rows


def completeness(assessments: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Per group `<family>/<language>`: units, and per part the count of present dossier parts."""
    groups: dict[str, Counter[str]] = {}
    for assessment in assessments:
        record: dict[str, Any] = assessment.get("dossier") or {}
        name = f"{record.get('family') or 'no-dossier'}/{record.get('language') or '-'}"
        counts = groups.setdefault(name, Counter())
        counts["units"] += 1
        counts["with_dossier"] += bool(record)
        proposed = (record.get("decision") or {}).get("rule_proposal", {}).get(
            "decision"
        ) == "filter"
        counts["rule_proposals"] += proposed
        final = (record.get("decision") or {}).get("final")
        counts["removed"] += final == "filtered"
        for part in dossier.PARTS:
            there = bool(record) and dossier.present(record, part)
            counts[part] += there
            if proposed and part in PROPOSAL_PARTS:
                counts[f"{part}_of_proposals"] += there
        if final == "filtered":
            # The hard rule: a removed unit has traceable code evidence and known coverage.
            counts["removed_traceable"] += dossier.traceable(record.get("code_evidence") or [])
            counts["removed_with_coverage"] += dossier.coverage_known(record.get("coverage") or {})
    table: dict[str, dict[str, Any]] = {}
    for name, counts in sorted(groups.items()):
        units = counts["units"]
        row: dict[str, Any] = {
            "units": units,
            "with_dossier": counts["with_dossier"],
            "rule_proposals": counts["rule_proposals"],
            "removed": counts["removed"],
            "removed_traceable": counts["removed_traceable"],
            "removed_with_coverage": counts["removed_with_coverage"],
            "parts": {
                part: {"present": counts[part], "rate": round(counts[part] / units, 4)}
                for part in dossier.PARTS
            },
        }
        for part in PROPOSAL_PARTS:
            proposals = counts["rule_proposals"]
            row["parts"][f"{part}_of_proposals"] = {
                "present": counts[f"{part}_of_proposals"],
                "rate": round(counts[f"{part}_of_proposals"] / proposals, 4) if proposals else None,
            }
        table[name] = row
    return table


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--json", action="store_true", help="print the table as JSON")
    args = parser.parse_args(argv)
    files = stored_files(args.paths)
    if not files:
        print("no assessments.json found", file=sys.stderr)
        return 2
    assessments: list[dict[str, Any]] = []
    for path in files:
        assessments.extend(read(path))
    table = completeness(assessments)
    if args.json:
        print(
            json.dumps(
                {"schema": dossier.SCHEMA, "files": [str(p) for p in files], "groups": table},
                indent=2,
            )
        )
        return 0
    parts = [*dossier.PARTS, *(f"{part}_of_proposals" for part in PROPOSAL_PARTS)]
    print(f"{len(files)} file(s), {len(assessments)} units; dossier schema {dossier.SCHEMA}")
    for name, row in table.items():
        print(
            f"\n{name}: units {row['units']}, with a dossier {row['with_dossier']}, "
            f"rule proposals {row['rule_proposals']}, removed {row['removed']} "
            f"(traceable {row['removed_traceable']}, coverage known {row['removed_with_coverage']})"
        )
        for part in parts:
            cell = row["parts"][part]
            rate = "n/a" if cell["rate"] is None else f"{cell['rate']:.1%}"
            print(f"  {part:28s} {cell['present']:6d}  {rate}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
