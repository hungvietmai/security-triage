#!/usr/bin/env bash
# Run the steps of security-triage-pr.yml on this machine, against the local stack, for one commit.
#
#   bash docs/demo/ci/run-local.sh [OWNER/REPO@COMMIT] [OUTPUT] [standard|deep-review]
#
# Defaults: the demo commit (mem0, the commit before the fix of GHSA-7587-9684-52r6), the folder
# artifacts/cwe89-modes/ci-local, and the deep-review path (both modes and the comparison). The stack
# must be up (`docker compose up --build -d --wait`). The job summary the workflow would show is written
# to OUTPUT/job-summary.md. Nothing of the scanned source is executed.
set -euo pipefail
TARGET=${1:-mem0ai/mem0@3a9fcdbec25febac83cdad423cce619a10ca0e69}
OUT=${2:-artifacts/cwe89-modes/ci-local}
LABEL=${3:-deep-review}
API=${TRIAGE_API:-http://localhost:8000}
# The interpreter: $PYTHON, else python3 when it runs (on Windows it may be a Store alias), else python.
PY=${PYTHON:-}
if [ -z "$PY" ]; then
  if python3 -c "" > /dev/null 2>&1; then PY=python3; else PY=python; fi
fi
mkdir -p "$OUT"
SUMMARY="$OUT/job-summary.md"
: > "$SUMMARY"
if [ "$LABEL" = "deep-review" ]; then
  "$PY" tools/triage_cli.py modes --api "$API" --github "$TARGET" --output "$OUT"
  cat "$OUT/standard/summary.md" "$OUT/deep/summary.md" "$OUT/compare/comparison.md" >> "$SUMMARY"
else
  "$PY" tools/triage_cli.py scan --api "$API" --github "$TARGET" --mode standard --output "$OUT/standard"
  cat "$OUT/standard/summary.md" >> "$SUMMARY"
fi
# What the workflow uploads to code scanning.
"$PY" - "$OUT/standard/report.sarif" <<'PY'
import json, sys
log = json.load(open(sys.argv[1], encoding="utf-8"))
assert log["version"] == "2.1.0" and log["runs"], "not a SARIF 2.1.0 log with runs"
print("SARIF ok:", sum(len(run["results"]) for run in log["runs"]), "results in", len(log["runs"]), "runs")
PY
echo "job summary: $SUMMARY"
