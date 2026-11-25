# Baselines C (CodeQL) and S (Semgrep) for one snapshot, inside the worker image.
# Mounts: /src (snapshot, read-only), /tools (this directory, read-only), /out (results).
set -u
OUT=/out
STATUS=$OUT/status.txt
: > "$STATUS"
mkdir -p /tmp/work

echo "codeql_version=$(codeql version --format=terse)" >> "$STATUS"
echo "semgrep_version=$(semgrep --version)" >> "$STATUS"

t0=$(date +%s)
codeql database create /tmp/work/db --language=javascript --source-root=/src --threads=0 --ram=6000 \
  > "$OUT/codeql-create.log" 2>&1
echo "create_exit=$?" >> "$STATUS"
echo "create_seconds=$(( $(date +%s) - t0 ))" >> "$STATUS"

python3 - <<'PY'
import json, zipfile
names = sorted(zipfile.ZipFile("/tmp/work/db/src.zip").namelist())
json.dump(names, open("/out/codeql-src-files.json", "w"), indent=0)
PY

for suite in security-extended security-and-quality; do
  ts=$(date +%s)
  codeql database analyze /tmp/work/db "codeql/javascript-queries:codeql-suites/javascript-$suite.qls" \
    --format=sarif-latest --output="$OUT/codeql-$suite.sarif" --threads=0 --ram=6000 \
    > "$OUT/codeql-$suite.log" 2>&1
  echo "analyze_${suite}_exit=$?" >> "$STATUS"
  echo "analyze_${suite}_seconds=$(( $(date +%s) - ts ))" >> "$STATUS"
done

ts=$(date +%s)
SEMGREP_ENABLE_VERSION_CHECK=0 semgrep scan --config /tools/rules-js --json --metrics=off \
  --output "$OUT/semgrep.json" /src > "$OUT/semgrep.log" 2>&1
echo "semgrep_exit=$?" >> "$STATUS"
echo "semgrep_seconds=$(( $(date +%s) - ts ))" >> "$STATUS"
echo "done" >> "$STATUS"
