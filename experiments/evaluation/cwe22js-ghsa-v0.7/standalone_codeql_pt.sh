#!/bin/sh
# Standalone CodeQL run of the pinned CWE-22 JavaScript queries, outside the application.
#
# Runs inside a throwaway container of the worker image (same CodeQL bundle and query packs):
#   docker run --rm --entrypoint sh -v <archive dir>:/in:ro -v <out dir>:/out \
#     security-triage-worker:<tag> /in/standalone_codeql_pt.sh /in/<archive>.tgz NAME LANGUAGE
#
# LANGUAGE is python or javascript. The archive is a stored snapshot (one top-level folder). It is
# unpacked as the worker unpacks it (the top folder becomes the source root), a fresh database
# of that language is created with the options of app/scanners/codeql.py (`run_codeql`: build
# mode none, one thread, 2048 MB) and the queries of profiles/path-traversal-js-v0.1/LANGUAGE.json are
# analyzed with the options of `run_codeql_evidence` (--rerun, one thread, 2048 MB). No other
# query runs on that database. Nothing in the source is executed.
set -eu
archive=$1
name=$2
language=$3
work=$(mktemp -d)
mkdir -p "$work/unpacked" "$work/source"
tar -xzf "$archive" -C "$work/unpacked"
top=$(ls "$work/unpacked")
[ "$(echo "$top" | wc -l)" = 1 ] || { echo "archive has more than one top-level entry" >&2; exit 2; }
cp -a "$work/unpacked/$top/." "$work/source/"
case "$language" in
  javascript)
    pack=/opt/codeql/qlpacks/codeql/javascript-queries/2.4.6
    queries="Security/CWE-022/TaintedPath.ql Security/CWE-022/ZipSlip.ql"
    ;;
  *) echo "unknown language $language" >&2; exit 2 ;;
esac
paths=""
for query in $queries; do paths="$paths $pack/$query"; done
out="/out/$name.$language"
(cd "$pack" && sha256sum $queries) > "$out.queries.sha256"
start=$(date +%s)
/opt/codeql/codeql database create "$work/db" --language="$language" --source-root "$work/source" \
  --build-mode=none --threads 1 --ram=2048 > "$out.create.log" 2>&1
created=$(date +%s)
# shellcheck disable=SC2086
/opt/codeql/codeql database analyze "$work/db" $paths --format=sarif-latest \
  --output "$out.sarif" --rerun --threads 1 --ram=2048 > "$out.analyze.log" 2>&1
done_at=$(date +%s)
echo "{\"create_seconds\": $((created - start)), \"analyze_seconds\": $((done_at - created))}" > "$out.timing.json"
/opt/codeql/codeql version --format=terse > "$out.codeql-version.txt"
rm -rf "$work"
