#!/usr/bin/env bash
# Freeze PROTOCOL-GHSA-SSRF.md and every file it relies on, before the first CodeQL run on the set.
#   bash artifacts/cwe918-eval/ghsa/freeze.sh
# Writes PROTOCOL-GHSA-SSRF.sha256 and PROTOCOL-GHSA-SSRF.frozen-at.txt; refuses if runs/ exists.
# The 128 snapshot archives are pinned by their SHA-256 in cases.json (hashed here) and checked one
# by one by run_measure.sh.
set -euo pipefail
G=artifacts/cwe918-eval/ghsa
[ ! -e $G/runs ] || { echo "runs/ exists: the measurement has started" >&2; exit 1; }
{
  for f in PROTOCOL-GHSA-SSRF.md LABELING.md inventory.py build_cases.py make_packets.py preflight.py \
           merge_labels.py ghsa_runner.py make_jobs.py run_measure.sh rerun_infrastructure.py score.py \
           candidates.json project-tables.json cases.json build-log.json cases-first-build.json \
           build-log-first-build.json labels.json label-review.json image-files.frozen.sha256 \
           jobs-0.json jobs-1.json jobs-2.json jobs-3.json preflight-out/preflight.json \
           rehearsal/make_rehearsal.py rehearsal/pre.tgz rehearsal/post.tgz rehearsal/jobs.json \
           rehearsal/cases.json rehearsal/labels.json advisories/fetched-at.txt; do
    echo $G/$f
  done
  ls $G/labels/*.json $G/labels/*.txt $G/advisories/page-*.json | sort
  echo profiles/ssrf-v0.1/DETECTION.md
  echo profiles/ssrf-v0.1/profile.json
  echo profiles/ssrf-v0.1/python.json
  echo profiles/ssrf-v0.1/javascript.json
  echo profiles/multi-cwe-v0.6/profile.json
} | xargs sha256sum > $G/PROTOCOL-GHSA-SSRF.sha256
date -u +%Y-%m-%dT%H:%M:%SZ > $G/PROTOCOL-GHSA-SSRF.frozen-at.txt
wc -l < $G/PROTOCOL-GHSA-SSRF.sha256
grep PROTOCOL-GHSA-SSRF.md $G/PROTOCOL-GHSA-SSRF.sha256
cat $G/PROTOCOL-GHSA-SSRF.frozen-at.txt
