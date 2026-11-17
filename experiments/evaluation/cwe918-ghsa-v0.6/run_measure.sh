#!/usr/bin/env bash
# The CWE-918 GHSA measurement of PROTOCOL-GHSA-SSRF.md, run once. From the repository root:
#   bash artifacts/cwe918-eval/ghsa/run_measure.sh
# Refuses to start unless every frozen file, the worker image, the configuration inside the image
# and every snapshot archive are the frozen ones. Then starts four detached containers (they keep
# running if this shell ends); each writes runs/<name>/result.json. A job with a result.json is
# never run again. Check progress with: docker ps --filter name=cwe918-ghsa
set -euo pipefail
export MSYS_NO_PATHCONV=1 PYTHONUTF8=1
G=artifacts/cwe918-eval/ghsa
IMAGE_ID=sha256:272b8a94b39275dff0ce2cb0725a02382ef6d5ecdb74675352704fd6e9f65ae1
sha256sum -c --quiet $G/PROTOCOL-GHSA-SSRF.sha256
[ "$(docker image inspect security-triage-worker:v06-measure --format '{{.Id}}')" = "$IMAGE_ID" ] || { echo "image differs" >&2; exit 1; }
docker run --rm --entrypoint sha256sum "$IMAGE_ID" /srv/triage/profiles/ssrf-v0.1/python.json \
  /srv/triage/profiles/ssrf-v0.1/javascript.json /srv/triage/profiles/ssrf-v0.1/profile.json \
  /srv/triage/profiles/multi-cwe-v0.6/profile.json /app/app/scanners/codeql.py \
  /app/app/scanners/acquisition.py /app/app/scanners/process.py > $G/image-files.sha256
cmp -s $G/image-files.sha256 $G/image-files.frozen.sha256 || { echo "configuration in the image differs" >&2; exit 1; }
python -I -c "
import hashlib, json, sys
cases = json.load(open('$G/cases.json', encoding='utf-8'))
n = 0
for c in cases:
    for side in ('pre', 'post'):
        s = c['snapshots'][side]
        path = '$G/archives/' + c['repository'].replace('/', '__') + '@' + s['commit'] + '.tgz'
        if hashlib.sha256(open(path, 'rb').read()).hexdigest() != s['sha256']:
            sys.exit('archive differs: ' + path)
        n += 1
print(n, 'archives match cases.json')
"
mkdir -p $G/runs
[ -f $G/runs/started-at.txt ] || date -u +%Y-%m-%dT%H:%M:%SZ > $G/runs/started-at.txt
for k in 0 1 2 3; do
  docker run -d --name cwe918-ghsa-$k --entrypoint python -e PYTHONPATH=/app \
    -v "$(pwd -W)/$G:/ghsa:ro" -v "$(pwd -W)/$G/runs:/out" \
    "$IMAGE_ID" /ghsa/ghsa_runner.py /ghsa/jobs-$k.json /out
done
docker ps --filter name=cwe918-ghsa --format '{{.Names}} {{.Status}}'
