#!/usr/bin/env bash
# Start the fault-injection worker for the CWE-22 JavaScript checks (from the repository root):
#   bash artifacts/cwe22js-eval/fault/start_fault_worker.sh
# A second worker of the stack's worker image listens only on the queue "faults", with the
# wrapper fault/codeql first on PATH. Stop it with: docker rm -f fault-worker-pt
set -euo pipefail
export MSYS_NO_PATHCONV=1
printf 'none none\n' > artifacts/cwe22js-eval/fault/mode
docker rm -f fault-worker-pt >/dev/null 2>&1 || true
docker compose run -d --name fault-worker-pt --no-deps \
  -v "$(pwd -W)/artifacts/cwe22js-eval/fault:/fault" worker \
  sh -c 'export PATH=/fault:$PATH; exec celery -A app.workers.celery_app:celery_app worker --concurrency=1 -Q faults -n fault@%h'
docker exec fault-worker-pt sh -c 'command -v codeql; head -3 /fault/codeql'
