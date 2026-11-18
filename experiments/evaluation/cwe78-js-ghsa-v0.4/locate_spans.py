"""Call spans of the sink locator on the pinned held-out archives, for the wrong-merge check.

Runs inside the worker image, with the repository mounted read-only at /repo and this folder
writable at /work:

    docker run --rm -v <repo>:/repo:ro -v <repo>/artifacts/cwe78-js-eval/ghsa:/work \
        --entrypoint python security-triage-worker:latest /work/locate_spans.py

For every scanned snapshot it unpacks the pinned archive with the worker's own unpack(), applies
the worker's Semgrep target selection and runs the worker's sink locator (sink-locator-v1), the
same steps the scan ran. Writes spans.json: "<case>|<role>|<path>|<start line>" -> [start line,
end line] of each located call. Nothing of the scanned code is run.
"""

import json
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, "/app")

from app.scanners.acquisition import MAX_FILES, MAX_UNPACKED, list_source_files, load_source_texts, unpack  # noqa: E402
from app.scanners.process import invoke  # noqa: E402
from app.scanners.semgrep import control_semgrep_targets, run_sink_locator  # noqa: E402
from app.triage.sinks_javascript import parse_javascript_sink_output  # noqa: E402

WORK = Path("/work")
LOCATOR = Path("/repo/experiments/locators/sink-locator-v1-javascript.yaml")


def main():
    cases = json.loads((WORK / "cases.json").read_bytes())["cases"]
    spans = {}
    for case in cases:
        for role in ("pre", "post"):
            if not (WORK / "runs" / case["case"] / role / "manifest.json").is_file():
                continue
            archive = WORK / "archives" / case["snapshots"][role]["archive"]
            work = Path(tempfile.mkdtemp())
            try:
                with tarfile.open(archive, "r:gz") as bundle:
                    first = bundle.next()
                root = PurePosixPath(first.name).parts[0] if first else ""
                tree = unpack(archive, work / "source", root, max_unpacked_bytes=MAX_UNPACKED, max_files=MAX_FILES)
                control_semgrep_targets(tree, "worker-controlled-v1")
                texts = load_source_texts(tree, list_source_files(tree), "javascript")
                output = work / "out"
                output.mkdir()
                record, text = run_sink_locator(binary="semgrep", source=tree, output=output, rule=LOCATOR,
                                                jobs=1, timeout_seconds=600, invoke_fn=invoke)
                if record["status"] != "completed":
                    print(case["case"], role, "locator", record["status"], flush=True)
                    continue
                for sink in parse_javascript_sink_output(text, texts):
                    span = sink["span"]
                    spans[f"{case['case']}|{role}|{sink['path']}|{span['startLine']}"] = [span["startLine"], span["endLine"]]
            finally:
                shutil.rmtree(work, ignore_errors=True)
            print(case["case"], role, "done", flush=True)
    (WORK / "spans.json").write_text(json.dumps(spans, indent=1, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
