"""Run the frozen locate_spans.py, tolerating snapshots whose locator output the parser rejects.

Not frozen; deviation D4 of PROTOCOL-CWE78-JS-DEVIATIONS.md. The frozen script stops at the first
snapshot where parse_javascript_sink_output raises (the bug of deviation D3), so spans.json is never
written. This wrapper loads locate_spans.py unchanged and replaces only that one name in its
namespace: on ValueError it prints the rejected call text and yields no span for the snapshot. Such a
snapshot's scan failed with the same error, so it is outside every table.

    docker run --rm -v <repo>:/repo:ro -v <repo>/artifacts/cwe78-js-eval/ghsa:/work \
        --entrypoint python security-triage-worker:latest /work/locate_spans_tolerant.py
"""

import importlib.util
import json
import sys

sys.path.insert(0, "/app")

from app.triage import sinks_javascript  # noqa: E402

spec = importlib.util.spec_from_file_location("locate_spans", "/work/locate_spans.py")
assert spec is not None and spec.loader is not None
frozen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frozen)
original = frozen.parse_javascript_sink_output


def rejected_calls(text, sources):
    """The located texts that _call_parts rejects, with their place."""
    out = []
    for result in json.loads(text)["results"]:
        source = sources.get(result["path"])
        if source is None:
            continue
        call = sinks_javascript._slice_utf8(source, result["start"]["offset"], result["end"]["offset"])
        if sinks_javascript._call_parts(call) is None:
            out.append({"path": result["path"], "line": result["start"]["line"], "text": call[:400]})
    return out


def tolerant(text, sources):
    try:
        return original(text, sources)
    except ValueError as error:
        print("LOCATOR OUTPUT REJECTED:", error, flush=True)
        for item in rejected_calls(text, sources):
            print("  rejected:", json.dumps(item, ensure_ascii=False), flush=True)
        return []


frozen.parse_javascript_sink_output = tolerant
frozen.main()
