"""Rehearsal set for the CWE-918 GHSA measurement: development data only, never a case of the main set.

    python -I artifacts/cwe918-eval/ghsa/rehearsal/make_rehearsal.py

Pre-patch snapshot: the five-family development input (artifacts/cwe918-eval/dev-input/five-families),
repacked with top folder `src/`. Post-patch snapshot: the same files with two hand-written fixes:

- fetch_app.py, route /feed: the request URL taken from the query becomes a constant URL (the sink
  line is replaced: the mapping is "changed");
- fetcher.js, route /proxy: an allowlist check is added before the request, the request line is
  unchanged (the mapping is "equal", one line lower).

Writes pre.tgz, post.tgz, cases.json, labels.json and jobs.json (paths as the container sees them,
/ghsa/rehearsal/...). Labels are written by hand here, from the two fixes above.
"""

import hashlib
import io
import json
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[1] / "dev-input" / "five-families"
FIXES = {
    "fetch_app.py": ('    return urllib.request.urlopen(request.args["feed"]).read()\n',
                     '    return urllib.request.urlopen("https://feeds.example.com/a.xml").read()\n'),
    "fetcher.js": ('app.get("/proxy", async (req, res) => {\n',
                   'app.get("/proxy", async (req, res) => {\n'
                   '  if (!["https://a.example.com/"].includes(req.query.url)) return res.status(400).end();\n'),
}


def pack(target, patched):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.PAX_FORMAT) as bundle:
        for path in sorted(SOURCE.rglob("*")):
            relative = path.relative_to(SOURCE).as_posix()
            info = tarfile.TarInfo("src/" + relative)
            info.mtime = 0
            if path.is_dir():
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                bundle.addfile(info)
                continue
            data = path.read_bytes()
            if patched and relative in FIXES:
                old, new = FIXES[relative]
                text = data.decode("utf-8")
                assert text.count(old) == 1, relative
                data = text.replace(old, new).encode("utf-8")
            info.size, info.mode = len(data), 0o644
            bundle.addfile(info, io.BytesIO(data))
    target.write_bytes(buffer.getvalue())
    return hashlib.sha256(buffer.getvalue()).hexdigest()


def main():
    digests = {side: pack(HERE / f"{side}.tgz", side == "post") for side in ("pre", "post")}
    jobs = [{"name": f"rehearsal-{side}", "archive": f"/ghsa/rehearsal/{side}.tgz", "sha256": digests[side],
             "languages": ["python", "javascript"]} for side in ("pre", "post")]
    cases = [{"case": f"rehearsal-{language}", "language": language, "scope": "repository",
              "snapshots": {"pre": {"sha256": digests["pre"]}, "post": {"sha256": digests["post"]}},
              "jobs": {"pre": "rehearsal-pre", "post": "rehearsal-post"},
              "archives": {"pre": "pre.tgz", "post": "post.tgz"}, "patch_regions": []}
             for language in ("python", "javascript")]
    labels = [
        {"case": "rehearsal-python", "case_label": "labeled", "weakness_kind": "request_sink",
         "locations": [{"file": "fetch_app.py", "start": 22, "end": 22, "pre": "Có lỗi", "certainty": "cao",
                        "post": "An toàn", "call": "urllib.request.urlopen(request.args[\"feed\"])",
                        "evidence": "hand-written fix: the URL becomes a constant"}]},
        {"case": "rehearsal-javascript", "case_label": "labeled", "weakness_kind": "request_sink",
         "locations": [{"file": "fetcher.js", "start": 14, "end": 14, "pre": "Có lỗi", "certainty": "cao",
                        "post": "An toàn", "call": "axios.get(req.query.url)",
                        "evidence": "hand-written fix: an allowlist check before the request"}]},
    ]
    for name, data in (("jobs", jobs), ("cases", cases), ("labels", labels)):
        (HERE / f"{name}.json").write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    print(digests)


if __name__ == "__main__":
    main()
