"""Create the demo projects and scan them for real, through the application's own API.

python docs/demo/demo_projects.py <api base, e.g. http://127.0.0.1:8000>

Used to prepare the data of the demo script (docs/demo/kich-ban-trinh-dien.md, section 0).

Every project is real source code from the repository's development data (never a held-out or
H8/H9 set): a SecBench npm case, a GHSA pre-patch commit and a deliberately vulnerable app. Each
is scanned with minimal-v0.3 (the default, improved configuration) and with minimal-v0.2 (the
thesis's evaluated configuration, kept for reproduction). Scans are queued one project at a time
and awaited; nothing is fabricated: the numbers are whatever the scans produce.
Idempotent: a project that already exists by name is reused, a profile already scanned with a
result for that source is not scanned again. Each project then gets the user protection.
"""

import json
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1].rstrip("/") + "/api/v1"
PROFILES = ("minimal-v0.3", "minimal-v0.2")
PROTECTION_REASON = "Dự án trình diễn đã chuẩn bị sẵn. Bỏ bảo vệ trước khi muốn xóa."

PROJECTS = [
    {
        "name": "curling 0.2.0 — chèn lệnh hệ điều hành (npm)",
        "description": (
            "Gói npm curling 0.2.0: một trường hợp chèn lệnh (CWE-78) trong JavaScript "
            "của bộ SecBench.js. Dữ liệu phát triển của dự án; quét thật từ npm."
        ),
        "source": {"kind": "npm", "package": "curling", "version": "0.2.0"},
    },
    {
        "name": "send — duyệt đường dẫn (GitHub, trước bản vá)",
        "description": (
            "visionmedia/send ở commit trước bản vá của một advisory GHSA về duyệt đường "
            "dẫn (CWE-22) trong JavaScript. Dữ liệu phát triển của dự án; quét thật từ GitHub."
        ),
        "source": {
            "kind": "github",
            "owner": "visionmedia",
            "repo": "send",
            "commit": "463d1c92267d0b84e5df27f2aecad62859d5a57b",
        },
    },
    {
        "name": "PyGoat — ứng dụng web cố ý có lỗi (Python, JavaScript)",
        "description": (
            "adeyosemanputra/pygoat: ứng dụng Django cố ý chứa lỗ hổng, nhiều nhóm lỗi và "
            "hai ngôn ngữ. Dữ liệu phát triển, không có nhãn; quét thật từ GitHub."
        ),
        "source": {
            "kind": "github",
            "owner": "adeyosemanputra",
            "repo": "pygoat",
            "commit": "2aa4cc14f251e4a780e94e200aed6b36a5b15c21",
        },
    },
]


def call(method: str, path: str, body: object | None = None) -> object:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        BASE + path, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8")[:400]
        raise SystemExit(f"{method} {path}: HTTP {error.code} {detail}") from None


def find_project(name: str) -> dict | None:
    page = call("GET", "/projects?limit=100&q=" + urllib.request.quote(name[:40]))
    assert isinstance(page, dict)
    return next((p for p in page["items"] if p["name"] == name), None)


summary = []
for spec in PROJECTS:
    project = find_project(spec["name"]) or call(
        "POST", "/projects", {"name": spec["name"], "description": spec["description"]}
    )
    assert isinstance(project, dict)
    existing = call("GET", f"/projects/{project['id']}/scans?limit=100")
    assert isinstance(existing, dict)
    have = {s["profile"] for s in existing["items"] if s["status"] in ("completed", "partial")}
    queued = []
    for profile in PROFILES:
        if profile in have:
            print(f"{spec['name']}: {profile} already has a result, not rescanned")
            continue
        accepted = call(
            "POST",
            f"/projects/{project['id']}/scans",
            {"source": spec["source"], "profile": profile},
        )
        assert isinstance(accepted, dict)
        queued.append((profile, accepted["scan_id"]))
        print(f"{spec['name']}: queued {profile} {accepted['scan_id']}")
    start = time.time()
    while queued:
        states = {sid: call("GET", f"/scans/{sid}") for _, sid in queued}
        if all(s["status"] not in ("queued", "running") for s in states.values()):
            break
        if time.time() - start > 3600:
            raise SystemExit("timeout waiting for scans")
        time.sleep(10)
    for profile, sid in queued:
        scan = call("GET", f"/scans/{sid}")
        assert isinstance(scan, dict)
        line = (
            f"{spec['name']} | {profile} | {scan['status']} | units {scan.get('unit_counts')}"
            f" | lists {scan.get('disposition_counts')}"
        )
        print(line)
        summary.append(line)
    # A prepared project must not be deleted by mistake while deletion is being shown: protect it
    # (the user protection, which the UI shows and can lift with a confirmation).
    if not project.get("protection"):
        call(
            "PUT",
            f"/projects/{project['id']}/protection",
            {"protection": "user", "reason": PROTECTION_REASON},
        )
        print(f"{spec['name']}: protected (user)")
print("\n".join(summary))
