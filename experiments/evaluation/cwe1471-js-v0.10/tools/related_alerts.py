"""Every CodeQL and Semgrep alert in the files that take part in each case's mechanism, with its CWE tags.

    python -X utf8 -I artifacts/cwe1471-eval/tools/related_alerts.py OUT_JSON OUT_MD

The file sets name the gate, the readers and the helpers they call, read from the sources after each case was
measured. Reading only; nothing is scored again. A hit needs the mechanism (protocol section 3), so each alert's
rule is set against it.
"""

import json
import sys
from pathlib import Path

BASE = Path("artifacts/cwe1471-eval")
HONO = ("src/validator/validator.ts", "src/utils/body.ts", "src/utils/buffer.ts", "src/request.ts",
        "src/middleware/method-override/index.ts", "src/middleware/csrf/index.ts")
CASES = [
    ("Hono GHSA-4h7h", BASE / "baseline", HONO),
    ("Fastify GHSA-247c", BASE / "heldout" / "baseline",
     ("lib/validation.js", "lib/content-type.js", "lib/content-type-parser.js", "lib/handle-request.js")),
    ("Hono GHSA-92p4", BASE / "extra" / "baseline", HONO),
    ("Qwik GHSA-r666", BASE / "heldout2" / "qwik" / "baseline",
     ("packages/qwik-city/src/middleware/request-handler/resolve-request-handlers.ts",
      "packages/qwik-city/src/middleware/request-handler/request-event.ts")),
]
# What each rule reports, set against the mechanism (a gate skipping a value a reader of the same package accepts).
MECHANISM = {
    "detect-redos": "ReDoS của một regex: cơ chế khác",
    "js/polynomial-redos": "ReDoS: cơ chế khác",
    "prototype-pollution-loop": "prototype pollution: cơ chế khác",
    "useless-assignment": "phép gán thừa: cơ chế khác",
    "unsafe-dynamic-method": "gọi phương thức theo tên động: cơ chế khác",
    "js/regex/missing-regexp-anchor": "regex thiếu neo: cơ chế khác",
    "js/incomplete-sanitization": "làm sạch chuỗi chưa đủ: cơ chế khác",
    "js/useless-expression": "biểu thức không dùng: cơ chế khác",
    "js/unused-local-variable": "biến không dùng: cơ chế khác",
}


def codeql(path):
    if not path.exists():
        return []
    out = []
    for run in json.loads(path.read_text(encoding="utf-8"))["runs"]:
        tags = {r["id"]: [t for t in r.get("properties", {}).get("tags", []) if "cwe" in t] for r in run["tool"]["driver"]["rules"]}
        for r in run["results"]:
            loc = r["locations"][0]["physicalLocation"]
            out.append(("CodeQL", r["ruleId"], ",".join(t.split("/")[-1] for t in tags.get(r["ruleId"], [])),
                        loc["artifactLocation"]["uri"], loc["region"]["startLine"], r["message"]["text"][:90]))
    return out


def semgrep(path):
    if not path.exists():
        return []
    out = []
    for r in json.loads(path.read_text(encoding="utf-8"))["results"]:
        cwe = r["extra"].get("metadata", {}).get("cwe") or []
        cwe = cwe if isinstance(cwe, list) else [cwe]
        out.append(("Semgrep", r["check_id"].split(".")[-1], ",".join(c.split(":")[0] for c in cwe),
                    r["path"].removeprefix("/src/"), r["start"]["line"], r["extra"]["message"][:90].replace("\n", " ")))
    return out


def main(out_json, out_md):
    rows = []
    for title, folder, files in CASES:
        for snap in ("pre", "post"):
            alerts = set()
            for suite in ("security-extended", "security-and-quality"):
                alerts |= set(codeql(folder / snap / f"codeql-{suite}.sarif"))
            alerts |= set(semgrep(folder / snap / "semgrep.json"))
            mine = sorted(a for a in alerts if a[3] in files)
            rows.append({"case": title, "snapshot": snap, "files": list(files), "alerts": [
                {"tool": a[0], "rule": a[1], "cwe": a[2], "at": f"{a[3]}:{a[4]}", "message": a[5],
                 "mechanism": MECHANISM.get(a[1], "chưa phân loại")} for a in mine]})
    Path(out_json).write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = ["| Ca | Snapshot | Công cụ | Rule | CWE | Vị trí | Đối chiếu cơ chế |", "|---|---|---|---|---|---|---|"]
    for row in rows:
        if not row["alerts"]:
            lines.append(f"| {row['case']} | {row['snapshot']} | CodeQL, Semgrep | (không có cảnh báo ở {len(row['files'])} tệp) | | | |")
        for a in row["alerts"]:
            lines.append(f"| {row['case']} | {row['snapshot']} | {a['tool']} | `{a['rule']}` | {a['cwe']} | `{a['at']}` | {a['mechanism']} |")
    Path(out_md).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main(*sys.argv[1:])
