"""Labeling packets for the CWE-22 JavaScript units of the new development scans (no tool decision in them).

    python -I artifacts/cwe22js-eval/rule/make_dev_packets.py OUT_DIR SCAN_JSON[,SCAN_JSON...]

One packet per scanned repository with at least one alert: for every unit (one reported region) its rule,
place and message, every step of CodeQL's first data-flow path with the code line, and the code around
the sink; then every multer configuration of the snapshot as text. The evidence pack's control and evidence
results are not read here, so the packet says nothing about what the rule decided. Units are keyed
`<case>|<role>|<path>|<startLine>:<startColumn>` (the reported region, not the line).
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTEXT = 12


def read_lines(tree, relative):
    path = HERE.parent / tree / relative
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def excerpt(lines, line, context=CONTEXT):
    first, last = max(1, line - context), min(len(lines), line + context)
    return "\n".join(f"{n:5d}{'>' if n == line else ' '} {lines[n - 1]}" for n in range(first, last + 1))


def main(out, scans):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(HERE))
    import checks  # noqa: E402

    keys = []
    for scan in scans:
        data = json.loads(Path(scan).read_text(encoding="utf-8"))
        for snapshot, entry in data["snapshots"].items():
            alerts = entry.get("alerts") or []
            if not alerts:
                continue
            case, role = snapshot.split("|")
            tree = entry["tree"]
            parts = [f"# {case} ({role})", "",
                     "Gán nhãn cho từng đơn vị: `Có lỗi`, `An toàn` hoặc `Chưa xác định`, kèm cơ chế (`mechanism`: "
                     "ví dụ `server_chosen_upload_path`, `contained`, `name_only`, `not_external`, `traversal`) và lý do "
                     "ngắn có dẫn dòng. Một đơn vị là một **vùng được báo**; hai đơn vị có thể nằm trong cùng một lời gọi.",
                     ""]
            by_region = {}
            for alert in alerts:
                region = alert["region"]
                by_region.setdefault((alert["path"], region[0], region[1]), []).append(alert)
            for (path, line, column), group in sorted(by_region.items()):
                key = f"{case}|{role}|{path}|{line}:{column}"
                keys.append(key)
                lines = read_lines(tree, path)
                parts += [f"## Đơn vị `{key}`", ""]
                for alert in group:
                    message = ((alert.get("raw_result") or {}).get("message") or {}).get("text", "")
                    parts += [f"- Rule `{alert['rule']}`, vùng {alert['region']}: {message.splitlines()[0][:200]}"]
                flows = (group[0].get("raw_result") or {}).get("codeFlows") or []
                if flows:
                    parts += ["", "Luồng CodeQL đầu tiên:", ""]
                    for step in flows[0]["threadFlows"][0]["locations"]:
                        physical = step["location"]["physicalLocation"]
                        uri, at = physical["artifactLocation"]["uri"], physical["region"]["startLine"]
                        text = read_lines(tree, uri)
                        code = text[at - 1].strip()[:160] if 0 < at <= len(text) else ""
                        parts.append(f"- `{uri}:{at}` `{code}`")
                parts += ["", "Mã quanh điểm chìm:", "", "```js", excerpt(lines, line), "```", ""]
            parts += ["## Cấu hình multer trong snapshot", ""]
            archive_root = HERE.parent / tree
            for path in sorted(archive_root.rglob("*")):
                if not path.is_file() or "node_modules" in path.parts:
                    continue
                if path.suffix.lower() not in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"):
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                if "multer" not in text:
                    continue
                file_lines = text.splitlines()
                for number, line_text in enumerate(file_lines, 1):
                    if "multer(" in line_text.replace(" ", "") or "diskStorage(" in line_text.replace(" ", ""):
                        parts += [f"`{path.relative_to(archive_root).as_posix()}:{number}`", "", "```js",
                                  checks.call_text(file_lines, number), "```", ""]
            (out / f"{case}@{role}.md").write_text("\n".join(parts) + "\n", encoding="utf-8")
    (out / "unit-keys.json").write_text(json.dumps(keys, indent=1) + "\n", encoding="utf-8")
    print(len(keys), "units")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2].split(","))
