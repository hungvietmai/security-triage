"""Blind review packets for the CWE-22 JavaScript units of a measured set (no system decision in them).

    python -I artifacts/cwe22js-eval/rule/make_packets_g6.py MEASURE_DIR CASES_JSON ARCHIVE_DIR OUT_DIR

For every scanned snapshot of MEASURE_DIR whose scan completed on the pinned bytes, reads the exported SARIF
and keeps the JavaScript results of the path-traversal family, without their `securityTriage` properties and
suppressions, so nothing says whether the system kept or filtered them. Each unit (one reported region:
file, start line and start column) gets its rule, message, every step of its first data-flow path with the code
line, and the code around the sink, read from the pinned archive; each packet ends with every multer
configuration of the snapshot as text. Units are written in the order of sha256(unit key), which mixes kept
and filtered units. Writes OUT_DIR/<case>@<role>.md, OUT_DIR/unit-keys.json and an empty answers template
OUT_DIR/answers.json: {unit key: {"label": "", "mechanism": "", "note": ""}}, labels being `Có lỗi`,
`An toàn` or `Chưa xác định`.
"""

import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTEXT = 12
INSTRUCTIONS = (
    "Gán nhãn cho từng đơn vị: `Có lỗi` (một bên ngoài có thể khiến thao tác tệp này đọc, ghi hay xóa ngoài phạm vi "
    "mà mã định cho nó), `An toàn` (không thể, kiểm được bằng cách đọc mã của snapshot) hoặc `Chưa xác định` (mã "
    "không đủ để quyết định). Ghi `mechanism` (ví dụ `server_chosen_upload_path`, `contained`, `name_only`, "
    "`not_external`, `traversal`) và một `note` ngắn có dẫn dòng. Một đơn vị là một **vùng được báo**; hai đơn vị có "
    "thể nằm trong cùng một lời gọi. Gói không có kết quả hay quyết định nào của hệ thống; xin đừng chạy mã của kho."
)


def archive_texts(archive):
    texts = {}
    with tarfile.open(fileobj=io.BytesIO(archive.read_bytes()), mode="r:gz") as bundle:
        for item in bundle:
            if item.isfile() and item.name.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")) \
                    and "node_modules" not in item.name.split("/"):
                texts[item.name.split("/", 1)[1]] = bundle.extractfile(item).read().decode("utf-8", errors="replace")
    return texts


def excerpt(lines, line):
    first, last = max(1, line - CONTEXT), min(len(lines), line + CONTEXT)
    return "\n".join(f"{n:5d}{'>' if n == line else ' '} {lines[n - 1]}" for n in range(first, last + 1))


def main(measure_dir, cases_json, archive_dir, out_dir):
    sys.path.insert(0, str(HERE))
    import checks  # noqa: E402

    cases = {c["case"]: c for c in json.loads(Path(cases_json).read_text(encoding="utf-8"))["cases"]}
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    answers, keys = {}, []
    for manifest_path in sorted(Path(measure_dir).glob("*/*/manifest.json")):
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest["scan_status"] not in ("completed", "partial") or not manifest.get("pinned_bytes"):
            continue
        case, role = manifest["case"], manifest["role"]
        snapshot = cases[case]["snapshots"][role]
        texts = archive_texts(Path(archive_dir) / snapshot["archive"])
        sarif = json.loads((manifest_path.parent / "report.sarif").read_text(encoding="utf-8"))
        units = {}
        for run in sarif["runs"]:
            if run["properties"].get("language") != "javascript":
                continue
            for result in run["results"]:
                if result["properties"]["securityTriage"]["analysisFamily"] != "path-traversal":
                    continue
                region = result["locations"][0]["physicalLocation"]["region"]
                path = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                key = f"{case}|{role}|{path}|{region['startLine']}:{region.get('startColumn')}"
                units.setdefault(key, []).append(result)
        if not units:
            continue
        parts = [f"# {case} ({role})", "", INSTRUCTIONS, ""]
        for key in sorted(units, key=lambda k: hashlib.sha256(k.encode()).hexdigest()):
            results = units[key]
            path = key.split("|")[2]
            line = int(key.split("|")[3].split(":")[0])
            lines = texts.get(path, "").splitlines()
            parts += [f"## Đơn vị `{key}`", ""]
            for result in results:
                parts.append(f"- Rule `{result['ruleId']}`: {result['message']['text'].splitlines()[0][:200]}")
            flows = results[0].get("codeFlows") or []
            if flows:
                parts += ["", "Luồng CodeQL đầu tiên:", ""]
                for step in flows[0]["threadFlows"][0]["locations"]:
                    physical = step["location"]["physicalLocation"]
                    uri, at = physical["artifactLocation"]["uri"], physical["region"]["startLine"]
                    text = texts.get(uri, "").splitlines()
                    code = text[at - 1].strip()[:160] if 0 < at <= len(text) else ""
                    parts.append(f"- `{uri}:{at}` `{code}`")
            parts += ["", "Mã quanh điểm chìm:", "", "```js", excerpt(lines, line), "```", ""]
            answers[key] = {"label": "", "mechanism": "", "note": ""}
            keys.append(key)
        parts += ["## Cấu hình multer trong snapshot", ""]
        for path, text in sorted(texts.items()):
            if "multer" not in text:
                continue
            file_lines = text.splitlines()
            for number, line_text in enumerate(file_lines, 1):
                compact = line_text.replace(" ", "")
                if "multer(" in compact or "diskStorage(" in compact:
                    parts += [f"`{path}:{number}`", "", "```js", checks.call_text(file_lines, number), "```", ""]
        (out / f"{case}@{role}.md").write_text("\n".join(parts) + "\n", encoding="utf-8")
    (out / "unit-keys.json").write_text(json.dumps(keys, indent=1) + "\n", encoding="utf-8")
    target = out / "answers.json"
    if not target.exists():
        target.write_text(json.dumps(answers, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(len(keys), "units in", out)


if __name__ == "__main__":
    main(*sys.argv[1:5])
