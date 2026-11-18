"""Review of the known-site labels on the 10 cases labeled twice. Not part of the frozen protocol.

    python -I artifacts/cwe78-js-eval/ghsa/site-review/site_review.py sheet
    python -I artifacts/cwe78-js-eval/ghsa/site-review/site_review.py score

`sheet` writes REVIEW.md and answers.json for a reviewer: every case of the 10 where the two
labelers' records differ, with the advisory, the fix diff, each labeler's sites and reasoning, and
the code around every proposed site at the pre-patch commit. No scan output appears in it.

`score` (after the scans and after the reviewer filled answers.json) reports, on the 10 cases,
the known sites a candidate starts on and the ones it does not, for labeler 1's sites (the frozen
protocol's), labeler 2's sites and the reviewer's adjudicated sites. It is a separate analysis: the
protocol's result on 40 cases is score.py with labeler 1's labels. A case adjudicated
"chưa xác định" counts in no column of the adjudicated set.
"""

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GHSA = HERE.parent
CONTEXT = 6


def load(name):
    return json.loads((GHSA / name).read_text(encoding="utf-8"))


def records():
    cases = {c["case"]: c for c in load("cases.json")["cases"]}
    first = {r["case"]: r for r in json.loads((GHSA / "labels" / "sites-1-1.json").read_text(encoding="utf-8"))}
    second = {r["case"]: r for r in json.loads((GHSA / "labels" / "sites-2-1.json").read_text(encoding="utf-8"))}
    agreement = load("sites-agreement.json")["rows"]
    return cases, first, second, agreement


def code(case, file, line):
    repo = GHSA / "repos" / case["repository"].replace("/", "__")
    shown = subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", "show",
                            f"{case['parent_commit']}:{file}"], capture_output=True)
    lines = shown.stdout.decode("utf-8", errors="replace").splitlines()
    first, last = max(1, line - CONTEXT), min(len(lines), line + CONTEXT)
    return "\n".join(f"{n:5d}{'>' if n == line else ' '} {lines[n - 1]}" for n in range(first, last + 1))


CRITERION = """## Tiêu chí: vị trí nào được tính là "trúng"

1. **Một vị trí là một lời gọi chạy lệnh** của commit trước bản vá: lời gọi tới API thực sự chạy lệnh
   (`child_process.exec`, `execSync`, `spawn`, `spawnSync`, `execFile`, `execFileSync`, `fork`,
   `shelljs.exec`, `execa`, `cross-spawn`…), không phải lời gọi tới một hàm bao của chính gói.
2. Lời gọi đó là vị trí lỗi khi **cả hai** điều sau đúng:
   - dữ liệu vào mà advisory nói tới đi tới chuỗi lệnh hoặc đối số của lời gọi trong mã trước bản vá;
   - bản vá sửa chính lời gọi đó hoặc đường dữ liệu tới nó (thêm kiểm tra, trích dẫn, đổi sang không qua
     shell, bỏ lời gọi).
3. **Ca có nhiều lời gọi thỏa điều 2:** mỗi lời gọi là một vị trí riêng và được chấm riêng. Một vị trí
   "trúng" khi có ứng viên cùng tệp bắt đầu đúng dòng bắt đầu của biểu thức lời gọi (`pre_line`),
   đúng quy tắc ghép của `score.py` đã khóa. Lời gọi có cùng một dữ liệu vào nhưng bản vá không đụng
   tới thì không tính. Hàm bao của gói mà bản vá sửa không phải vị trí; lời gọi chạy lệnh bên trong
   nó mới là vị trí.
4. **Bản vá không sửa lời gọi hay đường dữ liệu nào** (bản vá không có tác dụng với lỗi): vị trí là lời
   gọi mà đúng trường dữ liệu advisory nêu tên đi tới; lời gọi nhận phần dữ liệu khác thì không tính.
5. **Phương thức của thư viện phụ thuộc** mà mã chạy lệnh không nằm trong kho: chỉ là vị trí khi advisory
   hay bản vá cho thấy nó chạy lệnh với dữ liệu đó; nếu không, ghi chưa xác định.
6. **Chưa đủ căn cứ** từ advisory và bản vá để chọn lời gọi: ghi `"chưa xác định"`; ca đó không vào số
   trúng hay bỏ sót của bộ nhãn đã phân xử.
7. Chỉ ca `shell_command` vào số trúng và bỏ sót (như `score.py`); ca `argument_injection` được phân xử
   nhưng không được đếm.
8. Chỉ dùng advisory, bản vá và mã của hai commit. Bảng này không có, và người rà không xem, kết quả
   của công cụ nào.
"""


def sheet():
    cases, first, second, agreement = records()
    differing = [row["case"] for row in agreement if not row["same"]]
    parts = ["# Rà nhãn vị trí: các ca hai người gán khác nhau", "",
             f"{len(differing)} trong 10 ca được gán hai lần có bản ghi khác nhau. Bảng được dựng trong lúc "
             "lượt quét tập giữ lại đang chạy; không kết quả quét nào được đọc hay đưa vào đây.", "",
             CRITERION, "",
             "Ghi quyết định vào `answers.json`: với mỗi ca, `decision` là `\"sites\"` (kèm "
             "`weakness_kind` và danh sách `sites` gồm `file` và `pre_line`) hoặc `\"chưa xác định\"`, "
             "và một `note` ngắn.", ""]
    answers = []
    for name in differing:
        case = cases[name]
        packet = (GHSA / "packets" / f"{name}.md").read_text(encoding="utf-8")
        advisory = packet.split("## Fix diff", 1)[0]
        diff = (GHSA / "diffs" / f"{name}.diff").read_text(encoding="utf-8", errors="replace").splitlines()
        body = advisory.strip().split("\n", 1)[1].strip()
        body = "\n".join("####" + line.lstrip("#") if line.startswith("#") else line
                         for line in body.splitlines())
        parts += [f"## {name}", "", body, "",
                  "### Bản vá (tệp JS/TS liên quan)", "", "```diff", *diff[:220],
                  *(["… (cắt bớt, xem diffs/" + name + ".diff)"] if len(diff) > 220 else []), "```", ""]
        for who, record in (("Người gán 1", first[name]), ("Người gán 2", second[name])):
            parts += [f"### {who}: {record['case_label']}, {record['weakness_kind']}", ""]
            for site in record.get("sites", []):
                parts += [f"- `{site['file']}` dòng {site['pre_line']} (`{site.get('sink')}`): {site.get('reasoning', '')}", "",
                          "```js", code(case, site["file"], int(site["pre_line"])), "```", ""]
            if not record.get("sites"):
                parts += ["- (không chỉ vị trí nào)", ""]
        answers.append({"case": name, "decision": "", "weakness_kind": "", "sites": [], "note": ""})
    (HERE / "REVIEW.md").write_text("\n".join(parts), encoding="utf-8")
    target = HERE / "answers.json"
    if not target.exists():
        target.write_text(json.dumps(answers, indent=1, ensure_ascii=False), encoding="utf-8")
    print(len(differing), "cases in REVIEW.md")


def sheet40():
    """REVIEW-40.md and answers-40.json: every held-out case, the six disputed cases first.

    For a reviewer who has not seen the scans. Each case shows the advisory, the fix diff and every
    site a labeler proposed with the code at the pre-patch commit; no tool output, priority, filter
    decision or adjudication appears. The reviewer decides each case afresh by the same criterion.
    The sheet quotes third-party code, so it stays out of Git.
    """
    cases, first, second, agreement = records()
    every = {}
    for path in sorted((GHSA / "labels").glob("sites-1-*.json")):
        for record in json.loads(path.read_text(encoding="utf-8")):
            every[record["case"]] = record
    differing = [row["case"] for row in agreement if not row["same"]]
    order = differing + [c for c in cases if c not in differing]
    parts = ["# Phiếu rà độc lập nhãn vị trí lỗi: 40 ca của tập giữ lại H2", "",
             "Mỗi ca là một advisory GHSA (npm, CWE-78 hoặc CWE-77): commit trước bản vá và bản vá. Với mỗi ca, "
             "hãy quyết định lời gọi chạy lệnh nào ở commit trước bản vá là vị trí lỗi, theo tiêu chí dưới đây. "
             f"{len(differing)} ca đầu là các ca hai người gán đã khác nhau; các ca sau có một bộ đề xuất. Đề xuất "
             "chỉ để tham khảo, không phải đáp án. Phiếu không có kết quả của công cụ nào; xin đừng chạy công cụ "
             "phân tích hay mã của kho.", "",
             CRITERION, "",
             "Ghi quyết định vào `answers-40.json`: với mỗi ca, `decision` là `\"sites\"` (kèm `weakness_kind` "
             "là `shell_command`, `argument_injection` hoặc `other`, và danh sách `sites` gồm `file` và "
             "`pre_line`) hoặc `\"chưa xác định\"`, và một `note` ngắn.", ""]
    answers = []
    for index, name in enumerate(order, 1):
        case = cases[name]
        packet = (GHSA / "packets" / f"{name}.md").read_text(encoding="utf-8")
        body = packet.split("## Fix diff", 1)[0].strip().split("\n", 1)[1].strip()
        body = "\n".join("####" + line.lstrip("#") if line.startswith("#") else line for line in body.splitlines())
        diff = (GHSA / "diffs" / f"{name}.diff").read_text(encoding="utf-8", errors="replace").splitlines()
        tag = " (hai người gán khác nhau)" if name in differing else ""
        parts += [f"## Ca {index}: {name}{tag}", "", body, "", "### Bản vá (tệp JS/TS liên quan)", "", "```diff",
                  *diff[:220], *(["… (cắt bớt)"] if len(diff) > 220 else []), "```", ""]
        proposals = [("Đề xuất A", first[name]), ("Đề xuất B", second[name])] if name in differing \
            else [("Đề xuất", every[name])]
        for who, record in proposals:
            parts += [f"### {who}: {record['case_label']}, {record['weakness_kind']}", ""]
            for site in record.get("sites", []):
                parts += [f"- `{site['file']}` dòng {site['pre_line']} (`{site.get('sink')}`)", "",
                          "```js", code(case, site["file"], int(site["pre_line"])), "```", ""]
            if not record.get("sites"):
                parts += ["- (không chỉ vị trí nào)", ""]
        answers.append({"case": name, "decision": "", "weakness_kind": "", "sites": [], "note": ""})
    (HERE / "REVIEW-40.md").write_text("\n".join(parts), encoding="utf-8")
    target = HERE / "answers-40.json"
    if not target.exists():
        target.write_text(json.dumps(answers, indent=1, ensure_ascii=False), encoding="utf-8")
    print(len(order), "cases in REVIEW-40.md,", len(differing), "disputed first")


def score():
    import importlib.util

    spec = importlib.util.spec_from_file_location("score", GHSA / "score.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _, first, second, agreement = records()
    names = [row["case"] for row in agreement]

    def from_record(record):
        if record["weakness_kind"] != "shell_command" or record["case_label"] != "labeled":
            return None
        return [(s["file"], int(s["pre_line"])) for s in record["sites"]]

    def adjudicated_by(path):
        loaded = json.loads(path.read_text(encoding="utf-8"))
        answers = {a["case"]: a for a in (loaded["answers"] if isinstance(loaded, dict) else loaded)}
        if any(not a["decision"] for a in answers.values()):
            return None  # not filled in yet

        def pick(name):
            if name not in answers:  # the two labelers' records were identical
                return from_record(first[name])
            answer = answers[name]
            if answer["decision"] != "sites" or answer["weakness_kind"] != "shell_command":
                return None
            return [(s["file"], int(s["pre_line"])) for s in answer["sites"]]
        return pick

    sets = [("labeler 1 (protocol)", lambda name: from_record(first[name])),
            ("labeler 2", lambda name: from_record(second[name]))]
    for title, file in (("adjudicated (orchestrating assistant, accepted by the user as the reviewer)", "adjudication-orchestrator.json"),
                        ("adjudicated by a human reviewer", "answers.json")):
        pick = adjudicated_by(HERE / file) if (HERE / file).exists() else None
        if pick is not None:
            sets.append((title, pick))
    result = {}
    for label, pick in sets:
        hit = miss = cases_counted = 0
        rows = []
        for name in names:
            sites = pick(name)
            if sites is None:
                continue
            folder = GHSA / "runs" / name / "pre"
            manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
            if manifest["scan_status"] != "completed" or not manifest["pinned_bytes"]:
                rows.append({"case": name, "state": manifest["scan_status"]})
                continue
            units = module.units_of(json.loads((folder / "report.json").read_text(encoding="utf-8")))
            cases_counted += 1
            for site in sorted(set(sites)):
                found = site in units
                hit += found
                miss += not found
                rows.append({"case": name, "site": list(site), "reported": found,
                             "after_v0.4": bool(found and not units[site]["filtered"])})
        result[label] = {"cases": cases_counted, "sites_reported": hit, "sites_missed": miss, "rows": rows}
    text = json.dumps(result, indent=1, ensure_ascii=False)
    (HERE / "score-10-cases.json").write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    {"sheet": sheet, "sheet40": sheet40, "score": score}[sys.argv[1]]()
