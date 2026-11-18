"""Render score.json as the Markdown tables of the thesis. Presentation only, not frozen.

    python -I artifacts/cwe78-js-eval/ghsa/tables.py [score.json]

Every number comes from score.json, which the frozen score.py wrote; nothing is computed here
except formatting (ratios with a comma as decimal separator).
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAMES = {
    "semgrep": "Semgrep riêng",
    "codeql": "CodeQL riêng",
    "eslint": "ESLint riêng",
    "semgrep -> codeql": "Semgrep sàng lọc → CodeQL thẩm định (đề cương)",
    "(semgrep | eslint) -> codeql": "(Semgrep ∪ ESLint) sàng lọc → CodeQL thẩm định",
    "union": "Hợp mọi nguồn sau gộp",
    "after current filtering (v0.3)": "Sau thẩm định hiện tại (`v0.3`, G1–G4)",
    "after new evidence (v0.4)": "Sau bằng chứng mới (`v0.4`, thêm G5)",
}


def number(value):
    return "—" if value is None else str(value).replace(".", ",")


def main(path):
    score = json.loads(path.read_text(encoding="utf-8"))
    table = score["primary_pre_completed"]
    lines = [
        f"Bảng chính: {table['snapshots']} snapshot trước bản vá, lượt quét `completed`; "
        f"{table['known_sites']} vị trí lỗi đã biết; {table['units']} đơn vị.",
        "",
        "| Cấu hình | Mục phải rà | Vị trí đã biết được báo | Bỏ sót | Có lỗi | An toàn | Chưa xác định / khác nhau | Chưa gán nhãn | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for key, name in NAMES.items():
        row = table["configurations"][key]
        lines.append(
            f"| {name} | {row['review_items']} | {row['known_sites_detected']} | {row['known_sites_missed']} | "
            f"{row['labeled_vulnerable']} | {row['labeled_safe']} | {row['labeled_undetermined_or_disputed']} | "
            f"{row['unlabeled']} | {number(row['precision_labeled'])} | {number(row['recall_known_sites'])} | "
            f"{number(row['f1'])} |")
    lines += ["", "| Bước gạn | Đơn vị bị gạn | Theo nhãn | Có nhãn Có lỗi hay Chưa xác định |", "|---|---:|---|---:|"]
    for key, name in (("filtered_v03", "`v0.3` (G1–G4)"), ("filtered_v04", "`v0.4` (G1–G5)"),
                      ("filtered_only_by_new_rule", "Chỉ G5 gạn"), ("proven_kept_on_flow_claim",
                                                                    "G5 chứng minh nhưng giữ vì mâu thuẫn")):
        row = table[key]
        lines.append(f"| {name} | {row['units']} | {row['by_label']} | {row['wrongly_filtered_any_labeler']} |")
    lines += ["", "| Bước | Lượt | Trung vị (giây) | Lớn nhất (giây) |", "|---|---:|---:|---:|"]
    for step, row in score["step_seconds"].items():
        lines.append(f"| `{step}` | {row['runs']} | {number(row['median'])} | {number(row['max'])} |")
    rule = score["integration_rule"]
    lines += ["", f"Quy tắc tích hợp: lợi ích {rule['criterion_1_benefit']}, không gạn nhầm "
              f"{rule['criterion_2_no_wrong_filter']}, tích hợp {rule['integrate']}.",
              f"Mục gộp nhầm theo phép kiểm đã khóa: {len(score['wrong_merges']['wrong'])} cảnh báo ở "
              f"{len({w['unit'] for w in score['wrong_merges']['wrong']})} đơn vị "
              f"(trên {score['wrong_merges']['checked_units']} đơn vị kiểm; đọc lại ở D6 và figures.py)."]
    print("\n".join(lines))


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "score.json")
