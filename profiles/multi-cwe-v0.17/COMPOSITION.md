# Đặc tả profile multi-cwe-v0.17

- **Ngày:** 2026-11-20.
- **Trạng thái:** thử nghiệm. Chế độ rà sâu có phạm vi tệp khai báo (như `multi-cwe-v0.16`) và phép gộp cùng điểm cho
  CWE-89 Python. Thiết kế và nghiệm thu: [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 38.
- **Khác `multi-cwe-v0.16`:** chỉ thành viên của nhóm `sql-injection`. `sql-injection-v0.8` thay `sql-injection-v0.7`:
  cùng cấu hình (cùng tệp, cùng hash), cùng phạm vi; phép gộp `sql-call-site-v3` thay `sql-call-site-v2`.
- **Năm thành viên còn lại:** giống hệt `multi-cwe-v0.16`, và cũng là `multi-cwe-v0.13`. Cách ghép là
  `family-composition-v0.2`.
- **Mốc đối chứng:** `multi-cwe-v0.16`. Trên cùng commit:
  - mọi cảnh báo giống hệt;
  - mục CWE-89 Python chỉ khác ở chỗ cảnh báo B608 cùng điểm vào mục CodeQL hay Semgrep đã có. Phép so sánh v0.17 với
    v0.16 cho các mục đó là "đã gộp", và mục B608 riêng của chúng là "bị bỏ";
  - mọi nhóm khác giữ nguyên.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.3` | xếp hạng và gạn (G1–G4) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | **`sql-injection-v0.8`** | phát hiện và giữ; Bandit qua JSON; phạm vi rà; gộp cùng điểm | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** bằng của `multi-cwe-v0.13`.
