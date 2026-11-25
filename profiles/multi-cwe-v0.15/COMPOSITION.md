# Đặc tả profile multi-cwe-v0.15

- **Ngày:** 2026-11-20.
- **Trạng thái:** thử nghiệm. Chế độ **quét thường** có phạm vi tệp khai báo cho CWE-89 Python. Bản rà sâu tương ứng là
  `multi-cwe-v0.16`. Thiết kế và nghiệm thu: [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 38.
- **Khác `multi-cwe-v0.12`:** chỉ thành viên của nhóm `sql-injection`. `sql-injection-v0.6` thay `sql-injection-v0.4`,
  và thêm đúng hai khóa ở cấu hình Python, như `multi-cwe-v0.16`:
  - pass Semgrep CWE-89 khai báo và tự áp `worker-controlled-v1`;
  - mục ở mã kiểm thử (`review-scope-v1`) có trạng thái `out_of_scope`.
- **Năm thành viên còn lại:** giống hệt `multi-cwe-v0.12`, cùng manifest và cùng hash. Cách ghép là
  `family-composition-v0.2`.
- **Mốc đối chứng:** `multi-cwe-v0.12`. Trên cùng commit:
  - mọi mục và mọi cảnh báo phải giống hệt;
  - chỉ các mục CWE-89 Python ở mã kiểm thử đổi sang `out_of_scope`.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.3` | xếp hạng và gạn (G1–G4) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | **`sql-injection-v0.6`** | phát hiện và giữ, không Bandit; phạm vi rà khai báo | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** bằng của `multi-cwe-v0.12`.
