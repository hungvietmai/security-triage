# Đặc tả profile multi-cwe-v0.12

- **Ngày:** 2026-11-20.
- **Trạng thái:** profile ghép của chế độ **quét thường**. Chế độ **rà sâu** là `multi-cwe-v0.9`. Thiết kế và đánh giá
  ở [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 32–33.
- **Khác `multi-cwe-v0.9`:** chỉ thành viên của nhóm `sql-injection`. `sql-injection-v0.4` thay `sql-injection-v0.3`:
  cùng luật Semgrep, cùng truy vấn CodeQL, cùng phép gộp `sql-call-site-v2`, nhưng không chạy Bandit cho Python.
  Năm thành viên còn lại giống hệt `multi-cwe-v0.9`: cùng manifest, cùng hash. Cách ghép là `family-composition-v0.2`.
- **Phạm vi tệp:** như v0.9, do thành viên chính `command-injection-v0.3` quyết định (`worker-controlled-v1`, chỉ bỏ
  `node_modules/`), chung cho mọi công cụ.
- **Mốc đối chứng:** `multi-cwe-v0.9`. Với cùng commit, các đơn vị CWE-89 của v0.12 phải bằng đúng phép gộp `v2` của
  v0.9 khi bỏ cảnh báo Bandit; các nhóm khác phải giống hệt.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.3` | xếp hạng và gạn (G1–G4) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | **`sql-injection-v0.4`** | chỉ phát hiện và giữ, không Bandit | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

Thời gian tối đa của profile không lớn hơn của `multi-cwe-v0.9`, vì chỉ bớt một lượt.
