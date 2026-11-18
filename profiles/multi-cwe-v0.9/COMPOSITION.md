# Đặc tả profile multi-cwe-v0.9

- **Ngày:** 2026-11-18.
- **Trạng thái:** **profile ghép thử nghiệm**. Thiết kế, phép đo và quyết định bật mặc định nằm ở
  [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 29.
- **Khác `multi-cwe-v0.8`:** chỉ ở thành viên JavaScript/TypeScript của nhóm `path-traversal` (CWE-22):
  `path-traversal-js-v0.3` thay `path-traversal-js-v0.2`. Phát hiện giống hệt; v0.3 thêm gói bằng chứng
  `path-traversal-evidence-js-v0.1` và quy tắc gạn G6 (đường dẫn được chứng minh do máy chủ chọn). Năm thành
  viên còn lại giống hệt `multi-cwe-v0.8`: cùng manifest, cùng hash. Cách ghép là `family-composition-v0.2`.
- **Mốc đối chứng:** `multi-cwe-v0.8`. `multi-cwe-v0.7` vẫn là phiên bản thực nghiệm đã khóa của CWE-22 JS/TS.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.3` | xếp hạng và gạn (G1–G4) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.3` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

Lượt JavaScript có thêm một lượt chạy `codeql-evidence-path-traversal` sau `codeql-path-traversal`. Lượt này
chỉ chạy khi lượt phát hiện hoàn tất; khi nó thất bại hoặc hết giờ, mọi cảnh báo CWE-22 của JavaScript được giữ
với lý do `evidence_step_failed`, và các nhóm khác không bị ảnh hưởng.
