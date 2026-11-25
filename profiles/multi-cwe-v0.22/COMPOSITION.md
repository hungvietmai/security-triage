# Đặc tả profile multi-cwe-v0.22 (thử nghiệm)

- **Ngày:** 2026-11-25.
- **Trạng thái:** thử nghiệm. Là chế độ rà sâu `multi-cwe-v0.20` có thêm **phạm vi rà** cho nhóm CWE-78 của Python.
  Không phải chế độ của form; `multi-cwe-v0.20` vẫn là chế độ rà sâu.
- **Khác `multi-cwe-v0.20`:** chỉ thành viên chính, nhóm `command-injection` (CWE-78):
  `command-injection-v0.10` thay `command-injection-v0.8`. Cấu hình Python của `v0.10` là tệp của `v0.8` thêm một khóa,
  `"review_scope": "review-scope-v1"`; cấu hình JavaScript/TypeScript vẫn là tệp của `v0.3`.
  - Phát hiện, phép gộp, mức ưu tiên, sổ lý do và các quy tắc gạn (G1–G3, G8, G9 do Joern xác nhận) giống hệt `v0.8`.
  - Sau thẩm định, mục CWE-78 Python còn ở danh sách rà mà nằm ở mã kiểm thử có trạng thái `out_of_scope`, như ở
    `multi-cwe-v0.21`. Mục đã bị gạn theo bằng chứng, kể cả bởi G9, giữ nguyên trạng thái.
- **Joern vẫn là tùy chọn trong image worker.** Không có Joern thì G9 không gạn gì; phạm vi rà không phụ thuộc Joern.
- **Giữ nguyên:** năm thành viên còn lại giống hệt `multi-cwe-v0.20` (cùng manifest, cùng hash); cách ghép
  `family-composition-v0.2`. Hai thành viên CWE-22 vẫn là bản của `multi-cwe-v0.13`.
- **Phạm vi rà không phải bằng chứng**, và khi so với một công cụ chạy riêng phải bỏ cùng các tệp đó khỏi danh sách
  của công cụ (xem `multi-cwe-v0.21`).

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | **`command-injection-v0.10`** | xếp hạng và gạn (G1–G4; Python thêm sổ lý do, G8, G9 và phạm vi rà) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.5` | chỉ phát hiện và giữ; Bandit qua JSON | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** 15 540 giây, bằng của `multi-cwe-v0.20`.

**Chưa đo** trên tập kiểm độc lập nào.
