# Đặc tả profile multi-cwe-v0.21 (thử nghiệm)

- **Ngày:** 2026-11-25.
- **Trạng thái:** thử nghiệm. Là chế độ quét thường `multi-cwe-v0.19` có thêm **phạm vi rà** cho nhóm CWE-78 của
  Python. Không phải mặc định của form; `multi-cwe-v0.19` vẫn là chế độ quét thường.
- **Khác `multi-cwe-v0.19`:** chỉ thành viên chính, nhóm `command-injection` (CWE-78):
  `command-injection-v0.9` thay `command-injection-v0.7`. Cấu hình Python của `v0.9` là tệp của `v0.7` thêm một khóa,
  `"review_scope": "review-scope-v1"`; cấu hình JavaScript/TypeScript vẫn là tệp của `v0.3`.
  - Phát hiện, phép gộp, mức ưu tiên, sổ lý do và các quy tắc gạn (G1–G3, G8) giống hệt `v0.7`.
  - Sau thẩm định, mục CWE-78 Python còn ở danh sách rà mà nằm ở mã kiểm thử (`tests/`, `test/`, `testing/`,
    `test_*.py`, `*_test.py`, `conftest.py`) có trạng thái `out_of_scope`: vẫn được lưu, có trong `/report.sarif`,
    đếm riêng, không vào danh sách rà và không tính là đã gạn.
  - Mục đã bị gạn theo bằng chứng giữ nguyên trạng thái, dù nằm ở tệp nào.
- **Giữ nguyên:** năm thành viên còn lại giống hệt `multi-cwe-v0.19` (cùng manifest, cùng hash); database CodeQL dùng
  chung và phạm vi tệp của Semgrep không đổi; cách ghép `family-composition-v0.2`.
- **Phạm vi rà không phải bằng chứng.** Đây là quyết định về tệp nào được rà trước. Lỗi thật trong mã kiểm thử sẽ
  không ở danh sách rà của hồ sơ này, nhưng vẫn ở trong lượt quét.
- **Khi so với một công cụ chạy riêng:** phải bỏ cùng các tệp đó khỏi danh sách của công cụ, nếu không mức chênh chỉ đo
  bộ lọc đường dẫn.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | **`command-injection-v0.9`** | xếp hạng và gạn (G1–G4; Python thêm sổ lý do, G8 và phạm vi rà) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.5` | bằng chứng an toàn, sổ lý do v2 | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.4` | phát hiện, gạn theo G6, sổ lý do | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.4` | chỉ phát hiện và giữ, không Bandit | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** 13 740 giây, bằng của `multi-cwe-v0.19`: phạm vi rà không thêm bước nào.

**Căn cứ (dữ liệu phát triển, tính lại từ đầu ra đã lưu của ba tập CWE-78 Python đã dùng):** 156/693 mục rà nằm ở mã
kiểm thử; không ca nào trong 29 ca có công cụ báo rời danh sách rà; trong 15 mục có nhãn, 14 sai, 1 chưa xác định, 0
đúng; 141 mục chưa gán nhãn.

**Chưa đo** trên tập kiểm độc lập nào.
