# Đặc tả profile multi-cwe-v0.25 (thử nghiệm)

- **Ngày:** 2026-11-25.
- **Trạng thái:** thử nghiệm, không phải chế độ của form. Là `multi-cwe-v0.24` (chế độ rà sâu có phạm vi rà ở CWE-78
  và CWE-89) có thêm **bước gạn theo bằng chứng cho CWE-89 Python** (quy tắc G10).
- **Khác `multi-cwe-v0.24`:** chỉ thành viên của nhóm `sql-injection` (CWE-89): `sql-injection-v0.9` thay
  `sql-injection-v0.7`. Thành viên mới dùng chính các tệp cấu hình của `v0.7`, nên mọi mục và cảnh báo giống hệt; nó
  thêm gói bằng chứng `rules/codeql/sql-text-evidence-py-v0.1` và quy tắc G10: một mục chỉ có cảnh báo Bandit B608 bị
  gạn khi hệ thống chứng minh văn bản SQL được báo không nhận giá trị nào là dữ liệu **và** truy vấn bằng chứng của
  CodeQL xác nhận đúng biểu thức đó (`profiles/sql-injection-v0.9/FILTER.md`).
- **Giữ nguyên:** năm thành viên còn lại giống hệt `multi-cwe-v0.24` (cùng manifest, cùng hash), kể cả
  `command-injection-v0.10` với quy tắc G9 (cần worker dựng kèm Joern) và phạm vi rà của CWE-78 Python.
- **Chỉ là chế độ rà sâu.** G10 chỉ xét mục chỉ Bandit báo; chế độ quét thường không chạy Bandit cho CWE-89, nên không
  có hồ sơ quét thường tương ứng.
- **Mục bị gạn không bị xóa:** nó ở danh sách "Đã gạn", với cảnh báo gốc, hai chứng minh và lý do. Mục ở mã kiểm thử
  còn ở danh sách rà sau G10 có trạng thái `out_of_scope`, như ở `multi-cwe-v0.24`.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.10` | xếp hạng và gạn (Python thêm sổ lý do, G8, G9 và phạm vi rà) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | **`sql-injection-v0.9`** | phát hiện, gộp, phạm vi rà; Python gạn theo G10 | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** của `multi-cwe-v0.24` cộng 120 giây cho bước bằng chứng của nhóm CWE-89 (15 660 giây), dưới
giới hạn của tác vụ (15 720 giây).

**Căn cứ (dữ liệu phát triển):** cổng chốt trước `artifacts/cwe89-values/` và phép thử nguồn thứ hai
`artifacts/cwe89-filter/`; xem `FILTER.md` của thành viên. Trên đầu ra đã lưu, phần G10 gạn được là 89/1 671 mục rà
sâu CWE-89 (5,3 %) ở khối 24 snapshot phát triển, hai nguồn cùng xác nhận. Ở khối 7 kho đã lưu, bộ chứng minh của hệ
thống chứng minh 7/293 mục (2,4 %); đó là trần, vì truy vấn CodeQL chưa chạy trên khối đó.

**Chưa đo** hồ sơ ghép này trên tập kiểm độc lập nào.
