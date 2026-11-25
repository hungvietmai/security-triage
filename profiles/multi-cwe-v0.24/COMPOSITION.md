# Đặc tả profile multi-cwe-v0.24 (thử nghiệm)

- **Ngày:** 2026-11-25.
- **Trạng thái:** thử nghiệm, không phải chế độ của form. Là chế độ rà sâu `multi-cwe-v0.22` có thêm **phạm vi rà** cho
  nhóm CWE-89 của Python, tức phạm vi rà ở cả hai nhóm có công cụ bắt mẫu (CWE-78 và CWE-89).
- **Khác `multi-cwe-v0.22`:** chỉ thành viên của nhóm `sql-injection` (CWE-89): `sql-injection-v0.7` thay
  `sql-injection-v0.5`. Cấu hình Python của `v0.7` là tệp của `v0.5` (CodeQL, Semgrep và Bandit qua báo cáo JSON, gộp
  B608 với lời gọi chạy chuỗi SQL) thêm hai khóa:
  - `"semgrep_target_selection": "worker-controlled-v1"`: lượt Semgrep của nhóm tự áp đúng phạm vi tệp của thành viên
    chính;
  - `"review_scope": "review-scope-v1"`: sau phép gộp, mục CWE-89 Python nằm ở mã kiểm thử có trạng thái
    `out_of_scope`, cho cảnh báo của cả ba công cụ: vẫn được lưu, có trong `/report.sarif`, đếm riêng, không vào danh
    sách rà và không tính là đã gạn.
- **Giữ nguyên:** năm thành viên còn lại giống hệt `multi-cwe-v0.22` (cùng manifest, cùng hash), kể cả
  `command-injection-v0.10` với quy tắc G9 (cần worker dựng kèm Joern) và phạm vi rà của CWE-78 Python; hai thành viên
  CWE-22 vẫn là bản của `multi-cwe-v0.13`, chưa có sổ lý do.
- **Phạm vi rà không phải bằng chứng.** Lỗi thật trong mã kiểm thử sẽ không ở danh sách rà của hồ sơ này, nhưng vẫn ở
  trong lượt quét.
- **Vì sao chỉ hai nhóm này:** như `multi-cwe-v0.23`; xem `artifacts/multi-family/`.
- **Khi so với một công cụ chạy riêng:** phải bỏ cùng các tệp đó khỏi danh sách của công cụ.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.10` | xếp hạng và gạn (Python thêm sổ lý do, G8, G9 và phạm vi rà) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | **`sql-injection-v0.7`** | phát hiện và giữ, có Bandit và bước gộp; Python có phạm vi rà | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** bằng của `multi-cwe-v0.22` (15 540 giây): phạm vi rà không thêm bước nào.

**Căn cứ (dữ liệu phát triển, tính lại từ đầu ra đã lưu, `artifacts/multi-family/replay/cwe89.json`):** trên 15 kho
của đợt quét cả kho, 557/1 716 mục của pipeline rà sâu nằm ở mã kiểm thử (8 kho); 0/104 vị trí có nhãn nằm ở mã kiểm
thử; số ca tìm được giữ nguyên 14. Thành viên `sql-injection-v0.7` đã được đo một lần ở dạng `multi-cwe-v0.16` trên 7
kho độc lập (7 mục ra khỏi danh sách rà ở 2 kho, không vị trí có nhãn nào bị ảnh hưởng).

**Chưa đo** hồ sơ ghép này trên tập kiểm độc lập nào.
