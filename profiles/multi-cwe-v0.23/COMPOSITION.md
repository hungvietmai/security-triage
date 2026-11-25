# Đặc tả profile multi-cwe-v0.23 (thử nghiệm)

- **Ngày:** 2026-11-25.
- **Trạng thái:** thử nghiệm, không phải chế độ của form. Là chế độ quét thường `multi-cwe-v0.21` có thêm **phạm vi
  rà** cho nhóm CWE-89 của Python, tức phạm vi rà ở cả hai nhóm có công cụ bắt mẫu (CWE-78 và CWE-89).
- **Khác `multi-cwe-v0.21`:** chỉ thành viên của nhóm `sql-injection` (CWE-89): `sql-injection-v0.6` thay
  `sql-injection-v0.4`. Cấu hình Python của `v0.6` là tệp của `v0.4` thêm hai khóa:
  - `"semgrep_target_selection": "worker-controlled-v1"`: lượt Semgrep của nhóm tự áp đúng phạm vi tệp của thành viên
    chính, nên chạy riêng hay trong hồ sơ ghép đều đọc cùng tệp;
  - `"review_scope": "review-scope-v1"`: sau phép gộp, mục CWE-89 Python nằm ở mã kiểm thử (`tests/`, `test/`,
    `testing/`, `test_*.py`, `*_test.py`, `conftest.py`) có trạng thái `out_of_scope`: vẫn được lưu, có trong
    `/report.sarif`, liệt kê theo tệp trong báo cáo, đếm riêng, không vào danh sách rà và không tính là đã gạn.
- **Giữ nguyên:** năm thành viên còn lại giống hệt `multi-cwe-v0.21` (cùng manifest, cùng hash), kể cả
  `command-injection-v0.9` với phạm vi rà của CWE-78 Python; database CodeQL dùng chung không đổi; cách ghép
  `family-composition-v0.2`.
- **Phạm vi rà không phải bằng chứng.** Đây là quyết định về tệp nào được rà trước. Lỗi thật trong mã kiểm thử sẽ
  không ở danh sách rà của hồ sơ này, nhưng vẫn ở trong lượt quét.
- **Vì sao chỉ hai nhóm này.** Phép tính lại trên dữ liệu đã lưu của năm nhóm (`artifacts/multi-family/`, cổng chốt
  trước ở `GATES.md`) cho thấy mục ở mã kiểm thử gần như chỉ có ở nơi chạy công cụ bắt mẫu: CWE-78 Python và CWE-89
  Python. Ở các nhóm chỉ chạy CodeQL (CWE-22, CWE-79, CWE-918) gần như không có mục nào ở mã kiểm thử, nên hồ sơ này
  không áp phạm vi rà ở đó.
- **Khi so với một công cụ chạy riêng:** phải bỏ cùng các tệp đó khỏi danh sách của công cụ, nếu không mức chênh chỉ đo
  bộ lọc đường dẫn.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.9` | xếp hạng và gạn (G1–G4; Python thêm sổ lý do, G8 và phạm vi rà) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.5` | bằng chứng an toàn, sổ lý do v2 | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.4` | phát hiện, gạn theo G6, sổ lý do | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | **`sql-injection-v0.6`** | chỉ phát hiện và giữ, không Bandit; Python có phạm vi rà | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** bằng của `multi-cwe-v0.21`: phạm vi rà không thêm bước nào.

**Căn cứ (dữ liệu phát triển, tính lại từ đầu ra đã lưu, `artifacts/multi-family/replay/cwe89.json`):** trên 15 kho
của đợt quét cả kho, 490/1 088 mục của nhánh CodeQL + Semgrep nằm ở mã kiểm thử (6 kho); 0/104 vị trí có nhãn nằm ở mã
kiểm thử; số ca tìm được giữ nguyên 10. Thành viên `sql-injection-v0.6` đã được đo một lần ở dạng `multi-cwe-v0.15`
trên 7 kho độc lập (4 mục ra khỏi danh sách rà ở 1 kho, không vị trí có nhãn nào bị ảnh hưởng).

**Chưa đo** hồ sơ ghép này trên tập kiểm độc lập nào.
