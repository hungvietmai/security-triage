# Đặc tả profile multi-cwe-v0.19

- **Ngày:** 2026-11-24.
- **Trạng thái:** profile ghép của chế độ **quét thường** từ ngày này, thay `multi-cwe-v0.18`. Chủ đề án quyết định ngày
  24/11, sau phép đo trên tập kiểm thứ hai của CWE-78 Python
  ([docs/plans/pipeline-v2.md](../../docs/plans/pipeline-v2.md), mục 8).
- **Khác `multi-cwe-v0.18`:** chỉ thành viên chính, nhóm `command-injection` (CWE-78):
  `command-injection-v0.7` thay `command-injection-v0.3`.
  - **JavaScript/TypeScript:** không đổi. `v0.7` dùng chính tệp cấu hình JavaScript của `v0.3`.
  - **Python, phần phát hiện:** cùng luật Semgrep, truy vấn CodeQL, test Bandit, bộ định vị lời gọi, chính sách ưu tiên,
    bảng khẳng định luật, phạm vi tệp (`worker-controlled-v1`) và giới hạn thời gian. Khác một điểm: Bandit xuất báo cáo
    JSON rồi ứng dụng tự viết SARIF (`json-to-sarif-v1`). Bandit sập thì bước `failed` kèm lý do; tệp Bandit bỏ qua làm
    bước `partial` và có tên tệp, thay vì mất hẳn cảnh báo của lượt.
  - **Python, phần thẩm định:**
    - lượt chạy dở được xét theo từng mục (`per-candidate-v1`): mục ở tệp mà mọi công cụ đã phân tích vẫn được xét;
    - thẩm định theo từng lý do báo (`per-reason-v1`): mỗi cảnh báo của một mục có trạng thái riêng, mục chỉ bị gạn khi
      mọi lý do đã bị bác bỏ;
    - quy tắc **G8**: danh sách đối số hằng, do hệ thống và luật bằng chứng Semgrep bản 0.2 cùng xác nhận. Bản 0.2 gồm
      ba luật nhánh chết của bản 0.1, nguyên văn, cộng hai luật cho phần tử argv.
- **Thành viên chính quyết định hai thứ dùng chung:** database CodeQL và phạm vi tệp của Semgrep. Cả hai không đổi,
  vì `v0.7` và `v0.3` có cùng `scanners`, cùng `semgrep_target_selection` và cùng giới hạn thời gian. Điều có thể khác
  ở các nhóm còn lại: không có.
- **Giữ nguyên:** năm thành viên còn lại giống hệt `multi-cwe-v0.18` (cùng manifest, cùng hash); cách ghép
  `family-composition-v0.2`.
- **Căn cứ của `command-injection-v0.7`:** đo trên hai tập CWE-78 Python chưa thấy. Ngày 23/11: gạn 34 mục, đều sai, 11
  ca. Ngày 24/11: gạn 33/235 mục, đều sai, 11 ca, không mất ca nào. Phần lớn mục bị gạn cần giả định A1 (môi trường chạy
  tin cậy).

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | **`command-injection-v0.7`** | xếp hạng và gạn (G1–G4; Python thêm sổ lý do và G8) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.5` | bằng chứng an toàn, sổ lý do v2 | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.4` | phát hiện, gạn theo G6, sổ lý do | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.4` | chỉ phát hiện và giữ, không Bandit | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** 13 740 giây, bằng của `multi-cwe-v0.18`: số bước và giới hạn của từng bước không đổi.

**Chưa đo:** `v0.7` được đo khi chạy một mình. Trong hồ sơ ghép nó chạy cùng đường mã; phép kiểm trên đầu vào tổng hợp và
trên hai snapshot phát triển đã lưu ghi ở [docs/validation.md](../../docs/validation.md).
