# Đặc tả profile sql-injection-v0.6

- **Ngày:** 2026-11-20.
- **Trạng thái:** thử nghiệm. Thành viên CWE-89 của `multi-cwe-v0.15` (quét thường có phạm vi tệp khai báo). Phát hiện
  và giữ, không xếp hạng hay gạn theo bằng chứng. Thiết kế và nghiệm thu: [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md),
  mục 38; quy tắc phạm vi chốt ở `artifacts/cwe89-deep-eval/SCOPE-RULE.md` (2026-11-20T14:11:33Z).
- **Kiểu profile:** `detection`, schema 2. Chỉ chạy như thành viên của một profile ghép.
- **Nhóm phân tích:** `sql-injection` (CWE-89), Python và JavaScript/TypeScript.

## Quan hệ với `sql-injection-v0.4`

Cùng luật Semgrep, cùng truy vấn CodeQL, không Bandit, cùng ánh xạ CWE và cùng phép gộp `sql-call-site-v2`. Cấu hình
JavaScript/TypeScript là chính tệp `profiles/sql-injection-v0.3/javascript.json`. Cấu hình Python thêm đúng hai khóa,
giống `sql-injection-v0.7` (chế độ rà sâu):

1. **`"semgrep_target_selection": "worker-controlled-v1"`.** Pass `semgrep-sql-injection` tự áp lựa chọn này: cả cây trừ
   `node_modules/`, chạy riêng hay trong hồ sơ ghép đều đọc cùng tệp.
2. **`"review_scope": "review-scope-v1"`.** Mục Python nằm trong mã kiểm thử có trạng thái `out_of_scope`: được lưu,
   truy được về SARIF, liệt kê theo tệp trong báo cáo, không vào danh sách rà.

Chi tiết và lý do ở `profiles/sql-injection-v0.7/DETECTION.md`. Hai chế độ dùng cùng quy tắc, nên phần rà sâu thêm
(rà sâu − quét thường) đo trên cùng phạm vi tệp.
