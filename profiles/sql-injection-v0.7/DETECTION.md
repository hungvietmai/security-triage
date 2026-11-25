# Đặc tả profile sql-injection-v0.7

- **Ngày:** 2026-11-20.
- **Trạng thái:** thử nghiệm. Thành viên CWE-89 của `multi-cwe-v0.16` (rà sâu có phạm vi tệp khai báo). Phát hiện và
  giữ, không xếp hạng hay gạn theo bằng chứng. Thiết kế và nghiệm thu: [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md),
  mục 38; quy tắc phạm vi chốt ở `artifacts/cwe89-deep-eval/SCOPE-RULE.md` (2026-11-20T14:11:33Z).
- **Kiểu profile:** `detection`, schema 2. Chỉ chạy như thành viên của một profile ghép.
- **Nhóm phân tích:** `sql-injection` (CWE-89), Python và JavaScript/TypeScript.

## Quan hệ với `sql-injection-v0.5`

Cùng luật Semgrep, cùng truy vấn CodeQL, cùng luật Bandit B608, B610, B611, cùng `bandit.ini`, cùng đường Bandit JSON →
SARIF (`json-to-sarif-v1`), cùng ánh xạ CWE và cùng phép gộp `sql-call-site-v2`. Cấu hình JavaScript/TypeScript là chính
tệp `profiles/sql-injection-v0.3/javascript.json`. Cấu hình Python thêm đúng hai khóa:

1. **`"semgrep_target_selection": "worker-controlled-v1"`.** Pass `semgrep-sql-injection` tự áp lựa chọn này trước khi
   chạy (`passes.run_member_pass`): cả cây trừ `node_modules/`, mọi `.semgrepignore` của mã nguồn bị bỏ. Bước ghi
   `target_selection`.
   - Trong hồ sơ ghép, thành viên chính `command-injection-v0.3` đã ghi đúng tệp đó, nên thư mục giữ nguyên.
   - Khi chạy riêng trên thư mục vừa giải nén, pass ghi tệp đó, nên đọc đúng những tệp như trong hồ sơ ghép.
   - Hồ sơ ghép từ chối một thành viên khai báo lựa chọn khác lựa chọn của thành viên chính
     (`profile.check_member_target_selections`).
   - Với `sql-injection-v0.5`, lựa chọn này chỉ có khi pass chạy trong hồ sơ ghép (sai lệch D1 của
     `artifacts/cwe89-repo-eval`); chạy riêng thì Semgrep dùng tập chọn mặc định và bỏ `tests/`, `build/`…
2. **`"review_scope": "review-scope-v1"`.** Sau phép gộp, mục Python nằm trong mã kiểm thử có trạng thái `out_of_scope`
   (`app/triage/review_scope.py`). Mã kiểm thử là tệp có đường dẫn khớp
   `(^|/)(tests?|testing)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$`.
   - Mục đó giữ khóa, cảnh báo và mức ưu tiên. Nó vẫn có trong `/report.sarif`, với `disposition: out_of_scope`,
     `reviewScope` và một suppression nêu lý do.
   - Báo cáo liệt kê từng tệp ngoài phạm vi, với số mục, số cảnh báo và công cụ.
   - Mục đó không vào danh sách rà, và không tính là đã gạn theo bằng chứng.
   - Quy tắc áp cho cảnh báo của cả ba công cụ, vì mọi mục nằm trọn trong một tệp. Mục nối B608 với lời gọi cũng vậy,
     vì câu lệnh dựng chuỗi và lời gọi cùng tệp.

Không gì khác đổi. Mục trong phạm vi giống hệt mục của `sql-injection-v0.5` trên cùng đầu vào: cùng khóa, cùng cảnh báo,
cùng lý do.

## Vì sao

- Trên 24 snapshot phát triển (E7, E8), tính lại từ đầu ra đã lưu:
  - phạm vi chung bỏ 720 mục rà sâu và 564 mục quét thường;
  - không vị trí có nhãn nào nằm ngoài phạm vi;
  - không mục nào bị tách.
- Nếu chỉ đưa Semgrep về tập chọn riêng, 31 cảnh báo Bandit ở mã kiểm thử mất chỗ gộp và thành mục rà mới. Vì vậy phạm
  vi áp ở danh sách rà cho cả ba công cụ, còn tệp công cụ đọc vẫn là cả cây.
- Số liệu ở `artifacts/cwe89-deep-eval/`.
