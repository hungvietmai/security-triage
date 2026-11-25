# Đặc tả profile sql-injection-v0.8

- **Ngày:** 2026-11-20.
- **Trạng thái:** thử nghiệm. Thành viên CWE-89 của `multi-cwe-v0.17`, chế độ rà sâu có phạm vi tệp khai báo và phép gộp
  cùng điểm. Phát hiện và giữ, không xếp hạng hay gạn. Thiết kế và nghiệm thu:
  [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 38; dữ liệu phát triển ở `artifacts/cwe89-deep-eval/`.
- **Kiểu profile:** `detection`, schema 2. Chỉ chạy như thành viên của một profile ghép.

## Quan hệ với `sql-injection-v0.7`

Cấu hình Python và JavaScript/TypeScript là chính các tệp của `sql-injection-v0.7`, cùng hash: cùng công cụ, luật, Bandit
JSON → SARIF, phạm vi tệp Semgrep và phạm vi rà `review-scope-v1`. Khác duy nhất: `"units": "sql-call-site-v3"`.

## Phép gộp `sql-call-site-v3`

Là `sql-call-site-v2` cộng một bước, do `detection.same_point_links` và `workflows/scans/sql_points.py` làm. Một cảnh
báo B608 nằm ngoài mọi lời gọi thực thi đã định vị, mà v2 không nối, sẽ vào mục của cảnh báo CodeQL hay Semgrep ở cùng
điểm thực thi. Có hai trường hợp, xét theo thứ tự:

1. **Cùng biểu thức.**
   - Điều kiện: điểm bắt đầu của cảnh báo B608 nằm trong vùng được báo của một cảnh báo CodeQL hay Semgrep, và cả hai
     đều không ở trong lời gọi đã định vị.
   - Ví dụ: `pd.read_sql_query("... '%s'" % x, db)`, `conn.fetchrow(f"...")`, `execute("DELETE FROM " + schema + ...)`
     của Alembic. Bộ định vị không biết các lời gọi này; Semgrep và Bandit báo cùng biểu thức.
2. **Lời gọi nhận chuỗi.**
   - Biểu thức SQL chứa cảnh báo B608 là đối số của một lời gọi, hoặc được gán cho một tên cục bộ.
   - Khi được gán cho tên:
     - định nghĩa đó phải tới đúng một lời gọi nhận tên làm đối số;
     - lời gọi phải ở cùng khối hoặc khối lồng trong khối đó;
     - giữa định nghĩa và lời gọi, tên không được gán lại, nối thêm (`+=`) hay dùng vào việc khác.
   - Cảnh báo B608 nối vào mục duy nhất có cảnh báo CodeQL hay Semgrep nằm trong lời gọi đó.

**Không nối, ghi lý do** (`same_point.reason` trong bằng chứng của cảnh báo):

- không có mục nào ở đó, hoặc có nhiều hơn một mục;
- tên bị gán lại, nối thêm, dùng chỗ khác, hay nhận bởi nhiều lời gọi;
- lời gọi ở khối khác;
- tệp không phân tích được.

**Giữ nguyên:**

- Mục nhận cảnh báo giữ khóa của nó (danh tính v2) và vùng được báo của nó.
- Cảnh báo B608 có `mapping_method: explicit_link` và `same_point` (bộ định vị `sql-same-point-v1`, kiểu nối, cảnh báo
  đối tác, lời gọi).
- Không cảnh báo nào bị bỏ: mọi mã cảnh báo vẫn nằm trong đúng một mục.
- Mục nào không có cảnh báo B608 được nối thì là mục của v2, từng byte.

## Vì sao

- Trên 919 mục chỉ có khi rà sâu của 24 snapshot phát triển, 12,5 % (trọng số kho, 5 kho) là cùng điểm với một mục đã có
  (bước 2, `labels-sample.json`). Bước gộp v2 không nối chúng, vì lời gọi không phải DB-API `execute`, hay vì biến bị gán
  hai lần.
- Phép gộp không đưa mục nào ra khỏi danh sách rà, nên không thể làm mất một ca đúng.
- Nguyên nhân chính (tên định danh lấy từ cấu hình) không gộp hay gạn được, và vẫn được giữ.
