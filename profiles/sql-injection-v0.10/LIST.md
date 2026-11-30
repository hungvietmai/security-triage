# Đặc tả profile sql-injection-v0.10: phát hiện CWE-89 và danh sách rà Bandit làm nền (thử nghiệm)

- **Ngày:** 2026-11-29.
- **Trạng thái:** **thử nghiệm**. Thành viên CWE-89 của `multi-cwe-v0.31`.
  - Hướng này ("Hướng A") được đo một lần ngoài ứng dụng ở cổng 5, trên 160 kho chưa từng dùng
    (`docs/plans/pipeline-v2.md`, mục 23.9).
  - Thiết kế: `docs/plans/cwe89-huong-a.md`.
- **Kiểu profile:** `detection`, schema 2, có khối `value_evidence` cho Python. Chỉ chạy như thành viên của một profile
  ghép.
- **Nhóm phân tích:** `sql-injection` (CWE-89), Python và JavaScript/TypeScript.

## Quan hệ với `sql-injection-v0.7`

Phần phát hiện giống hệt `v0.7`.

- **Cấu hình Python** là chính tệp `profiles/sql-injection-v0.7/python.json`: Semgrep, CodeQL và Bandit qua báo cáo
  JSON; phép gộp `sql-call-site-v2`; phạm vi tệp của Semgrep; phạm vi rà `review-scope-v1`.
- **Cấu hình JavaScript/TypeScript** là tệp `profiles/sql-injection-v0.3/javascript.json`.
- Mọi mục, cảnh báo và khóa giống `v0.7`.
- **Khác ở hai điều:**
  - với Python, mỗi mục còn ở danh sách rà được xếp vào **danh sách rà** hoặc **danh sách tham khảo**;
  - kèm theo là bằng chứng của quy tắc L1.
- **Không mục nào bị gạn.**

## 1. Quy tắc L1: mọi giá trị ghép vào câu SQL không phải dữ liệu

Một mục thuộc tập D khi **mọi** cảnh báo của nó thỏa `C và delivered và (A hoặc P)`:

- **C** (gói `rules/codeql/sql-text-evidence-py-v0.2`, chạy trên database của lượt quét):
  - với cảnh báo Bandit, truy vấn `st/cwe-89-py/sql-text-not-data` báo biểu thức dựng chuỗi được báo;
  - với cảnh báo Semgrep, truy vấn `st/cwe-89-py/sql-call-not-data` báo lời gọi được báo;
  - cảnh báo CodeQL không bao giờ thỏa C.
- **delivered và A** (bộ phân lớp nguồn gốc, `app/triage/sql_value_origins.py`, chuyển từ bản v2.3 đã đo):
  - câu SQL được đưa tới lời gọi chạy câu lệnh;
  - mọi giá trị ghép vào thuộc lớp `literal`, `numeric`, `placeholder`, `const_name` hoặc `loop_literal`.
- **P** (Pyright 1.1.414, `app/triage/sql_value_types.py`): Pyright xác nhận mọi giá trị là `Literal`,
  `LiteralString`, `int`, `float` hoặc `bool`.

Phần ghép (`app/triage/sql_value_combine.py`) chuyển từ bản đã đo.

- Khi chạy lại trên mọi đầu vào đã lưu của cổng 4 và cổng 5, ba mô-đun cho đúng các quyết định đã đo: 41 và 16 mục.
- Chi tiết: `artifacts/cwe89-r1/huong-a/REPLAY.md`.

## 2. Danh sách (`bandit-base-list-v1`)

Chỉ xét mục Python còn ở trạng thái "rà", sau phạm vi rà. Xét theo thứ tự:

| Điều kiện | Danh sách | Lý do |
|---|---|---|
| mục thuộc D | tham khảo | `values_not_data_proven` |
| mục có cảnh báo Bandit hoặc CodeQL | rà | (không có) |
| mọi trường hợp còn lại, tức chỉ Semgrep báo | tham khảo | `semgrep_only` |

- **Mục không được xếp:** mục ngoài phạm vi rà và mục JavaScript/TypeScript không có mục danh sách nào.
- **Mục trên danh sách tham khảo không bị gạn.**
  - Nó giữ trạng thái "rà", mọi cảnh báo và bản ghi thẩm định.
  - Nó được lưu, xuất và đếm riêng.
- **Mục thuộc D có thêm bản ghi chứng minh**, theo từng cảnh báo:
  - C, A và P;
  - phiên bản của từng nguồn;
  - hash của truy vấn;
  - phiên bản Pyright.

## 3. An toàn khi hỏng

D rỗng, và lý do được ghi, khi xảy ra một trong các trường hợp sau.

| Lý do | Khi nào |
|---|---|
| `run_incomplete` | lượt Python của thành viên chưa hoàn tất |
| `evidence_step_failed` | bước `codeql-evidence-sql-injection` không hoàn tất |
| `classifier_failed` | bộ phân lớp báo lỗi |
| `pyright_failed` | Pyright hỏng, quá giờ hoặc cho đầu ra không đọc được |

Bước chia danh sách vẫn chạy: mục chỉ Semgrep báo vẫn sang danh sách tham khảo.

## 4. Các bước và giới hạn

- **`codeql-evidence-sql-injection`:**
  - bốn truy vấn của gói v0.2 trên database của lượt quét;
  - giới hạn 180 giây;
  - chỉ chạy khi lượt CodeQL Python của thành viên hoàn tất;
  - kết quả không bao giờ thành mục.
- **Bước giá trị:**
  - bộ phân lớp chạy trong tiến trình worker và chỉ đọc mã như dữ liệu, không thực thi;
  - Pyright chạy trên một bản sao chỉ gồm tệp Python, giới hạn 300 giây.

## 5. Giới hạn của kết quả đo

- **Theo bản chốt, kết quả cổng 5 là "đạt so với Bandit"**, với mức hơn mỏng: 6 mục an toàn, hay 3 mục khi bỏ một kho.
- **Yêu cầu 2 chỉ dựa vào dữ liệu đã lưu:** 23 ca so với 21.
- **So với Semgrep thì không đạt.**
- **Ba mục đúng chỉ Semgrep báo** ở cổng 5 nằm trên danh sách tham khảo.
- **Nhãn do mô hình gán.**
