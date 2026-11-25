# Đặc tả profile sql-injection-v0.9: phát hiện CWE-89 và quy tắc gạn G10 (thử nghiệm)

- **Ngày:** 2026-11-25.
- **Trạng thái:** **thử nghiệm**. Thành viên CWE-89 của `multi-cwe-v0.25`. Quy tắc G10 đã qua cổng trên dữ liệu phát
  triển (`artifacts/cwe89-values/`) và chưa được đo trên dữ liệu mới. Thiết kế:
  [docs/plans/pipeline-v2.md](../../docs/plans/pipeline-v2.md), mục 18 và 19.
- **Kiểu profile:** `detection`, schema 2, có gói bằng chứng (`evidence`) cho Python. Chỉ chạy như thành viên của một
  profile ghép.
- **Nhóm phân tích:** `sql-injection` (CWE-89), Python và JavaScript/TypeScript.

## Quan hệ với `sql-injection-v0.7`

Phát hiện giống hệt: cấu hình Python là chính tệp `profiles/sql-injection-v0.7/python.json` (Semgrep, CodeQL, Bandit
qua báo cáo JSON, phép gộp `sql-call-site-v2`, phạm vi tệp của Semgrep và phạm vi rà `review-scope-v1`); cấu hình
JavaScript/TypeScript là tệp `profiles/sql-injection-v0.3/javascript.json`. Mọi mục, cảnh báo và khóa giống `v0.7`.
Khác đúng một điều: manifest có khối `evidence`, nên sau phép gộp các mục Python đi qua quy tắc G10.

## 1. Quy tắc G10: văn bản SQL không chứa dữ liệu

G10 chỉ xét **mục chỉ có cảnh báo Bandit B608** (dựng câu SQL bằng thao tác chuỗi). Một mục bị gạn chỉ khi mọi điều
sau đều đúng:

1. lượt của nhóm hoàn tất (mọi bước của thành viên) và bước bằng chứng hoàn tất;
2. mục không có cảnh báo của luật hay công cụ khác;
3. **nguồn thứ nhất:** `app/triage/sql_text_proof.py` (`sql-value-proof-v2`) chứng minh, cho từng cảnh báo, rằng biểu
   thức dựng chuỗi được báo có lý do `values_not_data`: mọi giá trị đưa vào văn bản là hằng, tên gán đúng một lần cho
   hằng (không phải tham số), số (`%d` và tương tự, `int()`, `float()`, `len()`) hoặc placeholder (hằng lặp lại,
   `"sep".join` trên hằng); và văn bản đi thẳng vào một lời gọi không phải phương thức của vật chứa, hoặc vào một tên
   cục bộ mà mọi lần gán đều là văn bản đã chứng minh và mọi lần đọc đều là đối số của lời gọi như vậy;
4. **nguồn thứ hai:** truy vấn đối chứng của gói bằng chứng báo đúng vùng của biểu thức đó, và truy vấn bằng chứng
   cũng báo đúng vùng đó.

Mọi trường hợp khác giữ mục ở danh sách rà, kèm lý do:

| Mã lý do | Khi nào |
|---|---|
| `run_incomplete` | một bước của nhóm chưa hoàn tất |
| `evidence_step_failed` | bước bằng chứng không hoàn tất |
| `rule_without_sql_text_evidence` | mục có cảnh báo ngoài B608 (CodeQL, Semgrep, B610, B611) |
| `sql_text_not_proven` | nguồn thứ nhất không chứng minh được |
| `sql_text_proven_for_a_reason_that_does_not_filter` | chứng minh được theo lý do `literals_only` hay `not_executed`; hai lý do này không qua cổng nên không gạn |
| `sql_text_query_did_not_examine_this_text` | truy vấn đối chứng không báo đúng biểu thức |
| `sql_text_not_confirmed_by_second_source` | truy vấn bằng chứng không xác nhận |

Mục bị gạn có quyết định `F8_SQL_TEXT_NOT_DATA`, quy tắc `G10_SQL_TEXT_NOT_DATA`, phiên bản
`adjudicate-v0.9-sql-text`. Nó không bị xóa: cảnh báo gốc, hai chứng minh, mã băm của hai truy vấn và mã kết quả của
truy vấn bằng chứng nằm trong bản ghi. Sự im lặng của một truy vấn không bao giờ được đọc là bằng chứng.

**Thứ tự với phạm vi rà:** G10 trước, phạm vi rà sau (`app/triage/scoped_review.py`). Mục bị gạn giữ bản ghi dù ở tệp
nào; chỉ mục còn ở danh sách rà mới có thể thành `out_of_scope`.

## 2. Gói bằng chứng

`rules/codeql/sql-text-evidence-py-v0.1/` chạy sau lượt phát hiện, trên cùng database, trong lượt
`codeql-evidence-sql-injection`, giới hạn 120 giây, chỉ khi lượt CodeQL của nhóm hoàn tất. Kết quả của nó không bao
giờ thành mục.

| Truy vấn | ID | Báo |
|---|---|---|
| `queries/SqlTextExamined.ql` | `st/cwe-89-py/sql-text-examined` | **Đối chứng.** Mọi biểu thức dựng chuỗi quanh một chuỗi đọc như SQL. |
| `queries/SqlTextNotData.ql` | `st/cwe-89-py/sql-text-not-data` | **Bằng chứng.** Các biểu thức mà cả hai nửa của khẳng định được chứng minh: giá trị, và nơi văn bản đi tới. |

Gói khẳng định cùng điều với nguồn thứ nhất, trên cây cú pháp và phép phân giải biến của CodeQL. Giới hạn 120 giây
(không phải 180 như G6) giữ thời gian tối đa của hồ sơ ghép dưới giới hạn của tác vụ; trên ba kho phát triển hai truy
vấn chạy 12–44 giây.

## 3. Điều quy tắc không làm

- Không xét mục có cảnh báo Semgrep hay CodeQL, nên **không có tác dụng ở chế độ quét thường** (thành viên CWE-89 của
  chế độ đó không chạy Bandit).
- Không nhìn vào bên trong lời gọi nhận văn bản. Một hàm bọc tự nội suy dữ liệu vào mẫu hằng nằm ngoài tầm của cả hai
  nguồn.
- Không gạn tên định danh lấy từ cấu hình, giá trị qua hàm thoát chuỗi của dự án, hay tham số số không ép kiểu: đó là
  phần lớn danh sách, và không chứng minh được bằng máy.
- "Đã gạn" nghĩa là hai nguồn chứng minh văn bản được báo không nhận dữ liệu tại biểu thức đó; không phải là câu lệnh
  an toàn trong mọi ngữ cảnh.

## 4. Căn cứ (dữ liệu phát triển)

- Cổng `artifacts/cwe89-values/GATE.md` (bản `sql-value-proof-v1`, cả ba lý do): 46/46 mục được chứng minh và đã đọc
  là cảnh báo sai; không mục nào trúng ca đúng đã biết; phần chứng minh được là 99/1 671 (5,9 %) và 7/293 (2,4 %) mục
  rà sâu ở hai khối đầu ra đã lưu. Chỉ lý do `values_not_data` qua cổng.
- Nguồn thứ hai (`artifacts/cwe89-filter/NOTES.md`): trên ba kho phát triển, truy vấn bằng chứng xác nhận 89/89 mục
  mà bản `v2` chứng minh với lý do `values_not_data`, và không chứng minh mục nào bản `v2` từ chối. **Phần G10 gạn
  được** vì vậy là 89/1 671 (5,3 %) ở khối phát triển; ở khối 7 kho, 7/293 (2,4 %) là trần, vì truy vấn CodeQL chưa
  chạy trên khối đó.
- Bản `v2` khác bản của cổng ở một điểm, chỉ làm nó chứng minh ít hơn: văn bản là đối số của phương thức trên vật chứa
  thì không chứng minh (2 mục của khối phát triển).

**Chưa đo** trên dữ liệu mới. Danh mục advisory GHSA cho CWE-89 Python không còn ca có nhãn mới (25/11).
