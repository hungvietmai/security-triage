# Kiến trúc ứng dụng

Mô tả ứng dụng web như đã cài đặt, cập nhật ngày 2026-12-15. Trạng thái và kết quả nghiên cứu
nằm ở [research.md](research.md); cách chạy stack nằm ở [README](../README.md).

## 1. Ứng dụng làm gì

Người dùng tạo dự án, rồi yêu cầu quét **một package npm theo version chính xác** hoặc
**một commit GitHub** (40 ký tự). Worker tải mã nguồn và chạy các công cụ quét theo một
scan profile đã ghim hash. Sau đó worker gộp cảnh báo theo vị trí sink và xếp mỗi đơn vị
vào một mức ưu tiên rà soát. Bước thẩm định gộp các đơn vị cùng một lời gọi thành một ứng
viên rà soát và gạn những ứng viên có bằng chứng cụ thể là cảnh báo sai. Giao diện hiển thị
trạng thái lượt quét, danh sách rà chính và danh sách đã gạn theo hàng đợi P1→P4, bằng chứng
của từng đơn vị và báo cáo trước–sau.

Người dùng chọn một trong 42 profile của form khi tạo lượt quét (API nhận thêm `multi-cwe-v0.31` và `multi-cwe-v0.32`, tổng cộng 44 mục trong `config.py`); form mặc định chọn `multi-cwe-v0.26` (chế độ quét
thường, từ 26/11, với chế độ rà sâu `multi-cwe-v0.27`; từ 25/11 tới 26/11 là `multi-cwe-v0.21`; trước đó `multi-cwe-v0.19`, `multi-cwe-v0.18` và `multi-cwe-v0.12`; chế độ rà sâu là
`multi-cwe-v0.22`, trước đó `multi-cwe-v0.20` và `multi-cwe-v0.13`). Từ 02/12/2026 biểu mẫu mặc định `minimal-v0.2`; từ 15/12/2026 cả biểu mẫu và API (lời gọi bỏ trống `profile`) mặc định `minimal-v0.3`, trước đó API dùng `command-injection-v0.1`. Bốn profile đầu quét một nhóm CWE;
`multi-cwe-v0.1` ghép hai profile có sẵn vào một lượt quét, `multi-cwe-v0.2` thêm nhóm CWE-89,
`multi-cwe-v0.3` cho nhóm CWE-89 chạy ba công cụ, `multi-cwe-v0.4` (thử nghiệm) gộp thêm cảnh báo
Bandit ở dòng dựng câu SQL với lời gọi thực thi nó, `multi-cwe-v0.5` (thử nghiệm) thêm nhóm
CWE-79 cho JavaScript/TypeScript, `multi-cwe-v0.6` (thử nghiệm) thêm nhóm CWE-918 cho Python và
JavaScript/TypeScript, `multi-cwe-v0.7` (thử nghiệm, phiên bản đã đo) thêm nhóm CWE-22 riêng cho
JavaScript/TypeScript, `multi-cwe-v0.8` (thử nghiệm) đưa CWE-22 về một nhóm cho cả hai ngôn ngữ, mỗi ngôn
ngữ một thành viên, và `multi-cwe-v0.9` (thử nghiệm; mặc định của form từ 18/11 tới 20/11) thêm quy tắc gạn G6 cho CWE-22
JavaScript/TypeScript:

| Profile | Phạm vi | Cách xếp hàng đợi |
|---|---|---|
| `command-injection-v0.1` (cấu hình của CLI; mặc định của API đến 15/12/2026, từ đó là `minimal-v0.3`) | CWE-78; JavaScript và Python; Semgrep và CodeQL | Gộp cảnh báo theo sink, xếp P1–P4/U theo chính sách ưu tiên v0.1 |
| `command-injection-v0.2` | CWE-78; JavaScript/TypeScript và Python. Sàng lọc: Semgrep cùng Bandit (Python) hoặc ESLint với eslint-plugin-security (JavaScript/TypeScript). Thẩm định: CodeQL | Như v0.1, theo chính sách ưu tiên v0.2: "đồng thuận" là CodeQL cùng ít nhất một công cụ sàng lọc. **Chưa được đánh giá** |
| `command-injection-v0.3` | Như v0.2 | Như v0.2, với ba điểm khác: worker quyết định phạm vi tệp của Semgrep (mã bị quét không tự ẩn tệp được); bộ định vị lời gọi JavaScript v1 nhận thêm bí danh hai bước, destructuring, `promisify`, `require` nội tuyến; quy tắc gạn G4 cho lời gọi `exec`/`execSync` có lệnh hằng. Lời gọi bộ định vị báo mà bộ đọc không tách được thành hàm và đối số (biểu thức chính quy có dấu nháy, chú thích có dấu nháy đơn) bị bỏ qua; bước định vị và lượt quét thành chạy dở, không gì bị gạn. Đã đo trên dữ liệu phát triển và trên tập giữ lại của `pairs-v1` (9 vị trí lỗi đã biết, chỉ nhãn dương tính) |
| `command-injection-v0.4` (thử nghiệm) | Như v0.3 | Như v0.3, thêm gói bằng chứng CodeQL cho JavaScript/TypeScript (`rules/codeql/command-injection-evidence-js-v0.1/`) và quy tắc gạn **G5**: lời gọi `exec`/`execSync` có chuỗi lệnh được chứng minh chỉ gồm hằng và giá trị số được gạn khi mọi cảnh báo khác tại đó chỉ khớp mẫu. Cấu hình Python giữ nguyên của v0.3. Ghi `adjudicate-v0.4`; các profile cũ vẫn ghi `adjudicate-v0.3`. Trên tập giữ lại H2 (40 advisory npm) G5 không gạn ứng viên nào nên không được tích hợp ([Chương 3 §3.3.5](thesis/chuong-3-thuc-nghiem.md#335-bằng-chứng-codeql-cho-cwe-78-trên-javascripttypescript-quy-tắc-g5)) |
| `command-injection-v0.5` | Như v0.3 | Như v0.3; chỉ khác lượt Bandit của bộ điều hợp chính (`app/scanners/bandit.py`): Bandit xuất JSON (giữ làm bằng chứng `bandit.json`, hash ở `report_sha256`) rồi được chuyển sang SARIF bằng `app/scanners/bandit_report.py` (`json-to-sarif-v1`). Bandit sập thì lượt `failed` kèm lý do; tệp Bandit bỏ qua thành thông báo thực thi, nên lượt `partial` và có tên tệp. Hồ sơ của phép đo CWE-78 Python mục 3.3.13 Chương 3 |
| `command-injection-v0.6` (thử nghiệm) | Như v0.5 | Như v0.5; khác ở cách thẩm định lượt Python chạy dở (`adjudication.partial_runs: per-candidate-v1`). `analysis._unanalysed` gom các tệp mà mỗi bước phát hiện chạy dở ghi là không phân tích được (thông báo thực thi trong SARIF) và các tệp bộ định vị lời gọi không đọc được. Khi danh sách biết được, `adjudicate` chỉ cho quy tắc cục bộ G2 xét mục nằm ngoài các tệp đó (bằng chứng ghi kèm danh sách tệp, lý do có ghi chú lượt chạy dở); mục ở tệp bị bỏ qua giữ với `candidate_file_not_analysed_by_every_tool`; bước lỗi hay bước chạy dở không ghi tệp thì giữ cả lượt như v0.5. G1, G3 không xét trên lượt chạy dở |
| `command-injection-v0.7` (thành viên CWE-78 của `multi-cwe-v0.19` từ 24/11) | Như v0.6 | Như v0.6; khác ở cách thẩm định Python (`adjudication.reasons: per-reason-v1`, quyết định `adjudicate-v0.7-per-reason`). Mỗi cảnh báo của một ứng viên là một lý do báo, có trạng thái riêng trong sổ lý do: bị bác bỏ, bị bác bỏ theo giả định A1, còn mở, mâu thuẫn, hay chưa kiểm được. Ứng viên chỉ rời danh sách rà khi mọi lý do đã bị bác bỏ. Luồng dữ liệu chỉ bị bác bỏ bằng G1 hay G3; lý do bắt mẫu chỉ bị bác bỏ bằng chứng minh lệnh là hằng: G2, hay quy tắc mới **G8** (danh sách đối số của lời gọi `subprocess` toàn chuỗi hằng hay `sys.executable`, theo chứng minh `constant_argv_v1` của hệ thống và hai luật bằng chứng Semgrep xét từng phần tử, `rules/semgrep/command-injection-evidence-v0.2/`). Sổ lý do có ở chi tiết mục và trên mỗi kết quả SARIF (`securityTriage.reason`). Kế hoạch mục 40 |
| `command-injection-v0.8` (thành viên CWE-78 của `multi-cwe-v0.20` từ 24/11) | Như v0.7, thêm Joern v4.0.690 làm nguồn kiểm thứ hai cho Python (tùy chọn trong image worker) | Như v0.7; thêm khóa `adjudication.constant_origin` và quy tắc **G9** (quyết định `adjudicate-v0.8-constant-origin`). `app/triage/const_origin.py` (`const-origin-v1`) chứng minh lệnh của một lời gọi tiến trình chỉ gồm hằng: chuỗi viết sẵn, `+`, `%`, f-string, `str.format`, `str.join`, `shlex.split` trên hằng, biểu thức điều kiện của hai hằng, danh sách hay bộ hằng, `sys.executable`, hay tên gán đúng một lần cho các giá trị đó trong hàm bao quanh hay ở mức mô-đun. Chứng minh một mình không gạn gì: `app/scanners/joern.py` (bước `joern-confirm`) dựng đồ thị mã của Joern cho cùng mã nguồn và chạy script đã ghim `rules/joern/const-origin-v0.1/confirm.sc` trên các lời gọi đã chứng minh; script không dùng chung mã với bộ chứng minh và thêm phép kiểm luồng dữ liệu (không tham số nào của hàm bao quanh tới được lệnh). Một lý do bắt mẫu chỉ bị G9 bác bỏ khi cả hai cùng đồng ý; B607 chỉ theo giả định A1, B609 không bao giờ. Lời gọi đã chứng minh mà Joern không xác nhận giữ với `constant_origin_not_confirmed_by_second_source`; bước Joern lỗi, quá giờ hay image không có Joern giữ với `evidence_step_failed`. Bộ điều hợp không hỏi Joern về tệp có đường dẫn là đuôi của đường dẫn tệp khác (script tìm tệp theo đuôi tên). G2 và G8 xét trước, như v0.7. Mới đo trên dữ liệu phát triển ([plans/pipeline-v2.md](plans/pipeline-v2.md)) |
| `command-injection-v0.9`, `command-injection-v0.10` (thành viên CWE-78 của `multi-cwe-v0.21` và `multi-cwe-v0.22`, hai chế độ quét từ 25/11 tới 26/11) | Như v0.7 và v0.8 | Như v0.7 và v0.8; cấu hình Python thêm `review_scope: review-scope-v1`. Sau thẩm định, mục còn ở danh sách rà mà nằm ở mã kiểm thử nhận trạng thái `out_of_scope` (`app/triage/scoped_review.py`, `app/workflows/scans/scope_step.py`): vẫn được lưu, giữ sổ lý do, có trong SARIF, đếm riêng. Mục đã gạn theo bằng chứng giữ nguyên. Đo một lần trên tập kiểm thứ ba (kế hoạch mục 14) |
| `path-traversal-v0.2` | CWE-22; Python; chỉ CodeQL | Cảnh báo của truy vấn baseline. Nếu truy vấn có bằng chứng an toàn v0.2 vẫn báo thì ở **P1**; nếu bằng chứng đã loại mọi luồng thì xuống **P4**. Không xóa cảnh báo nào |
| `path-traversal-v0.4` (thử nghiệm) | Như `path-traversal-v0.2`, cùng cấu hình Python, pack và hai truy vấn | Cùng quyết định như v0.2 trên lượt hoàn tất có vùng mã; thêm sổ lý do (`adjudication.reasons: per-reason-v1`, `app/triage/safety_ledger.py`, phiên bản `safety-evidence-ledger-v1`): mỗi cảnh báo của truy vấn gốc ghi các luồng (sink, nguồn trong `relatedLocations`), mỗi luồng bị bác bỏ khi truy vấn bằng chứng không còn báo nó. Vị trí chỉ bị gạn khi mọi luồng bị bác bỏ. Lượt chạy dở giữ mỗi vị trí ở **U** (`not_checked`, `run_incomplete`); vị trí không có vùng mã hoặc nguồn lạ giữ ở P1 (`EV_KEPT_NOT_COMPARED`). Một luồng là (sink, nút nguồn): với Flask, mọi luồng từ `request` chung một nguồn (dòng import) |
| `path-traversal-v0.5` (thử nghiệm) | Như `path-traversal-v0.4`, cùng cấu hình Python, pack và hai truy vấn | Như v0.4 (`adjudication.reasons: per-reason-v2`, `app/triage/safety_ledger_v2.py`): chạy nguyên ledger v1, rồi giữ mọi vị trí có cảnh báo gốc hay kết quả bằng chứng không nêu nguồn, kể cả khi truy vấn bằng chứng im lặng (sửa D6 của v0.4); quyết định `EV_KEPT_SOURCES_UNKNOWN`, P1, mọi luồng "chưa xét". Trên dữ liệu đã lưu và tập kiểm: 0 quyết định khác v0.4 |
| `multi-cwe-v0.1` | CWE-78 (JavaScript/TypeScript và Python) và CWE-22 (Python) trong một lượt quét; ghim manifest của `command-injection-v0.3` và `path-traversal-v0.2` | Mỗi cảnh báo thuộc đúng một nhóm phân tích và được xếp hạng, gạn bằng đúng profile thành viên của nhóm đó. Cảnh báo không xác định được nhóm, hoặc thuộc nhóm chưa xếp hạng được, ở mức **U** trong danh sách rà. Mới kiểm chứng kỹ thuật trên dữ liệu phát triển, chưa có số liệu đánh giá riêng |
| `multi-cwe-v0.2` | Như `multi-cwe-v0.1`, thêm CWE-89 (Python và JavaScript/TypeScript; chỉ CodeQL); ghim thêm manifest của `sql-injection-v0.1` | Hai nhóm đầu như `multi-cwe-v0.1`. Nhóm `sql-injection` **chỉ phát hiện và giữ**: mỗi vị trí CodeQL báo là một đơn vị mức **U** ("chưa xếp hạng") ở danh sách rà chính; không có chính sách xếp hạng và không có điều kiện gạn |
| `multi-cwe-v0.3` | Như `multi-cwe-v0.2`, nhưng CWE-89 dùng Semgrep (Python và JavaScript/TypeScript; 37 file luật thượng nguồn nguyên văn), Bandit (Python; `B608`, `B610`, `B611`) và CodeQL; ghim manifest của `sql-injection-v0.2` | Hai nhóm đầu như `multi-cwe-v0.1`. Nhóm `sql-injection` chỉ phát hiện và giữ, mức **U**; cảnh báo của nhiều công cụ chỉ thành một đơn vị khi cùng nằm trong một lời gọi thực thi truy vấn SQL của Python, còn lại mỗi vị trí của mỗi công cụ là một đơn vị. Đã đo trên dữ liệu phát triển có nhãn: [plans/multi-cwe.md §21](plans/multi-cwe.md#21-trạng-thái-p2b-2026-11-16) |
| `multi-cwe-v0.4` (thử nghiệm) | Như `multi-cwe-v0.3`, cùng công cụ và luật; ghim manifest của `sql-injection-v0.3` | Như `multi-cwe-v0.3`, thêm: cảnh báo Bandit B608 ở câu gán `tên = <chuỗi SQL>` vào đơn vị của lời gọi thực thi duy nhất đọc `tên`, nếu lời gọi đó có cảnh báo CodeQL hoặc Semgrep và biến chỉ được gán một lần. Đo bằng cách chạy lại trên SARIF đã lưu: [plans/multi-cwe.md §23](plans/multi-cwe.md#23-phép-gộp-bandit-với-lời-gọi-sql-và-giá-trị-bandit-sau-gộp-2026-11-16) |
| `multi-cwe-v0.5` (thử nghiệm) | Ba nhóm của `multi-cwe-v0.4` (cùng manifest), thêm CWE-79 (JavaScript/TypeScript; bảy truy vấn CodeQL trong `Security/CWE-079/`); ghim thêm manifest của `cross-site-scripting-v0.1` | Ba nhóm đầu như `multi-cwe-v0.4`. Nhóm `cross-site-scripting` **chỉ phát hiện và giữ**: mỗi vị trí CodeQL báo là một đơn vị mức **U** ở danh sách rà chính; không có chính sách xếp hạng, không có điều kiện gạn. Đối chứng và đo: [plans/multi-cwe.md §24](plans/multi-cwe.md) |
| `multi-cwe-v0.6` (thử nghiệm) | Bốn nhóm của `multi-cwe-v0.5` (cùng manifest), thêm CWE-918 (Python và JavaScript/TypeScript; truy vấn SSRF phía máy chủ của CodeQL `py/full-ssrf`, `py/partial-ssrf`, `js/request-forgery`); ghim thêm manifest của `ssrf-v0.1` | Bốn nhóm đầu như `multi-cwe-v0.5`. Nhóm `ssrf` **chỉ phát hiện và giữ**: mỗi vị trí CodeQL báo là một đơn vị mức **U** ở danh sách rà chính; không có chính sách xếp hạng, không có điều kiện gạn. Đối chứng và đo: [plans/multi-cwe.md §26](plans/multi-cwe.md) |
| `multi-cwe-v0.7` (thử nghiệm, phiên bản đã đo) | Năm nhóm của `multi-cwe-v0.6` (cùng manifest), thêm CWE-22 cho JavaScript/TypeScript (truy vấn chuẩn của CodeQL `js/path-injection`, `js/zipslip`); ghim thêm manifest của `path-traversal-js-v0.1` | Năm nhóm đầu như `multi-cwe-v0.6`. Nhóm `path-traversal-js` **chỉ phát hiện và giữ**: mỗi vị trí CodeQL báo là một đơn vị mức **U** ở danh sách rà chính; không có điều kiện gạn. CWE-22 của Python vẫn là nhóm `path-traversal` với bằng chứng an toàn của `path-traversal-v0.2`. Đối chứng và đo: [plans/multi-cwe.md §28](plans/multi-cwe.md) |
| `multi-cwe-v0.8` (thử nghiệm) | Năm nhóm của `multi-cwe-v0.6` (cùng manifest); nhóm CWE-22 (`path-traversal`) có thêm thành viên JavaScript/TypeScript `path-traversal-js-v0.2` (hai truy vấn của `multi-cwe-v0.7`), cách ghép `family-composition-v0.2` | Như `multi-cwe-v0.7`, nhưng CWE-22 là **một** nhóm: cảnh báo Python vào `path-traversal-v0.2` (bằng chứng an toàn, như trước), cảnh báo JavaScript/TypeScript vào `path-traversal-js-v0.2` (chỉ phát hiện và giữ, mức **U**, không gạn). Lượt quét và báo cáo ghi trạng thái, profile thành viên và số đơn vị theo ngôn ngữ |
| `multi-cwe-v0.9` (thử nghiệm; bản rà sâu đã đo; mặc định của form từ 18/11 tới 20/11) | Như `multi-cwe-v0.8`; thành viên JavaScript/TypeScript của CWE-22 là `path-traversal-js-v0.3`: hai truy vấn như `v0.2`, cộng gói bằng chứng `rules/codeql/path-traversal-evidence-js-v0.1` chạy trên cùng database trong lượt `codeql-evidence-path-traversal` | Như `multi-cwe-v0.8`, thêm quy tắc gạn **G6**: một cảnh báo `js/path-injection` rời danh sách rà chính chỉ khi lượt phát hiện và lượt bằng chứng hoàn tất, bằng chứng báo đúng vùng của nó và mọi đối số khác của cùng lời gọi cũng được chứng minh do máy chủ chọn (thư mục cố định, vị trí mà cấu hình multer đã chứng minh đặt cho tệp tải lên). Lượt bằng chứng là một bản ghi lượt chạy có SARIF riêng; cảnh báo gốc giữ ở SARIF xuất ra |
| `multi-cwe-v0.10` (thí điểm) | Như `multi-cwe-v0.9`, thêm nhóm `parser-differential` (CWE-1471, JavaScript/TypeScript) với thành viên `parser-differential-js-v0.1`: truy vấn `st/cwe-1471-js/interpretation-pair` của gói `rules/codeql/parser-differential-js-v0.1` chạy trên database dùng chung trong lượt `codeql-parser-differential` | Như `multi-cwe-v0.9`, thêm quy tắc **G7**: mỗi bước kiểm tra là một đơn vị; nó rời danh sách rà chính khi bước đó và mọi bộ đọc body của cùng package diễn giải `Content-Type` như nhau trên mọi giá trị thử, và được giữ kèm giá trị chứng minh khi chúng khác nhau |
| `multi-cwe-v0.12` (chế độ quét thường từ 20/11 tới 22/11) | Như `multi-cwe-v0.9`; thành viên CWE-89 là `sql-injection-v0.4`: cùng luật Semgrep, cùng truy vấn CodeQL và cùng phép gộp `sql-call-site-v2` như `sql-injection-v0.3`, nhưng không chạy Bandit cho Python; cấu hình JavaScript/TypeScript là chính tệp của v0.3 | Mọi nhóm khác như `multi-cwe-v0.9`, cùng manifest. Đơn vị CWE-89 Python bằng đúng phép gộp `v2` của v0.9 khi bỏ cảnh báo Bandit. `multi-cwe-v0.9` là chế độ rà sâu |
| `multi-cwe-v0.13` (chế độ rà sâu tới 24/11) | Như `multi-cwe-v0.9`; thành viên CWE-89 là `sql-injection-v0.5`: như `sql-injection-v0.3`, nhưng lượt `bandit-sql-injection` lấy báo cáo JSON của Bandit (giữ lại làm bằng chứng) rồi tự viết SARIF (`json-to-sarif-v1`, `backend/app/scanners/bandit_report.py`) | Mọi nhóm như `multi-cwe-v0.9`. Với commit mà Bandit của v0.9 viết được SARIF, mọi đơn vị giống hệt. Tệp Bandit bỏ qua làm lượt Bandit `partial` và có tên trong phép so sánh |
| `multi-cwe-v0.15`, `multi-cwe-v0.16` (thử nghiệm, phạm vi tệp CWE-89 khai báo) | Như `multi-cwe-v0.12` và `multi-cwe-v0.13`; thành viên CWE-89 là `sql-injection-v0.6` và `sql-injection-v0.7`: cấu hình Python thêm `semgrep_target_selection` và `review_scope: review-scope-v1` | Cùng mục và cảnh báo với bản gốc; mục CWE-89 Python ở mã kiểm thử có trạng thái `out_of_scope`: lưu, truy về SARIF, liệt kê theo tệp, không vào danh sách rà (mục 19 bên dưới) |
| `multi-cwe-v0.17` (thử nghiệm, gộp cùng điểm) | Như `multi-cwe-v0.16`; thành viên CWE-89 là `sql-injection-v0.8`: cấu hình của v0.7, phép gộp `sql-call-site-v3` | Cảnh báo B608 ở cùng biểu thức hay cùng lời gọi với một mục CodeQL hay Semgrep vào mục đó; không gạn gì |
| `multi-cwe-v0.19` (chế độ quét thường từ 24/11 tới 25/11) | Như `multi-cwe-v0.18`; thành viên CWE-78 là `command-injection-v0.7` | Mọi nhóm khác như v0.18, cùng manifest; JavaScript/TypeScript của CWE-78 dùng chính tệp cấu hình của v0.3. CWE-78 Python: Bandit qua JSON, lượt chạy dở xét theo từng mục, sổ lý do cho từng cảnh báo, quy tắc G8. Thời gian tối đa như v0.18 (13 740 giây) |
| `multi-cwe-v0.20` (chế độ rà sâu từ 24/11 tới 25/11) | Như `multi-cwe-v0.13`; thành viên CWE-78 là `command-injection-v0.8` | Mọi nhóm khác như v0.13 (CWE-22 chưa có sổ lý do). CWE-78 Python như v0.19, thêm quy tắc G9 với bước `joern-confirm`, một bước bằng chứng của nhóm CWE-78. Worker không có Joern: bước `failed`, lượt quét vẫn xong, G9 không gạn gì. Thời gian tối đa 15 540 giây |
| `multi-cwe-v0.21` (chế độ quét thường từ 25/11 tới 26/11), `multi-cwe-v0.22` (chế độ rà sâu từ 25/11 tới 26/11) | Như `multi-cwe-v0.19` và `multi-cwe-v0.20`; thành viên CWE-78 là `command-injection-v0.9` và `command-injection-v0.10` | Cùng mục, cảnh báo và quyết định gạn với bản gốc; mục CWE-78 Python còn rà ở mã kiểm thử có trạng thái `out_of_scope`. Mọi nhóm khác và thời gian tối đa không đổi (13 740 và 15 540 giây). Mục `out_of_scope` không tính là đã gạn. Rà sâu cần worker có Joern, như `multi-cwe-v0.20` |
| `multi-cwe-v0.23`, `multi-cwe-v0.24` (thử nghiệm) | Như `multi-cwe-v0.21` và `multi-cwe-v0.22`; thành viên CWE-89 là `sql-injection-v0.6` và `sql-injection-v0.7` | Cùng mục và cảnh báo với bản gốc; mục CWE-89 Python ở mã kiểm thử cũng có trạng thái `out_of_scope`, nên phạm vi rà áp ở cả hai nhóm có công cụ bắt mẫu (CWE-78 và CWE-89). Chỉ ghép lại thành viên đã có; thời gian tối đa không đổi. Không phải chế độ của form |
| `multi-cwe-v0.25` (thử nghiệm) | Như `multi-cwe-v0.24`; thành viên CWE-89 là `sql-injection-v0.9` (cùng tệp cấu hình với `v0.7`, thêm gói bằng chứng `rules/codeql/sql-text-evidence-py-v0.1`) | Cùng mục và cảnh báo với `v0.24`. Quy tắc G10 (`app/triage/sql_text_evidence.py`) gạn một mục CWE-89 Python chỉ có cảnh báo Bandit B608 khi `app/triage/sql_text_proof.py` chứng minh văn bản SQL được báo không nhận giá trị nào là dữ liệu (`values_not_data`) và hai truy vấn của gói bằng chứng, chạy trên database CodeQL của lượt quét trong lượt `codeql-evidence-sql-injection` (120 giây), báo và xác nhận đúng biểu thức đó. Mọi trường hợp khác giữ mục kèm lý do; G10 chạy trước phạm vi rà. Thời gian tối đa 15 660 giây. Không phải chế độ của form. Đã đo một lần trên 17 kho mới (26/11): theo tiêu chí chốt trước, không an toàn như đã xây (5/24 mục bị gạn được đọc mù là chưa xác định) và không làm danh sách rà ngắn đi ở kho nào (64 mục bị gạn đều ở mã kiểm thử vốn ngoài phạm vi rà); giữ ở mức thử nghiệm |
| `multi-cwe-v0.26` (chế độ quét thường, mặc định của form từ 26/11), `multi-cwe-v0.27` (chế độ rà sâu từ 26/11) | Như `multi-cwe-v0.21` và `multi-cwe-v0.22`; thành viên CWE-78 là `command-injection-v0.11` và `command-injection-v0.12` (cấu hình Python của `v0.9` và `v0.10`; cấu hình JavaScript/TypeScript của `v0.3` thêm bốn luật của `rules/semgrep/command-injection-js-v0.1`, bộ định vị `sink-locator-v2` và `review_scope`) | Python và mọi nhóm khác như hai chế độ trước. Với CWE-78 JavaScript/TypeScript: cảnh báo của bốn luật dự án là luật kiểu "audit" theo `rule-claims-v4` (mục chỉ có chúng xếp P3; cảnh báo ngoài mọi lời gọi được định vị thành mục bậc U); `app/triage/sinks_javascript.py` nhận `promisify` của `exec`/`execFile` lấy bằng destructuring hay `import` cho kết quả của bộ định vị v2; sau thẩm định, mục còn ở danh sách rà mà nằm trong `test/`, `tests/`, `testing/` có trạng thái `out_of_scope`. Không thêm quy tắc gạn. Thời gian tối đa như hai chế độ trước (13 740 và 15 540 giây). Cấu hình JS/TS này đã đo một lần trên tập kiểm H3-JS (26/11): đủ điều kiện theo quy tắc chốt trước; yêu cầu giảm cảnh báo sai chưa đạt |
| `multi-cwe-v0.18` (chế độ quét thường từ 23/11 tới 24/11; sổ lý do CWE-22) | Như `multi-cwe-v0.12`; thành viên CWE-22 là `path-traversal-v0.5` (Python) và `path-traversal-js-v0.4` (JavaScript/TypeScript) | Như v0.12. G6 có sổ lý do cho từng cảnh báo (`app/triage/path_evidence_ledger.py`): điều kiện, phạm vi bằng chứng, giả định, mã kết quả đối chứng và bằng chứng trong SARIF; giữ mục G6 gạn khi cùng lời gọi còn cảnh báo chưa bị bác bỏ. Trên 24 ca NVD mới: 0 quyết định khác v0.12 |
| `multi-cwe-v0.14` (thử nghiệm, xếp danh sách rà theo bằng chứng) | Như `multi-cwe-v0.13`, cùng thành viên và hash; manifest thêm `"review_order": "evidence-order-v1"` | Như `multi-cwe-v0.13`: cùng đơn vị, mức, quyết định gạn, trạng thái và SARIF. Chỉ thứ tự mặc định của `/units` khác: theo bằng chứng (`app/triage/review_order.py`), mỗi đơn vị kèm lý do ưu tiên; `order=queue` trả lại thứ tự hàng đợi |
| `multi-cwe-v0.11` (thử nghiệm, đợt SSRF trên dự án MCP) | Như `multi-cwe-v0.9`; thành viên CWE-918 là `ssrf-v0.2`: bản sao nguyên byte các truy vấn chuẩn của `ssrf-v0.1` cùng truy vấn `st/cwe-918-{py,js}/mcp-request-forgery` của gói `rules/codeql/ssrf-mcp-py-v0.1` và `rules/codeql/ssrf-mcp-js-v0.1` (nguồn là đầu vào lời gọi công cụ MCP), chạy trong lượt `codeql-ssrf` trên database dùng chung | Như `multi-cwe-v0.9`. Nhóm `ssrf` vẫn chỉ phát hiện và giữ; cảnh báo của truy vấn chuẩn và của truy vấn MCP tại cùng lời gọi chung một đơn vị |

API còn nhận `multi-cwe-v0.31` (thử nghiệm, không thêm vào form): `multi-cwe-v0.27` thay đúng
thành viên CWE-89 bằng `sql-injection-v0.10`. Phần phát hiện dùng cấu hình của `sql-injection-v0.7`.
Với Python, lượt `codeql-evidence-sql-injection` chạy bốn truy vấn của gói v0.2 (180 giây);
`sql_value_lists.values_step` dùng bộ phân lớp nguồn gốc v2.3, Pyright 1.1.414 (300 giây) và phần
ghép đã chuyển từ phép đo để tính D theo từng cảnh báo: `C và delivered và (A hoặc P)`. Sau
`scope_review_list`, `split_bandit_base` chỉ xếp mục còn có trạng thái `review`: D vào tham khảo
trước, tiếp đến mục có Bandit hoặc CodeQL vào rà, mục chỉ Semgrep vào tham khảo. Không gạn mục
nào; mục ngoài phạm vi và JavaScript không có bản ghi danh sách. Lượt Python thất bại bỏ qua bước
giá trị và chia danh sách, đưa cảnh báo vào mục chưa xếp hạng như v0.7. Lượt chạy dở vẫn chia danh
sách với D rỗng và lý do `run_incomplete`; bước bằng chứng hỏng, bộ phân lớp lỗi hoặc Pyright
hỏng/quá giờ cũng cho D rỗng kèm lý do. Dữ liệu chiếu chỉ nhận cảnh báo của ba lượt phát hiện SQL,
luôn đặt `callee: None`. Ngân sách Pyright 300 giây dùng chung cho kiểm tra phiên bản và phân tích,
chỉ tính thời gian gọi tiến trình; không tính bộ phân lớp, sao chép và chèn phép dò kiểu.
Danh sách, lý do hỏng và chứng minh D được lưu trong JSON thẩm định; danh sách còn nằm ở cột
`unit_assessments.review_list` (`review` hoặc `reference`, có thể rỗng; migration 0010). Mọi nơi
đếm đọc cột đó: số `review` của nhóm, của từng ngôn ngữ và của `disposition_counts` bỏ mục
tham khảo ra và có số `reference` riêng; báo cáo có dòng "tham khảo"; so sánh có
`new_reference`; SARIF xuất có `reviewList`. Bộ lọc `review_list=review` gồm cả mục của lượt quét
cũ không có danh sách. Hồ sơ không có danh sách cho đúng các số như trước, thêm `reference: 0`.
Worker kiểm tra đúng phiên bản Pyright trong
`tools/pyright/pins.env`. Bản ghép tối đa 16 020 giây; giới hạn mềm hiện tại 16 200 giây, cứng
17 700 giây, dưới thời gian hiển thị lại 18 000 giây. Kiểm thử:
`backend/tests/workflows/scans/test_sql_value_member.py`.

Profile `path-traversal-v0.2` dùng đúng pack đã đánh giá trong nghiên cứu
([rules/codeql/path-traversal-v0.2/](../rules/codeql/path-traversal-v0.2/README.md)), trùng từng
byte với bản đóng băng. v0.3 chưa được tích hợp.

Profile `command-injection-v0.2` cài đặt đúng hai giai đoạn của đề cương: sàng lọc nhanh bằng
Semgrep và một công cụ bổ trợ theo ngôn ngữ, rồi thẩm định bằng CodeQL. Rule của công cụ bổ
trợ, thay đổi so với v0.1 và các giới hạn đã biết nằm trong
[PRIORITY_V0_2.md](../profiles/command-injection-v0.2/PRIORITY_V0_2.md).

## 2. Thành phần

| Service (Compose) | Vai trò |
|---|---|
| `frontend` | React + TypeScript, phục vụ bằng Nginx; chuyển `/api` vào FastAPI |
| `api` | FastAPI; ghi trạng thái rồi trả ngay, không chạy việc dài trong request |
| `worker` | Celery; image riêng cài Semgrep, CodeQL, Bandit và ESLint theo [tools/pins.env](../tools/pins.env). Node.js đã ghim nằm trên PATH vì ESLint chạy trên nó và bộ trích xuất JavaScript của CodeQL cần nó để đọc TypeScript |
| `postgres` | Metadata, cảnh báo đã chuẩn hóa, đơn vị, đánh giá, provenance |
| `redis` | Broker của Celery |
| `seaweedfs` | Object store S3: archive mã nguồn, SARIF thô, log, artifact |
| `migrate`, `storage-init` | Chạy một lần: Alembic upgrade và tạo bucket |
| `test` (profile `test`) | Chạy pytest/ruff/mypy/pip-audit trong container |

Mọi cổng chỉ bind `127.0.0.1`. Ứng dụng dành cho **một người dùng cục bộ, không có đăng nhập**.

## 3. Luồng một lượt quét

1. `POST /api/v1/projects/{id}/scans` nhận `{"source": {"kind": "npm", …}}` hoặc
   `{"kind": "github", …}`. Server tự dựng URL tới `registry.npmjs.org` hoặc
   `codeload.github.com` và không theo redirect. API tạo bản ghi snapshot và scan, đẩy task
   `run_scan` vào hàng đợi, rồi trả `202`.
2. **Thu nhận nguồn** (`workflows/scans/snapshots.py`):
   - Với npm, tarball được kiểm bằng `dist.integrity` của registry (provenance `publisher_verified`).
   - Với GitHub, archive theo commit được tin ở lần tải đầu (`tofu`).
   - Archive được lưu vào S3 để các lần quét lại dùng đúng các byte đó.
   - Khi giải nén: tối đa 50 MiB tải về, 200 MiB giải nén, 20.000 mục. Từ chối path traversal
     và symlink trỏ ra ngoài; symlink trỏ vào trong archive thì bỏ qua.
3. **Quét** (`workflows/scans/analysis.py`, `app/scanners/`):
   - Lúc khởi động, worker kiểm hash của mọi file trong mọi profile và phiên bản scanner;
     sai lệch thì từ chối chạy. Mỗi lượt quét nạp lại profile mà nó đã chọn.
   - Các ngôn ngữ chạy tuần tự. Trong một ngôn ngữ, tối đa hai công cụ chạy song song
     (`SCANNER_WORKERS`, mặc định 2).
   - Bandit và ESLint chạy với cấu hình đã ghim của worker, không đọc cấu hình trong mã bị
     quét: Bandit nhận `--ini` đã ghim và `--ignore-nosec`; ESLint nhận file cấu hình và
     formatter SARIF bằng đường dẫn tuyệt đối, tắt chú thích `eslint-disable`. File mà ESLint
     không phân tích được khiến lượt chạy ESLint ở trạng thái `partial`.
4. **Thẩm định** (`app/triage/`), theo loại profile:
   - **Profile ưu tiên** (`command-injection-v0.1`, `command-injection-v0.2`):
     - định vị sink bằng AST;
     - `reconcile-v0.1` gộp cảnh báo thành đơn vị theo `snapshot + đường dẫn + sink + vai trò
       đối số` (CWE không nằm trong khóa);
     - chính sách ưu tiên của profile (v0.1 hoặc v0.2) gán P1–P4 hoặc U kèm mã quyết định
       và lý do. Hai phiên bản dùng chung danh sách quyết định; v0.2 chỉ mở rộng tín hiệu
       đồng thuận và bảng rule-claims.
   - **Profile bằng chứng an toàn** (`path-traversal-v0.2`, `app/triage/safety_evidence.py`):
     - mỗi vị trí cảnh báo của truy vấn baseline là một đơn vị;
     - so với truy vấn có bằng chứng: còn báo thì P1, không còn thì P4;
     - truy vấn bằng chứng báo ở vị trí ngoài baseline là lỗi, và lượt quét thất bại;
     - lượt quét chạy dở (`partial`) không xếp hạng gì, để tránh hiển thị cảnh báo đang giữ
       thành cảnh báo bị ẩn.
   - Mức ưu tiên **không xóa cảnh báo** và không phải nhãn đúng/sai.
   - **Gạn** (`app/triage/adjudicate.py`, `adjudicate-v0.2`), sau khi xếp ưu tiên:
     - các đơn vị cùng một lời gọi thành một **ứng viên rà soát**;
     - ứng viên chuyển sang danh sách "Đã gạn" chỉ khi có bằng chứng cụ thể: Semgrep chứng
       minh dữ liệu request chỉ tới lệnh qua phép gán nằm trong nhánh không bao giờ chạy và
       mọi đường đi công cụ khác báo đều qua nhánh đó (G3); truy vấn bằng chứng an toàn của
       CodeQL không còn báo luồng mà truy vấn gốc đã báo (G1); hoặc lệnh là chuỗi hằng theo
       cả chứng minh của hệ thống lẫn phân loại của Bandit (G2). Mọi quy tắc đã thỏa đều
       được ghi lại;
     - thiếu bằng chứng, có công cụ khác khẳng định luồng, bước bằng chứng thất bại hay
       lượt quét chạy dở thì giữ ứng viên, kèm mã lý do;
     - ứng viên đã gạn giữ nguyên cảnh báo gốc, mức ưu tiên, quy tắc và bằng chứng.
   - Với profile `command-injection-v0.2` trên Python, hai bước bằng chứng chạy sau bước phát
     hiện: Semgrep chạy gói luật nhánh chết đã ghim (bước `semgrep-evidence`), và CodeQL chạy
     các truy vấn bằng chứng CWE-78 trên chính database đã tạo (bước `codeql-evidence`), không
     trích xuất lại. Kết quả của hai bước là bằng chứng, không phải cảnh báo; bước nào thất
     bại thì quy tắc tương ứng không gạn gì và lượt quét vẫn giữ trạng thái của nó.
5. **Lưu** (`workflows/scans/persist.py`): kết quả của lượt quét được thay trong một
   transaction. Artifact được upload song song (`ARTIFACT_UPLOAD_WORKERS`, mặc định 4) dưới
   `scans/{scan_id}/…`, kèm SHA-256.
6. **Đọc kết quả:** `GET /api/v1/scans/{id}`, `/scans/{id}/units` (có phân trang, lọc theo
   mức, công cụ và danh sách `disposition=review|filtered`) và `/scans/{id}/units/{unit_id}`
   (bằng chứng đầy đủ, vết luồng dữ liệu, quyết định gạn và ứng viên).
7. **Báo cáo:** `GET /api/v1/scans/{id}/report` trả báo cáo trước–sau (cảnh báo thô, đơn
   vị, ứng viên, danh sách rà chính, đã gạn, chỉ hạ ưu tiên; đóng góp từng công cụ; thời gian
   từng bước). `GET /api/v1/scans/{id}/report.sarif` trả SARIF 2.1.0 gồm mọi cảnh báo gốc;
   cảnh báo của ứng viên đã gạn mang `suppressions` kèm lý do.

   Báo cáo tách hai loại kết quả đã lưu khỏi số cảnh báo. `evidence_results` là kết quả của
   truy vấn bằng chứng mà profile `path-traversal-v0.2` lưu kèm đơn vị; chúng không phải cảnh
   báo riêng, nên cột "trước" dùng `detection_alerts` (= `raw_alerts` − `evidence_results`).
   `unranked_alerts` là kết quả đã lưu mà không nằm trong đơn vị nào: chỉ còn ở dữ liệu ghi trước
   khi cảnh báo chưa xếp hạng được giữ thành đơn vị; chúng được đếm ở báo cáo và có trong SARIF
   với `ranked: false`. Mỗi kết quả SARIF mang `resultRole` (`detection`, `evidence_query` hoặc
   `unknown`).

   Không lượt quét mới nào để cảnh báo ngoài đơn vị. Lượt quét ghép giữ cảnh báo của nhóm chưa
   xếp hạng thành đơn vị `F10_FAMILY_NOT_RANKED`; lượt quét profile đơn làm đúng như vậy qua
   `families.hold_unranked` khi profile không xếp hạng gì (ví dụ `path-traversal-v0.2` chạy dở):
   mỗi vị trí được báo là một đơn vị mức U ở danh sách rà, không bao giờ bị gạn.

Lõi quét (`app/scanners`) và lõi thẩm định (`app/triage`) được dùng chung với CLI thực nghiệm
[run_pilot.py](../experiments/run_pilot.py). Job CI `scan-parity` quét `curling@0.2.0` qua cả
hai đường và yêu cầu kết quả giống nhau. Lời gọi API của nó ghi rõ `command-injection-v0.1`, cấu hình
của CLI (từ 15/12/2026 mặc định của API là `minimal-v0.3`). Job còn quét
`pygoat` (Python và JavaScript/TypeScript) và `visionmedia/send` bằng `multi-cwe-v0.8` truyền rõ qua API
(`experiments/diagnostics/scan_one_family.py`).
- Cả hai lượt phải có một nhóm CWE-22, mỗi ngôn ngữ một lượt chạy hoàn tất với đúng thành viên.
- Các cảnh báo CWE-22 đã chốt (`experiments/diagnostics/expected/`) phải có trong báo cáo và SARIF tải về.

### 3.1 Lượt quét nhiều nhóm CWE (profile `multi-cwe-v0.1`, `multi-cwe-v0.2` và `multi-cwe-v0.3`)

Profile ghép không có luật hay chính sách riêng: manifest của nó ghim manifest của các profile
thành viên theo hash, mỗi thành viên ứng với một **nhóm phân tích**
(`command-injection` → CWE-78, `path-traversal` → CWE-22). Đặc tả:
[COMPOSITION.md](../profiles/multi-cwe-v0.1/COMPOSITION.md).

1. **Chạy công cụ một lần** (`app/workflows/scans/families.py`): công cụ sàng lọc và CodeQL của
   thành viên đứng đầu chạy như ở profile đơn, tạo **một** database CodeQL cho mỗi ngôn ngữ. Gói
   truy vấn của thành viên CWE-22 được phân tích trên chính database đó, trong một lượt riêng
   (`codeql-path-traversal`) có SARIF, log, thời gian và `tool_run` riêng. Hai gói truy vấn không
   bao giờ đi chung một lệnh.
2. **Phân loại** (`classification.py`): mỗi cảnh báo giữ ba dữ kiện tách biệt — `reported_cwes`
   (nhãn công cụ, nguyên văn), `mapped_cwes` (CWE của định nghĩa rule đã ghim, có thể nhiều) và
   `analysis_family`. Nhóm chỉ được gán khi xác định được đúng một nhóm.
3. **Định tuyến trước khi gộp:** cảnh báo của mỗi nhóm được đưa cho đúng hàm đánh giá của profile
   thành viên (`scan_language` hoặc `scan_language_evidence`). Cảnh báo của nhóm này không bao giờ
   vào bộ gộp của nhóm kia. Với cùng snapshot, đơn vị và đánh giá của một nhóm bằng kết quả quét
   riêng profile thành viên.
4. **Không cảnh báo nào nằm ngoài một đơn vị.** Lớp ghép tạo hai loại đơn vị, luôn ở mức U, luôn ở
   danh sách rà, không bao giờ bị gạn: `F00_FAMILY_UNRESOLVED` (không xác định được nhóm, ghi nhóm
   `unassigned`) và `F10_FAMILY_NOT_RANKED` (nhóm chạy dở hoặc bước đánh giá của nhóm thất bại nên
   thành viên không xếp hạng gì).
5. **Ba trạng thái tách biệt:** trạng thái lượt quét và lượt chạy của từng nhóm
   (`completed/partial/failed`); trạng thái bằng chứng của từng đơn vị (`evidence_state`: bị bác
   bỏ, đã đối chiếu mà không bác bỏ, chưa đủ, không lấy được, không áp dụng, chưa thẩm định); và
   quyết định gạn (`disposition`). Chỉ "bị bác bỏ" mới dẫn tới "đã gạn". Lỗi của lượt chạy chỉ phục
   vụ một nhóm không làm đổi kết quả của nhóm khác.
6. **Không có điều kiện gạn dùng chung.** G1–G4 thuộc nhóm lệnh; điều kiện của pack v0.2 thuộc nhóm
   đường dẫn. Profile ghép không thêm hay nới điều kiện nào.
7. **Nhóm chỉ phát hiện và giữ** (`multi-cwe-v0.2`, nhóm `sql-injection` → CWE-89). Thành viên
   `sql-injection-v0.1` là một profile kiểu `detection`
   ([DETECTION.md](../profiles/sql-injection-v0.1/DETECTION.md)): nó ghim theo hash truy vấn
   `Security/CWE-089/SqlInjection.ql` của gói truy vấn chuẩn CodeQL cho Python và
   JavaScript/TypeScript, và khai trong manifest các CWE mà mỗi rule ánh xạ tới (`js/sql-injection`
   ánh xạ tới ba CWE). Truy vấn chạy trong lượt riêng `codeql-sql-injection` trên database dùng
   chung. `app/workflows/scans/detection.py` biến mỗi vị trí được báo thành một đơn vị mức U
   (`K10_DETECTED_KEPT`) ở danh sách rà, với lý do giữ `no_filter_condition_for_family` và trạng
   thái bằng chứng "chưa đủ". Không có bộ định vị sink, không gộp theo lời gọi, không xếp hạng,
   không gạn. Lượt chạy dở giữ các cảnh báo đã báo và ghi `run_incomplete`; lượt chạy thất bại mà
   đã ghi kết quả, hoặc cảnh báo của một rule không được ghim, được lớp ghép giữ thành đơn vị
   `F10_FAMILY_NOT_RANKED`. Hai nhóm kia của `multi-cwe-v0.2` cho đúng kết quả của
   `multi-cwe-v0.1`.
8. **Nhóm CWE-89 nhiều công cụ** (`multi-cwe-v0.3`, thành viên `sql-injection-v0.2`, manifest
   `detection` schema 2, [DETECTION.md](../profiles/sql-injection-v0.2/DETECTION.md)). Thành viên
   chạy thêm hai lượt có tên trên cùng nguồn, `semgrep-sql-injection` (luật ở
   [rules/semgrep/sql-injection-v0.1/](../rules/semgrep/sql-injection-v0.1/README.md), mỗi file dàn
   vào thư mục `r<index>` riêng để ID luật Semgrep báo truy được về đúng file đã ghim) và
   `bandit-sql-injection`, trước lượt `codeql-sql-injection` (`app/scanners/passes.py`). Bộ định vị
   `sql-call-site-v1` (`app/workflows/scans/sql_sites.py`) tìm các lời gọi thực thi truy vấn của
   Python bằng cây cú pháp; `detection.keep_detected_v2` chỉ gộp cảnh báo của các công cụ khi vùng
   được báo của mỗi cảnh báo nằm trọn trong cùng một lời gọi (lời gọi trong cùng khi lồng nhau).
   Không định vị được, hay ở JavaScript/TypeScript: mỗi vị trí được báo của mỗi công cụ là một đơn
   vị. `rule_id` của cảnh báo Semgrep là ID thượng nguồn; ID gốc giữ ở `raw_rule_id`. Một lượt hỏng
   hay chạy dở làm nhóm ở ngôn ngữ đó "chạy dở": cảnh báo của các lượt còn lại vẫn thành đơn vị với
   `run_incomplete`. Hai nhóm kia của `multi-cwe-v0.3` cho đúng kết quả của `multi-cwe-v0.2`.
9. **Nối cảnh báo Bandit với lời gọi SQL** (`multi-cwe-v0.4`, thành viên `sql-injection-v0.3`,
   [DETECTION.md](../profiles/sql-injection-v0.3/DETECTION.md), đơn vị `detection-units-v3`).
   - **Bước 1:** như `sql-call-site-v1`.
   - **Bước 2:** `sql_sites.locate_sql_strings` tìm các câu gán `tên = <biểu thức chuỗi>` (nối `+`, `%`,
     `.format()`, f-string) mà `tên` chỉ được gán một lần trong phạm vi của nó, không xuất hiện ở
     phạm vi lồng nhau, và chỉ được đọc một lần, làm đối số đầu của một lời gọi thực thi sau đó.
   - **Nối:** `detection.link_decisions` nối một cảnh báo Bandit B608 có vùng báo trùng một chuỗi
     literal của câu gán đó vào đơn vị của lời gọi, nếu lời gọi có cảnh báo CodeQL hoặc Semgrep.
   - **Truy vết:** cảnh báo được nối có `match_rule` là `explicit_link` và `linked_by` trong bằng
     chứng. Mọi B608 không nối được có lý do, ghi trong bản ghi chạy lại.
   - **Phạm vi:** JavaScript/TypeScript và hai nhóm kia không đổi so với `multi-cwe-v0.3`.
10. **Nhóm cross-site scripting** (`multi-cwe-v0.5`, thành viên `cross-site-scripting-v0.1`,
   [DETECTION.md](../profiles/cross-site-scripting-v0.1/DETECTION.md)). Một profile `detection`
   schema 1 chỉ có cấu hình JavaScript: lượt `codeql-cross-site-scripting` chạy bảy truy vấn chuẩn
   trong `Security/CWE-079/` của `codeql/javascript-queries` 2.4.6 trên database JavaScript dùng
   chung, một luồng, giới hạn 600 giây. `detection.keep_detected` làm mỗi vị trí được báo thành một
   đơn vị mức U ở danh sách rà; hai truy vấn báo cùng vùng chung một đơn vị, mỗi cảnh báo giữ rule
   và nhãn CWE riêng. Mã đơn vị có tên nhóm, nên cảnh báo XSS trùng vị trí với cảnh báo CWE-78 hay
   CWE-89 vẫn là đơn vị riêng. Lượt Python không có nhóm này. Ba nhóm kia cho đúng kết quả của
   `multi-cwe-v0.4`. Giới hạn thời gian mềm của tác vụ tăng lên 12 600 giây để chứa lượt thêm này.
11. **Nhóm server-side request forgery** (`multi-cwe-v0.6`, thành viên `ssrf-v0.1`,
   [DETECTION.md](../profiles/ssrf-v0.1/DETECTION.md)). Một profile `detection` schema 1 có cấu
   hình Python và JavaScript: lượt `codeql-ssrf` của mỗi ngôn ngữ chạy trên database dùng chung của
   ngôn ngữ đó, một luồng, giới hạn 600 giây; Python chạy `py/full-ssrf` và `py/partial-ssrf`
   (`codeql/python-queries` 1.8.11), JavaScript/TypeScript chạy `js/request-forgery`
   (`codeql/javascript-queries` 2.4.6). Truy vấn được chọn theo nội dung kiểm tra: một yêu cầu mạng
   do máy chủ gửi có URL phụ thuộc vào dữ liệu từ xa. `js/client-side-request-forgery` cũng mang nhãn
   CWE-918 nhưng kiểm yêu cầu do trình duyệt gửi, nên không được chọn. Đơn vị, mức U và việc không
   gạn như nhóm cross-site scripting. Tên nhóm là `ssrf` vì tên lượt được lưu ở cột
   `tool_runs.tool` (32 ký tự). Bốn nhóm kia cho đúng kết quả của `multi-cwe-v0.5`. Giới hạn thời
   gian mềm của tác vụ tăng lên 13 800 giây, giới hạn cứng thành 15 300 giây, và thời gian hiển thị
   lại của broker từ 4 lên 5 giờ để giới hạn cứng vẫn nằm dưới nó.
12. **Nhóm path traversal cho JavaScript/TypeScript** (`multi-cwe-v0.7`, thành viên
   `path-traversal-js-v0.1`, [DETECTION.md](../profiles/path-traversal-js-v0.1/DETECTION.md)). Một profile
   `detection` schema 1 chỉ có cấu hình JavaScript: lượt `codeql-path-traversal-js` chạy
   `js/path-injection` và `js/zipslip` (`codeql/javascript-queries` 2.4.6) trên database JavaScript dùng
   chung, một luồng, giới hạn 600 giây. Đây là một nhóm riêng (`path-traversal-js`), không phải thành
   viên thứ hai của nhóm `path-traversal`: thành viên của nhóm đó là profile bằng chứng an toàn của
   Python, và hai cơ chế không dùng chung điều kiện gạn. Trong lượt JavaScript chỉ nhóm này nhận cảnh
   báo CWE-22; trong lượt Python nó không tham gia. Đơn vị, mức U và việc không gạn như nhóm
   cross-site scripting. Năm nhóm kia cho đúng kết quả của `multi-cwe-v0.6`. Giới hạn mềm của tác vụ
   tăng lên 14 400 giây, giới hạn cứng thành 15 900 giây, vẫn dưới thời gian hiển thị lại 5 giờ (từ
   `multi-cwe-v0.10`: 14 700 và 16 200 giây, mục 15; từ `multi-cwe-v0.20`: 15 720 và 17 220 giây, mục 20; từ
   `multi-cwe-v0.31`: 16 200 và 17 700 giây).
   `multi-cwe-v0.7` là phiên bản đã đo trên tập giữ lại; nó được giữ nguyên để tra cứu và tái lập.
13. **Một nhóm CWE-22, mỗi ngôn ngữ một thành viên** (`multi-cwe-v0.8`,
   [COMPOSITION.md](../profiles/multi-cwe-v0.8/COMPOSITION.md)). Cách ghép `family-composition-v0.2` cho
   mỗi cặp nhóm × ngôn ngữ một thành viên; hai thành viên của một nhóm có chung một ngôn ngữ là lỗi cấu
   hình, báo kèm tên nhóm, ngôn ngữ và hai profile. Nhóm `path-traversal` có `path-traversal-v0.2`
   (Python, bằng chứng an toàn như trước) và `path-traversal-js-v0.2` (JavaScript/TypeScript, hai truy vấn
   của `multi-cwe-v0.7`, mọi cảnh báo ở danh sách rà). Hai ngôn ngữ đều có lượt `codeql-path-traversal`,
   mỗi ngôn ngữ một bản ghi lượt chạy và một SARIF gốc. API trả profile thành viên, trạng thái và số
   đơn vị theo từng ngôn ngữ của nhóm; báo cáo ghi ngôn ngữ và profile thành viên của mỗi ứng viên, và
   một dòng theo ngôn ngữ cho mỗi nhóm. Giao diện hiện CWE-22 một lần. Giới hạn thời gian như
   `multi-cwe-v0.7`.
14. **Lượt bằng chứng của một thành viên phát hiện** (`multi-cwe-v0.9`,
   [FILTER.md](../profiles/path-traversal-js-v0.3/FILTER.md)). Manifest phát hiện schema 1 có thể nêu một gói bằng
   chứng (`evidence`); worker chạy gói đó sau lượt phát hiện, trên cùng database, chỉ khi lượt phát hiện hoàn tất (180
   giây). Kết quả của nó không bao giờ được phân loại thành cảnh báo: thành viên nhận chúng làm bằng chứng cho quy tắc
   G6 (`backend/app/triage/path_evidence.py`), và lượt được lưu thành một bản ghi lượt chạy có SARIF riêng. Thời gian
   tối đa của `multi-cwe-v0.9` là 14 340 giây.
15. **Truy vấn của dự án làm truy vấn phát hiện, và phép đối chiếu** (`multi-cwe-v0.10`,
   [CROSSCHECK.md](../profiles/parser-differential-js-v0.1/CROSSCHECK.md)). Cấu hình schema 1 của một thành viên phát
   hiện có thể nêu `codeql_query_pack` (một gói dưới `rules/codeql/`, ghim từng tệp trong manifest) thay cho gói chuẩn
   của CodeQL. Thành viên `parser-differential-js-v0.1` chạy truy vấn `st/cwe-1471-js/interpretation-pair` trên
   database dùng chung (lượt `codeql-parser-differential`, 180 giây); mỗi kết quả là một bước kiểm tra quyết định trên
   `Content-Type` của request cùng các bộ đọc body của cùng package. Khối `crosscheck` của manifest bật quy tắc G7
   (`backend/app/triage/parser_differential.py`): đánh giá hai bước trên các giá trị thử, giữ đơn vị kèm giá trị chứng
   minh khi chúng khác nhau, gạn khi chúng nhất quán. Thời gian tối đa của `multi-cwe-v0.10` là 14 520 giây; giới hạn
   mềm của tác vụ quét khi đó là 14 700 giây, giới hạn cứng 16 200 giây (nay 16 200 và 17 700 giây cho v0.31).
16. **Đầu vào lời gọi công cụ MCP làm nguồn SSRF** (`multi-cwe-v0.11`,
   [DETECTION.md](../profiles/ssrf-v0.2/DETECTION.md)). Thành viên `ssrf-v0.2` dùng `codeql_query_pack` cho cả
   Python và JavaScript/TypeScript: gói chứa bản sao nguyên byte các truy vấn chuẩn của `ssrf-v0.1` (cùng SHA-256)
   và một truy vấn của dự án lấy tham số của hàm xử lý công cụ MCP (FastMCP, `Server.call_tool`,
   `setRequestHandler(CallToolRequestSchema, …)`, `McpServer.tool`/`registerTool`) làm nguồn, với đích và bộ lọc
   của truy vấn chuẩn. Lượt vẫn là `codeql-ssrf`, 600 giây, nên thời gian tối đa bằng của `multi-cwe-v0.9`.

17. **Hai chế độ quét và phép so sánh** (`multi-cwe-v0.12` quét thường, `multi-cwe-v0.13` rà sâu, `multi-cwe-v0.9`
   bản rà sâu đã đo;
   `backend/app/workflows/scans/compare.py`). `GET /api/v1/scans/{scan_id}/compare/{baseline_id}` so hai lượt quét cùng
   snapshot (khác SHA-256 thì 409):
   - Cảnh báo được khớp theo công cụ, luật, đường dẫn và vùng, không theo ID.
   - Mỗi đơn vị của lượt sau được xếp vào một nhóm:
     - không đổi;
     - đã gộp: giữ mọi cảnh báo của một đơn vị lượt trước, cộng cảnh báo mới;
     - mới: không có cảnh báo nào của lượt trước, tức mục phải rà thêm;
     - chia lại.
   - Đơn vị lượt trước không còn cảnh báo nào ở lượt sau được ghi là mất.
   - Mỗi cảnh báo ghi chỉ số run và kết quả của nó trong `report.sarif` của lượt sau. Lọc SARIF theo `unitKey` cho đúng
     các cảnh báo đó.
   - Một bước phục vụ nhóm mà chưa hoàn tất làm nhóm và ngôn ngữ đó `complete: false`. Bước đó được liệt kê với trạng
     thái và lỗi, và với bước chạy dở thì kèm các tệp mà SARIF đã lưu ghi là không phân tích được.

   Báo cáo (`/report`) ghi, cho mỗi nhóm và ngôn ngữ, các bước đã chạy cùng trạng thái (`languages[].steps`).
   `tools/triage_cli.py` (chỉ dùng thư viện chuẩn) quét theo chế độ, so sánh, và ghi báo cáo, SARIF cùng bản tóm tắt
   Markdown cho PR hay CI. Lệnh `modes` và tùy chọn `--mode` của nó vẫn gọi cặp `multi-cwe-v0.12`/`multi-cwe-v0.13`;
   hai chế độ hiện hành (mục 20) chạy bằng `--profile`.

Công cụ dòng lệnh `backend/scripts/scan_families.py` chạy cùng lớp ghép này mà không qua cơ sở dữ
liệu, và so lượt quét ghép với lượt quét riêng từng profile. Thiết kế, bất biến và kết quả kiểm
chứng: [plans/multi-cwe.md](plans/multi-cwe.md).

   - **Trang `/scans/{id}/compare/{baseline}` của giao diện:**
     - bảng theo nhóm, cùng các mục thay đổi;
     - mỗi cảnh báo mở được đúng kết quả trong `report.sarif`.
   - **Truy vấn đơn vị** nối `unit_assessments`. Thiếu phép nối này, với lượt hồ sơ đơn, truy vấn thành tích
     Descartes với mọi đánh giá cùng phiên bản chính sách (đã sửa ngày 2026-11-20).
   - **Vị trí trong SARIF** lấy từ `report.sarif_positions` (một truy vấn nhẹ), không dựng cả SARIF.
   - **SARIF của bước chạy dở** được đọc một lần trong mỗi phép so sánh.
   - **Thời gian:** cặp cpython 618 mục so với chính nó mất 0,07–0,12 giây qua HTTP (`artifacts/compare-perf/`).

18. **Thứ tự danh sách rà theo bằng chứng** (thử nghiệm; `backend/app/triage/review_order.py`,
   `backend/app/workflows/scans/ordering.py`):
   - `ordering.order_items` đọc từ cơ sở dữ liệu, cho mọi đơn vị được lọc, hai thứ: công cụ và `codeFlows` của từng
     cảnh báo, và `mapping_status`.
   - `order_by_evidence` xếp theo ba tín hiệu: đường dữ liệu do công cụ báo, cảnh báo trên lời gọi đã định vị, số công
     cụ. Cùng mức thì giữ thứ tự hàng đợi. Kết quả là một hoán vị, rồi mới cắt trang, nên các trang không chồng nhau.
   - Không đổi mức, quyết định gạn hay trạng thái chạy dở.
   - Bộ đo `artifacts/ranking-eval/rank_scans.py` gọi đúng hai hàm này trên lượt quét đã lưu.
19. **Phạm vi tệp của CWE-89 và phép gộp cùng điểm** (thử nghiệm; `multi-cwe-v0.15`, `multi-cwe-v0.16`,
   `multi-cwe-v0.17`; kế hoạch mục 38):
   - **Phạm vi Semgrep của thành viên.** Cấu hình Python của `sql-injection-v0.6/0.7/0.8` khai báo
     `semgrep_target_selection: worker-controlled-v1`.
     - `passes.run_member_pass` tự áp lựa chọn đó trước pass Semgrep của thành viên. Chạy riêng hay trong hồ sơ ghép,
       pass đọc cùng tệp.
     - Hồ sơ ghép từ chối thành viên khai báo khác thành viên chính.
     - Bandit và CodeQL vẫn đọc cả cây.
   - **Phạm vi danh sách rà.** Khóa `review_scope: review-scope-v1`:
     - `app/triage/review_scope.py` cho mục CWE-89 ở mã kiểm thử trạng thái `out_of_scope`, sau phép gộp;
     - khóa, cảnh báo và mức của mục không đổi;
     - mục không vào danh sách rà và không thuộc danh sách đã gạn;
     - báo cáo liệt kê tệp (`out_of_scope_files`);
     - `/report.sarif` giữ kết quả, với `reviewScope` và suppression;
     - phép so sánh đếm riêng (`new_out_of_scope`).
   - **Gộp cùng điểm** (`sql-call-site-v3`, chỉ `multi-cwe-v0.17`):
     - `detection.same_point_links` và `workflows/scans/sql_points.py` nối cảnh báo B608 mà v2 để riêng vào mục duy
       nhất của CodeQL hay Semgrep ở cùng biểu thức, hay ở lời gọi duy nhất nhận câu SQL đó;
     - mục giữ khóa của v2; không gì bị bỏ khỏi danh sách rà;
     - bằng chứng của từng cảnh báo ghi `same_point`.
20. **Thành viên CWE-78 có sổ lý do trong hai chế độ quét** (`multi-cwe-v0.19`, `multi-cwe-v0.20`, hai chế độ từ 24/11
   tới 25/11; `multi-cwe-v0.21` và `multi-cwe-v0.22` giữ nguyên mọi điều dưới đây và thêm mục 21;
   [docs/plans/pipeline-v2.md](plans/pipeline-v2.md), mục 11):
   - **Chỉ đổi một thành viên.** `multi-cwe-v0.19` là `multi-cwe-v0.18` với `command-injection-v0.7`;
     `multi-cwe-v0.20` là `multi-cwe-v0.13` với `command-injection-v0.8`. Mọi thành viên khác giữ nguyên manifest.
   - **Phần dùng chung không đổi.** Thành viên chính sở hữu database CodeQL dùng chung và phạm vi tệp của Semgrep. Hai
     thành viên mới phát hiện bằng đúng cài đặt của `command-injection-v0.3` (công cụ, luật, truy vấn, phạm vi tệp), nên
     database, phạm vi tệp của Semgrep và mọi nhóm khác giống chế độ mà chúng thay.
   - **Bandit của CWE-78 Python là điểm khác duy nhất ở khâu phát hiện.** Nó được đọc từ báo cáo JSON (như `v0.5`): bước
     Bandit có thể `partial`, kèm tên tệp bị bỏ qua, ở nơi bản cũ ghi `completed`, và lỗi của bộ định dạng SARIF không
     còn làm mất cảnh báo. Trên snapshot phát triển của ajenti: cùng 120 cảnh báo và 65 mục, bước Bandit `partial`.
   - **Bước Joern.** `joern-confirm` là bước bằng chứng của nhóm CWE-78 (`families.STEP_KINDS`), chỉ có ở chế độ rà
     sâu. Worker không có Joern: bước `failed`, lượt quét vẫn xong, G9 không gạn gì, và CWE-78 cho đúng quyết định
     của chế độ quét thường.
   - **Giới hạn thời gian.** `multi-cwe-v0.19` tối đa 13 740 giây như v0.18; `multi-cwe-v0.20` tối đa 15 540 giây
     (v0.13 cộng hai bước Joern, mỗi bước 600 giây). Từ v0.31, giới hạn mềm của tác vụ quét là 16 200 giây,
     giới hạn cứng 17 700 giây, dưới thời gian hiển thị lại 18 000 giây.
   - **Chưa đồng bộ.** Nhóm CWE-22 của chế độ rà sâu vẫn là của `multi-cwe-v0.13`, chưa có sổ lý do.
   - Kiểm thử: `backend/tests/workflows/scans/test_cwe78_members_composite.py`.
21. **Phạm vi rà sau thẩm định cho CWE-78 Python** (`command-injection-v0.9`, `v0.10`; hai chế độ quét từ 25/11,
   `multi-cwe-v0.21` và `multi-cwe-v0.22`; [docs/plans/pipeline-v2.md](plans/pipeline-v2.md), mục 13 đến 15):
   - **Là chế độ của form từ 25/11**, theo quyết định của chủ đề án sau phép đo trên tập kiểm thứ ba. Phạm vi rà là
     quyết định theo tệp, không phải bằng chứng rằng cảnh báo sai: mục `out_of_scope` được lưu, đếm riêng và không
     bao giờ gộp với mục đã gạn.
   - **Khóa hồ sơ.** Cấu hình Python của thành viên khai báo `review_scope: review-scope-v1`, cùng tên phạm vi mà nhóm
     CWE-89 dùng (mục 19). `profile.load_profile` chỉ nhận khóa này ở cấu hình Python.
   - **Thứ tự.** `scope_step.scope_and_store` chạy sau khi `scan_language` đã thẩm định, gọi
     `triage/scoped_review.py`: mục còn ở danh sách rà mà nằm ở mã kiểm thử nhận `out_of_scope`; mục đã gạn theo bằng
     chứng giữ nguyên bản ghi. Nhờ vậy số "gạn theo bằng chứng" không phụ thuộc phạm vi.
   - **Dữ liệu giữ lại.** Khóa, cảnh báo, mức ưu tiên và sổ lý do của mục không đổi; báo cáo liệt kê tệp
     (`out_of_scope_files`), `/report.sarif` giữ kết quả với `reviewScope` và suppression.
   - **Không sửa mô-đun đã khóa.** `review_scope.py` được gọi lại; `analysis.py` và `adjudicate.py` không đổi. Bước này
     được gọi từ `task.py` (hồ sơ đơn), `families.py` (thành viên chính của hồ sơ ghép) và `scripts/scan_families.py`.
   - **Khi so với một công cụ chạy riêng** phải bỏ cùng các tệp khỏi danh sách của công cụ.
   - Kiểm thử: `backend/tests/triage/test_scoped_review.py`, `backend/tests/workflows/scans/test_cwe78_review_scope.py`.
22. **Luồng JS/TS riêng của CWE-78** (thử nghiệm, chưa đăng ký vào ứng dụng; `command-injection-js-v0.1`,
   `multi-cwe-v0.28`; [docs/plans/pipeline-js.md](plans/pipeline-js.md)):
   - **Mỗi ngôn ngữ một thành viên chạy công cụ.** Cách ghép `family-composition-v0.3` cho một mục thành viên của
     manifest ghép ghi rõ ngôn ngữ nó phục vụ; nhóm CWE-78 có thành viên Python (`command-injection-v0.9`, manifest
     không đổi) và thành viên JS/TS riêng. Các cách ghép v0.1 và v0.2 chạy như cũ.
   - **Thêm một nguồn bằng chứng luồng.** Bước CodeQL của thành viên JS/TS chạy gói truy vấn của chính hồ sơ: hai
     truy vấn chuẩn (bản sao nguyên byte) và `st/cwe-78-js/mcp-command-injection`, lấy đầu vào một lệnh gọi công cụ
     MCP làm nguồn.
   - **Danh sách rà theo bằng chứng.** Sau thẩm định và phạm vi rà, `triage/evidence_list.py` ghi vào bản ghi đánh
     giá của mỗi mục đang rà nó thuộc danh sách rà (bậc P1, P2) hay danh sách tham khảo (U, P3, P4). Trạng thái, bậc
     và cảnh báo của mục không đổi; mục ở danh sách tham khảo không phải mục đã gạn. Từ 29/11 API, báo cáo và giao
     diện đọc trường này qua cột `review_list` (cùng cách với `multi-cwe-v0.31`), nhưng hồ sơ này chưa đăng ký.
   - **Đã đo một lần trên dữ liệu mới (27/11), không đạt** theo tiêu chí chốt trước (danh sách rà tìm nhiều ca hơn
     từng công cụ nhưng không ít mục sai hơn công cụ nào); luồng này vì vậy không được đăng ký vào ứng dụng.
   - Kiểm thử: `backend/tests/triage/test_evidence_list.py`,
     `backend/tests/workflows/scans/test_cwe78_javascript_flow.py`.

23. **Luồng Python cho CWE-22 và CWE-79, giai đoạn 1** (thử nghiệm, chưa đăng ký vào ứng dụng;
   `path-traversal-v0.6`, `cross-site-scripting-py-v0.1`, `multi-cwe-v0.29`;
   [docs/plans/pipeline-py.md](plans/pipeline-py.md)):
   - **Ba công cụ cho mỗi nhóm.** Mỗi thành viên là hồ sơ `detection` schema 2 với ba lượt chạy riêng
     (`codeql-<nhóm>`, `semgrep-<nhóm>`, `bandit-<nhóm>`): truy vấn CodeQL chuẩn của nhóm, tệp luật Semgrep cộng
     đồng sao nguyên byte (5 tệp cho CWE-22, 23 tệp cho CWE-79) và kiểm tra Bandit của nhóm. Luật được chọn theo
     tiêu chí viết và băm trước khi chạy.
   - **Gộp theo lời gọi của nhóm.** `workflows/scans/call_sites.py` định vị lời gọi truy cập tệp (CWE-22) hoặc lời
     gọi xuất HTML (CWE-79) trong mã Python; cảnh báo có vùng nằm trong cùng một lời gọi thành một mục, cảnh báo
     khác giữ mỗi vị trí và công cụ một mục. Phép gộp là phép gộp của CWE-89 với bộ định vị khác.
   - **Không xếp bậc, không gạn.** Mọi mục ở bậc U trong danh sách rà; mục trong mã kiểm thử ra khỏi danh sách rà
     theo `review-scope-v1`. Thành viên CWE-22 mới vì thế không thay `path-traversal-v0.5`, hồ sơ đang gạn bằng
     truy vấn rào chắn.
   - **Giai đoạn 2a, bước rào chắn của CWE-22** (`path-traversal-v0.7`, `multi-cwe-v0.30`): lượt CodeQL chạy gói
     riêng gồm truy vấn nền, truy vấn có rào chắn và truy vấn tar-slip (bản sao nguyên byte). Hai hàm đã ghim của
     `path-traversal-v0.5` quyết định từng vị trí; `triage/path_barrier_units.py` gạn một mục chỉ khi mọi cảnh báo
     trong mục bị bác, nên mục có cảnh báo của công cụ khác luôn được giữ. Thẩm định trước, phạm vi rà sau.
   - **Đã đo một lần trên tập giữ lại (27/11):** CWE-22 "đạt một phần", CWE-79 "không đạt"; bước rào chắn không gạn
     mục nào trong 81 mục CWE-22, nên yêu cầu giảm cảnh báo sai không đạt ở cả hai nhóm
     ([plans/pipeline-py.md](plans/pipeline-py.md) mục 13). Hai hồ sơ không đăng ký; API, báo cáo và giao diện không
     đổi.

## 4. Dữ liệu

| Bảng | Nội dung |
|---|---|
| `projects` | Dự án |
| `source_snapshots` | Archive bất biến: tọa độ nguồn, SHA-256, provenance |
| `scans` | Trạng thái lượt quét, phiên bản scanner/profile, artifact |
| `tool_runs` | Một lần chạy của một công cụ cho một ngôn ngữ |
| `findings` | Cảnh báo thô đã chuẩn hóa, giữ nguyên `raw_result` và nhãn CWE của công cụ (`cwe_ids`). Lượt quét ghép ghi thêm bản ghi phân loại vào `evidence.classification` và cơ sở gán nhóm vào `classification_source`, không ghi đè nhãn gốc |
| `location_units`, `unit_findings` | Đơn vị vị trí, khóa ứng viên (`candidate_key`), nhóm phân tích (`analysis_family`, chỉ lượt quét ghép ghi) và liên kết tới cảnh báo |
| `unit_assessments` | Mức ưu tiên, quyết định, lý do, hash của chính sách, `disposition` (`review`/`filtered`/`out_of_scope`, migration 0009) và bản ghi gạn hay phạm vi trong `evidence` |
| `unit_reviews` | Kết luận của người thẩm định (migration 0012), chỉ thêm |
| `storage_deletions` | (Migration 0014.) Tệp còn phải xóa khỏi SeaweedFS sau một lần xóa vĩnh viễn: một khóa hay một tiền tố (`scans/<id>/`), số lần thử, lỗi gần nhất; `not_before` (migration 0015): lần quét dọn lại thư mục của lượt quét vừa có worker giữ, chỉ đến hạn sau `STORAGE_RESWEEP_SECONDS` |

`projects`, `source_snapshots` và `scans` có `archived_at` và `trashed_at` (migration 0014); `projects` có
thêm `protection` (`research` hay `user`) và `protection_reason`. Xem mục "Vòng đời dữ liệu" dưới đây.

Lượt quét ghép ghi vào `scans.config` phiên bản cách ghép, manifest và hash của từng thành viên,
và việc từng nhóm đã làm ở mỗi ngôn ngữ; đơn vị và đánh giá của mỗi nhóm mang phiên bản bộ gộp và
chính sách của chính nhóm đó. Lượt quét bằng profile đơn không ghi gì mới: nhóm của nó được suy
ra từ profile khi đọc, nên dữ liệu cũ không bị viết lại.

Migration nằm ở `backend/migrations/versions/` (0001–0008) và không được sửa sau khi merge.
`0008` thêm cột `location_units.analysis_family` (cho phép rỗng).
Xóa theo cascade: project → snapshot → scan → tool_run → finding; scan → location_unit → unit_finding và
unit_assessment; scan → unit_review; `scans.retry_of` thành NULL khi lượt quét gốc bị xóa.

### Vòng đời dữ liệu (từ 15/12/2026, migration 0014)

- **Trạng thái** ghi trên đúng dòng người dùng thao tác (`archived_at`, `trashed_at`); dòng con không bị ghi.
  Một dòng được hiện khi chính nó và mọi dòng chứa nó (bản mã nguồn, dự án) đều không lưu trữ, không ở Thùng
  rác (`app/core/lifecycle.py`, `app/workflows/data_lifecycle/visibility.py`). Vì vậy khôi phục một dự án đưa
  về đúng những gì đi cùng nó; mục đã bị đưa vào Thùng rác riêng thì vẫn ở đó. Một yêu cầu xử lý dòng chứa
  trước (dự án, bản mã nguồn, lượt quét): mục được chuyển vào Thùng rác cùng dòng chứa nó trong cùng yêu cầu
  không ghi trạng thái riêng, và mục được khôi phục cùng dòng chứa nó được xét sau khi dòng chứa đã trở lại.
- **Bảo vệ**: `research` (migration 0014 đặt cho mọi dự án có trước, trừ dự án tên chứa `E2E` của bộ kiểm thử
  đầu cuối; sau đó chỉ người vận hành đặt bằng `scripts/protect_project.py`; API không đổi được) và `user`
  (người dùng bật, tắt; tắt phải xác nhận). Dự án được bảo vệ cùng mọi thứ trong nó không
  vào được Thùng rác, không bị xóa vĩnh viễn; lưu trữ vẫn được. Ràng buộc
  `ck_project_protected_not_trashed` giữ điều này ở mức CSDL.
- **Xóa vĩnh viễn** chỉ từ Thùng rác, với câu xác nhận của bản xem trước: tên của mục khi yêu cầu nêu một mục;
  với một lựa chọn, `xóa vĩnh viễn N mục #xxxxxx`, trong đó sáu chữ số hex là mã băm của đúng tập mục được
  phép. Tập này được tính lại khi đã khóa dòng; khác tập của bản xem trước thì không gì bị xóa (409, "Phạm vi
  xóa đã thay đổi"). Các dòng bị xóa trong một giao dịch,
  cùng giao dịch ghi `storage_deletions`; sau khi commit, API xóa tệp (thư mục `scans/<id>/`, archive
  `snapshots/<id>.tgz` không còn dòng nào dùng) và gỡ thông điệp Redis của lượt quét đã xóa. Tệp xóa lỗi được
  thử lại (luồng nền của API, `scripts.check_integrity --retry-pending`; tệp không dòng nào dùng chỉ bị xóa bằng
  `--delete-orphans`, sau khi lệnh liệt kê và người vận hành xác nhận). Archive không dùng chung giữa các bản mã
  nguồn (khóa theo id bản); nếu một dòng khác tham chiếu cùng khóa thì tệp được giữ.
- Lượt quét đang chờ hay đang chạy chặn mọi thao tác chuyển vào Thùng rác hay xóa chứa nó; dự án và bản mã
  nguồn lưu trữ hay ở Thùng rác không nhận lượt quét, bản tải lên, lượt quét lại mới (khóa dòng dự án chia sẻ
  khi tạo, khóa độc quyền khi chuyển vào Thùng rác). Redis chỉ giữ id lượt quét trong thông điệp
  `scans.run_scan` (danh sách `celery`, và hash `unacked` khi worker đã nhận); Celery không lưu kết quả,
  lease nằm trong PostgreSQL.
- `python -m scripts.check_integrity` kiểm tra dòng mồ côi, tệp thiếu hay thừa, thông điệp và tác vụ của lượt
  quét không còn, tệp chờ xóa ([van-hanh.md](van-hanh.md) mục 8).

## 5. API

| Phương thức | Đường dẫn (tiền tố `/api/v1`) | Ghi chú |
|---|---|---|
| GET | `/health/live`, `/health/ready` | Readiness kiểm PostgreSQL/schema, Redis, S3 và worker quét (`checks.worker`, bản ghi báo sống của từng worker trong Redis, hết hạn sau 30 giây). `workers` liệt kê từng worker đang sống với phiên bản từng công cụ nó có (công cụ thiếu, như Joern trên worker mặc định, là `null`) và các profile cần Joern. Trả 503 chỉ khi PostgreSQL, Redis hay S3 hỏng; thiếu worker thì 200 với `status: degraded` |
| POST, GET | `/projects` | Tạo (409 khi tên trùng một dự án đang lưu trữ hay ở Thùng rác, kèm cách khôi phục); liệt kê có phân trang, sắp xếp, tìm kiếm |
| GET | `/projects/{id}` | Chi tiết dự án |
| POST | `/projects/{id}/scans` | Tạo lượt quét npm hoặc GitHub, hoặc (từ 14/12/2026) quét một bản mã nguồn dự án đã có: `source: {"kind": "snapshot", "snapshot_id"}`; bản tải lên hoặc nguồn đã quét trước đó, 404 nếu không thuộc dự án, 409 nếu chưa sẵn sàng. Không gửi được vào hàng đợi (Redis hỏng): lượt quét được ghi `failed` kèm lý do, trả 503 `{"detail": …}` sau vài giây |
| GET | `/scans`, `/projects/{id}/scans` | (Từ 14/12/2026.) Mọi lượt quét, mới nhất trước, lọc theo `project_id`, `status`, `profile`, `q` (tên dự án, tọa độ nguồn, tên bản tải lên, profile), `sort`. Mỗi dòng có dự án, bản mã nguồn, profile, trạng thái và, chỉ với lượt quét có kết quả (`completed`, `partial`), số đơn vị theo danh sách (rà chính, tham khảo, đã lọc, ngoài phạm vi) đếm đúng như `/scans/{id}` (`aggregate.py` dùng lại `result_filters` và cách xếp nhóm), cùng số kết luận thẩm định; lượt quét không có kết quả có `counts: null`. `GET /scan-profiles` liệt kê profile đã dùng |
| GET, POST | `/projects/{id}/snapshots` | (Từ 14/12/2026.) Liệt kê bản mã nguồn của dự án (gói npm, commit GitHub, bản tải lên), mỗi bản có số lượt quét và lượt quét mới nhất. `POST` nhận tệp ZIP (`multipart/form-data`, trường `file`, tùy chọn `name` là tên thư mục khi trình duyệt tự đóng gói một thư mục): ≤ 50 MB, ≤ 20 000 tệp, ≤ 200 MB sau giải nén, không đường dẫn tuyệt đối hay `..`, không tệp mã hóa; symlink bị bỏ qua và đếm. Kiểm tra và chuyển thành tar.gz chuẩn hóa một thư mục gốc `upload/` trong `upload_archive.py`, không giải nén ra đĩa và không chạy gì; lưu như mọi snapshot (`provenance_kind = user_upload`, `upload_name`). Cùng nội dung tải lại trả bản cũ (200, `created: false`). 413 quá cỡ, 422 bị từ chối (kèm lý do), 503 kho S3 hỏng |
| GET | `/overview` | (Từ 14/12/2026; lọc theo cấu hình từ 15/12/2026.) Số dự án, bản mã nguồn, lượt quét theo trạng thái, và số đơn vị theo danh sách cùng số kết luận thẩm định của các lượt quét được tính. `profile` (tùy chọn, lặp lại được từ 15/12/2026: `profile=minimal-v0.3&profile=minimal-v0.2`) giới hạn lượt quét, lượt quét có kết quả, đơn vị và kết luận vào một cấu hình phân tích hoặc một tập cấu hình; tên lặp lại chỉ tính một lần. Bỏ trống là mọi cấu hình, kể cả lượt quét không ghi cấu hình (một tập cấu hình có tên không bao giờ gồm các lượt quét đó). Mỗi cấu hình được tính riêng và **không bao giờ hợp nhất**: một vị trí được hai cấu hình quét là hai đơn vị; số của một tập là tổng các cấu hình trong tập, trừ `snapshots_with_result` (mỗi bản mã nguồn một lần). Một tên (bất kỳ tên nào trong tập) không được đăng ký và chưa lượt quét nào dùng trả 404 `Scan profile not found` (không trả số 0); profile đã đăng ký mà chưa có lượt quét trả 0; quá 80 ký tự hoặc quá 20 tên trả 422. `scope=latest` (mặc định): trong mỗi cấu hình chỉ lượt quét có kết quả (`completed`, `partial`) mới nhất của mỗi bản mã nguồn, nên các lần quét lặp lại không bị cộng dồn; `scope=all`: mọi lượt quét có kết quả, cộng dồn cả lần quét lặp lại; `project_id` giới hạn trong một dự án. Phản hồi tách rõ: `projects`, `snapshots` (mọi bản mã nguồn đã lưu, không phụ thuộc cấu hình), `scans` (lượt quét theo trạng thái của cấu hình đã chọn), `result_scans` (lượt quét có kết quả được tính), `snapshots_with_result` (bản mã nguồn khác nhau có kết quả được tính), `units`, `verdicts`, `profiles` (tập cấu hình đã lọc, sắp xếp, `null` là mọi cấu hình), `profile` (tên cấu hình khi tập chỉ có một, còn lại `null`), `spans_profiles` (`true` khi `units` cộng kết quả của nhiều cấu hình, tức không phải số vị trí khác nhau) và luôn có `by_profile`: cùng các số đó cho **mọi** cấu hình có lượt quét, không phụ thuộc `profile` (để giao diện đếm được các cấu hình đang ẩn), mỗi phần tử bằng `/overview?profile=` của cấu hình đó |
| GET | `/units` | (Từ 14/12/2026.) Đơn vị của nhiều lượt quét cùng lúc (cùng phạm vi `latest`/`all`), mỗi đơn vị kèm lượt quét, dự án, bản mã nguồn và kết luận thẩm định hiện tại. Lọc theo `project_id`, `profile` (như `/overview`: lặp lại được, cùng 404; tổng bằng `units.units` của `/overview` cùng tham số; một vị trí được nhiều cấu hình trong tập quét xuất hiện một lần cho mỗi cấu hình), `list` (review, reference, filtered, out_of_scope), `family`, `tier`, `tool`, `verdict` (confirmed, false_positive, uncertain, unreviewed), `q` (đường dẫn tệp). Thứ tự: danh sách rà chính, rồi tham khảo, rồi các mục còn lại; mỗi nhóm theo mức, lượt quét mới trước |
| POST, GET | `/scans/{id}/units/{unit_id}/reviews`, `/scans/{id}/reviews` | (Từ 14/12/2026.) **Phiếu thẩm định.** Người rà ghi kết luận (`confirmed`, `false_positive`, `uncertain`) kèm ghi chú và tên (tự khai, vì ứng dụng không có tài khoản) cho một đơn vị của lượt quét có kết quả (409 với lượt quét khác). Bảng `unit_reviews` (migration `0012`) chỉ thêm, gắn với `unit_key` của lượt quét; kết luận mới nhất là kết luận hiện tại, các kết luận trước là lịch sử. `/scans/{id}/reviews` trả phiếu của cả lượt quét cùng số đếm. Không quyết định lọc, danh sách, mức ưu tiên, báo cáo, SARIF hay bộ đánh giá nào đọc bảng này |
| POST | `/scans/{id}/cancel`, `/scans/{id}/retry` | Hủy lượt quét đang chờ hoặc đang chạy (409 nếu đã xong); quét lại lượt `failed`, `interrupted` hay `cancelled` thành một lượt quét mới cùng snapshot và profile (`retry_of`); mỗi lượt quét chỉ được quét lại một lần, gọi lại trả đúng lượt đã tạo |
| GET | `/scans/{id}`, `/scans/{id}/units`, `/scans/{id}/units/{unit_id}` | Trạng thái, các nhóm phân tích (`families`), hàng đợi, bằng chứng. `/units` lọc được theo `family`, `tier`, `tool`, `disposition`; mỗi đơn vị có `analysis_family`, `cwe`, `evidence_state`, `kept_because`. `order=queue\|evidence\|placement` chọn thứ tự (`placement`, thêm từ 02/12/2026: danh sách rà chính trước, rồi danh sách tham khảo, rồi các mục còn lại, mỗi nhóm theo hàng đợi; bảng mặc định của giao diện dùng nó; chỉ đổi thứ tự hiển thị); mặc định là `review_order` của lượt quét (`evidence` với `multi-cwe-v0.14`). Ở thứ tự bằng chứng, mỗi đơn vị có `review_order` (vị trí, vị trí hàng đợi, tín hiệu, lý do). Ở `/units/{unit_id}`, mỗi cảnh báo thô có `sarif_run_index` và `sarif_result_index`: vị trí của nó trong `/report.sarif` (`report.sarif_positions`); khung chi tiết đơn vị mở đúng kết quả đó |
| GET | `/scans/{id}/units/{unit_id}/assumptions` | Chỉ đọc. **Trạng thái bằng chứng suy ra lúc đọc từ bản ghi đã lưu** của một đơn vị đã bị gạn (`filter-assumptions-v1`): quy tắc và bằng chứng đã dùng, phạm vi lỗi mà quy tắc đã xét, các giả định có kiểu, các khoảng trống của bằng chứng, phạm vi hiệu lực (`partial_run`, `unanalysed_files`, những đối số mà chứng minh nhận nhưng không lưu) và một trong ba trạng thái: an toàn có bằng chứng, an toàn có điều kiện, không đủ bằng chứng (`null` khi đơn vị không bị gạn hay quy tắc chưa được mô hình hóa). Đây là thay đổi về **tính minh bạch**, không đổi quyết định, danh sách hay byte đã lưu nào, và không phải cải thiện độ chính xác. Số "có điều kiện" là **cận trên** và số "không đủ bằng chứng" là **cận dưới** (bộ phân loại `exec-forms-v1` coi chương trình ngoài bảng là chương trình chạy trực tiếp); quyết định của G9, G4, G5 luôn đọc là "không đủ bằng chứng" vì chứng minh không lưu lệnh. "Không đủ bằng chứng" không có nghĩa là đơn vị có lỗ hổng. Tích hợp thử ở worktree `-a3` (01/12/2026), chưa hợp nhất |
| GET | `/scans/{id}/policy`, `/scans/{id}/units/{unit_id}/dossier` | Chỉ đọc, chỉ có ở lượt quét dùng hồ sơ có khóa `safety_policy` (hiện `minimal-v0.3`, cấu hình mặc định của biểu mẫu và của API từ 15/12/2026: `minimal-v0.2` với bộ đọc lời gọi JavaScript v2 sửa lỗi CF-10, xem [plans/app-completion-cf10.md](plans/app-completion-cf10.md) và [plans/app-completion-v03.md](plans/app-completion-v03.md); `minimal-v0.2`, mặc định từ 02/12 đến 15/12/2026, giữ lại để tái lập thực nghiệm của đề án; và `minimal-v0.1`, hồ sơ tùy chọn mà API nhận nhưng biểu mẫu không liệt kê); lượt quét khác trả 404; lượt quét chưa có kết quả (`queued`, `running`, `failed`, `interrupted`, `cancelled`) trả 404 kèm trạng thái của lượt quét. Cả hai điểm cuối trả `scan_status` và `complete` (chỉ `completed` là đủ; lượt `partial` được trả và đánh dấu chưa đủ). `/policy`: chính sách `shared-safety-v1` ở chế độ thận trọng đã làm gì — số đề xuất gạn của các quy tắc, phân theo ba trạng thái bằng chứng, và số đơn vị bị gạn **tách theo căn cứ, không cộng gộp** (an toàn có bằng chứng; có điều kiện; chưa suy ra trạng thái), số đơn vị chính sách giữ lại. `/units/{unit_id}/dossier`: **hồ sơ bằng chứng** của một đơn vị (`evidence-dossier-v1`), tám phần: nguồn phát hiện (công cụ, luật, lớp nguồn gốc), vị trí, bằng chứng mã (mỗi mục có tệp và dòng), điều kiện, giả định, độ bao phủ (từng bước và, với bước chạy dở, trạng thái tệp của đơn vị), lý do ưu tiên (danh sách nào, theo quy tắc nào của nhóm lỗi), và quyết định cuối cùng so với đề xuất của quy tắc. Ở chế độ thận trọng, một quy tắc chỉ được lọc một đơn vị khi bằng chứng đã chứng minh an toàn và mọi điều kiện chặn đều được thỏa; `minimal-v0.2` không bật quy tắc lọc theo bằng chứng nào, còn `minimal-v0.1` vẫn bật G8 (có lối vượt đã biết). Không đơn vị nào bị gạn nếu bằng chứng mã không truy được tới tệp và dòng hoặc độ bao phủ không được ghi. Trạng thái bằng chứng không phải phán quyết về mã. Tích hợp thử ở worktree `-a3` (01/12/2026), chưa hợp nhất, không đổi mặc định |
| GET | `/scans/{id}/report`, `/scans/{id}/report.sarif` | Báo cáo trước–sau, có số liệu theo từng nhóm; SARIF hợp nhất, mỗi cảnh báo mang nhóm, CWE của nhóm, nhãn CWE công cụ báo và CWE theo rule đã ghim |
| GET, POST | `/data/{projects\|snapshots\|scans}/{id}/impact`, `/data/impact` | (Từ 15/12/2026.) **Phạm vi ảnh hưởng** của `archive`, `unarchive`, `trash`, `restore` hay `purge` cho một mục hoặc một lựa chọn (≤ 200 mục): số bản mã nguồn, lượt quét theo trạng thái, đơn vị, đánh giá, hồ sơ bằng chứng, cảnh báo thô, lượt chạy công cụ, kết luận thẩm định, tệp SARIF và tệp khác (kèm dung lượng), archive (và archive còn dùng chung, được giữ), lý do bị chặn (`protected`, `active_scans` kèm id, `not_in_trash`, `parent_in_trash`, `in_trash`); với `purge`, `confirmation_text` phải gõ lại. Không ghi gì |
| POST | `/data/{projects\|snapshots\|scans}/{id}/{archive\|unarchive\|trash\|restore\|purge}`, `/data/actions` | (Từ 15/12/2026.) Thao tác trên một mục (409 kèm lý do tiếng Việt khi bị chặn, 404 khi không có) hoặc một lựa chọn (200, kết quả từng mục: `done`, `unchanged`, `refused` kèm lý do, `not_found`). `purge` cần `confirmation` (lựa chọn: câu có mã băm của tập, 409 nếu tập đã đổi); sau khi xóa trả `pending_storage_deletions` (mục chờ xóa còn lại của chính thao tác) và `scheduled_storage_deletions` |
| GET | `/data/trash` | (Từ 15/12/2026.) Mục trong Thùng rác, mới nhất trước; `inside_trash` khi dự án hay bản chứa nó cũng ở Thùng rác |
| PUT | `/projects/{id}/protection` | (Từ 15/12/2026.) Bật (`user`, kèm lý do) hay tắt bảo vệ của người dùng (tắt cần `confirm_removal: true`, không thì 409); 409 với dữ liệu nghiên cứu hay dự án ở Thùng rác; `research` không đặt được (422): người vận hành đặt bằng `python -m scripts.protect_project` |

Danh sách và số liệu (`/projects`, `/scans`, `/projects/{id}/scans`, `/projects/{id}/snapshots`, `/scan-profiles`,
`/overview`, `/units`) bỏ mục lưu trữ và mục ở Thùng rác; `include_archived=true` thêm mục lưu trữ; `/projects`
có `state=active|archived|trashed`. Danh sách hỏi riêng một dự án hiện nội dung của nó dù dự án lưu trữ hay ở
Thùng rác. Dự án trả `archived_at`, `trashed_at`, `protection`, `protection_reason`; lượt quét, dòng danh sách
lượt quét và bản mã nguồn trả `lifecycle` (trạng thái hiệu lực, `held_by`, bảo vệ). Không có đường dẫn nào xóa
hay ẩn một cảnh báo, đơn vị hay kết quả công cụ (`tests/workflows/data_lifecycle/test_no_alert_deletion.py`).

Văn bản do ứng dụng viết (lý do, danh sách, sổ lý do, hồ sơ, lời biện minh suppression trong SARIF) được
phục vụ với chữ "lọc" ở chỗ bản ghi đã lưu viết "gạn" (`workflows/scans/terms.py`, từ 14/12/2026). Bản ghi
đã lưu và mô-đun phân tích giữ nguyên chữ gốc. Thông điệp của công cụ và trích dẫn mã không bao giờ
bị sửa. `/policy` và `/units/{unit_id}/dossier` của lượt quét có profile không khai báo chính sách trả
404 "names no safety policy"; một đơn vị không có hồ sơ trả 404 riêng.

Hợp đồng HTTP nằm trong [frontend/openapi.json](../frontend/openapi.json). Kiểu dữ liệu
TypeScript được sinh từ file này, và CI kiểm tra hai bên khớp nhau. Lỗi cơ sở dữ liệu trả 503,
lỗi không lường trước trả 500, cả hai theo dạng `{"detail": …}`. `/scans/{id}` và `/report` nêu,
cho mỗi lượt chạy công cụ `partial`, các tệp mà SARIF đã lưu của nó ghi là không phân tích được
(`unanalysed_files`; `/report` có `incomplete_tool_runs`).

### Vòng đời lượt quét (từ 2026-12-01, sửa lỗi nghiệm thu E)

Lượt quét ở `queued` hoặc `running`, rồi kết thúc ở đúng một trong năm trạng thái, không gộp ở
CSDL, API hay giao diện: `completed` (mọi bước hoàn tất), `partial` (một số bước không hoàn tất,
kết quả các bước còn lại được lưu), `failed` (kết thúc vì lỗi hoặc chưa từng chạy; không có kết
quả), `interrupted` (bị dừng từ bên ngoài trước khi xong: worker chết hay khởi động lại, hết hạn
tín hiệu sống, hoặc chạm giới hạn thời gian xử lý; không có kết quả), `cancelled` (người dùng hủy;
không có kết quả). Mỗi lần worker nhận lượt quét có một mã nhận (`claim_token`); mọi lần ghi của
lần chạy đó (gia hạn tín hiệu sống mỗi 30 giây, tải SARIF/log lên S3, lưu kết quả, ghi lỗi) kiểm
mã này trong cùng câu lệnh, nên tiến trình đã mất lượt quét (bị hủy, bị coi là gián đoạn, hay bị
lần giao lại khác nhận) không ghi được gì nữa. Không lượt quét nào ở `running` hay `queued` vô
hạn: API kiểm mỗi 30 giây và chuyển sang `interrupted` lượt `running` hết tín hiệu sống quá
`SCAN_LEASE_SECONDS` (mặc định 180 giây); worker khi khởi động lại chuyển ngay sang `interrupted`
lượt quét chính nó giữ từ trước; lượt `queued` thành `failed` khi không worker nào báo sống trong
`SCAN_QUEUE_WORKER_GRACE_SECONDS` (600 giây) lúc nó chờ, và trong mọi trường hợp sau
`SCAN_QUEUE_TIMEOUT_SECONDS` (một ngày). Khi gửi lượt quét mà hàng đợi (Redis) không trả lời trong
`SCAN_ENQUEUE_TIMEOUT_SECONDS` (4 giây), lượt quét được ghi `failed` kèm lý do và API trả 503. Mỗi
worker ghi một bản ghi sống trong Redis, hạn 30 giây, gia hạn mỗi 10 giây; worker chết không kịp
dọn thì `/health/ready` báo `worker: unavailable` trong vòng 30 giây. Các biến `SCAN_*` không có
sẵn trong `compose.yaml`; muốn đổi thì đặt qua tệp override cho **cả** `api` và `worker`
(`SCAN_TIME_LIMIT_SECONDS` đi theo thông điệp tác vụ do API gửi: chỉ đặt ở worker thì không có hiệu
lực). Hủy một lượt quét đang chạy không dừng ngay các tiến trình
công cụ: worker chạy nốt bước hiện tại rồi bỏ kết quả. Bản tóm tắt chính sách và hồ sơ bằng chứng (`safety_policy`, `dossier`) được lưu trong cùng giao dịch có mã nhận với các đơn vị, nên lượt quét đã mất mã nhận không lưu cái nào (kiểm bằng `tests/workflows/scans/test_policy_lifecycle.py`). Mã: `backend/app/workflows/scans/lifecycle.py`,
migration `0011`.

## 6. Giao diện

Các trang:

- **Tổng quan:** bộ lọc **Cấu hình phân tích** (trong URL: `profile`, `research`), mặc định cấu hình cải
  tiến đang dùng `minimal-v0.3`; chọn được `minimal-v0.2` (cấu hình thực nghiệm đề án) và "Tất cả cấu hình
  chuẩn" (hai cấu hình trên). Sau khi đánh dấu "Hiện cấu hình nghiên cứu và thử nghiệm" (chế độ nghiên cứu,
  `research=true`), lựa chọn đó thành "Mọi cấu hình (kể cả nghiên cứu, thử nghiệm)" và các cấu hình nghiên
  cứu, thử nghiệm chọn được từng cái.
  - Với một cấu hình: số dự án, bản mã nguồn (kèm số bản có kết quả được tính), lượt quét của cấu hình
    (kèm số đang chạy và số lượt quét có kết quả được tính), đơn vị cảnh báo cần rà (kèm tham khảo, đã lọc,
    ngoài phạm vi) và số đã có kết luận người rà; mọi số đều lấy từ `/overview?profile=`. Mỗi số đơn vị là
    một liên kết sang trang Cảnh báo với cùng cấu hình và danh sách. Cấu hình chưa có kết quả hiện "—" và
    nêu các cấu hình có kết quả.
  - Với "Tất cả cấu hình chuẩn": bảng **Số liệu theo cấu hình** (`by_profile`), mỗi cấu hình chuẩn có lượt
    quét một hàng, kèm lời giải thích rằng cùng một mã quét bằng nhiều cấu hình được tính một lần cho mỗi
    cấu hình; trang không hiện tổng số đơn vị như thể đó là số vị trí lỗi duy nhất. Các ô dự án, bản mã
    nguồn và lượt quét lấy từ `/overview?profile=minimal-v0.3&profile=minimal-v0.2`, nên không gồm cấu hình
    đang ẩn. Một dòng nêu số cấu hình nghiên cứu, thử nghiệm đang ẩn và, riêng, lượt quét không ghi cấu
    hình (không bao giờ đếm chúng là một cấu hình nghiên cứu). Ô lượt quét liên kết sang danh sách lượt quét
    của từng cấu hình chuẩn.
  - Với "Mọi cấu hình (kể cả nghiên cứu, thử nghiệm)": các ô lấy từ `/overview` không có `profile`, bảng có
    một hàng cho mỗi phần tử `by_profile`, kể cả hàng **Lượt quét không ghi cấu hình** (không có liên kết,
    vì không bộ lọc nào chọn riêng được các lượt quét đó).
  - Cấu hình trong URL mà API không biết (404) được báo một lần: "Không có cấu hình phân tích tên …", kèm
    nút chuyển về cấu hình mặc định; không có nút thử lại, không có ô số.
  - Lượt quét gần đây (mọi cấu hình, mỗi dòng ghi cấu hình của nó), dự án gần đây, dịch vụ.
- **Dự án:** danh sách và chi tiết có tab.
  - **Mã nguồn:** danh sách bản mã nguồn, tải tệp ZIP hoặc thư mục lên, quét lại một bản đã có.
  - **Lượt quét:** lượt quét của dự án.
  - **Cảnh báo:** các mục của dự án kèm số tổng quan, với cùng bộ lọc cấu hình (trong URL của trang dự
    án, giữ khi đổi tab) và cùng quy tắc như trang Cảnh báo; các bộ lọc khác và phạm vi nằm trong tab, và
    tab về trang 1 mỗi khi điều được liệt kê thay đổi (kể cả khi bấm Quay lại, Tiến tới).
- **Lượt quét:** mọi lượt quét, lọc theo trạng thái, cấu hình (mặc định mọi cấu hình; cấu hình nghiên cứu
  sau khi đánh dấu), từ khóa; lọc nằm trong URL. Số của mỗi dòng là của chính lượt quét đó.
- **Chi tiết lượt quét:**
  - trạng thái tự làm mới; bảng nhóm phân tích theo CWE kèm trạng thái lượt chạy và bước bằng chứng
    của từng nhóm;
  - lọc theo nhóm, mức, công cụ, danh sách; cột trạng thái bằng chứng và cột kết luận thẩm định;
  - danh sách rà chính, tham khảo và đã lọc;
  - bảng bằng chứng; với lượt quét `minimal-v0.x`, thẻ chính sách an toàn và hồ sơ bằng chứng tám phần;
  - phiếu thẩm định: ghi kết luận, lịch sử, tải phiếu CSV hoặc JSON;
  - báo cáo trước–sau theo nhóm có nút tải JSON và SARIF;
  - đường dẫn `?unit=` mở thẳng một đơn vị.
- **Cảnh báo:** đơn vị cảnh báo của các lượt quét được tính theo cấu hình đã chọn (cùng bộ lọc và mặc định
  như trang Tổng quan), lọc theo danh sách, nhóm, mức, công cụ, kết luận, đường dẫn; mỗi dòng mở đúng đơn
  vị đó trong lượt quét của nó. Với "Tất cả cấu hình chuẩn" (hoặc "Mọi cấu hình" ở chế độ nghiên cứu), số
  liệu tổng là bảng theo cấu hình, danh sách gồm đơn vị của đúng tập cấu hình đó và trang ghi rằng một vị trí
  có thể xuất hiện một lần cho mỗi cấu hình. Bộ chọn **Phạm vi** chỉ có ở chế độ nghiên cứu: "mọi lượt quét
  có kết quả" là xem lại lịch sử, cộng dồn lần quét lặp lại, không phải số liệu thống kê; đường dẫn có
  `scope=all` mà không có `research` được tính theo lượt quét mới nhất. Mỗi số của bảng theo cấu hình mở
  trang Cảnh báo với cùng cấu hình, danh sách, dự án, phạm vi và chế độ, nên tổng trên trang đó bằng con số
  vừa bấm. Cấu hình không tồn tại được báo như ở trang Tổng quan.
- Biểu mẫu tạo lượt quét chỉ liệt kê `minimal-v0.3` (mặc định) và `minimal-v0.2`; mọi profile khác vẫn
  được đăng ký và API vẫn nhận, hiện sau khi đánh dấu "Hiện cấu hình nghiên cứu và thử nghiệm". Danh sách
  này nằm ở một chỗ (`frontend/src/features/scans/utils/profiles.ts`, `STANDARD_PROFILES`).
- **Hệ thống:** năm ô (API, PostgreSQL, Redis, S3, worker quét) cùng công cụ phân tích của từng worker
  đang sống.
- **Thùng rác** (từ 15/12/2026): dự án, bản mã nguồn và lượt quét đã chuyển vào Thùng rác, chọn nhiều mục để
  khôi phục hay xóa vĩnh viễn.
- **Quản lý dữ liệu** (từ 15/12/2026, `features/data-management`):
  - danh sách dự án có bộ lọc **Đang dùng / Lưu trữ / Thùng rác**, ô chọn từng dự án và thanh thao tác hàng loạt
    (lưu trữ, bỏ lưu trữ, chuyển vào Thùng rác, khôi phục, xóa vĩnh viễn);
  - danh sách lượt quét (và tab Lượt quét của dự án) có ô chọn, thao tác hàng loạt và ô **Hiện lượt quét đã lưu
    trữ**; tab Mã nguồn có thao tác cho từng bản và ô **Hiện bản đã lưu trữ**;
  - trang dự án và trang lượt quét có dải thông báo khi mục đang lưu trữ hay ở Thùng rác, các thao tác, và (trang
    dự án) điều khiển bảo vệ; dự án không ở trạng thái đang dùng thì không tạo lượt quét hay tải lên được;
  - nhãn **Dữ liệu nghiên cứu** hay **Được bảo vệ** kèm lý do; nút chuyển vào Thùng rác và xóa vĩnh viễn bị khóa
    và ghi lý do với dữ liệu được bảo vệ;
  - mọi thao tác mở hộp thoại **phạm vi ảnh hưởng** (số liệu của `/data/impact`, lý do bị chặn của từng mục;
    khi lượt quét đang chờ hay đang chạy chặn thao tác, nút **Hủy lượt quét trước**, chỉ với dữ liệu không được bảo vệ, liệt kê chúng, hỏi xác nhận, hủy rồi tính lại);
    xóa vĩnh viễn phải gõ đúng tên hay câu xác nhận; sau thao tác hộp thoại ghi kết quả từng mục, và các danh
    sách, Tổng quan, Cảnh báo, Thùng rác được làm mới.
- Trang 404.

Trang lượt quét ghi trạng thái bằng tiếng Việt.

- Lượt quét đang chạy có nút hủy.
- Lượt quét không có kết quả (thất bại, gián đoạn, đã hủy) ghi lý do, câu "không phải là không có lỗi"
  và nút quét lại.
- Lượt quét chạy dở nêu từng lượt chạy công cụ không hoàn tất và các tệp nó không phân tích được.
- Bước bằng chứng không hoàn tất (ví dụ `joern-confirm` trên worker không có Joern) được nêu ở đầu trang,
  lấy từ chính bản ghi các bước của lượt quét.

Kết luận của người thẩm định luôn hiện tách khỏi kết quả phân tích. Giao diện không hiển thị dữ liệu mẫu
hay kết quả giả. Cấu trúc và quy tắc của frontend: [frontend/AGENTS.md](../frontend/AGENTS.md). Vận hành:
[van-hanh.md](van-hanh.md).

## 7. Chưa có

- Đăng nhập, phân quyền, TLS, quản lý secret, hạn mức tài nguyên và worker quét cô lập.
  - Đây là điều kiện bắt buộc trước mọi triển khai dùng chung.
  - Hiện ứng dụng chỉ mở cổng trên `127.0.0.1`, cho một người dùng.
- Sửa tên hay mô tả dự án, bản mã nguồn hay lượt quét (xóa, lưu trữ và khôi phục có từ 15/12/2026).
- Tải lên dạng khác ZIP (tar.gz…); với thư mục, trình duyệt tự đóng gói thành ZIP.
- Nhóm CWE ngoài năm nhóm hiện có; điều kiện lọc cho bất kỳ nhóm mới nào.
- Với profile CWE-22 (`path-traversal-v0.2`, v0.3): bảng riêng cho bằng chứng `Evidence.ql` (cơ chế, guard,
  dòng mã). Khung chi tiết hiện hiển thị bản ghi bằng chứng chung.
- Kết luận thẩm định không được chuyển sang lượt quét khác của cùng mã nguồn; mỗi lượt quét có phiếu
  riêng.

Docker không làm cho việc quét mã nguồn tùy ý trở nên an toàn. Ứng dụng không bao giờ thực thi
mã nguồn được quét hay cài dependency của nó.

## 8. Lưu trữ

- **PostgreSQL:** metadata, cảnh báo đã chuẩn hóa, trạng thái, provenance.
- **SeaweedFS:** archive mã nguồn, SARIF thô, log, manifest.
- **Thư mục tạm của worker:** mã nguồn đã giải nén và CodeQL database; xóa sau mỗi lượt quét.
- **Git:** mã nguồn, rule/query, migration, manifest và fixture nhỏ. Không commit mã nguồn
  người dùng, dữ liệu object store hay CodeQL database.

Số đo hiệu năng của bộ gộp, truy vấn và upload: [performance.md](performance.md).
