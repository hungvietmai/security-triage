# Luồng Python cho CWE-22 và CWE-79: thiết kế

**Trạng thái (2026-11-27):** chủ đề án đã duyệt hướng ("mở rộng cho 22 và 79 … cho python theo pipeline mới hiệu quả
hơn … Js/ts 1 pipeline riêng, python 1 pipeline riêng", rồi "duyệt" bản thiết kế ngắn). **Giai đoạn 1 đã xây và nghiệm thu trên mã tổng hợp (mục 9). Giai đoạn 2a (bước rào chắn của
CWE-22 trên mục đã gộp) đã xây và nghiệm thu trên dữ liệu đã lưu và mã tổng hợp (mục 10). Tập phát triển đã tải,
gán nhãn và quét; cổng chứng minh hằng: CWE-22 "too little data", CWE-79 "stop" (mục 11, 12). Tập giữ lại đo một lần
(mục 13): CWE-22 "đạt một phần", CWE-79 "không đạt"; yêu cầu giảm cảnh báo sai không đạt ở cả hai nhóm.** Không có gì
được tích hợp.

## 1. Vì sao

Trong hai chế độ quét hiện hành, chỉ CWE-78 và CWE-89 chạy nhiều công cụ. CWE-22 và CWE-79 chỉ chạy CodeQL, nên ở đó
quy trình không thể hơn "một công cụ" về phát hiện, và chữ "kết hợp công cụ" chỉ đúng ở hai nhóm. CWE-79 cho Python
chưa có trong ứng dụng (phần nghiên cứu đã có một thí điểm trên mã tổng hợp, mục 5). Chủ đề án muốn hai nhóm này, ở Python, đi theo kiểu luồng đang có tác dụng ở CWE-78 Python: nhiều
công cụ, gộp theo lời gọi, gạn theo bằng chứng, bỏ mã kiểm thử khỏi danh sách rà; JS/TS là luồng riêng, làm sau.

## 2. Mục tiêu, không phải mục tiêu, điều phải tránh

- **Mục tiêu:** hai thành viên Python mới (CWE-22, CWE-79) chạy CodeQL, Semgrep và Bandit, gộp cảnh báo theo lời gọi
  đã định vị, áp phạm vi rà, và (giai đoạn 2) gạn theo bằng chứng của riêng từng nhóm.
- **Không phải mục tiêu của giai đoạn 1:** gạn. Giai đoạn 1 chỉ phát hiện, gộp và áp phạm vi rà. Vì vậy thành viên
  CWE-22 của giai đoạn 1 **không** thay được `path-traversal-v0.5`, hồ sơ đang gạn bằng truy vấn rào chắn.
- **Không đổi gì ở hồ sơ đã đo và ở hai chế độ quét.** Hồ sơ mới là phiên bản mới, thử nghiệm, chưa đăng ký vào form.
- **Điều phải tránh:** dùng lại quy tắc gạn của nhóm khác; tự viết luật báo rộng rồi gạn chính nó để có "mức giảm";
  quét lại tập đã đo; dự đoán "đạt".

## 3. Ràng buộc đã kiểm trong mã

- Luồng ưu tiên của CWE-78 (bộ định vị, vai trò đối số, bảng lời khẳng định, vị từ chính sách, G1–G9) gắn cứng với
  lời gọi chạy lệnh, và mỗi ngôn ngữ chỉ có một thành viên kiểu đó trong một lượt quét ghép.
- `path-traversal-v0.5` là hồ sơ `safety-evidence`: chỉ CodeQL, không nhận công cụ bắt mẫu.
- Đường dùng lại được là hồ sơ `detection` schema 2 của CWE-89: Semgrep và Bandit chạy thành lượt riêng của thành viên
  (`scanners/passes.py`), `detection.keep_detected_v2` gộp theo lời gọi. Hàm gộp chỉ cần danh sách lời gọi
  (`path`, `span`, `callee`); phần gắn với SQL là bộ định vị, tên loại đích và câu lý do.
- Nhiều mô-đun bị ghim bởi các phép đo trước (`detection.py`, `profile.py`, `families.py`, `review_scope.py`…): chỉ
  thêm khóa tùy chọn, mặc định giữ nguyên từng byte; phần mới nằm ở tệp mới.
- Tên lượt chạy dài tối đa 32 ký tự (`tool_runs.tool`). `codeql-evidence-cross-site-scripting` dài 36: giai đoạn 2
  không được dùng tên đó cho CWE-79.
- Giới hạn mềm của tác vụ là 15 720 s; bản ghép chuẩn hiện hành cần 13 740 s.

## 4. Các phương án đã xét

| Phương án | Nội dung | Vì sao chọn hay không |
|---|---|---|
| **A (đã chọn)** | Thành viên `detection` schema 2 cho từng nhóm, bộ định vị lời gọi riêng, dùng chung hàm gộp của CWE-89 | Ít mã mới nhất, không chạm luồng CWE-78 đã đo |
| B | Tổng quát hóa luồng ưu tiên của CWE-78 theo nhóm | Sửa hơn mười mô-đun đã ghim; một ngôn ngữ chỉ được một thành viên ưu tiên |
| C | Chỉ thêm lượt Semgrep/Bandit, không gộp, không gạn | Rẻ nhưng chỉ làm danh sách dài thêm, trái mục tiêu chính |

## 5. Lựa chọn công cụ và luật (chốt trước khi chạy)

Tiêu chí được viết và băm trước khi chạy bất cứ thứ gì: `artifacts/py-families/SELECTION-RULES.md` (07:08:12Z ngày
27/11). Không thêm công cụ nào; không có so sánh với công cụ cùng loại và không tuyên bố điều đó.

| | CWE-22 Python | CWE-79 Python |
|---|---|---|
| CodeQL (mọi truy vấn trực tiếp dưới `Security/CWE-0NN/` của pack chuẩn 1.8.11) | `py/path-injection`, `py/tarslip` | `py/reflective-xss`, `py/jinja2/autoescape-false` |
| Semgrep (tệp dưới `python/` của semgrep-rules tại commit `a84ff9cc…`, mọi luật có `python` trong `languages`, có luật ghi đúng CWE của nhóm) | 5 tệp | 23 tệp: 6 luật theo dõi vết bẩn, 17 luật khớp mẫu (15 trong đó thuộc loại rà theo hình thức) |
| Bandit 1.9.4 (kiểm tra mà tài liệu của chính nó nêu đúng điểm yếu của nhóm) | B202 | B308, B701, B702, B703, B704 |

- 7 tệp luật Semgrep cho CWE-79 bị loại vì đọc tệp template (`regex`, `generic`), không phải mã Python.
- Bandit ghi CWE khác cho vài kiểm tra (B701: CWE-94; B702, B703: CWE-80); hồ sơ ánh xạ chúng về nhóm và giữ nguyên CWE
  công cụ báo, như gói CWE-89 đã làm.
- Lệch so với bản ngắn đã duyệt: bản ngắn ghi "khoảng 23 tệp luật Semgrep, 4 tệp cho CWE-22" và Bandit "kiểm tra
  `mark_safe` và tắt autoescape". Sau khi áp tiêu chí: 23 và 5 tệp; Bandit có thêm B702 (Mako) và B704
  (`markupsafe.Markup`), và CWE-22 có B202.

### Số đã lưu về chính các luật này (dữ liệu phát triển, mã tổng hợp)

Thí điểm ngày 15/10 trên OWASP BenchmarkPython (`experiments/owasp-bp-pilot/README.md`, nửa phát triển, 235 ca) đã
chạy đúng các tệp luật Semgrep này cùng CodeQL. Bản thiết kế ngắn gửi chủ đề án đã bỏ sót thí điểm này:

| CWE | Ca lỗi / an toàn | Semgrep: đúng / sai / sót | CodeQL: đúng / sai / sót | Hợp hai công cụ |
|---|---|---|---|---|
| 22 | 33 / 52 | 1 / 0 / 32 | 24 / 31 / 9 | 24 / 31 / 9 |
| 79 | 16 / 29 | 0 / 12 / 16 | 0 / 6 / 16 | 0 / 12 / 16 |

- **CWE-22:** năm luật Semgrep chỉ bắt dạng `open(request...)` trực tiếp; hợp hai công cụ bằng đúng CodeQL. Thí
  điểm kết luận phần giảm cảnh báo sai nằm ở bằng chứng an toàn bổ sung cho CodeQL, tức bước rào chắn mà
  `path-traversal-v0.5` đang có và giai đoạn 1 chưa mang sang.
- **CWE-79:** cả hai công cụ không tìm ra ca lỗi nào. Bộ thử khai báo route bên trong `init(app)`, nên CodeQL không
  nhận ra giá trị trả về là phản hồi HTTP; 12 cảnh báo sai đều là `make_response((text, {header: bar}))`.
- Bandit chỉ được tính cho CWE-78 ở thí điểm đó.
- Đây là mã sinh tự động, nguyên nhân gắn với cách bộ thử được sinh; nó không cho biết kết quả trên mã thật, nhưng
  là số duy nhất đang có và nó không ủng hộ kỳ vọng rằng công cụ bắt mẫu thêm được ca ở hai ô này.
- Cả hai nửa của bộ thử đã được đo cho các nhánh đó: không quét lại.

## 6. Thiết kế giai đoạn 1

| Bước | CWE-22 Python (`path-traversal-v0.6`) | CWE-79 Python (`cross-site-scripting-py-v0.1`) |
|---|---|---|
| Lượt chạy | `codeql-path-traversal`, `semgrep-path-traversal`, `bandit-path-traversal` | `codeql-cross-site-scripting`, `semgrep-cross-site-scripting`, `bandit-cross-site-scripting` |
| Định vị | `path-call-site-v1`: lời gọi truy cập tệp | `html-call-site-v1`: lời gọi tạo phản hồi HTML hoặc đánh dấu chuỗi an toàn |
| Gộp | cảnh báo có vùng nằm trong cùng một lời gọi đã định vị (lời gọi trong cùng khi lồng nhau) thành một mục; cảnh báo khác: mỗi vị trí và công cụ một mục | như bên |
| Bậc, gạn | bậc U, không gạn (`K10_DETECTED_KEPT`) | như bên |
| Phạm vi rà | `review-scope-v1` (mã kiểm thử ra khỏi danh sách rà, vẫn lưu và đếm riêng) | như bên |

- **Danh sách lời gọi** của hai bộ định vị được chốt từ một lượt chạy thử trên mã tổng hợp tự viết
  (`artifacts/py-families/probe/CALLEES.md`): một callee chỉ được ghi khi có luật, kiểm tra hay truy vấn đã chọn báo
  bên trong lời gọi đó. Không dùng mã có nhãn hay tập đã đo.
- **Vì sao định vị lời gọi truy cập tệp chứ không phải lời gọi dựng đường dẫn:** CodeQL báo ở đối số đường dẫn, mà đối
  số đó thường là `os.path.join(...)`; Semgrep và Bandit báo ở chính lời gọi `open(...)`. Lấy lời gọi truy cập tệp làm
  điểm gộp thì ba công cụ gặp nhau.
- **Mã mới:** `workflows/scans/call_sites.py` (hai bộ định vị, dùng lại `SqlSite` và quy ước bỏ dòng không phải ASCII).
- **Khóa tùy chọn:** `profile.DETECTION_UNIT_MERGES` thêm hai kiểu gộp; `detection.keep_detected_v2` nhận tên loại đích
  và câu lý do của nhóm (mặc định là của SQL); `families.FAMILY_OF_PROFILE` thêm hai hồ sơ.
- **Bản ghép thử nghiệm `multi-cwe-v0.29`:** `multi-cwe-v0.26` với thành viên Python của CWE-22 là
  `path-traversal-v0.6` và thêm thành viên Python cho `cross-site-scripting`; mọi thành viên khác giữ manifest. Thời
  gian tối đa của mỗi lượt là 500 s để bản ghép nằm trong giới hạn mềm (ước 15 540 s; kiểm lại bằng
  `task.worst_case_seconds` khi có hồ sơ).
- **Nghiệm thu giai đoạn 1:** kiểm thử dùng mã tổng hợp; golden và toàn bộ pytest trước và sau; một lượt quét trên
  stack với mã tổng hợp của lượt chạy thử. Không quét bộ OWASP hay kho đã đo.

## 7. Giai đoạn 2 và việc đo (kế hoạch lúc thiết kế; kết quả ở mục 10 đến 13)

- **Quy tắc gạn riêng từng nhóm, mỗi quy tắc sau một cổng chốt trước:**
  - CWE-22: mang lại bước rào chắn đang có (truy vấn `st/cwe-22/none` và `st/cwe-22/all`) cho mục đã gộp, và chứng
    minh "đường dẫn là hằng" cho cảnh báo khớp mẫu, có nguồn xác nhận thứ hai.
  - CWE-79: chứng minh "nội dung HTML là hằng" cho cảnh báo khớp mẫu (`mark_safe("<b>…</b>")`), có nguồn xác nhận
    thứ hai.
- **Dữ liệu:** CWE-79 Python chưa có mã thật có nhãn; CWE-22 Python chưa có lượt chạy công cụ bắt mẫu nào trên mã
  thật. Bộ thử OWASP cho Python (đường dẫn 65 ca lỗi, 103 ca an toàn; XSS 31 và 58) là mã tổng hợp và cả hai nửa
  đã được đo với Semgrep và CodeQL (mục 5): không quét lại các nhánh đó; một nhánh mới trên nó (bộ chứng minh của
  giai đoạn 2) chỉ là dữ liệu phát triển và phải kiểm khóa của `experiments/owasp-bp-pilot` trước.
- **Kết luận hiệu quả cần tập mới cho cả hai ô**, giao thức chốt trước, và chủ đề án duyệt danh sách tải.
- **JS/TS:** luồng riêng, sau Python; cần bộ đọc lời gọi tệp và chỗ ghi DOM của riêng nó, và phải giữ G6.

## 8. Chia việc

- Codex (ChatGPT): khảo sát mã chỉ đọc; viết tệp mới kèm kiểm thử theo đặc tả; đọc phản biện.
- Phiên chính: tiêu chí và thiết kế, các chỗ chạm tệp đã ghim, hồ sơ, chạy công cụ quét, giao thức đo, chấm.

## 9. Kết quả giai đoạn 1 (2026-11-27)

**Đã có trong kho (chưa commit):**

- Tiêu chí chọn luật, băm lúc 07:08:12Z, trước khi chạy gì: `artifacts/py-families/SELECTION-RULES.md`.
- Hai gói luật Semgrep sao nguyên byte: `rules/semgrep/path-traversal-py-v0.1` (5 tệp),
  `rules/semgrep/cross-site-scripting-py-v0.1` (23 tệp).
- Bộ định vị `backend/app/workflows/scans/call_sites.py` và kiểm thử của nó (Codex viết theo đặc tả
  `artifacts/py-families/specs/call-sites-spec.md`; phiên chính soát lại và chạy kiểm tra).
- Ba chỗ sửa tùy chọn: `profile.DETECTION_UNIT_MERGES` (hai kiểu gộp mới), `detection.keep_detected_v2` và
  `scan_language_detection` (`SiteWording`, chọn bộ định vị theo kiểu gộp), `families.FAMILY_OF_PROFILE` (hai hồ sơ).
- Hồ sơ `path-traversal-v0.6` (manifest `a2716ab1…`), `cross-site-scripting-py-v0.1` (`23d0863d…`),
  `multi-cwe-v0.29` (`a671361e…`); không hồ sơ nào đăng ký vào `core/config.py`, form hay `Dockerfile.worker`.
- Kiểm thử: `test_call_sites.py`, `test_python_family_members.py`, `test_python_families_composite.py` dưới
  `backend/tests/workflows/scans/`.

**Kiểm tra đã chạy:**

| Phép kiểm | Kết quả |
|---|---|
| `cd backend && uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest --cov` | đạt: 1370 passed, 2 skipped, độ phủ 93,50 % (trước đợt này: 1253 passed; thêm 107 kiểm thử của bộ định vị, 8 của hai thành viên và 2 của bản ghép đi qua tác vụ quét, cơ sở dữ liệu và API với công cụ dựng kịch bản) |
| Kiểm thử khóa nghiên cứu (`experiments/tests`, 186 kiểm thử) và `check_figures.py` | OK; 43/43 |
| `task.worst_case_seconds(multi-cwe-v0.29)` | bằng của `multi-cwe-v0.26` cộng 1 800 s, không quá giới hạn mềm 15 720 s (khẳng định trong kiểm thử) |
| Lượt chạy thử để chốt callee, trên mã tổng hợp, image worker, không mạng | Semgrep nạp đủ 28 luật; 6 kiểm tra Bandit và 4 truy vấn CodeQL đều có báo; bảng ở `artifacts/py-families/probe/CALLEES.md` |
| Nghiệm thu `multi-cwe-v0.29`, lượt Python, trên 9 tệp tổng hợp (7 tệp cộng 2 bản sao trong `tests/`), image worker `security-triage-worker:latest`, không mạng, mã và hồ sơ của cây làm việc gắn chỉ đọc | hoàn tất trong 167 s, 22 bước đều `completed`; 167 cảnh báo, mỗi cảnh báo trong đúng một mục; 20/20 phép kiểm đạt (`artifacts/py-families/acceptance/check_summary.py`). Chạy ba lần: hai lần sau (166 s, 170 s) là sau mỗi chỗ sửa câu chữ trong tệp đặc tả được ghim, cho cùng cảnh báo và cùng mục; lần cuối chạy trên manifest cuối |

**Số của lượt nghiệm thu (mã tổng hợp, không phải số đo):**

| Nhóm | Cảnh báo | Mục | Mục nhiều công cụ | Mục ngoài lời gọi đã định vị | Đang rà | Ngoài phạm vi rà | Đã gạn |
|---|---:|---:|---:|---:|---:|---:|---:|
| CWE-22 Python | 53 | 46 | 7 | 4 | 39 | 7 | 0 |
| CWE-79 Python | 114 | 63 | 19 | 28 | 50 | 13 | 0 |

Các chỗ ba công cụ phải gặp nhau đều gặp: `open(os.path.join(...))` (CodeQL và Semgrep), `archive.extractall(...)`
(Bandit và CodeQL), `Markup(...)` kể cả khi nhập dưới tên khác (Bandit, CodeQL, Semgrep), `mark_safe(...)` (Bandit và
Semgrep), `jinja2.Environment(autoescape=False)` (ba công cụ).

**Chưa xác minh, phải nói rõ:**

- Chưa quét mã thật nào; các con số trên không nói gì về hiệu quả.
- Lượt nghiệm thu chạy mã của cây làm việc gắn vào image, không qua API, cơ sở dữ liệu và giao diện; đường qua tác
  vụ quét, cơ sở dữ liệu và API mới chỉ được kiểm bằng kiểm thử có công cụ dựng kịch bản. Image worker chưa được
  dựng lại với hai gói luật mới. Các phép kiểm của lượt nghiệm thu được viết sau khi lượt nghiệm thu đầu
  đã chạy xong và dòng tổng kết của nó đã được đọc; các vị trí mong đợi lấy từ bảng của lượt chạy thử. Lượt nghiệm
  thu được chạy lại trên manifest cuối sau khi sửa một câu trong đặc tả của hồ sơ.
- `semgrep scan --validate` chưa chạy cho hai gói luật (cần mạng).
- Codex không chạy được kiểm tra trong hộp cát của nó (không vào được bộ đệm của `uv`); mọi kiểm tra do phiên chính
  chạy.
- Lượt JS/TS của `multi-cwe-v0.29` phải giống hệt `multi-cwe-v0.26` theo cấu trúc (cùng manifest thành viên) nhưng
  chưa được chạy riêng để so.
- Chưa chạy `npm run check`, Playwright và bộ kiểm thử Docker với PostgreSQL trong đợt này (không đổi frontend,
  không đổi lược đồ).

## 10. Giai đoạn 2a: bước rào chắn của CWE-22 trên mục đã gộp (2026-11-27)

Tiêu chí nghiệm thu được viết và băm trước khi viết mã: `artifacts/py-families/stage2a/ACCEPTANCE.md` (08:58:22Z).
Giai đoạn này **không thêm bằng chứng mới**: nó mang quy tắc nhóm này vốn có sang mục đã gộp.

**Bố cục lượt chạy (chốt trước vì thời gian):** một lượt bằng chứng riêng cỡ `v0.5` không vừa giới hạn mềm, nên lượt
CodeQL của thành viên chạy gói riêng `rules/codeql/path-traversal-py-v0.3`: bản sao nguyên byte của truy vấn nền
`st/cwe-22/none`, truy vấn bằng chứng `st/cwe-22/all` và `TarSlip.ql` chuẩn. Lượt Semgrep và Bandit có giới hạn thời
gian riêng (240 s, 120 s) để lượt CodeQL giữ 1 200 s như ở `v0.5`.

**Quy tắc** (`backend/app/triage/path_barrier_units.py`, Codex viết theo đặc tả, phiên chính soát và chạy kiểm tra):
quyết định theo vị trí do hai hàm đã ghim của `v0.5` đưa ra, gọi nguyên; mục bị gạn chỉ khi lượt chạy hoàn tất, mọi vị
trí nền trong mục đều bị gạn và mục không chứa cảnh báo nào khác. Cảnh báo Semgrep, Bandit và `py/tarslip` chưa có
quy tắc bằng chứng, nên mục chứa chúng luôn được giữ.

**Khóa tùy chọn mới (mặc định giữ nguyên hành vi cũ):** `barrier_evidence` trong manifest schema 2; gói truy vấn riêng
cho cấu hình schema 2; `pass_timeout_seconds` cho lượt Semgrep và Bandit của thành viên (`profile.py`, `passes.py`,
`task.py`, `detection.py`, `families.py`).

**Hồ sơ:** `path-traversal-v0.7`, `multi-cwe-v0.30` (thử nghiệm, chưa đăng ký); trường hợp xấu nhất 15 600 s.

| Tiêu chí | Kết quả |
|---|---|
| A1, không vị trí nào bị gạn mà `v0.5` giữ | Phát lại kết quả đã lưu của hai truy vấn (251 lượt quét trước đây của các hồ sơ dùng gói `path-traversal-v0.2`, tệp xuất ngày 23/11; 3 114 vị trí nền, 1 193 vị trí sổ gạn), cho qua bước mới và qua hai hàm của `v0.5`: 0 ngoại lệ. Kiểm thử: đạt |
| A3, mục chỉ có CodeQL ở một vị trí bằng đúng `v0.5` | Phát lại: 0 lệch trên 3 114 vị trí (trạng thái, bậc, quyết định) |
| A4, phần mất so với `v0.5` được đếm | Phát lại: 0 (chỉ có cảnh báo CodeQL). Kiểm thử có ca "bị bác nhưng Semgrep cũng báo": mục được giữ và được đếm |
| A2, A5, A6 | Kiểm thử đạt (`test_path_barrier_units.py`, `test_path_barrier_member.py`) |
| A7, không đổi gì khác | Toàn bộ backend: 1415 passed, 2 skipped, độ phủ 93,57 %; golden không đổi |
| A8, thời gian | 15 600 s, không quá 15 720 s (khẳng định trong kiểm thử) |
| A9, bản sao truy vấn | Trong image worker, trên mã tổng hợp: gói biên dịch được; `st/cwe-22/none` báo đúng 32 vùng `py/path-injection` đã báo; bản sao `TarSlip.ql` báo đúng 2 kết quả |

**Nghiệm thu trong image worker** (lượt Python của `multi-cwe-v0.30`, 11 tệp tổng hợp gồm một tệp có rào chắn và bản
sao của nó trong `tests/`, không mạng): hoàn tất trong 178 s, 22 bước `completed`; 232 cảnh báo, mỗi cảnh báo trong
đúng một mục. CWE-22: 118 cảnh báo thành 60 mục; **2 mục bị gạn** (ca nhánh điều kiện hằng và bản sao của nó trong
`tests/`, tức mục đã gạn giữ bản ghi dù nằm ở mã kiểm thử), 45 đang rà, 13 ngoài phạm vi rà. CWE-79 giống hệt lượt của
`multi-cwe-v0.29`. Hai ca rào chắn khác tôi viết (kiểm `..`, phần tử hằng của danh sách) không được truy vấn bằng
chứng chấp nhận nên vẫn được giữ; đó là hành vi của truy vấn, không phải của bước mới.

Lượt này được chạy lại một lần trên manifest cuối, sau khi sửa một câu trong đặc tả được ghim của hồ sơ: cùng 232
cảnh báo và cùng các mục.

**Phản biện độc lập của Codex (27/11, chỉ đọc; đề bài `artifacts/py-families/specs/review-stage2a-spec.md`):** bảy
phát hiện, sáu cái được sửa trước khi quét mã thật nào:

| Phát hiện | Xử lý |
|---|---|
| Bộ nạp không buộc truy vấn bằng chứng phải nằm trong `codeql_queries`: bỏ nó ra thì "im lặng" sẽ gạn mọi thứ | Sửa: bộ nạp đọc `@id` của từng truy vấn sẽ chạy và đòi cả hai quy tắc |
| Tệp Python không phân tích được: lời gọi không được định vị, cảnh báo của công cụ khác có thể nằm ở mục khác, mà mục vẫn bị gạn | Sửa: mục ở tệp như vậy luôn được giữ (`calls_of_the_file_were_not_located`) |
| Thư viện `.qll` mà truy vấn nhập không bắt buộc phải ghim | Sửa: mọi `.qll` của gói phải có trong manifest |
| `codeql_query_pack: null` qua được bộ nạp rồi lỗi lúc quét | Sửa: bộ nạp từ chối |
| `from builtins import open as f` không được nhận là lời gọi mở tệp | Sửa trong bộ định vị |
| `locator_version` lưu tên bộ định vị SQL cho hai kiểu gộp mới | Sửa |
| Kết quả bằng chứng thiếu cột có thể thành mục riêng | Không xảy ra: phép so đã ghim báo lỗi và lượt của thành viên hỏng, không gạn gì; thêm kiểm thử khẳng định điều đó |

Sau khi sửa: backend 1423 passed, 2 skipped, độ phủ 93,58 %; manifest của các hồ sơ không đổi.

**Chưa xác minh:** chưa quét mã thật; lượt nghiệm thu không qua API và giao diện (đường đó chỉ có kiểm thử với công cụ
dựng kịch bản); image worker chưa dựng lại với gói mới; phát lại là dữ liệu phát triển, không đo gì mới.

## 11. Vòng dữ liệu mới cho hai nhóm (2026-11-27)

Quy tắc chọn được viết và băm trước khi liệt kê: `artifacts/py-families/data/SELECTION.md` (09:01:06Z). Nguồn: GitHub
Advisory Database, advisory đã duyệt của hệ pip, CWE-22 (564 advisory) và CWE-79 (520). Tập phát triển và tập giữ lại
chia theo băm tên kho, cố định trước khi liệt kê; tập giữ lại chưa được mở.

| | CWE-22 | CWE-79 |
|---|---:|---:|
| Advisory liệt kê | 564 | 520 |
| Rút lại, nhắc tên công cụ, không có commit vá trong tham chiếu | 27, 5, 183 | 1, 1, 210 |
| Kho đã dùng (theo quy tắc gốc) | 341 advisory | 167 advisory |
| Kho còn lại theo quy tắc gốc (phát triển / giữ lại) | 6 (6 / 0) | 88 (47 / 41) |
| Kho còn lại với sai khác D1 (phát triển / giữ lại) | 131 (69 / 62) | 109 (56 / 53) |

- **Sai khác D1** (`DEVIATIONS.md`): theo quy tắc gốc CWE-22 chỉ còn 6 kho, không còn kho nào cho tập giữ lại. Một báo
  cáo khảo sát ngày 23/11 liệt kê 190 kho "có trong danh sách ứng viên CWE-22, chưa từng quét", và kịch bản coi mọi
  kho có tên trong báo cáo là đã dùng. D1 cho các kho chỉ được liệt kê đó quay lại. Quy tắc bị đổi sau khi thấy tác
  dụng của nó; chưa công cụ nào chạy và chưa gì được tải. Cả hai danh sách được giữ, mỗi ứng viên ghi nó có qua quy
  tắc gốc hay không; chủ đề án chọn danh sách nào được tải.
- **Sai khác D2:** danh sách tập giữ lại sẽ gửi duyệt riêng khi giao thức đo được chốt.
- **Sai khác D3:** trước khi gửi danh sách, tên từng kho được tìm trong toàn bộ tệp đã lưu của đề án; hai kho từng bị
  đọc bản vá ở một đợt CWE-78 (`tabatkins/bikeshed`, `xrootd/xrootd`) bị loại, ứng viên kế tiếp thế chỗ. Phép tìm này
  từ nay áp cho mọi ứng viên, kể cả tập giữ lại.
- **Đã duyệt và đã tải (27/11):** chủ đề án duyệt danh sách có D1 (`APPROVAL.txt`). Mỗi nhóm dựng được 12 ca từ 18
  ứng viên. CWE-22: 2 ca bản vá không đổi mã Python (X1), 1 ca bản vá quá lớn (X2), 2 kho vượt 50 MB, 1 commit vá có
  nhiều commit cha. CWE-79: 1 X1, 1 X2, 2 commit vá nhiều cha, 1 bản vá không tải được; 1 ca chỉ sửa template. Mọi
  tệp nén đều được bộ giải nén của ứng dụng chấp nhận. Trong 12 ca CWE-22 chỉ 2 ca qua quy tắc gốc; ở CWE-79 là 9.
- **Nhãn vị trí lỗi:** quy tắc chốt và băm trước khi tải gì (`LABELING.md`, 09:57:54Z); mỗi ca hai lượt đọc độc lập,
  một của trợ lý phiên mới, một của Codex; bất đồng do phiên chính phân xử và ghi lại. Chưa công cụ nào chạy trên các
  ca này trước khi đọc xong.
- **Kết quả gán nhãn (27/11):** hai lượt đọc trùng nhau ở cả 24 ca về quyết định, kể cả lớp loại trừ, và mọi ca
  được nhận đều có ít nhất một vị trí chung trong 3 dòng; không ca nào phải phân xử.

  | | CWE-22 | CWE-79 |
  |---|---:|---:|
  | Ca dựng được | 12 | 12 |
  | Ca được nhận | 9 | 10 (1 ca chỉ có vị trí trong template) |
  | Ca bị loại theo nhãn | 3 (2 không phải path traversal, 1 giá trị chỉ từ người vận hành) | 2 (lỗi nằm ở mã JavaScript) |
  | Vị trí đích (sink, hàm chung) | 38, trong đó 31 do cả hai lượt đọc nêu | 56, trong đó 49 do cả hai nêu |

  Giới hạn phải nói: mọi nhãn do trợ lý AI gán, chưa có người rà. Tệp của Codex được ghi trước (10:11–10:12Z), tệp
  của trợ lý sau (10:15–10:18Z); trợ lý được dặn không mở thư mục của lượt đọc kia nhưng điều đó không kiểm được
  bằng kỹ thuật. Mức trùng hoàn toàn vì vậy không phải bằng chứng độc lập mạnh. Băm của mọi tệp nhãn ghi ở
  `LABELS.sha256` (10:19:28Z), trước khi lượt quét nào của các ca này ghi ra kết quả.
- **Lượt quét tập phát triển:** `multi-cwe-v0.30`, lượt Python, trong image worker không mạng, bắt đầu sau khi mọi
  tệp nhãn đã ghi (`run_dev_scans.py`, Codex viết, đã thử trên một tệp nén tổng hợp). Kết quả là dữ liệu phát
  triển, dùng để viết cổng cho chứng minh hằng, không phải số đo hiệu quả.
- **Kết quả quét tập phát triển (27/11, đọc mô tả, không phải số đo):** 24 lượt đều xong, 4 lượt dở (3 vì
  Bandit và bộ định vị không đọc được một số tệp Python 2 cũ, 1 vì một lượt Semgrep dở). Bảng do `analyze_dev.py` (Codex viết)
  tính và được đếm lại độc lập bằng `check_analysis.py`; hai cách đếm trùng nhau.

  | Ca có nhãn tìm được | CodeQL | Semgrep | Bandit | Hợp ba công cụ | Danh sách rà | Không gì tìm được |
  |---|---:|---:|---:|---:|---:|---:|
  | CWE-22 (9 ca) | 2 | 0 | 1 (cũng do CodeQL tìm) | 2 | 2 | 7 |
  | CWE-79 (10 ca) | 1 | 1 (ca CodeQL bỏ sót) | 0 | 2 | 2 | 8 |

  - **CWE-22:** công cụ bắt mẫu không thêm ca nào; bước rào chắn **không gạn mục nào** (truy vấn bằng chứng vẫn báo cả
    12 cảnh báo nền). Năm luật Semgrep không báo gì trên 12 snapshot. Cùng chiều với thí điểm tháng 10.
  - **CWE-79:** Semgrep tìm một ca CodeQL bỏ sót, nên hợp hai công cụ tìm 2 ca so với 1 của từng công cụ. Danh sách rà
    có 36 mục của nhóm trên các ca có nhãn (18 mục cho mỗi ca tìm được); 23 trong 30 luật và kiểm tra không báo gì.
  - **Không mục nào chạm vị trí lỗi bị gạn hay bị đưa ra khỏi phạm vi rà** ở cả hai nhóm.
  - Đây là 9 và 10 ca phát triển, nhãn do AI gán; chúng chỉ cho biết cổng nào đáng viết, không kết luận được gì.
- **Sau khi có tập phát triển:** nhãn vị trí lỗi (hai lượt đọc độc lập, chốt trước khi đọc), rồi cổng cho chứng minh
  hằng của từng nhóm, mỗi cổng chốt trước khi viết mô-đun chứng minh.

## 12. Nhãn mục và cổng chứng minh hằng trên tập phát triển (2026-11-27)

**Nhãn mục.** Quy tắc chốt và băm trước khi ai đọc mục nào (`artifacts/py-families/data/UNIT-LABELING.md`, 11:09:57Z).
Mọi mục của hai nhóm trên 24 snapshot (89 mục: 25 CWE-22, 64 CWE-79), gói đọc không ghi công cụ, luật, bậc hay quyết
định. Hai lượt đọc độc lập: Claude Sonnet và Codex; trùng 22/25 (kappa 0,67) và 58/64 (kappa 0,81); 9 mục lệch do
phiên chính phân xử từ mã, có ghi lý do (`labels/units/adjudication.json`).

| | CWE-22 | CWE-79 |
|---|---:|---:|
| Mục | 25 | 64 |
| Lỗi thật / an toàn / chưa xác định | 19 / 5 / 1 | 13 / 45 / 6 |
| Lý do an toàn chính | danh sách cho phép (2), không phải thao tác tệp (2), tệp tải từ địa chỉ cố định (1) | không phải đầu ra HTML (22), đã thoát ký tự (10), giá trị người vận hành chọn (7) |
| Mục an toàn có nguồn là hằng | 1 (`extractall` một tệp tải từ địa chỉ cố định) | 10: 5 lời gọi `Environment(...)`, 5 ngoài lời gọi đã định vị |

**Cổng** (`GATES.md`, chốt 11:14:52Z trước khi có nhãn mục nào; bộ chứng minh `backend/app/triage/value_proof.py` do
Codex viết từ tệp đó, chạy một lần bằng `gate_eval.py`): chứng minh "đường dẫn là hằng" (P22) và "nội dung HTML là
hằng" (P79), chỉ cho mục mà mọi cảnh báo là luật khớp mẫu.

| Tiêu chí | CWE-22 | CWE-79 |
|---|---|---|
| Mục trong tầm của bộ chứng minh | 0 / 25 (cả 25 mục có cảnh báo CodeQL; 5 trong số đó còn nằm ngoài lời gọi đã định vị, ở hai snapshot có tệp Python 2 không phân tích được) | 14 / 64 (8 có cảnh báo CodeQL, 42 ngoài lời gọi đã định vị: 17 ở snapshot xss-05, nơi 52 tệp Python 2 không phân tích được, 25 ở chỗ không có lời gọi được định vị như câu `return`) |
| K1, không chứng minh nhầm | đạt (0) | đạt (0) |
| K2, chứng minh ≥ 40 % mục an toàn trong tầm và ≥ 3 mục | không áp dụng | không đạt: 0 / 11 |
| **Kết luận nguyên văn** | **too little data** | **stop** |

- **Vì sao bằng không ở CWE-79:** mục an toàn trong tầm là lời gọi `jinja2.Environment(...)` có `autoescape` bật hay
  dùng cho đầu ra không phải HTML (bộ chứng minh không bao giờ chứng minh `Environment`, theo thiết kế đã chốt) và
  `make_response(...)` có đối số là lời gọi hay biến gán nhiều lần. Có 10 mục an toàn mà nguồn là hằng, nhưng 5 nằm ở
  lời gọi `Environment` (thiết kế đã chốt không chứng minh lời gọi này) và 5 nằm ngoài lời gọi đã định vị; phần lớn
  mục an toàn còn lại an toàn vì đã thoát ký tự hoặc vì không phải HTML.
- **Lúc viết `GATES.md`,** phiên chính đã thấy số cảnh báo theo từng luật trên tập phát triển (bảng của
  `analyze_dev.py`, chạy trước đó vài phút), nhưng chưa thấy nhãn mục nào và chưa đọc mục nào.
- **Độ tập trung:** 31 trong 64 mục CWE-79 đến từ hai snapshot (xss-05: 17, pt-10: 14); 11 trong 25 mục CWE-22 đến
  từ pt-09. Các con số theo từng công cụ dưới đây vì vậy phụ thuộc mạnh vào vài kho.
- **Hai yêu cầu, đọc mô tả trên dữ liệu phát triển:** ở CWE-79 danh sách rà có 42 mục an toàn, so với 12 của CodeQL,
  33 của Semgrep và 5 của Bandit chạy riêng: yêu cầu giảm cảnh báo sai không đạt; yêu cầu phát hiện thì hợp hai công cụ
  tìm 2 ca so với 1 của từng công cụ. Ở CWE-22 danh sách rà bằng CodeQL (5 mục an toàn, 2 ca); công cụ bắt mẫu không
  thêm gì và bước rào chắn không gạn mục nào.
- Đây là dữ liệu phát triển với nhãn do AI gán; kết luận của cổng không phải số đo. Không có gì được tích hợp; bộ chứng
  minh chưa được nối vào hồ sơ nào.

**Kiểm lại sau khi đọc** (`recheck_dev.py`, Codex viết, chạy một lần; `RECHECK-DEV.md`):

- **Đường dẫn của nhãn:** cả 93 vị trí đích đều có tệp và dòng trong mã trước vá.
- **Công cụ có đọc tệp chứa lỗi không:** ở mọi ca, CodeQL ghi tệp chứa vị trí lỗi trong danh sách tệp đã trích xuất
  (`py/baseline/expected-extracted-files`), Bandit không báo lỗi đọc nào cho các tệp đó. Ca "không gì tìm được" vì vậy
  là bỏ sót, không phải chưa đo. Ở ba ca có tệp Python 2, tệp chứa vị trí lỗi không nằm trong số tệp Bandit bỏ qua.
- **Lệch dòng:** nếu tính cả cảnh báo cách vị trí lỗi không quá 3 dòng, không ca nào được thêm.
- **Nhãn mù ở vị trí lỗi:** cả 11 mục chạm vị trí lỗi (2 CWE-22, 9 CWE-79) được hai lượt đọc mù gán `vulnerable`.
- **Bỏ hai snapshot lớn nhất:** CWE-79 danh sách rà còn 23 mục an toàn, so với 11 của CodeQL, 14 của Semgrep và 4 của
  Bandit chạy riêng: vẫn nhiều hơn từng công cụ. CWE-22 danh sách rà vẫn bằng CodeQL.
- **Chất lượng đọc:** các lượt Sonnet đọc 25–32 gói trong 1–2,5 phút; ở một lượt, 28/32 gói chỉ mở một tệp. Nhãn do AI
  gán, chưa có người rà.

## 13. Đo trên tập giữ lại (2026-11-27)

Chủ đề án: "Đo lại và chỉ dùng Codex". Giao thức `artifacts/py-families/heldout/PROTOCOL.md` chốt cùng mã, hồ sơ và
luật trong `FREEZE-1.sha256` (11:39:55Z) trước khi lấy ứng viên nào; nhãn vị trí chốt trong `FREEZE-2.sha256`
(13:20:38Z) trước lượt quét đầu tiên. 12 kho CWE-22 và 11 kho CWE-79 theo danh sách chủ đề án duyệt; 23 lượt quét
`multi-cwe-v0.30` (lượt Python), mỗi snapshot một lần, trong image worker không mạng: 20 hoàn tất, 3 dở, 0 lỗi. Nhãn vị
trí và nhãn mục do hai luồng Codex độc lập đọc (cùng mô hình, nên đồng thuận là bằng chứng yếu hơn hai mô hình khác
nhau); chỗ lệch do phiên chính phân xử từ mã. Bộ chấm `score.py` chạy một lần (`SCORE.md`, `score-result.json`).

**Phán quyết nguyên văn: CWE-22 "đạt một phần"; CWE-79 "không đạt".**

| Danh sách | CWE-22: ca tìm thấy (11) | CWE-22: mục an toàn / tổng mục | CWE-79: ca tìm thấy (8) | CWE-79: mục an toàn / tổng mục (chưa nhãn) |
|---|---:|---:|---:|---:|
| Danh sách rà | 4 | 5 / 77 | 2 | 44 / 78 (11) |
| CodeQL | 4 | 2 / 73 | 0 | 1 / 1 |
| Semgrep | 0 | 0 / 0 | 2 | 43 / 77 (11) |
| Bandit | 1 | 3 / 10 | 2 | 27 / 49 (6) |

- **Yêu cầu giảm cảnh báo sai (mục tiêu chính) không đạt ở cả hai nhóm, với mọi công cụ.** Bước rào chắn không gạn mục
  nào trong 81 mục CWE-22 (58 không có chứng minh, 12 vì lượt quét dở, 10 chỉ có cảnh báo Bandit, 1 không bị bác hết);
  CWE-79 không có bước gạn. Danh sách công cụ cũng bỏ mục trong mã kiểm thử, nên danh sách rà là hợp các danh sách công
  cụ và không thể có ít mục an toàn hơn công cụ nào.
- **Yêu cầu phát hiện:** CWE-22 danh sách rà bằng CodeQL (4 ca), hơn Semgrep (không có mục nào) và Bandit (1 ca); chữ
  "đạt một phần" vì vậy đến từ CodeQL hơn hai công cụ bắt mẫu, không phải từ việc gộp thêm ca. CWE-79 danh sách rà bằng
  Semgrep và Bandit (2 ca), hơn CodeQL (0). Không công cụ nào tìm 7/11 ca CWE-22 và 6/8 ca CWE-79.
- **Đồng thuận nhãn mục:** kappa 0,25 ở CWE-22 (39/81 trùng) và 0,85 ở CWE-79 (112/120). Trong 42 mục CWE-22 lệch, 25
  là lời gọi kiểm tra sự tồn tại hay loại tệp (`exists`, `isfile`, `isdir`, `stat`) mà lượt đọc A coi là không phải thao
  tác tệp, 17 là mục OpenViking mà lượt A không lần tới tham số `ProjectName` của request. Phân xử theo tiền lệ của tập
  phát triển (cả hai lượt đọc gán `vulnerable` cho 4 mục kiểm tra tồn tại), có ghi là một cách đọc (sai khác H5). Cả 42
  phân xử CWE-22 đều theo lượt B, nên nhãn cuối của CWE-22 trùng nhãn của một lượt đọc; ở CWE-79, 7/8 theo lượt B,
  h-xss-120 khác cả hai, không mục nào theo lượt A. Cách đọc này không đổi phán quyết: 25 mục đó đều chỉ có cảnh báo
  CodeQL và nằm trong danh sách rà; nếu theo lượt A ở cả 25 mục, danh sách rà có 30 mục an toàn so với 27 của CodeQL,
  yêu cầu giảm cảnh báo sai vẫn không đạt; yêu cầu phát hiện không dùng nhãn.
- **Cách đọc sau khi thấy dữ liệu:** phạm vi rà đưa 18 mục CWE-79 trong mã kiểm thử ra khỏi danh sách rà, cả 18 được
  gán `safe`; nhưng danh sách công cụ cũng bỏ các mục đó, nên việc này không làm yêu cầu giảm cảnh báo sai đạt.
- **Độ tập trung:** 61/81 mục CWE-22 đến từ OpenViking (44) và ganga (17); bỏ hai snapshot này còn 9 ca, cùng phán
  quyết. 89 mục CWE-79 đến từ django-rest-framework (53) và indico (36); bỏ hai snapshot còn 6 ca, vẫn "không đạt" (cách
  đọc sau khi thấy dữ liệu, không thay phán quyết chính).
- **Giới hạn:** CWE-79 có 33 mục ngoài mẫu 120 không được gán nhãn (11 trong danh sách rà), không ngoại suy. Nhãn do AI
  gán, chưa có người rà. Sai khác ghi ở `heldout/DEVIATIONS.md`: H1 (bộ chấm bản đầu bỏ lượt quét dở, sửa trước khi có dữ
  liệu), H2 (một ứng viên bỏ qua), H3 (hạn mức Codex làm dừng lượt đọc nhãn mục; chạy lại sau khi mở hạn mức), H4 (một
  luồng Codex ghi dấu BOM; chỉ bỏ ba byte đó), H5 (cách phân xử và những gì phiên phân xử đã thấy).
- **Hệ quả:** luồng Python cho CWE-22 và CWE-79 như đã xây không đạt yêu cầu chính trên mã chưa thấy; bước rào chắn của
  giai đoạn 2a không gạn mục nào. Không có gì được tích hợp; hai hồ sơ vẫn chưa đăng ký. Hai tập giữ lại thành dữ liệu
  phát triển và không bao giờ được quét lại.

## 14. Vì sao chưa có quy tắc gạn cho CWE-79 Python (khảo sát trên dữ liệu phát triển gộp, 2026-11-28)

Sau phép đo ở mục 13, hai tập (phát triển và giữ lại) là dữ liệu phát triển. Bảng gộp mọi mục có nhãn
(`artifacts/py-families/stage2b/pool_units.py`, `pooled-units.json`) cho CWE-79: 184 mục, 163 trong danh sách rà
(110 `safe`, 20 `vulnerable`, 33 `undetermined`). Codex khảo sát chỉ đọc từng mục theo hình dạng mã
(`stage2b/SURVEY-XSS.md`); phiên chính kiểm lại các dạng nó đề xuất.

- **Chứng minh tĩnh trong một tệp gạn được rất ít.** Codex tìm 12 mục khớp dạng "đã thoát ký tự, hằng hoặc bật tự
  thoát", 0 mục `vulnerable` hay `undetermined`, 11 mục rời được danh sách rà. Phiên chính loại thêm những dạng không
  chắc chắn đúng: thoát ký tự không chặn URL `javascript:` trong `href` (h-xss-050 chỉ an toàn nhờ một phép kiểm lược đồ
  ở dòng 224–226, phiên chính đã mở để kiểm); `select_autoescape([...])` không tự thoát tệp mẫu có đuôi khác (`.jinja`), đúng lỗi của ca maloja;
  mục ngoài lời gọi đã định vị nằm ngoài tầm như cổng trước. Còn lại khoảng 6 trên 110 mục an toàn (`autoescape=True`,
  kiểu nội dung `text/plain` đặt ngay sau `make_response`, `escape()` trong văn bản hay sau tiền tố `mailto:`).
- **Phần lớn mục an toàn an toàn nhờ thông tin ở tệp khác:** template hiển thị với tự thoát, hàm làm sạch của dự án ở
  module khác, chuỗi dịch, trình sinh mã ghi ra tệp. Một chứng minh trong một tệp không với tới được.
- **Bỏ luật theo độ chính xác trên dữ liệu này thì khớp quá mức.** Đưa tám luật chưa từng trúng mục lỗi thật nào
  (`explicit-unescape-with-markup`, B704, `py/jinja2/autoescape-false`, B701, `unescaped-template-extension`,
  `make-response-with-unknown-content`, `html-magic-method`, `directly-returned-format-string`) sang danh sách tham khảo
  sẽ giảm mục an toàn trong danh sách rà (bảng chính gộp) từ 68 xuống 39 mà không mất mục lỗi nào. Nhưng trong 39
  mục bị đưa ra (29 an toàn, 10 chưa xác định), 31 là của indico, và 24 trên 25 mục `Markup` là của indico (cùng
  phạm vi bảng chính). Semgrep cũng gán cùng nhãn "audit, LOW" cho
  `avoid-mark-safe`, luật đã tìm 2 ca thật của tập giữ lại. Khác biệt độ chính xác ở đây là đặc điểm của một kho, không
  phải của luật.
- **Ca tìm được đến từ đâu:** 4 ca CWE-79 tìm được trên hai tập đến từ `py/reflective-xss` (CodeQL), `raw-html-format`
  (Semgrep chế độ taint) và các luật `mark_safe` (Semgrep `avoid-mark-safe`, Bandit B703/B308).
- **Không xây gì.** Một quy tắc gạn đúng cho CWE-79 Python cần bằng chứng xuyên tệp (template, hàm làm sạch), còn
  lấy "CodeQL không thấy luồng" làm bằng chứng thì không đúng với XSS lưu trữ (giá trị từ cơ sở dữ liệu hay API không
  phải nguồn của CodeQL), như ca manila-ui.
