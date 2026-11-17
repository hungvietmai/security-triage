# Giao thức đo: CWE-918 của `multi-cwe-v0.6` trên tập advisory GHSA (pip và npm)

Ghi và băm trước lượt chạy CodeQL đầu tiên trên bất kỳ snapshot nào của tập này. Băm của tệp này và
của các tệp nó dựa vào nằm ở `PROTOCOL-GHSA-SSRF.sha256`. Mốc kỹ thuật: mục 26 của
`docs/plans/multi-cwe.md`.

## 1. Câu hỏi

Với thành viên CWE-918 (`ssrf-v0.1`) của `multi-cwe-v0.6`, tách riêng Python và JavaScript/TypeScript:

1. Trên commit trước bản vá, hệ thống phát hiện được bao nhiêu ca, bỏ sót bao nhiêu?
2. Trên commit bản vá, còn báo ở bao nhiêu vị trí tương ứng với vị trí lỗi?
3. Người dùng phải rà bao nhiêu mục CWE-918 trên mỗi commit?

Đây là phép đo mô tả, không có tiêu chí đạt hay không đạt. Không có giả thuyết nào về số đo.

## 2. Nguồn và kiểm kê

**Nguồn:** GitHub Advisory Database, `GET /advisories?ecosystem=ECO&cwes=918&type=reviewed&per_page=100`, đủ
mọi trang, cho `pip` và `npm`, lấy lúc **2026-11-17T11:25:54Z** (`advisories/fetched-at.txt`, trang và
header ở `advisories/`). Nhận được 271 advisory pip và 311 advisory npm: 580 advisory khác nhau, 2 có
mặt ở cả hai hệ (GHSA-hhfx-wfvq-7g9c, GHSA-v34v-rq6j-cj6p).

**Chọn ứng viên** (`inventory.py`, chỉ đọc metadata). Theo thứ tự, loại advisory:

1. đã rút;
2. có CWE khác thuộc một loại điểm yếu có đích riêng (path traversal, chèn mã hay lệnh, XSS, SQL
   injection, giải tuần tự, XXE, tải tệp, chèn khuôn mẫu: danh sách `EXCLUDED_CWES`);
3. không tham chiếu commit GitHub nào bằng mã đầy đủ 40 ký tự, hoặc tham chiếu nhiều hơn một commit;
4. nhắc GitHub Security Lab hay CodeQL (`securitylab.github.com`, `GHSL-`, "codeql", "security
   lab"): một lỗ hổng tìm bằng CodeQL không độc lập với CodeQL;
5. CVE thuộc OSSF CVE Benchmark, kho thuộc OSSF CVE Benchmark, hoặc kho hay gói có trong dữ liệu
   của dự án: mọi tệp JSON trong `experiments/` và `artifacts/` (gồm cặp nghiên cứu đóng băng, kho
   ứng viên của các đợt CWE-78, 60 ca GHSA của mục 25, 3 ca OSSF CWE-918 của mục 26.8), trừ các tệp
   chỉ liệt kê advisory hay ứng viên chưa quét (`NOT_DATASETS`).

**Trùng:** cùng một commit sửa được nhiều advisory tham chiếu thì chỉ giữ advisory đầu tiên theo thứ
tự cố định (9 advisory bị gộp như vậy). Nhiều advisory của một kho được xử lý khi dựng ca (mục 3).

| | pip | npm |
|---|---|---|
| Advisory | 271 | 311 |
| Đã rút | 10 | 10 |
| CWE khác có đích riêng | 14 | 9 |
| Không có commit đầy đủ | 99 | 114 |
| Nhiều hơn một commit | 19 | 40 |
| Nhắc GitHub Security Lab hay CodeQL | 4 | 0 |
| CVE hay kho thuộc OSSF | 0 | 6 |
| Kho hay gói trong dữ liệu của dự án | 73 | 20 |
| Cùng commit sửa với advisory trước | 3 | 6 |
| **Ứng viên** | **49 (39 kho)** | **106 (60 kho)** |

Phần lớn số loại vì trùng dữ liệu dự án ở pip là kho của các đợt nghiên cứu CWE-78 trên Python
(`experiments/wave-c/inventory.json` 38, `experiments/wave-b/results/versions.json` 9, kho của mục 25 và
các đánh giá khác). Ứng viên có thứ tự cố định `sha256("cwe918-ghsa-v1:" + GHSA ID)`.

## 3. Dựng ca

`build_cases.py 40`, theo thứ tự cố định, riêng từng ngôn ngữ (pip: Python; npm: JavaScript/TypeScript;
advisory có ở cả hai hệ lấy ngôn ngữ của tệp mà bản vá đổi). **Mỗi kho một ca cho mỗi ngôn ngữ**: các
advisory khác của cùng kho không được dùng, nên mỗi ca là một quan sát độc lập theo kho. Một ca được
giữ khi:

- commit sửa có đúng một commit cha (commit trước bản vá);
- bản vá đổi ít nhất một tệp đủ điều kiện của ngôn ngữ đó (Python `.py`; JS/TS `.js .jsx .mjs .cjs .ts
  .tsx`; không phải tệp kiểm thử hay bản dựng). Bản vá chỉ thêm dòng vẫn được tính, vì bản vá SSRF
  thường chỉ thêm phép kiểm;
- các tệp đó đổi tổng cộng không quá 400 dòng, để gán nhãn được từ bản vá;
- `git archive` toàn bộ kho ở mỗi commit (**phạm vi phân tích: cả kho**) qua giới hạn và phép kiểm
  của `unpack` trong ứng dụng: không quá 50 MB, 20 000 mục, 200 MB khi giải nén;
- trần **40 ca mỗi ngôn ngữ**, đặt trước khi đọc bản vá nào.

Lấy mã bằng `git fetch --depth 2` commit sửa; không checkout, không hook, không đổi ký tự xuống dòng.

| | Python | JavaScript/TypeScript |
|---|---|---|
| Ứng viên đã xét (kho) | 48 (38) + 1 có ở cả hai hệ | 105 (59) + 1 có ở cả hai hệ |
| Giữ | **24 ca, 24 kho** | **40 ca, 40 kho** |
| Kho đã có ca | 8 | 33 |
| Không có đúng một cha | 5 | 6 |
| Đổi quá 400 dòng | 5 | 5 |
| **Vượt giới hạn của ứng dụng (bị chặn)** | **3** (crewAI, label-studio, pydantic-ai) | **8 advisory, 6 kho** (Rocket.Chat, backstage, angular, nocobase, next.js, budibase) |
| Không tải được | 1 (kho không còn) | 1 (commit không còn trên GitHub) |
| Không có tệp đủ điều kiện | 2 | 1 |
| Không xét vì đã đủ 40 ca | 0 | 11 advisory (5 kho chưa có ca) |
| Có ở cả hai hệ, ngôn ngữ không xác định duy nhất | 1 (microsoft/mcp, cho cả hai) | |

- **Hai lần dựng:** lần đầu bị một lỗi của bộ dựng (một lượt chạy trước bị ngắt để lại hai kho
  thiếu remote: dtale, vrite). Sửa bộ dựng rồi dựng lại theo cùng quy tắc: dtale được giữ (Python 24
  ca), vrite bị loại vì đổi 10 757 dòng. Tập JS không đổi. Lần đầu được giữ ở
  `cases-first-build.json`, `build-log-first-build.json`.
- **Snapshot:** 128 tệp nén (`archives/`, gốc `src/`); cả 128 qua `unpack` của ứng dụng trong image
  worker, đúng băm (`preflight-out/preflight.json`).
- **Ngôn ngữ trong snapshot**, như ứng dụng quyết định (có tệp mang đuôi của ngôn ngữ đó): 17/24 ca
  Python có cả JS/TS; 4/40 ca JS/TS có cả Python.

## 4. Nhãn

Theo `LABELING.md` (trong danh sách băm), gán **trước khi chạy CodeQL trên snapshot nào của tập**, chỉ
từ advisory, bản vá và mã của hai commit (`packets/`).

- **Vị trí có nhãn:** lời gọi thư viện gửi yêu cầu (hay mở kết nối) tới đích mà advisory nói kẻ tấn
  công điều khiển, trên commit trước bản vá, cả khoảng dòng của biểu thức lời gọi. Nhãn `Có lỗi`, mức
  chắc chắn `cao` hay `trung bình`.
- **Nhãn sau bản vá** của cùng vị trí: `An toàn` khi bản vá rõ ràng chặn đích bị điều khiển tại lời
  gọi đó (kể cả tắt tính năng theo mặc định), `Chưa xác định` khi chỉ chặn một phần hay chặn ở chỗ
  khác.
- **Cả ca `chưa xác định`** khi commit không khớp advisory, advisory không phải SSRF phía máy chủ hay
  không đủ căn cứ.
- **Loại điểm yếu:** `request_sink`, `non_http_connection`, `validator` (thư viện kiểm tra, không có
  yêu cầu trong kho), `other` (gián tiếp). **Chỉ ca `request_sink` có nhãn vào mẫu số phát hiện**; các
  loại khác được báo riêng.

**Người gán:**

- **Người gán thứ nhất:** bốn tác nhân phụ (trợ lý AI), mỗi tác nhân một lô (`labels/batch-0..3.json`,
  lô cân theo kích thước gói); ca dtale thêm ở lần dựng hai do trợ lý chính gán (`batch-4.json`). Không
  ai được chạy công cụ phân tích hay dùng mạng.
- **Người gán thứ hai, độc lập:** trợ lý chính gán lại một mẫu cố định 12 ca (6 mỗi ngôn ngữ, thứ tự
  `sha256("cwe918-ghsa-review-v1:" + ca)`, `labels/review-sample.txt`) trước khi đọc nhãn của người
  gán thứ nhất (`labels/review-main.json`).
- **Kiểm cơ học mọi nhãn** (`merge_labels.py`): đủ trường, giá trị hợp lệ, tệp có trên commit trước bản
  vá, khoảng dòng nằm trong tệp. Trợ lý chính đọc mã ở mọi khoảng dòng có nhãn (`--spans`).
- **Bất đồng** trên mẫu, và nhãn có khoảng dòng không phải lời gọi gửi yêu cầu: trợ lý chính đọc lại
  gói và mã, ghi quyết định cùng lý do ở `labels/adjudication.json`. Nhãn cuối là `labels.json`;
  đồng thuận và quyết định ở `label-review.json`. Thống kê ở mục 9.

## 5. Detector

Không đổi trong suốt đợt đo.

- **Image:** `security-triage-worker:v06-measure`,
  `sha256:272b8a94b39275dff0ce2cb0725a02382ef6d5ecdb74675352704fd6e9f65ae1` (mã ứng dụng
  `44c40c82092811be`, mục 26.9). `run_measure.sh` kiểm ID image và băm của cấu hình cùng ba tệp adapter
  trong image (`image-files.frozen.sha256`).
- **Cấu hình:** `ssrf-v0.1` (profile `08c5eff0…`, `python.json` `67eb2325…`, `javascript.json`
  `25c864b5…`), thành viên của `multi-cwe-v0.6` (`a51674f3…`). CodeQL 2.27.1,
  `codeql/python-queries` 1.8.11 (`py/full-ssrf`, `py/partial-ssrf`), `codeql/javascript-queries`
  2.4.6 (`js/request-forgery`), băm truy vấn được adapter kiểm. Một luồng, 2048 MB (giá trị ứng dụng
  truyền), 600 giây cho tạo database và 600 giây cho phân tích.
- **Cách chạy** (`ghsa_runner.py`): trong container của image, giải nén bằng `unpack` của ứng dụng, rồi
  với mỗi ngôn ngữ của snapshot gọi `app.scanners.codeql.run_codeql` với cấu hình `ssrf-v0.1` của ngôn
  ngữ đó. Không truy vấn nào khác chạy. Mục 26.5 đã cho thấy cách này cho cùng cảnh báo CWE-918 như
  lượt `codeql-ssrf` của một lượt quét `multi-cwe-v0.6` (13/13 trên 8 nguồn).
- **Ngôn ngữ mỗi snapshot:** như ứng dụng, mọi ngôn ngữ của profile có tệp trong snapshot; ngôn ngữ
  của ca chạy trước.

## 6. Chạy

- **Chạy thử** (`rehearsal/`): chỉ dữ liệu phát triển (đầu vào năm nhóm của mục 26 và một bản vá viết
  tay), không ca nào của tập chính. Bộ chạy cho đúng 5 cảnh báo Python và 6 JS như lượt `v0.6` đã lưu;
  bộ chấm chấm đúng cả ánh xạ `changed` và `equal`.
- **Song song:** bốn container tách rời (`docker run -d`), danh sách việc cố định `jobs-0..3.json`:
  ca thứ i vào container i mod 4, hai commit của ca cùng container, trước bản vá chạy trước. Việc đầu
  của mỗi container là snapshot chạy thử (làm nóng bộ nhớ đệm biên dịch), không được chấm.
- **Mỗi snapshot chạy một lần.** Một việc đã có `result.json` không bao giờ chạy lại.
- **Trạng thái**, ghi riêng:
  - `preparation_error`: tệp nén sai băm hoặc `unpack` từ chối;
  - theo ngôn ngữ: `completed`, `partial` (SARIF không hoàn tất), `failed` (tạo database hay phân tích
    lỗi hoặc hết giờ; cảnh báo đã có vẫn được giữ, như ứng dụng giữ lượt lỗi có SARIF);
  - `infrastructure_error`: mọi ngoại lệ khác (đĩa, container, Docker).
- **Quy tắc chạy lại, chỉ cho lỗi hạ tầng:** sau khi bốn container dừng, `rerun_infrastructure.py` chọn
  các việc không có `result.json` hoặc có `infrastructure_error`, chuyển đầu ra ban đầu sang
  `runs-initial/` (giữ, không xóa), chạy lại **một lần** trong một container mới, ghi vào `reruns.json`.
  Hết giờ, `failed`, `partial` hay `preparation_error` không bao giờ được chạy lại.

## 7. Chấm

`score.py`, sau khi mọi việc xong. Báo riêng Python và JavaScript/TypeScript.

- **Cảnh báo được tính:** cảnh báo của các luật đã ghim của ngôn ngữ của ca (`py/full-ssrf`,
  `py/partial-ssrf`; `js/request-forgery`). Vị trí: tệp và dòng đầu của vị trí chính trong SARIF.
- **Ca đủ điều kiện:** ca có nhãn, loại `request_sink`.
- **Cặp đo hoàn tất:** lượt của ngôn ngữ của ca `completed` trên cả hai commit. Cặp có lượt `partial`
  (không lượt nào `failed`) là một tầng riêng. Còn lại là "không đo được", không bao giờ là "bỏ sót".
- **Phát hiện:** một vị trí `Có lỗi` được phát hiện khi có cảnh báo trên commit trước bản vá cùng tệp,
  dòng đầu nằm trong khoảng dòng của vị trí (cả ba truy vấn đặt vị trí chính ở biểu thức lời gọi,
  kiểm trên kết quả đã lưu của mục 26). Một ca được phát hiện khi một vị trí của nó được phát hiện.
- **Vị trí sau bản vá:** các dòng giữ khoảng dòng đó trên commit bản vá, theo phép so dòng hai phiên
  bản của tệp (`difflib`, không `autojunk`): dòng giữ nguyên ánh xạ sang dòng mới, dòng bị thay ánh
  xạ sang các dòng thay nó, dòng bị xóa không ánh xạ. **Vị trí đã vá vẫn bị báo** khi có cảnh báo trên
  commit bản vá cùng tệp, dòng đầu thuộc các dòng ánh xạ. Báo trên các ca được phát hiện (câu hỏi 2),
  tách theo nhãn sau bản vá (`An toàn`, `Chưa xác định`) và theo kiểu ánh xạ.
- **Mục rà:** một đơn vị cho mỗi (tệp, vùng) khác nhau của cảnh báo CWE-918 trong một lượt, như
  `detection.keep_detected` tạo. Báo trên mỗi commit: số đơn vị, số đơn vị ở vị trí có nhãn, số đơn vị
  **chưa phân loại** (mọi đơn vị khác, không gán nhãn), và số đơn vị của ngôn ngữ kia của snapshot.
- **Phụ, cơ học:** cảnh báo nằm trong vùng bản vá (hunk mở rộng 3 dòng).
- **Thời gian:** giây của tạo database và phân tích, mỗi lượt; trung vị và tổng theo ngôn ngữ.
- Ca `validator`, `other`, `non_http_connection` và ca `chưa xác định`: báo số đếm, trạng thái và cảnh
  báo của chúng, ngoài mẫu số phát hiện.

## 8. Rà sau đo

Chỉ trên hiện vật đã lưu: SARIF, nhật ký, `extracted-files.txt` (tệp trong database), mã của hai commit,
gói truy vấn đã ghim trong image. Không quét lại, không đổi nhãn.

- **Ca bất nhất:** ca đủ điều kiện bị bỏ sót; ca có vị trí `An toàn` vẫn bị báo sau bản vá; ca có cảnh
  báo trong tệp có nhãn nhưng không ở vị trí có nhãn; lượt `partial` hay `failed`.
- **Nguyên nhân "đã xác minh"** chỉ khi có một phép kiểm trên hiện vật, ví dụ: tệp có nhãn không có
  trong database; thư viện gửi yêu cầu hay nguồn dữ liệu không có trong mô hình của gói truy vấn đã
  ghim (tìm trong mã của gói); lượt hết giờ theo nhật ký. Mọi nguyên nhân khác là **giả thuyết**.
- Skill hỗ trợ (`static-analysis:sarif-parsing`, `fp-check`) chỉ dùng ở bước này, trên ca bất nhất;
  kết luận của chúng là ghi chép hỗ trợ, không thành nhãn.

## 9. Đã thấy gì trước khi chốt

- Metadata advisory, diff bản vá, mã hai commit, kích thước snapshot, kết quả `unpack`.
- Thống kê nhãn: điền ở `label-review.json` trước khi băm; tóm tắt ở mục 9.1.
- **Chưa chạy CodeQL** trên snapshot nào của 64 ca. CodeQL chỉ chạy trên dữ liệu phát triển (chạy thử).

### 9.1 Thống kê nhãn

**Đồng thuận trên mẫu 12 ca** (người gán thứ nhất so với người gán thứ hai, `label-review.json`):

- nhãn cả ca: 12/12;
- loại điểm yếu: 10/12;
- vị trí: 11/14 vị trí của người gán thứ hai có vị trí trùng khoảng dòng ở người gán thứ nhất;
- mức chắc chắn của vị trí trùng: 7/11; nhãn sau bản vá của vị trí trùng: 9/11.

**Quyết định của trợ lý chính** (`labels/adjudication.json`, 11 ca), mỗi quyết định kèm lý do:

- 7 ca của mẫu: chọn nhãn của một trong hai người gán hoặc gộp hai nhãn (recurly).
- Hai quy tắc nhất quán, áp cho mọi lô:
  - `request_sink` là lời gọi API có mục đích gửi yêu cầu hay mở kết nối tới đích được truyền vào. Yêu
    cầu xảy ra như tác dụng phụ của một thao tác rộng hơn là `other`: công cụ xuất hay nhập, tùy chọn
    của bộ thu thập, chương trình tải chạy ngoài, dựng trang, SDK của bên thứ ba. Áp dụng: contentful,
    peertube, hackmd-mcp, happy-dom chuyển sang `other`, như karakeep.
  - Bản vá tắt tính năng theo mặc định là `An toàn` cho cấu hình mặc định; bản vá có phép bảo vệ tắt
    theo mặc định vẫn là `Chưa xác định`. Áp dụng: plate chuyển sang `An toàn`.

**Nhãn cuối** (`labels.json`):

| | Python | JavaScript/TypeScript |
|---|---|---|
| Ca | 24 | 40 |
| **`request_sink` có nhãn (mẫu số phát hiện)** | **20** | **23** |
| Vị trí của các ca đó | 32 (tối đa 4 mỗi ca) | 72 (trung vị 1, n8n-mcp 44) |
| Mức chắc chắn của vị trí: cao / trung bình | 23 / 9 | 18 / 54 |
| Ca có ít nhất một vị trí `cao` | 15 | 14 |
| Nhãn sau bản vá của vị trí: An toàn / Chưa xác định | 20 / 12 | 60 / 12 |
| `other` | 1 (PlaywrightCapture) | 6 (contentful, peertube, hackmd-mcp, happy-dom, karakeep, sentry-javascript) |
| `validator` | 0 | 6 (ip-address, ssrf-agent, mcp-sanitizer, dssrf, angular-cli, private-ip) |
| Cả ca `chưa xác định` | 3 (TaskWeaver, django-select2, nanobot) | 5 (openclaw, specifyjs, sveltejs/kit, lobe-chat, kysely) |

Lý do của các ca `chưa xác định`: commit không khớp advisory (nanobot, openclaw, lobe-chat, kysely), không
phải SSRF phía máy chủ dù mang CWE-918 (django-select2, specifyjs, sveltejs/kit), yêu cầu nằm trong mã do
mô hình sinh trong sandbox (TaskWeaver).

**Khác biệt đã biết giữa các lô:** mỗi người gán thứ nhất nêu cách đọc nhãn sau bản vá của mình (lô 2:
phép kiểm phải áp lên mọi bước chuyển hướng; lô 3: phép kiểm phải ngay trước khi gửi). Ngoài hai quy tắc
trên, các nhãn sau bản vá không được chỉnh cho đồng nhất. Câu hỏi 2 vì vậy báo số vị trí đã vá vẫn bị
báo trên mọi ca được phát hiện, rồi mới tách theo nhãn sau bản vá.

## 10. Đầu ra

`runs/<owner>__<repo>@<commit>/` (`result.json`; mỗi ngôn ngữ: SARIF, nhật ký, `extracted-files.txt`),
`runs/started-at.txt`, `run-finished.txt`, `reruns.json` và `runs-initial/` nếu có, `score.json`,
`score.txt`, `posthoc.md`. Sai lệch, nếu có: `PROTOCOL-GHSA-SSRF-DEVIATIONS.md`, không sửa tệp này.

## 11. Giới hạn biết trước

- **Người gán là trợ lý AI**, không phải chủ đề án; đồng thuận đo trên 12 ca.
- **Nhãn từ advisory và bản vá:** vị trí có thể thiếu nếu advisory chỉ nêu một phần đường đi; nhãn
  sau bản vá `An toàn` là vị trí đã vá, không phải mã an toàn bất kỳ.
- **Tập nhỏ:** 24 ca Python và 40 ca JS/TS, mỗi kho một ca; kho lớn vượt 50 MB bị loại (9 kho), nên
  tập lệch về kho nhỏ và vừa.
- **Nguồn dữ liệu:** nhiều advisory mô tả đích đến từ cấu hình, công cụ MCP hay tham số của thư viện,
  không phải yêu cầu HTTP; mô hình nguồn của CodeQL có thể không coi đó là dữ liệu từ xa.
