# Giao thức đo: quy tắc gạn G5 của `command-injection-v0.4` trên tập CWE-78 JavaScript giữ lại

Tệp này được băm trong `FREEZE.json` trước khi bất kỳ snapshot nào của tập được quét. Mọi thay đổi
sau đó ghi ở một tệp sai lệch riêng, không sửa tệp này.

## 1. Câu hỏi

1. **Q1.** Trên mã thật không dùng để phát triển quy tắc, bằng chứng CodeQL mới (G5, gói
   `command-injection-evidence-js-v0.1`) gạn thêm được bao nhiêu ứng viên **An toàn** so với bước
   gạn hiện tại (G1–G4 của `command-injection-v0.3`)?
2. **Q2.** G5 có gạn nhầm ứng viên **Có lỗi** hay **Chưa xác định** nào không?
3. **Q3.** Người rà phải xem ít hơn bao nhiêu mục?
4. **Q4.** Trên cùng đầu vào, các cấu hình Semgrep riêng, CodeQL riêng, Semgrep sàng lọc rồi CodeQL
   thẩm định, hợp các nguồn sau gộp, sau thẩm định hiện tại và sau bằng chứng mới khác nhau thế nào
   về ca đúng phát hiện được, ca đúng bỏ sót, cảnh báo sai được gạn, ca đúng bị gạn nhầm, mục gộp
   nhầm, số mục phải rà, thời gian từng bước, precision, recall và F1 trên phần có nhãn?

## 2. Nguồn và kiểm kê

- **Nguồn:** GitHub Advisory Database, `ecosystem=npm`, `cwes=78,77`, `type=reviewed`, mọi trang
  (`fetch_advisories.py`; thời điểm tải ở `advisories/fetched-at.txt`). Tập này được chọn như hai tập
  GHSA trước của dự án (CWE-79, mục 25; CWE-918, mục 27 của `docs/plans/multi-cwe.md`): nhãn đến từ
  advisory và bản vá của bên bảo trì, độc lập với công cụ.
- **Kiểm kê** (`inventory.py`, chỉ đọc siêu dữ liệu): không bị thu hồi; không có CWE khác mang điểm
  yếu riêng; đúng một commit sửa lỗi; không do GitHub Security Lab hay CodeQL tìm ra; không thuộc OSSF
  CVE Benchmark; **kho và tên gói không có trong bất kỳ tập dữ liệu nào của dự án** (84 nguồn phát
  triển của các luật JavaScript, các gói SecBench.js đã dùng, các cặp `pairs-v1`, và mọi nguồn dự án
  đã quét cho điểm yếu khác). Thứ tự cố định: `sha256("cwe78-js-ghsa-v1:" + GHSA ID)`.
- **Tách theo kho:** một ca cho mỗi kho.

## 3. Dựng ca

`build_cases.py 40`: 40 ca đầu tiên theo thứ tự trên thỏa điều kiện của script (một cha, có tệp
JS/TS ngoài thư mục kiểm thử bị sửa, tối đa 400 dòng đổi, kho lưu trữ codeload của hai commit nằm
trong giới hạn của ứng dụng). Mỗi ca có hai snapshot: commit trước bản vá (`pre`) và commit bản vá
(`post`). Băm SHA-256 của kho lưu trữ mỗi snapshot được ghi vào `cases.json`.

## 4. Nhãn

Theo [LABELING.md](LABELING.md).

1. **Vị trí lỗi đã biết** (`sites.json`): gán **trước lượt quét**, từ gói `packets/<ca>.md`
   (`make_site_packets.py`: advisory và diff bản vá). Người gán `1` gán mọi ca; người gán `2` gán độc
   lập 10 ca đầu theo thứ tự của `cases.json` để đo đồng thuận (`merge_labels.py sites`, kết quả ở
   `sites-agreement.json`). Nhãn của người gán `1` được dùng để chấm.
2. **Nhãn ứng viên** (`candidate-labels.json`): gán **sau lượt quét, trước khi chấm**, trên gói chỉ
   có mã (`make_candidate_packets.py`), cho đơn vị của các lượt quét `completed` trên đúng kho lưu
   trữ và hồ sơ đã chốt. Được gán nhãn:
   - mọi đơn vị bị gạn theo bất kỳ quy tắc nào, ở mọi snapshot;
   - mọi đơn vị trên commit `pre` nếu tổng số không quá 300; nếu vượt, một mẫu cố định 300 đơn vị
     theo thứ tự `sha256("cwe78-js-label-v1:" + khóa)`;
   - mọi đơn vị ở vị trí đã vá trên commit `post`.
   Người gán `A` gán mọi đơn vị được chọn. Người gán `B` gán mọi đơn vị bị gạn và cứ năm đơn vị khác
   lấy một, trộn chung theo cùng thứ tự để không đoán được đơn vị nào bị gạn. `merge_labels.py
   candidates` dừng nếu một đơn vị được chọn chưa có nhãn của `A`.
3. Người gán là trợ lý AI, không phải trợ lý đã viết gói bằng chứng. Nhãn của họ **không** là nhãn
   chuẩn; chủ đề án chưa duyệt. Kết luận ghi rõ điều này.

## 5. Cấu hình đo

- Hồ sơ `command-injection-v0.4`; mã băm của manifest, của mọi tệp nó ghim và của gói bằng chứng ở
  `FREEZE.json`.
- Mã ứng dụng: cây Git của các tệp đang có (`backend/app`, `profiles`, `rules`,
  `experiments/locators`, `tools`) ghi ở `FREEZE.json`; image worker và API đang chạy cũng được ghi.
- Mỗi snapshot được quét **một lần** qua API của ứng dụng (`run_scans.py`), tuần tự, sau khi đã làm
  nóng bộ đệm biên dịch CodeQL bằng một lượt quét dữ liệu phát triển. Mã lượt quét được ghi ngay khi
  gửi; một lượt bị ngắt khi đang chờ được theo dõi tiếp, không gửi lại.
- Một lượt quét có `profile_sha256` khác manifest đã chốt không được chấm.
- **Lượt chẩn đoán** (`diagnose.py`), ghi trước ở đây: chạy gói bằng chứng và truy vấn chẩn đoán
  `diagnostics/guard_trips.ql` trên đúng kho lưu trữ đã ghim của mọi snapshot, ghi lời gọi được định
  vị, lời gọi truy vấn đối chứng xét, lời gọi được chứng minh và mọi lần lớp chặn bỏ cuộc. Lượt này
  không quyết định gì; nó chỉ để phân biệt "không chứng minh được" với "lớp chặn bỏ cuộc".
- Cột "sau thẩm định hiện tại" được đọc từ chính lượt quét `v0.4`: một ứng viên coi như bị gạn
  theo `v0.3` khi nó có một quy tắc gạn khác G5. Phép đọc này đúng vì các quy tắc độc lập với
  nhau; kiểm thử `test_the_same_input_under_v0_3_differs_only_by_the_new_rule` và
  `test_removing_the_new_rule_from_a_v0_4_decision_gives_the_v0_3_disposition` kiểm điều đó.

## 6. Lượt chạy dở và loại trừ

- **Bảng chính:** snapshot `pre` có lượt quét `completed` trên đúng kho lưu trữ đã ghim băm.
- Lượt `partial` báo trong bảng riêng; lượt `failed` và lượt quét kho lưu trữ có băm khác chỉ được
  liệt kê.
- Một lượt `partial` không gạn gì (nguyên tắc "chạy dở thì giữ"), nên không được tính vào câu trả
  lời cho Q1 và Q2.

## 7. Chấm

`score.py`. Đơn vị: một dòng của một tệp có ứng viên bắt đầu (các ứng viên cùng dòng là một mục
rà), như phép chấm 84 nguồn phát triển.

- **Ca đúng phát hiện / bỏ sót:** vị trí đã biết (ca `shell_command`) có hay không có đơn vị cùng
  tệp, bắt đầu đúng dòng, trong cấu hình đó.
- **Cảnh báo sai được gạn:** đơn vị **An toàn** bị gạn. **Ca đúng bị gạn nhầm:** đơn vị **Có lỗi**
  bị gạn. Đơn vị **Chưa xác định** bị gạn báo riêng.
- **Mục gộp nhầm:** cảnh báo của một ứng viên theo lời gọi mà dòng bắt đầu không nằm trong khoảng
  dòng của lời gọi do bộ định vị báo trên đúng kho lưu trữ (`locate_spans.py`).
- **Số mục phải rà:** số đơn vị của cấu hình.
- **Precision** trên đơn vị có nhãn Có lỗi hoặc An toàn; **recall** trên vị trí đã biết; **F1** từ
  hai số đó. Đơn vị Chưa xác định hay hai người gán khác nhau không vào precision.
- **Thời gian:** trung vị và lớn nhất của mỗi bước trong báo cáo (`steps`), trên lượt `completed`.

## 8. Quy tắc tích hợp, chốt trước khi quét

G5 chỉ được đề xuất đưa vào luồng chính khi, trên **mọi** snapshot `completed` (cả `pre` và
`post`):

1. G5 gạn **ít nhất một** đơn vị mà `v0.3` không gạn và mọi nhãn của nó đều là **An toàn** (một vị
   trí đã vá có nhãn `post` An toàn được tính); và
2. **0** đơn vị mang quy tắc G5 có một nhãn **Có lỗi** hay **Chưa xác định**; một vị trí lỗi đã biết
   mang nhãn Có lỗi, nên bị G5 gạn là vi phạm điều kiện này.

Nếu G5 không gạn gì trên tập này, kết luận là **chưa thấy lợi ích, không tích hợp**. Kết quả âm là
kết quả hợp lệ và được báo như vậy.

## 9. Đã thấy gì trước khi chốt

- Gói bằng chứng được viết khi nhìn 84 nguồn phát triển và các nhãn của chúng
  (`experiments/evaluation/js-labels-v0.3/`), và hai lượt rà phản biện.
- Trước khi chốt, **không** đọc mã, advisory hay diff nào của tập này; script kiểm kê chỉ đọc siêu
  dữ liệu khi chạy sau khi chốt.
- Số đo trên dữ liệu phát triển: ghi ở mục 9.1.
- **Hồi quy qua ứng dụng** (6 nguồn phát triển, `experiments/evaluation/js-evidence-v0.4/regression.py`):
  `v0.3` sau thay đổi mã cho đúng bản xuất đã lưu (6/6); `v0.4` bỏ G5 bằng `v0.3` (6/6); SARIF của
  cả hai hồ sơ giữ đủ mọi cảnh báo gốc (6/6). G5 gạn đúng một ứng viên, `nodemon` `lib/version.js:79`.
- **Diễn tập chuỗi đo** trên NodeGoat (dữ liệu phát triển, `artifacts/cwe78-js-eval/rehearsal/`):
  tải và ghim kho lưu trữ, quét hai snapshot qua `run_scans.py`, `diagnose.py`, `locate_spans.py`,
  `score.py`. Kho lưu trữ tải bằng curl trùng từng byte với kho ứng dụng quét; lượt chẩn đoán phân
  biệt được trường hợp lớp chặn bỏ cuộc (`eval` của dữ liệu yêu cầu trong NodeGoat). Diễn tập cũng
  cho thấy Python trên máy đo không kiểm được chứng chỉ của `api.github.com`, nên hai bước tải dùng
  curl.

### 9.1 Kết quả trên dữ liệu phát triển (84 nguồn)

Lượt chạy `experiments/evaluation/js-evidence-v0.4/dev_run.py` với gói cuối cùng
(`CommandConstruction.qll` `a722f1408e4b…`, truy vấn bằng chứng
`e7d7b28b1777…`), chấm bằng `dev_score.py`:

- **Đối chiếu vùng lời gọi:** bộ định vị tìm 326 lời gọi `exec`/`execSync`; truy vấn đối chứng xét
  đúng vùng của 323. Ba lời gọi còn lại nằm trong tệp `.js` trùng tên một tệp `.ts`, mà CodeQL bỏ
  qua như mã đã biên dịch; G5 giữ chúng (`construction_query_did_not_examine_this_call`).
- **Lời gọi được chứng minh:** 161, trong đó 159 không có ứng viên nào (không công cụ nào báo, phần
  lớn là lệnh hằng trong mã kiểm thử).
- **Trên 146 đơn vị có nhãn:** chứng minh 2 đơn vị An toàn, 0 Có lỗi, 0 Chưa xác định.
  - G5 gạn 1: `nodemon` `lib/version.js:79` (chỉ ESLint báo, nhóm `audit`).
  - Giữ vì mâu thuẫn 1: `killport` `index.js:29` (Semgrep `detect-child-process`, luật `mode: taint`,
    nhóm `flow`).
  - Giữ vì luật chưa phân loại: 0.
  - Đơn vị An toàn còn trong danh sách rà: 10 → 9; số mục rà: 145 → 144.
- **69 vị trí lỗi đã biết:** một vị trí được chứng minh, `enpeem` `index.js:71`. Đó là "published
  sink" của SecBench.js trỏ vào `exec('npm -v')`, một lệnh hằng; lời gọi có lỗi thật của hàm đó ở dòng
  114 (nhãn Có lỗi) được truy vấn đối chứng xét và **không** được chứng minh.
- **Lớp chặn:** bỏ cuộc trên cả database ở 3/84 nguồn (`eval` trực tiếp của chuỗi tính toán, ghi
  thuộc tính tính toán của `global`, `new Function`).
- **Thời gian bước bằng chứng:** trung vị 10,9 giây, lớn nhất 67,7 giây (ba lượt chạy song song trên
  cùng máy).
- **Rà phản biện:** hai vòng, 21 và 8 ca do một mô hình khác viết; trước khi sửa gói chứng minh sai
  20/21 và 7/8, sau khi sửa 0. Các ca này là bộ kiểm thử `adversarial*` của gói.

## 10. Đầu ra

`FREEZE.json`, `advisories/`, `candidates.json`, `project-tables.json`, `cases.json`,
`build-log.json`, `packets/`, `labels/`, `sites.json`, `sites-agreement.json`, `runs/`,
`diagnostics.json`, `spans.json`, `candidate-packets/`, `candidate-selection.json`,
`candidate-labels.json`, `score.json`.

Bộ chấm đã được diễn tập trên dữ liệu tổng hợp trước khi chốt: phát hiện vị trí đã biết theo cấu
hình, đơn vị chỉ G5 gạn, gạn nhầm vị trí đã biết, chứng minh bị giữ vì mâu thuẫn, điều kiện tích
hợp, vị trí đã vá trên commit `post`, mục gộp nhầm, bảng lượt dở, thời gian từng bước, và dừng khi
một đơn vị bị gạn chưa có nhãn.

## 11. Giới hạn biết trước

- Nhãn do trợ lý AI gán, không có người rà độc lập.
- Ca âm của tập là các vị trí đã vá và các ứng viên được gán nhãn; nhãn ứng viên chỉ có cho các mục
  công cụ đã báo, nên kết luận về precision giới hạn ở các mục đó.
- G5 chỉ xét `exec`, `execSync` và `util.promisify(exec)`; số ca nó có thể gạn bị giới hạn bởi số lời
  gọi như vậy có cảnh báo mà không có công cụ nào khẳng định luồng dữ liệu.
