# Sai lệch và phụ lục của thí điểm CWE-1471

Các tệp đã khóa (`FREEZE-PROTOCOL.json`, `LOCK-CWE1471.json`) không được sửa. Mọi điều phát hiện sau khi khóa ghi ở
đây.

## D1. Advisory thứ hai của Hono (phát hiện sau khi khóa, 2026-11-18 khoảng 16:25Z)

- Khi đọc mã hiện hành của `honojs/hono` (`main`, chỉ đọc), thấy commit `b0af6bb93c0337357f6a3d8b95fde2d416c43fd3`
  ("Merge commit from fork", 2026-11-11) và advisory **GHSA-92p4-j3wq-jmqx** (công bố 2026-11-11T08:54:55Z, CWE-20,
  `hono` từ 4.5.1 đến 4.13.17, vá ở 4.13.18): "`validator()` skips validation for requests whose `Content-Type`
  parameters are formatted differently (incomplete fix for GHSA-4h7h-rv7c-7m2v)".
- Văn bản advisory nêu: khoảng trắng trước `;`, `;` ở cuối, tên tham số có dấu gạch dưới; cho `multipart/form-data`,
  `application/x-www-form-urlencoded` và `application/json`. Bản vá cho bước kiểm tra lấy loại media là phần trước
  dấu `;` đầu tiên, cắt khoảng trắng, chữ thường, "the same rule `c.req.parseBody()` uses".
- Advisory này được công bố trước khi đợt thí điểm bắt đầu, nhưng không được tìm thấy trước khi khóa: tìm kiếm ban
  đầu chỉ lọc theo CWE-1471 (advisory này chỉ ghi CWE-20).
- **Không đổi cách chấm đã khóa.** Bảng chính của Hono giữ lớp A1, A2 của GHSA-4h7h; giá trị chứng minh ở lớp khác
  trên snapshot `d88fab37` vẫn ở cột "chưa xác nhận" trong bảng chính.
- **Phụ lục (không thuộc phép đo đã khóa):** theo bảng ánh xạ ở mục 5 của giao thức, các dạng của GHSA-92p4 là U1
  (khoảng trắng trước `;`), U2 (tham số rỗng: `;` ở cuối) và U4 (ký tự token khác chữ, số, `-` trong tên tham số).
  Bảng phụ lục đối chiếu các giá trị chứng minh mà P đưa ra trên `d88fab37` với ba lớp đó.
- **Ca bổ sung cùng kho:** chạy cấu hình đã khóa (C, S, Q, V, P, cùng image `v010-dev`) một lần trên cặp vá của
  GHSA-92p4: trước vá `61f7c59e…` (cha duy nhất của `b0af6bb`), sau vá `b0af6bb`. Ca này không phải tập giữ lại
  (cùng kho với ca phát triển), và được chấm với lớp U1, U2, U4 theo bảng ánh xạ, loại media `multipart/form-data`
  và `application/x-www-form-urlencoded` (cổng `validator('form')`). Nhánh `application/json` của advisory được ghi
  riêng: Q không ghép cổng JSON với bộ đọc nào (bộ đọc `c.req.json()` nằm ngoài database).
- Snapshot của ca bổ sung: trước vá `honojs/hono@61f7c59e50244ab4d2dd83c151928cf7ea448510`, tệp nén sha256
  `62ea1471a631a948c512375d1af83cc0a710b6c56cca715a1e3f7baacc1cfffa`; sau vá `honojs/hono@b0af6bb93c0337357f6a3d8b95fde2d416c43fd3`,
  tệp nén sha256 `7be4e74d633054dc6802593f35a99c7dfd42fccb4adfb93f8b2680412fd3d8ab`. Chấm bằng `tools/score_addendum.py`, dùng
  lại các hàm của `tools/score_cwe1471.py` đã khóa mà không sửa nó.

## D2. Quy tắc chấm ca bổ sung, ghi trước khi chạy nó (2026-11-18T16:22:49Z)

- **Theo hành vi:** một mục ở cổng `validator('form')` của `src/validator/validator.ts` là **trúng** khi giá trị chứng minh của nó cho thấy cổng bỏ qua
  kiểm tra một giá trị hợp lệ mà bộ đọc body vẫn nhận, và dạng của giá trị là một dạng GHSA-92p4 nêu (U1, U2, U4) cho
  `multipart/form-data` hay `application/x-www-form-urlencoded`.
- Trên snapshot sau vá `b0af6bb`: mục còn giá trị như vậy là **cảnh báo sai**; giá trị ở lớp khác (U3, U5, M1, A*) là
  **chưa xác nhận**. Lớp M1 là giá trị sai ngữ pháp: việc runtime có đọc được body với giá trị đó hay không không
  xác định được bằng phân tích tĩnh.
- Trên snapshot trước vá `61f7c59e`: không có giá trị U1, U2 hay U4 cho hai loại media đó là **bỏ sót** (nếu lượt
  hoàn tất).
- Nhánh `application/json` của GHSA-92p4: Q không ghép cổng JSON (đã biết từ ca phát triển); ghi là bỏ sót của Q và P
  cho nhánh đó, không tính vào hai loại media trên.

## D3. Bổ sung sau khi xem kết quả

- `hono-d88-as-92p4` (đọc lại snapshot `d88fab37` của bảng chính với lớp U1, U2, U4) được viết **sau khi đã xem**
  kết quả của P trên `d88fab37`. Bảng chấm ban đầu `score-hono.json` (lớp A1, A2) được giữ nguyên để đối chiếu.
- Trong `score-addendum-d88-as-92p4.json`, khóa `P_false_positive_post: true` do script đã khóa đặt tên cho snapshot
  thứ hai. Ở cách đọc này, snapshot thứ hai là `d88fab37`, vẫn có lỗi theo GHSA-92p4, nên giá trị đó nghĩa là **trúng**,
  không phải cảnh báo sai.

## D4. Thứ tự thời gian (từ dấu thời gian của tệp và của API)

- 15:18:49Z: băm giao thức và hai tệp nén Hono (`FREEZE-PROTOCOL.json`).
- 16:10:44Z: khóa Q, P, cách chấm (`tools/score_cwe1471.py`, gồm cấu hình chấm của Fastify) và hồ sơ (`LOCK-CWE1471.json`).
- Sau khóa, Fastify được giải nén và chạy: database của C xong 16:11:14Z, Q xong 16:15:10Z, V từ 16:15:14Z, P đến 16:21:40Z.
- 16:11:44Z: tải văn bản GHSA-92p4 (D1).
- 16:12:44Z: viết `tools/score_addendum.py` (sha256 `197b63eb856981b7…`), trước khi chạy ca bổ sung.
- 16:22:08Z: chấm Fastify bằng `tools/score_cwe1471.py`; mã băm của script trùng bản đã khóa (`freeze_cwe1471.py check`).
- 16:22:49Z: ghi quy tắc chấm D2; ca bổ sung chạy sau đó (database của C xong 16:23:42Z, V từ 16:31:26Z).
- Bảng đầy đủ `table-cwe1471.md` (`tools/table_cwe1471.py`) chỉ đọc lại các tệp chấm, không chấm lại.
- **Bản ghi cách chấm Fastify trước khi chạy (theo mã băm, không chỉ theo thời gian):**
  - lớp của advisory và bảng ánh xạ: `PROTOCOL-CWE1471.md` mục 5 và 7, băm lúc 15:18:49Z (`5cf3389926316852…`);
  - lựa chọn ca và lớp "ngoài tập thử": `heldout/SELECTION.md` (`2a79575b2859d838…` trong `LOCK-CWE1471.json`);
  - tệp, vùng cổng, loại media, lớp: `CASES["fastify"]` trong `tools/score_cwe1471.py` (`de72982050484836…` trong `LOCK-CWE1471.json`);
  - `freeze_cwe1471.py check` sau khi chấm: không đổi, nên bảng của Fastify được chấm bằng đúng các tệp đã băm.
  - Nguyên văn khối chấm của Fastify trong tệp đã băm (`tools/score_cwe1471.py`, `de72982050484836…`):

```python
    "fastify": {
        "folder": BASE / "heldout",
        "gate_file": "lib/validation.js",
        "gate_lines": (1, 100000),
        "files": ("lib/validation.js", "lib/content-type.js"),
        "media": None,
        # "leading space": no class of the probe set (PROTOCOL-CWE1471.md, section 5).
        "classes": (),
        "unaffected_media": (),
    },
```


## D5. Bổ sung tập giữ lại sau khi khóa (ghi trước khi tìm, 2026-11-18T17:14:37Z)

- Cấu hình đã khóa (Q, P, tập thử, `tools/score_cwe1471.py`) **không đổi**. Mỗi ca mới chạy mỗi cấu hình một lần.
- **Tiêu chí:** đúng mục 7 của giao thức (advisory GitHub đã duyệt, npm, kho khác các kho đã dùng; văn bản nêu một bước kiểm
  tra và một bước phân tích trong cùng gói diễn giải cùng một giá trị khác nhau, kiểm tra bị bỏ qua mà phân tích vẫn xử lý;
  một commit vá trong kho; mỗi kho một ca, lấy advisory công bố gần nhất; xét bằng văn bản và danh sách tệp đổi).
- **Cách tìm:** cơ sở dữ liệu advisory của GitHub, hệ npm, lọc theo CWE-436, CWE-444, CWE-1287, CWE-1471 và theo từ khóa
  `Content-Type` cùng `bypass`. Mọi ứng viên và lý do nhận hay loại ghi ở `heldout2/SELECTION.md`.
- **Chấm:** như mục 3 của giao thức, lớp của advisory theo bảng ánh xạ ở mục 5; cấu hình chấm của mỗi ca được ghi vào
  `heldout2/SELECTION.md` và băm trước khi giải nén ca đó.
- **Băm trước khi tải mã Qwik (2026-11-18T17:17:00Z):** `heldout2/SELECTION.md` sha256 `90a98e14dde1708f203c10507aa23c612b72e79f7ce07f8fa379bc63183f36ac`; `tools/score_heldout2.py` sha256 `635202d22a7ecf6ae99772c58e2f53dec70db933473fd600f041b21733a1f707`.
- **Kết quả Qwik** (`score-qwik.json`, mỗi cấu hình một lần): C 159, S 2070, V 4, Q 0, P 4 trên cả hai snapshot; không cấu
  hình nào trúng. Q không nhận ra bước kiểm tra `checkCSRF` (đọc header trong hàm `isContentType`).
- Snapshot Qwik: trước vá `QwikDev/qwik@5f65bae2bc33e6ca0c21e4cfcf9eae05077716f7` (sha256 tệp nén `7a0b17fe713286ed4cb79d15c46c4313e6b860f73b2b9adb5fccdacfc3c247df`), sau vá `QwikDev/qwik@eebf610e04cc3a690f11e10191d09ff0fca1c7ed` (`f7171299a6edba7a3e0e072b37fce49d1c884081024e34aed5aeb8f30fb3989f`).

## D6. Phép cắt bỏ bước đối chiếu trong pipeline thật (ghi trước khi chạy, 2026-11-18T18:01:14Z)

- Đặc tả `ablation/ABLATION.md` (sha256 `161bcb157c1d52cb19a2e7f8e0339d1256add692b93200d5a06a7a3114cc4646`), manifest `ablation/with-crosscheck/profile.json` (`3be2fef0c13b3c53…`) và
  `ablation/no-crosscheck/profile.json` (`a8814a848fe4e4e3…`), script `ablation/run_ablation.py` (`3b5c4c6436515aeb…`). Chạy trong image đã khóa
  `v010-dev`; mã pipeline, truy vấn và quy tắc không đổi.
- **Kết quả** (`ablation/result.json`, `ablation/out/`): nhánh không đối chiếu 2, 2, 2, 1 mục rà, không trúng; nhánh có đối
  chiếu 1, 1, 1, 0 mục rà, trúng ở `34f90432` (A1, A2) và `61f7c59e` (U1, U2, U4); cổng CSRF bị gạn ở cả bốn snapshot chỉ
  khi có đối chiếu. Lần chạy đầu dừng ở bước nhập mô-đun (thiếu `PYTHONPATH=/app`), trước lượt nào; lần chạy thứ hai là lần
  được ghi.

## D7. Mẫu mã thật để đo độ chính xác của bước đối chiếu (ghi trước khi tải mã, 2026-11-18T18:11:35Z)

- **Vì sao:** hai ca giữ lại lấy từ advisory đều không có mục nào; độ chính xác của G7 trên mã thật ngoài Hono chưa đo được.
  Bước 3 của mục tiêu yêu cầu đo cảnh báo sai trên mẫu lành tính.
- **Danh sách cố định** (chọn theo hiểu biết chung về các framework HTTP và middleware đọc body của npm, chưa mở mã kho nào):
  `expressjs/express`, `expressjs/body-parser`, `koajs/koa`, `koajs/koa-body`, `koajs/bodyparser`, `unjs/h3`,
  `elysiajs/elysia`, `hapijs/hapi`, `hapijs/subtext`, `restify/node-restify`, `lukeed/polka`, `tinyhttp/tinyhttp`,
  `kwhitley/itty-router`, `honojs/middleware`. Snapshot: commit đầu nhánh mặc định lúc tải, ghim bằng sha256 tệp nén.
  Kho có tệp nén lớn hơn 50 MB thì bỏ và ghi lại.
- **Chạy:** cấu hình đã khóa, không đổi: Q (gói `parser-differential-js-v0.1`) trên database CodeQL của snapshot, rồi phép
  đối chiếu G7 trên đầu ra của Q (`tools/crosscheck_sarif.py`, cùng mã với pipeline). Mỗi kho một lần.
- **Nhãn theo hành vi** (đọc mã sau khi chạy; người gán nhãn là phiên điều phối, ghi là nhãn AI):
  - mục Q được G7 **giữ** với giá trị chứng minh: *đúng* nếu đọc mã thấy, với giá trị đó, bước kiểm tra bỏ qua phép kiểm
    của nó trong khi bộ đọc vẫn đọc body trên cùng request; *sai* nếu hai bước không bao giờ cùng chạy trên một request,
    hoặc bước kiểm tra không bảo vệ gì khi bỏ qua; *chưa xác định* nếu không kết luận được;
  - mục Q được G7 **gạn**: *đúng* nếu đọc mã không thấy giá trị hợp lệ nào bước kiểm tra bỏ qua mà bộ đọc nhận; *sai* nếu
    thấy; *chưa xác định* nếu không kết luận được.
- **Báo:** số mục của Q và của P (Q + G7), số mục đúng, sai, chưa xác định theo quyết định của G7, theo từng kho.
- **Kết quả** (`sample/pins.tsv`, `sample/packout/`, mỗi kho một lần): 14 kho, Q nhận ra 11 phép quyết định, 0 cặp; Q 0 mục,
  P 0 mục ở mọi kho; không có mục nào để gán nhãn. Không kho nào bị bỏ vì kích thước (lớn nhất 42 MB, elysia).
