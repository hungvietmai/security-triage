# CWE-78 JS/TS: danh sách rà cần công cụ thứ hai xác nhận (phương án A)

**Trạng thái (2026-11-29):** chủ đề án chọn phương án A ("A"), rồi "A và thêm một cổng thứ 4" sau khi Hướng A của CWE-89 Python được xây xong, theo
yêu cầu "tiếp tục chọn 1 nhóm CWE cho js/ts, sau đó chỉnh sửa pipeline sao cho đạt 2 yc". Chủ đề án duyệt bản
thiết kế cùng ba việc ở mục 10.1–10.3 ngày 29/11 ("all three", `artifacts/cwe78-js-corroboration/APPROVAL.txt`); R1 giữ
nghĩa hẹp như H4-JS.

- Ngày 29/11 đã xây và nghiệm thu `evidence-list-v2`, `command-injection-js-v0.2` và `multi-cwe-v0.32` trên dữ liệu
  phát triển (mục 7). Ngày 29/11 `multi-cwe-v0.32` được đăng ký làm hồ sơ thử nghiệm chỉ chọn qua API (không có trong form; xem bên dưới); chưa commit.
- Cổng công cụ thứ tư chạy cùng ngày: **cả Opengrep lẫn Bearer đều "dừng"** (mục 8, kết quả). Vậy H5-JS đo v0.2.
- **Đo một lần trên tập mới H5-JS (29/11): "đạt"** theo bộ chấm đã chốt (`artifacts/cwe78-js-h5/REPORT.md`).
  - Danh sách rà có 0 mục an toàn, so với 2 của Semgrep, 5 của ESLint và 3 của CodeQL.
  - Nó tìm 24 ca, so với 11, 30 và 22. Vậy nó đạt so với Semgrep và CodeQL, không đạt so với ESLint.
  - Danh sách rà hiện hành tìm 35 ca; 12 ca chỉ ở danh sách tham khảo.
  - **Điểm quyết định, đọc sau khi chấm.** Mức hơn CodeQL đứng trên 3 cảnh báo dựng lệnh ở `publint`. Chúng trỏ tới
    lời gọi `util.promisify(cp.exec)` mà bộ định vị không nhận ra, nên quy tắc đếm không chuyển được chúng. Đếm ở lời
    gọi đó thì CodeQL có 0 mục an toàn, và kết luận là "đạt một phần". Riêng nguồn A (34/40 ca) cũng chỉ "đạt một
    phần".
  - Nhãn do trợ lý AI gán. Tập này không quét lại.
- **Chạy thử trong ứng dụng (29/11, theo lựa chọn của chủ đề án).** `multi-cwe-v0.32` được đăng ký làm hồ sơ thử
  nghiệm chỉ qua API, không có trong form; chưa commit. Lượt quét qua API trên snapshot phát triển
  `sammcj/mcp-package-docs` (H3-JS) hoàn tất trong 450 giây: 7 mục ở danh sách rà, 5 ở danh sách tham khảo, 0 bị
  gạn, khớp lần chạy thử trong worker. Giao diện hiện đúng câu lý do của v2.

Mọi con số dưới đây đọc lại từ kết quả quét và nhãn đã lưu của hai tập đã dùng (H3-JS, H4-JS), hoặc từ cổng chạy trên
snapshot của chúng, nên là số phát triển, không phải kết quả đo.

## 1. Vì sao

Luồng JS/TS riêng (`command-injection-js-v0.1`, [pipeline-js.md](pipeline-js.md)) đã đo một lần trên H4-JS ngày 27/11.
Kết luận theo cách đọc ghi trước khi chấm là "không đạt": danh sách rà tìm được 18 ca so với 6, 16 và 16 của Semgrep,
ESLint và CodeQL, nhưng có 3 mục an toàn, bằng Semgrep (3) và ESLint (3), nhiều hơn CodeQL (0).

Ba mục an toàn đó là ba mục mà **chỉ** luật `detect-child-process` của Semgrep báo, ở bậc P2. Luật này là luật kiểu
"audit": bảng lời khẳng định ghi nó là lời khẳng định luồng (`claim_family: flow`) với nguồn không rõ
(`audit_oriented: true`, `source_type: unknown`). Chính sách `priority-v0.2` đưa mọi lời khẳng định luồng có nguồn
không rõ tại một lời gọi đã định vị lên P2 (quyết định D30), và danh sách rà v1 lấy nguyên P1 và P2. Vì vậy danh sách
rà luôn chứa mọi mục sai loại này của Semgrep, nên về cấu trúc không thể có ít mục sai hơn Semgrep.

## 2. Mục tiêu, không phải mục tiêu, điều phải tránh

- **Mục tiêu:** trên dữ liệu mới, danh sách rà của JS/TS có ít mục an toàn hơn **và** tìm được nhiều ca hơn từng công
  cụ chạy riêng. So từng công cụ một, theo thước đo chủ đề án nêu ngày 24/11; cả hai yêu cầu chấm trên cùng một danh
  sách.
- **Không phải mục tiêu:** sửa bậc ưu tiên, sửa chính sách, thêm quy tắc gạn. Không đổi gì ở Python hay ở các họ khác.
- **Điều phải tránh:**
  - Làm mất cảnh báo: mục rời danh sách rà vẫn đang được rà, ở danh sách tham khảo, được lưu, đếm và xuất SARIF; không
    bao giờ bị tính là đã gạn.
  - Chọn dữ liệu đo theo thứ làm lợi cho quy tắc.
  - Sửa hồ sơ, bảng lời khẳng định, chính sách hay tệp đã khóa.
  - Báo cáo số phát triển như kết quả đo.

## 3. Quy tắc mới: `evidence-list-v2`

Một mục **đang rà** sau gạn và sau phạm vi rà vào **danh sách rà** khi cả hai điều sau đúng:

1. Bậc của mục là P1 hoặc P2 (như v1).
2. Mục có bằng chứng không chỉ đến từ một luật audit của một công cụ, tức là ít nhất một trong hai:
   - cảnh báo của mục đến từ **ít nhất hai công cụ khác nhau** (trường `tools` của bản thẩm định);
   - mục có một lời khẳng định luồng **không** phải kiểu audit: `claim_family` là `flow` và `audit_oriented` là
     `false` (trong `finding_evidence`). Hiện đó là hai truy vấn CodeQL chuẩn, truy vấn MCP và luật
     `dangerous-spawn-shell` của Semgrep.

Mọi mục đang rà khác vào **danh sách tham khảo**, kèm lý do. Lý do mới cho mục P1/P2 bị đưa sang tham khảo: "chỉ có lời
khẳng định luồng của luật kiểu audit từ một công cụ; chưa có công cụ thứ hai hay truy vấn có luồng dữ liệu xác nhận
cùng lời gọi". Bậc, trạng thái, cảnh báo và bản ghi thẩm định không đổi.

Quy tắc viết theo các trường của bảng lời khẳng định, không nêu tên luật. Các trường hợp biên đã chốt:

| Mục P1/P2 có các luật | Danh sách |
|---|---|
| chỉ `detect-child-process` | tham khảo |
| `detect-child-process` + `spawn-shell-true` hoặc một luật dự án `st-js-*` (cùng là Semgrep, kiểu audit) | tham khảo |
| `detect-child-process` + `dangerous-spawn-shell` | rà (luồng không kiểu audit) |
| `detect-child-process` + ESLint | rà (hai công cụ) |
| bất kỳ + một truy vấn CodeQL (chuẩn hay MCP) | rà |

Trên hai tập phát triển không có mục nào thuộc ba dòng giữa: mọi mục bị chuyển chỉ có đúng luật `detect-child-process`.

## 4. Dữ liệu phát triển cho thấy gì

Đọc lại kết quả quét đã lưu, không quét lại. Mục được gộp theo dòng như bộ chấm của từng vòng, không qua hàm của sản
phẩm (việc đó thuộc phần nghiệm thu, mục 7).

| Tập | Danh sách | Mục | An toàn | Ca tìm được | Semgrep (an toàn / ca) | ESLint | CodeQL |
|---|---|---:|---:|---:|---|---|---|
| H4-JS (30 ca) | danh sách rà v1 | 87 | 3 | 18 | 3 / 6 | 3 / 16 | 0 / 16 |
| H4-JS | **danh sách rà v2** | 34 | 0 | 17 | | | |
| H3-JS (21 ca) | danh sách rà v1, có truy vấn MCP | 40 | 4 | 15 | 6 / 11 | 6 / 9 | 7 / 8 |
| H3-JS | **danh sách rà v2**, có truy vấn MCP | 33 | 0 | 13 | | | |

Số của H3-JS lấy bậc từ lượt `v0.11` đã lưu, cộng các mục mà bản nháp truy vấn MCP báo trong lần chạy thử
(`artifacts/cwe78-js-flow/spike-mcp/`). Script và kết quả: `artifacts/cwe78-js-corroboration/dev/` (băm ở
`DEV.sha256`).

Cách đọc đúng của bảng:

- **Đây là dữ liệu thiết kế.** Quy tắc được đọc ra từ bảng của H4-JS. Trên H4-JS nó đạt theo ngưỡng hai trong ba công
  cụ (hơn Semgrep và ESLint ở cả hai yêu cầu; với CodeQL hòa 0 = 0 mục an toàn). Kết quả đó không kiểm được gì.
- **H3-JS không phân biệt hai bản.** Có truy vấn MCP, danh sách v1 đã hơn cả ba công cụ ở cả hai yêu cầu (4 mục an toàn
  so với 6, 6, 7; 15 ca so với 11, 9, 8). Bản v2 bớt 4 mục an toàn và mất 2 ca (15 còn 13), vẫn hơn cả ba công cụ.
- **Cái giá tính bằng số.** Trên H4-JS, v2 chuyển 53 mục sang danh sách tham khảo: 49 mục có lỗi, 3 an toàn, 1 chưa
  xác định, tất cả thuộc một gói (`agentic-flow`). Số mục có lỗi trên danh sách rà giảm từ 82 còn 33, số ca từ 18 còn 17.
  Trên H3-JS, v2 chuyển 7 mục: 3 có lỗi, 4 an toàn.
- **Yêu cầu 2 thành phía dễ hỏng.** Trên H4-JS, v2 chỉ hơn ESLint và CodeQL đúng một ca (17 so với 16).

## 5. Giới hạn đã biết

- **ESLint chỉ xác nhận được lời gọi `exec`.** Luật `security/detect-child-process` (eslint-plugin-security 4.2.1) chỉ
  báo `child_process.exec(...)` có đối số đầu không phải hằng; nó đọc được cả `require` lẫn `import`, nhưng không báo
  `execSync`, `spawn` hay `execFile`. Mọi mục bị chuyển trên hai tập là lời gọi `execSync` (55) hoặc `spawn` (5). Vì
  vậy, ở các lời gọi đó, một lời khẳng định của `detect-child-process` chỉ lên danh sách rà khi CodeQL (hay truy vấn
  MCP) cũng báo.
- **Không thể ít mục an toàn hơn một công cụ không có mục an toàn nào.** CodeQL có 0 mục an toàn trên H4-JS. Gói npm
  của nguồn A thường nhỏ, và từng công cụ chỉ có 0 đến 3 mục sai, nên so với CodeQL rất có thể lại hòa.
- **Chỉ là danh sách, không phải bằng chứng an toàn.** Mục ở danh sách tham khảo không được coi là sai; nó chỉ thiếu
  công cụ thứ hai xác nhận.

## 6. Các phương án đã xét

| Phương án | Nội dung | Vì sao chọn hay không |
|---|---|---|
| **A (đã chọn)** | Danh sách rà cần công cụ thứ hai hay luồng không kiểu audit (mục 3) | Nhắm đúng chỗ hỏng của R1 trên H4-JS; rẻ, chỉ đổi cách chia danh sách |
| A' | Chỉ giữ mục có CodeQL | Trên H3-JS chuyển thêm 5 mục (4 có lỗi) và mất thêm 2 ca; bỏ xác nhận của ESLint không có lý do |
| B | Chứng minh lệnh hằng để gạn mục sai | Hai cổng trước (C2-JS, C3-JS) chỉ với tới 6/57 và 14/57 mục sai |
| C | Đổi sang họ khác | CWE-89 JS/TS chưa đo; CWE-22, CWE-79, CWE-918 ở JS/TS chỉ chạy CodeQL |

Hai cách viết quy tắc A cho cùng kết quả trên cả hai tập: "luật `detect-child-process` mà không có CodeQL hay ESLint",
và cách viết theo trường của bảng ở mục 3. Dữ liệu không chọn được giữa hai cách; bản này dùng cách theo trường vì nó
không nêu tên luật và tự áp cho luật audit mới.

## 7. Thứ sẽ xây

Mọi thay đổi đều thêm, không sửa thứ đã đo:

- **Bước danh sách:** `backend/app/triage/evidence_list.py` có thêm phiên bản `evidence-list-v2` (hàm thuần, chỉ thư
  viện chuẩn). `evidence-list-v1` giữ nguyên từng quyết định. `profile.REVIEW_LISTS` nhận thêm tên mới.
  - **Băm trước khi sửa.** Câu cũ "không có trong tệp khóa nào (đã kiểm bằng `git grep`)" sai với `evidence_list.py`:
    `git grep` không thấy `artifacts/`, vì thư mục đó không được đưa vào git.
  - **Tệp ghi băm đó.** Băm trước khi sửa (`d5fa444a…`) có trong ba bản kê của các lần đo:
    - `artifacts/cwe78-js-flow/heldout/EXPECT.json`, được `FREEZE-2.sha256` chốt;
    - `artifacts/cwe78-js-flow/dev-check/`;
    - `artifacts/py-families/heldout/FREEZE-1.sha256`.

    Các bản kê đó ghi trạng thái lúc đo, như `backend/AGENTS.md` nói về bản kê. Việc sửa chỉ thêm, `v1` không đổi.
  - **Bản sao bền.** `evidence_list.py` chưa có trong git, nên bản đúng lúc đo được giữ ở
    `artifacts/cwe78-js-corroboration/pre-edit/` (`PRE-EDIT.sha256`).
  - **Hai tệp còn lại.** Băm trước khi sửa của `profile.py` và `families.py` không có trong bản kê nào.
- **Hồ sơ thành viên `command-injection-js-v0.2`:** cấu hình JavaScript của `v0.1`, chỉ đổi `review_list` thành
  `evidence-list-v2`. Gói truy vấn, bảng lời khẳng định, chính sách và bộ định vị là của `v0.1`, dùng theo tham chiếu.
  Manifest của `v0.1` không đổi.
- **Hồ sơ ghép `multi-cwe-v0.32`:** `multi-cwe-v0.28` với thành viên JS/TS của CWE-78 đổi thành
  `command-injection-js-v0.2`; mọi thành viên khác giữ manifest. Không đăng ký vào cấu hình, API hay form trước khi có
  kết quả đo.
- **Hiển thị:** cột `review_list`, số đếm, bộ lọc và lý do đã có từ bản xây Hướng A của CWE-89, nên không cần sửa giao
  diện. Lý do mới là chuỗi tự do, hợp với `ReviewListRead.reason`.
- **Kiểm thử:** ca tổng hợp cho từng dòng của bảng biên ở mục 3; v1 cho đúng kết quả cũ trên cùng đầu vào; lượt quét
  ghép qua tác vụ quét chạy với cả hai danh sách.
- **Nghiệm thu trên dữ liệu phát triển:** chạy chính hàm của sản phẩm trên các tệp `assessments.json` đã lưu của H4-JS
  (lượt của `v0.1`). Danh sách phải khớp bảng ở mục 4, mục cho mục. Không quét lại.

## 8. Cổng công cụ thứ tư (trên dữ liệu phát triển)

Chủ đề án chọn "A và thêm một cổng thứ 4" (29/11). Cổng hỏi: có công cụ phát hiện thứ tư nào tìm được ca mà cả ba công
cụ bỏ sót, mà không đưa nhiều mục sai lên danh sách rà không. Chỉ khi qua cổng, công cụ đó mới được xây vào hồ sơ và đo
trên H5-JS.

**Ca mục tiêu.** Trên bảng chính của hai tập phát triển có **18 ca** mà Semgrep, ESLint và CodeQL đều không tìm thấy:
10/30 ở H4-JS, 8/21 ở H3-JS. Trong đó 10 ca không danh sách nào của sản phẩm tìm thấy; 8 ca còn lại chỉ có luật dự án
hay truy vấn MCP tìm thấy (`artifacts/cwe78-js-corroboration/dev/missed_cases.txt`).

**Ứng viên.** Khảo sát 29/11. Giấy phép, phiên bản và khả năng phân tích liên tệp của ba ứng viên đầu đã kiểm lại trên
GitHub.

| Công cụ | Vì sao | Kết luận |
|---|---|---|
| **Opengrep 2.1.0** (nhánh mở của Semgrep, LGPL-2.1, 25/11/2026) | Bản miễn phí có lan truyền dữ liệu qua hàm và qua tệp, xuất SARIF; dùng được luật riêng lấy tham số của hàm được xuất ra làm nguồn, đúng chỗ CodeQL không thấy nguồn trong gói thư viện | ứng viên 1 |
| **Bearer CLI 2.1.3** (Elastic License 2.0, mã nguồn xem được nhưng không phải nguồn mở theo OSI) | Có sẵn luật chèn lệnh cho JS/TS, xuất SARIF; bản miễn phí chỉ phân tích trong một hàm (theo README, phân tích liên hàm chỉ có ở bản Pro) | ứng viên 2 |
| Graph.js (PLDI 2024) | Dựng riêng cho gói npm, nhưng kho không có giấy phép, chỉ đọc JS, cần Neo4j | không đưa vào sản phẩm |
| njsscan, ODGen, Jelly, FAST, Joern | Lần lượt: chỉ là luật Semgrep; không giấy phép và ngừng phát triển từ 2024; không phải công cụ tìm lỗi; không tìm thấy mã; đã có trong worker | loại |

**Cách chạy cổng.**
- Mỗi ứng viên chạy riêng trên snapshot trước vá đã lưu của H3-JS và H4-JS, trong ảnh worker, không mạng. Kết quả ghi
  vào thư mục mới, không động tới kết quả đã đo. Đây là dùng dữ liệu phát triển, như lần chạy thử truy vấn MCP trên
  H3-JS. Mã được quét không bao giờ được chạy.
- Luật Opengrep được viết theo danh sách lời gọi của bộ định vị v2 và các loại nguồn: tham số hàm được xuất ra,
  `process.argv`, yêu cầu HTTP, đầu vào công cụ MCP. Người viết luật **không mở mã của 18 ca mục tiêu**. Luật được băm
  trước lần chạy đầu tiên và có bộ ca tổng hợp riêng.
- Cảnh báo của ứng viên được đếm tại lời gọi chạy lệnh đã định vị, như bộ chấm của hai vòng trước. Mục mới chưa có
  nhãn do hai người đọc Codex gán độc lập, không thấy công cụ nào báo; lệch nhau thì có người thứ ba phân xử.
- Cảnh báo của ứng viên được coi là lời khẳng định luồng không kiểu audit. Vậy một mục chỉ ứng viên báo vẫn lên danh
  sách rà, và mục sai của nó được tính đủ.

**Tiêu chí, viết và băm trước lần chạy đầu tiên:**
- **G1:** ứng viên chạy riêng tìm được ít nhất 3 trong 18 ca mục tiêu.
- **G2:** danh sách rà v2 cộng ứng viên vẫn có ít mục an toàn hơn Semgrep và hơn ESLint, trên từng tập. Tức là ứng
  viên đưa thêm nhiều nhất 2 mục an toàn ở H4-JS và nhiều nhất 5 mục ở H3-JS.
- **G3:** ứng viên chạy xong mọi snapshot, mỗi snapshot dưới 600 giây.
- **Kết luận:**
  - Đúng cả ba: "qua". Ứng viên được xây vào hồ sơ thành viên `command-injection-js-v0.3` (v0.2 cộng công cụ thứ tư)
    và đo trên H5-JS.
  - Thiếu một điều nào: "dừng". H5-JS đo v0.2.
  - Cả hai ứng viên qua: lấy ứng viên tìm được nhiều ca mục tiêu hơn; bằng nhau thì lấy ứng viên ít mục an toàn hơn.
    Chỉ thêm một công cụ.
- Qua cổng chưa phải kết quả đo: hai tập đều đã dùng, và người viết luật đã thấy bảng số của chúng.

**Kết quả (29/11): cả hai ứng viên "dừng".** Báo cáo ở `artifacts/cwe78-js-corroboration/gate/GATE-RESULT.md`.

- Mọi thứ quyết định kết quả chốt băm lúc 06:28:02Z, trước lần chạy đầu: giao thức, bộ chạy, bộ chấm, luật, công cụ,
  mã ứng dụng và ảnh worker.
- Mỗi snapshot được mỗi công cụ quét đúng một lần.
- 18 ca mục tiêu có trần 13 với quy tắc đếm tại lời gọi đã định vị: 5 ca có vị trí lỗi không phải lời gọi đã định vị.

| Ứng viên | G1 | G2 (mục an toàn thêm) | G3 | Kết luận |
|---|---|---|---|---|
| Opengrep 2.1.0 | đúng: 6/18 | sai: H4-JS ít nhất 4, cả 4 trong `dist/` của `npm-agentic-flow` | sai: 5 snapshot quá 600 s, 1 bị dừng ở 442 s | dừng |
| Bearer 2.1.3 | sai: 2/18 | sai: H3-JS ít nhất 9 | sai: 1 snapshot lỗi (`invalid rule IDs`, chưa rõ nguyên nhân) | dừng |

- **Không gán nhãn mù cho 42 mục thêm chưa có nhãn** (`gate/DEVIATIONS.md`, GD1). Nhãn có sẵn đã làm G2 sai cho cả
  hai, nhãn mới chỉ cộng thêm mục an toàn, và G3 không dùng nhãn. Vì thế số mục an toàn trong bảng là cận dưới.
- **Mô tả, không phải tiêu chí.** Bảy ca khác nhau mà hai ứng viên tìm được đều đã có một danh sách khác của sản phẩm
  tìm thấy ở vòng đó (luật dự án hay truy vấn MCP). Không ứng viên nào tìm được ca nào trong 10 ca mà không danh sách
  nào tìm thấy.
- **Không cứu sau khi thấy kết quả.** Chạy lại với giới hạn dài hơn, bỏ `dist/` hay tính lại G2 đều là một cổng mới
  trên dữ liệu đã thấy lại. Một cổng như vậy cần chốt trước và cần chủ đề án đồng ý.

## 9. Đo trên tập mới H5-JS

- **Chọn dữ liệu (lớn hơn H4-JS, hai nguồn, cỡ chốt trước):**
  - **Nguồn A:** 60 advisory npm kế tiếp theo **cùng thứ tự băm** của H4-JS (từ chỗ H4-JS dừng), qua quy tắc 3.1–3.5
    của `artifacts/cwe78-js-flow/heldout/SELECTION.md`.
  - **Nguồn B:** mười advisory chưa từng được tải (`DOWNLOADS-B-part-2.md`), rồi đi tiếp cùng thứ tự băm của nguồn B
    tới khi có 50 advisory qua quy tắc 4.1–4.5, hoặc hết 300 lượt hỏi siêu dữ liệu.
  - **A0:** mọi advisory npm công bố từ 26/11.
  - Bảng chống trùng thêm mọi gói và kho của H4-JS.
  - Ước lượng theo hiệu suất của H4-JS (38 ca từ 40 advisory nguồn A; 3 ca từ 10 advisory nguồn B): khoảng 40 ca nguồn
    A và 15 ca nguồn B.
  - Quy tắc chọn được chốt băm trước khi lập danh sách. Chủ đề án duyệt danh sách tải trước khi tải bất kỳ tệp nào.
- **Kết luận chấm trên bảng chính gộp hai nguồn**, như H4-JS. Bảng tách theo nguồn được báo cáo kèm, không có ngưỡng,
  để kết quả trên nguồn A vẫn hiện rõ.
- **Công cụ để so** vẫn là Semgrep, ESLint, CodeQL, như từ H2. Công cụ thứ tư chạy riêng (nếu có) chỉ được mô tả.
- **Giao thức:** giữ nguyên văn tiêu chí của H4-JS; chỉ đổi danh sách được chấm thành danh sách rà của hồ sơ được đo
  (v0.2, hoặc v0.3 nếu qua cổng):
  - R1: danh sách có ít mục "An toàn" hơn công cụ đó;
  - R2: danh sách tìm được nhiều ca hơn công cụ đó;
  - "đạt" khi cả hai đúng với ít nhất hai trong ba công cụ; "đạt một phần" khi đúng với một;
  - "không đủ dữ liệu" khi bảng chính dưới 12 ca;
  - tiêu chí "không mất": danh sách rà cộng danh sách tham khảo chứa mọi vị trí lỗi mà danh sách rà hiện hành tìm thấy.
- **Danh sách được so:**
  - ba công cụ chạy riêng;
  - danh sách rà hiện hành (`v0.11`);
  - danh sách rà của hồ sơ được đo và danh sách tham khảo của nó.

  Mỗi snapshot được mỗi hồ sơ quét đúng một lần.
- **Sửa lỗi của H4-JS (D5):** bước dựng ca chạy chính phép kiểm tệp nén của ứng dụng. Ca nào ứng dụng không giải nén
  được bị loại trước lần chốt hai, không phải sau khi quét.
- **Dự đoán ghi trước:**
  - R1 đúng với Semgrep và ESLint;
  - với CodeQL có thể hòa;
  - R2 là phía dễ hỏng: mức hơn ESLint và CodeQL có thể chỉ một hai ca, hoặc không có. Công cụ thứ tư, nếu qua cổng,
    nhắm đúng phía này.
- **Người gán nhãn** không thấy bậc, danh sách hay kết quả công cụ nào. Gán nhãn chừng 55 ca tốn nhiều lượt Codex, nên
  chạy hai luồng một lúc như lần trước.

## 10. Điều chủ đề án quyết

Trước khi chạy cổng:

1. **Tải hai công cụ để thử:**
   - Opengrep 2.1.0, tệp `opengrep_linux_x86` (162 MB) từ trang phát hành của `opengrep/opengrep` trên GitHub, kèm tệp
     chữ ký;
   - Bearer CLI 2.1.3, tệp `bearer_2.1.3_linux_amd64.tar.gz` (18 MB) từ trang phát hành của `Bearer/bearer`.

   Bearer dùng Elastic License 2.0: dùng nội bộ cho đề án thì được, nhưng đó không phải giấy phép nguồn mở.
2. **Chạy công cụ mới trên snapshot đã lưu của H3-JS và H4-JS,** coi là dữ liệu phát triển. Kết quả đã đo không bị
   động tới.

Trước khi chốt giao thức H5-JS:

3. **So với một công cụ không có mục an toàn nào.** Đọc chữ "ít hơn" theo nghĩa hẹp thì không thể thắng CodeQL khi
   CodeQL có 0 mục an toàn; theo ngưỡng hai trong ba, khi đó phải thắng cả Semgrep lẫn ESLint. Giữ nguyên, hay coi "0
   bằng 0" là không thua? Tôi đề nghị giữ nguyên như H4-JS, để hai lần đo so được với nhau.
4. **Duyệt danh sách tải của H5-JS** (mục 9), khi danh sách đã lập:
   - nguồn A khoảng 60 gói npm, thường dưới 1 MB mỗi gói;
   - nguồn B tới 50 kho GitHub, cắt ở 50 MB mỗi kho, tổng nhiều khả năng dưới 1 GB.

## 11. Thứ tự

1. Duyệt thiết kế này và hai việc ở mục 10.1–10.2.
2. Cổng công cụ thứ tư (mục 8):
   - tải công cụ;
   - viết luật Opengrep, chốt tiêu chí cổng;
   - chạy, gán nhãn mục mới, chấm cổng.

   Song song với nó: xây v0.2 và nghiệm thu trên dữ liệu phát triển (mục 7).
3. Nếu qua cổng: xây v0.3 và nghiệm thu. Không áp dụng: cổng "dừng" ngày 29/11, nên H5-JS đo v0.2.
4. Chốt quy tắc chọn, lập danh sách, chủ đề án duyệt tải.
5. Chốt giao thức, tải, dựng ca (có phép kiểm tệp nén), gán nhãn vị trí, chốt lần hai.
6. Quét một lần, gán nhãn mục, chấm, báo cáo.
7. Nếu đạt: chủ đề án quyết đăng ký hồ sơ ghép vào API hay form.
