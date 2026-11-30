# CWE-78 Python: thắng Bandit về số ca và thắng Semgrep về mục sai (hai hướng)

**Trạng thái (2026-11-30): đã xây và qua cổng phát triển** với `command-injection-py-v0.1` /
`multi-cwe-v0.33`. Theo quyết định 30/11, thành viên hiện tại là `command-injection-py-v0.2` /
`multi-cwe-v0.34` (B2 sang tham khảo), chưa đăng ký vào ứng dụng. H6-Py đã hoàn tất danh sách
metadata; kết luận theo quy tắc đã chốt là **"không đủ dữ liệu"**, trước khi tải hay quét.
Khảo sát nguồn mới ngày 30/11 đã hoàn tất, chỉ đếm siêu dữ liệu, chưa chọn ca, chưa quét.
Ước lượng 6–9 ca tiềm năng, dưới ngưỡng 12; theo điều kiện khi duyệt tải OSV, đo trên dữ liệu
mới dừng ở đây. CWE-78 Python chỉ giữ bằng chứng trên dữ liệu phát triển (cổng 36 snapshot).
Phê duyệt dữ liệu phát triển: `artifacts/cwe78-py-both/APPROVAL.txt`.

- Ngày 29/11, chủ đề án yêu cầu "tiếp tục phát triển python 78 để đạt yêu cầu", rồi chọn "cả hai" hướng.
- Mọi con số dưới đây đọc lại từ kết quả quét và nhãn đã lưu của các tập đã dùng, nên là số phát triển, không phải
  kết quả đo.

## 1. Vì sao

Theo cách đọc hai yêu cầu của chủ đề án (24/11: hơn một số công cụ tiêu biểu, so từng công cụ một, không công cụ nào
phủ quyết), CWE-78 Python **chưa thắng công cụ nào ở cả hai yêu cầu cùng lúc**. Hai tập kiểm đã đo
(`artifacts/cwe78-scope/per-tool.json`, Chương 3 mục 3.3.23):

| So với | Yêu cầu 1 (mục sai đã xác nhận) | Yêu cầu 2 (số ca) |
|---|---|---|
| Bandit | hơn: 33 so với 67; 25 so với 62 | bằng: 8 = 8; 10 = 10 |
| Semgrep | kém: 33 so với 1; 25 so với 4 | hơn: 8 so với 1; 10 so với 6 |
| CodeQL | kém (CodeQL có 0 mục sai) | hơn: 8 so với 2; 10 so với 2 |

Hai chỗ có thể lật:

- **So với Bandit, yêu cầu 2.** Pipeline đã ít mục sai hơn Bandit, nên chỉ cần thêm ca mà Bandit bỏ sót. Trên ba tập đã
  dùng có 7/36 ca mà cả ba công cụ cùng bỏ sót (`docs/plans/pipeline-v2.md` mục 12.2).
- **So với Semgrep, yêu cầu 1.** Pipeline đã nhiều ca hơn Semgrep, nên chỉ cần danh sách rà sạch hơn Semgrep. Cách làm
  giống hướng A của JS/TS: chỉ giữ mục có công cụ thứ hai hay một truy vấn có luồng dữ liệu xác nhận.

## 2. Mục tiêu, không phải mục tiêu, điều phải tránh

**Mục tiêu.** Một thành viên CWE-78 Python mới, đo một lần trên tập Python mới:

- danh sách đầy đủ (danh sách rà cộng danh sách tham khảo) thắng Bandit ở cả hai yêu cầu;
- danh sách rà thắng Semgrep ở cả hai yêu cầu.

**Không phải mục tiêu.**

- Thắng CodeQL ở yêu cầu 1: CodeQL có 0 mục sai trên cả hai tập, nên "ít hơn" theo nghĩa hẹp là không thể.
- Đổi chế độ quét của form trước khi đo.
- Quy tắc gạn mới. Không mục nào bị gạn thêm; chỉ thêm phát hiện và chia danh sách.

**Điều phải tránh.**

- Trình bày luật viết từ chính 7 ca bị bỏ sót như một kết quả. Chỉ phép đo trên tập mới mới là kết quả.
- Mất ca mà không nói: mọi ca rời danh sách rà phải còn ở danh sách tham khảo và được đếm.
- Sửa phiên bản đã đo (`command-injection-v0.7` đến `v0.12`, các module đã băm): thay đổi hành vi chỉ ở phiên bản mới.
- Quét lại tập đã dùng.

## 3. Các phương án đã xét

| Phương án | Nội dung | Kết quả |
|---|---|---|
| **Hướng 1: việc B** của lộ trình 24/11 | Thêm phát hiện cho ca mọi công cụ bỏ sót: lời gọi tiến trình ngoài `subprocess`/`os` (B1) và nơi gọi hàm bọc của dự án (B2) | **Chọn** |
| **Hướng 2: danh sách rà cần xác nhận** | Như `evidence-list-v2` của JS/TS, viết riêng cho Python | **Chọn** |
| Hướng 2 theo đúng `evidence-list-v2` (cả điều kiện bậc P1/P2) | — | Loại: mục Python phần lớn ở P3 (tập 24/11: 156/202 mục), nên gần như cả danh sách sang tham khảo |
| Quy tắc gạn mới (việc C) | Gạn thêm mục sai bằng chứng minh hằng | Chưa làm: theo mục 12.3 chỉ với tới khoảng 7 mục ở 2–3 kho, và không giúp thắng công cụ nào |

Chủ đề án chọn **cả hai hướng** (29/11).

## 4. Số phát triển

**Hướng 2, phát lại trên hai tập có nhãn** (`artifacts/cwe78-py-both/dev/REPLAY.md`).

- **Biến thể V-tools:** giữ mục có cảnh báo của ít nhất hai công cụ, hoặc có cảnh báo của một truy vấn CodeQL chuẩn cho
  CWE-78.
- **Đã bỏ phạm vi mã kiểm thử khỏi mọi danh sách**, như mục 3.3.23 của Chương 3.

| Tập | Danh sách | Ca | Mục sai | So với Semgrep | So với CodeQL | So với Bandit |
|---|---|---:|---:|---|---|---|
| NVD 23/11 (`v0.7`) | đầy đủ | 8 | 29 | R2 | R2 | R1 |
| | **V-tools** | 3 | 1 | R2; R1 hòa 1 = 1 | R2 | R1 |
| NVD-2 24/11 (`v0.7`, `v0.8`) | đầy đủ | 10 | 18 / 15 | R2 | R2 | R1 |
| | **V-tools** | 7 | 0 | **cả hai** | R2; R1 hòa 0 = 0 | R1 |

- Semgrep: 1 ca, 1 mục sai (23/11); 6 ca, 1 mục sai (24/11). CodeQL: 2 ca, 0 mục sai ở cả hai.
- V-tools bỏ đúng các ca chỉ Bandit tìm thấy: 5 ca ở tập 23/11, 3 ca ở tập 24/11.
- Không tính được biến thể theo trường `finding_evidence`, vì bản thẩm định đã lưu của Python không có trường đó.
- Nhãn là cận dưới: V-tools có 11 và 6 mục chưa gán nhãn.

**Hướng 1, căn cứ** (mục 12.2 của `pipeline-v2.md`): 7/36 ca mọi công cụ bỏ sót trên ba tập đã dùng.

- **B1, 4 ca:** `asyncio.create_subprocess_shell` (browsertrix), `pexpect.spawn` (ajenti), `anyio.open_process`
  (claude-agent-sdk-python), `anyio.run_process` (prefect).
- **B2, 3 ca:** hàm bọc `run` (OpenHands), `exec_cmd` (modoboa), `Cmd.onetime_shell` (openvpn-cms-flask). Công cụ báo
  trong thân hàm bọc, không báo ở nơi gọi có dữ liệu ngoài.
- Luật sẽ viết **sau khi đã thấy** 7 ca này. Vì vậy cổng trên dữ liệu phát triển (mục 6) chỉ kiểm điều kiện cần.

## 5. Thứ sẽ xây

Mọi thay đổi đều thêm, không sửa thứ đã đo.

1. **B1, điểm thực thi mới.**
   - Một phiên bản mới của bộ định vị Python, chọn bằng khóa cấu hình. Bộ định vị hiện tại (`app/triage/sinks_python.py`)
     đã bị các phép đo băm, nên giữ nguyên.
   - Phiên bản mới nhận thêm `pexpect.spawn`, `pexpect.run`, `pexpect.popen_spawn.PopenSpawn`, `anyio.run_process` và
     `anyio.open_process`. `asyncio.create_subprocess_shell` đã được nhận sẵn.
   - Thêm luật Semgrep của dự án (`rules/semgrep/command-injection-py-v0.1/`) báo các lời gọi đó khi lệnh hay đối số
     không phải hằng. Mỗi luật là một lời khẳng định kiểu audit trong bảng lời khẳng định mới (v4 cộng các luật này).
   - Không thêm quy tắc gạn: mục của các lời gọi này chỉ có thể được giữ.
2. **B2, nơi gọi hàm bọc.**
   - Một truy vấn CodeQL của dự án (`st/cwe-78-py/wrapper-call-site`, trong một gói ghim theo băm như gói MCP của JS/TS).
     Nó báo mỗi nơi gọi một hàm của dự án mà tham số đi thẳng vào lệnh của một lời gọi chạy lệnh, khi đối số ở nơi gọi
     đó không phải hằng.
   - Ở v0.1 nó là lời khẳng định luồng không kiểu audit, nguồn "không rõ"; v0.2 đổi riêng lời
     khẳng định B2 thành audit theo quyết định 30/11 (mục 5.2).
   - Đây là cách làm tôi chọn, vì CodeQL giải được lời gọi qua tệp. Người xây có thể đổi sang cách khác nếu có lý do,
     nhưng phải ghi lại.
3. **Danh sách rà cần xác nhận cho Python** (`evidence-list-py-v1`).
   - Một mục còn đang rà ở danh sách rà khi nó có cảnh báo của ít nhất hai công cụ khác nhau, hoặc có cảnh báo của một
     truy vấn có luồng dữ liệu không kiểu audit (truy vấn CodeQL chuẩn cho CWE-78; ở v0.1 còn có B2). Mọi mục khác
     ở danh sách tham khảo, kèm lý do.
   - **Không có điều kiện bậc**, khác `v2` của JS/TS.
   - Lượt quét không hoàn tất thì giữ mọi mục ở danh sách rà, như `v2`.
   - Thiếu dữ liệu để quyết thì coi là chưa được xác nhận.
   - `profile.REVIEW_LIST_LANGUAGE_OF` ghim py-v1 chỉ cho Python; v1/v2 vẫn chỉ cho JavaScript.
4. **Hồ sơ.**
   - Thành viên `command-injection-py-v0.1`, chỉ Python: cấu hình Python của `command-injection-v0.9` (có phạm vi rà và
     G8), cộng ba thứ trên.
   - Hồ sơ ghép `multi-cwe-v0.33`: `multi-cwe-v0.32` với thành viên CWE-78 Python đổi thành `command-injection-py-v0.1`.
     JS/TS vẫn là `command-injection-js-v0.2`.
   - Chưa đăng ký vào ứng dụng trước khi đo.
5. **Kiểm thử:** ca tổng hợp cho từng lời gọi mới, cho nơi gọi hằng và không hằng của hàm bọc, cho từng dòng của quy tắc
   danh sách, và lượt quét ghép qua tác vụ quét như các vòng trước.

### 5.1. Quyết định của người viết (sau lượt đọc của người xây)

Các điểm dưới đây là quyết định của tôi, ghi để chủ đề án soát; không điểm nào đổi điều chủ đề án đã chọn.

- **"Công cụ" nghĩa là gì.** Có ba công cụ: CodeQL, Semgrep, Bandit. Luật Semgrep của dự án (B1) tính là Semgrep; truy
  vấn CodeQL của dự án (B2) tính là CodeQL.
  - Một lời gọi B1 mà Bandit cũng báo có hai công cụ, nên ở danh sách rà. Nếu chỉ luật B1 báo, nó ở danh sách tham khảo.
  - Ở v0.1, B2 là lời khẳng định luồng không kiểu audit nên một mình nó đủ đưa mục vào danh sách rà.
    Quyết định 30/11 thay riêng điều này bằng audit trong v0.2; B2-only sang tham khảo.
  - Đơn vị đếm là một dòng của một tệp, như bộ chấm của H4-JS và H5-JS.
- **R1, R2 cho từng danh sách:** đúng như H5-JS, theo nghĩa hẹp, trên cùng phạm vi tệp.
  - LT so với Bandit: R1 đúng khi LT có ít mục "An toàn" hơn danh sách của Bandit; R2 đúng khi LT tìm nhiều ca hơn. Nếu
    B1, B2 không tìm được ca nào Bandit bỏ sót, R2 là hòa (sai) và được báo đúng như vậy.
  - L được phép mất ca so với LT. Ca mất chỉ hiện qua R2 và qua bảng "ca rời L"; tiêu chí K chỉ xét LT so với P0.
- **Không nhiễm từ 7 ca đã thấy.** Kho của 7 ca, và mọi kho của các tập đã dùng, bị loại khỏi H6-Py qua phép kiểm chống
  trùng. Luật B1, truy vấn B2, quy tắc danh sách và hai hồ sơ được xây xong, qua cổng và chốt băm trong lần chốt đầu của
  H6-Py, **trước khi lập danh sách**.
- **Tập quá nhỏ.** Nếu sau khi gán nhãn vị trí, bảng chính dưới 12 ca, thì được đi tiếp theo một thứ tự nguồn ghi sẵn
  trong quy tắc chọn, **trước khi quét bất kỳ ca nào**. Mỗi lần tải thêm cần chủ đề án duyệt. Nếu vẫn dưới 12 ca, kết
  luận là "không đủ dữ liệu", không đổi tiêu chí.
- **Không đổi gì khác.** Chấp nhận danh sách Python qua `REVIEW_LIST_LANGUAGE_OF` chỉ áp cho cấu hình có khóa danh sách. Các
  thành viên khác, kể cả CWE-89 Python với `bandit-base-list-v1`, phải giữ nguyên từng byte kết quả: mọi tệp golden và bộ
  kiểm thử hiện có phải đạt.
- **Chế độ quét.** Thành viên Python chạy cả ba công cụ, như `command-injection-v0.9`, nên hai danh sách đều tính được.
  `multi-cwe-v0.33` dùng thành viên đó trong cấu hình của chế độ quét thường.

### 5.2. Đã xây và quyết định phiên bản ngày 30/11

Đã xây `sinks_python_v2` (khóa `python-sinks-v2`), ba luật B1
`st-py-asyncio-shell`, `st-py-pexpect`, `st-py-anyio-process`, gói CodeQL B2
`command-injection-wrapper-py-v0.1` và `evidence-list-py-v1`. Hai thành viên v0.1/v0.2 chỉ
có Python; hai composite v0.33/v0.34 giữ JS/TS ở `command-injection-js-v0.2` và giữ phạm vi
`languages: ["python"]` cho thành viên Python. Tất cả vẫn chưa đăng ký.

Cổng v0.1 đọc đủ 36/36 lượt (30 completed, 6 partial): **đạt**, B1_located **4/4**,
B1_added **33/36 = 0,917**, B2_located **3/3**, B2_added **30 ≤ 76**, không mục có nhãn
bị filtered. Kết quả và băm đã khóa tại
[`GATE-RESULT.md`](../../artifacts/cwe78-py-both/gate/GATE-RESULT.md), `RESULT.sha256`.
Đây chỉ là điều kiện cần trên dữ liệu phát triển, không phải kết quả độc lập.

Trên 30 lượt completed, 244/341 mục ở danh sách rà chỉ có B2. Chủ đề án quyết định ngày
30/11 đưa chúng sang tham khảo bằng thành viên **v0.2**: chỉ đổi claim B2 thành
`claim_family: "audit"`, `audit_oriented: true`; cấu hình chỉ đổi tên và mục đích. B2 vẫn
đóng góp vào LT. Không đổi luật, gói, locator, lọc hay phạm vi; không sửa profile v0.1/v0.33.

Phép tính ngoại tuyến từ summary đã lưu cho thấy **0/264 mục chứa B2 có `sink_span`**,
nên G2/G8 không thể tác động lên B2 ở dữ liệu cổng này; disposition chuyển tiếp nguyên vẹn.
Danh sách 30 lượt completed đổi **341 review / 360 reference → 97 / 604**; sáu lượt partial
vẫn giữ mọi mục đang rà trên review. 244 mục thuộc **18 kho completed**; con số 20 kho
của lượt rà trước tính cả hai kho partial. Xem
[`V0.2-NOTE.md`](../../artifacts/cwe78-py-both/gate/V0.2-NOTE.md) và `v02_carryover.py`.
Tiêu chí cổng đếm disposition, không đếm danh sách, nên located/added không đổi.

H6 chốt quy tắc chọn lúc 2026-11-29T16:26:45Z nhưng thiếu ghim thành viên; cổng đã ghim
mọi tệp v0.1 lúc 15:50:10Z, trước yêu cầu listing đầu tiên lúc 16:38Z. V0.2 được quyết
định sau khi listing bắt đầu, chỉ trên dữ liệu phát triển; chưa ai mở candidates hay câu
trả lời metadata cho quyết định này. Ghim bổ sung `MEMBER.sha256` và
[`DEVIATIONS.md`](../../artifacts/cwe78-py-h6/DEVIATIONS.md) ghi rõ D1/D2, không viết lại selection.
Byte module trước các chỉnh sửa opt-in được bảo toàn ở
[`pre-edit/`](../../artifacts/cwe78-py-both/pre-edit/) và
[`DEVIATIONS.md`](../../artifacts/cwe78-py-both/DEVIATIONS.md).

### 5.3. Kết quả lập danh sách H6-Py

Danh sách metadata hoàn tất lúc **2026-11-29T17:39:24Z**: đã xét **8 650 advisory**,
nhiều nhất **4 ca đủ điều kiện** (A 3, B 1, A0 0). Nguồn A đã xét hết **90/90**, nên
lượt mở rộng một lần đã đăng ký trước không thêm được ca nào. Bảng chính không thể đạt
12 ca; kết luận theo quy tắc đã chốt là **"không đủ dữ liệu"**, biết trước khi tải hay
quét bất kỳ ca nào. **Không tải gì, không quét gì.** Xem
[`LISTING-RESULT.md`](../../artifacts/cwe78-py-h6/LISTING-RESULT.md).

Lỗi kiểm trùng để `roxy-wi/roxy-wi` lọt qua dù đề án đã dùng kho này dưới tên cũ
`hap-wi/roxy-wi`; lỗi chưa sửa trong script đã chốt và không đổi kết luận. D3: lượt
lập danh sách chạy với `SSL_CERT_FILE` trỏ tới gói chứng chỉ của certifi vì kho chứng
chỉ Windows thiếu chứng chỉ gốc mới của GitHub; xem
[`DEVIATIONS.md`](../../artifacts/cwe78-py-h6/DEVIATIONS.md).

CWE-78 Python vì vậy chỉ có bằng chứng trên dữ liệu phát triển: cổng trên 36 snapshot,
danh sách v0.2 có **97 review / 604 reference trên 30 lượt completed**.

### 5.4. Kết quả khảo sát nguồn mới ngày 2026-11-30

Theo yêu cầu của chủ đề án ngày 2026-11-30, khảo sát chỉ đếm siêu dữ liệu, chưa chọn ca,
chưa quét. Các advisory H6 đã loại có chỉ dấu Python còn 35, trong đó 2 có bản vá xác định
được; pip CWE-88 đã duyệt còn 0; tìm từ khóa NVD với commit GitHub trong kho Python còn
10, khoảng 2–4 ca chèn lệnh hệ điều hành theo mô tả. Bản xuất PyPI của OSV đã tải với sự
đồng ý của chủ đề án, 38 353 940 byte, thêm nhiều nhất 1 ứng viên mới.

Cùng 3 ca A đủ điều kiện của H6-Py, người điều phối ước lượng khoảng **6–9 ca tiềm năng**
trước khi dựng và gán nhãn, dưới ngưỡng tối thiểu 12. Theo điều kiện đã nêu khi chủ đề án
duyệt tải, **đo trên dữ liệu mới cho CWE-78 Python dừng ở đây**. Chỉ giữ bằng chứng trên
dữ liệu phát triển (cổng 36 snapshot; thành viên v0.2 chưa đăng ký).
Xem [kết quả khảo sát](../../artifacts/cwe78-py-survey/READING.md).

## 6. Cổng trên dữ liệu phát triển (trước khi đo)

Ngưỡng của B1 và B2 lấy nguyên văn mục 12.4 của `pipeline-v2.md`, đã ghi từ 24/11.

- **B1:** báo đúng vị trí có nhãn ở ít nhất 3/4 ca, và thêm không quá 3 mục rà mỗi kho, tính trung bình trên 36 kho,
  sau khi sổ lý do và phạm vi rà đã áp dụng.
- **B2:** có mục rà ở nơi gọi có nhãn của ít nhất 2/3 ca. Tổng số mục rà của ba kho đó không tăng quá số nơi gọi có đối
  số không phải hằng. Không nơi gọi có nhãn nào bị bác bỏ.
- Phần nào không qua cổng thì bỏ khỏi thành viên và ghi lại, không nới ngưỡng. Hướng 2 không có cổng riêng: số của nó
  ở mục 4 đã được thấy, nên chỉ phép đo mới kiểm được nó.

## 7. Đo trên tập mới H6-Py

**Chọn dữ liệu** (quy tắc chốt băm trước khi lập danh sách; chủ đề án duyệt danh sách tải trước khi tải):

- **Nguồn A:** advisory pip đã duyệt, CWE-78/77, không nêu commit vá (93 advisory hôm nay). Quét bản mới nhất còn lỗi
  trên PyPI; bản vá, nếu có, chỉ để người gán nhãn so hai phiên bản. Cách làm như nguồn A của H4-JS.
- **Nguồn B:** advisory chưa duyệt, CWE-78/77, có đúng một commit vá, ở kho có ngôn ngữ chính là Python.
- **Nguồn A0:** advisory pip đã duyệt có commit, công bố sau lượt lấy danh sách của E9 ngày 20/11.
- **Không trùng dữ liệu của đề án,** theo cách kiểm của H5-JS. Ngày 20/11, 132 trong 218 advisory pip đã bị loại vì lý
  do này, nên số ca có thể ít.

**Các danh sách được so:**

- ba công cụ chạy riêng (C, S, B);
- danh sách rà hiện hành (P0, `command-injection-v0.9` trong `multi-cwe-v0.26`);
- danh sách rà mới (L) và danh sách đầy đủ (LT = L cộng danh sách tham khảo) của `multi-cwe-v0.34`
  với thành viên Python v0.2, thay v0.33 theo quyết định 30/11 và sai lệch D2 đã công bố.

**Tiêu chí** (giữ nguyên văn H4-JS và H5-JS: V, N, I, K, R1, R2, nghĩa hẹp, "đạt" khi đạt so với ít nhất hai trong ba
công cụ):

- **Hai kết luận ghi trước, độc lập:** một cho L, một cho LT. Không danh sách nào được chọn sau khi thấy số.
- **Không mất (K):** mọi vị trí có nhãn mà P0 tìm thấy phải nằm trong LT.
- **Báo cáo kèm:** ca chỉ B1 hay B2 tìm thấy; ca rời L sang danh sách tham khảo; tách theo nguồn.

**Dự đoán ghi trước:**

- LT thắng Bandit ở cả hai yêu cầu chỉ khi B1 hay B2 tìm được ít nhất một ca Bandit bỏ sót; nếu không thì R2 bằng.
- L thắng Semgrep: khả dĩ (tập 24/11 thắng, tập 23/11 hòa R1).
- Không danh sách nào thắng CodeQL ở yêu cầu 1.
- Vậy kết luận khả dĩ nhất cho mỗi danh sách là "đạt một phần": LT so với Bandit, L so với Semgrep.

## 8. Giới hạn biết trước

- Luật của B1 và B2 viết từ chính các ca đã thấy.
- Tập mới có thể dưới 12 ca trong bảng chính. Khi đó kết luận là "không đủ dữ liệu".
- Nguồn A không có bản vá của bên bảo trì, nên vị trí lỗi phải gán từ advisory và từ phần khác nhau giữa hai phiên bản.
- Nhãn do trợ lý AI gán. Người điều phối cũng là bên xây hồ sơ.
- Hai danh sách có hai kết luận. Đó là thiết kế có chủ đích (danh sách rà để đọc trước, danh sách đầy đủ để không bỏ
  sót), không phải chọn danh sách theo kết quả, và được ghi trước khi đo.

### 8.1. Giới hạn đã biết — phải ghi trước trong giao thức H6

Các mục dưới đây chỉ công bố, không sửa hành vi trong đợt cuối:

Trong v0.2, một đơn vị chỉ B2 tại lời gọi đã định vị sẽ chuyển từ P2 (quyết định D30)
sang P3 (D40) vì tier đọc họ claim; disposition không đổi (mọi cảnh báo CodeQL đều là
flow claim khi phân xử, `adjudicate.py` khoảng dòng 768); dữ liệu phát triển không có
đơn vị như vậy; các danh sách không dùng tier.

- Locator v2 có thể `RecursionError` ở biểu thức lồng sâu mà v1 vẫn phân tích được
  (ví dụ chuỗi 600 toán hạng); cơ chế an toàn đánh dấu tệp unparsed và lượt chạy partial.
  **Đăng ký trước cho H6:** kiểm tra ngoại tuyến theo từng snapshot rằng v1/v2 báo cùng
  tập tệp unparsed; ghi mọi chênh lệch và ảnh hưởng đến partial, không sửa locator hay
  thay mẫu sau khi thấy kết quả. Không thực thi nguồn được kiểm tra.
- Mọi đơn vị B1 có `role_unresolved`: `reconcile.py` đã ghim chưa biết các sink kind B1.
  Lời gọi vẫn được định vị; không suy diễn thành bằng chứng gạn.
- `try/except ImportError` có phép gán dự phòng làm tên import bị shadow, mất định vị.
- Import ở thân lớp có thể rò vào phạm vi phương thức, định vị thừa.
- Decorator, đối số mặc định và lớp cơ sở được xét trong phạm vi bên trong, có thể sai shadowing.
- B1 chưa phủ các dạng `asyncio.subprocess.*`.
- B1 Semgrep báo cả `f"ls"` không có placeholder. Ngược lại B2 không báo `run(f"ls")`;
  câu README gói B2 về f-string chỉ đúng khi có phần không hằng (đính chính ở README cấp trên).
- B2 chưa theo lệnh ở `subprocess.run(["sh", "-c", cmd])`.
- Self-call dạng `f(*[args])` bị loại khỏi B2.
- Hai lời gọi trên cùng một dòng tạo hai kết quả B2 riêng.

Đính chính thông điệp đã ghim: luật `st-py-pexpect` có kiểm tra `args`, nhưng message
không nhắc `args`. Không sửa byte luật/message hay README gói đã ghim trong đợt này.

## 9. Điều chủ đề án quyết

1. Duyệt bản thiết kế này: hai kết luận cho hai danh sách, và các nguồn dữ liệu ở mục 7.
2. **Dùng snapshot đã lưu của ba tập Python đã dùng làm dữ liệu phát triển cho cổng B1, B2.**
   - Phạm vi là 36 kho của các tập 20/11, 23/11 và 24/11. Cổng cần chạy bộ định vị mới, luật B1 và truy vấn B2 (tức là
     dựng lại cơ sở dữ liệu CodeQL) trên các snapshot đó.
   - Không chấm lại kết luận nào của các tập đó. Đây là cách đã được duyệt cho cổng công cụ thứ tư của JS/TS trên H3-JS
     và H4-JS.
   - Không duyệt thì cổng B1, B2 chỉ chạy được trên ca tổng hợp.
3. Sau khi lập danh sách: duyệt tải.
4. Sau phép đo: đăng ký hồ sơ vào ứng dụng hay không.

## 10. Thứ tự

1. Duyệt thiết kế.
2. Xây B1, B2, danh sách Python, hai hồ sơ; nghiệm thu trên dữ liệu phát triển; chạy cổng B1, B2.
3. Chốt quy tắc chọn, lập danh sách, chủ đề án duyệt tải.
4. Chốt giao thức, tải, dựng ca, gán nhãn vị trí, chốt lần hai.
5. Quét một lần, gán nhãn mục, chấm, báo cáo.
