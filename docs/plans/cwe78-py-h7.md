# CWE-78 Python: đo trên tập thật gộp H7-Py và tập cấy H7-Inj

**Trạng thái (2026-11-30): đang tiến hành, chưa quét gì.** Chủ đề án đã đồng ý phương án A và kế hoạch (kể cả quét
lại 36 snapshot phát triển cho cổng v2); token GitHub đã kiểm (tệp ngoài kho mã). Mục 5.1 ghi các quyết định của người
viết sau lượt đọc của người xây.

- Đã làm: cổng v2 trên 36 snapshot phát triển; quy tắc chọn H7-Inj đã chốt; thành viên `command-injection-py-v0.3` và
  `multi-cwe-v0.35` (chưa đăng ký); bản tải phần 1.
- Thư mục đo `artifacts/cwe78-py-h7/measure/` đã dựng và đã được rà. **FREEZE-1 lấy ngày 30/11 (489 tệp)**, trước mọi
  nhãn vị trí; giao thức nằm ở `artifacts/cwe78-py-h7/measure/PROTOCOL.md`.
- H7-Py phần 1 (16 ca) đã gán nhãn vị trí: **11 ca xác nhận, 26 vị trí**, dưới ngưỡng 12, nên chờ phần 2 từ danh sách S3
  để đủ ngưỡng.
- **Chưa có lượt quét nào chạy và chưa có kết quả.** Kết quả H7-Inj, khi có, ghi là "trên lỗi cấy".

- Ngày 30/11 chủ đề án yêu cầu "tiếp tục tập trung vào 78 để đạt, tìm mọi cách", chấp nhận cả bốn nguồn dữ liệu (commit
  vá không có advisory, 6–9 ca đã biết, bộ dữ liệu nghiên cứu, lỗ hổng cấy vào mã thật) và chọn cách A: một tập thật gộp
  có ngưỡng 12, một tập cấy báo riêng, và thành viên v0.3.
- Nền: `docs/plans/cwe78-py-both.md` (thành viên v0.2 đã qua cổng trên 36 snapshot phát triển; H6-Py "không đủ dữ
  liệu"; khảo sát nguồn trong `artifacts/cwe78-py-survey/READING.md`).

## 1. Vì sao

CWE-78 Python có công cụ đã qua cổng phát triển nhưng chưa có phép đo trên dữ liệu mới. Advisory công khai (GHSA, NVD,
OSV) chỉ còn khoảng 6–9 ca chưa dùng. Hai nguồn chưa khai thác có thể cho đủ ca: commit vá không gắn advisory (tìm trên
GitHub) và các bộ dữ liệu nghiên cứu được xây từ commit thay vì từ CVE (VUDENC, PyVul).

## 2. Mục tiêu, không phải mục tiêu, điều phải tránh

- **Mục tiêu:** một kết luận ghi trước trên dữ liệu thật mới (H7-Py, ít nhất 12 ca sau khi gán nhãn vị trí), riêng cho L
  (danh sách rà) và LT (L cộng danh sách tham khảo), theo đúng tiêu chí của H4-JS/H5-JS (V, N, I, K, R1, R2; "đạt" khi
  thắng ít nhất hai trong ba công cụ). Một kết luận phụ trên H7-Inj.
- **Không phải mục tiêu:** đăng ký thành viên vào ứng dụng (quyết định sau khi đo); sửa tiêu chí; đo lại bất kỳ tập nào
  đã dùng.
- **Phải tránh:** trùng dữ liệu (kể cả kho đổi tên, lỗi của H6); chọn hay sửa quy tắc sau khi thấy kết quả quét; tính
  kết quả của tập cấy là "đạt trên dữ liệu thật"; đưa ca "sửa lặng lẽ" không phải lỗ hổng vào bảng.

## 3. Các phương án đã xét

| Phương án | Đánh đổi | Chọn |
|---|---|---|
| **A. Một tập thật gộp + một tập cấy riêng + thành viên v0.3** | Một kết luận chính có nghĩa; nhiều việc nhất | **Chọn** (chủ đề án, 30/11) |
| B. Mỗi nguồn một tập, một kết luận | Rõ nguồn, nhưng mỗi tập nhỏ, dễ "không đủ dữ liệu" | Không |
| C. Tập cấy trước | Có số nhanh, nhưng giá trị thấp nhất cho đề án | Không |

## 4. Thành viên v0.3 (xây trước khi chốt H7)

`profiles/command-injection-py-v0.3/` và `profiles/multi-cwe-v0.35/` (chưa đăng ký): v0.2 với hai thay đổi, mỗi thay
đổi là một khóa mới, nên v0.1 và v0.2 giữ nguyên từng byte.

1. **Bộ định vị `python-sinks-v3`:** cùng kết quả với `python-sinks-v2` trên mọi tệp v2 đọc được, nhưng duyệt cây không
   đệ quy, nên không còn `RecursionError` trên biểu thức lồng sâu (mục 8.1 của thiết kế trước). Nghiệm thu: so v2 và v3
   trên mọi tệp `.py` của 36 snapshot phát triển (chỉ đọc mã như dữ liệu): bản ghi giống hệt ở mọi tệp v2 đọc được; tập
   tệp v3 không đọc được bằng tập tệp v1 không đọc được.
2. **Danh sách `evidence-list-py-v2`, tách theo tệp:** v1 giữ mọi mục trên danh sách rà khi lượt quét không hoàn tất,
   nên chỉ một tệp Python 2 là danh sách mất tác dụng trên cả kho (6/36 kho phát triển). v2:
   - một bước `failed` hay thiếu bước (không tính bước vắng theo thiết kế): mọi mục giữ trên danh sách rà, như v1;
   - CodeQL `partial`: mọi mục giữ trên danh sách rà (CodeQL phân tích cả chương trình, nên thiếu một tệp có thể làm
     mất luồng ở tệp khác);
   - còn lại (chỉ bộ định vị, Semgrep hay Bandit `partial`): mục nằm trong tệp bộ định vị không đọc được hoặc tệp một
     bước `partial` nêu là chưa phân tích thì giữ trên danh sách rà, câu lý do riêng; mọi mục khác theo quy tắc xác nhận
     của v1 (hai công cụ trở lên, hoặc một luồng không kiểu audit).
3. B2 vẫn là audit như v0.2.

**Cổng v2 trên 36 snapshot phát triển** (cần chủ đề án duyệt quét lại, mục 9): chạy v0.3 một lần trong ảnh worker đã
ghim, khung cổng mới trong thư mục mới (khung cũ và kết quả cũ không đụng tới). Tiêu chí ghi trước:
- mọi đơn vị có disposition giống v0.2 (so với kết quả cổng đã lưu, theo vị trí và luật);
- năm tiêu chí B1/B2 của cổng 1, đọc lại trên kết quả mới, vẫn đạt;
- nghiệm thu bộ định vị ở mục 4.1;
- thông tin, không phải tiêu chí: số mục danh sách chuyển sang tham khảo trên 6 lượt `partial`.
Phần nào không đạt thì bỏ khỏi v0.3 (quay về hành vi của v0.2 cho phần đó) và ghi lại.

## 5. H7-Py: tập thật gộp

**Ba nguồn, xét theo thứ tự S1, S2, S3; mỗi kho hay gói nhiều nhất một ca, ca đầu tiên theo thứ tự thắng.**

- **S1 — ca đã biết:** 3 ca A đã qua quy tắc của H6-Py (`jw.util`, `terminal-controller`, `utcp-cli`), cộng các mục của
  khảo sát 30/11 qua một quy tắc viết lại từ dữ liệu đã lưu (`SURVEY.json`, `OSV-COUNT.json`): có commit vá GitHub đủ 40
  hex hay bản vá trên PyPI, kho có dấu hiệu Python mạnh, và hoặc gắn CWE-78/77/88 hoặc mô tả có "command injection",
  "OS command", "shell injection", "argument injection". Không chọn bằng cách đọc mô tả; người gán nhãn vị trí quyết ca
  có phải chèn lệnh hay không.
- **S2 — bộ dữ liệu nghiên cứu** (tải cần duyệt, mục 9): VUDENC `plain_command_injection` (Zenodo 3559841, khoảng
  5,4 MB, commit Python tìm theo từ khóa, không gắn CVE) và tệp mức commit của PyVul (github `billquan/PyVul`, gồm cả
  báo cáo huntr và Snyk; kích thước chưa rõ). Lấy mục có kho Python và commit vá; với PyVul chỉ lấy mục CWE-78/77/88.
  SVEN không dùng: các mục CWE-78 của nó lấy từ CrossVul, Big-Vul và VUDENC, nên trùng.
- **S3 — commit vá không có advisory:** tìm commit trên GitHub (`/search/commits`) với danh sách truy vấn cố định ghi
  trong quy tắc (ví dụ `"command injection"`, `"shell=True" injection`, `shlex.quote`, `"os.system" injection`), chia
  theo cửa sổ thời gian để vượt giới hạn 1 000 kết quả mỗi truy vấn. Cần token (mục 9).

**Quy tắc chung cho S2, S3 (và phần có commit của S1), áp theo thứ tự, như nguồn B của H5-JS/H6-Py:** kho có ngôn ngữ
chính Python, không phải fork, không lưu trữ; đúng một commit vá đủ 40 hex; commit sửa ít nhất một tệp `.py` và đổi ít
nhất một dòng có lời gọi tiến trình (`subprocess`, `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `pexpect`, `anyio`,
`asyncio.create_subprocess_*`, `pty.spawn`, `commands`); tổng dòng đổi không quá 400, dưới 300 tệp; giới hạn kho lưu trữ
của H5-JS; loại kho có mô tả hay chủ đề nói rõ là bài tập, CTF, "vulnerable by design" hay ví dụ dạy học; không trùng dữ
liệu đề án theo bảng của H6 **cộng kiểm tên kho** (phần sau dấu gạch chéo, không phân biệt hoa thường) và kiểm mã
advisory; ca trùng tên kho bị loại.

**Thứ tự và số lượng:** `sha256("cwe78-py-h7-v1:" + khóa ca)` tăng dần trong mỗi nguồn; S1 lấy hết; S2 lấy 20 ca đầu qua
quy tắc; S3 lấy 20 ca đầu qua quy tắc. **Gán nhãn vị trí trước khi quét** (hai người gán nhãn mù, một người phân xử, như
H5-JS), theo quy tắc gán nhãn Python A1/A2 (mục 5.1): ca vào bảng chính khi bản trước vá có ít nhất một vị trí mà dữ liệu
theo A2 tới lệnh. Sau gán nhãn, bảng chính dưới 12 ca thì kết luận "không đủ dữ liệu"; trước khi quét được đi tiếp thứ
tự S3 thêm 20 ca, một lần.

### 5.1. Quyết định của người viết (sau lượt đọc của người xây, 30/11)

1. **Lượt quét `partial` được tính** như các tập Python trước (heldout3): ca vào bảng khi lượt của mọi danh sách hoàn tất
   hoặc `partial`; lượt `failed` bị loại khỏi bảng chính (và có thể đưa N dưới 12, khi đó là "không đủ dữ liệu"). Không
   lọc trước theo khả năng phân tích cú pháp. Lý do: phần lớn kho Python cũ có tệp Python 2; loại lượt `partial` thì
   thay đổi chính của v0.3 không bao giờ được chấm.
2. **Ca không qua gán nhãn vị trí vẫn được quét** và tính vào R1 (mục sai), không vào bảng chính, như H5-JS.
3. **Quy tắc nội dung commit (một cha, dòng có lời gọi tiến trình, ≤ 400 dòng, < 300 tệp) áp lúc lập danh sách:** bộ lập
   danh sách đọc JSON của commit qua API GitHub (danh sách tệp và đoạn diff), lưu như siêu dữ liệu, không thực thi, không
   tải lưu trữ mã nguồn. Lý do: kết quả tìm theo từ khóa của S3 phần lớn là nhiễu; áp ở bước dựng sẽ dùng hết chỗ.
4. **PyVul đã được đề án dùng:** `experiments/inventory/pair-inventory.csv` có 36 dòng PyVul Python CWE-77/78/88 (bản
   `1172bfd`), 17 thành cặp nghiên cứu đóng băng, 19 bị xếp ngoài phạm vi. Cả 36 tính là đã dùng. S2 từ PyVul chỉ còn
   các dòng thêm sau `1172bfd`; nếu kho PyVul không có thay đổi dữ liệu sau bản đó (kiểm bằng siêu dữ liệu), PyVul bị bỏ
   và không tải. VUDENC không có trong dữ liệu đề án.
5. **Chèn đối số hay tùy chọn vào lời gọi tiến trình được tính là ca**, như các tập Python trước (nhãn "đúng" khi dữ liệu
   A2 tới chương trình, từng đối số hay chuỗi shell).
6. **Kiểm "dữ liệu từ ngoài" dùng quy tắc Python A1/A2** (`artifacts/cwe78-heldout3/LABEL-RULES.md`), cho cả nhãn vị trí
   và nhãn đơn vị: tham số của hàm thư viện mà nơi gọi chưa được lần là "chưa xác định", không đủ để ca vào bảng chính.
   Như vậy sửa lặng lẽ kiểu "thêm `shlex.quote` cho an toàn" không thành ca nếu không lần được dữ liệu A2.
7. **K theo vị trí, như thiết kế H6-Py:** mọi vị trí có nhãn mà P0 tìm thấy phải nằm trong LT. Không áp nửa thứ hai của
   K trong H5-JS (đơn vị đang rà của P0 phải là đơn vị đang rà của hồ sơ đo), vì bộ định vị v3 biết thêm điểm thực thi
   nên ranh giới đơn vị khác P0.
8. **H7-Inj:** 12 là số ca sau khi xác nhận; ca không xác nhận được thay bằng ca kế tiếp theo thứ tự băm; danh sách tải
   tối đa 24 kho; dưới 12 ca xác nhận thì kết luận của H7-Inj là "không đủ dữ liệu".

## 6. H7-Inj: tập cấy, báo riêng

- **Kho:** 12 dự án Python thật chưa dùng, lấy theo thứ tự băm từ danh sách gói PyPI phổ biến (danh sách công khai
  "top PyPI packages", tải cần duyệt), có kho GitHub, qua quy tắc chung của mục 5 trừ phần commit, và có ít nhất một lời
  gọi tiến trình mà một phần lệnh đến từ tham số của hàm (bộ định vị v3 tìm, chỉ đọc mã như dữ liệu).
- **Cấy:** mỗi kho một lỗ hổng, đặt tại một lời gọi như trên chọn theo băm, bằng một trong hai phép biến đổi ghi trước:
  M1 đổi lời gọi danh sách đối số thành chuỗi lệnh nối tham số với `shell=True`; M2 thay bằng `os.system` với chuỗi nối
  tham số. Người gán nhãn vị trí xác nhận dữ liệu từ ngoài tới được tham số đó; ca không xác nhận được bị bỏ trước khi
  quét. Mã cấy là dữ liệu, không bao giờ chạy.
- **Đo:** như H7-Py (mọi đơn vị trên mọi danh sách gán nhãn mù). Kết luận ghi riêng là "trên lỗi cấy", không gộp với
  H7-Py, không dùng để nói "đạt trên dữ liệu thật".

## 7. Đo

- **Danh sách được so:** C, S, B chạy riêng; P0 (`command-injection-v0.9` trong `multi-cwe-v0.26`); L và LT của
  `multi-cwe-v0.35` (thành viên v0.3).
- **Tiêu chí:** nguyên văn H4-JS/H5-JS/H6-Py (V, N, I, K, R1, R2, nghĩa hẹp, đạt khi thắng ít nhất 2 trong 3 công cụ); hai
  kết luận ghi trước, độc lập, cho L và LT; K: mọi vị trí có nhãn mà P0 tìm thấy phải nằm trong LT.
- **Quy trình:** như H5-JS: chốt 1 (quy tắc chọn, thành viên, khung chấm) trước khi lập danh sách; chủ đề án duyệt danh
  sách tải; dựng ca; gán nhãn vị trí; chốt 2; quét một lần trong ảnh worker đã ghim; gán nhãn đơn vị mù; chấm một lần.
- **Báo cáo kèm:** tách theo nguồn S1, S2, S3; ca chỉ B1 hay B2 tìm thấy; ca rời L sang tham khảo; số lượt `partial` và
  tác dụng của danh sách tách theo tệp.
- **Dự đoán ghi trước:** LT thắng Bandit ở cả hai yêu cầu chỉ khi B1 hay B2 tìm được ca Bandit bỏ sót; L có khả năng
  thắng Semgrep ở yêu cầu 1; không danh sách nào thắng CodeQL ở yêu cầu 1; kết luận khả dĩ nhất là "đạt một phần".

## 8. Giới hạn biết trước

- Ca từ commit (S2, S3) có thể là sửa lặng lẽ của mã không khai thác được; gán nhãn vị trí lọc, nhưng nhãn không có
  advisory làm chứng.
- Kết quả tìm kiếm của GitHub thay đổi theo thời gian; mọi câu trả lời được lưu, thứ tự là thứ tự băm của đề án, không
  phải thứ hạng của GitHub.
- VUDENC là dữ liệu năm 2019, nhãn nhiễu; PyVul chưa kiểm định dạng tệp.
- H7-Inj đo trên lỗi do đề án cấy, nên dễ hơn lỗi thật; chỉ là bằng chứng phụ.
- Mọi giới hạn của mục 8.1 thiết kế trước vẫn áp dụng cho v0.3, trừ `RecursionError`.

## 9. Điều chủ đề án quyết

1. Duyệt bản thiết kế này.
2. Tạo token GitHub chỉ đọc công khai, lưu vào tệp ngoài kho mã (ví dụ `C:\Users\Admin\.config\st-listing\github-token.txt`);
   script đọc tệp, chỉ gửi tới api.github.com, không ghi ra log.
3. Duyệt quét lại 36 snapshot phát triển bằng v0.3 cho cổng v2 (dữ liệu phát triển, không phải tập đo).
4. Duyệt tải (khi tới bước, kèm tên tệp, nguồn, kích thước): VUDENC `plain_command_injection`, tệp mức commit của PyVul,
   danh sách gói PyPI phổ biến; sau đó danh sách tải mã nguồn của H7-Py và H7-Inj.

## 10. Thứ tự

1. Xây v0.3 và cổng v2; chạy cổng v2 (sau khi duyệt 9.3).
2. Viết và chốt quy tắc chọn H7-Py, H7-Inj và khung chấm (chốt 1).
3. Tải hai bộ dữ liệu và danh sách gói (sau khi duyệt), lập danh sách siêu dữ liệu.
4. Danh sách tải mã nguồn cho chủ đề án duyệt; dựng ca; gán nhãn vị trí; chốt 2.
5. Quét một lần; gán nhãn đơn vị mù; chấm; báo cáo.
