# Sai lệch so với PROTOCOL-CWE78-JS.md

Giao thức và mọi tệp liệt kê trong `FREEZE.json` không bị sửa sau thời điểm chốt
(`freeze.py check` cho "unchanged" trước lượt quét và trước khi chấm). Sau khi chấm, cây mã ứng dụng mà
`FREEZE.json` ghi mã băm (`source.tree_of_working_files`) đổi vì bản sửa của D3; giao thức, script, hồ sơ
và gói bằng chứng không đổi. Image worker đã dùng được gắn thẻ `security-triage-worker:v04-measure`, image
API `security-triage-api:v04-measure`.

## D1. Người gán vị trí dùng lệnh git chỉ đọc ngoài danh sách

**Giao thức nói:** người gán chỉ dùng `git show`, `git grep`, `git diff`, `git ls-tree` (LABELING.md
phần 1).

**Đã xảy ra:** ba trong bốn phiên của người gán `1` chạy lệnh git chỉ đọc ngoài danh sách:
`git log --oneline -3` (ca 11–20: `SignalK/set-system-time`; ca 31–40: `SignalK/signalk-server`) và
`git log`, `git show -s` (ca 1–10: bốn kho `snowflakedb/snowflake-connector-nodejs`,
`acrontum/filesystem-template`, `haxtheweb/haxcms-nodejs`, `snyk/snyk-php-plugin`). Các lệnh này chỉ in
siêu dữ liệu commit (tiêu đề, tác giả, ngày) của hai commit có trong bản sao nông. Không có công cụ phân
tích, kết quả quét hay mạng nào được dùng.

**Ảnh hưởng:** không nhãn nào dựa vào lệnh đó, theo báo cáo của chính người gán; tiêu đề commit không
chứa gì ngoài những gì gói advisory và diff đã có.

## Ghi nhận (không phải sai lệch): đồng thuận của nhãn vị trí

Người gán `2` (một mô hình khác) gán độc lập 10 ca đầu. Trùng hoàn toàn bản ghi: 4/10. Trùng nhãn ca
và loại điểm yếu: 8/10. Tập vị trí: 22 vị trí cả hai cùng chỉ, 4 chỉ người gán `1`, 7 chỉ người gán `2`;
7/10 ca có ít nhất một vị trí chung hoặc cả hai đều không chỉ vị trí nào. Theo giao thức, nhãn của người
gán `1` được dùng để chấm; mức đồng thuận này là một giới hạn của số đo phát hiện (recall).

## D2. Lượt quét `failed` được `score.py` gọi là `other_profile`

**Giao thức nói:** lượt quét không hoàn tất được báo riêng theo trạng thái của nó.

**Đã xảy ra:** khi lượt quét thất bại, báo cáo xuất ra không có `profile_sha256` (ứng dụng chỉ ghi mã
băm hồ sơ khi có kết quả). `score.py` đã khóa kiểm tra mã băm hồ sơ trước khi đọc trạng thái, nên gọi
lượt quét đó là `other_profile`. `manifest.json` của lượt quét ghi đúng `failed` và đúng byte đã ghim.

**Ảnh hưởng:** không đổi số nào của bảng chính (cả hai trạng thái đều bị loại khỏi bảng). Khi báo số
lượt quét theo trạng thái, trạng thái lấy từ `manifest.json`; `score.py` không bị sửa.

## D3. Bộ định vị điểm chìm JavaScript làm cả lượt quét thất bại

**Đã xảy ra:** bốn snapshot của hai ca, `electerm/electerm` và `simenkid/mt7688-wiscan` (mỗi ca cả
trước bản vá và bản vá), thất bại với `ValueError: Located JavaScript sink is not a call expression`. Lỗi nằm ở bộ định vị điểm chìm
JavaScript có từ `command-injection-v0.3` (`backend/app/triage/sinks_javascript.py`, commit `24afe44`),
không ở gói bằng chứng mới. Cả lượt quét dừng, nên snapshot không có mục nào để rà, trái với nguyên
tắc "không đối chiếu được thì giữ lại để rà".

**Nguyên nhân:** `_call_parts` theo dõi dấu nháy để tìm cặp ngoặc của lời gọi nhưng không biết biểu thức
chính quy. Trong `src/app/lib/fs.js` (dòng 231 và 253 ở commit trước bản vá), lời gọi `exec(command, ...,
(error, stdout, stderr) => { ... })` nhiều dòng có `/^[^<>:"/\\|?*]+:\\$/` trong hàm callback; dấu `"`
trong biểu thức chính quy mở một "chuỗi" không bao giờ đóng, nên lời gọi bị coi là không phải lời gọi.
Ở `mt7688-wiscan` (`index.js` dòng 22 và 37) cũng vậy: hàm callback của `exec('iwinfo ' + intf + ' scan',
function (...) { ... })` có `info.replace(/"/g, '')`. Chú thích có dấu nháy đơn bên trong lời gọi
nhiều dòng cũng gây lỗi tương tự.

**Xử lý:** theo giao thức, không quét lại; hai ca này không vào bảng chính. Lỗi được ghi thành một
phát hiện về độ bền của ứng dụng; nếu sửa thì sửa sau phép đo, có kiểm thử riêng, và không quét lại
tập giữ lại bằng bản đã sửa.

**Đã sửa sau phép đo (2026-11-18):** `read_javascript_sink_output` bỏ qua lời gọi không tách được và
trả lại vị trí của nó; `analysis._locate_sinks` đánh dấu bước định vị là `partial`, nên lượt quét chạy
dở, mọi cảnh báo được giữ và không gì bị gạn. Kiểm thử:
`backend/tests/workflows/scans/test_javascript_locator_unreadable.py` (nguồn tổng hợp cùng dạng). Tập
giữ lại không được quét lại.

## D4. Chạy `locate_spans.py` qua một lớp bọc

**Giao thức nói:** `locate_spans.py` (đã khóa) lấy vùng lời gọi của mọi snapshot đã quét để kiểm mục gộp
nhầm.

**Đã xảy ra:** script dừng ở snapshot đầu tiên mà `parse_javascript_sink_output` báo lỗi (lỗi D3), nên
không ghi được `spans.json`. Lớp bọc `locate_spans_tolerant.py` (không khóa) nạp nguyên `locate_spans.py`
và chỉ thay đúng một tên trong không gian tên của nó: khi gặp `ValueError`, in đoạn văn bản bị từ chối và
không trả vùng nào cho snapshot đó. Mọi snapshot khác đi qua đúng mã đã khóa.

**Ảnh hưởng:** chỉ bốn snapshot của `electerm/electerm` và `simenkid/mt7688-wiscan` không có vùng lời
gọi; cả bốn lượt quét đều
thất bại vì cùng lỗi và nằm ngoài mọi bảng.

## D5. Phân xử nhãn vị trí do trợ lý AI làm, theo quyết định của người dùng

**Yêu cầu bổ sung (sau khi chốt giao thức):** dựng bảng cho người rà phân xử 6 ca mà hai người gán vị
trí khác nhau, báo số trúng và bỏ sót trên 10 ca gán đôi theo từng bộ nhãn và theo bộ đã phân xử, tách
khỏi kết quả 40 ca của giao thức.

**Đã xảy ra:** trợ lý điều phối phân xử 6 ca theo tiêu chí trong `site-review/REVIEW.md`, trước khi đọc
kết quả quét nào (chỉ thấy trạng thái lượt quét trong nhật ký), ghi ở
`site-review/adjudication-orchestrator.json` (tệp ghi lần cuối lúc 2026-11-17T18:04:39Z, khi lượt quét
đang chạy từ 17:55:34Z tới 18:46:34Z; ngày "2026-11-18" trong tệp là ngày theo giờ máy, UTC+7). Người
dùng quyết định (2026-11-18, giờ máy) dùng phân xử này làm phân xử của người rà. `site-review/answers.json` để trống, dành cho người rà khác nếu có.

**Ảnh hưởng:** bảng chính 40 ca vẫn chấm bằng nhãn của người gán `1`, đúng giao thức. Số "sau phân xử"
là một phân tích riêng trên 10 ca.

## D6. Đọc lại phép kiểm mục gộp nhầm theo vị trí điểm chìm

**Giao thức nói:** mục gộp nhầm là cảnh báo của một ứng viên lời gọi có vùng báo nằm ngoài vùng lời gọi
(`score.py`, `wrong_merges`).

**Đã xảy ra:** phép kiểm đánh dấu 18 cảnh báo ở 5 đơn vị. Sau khi chấm, cả 18 được đọc lại: đều là
`js/shell-command-constructed-from-input` của CodeQL, loại cảnh báo đặt vị trí chính ở chỗ dựng chuỗi lệnh
và ghi lời gọi chạy lệnh trong vị trí liên quan "shell command"; vị trí đó của cả 18 nằm trong đúng lời
gọi được ghép (`figures.py`, `wrong_merge_check`).

**Ảnh hưởng:** báo cả hai số: 18 cảnh báo ở 5 đơn vị theo định nghĩa đã khóa, 0 mục gộp nhầm khi đọc theo
vị trí điểm chìm. `score.py` không bị sửa.
