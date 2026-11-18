# Giao thức đo CWE-22 JavaScript/TypeScript trên tập giữ lại (chốt trước khi dựng gói, gán nhãn hay quét)

Tệp này, `LABELING.md`, các script của thư mục, hồ sơ và gói truy vấn được băm vào `FREEZE.json`
**trước khi** dựng gói gán nhãn, gán nhãn hay quét bất kỳ snapshot nào của phần `held_out`. Kiểm kê và
cách chia tập đã chốt trước đó (`FREEZE-INVENTORY.json`, 2026-11-18T02:14:22Z).

## 1. Câu hỏi

Trên mã thật chưa dùng để thiết kế, nhóm CWE-22 cho JavaScript/TypeScript của `multi-cwe-v0.7` phát hiện
được bao nhiêu vị trí lỗi đã biết, báo bao nhiêu mục phải rà, bao nhiêu trong đó là cảnh báo sai; bước gộp
và bước thẩm định đổi gì so với CodeQL chạy riêng.

## 2. Đầu vào

- **Ca:** `cases-held_out.json`, 25 ca của phần `held_out` (kiểm kê đã chốt, một ca mỗi kho, tách theo kho
  khỏi 29 ca phát triển), mỗi ca hai snapshot: commit trước bản vá và commit bản vá. Kho lưu trữ đã ghim
  mã băm SHA-256.
- **Hồ sơ:** `multi-cwe-v0.7` (manifest băm trong `FREEZE.json`), thành viên `path-traversal-js-v0.1`, hai
  truy vấn chuẩn `js/path-injection` và `js/zipslip` của `codeql/javascript-queries` 2.4.6, CodeQL 2.27.1.
- **Ứng dụng:** cây mã và image worker, API ghi trong `FREEZE.json`. Mỗi snapshot quét **đúng một lần** qua
  API (`run_scans.py held_out multi-cwe-v0.7`); một lượt đã gửi không bao giờ gửi lại.

## 3. Nhãn

- **Vị trí lỗi đã biết** (`LABELING.md` phần 1), trước khi quét: người gán 1 (trợ lý AI, bốn phiên) cho mọi
  ca; người gán 2 (một mô hình khác) độc lập cho 8 ca đầu. Chấm dùng nhãn của người gán 1; mức đồng thuận
  được báo riêng.
- **Đơn vị** (`LABELING.md` phần 2), sau khi quét, từ gói chỉ có mã: người gán A cho mọi đơn vị; người gán B
  (mô hình khác) cho mọi đơn vị bị gạn và mỗi đơn vị thứ năm theo thứ tự băm, trộn chung.
- Ba nhãn: Có lỗi, An toàn, Chưa xác định. Hai nhãn khác nhau của một đơn vị là "tranh chấp", tính như Chưa
  xác định. Nguồn nhãn được ghi: advisory và bản vá (vị trí), đọc mã (đơn vị). Chủ đề án đã chấp nhận nhãn
  và phân xử của trợ lý AI (2026-11-18); không có người rà là con người.

## 4. Đơn vị đếm, quy tắc ghép, ba cấu hình

- **CodeQL riêng:** mỗi cảnh báo thô của lượt `codeql-path-traversal-js` là một mục rà. Phép đối chứng trên
  dữ liệu phát triển cho thấy cảnh báo thô của lượt này trùng CodeQL chạy riêng trên cùng byte.
- **Sau gộp:** mỗi đơn vị của nhóm `path-traversal-js` (một vị trí báo: tệp và dòng bắt đầu) là một mục.
- **Sau thẩm định:** các đơn vị không bị gạn. Nhóm không có điều kiện gạn nào (dữ liệu phát triển không cho
  dạng nào đạt tiêu chí, `../dev/PATTERN-DECISION.md`), nên cột này bằng cột sau gộp; bảng vẫn tính và báo nó.
- **Ghép mục với vị trí lỗi:** một vị trí được báo khi có mục cùng tệp mà dòng bắt đầu nằm trong
  `[pre_line, pre_end_line]` của commit trước bản vá. Một ca được báo khi ít nhất một vị trí của nó được báo.
  Chỉ ca `path_traversal` và `zip_slip` có nhãn vào số vị trí.
- **Nhãn của mục:** nhãn của đơn vị ở đúng vị trí đó; mục ở vị trí lỗi đã biết còn nhận Có lỗi.
- **Chỉ số:** precision = Có lỗi / (Có lỗi + An toàn) trên mục; recall = vị trí được báo / vị trí lỗi đã biết;
  F1 ghép hai số. Báo riêng số ca được báo, số cảnh báo sai được gạn, số ca Có lỗi hoặc Chưa xác định bị gạn
  nhầm và số mục còn phải rà.
- **Thời gian:** trung vị và lớn nhất của các bước `codeql-create`, `codeql`, `codeql-path-traversal-js` và của
  cả lượt quét trong worker, trên các lượt hoàn tất.

## 5. Lượt chạy dở

Trạng thái lượt quét lấy từ `manifest.json`; trạng thái của nhóm lấy từ bước `codeql-path-traversal-js` của
báo cáo. Bảng chính gồm snapshot trước bản vá quét đúng byte đã ghim, lượt quét không thất bại, và bước của
nhóm `completed`, bất kể nhóm khác chạy dở: các nhóm của lượt quét ghép độc lập với nhau (lượt tiêm lỗi
trên stack thật kiểm điều này), nên một nhóm khác chạy dở không đổi đơn vị của nhóm này. Trạng thái của cả
lượt quét được báo riêng. Snapshot bản vá được báo trong bảng riêng. Lượt `partial`, `failed` hay khác byte được
liệt kê riêng và không gộp vào bảng nào. Script phải chịu được lỗi của từng snapshot.

## 6. Quy tắc quyết định (chốt trước)

Chỉ đề xuất bật gạn cho nhóm này khi bảng chính có ít nhất một cảnh báo sai được gạn **và** 0 đơn vị Có
lỗi hoặc Chưa xác định bị gạn nhầm. Vì nhóm không có điều kiện gạn, quyết định đã biết trước là không bật;
phép đo này đo phát hiện và khối lượng rà, và ghi lại cảnh báo sai nào còn ở danh sách rà.
