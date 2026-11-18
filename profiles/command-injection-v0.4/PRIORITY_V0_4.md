# Đặc tả profile command-injection-v0.4

- Ngày: 2026-11-17. Trạng thái: **profile thử nghiệm**. Kết quả đo và quyết định tích hợp không
  ghi ở đây, mà ở [docs/thesis/chuong-3-thuc-nghiem.md](../../docs/thesis/chuong-3-thuc-nghiem.md).
- Kế thừa toàn bộ [đặc tả v0.3](../command-injection-v0.3/PRIORITY_V0_3.md): cùng công cụ, cùng
  luật phát hiện, cùng bộ định vị lời gọi v1, cùng chính sách ưu tiên v0.2, cùng các quy tắc gạn
  G1–G4. Cấu hình Python dùng lại nguyên tệp của v0.3. Tài liệu này chỉ ghi điểm khác: quy tắc
  gạn **G5** cho JavaScript/TypeScript.
- Bộ quy tắc gạn ghi trong mỗi quyết định: `adjudicate-v0.4`. Các profile cũ vẫn ghi
  `adjudicate-v0.3` và cho đúng kết quả cũ.

## 1. Bằng chứng mới

Gói truy vấn CodeQL
[command-injection-evidence-js-v0.1](../../rules/codeql/command-injection-evidence-js-v0.1/README.md)
chạy trên chính database CodeQL của lượt quét, sau bước phân tích của CodeQL, thành bước
`codeql-evidence`. Gói có một cặp truy vấn:

- **truy vấn đối chứng** `st/cwe-78-js/shell-call`: báo mọi lời gọi `child_process.exec` hoặc
  `execSync` mà gói hiểu được;
- **truy vấn có bằng chứng** `st/cwe-78-js/constant-or-numeric`: chỉ báo những lời gọi trong số đó
  mà mọi phần của chuỗi lệnh được chứng minh là hằng lúc biên dịch hoặc giá trị số.

Phép chứng minh **đóng khi không chắc**: giá trị nào gói không giải thích được thì coi là có thể
chứa dữ liệu vào. Gói giải thích được:

- hằng: chuỗi, số, boolean, `null`, `undefined`, template không có chỗ chèn;
- số: kết quả của `+x`, `-x`, `~x`, các phép toán số học trừ `+`, `Number()`, `parseInt()`,
  `parseFloat()`, các hàm số học của `Math`, `Date.now()` và `process.pid`;
- ghép chuỗi và template từ các phần đã giải thích; `join` của mảng đã giải thích;
- biến chỉ được gán một lần, kể cả khi đọc trong hàm lồng;
- tham số của hàm cục bộ chỉ được gọi trực tiếp trong cùng tệp, có ít nhất một lời gọi, không được
  xuất ra ngoài, không có tên riêng, không dùng `arguments`, khi mọi lời gọi và giá trị mặc định
  đều đã giải thích;
- phần tử mảng đi qua `map`, `filter`, `sort`, `slice`, `reverse`, `split`, và tham số phần tử của
  callback `forEach`, `map`, `filter`… hay `async.each`, khi mảng không bị sửa, không bị đưa ra
  ngoài và không được trao cho callback nhận cả mảng.

Hai lớp chặn áp dụng trước mọi chứng minh:

- nếu mã được quét thay hay định nghĩa lại một đối tượng dựng sẵn (`Math`, `Number`, `String`,
  `Array`, `Object`, `process`…, hay prototype của chúng) hoặc gọi `eval`, `Function` toàn cục,
  thì không lời gọi nào trong database được chứng minh;
- tệp có `eval` trực tiếp hoặc câu lệnh `with` không có lời gọi nào được chứng minh.

Lời gọi qua `util.promisify(child_process.exec)` cũng được xét.

## 2. Quy tắc G5

Một ứng viên được gạn theo G5 khi **thỏa đồng thời**:

1. lượt quét và bước `codeql-evidence` đều hoàn tất;
2. mọi lời gọi của ứng viên là `child_process.exec` hoặc `execSync` do bộ định vị tìm thấy, nên
   đối số đầu là toàn bộ chuỗi lệnh;
3. truy vấn đối chứng báo **đúng khoảng** của lời gọi đó;
4. truy vấn có bằng chứng báo đúng khoảng đó;
5. không công cụ nào khẳng định luồng dữ liệu tới lời gọi: không có cảnh báo CodeQL, không có luật
   Semgrep thuộc nhóm `flow`;
6. mọi cảnh báo khác tại lời gọi đến từ luật đã biết là chỉ khớp mẫu (nhóm `audit`, ví dụ
   `security/detect-child-process` của ESLint).

Bản ghi gạn giữ quy tắc đối chứng, quy tắc bằng chứng, khoảng của lời gọi và mã băm hai truy vấn.
Cảnh báo gốc không bị xóa.

## 3. Khi nào giữ lại

| Tình huống | Lý do ghi lại |
|---|---|
| Lượt quét chưa hoàn tất | `run_incomplete` |
| Bước bằng chứng lỗi hoặc chạy dở | `evidence_step_failed` |
| Truy vấn đối chứng không báo đúng khoảng của lời gọi | `construction_query_did_not_examine_this_call` |
| Truy vấn có bằng chứng không báo lời gọi | `command_not_proven_constant_or_numeric` |
| Đã chứng minh, nhưng một công cụ khác khẳng định luồng dữ liệu | `construction_proof_contradicted_by_flow_claim` |
| Đã chứng minh, nhưng chưa xác định được luật của một cảnh báo khác khẳng định gì | `construction_proof_with_unresolved_claim` |
| Lời gọi không phải `exec`, `execSync`, hoặc cảnh báo không ghép được vào lời gọi nào | không xét G5 |

## 4. Trường hợp có thể gạn nhầm

- **Đối số bắt đầu bằng `-`:** một số âm hợp lệ vẫn có thể thành tùy chọn của lệnh, ví dụ
  `kill -1`. Đây là chèn đối số (CWE-88), không phải chèn cú pháp shell, và G5 không loại trừ nó.
- **Tùy chọn của lời gọi:** G5 không xét `cwd`, `env` hay `shell`. Kẻ tấn công điều khiển được các
  tùy chọn này vẫn có thể đổi ý nghĩa của một lệnh hằng.
- **Biến môi trường trong lệnh hằng:** `exec('echo $HOME')` là hằng, nhưng shell vẫn mở rộng biến
  môi trường lúc chạy.
- **Mô hình của CodeQL:** phép chứng minh dựa trên luồng dữ liệu cục bộ và mô hình thư viện của
  CodeQL 2.27.1. Đối tượng dựng sẵn bị thay lúc chạy mà mã được quét không cho thấy (ô nhiễm
  prototype qua khóa do kẻ tấn công chọn, thư viện nạp từ ngoài mã được quét) nằm ngoài giả định
  của gói.

Các ca kiểm thử của gói nằm ở `tests/`: bộ ca chính, và ba bộ ca do một lượt rà phản biện viết ra
để tìm cách làm gói chứng minh sai.
