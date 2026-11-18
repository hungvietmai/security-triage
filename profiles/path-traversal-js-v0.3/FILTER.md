# Đặc tả profile path-traversal-js-v0.3: phát hiện CWE-22 JS/TS và quy tắc gạn G6

- **Ngày:** 2026-11-18.
- **Trạng thái:** **thử nghiệm**. Quy tắc G6 chỉ được bật mặc định khi đạt ngưỡng đã chốt trong
  [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 29.
- **Kiểu profile:** `detection`, schema 1, có gói bằng chứng (`evidence`). Profile chỉ chạy như thành viên
  JavaScript/TypeScript của nhóm `path-traversal` trong `multi-cwe-v0.9`, trên database CodeQL do thành viên
  đứng đầu tạo ra.
- **Phát hiện:** giống hệt `path-traversal-js-v0.2`: hai truy vấn chuẩn `Security/CWE-022/TaintedPath.ql`
  (`js/path-injection`) và `Security/CWE-022/ZipSlip.ql` (`js/zipslip`) của gói `codeql/javascript-queries`
  2.4.6, cùng hash, cùng thiết lập (`javascript.json` chỉ khác `config_id` và `purpose`). Mỗi vị trí được báo
  là một đơn vị, mức `U`, như v0.2.

## 1. Gói bằng chứng

`rules/codeql/path-traversal-evidence-js-v0.1/` chạy sau lượt phát hiện, trên cùng database, trong lượt
`codeql-evidence-path-traversal`, giới hạn 180 giây. Kết quả của nó là bằng chứng, không bao giờ là cảnh báo:
SARIF gốc của lượt được lưu như mọi lượt khác, nhưng không kết quả nào thành đơn vị.

| Truy vấn | ID | Báo |
|---|---|---|
| `queries/path_injection_sinks.ql` | `st/cwe-22-js/reported-path` | **Đối chứng.** Mọi vị trí `js/path-injection` báo, đúng vùng đó; vị trí liên quan là lời gọi chứa đường dẫn |
| `queries/server_chosen_path.ql` | `st/cwe-22-js/server-chosen-path` | **Bằng chứng.** Các vị trí trong số đó mà toàn bộ giá trị đường dẫn được chứng minh do máy chủ chọn |

Chứng minh (`PathConstruction.qll`) là chứng minh "chặn khi không giải thích được" của gói G5
(`CommandConstruction.qll`), chép lại và thêm các lá riêng của đường dẫn: hàm `path` của đối số đã giải thích,
`__dirname`, `process.cwd()`, `os.tmpdir()`, `process.env` (khi không mã nào ghi vào đó), tên ngẫu nhiên, và
`req.file.path` / `destination` / `filename` của multer khi **mọi** cấu hình multer trong database được chứng
minh: thư mục đích cố định, tên tệp một đoạn có phần neo, không `preservePath`, không middleware tải lên khác,
không mã nào gán `req.file` hay vị trí của tệp tải lên. README của gói ghi đủ điều kiện và giả định về thư viện.

## 2. Quy tắc G6 (`G6_JS_SERVER_CHOSEN_PATH`)

Một đơn vị bị gạn khỏi danh sách rà chính chỉ khi **mọi** điều kiện sau đều đúng:

1. lượt phát hiện của thành viên hoàn tất (`run_incomplete` nếu không);
2. lượt bằng chứng hoàn tất (`evidence_step_failed` nếu không, kể cả khi hết giờ hay không chạy);
3. mọi cảnh báo của đơn vị đến từ `js/path-injection` (`rule_without_path_evidence`: `js/zipslip` luôn giữ);
4. truy vấn đối chứng báo **đúng** vùng của đơn vị: cùng tệp, dòng và cột đầu, dòng và cột cuối
   (`evidence_query_did_not_examine_this_path`);
5. truy vấn bằng chứng báo đúng vùng đó (`path_not_proven_server_chosen`);
6. mọi vị trí khác mà truy vấn đối chứng báo trong **cùng lời gọi** (vị trí liên quan) cũng thỏa 3–5
   (`another_path_in_the_call_not_proven`): hai đối số của một lời gọi được gạn hoặc giữ cùng nhau.

Đơn vị bị gạn mang quyết định `F6_SERVER_CHOSEN_PATH`, phiên bản thẩm định `adjudicate-v0.5`, và bằng chứng:
ID lượt, hai rule ID, hash hai truy vấn, ID kết quả bằng chứng, thông điệp (vị trí các cấu hình multer), vùng
của lời gọi và ID các cảnh báo gốc. Đơn vị bị giữ ghi lý do và những gì đã đối chiếu. Không gì bị xóa.

## 3. Đếm

Cách đếm số mục rà, số phép kiểm an toàn độc lập và số kho thuộc giao thức chấm của phép đo, không thuộc
profile: xem [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 29.
