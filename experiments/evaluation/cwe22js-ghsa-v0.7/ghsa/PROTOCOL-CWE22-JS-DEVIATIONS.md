# Sai lệch và ghi chú so với `PROTOCOL-CWE22-JS.md`

Ghi sau khi quét, không sửa tệp đã chốt (`FREEZE.json`, 2026-11-18T03:03:59Z). Số trong bảng chính vẫn là số
`score.py` đã chốt tính ra.

## D1. Một mục rà có thể là hai đơn vị của ứng dụng trên cùng một dòng

- Giao thức (§3) định nghĩa một mục sau gộp là "một vị trí báo: tệp và dòng bắt đầu".
- Thành viên phát hiện của ứng dụng tạo một đơn vị cho mỗi vị trí báo **kể cả cột**. Hai cảnh báo
  `js/path-injection` cùng một dòng, khác cột, thành hai đơn vị. Ví dụ: `mcphub`, `src/controllers/mcpbController.ts:116`,
  cột 21 và cột 37, ở dữ liệu phát triển.
- `score.py` đếm `review_items` theo đơn vị của ứng dụng (cái người dùng thấy). Nó cũng báo `merged_units`
  theo tệp và dòng, và `units_holding_several_alerts`.
- Nhãn gắn theo khóa `case|role|tệp|dòng`, nên hai đơn vị cùng dòng nhận cùng một nhãn.
- Bảng báo cả hai số; số "mục ứng dụng" là `review_items`.

## D2. Lý do lượt của nhóm `partial` trên hai ca giữ lại, đọc sau khi quét

- `erxes` và `vite`: lượt `codeql-path-traversal-js` là `partial`, nên theo §5 hai ca nằm ngoài bảng chính.
- Báo cáo xuất của ứng dụng không ghi lý do. SARIF gốc của lượt được đọc lại từ kho lưu của ứng dụng sau khi
  quét, chỉ để ghi lý do này:
  - CodeQL báo `js/parse-error` ở 50 tệp của `erxes` và 45 tệp của `vite` (thông báo không có mức, ứng
    dụng coi là `warning`);
  - các tệp đó không vào database, nên có thể còn cảnh báo chưa được báo.
- Không số nào trong bảng đổi vì bước này.
- `chrome-devtools-mcp`: lượt quét `partial` vì tạo database JavaScript thất bại (`CodeQL extraction failed`).
  Mọi lượt CodeQL của ngôn ngữ đó thất bại, nên ca này cũng nằm ngoài bảng chính.

## D3. Người gán A của đơn vị là ba phiên của cùng một trợ lý AI

- Giao thức nêu một người gán A cho mọi đơn vị.
- 72 đơn vị được chia thành ba gói (`A-1`, `A-2`: 25 đơn vị mỗi gói; `A-3`: 22). Mỗi gói do một phiên riêng
  của cùng một trợ lý gán, cùng hướng dẫn, không phiên nào thấy gói hay nhãn của phiên khác.
- Người gán B (Codex, mô hình khác) gán 15 đơn vị của `B-1`.

## D4. Lượt quét phát triển qua ứng dụng bắt đầu trước lần chốt thứ hai

- `run_scans.py development multi-cwe-v0.7` bắt đầu lúc 02:54:59Z, trước lần chốt thứ hai.
- Script chạy chính là bản được chốt lúc 03:03:59Z: `freeze.py check` báo không đổi. Image cũng là image
  được chốt: container worker và API chạy liên tục từ 02:21:55Z, với đúng hai image ghi trong `FREEZE.json`
  (`docker inspect`).
- Dữ liệu này là dữ liệu phát triển, không thuộc phép đo trên tập giữ lại.
- Lượt quét giữ lại bắt đầu lúc 03:20:48Z, sau lần chốt và sau khi có nhãn vị trí.

## Ghi chú sau khi chấm

- Sau khi chấm, cây mã ứng dụng mà `FREEZE.json` ghi mã băm (`source.tree_of_working_files`) đã đổi, vì đợt
  này thêm `multi-cwe-v0.8` (CWE-22 thành một nhóm, mỗi ngôn ngữ một thành viên).
- Giao thức, script, hồ sơ `multi-cwe-v0.7` và `path-traversal-js-v0.1`, hai truy vấn chuẩn và hai image đã
  đo không đổi.
- Cây đã đo được lưu ở `artifacts/cwe22js-eval/measured-tree/` (ngoài Git).
- Mọi số của tập giữ lại là số đo bằng `multi-cwe-v0.7`.
