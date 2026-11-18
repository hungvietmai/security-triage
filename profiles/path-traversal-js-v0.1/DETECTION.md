# Đặc tả profile path-traversal-js-v0.1

- **Ngày:** 2026-11-18.
- **Trạng thái:** **thử nghiệm**. Chỉ phát hiện và giữ, chưa có chính sách xếp hạng và chưa có điều
  kiện gạn. Thiết kế và kết quả nằm ở [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md),
  mục 28.
- **Kiểu profile:** `detection`, schema 1. Profile chỉ chạy như một thành viên của profile ghép
  `multi-cwe-v0.7`, trên database CodeQL JavaScript do thành viên đứng đầu tạo ra.
- **Nhóm phân tích:** `path-traversal-js` (CWE-22, path traversal trên JavaScript/TypeScript). Nhóm CWE-22
  của Python vẫn là `path-traversal` (`path-traversal-v0.2`, bằng chứng an toàn của Python); hai nhóm
  có cơ chế khác nhau nên không chung điều kiện gạn. Trong một lượt quét JavaScript chỉ nhóm này nhận
  cảnh báo CWE-22; trong lượt Python nhóm này không tham gia. Tên lượt chạy là `codeql-path-traversal-js`
  (24 ký tự, trong giới hạn 32 của `tool_runs.tool`).

## 1. Truy vấn

**Cách chọn:** mọi truy vấn không thử nghiệm của gói `codeql/javascript-queries` 2.4.6 (CodeQL 2.27.1)
mang nhãn CWE-22 hoặc các nhãn con CWE-23, CWE-36. Gói có đúng hai truy vấn như vậy và không có truy
vấn thử nghiệm nào mang các nhãn đó.

| Truy vấn | Rule | Điều truy vấn kiểm | Độ chính xác (gói) | CWE ánh xạ |
|---|---|---|---|---|
| `Security/CWE-022/TaintedPath.ql` | `js/path-injection` | Đường dẫn của một thao tác tệp (đọc, ghi, gửi tệp, mở luồng…) phụ thuộc vào dữ liệu từ xa mà không qua bước chuẩn hóa và kiểm tiền tố mà thư viện nhận ra | cao | CWE-22 |
| `Security/CWE-022/ZipSlip.ql` | `js/zipslip` | Tên mục của một kho nén được dùng làm đường dẫn ghi khi giải nén mà không kiểm đích nằm trong thư mục giải nén | cao | CWE-22 |

Mỗi truy vấn được ghim bằng SHA-256 trong `javascript.json` và được kiểm lại lúc chạy. `TaintedPath.ql`
còn mang nhãn CWE-23, CWE-36, CWE-73 và CWE-99; CWE ánh xạ của nhóm là CWE-22, nhãn do CodeQL gắn được
giữ nguyên ở `reported_cwes`. Không có luật Semgrep, ESLint hay Bandit ở phiên bản này.

## 2. Đơn vị và mức

- Mỗi vị trí CodeQL báo (tệp và vùng) là một đơn vị. Không có bộ định vị sink và không gộp theo lời
  gọi. Các cảnh báo báo đúng cùng một vùng (nhiều nguồn tới cùng một đích, hoặc hai truy vấn) vào cùng
  một đơn vị; mỗi cảnh báo giữ rule, thông điệp, đường dữ liệu và nhãn CWE riêng.
- Mã đơn vị có tên nhóm, nên cảnh báo CWE-22 ở đúng vị trí của một cảnh báo nhóm khác vẫn là đơn vị
  riêng.
- Mọi đơn vị nhận mức `U` (chưa xếp hạng). Quyết định: `K10_DETECTED_KEPT`.

## 3. Gạn

**Không có điều kiện gạn.** Mọi đơn vị ở danh sách rà chính. Không quy tắc nào của nhóm khác (G1–G5,
điều kiện của gói `path-traversal-v0.2`) được áp cho nhóm này. Lý do giữ là
`no_filter_condition_for_family`; trạng thái bằng chứng là "chưa đủ".

## 4. Lỗi và chạy dở

Lượt `codeql-path-traversal-js` lỗi, quá thời gian hay chạy dở chỉ làm nhóm này "thất bại" hoặc "chạy
dở"; các nhóm khác giữ nguyên kết quả. Không cảnh báo nào bị bỏ: một lượt chạy dở vẫn giữ các cảnh báo
đã có, với lý do `run_incomplete`.
