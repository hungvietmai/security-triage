# Đặc tả profile path-traversal-js-v0.2

- **Ngày:** 2026-11-18.
- **Trạng thái:** **thử nghiệm**. Chỉ phát hiện và giữ, chưa có chính sách xếp hạng và chưa có điều
  kiện gạn. Thiết kế và kết quả nằm ở [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md),
  mục 28.
- **Kiểu profile:** `detection`, schema 1. Profile chỉ chạy như một thành viên của profile ghép
  `multi-cwe-v0.8`, trên database CodeQL JavaScript do thành viên đứng đầu tạo ra.
- **Nhóm phân tích:** `path-traversal` (CWE-22). Đây là **thành viên JavaScript/TypeScript** của nhóm;
  thành viên Python của cùng nhóm là `path-traversal-v0.2` (bằng chứng an toàn của Python). Cách ghép
  `family-composition-v0.2` cho mỗi cặp nhóm × ngôn ngữ đúng một thành viên, nên trong lượt JavaScript
  chỉ profile này xử lý cảnh báo CWE-22, trong lượt Python chỉ `path-traversal-v0.2`. Chính sách gạn
  là của thành viên đã xử lý cảnh báo: profile này không gạn gì, và không dùng điều kiện gạn của thành
  viên Python. Tên lượt chạy là `codeql-path-traversal` (21 ký tự).
- **Khác `path-traversal-js-v0.1`:** chỉ ở tên và nhóm phân tích. Truy vấn, hash, số luồng, giới hạn
  thời gian, rule và CWE ánh xạ giống hệt (`javascript.json` chỉ khác `config_id` và `purpose`).
  `path-traversal-js-v0.1` là thành viên của nhóm riêng `path-traversal-js` trong `multi-cwe-v0.7`, profile
  đã được đo trên tập giữ lại; nó được giữ nguyên.

## 1. Truy vấn

Như `path-traversal-js-v0.1`: mọi truy vấn không thử nghiệm của gói `codeql/javascript-queries` 2.4.6
(CodeQL 2.27.1) mang nhãn CWE-22 hoặc các nhãn con CWE-23, CWE-36.

| Truy vấn | Rule | Điều truy vấn kiểm | Độ chính xác (gói) | CWE ánh xạ |
|---|---|---|---|---|
| `Security/CWE-022/TaintedPath.ql` | `js/path-injection` | Đường dẫn của một thao tác tệp phụ thuộc vào dữ liệu từ xa mà không qua bước chuẩn hóa và kiểm tiền tố mà thư viện nhận ra | cao | CWE-22 |
| `Security/CWE-022/ZipSlip.ql` | `js/zipslip` | Tên mục của một kho nén được dùng làm đường dẫn ghi khi giải nén mà không kiểm đích nằm trong thư mục giải nén | cao | CWE-22 |

Mỗi truy vấn được ghim bằng SHA-256 trong `javascript.json` và được kiểm lại lúc chạy.

## 2. Đơn vị và mức

- Mỗi vị trí CodeQL báo (tệp và vùng) là một đơn vị; cảnh báo báo đúng cùng một vùng vào cùng một đơn
  vị. Không có bộ định vị sink và không gộp theo lời gọi.
- Mọi đơn vị nhận mức `U`. Quyết định: `K10_DETECTED_KEPT`.

## 3. Gạn

**Không có điều kiện gạn.** Mọi đơn vị ở danh sách rà chính, lý do giữ `no_filter_condition_for_family`,
trạng thái bằng chứng "chưa đủ". Dữ liệu phát triển chưa cho dạng cảnh báo sai nào đủ căn cứ
(`experiments/evaluation/cwe22js-ghsa-v0.7/dev/PATTERN-DECISION.md`).

## 4. Lỗi và chạy dở

Lượt `codeql-path-traversal` của JavaScript lỗi, quá thời gian hay chạy dở chỉ làm lượt JavaScript của
nhóm "thất bại" hoặc "chạy dở"; lượt Python của cùng nhóm và các nhóm khác giữ nguyên kết quả. Không
cảnh báo nào bị bỏ: một lượt chạy dở vẫn giữ các cảnh báo đã có, với lý do `run_incomplete`.
