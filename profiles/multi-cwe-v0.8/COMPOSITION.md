# Đặc tả profile multi-cwe-v0.8

- **Ngày:** 2026-11-18.
- **Trạng thái:** **profile ghép thử nghiệm**. Thiết kế và kết quả nằm ở
  [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 28.
- **Nội dung:**
  - Profile này không có luật, truy vấn, chính sách hay quy tắc gạn của riêng nó.
  - Nó ghim manifest của sáu profile thành viên thuộc năm nhóm phân tích và quét chúng trong cùng một
    lượt, cách ghép `family-composition-v0.2`.
- **Khác `multi-cwe-v0.7`:** CWE-22 là **một** nhóm (`path-traversal`) cho cả hai ngôn ngữ, mỗi ngôn ngữ một
  thành viên. `multi-cwe-v0.7` có nhóm riêng `path-traversal-js`; nó được giữ nguyên vì đã được đo, và vẫn
  có ở form tạo lượt quét, ghi là thực nghiệm đã khóa, để tra cứu và tái lập.
- **Mốc đối chứng:** `multi-cwe-v0.6` (năm nhóm) và `multi-cwe-v0.7` (cảnh báo CWE-22 của JavaScript).

## 1. Thành viên

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.3` | xếp hạng và gạn (G1–G4) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.2` | chỉ phát hiện và giữ, CodeQL | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.3` | chỉ phát hiện và giữ, Semgrep + Bandit + CodeQL | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ, CodeQL | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ, CodeQL | Python, JavaScript/TypeScript |

- Năm thành viên của `multi-cwe-v0.6` giống hệt: cùng manifest, cùng hash.
- Thành viên thêm vào là `path-traversal-js-v0.2`: hai truy vấn CWE-22 chuẩn của CodeQL cho JavaScript, như
  `path-traversal-js-v0.1`, nhưng thuộc nhóm `path-traversal`.

## 2. Cách ghép `family-composition-v0.2`

- **Một thành viên cho mỗi cặp nhóm × ngôn ngữ.** Phạm vi ngôn ngữ của một thành viên là các ngôn ngữ có
  cấu hình trong manifest của nó. Hai thành viên của cùng một nhóm có chung một ngôn ngữ là lỗi cấu
  hình: profile bị từ chối khi nạp, với tên nhóm, ngôn ngữ và hai profile.
- **Trong một lượt ngôn ngữ**, mỗi nhóm có đúng một thành viên, nên mọi bước sau đó như
  `family-composition-v0.1`: thành viên đứng đầu chạy công cụ sàng lọc và tạo database CodeQL; mỗi thành
  viên khác chạy truy vấn của mình trên database đó, trong lượt `<công cụ>-<nhóm>`. Nhóm `path-traversal`
  có lượt `codeql-path-traversal` ở cả hai ngôn ngữ, mỗi ngôn ngữ một bản ghi lượt chạy và một SARIF gốc.
- **Phân loại và gạn theo thành viên.** Cảnh báo được gán nhóm theo lượt chạy, trước mọi phép gộp; cảnh
  báo của lượt JavaScript chỉ vào bộ gộp và bộ thẩm định của `path-traversal-js-v0.2` (không gạn), cảnh
  báo của lượt Python chỉ vào của `path-traversal-v0.2` (bằng chứng an toàn).
- **Báo cáo:** CWE-22 hiện một lần, với trạng thái, profile và số đơn vị theo từng ngôn ngữ. Mỗi ứng
  viên mang ngôn ngữ và profile thành viên đã xử lý nó.
- **Lỗi:** mức hoàn tất tính theo nhóm và theo ngôn ngữ. Lượt JavaScript của nhóm lỗi hay dở không đổi
  lượt Python của nhóm và các nhóm khác. Mọi cảnh báo nằm trong đúng một đơn vị.
- Trường hợp xấu nhất bằng `multi-cwe-v0.7` (14 160 giây).
