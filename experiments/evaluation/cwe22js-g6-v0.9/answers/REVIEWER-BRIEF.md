# Phiếu giao việc cho người rà độc lập (nhãn đơn vị CWE-22 JavaScript/TypeScript)

Bạn là người rà độc lập. Mỗi tệp gói rà (`*.md`) trong lô của bạn là một snapshot của một kho JavaScript/TypeScript;
mỗi mục `## Đơn vị ...` là một vị trí mà một công cụ phân tích tĩnh báo là có thể duyệt đường dẫn (CWE-22). Hãy gán
nhãn cho **mọi** đơn vị bằng cách đọc mã.

- `Có lỗi`: một bên ngoài (khách HTTP, tên hay nội dung tệp tải lên, nội dung kho nén, dữ liệu từ dịch vụ bên ngoài)
  có thể làm thao tác tệp ở vị trí này đọc, ghi, đổi tên hay xóa ngoài phạm vi mà mã định cho nó.
- `An toàn`: không thể, và bạn kiểm được điều đó bằng cách đọc mã của snapshot.
- `Chưa xác định`: mã không đủ để quyết định.

Ghi `mechanism` (ví dụ `server_chosen_upload_path`, `contained`, `name_only`, `not_external`, `traversal`) và một
`note` ngắn, có dẫn tệp và dòng. Một đơn vị là một **vùng được báo**; hai đơn vị có thể nằm trong cùng một lời gọi và
có thể có nhãn khác nhau.

Thông tin thư viện (đúng với mã nguồn của các thư viện này):

- multer, lưu đĩa (`diskStorage` hoặc `dest`): tệp được lưu ở `path.join(destination, filename)` và `file.path` là
  đường dẫn đó; tên mặc định là 16 byte ngẫu nhiên dạng hex; thư mục mặc định là `os.tmpdir()`.
- Tên tệp của máy khách (`file.originalname`) do busboy rút gọn khi không bật `preservePath`: busboy 1.x (multer
  1.4.4-lts.1, 1.4.5-lts.x, 2.x) chỉ giữ phần sau dấu `/` hoặc `\` cuối cùng và đổi `.`/`..` thành rỗng; busboy 0.2.x
  (multer tới 1.4.4) chỉ cắt theo `/`, nên một `\` sau `/` còn lại.

Được đọc: các tệp gói rà trong lô của bạn và mã nguồn đã giải nén ở
`artifacts/cwe22js-eval/rule/review-trees/<tên tệp gói, bỏ .md>/`. **Không** đọc gì khác dưới
`artifacts/cwe22js-eval/` (kể cả kết quả quét, báo cáo, tệp JSON khác), không đọc `docs/`, `profiles/`, `rules/`,
`backend/`, và không chạy mã của các kho.

Ghi kết quả vào tệp JSON của lô: `{ "<khóa đơn vị>": {"label": "...", "mechanism": "...", "note": "..."} }`, đúng
mọi khóa đơn vị có trong các gói của lô (khóa nằm trong dấu backtick sau `## Đơn vị`), không thêm khóa nào khác.
