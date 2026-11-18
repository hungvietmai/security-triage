# Chọn dạng cảnh báo sai CWE-22 JavaScript trên dữ liệu phát triển: không dạng nào đủ căn cứ

Ngày 2026-11-18. Dữ liệu phát triển: 29 ca GHSA npm (phần `development` của kiểm kê đã chốt lúc
2026-11-18T02:14:22Z), 58 snapshot. Hai truy vấn chuẩn đã ghim (`js/path-injection`, `js/zipslip`) chạy
riêng trong image worker (`dev_run.py`), 56 snapshot hoàn tất, 2 lỗi (kho của `fastify-static` có một
mục mà bộ giải nén của ứng dụng từ chối).

## Kết quả phát hiện

- 41 cảnh báo, đều `js/path-injection`; 40 đơn vị (21 trước bản vá, 19 bản vá) ở 8 snapshot của 4 ca.
- 85 vị trí lỗi đã biết (nhãn từ advisory và bản vá, 21 ca): 8 được báo, ở 3/21 ca.
- 6 vị trí đã vá vẫn bị báo ở commit bản vá.

## Nhãn của 40 đơn vị (một người gán là trợ lý AI, gói chỉ có mã)

| Nhãn / loại | Đơn vị | Kho | Cơ chế an toàn cụ thể |
|---|---:|---|---|
| Có lỗi | 9 | `localhost-now` 2, `mcphub` 3, `send` 4 | — |
| An toàn / `contained` | 4 | `send` | Bản vá chuẩn hóa `join(root, path)` rồi so tiền tố bằng `path.substr(0, root.length) !== root` (trả 403) trong `pipe()`; bốn thao tác tệp nằm ở các phương thức khác được gọi sau đó |
| An toàn / `contained` | 1 | `mcphub` | Hàm phụ kiểm tên bằng regex danh sách cho phép rồi ném lỗi, và hàm phụ khác `resolve` + `relative` + `startsWith('..')` rồi ném lỗi |
| An toàn / `not_external` | 12 (6 chỗ × 2 snapshot) | `payload` | Đường dẫn dựng từ cấu hình của nhà phát triển; CodeQL nối luồng từ một handler đăng nhập qua đối tượng cấu hình |
| An toàn / `not_external` | 8 (4 chỗ × 2 snapshot) | `mcphub` | `path.dirname(req.file.path)` bỏ phần tên tệp, chỉ còn thư mục đích cố định của multer |
| An toàn / `name_only` | 6 | `mcphub` | Chỉ còn phần tên |

## Áp tiêu chí đã chốt (PROTOCOL-INVENTORY.md §5)

Một dạng là lặp lại khi ít nhất 3 đơn vị An toàn thuộc ít nhất 2 kho có **chung một lý do an toàn kiểm
tra được bằng phân tích tĩnh**. Đọc "lý do" là cơ chế cụ thể mà một truy vấn bằng chứng phải nhận ra:

- So tiền tố bằng `substr` sau chuẩn hóa: 4 đơn vị, **1 kho**.
- `dirname` của đường dẫn tải lên multer: 8 đơn vị, **1 kho**.
- Luồng qua đối tượng cấu hình: 12 đơn vị, **1 kho**; không có phép kiểm tĩnh cục bộ nào chứng minh được.
- Chỉ còn phần tên: 6 đơn vị, **1 kho**.
- Hàm phụ kiểm rồi ném lỗi: 1 đơn vị, 1 kho.

Gộp theo loại (`contained` 5 đơn vị ở 2 kho, `not_external` 20 ở 2 kho) thì đạt về số, nhưng mỗi loại
gồm hai cơ chế khác nhau; một điều kiện gạn cho một cơ chế chỉ chạm tới một kho.

**Quyết định:** không viết điều kiện gạn cho nhóm `path-traversal-js`. Profile `path-traversal-js-v0.1` giữ
là profile chỉ phát hiện; phép đo trên tập giữ lại đo phát hiện và khối lượng rà, với "sau thẩm định" bằng
"sau gộp" vì không có điều kiện gạn. Ứng viên rõ nhất cho một đợt sau là phép kiểm tiền tố bằng `substr`
của bản vá `send` (bốn cảnh báo sai trên commit đã vá), nhưng cần thêm ca ở kho khác trước khi đặt điều kiện.
