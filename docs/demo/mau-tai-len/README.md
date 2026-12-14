# Mẫu tải lên cho buổi trình diễn

Thư mục nhỏ này **cố ý chứa mã có lỗ hổng**. Nó chỉ dùng để trình diễn chức năng "Tải mã nguồn lên":
chọn cả thư mục `mau-tai-len` trong hộp thoại, hoặc nén nó thành ZIP. Không chạy mã này.

- Đây là đầu vào dựng sẵn để trình diễn, không phải dữ liệu thực nghiệm. Không dùng nó cho bất kỳ số
  đo nào của đề án.
- `app.py` (Python) và `server.js` (JavaScript) truyền tham số HTTP thẳng vào lệnh hệ điều hành
  (CWE-78). Mỗi tệp có thêm một lời gọi chỉ dùng hằng để so sánh.
- Muốn thấy bộ lọc thư mục loại trừ hoạt động, chọn thư mục `frontend` của chính kho này. Hộp thoại
  đếm các tệp trong `node_modules/` và `dist/` rồi mặc định để chúng lại.
