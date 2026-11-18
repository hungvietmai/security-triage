# Lệch khỏi giao thức của nguồn chủ đề `multer`

**T1 (2026-11-18T09:23:13+00:00, sau khi quét 7/12 ca phát triển, trước khi dựng thêm ca).** Tiêu chí "khai báo multer" cho 0 cảnh
báo tải lên trên 7 ca phát triển đầu: ứng dụng mẫu thường đưa tệp lên dịch vụ đám mây, nên đường dẫn đã lưu không tới
thao tác tệp nào và CodeQL không có gì để báo. Từ nay một ca còn cần một tệp JS/TS đủ điều kiện (ngoài `node_modules`,
không thuộc kiểm thử, dist, build, vendor) mà văn bản vừa đọc `.path` của `req.file`/`req.files` vừa nhập `fs`
(biểu thức `USES` và `FS` trong `build_cases_t1.py`, SHA-256 `8c731e475a43ffc23b0b1c6a382279918923eacef7fcbed84bc26e17e3e828ec`). Chỉ đọc văn bản tệp, không chạy gì.
Áp dụng cho phần phát triển từ ứng viên kế tiếp (12 ca đã dựng giữ nguyên, ghi `before_t1`) và cho **cả** phần đánh giá
bổ sung khi nó được mở sau khi khóa quy tắc. Ngân sách: tối đa **15** ca phát triển qua bộ lọc này; trước khi chạy
CodeQL, liệt kê các cấu hình lưu tệp dưới dạng văn bản. Nếu sau đó vẫn chưa đủ 3 phép kiểm độc lập ở 2 kho: dừng, giữ
G6 tắt, giữ tập dự trữ niêm phong và báo lại chủ đề án.
