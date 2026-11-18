# Kết quả trên dữ liệu phát triển của quy tắc G6 (trước khi khóa, 2026-11-18)

## Nguồn dữ liệu phát triển

| Nguồn | Chốt lúc | Ca phát triển | Ca có cảnh báo CWE-22 JS | Ghi chú |
|---|---|---:|---:|---|
| Dữ liệu phát triển gốc (`../ghsa/`) | 02:14:22Z | 29 (quét lại 4 kho có cảnh báo) | 4 | `payload` không quét lại được lần này (tạo database/phân tích hết giờ); theo luồng đã lưu, nguồn của nó không phải tệp tải lên nên G6 không thể gạn: **giữ theo lập luận, không phải theo phép đo** |
| `../upload/` (advisory CWE-434) | 08:10:36Z | 0 | 0 | 53 advisory, 3 ứng viên |
| `../extra/` (biến thể path traversal) | 08:13:25Z | 5 | 0 | 2 ca không tạo được database (hết giờ, lỗi) |
| `../multer/` (advisory npm khai báo multer ở `package.json` gốc) | 08:31:20Z | 2 | 2 | Lệch M1: chỉ 57 trang advisory |
| `../topic/` (kho gắn chủ đề `multer`) | 09:07:34Z | 12 + 15 (lệch T1) | 4 + 10 (9 có cảnh báo tải lên) | T1: chỉ giữ kho có tệp đọc `req.file(s)….path` và nhập `fs` |

Tổng: 109 đơn vị CWE-22 JS ở 18 kho.

## Quyết định của G6 (mã của ứng dụng, `emulate_g6.py`; diễn tập qua API, `rehearsal-score.json`)

| Kho | Mục CWE-22 JS | Bị gạn | Bị giữ | Nhãn của mục bị gạn |
|---|---:|---:|---:|---|
| `samanhappy/mcphub` trước vá | 11 | 7 | 4 (Có lỗi 111, 112, cả hai cảnh báo ở 116) | An toàn (người gán A của đợt trước) |
| `samanhappy/mcphub` sau vá | 8 | 8 | 0 | An toàn (người gán A) |
| `SayanSaha2003/careerpilot-ai` | 4 | 4 | 0 | An toàn (phiên điều phối, **sau khi đã thấy quyết định**) |
| `alibia-phanuel/Integrate-Whatsapp-API-with-Node.js` | 3 | 2 | 1 (`req.body`, chưa gán) | An toàn (phiên điều phối, sau khi đã thấy quyết định) |
| 15 kho khác có cảnh báo (`visionmedia/send`, `DCKT/localhost-now`, `whyour/qinglong`…) | 83 | 0 | 83 | — |

**Ba số:** 21 mục gạn đúng, **3 phép kiểm độc lập** (ba chữ ký cấu hình khác nhau: thư mục `process.cwd()` + tên
`path.parse(...).name` của `mcphub`; thư mục hằng + tên `Date.now() + "-" + originalname` của `SayanSaha`;
`multer({ dest })` của `alibia`), **3 kho**; 0 gạn nhầm. Đạt ngưỡng của đợt mới (ít nhất 3 phép kiểm độc lập ở ít
nhất 2 kho) và tiêu chí cũ (3 mục ở 2 kho).

## Lưu ý khi đọc

- `mcphub` là ca dẫn tới thiết kế. Chứng minh ở `SayanSaha` chỉ có sau khi chính kho này làm lộ một lỗi của gói
  (phép kiểm "phần neo" không đi qua phép nối lồng nhau `(Date.now() + "-") + originalname`); lỗi được sửa và có
  ca kiểm thử riêng. `alibia` được chứng minh mà không làm thay đổi gói nào.
- Sáu nhãn mới do phiên điều phối gán, sau khi đã thấy quyết định của hệ thống; chúng là nhãn phát triển, không
  phải phép đo.
- Rà soát âm thanh trước khi khóa: busboy 0.2/0.3 (multer tới 1.4.4 và các bản 2.0.0 tiền phát hành) giữ `\`
  sau `/` trong tên tệp của máy khách, là dấu phân cách trên máy chủ Windows. Gói chỉ nhận `originalname` thô khi
  mọi `package.json` khai báo multer chốt phiên bản dùng busboy 1.x; bộ kiểm thử `adv-old-multer` và
  `adv-lts-caret` giữ mục.
- Lượt bằng chứng: 88 giây khi worker chưa biên dịch truy vấn (lượt đầu sau khi khởi động), 5–8 giây sau đó.
