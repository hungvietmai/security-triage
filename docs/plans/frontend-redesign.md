# Thiết kế lại frontend (16/12/2026)

Mục tiêu: chủ đề án đặt ngày 16/12/2026.
- Thiết kế lại toàn bộ giao diện thành một sản phẩm hiện đại, chuyên nghiệp và nhất quán, không dừng ở việc đổi màu.
- Giữ nguyên mọi chức năng, dữ liệu thật và backend.
- Làm và nghiệm thu trên môi trường cách ly (`st-rehearsal`, `st-test`), không chạm bản trình diễn `st-defence` đã
  đóng băng.

## 1. Mốc và ràng buộc

- **Mốc trước khi thiết kế lại:** `2d6c079`. Ảnh "trước" (62 ảnh desktop 1440, di động 390 và nền tối) chụp trên
  `st-rehearsal` bằng script chỉ đọc. Lưu ngoài kho, ở `D:\st-audit\redesign\before`.
- **Không đổi:**
  - backend, `compose.yaml`, `infra/`, `openapi.json`;
  - hai cấu hình `minimal-v0.2` và `minimal-v0.3`, mọi profile và dữ liệu thực nghiệm.
- **Hợp đồng giao diện, giữ nguyên:**
  - mọi chữ hiển thị, `aria-label`, vai trò ARIA và nhãn của trường;
  - đường dẫn và tham số URL (`tab`, `list`, `reviewList`, `unit`, `tier`, `tool`, `family`, `order`, `profile`,
    `research`, `q`, `state`, `page`…).
  - Đây là những gì kiểm thử Vitest, spec Playwright, lượt duyệt kịch bản trình diễn và chính kịch bản dựa vào.
  - Được thêm phần tử bao, nhóm, tiêu đề phụ và chữ mới. Không bỏ hay đổi chữ cũ.
  - Mọi kiểm thử phải sửa đều được ghi ở mục 5, kèm lý do: đổi tên, hay đổi hành vi.
- **CSP của nginx** (`default-src 'self'`, `style-src 'self' 'unsafe-inline'`, `font-src 'self' data:`):
  - không dùng phông, ảnh hay script từ nguồn ngoài;
  - phông được đóng gói qua `@fontsource-variable`;
  - kiểm trên image nginx đã dựng, mở bảng điều khiển trình duyệt.

## 2. Định hướng thị giác

- **Tính cách:** công cụ phân tích bảo mật, bình tĩnh và đáng tin. Dữ liệu là trung tâm; màu chỉ dùng để chỉ trạng
  thái hay hành động.
- **Màu:**
  - nền trung tính hơi lạnh; thẻ trắng có viền mảnh;
  - màu thương hiệu chàm (indigo) cho hành động chính, liên kết và mục đang chọn;
  - thanh bên tối ở cả hai chế độ, để khung ứng dụng có bản sắc.
- **Màu trạng thái** theo bảng trạng thái của kỹ năng dataviz: tốt `#0aac23`, cảnh báo `#fbb315`, nghiêm trọng
  `#f18a59`, nguy cấp `#dc3c3d`.
  - Luôn đi kèm chấm hay biểu tượng và nhãn chữ; chữ dùng màu chữ, không dùng màu trạng thái.
  - Bậc ưu tiên: P1 nguy cấp, P2 nghiêm trọng, P3 cảnh báo, P4 trung tính, U trung tính viền đứt.
  - Trạng thái lượt quét: `completed` tốt, `partial` cảnh báo, `failed` nguy cấp, `interrupted` nghiêm trọng,
    `running` thương hiệu có chấm nhấp nháy, `queued` và `cancelled` trung tính.
- **Chữ:**
  - Geist Variable cho giao diện, Geist Mono Variable cho mã, đường dẫn, mã băm và mã lượt quét;
  - số dùng `tabular-nums`;
  - thang tiêu đề: trang 24/28 px, mục 16 px, phụ 14 px.
- **Bố cục:**
  - nội dung rộng tối đa 1440 px, lề 16/24/32 px theo cỡ màn hình;
  - khoảng cách theo bậc 4 px; thẻ bo 12 px, bóng rất nhẹ.

## 3. Thành phần dùng chung (`src/components/common`)

- `PageHeader`: dòng phụ (eyebrow), tiêu đề, mô tả, hàng thông tin phụ (meta) và nút hành động; xuống dòng gọn trên di
  động.
- `StatTile`: số lớn, nhãn, gợi ý, biểu tượng trong ô màu nhạt, liên kết tùy chọn.
- `ToneBadge` và `StatusDot`: nhãn có sắc thái (`neutral`, `brand`, `success`, `warning`, `serious`, `critical`) cho
  trạng thái, bậc ưu tiên và kết luận.
- `SectionCard`: thẻ có đầu mục (tiêu đề, mô tả, hành động) và thân.
- `TableFrame`: khung bảng có viền, đầu bảng nền nhạt, cuộn ngang trên màn hình hẹp.
- `FilterBar`: hàng bộ lọc thống nhất.
- `DescriptionList`: lưới nhãn–giá trị cho thông tin chi tiết.
- `SectionNav`: mục lục dính trong trang dài; neo tới các mục, không ẩn nội dung.

## 4. Kiến trúc thông tin theo trang

- **Khung:**
  - thanh bên tối có nhóm điều hướng và trạng thái hệ thống;
  - thanh trên có breadcrumb, API docs và chế độ màu;
  - trên di động thanh bên là ngăn trượt.
- **Tổng quan:** đầu trang có bộ chọn cấu hình; hàng số liệu chính; "Lượt quét gần đây" và "Dịch vụ" cạnh nhau;
  dự án gần đây; tiến độ quy trình thu gọn thành dải các bước.
- **Dự án, Lượt quét, Cảnh báo, Thùng rác:** thanh lọc trong thẻ, bảng trong `TableFrame`, phân trang ở chân bảng.
- **Chi tiết dự án:** đầu trang có thông tin nguồn; các tab sẵn có (`?tab=`) được trình bày như thanh điều hướng
  của trang.
- **Chi tiết lượt quét** (trang dài nhất, khoảng 7 000 px):
  - đầu trang có trạng thái, cấu hình và nguồn, rồi dải số liệu;
  - mục lục dính, rồi danh sách đơn vị cảnh báo là nội dung chính, đặt lên trước;
  - sau đó các nhóm CWE, báo cáo, chính sách, phiếu thẩm định, so sánh, quản lý dữ liệu và chi tiết kỹ thuật (thông
    tin lượt quét, các lượt công cụ);
  - mọi mục vẫn hiển thị, không giấu sau tab.
- **Ngăn chi tiết đơn vị và ngăn SARIF:** đầu ngăn có bậc ưu tiên và vị trí; các khối có tiêu đề; mã trong khung đơn
  cách.
- **Hộp thoại** (tạo dự án, tải mã nguồn, tạo lượt quét): bố cục trường thống nhất, mô tả ngắn, nút ở chân.
- **Hệ thống, trang 404:** thẻ dịch vụ theo trạng thái; trang lỗi có hướng dẫn quay lại.

## 5. Kiểm chứng

- **Mỗi trang:** `npm run check` (kiểu, lint, định dạng, Vitest).
- **Toàn bộ:**
  - `npm run build`;
  - spec E2E dùng HTTP giả;
  - spec toàn stack có ghi dữ liệu chạy trên `st-test`;
  - lượt duyệt kịch bản trình diễn 24 điểm trên `st-rehearsal` chạy image frontend mới;
  - ảnh "sau" bằng cùng script.
- **Đánh giá UI/UX độc lập:** một tác tử mới, chỉ nhận hai thư mục ảnh, địa chỉ tập dượt và tiêu chí. Rà mã riêng.
- **Kiểm thử phải sửa:** chưa có.

## 6. Triển khai để nghiệm thu

- Chỉ dựng lại image `frontend`, gắn tag riêng. `st-rehearsal` dùng image đó qua một tệp override thứ hai; bộ image
  ghim vẫn là mặc định.
- `git diff 2d6c079..HEAD` phải rỗng ở `backend/`, `compose.yaml`, `infra/` và `frontend/openapi.json`. Mọi thay đổi
  `frontend/nginx.conf` được nêu riêng.
- Bản trình diễn `st-defence` chỉ được cập nhật sau khi chủ đề án nghiệm thu trên `st-rehearsal`.
