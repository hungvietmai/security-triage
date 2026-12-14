# Kịch bản trình diễn ứng dụng

Kịch bản cho buổi bảo vệ, khoảng 12–15 phút. Mỗi bước ghi **điều cần nói**, **thao tác** và **điều
người xem thấy**. Mọi con số trên màn hình đều do API trả về từ dữ liệu thật; không có màn hình mẫu.
Cách khởi động và xử lý sự cố: [../van-hanh.md](../van-hanh.md).

## 0. Chuẩn bị (trước buổi bảo vệ, khoảng 15 phút)

1. Khởi động stack và chờ worker sẵn sàng:
   - `docker compose up -d`;
   - <http://127.0.0.1:8000/api/v1/health/ready> phải trả `"status":"ok"`, mục `workers` có
     `codeql`, `semgrep`, `bandit`, `eslint`.
2. Chạy sẵn một lượt quét để không phải chờ trước hội đồng. Lượt quét `curling@0.2.0` mất khoảng 3 phút:
   tạo dự án "Trình diễn", tab **Lượt quét** → **Tạo scan** → nguồn npm `curling`, phiên bản `0.2.0`,
   chế độ mặc định `minimal-v0.3`.
3. Chuẩn bị thư mục mẫu [mau-tai-len/](mau-tai-len/README.md) để tải lên trực tiếp.
4. Mở trình duyệt ở <http://127.0.0.1:5173>, cửa sổ rộng ≥ 1280 px, giao diện sáng.

## 1. Tổng quan hệ thống (1 phút)

- **Nói:** ứng dụng gộp cảnh báo của Semgrep, CodeQL, Bandit và ESLint theo vị trí trong mã, xếp thứ tự
  rà và chỉ lọc khi có bằng chứng được ghi lại.
- **Thao tác:** trang **Tổng quan**.
- **Thấy:**
  - các ô số: dự án, bản mã nguồn, lượt quét (kèm số đang chạy), mục cần rà, mục đã thẩm định;
  - câu ghi rõ số mục chỉ tính lượt quét có kết quả mới nhất của mỗi bản mã nguồn và chế độ, nên không
    đếm trùng;
  - **Lượt quét gần đây**, **Dịch vụ** (API, PostgreSQL, Redis, S3, worker).

## 2. Danh sách lượt quét (1 phút)

- **Thao tác:** menu **Lượt quét**. Lọc trạng thái "Thất bại", rồi bỏ lọc. Gõ `curling` vào ô tìm.
- **Thấy:**
  - mọi lượt quét với dự án, nguồn, chế độ, trạng thái và số mục theo từng danh sách: rà chính, tham
    khảo, đã lọc, ngoài phạm vi;
  - lượt quét không có kết quả ghi "—" chứ không ghi 0;
  - bộ lọc nằm trên URL nên gửi đường dẫn là mở đúng trạng thái đó.

## 3. Tải mã nguồn lên và quét (3 phút)

- **Nói:** ngoài gói npm và commit GitHub, người dùng tải lên tệp ZIP hoặc cả thư mục. Mã chỉ được phân
  tích tĩnh, không bao giờ chạy hay cài phụ thuộc. Máy chủ kiểm tra:
  - kích thước và số tệp;
  - đường dẫn tuyệt đối và `..`;
  - symlink, bị bỏ qua.
- **Thao tác:** mở dự án → tab **Mã nguồn** → **Tải mã nguồn lên** → tab **Thư mục** → chọn
  `docs/demo/mau-tai-len`.
  - Muốn cho thấy bộ lọc, chọn thư mục `frontend` của kho: hộp thoại đếm `node_modules/` và `dist/` rồi
    để chúng lại.
  - Bấm **Tải lên**.
- **Thấy:**
  - kết quả tải lên với số tệp và SHA-256;
  - tải lại đúng thư mục đó sẽ báo "đã có trong dự án".
- **Thao tác:** **Quét bản này** → giữ chế độ mặc định `minimal-v0.3` → **Tạo scan**.
- **Thấy:** trang lượt quét chuyển từ "Đang chờ" sang "Đang chạy", có nút **Hủy lượt quét**. Mẫu nhỏ quét
  xong trong khoảng 1–2 phút. Trong lúc chờ, chuyển sang lượt quét `curling` đã chạy sẵn (bước 4).

## 4. Kết quả một lượt quét (3 phút)

- **Thao tác:** mở lượt quét `curling@0.2.0`.
- **Thấy:**
  - bảng nhóm phân tích theo CWE;
  - thẻ **Chính sách lọc theo bằng chứng** của `minimal-v0.3`: số đề xuất lọc, các trạng thái bằng chứng; số "lọc
    theo bằng chứng" đứng riêng, không cộng với số có điều kiện;
  - danh sách rà chính trước, danh sách tham khảo sau, mỗi danh sách theo mức P1–P4.
- **Thao tác:** bấm vào mục P1.
- **Thấy trong bảng chi tiết:**
  - các cảnh báo gốc của từng công cụ, nút mở kết quả trong `report.sarif`;
  - trạng thái bằng chứng;
  - **hồ sơ bằng chứng** tám phần: nguồn, vị trí, bằng chứng mã, điều kiện, giả định, độ phủ, ưu tiên,
    quyết định;
  - câu "Trạng thái này mô tả bằng chứng của quy tắc, không phải kết luận rằng mã an toàn."
- **Thao tác:** tab báo cáo trước–sau → **Tải JSON** và **Tải SARIF**.

## 5. Phiếu thẩm định (2 phút)

- **Nói:** kết luận của người rà được lưu riêng, có lịch sử. Nó không bao giờ làm thay đổi danh sách, mức
  ưu tiên, SARIF hay báo cáo.
- **Thao tác:** trong chi tiết mục P1, chọn **Lỗ hổng thật**, ghi chú, tên người rà → **Lưu kết luận**.
  Chọn tiếp **Cần xem thêm** để thấy lịch sử.
- **Thấy:**
  - cột **Kết luận người rà** của bảng đơn vị, tách khỏi cột phân tích;
  - thẻ **Phiếu thẩm định**: "Đã thẩm định 1/… mục của danh sách rà chính";
  - nút **Tải phiếu (CSV)** mở được bằng Excel.

## 6. Cảnh báo toàn hệ thống (1 phút)

- **Thao tác:** menu **Cảnh báo**. Lọc **Kết luận người rà = Lỗ hổng thật**, rồi bỏ lọc và chọn
  **Danh sách = Đã lọc**.
- **Thấy:**
  - mục của mọi dự án, kèm dự án, nguồn, vị trí, nhóm CWE, mức, danh sách và kết luận;
  - bấm một dòng là mở đúng mục đó trong lượt quét của nó.
  - Phạm vi mặc định là lượt quét mới nhất có kết quả, như trang Tổng quan.

## 7. Câu hỏi thường gặp

- **"Không có cảnh báo nghĩa là mã an toàn?"** Không. Giao diện ghi rõ điều này. Một lượt quét hoàn tất
  một phần còn nêu công cụ nào và tệp nào chưa được phân tích.
- **"Mục đã lọc có mất không?"** Không. Mục đã lọc vẫn xem được cùng lý do lọc, cảnh báo gốc vẫn có trong
  SARIF với trạng thái suppression.
- **"Số liệu trên giao diện có khớp cơ sở dữ liệu?"** Mọi số đều do API tính. Kiểm thử tự động so số của
  danh sách với trang chi tiết từng lượt quét, xem mục 8.

## 8. Kiểm tra tự động trước buổi bảo vệ

```bash
cd frontend
FULL_STACK_URL=http://127.0.0.1:5173 npx playwright test app-completion-full-stack
```

Spec này đi lại các bước 1–6 trên stack thật: tải mẫu lên, quét, thẩm định, lọc và đối chiếu số. Kết quả
lần chạy gần nhất ghi ở [../plans/app-completion.md](../plans/app-completion.md).
