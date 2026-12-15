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
- **Thao tác:** trang **Tổng quan**. Bộ lọc **Cấu hình phân tích** đang ở cấu hình cải tiến
  `minimal-v0.3` (mặc định).
- **Thấy:**
  - các ô số tách bốn đại lượng: **dự án**, **bản mã nguồn** (kèm số bản có kết quả được tính), **lượt
    quét** của cấu hình (kèm số đang chạy và số lượt quét có kết quả được tính), **đơn vị cảnh báo cần rà**
    (kèm tham khảo, đã lọc, ngoài phạm vi) và số **đã có kết luận người rà**;
  - câu ghi rõ: trong mỗi cấu hình, mỗi bản mã nguồn chỉ tính lượt quét mới nhất có kết quả, không cộng dồn
    các lần quét lặp lại. Lượt quét thất bại, bị gián đoạn hay đã hủy chỉ được đếm là lượt quét;
  - **Lượt quét gần đây** (mỗi dòng ghi cấu hình của nó), **Dịch vụ** (API, PostgreSQL, Redis, S3,
    worker).
- **Thao tác:** chọn **Cấu hình thực nghiệm đề án · minimal-v0.2**, rồi **Tất cả cấu hình chuẩn**.
- **Thấy:**
  - với `minimal-v0.2`, các số của riêng cấu hình đó (nếu chưa quét bằng nó: "—" và tên các cấu hình có kết
    quả);
  - với **Tất cả cấu hình chuẩn**, bảng **Số liệu theo cấu hình**, mỗi cấu hình chuẩn một hàng, không có một
    tổng số đơn vị. Lời giải thích nói rằng cùng một mã quét bằng hai cấu hình được tính một lần cho mỗi cấu
    hình, nên cộng lại không ra số vị trí lỗi duy nhất. Các ô dự án, bản mã nguồn, lượt quét chỉ tính hai cấu
    hình chuẩn; nếu có cấu hình nghiên cứu, một dòng nêu số cấu hình đang ẩn;
  - URL ghi cấu hình đã chọn (`?profile=…`).
- **Nói (nếu được hỏi về các cấu hình khác):** các cấu hình nghiên cứu và thử nghiệm vẫn được giữ để tái lập
  nghiên cứu. Chúng hiện khi đánh dấu **Hiện cấu hình nghiên cứu và thử nghiệm**; khi đó lựa chọn trên thành
  **Mọi cấu hình (kể cả nghiên cứu, thử nghiệm)**, có thêm hàng **Lượt quét không ghi cấu hình** nếu có lượt
  quét cũ không lưu tên cấu hình. Không nên dùng chế độ này khi trình bày số liệu.

## 2. Danh sách lượt quét (1 phút)

- **Thao tác:** menu **Lượt quét**. Lọc trạng thái "Thất bại", rồi bỏ lọc. Gõ `curling` vào ô tìm.
- **Thấy:**
  - mọi lượt quét (mặc định mọi cấu hình; lọc được theo cấu hình) với dự án, nguồn, cấu hình, trạng thái và
    số đơn vị của chính lượt quét đó theo từng danh sách: rà chính, tham khảo, đã lọc, ngoài phạm vi;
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
- **Thao tác:** **Quét bản này** → giữ cấu hình mặc định `minimal-v0.3` → **Tạo scan**. Biểu mẫu chỉ liệt
  kê `minimal-v0.3` và `minimal-v0.2`; các cấu hình nghiên cứu hiện sau khi đánh dấu ô bên dưới.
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

- **Thao tác:** ở trang **Tổng quan**, bấm **Mở danh sách rà chính ở trang Cảnh báo** trong ô **Đơn vị cảnh
  báo cần rà**. Sau đó lọc **Kết luận người rà = Lỗ hổng thật**, rồi bỏ lọc và chọn **Danh sách = Đã lọc**.
- **Thấy:**
  - trang Cảnh báo mở với đúng cấu hình và danh sách của con số vừa bấm. Số "Danh sách rà chính" ở phần số
    liệu tổng bằng số trên trang Tổng quan;
  - đơn vị cảnh báo của mọi dự án, kèm dự án, nguồn, cấu hình, vị trí, nhóm CWE, mức, danh sách và kết
    luận;
  - bấm một dòng là mở đúng mục đó trong lượt quét của nó;
  - phạm vi luôn là lượt quét mới nhất có kết quả trong cấu hình đã chọn, như trang Tổng quan; bộ chọn phạm
    vi (cộng dồn lần quét lặp lại) chỉ có ở chế độ nghiên cứu. Chọn **Tất cả cấu hình chuẩn** thì trang ghi
    rằng một vị trí có thể xuất hiện một lần cho mỗi cấu hình, và bấm một số trong bảng theo cấu hình mở
    trang Cảnh báo có tổng bằng đúng số đó.

## 7. Câu hỏi thường gặp

- **"Không có cảnh báo nghĩa là mã an toàn?"** Không. Giao diện ghi rõ điều này. Một lượt quét hoàn tất
  một phần còn nêu công cụ nào và tệp nào chưa được phân tích.
- **"Mục đã lọc có mất không?"** Không. Mục đã lọc vẫn xem được cùng lý do lọc, cảnh báo gốc vẫn có trong
  SARIF với trạng thái suppression.
- **"Số liệu trên giao diện có khớp cơ sở dữ liệu?"** Mọi số đều do API tính. Kiểm thử tự động so số của
  danh sách với trang chi tiết từng lượt quét, và số của trang Tổng quan với API theo từng cấu hình, xem
  mục 8.
- **"Có xóa được dữ liệu không? Có xóa nhầm dữ liệu nghiên cứu không?"** Dự án, bản mã nguồn và lượt quét
  được lưu trữ, chuyển vào Thùng rác, khôi phục, rồi mới xóa vĩnh viễn (gõ đúng tên), luôn sau khi xem phạm vi
  ảnh hưởng. Dữ liệu thực nghiệm của đề án mang nhãn **Dữ liệu nghiên cứu**: chỉ lưu trữ được, backend từ chối
  chuyển vào Thùng rác hay xóa. Không có thao tác xóa từng cảnh báo; đúng hay sai do phiếu thẩm định ghi.
- **"Quét lại nhiều lần có làm số tăng không?"** Không. Trong một cấu hình, mỗi bản mã nguồn chỉ tính lượt
  quét mới nhất có kết quả. Số lượt quét thì tăng, vì đó là số lần chạy.
- **"Tổng các cấu hình có phải số lỗi duy nhất không?"** Không. Cùng một mã quét bằng hai cấu hình được tính
  một lần cho mỗi cấu hình. Hệ thống chưa hợp nhất cảnh báo giữa các cấu hình vì chưa có phương pháp ánh xạ
  đáng tin cậy, nên trang chỉ trình bày số theo từng cấu hình.

## 8. Kiểm tra tự động trước buổi bảo vệ

Trên stack trình diễn chỉ chạy spec **chỉ đọc**; nó không ghi gì (mọi yêu cầu khác GET/HEAD bị chặn và làm
spec thất bại):

```bash
cd frontend
DEMO_SMOKE_URL=http://127.0.0.1:5173 npx playwright test demo-smoke
```

Spec có ghi dữ liệu chạy trên một stack thử riêng (ví dụ project `st-data`, cổng 55173; xem
[../van-hanh.md](../van-hanh.md) mục 8.7). Nó từ chối địa chỉ của stack trình diễn (cổng 5173 hay 8000) trừ khi
đặt `FULL_STACK_ALLOW_DEMO=1`, và sau lần chạy tự hủy, chuyển vào Thùng rác rồi xóa vĩnh viễn mọi dự án nó tạo:

```bash
cd frontend
FULL_STACK_URL=http://127.0.0.1:55173 npx playwright test app-completion-full-stack
```

Spec này đi lại các bước 1–6 trên stack thật: tải mẫu lên, quét, thẩm định, lọc và đối chiếu số. Số trên
trang Tổng quan được đối chiếu với `/overview?profile=minimal-v0.3`. Với "Tất cả cấu hình chuẩn", từng hàng
được đối chiếu với `/overview?profile=` của cấu hình đó, các ô với
`/overview?profile=minimal-v0.3&profile=minimal-v0.2`, và dòng cấu hình đang ẩn với `by_profile`. Ở chế độ
nghiên cứu, bảng phải có một hàng cho mỗi phần tử `by_profile`. Kết quả lần chạy gần nhất ghi ở
[../plans/app-completion.md](../plans/app-completion.md).
