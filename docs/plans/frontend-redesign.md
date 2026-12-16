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
  - **Chỗ đổi chữ có chủ đích.** Không kiểm thử nào dựa vào các chỗ này, và lượt duyệt 24 điểm vẫn đạt:
    - danh sách dự án: hai cột "Tên dự án" và "Mô tả" gộp thành một, đầu cột "Tên dự án · Mô tả"; dự án không có
      mô tả không còn hiện "—";
    - trang dự án: bước tiếp theo thứ nhất rút gọn thành "Chọn nguồn và tạo scan."; nút "Tạo scan" chuyển từ thẻ
      tổng quan và tab lượt quét lên đầu trang;
    - lượt chạy công cụ: trạng thái tách sang cột riêng, không còn ở cuối dòng "… · completed";
    - "Tạo lúc" của snapshot hiện dạng tương đối, ngày giờ đầy đủ trong tooltip;
    - tên cho trình đọc màn hình: các nút đóng dạng biểu tượng là "Thoát" (trước là "Close"), nút thanh bên
      "Ẩn/hiện thanh bên" (trước là "Toggle Sidebar"), liên kết của lượt quét gần đây mang tên dự án.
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
- **Kiểm thử phải sửa:** không có. Không kiểm thử nào bị sửa trong đợt này.

## 6. Triển khai để nghiệm thu

- Chỉ dựng lại image `frontend`, gắn tag riêng. `st-rehearsal` dùng image đó qua một tệp override thứ hai; bộ image
  ghim vẫn là mặc định.
- `git diff 2d6c079..HEAD` phải rỗng ở `backend/`, `compose.yaml`, `infra/` và `frontend/openapi.json`. Mọi thay đổi
  `frontend/nginx.conf` được nêu riêng.
- Bản trình diễn `st-defence` chỉ được cập nhật sau khi chủ đề án nghiệm thu trên `st-rehearsal`.

## 7. Kết quả (16/12/2026)

**Cách làm.**
- Phần nền (token, khung, thành phần dùng chung, trang Tổng quan) làm trước.
- Ba tác tử con làm song song, mỗi tác tử một nhóm tệp riêng trên một nhánh riêng:
  - trang lượt quét, ngăn đơn vị, ngăn SARIF và trang so sánh;
  - dự án, trang dự án và ba hộp thoại;
  - các danh sách, quản lý dữ liệu, trang hệ thống và trang lỗi.
- Ba nhánh được gộp vào `feat/app-completion`, sau đó sửa các điểm chung.
- Dọn mã chết theo knip:
  - gỡ `NotImplemented` và hai thành phần vendored `card`, `pagination`;
  - gỡ hai export không ai dùng;
  - bỏ từ khóa `export` của các hàm chỉ dùng trong chính module của nó.

**Đánh giá độc lập.**
- **UI/UX:** một tác tử mới chỉ nhận hai thư mục ảnh, địa chỉ tập dượt và tiêu chí. Nó kiểm bằng Playwright ở 1440,
  1024, 768 và 390, kèm axe-core.
  - Kết luận "đạt một phần": không có lỗi chặn, 6 vấn đề lớn, 8 vấn đề nhỏ.
  - Đã sửa:
    - thanh bên ở máy tính bảng;
    - landmark và liên kết bỏ qua;
    - trả tiêu điểm khi đóng ngăn đơn vị;
    - ba cột phụ của bảng đơn vị ẩn dưới 1536 px (vẫn có trong ngăn);
    - bỏ yêu cầu theo từng dòng ở danh sách dự án;
    - số liệu trang Cảnh báo thu gọn;
    - tên tiếng Việt cho các nút;
    - tên liên kết, độ tương phản, tiêu đề h1 của trang 404.
  - Vòng 2, trên bản sau các sửa đổi, vẫn kết luận "đạt một phần" vì một lỗi chặn mới: ở 1024–1279 px, nhãn nhóm vô
    hình của thanh bên thu gọn đè lên hai biểu tượng. Kèm theo hai hồi quy:
    - các bảng không cuộn cũng thành điểm dừng Tab;
    - dịch chuyển bố cục lúc tải ở 768 và 390 px.
  - Đã sửa cả ba.
  - Vòng 3, trên bản cuối `4d59997` (image `69d73f17ca84`), kết luận **"đạt"**:
    - lỗi chặn và hai hồi quy đã hết;
    - axe-core báo 0 vi phạm và không trang nào tràn ngang trong 52 lượt chạy (13 trang ở 1440, 1024, 390 và 1440 nền
      tối);
    - ngăn đơn vị, hộp thoại, menu di động, trạng thái tải và lỗi, chọn hàng loạt đều như vòng 2.
  - Dịch chuyển bố cục còn lại:
    - trang lượt quét ở 768 px: 0,165 ở lần tải đầu, 0,007–0,05 khi phông đã trong bộ đệm. Đó là lúc phông Geist tự lưu
      trữ thay phông dự phòng; nạp trước phông, hay dùng phông dự phòng cùng cỡ, sẽ bỏ được;
    - tab Cảnh báo của dự án ở 768 px: 0,08, do dữ liệu thay khung chờ, dưới ngưỡng 0,1.
  - Còn lại:
    - bảng đơn vị và bảng Cảnh báo cuộn ngang trên điện thoại (cột "Nguồn" được giữ theo bản rà mã);
    - ở 1024 px và nhỏ hơn, danh sách ở trang Cảnh báo bắt đầu dưới màn hình đầu;
    - mã thô như `D20_STRONG` vẫn hiện trong ngăn đơn vị;
    - "Profile", "Tạo scan" và "Không tìm thấy scan." giữ nguyên vì kiểm thử và kịch bản dùng chúng.
- **Rà mã:** một tác tử khác nhận diff `2d6c079..HEAD -- frontend/src`.
  - Một lỗi quan trọng (yêu cầu theo từng dòng), đã sửa.
  - Sáu điểm nhỏ, đã sửa:
    - các cột bị ẩn mà nội dung không có ở chỗ khác;
    - thanh thao tác hàng loạt che thanh tab;
    - mục lục đánh dấu sai mục;
    - dấu "—" của snapshot không có mã băm;
    - mã trùng lặp;
    - một câu hướng dẫn lệch với vị trí nút.

**Kiểm chứng trên bản cuối `4d59997`.**
- Vitest: 39 tệp, 305 kiểm thử đạt.
- Image frontend `st-rehearsal-frontend:redesign` (`69d73f17ca84`) trên `st-rehearsal`:
  - lượt duyệt kịch bản bảo vệ 24/24;
  - spec chỉ đọc (so sánh, sổ lý do CWE-22, phạm vi rà, `demo-smoke`) 10/10;
  - 44 tổ hợp trang × độ rộng không tràn ngang;
  - trang nào cũng có đúng một h1;
  - `/projects` gọi 2 yêu cầu API;
  - bấm chuột thật vào giữa sáu biểu tượng của thanh bên thu gọn ở 1024 và 1279 px: cả sáu mở đúng trang;
  - không còn bảng không cuộn nào nhận Tab;
  - ở 1440 px, dòng kết quả đầu tiên của trang Cảnh báo ở y = 773 (trước khi thiết kế lại khoảng 720) và của tab
    Cảnh báo trong trang dự án ở y = 883 (trước khoảng 750), đều trong màn hình đầu cao 900 px.
- `st-test`, cùng mã:
  - `app-completion-full-stack` 7/7 và `data-management-full-stack` 1/1;
  - các spec dùng HTTP giả 4/4.
- Ảnh trước/sau: `D:\st-audit\redesign\before` và `D:\st-audit\redesign\after`, 62 ảnh mỗi bộ, cùng script.
- CI trên `64c230c`: cả năm job xanh (run 49629865117). Các commit sau đó chỉ đổi giao diện và tài liệu; CI của commit
  cuối được ghi ở `docs/validation.md`.
- Chín spec `multi-cwe-*-full-stack` chạy trên `st-test` với bản cuối, đủ 12/12 phép.
  - Mỗi spec tạo lượt quét thật trên kho phát triển, từ biểu mẫu tới tệp SARIF tải về.
  - Lần chạy đầu: 10 đạt, 2 bỏ qua. Hai phép bỏ qua thuộc `multi-cwe-v08-full-stack`, vì thiếu hai lượt quét chuẩn bị
    trên đầu vào phát triển `experiments/evaluation/cwe22js-ghsa-v0.7/dev-input/six-families`.
  - Hai lượt đó đã dựng trên `st-test`:
    - một lượt `multi-cwe-v0.8` sạch;
    - một lượt chạy trên worker tiêm lỗi riêng, theo cách của đợt CWE-22 (trình bao `codeql` của
      `cwe22js-ghsa-v0.7/fault/`, chế độ "báo chưa hoàn tất" cho bước CWE-22 JavaScript). Lượt này ra `partial`.
  - Sau đó `multi-cwe-v08-full-stack` đạt 3/3. Worker tiêm lỗi đã gỡ.
  - Đầu ra ở `D:\st-audit\redesign\e2e-multi-cwe`.
- **Kích thước bundle** (gzip, trước → sau):
  - trang lượt quét 17,9 → 23,7 kB, trang dự án 17,6 → 20,1 kB, Tổng quan 4,4 → 5,0 kB;
  - phần chung (React, TanStack, form, UI) gần như không đổi: 65,4 → 66,9 kB cho `ui`;
  - thêm phông Geist Mono, tự lưu trữ.
- Backend, `compose.yaml`, `infra/`, `openapi.json`, `nginx.conf`, profile, quy tắc và thực nghiệm: không đổi so với
  `2d6c079`.

**Nghiệm thu.** Ngày 16/12/2026 chủ đề án nghiệm thu trên `st-rehearsal` (`rehearsal.ps1 -Action start -Ui redesign`,
<http://127.0.0.1:25173>) và cho gộp nhánh vào `main` ([app-completion.md](app-completion.md) mục 4.11). `st-defence`
vẫn chạy giao diện đóng băng cho tới khi chủ đề án cho cập nhật bản trình diễn.

## 8. Tinh gọn cây bàn giao: bản kê

- **Đã gỡ:**
  - `docs/thesis/`: 28 tệp bản nháp đề án và công cụ dựng Word, ở `cf06e32`. Nhánh không còn tệp DOCX, PDF hay PPTX.
  - Mã frontend không dùng, theo knip: `NotImplemented`, `ui/card`, `ui/pagination`, hai export và một cột với các
    yêu cầu theo từng dòng.
- **knip còn báo hai tệp, đều được dùng:** `public/theme-init.js` (`index.html` nạp nó) và `lint-staged.config.js`
  (hook pre-commit gọi `npx lint-staged`).
- **Giữ, kèm lý do:**
  - `backend/`, `profiles/`, `rules/`, `experiments/`, `tools/`: ứng dụng, cấu hình đã đăng ký và minh chứng tái lập.
    Đợt này không đụng tới.
  - Các script demo cũ trong `docs/demo/` (`adjudication-demo.mjs`, `js-matching-demo.mjs`, `multi-cwe-v06-demo.mjs`,
    `real-stack-demo.mjs`, `seed_local_scan.py`, `build_demo_stack.py`): không bị khóa. Các dòng có ngày của
    `docs/validation.md` và `docs/demo/README.md` dẫn tới chúng làm bản ghi các lần trình diễn trước, nên giữ như bản
    ghi lịch sử.
  - Mẫu tải lên `docs/demo/mau-tai-len/`, `docs/demo/five-families/` và `docs/demo/demo_projects.py`: kịch bản bảo vệ
    và kiểm thử dùng chúng.
  - Hai tệp bị khóa: `experiments/wave-c/results/review-001/THESIS_RESULTS_DRAFT.md` và
    `SECURITY_TRIAGE_AGENT_HANDOFF_2026-10-20.md`.
  - `.vscode/`, `pyrightconfig.json`, `compose.dev.yaml`: cấu hình phát triển mà tài liệu và CI dẫn tới.
- **Ngoài nhánh:** bản nháp vẫn có trong lịch sử Git, tag `defence-2026-12-02` và bốn nhánh từ xa (biên bản nghiệm thu
  16/12, mục 7).
