# Kịch bản trình diễn ứng dụng

Kịch bản cho buổi bảo vệ, khoảng 15 phút. Mỗi bước ghi **điều cần nói**, **thao tác** và **điều
người xem thấy**. Mọi con số trên màn hình đều do API trả về từ dữ liệu thật; không có màn hình mẫu.
Cách khởi động và xử lý sự cố: [../van-hanh.md](../van-hanh.md).

**Giao diện thiết kế lại (16/12/2026; chủ đề án đã nghiệm thu trên `st-rehearsal` và cho gộp vào `main`).**
- Bản mới chạy trên `st-rehearsal`: `rehearsal.ps1 -Action start -Ui redesign`, địa chỉ <http://127.0.0.1:25173>. Bản
  trình diễn `st-defence` vẫn là giao diện đóng băng cho tới khi chủ đề án cho cập nhật bản trình diễn.
- Mọi tên nút, tab, ô và đường dẫn trong kịch bản này vẫn đúng với bản mới: lượt duyệt 24 điểm đạt 24/24 trên đó.
- Khác ở cách bố trí:
  - nút **Tạo scan** nằm ở đầu trang dự án, trên mọi tab;
  - trang lượt quét có dải số liệu, rồi một mục lục dính. Bấm vào mục lục để tới **Đơn vị cảnh báo** (đặt lên
    đầu), **Nhóm CWE**, **Báo cáo**, **Chính sách lọc**, **Phiếu thẩm định**, **So sánh**, **Quản lý dữ liệu**,
    **Chi tiết kỹ thuật**;
  - bộ lọc danh sách, mức ưu tiên, công cụ và nhóm CWE gom vào một thanh;
  - ngăn chi tiết đơn vị tách rõ khối kết luận của người rà khỏi kết quả phân tích.

## 0. Chuẩn bị (trước buổi bảo vệ, khoảng 15 phút)

1. Khởi động stack và chờ worker sẵn sàng:
   - `powershell -File D:\st-audit\defence\defence.ps1 -Action start`, rồi `-Action status`. Bản trình diễn là
     project Compose `st-defence`, dựng từ `D:\security-triage-release`. Đừng dùng `docker compose up` trong một
     bản checkout: lệnh đó dựng môi trường phát triển, không phải bản trình diễn (xem
     [../van-hanh.md](../van-hanh.md) mục 5);
   - <http://127.0.0.1:8080/api/v1/health/ready> phải trả `"status":"ok"`, mục `workers` có
     `codeql`, `semgrep`, `bandit`, `eslint`.
2. Dữ liệu trình diễn đã có sẵn trong CSDL của stack trình diễn (chuẩn bị ngày 15/12/2026, xem
   [../plans/app-completion.md](../plans/app-completion.md) mục 4.3). Ba dự án là mã nguồn thật, mỗi dự án đã
   được quét thật bằng `minimal-v0.3` và `minimal-v0.2` qua chính API của ứng dụng. Cả ba mang nhãn **Được bảo
   vệ** để không bị xóa nhầm khi trình diễn chức năng xóa.

   | Dự án | Nguồn | Kết quả, như nhau ở hai cấu hình | Dùng ở bước |
   |---|---|---|---|
   | curling 0.2.0 — chèn lệnh hệ điều hành (npm) | gói npm `curling@0.2.0` (bộ SecBench.js) | 1 đơn vị P1 CWE-78 `lib/curl-transport.js:56`, gộp từ CodeQL và ESLint; danh sách rà chính | 4, 5 |
   | send — duyệt đường dẫn (GitHub, trước bản vá) | `visionmedia/send@463d1c9`, commit trước bản vá của một advisory GHSA | 5 đơn vị bậc U: 4 CWE-22 ở `lib/send.js`, 1 CWE-79 ở `test/send.js`; danh sách rà chính | 6 |
   | PyGoat — ứng dụng web cố ý có lỗi (Python, JavaScript) | `adeyosemanputra/pygoat@2aa4cc1` | 16 đơn vị: P1 4, U 9, P3 3; năm nhóm CWE-22, 78, 79, 89, 918; rà chính 10, tham khảo 6 | 4 |

   - Trang Tổng quan với `minimal-v0.3` lúc chuẩn bị xong: 3 dự án, 3 bản mã nguồn, 3 lượt quét; ô **Đơn vị cảnh
     báo cần rà** ghi 16, kèm "Tham khảo 6 · Đã lọc 0" (22 đơn vị tất cả). `minimal-v0.2` cho đúng các số đó.
   - Đây là dữ liệu phát triển của dự án, không phải tập kiểm thử của đề án. Không dùng các số này làm kết quả
     nghiên cứu.
   - Mọi dự án nghiên cứu và thực nghiệm (297 dự án, gồm lượt nghiệm thu bản bảo vệ 02/12) đã được **lưu trữ**:
     không mất gì, vẫn xem được ở trang **Dự án**, bộ lọc **Lưu trữ**. Các dự án do kiểm thử E2E tạo (45) đã bị
     xóa vĩnh viễn bằng chức năng quản lý dữ liệu, sau khi sao lưu CSDL.
   - Dựng lại trên một stack khác: `python docs/demo/demo_projects.py http://<địa chỉ API>`. Script tạo ba dự án
     qua API, quét chúng bằng hai cấu hình và bật bảo vệ. Chạy lại không tạo dự án trùng và không quét lại cấu
     hình đã có kết quả. Việc dọn các dự án E2E và lưu trữ dữ liệu nghiên cứu trên demo dùng chức năng quản lý
     dữ liệu (ghi ở mục 4.3 của kế hoạch), không có trong script này.
3. Chuẩn bị thư mục mẫu [mau-tai-len/](mau-tai-len/README.md) để tải lên trực tiếp.
4. Mở trình duyệt ở <http://127.0.0.1:5180>, cửa sổ rộng ≥ 1280 px, giao diện sáng. Từ 15/12/2026, bản trình diễn
   dùng cổng 5180 (giao diện) và 8080 (API), chỉ trên loopback. Cổng 5173/8000 thuộc môi trường phát triển.

### Tập dượt (không trên bản trình diễn chính thức)

Bước 3, 5 và 7 ghi dữ liệu: tải lên, kết luận thẩm định có lịch sử, xóa. Ứng dụng không có thao tác xóa hay sửa
kết luận. Vì vậy chỉ tập trên **môi trường tập dượt**, đừng tập trên bản trình diễn chính thức.

- **Môi trường:** project Compose `st-rehearsal`, chạy đúng image của bản trình diễn trên bản sao dữ liệu của nó.
  PostgreSQL, Redis, SeaweedFS, worker và volume đều riêng.
  - Giao diện: <http://127.0.0.1:25173>.
  - API: <http://127.0.0.1:28000/api/v1>.
- **Lệnh** (trên máy chạy demo; script nằm ngoài kho):
  ```powershell
  powershell -File D:\st-audit\rehearsal\rehearsal.ps1 -Action start    # bật, giữ dữ liệu hiện có
  powershell -File D:\st-audit\rehearsal\rehearsal.ps1 -Action reset    # về dữ liệu đóng băng (~1,5 phút); gõ RESET st-rehearsal
  powershell -File D:\st-audit\rehearsal\rehearsal.ps1 -Action status   # sẵn sàng và số dòng
  powershell -File D:\st-audit\rehearsal\rehearsal.ps1 -Action stop     # tắt, giữ volume
  ```
- **Sau mỗi lần tập:** chạy `reset`. Lệnh này phục hồi CSDL và kho đối tượng từ bản sao lưu đóng băng của bản
  trình diễn, rồi xóa Redis.
- Các stack dùng chung máy. Trước buổi bảo vệ, tắt môi trường tập dượt (`stop`) và các stack khác đang chạy
  (ví dụ stack nghiên cứu `rtime`), để worker của bản chính thức chạy nhanh nhất.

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
  - **Lượt quét gần đây** (mỗi dòng ghi cấu hình của nó), **Dịch vụ** (PostgreSQL, Redis, SeaweedFS S3,
    worker quét; trạng thái API xem ở trang **Hệ thống**).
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

- **Thao tác:** menu **Lượt quét**. Gõ `curling` vào ô tìm: hai lượt quét, mỗi cấu hình một lượt. Bỏ tìm, lọc
  cấu hình `minimal-v0.2`.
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
- **Thao tác:** trang **Dự án** → tạo dự án "Trình diễn tải lên" → tab **Mã nguồn** → **Tải mã nguồn lên** →
  tab **Thư mục** → chọn `docs/demo/mau-tai-len`.
  - Muốn cho thấy bộ lọc, chọn thư mục `frontend` của kho: hộp thoại đếm `node_modules/` và `dist/` rồi
    để chúng lại.
  - Bấm **Tải lên**.
- **Thấy:**
  - kết quả tải lên với số tệp và SHA-256;
  - tải lại đúng thư mục đó sẽ báo "đã có trong dự án".
- **Thao tác:** **Quét bản này** → giữ cấu hình mặc định `minimal-v0.3` → **Tạo scan**. Biểu mẫu chỉ liệt
  kê `minimal-v0.3` và `minimal-v0.2`; các cấu hình nghiên cứu hiện sau khi đánh dấu ô bên dưới.
- **Thấy:**
  - trang lượt quét chuyển từ "Đang chờ" sang "Đang chạy", có nút **Hủy lượt quét**;
  - mẫu nhỏ quét xong trong khoảng 2–5 phút (diễn tập 15/12: 100 giây, rồi 281 giây khi máy đang bận). Trong lúc
    chờ, chuyển sang bước 4;
  - kết quả (diễn tập 15/12, như nhau ở `minimal-v0.3` và `minimal-v0.2`): 3 tệp; 2 đơn vị P1 CWE-78 ở danh sách
    rà chính, `server.js:9` và `app.py:15`, mỗi đơn vị gộp cảnh báo của ba công cụ; 1 đơn vị P3 `app.py:22` chỉ
    Bandit báo, ở danh sách tham khảo. `app.py:22` là lời gọi chỉ dùng hằng (`uptime`): Bandit vẫn báo nó, nhưng chỉ
    một công cụ báo và không truy vấn luồng dữ liệu nào xác nhận, nên nó xuống danh sách tham khảo thay vì bị lọc.
    Lời gọi hằng của `server.js` (dòng 16) không công cụ nào báo.

## 4. Kết quả một lượt quét (3 phút)

- **Thao tác:** dự án **curling 0.2.0** → tab **Lượt quét** → lượt quét `minimal-v0.3`.
- **Thấy:**
  - bảng nhóm phân tích theo CWE;
  - thẻ **Chính sách lọc theo bằng chứng** của `minimal-v0.3`: số đề xuất lọc, các trạng thái bằng chứng; số "lọc
    theo bằng chứng" đứng riêng, không cộng với số có điều kiện;
  - danh sách rà chính trước, danh sách tham khảo sau, mỗi danh sách theo mức P1–P4. Ở đây chỉ có một đơn vị: P1
    CWE-78 `lib/curl-transport.js:56`.
- **Thao tác:** bấm vào mục P1.
- **Thấy trong bảng chi tiết:**
  - các cảnh báo gốc của từng công cụ, ở đây CodeQL và ESLint báo cùng một lời gọi và được gộp thành một đơn vị;
    nút mở kết quả trong `report.sarif`;
  - trạng thái bằng chứng;
  - **hồ sơ bằng chứng** tám phần: nguồn, vị trí, bằng chứng mã, điều kiện, giả định, độ phủ, ưu tiên,
    quyết định;
  - câu "Trạng thái này mô tả bằng chứng của quy tắc, không phải kết luận rằng mã an toàn."
- **Thao tác:** tab báo cáo trước–sau → **Tải JSON** và **Tải SARIF**.
- **Thao tác:** dự án **PyGoat** → lượt quét `minimal-v0.3`.
- **Thấy:**
  - 16 đơn vị ở năm nhóm; danh sách rà chính 10, danh sách tham khảo 6;
  - mục P1 CWE-78 `dockerized_labs/command_injection_lab/app.py:29` gộp cảnh báo của Bandit, CodeQL và Semgrep;
  - danh sách tham khảo ghi lý do của từng mục: ba mục CWE-78 ở `uninstaller.py` chỉ Bandit báo và không truy vấn
    luồng dữ liệu nào xác nhận; ba mục CWE-89 chỉ Semgrep báo. Mục ở danh sách tham khảo không bị lọc, vẫn ở
    trong báo cáo và SARIF.

## 5. Phiếu thẩm định (2 phút)

- **Nói:** kết luận của người rà được lưu riêng, có lịch sử. Nó không bao giờ làm thay đổi danh sách, mức
  ưu tiên, SARIF hay báo cáo.
- **Thao tác:** trong chi tiết mục P1 của lượt quét `curling`, chọn **Lỗ hổng thật**, ghi chú, tên người rà →
  **Lưu kết luận**.
  Chọn tiếp **Cần xem thêm** để thấy lịch sử.
- **Thấy:**
  - cột **Kết luận người rà** của bảng đơn vị, tách khỏi cột phân tích;
  - thẻ **Phiếu thẩm định**: "Đã thẩm định 1/… mục của danh sách rà chính";
  - nút **Tải phiếu (CSV)** mở được bằng Excel.

## 6. Cảnh báo toàn hệ thống (1 phút)

- **Thao tác:** ở trang **Tổng quan**, bấm **Mở danh sách rà chính ở trang Cảnh báo** trong ô **Đơn vị cảnh
  báo cần rà**.
  - Lọc **Kết luận người rà = Lỗ hổng thật**: một dòng, mục của bước 5.
  - Bỏ lọc đó, chọn **Danh sách = Tham khảo**: 6 mục của PyGoat, cộng `app.py:22` của bước 3.
  - Đưa **Danh sách** về danh sách rà chính, gõ `lib/send.js` vào ô **Đường dẫn tệp chứa**: bốn vị trí CWE-22 của
    dự án **send**.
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

## 7. Quản lý dữ liệu (2 phút)

- **Nói:** người dùng dọn dữ liệu ngay trên giao diện, theo ba bước có thể quay lại trước bước cuối: lưu trữ,
  Thùng rác, xóa vĩnh viễn. Dữ liệu thực nghiệm của đề án không xóa được.
- **Thao tác:** mở dự án "Trình diễn tải lên" của bước 3 → tab **Tổng quan** → thẻ **Quản lý dữ liệu** →
  **Lưu trữ**. Ở trang **Dự án**, đổi bộ lọc **Đang dùng / Lưu trữ / Thùng rác** sang **Lưu trữ**, mở dự án →
  **Bỏ lưu trữ**.
- **Thao tác:** **Chuyển vào Thùng rác**.
- **Thấy:** hộp thoại phạm vi ảnh hưởng trước khi làm. Nó nêu số bản mã nguồn, lượt quét theo trạng thái, đơn vị
  cảnh báo, hồ sơ, kết luận thẩm định, tệp SARIF và dung lượng. Diễn tập 15/12 với một lượt quét `minimal-v0.3`:
  1 bản mã nguồn, 1 lượt quét, 3 đơn vị, 3 hồ sơ, 8 cảnh báo thô, 18 lượt chạy công cụ, 18 tệp SARIF, 0 kết
  luận.
- **Thao tác:** menu **Thùng rác** → **Khôi phục**, rồi chuyển lại vào Thùng rác → **Xóa vĩnh viễn**, gõ đúng
  tên dự án.
- **Thấy:**
  - sau khi xóa, hộp thoại báo đã thực hiện và rằng thư mục của lượt quét vừa chạy sẽ được quét dọn thêm một
    lần sau ít phút;
  - trang Tổng quan trở lại đúng số dự án, bản mã nguồn, lượt quét và đơn vị của trước bước 3. Riêng ô **Đã có
    kết luận người rà** vẫn là 1, vì kết luận của bước 5 nằm ở dự án curling;
  - mở dự án **curling**: nhãn **Được bảo vệ**, nút Thùng rác bị khóa kèm lý do;
  - bộ lọc **Lưu trữ** của trang Dự án: các dự án nghiên cứu mang nhãn **Dữ liệu nghiên cứu**, chỉ lưu trữ hay bỏ
    lưu trữ được.

## 8. Câu hỏi thường gặp

- **"Không có cảnh báo nghĩa là mã an toàn?"** Không. Giao diện ghi rõ điều này. Một lượt quét hoàn tất
  một phần còn nêu công cụ nào và tệp nào chưa được phân tích.
- **"Mục đã lọc có mất không?"** Không. Mục đã lọc vẫn xem được cùng lý do lọc, cảnh báo gốc vẫn có trong
  SARIF với trạng thái suppression.
- **"Số liệu trên giao diện có khớp cơ sở dữ liệu?"** Mọi số đều do API tính. Kiểm thử tự động so số của
  danh sách với trang chi tiết từng lượt quét, và số của trang Tổng quan với API theo từng cấu hình, xem
  mục 9.
- **"Có xóa được dữ liệu không? Có xóa nhầm dữ liệu nghiên cứu không?"** Dự án, bản mã nguồn và lượt quét
  được lưu trữ, chuyển vào Thùng rác, khôi phục, rồi mới xóa vĩnh viễn (gõ đúng tên), luôn sau khi xem phạm vi
  ảnh hưởng. Dữ liệu thực nghiệm của đề án mang nhãn **Dữ liệu nghiên cứu**: chỉ lưu trữ được, backend từ chối
  chuyển vào Thùng rác hay xóa. Không có thao tác xóa từng cảnh báo; đúng hay sai do phiếu thẩm định ghi.
- **"Quét lại nhiều lần có làm số tăng không?"** Không. Trong một cấu hình, mỗi bản mã nguồn chỉ tính lượt
  quét mới nhất có kết quả. Số lượt quét thì tăng, vì đó là số lần chạy.
- **"`minimal-v0.3` khác `minimal-v0.2` ở đâu, sao ba dự án cho cùng kết quả?"** `minimal-v0.3` giống `minimal-v0.2`
  trừ thành viên CWE-78 JavaScript/TypeScript, dùng bộ đọc lời gọi mới để sửa lỗi xác định vị trí CF-10 (chú
  thích, biểu thức chính quy hay template literal trong lời gọi làm bộ đọc cũ đọc sai đối số). Ba dự án trình diễn
  không có dạng mã đó nên kết quả như nhau. Khác biệt được đo riêng trên dữ liệu đã lưu, xem
  [../plans/app-completion-v03.md](../plans/app-completion-v03.md).
  - Các gói thật có khác biệt (ví dụ `node-wifi@2.0.11`: 4 đơn vị bậc U thành 1 đơn vị P2 ở danh sách rà) đều thuộc
    tập kiểm tra đã đo một lần nên không được quét lại cho buổi trình diễn.
  - Gói phát triển được quét thử, `gm@1.20.0` (có một lời gọi mà bộ đọc cũ đọc sai), cho cùng kết quả ở hai cấu
    hình (15/12), vì lời gọi đó không có cảnh báo nào.

  Bản sửa đã được kiểm trực tiếp trên stack
  trình diễn bằng một đầu vào dựng sẵn: `minimal-v0.3` cho 1 đơn vị P2 `server.js:6` ở danh sách rà chính,
  `minimal-v0.2` cho 3 đơn vị bậc U ở danh sách tham khảo (kế hoạch, mục 4.1 và 4.2). `minimal-v0.2` là cấu hình
  đã đánh giá trong đề án, được giữ để tái lập.
- **"Sao trang Tổng quan ghi Đã lọc 0? Ứng dụng có lọc không?"**
  - Hai cấu hình chuẩn không có quy tắc nào lọc cảnh báo (biểu mẫu quét ghi "không quy tắc nào lọc cảnh báo theo
    bằng chứng"): mọi mục đều ở lại, chỉ được xếp thứ tự và chia danh sách.
  - Các cấu hình nghiên cứu có quy tắc lọc. Ví dụ trong dữ liệu phát triển tổng hợp đã lưu trữ: lượt quét
    `command-injection-v0.3` của dự án "Đa CWE - hai nhóm trong một file". Trong lượt quét đó, `app.py:34` bị lọc
    theo quy tắc `G2_LITERAL_COMMAND` vì toàn bộ lệnh là hằng. Mục đó vẫn xem được trong danh sách **Đã lọc**, kèm
    lý do.
  - Cách mở:
    - menu **Lượt quét** → đánh dấu **Hiện lượt quét đã lưu trữ** và **Hiện cấu hình nghiên cứu và thử nghiệm** →
      gõ `hai nhóm trong một file` → chọn dòng `command-injection-v0.3`;
    - hoặc mở thẳng <http://127.0.0.1:5180/scans/1cda606c-e600-4e48-882c-8d31adaaff27> (mã của CSDL trình diễn).
- **"Tổng các cấu hình có phải số lỗi duy nhất không?"** Không. Cùng một mã quét bằng hai cấu hình được tính
  một lần cho mỗi cấu hình. Hệ thống chưa hợp nhất cảnh báo giữa các cấu hình vì chưa có phương pháp ánh xạ
  đáng tin cậy, nên trang chỉ trình bày số theo từng cấu hình.

## 9. Kiểm tra tự động trước buổi bảo vệ

Trên stack trình diễn chỉ chạy spec **chỉ đọc**; nó không ghi gì (mọi yêu cầu khác GET/HEAD bị chặn và làm
spec thất bại):

```bash
cd frontend
DEMO_SMOKE_URL=http://127.0.0.1:5180 npx playwright test demo-smoke
```

Spec có ghi dữ liệu chạy trên một stack thử riêng (ví dụ project `st-data`, cổng 55173; xem
[../van-hanh.md](../van-hanh.md) mục 8.7). Nó từ chối địa chỉ của stack trình diễn (cổng 5180 hay 8080, và cổng cũ 5173 hay 8000) trừ khi
đặt `FULL_STACK_ALLOW_DEMO=1`, và từ chối mọi stack có dự án mang nhãn **Dữ liệu nghiên cứu** (kể cả đang lưu
trữ) trừ khi đặt `FULL_STACK_ALLOW_RESEARCH_DATA=1`. Sau lần chạy, nó chuyển vào Thùng rác rồi xóa vĩnh viễn mọi
dự án nó tạo:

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
