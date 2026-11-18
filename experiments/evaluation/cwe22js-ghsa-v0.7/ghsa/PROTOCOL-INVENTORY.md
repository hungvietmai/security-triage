# Kiểm kê và chia tập cho CWE-22 trên JavaScript/TypeScript (chốt trước khi tải advisory)

Tệp này và ba script `fetch_advisories.py`, `inventory.py`, `build_cases.py` được băm vào
`FREEZE-INVENTORY.json` **trước khi** tải advisory nào. Giao thức đo trên tập giữ lại (hồ sơ, quy tắc
gạn, quy tắc ghép nhãn, đơn vị đếm, hướng dẫn gán nhãn, script chấm) được chốt riêng, lần thứ hai,
trước khi dựng gói gán nhãn, gán nhãn hay quét bất kỳ snapshot nào của tập giữ lại.

## 1. Nguồn

GitHub Advisory Database, `ecosystem=npm`, `cwes=22,23,36`, `type=reviewed`, mọi trang (`fetch_advisories.py`,
qua curl). Chỉ đọc siêu dữ liệu của advisory; không đọc mã nguồn.

## 2. Ứng viên (`inventory.py`)

Theo thứ tự: không bị thu hồi; không mang điểm yếu khác có điểm chìm riêng (chèn lệnh, chèn mã, XSS, SQL,
giải tuần tự, XXE, tải tệp lên, chèn template, SSRF, ô nhiễm prototype); nêu đúng một commit GitHub đầy đủ
40 ký tự; không do GitHub Security Lab hay CodeQL tìm ra; CVE không thuộc OSSF CVE Benchmark, kho không
thuộc OSSF; kho và tên gói không có trong bất kỳ tập dữ liệu nào của dự án (mọi tệp JSON dưới
`experiments/` và `artifacts/`, **kể cả** 40 ca của tập giữ lại CWE-78 H2 và các nguồn phát triển 84
package). Một commit sửa do nhiều advisory nêu chỉ thành một ứng viên. Thứ tự cố định:
`sha256("cwe22-js-ghsa-v1:" + GHSA ID)`.

## 3. Chia tập theo kho

Kho của mỗi ứng viên quyết định phần của nó, trước khi đọc mã nào:
`int(sha256("cwe22-js-split-v1:" + owner/repo viết thường)) mod 5` là 0–1: **phát triển**, 2–3: **giữ lại**,
4: **dự trữ**. Một kho không bao giờ ở hai phần. Phần dự trữ được niêm phong: đợt này không dựng ca, không
quét và không gán nhãn trên nó.

## 4. Ca (`build_cases.py SPLIT CAP`)

Đi theo thứ tự cố định của phần đó, giữ CAP ca đầu tiên đạt: một ca mỗi kho; commit sửa có đúng một commit
cha; bản sửa đổi ít nhất một tệp JS/TS đủ điều kiện (không thuộc thư mục kiểm thử, dist, build, vendor) và
tối đa 400 dòng; kho lưu trữ của ứng dụng cho cả hai commit nằm trong giới hạn của ứng dụng (50 MB, 20 000
mục, 200 MB khi giải nén). Ghi mã băm SHA-256 của hai kho lưu trữ. CAP: **40** cho phát triển, **40** cho
giữ lại.

## 5. Dùng phần phát triển

Phần phát triển là dữ liệu được xem để thiết kế: chạy riêng hai truy vấn chuẩn đã ghim
(`js/path-injection`, `js/zipslip`) và hồ sơ thử nghiệm trên cả hai snapshot của mỗi ca, gán nhãn vị trí
lỗi đã biết từ advisory và bản vá, gán nhãn mọi đơn vị được báo, rồi chọn dạng cảnh báo sai.

**Dạng lặp lại** (định nghĩa trước khi gán nhãn): một dạng cảnh báo sai là lặp lại khi ít nhất **3** đơn vị
có nhãn An toàn trên phần phát triển, thuộc ít nhất **2** kho, có chung một lý do an toàn kiểm tra được
bằng phân tích tĩnh trên chính mã được quét (không cần chạy mã, không dựa vào tài liệu bên ngoài). Nếu
không dạng nào đạt, không viết điều kiện gạn: hồ sơ chỉ phát hiện và giữ.

## 6. Nhãn

Người gán là trợ lý AI; chủ đề án đã chấp nhận dùng nhãn và phân xử của trợ lý AI (2026-11-18). Ba nhãn:
Có lỗi, An toàn, Chưa xác định, ghi riêng nguồn xác lập nhãn (advisory và bản vá, hoặc đọc mã).
