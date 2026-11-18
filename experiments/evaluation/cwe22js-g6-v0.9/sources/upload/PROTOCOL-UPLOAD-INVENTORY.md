# Nguồn bổ sung cho quy tắc gạn CWE-22 JS/TS: advisory npm về tải tệp lên (chốt trước khi tải advisory)

Ngày 2026-11-18. Tệp này và bốn script `fetch_advisories.py`, `inventory.py`, `build_cases.py`,
`freeze_inventory.py` được băm vào `FREEZE-UPLOAD-INVENTORY.json` **trước khi** tải advisory nào và trước
khi đọc mã của bất kỳ kho nào trong nguồn này.

## 0. Vì sao cần nguồn này

Dữ liệu phát triển CWE-22 JS/TS (29 ca GHSA, phần `development` của `../ghsa/PROTOCOL-INVENTORY.md`) chỉ có
một cấu hình lưu tệp tải lên (multer, kho `samanhappy/mcphub`) đứng sau các cảnh báo sai ứng viên. Đợt mới
yêu cầu ít nhất **3 phép kiểm an toàn độc lập ở ít nhất 2 kho** thỏa cùng một điều kiện gạn trước khi khóa
quy tắc. Nguồn này cung cấp mã có xử lý tệp tải lên mà dự án chưa dùng. Phần dự trữ 20 kho của
`../ghsa/` vẫn niêm phong; không kho nào của nó được dùng ở đây.

## 1. Nguồn

GitHub Advisory Database, `ecosystem=npm`, `cwes=434` (tải lên tệp không giới hạn), `type=reviewed`, mọi
trang (`fetch_advisories.py`, qua curl). Chỉ đọc siêu dữ liệu của advisory.

## 2. Ứng viên (`inventory.py`)

Theo thứ tự: không bị thu hồi; nêu đúng một commit GitHub đầy đủ 40 ký tự; không do GitHub Security Lab
hay CodeQL tìm ra; CVE và kho không thuộc OSSF CVE Benchmark; kho và tên gói không có trong bất kỳ tập dữ
liệu nào của dự án (cách đọc của `../ghsa/inventory.py`), **và kho không có trong kiểm kê CWE-22 JS/TS**
(`../ghsa/candidates.json`, mọi phần: phát triển, giữ lại, dự trữ). Không loại theo CWE khác: nguồn này
không đo phát hiện lỗ hổng của advisory, chỉ cung cấp mã thật có xử lý tệp tải lên. Một commit sửa do nhiều
advisory nêu chỉ thành một ứng viên. Thứ tự cố định: `sha256("cwe22-js-upload-v1:" + GHSA ID)`.

## 3. Chia tập theo kho

`int(sha256("cwe22-js-upload-split-v1:" + owner/repo viết thường)) mod 5`: 0–1 **phát triển**, 2–3
**đánh giá bổ sung**, 4 không dùng. Phần đánh giá bổ sung được niêm phong: không dựng ca, không đọc mã,
không quét cho tới khi quy tắc, hồ sơ và cách chấm đã khóa; chỉ dùng khi tập dự trữ CWE-22 thiếu ca để
kiểm ngưỡng (yêu cầu của đợt, mục 4). `build_cases.py` từ chối phần này nếu không có tệp khóa.

## 4. Ca (`build_cases.py SPLIT CAP [LOCK]`)

Đi theo thứ tự cố định của phần đó, giữ CAP ca đầu tiên đạt: một ca mỗi kho; commit sửa có đúng một commit
cha; bản sửa đổi ít nhất một tệp JS/TS đủ điều kiện (không thuộc thư mục kiểm thử, dist, build, vendor);
kho lưu trữ của ứng dụng cho cả hai commit nằm trong giới hạn của ứng dụng (50 MB, 20 000 mục, 200 MB khi
giải nén); và **một `package.json` (ngoài `node_modules`) của snapshot sau bản sửa khai báo gói `multer`**
trong `dependencies`, `devDependencies`, `peerDependencies` hoặc `optionalDependencies` (đọc siêu dữ liệu,
không đọc mã nguồn). Không giới hạn số dòng sửa: nhãn của nguồn này không lấy từ bản vá. Ghi mã băm SHA-256
của hai kho lưu trữ. CAP: **20** cho phát triển, **20** cho đánh giá bổ sung.

## 5. Dùng phần phát triển

Chạy riêng hai truy vấn chuẩn đã ghim (`js/path-injection`, `js/zipslip`) trên cả hai snapshot, gán nhãn
mọi đơn vị được báo bằng cách đọc mã (Có lỗi, An toàn, Chưa xác định), ghi cơ chế an toàn hoặc lỗi của từng
đơn vị, và dùng kết quả để thiết kế điều kiện gạn. Đơn vị là **vùng được báo** (tệp, dòng và cột bắt đầu),
không phải dòng.

## 6. Nhãn

Người gán là trợ lý AI (chủ đề án đã chấp nhận, 2026-11-18); nhãn ghi rõ là do AI gán.
