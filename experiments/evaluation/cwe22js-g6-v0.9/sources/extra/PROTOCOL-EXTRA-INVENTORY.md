# Nguồn phát triển bổ sung thứ hai cho quy tắc gạn CWE-22 JS/TS (chốt trước khi tải advisory)

Ngày 2026-11-18. Tệp này và các script `fetch_advisories.py`, `inventory.py`, `freeze_inventory.py` được
băm vào `FREEZE-EXTRA-INVENTORY.json` **trước khi** tải advisory mới nào và trước khi đọc mã của bất kỳ kho
nào trong nguồn này.

## 0. Vì sao cần nguồn này

Nguồn thứ nhất (`../upload/`, advisory npm CWE-434, chốt 2026-11-18T08:10:36Z) chỉ cho 53 advisory và 3 ứng
viên (1 phát triển, 1 đánh giá bổ sung, 1 không dùng): không đủ để có 3 phép kiểm an toàn độc lập ở 2 kho.
Nguồn này lấy mã có xử lý đường dẫn mà dự án chưa dùng, gần nhất với tập dự trữ CWE-22: bản vá của các
advisory này thường thêm hoặc sửa một phép kiểm đường dẫn.

## 1. Nguồn

- **A.** Các advisory đã tải cho kiểm kê CWE-22 (`../ghsa/advisories/page-npm-*.json`, tải lúc
  2026-11-18T02:14Z, `cwes=22,23,36`) mà `../ghsa/inventory.py` loại **chỉ** vì lý do
  `other_weakness_with_own_sink`. Không tải lại.
- **B.** GitHub Advisory Database, `ecosystem=npm`, `type=reviewed`, `cwes=24,25,26,27,28,29,30,31,32,33,34,35,
  37,38,39,40,59,61,73,99,641,706` (các biến thể path traversal, đường dẫn tuyệt đối, theo liên kết, tên tệp do
  bên ngoài kiểm soát), mọi trang (`fetch_advisories.py`, qua curl). Advisory nào cũng mang 22, 23 hoặc 36 thì
  đã thuộc kiểm kê CWE-22 và bị bỏ.

## 2. Ứng viên (`inventory.py`)

Theo thứ tự: không bị thu hồi; nêu đúng một commit GitHub đầy đủ 40 ký tự; không do GitHub Security Lab hay
CodeQL tìm ra; CVE và kho không thuộc OSSF CVE Benchmark; kho và tên gói không có trong tập dữ liệu nào của
dự án (cách đọc của `../ghsa/inventory.py`); kho không có trong kiểm kê CWE-22 JS/TS (`../ghsa/candidates.json`,
mọi phần, kể cả dự trữ) và không có trong kiểm kê của nguồn thứ nhất (`../upload/candidates.json`). Một commit
sửa do nhiều advisory nêu chỉ thành một ứng viên. Thứ tự cố định: `sha256("cwe22-js-extra-v1:" + GHSA ID)`.

## 3. Chia tập theo kho

`int(sha256("cwe22-js-extra-split-v1:" + owner/repo viết thường)) mod 5`: 0–2 **phát triển**, 3–4 **đánh giá
bổ sung** (ghi trong tệp là `held_out`). Phần đánh giá bổ sung được niêm phong như ở nguồn thứ nhất: không dựng ca, không đọc mã, không quét
cho tới khi quy tắc, hồ sơ và cách chấm đã khóa, và chỉ dùng khi tập dự trữ CWE-22 thiếu ca để kiểm ngưỡng.

## 4. Ca

`build_cases.py` dùng lại nguyên văn các hàm của `../ghsa/build_cases.py`, chỉ đổi thư mục và tệp ứng viên
(không có điều kiện multer của nguồn thứ nhất): một ca mỗi kho; commit sửa có đúng
một commit cha; bản sửa đổi ít nhất một tệp JS/TS đủ điều kiện, tối đa 400 dòng; kho lưu trữ của hai commit
nằm trong giới hạn của ứng dụng. Ghi mã băm SHA-256 của hai kho lưu trữ. CAP: **30** cho phát triển, **30**
cho đánh giá bổ sung (`build_cases.py development|held_out CAP [LOCK]`; phần đánh giá bị từ chối nếu thiếu tệp khóa).

## 5. Dùng phần phát triển

Như `../upload/PROTOCOL-UPLOAD-INVENTORY.md` §5: chạy riêng hai truy vấn chuẩn đã ghim trên cả hai snapshot,
gán nhãn mọi đơn vị được báo (vùng được báo) bằng cách đọc mã, ghi cơ chế an toàn hoặc lỗi của từng đơn vị.

## 6. Nhãn

Người gán là trợ lý AI (chủ đề án đã chấp nhận, 2026-11-18); nhãn ghi rõ là do AI gán.
