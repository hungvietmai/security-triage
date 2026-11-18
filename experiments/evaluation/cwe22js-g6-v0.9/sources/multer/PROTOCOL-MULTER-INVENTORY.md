# Nguồn phát triển bổ sung thứ ba cho quy tắc gạn CWE-22 JS/TS: ứng dụng npm dùng multer (chốt trước khi tải advisory)

Ngày 2026-11-18. Tệp này và các script `fetch_advisories.py`, `inventory.py`, `build_cases.py`,
`freeze_inventory.py` được băm vào `FREEZE-MULTER-INVENTORY.json` **trước khi** tải advisory nào và trước khi
đọc mã của bất kỳ kho nào trong nguồn này.

## 0. Vì sao cần nguồn này

Hai nguồn trước (`../upload/`, chốt 08:10:36Z; `../extra/`, chốt 08:13:25Z) cho 0 và 5 ca phát triển. Trên dữ
liệu phát triển, cơ chế cảnh báo sai duy nhất có thể chứng minh bằng phân tích tĩnh là đường dẫn tệp tải lên do
multer lưu theo một cấu hình cố định (`samanhappy/mcphub`). Đợt mới đòi ít nhất 3 phép kiểm an toàn độc lập ở ít
nhất 2 kho. Nguồn này chọn ứng dụng npm có khai báo multer, theo một tiêu chí cơ học chốt trước.

## 1. Nguồn

GitHub Advisory Database, `ecosystem=npm`, `type=reviewed`, mọi CWE, mọi trang (`fetch_advisories.py`, qua curl).
Chỉ đọc siêu dữ liệu.

## 2. Ứng viên (`inventory.py`)

Không bị thu hồi; nêu đúng một commit GitHub đầy đủ 40 ký tự; không do GitHub Security Lab hay CodeQL tìm ra;
ngoài OSSF CVE Benchmark; kho và gói không có trong tập dữ liệu nào của dự án (cách đọc của
`../ghsa/inventory.py`); kho không có trong kiểm kê CWE-22 (`../ghsa/candidates.json`, mọi phần, kể cả dự trữ),
`../upload/candidates.json` và `../extra/candidates.json`. Một commit sửa do nhiều advisory nêu chỉ thành một ứng
viên. Thứ tự cố định: `sha256("cwe22-js-multer-v1:" + GHSA ID)`.

## 3. Chia tập theo kho

`int(sha256("cwe22-js-multer-split-v1:" + owner/repo viết thường)) mod 5`: 0–1 **phát triển**, 2–3 **đánh giá
bổ sung** (ghi trong tệp là `held_out`), 4 không dùng. Phần đánh giá bổ sung niêm phong như ở hai nguồn trước:
không dựng ca, không đọc mã (kể cả `package.json`), không quét cho tới khi quy tắc, hồ sơ và cách chấm đã khóa,
và chỉ dùng khi tập dự trữ CWE-22 thiếu ca để kiểm ngưỡng.

## 4. Ca (`build_cases.py SPLIT CAP [LOCK]`)

Đi theo thứ tự cố định của phần đó. Với mỗi ứng viên, đọc `package.json` ở **gốc** kho tại commit sửa
(`raw.githubusercontent.com/<owner>/<repo>/<commit>/package.json`; chỉ tệp này); ứng viên đi tiếp khi tệp đó khai
báo gói `multer` trong `dependencies`, `devDependencies`, `peerDependencies` hoặc `optionalDependencies`. Sau đó
dùng nguyên văn các hàm của `../ghsa/build_cases.py`: một ca mỗi kho; commit sửa có đúng một commit cha; bản sửa
đổi ít nhất một tệp JS/TS đủ điều kiện; kho lưu trữ của hai commit nằm trong giới hạn của ứng dụng. Không giới hạn
số dòng sửa. CAP: **10** cho phát triển, **10** cho đánh giá bổ sung; phần đánh giá bị từ chối nếu thiếu tệp khóa.

## 5. Dùng phần phát triển và nhãn

Như `../upload/PROTOCOL-UPLOAD-INVENTORY.md` §5–§6: chạy riêng hai truy vấn chuẩn đã ghim trên cả hai snapshot,
gán nhãn mọi đơn vị được báo (vùng được báo) bằng cách đọc mã; người gán là trợ lý AI và nhãn ghi rõ điều đó.
