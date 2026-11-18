# Nguồn thứ tư cho quy tắc gạn CWE-22 JS/TS: kho GitHub gắn chủ đề `multer` (chốt trước khi tải danh sách)

Ngày 2026-11-18. Tệp này và các script `fetch_repos.py`, `inventory.py`, `build_cases.py`, `freeze.py` được băm
vào `FREEZE-TOPIC.json` **trước khi** tải danh sách kho và trước khi đọc mã của bất kỳ kho nào trong nguồn này.

## 0. Vì sao cần nguồn này

Cơ chế ứng viên (đường dẫn tệp tải lên do multer lưu theo cấu hình cố định) hiếm trong dữ liệu advisory: luồng từ
`req.file` có ở 0/50 snapshot của tập giữ lại CWE-22, 1/29 ca phát triển, và nguồn multer
(`../multer/`, chốt 08:31:20Z) chỉ cho 2 ca phát triển, 1 ca có cảnh báo tải lên, 0 cảnh báo chứng minh được.
Nhãn của cơ chế này không cần bản vá, nên nguồn này chọn theo chính điều kiện tiên quyết (ứng dụng dùng multer),
mỗi kho một snapshot. Đây là tập **nhắm theo cơ chế**: nó đo độ đúng của quy tắc nơi quy tắc áp dụng, không đo
mức phổ biến; mức áp dụng thực tế được đo trên tập dự trữ CWE-22.

## 1. Nguồn

GitHub Search API, `search/repositories?q=topic:multer&sort=stars&order=desc&per_page=100`, mọi trang (tối đa
1 000 kết quả theo giới hạn của API), qua curl, không xác thực (`fetch_repos.py`). Chỉ đọc siêu dữ liệu kho.

## 2. Ứng viên (`inventory.py`)

Kho có `language` là JavaScript hoặc TypeScript; không phải fork; không bị vô hiệu hóa; kho không có trong tập dữ
liệu nào của dự án (cách đọc của `../ghsa/inventory.py`) và không có trong các kiểm kê `../ghsa/` (mọi phần, kể
cả dự trữ), `../upload/`, `../extra/`, `../multer/`. Thứ tự cố định: `sha256("cwe22-js-topic-v1:" + owner/repo
viết thường)`.

## 3. Chia tập theo kho

`int(sha256("cwe22-js-topic-split-v1:" + owner/repo viết thường)) mod 5`: 0–1 **phát triển**, 2–3 **đánh giá
bổ sung** (ghi trong tệp là `held_out`), 4 không dùng. Phần đánh giá bổ sung niêm phong: không dựng ca, không
đọc mã, không quét cho tới khi quy tắc, hồ sơ và cách chấm đã khóa (`build_cases.py` từ chối nếu thiếu tệp khóa).

## 4. Ca (`build_cases.py SPLIT CAP [LOCK]`)

Đi theo thứ tự cố định của phần đó. Ghim commit của nhánh mặc định bằng `git ls-remote https://github.com/<kho>
HEAD` (không qua API có giới hạn); tải kho lưu trữ của ứng dụng cho commit đó
(`codeload.github.com/<kho>/tar.gz/<commit>`) và kiểm như `app.scanners.acquisition.unpack` (hàm `download` của
`../ghsa/build_cases.py`, nguyên văn): tối đa 50 MB, 20 000 mục, 200 MB khi giải nén. Ca đạt khi kho lưu trữ nằm
trong giới hạn, có ít nhất một tệp JS/TS, và một `package.json` ngoài `node_modules` khai báo `multer` trong
`dependencies`, `devDependencies`, `peerDependencies` hoặc `optionalDependencies`. Giữ CAP ca đầu tiên đạt. CAP:
**12** cho phát triển, **30** cho đánh giá bổ sung. Ghi commit và mã băm SHA-256 của kho lưu trữ.

## 5. Dùng phần phát triển và nhãn

Chạy riêng hai truy vấn chuẩn đã ghim trên snapshot (một lượt quét mỗi lần, không chạy song song), gán nhãn mọi
đơn vị được báo (vùng được báo) bằng cách đọc mã: Có lỗi, An toàn, Chưa xác định. Người gán là trợ lý AI (chủ đề án
đã chấp nhận, 2026-11-18); nhãn ghi rõ điều đó.
