# Chọn ca giữ lại (theo PROTOCOL-CWE1471.md mục 7)

Ghi ngày 2026-11-18, sau khi băm giao thức, trước khi định nghĩa Q và P. Chỉ đọc văn bản advisory, siêu dữ liệu
commit và danh sách tệp đổi (`advisories/*.json`, `compare-v5.8.4-v5.8.5.json`, `commit-*.json`); chưa mở diff hay
mã nguồn, chưa giải nén tệp nén.

| Advisory | Kho | Tiêu chí 2 (hai bước trong cùng gói, kiểm tra bị bỏ qua) | Tiêu chí 3 (một commit vá trong kho) | Kết luận |
|---|---|---|---|---|
| GHSA-247c-9743-5963 (CVE-2026-33806, 2026-04-15) | fastify/fastify | Đạt: advisory nêu đường phân tích `lib/content-type.js` và đường kiểm tra `lib/validation.js` xử lý `Content-Type` khác nhau; schema bị bỏ qua, body vẫn được phân tích | Đạt: advisory chỉ dẫn commit gây hồi quy `f3d2bcb`; giữa v5.8.4 và v5.8.5 chỉ commit `3ce3ae67` ("Merge commit from fork") đổi `lib/validation.js` (1 dòng) và một kiểm thử | **Chọn** (công bố gần nhất trong các advisory đạt của kho) |
| GHSA-jx2c-rxcm-jvmq (CVE-2026-25223, 2026-02-02) | fastify/fastify | Đạt | Đạt: commit `32d7b6ad` | Không chọn: cùng kho, công bố sớm hơn |
| GHSA-mg2h-6x62-wpwc (CVE-2025-32442, 2025-04-18) | fastify/fastify | Đạt | Không đạt: hai commit vá (`436da4c`, `f3d2bcb`) | Loại |
| GHSA-42ph-pf9q-cr72 (CVE-2026-32728) | parse-community/parse-server | Không đạt: bước kiểm tra đuôi tệp bỏ sót, nhưng advisory không nêu bước phân tích thứ hai trong cùng gói (nội dung được trình duyệt diễn giải) | Hai commit | Loại |

**Ca giữ lại:** Fastify, GHSA-247c-9743-5963.

- Trước vá: `fastify/fastify@b06a196b694c0c7aed53976cd77456f1ad7d4c9f` (cha duy nhất của commit vá), tệp nén
  sha256 `3f006268e5e2ff252f2a78fa4990fad2d66c924bc37b5d4353e1e1713b9dc665`.
- Sau vá: `fastify/fastify@3ce3ae6752dbed672759856081af9cb1e2733105`, tệp nén sha256
  `4113580959295dbdd22958c8a9274bf7930c04001dc1b6972b767bfdee827439`.
- **Tương đồng cơ chế với Hono:** hai bước trong cùng gói đọc cùng trường `Content-Type`; bước kiểm tra không nhận
  ra loại media và bỏ qua phép kiểm, bước phân tích vẫn đọc body. **Khác:** bước kiểm tra của Fastify chọn schema
  theo loại media đã chuẩn hóa (tra bảng), không phải một phép thử đúng/sai.
- **Lớp của advisory** theo bảng ánh xạ ở mục 5 của giao thức: "khoảng trắng đầu giá trị" → ngoài tập thử.
- **Rò rỉ thêm:** văn bản advisory GHSA-247c có trích hai dòng mã (`trimStart().toLowerCase()` ở bước phân tích,
  `split(/[ ;]/, 1)[0].trim().toLowerCase()` ở bước kiểm tra). Định nghĩa Q và P không được dùng chi tiết này; các
  dạng phép quyết định mà Q nhận được lấy từ Hono và ghi trước khi khóa.
- Không kho nào trong ba kho trên có trong các tập đo trước đây; `fastify/fastify-static` (kho khác) có trong danh
  sách phát triển CWE-22.
