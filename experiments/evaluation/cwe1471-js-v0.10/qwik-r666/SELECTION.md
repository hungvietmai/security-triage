# Bổ sung tập giữ lại sau khi khóa (DEVIATIONS.md D5)

Ghi trước khi tải mã nguồn của ca nào. Chỉ đọc văn bản advisory, siêu dữ liệu và danh sách tệp đổi của commit vá
(`search/`, `GHSA-*.json`, `commit-*.json`). Cấu hình đã khóa không đổi.

**Tìm:** advisory npm đã duyệt của GitHub theo CWE-436, 444, 1287, 1471, 115, 116, 179, 180, 352, 863, 285, 693, 345 và CWE-20
(sáu trang), 652 advisory; lọc văn bản có `Content-Type` cùng một trong các từ bypass, skip, differen, interpret, csrf.

| Advisory | Kho | Tiêu chí 2 | Tiêu chí 3 | Kết luận |
|---|---|---|---|---|
| GHSA-r666-8gjf-4v5f (2026-02-03T20:49:58Z) | QwikDev/qwik | Đạt: "Qwik City's server-side request handler inconsistently interprets HTTP request headers" để vượt kiểm tra CSRF của form, trong khi request vẫn được xử lý | Đạt: commit `eebf610e` đổi hai tệp TS của `packages/qwik-city/src/middleware/request-handler/` | **Chọn** |
| GHSA-vm6g-8r4h-22x8 (2026-02-03T20:59:18Z) | QwikDev/qwik | Không đạt: chỉ nêu một bước ("A typo in the regular expression within isContentType") | Đạt | Loại |
| GHSA-c4pw-33h3-35xw | withastro/astro | Không đạt: bước thứ hai là quy tắc request đơn giản của trình duyệt | Đạt | Loại |
| GHSA-v66j-6wwf-jc57 | mercurius-js/mercurius | Không đạt: bước kiểm tra là preflight CORS của trình duyệt | Đạt | Loại |
| GHSA-gv7g-x59x-wf8f, GHSA-5p75-vc5g-8rv2 | sveltejs/kit | Không đạt: so với quy tắc của trình duyệt; danh sách loại media thiếu | Đạt | Loại |
| GHSA-36hh-x5p5-jgc8 | hapijs/content | Không đạt: thành phần thứ hai là WAF, proxy hay bộ lọc bên ngoài | Đạt | Loại |
| GHSA-v2v2-hph8-q5xp | fastify/fastify-reply-from | Không đạt: proxy và máy chủ phía sau là hai chương trình | Đạt | Loại |
| GHSA-46wx, GHSA-2234, GHSA-rpfr (Hono); GHSA-3fjj, GHSA-jx2c, GHSA-mg2h (Fastify) | đã dùng | | | Loại: kho đã dùng |

**Ca giữ lại bổ sung:** Qwik, GHSA-r666-8gjf-4v5f.

- Commit vá `eebf610e04cc3a690f11e10191d09ff0fca1c7ed` là commit gộp; theo mục 7, trước vá là cha thứ nhất
  `5f65bae2bc33…`, sau vá là commit vá. Tệp nén ghim bằng sha256 khi tải (ghi vào DEVIATIONS.md).
- **Tương đồng cơ chế:** một bước kiểm tra CSRF và cách bộ xử lý request của cùng gói diễn giải `Content-Type` khác nhau;
  kiểm tra bị bỏ qua mà request vẫn được xử lý. Khác Hono: bước kiểm tra là CSRF (cổng từ chối), không phải validator.
- **Lớp của advisory** theo bảng ánh xạ ở mục 5 của giao thức: "malformed" → M1; "multi-valued" (nhiều trường
  `Content-Type`) → ngoài tập thử.
- **Chấm** (`tools/score_heldout2.py`, viết cùng lúc và băm trong DEVIATIONS.md D5): cổng là phép quyết định ở
  `packages/qwik-city/src/middleware/request-handler/resolve-request-handlers.ts`; trúng khi mục ở cổng đó có giá trị chứng
  minh lớp M1 cho bất kỳ loại media nào; sau vá, mục như vậy là cảnh báo sai; lớp khác là chưa xác nhận.
