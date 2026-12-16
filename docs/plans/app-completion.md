# Hoàn thiện ứng dụng web — kế hoạch và trạng thái (từ 2026-12-14)

Nhánh `feat/app-completion`, tách từ tag `defence-2026-12-02` (`640a67e`), worktree
`D:\security-triage-app`. Mục tiêu do chủ đề án đặt ngày 14/12: hoàn thiện ứng dụng thành sản phẩm ổn
định, đủ chức năng, dùng được thật và trình diễn được khi bảo vệ. Trạng thái ứng dụng như đã cài vẫn nằm
ở [architecture.md](../architecture.md).

## 1. Ràng buộc

- Không đổi phương pháp sàng lọc, profile đã có, dữ liệu thực nghiệm hay kết quả nghiên cứu. Thay đổi
  nào ảnh hưởng tới kết quả phân tích phải có phiên bản riêng, kiểm chứng riêng và bản ghi riêng.
- Không sửa tệp đã khóa: các mô-đun có SHA-256 trong manifest khóa (đến 14/12: `scanners/acquisition.py`,
  `scanners/process.py`, `triage/assess.py`, `claims.py`, `evidence.py`, `parser_differential.py`,
  `policy.py`, `safety_evidence.py`, `sinks_python.py`, `source.py`, `workflows/scans/sql_sites.py`),
  mọi `profiles/*/profile.json` hiện có, `PIPELINE_CHANGES.json` và các khóa khác.
- Không chạm đường ghi kết quả (`task`, `analysis`, `families`, `detection`, `persist`) trừ khi bắt buộc
  và có kiểm thử hồi quy.
- Docker: mọi lệnh dùng compose project riêng `-p st-app` với cổng riêng; không đụng stack trình diễn
  `security-triage` (bản bảo vệ) hay `rtime`. Không `down -v`, không xóa volume.
- Không commit, push, gắn tag hay triển khai lại stack trình diễn khi chủ đề án chưa đồng ý.
- Dữ liệu thật để kiểm thử: chỉ đầu vào phát triển (ví dụ kho dùng trong CI scan-parity); không dùng tập
  đã đo một lần, cặp đóng băng, H8/H9.

## 2. Hạng mục

| # | Hạng mục | Cách làm |
|---|---|---|
| A1 | Danh sách lượt quét toàn hệ thống và theo dự án | `GET /scans`, `GET /projects/{id}/scans`; số đếm dùng lại `result_filters` và `_count_bucket` để khớp trang lượt quét |
| A2 | Danh sách bản mã nguồn của dự án, quét lại trên cùng bản | `GET /projects/{id}/snapshots`; `ScanCreate.source` thêm loại `snapshot` |
| A3 | Số liệu tổng quan | `GET /overview` |
| A4 | Cảnh báo tổng hợp toàn hệ thống và theo dự án | `GET /units`; mặc định chỉ lượt quét có kết quả mới nhất của mỗi cặp (bản mã nguồn, profile), để không đếm một đoạn mã hai lần; phạm vi được ghi trên màn hình |
| A5 | Phiếu thẩm định cảnh báo | bảng riêng `unit_reviews` (chỉ thêm, giữ lịch sử); không quyết định, danh sách, SARIF hay bộ đánh giá nào đọc nó |
| A6 | Tải lên ZIP và thư mục | `POST /projects/{id}/snapshots`: kiểm tra ZIP (kích thước, số tệp, đường dẫn, symlink, tỉ lệ nén) trong mô-đun mới, lưu tar.gz chuẩn hóa một thư mục gốc; thư mục được trình duyệt nén thành ZIP |
| A7 | Giao diện hồ sơ bằng chứng và trạng thái chính sách (`minimal-v0.x`) | theo `INTEGRATION/m3-plan/PLAN.md`, chữ "lọc" thay "gạn" |
| B1 | Thuật ngữ "gạn" → "lọc" | đổi ở ranh giới đọc/hiển thị của API (bao cả lượt quét cũ); mô-đun nghiên cứu không đổi |
| B2 | Thông báo 404 gây hiểu nhầm | `policy_router`: lượt quét không có chính sách và đơn vị không có hồ sơ có thông báo riêng |
| B3 | Locator CF-10 | sửa có phiên bản, chỉ bật qua profile mới; profile cũ phát lại y hệt; kiểm thử đỏ trước từ các đầu vào của Codex; bản ghi riêng |
| C | Rà toàn hệ thống | logic, tích hợp, giao diện, trải nghiệm, hiệu năng, bảo mật; rà độc lập |
| D | Vận hành và trình diễn | stack `st-app`, kiểm thử trình duyệt trên stack đầy đủ, hướng dẫn vận hành, kịch bản trình diễn, bằng chứng kiểm thử |

## 3. Trạng thái

Cập nhật khi từng hạng mục xong (mục này là tài liệu sống của nhánh).

### 3.1 Backend (14/12)

- **Mốc trước khi sửa** (worktree chưa đổi gì, tag `defence-2026-12-02`): backend `pytest` 3 443 đạt, 2 bỏ
  qua, 62 xfail (180 s); frontend `npm run check` 21 tệp, 128 kiểm thử đạt.
- **Mô-đun mới** (mỗi tính năng một router, theo tiền lệ `policy_router`; không đụng đường ghi kết quả):
  - `workflows/scans/aggregate.py`: chọn lượt quét có kết quả (`completed`, `partial`), phạm vi `latest`
    (lượt mới nhất có kết quả của mỗi cặp bản mã nguồn và profile) hoặc `all`, và đếm đơn vị đúng như
    `result_filters` và `_count_bucket` của trang lượt quét.
  - `listing_*`: `GET /scans`, `GET /projects/{id}/scans`, `GET /scan-profiles`,
    `GET /projects/{id}/snapshots`, `GET /overview`, `GET /units`.
  - `review_*` và bảng `unit_reviews` (migration `0012`): `POST`/`GET /scans/{id}/units/{uid}/reviews`,
    `GET /scans/{id}/reviews`. Kết luận gắn với `unit_key`, chỉ thêm không sửa; không phép tính nào của
    phân tích đọc bảng này.
  - `upload_*` (migration `0013`: cột `upload_name`, loại nguồn gốc `user_upload`):
    `POST /projects/{id}/snapshots` nhận ZIP; `ScanCreate.source` có thêm loại `snapshot`.
    `upload_archive.py` kiểm tra rồi chuyển ZIP thành tar.gz chuẩn hóa, không giải nén ra đĩa.
  - `terms.py`: đổi "gạn" thành "lọc" khi API phục vụ văn bản của ứng dụng. Bỏ qua thông điệp của công
    cụ và trích dẫn mã.
  - `policy_router`: lượt quét không có chính sách trả 404 "names no safety policy"; đơn vị không có hồ sơ
    trả 404 riêng.
- **Phụ thuộc mới:** `python-multipart` 0.0.34, để FastAPI nhận tệp tải lên.
- **Kiểm thử mới** (SQLite): `test_listing_api.py` 9, `test_review_sheet_api.py` 7, `test_upload_api.py`
  20 (gồm một luồng tải lên → quét → đơn vị), `test_display_terms.py` 4, `test_migrations_0012_0013.py` 2.
- **Golden:** 10 tệp `tests/golden/composite/*.json` sinh lại. Đã kiểm bằng máy: so với bản cũ, sau khi áp
  đúng phép đổi thuật ngữ, cả 16 tệp giống hệt. Hiện vật `assessments_artifact` (đọc từ kho lưu trữ)
  vẫn giữ chữ gốc. Không tệp golden nào có trong manifest khóa.
- **Trên bản sao dữ liệu thật** (stack `st-app`: 338 dự án, 1 824 lượt quét):
  - migration 0011 → 0013 chạy sạch; `alembic check` không thấy lệch.
  - Thời gian trả lời: `/overview` khoảng 200 ms, `/scans?limit=100` 46 ms, `/units?limit=50` khoảng
    140 ms.
  - Số đếm của `/scans` khớp `GET /scans/{id}` ở 100/100 lượt quét.

### 3.2 Lượt quét thật trên `st-app` (14/12)

| Đầu vào | Profile | Kết quả |
|---|---|---|
| npm `curling@0.2.0` (dữ liệu phát triển của demo) | `minimal-v0.2` | `completed` sau 3 phút 14 giây; 9/9 lượt chạy công cụ hoàn tất; 1 mục P1 ở danh sách rà chính |
| ZIP `frontend/src` của chính kho (157 tệp TypeScript), tải lên qua API | `minimal-v0.2` | `completed` sau 47 giây; 9/9 lượt chạy hoàn tất; 0 mục. Tải lại cùng tệp trả 200 `created: false` |
| `docs/demo/mau-tai-len` (mẫu trình diễn có chủ ý chứa CWE-78), tải lên | `minimal-v0.2` | `completed`. Ba mục: `server.js:9` P1 (CodeQL, ESLint, Semgrep) và `app.py:15` P1 (Bandit, CodeQL, Semgrep) ở danh sách rà chính; `app.py:22` (lệnh hằng, chỉ Bandit) ở danh sách tham khảo |

### 3.3 Diễn tập quay lui trên `st-app` (14/12, 23:06)

Script `D:\st-audit\app-completion\rehearse-rollback.ps1` (ngoài kho), chạy trên bản sao dữ liệu thật:

1. Hạ lược đồ 0013 → 0011 bằng image migrate mới.
2. Chạy image `defence-2026-12-02` theo ID trên cùng volume: `/health/ready` ok, đọc đúng lượt quét cũ,
   giao diện cũ HTTP 200.
3. Chuyển lại image mới (migrate nâng lên 0013): ok.

Số dòng (dự án, bản mã nguồn, lượt quét, đơn vị, đánh giá, cảnh báo) giống nhau ở cả bốn thời điểm:
339 / 1 253 / 1 827 / 38 405 / 38 405 / 57 858.

Downgrade làm mất phiếu thẩm định, cùng tên và loại nguồn gốc của bản tải lên. Muốn giữ chúng thì phục
hồi bản sao lưu thay vì downgrade.

### 3.4 CF-10 (bản ghi riêng: [app-completion-cf10.md](app-completion-cf10.md))

- **Thay đổi:**
  - Bộ đọc lời gọi JavaScript v2 (`triage/sinks_javascript_v2.py`), chỉ bật qua khóa `javascript_locator`.
  - Thành viên mới `command-injection-js-min-v0.2` và cấu hình mới `minimal-v0.3`.
  - Hồ sơ cũ giữ bộ đọc v1, giống từng byte: phát lại J1 cho 756/756 tệp giống hệt.
- **Mặc định:** biểu mẫu vẫn mặc định `minimal-v0.2`; `minimal-v0.3` là lựa chọn thứ hai.
- **Stack thật `st-app`**, cùng một đầu vào dựng sẵn `cp.exec(req.query.cmd /* ) */, cb)`:

  | Cấu hình | Lượt chạy CWE-78 JS | Đơn vị |
  |---|---|---|
  | `minimal-v0.2` | `partial` | 3 mục rời, không định vị được, mức U, danh sách tham khảo |
  | `minimal-v0.3` | `completed` | 1 mục `server.js:6` P2, ba công cụ, danh sách rà chính |

  Không mục nào bị lọc ở cả hai cấu hình.

### 3.5 Rà độc lập backend (Opus, không dẫn hướng) và cách xử lý

| Phát hiện | Mức | Xử lý |
|---|---|---|
| Đổi "gạn" đi qua cả payload, sửa nhầm đường dẫn, tên dự án, ghi chú | lớn | `terms.py` chuyển sang danh sách khóa cho phép (`reason`, `justification`, `statement`, `label`); test giữ nguyên dữ liệu người dùng và mã. Golden kiểm lại: 0 khác biệt ngoài chữ được phục vụ |
| ZIP hỏng, khai sai kích thước, tên không phải UTF-8 trả 500 | nhỏ | ánh xạ sang 422; `_BoundedReader` bắt tệp ngắn hơn khai báo; test cho từng loại |
| Archive sau chuyển đổi vượt 50 MB nên quét thất bại | nhỏ | từ chối ngay khi tải lên (422) |
| Tên phần đường dẫn > 255 byte lọt qua rồi lỗi lúc quét | nhỏ | từ chối khi tải lên |
| Đọc toàn bộ thư mục ZIP trước khi đếm mục | nhỏ | đọc số mục trong bản ghi cuối thư mục trước (`MAX_ENTRIES`) |
| Kết nối CSDL bị giữ trong lúc chuyển đổi | nhỏ | `commit` trước khi chuyển đổi |
| Không giới hạn thân yêu cầu ở cổng API | nhỏ | kiểm `Content-Length` (413). Giới hạn thật vẫn là Nginx 55 MB; cổng API chỉ mở trên `127.0.0.1` |
| `/scan-profiles` không trả 404 với dự án lạ | không đáng kể | đã sửa |
| Tệp siêu dữ liệu macOS lọt vào bản mã nguồn | ghi chú | bỏ qua và đếm (`skipped_metadata`) |
| Dữ liệu mẫu của test chưa giống lượt quét thật | test | `seed.py` dùng phiên bản composition, `profile_id`, đơn vị giữ lại; thêm test lượt quét `partial` |
| Lượt quét `failed` nhưng vẫn lưu đơn vị: trang chi tiết đếm, danh sách thì không | ghi chú | giữ theo vòng đời đã định: chỉ `completed`, `partial` có kết quả. Chỉ xảy ra khi mọi công cụ thoát lỗi mà vẫn ghi SARIF; ghi vào giới hạn đã biết |
| Phiếu thẩm định gắn theo lượt quét | ghi chú | lượt quét lại cùng bản mã nguồn và profile có phiếu riêng; phạm vi `latest` chỉ hiện phiếu của lượt mới nhất. Ghi vào giới hạn đã biết |

### 3.6 Bằng chứng kiểm thử trên cây đã ghép (14/12)

| Kiểm tra | Lệnh | Kết quả |
|---|---|---|
| Backend lint, định dạng, kiểu | `uv run ruff check .`, `ruff format --check .`, `uv run mypy` | sạch; mypy 353 tệp |
| Backend toàn bộ (SQLite) | `uv run pytest -q --cov` | 3 586 đạt, 2 bỏ qua, 62 xfail; độ phủ 93,82 % |
| Backend kiểm thử mới trên PostgreSQL | `docker compose -p st-app --profile test run --build --rm test pytest …` | 42/42 đạt |
| Frontend | `npm run check` (tsc, oxlint, prettier, vitest) | 32 tệp, 228 kiểm thử đạt (sau khi sửa theo bản rà frontend) |
| Trình duyệt, API giả | `npx playwright test` | 4 đạt; 21 spec toàn stack bỏ qua khi không có `FULL_STACK_URL` |
| Trình duyệt, stack thật `st-app` | `FULL_STACK_URL=http://127.0.0.1:25173 npx playwright test app-completion-full-stack` | 3/3 đạt (4,8 phút, bản frontend cuối). Gồm: tải thư mục mẫu lên, quét `minimal-v0.2`, đọc thẻ chính sách và đơn vị, ghi kết luận, tải phiếu CSV, tìm lại trên `/findings` và mở đúng mục; số trên bảng lượt quét và trang Tổng quan khớp API |
| Ba tầng CSDL, API, giao diện | `consistency_check.py` (ngoài kho) | 0 sai lệch. So các số dự án, bản mã nguồn, lượt quét theo trạng thái; 60 lượt quét đếm bằng SQL so với `/scans` và `/scans/{id}`; tổng `/units` theo danh sách so với `/overview` |
| Giao diện | ảnh chụp các trang chính | không lỗi console |

### 3.7 Rà độc lập frontend (Opus) và cách xử lý

| Phát hiện | Mức | Xử lý |
|---|---|---|
| CSP ở cấp server làm trang Swagger `/api/docs` trắng | lớn | CSP chỉ gửi kèm tệp của ứng dụng (`location /`); `/api/docs` HTTP 200 không CSP, trang ứng dụng có CSP và `X-Frame-Options: DENY` |
| Tổng quan hiện 0 khi chưa lượt quét nào có kết quả | lớn | hiện "—" kèm "Chưa có lượt quét nào có kết quả" |
| Đóng gói thư mục đọc hết vào bộ nhớ, mỗi tệp lớn một Worker | lớn | đóng gói tuần tự bằng `Zip` dạng luồng, lưu nguyên tệp đã nén, dừng khi vượt 50 MB |
| Số liệu không tự làm mới sau khi tạo, quét lại hay hủy lượt quét | nhỏ | tổng quan tự làm mới khi có lượt đang chạy; mọi mutation đều làm mới danh sách, tổng quan, bản mã nguồn |
| Kết luận người rà dùng lại chữ "Thẩm định" của phân tích | nhỏ | cột "Kết luận người rà"; "Chưa có kết luận"; nhãn `uncertain` đổi thành "Cần xem thêm" để khỏi nhầm |
| Không hủy được tải lên; không báo máy chủ đang xử lý | nhỏ | hủy bằng `AbortSignal`, có `onabort`; báo "Máy chủ đang kiểm tra và chuyển đổi tệp…"; vùng `role="status"` |
| Ô tìm kiếm `/scans` không theo URL; không giới hạn độ dài | nhỏ | đồng bộ lại khi URL đổi; `maxLength` 100; bỏ `q` > 100, `profile` > 80 |
| Lỗi bị che nguyên nhân (chính sách, dự án, tổng quan) | nhỏ | chỉ 404 mới là "không có"; lỗi khác hiện nguyên nhân và nút thử lại |
| Khả năng truy cập (trả focus, nhãn nút từng dòng, chú giải chỉ có trong tooltip, vai trò) | nhỏ | đã sửa |
| Mock lệch nhau; test đặt tên sai | test | mock dùng chung `scan-results.ts`; sửa các test cho đúng điều chúng khẳng định |

### 3.8 Đặt `minimal-v0.3` làm mặc định (15/12, theo yêu cầu của chủ đề án)

**Kiểm chứng trước khi đổi:** bản ghi đầy đủ ở [app-completion-v03.md](app-completion-v03.md).
- Phát lại `minimal-v0.3` trên dữ liệu công cụ đã lưu của gate-v2, H7 và H5-JS, dùng cùng harness, rồi chấm bằng
  bộ đánh giá 0.9.4 đóng băng. H8/H9 không đụng tới.
- Đối chứng `minimal-v0.2` trên mã hiện tại tái lập đúng từng byte: 36/36, 33/33, 65/65.
- **Không hồi quy nghiêm trọng.**
  - Mọi số của bộ đánh giá 0.9.4 tính lại được (gate-v2, H7-flow, H5-JS) giữ nguyên.
  - Các số OR, SUP, LO, W5C được suy ra từ đầu vào bằng nhau, không tính lại.
  - RealVuln và các lượt nghiệm thu chỉ có đầu ra API nên không phát lại được.
  - Số bằng nhau **không phải phép đo của bản sửa**: quần thể 52 snapshot đóng băng không chứa hai snapshot mà
    bản sửa có tác dụng (`node-wifi`, `ai-sdlc`).
  - R-TIME không có kết quả lưu.
- Thay đổi duy nhất: 2/65 snapshot H5-JS ở hình học sản phẩm (đơn vị 197 → 194, rà 80 → 81, tham khảo 95 → 91,
  lọc 0). `node-wifi` có cả 6 vị trí có nhãn ở danh sách rà, trước là 5.
- Thời gian bộ đọc như nhau: tổng 7,77 s và 7,73 s trên 65 snapshot. Số này đo với bản v2 đầu tiên (`c49f6c22`), chưa đo lại
  cho `c8b7776b` và `0b244270`. Quét thật theo cặp ở mục 3.9 và 3.10 cho thời gian chênh dưới 2 % trong mỗi cặp.
- Quét thật theo cặp trên `st-app`: thời gian chênh dưới 2 % trên bốn đầu vào. Ba đầu vào cho đơn vị giống hệt; đầu
  vào CF-10 dựng sẵn được sửa.
- **Khảo sát:** CF-10 có tính hệ thống. v1 bỏ 16 lời gọi ở 12/257 snapshot JS/TS; v2 bỏ 0. Còn một lỗi tách sai
  của v1 ("dấu phẩy cuối + chú thích dòng", 3 lời gọi) mà v2 giữ nguyên; nó chỉ làm mất khả năng chứng minh literal,
  tức nghiêng về phía thận trọng. Bộ định vị Python đọc bằng AST nên không mắc lỗi này.

**Đổi:**
- `ScanCreate.profile` mặc định `minimal-v0.3` (commit `feat(api)!`, BREAKING CHANGE cho lời gọi bỏ trống
  `profile`). `scan_parity.py` và các test cần `command-injection-v0.1` giờ ghi rõ profile.
- Biểu mẫu:
  - mục đầu và mặc định là `minimal-v0.3` ("Cấu hình tối giản (mặc định)");
  - `minimal-v0.2` theo sau, là "bản tái lập thực nghiệm của đề án", với ghi chú riêng về CF-10.

**Giữ nguyên:** `minimal-v0.2`, dữ liệu thực nghiệm, bộ đánh giá đóng băng, tag `defence-2026-12-02`.

**Đề án:** không số nào đổi. Nếu báo cáo `minimal-v0.3` là cấu hình cuối, chỉ phải viết lại lời văn các dòng CF-01,
CF-02, CF-07, CF-10 của BANG-SO-LIEU (bảng đầy đủ ở mục 13 của bản ghi).

**Ghi nhận:** khi định hướng, agent phát lại đã in ra một dòng của `artifacts/final-evidence-2026-12/H8H9-PROPOSAL.md`
qua `grep`. Đó là đề xuất giao thức, không phải dữ liệu H8/H9; không đọc thêm gì.

### 3.9 Gia cố bộ đọc v2 sau rà độc lập (15/12, sau khi đổi mặc định)

Bản ghi đầy đủ ở mục 12 của [app-completion-cf10.md](app-completion-cf10.md).
- **Phát hiện.** Một lượt rà độc lập (Opus, chỉ đọc) tìm ra hai cách viết làm bộ đọc tách sai lời gọi:
  - chú thích kiểu HTML (`<!--`, `-->` đầu dòng, Annex B);
  - dấu nháy trong `${}` của template.
  Khi đó một chuỗi hằng trở thành danh sách đối số, nên một lệnh chèn thật nhận chứng minh literal: P4, danh sách
  tham khảo. Lỗi có ở `minimal-v0.3`, và ở v1 nên cũng có ở mọi profile cũ, kể cả `minimal-v0.2`.
- **Sửa (commit `21ae21f`).**
  - Bộ đọc v2 để đối số là chưa biết khi lời gọi có chú thích kiểu HTML hoặc callee không đúng hình dạng của bộ định
    vị; giải sink kind của `cp.exec?.()`; coi văn bản không phải ASCII trong mã, `<` ở chỗ cần toán hạng và `/` sau
    `!` là không chắc.
  - v1 giữ nguyên từng byte để tái lập; `minimal-v0.2` giữ lỗi này, ghi chú trên biểu mẫu nói rõ.
  - Mã băm v2 được ghim bằng test (`c8b7776b…`, commit `587bf98`).
- **Kiểm thử.** 115 test của bộ đọc và lượt quét: đỏ 18 trước khi sửa, xanh sau khi sửa. Toàn bộ backend: 3 609 đạt.
- **Ảnh hưởng trên dữ liệu đã lưu** (`artifacts/app-completion-v03/survey-hardened/`):
  - 1 lời gọi đổi: H4-JS, `broccoli-compass` `index.js:32`, từ tách đúng sang chưa biết, vì có NBSP trong mã. Đây là
    cái giá của quy tắc, không phải sửa lỗi.
  - H5-JS và J1: 0 bản ghi đổi.
  - Vì vậy các số của mục 3.8 vẫn đúng. Đây là **suy ra từ đầu ra giống nhau của bộ đọc**, không phải phát lại mới:
    lượt phát lại của mục 3.8 chạy bản `c49f6c22`, bản đang triển khai là `c8b7776b`.
  - Con số đầu của khảo sát CF-10 thành: trong 35 lời gọi v1 không tách, v2 đọc được 29 (trước 30), 6 chưa biết
    (trước 5).
  - Không có cách viết nào thuộc ba lớp lỗi trên xuất hiện trong dữ liệu đã lưu.
- **Rà lại sau khi sửa.** Người rà ban đầu chạy lại các ca của mình trên bản `c8b7776b`, từ bộ đọc qua reconcile,
  evidence tới chính sách:
  - Phát hiện 1 và 2 nay cho đối số chưa biết, P2, danh sách rà; trước đó là D10_LITERAL, P4, danh sách tham khảo.
  - `cp.exec?.()` nay giữ vai trò lệnh shell.
  - Không tìm được cách tách chắc chắn nào cho ra đúng một đối số literal sai. Hai lối đi của bộ đọc nay đều đòi
    callee có hình dạng của bộ định vị, nên chỉ còn phụ thuộc vào việc span Semgrep đúng bằng biểu thức gọi.
  - Cái giá, theo hướng an toàn: vài lời gọi trước tách được nay có đối số chưa biết. Ví dụ: `<!--` trong chuỗi,
    `i-->0` ở dòng sau, `<<`, ép kiểu `<string>`, tên không phải ASCII.
  - Đề xuất chưa làm: test đối sánh với một bộ phân tích JS thật (espree).
- **Quét thật theo cặp ở HEAD trên `st-app`.**
  - Năm đầu vào: curling, mẫu tải lên, đầu vào CF-10, `visionmedia/send`, pygoat.
  - Đơn vị giống hệt kết quả của mục 3.8; đầu vào CF-10 vẫn là v0.2 `partial` / v0.3 `completed`, 1 đơn vị P2 ở danh
    sách rà.
  - Thời gian trong mỗi cặp chênh ≤ 3,2 %. Hai cặp đầu chạy lâu hơn (khoảng 220 s) vì bộ kiểm thử PostgreSQL chạy
    cùng lúc.
- **Còn lại.**
  - Cùng tên `minimal-v0.3` nay ứng với hai bản bộ đọc. Các lượt quét `minimal-v0.3` trên demo trước lần triển khai
    lại dùng `c49f6c22`; kết quả đã lưu của chúng giữ nguyên.
  - `profiles/command-injection-js-min-v0.2/PROFILE.md` bị khóa băm, còn câu "đọc đúng như v1" không còn chính xác.
    Không sửa tệp đó; mục này là phần đính chính.
  - Một lỗi tách sai còn lại trên nhánh dùng lại cách tách của v1: callee đúng nhưng đối số chia sai (dấu nháy trong
    `${}`). Theo agent sửa lỗi, nó không tạo được chứng minh literal, chỉ có thể làm sai vai trò đối số; chưa có test
    mức lượt quét cho ý này.

### 3.10 Đối sánh bộ đọc v2 với một bộ phân tích JavaScript thật (15/12, sau mục 3.9)

Bản ghi đầy đủ ở mục 13 của [app-completion-cf10.md](app-completion-cf10.md); đầu ra ở
`artifacts/app-completion-v03/differential/`.
- **Cách làm.** So mỗi cách tách đối số mà v2 trả về chắc chắn với `@babel/parser` đã ghim của repo, ở 8 cấu hình
  (script/module × thường, JSX, TypeScript, TypeScript + JSX). Chạy trên 5 000 lời gọi sinh tự động (seed
  20261215, thêm năm seed khác) và trên 4 978 lời gọi đã định vị trong dữ liệu đã lưu.
- **Kết quả với bản đang triển khai (`c8b7776b`).**
  - Cách tách chắc chắn mà khác bộ phân tích: 355/5 000 lời gọi sinh tự động.
  - Trên dữ liệu đã lưu: 3 lời gọi, ở H3-JS `serverless`. Không có hệ quả về sau: là lời gọi `exec`, đối số 0 không
    đổi, không có chứng minh literal.
  - Các lớp lỗi: ô đối số chỉ có chú thích, dấu phẩy giữa tham số kiểu TypeScript, `<` có thể mở JSX, dấu nháy trong
    `${}` (ca còn lại của mục 3.9), biểu thức chính quy mà v1 không nhận ra.
- **Sửa (commit `d6c597c`, bộ đọc `0b244270…`).**
  - v2 chỉ dùng lại cách tách của v1 khi bộ từ tố của chính nó chắc chắn và cắt ở đúng các chỗ đó; nếu không thì dùng
    cách tách của bộ từ tố, hoặc để đối số là chưa biết.
  - v1 giữ nguyên từng byte.
  - Sau khi sửa: 0 khác biệt trên cả hai tập và trên mọi seed.
  - Cái giá: 128 lời gọi sinh tự động (5,6 %) từ tách đúng sang chưa biết; trên dữ liệu đã lưu: 0.
  - **Một lựa chọn được thêm sau khi thấy dữ liệu đã lưu.** Với riêng quy tắc trên, cái giá trên dữ liệu đã lưu là một
    đơn vị P1 của H5-JS (`bwm-ng.js:17`) mất `strong_flow`. Vì vậy agent thêm cách đọc thứ hai (`heads=True`), chỉ để
    xác nhận cách tách của v1, không bao giờ tự tạo cách tách. Lựa chọn này được đưa ra sau khi thấy kết quả, và phép
    đối sánh với bộ phân tích là phép kiểm của nó (0 khác biệt).
- **Ảnh hưởng trên dữ liệu đã lưu.** 3 bản ghi H3-JS nay có đúng đối số của bộ phân tích. Không bản ghi nào của
  H5-JS hay J1 đổi, nên các số của mục 3.8 vẫn đúng, cũng theo nghĩa suy ra như mục 3.9.
- **Kiểm thử.**
  - Test mới `experiments/tests/test_reader_v2_differential.py`: CI chạy nó, khoảng 2 s; nó chỉ bỏ qua khi thiếu node
    hoặc `@babel/parser`.
  - 137 test của bộ đọc và lượt quét: 19 đỏ với `c8b7776b`, xanh với bản sửa. Có thêm test mức lượt quét cho ca còn lại
    của mục 3.9.
- **Rà độc lập lại bản `0b244270`** (người rà của mục 3.9, chỉ đọc, chạy kịch bản riêng). Không tìm thấy lỗi theo tiêu
  chí đã đặt: ngoại lệ, thời gian tăng hơn tuyến tính, hay cách tách chắc chắn sinh ra chứng minh literal hoặc vai trò
  đối số sai.
  - Bốn phát hiện ban đầu vẫn đóng.
  - 20 000 thân lời gọi ngẫu nhiên: 0 ngoại lệ.
  - Các đầu vào dài tới khoảng 760 000 ký tự, gồm cả đường mã mới: thời gian tuyến tính.
  - Đọc mã: cách đọc thứ hai không thể xác nhận một cách tách mà bộ phân tích không đồng ý.
  - Bộ đối sánh đọc `<!--` / `-->` như chú thích (chế độ script) hoặc báo lỗi cú pháp (module), nên không thể chứng
    nhận một cách tách như vậy.
  - Cái giá theo hướng an toàn có thêm: `<<` và tên không phải ASCII trong lời gọi mà v1 tách đúng.
- **Quét thật theo cặp trên `st-app` ở bản đã ghép.** Năm đầu vào cho đơn vị giống mục 3.8 và 3.9. Đầu vào CF-10 vẫn
  là v0.2 `partial` / v0.3 `completed`, 1 đơn vị P2. Thời gian trong mỗi cặp chênh dưới 2 %.

### 3.11 Chạy lại các job CI tại máy (15/12)

CI của GitHub chỉ chạy khi push lên `main` hoặc khi có PR, nên chưa chạy trên nhánh này; chưa mở PR. Các job được chạy
lại tại máy: script và đầu ra ở `D:\st-audit\app-completion\ci-local\`.
- **Commit được kiểm.** Các job `docker-integration`, `scan-parity`, `reconciliation-integration` và `frontend` chạy ở
  `7c6ab5f`, trước khi nâng `filelock` và trước bộ đọc `0b244270`. Ở `e3a4ab1` và sau đó đã chạy lại:
  - toàn bộ backend trên PostgreSQL;
  - `ruff`, `mypy`;
  - `experiments`;
  - pip-audit trong image kiểm thử dựng lại;
  - `check_worker` trên demo;
  - quét theo cặp.
  Frontend không đổi sau `7c6ab5f`.
- **Stack.** Các job Docker chạy trên một stack mới riêng `st-ci` (volume riêng, đã gỡ khi xong), vì bước migration
  của CI hạ xuống `base`.
- **Đạt:**
  - `docker-integration`: cấu hình compose, khởi động, `ruff`, `mypy`, `alembic check` / `downgrade base` /
    `upgrade head` / `check`, `openapi.json` khớp API, `check_worker`, readiness, celery ping, trang qua nginx HTTP 200;
  - `scan-parity`: CLI và API trên curling, pygoat, send;
  - `reconciliation-integration`: định danh cảnh báo khớp bản trước khi tái cấu trúc, P1/P1, 6/7 cảnh báo, 1 đơn vị;
  - `frontend`: `npm ci`, lint, định dạng, kiểu API sinh ra khớp, Vitest, build, E2E HTTP giả (4 đạt, 21 bỏ qua);
  - `experiments`: 190 test, 4 thất bại (xem dưới), 0 lỗi; gồm test đối sánh mới.
- **pip-audit tìm thấy 30 lỗ hổng** của `filelock 4.2.10`. Gói này chỉ vào qua công cụ dev `pip-audit`, không có
  trong image ứng dụng. Đã nâng lên 4.6.0 (commit `2b0e57b`); pip-audit nay không còn lỗ hổng nào.
- **4 thất bại của `experiments` có từ trước:** đúng 4 thất bại đó xuất hiện khi chạy cùng bộ ở tag
  `defence-2026-12-02`. Chúng là phép kiểm tệp đã đăng ký `reconcile.py`, tệp đã đổi ở các commit trước tag mà không có
  ghi nhận sai lệch; nhánh này không sửa nó. Muốn cho đạt phải sửa sổ đăng ký nghiên cứu, việc dành cho chủ đề án.
- **Workflow `research-publication`** (lần chạy ở tag bảo vệ thất bại): đã xử lý theo quyết định của chủ đề án ngày
  15/12, xem mục 3.12. Khóa gốc và `.gitattributes` giữ nguyên.

### 3.12 Hai sai lệch của sổ đăng ký nghiên cứu (15/12, theo quyết định của chủ đề án)

Chủ đề án cho phép ghi sai lệch **chỉ khi** kiểm chứng bằng thực nghiệm cho thấy kết quả nghiên cứu không đổi. Không
sửa mã băm gốc, không nới điều kiện kiểm thử.

- **Khóa Wave C ghim `.gitattributes`: đạt, đã ghi sai lệch.**
  - `.gitattributes` đổi ở sáu commit (17/11–02/12). Cả sáu chỉ thêm dòng ở cuối tệp: 34 quy tắc `-text` cho các thư
    mục nghiên cứu mới.
  - Trong 98 tệp bị khóa, chỉ `.gitattributes` lệch. 97 tệp còn lại không đổi byte, không đổi thuộc tính, và không đổi
    cách git chuẩn hóa xuống dòng. Đã kiểm ở bốn cách checkout, gồm một checkout kiểu Linux mô phỏng.
  - Wave C chạy xong trước lần đổi đầu tiên.
  - Hồ sơ: `experiments/wave-c/EXECUTION_LOCK_DEVIATIONS.json` và `.md`.
  - Bước kiểm mới: `experiments/wave-c/verify_freeze_with_deviations.py`. Nó chỉ chấp nhận đúng tệp, đúng mã băm khóa
    và đúng mã băm hiện tại; mọi thay đổi khác vẫn làm nó thất bại. Workflow `research-publication` nay chạy bước này.
  - Bằng chứng: `artifacts/wave-c-gitattributes-deviation-2026-12-15/`.
  - Tái chạy Wave C vẫn cần cây đã công bố `2600de1`.
- **`reconcile.py` đổi sau khi đăng ký: KHÔNG đạt, không ghi sai lệch.**
  - Phát lại independent-secbench trên dữ liệu đã lưu, không quét lại, không tải gì.
    - Mã đã đăng ký tái lập đúng từng byte kết quả đã lưu: 46/46 nguồn, `configurations.json` và
      `posthoc-missed.json`.
    - Riêng thay đổi của `reconcile.py` không đổi kết quả nào.
    - Phần đổi đi kèm trong cùng commit `ebb9f21` (02/12, trước tag bảo vệ), ở bộ đọc JavaScript v1, làm vị trí
      `lsof_0.1.0 lib/lsof.js:37` từ P1 xuống P2. Bộ đọc v1 không bị ghim băm.
    - Nguyên nhân: một chú thích có dấu nháy trong hàm gọi lại khiến đối số thành chưa biết, nên mất `strong_flow`.
    - `kept_sites_by_priority` từ P1 14 / P2 15 thành P1 13 / P2 16. Các số chính không đổi: báo 35, P1+P2 30, lọc 0,
      bỏ sót 17.
  - independent-python không phát lại được vì không có snapshot trên máy. Theo mã nguồn thì thay đổi không chạm tới
    tập này, nhưng đó chưa phải bằng chứng thực nghiệm.
  - Vì vậy 4 test sổ đăng ký vẫn thất bại. Đó là hành vi đúng: chúng phát hiện một thay đổi có thật. Các phương án chờ
    chủ đề án quyết:
    - để nguyên;
    - ghi sai lệch kèm nêu rõ hệ quả này;
    - sửa mã để cờ không làm mất thông tin đối số mà bước xếp bậc dùng, rồi kiểm chứng lại.
  - Bằng chứng: `artifacts/reconcile-deviation-2026-12-15/` (`SHA256SUMS.txt` tự có mã băm `8bddee84…`).
  - **Quyết định của chủ đề án (15/12, chiều): ghi sai lệch kèm hệ quả.** Đây là ngoại lệ có giới hạn
    của điều kiện "chỉ ghi khi kết quả không đổi".
    - Hồ sơ: `experiments/evaluation/REGISTERED_FILE_DEVIATIONS.json` và `.md`. Hồ sơ ghi commit, cặp mã băm, nguyên
      nhân, chỉ số đổi (`kept_sites_by_priority` P1 14/P2 15 thành 13/16) và chỉ số không đổi.
    - Hồ sơ cũng ghi phần lệch khác, ngoài phạm vi hồ sơ: hai vị trí `node-latex-pdf` và `wc-cmd` đã lệch từ trước
      `ebb9f21`. Phần này được truy nguyên cùng ngày, theo yêu cầu của chủ đề án:
      - hai tệp CRLF bị cắt sai đoạn mã khi đọc có chuyển đổi xuống dòng, như lượt quét gốc;
      - `24afe44` làm bộ đọc từ chối đoạn đó, `89f905c` bỏ qua lời gọi;
      - đọc giữ nguyên xuống dòng như sản phẩm thì mã hiện tại cho đúng mọi số tổng của I2;
      - bản đề án chính thức không dùng số liệu nào của I2.

      Một tác tử kiểm chứng độc lập đã xác nhận cả bảy khẳng định. Bằng chứng: `artifacts/reconcile-deviation-2026-12-15-bisect/`
      và `artifacts/i2-verify-2026-12-15/`; hồ sơ đầy đủ nằm ngoài kho.
    - Ba đợt chưa phát lại: independent-python, independent-filter, independent-labeled.
    - Các số đề án dùng (43 lượt quét, 32 vị trí, CodeQL 27, Semgrep 12, hai bậc đầu chứa 29/32) và các số của bộ
      đánh giá 0.9.4 không đổi.
    - Ngoại lệ chỉ cho đúng `reconcile.py`, đúng cặp `3cef7d86…`/`05a6dbe1…` và đúng bốn hồ sơ đăng ký đó
      (`experiments/evaluation/registered_deviations.py`). Mọi thay đổi khác, kể cả một lần đổi tiếp của chính tệp
      này, vẫn làm kiểm thử thất bại.
    - Không sửa khóa, mã băm đăng ký, dữ liệu, kết quả gốc hay `minimal-v0.2`.
  - **Cùng ngày, theo yêu cầu của chủ đề án:**
    - bỏ test ghim đúng nội dung khóa Wave C và `.gitattributes` khỏi bộ `experiments`, vì nó trùng với workflow
      `research-publication`;
    - bỏ `.gitattributes` khỏi điều kiện kích hoạt workflow đó.
    - Workflow vẫn kiểm mọi mục của khóa gốc và phát hiện mọi sai lệch chưa ghi nhận mỗi khi chạy (khi khóa, bản ghi
      hay script kiểm đổi, hoặc chạy tay).

### 3.13 Số liệu theo cấu hình phân tích (15/12, theo yêu cầu của chủ đề án)

- **Lỗi được sửa: đếm trùng giữa các cấu hình.**
  - Trước khi sửa, trang Tổng quan và Cảnh báo lấy lượt quét mới nhất có kết quả cho mỗi cặp (bản mã nguồn, cấu
    hình), rồi cộng mọi cấu hình lại.
  - Kiểm kê chỉ đọc trên CSDL demo: 1 519 kết quả được tính trên 1 224 bản mã nguồn khác nhau. 186 bản mã nguồn bị
    tính dưới hơn một cấu hình.
  - Vì vậy tổng số đơn vị không phải số vị trí duy nhất.
- **Cách tính mới** (`app/workflows/scans/aggregate.py`, `listing_service.overview`):
  - Cấu hình của một lượt quét là `coalesce(config->>'profile_id', config->>'profile')`.
  - Trong mỗi cấu hình, mỗi bản mã nguồn chỉ tính lượt quét mới nhất có kết quả (`completed` hay `partial`).
    Lượt quét thất bại, đang chạy hay đã hủy chỉ được đếm là lượt quét.
  - `/overview` và `/units` nhận tham số `profile` lặp lại.
  - `/overview` trả thêm `profile`, `profiles`, `snapshots_with_result`, `spans_profiles` và `by_profile`.
    `by_profile` đủ mọi cấu hình, kể cả một hàng cho lượt quét không ghi cấu hình.
  - Cấu hình không có: 404. Tên quá 80 ký tự hay quá 20 tên: 422.
- **Giao diện.**
  - Bộ lọc chung **Cấu hình phân tích** (URL `profile`, `research`), mặc định `minimal-v0.3`.
  - **Tất cả cấu hình chuẩn** (`minimal-v0.3` và `minimal-v0.2`) trình bày từng cấu hình một hàng, không có tổng
    số đơn vị, kèm lời giải thích vì sao.
  - Cấu hình nghiên cứu và thử nghiệm chỉ hiện khi đánh dấu ô nghiên cứu. Biểu mẫu quét cũng vậy.
  - Bấm một số ở Tổng quan mở trang Cảnh báo với đúng bộ lọc đó.
  - Dự án, bản mã nguồn, lượt quét và đơn vị cảnh báo là bốn đại lượng tách riêng.
  - Không hợp nhất cảnh báo giữa các cấu hình, vì chưa có phép ánh xạ đáng tin cậy.
- **Không đổi phân tích.** Không chạm mã quét, xếp bậc, lọc, cấu hình thực nghiệm hay dữ liệu đã lưu; chỉ đổi
  cách đếm và trình bày.
- **Rà độc lập.**
  - Một lỗi lớn: liên kết trong bảng theo cấu hình làm mất phạm vi, và spec E2E "mọi cấu hình" mâu thuẫn với việc
    ẩn cấu hình nghiên cứu.
  - Cùng vài lỗi nhỏ. Đã sửa hết.
- **Kiểm thử.**
  - Phép thử API `backend/tests/workflows/scans/test_profile_statistics_api.py` gồm: quét lặp lại, nhiều cấu hình,
    lượt quét chưa xong, thất bại và không ghi cấu hình.
  - PostgreSQL trên `st-app` ở `38b9191`: 3 643 đạt, 62 xfail, coverage 93,89 %.
  - `consistency_check_v2.py` (ngoài kho) so SQL với `/overview` (không lọc, theo từng cấu hình, `by_profile`), với
    `/units` và với các trả lời 404. Trên bản sao dữ liệu demo: 603 phép so, 0 sai lệch, 42 cấu hình.

### 3.14 Quản lý dữ liệu (15/12, theo yêu cầu của chủ đề án)

Cách dùng và quy tắc: [../van-hanh.md](../van-hanh.md) mục 8.

- **Chức năng.**
  - Dự án, bản mã nguồn và lượt quét có các thao tác:
    - lưu trữ;
    - chuyển vào Thùng rác và khôi phục;
    - xóa vĩnh viễn;
    - chọn nhiều mục một lần.
  - Mỗi thao tác có bản xem trước phạm vi ảnh hưởng.
  - Không có thao tác xóa từng cảnh báo. Đúng hay sai chỉ ghi qua phiếu thẩm định.
  - Migration `0014` thêm `archived_at` và `trashed_at`, nhãn bảo vệ `projects.protection` và bảng
    `storage_deletions`.
  - Migration `0015` thêm hạn `not_before` cho lần quét dọn lại.
  - Dữ liệu thực nghiệm (`research`) chỉ lưu trữ được; backend từ chối Thùng rác và xóa.
  - Migration `0014` đặt `research` cho mọi dự án đã có, trừ tên chứa "E2E" (phân biệt hoa thường).
  - Dự án nghiên cứu mới được đánh dấu bằng lệnh vận hành `scripts.protect_project`; lệnh này không có API.
  - Số liệu Tổng quan, Cảnh báo và Lượt quét bỏ qua mục đã lưu trữ hay ở Thùng rác.
- **Rà độc lập.** Không có lỗi chặn. Có 11 điểm, đã sửa cả 11 (18 commit `1f1b17a..5eee344`):
  - dự án nghiên cứu tạo sau `0014` không được bảo vệ, và script có thể tạo dự án trùng tên với dự án đã lưu trữ;
  - nút hủy lượt quét hiện với dữ liệu được bảo vệ và không hỏi xác nhận;
  - câu xác nhận xóa nhiều mục không gắn với tập đã chọn;
  - tranh chấp với worker đang chạy;
  - đọc dữ liệu cũ sau khi khóa;
  - khôi phục cha và con cùng lúc;
  - báo cáo xóa trên 500 mục, và giới hạn 30 giây của nginx;
  - `--repair` xóa mọi đối tượng không được tham chiếu;
  - bộ lọc cấu hình ở trang của dự án đã lưu trữ;
  - nâng cấp lại `0014`;
  - cách spec E2E nhận diện stack.
- **Thay đổi người gọi API sẽ thấy.** Các trường hợp sau đều trả 409:
  - bỏ bảo vệ mà thiếu `confirm_removal: true`;
  - tạo dự án trùng tên với một dự án đang lưu trữ hay ở Thùng rác;
  - xóa nhiều mục khi câu xác nhận không khớp tập hiện tại.

  Ngoài ra, `check_integrity --repair` bị từ chối và được thay bằng `--retry-pending` và `--delete-orphans`.
- **Không đổi phân tích.**
  - Không chạm `app/scanners`, `app/triage`, `experiments/`, `profiles/` hay `rules/`.
  - Các hàm quét chỉ được bọc thêm một phép kiểm trước khi chạy: worker đã mất lượt quét thì không chạy bước kế
    tiếp.
- **Kiểm thử ở `5eee344`** (lượt sửa chạy trên stack thử `st-datafix`):
  - SQLite: 3 720 đạt, 2 bỏ qua, 62 xfail, coverage 94,02 %. ruff, format và mypy sạch.
  - PostgreSQL: 3 722 đạt, 62 xfail, coverage 94,05 %.
  - Migration `0013 → 0014 → 0015`, sau đó `alembic check` sạch.
  - Frontend:
    - lint, format, typecheck và build;
    - Vitest 39 tệp, 302 test;
    - Playwright với API giả: 4 đạt.
  - Spec toàn stack: `data-management-full-stack` 1, `app-completion-full-stack` 7, `demo-smoke` 2.
  - `check_integrity` sạch.
  - Khi stack có dữ liệu nghiên cứu, spec ghi dữ liệu dừng ở `beforeAll` mà không tạo gì.

### 3.15 CI trên GitHub qua PR nháp #5 (15/12)

- PR nháp #5 (`feat/app-completion` → `main`) chỉ để CI chạy; không merge. Ngày 16/12 chủ đề án cho gộp (mục 4.11).
- **Lượt đầu, run `49491665891` ở `0bf4e5a`.** Hai lỗi có từ trước công việc này lộ ra; các job chạy tại máy (mục
  3.11) không bắt được chúng:
  - **`scan-parity`.** Hai bước `scan_one_family.py` trong `ci.yml` chứa chuỗi `\n` theo nghĩa đen (từ `4a3fd13`,
    trước tag bảo vệ). Bash nhận thêm các đối số `n` nên bước dừng ngay. Lần chạy tại máy gõ lại lệnh bằng tay nên
    không gặp. Đã sửa ở `5dc4230`.
  - **`frontend`.** Mọi kiểm thử tải lên thất bại trên Node 24.22.3 của GitHub. Trên máy, Node 24.4.0 thì đạt.
    - Nguyên nhân: Vitest chép `FormData` của jsdom sang `FormData` của Node. `makeEntry` của undici trong Node
      mới lại bọc `Blob` bằng `File` toàn cục, tức `File` của jsdom. `File` đó không đọc được `Blob` của Node, nên
      máy chủ giả nhận một tệp rỗng.
    - Đã sửa ở `11ce572`, chỉ trong thiết lập kiểm thử và máy chủ giả; mã ứng dụng không đổi.
    - Kiểm lại bằng cả bộ kiểm thử trong Docker: 302/302 trên Node 24.4.0 và trên Node 24.22.3.
- **Lượt hai, run `49497333139` ở `5587b56`.**
  - `docker-integration` đạt: PostgreSQL 3 722 đạt, 62 xfail, coverage 94,05 %; ruff sạch; pip-audit không có lỗ
    hổng; migration từ base tới `0015`, `alembic check` sạch.
  - `scan-parity` đạt, kể cả hai bước quét pygoat và `send`, mọi phép kiểm `true`.
  - `reconciliation-integration` đạt.
  - `frontend` đạt: 302 kiểm thử, build, Playwright với API giả 4 đạt và 28 spec toàn stack bỏ qua (CI không có
    stack đầy đủ).
  - `experiments` thất bại như dự kiến: 201 test, đúng 4 thất bại ở `reconcile.py` (mục 3.12), giống tag bảo vệ.
  - Workflow `Research publication receipt` đạt với bước kiểm sai lệch có kiểm soát của Wave C.
- **Lượt ba, run `49526613804` ở `fcb625f`, sau khi ghi sai lệch `reconcile.py` (mục 3.12): mọi job đạt.**
  - `experiments` chạy 203 test, OK: 4 kiểm tra sổ đăng ký đi qua bản ghi sai lệch, chỉ cho đúng tệp, cặp mã băm
    và hồ sơ đăng ký đó.
  - `docker-integration`, `scan-parity`, `reconciliation-integration`, `frontend` đạt.
  - Workflow `Research publication receipt` (run `49526599976`) đạt: 98 tệp của khóa Wave C, 97 khớp, 1 sai lệch đã
    ghi (`.gitattributes`) được chấp nhận. Bộ kiểm gốc `verify_freeze.py` vẫn báo lệch, như thiết kế.
  - Từ `7e38ce9` (bản đang chạy trên demo) đến `fcb625f` không đổi mã ứng dụng, nên không cần triển khai lại.

## 4. Triển khai lên bản demo (15/12/2026)

**Phiên bản triển khai.**
- Commit `364cf17`, nhánh `feat/app-completion` (đã push). Tag cục bộ `app-completion-2026-12-15`.
- Dựng từ worktree cố định `D:\security-triage-release`. Không xóa worktree này khi stack đang chạy.
- Tag `defence-2026-12-02` và worktree `D:\security-triage-defence` giữ nguyên. Stack `rtime` vẫn dùng worktree đó,
  và đó cũng là đường quay lui.

**Script.** `D:\st-audit\app-completion\deploy-demo.ps1`, ba pha `backup`, `deploy`, `verify`. Nhật ký, bản sao
lưu và `ROLLBACK.md` ở `D:\st-audit\app-completion\deploy-2026-12-14\` (thư mục riêng tư, ngoài kho).

**Sao lưu trước khi thay** (01:31–01:33, 15/12):
- Image đang chạy gắn tag `security-triage-*:pre-app-completion-2026-12-14`, tức là các image của bản bảo vệ:
  api `38ed22c2…`, worker `de20c1cf…`, frontend `dfd3c44a…`.
- Không lượt quét nào đang chờ hay đang chạy.
- Dump CSDL 30 440 873 byte, SHA-256 `50FD4884…D031FE593`. Volume `seaweed_data` (4,8 GB) và `redis_data` được
  nén tar.
- Khôi phục thử bản dump vào một PostgreSQL tạm cho đúng số dòng của bản đang chạy: 338 dự án, 1 250 bản mã
  nguồn, 1 824 lượt quét, 38 401 đơn vị, 38 401 đánh giá, 57 843 cảnh báo, 17 252 lượt chạy công cụ.

**Triển khai.**
- `migrate` chạy 0011 → 0012 → 0013; `alembic check` sạch.
- Số dòng ngay sau khi thay giống hệt trước khi thay.
- Image mới: api `37ef1fed…`, worker `3436880e…`, frontend `e0911af6…`. Frontend được dựng lại một lần nữa ở
  `364cf17` cho bản sửa bố cục bảng; API và worker giữ nguyên.

**Quay lui** (đã diễn tập trên `st-app`, mục 3.3):
- Cách 1, giữ dữ liệu mới nhưng mất phiếu thẩm định và nhãn bản tải lên:
  1. dừng `api`, `worker`, `frontend`;
  2. `alembic downgrade 0011` bằng image migrate mới;
  3. gắn lại các tag `pre-app-completion-2026-12-14` thành `latest`;
  4. chạy từ `D:\security-triage-defence` với `--no-build`.
- Cách 2, trở về đúng trạng thái trước khi thay: phục hồi `triage-before.dump` và `seaweed_data.tar`.

**Kiểm thử trên chính địa chỉ demo** (`http://127.0.0.1:5173`, API `:8000`):
- `/health/ready` ok, worker có đủ công cụ, CSP có ở trang ứng dụng; `/api/docs` HTTP 200.
- Đối chiếu ba tầng `consistency_check.py`: 0 sai lệch, gồm 60 lượt quét đếm bằng SQL so với `/scans` và
  `/scans/{id}`, và tổng `/units` so với `/overview`.
- Lượt quét `minimal-v0.2` cũ của bản bảo vệ đọc được đầy đủ: chi tiết, đơn vị, báo cáo, SARIF, `/policy`, hồ sơ,
  giả định, phiếu thẩm định. Lý do cũ hiện chữ "lọc".
- Spec trình duyệt `app-completion-full-stack` trên `:5173`:
  - 3/3 đạt, chạy hai lần (4,8 phút, rồi 1,2 phút sau khi dựng lại frontend);
  - mỗi lần tạo một dự án tên "E2E tải lên <thời điểm>" trong CSDL demo, quét mẫu `mau-tai-len` bằng
    `minimal-v0.3` và ghi một kết luận.
- Bộ Playwright dùng API giả: 4 đạt, 21 spec toàn stack bỏ qua.
- Ảnh chụp các trang chính: không có lỗi console.

### 4.1 Triển khai lại sau khi gia cố bộ đọc v2 (15/12/2026, 03:17–03:40)

**Phiên bản.**
- Commit `03b5996`, đã push. Demo chạy mã của `03b5996`; các commit sau đó chỉ đổi tài liệu.
- Tag cục bộ `app-completion-2026-12-15` vẫn trỏ `364cf17` và không dời; nó không còn là bản đang chạy.
- Không thêm migration: `git diff 364cf17..03b5996 -- backend/migrations` rỗng.

**Sao lưu** (`D:\st-audit\app-completion\deploy-2026-12-15\`, thư mục riêng tư):
- Image `364cf17` gắn tag `security-triage-*:pre-redeploy-2026-12-15`: api `37ef1fed…`, worker `3436880e…`,
  frontend `e0911af6…`.
- Không lượt quét nào đang chờ hay đang chạy.
- Dump CSDL 30 466 044 byte, SHA-256 `487FFAA2…16972C0`. Khôi phục thử cho đúng số dòng của bản đang chạy:
  340 / 1 252 / 1 826 / 38 407 / 38 407 / 57 859 / 17 288.
- Tar volume `seaweed_data` có đúng danh sách tệp dữ liệu của volume: 35/35 tệp ngoài chỉ mục xoay vòng
  `filerldb2`. Chỉ so được tên tệp: sau khi sao lưu, volume đã lớn thêm do dữ liệu kiểm thử ghi sau đó (E2E,
  đầu vào CF-10). Bản tar của lần triển khai trước được kiểm theo cùng cách, chỉ bằng tên tệp.

**Triển khai.** Revision vẫn 0013, `alembic check` sạch, số dòng giống hệt trước khi thay. Image mới: api `180168c0…`,
worker `e432f806…`, frontend `90106fca…`. Trong worker, `sinks_javascript_v2.py` có mã băm `c8b7776b…` và
`sinks_javascript.py` có `96f0bf2b…`, đúng như hai test ghim.

**Quay lui** (`ROLLBACK.md` trong thư mục sao lưu):
- A, về `364cf17` mà giữ mọi dòng đã ghi (cùng schema): gắn lại tag `pre-redeploy-2026-12-15`, checkout
  `364cf17` trong `D:\security-triage-release`, rồi `up -d --no-build`.
- B, về bản bảo vệ: theo `ROLLBACK.md` của lần triển khai 14/12.
- C, đúng trạng thái trước khi thay: phục hồi dump và tar.
- Cách A chưa được diễn tập. Cách đã diễn tập (mục 3.3) là đường về bản bảo vệ, vẫn áp dụng được vì schema không
  đổi. Các tag quay lui đã được kiểm lại bằng `docker image inspect`: đúng các image ghi trong hai nhật ký.

**Kiểm thử trên chính địa chỉ demo.**
- `app-completion-full-stack` trên `:5173`: 3/3 đạt (4,8 phút); tạo thêm một dự án "E2E tải lên …".
- `consistency_check.py` với 80 lượt quét mẫu: 174 phép so, 0 sai lệch.
- Đọc lại đầy đủ qua mọi endpoint: lượt quét `minimal-v0.2` của bản bảo vệ (02/12) và lượt quét `minimal-v0.3` tạo
  trước lần triển khai lại (14/12, bộ đọc cũ). Các endpoint gồm chi tiết, đơn vị, chi tiết đơn vị, hồ sơ, giả định,
  phiếu thẩm định, `/policy`, báo cáo và `report.sarif`.
- Sau các phép kiểm, `api` và `worker` không có dòng lỗi nào trong nhật ký và không khởi động lại lần nào.
- Đầu vào CF-10 tải lên dự án E2E mới nhất:
  - lượt quét không ghi profile chạy `minimal-v0.3`: `completed`, 1 đơn vị P2 `server.js:6` (CodeQL, ESLint,
    Semgrep) ở danh sách rà;
  - lượt quét `minimal-v0.2`: `partial`, 3 đơn vị bậc U ở danh sách tham khảo, lý do dùng chữ "lọc".

### 4.2 Triển khai lại sau phép đối sánh bộ đọc (15/12/2026, 05:16–05:35)

- **Phiên bản.** Commit `eed288c`, đã push. Không có migration mới; image frontend không đổi (`90106fca…`).
- **Sao lưu** (`D:\st-audit\app-completion\deploy-2026-12-15b\`):
  - image `03b5996` gắn tag `security-triage-*:pre-redeploy-2026-12-15b` (api `180168c0…`, worker `e432f806…`);
  - dump CSDL 30 482 814 byte, SHA-256 `20D68CF5…5C9B41198`, khôi phục thử cho đúng số dòng: 341 / 1 254 / 1 829 /
    38 414 / 38 414 / 57 873 / 17 324;
  - tar volume có đúng 35/35 tệp dữ liệu;
  - `ROLLBACK.md` có ba cách như mục 4.1, với `03b5996` là bản trước.
- **Triển khai.** Revision 0013, `alembic check` sạch, số dòng giống hệt trước khi thay. Image mới: api `3536cb9c…`,
  worker `827b164d…`. Trong worker: v2 `0b244270…`, v1 `96f0bf2b…`.
- **Kiểm thử trên chính địa chỉ demo.**
  - `app-completion-full-stack` trên `:5173`: 3/3 đạt (5,8 phút).
  - `consistency_check.py`: 174 phép so, 0 sai lệch.
  - Đầu vào CF-10:
    - không ghi profile → `minimal-v0.3`, `completed`, 1 đơn vị P2 `server.js:6` ở danh sách rà;
    - `minimal-v0.2` → `partial`, 3 đơn vị bậc U ở danh sách tham khảo.
  - Ba lượt quét cũ đọc đầy đủ qua 10 endpoint (đều HTTP 200): `minimal-v0.2` của bản bảo vệ, `minimal-v0.3` với bộ
    đọc `c49f6c22`, và `minimal-v0.3` với bộ đọc `c8b7776b`.
  - Từ lúc triển khai, `api` và `worker` không có dòng lỗi nào và không khởi động lại lần nào.
- **Cùng tên `minimal-v0.3` nay ứng với ba bản bộ đọc:** `c49f6c22`, `c8b7776b`, và `0b244270` từ 05:17. Kết quả đã
  lưu của các lượt quét cũ giữ nguyên.

### 4.3 Triển khai quản lý dữ liệu và chuẩn bị dữ liệu trình diễn (15/12/2026, 14:33–14:45)

- **Phiên bản.** Commit `bd3001a`, tức mã của `5eee344` cộng tài liệu.
  - Migration `0013 → 0014 → 0015`; `alembic check` sạch.
  - Image mới: api `bc7e925c…`, worker `db9506e2…`, frontend `a779a30a…`.
  - Trong worker, mã băm hai bộ đọc không đổi: v2 `0b244270…`, v1 `96f0bf2b…`.
- **Diễn tập trước trên `st-app`.**
  - Dùng bản sao CSDL và volume SeaweedFS của demo lúc 14:14 (dump SHA-256 `6411883c…`).
  - Các bước diễn tập:
    - nâng cấp;
    - dọn dẹp;
    - tạo và quét các dự án trình diễn;
    - tải thử `mau-tai-len` rồi xóa nó bằng chức năng quản lý dữ liệu;
    - đối chiếu số liệu và kiểm toàn vẹn;
    - chạy spec chỉ đọc và chụp ảnh các trang.
  - Mọi bước đều đạt, cho đúng các số ghi bên dưới.
  - Bộ kiểm thử PostgreSQL ở `5eee344`: 3 722 đạt, 62 xfail, coverage 94,05 %.
- **Sao lưu** (`D:\st-audit\app-completion\deploy-2026-12-15c\`).
  - Image `eed288c` gắn tag `security-triage-*:pre-redeploy-2026-12-15c`: api `3536cb9c…`, worker `827b164d…`,
    frontend `90106fca…`, migrate `dd8ea183…`.
  - Không lượt quét nào đang chờ hay đang chạy.
  - Dump CSDL 30 501 668 byte, SHA-256 `890763F6…A87C4370`. Khôi phục thử cho đúng số dòng của bản đang chạy:
    342 / 1 255 / 1 832 / 38 421 / 38 421 / 57 887 / 17 360.
  - Tar volume có đủ 35/35 tệp dữ liệu.
  - `ROLLBACK.md` ghi ba đường quay lui:
    - **A.** Hạ schema về `0013` bằng image mới, rồi chạy lại image `eed288c`. Cách này mất các dấu lưu trữ, Thùng
      rác và bảo vệ; dữ liệu đã xóa vĩnh viễn chỉ lấy lại được bằng C.
    - **B.** Về bản bảo vệ: làm A trước.
    - **C.** Phục hồi dump và tar.
  - **Đường A đã diễn tập trên `st-app`** (`rehearse-rollback-2026-12-15c.log`):
    - hạ `0015 → 0014 → 0013`, số dòng giữ nguyên;
    - gỡ hết các cột vòng đời và bảng `storage_deletions`;
    - image `eed288c` (đúng ID) chạy lên, `/health/ready` ok, frontend HTTP 200;
    - sau đó nâng lại lên `0015`.
- **Triển khai.**
  - Số dòng ngay sau khi thay giống hệt trước khi thay.
  - Nhãn bảo vệ sau `0014`: 297 dự án `research`, 45 dự án không bảo vệ. 45 dự án này đúng là các dự án có tên chứa
    "E2E".
- **Dọn dữ liệu bằng chính chức năng quản lý dữ liệu.**
  - Dùng `demo_cleanup.py` (ngoài kho), script này gọi API của ứng dụng. Nhật ký ở
    `D:\st-audit\demo-prep\demo-2026-12-15\`.
  - Danh sách 45 dự án E2E (54 lượt quét) đã được ghi lại trước khi xóa, trong
    `demo-e2e-projects-before-cleanup.txt`. Tập mã dự án lúc xóa trùng hoàn toàn với danh sách đó.
  - 45 dự án E2E được chuyển vào Thùng rác, rồi xóa vĩnh viễn sau bản xem trước. Bản xem trước nêu: 45 bản mã
    nguồn, 54 lượt quét, 1 716 đơn vị, 4 kết luận thẩm định do spec E2E ghi, 4 024 tệp kết quả và 45 archive.
  - 297 dự án nghiên cứu, kể cả lượt nghiệm thu bản bảo vệ, được lưu trữ. Không xóa gì của chúng.
  - Toàn vẹn trước và sau đều "sạch". Số đối tượng trong kho giảm từ 102 473 xuống 98 404, tức bớt đúng 4 069 =
    4 024 tệp + 45 archive. Không còn lượt xóa nào chờ.
  - Dự án nghiệm thu không được để hiển thị: nó quét cùng mã với dự án trình diễn `send`
    (`visionmedia/send@463d1c9`, cùng SHA-256). Để cả hai thì cùng một mã bị đếm hai lần. Chủ đề án xác nhận
    ngày 15/12: giữ dự án nghiệm thu ở trạng thái lưu trữ. Nó vẫn mở được qua bộ lọc **Lưu trữ**, và thẻ phiếu
    thẩm định của nó đếm đúng từ bản sửa `61b2aba`.
- **Dữ liệu trình diễn.**
  - Dùng `docs/demo/demo_projects.py`: ba dự án, quét thật bằng `minimal-v0.3` và `minimal-v0.2`, mang nhãn
    **Được bảo vệ**.
  - Kết quả đúng như mục 0 của kịch bản trình diễn:
    - curling: 1 đơn vị P1;
    - send: 5 đơn vị U;
    - PyGoat: 16 đơn vị (P1 4, U 9, P3 3), rà chính 10, tham khảo 6.
  - Cả sáu lượt quét `completed`. Hai cấu hình cho cùng các đơn vị.
- **Kiểm thử trên chính địa chỉ demo.**
  - `/overview` theo từng cấu hình: 3 dự án, 3 bản mã nguồn, 3 lượt quét, 22 đơn vị (rà chính 16, tham khảo 6, đã
    lọc 0).
  - `consistency_check_v2.py`: 43 phép so, 0 sai lệch.
  - `check_integrity`: sạch.
  - `demo-smoke` (chỉ đọc) trên `:5173`: 2/2 đạt.
  - Ảnh chụp các trang chính: 0 lỗi console, 0 yêu cầu ghi.
  - Từ lúc triển khai, `api`, `worker` và `frontend` không có dòng lỗi nào và không khởi động lại.
  - Không chạy spec ghi dữ liệu nào trên demo.

**Sau khi triển khai (15/12, 14:50–15:30).**
- Đọc lại trên demo bốn lượt quét cũ nay đã lưu trữ, mỗi lượt qua 10 endpoint (chỉ GET):
  - lượt nghiệm thu `minimal-v0.2` của bản bảo vệ;
  - một lượt `command-injection-v0.1`;
  - một lượt `multi-cwe-v0.21`;
  - một lượt `multi-cwe-v0.26`.
- Mọi endpoint trả 200, trừ `/policy` và `/dossier` của ba cấu hình không có chính sách an toàn. Hai endpoint đó trả
  404 kèm thông điệp rõ ràng, đúng như bản sửa lỗi 404.
- Số dòng sau khi chuẩn bị khớp phép tính từ bản sao lưu:
  - 342 − 45 + 3 = 300 dự án; 1 255 − 45 + 3 = 1 213 bản mã nguồn; 1 832 − 54 + 6 = 1 784 lượt quét;
  - 38 421 − 1 716 + 44 = 36 749 đơn vị;
  - cảnh báo 57 887 − 2 755 + 76 = 55 208; lượt chạy công cụ 17 360 − 699 + 72 = 16 733.
- Kịch bản trình diễn được đi lại trọn bằng trình duyệt tự động trên `st-app` (dữ liệu như demo), từ bước 1 đến bước
  7: tạo dự án, tải thư mục, quét, ghi kết luận, lọc trang Cảnh báo, lưu trữ, Thùng rác, khôi phục và xóa vĩnh viễn.
  Không có lỗi console. Các con số trong kịch bản lấy từ lần đi lại này.
- Các phiếu thẩm định trên demo trước đó (4) đều thuộc dự án E2E, nên đã bị xóa cùng chúng. Chỉ đường quay lui C lấy
  lại được.
- Ba dự án trình diễn không có đơn vị nào bị lọc, và `minimal-v0.3` cho cùng kết quả với `minimal-v0.2` trên cả ba.
  Vì vậy buổi trình diễn không cho thấy trực tiếp việc lọc theo bằng chứng hay bản sửa CF-10. Kịch bản nói rõ điều
  này và trỏ tới bản ghi đo riêng.

### 4.4 Triển khai lại ở commit cuối `7e38ce9` (15/12/2026, 15:44–15:50)

- **Lý do:** demo chạy đúng commit cuối đã push. Từ `bd3001a` đến `7e38ce9` chỉ đổi tài liệu, `ci.yml` và mã kiểm
  thử. Mã giả lập không vào bản build vì bị loại khỏi bản production.
- **Kiểm trước, trên `st-app` dựng ở `7e38ce9`:**
  - `app-completion-full-stack` 7/7, `data-management-full-stack` 1/1, `demo-smoke` 2/2;
  - các spec tự dọn dự án chúng tạo: còn 0 dự án E2E;
  - `check_integrity`: sạch.
- **Sao lưu** (`D:\st-audit\app-completion\deploy-2026-12-15d\`):
  - image `bd3001a` gắn tag `security-triage-*:pre-redeploy-2026-12-15d`;
  - dump CSDL SHA-256 `553C8823…09561068`, khôi phục thử cho đúng số dòng 300 / 1 213 / 1 784 / 36 749 / 36 749 / 55 208
    / 16 733;
  - `ROLLBACK.md`: cách A (về `bd3001a`, cùng schema `0015`) và cách C (phục hồi dump và tar).
- **Triển khai:**
  - image dựng từ `7e38ce9` trùng ID với image của `bd3001a` (api `bc7e925c…`, worker `db9506e2…`, frontend
    `a779a30a…`). Đây là xác nhận rằng mã ứng dụng không đổi;
  - revision vẫn `0015`, số dòng không đổi.
- **Kiểm trên chính địa chỉ demo:**
  - `consistency_check_v2.py`: 43 phép so, 0 sai lệch;
  - `check_integrity`: sạch;
  - `demo-smoke`: 2/2;
  - `api`, `worker`, `frontend` không có dòng lỗi nào và không khởi động lại.

### 4.5 Triển khai lại ở `57b3fb1` (15/12/2026, 19:33–19:40)

- **Lý do:** demo chạy đúng commit đã push và kiểm sau cùng. Từ `7e38ce9` đến `57b3fb1` chỉ đổi tài liệu, `ci.yml`,
  bản ghi nghiên cứu và kiểm thử `experiments`; mã ứng dụng không đổi.
- **Kiểm trước, trên `st-app` dựng ở `57b3fb1`:** `app-completion-full-stack` 7/7, `data-management-full-stack` 1/1,
  `demo-smoke` 2/2. Các spec tự dọn dự án chúng tạo: còn 0 dự án E2E.
- **Sao lưu** (`D:\st-audit\app-completion\deploy-2026-12-15e\`): image `7e38ce9` gắn tag
  `pre-redeploy-2026-12-15e`. Dump khôi phục thử cho đúng số dòng 300 / 1 213 / 1 784 / 36 749 / 36 749 / 55 208 /
  16 733.
- **Triển khai:** image trùng ID với các lần trước (api `bc7e925c…`, worker `db9506e2…`, frontend `a779a30a…`).
  Revision vẫn `0015`, số dòng không đổi.
- **Kiểm trên chính địa chỉ demo:**
  - `consistency_check_v2.py`: 43 phép so, 0 sai lệch;
  - `check_integrity`: sạch;
  - `demo-smoke`: 2/2;
  - `api`, `worker`, `frontend` không có lỗi và không khởi động lại.
- **CI ở `57b3fb1`:** run `49538348462`, mọi job đạt.

### 4.6 Bản sửa phiếu thẩm định, môi trường tập dượt và đóng băng (15/12/2026, 20:28–20:45)

- **Bản sửa cuối.**
  - Lượt rà độc lập toàn hệ thống theo tám tiêu chí: sáu tiêu chí đạt, hai đạt một phần, vì một lỗi: thẻ "Phiếu
    thẩm định" của lượt quét đã lưu trữ ghi 0/0. Lỗi được sửa ở `61b2aba`, kèm kiểm thử hồi quy.
  - Tài liệu bị lệch được sửa ở `0e33319`.
  - PostgreSQL: 90 test liên quan đạt. Hook pre-push: backend 3 721 đạt, frontend 302 đạt.
- **Triển khai `0e33319` lên demo.**
  - Sao lưu ở `D:\st-audit\app-completion\deploy-2026-12-15f\`: dump SHA-256 `4764A21D…2DE5B5E`, khôi phục thử
    đúng số dòng.
  - Image mới: api `4b6e958b…`, worker `dd4e0800…`; frontend giữ nguyên `a779a30a…`.
  - Hai lượt quét lưu trữ nay đếm đúng: 3 đơn vị và 5 đơn vị.
  - Đối chiếu 43/0, toàn vẹn sạch, `demo-smoke` 2/2. Mã băm hai bộ đọc không đổi.
- **Môi trường tập dượt** (`st-app`, script ngoài kho `D:\st-audit\rehearsal\`):
  - chạy đúng ID image của demo, có PostgreSQL, Redis, SeaweedFS, worker và volume riêng;
  - dữ liệu nạp từ chính bản sao lưu `deploy-2026-12-15f`. Đó cũng là phép kiểm khôi phục của bản sao lưu demo:
    sau khi nạp, số đối tượng 98 821 và số dòng bằng demo, đối chiếu 43/0, toàn vẹn sạch, Tổng quan giống hệt;
  - đi lại toàn bộ kịch bản bằng trình duyệt tự động (`walk-demo-script.mjs`), gồm bước 0–7 và câu hỏi về việc
    lọc: 24/24 phép kiểm đạt, lượt quét mẫu 305 giây;
  - `reset` (76 giây) đưa môi trường về đúng trạng thái ban đầu: 0 kết luận, 0 dự án tải lên sót lại, 98 821 đối
    tượng, đối chiếu 43/0, toàn vẹn sạch;
  - demo chính thức không đổi trong suốt buổi tập: 300 dự án, 1 784 lượt quét, 0 kết luận, 98 821 đối tượng.
- **Đóng băng.**
  - Phiên bản ứng dụng của demo: `0e33319`.
  - Dữ liệu demo: bản sao lưu `deploy-2026-12-15f`.
  - Từ đây chỉ sửa tiếp khi có lỗi thật ảnh hưởng tới buổi bảo vệ.

### 4.7 Cách ly các môi trường Docker Compose (15/12/2026, 21:10–22:00, theo yêu cầu của chủ đề án)

- **Vấn đề.**
  - Mọi bản checkout khai báo `name: security-triage`, đúng tên project của bản trình diễn. Một lệnh
    `docker compose` gõ tay ở bất kỳ bản checkout nào cũng nhắm vào bản trình diễn.
  - Kiểm kê cho thấy điều đó đã xảy ra: hai container `postgres` và `redis` của bản trình diễn được tạo từ thư mục
    chính `D:\security-triage`.
  - Không có `container_name`, volume hay network đặt tên cố định nào, trên 93 tệp compose.
- **Chuyển đổi có kiểm soát:** đổi tên bản trình diễn thành `st-defence`, giữ nguyên trạng.
  - Kiểm mã băm bản sao lưu đóng băng `deploy-2026-12-15f`.
  - Dừng sáu container.
  - Tạo `st-defence` từ `D:\security-triage-release`, image ghim theo ID.
  - Chép ba volume: số tệp bằng nhau (postgres 1 747, redis 4, seaweed 91).
  - Khởi động, rồi gỡ tám container cũ theo tên. Volume cũ `security-triage_*` được giữ làm bản chép trước khi đổi
    tên.
  - Sau chuyển đổi:
    - số dòng, revision `0015` và 98 821 đối tượng như cũ;
    - toàn vẹn sạch, đối chiếu 43/0, `demo-smoke` 2/2;
    - cùng ID image và cùng mã băm hai bộ đọc.
- **Bốn môi trường, mỗi môi trường một tên và một script** (bảng ở `docs/van-hanh.md` mục 5):
  - bảo vệ: `st-defence`;
  - tập dượt: `st-rehearsal`, dựng lại từ bản sao lưu mới; `st-app` đã gỡ;
  - kiểm thử: `st-test`;
  - phát triển: `security-triage`.

  Mỗi thao tác xóa hay thay dữ liệu đòi gõ câu xác nhận. Script cũ `deploy-demo.ps1` bị chặn.
- **Sao lưu và khôi phục.**
  - Bản sao lưu mới `D:\st-audit\defence\backup-2026-12-15`: khôi phục thử đúng số dòng, có mã băm.
  - Môi trường tập dượt được dựng lại từ chính bản đó; đi lại kịch bản 24/24; `reset` về trạng thái ban đầu.
  - Image đóng băng có bản lưu `images-frozen-2026-12-15.tar` (SHA-256 `42ad5b9b…`).
  - Worktree release bị khóa.
- **Kiểm chứng độc lập** (tác tử riêng, chỉ đọc). Lệnh `config`, `ps -a`, `--dry-run up` và `--dry-run down -v` ở
  38 thư mục có `compose.yaml` (trừ thư mục release) không nhắc tới `st-defence`. Tác tử chỉ ra ba lỗ hổng; cả ba
  đã sửa và kiểm lại:
  - `COMPOSE_PROJECT_NAME` trong `.env` của thư mục release bắt cả lệnh dành cho tập dượt hay kiểm thử nếu thiếu
    `-p`. Nay `.env` chỉ đặt `COMPOSE_FILE`, còn tên nằm trong tệp ghim.
  - Biến cổng do `dev.ps1` để lại trong phiên PowerShell làm bản trình diễn khởi động sai cổng. Nay các script
    xóa biến nội suy, và `dev.ps1` trả lại biến khi kết thúc.
  - Một số lỗi vận hành của script đã sửa:
    - `backup` lỗi giữa chừng để bản trình diễn dừng;
    - đường dẫn tương đối bị hiểu thành volume;
    - không kiểm mã băm trước `restore`.
- **Còn lại, không do tên project:** một số script nghiên cứu mặc định gọi cổng 8000 của bản trình diễn. Đã ghi ở
  `docs/van-hanh.md` mục 5; việc có đổi cổng bản trình diễn hay không do chủ đề án quyết.
- **Biên bản ngoài kho:**
  - `D:\st-audit\defence\ROLLBACK.md`;
  - `migrate-2026-12-15.log`;
  - `isolation-proof.txt`;
  - `isolation-review\`.

**Sau khi đổi tên (22:10).** Chạy lại lượt duyệt chỉ đọc của tác tử rà soát trên bản trình diễn chính thức. Lượt
duyệt chặn mọi yêu cầu khác GET/HEAD; lượt trước là trước khi đổi tên.
- 35 trang, 80 liên kết; 0 yêu cầu ghi, 0 lỗi trang, 0 yêu cầu thất bại.
- Phản hồi lỗi duy nhất là 404 có chủ đích của `/policy`.
- So với lượt trước, chữ trên trang chỉ khác ở thời gian tương đối và tên máy của worker. Không con số nào đổi.

### 4.8 Đổi cổng bản trình diễn sang 5180/8080 (15/12/2026, 23:10–23:40, theo quyết định của chủ đề án)

- **Lý do.** Một số script nghiên cứu cũ trong `experiments/evaluation` và phần hướng dẫn của vài spec cũ mặc định
  gọi `localhost:8000` hay `:5173`. Đó từng là cổng của bản trình diễn. Theo yêu cầu, các script nghiên cứu đã khóa
  không bị sửa.
- **Chủ đề án cũng quyết định** giữ ba volume cũ `security-triage_*`.
- **Kiểm trước.** Cổng 5180 và 8080 trên máy đang trống. Giao diện gọi API qua địa chỉ tương đối `/api/v1`, cùng
  nguồn, qua nginx (`proxy_pass http://api:8000`). Danh sách CORS mặc định chỉ áp cho lời gọi khác nguồn, nên không
  cần đổi. CSP dùng `'self'`.
- **Đổi.** Tệp ghim `compose.defence.yaml` ghi `127.0.0.1:8080` và `127.0.0.1:5180`. Chỉ hai container `api` và
  `frontend` được tạo lại; project, image, volume, cấu hình phân tích và dữ liệu giữ nguyên.
- **Kiểm sau.**
  - Số dòng và Tổng quan giống hệt trước khi đổi.
  - Đối chiếu 43/0, toàn vẹn sạch, `demo-smoke` 2/2 trên 5180; Swagger và giao diện HTTP 200.
  - Lượt duyệt chỉ đọc 35 trang không có yêu cầu ghi hay lỗi trang. Chữ trên trang chỉ khác ở thời gian tương đối.
  - `127.0.0.1:8000` và `:5173` không còn gì trả lời, nên các script dùng địa chỉ mặc định không tới được bản trình
    diễn.
- **Chốt của spec E2E** (`frontend/tests/e2e/support/stack-guard.ts`) nay từ chối cả cổng 5180/8080 lẫn 5173/8000,
  có kiểm thử đơn vị.
- **Đã cập nhật** các script và bản ghi ngoài kho (`defence.ps1`, các bản chạy thử, `FROZEN.md`, `ROLLBACK.md`), kịch
  bản trình diễn và hướng dẫn vận hành.
- **Dừng các stack không cần cho buổi bảo vệ:** `rtime` và `st-rehearsal`. Chỉ dừng, dữ liệu giữ nguyên. Bản trình
  diễn được đóng băng lại.

### 4.9 Gỡ tài liệu viết đề án khỏi nhánh bàn giao (16/12/2026, theo yêu cầu của chủ đề án)

- **Đã gỡ** 28 tệp của `docs/thesis/`: bản nháp các chương, ghi chú rà soát và kế hoạch biên tập, công cụ dựng
  Word (`build.sh`, `make_reference.py`, `thesis.lua`). Nhánh không có tệp DOCX, PDF hay PPTX nào. Ổ đĩa của worktree
  cũng không có bản xuất Word nào.
- **Kiểm phụ thuộc trước khi gỡ:**
  - Không tệp nào trong `docs/thesis/` bị khóa.
  - Không mã, kiểm thử, workflow hay bản kê bằng chứng nào đọc chúng. `check_figures.py` chỉ nhắc tên trong
    docstring; nó đọc hiện vật.
- **Liên kết.** Các liên kết trong tài liệu đang dùng được trỏ sang báo cáo thực nghiệm hay mục kế hoạch đã dẫn bên
  cạnh: `README.md`, `docs/research.md` (thêm một ghi chú ở đầu), `docs/architecture.md`, `docs/demo/README.md`,
  `docs/plans/multi-cwe.md` và bốn README trong `experiments/evaluation`. Giữ nguyên, nên còn trỏ tới tệp đã gỡ:
  - các dòng có ngày của `docs/validation.md` (bản ghi lịch sử);
  - `profiles/command-injection-v0.3/PRIORITY_V0_3.md`, `profiles/command-injection-v0.4/PRIORITY_V0_4.md` và
    docstring của `check_figures.py` (bị khóa hoặc chỉ nhắc tên).
- **Giữ lại vì bị khóa** (hồ sơ nghiên cứu): `experiments/wave-c/results/review-001/THESIS_RESULTS_DRAFT.md` và
  `SECURITY_TRIAGE_AGENT_HANDOFF_2026-10-20.md`.
- **`.gitignore`** nay chặn `/docs/thesis/` và các tệp Word, PowerPoint, OpenDocument cùng tệp khóa `~$*`. Đã kiểm:
  `git ls-files -ci --exclude-standard` không in tệp nào, và tệp thử trong các mẫu đó bị bỏ qua.
- **Không viết lại lịch sử.** Lịch sử Git, tag `defence-2026-12-02` và các nhánh từ xa `feat/multi-cwe-p2a`,
  `integration/candidate-int2`, `feat/cwe22-triage`, `feat/multi-cwe-core` vẫn chứa bản nháp. Kho công khai, nên
  chúng vẫn đọc được cho tới khi chủ đề án chuyển kho sang riêng tư.
- **Kiểm tra:** bộ `experiments` cục bộ 203 kiểm thử đạt (1 bỏ qua). Hook đẩy chạy backend và frontend.

### 4.10 Đợt nghiệm thu cuối (16/12/2026)

- Biên bản: [../bien-ban-nghiem-thu-2026-12-16.md](../bien-ban-nghiem-thu-2026-12-16.md).
- Không sửa mã: không lỗi còn mở nào chạm `minimal-v0.3`, tính toàn vẹn dữ liệu, an toàn vận hành hay chức năng thiết
  yếu.
- CI `cf06e32`: run 49599114786 xanh.

### 4.11 Nghiệm thu giao diện mới và gộp vào `main` (16/12/2026, theo yêu cầu của chủ đề án)

- Chủ đề án nghiệm thu giao diện thiết kế lại trên `st-rehearsal` (kế hoạch và kết quả:
  [frontend-redesign.md](frontend-redesign.md)) và yêu cầu commit, push, gộp nhánh vào `main`.
- `main` (`b35413d`) là tổ tiên trực tiếp của `feat/app-completion`, nên gộp theo kiểu fast-forward: `main` trỏ vào
  đúng commit đã qua hook pre-push và CI của PR #5. Không có commit gộp mới, không viết lại lịch sử; các tag giữ nguyên.
- Giữ nhánh `feat/app-completion` và worktree `D:\security-triage-app`, vì `st-test` dựng từ đó.
- `st-defence` chưa cập nhật ở bước này; giao diện mới lên bản trình diễn ở mục 4.12.

### 4.12 Đưa giao diện mới lên bản trình diễn `st-defence` (16/12/2026, theo yêu cầu của chủ đề án)

- **Chỉ thay image giao diện.**
  - Image `frontend` đổi từ `a779a30a7bcc` sang `69d73f17ca84`. Đây chính là image đã nghiệm thu trên `st-rehearsal`,
    dựng từ `4d59997`; mã frontend của `b297046` trùng với commit đó.
  - api, worker, migrate, storage-init, CSDL và kho S3 không đổi.
  - Không sao lưu thêm: số dòng trùng bản sao lưu 15/12, không lượt quét nào đang chờ hay đang chạy, và việc tạo lại
    container giao diện không chạm volume nào.
- **Chạy thử trước** (`--dry-run`): chỉ container `frontend` được tạo lại.
- **Sau khi đổi** (chỉ đọc):
  - số dòng 300 / 1213 / 1784 / 36749 / 36749 / 55208 / 16733, 0 phiếu thẩm định, revision 0015;
  - đối chiếu CSDL–API 43/0, kiểm toàn vẹn "sạch", `demo-smoke` 2/2;
  - lượt duyệt chỉ đọc 35 trang và 80 liên kết: 0 yêu cầu ghi, 0 lỗi trang, trùng lượt sau khi đổi cổng (mục 4.8);
  - giao diện phục vụ đúng bundle của bản đã nghiệm thu.
- **`st-rehearsal`** ghim cùng image giao diện; tùy chọn `-Ui` của `rehearsal.ps1` đã bỏ. Giao diện cũ không còn
  chạy ở đâu.
- **Gỡ bản cũ, theo yêu cầu của chủ đề án:**
  - image giao diện cũ đã gỡ khỏi Docker;
  - tệp `images-frozen-2026-12-15.tar` vẫn giữ, vì nó còn là bản lưu duy nhất của image backend đang chạy. Các bản
    sao lưu dữ liệu cũng giữ tới sau buổi bảo vệ;
  - image giao diện mới được lưu ở `image-frontend-2026-12-16.tar`.
- **Quay lại giao diện cũ:** theo `ROLLBACK.md` của bản trình diễn: `docker load` tệp lưu cũ, ghim lại ID cũ, rồi
  `defence.ps1 -Action start`.
