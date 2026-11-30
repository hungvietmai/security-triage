# CWE-89 Python, Hướng A trong ứng dụng: thiết kế

**Trạng thái (2026-11-29):** chủ đề án duyệt xây ("duyệt", sau khi được hỏi có xây Hướng A vào ứng dụng không), rồi duyệt
tài liệu này ("duyệt, bắt đầu xây dựng đi"). **Đã xây và nghiệm thu (29/11, mục 9);** chưa commit, chưa có trong form. Kết quả đo mà bản xây này phải tái tạo: [pipeline-v2.md](pipeline-v2.md) mục 23.9, `artifacts/cwe89-r1/g5/`.

## 1. Vì sao

- Cổng 5 đo Hướng A trên 160 kho mới. Theo bản chốt, kết quả là **đạt so với Bandit**.
- Phép đo chạy bước bằng chứng ngoài ứng dụng, bằng script nghiên cứu.
- Chủ đề án muốn CWE-89 Python chạy được trong ứng dụng, như CWE-78 Python.

## 2. Mục tiêu, không phải mục tiêu, điều phải tránh

**Mục tiêu.**

- Có một thành viên mới, `sql-injection-v0.10`, và một hồ sơ ghép thử nghiệm, `multi-cwe-v0.31`.
- Một lượt quét Python trong ứng dụng cho đúng hai danh sách của cổng 5:
  - **danh sách rà R:** mục có cảnh báo Bandit hoặc CodeQL, trừ tập D;
  - **danh sách tham khảo:** mục chỉ Semgrep báo, và mục thuộc D.
- Mỗi mục trên danh sách tham khảo có lý do, hiển thị được trong giao diện.
- Số "đang rà" của CWE-89 Python trong giao diện bằng |R|.

**Không phải mục tiêu.**

- Không đổi chế độ quét nào của form, không đổi mặc định của API.
- Không đổi `sql-injection-v0.9` và G10, không đổi các nhóm khác.
- Không đo lại gì. Không quét lại kho của cổng 4, cổng 5 hay tập giữ lại của G10.

**Điều phải tránh.**

- Đổi hành vi của quy tắc D so với bản đã đo.
- Gạn mục: Hướng A không đưa mục nào sang trạng thái "đã gạn".
- Sửa tệp đã ghim hay đã khóa.

## 3. Điều đã kiểm trong mã và trên dữ liệu (29/11)

Khảo sát của Codex ở `artifacts/cwe89-r1/huong-a/SURVEY.md`. Lời tôi nói với chủ đề án trước đó, rằng hạ tầng "gần như
đủ", là sai ở ba điểm:

- **Khối `evidence` luôn chạy G10.** Khối `evidence` của hồ sơ schema 2 hiện luôn dẫn tới G10; không có chỗ rẽ theo mã
  quy tắc (`detection.py` 875–897). Thành viên rào chắn của CWE-22 (`path-traversal-v0.7`) dùng một khóa manifest riêng
  (`barrier_evidence`) và một nhánh riêng (`detection.py` 898). Bản này đi theo cách đó.
- **Thành viên kiểu phát hiện không đi qua bước chia danh sách.** Bước `apply_member_review_list` chỉ chạy cho thành viên
  xếp hạng (`scope_step.py`), và `evidence-list-v1` chỉ nhận JavaScript.
- **API và giao diện chưa có danh sách tham khảo.** Trường `review_list` được lưu trong bản ghi thẩm định nhưng không
  được đưa ra API. Giao diện chỉ biết ba trạng thái: rà, đã gạn, ngoài phạm vi rà.

Vì vậy bản xây gồm cả phần rẽ nhánh, phần API và phần giao diện, không chỉ hồ sơ và gói truy vấn.

Kiểm trên dữ liệu đã lưu:

- **Ký tự xuống dòng.** Các tệp `.ql`, `.qll` và `qlpack.yml` của `sql-text-evidence-py-v0.2` đang ở dạng CRLF trong cây
  làm việc, còn đường dẫn này khai `eol=lf`. Khi commit, byte sẽ đổi, và các bảng hash của phép đo
  (`FREEZE-G4b.sha256`, `g4/measure/AS-RUN.sha256`, `FREEZE-G5.sha256`) không còn khớp.
  - Bản xây thêm `rules/codeql/sql-text-evidence-py-v0.2/** -text` vào `.gitattributes`, như các gói đã đo khác. Byte giữ
    đúng như lúc đo.
  - Hồ sơ ghim chính các byte đó. Image chép đúng các byte đó.
  - README của gói là tài liệu sống, không ghim.
- **Thời gian truy vấn bằng chứng.** Bốn truy vấn chạy trên một database mất trung vị 12–13 giây, lâu nhất 41 giây
  (280 kho, `--threads=2`). Giới hạn chọn 180 giây (hơn bốn lần mức lâu nhất).
- **Điều kiện an toàn khi hỏng.** Ứng dụng chỉ chạy truy vấn bằng chứng khi lượt CodeQL Python đã hoàn tất. Ở cả 14 kho
  có mục thuộc D của cổng 4 và cổng 5, lượt Python của thành viên CWE-89 đều hoàn tất. Vì vậy điều kiện này không bỏ mục
  nào trong 57 mục D đã đo.
- **Hook.** Ba script nghiên cứu (bộ phân lớp v2.3, bộ chuyển đổi Pyright, phần ghép) không qua được hook nếu chép
  nguyên byte: ruff báo 93 lỗi, mypy strict 449 lỗi.
  - Bản chép vào `backend/` được sửa cơ học cho qua hook.
  - Lời cam kết đổi từ "chép nguyên byte" thành **"cùng hành vi, chứng minh bằng phát lại"** (mục 6).

## 4. Các cách đã cân nhắc

| Cách | Đánh đổi | Chọn? |
|---|---|---|
| **A. Thêm trường danh sách** (`review_list`) trên bản ghi thẩm định và một cột có thể rỗng, trạng thái vẫn là "rà"; mọi nơi đếm và lọc đọc trường đó | Chỉ một migration thêm cột, không đổi ràng buộc của trạng thái. Phải sửa từng nơi đếm: số theo nhóm, bộ lọc bảng mục, báo cáo, so sánh, xuất | **Chọn** (quyết định của tôi) |
| B. Thêm trạng thái thứ tư `reference` | Bảng mục và bộ đếm có sẵn chỗ cho trạng thái. Nhưng cột có ràng buộc CHECK nên cần migration, và đổi nghĩa của "trạng thái" (vốn là quyết định gạn hay phạm vi) | Không |
| C. Chạy quy tắc D ngoài ứng dụng rồi nhập kết quả | Ít mã nhất, nhưng không phải tính năng của ứng dụng | Không |

Cách A cũng là cách `evidence-list-v1` của CWE-78 JS/TS đã chọn. Phần API và giao diện dùng chung, nên sẽ hiển thị được
cả danh sách đó.

## 5. Thiết kế

### 5.1. Quy tắc D (giữ đúng như đã đo)

Nguồn của ba script đã đo, người xây được đọc:

- `artifacts/cwe89-r1/classify_origins_v2_3.py` (bộ phân lớp v2.3; đầu ra là "origins");
- `artifacts/cwe89-r1/g4/pyright_types.py` (bộ chuyển đổi Pyright);
- `artifacts/cwe89-r1/g4/combine.py` (phần ghép).

Cách dựng đầu vào từ mục của một lượt quét: `artifacts/cwe89-r1/g5/measure/build_population_g5.py`. Cách chạy cả chuỗi:
`artifacts/cwe89-r1/g5/measure/evidence_g5.py`. Các tệp này đã ghim; không sửa chúng.

Một mục thuộc D khi **mọi** cảnh báo của nó thỏa `C và delivered và (A hoặc P)`:

- **C:** gói `sql-text-evidence-py-v0.2` chứng minh. Bandit dùng truy vấn văn bản, Semgrep dùng truy vấn lời gọi; cảnh
  báo CodeQL không bao giờ thỏa C.
- **delivered và A:** bộ phân lớp v2.3 nói câu SQL được đưa tới lời gọi, và mọi giá trị ghép vào thuộc lớp `literal`,
  `numeric`, `placeholder`, `const_name` hoặc `loop_literal`.
- **P:** Pyright 1.1.414 xác nhận mọi giá trị là `Literal`, `LiteralString`, `int`, `float` hoặc `bool`.

### 5.2. Các bước trong lượt Python của thành viên

1. Phát hiện, gộp theo lời gọi và giữ mục: giống hệt `sql-injection-v0.7`, dùng chính tệp `python.json` của nó.
2. **Truy vấn bằng chứng** `codeql-evidence-sql-injection`: bốn truy vấn của gói v0.2, trên database của lượt quét, giới
   hạn 180 giây. Chỉ chạy khi lượt CodeQL Python hoàn tất. Kết quả không bao giờ thành mục.
3. **Bước giá trị** (mới): chiếu các mục sang đầu vào của bộ phân lớp, chạy bộ phân lớp, chạy Pyright trên một bản sao
   chỉ gồm tệp Python (giới hạn 300 giây), rồi ghép thành D.
4. **Phạm vi rà** `review-scope-v1`: như hiện nay. Mục ở mã kiểm thử là "ngoài phạm vi rà" và không có mục danh sách.
5. **Chia danh sách** `bandit-base-list-v1`. Chỉ xét mục Python còn ở trạng thái "rà":
   - mục có cảnh báo Bandit hoặc CodeQL và không thuộc D đi vào danh sách rà;
   - mục thuộc D đi vào danh sách tham khảo, lý do `values_not_data_proven`. Xét D trước: mục chỉ Semgrep báo mà thuộc D
     mang lý do này (như ở cổng 5, nơi 10 trong 16 mục D chỉ có Semgrep);
   - mục còn lại (chỉ Semgrep báo) đi vào danh sách tham khảo, lý do `semgrep_only`.
   - Mọi mục đều có ít nhất một cảnh báo của Bandit, Semgrep hoặc CodeQL, nên không có trường hợp thứ tư.
6. **An toàn khi hỏng.** Nếu lượt Python chưa hoàn tất, hoặc bước 2 hay bước 3 hỏng hoặc quá giờ, thì D rỗng và lý do
   được ghi. Bước 5 vẫn chạy.
7. **Mục JavaScript/TypeScript** của thành viên không có mục danh sách nào.

### 5.3. Lưu trữ

- Không đổi trạng thái.
- Bản ghi thẩm định có thêm `review_list` (phiên bản, danh sách, lý do).
- Bảng `unit_assessments` có thêm một cột có thể rỗng, `review_list` (`review` hoặc `reference`), qua một migration
  chỉ thêm cột. Lý do: bộ đếm và bộ lọc chạy bằng SQL, và bộ kiểm chạy trên SQLite, nên đọc trường JSON trong câu truy vấn
  không dùng được như nhau ở hai cơ sở dữ liệu. Đây là quyết định của tôi khi lập kế hoạch; nó thay câu "không có
  migration" của bản trước.
- Mục thuộc D còn có bản ghi chứng minh: C, A, P theo từng cảnh báo, phiên bản của từng nguồn, hash của truy vấn và
  phiên bản Pyright.
- Mã quy tắc là `L1_SQL_VALUES_NOT_DATA`. Chữ L nghĩa là quy tắc chọn danh sách, không phải quy tắc gạn.

### 5.4. Hồ sơ

- **`profiles/sql-injection-v0.10/`:**
  - `profile.json` dùng cấu hình Python của `v0.7` và cấu hình JavaScript của `v0.3`;
  - một khóa manifest riêng (`value_evidence`) cho gói v0.2, bước giá trị và phiên bản danh sách;
  - `LIST.md` đặc tả quy tắc.
- **`profiles/multi-cwe-v0.31/`:**
  - giống `multi-cwe-v0.27` (chế độ rà sâu hiện tại), chỉ thay thành viên CWE-89 bằng `v0.10`;
  - `COMPOSITION.md`. Thời gian tối đa của các tiến trình quét: 15 540 giây của `v0.27`, cộng 180 giây cho truy vấn
    bằng chứng và 300 giây cho Pyright, tức 16 020 giây. Bộ phân lớp và phần ghép chạy trong tiến trình worker, không tính
    vào con số này.
  - **Giới hạn của tác vụ worker** (`task.py`): `SOFT_TIME_LIMIT` từ 15 720 lên 16 200 giây, nên `TIME_LIMIT` là
    17 700 giây, vẫn dưới thời gian chờ của hàng đợi (18 000 giây).
  - Bản trước của tài liệu này ghi 300, 600 và 16 740 giây. Con số đó vượt thời gian chờ của hàng đợi, nên đã được hạ lúc
    lập kế hoạch. Mức lâu nhất đo được là 41 giây cho truy vấn bằng chứng, và vài giây mỗi kho cho Pyright.
- Đăng ký ở các chỗ `multi-cwe-v0.25` đã đăng ký, trừ form. API nhận hồ sơ theo tên.

### 5.5. Image worker

- Pyright 1.1.414 được cài như ESLint:
  - phiên bản ở `tools/pyright/pins.env` (không phải `tools/pins.env`: tệp đó đã bị băm trong ba bản đăng ký trước);
  - `tools/pyright/` gồm `package.json` và lockfile, cài bằng `npm ci --ignore-scripts` trên Node đã ghim;
  - có lệnh bọc và bước kiểm phiên bản.
- Chép thêm `rules/codeql/sql-text-evidence-py-v0.2`.
- Image mới mang tag mới. Các tag `cwe89-g4-lock` giữ nguyên.

### 5.6. API và giao diện

- **API:**
  - mục có thêm `review_list` (danh sách, lý do);
  - số theo nhóm có thêm `reference`. Với nhóm có phiên bản danh sách, `review` là số mục trên danh sách rà;
  - báo cáo, so sánh và xuất đọc cùng trường đó.
- **Giao diện:**
  - bảng mục có bộ lọc "Danh sách rà / Tham khảo";
  - bảng chi tiết hiện lý do bằng tiếng Việt;
  - số của nhóm hiện mục tham khảo riêng.
- Quy ước đếm áp dụng cho mọi phiên bản danh sách. Hồ sơ duy nhất khác có danh sách (`multi-cwe-v0.28`, với
  `evidence-list-v1`) chưa đăng ký trong ứng dụng, nên không con số nào của hồ sơ đã đăng ký thay đổi.
- Khi so hai lượt quét, mỗi lượt dùng danh sách của chính nó.
- Hợp đồng `openapi.json` và `api-schema.d.ts` được sinh lại trong cùng thay đổi.

## 6. Nghiệm thu

1. **Đi hay dừng: phát lại trong image mới.**
   - Phát lại mọi đầu vào đã lưu của cổng 4 và cổng 5, bằng Python 3.12, không mạng.
   - So từng giá trị (lớp, kiểu Pyright, xác nhận), từng cảnh báo (C, A, P) và từng mục (D) với đầu ra đã lưu.
   - Bước Pyright của phép đo chạy trên máy Windows, nên kết quả trong image có thể khác.
   - Lệch một quyết định A hoặc P là dừng và báo chủ đề án trước khi lắp tiếp.
2. **Kiểm thử:**
   - backend:
     - phép chiếu mục: quy tắc đoạn trích đầu tiên giới hạn 400 ký tự, vùng, mục không định vị được;
     - bước giá trị, với Pyright giả ở ranh giới tiến trình;
     - chia danh sách, kiểm hồ sơ, rẽ nhánh (`v0.9` vẫn chạy G10, `v0.10` không bao giờ chạy G10), phép chiếu API;
   - frontend: bộ lọc và lý do;
   - gói truy vấn qua `tests/check.py` trong image.
3. **Stack, dữ liệu phát triển** (DIRAC và erpnext, như nghiệm thu G10):
   - Kết quả dự kiến (các mục thuộc D, |R|) được tính trước, rồi băm:
     - đầu vào là các lượt quét nghiệm thu G10 đã lưu trong ứng dụng (DIRAC bằng `multi-cwe-v0.24`, erpnext bằng
       `multi-cwe-v0.25`), lấy qua API như `run_scans.py` của cổng 5;
     - chuỗi nghiên cứu chạy trên đó, gồm cả phép chiếu của `build_population_g5.py`. Như vậy phép chiếu mới của ứng dụng
       được so với một cài đặt độc lập.
   - Trước đó phải xác nhận các lượt quét này dùng đúng cấu hình thành viên của `v0.7`.
   - Sau lượt quét mới, tập mã mục CWE-89 Python phải trùng tập mã của lượt đã lưu (cùng phần phát hiện).
   - Sau đó mỗi kho quét một lượt bằng `multi-cwe-v0.31` và so với dự kiến.
   - Không dùng kho của cổng 4, cổng 5 hay tập giữ lại của G10.

## 7. Phần để người xây quyết

- Tên hàm, tên mô-đun, cách chia tệp trong `backend/app/triage/`.
- Cách sửa cơ học cho qua hook, miễn là phép phát lại vẫn khớp.
- Chi tiết hiển thị, miễn là theo mẫu sẵn có của bảng mục và bảng chi tiết. Bộ lọc của giao diện được kiểm bằng dữ
  liệu giả, vì form không có `multi-cwe-v0.31`.

## 8. Sau khi xây

- Chủ đề án quyết định có thêm `multi-cwe-v0.31` vào form, hoặc thay chế độ rà sâu, hay không.
- Mọi kết quả nêu kèm giới hạn của cổng 5 (`pipeline-v2.md` mục 23.9).

## 9. Đã xây và nghiệm thu (29/11)

Kế hoạch: `artifacts/cwe89-r1/huong-a/PLAN.md` (bảy phần việc). Codex và trợ lý Claude viết mã; mỗi phần việc qua một
lượt rà độc lập. Sổ theo dõi: `.superpowers/sdd/PLAN/progress.md`.

- **Image worker:** Pyright 1.1.414 (`tools/pyright/`, mốc phiên bản ở `tools/pyright/pins.env` vì `tools/pins.env` đã
  bị băm trong ba bản đăng ký trước) và gói `sql-text-evidence-py-v0.2`, giữ đúng byte đã đo (`.gitattributes`).
- **Ba mô-đun chuyển từ script đã đo:** `backend/app/triage/sql_value_origins.py`, `sql_value_types.py`,
  `sql_value_combine.py`. Có 489 ca chuẩn sinh từ script v2.3 đã ghim.
- **Phát lại** mọi đầu vào đã lưu của cổng 4 và 5 trong image mới (`artifacts/cwe89-r1/huong-a/REPLAY.md`):
  - cổng 4 cho 41/41 mục, cổng 5 cho 16/16;
  - không lệch lớp, delivered, C, A hay P nào;
  - ba giá trị có chữ kiểu Pyright khác (không xác nhận ở cả hai bên).
- **Thành viên và hồ sơ:** `sql-injection-v0.10` (`sql_value_lists.py`, nhánh riêng trong `detection.py`) và
  `multi-cwe-v0.31`.
  - Lượt Python hỏng hẳn đi đúng đường của `v0.7`.
  - Ngân sách Pyright 300 giây chỉ tính thời gian gọi tiến trình.
  - Phép chiếu đặt `callee` rỗng như lúc đo.
- **Giới hạn thời gian:** truy vấn bằng chứng 180 giây, Pyright 300 giây; `SOFT_TIME_LIMIT` 16 200 giây.
  - Con số 16 740 giây của bản trước vượt thời gian chờ của hàng đợi, nên đã được hạ.
- **Lưu và hiển thị:** cột `review_list` (migration 0010) cùng số đếm, bộ lọc, lý do, báo cáo, so sánh và SARIF. Form
  chỉ đổi kiểu, không thêm lựa chọn.
- **Kiểm thử** (sau đợt sửa của lượt rà tổng thể): backend 2 313 đạt, độ phủ 93,41 %; frontend 108 đạt; ruff, mypy, oxlint, prettier và tsc
  qua. Chưa chạy Playwright.
- **Nghiệm thu trên stack** (`artifacts/cwe89-r1/huong-a/acceptance/`):
  - kết quả dự kiến tính trước bằng chuỗi nghiên cứu độc lập trên hai lượt quét đã lưu, rồi băm (`EXPECTED.sha256`);
  - stack dựng lại; migration 0010 chạy trên PostgreSQL;
  - quét lại bản chụp đã lưu của DIRAC và erpnext bằng `multi-cwe-v0.31`;
  - **32/32 phép kiểm** (`ACCEPT.json`):

| Kho | Tập D | Danh sách rà | Chỉ Semgrep báo | Ngoài phạm vi | Bị gạn |
|---|---:|---:|---:|---:|---:|
| DIRAC | 34 = 34 | 366 = 366 | 6 = 6 | 30 | 0 |
| erpnext | 72 = 72 | 204 = 204 | 0 = 0 | 13 | 0 |

- **Lượt rà tổng thể** bắt thêm hai lỗi, đã sửa trước khi giao:
  - manifest CRLF của hai hồ sơ mới sẽ lệch hash khi commit (nay `-text`);
  - bước giá trị từng nuốt tín hiệu hết giờ mềm của Celery.
  Sau đợt sửa, stack được dựng lại và nghiệm thu chạy lần hai: **34/34** (`acceptance/run2/`), gồm thêm kiểm bước
  `sql-values` hiện ở cấp nhóm.
- Hai kho là dữ liệu phát triển. Nghiệm thu kiểm việc lắp ráp, không phải bằng chứng độc lập về độ đúng; kết quả đo
  vẫn là của cổng 5 (`pipeline-v2.md` mục 23.9).
- **Chưa làm:**
  - commit;
  - đưa vào form hay thay chế độ rà sâu (quyết định của chủ đề án);
  - Playwright trên stack đầy đủ;
  - ghi vào Chương 3.

