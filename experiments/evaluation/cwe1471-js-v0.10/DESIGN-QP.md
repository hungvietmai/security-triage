# Định nghĩa cấu hình Q và P (PROTOCOL-CWE1471.md mục 4)

Viết ngày 2026-11-18, sau khi C, S, V chạy trên Hono (ca phát triển) và trước khi mở tập giữ lại. Băm trong
`LOCK-CWE1471.json` cùng gói truy vấn, mã đối chiếu, hồ sơ và script chấm.

## Vì sao cần thêm một bước

- C (CodeQL, `javascript-security-extended` và `javascript-security-and-quality`) và S (Semgrep, 205 tệp luật JS/TS)
  hoàn tất trên cả hai snapshot, không có cảnh báo nào nêu cơ chế; S có hai cảnh báo ReDoS ở hai dòng regex của
  `validator.ts` (cơ chế khác).
- V (`multi-cwe-v0.9`) không có nhóm nào cho CWE-1471: không bao phủ. Lượt quét ở trạng thái `partial` vì lượt
  Semgrep của nhóm SQL và bước bằng chứng Semgrep của CWE-78 chạy dở; mọi lượt CodeQL hoàn tất; 0 mục rà.
- Không công cụ nào xét hai bước của cùng gói đọc cùng một giá trị. Bước bổ sung: tìm các bước đó (Q), rồi đối chiếu
  cách chúng diễn giải giá trị (P).

## Q: truy vấn mới chạy riêng

- Truy vấn `st/cwe-1471-js/interpretation-pair` của gói `rules/codeql/parser-differential-js-v0.1`, chạy trên
  database CodeQL của snapshot (CodeQL 2.27.1, `codeql/javascript-all` 2.10.2).
- Mỗi kết quả là một *cổng*: một `if` quyết định trên giá trị `Content-Type` của request và chỉ áp phép kiểm cho
  loại media nó nhận ra (bỏ qua đọc và kiểm khi không nhận ra, hoặc từ chối request khi nhận ra), cùng mọi *bộ đọc*
  body của cùng gói nêu cùng loại media. Các dạng phép quyết định được nhận lấy từ Hono và ghi trong README của
  gói; dạng tra bảng theo loại media không được nhận (giới hạn đã ghi trước khi mở tập giữ lại).
- **Mục rà của Q:** mọi kết quả của truy vấn. Q không đánh giá gì: nó chỉ nói hai bước diễn giải cùng một đầu vào.
- **Trúng của Q (theo mục 3 của giao thức):** Q chỉ vào cổng nhưng không nêu giá trị nào cổng từ chối mà bộ đọc
  nhận, nên chỉ được tính **trúng vị trí**, không tính trúng cơ chế.

## P: pipeline có bước đối chiếu

- `multi-cwe-v0.10` qua API: `multi-cwe-v0.9` cộng thành viên `parser-differential-js-v0.1`, lượt
  `codeql-parser-differential` chạy Q trên database dùng chung, rồi quy tắc G7
  (`backend/app/triage/parser_differential.py`):
  - đánh giá điều kiện của cổng và của từng bộ đọc trên 22 giá trị thử cho mỗi loại media (mục 5 của giao thức);
  - **không nhất quán:** có giá trị cổng không nhận ra mà một bộ đọc nhận; giữ mục để rà với cổng, bộ đọc, giá
    trị và lớp;
  - **nhất quán:** mọi giá trị đánh giá được và không có giá trị như vậy; gạn (`F7_INTERPRETATIONS_AGREE`), cảnh
    báo gốc ở SARIF có `suppressions`;
  - **không xác định:** phép toán hay regex ngoài mô hình; giữ.
- **Mục rà của P:** các mục của nhóm `parser-differential` còn ở danh sách rà chính, cộng mục rà của các nhóm khác
  (bằng V).
- **Trúng của P:** mục ở cổng của advisory, có giá trị chứng minh thuộc lớp của advisory cho loại media của advisory
  (Hono: `multipart/form-data`).
- **Cảnh báo sai của P:**
  - trên snapshot sau vá, mục đó còn giá trị chứng minh thuộc lớp của advisory cho loại media của advisory;
  - hoặc một giá trị chứng minh thuộc lớp của advisory cho loại media mà advisory nói là không bị ảnh hưởng (Hono:
    nhánh `application/x-www-form-urlencoded`).
- **Chưa xác nhận:** mọi giá trị chứng minh khác (lớp khác, cổng khác mà advisory không nói tới).
- **Cổng được gạn** (nhất quán) không tạo mục rà; nếu advisory nói cổng đó bị ảnh hưởng thì đó là bỏ sót.

## Ghi công (giao thức mục 4)

- Q trúng vị trí ở trước vá nhưng cũng báo đúng cổng đó ở sau vá: Q không tách được trước và sau vá.
- P tách được nếu ở trước vá có giá trị chứng minh lớp của advisory và ở sau vá thì không. Khi đó phần tách được
  quy cho bước đối chiếu; việc tìm ra cổng quy cho truy vấn.
- **Đối chứng một phía** (chạy bằng `tools/score_cwe1471.py` trên cùng đầu ra của Q): phép đối chiếu luôn trả
  "nhất quán" (P gạn mọi mục: bỏ sót ở trước vá) và luôn trả "không nhất quán" (P giữ mọi mục: bằng Q).

## Hono (ca phát triển): Q và P trước khi khóa

- Q: 2 mục ở mỗi snapshot (cổng `validator.ts:107` với 3 bộ đọc, cổng CSRF `csrf/index.ts:140` với 3 bộ đọc).
- Phép đối chiếu trên đầu ra của Q (`packout/crosscheck-*.json`): cổng validator không nhất quán ở cả hai snapshot,
  lớp A1, A2 chỉ có ở trước vá; cổng CSRF nhất quán ở cả hai snapshot.
- P qua API (`v010/`, image `security-triage-worker:v010-dev`): trước vá, cổng validator được giữ với 8 giá trị chứng
  minh lớp A1/A2 cho `multipart/form-data` (trúng) và cổng CSRF được gạn; sau vá, cổng validator được giữ với 0 giá
  trị lớp A1/A2 (40 giá trị ở lớp khác: chưa xác nhận) và cổng CSRF được gạn. Bảng chấm: `score-hono.json`.

## Tập giữ lại

- Fastify GHSA-247c-9743-5963 (`heldout/SELECTION.md`). Lớp của advisory: khoảng trắng đầu giá trị, ngoài tập thử.
- Mỗi cấu hình chạy một lần trên mỗi snapshot sau khi khóa; không sửa Q, P hay tập thử sau khi mở.

## Image

- `security-triage-worker:v010-dev` (`b4ffe1d850bc`) được dựng trước hai sửa đổi chỉ ở chú thích: docstring của
  `tests/check.py` trong gói và chú thích trong `backend/Dockerfile.worker`. Lượt quét không đọc hai phần đó; hồ sơ
  (`983c3098…`, `79fadb0c…`) và mọi tệp mà hồ sơ ghim trùng với bản trong image.
- `LOCK-G6.json` của đợt G6 nay báo năm tệp backend đã đổi: G7 sửa mã dùng chung sau phép đo G6. Byte đã đo của
  G6 nằm ở commit `3d4a46f` và `89f905c`; hồi quy của v0.9 và G6 chạy trong bộ kiểm thử backend.
