# Phép cắt bỏ bước đối chiếu trong pipeline thật (DEVIATIONS.md D6)

Ghi trước khi chạy. Mục đích: cho thấy phần đóng góp của bước đối chiếu G7 bằng hai lượt chạy của **cùng mã pipeline**
(`app.workflows.scans.families.scan_language_families`, image đã khóa `security-triage-worker:v010-dev`) trên cùng snapshot
thật, khác nhau đúng một điểm: thành viên `parser-differential-js-v0.1` có hay không có khối `crosscheck` trong manifest.

- **Nhánh "có đối chiếu"** (`with-crosscheck/profile.json`): thành viên đứng đầu `command-injection-v0.3` và thành viên
  `profiles/parser-differential-js-v0.1/profile.json` như trong `multi-cwe-v0.10`.
- **Nhánh "không đối chiếu"** (`no-crosscheck/profile.json`): cùng thành viên đứng đầu; thành viên CWE-1471 là
  `parser-differential-js-v0.1-nocheck/profile.json`, bản sao byte của manifest trên trừ khối `crosscheck` (cùng truy vấn,
  cùng gói, cùng cấu hình JavaScript). Mỗi kết quả của truy vấn thành một mục rà, như mọi thành viên phát hiện.
- **Snapshot:** bốn snapshot Hono đã đo (`34f90432`, `d88fab37`, `61f7c59e`, `b0af6bb`), mỗi nhánh một lần. Hai ca giữ lại
  không có cặp nào nên không chạy.
- **Đo:** số mục rà của nhóm `parser-differential`, mục ở cổng `validator.ts`, giá trị chứng minh lớp của advisory (A1, A2
  cho `34f90432`/`d88fab37`; U1, U2, U4 cho `61f7c59e`/`b0af6bb`), trúng theo mục 3 của giao thức, và mục ở cổng CSRF.
- **Ghi công:** nếu chỉ nhánh "có đối chiếu" trúng, phần trúng do bước đối chiếu tạo ra trong pipeline thật; mọi khác biệt
  khác về mục rà giữa hai nhánh cũng do bước đó.
