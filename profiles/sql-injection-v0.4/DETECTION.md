# Đặc tả profile sql-injection-v0.4

- **Ngày:** 2026-11-20.
- **Trạng thái:** thành viên CWE-89 của chế độ **quét thường** (`multi-cwe-v0.12`). Phát hiện và giữ, không xếp hạng hay
  gạn. Thiết kế và đánh giá: [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 32–33.
- **Kiểu profile:** `detection`, schema 2. Chỉ chạy như thành viên của một profile ghép.
- **Nhóm phân tích:** `sql-injection` (CWE-89), Python và JavaScript/TypeScript.
- **Quan hệ với `sql-injection-v0.3`:**
  - v0.3 vẫn là thành viên CWE-89 của chế độ **rà sâu** (`multi-cwe-v0.9`) và không thay đổi.
  - v0.4 ghim đúng các luật Semgrep, truy vấn CodeQL và ánh xạ CWE của v0.3.
  - Khác duy nhất: ở Python không chạy Bandit.
  - Cấu hình JavaScript/TypeScript là chính tệp `profiles/sql-injection-v0.3/javascript.json`, cùng hash.

## 1. Công cụ và luật

| Ngôn ngữ | Lượt | Công cụ |
|---|---|---|
| Python | `semgrep-sql-injection` | Semgrep CE 1.178.0, 25 tệp luật thượng nguồn nguyên văn (như v0.3) |
| Python | `codeql-sql-injection` | CodeQL 2.27.1, `Security/CWE-089/SqlInjection.ql` (như v0.3) |
| JS/TS | `semgrep-sql-injection` | Semgrep CE 1.178.0, 12 tệp luật thượng nguồn nguyên văn (như v0.3) |
| JS/TS | `codeql-sql-injection` | CodeQL 2.27.1, `Security/CWE-089/SqlInjection.ql` (như v0.3) |

Không có lượt `bandit-sql-injection`. Các luật B608, B610, B611 không có trong ánh xạ CWE của v0.4.

## 2. Phạm vi tệp

- Profile này không tự chọn phạm vi tệp. Trong profile ghép, thành viên chính (`command-injection-v0.3`) cho worker
  ghi một `.semgrepignore` riêng (`worker-controlled-v1`: chỉ bỏ `node_modules/`) trước khi công cụ nào chạy.
- CodeQL và Semgrep vì vậy đọc cùng một tập tệp, kể cả thư mục kiểm thử.
- Đã kiểm trên ba lượt quét `multi-cwe-v0.9` đã lưu: mọi tệp mà Semgrep hay Bandit báo đều được CodeQL trích xuất
  (`artifacts/cwe89-repo-eval/`, mục 32 của kế hoạch).

## 3. Đơn vị và gộp

- `units: "sql-call-site-v2"`, như v0.3.
  - Cảnh báo có vùng báo nằm trọn trong cùng một lời gọi thực thi SQL đã định vị được gộp thành một đơn vị.
  - Bước nối B608 của v2 không có gì để nối, vì không có Bandit.
  - Kết quả bằng đúng phép gộp `v2` của v0.3 trên cùng cảnh báo khi bỏ Bandit.
- Mọi đơn vị ở danh sách rà chính, mức U. Không có điều kiện gạn.

## 4. Chọn chế độ

| Chế độ | Profile ghép | Thành viên CWE-89 | CWE-89 Python chạy |
|---|---|---|---|
| Quét thường | `multi-cwe-v0.12` | `sql-injection-v0.4` | CodeQL + Semgrep, gộp `sql-call-site-v2` |
| Rà sâu | `multi-cwe-v0.9` | `sql-injection-v0.3` | CodeQL + Semgrep + Bandit, gộp `sql-call-site-v2` (nối B608 với lời gọi) |

Lý do: trên 15 kho độc lập (mục 32), Bandit thêm ca ở 4 kho nhưng thêm mục rà ở 10 kho. Quy tắc chốt trước không cho
quyết định "bật thường xuyên" ổn định, nên Bandit được để ở chế độ rà sâu.
