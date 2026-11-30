# Đặc tả profile multi-cwe-v0.31

- **Ngày:** 2026-11-29.
- **Trạng thái:** **thử nghiệm**, không phải chế độ của form. API nhận hồ sơ này theo tên.
  - Thiết kế: `docs/plans/cwe89-huong-a.md`.
  - Kết quả đo mà hồ sơ tái tạo: `docs/plans/pipeline-v2.md`, mục 23.9.
- **Khác `multi-cwe-v0.27`** (chế độ rà sâu của form từ 26/11) **ở đúng một thành viên**, nhóm `sql-injection`
  (CWE-89): `sql-injection-v0.10` thay `sql-injection-v0.5`.
  - **Python:** cấu hình của `sql-injection-v0.7`. So với `v0.5` có thêm hai điều: phạm vi rà `review-scope-v1` cho mã
    kiểm thử, và cách chọn tệp của Semgrep `worker-controlled-v1` (Semgrep đọc cùng các tệp khi chạy riêng và trong bản ghép).
  - **Python, thêm quy tắc L1 và cách chia danh sách `bandit-base-list-v1`:**
    - mục có cảnh báo Bandit hoặc CodeQL vào danh sách rà;
    - mục chỉ Semgrep báo, và mục mà mọi giá trị ghép vào câu SQL đã được chứng minh không phải dữ liệu, vào danh sách
      tham khảo.
  - **JavaScript/TypeScript:** cấu hình của `sql-injection-v0.3`, như `v0.5`.
- **Giữ nguyên:**
  - năm thành viên còn lại giống hệt `multi-cwe-v0.27`, cùng manifest và cùng hash;
  - database CodeQL dùng chung;
  - phạm vi tệp của Semgrep;
  - cách ghép `family-composition-v0.2`.
- **Điều cần biết khi dùng:**
  - Danh sách tham khảo không phải bằng chứng rằng cảnh báo sai. Lỗi thật chỉ Semgrep báo nằm ở đó, vẫn trong lượt quét.
  - Khi so với một công cụ chạy riêng phải bỏ cùng các tệp ngoài phạm vi rà khỏi danh sách của công cụ.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.12` | xếp hạng và gạn, như `multi-cwe-v0.27` | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | **`sql-injection-v0.10`** | phát hiện và giữ, có Bandit, bước gộp, phạm vi rà; Python: quy tắc L1 và danh sách rà Bandit làm nền | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa của các tiến trình quét:** 16 020 giây. Đó là 15 540 giây của `multi-cwe-v0.27`, cộng:

- 180 giây cho bước `codeql-evidence-sql-injection`;
- 300 giây cho Pyright.

Bộ phân lớp và phần ghép chạy trong tiến trình worker. Giới hạn mềm của tác vụ worker là 16 200 giây.

**Căn cứ.** Cổng 5 đo cấu hình Python của thành viên này cùng quy tắc L1, chạy ngoài ứng dụng, một lần, trên 160 kho
chưa từng dùng. Theo bản chốt, kết quả là "đạt so với Bandit": 48 mục an toàn so với 54 của Bandit, kể cả khi bỏ từng kho.
So với Semgrep thì không đạt. Bản ghép này tự nó chưa được đo; nghiệm thu trên stack dùng dữ liệu phát triển.
