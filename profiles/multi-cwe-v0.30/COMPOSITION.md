# Đặc tả profile multi-cwe-v0.30 (thử nghiệm)

- **Ngày:** 2026-11-27.
- **Trạng thái:** thử nghiệm, không phải chế độ quét của form và chưa đăng ký vào ứng dụng. Giai đoạn 2a của luồng
  Python cho CWE-22 ([docs/plans/pipeline-py.md](../../docs/plans/pipeline-py.md)). Chưa đo trên mã thật.
- **Khác `multi-cwe-v0.29`** ở một chỗ: thành viên Python của CWE-22 là `path-traversal-v0.7` thay cho
  `path-traversal-v0.6`. Thành viên mới giữ ba công cụ, phép gộp và phạm vi rà của `v0.6`, và mang lại bước gạn bằng
  truy vấn rào chắn của `path-traversal-v0.5` cho mục đã gộp.
- **So với `multi-cwe-v0.26`** (chế độ quét thường hiện hành), lượt Python khác ở hai nhóm: CWE-22 chạy thêm Semgrep
  và Bandit, gộp theo lời gọi, và gạn bằng đúng quy tắc của `v0.5` nhưng trên mục đã gộp (mục chứa cảnh báo của công
  cụ khác luôn được giữ); CWE-79 có thành viên Python `cross-site-scripting-py-v0.1`, không gạn.
- **Giữ nguyên:** mọi thành viên khác của `multi-cwe-v0.29`, cùng manifest, cùng hash. Lượt JavaScript/TypeScript
  giống hệt `multi-cwe-v0.26`. Cách ghép `family-composition-v0.2`.
- **Thời gian:** lượt CodeQL của CWE-22 Python có 1 200 s như ở `v0.5`; lượt Semgrep và Bandit của nó có giới hạn
  riêng (240 s, 120 s). Trường hợp xấu nhất của hồ sơ: 15 600 s, dưới giới hạn mềm 15 720 s.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.11` | ưu tiên (thành viên chính) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.7` | phát hiện, schema 2, có bước rào chắn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.4` | phát hiện, có G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.4` | phát hiện, schema 2 | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-py-v0.1` | phát hiện, schema 2 | Python |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | phát hiện | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | phát hiện | Python, JavaScript/TypeScript |
