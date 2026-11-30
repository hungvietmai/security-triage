# Đặc tả profile multi-cwe-v0.29 (thử nghiệm)

- **Ngày:** 2026-11-27.
- **Trạng thái:** thử nghiệm, không phải chế độ quét của form và chưa đăng ký vào ứng dụng. Giai đoạn 1 của luồng
  Python cho CWE-22 và CWE-79 ([docs/plans/pipeline-py.md](../../docs/plans/pipeline-py.md)). Chưa đo trên mã thật.
- **Khác `multi-cwe-v0.26`** (chế độ quét thường hiện hành) ở hai chỗ, đều thuộc lượt Python:
  - **CWE-22 Python:** `path-traversal-v0.6` thay `path-traversal-v0.5`. Thành viên mới chạy CodeQL, Semgrep và Bandit,
    gộp theo lời gọi truy cập tệp và áp phạm vi rà, nhưng **không gạn**: bước gạn bằng truy vấn rào chắn của `v0.5`
    không có ở đây. Vì vậy hồ sơ này không thay được `multi-cwe-v0.26` cho CWE-22.
  - **CWE-79 Python:** thêm thành viên `cross-site-scripting-py-v0.1` (CodeQL, Semgrep, Bandit; gộp theo lời gọi xuất
    HTML; phạm vi rà; không gạn). Lượt Python của hồ sơ này có năm nhóm thay vì bốn.
- **Giữ nguyên:** thành viên chính `command-injection-v0.11`, `sql-injection-v0.4`, `ssrf-v0.1`, và hai thành viên
  JavaScript/TypeScript `path-traversal-js-v0.4`, `cross-site-scripting-v0.1`: cùng manifest, cùng hash. Lượt
  JavaScript/TypeScript giống hệt `multi-cwe-v0.26`. Cách ghép `family-composition-v0.2`.
- **Điều cần biết khi dùng:** hồ sơ này thêm mục rà cho Python, chưa bớt cảnh báo nào. Mục của hai thành viên mới ở
  bậc U. Phạm vi rà không phải bằng chứng: mục trong mã kiểm thử ra khỏi danh sách rà nhưng vẫn ở trong lượt quét.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.11` | ưu tiên (thành viên chính) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.6` | phát hiện, schema 2 | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.4` | phát hiện, có G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.4` | phát hiện, schema 2 | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-py-v0.1` | phát hiện, schema 2 | Python |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | phát hiện | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | phát hiện | Python, JavaScript/TypeScript |
