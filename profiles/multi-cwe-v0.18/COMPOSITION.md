# Đặc tả profile multi-cwe-v0.18

- **Ngày:** 2026-11-23.
- **Trạng thái:** **thử nghiệm**, ứng viên thay `multi-cwe-v0.12` cho CWE-22. Thiết kế và đánh giá ở
  [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 42.
- **Khác `multi-cwe-v0.12`:** chỉ hai thành viên của nhóm `path-traversal` (CWE-22):
  - **Python:** `path-traversal-v0.5` thay `path-traversal-v0.2`. Cùng truy vấn và cùng pack, thêm sổ lý do v2. Một vị
    trí có luồng không gọi tên được thì giữ.
  - **JavaScript/TypeScript:** `path-traversal-js-v0.4` thay `path-traversal-js-v0.3`. Cùng truy vấn, cùng gói bằng
    chứng và cùng G6, thêm sổ lý do. Lời gọi còn cảnh báo chưa bị bác bỏ thì giữ.
- **Giữ nguyên:**
  - bốn thành viên còn lại giống hệt `multi-cwe-v0.12`: cùng manifest, cùng hash;
  - cách ghép `family-composition-v0.2`;
  - phạm vi tệp do thành viên chính `command-injection-v0.3` quyết định;
  - các lượt chạy và thời gian tối đa như `v0.12`.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.3` | xếp hạng và gạn (G1–G4) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | **`path-traversal-v0.5`** | bằng chứng an toàn, sổ lý do v2 | Python |
| `path-traversal` | CWE-22 | **`path-traversal-js-v0.4`** | phát hiện, gạn theo G6, sổ lý do | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.4` | chỉ phát hiện và giữ, không Bandit | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |
