# Đặc tả profile multi-cwe-v0.10

- **Ngày:** 2026-11-18.
- **Trạng thái:** **profile ghép thử nghiệm** của đợt thí điểm CWE-1471
  ([docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 30). Không phải mặc định của form.
- **Khác `multi-cwe-v0.9`:** thêm một nhóm, `parser-differential` (CWE-1471, JavaScript/TypeScript), với thành viên
  `parser-differential-js-v0.1`. Sáu thành viên còn lại giống hệt `multi-cwe-v0.9`: cùng manifest, cùng hash.
  Cách ghép là `family-composition-v0.2`.
- **Mốc đối chứng:** `multi-cwe-v0.9`.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.3` | xếp hạng và gạn (G1–G4) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.3` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |
| `parser-differential` | CWE-1471 | `parser-differential-js-v0.1` | phát hiện, đối chiếu và gạn theo G7 | JavaScript/TypeScript |

Lượt JavaScript có thêm lượt `codeql-parser-differential` (180 giây) trên database dùng chung. Thời gian tối đa
của profile là 14 520 giây; giới hạn mềm của tác vụ quét nâng lên 14 700 giây.
