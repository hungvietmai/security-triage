# Đặc tả profile multi-cwe-v0.11

- **Ngày:** 2026-11-19.
- **Trạng thái:** **profile ghép thử nghiệm** của đợt SSRF trên dự án MCP (`artifacts/cwe918-mcp-eval/`, giao thức
  `PROTOCOL-MCP-SSRF.md`). Không phải mặc định của form hay của API.
- **Khác `multi-cwe-v0.9`:** chỉ thành viên của nhóm `ssrf`. `ssrf-v0.2` thay `ssrf-v0.1`: thêm truy vấn
  `st/cwe-918-{py,js}/mcp-request-forgery` (đầu vào lời gọi công cụ MCP đi tới URL của yêu cầu), cạnh các truy vấn
  chuẩn chép nguyên byte. Năm thành viên còn lại giống hệt `multi-cwe-v0.9`: cùng manifest, cùng hash. Cách ghép
  là `family-composition-v0.2`.
- **Không gồm** nhóm CWE-1471 của `multi-cwe-v0.10`, để chỉ thay đổi một thành phần so với v0.9.
- **Mốc đối chứng:** `multi-cwe-v0.9`.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.3` | xếp hạng và gạn (G1–G4) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.3` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | **`ssrf-v0.2`** | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

Lượt `codeql-ssrf` vẫn có giới hạn 600 giây, nên thời gian tối đa của profile bằng của `multi-cwe-v0.9`.
