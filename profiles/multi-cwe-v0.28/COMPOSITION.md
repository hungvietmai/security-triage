# Đặc tả profile multi-cwe-v0.28 (thử nghiệm)

- **Ngày:** 2026-11-26.
- **Trạng thái:** thử nghiệm, chưa đo trên dữ liệu mới, không phải chế độ quét của form và chưa được đăng ký vào ứng
  dụng. Thiết kế: `docs/plans/pipeline-js.md`.
- **Là gì:** chế độ quét thường `multi-cwe-v0.26` với nhóm `command-injection` (CWE-78) tách thành **hai luồng theo
  ngôn ngữ**, mỗi luồng một thành viên chạy công cụ:
  - **Python:** `command-injection-v0.9`, manifest đã đo, dùng nguyên, giới hạn ở Python (`"languages": ["python"]`).
    Lượt Python của hồ sơ này bằng lượt Python của `multi-cwe-v0.21`.
  - **JavaScript/TypeScript:** `command-injection-js-v0.1`: cấu hình JS/TS của `command-injection-v0.11` thêm truy vấn
    CodeQL lấy đầu vào công cụ MCP làm nguồn (`st/cwe-78-js/mcp-command-injection`) và bước chia danh sách
    `evidence-list-v1`: mục đang rà ở bậc P1, P2 thuộc **danh sách rà**, ở bậc U, P3, P4 thuộc **danh sách tham khảo**.
- **Cách ghép `family-composition-v0.3`:** một mục thành viên của manifest ghép được ghi rõ ngôn ngữ nó phục vụ; mỗi
  ngôn ngữ có đúng một thành viên chạy công cụ và tạo database CodeQL của ngôn ngữ đó. Đơn vị, bản ghi và phiên bản
  của phần ghép vẫn là của v0.1.
- **Giữ nguyên:** năm thành viên còn lại giống hệt `multi-cwe-v0.26` (cùng manifest, cùng hash). Không quy tắc gạn nào
  được thêm.
- **Danh sách tham khảo không phải bằng chứng.** Mục ở đó vẫn đang được rà, được lưu, có trong SARIF và được đếm; nó
  không phải mục đã gạn và không phải mục ngoài phạm vi. Trên dữ liệu phát triển, 6 trong 18 ca của H3-JS chỉ có ở danh
  sách tham khảo trước khi có truy vấn MCP.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.9` | xếp hạng và gạn (sổ lý do, G8, phạm vi rà) | Python |
| `command-injection` | CWE-78 | **`command-injection-js-v0.1`** | xếp hạng, gạn theo G4, phạm vi rà, danh sách rà theo bằng chứng | JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.5` | bằng chứng an toàn, sổ lý do v2 | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.4` | phát hiện, gạn theo G6, sổ lý do | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.4` | chỉ phát hiện và giữ, không Bandit | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** bằng của `multi-cwe-v0.26` (13 740 giây): truy vấn MCP chạy trong cùng bước phân tích CodeQL của
JS/TS, bước chia danh sách không gọi công cụ nào.
