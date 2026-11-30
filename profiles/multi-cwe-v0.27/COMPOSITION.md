# Đặc tả profile multi-cwe-v0.27

- **Ngày:** 2026-11-26.
- **Trạng thái:** chế độ rà sâu của form từ 26/11, theo quyết định của chủ đề án sau phép đo trên tập kiểm H3-JS
  (`docs/plans/pipeline-v2.md`, mục 22.7 và 22.8). Chế độ quét thường tương ứng là `multi-cwe-v0.26`.
- **Khác `multi-cwe-v0.22`:** chỉ thành viên chính, nhóm `command-injection` (CWE-78):
  `command-injection-v0.12` thay `command-injection-v0.10`.
  - Cấu hình Python là tệp của `v0.10`, không đổi một byte (sổ lý do, G8, G9 do Joern xác nhận, phạm vi rà).
  - Cấu hình JavaScript/TypeScript là tệp của `command-injection-v0.11`: bốn luật Semgrep của dự án cho lệnh shell
    ghép từ phần không phải hằng, bộ định vị `sink-locator-v2`, phạm vi rà cho thư mục `test`, `tests`, `testing`.
- **Giữ nguyên:** năm thành viên còn lại giống hệt `multi-cwe-v0.22` (cùng manifest, cùng hash); database CodeQL dùng
  chung và phạm vi tệp của Semgrep không đổi; cách ghép `family-composition-v0.2`.
- **Điều cần biết khi dùng:** với JavaScript/TypeScript, hồ sơ này thêm mục rà chứ không bớt cảnh báo sai; mục chỉ có
  cảnh báo của luật dự án xếp bậc P3, hoặc bậc U khi cảnh báo không nằm trong lời gọi nào được định vị. Mọi bản ghi
  thẩm định của CWE-78, kể cả của Python, ghi `rule-claims-v4`; ngoài hai giá trị nguồn gốc đó, quyết định cho Python
  giống hệt `multi-cwe-v0.22`.
- **Phạm vi rà không phải bằng chứng.** Lỗi thật trong thư mục kiểm thử sẽ không ở danh sách rà, nhưng vẫn ở trong
  lượt quét. Khi so với một công cụ chạy riêng phải bỏ cùng các tệp đó khỏi danh sách của công cụ.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | **`command-injection-v0.12`** | xếp hạng và gạn (G1–G4; Python: sổ lý do, G8, G9, phạm vi rà; JS/TS: bốn luật của dự án, bộ định vị v2, phạm vi rà) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.5` | phát hiện và giữ, có Bandit và bước gộp | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** 15 540 giây, bằng của `multi-cwe-v0.22`: bốn luật chạy trong cùng bước Semgrep, bộ định vị vẫn là
một bước, phạm vi rà không thêm bước nào.

**Căn cứ.** Cấu hình JavaScript/TypeScript của thành viên CWE-78 đã được đo một lần trên tập kiểm H3-JS dưới tên
`command-injection-v0.11` (21 ca ở 21 kho, nhãn do trợ lý AI gán, chủ đề án chưa duyệt): theo quy tắc chốt trước là đủ
điều kiện; tìm 18 ca so với 13 của cấu hình cũ và 8–11 của từng công cụ chạy riêng, không mất ca nào; 5 ca chỉ có nhờ
luật `promisify(exec)` của dự án, ba luật còn lại không báo gì; 24 mục rà thêm trên 26 snapshot. Yêu cầu giảm cảnh báo
sai không đạt: danh sách rà có 28 mục sai có nhãn so với 6–7 của một công cụ. Cấu hình Python là cấu hình đã đo dưới
tên `command-injection-v0.10`. Bản ghép này tự nó chưa được đo: nó đặt hai cấu hình đã đo cạnh nhau, mỗi ngôn ngữ một
cấu hình.
