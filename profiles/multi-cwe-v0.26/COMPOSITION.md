# Đặc tả profile multi-cwe-v0.26 (thử nghiệm)

- **Ngày:** 2026-11-26.
- **Trạng thái:** thử nghiệm, không phải chế độ quét của form. Là chế độ quét thường `multi-cwe-v0.21` với thành viên
  CWE-78 mới cho JavaScript/TypeScript. Hai chế độ của form (`multi-cwe-v0.21`, `multi-cwe-v0.22`) không đổi cho tới
  khi thành viên mới được đo trên dữ liệu chưa thấy.
- **Khác `multi-cwe-v0.21`:** chỉ thành viên chính, nhóm `command-injection` (CWE-78):
  `command-injection-v0.11` thay `command-injection-v0.9`. Cấu hình Python là tệp của `v0.9`, không đổi một byte; cấu
  hình JavaScript/TypeScript là tệp của `v0.3` thêm ba thứ:
  - **Bộ định vị `sink-locator-v2`:** chín luật của v1 và một luật nhận lời gọi tới tên được gán bằng
    `promisify(exec)` hay `promisify(execFile)` khi `exec`/`execFile` lấy bằng destructuring hay `import`.
  - **Bốn luật Semgrep của dự án** (`rules/semgrep/command-injection-js-v0.1`): báo lời gọi chạy shell với lệnh không
    phải toàn hằng ở các dạng mà bốn luật gốc và ESLint không nêu (`promisify(exec)`, `shell` qua biến tùy chọn,
    `cmd /c`, `execFile` gọi một shell). Bảng `rule-claims-v4` xếp chúng là luật kiểu "audit": cảnh báo của chúng
    nói "lời gọi này chạy lệnh shell ghép từ phần không phải hằng", không nói giá trị đến từ bên ngoài.
  - **Phạm vi rà `review-scope-v1`:** sau thẩm định, mục còn ở danh sách rà mà nằm trong thư mục `test`, `tests` hay
    `testing` có trạng thái `out_of_scope`: vẫn được lưu, có trong `/report.sarif`, đếm riêng, không vào danh sách
    rà và không tính là đã gạn.
- **Giữ nguyên:** năm thành viên còn lại giống hệt `multi-cwe-v0.21` (cùng manifest, cùng hash); database CodeQL dùng
  chung và phạm vi tệp của Semgrep không đổi; cách ghép `family-composition-v0.2`. Không quy tắc gạn nào được thêm:
  với JavaScript/TypeScript vẫn chỉ có G4.
- **Điều cần biết khi dùng:** hồ sơ này thêm mục rà chứ không bớt cảnh báo. Mục chỉ có cảnh báo của luật dự án được
  xếp bậc P3; cảnh báo của luật dự án không nằm trong lời gọi nào được định vị thì thành mục bậc U. Mọi bản ghi thẩm
  định của CWE-78, kể cả của Python, ghi `rule-claims-v4`; ngoài hai giá trị nguồn gốc đó, quyết định cho Python
  giống hệt `multi-cwe-v0.21`.
- **Phạm vi rà không phải bằng chứng.** Lỗi thật trong thư mục kiểm thử sẽ không ở danh sách rà của hồ sơ này, nhưng
  vẫn ở trong lượt quét. Khi so với một công cụ chạy riêng phải bỏ cùng các tệp đó khỏi danh sách của công cụ.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | **`command-injection-v0.11`** | xếp hạng và gạn (G1–G4; Python: sổ lý do, G8, phạm vi rà; JS/TS: thêm bốn luật, bộ định vị v2, phạm vi rà) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.5` | bằng chứng an toàn, sổ lý do v2 | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.4` | phát hiện, gạn theo G6, sổ lý do | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.4` | chỉ phát hiện và giữ, không Bandit | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** 13 740 giây, bằng của `multi-cwe-v0.21`: bốn luật chạy trong cùng bước Semgrep, bộ định vị vẫn là
một bước, phạm vi rà không thêm bước nào.

**Căn cứ (dữ liệu phát triển: chạy lại 35 snapshot của H2 và 84 gói npm đã có nhãn, 26/11;
`artifacts/cwe78-js-ext/replay/`):**

- Kết luận của cổng theo đúng bản chốt trước khi chạy là **"không đọc được"**: phép kiểm "nhánh gốc tái lập báo cáo đã
  lưu" sai ở 5 gói. Nguyên nhân là bộ chạy lại ghi số dòng cho mục chưa ánh xạ, còn báo cáo đã lưu để trống; so từng
  ứng viên theo khóa thì nhánh gốc trùng báo cáo đã lưu ở cả 119 nguồn (194/194 ứng viên). Sai khác này (R3) được ghi
  **sau khi đã thấy kết quả**. Với R3, mọi tiêu chí của cổng đạt.
- Năm ca của H2 mà không công cụ nào tìm ra: 5/5 ca có vị trí có nhãn ở danh sách rà (luật được viết từ chính năm ca
  này). Ngoài năm ca đó, trong 13 vị trí có nhãn mà hồ sơ cũ bỏ sót, hồ sơ mới tìm thêm 1; 12 vị trí vẫn bị bỏ sót.
- Không vị trí có nhãn nào đang được tìm thấy bị mất; không vị trí có nhãn nào ra ngoài phạm vi rà.
- 21 mục rà thêm ở 9 trong 119 nguồn (0,18 mục mỗi nguồn; ngưỡng 1,0): 11 mục ở năm ca nói trên, 10 mục ở nơi khác,
  trong đó 6 mục nằm ở tệp kiểm thử hay tệp cài đặt mà phạm vi rà theo thư mục không bắt được và 3 mục bậc U. Các mục
  thêm chưa có nhãn.
- Phạm vi rà đưa 4 mục ra khỏi danh sách rà (đều ở H2).

**Chưa đo** trên tập kiểm độc lập nào. Kế hoạch đo và trạng thái: `docs/plans/pipeline-v2.md`, mục 22.
