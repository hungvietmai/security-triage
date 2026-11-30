# Đặc tả profile cross-site-scripting-py-v0.1

- **Ngày:** 2026-11-27.
- **Trạng thái:** thử nghiệm, giai đoạn 1 của luồng Python cho CWE-79. Thành viên Python của nhóm
  `cross-site-scripting` trong hồ sơ ghép thử nghiệm `multi-cwe-v0.29`; thành viên JavaScript/TypeScript của nhóm vẫn là
  `cross-site-scripting-v0.1`. Thiết kế: [docs/plans/pipeline-py.md](../../docs/plans/pipeline-py.md). Chưa đo trên mã
  thật: đề án chưa có mã Python thật có nhãn cho CWE-79 (bộ OWASP BenchmarkPython là mã tổng hợp và đã dùng ở thí
  điểm ngày 15/10, `experiments/owasp-bp-pilot`).
- **Kiểu profile:** `detection`, schema 2. Chỉ chạy như thành viên của một profile ghép. Chỉ có cấu hình Python.

## Công cụ, luật và truy vấn

Chọn theo tiêu chí viết và băm trước khi chạy (`artifacts/py-families/SELECTION-RULES.md`, 2026-11-27T07:08:12Z):

| Công cụ | Lượt chạy | Luật, kiểm tra, truy vấn |
|---|---|---|
| CodeQL 2.27.1, pack `codeql/python-queries` 1.8.11 | `codeql-cross-site-scripting` | `py/reflective-xss` (`Security/CWE-079/ReflectedXss.ql`), `py/jinja2/autoescape-false` (`Security/CWE-079/Jinja2WithoutEscaping.ql`) |
| Semgrep CE 1.178.0 | `semgrep-cross-site-scripting` | 23 tệp luật cộng đồng của [`rules/semgrep/cross-site-scripting-py-v0.1`](../../rules/semgrep/cross-site-scripting-py-v0.1/README.md): 6 luật theo dõi vết bẩn, 17 luật khớp mẫu |
| Bandit 1.9.4 | `bandit-cross-site-scripting` | `B308`, `B701`, `B702`, `B703`, `B704`, đọc qua báo cáo JSON (`json-to-sarif-v1`) |

Mọi luật được ánh xạ về CWE-79. Bandit tự ghi CWE khác cho ba kiểm tra (B701: CWE-94; B702 và B703: CWE-80); CWE do
công cụ báo được giữ nguyên trong bằng chứng của cảnh báo.

## Gộp: `html-call-site-v1`

Cảnh báo của các công cụ thành **một mục** khi vùng được báo của chúng nằm trong cùng một lời gọi đã định vị
(`app/workflows/scans/call_sites.py`; lời gọi trong cùng khi các lời gọi lồng nhau; chỉ dòng ASCII). Lời gọi được định
vị là lời gọi tạo phản hồi HTML hoặc đánh dấu một chuỗi là an toàn: `HttpResponse` và bốn lớp con thường dùng,
`make_response`, `Response`, `render_template_string`, `mark_safe`, `SafeString`, `SafeText`, `format_html`, `Markup`,
`Template`, `Environment`. Tên được giải qua câu `import` của tệp (`from markupsafe import Markup as M`). Danh sách
callee được chốt từ một lượt chạy thử trên mã tổng hợp (`artifacts/py-families/probe/CALLEES.md`). Kiểu của đối tượng
nhận không được kiểm: phép gộp chỉ nối những cảnh báo vốn đã nói về XSS trong cùng một lời gọi.

Cảnh báo không nằm trong lời gọi nào đã định vị (câu `return` trả thẳng chuỗi, câu gán dựng chuỗi HTML, khai báo lớp
hay bộ lọc) thành một mục cho mỗi vị trí **và công cụ**. Loại đích của mục đã gộp là `html-output-call`.

## Bậc, gạn, phạm vi rà

- Mọi mục ở bậc U, quyết định `K10_DETECTED_KEPT`, ở danh sách rà. Không quy tắc gạn nào được áp: nhóm này chưa có
  bằng chứng nào được đánh giá cho Python.
- `"review_scope": "review-scope-v1"`: mục nằm trong mã kiểm thử có trạng thái `out_of_scope`; vẫn được lưu, có trong
  `/report.sarif`, đếm riêng, không tính là đã gạn.
- `"semgrep_target_selection": "worker-controlled-v1"`, như thành viên chính của hồ sơ ghép.
- Lượt chạy dở hay thất bại của một công cụ làm lượt của nhóm thành `partial`; cảnh báo của các công cụ khác vẫn được
  giữ.

## Giới hạn

- Thời gian tối đa mỗi lượt: 500 s (để hồ sơ ghép nằm trong giới hạn mềm của tác vụ).
- Luật đọc tệp template (7 tệp, ngôn ngữ `regex` hay `generic`) nằm ngoài hồ sơ: lỗi XSS nằm trong template không được
  thành viên này báo.
- 15 trong 23 tệp luật Semgrep và cả năm kiểm tra Bandit là luật rà theo hình thức: chúng báo rộng. Hồ sơ này thêm mục
  rà; nó chưa bớt cảnh báo nào.
