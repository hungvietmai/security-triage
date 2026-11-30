# Đặc tả profile path-traversal-v0.6

- **Ngày:** 2026-11-27.
- **Trạng thái:** thử nghiệm, giai đoạn 1 của luồng Python cho CWE-22. Thành viên Python của nhóm `path-traversal`
  trong hồ sơ ghép thử nghiệm `multi-cwe-v0.29`. Thiết kế: [docs/plans/pipeline-py.md](../../docs/plans/pipeline-py.md).
  Chưa đo trên mã thật.
- **Kiểu profile:** `detection`, schema 2. Chỉ chạy như thành viên của một profile ghép. Chỉ có cấu hình Python.
- **Không thay `path-traversal-v0.5`.** Hồ sơ đó gạn bằng truy vấn rào chắn (`st/cwe-22/none`, `st/cwe-22/all`). Hồ sơ
  này **không gạn gì**: nó thêm công cụ, gộp theo lời gọi và áp phạm vi rà. Bước rào chắn chỉ được mang sang ở giai
  đoạn 2, sau một cổng chốt trước.

## Công cụ, luật và truy vấn

Chọn theo tiêu chí viết và băm trước khi chạy (`artifacts/py-families/SELECTION-RULES.md`, 2026-11-27T07:08:12Z):

| Công cụ | Lượt chạy | Luật, kiểm tra, truy vấn |
|---|---|---|
| CodeQL 2.27.1, pack `codeql/python-queries` 1.8.11 | `codeql-path-traversal` | `py/path-injection` (`Security/CWE-022/PathInjection.ql`), `py/tarslip` (`Security/CWE-022/TarSlip.ql`) |
| Semgrep CE 1.178.0 | `semgrep-path-traversal` | 5 tệp luật cộng đồng của [`rules/semgrep/path-traversal-py-v0.1`](../../rules/semgrep/path-traversal-py-v0.1/README.md) |
| Bandit 1.9.4 | `bandit-path-traversal` | `B202` (giải nén `tarfile` không lọc thành viên), đọc qua báo cáo JSON (`json-to-sarif-v1`) |

Mọi luật được ánh xạ về CWE-22; CWE do công cụ báo được giữ nguyên trong bằng chứng của cảnh báo.

## Gộp: `path-call-site-v1`

Cảnh báo của các công cụ thành **một mục** khi vùng được báo của chúng nằm trong cùng một lời gọi truy cập tệp đã định
vị (`app/workflows/scans/call_sites.py`; lời gọi trong cùng khi các lời gọi lồng nhau; chỉ dòng ASCII). Lời gọi được
định vị là lời gọi truy cập tệp (`open`, `send_file`, `os.remove`, `shutil.copyfile`, `Path(...).read_text`,
`extractall`…), không phải lời gọi dựng đường dẫn (`os.path.join`): CodeQL báo ở đối số đường dẫn, Semgrep và Bandit
báo ở chính lời gọi, nên chúng gặp nhau ở lời gọi truy cập tệp. Danh sách callee được chốt từ một lượt chạy thử trên mã
tổng hợp (`artifacts/py-families/probe/CALLEES.md`). Kiểu của đối tượng nhận không được kiểm: phép gộp chỉ nối những
cảnh báo vốn đã nói về path traversal trong cùng một lời gọi.

Cảnh báo không nằm trong lời gọi nào đã định vị thành một mục cho mỗi vị trí **và công cụ**. Loại đích của mục đã gộp
là `file-access-call`.

## Bậc, gạn, phạm vi rà

- Mọi mục ở bậc U, quyết định `K10_DETECTED_KEPT`, ở danh sách rà. Không quy tắc gạn nào được áp.
- `"review_scope": "review-scope-v1"`: mục nằm trong mã kiểm thử có trạng thái `out_of_scope`; vẫn được lưu, có trong
  `/report.sarif`, đếm riêng, không tính là đã gạn.
- `"semgrep_target_selection": "worker-controlled-v1"`, như thành viên chính của hồ sơ ghép.
- Lượt chạy dở hay thất bại của một công cụ làm lượt của nhóm thành `partial`; cảnh báo của các công cụ khác vẫn được
  giữ.

## Giới hạn

- Thời gian tối đa mỗi lượt: 500 s (để hồ sơ ghép nằm trong giới hạn mềm của tác vụ).
- Mọi truy vấn `experimental/` nằm ngoài hồ sơ. Với CWE-22, tiêu chí chọn không loại tệp luật Semgrep nào.
- Không có số đo nào trên mã thật; hồ sơ này chưa được dùng để kết luận điều gì.
