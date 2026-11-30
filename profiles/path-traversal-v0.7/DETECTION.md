# Đặc tả profile path-traversal-v0.7

- **Ngày:** 2026-11-27.
- **Trạng thái:** thử nghiệm, giai đoạn 2a của luồng Python cho CWE-22. Thành viên Python của nhóm `path-traversal`
  trong hồ sơ ghép thử nghiệm `multi-cwe-v0.30`. Thiết kế: [docs/plans/pipeline-py.md](../../docs/plans/pipeline-py.md);
  tiêu chí nghiệm thu chốt trước khi viết mã: `artifacts/py-families/stage2a/ACCEPTANCE.md` (2026-11-27T08:58:22Z).
  Chưa đo trên mã thật.
- **Kiểu profile:** `detection`, schema 2. Chỉ chạy như thành viên của một profile ghép. Chỉ có cấu hình Python.
- **Là gì:** `path-traversal-v0.6` (ba công cụ, gộp theo lời gọi truy cập tệp, phạm vi rà) cộng **bước gạn bằng truy
  vấn rào chắn của `path-traversal-v0.5`**, áp lên mục đã gộp. Không có bằng chứng mới và không có tuyên bố hiệu quả
  mới: quy tắc gạn là quy tắc nhóm này vốn có.

## Công cụ, luật và truy vấn

| Công cụ | Lượt chạy | Luật, kiểm tra, truy vấn | Thời gian tối đa |
|---|---|---|---:|
| CodeQL 2.27.1 | `codeql-path-traversal` | gói [`rules/codeql/path-traversal-py-v0.3`](../../rules/codeql/path-traversal-py-v0.3/README.md): `st/cwe-22/none` (truy vấn path-injection mặc định), `st/cwe-22/all` (cùng truy vấn, thêm các rào chắn đã chứng minh), `py/tarslip`; đều là bản sao nguyên byte | 1 200 s |
| Semgrep CE 1.178.0 | `semgrep-path-traversal` | 5 tệp luật cộng đồng của `rules/semgrep/path-traversal-py-v0.1`, như `v0.6` | 240 s |
| Bandit 1.9.4 | `bandit-path-traversal` | `B202`, đọc qua báo cáo JSON, như `v0.6` | 120 s |

Khác `v0.6` ở phần CodeQL: cảnh báo đường dẫn của CodeQL nay là cảnh báo của truy vấn nền `st/cwe-22/none` thay cho
`py/path-injection` của pack chuẩn. Trên mã tổng hợp trong image worker, hai truy vấn báo cùng 32 vùng
(`artifacts/py-families/stage2a/a9/`). Kết quả của `st/cwe-22/all` là bằng chứng: chúng nằm trong cùng mục với cảnh
báo nền ở cùng vị trí, như ở `v0.5`, và tự chúng không giữ hay gạn mục nào.

## Gộp, bậc và gạn

- **Gộp:** `path-call-site-v1`, như `v0.6`.
- **Quyết định theo vị trí:** với các kết quả của hai truy vấn nền và bằng chứng, hồ sơ gọi nguyên hai hàm đã ghim của
  `v0.5`, `triage.safety_evidence.assess_with_evidence` và `triage.safety_ledger_v2.apply_ledger_v2`. Mỗi vị trí nền
  nhận đúng quyết định `v0.5` cho nó: bị gạn khi mọi luồng có tên của nó bị bác; được giữ, kèm lý do, trong mọi trường
  hợp khác (luồng còn được báo, không nêu được nguồn, không so được, lượt chạy dở).
- **Quyết định theo mục** (`triage/path_barrier_units.py`, `path-barrier-units-v1`): mục bị gạn (bậc P4,
  `EV_HIDDEN_BY_EVIDENCE`, quy tắc `G1_CODEQL_SAFETY_EVIDENCE`, tên mà `v0.5` vẫn ghi) **chỉ khi** lượt chạy của thành viên hoàn tất, mọi vị trí
  nền trong mục đều bị gạn, và mục không chứa cảnh báo nào khác. Cảnh báo của Semgrep, Bandit và `py/tarslip` chưa có
  quy tắc bằng chứng, nên mục chứa chúng luôn được giữ (`another_alert_in_the_unit_has_no_evidence_rule`); mục có
  nhiều vị trí nền mà một vị trí được giữ thì cả mục được giữ (`another_location_of_the_unit_is_kept`).
- **Bậc:** mục bị gạn ở P4; mục được giữ có một vị trí nền mà `v0.5` giữ ở P1 thì ở P1; mọi mục khác ở U.
- **Hệ quả cần biết:** một vị trí `v0.5` gạn có thể được giữ ở đây khi nó nằm chung mục với cảnh báo của công cụ
  khác. Số vị trí như vậy được đếm trong bản ghi của mục và trong các lượt nghiệm thu, không bị giấu.
- **Phạm vi rà sau thẩm định:** `review-scope-v1`; mục đã bị gạn giữ bản ghi của nó dù ở tệp nào, chỉ mục còn đang rà
  mới có thể thành `out_of_scope`.

## Đã kiểm

- **Phát lại** (`artifacts/py-families/stage2a/replay_units.py`, dữ liệu phát triển, không quét lại): kết quả đã lưu
  của hai truy vấn nền và bằng chứng từ 251 lượt quét trước đây (các hồ sơ có thành viên dùng gói
  `path-traversal-v0.2`; tệp xuất ngày 23/11) được cho qua bước mới và qua hai hàm của `v0.5`. 3 114 vị trí nền,
  1 193 vị trí sổ gạn; không vị trí nào bị gạn mà hai hàm của `v0.5` giữ; cả 3 114 vị trí nhận đúng trạng thái, bậc
  và quyết định hai hàm đó cho; không vị trí nào bị mất (lượt phát lại chỉ có cảnh báo CodeQL).
- **Kiểm thử:** `backend/tests/workflows/scans/test_path_barrier_units.py`.

## Giới hạn

- Chưa có số đo nào trên mã thật cho hồ sơ này.
- Bằng chứng cho cảnh báo khớp mẫu (đường dẫn là hằng) chưa có; nó chờ tập phát triển của vòng dữ liệu mới.
- Mọi truy vấn `experimental/` nằm ngoài hồ sơ.
