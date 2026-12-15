# Kiến trúc đa CWE — thiết kế P0 và kế hoạch P1

Tài liệu thiết kế, viết ngày 2026-11-15 trên nhánh `feat/cwe22-triage`. Đây là **kế hoạch**, chưa có
dòng mã ứng dụng nào được sửa. Trạng thái ứng dụng như đã cài đặt vẫn nằm ở
[architecture.md](../architecture.md); trạng thái nghiên cứu ở [research.md](../research.md).

- **Mục tiêu dài hạn:** một kiến trúc phân tích tĩnh đa CWE (CWE-22, 78, 89, 79, 918) cho Python và
  JavaScript/TypeScript, thay cho hai đường xử lý chuyên biệt hiện nay.
- **Phạm vi của tài liệu này (P0):** truy vết hiện trạng, chọn kiến trúc, đặc tả các bất biến và chia
  P1 thành đầu việc. Không sửa backend/frontend, không quét dữ liệu mới, không thêm CWE, không sửa
  hiện vật nghiên cứu đã khóa.
- **Bản này là bản đã chỉnh** sau khi chủ đề án rà bản kế hoạch đầu; các điểm thay đổi và lý do nằm ở
  [mục 7](#7-quyết-định-và-lý-do).
- **Cập nhật cùng ngày:** P1a đã được triển khai trên nhánh `feat/multi-cwe-core`; mã, kiểm thử và
  kết quả lượt quét thật nằm ở [mục 16](#16-trạng-thái-p1a-2026-11-15). P1b (tích hợp vào ứng dụng
  web) nằm ở [mục 17](#17-trạng-thái-p1b-2026-11-15). Các mục 1–15 giữ nguyên là bản thiết kế; chỗ
  nào thực tế khác kế hoạch thì được ghi ngay tại chỗ và ở mục 16, 17. Lần rà nghiệm thu kỹ thuật
  P1 nằm ở [mục 18](#18-nghiệm-thu-kỹ-thuật-p1-2026-11-15); thẩm định và thiết kế tối thiểu cho
  CWE-89 ở [mục 19](#19-p2--thẩm-định-và-thiết-kế-tối-thiểu-cho-cwe-89-2026-11-15); P2a (profile
  `multi-cwe-v0.2`, CWE-89 chỉ phát hiện và giữ) ở [mục 20](#20-trạng-thái-p2a-2026-11-15); P2b
  (profile `multi-cwe-v0.3`, CWE-89 bằng Semgrep, Bandit và CodeQL, có số đo trên dữ liệu phát triển
  có nhãn) ở [mục 21](#21-trạng-thái-p2b-2026-11-16); đợt đánh giá để đề xuất cấu hình CWE-89
  (truy vết cảnh báo Semgrep JS/TS của Juice Shop, lợi ích của phép gộp JS/TS, Bandit trên tập
  Python độc lập SVEN) ở [mục 22](#22-đánh-giá-cấu-hình-cwe-89-cho-python-và-jsts-2026-11-16);
  profile thử nghiệm `multi-cwe-v0.4` (nối cảnh báo Bandit với lời gọi SQL) và giá trị Bandit sau gộp
  ở [mục 23](#23-phép-gộp-bandit-với-lời-gọi-sql-và-giá-trị-bandit-sau-gộp-2026-11-16); profile thử
  nghiệm `multi-cwe-v0.5` (thêm CWE-79 cho JavaScript/TypeScript bằng CodeQL, đối chứng với `v0.4` và
  đo trên OSSF CVE Benchmark) ở [mục 24](#24-nhóm-cwe-79-cho-javascripttypescript-profile-multi-cwe-v05-2026-11-16);
  phép đo Semgrep cho CWE-79 trên tập nhãn độc lập với CodeQL và quyết định giữ CodeQL ở
  [mục 25](#25-semgrep-cho-cwe-79-đo-trên-tập-nhãn-độc-lập-với-codeql-2026-11-16); profile thử
  nghiệm `multi-cwe-v0.6` (thêm CWE-918 cho Python và JavaScript/TypeScript bằng CodeQL, đối chứng
  với `v0.5`, bảng năm nhóm CWE) ở
  [mục 26](#26-nhóm-cwe-918-cho-python-và-javascripttypescript-profile-multi-cwe-v06-2026-11-17); đánh giá
  độc lập CWE-918 trên 64 advisory GHSA và bảng năm nhóm CWE cập nhật ở
  [mục 27](#27-đánh-giá-độc-lập-cwe-918-trên-advisory-ghsa-pip-và-npm-multi-cwe-v06-2026-11-17); CWE-22 cho
  JavaScript/TypeScript (`multi-cwe-v0.7` đã đo trên tập giữ lại, `multi-cwe-v0.8` đưa CWE-22 về một nhóm) ở
  [mục 28](#28-cwe-22-cho-javascripttypescript-multi-cwe-v07-đã-đo-và-multi-cwe-v08-một-nhóm-2026-11-18).

## 1. Kết luận ngắn

1. Kiến trúc được chọn là **lượt quét ghép**: một snapshot, một cơ sở dữ liệu CodeQL cho mỗi ngôn
   ngữ, nhiều **nhóm phân tích** (analysis family). Mỗi cảnh báo được định tuyến tới đúng một nhóm
   hoặc ở trạng thái "chưa xác định nhóm"; mỗi nhóm được xử lý bằng **chính mã và profile đã ghim
   hiện có** của nó.
2. Thứ phải trừu tượng hóa ngay rất ít: mô hình phân loại ba trường, khả năng chạy nhiều lượt
   phân tích CodeQL trên một database, và một lớp ghép kết quả theo nhóm. Mọi thứ khác (bộ gộp,
   bằng chứng, chính sách, bước gạn, đường CWE-22) **giữ nguyên**.
3. Chống gộp nhầm CWE bằng **định tuyến trước khi gộp**, không bằng cách đổi khóa đơn vị. Vì vậy
   `unit_id` của các profile cũ không đổi.
4. Không có quy tắc gạn chung cho mọi CWE. Nhóm mới mặc định **chỉ phát hiện và giữ cảnh báo**.
5. P1 chia hai chặng: **P1a** chỉ thêm mã mới và chứng minh bằng một lượt quét ghép thật trên dữ liệu
   phát triển; **P1b** (profile schema, lưu trữ, API, giao diện, hiệu năng) chỉ mở khi P1a đạt.

## 2. Trạng thái Git khi viết (đã kiểm tra, không thay đổi gì)

| Mục | Kết quả |
|---|---|
| Nhánh, HEAD | `feat/cwe22-triage`, `837c53d700dae0ab0686598c49ad444f61b10c76` |
| Nhánh trên origin (`git ls-remote`, đọc trực tiếp từ remote) | `feat/cwe22-triage` ở `ac014a2` |
| Chênh lệch | Local đi trước **1 commit**, origin không có commit nào local thiếu (`ac014a2` là tổ tiên của HEAD) |
| Commit chưa push | `837c53d docs: align the conclusion and chapter 3 wording with the measured results` (2 file dưới `docs/thesis/`) |
| Working tree | Sạch, trừ PDF đề cương chưa theo dõi (không được stage) |
| Khác | Không có nhánh `main` cục bộ (`origin/main` ở `b35413d`); có một worktree khác ở `.kilo/worktrees/cloud-argon` (HEAD tách rời `9299543`) — không đụng tới |

Hệ quả: mọi tham chiếu "HEAD `837c53d`" trong tài liệu này là **commit chỉ có ở máy cục bộ**. Việc
push là quyết định của chủ đề án; không reset, không ghi đè.

## 3. Hiện trạng đã truy vết

Truy vết trên mã nguồn, không theo README. Đường dẫn tương đối tính từ `backend/app/` trừ khi ghi khác.

### 3.1 Luồng hiện tại

```mermaid
flowchart TD
  A["POST /projects/:id/scans"] --> B["snapshots.py: tải, kiểm hash, giải nén"]
  B --> C{"Loại profile (task.py)"}
  C -- "ScanProfile (command-injection-v0.x)" --> D["run_pipeline: Semgrep, Bandit/ESLint, CodeQL"]
  D --> D2["Bước bằng chứng: semgrep-evidence, codeql-evidence"]
  D2 --> E["Định vị sink (chỉ lời gọi thực thi lệnh)"]
  E --> F["reconcile-v0.1: mọi cảnh báo so với mọi sink"]
  F --> G["claims + evidence + chính sách P1-P4/U"]
  G --> H["adjudicate: ứng viên, G1-G4"]
  C -- "EvidenceProfile (path-traversal-v0.2)" --> I["run_pipeline: chỉ CodeQL, pack riêng (none + all)"]
  I --> J["assess_with_evidence: đơn vị = vị trí baseline, P1/P4"]
  H --> K["persist.py: một transaction"]
  J --> K
  K --> L["API: units, report, report.sarif"]
```

### 3.2 Từng bước và file

| Bước | File và hàm | Phụ thuộc CWE |
|---|---|---|
| Thu nhận nguồn | `workflows/scans/snapshots.py`, `scanners/sources.py`, `scanners/acquisition.py` | Không. Ngôn ngữ theo `SOURCE_EXTENSIONS` (python; javascript gồm cả TS) |
| Chạy công cụ | `scanners/pipeline.py::run_pipeline`; `semgrep.py`, `codeql.py`, `bandit.py`, `eslint.py` | Không: rule và truy vấn đến từ profile. Giới hạn cấu trúc: một pack CodeQL chính (`query_pack_for_language`), **một** bước `codeql-evidence`, **một** file luật `semgrep-evidence` |
| Chuẩn hóa SARIF | `scanners/sarif.py::sarif_findings` | Không. Giữ nguyên `raw_result`; `reported_cwes` lấy bằng regex từ metadata rule |
| Định vị sink | `triage/sinks_python.py`, `triage/sinks_javascript.py`, `scanners/semgrep.py::run_sink_locator`, `experiments/locators/sink-locator-v{0,1}-javascript.yaml` | Chỉ CWE-78 |
| Đối chiếu | `triage/reconcile.py::reconcile_findings` | Lẫn lộn (mục 3.3, 3.5) |
| Phân loại rule | `triage/claims.py::classify_claims`, `triage/assess.py::verified_definitions` | Cơ chế chung, có hai chỗ viết cứng |
| Bằng chứng theo đơn vị | `triage/evidence.py::EvidenceIndex` | Lẫn lộn |
| Chính sách ưu tiên | `triage/policy.py` | Bộ máy chung, bộ vị từ cố định |
| Gạn | `triage/adjudicate.py::adjudicate` | Lẫn lộn |
| Đường CWE-22 | `triage/safety_evidence.py::assess_with_evidence`, `workflows/scans/analysis.py::scan_language_evidence`, `scanners/profile.py::load_evidence_profile` | Riêng CWE-22 |
| Điều phối | `workflows/scans/analysis.py::scan_language`, `workflows/scans/task.py::scan_snapshot` | Rẽ nhánh `isinstance(profile, EvidenceProfile)` |
| Lưu | `workflows/scans/persist.py`, `features/triage/models.py`, `features/findings/models.py` | Chung, có ràng buộc mang từ vựng CWE-78 |
| Báo cáo, API | `workflows/scans/report.py`, `service.py`, `schemas.py` | Chung, không có chiều CWE |
| CLI nghiên cứu | `experiments/run_pilot.py` | Dùng chung `app.scanners` và `app.triage`; gắn với chính sách v0.1 |

### 3.3 Thành phần viết cứng cho CWE-78

| File | Ký hiệu | Nội dung |
|---|---|---|
| `triage/assess.py` | `_CODEQL_RULES`, `codeql_rule_id` | Chỉ biết hai truy vấn `Security/CWE-078/*.ql`; truy vấn khác ném `ValueError` |
| `triage/claims.py` | `classify_claims` | `candidate_status: "cwe78_candidate"` |
| `triage/reconcile.py` | `SHELL_COMMAND_KINDS`, `_JS_PROCESS_KINDS`, `shell_state`, `argument_role`, `_related_shell_location` | Vai trò đối số `shell_command` / `executable` / `argument_list`; liên kết `[shell command](n)` trong thông điệp CodeQL. `argument_role` nằm trong khóa đơn vị |
| `triage/evidence.py` | `_argument_span`, `_literal_proof`, `_safe_command`, `_INTERPRETERS`, `_SUBPROCESS`, `_JS_SPAWN`; trong `_trace` và `EvidenceIndex.build` | Điểm cuối hợp lệ của vết luồng là vai trò lệnh; chứng minh "toàn bộ lệnh là hằng"; vị từ `shell_semantics`; các trường `shell_state`, `command_literal` |
| `triage/policy.py` | `PREDICATES`, `apply_policy` | Đúng mười vị từ, kiểm "exactly ten" |
| `triage/adjudicate.py` | `_BANDIT_LITERAL_TESTS`, `_SHELL_STRING_SINKS`, `_literal_rule` (G2), `_constant_rule` (G4), `_REASONS`; chữ ký `adjudicate` | G2 và G4 là ngữ nghĩa lệnh; ba tham số bằng chứng cố định (`codeql_evidence`, `semgrep_evidence`, `constant_evidence`) |
| `triage/sinks_python.py` | `_SUPPORTED_MODULES`, `_canonical_supported` | `os`, `subprocess`, `asyncio`, `pty` |
| `triage/sinks_javascript.py` | `_CHILD_METHODS`, `_direct_child_aliases`, `_canonical_kind` | `child_process`, `shelljs` |
| `workflows/scans/analysis.py` | `_locate_sinks`, `_codeql_evidence`, `_semgrep_evidence`, `_constant_evidence` | Một khối `adjudication` cho mỗi ngôn ngữ |
| `features/triage/models.py` | `ck_location_unit_argument_role` | CHECK chỉ cho ba vai trò lệnh |
| `workflows/scans/schemas.py` | `ScanCreate.profile`, `UnitDetail.shell_state`, `UnitDetail.blocker_proof` | Danh sách profile là `Literal`; trường chi tiết mang ngữ nghĩa lệnh |
| `frontend/src/features/scans/` | `api/create-scan.ts`, `components/units-table.tsx`, `components/unit-detail-sheet.tsx` | Nhãn profile; cột `argument_role`; khối `shell_state`, `blocker_proof` |
| `experiments/run_pilot.py` | `LOCATOR_RULE`, `POLICY_FILE`, `CLAIMS_FILE` | Gắn với locator v0, chính sách v0.1, rule-claims-v2; chỉ nhận Semgrep và CodeQL |

### 3.4 Thành phần riêng của CWE-22

- `scanners/profile.py`: `EvidenceProfile`, `load_evidence_profile` (bắt buộc `scanners == ["codeql"]`,
  không có luật Semgrep, mọi truy vấn nằm trong pack của profile).
- `workflows/scans/analysis.py::scan_language_evidence`: dùng pack của profile làm pack chính, chỉ đánh
  giá khi lượt quét `completed`.
- `triage/safety_evidence.py::assess_with_evidence`: mỗi vị trí cảnh báo của truy vấn baseline
  (`st/cwe-22/none`) là một đơn vị; khóa đơn vị gồm `baseline_rule`; còn bị truy vấn bằng chứng
  (`st/cwe-22/all`) báo thì P1, không còn thì P4 và `filtered`; rule lạ hoặc cảnh báo bằng chứng nằm
  ngoài baseline ném `ValueError`. Không có bộ định vị sink, không rule-claims, không file chính sách.
- Khác với CWE-78: kết quả của truy vấn bằng chứng **được lưu như cảnh báo** và gắn vào đơn vị;
  ở CWE-78 kết quả bước bằng chứng không bao giờ là cảnh báo.
- Pack [rules/codeql/path-traversal-v0.2/](../../rules/codeql/path-traversal-v0.2/README.md), trùng
  từng byte với bản nghiên cứu đã đóng băng.

### 3.5 Thành phần tái sử dụng được nguyên trạng

- Toàn bộ thu nhận nguồn; `run_pipeline` (chạy song song, lỗi độc lập từng công cụ, trạng thái
  `completed/partial/failed`); `process.invoke`; `provenance`; kiểm hash profile (`_verified`, `_pinned`).
- `sarif_findings`; `assert_finding_conservation`; cơ chế phân loại rule theo hash định nghĩa.
- Kỹ thuật **thu thập và đối chiếu bằng chứng**: `codeql.py::run_codeql_evidence` (chạy truy vấn đã
  ghim trên chính database của lượt quét, có `--rerun`), `adjudicate.py::codeql_evidence_index`,
  `semgrep_evidence_index`, `_trace_lines`.
- Bộ máy chính sách (`matches`, `validate_policy`, `apply_policy`), cách nhóm ứng viên, bộ mã lý do giữ.
- `persist.py`, `report.py`, xuất SARIF hợp nhất.
- Thư viện `SafetyEvidence.qll` của nghiên cứu đã được tham số hóa theo CWE cho Python
  (`experiments/owasp-bp-pilot/ql_v02/gen.py` sinh truy vấn cho 22, 78, 79, 643). Đây là hiện vật đã
  khóa; chỉ là điểm xuất phát cho các nhóm sau này, không dùng trong P1.

### 3.6 Quan sát phụ khi truy vết

Ghi lại để không bị quên; **không** sửa trong P1a.

1. `reported_cwes` không được chuẩn hóa: cùng một CWE có thể xuất hiện là `cwe-78`, `cwe-078` hay
   `CWE-78` tùy công cụ (`backend/tests/scanners/test_sarif.py` khẳng định dạng `cwe-78`). Hiện không
   quyết định nào dùng trường này; nó chỉ được lưu vào `findings.cwe_ids`.
2. `workflows/scans/results.py::LOCATOR_VERSION = "sink-locator-v0"` là giá trị mặc định mà
   `scan_language` không ghi đè, nên lượt quét bằng `command-injection-v0.3` (dùng locator v1) vẫn lưu
   `locator_version = "sink-locator-v0"`.
3. `workflows/scans/task.py::SCANNER_STEPS = 5` đếm Semgrep, Bandit/ESLint, CodeQL create, CodeQL
   analyze và sink locator; hai bước `semgrep-evidence` và `codeql-evidence` không nằm trong ngân sách
   thời gian của Celery.
4. Hai gói bằng chứng CodeQL hiện có khai **cùng tên pack** `security-triage/python-safety-evidence`
   (cùng hash `qlpack.yml`), nên không được giả định là có thể đưa chung vào một lệnh `analyze`.

### 3.7 Ràng buộc khóa đã xác minh

- Bốn manifest `profiles/*/profile.json` và mọi file chúng ghim là tài liệu khóa.
- Các `PREREGISTRATION.json` của `experiments/evaluation/independent*` ghim hash của
  `triage/reconcile.py`, `triage/adjudicate.py`, `scanners/acquisition.py` và
  `workflows/scans/analysis.py`. `FROZEN_CONFIGURATION*.json` của `pairs-v1` ghim thêm toàn bộ
  `triage/*.py` và `scanners/semgrep.py`.
- `experiments/tests/test_evaluation.py::_assert_registered` đọc từng file theo đường dẫn: file phải
  còn ở chỗ cũ, và nếu byte khác thì phải có bản ghi trong
  [PIPELINE_CHANGES.json](../../experiments/evaluation/PIPELINE_CHANGES.json). Hiện có hai bản ghi
  (`adjudicate.py`, `analysis.py`).
- `experiments/run_pilot.py::runner_files_sha256` và `pairs-v1/freeze.py` liệt kê `triage/*.py` bằng
  glob không đệ quy: file mới trong `app/triage/` sẽ làm đổi tập file mà các bản ghi đó mô tả.
- Không file nào trong `scanners/codeql.py`, `scanners/pipeline.py`, `scanners/sarif.py`,
  `scanners/profile.py` bị ghim bởi một bản đăng ký nào.

## 4. Đánh giá lại: trừu tượng hóa gì ngay, giữ nguyên gì

Câu hỏi kiểm tra cho mỗi thành phần: *để một snapshot được quét cho hai nhóm CWE sẵn có và cho kết
quả đúng, có bắt buộc phải sửa nó không?*

| Thành phần | Quyết định | Lý do |
|---|---|---|
| Mô hình phân loại cảnh báo (nhãn gốc, ánh xạ, nhóm xử lý) | **Làm ngay**, module mới | Hiện không có khái niệm "cảnh báo này thuộc nhóm nào"; đây là điều kiện để không gộp nhầm |
| Nhiều lượt phân tích CodeQL trên một database, mỗi lượt có tên riêng | **Làm ngay**, một tham số bổ sung | Hai nhóm dùng hai pack khác nhau; không thì phải trích xuất hai lần |
| Lớp ghép: chạy công cụ một lần, định tuyến, gọi bộ xử lý từng nhóm, kiểm bảo toàn toàn cục | **Làm ngay**, module mới | Thay cho rẽ nhánh theo loại profile, nhưng ở P1a chỉ là đường mới chạy song song |
| Bộ xử lý nhóm CWE-78 và CWE-22 | **Làm ngay**, dạng vỏ mỏng | Gọi lại đúng `_assess_pipeline` và `assess_with_evidence` hiện có |
| `reconcile.py`, `evidence.py`, `policy.py`, `adjudicate.py`, `claims.py`, `assess.py`, `sinks_*.py` | **Giữ nguyên** | Chỉ nhận cảnh báo của nhóm lệnh nên phần viết cứng CWE-78 vẫn đúng chỗ. Tách chúng ra chỉ cần khi có nhóm thứ hai đi qua bộ gộp |
| `safety_evidence.py` | **Giữ nguyên** | Là điều kiện gạn đã đo của CWE-22; viết lại sẽ làm mất liên hệ với kết quả đã đánh giá |
| Khóa đơn vị, khóa ứng viên, `RECONCILIATION_VERSION` | **Giữ nguyên** | Định tuyến trước khi gộp đã đủ ngăn gộp nhầm (mục 5.3); hai nhóm có khóa khác cấu trúc nên không trùng |
| Bộ vị từ chính sách | **Giữ nguyên** | Mỗi nhóm vẫn dùng chính sách riêng đã ghim của nó |
| Loader profile, manifest | **Giữ nguyên ở P1a** | Lượt quét ghép được dựng từ hai profile đã ghim; schema mới để P1b |
| Bảng dữ liệu, API, giao diện | **Giữ nguyên ở P1a** | P1a chứng minh ở mức hiện vật của lượt quét (JSON), không qua cơ sở dữ liệu |
| `run_pilot.py`, mọi thứ dưới `experiments/` | **Giữ nguyên** | Thực nghiệm lịch sử không phụ thuộc đường mới |

Kết quả: P1a sửa đúng **một** file ứng dụng hiện có (`scanners/codeql.py`, thêm một tham số có giá
trị mặc định), còn lại là file mới và kiểm thử.

## 5. Kiến trúc đích

### 5.1 Nguyên tắc tương đương

> Với cùng snapshot và cùng công cụ đã ghim, kết quả của mỗi nhóm trong lượt quét ghép phải bằng kết
> quả của việc quét riêng nhóm đó bằng profile hiện có của nó, trừ các khác biệt được liệt kê tường
> minh.

Nguyên tắc này vừa là tiêu chí nghiệm thu, vừa là lý do dùng lại mã cũ: nhóm lệnh và nhóm đường dẫn
trong lượt quét ghép chạy đúng các hàm mà hai profile hiện tại đang chạy.

Khác biệt được phép (và phải có kiểm thử khẳng định đúng danh sách này):

| Khác biệt | Lý do |
|---|---|
| `raw_id` của cảnh báo từ lượt phân tích pack CWE-22 mang tiền tố tên lượt (`codeql-path-traversal:…` thay cho `codeql:…`), kéo theo `raw_finding_ids`, `mappings[].raw_id`, `refuted_raw_ids` | Hai lượt phân tích CodeQL trong cùng một ngôn ngữ sẽ trùng `codeql:0:n` nếu không tách; `raw_id` phải duy nhất để kiểm bảo toàn |
| Tên bước: lượt pack CWE-22 là `codeql-path-traversal`, dùng chung `codeql-create` | Một database cho cả hai nhóm |
| Tiền tố trong mã rule của Semgrep (`out.run-01.composite.python.subprocess-shell-true`) | Semgrep ghép đường dẫn thư mục chứa file luật đã stage vào mã rule; hai lượt quét ghi ra hai thư mục. Không phải khác biệt của lượt ghép: hai lượt quét riêng bất kỳ cũng khác nhau ở đây. Phát hiện ở lượt quét thật (mục 16) |
| `index` của artifact trong `raw_result` của CodeQL | Là vị trí trong bảng artifact của riêng một lượt chạy; đường dẫn artifact không đổi. Phát hiện ở lượt quét thật (mục 16) |

Cảnh báo của nhóm lệnh đến từ cùng một lời gọi `run_pipeline` như khi quét riêng nên `raw_id` của
chúng không đổi; khóa đơn vị của nhóm đường dẫn không chứa `raw_id`. Vì vậy `unit_id`, khóa ứng viên, mức ưu tiên, `decision_id`, lý do, `disposition`, hash chính sách và phiên
bản (`reconcile-v0.1`, `adjudicate-v0.3`, `safety-evidence-units-v1`) không được khác.

### 5.2 Luồng đa CWE

```mermaid
flowchart TD
  A["Snapshot đã kiểm hash"] --> B["Công cụ phát hiện chạy một lần mỗi ngôn ngữ: Semgrep, Bandit/ESLint"]
  A --> C["CodeQL: database create (một lần)"]
  C --> D1["Lượt phát hiện: pack upstream, truy vấn của nhóm lệnh"]
  C --> D2["Lượt pack path-traversal-v0.2: none (phát hiện) + all (bằng chứng)"]
  C --> D3["Lượt bằng chứng: pack command-injection-evidence-v0.2"]
  B --> E["Chuẩn hóa SARIF: giữ raw_result và reported_cwes"]
  D1 --> E
  D2 --> E
  D3 --> X["Kết quả bằng chứng: không bao giờ là cảnh báo"]
  E --> F["Phân loại: reported_cwes, mapped_cwes, analysis_family"]
  F --> G1["Nhóm command-injection"]
  F --> G2["Nhóm path-traversal"]
  F --> G3["Chưa xác định nhóm"]
  G1 --> H1["Mã hiện có: định vị sink, reconcile-v0.1, chính sách v0.2, G1-G4"]
  X --> H1
  G2 --> H2["Mã hiện có: assess_with_evidence, P1/P4"]
  G3 --> H3["Đơn vị riêng, mức U, luôn ở danh sách rà"]
  H1 --> I["Ghép kết quả: kiểm bảo toàn toàn cục, trạng thái theo nhóm, chi phí từng bước"]
  H2 --> I
  H3 --> I
  I --> J["Hiện vật lượt quét (P1a) / lưu, API, báo cáo (P1b)"]
```

### 5.3 Mô hình phân loại

Ba trường tách biệt, không trường nào thay thế trường nào:

| Trường | Ý nghĩa | Nguồn | Được sửa bởi hệ thống? |
|---|---|---|---|
| `reported_cwes` | Nhãn nguyên bản công cụ gắn cho rule | SARIF, như `sarif_findings` đọc hôm nay | Không bao giờ; kể cả không chuẩn hóa tại chỗ |
| `mapped_cwes` | Danh sách CWE có căn cứ của rule; một rule **có thể có nhiều** CWE (ví dụ `py/command-line-injection` → CWE-78, CWE-88) | Trường `mapped_cwes` của rule-claims đã ghim, chỉ khi định nghĩa rule khớp hash; với pack CWE-22 là id truy vấn đã ghim trong manifest và README của pack | Không; rỗng nếu không có căn cứ, kèm `mapped_cwes_basis` |
| `analysis_family` | Nhóm ngữ nghĩa dùng để xử lý: `command-injection`, `path-traversal`, hoặc `null` | Quy tắc định tuyến bên dưới | Không; kèm `family_status`, `family_basis`, `unresolved_reason` |

Quy tắc định tuyến, theo thứ tự:

1. **Theo lượt chạy.** Nếu lượt chạy công cụ sinh ra cảnh báo chỉ phục vụ một thành viên (chỉ chạy
   rule/truy vấn đã ghim của profile đó) thì nhóm là nhóm của thành viên đó
   (`family_basis: "pass_provenance"`). Ở P1a mọi lượt chạy đều thuộc loại này.
2. **Theo rule đã ghim.** Nếu một lượt chạy phục vụ nhiều thành viên, nhóm là thành viên duy nhất
   khai rule đó với định nghĩa khớp hash (`family_basis: "pinned_rule_set"`).
3. **Chưa xác định.** Không thành viên nào khai rule (`rule_not_claimed`), định nghĩa không khớp hash
   (`definition_unverified`) hoặc nhiều hơn một thành viên khai (`ambiguous_family`) thì
   `analysis_family = null`, `family_status = "unresolved"`.

Cảnh báo chưa xác định nhóm: giữ nguyên mọi nhãn, thành một đơn vị riêng theo vị trí báo, mức `U`,
`disposition = review`, không quy tắc gạn nào được áp dụng, không gộp với đơn vị của nhóm nào.

Hai trạng thái không được nhập làm một: *chưa xác định nhóm* (ở tầng định tuyến) và
`classification_unresolved` (rule không khớp rule-claims, đã có sẵn trong nhóm lệnh và được chính
sách của nhóm đó đưa về `U`).

Vì sao định tuyến đủ để chống gộp nhầm: bộ gộp `reconcile-v0.1` so mọi cảnh báo nó nhận với mọi sink
lệnh và chọn sink trong cùng chứa vùng báo. Nếu cảnh báo CWE-22 ở đối số `open(p)` nằm trong
`os.system("cat " + open(p).read())` được đưa vào bộ gộp này, nó sẽ bị nhập vào đơn vị của lời gọi
`os.system`. Khi cảnh báo đó không bao giờ tới bộ gộp của nhóm lệnh, lỗi này không thể xảy ra, và
không cần đổi khóa đơn vị.

### 5.4 Bộ xử lý nhóm

Một bộ xử lý là một hàm có cùng chữ ký: nhận cảnh báo đã định tuyến của nhóm, kết quả các lượt chạy
mà nhóm phụ thuộc và profile đã ghim của nhóm; trả về đơn vị, đánh giá, phiên bản và trạng thái.
Đăng ký bằng một `dict`; không có lớp cơ sở, không plugin.

| Nhóm | Thành viên (profile đã ghim) | Bộ xử lý gọi | Chính sách | Điều kiện gạn |
|---|---|---|---|---|
| `command-injection` | `command-injection-v0.3` (hoặc v0.1, v0.2) | `analysis._assess_pipeline` hiện có | `priority-v0.2` đã ghim | G1–G4 như hiện có |
| `path-traversal` | `path-traversal-v0.2` | `safety_evidence.assess_with_evidence` hiện có | P1/P4 của profile | Truy vấn `st/cwe-22/all` không còn báo vị trí baseline |
| (chưa xác định) | — | Đơn vị dự phòng qua `reconcile_findings` với danh sách sink rỗng | `U` cố định | Không có |

Phần ngữ nghĩa CWE-78 trong `reconcile.py`, `evidence.py`, `adjudicate.py` **không** được tách thành
giao diện nhiều hàm ở P1. Hợp đồng chi tiết hơn (định vị sink, vai trò đối số, điểm cuối vết luồng,
vị từ riêng) chỉ được thiết kế khi có nhóm thứ hai cần đi qua bộ gộp; xem [mục 12](#12-chưa-nên-triển-khai).

### 5.5 Quản lý CodeQL

- **Một database cho mỗi ngôn ngữ.** `run_codeql` tạo database như hôm nay; các lượt sau dùng lại nó,
  đúng kỹ thuật mà bước `codeql-evidence` đang dùng.
- **Không ép gộp pack.** Mỗi pack là một lượt `database analyze` riêng, có tên bước, file SARIF, log,
  thời gian và số kết quả riêng. Hai pack tự viết trùng tên pack nên càng không được đưa chung một lệnh.
- **Phân biệt phát hiện với bằng chứng** ở mức kết quả:

  | Lượt | Pack | Vai trò kết quả |
  |---|---|---|
  | `codeql` | `codeql/python-queries` đã ghim | Phát hiện (cảnh báo của nhóm lệnh) |
  | `codeql-path-traversal` | `rules/codeql/path-traversal-v0.2` | `cwe22_none`: phát hiện; `cwe22_all`: bằng chứng, nhưng được lưu như cảnh báo gắn vào đơn vị, đúng hành vi của profile hiện tại |
  | `codeql-evidence` | `rules/codeql/command-injection-evidence-v0.2` | Bằng chứng; không bao giờ là cảnh báo |

- **Ghi chi phí thực tế.** Mỗi bước giữ `seconds` (đã có trong `ProcessRecord`); `run.json` của lượt
  quét ghép ghi thêm bước đó phục vụ nhóm nào và thuộc loại nào. Lượt `codeql-path-traversal` chạy hai
  truy vấn trong một lệnh như profile hiện tại, nên chi phí phát hiện và chi phí bằng chứng của nó
  không tách được nếu không đổi cách chạy pack; tài liệu kết quả phải nói rõ điều này.
- **Điều kiện ghép.** Các thành viên phải cùng phiên bản CodeQL và cùng ngôn ngữ; nếu không, lượt quét
  ghép từ chối chạy thay vì âm thầm chọn một phiên bản.
- **Không tối ưu ở P1a.** Các lượt chạy tuần tự; song song hóa và giới hạn thời gian của Celery thuộc P1b.

### 5.6 Thẩm định và gạn theo nhóm

Lõi chung chỉ cung cấp **kỹ thuật**: chạy truy vấn/luật bằng chứng đã ghim, lập chỉ mục vị trí của
truy vấn đối chứng và truy vấn bằng chứng, đối chiếu vết luồng với các dòng mã. Lõi **không** chứa
điều kiện gạn nào áp dụng cho mọi nhóm. Mỗi điều kiện gạn thuộc về một nhóm, gắn với một gói bằng
chứng cụ thể và với kết quả kiểm chứng của chính nó:

| Điều kiện | Nhóm | Bằng chứng đã có (nguồn: [research.md](../research.md) và bảng cam kết `commitments.md` của bản nháp đề án, đã gỡ ngày 16/12/2026) |
|---|---|---|
| G1 — truy vấn bằng chứng CodeQL không còn báo luồng | `command-injection`, Python | OWASP BenchmarkPython (dữ liệu phát triển): gạn 2/7 cảnh báo sai, 0/13 cảnh báo đúng |
| G2 — lệnh là hằng, Bandit xác nhận | `command-injection`, Python | Đợt độc lập 5 (không có nhãn): gạn 19/145 ứng viên; phép kiểm đã đăng ký chấp nhận 17, hai ca còn lại khi đọc lại là lệnh hằng bọc trong lời gọi khác |
| G3 — luồng chỉ qua nhánh không bao giờ chạy | `command-injection`, Python | OWASP (phát triển): 1/7 cảnh báo sai |
| G4 — chuỗi lệnh `exec`/`execSync` là hằng | `command-injection`, JS/TS | 84 package (phát triển): 1/11 cảnh báo sai, 0/122 cảnh báo đúng |
| Pack v0.2 loại mọi luồng tới vị trí baseline | `path-traversal`, Python | Benchmark: 49/53 cảnh báo sai ở nửa kiểm tra; mã thật: 4/43 cảnh báo sai, 0/7 cảnh báo đúng (một người rà, không mù) |

Quy tắc cho nhóm mới: **mặc định không có điều kiện gạn** — phát hiện, gộp nếu có căn cứ, xếp ưu
tiên, giữ mọi ứng viên ở danh sách rà. Một điều kiện gạn chỉ được bật cho một nhóm sau khi có gói
bằng chứng ghim hash, bộ phản ví dụ, và một lượt đo theo giao thức được ghi trước khi quét. Tên G1
hay G3 không tự chuyển sang nhóm khác: cùng kỹ thuật trên nhóm khác là một điều kiện mới, có mã
riêng và phải được đo riêng.

### 5.7 Trạng thái và lỗi công cụ

- Mức độ hoàn tất được tính **theo nhóm**, trên các lượt chạy mà nhóm đó phụ thuộc. Lỗi của lượt chỉ
  phục vụ nhóm B không làm đổi kết quả của nhóm A so với khi quét riêng A.
- Lỗi của bước dùng chung (ví dụ `codeql-create`) ảnh hưởng mọi nhóm phụ thuộc, đúng như khi quét riêng:
  nhóm lệnh vẫn được đánh giá bằng cảnh báo của công cụ sàng lọc nhưng không gạn gì; nhóm đường dẫn
  không xếp hạng gì.
- Một nhóm có bộ xử lý ném lỗi (ví dụ rule lạ trong lượt pack CWE-22) được ghi là thất bại kèm lỗi;
  cảnh báo thô của nó vẫn nằm trong `findings.json`; các nhóm khác tiếp tục.
- Trạng thái lượt quét theo đúng quy tắc hiện có của `task._overall`, áp dụng trên trạng thái các nhóm.

## 6. Đặc tả bất biến

### 6.1 Bảo toàn cảnh báo gốc

| # | Bất biến | Kiểm bằng |
|---|---|---|
| B1 | Mỗi kết quả SARIF của lượt phát hiện xuất hiện đúng một lần trong `findings.json`, với `raw_result` và `reported_cwes` y nguyên | So số kết quả từng file SARIF với số cảnh báo theo lượt |
| B2 | Mỗi cảnh báo thuộc đúng một đơn vị của đúng một nhóm, hoặc đúng một đơn vị "chưa xác định nhóm" | Mở rộng `assert_finding_conservation` trên hợp các nhóm |
| B3 | `raw_id` duy nhất trong một ngôn ngữ của lượt quét | Kiểm khi ghép; trùng là lỗi, không tự đổi tên |
| B4 | Kết quả của bước bằng chứng thuần túy không bao giờ thành cảnh báo hay đơn vị | Như hiện nay (`evidence_findings` tách riêng) |
| B5 | Phân loại là bản ghi bổ sung theo `raw_id`; không ghi đè trường nào của cảnh báo | So `findings.json` trước và sau phân loại |
| B6 | Gạn chỉ đổi `disposition`; đơn vị, cảnh báo, bằng chứng và lý do vẫn còn | Như hiện nay |
| B7 | Nhóm thất bại không làm mất cảnh báo thô của nó | Kiểm thử lỗi công cụ |

### 6.2 Chống gộp nhầm CWE

- Bộ gộp và bộ đánh giá của một nhóm chỉ nhận cảnh báo đã định tuyến cho nhóm đó.
- Không đơn vị nào chứa cảnh báo của hai nhóm; không ứng viên nào chứa đơn vị của hai nhóm.
- Điều kiện gạn của nhóm W chỉ đọc cảnh báo và bằng chứng của W. Cảnh báo của nhóm khác ở cùng vị
  trí không chặn, cũng không kích hoạt việc gạn.
- Cảnh báo chưa xác định nhóm không được dùng làm "xác nhận độc lập" cho nhóm nào.

### 6.3 Thiếu bằng chứng

Nguyên tắc chung giữ nguyên: thiếu bằng chứng thì giữ; **vắng cảnh báo không phải là bằng chứng**.

| Tình huống | Hành động | Mã lý do |
|---|---|---|
| Lượt chạy mà nhóm phụ thuộc bị `partial` hoặc `failed` | Nhóm lệnh: không gạn gì. Nhóm đường dẫn: không xếp hạng gì (như profile hiện tại) | `run_incomplete` (đã có) |
| Bước bằng chứng thất bại | Điều kiện dùng bước đó không gạn | `evidence_step_failed` (đã có) |
| Truy vấn đối chứng không báo đúng cảnh báo này | Giữ | `evidence_baseline_does_not_report_this_alert` (đã có) |
| Công cụ khác khẳng định luồng mà không có vết | Giữ | `flow_claim_without_a_trace_to_check` (đã có) |
| Nhóm không có gói bằng chứng | Giữ mọi ứng viên | `no_refuting_evidence` (đã có) |
| Rule không khớp rule-claims | Mức `U` theo chính sách của nhóm | `classification_unresolved` (đã có) |
| Không định vị được sink | Đơn vị dự phòng, mức `U` | `unmapped` (đã có) |
| Không xác định được nhóm | Đơn vị riêng, mức `U`, luôn ở danh sách rà | `rule_not_claimed`, `definition_unverified`, `ambiguous_family` (mới, chỉ ở đường mới) |
| Truy vấn bằng chứng báo vị trí ngoài baseline | Nhóm thất bại, không xếp hạng | Lỗi của `assess_with_evidence` (đã có) |

### 6.4 Hành vi của bốn profile hiện tại

- Bốn manifest và mọi file chúng ghim không đổi một byte.
- Ở P1a, đường thực thi của bốn profile (`scan_language`, `scan_language_evidence`, `task.scan_snapshot`)
  không bị sửa; thay đổi duy nhất chạm tới mã chúng gọi là tham số bổ sung có giá trị mặc định ở
  `run_codeql_evidence`.
- Kiểm thử hồi quy "golden" ([mục 11](#11-kiểm-thử-bảo-đảm-không-phá-hành-vi-cũ)) phát hiện mọi thay
  đổi ngoài ý muốn ở đơn vị, đánh giá và bản ghi cảnh báo.
- Job CI `scan-parity` (CLI và API cho cùng kết quả trên `curling@0.2.0`) phải tiếp tục qua mà không
  sửa `experiments/run_pilot.py`.

## 7. Quyết định và lý do

| # | Quyết định | Lý do | Phương án bị loại |
|---|---|---|---|
| D1 | Phân loại bằng ba trường `reported_cwes`, `mapped_cwes`, `analysis_family`; có trạng thái chưa xác định nhóm | Một rule có thể mang nhiều CWE; nhãn của công cụ không đủ tin để định tuyến nhưng không được mất | Buộc mỗi rule đúng một CWE; lấy CWE từ `reported_cwes` |
| D2 | Chống gộp nhầm bằng định tuyến trước khi gộp; không đổi khóa đơn vị | Giữ nguyên `unit_id` đã dùng trong các đánh giá; không cần sửa `reconcile.py` (bị ghim) | `reconcile-v0.2` có nhóm trong khóa |
| D3 | Lượt quét ghép dựng từ các **profile đã ghim hiện có** | Mỗi nhóm chạy đúng cấu hình đã được đánh giá; không cần schema mới để chứng minh | Profile schema 2 ngay từ đầu |
| D4 | Bộ xử lý nhóm là vỏ mỏng gọi mã hiện có | Thay đổi ít nhất; nguyên tắc tương đương kiểm được | Giao diện nhiều hàm và di chuyển mã CWE-78 |
| D5 | Không có điều kiện gạn chung; nhóm mới mặc định chỉ phát hiện và giữ | Mỗi điều kiện gạn chỉ có căn cứ trên nhóm và dữ liệu nó đã được đo | G1/G3 thành quy tắc lõi cho mọi CWE |
| D6 | Một database CodeQL, mỗi pack một lượt phân tích có tên; phân biệt phát hiện và bằng chứng; ghi chi phí | Hai pack hiện có trùng tên; chi phí trích xuất là phần dùng chung được | Gộp mọi truy vấn vào một lệnh `analyze` |
| D7 | P1a chỉ thêm mã; không sửa file bị ghim bởi một bản đăng ký | Thực nghiệm lịch sử và bốn profile không bị ảnh hưởng theo cấu trúc, không cần "hợp thức hóa" | Tái cấu trúc `triage/*.py` và ghi vào `PIPELINE_CHANGES.json` |
| D8 | Mã mới đặt ở `app/workflows/scans/`, không ở `app/triage/` | Tập file `triage/*.py` mà `freeze.py` và `run_pilot.py` liệt kê không đổi | Gói con `app/triage/weaknesses/` |

**Thay đổi so với bản kế hoạch đầu** (đã bị rà và không được duyệt nguyên trạng):

| Bản đầu | Bản này | Vì sao |
|---|---|---|
| Mỗi rule khai đúng một `weakness` | Ba trường, nhiều CWE cho một rule, có trạng thái chưa xác định | Yêu cầu 1 của lượt rà |
| G1 và G3 là quy tắc gạn của lõi chung | Lõi chỉ có kỹ thuật thu thập/đối chiếu; điều kiện gạn theo nhóm | Yêu cầu 2 |
| P1 gồm 11 đầu việc liền mạch, có schema, DB, API, UI | P1a (chứng minh) rồi mới P1b (mở rộng) | Yêu cầu 3 |
| Tách ngữ nghĩa CWE-78 thành bộ xử lý nhiều hàm, đổi khóa đơn vị, vị từ mở rộng | Hoãn; bộ xử lý là vỏ mỏng | Đánh giá lại ở mục 4: không cần để chứng minh |
| Sửa `triage/*.py` tại chỗ và ghi `PIPELINE_CHANGES.json` | Không sửa file bị ghim ở P1a; không ghi tự động | Yêu cầu 5 |
| Bước bằng chứng thành danh sách trong `run_pipeline` | Một tham số tên lượt ở `run_codeql_evidence` | Đủ cho hai nhóm; không sửa `pipeline.py` |

## 8. Nghiên cứu đã đóng băng và quản lý phiên bản

1. **P1a không chạm** file nào bị ghim: không sửa `triage/*.py`, `scanners/semgrep.py`,
   `scanners/acquisition.py`, `workflows/scans/analysis.py`, không sửa gì dưới `experiments/`,
   `profiles/`, `rules/`, `tools/`. Do đó `experiments/tests/test_evaluation.py`,
   `test_research_freeze.py`, `test_product_pack.py` và `test_profile.py` phải qua **mà không sửa bất
   kỳ sổ đăng ký nào**; đây là một tiêu chí nghiệm thu của từng đầu việc.
2. **`PIPELINE_CHANGES.json` không được cập nhật tự động.** Sổ này ghi một thay đổi đã xảy ra với lý
   do cụ thể; nó không phải cách làm cho kiểm thử xanh. Nếu một đầu việc về sau (P1b-7) buộc phải sửa
   file bị ghim, trình tự là: (a) nêu file, hash đã đăng ký và lý do trong đề xuất; (b) chủ đề án
   quyết định; (c) kiểm thử golden chứng minh hành vi của các profile đã đăng ký không đổi; (d) bản
   ghi được viết tay trong cùng commit với thay đổi.
3. **Phiên bản.** Đường mới mang định danh riêng trong hiện vật của nó (ví dụ
   `composition_version: "family-composition-v0.1"`); nó không đổi `RECONCILIATION_VERSION`,
   `ADJUDICATION_VERSION`, `EVIDENCE_UNIT_VERSION` hay phiên bản chính sách nào. Một hành vi mới của
   nhóm đã có luôn là phiên bản mới với profile mới, không phải sửa phiên bản cũ.
4. **Tái lập thực nghiệm lịch sử.** Mỗi lượt chạy đã đăng ký ghi commit của nó (`configuration_commit`
   trong `run.json`, `HELD_OUT_GATE.json`); tái lập là checkout đúng commit đó, không phụ thuộc mã ở
   đầu nhánh. `FROZEN_CONFIGURATION_v0.3.json` là bản ghi của một lượt đã xong: không chạy lại
   `freeze.py write`.
5. **Tách nhánh.** Đề xuất triển khai P1a trên một nhánh mới tách từ commit chứa tài liệu này (ví dụ
   `feat/multi-cwe-core`), để `feat/cwe22-triage` tiếp tục là nhánh của hồ sơ đề án và thực nghiệm.
   Trước đó cần quyết định về commit `837c53d` chưa push (mục 2). Việc tạo nhánh và push do chủ đề
   án thực hiện hoặc yêu cầu.
6. **Dữ liệu.** Lượt quét tích hợp của P1a chỉ dùng dữ liệu phát triển đã xem; không quét
   `pairs-v1`, không quét lại nguồn của các đợt kiểm tra độc lập, không dùng nhãn nào. Kết quả của nó
   là kiểm chứng kỹ thuật, không phải số liệu đánh giá.

## 9. Kế hoạch P1a — chứng minh lõi đa CWE

Mỗi đầu việc là một commit qua được hook. Lệnh kiểm tra chung cho backend (từ `backend/`):
`uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest --cov`; cho
thực nghiệm: lệnh `unittest discover` trong [experiments/AGENTS.md](../../experiments/AGENTS.md).

### P1a-1 — Kiểm thử hồi quy golden cho bốn profile

- **Phạm vi:** chỉ kiểm thử. Chạy `scan_snapshot` với pipeline giả cho từng profile và kịch bản, so
  `units.json`, `assessments.json`, `findings.json` và các hàng đã lưu với file golden đã commit.
- **File:** `backend/tests/workflows/scans/test_legacy_golden.py` (mới),
  `backend/tests/golden/<profile>/<kịch bản>.json` (mới), bổ sung nhỏ ở
  `backend/tests/workflows/scans/fakes.py` nếu archive giả chưa tất định.
- **Kịch bản tối thiểu:** v0.1 (Python và JavaScript); v0.2 (Bandit, G1 gạn, G2 gạn, G3 gạn, bước
  bằng chứng lỗi, lượt quét `partial`); v0.3 (G4 gạn, locator v1); `path-traversal-v0.2` (một vị trí
  giữ, một vị trí hạ, lượt `partial` không xếp hạng).
- **Nghiệm thu:** golden sinh từ mã ở commit chưa có thay đổi ứng dụng nào; bộ kiểm thử qua; một
  thay đổi cố ý ở máy cục bộ (ví dụ đổi mức của một quyết định) làm kiểm thử đỏ và được ghi lại là đã
  thử; không file ứng dụng nào thay đổi.

### P1a-2 — Mô hình phân loại

- **Phạm vi:** hàm thuần túy tính bản ghi phân loại cho từng cảnh báo theo mục 5.3.
- **File:** `backend/app/workflows/scans/classification.py` (mới),
  `backend/tests/workflows/scans/test_classification.py` (mới).
- **Kiểm thử:** rule có nhiều CWE giữ đủ danh sách; `reported_cwes` dạng `cwe-078` không bị sửa; lượt
  chạy một thành viên → `pass_provenance`; lượt chạy hai thành viên với rule của đúng một bên →
  `pinned_rule_set`; rule không ai khai, sai hash, hai bên cùng khai → ba lý do chưa xác định; cảnh
  báo đầu vào không bị thay đổi.
- **Nghiệm thu:** các kiểm thử trên qua; golden P1a-1 không đổi.

### P1a-3 — Lượt phân tích CodeQL có tên trên database sẵn có

- **Phạm vi:** `run_codeql_evidence` nhận thêm `name` (mặc định `"codeql-evidence"`) quyết định tên
  bước, tên file SARIF và tiền tố `raw_id`.
- **File:** `backend/app/scanners/codeql.py`, `backend/tests/scanners/test_codeql.py`.
- **Kiểm thử:** lời gọi không truyền `name` cho đúng argv, tên file và `raw_id` như trước (các kiểm thử
  hiện có không sửa); với tên khác, hai lượt trên cùng database không ghi đè nhau và `raw_id` không trùng.
- **Nghiệm thu:** golden không đổi; đây là thay đổi duy nhất ở file ứng dụng hiện có trong P1a.

### P1a-4 — Bộ xử lý nhóm và lớp ghép

- **Phạm vi:** hai bộ xử lý vỏ mỏng (mục 5.4), xử lý cảnh báo chưa xác định nhóm, hàm ghép cho một
  ngôn ngữ: chạy pipeline của thành viên lệnh, chạy lượt pack của thành viên đường dẫn trên cùng
  database, phân loại, định tuyến, đánh giá từng nhóm, kiểm B1–B7, tính trạng thái theo nhóm, ghi hiện vật.
- **File:** `backend/app/workflows/scans/families.py` (mới),
  `backend/tests/workflows/scans/test_families.py` (mới), fixture nguồn tổng hợp trong thư mục kiểm thử.
- **Ghi chú (đã đổi khi triển khai):** bản kế hoạch định gọi tên riêng tư
  `analysis._assess_pipeline`. Cách đã làm đơn giản hơn và không cần tên riêng tư nào: lớp ghép gọi
  thẳng hai hàm công khai `scan_language` và `scan_language_evidence`, và truyền cho mỗi hàm một
  `run_pipeline_fn` phục vụ kết quả từ lần chạy công cụ dùng chung. Mỗi nhóm vì thế chạy đúng
  đường mã của profile đơn, kể cả phần ghi `run.json`, `units.json`, `assessments.json`.
- **Kiểm thử:** toàn bộ ma trận mức A ở [mục 11.2](#112-kiểm-thử-tích-hợp-của-lượt-quét-ghép).
- **Nghiệm thu:** ma trận qua; golden không đổi; kiểm thử thực nghiệm qua mà không sửa sổ đăng ký.

### P1a-5 — Công cụ dòng lệnh phát triển cho lượt quét ghép

- **Phạm vi:** một CLI chạy trong image worker, không dùng cơ sở dữ liệu hay API: nhận một manifest
  nguồn đã ghim, danh sách thành viên và chế độ `composite` hoặc `separate`; ghi hiện vật vào thư mục
  đầu ra; có lệnh so sánh sinh `comparison.json` theo nguyên tắc tương đương.
- **File:** `backend/scripts/scan_families.py` (mới), kiểm thử trong `backend/tests/test_scripts.py`
  hoặc file mới cạnh đó.
- **Nghiệm thu:** chạy được với pipeline giả trong kiểm thử; chế độ `separate` đi qua đúng
  `scan_language` và `scan_language_evidence` hiện có; đầu ra không chứa mã nguồn được quét.

### P1a-6 — Lượt quét tích hợp thật trên dữ liệu phát triển

- **Phạm vi:** ba lượt trên cùng một snapshot Python có cả hai nhóm: riêng nhóm lệnh, riêng nhóm đường
  dẫn, và ghép. Cần chủ đề án đồng ý trước khi chạy.
- **Snapshot đề xuất:** OWASP BenchmarkPython ở commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`
  (manifest [owasp-benchmarkpython-cwe78-v01.json](../../experiments/cases/owasp-benchmarkpython-cwe78-v01.json),
  `split: development`; đã được dùng làm dữ liệu phát triển cho cả CWE-78 và CWE-22).
- **Thành viên:** `command-injection-v0.3` (Python) và `path-traversal-v0.2`.
- **Ghi nhận:** `comparison.json`, bảng thời gian từng bước (create, từng lượt analyze, tổng; ghép so
  với tổng hai lượt riêng), lệnh đã chạy và kết quả vào [validation.md](../validation.md).
- **Nghiệm thu:**
  1. mỗi nhóm trong lượt ghép bằng lượt riêng của nó, chỉ khác đúng danh sách ở mục 5.1;
  2. B1–B7 đúng; số đơn vị chứa cảnh báo của hai nhóm bằng 0;
  3. chính sách của mỗi nhóm đúng là chính sách đã ghim của nó (hash khớp);
  4. có số đo chi phí thật, kể cả khi lượt ghép không nhanh hơn;
  5. mọi sai lệch được ghi lại nguyên trạng, không quét lại để "sửa" kết quả.

**Cổng P1a → P1b:** P1a-1 đến P1a-6 đạt và chủ đề án xác nhận. Nếu nguyên tắc tương đương không giữ
được, dừng ở đây và xem lại kiến trúc trước khi đụng tới schema, lưu trữ hay API.

## 10. Kế hoạch P1b — chỉ mở sau khi P1a đạt

Phạm vi và tiêu chí ở mức phác; mỗi đầu việc được viết chi tiết khi mở.

| # | Đầu việc | Phạm vi | Tiêu chí nghiệm thu |
|---|---|---|---|
| P1b-1 | Profile ghép (schema 2) | Manifest mới ghim **manifest của các thành viên** theo hash; loader, `scripts/check_worker.py`, `core/config.py` | Manifest cũ nạp như trước (kiểm thử `test_profile.py` hiện có không sửa); profile ghép sai hash bị từ chối |
| P1b-2 | Lưu trữ | Migration `0008`: cột nhóm ở `location_units`; bản ghi phân loại của cảnh báo; đọc kết quả của lượt quét có nhiều phiên bản đơn vị/chính sách (hiện `service._results` lọc theo một cặp phiên bản của lượt quét) | Lượt quét cũ đọc ra như trước; `alembic check` và vòng downgrade → upgrade qua |
| P1b-3 | Worker | `scan_snapshot` chạy profile ghép; lượt phân tích bổ sung thành `tool_runs`; ngân sách thời gian tính đủ mọi bước (quan sát 3 ở mục 3.6) | Kiểm thử giới hạn thời gian bao mọi profile; golden không đổi |
| P1b-4 | API và báo cáo | Trường và bộ lọc nhóm ở đơn vị; phân loại ở cảnh báo; báo cáo trước–sau theo nhóm; SARIF mang nhóm; `ScanCreate.profile` | `frontend/openapi.json` và kiểu sinh ra đi cùng commit; phản hồi của lượt quét cũ không đổi dạng |
| P1b-5 | Giao diện | Chọn profile ghép; cột và bộ lọc nhóm; khối chi tiết theo nhóm (`shell_state` chỉ cho nhóm lệnh) | `npm run check` qua; kiểm thử E2E với API giả cho lượt quét hai nhóm |
| P1b-6 | Hiệu năng | Chỉ dựa trên số đo của P1a-6: song song các lượt phân tích, giới hạn tài nguyên | Có số đo trước và sau; kết quả từng nhóm không đổi |
| P1b-7 | Hợp nhất đường cũ (tùy chọn) | Cho profile đơn đi qua lớp ghép như lượt ghép một thành viên; bỏ rẽ nhánh ở `task.py`. Chạm `analysis.py` (bị ghim) | Theo trình tự ở mục 8.2; golden không đổi; chỉ làm khi chủ đề án quyết định |
| P1b-8 | Tài liệu sống | `architecture.md`, `backend/AGENTS.md`, `README.md`, `research.md`, `validation.md` | Mô tả đúng trạng thái sau thay đổi |

## 11. Kiểm thử bảo đảm không phá hành vi cũ

### 11.1 Lưới an toàn cho bốn profile

| Lớp | Kiểm thử | Phát hiện |
|---|---|---|
| Golden theo profile | `test_legacy_golden.py` (P1a-1) | Mọi thay đổi ở `unit_id`, khóa ứng viên, mức, `decision_id`, lý do, `disposition`, bản ghi gạn, phiên bản, hàng cảnh báo |
| Kiểm thử hiện có của lõi | `backend/tests/triage/*`, `backend/tests/scanners/*`, `backend/tests/workflows/scans/test_task.py` | Hồi quy ở từng thành phần; không sửa kiểm thử nào để "cho qua" |
| Sổ đăng ký nghiên cứu | `experiments/tests/test_evaluation.py`, `test_research_freeze.py`, `test_product_pack.py`, `test_profile.py` | File bị ghim đổi byte hoặc đổi chỗ |
| CLI nghiên cứu | `experiments/tests/test_runner.py` | Chữ ký và đầu ra của lõi dùng chung |
| Tương đương CLI–API | Job CI `scan-parity` | Lệch giữa hai đường trên công cụ thật |
| Kiến trúc | `backend/tests/test_architecture.py` | Mã mới phá quy tắc phân tầng (`triage` và `scanners` chỉ dùng thư viện chuẩn) |

Quy tắc: nếu một thay đổi làm golden khác đi, thay đổi đó hoặc là lỗi, hoặc phải được giải thích
trong commit và golden được cập nhật **trong cùng commit** với lý do; không cập nhật golden hàng loạt.

### 11.2 Kiểm thử tích hợp của lượt quét ghép

Hai mức. Mức A chạy trong CI với đầu ra công cụ giả; mức B là lượt quét thật của P1a-6.

**Mức A — fixture tổng hợp có hai nhóm** (ghi rõ là dữ liệu kiểm thử tổng hợp):

| # | Tình huống | Khẳng định |
|---|---|---|
| A1 | Nguồn có sink lệnh và sink đường dẫn ở các lời gọi khác nhau | Mỗi nhóm bằng lượt riêng của nó (trừ danh sách ở mục 5.1) |
| A2 | Cảnh báo CWE-22 nằm **bên trong** vùng của một lời gọi lệnh (`os.system("cat " + open(p).read())`) | Cảnh báo CWE-22 ở đơn vị của nhóm đường dẫn; đơn vị của `os.system` chỉ chứa cảnh báo nhóm lệnh |
| A3 | Hai cảnh báo khác nhóm ở đúng cùng một vùng mã | Hai đơn vị, hai ứng viên, hai chính sách |
| A4 | Bảo toàn | B1–B7; tổng cảnh báo theo nhóm cộng "chưa xác định" bằng tổng cảnh báo |
| A5 | Chính sách riêng | Nhóm lệnh mang `decision_id` và hash của `priority-v0.2`; nhóm đường dẫn mang `EV_KEPT_NO_PROOF` / `EV_HIDDEN_BY_EVIDENCE` |
| A6 | Gạn không lan nhóm | Bằng chứng của nhóm đường dẫn không làm đổi `disposition` của ứng viên nhóm lệnh và ngược lại |
| A7 | Lượt pack CWE-22 thất bại | Nhóm đường dẫn không xếp hạng gì; nhóm lệnh giống hệt lượt riêng; trạng thái chung `partial` |
| A8 | `codeql-create` thất bại | Nhóm lệnh chỉ còn cảnh báo sàng lọc, không gạn; nhóm đường dẫn không có đơn vị; cảnh báo thô còn đủ |
| A9 | Bước bằng chứng nhóm lệnh thất bại | `evidence_step_failed` ở nhóm lệnh; nhóm đường dẫn không đổi |
| A10 | Lượt pack CWE-22 trả về rule lạ | Nhóm đường dẫn thất bại kèm lỗi; nhóm lệnh tiếp tục; cảnh báo thô còn trong `findings.json` |
| A11 | Lượt chạy phục vụ hai thành viên, rule không ai khai / hai bên cùng khai / sai hash | Đơn vị "chưa xác định nhóm", mức `U`, `review`, đủ `reported_cwes` và `mapped_cwes`, không gộp với nhóm nào |
| A12 | Các thành viên khác phiên bản CodeQL | Lượt ghép từ chối chạy, nêu rõ lý do |

**Mức B — một snapshot phát triển, công cụ thật:** ba lượt và `comparison.json` như P1a-6.

## 12. Chưa nên triển khai

Mỗi mục kèm điều kiện mở lại, để không bị làm "tiện tay".

| Việc | Vì sao chưa | Điều kiện mở lại |
|---|---|---|
| Thêm CWE-89, CWE-79, CWE-918; CWE-22 cho JS/TS | Ngoài phạm vi; chưa có lõi đã chứng minh | P1a và P1b đạt; mỗi nhóm một giao thức riêng |
| Giao diện bộ xử lý nhiều hàm (định vị sink, vai trò, điểm cuối, vị từ) và tách mã CWE-78 khỏi `reconcile.py`, `evidence.py`, `adjudicate.py` | Chưa có nhóm thứ hai cần bộ gộp; sửa file bị ghim | Nhóm đầu tiên cần gộp cảnh báo của nhiều công cụ theo sink |
| Bỏ `_CODEQL_RULES` và `cwe78_candidate` viết cứng | Chỉ sai khi nhóm khác đi qua `assess.py`/`claims.py` | Như trên |
| Nhóm trong khóa đơn vị (`reconcile-v0.2`) | Định tuyến đã đủ; đổi khóa làm lệch `unit_id` | Khi một bộ gộp phải nhận cảnh báo của nhiều nhóm |
| Vị từ chính sách mở rộng | Mỗi nhóm đang có chính sách riêng | Khi nhóm mới cần vị từ ngoài mười vị từ hiện có |
| Điều kiện gạn cho nhóm mới; G1/G3 dùng chung | Chưa có gói bằng chứng và số đo cho nhóm đó | Gói bằng chứng ghim hash, phản ví dụ, giao thức ghi trước khi quét |
| Rule-claims có trường `analysis_family`; Semgrep chạy luật của nhiều nhóm trong một lượt | P1a không có lượt chạy phục vụ nhiều thành viên | Khi một công cụ phải chạy luật của hai nhóm |
| Gộp truy vấn của nhiều pack vào một lệnh `analyze` | Hai pack trùng tên; chưa có số đo cho thấy cần | Số đo P1a-6 cho thấy chi phí analyze là nút thắt |
| Phân xử nhóm mơ hồ bằng vị trí sink | Thêm suy luận ở chỗ đang cần sự chắc chắn | Có ca thật lặp lại ở trạng thái `ambiguous_family` |
| Chuẩn hóa `reported_cwes` tại chỗ | Trường này là nhãn nguyên bản | Không mở; nếu cần, thêm trường hiển thị riêng |
| Nới CHECK `argument_role`; sửa `LOCATOR_VERSION`; sửa `SCANNER_STEPS` | Không cần cho P1a | P1b-2, P1b-3 hoặc nhóm có vai trò mới |
| Profile schema 2, cột DB, API, giao diện, song song hóa | Thuộc P1b | Cổng P1a → P1b |
| Sửa `experiments/run_pilot.py`, hiện vật, nhãn, giao thức, sổ đăng ký | Đã khóa hoặc là hồ sơ lịch sử | Không mở trong chương trình này |
| Quét dữ liệu mới hoặc held-out | Không có giao thức | Giao thức được commit trước khi quét |

## 13. Rủi ro

1. **Trôi hành vi của profile cũ và của các đánh giá đã đăng ký.** Giảm bằng: P1a chỉ thêm mã; golden
   trước khi sửa; không chạm file bị ghim; `scan-parity`. Rủi ro tăng lại ở P1b-7, vì vậy đầu việc đó
   là tùy chọn và cần quyết định riêng.
2. **Định tuyến sai nhóm hoặc gộp nhầm.** Hôm nay không có lớp nào ngăn một cảnh báo của CWE khác rơi
   vào bộ gộp lệnh. Giảm bằng: định tuyến theo lượt chạy và rule đã ghim, trạng thái chưa xác định,
   kiểm thử A2, A3, A11. Rủi ro còn lại xuất hiện khi một lượt chạy phục vụ nhiều nhóm (chưa có ở P1a).
3. **Kiến trúc mở rộng được nhưng nhóm mới không có giá trị thẩm định.** Trên mã thật pack CWE-22
   mới loại được khoảng 9% cảnh báo sai; JS/TS chưa có gói bằng chứng CodeQL; 89, 79, 918 chưa có bộ
   định vị, chính sách hay bằng chứng nào; tập held-out của CWE-78 đã dùng hết. Mặc định "chỉ phát
   hiện và giữ" là cách nói thật về điều này, nhưng cũng nghĩa là mỗi nhóm mới là một khối lượng
   nghiên cứu riêng.

Rủi ro nhỏ hơn: chi phí thời gian (nhiều lượt analyze; ngân sách Celery hiện đã thiếu hai bước); khác
biệt số luồng khi tạo database giữa lượt ghép và lượt riêng (xem mục 14).

## 14. Điểm chưa xác minh

Máy phát triển này chỉ có Docker; Semgrep, CodeQL và Bandit nằm trong image worker và chưa được chạy
cho tài liệu này.

- Lượt pack `path-traversal-v0.2` trên database do thành viên lệnh tạo (`jobs: 1`) có cho đúng kết quả
  như database do profile CWE-22 tự tạo (`jobs: 2`) hay không. P1a-6 kiểm điều này; nếu khác, đó là
  một phát hiện phải ghi lại, không phải thứ để điều chỉnh cho khớp.
- Hai pack trùng tên có gây xung đột bộ nhớ đệm khi chạy lần lượt trên cùng database hay không.
  `run_codeql_evidence` đã dùng `--rerun` vì lý do này; chưa đo với ba lượt.
- Đường dẫn và hash của các truy vấn upstream cho CWE-22, 89, 79, 918 trong `python-queries` 1.8.11 và
  `javascript-queries` 2.4.6. Không cần cho P1.
- Archive giả trong `backend/tests/workflows/scans/fakes.py` có tất định hay không (header gzip có thể
  mang thời gian). P1a-1 xác định và xử lý trong mã kiểm thử.
- Chưa chạy bộ kiểm thử nào cho tài liệu này vì không sửa mã.

## 15. Đầu việc đầu tiên sẵn sàng triển khai

**P1a-1 — kiểm thử hồi quy golden cho bốn profile hiện tại.** Chỉ thêm file dưới `backend/tests/`,
không phụ thuộc quyết định nào còn mở, không chạm file bị ghim, và là điều kiện để mọi đầu việc sau
có thể khẳng định "không đổi hành vi cũ". Bước nhỏ nhất bên trong nó: một kịch bản golden cho
`path-traversal-v0.2` (một vị trí giữ, một vị trí hạ) dựa trên `fake_evidence_pipeline` đã có.

> Mục 14 và 15 là trạng thái lúc viết thiết kế. Sau khi P1a được triển khai, xem mục 16: câu hỏi
> đầu tiên của mục 14 đã có câu trả lời trên một snapshot, và đầu việc tiếp theo nằm ở mục 16.7.

## 16. Trạng thái P1a (2026-11-15)

P1a-1 đến P1a-6 được làm trên HEAD `837c53d` và commit vào nhánh `feat/multi-cwe-core` (mục 16.6).
**Chưa push.** Không file nào dưới `experiments/`, `profiles/`, `rules/`, `tools/` hay
`frontend/` thay đổi; không sổ đăng ký nào bị sửa.

### 16.1 Mã đã thêm

| File | Nội dung |
|---|---|
| `backend/app/workflows/scans/classification.py` (mới) | Bản ghi phân loại ba trường cho từng cảnh báo; quy tắc định tuyến; ba lý do "chưa xác định" |
| `backend/app/workflows/scans/families.py` (mới) | `compose`, `scan_language_families`, `check_conservation`; cảnh báo chưa xác định nhóm thành đơn vị riêng ở mức `U` |
| `backend/scripts/scan_families.py` (mới) | CLI phát triển: `run --mode composite` hoặc `separate`, và `compare` |
| `backend/app/scanners/codeql.py` | `run_codeql_evidence(name=...)`, mặc định như cũ. Thay đổi duy nhất ở file ứng dụng đã có |
| `backend/tests/workflows/scans/test_legacy_golden.py`, `backend/tests/golden/legacy/*.json` | 15 kịch bản golden cho bốn profile |
| `backend/tests/workflows/scans/test_classification.py`, `test_families.py`, `backend/tests/test_scan_families_script.py`, bổ sung ở `backend/tests/scanners/test_codeql.py` | Kiểm thử của phần mới |

Đúng như mục 4 dự kiến, `reconcile.py`, `evidence.py`, `policy.py`, `adjudicate.py`,
`safety_evidence.py`, `analysis.py`, `task.py`, các loader profile, bảng dữ liệu và API không đổi.

### 16.2 Khác với kế hoạch

1. Bộ xử lý nhóm không gọi `_assess_pipeline`; lớp ghép cấp kết quả công cụ cho chính
   `scan_language` và `scan_language_evidence` (ghi chú ở P1a-4).
2. Bộ so sánh phải gác lại thêm hai chi tiết chỉ ghi nơi công cụ chạy (hai dòng cuối bảng ở mục
   5.1). Lần so sánh đầu tiên của lượt quét thật trả `equivalent: false` vì lý do này; kết quả đó
   được giữ nguyên ở `run-01/comparison.json`. Chỉ bộ so sánh được sửa, mã quét không đổi, và phép
   so sánh lại chạy trên đúng các đầu ra đã lưu (`run-01/comparison-after-fix.json`).
3. Golden có 15 kịch bản thay vì danh sách ở P1a-1: thêm kịch bản "một lời gọi, ba đơn vị, một ứng
   viên" sau khi phép thử đột biến cho thấy bộ golden ban đầu không phát hiện việc đổi thứ tự mức.

### 16.3 Kiểm thử hồi quy và baseline

Chạy trên Windows, Python 3.12 qua `uv`, SQLite trong bộ nhớ; riêng bộ kiểm thử backend được chạy
thêm trong Docker trên PostgreSQL (`docker compose --profile test run --build --rm test`): 542 qua,
độ phủ 95,41%. Chưa chạy hook, chưa chạy CI.

| Kiểm tra | Baseline (HEAD, trước khi sửa) | Sau P1a |
|---|---|---|
| `uv run pytest --cov` (backend) | 484 qua, 2 bỏ qua | 540 qua, 2 bỏ qua; độ phủ 95,28% |
| `uv run ruff check .`, `ruff format`, `uv run mypy` | — | Sạch (137 file) |
| Bản xuất nguyên trạng của HEAD (`git archive HEAD`, ngoài working tree) | 484 qua, 2 bỏ qua | Cả 486 kiểm thử baseline còn nguyên và cùng kết quả sau P1a; 56 kiểm thử mới đều qua |
| Golden, 15 kịch bản | Sinh từ mã chưa sửa; chạy trên bản xuất nguyên trạng của HEAD (chỉ thêm file kiểm thử golden và file golden): 16/16 kiểm thử qua | 16/16 qua, không file golden nào đổi |
| Phép thử đột biến trên golden (không sửa file nào) | — | Đổi mã quyết định: 1 kiểm thử đỏ; đảo thứ tự mức: 1 đỏ; đổi phiên bản gạn: 12 đỏ |
| Kiểm thử thực nghiệm (`unittest discover`) | — | 153 qua, không sửa sổ đăng ký hay file bị ghim |

Ma trận mức A của mục 11.2 nằm trong `test_families.py`: tương đương với quét riêng (A1), cảnh báo
CWE-22 nằm trong lời gọi lệnh (A2), hai nhóm trên cùng vùng mã (A3), bảo toàn (A4), chính sách riêng
(A5), bằng chứng không lan nhóm (A6), lượt pack CWE-22 hỏng hoặc chạy dở (A7), database hỏng (A8),
bước bằng chứng nhóm lệnh hỏng (A9), rule lạ (A10), cảnh báo chưa xác định nhóm (A11), thành viên
không ghép được (A12), và ngôn ngữ chỉ một thành viên có cấu hình.

### 16.4 Lượt quét thật trên dữ liệu phát triển

- **Snapshot:** OWASP BenchmarkPython, commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`, archive
  SHA-256 `0defda4cce2ea7675fbeae5b059b4d7cca7d49232529367133feb1adfb529096` (khớp manifest
  `experiments/cases/owasp-benchmarkpython-cwe78-v01.json`, `split: development`). Chỉ quét Python.
- **Thành viên:** `command-injection-v0.3` (manifest `1b3b824a…`) và `path-traversal-v0.2`
  (`65f9c800…`).
- **Môi trường:** image `security-triage-worker:latest` đã dựng sẵn, với `backend/` của working tree
  gắn chỉ-đọc vào `/app`; `scripts.check_worker` báo đúng hash bốn profile và Semgrep 1.178.0, CodeQL
  2.27.1, Bandit 1.9.4, ESLint 10.15.0; `SCANNER_WORKERS` mặc định (2).
- **Ba lượt, mỗi lượt một container mới:** `run-01` quét riêng trước rồi quét ghép; `run-02` đảo
  thứ tự; `run-03` lặp lại thứ tự của `run-01` với công cụ đã đóng băng và tiêu chí ghi trước. Đầu ra
  ở `artifacts/multi-cwe-p1a/` (không theo dõi bởi Git).

| | Nhóm lệnh | Nhóm đường dẫn |
|---|---|---|
| Cảnh báo | 51 (Semgrep 18, Bandit 20, CodeQL 13) | 188 (125 của truy vấn đối chứng, 63 của truy vấn bằng chứng) |
| Đơn vị / ứng viên | 24 / 20 | 125 / 125 |
| Mức | P1 9, P2 4, P3 11 | P1 63, P4 62 |
| Đã gạn | 2 đơn vị (một theo G1; một theo G3 và G1) | 62 (truy vấn bằng chứng không còn báo) |
| Giữ, kèm lý do | 15 `evidence_query_still_reports_flow`, 7 `no_refuting_evidence` | 63 `evidence_query_still_reports_flow` |
| Chính sách | `command-injection-priority` 0.2, hash `58718192…` | `cwe22-safety-evidence` 0.2, hash `8c7a6f77…` |
| Ghép so với riêng, cả hai lượt | Đơn vị và đánh giá bằng nhau | Đơn vị và đánh giá bằng nhau |

Kết quả theo tiêu chí nghiệm thu của P1a-6:

1. **Tương đương:** cả hai lượt, mỗi nhóm của lượt ghép bằng lượt quét riêng của nó. Khác biệt khi so
   từng byte: 18 cảnh báo Semgrep khác tiền tố mã rule; 17 (lượt 1) và 8 (lượt 2) cảnh báo CodeQL
   khác chỉ số artifact; thứ tự kết quả của CodeQL giữa hai lần chạy cũng khác, nên cảnh báo được
   khớp theo nội dung chứ không theo số thứ tự.
   Vì bộ so sánh của dự án đã bị sửa sau khi thấy kết quả đầu, phép tương đương còn được kiểm bằng
   một kịch bản độc lập không dùng mã so sánh đó, liệt kê từng giá trị khác nhau trong đầu ra đã lưu
   của cả hai lượt: `units.json` của nhóm lệnh giống nhau từng byte; `assessments.json` của nhóm lệnh
   khác đúng 18 giá trị, tất cả là mã rule Semgrep cùng tên khác tiền tố thư mục; đơn vị và đánh giá
   của nhóm đường dẫn chỉ khác ở `raw_id` (tiền tố lượt và số thứ tự); `raw_result` chỉ khác ở chỉ
   số artifact của SARIF. Không có khác biệt nào ngoài ba loại này; mức, mã quyết định, `disposition`,
   quy tắc gạn, lý do giữ, hash chính sách và câu lý do giống nhau ở mọi đơn vị.
   **Lượt thứ ba với tiêu chí ghi trước** (`run-03`): hash của bộ so sánh, của mã lượt ghép và tiêu
   chí đạt được ghi vào `artifacts/multi-cwe-p1a/run-03-CRITERIA.json` trước khi container khởi động;
   hash đo trong container khớp bản ghi; bộ so sánh được gọi đúng một lần. Kết luận đầu tiên của nó:
   `equivalent: true`, cả hai nhóm `equal: true`, cùng số liệu như hai lượt trước (51 và 188 cảnh báo,
   24 và 125 đơn vị, 2 và 62 đã gạn), mọi điều kiện bảo toàn đạt, 0 đơn vị bị gạn thiếu bằng chứng.
   Kịch bản độc lập cũng không thấy khác biệt nào ngoài ba loại đã nêu. Thời gian: lượt ghép 184,9 s
   (chạy sau), hai lượt riêng 383,0 s (chạy trước).
2. **Bảo toàn và không gộp nhầm:** 239/239 cảnh báo được phân loại, mỗi cảnh báo nằm trong đúng một
   đơn vị; 0 đơn vị chứa cảnh báo của hai nhóm; 0 kết quả bằng chứng thuần túy thành cảnh báo; nhãn
   `reported_cwes` giữ nguyên dạng công cụ viết (`cwe-078`, `cwe-088`; `CWE-22` cùng `cwe-22`).
3. **Không gạn khi thiếu bằng chứng:** 0 đơn vị đã gạn thiếu tên quy tắc hoặc thiếu bản ghi bằng
   chứng; mọi đơn vị không có bằng chứng bác bỏ đều ở danh sách rà.
4. **Database dùng chung:** lượt pack CWE-22 trên database do thành viên lệnh tạo (`jobs: 1`) cho
   đúng 188 cảnh báo và 125 đơn vị như database riêng (`jobs: 2`) — trên snapshot này.
5. **Chi phí** (mỗi số là một lần đo, cùng một máy):

   | | Lượt ghép | Hai lượt riêng cộng lại | Tạo database |
   |---|---:|---:|---|
   | Chạy trước trong container (bộ đệm nguội) | 265,1 s | 385,5 s | 1 lần 104,5 s so với 2 lần 213,5 s |
   | Chạy sau trong container (bộ đệm ấm) | 184,7 s | 312,1 s | 1 lần 103,1 s so với 2 lần 220,0 s |

   Phần tiết kiệm (khoảng 120–127 giây) gần bằng một lần tạo database. Thứ tự chạy ảnh hưởng mạnh
   tới các bước analyze (ví dụ lượt pack CWE-22: 37,8 s khi chạy trước, 13,4 s khi chạy sau), nên
   không được so lượt ghép của một container với lượt riêng của cùng container đó.

### 16.5 Điều lượt quét thật **không** chứng minh

- **Tình huống gộp nhầm không xuất hiện trong dữ liệu này:** BenchmarkPython không có file nào có
  cảnh báo của cả hai nhóm (0 file chung, 0 cảnh báo CWE-22 nằm trong một lời gọi lệnh). Việc chống
  gộp nhầm vì vậy chỉ được kiểm bằng fixture tổng hợp (A2, A3), nơi cũng có một kiểm thử cho thấy bộ
  gộp lệnh sẽ nuốt cảnh báo CWE-22 nếu nhận nó.
- **Không có cảnh báo chưa xác định nhóm, không có lỗi công cụ** trong lượt thật; các nhánh đó chỉ
  có kiểm thử (A7–A11).
- Đây là dữ liệu phát triển tổng hợp, một snapshot, chỉ Python. Không có nhãn nào được dùng; các số
  trên không phải số liệu đánh giá hiệu quả gạn.
- JavaScript/TypeScript của lượt ghép chỉ có kiểm thử với công cụ giả (thành viên đường dẫn không
  có cấu hình JS).

### 16.6 Quyết định của chủ đề án (2026-11-15)

Sáu đầu việc P1a-1 đến P1a-6 đã xong và đạt tiêu chí nghiệm thu của chúng. Sau khi xem kết quả,
chủ đề án quyết định:

- **Cổng P1a → P1b: xác nhận P1a đạt.** P1b vẫn chưa bắt đầu và chỉ bắt đầu khi được yêu cầu riêng.
- **Commit trên nhánh mới `feat/multi-cwe-core`**, tách từ `837c53d`, mỗi đầu việc một commit và
  một commit tài liệu; **không push**. `feat/cwe22-triage` giữ nguyên là nhánh hồ sơ đề án.

Hook pre-push và CI chưa chạy vì chưa push.

### 16.7 Đầu việc tiếp theo

**P1b-1 — profile ghép (schema 2):** một manifest ghim manifest của các thành viên theo hash, để
lượt quét ghép có định danh và hash riêng như bốn profile hiện tại. P1b đã được làm sau đó; xem
mục 17.

## 17. Trạng thái P1b (2026-11-15)

P1b tích hợp lõi của P1a vào ứng dụng web. Làm trên `e8bf32a` và, theo quyết định của chủ đề án,
commit vào `feat/multi-cwe-core` tách theo đầu việc; **chưa push**. **Chủ đề án chấp nhận P1b
ngày 2026-11-15, kèm các giới hạn ở mục 17.5.** Lần rà trước đó trong ngày chủ đề án đánh giá chưa
đạt vì chưa có dự án thật nào có hai nhóm trong cùng một file; quyết định chấp nhận được đưa ra
sau lượt quét bổ sung theo yêu cầu đó (mục 17.4, điểm 10). Không file nào dưới `experiments/`,
`rules/`, `tools/` hay bốn thư mục profile cũ thay đổi; logic G1–G4 và điều kiện an toàn của pack
v0.2 không đổi.

### 17.1 Đã làm theo từng đầu việc

| # | Kết quả | File chính |
|---|---|---|
| P1b-1 | Profile ghép `multi-cwe-v0.1` (`"kind": "composite"`, schema 2) ghim manifest của `command-injection-v0.3` và `path-traversal-v0.2` cùng đặc tả; loader kiểm hash rồi nạp từng thành viên bằng loader của chính nó; worker từ chối khởi động nếu profile ghép khai nhóm mà mã không xử lý | `profiles/multi-cwe-v0.1/`, `backend/app/scanners/profile.py`, `backend/scripts/check_worker.py`, `backend/app/core/config.py` |
| P1b-2 | Migration `0008`: cột `location_units.analysis_family` (cho phép rỗng). Phân loại của cảnh báo lưu ở `findings.evidence.classification`, cạnh nhãn gốc. Đọc kết quả của lượt quét ghép theo `scan_id`, vì mỗi nhóm mang phiên bản riêng | `backend/migrations/versions/0008_unit_analysis_family.py`, `features/triage/models.py`, `workflows/scans/persist.py`, `results.py` |
| P1b-3 | `scan_snapshot` chạy profile ghép; lượt `codeql-path-traversal` thành `tool_run` riêng; giới hạn thời gian tính đủ mọi bước kể cả bước bằng chứng (`worst_case_seconds`), sửa luôn quan sát 3 của mục 3.6 | `workflows/scans/task.py`, `families.py` |
| P1b-4 | API: `families` ở lượt quét; `analysis_family`, `cwe`, `evidence_state`, `kept_because` ở đơn vị; bộ lọc `family`; `mapped_cwes` và nhóm ở từng cảnh báo; báo cáo theo nhóm; SARIF mang nhóm và hai loại nhãn CWE | `workflows/scans/schemas.py`, `service.py`, `report.py`, `router.py`, `frontend/openapi.json` |
| P1b-5 | Giao diện: chọn profile đa CWE; bảng nhóm CWE với trạng thái lượt chạy và bước bằng chứng; lọc theo nhóm qua URL; cột trạng thái bằng chứng; chi tiết đơn vị và báo cáo theo nhóm | `frontend/src/features/scans/`, `frontend/src/app/routes/scans/` |
| P1b-6 | Không tối ưu gì: số đo cho thấy chưa có nút thắt cần xử lý (mục 17.4) | — |
| P1b-7 | **Không làm** (tùy chọn): profile đơn vẫn đi đường cũ, `analysis.py` không đổi | — |
| P1b-8 | `architecture.md`, `README.md` (hướng dẫn sử dụng), hai `AGENTS.md`, `validation.md`, tài liệu này | — |

**Khác với thiết kế ban đầu của P1b:** lớp ghép giờ bảo đảm *mọi* cảnh báo nằm trong đúng một đơn
vị. Ở P1a, cảnh báo của một nhóm chạy dở hoặc thất bại chỉ nằm trong `findings.json` ("unranked").
Trong ứng dụng, như thế chúng sẽ không hiện ở danh sách rà và không vào SARIF. Vì vậy lớp ghép tạo
đơn vị `F10_FAMILY_NOT_RANKED` cho chúng (mức U, luôn ở danh sách rà, không bao giờ gạn). Kết quả
của chính thành viên không đổi, nên nguyên tắc tương đương ở mục 5.1 vẫn giữ. Profile đơn giữ hành
vi cũ: lượt `path-traversal-v0.2` chạy dở vẫn không tạo đơn vị nào.

### 17.2 Ba trạng thái tách biệt

| Thông tin | Trường | Giá trị |
|---|---|---|
| Lượt quét và lượt chạy của từng nhóm | `status` của lượt quét; `families[].runs[].status`; `evidence_steps` | `completed`, `partial`, `failed` |
| Bằng chứng của từng đơn vị | `evidence_state` | `refuted`, `not_refuted`, `insufficient`, `unavailable`, `not_applicable`, `not_assessed` |
| Quyết định gạn | `disposition`, `filter_rule`, `kept_because` | `review`, `filtered` |

Chỉ `refuted` dẫn tới `filtered`. Lượt quét chạy dở, bước bằng chứng lỗi và nhóm chưa xếp hạng cho
`unavailable`; bằng chứng không bác bỏ hoặc mâu thuẫn cho `not_refuted`; cả hai đều giữ cảnh báo.
Không có bằng chứng nào về cảnh báo cho `insufficient`: kể cả khi rule báo luồng chưa có truy vấn
bằng chứng (`flow_rule_without_evidence_query`) hoặc truy vấn đối chứng không báo cảnh báo đó
(`evidence_baseline_does_not_report_this_alert`) — hai lý do này trước lần rà ở mục 18 bị xếp nhầm
vào `not_refuted`, tức "đã đối chiếu", dù không có gì để đối chiếu.

### 17.3 Kiểm thử

| Kiểm tra | Baseline (`e8bf32a`) | Sau P1b |
|---|---|---|
| Backend cục bộ, `uv run pytest --cov` | 540 đạt, 2 bỏ qua | 584 đạt, 2 bỏ qua; độ phủ 95,54% |
| Backend trong Docker trên PostgreSQL | 542 đạt | 586 đạt; độ phủ 95,67% |
| `ruff check`, `ruff format --check`, `mypy` | Sạch | Sạch (141 file) |
| Golden 15 kịch bản của bốn profile | 16/16 | 16/16, không file golden nào đổi |
| Kiểm thử thực nghiệm | 153 đạt | 153 đạt, không sửa sổ đăng ký nào |
| Frontend `npm run check` | 67 đạt | 76 đạt |
| Playwright với HTTP giả | 2 đạt | 2 đạt (kiểm thử stack thật bị bỏ qua khi không có `FULL_STACK_URL`) |

Kiểm thử mới: `backend/tests/scanners/test_composite_profile.py` (loader, manifest sai),
`tests/workflows/scans/test_composite_members.py` (nhóm lạ, kiểm tra khi worker khởi động),
`tests/workflows/scans/test_composite_scan.py` (worker → cơ sở dữ liệu → API → báo cáo → SARIF; lượt
pack chạy dở; rule lạ; database hỏng; cảnh báo chưa xác định nhóm; profile đơn; hàng lịch sử trước
khi có bước gạn; bảng trạng thái bằng chứng), `tests/test_migration_0008.py`,
`frontend/tests/integration/scans/families.test.tsx`, `frontend/tests/e2e/multi-cwe-full-stack.spec.ts`.

**Lỗi do kiểm thử trên dữ liệu thật tìm ra:** truy vấn đếm theo nhóm chạy được trên SQLite nhưng bị
PostgreSQL từ chối (`GROUP BY` theo biểu thức có tham số). Bộ kiểm thử cục bộ không thấy; phép so
lịch sử ở mục 17.4 thấy ngay ở lượt quét đầu tiên. Đã sửa, và bộ kiểm thử trong Docker trên
PostgreSQL bao phủ đúng truy vấn này.

### 17.4 Kiểm chứng trên stack thật

Stack dựng bằng `docker compose up --build`, cơ sở dữ liệu cục bộ đang chứa dữ liệu lịch sử ở
revision `0007`. Đầu ra ở `artifacts/multi-cwe-p1b/` (không theo dõi bởi Git), gồm bản sao lưu
`pg_dump` chụp trước khi nâng cấp.

1. **Migration trên dữ liệu thật.** `0007 → 0008` chạy trên 366 lượt quét, 5.791 cảnh báo, 3.557
   đơn vị. Số hàng và mã băm nội dung của `location_units`, `unit_assessments`, `findings` trước và
   sau giống nhau; cột mới rỗng ở cả 3.557 hàng; `alembic check` không thấy lệch. Vòng
   `base → head → 0007 → head → base → head` chạy trên một cơ sở dữ liệu tạm.
2. **Dữ liệu lịch sử qua API mới.** Mọi lượt quét được đọc qua API của image cũ rồi của image mới
   (`/scans/{id}`, toàn bộ `/units`, ba chi tiết đơn vị đầu, `/report`, `/report.sarif`): 366 lượt
   quét, 3.557 đơn vị, 599 chi tiết, 5.791 kết quả SARIF. **Không giá trị nào API cũ trả về bị đổi
   hay mất**; API mới chỉ thêm trường. Nhóm suy ra đúng theo profile: 3.525 đơn vị CWE-78, 32 đơn vị
   CWE-22.
3. **Luồng đầu-cuối từ giao diện** (`multi-cwe-full-stack.spec.ts`, Chromium, 3,5 phút): tạo lượt
   quét `multi-cwe-v0.1` cho OWASP BenchmarkPython `f129148` bằng biểu mẫu, chờ worker quét bằng
   công cụ thật, lọc theo CWE qua URL, mở chi tiết đơn vị, tải báo cáo JSON và SARIF.

   | | Nhóm lệnh (CWE-78) | Nhóm đường dẫn (CWE-22) |
   |---|---|---|
   | Cảnh báo | 51 | 188 |
   | Đơn vị | 24 | 125 |
   | Danh sách rà chính / đã gạn | 22 / 2 | 63 / 62 |
   | Trạng thái bằng chứng của đơn vị | 2 bị bác bỏ, 15 không bác bỏ, 7 chưa đủ | 62 bị bác bỏ, 63 không bác bỏ |
   | Khóa đơn vị, mức, quyết định so với lượt ghép của P1a | Giống nhau | Giống nhau |

   239 kết quả công cụ, mỗi kết quả liên kết với đúng một đơn vị; SARIF tải về có 239 kết quả, 51 và
   188 theo nhóm; chỉ kết quả của đơn vị đã gạn có `suppressions`. JavaScript của kho này không có
   cảnh báo nào.

   **Cách đọc hai con số này** (rà lại ở mục 18.4): 188 của nhóm đường dẫn gồm 125 cảnh báo phát
   hiện (`st/cwe-22/none`) và 63 kết quả của truy vấn bằng chứng (`st/cwe-22/all`) mà profile
   `path-traversal-v0.2` lưu như cảnh báo gắn vào đơn vị (mục 5.5). Số cảnh báo phát hiện của lượt
   quét là 176 (51 + 125), không phải 239. "Bị bác bỏ" là trạng thái bằng chứng của đơn vị thỏa
   điều kiện gạn của nhóm mình; lượt này không dùng nhãn nào, nên 2 và 62 **không phải số cảnh báo
   sai đã được xác minh**.
4. **Profile ghép trên nguồn chỉ có JavaScript** (`curling@0.2.0`, quét bằng cả hai profile): lượt
   `multi-cwe-v0.1` cho đúng đơn vị, mức, quyết định, lý do và các bước báo cáo của lượt
   `command-injection-v0.3`; chỉ nhóm lệnh tham gia.
5. **Hai nhóm trong cùng một file, công cụ thật.** Vì dữ liệu ở mục 16 không có file nào chứa cả hai
   nhóm, một nguồn phát triển tổng hợp (một file Flask, không bao giờ được thực thi) được lưu thành
   snapshot và quét qua hàng đợi thật bằng ba profile. Ở dòng 29, lời gọi `open(...)` là đối số của
   `os.system(...)`: cảnh báo CWE-22 (cột 64–85) nằm **bên trong** lời gọi CWE-78 (cột 16–94).

   | | Kết quả của `multi-cwe-v0.1` |
   |---|---|
   | Cảnh báo | 12 (Semgrep 2, Bandit 4, CodeQL 2, lượt pack CWE-22 4), mỗi cảnh báo trong đúng một đơn vị |
   | Đơn vị | 3 thuộc CWE-78, 2 thuộc CWE-22; 0 đơn vị chứa cảnh báo của nhóm khác |
   | Dòng 29 | Hai đơn vị: `os.system` (CWE-78, `D20_STRONG`) và vị trí của `open` (CWE-22, `EV_KEPT_NO_PROOF`) |
   | Gạn | 1 đơn vị CWE-78 (lệnh hằng `ls -l`, G2); SARIF có 12 kết quả, 2 kết quả mang `suppressions` |
   | So với quét riêng | Nhóm lệnh bằng lượt `command-injection-v0.3`; nhóm đường dẫn bằng lượt `path-traversal-v0.2` |

6. **Lượt chạy dở, công cụ thật.** Cùng nguồn đó thêm một file Python 2 không phân tích được. Lượt
   `multi-cwe-v0.1` kết thúc `partial`: bộ định vị lời gọi của nhóm lệnh chạy dở, nên cả 3 đơn vị
   CWE-78 ở lại danh sách rà với `run_incomplete` và trạng thái bằng chứng "không lấy được" — kể cả
   đơn vị lệnh hằng mà lượt hoàn tất đã gạn. Nhóm CWE-22 hoàn tất và cho đúng 2 đơn vị như khi quét
   riêng: lỗi của nhóm này không lan sang nhóm kia. 0 đơn vị bị gạn, 12/12 cảnh báo còn trong SARIF.
7. **Lượt quét thất bại tạo từ biểu mẫu** (`curling@99.99.99`, profile đa CWE): trang lượt quét hiện
   "Scan thất bại" kèm lý do của máy chủ và không hiện bảng đơn vị nào.
8. **Ba ca trên được kiểm lại trong giao diện bằng Chromium:** hai hàng ở `app.py:29` thuộc hai nhóm;
   lọc CWE-22 chỉ còn hàng của nhóm đó; trang lượt chạy dở hiện trạng thái từng nhóm, "Đã gạn: 0" và
   lý do giữ trong chi tiết đơn vị.
9. **Lỗi công cụ tiêm ở ranh giới công cụ.** Một worker thứ hai, cùng image, nghe một hàng đợi riêng
   và có một tệp bọc `codeql` đứng trước trên `PATH`; tệp bọc gọi CodeQL thật trừ đúng một lỗi được
   chọn. Mã ứng dụng, profile và CodeQL không đổi. Nguồn là snapshot tổng hợp ở điểm 5.

   | Lỗi tiêm | Lượt quét | Nhóm lệnh | Nhóm đường dẫn | Cảnh báo |
   |---|---|---|---|---|
   | `database create` thất bại | `partial`, nêu lỗi của cả hai lượt CodeQL | Chạy dở: 3 đơn vị từ công cụ sàng lọc, đều `run_incomplete`, 0 gạn | Thất bại, không có cảnh báo nào để giữ | 6/6 trong SARIF |
   | Lượt pack CWE-22 phân tích xong nhưng thoát mã khác 0 | `partial` | Không đổi so với lượt sạch (1 đơn vị gạn theo G2) | Thất bại; 4 cảnh báo thành **2 đơn vị `F10_FAMILY_NOT_RANKED`**, mức U, danh sách rà, bằng chứng "không lấy được" | 12/12 trong SARIF |
   | Truy vấn bằng chứng của nhóm lệnh thất bại | `completed`, bước `codeql-evidence` ghi `failed` | 2 đơn vị có luồng ở lại với `evidence_step_failed`; đơn vị lệnh hằng vẫn gạn theo G2 vì không cần bước này | Không đổi | 12/12 trong SARIF |

   Ở cả ba lượt: mỗi cảnh báo nằm trong đúng một đơn vị và không đơn vị nào lẫn nhóm.
10. **Dự án có thật, tiêu chí ghi trước.** Trước khi quét, tiêu chí và ứng viên duy nhất được ghi vào
    `artifacts/multi-cwe-p1b/real-project-CRITERIA.json`: `adeyosemanputra/pygoat@2aa4cc1` (dữ liệu
    phát triển; từng bị loại trước khi quét ở đợt kiểm tra độc lập đầu tiên, nên chưa bao giờ thuộc
    một lượt quét đã đăng ký). Kết quả: một lượt quét có cả hai nhóm — 4 đơn vị CWE-78, 3 đơn vị
    CWE-22, 14 cảnh báo mỗi cái trong đúng một đơn vị, 0 đơn vị lẫn nhóm, mỗi nhóm bằng lượt quét
    riêng. **Tiêu chí "có file chứa đơn vị của cả hai nhóm" không đạt:** hai nhóm nằm ở các file khác
    nhau. Theo đúng điều đã ghi trước, không thử thêm kho nào.
    Sau khi xem kết quả này, chủ đề án đánh giá P1b chưa đạt và yêu cầu tìm thêm dự án có thật.
    Ứng viên thứ hai được chọn **bằng cách đọc mã nguồn**, không dựa vào đầu ra công cụ quét, và
    tiêu chí cùng quy tắc dừng được ghi trước ở `real-project-2-CRITERIA.json`: `sgabe/DSVPWA@961f86d`,
    file `dsvpwa/handlers.py` (bốn kho khác bị loại khi đọc vì thiếu một trong hai loại sink).
    **Tiêu chí đạt:** trong lượt `multi-cwe-v0.1`, `dsvpwa/handlers.py` có 1 đơn vị CWE-78 (dòng 205,
    `subprocess.check_output`, `D20_STRONG`) và 2 đơn vị CWE-22 (dòng 134 và 137, `EV_KEPT_NO_PROOF`).
    10 cảnh báo, mỗi cái trong đúng một đơn vị; 0 đơn vị lẫn nhóm; nhóm lệnh (3 đơn vị) và nhóm đường
    dẫn (2 đơn vị) đều bằng lượt quét riêng profile của mình. Ở kho này không có đơn vị CWE-22 nào
    nằm bên trong một lời gọi CWE-78.
11. **Hook pre-push và các bước CI chạy được tại chỗ** (không push): script `.husky/pre-push` đạt
    (frontend 76, backend 585 kiểm thử); `openapi.json` khớp API đang chạy; kiểu sinh ra khớp
    `openapi.json`; `npm run build`, hai cấu hình Compose, `check_worker` và `alembic check` đạt.
    `pip-audit` lúc đó **không đạt** vì ba dependency phát triển (`msgpack`, `filelock`, `certifi`)
    trong `uv.lock` không đổi từ 26/09; theo quyết định của chủ đề án chúng đã được nâng ở commit
    `cce07c1`, và `pip-audit` nay báo không còn lỗ hổng nào.
12. **`scan-parity`:** CLI nghiên cứu (chạy trong image worker thay cho image thực nghiệm của CI) và
    API cho cùng kết quả trên `curling@0.2.0` với profile mặc định v0.1: cùng `unit_id`, mức, số cảnh
    báo theo công cụ và theo đơn vị, hash chính sách, và đúng một đơn vị P1.
13. **Chi phí trong worker** (một lần đo): Python tạo database 12,4 s, phân tích nhóm lệnh 41,5 s,
   bằng chứng nhóm lệnh 31,4 s, lượt pack CWE-22 32,4 s; cả lượt quét hai ngôn ngữ khoảng 3,5 phút.
   Các số này nhỏ hơn nhiều so với mục 16.4 vì ở đó thư mục đầu ra nằm trên ổ gắn từ Windows.

### 17.5 Chưa đạt hoặc chưa kiểm chứng

- **Ca lỗi do công cụ trên stack thật là lỗi được tiêm**, không phải lỗi tự phát: database hỏng,
  lượt pack CWE-22 thoát mã lỗi (đơn vị `F10_FAMILY_NOT_RANKED`) và bước bằng chứng lỗi đều đến từ
  tệp bọc `codeql` (điểm 9). Lỗi tự phát đã gặp chỉ có lượt chạy dở của nhóm lệnh và lượt quét không
  thu nhận được nguồn (điểm 6, 7).
- **Cảnh báo chưa xác định nhóm chỉ có kiểm thử tự động.** Với `multi-cwe-v0.1`, mỗi lượt chạy công
  cụ phục vụ đúng một thành viên nên trạng thái này không thể sinh ra trên stack thật; nó chỉ xuất
  hiện khi một profile sau này cho một lượt chạy phục vụ nhiều nhóm.
- **Hai nhóm trong cùng một file trên dự án có thật chỉ có một ca:** `dsvpwa/handlers.py` (điểm 10).
  Ở pygoat và BenchmarkPython hai nhóm nằm ở các file khác nhau. **Ca lồng nhau** — cảnh báo CWE-22
  nằm bên trong một lời gọi CWE-78, chỗ bộ gộp cũ sẽ gộp nhầm — vẫn chỉ có trên nguồn tổng hợp tự
  viết (điểm 5).
- Commit `dc1db13` không qua `tsc` của frontend khi đứng một mình: một dòng của `get-units.ts` nằm
  ở commit kế tiếp. Đầu nhánh thì sạch; chủ đề án quyết định để nguyên.
- CI trên GitHub chưa chạy: nhánh đã được push tới `04c8e8a` nhưng workflow chỉ chạy khi push vào
  `main` hoặc khi có pull request, và chưa có pull request nào (mục 18.1). Hook pre-commit đã chạy
  ở từng commit, script pre-push và cả năm job CI đã chạy tương đương tại chỗ (điểm 11, mục 18.2).
  Trang "Cảnh báo" tổng hợp và API liệt kê lượt quét vẫn chưa có, như trước.
- `multi-cwe-v0.1` chưa có số liệu đánh giá riêng; số liệu ở trên là kiểm chứng kỹ thuật trên dữ
  liệu phát triển, không dùng nhãn.
- P1b-7 (cho profile đơn đi qua lớp ghép) không làm; hai đường vẫn song song ở `task.py`.

### 17.6 Đầu việc tiếp theo

Thuộc quyền chủ đề án: mở draft pull request để CI chạy (mục 18.1; nhánh đã được push);
quyết định cho P1b-7; và nhóm CWE đầu tiên của P2,
với giao thức và gói bằng chứng riêng trước khi nhóm đó được phép gạn (thiết kế ở mục 19).

## 18. Nghiệm thu kỹ thuật P1 (2026-11-15)

Lần rà này kiểm lại P1a và P1b bằng mã, dữ liệu đã lưu và các lượt chạy mới; không làm lại hai giai
đoạn đó. Đầu ra thô nằm ở `artifacts/multi-cwe-p1-audit/` (không vào Git). Không nhãn nào được dùng,
không dữ liệu held-out hay cặp đã đóng băng nào được quét, không file bị ghim nào bị sửa.

### 18.1 Git và CI

- Khi bắt đầu rà: `HEAD` = `59255dc`, `origin/feat/multi-cwe-core` ở `04c8e8a`, bốn commit chưa
  push. Sau khi chủ đề án quyết định (cùng ngày), bốn bản sửa của lần rà được commit
  (`c8959aa`, `834156b`, `4360121`, `bdfdb7e`) và nhánh được push lên `origin`, không ép ghi đè; hook
  pre-push đạt. Việc mở draft pull request do chủ đề án thực hiện.
- **Vì sao không có lượt GitHub Actions nào:** `.github/workflows/ci.yml` chỉ chạy khi `push` vào
  `main` hoặc khi có `pull_request`. Nhánh được push nhưng chưa có pull request nào, nên không sự
  kiện nào khớp. API của GitHub xác nhận: 0 pull request và 0 lượt chạy cho nhánh và cho commit
  `04c8e8a`; lượt CI gần nhất của kho là trên `main` ngày 2026-10-08.
- **Cách chạy CI mà không merge:** mở một draft pull request. Sự kiện `pull_request` không lọc theo
  nhánh đích, nên có hai lựa chọn:
  1. `feat/multi-cwe-core` → `feat/cwe22-triage` (nên chọn): phần khác biệt chỉ gồm công việc đa CWE.
     Cần push `feat/cwe22-triage` trước, vì bản cục bộ hơn `origin` một commit (`837c53d`) mà nhánh
     đa CWE dựng trên đó.
  2. `feat/multi-cwe-core` → `main`: chạy cùng năm job, nhưng pull request chứa cả công việc của
     `feat/cwe22-triage`. `git merge-tree` cho thấy hai nhánh gộp được không xung đột.

  Thêm `workflow_dispatch` không giúp được ngay: nút chạy tay chỉ xuất hiện khi workflow có trigger
  đó trên nhánh mặc định. Máy làm việc không có `gh`, nên trợ lý không mở được pull request.
- **CI xanh vẫn chưa chạy profile ghép bằng công cụ thật:** job `frontend` bỏ qua
  `multi-cwe-full-stack.spec.ts` (không có `FULL_STACK_URL`), `scan-parity` chỉ quét profile mặc định
  v0.1, và `docker-integration` không quét gì. Việc đưa một lượt quét ghép thật vào CI là tiêu chí
  của P2 (mục 19.5).

### 18.2 Kiểm thử đã chạy

| Tầng | Lệnh | Kết quả |
|---|---|---|
| Công cụ giả lập, SQLite | `uv run pytest --cov` (Windows) | 592 đạt, **2 bỏ qua**, độ phủ 95,58%; 2 ca **bỏ qua** là `tests/scanners/test_process.py:65` và `:157` (nhóm tiến trình POSIX), không tính là đạt ở tầng này |
| Công cụ giả lập, PostgreSQL | `docker compose --profile test run --build --rm test` | 594 đạt, độ phủ 95,70%, không ca nào bỏ qua (hai ca POSIX chạy ở đây) |
| Golden bốn profile cũ | nằm trong hai lệnh trên (`test_legacy_golden.py`, 15 kịch bản) | Đạt; 14 file không đổi, file `path-traversal-v0.2-partial-run` được sinh lại có chủ ý (lỗi L1, mục 18.5) |
| Tĩnh | `ruff check`, `ruff format --check`, `mypy`, `pip-audit` trong image kiểm thử | Sạch; không lỗ hổng đã biết |
| Migration, PostgreSQL | `alembic upgrade head` → `check` → `downgrade base` → `upgrade head` → `check` trên database tạm; `test_migration_0008.py` | Đạt; không chạy trên database đang có dữ liệu |
| Hợp đồng API | `scripts.export_openapi` so với `frontend/openapi.json`; kiểu sinh ra so với `api-schema.d.ts` | Giống hệt |
| Thực nghiệm | `python -m unittest discover -s experiments/tests` (Python 3.12, `pyyaml` 6.0.3, `jsonschema` 4.26.0) | 153 đạt. Bằng Python 3.11 của máy thì 4 module không nạp được (cú pháp 3.12): giới hạn môi trường, không phải lỗi mã |
| Giao diện, API giả lập | `npm run lint`, `format:check`, `npm test`, `npm run build`, `npm run test:e2e` | Vitest 78 đạt; Playwright 2 đạt, **1 bỏ qua** (kiểm thử stack thật) |
| Giao diện, **công cụ thật** | `FULL_STACK_URL=… npx playwright test multi-cwe-full-stack` | 1 đạt, chạy lại sau các bản sửa: 239 kết quả công cụ = 176 cảnh báo phát hiện + 63 kết quả truy vấn bằng chứng; 0 cảnh báo chưa xếp hạng; 149 đơn vị, 64 đã gạn — bằng P1a và P1b |
| Bốn profile cũ, **công cụ thật** | `legacy_regression.py`: quét lại nguồn phát triển và so với lượt quét lưu ngày 14/11 | 4/5 ca giống hệt; ca v0.1 xem mục 18.3. Chạy lại sau mọi bản sửa (`bdfdb7e`): cùng kết quả |
| Job `reconciliation-integration` | cùng lệnh và cùng script tiêu chí của CI, image thực nghiệm dựng tại chỗ | Đạt |
| Job `scan-parity` | CLI trong image thực nghiệm so với API | Đạt mọi điều kiện |
| Các bước còn lại của `docker-integration` | hai cấu hình Compose, `check_worker`, proxy, readiness, `celery inspect ping` | Đạt |
| Dữ liệu đã lưu | `db_audit.sql`, `db_filtered.sql` trên 392 lượt quét, 6.492 kết quả, 3.945 đơn vị | Xem mục 18.3 |

Hai dòng đầu, dòng thực nghiệm và dòng bốn profile cũ là của trạng thái cuối (`bdfdb7e`); hai dòng
giao diện là của `4360121` (bản sửa sau đó không đổi frontend hay hợp đồng API); ba dòng job CI chạy
ở `59255dc`. Giới hạn môi trường: mọi lệnh chạy trên một máy
Windows với Docker; không lượt nào chạy trên GitHub Actions. Các ca lỗi công cụ trên stack thật vẫn là lỗi được tiêm (mục 17.4, điểm 9).

**Lượt chạy cuối** (2026-11-15) trên commit `82b82a5`, cây làm việc sạch, stack dựng lại từ đúng
commit đó; một lệnh `bash artifacts/multi-cwe-p1-final/run_all.sh`, đầu ra ở
`artifacts/multi-cwe-p1-final/` (`run.txt` và từng file bên dưới). Các commit sau `82b82a5` chỉ sửa
tài liệu.

| # | Lệnh | Đạt | Bỏ qua | Đầu ra |
|---|---|---|---|---|
| 1 | `uv run pytest -q -rs --cov` (SQLite, công cụ giả lập) | 592 | 2 (`test_process.py:65`, `:157`, nhóm tiến trình POSIX) | `backend-sqlite.txt` |
| 2 | `docker compose --profile test run --build --rm test` (PostgreSQL, công cụ giả lập) | 594 | 0 | `backend-postgres.txt` |
| 3 | `ruff check`, `ruff format --check`, `mypy`, `pip-audit` trong image kiểm thử | sạch | — | `static.txt` |
| 4 | `python -m unittest discover -s experiments/tests` (Python 3.12) | 153 | 0 | `experiments.txt` |
| 5 | `npm run check`, `npm run build`, `npm run test:e2e` (API giả lập) | Vitest 78; Playwright 2 | 1 (kiểm thử stack thật, chạy ở dòng 7) | `frontend.txt` |
| 6 | `scripts.export_openapi` so với `frontend/openapi.json`; `scripts.check_worker` | giống hệt; worker sẵn sàng | — | `run.txt` |
| 7 | `FULL_STACK_URL=http://127.0.0.1:5173 npx playwright test multi-cwe-full-stack` (**công cụ thật**, từ biểu mẫu tới SARIF) | 1 | 0 | `full-stack.txt`, `e2e/` (báo cáo JSON, SARIF, ảnh chụp) |
| 8 | `legacy_regression.py` (**công cụ thật**, bốn profile cũ so với lượt quét lưu ngày 14/11) | 4/5 giống hệt; ca v0.1 như mục 18.3 | — | `legacy-regression.txt` |

Dòng 7, lượt quét `9c25499b…` của OWASP BenchmarkPython `f129148`: 239 kết quả = 176 cảnh báo phát
hiện + 63 kết quả truy vấn bằng chứng; 0 cảnh báo chưa xếp hạng; 149 đơn vị rà soát thành 145 ứng
viên, 81 ở danh sách rà chính và 64 đã gạn; nhóm lệnh 51 → 24 đơn vị (2 gạn), nhóm đường dẫn 125 →
125 đơn vị (62 gạn). SARIF có 239 kết quả, 68 kết quả mang `suppressions` (thuộc 64 đơn vị đã gạn).

### 18.3 Bảng nghiệm thu

| # | Tiêu chí | Kết luận | Căn cứ |
|---|---|---|---|
| 1 | Bốn profile cũ giữ kết quả | **PASS**, một thay đổi có chủ ý | Golden 15 kịch bản trên SQLite và PostgreSQL; thay đổi duy nhất là lượt `path-traversal-v0.2` chạy dở nay giữ cảnh báo thành đơn vị mức U, theo quyết định của chủ đề án (L1). Công cụ thật: `command-injection-v0.2` và `v0.3` trên `curling@0.2.0`, `v0.2` trên BenchmarkPython (51 kết quả, 24 đơn vị, 2 gạn), `path-traversal-v0.2` trên `flask-admin@4f8be45` cho đúng khóa đơn vị, mức, quyết định, lý do, ứng viên, báo cáo và số kết quả SARIF của lượt quét lưu trước P1. `v0.1` trên `curling`: khóa đơn vị, mức, quyết định, lý do và hash chính sách giống; bản lưu ngày 14/11 thiếu bản ghi ứng viên và lý do giữ vì nó được ghi trước commit `c187059` (thêm bước gạn cho mọi profile), không phải do P1. `scan-parity` và `reconciliation-integration` đạt |
| 2 | Pipeline ghép `multi-cwe-v0.1` | **PASS** | Lượt quét từ giao diện hôm nay cho đúng số của P1a và P1b; mỗi nhóm bằng lượt quét riêng (P1a `run-03`, pygoat, DSVPWA) |
| 3 | Migration 0008 | **PASS** | Vòng hai chiều trên PostgreSQL; `alembic check`; trên database thật: 366 lượt quét, md5 của ba bảng không đổi, `analysis_family` NULL ở 3.557 đơn vị cũ |
| 4 | API | **PASS** | 0 trường đổi giá trị trên 366 lượt quét cũ; `openapi.json` khớp; kiểm thử API trên PostgreSQL |
| 5 | Giao diện | **PASS**, một giới hạn | Vitest, Playwright với API giả lập, và luồng đầy đủ trên stack thật. Giới hạn: luồng stack thật không nằm trong CI |
| 6 | SARIF | **PASS** sau khi sửa | Lượt ghép: số kết quả SARIF bằng số kết quả lưu ở mọi lượt, kể cả ba ca lỗi tiêm. Lượt chạy dở của profile đơn `path-traversal-v0.2` trước đây xuất SARIF rỗng và không vào danh sách rà (lỗi L1); nay mọi kết quả đã lưu đều được xuất và cảnh báo chưa xếp hạng thành đơn vị giữ mức U |
| 7 | Bảo toàn cảnh báo | **PASS** | 6.492 kết quả, mỗi kết quả liên kết với đúng một đơn vị; 0 kết quả ngoài đơn vị; 0 kết quả nằm trong hai đơn vị. Lượt ghép còn tự kiểm lúc chạy (`families.check_conservation`) và thất bại thay vì ghi kết quả thiếu |
| 8 | Không gộp nhầm giữa các CWE | **PASS**, bằng chứng trên mã thật còn mỏng | 0 liên kết giữa đơn vị và kết quả của nhóm khác; 0 khóa ứng viên dùng chung giữa hai nhóm. Một file thật có cả hai nhóm (DSVPWA); ca lồng nhau chỉ có trên nguồn tổng hợp |
| 9 | Không tự gạn khi thiếu bằng chứng | **PASS** | 314 đơn vị đã gạn: 0 đơn vị thuộc lượt chạy ngôn ngữ có công cụ phát hiện hoặc bộ định vị chưa hoàn tất; 0 đơn vị bị gạn bởi G1, G3 hay G4 khi bước bằng chứng của chính quy tắc đó lỗi; mọi đơn vị đã gạn có tên quy tắc, bản ghi bằng chứng và danh sách lý do giữ rỗng. Khi `codeql-evidence` lỗi, G2 vẫn gạn lệnh hằng: G2 không dùng bước đó (chứng minh lệnh hằng và mức Bandit), và đây là logic đã khóa, không đổi |
| 10 | Trạng thái bằng chứng | **PASS** sau khi sửa | Lỗi L3 ở mục 18.5 đã sửa kèm kiểm thử |
| 11 | Provenance của lượt quét ghép | **PASS** sau khi sửa | Lỗi L2 ở mục 18.5 đã sửa kèm kiểm thử và kiểm trên stack thật |
| 12 | CI | **FAIL** (chưa chạy) | Không có lượt GitHub Actions nào cho nhánh; mọi job đã chạy tương đương tại chỗ và đạt. Nhánh đã được push; còn chờ draft pull request của chủ đề án (mục 18.1) |
| 13 | Tuyên bố của báo cáo khớp hiện vật | **PASS** sau khi sửa | Mục 18.4: câu chữ đã sửa, và báo cáo của ứng dụng nay tự tách cảnh báo phát hiện khỏi kết quả truy vấn bằng chứng (lỗi L4) |

### 18.4 Đối chiếu tuyên bố của báo cáo P1 với hiện vật

| Tuyên bố | Hiện vật | Kết luận |
|---|---|---|
| Lượt ghép bằng hai lượt quét riêng (P1a) | `run-02`, `run-03`: `equivalent: true`; `run-01`: `false` vì công cụ so sánh, bản gốc còn giữ; tiêu chí `run-03` ghi trước khi chạy | Đúng |
| "239 cảnh báo, 51 và 188 theo nhóm" | 51 + 125 cảnh báo phát hiện + 63 kết quả truy vấn bằng chứng `st/cwe-22/all` | **Đã nói lại:** 239 là số kết quả công cụ; số cảnh báo phát hiện là 176. Câu chữ ở mục 17.4 và `docs/research.md` đã sửa; báo cáo của ứng dụng nay ghi 176 và 63 riêng |
| "2 và 62 đơn vị đã gạn" | Đúng số; không nhãn nào được dùng | Đúng, với điều kiện không đọc thành "64 cảnh báo sai đã xác minh". Hiệu quả gạn đã đo vẫn chỉ là các số ở bảng mục 5.6 |
| Migration không ghi lại dữ liệu cũ | `db-before-0008.txt` và `db-after-0008.txt`: cùng số dòng và md5 | Đúng |
| API cũ và mới giống nhau trên 366 lượt quét | `history-compare.txt` | Đúng |
| Ba ca lỗi tiêm giữ đủ cảnh báo | `fault-run.txt` | Đúng; là lỗi tiêm |
| Dự án thật có hai nhóm trong một file | `real-project-2-result.json`; tiêu chí ghi trước kết quả | Đúng, một file; ứng viên đầu không đạt và được ghi là không đạt |
| "Cảnh báo chưa xác định nhóm" đã kiểm | Chỉ kiểm thử tự động | Đúng như đã ghi: chưa gặp trên stack thật |

### 18.5 Lỗi còn tồn tại và lỗi đã sửa

**Đã sửa trong lần rà này** (mỗi lỗi có kiểm thử thất bại khi bỏ bản sửa):

- **L2 — bản ghi lượt quét ghép thiếu hash truy vấn đã quan sát** (`c8959aa`). Worker chỉ tải lên các
  file ở gốc thư mục ngôn ngữ (`task.py`, `_upload`), còn `run.json` của từng thành viên — nơi ghi
  `codeql_query_files` — nằm dưới `families/` và bị bỏ lại. Lượt quét profile đơn lưu thông tin này,
  lượt ghép thì không. Sửa: `run.json` của lượt ghép ghi `codeql_query_files` cho từng thành viên
  (`families.py`, `scan_language_families`). Kiểm thử: `test_families.py` và
  `test_composite_scan.py`; trên stack thật, bản ghi lưu của một lượt quét DSVPWA có đúng hash đã
  ghim của cả hai thành viên.
- **L3 — hai lý do giữ bị gắn nhầm trạng thái "đã đối chiếu"** (`834156b`). `service.evidence_state`
  trả `not_refuted` cho `flow_rule_without_evidence_query` và
  `evidence_baseline_does_not_report_this_alert`, dù ở hai ca này không có bằng chứng nào để đối
  chiếu. 202 đơn vị đã lưu mang lý do thứ nhất. Sửa: hai lý do này cho `insufficient`
  (`service.py`, `_EVIDENCE_INSUFFICIENT`). Không quyết định gạn nào đổi: trường này chỉ được suy ra
  khi đọc.
- **L1 — lượt quét `path-traversal-v0.2` chạy dở giấu cảnh báo khỏi người rà** (có từ trước P1).
  `analysis.py:350-351` chỉ xếp hạng khi lượt chạy hoàn tất; cảnh báo vẫn được lưu nhưng không có
  đơn vị, nên không vào danh sách rà, báo cáo ghi "3 cảnh báo → 0 ứng viên" và `report.build_sarif`
  (nối với `unit_findings`) xuất SARIF rỗng. Sửa theo hai quyết định của chủ đề án:
  1. Lớp xuất (`4360121`): báo cáo có `stages.unranked_alerts` và SARIF xuất mọi kết quả đã lưu, kể
     cả kết quả không nằm trong đơn vị nào (`ranked: false`). Phần này còn giá trị cho dữ liệu ghi
     trước bản sửa thứ hai.
  2. Đơn vị giữ (commit kế tiếp): khi một profile đơn không xếp hạng cảnh báo nào của lượt chạy,
     `task.scan_snapshot` gọi `families.hold_unranked` để giữ chúng đúng như lượt quét ghép giữ cảnh
     báo của nhóm chưa xếp hạng: mỗi vị trí được báo là một đơn vị `F10_FAMILY_NOT_RANKED`, mức U, ở
     danh sách rà, trạng thái bằng chứng "không lấy được", không bao giờ bị gạn. File bị ghim
     `analysis.py` không đổi. Đây là thay đổi hành vi có chủ ý của một profile cũ ở đúng một trạng
     thái: golden `path-traversal-v0.2-partial-run.json` được sinh lại (thêm 2 đơn vị và 2 đánh giá;
     cảnh báo, lượt chạy công cụ và trạng thái lượt quét không đổi), 14 golden còn lại không đổi.
     Lượt chạy hoàn tất không bị ảnh hưởng. Kiểm thử:
     `test_an_incomplete_single_profile_run_holds_its_alerts_for_review`,
     `test_stored_alerts_without_a_unit_are_counted_and_exported`,
     `test_task.py::test_partial_evidence_run_ranks_nothing_and_holds_every_alert`.

  Kiểm trên stack thật ở `82b82a5` (`artifacts/multi-cwe-p1-audit/single_profile_fault.py`, cùng
  tệp bọc `codeql` của mục 17.4 điểm 9, nguồn tổng hợp đã lưu): CodeQL thật phân tích xong pack
  CWE-22 nhưng thoát mã lỗi. Lượt quét `path-traversal-v0.2` ghi `failed`; 4 kết quả đã lưu nằm trong
  2 đơn vị `F10_FAMILY_NOT_RANKED` mức U ở danh sách rà, trạng thái bằng chứng "không lấy được"; SARIF
  có đủ 4 kết quả, không kết quả nào mang `suppressions`. Lượt quét sạch của cùng snapshot và cùng
  profile cho 2 đơn vị `EV_KEPT_NO_PROOF` như trước (2 cảnh báo phát hiện + 2 kết quả bằng chứng). Đây
  là lỗi được tiêm; chưa gặp lượt chạy dở tự phát của profile này.
- **L4 — kết quả truy vấn bằng chứng được đếm là cảnh báo** (có từ trước P1; `4360121`). Báo cáo đếm
  mọi dòng `findings`; với nhóm CWE-22 con số "trước" vì thế gồm cả kết quả của `st/cwe-22/all`
  (`safety_evidence.py:90-119`). Sửa: báo cáo có `evidence_results` và `detection_alerts` cho cả lượt
  quét và từng nhóm, giao diện dùng `detection_alerts` làm cột "trước", và mỗi kết quả SARIF mang
  `resultRole`. `raw_alerts` giữ nguyên nghĩa cũ. Trên BenchmarkPython bằng công cụ thật: 239 kết quả
  = 176 cảnh báo phát hiện + 63 kết quả truy vấn bằng chứng; nhóm CWE-22 là 125 → 63. Kiểm thử:
  `test_a_single_evidence_profile_counts_its_evidence_results_apart` và bảng số của lượt ghép. Vai
  trò của kết quả chỉ biết được ở đơn vị do thành viên xếp hạng; ở đơn vị giữ và cảnh báo chưa xếp
  hạng nó là `unknown` và được tính vào `detection_alerts`.
- Câu chữ "công cụ chứng minh ứng viên là sai" trong `schemas.py`, `report.py` và nhãn giao diện ở
  `scan-report.tsx` đã đổi thành "thỏa điều kiện gạn của nhóm"; chú thích sai ở
  `families.CompositeResult.findings` đã được viết lại.

Commit theo từng lỗi (đều đã push; không commit nào bị viết lại):

| Lỗi | Commit | Ghi chú |
|---|---|---|
| L2 | `c8959aa` | Riêng |
| L3 | `834156b` | Riêng |
| L1 | `bdfdb7e` (đơn vị giữ) và phần xuất SARIF trong `4360121` | Phần xuất nằm chung commit với L4 vì cùng sửa bảng số của báo cáo; tách ra sẽ phải viết lại lịch sử đã push |
| L4 | `4360121` | Chung với phần xuất của L1 |

**Còn tồn tại:**

- **L5 — CI chưa chạy trên GitHub**, và không job nào quét profile ghép bằng công cụ thật (mục 18.1).
- **L6 — commit `dc1db13` không qua `tsc` khi đứng riêng**; chủ đề án đã quyết định để nguyên.
- Đơn vị giữ của profile đơn (L1) đã kiểm trên stack thật bằng lỗi được tiêm; chưa gặp lượt chạy dở tự phát.

### 18.6 Có đóng được P1 không

**Về kỹ thuật thì đóng được, với một điều kiện còn lại: CI chạy trên GitHub và xanh.** Mười hai
trong mười ba tiêu chí đạt. Tiêu chí CI chưa đạt vì chưa có lượt chạy nào: nhánh đã được push, và
lượt chạy sẽ bắt đầu khi có draft pull request (mục 18.1). Chủ đề án sau đó yêu cầu mở draft pull
request vào `feat/cwe22-triage`; tại thời điểm ghi mục này pull request **chưa được mở**: máy làm
việc không có `gh`, và trợ lý không được phép đọc thông tin đăng nhập Git để gọi API của GitHub. Vì
vậy tiêu chí CI vẫn là FAIL (chưa chạy) và P1 chưa được ghi là đã đóng. So với
`origin/feat/cwe22-triage`, pull request sẽ gồm 22 commit của công việc đa CWE và **một commit nền**
chưa có trên remote của nhánh đó: `837c53d` (tài liệu luận văn); nhánh cơ sở được để nguyên. Mọi job
của CI đã chạy tương đương tại chỗ và đạt, nhưng điều đó không thay cho lượt chạy thật. Nếu CI đỏ,
P1 chưa đóng cho tới khi nguyên nhân được xử lý.

## 19. P2 — thẩm định và thiết kế tối thiểu cho CWE-89 (2026-11-15)

Chỉ là thẩm định và thiết kế. Không có mã, profile hay rule nào của CWE-89 được thêm ở lần rà này.
Các bước 1–5 của mục 19.4 (P2a) đã được triển khai sau đó; kết quả ở
[mục 20](#20-trạng-thái-p2a-2026-11-15).

### 19.1 Kiến trúc hiện tại cho phép và không cho phép gì

| Ràng buộc | Ở đâu | Hệ quả với CWE-89 |
|---|---|---|
| Đúng một thành viên là `ScanProfile`; nó chạy mọi công cụ sàng lọc và tạo database | `families.py`, `_ordered` (dòng 193-196) và `_participating` | Semgrep, Bandit, ESLint chỉ chạy với cấu hình của nhóm lệnh. Không có chỗ để đưa rule của nhóm khác vào |
| Mọi thành viên còn lại phải là `EvidenceProfile` | `families.py`, vòng lặp sau `run_member(primary, …)` (`assert isinstance(profile, EvidenceProfile)`); `Family.profile_type` | Thành viên thứ ba buộc phải có dạng "truy vấn đối chứng + truy vấn bằng chứng" |
| `EvidenceProfile` chỉ chạy CodeQL, cần pack tự viết nằm trong kho và hai rule `baseline`/`evidence` | `profile.py`, `load_evidence_profile` | Không trỏ được vào `Security/CWE-089/SqlInjection.ql` của pack chuẩn |
| `assess_with_evidence` gạn mọi vị trí mà truy vấn bằng chứng không báo | `safety_evidence.py:124-149` | Một `EvidenceProfile` **không thể** "chỉ phát hiện và giữ". Giả lập bằng truy vấn bằng chứng trùng truy vấn đối chứng sẽ ghi sai rằng "truy vấn bằng chứng vẫn báo" và nhân đôi số kết quả (lỗi L4) |
| Đường đánh giá của `ScanProfile` viết cứng CWE-78 | `assess.py:15` (`_CODEQL_RULES`), `claims.py:51` (`cwe78_candidate`), `sinks_python.py`, `adjudicate.py` | Nhóm thứ hai nhiều công cụ không đi qua `scan_language` được. Các file này bị ghim bởi bản đăng ký nghiên cứu nên không sửa: nhóm mới cần bộ xử lý riêng, bằng file mới |
| Định tuyến theo bộ rule đã ghim khi một lượt chạy phục vụ nhiều nhóm | `classification.py`, nhánh `pinned_rule_set` | Đã có và có kiểm thử, nhưng **chưa từng chạy trên stack thật** |
| Tên lượt chạy = `codeql-<nhóm>`, cột `tool_runs.tool` dài 32 ký tự | `families.PASS_PREFIX`; `features/scans/models.py:54` | `sql-injection` vừa. Tên nhóm dài hơn khoảng 24 ký tự (ví dụ `server-side-request-forgery`) sẽ không ghi được: dùng tên ngắn |
| Ngân sách thời gian | `task.py:63-70`: giới hạn mềm 9.000 s, cứng 10.500 s; `celery_app.py:24`: visibility 10.800 s | Hôm nay còn dư 240 s. Thêm một lượt CodeQL 600 s cho mỗi ngôn ngữ đẩy trường hợp xấu nhất lên 9.960 s: phải nâng cả ba giới hạn hoặc hạ timeout của lượt mới. Kiểm thử `test_task_time_limits_…` sẽ chặn nếu quên |
| Cột `location_units.analysis_family` là chuỗi tự do 48 ký tự | migration 0008 | Không cần migration mới cho nhóm mới |
| `FamilyName` là kiểu liệt kê trong API và giao diện | `schemas.py:19`; `frontend/src/features/scans/types/index.ts` | Thêm nhóm là thay đổi hợp đồng API (thêm giá trị), phải sinh lại `openapi.json` và kiểu |

### 19.2 Công cụ đã ghim hỗ trợ CWE-89 tới đâu

Kiểm tra trong image worker hiện tại; không tải thêm gì.

| Công cụ | Python | JS/TS |
|---|---|---|
| CodeQL 2.27.1 | `py/sql-injection` (`python-queries` 1.8.11), độ chính xác cao, CWE-089 | `js/sql-injection` (`javascript-queries` 2.4.6), khai **CWE-089, CWE-090 và CWE-943**: một rule ánh xạ nhiều CWE, đúng ca mà `mapped_cwes` sinh ra để giữ |
| Bandit 1.9.4 | `B608` (chuỗi SQL ghép), `B610`, `B611` (Django `extra`, `RawSQL`): bắt mẫu cú pháp, không có luồng | — |
| Semgrep CE 1.178.0 | Chưa có rule CWE-89 nào trong kho. Rule phải được đưa vào kho và ghim hash như `experiments/rules/python-upstream/`; cần kiểm tra giấy phép của nguồn rule trước | Như bên trái |
| ESLint + `eslint-plugin-security` 4.2.1 | — | Plugin đã ghim không có rule SQL |

Chi phí đo hôm nay trên BenchmarkPython (một lần): Semgrep 2,0 s, Bandit 1,9 s, tạo database 12,5 s,
`codeql` 10,2 s, `codeql-evidence` 10,4 s, `codeql-path-traversal` 8,2 s. Chi phí nằm ở CodeQL; một
lượt Semgrep hay Bandit riêng cho nhóm mới tốn vài giây.

Dữ liệu phát triển có sẵn: BenchmarkPython có 16 ca `sqli` (CWE-89) theo file kết quả mong đợi của
chính nó. File đó là nhãn: chỉ được dùng theo một giao thức ghi trước.

### 19.3 Hai phương án

**A — CWE-89 chỉ bằng CodeQL, chưa gạn.** Thêm một lượt `codeql-sql-injection` trên database dùng
chung, mỗi cảnh báo thành một đơn vị được giữ.

- Thay đổi: một kiểu thành viên mới "chỉ phát hiện" (không dùng lại `EvidenceProfile`, xem 19.1); nới
  ràng buộc "các thành viên còn lại là `EvidenceProfile`"; profile ghép mới; giá trị mới của
  `FamilyName`; giới hạn thời gian.
- Nguy cơ hồi quy: thấp. Bốn profile cũ và `multi-cwe-v0.1` không đổi một byte cấu hình nào.
- So với mục tiêu năm CWE: phủ nhanh (pack chuẩn của CodeQL có sẵn truy vấn CWE-79 và CWE-918 cho cả
  hai ngôn ngữ), nhưng không đạt phần "nhiều công cụ rồi hợp nhất" của đề án, và giữ nguyên nút thắt:
  công cụ sàng lọc vẫn thuộc riêng nhóm lệnh.

**B — CWE-89 nhiều công cụ, một kế hoạch quét chung, định tuyến rule/query theo nhóm.**

- Nếu hiểu là **gộp cấu hình** (một lượt Semgrep chạy rule của mọi nhóm, một cấu hình Bandit chung):
  nguy cơ hồi quy cao và cụ thể. `analysis.py:165-168` kiểm định nghĩa rule theo tên file
  `rule-<chỉ số>.yaml` của riêng thành viên; `analysis.py:169-179` so hash `bandit.ini` đã ghim với
  file đã dùng. Cấu hình gộp làm lệch cả hai, và G2 của nhóm lệnh dựa vào mức của Bandit. Cả hai chỗ
  nằm trong file bị ghim. Định tuyến khi đó phải dùng nhánh `pinned_rule_set`, lần đầu chạy trên dữ
  liệu thật, và trạng thái "chưa xác định nhóm" trở thành ca có thể gặp.
- Nếu hiểu là **một kế hoạch, nhiều lượt chạy có tên**: mỗi nhóm đóng góp các lượt của riêng mình
  (`codeql-<nhóm>`, sau đó `semgrep-<nhóm>`, `bandit-<nhóm>`) với cấu hình đã ghim của riêng nó; thứ
  dùng chung là snapshot, database CodeQL, thư mục làm việc và phép kiểm bảo toàn. Định tuyến vẫn theo
  lượt chạy, như đã chứng minh ở P1. Các lượt của nhóm lệnh không đổi một byte, nên tính tương đương
  giữ được theo cấu trúc. Giá phải trả là vài giây cho mỗi lượt Semgrep hoặc Bandit thêm.

**Kết luận.** B đáp ứng mục tiêu dài hạn tốt hơn, ở dạng "nhiều lượt chạy có tên", không phải dạng
gộp cấu hình: nó giữ nguyên tắc "không ép gộp" của mục 5.5 và không chạm file bị ghim. A không phải
một kiến trúc khác mà là **bước đầu tiên của B**: lượt `codeql-sql-injection` chính là một lượt chạy
có tên. Vì vậy P2 nên làm A trước, viết theo cấu trúc mà B mở rộng được, rồi mới thêm công cụ.
Gộp cấu hình chỉ nên xét lại khi có số đo cho thấy các lượt Semgrep riêng là nút thắt.

### 19.4 Thiết kế tối thiểu

| Bước | Việc | File | Ghi chú |
|---|---|---|---|
| 0 | CI xanh trên pull request của P1; nâng giới hạn thời gian | `task.py`, `celery_app.py` | Điều kiện vào P2. L1 và L4 đã xử lý ở lần rà mục 18 |
| 1 | Golden cho `multi-cwe-v0.1` trên đầu vào tổng hợp cố định | `backend/tests/golden/` | Lưới an toàn trước khi sửa lớp ghép |
| 2 | Kiểu profile "chỉ phát hiện": các truy vấn của pack chuẩn ghim theo hash, CWE ánh xạ khai trong manifest cho từng rule, không có rule bằng chứng | `scanners/profile.py`; `profiles/sql-injection-v0.1/` | `js/sql-injection` khai ba CWE; không suy CWE từ tên rule |
| 3 | Bộ xử lý "phát hiện và giữ": mỗi vị trí được báo là một đơn vị, luôn ở danh sách rà, lý do giữ `no_filter_condition_for_family`, trạng thái bằng chứng `insufficient` | file mới `workflows/scans/detection.py`; `service.py` | Dùng `reconcile_findings(findings, [], {})` như đơn vị giữ hiện có; không qua `assess.py`. Mức ưu tiên của nhóm là quyết định của chủ đề án |
| 4 | Lớp ghép chọn bộ xử lý theo kiểu thành viên; vẫn đúng một thành viên tạo database | `families.py`: `Family.profile_type`, `_ordered`, `_claim`, vòng lặp thành viên | Thay đổi nhỏ nhất phá ràng buộc ở 19.1 |
| 5 | Nhóm `sql-injection` (CWE-89) và profile `multi-cwe-v0.2` với ba thành viên; `multi-cwe-v0.1` giữ nguyên | `families.FAMILIES`, `core/config.py`, `schemas.py`, `frontend/…/types`, `openapi.json` | Thêm, không sửa profile đã ghim |
| 6 | Lượt `semgrep-sql-injection` và `bandit-sql-injection`; mỗi cảnh báo vẫn là đơn vị riêng theo vị trí được báo | lớp ghép; rule đưa vào kho | Phần "B": lượt chạy có tên cho công cụ sàng lọc |
| 7 | Bộ định vị sink SQL và gộp cảnh báo của nhiều công cụ theo sink | file mới dưới `triage/` | Là hiện vật nghiên cứu: cần đặc tả và phản ví dụ riêng |
| 8 | Điều kiện gạn cho CWE-89 | — | Chỉ sau một giao thức ghi trước và một lượt đo riêng; không dùng lại G1–G4 |

Bước 1–5 là P2a (phương án A trong cấu trúc của B). Bước 6–7 là P2b. Bước 8 nằm ngoài P2.

### 19.5 Tiêu chí nghiệm thu P2a

1. Golden của bốn profile cũ và của `multi-cwe-v0.1` không đổi một byte; `legacy_regression.py` cho
   kết quả giống lần rà này.
2. Trên một snapshot phát triển có cả ba nhóm, `multi-cwe-v0.2` cho nhóm lệnh và nhóm đường dẫn đúng
   kết quả của `multi-cwe-v0.1`, và nhóm SQL đúng tập cảnh báo (rule, vị trí) của một lệnh
   `codeql database analyze` độc lập với cùng truy vấn.
3. Mỗi kết quả nằm trong đúng một đơn vị; không đơn vị nào lẫn nhóm; có kiểm thử cho cảnh báo SQL
   nằm trong một lời gọi lệnh và cho hai nhóm trên cùng một vùng mã.
4. **Không đơn vị nào của nhóm SQL bị gạn**, ở mọi kiểm thử và mọi lượt chạy; trạng thái bằng chứng
   chỉ là `insufficient` hoặc `unavailable`; SARIF không có `suppressions` cho nhóm này.
5. Lượt `codeql-sql-injection` lỗi hoặc chạy dở: cảnh báo của nó thành đơn vị
   `F10_FAMILY_NOT_RANKED`, hai nhóm kia không đổi; kiểm bằng lỗi tiêm trên stack thật.
6. Cảnh báo của `js/sql-injection` giữ nguyên `reported_cwes`, có `mapped_cwes` gồm cả ba CWE và
   thuộc nhóm `sql-injection`.
7. Trường hợp xấu nhất về thời gian nhỏ hơn giới hạn mềm, giới hạn cứng nhỏ hơn visibility timeout;
   chi phí từng lượt được ghi.
8. Không cần migration; dữ liệu cũ đọc như trước (so sánh API trên các lượt quét đã lưu).
9. CI xanh trên một pull request, và có một job chạy profile ghép bằng công cụ thật. *Ngày
   2026-11-16 chủ đề án tách tiêu chí này khỏi P2a: nó thuộc một đầu việc CI/CD riêng, làm sau.*
10. Không file bị ghim hay sổ đăng ký nghiên cứu nào thay đổi; không dùng nhãn; báo cáo chỉ nói
    "phát hiện và giữ", không nêu số giảm cảnh báo sai cho CWE-89.

### 19.6 Nguy cơ hồi quy cần theo dõi

- `families._ordered` và vòng lặp thành viên là nơi duy nhất P2a sửa mã đang chạy của P1; golden
  của lượt ghép (bước 1) phải có trước.
- Giới hạn thời gian và visibility timeout đổi cùng nhau; lệch một bên làm lượt quét đang chạy bị
  giao lại.
- Thêm giá trị vào `FamilyName` là đổi hợp đồng API: giao diện cũ phải bỏ qua được nhóm lạ.
- Khi bước 6 tới: mọi lượt chạy mới phải có tên riêng và cấu hình riêng. Không sửa `bandit.ini`, danh
  sách rule Semgrep hay cấu hình ESLint của nhóm lệnh, kể cả khi "chỉ thêm một rule".
- Kết quả bằng chứng lưu như cảnh báo (L4) nay được báo cáo tách riêng, nhưng chỉ khi thành viên ghi
  vai trò của từng kết quả. Bộ xử lý mới không nên lưu kết quả bằng chứng như cảnh báo; nếu có, nó
  phải ghi vai trò như `safety_evidence` đang làm.

## 20. Trạng thái P2a (2026-11-15)

P2a thêm profile `multi-cwe-v0.2`: một lượt quét xử lý CWE-78, CWE-22 và CWE-89. CWE-89 dùng truy
vấn chuẩn của CodeQL và **chỉ được phát hiện và giữ**: không xếp hạng, không gạn. Đây là các bước
1–5 của mục 19.4. Semgrep, Bandit và mọi cơ chế gạn cho CWE-89 chưa làm. Không nhãn nào được dùng,
không dữ liệu held-out hay cặp đã đóng băng nào được quét, không file bị ghim nào bị sửa.

**Trạng thái mã đã kiểm thử:** nhánh cục bộ `feat/multi-cwe-p2a`, dựng trên `ffc218b`. Mọi kiểm thử
ở mục này chạy trên cây làm việc trước khi commit; sau đó, theo quyết định của chủ đề án, thay đổi
được commit tách theo đầu việc trên nhánh này, **chưa push** lúc ghi (đã push sau đó, mục 22.7). Cây `backend/`, `frontend/`, `profiles/` đã kiểm thử có
mã Git `2e6ed328e7945274b8bc7aa0dbeac6cf0454c369` ở lượt hồi quy mục 20.5 (tính sau lượt chạy; từ
lúc dựng image tới lúc đó chỉ có file kiểm thử và tài liệu thay đổi) và
`081b3da00fd72afc6865f4be2499fd8be683a351` sau khi thêm kiểm thử trình duyệt của `v0.2`; mã ứng dụng
và profile giống nhau ở hai cây; image API và worker đang chạy chứa đúng mã ứng dụng
và profile của cây đó (so hash). Đầu ra thô: `artifacts/multi-cwe-p2a/` (không vào Git).

### 20.1 Đã làm

| Việc | File |
|---|---|
| Kiểu profile `detection`: ghim theo hash truy vấn của gói chuẩn CodeQL, khai CWE ánh xạ của từng rule và mức cố định | `backend/app/scanners/profile.py` (`DetectionProfile`, `load_detection_profile`) |
| Bộ xử lý "phát hiện và giữ": mỗi vị trí được báo là một đơn vị ở danh sách rà | `backend/app/workflows/scans/detection.py` (mới) |
| Lớp ghép chọn bộ xử lý theo kiểu thành viên; nhóm `sql-injection` | `backend/app/workflows/scans/families.py` |
| Thành viên `sql-injection-v0.1` và profile ghép `multi-cwe-v0.2` | `profiles/sql-injection-v0.1/`, `profiles/multi-cwe-v0.2/` |
| Cấu hình, hợp đồng API, lý do giữ mới, giới hạn thời gian | `core/config.py`, `workflows/scans/schemas.py`, `service.py`, `task.py`, `workers/celery_app.py` |
| Giao diện: lựa chọn profile, nhãn nhóm CWE-89, lý do giữ | `frontend/src/features/scans/`, `openapi.json`, `api-schema.d.ts` |
| CLI phát triển quét riêng một thành viên `detection` | `backend/scripts/scan_families.py` |

Giữ nguyên: `profiles/multi-cwe-v0.1/` và bốn profile cũ (không file nào đổi); G1–G4; mọi file bị
ghim bởi bản đăng ký nghiên cứu (`triage/*.py`, `analysis.py`, `semgrep.py`, `acquisition.py`);
`experiments/`, `rules/`, `tools/`; schema database (không migration mới; `alembic check` sạch).
`multi-cwe-v0.2` ghim hai thành viên đầu bằng đúng hash mà `multi-cwe-v0.1` ghim và dùng cùng phiên
bản cách ghép `family-composition-v0.1`.

Truy vấn đã ghim: `Security/CWE-089/SqlInjection.ql` của `codeql/python-queries` 1.8.11 (rule
`py/sql-injection`, CWE-89) và của `codeql/javascript-queries` 2.4.6 (rule `js/sql-injection`,
CWE-89, CWE-90, CWE-943). Mỗi ngôn ngữ có một lượt `codeql-sql-injection` trên database mà nhóm
lệnh đã tạo; không database nào được tạo thêm.

### 20.2 Đối chứng trước khi sửa mã

Trước khi sửa dòng mã nào (mã `ffc218b`, cây làm việc sạch), `multi-cwe-v0.1` được quét trên stack
thật với hai nguồn phát triển: `python artifacts/multi-cwe-p2a/scan_snapshot.py multi-cwe-v0.1
baseline-v0.1`. Kết quả đầy đủ (lượt quét, mọi đơn vị kèm cảnh báo, báo cáo, SARIF) ở
`artifacts/multi-cwe-p2a/baseline-v0.1/`.

| Nguồn | Snapshot | CWE-78 | CWE-22 |
|---|---|---|---|
| OWASP BenchmarkPython `f129148` | `0defda4c…` | 51 kết quả, 24 đơn vị, 2 gạn | 188 kết quả (125 cảnh báo phát hiện), 125 đơn vị, 62 gạn |
| Nguồn tổng hợp ba nhóm `artifacts/multi-cwe-p2a/dev-source/three/` (`app.py`, `server.js`, `routes.ts`; tự viết, không bao giờ được chạy) | `9a310328…` | 19 kết quả, 7 đơn vị, 1 gạn | 6 kết quả, 3 đơn vị, 0 gạn |

Hai kho thật đã dùng ở P1 (`pygoat@2aa4cc1`, `DSVPWA@961f86d`) lấy bản đối chứng từ lượt quét
`multi-cwe-v0.1` đã lưu trước khi sửa mã.

Cùng lúc, kết quả của `multi-cwe-v0.1` được ghim bằng tám file golden mới
(`backend/tests/golden/composite/multi-cwe-v0.1-*.json`,
`tests/workflows/scans/test_composite_golden.py`), sinh từ mã chưa sửa.

### 20.3 Đối chứng sau khi sửa: `v0.2` so với `v0.1`, và CWE-89 so với CodeQL chạy riêng

Lệnh: `scan_snapshot.py multi-cwe-v0.2 v0.2`, `scan_repo.py scan multi-cwe-v0.2 v0.2 …` cho hai kho
thật, rồi `python artifacts/multi-cwe-p2a/compare.py` (đầu ra: `comparison.txt`, `comparison.json`).
Lượt CodeQL riêng không dùng mã ứng dụng: trong một container của image worker, `codeql database
create` rồi `codeql database analyze` với đúng một truy vấn đã ghim, trên cùng snapshot
(`independent_codeql.sh`, `independent_repo.sh`; SARIF ở `independent/`).

| Nguồn | CWE-78 và CWE-22: `v0.2` so với đối chứng `v0.1` | CWE-89 trong `v0.2` | So với CodeQL chạy riêng |
|---|---|---|---|
| BenchmarkPython | 24 và 125 đơn vị: đơn vị, báo cáo theo nhóm và SARIF giống hệt | 0 cảnh báo | 0 và 0 |
| Nguồn tổng hợp ba nhóm | 7 và 3 đơn vị: giống hệt | 8 cảnh báo (4 `py/sql-injection`, 4 `js/sql-injection` ở `server.js` và `routes.ts`), 8 đơn vị | 8 và 8, khớp theo ngôn ngữ, rule và vị trí |
| `pygoat` (mã thật) | 4 và 3 đơn vị: giống hệt | 1 cảnh báo `py/sql-injection` (`dockerized_labs/sql_injection_lab/app.py:57`), 1 đơn vị | 1 và 1, khớp |
| `DSVPWA` (mã thật) | 3 và 2 đơn vị: giống hệt | 0 cảnh báo | 0 và 0 |
| `fportantier/vulpy@5249cc8` (mã thật, Python) | 1 và 1 đơn vị: giống hệt | 3 cảnh báo `py/sql-injection`, 3 đơn vị | 3 và 3, khớp |
| `anxolerd/dvpwa@4a8f4a4` (mã thật, Python) | 0 và 0 đơn vị | 0 cảnh báo | 0 và 0 |
| `OWASP/NodeGoat@c5cb68a` (mã thật, JavaScript) | 1 đơn vị CWE-78: giống hệt; không có CWE-22 | 2 cảnh báo `js/sql-injection`, 2 đơn vị | 2 và 2, khớp |
| `juice-shop/juice-shop@266448a` (mã thật, TypeScript và JavaScript) | 0 và 0 đơn vị ở cả hai lượt | 7 cảnh báo `js/sql-injection` trong bốn file `routes/*.ts`, 7 đơn vị | 7 và 7, khớp |

Juice Shop được thêm sau cùng (`large-source-CRITERIA.json`, ghi trước khi quét) vì chưa có cảnh báo
CWE-89 nào trên mã TypeScript thật. Trên kho này CodeQL **tự** báo lượt chạy JavaScript/TypeScript là
chưa hoàn tất (50 cảnh báo `js/parse-error` của trình trích xuất), ở cả `multi-cwe-v0.1` lẫn
`multi-cwe-v0.2`, nên lượt quét ghi `partial`; xem mục 20.4.

Ba kho cuối được thêm sau, để phép so với CodeQL chạy riêng không chỉ dựa trên nguồn tự viết. Tiêu
chí, quy tắc chọn (theo tên và mục đích công bố của kho, không theo đầu ra công cụ quét) và quy tắc
dừng được ghi trước khi quét ở `more-sources-CRITERIA.json`. `vulpy` chỉ được nêu trong một giao thức
như ứng viên bị loại trước khi quét; hai kho kia không có trong sổ đăng ký nào. Vì không có lượt quét
nào của ba kho này từ trước khi sửa mã, bản `multi-cwe-v0.1` để so được quét trên mã đã sửa — mã mà
bốn nguồn đầu cho thấy vẫn cho đúng kết quả `v0.1` cũ.

"Giống hệt" là so khóa đơn vị, vị trí, loại sink, mức, quyết định, lý do, ứng viên, công cụ, lý do
giữ, trạng thái bằng chứng, bản ghi gạn, phiên bản chính sách và từng cảnh báo (lượt chạy, rule, vị
trí, nhãn CWE). Ở mọi lượt `v0.2`: mỗi kết quả nằm trong đúng một đơn vị, 0 đơn vị lẫn nhóm, 0 kết
quả chưa xếp hạng, số kết quả SARIF bằng số kết quả đã lưu.

Với CWE-89 (21 cảnh báo trên năm nguồn có cảnh báo: 8 trên nguồn tổng hợp, 13 trên mã thật gồm 4
Python, 2 JavaScript và 7 TypeScript):

- Cả 21 đơn vị ở danh sách rà chính, mức `U`, quyết định `K10_DETECTED_KEPT`. **0 đơn vị bị gạn**; 0
  kết quả SARIF mang `suppressions`. Ở 14 đơn vị của lượt chạy hoàn tất, lý do giữ là
  `no_filter_condition_for_family` và trạng thái bằng chứng là "chưa đủ"; ở 7 đơn vị của Juice Shop
  có thêm `run_incomplete` và trạng thái là "không lấy được".
- Lưu và xuất SARIF giữ nguyên mã rule, vị trí, nhãn gốc của công cụ (`cwe-089`; với JavaScript
  `cwe-089`, `cwe-090`, `cwe-943`), CWE ánh xạ theo manifest (`CWE-89`; `CWE-89`, `CWE-90`,
  `CWE-943`) và nguồn cảnh báo (công cụ `codeql`, lượt `codeql-sql-injection`).
- Chỗ hai nhóm gặp nhau trên nguồn tổng hợp, quét bằng công cụ thật: `app.py:67` có cảnh báo CWE-89
  (cột 55) nằm bên trong lời gọi `os.system` của nhóm lệnh (cột 16) và `app.py:74` có cảnh báo
  CWE-89 và CWE-22 trên cùng một dòng. Mỗi cảnh báo ở đơn vị của nhóm mình.

**Hai lần công cụ so sánh báo lệch, cả hai do cách so sánh** (bản đầu ra đầu tiên giữ ở
`comparison-first-attempt.txt`):

1. So với CodeQL chạy riêng: tôi điền `endLine` cho SARIF độc lập trong khi ứng dụng lưu vùng mã như
   công cụ viết (thiếu `endLine` thì để trống). Vùng mã gốc giống nhau.
2. Một lượt `multi-cwe-v0.1` chạy lại sau khi sửa mã khác bản đối chứng ở nhóm CWE-22: CodeQL ghi hai
   kết quả của cùng file `BenchmarkTest00090.py` theo thứ tự ngược lại, nên chỉ số trong raw ID đổi
   chỗ. Khóa đơn vị, vị trí và quyết định của 125 đơn vị giống hệt. Hai lượt `multi-cwe-v0.1` chạy
   thêm trên cùng mã cho đúng thứ tự của bản đối chứng; bốn lượt lưu trước khi sửa mã cũng ổn định
   (`order-stability.txt`). Hiện tượng gặp 1 lần trong 3 lượt và không phụ thuộc mã ứng dụng. Công
   cụ so sánh nay so theo nội dung (lượt chạy, rule, file, vùng mã) thay vì theo chỉ số.

Sau khi sửa công cụ so sánh, mọi phép kiểm ở cả tám nguồn đều đạt.

### 20.4 Ca lỗi có kiểm soát

Trên stack thật, một worker thứ hai cùng image với tệp bọc `codeql` (như mục 17.4, điểm 9), nguồn
tổng hợp ba nhóm; mỗi lượt được so theo nội dung với một lượt sạch chạy cùng cách
(`python artifacts/multi-cwe-p2a/sql_faults.py`, đầu ra `sql-faults.txt`).

| Lỗi tiêm vào lượt `codeql-sql-injection` | Lượt quét | Nhóm CWE-89 | Nhóm CWE-78 và CWE-22 |
|---|---|---|---|
| Không lỗi | `completed` | 8 đơn vị `K10_DETECTED_KEPT`, 0 gạn | 7 và 3 đơn vị |
| Phân tích xong, SARIF bị đánh dấu "chưa hoàn tất" (`executionSuccessful: false`) | `partial`; lượt chạy ghi `partial` ở cả hai ngôn ngữ | 8 cảnh báo vẫn là 8 đơn vị `K10_DETECTED_KEPT` ở danh sách rà, lý do giữ thêm `run_incomplete`, bằng chứng "không lấy được"; đủ 8 trong SARIF, 0 `suppressions` | Giống lượt sạch |
| Phân tích xong, ghi SARIF, rồi thoát mã lỗi | `partial`; lượt chạy ghi `failed` ở cả hai ngôn ngữ | 8 cảnh báo đã thu được thành 8 đơn vị `F10_FAMILY_NOT_RANKED`, mức U, danh sách rà, bằng chứng "không lấy được"; đủ 8 trong SARIF, 0 `suppressions` | Giống lượt sạch |
| Thất bại trước khi ghi kết quả | `partial`; lỗi ghi "produced no SARIF output" | Không có cảnh báo nào để giữ; nhóm ghi `failed` | Giống lượt sạch |

**Lượt chạy dở tự phát.** Trên Juice Shop không có lỗi tiêm nào: chính CodeQL báo 50 cảnh báo
`js/parse-error` nên lượt `codeql-sql-injection` của JavaScript/TypeScript ghi `partial`. Bảy cảnh
báo CWE-89 nó đã báo vẫn thành bảy đơn vị ở danh sách rà với `run_incomplete`, 0 gạn, đủ bảy trong
SARIF, và khớp lượt CodeQL chạy riêng. Lượt `codeql` của nhóm lệnh trên cùng kho cũng `partial` ở cả
hai profile.

Cảnh báo của rule không được ghim chỉ có kiểm thử với công cụ giả lập (`test_sql_family.py`).

**Trên trình duyệt thật** (Chromium, stack thật, `node ../artifacts/multi-cwe-p2a/ui_check.mjs`, đầu
ra `ui-check.json` và hai ảnh chụp): biểu mẫu tạo scan có profile mới kèm mô tả; trang lượt quét
`v0.2` của nguồn tổng hợp liệt kê ba nhóm; lọc theo CWE-89 cho đúng 8 đơn vị của cả ba file, đều
"Chưa đủ bằng chứng" và ở danh sách rà chính; danh sách "Đã gạn" của nhóm này rỗng; chi tiết một đơn
vị TypeScript hiện nhãn gốc `cwe-089, cwe-090, cwe-943`, CWE ánh xạ `CWE-89, CWE-90, CWE-943`, nhóm
và lượt chạy `codeql-sql-injection`; bảng trước–sau có dòng CWE-89 với 8 cảnh báo, 0 gạn. Trang của
lượt quét có lượt CWE-89 thất bại ghi "Scan hoàn thành một phần", hai ngôn ngữ `failed`, và 8 đơn vị
giữ lại với "Không lấy được bằng chứng".

### 20.5 Kiểm thử hồi quy

Một lệnh trên trạng thái mã cuối: `bash artifacts/multi-cwe-p2a/final/run_all.sh` (đầu ra `run.txt`
và các file cùng thư mục).

| # | Lệnh | Đạt | Bỏ qua |
|---|---|---|---|
| 1 | `uv run pytest -q -rs --cov` (SQLite, công cụ giả lập) | 652 | 2 (`test_process.py:65`, `:157`, nhóm tiến trình POSIX trên Windows) |
| 2 | `docker compose --profile test run --build --rm test` (PostgreSQL, công cụ giả lập) | 654 | 0 |
| 3 | `ruff check`, `ruff format --check`, `mypy`, `pip-audit` | sạch | — |
| 4 | `python -m unittest discover -s experiments/tests` (Python 3.12) | 153 | 0 |
| 5 | `npm run check`, `npm run build`, `npm run test:e2e` (API giả lập) | Vitest 80; Playwright 2 | 1 lúc chạy; 2 sau khi thêm kiểm thử stack thật của `v0.2` (cả hai chạy riêng ở dòng 7 và 9) |
| 6 | `scripts.export_openapi` so với `frontend/openapi.json`; `scripts.check_worker` | giống hệt; worker nhận cả sáu profile | — |
| 7 | `npx playwright test multi-cwe-full-stack` (công cụ thật, `multi-cwe-v0.1` từ biểu mẫu tới SARIF) | 1: 239 kết quả, 149 đơn vị, 64 gạn, như trước | 0 |
| 8 | `legacy_regression.py` (công cụ thật, bốn profile cũ so với lượt quét lưu ngày 14/11) | 4/5 giống hệt; ca v0.1 như mục 18.3 | — |
| 9 | `FULL_STACK_URL=… npx playwright test multi-cwe-v02-full-stack` (công cụ thật, `multi-cwe-v0.2` từ biểu mẫu tới SARIF; thêm sau lượt chạy trên, mã ứng dụng không đổi) | 1 | 0 |

Dòng 9 là kiểm thử mới `frontend/tests/e2e/multi-cwe-v02-full-stack.spec.ts`: chọn profile ba nhóm
trên biểu mẫu, quét `pygoat@2aa4cc1` bằng công cụ thật, chờ trang tự cập nhật, lọc theo CWE-89, mở
chi tiết đơn vị, tải báo cáo JSON và SARIF. Kết quả lượt `ad3b3994…`: ba nhóm, 15 kết quả, 8 đơn vị,
1 đơn vị CWE-89 ở danh sách rà, SARIF đủ 15 kết quả và kết quả CWE-89 không mang `suppressions`. Đầu
ra: `artifacts/multi-cwe-p2a/e2e-v02/`.

Trong dòng 1 và 2:

- 15 golden của bốn profile cũ không đổi.
- 8 golden của `multi-cwe-v0.1` sinh từ mã chưa sửa vẫn khớp sau khi sửa
  (`golden-v0.1-before-change.sha256`: 8/8 file không đổi một byte).
- 8 golden mới ghim `multi-cwe-v0.2`.
- Kiểm thử mới: `tests/scanners/test_detection_profile.py` (17), `tests/workflows/scans/
  test_sql_family.py` (25), và hai kiểm thử giao diện trong `families.test.tsx`.
- Hai kiểm thử cũ dùng "sql-injection" làm ví dụ về tên **không tồn tại** được đổi sang một tên
  khác; ý nghĩa của chúng không đổi.

### 20.6 Thời gian quét và giới hạn chạy

Giây của từng bước CodeQL (worker đã chạy các truy vấn ít nhất một lần; mỗi ô một lần đo):

| Bước | BenchmarkPython `v0.1` (trước) | BenchmarkPython `v0.2` | Nguồn tổng hợp `v0.1` (trước) | Nguồn tổng hợp `v0.2` |
|---|---|---|---|---|
| Python `codeql-create` | 15,5 | 14,9 | 2,7 | 2,9 |
| Python `codeql` | 11,2 | 11,1 | 9,4 | 8,7 |
| Python `codeql-evidence` | 9,8 | 10,1 | 6,6 | 7,3 |
| Python `codeql-path-traversal` | 8,3 | 8,8 | 5,8 | 5,6 |
| Python `codeql-sql-injection` | — | 6,4 | — | 5,5 |
| JS/TS `codeql-create` | 7,3 | 7,4 | 5,4 | 5,4 |
| JS/TS `codeql` | 8,4 | 8,5 | 7,8 | 7,6 |
| JS/TS `codeql-sql-injection` | — | 5,1 | — | 5,2 |
| Mọi bước của lượt quét | 76,9 | 88,3 | 47,3 | 57,9 |

- Hai lượt CWE-89 thêm khoảng 11 giây cho một lượt quét (+15% và +22% trên hai nguồn nhỏ này). Các
  bước của hai nhóm cũ không đổi quá sai số giữa các lần đo. Trên Juice Shop, kho lớn nhất đã quét:
  78,0 giây với `v0.1` và 87,6 giây với `v0.2`; lượt CWE-89 của JavaScript/TypeScript mất 9,8 giây
  trên database tạo trong 17,7 giây.
- **Lần đầu sau khi dựng lại image** bộ đệm biên dịch truy vấn của CodeQL trống: lượt `v0.2` đầu
  tiên mất 297 giây cho cùng nguồn, trong đó `codeql-sql-injection` là 21,8 giây (Python) và 53,5
  giây (JS/TS). Chi phí này có ở mọi profile, không riêng CWE-89.
- **Có cần chỉnh giới hạn chạy: có, vì phép tính trường hợp xấu nhất, không vì số đo.** Giới hạn mềm
  của task phải lớn hơn tổng timeout của mọi bước (`task.worst_case_seconds`): `multi-cwe-v0.1` cần
  8.760 giây, `multi-cwe-v0.2` cần 9.960 giây (thêm hai lượt 600 giây), vượt giới hạn mềm cũ 9.000
  giây. Đã chỉnh: giới hạn mềm 10.200 giây, giới hạn cứng 11.700 giây, visibility timeout của broker
  từ 3 lên 4 giờ (14.400 giây). Kiểm thử `test_task_time_limits_…` chạy cho cả sáu profile. Timeout
  600 giây của lượt CWE-89 bằng timeout của các bước khác của nhóm lệnh; số đo lớn nhất gặp là 53,5
  giây.

### 20.7 Quyết định kỹ thuật cần chủ đề án biết

- **Mức `U` cho mọi đơn vị CWE-89.** Nhóm chưa có chính sách xếp hạng nào được đo, nên mức `U` ở
  đây nghĩa là "chưa xếp hạng". Hệ quả: trong hàng đợi, cảnh báo CWE-89 đứng sau P1 và P2 của hai
  nhóm kia. Mức này được ghim trong manifest của `sql-injection-v0.1`; đổi nó là một phiên bản
  profile mới.
- **Visibility timeout của broker tăng lên 4 giờ** cho mọi lượt quét: một task bị mất worker sẽ được
  giao lại muộn hơn một giờ so với trước.
- **Phiên bản cách ghép giữ là `family-composition-v0.1`.** Đổi hằng số này sẽ làm đổi phiên bản ghi
  trong lượt quét và mã của đơn vị giữ ở `multi-cwe-v0.1`.
- **`sql-injection-v0.1` không chọn được như một profile riêng**: nó cần database do thành viên khác
  tạo.

### 20.8 Chưa kiểm chứng

- **CI trên GitHub chưa chạy**, và chưa có job CI nào quét profile ghép bằng công cụ thật. Đây là
  tiêu chí 9 của mục 19.5; chủ đề án đã tách nó khỏi P2a thành một đầu việc CI/CD riêng (2026-11-16),
  nên nó không còn là điều kiện của P2a nhưng vẫn là việc chưa làm.
- **Cảnh báo CWE-89 trên mã thật có 13**, trên bốn kho (`pygoat` 1, `vulpy` 3, `NodeGoat` 2,
  Juice Shop 7); ba trong tám nguồn không có cảnh báo CWE-89 nào. Kho lớn nhất đã quét là Juice Shop
  (tạo database JavaScript/TypeScript khoảng 20 giây); **chưa có số đo trên kho lớn hơn thế**.
  BenchmarkPython có 16 ca kiểm thử thuộc loại `sqli` theo cột danh mục của
  file kết quả mong đợi của nó, nhưng truy vấn chuẩn không báo ca nào, cả trong ứng dụng lẫn khi chạy
  riêng; không nhãn nào được dùng để đánh giá ở P2a. *Nguyên nhân được tìm ở P2b: mục 20.11.*
- **Cảnh báo của rule không được ghim** chỉ có kiểm thử với công cụ giả lập (mục 20.4).
- Hai kiểm thử trình duyệt trên stack thật không nằm trong bộ chạy mặc định (bị bỏ qua khi không có
  `FULL_STACK_URL`); chúng được chạy tay như ở mục 20.5.
- Nhánh `feat/multi-cwe-p2a` chưa push lúc ghi; đã push tới `402566f` sau đó (mục 22.7).

### 20.9 Kết luận

**P2a hoàn tất.** Có kết quả đối chứng thực tế (mục 20.2–20.4) và kiểm thử hồi quy đạt (mục 20.5).
Chín tiêu chí của mục 19.5 thuộc P2a đều có bằng chứng. Tiêu chí 9 (CI xanh và một job quét profile
ghép bằng công cụ thật) được chủ đề án tách thành đầu việc CI/CD riêng ngày 2026-11-16 và **chưa
được làm**. Các giới hạn ở mục 20.8 đi kèm kết luận này.

Bước tiếp theo theo mục 19.4 là P2b (lượt `semgrep-sql-injection`, `bandit-sql-injection`, bộ định vị
sink SQL); điều kiện gạn cho CWE-89 vẫn nằm ngoài P2.

### 20.10 Bổ sung nghiệm thu: dữ liệu đã lưu đọc bằng API của P1 và của P2a (2026-11-16)

Bổ sung cho tiêu chí 8 của mục 19.5 ("dữ liệu cũ đọc như trước"), làm ở bước 1 của P2b.

- **Cách làm.** Database `triage` được sao bằng `pg_dump` thành `p2b_readonly`, đặt
  `default_transaction_read_only = on`, đọc bằng một vai trò chỉ có quyền `SELECT`. Mã `backend/` ở
  `ffc218b` (P1) và ở `aea3dc2` (P2a) được lấy bằng `git archive`, mỗi bản chạy trong image kiểm thử
  và chỉ gọi `GET` qua `TestClient`: lượt quét, mọi trang đơn vị, chi tiết từng đơn vị, báo cáo và
  SARIF. Lệnh: `artifacts/multi-cwe-p2b/api-compare/dump_api.py`, so sánh bằng `compare_api.py` và
  `compare_v02.py`; đầu ra `comparison.txt`, `comparison-v02.txt` cùng thư mục.
- **Kết quả.** 444 lượt quét đã lưu. 426 lượt cho phản hồi giống hệt ở cả hai bản mã: mọi lượt của
  `command-injection-v0.1` (7), `-v0.2` (169), `-v0.3` (203), `path-traversal-v0.2` (20) và
  `multi-cwe-v0.1` (27). 18 lượt khác nhau, **đều là `multi-cwe-v0.2`**, tức dữ liệu do chính P2a
  tạo, mà mã P1 chưa biết nhóm `sql-injection`:
  - 6 lượt có nhóm `sql-injection` nhưng 0 đơn vị CWE-89 (không có cảnh báo CWE-89): mã P1 đọc
    được, mọi phản hồi 200, chỉ khác ở danh sách nhóm (2 nhóm thay vì 3);
  - 12 lượt có đơn vị CWE-89: mã P1 trả 500 cho trang đơn vị và báo cáo (kiểu tên nhóm của P1 chưa
    có `sql-injection`); SARIF vẫn trả 200, nhưng kết quả SQL mang `cwe: null` và
    `evidenceState: not_refuted`, còn mã P2a ghi `CWE-89` và `insufficient`.
- **Chênh lệch ngoài nhóm `sql-injection`: 0.** Ở 12 lượt mà trang đơn vị của P1 lỗi, chi tiết đơn
  vị của hai nhóm kia không so được qua API của P1; phần đó **chưa xác minh**.
- **Kết luận.** Dữ liệu ghi trước P2a đọc giống hệt bằng mã P2a. Mã P1 không đọc trọn được dữ liệu có
  nhóm CWE-89; đây là chiều không tương thích ngược về sau (mã cũ, dữ liệu mới), không phải hồi quy.

### 20.11 Vì sao CodeQL không báo ca `sqli` nào của BenchmarkPython (2026-11-16)

Bước 2 của P2b, làm **trước** khi Semgrep hay Bandit chạy với luật CWE-89. Đầu ra:
`artifacts/multi-cwe-p2b/codeql-baseline/` (`summary.txt`, truy vấn chẩn đoán `Diag*.ql`, lượt hợp lệ
ở `out3/`).

| Kiểm tra | Kết quả |
|---|---|
| Ca theo nhãn chuẩn (`expectedresults-0.1.csv`, loại `sqli`) | 16 ca: 5 đúng, 11 sai |
| File đưa vào database | 1.236 file Python; đủ 16 file `testcode/` của các ca và `helpers/db_sqlite.py` |
| Nhật ký trích xuất | Một thông báo duy nhất: "Could not guess Python version, will use default: Python 3" |
| Trạng thái truy vấn `py/sql-injection` | `executionSuccessful: true`; thông báo 2.487 mức `none`, 9 mức `note`; 0 kết quả |
| Nguồn (dữ liệu request) | Được nhận ở cả 16 file |
| Sink (lời gọi thực thi SQL) | 16 lời gọi `cur.execute(...)` trong 16 file **không** được nhận là `SqlExecution`; cả database chỉ có 1 sink, ở `helpers/db_sqlite.py` |
| Biến thể một biến (bản sao tạm, chỉ đổi kết nối thành `sqlite3.connect(":memory:")`) | Cả 16 lời gọi thành sink; truy vấn báo 2 ca, `00454` và `00455`, đều đúng |

**Kết luận có căn cứ:** CodeQL báo 0 vì kết nối đến từ hàm của chính benchmark,
`helpers.db_sqlite.get_connection()`, mà mô hình PEP 249 của CodeQL không nhận ra, nên `cursor()` và
`execute()` trên kết nối đó không phải sink SQL. Biến thể chỉ đổi đúng điểm đó và làm sink xuất hiện.
Ba ca đúng còn lại vẫn không được báo trong biến thể; nguyên nhân của ba ca đó **chưa xác định** (không
được tìm hiểu thêm). Kết quả của biến thể không phải số đo của profile nào và không vào bảng ở mục
21.6.

## 21. Trạng thái P2b (2026-11-16)

P2b thêm profile `multi-cwe-v0.3`: nhóm CWE-89 chạy ba công cụ, **Semgrep** (Python và
JavaScript/TypeScript), **Bandit** (Python) và **CodeQL**, và chỉ gộp cảnh báo của chúng khi có căn
cứ chúng trỏ đến cùng một điểm thực thi truy vấn SQL. Đây là bước 6–7 của mục 19.4. CWE-89 vẫn **chỉ
được phát hiện và giữ**: không xếp hạng, không gạn. `multi-cwe-v0.2` giữ nguyên làm mốc CodeQL. Không
dữ liệu held-out hay cặp đã đóng băng nào được quét, không file bị ghim nào bị sửa, G1–G4 giữ nguyên.
CI/CD và tự động gạn CWE-89 nằm ngoài P2b.

**Trạng thái mã đã kiểm thử:** nhánh cục bộ `feat/multi-cwe-p2a` tại `aea3dc2` cộng thay đổi **chưa
commit**, chưa push (sau đó commit và push, mục 21.7 và 22.7). Cây đã kiểm thử và lệnh: mục 21.7. Hai lượt quét có nhãn chạy trên mã ứng dụng
có hash `83c58e8179b5ff7b` (giống hệt trong image worker) và profile có hash ở mục 21.1
(`artifacts/multi-cwe-p2b/labeled-run-state.txt`). Đầu ra thô: `artifacts/multi-cwe-p2b/` (không vào
Git).

### 21.1 Đã làm

| Việc | File |
|---|---|
| 37 file luật CWE-89 của `semgrep/semgrep-rules` ở `a84ff9cc`, chép nguyên văn, chọn cơ học (mục 21.6) | `rules/semgrep/sql-injection-v0.1/` (mới; `LICENSE`, `README.md`) |
| Lượt Semgrep và Bandit có tên của một thành viên: SARIF, nhật ký, luật dàn sẵn và raw ID mang tên lượt; mỗi file luật một thư mục `r<index>` | `backend/app/scanners/passes.py` (mới) |
| Bộ định vị lời gọi thực thi truy vấn SQL của Python, `sql-call-site-v1` | `backend/app/workflows/scans/sql_sites.py` (mới) |
| Gộp theo lời gọi; đơn vị theo vị trí và công cụ khi không định vị được; ID luật thượng nguồn | `backend/app/workflows/scans/detection.py` (`keep_detected_v2`, `canonical_rule_id`) |
| Manifest `detection` schema 2: công cụ, luật ghim kèm ID thượng nguồn, Bandit, `units` | `backend/app/scanners/profile.py` |
| Lớp ghép chạy lượt Semgrep/Bandit của thành viên trước lượt CodeQL; trạng thái nhóm tính trên mọi lượt | `backend/app/workflows/scans/families.py` |
| Giới hạn thời gian theo mọi lượt thành viên | `task.py`, `workers/celery_app.py` |
| Thành viên `sql-injection-v0.2` và profile ghép `multi-cwe-v0.3` | `profiles/sql-injection-v0.2/`, `profiles/multi-cwe-v0.3/` |
| Cấu hình, hợp đồng API, lựa chọn profile trên giao diện | `core/config.py`, `workflows/scans/schemas.py`, `frontend/openapi.json`, `src/types/api-schema.d.ts`, `src/features/scans/api/create-scan.ts` |
| Kiểm thử | `tests/scanners/test_member_passes.py`, `tests/workflows/scans/test_sql_sites.py`, `test_sql_multitool.py` (mới); `tests/scanners/test_detection_profile.py`; `frontend/tests/integration/scans/families.test.tsx`; `frontend/tests/e2e/multi-cwe-v03-full-stack.spec.ts` (mới) |

**Ghim.** Semgrep CE 1.178.0; Bandit 1.9.4 với `tools/bandit/bandit.ini` đã ghim (SHA-256
`1b314515…`) và đúng ba test Bandit tự gán CWE-89: `B608`, `B610`, `B611`; CodeQL 2.27.1 với cùng hai
truy vấn như `sql-injection-v0.1`. 25 file luật Python và 12 file JavaScript/TypeScript, mỗi file ghim
SHA-256, rule ID và ID thượng nguồn. Hash: `profiles/sql-injection-v0.2/profile.json`
`39498b0e9d7f5ce8f0e11b57aa3b80519dcc4454541be17b3cb169d85831487b`,
`profiles/multi-cwe-v0.3/profile.json`
`7f7b752875ffd9573ff8b7abc8e9cf45bf6bc8f031df16d593f500d176aa88d1`. `multi-cwe-v0.3` ghim hai thành
viên đầu bằng đúng hash mà `multi-cwe-v0.2` ghim, cách ghép vẫn là `family-composition-v0.1`.

Giữ nguyên: `profiles/multi-cwe-v0.1/`, `multi-cwe-v0.2/`, `sql-injection-v0.1/` và bốn profile cũ;
mọi file bị ghim bởi bản đăng ký nghiên cứu; `experiments/`, `tools/`; schema database (không
migration).

### 21.2 Quy tắc gộp và nhãn đã cài đặt

- **Python.** Cảnh báo của bất kỳ công cụ nào chỉ thành một đơn vị khi vùng mã mỗi cảnh báo báo nằm
  trọn trong **cùng một** lời gọi thực thi truy vấn mà bộ định vị tìm được: phương thức `execute`,
  `executemany`, `executescript`, `raw`, `extra`, hoặc lời gọi `RawSQL`; khi lời gọi lồng nhau, lấy
  lời gọi trong cùng. Không định vị trên dòng có ký tự ngoài ASCII (các công cụ đếm cột khác nhau ở
  đó); vùng không có cột không gộp được; vùng một dòng thiếu `endLine` kết thúc ở dòng bắt đầu (SARIF
  2.1.0, mục 3.30.6).
- **Mọi trường hợp khác** (không có lời gọi chứa trọn vùng, mơ hồ, file không phân tích được,
  JavaScript/TypeScript): mỗi vị trí được báo **của mỗi công cụ** là một đơn vị riêng. Đơn vị chỉ có
  cảnh báo CodeQL giữ cách định danh của `sql-injection-v0.1`. JavaScript/TypeScript chưa có bộ định
  vị, nên chưa có cảnh báo nào được gộp giữa công cụ ở ngôn ngữ này.
- **Luật.** Semgrep đặt tên luật theo thư mục của file luật, nên mỗi file được dàn vào thư mục
  `r<index>` của nó; ID đó được dịch về ID thượng nguồn của file đã ghim, lưu ở `rule_id` và xuất ở
  `ruleId` của SARIF. ID gốc (có thư mục tạm của lượt quét) giữ ở `raw_rule_id` và trong kết quả gốc.
- **CWE.** `reported_cwes` là nhãn của chính công cụ (hai luật Semgrep thượng nguồn ghi CWE-704 và
  CWE-915, và được giữ như vậy); `mapped_cwes` lấy từ manifest (CWE-89; `js/sql-injection` ghi CWE-89,
  CWE-90, CWE-943).
- **Quyết định.** Mọi đơn vị ở mức U, `K10_DETECTED_KEPT`, lý do giữ `no_filter_condition_for_family`,
  trạng thái bằng chứng `insufficient`. Một lượt lỗi hoặc chạy dở làm nhóm của ngôn ngữ đó ở trạng
  thái `partial`: cảnh báo của các lượt còn lại vẫn thành đơn vị, thêm `run_incomplete`, bằng chứng
  `unavailable`. Luật không được ghim làm nhóm giữ cảnh báo ở `F10_FAMILY_NOT_RANKED`.

### 21.3 Luồng tích hợp trên stack thật, nguồn không nhãn

Trên stack dựng từ cây đã kiểm thử, `multi-cwe-v0.3` quét sáu nguồn phát triển không nhãn, mỗi nguồn
một lần, rồi so theo nội dung với lượt `multi-cwe-v0.2` đã lưu ở P2a trên cùng snapshot
(`python artifacts/multi-cwe-p2b/scan.py …`, `compare_v03.py dev …`; đầu ra `dev/`,
`dev/compare-v03.txt`). Phép so: đơn vị, báo cáo theo nhóm và kết quả SARIF của CWE-78 và CWE-22
bằng nhau; tập cảnh báo CodeQL của nhóm SQL bằng nhau; mỗi kết quả nằm trong đúng một đơn vị, không
đơn vị nào lẫn nhóm, SARIF có đủ mọi kết quả, không đơn vị SQL nào bị gạn hay mang `suppressions`.

| Nguồn | Lượt `v0.3` | Trạng thái `v0.2` → `v0.3` | Cảnh báo CWE-89 CodeQL / Semgrep / Bandit | Mục rà CWE-89 `v0.2` → `v0.3` | Mục chứa cảnh báo của ≥ 2 công cụ | CWE-78, CWE-22 như `v0.2` |
|---|---|---|---|---|---|---|
| Tổng hợp ba nhóm | `1e694a8d` | completed → completed | 8 / 18 / 4 | 8 → 12 | 4 | Có (7 và 3 đơn vị) |
| `pygoat@2aa4cc1` | `710b72e4` | completed → completed | 1 / 6 / 1 | 1 → 5 | 1 | Có (4 và 3) |
| `vulpy@5249cc8` | `b013890e` | completed → completed | 3 / 12 / 6 | 3 → 6 | 6 | Có (1 và 1) |
| `DSVPWA@961f86d` | `bf684899` | completed → completed | 0 / 2 / 2 | 0 → 2 | 2 | Có (3 và 2) |
| `dvpwa@4a8f4a4` | `ef46639b` | completed → completed | 0 / 2 / 1 | 0 → 2 | 0 | Có (0 và 0) |
| `NodeGoat@c5cb68a` | `c56431b7` | completed → **partial** | 2 / 0 / — | 2 → 2 | 0 | Có (1 và 0) |

Mọi phép so đạt ở cả sáu nguồn. Hai điều cần biết khi đọc:

- **NodeGoat chuyển sang `partial`.** Lượt `semgrep-sql-injection` của JavaScript/TypeScript tự ghi
  chưa hoàn tất: SARIF của nó có một thông báo "Syntax error" ở `app/assets/vendor/jquery.min.js`.
  Lượt Semgrep bằng chứng của nhóm lệnh cũng ghi `partial` ở cả `v0.2` và `v0.3` (ở `v0.3` SARIF của
  nó có đúng thông báo đó), nhưng lượt bằng chứng không quyết định trạng thái lượt quét; lượt của
  thành viên CWE-89 thì có. Hai cảnh báo CodeQL vẫn là hai đơn vị ở
  danh sách rà, bằng chứng `unavailable`.
- **Công cụ so sánh được chỉnh hai lần trong lúc so, không sửa mã ứng dụng.** (1) Semgrep ghi thư mục
  tạm của lượt quét (`tmp.scan-<id>-<ngẫu nhiên>.`) vào raw ID của luật lệnh: khác nhau giữa hai lượt
  bất kỳ, như đã biết từ P1a; phép so bỏ tiền tố đó. (2) CodeQL ghi `relatedLocations` của một kết quả
  CWE-22 ở `vulpy` theo thứ tự khác và đánh số theo thứ tự ấy; phép so coi chúng là một tập, bỏ số.
  Vùng mã, rule và quyết định giống hệt.

Lượt đầu tiên của `multi-cwe-v0.3` (`a5fe7be1`, nguồn tổng hợp) cho thấy cảnh báo CodeQL không được
gộp vào lời gọi: CodeQL bỏ `endLine` ở vùng một dòng. Bộ định vị được sửa theo SARIF 2.1.0 và có kiểm
thử (3 kiểm thử hỏng khi bỏ bản sửa), trước mọi lượt quét có nhãn; hash profile không đổi vì profile
không ghim mã ứng dụng (lệch giao thức D2). Bảng trên là các lượt sau khi sửa.

Kiểm thêm, theo từng kết quả (`sarif_preserved.py`, đầu ra `sarif-preserved.txt`) trên sáu lượt này và
hai lượt có nhãn: tập (lượt chạy, rule, file, vùng) của SARIF xuất ra bằng đúng tập của các cảnh báo
đã lưu (tổng 413 kết quả); mỗi kết quả giữ vùng và thông điệp của kết quả gốc của công cụ và đúng CWE
công cụ báo; 70 kết quả Semgrep CWE-89 có raw ID truy được về đúng file luật đã ghim có ID thượng
nguồn bằng `ruleId` đã xuất; 0 kết quả CWE-89 mang `suppressions`. Đạt cả tám lượt.

### 21.4 Ca lỗi có kiểm soát

Trên stack thật, một worker thứ hai cùng image nghe hàng đợi `faults`, với tệp bọc `semgrep`, `bandit`
và `codeql` đứng đầu `PATH` (`artifacts/multi-cwe-p2b/fault/`). Tệp bọc gọi công cụ thật, trừ đúng một
lỗi ghi trong `fault/mode` và chỉ cho lượt của thành viên CWE-89. Nguồn: snapshot tổng hợp ba nhóm.
Mỗi lượt lỗi được so theo nội dung với một lượt sạch chạy cùng cách
(`python artifacts/multi-cwe-p2b/sql_tool_faults.py`, đầu ra `sql-tool-faults.txt`; lỗi của CodeQL:
`sql_tool_faults.py sql-codeql-faults sql-pass-fails sql-pass-exits-nonzero`, đầu ra
`sql-codeql-faults.txt`).

| Lỗi tiêm vào | Lượt quét | Lượt hỏng | Nhóm CWE-89 | Cảnh báo của các công cụ còn lại | CWE-78, CWE-22 |
|---|---|---|---|---|---|
| Không lỗi (hai lượt sạch) | `completed` | — | 30 cảnh báo, 12 đơn vị `K10_DETECTED_KEPT`, `insufficient` | — | 7 và 3 đơn vị |
| Semgrep CWE-89 thoát lỗi, không ghi SARIF | `partial` | `semgrep-sql-injection`, cả hai ngôn ngữ: `failed` | 12 cảnh báo (CodeQL 8, Bandit 4), 8 đơn vị K10, `run_incomplete`, `unavailable` | Giống lượt sạch | Giống lượt sạch |
| Semgrep CWE-89 ghi SARIF rồi thoát lỗi | `partial` | như trên | 30 cảnh báo, 12 đơn vị K10, `run_incomplete`, `unavailable` (18 cảnh báo Semgrep đã thu vẫn được giữ) | Giống lượt sạch | Giống lượt sạch |
| Bandit CWE-89 thoát lỗi, không ghi SARIF | `partial` | `bandit-sql-injection` (Python): `failed` | 26 cảnh báo; 4 đơn vị Python `run_incomplete`, `unavailable`; 8 đơn vị JS/TS `insufficient` | Giống lượt sạch | Giống lượt sạch |
| CodeQL CWE-89 thoát lỗi, không ghi SARIF | `partial` | `codeql-sql-injection`, cả hai ngôn ngữ: `failed` | 22 cảnh báo (Semgrep 18, Bandit 4), 8 đơn vị K10, `run_incomplete`, `unavailable` | Giống lượt sạch | Giống lượt sạch |
| CodeQL CWE-89 ghi SARIF rồi thoát lỗi | `partial` | như trên | 30 cảnh báo, 12 đơn vị K10, `run_incomplete`, `unavailable` | Giống lượt sạch | Giống lượt sạch |

Mọi lượt: mỗi kết quả trong đúng một đơn vị, SARIF đủ kết quả, mọi đơn vị CWE-89 ở danh sách rà, 0
gạn, 0 `suppressions`. **Khác P2a:** ở `multi-cwe-v0.2`, CodeQL là công cụ duy nhất của nhóm, nên lượt
CodeQL hỏng làm cả nhóm hỏng và cảnh báo thành đơn vị giữ `F10_FAMILY_NOT_RANKED`. Ở `v0.3`, nhóm còn
lượt chạy được nên chỉ `partial`: cảnh báo vẫn qua bộ "phát hiện và giữ" và vẫn được gộp theo lời gọi,
với `run_incomplete`. Trường hợp cả ba lượt cùng hỏng chỉ có kiểm thử với công cụ giả lập
(`test_every_pass_failing_ranks_nothing_and_holds_nothing_unreported`), chưa chạy trên stack thật.

### 21.5 Giao thức đo đã chốt trước

`artifacts/multi-cwe-p2b/PROTOCOL.md`, SHA-256
`0931ee0b1c0ca52e7098f701fe5181296897f10503915084952c1f744ed8c897`, ghi lúc 2026-11-16T07:19:11Z,
trước khi Semgrep hay Bandit chạy với luật CWE-89 trên bất kỳ nguồn có nhãn nào. File không sửa sau
đó; lệch giao thức ghi ở `PROTOCOL-DEVIATIONS.md`. Tóm tắt:

- **Luật, chọn cơ học.** Mọi file luật dưới `python/`, `javascript/`, `typescript/` của
  `semgrep/semgrep-rules@a84ff9cc` (cùng commit đã dùng cho luật lệnh), không phải file kiểm thử, có
  một luật ghi CWE-89 cho một trong ba ngôn ngữ, hoặc nằm dưới `/security/` và tên chứa `sql`. Không
  bỏ, không sửa luật nào. Bandit: mọi test Bandit tự gán CWE-89.
- **Nguồn và nhãn.** BenchmarkPython `f1291485` (archive `0defda4c…`), nhãn `expectedresults-0.1.csv`:
  16 ca `sqli`, 5 đúng, 11 sai. Juice Shop `266448ab` (snapshot `f47f3dfe…`), nhãn là chú thích
  `vuln-code-snippet vuln-line` (trừ `data/static/codefixes/`) với challenge trong
  `data/static/challenges.yml`: 2 vị trí SQL (`routes/login.ts:34`, `routes/search.ts:23`); 1 vị trí
  NoSQL (`routes/updateProductReviews.ts:18` hoặc `:20`) báo riêng; **không có nhãn âm tính**.
- **Ghép cảnh báo với nhãn.** Python: một công cụ báo một ca nếu có cảnh báo CWE-89 của nó trong file
  của ca; ca sai được báo là cảnh báo sai xác minh được; cảnh báo ở file khác là "ngoài tập có nhãn",
  không tính là sai. JavaScript/TypeScript: một vị trí được báo nếu khoảng dòng của vùng báo chứa dòng
  có nhãn; cảnh báo khác là "ngoài tập có nhãn", không phân loại đúng sai. "Bổ sung so với CodeQL": ca
  hoặc vị trí đúng mà công cụ báo còn CodeQL không. Chỉ báo số đếm.
- **Dừng.** Mỗi nguồn có nhãn được quét một lần với `multi-cwe-v0.3`, sau khi hash profile đã ghim và
  luồng tích hợp đã chạy trên nguồn không nhãn. Không chỉnh luật, cấu hình hay cách gộp sau đó.
- **Lệch giao thức.** D1: đếm sai số file luật theo ngôn ngữ trong câu mô tả (thực tế 25 Python, 12
  JavaScript/TypeScript; tổng 37 và tiêu chí không đổi). D2: sửa `endLine` ở bộ định vị dưới cùng hash
  profile, trước lượt có nhãn (mục 21.3). D3: thêm số mục rà theo từng công cụ ở lần chạy thứ hai của
  `measure.py`, cách ghép không đổi. D4: lượt Semgrep CWE-89 của Juice Shop tự ghi `partial` mà mục 1
  chưa nêu trước (mục 21.6).

**Điều đã biết trước khi đo:** kết quả CodeQL trên cả hai nguồn (P2a và mục 20.11); nội dung 5 ca
`sqli` đúng của BenchmarkPython (đọc ở mục 20.11; vì vậy không luật nào được viết hay sửa).

### 21.6 Giá trị tăng thêm trên dữ liệu phát triển có nhãn

Hai lượt quét, mỗi nguồn một lần, cùng phiên bản mã nguồn cho cả ba công cụ: BenchmarkPython
`87aa1417` (`completed`), Juice Shop `1dc10be3` (`partial`). Lệnh:
`python artifacts/multi-cwe-p2b/scan.py multi-cwe-v0.3 labeled …`, rồi
`uv run --no-project --python 3.12 --with pyyaml==6.0.3 python artifacts/multi-cwe-p2b/measure.py`;
đầu ra `labeled/`, `measure.json`, `measure.txt`. Trên cả hai lượt, CWE-78 và CWE-22 giống hệt
`multi-cwe-v0.2` và cảnh báo CodeQL CWE-89 giống hệt tập của `v0.2` (`labeled/compare-v03.txt`).

**Python — BenchmarkPython, 16 ca `sqli` (5 đúng, 11 sai)**

| | CodeQL | Semgrep | Bandit | Hợp nhất |
|---|---|---|---|---|
| Cảnh báo thô | 0 | 12 | 16 | 28 |
| Mục rà chứa cảnh báo của công cụ | 0 | 6 | 16 | 22 |
| Ca đúng được báo (trên 5) | 0 | 5 | 5 | 5 |
| Ca đúng bổ sung so với CodeQL | — | 5 | 5 | 5 |
| Cảnh báo sai xác minh được (ca sai được báo, trên 11) | 0 | 0 | 11 | 11 |
| Cảnh báo ngoài tập có nhãn | 0 | 0 | 0 | 0 |
| Thời gian lượt (giây) | 18,2 (bộ đệm trống, xem mục 21.8) | 7,4 | 1,8 | — |

**JavaScript/TypeScript — Juice Shop, 2 vị trí SQL có nhãn, không nhãn âm tính**

| | CodeQL | Semgrep | Hợp nhất |
|---|---|---|---|
| Cảnh báo thô | 7 | 18 | 25 |
| Mục rà chứa cảnh báo của công cụ | 7 | 18 | 25 |
| Vị trí SQL được báo (trên 2) | 2 | 2 | 2 |
| Vị trí bổ sung so với CodeQL | — | 0 | 0 |
| Vị trí NoSQL được báo (báo riêng, trên 1) | 1 | 0 | 1 |
| Cảnh báo trúng một vị trí có nhãn | 3 | 6 | 9 |
| Cảnh báo ngoài tập có nhãn (không phân loại đúng sai) | 4 | 12 | 16 |
| Thời gian lượt (giây) | 9,3 | 4,9 | — |

Bandit không quét JavaScript/TypeScript. Lượt CodeQL và lượt Semgrep CWE-89 của JavaScript/TypeScript
đều tự ghi `partial`. Với Semgrep, SARIF đã lưu có 15 thông báo "Syntax error", tất cả ở
`data/static/codefixes/*.ts`, thư mục đã loại khỏi nhãn (D4); vì vậy số của ngôn ngữ này là cận dưới.

**Đọc bảng (quan sát sau khi đo, không phải chỉ số của giao thức):**

- **Mốc CodeQL bằng 0 trên Python có nguyên nhân đã biết** (mục 20.11): kết nối qua hàm của chính
  benchmark. "Bổ sung so với CodeQL" ở Python vì vậy đo so với một mốc không thấy sink nào, không so
  với CodeQL nói chung.
- **5 ca đúng Semgrep báo đúng là 5 ca Bandit báo.** Thêm công cụ thứ hai không thêm ca đúng nào so với
  một trong hai công cụ.
- **Không mục nào trên BenchmarkPython chứa cảnh báo của hai công cụ.** Bandit `B608` báo dòng dựng
  chuỗi truy vấn (`sql = f'…'`), nằm ngoài lời gọi `cur.execute(sql)` mà Semgrep báo, nên theo quy tắc
  ở mục 21.2 chúng là các mục riêng. Mức giảm từ 28 cảnh báo xuống 22 mục là do hai luật Semgrep cùng
  báo một lời gọi (5 mục) và hai luật Semgrep cùng báo một vùng (1 mục), không phải do gộp giữa công
  cụ.
- **11 cảnh báo sai của Bandit** là mọi ca sai của tập: Bandit báo cả chuỗi f-string không chèn giá
  trị nào (`… where password = ?`, truy vấn có tham số).
- **Juice Shop:** 6 cảnh báo Semgrep trúng hai vị trí CodeQL đã báo (ba luật, mỗi luật hai vị trí) và
  thành 6 mục riêng, vì JavaScript/TypeScript chưa có bộ định vị. 12 cảnh báo Semgrep còn lại nằm
  ngoài tập có nhãn và chưa được phân loại.
- Nhãn CWE gốc được giữ: kết quả của hai luật Semgrep thượng nguồn ghi CWE-704 và CWE-915 xuất ở
  `reportedCwes` đúng như vậy, `mappedCwes` là CWE-89.

### 21.7 Kiểm thử hồi quy

Một lệnh trên trạng thái mã cuối: `bash artifacts/multi-cwe-p2b/final/run_all.sh` (đầu ra `run.txt` và
các file cùng thư mục). **Trạng thái đã kiểm thử:** `aea3dc2` cộng thay đổi chưa commit; cây
`backend/`, `frontend/`, `profiles/`, `rules/` có mã Git `55c68496b7d828eb19f2125ec6ecfbd85bed7711`
(`final/tested-state.txt`; tính ngay sau lượt chạy vì đường dẫn chỉ mục tạm trong script hỏng trên
Windows; không file nào trong bốn thư mục đổi sau khi lượt chạy bắt đầu). Mã ứng dụng trong image
worker có hash `83c58e8179b5ff7b`, giống cây làm việc và giống lượt quét có nhãn. Bốn thư mục này
sau đó được commit nguyên vẹn thành `557735e` (bộ luật) và `64b6d78` (mã, profile, giao diện):
`git diff --quiet 55c6849 64b6d78 -- backend frontend profiles rules` không báo khác biệt.

| # | Lệnh | Đạt | Bỏ qua |
|---|---|---|---|
| 1 | `uv run pytest -q -rs --cov` (SQLite, công cụ giả lập) | 692 | 2 (`test_process.py:65`, `:157`, nhóm tiến trình POSIX trên Windows) |
| 2 | `docker compose --profile test run --build --rm test` (PostgreSQL, công cụ giả lập) | 694, độ phủ 95,64% | 0 |
| 3 | `ruff check`, `ruff format --check`, `mypy`, `pip-audit` (image kiểm thử) | sạch; không lỗ hổng đã biết | — |
| 4 | `python -m unittest discover -s experiments/tests` (Python 3.12) | 153 | 0 |
| 5 | `npm run check`, `npm run build`, `npm run test:e2e` (API giả lập) | Vitest 81; build; Playwright 2 | 3 (ba kiểm thử stack thật, chạy riêng ở dòng 7 và 9) |
| 6 | `scripts.export_openapi` so với `frontend/openapi.json`; `scripts.check_worker` | giống hệt; worker nhận cả bảy profile | — |
| 7 | `FULL_STACK_URL=… npx playwright test multi-cwe-full-stack.spec` (công cụ thật, `multi-cwe-v0.1`, không có lượt CWE-89) | 1: 239 kết quả, 149 đơn vị, 64 gạn, như trước | 0 |
| 8 | `legacy_regression.py` (công cụ thật, bốn profile cũ so với lượt quét lưu ngày 14/11) | 4/5 giống hệt; ca `command-injection-v0.1` khác đúng như mục 18.3 và 20.5 | — |
| 9 | `FULL_STACK_URL=… npx playwright test multi-cwe-v02-full-stack` và `multi-cwe-v03-full-stack` (công cụ thật, PyGoat, không nhãn) | 2: lượt `v0.3` `239e954d…`: 22 kết quả, 5 mục CWE-89, 1 mục chứa cảnh báo của hai công cụ, SARIF có 8 kết quả CWE-89 | 0 |
| 10 | Golden, thực nghiệm, công cụ, pack và profile cũ; hash hai profile mới | 0 file đổi; hash bằng đúng hash lúc chạy lượt có nhãn | — |

Dòng 7 và 8 quét lại BenchmarkPython bằng `multi-cwe-v0.1` và `command-injection-v0.2`, như mọi lần
hồi quy trước; hai profile này không có lượt Semgrep hay Bandit CWE-89, nên không phải lần đo thứ hai
của giao thức. Dòng 9 là kiểm thử mới `frontend/tests/e2e/multi-cwe-v03-full-stack.spec.ts`: chọn
`multi-cwe-v0.3` trên biểu mẫu, quét `pygoat@2aa4cc1` bằng công cụ thật, kiểm ba lượt CWE-89 có tên,
lọc theo CWE-89, mở mục chứa cảnh báo của hai công cụ, tải báo cáo JSON và SARIF. Đầu ra:
`artifacts/multi-cwe-p2b/final/e2e-v03/`.

Trong dòng 1 và 2:

- 15 golden của bốn profile cũ và 16 golden của `multi-cwe-v0.1` và `v0.2` không đổi một byte.
- Kiểm thử mới: `tests/scanners/test_member_passes.py` và `tests/workflows/scans/test_sql_sites.py`
  (13 cùng nhau, gồm vùng thiếu `endLine`), `test_sql_multitool.py` (13); thêm ca cho manifest
  schema 2 và profile `multi-cwe-v0.3` trong `tests/scanners/test_detection_profile.py`.

### 21.8 Thời gian quét và giới hạn chạy

Giây của từng lượt CWE-89 (mỗi ô một lần đo, lượt quét có nhãn ở mục 21.6):

| Lượt | BenchmarkPython | Juice Shop |
|---|---|---|
| Python `semgrep-sql-injection` | 7,4 | 2,5 |
| Python `bandit-sql-injection` | 1,8 | 0,2 |
| Python `codeql-sql-injection` | 18,2 (bộ đệm trống) | 4,3 |
| JS/TS `semgrep-sql-injection` | 2,6 | 4,9 |
| JS/TS `codeql-sql-injection` | 49,6 (bộ đệm trống) | 9,3 |
| Cả lượt quét, `v0.2` → `v0.3` | 288,4 → 296,1 | 82,0 → 88,1 |

- **Cột BenchmarkPython đo với bộ đệm biên dịch truy vấn của CodeQL còn trống:** đó là lượt quét
  đầu tiên sau lần dựng lại image cuối, nên hai lượt `codeql-sql-injection` gồm cả thời gian biên
  dịch (P2a đo 6,4 và 5,1 giây khi bộ đệm đã đầy, mục 20.6). Không quét lại để lấy số đo khác, vì mỗi
  nguồn có nhãn chỉ được quét một lần. Số khi bộ đệm đã đầy: cột Juice Shop và các nguồn không nhãn.
- Semgrep CWE-89 tốn 1,6–7,4 giây mỗi ngôn ngữ, Bandit dưới 2 giây. Trên năm nguồn không nhãn có mã
  thật, cả lượt quét dài hơn `v0.2` từ 3 đến 8 giây; với nguồn tổng hợp, lượt `v0.3` ngắn hơn (247 so
  với 281 giây). Trạng thái bộ đệm không được kiểm soát cho tổng thời gian của cả lượt quét, nên các
  tổng này chỉ để tham khảo.
- **Giới hạn chạy phải tăng, vì phép tính trường hợp xấu nhất.** `task.worst_case_seconds` nay cộng
  mọi lượt của thành viên: `multi-cwe-v0.3` cần 11.760 giây (thêm ba lượt 600 giây so với `v0.2`).
  Đã chỉnh: giới hạn mềm 12.000 giây (trước 10.200), giới hạn cứng 13.500 giây (trước 11.700);
  visibility timeout của broker giữ 4 giờ (14.400 giây), vẫn lớn hơn giới hạn cứng. Kiểm thử giới
  hạn thời gian chạy cho cả bảy profile.

### 21.9 Quyết định kỹ thuật cần chủ đề án biết

- **Lượt quét "chạy dở" nhiều hơn.** Lượt Semgrep CWE-89 tự ghi chưa hoàn tất khi gặp một file không
  phân tích được, kể cả file thư viện nén như `jquery.min.js`; lượt đó quyết định trạng thái lượt
  quét. NodeGoat: `completed` ở `v0.2`, `partial` ở `v0.3`, cùng số đơn vị.
- **Lượt CWE-89 hỏng không còn làm cả nhóm hỏng.** Khác P2a: cảnh báo của các lượt còn lại vẫn qua
  bộ "phát hiện và giữ" (`K10_DETECTED_KEPT` cùng `run_incomplete`), không thành đơn vị giữ `F10`.
- **`ruleId` trong SARIF của kết quả Semgrep CWE-89 là ID thượng nguồn**, không phải ID có thư mục
  tạm như ở kết quả Semgrep của nhóm lệnh (giữ nguyên như trước để không đổi nhóm đó).
- **Không gộp cảnh báo ở dòng dựng chuỗi truy vấn với lời gọi thực thi.** Bộ định vị không theo luồng
  dữ liệu; một cảnh báo Bandit ở `sql = f'…'` và một cảnh báo Semgrep ở `cur.execute(sql)` vài dòng
  dưới là hai mục, kể cả khi chuỗi chỉ đi vào lời gọi đó. Gộp những cặp này cần căn cứ luồng dữ liệu,
  là một phiên bản bộ định vị mới.
- **Khối lượng rà tăng.** Trên dữ liệu đã đo: Python từ 0 lên 22 mục, JavaScript/TypeScript từ 7 lên
  25 (mục 21.6). Mức `U` của mọi mục CWE-89 giữ như `v0.2`.

### 21.10 Chưa kiểm chứng

- **CI trên GitHub chưa chạy** (đầu việc CI/CD riêng, như P2a). Thay đổi P2b đã commit cục bộ
  (`557735e`, `64b6d78`, `402566f`); nhánh `feat/multi-cwe-p2a` đã push tới `402566f` (mục 22.7).
- **JavaScript/TypeScript chưa có bộ định vị lời gọi SQL**, nên chưa có cảnh báo nào được gộp giữa
  công cụ ở ngôn ngữ này.
- **Độ đúng của phép gộp** chỉ có kiểm thử tự động và các nguồn không nhãn. Trên BenchmarkPython không
  mục nào chứa cảnh báo của hai công cụ, nên dữ liệu có nhãn chưa kiểm phép gộp giữa công cụ.
- Cả ba lượt CWE-89 cùng hỏng: chỉ có kiểm thử với công cụ giả lập.
- Kho lớn hơn Juice Shop: chưa quét; giới hạn thời gian dựa trên phép tính.
- Mục 20.10: với 12 lượt quét mà mã P1 không đọc được trang đơn vị, chi tiết đơn vị của nhóm CWE-78
  và CWE-22 chưa so được qua API của P1.
- Tập có nhãn rất nhỏ (5 ca đúng Python, 2 vị trí JavaScript/TypeScript, không nhãn âm tính ở Juice
  Shop) và là dữ liệu phát triển: số đếm ở mục 21.6 không phải đánh giá độc lập và không ước lượng
  được tỷ lệ.

### 21.11 Kết luận

**P2b hoàn tất về kỹ thuật.** Luồng tích hợp đã chạy thật trên sáu nguồn không nhãn, hai nguồn có nhãn
và qua giao diện (mục 21.3, 21.6, 21.7); khi một công cụ CWE-89 bất kỳ hỏng, kết quả còn lại vẫn xuất
hiện với trạng thái chạy dở (mục 21.4); CWE-78 và CWE-22 cho kết quả như `v0.2` ở mọi nguồn; SARIF giữ
mọi cảnh báo gốc; hồi quy đạt (mục 21.7); có số liệu đối chứng cho từng công cụ (mục 21.6). Thay đổi
đã commit (`557735e`, `64b6d78`) và nhánh đã push tới `402566f` (mục 22.7); CI chưa chạy.

Trên tập đã đo:

- **Semgrep bổ sung ca dương tính đã xác minh ở Python, chỉ làm tăng khối lượng rà ở
  JavaScript/TypeScript.** BenchmarkPython: 5/5 ca đúng mà mốc CodeQL không báo (mốc này bằng 0 vì
  nguyên nhân ở mục 20.11), 0 ca sai được báo, thêm 6 mục rà. Juice Shop: không thêm vị trí có nhãn
  nào (cả 2 vị trí CodeQL đã báo); thêm 18 mục rà, gồm 6 mục trùng vị trí CodeQL nhưng tách riêng vì
  chưa có bộ định vị, và 12 mục ngoài tập có nhãn chưa phân loại.
- **Bandit bổ sung 5 ca dương tính đã xác minh so với CodeQL, kèm 11 cảnh báo sai xác minh được và 16
  mục rà** (chỉ số của giao thức, BenchmarkPython): 5/5 ca đúng mà mốc CodeQL không báo; cả 11 ca sai
  của tập cũng bị báo; 16 mục rà, không mục nào gộp với Semgrep. Quan sát sau khi đo, không phải chỉ
  số của giao thức: 5 ca đó đúng là 5 ca Semgrep đã báo, nên khi đã có Semgrep, Bandit không thêm ca
  đúng nào trên tập này mà chỉ làm tăng khối lượng rà. Bandit không quét JavaScript/TypeScript.

Bước tiếp theo, nếu chủ đề án chọn: bộ định vị lời gọi SQL cho JavaScript/TypeScript; xét lại việc
đưa Bandit vào nhóm CWE-89 dựa trên số liệu trên; nhãn âm tính trên mã thật trước khi nghĩ tới bất kỳ
điều kiện gạn nào cho CWE-89.

## 22. Đánh giá cấu hình CWE-89 cho Python và JS/TS (2026-11-16)

Đợt đánh giá để đề xuất cấu hình CWE-89, dùng `multi-cwe-v0.3` (mục 21) làm mốc đối chứng. Không
sửa mã, luật, cấu hình hay phép gộp. Không quét lại BenchmarkPython hay Juice Shop. Các số đo P2b ở
mục 21 và `artifacts/multi-cwe-p2b/` giữ nguyên.

- **Commit đã đo:** `402566f4b02d888d7ae2764776f5d06fd4df07c7`.
  - Mã ứng dụng trong image worker có hash `83c58e8179b5ff7b`, giống cây làm việc và giống P2b.
  - Hash profile như mục 21.1; Semgrep 1.178.0, Bandit 1.9.4, CodeQL 2.27.1.
  - Ghi ở `artifacts/cwe89-eval/sven-run-state.txt`.
- **Đầu ra:** `artifacts/cwe89-eval/`, không vào git.
- **Trạng thái nhãn:** nhãn ở mục 22.2 là đề xuất, chưa được duyệt.

### 22.1 Nguồn dữ liệu và lệnh tái lập

| Bước | Dữ liệu | Lệnh (từ gốc repo) | Đầu ra |
|---|---|---|---|
| 1 | Lượt quét đã lưu `1dc10be3…` (Juice Shop `266448ab`), mã nguồn cục bộ `artifacts/multi-cwe-p2b/juice/src` | `docker compose exec -T api python - 194e5825-028c-48de-9b79-fa245fdb3e60 < artifacts/cwe89-eval/snapshot_hashes.py > artifacts/cwe89-eval/juice-stored/snapshot-hashes.json`; `python artifacts/cwe89-eval/compare_snapshot.py`; với mỗi tệp `K` trong `codeql.sarif`, `codeql-sql-injection.sarif`, `semgrep-sql-injection.sarif`, `codeql-create.stdout.log`: `docker compose exec -T api python - 1dc10be3-7949-43f9-96ce-70d72c2f6178 javascript/K < artifacts/cwe89-eval/scan_artifacts.py > artifacts/cwe89-eval/juice-stored/K`; `python artifacts/cwe89-eval/juice_trace.py` | `juice-stored/`, `juice-trace.json`, `juice-trace.txt` |
| 2 | Như bước 1 | `python artifacts/cwe89-eval/js_merge_estimate.py` (gọi `js_sql_sites.mjs`) | `merge-estimate.json`, `merge-estimate.txt` |
| 3 | SVEN `eth-sri/sven@e8449a0d`, `data_train_val/{train,val}/cwe-089.jsonl`; file gốc tại commit sửa từ `raw.githubusercontent.com` | với `S` là `train` và `val`: `curl -o artifacts/cwe89-eval/sven-download/S-cwe-089.jsonl https://raw.githubusercontent.com/eth-sri/sven/e8449a0d54a5ae0bbdc6bb236330b8c7ec71df57/data_train_val/S/cwe-089.jsonl` (sha256 train `b47eb0e2…`, val `5dc8065a…`, đầy đủ trong `PROTOCOL-SVEN.md`; `build_sven.py` kiểm lại); `python -I artifacts/cwe89-eval/build_sven.py`; `python artifacts/cwe89-eval/scan_corpus.py file`; `python artifacts/cwe89-eval/scan_corpus.py fragment`; `python -I artifacts/cwe89-eval/measure_sven.py file`; `python -I artifacts/cwe89-eval/measure_sven.py fragment`; `python -I artifacts/cwe89-eval/sven_posthoc.py` | `PROTOCOL-SVEN.md`, `PROTOCOL-SVEN-DEVIATIONS.md`, `sven-download/`, `sven-corpus-*/`, `sven-scan-*.json`, `sven-measure-*.{json,txt}`, `sven-posthoc-file.*` |

Bước 3 chỉ chạy lại được trên một stack mới. `scan_corpus.py` từ chối quét khi đã có
`sven-scan-*.json`, và `build_sven.py` từ chối ghi vào thư mục tập đã có.

### 22.2 Truy vết 12 cảnh báo Semgrep JS/TS ngoài tập có nhãn (Juice Shop)

**Dữ liệu dùng:**

- Lượt quét đã lưu `1dc10be3-7949-43f9-96ce-70d72c2f6178` (`multi-cwe-v0.3`, Juice Shop
  `266448ab`, snapshot `f47f3dfe…`).
- Mã nguồn cục bộ `artifacts/multi-cwe-p2b/juice/src`: giống từng byte với snapshot đã quét. Đã so
  1498/1498 tệp với bản lưu trong kho đối tượng (`juice-stored/snapshot-hashes.json`).
- SARIF thô của hai lượt CodeQL JavaScript trong cùng lượt quét, tải lại từ kho đối tượng:
  - `codeql.sarif`, lượt CWE-78: 0 kết quả;
  - `codeql-sql-injection.sarif`: 7 kết quả, là toàn bộ kết quả CodeQL JavaScript của lượt quét.

Không quét lại.

**Vị trí của 12 cảnh báo:** cả 12 nằm trong 4 tệp `data/static/codefixes/`, mỗi tệp đúng 3 cảnh báo
(3 luật) trên cùng một lời gọi `models.sequelize.query(...)`.

**Nhãn:** là **đề xuất, chờ chủ đề án duyệt từng mục**. Nhãn xét đoạn mã như đang viết; cột "Chạy
trong ứng dụng" xét riêng. Tên đầy đủ của ba luật:

- `raw-query` = `javascript.sequelize.security.audit.sequelize-raw-query.sequelize-raw-query`
- `express-seq` = `javascript.sequelize.security.audit.sequelize-injection-express.express-sequelize-injection`
- `tainted-sql` = `javascript.express.security.injection.tainted-sql-string.tainted-sql-string`

Cả ba luật đều ghi CWE-89.

| # | Mã cảnh báo (mục rà) | Tệp:dòng:cột | Quy tắc | Cảnh báo CodeQL tương ứng | Căn cứ | Nhãn đề xuất | Chạy trong ứng dụng |
|---|---|---|---|---|---|---|---|
| 1 | `semgrep-sql-injection:0:0` (`0fe54b58`) | `dbSchemaChallenge_1.ts:5:5–163` | `raw-query` | không có (E) | A, F | Có lỗi | không |
| 2 | `semgrep-sql-injection:0:1` (`840af573`) | `dbSchemaChallenge_1.ts:5:28–162` | `express-seq` | không có (E) | A, F | Có lỗi | không |
| 3 | `semgrep-sql-injection:0:2` (`ed192ef3`) | `dbSchemaChallenge_1.ts:5:74–82` | `tainted-sql` | không có (E) | A, F | Có lỗi | không |
| 4 | `semgrep-sql-injection:0:3` (`2ad3a8d9`) | `dbSchemaChallenge_3.ts:11:5–161` | `raw-query` | không có (E) | B, F | An toàn | không |
| 5 | `semgrep-sql-injection:0:4` (`efbde5e9`) | `dbSchemaChallenge_3.ts:11:28–159` | `express-seq` | không có (E) | B, F | An toàn | không |
| 6 | `semgrep-sql-injection:0:5` (`b785def2`) | `dbSchemaChallenge_3.ts:11:74–82` | `tainted-sql` | không có (E) | B, F | An toàn | không |
| 7 | `semgrep-sql-injection:0:6` (`5f21afd2`) | `unionSqlInjectionChallenge_1.ts:6:5–161` | `raw-query` | không có (E) | C, F | Có lỗi | không |
| 8 | `semgrep-sql-injection:0:7` (`8f944110`) | `unionSqlInjectionChallenge_1.ts:6:28–159` | `express-seq` | không có (E) | C, F | Có lỗi | không |
| 9 | `semgrep-sql-injection:0:8` (`d7517818`) | `unionSqlInjectionChallenge_1.ts:6:74–82` | `tainted-sql` | không có (E) | C, F | Có lỗi | không |
| 10 | `semgrep-sql-injection:0:9` (`e2dff7ff`) | `unionSqlInjectionChallenge_3.ts:10:5–161` | `raw-query` | không có (E) | D, F | An toàn | không |
| 11 | `semgrep-sql-injection:0:10` (`5dbb2fea`) | `unionSqlInjectionChallenge_3.ts:10:28–159` | `express-seq` | không có (E) | D, F | An toàn | không |
| 12 | `semgrep-sql-injection:0:11` (`e015936f`) | `unionSqlInjectionChallenge_3.ts:10:74–82` | `tainted-sql` | không có (E) | D, F | An toàn | không |

Mọi tệp đều nằm dưới `data/static/codefixes/`. Ở mỗi lời gọi:

- `raw-query` trùm cả lời gọi;
- `express-seq` trỏ vào đối số chuỗi SQL;
- `tainted-sql` trỏ vào biến `criteria` được chèn vào chuỗi.

**Căn cứ (phân tích tĩnh mã như đang viết):**

- **A, `dbSchemaChallenge_1.ts` (Có lỗi):**
  - `criteria` lấy từ `req.query.q`, chỉ bị cắt còn 200 ký tự, rồi nối thẳng vào chuỗi SQL ở dòng 5.
  - Không có `replacements` hay `bind`: giống hệt `routes/search.ts:23`, vị trí có nhãn dương tính.
  - Khớp ghi chú của chính Juice Shop (`dbSchemaChallenge.info.yml`, bản sửa 1).
- **B, `dbSchemaChallenge_3.ts` (An toàn, trái với ghi chú của Juice Shop):**
  - Dòng 7 trả 400 khi `criteria` khớp `/"|'|;|and|or|;|#/i`, nên chuỗi tới dòng 11 không chứa dấu `'`.
  - Giá trị nằm trong literal `'%…%'` của SQLite (`models/index.ts`: `dialect: 'sqlite'`). Literal
    SQLite chỉ đóng bằng dấu `'`, còn `\` không phải ký tự thoát.
  - Mảng hay object từ query string làm `criteria.match` ném `TypeError` trước khi truy vấn chạy.
  - Còn lại chỉ là chèn ký tự đại diện `%` và `_` của `LIKE`, không đổi cú pháp câu lệnh.
  - Ghi chú của Juice Shop (bản sửa 3) chỉ nói chung rằng danh sách chặn "có thể bị vượt qua", không
    nêu cách nào.
- **C, `unionSqlInjectionChallenge_1.ts` (Có lỗi):**
  - Dòng 5 gọi `criteria.replace(...)` nhưng bỏ kết quả, vì chuỗi JS bất biến; kể cả nếu gán lại,
    biểu thức không có cờ `g` chỉ xóa lần khớp đầu.
  - `criteria` tới dòng 6 không đổi và vào thẳng template SQL như `routes/search.ts:23`.
  - Khớp ghi chú của Juice Shop (bản sửa 1).
- **D, `unionSqlInjectionChallenge_3.ts` (An toàn, trái với ghi chú của Juice Shop):**
  - Điều kiện dòng 6 `!criteria.startsWith("apple") || !criteria.startsWith("orange")` đúng với mọi
    chuỗi, vì không chuỗi nào bắt đầu bằng cả hai từ. Hàm luôn trả 400 ở dòng 7–8; mảng hay object
    làm `startsWith` ném `TypeError`.
  - Lời gọi truy vấn ở dòng 10 không bao giờ chạy.
  - Ghi chú của Juice Shop (bản sửa 3: vẫn tiêm được bằng `orange')) UNION …`) mô tả ý định của bản
    sửa, không phải mã như đang viết. Vế sau của ghi chú, rằng bản sửa làm hỏng tìm kiếm, khớp với
    mã.
- **E, CodeQL:**
  - CodeQL đã trích xuất cả 4 tệp: có thông báo `js/baseline/expected-extracted-files` và không có
    `js/parse-error` nào cho chúng. Cả hai lượt CodeQL JavaScript không có kết quả nào trong 4 tệp.
  - Cùng mẫu mã ở `routes/search.ts:23` được CodeQL báo (`codeql-sql-injection:0:5`).
  - **Đã kiểm:** các tệp không có import nào, nên `models` và `Request` không được khai báo, và hàm
    `searchProducts` của chúng không được đăng ký làm route ở đâu.
  - **Chưa kiểm (suy luận):** vì vậy CodeQL không thấy nguồn từ request hay điểm thực thi của
    Sequelize. Không chạy CodeQL lại trên tệp Juice Shop để thử.
- **F, phạm vi:**
  - Đây là tệp dữ liệu của thử thách sửa mã: `routes/vulnCodeFixes.ts` đọc chúng bằng
    `fs.readFileSync` để hiển thị, và không tệp nào import chúng.
  - Cấu hình CodeQL (`paths-ignore`), ESLint và Code Climate của chính Juice Shop bỏ qua
    `data/static/codefixes`; giao thức P2b cũng loại thư mục này khỏi nhãn.
  - Vì vậy **không cảnh báo nào trong 12 trỏ tới mã chạy trong ứng dụng**: xét ở mức ứng dụng đã triển
    khai, cả 12 không khai thác được.

**Tổng hợp đề xuất:**

- Xét đoạn mã: 6 Có lỗi (A, C), 6 An toàn (B, D), 0 Chưa xác định.
- 6 mục An toàn trái với ghi chú của Juice Shop; nên duyệt kỹ hai tệp này trước.
- Ngoài 12 cảnh báo: Semgrep không báo hai bản sửa đúng `dbSchemaChallenge_2_correct.ts` và
  `unionSqlInjectionChallenge_2_correct.ts`, cả hai đều dùng `replacements`. Semgrep không phân tích
  được 12 tệp codefix của ba thử thách đăng nhập: 15 lỗi cú pháp, lệch D4 của P2b.

**Ngoài phạm vi CWE-89:**

- **Trong 12 cảnh báo Semgrep:** không cảnh báo nào ngoài phạm vi CWE-89 xét theo điểm thực thi hay
  nhãn của luật; cả 12 là câu SQL thô của Sequelize. Cả 12 nằm ngoài mã chạy của ứng dụng (F).
- **Trong 7 cảnh báo CodeQL của cùng lượt quét:** 5 cảnh báo là truy vấn NoSQL, vì `js/sql-injection`
  gộp cả NoSQL và ghi `cwe-089`, `cwe-090`, `cwe-943`. Chúng là lời gọi `findOne`/`update` trên
  `db.reviewsCollection` ở:
  - `routes/likeProductReviews.ts:25`, `:36`, `:43`, `:51`;
  - `routes/updateProductReviews.ts:18`, vị trí có nhãn NoSQL.

  Đây là CWE-943, không phải CWE-89. Hai cảnh báo còn lại nằm ở hai vị trí SQL có nhãn.

### 22.3 Lợi ích của phép gộp cảnh báo JS/TS

**Quy tắc ước lượng** là quy tắc Python của `sql-injection-v0.2` mang sang JS/TS: cảnh báo của mọi
công cụ và mọi luật chỉ thành một mục khi vùng báo nằm trọn trong cùng một lời gọi thực thi SQL.

- **Lời gọi thực thi SQL:** lời gọi trong cùng nhất có tên `query`, `execute`, `raw`, `whereRaw`,
  `fromRaw` hoặc `literal`, là các phương thức điểm thực thi mà 12 luật JS của pack có nêu.
- **Còn lại** mỗi cảnh báo là một mục.
- **Cách tính:**
  - bộ định vị thử nghiệm `artifacts/cwe89-eval/js_sql_sites.mjs`, dùng trình phân tích cú pháp
    TypeScript của `frontend/node_modules`; chỉ dùng cho phép ước lượng, không thuộc ứng dụng;
  - script `js_merge_estimate.py`, đọc lượt quét đã lưu, không quét lại.

| Nhóm | Cảnh báo | Mục hiện nay | Mục khi gộp | Giảm | Cảnh báo gốc theo nhóm |
|---|---|---|---|---|---|
| `routes/login.ts:34` (`models.sequelize.query`, có nhãn) | 4 (CodeQL + 3 luật Semgrep) | 4 | 1 | 3 | `codeql-sql-injection:0:4`, `semgrep-sql-injection:0:12`, `:0:13`, `:0:14` |
| `routes/search.ts:23` (có nhãn) | 4 (CodeQL + 3 luật Semgrep) | 4 | 1 | 3 | `codeql-sql-injection:0:5`, `semgrep-sql-injection:0:15`, `:0:16`, `:0:17` |
| 4 tệp codefix (mục 22.2) | 12 (3 luật Semgrep mỗi lời gọi) | 12 | 4 | 8 | `semgrep-sql-injection:0:0`–`:0:11`, ba cảnh báo liền nhau mỗi tệp |
| 5 cảnh báo NoSQL của CodeQL | 5 | 5 | 5 | 0 | `codeql-sql-injection:0:0`–`:0:3`, `:0:6`: không nằm trong lời gọi nào ở trên |
| **Tổng** | **25** | **25** | **11** | **14** | |

**Phân tích phần giảm:**

- 6 trong 14 là gộp giữa công cụ, ở hai vị trí có nhãn.
- 8 là gộp giữa các luật của cùng Semgrep, ở 4 tệp codefix.
- Chỉ trong mã chạy của ứng dụng (bỏ `data/static/codefixes`): 13 mục còn 7, giảm 6.
- 8 mục codefix cũng mất nếu chỉ loại thư mục đó khỏi quét, không cần bộ định vị. Juice Shop tự làm
  việc này trong cấu hình CodeQL của nó, nhưng cách này chỉ đúng riêng cho dự án này.
- Riêng Semgrep: 18 cảnh báo thành 6 mục. Ba luật Semgrep luôn cùng báo ở mỗi lời gọi
  `sequelize.query` có chuỗi SQL dựng từ dữ liệu vào, nên hai trong ba cảnh báo là thừa.

**Ánh xạ mơ hồ:**

- Mọi vùng SQL nằm trọn trong đúng một lời gọi; không vùng nào nằm trong hai lời gọi lồng nhau. Vùng
  của `raw-query` trùng đúng với cả lời gọi.
- Chạy bộ định vị trên toàn cây (673 tệp `.ts`/`.js`) cho 26 lời gọi:
  - 21 là `models.sequelize.query`: 3 ở `routes/`, 18 ở `codefixes/`;
  - 5 là `fixture.debugElement.query` trong kiểm thử Angular, không phải SQL.

  Một bộ định vị chỉ dựa vào tên sẽ coi 5 lời gọi này là điểm thực thi SQL. Hiện không có cảnh báo
  nào rơi vào chúng, nên chưa gây gộp sai.
- Trường hợp Python đã gặp, câu SQL dựng ở một câu lệnh riêng rồi mới truyền vào lời gọi như Bandit
  trên BenchmarkPython, không có ở Juice Shop. Ở dạng đó vùng báo nằm ngoài lời gọi, nên không gộp
  được.
- Cỡ mẫu nhỏ: 6 lời gọi SQL có cảnh báo, một ORM (Sequelize), một kho.

### 22.4 Bandit trên một tập Python độc lập (SVEN)

**Giao thức:**

- `artifacts/cwe89-eval/PROTOCOL-SVEN.md`, sha256
  `b57d75ba0966ea22a7697457802ff38fdf5ddc942ed335614ea675d900d2d8a4`, chốt lúc 2026-11-16T10:03:47Z.
- Giao thức được chốt trước khi dựng tập và trước khi công cụ nào chạy: lượt quét đầu tạo lúc
  10:05:05Z. Hash của bốn script cũng được ghi trong giao thức và vẫn khớp sau khi đo.
- **Một sai lệch** (`PROTOCOL-SVEN-DEVIATIONS.md`, D1): giao thức hứa số mục rà theo từng nhóm, nhưng
  script đo chỉ tính cho cả tập và vùng có nhãn. Phân bố theo nhóm bên dưới vì thế là quan sát sau
  khi đo. Không số nào của giao thức đổi.

**Dữ liệu:**

- **Nguồn:** SVEN `eth-sri/sven@e8449a0d54a5ae0bbdc6bb236330b8c7ec71df57`, 204 cặp hàm Python CWE-89
  (184 train, 20 val, không cặp trùng). Mỗi cặp là hàm trước và sau một commit sửa lỗi.
  - **Ca dương:** hàm trước khi sửa.
  - **Ca âm:** hàm sau khi sửa.
- **Độc lập:** không file nào của dự án nhắc tới SVEN, và không kho nào trong 71 kho của nó có trong
  dữ liệu dự án.
- **Biến thể "file" (chính):** quét cả file tại commit sửa.
  - 174 ca, 251 file, 56 kho.
  - 30 ca bị loại theo tiêu chí cơ học: 11 do file trả 404 (5 file khác nhau), 3 do không tìm thấy
    hàm, 16 do file không qua `ast.parse`.
  - Theo mục 4 của giao thức: 117 ca có lời gọi thực thi (`execute`…), 57 ca qua hàm bọc. 101 ca có
    import thư viện cơ sở dữ liệu trong file, 73 ca không.
- **Biến thể "fragment" (độ nhạy):** mỗi hàm đứng riêng trong một file; 204 ca (140 có lời gọi thực
  thi, 64 qua hàm bọc), 408 file.

**Lượt quét:** mỗi biến thể quét một lần bằng `multi-cwe-v0.3`, cả hai `completed`.

- File: `bed105e3-9fea-41e3-8c3c-cbca1d0e9970`, snapshot `418bfdd7…`.
- Fragment: `dde8e6d8-af99-48cf-bf53-5df452c9bc47`, snapshot `deb81bfc…`.
- "CodeQL + Semgrep" được suy ra từ chính lượt quét bằng cách bỏ cảnh báo Bandit.

**Biến thể "file", 174 ca dương và 174 ca âm:**

| | CodeQL | Semgrep | Bandit | CodeQL + Semgrep | CodeQL + Semgrep + Bandit |
|---|---|---|---|---|---|
| Ca dương bị báo | 7 | 126 | 167 | 126 | 171 |
| Ca âm bị báo | 0 | 4 | 23 | 4 | 24 |
| Cảnh báo thô | 7 | 648 | 613 | 655 | 1268 |
| Cảnh báo ngoài vùng có nhãn | 0 | 304 | 372 | 304 | 676 |
| Mục rà trong vùng có nhãn | — | — | — | 193 | 343 |
| Mục rà cả tập | — | — | — | 403 | 833 |
| Thời gian lượt (giây) | 6,5 | 6,6 | 1,9 | — | — |

**Giá trị tăng thêm của Bandit (CodeQL + Semgrep + Bandit so với CodeQL + Semgrep):**

| Nhóm | Ca | Ca dương riêng Bandit bổ sung | Ca âm riêng Bandit báo thêm | Ca dương cả ba công cụ đều bỏ sót |
|---|---|---|---|---|
| **Biến thể "file", tất cả** | 174 | **45** | **20** | 3 |
| Có lời gọi thực thi trong hàm | 117 | 0 | 0 | 1 |
| Qua hàm bọc | 57 | 45 | 20 | 2 |
| Có import thư viện cơ sở dữ liệu | 101 | 10 | 5 | 2 |
| Không có import | 73 | 35 | 15 | 1 |
| **Biến thể "fragment", tất cả** | 204 | **50** | **23** | 3 |
| Có lời gọi thực thi trong hàm | 140 | 0 | 0 | 1 |
| Qua hàm bọc | 64 | 50 | 23 | 2 |

**Mục rà tăng sau gộp:**

- Biến thể "file":
  - +150 trong vùng có nhãn (193 lên 343);
  - +430 trên cả tập (403 lên 833). Con số cả tập bị phóng đại, vì mã ngoài hàm có nhãn lặp lại ở
    mỗi bản sao của một file.
- Biến thể "fragment": +172 (226 lên 398).
- 185 mục ở biến thể "file" chứa cảnh báo của hơn một công cụ, nằm trong cùng một lời gọi.

Biến thể "fragment" cho cùng kết luận. Ở đó CodeQL không báo ca nào, vì không có ngữ cảnh.

**Quan sát sau khi đo** (`sven_posthoc.py`; không phải chỉ số của giao thức):

- **Phân bố 150 mục Bandit thêm trong vùng có nhãn:**
  - 61 mục nằm trong hàm có lời gọi thực thi (59 phía dương, 2 phía âm), nơi Bandit không thêm ca
    nào. Bandit báo ở dòng dựng chuỗi, Semgrep báo ở lời gọi `execute`, nên hai bên không gộp được,
    như trên BenchmarkPython.
  - 89 mục nằm trong hàm qua hàm bọc (67 dương, 22 âm).
- **20 ca âm riêng Bandit báo** (đọc trọn câu lệnh bị báo, chưa xác minh đầy đủ):
  - 18 ca chỉ dựng câu SQL từ hằng:
    - 6 ca chèn tên bảng lấy từ hằng hay cấu hình (`.format(TABLE_NAME)`, `CFG("…_table_name")`,
      `% (self.table)`);
    - 12 ca dùng f-string hay nối chuỗi không chứa dữ liệu vào, còn giá trị đi qua tham số `%s`/`?`.
  - 2 ca cần duyệt: `RandyRomero/photoGPSbot clean_cache` (`f'WHERE chat_id in {user_ids} '`) và
    `DKelle/Smash_stats h2h` (`'{player1}'` được thay bởi hàm `db.exec(sql, args)` của dự án).
- **45 ca dương riêng Bandit bổ sung:** đều là luật B608. Chúng đến từ 12 kho, trong đó 4 kho góp 31
  ca: `DKelle/Smash_stats` 10, `ShaominLi/Twitter_project` 9, `RandyRomero/photoGPSbot` 6,
  `sgosal2/tiger-boards-backend` 6. Cỡ mẫu thực vì thế gần với 12 dự án hơn là 45 ca độc lập.
- **Bandit báo cả hai phía ở 18/45 ca:** với 18 ca dương riêng Bandit bổ sung, Bandit vẫn báo hàm sau
  khi sửa. Đó chính là 18 trong 20 ca âm riêng Bandit báo thêm. Chỉ ở 27 ca, Bandit báo riêng bản có
  lỗi.
- **BenchmarkPython khớp với nhóm "có lời gọi thực thi" của SVEN:** cả 16 ca `sqli` đều có `.execute(`,
  và trên tập đó Bandit cũng không thêm ca đúng nào so với Semgrep (mục 21.6).

**Áp quy tắc chốt trước** (mục 8 của giao thức, biến thể "file"): Bandit bổ sung 45 ca dương, không
ít hơn 20 ca âm nó báo thêm. Kết quả: **đề xuất dùng thường xuyên**.

### 22.5 Đề xuất cấu hình

Đề xuất để chủ đề án quyết định bước triển khai tiếp theo. Mọi thay đổi đều cần một phiên bản
profile mới (ví dụ `sql-injection-v0.3` trong `multi-cwe-v0.4`) và một lượt đo mới, vì `v0.2`/`v0.3`
đã khóa.

**Python:**

| Công cụ | Đề xuất | Căn cứ |
|---|---|---|
| CodeQL | Dùng thường xuyên (mốc) | 0 ca âm bị báo trên cả hai tập. Độ phủ thấp khi thiếu ngữ cảnh (0/5 BenchmarkPython, 7/174 SVEN), nhưng là công cụ duy nhất theo luồng dữ liệu giữa các file. Chạy trên cơ sở dữ liệu dùng chung, khoảng 5–7 giây |
| Semgrep | Dùng thường xuyên | BenchmarkPython: 5/5 ca đúng, 0 ca sai. SVEN: 126/174 ca dương, 4/174 ca âm; 116/117 ca có lời gọi thực thi |
| Bandit | Dùng thường xuyên, theo quy tắc chốt trước, **kèm điều kiện về khối lượng rà** | SVEN: +45 ca dương, +20 ca âm, +150 mục rà trong vùng có nhãn (tăng 78%). Toàn bộ phần bổ sung nằm ở mã qua hàm bọc. Ở mã có lời gọi thực thi, Bandit chỉ thêm mục trùng (SVEN: 0 ca thêm; BenchmarkPython: 0 ca thêm, 11 ca sai). Quan sát sau khi đo: ở 18/45 ca thêm, Bandit cũng báo cả bản đã sửa |

**Điều kiện cho Bandit:**

- Nếu khối lượng rà là ràng buộc chính, có thể để Bandit tùy chọn cho mã gọi thẳng `execute`.
- Cách giữ được lợi ích mà giảm mục trùng là nối cảnh báo B608 với lời gọi dùng chuỗi đó trong cùng
  hàm, ví dụ một luật đơn vị `sql-call-site-v2`. Trên SVEN, cách này gộp được tối đa 61 trong 150 mục
  thêm. Đây là ước lượng trên, chưa đo; cần phiên bản mới và lượt đo mới.

**JavaScript/TypeScript:**

| Công cụ | Đề xuất | Căn cứ |
|---|---|---|
| CodeQL | Dùng thường xuyên (mốc) | Báo 2/2 vị trí SQL có nhãn ở Juice Shop. 5 cảnh báo còn lại là NoSQL (CWE-943, mục 22.2) |
| Semgrep | Để tùy chọn | Không thêm vị trí có nhãn nào. 6/18 cảnh báo trùng CodeQL. 12/18 nằm ở mã không chạy trong ứng dụng; trong đó 6 có lỗi nếu xét đoạn mã (đề xuất, mục 22.2). Mới có một kho, 2 vị trí; cần một tập JS/TS có nhãn thứ hai trước khi dùng thường xuyên |
| Bandit | Không áp dụng | Chỉ quét Python |

**Phép gộp JS/TS: nên làm, ở quy mô nhỏ, đi cùng Semgrep JS/TS.**

- **Lợi ích:** trên Juice Shop, 25 mục còn 11, giảm 14; riêng ở mã chạy trong ứng dụng, 13 mục còn
  7.
- **Chi phí:** bộ định vị thử nghiệm khoảng 80 dòng, dùng trình phân tích cú pháp TypeScript.
- **Mơ hồ:** 5 lời gọi `debugElement.query` không phải SQL; hiện chưa gây gộp sai.
- **Phụ thuộc vào Semgrep JS/TS:** chỉ có ích khi Semgrep JS/TS chạy. Lượt CodeQL đứng một mình chỉ
  có một cảnh báo mỗi vị trí, nên nếu bỏ Semgrep JS/TS thì phép gộp gần như không còn tác dụng.

### 22.6 Giới hạn và phần chưa kiểm chứng

- **Nhãn mục 22.2 chưa được duyệt.** 6 mục trái với ghi chú của Juice Shop (B, D) cần xem trước.
- **Nhãn SVEN chưa được dự án kiểm lại.** "Sau khi sửa" không chứng minh cả hàm an toàn; 2 trong 20
  ca âm riêng Bandit báo cần duyệt.
- **Mỗi file SVEN được quét riêng, không có phần còn lại của kho** (mục 9 của giao thức). Với một
  lượt quét cả kho, CodeQL có thể thấy hàm bọc và nguồn mà ở đây nó không thấy, nên con số "Bandit
  bổ sung" có thể cao hơn thực tế.
- **JS/TS:**
  - một kho, một ORM, 6 lời gọi SQL có cảnh báo;
  - bộ định vị thử nghiệm không thuộc ứng dụng và không có kiểm thử;
  - chưa có tập JS/TS có nhãn thứ hai.
- **CI chưa chạy** (mục 22.7).

### 22.7 Trạng thái Git

**Kiểm ngày 2026-11-16 từ ref cục bộ, không liên lạc máy chủ:**

- `git status -sb` cho `## feat/multi-cwe-p2a...origin/feat/multi-cwe-p2a`: không lệch.
- `refs/remotes/origin/feat/multi-cwe-p2a` là `402566f`, trùng `HEAD`.
- Nhánh vì thế đã được push tới `402566f`, gồm cả ba commit P2b. Ref theo dõi chỉ đổi khi push hay
  fetch từ máy này, nên đây là trạng thái ở lần liên lạc cuối với remote.

**CI:** `ci.yml` chỉ chạy khi push lên `main` hoặc khi có pull request. Từ máy này không kiểm được có
pull request hay không, nên trạng thái CI chưa xác minh.

**Lúc ghi mục này:** mục 22 và các dòng trạng thái sửa cùng lúc chưa được commit.

## 23. Phép gộp Bandit với lời gọi SQL và giá trị Bandit sau gộp (2026-11-16)

Profile ghép thử nghiệm `multi-cwe-v0.4`, thành viên CWE-89 `sql-injection-v0.3`.

- **Cấu hình thử nghiệm:** giữ đủ CodeQL, Semgrep và Bandit, cùng luật và cấu hình như `v0.3`.
- **Khác biệt duy nhất:** phép gộp đơn vị Python `sql-call-site-v2`. Cảnh báo Bandit B608 ở câu
  gán dựng chuỗi SQL được nối với cảnh báo CodeQL hoặc Semgrep tại lời gọi thực thi chuỗi đó.
- **Không đổi:**
  - các profile đã khóa;
  - `multi-cwe-v0.3`, `sql-injection-v0.2` và luật Semgrep;
  - số đo của mục 21 và 22.
- **Không quét lại nguồn có nhãn nào:** phép gộp cũ và mới được chạy lại trên SARIF đã lưu của lượt
  quét SVEN ở mục 22.4.
- **SonarQube:** chạy độc lập, bên ngoài profile, worker và API.

### 23.1 Phép gộp mới (`sql-call-site-v2`)

Đặc tả: [profiles/sql-injection-v0.3/DETECTION.md](../../profiles/sql-injection-v0.3/DETECTION.md),
mục 2. Mã: `sql_sites.locate_sql_strings`, `string_link` và `detection.link_decisions`.

**Điều kiện nối.** Một cảnh báo B608 nằm ngoài mọi lời gọi được nối vào đơn vị của đúng một lời gọi
thực thi khi đủ cả sáu điều:

1. Vùng báo trùng một chuỗi literal (hay phần literal của f-string) mà vế phải của
   `tên = <biểu thức>` được dựng từ đó. "Dựng từ" chỉ gồm `+`, `%` và `.format()`.
2. `tên` chỉ được gán bằng câu đó trong phạm vi.
3. `tên` không xuất hiện ở phạm vi lồng nhau.
4. `tên` được đọc đúng một lần: đối số đầu của một lời gọi thực thi sau câu gán.
5. Các dòng của câu gán và của lời gọi đều là ASCII.
6. Lời gọi đó đã có cảnh báo CodeQL hoặc Semgrep.

Phạm vi là module, class hoặc hàm, nên phép nối cũng áp cho câu gán ở cấp module hay class, không
chỉ trong hàm.

**Giữ riêng.** Có phép gán lại (`+=`, tham số cùng tên, biến vòng lặp, `global`…), nhiều lời gọi
thực thi, biến còn được đọc ở chỗ khác, hay câu SQL đi vào hàm bọc chưa xác định: cảnh báo giữ đơn
vị riêng, kèm lý do.

**Truy vết.**

- Cảnh báo được nối giữ vị trí, quy tắc và nhãn CWE gốc.
- `UnitFinding.match_rule` là `explicit_link`.
- Bằng chứng đơn vị có `linked_by`: biến và câu gán.
- Lý do của đơn vị ghi dòng và biến.
- JavaScript/TypeScript và hai nhóm CWE-78, CWE-22 không đổi.

**Phát triển.** Luật được viết trên:

- kiểm thử tổng hợp: `test_sql_string_links.py`, 25 ca; `test_sql_linked_merge.py`, 5 ca, gồm một
  lượt quét lưu qua worker và API;
- năm lượt quét `v0.3` đã lưu của nguồn phát triển không nhãn.

Một lần chỉnh trước khi chốt: phần literal của f-string (pygoat). Một lần sửa sau lần chạy đầu trên
SVEN, sai lệch D1:

- **Vấn đề:** với chuỗi nhiều dòng, Bandit 1.9.4 ghi `endLine` không phải dòng cuối của chuỗi.
- **Sửa:** luật so dòng đầu, cột đầu và cột cuối, không so `endLine`.
- **Ghi lại:** `artifacts/cwe89-eval/PROTOCOL-MERGE-DEVIATIONS.md`.

### 23.2 Lệnh, phiên bản, đầu ra

**Trạng thái mã:**

- Commit `402566f` cộng thay đổi chưa commit; cây đã kiểm thử: `9d6334a10e527f4eac36ea60d210f49234cd6929`.
- Mã ứng dụng trong image worker có hash `4b17731a08fe1175`, giống cây làm việc.
- Hash profile:
  - `sql-injection-v0.3`: `5f33257e0909c8e7c5d2a27778309ff0c1bbbff9af4aa009ec43ad7cacd23c38`;
  - `multi-cwe-v0.4`: `24441fd8e0c4825a398baa19e23e4c26593dad0acfc9bba1cefcdf052091d0fc`.

**Công cụ:**

- Bandit 1.9.4, Semgrep CE 1.178.0, CodeQL 2.27.1: các cảnh báo được chạy lại phép gộp do chính các
  bản này sinh ra trong lượt quét SVEN.
- SonarQube Community Build 26.11.0.134175: image `sonarqube@sha256:65541acc…`.
- SonarScanner CLI 8.4.0.16527: image `sonar-scanner-cli@sha256:6e6eca4d…`.

**Giao thức:** `artifacts/cwe89-eval/PROTOCOL-MERGE.md`.

- sha256 `fa7cc7ea2faa67b36ca7410a1c281a2b5f1427a29e2403bee256916bc2b7a8fc`, chốt
  2026-11-16T11:16:06Z, trước lần chạy đầu của phép gộp mới trên SVEN.
- Sai lệch D1 ở `PROTOCOL-MERGE-DEVIATIONS.md`.

**Lệnh, chạy từ gốc repo:**

1. Lấy cảnh báo và đơn vị đã lưu của lượt quét SVEN:
   - `docker compose exec -T api python - bed105e3-9fea-41e3-8c3c-cbca1d0e9970 python/findings.json < artifacts/cwe89-eval/scan_artifacts.py > artifacts/cwe89-eval/sven-stored-file/findings.json`
   - tương tự với `python/units.json`.
2. Chạy lại phép gộp:
   - `cd backend && PYTHONPATH=. uv run python ../artifacts/cwe89-eval/replay_merge.py ../artifacts/cwe89-eval/sven-stored-file ../artifacts/cwe89-eval/sven-corpus-file/src MODE [--without bandit] ../artifacts/cwe89-eval/merge/replay-NAME.json`
   - `MODE` là `sql-call-site-v1` hoặc `sql-call-site-v2`; bốn lần chạy ở mục 2 của giao thức.
3. Đo, rồi phân tích sau đo:
   - `python -I artifacts/cwe89-eval/measure_merge.py`
   - `python -I artifacts/cwe89-eval/merge_posthoc.py`
4. Nguồn phát triển:
   - `python artifacts/cwe89-eval/fetch_stored_scan.py SCAN SNAPSHOT artifacts/cwe89-eval/dev-replay/NAME`, rồi `replay_merge.py` trên thư mục đó;
   - lượt quét thật: `python artifacts/cwe89-eval/scan_dev_v04.py NAME...`;
   - so sánh: `python artifacts/cwe89-eval/compare_v04.py NAME...`, `python artifacts/cwe89-eval/sarif_preserved_v04.py`.
5. SonarQube:
   - máy chủ: `docker network create cwe89-sonar`, rồi `docker run -d --name cwe89-sonarqube --network cwe89-sonar -p 127.0.0.1:9000:9000 -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true sonarqube:community`;
   - thiết lập qua API, với tài khoản `admin`:
     - đổi mật khẩu mặc định: `POST api/users/change_password`;
     - tạo dự án: `POST api/projects/create` với `project=cwe89-sven-file`;
     - tạo token: `POST api/user_tokens/generate` với `type=PROJECT_ANALYSIS_TOKEN`;
   - xác minh trước khi đo:
     - bản và phiên bản: `api/navigation/global`, `api/server/version`;
     - kho luật Python: `api/rules/repositories?language=py`;
     - luật CWE-89 và luật đang bật: `api/rules/search?languages=py&cwe=89`, `api/rules/search?qprofile=<profile mặc định>&activation=true&languages=py&cwe=89`;
     - kiểm luật taint: `api/rules/show?key=pythonsecurity:S3649`;
     - đầu ra ở `sonarqube/*.json` và `state.txt`;
   - quét: `docker run --rm --network cwe89-sonar -v <sven-corpus-file/src>:/usr/src:ro -e SONAR_HOST_URL=http://cwe89-sonarqube:9000 -e SONAR_TOKEN=… sonarsource/sonar-scanner-cli -Dsonar.projectKey=cwe89-sven-file -Dsonar.sources=. -Dsonar.inclusions=**/*.py -Dsonar.python.version=3.12 -Dsonar.scm.disabled=true`;
   - đo: `python -I artifacts/cwe89-eval/sonar_measure.py TỆP_MẬT_KHẨU`. Tệp chứa mật khẩu `admin` cục bộ và không lưu trong repo.
6. Hồi quy: `bash artifacts/cwe89-eval/final/run_all.sh`.

**Đầu ra:** `artifacts/cwe89-eval/merge/`, `dev-replay/`, `dev-v04/`, `sonarqube/`, `final/`, không
vào git.

### 23.3 Hiệu quả gộp trên cùng SARIF đã lưu (SVEN, 174 cặp)

| Lần chạy | Cảnh báo | Mục rà cả tập | Mục rà trong vùng có nhãn | Mục có cảnh báo của hơn một công cụ |
|---|---|---|---|---|
| Gộp cũ (`v0.3`), ba công cụ | 1268 | 833 | **343** | 185 |
| Gộp mới, theo giao thức lúc chốt | 1268 | 775 | 322 | 241 |
| **Gộp mới, sau sửa D1** | 1268 | **731** | **306** | 285 |

**Kiểm tra bắt buộc:**

- Chạy lại phép gộp cũ cho đúng 833 mục đã lưu: cùng ID, cùng cảnh báo trong từng mục.
- Mỗi cảnh báo nằm trong đúng một mục.
- Số ca dương và ca âm bị báo không đổi: 171 và 24.
- Cả **45/45** ca dương mà riêng Bandit bổ sung vẫn có mục rà chứa cảnh báo Bandit của ca đó.
- Không mục nào bị gạn. Điều này đúng theo cấu trúc mã: `keep_detected_v2` chỉ sinh mục ở danh sách
  rà. Bản chạy lại không giữ đánh giá của từng mục, nên trên SVEN điều này không được kiểm riêng; nó
  đã được kiểm trên sáu lượt quét thật `v0.4` (mục 23.6).

**So với mốc ước lượng 61.** Mốc 61 là số mục chỉ có Bandit, trong vùng có nhãn, ở hàm có lời gọi
thực thi.

- Phép gộp mới nối được **37** mục trong số đó; theo giao thức lúc chốt là 21.
- 24 mục còn lại đều ở hàm có lời gọi thực thi: 19 vì biến bị gán lại, 5 vì vùng báo không phải
  chuỗi được gán.
- 89 mục Bandit ở hàm qua hàm bọc không đổi: không có lời gọi thực thi nào để nối.
- Trên cả tập có 102 liên kết; 65 liên kết còn lại nối mục ở các hàm khác của cùng file.

**Lý do của 613 cảnh báo B608** (toàn bộ cảnh báo Bandit của lượt quét đều là B608):

| Lý do | Số cảnh báo |
|---|---|
| Đã nằm trong lời gọi (gộp từ `v0.3`) | 185 |
| Nối mới | 102 |
| Không lời gọi thực thi nào nhận biến (hàm bọc, `return`…) | 202 |
| Biến bị gán lại | 84 |
| Vùng báo không phải chuỗi được gán (ví dụ `q = db.query("…")`) | 22 |
| Không nằm trong câu gán đơn | 18 |

**Rà thủ công** 60 liên kết rút ngẫu nhiên (seed `20261116`) trong 102:

- Kết quả: **60 đúng, 0 sai, 0 chưa xác định** (`merge/link-review.md`).
- Ở mọi liên kết, chuỗi được báo là một phần của câu SQL gán cho biến, và lời gọi được nối chạy đúng
  biến đó.
- Kết luận chỉ nói về liên kết. Nhiều câu SQL trong mẫu chỉ ghép hằng, nên cảnh báo được nối vẫn có
  thể là cảnh báo sai.

### 23.4 Giá trị của Bandit sau khi đã gộp

Cùng dữ liệu, cùng nhãn, cùng phép gộp mới. Cấu hình hai công cụ được tính lại từ đầu vào đã bỏ cảnh
báo Bandit.

| Cấu hình (SVEN biến thể "file", 174 ca dương, 174 ca âm) | Ca dương bị báo | Ca âm bị báo | Mục rà trong vùng có nhãn | Mục rà cả tập | Giới hạn so sánh |
|---|---|---|---|---|---|
| `v0.3` (gộp cũ, CodeQL + Semgrep + Bandit) | 171 | 24 | 343 | 833 | Lượt quét đã lưu |
| Gộp mới có Bandit (`v0.4`) | 171 | 24 | 306 | 731 | Chạy lại trên SARIF đã lưu, sau sửa D1 (theo giao thức lúc chốt: 322 và 775) |
| Gộp mới bỏ Bandit (CodeQL + Semgrep) | 126 | 4 | 193 | 403 | Chạy lại, đầu vào bỏ Bandit; giống hệt gộp cũ bỏ Bandit |
| SonarQube độc lập: Community Build 26.11.0.134175, luật CWE-89 duy nhất `python:S2077` | 0 | 0 | 0 | 0 | Đã chạy ngoài Security Triage, trên cùng 251 file, cùng cách ghép với nhãn, chỉ tính kết quả SonarQube tự tạo. Bản này không có phân tích taint (S3649), nên **đối chứng phân tích injection chưa đo được**; các số 0 chỉ là kết quả của S2077 (mục 23.5) |

**Bandit bổ sung, sau gộp:**

- 45 ca dương mà CodeQL và Semgrep đều không báo (26% trong 174 ca);
- 20 ca âm báo thêm;
- **+113 mục rà** trong vùng có nhãn, từ 193 lên 306 (trước khi gộp mới là +150);
- +328 mục rà trên cả tập.

Cả 45 ca thêm đều ở hàm gọi SQL qua hàm bọc, và đến từ 12 kho (mục 22.4).

**Quy tắc chốt trước** (mục 5 của giao thức):

- Chi phí rà nền là 193/126 = 1,53 mục cho mỗi ca dương.
- Chi phí rà biên của Bandit là 113/45 = **2,51**. Ngưỡng 2 lần chi phí nền là 3,06, nên kết quả
  là **bật thường xuyên**.
- Theo kết quả lúc chốt (129/45 = 2,87), kết luận cũng như vậy. Trước khi gộp mới (150/45 = 3,33),
  quy tắc này sẽ cho "chỉ khi rà sâu".

### 23.5 Đối chứng SonarQube

**Đã xác minh trước khi đo** (`artifacts/cwe89-eval/sonarqube/state.txt`):

- **Bản:** `community`, phiên bản 26.11.0.134175.
- **Kho luật Python:** chỉ có `python` và các kho nhập kết quả ngoài (`external_*`). Không có kho
  `pythonsecurity`; luật taint S3649 không tồn tại (`api/rules/show` trả 404).
- **Luật Python gắn CWE-89:** chỉ `python:S2077` ("SQL queries should not be dynamically
  formatted"; kiểu `VULNERABILITY`, thẻ `former-hotspot`). Luật này đang bật trong profile mặc định
  "Sonar way core", là profile dự án đã dùng. Cách luật này nhận diện câu SQL không được tìm hiểu.

**Kết luận:** môi trường không có phân tích injection theo luồng dữ liệu, nên dòng đối chứng
SonarQube là **chưa đo được**. Không dùng SonarQube Cloud; mã nguồn không rời khỏi máy.

**Chú thích, không phải đối chứng injection:**

- Cùng 251 file của biến thể "file", cùng cách ghép với nhãn, chỉ tính kết quả SonarQube tự tạo.
- `python:S2077` báo **0** cảnh báo, nên 0 ca dương, 0 ca âm, 0 mục rà. Trên cùng tập, Bandit B608
  báo 613 cảnh báo. Vì sao S2077 không báo gì chưa được tìm hiểu.
- Phân tích có chạy: 251 file được đánh chỉ mục, 261 cảnh báo của các luật khác, ví dụ S5332 và
  S4502.

### 23.6 Hồi quy

**Lượt quét thật `multi-cwe-v0.4`** trên sáu nguồn phát triển không nhãn của P2b:

- Mỗi nguồn quét đúng snapshot mà lượt `v0.3` đã quét (`scan_dev_v04.py`, `queue_scan.py`).
- So sánh: `dev-v04/compare.txt`. Sáu nguồn đều **đạt**:
  - CWE-78 và CWE-22: đơn vị, báo cáo nhóm và SARIF giống hệt `v0.3`;
  - tập cảnh báo CWE-89 giống hệt theo nội dung;
  - mỗi mục `v0.3` nằm gọn trong một mục `v0.4`;
  - mọi mục ở danh sách rà, không gạn, không `suppressions`;
  - SARIF có mọi kết quả.
- `sarif_preserved_v04.py`: mỗi kết quả SARIF giữ vùng, thông điệp, nhãn CWE và quy tắc gốc của
  công cụ (`sarif-preserved-v04.json`).
- Nguồn tổng hợp được quét hai lần, do script gửi lặp; hai lượt cho cùng kết quả.

| Nguồn | Trạng thái | Cảnh báo CWE-89 | Mục `v0.3` → `v0.4` | Liên kết mới |
|---|---|---|---|---|
| nguồn tổng hợp | completed | 30 | 12 → 12 | 0 |
| pygoat | completed | 8 | 5 → 5 | 0: biến còn được đọc khi hiển thị câu SQL |
| vulpy | completed | 21 | 6 → 6 | 0: mọi B608 đã nằm trong lời gọi |
| dsvpwa | completed | 4 | 2 → 2 | 0 |
| dvpwa | completed | 3 | 2 → **1** | 1 |
| nodegoat | partial, như `v0.3` | 2 (JS) | 2 → 2 | 0: JavaScript/TypeScript không đổi |

**Bộ hồi quy** (`bash artifacts/cwe89-eval/final/run_all.sh`, đầu ra `final/run.txt`):

- Trạng thái đã kiểm thử: `402566f` cộng thay đổi chưa commit, cây
  `9d6334a10e527f4eac36ea60d210f49234cd6929` (`final/tested-state.txt`).
- Mã trong image worker: `4b17731a08fe1175`.

| # | Lệnh | Đạt | Bỏ qua |
|---|---|---|---|
| 1 | `uv run pytest -q -rs --cov` (SQLite) | 723 | 2 (nhóm tiến trình POSIX trên Windows) |
| 2 | `docker compose --profile test run --build --rm test` (PostgreSQL) | 725, độ phủ 95,67% | 0 |
| 3 | `ruff check`, `ruff format --check`, `mypy`, `pip-audit` | sạch; không lỗ hổng đã biết | — |
| 4 | `python -m unittest discover -s experiments/tests` | 153 | 0 |
| 5 | `npm run check`, `npm run build`, `npm run test:e2e` (API giả lập) | Vitest 82; build; Playwright 2 | 3 (kiểm thử stack thật, dòng 7 và 9) |
| 6 | `scripts.export_openapi` so với `frontend/openapi.json`; `scripts.check_worker` | giống hệt; worker nhận cả tám profile | — |
| 7 | `multi-cwe-full-stack.spec` (công cụ thật, `multi-cwe-v0.1`) | 1: 239 kết quả, 149 đơn vị, 64 gạn, như trước | 0 |
| 8 | `legacy_regression.py` (bốn profile cũ, công cụ thật) | 4/5 giống hệt; ca `command-injection-v0.1` khác đúng như mục 18.3 | — |
| 9 | `multi-cwe-v02-full-stack`, `multi-cwe-v03-full-stack` (PyGoat) | 2 | 0 |
| 10 | Golden, thực nghiệm, công cụ, pack và profile cũ (gồm `multi-cwe-v0.3`, `sql-injection-v0.2`, `rules/semgrep/sql-injection-v0.1`) | 0 file đổi; hash `sql-injection-v0.2` và `multi-cwe-v0.3` bằng hash đã ghim | — |

**Kiểm thử mới:**

- `test_sql_string_links.py`: 25 ca.
- `test_sql_linked_merge.py`: 5 ca.
- Một ca giao diện cho lựa chọn `multi-cwe-v0.4`.

Các golden của bốn profile cũ và của `multi-cwe-v0.1`, `v0.2` không đổi một byte.

### 23.7 Đề xuất và giới hạn

**Đề xuất: bật Bandit thường xuyên cho CWE-89 ở Python, cùng với phép gộp mới.**

- Trên tập độc lập SVEN, Bandit là nguồn duy nhất của 45/174 ca dương, cả 45 đều ở mã gọi SQL qua
  hàm bọc, nơi CodeQL và Semgrep không thấy.
- Sau khi gộp, giá là 113 mục rà thêm, 2,51 mục cho mỗi ca dương thêm, và 20 ca âm báo thêm. Đọc tay
  ở mục 22.4 cho thấy 18 trong 20 ca âm đó chỉ ghép hằng.
- **Nếu khối lượng rà là ràng buộc chính:** để Bandit "chỉ khi rà sâu" cho mã gọi thẳng `execute`.
  Ở đó Bandit không thêm ca dương nào, trên cả SVEN lẫn BenchmarkPython.
- **Việc tiếp theo nên làm:** nối thêm trường hợp biến bị gán lại một cách tuần tự (`sql = …; sql +=
  …`). Đây là 19 trong 24 mục trùng còn lại.

**Giới hạn:**

- **Dữ liệu:** một tập, quét từng file, không có phần còn lại của kho. Nhãn SVEN chưa được dự án
  kiểm lại.
- **Phạm vi phép gộp:** chỉ áp cho B608 ở Python.
- **Quy tắc đề xuất:** không mù với phân bố 89/61 đã biết; ngưỡng 2 lần là lựa chọn của người đo.
- **SonarQube:** chưa đo được.
- **Kiểm thử:** chưa có kiểm thử trình duyệt trên stack thật cho `v0.4`. Lượt quét thật chạy qua
  API và worker (mục 23.6). CI chưa chạy.

## 24. Nhóm CWE-79 cho JavaScript/TypeScript: profile `multi-cwe-v0.5` (2026-11-16)

Profile ghép thử nghiệm `multi-cwe-v0.5`: ba nhóm của `multi-cwe-v0.4` cộng nhóm **cross-site
scripting (CWE-79)** cho JavaScript/TypeScript, chỉ bằng CodeQL, chỉ phát hiện và giữ.

- **Mốc đối chứng:** `multi-cwe-v0.4` ở commit `0d0ad04`, chạy trên image worker dựng từ commit đó
  (mã ứng dụng `4b17731a08fe1175`, giữ lại dưới tên `security-triage-worker:v04-0d0ad04`) trước mọi
  thay đổi.
- **Không đổi:** `multi-cwe-v0.4` và ba thành viên của nó (cùng manifest, cùng hash), các profile đã
  khóa, golden, dữ liệu nghiên cứu, các số đo của mục 20–23.
- **Không quét bằng `v0.5`, không đo lại CWE-89:** nguồn có nhãn của CWE-89 (BenchmarkPython, Juice
  Shop), SVEN, các cặp đã đóng băng hay giữ lại. BenchmarkPython chỉ được quét lại trong bộ hồi quy
  (24.9), bằng `multi-cwe-v0.1` và `command-injection-v0.2`, không có lượt CWE-89 nào. Tập có nhãn của
  CWE-79 là một bộ dữ liệu mới, chưa dùng ở dự án (24.7).
- **Ngoài phạm vi, để các lượt đo sau:** Semgrep cho XSS, đối chứng SonarQube, CWE-79 cho Python.

### 24.1 Thành viên CWE-79 (`cross-site-scripting-v0.1`)

Đặc tả: [profiles/cross-site-scripting-v0.1/DETECTION.md](../../profiles/cross-site-scripting-v0.1/DETECTION.md).

- **Kiểu:** profile `detection` schema 1, chỉ có cấu hình JavaScript. Dùng lại nguyên đường xử lý của
  `sql-injection-v0.1`: một lượt có tên trên database dùng chung, `detection.keep_detected`, mỗi vị trí
  được báo là một đơn vị mức U, quyết định `K10_DETECTED_KEPT`, lý do giữ
  `no_filter_condition_for_family`.
- **Truy vấn:** mọi truy vấn của `codeql/javascript-queries` 2.4.6 (CodeQL 2.27.1) nằm trong
  `Security/CWE-079/`. Cách chọn chỉ theo vị trí trong gói, ghi trước khi chạy trên dữ liệu nào. Cả bảy
  thuộc bộ `javascript-code-scanning.qls`.

| Rule | Biến thể XSS | sha256 của tệp `.ql` |
|---|---|---|
| `js/reflected-xss` | phản xạ, phía máy chủ | `9c4044e9…` |
| `js/stored-xss` | lưu trữ, phía máy chủ (nguồn theo mô hình CodeQL: chủ yếu tên tệp) | `f58eaff8…` |
| `js/xss` | dựa trên DOM, phía trình duyệt | `bfbd13ad…` |
| `js/xss-through-dom` | văn bản DOM ghi lại dưới dạng HTML | `60f222e2…` |
| `js/xss-through-exception` | thông điệp ngoại lệ ghi dưới dạng HTML | `c6db7547…` |
| `js/unsafe-jquery-plugin` | tùy chọn plugin jQuery dùng như HTML | `98356c79…` |
| `js/html-constructed-from-input` | đầu vào hàm thư viện ghép vào HTML | `26c953a6…` |

- **CWE ánh xạ:** CWE-79 và CWE-116, đúng các nhãn `external/cwe/*` của bảy truy vấn. Nhãn CodeQL gắn
  (`cwe-079`, `cwe-116`) giữ nguyên ở `reported_cwes`.
- **Truy vấn có nhãn `cwe-079` nhưng không chọn:** 14 truy vấn, gói xếp vào CWE-94 (chèn mã), CWE-116
  (chất lượng bộ làm sạch), CWE-601 (chuyển hướng), CWE-915 (ô nhiễm prototype), một kiểm tra cấu hình
  Electron và bốn truy vấn thử nghiệm. Danh sách và lý do: mục 1 của DETECTION.md.
- **Cấu hình chạy:** một lượt `database analyze` cho bảy truy vấn, `--threads 1`, `--ram=2048`, giới
  hạn 600 giây. Bản đầu dùng `--threads 2`; trên dữ liệu phát triển CodeQL hết bộ nhớ khi biên dịch hai
  truy vấn cùng lúc, nên đổi về một luồng trước khi chốt (24.4).
- **Hai chỗ sửa chữ trong đặc tả trước khi chốt**, không đổi hành vi: số truy vấn thử nghiệm bị loại
  (bốn, không phải ba); và mục 4 mô tả đúng hai trạng thái lỗi như lượt tiêm lỗi cho thấy (ghi SARIF
  rồi thoát lỗi là "thất bại", cảnh báo giữ thành `F10_FAMILY_NOT_RANKED`; chỉ SARIF ghi lượt chạy
  chưa xong mới là "chạy dở"). Băm manifest cuối: `cross-site-scripting-v0.1`
  `af7af94a3c2abcdbfdae0900f42e0f0874309b2c8256ab82967b2b9839ca5439`, `multi-cwe-v0.5`
  `11dfc98179cd5172a547429eb29b219f76fd25c82e3a7455ef07150491e3953a`.

### 24.2 Thay đổi mã

- `families.py`: nhóm `cross-site-scripting` (CWE-79, `DetectionProfile`) và profile thành viên của
  nó. Không có mã xử lý riêng cho nhóm này.
- `config.py`, `schemas.py`: profile `multi-cwe-v0.5` và giá trị `cross-site-scripting` của
  `FamilyName`; `frontend/openapi.json` và `api-schema.d.ts` xuất lại.
- `task.py`: `SOFT_TIME_LIMIT` từ 12 000 lên 12 600 giây. Trường hợp xấu nhất của `multi-cwe-v0.5` là
  12 360 giây (`v0.4`: 11 760, cộng một lượt 600 giây). `TIME_LIMIT` là 14 100 giây, vẫn dưới thời
  gian hiển thị lại của broker (14 400).
- Giao diện: lựa chọn "CWE-78 + CWE-22 + CWE-89 + CWE-79 · Thử nghiệm: thêm XSS cho
  JavaScript/TypeScript" và nhãn nhóm "CWE-79 · Cross-site scripting (XSS)".
- Kiểm thử:
  - `test_xss_family.py`, 12 ca: profile; ba nhóm cũ giống `v0.4` trên cùng công cụ giả lập; cảnh báo
    XSS trùng vị trí với cảnh báo CWE-78 hay CWE-89 vẫn là đơn vị riêng; hai rule cùng vùng chung một
    đơn vị; ba kiểu lỗi của lượt XSS; rule không ghim; lưu qua worker, API, báo cáo và SARIF;
  - hai ca giao diện;
  - `multi-cwe-v05-full-stack.spec.ts`: từ chọn profile tới tải SARIF, trên stack thật;
  - `test_families.py`: ví dụ "profile chưa có nhóm" đổi từ `cross-site-scripting-v0.1`, nay đã có
    nhóm, sang một ID khác.

### 24.3 Mốc trước khi sửa

Chạy `multi-cwe-v0.4` trên bảy nguồn phát triển không nhãn, bằng image của `0d0ad04`, trước khi sửa
mã. Kết quả lưu ở `artifacts/cwe79-eval/baseline-v04/`: lượt quét, mọi đơn vị kèm cảnh báo, quyết định
gạn và trạng thái bằng chứng, báo cáo trước–sau, SARIF.

- **Năm nguồn GitHub** của P2b: pygoat, vulpy, DSVPWA, dvpwa, NodeGoat, cùng snapshot như các lượt
  `v0.3` và `v0.4` trước.
- **Nguồn tổng hợp ba nhóm** của P2a/P2b.
- **Đầu vào phát triển bốn nhóm, mới** (`artifacts/cwe79-eval/dev-input/four-families/`, snapshot
  `dbe4b64d…`): ba tệp của nguồn tổng hợp ba nhóm, thêm ba tệp:
  - `pages.js`: XSS phản xạ; một dòng có cả lệnh `exec` (CWE-78) và `res.send` HTML; một dòng có cả
    truy vấn SQL (CWE-89) và `res.send` HTML; một ca có `escape-html`;
  - `views.ts`: XSS phản xạ trong TypeScript, và một ca gửi `text/plain`;
  - `public/client.js`: URL ghi vào `innerHTML`, văn bản DOM ghi vào `innerHTML`, và một ca dùng
    `textContent`.

Mã tạo đầu vào bốn nhóm: `seed_dir.py` của mục 22. Mã ứng dụng trong image mốc là `4b17731a08fe1175`,
đúng như cây đã commit.

### 24.4 Đối chứng 1: CWE-78, CWE-22, CWE-89 so với `v0.4`

So theo nội dung, như P2b: mọi đơn vị với quyết định, lý do, trạng thái bằng chứng và cảnh báo
(lượt, rule, tệp, vùng, nhãn CWE); báo cáo của nhóm; các kết quả SARIF của nhóm; bản ghi nhóm của
lượt quét. Script `compare_v05.py`, đầu ra `compare-v05.txt`.

| Nguồn | Trạng thái `v0.4` → `v0.5` | Đơn vị CWE-78 / 22 / 89 | Ba nhóm giống `v0.4` | `v0.4` dựng lại giống mốc | Cảnh báo / đơn vị CWE-79 |
|---|---|---|---|---|---|
| bốn nhóm (tổng hợp) | completed → completed | 8 / 3 / 14 | có | có | 7 / 7 |
| ba nhóm (tổng hợp) | completed → completed | 7 / 3 / 12 | có | có | 0 / 0 |
| pygoat | completed → completed | 4 / 3 / 5 | có | có | 3 / 3 |
| vulpy | completed → completed | 1 / 1 / 6 | có | có | 0 / 0 |
| DSVPWA | completed → completed | 3 / 2 / 2 | có | có | 1 / 1 |
| dvpwa | completed → completed | 0 / 0 / 1 | có | có | 11 / 11 |
| NodeGoat | partial → partial (Semgrep, như `v0.3`) | 1 / — / 2 | có | có | 0 / 0 |

- **Đối chứng của phép đối chứng:** `v0.4` cũng được quét lại trên image mới (`dev-v04-new-image/`).
  Nó giống mốc, nên mã mới không đổi gì ở `v0.4`.
- **CodeQL không tất định ở một chỗ:** với một cảnh báo CWE-89 của vulpy, CodeQL ghi các đường dữ
  liệu (`codeFlows`) theo thứ tự khác và đánh số tệp theo thứ tự đó. Điều này xảy ra cả khi chạy lại
  chính `v0.4`. Phép so coi các đường là một tập và bỏ số thứ tự tệp, như P2b đã làm với
  `relatedLocations`. Mọi thứ khác của cảnh báo, kể cả vùng và thông điệp, giống hệt.
- **Mọi cảnh báo CWE-79:**
  - thuộc một trong bảy rule, đến từ lượt `codeql-cross-site-scripting`;
  - nằm trong đúng một đơn vị của nhóm mình, mức U, `K10_DETECTED_KEPT`, danh sách rà chính, trạng
    thái bằng chứng "chưa đủ";
  - không bị gạn, không có `suppressions`.
- **Trên đầu vào bốn nhóm:**
  - cảnh báo XSS ở dòng 23 và dòng 28 của `pages.js` là đơn vị riêng, cạnh đơn vị CWE-78 (dòng 23)
    và hai đơn vị CWE-89 (dòng 28) cùng dòng;
  - TypeScript: hai cảnh báo trong `views.ts`;
  - ba rule khác nhau báo: `js/reflected-xss` 5, `js/xss` 1, `js/xss-through-dom` 1;
  - không báo ca `escape-html` và ca `textContent`;
  - **có báo** ca `res.type("text/plain").send(...)`, mà đầu vào ghi là không có XSS: CodeQL không
    xét kiểu nội dung của phản hồi. Đây là một cảnh báo sai trên dữ liệu phát triển.
- **Trên mã thật:** 15 cảnh báo, ở pygoat (3, trong script của tệp HTML), DSVPWA (1, `dom-xss.js`)
  và dvpwa (11, tất cả trong thư viện `materialize.js` đi kèm mã). Thư viện đi kèm là một nguồn mục
  rà đáng kể: 11 trên 12 mục của dvpwa.

**Lỗi tự nhiên trước khi chốt.** Bản đầu của cấu hình dùng `--threads 2`. Trên cả bảy nguồn, lượt
CWE-79 thất bại vì CodeQL hết bộ nhớ khi biên dịch truy vấn (`dev-v05-oom/`). Ba nhóm còn lại vẫn
giống mốc trên cả bảy nguồn (`compare-v05-oom.txt`). Cấu hình được đổi sang một luồng. Một bản nữa,
`dev-v05-spec1/`, chạy với bản đặc tả trước khi sửa hai chỗ chữ (24.1); kết quả giống hệt.

### 24.5 Đối chứng 2: CWE-79 so với CodeQL chạy riêng

`standalone_codeql.sh` chạy riêng CodeQL, bên ngoài ứng dụng:

- trong một container dùng một lần, từ image worker (cùng bundle CodeQL, cùng gói truy vấn);
- trên đúng tệp nén snapshot mà ứng dụng đã quét, giải nén như worker;
- tạo database mới với tham số của `run_codeql`, rồi chạy bảy truy vấn với tham số của
  `run_codeql_evidence`.

Không dùng chung database, không có lượt nào khác. So theo tập bội (rule, tệp, dòng/cột đầu, dòng/cột
cuối); vùng không có `endLine` kết thúc ở dòng đầu, cả hai phía. Script `compare_standalone.py`, đầu ra
`compare-standalone.json`.

| Nguồn | Cảnh báo ứng dụng | CodeQL chạy riêng | Giống nhau | SARIF xuất ra so với SARIF của CodeQL | Nhãn CWE so với tag của rule |
|---|---|---|---|---|---|
| bốn nhóm | 7 | 7 | có | giống | giống |
| ba nhóm | 0 | 0 | có | giống | — |
| pygoat | 3 | 3 | có | giống | giống |
| vulpy | 0 | 0 | có | giống | — |
| DSVPWA | 1 | 1 | có | giống | giống |
| dvpwa | 11 | 11 | có | giống | giống |
| NodeGoat | 0 | 0 | có | giống | — |

- Băm của bảy tệp `.ql` CodeQL chạy riêng dùng bằng băm đã ghim trong profile.
- "SARIF xuất ra": rule, tệp, vùng và **thông điệp** của mọi kết quả CWE-79 trong SARIF hợp nhất bằng
  đúng tập kết quả trong SARIF của CodeQL chạy riêng.
- "Nhãn CWE": `reportedCwes` của mỗi kết quả bằng các tag `external/cwe/*` của rule trong SARIF của
  CodeQL.
- Theo từng kết quả, trên mọi nhóm của bảy lượt `v0.5` (`sarif_preserved_v05.py`, đầu ra
  `sarif-preserved-v05.json`): 203 kết quả SARIF, bằng đúng 203 cảnh báo đã lưu. Mỗi kết quả giữ vùng,
  thông điệp và nhãn CWE của kết quả gốc của công cụ; 59 rule Semgrep CWE-89 truy được về tệp luật đã
  ghim. Đạt cả bảy.

**Chi phí.**

- Lượt CWE-79 mất 15–18 giây trên pygoat khi bộ nhớ đệm biên dịch của worker đã có, và 200–250
  giây ở lượt đầu sau khi dựng lại worker, chủ yếu là biên dịch bảy truy vấn.
- Một lượt quét `v0.5` của nguồn GitHub phát triển mất 47–122 giây, so với 31–75 giây của `v0.4`.
- CodeQL chạy riêng, không có bộ nhớ đệm, mất 197–310 giây cho bước phân tích.

### 24.6 Luồng giao diện đến SARIF, và lỗi ở lượt CWE-79

**Luồng giao diện** (`tests/e2e/multi-cwe-v05-full-stack.spec.ts`, trên stack thật, PyGoat):

- chọn profile bốn nhóm trong biểu mẫu, nguồn GitHub, gửi;
- trang lượt quét hiện bốn nhóm; hàng CWE-79 ghi `cross-site-scripting-v0.1`, `javascript: completed`;
- lọc theo nhóm CWE-79, mở chi tiết một đơn vị;
- tải báo cáo JSON và SARIF hợp nhất.

Kết quả: đạt.

- Lượt quét `2fa2fa81…`, `completed`. Đơn vị theo nhóm: CWE-78 4, CWE-22 3, CWE-89 5, CWE-79 3; tất cả
  ở danh sách rà chính.
- SARIF có 25 kết quả, bằng số cảnh báo đã lưu. Ba kết quả CWE-79, mỗi kết quả đúng rule CodeQL, nhãn
  `cwe-079`, không bị ẩn.

**Lỗi có kiểm soát** (`xss_faults.py`, đầu ra `xss-faults.txt`):

- Một worker thứ hai nghe hàng đợi `faults`, có tệp bọc `codeql` đứng đầu `PATH`
  (`artifacts/cwe79-eval/fault/`).
- Tệp bọc gọi CodeQL thật, trừ đúng lỗi ghi trong `fault/mode`, và chỉ cho lệnh phân tích có truy vấn
  `CWE-079`.
- Nguồn: đầu vào bốn nhóm. Mỗi lượt lỗi được so theo nội dung với một lượt sạch chạy cùng cách.

| Lỗi tiêm vào | Lượt quét | Lượt `codeql-cross-site-scripting` | Nhóm CWE-79 | CWE-78, CWE-22, CWE-89 |
|---|---|---|---|---|
| không lỗi | `completed` | `completed` | 7 cảnh báo, 7 đơn vị `K10_DETECTED_KEPT`, "chưa đủ" | 8, 3, 14 đơn vị |
| thoát lỗi, chưa ghi SARIF | `partial` | `failed` | 0 cảnh báo; nhóm "thất bại" | giống lượt sạch |
| ghi SARIF rồi thoát lỗi | `partial` | `failed` | 7 cảnh báo giữ lại thành 7 đơn vị `F10_FAMILY_NOT_RANKED`, mức U, danh sách rà, "không lấy được" | giống lượt sạch |
| SARIF ghi lượt chạy chưa xong | `partial` | `partial` | 7 cảnh báo, 7 đơn vị K10 với `run_incomplete`, "không lấy được" | giống lượt sạch |

- Trong cả bốn lượt: mọi cảnh báo đã lưu nằm trong đúng một đơn vị và có trong SARIF (67 hay 60 kết
  quả), không đơn vị nào trộn hai nhóm, không kết quả CWE-79 nào bị ẩn.
- Lỗi hết bộ nhớ thật ở 24.4 là một ca "thoát lỗi, chưa ghi SARIF" xảy ra tự nhiên trên cả bảy nguồn.

### 24.7 Đo CWE-79 trên tập có nhãn: OSSF CVE Benchmark

Kết quả này là **đánh giá trên tập có nhãn**, tách khỏi nghiệm thu kỹ thuật (24.10).

**Giao thức:** `artifacts/cwe79-eval/PROTOCOL-XSS.md`.

- sha256 `714e5ae2f08aa4a2082f90c7f328bcbecf5376fe3b064a8a513be3f269c0daaa`, chốt
  2026-11-16T14:48:09Z, trước lượt quét đầu tiên trên tập này.
- `PROTOCOL-XSS.sha256` băm cùng lúc mọi thứ quyết định phép đo: script chọn ca, quét, chấm; tệp nén
  của bộ dữ liệu; mã commit đầy đủ; kết quả kiểm trùng; hai manifest.
- `ossf_scan.py` kiểm các băm đó, mã ứng dụng của worker và hai manifest worker đang dùng trước khi gửi.
  Sau lượt quét, `sha256sum -c` vẫn khớp mọi tệp.
- Hai sai lệch (`PROTOCOL-XSS-DEVIATIONS.md`), không đổi số đo nào:
  - D1: nhãn trạng thái `acquisition_failed` gồm cả lượt quét không có tệp của ngôn ngữ nào;
  - D2: đã đọc trạng thái (không đọc cảnh báo) của các lượt CodeQL khác để giải thích lượt chạy dở.

**Bộ dữ liệu.** OpenSSF CVE Benchmark ở commit `91c59fd5`: CVE thật của các dự án JavaScript/TypeScript.
Mỗi CVE có commit trước bản vá với vị trí điểm yếu (tệp, dòng) và commit bản vá.

- **Chọn ca:** danh sách CWE có CWE-79, và mọi CWE khác trong đó là CWE-116 hay CWE-20.
- **Kết quả chọn:** 49 ca, 38 kho, 50 vị trí, 87 commit. Bị loại 34 ca có CWE-79 đi cùng ô nhiễm
  prototype, chèn mã hay chuyển hướng.
- **Không trùng** với dữ liệu nào dự án đã dùng: kiểm bằng chuỗi và bằng các trường định danh.
- **Thiên lệch đã biết, ghi trước khi quét:** phần lớn lời giải thích là nguyên văn tên một truy vấn
  CodeQL, và bộ dữ liệu có tích hợp sẵn CodeQL. Số phát hiện được ở đây vì thế **không độc lập với
  công cụ**.
  - Giao thức gọi đây là "cận trên lạc quan". Kết quả không ủng hộ điều đó: CodeQL 2.27.1 không báo
    gì trong 24 tệp có nhãn.
  - Driver CodeQL của chính bộ dữ liệu chọn truy vấn theo CWE của ca, dùng bundle mới nhất lúc chạy và
    không cài thư viện phụ thuộc. Phiên bản và cấu hình đã dùng để đặt nhãn thì không biết.

**Cách đo:**

- Mỗi commit được ứng dụng tải từ GitHub và quét **một lần** bằng `multi-cwe-v0.5`. Chỉ đọc cảnh báo
  của nhóm `cross-site-scripting`.
- **Ca dương được phát hiện:** có cảnh báo CWE-79 cùng tệp, bắt đầu đúng dòng điểm yếu. Đây là quy
  tắc của chính bộ dữ liệu.
- **Ca âm bị báo:** có cảnh báo CWE-79 ở dòng điểm yếu sau khi chuyển sang bản vá bằng phép so dòng.
- **Tầng A:** lời giải thích là tên một trong bảy truy vấn trong phạm vi. **Tầng B:** lời giải thích
  khác.

**Trạng thái của 87 commit:**

| Trạng thái nhóm CWE-79 | Commit |
|---|---|
| `completed` | 73 |
| `partial` (jquery hai commit, knockout hai commit, angular.js hai commit; mọi lượt CodeQL của lượt quét đều `partial`) | 6 |
| không đo được: HTTP 404 từ codeload (fork `linxiaowu66/swagger-ui`, `apache/uima-ducc`) | 4 |
| không đo được: tệp nén vượt 50 MB (`strapi/strapi`) | 2 |
| không đo được: không có tệp của ngôn ngữ nào (`tnantoka/public`, chỉ có `bin/public` không đuôi; D1) | 2 |

**Kết quả** (`ossf-measure.txt`):

| | Ca | Không đo được | Lượt chạy dở | Đo được (commit trước bản vá `completed`) | Ca dương phát hiện | Ca dương bỏ sót |
|---|---|---|---|---|---|---|
| Tất cả | 49 | 5 | 3 (0 phát hiện) | 41 | **14** | **27** |
| Tầng A | 38 | 3 | 1 (0 phát hiện) | 34 | 14 | 20 |
| Tầng B | 11 | 2 | 2 (0 phát hiện) | 7 | 0 | 7 |

- **Tỉ lệ phát hiện:** 14/41 ca đo được; 14/34 ở tầng A, 0/7 ở tầng B.
- **Quy tắc vùng:** vùng báo chứa dòng điểm yếu cho đúng 14 ca, không thêm ca nào.
- **Rule phát hiện:** `js/reflected-xss` 7, `js/xss-through-dom` 5, `js/unsafe-jquery-plugin` 2,
  `js/stored-xss` 1, `js/html-constructed-from-input` 1. Hai ca có hai rule: CVE-2018-16484 và
  CVE-2019-12313.
- **Ca âm:** đo được 41 ca. **Bị báo: 1** (CVE-2018-16484, `nunnly/m-server`).
  - Dòng điểm yếu không đổi qua bản vá; bản vá sửa ở chỗ khác, và CodeQL vẫn báo đúng dòng đó.
  - Trong 14 ca mà ca dương được phát hiện, 1 ca âm bị báo. Trong 27 ca dương bị bỏ sót, 0 ca âm bị
    báo, nhưng số này không có nghĩa, vì ở bản lỗi CodeQL cũng không báo.
  - Cách chuyển dòng: 33 vị trí bị thay, 11 không đổi, 1 bị xóa, 5 không đo được.
- **Mục cần rà:**
  - 387 đơn vị CWE-79 (390 cảnh báo) trên 87 commit, mỗi commit tính một lần;
  - 201 đơn vị trên 39 commit trước bản vá có nhóm CWE-79 (36 `completed`, 3 chạy dở): trung vị 2 mỗi
    commit, nhiều nhất 48 (bootstrap), 13 commit không có đơn vị nào;
  - 16 đơn vị chứa cảnh báo ở vị trí có nhãn.
- **Cảnh báo ngoài tập có nhãn:** 372 trên 390, mỗi commit tính một lần: 187 ở commit trước bản vá,
  185 ở commit bản vá. Chúng chưa có nhãn, nên không phải dương tính giả đã xác minh.
  - `js/xss-through-dom` chiếm 296 trên 390 cảnh báo.
  - Trên dữ liệu phát triển, nhiều cảnh báo loại này nằm trong thư viện đi kèm mã, như
    `materialize.js` của dvpwa.

**Mô tả sau đo** (`ossf_posthoc.py`, viết sau khi xem kết quả, không đổi số nào ở trên).

- **Tệp có trong snapshot đã quét:** cả 28 vị trí bị bỏ sót (27 ca). Phép kiểm này chỉ đọc tệp nén
  đã lưu; việc CodeQL có trích xuất tệp đó hay không thì chưa kiểm.
- **24 vị trí:** CodeQL không báo cảnh báo CWE-79 nào trong cả tệp đó.
- **4 vị trí:** có cảnh báo ở dòng khác cùng tệp, gần nhất cách 8 dòng. Không ca nào là lệch dòng nhỏ.

Vậy phần bỏ sót không do cách ghép theo dòng: CodeQL 2.27.1 không báo ở các tệp đó. Lý do chưa được
kiểm; có thể là:

- tệp không được trích xuất;

- mô hình nguồn và đích của thư viện;
- mã chạy trong trình duyệt nhận dữ liệu qua API của thư viện;
- không có `node_modules` khi quét.

**Giới hạn của phép đo:**

- Nhãn không độc lập với CodeQL (xem trên); không biết phiên bản và cấu hình đã dùng để đặt nhãn.
- 41 ca đo được là một mẫu nhỏ, chỉ của các thư viện và ứng dụng JavaScript mã nguồn mở.
- Chỉ đo ở dòng điểm yếu đã biết; 372 cảnh báo còn lại chưa được rà.
- Ca âm chỉ là vị trí đã vá, không phải mã an toàn bất kỳ.
- Tệp không đuôi, kho vượt giới hạn tải và kho đã mất trên GitHub không đo được.

### 24.8 Lệnh, phiên bản, đầu ra

**Trạng thái mã:**

- Commit `0d0ad04` (`multi-cwe-v0.4` đã chốt) cộng thay đổi chưa commit. Cây `backend/`, `frontend/`,
  `profiles/`, `rules/` đã kiểm thử: `46d2573632b332fdba4a118ea2ca2874cdc22c74`.
- Mã ứng dụng trong image worker: `93c658820937f424`, giống cây làm việc. Image dùng cho đối chứng,
  lỗi tiêm, luồng giao diện và tập có nhãn được gắn tên `security-triage-worker:v05-measure`; image mốc
  là `security-triage-worker:v04-0d0ad04`.
- Hash profile:
  - `cross-site-scripting-v0.1`: `af7af94a3c2abcdbfdae0900f42e0f0874309b2c8256ab82967b2b9839ca5439`;
  - `multi-cwe-v0.5`: `11dfc98179cd5172a547429eb29b219f76fd25c82e3a7455ef07150491e3953a`;
  - ba thành viên còn lại và `multi-cwe-v0.4` không đổi.

**Công cụ:** CodeQL 2.27.1, `codeql/javascript-queries` 2.4.6, Semgrep CE 1.178.0, Bandit 1.9.4,
ESLint 10.15.0, như `tools/pins.env`.

**Lệnh, chạy từ gốc repo:**

1. Mốc: `python artifacts/cwe79-eval/scan_dev.py multi-cwe-v0.4 artifacts/cwe79-eval/baseline-v04 four-families=<scan> three-families pygoat vulpy dsvpwa dvpwa nodegoat`, trên image `0d0ad04`. Đầu vào bốn nhóm: `docker compose exec -T -e PYTHONPATH=/app api python /tmp/seed/seed_dir.py cwe79-dev-four-families /tmp/seed/four-families -- multi-cwe-v0.4`.
2. Sau khi dựng lại image: cùng lệnh với `multi-cwe-v0.5 artifacts/cwe79-eval/dev-v05` và `multi-cwe-v0.4 artifacts/cwe79-eval/dev-v04-new-image`.
3. Đối chứng 1: `python artifacts/cwe79-eval/compare_v05.py four-families three-families pygoat vulpy dsvpwa dvpwa nodegoat`; thêm `--new=dev-v05-oom --out=compare-v05-oom` cho lô hết bộ nhớ.
4. Đối chứng 2: `python artifacts/cwe79-eval/compare_standalone.py four-families three-families pygoat vulpy dsvpwa dvpwa nodegoat`; `python artifacts/cwe79-eval/sarif_preserved_v05.py`.
5. Lỗi tiêm: `MSYS_NO_PATHCONV=1 docker compose run -d --name fault-worker-xss --no-deps -v "<repo>/artifacts/cwe79-eval/fault:/fault" worker sh -c 'export PATH=/fault:$PATH; exec celery -A app.workers.celery_app:celery_app worker --concurrency=1 -Q faults -n fault@%h'`, rồi `python artifacts/cwe79-eval/xss_faults.py`.
6. Tập có nhãn:
   - chọn ca: `python -I artifacts/cwe79-eval/ossf_cases.py`; mã commit đầy đủ: `resolve_commits.py`; trùng lặp: `overlap_check.py`, `overlap_fields.py`;
   - chạy thử trước khi chốt: `python artifacts/cwe79-eval/ossf_scan.py --rehearsal=artifacts/cwe79-eval/rehearsal/targets.json --out=artifacts/cwe79-eval/rehearsal/scan`, `python -I artifacts/cwe79-eval/ossf_measure.py --cases=artifacts/cwe79-eval/rehearsal/cases.json --scans=artifacts/cwe79-eval/rehearsal/scan --out=artifacts/cwe79-eval/rehearsal/measure`;
   - quét: `python artifacts/cwe79-eval/ossf_scan.py`; chấm: `python -I artifacts/cwe79-eval/ossf_measure.py`.
7. Hồi quy: `bash artifacts/cwe79-eval/final/run_local.sh`, `bash artifacts/cwe79-eval/final/run_stack.sh`.

**Đầu ra** (`artifacts/cwe79-eval/`, không vào git): `baseline-v04/`, `dev-v05/`, `dev-v04-new-image/`,
`dev-v05-oom/`, `dev-v05-spec1/`, `compare-v05*.txt|json`, `standalone/`, `compare-standalone.json`,
`sarif-preserved-v05.json`, `xss-faults.txt|json`, `dev-input/`, `PROTOCOL-XSS.md` và `.sha256`,
`ossf-download/`, `ossf-scan/`, `ossf-measure.txt|json`, `rehearsal/`, `final/`.

### 24.9 Hồi quy

`bash artifacts/cwe79-eval/final/run_local.sh` (đầu ra `final/run-local.txt`) và
`bash artifacts/cwe79-eval/final/run_stack.sh` (đầu ra `final/run-stack.txt`), cả hai trước lượt quét
tập có nhãn.

| # | Lệnh | Kết quả |
|---|---|---|
| 1 | `uv run pytest -q -rs --cov` (SQLite) | 736 đạt, 2 bỏ qua (nhóm tiến trình POSIX trên Windows) |
| 2 | `docker compose --profile test run --build --rm test` (PostgreSQL) | 738 đạt, độ phủ 95,67% |
| 3 | `ruff check`, `ruff format --check`, `mypy`, `pip-audit` | sạch; không lỗ hổng đã biết |
| 4 | `python -m unittest discover -s experiments/tests` | 153 đạt |
| 5 | `npm run check`, `npm run build`, `npm run test:e2e` (API giả lập) | Vitest 84; build; Playwright 2 đạt, 4 bỏ qua (kiểm thử stack thật, dòng 7 và 9) |
| 6 | `scripts.export_openapi` so với `frontend/openapi.json`; `scripts.check_worker` | giống hệt; worker nhận cả chín profile |
| 7 | `multi-cwe-full-stack.spec` (`multi-cwe-v0.1`, công cụ thật) | đạt |
| 8 | `legacy_regression.py` (bốn profile cũ, công cụ thật) | 4/5 giống hệt; ca `command-injection-v0.1` khác đúng như mục 18.3 và lần chạy ở mục 23.6 |
| 9 | `multi-cwe-v02-full-stack`, `multi-cwe-v03-full-stack`, `multi-cwe-v05-full-stack` (PyGoat) | 3 đạt |
| 10 | Golden, thực nghiệm, công cụ, luật, profile cũ (gồm `sql-injection-v0.3`, `multi-cwe-v0.4`) | 0 tệp đổi; hash `sql-injection-v0.3` và `multi-cwe-v0.4` bằng hash đã ghim |

### 24.10 Nghiệm thu kỹ thuật, kết quả đánh giá, giới hạn

**Nghiệm thu kỹ thuật: đạt cả bốn điều.**

| Điều kiện | Kết quả | Bằng chứng |
|---|---|---|
| Một lượt quét thật chạy được cả bốn nhóm | Đạt. Đầu vào bốn nhóm: bốn nhóm `completed`, 32 đơn vị. PyGoat qua giao diện: bốn nhóm `completed`, 15 đơn vị | 24.4, 24.6 |
| CWE-78, CWE-22, CWE-89 khớp `v0.4` | Đạt trên 7/7 nguồn. Vẫn khớp khi lượt CWE-79 hết bộ nhớ (7/7) và khi tiêm lỗi (3/3) | 24.4, 24.6 |
| Cảnh báo XSS khớp CodeQL chạy riêng | Đạt: 22/22 cảnh báo trên 7/7 nguồn, cùng rule, vị trí và thông điệp, cùng băm truy vấn | 24.5 |
| SARIF giữ đủ cảnh báo gốc | Đạt: 203/203 kết quả của 7 lượt và 25/25 của lượt qua giao diện. Mỗi kết quả giữ rule, vùng, thông điệp và nhãn CWE gốc; không kết quả CWE-79 nào bị ẩn | 24.5, 24.6 |

Thêm: mọi mục CWE-79 ở danh sách rà chính, mức U, không gạn. Lượt CWE-79 lỗi hay dở giữ mọi cảnh báo
đã thu và ghi đúng trạng thái. Hồi quy đạt (24.9).

**Đánh giá trên tập có nhãn: báo riêng, không phải điều kiện nghiệm thu.** OSSF CVE Benchmark, 49 ca
XSS, giao thức băm trước khi quét:

- **Ca dương:** phát hiện 14 trên 41 ca đo được, bỏ sót 27.
  - tầng A (lời giải thích là tên một truy vấn trong phạm vi): 14/34;
  - tầng B: 0/7.
- **Ca âm:** 1 trên 41 vị trí đã vá vẫn bị báo; trong 14 ca dương được phát hiện, 1 ca âm bị báo.
- **Mục cần rà:** 387 đơn vị trên 87 commit; 372 trên 390 cảnh báo ở ngoài vị trí có nhãn.
- **Không đo được hay chạy dở:** 3 ca chạy dở, 5 ca không đo được.
- **Đọc kết quả:**
  - Nhãn không độc lập với CodeQL, vì lời giải thích dùng tên truy vấn của nó. Vì vậy 14/41 không phải
    độ nhạy độc lập.
  - Không coi được đây là cận trên: CodeQL 2.27.1 không báo gì trong 24 tệp có nhãn.
  - Phần bỏ sót không do cách ghép theo dòng.

**Giới hạn và việc tiếp theo:**

- **Một công cụ.** Nhóm CWE-79 chỉ có CodeQL; trên tập này nó bỏ sót 27/41 ca. Semgrep cho XSS và
  đối chứng SonarQube là các lượt đo sau. Mỗi lượt cần một giao thức mới và một tập chưa dùng: các
  commit OSSF ở đây đã được quét, nên không còn là tập độc lập cho phiên bản sau.
- **Chỉ JavaScript/TypeScript.** CWE-79 trên Python (template Jinja2, `Markup`, `HttpResponse`) chưa
  có.
- **Tải rà:**
  - `js/xss-through-dom` chiếm 296/390 cảnh báo trên tập có nhãn;
  - thư viện đi kèm mã cho phần lớn mục rà trên dvpwa (11/12).
  - Một điều kiện gạn cho CWE-79 (ví dụ theo thư viện đi kèm) chỉ được thêm với gói bằng chứng và lượt
    đo riêng.
- **Cảnh báo sai đã thấy trên dữ liệu phát triển:** `res.type("text/plain").send(...)`.
- **Phạm vi của ứng dụng:**
  - tệp JavaScript không đuôi không được nhận là JavaScript (D1);
  - kho vượt 50 MB không tải được.
- **Chi phí:**
  - một lượt quét nguồn GitHub phát triển mất 47–122 giây thay vì 31–75 giây của `v0.4`; riêng lượt
    CWE-79 mất 15–18 giây trên pygoat khi bộ nhớ đệm biên dịch đã có, 200–250 giây ở lượt đầu sau khi
    dựng lại worker;
  - giới hạn thời gian mềm của tác vụ tăng lên 12 600 giây; `TIME_LIMIT` còn dưới thời gian hiển thị
    lại của broker 300 giây. Một nhóm thêm nữa sẽ cần đổi cả thời gian đó.
- **Bộ nhớ:** CodeQL 2048 MB với hai luồng không đủ để biên dịch bảy truy vấn; cấu hình dùng một luồng.

## 25. Semgrep cho CWE-79: đo trên tập nhãn độc lập với CodeQL (2026-11-16)

Mốc: `multi-cwe-v0.5` và mục 24. Câu hỏi: thêm Semgrep vào nhóm `cross-site-scripting` thì tìm thêm
được bao nhiêu ca XSS đúng mà CodeQL bỏ sót trên JavaScript/TypeScript, và sau khi gộp cảnh báo
trùng, người dùng phải rà thêm bao nhiêu mục?

- **Không đổi:** mã ứng dụng, mọi profile (`multi-cwe-v0.5` vẫn là mốc), các số đo của mục 20–24.
- **Không quét lại:** các commit OSSF của mục 24.7, hay nguồn có nhãn nào khác của dự án.
- **Cách đo:** hai công cụ chạy bên ngoài lượt quét của ứng dụng, nhưng bằng adapter của chính ứng
  dụng, trong container của image worker. Không lượt quét nào của ứng dụng chạy trên tập có nhãn.

### 25.1 Rà lại 27 ca dương CodeQL bỏ sót trên OSSF

Chỉ đọc kết quả đã lưu, không quét lại. Chi tiết: `artifacts/cwe79-eval/semgrep-xss/ossf-missed-review.md`.

**Đã xác minh, cho cả 28 vị trí (27 ca):**

- **Tệp được trích xuất:** nhật ký tạo database có `Done extracting …/<tệp>` cho cả 28 tệp.
- **Không có lỗi trích xuất** trong SARIF: thông báo duy nhất về các tệp đó là
  `js/baseline/expected-extracted-files`, mức `none`.
- **Lượt phân tích hoàn tất.**
- **Không có cảnh báo CWE-79 ở dòng điểm yếu.** 24 tệp không có cảnh báo CWE-79 nào; 4 tệp có cảnh
  báo ở dòng khác.
- Ở CVE-2017-0931, dòng có nhãn nằm ngay trên điểm ghi HTML.

Vậy nguyên nhân không phải trích xuất hay lượt chạy dở.

**Phân loại theo phạm vi của bảy truy vấn.** Đây là nhận định từ đọc mã, không phải kết quả công cụ.

| Nhóm | Ca | Điều đọc được từ mã |
|---|---|---|
| K1. Đích quen thuộc, nguồn không thuộc mô hình | 13 | Điểm ghi là `innerHTML`, `.html()`, `dangerouslySetInnerHTML`, `res.send`/`res.end` hay `execCommand("inserthtml")`. Dữ liệu đến từ tham số hàm, props, dữ liệu tài liệu, thông điệp socket.io hay đối tượng lỗi của framework. |
| K2. Đích ngoài mã được quét, hoặc là cơ chế khuôn mẫu | 3 | Chỉ dựng chuỗi HTML hay khai báo ràng buộc (CKEditor `bind.to('href')`, typeahead, bộ hiển thị của CyberChef). |
| K3. Không phải luồng tới điểm ghi | 7, cả 7 ca bỏ sót của tầng B | Bộ làm sạch chưa đủ, tuần tự hóa, mXSS, URL `javascript:`. Một ca là đúng truy vấn `js/incomplete-html-attribute-sanitization` đã bị loại khỏi phạm vi. |
| K4. Chưa xác định | 4 | Ba ca bootstrap: tùy chọn plugin jQuery dùng như bộ chọn hay đích của `appendTo`. Prism: `location.href` ghép vào chuỗi gán cho `innerHTML`. Dạng mã có vẻ thuộc mô hình, nhưng truy vấn không báo, và database không được lưu để chẩn đoán. |

**Giả thuyết cho đợt đo mới:**

- **H1.** Luật Semgrep dạng mẫu báo điểm ghi bất kể nguồn, nên bắt được một phần loại K1.
- **H2.** Cũng vì vậy, Semgrep thêm nhiều mục rà, cả ở vị trí đã vá.
- **H3.** Semgrep không giúp được với K2 và K3.

### 25.2 Tập nhãn độc lập với CodeQL

Nhãn của OSSF không độc lập với CodeQL, nên tập mới lấy từ **GitHub Advisory Database**: advisory
npm có CWE-79, mỗi advisory một commit sửa lỗi do người bảo trì viết. Nhãn là vùng mã mà bản vá đổi,
không bước nào dùng CodeQL.

- **Chọn ứng viên** (`ghsa_candidates.py`, chỉ đọc metadata, 970 advisory):
  - chưa rút;
  - CWE chỉ gồm CWE-79 cùng 20, 80, 83, 87, 116;
  - đúng một tham chiếu commit đầy đủ;
  - không nhắc GitHub Security Lab hay CodeQL;
  - không thuộc OSSF, cả theo CVE lẫn theo kho;
  - kho và gói không có trong dữ liệu nào của dự án.
  - Kết quả: 313 ứng viên, 217 kho.
- **Dựng ca** (`build_cases.py 60`), theo thứ tự cố định `sha256("cwe79-semgrep-v1:" + GHSA ID)`,
  mỗi kho một ca:
  - commit sửa có một cha;
  - có tệp `.js/.jsx/.mjs/.cjs/.ts/.tsx`, không phải tệp kiểm thử hay bản dựng, với dòng bị xóa hay
    sửa;
  - các tệp đó đổi tổng cộng ≤ 150 dòng;
  - snapshot qua giới hạn và phép kiểm `unpack` của ứng dụng.
  - Đã xét 122 ứng viên để có **60 ca, 60 kho, 104 tệp có nhãn, 120 snapshot**.
- **Nhãn:**
  - **vùng dương:** các dòng bản vá xóa hay sửa trên commit trước bản vá, mở rộng 3 dòng mỗi phía,
    trung vị 25 dòng mỗi ca;
  - **vùng âm:** các dòng bản vá thêm hay sửa trên commit bản vá.
- **Hai lần dựng trước bị thay trước khi chạy công cụ nào:** lần đầu còn trùng 4 kho và 2 commit
  OSSF đã quét; lần hai còn một ca vượt 200 MB khi giải nén.

### 25.3 Giao thức

`artifacts/cwe79-eval/semgrep-xss/PROTOCOL-SEMGREP-XSS.md`.

- sha256 `768a447d2f95e369c9c939c28e80635fac1265ff0fb5cee61810b809a64e09a4`, chốt
  2026-11-16T16:27:53Z, trước lượt chạy công cụ đầu tiên trên tập này.
- `PROTOCOL-SEMGREP-XSS.sha256` băm 29 tệp: các script chọn, dựng, chạy và chấm; danh sách ca, việc
  và luật; trang API; tệp nén luật Semgrep. `run_measure.sh` kiểm các băm đó, bản sao container
  đọc, mã image worker và băm của 120 snapshot trước khi chạy.

**Hai cấu hình**, cùng snapshot, image `security-triage-worker:v05-measure`, adapter của ứng dụng:

- **C, CodeQL:** `run_codeql`, bảy truy vấn của `cross-site-scripting-v0.1`, một luồng, 2048 MB,
  600 giây.
- **C + S:** thêm `run_semgrep_pass`, lượt `semgrep-cross-site-scripting`, Semgrep CE 1.178.0, 600
  giây.
- **Luật Semgrep:** mọi tệp luật của `semgrep/semgrep-rules@a84ff9cc` (cây đã vendor ở P2b) có
  `metadata.cwe` nêu CWE-79 và ngôn ngữ JS/TS. Kết quả 36 tệp, mỗi tệp một luật: 23 `audit` dạng
  mẫu, 13 `vuln` dạng taint.

**Ghép với ca:**

- Cảnh báo có dòng đầu trong vùng dương là **trúng**.
- Mọi vị trí trúng được **xác nhận tay**, trên gói xét không ghi công cụ:
  - "đúng" khi dòng đó là mã có lỗ hổng mà advisory nói tới;
  - người xét là trợ lý AI thực hiện phép đo.
  - Việc giấu công cụ không trọn ở mức ca: xem D1 ở 25.4.
- Bảng chính gồm các ca không công cụ nào thất bại; bảng độ nhạy chỉ gồm ca cả hai `completed`.
- Cảnh báo ngoài vùng có nhãn giữ trạng thái chưa phân loại.

**Gộp:** hai đơn vị nối khi cùng tệp, vùng giao nhau, và mỗi vùng trải ≤ 5 dòng. Kiểm tay một mẫu
cố định tối đa 40 mục gộp trên commit trước bản vá.

**Tiêu chí tích hợp** (đạt cả hai):

- **Lợi ích:** số ca chỉ Semgrep phát hiện có xác nhận `G ≥ 3` và `≥ 10%` số ca.
- **Chi phí:** số mục rà thêm sau gộp chia `G` ≤ min(2 × số đơn vị CodeQL trên mỗi ca CodeQL phát
  hiện, 20).

### 25.4 Kết quả: CodeQL so với CodeQL + Semgrep

**Chạy:**

- 2026-11-16, 16:27:59Z đến 17:15:33Z (48 phút), ba container chạy song song, mỗi snapshot một lần.
- Không công cụ nào `failed` trên 120 snapshot. Băm của mọi tệp đã chốt vẫn khớp sau khi chạy và chấm.
- Trạng thái trên commit trước bản vá (commit bản vá cho cùng phân bố):
  - 37 ca cả hai `completed`;
  - 18 ca chỉ Semgrep `partial`;
  - 4 ca cả hai `partial`;
  - 1 ca chỉ CodeQL `partial`.
- **Một sai lệch, D1** (`PROTOCOL-SEMGREP-XSS-DEVIATIONS.md`): gói xét không ghi công cụ, nhưng
  lần chấm đầu đã in danh sách ca chỉ Semgrep trúng trước khi người xét đọc gói. Việc xét vì vậy
  không giấu được công cụ ở mức ca.

**Xác nhận tay:** 28 vị trí trúng: 25 đúng, 2 sai, 1 chưa xác định.

- Hai vị trí sai là lệnh nối một phần tử jQuery hay nút DOM, không phải chuỗi HTML.
- Vị trí chưa xác định là bước thoát ký tự HTML mà bản vá của next-auth bỏ đi.

**Ca dương, bảng chính** (60 ca, không công cụ nào thất bại):

| | Chỉ CodeQL | Chỉ Semgrep | Cả hai | Cả hai bỏ sót | CodeQL | CodeQL + Semgrep |
|---|---|---|---|---|---|---|
| Có xác nhận | 1 | **9** | 1 | 49 | **2** | **11** |
| Trúng theo cơ học | 1 | 10 | 1 | 48 | 2 | 12 |
| Độ nhạy: 37 ca cả hai `completed`, có xác nhận | 1 | 7 | 1 | 28 | 2 | 9 |
| Phụ: chỉ 13 luật `vuln`, có xác nhận | 2 | 1 | 0 | 57 | 2 | 3 |

- **CodeQL phát hiện 2 trong 60 ca:**
  - `samschurter/materialize`, với `js/html-constructed-from-input` và `js/xss-through-dom`; Semgrep
    cũng phát hiện ca này;
  - `denpiligrim/repostat`, chỉ CodeQL, `js/html-constructed-from-input` ở `dangerouslySetInnerHTML`.
- **Semgrep phát hiện thêm 9 ca:**
  - vxe-table, jupyterlab-git, QuestDB UI, lazysizes, jquery-ui, NocoDB, jquery-validation,
    GraphQL Playground, Umbraco;
  - mọi vị trí đúng của Semgrep đến từ luật dạng mẫu: `insecure-document-method` 13,
    `insecure-innerhtml` 13, `prohibit-jquery-html` 6, `jquery-insecure-method` 3;
  - ngoại lệ duy nhất là một vị trí của luật taint `raw-html-format`.
  - Giả thuyết H1 đúng cho 8 trong 9 ca thêm: điểm ghi `innerHTML`, `.html()` hay `.append()` của
    chuỗi HTML mà dữ liệu đến từ tham số, tùy chọn hay dữ liệu ứng dụng.
  - Ca thứ chín, Umbraco, có vẻ trúng tình cờ: luật `prohibit-jquery-html` khớp một template `html`
    của Lit. Dòng đó đúng là đoạn mã bản vá sửa, nên theo quy tắc đã chốt nó vẫn được ghi "đúng". Bỏ
    ca này thì `G = 8`, tiêu chí 1 vẫn đạt.
- **Ca âm:**
  - Không công cụ nào thất bại trên 60 commit bản vá. CodeQL báo 0 vị trí đã vá; Semgrep báo 6.
  - Trong 12 ca mà C + S báo trúng vị trí lỗi theo cơ học (chưa xác nhận tay), 5 vị trí đã vá vẫn
    bị Semgrep báo, vì bản vá thường giữ `innerHTML` hay `.html()` nhưng đổi dữ liệu đưa vào.
  - Trong 2 ca CodeQL phát hiện, 0 vị trí đã vá bị báo.
- **Cảnh báo ngoài vị trí có nhãn, chưa phân loại**, trên 120 commit, mỗi commit một lần:
  - CodeQL 244 trên 247 cảnh báo;
  - Semgrep 11 624 trên 11 687 cảnh báo.
- **Vì sao Semgrep `partial`** trên 22 commit trước bản vá: lỗi cú pháp ở từng tệp, ví dụ tệp đã
  thu gọn, TypeScript có decorator, fixture lỗi cố ý; và luật chạy quá giới hạn thời gian trên một
  tệp. Các tệp đó bị phân tích thiếu, các tệp khác vẫn được báo.
- **Cách ghép theo vùng có giấu bớt phát hiện không?** Kiểm sau đo: ở 49 ca cả hai bỏ sót, tìm cảnh
  báo trong tệp có nhãn của bản lỗi mà dòng của nó không còn trong tệp sau bản vá. CodeQL: 0 ca;
  Semgrep: 1 ca (`posthoc.json`). Vậy quy tắc vùng hầu như không giấu phát hiện nào. Dù vậy, "2/60"
  và "+9" vẫn chỉ là cận dưới theo quy tắc ghép đã chốt.
- **Thời gian quét**, mỗi snapshot:
  - CodeQL: trung vị 30,8 giây, tổng 5 412 giây;
  - Semgrep: trung vị 9,7 giây, tổng 2 014 giây, tức thêm khoảng 37% thời gian công cụ.

### 25.5 Hiệu quả gộp

Trên cùng các cảnh báo đã lưu, đếm trên 60 commit trước bản vá:

| | Đơn vị CodeQL | Đơn vị Semgrep | C + S trước gộp | C + S sau gộp | Sau gộp, chỉ luật `vuln` |
|---|---|---|---|---|---|
| 60 commit trước bản vá | 123 (125 cảnh báo) | 5 288 (5 855 cảnh báo) | 5 411 | 5 280 | 204 |
| Cả 120 commit | 243 | 10 564 | 10 807 | 10 544 | 404 |

- **Gộp bớt:** 131 mục trên commit trước bản vá, 2,4%. 104 mục gộp từ hai đơn vị trở lên, trong đó
  57 mục nối một cảnh báo CodeQL với cảnh báo Semgrep.
- **Truy vết** (`posthoc.py`, `units-export.json`):
  - mọi mục sau gộp của 120 commit được xuất kèm mã gốc, công cụ, luật và vùng của từng cảnh báo:
    10 544 mục, 11 934 cảnh báo;
  - mỗi cảnh báo nằm trong đúng một mục;
  - số cảnh báo đã lưu của mỗi công cụ bằng số kết quả trong SARIF đã lưu;
  - mỗi mã gốc `<lượt>:<run>:<chỉ số>` trỏ đúng một kết quả SARIF cùng luật, cùng dòng.
- **Kiểm tay 40 mục gộp** (`merge-review.md`): **47 liên kết, 36 đúng, 11 sai, 0 chưa xác định.**
  Hai kiểu sai lặp lại:
  - một cảnh báo ở bộ chọn `$(...)`, cảnh báo kia ở nội dung được ghi bằng `.html()`, `.append()`,
    `.after()` hay `.before()` trong cùng câu lệnh;
  - hai template `html` lồng nhau.
  - Cả hai kiểu đều do vùng báo của một luật Semgrep phủ cả câu lệnh: chỉ dựa vào giao vùng thì không
    tách được hai điểm ghi trong cùng một câu.
- **Kết luận về gộp:** gộp đúng phần lớn cặp CodeQL–Semgrep cùng một điểm ghi, nhưng chỉ bớt 2,4% số
  mục. Khối mục thêm của Semgrep nằm ở những điểm CodeQL không báo, nên gộp không làm nó nhỏ đi.

### 25.6 Quyết định về Semgrep

Tính trên 60 ca của bảng chính, như giao thức đã chốt:

| Tiêu chí | Giá trị | Ngưỡng | Kết quả |
|---|---|---|---|
| 1. Số ca chỉ Semgrep phát hiện có xác nhận `G` | 9 (15%) | ≥ 3 và ≥ 10% (6) | **đạt** |
| 2. Mục rà thêm sau gộp trên mỗi ca thêm | (5 280 − 123) / 9 = **573** | min(2 × 123/2, 20) = **20** | **không đạt** |

**Quyết định: không tích hợp Semgrep. Giữ CodeQL (`cross-site-scripting-v0.1` trong `multi-cwe-v0.5`)
làm cấu hình chính cho XSS.** Không tạo profile mới.

**Các phép kiểm sau đo**, không đổi quyết định:

- **Khối mục thêm tập trung ở vài kho:**
  - 74% cảnh báo Semgrep trên commit trước bản vá đến từ 5 commit nhiều jQuery;
  - `jquery-insecure-selector` 2 629 và `prohibit-jquery-html` 1 758, trên 5 855 cảnh báo.
- **Bỏ bớt commit nặng nhất, tiêu chí 2 vẫn không đạt:** bỏ 2 commit thì 179 mục mỗi ca thêm, bỏ 5
  commit thì 114, đều trên trần 20. Trung vị là 7 mục thêm mỗi commit.
- **Chỉ 13 luật `vuln`:** thêm 81 mục sau gộp nhưng chỉ tìm thêm 1 ca, nên không đạt tiêu chí 1.
- **Gộp sai làm giảm `U_CS`:** 11 trên 47 liên kết của mẫu là sai, nên con số 573 hơi thấp hơn thực
  tế.
- **Bộ luật hẹp hơn:** chỉ là giả thuyết. Mọi đề xuất bộ luật Semgrep hẹp hơn rút từ kết quả này cần
  một tập nhãn mới, vì tập này đã bị lộ.

**Đọc kết quả:**

- Semgrep có tìm thêm ca đúng mà CodeQL bỏ sót: 9 ca, so với 2 ca CodeQL tìm được trên cùng tập.
- Nhưng các ca đó đến từ luật dạng mẫu báo mọi điểm ghi HTML không phải hằng. Cái giá là hàng nghìn
  mục chưa phân loại, và vẫn báo ở chỗ đã vá. Đúng như H2.
- Tập này cũng cho thấy CodeQL bỏ sót phần lớn ca XSS có nhãn độc lập: 58/60 ca không được CodeQL phát
  hiện.

### 25.7 Lệnh, phiên bản, đầu ra

**Phiên bản:**

- image `security-triage-worker:v05-measure`
  (`sha256:57bc147c1d5514c1766baae7e88529d17704b224d09a98fcfa507ed8d7e689ff`), mã ứng dụng
  `93c658820937f424`;
- CodeQL 2.27.1, `codeql/javascript-queries` 2.4.6, bảy truy vấn của `cross-site-scripting-v0.1`;
- Semgrep CE 1.178.0, 36 tệp luật của `semgrep/semgrep-rules@a84ff9cc`.

**Lệnh, chạy từ gốc repo, thư mục `artifacts/cwe79-eval/semgrep-xss/`:**

1. **Rà OSSF:** `python artifacts/cwe79-eval/semgrep-xss/fetch_missed.py`, rồi
   `python -I …/review_missed.py`.
2. **Tập nhãn:**
   - lấy 10 trang API vào `ghsa/`;
   - `python -I …/ghsa_candidates.py`;
   - `python -I …/build_cases.py 60`;
   - kiểm `unpack` (`preflight.json`).
3. **Luật Semgrep:** `uv run --no-project --with pyyaml==6.0.3 python …/select_xss_rules.py artifacts/multi-cwe-p2b/upstream/tree`.
4. **Chạy:** `bash artifacts/cwe79-eval/semgrep-xss/run_measure.sh`. Lệnh này kiểm băm, rồi chạy
   `measure_runner.py` trong ba container.
5. **Chấm:**
   - `python -I …/score.py` xuất `score-hit-packets.txt`;
   - xét tay vào `hit-review.json`;
   - `python -I …/score.py --review=hit-review.json`;
   - kiểm tay gộp vào `merge-review.md`.

**Đầu ra** (không vào git):

- `ossf-missed-review.md`, `review/`;
- `candidates.json`, `cases.json`, `build-log.json`, `archives/`, `repos/`;
- `PROTOCOL-SEMGREP-XSS.md`, `.sha256` và `-DEVIATIONS.md`;
- `runs/`;
- `score.json`, `score.txt`, `score-hit-packets.txt`, `hit-review.json`, `hit-review-notes.json`;
- `score-merge-sample.txt`, `merge-review.md`;
- `posthoc.py`, `posthoc.json`, `units-export.json` (phân tích sau đo và bản xuất mọi mục gộp);
- `rehearsal/`.

### 25.8 Giới hạn

- **Nhãn từ bản vá, không từ vị trí lỗi được xác minh:**
  - vùng dương rộng, trung vị 25 dòng;
  - bản vá làm sạch dữ liệu ở xa điểm ghi thì điểm ghi nằm ngoài vùng.
  - Xác nhận tay loại các lần trúng tình cờ, nhưng không tìm lại các ca bị bỏ vì vùng lệch.
- **Một người xét, là trợ lý AI thực hiện phép đo**, không phải chủ đề án.
  - Gói xét không ghi công cụ, nhưng người xét đã thấy danh sách ca chỉ Semgrep trúng (D1).
  - Dạng mã ở dòng trúng cũng có thể gợi ý công cụ.
- **Ca âm** là vị trí đã vá, không phải mã an toàn bất kỳ.
- **Tập nhỏ:** 60 kho npm, mỗi kho một advisory. Phân bố khối mục thêm lệch mạnh về vài kho dùng
  nhiều jQuery.
- **Ngoài phạm vi:**
  - Semgrep chỉ dùng luật upstream ở commit đã ghim, không thử luật viết riêng hay tinh chỉnh;
  - không đo SonarQube và CWE-79 cho Python.
- **Đã chạy công cụ:** 120 commit này đã được chạy bằng CodeQL và Semgrep, nên tập không còn độc lập
  cho phiên bản sau của hai cấu hình này.

## 26. Nhóm CWE-918 cho Python và JavaScript/TypeScript: profile `multi-cwe-v0.6` (2026-11-17)

Profile ghép thử nghiệm `multi-cwe-v0.6`: bốn nhóm của `multi-cwe-v0.5` cộng nhóm **server-side
request forgery (CWE-918, SSRF)** cho Python và JavaScript/TypeScript, chỉ bằng CodeQL, chỉ phát hiện
và giữ: mọi cảnh báo SSRF vào danh sách rà chính.

- **Mốc đối chứng:** `multi-cwe-v0.5` ở commit `5a47d4e`, chạy trên image worker của commit đó (mã ứng
  dụng `93c658820937f424`, image `security-triage-worker:v05-measure`
  `sha256:57bc147c…`) trước mọi thay đổi mã (26.3).
- **Không đổi:** `multi-cwe-v0.5` và bốn thành viên của nó (cùng manifest, cùng hash), các profile đã
  khóa, golden, dữ liệu nghiên cứu, các số đo của mục 20–25.
- **Không quét lại:** nguồn có nhãn của CWE-89 (BenchmarkPython, Juice Shop, SVEN), các commit OSSF
  của mục 24.7, tập GHSA của mục 25, các cặp đã đóng băng hay giữ lại. Hai commit rendertron của
  tập SSRF đã được quét ở mục 24.7; phép đo SSRF dùng lại byte snapshot đã lưu và chỉ chạy truy vấn
  CWE-918 trên đó, không chạy lượt quét nào của ứng dụng (26.8).

### 26.1 Thành viên CWE-918 (`ssrf-v0.1`)

Đặc tả: [profiles/ssrf-v0.1/DETECTION.md](../../profiles/ssrf-v0.1/DETECTION.md).

- **Kiểu:** profile `detection` schema 1, cấu hình Python và JavaScript. Dùng lại nguyên đường xử lý
  của `sql-injection-v0.1` và `cross-site-scripting-v0.1`: lượt có tên trên database dùng chung của mỗi
  ngôn ngữ, `detection.keep_detected`, mỗi vị trí được báo là một đơn vị mức U, quyết định
  `K10_DETECTED_KEPT`, lý do giữ `no_filter_condition_for_family`.
- **Tên nhóm `ssrf`, lượt `codeql-ssrf`:** tên lượt được lưu ở cột `tool_runs.tool` (`String(32)`);
  `codeql-server-side-request-forgery` dài 34 ký tự, PostgreSQL sẽ từ chối. Không thêm migration.
- **Chọn truy vấn theo nội dung kiểm tra,** không theo nhãn CWE. Đã đọc tệp `.ql` và thư viện
  `*RequestForgery*Query.qll` mà chúng nhập, trong đúng gói CodeQL 2.27.1 của worker. Điều kiện chọn:
  một yêu cầu mạng do máy chủ gửi có URL phụ thuộc vào dữ liệu từ xa mà máy chủ nhận.

| Ngôn ngữ | Rule | Điều truy vấn kiểm | Độ chính xác (gói) | sha256 của tệp `.ql` |
|---|---|---|---|---|
| Python | `py/full-ssrf` | mọi phần URL đến từ nguồn từ xa | cao; `code-scanning` | `f48ee50c…` |
| Python | `py/partial-ssrf` | một phần URL đến từ nguồn từ xa; loại trừ đúng các yêu cầu `py/full-ssrf` báo | trung bình; chỉ `security-extended` | `799f1218…` |
| JavaScript/TypeScript | `js/request-forgery` | URL phụ thuộc vào nguồn `isServerSide()`; chỉ tiền tố hằng có `?` hay `#` chặn luồng | cao; `code-scanning` | `935b8e54…` |

| Truy vấn mang nhãn `cwe-918` nhưng không chọn | Lý do |
|---|---|
| `js/client-side-request-forgery` | Nguồn là dữ liệu phía trình duyệt (`not isServerSide()`): yêu cầu do trình duyệt gửi, không phải SSRF phía máy chủ. Đây đúng là trường hợp nhãn CWE dùng chung cho một kiểu cảnh báo khác |
| `javascript/ssrf` (thử nghiệm) | Không thuộc bộ chuẩn nào; nguồn gồm cả nguồn phía trình duyệt |
| `javascript/ssrf-ipv6-transition-incomplete-guard` (thử nghiệm) | Kiểm chất lượng hàm chặn địa chỉ nội bộ, không kiểm luồng tới yêu cầu |

- **CWE ánh xạ:** chỉ CWE-918, đúng nhãn `external/cwe/*` của ba truy vấn; nhãn gốc `cwe-918` giữ ở
  `reported_cwes`.
- **Cấu hình chạy:** mỗi ngôn ngữ một lượt `database analyze` (`--rerun`), `--threads 1`,
  `--ram=2048`, giới hạn 600 giây. Một luồng như CWE-79 (hai luồng đã làm CodeQL hết bộ nhớ khi biên
  dịch, mục 24.4).
- **Một chỗ sửa chữ trong đặc tả trước khi chốt,** không đổi hành vi. Bản đầu viết rằng
  `js/request-forgery` coi tiền tố hằng cố định máy chủ đích là chặn luồng, nên không báo trường hợp
  chỉ đường dẫn bị điều khiển. Lần chạy thử bộ chấm trên dữ liệu phát triển cho thấy nó có báo
  (`fetcher.js:29`). Đọc lại `UrlConcatenation.qll`: chỉ tiền tố có `?` hay `#`, hoặc gốc URL không
  biết và không kết thúc bằng `/`, mới chặn luồng. Đặc tả được sửa (cả câu về cấu hình luồng của hai
  truy vấn Python), image được dựng lại, và mọi lượt nghiệm thu được chạy lại trên image cuối (26.4).
  Băm manifest cuối: `ssrf-v0.1` `08c5eff0319a4d0c2a7bf5be50d089eeab7a488ff12afe1d52414b1275786ae3`,
  `multi-cwe-v0.6` `a51674f34d42b387d069133816d316c7739969543a29cd915c55e4cc6152c120`.

### 26.2 Thay đổi mã

- `families.py`: nhóm `ssrf` (CWE-918, `DetectionProfile`) và profile thành viên `ssrf-v0.1`. Không có
  mã xử lý riêng cho nhóm này.
- `config.py`, `schemas.py`: profile `multi-cwe-v0.6` và giá trị `ssrf` của `FamilyName`;
  `frontend/openapi.json` và `api-schema.d.ts` xuất lại.
- **Giới hạn thời gian, đổi cùng nhau:**
  - trường hợp xấu nhất của `multi-cwe-v0.6` là 13 560 giây (`v0.5`: 12 360, cộng hai lượt 600 giây,
    một cho mỗi ngôn ngữ);
  - `task.SOFT_TIME_LIMIT` từ 12 600 lên 13 800 giây; `TIME_LIMIT` thành 15 300 giây;
  - `celery_app` `visibility_timeout` từ 4 giờ (14 400 giây) lên 5 giờ (18 000 giây), vì
    `TIME_LIMIT` phải nằm dưới nó. Mục 24.10 đã ghi trước rằng nhóm thêm sau CWE-79 sẽ cần đổi thời
    gian này. Hệ quả: một tác vụ của worker chết giữa chừng được giao lại sau 5 giờ thay vì 4.
- Giao diện: lựa chọn "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thử nghiệm: thêm SSRF cho Python
  và JavaScript/TypeScript" và nhãn nhóm "CWE-918 · Server-side request forgery (SSRF)".
- Kiểm thử:
  - `test_ssrf_family.py`, 19 ca: profile thành viên và profile ghép; giới hạn thời gian so với
    `visibility_timeout`; với từng ngôn ngữ, bốn nhóm cũ giống `v0.5` trên cùng công cụ giả lập, mọi
    cảnh báo SSRF ở nhóm riêng và không bị gạn, cảnh báo SSRF trùng vị trí cảnh báo CWE-78 hay CWE-22
    vẫn là đơn vị riêng, ba kiểu lỗi của lượt SSRF; rule không ghim; qua worker, API, báo cáo và
    SARIF cho một lượt quét có cả Python và JavaScript; lượt SSRF Python thất bại trong khi lượt
    JavaScript hoàn tất;
  - hai ca giao diện;
  - `multi-cwe-v06-full-stack.spec.ts`: từ chọn profile tới tải SARIF, trên stack thật.

### 26.3 Mốc `v0.5` trước khi sửa

Chạy `multi-cwe-v0.5` trên tám nguồn phát triển không nhãn, bằng image của `5a47d4e`, trước khi sửa
mã. Kết quả lưu ở `artifacts/cwe918-eval/baseline-v05/`: lượt quét, mọi đơn vị kèm cảnh báo, quyết
định gạn và trạng thái bằng chứng, báo cáo trước–sau, SARIF; `MANIFEST.txt` ghi image, mã ứng dụng
và băm snapshot.

- **Bảy nguồn của mục 24**, cùng snapshot: đầu vào bốn nhóm, nguồn tổng hợp ba nhóm, pygoat, vulpy,
  DSVPWA, dvpwa, NodeGoat.
- **Đầu vào phát triển năm nhóm, mới** (`artifacts/cwe918-eval/dev-input/five-families/`, snapshot
  `60b11e05…`): sáu tệp của đầu vào bốn nhóm, thêm bốn tệp:
  - `fetch_app.py` (Flask): URL toàn phần từ tham số với `requests` và `urllib`; chỉ đường dẫn bị điều
    khiển; URL hằng; URL kiểm theo danh sách cho phép; một yêu cầu và một lệnh `os.system` (CWE-78)
    trên cùng dòng;
  - `fetcher.js` (Express): URL toàn phần với `axios` và `http.get`; máy chủ bị điều khiển; chỉ đường
    dẫn bị điều khiển; URL hằng; một yêu cầu và một truy vấn SQL (CWE-89) trên cùng dòng;
  - `proxy.ts`: SSRF trong TypeScript và một URL hằng;
  - `public/loader.js`: mã trình duyệt gửi yêu cầu theo URL của trang (client-side request forgery):
    nhóm CWE-918 không được báo ở đây.
- **Mốc tái lập được:** trên bảy nguồn chung, bốn nhóm của mốc mới giống hệt các lượt `v0.5` đã ghi ở
  mục 24 (`reproduce_checks.py`).

### 26.4 Đối chứng 1: bốn nhóm cũ so với `v0.5`

So theo nội dung như mục 24.4 (`compare_v06.py`, đầu ra `compare-v06.txt`): mọi đơn vị với quyết định,
lý do, trạng thái bằng chứng và cảnh báo (lượt, rule, tệp, vùng, nhãn CWE); báo cáo của nhóm; các kết
quả SARIF của nhóm; bản ghi nhóm của lượt quét. Lượt `v0.6` chạy trên image cuối
(`security-triage-worker:v06-measure`, `sha256:272b8a94…`, mã ứng dụng `44c40c82092811be`).

| Nguồn | Trạng thái `v0.5` → `v0.6` | Đơn vị CWE-78 / 22 / 89 / 79 | Bốn nhóm giống `v0.5` | `v0.5` dựng lại giống mốc | Cảnh báo / đơn vị CWE-918 |
|---|---|---|---|---|---|
| năm nhóm (tổng hợp) | completed → completed | 9 / 3 / 16 / 7 | có | có | 11 / 11 |
| bốn nhóm (tổng hợp) | completed → completed | 8 / 3 / 14 / 7 | có | có | 0 / 0 |
| ba nhóm (tổng hợp) | completed → completed | 7 / 3 / 12 / 0 | có | có | 0 / 0 |
| pygoat | completed → completed | 4 / 3 / 5 / 3 | có | có | 1 / 1 |
| vulpy | completed → completed | 1 / 1 / 6 / 0 | có | có | 0 / 0 |
| DSVPWA | completed → completed | 3 / 2 / 2 / 1 | có | có | 0 / 0 |
| dvpwa | completed → completed | 0 / 0 / 1 / 11 | có | có | 0 / 0 |
| NodeGoat | partial → partial (Semgrep, như `v0.3`) | 1 / — / 2 / 0 | có | có | 1 / 1 |

- **Đối chứng của phép đối chứng:** `v0.5` cũng được quét lại trên image mới (`dev-v05-new-image/`).
  Nó giống mốc, nên mã mới, kể cả giới hạn thời gian và thời gian hiển thị lại mới, không đổi gì ở
  `v0.5`.
- **Không cần nới phép so:** lần này CodeQL ghi `codeFlows` theo cùng thứ tự ở mọi nguồn; phép so
  theo thứ tự ghi của P2b cũng cho "giống".
- **Lô trên image đầu (spec1):** cùng tám nguồn, cùng phép so, cũng đạt cả tám (`compare-v06-spec1.txt`).
  Lô cuối giống lô đầu trên cả năm nhóm; khác duy nhất là hai băm của đặc tả `ssrf-v0.1`
  (`policy_sha256` của mỗi đơn vị CWE-918 và `profile_sha256` của nhóm). Đối chứng `v0.5` của hai image
  giống nhau (`reproduce_checks.py`, `reproduce-checks.json`).
- **Một database cho mỗi ngôn ngữ, dùng chung:** trong cả tám lượt và lượt qua giao diện (26.10), mỗi
  ngôn ngữ có đúng một bước `codeql-create`, và bước đó ghi phục vụ cả nhóm `ssrf` bên cạnh các nhóm
  khác; lượt `codeql-ssrf` chỉ chạy truy vấn trên database đó (`db_reuse.py`, `db-reuse.txt`).
- **Mọi cảnh báo CWE-918:**
  - thuộc một trong ba rule, đến từ lượt `codeql-ssrf` của đúng ngôn ngữ;
  - nằm trong đúng một đơn vị của nhóm mình, mức U, `K10_DETECTED_KEPT`, danh sách rà chính, trạng
    thái bằng chứng "chưa đủ"; CWE ánh xạ `CWE-918`, nhãn gốc `cwe-918`;
  - không bị gạn, không có `suppressions`.
- **Trên đầu vào năm nhóm:**
  - Python 5 cảnh báo: `py/full-ssrf` ở URL toàn phần với `requests` (dòng 17) và `urllib` (22), ở
    dòng có cả lệnh `os.system` (49), và **ở ca danh sách cho phép** (43); `py/partial-ssrf` ở ca chỉ
    đường dẫn bị điều khiển (28). Không báo URL hằng.
  - JavaScript/TypeScript 6 cảnh báo `js/request-forgery`: `axios` (14), `http.get` (19), máy chủ bị
    điều khiển (23), chỉ đường dẫn bị điều khiển (29), dòng có cả truy vấn SQL (41), `proxy.ts:10`.
    Không báo URL hằng ở cả hai tệp.
  - Không cảnh báo nào ở `public/loader.js` (yêu cầu do trình duyệt gửi).
  - Cảnh báo SSRF ở dòng 49 của `fetch_app.py` là đơn vị riêng, cạnh đơn vị CWE-78 (P1) cùng dòng; ở
    dòng 41 của `fetcher.js` là đơn vị riêng, cạnh hai đơn vị CWE-89 cùng dòng.
  - **Một cảnh báo sai trên dữ liệu phát triển:** ca `if url not in ALLOWED: abort(400)` vẫn bị báo;
    CodeQL không coi phép kiểm danh sách đó là chặn luồng.
- **Trên mã thật:** 2 cảnh báo. PyGoat: `py/full-ssrf` ở `dockerized_labs/ssrf_lab/app.py:37` (bài thực
  hành SSRF của dự án). NodeGoat: `js/request-forgery` ở `app/routes/research.js:16` (lỗ hổng SSRF có
  chủ đích của NodeGoat). vulpy, DSVPWA, dvpwa: 0.

### 26.5 Đối chứng 2: CWE-918 so với CodeQL chạy riêng

`standalone_codeql_ssrf.sh` chạy riêng CodeQL bên ngoài ứng dụng, cho từng ngôn ngữ có lượt
`codeql-ssrf`:

- trong một container dùng một lần của image worker (cùng bundle CodeQL, cùng gói truy vấn);
- trên đúng tệp nén snapshot mà ứng dụng đã quét, giải nén như worker;
- tạo database mới của ngôn ngữ đó với tham số của `run_codeql` (một luồng, 2048 MB), rồi chạy đúng
  các truy vấn của `ssrf-v0.1` cho ngôn ngữ đó với tham số của `run_codeql_evidence`.

Không dùng chung database, không có lượt nào khác. So theo tập bội (rule, tệp, dòng/cột đầu, dòng/cột
cuối) giữa SARIF của lượt `codeql-ssrf` cùng ngôn ngữ trong SARIF hợp nhất của ứng dụng và SARIF của
CodeQL chạy riêng; thêm: các đơn vị đã lưu bằng đúng tập đó, thông điệp từng kết quả bằng nhau, nhãn
CWE của từng kết quả bằng tag `external/cwe/*` của rule, băm truy vấn bằng băm đã ghim
(`compare_standalone.py`, đầu ra `compare-standalone.json`).

| Nguồn | Python: ứng dụng / chạy riêng | JavaScript: ứng dụng / chạy riêng | Giống nhau | Thông điệp, nhãn CWE, băm truy vấn |
|---|---|---|---|---|
| năm nhóm | 5 / 5 (`py/full-ssrf` 4, `py/partial-ssrf` 1) | 6 / 6 | có | giống |
| bốn nhóm | 0 / 0 | 0 / 0 | có | giống |
| ba nhóm | 0 / 0 | 0 / 0 | có | giống |
| pygoat | 1 / 1 | 0 / 0 | có | giống |
| vulpy | 0 / 0 | 0 / 0 | có | giống |
| DSVPWA | 0 / 0 | 0 / 0 | có | giống |
| dvpwa | 0 / 0 | 0 / 0 | có | giống |
| NodeGoat | — (không có tệp Python) | 1 / 1 | có | giống |

- 15 lượt chạy riêng theo ngôn ngữ, 13/13 cảnh báo, cùng rule, vị trí và thông điệp. Mọi kết quả SARIF
  của lượt `codeql-ssrf` trong SARIF hợp nhất giữ nhãn gốc `cwe-918`, đúng tag của rule trong SARIF của
  CodeQL; đơn vị đã lưu chứa đúng tập cảnh báo đó.
- Năm lượt chạy riêng đầu (năm nhóm, bốn nhóm, Python của ba nhóm) chạy bằng image đầu (`v06-spec1`),
  mười lượt còn lại bằng image cuối; hai image có cùng bundle CodeQL, và băm truy vấn của cả 15 lượt
  bằng băm đã ghim. Một lượt bị dừng giữa chừng (JavaScript của ba nhóm) được xóa hết tệp và chạy lại.
- **Chi phí:** CodeQL chạy riêng, không có bộ nhớ đệm biên dịch, mất 43–55 giây cho bước phân tích
  Python và 70–81 giây cho JavaScript.

- SARIF giữ đủ cảnh báo gốc, theo từng kết quả, trên mọi nhóm của tám lượt `v0.6`
  (`sarif_preserved_v06.py`, đầu ra `sarif-preserved-v06.json`): **288 kết quả SARIF, bằng đúng 288
  cảnh báo đã lưu**; mỗi kết quả giữ vùng, thông điệp và nhãn CWE của kết quả gốc; 79 rule Semgrep
  CWE-89 truy được về tệp luật đã ghim; không kết quả nào của ba nhóm chỉ phát hiện bị ẩn. Đạt cả tám.

### 26.6 Lượt CWE-918 lỗi hoặc chạy dở

**Lỗi có kiểm soát** (`ssrf_faults.py`, đầu ra `ssrf-faults.txt|json`):

- Một worker thứ hai nghe hàng đợi `faults`, có tệp bọc `codeql` đứng đầu `PATH`
  (`artifacts/cwe918-eval/fault/`), cùng image cuối.
- Tệp bọc gọi CodeQL thật, trừ đúng lỗi ghi trong `fault/mode`, và chỉ cho lệnh phân tích có truy vấn
  `CWE-918` của ngôn ngữ đã chọn: chỉ Python, chỉ JavaScript, hay cả hai. Lỗi một ngôn ngữ trong khi
  ngôn ngữ kia hoàn tất là trường hợp mới của nhóm này: nhóm CWE-79 chỉ có một ngôn ngữ.
- Nguồn: đầu vào năm nhóm. Mỗi lượt lỗi được so theo nội dung với một lượt sạch chạy cùng cách: bốn
  nhóm kia (đơn vị, báo cáo, SARIF, bản ghi nhóm), và cảnh báo CWE-918 của từng ngôn ngữ.

| Lỗi tiêm vào | Ngôn ngữ bị lỗi | Lượt quét | Lượt `codeql-ssrf` Python / JS | Nhóm CWE-918 | Bốn nhóm kia |
|---|---|---|---|---|---|
| không lỗi | — | `completed` | completed / completed | 11 cảnh báo (5 + 6), 11 đơn vị `K10_DETECTED_KEPT`, "chưa đủ" | 9, 3, 16, 7 đơn vị |
| thoát lỗi, chưa ghi SARIF | Python | `partial` | failed / completed | 6 cảnh báo JS giống lượt sạch; 0 của Python | giống lượt sạch |
| | JavaScript | `partial` | completed / failed | 5 cảnh báo Python giống lượt sạch; 0 của JS | giống lượt sạch |
| | cả hai | `partial` | failed / failed | 0 cảnh báo | giống lượt sạch |
| ghi SARIF rồi thoát lỗi | Python | `partial` | failed / completed | 11 cảnh báo giống lượt sạch: 5 của Python giữ thành `F10_FAMILY_NOT_RANKED` mức U, "không lấy được"; 6 của JS vẫn K10 | giống lượt sạch |
| | JavaScript | `partial` | completed / failed | 11 giống lượt sạch: 6 của JS thành F10, 5 của Python vẫn K10 | giống lượt sạch |
| | cả hai | `partial` | failed / failed | 11 giống lượt sạch, cả 11 thành F10 | giống lượt sạch |
| SARIF ghi lượt chạy chưa xong | Python | `partial` | partial / completed | 11 giống lượt sạch; 5 của Python là K10 với `run_incomplete`, "không lấy được" | giống lượt sạch |
| | JavaScript | `partial` | completed / partial | 11 giống lượt sạch; 6 của JS là K10 với `run_incomplete` | giống lượt sạch |
| | cả hai | `partial` | partial / partial | 11 giống lượt sạch, cả 11 K10 với `run_incomplete` | giống lượt sạch |

- **Đạt cả mười lượt.** Trong mọi lượt: mọi cảnh báo đã lưu nằm trong đúng một đơn vị và có trong
  SARIF (83, 78, 77 hay 72 kết quả), không đơn vị nào trộn hai nhóm, mọi đơn vị CWE-918 ở danh sách rà
  chính, không kết quả CWE-918 nào bị ẩn.
- Lượt quét lỗi ghi lý do theo ngôn ngữ (ví dụ `python/codeql-ssrf: failed`) và ngôn ngữ không bị lỗi
  giữ nguyên trạng thái `completed` với đúng cảnh báo của lượt sạch.
- **SARIF giữ đủ cảnh báo đã thu được:** khi lượt CWE-918 đã ghi SARIF (thoát lỗi sau khi ghi, hay
  ghi lượt chạy chưa xong), cả 11 cảnh báo vẫn có trong SARIF hợp nhất; khi lượt lỗi trước khi ghi,
  không có cảnh báo nào để giữ, và ngôn ngữ kia vẫn xuất đủ cảnh báo của nó.
- **Lượt CWE-918 treo quá giới hạn:** một lượt riêng, ở 26.7. Ứng dụng dừng lượt Python ở 600 giây
  và ghi nó là thất bại, như dòng "thoát lỗi, chưa ghi SARIF"; các nhóm khác và lượt JavaScript
  không đổi.

### 26.7 Thời gian tăng thêm và giới hạn chạy

**Lượt `codeql-ssrf`** (`report.steps`, `timing.py`, đầu ra `timing.json`):

- khi bộ nhớ đệm biên dịch của worker đã có: Python 4,5–6,3 giây, JavaScript 4,8–5,9 giây mỗi lượt,
  trên năm nguồn GitHub và nguồn tổng hợp ba nhóm;
- ở hai lượt quét đầu sau khi dựng lại worker: Python 35–38 giây, JavaScript 33–34 giây, chủ yếu là
  biên dịch truy vấn. Cùng lúc đó lượt CWE-79 mất 160–165 giây và cả lượt quét khoảng 520–540 giây,
  vì mọi truy vấn của mọi nhóm đều phải biên dịch lại.

**Cả lượt quét,** `v0.6` so với `v0.5` trên cùng image cuối, bộ nhớ đệm đã có, hai lượt quét chạy
cùng lúc trên worker:

| Nguồn | `v0.5` (giây) | `v0.6` (giây) | Tăng thêm |
|---|---|---|---|
| ba nhóm (tổng hợp) | 62,0 | 70,3 | +8,3 |
| pygoat | 68,6 | 80,3 | +11,7 |
| vulpy | 60,9 | 73,2 | +12,3 |
| DSVPWA | 64,4 | 76,5 | +12,1 |
| dvpwa | 69,5 | 79,4 | +9,9 |
| NodeGoat (chỉ JavaScript) | 40,7 | 46,2 | +5,5 |

Tức khoảng 13–20% thời gian của một lượt quét `v0.5` trên các nguồn này. Hai nguồn tổng hợp năm và
bốn nhóm của lô `v0.6` là hai lượt quét đầu sau khi dựng lại image, nên không so được ở đây.

**Giới hạn chạy:**

- `worst_case_seconds(multi-cwe-v0.6)` = 13 560 giây = `v0.5` (12 360) + 2 × 600; kiểm thử
  `test_the_time_limits_cover_the_five_family_profile_within_the_broker_timeout` giữ đẳng thức này.
- `SOFT_TIME_LIMIT` 13 800 > 13 560; `TIME_LIMIT` = 13 800 + 1 200 + 300 = 15 300; `visibility_timeout`
  18 000 > 15 300. `test_task.py` vẫn kiểm `TIME_LIMIT < visibility_timeout` và bước dài nhất ≤
  `LONGEST_SCANNER_STEP`.
- Worker khởi động lại với cấu hình mới và nhận cả mười profile (`scripts.check_worker`, 26.10).
- **Trên worker đang chạy** (image `v06-measure`; `limits_check.py` chạy trong container worker, đọc
  mã và profile đã ghim trong image; đầu ra `limits-check.json`): tác vụ `scans.run_scan` đăng ký
  giới hạn mềm 13 800 giây và giới hạn cứng 15 300 giây; `celery inspect conf` của worker cho
  `visibility_timeout` 18 000 giây; `worst_case_seconds` của cả mười profile, lớn nhất
  `multi-cwe-v0.6` 13 560 giây, đều dưới giới hạn mềm; giới hạn cứng chừa đủ bước dài nhất (1 200
  giây) và nằm dưới `visibility_timeout`. Đạt cả năm phép kiểm.
- **Thời gian thật so với giới hạn:** lượt quét `v0.6` dài nhất đã quan sát là 539 giây (lượt đầu sau
  khi dựng lại image), khoảng 4% giới hạn mềm; lượt `codeql-ssrf` dài nhất 38 giây so với giới hạn
  600 giây của nó.
- **Giới hạn của chính lượt CWE-918, trên stack thật** (`ssrf_timeout.py`, đầu ra
  `ssrf-timeout.txt|json`): tệp bọc làm lượt phân tích CWE-918 Python treo 1 200 giây, quá giới hạn
  600 giây của lượt. Ứng dụng dừng nó ở giới hạn: lượt quét `c8b2fbbd…` dài 660,3 giây, hơn lượt tham
  chiếu sạch ngay trước trên cùng worker (65,8 giây) **594,5 giây**; trạng thái `partial`, lý do
  `python/codeql-ssrf: Evidence queries produced no SARIF output`; lượt CWE-918 JavaScript `completed`
  với đúng 6 cảnh báo của lượt sạch, có trong SARIF và không bị ẩn; bốn nhóm kia giống lượt sạch theo
  nội dung; mọi cảnh báo nằm trong đúng một đơn vị. Đạt.
- Chưa kiểm chứng: một lượt quét thật chạy tới gần giới hạn mềm của cả tác vụ (13 800 giây).

### 26.8 Hiệu quả phát hiện trên tập có nhãn: chưa đủ căn cứ

Kết quả này tách khỏi nghiệm thu kỹ thuật (26.12).

**Tập có nhãn sẵn có trong dự án:**

| Nguồn | CWE-918 | Dùng |
|---|---|---|
| OSSF CVE Benchmark @`91c59fd5` (tệp nén của mục 24.7, MIT) | 3 ca, cả 3 JavaScript | có |
| OWASP BenchmarkPython (`expectedresults-0.1.csv`) | 14 hạng mục, không có SSRF | không |
| Tập GHSA của mục 25 | chỉ CWE-79 | không |
| Dữ liệu nghiên cứu đóng băng (`experiments/`) | không được quét | không |

Không có tập SSRF nào cho Python. Đợt này không dựng tập mới.

**Giao thức:** `artifacts/cwe918-eval/labeled/PROTOCOL-SSRF.md`.

- sha256 `9f1d00fa81726fc30b8cf6550a341f51c217a261976122b560736df666993ebd`, chốt
  2026-11-17T07:50:02Z, trước lượt chạy công cụ đầu tiên trên tập này.
- `PROTOCOL-SSRF.sha256` băm cùng lúc: các script chọn ca, lấy mã, chạy, chấm; danh sách ca và việc;
  bốn tệp nén; ID image worker; manifest và cấu hình `ssrf-v0.1`, manifest `multi-cwe-v0.6`; tệp nén
  của bộ dữ liệu. `run_measure.sh` kiểm các băm đó, ID image và bản sao cấu hình trong image trước khi
  chạy; sau lượt chạy, `sha256sum -c` vẫn khớp.
- **Chốt trước:** phiên bản dữ liệu (OSSF `91c59fd5`, tệp nén sha256 `df695d19…`); phạm vi (mọi ca có
  CWE-918: 3 ca, 6 commit); cách ghép (quy tắc của mục 24.7: cảnh báo `js/request-forgery` cùng tệp,
  bắt đầu đúng dòng điểm yếu; ca âm theo phép so dòng sang commit bản vá); trạng thái mong đợi: tập này
  không đủ căn cứ để kết luận, chỉ báo như mô tả.
- **Cách chạy:** không lượt quét nào của ứng dụng. Trong container của image `v06-measure`,
  `ssrf_runner.py` giải nén bằng `unpack` của ứng dụng và gọi `run_codeql` với đúng cấu hình
  JavaScript của `ssrf-v0.1`; chỉ truy vấn CWE-918 chạy. Phép chạy này tương đương lượt `codeql-ssrf`
  của ứng dụng (26.5). Mỗi commit chạy một lần (2026-11-17T08:07:37Z–08:09:37Z).
- **Hai điểm đã biết trước khi chạy:**
  - uppy: tệp nén của cả hai commit khoảng 229 MB, vượt giới hạn 50 MB của ứng dụng: không đo được;
  - rendertron: hai commit này đã được quét một lần bằng `multi-cwe-v0.5` ở mục 24.7 (ca XSS
    CVE-2017-18352/18353 cùng commit). Phép đo dùng lại byte snapshot đã lưu và không chạy lại lượt
    quét nào của ứng dụng, nên không có lượt CWE-79 mới nào trên các commit đó.
- Không sai lệch về cách chạy hay chấm (`PROTOCOL-SSRF-DEVIATIONS.md`).

**Kết quả** (`labeled/score.txt`, `score.json`):

| CVE | Kho | Trạng thái | Ca dương (dòng điểm yếu) | Ca âm (vị trí sau bản vá) | Mục rà trước / sau bản vá |
|---|---|---|---|---|---|
| CVE-2017-18354 | rendertron | đo được | **phát hiện** (`src/renderer.js:75`, `js/request-forgery`; vùng cũng chứa dòng) | **bị báo** (dòng không đổi qua bản vá) | 1 / 1 |
| CVE-2020-15152 | ftp-srv | đo được | **bỏ sót** (không cảnh báo CWE-918 nào trong commit) | không bị báo | 0 / 0 |
| CVE-2020-8205 | uppy | không đo được (vượt 50 MB) | — | — | — |

- **Ca dương:** tìm được 1, bỏ sót 1, trên 2 ca đo được; 1 ca không đo được.
- **Ca âm:** bị báo 1 trên 2 ca âm đo được.
- **Mục cần rà:** 2 đơn vị trên 4 commit (1 trước bản vá, 1 sau bản vá), cả 2 ở vị trí có nhãn; 0 cảnh
  báo ngoài vị trí có nhãn.

**Mô tả sau đo**, viết sau khi xem kết quả, không đổi số nào:

- rendertron: bản vá chỉ thêm kiểm giao thức `^https?` trong `isRestricted` (`src/main.js`); dòng 75
  của `src/renderer.js` (`Page.navigate({url: url})`) không đổi. CodeQL không coi phép kiểm đó là chặn
  luồng, và sau bản vá ứng dụng vẫn render mọi URL http(s) khi không cấu hình `renderOnly`. Ca âm bị
  báo vì vậy không hẳn là cảnh báo sai.
- ftp-srv: điểm yếu là `net.Socket.connect({host, port, family})` với host và port lấy từ lệnh `PORT`
  của kết nối điều khiển FTP. Đích không phải yêu cầu HTTP, nguồn không phải dữ liệu yêu cầu HTTP: nằm
  ngoài mô hình nguồn và đích của `js/request-forgery`.

**Vì sao chưa đủ căn cứ:**

- 2 ca đo được, 2 kho, chỉ JavaScript; Python không có ca nào.
- Nhãn không độc lập với CodeQL: cả ba lời giải thích là nguyên văn `@name` của truy vấn thử nghiệm
  `javascript/ssrf`, truy vấn không thuộc `ssrf-v0.1`.
- Ca âm là vị trí đã vá, không phải mã an toàn bất kỳ; ở rendertron bản vá không loại hẳn SSRF.

**Phần đánh giá hiệu quả còn thiếu cho CWE-918:** một tập có nhãn độc lập với CodeQL, có cả Python và
JavaScript/TypeScript, đủ lớn để báo số ca dương tìm được và bỏ sót, số ca âm bị báo và số mục rà với ý
nghĩa thống kê. Cách dựng khả thi theo mục 25: advisory CWE-918 của GitHub Advisory Database (pip và
npm), mỗi advisory một commit sửa, nhãn từ bản vá, giao thức băm trước khi chạy. Việc này cần chủ đề án
quyết định.

Đã thực hiện ở mục 27 (64 advisory GHSA, 24 Python và 40 JS/TS).

### 26.9 Phiên bản, lệnh, đầu ra

**Trạng thái mã:**

- Commit `5a47d4e` cộng thay đổi chưa commit. Cây `backend/`, `frontend/`, `profiles/`, `rules/` đã
  kiểm thử: `7b2a5273e0f16556cfbd1efcc9829788f1e75598`.
- Mã ứng dụng trong image worker: `44c40c82092811be`, giống cây làm việc.
- Image:
  - mốc: `security-triage-worker:v05-measure` (`sha256:57bc147c…`), `security-triage-api:v05-measure`;
  - cuối: `security-triage-worker:v06-measure` (`sha256:272b8a94b39275dff0ce2cb0725a02382ef6d5ecdb74675352704fd6e9f65ae1`),
    dùng cho lô cuối, CodeQL chạy riêng, lỗi tiêm, luồng giao diện và tập có nhãn;
  - đầu (đặc tả trước khi sửa chữ): `security-triage-worker:v06-spec1` (`sha256:397ececa…`).
- Hash profile:
  - `ssrf-v0.1`: `08c5eff0319a4d0c2a7bf5be50d089eeab7a488ff12afe1d52414b1275786ae3`;
  - `multi-cwe-v0.6`: `a51674f34d42b387d069133816d316c7739969543a29cd915c55e4cc6152c120`;
  - bốn thành viên còn lại và `multi-cwe-v0.5` (`11dfc981…`) không đổi.

**Công cụ:** CodeQL 2.27.1, `codeql/python-queries` 1.8.11, `codeql/javascript-queries` 2.4.6, Semgrep
CE 1.178.0, Bandit 1.9.4, ESLint 10.15.0, như `tools/pins.env`.

**Lệnh, chạy từ gốc repo** (thư mục `artifacts/cwe918-eval/`):

1. Đầu vào năm nhóm: `docker compose cp artifacts/cwe918-eval/dev-input/five-families api:/tmp/seed918/five-families`,
   `docker compose cp artifacts/cwe89-eval/seed_dir.py api:/tmp/seed918/seed_dir.py`, rồi
   `docker compose exec -T -e PYTHONPATH=/app api python /tmp/seed918/seed_dir.py cwe918-dev-five-families /tmp/seed918/five-families -- multi-cwe-v0.5`
   (kết quả `dev-input/five-families-seed.json`).
2. Mốc, trên image `v05-measure`: `python artifacts/cwe918-eval/scan_dev.py multi-cwe-v0.5 artifacts/cwe918-eval/baseline-v05 five-families=<scan> four-families three-families pygoat vulpy dsvpwa dvpwa nodegoat`.
3. Sau khi dựng lại image (`docker compose up -d --build`): cùng lệnh với
   `multi-cwe-v0.6 artifacts/cwe918-eval/dev-v06` và `multi-cwe-v0.5 artifacts/cwe918-eval/dev-v05-new-image`
   (lô đầu đã được lưu thành `dev-v06-spec1/`, `dev-v05-new-image-spec1/`).
4. Đối chứng 1: `python artifacts/cwe918-eval/compare_v06.py five-families four-families three-families pygoat vulpy dsvpwa dvpwa nodegoat`;
   lô đầu: thêm `--new=dev-v06-spec1 --control=dev-v05-new-image-spec1 --out=compare-v06-spec1`;
   tái lập: `cd artifacts/cwe918-eval && python reproduce_checks.py`.
5. Đối chứng 2: `python artifacts/cwe918-eval/compare_standalone.py five-families four-families three-families pygoat vulpy dsvpwa dvpwa nodegoat`;
   `python artifacts/cwe918-eval/sarif_preserved_v06.py`.
6. Thời gian: `python artifacts/cwe918-eval/timing.py`.
7. Lỗi tiêm: `bash artifacts/cwe918-eval/fault/start_fault_worker.sh`, rồi
   `python artifacts/cwe918-eval/ssrf_faults.py`; dừng worker: `docker rm -f fault-worker-ssrf`.
8. Tập có nhãn: `python -I artifacts/cwe918-eval/labeled/ossf_ssrf_cases.py`,
   `python -I artifacts/cwe918-eval/labeled/fetch_archives.py`; chạy thử trên dữ liệu phát triển
   (`labeled/rehearsal/`); chốt giao thức; `bash artifacts/cwe918-eval/labeled/run_measure.sh`.
9. Hồi quy: `bash artifacts/cwe918-eval/final/run_local.sh`, `bash artifacts/cwe918-eval/final/run_stack.sh`.
10. Lượt qua giao diện: `python artifacts/cwe918-eval/scan_dev.py multi-cwe-v0.6 artifacts/cwe918-eval/ui-v06 pygoat=<scan>`,
    rồi `compare_v06.py --new=ui-v06 --out=compare-v06-ui pygoat`,
    `compare_standalone.py --dev=ui-v06 --out=compare-standalone-ui pygoat`,
    `python artifacts/cwe918-eval/db_reuse.py`.
11. Giới hạn chạy: `docker compose exec -T -e PYTHONPATH=/app worker python - < artifacts/cwe918-eval/limits_check.py`,
    `docker compose exec -T worker celery -A app.workers.celery_app:celery_app inspect conf`; lượt treo:
    `bash artifacts/cwe918-eval/fault/start_fault_worker.sh`, rồi `python artifacts/cwe918-eval/ssrf_timeout.py`.

**Đầu ra** (`artifacts/cwe918-eval/`, không vào git): `dev-input/`, `baseline-v05/` (kèm
`MANIFEST.txt`), `dev-v06/`, `dev-v05-new-image/`, `dev-v06-spec1/`, `dev-v05-new-image-spec1/`,
`compare-v06*.txt|json`, `reproduce-checks.json`, `standalone/`, `compare-standalone.json`,
`sarif-preserved-v06.json`, `timing.json`, `ssrf-faults.txt|json`, `fault/`, `ui-v06/`,
`compare-v06-ui.*`, `compare-standalone-ui.json`, `db-reuse.txt`, `limits-check.json`,
`ssrf-timeout.txt|json`, `ssrf-timeout-scan.json`, `labeled/`
(`PROTOCOL-SSRF.*`, `cases.json`, `jobs.json`, `archives/`, `runs/`, `score.txt|json`, `rehearsal/`),
`final/`.

### 26.10 Hồi quy

`bash artifacts/cwe918-eval/final/run_local.sh` (đầu ra `final/run-local.txt`) và
`bash artifacts/cwe918-eval/final/run_stack.sh` (đầu ra `final/run-stack.txt`), sau lô cuối, trên cây
`7b2a5273…` và image cuối.

| # | Lệnh | Kết quả |
|---|---|---|
| 1 | `uv run pytest -q -rs --cov` (SQLite) | 756 đạt, 2 bỏ qua (nhóm tiến trình POSIX trên Windows) |
| 2 | `docker compose --profile test run --build --rm test` (PostgreSQL) | 758 đạt, độ phủ 95,67% |
| 3 | `ruff check`, `ruff format --check`, `mypy`, `pip-audit` | sạch; không lỗ hổng đã biết |
| 4 | `python -m unittest discover -s experiments/tests` | 153 đạt |
| 5 | `npm run check`, `npm run build`, `npm run test:e2e` (API giả lập) | Vitest 86; build; Playwright 2 đạt, 5 bỏ qua (kiểm thử stack thật, dòng 7 và 9) |
| 6 | `scripts.export_openapi` so với `frontend/openapi.json`; `scripts.check_worker` | giống hệt; worker nhận cả mười profile |
| 7 | `multi-cwe-full-stack.spec` (`multi-cwe-v0.1`, công cụ thật) | đạt |
| 8 | `legacy_regression.py` (bốn profile cũ, công cụ thật) | 4/5 giống hệt; ca `command-injection-v0.1` khác đúng như mục 18.3: bản lưu ngày 14/11 không có `candidate`, `adjudication`, `kept_because`, nên `evidence_state` là `not_assessed`; khóa đơn vị, mức, quyết định giống |
| 9 | `multi-cwe-v02-full-stack`, `multi-cwe-v03-full-stack`, `multi-cwe-v05-full-stack`, `multi-cwe-v06-full-stack` (PyGoat) | 4 đạt |
| 10 | Golden, thực nghiệm, công cụ, luật, profile cũ (gồm `cross-site-scripting-v0.1`, `multi-cwe-v0.5`) | 0 tệp đổi; hash của `sql-injection-v0.3`, `multi-cwe-v0.4`, `cross-site-scripting-v0.1`, `multi-cwe-v0.5` bằng hash đã ghim; mã ứng dụng của worker bằng cây làm việc (`44c40c82092811be`) |

**Luồng giao diện của `v0.6`** (`tests/e2e/multi-cwe-v06-full-stack.spec.ts`, stack thật, PyGoat): chọn
profile năm nhóm trong biểu mẫu, nguồn GitHub, gửi; trang lượt quét hiện năm nhóm, hàng CWE-918 ghi
`ssrf-v0.1`, `python: completed`, `javascript: completed`; lọc theo nhóm CWE-918, mở chi tiết đơn vị;
tải báo cáo JSON và SARIF hợp nhất. Kết quả: **đạt**. Lượt quét `2e740f05…`, `completed`; đơn vị theo
nhóm: CWE-78 4, CWE-22 3, CWE-89 5, CWE-79 3, CWE-918 1, tất cả ở danh sách rà chính; SARIF 26 kết quả,
bằng số cảnh báo đã lưu; 1 kết quả CWE-918 (`py/full-ssrf`, nhãn `cwe-918`, không bị ẩn).

**Đối chiếu chính lượt quét qua giao diện,** không quét lại (thư mục `ui-v06/`):

- snapshot do giao diện tải về có băm `19db7dc2…`, đúng snapshot PyGoat của mốc;
- bốn nhóm cũ giống mốc `v0.5` theo nội dung, cảnh báo CWE-918 qua mọi phép kiểm của 26.4
  (`compare_v06.py --new=ui-v06 --out=compare-v06-ui pygoat`: đạt);
- cảnh báo CWE-918 giống CodeQL chạy riêng trên cùng snapshot, Python 1/1, JavaScript 0/0
  (`compare_standalone.py --dev=ui-v06 --out=compare-standalone-ui pygoat`: đạt);
- tệp SARIF trình duyệt đã tải (`final/e2e-v06/report.sarif`) có đúng 26 kết quả của SARIF xuất qua
  API, cùng lượt, rule, vị trí, thông điệp và nhãn (`db_reuse.py`).

### 26.11 Năm nhóm CWE của `multi-cwe-v0.6`

Bảng dùng lại kết quả đã lưu của các đợt trước; không nhóm nào được đo lại. "Bằng chứng tích hợp" là
bằng chứng kỹ thuật (luồng quét, đối chứng, lỗi tiêm); "bằng chứng trên tập có nhãn" là số đo hiệu
quả phát hiện hay gạn, ghi kèm giới hạn của tập.

Bảng cập nhật với kết quả CWE-918 trên tập GHSA ở 27.8.

| Nhóm (thành viên) | Ngôn ngữ hỗ trợ | Công cụ đang dùng | Bằng chứng tích hợp | Bằng chứng trên tập có nhãn | Giới hạn |
|---|---|---|---|---|---|
| CWE-78 `command-injection` (`command-injection-v0.3`) | Python, JavaScript/TypeScript | Semgrep, Bandit (Python), ESLint + eslint-plugin-security (JS/TS), CodeQL; bằng chứng an toàn Semgrep và CodeQL; bộ định vị lời gọi; chính sách ưu tiên v0.2; gạn G1–G4 | Mỗi nhóm bằng lượt quét riêng profile đó trên BenchmarkPython và golden `multi-cwe-v0.1` (mục 16–18); `v0.2`…`v0.5` không đổi nhóm này (mục 20–24); `v0.6` giống `v0.5` trên 8/8 nguồn, kể cả khi lượt CWE-918 lỗi (26.4, 26.6) | Giai đoạn CWE-78 trước đây, BenchmarkPython 20 site: CodeQL 11 TP/2 FP/2 FN (research.md §3.1); 84 package npm có nhãn: 11/133 ứng viên JS là cảnh báo sai, gạn đúng 1, gạn nhầm 0; held-out `pairs-v1` (16 cặp, mở một lần): báo 9/9 vị trí lỗi đã biết, 0 bị gạn | Held-out chỉ có nhãn dương; hiệu quả gạn trên JS rất thấp; bộ định vị JS v1 chưa phủ mọi dạng bí danh |
| CWE-22 `path-traversal` (`path-traversal-v0.2`) | Python | CodeQL + gói bằng chứng an toàn v0.2 | Như CWE-78 (mục 16–18); `v0.6` giống `v0.5` trên 8/8 nguồn (26.4) | Mã thật, nhãn chủ đề án xác minh: v0.2 loại 4/43 FP (khoảng 9%), giữ 7/7 TP; Đợt B (11 cặp CVE): CodeQL không báo vị trí CVE nào (research.md §3.5, §3.10) | Chỉ Python; chỉ gạn, không tăng phát hiện; nhãn do một người xác minh, không mù |
| CWE-89 `sql-injection` (`sql-injection-v0.3`) | Python, JavaScript/TypeScript | CodeQL, Semgrep (37 file luật thượng nguồn), Bandit B608/B610/B611 (Python); gộp trong một lời gọi SQL Python và nối B608 với lời gọi | Mục 20, 21, 23; `v0.6` giống `v0.5` trên 8/8 nguồn (26.4) | BenchmarkPython 16 ca `sqli`: CodeQL 0, Semgrep 5 đúng/0 sai, Bandit 5 đúng/11 sai; Juice Shop 2 vị trí: CodeQL và Semgrep đều báo 2/2; SVEN 174 cặp: Bandit +45 ca dương/+20 ca âm; gộp `v0.4` 343 → 306 mục (mục 21, 22, 23) | Chỉ phát hiện và giữ; JS/TS chưa gộp giữa công cụ; các tập nhỏ hoặc là tập phát triển |
| CWE-79 `cross-site-scripting` (`cross-site-scripting-v0.1`) | JavaScript/TypeScript | CodeQL, 7 truy vấn `Security/CWE-079/` | Mục 24 (ba nhóm cũ giống `v0.4`, XSS giống CodeQL chạy riêng, lỗi tiêm); `v0.6` giống `v0.5` trên 8/8 nguồn (26.4) | OSSF (49 ca, nhãn không độc lập với CodeQL): 14/41 ca đo được; 60 advisory npm, nhãn độc lập: CodeQL 2/60; Semgrep thêm 9 ca nhưng 573 mục rà mỗi ca thêm, không tích hợp (mục 24.7, 25) | Chỉ JS/TS; CodeQL bỏ sót phần lớn ca có nhãn độc lập; nhiều mục rà ở thư viện đi kèm; chỉ phát hiện và giữ |
| CWE-918 `ssrf` (`ssrf-v0.1`) | Python, JavaScript/TypeScript | CodeQL: `py/full-ssrf`, `py/partial-ssrf`, `js/request-forgery` | `v0.6`: năm nhóm chạy trong một lượt quét thật, kể cả qua giao diện tới SARIF; bốn nhóm cũ giống `v0.5` trên 8/8 nguồn; 13/13 cảnh báo CWE-918 giống CodeQL chạy riêng; SARIF giữ 288/288 kết quả; 9/9 lượt lỗi tiêm theo ngôn ngữ đạt, cùng lượt sạch (26.4–26.7, 26.10) | **Chưa đủ căn cứ:** OSSF, 3 ca JavaScript (nhãn mang tên một truy vấn CodeQL thử nghiệm): 2 đo được, 1 tìm được, 1 bỏ sót, 1/2 ca âm bị báo, 2 mục rà; 1 ca vượt 50 MB; không có ca Python (26.8) | Một công cụ; chỉ yêu cầu HTTP phía máy chủ theo mô hình CodeQL (socket thô, phép kiểm danh sách cho phép hay giao thức không được nhận ra); `py/partial-ssrf` độ chính xác trung bình; JS không tách toàn phần/một phần; chỉ phát hiện và giữ |

### 26.12 Nghiệm thu kỹ thuật, trạng thái đánh giá, giới hạn

**Nghiệm thu kỹ thuật: đạt cả năm điều.**

| Điều kiện | Kết quả | Bằng chứng |
|---|---|---|
| Profile mới chạy được cả năm nhóm trong một lượt quét thật | Đạt. Đầu vào năm nhóm: năm nhóm `completed`, 46 đơn vị (CWE-918: Python 5, JavaScript 6). PyGoat qua giao diện, từ chọn profile tới tải SARIF: năm nhóm `completed`, 16 đơn vị (CWE-918: 1), SARIF 26 kết quả; chính lượt này cùng snapshot với mốc, giống `v0.5` ở bốn nhóm và giống CodeQL chạy riêng ở CWE-918. Mỗi ngôn ngữ một database dùng chung | 26.4, 26.10 |
| Bốn nhóm cũ khớp `v0.5` | Đạt trên 8/8 nguồn, ở cả lô đầu và lô cuối; vẫn khớp lượt sạch khi lượt CWE-918 lỗi hay dở (9/9 lượt lỗi: Python, JavaScript hay cả hai, ba kiểu lỗi) và khi lượt CWE-918 Python treo quá giới hạn 600 giây | 26.4, 26.6, 26.7 |
| Cảnh báo CWE-918 khớp CodeQL chạy riêng | Đạt: 13/13 cảnh báo trên 8/8 nguồn, 15 lượt theo ngôn ngữ; cùng rule, vị trí và thông điệp, cùng băm truy vấn; nhãn CWE gốc giữ nguyên | 26.5 |
| SARIF giữ đủ cảnh báo gốc | Đạt: 288/288 kết quả của 8 lượt; mỗi kết quả giữ lượt (nguồn: `codeql-ssrf` của đúng ngôn ngữ cho CWE-918), rule, vùng, thông điệp và nhãn CWE gốc; không kết quả CWE-918 nào bị ẩn. SARIF trình duyệt tải về bằng SARIF xuất qua API (26/26). Lượt CWE-918 lỗi hay dở: SARIF giữ mọi cảnh báo đã thu được | 26.5, 26.6 |
| Kiểm thử hồi quy đạt | Đạt: SQLite 756 (+2 bỏ qua), PostgreSQL 758, tĩnh sạch, thực nghiệm 153, Vitest 86, năm kiểm thử trình duyệt trên stack thật; bốn profile cũ như các lần trước; 0 tệp khóa hay golden đổi | 26.10 |

Thêm, theo yêu cầu kiểm giới hạn chạy: worker đang chạy áp đúng giới hạn mới (mềm 13 800, cứng 15 300,
`visibility_timeout` 18 000 giây), mọi profile có trường hợp xấu nhất dưới giới hạn mềm, và một lượt
CWE-918 treo bị dừng ở giới hạn 600 giây của nó mà không ảnh hưởng nhóm nào khác (26.7). Thời gian tăng
thêm khi bộ nhớ đệm đã có: 5–12 giây mỗi lượt quét.

**Trạng thái đánh giá hiệu quả phát hiện, theo nhóm** (không phải điều kiện nghiệm thu):

| Nhóm | Trạng thái |
|---|---|
| CWE-78 | Đã đo trên dữ liệu phát triển có nhãn và một tập giữ lại chỉ có nhãn dương (9/9 vị trí lỗi đã biết được báo). Chưa có tập độc lập có cả nhãn âm cho `command-injection-v0.3` |
| CWE-22 | Đã đo hiệu quả gạn trên mã thật (nhãn chủ đề án xác minh: loại 4/43 cảnh báo sai, giữ 7/7 TP). Không đo lại trong đợt này |
| CWE-89 | Đã đo trên tập phát triển có nhãn (BenchmarkPython, Juice Shop) và tập Python độc lập SVEN; các tập nhỏ; JS/TS chưa có tập độc lập |
| CWE-79 | Đã đo trên OSSF (nhãn không độc lập) và trên 60 advisory npm có nhãn độc lập (CodeQL 2/60) |
| CWE-918 | **Chưa đủ căn cứ.** Tập sẵn có duy nhất cho 2 ca đo được (JavaScript): 1 tìm được, 1 bỏ sót, 1 ca âm bị báo, 2 mục rà; Python không có ca nào. Cần một tập độc lập (26.8) |

**Giới hạn:**

- **Một công cụ.** Nhóm CWE-918 chỉ có CodeQL. Semgrep cho SSRF và đối chứng khác chưa được xét.
- **Mô hình của CodeQL:** chỉ yêu cầu HTTP do máy chủ gửi tới URL bị điều khiển; kết nối socket thô
  (như ftp-srv) nằm ngoài. Phép kiểm danh sách cho phép (`if url not in ALLOWED`) và phép kiểm giao thức
  (rendertron) không được coi là chặn luồng.
- **`py/partial-ssrf`** có độ chính xác "trung bình" theo gói; trên dữ liệu đã quét chỉ có một cảnh
  báo của nó (đầu vào tổng hợp).
- **Không phân biệt toàn phần hay một phần ở JavaScript:** một rule cho cả hai.
- **Tải rà:** trên năm nguồn GitHub phát triển chỉ có 2 cảnh báo; chưa có số đo tải rà trên kho lớn.
- **Chi phí:** thêm 5–12 giây mỗi lượt quét khi bộ nhớ đệm biên dịch đã có; trường hợp xấu nhất
  thêm 1 200 giây; thời gian hiển thị lại của broker tăng lên 5 giờ.
- **Thời gian hiển thị lại:** một nhóm thêm nữa với lượt 600 giây mỗi ngôn ngữ vẫn vừa 5 giờ (trường
  hợp xấu nhất 14 760 giây, giới hạn cứng khoảng 16 500 < 18 000), nhưng mọi thay đổi giới hạn vẫn
  phải đổi cùng lúc ba giá trị.

## 27. Đánh giá độc lập CWE-918 trên advisory GHSA (pip và npm), `multi-cwe-v0.6` (2026-11-17)

Mốc kỹ thuật là mục 26. Đợt này trả lời ba câu hỏi, tách riêng Python và JavaScript/TypeScript:

1. trên commit trước bản vá, hệ thống phát hiện được bao nhiêu ca;
2. trên commit bản vá, còn báo ở bao nhiêu vị trí tương ứng;
3. người dùng phải rà bao nhiêu mục.

- **Không đổi:** mã ứng dụng, mọi profile và mọi số đo của mục 20–26.
- **Không quét lại nguồn có nhãn đã đo.** Kho của mọi tập dữ liệu của dự án bị loại khỏi tập này.
- **Đầu ra:** `artifacts/cwe918-eval/ghsa/`, không vào git.

### 27.1 Kiểm kê và chọn ca

**Nguồn.**

- GitHub Advisory Database, `GET /advisories?ecosystem={pip,npm}&cwes=918&type=reviewed`, đủ mọi trang.
- Chốt lúc **2026-11-17T11:25:54Z** (`advisories/`).
- Kết quả: 271 advisory pip và 311 advisory npm, tức 580 advisory khác nhau; 2 advisory có ở cả hai hệ.

**Quy tắc chọn ứng viên** (`inventory.py`, chỉ đọc metadata). Loại advisory khi:

- đã rút;
- có CWE khác thuộc loại có đích riêng (path traversal, chèn mã hay lệnh, XSS, SQL injection, giải
  tuần tự, XXE, tải tệp, chèn khuôn mẫu);
- không có đúng một commit sửa với mã đầy đủ;
- nhắc GitHub Security Lab hay CodeQL;
- CVE hay kho thuộc OSSF CVE Benchmark;
- kho hay gói có trong dữ liệu của dự án.

Một commit sửa được nhiều advisory tham chiếu chỉ được tính một lần.

| | pip | npm |
|---|---|---|
| Advisory | 271 | 311 |
| Đã rút | 10 | 10 |
| CWE khác có đích riêng | 14 | 9 |
| Không có commit đầy đủ / nhiều hơn một commit | 99 / 19 | 114 / 40 |
| Nhắc GitHub Security Lab hay CodeQL | 4 | 0 |
| CVE hay kho thuộc OSSF | 0 | 6 |
| Kho hay gói trong dữ liệu dự án | 73 | 20 |
| **Trùng commit sửa với advisory trước** | 3 | 6 |
| **Ứng viên** | **49 (39 kho)** | **106 (60 kho)** |

Ở pip, 73 advisory bị loại vì trùng dữ liệu dự án. Phần lớn là kho của các đợt nghiên cứu CWE-78 trên
Python (`experiments/wave-c/inventory.json` 38, `wave-b` 9) và kho của mục 25.

**Dựng ca** (`build_cases.py 40`):

- **Thứ tự** cố định theo `sha256("cwe918-ghsa-v1:" + GHSA ID)`; trần 40 ca mỗi ngôn ngữ.
- **Commit:** commit sửa có một cha; bản vá đổi tệp mã của ngôn ngữ đó, tối đa 400 dòng.
- **Phạm vi phân tích: cả kho**, trong giới hạn của ứng dụng (50 MB, 20 000 mục, 200 MB khi giải nén).
- **Mỗi kho một ca cho mỗi ngôn ngữ.** Advisory khác của kho đã có ca không được dùng: pip 8 (vllm 4,
  lemur 3, GeoNode 1), npm 33 (openclaw 19, directus 3, ip-address 2, n8n-mcp 2, …). Vì vậy mỗi ca là một
  kho khác nhau, và nhiều advisory của một kho không bị đếm thành nhiều quan sát.

| | Python | JavaScript/TypeScript |
|---|---|---|
| Ứng viên đã xét (kho) | 48 (38) + 1 có ở cả hai hệ | 105 (59) + 1 có ở cả hai hệ |
| **Giữ** | **24 ca, 24 kho** | **40 ca, 40 kho** |
| Kho đã có ca | 8 | 33 |
| Không có đúng một cha / đổi quá 400 dòng | 5 / 5 | 6 / 5 |
| **Vượt giới hạn của ứng dụng (bị chặn)** | 3 (crewAI, label-studio, pydantic-ai) | 8 advisory, 6 kho (Rocket.Chat, backstage, angular, nocobase, next.js, budibase) |
| Không tải được / không có tệp đủ điều kiện | 1 / 2 | 1 / 1 |
| Không xét vì đã đủ 40 ca | 0 | 11 advisory của 9 kho (5 kho chưa có ca) |

- **Hai lần dựng:** ở lần đầu, 2 ứng viên không tải được vì lỗi của bộ dựng (kho thiếu remote). Dựng lại
  theo cùng quy tắc: dtale được giữ, vrite bị loại vì đổi 10 757 dòng.
- **Kiểm `unpack`:** 128 snapshot qua `unpack` của ứng dụng (`preflight-out/preflight.json`).

### 27.2 Nhãn

Nhãn được gán **trước khi chạy CodeQL** trên tập này, chỉ từ advisory, bản vá và mã của hai commit
(`LABELING.md`, `packets/`).

- **Vị trí:** lời gọi thư viện gửi yêu cầu hay mở kết nối tới đích mà kẻ tấn công điều khiển, cả khoảng
  dòng của biểu thức lời gọi trên commit trước bản vá. Nhãn `Có lỗi`, mức chắc chắn `cao` hay `trung bình`.
- **Nhãn sau bản vá** của cùng vị trí:
  - `An toàn` khi bản vá chặn đích tại lời gọi đó, kể cả khi tắt tính năng theo mặc định;
  - `Chưa xác định` khi chỉ chặn một phần.
- **Cả ca `chưa xác định`** khi commit không khớp advisory, advisory không phải SSRF phía máy chủ, hay
  không đủ căn cứ.
- **Loại điểm yếu:** `request_sink`, `validator` (thư viện kiểm tra, không gửi yêu cầu), `other` (yêu cầu
  gián tiếp: dependency, chương trình ngoài, trình duyệt, SDK). **Chỉ ca `request_sink` có nhãn vào mẫu số
  phát hiện.**
- **Ánh xạ vị trí giữa hai commit:** so dòng hai phiên bản của tệp (`difflib`). Dòng giữ nguyên ánh xạ
  sang dòng mới; dòng bị thay ánh xạ sang các dòng thay nó; dòng bị xóa không ánh xạ.
- **Người gán:**
  - người gán thứ nhất: bốn tác nhân phụ (AI), mỗi tác nhân một lô, cho 63 ca; ca dtale, thêm ở lần dựng
    thứ hai, do trợ lý chính gán;
  - người gán thứ hai: trợ lý chính (AI) gán độc lập một mẫu cố định 12 ca.
- **Đồng thuận trên 12 ca:**
  - nhãn cả ca 12/12;
  - loại điểm yếu 10/12;
  - vị trí 11/14;
  - mức chắc chắn 7/11 vị trí trùng;
  - nhãn sau bản vá 9/11 vị trí trùng.
- **Phân xử** (11 ca, kèm lý do, trước khi khóa): 7 ca của mẫu, cùng hai quy tắc nhất quán áp cho mọi lô.
  Contentful, peertube, hackmd-mcp và happy-dom chuyển sang `other`; plate chuyển nhãn sau bản vá sang
  `An toàn`. Quyết định ghi lúc 12:21:20Z, trước khi khóa lúc 12:21:51Z.

| | Python | JavaScript/TypeScript |
|---|---|---|
| Ca | 24 | 40 |
| **`request_sink` có nhãn (mẫu số chính)** | **20** (32 vị trí; 15 ca có vị trí `cao`) | **23** (72 vị trí, n8n-mcp 44; 14 ca có vị trí `cao`) |
| `other` / `validator` | 1 / 0 | 6 / 6 |
| Cả ca `chưa xác định` | 3 (TaskWeaver, django-select2, nanobot) | 5 (openclaw, specifyjs, sveltejs/kit, lobe-chat, kysely) |

Bốn ca `chưa xác định` có commit không khớp advisory (nanobot, openclaw, lobe-chat, kysely). Ba ca không
phải SSRF dù mang CWE-918 (django-select2, specifyjs, sveltejs/kit).

**Nguồn URL** (sửa đổi 1, gán trước khi đọc kết quả):

- **Người gán:** trợ lý chính và Codex, độc lập; đồng thuận 58/64; 6 ca bất đồng do trợ lý chính phân xử.
- **Phạm vi chính, Python (20 ca):** yêu cầu web 12, nội dung bên ngoài 3, tham số thư viện 2, đầu vào công
  cụ AI 2, tệp cấu hình 1.
- **Phạm vi chính, JS/TS (23 ca):** yêu cầu web 12, tham số thư viện 5, nội dung bên ngoài 4, đầu vào công
  cụ AI 1, socket 1.

### 27.3 Giao thức, detector, cách chạy

**Giao thức** (`PROTOCOL-GHSA-SSRF.md`).

- sha256 `f644076df90d75ba…`, khóa **2026-11-17T12:21:51Z**, trước lượt chạy CodeQL đầu tiên trên tập.
- `PROTOCOL-GHSA-SSRF.sha256` băm 58 tệp:
  - script chọn, dựng, chạy, chấm;
  - trang advisory;
  - danh sách ca và việc;
  - nhãn và quyết định phân xử;
  - snapshot chạy thử;
  - cấu hình `ssrf-v0.1` và `multi-cwe-v0.6`.
- 128 tệp nén được ghim bằng băm trong `cases.json`.

**Sửa đổi 1** (`PROTOCOL-GHSA-SSRF-AMENDMENT-1.md`, sha256 `5f6896d8…`).

- Khóa **12:37:25Z**, khi phép đo đang chạy nhưng **trước khi đọc kết quả nào**.
- Chỉ thêm, không đổi kết quả chính:
  - trường nguồn URL;
  - bảng 64 advisory và 21 ca báo riêng;
  - hai mẫu số;
  - phép kiểm đường dữ liệu sau đo;
  - các con số thay cho phần tổng hợp chưa đúng giao thức của `score.py`.

**Sai lệch D1** (`PROTOCOL-GHSA-SSRF-DEVIATIONS.md`).

- Codex rà `score.py` trước khi chấm, trợ lý chính kiểm lại.
- **Lệch:** phần tổng hợp của `score.py` đếm câu hỏi 2 theo ca, chưa theo vị trí; mục rà chỉ tính trên cặp
  hoàn tất; thời gian gộp theo ngôn ngữ của ca.
- **Xử lý:** `score.py` không sửa; số đúng giao thức lấy từ bản ghi chi tiết bằng `report.py`.

**Detector**, không đổi suốt đợt đo.

- Image `security-triage-worker:v06-measure` (`sha256:272b8a94…`); `run_measure.sh` kiểm ID image và băm
  cấu hình trong image.
- Cấu hình `ssrf-v0.1`:
  - CodeQL 2.27.1;
  - `py/full-ssrf`, `py/partial-ssrf` (`codeql/python-queries` 1.8.11);
  - `js/request-forgery` (`codeql/javascript-queries` 2.4.6);
  - một luồng, 2048 MB, 600 giây cho tạo database và 600 giây cho phân tích.
- **Cách chạy** (`ghsa_runner.py`):
  - adapter `run_codeql` của ứng dụng chạy trong container của image, như mục 26.8. Mục 26.5 đã cho thấy
    cách này cho cùng cảnh báo với lượt `codeql-ssrf` (13/13);
  - mỗi snapshot chạy mọi ngôn ngữ có trong nó, như ứng dụng.
- **Chạy thử** trên dữ liệu phát triển riêng (`rehearsal/`: đầu vào năm nhóm và một bản vá viết tay).

**Chạy.**

- Bốn container tách rời, mỗi snapshot một lần, 2026-11-17T12:21:57Z–13:14:46Z.
- 132 việc (4 việc làm nóng không chấm); 0 lỗi chuẩn bị, 0 lỗi hạ tầng; `reruns.json` ghi một lần kiểm
  lúc 13:14:46Z, không việc nào phải chạy lại.
- Băm của giao thức và sửa đổi vẫn khớp sau lượt chạy.

| Lượt theo ngôn ngữ của ca | Python (48 lượt) | JS/TS (80 lượt) |
|---|---|---|
| `completed` | 48 | 70 |
| `partial` | 0 | 8 (MagicMirror, n8n-mcp, happy-dom, sveltejs/kit, mỗi ca hai commit: lỗi cú pháp ở tệp không có nhãn) |
| `failed` | 0 | 2 (angular-cli, hai commit: CodeQL hết bộ nhớ khi nhập TRAP ở 2048 MB) |

### 27.4 Kết quả theo giao thức

Mẫu số chính là ca `request_sink` có nhãn với cặp đo hoàn tất.

| | Python | JavaScript/TypeScript |
|---|---|---|
| Ca đủ điều kiện | 20 | 23 |
| Cặp đo hoàn tất | 20 | 21 (2 cặp `partial`: MagicMirror, n8n-mcp, đều không phát hiện) |
| **Câu 1: phát hiện / bỏ sót** | **1 / 19** (dtale) | **2 / 19** (TerriaJS, Flowise) |
| Câu 1, mẫu số là tổng số advisory | 1/24 advisory có cảnh báo ở vị trí có nhãn | 2/40 |
| Ca phát hiện theo mức chắc chắn | 1 ca `cao` | 2 ca `cao` |
| **Câu 2: vị trí đã vá vẫn bị báo** (vị trí được phát hiện) | **1/1** (nhãn `An toàn`, ánh xạ giữ nguyên) | **2/2** (nhãn `An toàn`, ánh xạ giữ nguyên) |
| Cảnh báo trong vùng bản vá (phụ, cơ học) | 0 | 0 |
| **Câu 3: mục rà CWE-918 trên commit trước bản vá** | **5** trên 24 commit (1 ở vị trí có nhãn, **4 chưa phân loại**) | **33** trên 39 commit đo được (`completed` 31, `partial` 2; 2 ở vị trí có nhãn, **31 chưa phân loại**) |
| Commit trước bản vá có ít nhất một mục | 4/24 (tối đa 2) | 9/39 (tối đa 12, 9router) |
| Mục rà trên commit bản vá | 5 | 33 |
| Mục của ngôn ngữ còn lại trong snapshot | 0 | 0 |
| Thời gian mỗi lượt (theo ngôn ngữ của lượt): tạo DB / phân tích, trung vị | 10,3 s / 13,1 s (56 lượt, tổng 1 956 s) | 11,0 s / 14,4 s (114 lượt, tổng 6 442 s) |

**Hai mẫu số:** 1/20 ca Python có lời gọi trong kho, 1/24 advisory Python; 2/21 ca JS/TS có lời gọi
trong kho và cặp hoàn tất (2/23 ca trong phạm vi), 2/40 advisory JS/TS.

### 27.5 Bảng sau đo: nguồn URL, cả 64 advisory, đường dữ liệu

Các bảng này theo sửa đổi 1. Nguồn URL và quy tắc kiểm đường dữ liệu được chốt trước khi đọc kết quả;
việc xét đường dữ liệu làm sau đo. Không bảng nào đổi kết quả chính.

**Phát hiện theo nguồn URL** (ca phát hiện / cặp hoàn tất, phạm vi chính):

| Nguồn | Python | JavaScript/TypeScript |
|---|---|---|
| yêu cầu web | **1/12** | **2/11** (1 ca dở) |
| tham số thư viện | 0/2 | 0/5 |
| nội dung bên ngoài | 0/3 | 0/4 |
| đầu vào công cụ AI | 0/2 | 0/1 |
| tệp cấu hình | 0/1 | — |
| socket | — | 0/0 (1 ca dở) |

**21 ca ngoài phạm vi chính** (lý do; đo được nghĩa là cặp hoàn tất):

- **Python, 4 ca, đều đo được:**
  - 3 `chưa xác định`;
  - 1 `other` (PlaywrightCapture).
- **JS/TS, 17 ca:**
  - 5 `chưa xác định`: 4 đo được, sveltejs/kit `partial`;
  - 6 `other`: 5 đo được, happy-dom `partial`;
  - 6 `validator`: 5 đo được, angular-cli `failed`.
- Không ca nào trong 21 ca có cảnh báo ở vị trí có nhãn. Có cảnh báo ở chỗ khác: openclaw 4, sentry-javascript
  4, peertube 3, happy-dom 2, lobe-chat 1 (chưa phân loại).

**Đường dữ liệu của cảnh báo trúng** (`dataflow-review.json`, căn cứ là `codeFlows` trong SARIF):

| Ca | Trước bản vá | Sau bản vá | Căn cứ |
|---|---|---|---|
| dtale | khớp | khớp | `request.args["url"]` của `web_upload` → `load_csv`/`load_json`/`load_excel` → `handle_path` → `requests.get` |
| TerriaJS | khớp | khớp | `req.url` của route `/proxy/<url>` → `request(...)`; bốn đường đã ghi đều từ đây |
| Flowise | khớp | khớp | `req.query.url` của dịch vụ fetch-links → `secureFetch`; advisory nêu mọi đường dùng hàm bảo vệ, kể cả fetch-links. Đường HTTP Node của PoC (`secureAxiosRequest`) không bị báo |

Cả 3/3 ca trúng đều khớp đường advisory mô tả, ở cả hai phía. Sau bản vá, CodeQL vẫn báo cùng đường. Phép
kiểm mới (so khớp miền đúng, cờ cấu hình, sửa `isDeniedIP`) không phải barrier của truy vấn: điều này đã
xác minh trên danh sách barrier của gói đã ghim.

### 27.6 Rà lại các ca bất nhất

`posthoc-review.json`, `posthoc-material.txt`. Chỉ dùng hiện vật đã lưu và gói truy vấn đã ghim trong image.

- **Phạm vi rà:** 40 ca không được phát hiện, gồm 38 ca bỏ sót có cặp hoàn tất (19 + 19) và 2 ca JS/TS
  dở (MagicMirror, n8n-mcp).
- **Tệp có nhãn đều nằm trong database ở cả 40 ca** (`extracted-files.txt`). Trích xuất thiếu không phải
  nguyên nhân.
- **Gói đã ghim:** truy vấn chỉ nhận `ActiveThreatModelSource`, mô hình đe dọa mặc định `remote` (`request`,
  `response`). `database`, `file`, `environment`, `commandargs` thuộc `local`.
- **Không có mô hình trong gói:**
  - JS: h3/Nuxt, Hono, Cloudflare Workers, MCP SDK, ofetch, undici;
  - Python: swob, MCP/fastmcp, `acme`.
- **Có mô hình trong gói:**
  - JS: Express, Next.js (kể cả App Router), socket.io, `fetch`, axios, `net`/`tls`;
  - Python: Flask, Django, DRF, FastAPI, Starlette, Tornado, requests, httpx, aiohttp, urllib, http.client,
    pycurl.

| Nguyên nhân bỏ sót | Python (19) | JS/TS (21, gồm 2 dở) | Trạng thái |
|---|---|---|---|
| A. Nguồn ngoài mô hình đe dọa mặc định: tham số thư viện, tệp cấu hình, giá trị đọc lại từ cơ sở dữ liệu | 5 (pyjwt, glances, safeurl, recurly; lemur kèm C) | 9 (webfinger, frontmcp, i18next, google-translate, undici, plate, novu; papra kèm C; Hemmelig kèm B) | đã xác minh |
| B. Framework nhận yêu cầu không có mô hình | 3 (swift/swob, meta-ads-mcp, fastmcp) | 4 (opennextjs/Cloudflare, og-image/h3, ckan-mcp; nuxt-api-party kèm C) | đã xác minh |
| D. Lời gọi qua `getattr` động; cùng hàm có cảnh báo ở lời gọi `session.get` kế bên | 1 (GeoNode) | 0 | đã xác minh |
| E. Framework và thư viện có mô hình, không có cảnh báo tại lời gọi | 10 (vllm, lmdeploy, MISP, local-deep-research, InvenTree, calibre-web, chainlit, firefighter, web3, zeep) | 8 (directus, summarize, cors-proxy, 9router, cypress-request, swagger-typescript-api, MagicMirror, n8n-mcp) | **giả thuyết** |

- **Đã xác minh: 9/19 ca Python và 13/21 ca JS/TS.** Mỗi ca có hai căn cứ:
  - kênh nguồn hay framework của chính ca, đọc trong mã của commit;
  - phép kiểm trên gói đã ghim: có hay không mô hình, mô hình đe dọa nào.
- **Giả thuyết** (luồng đứt ở chỗ chưa xác minh được, không quét lại để xác minh):
  - dispatch đa hình hay import động: MISP, local-deep-research;
  - mô hình pydantic và client lưu trong thuộc tính: vLLM, lmdeploy;
  - validator ngầm của DRF: InvenTree;
  - lời gọi qua `getattr` không có đối chứng: firefighter;
  - URL lấy từ nội dung đã phân tích: web3, zeep, swagger-typescript-api;
  - hàm được tiêm: summarize.
- **Chưa rõ, dù có hiện vật gợi ý:**
  - calibre-web: có cảnh báo Flask ở `cps/kobo.py:94`;
  - 9router: có 12 cảnh báo ở các route App Router khác.
- **Vị trí `An toàn` vẫn bị báo** (dtale, TerriaJS, Flowise): đã xác minh như 27.5.
- **Lượt không hoàn tất:** lỗi cú pháp ở tệp không có nhãn (`partial`), CodeQL hết bộ nhớ (angular-cli);
  đã xác minh trên SARIF và nhật ký.

### 27.7 Phiên bản, lệnh, đầu ra

Chạy từ gốc repo, thư mục `artifacts/cwe918-eval/ghsa/`:

1. **Kiểm kê:**
   - tải `GET /advisories?ecosystem=ECO&cwes=918&type=reviewed&per_page=100` theo header `Link` vào
     `advisories/`;
   - `python -I …/inventory.py`.
2. **Dựng ca:** `python -I …/build_cases.py 40`; rồi `preflight.py` trong container (`docker run … /ghsa/preflight.py`).
3. **Nhãn:**
   - `python -I …/make_packets.py`;
   - gán nhãn vào `labels/batch-*.json`, `labels/review-main.json`, `labels/adjudication.json`;
   - `python -X utf8 -I …/merge_labels.py`.
4. **Chạy thử:** `python -I …/rehearsal/make_rehearsal.py`, `ghsa_runner.py` trên `rehearsal/jobs.json`,
   `score.py --base=…/rehearsal`.
5. **Khóa:** `python -I …/make_jobs.py`, `bash …/freeze.sh`.
6. **Đo:** `bash …/run_measure.sh` (kiểm băm, image và 128 tệp nén, chạy bốn container); sau khi chạy:
   `python -I …/rerun_infrastructure.py`.
7. **Chấm:**
   - `python -X utf8 -I …/score.py` (đã khóa);
   - `…/report.py`;
   - `…/posthoc.py`;
   - `…/posthoc_review.py`.

**Đầu ra.**

- **Kiểm kê và dựng ca:** `candidates.json`, `cases.json`, `build-log.json`, `archives/`, `repos/`,
  `diffs/`, `packets/`.
- **Nhãn:** `labels/`, `labels.json`, `label-review.json`, `source/`.
- **Giao thức:** `PROTOCOL-GHSA-SSRF*.md|sha256`.
- **Lượt chạy:** `runs/<kho>@<commit>/` (`result.json`; mỗi ngôn ngữ: SARIF, nhật ký, `extracted-files.txt`),
  `reruns.json`.
- **Chấm và rà:** `score.json|txt`, `report.json|txt`, `dataflow-material.txt`, `dataflow-review.json`,
  `posthoc-material.*`, `posthoc-review.json`.

**Bản có phiên bản trong Git:**

- **Vị trí:** [experiments/evaluation/cwe918-ghsa-v0.6/](../../experiments/evaluation/cwe918-ghsa-v0.6/README.md).
- **Nội dung:** bản chép nguyên byte của mọi tệp thuộc hai danh sách băm không chứa mã của bên thứ ba:
  giao thức, sửa đổi, sai lệch D1, nhãn, script và đầu ra chấm.
- **Dựng lại bảng cuối mà không cần `runs/` hay `archives/`:**
  `python -X utf8 -I experiments/evaluation/cwe918-ghsa-v0.6/rebuild_tables.py`.
- **Kiểm thử:** `experiments/tests/test_cwe918_ghsa_bundle.py` kiểm các bản chép theo hai danh sách
  băm đã khóa và dựng lại bảng trong một bản sao tạm của thư mục.
- **Các mục 21–26:** tệp kết quả tóm tắt của CWE-89, CWE-79 và nghiệm thu năm nhóm được chép nguyên
  byte vào [experiments/evaluation/multi-cwe-extension/](../../experiments/evaluation/multi-cwe-extension/README.md)
  (16 tệp, băm của bản gốc ở `SOURCES.sha256`). `check_figures.py` tính lại 43 số mà Chương 3 dẫn;
  kiểm thử: `experiments/tests/test_multi_cwe_extension_figures.py`.

### 27.8 Năm nhóm CWE: kết quả trên dữ liệu có nhãn

Bảng này cập nhật bảng 26.11 với cột mới. Bằng chứng của bốn nhóm cũ dùng lại số đã lưu, không đo lại.
Mỗi phép đo ghi mẫu số riêng của nó.

| Nhóm (thành viên) | Ngôn ngữ | Công cụ | Bằng chứng tích hợp | Kết quả trên dữ liệu có nhãn | Giới hạn |
|---|---|---|---|---|---|
| CWE-78 (`command-injection-v0.3`) | Python, JS/TS | Semgrep, Bandit (Python), ESLint + eslint-plugin-security (JS/TS), CodeQL; bằng chứng an toàn; gạn G1–G4 | Mục 16–18; `v0.6` giống `v0.5` trên 8/8 nguồn, kể cả khi lượt CWE-918 lỗi (26.4, 26.6) | BenchmarkPython 20 site: CodeQL 11 TP / 2 FP / 2 FN; 84 package npm: 11/133 ứng viên JS sai, gạn đúng 1, gạn nhầm 0; held-out `pairs-v1` (16 cặp): 9/9 vị trí lỗi được báo, 0 bị gạn | Held-out chỉ có nhãn dương; gạn trên JS rất thấp |
| CWE-22 (`path-traversal-v0.2`) | Python | CodeQL + bằng chứng an toàn v0.2 | Mục 16–18; 26.4 | Mã thật, nhãn chủ đề án: loại 4/43 FP, giữ 7/7 TP; Đợt B (11 cặp CVE): CodeQL không báo vị trí CVE nào | Chỉ Python; chỉ gạn |
| CWE-89 (`sql-injection-v0.3`) | Python, JS/TS | CodeQL, Semgrep (37 tệp luật), Bandit B608/B610/B611; gộp trong lời gọi SQL Python | Mục 20, 21, 23; 26.4 | BenchmarkPython 16 ca: CodeQL 0, Semgrep 5 đúng / 0 sai, Bandit 5 đúng / 11 sai; Juice Shop 2/2; SVEN 174 cặp: Bandit +45 ca dương / +20 ca âm; gộp 343 → 306 mục | Các tập nhỏ hay tập phát triển; JS/TS chưa có tập độc lập |
| CWE-79 (`cross-site-scripting-v0.1`) | JS/TS | CodeQL, 7 truy vấn | Mục 24; 26.4 | OSSF (nhãn không độc lập): 14/41 ca đo được; 60 advisory npm, nhãn độc lập: CodeQL 2/60; Semgrep +9 ca nhưng 573 mục mỗi ca thêm (mục 24.7, 25) | Chỉ JS/TS; CodeQL bỏ sót phần lớn ca có nhãn độc lập |
| CWE-918 (`ssrf-v0.1`) | Python, JS/TS | CodeQL: `py/full-ssrf`, `py/partial-ssrf`, `js/request-forgery` | Mục 26: năm nhóm trong một lượt quét thật tới SARIF; 13/13 cảnh báo giống CodeQL chạy riêng; SARIF 288/288; 9/9 lượt lỗi tiêm | **GHSA, nhãn độc lập (mục 27):** Python **1/20** ca (1/24 advisory), JS/TS **2/21** cặp hoàn tất (2/40 advisory); vị trí đã vá vẫn bị báo 1/1 và 2/2; mục rà trên commit trước bản vá: Python 5 trên 24 commit (4 chưa phân loại), JS/TS 33 trên 39 (31 chưa phân loại). OSSF (mục 26.8, 2 ca JS): 1/2 | Chỉ một công cụ; nguồn chỉ thuộc mô hình đe dọa `remote` (yêu cầu tới máy chủ, phản hồi của máy khách) của framework và thư viện có mô hình; không nhận phép kiểm tự viết của bản vá; ca dương lẫn ca âm đều ít |

### 27.9 Kết luận cho đồ án

Mỗi kết luận ghi kèm phạm vi dữ liệu hỗ trợ nó.

1. **CodeQL (`ssrf-v0.1`) phát hiện rất ít ca SSRF có nhãn độc lập.**
   - Python: 1/20 ca có lời gọi trong kho. JS/TS: 2/21 ca có cặp hoàn tất.
   - Phạm vi: 64 advisory GHSA pip/npm có commit sửa, mỗi kho một ca, kho dưới 50 MB, nhãn do AI gán (đồng
     thuận đo trên 12 ca). Tập lệch về kho nhỏ và vừa và về advisory mới: 47/64 công bố năm 2025–2026, nhiều máy chủ MCP và ứng dụng AI.
2. **Một nửa số ca bỏ sót có nguyên nhân đã xác minh, đều nằm ngoài mô hình của truy vấn:**
   - nguồn ngoài mô hình đe dọa `remote`: tham số thư viện, tệp cấu hình, cơ sở dữ liệu;
   - framework hay thư viện gửi yêu cầu không có mô hình: h3, Hono, Cloudflare Workers, swob, MCP SDK,
     ofetch, `acme`;
   - lời gọi qua `getattr` động.
   - Phạm vi: 22 trên 40 ca không được phát hiện (38 ca bỏ sót có cặp hoàn tất và 2 ca dở; Python 9/19,
     JS/TS 13/21), mỗi ca có phép kiểm trên chính ca đó. 18 ca còn lại chỉ có giả thuyết.
3. **Ngay ở ca "yêu cầu web", trường hợp truy vấn nhắm tới, CodeQL chỉ phát hiện 1/12 ca Python và 2/11 ca
   JS/TS.**
   - Phạm vi: nguồn URL do AI gán (đồng thuận 58/64) và khóa trong sửa đổi 1 trước khi đọc kết quả; bảng
     tách theo nguồn là bảng sau đo.
   - Không suy rộng: các ca này lẫn framework có và không có mô hình.
4. **Khi phát hiện, cảnh báo đi đúng đường advisory mô tả, nhưng vẫn báo sau bản vá.**
   - 3/3 ca trúng khớp đường dữ liệu.
   - 3/3 vị trí đã vá (nhãn `An toàn`) vẫn bị báo, vì phép kiểm của bản vá không phải barrier của truy
     vấn.
   - Phạm vi: chỉ 3 ca; không đủ để ước lượng tỉ lệ báo sai sau bản vá.
5. **Tải rà thấp.**
   - Python: 5 mục trên 24 commit trước bản vá; 20/24 commit không có mục nào.
   - JS/TS: 33 mục trên 39 commit; 30/39 commit không có mục nào.
   - Đa số mục là **chưa phân loại**: 4/5 và 31/33 nằm ngoài vị trí có nhãn. Riêng một kho (9router) có 12
     mục.
   - Phạm vi: chỉ nhóm CWE-918 của `multi-cwe-v0.6`, không gồm bốn nhóm còn lại.
6. **Chi phí thấp.** Trung vị mỗi lượt theo ngôn ngữ: khoảng 23 giây (Python) và 27 giây (JS/TS), gồm tạo
   database. Trong ứng dụng, database dùng chung với nhóm khác, nên phần thêm chỉ là phần phân tích, như
   mục 26.7.
7. **Không ngôn ngữ nào bị chặn hoàn toàn**, nhưng có phần không đo được:
   - 9 kho vượt giới hạn của ứng dụng (Python 3, JS/TS 6): 7 kho quá 50 MB, nocobase và next.js quá 20 000
     mục;
   - 2 kho không tải được;
   - 1 ca `validator` thất bại vì hết bộ nhớ ở 2048 MB;
   - 2 ca JS/TS trong phạm vi chính chỉ có lượt `partial` (4 ca nếu tính cả happy-dom và sveltejs/kit,
     ngoài phạm vi).
   - Muốn ước lượng cho kho lớn cần nâng giới hạn của ứng dụng, hoặc đo riêng với phạm vi thư mục con.

**Giới hạn:**

- người gán nhãn và người xét đường dữ liệu là trợ lý AI, không phải chủ đề án;
- nhãn sau bản vá không đồng nhất hoàn toàn giữa các lô (mục 9.1 của giao thức);
- tập nhỏ: 20 và 23 ca trong mẫu số;
- ca âm chỉ là vị trí đã vá;
- tập này đã chạy CodeQL nên không còn độc lập cho phiên bản sau của cấu hình.

### 27.10 Công cụ hỗ trợ đã dùng

| Công cụ | Việc | Kết quả và phần đã kiểm chứng |
|---|---|---|
| Tác nhân phụ (4) | Gán nhãn lần một theo `LABELING.md`, mỗi lô 15–16 ca | 63 nhãn (ca thứ 64, dtale, do trợ lý chính gán); trợ lý chính kiểm khoảng dòng của mọi nhãn, gán lại độc lập 12 ca và phân xử 11 ca |
| Codex (plugin `codex`) | Rà `score.py` theo giao thức trước khi chấm | 5 điểm, đều ở phần tổng hợp; trợ lý chính kiểm trên mã, ghi D1, tính lại bằng `report.py` |
| Codex | Phân loại nguồn URL độc lập | Đồng thuận 58/64; 6 ca do trợ lý chính phân xử |
| LSP Pyright | Kiểm script khi viết | Báo một import thừa ở `score.py` trước khi khóa; đã sửa |
| Không dùng | fp-check, variant-analysis, semgrep-rule-creator, audit-context-building, vulnerability-triage-brocards, `static-analysis` (cả `codeql`, `semgrep`, `sarif-parsing`); Superpowers, Serena, Context7 | Quét bằng skill sẽ là một detector khác với detector đã ghim. Sáu mục của phép kiểm đường dữ liệu và 40 ca bỏ sót được xét trực tiếp trên SARIF, nhật ký, mã và gói truy vấn |

## 28. CWE-22 cho JavaScript/TypeScript: `multi-cwe-v0.7` (đã đo) và `multi-cwe-v0.8` (một nhóm) (2026-11-18)

Mốc ứng dụng: `multi-cwe-v0.6` trên cây làm việc của đợt G5 (`875f6852`, image
`security-triage-worker:v06-g5tree`). Mốc thực nghiệm của bằng chứng: G5 của `command-injection-v0.4`
(Chương 3 §3.3.5). Câu hỏi: cơ chế thẩm định bằng bằng chứng của CWE-78 dùng lại được đến đâu cho
CWE-22 trên JavaScript/TypeScript.

### 28.1 Thành viên và nhóm mới

- **Nhóm `path-traversal-js`** (CWE-22, chỉ JavaScript/TypeScript), thành viên `path-traversal-js-v0.1`, profile
  `detection` schema 1 ([DETECTION.md](../../profiles/path-traversal-js-v0.1/DETECTION.md)).
- **Truy vấn:** mọi truy vấn không thử nghiệm của `codeql/javascript-queries` 2.4.6 mang nhãn CWE-22/23/36: đúng
  hai, `Security/CWE-022/TaintedPath.ql` (`js/path-injection`, `c6892a8f…`) và `ZipSlip.ql` (`js/zipslip`,
  `eb379ba7…`), cả hai độ chính xác "high". Ghim bằng SHA-256 trong `javascript.json`.
- **Lượt riêng** `codeql-path-traversal-js` (24 ký tự) trên database JavaScript dùng chung, một luồng, 600 giây.
- **Vì sao là nhóm riêng** chứ không là thành viên thứ hai của `path-traversal`: lượt quét ghép nhận đúng một
  thành viên cho mỗi nhóm (`families._ordered`); thành viên của `path-traversal` là profile bằng chứng an toàn
  Python, chỉ có một gói truy vấn và chỉ ghim truy vấn trong gói đó, nên không ghim được truy vấn chuẩn; giữ
  `path-traversal-v0.2` nguyên byte. Không chỗ nào tra nhóm theo CWE, nên hai nhóm cùng CWE-22 không xung đột:
  trong lượt JavaScript chỉ nhóm mới nhận CWE-22, trong lượt Python nó không tham gia.
- **Lịch sử:** cách xếp nhóm riêng này là của `v0.7`; `v0.8` (§28.6) đưa CWE-22 về một nhóm.
- **Hồ sơ ghép** `multi-cwe-v0.7` ([COMPOSITION.md](../../profiles/multi-cwe-v0.7/COMPOSITION.md)): năm thành viên
  của `v0.6` (cùng manifest, cùng hash) cộng thành viên mới.

### 28.2 Thay đổi mã

`families.FAMILIES`, `FAMILY_OF_PROFILE`; `schemas.FamilyName` và mô tả profile; `config.scan_profiles`;
`SOFT_TIME_LIMIT` 13 800 → 14 400 giây (trường hợp xấu nhất của `v0.7` là 14 160 giây; giới hạn cứng 15 900 <
thời gian hiển thị lại 5 giờ); frontend: lựa chọn `multi-cwe-v0.7` và nhãn nhóm. Không đổi code chạy, phân loại,
đơn vị hay báo cáo: nhóm mới đi qua đúng đường của nhóm CWE-79 và CWE-918. Kiểm thử:
`backend/tests/workflows/scans/test_path_traversal_js_family.py` (14), `frontend/tests/e2e/multi-cwe-v07-full-stack.spec.ts`.

### 28.3 Đối chứng trên stack thật

Mọi đối chứng dùng nguồn phát triển không nhãn hoặc tập phát triển GHSA, không dùng nguồn có nhãn đã đo.

1. **Mốc trước khi sửa mã.** `multi-cwe-v0.6` quét tám nguồn phát triển của mục 26 cộng một đầu vào tổng hợp
   sáu nhóm mới (`six-families`: năm ca dương CWE-22 JavaScript, năm ca an toàn, một dòng có cả đọc tệp và chạy
   lệnh) trên image `v06-g5tree` (`artifacts/cwe22js-eval/baseline-v06/`).
2. **Năm nhóm cũ không đổi** (`compare_v07.py` → `compare-v07.txt`, ALL PASS): trên 9/9 nguồn, đơn vị, quyết
   định, thứ tự luồng trong SARIF của năm nhóm của `v0.7` bằng mốc; `v0.6` chạy trên image mới cũng bằng mốc.
   Nhóm mới: 5 cảnh báo, 5 đơn vị trên `six-families` (`js/path-injection` 4, `js/zipslip` 1; ba tệp JavaScript,
   một tệp TypeScript), 0 trên tám nguồn kia; mọi đơn vị ở danh sách rà, mức U, `K10_DETECTED_KEPT`; dòng có cả
   CWE-22 và CWE-78 cho hai đơn vị ở hai nhóm.
3. **Bằng CodeQL chạy riêng** (`compare_standalone.py`, `standalone_codeql_pt.sh`): cùng CodeQL 2.27.1, cùng hai
   tệp truy vấn (hash bằng profile), trên đúng byte của snapshot: 5 = 5, 0 = 0, 0 = 0 cảnh báo, theo quy tắc, tệp,
   dòng, cột; SARIF xuất của ứng dụng bằng SARIF của lượt, nhãn CWE bằng thẻ của quy tắc. Trên 58 snapshot
   phát triển GHSA (§28.4): 56/56 snapshot đo được bằng nhau; 2 snapshot `fastify-static` thất bại ở cả hai
   phía vì bộ giải nén của ứng dụng từ chối một liên kết tượng trưng trong kho.
4. **Tiêm lỗi ở ranh giới công cụ** (`pt_faults.py`, worker riêng có trình bao `codeql`, stack thật, đầu vào
   `six-families`):

   | Lỗi tiêm vào lượt `codeql-path-traversal-js` | Lượt quét | Lượt của nhóm | Đơn vị của nhóm | Năm nhóm kia |
   |---|---|---|---|---|
   | Không (lượt sạch) | completed | completed | 5, `K10_DETECTED_KEPT` | — |
   | Thất bại trước khi ghi SARIF | partial | failed | 0 (không có cảnh báo nào); lỗi ghi trong `error_message` | bằng lượt sạch |
   | Ghi SARIF rồi thoát mã khác 0 | partial | failed | 5, giữ không xếp hạng (`F10_FAMILY_NOT_RANKED`) | bằng lượt sạch |
   | Báo chưa hoàn tất | partial | partial | 5, `K10_DETECTED_KEPT` cộng `run_incomplete` | bằng lượt sạch |

   Cả bốn lần: SARIF xuất có đúng số cảnh báo đã thu, không cảnh báo nào bị ẩn, không đơn vị nào trộn nhóm.
5. **Luồng giao diện** (`multi-cwe-v07-full-stack.spec.ts`, Playwright trên stack đầy đủ, nguồn phát triển
   `visionmedia/send` tại `463d1c92`): chọn `multi-cwe-v0.7` trong form, chờ lượt quét, lọc theo nhóm
   `path-traversal-js`, mở chi tiết đơn vị, xem báo cáo trước–sau theo nhóm, tải `report.sarif` và kiểm cảnh báo
   của lượt mới trong tệp tải về. Lần chạy đầu với `localhost-now` không qua vì lượt quét `partial` do ESLint; đổi
   nguồn, không đổi kiểm tra.

### 28.4 Dữ liệu phát triển và quyết định về bằng chứng

**Kiểm kê** (`artifacts/cwe22js-eval/ghsa/`, giao thức `PROTOCOL-INVENTORY.md`, chốt
2026-11-18T02:14:22Z trước khi tải advisory): advisory GHSA hệ npm có CWE-22/23/36 và commit sửa trên GitHub;
596 advisory, 127 ứng viên ở 88 kho sau khi loại advisory không có commit sửa đầy đủ (284), kho hoặc gói đã dùng
ở các bộ dữ liệu của đề án, kể cả 40 kho của H2 (75), có nhiều commit (51), thuộc OSSF CVE Benchmark (26), đã rút
(8), có loại lỗi khác với sink riêng (17), trùng commit (7) và do GitHub Security Lab hay CodeQL báo (1). Chia theo
`sha256("cwe22-js-split-v1:" + kho) mod 5` trước khi đọc mã: 0–1 phát triển (45 ứng viên, 37 kho), 2–3 giữ lại
(41, 31), 4 dự trữ niêm phong (41, 20). Mỗi kho một ca; bỏ commit gộp, bản vá không đổi tệp JS/TS nào, kho không
tải được và kho ngoài giới hạn của ứng dụng (`build-log-*.json`). Phần phát triển: 29 ca, 58 snapshot (trước bản
vá, bản vá); phần giữ lại: 25 ca, 50 snapshot.

**Phát hiện trên dữ liệu phát triển** (CodeQL chạy riêng trong image worker, `dev/dev_run.py`, `dev_score.py`):

- 56 snapshot hoàn tất, 2 lỗi (`fastify-static`, như trên).
- 41 cảnh báo, đều `js/path-injection`, ở 8 snapshot của 4 ca; 40 vị trí theo tệp và dòng (21 trước bản vá, 19
  bản vá); hai cảnh báo của `mcphub` cùng dòng 116, khác cột, nên ứng dụng cho 41 đơn vị.
- 85 vị trí lỗi đã biết (nhãn từ advisory và bản vá, 21 ca, bốn phiên trợ lý AI): 8 được báo, ở 3/21 ca; 6 vị
  trí đã vá vẫn bị báo ở commit bản vá.

**Nhãn của 40 vị trí** (người gán A là trợ lý AI, gói chỉ có mã, `dev/labels-dev-A-*.json`): 9 Có lỗi, 31 An
toàn. Lý do an toàn: so tiền tố bằng `substr` sau chuẩn hóa (4, `send`), `dirname` của đường dẫn tải lên multer
(8, `mcphub`), luồng qua đối tượng cấu hình của nhà phát triển (12, `payload`), chỉ còn phần tên (6, `mcphub`),
hàm phụ kiểm rồi ném lỗi (1, `mcphub`).

**Tiêu chí "dạng lặp lại"** chốt trước khi xem cảnh báo (`PROTOCOL-INVENTORY.md` §5): ít nhất 3 đơn vị An toàn ở
ít nhất 2 kho có chung một lý do an toàn kiểm được bằng phân tích tĩnh. **Không dạng nào đạt**: mỗi cơ chế chỉ
gặp ở một kho. Gộp theo loại (`contained`, `not_external`) thì đạt về số, nhưng mỗi loại gồm hai cơ chế; một điều
kiện gạn cho một cơ chế chỉ chạm tới một kho ([PATTERN-DECISION.md](../../experiments/evaluation/cwe22js-ghsa-v0.7/dev/PATTERN-DECISION.md)).

**Quyết định:** không viết điều kiện gạn; `path-traversal-js-v0.1` là profile chỉ phát hiện. Ứng viên rõ nhất cho
một đợt sau là phép kiểm tiền tố bằng `substr` của bản vá `send`; cần thêm ca ở kho khác trước khi đặt điều kiện.

**Dữ liệu phát triển qua ứng dụng** (`run_scans.py development multi-cwe-v0.7`, bắt đầu 02:54:59Z, trước lần
chốt thứ hai, bằng đúng script được chốt sau đó; `score.py development` với nhãn của bước trên): 22 completed, 6 partial (vì nhóm khác), 1 ca failed (cả hai
snapshot `fastify-static`); bảng chính 28 snapshot trước bản vá: 22 mục ứng dụng (21 vị trí theo tệp và dòng),
9 Có lỗi, 13 An toàn; 8/82 vị trí lỗi đã biết, 3/20 ca. Cột sau gộp và sau thẩm định bằng cột CodeQL riêng.

### 28.5 Tập giữ lại

Mọi số của mục này đo bằng **`multi-cwe-v0.7`**, mỗi snapshot một lần. Giao thức:
`PROTOCOL-CWE22-JS.md` (chốt lần hai lúc 2026-11-18T03:03:59Z); sai lệch: `PROTOCOL-CWE22-JS-DEVIATIONS.md`
(D1–D4).

- **Tập:** 25 ca, 50 snapshot, quét từ 03:20:48Z đến 04:35:24Z.
  - Snapshot trước bản vá: 18 completed; 4 partial vì nhóm khác; 2 partial vì lượt của nhóm (`erxes`,
    `vite`); 1 partial vì CodeQL không tạo được database (`chrome-devtools-mcp`).
  - Snapshot bản vá: cùng như vậy.
- **Nhãn vị trí** (trước khi quét, từ advisory và bản vá): 17 ca `path_traversal`, 1 ca `path_traversal`
  chưa xác định, 5 ca `other`, 2 ca `other` chưa xác định.
  - Người gán 1 là trợ lý AI, bốn phiên, gán mọi ca.
  - Người gán 2 là Codex, gán 8 ca đầu; trùng hẳn 6/8, 2 ca khác ở số vị trí.
- **Nhãn đơn vị** (sau khi quét, gói chỉ có mã):
  - Người gán A là trợ lý AI, ba phiên, gán 72 đơn vị.
  - Người gán B là Codex, gán 15 đơn vị chọn theo băm.
  - Hai bên trùng 14/15. Khác nhau ở `NodeBB src/file.js:108`: A An toàn, B Có lỗi; đơn vị này là tranh
    chấp.

| Cấu hình (22 snapshot trước bản vá) | Mục | Vị trí được báo / 52 | Ca trúng / 15 | Có lỗi | An toàn | Chưa xác định / tranh chấp | Bị gạn | Gạn nhầm | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeQL riêng | 11 | 7 | 4 | 8 | 1 | 2 | — | — | 0,89 | 0,13 | 0,23 |
| Sau gộp | 11 | 7 | 4 | 8 | 1 | 2 | — | — | 0,89 | 0,13 | 0,23 |
| Sau thẩm định | 11 | 7 | 4 | 8 | 1 | 2 | 0 | 0 | 0,89 | 0,13 | 0,23 |

- **Quy tắc tích hợp** (`integration_rule`): 0 cảnh báo sai được gạn, 0 gạn nhầm, `enable_filtering` là
  false. Không đề xuất bật gạn.
- 9/15 ca có vị trí lỗi đã biết không có đơn vị CWE-22 nào.
- **Snapshot bản vá:** 11 mục (4 Có lỗi, 7 An toàn).
- **Ba ca ngoài bảng chính:** 26 đơn vị trước bản vá (14 Có lỗi, 12 An toàn), 0/7 vị trí được báo.
- **Thời gian** (trung vị trên 44 lượt): `codeql-path-traversal-js` 5,74 giây; `codeql-create` 6,55 giây;
  cả lượt trong worker 45,1 giây.
- Chi tiết và bảng đặt cạnh CWE-78/G5: Chương 3 §3.3.6.

### 28.6 `multi-cwe-v0.8`: một nhóm CWE-22, mỗi ngôn ngữ một thành viên

Quyết định của chủ đề án sau phép đo:
- CWE-22 là **một** nhóm phân tích `path-traversal` cho cả Python và JS/TS, mỗi ngôn ngữ một thành viên.
- `multi-cwe-v0.7` giữ nguyên làm phiên bản thực nghiệm đã khóa; mọi bảng từ 50 snapshot ghi phiên bản đo
  là `v0.7`.
- `v0.8` là lựa chọn chính khi đạt nghiệm thu.

**Thiết kế và thay đổi mã:**

- **Cách ghép `family-composition-v0.2`** (`scanners/profile.py`, `families.COMPOSITIONS`): mỗi cặp nhóm ×
  ngôn ngữ có tối đa một thành viên; phạm vi ngôn ngữ là các ngôn ngữ manifest cấu hình.
  - `check_member_scopes` từ chối khi nạp, với thông báo `Analysis family 'path-traversal' has two members
    for javascript: A and B`.
  - `family-composition-v0.1` vẫn chỉ nhận một thành viên mỗi nhóm.
  - Phiên bản của phần lớp ghép tự tạo (đơn vị giữ, bản ghi) vẫn là `COMPOSITION_VERSION` = v0.1, vì trong một
    lượt ngôn ngữ mỗi nhóm vẫn chỉ có một thành viên.
- **Thành viên mới** `path-traversal-js-v0.2` ([DETECTION.md](../../profiles/path-traversal-js-v0.2/DETECTION.md)):
  - cùng truy vấn, hash, số luồng, giới hạn thời gian, rule và CWE như `path-traversal-js-v0.1`; `javascript.json`
    chỉ khác `config_id` và `purpose`;
  - `FAMILY_OF_PROFILE` → `path-traversal`; `Family.profile_type` của nhóm nhận cả `EvidenceProfile` và
    `DetectionProfile`.
  - Lượt chạy tên `codeql-path-traversal` ở cả hai ngôn ngữ: hai bản ghi `tool_runs` và hai SARIF gốc, phân
    biệt bằng ngôn ngữ.
- **Hồ sơ** `multi-cwe-v0.8` ([COMPOSITION.md](../../profiles/multi-cwe-v0.8/COMPOSITION.md)): năm thành viên của
  `v0.6` (cùng hash) cộng `path-traversal-js-v0.2`. Trường hợp xấu nhất bằng `v0.7` (14 160 giây).
- **`family_summaries`** tra profile theo mã profile của lượt, không theo tên nhóm.
- **API:**
  - mỗi `FamilyRun` mang `profile_id`, `profile_sha256` và số đơn vị, rà chính, đã gạn, giữ của ngôn ngữ đó;
  - `FamilyRead.profile_id` là `null` khi nhóm có thành viên theo ngôn ngữ;
  - mỗi `ReportCandidate` mang `language` và `profile_id`;
  - mỗi `ReportFamily` có `languages` (một dòng mỗi ngôn ngữ);
  - ngôn ngữ của đơn vị lấy từ lượt chạy của các cảnh báo của nó (`service.unit_languages`);
  - SARIF xuất không đổi.
- **Giao diện:**
  - `v0.8` đứng đầu danh sách và là mặc định của form;
  - `v0.7` vẫn có trong danh sách, ghi là thực nghiệm đã khóa;
  - bảng nhóm hiện profile, trạng thái và số đơn vị theo ngôn ngữ;
  - báo cáo có cột "Theo ngôn ngữ".
  - API vẫn mặc định `command-injection-v0.1`.
- **Golden và kiểm thử:**
  - 16 tệp `tests/golden/composite/` được sinh lại; phần khác chỉ là các khóa thêm vào (`language`, `languages`,
    `profile_id`, `profile_sha256`, `units`, `review`, `filtered`, `held`), không giá trị nào đổi;
  - kiểm thử mới `test_path_traversal_languages.py` (17).

Kiểm thử của ứng dụng (`test_path_traversal_languages.py`, 17 kiểm thử) và nghiệm thu trên stack thật, image
`v08-dev1` (worker `483827ce`, API `652e4157`). Không phép nào dùng tập giữ lại làm phép đo mới.

| Phép kiểm | Đầu vào | Kết quả |
|---|---|---|
| Lỗi cấu hình | Hai thành viên của một nhóm cùng ngôn ngữ | Bị từ chối khi nạp, báo tên nhóm, ngôn ngữ và hai profile; cách ghép cũ vẫn chỉ nhận một thành viên mỗi nhóm |
| Chỉ Python | Phần Python của đầu vào sáu nhóm | Một nhóm CWE-22, một lượt Python với `path-traversal-v0.2`; 3 đơn vị và SARIF bằng `v0.7` (mốc: `v0.7` chạy trên mã mới, vì đầu vào này được tạo sau phép đo; `v0.7` trên mã mới bằng `v0.7` đã đo, xem dòng dưới) |
| Chỉ JS/TS | Phần JS/TS của đầu vào sáu nhóm; `NodeGoat` | Một nhóm CWE-22, một lượt JavaScript với `path-traversal-js-v0.2`; 5 đơn vị (0 ở `NodeGoat`) có cùng luật, vị trí, thông điệp, kết quả SARIF gốc và quyết định như `v0.7` (mốc của phần JS/TS: `v0.7` trên mã mới, như dòng trên) |
| Có cả hai | Đầu vào sáu, năm, bốn, ba nhóm; `pygoat`, `vulpy`, `DSVPWA`, `dvpwa` (đều có tệp JS) | 9/9 nguồn đạt: bốn nhóm kia, CWE-22 Python và CWE-22 JS/TS bằng `v0.7`; CWE-22 hiện một lần trong lượt quét và báo cáo, mỗi ngôn ngữ một lượt, một dòng và một profile; 0 đơn vị JS/TS bị gạn |
| Dữ liệu GHSA phát triển | 8 snapshot phát triển có cảnh báo CWE-22 JS/TS (4 ca: `localhost-now`, `payload`, `mcphub`, `send`), quét lại bằng `v0.8` | 8/8 đạt: 41 ứng viên CWE-22 JS/TS bằng `v0.7` theo vị trí, quyết định, lý do, trạng thái bằng chứng và số cảnh báo; SARIF gốc của lượt, đọc từ kho lưu của ứng dụng, trùng hoàn toàn; SARIF xuất chỉ khác ba khóa định danh mang tên nhóm (`analysisFamily`, `unitKey`, `candidateKey`); CWE-22 Python và các nhóm khác bằng; 0 bị gạn |
| Một ngôn ngữ chạy dở | Stack thật: đầu vào sáu nhóm, lỗi tiêm vào lượt CWE-22 **JavaScript** (thất bại trước khi ghi, thoát mã khác 0, báo chưa hoàn tất). Chiều ngược lại (lượt CWE-22 **Python** thất bại hoặc chạy dở) chỉ kiểm bằng kiểm thử của ứng dụng, với công cụ giả lập | Kiểm thử: phần JS/TS, bốn nhóm kia và SARIF JS bằng lượt sạch. Stack thật, 4/4 đạt: lượt Python của nhóm vẫn `completed`, 3 đơn vị Python và SARIF Python bằng lượt sạch và vẫn xuất được; bốn nhóm kia bằng lượt sạch; cảnh báo JS đã có được giữ ở danh sách rà |
| `v0.7` trên mã mới | Đầu vào sáu nhóm | Cả sáu nhóm bằng lượt `v0.7` đã đo (bỏ các khóa đợt này thêm) |
| Lượt `v0.7` đã lưu | 108 lượt quét của nghiên cứu CWE-22 (50 giữ lại, 58 phát triển) | 108/108 mở được; SARIF xuất bằng tệp đã lưu; báo cáo bằng tệp đã lưu trừ các khóa thêm (`language`, `profile_id` của ứng viên, `languages` của nhóm) |
| Kiểm tra trên đầu ra đã lưu | SARIF gốc của lượt `codeql-path-traversal-js` của 50 snapshot giữ lại, đọc lại từ kho lưu của ứng dụng | Bước tạo đơn vị của thành viên phát hiện, chạy lại theo `v0.7`, cho đúng 72 mã đơn vị đã lưu và đúng quyết định API hiển thị; chạy theo `v0.8` cho cùng 72 đơn vị ở cùng vị trí và cùng quyết định, chỉ khác định danh theo tên nhóm; 0 bị gạn. Đây là kiểm tra trên đầu ra đã lưu, không phải phép đo mới |
| Giao diện | Playwright trên stack đầy đủ (`multi-cwe-v08-full-stack.spec.ts`), chạy lại trên image `v08-dev2` với manifest đã sửa | 3/3 đạt (45 giây); bảng chi tiết đơn vị ghi lượt `codeql-path-traversal` và ngôn ngữ của cảnh báo, kiểm trên một đơn vị Python và một đơn vị JS/TS; form mặc định chọn `v0.8`, lượt quét `visionmedia/send` (dữ liệu phát triển) có 4 đơn vị JS/TS ở danh sách rà, 0 bị gạn; lượt `v0.8` của đầu vào sáu nhóm hiện một hàng CWE-22 với hai dòng ngôn ngữ (Python 3 đơn vị, JS/TS 5) và tải được SARIF; lượt có lượt JavaScript chạy dở vẫn hiện Python `completed` và SARIF vẫn có kết quả Python |
| CI `scan-parity`, chạy ở máy cục bộ | Các lệnh của job: `curling` không ghi profile; `pygoat` và `visionmedia/send` với `profile=multi-cwe-v0.8` qua API; đầu vào sáu nhóm kiểm thêm bằng cùng script | Đạt cả bốn: mặc định của API vẫn `command-injection-v0.1`; `pygoat` một nhóm CWE-22, Python 3 ứng viên và 6 kết quả SARIF đúng danh sách đã chốt, JS/TS hoàn tất với 0 cảnh báo; `send` đủ 4 cảnh báo CWE-22 JS/TS đã chốt trong báo cáo và SARIF; đầu vào sáu nhóm 3 Python và 5 JS/TS trong một nhóm. Đối chứng âm thất bại đúng. **CI thật chưa chạy** (chưa có pull request) |

Kết luận: trên mọi đầu vào đã kiểm, `v0.8` cho cùng cảnh báo và cùng quyết định giữ/gạn như `v0.7`; chỉ cách
nhóm và cách hiển thị thay đổi. Vì vậy số đo của `v0.7` trên tập giữ lại mô tả đúng phần phát hiện và gạn
của `v0.8`, nhưng vẫn được ghi là số đo của `v0.7`. `v0.8` là lựa chọn chính của form (từ 18/11 là `v0.9`, mục 29.6); API vẫn mặc định
`command-injection-v0.1`.

Các lượt nghiệm thu chạy với manifest `multi-cwe-v0.8` `28152d5a…`. Manifest hiện tại `94e1a0fb…` chỉ
khác ở một câu của `COMPOSITION.md`: câu cũ ghi sai rằng `v0.7` đã rời form. Sau khi sửa, lượt quét
đầu vào sáu nhóm (`compare-v08-final.json`) và e2e được chạy lại với manifest mới; cả hai đạt.

### 28.7 Dùng lại được gì từ CWE-78

Xem Chương 3 §3.3.6(g).

- **Dùng lại được:**
  - lượt quét ghép, database chung, lượt có tên, ghim truy vấn;
  - đơn vị theo vị trí của thành viên phát hiện;
  - cách lưu quyết định và bằng chứng (`adjudication`, `kept_because`, trạng thái bằng chứng);
  - luật giữ khi chạy dở;
  - quy tắc đề xuất bật gạn;
  - giao thức chốt hai lần và cách gán nhãn mù.
- **Phải thiết kế riêng:**
  - tiêu chí dạng lặp lại và các lớp An toàn của CWE-22;
  - câu hỏi gán nhãn cho đường dẫn;
  - ở `v0.8`, thành viên theo ngôn ngữ và báo cáo theo ngôn ngữ.
- **Không dùng lại được:**
  - gói bằng chứng G5, vì nó chứng minh lệnh hằng;
  - gói bằng chứng CWE-22 Python, vì nó viết cho thư viện Python.

### 28.8 Phiên bản, lệnh, đầu ra

- **Phiên bản đã đo:**
  - CodeQL 2.27.1, `codeql/javascript-queries` 2.4.6.
  - Image `security-triage-worker:v07-measure` (`sha256:9fba500e…`) và `security-triage-api:v07-measure`
    (`sha256:e2f768b8…`).
  - Cây mã `4927930b` trên `5dd6590`.
  - Hồ sơ `multi-cwe-v0.7` (`00a321e8…`) và `path-traversal-js-v0.1` (`c4ffa96b…`).
  - Cây mã đã đo được lưu thêm ở `artifacts/cwe22js-eval/measured-tree/` (diff và danh sách tệp chưa
    theo dõi, ngoài Git).
- **Dựng lại bảng từ bộ hiện vật** (không cần kho nén hay bản sao kho):

  ```powershell
  $b = "experiments/evaluation/cwe22js-ghsa-v0.7/ghsa"
  python -X utf8 -I "$b/score.py" held_out --sites "$b/sites-held_out.json" --units "$b/unit-labels-held_out.json" --json out/score-held_out.json
  python -X utf8 -I "$b/figures.py" --json out/figures.json
  uv run --project backend python -m unittest experiments.tests.test_cwe22js_ghsa_bundle
  ```

- **Đối chứng và đo, theo thứ tự** (trong `artifacts/cwe22js-eval/`, ngoài Git; bản chép không chứa mã bên
  thứ ba nằm trong bộ hiện vật):
  - `scan_dev.py`, `compare_v07.py`, `compare_standalone.py`, `pt_faults.py`;
  - `ghsa/freeze_inventory.py`, `fetch_advisories.py`, `inventory.py`, `build_cases.py`;
  - `dev/dev_run.py`, `dev_score.py`;
  - `ghsa/freeze.py`, `make_site_packets.py`, `merge_labels.py sites`, `run_scans.py`, `make_unit_packets.py`,
    `merge_labels.py units`, `score.py`, `figures.py`.
- **Nghiệm thu `v0.8`:**
  - `scan_dev.py multi-cwe-v0.8`, `compare_v08.py`;
  - `ghsa/run_scans_v08_dev.py`, `ghsa/compare_dev_v08.py`;
  - `pt_faults_v08.py`;
  - `stored_v07_reads.py`;
  - `replay_v08_in_api.py` (chạy trong container worker), `replay_compare.py`;
  - `frontend/tests/e2e/multi-cwe-v08-full-stack.spec.ts`.
- **CI `scan-parity`, bước `multi-cwe-v0.8`:**
  - `experiments/diagnostics/scan_one_family.py`;
  - kỳ vọng `experiments/diagnostics/expected/one-family-*.json`, chốt bằng
    `artifacts/cwe22js-eval/make_expected_one_family.py` từ lượt `v0.7` và `v0.8` đã lưu;
  - kiểm thử `experiments/tests/test_scan_one_family.py`;
  - kết quả chạy cục bộ ở `artifacts/cwe22js-eval/ci-local/`.

### 28.9 Giới hạn

- Nhãn do trợ lý AI gán. Người gán thứ hai là một mô hình khác, chỉ cho 8 ca vị trí và 15 đơn vị. Chưa có
  người rà là con người.
- Tập nhỏ: 15 ca có vị trí lỗi đã biết trong bảng chính, 11 mục.
- 3/25 ca nằm ngoài bảng chính vì CodeQL chạy dở hoặc thất bại, và chúng chứa 26/37 đơn vị trước bản vá.
- Thời gian đo một lần, có tranh chấp CPU.
- `v0.8` chưa có phép đo độc lập của riêng nó. Trên đầu ra đã lưu của tập giữ lại và trên dữ liệu phát triển,
  nó cho cùng cảnh báo và quyết định như `v0.7`.
- Tập giữ lại này nay là dữ liệu đã xem. Đo một phiên bản đổi cảnh báo hay quyết định cần tập độc lập mới;
  phần dự trữ niêm phong (20 kho) chưa được mở.

## 29. Quy tắc gạn G6 cho CWE-22 JavaScript/TypeScript: `multi-cwe-v0.9` (2026-11-18)

Mốc: `multi-cwe-v0.8` (mục 28). Câu hỏi: có dạng cảnh báo sai CWE-22 JS/TS nào chuyển được thành một quy tắc
gạn có bằng chứng cho từng mục, giảm số mục rà trên dữ liệu độc lập mà không gạn cảnh báo đúng? Bảng
`multi-cwe-v0.7` (mục 28.5) giữ nguyên.

### 29.1 Rà lại các mục An toàn của dữ liệu phát triển

Đọc lại luồng CodeQL **thực sự báo** cho 5 mục "đã giới hạn trong thư mục" và 20 mục "không phải dữ liệu bên ngoài"
(`artifacts/cwe22js-eval/rule/ITEM-REVIEW.md`):

- 4 mục `send`: luồng đi qua nhánh `root === null`, không qua phép kiểm tiền tố; bản trước vá (Có lỗi) có đúng các
  luồng đó. Không điều kiện nào dựa trên luồng được báo tách được hai bản.
- Mục `mcphub` 157: luồng là đối số nguồn `dirname(req.file.path)` của `renameSync`, không phải đối số đích mà nhãn
  bàn tới.
- 12 mục `payload`: đường dẫn từ cấu hình của nhà phát triển qua tham số của handler; không chứng minh được tĩnh.
- 8 mục `mcphub` còn lại (và 6 mục `name_only`): đường dẫn do multer đặt theo một cấu hình cố định.

Theo cách đếm của đợt (mục rà, phép kiểm an toàn độc lập, kho): nhóm "đã giới hạn" là 5 mục ở 2 kho nhưng **0 phép
kiểm** áp được; một điều kiện gạn duy nhất không bao quát được `send` và `mcphub`. Cơ chế được chọn: **đường dẫn do
máy chủ chọn**, kể cả vị trí multer đặt cho tệp tải lên khi cấu hình lưu tệp được chứng minh.

### 29.2 Quy tắc và cài đặt

- Gói `rules/codeql/path-traversal-evidence-js-v0.1/` (README trong gói): truy vấn đối chứng
  `st/cwe-22-js/reported-path` (mọi vị trí `js/path-injection` báo, vị trí liên quan là lời gọi chứa nó) và truy vấn
  bằng chứng `st/cwe-22-js/server-chosen-path`. Chứng minh là bản chép của chứng minh "chặn khi không giải thích được"
  của G5 (`CommandConstruction.qll`), thêm lá riêng của đường dẫn và điều kiện toàn database cho multer (mọi cấu hình
  được chứng minh, không `preservePath`, không middleware tải lên khác, không ghi đè `req.file`; `originalname` thô
  chỉ khi mọi `package.json` chốt multer dùng busboy 1.x).
- Thành viên `path-traversal-js-v0.3` (đặc tả `profiles/path-traversal-js-v0.3/FILTER.md`): phát hiện như v0.2, thêm
  lượt `codeql-evidence-path-traversal` trên cùng database (180 giây, chỉ khi phát hiện hoàn tất). Quy tắc G6
  (`backend/app/triage/path_evidence.py`): gạn một đơn vị `js/path-injection` chỉ khi hai lượt hoàn tất, truy vấn
  đối chứng và bằng chứng báo **đúng vùng** của đơn vị, và mọi vị trí khác trong cùng lời gọi cũng được chứng minh.
  Thiếu lời gọi liên quan, `js/zipslip`, lệch vùng hay bước lỗi: giữ, ghi lý do.
- Profile ghép `multi-cwe-v0.9` (`COMPOSITION.md`): `multi-cwe-v0.8` với thành viên JS CWE-22 thay bằng v0.3.
- Kiểm thử: 18 bộ kiểm thử của gói (`tests/check.py`: dạng chứng minh được và ca gần giống, 16 bộ đối kháng mỗi bộ
  một khiếm khuyết); `backend/tests/workflows/scans/test_path_evidence_rule.py` (đủ bằng chứng, thiếu bằng chứng,
  bằng chứng ở vùng khác, hai đối số của một lời gọi, lời gọi có `js/zipslip`, kết quả đối chứng không có lời gọi,
  bước bằng chứng thất bại/dở/hết giờ, lượt phát hiện dở, lượt Python và các nhóm khác giống `v0.8`, đi qua API, báo
  cáo và SARIF).

### 29.3 Dữ liệu phát triển

Bốn nguồn bổ sung, mỗi nguồn chốt và băm trước khi tải danh sách (`artifacts/cwe22js-eval/{upload,extra,multer,topic}/`),
chia phát triển/đánh giá theo mã băm của kho; phần dự trữ 20 kho của kiểm kê CWE-22 không được dùng. Nguồn advisory
cho rất ít mã tải lên (0, 5 và 2 ca phát triển); nguồn kho gắn chủ đề `multer` (lệch T1: kho có tệp đọc
`req.file(s)….path` và nhập `fs`) cho 9 kho có cảnh báo tải lên trong 15 kho. Tổng cộng 109 đơn vị CWE-22 JS ở 18 kho.

| Kho | Mục CWE-22 JS | G6 gạn | Nhãn của mục bị gạn |
|---|---:|---:|---|
| `mcphub` trước vá | 11 | 7 (giữ đúng 3 mục Có lỗi, cả hai cảnh báo ở dòng 116) | An toàn |
| `mcphub` sau vá | 8 | 8 | An toàn |
| `SayanSaha2003/careerpilot-ai` | 4 | 4 | An toàn (phiên điều phối, sau khi đã thấy quyết định) |
| `alibia-phanuel/Integrate-Whatsapp-API-with-Node.js` | 3 | 2 | An toàn (như trên) |
| 15 kho khác có cảnh báo | 83 | 0 | — |

**21 mục, 3 phép kiểm độc lập, 3 kho**, 0 gạn nhầm: đạt ngưỡng của đợt (ít nhất 3 phép kiểm độc lập ở 2 kho) và tiêu
chí cũ. `SayanSaha` chỉ được chứng minh sau khi kho này làm lộ một lỗi của gói (phần neo trong phép nối lồng nhau).
Rà soát âm thanh trước khi khóa tìm ra một lỗ thật: busboy 0.2/0.3 giữ `\` sau `/` trong tên tệp của máy khách
(dấu phân cách trên Windows); gói chỉ nhận tên thô khi multer khai báo dùng busboy 1.x.

### 29.4 Khóa và giao thức đo

`artifacts/cwe22js-eval/rule/PROTOCOL-G6.md`, băm vào `LOCK-G6.json` lúc **2026-11-18T11:03:19Z**, image worker
`security-triage-worker:v09-measure` (`sha256:c6c0e856…`), trước khi dựng ca hay đọc mã của tập dự trữ:

- Tập A: phần dự trữ 20 kho của kiểm kê CWE-22, dựng ca theo đúng quy tắc của kiểm kê (`build_reserve.py`): 15 ca,
  30 snapshot. 5 kho không có ca: `backstage/backstage` (kho lưu trữ vượt giới hạn của ứng dụng), `pionxzh/wakaru` và
  `retirejs/retire.js` (bản sửa không đổi tệp JS/TS đủ điều kiện), `avwo/whistle` (434 dòng sửa, quá 400),
  `andrepolischuk/servst` (kho không còn). Tập B (phần đánh giá của nguồn chủ đề `multer`, lệch T1) chỉ
  mở nếu G6 gạn ở ít hơn 2 kho của A.
- Mỗi snapshot một lượt quét qua API, lần lượt; ba mức trên cùng đầu ra (CodeQL riêng, sau gộp, sau gạn); thời gian
  của lượt phát hiện và lượt bằng chứng.
- Nhãn mọi đơn vị do người rà độc lập ngoài phiên điều phối gán, phiếu không có quyết định của hệ thống; có mẫu trả
  lời cho người rà là con người.
- Bật mặc định chỉ khi gạn đúng ở ít nhất 2 phép kiểm độc lập thuộc 2 kho khác nhau và 0 đơn vị Có lỗi hoặc Chưa xác
  định bị gạn trên mọi tập đã đo.

### 29.5 Kết quả đo

Một lượt quét mỗi snapshot qua API, image `v09-measure`, lần lượt. Nhãn: bốn người rà AI độc lập (tác nhân phụ
ngoài phiên điều phối, chỉ nhận gói rà mù và mã nguồn của snapshot), mỗi đơn vị một nhãn
(`experiments/evaluation/cwe22js-g6-v0.9/answers/`). Chấm bằng `score_g6.py`.

| | Tập A: dự trữ CWE-22 | Tập B: bổ sung (chủ đề `multer`, T1) |
|---|---:|---:|
| Snapshot trong bảng chính | 30 (15 ca × 2) | 29 (1 lượt chạy dở ngoài bảng) |
| CodeQL riêng (cảnh báo CWE-22 JS) | 26 | 153 |
| Sau gộp (mục rà) | 26 | 153 |
| Sau gạn (mục rà) | 26 | **69** |
| Bị gạn | 0 | 84 |
| Gạn đúng (nhãn An toàn): mục / phép kiểm độc lập / kho | 0 / 0 / 0 | **84 / 3 / 6** |
| Gạn nhầm (Có lỗi hoặc Chưa xác định) | 0 | **0** |
| Có lỗi được giữ | 23/23 | 22/22 |
| Chưa xác định được giữ | — | 2/2 |
| An toàn còn trong danh sách rà | 3 | 45 |
| Lượt `codeql-evidence-path-traversal`, trung vị (tổng) | 5,9 s (237,5 s) | 5,6 s (161,8 s) |
| Lượt `codeql-path-traversal`, trung vị | 6,0 s | 5,3 s |

- **Tập A.** Kho của tập dự trữ không có cảnh báo nào từ tệp tải lên (`FUXA` 10+10 đơn vị, `openhop` 3+3). G6 không gạn
  gì, nên theo giao thức (G6 gạn ở ít hơn 2 kho của A) tập B được mở, trước mọi nhãn. 12/30 lượt quét `partial` vì nhóm
  khác; cả hai lượt CWE-22 JS đều hoàn tất ở 30/30.
- **Tập B.** 84 mục bị gạn ở 6 kho, đều An toàn. Ba chữ ký cấu hình (cách đếm đã khóa): `dest: S` (4 kho:
  `BelkacemYerfa`, `DoctorPok42`, `munashex`, `SoyebAhmed5`), thư mục hằng + tên `Date.now() + S + originalname`
  (`SaminKirigaya`), thư mục hằng + tên mẫu chuỗi (`AdityaBVerma`, `` `${Date.now()}-${file.originalname}` ``). Theo
  **dạng** (đọc chặt hơn), hai chữ ký cuối là một dạng, nên còn **2 dạng ở 6 kho**; cả hai dạng đã gặp ở dữ liệu phát
  triển (`alibia`, `SayanSaha`), nên B xác nhận chúng trên kho mới, không thêm dạng mới. 75/84 mục thuộc hai kho
  (`SaminKirigaya` 41, `AdityaBVerma` 34); người rà ghi 9 mục của `SaminKirigaya` nằm trong nhánh không bao giờ chạy.
  Lượt chạy dở: `Budilovska/image-board` (lượt phát hiện `partial`, lượt bằng chứng không chạy, 2 đơn vị giữ).
- **Ca giữ đúng nhờ điều kiện phiên bản.** `brandonktran/cinemago` (multer 1.4.2, người rà: Có lỗi vì `\` trên Windows)
  và `luizwhite/gostack-gofinances-backend` (multer 1.4.2, Chưa xác định) không bị gạn.
- **Thời gian.** Trung vị ở trên là khi worker đã biên dịch truy vấn; lượt đầu sau khi khởi động worker mất 57–88 s.
- **Kiểm trên stack thật.** `mcphub` qua API: trước vá 7 gạn, 4 giữ (cả hai cảnh báo ở dòng 116), sau vá 8 gạn;
  SARIF xuất ra giữ 11/11 cảnh báo gốc, 7 có `suppressions` và `filterRule`. Đầu vào hỗn hợp `pygoat` với `v0.8` và
  `v0.9`: 16 ứng viên và 26 kết quả SARIF trùng nhau, mọi nhóm khác và lượt Python CWE-22 giống hệt. E2e trên stack đầy
  đủ: tạo lượt `v0.9` từ form, báo cáo hiện mục đã gạn, SARIF tải về có 3/3 cảnh báo (2 mang `G6_JS_SERVER_CHOSEN_PATH`).

### 29.6 Quyết định

Ngưỡng đã khóa đạt **trên tập B**: gạn đúng ở 3 phép kiểm độc lập (2 theo dạng) thuộc 6 kho, 0 gạn nhầm trên A và B,
mọi Có lỗi và Chưa xác định được giữ. Trên tập dự trữ, G6 không có ca nào để gạn: mức áp dụng trên advisory CWE-22 là 0.
Theo giao thức, G6 đủ điều kiện được **đề xuất** bật mặc định. Vì tiêu chí của chủ đề án nêu "trên tập dự trữ" còn
mục tiêu cho phép tập bổ sung, quyết định được hỏi riêng; chủ đề án chọn **bật** (18/11). Mặc định của form là
`multi-cwe-v0.9`, `multi-cwe-v0.8` đứng ngay sau; mặc định của API không đổi (`command-injection-v0.1`), job CI
`scan-parity` vẫn truyền rõ `multi-cwe-v0.8`. Sau khi đổi: `npm run check` 88/88; Playwright trên stack đầy đủ, lượt
`v0.9` tạo bằng mặc định của form và lượt `v0.8` chọn rõ trong form, 2 đạt (2 bỏ qua do thiếu biến môi trường của
lượt hỗn hợp).

### 29.7 Dùng lại gì từ CWE-78, phải làm riêng gì

- **Dùng lại:** khung "truy vấn đối chứng + truy vấn bằng chứng" của G5, so khớp đúng vùng, bản chép của chứng minh
  chặn-khi-không-giải-thích-được (biến, hàm đóng, mảng, các rào chống thay built-in), luật "chạy dở thì giữ", cách lưu
  quyết định và bằng chứng, lượt chạy trên database chung, giao thức đo hai lần chốt.
- **Phải làm riêng:** lá đường dẫn (`path.*`, thư mục do máy chủ chọn), điều kiện toàn database về multer (thư mục, tên
  một đoạn có neo, `preservePath`, middleware khác, phiên bản busboy), quy tắc gạn hai đối số của một lời gọi cùng nhau,
  lượt bằng chứng cho một thành viên phát hiện của hồ sơ ghép.

### 29.8 Giới hạn

- Tập B **chọn theo cơ chế** (kho gắn chủ đề `multer`, có tệp đọc `req.file(s)….path` và nhập `fs`): nó đo độ đúng nơi
  G6 áp dụng, không đo mức phổ biến. Phần lớn là ứng dụng mẫu và bài tập.
- Nhãn do trợ lý AI cùng họ mô hình với phiên điều phối gán, mỗi đơn vị một nhãn; phiếu đưa cho người rà các sự kiện về
  multer và busboy mà quy tắc dựa vào. Một người rà (R4) tìm `preservePath` trên cả thư mục cây mã, rộng hơn lô được
  giao (chỉ ra tên tệp, không có kết quả). Hai người rà gán khác nhau cho cùng một dạng multer 1.4.2 (Có lỗi và Chưa xác
  định); cả hai đơn vị đều được giữ. Có mẫu `answers.json` trống cho người rà là con người.
- Điều kiện multer áp cho cả database; một cấu hình không đọc được tắt mọi chứng minh. Mô-đun cấu hình
  (`config.uploadPath`) và tham số của hàm xuất ra không được theo.
- Đo một lần, một máy; 12 lượt của A và 3 lượt của B `partial` vì nhóm khác.

### 29.9 Lệnh và đầu ra

- Gói và kiểm thử: `rules/codeql/path-traversal-evidence-js-v0.1/` (`tests/check.py`, 18 bộ).
- Hồ sơ: `profiles/path-traversal-js-v0.3/`, `profiles/multi-cwe-v0.9/` (`make_v09_profiles.py` trong phiên).
- Backend: `backend/app/triage/path_evidence.py`, `backend/tests/workflows/scans/test_path_evidence_rule.py`.
- Bộ hiện vật: `experiments/evaluation/cwe22js-g6-v0.9/` (README); dựng lại bảng 29.5 bằng `score_g6.py`.

## 30. Thí điểm CWE-1471 trên JavaScript/TypeScript: đối chiếu hai bước đọc cùng `Content-Type`, `multi-cwe-v0.10` (2026-11-18)

**Câu hỏi:** đối chiếu bằng chứng giữa hai bước xử lý cùng một đầu vào có giúp pipeline chỉ ra đúng một ca
CWE-1471 (Insufficiently Controlled Parser Differential, con của CWE-436) mà CodeQL và Semgrep chạy riêng bỏ sót hay
không. Chỉ dùng phân tích tĩnh và bản vá công khai; không chạy mã của dự án được quét. Đầu ra ở
`artifacts/cwe1471-eval/`, bản chép không chứa mã bên thứ ba ở
[experiments/evaluation/cwe1471-js-v0.10/](../../experiments/evaluation/cwe1471-js-v0.10/README.md).

### 30.1 Ca phát triển và giao thức

- **Hono, GHSA-4h7h-rv7c-7m2v (CVE-2026-126356), CWE-20 và CWE-1471.** `validator('form')` so toàn bộ giá trị
  `Content-Type` với một regex chặt; một tham số hợp lệ khác `boundary` hay khoảng trắng thừa sau `;` làm phép so
  thất bại, middleware bỏ đọc body và đưa `{}` cho hàm kiểm tra, trong khi `c.req.parseBody()` trong handler vẫn đọc
  đủ trường. Cặp snapshot: `34f90432` (cha của commit vá) và `d88fab37` (commit vá, đổi một dòng `multipartRegex`).
- **Hai bước đọc cùng một đầu vào** (đọc ở snapshot trước vá): cổng `src/validator/validator.ts` (regex, `break` khi
  không khớp, rồi vẫn gọi hàm kiểm tra) và bộ đọc `src/utils/body.ts` (`split(';')[0].trim().toLowerCase()`).
- **Giao thức** `PROTOCOL-CWE1471.md` băm lúc 15:18:49Z, trước mọi lượt quét: điều kiện trúng (chỉ vào cổng và nêu
  đúng cơ chế), lớp của advisory (A1 thêm tham số, A2 khoảng trắng sau `;`), chiều được tính (cổng không nhận, bộ đọc
  nhận), cột "chưa xác nhận" cho các lớp khác, bỏ sót chỉ khi lượt hoàn tất, tập giá trị thử sinh từ ngữ pháp
  `media-type` của RFC 9110 (22 giá trị cho mỗi loại media, lớp A0, A1, A2, U1–U5, M1) và tiêu chí chọn tập giữ lại.
- **Ghim:** tệp nén codeload theo sha256; CodeQL 2.27.1 (`codeql/javascript-queries` 2.4.6); Semgrep CE 1.178.0 với
  205 tệp luật `javascript/` và `typescript/` của `semgrep-rules@a84ff9cc` (`tools/rules-js.json`); image worker.

### 30.2 Đối chứng: CodeQL, Semgrep, pipeline v0.9

| Cấu hình | Trước vá: mục rà | Trúng | Sau vá: mục rà | Trạng thái | Thời gian |
|---|---:|---|---:|---|---|
| C: CodeQL (`security-extended` ∪ `security-and-quality`) | 86 | không (0 cảnh báo ở hai tệp) | 86 | hoàn tất | tạo database 34 s, phân tích 18 s + 9 s |
| S: Semgrep (205 tệp luật JS/TS) | 653 | không | 653 | hoàn tất; 8 lỗi phân tích một phần, ở `body.ts` chỉ dòng 95–99 | 62 s |
| C∪S | 739 | không | 739 | | |
| V: `multi-cwe-v0.9` qua API | 0 | không bao phủ | 0 | `partial` (lượt Semgrep SQL và bước bằng chứng Semgrep của CWE-78 dở; mọi lượt CodeQL hoàn tất) | 100 s |

- S có hai cảnh báo `detect-redos` ở `validator.ts:95` và `:108` (regex JSON và urlencoded): cơ chế khác, không tính
  trúng. Không công cụ nào xét hai bước của cùng gói đọc cùng một giá trị.

### 30.3 Phần bổ sung: truy vấn Q và quy tắc G7

- **Gói** `rules/codeql/parser-differential-js-v0.1` (README): `MediaTypeDecision.qll` nhận các `if` quyết định trên
  giá trị `Content-Type` của request (regex `test`/`match`, `===`, `startsWith`, `includes`… qua `split`, `[n]`,
  `trim`, `toLowerCase`…), phân vai *cổng* (bỏ qua đọc và kiểm khi không nhận ra; hoặc từ chối khi nhận ra) và *bộ đọc*
  (đọc body khi nhận ra), ghép cổng với bộ đọc cùng package (cùng `package.json` gần nhất, không phải tệp kiểm thử)
  nêu cùng loại media. Truy vấn `st/cwe-1471-js/interpretation-pair` báo **một kết quả cho mỗi cổng**, thông điệp mô tả
  điều kiện của cổng và của mọi bộ đọc. Bộ kiểm thử `tests/check.py`: 2 bộ, 13 ca có nhãn ghi trong tệp trước lần chạy
  đầu, đạt.
- **Quy tắc G7** (`backend/app/triage/parser_differential.py`): đánh giá hai điều kiện trên tập giá trị thử. Có giá trị
  cổng không nhận mà bộ đọc nhận → giữ (`interpreters_disagree`), lý do nêu vị trí cổng, vị trí bộ đọc, giá trị và lớp;
  bằng chứng có cấu trúc ở `adjudication.examined.crosscheck`. Mọi giá trị đánh giá được và không có giá trị như vậy →
  gạn (`F7_INTERPRETATIONS_AGREE`). Regex ngoài mô hình (cờ khác `i`, nhóm có tên, lookbehind…) hay phép thử khác ngoài
  header nằm sai chỗ → giữ (`crosscheck_undetermined`). Lượt chưa hoàn tất → giữ.
- **Hồ sơ:** thành viên `parser-differential-js-v0.1` (nhóm `parser-differential`, CWE-1471, `detection` schema 1 với
  khối `crosscheck` và gói truy vấn của dự án `codeql_query_pack`) và hồ sơ ghép thử nghiệm `multi-cwe-v0.10` =
  `multi-cwe-v0.9` + thành viên đó. Lượt `codeql-parser-differential` (180 s) trên database dùng chung; thời gian tối
  đa 14 520 s, giới hạn mềm nâng từ 14 400 lên 14 700 s, giới hạn cứng 16 200 s, dưới thời gian hiển thị lại 18 000 s.
  Form vẫn mặc định `multi-cwe-v0.9`; `v0.10` đứng sau `v0.8`.
- **Định nghĩa Q và P và khóa:** `DESIGN-QP.md`; `LOCK-CWE1471.json` lúc 16:10:44Z (59 tệp, image
  `security-triage-worker:v010-dev`, `b4ffe1d850bc`), trước khi giải nén tập giữ lại.

### 30.4 Bốn cấu hình trên Hono (bảng chính, chấm theo cách đã khóa)

| Cấu hình | Trước vá (`34f90432`) | Sau vá (`d88fab37`) |
|---|---|---|
| C, S, C∪S | 86, 653, 739 mục; không trúng | như trước vá; không trúng |
| V | 0 mục; không bao phủ | 0 mục |
| Q: truy vấn mới chạy riêng | 2 mục (cổng validator, cổng CSRF); trúng vị trí, không nêu cơ chế | 2 mục, cùng hai cổng |
| P: `multi-cwe-v0.10` | 1 mục rà: cổng validator, **8 giá trị chứng minh lớp A1/A2** cho `multipart/form-data` (trúng); cổng CSRF gạn | 1 mục rà: cổng validator, **0 giá trị lớp A1/A2** (không phải cảnh báo sai), 40 giá trị ở lớp khác (chưa xác nhận); cổng CSRF gạn |
| Đối chứng: phép đối chiếu luôn "nhất quán" | 0 mục: bỏ sót | 0 mục |
| Đối chứng: luôn "không nhất quán" | 2 mục (bằng Q) | 2 mục |

- **Ghi công:** truy vấn Q tìm ra cổng và bộ đọc (trúng vị trí ở cả hai snapshot) và không phân biệt hai snapshot. P giữ
  **cùng một mục** ở cổng validator trên cả hai snapshot; điều khác nhau là lớp của giá trị chứng minh: chỉ ở trước vá có
  giá trị thuộc lớp của advisory. Phần phân biệt đó, và giá trị chứng minh, đến từ phép đối chiếu; hai đối chứng một phía
  cho thấy nó không đến từ cách đếm. Phép đối chiếu không làm mục rời danh sách rà ở sau vá; và vì GHSA-92p4 (30.7) cho
  thấy `d88fab37` vẫn còn lỗ, snapshot đó không phải một mẫu âm sạch.
- **Chi phí:** P thêm 1 mục rà mỗi snapshot so với V (0 → 1); Q có 2 mục, P gạn cổng CSRF còn 1. Lượt
  `codeql-parser-differential` 5,6 s khi worker đã biên dịch truy vấn, 19,8 s ở lượt đầu sau khi khởi động; giây đồng
  hồ của lượt quét: V 100,5 s, P 112,5 s (lượt P đầu tiên 510 s vì biên dịch lại mọi truy vấn).

#### Bảng đầy đủ: mọi cấu hình trên mọi snapshot

Dựng bằng `tools/table_cwe1471.py` từ các tệp chấm (`score-hono.json`, `score-fastify.json` của script đã khóa;
`score-addendum-92p4.json`, `score-qwik.json` của các script viết trước khi chạy ca tương ứng). "Trúng" theo mục 3 của giao
thức; "sai": mục ở cổng còn giá trị lớp của advisory sau vá. V không có nhóm cho CWE-1471 nên chỉ được ghi là không bao phủ
(4 mục của V trên Qwik thuộc nhóm CWE-78 và CWE-79).

| Ca | Snapshot | C: mục / trúng | S: mục / trúng | C∪S: mục / trúng | V: mục | Q: mục / vị trí / trúng | P: mục rà (nhóm mới: rà + gạn) / trúng / sai | P: giá trị lớp advisory |
|---|---|---|---|---|---|---|---|---|
| Hono GHSA-4h7h (phát triển; lớp A1, A2) | pre 34f90432 | 86 / không | 653 / không | 739 / không | 0 (không bao phủ) | 2 / có / không | 1 (1 + 1) / có / không | 8 |
| Hono GHSA-4h7h (phát triển; lớp A1, A2) | post d88fab37 | 86 / không | 653 / không | 739 / không | 0 (không bao phủ) | 2 / có / không | 1 (1 + 1) / không / không | 0 |
| Fastify GHSA-247c (giữ lại; lớp ngoài tập thử) | pre b06a196b | 149 / không | 62 / không | 211 / không | 0 (không bao phủ) | 0 / không / không | 0 (0 + 0) / không / không | 0 |
| Fastify GHSA-247c (giữ lại; lớp ngoài tập thử) | post 3ce3ae67 | 149 / không | 62 / không | 211 / không | 0 (không bao phủ) | 0 / không / không | 0 (0 + 0) / không / không | 0 |
| Hono GHSA-92p4 (bổ sung; lớp U1, U2, U4) | pre 61f7c59e | 86 / không | 675 / không | 761 / không | 0 (không bao phủ) | 2 / có / không | 1 (1 + 1) / có / không | 24 |
| Hono GHSA-92p4 (bổ sung; lớp U1, U2, U4) | post b0af6bb | 86 / không | 673 / không | 759 / không | 0 (không bao phủ) | 1 / không / không | 0 (0 + 1) / không / không | 0 |
| Qwik GHSA-r666 (giữ lại bổ sung; lớp M1) | pre 5f65bae2 | 159 / không | 2070 / không | 2229 / không | 4 (không bao phủ) | 0 / không / không | 4 (0 + 0) / không / không | 0 |
| Qwik GHSA-r666 (giữ lại bổ sung; lớp M1) | post eebf610e | 159 / không | 2070 / không | 2229 / không | 4 (không bao phủ) | 0 / không / không | 4 (0 + 0) / không / không | 0 |

| Ca | Snapshot | Trạng thái C / S / V / P | Thời gian (s): C (tạo + 2 suite) / S / V / P / lượt Q trong P |
|---|---|---|---|
| Hono GHSA-4h7h (phát triển; lớp A1, A2) | pre 34f90432 | completed / completed / partial / partial | 61 / 62 / 100.4 / 510.2 / 19.8 |
| Hono GHSA-4h7h (phát triển; lớp A1, A2) | post d88fab37 | completed / completed / partial / partial | 61 / 61 / 100.5 / 112.5 / 5.6 |
| Fastify GHSA-247c (giữ lại; lớp ngoài tập thử) | pre b06a196b | completed / completed / partial / partial | 40 / 13 / 88.5 / 100.5 / 4.8 |
| Fastify GHSA-247c (giữ lại; lớp ngoài tập thử) | post 3ce3ae67 | completed / completed / partial / partial | 39 / 12 / 88.4 / 100.5 / 4.9 |
| Hono GHSA-92p4 (bổ sung; lớp U1, U2, U4) | pre 61f7c59e | completed / completed / partial / partial | 66 / 66 / 100.5 / 112.6 / 5.7 |
| Hono GHSA-92p4 (bổ sung; lớp U1, U2, U4) | post b0af6bb | completed / completed / partial / partial | 65 / 67 / 100.5 / 112.5 / 5.7 |
| Qwik GHSA-r666 (giữ lại bổ sung; lớp M1) | pre 5f65bae2 | completed / completed / partial / partial | 205 / 312 / 136.9 / 136.7 / 5.1 |
| Qwik GHSA-r666 (giữ lại bổ sung; lớp M1) | post eebf610e | completed / completed / partial / partial | 205 / 308 / 136.6 / 136.8 / 5.2 |

#### Mọi cảnh báo của CodeQL và Semgrep ở các tệp tham gia cơ chế

Tệp của bước kiểm tra, các bộ đọc và hàm chúng gọi, đọc từ mã sau khi đo (`tools/related_alerts.py`). CodeQL không có cảnh
báo nào ở các tệp này trong cả bốn ca; mọi cảnh báo của Semgrep có cơ chế khác.

| Ca | Snapshot | Công cụ | Rule | CWE | Vị trí | Đối chiếu cơ chế |
|---|---|---|---|---|---|---|
| Hono GHSA-4h7h | pre | Semgrep | `detect-redos` | CWE-1333 | `src/validator/validator.ts:95` | ReDoS của một regex: cơ chế khác |
| Hono GHSA-4h7h | pre | Semgrep | `detect-redos` | CWE-1333 | `src/validator/validator.ts:108` | ReDoS của một regex: cơ chế khác |
| Hono GHSA-4h7h | pre | Semgrep | `prototype-pollution-loop` | CWE-915 | `src/utils/body.ts:256` | prototype pollution: cơ chế khác |
| Hono GHSA-4h7h | pre | Semgrep | `unsafe-dynamic-method` | CWE-94 | `src/request.ts:243` | gọi phương thức theo tên động: cơ chế khác |
| Hono GHSA-4h7h | pre | Semgrep | `unsafe-dynamic-method` | CWE-94 | `src/request.ts:494` | gọi phương thức theo tên động: cơ chế khác |
| Hono GHSA-4h7h | post | Semgrep | `detect-redos` | CWE-1333 | `src/validator/validator.ts:95` | ReDoS của một regex: cơ chế khác |
| Hono GHSA-4h7h | post | Semgrep | `detect-redos` | CWE-1333 | `src/validator/validator.ts:108` | ReDoS của một regex: cơ chế khác |
| Hono GHSA-4h7h | post | Semgrep | `detect-redos` | CWE-1333 | `src/validator/validator.ts:108` | ReDoS của một regex: cơ chế khác |
| Hono GHSA-4h7h | post | Semgrep | `prototype-pollution-loop` | CWE-915 | `src/utils/body.ts:256` | prototype pollution: cơ chế khác |
| Hono GHSA-4h7h | post | Semgrep | `unsafe-dynamic-method` | CWE-94 | `src/request.ts:243` | gọi phương thức theo tên động: cơ chế khác |
| Hono GHSA-4h7h | post | Semgrep | `unsafe-dynamic-method` | CWE-94 | `src/request.ts:494` | gọi phương thức theo tên động: cơ chế khác |
| Fastify GHSA-247c | pre | Semgrep | `useless-assignment` |  | `lib/content-type-parser.js:3` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | pre | Semgrep | `useless-assignment` |  | `lib/content-type-parser.js:4` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | pre | Semgrep | `useless-assignment` |  | `lib/content-type-parser.js:7` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | pre | Semgrep | `useless-assignment` |  | `lib/content-type-parser.js:18` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | pre | Semgrep | `useless-assignment` |  | `lib/handle-request.js:6` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | pre | Semgrep | `useless-assignment` |  | `lib/handle-request.js:7` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | pre | Semgrep | `useless-assignment` |  | `lib/handle-request.js:8` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | pre | Semgrep | `useless-assignment` |  | `lib/handle-request.js:9` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | pre | Semgrep | `useless-assignment` |  | `lib/validation.js:12` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | post | Semgrep | `useless-assignment` |  | `lib/content-type-parser.js:3` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | post | Semgrep | `useless-assignment` |  | `lib/content-type-parser.js:4` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | post | Semgrep | `useless-assignment` |  | `lib/content-type-parser.js:7` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | post | Semgrep | `useless-assignment` |  | `lib/content-type-parser.js:18` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | post | Semgrep | `useless-assignment` |  | `lib/handle-request.js:6` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | post | Semgrep | `useless-assignment` |  | `lib/handle-request.js:7` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | post | Semgrep | `useless-assignment` |  | `lib/handle-request.js:8` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | post | Semgrep | `useless-assignment` |  | `lib/handle-request.js:9` | phép gán thừa: cơ chế khác |
| Fastify GHSA-247c | post | Semgrep | `useless-assignment` |  | `lib/validation.js:12` | phép gán thừa: cơ chế khác |
| Hono GHSA-92p4 | pre | Semgrep | `detect-redos` | CWE-1333 | `src/validator/validator.ts:95` | ReDoS của một regex: cơ chế khác |
| Hono GHSA-92p4 | pre | Semgrep | `detect-redos` | CWE-1333 | `src/validator/validator.ts:108` | ReDoS của một regex: cơ chế khác |
| Hono GHSA-92p4 | pre | Semgrep | `detect-redos` | CWE-1333 | `src/validator/validator.ts:108` | ReDoS của một regex: cơ chế khác |
| Hono GHSA-92p4 | pre | Semgrep | `prototype-pollution-loop` | CWE-915 | `src/utils/body.ts:256` | prototype pollution: cơ chế khác |
| Hono GHSA-92p4 | pre | Semgrep | `unsafe-dynamic-method` | CWE-94 | `src/request.ts:243` | gọi phương thức theo tên động: cơ chế khác |
| Hono GHSA-92p4 | pre | Semgrep | `unsafe-dynamic-method` | CWE-94 | `src/request.ts:494` | gọi phương thức theo tên động: cơ chế khác |
| Hono GHSA-92p4 | post | Semgrep | `prototype-pollution-loop` | CWE-915 | `src/utils/body.ts:256` | prototype pollution: cơ chế khác |
| Hono GHSA-92p4 | post | Semgrep | `unsafe-dynamic-method` | CWE-94 | `src/request.ts:243` | gọi phương thức theo tên động: cơ chế khác |
| Hono GHSA-92p4 | post | Semgrep | `unsafe-dynamic-method` | CWE-94 | `src/request.ts:494` | gọi phương thức theo tên động: cơ chế khác |
| Qwik GHSA-r666 | pre | Semgrep | `prototype-pollution-loop` | CWE-915 | `packages/qwik-city/src/middleware/request-handler/request-event.ts:445` | prototype pollution: cơ chế khác |
| Qwik GHSA-r666 | pre | Semgrep | `unsafe-dynamic-method` | CWE-94 | `packages/qwik-city/src/middleware/request-handler/request-event.ts:79` | gọi phương thức theo tên động: cơ chế khác |
| Qwik GHSA-r666 | post | Semgrep | `prototype-pollution-loop` | CWE-915 | `packages/qwik-city/src/middleware/request-handler/request-event.ts:445` | prototype pollution: cơ chế khác |
| Qwik GHSA-r666 | post | Semgrep | `unsafe-dynamic-method` | CWE-94 | `packages/qwik-city/src/middleware/request-handler/request-event.ts:79` | gọi phương thức theo tên động: cơ chế khác |

#### Ghi công theo định nghĩa trúng đã khóa

| Cấu hình (snapshot trước vá `34f90432`; `61f7c59e` trong ngoặc) | Mục ở cổng của advisory | Giá trị chứng minh lớp của advisory | Trúng theo định nghĩa đã khóa |
|---|---|---|---|
| C, S, C∪S (lượt hoàn tất) | không | không | không: bỏ sót |
| V `multi-cwe-v0.9` | không | không | không bao phủ |
| Q: truy vấn mới chạy riêng | có (`validator.ts:107`) | không | không: chỉ trúng vị trí |
| Đối chứng: Q + đối chiếu luôn "không nhất quán" | có | không | không |
| Đối chứng: Q + đối chiếu luôn "nhất quán" | không (bị gạn) | không | không |
| P: Q + G7 (`multi-cwe-v0.10`) | có, kèm bộ đọc `body.ts:111` và `method-override/index.ts:74`, `:92` | 8 (24) | **có** |

- **Định nghĩa trúng đã khóa** (giao thức mục 3): mục chỉ vào cổng **và** nêu cơ chế bằng giá trị chứng minh thuộc lớp
  của advisory. Theo định nghĩa đó, trên hai snapshot thật trước vá chỉ P trúng; C, S, C∪S bỏ sót với lượt hoàn tất, V
  không bao phủ, Q chỉ trúng vị trí.
- **Ghi công:** phần tăng thêm từ "trúng vị trí" của Q lên "trúng" chỉ xuất hiện khi có phép đối chiếu thật. Hai đối chứng
  một phía (cùng đầu ra của Q, phép đối chiếu thay bằng hằng) không cho trúng. Vậy việc tìm ra cổng thuộc về truy vấn Q; giá
  trị chứng minh cơ chế, tức phần phát hiện mà CodeQL và Semgrep chạy riêng không có, thuộc về bước đối chiếu.
- **Phép cắt bỏ trong pipeline thật** (`DEVIATIONS.md` D6, `ablation/`; đặc tả và manifest băm trước khi chạy): cùng hàm
  `scan_language_families` của worker, cùng image đã khóa, cùng snapshot; hai nhánh chỉ khác khối `crosscheck` của thành
  viên CWE-1471. Mọi lượt hoàn tất (44–72 s).

| Snapshot thật | Nhánh không đối chiếu: mục rà / cổng `validator.ts` / cổng CSRF / trúng | Nhánh có đối chiếu: mục rà / cổng `validator.ts` / cổng CSRF / trúng |
|---|---|---|
| `34f90432` (trước GHSA-4h7h) | 2 / giữ, không có giá trị chứng minh / giữ / không | 1 / giữ, giá trị A1, A2 / gạn / **có** |
| `d88fab37` (sau GHSA-4h7h) | 2 / giữ / giữ / không | 1 / giữ, không có giá trị A1, A2 / gạn / không |
| `61f7c59e` (trước GHSA-92p4) | 2 / giữ / giữ / không | 1 / giữ, giá trị U1, U2, U4 / gạn / **có** |
| `b0af6bb` (sau GHSA-92p4) | 1 / không nhận ra / giữ / không | 0 / không nhận ra / gạn / không |

- **Đọc bảng:** trong pipeline thật, chỉ nhánh có bước đối chiếu trúng (hai snapshot trước vá). Bỏ bước đó đi thì cổng
  vẫn được báo nhưng không còn giá trị chứng minh, nên không trúng. Bước đối chiếu cũng đưa cổng CSRF ra khỏi danh sách rà
  ở cả bốn snapshot (mục rà 2 → 1, và 1 → 0 ở `b0af6bb`). Ở `61f7c59e` và `b0af6bb`, các snapshot đã có bản vá GHSA-46wx
  của `csrf()`, không advisory nào nói cổng đó còn lỗi; đây vẫn là phán định của G7, không phải nhãn.
- **Chưa đo được:** lợi ích về độ chính xác **ở cổng của advisory** trên mã thật. Ở snapshot sau vá, phép đối chiếu không làm
  cổng đó rời danh sách rà: `d88fab37` vẫn còn lỗ theo GHSA-92p4, còn ở `b0af6bb` Q không nhận ra cổng mới.

### 30.5 Cảnh báo sai trên mẫu lành tính có nhãn

- **Bộ kiểm thử của gói** (nhãn là dấu trong tệp, viết trước lần chạy đầu): 2 cặp nhất quán → gạn cả 2 (0 cảnh báo
  sai); 5 ca không phải cặp (header phía response, header khác, loại media khác, hai package khác nhau, bộ đọc chỉ ở tệp
  kiểm thử) → 0 kết quả; 3 cặp không nhất quán → giữ; 3 ca ngoài mô hình → giữ, không đoán.
- **Mẫu mã thật** (`DEVIATIONS.md` D7, quy trình và nhãn theo hành vi ghi trước khi tải mã; 14 kho cố định: express,
  body-parser, koa, koa-body, @koa/bodyparser, h3, elysia, hapi, subtext, restify, polka, tinyhttp, itty-router,
  honojs/middleware, ở commit đầu nhánh mặc định): Q nhận ra 11 phép quyết định trên `Content-Type`, không ghép được cặp
  nào. Q và P đều có **0 mục ở cả 14 kho**: 0 cảnh báo sai, nhưng cũng không có trường hợp nào để G7 áp dụng. Lý do: bước
  kiểm tra và bộ đọc nêu loại media khác nhau hay nằm ở hai package của cùng monorepo (`honojs/middleware`:
  `conform-validator` với form, `mcp` với JSON), hoặc phép quyết định không nêu nguyên văn loại media (body-parser, hapi,
  subtext, h3 `query.ts`).
- **Mã thật (không có nhãn):** G7 thấy cổng CSRF của Hono (regex tiền tố, không phân biệt hoa thường) nhất quán với ba bộ
  đọc trên tập thử và gạn nó trên cả bốn snapshot Hono đã chạy. Đó là phán định của G7, không phải nhãn an toàn: hai
  snapshot của bảng chính có trước bản vá GHSA-46wx-v44x-9hh2 của `csrf()` (bỏ sót `text/ping`, một loại media không bộ
  đọc nào của gói đọc, nên nằm ngoài phạm vi của cặp). Cảnh báo sai chỉ được đếm trên mẫu có nhãn của bộ kiểm thử. Ca giữ
  lại Fastify: 0 mục.

### 30.6 Tập giữ lại: Fastify GHSA-247c-9743-5963 (CVE-2026-33806) và Qwik GHSA-r666-8gjf-4v5f

- **Chọn theo tiêu chí đã băm** (`heldout/SELECTION.md`): ba advisory Fastify cùng cơ chế, một ca mỗi kho, lấy advisory
  công bố gần nhất có một commit vá trong kho (`3ce3ae67`, đổi một dòng `lib/validation.js`); Parse Server
  GHSA-42ph-pf9q-cr72 bị loại (bước thứ hai không nằm trong gói). Rò rỉ trước khi có tiêu chí được ghi lại (tiêu đề và
  một chi tiết mã trong văn bản advisory).
- **Kết quả** (mỗi cấu hình một lần, sau khi khóa): C 149 mục, S 62, C∪S 211, V 0 (`partial`), Q 0, P 0 (`partial`)
  trên cả hai snapshot. Không cấu hình nào trúng. Q không nhận ra phép quyết định nào trên `Content-Type` trong Fastify:
  bước kiểm tra chọn schema bằng cách tra bảng theo loại media đã chuẩn hóa, không phải một `if` (giới hạn đã ghi ở
  README của gói trước khi khóa); và lớp của advisory (khoảng trắng đầu giá trị) nằm ngoài tập giá trị thử.
- Đọc mã sau khi đo: bước kiểm tra là `getEssenceMediaType(request.headers['content-type'])` (một lời gọi hàm), rồi tra `context[bodySchema][contentType]` và `if (contentSchema)`; bước phân tích là `new ContentType(ctHeader)` với `contentType.isValid`. Cả hai đều qua hàm hay lớp trung gian, nên Q không nhận ra phép quyết định nào.
- Cảnh báo liên quan của C và S: C không có ở hai tệp; S có `useless-assignment` ở `lib/validation.js:12` (cơ chế khác).
  Mọi lượt C, S và lượt `codeql-parser-differential` hoàn tất; Semgrep quét cả hai tệp.
- **Ca giữ lại bổ sung, Qwik GHSA-r666-8gjf-4v5f** (`DEVIATIONS.md` D5; chọn theo tiêu chí mục 7 sau khi tìm có hệ thống
  trong 652 advisory npm, cách chấm băm lúc 17:17:00Z trước khi tải mã; `heldout2/SELECTION.md`): trước vá `5f65bae2`, sau
  vá `eebf610e`. C 159 mục, S 2070, V 4 (nhóm CWE-78 và CWE-79), Q 0, P 4 (bằng V) trên cả hai snapshot; mọi lượt hoàn
  tất trừ V, P `partial` vì nhóm SQL. Không cấu hình nào trúng. Đọc mã sau khi đo: `checkCSRF` gọi `isContentType(headers,
  ...)`, hàm này mới đọc header (`split(/;/, 1)[0].trim()`), rồi `if (isForm)`; Q nhận ra 9 phép quyết định khác trong
  gói nhưng không nhận ra bước kiểm tra này. Ứng viên bị loại và lý do: `heldout2/SELECTION.md`.

### 30.7 Phụ lục: advisory thứ hai của Hono (sau khi khóa)

- Sau khi khóa, đọc mã hiện hành của Hono thấy **GHSA-92p4-j3wq-jmqx** (công bố 2026-11-11, vá ở 4.13.18, commit
  `b0af6bb`): "incomplete fix for GHSA-4h7h-rv7c-7m2v". Advisory nêu khoảng trắng trước `;`, `;` ở cuối, tên tham số có
  `_` (lớp U1, U2, U4), cho form và JSON. Bản vá cho bước kiểm tra dùng đúng cách chuẩn hóa của `parseBody()`
  (`DEVIATIONS.md` D1).
- **Đọc lại sau khi xem kết quả** (D3; bảng 30.4 giữ nguyên): mục P giữ ở `d88fab37` có 24 giá trị thuộc U1, U2, U4 cho
  cả `multipart/form-data` và `application/x-www-form-urlencoded`, kể cả với bộ đọc `parseBody`. Nghĩa là "chưa xác nhận"
  ở bảng chính chính là phần vá chưa đủ mà nhà bảo trì công bố sau đó.
- **Ca bổ sung cùng kho** (quy tắc chấm theo hành vi ghi lúc 16:22:49Z, trước khi chạy): `61f7c59e` → P giữ cổng
  validator với 24 giá trị U1/U2/U4 (trúng); `b0af6bb` → Q chỉ còn cổng CSRF, P 0 mục rà. Sự im lặng ở `b0af6bb` đến từ
  Q, không từ phép đối chiếu: cổng mới gọi hàm `getMediaType`, Q không theo lời gọi hàm nên không nhận ra cổng. C và S
  không trúng (S 675 và 673 mục). Nhánh `application/json` của GHSA-92p4: Q và P bỏ sót (bộ đọc `c.req.json()` nằm
  ngoài database, regex JSON không nêu loại media nguyên văn).
- Nghi vấn "bản vá chưa kín" (ghi chú của tác tử phụ) được ghi riêng ở `artifacts/cwe1471-eval/NOTE-HONO-RESIDUAL.md`:
  dạng đó đã được công bố và vá, nên không cần báo riêng; phiên làm việc không liên hệ nhà bảo trì.

### 30.8 Kết luận và điểm nghẽn

- **Ở mức một ca minh họa (Hono):** C và S chạy riêng, lượt hoàn tất, bỏ sót; v0.9 không bao phủ. Truy vấn mới tìm ra hai
  bước đọc cùng một đầu vào; **bước đối chiếu** cho giá trị chứng minh cụ thể và phân biệt hai snapshot theo lớp của
  advisory. Trên bản vá đầu, giá trị nó nêu là đúng các dạng của advisory công bố sau đó (đối chiếu sau khi xem, 30.7).
- **Đã chứng minh, trên hai snapshot thật trước vá (`34f90432`, `61f7c59e`):** chỉ pipeline có bước đối chiếu trúng theo
  định nghĩa đã khóa; hai đối chứng một phía cho thấy chính bước đối chiếu tạo ra phần đó (30.4).
- **Chưa chứng minh được:** không snapshot thật nào cho thấy chính phép đối chiếu làm cổng của advisory rời danh sách rà.
  Ở `d88fab37` mục vẫn được giữ (và cổng vẫn còn lỗ theo GHSA-92p4); ở `b0af6bb` sự im lặng đến từ Q.
- **Không tổng quát hóa được:** trên hai ca giữ lại ở hai kho khác (Fastify, Qwik), cả Q và P đều bỏ sót. Điểm nghẽn là
  **phía truy vấn**, và giống nhau ở cả ba nơi Q bỏ sót (Fastify, Qwik, `b0af6bb`): giữa chỗ đọc header và phép quyết
  định có một lời gọi hàm chuẩn hóa (`getEssenceMediaType`, `isContentType`, `getMediaType`), mà Q không theo; Fastify
  còn tra bảng theo loại media. Tập giá trị thử cũng không có khoảng trắng đầu giá trị (lớp của Fastify).
- **Để quyết định:** tiếp tục CWE-1471 cần mở rộng Q (theo lời gọi hàm chuẩn hóa, nhận tra bảng theo loại media) và tập
  thử, rồi một tập giữ lại mới (Fastify đã dùng); hoặc chuyển sang phương án dự phòng CWE-918 trong MCP. Đợt này không bật
  `multi-cwe-v0.10` làm mặc định.

**Khuyến nghị (theo mục 5 của mục tiêu: chưa có lợi ích tăng thêm ngoài một ca):** chuyển sang phương án dự phòng CWE-918
trong MCP, và giữ `multi-cwe-v0.10` làm hồ sơ thử nghiệm minh họa.

- **Điểm nghẽn đã đo:** truy vấn chỉ nhận phép quyết định viết thẳng trên giá trị header. Nó bỏ sót ở 2/2 ca giữ lại (Fastify,
  Qwik) và ở bản vá `b0af6bb` của Hono, cùng một lý do: header được đọc qua hàm chuẩn hóa. Trên 14 framework và
  middleware phổ biến, nó không ghép được cặp nào (0/14).
- **Mở rộng truy vấn chưa đánh giá được:** cho truy vấn theo lời gọi hàm chuẩn hóa và nhận tra bảng theo loại media có thể
  bao được Fastify và Qwik. Nhưng hai ca đó đã thành dữ liệu phát triển, và trong 652 advisory npm không còn ca nào đạt tiêu
  chí để làm tập giữ lại mới.
- **Phần dùng lại được nếu sau này quay lại CWE-1471:** cơ chế hồ sơ (gói truy vấn riêng của thành viên phát hiện, khối
  `crosscheck`), bộ đánh giá G7, tập giá trị thử và các bộ kiểm thử.

### 30.9 Lệnh và đầu ra

- Gói và kiểm thử: `rules/codeql/parser-differential-js-v0.1/` (`tests/check.py` trong image worker, `PYTHONPATH=/app`).
- Backend: `backend/app/triage/parser_differential.py`; `backend/tests/triage/test_parser_differential.py`,
  `backend/tests/workflows/scans/test_parser_differential_rule.py`.
- Hồ sơ: `profiles/parser-differential-js-v0.1/`, `profiles/multi-cwe-v0.10/`.
- Đối chứng: `tools/run_baseline.sh` (C, S trong image), `tools/run_pack.sh` (Q), `tools/run_v09.py` (V, P qua API),
  `tools/score_cwe1471.py` (bảng chính, đã khóa), `tools/score_addendum.py` (phụ lục), `tools/freeze_cwe1471.py check`.

### 30.10 Đoạn gửi giảng viên hướng dẫn

Trên ca phát triển Hono (GHSA-4h7h-rv7c-7m2v), CodeQL (hai suite) và Semgrep (205 luật JS/TS) chạy riêng, lượt hoàn tất,
không có cảnh báo nào đúng cơ chế; pipeline `multi-cwe-v0.9` không bao phủ CWE-1471. Truy vấn CodeQL mới của đề án tìm ra
đúng hai bước đọc cùng `Content-Type` (`validator('form')` và `parseBody`) nhưng không nêu cơ chế. Theo định nghĩa trúng đã
khóa (vị trí và cơ chế), chỉ pipeline có bước đối chiếu G7 trúng, trên hai snapshot thật trước vá; khi thay bước đối chiếu
bằng một hằng số, hay chạy cùng pipeline mà bỏ khối đối chiếu, thì không còn trúng (phép cắt bỏ trên bốn snapshot thật),
nên phần phát hiện tăng thêm thuộc về chính bước đối chiếu, còn việc tìm ra cổng thuộc về truy vấn; bước đối chiếu cũng đưa
cổng CSRF ra khỏi danh sách rà ở cả bốn snapshot. Lợi ích về độ chính xác chưa đo được: sau vá, mục vẫn được giữ, với các giá trị mà (đọc lại sau khi xem) là đúng
các dạng của advisory "incomplete fix" GHSA-92p4. Bằng chứng chỉ ở mức một ca minh họa: trên hai ca giữ lại ở kho khác
(Fastify GHSA-247c, Qwik GHSA-r666) không cấu hình nào trúng, vì bước kiểm tra đọc header qua một hàm chuẩn hóa mà truy vấn
không theo; nhánh JSON của GHSA-92p4 cũng bị bỏ sót. Điểm nghẽn nằm ở phía tìm hai bước. Cần chọn giữa mở rộng truy vấn (theo
lời gọi hàm chuẩn hóa, nhận tra bảng) kèm một tập giữ lại mới, và phương án dự phòng CWE-918 trong MCP.

## 31. SSRF đã công bố trên các dự án MCP độc lập: Security Triage so với CodeQL và Semgrep chạy riêng, `multi-cwe-v0.11` (2026-11-19)

**Câu hỏi:** trên nhiều kho MCP độc lập có advisory CWE-918 và bản vá công khai, Security Triage có phát hiện thêm ca so với CodeQL chạy riêng và Semgrep chạy riêng không. Đơn vị là kho (cụm quan hệ mã nguồn). Đầu ra ở `artifacts/cwe918-mcp-eval/` (chưa vào Git); báo cáo đầy đủ: `REPORT.md` trong thư mục đó.

Ngày 2026-11-19. Giao thức: `PROTOCOL-MCP-SSRF.md`, khóa lúc 08:04:00Z. Sai lệch: `DEVIATIONS.md` (D1–D5,
trước khi khóa) và `DEVIATIONS-2.md` (D6–D9, sau khi khóa, trước tập giữ lại). Khóa thành phần mới:
`LOCK-MCP-SSRF.json`.

### 31.1 Kiểm kê (bước 1)

**Nguồn.** GitHub Advisory Database, mọi advisory CWE-918, lấy ngày 2026-11-19:

| | Số advisory |
|---|---|
| pip, đã rà soát | 271 |
| npm, đã rà soát | 312 |
| chưa rà soát (mọi hệ) | 2 694 |
| **Tổng, khác nhau** | **3 275** |

**Liên quan MCP:**

- **106 advisory, 77 kho** khớp quy tắc tên hay tóm tắt: 86 theo tên gói hay tên kho, 20 theo tóm tắt; 48 đã rà
  soát, 58 chưa rà soát.
- **23 advisory chỉ nhắc MCP trong mô tả.** 17 được nhận là tính năng MCP, 6 bị loại; quyết định từng ca kèm lý do
  ở `resolve_patches.py`.
- Tổng **129 dòng** đi vào bước xác định bản vá. Sau quyết định từng ca, **123 advisory** là liên quan MCP.

**Bản vá đối chiếu được** (`resolve_patches.py` v2, quy tắc R1–R4; `patches.json`):

| Kết quả | Advisory | Kho |
|---|---|---|
| Có bản vá đối chiếu được | 62 | 41 |
| Không có bản vá | 59 | 54 |
| R1 mơ hồ (python-sdk: hai commit trên hai nhánh phát hành) | 1 | 1 |
| Không có kho công khai (Splunk) | 1 | – |
| Không phải tính năng MCP | 6 | – |

- Phần lớn advisory không có bản vá là advisory chưa rà soát: 51/72 không có bản vá (thêm 1 không có kho công
  khai), đa số từ VulDB với ghi chú "dự án chưa phản hồi". Ở advisory đã rà soát: 8/51 không có bản vá, 1 mơ hồ.
- Có bản vá: 42/51 advisory đã rà soát.

**Đối chiếu với 64 advisory CWE-918 của mục 27:**

- 9 advisory MCP nằm trong 64 advisory đó: 45gf, vv7q, 4ggg, 8q49, 2xhg, g5cg, 4mfg, 798p, 3xm7.
- 17 advisory MCP thuộc kho đã có ca ở mục 27.
- GHSA-3xm7 nằm ở mục 27 nhưng trên kho sai (`kysely`, do liên kết commit của advisory), xem D3.

**Một ca mỗi kho, theo cơ chế** (`build_cases.py`, `cases.json` v2):

| Vai trò | Kho |
|---|---|
| **G1**: tham số công cụ MCP → lời gọi gửi yêu cầu, không có phép kiểm đích trước bản vá | **12 cụm độc lập**: 10 kho mới, cùng meta-ads-mcp và ckan-mcp-server đã có đầu ra CWE-918 của dự án |
| Đối chứng ngoài G1 (G2 đầu vào HTTP, G4 nội dung bên ngoài, G5 cấu hình gateway, G6 đường bỏ qua phép kiểm, `other`) | 6 |
| Vượt qua phép kiểm có sẵn (`bypass`, báo riêng) | 4 |
| Ca MCP của mục 27, dùng lại snapshot, nhãn và CodeQL đã lưu | 7 |
| blender-mcp (G1 qua socket chuyển tiếp): niêm phong, không quét | 1 |
| Loại | 14: DesktopCommanderMCP (bản vá chỉ ở fork, snapshot trên 50 MB), gitlab-mcp (cặp commit không chứa bản vá), CloudBase-MCP và backstage (trên 50 MB), n8n (trên 20 000 tệp), python-sdk (R1 mơ hồ), jshookmcp (ICMP), 7 kho Go/C# |

**Quan hệ mã nguồn** (`code-relations.json`): không cặp kho G1 nào chung commit gốc. Độ trùng dòng của tệp chứa
lời gọi cao nhất là Jaccard 0,11 (mã mẫu của MCP SDK). 12 kho là 12 cụm.

**Cổng khả thi** (`THRESHOLDS.md`, ghi lúc 07:31:08Z, trước khi đếm): cần ít nhất 8 cụm G1 giữ lại và 4 cụm G1 phát
triển.

- **v1** của bộ xác định bản vá cho 11 cụm, không đạt.
- Lỗi cài đặt D1 (không đọc thân thông điệp commit) được phát hiện và sửa trước khi chạy công cụ nào.
- **v2** cho **12 cụm, đạt đúng ngưỡng, không dư.** Ca thêm là mastergo-magic-mcp: commit sửa nêu
  CVE-2026-15750 trong thân thông điệp.
- Nếu nhận bản vá chỉ có ở fork thì cũng không thêm được ca nào: DesktopCommanderMCP vượt 50 MB.

### 31.2 Chia tập và nhãn

- **Tập phát triển** (`split.py`, tính một lần sau khi khóa):
  - meta-ads-mcp, ckan-mcp-server;
  - facebook-ads-mcp-server: kho Python mới đứng đầu theo `sha256("cwe918-mcp-v1:" + kho)`;
  - a11y-mcp: kho JS/TS mới đứng đầu;
  - 6 ca đối chứng, 4 ca bypass và 7 ca của mục 27.
- **Tập giữ lại** (8 kho G1 mới):
  - Python: scrapling-fetch-mcp, modelcontextprotocol/servers (mcp-server-fetch), flyto-core;
  - JS/TS: auth-fetch-mcp, mastergo-magic-mcp, mcp-google-search, directus-mcp, markdownify-mcp.
- **Nhãn** (`labels.json`): theo hướng dẫn của mục 27, một người gán là trợ lý AI, gán trước mọi lượt chạy công cụ.
  Ca mục 27 giữ nhãn cũ.
- **Giới hạn:** người gán nhãn đã đọc mã của tập giữ lại khi gán nhãn. Mục 7.4 của giao thức buộc mọi mẫu của thành
  phần mới dẫn tới API công khai của SDK hoặc tới kho phát triển.

### 31.3 Tập phát triển: C, S, P (và N sau khi có thành phần mới)

Bảng đầy đủ: `report-development.md` (từ `score-development.json`).

- **Chạy:**
  - C và S: image `sha256:b4ffe1d8…`, ba container;
  - P: API trên cùng image;
  - 7 ca mục 27 và meta-ads-mcp: C là lượt đã lưu, P bằng C theo cấu tạo, chỉ S chạy mới.
- **Lỗi và dở:**
  - C `partial`: n8n-mcp (lượt đã lưu của mục 27), mcp-context-forge (bypass);
  - S `partial`: Flowise, frontmcp, contentful, trawl. Theo thông báo trong SARIF, Semgrep gặp lỗi cú pháp ở 1–7
    tệp mỗi snapshot; kết quả của các tệp còn lại vẫn được giữ. Ở Flowise, một tệp không đọc được chính là tệp có
    nhãn `packages/components/nodes/tools/MCP/core.ts`;
  - lượt quét P `partial` ở Flowise, trawl và mcp-context-forge do nhóm khác, còn lượt `codeql-ssrf` hoàn tất trừ
    ở mcp-context-forge;
  - không lượt nào lỗi hạ tầng.
- **P bằng C:** cùng vị trí trên cả 28 snapshot của 14 ca không thuộc mục 27 (0 khác biệt), như cấu tạo dự đoán.

**Phát hiện vị trí có nhãn, 12 kho `request_sink` của tập phát triển:**

| Nhánh | Đo được | Phát hiện | Mục rà trước vá (ở nhãn / tổng) | Vị trí `An toàn` còn bị báo sau vá |
|---|---|---|---|---|
| C, CodeQL riêng | 11 (+1 dở) | 1 (MissionSquad) | 1 / 8 | 1 |
| S, Semgrep riêng | 10 (+2 dở) | 1 (facebook-ads, luật `mcp-ssrf-python`) | 1 / 377 | 1 |
| P, `multi-cwe-v0.9` | 11 (+1 dở) | 1 (MissionSquad) | 1 / 8 | 1 |
| C ∪ S | 9 đo đủ cả hai | 2 | – | – |

**Riêng 4 kho G1 phát triển:**

- C và P không phát hiện kho nào. S phát hiện 1 (facebook-ads).
- S có 133 kết quả ở ckan và 2 kết quả ở a11y, nhưng không kết quả nào nằm ở vị trí có nhãn:
  - luật `mcp-ssrf-typescript` có mẫu đích `$AXIOS($URL, ...)`, khớp **mọi** lời gọi hàm nhận đầu vào công cụ;
  - vì vậy nó báo tại lời gọi điều phối trong hàm xử lý (a11y `src/index.js:86, 88`), không tại `page.goto` (dòng
    117, 205).
- Theo luật chấm đã khóa, các kết quả đó là "chưa phân loại".

**Điểm mù lặp lại** (mục 7 của giao thức):

- P bỏ sót **4/4 kho G1** phát triển (≥ 2) vì một nguyên nhân chung đã xác minh: gói đã ghim
  (`codeql/javascript-all` 2.10.2, `codeql/python-all` 7.2.6) không có mô hình nào cho MCP SDK hay FastMCP. Đầu vào
  lời gọi công cụ không phải nguồn của mô hình đe dọa `remote`.
- Đích thì có sẵn: requests, httpx, aiohttp, `fetch`, axios và `page.goto` của Puppeteer đều là đích SSRF của truy
  vấn chuẩn.
- Semgrep có luật MCP, nhưng chỉ phân tích trong một hàm (Semgrep CE), và luật TS báo ở lời gọi đầu tiên chứ không ở
  lời gọi gửi yêu cầu.

### 31.4 Cải tiến dùng chung và khóa

**Thành phần mới N** (`rules/codeql/ssrf-mcp-{py,js}-v0.1`, truy vấn `st/cwe-918-{py,js}/mcp-request-forgery`):

- **Nguồn:** đầu vào lời gọi công cụ MCP.
  - Python: tham số của hàm gắn `@<FastMCP>.tool()` / `@<FastMCP>.tool` (`mcp.server.fastmcp`, `fastmcp`) hay
    `@<Server>.call_tool()`.
  - TypeScript: tham số đầu của hàm xử lý trong `setRequestHandler(CallToolRequestSchema, …)` và của hàm xử lý
    cuối trong `McpServer.tool` / `registerTool`.
- **Đích, bộ lọc, bước bổ sung:** của truy vấn chuẩn cùng ngôn ngữ, không đổi.
- **Dẫn chứng:** mỗi mẫu dẫn tới API công khai của SDK hoặc một kho phát triển (facebook-ads, meta-ads, a11y, ckan).
  Không dùng tên riêng của dự án nào.

**Hồ sơ ghép Q = `multi-cwe-v0.11`:** `multi-cwe-v0.9`, với `ssrf-v0.2` thay `ssrf-v0.1`. Gói của `ssrf-v0.2` chứa
bản sao nguyên byte các truy vấn chuẩn (cùng SHA-256 với `ssrf-v0.1`) cộng truy vấn MCP, chạy chung lượt
`codeql-ssrf`.

**Kiểm tra trước khi khóa** (chỉ trên dữ liệu phát triển và ca tổng hợp):

| Phép kiểm | Kết quả |
|---|---|
| Ca tổng hợp của hai gói (`tests/check.py`, trong image) | JS: 4/4 vị trí cần báo, 4/4 vị trí không được báo đều đúng. Python: 4/4 và 3/3 |
| N trên tập phát triển (`dev-arm-N.json`) | phát hiện 4/4 kho G1, mọi vị trí có nhãn: ckan sparql 68/74/84, meta-ads `utils.py` 168/215/228, facebook-ads 817, a11y 117/205. 0/8 kho `request_sink` ngoài G1. Sau vá N vẫn báo ở cả 4 kho: bản vá dùng hàm kiểm tra tự viết, không phải bộ lọc của thư viện |
| Q so với P trên 5 ca phát triển, 10 snapshot (`compare-q-p-development.json`) | nhóm khác giống hệt 10/10; mọi mục SSRF của v0.9 còn ở v0.11; mục thêm chỉ mang luật MCP |
| Thời gian | lượt `codeql-ssrf` của v0.11 trên ckan: 43 giây (JS), 37 giây (Python), giới hạn 600 giây |
| Kiểm thử backend | `test_ssrf_mcp_member.py` (2) cùng toàn bộ bộ kiểm thử: 860 passed, 2 skipped. Worker tự kiểm nạp được `multi-cwe-v0.11` |

**Nhánh phái sinh** (D9, theo yêu cầu của người dùng): `U = C ∪ S`, `S2` (Semgrep bỏ luật `mcp-ssrf-typescript`),
`U2 = C ∪ S2`. Trên tập phát triển, U phát hiện 2 kho với 385 mục; U2 phát hiện 2 kho với 9 mục.

**Khóa:**

- `LOCK-MCP-SSRF.json`, khóa lúc 2026-11-19T09:42:12Z, gồm 48 tệp;
- image worker `sha256:a47141eb…`, api `sha256:d0486b81…`;
- nhánh của tập giữ lại: C, S, P, N, Q cùng U, S2, U2 tính từ đầu ra;
- luật quyết định: mục 8 của giao thức, không đổi.

### 31.5 Tập giữ lại: 8 kho G1 mới, đo một lần

- **Chạy:** 2026-11-19T09:42:28Z đến 10:26:14Z, image khóa (`RUN-LOG-HELDOUT.md`, `runs/heldout-*-at.txt`).
- **Lượt:** cả 16 snapshot đều `completed` ở mọi nhánh. Không lượt nào lỗi hay dở, không chạy lại.
- **Giống nhau theo cấu tạo,** kiểm đến từng vị trí trên cả 16 snapshot: P = C, và Q = C ∪ N.
  `compare-q-p-heldout.json`: các nhóm khác của v0.11 giống hệt v0.9 (16/16 cặp).

**Theo kho** (`report-heldout.md`, `variants-heldout.json`). Mỗi ô: phát hiện vị trí có nhãn; mục rà trên commit
trước vá (ở nhãn / tổng).

| Kho | C | S | U = C ∪ S | S2 | U2 | P (v0.9) | N | Q (v0.11) |
|---|---|---|---|---|---|---|---|---|
| scrapling-fetch-mcp | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 |
| modelcontextprotocol/servers (fetch) | không 0/0 | không 0/56 | không 0/56 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 |
| flyto-core | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 |
| auth-fetch-mcp | không 0/0 | **có** 1/16 | **có** 1/16 | không 0/1 | không 0/1 | không 0/0 | không 0/0 | không 0/0 |
| mastergo-magic-mcp | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/1 | không 0/1 |
| mcp-google-search | không 0/0 | **có** 1/6 | **có** 1/6 | không 0/0 | không 0/0 | không 0/0 | **có** 1/1 | **có** 1/1 |
| directus-mcp | không 0/0 | **có** 1/52 | **có** 1/52 | không 0/0 | không 0/0 | không 0/0 | **có** 1/18 | **có** 1/18 |
| markdownify-mcp | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 | không 0/0 |
| **Tổng** | **0/8**, 0 mục | **3/8**, 130 mục | **3/8**, 130 | **0/8**, 1 | **0/8**, 1 | **0/8**, 0 | **2/8**, 20 | **2/8**, 20 |

**Báo cáo theo kho** (bước 4 của mục tiêu):

- **Kho có ca đúng bổ sung:**
  - Q so với C riêng và S riêng: **0/8**;
  - Q so với P (bằng C): **2/8**, là mcp-google-search và directus-mcp. Cả hai đều do N phát hiện, và S chạy riêng
    cũng phát hiện;
  - bước phối hợp mang lại thêm: **0** kho.
- **Kho vẫn bỏ sót:**
  - Q: 6/8;
  - mọi nhánh gộp lại (C ∪ S ∪ N): **5/8** (scrapling, mcp-server-fetch, flyto-core, mastergo, markdownify);
  - nguyên nhân bỏ sót của N, xác minh sau đo (`posthoc/DIAGNOSIS.md`):
    - 2 kho do đích không có mô hình (Scrapling, Playwright);
    - 1 kho là máy chủ MCP tự viết (flyto-core);
    - 3 kho có cả nguồn lẫn đích nhưng luồng đứt; bước gây đứt mới là giả thuyết: pydantic `Fetch(**arguments)`,
      lớp bọc axios trải `{...config}`, zod `.parse()`.
- **Mục phải rà thêm:**
  - Q thêm 20 mục so với P: 2 ở nhãn, 18 chưa phân loại; tức 10 mục cho mỗi kho phát hiện thêm.
  - Trong 18 mục chưa phân loại:
    - 17 ở directus-mcp: tham số `url` của các công cụ dùng làm URL gốc của Directus. Chưa gán nhãn; cùng pull
      request vá cũng thêm `validateUrl(url)` cho URL gốc này, nên đây có thể là điểm yếu cùng loại;
    - 1 ở mastergo `api.ts:624`: `axios.get` tới đường dẫn rút gọn do công cụ nhận, chỉ kiểm `"/goto/"`. Chưa gán
      nhãn; chú thích trong mã viết rằng đích có thể không phải host của MasterGo.
  - S có 130 mục (127 chưa phân loại), gần như hết từ luật `mcp-ssrf-typescript`.
- **Cảnh báo còn xuất hiện sau vá:** ở mọi vị trí `An toàn` được phát hiện, nhánh phát hiện vẫn báo sau vá: N và Q
  2/2, S 3/3. Bản vá dùng hàm kiểm tra tự viết, không công cụ nào coi là bộ lọc. Điều này giống kết quả của mục 27.
- **Chưa xác định:**
  - 0 lượt lỗi hay dở;
  - các mục chưa phân loại ở trên chưa được gán nhãn;
  - nhãn do một người gán (trợ lý AI).

**Luật quyết định** (giao thức mục 8, đặt trước khi có đầu ra):

| Điều kiện | Kết quả | Đạt? |
|---|---|---|
| Q phát hiện thêm ít nhất 3 kho so với P | 2 | không |
| Trong đó ít nhất 2 kho mà C và S chạy riêng đều bỏ sót | 0 | không |
| Q thêm không quá 15 mục cho mỗi kho phát hiện thêm | 10 | đạt |

**Quyết định: DỪNG.** `multi-cwe-v0.11` không được tích hợp vào hồ sơ chính. Nó chỉ được giữ làm hồ sơ thử nghiệm
để đọc lại và tái lập đợt đo.

### 31.6 Kết luận theo mức bằng chứng

1. **Hồ sơ ghép hiện tại (`multi-cwe-v0.9`) không phát hiện thêm ca SSRF nào so với CodeQL chạy riêng.**
   - Hai nhánh giống nhau đến từng vị trí trên 28 snapshot phát triển và 16 snapshot giữ lại. Đây là kết quả của
     thiết kế (nhóm `ssrf` chỉ chạy ba truy vấn đó), không phải phát hiện.
   - Trên 8 kho G1 giữ lại, cả hai phát hiện 0/8. Semgrep chạy riêng phát hiện 3/8.
   - Phạm vi: 8 kho MCP độc lập, cơ chế "tham số công cụ đi tới yêu cầu HTTP".
2. **Cải tiến dùng chung (truy vấn CodeQL nhận đầu vào lời gọi công cụ MCP) nâng CodeQL từ 0/8 lên 2/8, nhưng không
   phát hiện kho nào mà Semgrep riêng bỏ sót.**
   - Toàn bộ phần tăng đến từ bộ phát hiện mới: N riêng = Q, Q = C ∪ N.
   - Trên tập phát triển, cùng thành phần đó phát hiện 4/4 kho G1, gồm 3 kho mà Semgrep bỏ sót. Kết quả này không lặp
     lại trên tập giữ lại.
   - Phạm vi: 4 kho phát triển, 8 kho giữ lại.
3. **Semgrep chạy riêng phát hiện nhiều kho giữ lại nhất (3/8) nhưng tải rà nặng.**
   - 130 mục, 127 chưa phân loại, từ một luật có mẫu đích quá rộng.
   - Bỏ luật đó theo dữ liệu phát triển (S2) làm mất cả 3 ca trên tập giữ lại. Thu hẹp bộ luật dựa trên 4 kho phát
     triển là **quá khớp**, không được dữ liệu ủng hộ.
4. **5/8 kho giữ lại bị mọi cấu hình bỏ sót.**
   - Nguyên nhân đã xác minh ở 3 kho: thiếu mô hình đích (Scrapling, Playwright), máy chủ MCP tự viết.
   - Ở 3 kho còn lại, nguồn và đích đều được nhận nhưng luồng đứt; bước cụ thể còn là giả thuyết.
5. **Sau bản vá, mọi nhánh vẫn báo ở mọi vị trí đã phát hiện.** Phép kiểm của bản vá là mã tự viết. Không công cụ nào
   phân biệt được trước và sau vá trên tập này.

**Giới hạn:**

- 8 kho giữ lại, 4 kho G1 phát triển. Luật quyết định chỉ cho hướng đi, không phải kiểm định thống kê.
- Nhãn do một trợ lý AI gán. Người gán đã đọc mã của tập giữ lại; mọi mẫu của N phải dẫn tới API SDK hay kho phát
  triển, nhưng việc đã đọc mã vẫn là một nguồn thiên lệch.
- Dữ liệu MCP có bản vá ít: 59/129 advisory không có bản vá đối chiếu được.
- Tập giữ lại đã dùng cho các cấu hình này; không đo lại.

**Ghi chú phụ.** README của `rules/semgrep/sql-injection-v0.1/` (tệp được ghim) viết rằng `semgrep-rules@a84ff9cc` không có thư mục TypeScript. Tệp nén đã ghim (sha256 `b227c2d2…`) có `typescript/`, 100 mục, trong đó có `typescript/mcp/security/mcp-ssrf-typescript.yaml`. Câu đó sai. Việc chọn luật CWE-89 khi ấy không phụ thuộc thư mục này, vì luật JS liệt kê TypeScript trong `languages`. Tệp đã ghim không được sửa; ghi chú này thay cho việc sửa.

### 31.7 Đề xuất (người dùng quyết định)

- **Không đưa `multi-cwe-v0.11` vào hồ sơ chính.** Giữ làm hồ sơ thử nghiệm, như các hồ sơ không đạt trước đó (G5).
- **Nếu tiếp tục hướng SSRF:**
  - mở rộng dữ liệu sang dự án Python/JS (MCP hay không) có cùng cơ chế và có bản vá; tập giữ lại mới phải chưa được
    nhìn thấy;
  - các hướng sửa cụ thể có trong `posthoc/DIAGNOSIS.md`: đích Playwright, bước qua `zod.parse` và mô hình pydantic,
    máy chủ MCP tự viết.
- **Với Semgrep:** bỏ luật TS là quá khớp. Một bước thẩm định dựa trên bằng chứng (chỉ giữ kết quả ở lời gọi thật sự
  gửi yêu cầu) là cách thu hẹp có lý hơn, nhưng cũng phải đo trên dữ liệu mới.

## 32. CWE-89 Python khi quét cả kho, trên dự án độc lập: `multi-cwe-v0.9`, thành viên `sql-injection-v0.3` (2026-11-19)

**Câu hỏi:** lợi ích của Bandit và của phép gộp đo trên SVEN (mục 22–23) có lặp lại không, khi quét cả kho dự án Python có
lỗi CWE-89 đã công bố và chưa dùng để xây hay chỉnh quy tắc? Đây là phép đo; không đổi mã, luật, cấu hình hay phép gộp.

**Hiện vật:** `artifacts/cwe89-repo-eval/`, không vào git, chưa có bản trong Git:

- `REPORT.md`: báo cáo đầy đủ, bảng theo kho;
- `PROTOCOL-CWE89-REPO.md`: sha256 `e8349680…`, chốt 14:55:41Z, trước mọi lượt chạy;
- `LOCK-CWE89-REPO.json`: worker `a47141eb…`, api `d0486b81…`, tag `cwe89-repo-lock`;
- `DEVIATIONS.md` (D1), `RUN-LOG.md`;
- script: `inventory.py`, `resolve_patches.py`, `label_specs.py`, `build_labels.py`, `arm_runner.py`, `measure_pipeline.py`,
  `replay.py`, `score.py`, `score_addendum.py`, `posthoc.py`.

**Dữ liệu:**

- 115 advisory CWE-89 đã rà soát của `pip`.
  - Không kho nào trùng 71 kho của SVEN.
  - Loại 7 kho đã có trong tập dữ liệu đã dùng của dự án, 3 advisory nhắc CodeQL hay Security Lab, 1 advisory đã rút.
  - Kho chỉ có tên trong danh sách ứng viên được giữ, sau khi tìm toàn văn xác nhận đó là kho chưa từng được quét.
    - Đối chiếu thêm ngày 20/11, chỉ đọc, cơ sở dữ liệu `triage` (1 205 lượt từ 27/10) và `p2b_readonly`
      (444 lượt):
      - sáu kho chỉ có 12 lượt thuộc 38 lượt của đợt, nhận theo mã lượt quét;
      - ngoài ra chỉ có 3 lượt mem0 của bản trình diễn hai chế độ, sau đợt;
      - không có lượt nào trước đợt.
  - Đây là tiêu chí độc lập đã nới so với mục 27, vốn loại cả các kho này. Tiêu chí được đổi lúc 14:00:21Z, khi đã thấy
    số advisory tăng từ 56 lên 81, nhưng trước khi tìm bản vá và trước mọi lượt chạy.
  - 6/15 kho đo được chỉ có mặt nhờ nó: mem0, PraisonAI, wsgidav, scitokens, pyload, litellm. 2/4 kho Bandit bổ sung
    (mem0, litellm) nằm trong nhóm này.
  - Độ nhạy trên 9 kho theo tiêu chí cũ (`posthoc_oldrule.py`):
    - phát hiện 8/9, Bandit bổ sung 2;
    - mục rà 2 147 → 1 423;
    - quy tắc mục 23 ra "chỉ khi rà sâu" (288,5 > 282,0), đảo ở 7/9 lần bỏ một kho.
- Còn 81 advisory ở 49 kho; 37 kho có bản vá đối chiếu được.
- 19 kho có ca theo quy tắc gộp vào; 18 kho bị loại theo lớp X0–X4.
- 4 kho vượt 50 MB, giới hạn tải của ứng dụng (dagster, MobSF, langgraph, llama_index): ứng dụng từ chối, không thay kho.
- 15 kho đo được, 104 vị trí có nhãn, do trợ lý AI gán trước khi chạy.
- Lớp SVEN: 8 kho có lời gọi thực thi, 7 kho qua hàm bọc hay lời gọi thư viện khác tên.

**Nhánh, mỗi snapshot một lần:**

- C, S, B riêng trong image khóa, với cấu hình Python của `sql-injection-v0.3`;
- P qua API với `multi-cwe-v0.9`;
- chạy lại phép gộp `v1`, `v2`, `v2` không Bandit, trong image khóa.

Phiếu chấm khóa trước: cảnh báo ở biểu thức dựng SQL, hoặc ở lời gọi thực thi đã nối trong nhãn, hoặc có đường dữ liệu qua
vị trí. Độ nhạy: chỉ tính biểu thức.

**Kết quả, 15 kho:**

| | CodeQL | Semgrep | Bandit | C ∪ S | C ∪ S ∪ B |
|---|---|---|---|---|---|
| Kho phát hiện ca đã biết | 0 | 10 | 11 | 10 | 14 |

- **CodeQL:** 0 cảnh báo `py/sql-injection` ở 30 snapshot, dù đã trích xuất mọi tệp có nhãn.
- **Bandit bổ sung 4 kho:** mem0, DIRAC, agno, litellm. Ở cả 4, chuỗi SQL không đi vào `execute` của DB-API:
  - DIRAC chạy qua hàm bọc của dự án;
  - ba kho kia gọi phương thức thư viện khác tên;
  - lớp "có lời gọi thực thi": 0.
- **Bỏ sót bởi mọi công cụ:** rucio.
- **Mục rà trước vá, cả kho, trên đầu vào của P:**
  - 2 709 cảnh báo → `v1` 1 797 → `v2` 1 716 (−37 %, giảm ở 13/15 kho) → không Bandit 1 088;
  - 733 mục bớt là cùng công cụ, 260 giữa công cụ;
  - mọi cảnh báo của ca đúng vẫn trong một đơn vị;
  - `v2` chạy lại cho đúng đơn vị đã lưu ở 30/30 snapshot.
- **Khối lượng do Bandit:** +628 đơn vị ở 10/15 kho; 6 kho không được thêm ca; DIRAC 426.
- **Quy tắc mục 23:**
  - Theo giao thức: "bật thường xuyên" (157 ≤ 2 × 108,8).
  - Bỏ rucio thì đảo (chi phí nền 50, chi phí biên 154,5).
  - Đo bổ sung bỏ tệp kiểm thử cho cả ba công cụ: "chỉ khi rà sâu" (140,2 > 119,6); bỏ DIRAC thì đảo (55,0).
  - Bảng đủ ở `REPORT.md` §4 và Chương 3 §3.3.10.
  - **Khuyến nghị triển khai:** Bandit cho CWE-89 ở chế độ rà sâu.
- **Sau vá:** Semgrep còn báo ở vị trí đã vá ở 6/10 kho, Bandit 7/11.
- **Lượt dở:**
  - PraisonAI: C và S `partial`, do lỗi cú pháp ở tệp kiểm thử;
  - pyload, litellm: P `partial` chỉ ở JavaScript.
- **Tái lập:**
  - chấm lại cho cùng hash;
  - đầu ra tải lại từ kho đối tượng giống từng byte.

**Sai lệch D1:**

- Trong P, thành viên CWE-78 (`semgrep_target_selection: worker-controlled-v1`) cho worker ghi `.semgrepignore` riêng.
- Vì vậy Semgrep CWE-89 đọc cả thư mục kiểm thử: thêm 929 cảnh báo ở 6 kho, đều trong tệp kiểm thử.
- Phát hiện không đổi. Phép gộp đo trên đầu vào của P.
- Đây là một điểm thiết kế cần chủ đề án quyết định: phạm vi tệp của Semgrep do thành viên chính quyết định cho mọi thành
  viên.

**Việc chủ đề án quyết định:**

1. Có rà một mẫu trong 1 625 đơn vị chưa phân loại để có độ chính xác không.
2. Có cho thành viên CWE-89 phạm vi tệp Semgrep riêng không. Đây là thay đổi hành vi, cần phiên bản mới.
3. Có đưa khuyến nghị "Bandit ở chế độ rà sâu" vào hồ sơ không. Đây là thay đổi cấu hình, cần phiên bản mới; một
   bước như vậy chỉ ở dạng đề xuất.
4. Có giới hạn Bandit ở nơi chuỗi SQL không đi vào `execute` không (cần dữ liệu mới).

## 33. Hai chế độ quét CWE-89 Python: quét thường `multi-cwe-v0.12`, rà sâu `multi-cwe-v0.13` (2026-11-20)

**Mục tiêu:** người dùng chọn một trong hai chế độ cho cùng một commit, thấy chính xác phần rà sâu thêm, và quyết định
có đáng không. Mục này trả lời câu hỏi 3 của mục 32 (đưa "Bandit ở chế độ rà sâu" vào hồ sơ): mỗi chế độ là một phiên
bản hồ sơ mới. Mọi hồ sơ đã đo không đổi.

**Hiện vật:** `artifacts/cwe89-modes/`, không vào git:

- `PROTOCOL-CWE89-MODES.md`: sha256 `a94704fe…`, chốt 2026-11-19T17:09:56Z;
- `REPORT-CWE89-MODES.md`, `DEVIATIONS.md` (M1–M3), `RUN-LOG.md`;
- script: `run_round.py`, `score_modes.py`, `reread.py`;
- `bandit-json/`: đối chứng và nghiệm thu của `multi-cwe-v0.13`;
- `demo-v013/`: lượt trình diễn cuối.

### 33.1 Thiết kế

| Chế độ | Hồ sơ ghép | Thành viên CWE-89 | CWE-89 Python |
|---|---|---|---|
| Quét thường, mặc định của form | `multi-cwe-v0.12` | `sql-injection-v0.4` | CodeQL + Semgrep, cùng phạm vi tệp, gộp `sql-call-site-v2` |
| Rà sâu | `multi-cwe-v0.13` | `sql-injection-v0.5` | + Bandit B608/B610/B611 (JSON → SARIF), nối B608 với lời gọi |
| Rà sâu, bản đã đo | `multi-cwe-v0.9` | `sql-injection-v0.3` | như trên, Bandit tự viết SARIF |

- **Các thành viên khác:** năm thành viên còn lại giống hệt `multi-cwe-v0.9` (cùng manifest).
- **Phạm vi tệp:** do thành viên chính `command-injection-v0.3` quyết định (`worker-controlled-v1`), chung cho mọi công
  cụ. Đã kiểm: CodeQL trích xuất mọi tệp mà Semgrep hay Bandit báo.
- **Chọn chế độ:**
  - giao diện: form, mặc định "Quét thường";
  - API: trường `profile`, giữ tương thích, chỉ thêm giá trị;
  - dòng lệnh: `tools/triage_cli.py --mode standard|deep`, hay `modes` để chạy cả hai rồi so;
  - CI: `docs/demo/ci/security-triage-pr.yml`; nhãn `deep-review` của PR bật rà sâu.
- **Báo cáo:** mỗi nhóm và ngôn ngữ có `steps`: bước nào đã chạy, trạng thái, số kết quả. Nhóm không có ứng viên vẫn
  có dòng (DEVIATIONS M1).
- **So sánh:** `GET /api/v1/scans/{scan}/compare/{baseline}` (`scan-comparison-v1`), hai lượt cùng snapshot.
  - **Khớp cảnh báo:** theo công cụ, luật, tệp và vùng.
  - **Phân loại đơn vị:** mỗi đơn vị của lượt sau là "không đổi", "đã gộp" (giữ mọi cảnh báo của một đơn vị cũ, cộng
    cảnh báo mới), "mới" (phải rà thêm) hay "chia lại". Đơn vị cũ không còn cảnh báo nào là "mất". Luôn kiểm
    `sau = trước + mới − mất`.
  - **Truy vết:** mỗi cảnh báo ghi chỉ số run và kết quả trong `report.sarif`.
  - **Dữ liệu thiếu:** mỗi bước của nhóm chưa hoàn tất được liệt kê với trạng thái và lỗi; bước chạy dở kèm các tệp mà
    SARIF đã lưu ghi là không phân tích được.
  - **Nhóm không có mục:** vẫn có dòng, để bước lỗi không bị giấu.

### 33.2 Kiểm chứng trên 9 kho độc lập (đo bằng `multi-cwe-v0.12` và `multi-cwe-v0.9`)

- **Dữ liệu:**
  - 3 ca có nhãn, mỗi ca trước và sau vá: django-tenants (thư viện), flowintel (ứng dụng), erpnext (ứng dụng, qua hàm
    bọc). Lấy từ 4 000 advisory CWE-89 chưa rà soát, theo tiêu chí độc lập chặt.
  - 6 kho chưa có nhãn, ở HEAD ngày 19/11: datasette, healthchecks, redash, peewee, sqlite-utils, pypika.
- **Chạy:** mỗi snapshot một lượt mỗi chế độ.

| | Kết quả |
|---|---|
| Chạy | 24/24 lượt kết thúc, 12/12 phép so sánh giữ bất biến; dở chỉ ở bước JavaScript, trừ Bandit lỗi trên datasette (báo đúng là thiếu dữ liệu) |
| Ca có nhãn | quét thường 2/3 = rà sâu 2/3 (Semgrep; flowintel có cả Bandit); erpnext: Bandit chỉ có cảnh báo chưa xác định ở lời thực thi dùng chung |
| Mục CWE-89 Python, 9 snapshot | 228 → 615: 387 mới, 47 cảnh báo Bandit gộp vào mục cũ (cận dưới: datasette thiếu dữ liệu Bandit; với v0.13 là 675, 447, 96) |
| Mục mới theo kho | erpnext 289, pypika 30, peewee 27, sqlite-utils 23, redash 18; django-tenants, flowintel, healthchecks 0 |
| CodeQL | 0 cảnh báo CWE-89 Python ở cả 9 kho |
| Thời gian | lượt Bandit 0,4–9 giây; thời gian quét hai chế độ gần như bằng nhau |

- **Gộp với mục 32,** từ đầu ra đã lưu:
  - quét thường phát hiện 12/18 ca, rà sâu 16/18;
  - Bandit thêm 4 ca, đều qua hàm bọc, với 1 015 mục thêm (cận dưới; 1 075 khi tính đủ datasette), 525 trong số
    đó ở chính 4 kho có ca thêm.

### 33.3 Bandit xuất JSON: `sql-injection-v0.5`, `multi-cwe-v0.13`

- **Lỗi:**
  - Bộ định dạng SARIF của Bandit 1.9.4 lấy đoạn trích ở chỉ số "dòng đầu khoảng − dòng đầu đoạn trích", và chỉ số này
    âm khi chuỗi SQL nhiều dòng.
  - **Vượt độ dài đoạn trích:** Bandit lỗi, để lại SARIF rỗng, mất mọi cảnh báo (datasette).
  - **Trong độ dài đoạn trích:** Bandit ghi đoạn trích của dòng khác (pypika).
  - 1.9.4 là bản mới nhất; `main` ngày 20/11 vẫn còn lỗi.
- **Sửa** (`backend/app/scanners/bandit_report.py`, `json-to-sarif-v1`):
  - Lượt Bandit lấy JSON, giữ nguyên làm bằng chứng (`<pass>.json`, hash ở `report_sha256` của bước), rồi viết SARIF
    theo từng trường như bộ định dạng của Bandit.
  - **Khác biệt có chủ đích:**
    - bỏ đoạn trích khi đoạn trích không chứa dòng đầu;
    - tệp Bandit bỏ qua thành thông báo thực thi, nên lượt là `partial` và có tên tệp.
  - Hồ sơ chọn đường này bằng `"report"` trong khối `bandit`. Không có khoá này thì giữ đường SARIF cũ, nên mọi hồ sơ
    đã đo không đổi.
  - **Một thành viên khác có lượt Bandit riêng** (đi qua `run_member_pass`) chỉ cần một phiên bản hồ sơ mới có khóa
    này.
  - **Bandit của thành viên chính** (CWE-78) chạy qua bộ điều hợp `app/scanners/bandit.py` của pipeline, và bộ này
    không đọc khóa `report`. Muốn đổi, phải thêm mã ở bộ điều hợp đó và làm một phiên bản mới của thành viên.
  - Câu tương ứng trong `profiles/multi-cwe-v0.13/COMPOSITION.md` ("phải có một phiên bản mới của thành viên đó")
    chưa đủ. Tệp đó đã được ghim trong hồ sơ dùng để nghiệm thu, nên không sửa; mục này là chỗ ghi đúng.
- **Đối chứng độc lập:** 6 kho, 149 cảnh báo.
  - Luật, tệp và vùng giống hệt; toàn bộ SARIF giống hệt ở 148/149, cảnh báo còn lại là đoạn trích sai của pypika.
  - datasette: 110/110 cảnh báo khớp JSON.
- **Nghiệm thu qua pipeline:** 7 commit (`bandit-json/pipeline/acceptance.json`).
  - **6 commit mà Bandit của v0.9 chạy xong:** cảnh báo Bandit và đơn vị sau gộp của mọi nhóm giống hệt v0.9; bản so
    sánh v0.13 với v0.9 cho mọi mục "không đổi".
  - **datasette:**
    - 110 cảnh báo, từng cảnh báo khớp JSON gốc lưu cùng lượt quét;
    - rà sâu so với quét thường: 88 → 148 mục, 60 mới, 49 đã gộp.
- **Trạng thái:**
  - chạy xong, 0 cảnh báo (healthchecks): `completed`;
  - lỗi (datasette với v0.9): `failed` và "thiếu dữ liệu";
  - bỏ qua tệp: `partial` và tên tệp (test tích hợp).
- **Test:**
  - `tests/scanners/test_bandit_report.py`;
  - `tests/scanners/test_member_passes.py`;
  - `tests/workflows/scans/test_bandit_json_report.py`: lượt Bandit thật, chỉ giả tiến trình Bandit.
- **Giới hạn:** Bandit của CWE-78 (thành viên chính) vẫn dùng SARIF của Bandit. Lượt quét PraisonAI ở mục 32 có
  `python/bandit` lỗi với cùng thông điệp, nhưng nguyên nhân chưa xác minh.

### 33.4 Trình diễn và CI

- **Commit trình diễn:** `mem0ai/mem0@3a9fcdbec25f…`, bản trước vá của GHSA-7587-9684-52r6. Là dữ liệu phát triển, đã
  quét ở mục 32.
- **Kịch bản:**
  - `docs/demo/README.md`, Flow 3;
  - mẫu đầu ra: `docs/demo/cwe89-modes/`;
  - CI: `docs/demo/ci/security-triage-pr.yml` và `run-local.sh`.
- **Kết quả với trạng thái sản phẩm cuối:** quét thường 30 mục, rà sâu 42 mục (12 mới, 19 đã gộp). Bandit thêm đúng ca
  đã biết, `databricks.py:497`, mà CodeQL và Semgrep bỏ sót.
  - Image `cwe89-modes-demo`: worker `0e25ef6f…`, api `5b2dfe76…`, frontend `4504fd78…`, mã `123ea252…`.
  - Lượt `6e991c8c…` (thường) và `9b2b053d…` (rà sâu); đầu ra ở `artifacts/cwe89-modes/demo-final2/`, bản mẫu ở
    `docs/demo/cwe89-modes/`.
  - Kịch bản CI cục bộ: chạy nhánh quét thường. Nhánh rà sâu là đúng lệnh `modes` ở trên, chưa chạy qua script.

**Việc mở:**

1. Có đổi Bandit của CWE-78 sang `json-to-sarif-v1` không. Việc này cần mã ở `app/scanners/bandit.py` và một
   phiên bản mới của thành viên chính.
2. Rà một mẫu mục để có độ chính xác.
3. Chạy CI demo trên một PR thật, khi chủ đề án mở PR.

## 34. Kiểm toán Bandit và CWE-78 Python trên 14 kho độc lập: `command-injection-v0.5` (2026-11-20)

**Mục tiêu:** trước khi dùng lại số liệu Bandit cũ, kiểm xem lượt nào đã sập hay bỏ qua tệp. Sau đó đo xem quy trình
đầy đủ có đáng dùng hơn CodeQL chạy riêng cho CWE-78 Python trên nhiều kho độc lập không. Hiện vật ở `artifacts/`,
không vào git.

### 34.1 Kiểm toán Bandit (`artifacts/bandit-audit/`)

- **Đối chứng** (`control/`): đầu vào có một tệp lỗi cú pháp và một tệp Python 2.
  - SARIF của Bandit ghi cả hai tệp trong `toolConfigurationNotifications`; JSON ghi trong `errors`.
  - Một SARIF đã lưu không có thông báo nào vì vậy là bằng chứng rằng không tệp nào bị bỏ qua.
- **Kiểm kê** (`db_runs.py` trong container API, chỉ đọc; `map_scans.py`; `audit_table.py` → `AUDIT.json`
  `8820776c…`, `AUDIT-tables.md`, `AUDIT.md`):
  - 684 lượt Bandit của ứng dụng; 655 không sập và không bỏ qua tệp nào.
  - 25 lượt bỏ qua tệp, thuộc 18 lượt quét.
  - 4 lượt không có hoặc rỗng SARIF:
    - PraisonAI CWE-78 (2 lượt), stderr "Unable to output report using 'sarif' formatter: list index out of range";
    - datasette;
    - một lỗi tiêm có chủ đích của kiểm thử.
  - 39 SARIF chạy riêng trên đĩa; chỉ nhánh B của PraisonAI có tệp bị bỏ qua.
- **Kết quả:** không tệp bị bỏ qua nào chứa vị trí có nhãn. Không con số phát hiện hay mẫu số nào đổi. Ghi chú đã thêm
  vào Chương 3:
  - PraisonAI: Bandit CWE-89 bỏ qua 5 tệp kiểm thử, Bandit CWE-78 sập;
  - gitsome (I5) và transformers (`pairs-v1`): số mục là cận dưới.
- **Phạm vi sửa:**
  - `multi-cwe-v0.13` chỉ sửa lượt Bandit của thành viên CWE-89;
  - lượt Bandit CWE-78 là bộ điều hợp chính `app/scanners/bandit.py`.

### 34.2 `command-injection-v0.5`

- **Hồ sơ:** bằng `command-injection-v0.3`, cộng `"report": "json-to-sarif-v1"` trong khối `bandit` của cấu hình Python.
  - `profiles/command-injection-v0.5/`: `python.json` `d18b0b31…`, `PROFILE.md`, `profile.json` `a61bf3fd…`.
  - Cấu hình JavaScript là tệp của v0.3.
- **Mã:**
  - `run_bandit(..., report, version)`: Bandit xuất `bandit.json`, `passes.require_report` kiểm tệp không rỗng, rồi
    `bandit_report.convert_json_report` chuyển sang SARIF. Bước ghi `report` và `report_sha256`.
  - `pipeline.py` truyền `report` và `version` từ khối sàng lọc.
  - `profile.py` kiểm khóa `report` ở cả schema 1 và 2.
- **Kiểm thử:** `tests/scanners/test_bandit_json_primary.py`, 4 test:
  - partial kèm tên tệp bị bỏ qua, vẫn giữ cảnh báo;
  - không có cảnh báo thì completed;
  - Bandit sập thì failed, kèm lý do;
  - hồ sơ chỉ khác v0.3 ở `bandit`, `config_id`, `purpose`.
- **Đầu vào đối chứng qua đúng đường đo** (`artifacts/cwe78-py-eval/control/`):
  - nhánh B `partial`, bỏ qua `pkg/broken.py` và `pkg/py2.py`, giữ B605 và B602;
  - lượt P `a9a3ff30…` `partial`: SARIF đã lưu liệt kê cả 2 tệp, 3 cảnh báo → 2 mục, không gạn;
  - Semgrep không ghi tệp nó bỏ qua.
- **Form:** v0.5 đứng sau v0.4 trong danh sách hồ sơ đơn. Các hồ sơ ghép vẫn dùng `command-injection-v0.3`.

### 34.3 Đợt CWE-78 Python (`artifacts/cwe78-py-eval/`)

- **Giao thức:** `PROTOCOL-CWE78-PY.md`, sha256 `edc9f80a…`, chốt 2026-11-20T03:11:19Z.
  - Image `cwe78-py-lock`: worker `0c3a33bb…`, api `36cf1b72…`.
  - Sai lệch M1–M4 ở `DEVIATIONS.md`.
- **Dữ liệu E9:**
  - 218 advisory đã rà soát của `pip`; theo tiêu chí chặt còn 73; 54 có bản vá (R1–R4).
  - Chọn được 16 ca; 2 vượt 50 MB. Còn **14 ca ở 14 kho**, 28 snapshot, 24 vị trí (`exec`, `entry`, `shared`).
  - Nhãn: `labels.json` `2f6d6518…`; rà chéo ở `LABEL-REVIEW.md`.
- **Nhánh:**
  - C, S, B qua chính các bộ điều hợp (`arm_runner.py`);
  - P qua API (`run_pipeline.py`).
  - Mỗi snapshot một lần; không chạy lại.
  - Số cảnh báo của từng công cụ chạy riêng khớp với P ở cả 14 kho.
- **Chấm:** `score.py` hai lần, cùng hash `dcb2c1b7…`. Bảng do `summarize.py` dựng; phần tách mức giảm của gộp do
  `merge_breakdown.py`.

| | C | S | B | C ∪ S ∪ B | P |
|---|---|---|---|---|---|
| Ca / 14 | 3 | 4 | 10 | 11 | 11 (0 gạn mất) |
| Chỉ `exec` | 2 | 4 | 10 | — | 10 |
| Cảnh báo thô / mục nếu gộp cùng cách | 12 / 9 | 32 / 32 | 346 / 262 | 390 / 265 | 265 → 260 rà |

- **K1–K3 đạt:**
  - P thêm 8 ca so với C, ở 8 kho, không mất ca nào;
  - không ô nào "không đánh giá được";
  - tính hai kho có C chạy dở là C trúng, P vẫn thêm 6.
- **Gộp:** phần lớn là Bandit tự gộp, 313 → 230 ứng viên. Giữa các công cụ: 74 → 32.
- **Thẩm định:** 10 mục bị gạn ở 28 snapshot, đều G2 và đều gạn đúng (`filtered-adjudication.json`).
- **Độ nhạy theo luật trúng** (`sensitivity_related.py`): tính cả vị trí liên quan của SARIF, C vẫn 3, P vẫn thêm 8.

### 34.4 Bước cải tiến: nối bộ chạy chung với nơi gọi (`step4/`)

- **Nguyên nhân lặp lại:** OpenHands và modoboa. Công cụ chỉ báo trong bộ chạy chung của dự án, không ở nơi gọi.
- **Nguyên mẫu** `wrapper_link.py`: một bước nối, hàm cấp mô-đun, tham số là lệnh.
- **Giao thức:** `PROTOCOL-STEP4.md`, chốt 04:01:13Z.
- **Tập dự trữ E10** (`reserve/`):
  - 1 995 advisory chưa rà soát (10 trang mỗi CWE), Python theo số tệp, cùng tiêu chí độc lập, thêm loại `dev_pool`;
  - còn 27 advisory ở 23 kho; X0–X7 còn 8 ca; 2 vượt 50 MB. Còn **5 ca ở 5 kho**, 13 vị trí;
  - chấm hai lần, cùng hash `de61fab2…`.
- **Kết quả:**
  - dữ liệu phát triển: +2 ca, 80 mục mới (40 mỗi ca);
  - tập dự trữ: **+0 ca**, 23 mục mới. Hai ca qua bộ chạy chung (pypdftk, patool) đều qua hai tầng hàm.
- **Quyết định:** L1 không đạt, giữ `command-injection-v0.5`.
  - Tập dự trữ không có ca nào mà một bước nối áp dụng được, nên lợi ích chưa kiểm được; chi phí đo được là 23 mục.
  - hexstrike-ai (X3) cũng ngoài phạm vi, vì lệnh đi qua `self.command`.
  - Muốn nối qua nhiều tầng cần phân tích liên thủ tục; hướng đó chưa thử.
- **Phát hiện trên E10** (chỉ để thông tin): P 2/5, C 0/5 (1/5 nếu tính vị trí liên quan), S 0/5, B 2/5.

### 34.5 Bảng đối chứng năm nhóm

Chương 3 mục 3.3.14: mỗi bộ dữ liệu một hàng, chín cặp nhóm × ngôn ngữ mà hồ sơ hỗ trợ (CWE-79 chỉ có
JavaScript/TypeScript). Ô thiếu đối chứng hay nhãn ghi "chưa đủ dữ liệu".

## 35. Lượt CWE-78 Python bị tắt gạn, và gạn theo từng mục: `command-injection-v0.6` (2026-11-20)

**Mục tiêu:** đo riêng các lượt mà quy tắc "chạy dở thì giữ" tắt bước gạn; thử cấu hình xét bằng chứng theo từng mục
khi lượt chạy dở; kiểm trên một tập mới chọn theo cơ chế. Hiện vật ở `artifacts/cwe78-py-eval/step5/`, không vào git:
`REPORT-STEP5.md`, `PROTOCOL-STEP5.md` (chốt 05:44:16Z, image tag `cwe78-step5-lock`), script và đầu ra.

### 35.1 Phần A: đo riêng, trên đầu ra đã lưu

- **Cách đo** (`filter_disabled.py`): G2 chạy lại bằng `adjudicate._literal_rule` trên bằng chứng đơn vị và cảnh báo thô
  của API. Phép tính lại khớp quyết định thật trên mọi lượt được phép gạn (E9 24, E10 10).
- **E9:**
  - 4/28 snapshot bị tắt gạn (cookiecutter, pyansys-geometry: tệp kiểm thử lỗi cú pháp);
  - tệp bị bỏ qua không chứa vị trí có nhãn hay ứng viên;
  - 0 mục bị giữ vì tắt gạn;
  - thực tế 10/537, khi được phép 10/523.
- **E10:** 0/10 bị tắt gạn.

### 35.2 `command-injection-v0.6`

- **Hồ sơ:** v0.5 cộng `adjudication.partial_runs: per-candidate-v1`; `profile.py` chỉ nhận giá trị này.
- **`analysis._unanalysed`:** gom tệp mà mỗi bước phát hiện chạy dở ghi trong thông báo thực thi SARIF
  (`scanners/sarif.unanalysed_files`, dùng chung với `compare.py`), cùng tệp bộ định vị Python không đọc được
  (`_locate_sinks` nay trả về danh sách). Bước lỗi hay bước chạy dở không ghi tệp cho `None`.
- **`adjudicate(per_candidate=True, unanalysed_files=...)`:**
  - chỉ G2 được xét, cho mục ngoài các tệp đó;
  - mục ở tệp bị bỏ qua giữ với `candidate_file_not_analysed_by_every_tool`;
  - phiên bản ghi là `adjudicate-v0.5-per-candidate`; bằng chứng kết thúc bằng mục `partial_run_scope`.
- **Không có khóa này thì không gì đổi:** cả 892 kiểm thử cũ đạt, golden không đổi.
- **Kiểm thử mới:** `tests/triage/test_partial_run_scope.py`, `tests/workflows/scans/test_partial_run_files.py`.
- **`.gitattributes`:** thêm `-text` cho thư mục các hồ sơ viết bằng CRLF trong ngày (`command-injection-v0.5`, `v0.6`,
  `sql-injection-v0.4`, `v0.5`, `multi-cwe-v0.12`, `v0.13`), để mã băm ghim trong `profile.json` không đổi khi Git chuẩn
  hóa xuống dòng.

### 35.3 Kiểm chứng

- **Ba tình huống đều đạt:**
  - E10 quét lại bằng v0.6 giống hệt v0.5, 10/10. Cả 10 có 0 mục bị gạn, nên G2 trên lượt hoàn tất được kiểm thêm bằng
    đối chứng hoàn tất `control-complete/`: v0.5 (`045b7406`) và v0.6 (`74f96a02`) cùng gạn `pkg/clear.py` theo G2;
  - đầu vào đối chứng có lỗi cú pháp ở tệp độc lập: v0.5 gạn 0, v0.6 gạn đúng lệnh hằng, giữ lệnh dựng từ tên;
  - lỗi ở chính tệp của mục, danh sách không biết, bước lỗi: giữ (kiểm thử tổng hợp).
- **Tập theo cơ chế:** 43 kho; 6 vượt giới hạn; 37 sàng lọc bằng chính bộ định vị Python; chọn 6; cả 6 chạy dở.
  - 5 kho biết được tệp bị bỏ qua: 0 mục có bằng chứng G2.
  - cpython: 6 mục có bằng chứng G2; M giữ cả lượt. Đã xác minh từ SARIF đã lưu của lượt `d2e8300d` (đọc bằng `read_partial_sarif.py`): Bandit ghi 12 tệp, CodeQL 3 tệp; Semgrep có 2 thông báo lỗi cú pháp (`Lib/test/support/__init__.py`, `Lib/test/test_patma.py`) nhưng chỉ nêu tên tệp trong nội dung thông báo, không trong trường vị trí. Vì vậy `unanalysed_files` không lấy được tệp nào của Semgrep, danh sách bị coi là không biết, và v0.6 giữ cả lượt đúng luật. Nhật ký Semgrep đã lưu (`mechanism/cpython-semgrep.stderr.log`) cho biết thêm: Semgrep bỏ qua 9 tệp lớn hơn 1 MB mà không nêu tên, cả trong nhật ký lẫn trong SARIF. Vì vậy, dù đọc được tên tệp từ nội dung thông báo, danh sách tệp bị bỏ qua vẫn không đủ.
  - M gạn thêm 0, gạn sai 0.
- **Luật đã chốt:** T1 không đạt (0 kho), thiếu dữ liệu (0 kho có mục để xét). Kết luận: **chưa đủ dữ liệu để quyết
  định**; giữ cấu hình hiện tại.
- **cpython, kiểm thêm ngày 2026-11-20:** Dựng lại từ snapshot đã lưu (`cpython_scope.py`, `mechanism/cpython-scope.json`, không chạy công cụ): snapshot có đúng 9 tệp lớn hơn 1 MB, không tệp nào là Python. Hợp mọi tệp bị bỏ qua gồm 26 tệp có tên: Bandit, CodeQL, nội dung thông báo của Semgrep và Semgrep-evidence, cùng 9 tệp lớn. Cộng thêm 10 tệp bộ định vị không đọc được. Cả 6 mục có bằng chứng G2 nằm ngoài hợp này: `Lib/test/test_popen.py` 4 mục, `Lib/test/test_subprocess.py` 2 mục. Vậy nguyên nhân chỉ là định dạng báo cáo của Semgrep; nếu Semgrep ghi tên tệp vào trường vị trí, v0.6 sẽ xét được 6 mục này. Kết luận "chưa đủ dữ liệu" không đổi: luật cần ít nhất hai kho, và 6 mục này không có nhãn.
- **Hướng có thể thử sau:** cho bước Semgrep ghi tệp nó bỏ qua.
- **Sự cố khi chạy** (DEVIATIONS M6): client CLI hết thời gian chờ khi API chậm. Đầu ra của lượt đã chạy được lấy về, các
  kho chưa quét được quét đúng một lần.

## 36. Xếp ưu tiên danh sách rà theo bằng chứng: `multi-cwe-v0.14` (2026-11-20, thử nghiệm)

### 36.1 Câu hỏi và cách làm

Sau bước gộp, giữ nguyên danh sách mục rà nhưng xếp lại theo bằng chứng đã lưu. Với cùng số mục phải mở, người dùng có
gặp lỗi thật sớm hơn không? Phạm vi gồm CWE-89 Python và CWE-78 Python. Thư mục làm việc: `artifacts/ranking-eval/`.

- **Thứ tự hiện tại:** mức ưu tiên, rồi `unit_key`.
  - CWE-89 để mọi mục ở mức U, nên danh sách của nó là thứ tự mã băm.
  - CWE-78 có các mức P1–P4 dựa trên đường dữ liệu; trong mỗi mức, các mục cũng xếp theo mã băm.
- **`evidence-order-v1`** (`app/triage/review_order.py`, `app/workflows/scans/ordering.py`): xét lần lượt ba tín hiệu.
  1. công cụ báo đường dữ liệu tới vị trí (`codeFlows` ≥ 2 vị trí);
  2. cảnh báo nằm trên lời gọi thực thi đã định vị (`mapping_status = mapped`);
  3. số công cụ cùng báo, là tín hiệu phụ.

  Cùng mức thì giữ thứ tự hiện tại. Thứ tự không dùng mức nghiêm trọng, độ tin cậy hay tên luật. Mỗi mục ghi lý do ưu
  tiên.
- **Không quét lại.** Bộ đo (`rank_scans.py`) chạy trong container API, đọc E7, E8, E9 và E10 đã lưu, và gọi đúng hàm
  của API.
- **Giao thức:** `PROTOCOL-RANKING.md` chốt lúc 07:56:33Z; bổ sung A1 chốt lúc 08:05:32Z. A1 có ba thay đổi:
  - đối chứng chính của CWE-89 là mức nghiêm trọng, chuẩn hóa giữa ba công cụ (`controls.py`);
  - thêm độ tin cậy làm đối chứng phụ;
  - xáo mục đồng hạng 1000 lần với hạt giống chốt trước.
- **Chạy một lần** lúc 08:07:58Z, trên image đã dựng lại. `review_order.py` có mã băm `0b988df3…`, kiểm cả trong
  container.

### 36.2 Sản phẩm

- **Hồ sơ `multi-cwe-v0.14`:** là `multi-cwe-v0.13` cộng `"review_order": "evidence-order-v1"`. Cùng thành viên, cùng
  hash, cùng mục, mức, quyết định gạn và SARIF.
- **`profile.py`:** chỉ nhận giá trị `evidence-order-v1` cho khóa này.
- **`GET /scans/{id}/units?order=queue|evidence`:**
  - mặc định là `review_order` của lượt quét: `evidence` cho v0.14, `queue` cho các hồ sơ khác;
  - ở thứ tự bằng chứng, mỗi mục mang `review_order` (vị trí, vị trí hàng đợi, tín hiệu, lý do);
  - `ScanRead.review_order` cho biết thứ tự mặc định.
- **Giao diện:**
  - với lượt v0.14 có nút chuyển "Theo bằng chứng (thử nghiệm)" / "Theo mức ưu tiên (hàng đợi)" và cột "Lý do ưu
    tiên";
  - form liệt kê v0.14 ngay sau v0.9.
- **Kiểm thử:**
  - `tests/triage/test_review_order.py`;
  - `tests/workflows/scans/test_review_order_scan.py`: v0.14 chỉ khác v0.13 ở thứ tự; trạng thái và bước giống hệt;
    mỗi mục truy được về kết quả SARIF của nó; trang không chồng nhau với 60 mục thêm;
  - frontend: `tests/integration/scans/review-order.test.tsx`.

### 36.3 Kết quả (`score-ranking.json`, `REPORT-RANKING-TABLES.md`)

Phạm vi đánh giá:

- CWE-89: 10/21 kho đủ điều kiện, trong đó 2 kho chạy dở;
- CWE-78: 5/19 kho, đều ở E9, trong đó 1 kho chạy dở. E10 không có kho nào có hơn 10 mục.

| Nhóm | So sánh | Kho tăng / giảm (≥ 0,5 ca trong 10 mục đầu) | Tổng TB trong 10 | Tổng TB trong 30 | Đạt |
|---|---|---|---|---|---|
| CWE-89 | bằng chứng so với mức nghiêm trọng (đối chứng chính) | 1 (geopandas) / 1 (parsl) | 35,09 so với 35,02 | 53,98 so với 53,18 | không |
| CWE-89 | bằng chứng so với hiện tại | 3 / 0 | 35,09 so với 31,20 | 53,98 so với 52,19 | có |
| CWE-78 | bằng chứng so với mức ưu tiên hiện hành (đối chứng chính) | 1 (fastmcp) / 0 | 19,11 so với 18,48 | 20 so với 20 | không |

**Ca chỉ Bandit thấy (CWE-89):** 16 mục có nhãn ở 6 kho.

- Thứ tự bằng chứng đẩy 15/16 mục xuống so với thứ tự hiện tại; vị trí trung bình từ 143,2 thành 159,3.
- Lý do: B608 ở câu dựng chuỗi không gắn được với `execute`.
- Mức nghiêm trọng cũng đẩy nhóm này xuống như vậy.

**Trả lời câu hỏi:** với CWE-89, thứ tự mới giúp gặp lỗi thật sớm hơn so với danh sách hiện tại. Nó đạt tiêu chí ban
đầu: 3 kho tăng, tổng 30 mục không giảm. Nhưng nó không hơn mức nghiêm trọng.

**Quyết định theo tiêu chí bổ sung A1: không tích hợp.**

- CWE-89 chỉ vượt thứ tự mã băm, và vượt ngang mức nghiêm trọng.
- CWE-78 không đạt.
- `multi-cwe-v0.14` giữ ở mức thử nghiệm; v0.12 và v0.13 không đổi.

**Mức dao động** (bổ sung mô tả sau lần chạy, `paired-addendum.json`):

- CWE-89, thứ tự bằng chứng trừ mức nghiêm trọng trong 10 mục đầu: lớn hơn 0 ở 38,1 % số lần xáo, nhỏ hơn 0 ở 31,3 %.
- Nếu chỉ đòi tăng bất kỳ thay vì 0,5 ca, 2 kho tăng và tiêu chí sẽ đạt; theo thứ tự giao diện thì 36 so với 36.

**Công khai** (DEVIATIONS R6): trước khi chốt, hai lần dò định dạng đã in trường của một mục ormar và một cảnh báo
ipython; hai lần đó không đọc nhãn nào.

**Đầu–cuối:** `e2e_check.py`, kết quả trong `e2e-check.json`: 11/11 kiểm tra đạt.

## 37. Phép so sánh hai lượt quét lớn, từ API tới giao diện; thứ tự theo mức nghiêm trọng (2026-11-20)

### 37.1 Lỗi hiệu năng và cách sửa

Thư mục: `artifacts/compare-perf/`. Báo cáo: `REPORT-COMPARE.md`. Bảng đo trước–sau: `PERF-TABLE.md`.

**Nguyên nhân chính:** truy vấn đơn vị của `compare._units` lọc bằng `service.result_filters`, nhưng không nối bảng
`unit_assessments`.

- Với lượt hồ sơ đơn, bộ lọc có điều kiện `UnitAssessment.policy_version`, nên truy vấn thành tích Descartes với mọi
  đánh giá cùng phiên bản trong cơ sở dữ liệu.
- cpython (`d2e8300d`, 618 mục, so với chính nó) cho 9 264 416 dòng thay vì 701.
  - Có giới hạn 3 GB: lỗi hết bộ nhớ sau 283 giây.
  - Trong API, không có giới hạn: làm cạn máy ảo Docker (engine trả 500). Việc này xảy ra ở bước 5, và lần nữa ở lần
    đo đầu tiên chưa có giới hạn (bắt đầu 08:45:04Z; engine trả lời lại trước 09:05:59Z).
- Lỗi đúng sai kèm theo: mỗi cảnh báo bị liệt kê một lần cho mỗi đánh giá như vậy, nên `new_alerts` bị thổi phồng.

**Sửa đổi:**

1. Nối `unit_assessments` trong truy vấn đơn vị.
2. `report.sarif_positions`: lấy vị trí kết quả bằng một truy vấn nhẹ, theo đúng thứ tự của `build_sarif`, thay vì
   dựng toàn bộ SARIF.
3. Đọc mỗi SARIF của bước chạy dở một lần trong một phép so sánh.
4. So một lượt với chính nó thì chỉ đọc lượt đó một lần.
5. Chỉ lấy các cột cảnh báo cần dùng.

**Kết quả đo:**

| Cặp | Trước | Bản cuối, trong tiến trình | Bản cuối, qua HTTP |
|---|---|---|---|
| cpython | lỗi hết bộ nhớ | 0,22–0,35 s | 0,07–0,12 s |
| mem0 | 0,17–0,33 s | 0,07 s | 0,03–0,06 s |

- Kết quả của mem0 giống từng byte trước và sau sửa, và bằng báo cáo demo đã lưu. Phép đối chiếu này chứng minh các
  tối ưu phụ, chưa chứng minh phép nối, vì mem0 là lượt ghép.
- Phép nối, đối chiếu mã cũ với mã mới trên lượt hồ sơ đơn đã lưu:
  - 12 cặp (E10, đối chứng) có JSON bằng nhau; mã cũ mất 3–37 giây, mã mới khoảng 0,01 giây;
  - E10 khớp số đếm của bước 5;
  - 3 cặp OWASP làm mã cũ hết bộ nhớ ở 6 GB;
  - nhánh có mục thay đổi chỉ kiểm được bằng cặp kiểm thử 618 mục.
- Kết quả của cpython: 618/618 mục không đổi.
- API không khởi động lại lần nào.

**Phần còn chậm:**

- khoảng 0,1 giây đọc và phân tích 3,1 MB SARIF của các bước chạy dở;
- giải mã JSON cấu hình của tool run lặp lại theo từng dòng.

**Kiểm thử:**

- `tests/workflows/scans/test_compare_single_profile.py`;
- `tests/workflows/scans/test_compare_large_pair.py`: cặp 618 mục với 150 mục gộp, 100 mục mới, 18 mục bị bỏ. Trên
  truy vấn cũ, `new_alerts` ra 484 000 thay vì 250.

### 37.2 Giao diện

**Trang `/scans/{id}/compare/{baseline}`:**

- bảng theo nhóm và ngôn ngữ;
- các mục thay đổi theo nhóm (mới, đã gộp, chia lại, bị bỏ);
- mỗi cảnh báo có nút mở đúng kết quả trong `report.sarif` (ngăn "Kết quả SARIF gốc");
- trang lượt quét có ô "Mã lượt quét mốc" để mở trang này.

**Playwright:**

- `scan-compare-full-stack.spec.ts` đạt 3/3 trên stack thật:
  - cpython và mem0 mở 3 lần mỗi cặp;
  - bảng khớp báo cáo đã lưu, với 12 mục mới và 19 mục đã gộp;
  - từ `databricks.py:497` truy được về kết quả `bandit-sql-injection` có `unit_key` `8285b874…`.
- Toàn bộ bộ Playwright: 2 đạt, 11 bỏ qua.

Kịch bản demo: `docs/demo/README.md`, Flow 4.

### 37.3 Có đưa thứ tự theo mức nghiêm trọng vào giao diện không

**Tiêu chí đã chốt** (bổ sung A1 của mục 36), so với thứ tự hiện tại, đòi đủ ba điều:

1. ít nhất hai kho tăng từ 0,5 ca trở lên trong 10 mục đầu;
2. tổng trong 10 mục đầu tăng;
3. tổng trong 30 mục đầu không giảm.

**Bảng CWE-89 theo từng kho** (`artifacts/ranking-eval/score-ranking.json`, trung bình qua 1000 lần xáo):

| Kho | Mục | Ca | Hiện tại, trong 10 | Mức nghiêm trọng, trong 10 | Hiệu | Hiện tại, trong 30 | Mức nghiêm trọng, trong 30 |
|---|---|---|---|---|---|---|---|
| PraisonAI (chạy dở) | 223 | 25 | 1,17 | 1,30 | +0,13 | 3,37 | 3,92 |
| wsgidav | 13 | 13 | 10,00 | 10,00 | 0 | 13,00 | 13,00 |
| DIRAC | 436 | 9 | 0,20 | 0,05 | −0,15 | 0,61 | 0,46 |
| doris-mcp-server | 78 | 23 | 2,92 | 3,26 | +0,34 | 8,89 | 9,80 |
| agno | 210 | 4 | 0,24 | 0,00 | −0,24 | 0,65 | 0,00 |
| geopandas | 46 | 1 | 0,21 | 0,43 | +0,21 | 0,66 | 1,00 |
| parsl | 18 | 2 | 1,62 | 2,00 | +0,38 | 2,00 | 2,00 |
| piccolo | 21 | 6 | 2,86 | 6,00 | **+3,14** | 6,00 | 6,00 |
| django-tenants | 17 | 6 | 3,47 | 3,47 | 0 | 6,00 | 6,00 |
| flowintel (chạy dở) | 27 | 4 | 1,50 | 1,50 | 0 | 4,00 | 4,00 |

**Kết quả:** chỉ piccolo tăng từ 0,5 ca trở lên. Tổng có tăng (35,02 so với 31,20 trong 10 mục đầu; 53,18 so với 52,19
trong 30 mục đầu), nhưng tiêu chí đòi hai kho. agno mất ca chỉ Bandit thấy, cả trong 10 lẫn trong 30 mục đầu.

**Độ nhạy của ngưỡng:** quyết định này, như quyết định về thứ tự bằng chứng, phụ thuộc ngưỡng 0,5 ca. Nếu chỉ đòi tăng
bất kỳ, 5 kho tăng (PraisonAI, doris-mcp-server, geopandas, parsl, piccolo) và 2 kho giảm (DIRAC, agno), còn cả hai tổng
đều tăng, nên tiêu chí sẽ đạt. Ngưỡng 0,5 ca được giữ như đã chốt.

**Quyết định:**

- **Không** đưa thứ tự theo mức nghiêm trọng vào giao diện làm lựa chọn sắp xếp.
- Thứ tự theo bằng chứng giữ ở mức thử nghiệm (`multi-cwe-v0.14`).

## 38. Giảm khối lượng rà sâu CWE-89 Python: phạm vi tệp (`multi-cwe-v0.15`, `multi-cwe-v0.16`) và gộp cùng điểm (`multi-cwe-v0.17`) (2026-11-20)

**Mục tiêu:** giảm số mục phải rà của chế độ rà sâu, lấy `multi-cwe-v0.13` làm đối chứng, đo theo từng kho. Hiện vật ở
`artifacts/cwe89-deep-eval/`, không vào git:

- `REPORT-DEEP.md`, `REPORT-TABLES.md`;
- văn bản chốt: `SCOPE-RULE.md`, `SAMPLE-PROTOCOL.md`, `PROTOCOL-HELDOUT.md`, kèm `*.files.sha256` và `*.frozen-at.txt`;
- `DEVIATIONS.md` (S1–S6).

### 38.1 Phạm vi tệp (bước 1)

**D1 còn xảy ra ở v0.12 và v0.13:**

- Pass Semgrep của thành viên CWE-89 không nhận lựa chọn tệp nào.
- Trong hồ sơ ghép, pass đó đọc thư mục mà thành viên chính `command-injection-v0.3` đã ghi `.semgrepignore` riêng.
- Chạy riêng, nó theo `.semgrepignore` của mã nguồn, hay tập chọn mặc định của Semgrep.
- Kiểm bằng công cụ thật trên một cây tổng hợp (`same-source.json`): chạy riêng và chạy trong hồ sơ ghép đọc khác tệp.

**Quy tắc** (`SCOPE-RULE.md`, chốt 14:11:33Z):

- **Tệp công cụ đọc:**
  - thành viên CWE-89 khai báo và tự áp `worker-controlled-v1` cho Semgrep (cả cây trừ `node_modules/`);
  - hồ sơ ghép từ chối một thành viên khai báo khác thành viên chính;
  - Bandit và CodeQL đọc cả cây, kể cả `node_modules/` (S1).
- **Danh sách rà** (`review-scope-v1`):
  - mục CWE-89 Python ở mã kiểm thử (`tests?/`, `testing/`, `test_*.py`, `*_test.py`, `conftest.py`) có trạng thái mới
    `out_of_scope`;
  - mục đó được lưu, truy về SARIF và liệt kê theo tệp;
  - nó không vào danh sách rà và không phải "đã gạn";
  - quy tắc áp sau phép gộp, cho cả ba công cụ, ở cả hai chế độ.

**Tính lại trên đầu ra đã lưu của 24 snapshot E7, E8** (`replay_scope.py`; đồng nhất với mục đã lưu ở cả hai chế độ):

| Cấu hình | Quét thường | Rà sâu | Rà sâu − thường |
|---|---|---|---|
| v0.13 | 1 316 | 2 391 | 1 075 |
| chỉ đổi phạm vi Semgrep | 752 | 1 858 | 1 106 |
| phạm vi chung | 752 | 1 671 | 919 |

- Chỉ đổi Semgrep thì 31 mục chuyển thành chỉ còn Bandit, nên phần rà sâu thêm tăng.
- Phạm vi chung không tách mục nào, và không vị trí có nhãn nào nằm ngoài phạm vi.
- Bảng theo kho ở dưới; bản đầy đủ (cả cấu hình chỉ đổi Semgrep): `REPORT-TABLES.md`.

Theo kho (dữ liệu phát triển, tính lại từ đầu ra đã lưu; `REPORT-TABLES.md`):

| Kho | v0.13 thường / rà sâu | phạm vi chung (v0.15 / v0.16) | v0.17 rà sâu |
|---|---|---|---|
| E7/mem0ai/mem0 | 30 / 42 | 30 / 42 | 42 |
| E7/MervinPraison/PraisonAI | 190 / 223 | 178 / 209 | 206 |
| E7/mar10/wsgidav | 13 / 13 | 13 / 13 | 13 |
| E7/DIRACGrid/DIRAC | 10 / 436 | 10 / 406 | 405 |
| E7/apache/doris-mcp-server | 65 / 78 | 65 / 78 | 78 |
| E7/agno-agi/agno | 129 / 210 | 123 / 196 | 196 |
| E7/rucio/rucio | 588 / 598 | 145 / 155 | 147 |
| E7/scitokens/scitokens | 5 / 5 | 5 / 5 | 5 |
| E7/collerek/ormar | 8 / 8 | 7 / 7 | 7 |
| E7/geopandas/geopandas | 24 / 46 | 1 / 2 | 2 |
| E7/Parsl/parsl | 7 / 18 | 2 / 13 | 11 |
| E7/pyload/pyload | 4 / 4 | 4 / 4 | 4 |
| E7/BerriAI/litellm | 0 / 6 | 0 / 6 | 6 |
| E7/piccolo-orm/piccolo | 7 / 21 | 7 / 15 | 15 |
| E7/blue-yonder/postgraas_server | 8 / 8 | 8 / 8 | 8 |
| E8/django-tenants/django-tenants | 17 / 17 | 7 / 7 | 7 |
| E8/flowintel/flowintel | 27 / 27 | 27 / 27 | 27 |
| E8/frappe/erpnext | 0 / 289 | 0 / 276 | 276 |
| E8/simonw/datasette | 88 / 148 | 57 / 109 | 108 |
| E8/healthchecks/healthchecks | 0 / 0 | 0 / 0 | 0 |
| E8/getredash/redash | 12 / 30 | 11 / 16 | 16 |
| E8/coleifer/peewee | 31 / 58 | 8 / 13 | 13 |
| E8/simonw/sqlite-utils | 49 / 72 | 44 / 62 | 61 |
| E8/kayak/pypika | 4 / 34 | 0 / 2 | 2 |
| **Tổng** | 1316 / 2391 | 752 / 1671 | 1655 |

**Sản phẩm:**

- `sql-injection-v0.6` (thường) và `sql-injection-v0.7` (rà sâu);
- `multi-cwe-v0.15`, `multi-cwe-v0.16`;
- migration 0009;
- `app/triage/review_scope.py`;
- báo cáo có bảng "Tệp ngoài phạm vi rà";
- phép so sánh đếm riêng `new_out_of_scope`;
- giao diện có danh sách "Ngoài phạm vi rà".

**Nghiệm thu qua API thật trên `sqlalchemy/alembic`** (ngoài mọi nguồn advisory; `acceptance-api.json`):

| Hồ sơ | Mục SQL | Rà | Ngoài phạm vi |
|---|---|---|---|
| v0.13 | 19 | 19 | 0 |
| v0.15 | 6 | 0 | 6 |
| v0.16 | 19 | 2 | 17 |

- Mọi mục ngoài phạm vi đều là mã kiểm thử.
- Báo cáo liệt kê đúng các tệp đó, và SARIF ghi phạm vi.
- v0.16 giữ nguyên mục của v0.13.

### 38.2 Nguyên nhân (bước 2)

**Quần thể:** 919 mục chỉ có khi rà sâu dưới phạm vi chung, ở 16 kho. Mọi mục chỉ có một cảnh báo B608, và 905 mục không
nằm trong lời gọi đã định vị. Nhóm theo lời gọi nhận chuỗi SQL cho 892 nhóm.

**Mẫu và nhãn:**

- Mẫu phân tầng: tối đa 6 mục mỗi kho, tổng 85 mục; tầng chắc chắn là 18 mục trúng vị trí có nhãn. Giao thức chốt
  15:08:39Z.
- Theo trọng số kho:
  - lỗi thật 11,5 %;
  - cảnh báo sai 35,4 % (43,7 % ở lần gán đầu, trước khi đọc các hàm phụ trợ; S2);
  - chưa xác định 53,1 %;
  - trùng mục đã có 12,5 %, ở 5 kho.

**Nguyên nhân chính theo tiêu chí đã chốt:**

- Tên bảng, cột hay schema lấy từ cấu hình được nội suy vào văn bản SQL: 25,6 %, 6 kho, giữ hạng nhất khi bỏ DIRAC hay
  erpnext.
- Đọc mã không xác định được đó là lỗi hay không, nên các mục này được giữ.
- Cảnh báo sai chia ra sáu cơ chế, không cơ chế nào trội.
- Mọi ca đúng chỉ Bandit thấy đều đi qua hàm bọc hay lời gọi thư viện khác tên `execute`.

### 38.3 Thay đổi thử (bước 3): `sql-call-site-v3`, `multi-cwe-v0.17`

**Vì sao không theo nguyên văn nhánh nào của bước 3:**

- Nguyên nhân chính không gộp được và cũng không gạn được.
- Thay đổi chọn nhắm vào phần trùng mục đã có, và không đưa mục nào ra khỏi danh sách rà.
- Ứng viên gạn "giá trị chứng minh không phải dữ liệu" chỉ đo trên dữ liệu phát triển:
  - 141 mục ở 9 kho, đúng 7/7 trên mẫu, nhưng 130 mục là DIRAC và erpnext;
  - phần cài đặt thử chưa đủ chặt để làm bằng chứng gạn.

**Phép gộp** (`workflows/scans/sql_points.py`, `detection.same_point_links`): cảnh báo B608 mà v2 để riêng vào mục duy
nhất của CodeQL hay Semgrep ở cùng điểm:

- cùng biểu thức, không có lời gọi đã định vị;
- hoặc lời gọi duy nhất nhận câu SQL: một định nghĩa, một lời gọi, cùng khối, không gán lại hay nối thêm.

Mục giữ khóa v2. Mỗi cảnh báo ghi `same_point`. Không có cờ thì đường v2 không đổi.

**Dữ liệu phát triển:**

- 16 liên kết trong phạm vi, cả 16 đọc lại là đúng;
- giảm ở 6 kho: rucio −8, PraisonAI −3, parsl −2, DIRAC −1, datasette −1, sqlite-utils −1.

**Phép so sánh v0.17 với v0.16** xếp mục đã nối là "chia lại", không phải "đã gộp", vì nó giữ cảnh báo của hai mục mốc.
`COMPOSITION.md` của v0.17 viết sai điều này; câu đó đã được ghim nên không sửa (S4).

### 38.4 Nghiệm thu trên tập kiểm độc lập (bước 4)

**Giao thức** (`PROTOCOL-HELDOUT.md`, chốt 15:42:05Z trước khi mở bản vá nào; sửa S4 lúc 16:01:53Z: hai lượt đầu đã được gửi
lúc 15:59:36Z, nhưng chưa lượt nào hoàn tất (lượt đầu hoàn tất lúc 16:09:34Z) và chưa có phép so sánh nào (phép đầu lúc
16:21:01Z)):

- **Nguồn:** bản ghi NVD có CWE-89 và tham chiếu commit GitHub, ở kho chưa từng dùng.
- **Tập kiểm:** 7 kho Python, 33 vị trí có nhãn gán từ bản vá: frappe/hrms, calibre, QAnything, odoo-web-progress,
  kbase/metrics, compassion-switzerland, trape.
- **Loại:** 6 kho, có lý do.
- **Chạy:** mỗi kho quét một lần với v0.13, v0.15, v0.16 và v0.17, tổng 28 lượt.

**Kết quả** (`heldout/score.json`):

| Hồ sơ | Mục rà (7 kho) | Vị trí phát hiện |
|---|---|---|
| v0.13 rà sâu | 300 | 28/33 |
| v0.15 quét thường | 148 | 2/33 |
| v0.16 rà sâu, phạm vi | 293 (7 ngoài phạm vi) | 28/33 |
| v0.17 rà sâu, phạm vi + gộp | 288 | 28/33 |

Theo kho (`heldout/REPORT-HELDOUT-TABLES.md`, `heldout/audit-heldout.json`):

| Kho | Vị trí | v0.13 rà sâu | v0.15 thường | v0.16 rà sâu (ngoài phạm vi) | v0.17 rà sâu | Vị trí phát hiện v0.15 / v0.16 / v0.17 | B608 của v0.17 không nối, lý do chính | Thiếu dữ liệu |
|---|---|---|---|---|---|---|---|---|
| frappe/hrms | 6 | 20 | 0 | 18 (2) | 18 | 0 / 5 / 5 | 18/20 không có cảnh báo cùng điểm | chỉ bước JavaScript |
| kovidgoyal/calibre | 3 | 179 | 79 | 174 (5) | 169 | 0 / 0 / 0 | 5 nối; 36/62 không có cảnh báo cùng điểm | bộ định vị lời gọi Python, Semgrep JavaScript |
| netease-youdao/QAnything | 5 | 13 | 2 | 13 (0) | 13 | 0 / 5 / 5 | 11/11 không có cảnh báo cùng điểm | — |
| gmarczynski/odoo-web-progress | 1 | 1 | 1 | 1 (0) | 1 | 1 / 1 / 1 | không có B608 riêng | — |
| kbase/metrics | 1 | 52 | 52 | 52 (0) | 52 | 1 / 1 / 1 | không có B608 riêng | — |
| CompassionCH/compassion-switzerland | 1 | 14 | 11 | 14 (0) | 14 | 0 / 0 / 0 | 3/3 không có cảnh báo cùng điểm | bộ định vị Python, Bandit (5 tệp, không tệp có nhãn), JavaScript |
| boxug/trape | 16 | 21 | 3 | 21 (0) | 21 | 0 / 16 / 16 | 18/18 không là đối số, cũng không là phép gán cho một tên | bộ định vị Python, Bandit (1 tệp, không tệp có nhãn) |
| **Tổng** | 33 | 300 | 148 | 293 (7) | 288 | 2 / 28 / 28 | | |

**v0.17:**

- chỉ giảm ở 1 kho (calibre −5, 5 liên kết, cả 5 đúng);
- không mất vị trí nào: 26 vị trí chỉ Bandit thấy đều còn;
- bảo toàn đạt ở 7/7 kho.

Tiêu chí "≥ 2 kho" không đạt, nên **v0.17 giữ ở mức thử nghiệm**.

**Phạm vi (v0.15, v0.16):**

- bỏ 7 mục ở 2 kho (hrms, calibre). Lưu ý: hrms dựng trên Frappe như kho phát triển erpnext; tệp bị bỏ khớp nhánh chung `test_*.py` (S6);
- mọi vị trí có nhãn nằm trong phạm vi;
- đủ điều kiện đề xuất làm phiên bản kế tiếp của hai chế độ. Đổi mặc định của form là việc của chủ đề án.

**Rà sâu:** trên tập kiểm, Bandit là công cụ duy nhất thấy 26/33 vị trí, ở 3 kho có hàm bọc hay lời gọi thư viện khác
tên `execute`. Kết quả này lặp lại mục 32 trên dữ liệu chưa từng dùng.

**Sai lệch:** S1–S6 (`DEVIATIONS.md`):

- S1: mô tả tệp mà Bandit và CodeQL đọc;
- S2: sửa 6 nhãn sau khi đọc các hàm phụ trợ;
- S3: thêm mã `by-design`;
- S4: định nghĩa bảo toàn;
- S5: lấy danh sách tệp bằng git;
- S6: sổ chọn tập kiểm và các điều công khai thêm.

**Việc mở:**

1. Có đưa `multi-cwe-v0.15`/`v0.16` làm hai chế độ mặc định không.
2. Phần chưa xác định lớn nhất (tên định danh từ cấu hình) cần một bằng chứng mới, chẳng hạn danh sách tên bảng đã
   khai báo của dự án, trước khi có thể gạn.
3. Ứng viên gạn "giá trị chứng minh không phải dữ liệu" cần một cài đặt chặt hơn và dữ liệu mới.

## 39. CWE-79 JavaScript/TypeScript: luật ghép HTML không thoát, đo trên tập kiểm mới (2026-11-21, thử nghiệm)

**Câu hỏi.** Có cải thiện được phát hiện CWE-79 trên nhiều dự án thật mà vẫn giới hạn rõ khối lượng rà phát sinh không?

- **Dữ liệu phát triển:** kết quả đã lưu của tập 60 ca ở mục 25. Không quét lại bằng CodeQL hay Semgrep upstream; chỉ
  luật mới chạy trên 120 snapshot đó.
- **Hiện vật:** `artifacts/cwe79-eval/xss-mechanism/`. Tập kiểm nằm ở `heldout/`.
- **Không đổi:** mã ứng dụng và mọi profile.

### 39.1 Phân tích dữ liệu phát triển

**49 ca CodeQL và Semgrep cùng bỏ sót**, đọc bản vá (`mechanism-labels.json`; người đọc là trợ lý AI, không mù):

| Nhóm | Ca | Cơ chế |
|---|---|---|
| S | 17 (17 dự án) | Chuỗi HTML dựng bằng template literal hay `+`, chèn giá trị không thoát |
| E | 11 | Hàm thoát hay bộ làm sạch thiếu sót (mXSS, regex lọc thẻ) |
| O | 8 | Không phải điểm ghi HTML: `new Function`, tệp phục vụ inline, cấu hình, bản dựng |
| T | 5 | Khuôn mẫu hay widget hiển thị giá trị như HTML |
| U | 4 | URL dùng làm `href` hay đích điều hướng mà không kiểm scheme |
| J | 4 | `JSON.stringify` đặt thô trong `<script>` |

**Nhóm S** lặp lại nhiều nhất, ở 17 dự án độc lập.

- **Đích:**
  - 10 chuỗi được trả về hay đệm;
  - 4 gửi qua HTTP hay e-mail ngoài framework được mô hình hóa;
  - 3 ghi vào DOM.
- **Nguồn:**
  - 9 đầu vào thư viện;
  - 5 dữ liệu ứng dụng;
  - 2 tham số yêu cầu;
  - 1 thuộc tính DOM.

**Điểm thiếu.** Nó nằm ở phía thao tác ghi HTML: việc dựng chuỗi HTML không được coi là điểm ghi. Phân biệt luồng
an toàn thì dựa vào hàm thoát bao quanh chỗ chèn. Nguồn không phải điểm thiếu chung, vì 14/17 chuỗi không tới điểm
ghi nào mà hai công cụ mô hình hóa.

**Nhóm luật Semgrep tạo nhiều mục rà** (commit trước vá, `semgrep-groups.json`):

| Luật | Mục | Kho | Kho lớn nhất | Ca đúng |
|---|---|---|---|---|
| `jquery-insecure-selector` | 2 613 | 15 | 75 % | 0 |
| `prohibit-jquery-html` | 1 750 | 19 | 86 % | 4 |
| `insecure-document-method` | 509 | 38 | 16 % | 6 |
| `insecure-innerhtml` | 492 | 38 | 17 % | 6 |
| `jquery-insecure-method` | 295 | 11 | 19 % | 2 |

Hai luật jQuery chiếm 83 % mục của Semgrep và tập trung ở vài kho. Các luật taint `raw-html-*` coi việc dựng chuỗi HTML
là đích, nhưng chỉ nhận nguồn là yêu cầu Express, nên chỉ tạo 30 mục và 1 ca đúng.

### 39.2 Thay đổi thử: tám luật ghép HTML không thoát

Script `make_rules.py`, luật ở `heldout/rules-new/`.

- **Template literal:** báo chỗ chèn `${X}` trên dòng có thẻ HTML, hoặc trên dòng mở giá trị thuộc tính ngay trước chỗ
  chèn (`="${`).
  - Có ba dạng dòng: dòng gọn, dòng mở, dòng đóng.
  - Kiểm theo dòng vì một regex trên cả tệp không ghép được backtick: một backtick trong chuỗi hay chú thích làm lệch mọi
    template phía sau. Lỗi này làm sót ca etherpad ở bản đầu.
- **Nối chuỗi `S + X`:** S chứa thẻ, hoặc S kết thúc bằng giá trị thuộc tính đang mở (cả `=\"`).
- **Không báo khi X là:**
  - chuỗi hằng, hay biểu thức điều kiện giữa hai chuỗi hằng;
  - số, `.length`;
  - lời gọi có tên chỉ việc thoát: escape, encode, sanitiz, purif, xss, entities, `esc`/`escX…`.
- **Giới hạn:** chỗ chèn đứng riêng trên dòng không có dấu HTML không được báo.

**Kết quả trên dữ liệu phát triển** (`dev-score.json`; xét tay `dev-hit-review.json`, không mù):

| | Ca thêm so với C | Cả hai công cụ bỏ sót | Mục rà thêm | Mục thêm mỗi ca thêm |
|---|---|---|---|---|
| Trúng cơ học | 21 | 17 | 5 069 | 241 |
| Có xác nhận | 15 | 11 | 5 069 | 338 |

- **Nhóm S:** trúng 14/17 ca. Ba ca còn lại nằm ngoài tầm của mọi luật ở điểm ghi:
  - saltcorn: hàm dựng thẻ `pre(...)`;
  - tarteaucitron, webmention: dòng có nhãn là phép gán, còn chỗ chèn nằm ngoài vùng.
- **Thu hẹp không đủ:**
  - theo bối cảnh cú pháp (`return`, `+=`, `.push`, thuộc tính object, ghi DOM): mỗi ca thêm vẫn tốn 225–435 mục;
  - theo phạm vi tệp (kiểm thử, ví dụ, tài liệu, bản dựng, vendor): chỉ bớt khoảng 10 %;
  - theo tên giá trị: các giá trị bị báo là `name`, `title`, `url`, `text`, `id`…, không có tên nào trội.
- **Điểm nghẽn:** luật ở điểm ghi không phân biệt được giá trị tin cậy với giá trị không tin cậy.

### 39.3 Giao thức và tập kiểm

**Giao thức:** `heldout/PROTOCOL-HELDOUT.md`, chốt 2026-11-21T05:01:59Z trước khi dựng tập kiểm; 23 tệp được băm.

- **Cấu hình**, cùng snapshot, mỗi snapshot chạy một lần qua adapter của ứng dụng, image `v05-measure` như mục 25:
  - C: CodeQL `cross-site-scripting-v0.1`, cấu hình XSS của mọi profile sản phẩm hiện hành;
  - S: 36 luật Semgrep upstream của mục 25;
  - R: tám luật mới;
  - các hợp: C∪S, C+R (đề xuất), C∪S∪R.
- **Ca trúng:**
  - cảnh báo có dòng đầu trong vùng dương được xét tay trên gói không ghi công cụ;
  - một ca được phát hiện khi có ít nhất một vị trí được xét "đúng".
- **Mục rà:** mọi vùng cảnh báo mở rộng thành trọn dòng, cho mọi công cụ, rồi gộp như mục 25.
- **Tiêu chí, chốt trước:**
  - lợi ích: G = số ca C+R phát hiện mà C không, G ≥ 3;
  - chi phí: mục thêm / G ≤ 20 (trần của mục 25, không nới);
  - ca đúng của C được giữ: đạt theo cách dựng.
- **Dự báo ghi trước:** chi phí không đạt, vì trên dữ liệu phát triển mỗi ca đúng thêm tốn khoảng 338 mục.
- **Tập kiểm** (`heldout/build_heldout.py`):
  - các ứng viên GHSA npm CWE-79 đã lưu, theo thứ tự cố định, sau 122 ứng viên mục 25 đã xét;
  - 120 ứng viên làm nguồn tập kiểm, 71 ứng viên cuối làm dự trữ, không tải.
  - **Loại trước khi tải:**
    - 28 ứng viên thuộc kho mục 25 đã xét;
    - 22 ứng viên thuộc kho đã được đo ở đợt khác, theo danh sách 2 539 kho (`used_by_measurement.py`), gồm cả kho đổi
      tên như Qwik;
    - kho trùng tên dự án.
  - **Kết quả:** 46 ca, 46 kho, 92 snapshot. Giới hạn 50 ca không đạt tới.

### 39.4 Kết quả trên tập kiểm

**Chạy:** 92 snapshot, không cấu hình nào `failed`. Trạng thái trên commit trước vá:
- 26 ca cả ba công cụ `completed`;
- 17 ca Semgrep (S và R) `partial`;
- 3 ca cả ba `partial`.

**Xét tay:** 84 vị trí, 35 đúng, 32 sai, 17 chưa xác định (`hit-review.json`).

| | C | S | R | C∪S | C+R | C∪S∪R |
|---|---|---|---|---|---|---|
| Ca phát hiện (46 ca) | 0 | 5 | 12 | 5 | 12 | 17 |
| Ca phát hiện (26 ca cả ba `completed`) | 0 | 2 | 7 | 2 | 7 | 9 |
| Mục rà, commit trước vá | 92 | 1 632 | 2 696 | 1 688 | 2 770 | 4 233 |
| Mục rà, phép gộp của mục 25 | 93 | 1 698 | 3 507 | 1 754 | 3 583 | 5 084 |

- **Ca vượt cấu hình sản phẩm hiện tại** (C+R phát hiện, C không): 12, ở 12 kho độc lập: gifplayer, smoothie,
  jQuery-Autocomplete, domino, md-editor-v3, mathlive, grapesjs, serve-index, solid, c3, unhead, mailparser.
- **Ca cả hai công cụ chạy riêng đều bỏ sót** (C+R phát hiện, C và S đều không): cũng là 12 ca trên.
- **C∪S so với C:** 5 ca (webiny, outerbase, cloudcmd, liljs, vendure), 1 596 mục thêm, tức 319 mục mỗi ca. Hai tập ca của
  S và R không giao nhau.
- **Ca đúng hiện có của C:** CodeQL không có vị trí trúng nào trong vùng có nhãn, nên phát hiện 0/46 ca (1 ca thiếu
  dữ liệu, ansi_up) và không có ca nào để giữ. S và R mỗi cấu hình có 2 ca thiếu dữ liệu.
- **Cơ chế của 12 ca R tìm thêm** (đọc dòng đã xác nhận):
  - 11 ca thuộc nhóm S. Ở 10 ca, chuỗi được trả về, được đệm hay gửi làm phản hồi HTTP; ở 1 ca (gifplayer), chuỗi được
    jQuery dựng thành DOM.
  - 1 ca trúng tình cờ: domino, `'</' + parentTag` là phép so sánh thẻ đóng trong bộ kiểm, không phải giá trị ghi vào HTML.
  - Không tính domino thì G = 11 và mỗi ca tốn khoảng 243 mục. Kết luận không đổi.
- **Mã đã vá vẫn bị báo:** ở 7/12 ca R tìm thêm, R vẫn báo ngay dòng tương ứng của bản vá:
  - domino, md-editor-v3 (`${escapedLanguage}`), solid (2 dòng, `resolveSSRNode(escape(res))`);
  - c3 (2 dòng, `title` đã được làm sạch ở dòng trước), unhead (kiểm tên ở chỗ khác), mailparser (`${safeUrl}`).
  - R chỉ nhận ra lời gọi thoát nằm ngay tại chỗ chèn. Nó không nhận ra biến đã thoát, lời thoát lồng trong lời gọi khác,
    hay việc làm sạch ở dòng trước.
  - Trong vùng đã vá của 46 ca, R có 77 cảnh báo, S có 6, C không có cảnh báo nào.

**Chi phí của R:**
- 2 678 mục thêm; trung vị 16 mục mỗi kho;
- ba kho lớn nhất chiếm 35 %: TanStack/router 458, primefaces 250, layui 223;
- bỏ ba kho đó, mỗi ca thêm vẫn tốn khoảng 146 mục;
- 24/69 vị trí R trúng trong vùng có nhãn là "đúng".

**Thiếu dữ liệu** (`heldout/audit-missing.json`), không ca nào thuộc G:
- TanStack/router và Formstone: S và R lỗi phân tích ở tệp có nhãn;
- ansi_up: CodeQL không trích xuất `ansi_up.js`, tệp có nhãn.

**Theo kho** (`heldout/per-repo-vi.md`; ✓ là phát hiện có xác nhận):

| Kho | Trạng thái C / S / R | C | S | R | C∪S | C+R | Mục rà C / S / R / C+R | Mục R thêm | Vị trí R trúng (đúng) | Cảnh báo ở vùng đã vá C / S / R | Thiếu dữ liệu |
|---|---|---|---|---|---|---|---|---|---|---|---|
| artf/grapesjs | xong / xong / xong | · | · | ✓ | · | ✓ | 0 / 78 / 192 / 192 | 192 | 20 (1) | 0 / 0 / 0 | — |
| arnog/mathlive | xong / dở / dở | · | · | ✓ | · | ✓ | 2 / 20 / 174 / 176 | 174 | 6 (6) | 0 / 0 / 0 | — |
| imzbf/md-editor-v3 | xong / xong / xong | · | · | ✓ | · | ✓ | 0 / 12 / 111 / 111 | 111 | 16 (1) | 0 / 0 / 50 | — |
| unjs/unhead | xong / dở / dở | · | · | ✓ | · | ✓ | 9 / 12 / 36 / 45 | 36 | 1 (1) | 0 / 0 / 1 | — |
| c3js/c3 | dở / dở / dở | · | · | ✓ | · | ✓ | 0 / 5 / 13 / 13 | 13 | 4 (2) | 0 / 0 / 14 | — |
| expressjs/serve-index | xong / xong / xong | · | · | ✓ | · | ✓ | 0 / 0 / 9 / 9 | 9 | 8 (4) | 0 / 0 / 0 | — |
| rubentd/gifplayer | xong / xong / xong | · | · | ✓ | · | ✓ | 0 / 0 / 5 / 5 | 5 | 4 (2) | 0 / 1 / 0 | — |
| nodemailer/mailparser | xong / xong / xong | · | · | ✓ | · | ✓ | 0 / 0 / 4 / 4 | 4 | 1 (1) | 0 / 0 / 4 | — |
| joewalnes/smoothie | xong / xong / xong | · | · | ✓ | · | ✓ | 0 / 1 / 3 / 3 | 3 | 3 (2) | 0 / 2 / 0 | — |
| angular/domino | xong / xong / xong | · | · | ✓ | · | ✓ | 0 / 1 / 3 / 3 | 3 | 1 (1) | 0 / 0 / 1 | — |
| solidjs/solid | xong / dở / dở | · | · | ✓ | · | ✓ | 0 / 0 / 3 / 3 | 3 | 2 (2) | 0 / 0 / 6 | — |
| devbridge/jQuery-Autocomplete | xong / dở / dở | · | · | ✓ | · | ✓ | 0 / 6 / 2 / 2 | 2 | 1 (1) | 0 / 0 / 0 | — |
| webiny/webiny-js | xong / dở / dở | · | ✓ | · | ✓ | · | 2 / 31 / 123 / 125 | 123 | 0 (0) | 0 / 0 / 0 | — |
| vendurehq/vendure | xong / dở / dở | · | ✓ | · | ✓ | · | 1 / 11 / 87 / 88 | 87 | 0 (0) | 0 / 0 / 0 | — |
| coderaiser/cloudcmd | xong / xong / xong | · | ✓ | · | ✓ | · | 12 / 32 / 19 / 25 | 13 | 0 (0) | 0 / 2 / 0 | — |
| outerbase/studio | xong / dở / dở | · | ✓ | · | ✓ | · | 0 / 3 / 9 / 9 | 9 | 0 (0) | 0 / 0 / 0 | — |
| bersLucas/liljs | xong / xong / xong | · | ✓ | · | ✓ | · | 0 / 2 / 0 / 0 | 0 | 0 (0) | 0 / 0 / 0 | — |
| TanStack/router | xong / dở / dở | · | · | · | · | · | 10 / 4 / 458 / 468 | 458 | 0 (0) | 0 / 0 / 0 | rule, semgrep |
| primefaces/primefaces | xong / dở / dở | · | · | · | · | · | 21 / 604 / 254 / 271 | 250 | 0 (0) | 0 / 0 / 0 | — |
| layui/layui | xong / xong / xong | · | · | · | · | · | 0 / 205 / 223 / 223 | 223 | 0 (0) | 0 / 0 / 0 | — |
| xdan/jodit | xong / dở / dở | · | · | · | · | · | 6 / 38 / 160 / 166 | 160 | 0 (0) | 0 / 0 / 0 | — |
| nhn/tui.editor | dở / dở / dở | · | · | · | · | · | 0 / 40 / 121 / 121 | 121 | 0 (0) | 0 / 0 / 0 | — |
| Formstone/Formstone | xong / dở / dở | · | · | · | · | · | 2 / 80 / 120 / 122 | 120 | 0 (0) | 0 / 0 / 0 | rule, semgrep |
| earendil-works/pi | xong / xong / xong | · | · | · | · | · | 0 / 7 / 113 / 113 | 113 | 0 (0) | 0 / 0 / 0 | — |
| wenzhixin/bootstrap-table | xong / dở / dở | · | · | · | · | · | 0 / 80 / 89 / 89 | 89 | 0 (0) | 0 / 1 / 0 | — |
| jcubic/jquery.terminal | xong / xong / xong | · | · | · | · | · | 11 / 91 / 71 / 74 | 63 | 0 (0) | 0 / 0 / 0 | — |
| totaljs/framework4 | xong / dở / dở | · | · | · | · | · | 1 / 0 / 60 / 61 | 60 | 0 (0) | 0 / 0 / 0 | — |
| docsifyjs/docsify | xong / xong / xong | · | · | · | · | · | 0 / 6 / 44 / 44 | 44 | 0 (0) | 0 / 0 / 0 | — |
| samclarke/SCEditor | xong / xong / xong | · | · | · | · | · | 2 / 14 / 32 / 34 | 32 | 2 (0) | 0 / 0 / 1 | — |
| Vulnogram/Vulnogram | xong / dở / dở | · | · | · | · | · | 2 / 43 / 27 / 29 | 27 | 0 (0) | 0 / 0 / 0 | — |
| ueberdosis/tiptap | xong / dở / dở | · | · | · | · | · | 0 / 2 / 18 / 18 | 18 | 0 (0) | 0 / 0 / 0 | — |
| yairEO/tagify | xong / xong / xong | · | · | · | · | · | 1 / 5 / 17 / 18 | 17 | 0 (0) | 0 / 0 / 0 | — |
| firebase/firebase-js-sdk | xong / xong / xong | · | · | · | · | · | 0 / 50 / 17 / 17 | 17 | 0 (0) | 0 / 0 / 0 | — |
| mozilla/nunjucks | xong / dở / dở | · | · | · | · | · | 0 / 45 / 16 / 16 | 16 | 0 (0) | 0 / 0 / 0 | — |
| joypixels/emojione | xong / xong / xong | · | · | · | · | · | 0 / 0 / 16 / 16 | 16 | 0 (0) | 0 / 0 / 0 | — |
| jsuites/jsuites | xong / xong / xong | · | · | · | · | · | 5 / 90 / 15 / 20 | 15 | 0 (0) | 0 / 0 / 0 | — |
| intlify/vue-i18n | dở / dở / dở | · | · | · | · | · | 1 / 0 / 12 / 13 | 12 | 0 (0) | 0 / 0 / 0 | — |
| drudru/ansi_up | xong / xong / xong | · | · | · | · | · | 0 / 1 / 6 / 6 | 6 | 0 (0) | 0 / 0 / 0 | codeql |
| maptiler/tileserver-gl | xong / dở / dở | · | · | · | · | · | 1 / 9 / 4 / 5 | 4 | 0 (0) | 0 / 0 / 0 | — |
| futurepress/epub.js | xong / xong / xong | · | · | · | · | · | 0 / 2 / 4 / 4 | 4 | 0 (0) | 0 / 0 / 0 | — |
| bootstrap-vue/bootstrap-vue | xong / xong / xong | · | · | · | · | · | 0 / 1 / 3 / 3 | 3 | 0 (0) | 0 / 0 / 0 | — |
| eta-dev/eta | xong / xong / xong | · | · | · | · | · | 0 / 1 / 3 / 3 | 3 | 0 (0) | 0 / 0 / 0 | — |
| webpack-contrib/webpack-bundle-analyzer | xong / xong / xong | · | · | · | · | · | 0 / 0 / 0 / 0 | 0 | 0 (0) | 0 / 0 / 0 | — |
| netlify/netlify-ipx | xong / xong / xong | · | · | · | · | · | 0 / 0 / 0 / 0 | 0 | 0 (0) | 0 / 0 / 0 | — |
| PostHog/posthog-js | xong / xong / xong | · | · | · | · | · | 3 / 0 / 0 / 3 | 0 | 0 (0) | 0 / 0 / 0 | — |
| validatorjs/validator.js | xong / xong / xong | · | · | · | · | · | 0 / 0 / 0 / 0 | 0 | 0 (0) | 0 / 0 / 0 | — |
| **Tổng (46 kho)** | | 0 | 5 | 12 | 5 | 12 | 92 / 1632 / 2696 / 2770 | 2678 | 69 (24) | 0 / 6 / 77 | |

### 39.5 Quyết định

| Tiêu chí | Giá trị | Ngưỡng | Kết quả |
|---|---|---|---|
| Lợi ích G | 12 ca, 12 kho | ≥ 3 | đạt |
| Chi phí | 2 678 / 12 ≈ **223** mục thêm mỗi ca | ≤ 20 | **không đạt** |
| Giữ ca đúng của C | không có ca để giữ (C: 0/46) | không mất ca | đạt theo cách dựng |

**Không tích hợp.** R giữ ở mức thử nghiệm, không tạo profile.

- **Độ nhạy:** tính mọi nhãn "chưa xác định" là "đúng" thì G = 13 và mỗi ca tốn khoảng 206 mục. Kết luận không đổi.

**Đọc kết quả:**
- **Cơ chế S lặp lại trên dữ liệu chưa từng dùng.** R tìm thêm 12/46 ca ở 12 kho độc lập, mà không công cụ hiện có nào
  thấy. CodeQL không thấy ca nào.
- **Nhưng cái giá gấp hơn 10 lần trần.** Điểm nghẽn là R không phân biệt được giá trị tin cậy với giá trị không tin cậy:
  - trong 31 vị trí R trúng bị xét "sai", 17 vị trí ở md-editor-v3 và grapesjs, phần lớn là tiền tố lớp CSS (`${prefix}`,
    `${pfx}`); phần còn lại là mã định danh, số và HTML đã dựng sẵn;
  - trên dữ liệu phát triển, giá trị bị báo rất đa dạng (`name`, `title`, `url`, `text`, `id`…), không tên nào trội;
  - phân biệt bằng tên hàm thoát còn đoán sai: ở cloudcmd, `Entity.encode` thiếu sót nên R bỏ qua.
- **S và R bổ sung cho nhau, nhưng cùng đắt.**
  - 5 ca S phát hiện đều là điểm ghi DOM (`innerHTML`, `dangerouslySetInnerHTML`);
  - 10/11 ca S của R là chuỗi HTML được trả về, đệm hay gửi đi.
- **Phân biệt luồng đã xử lý an toàn là khoảng trống thứ hai:** R vẫn báo mã đã vá ở 7/12 ca.

**Điểm nghẽn còn lại:**
1. **Nguồn:** cần biết giá trị đến từ đâu, chẳng hạn đầu vào thư viện hay dữ liệu từ xa, mới gạn được tiền tố và hằng.
   Đó là một truy vấn CodeQL từ đầu vào thư viện tới chuỗi HTML được trả về, và phải dựng lại CodeQL trên dữ liệu phát
   triển. Đầu vào thư viện chỉ là nguồn ở 9/17 ca S.
2. **Các nhóm không với tới được bằng luật ở điểm ghi:** E (11) và O (8), tức 19/49 ca cả hai bỏ sót ở dữ liệu phát
   triển. Đó là hàm thoát hay bộ làm sạch thiếu sót, và các lỗi không phải ghi HTML.
3. **Tập kiểm đã dùng:** 46 kho này đã chạy C, S và R, nên không còn độc lập cho phiên bản sau của ba cấu hình. Dự trữ
   71 ứng viên còn nguyên.

### 39.6 Lệnh, đầu ra, giới hạn

**Lệnh**, chạy từ gốc repo, thư mục `artifacts/cwe79-eval/xss-mechanism/`:
- **Phát triển:**
  - `dump_missed.py`, `mechanism_labels.py`, `semgrep_groups.py`;
  - `make_rules.py`; `rule_runner.py` qua Docker, `work-dev/`;
  - `dev_score.py`, `ctx_score.py`.
- **Tập kiểm:**
  - `heldout/used_by_measurement.py`, `heldout/build_heldout.py`;
  - `bash heldout/run_heldout.sh`;
  - `heldout/score_heldout.py --packets`;
  - xét tay: `heldout/make_review.py`;
  - `heldout/score_heldout.py --review=hit-review.json`;
  - `heldout/audit_missing.py`, `heldout/report_tables.py`.

**Đầu ra:** `DEV-ANALYSIS.md`, `heldout/REPORT-TABLES.md`, `heldout/score.json`, `heldout/DEVIATIONS.md`.

**Giới hạn:**
- người xét là trợ lý AI, không mù hoàn toàn với công cụ, vì dạng mã gợi ý công cụ;
- nhãn từ bản vá, vùng dương rộng;
- ca âm là vị trí đã vá;
- một ứng viên bị loại vì tên tệp không hợp lệ trên Windows.

## 40. Thiết kế lại luồng và thử từ đầu đến cuối cho CWE-78 Python: thẩm định theo từng lý do, `command-injection-v0.7` (2026-11-23, thử nghiệm)

**Mục tiêu:** kiểm chứng pipeline có vừa phát hiện thêm lỗi thật, vừa giảm cảnh báo sai so với CodeQL chạy riêng trên
cùng dữ liệu không. Hiện vật ở `artifacts/cwe78-redesign/`, không vào git:

- `dev/`: phân tích dữ liệu phát triển;
- `control/`: đối chứng tổng hợp;
- `heldout/`: giao thức, tập kiểm, lượt chạy, nhãn, chấm.

### 40.1 Đối chiếu luồng đang chạy với đề cương

Nguồn: chính văn bản đề cương (tệp PDF ở gốc repo, 16 trang, đọc bằng `pypdf`). Theo đề cương, quy trình dùng Semgrep
cùng một công cụ bổ trợ theo ngôn ngữ "để quét nhanh và tạo danh sách cảnh báo ban đầu, sau đó áp dụng CodeQL để phân
tích sâu có trọng tâm tại các vị trí đã được cảnh báo", rồi "chuẩn hóa và tổng hợp kết quả theo định dạng thống nhất
(hướng tới SARIF)". Mục thiết kế yêu cầu "xác định đầu vào/đầu ra và cách tổng hợp báo cáo thống nhất". Đánh giá so sánh
"số lượng cảnh báo đúng và sai ... trước và sau bước thẩm định".

| Bước | Đề cương | Luồng đang chạy (`command-injection-v0.5`, `v0.6`) | Luồng đề xuất (`command-injection-v0.7`) |
|---|---|---|---|
| Phát hiện | Semgrep và công cụ bổ trợ quét nhanh; CodeQL phân tích sâu tại vị trí đã báo | Hợp của CodeQL, Semgrep, Bandit trên cùng snapshot (điều chỉnh đã giải trình ở Chương 2). Mỗi công cụ một bước, có trạng thái `completed`, `partial` hay `failed`. Ở v0.6, tệp mà bước chạy dở bỏ qua được gom lại | Giữ nguyên. Trạng thái độ phủ của từng công cụ là đầu vào của bước thẩm định cho từng mục |
| Chuẩn hóa và gộp | Chuẩn hóa về SARIF, tổng hợp | Đơn vị theo lời gọi và vai trò đối số; ứng viên theo lời gọi. Cảnh báo không ghép được giữ riêng | Giữ nguyên. Đối số, luồng dữ liệu và lý do báo vẫn tách theo đơn vị và theo từng cảnh báo |
| Thẩm định | CodeQL thẩm định sâu; tiêu chí quyết định sau thẩm định | Xét cả ứng viên: một quy tắc thỏa là gạn cả mục. Cảnh báo bắt mẫu không chặn G1 hay G3 | **Theo từng lý do:** mỗi cảnh báo là một lý do và có trạng thái riêng. Chỉ gạn khi mọi lý do đã bị bác bỏ bằng bằng chứng cụ thể. Mục được giữ khi còn lý do mở, khi bằng chứng mâu thuẫn, hoặc khi thiếu dữ liệu ảnh hưởng tới quyết định |
| Báo cáo | Danh sách trước và sau thẩm định | Báo cáo trước–sau; SARIF hợp nhất có `suppressions` | Thêm sổ lý do ở chi tiết mục và trên giao diện. Mỗi kết quả SARIF mang trạng thái lý do của chính nó (`securityTriage.reason`) |

### 40.2 Sơ đồ luồng đề xuất

```mermaid
flowchart TD
    S[Snapshot cố định<br/>commit + SHA-256] --> D1 & D2 & D3
    subgraph Phát hiện
      D1[CodeQL<br/>2 truy vấn CWE-78]
      D2[Semgrep CE<br/>4 luật thượng nguồn]
      D3[Bandit<br/>B602–B607, B609]
    end
    D1 & D2 & D3 --> N[Chuẩn hóa SARIF<br/>cảnh báo gốc + trạng thái + tệp bỏ qua]
    N --> L[Bộ định vị lời gọi Python AST]
    L --> U[Gộp: đơn vị = lời gọi + vai trò đối số<br/>ứng viên = lời gọi]
    N --> E1[Bằng chứng CodeQL<br/>truy vấn an toàn, G1]
    N --> E2[Bằng chứng Semgrep v0.2<br/>nhánh chết G3, phần tử argv G8]
    L --> P[Chứng minh của hệ thống<br/>lệnh hằng G2, argv hằng G8]
    U --> R{Sổ lý do:<br/>mỗi cảnh báo một dòng}
    E1 & E2 & P --> R
    R -->|mọi lý do bị bác bỏ| F[Đã gạn<br/>giữ cảnh báo gốc + bằng chứng]
    R -->|còn lý do mở / mâu thuẫn / thiếu dữ liệu| K[Danh sách rà]
    F & K --> O[Báo cáo trước–sau + chi tiết mục + SARIF<br/>mỗi kết quả có trạng thái lý do]
```

### 40.3 Đầu vào, đầu ra và trách nhiệm từng bước

| Bước | Đầu vào | Đầu ra | Trách nhiệm |
|---|---|---|---|
| Phát hiện | Snapshot, hồ sơ đã ghim hash | SARIF thô của từng công cụ; bản ghi bước (trạng thái, thời gian, tệp bỏ qua) | Chạy độc lập từng công cụ, không công cụ nào lọc kết quả của công cụ khác; ghi nguồn của mọi cảnh báo |
| Chuẩn hóa và gộp | SARIF thô, mã nguồn | Cảnh báo chuẩn hóa; đơn vị (lời gọi + vai trò đối số); ứng viên (lời gọi) | Gom cảnh báo về cùng thao tác; không mất cảnh báo nào (`assert_finding_conservation`); cảnh báo không ghép được giữ riêng |
| Thẩm định | Ứng viên; khẳng định của từng luật (`rule-claims-v3`); bằng chứng của các bước bằng chứng; chứng minh của hệ thống; tệp chưa phân tích | Quyết định của ứng viên kèm sổ lý do: mỗi cảnh báo có trạng thái, quy tắc bác bỏ hoặc mã lý do giữ | Chỉ gạn khi mọi lý do đã bị bác bỏ; luồng dữ liệu chỉ bị bác bỏ bằng bằng chứng về luồng (G1, G3); lý do bắt mẫu chỉ bị bác bỏ bằng chứng minh lệnh là hằng có hai nguồn (G2, G8) |
| Báo cáo | Quyết định, cảnh báo gốc | `GET /scans/{id}/report`, `/units/{id}` (có sổ lý do), `/report.sarif` (mỗi kết quả có `reason`) | Truy được từ mục rà hay mục đã gạn về bằng chứng và kết quả SARIF gốc |

**Trạng thái của một lý do:**

- `refuted`: bị bác bỏ bằng bằng chứng của một quy tắc có tên;
- `refuted_under_assumption`: bị bác bỏ theo giả định A1 đã khai báo. Hiện chỉ dùng cho Bandit B607;
- `open`: chưa có bằng chứng nào trả lời;
- `contradicted`: chứng minh lệnh hằng gặp một luồng dữ liệu chưa bị bác bỏ;
- `not_checked`: thiếu dữ liệu, chẳng hạn lượt chạy dở, bước bằng chứng lỗi, hay tệp không được mọi công cụ phân tích.

### 40.4 Thành phần dùng lại và thành phần sửa

| Thành phần | Dùng lại hay sửa | Ghi chú |
|---|---|---|
| Bộ điều hợp công cụ, `pipeline.py`, `semgrep.py`, `bandit.py`, `bandit_report.py`, `process.py` | Dùng lại nguyên | Bị ghim hash bởi các giao thức trước |
| Chuẩn hóa SARIF, `unanalysed_files` (v0.6) | Dùng lại nguyên | |
| Bộ định vị `sinks_python.py`, gộp `reconcile.py`, khẳng định luật `claims.py`, `assess.py`, `evidence.py` (G2) | Dùng lại nguyên | Bị ghim hash; G2 dùng nguyên chứng minh `whole_command_literal_v1` |
| `app/triage/adjudicate.py` | Sửa, chỉ bật theo khóa | Thêm chế độ `per-reason-v1` (`_decide_per_reason`) và quy tắc G8. Không có khóa thì quyết định và phiên bản như cũ |
| `app/triage/argv_proof.py` | Mới | Chứng minh `constant_argv_v1`, đọc bằng chứng Semgrep theo phần tử |
| `rules/semgrep/command-injection-evidence-v0.2/` | Mới | Ba luật nhánh chết của v0.1, chép nguyên byte, cộng hai luật argv; 27 ca kiểm |
| `app/workflows/scans/analysis.py`, `app/scanners/profile.py` | Sửa | Nối chế độ mới; kiểm khóa `reasons` |
| `app/workflows/scans/report.py`, `service.py` | Sửa | `securityTriage.reason` trên mỗi kết quả SARIF; mã lý do mới được phân loại trạng thái bằng chứng |
| Giao diện, trang chi tiết mục | Sửa | Bảng "Lý do báo và trạng thái" |
| Hồ sơ `profiles/command-injection-v0.7/` | Mới | Bằng v0.6, chỉ khác khối `adjudication` của Python |

### 40.5 Dữ liệu phát triển: cảnh báo sai còn giữ (bước 2)

Chỉ dùng đầu ra đã lưu của E9, E10 và tập theo cơ chế của bước 5. Không chạy lại nhánh đo nào
(`dev/collect_dev.py`, `dev/make_sample.py`, `dev/dev-labels.py`).

- **Gom:** 943 mục rà ở 24 kho. cpython chiếm 618 mục, và tập theo cơ chế được chọn theo lượt chạy dở, nên cơ chế chỉ
  được đếm trên E9 và E10.
- **Rà:** mẫu 110 mục, chọn theo kho, tối đa 8 mục mỗi kho, cộng mọi mục có CodeQL.
  - Gói không ghi công cụ; quy tắc gán nhãn viết trước (`dev/LABEL-RULES-DEV.md`, giả định A1, A2).
  - Kết quả: 49 sai, 41 chưa xác định, 20 đúng. Cả 20 mục đúng là vị trí có nhãn; người rà đã gán 16 trong số đó là
    "chưa xác định" trước khi đối chiếu nhãn.
- **Mục của CodeQL:** 13 mục, gồm 9 đúng, 4 chưa xác định, 0 sai.
- **Cơ chế sai lặp lại theo số kho:**

| Cơ chế | Mục | Kho |
|---|---|---|
| Danh sách argv toàn hằng (chuỗi hằng, `sys.executable`), viết tại lời gọi hoặc gán một lần | 15 | 8 |
| argv gồm hằng và đường dẫn do chương trình tự tạo (thư mục tạm, `tmp_path`) | 11 | 8 |
| Chuỗi lệnh hằng mà G2 không nhận (ký tự `*`, đường dẫn tuyệt đối, biểu thức điều kiện) | 6 | 4 |
| Cảnh báo B604 ở lời gọi không chạy tiến trình (`shell=self`) | 3 | 1 |
| Khác (giá trị từ nơi gọi trong mã kiểm thử, đầu vào của người vận hành) | 14 | — |

- **Cơ chế chọn:** danh sách argv toàn hằng. Nó lặp lại ở nhiều kho, và bằng chứng nằm ngay trong lời gọi, nên kiểm
  được bằng hai nguồn độc lập.
- **Cơ chế đường dẫn do chương trình tạo:** không chọn, vì muốn chứng minh phải mô hình hóa `tempfile`, fixture của pytest
  và nơi gọi.

### 40.6 Quy tắc G8 và thẩm định theo từng lý do (bước 2)

- **Chứng minh của hệ thống** (`constant_argv_v1`):
  - lời gọi là `subprocess.run`, `call`, `check_call`, `check_output` hay `Popen`;
  - đối số lệnh là danh sách hay bộ viết ngay tại lời gọi;
  - mọi phần tử là đúng một chuỗi hằng, hay `sys.executable` với `sys` là mô-đun chuẩn;
  - không có đối số vị trí khác, và không có từ khóa nào đổi được lệnh: `env`, `executable`, `preexec_fn`, `**kwargs`
    đều làm hỏng chứng minh;
  - dòng của lời gọi là ASCII.
- **Nguồn thứ hai** là Semgrep CE:
  - `st-argv-element` phải báo đủ mọi phần tử, nghĩa là Semgrep liệt kê cùng các phần tử;
  - `st-argv-constant-element` phải báo từng phần tử là hằng.
  - Luật hằng có một biểu thức chính quy neo cả phần tử. Lý do: `metavariable-pattern` khớp cả bên trong phần tử, nên
    `"%s" % v` hay `f"a{v}b"` cũng khớp `"..."`. Lỗi này lộ ra khi kiểm trên ca tổng hợp.
- **Lý do được G8 bác bỏ:** mọi lý do bắt mẫu tại lời gọi, trừ B609 (ký tự đại diện). B607 (chương trình tìm qua `PATH`)
  bị bác bỏ theo giả định A1, và quyết định ghi `assumptions: ["A1"]`.
- **Luồng dữ liệu:** G8 không bác bỏ một luồng; chứng minh hằng gặp luồng chưa bị bác bỏ thì ghi `contradicted` và giữ
  mục.
- **Chặt hơn v0.6:** G1 và G3 nay chỉ gạn khi mọi lý do bắt mẫu tại lời gọi cũng đã bị bác bỏ.
- **Dự báo trên dữ liệu phát triển** (`dev/dev_replay.py`; hai luật Semgrep mới chạy trên archive đã lưu của các tệp liên
  quan, chỉ để phát triển):
  - G8 gạn 22/231 mục rà đã định vị, ở 8 kho;
  - 9 mục có nhãn, đều sai; không mục nào trúng vị trí có nhãn;
  - 19/22 mục cần giả định A1.

### 40.7 Kiểm thử

- **Luật Semgrep v0.2:** `tests/check.py` trong image worker đạt 27/27 (13 ca nhánh chết, 14 ca argv).
- **`tests/triage/test_per_reason.py`:** 12 kiểm thử của sổ lý do:
  - hai luồng, chỉ một bị bác bỏ: giữ, sổ ghi rõ luồng nào; cùng công cụ và khác công cụ;
  - cả hai bị bác bỏ: gạn;
  - bước bằng chứng lỗi: giữ, `not_checked`;
  - chứng minh hằng gặp luồng chưa bị bác bỏ: `contradicted`;
  - Semgrep thiếu một phần tử; B609;
  - phạm vi của lượt chạy dở;
  - không có chế độ mới thì như cũ.
- **`tests/triage/test_argv_proof.py`:** 22 kiểm thử biên của chứng minh.
- **`tests/workflows/scans/test_per_reason_scan.py`:** 5 kiểm thử tích hợp, cả lượt quét Python qua mã thật (định vị,
  gộp, thẩm định, lưu, xuất SARIF):
  - v0.7 và v0.6 trên cùng đầu vào khác nhau chỉ ở quyết định;
  - bước bằng chứng chạy dở thì không gạn gì;
  - SARIF xuất ra mang trạng thái lý do của từng cảnh báo;
  - hồ sơ v0.7 chỉ khác v0.6 ở khối thẩm định.
- **Giao diện:** `tests/integration/scans/adjudication.test.tsx` thêm một ca cho bảng lý do.
- **Toàn bộ bộ kiểm thử:**
  - backend 1 009 đạt, 2 bỏ qua, độ phủ 94 %; ruff, mypy sạch;
  - frontend `npm run check` đạt, 99 kiểm thử.
- **Đối chứng tổng hợp trên stack thật** (`control/`, image khóa):
  - 17 cảnh báo → 7 ứng viên;
  - v0.5 gạn 1 (G2), v0.7 gạn 3 (G2 và 2 G8);
  - lời gọi có tham số, có `env=`, có `*` và lời gọi nhận luồng từ request đều được giữ;
  - phép so sánh v0.7 với v0.5: 7/7 đơn vị không đổi, 0 cảnh báo mới;
  - 17/17 kết quả SARIF có trạng thái lý do.

### 40.8 Giao thức và tập kiểm (bước 3)

- **Giao thức:** `heldout/PROTOCOL-HELDOUT.md`, chốt 2026-11-23T05:23:32Z, 29 tệp băm. Chốt trước khi tải nguồn ca.
  - Script chấm được chạy thử trên đối chứng tổng hợp, rồi băm lúc 05:27:20Z, trước lượt chạy đầu.
  - Image khóa có tag `cwe78-redesign-lock`: worker `c47ca785…`, api `116d1a7b…`.
- **Nguồn:** NVD CWE-78 và CWE-77 có tham chiếu commit GitHub, ở kho chưa từng đo (`used-by-measurement.json`, 2 609 kho).
  Hai nguồn GHSA `pip` đã cạn ở E9 và E10.
- **Chọn ca:** theo ngày công bố mới nhất trước, với tiêu chí và lớp loại trừ X0–X7 của E9.
  - 200 kho được xét hết: 166 X1, 11 X0, 6 X2, 4 X3, 2 X4.
  - Còn **11 ca ở 11 kho**, 17 vị trí có nhãn, gán từ bản vá trước khi chạy công cụ (`label_specs.py`, `labels.json`).
  - Không đủ 15 ca dự kiến, vì danh sách đã hết.
- **Cấu hình:**
  - C, S, B chạy riêng (`arm_runner.py` của E9);
  - C∪S∪B;
  - P_cur (`command-injection-v0.5`) và P_new (`command-injection-v0.7`) qua API.
  - Mỗi snapshot trước vá chạy một lần mỗi cấu hình, 05:38:53–05:50:37Z.
- **Cùng đơn vị đếm:** cùng commit, cùng phạm vi tệp và cùng ứng viên của P_cur. Cảnh báo và khóa ứng viên của v0.5 và
  v0.7 trùng nhau ở cả 11 kho, và mọi cảnh báo chạy riêng khớp một cảnh báo của pipeline.
- **Nhãn cảnh báo sai:** 122 ứng viên, gồm:
  - mọi mục có CodeQL, mọi mục bị gạn, mọi mục trúng vị trí;
  - tối đa 10 mục mẫu mỗi kho.
  - Gán bởi hai tác tử AI độc lập trên gói không ghi công cụ, theo quy tắc của dữ liệu phát triển.
- **Sai lệch:** S1–S9 ở `heldout/DEVIATIONS.md`. Đáng kể nhất:
  - S5: lần ghép nhãn đầu chạy trước khi người gán nhãn A sửa xong, nhưng bản sửa không đổi số nào;
  - S7: mức giấu thông tin dựa trên lời tự khai của hai tác tử;
  - S9: yêu cầu báo thêm của người dùng đến sau khi khóa giao thức.

### 40.9 Kết quả (`heldout/REPORT-HELDOUT.md`, `score.json` `65839ee6…`)

| Kho | Ca C / P_new | Ca thêm so với C (công cụ) | Sai đã xác nhận C / P_cur / P_new | Gộp: cảnh báo → ứng viên | Giảm do thẩm định P_cur / P_new | Mục P_new chưa đủ nhãn | Chạy dở |
|---|---|---|---|---|---|---|---|
| webrecorder/browsertrix | không / không | — | 0 / 2 / 2 | 4 → 2 | 0 / 0 | 0 / 2 | — |
| xiaoyunjie/openvpn-cms-flask | không / không | — | 0 / 0 / 0 | 2 → 1 | 0 / 0 | 0 / 1 | — |
| DEMON1A/Discord-Recon | không / có | có (B, S) | 0 / 0 / 0 | 41 → 21 | 0 / 0 | 14 / 21 | — |
| web2py/web2py | có / có | — | 0 / 11 / 9 | 34 → 21 | 0 / 2 (G2) | 8 / 19 | C, B, P |
| hap-wi/roxy-wi | có / có | — | 0 / 7 / 7 | 50 → 42 | 0 / 0 | 30 / 42 | — |
| ajenti/ajenti | không / không | — | 0 / 24 / 3 | 120 → 65 | 0 / 21 (G8) | 35 / 44 | B, P |
| bildsben/iTunesRPC-Remastered | không / có | có (B) | 0 / 4 / 4 | 10 → 7 | 0 / 0 | 2 / 7 | — |
| bit-team/backintime | không / có | có (B) | 0 / 11 / 4 | 89 → 68 | 0 / 7 (G8) | 56 / 61 | — |
| fedora-selinux/setroubleshoot | không / có | có (B) | 0 / 1 / 0 | 7 → 5 | 0 / 1 (G8) | 0 / 4 | B, P |
| themoken/canto-curses | không / có | có (B) | 0 / 1 / 0 | 5 → 4 | 0 / 1 (G8) | 1 / 3 | — |
| Bcfg2/bcfg2 | không / có | có (B) | 0 / 6 / 4 | 49 → 34 | 0 / 2 (G2, G8) | 26 / 32 | B, P |
| **Tổng** | **2 / 8** | **6** | **0 / ≥67 / ≥33** | **411 → 270** | **0 / 34** | **172 / 236** | **4 kho** |

| Cấu hình | Ca đúng | Sai đã xác nhận | Mục chưa phân xử | Tổng mục rà | Sai đã xác nhận / ca đúng |
|---|---|---|---|---|---|
| CodeQL | 2 | 0 | 2 | 8 | 0 |
| Semgrep | 1 | 1 | 18 | 27 | 1,0 |
| Bandit | 8 | 67 | 172 | 270 | 8,4 |
| C∪S∪B | 8 | 67 | 172 | 270 | 8,4 |
| P_cur | 8 | 67 | 172 | 270 | 8,4 |
| P_new | 8 | 33 | 172 | 236 | 4,1 |

- **Phát hiện:**
  - **K1 đạt:** hai ca của C (web2py, roxy-wi) còn trong danh sách rà của P_new.
  - **K2 đạt:** P_new thêm 6 ca ở 6 kho. 5 ca chỉ nhờ Bandit; Discord-Recon nhờ Bandit và Semgrep.
  - P_new phát hiện đúng những ca Bandit chạy riêng phát hiện, bằng hợp C∪S∪B. Không ca nào vượt hợp, đúng như cấu tạo.
  - Ba ca mọi công cụ bỏ sót:
    - browsertrix (`asyncio.create_subprocess_shell`);
    - openvpn-cms-flask (chỉ bộ chạy chung được báo, không có luồng tới nơi gọi);
    - ajenti (`pexpect.spawn`).
- **Cảnh báo sai:**
  - **K3 không đạt:** CodeQL có 0 cảnh báo sai đã xác nhận (8 mục: 6 đúng, 2 chưa xác định), P_new ít nhất 33.
  - Trong phạm vi đã gán nhãn, phép đo không có dư địa để chứng minh giảm thêm so với CodeQL.
  - Giữa hai pipeline: 34 cảnh báo sai đã xác nhận bị gạn, danh sách rà 270 → 236 mục (−13 %).
  - Cặp cận dưới 67 và 33 không đọc là giảm một nửa: 34 mục bị gạn đều có nhãn, nhưng chỉ 88/236 mục còn lại trong danh sách rà của P_new được gán nhãn.
- **Gộp và thẩm định:**
  - Gộp: 411 cảnh báo thành 270 ứng viên (−141), như nhau ở hai pipeline.
  - v0.5 gạn 0 mục: 4 lượt chạy dở thì không xét gạn, và ở 7 kho còn lại không mục nào thỏa G2.
  - v0.7 gạn 34 mục, đều có nhãn `sai`: G8 31 mục ở 5 kho, G2 3 mục (phạm vi theo từng mục của v0.6).
- **Tách các thay đổi** (không có nhánh v0.6 chạy riêng):
  - 23/31 mục G8 ở lượt chạy dở. Chúng chỉ được xét nhờ phạm vi theo từng mục của v0.6, mà phạm vi này trước đó chưa có
    phép kiểm nào trên dữ liệu thật cho ra mục để xét;
  - 8/31 mục G8 ở lượt hoàn tất.
- **Giả định A1:** 30/31 mục G8 gạn cần A1 (B607). Bỏ A1 thì G8 chỉ giảm cảnh báo sai ở 1 kho (ajenti, 1 mục).
- **Sổ lý do:**
  - 411 lý do: 343 mở, 34 bác bỏ, 33 bác bỏ theo A1, 1 chưa kiểm;
  - không lý do nào mâu thuẫn, không luồng nào bị bác bỏ.
  - Trên tập này, sổ lý do không đổi quyết định nào so với cách gạn cũ cộng G8: không lý do nào ở trạng thái mâu thuẫn, không luồng dữ liệu nào bị bác bỏ, và 34 mục bị gạn chỉ có lý do bắt mẫu. Nhánh giữ mục khi mâu thuẫn hay khi một luồng còn mở mới chỉ được kiểm trong kiểm thử và đối chứng tổng hợp.
- **Cảnh báo sai còn lại** trong danh sách rà P_new (ít nhất 33):
  - chuỗi lệnh hằng mà G2 không nhận: 10 mục, 5 kho;
  - lệnh định dạng từ giá trị cục bộ hằng: 7 mục, 1 kho;
  - argv gồm hằng và đường dẫn do chương trình tạo: 3 mục, 3 kho;
  - danh sách argv hằng gán vào biến cục bộ: 3 mục, 2 kho;
  - khác: 10 mục.
- **Nhãn:**
  - Nhãn gồm 67 sai, 31 đúng và 24 chưa xác định.
  - Độ phủ nhãn theo nguồn công cụ:
    - mục có CodeQL: 8/8;
    - có Semgrep, không CodeQL: 15/26;
    - chỉ Bandit: 99/236.
  - Hai gói trúng vị trí có nhãn bị tác tử gán khác `đúng`:
    - iTunesRPC: `sai`, vì nơi gọi duy nhất truyền đường dẫn tệp tạm. Nếu bỏ ca này, P_new thêm 5 ca;
    - web2py: `chưa xác định`.

### 40.10 Quyết định

- **Không tuyên bố đạt đồng thời hai mục tiêu.** P_new giữ đủ ca của CodeQL và tìm thêm 6 ca. Nhưng nó có ít nhất 33 cảnh
  báo sai đã xác nhận, so với 0 của CodeQL. Cái giá: 236 mục rà cho 8 ca, so với 8 mục cho 2 ca.
- **Thiết kế mới cho nhóm lỗi tiếp theo** (D1–D3 đạt):
  - D1–D3 đo G8 và phạm vi chạy dở, không đo riêng sổ lý do;
  - đề xuất dùng lại sổ lý do, cách xử lý mâu thuẫn và thiếu dữ liệu, và cách truy về SARIF. Lý do: trên tập này nó không
    làm mất ca, không gạn nhầm, và cho truy vết từng lý do. Lợi ích đo được không đến từ nó;
  - không dùng lại G8;
  - nhóm tiếp theo cần điều kiện bác bỏ riêng có hai nguồn, đo trên dữ liệu của nhóm đó.
- **`command-injection-v0.7` giữ là hồ sơ thử nghiệm:**
  - lợi ích của G8 gần như hoàn toàn dựa vào A1;
  - 23/31 mục G8 gạn nhờ phạm vi chạy dở của v0.6;
  - tập kiểm chỉ có 11 ca.
- **Điểm nghẽn còn lại:**
  - phần lớn cảnh báo sai còn lại là lệnh hằng dưới dạng khác, nằm ngoài G2 và G8 v1;
  - 172/236 mục của P_new chưa được phân xử;
  - ba ca mọi công cụ bỏ sót cần mô hình hóa thêm lời gọi tiến trình (`asyncio`, `pexpect`) hay nối bộ chạy chung với nơi
    gọi.

### 40.11 Lệnh, đầu ra, giới hạn

```
python -X utf8 artifacts/cwe78-redesign/heldout/build_heldout.py fetch|candidates|files N|snapshot CVE
python -X utf8 -I artifacts/cwe78-redesign/heldout/build_labels.py
python -X utf8 artifacts/cwe78-redesign/heldout/run_heldout.py arms|pipeline
python -X utf8 -I artifacts/cwe78-redesign/heldout/make_packets.py
python -X utf8 -I artifacts/cwe78-redesign/heldout/merge_labels.py
python -X utf8 -I artifacts/cwe78-redesign/heldout/score.py
python -X utf8 -I artifacts/cwe78-redesign/heldout/report_tables.py > REPORT-TABLES.md
```

- **Đầu ra:** `score.json`, `REPORT-TABLES.md`, `per-repo-vi.md`, `describe.json`, `fp-labels-detail.json`.
- **Kiểm băm:** các manifest giao thức, bản dựng, chấm, gói rà và manifest của E9 đều khớp khi kiểm lại sau khi chấm.
- **Giới hạn:**
  - 11 ca ở 11 kho;
  - nhãn do AI gán, không có người rà thứ hai;
  - số sai của pipeline là cận dưới;
  - tập được gán nhãn chọn theo kho, không theo nguồn công cụ;
  - mức giấu thông tin dựa trên lời tự khai.

## 41. Sổ lý do cho CWE-22 Python: `path-traversal-v0.4` (2026-11-23, thử nghiệm)

**Mục tiêu:**

- dùng lại sổ lý do của mục 40 cho thẩm định có bằng chứng của CWE-22 Python;
- kiểm chứng người rà truy được vì sao từng cảnh báo CodeQL được giữ hay bị gạn;
- đo xem bước thẩm định gạn được bao nhiêu cảnh báo sai mà vẫn giữ các ca đúng đã biết.

Hiện vật ở `artifacts/cwe22-ledger/`, không vào git: `REPORT.md`, `DEVIATIONS.md`, `replay/`, `rescans/`, `control*/`, `e2e/`,
`history/`.

### 41.1 Đối chứng đã chốt

- **Hồ sơ hiện tại:** `path-traversal-v0.2`.
  - CodeQL 2.27.1, pack `rules/codeql/path-traversal-v0.2`.
  - Truy vấn gốc `st/cwe-22/none` và truy vấn có bằng chứng an toàn `st/cwe-22/all`, chạy trên một database.
  - G1: gạn vị trí khi truy vấn bằng chứng không còn báo vị trí đó.
- **Ba cấu hình:** CodeQL riêng, `v0.2`, `v0.4`.
- **Điều giữ nguyên giữa ba cấu hình:** cùng commit, cùng phạm vi tệp, cùng nhãn. Cấu hình Python của `v0.4` là chính tệp
  của `v0.2`.
- **Hồi quy trên hiện vật cũ:**
  - mọi lượt CWE-22 đã lưu (251 lượt, 3 114 vị trí). Kỳ vọng E1–E4 được viết và băm trước khi chạy;
  - SARIF `none`/`all` của đợt C.
- **Không dựng tập kho mới.** Trên lượt hoàn tất có vùng mã, sổ lý do quyết định như `v0.2` theo cách dựng; một tập mới chỉ
  đo lại G1. Các nguồn có nhãn CWE-22 đều đã đo một lần.

### 41.2 Thiết kế

- **Mã:**
  - `app/triage/safety_ledger.py`: hàm thuần, chỉ dùng thư viện chuẩn, phiên bản `safety-evidence-ledger-v1`;
  - `app/workflows/scans/reason_ledger.py`;
  - nối vào `task.scan_snapshot` sau `scan_language_evidence`.
- **Hồ sơ:** `profiles/path-traversal-v0.4/`, khóa `"adjudication": {"reasons": "per-reason-v1"}`. `profile.py` không đổi.
- **Luồng:**
  - một luồng là một cặp (sink, nguồn);
  - nguồn lấy từ `relatedLocations` của kết quả, vì CodeQL gộp các hàng của một sink vào một kết quả;
  - nguồn được nhận diện bằng URI cộng toàn bộ vùng mã.
- **Quyết định:**
  - Luồng **bị bác bỏ** khi truy vấn bằng chứng không còn báo nó. Còn báo thì luồng **còn mở**, kèm `evidence_raw_ids`.
  - Vị trí bị gạn chỉ khi mọi luồng của mọi cảnh báo gốc tại đó đều bị bác bỏ.
  - Lượt dở: giữ ở U, quyết định `EV_KEPT_RUN_INCOMPLETE`, `not_checked`, `run_incomplete`.
  - Không có vùng mã, cảnh báo không nêu nguồn, hay nguồn lạ: giữ ở P1, `EV_KEPT_NOT_COMPARED`, `not_checked`.
  - Luồng không tách được: `open`.
- **Truy vết:**
  - **API:** chi tiết mục cho mỗi cảnh báo thô `sarif_run_index` và `sarif_result_index`. `router.get_unit` lấy chúng từ
    `report.sarif_positions`; `report.py` và `service.py` (đang ghim) không đổi.
  - **Giao diện:** bảng sổ lý do có `raw_id` và cột luồng; nút "Mở kết quả trong report.sarif".
  - **SARIF:** `securityTriage.reason`.
- **Lỗi có sẵn đã sửa:** khung chi tiết luôn rộng 384 px.

### 41.3 Kiểm thử

- **Hành vi trên dữ liệu tổng hợp:** `tests/triage/test_safety_ledger.py`, 8 kiểm thử.
- **Tích hợp:** `tests/workflows/scans/test_path_traversal_ledger.py`, 5 kiểm thử:
  - `v0.2` và `v0.4` cùng khóa, mức và trạng thái;
  - SARIF, vị trí SARIF;
  - lượt dở, nguồn lạ.
- **Giao diện:** `adjudication.test.tsx`, 2 ca mới.
- **Trình duyệt trên stack đầy đủ:** `tests/e2e/path-traversal-ledger-full-stack.spec.ts`, 3/3 đạt.

### 41.4 Kết quả

Bảng theo kho ở `REPORT.md` mục 6 và Chương 3 §3.3.19.

- **Quyết định trùng `v0.2`:**
  - 4 kho chạy lại: 13 vị trí, `compare` không đổi, 0 cảnh báo mới;
  - 3 094/3 094 vị trí phát lại so với mã hiện tại;
  - đợt C 8/8;
  - 4 đối chứng tổng hợp chạy CodeQL thật.
- **E1 không đạt ở 6/3 114 vị trí** so với giá trị đã lưu: hàng tạo trước cột `disposition`, mang giá trị mặc định
  `review` (D1, xác nhận bằng truy vấn).
- **Ca hai luồng, một bị bác bỏ:** 0 trong 172 vị trí nhiều nguồn. Đầu vào tổng hợp `control3/` (CodeQL thật) cho một
  luồng bị bác bỏ, một luồng còn mở, và mục được giữ.
- **Giảm cảnh báo sai so với CodeQL** (của G1 trong `v0.2`):
  - kịch bản chính: 3/13 vị trí bị gạn, đều sai; 1/1 ca đúng có nhãn bổ sung được giữ;
  - kịch bản thận trọng: 0.
  - Đợt B (lịch sử, không phát lại được): giữ 4/4 ca đúng, gạn 0/9 cảnh báo sai có nhãn.

### 41.5 Quyết định và đề xuất

- **Sổ lý do bổ sung khả năng truy vết, không đổi quyết định.** `path-traversal-v0.4` giữ mức thử nghiệm. Đưa vào hồ sơ ghép
  chỉ qua một phiên bản ghép mới.
- **Dùng sổ lý do cho mọi nhóm có quy tắc gạn.** Trước hết là G6 (CWE-22 JavaScript, mỗi vị trí liên quan trong lời gọi),
  rồi G7. Mọi quy tắc gạn mới phải ghi lý do theo từng cảnh báo và từng luồng.
- **Chưa thêm cho nhóm chỉ phát hiện và giữ** (CWE-89, CWE-79, CWE-918): các nhóm này chưa có điều kiện bác bỏ.
- **Giới hạn:**
  - một luồng là một nút nguồn CodeQL: với Flask, mọi luồng từ `request` gộp làm một. `control4/` quan sát được điều
    này trên CodeQL thật;
  - SARIF chỉ có trạng thái theo cảnh báo;
  - 13 vị trí;
  - nhãn bổ sung do assistant gán, không mù.

### 41.6 Lệnh

```
python -X utf8 artifacts/cwe22-ledger/replay/replay.py export|replay
python -X utf8 artifacts/cwe22-ledger/replay/check_current_v02.py
python -X utf8 artifacts/cwe22-ledger/replay/wave_c_sarif.py
python -X utf8 artifacts/cwe22-ledger/history/wave_b_history.py
python -X utf8 artifacts/cwe22-ledger/collect.py --compare OUTDIR NAME=SCAN:BASELINE ...
python -X utf8 artifacts/cwe22-ledger/e2e/build_expected.py
FULL_STACK_URL=http://127.0.0.1:5173 FULL_STACK_LEDGER_EXPECTED=../artifacts/cwe22-ledger/e2e/expected.json \
  npx playwright test path-traversal-ledger-full-stack
```

## 42. Hoàn thiện luồng CWE-22 trên Python và JavaScript/TypeScript: sửa D6, sổ lý do cho G6, tập kiểm mới, nhánh phát hiện bổ sung (2026-11-23, thử nghiệm)

Mục tiêu: bàn giao bản chạy được trên stack thật, phép đối chứng theo từng kho và quyết định tích hợp dựa trên kết quả.
Hiện vật nằm ở `artifacts/cwe22-completion/` (`REPORT.md`, `DEVIATIONS.md`) và `artifacts/cwe22-detection/`.

### 42.1 Sửa D6 trên Python: `path-traversal-v0.5`

- **D6 (mục 41):** ledger v1 gạn một vị trí khi truy vấn bằng chứng im lặng, kể cả khi cảnh báo gốc không nêu nguồn.
- **Sửa:** `app/triage/safety_ledger_v2.py` (`safety-evidence-ledger-v2`) chạy nguyên ledger v1, rồi giữ mọi vị trí có
  luồng không gọi tên được:
  - cảnh báo gốc không nêu nguồn: `baseline_alert_names_no_source`;
  - kết quả bằng chứng không nêu nguồn: `evidence_result_names_no_source`;
  - quyết định `EV_KEPT_SOURCES_UNKNOWN`, P1;
  - mọi mục và mọi luồng `not_checked`; lý do nêu các `raw_id`.
- **Giữ nguyên:** `v0.4` và `safety_ledger.py`; băm của chúng vẫn khớp `REPLAY.sha256` của mục 41.
- **Kiểm thử:**
  - `test_safety_ledger_v2.py`, 5 kiểm thử: thiếu nguồn khi bằng chứng im lặng và khi bằng chứng còn báo, kết quả bằng
    chứng thiếu nguồn, nhiều luồng, lượt chạy dở;
  - `test_cwe22_ledgers_composite.py`: thành viên Python trong hồ sơ ghép, và một lượt chạy dở mà mọi cảnh báo vẫn nằm
    trong đúng một đơn vị.
- **Phát lại** (kỳ vọng băm trước khi chạy): 263 lượt, 3 135 vị trí, 0 vị trí thiếu nguồn. Kết quả: 0 quyết định đổi, sổ
  lý do trùng 3 135/3 135.

### 42.2 Sổ lý do cho G6: `path-traversal-js-v0.4`, hồ sơ ghép `multi-cwe-v0.18`

- **Mã:** `app/triage/path_evidence_ledger.py` (`path-evidence-ledger-v1`) nhận quyết định của G6. `path_evidence.py` vẫn
  bị ghim bởi `LOCK-G6.json`.
- **Mỗi cảnh báo có một mục sổ, gồm:**
  - trạng thái;
  - 8 điều kiện của G6, mỗi điều kiện đúng, sai hay chưa xét;
  - phạm vi bằng chứng: vị trí, lời gọi, các vị trí khác trong lời gọi;
  - các luồng;
  - kết quả đối chứng và kết quả bằng chứng (`raw_id`), kèm thông điệp nêu cấu hình multer;
  - các giả định: `checked_by_query` hay `declared`.
- **Thay đổi tác động tới quyết định:** chỉ một. Đơn vị G6 gạn bị giữ lại khi vùng lời gọi của nó còn cảnh báo khác của
  thành viên chưa bị bác bỏ (`another_alert_in_the_call_not_refuted`, `F6_KEPT_CALL_NOT_COVERED`). Các thay đổi còn lại chỉ
  cải thiện truy vết.
- **`multi-cwe-v0.18`:** `v0.12` với hai thành viên CWE-22 mới. Ledger được nối vào `families.scan_language_families`.
- **Giao diện:** cột "Bằng chứng G6"; mỗi cảnh báo thô có vị trí của nó trong `report.sarif`.
- **Phát lại** (kỳ vọng băm trước khi chạy): 201 lượt bằng chứng, trong đó 41 lượt có cảnh báo, 269 đơn vị.
  - **K1:** 269/269 trùng giá trị đã lưu, sau khi sửa lỗi khóa so sánh của script (D1).
  - **K2:** 0 quyết định đổi; 135 đơn vị G6 gạn ở 9 kho, 9 chữ ký cấu hình.
  - **K3:** đạt.

### 42.3 Hướng phát hiện bổ sung

- **Rà dữ liệu phát triển** (`artifacts/cwe22-detection/dev-misses/REPORT.md`, `misses.json`):
  - **JS:** CodeQL báo 20/152 vị trí lỗi đã biết. Hai nguyên nhân lặp lại ở ít nhất 3 code base độc lập:
    - `StartsWithDirSanitizer` nhận phép kiểm tiền tố không có dấu phân cách: 3 code base;
    - tham số API thư viện không được coi là nguồn: 4 code base.
  - **Python:** 0/10 vị trí CVE trên mã thật; các vị trí bỏ sót không có cơ chế chung nào ở 3 kho.
- **Chọn:** biến thể tiền tố chặt (`rules/codeql/path-traversal-strict-js-v0.1/`). Nó giữ nguồn, sink và bước truyền của
  `js/path-injection`; phép kiểm tiền tố chỉ được tính khi thư mục kết thúc bằng dấu phân cách.
- **Phép thử go/no-go** (tiêu chí viết trước): ca tổng hợp và psitransfer trước/sau vá đều đạt, nên GO.
- **Đo:** như nhánh X của tập kiểm (42.5), không tích hợp trước khi có kết quả.

### 42.4 Nghiệm thu trên stack thật

- **Chạy lại `v0.18` trên dữ liệu phát triển:**
  - mcphub: 7/11 và 8/8 gạn, `compare` cho mọi mục không đổi;
  - pygoat: 3 mục như `v0.4`.
- **Playwright** `multi-cwe-v018-full-stack.spec.ts`: 2/2 đạt.
  - **JS:** tạo lượt quét từ form; 2 mục gạn có bằng chứng; 1 mục giữ vì "✗ Toàn bộ đường dẫn do máy chủ chọn"; đi tới
    SARIF.
  - **Python:** ca đúng được giữ, luồng còn mở; đi tới SARIF.
- **Dựng lại từ bản tải sạch** (`clean-rebuild/rebuild.sh`, 4 535 tệp, HEAD `ab11919`):
  - backend chạy trong Docker với PostgreSQL: 1 040 đạt;
  - frontend: 102 kiểm thử đạt;
  - experiments: 186 OK;
  - kiểm worker và pack X đạt.

  Lệnh tái lập ở `clean-rebuild/REPRODUCE.md`.

### 42.5 Tập kiểm trên kho chưa dùng (đo một lần, không quét lại)

- **Giao thức:** `heldout/PROTOCOL-HELDOUT.md`, chốt lúc 09:41:17Z, 34 tệp được băm. Sai lệch D1–D5 và D7 ghi ở
  `DEVIATIONS.md`.
- **Tập T:** 24 kho thông thường từ NVD, 12 ca Python và 12 ca JS, nhãn vị trí ca gán từ bản vá.
- **Tập M:** 10 kho JS chọn theo cơ chế G6, mẫu số riêng. Tập này được mở vì G6 gạn 0 kho trên T.
- **Nhãn mục rà:** cả 116 đơn vị đều được gán nhãn, bởi hai tác tử độc lập cộng phân xử. Kết quả: đúng 65, sai 49, chưa
  xác định 2.
- **Kết quả T:**

  | | Ca C phát hiện | Ca P_new giữ | Ca thêm | Sai đã xác nhận C / P_new | Gạn |
  |---|---:|---:|---:|---:|---:|
  | Python | 2/12 | 2 | 0 | 1 / 1 | 0 |
  | JS | 3/12 | 3 | 0 (X: +1 vị trí, 0 ca) | 18 / 18 | 0 |

  - P_cur và P_new khác nhau ở 0 quyết định.
  - G6 không gạn mục nào: truy vấn bằng chứng trả 0 kết quả ở cả 11 kho JS có lượt bằng chứng.
- **Kết quả M:**
  - G6 gạn 3/42 mục, cả 3 có nhãn sai; số sai đã xác nhận còn lại giảm từ 30 xuống 27.
  - 3 mục nằm ở 2 kho, 2 chữ ký; một kho chiếm 2/3. Kết luận chỉ phát biểu cho 2 kho đó.
  - Kho có 21 cảnh báo sai có lượt CWE-22 dở, nên G6 không xét được.
- **Thời gian:**
  - trung vị lượt `codeql-path-traversal`: 5,7 s (Python T), 7,0 s (JS T), 5,2 s (M);
  - sổ lý do thêm 0,26 ms (Python) và 0,10 ms (JS) mỗi lượt, đo thay thế (D7).

### 42.6 Quyết định

- **Hai mục tiêu: không đạt.**
  - (a) đạt: 5/5 ca được giữ;
  - (b) không đạt: 0 ca thêm;
  - (c) không đạt: 19 = 19 cảnh báo sai đã xác nhận.
- **Tích hợp, vì truy vết:** `path-traversal-v0.5` và `path-traversal-js-v0.4`, qua `multi-cwe-v0.18`, cho chế độ quét
  chuẩn.
  - Cả hai đạt tiêu chí mục 7: 0 ca mất, 0 quyết định đổi, tăng thời gian không đáng kể, truy vết tới SARIF trên stack thật.
  - Chúng không giảm cảnh báo sai.
  - Hai nhánh giữ mới chưa kích hoạt trên dữ liệu thật.
  - Đã thực hiện: form mặc định `multi-cwe-v0.18` từ 23/11, là mục đầu của danh sách. `multi-cwe-v0.12` vẫn chọn được,
    với nhãn "Quét thường, bản trước 23/11". API vẫn mặc định `command-injection-v0.1`.
  - Chế độ rà sâu chưa có hồ sơ ghép tương ứng.
- **Nhánh X:** không tích hợp (0 ca thêm). Pack giữ làm thử nghiệm.
- **G6:** chưa áp dụng được trên kho thông thường. Quy tắc vẫn ở hồ sơ, không đổi.

### 42.7 Lệnh

`artifacts/cwe22-completion/clean-rebuild/REPRODUCE.md`:

- dựng lại và chạy kiểm thử;
- phát lại D6 và G6;
- dựng tập kiểm, quét, chạy nhánh X;
- gói nhãn, chấm, lập bảng;
- đo thời gian sổ lý do.

## 43. Chứng minh lệnh hằng rộng hơn và Joern cho CWE-78 Python: `command-injection-v0.8` (2026-11-24, thử nghiệm)

Thiết kế, căn cứ đã đo, các cổng, nghiệm thu và việc còn lại nằm ở một tài liệu riêng:
[pipeline-v2.md](pipeline-v2.md). Tóm tắt:

- **Hướng dừng trước đó:** nhóm rà trước theo luồng dữ liệu, thử ở CWE-89 Python trên 15 kho đã lưu
  (`artifacts/cwe89-seeded-spike/REPORT-SPIKE.md`).
- **Thay đổi:** `command-injection-v0.8` = `v0.7` cộng khóa `adjudication.constant_origin`: chứng minh
  `const-origin-v1` của hệ thống, Joern v4.0.690 làm nguồn kiểm thứ hai, quy tắc G9 trong sổ lý do. Không có khóa thì
  quyết định, phiên bản và golden như `v0.7`.
- **Dữ liệu phát triển:** G9 gạn thêm 30 mục so với `v0.7` ở 11 kho NVD của mục 40, và 27 mục so với `v0.5` ở 14 kho
  của đợt 20/11 (khoảng 10 mục là phần riêng của G9); không ứng viên
  đúng hay ở vị trí ca nào bị chứng minh. Chưa đo trên tập kiểm, nên chưa kết luận được hai mục tiêu.
- **Tập kiểm thứ hai** (11 ca, giao thức chốt 11:10:05Z ngày 24/11): theo thước đo trước–sau đã chốt, cả hai mục tiêu
  đạt; `v0.7` một mình cũng đạt; G9 thêm 5 mục; so với CodeQL thì không đạt. Chi tiết ở pipeline-v2.md mục 8.
- **Mặc định của form và API không đổi.** Joern là thành phần tùy chọn của image worker.
