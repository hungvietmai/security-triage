# CF-10: bộ đọc lời gọi JavaScript v2 và hồ sơ `minimal-v0.3`

Ngày 14/12/2026, worktree `D:\security-triage-app`, nhánh `feat/app-completion`, gốc là cây của tag
`defence-2026-12-02` (`640a67e`). Chưa commit. Tài liệu này ghi riêng một lần sửa có ảnh hưởng tới kết
quả phân tích; nó không thay hồ sơ nào đang có và không đổi mặc định nào.

## 1. Lỗi

Bộ đọc đầu ra của bộ định vị lời gọi CWE-78 JavaScript/TypeScript (`backend/app/triage/sinks_javascript.py`,
gọi là v1) tách một lời gọi đã định vị thành callee và đối số bằng cách chỉ theo dấu nháy và dấu ngoặc,
không theo chú thích, biểu thức chính quy hay template literal. Với đầu vào của Codex
`cp.exec(req.query.cmd /* ) */, done)`, dấu `)` trong chú thích đóng danh sách đối số quá sớm, `_call_parts`
không tìm được nhóm ngoặc cuối, nên v1 bỏ lời gọi ra như "không đọc được". Hệ quả:

- bước `sink-locator` và lượt chạy của thành viên thành `partial`;
- các cảnh báo tại lời gọi đó không còn gắn vào lời gọi, mỗi cảnh báo thành một đơn vị riêng (`unmapped`);
- dưới mặc định `minimal-v0.2`, cả hai đơn vị rơi xuống danh sách tham chiếu (bậc U).

Lỗi có trong dữ liệu đã lưu (một snapshot của một tập giữ lại, xem mục 7.3). Dưới `minimal-v0.2` lỗi này
không làm lọc mất mục nào.

## 2. Vì sao không áp dụng S6c (và S6d)

S6c (`artifacts/post-h7-improvement/INTEGRATION/s6c-pending/`) giữ lời gọi lại với đối số chưa biết,
nên lượt chạy thành `completed`. Codex kết luận **không an toàn** (`CODEX-CHECKS/RESULT-s6c-review.md`):
lượt chạy hoàn tất cho phép G4/G5 chạy, và cùng với lỗi gắn cảnh báo theo phép chứa (cảnh báo trong hàm gọi
lại được gắn vào lời gọi bao ngoài đã định vị), một cảnh báo chèn lệnh thật có thể bị lọc. S6d
(`s6d-pending/`, `RESULT-s6d-review.md`) thử sửa phần gắn cảnh báo bằng so tiền tố, nhưng làm mất cờ
`arguments_unknown` khi gộp và bỏ sót nhiều dạng hàm gọi lại; cũng không an toàn. Thiết kế đường hàm gọi lại
(`callback-route-design/DESIGN.md`) chưa được làm. Lần sửa này **không** áp dụng hai bản vá đó và **không**
sửa phần gắn cảnh báo; nó chỉ làm cho phần đọc đúng hơn, ở một phiên bản mới, và cấm phiên bản đó đi cùng bất
kỳ quy tắc lọc nào.

## 3. Thiết kế đã chọn

### 3.1 Có phiên bản, chỉ bật khi hồ sơ mới nêu tên

- Mô-đun mới `backend/app/triage/sinks_javascript_v2.py` (`JAVASCRIPT_LOCATOR_V2 = "javascript-sinks-v2"`).
  Mô-đun v1 **không đổi một byte** (SHA-256 `96f0bf2b…279d3`, có test giữ).
- Khóa cấu hình ngôn ngữ mới `"javascript_locator": "javascript-sinks-v2"`, theo đúng mẫu `python_locator`.
  `analysis._locate_sinks` chỉ dùng v2 khi config có khóa này; không có khóa thì đường cũ y nguyên.
- Chỉ một hồ sơ nêu khóa: thành viên mới `command-injection-js-min-v0.2` (có test kiểm mọi `profile.json`).

### 3.2 Cách tách lời gọi của v2

1. Lời gọi mà v1 tách được đối số thì v2 trả **đúng bản ghi của v1** (callee, đối số, kiểu, span). Nhờ vậy v2
   chỉ khác v1 ở những lời gọi v1 bỏ ra hoặc giữ với `arguments_unknown`.
2. Các lời gọi còn lại được tách bằng một bộ đọc từ tố (`_lex`) theo chuỗi, template literal có `${}` lồng
   nhau, chú thích dòng và khối, biểu thức chính quy (cả lớp ký tự `[...]`) và từng loại ngoặc (ngoặc đóng
   sai loại là bất định).
3. Dấu `/` mà từ tố đứng trước không quyết định được (sau `)`, `}`, `++`, `--`, `of`, `yield`, `await`) được
   đọc theo **cả hai** cách (phép chia, và đầu một biểu thức chính quy); chỉ khi hai cách cho cùng cấu trúc
   (cặp ngoặc, dấu phẩy, chú thích) thì mới dùng kết quả. Tối đa 8 lần rẽ nhánh.
4. Bất cứ điều gì không chắc (hai cách đọc khác nhau, chuỗi/chú thích/template/regex không đóng, dấu `\` ngoài
   literal, đối số mở bằng `[` mà không phải một mảng literal duy nhất) thì lời gọi **vẫn được định vị**, giữ
   span, `args` rỗng và `arguments_unknown: true`: không bằng chứng nào dùng được đối số của nó.
5. Chỉ văn bản không phải lời gọi (không kết thúc bằng `)`, không tìm được callee theo cách v1 hay theo mẫu
   `a.b.c(`, `(0, a.b)(`, `require('x').y(`) mới còn bị bỏ ra; khi đó lượt chạy `partial` như v1.

Lý do chọn tách đúng thay vì luôn "giữ lời gọi với đối số chưa biết": với đối số đúng, vai trò đối số
(`executable`/`argument_list` của `spawn`/`execFile`) và các vị từ xếp hạng (`strong_flow`, `verified_blocker`)
được tính như với mọi lời gọi v1 đọc được; giữ đối số chưa biết làm các lời gọi này khác hẳn lời gọi bình
thường. Khi không chắc thì vẫn quay về "đối số chưa biết", nên không có phép đoán nào.

### 3.3 Quy tắc fail-closed

`app.scanners.profile.check_javascript_locator(config)` từ chối khóa `javascript_locator` khi:

- giá trị không phải `javascript-sinks-v2`, hoặc config không phải JavaScript;
- khối `adjudication` của config có **bất kỳ** khóa nào (G1 `codeql_evidence`, G3/G4/G8 `semgrep_evidence`,
  G5 `codeql_construction_evidence`, `reasons`, `partial_runs`, `constant_origin`, `constant_scope`,
  `assumption_record`, và mọi khóa sau này): đây là danh sách cho phép (chỉ `{}`), không phải danh sách cấm;
- config chạy Bandit (nguồn thứ hai của G2) hay công cụ nào ngoài Semgrep, ESLint, CodeQL.

Hàm này được gọi khi nạp hồ sơ (`load_profile`, nên cả `load_composite_profile`) và **lần nữa** trong
`analysis._locate_sinks` ngay trước khi bộ đọc chạy, vì một config có thể được dựng lại sau khi nạp (lớp cell
dùng `dataclasses.replace`). Lỗi là `ProfileError` (một `ValueError`): quét một hồ sơ đơn thì lượt quét thất bại
(có test); trong hồ sơ ghép thì lỗi của thành viên là cuối cùng với nhóm đó và cảnh báo của nó thành đơn vị
`F10_FAMILY_NOT_RANKED`, bậc U, không bao giờ bị lọc (`families.py`). Đường ghép này không có test riêng: với hồ sơ
nạp theo cách thường, việc từ chối đã xảy ra khi nạp (có test).

G2 không có khóa `adjudication` nào và luôn được xét, nhưng nguồn thứ hai của nó là mức đánh giá của Bandit
(`adjudicate._bandit_literal` chỉ nhận cảnh báo có `tool == "bandit"`), mà config có khóa này không được chạy
Bandit. Test khóa: `cp.exec("ls -l")` có chứng minh literal nhưng vẫn `kept`
(`literal_proof_without_second_source`), không quy tắc nào lọc.

**Phạm vi của quy tắc (phiên điều phối cần chấp nhận rõ):** `minimal-v0.3`, cũng như `minimal-v0.2`, **có** một
quy tắc JavaScript lọc được: G6 của `path-traversal-js-v0.4`. Đọc theo nghĩa đen yêu cầu "từ chối mọi hồ sơ kết hợp
bộ đọc mới với một quy tắc JavaScript lọc được" thì phải từ chối cả `minimal-v0.3`. Lần sửa này giới hạn việc từ
chối ở các quy tắc đọc trạng thái lượt chạy và lời gọi của **chính thành viên dùng bộ đọc**. G6 là quy tắc lọc
JavaScript, nhưng nó chạy trên lượt
chạy riêng của thành viên CWE-22 (bước của nó chỉ gồm `codeql-version`, `codeql-create`, pass và pass bằng
chứng của nó; cảnh báo được chia nhóm trước khi gộp), không đọc bước `sink-locator` của CWE-78. Test
`test_rule_g6_decides_alike_whether_the_command_injection_run_is_partial_or_complete` khóa điều này: cùng dữ
liệu G6, thành viên CWE-78 `partial` (v0.2) và `completed` (v0.3), đơn vị và đánh giá CWE-22 (cả quyết định
chính sách và hồ sơ bằng chứng) giống hệt; G6 đề xuất lọc, chính sách thận trọng giữ lại (`conditional`).

## 4. Phiên bản và hồ sơ mới

| Tệp | SHA-256 |
|---|---|
| `profiles/command-injection-js-min-v0.2/javascript.json` | `228ea441c027c0c88037f04df09f8c6f7de66dbc7e7cc3e688be7e7a4089ec38` |
| `profiles/command-injection-js-min-v0.2/PROFILE.md` | `0b29c64a39b7ccb36b260e6af4bb929c9f4d64320d60fdd3179cc4047fb13c9e` |
| `profiles/command-injection-js-min-v0.2/profile.json` | `2f4dc678658514c95a81966dbe09d2a25f020fbb9149a43772e82d55af2edc4f` |
| `profiles/minimal-v0.3/COMPOSITION.md` | `ec5a487988bbf358f6b263d4d21164aac414f5ffa2cbd2cc816459b3a50cd8b8` |
| `profiles/minimal-v0.3/profile.json` | `8f34bb7a6d01321ba98ccd5004f10ac15701a6bcbf56627ac4396bdf33370775` |
| `backend/app/triage/sinks_javascript_v2.py` | `c49f6c22395d3e927ca2dba7f942b5ef9e535a0a36e381530dd7d9af7ab9d50a` (14/12; sau rà soát 15/12: xem mục 12.2) |

- `command-injection-js-min-v0.2` = `command-injection-js-min-v0.1` + khóa `javascript_locator` (khác
  `config_id` và `purpose`; `adjudication` vẫn `{}`). Test so từng byte với bản trước.
- `minimal-v0.3` = `minimal-v0.2` chỉ thay thành viên CWE-78 JavaScript; cùng `safety_policy`
  (`shared-safety-v1`, `cautious`), cùng composition `family-composition-v0.3`, cùng `review_order`.
- Hồ sơ trước không đổi: `command-injection-js-min-v0.1/profile.json` `d7739e35…7302`,
  `minimal-v0.2/profile.json` `676de2fd…74d0` (có test giữ). Không `profile.json` nào có sẵn bị sửa.
- Đăng ký như `minimal-v0.2`: `minimal-v0.3` trong `Settings.scan_profiles` (`core/config.py`), nên
  `scripts/check_worker.py` kiểm nó khi worker khởi động; thành viên mới trong `FAMILY_OF_PROFILE`
  (`families.py`); thành viên không đăng ký riêng. Biểu mẫu và mặc định của API không đổi.
  `check_worker.check_details` trên `minimal-v0.3` và `minimal-v0.2` (phiên bản công cụ và Pyright giả lập, máy
  không có công cụ quét): `Worker ready: profiles minimal-v0.3 sha256=8f34bb7a…, minimal-v0.2 sha256=676de2fd…`.

## 5. Các tệp đã chạm

Mới:
- `backend/app/triage/sinks_javascript_v2.py`
- `profiles/command-injection-js-min-v0.2/{profile.json, javascript.json, PROFILE.md}`
- `profiles/minimal-v0.3/{profile.json, COMPOSITION.md}`
- `backend/tests/triage/test_sinks_javascript_v2.py` (mức bộ đọc)
- `backend/tests/workflows/scans/test_cf10_javascript_locator.py` (mức hồ sơ, thành viên, lượt quét, API)
- tài liệu này

Sửa (thêm vào, không xóa gì):
- `backend/app/scanners/profile.py`: `JAVASCRIPT_LOCATORS`, `JAVASCRIPT_LOCATOR_SCANNERS`,
  `check_javascript_locator`, một lời gọi trong `load_profile`.
- `backend/app/workflows/scans/analysis.py`: chọn bộ đọc theo khóa, kiểm lại trước khi đọc.
- `backend/app/workflows/scans/families.py`: một dòng `FAMILY_OF_PROFILE`.
- `backend/app/core/config.py`: một dòng `scan_profiles`.
- `backend/tests/workflows/scans/test_policy_scan_task.py`: thêm `"minimal-v0.3"` vào bộ hồ sơ được phép có
  `safety_policy`.
- `backend/AGENTS.md`: một đoạn về bộ đọc v2 và một gạch đầu dòng về `minimal-v0.3`.

Kiểm khóa trước khi sửa (từ gốc worktree, `git grep -l "$(sha256sum <file> | cut -c1-64)"`): `profile.py`,
`analysis.py`, `families.py`, `config.py`, `sinks_javascript.py`, `reconcile.py`, `adjudicate.py`,
`test_policy_scan_task.py`, `backend/AGENTS.md`: không tệp nào bị khóa. Không sửa tệp nào trong danh sách khóa,
không sửa `PIPELINE_CHANGES.json` hay sổ khóa nào, không sửa `schemas.py`, `router.py`, `service.py`,
`frontend/`, migration.

Sổ đăng ký ngoài bộ backend: `experiments/tests/test_evaluation.py` so mã băm của các tệp mã đã đăng ký trong
`PREREGISTRATION.json` với `PIPELINE_CHANGES.json`. `analysis.py` đã có trong `PIPELINE_CHANGES.json` (đổi từ
15/11), nên lần sửa này không làm test đó đổi kết quả; `profile.py` và `families.py` không có trong các bản đăng ký
đó (chúng chỉ có trong `LOCK-G6.json`, `LOCK-CWE1471.json` với mã băm cũ hơn tag, không test nào so với tệp hiện
tại). Chạy bằng venv của backend (`python -m unittest discover -s experiments/tests -p "test_*.py"`): 165 test,
**4 failures, 5 errors, 1 skipped**. Cả 4 failures là `backend/app/triage/reconcile.py changed without a record`:
`reconcile.py` không bị sửa ở đây (giống hệt tag; đổi ở `ebb9f21` mà không ghi vào sổ), nên đây là lỗi có sẵn từ
tag, để phiên điều phối quyết định, không được sửa sổ cho test qua. 5 errors là module test cần gói của
`experiments/requirements-pairs.txt` chưa cài (không tải được vì cấm tải mạng): **không chạy**.

## 6. Bằng chứng kiểm thử (đỏ trước, xanh sau)

Lệnh chạy từ `backend/`, `PYTHONUTF8=1`:
`uv run pytest -q -p no:cacheprovider tests/triage/test_sinks_javascript_v2.py tests/workflows/scans/test_cf10_javascript_locator.py`.

- Đỏ: test viết trước, khi `sinks_javascript_v2.py` chỉ là bản giả chuyển thẳng sang v1. Khóa, hồ sơ và chỗ chọn
  bộ đọc đã có, nên test thất bại ở chính khẳng định (lượt chạy `partial`, đơn vị tách đôi, danh sách tham chiếu),
  không ở lỗi import.
  - lần đầu (77 test): 31 failed, 46 passed;
  - bộ test cuối (93 test, chạy lại với bản giả): **45 failed, 48 passed**. Thất bại: 17 tách đối số, 6 lời gọi
    bất định, 1 span, 1 đầu vào hàm gọi lại của S6b, 8 thành viên mới, 1 lời gọi khôi phục không có chứng minh
    literal, 6 cặp của Codex, 3 `minimal-v0.3`, 1 di chuyển danh sách, 1 G6. 48 test vẫn qua là các test hành vi
    cũ (bộ đọc v1, thành viên cũ, `minimal-v0.2`), fail-closed, G2 và cấu trúc hồ sơ.
- Xanh: cùng lệnh với bộ đọc thật: **93 passed**.
- Các bộ test liên quan (bộ đọc v1, lời gọi không đọc được, `minimal-v0.2`, chính sách, `check_worker`, mã băm hồ
  sơ cũ, kiến trúc, các golden, các test CWE-78 JavaScript, `tests/scanners`): 595 passed, 2 skipped (trước khi
  thêm hai test G2; sau đó nằm trong bộ đầy đủ, mục 9).
- `ruff check`, `ruff format --check`, `mypy`: xem mục 9. Trước khi sửa, `mypy` báo 2 lỗi trong
  `listing_service.py` mới của phiên điều phối; sau đó phiên điều phối đã sửa.

Những gì test khẳng định:
- Mức bộ đọc: từng đầu vào của Codex nguyên văn (`/* ) */`, `/* ( */`, `/* ") ' */`), regex chứa `)` (cả trong lớp
  ký tự cùng `/`), template lồng chứa `)`, chú thích dòng `// )`, lời gọi lồng, `(0, cp.exec)`, `spawn` có tùy chọn;
  v1 vẫn bỏ ra (hay giữ không đối số) đúng như cũ; v2 cho đúng đối số và span đầy đủ; 14 lời gọi thường cho bản ghi
  giống hệt v1; 8 lời gọi bất định (kể cả hai trường hợp mà cách đọc phép chia là đúng nhưng v2 không chọn) vẫn
  được định vị với `arguments_unknown`; văn bản không phải lời gọi vẫn bị bỏ ra.
- Mức thành viên (8 dạng lời gọi): thành viên mới `completed`, một đơn vị gộp ESLint + Semgrep đúng span, vai trò
  `shell_command`, ở danh sách rà, không quy tắc, không bằng chứng lọc; thành viên cũ `partial`, hai đơn vị tách rời
  không có lời gọi, không lọc gì.
- G2: `cp.exec("ls -l")` có chứng minh literal mà vẫn `kept` (không có Bandit); `cp.exec("ls -l" /* ) */)` được khôi
  phục nhưng không có chứng minh literal (`verified_blocker: false`).
- Cặp của Codex (`cp.exec(req.query.cmd /* ) */, done); cp.exec("echo ok", () => other.execFile("sh", ["-c",
  req.query.x]))`), ba dạng hàm gọi lại (mũi tên, có chú thích `/* callback */`, `function` trong ngoặc), cả hai
  thứ tự cảnh báo: lượt chạy hoàn tất, không lọc gì, cảnh báo trong hàm gọi lại nằm trong đơn vị của lời gọi ngoài
  thứ hai (`containment`, đúng lỗi gắn cảnh báo còn tồn tại) và ở danh sách rà.
- Mức hồ sơ ghép: `minimal-v0.3` hoàn tất, lời gọi gộp ở danh sách rà, `/policy` cho mọi số lọc bằng 0 và
  `complete: true`, mọi đơn vị có hồ sơ bằng chứng; `minimal-v0.2` giữ đúng kết quả cũ (`partial`, hai đơn vị ở
  danh sách tham chiếu, không lọc); G6 giống hệt ở hai hồ sơ.
- Fail-closed: từ chối với G4, G4+G5, G1, sổ lý do, `partial_runs`, `assumption_record`, Bandit, phiên bản lạ,
  config Python; thành viên và hồ sơ ghép kết hợp v2 với G4 không nạp được; config được dựng lại sau khi nạp bị
  từ chối trong `scan_language` trước khi bộ đọc chạy và không ghi đánh giá nào.

## 7. Bằng chứng hồ sơ cũ không đổi

### 7.1 Cấu trúc và golden
Mô-đun v1 giữ nguyên byte; `_locate_sinks` chỉ thêm một nhánh khi có khóa; không hồ sơ có sẵn nào nêu khóa (có
test); `tests/scanners/test_existing_profile_hashes.py` (76 hồ sơ của `be4497a`) và các golden cũ
(`tests/golden/legacy/`) vẫn qua. Các golden hồ sơ ghép (`tests/golden/composite/`) đã được phiên điều phối sinh lại
cho thay đổi từ ngữ đồng thời, nên không dùng làm bằng chứng ở đây.

### 7.2 Phát lại trên dữ liệu phát triển J1 (chỉ đọc kết quả đã lưu, không chạy công cụ quét)
J1 (84 gói npm) là dữ liệu phát triển (`docs/plans/pipeline-v2.md`, mục 22, "H2 đã được đo, nên từ đây nó là dữ liệu
phát triển, cùng J1 (84 gói) và I2 (52 gói)"; `docs/plans/pipeline-js.md`). Đầu vào trong bản checkout chính:
`artifacts/cwe78-js-ext/replay-out/new/j1-*` (đầu ra đã lưu của `command-injection-v0.11`, bộ định vị v2) và các gói
lưu trong `artifacts/js-labels-v0.3/cache`, `artifacts/js-evidence-v0.4/archives` (kiểm SHA-256 theo `JOBS.json`,
giải nén bằng `unpack` của ứng dụng vào thư mục tạm, chỉ đọc làm văn bản). Không dùng H2 (từng là tập giữ lại) và
không mở tập giữ lại nào. Không chạy Docker, không quét lại.

- **So bộ đọc v1/v2** trên `sink-locator-v0.json` đã lưu: 84 gói, 532 kết quả định vị, 363 lời gọi khác nhau;
  360 giống hệt; 3 lời gọi v1 giữ với đối số chưa biết được v2 tách đúng (`gm` `lib/compare.js:72`,
  `killport` `index.js:9`, `lsof` `lib/lsof.js:37`: lệnh và hàm gọi lại); 1 lời gọi chưa biết đối số ở cả hai
  (`react-dev-utils` `launchEditor.js:378`, `['/C', editor].concat(args)`, quy tắc mảng của v1 được giữ);
  0 lời gọi v1 bỏ ra; **0 lời gọi v1 đọc được bị đổi**.
- **Bộ đọc từ tố trên mọi lời gọi v1 tách được** (chạy `_split`, `_split_arguments` của v2 dù v2 không dùng chúng
  cho các lời gọi này): 359 lời gọi, **359 trùng callee và đối số với v1**, 0 bất định, 0 khác.
- **Mã của tag so với mã đã sửa**, cùng đầu vào đã lưu, `scan_language` + `scope_and_store`, cho
  `command-injection-js-min-v0.1`, `command-injection-v0.11`, `command-injection-v0.3`: 3 × 84 × 3 tệp
  (`run.json`, `units.json`, `assessments.json`) = **756 tệp giống hệt từng byte**. Nhánh "tag" nhập
  `backend/app` lấy bằng `git archive 640a67e backend/app`; đã kiểm (chạy script, từ thư mục trung tính) rằng nó nhập
  `analysis.py` của tag (`d9f2ab76…`), không phải của worktree.
- **Thành viên cũ so với thành viên mới** (mã đã sửa): 152 đơn vị mỗi bên, tập đơn vị giống hệt ở cả 84 gói, trạng
  thái giống hệt (78 `completed`, 6 `partial` vì công cụ khác), danh sách giống hệt (101 rà, 51 tham chiếu), 0 lọc
  ở cả hai. Khác biệt: `spec_sha256` ở cả 152 đánh giá (tệp đặc tả của thành viên, đúng dự kiến); cờ
  `arguments_unknown` mất ở 3 đơn vị; một đơn vị (`lsof` `lib/lsof.js:37`) lên P2 → P1 (`D30_HIGH` →
  `D20_STRONG`: điểm cuối luồng CodeQL nay khớp đối số lệnh nên `strong_flow`), vẫn ở danh sách rà.

Giới hạn: **J1 không có trường hợp nào của lỗi** (0 lời gọi v1 bỏ ra, 0 lượt chạy `partial` → `completed`), nên J1
chứng minh "không đổi" và độ đúng của bộ đọc từ tố trên mã thật, chứ không đo hiệu quả sửa lỗi. H2 có hai trường hợp
đã biết (electerm, mt7688-wiscan, xem docstring của `test_javascript_locator_unreadable.py`); một phép so chỉ ở mức
bộ đọc trên H2 là quyết định của phiên điều phối/chủ đề án. Phát lại dùng phát hiện đã lưu của `v0.11` cho mọi thành
viên (không có cảnh báo truy vấn MCP, không có bằng chứng G4), nên nó so mã với mã trên cùng đầu vào, không tái lập
quyết định đã lưu.

Bằng chứng lưu tại `artifacts/app-completion-cf10/` của worktree (thư mục bị `.gitignore`, không vào kho): script
(`replay_j1.py`, `lexer_vs_v1_j1.py`, `effect_j1.py`, `make_profiles.py`), kết quả (`replay/reader`,
`replay/lexer`, `replay/base`, `replay/patched` với `member-summary.json` và tệp theo gói), nhật ký đỏ/xanh, bộ đầy
đủ, `ruff`, `mypy`, test `experiments`.

### 7.3 Bằng chứng trước đó (trích, không chạy lại)
`s6c-pending/replay-summary.md`: trên gate-v2 và H7 không khác gì; trên H5-JS chỉ một snapshot
(`h5-npm-node-wifi-at-2.0.11`) khác: thành viên `partial` → `completed`, 13 → 10 đơn vị (9 rà + 4 tham chiếu → 10 rà
+ 0 tham chiếu), cả 6 vị trí có nhãn ở danh sách rà sau khi sửa, không vị trí nào rời danh sách rà; lọc 0 → 0 dưới
các thành viên của `minimal-v0.2`. Số này là của S6c (luôn giữ đối số chưa biết); v2 có thể tách được thêm đối
số ở snapshot đó, nên đây chỉ là ước lượng. H5-JS đã đo một lần, không phát lại.

## 8. Ảnh hưởng dự kiến lên kết quả

Chỉ hồ sơ `minimal-v0.3` (và thành viên của nó) bị ảnh hưởng, chỉ ở CWE-78 JavaScript/TypeScript:

1. Cảnh báo tại một lời gọi v1 bỏ ra: từ các đơn vị rời (`unmapped`, bậc U, danh sách tham chiếu) thành một đơn vị
   gộp tại lời gọi, xếp hạng như mọi lời gọi đọc được (lên danh sách rà nếu P1/P2 và có hai công cụ hoặc một luồng
   không kiểu audit).
2. Lượt chạy của thành viên không còn `partial` vì lời gọi đó, nên `evidence-list-v2` áp điều kiện xác nhận cho
   mọi đơn vị P1/P2 khác của cùng snapshot: một đơn vị một công cụ kiểu audit trước chỉ ở danh sách rà vì lượt
   chạy dở sẽ sang **danh sách tham chiếu** (có test). Đây là di chuyển danh sách, không phải lọc; danh sách tham
   chiếu vẫn được lưu và rà.
3. Lời gọi v1 giữ với đối số chưa biết: đối số được biết, nên vai trò đối số của `spawn`/`execFile` có thể tách
   một đơn vị thành `executable`/`argument_list`, và vị từ xếp hạng có thể đổi (trên J1: một đơn vị P2 → P1).
   `verified_blocker` (P4, `D10_LITERAL`) chỉ có khi mọi đối số là literal thuần; phần chú thích/regex mà v1 không
   đọc được nằm trong văn bản đối số nên không cho chứng minh literal (có test với `cp.exec("ls -l" /* ) */)`).
4. Cảnh báo trong hàm gọi lại vẫn được gắn vào lời gọi ngoài theo phép chứa (lỗi cũ, không sửa); dưới
   `minimal-v0.3` điều đó chỉ đổi cách gộp, không thể dẫn tới lọc.

Không thể đổi: mọi hồ sơ khác, gồm `minimal-v0.2` và các chế độ `multi-cwe-v0.26/27` (đường mã cũ, 756 tệp giống
hệt); số mục bị lọc của `minimal-v0.3` ở CWE-78 JavaScript (không quy tắc nào lọc được, khóa fail-closed); quyết định
G6 (có test) và các nhóm khác (SQL, XSS, SSRF), Python; bản ghi của mọi lời gọi v1 tách được đối số.

## 9. Kiểm tra cuối

Chạy sau thay đổi cuối cùng (worktree đang có thêm mô-đun mới của phiên điều phối, ngày 14/12):

- `uv run ruff check . && uv run ruff format --check .`: sạch (rc 0, 356 tệp đã đúng định dạng).
- `uv run mypy`: `Success: no issues found in 353 source files` (rc 0).
- `uv run pytest -q -p no:cacheprovider`: **3579 passed, 2 skipped, 62 xfailed**, rc 0, 184,1 giây.
- Lần chạy đầy đủ trước đó (trước khi thêm hai test G2 và sửa một dòng chú thích): 3577 passed, 2 skipped,
  62 xfailed, mã thoát 0.

## 10. Việc còn lại

- **Gắn cảnh báo theo lời gọi bao gần nhất** (đường hàm gọi lại, `callback-route-design/DESIGN.md`): chưa làm.
  Chừng nào chưa làm, nghiệm thu và Codex chưa rà, không được nới quy tắc fail-closed (không được dùng
  `javascript-sinks-v2` với G4/G5 hay bất kỳ quy tắc lọc nào).
- Phiên điều phối cần chấp nhận rõ phạm vi của quy tắc fail-closed (mục 3.3, G6).
- `POST /scans` chưa nhận `minimal-v0.3` cho tới khi thêm vào `ScanCreate.profile` (`schemas.py`); sau đó xuất lại
  `frontend/openapi.json` và chạy `npm run gen:api` (phiên điều phối giữ các tệp đó). Có đưa vào biểu mẫu hay
  không là quyết định của chủ đề án. `docs/architecture.md` (dòng nói hồ sơ nào có khóa `safety_policy`) cần thêm
  `minimal-v0.3`.
- Lỗi có sẵn từ tag: `experiments/tests/test_evaluation.py` báo `reconcile.py` đổi mà không ghi sổ (mục 5).
- `(a) / 2 + /)/.source` và `x++ / 2 /* ) */`: v2 để đối số chưa biết dù cách đọc phép chia là đúng; có thể cải
  thiện sau (ví dụ dùng ngữ cảnh câu lệnh), không cần cho CF-10.
- Đo trên dữ liệu mới chưa có; mọi số ở đây là dữ liệu phát triển hoặc trích dẫn.

## 11. Quyết định của phiên điều phối và ảnh hưởng tới báo cáo đề án (14/12)

- **Phạm vi của quy tắc fail-closed** (mục 3.3): chấp nhận cách đọc của bản sửa.
  - Bị từ chối là các quy tắc đọc trạng thái lượt chạy và lời gọi của chính thành viên dùng bộ đọc v2.
  - Quy tắc G6 thuộc thành viên CWE-22, chạy trên các bước của riêng nó và không đọc bước `sink-locator`
    của CWE-78. Có test giữ điều này: cùng bằng chứng G6, các đơn vị, đánh giá, quyết định chính sách và
    hồ sơ của CWE-22 giống hệt giữa `minimal-v0.2` và `minimal-v0.3`.
- **Mặc định không đổi:**
  - Biểu mẫu vẫn mặc định `minimal-v0.2`, cấu hình mà đề án đánh giá.
  - `minimal-v0.3` đứng ngay sau mặc định trong danh sách, dưới nhãn "Tối giản, sửa CF-10 (minimal-v0.3)".
    Mô tả của nó nói rõ chưa được đo trên tập kiểm nào.
  - `ScanCreate.profile` nhận `minimal-v0.3`; `frontend/openapi.json` và kiểu TypeScript đã sinh lại;
    `docs/architecture.md` đã cập nhật.
- **Ảnh hưởng tới báo cáo đề án:** không có.
  - Mọi số của đề án đo trên `minimal-v0.2` (bộ đánh giá 0.9.4 đóng băng). Đường mã của hồ sơ này và mọi
    hồ sơ cũ không đổi: bộ đọc v1 giống từng byte; 756/756 tệp kết quả giống hệt trên J1.
  - Tag `defence-2026-12-02` giữ nguyên.
  - Câu "CF-10 chưa sửa" trong đề án vẫn đúng với cấu hình được đánh giá. Nếu muốn nêu, có thể thêm: "đã sửa
    trong hồ sơ tùy chọn `minimal-v0.3` (14/12/2026, chưa đo)". Không số nào phải đổi.
- **Không dùng H2 hay tập kiểm khác để đo `minimal-v0.3`:** việc đo cần giao thức riêng và quyết định của
  chủ đề án.

## 12. Rà soát độc lập bộ đọc v2 và các sửa đổi (15/12/2026)

Một lượt rà soát độc lập bộ đọc v2 (`backend/app/triage/sinks_javascript_v2.py`) tìm thấy những cách đọc tách
được một lời gọi theo cách mà trình phân tích JavaScript thật không đọc. Loại nặng nhất để lại **một literal chuỗi
làm đối số duy nhất**: `evidence._literal_proof` biến nó thành `D10_LITERAL`, bậc P4, danh sách tham chiếu, trong
khi đối số thật là `req.query.cmd`. Dưới `minimal-v0.3` không gì bị lọc (mục 3.3), nên đây là lỗi về bậc ưu tiên và
danh sách, không phải lỗi lọc. Mọi sửa đổi chỉ ở v2 và luôn theo hướng thận trọng: khi không chắc, lời gọi vẫn được
định vị với `arguments_unknown`, không bao giờ tách chắc chắn.

### 12.1 Phát hiện

1. **(Nặng) Chú thích kiểu HTML (ECMAScript Annex B).** Trong script (CommonJS), `<!--` ở bất kỳ đâu và `-->` ở đầu
   dòng (sau khoảng trắng hoặc chú thích khối) mở một chú thích dòng. Cả v1 lẫn bộ từ tố của v2 đọc chúng như toán
   tử. Với `cp.exec(req.query.cmd <!-- ).exec("ls"\n)`, dấu `)` trong chú thích đóng danh sách đối số thật; `("ls"`
   (cũng trong chú thích) thành "danh sách đối số", callee thành `cp.exec(req.query.cmd <!-- ).exec`, sink kind vẫn
   `child_process.exec` vì callee kết thúc bằng `.exec`. Lỗi có ở **cả hai đường**: đường v2 dùng lại cách tách của v1
   (v1 tách được) và đường bộ từ tố (khi có thêm `/* ) */`, v1 bỏ ra).
2. **(Nặng) Hình dạng callee.** v2 nhận mọi cách tách, kể cả khi phần trước danh sách đối số không phải callee mà bộ
   định vị báo (mọi tiền tố kết thúc bằng `.exec` đều được nhận).
3. **Lời gọi tùy chọn** `cp.exec?.(…)`: callee `cp.exec?.` làm `_canonical_kind` trả `child_process.unresolved`, nên
   đối số lệnh mất vai trò `shell_command` (đơn vị `role_unresolved`).
4. **Độ chắc của bộ từ tố (nhẹ):** ký tự không phải ASCII trong mã (NBSP, BOM, U+2028 bị đọc là một phần của tên, nên
   `typeof` + NBSP + `/,/g` thành phép chia); các từ `break`, `continue`, `debugger`, `extends`, `default` bị đọc như tên; `!`
   hậu tố của TypeScript (`x! / 2`) bị đọc như toán tử tiền tố; `<` ở chỗ cần toán hạng (JSX) bị đọc như phép so sánh.
5. **Kiểm thêm theo yêu cầu (phát hiện mới, cùng lớp với 1–2):**
   - v1 coi dấu nháy trong `${}` của template literal là hết template. Với ``cp.exec(`${req.query.cmd + '`'}` // ').exec("ls"\n)``
     v1 (và v2, vì v2 dùng lại cách tách của v1) cũng trả callee `…).exec` và đối số duy nhất `"ls"`. Lớp này không cần
     chú thích HTML.
   - Bộ từ tố đọc một từ khóa sau `...` (spread) như tên thuộc tính (`...await /re/` thành phép chia), và đọc `/` sau
     một `>` không thuộc `=>` (đóng đối số kiểu TypeScript) chắc chắn là biểu thức chính quy.
   - Không tìm thấy đường nào khác **dẫn tới chứng minh literal một đối số**: khi callee đúng hình dạng thì `(` của v2
     là `(` thật và dấu `)` cuối là `)` thật (bộ định vị báo nút lời gọi), nên nội dung giữa hai dấu ngoặc là nội dung
     thật. `_js_literal` chỉ nhận chuỗi `'…'`/`"…"` (thoát giới hạn), `+`, ngoặc và khoảng trắng, nên một đối số được nó
     chấp nhận không thể che chú thích, template hay biểu thức chính quy; trình phân tích thật đọc đúng các từ tố đó, kể
     cả dấu phẩy giữa các đối số của `spawn` (literal, `[chuỗi]`, `{ shell: true }`).
   - **Còn lại (không sửa ở đây):** trên đường dùng lại cách tách của v1, callee đúng hình dạng mà các đối số vẫn có thể
     bị cắt sai. Ví dụ ``cp.exec(`${a + '`,`'}`)``: v1 và v2 cho hai đối số (``"`${a + '`"`` và ``"`'}`"``), trình phân
     tích thật thấy một. Không thể thành chứng minh literal (cả hai văn bản mở bằng dấu backtick), nhưng vai trò đối số và
     phép đối chiếu điểm cuối luồng có thể sai. Một cách sửa là chỉ dùng cách tách của v1 khi bộ từ tố cho cùng kết quả;
     theo khảo sát trước (`app-completion-v03.md` mục 10.1) cái giá là 3 lời gọi khác và 1 lời gọi bộ từ tố bất định
     trên 2 448 lời gọi v1 tách được. Chưa làm, chờ quyết định.

### 12.2 Thay đổi trong v2

SHA-256 mới của `sinks_javascript_v2.py`: `c8b7776bfc1b7998e5c1135f78b98222d9d5beeef6536653ee409086d64ae1b4`
(trước: `c49f6c22…d50a`). Bộ đọc v1 không đổi một byte (`96f0bf2b…279d3`, test giữ).

- `_has_html_like_comment` (l. 463): `<!--` ở bất kỳ đâu, hoặc `-->` sau bất kỳ dấu xuống dòng nào (`\n`, `\r`, U+2028,
  U+2029), kể cả trong literal (cố ý xấp xỉ rộng). Gặp thì **không tách**, kể cả khi v1 tách được (l. 541).
- `_SHAPES`, `_CALLEE_SHAPE`, `_is_locator_callee` (l. 101–109, 476): các hình dạng callee bộ định vị báo
  (`cp.exec`, `exec`, `cp?.exec`, `(0, cp.exec)`, `require('child_process').exec`, cộng `?.` của lời gọi tùy chọn);
  chú thích (do `_lex` tìm) được thay bằng một khoảng trắng, rồi `fullmatch` với cờ ASCII. Cách tách của v1 chỉ được dùng
  khi callee của v1 đúng hình dạng; nếu không, v2 thử bộ từ tố. Cách tách của bộ từ tố chỉ được dùng khi
  `_Split.shaped` (l. 421, 554).
- Không lời gọi nào bị bỏ ra vì các kiểm mới: callee của lời gọi không tách lấy theo thứ tự `_CALLEE` ở đầu văn bản,
  cách đọc của v1, rồi callee của bộ từ tố dù không đúng hình dạng (l. 489, 559–561). Đây là điều kiện "không lời gọi
  nào v2 từng giữ bị bỏ ra".
- `_OPTIONAL_CALL` (l. 112, 572): bỏ `?.` cuối callee trước khi gọi `_canonical_kind`. Trường `callee` của bản ghi giữ
  nguyên văn bản (`cp.exec?.`).
- Bộ từ tố (`_walk`):
  - ký tự không ASCII trong mã → bất định (l. 222); `_is_name_char`, số và cờ regex chỉ nhận ASCII (l. 196);
  - `break`, `continue`, `debugger`, `extends`, `default` vào `_EITHER_WORDS` (đọc cả hai cách, l. 92); từ khóa sau
    `...` cũng đọc cả hai cách (l. 315, 332);
  - trạng thái mới `_BOTH` (l. 72, 246, 341): sau `!` hậu tố và sau `>` không thuộc `=>`, `/` được đọc cả hai cách; nếu
    không có biểu thức chính quy nào kết thúc được thì bất định như trước;
  - `<` ở chỗ cần toán hạng (trạng thái `_REGEX`: sau `(`, `,`, `=>`, `return`, toán tử…) → bất định (l. 337). Đây là
    tập lớn hơn "`<` + chữ cái sau `(`, `,`, `=>`, `return`": trong JavaScript thuần, `<` không bao giờ đứng ở chỗ đó.
- Chọn "đọc cả hai cách" thay cho "chắc chắn là regex" ở mọi thay đổi của bộ từ tố để mỗi thay đổi **chỉ có thể thêm
  bất định**: từ trước đây là tên (phép chia) nay đọc cả hai cách, nên khi hai cách cho cùng cấu trúc thì kết quả như
  cũ; `!`/`>` trước đây là toán tử (regex) nay `_BOTH`, cũng bất định khi không có regex. Vì vậy, theo cấu tạo, không
  lời gọi nào chuyển từ đối số chưa biết sang tách được, và không lời gọi nào bị bỏ ra.

### 12.3 Lệch khỏi "giống v1 khi v1 tách được"

Thiết kế ở mục 3.2 (ý 1) nói v2 trả đúng bản ghi của v1 cho mọi lời gọi v1 tách được. Từ nay có ba ngoại lệ, cố ý:

1. văn bản lời gọi có chú thích kiểu HTML: `arguments_unknown`, dù v1 tách được;
2. callee mà v1 tách ra không phải hình dạng của bộ định vị (ví dụ template có dấu nháy trong `${}`): bộ từ tố đọc lại,
   hoặc `arguments_unknown`;
3. lời gọi tùy chọn `x.exec?.(…)`: cùng đối số với v1, nhưng sink kind được giải (`child_process.exec` thay cho
   `child_process.unresolved`).

**Cùng lớp lỗi còn nguyên trong v1**, tức ở mọi hồ sơ cũ, kể cả `minimal-v0.2` và các chế độ `multi-cwe-v0.26/27`.
Lỗi này cố ý không sửa ở v1, để các hồ sơ đó tái lập đúng kết quả đã lưu. Có test ghi lại điều này:
`test_v1_keeps_its_reading_of_html_like_comments_for_the_old_profiles`, và ở mức lượt quét
`test_an_html_like_comment_gives_no_literal_proof_under_minimal_v0_3` (dưới `minimal-v0.2` đơn vị vẫn có chứng minh
literal `ls`, P4).

Cần phiên điều phối quyết định: `profiles/command-injection-js-min-v0.2/PROFILE.md` (bị ghim SHA-256 trong
`profile.json`, nên **không sửa**) có câu "A located call whose arguments reader v1 splits is read exactly as v1 reads
it", nay không còn đúng tuyệt đối với ba ngoại lệ trên. Ngoài ra, `profile.json` của thành viên không ghim mã bộ đọc,
nên cùng tên hồ sơ `minimal-v0.3` nay chạy bộ đọc `c8b7776b…` thay cho `c49f6c22…`; khác biệt trên dữ liệu đã lưu ở
mục 12.5.

### 12.4 Bằng chứng kiểm thử (đỏ trước, xanh sau)

Lệnh từ `backend/`, `PYTHONUTF8=1`:
`uv run pytest -q -p no:cacheprovider tests/triage/test_sinks_javascript_v2.py tests/workflows/scans/test_cf10_javascript_locator.py`.
Nhật ký ở `D:\security-triage\artifacts\app-completion-v03\survey-hardened\logs\`.

- Test mới (đều dựng tay, tối thiểu):
  - mức bộ đọc: 4 chú thích kiểu HTML (đường v1, đường bộ từ tố, `-->` đầu dòng, `-->` sau chú thích khối có xuống
    dòng); template có dấu nháy trong `${}` (đường v1); 2 callee ngoài hình dạng (đối số kiểu TypeScript, có và không
    có chú thích HTML: vẫn được định vị); 2 lời gọi tùy chọn; 7 cách đọc bộ từ tố không chắc (NBSP, BOM, `extends`,
    `...await`, `x!`, `as Array<string>`, JSX); 2 test chặn đọc quá tay (văn bản không ASCII trong chuỗi, chú thích,
    template, regex vẫn tách được); 1 test ghi lại cách đọc cũ của v1;
  - mức lượt quét: `cp.exec?.(…)` thêm vào `CALLS` (thành viên mới: một đơn vị gộp, vai trò `shell_command`); chú thích
    HTML dưới `minimal-v0.3` (không `D10_LITERAL`, không P4, ở danh sách rà, `arguments_unknown`) và dưới `minimal-v0.2`
    (giữ cách đọc cũ).
- Không có test đỏ cho `break`, `continue`, `debugger`, `default`: ba từ đầu chỉ đứng ở vị trí câu lệnh (trong `{}`),
  nơi một cách đọc sai bị bắt bởi phép kiểm loại ngoặc, còn `default` không đứng trước `/` trong biểu thức; không dựng
  được đầu vào cho cách tách chắc chắn mà sai. Phép kiểm vẫn được thêm. Quy tắc `...` và `>` là phần thêm ngoài danh
  sách của lượt rà soát (mục 12.1, ý 5), mỗi quy tắc có test đỏ.
- Đỏ, lần đầu (114 test, bộ đọc `c49f6c22…`): **17 failed, 97 passed**. Mọi thất bại ở chính khẳng định dự kiến; test
  lượt quét HTML thất bại ở khẳng định `(tier, list) != ('P4', 'reference')`: dưới `minimal-v0.3` đơn vị hai công cụ của một
  lệnh chèn thật nằm ở P4, danh sách tham chiếu.
- Khi chạy xanh lần đầu, hai điều được sửa: (a) giá trị kỳ vọng `value_kind` của `req.query.cmd` là `expression`, không
  phải `name` (test đó vốn đỏ ở khẳng định sink kind, trước khẳng định này); (b) lời gọi `cp.exec<string>(…/* ) */)` bị
  **bỏ ra** vì kiểm hình dạng: sửa mã để callee của bộ từ tố làm phương án cuối, và thêm một trường hợp test.
- Đỏ, bộ test cuối (115 test) chạy với bộ đọc `c49f6c22…` đặt tạm vào chỗ rồi trả lại (kiểm SHA-256 sau khi trả):
  **18 failed, 97 passed**.
- Xanh, bộ đọc `c8b7776b…`: **115 passed**.
- `ruff check`, `ruff format --check` (357 tệp), `mypy` (354 tệp): sạch.
- Bộ đầy đủ `uv run pytest -q -p no:cacheprovider`: **3609 passed, 2 skipped, 62 xfailed**, rc 0, 178 giây.

Cùng lượt: `test_reader_v1_is_byte_identical_so_every_old_profile_reads_as_before` nay đọc v1 qua
`app.triage.sinks_javascript.__file__` thay cho `triage_root / "backend/…"`. Trong container test (`triage_root` là
`/`, mã ở `/app`) đường cũ không tồn tại. Mã băm ghim giữ nguyên; các đường `ROOT / …` khác của tệp đều là
`profiles/…` hay tệp mà `profile.json` ghim (không có `backend/…`).

### 12.5 Khảo sát lại trên dữ liệu đã lưu

Đầu ra ở `D:\security-triage\artifacts\app-completion-v03\survey-hardened\` (thư mục mới; không ghi đè gì của
lượt 15/12 trước): `reader-hardened-all-sets.json`, `summary.json`, `scripts/`, `logs/`, `SHA256SUMS.txt`.

**Cách làm.** `reader_survey.py` cũ không dùng được nguyên trạng: hàm `classify()` của nó tự cài lại luồng quyết định
của v2 cũ (v1 tách được thì v2 "giống v1") và gọi thẳng `_split`, `_unknown_callee`. Script mới
`scripts/reader_survey_hardened.py` chép nguyên bộ tập, danh sách việc, kiểm SHA-256 tệp nén và cách giải nén
(`unpack`, `load_source_texts` của ứng dụng) của script cũ, nhưng lấy **mọi trạng thái từ chính bản ghi mà bộ đọc trả
về**. Ba bộ đọc chạy trên cùng đầu ra đã lưu: v1 (`96f0bf2b…`), v2 cũ (`c49f6c22…`, lấy bằng
`git show HEAD:backend/app/triage/sinks_javascript_v2.py`, đã kiểm SHA-256, nạp thành mô-đun riêng) và v2 mới
(`c8b7776b…`, mã worktree). Mỗi lời gọi (theo span) có trạng thái tách / chưa biết / bỏ ở từng bộ đọc; mọi lời gọi có
bản ghi v2 mới khác v2 cũ được liệt kê kèm lý do. `scripts/summarize_hardened.py` tổng hợp và đối chiếu với đơn vị
của các lượt phát lại đã ghi.

**Phạm vi:** như mục 10.1 của `docs/plans/app-completion-v03.md`: 257 snapshot đọc được (H5-JS 65, H4-JS 40, H3-JS 30,
H2 38 + J1 84) cộng hai dev-check (3 snapshot H3 mỗi cái). Hai snapshot H2 không giải nén được trên Windows, như lần
trước. Không mở gì thuộc H8/H9.

**Kiểm tái lập:** số của v2 cũ khớp khảo sát trước: H5-JS flow 1 275 tách / 4 chưa biết / 0 bỏ; H4-JS flow 303/0/0;
H3-JS new 244/0/0; H2+J1 new 656/1/0.

| Tập | Nhánh (snapshot) | Lời gọi | v2 cũ tách / chưa biết / bỏ | v2 mới | Bản ghi đổi |
|---|---|---|---|---|---|
| H5-JS | base, flow (65) | 1 279 mỗi nhánh | 1 275 / 4 / 0 | 1 275 / 4 / 0 | 0 |
| H5 dev-check | base, flow (3) | 14 | 14 / 0 / 0 | 14 / 0 / 0 | 0 |
| H4-JS | base, flow (40) | 303 mỗi nhánh | 303 / 0 / 0 | **302 / 1 / 0** | **1** mỗi nhánh |
| H4 dev-check | flow (3) | 14 | 14 / 0 / 0 | 14 / 0 / 0 | 0 |
| H3-JS | base, new (30) | 220; 244 | 220 / 0 / 0; 244 / 0 / 0 | như cũ | 0 |
| H2 + J1 | base, new (122) | 651; 657 | 650 / 1 / 0; 656 / 1 / 0 | như cũ | 0 |

- Chuyển trạng thái: **tách → chưa biết 1** (một lời gọi, thấy ở hai nhánh của H4-JS); **chưa biết → tách 0; → bỏ 0**.
  Ngoài lời gọi đó, mọi bản ghi giống hệt, kể cả 5 lời gọi vốn chưa biết (callee không đổi).
- Lời gọi duy nhất đổi: `h4-npm-broccoli-compass-at-0.2.4`, `index.js:32–46`,
  `exec(cmdLine, options, function(err, stdout, stderr) {…})`. Hàm gọi lại có một ký tự NBSP (U+00A0) thật trong mã,
  giữa `||` và `'\n'`. v1 bỏ lời gọi này ra (chú thích có `it's`); v2 cũ tách đúng ba đối số; v2 mới để đối số chưa biết
  theo quy tắc không-ASCII. Cách tách cũ là đúng (NBSP là khoảng trắng trong JavaScript), nên đây là **cái giá của quy
  tắc thận trọng**, không phải sửa một lỗi: lời gọi vẫn được định vị, cùng span, callee và sink kind, chỉ mất đối số. Vì
  vậy vị từ dựa trên đối số (đối chiếu điểm cuối luồng, `strong_flow`) có thể không còn khớp ở đơn vị tại đó; không có
  lượt phát lại `minimal-v0.3` nào trên H4-JS để đo, và không gì lọc được.
- Không bản ghi nào đổi vì chú thích kiểu HTML, callee ngoài hình dạng hay `?.`: trên dữ liệu đã lưu, các lớp lỗi 1, 2,
  3 và 5 của mục 12.1 không gặp lần nào; lớp không-ASCII gặp đúng một lần.
- **H5-JS và J1:** 0 bản ghi đổi ở mọi lời gọi của H5-JS (65 snapshot, cả hai nhánh; nhánh flow là đầu vào của lượt
  phát lại đã ghi `runs/v03-plain-h5flow-jsmin02`) và của J1 (84 gói, nhánh new; đầu vào của
  `artifacts/app-completion-cf10/replay/patched`). Bộ đọc là phần mã duy nhất đổi, nên đầu vào của `_locate_sinks`
  giống hệt: không đơn vị, danh sách hay bậc nào của hai lượt phát lại đó có thể đổi. Đây là **suy luận từ đầu vào
  bằng nhau, không phải lượt phát lại mới**. Số hình học sản phẩm H5-JS của `minimal-v0.3` ở
  `app-completion-v03.md` (194 / 81 / 91 / 0 / 22) vì vậy giữ nguyên; không tính lại.
- Không đo lại thời gian bộ đọc.

### 12.6 Việc còn lại

- Quyết định về câu "read exactly as v1" trong `PROFILE.md` bị ghim (mục 12.3).
- Cắt đối số sai trên đường v1 khi callee đúng hình dạng (mục 12.1, ý 5): chưa sửa; phương án "chỉ dùng cách tách của
  v1 khi bộ từ tố đồng ý" chờ quyết định.
- Quy tắc không-ASCII làm mất một cách tách đúng (H4-JS, mục 12.5). Có thể nới: đọc các khoảng trắng và dấu xuống dòng
  Unicode mà JavaScript định nghĩa (NBSP, BOM, U+2028, U+2029, Zs) đúng như JavaScript, chỉ để các ký tự không ASCII
  khác bất định. Chưa làm: yêu cầu của lượt rà soát là "bất định".
- Số khảo sát ở `app-completion-v03.md` mục 10.1 là của v2 `c49f6c22…`. Với v2 mới: trong 35 lời gọi v1 không tách,
  v2 đọc được 29 (trước: 30), 6 chưa biết (trước: 5), 0 bỏ; hàng H4-JS thành 302 / 1 / 0. Bản ghi đó giữ nguyên như một
  bản ghi có ngày. Số hình học sản phẩm H5-JS (194 / 81 / 91 / 0 / 22) không đổi (suy luận, mục 12.5).
- Chưa chạy: test `test_reader_v1_is_byte_identical_…` trong container (`docker compose --profile test run test`,
  không dùng Docker ở lượt này); `experiments/tests`; đo lại thời gian bộ đọc.
- v1 giữ các lỗi của mục 12.1 (hồ sơ cũ). Nếu muốn sửa cho hồ sơ cũ, phải làm qua phiên bản bộ đọc và hồ sơ mới.
- Cách gắn cảnh báo theo lời gọi bao gần nhất (mục 10) vẫn chưa làm; quy tắc fail-closed giữ nguyên.
