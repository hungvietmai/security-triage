# Sai lệch đã kiểm chứng của khóa thực thi Wave C

Ngày lập: 2026-12-15. Bản ghi máy đọc: [EXECUTION_LOCK_DEVIATIONS.json](EXECUTION_LOCK_DEVIATIONS.json)
(SHA-256 khi lập `0848a77478f2a7e150a4d55a9fc9fbac8f5c91f00a144d439adeeb74194fa39b`).
`EXECUTION_LOCK.sha256`, `.gitattributes` và `verify_freeze.py` giữ nguyên; tài liệu này không sửa khóa
nào và không hợp thức hóa thay đổi nào khác.

## 1. Sai lệch

| Tệp | SHA-256 trong khóa | SHA-256 hiện tại |
|---|---|---|
| `.gitattributes` | `bc6cd6a0d84b530c1882e12a171049973e2ae3049bb586e231fb14d0e2d883ac` | `f8762a2148f56061d78589840d9ecf7e113c08380421b55b4cc809555e322fc8` |

`EXECUTION_LOCK.sha256` (SHA-256 `ceb3a51e13ad7e9b1c94cc2f82f64c9c766c4ae6ab81b1923622dec8b5f6ec1b`,
commit `7e37357`, công bố ở `2600de1`, GitHub Actions run `39541591513` ngày 2026-10-21) ghim
`.gitattributes` của commit `efcd0f8` (blob `c4d858cc`). Bản hiện tại là blob `2b49305c`. Sáu commit sau
đó đổi tệp, tất cả chỉ **nối thêm** dòng vào cuối tệp: không dòng nào bị xóa hay sửa, byte đã khóa là
tiền tố của tệp hiện tại.

| Commit | Ngày | Dòng | SHA-256 sau commit | Quy tắc `-text` thêm vào |
|---|---|---|---|---|
| `328fc57` | 2026-11-17 | +6 −0 | `095735b1…` | 3: `experiments/evaluation/cwe918-ghsa-v0.6/**`, `multi-cwe-extension/cwe*/**`, `multi-cwe-extension/multi-cwe-p2b/**` |
| `6d1eee9` | 2026-11-18 | +14 −0 | `d369bc69…` | 8: `cwe78-js-ghsa-v0.4`, `cwe22js-ghsa-v0.7`, `cwe22js-g6-v0.9`, ba profile, hai gói CodeQL |
| `fe9b47b` | 2026-11-25 | +20 −0 | `a8d9bc03…` | 14: `cwe1471-js-v0.10`, mười profile, ba gói CodeQL |
| `1a36230` | 2026-11-30 | +8 −0 | `8364728a…` | 4: hai gói CodeQL, `sql-injection-v0.10`, `multi-cwe-v0.31` |
| `1bf5cda` | 2026-11-30 | +5 −0 | `f27f64b4…` | 4: `command-injection-py-v0.2`, `-v0.3`, `multi-cwe-v0.34`, `-v0.35` |
| `24533ac` | 2026-12-02 | +2 −0 | `f8762a21…` | 1: `profiles/cells/**` |

Tổng: 34 quy tắc, 55 dòng, đều có dạng `<thư mục>/** -text`, không đặt `eol`, `filter`, `ident`,
`working-tree-encoding` hay macro. Mọi commit đều trước tag `defence-2026-12-02`. Ghi chú trong
`docs/plans/app-completion.md` nói "hai commit"; thực tế là sáu.

## 2. Nguyên nhân

Khóa thực thi ghim `.gitattributes` vì tệp này quyết định cách Git chuẩn hóa xuống dòng của các đầu vào
đã khóa (ngoại lệ `-text` của `wave_b_labels.csv` có CRLF). Các đợt nghiên cứu sau đó cần giữ nguyên byte
đã đo, một số có CRLF, của thư mục bằng chứng, profile và gói CodeQL mới, nên đã nối thêm quy tắc `-text`.
Workflow `research-publication` chỉ chạy khi khóa hoặc chính workflow thay đổi, nên sai lệch không bị phát
hiện lúc xảy ra.

## 3. Kiểm chứng (2026-12-15, commit `14ad5aa`)

Bằng chứng ở `artifacts/wave-c-gitattributes-deviation-2026-12-15/` (không đưa vào Git; SHA-256 của
`SHA256SUMS.txt`: `a374882d350ce8726ab7c669348f1ee040d8028582258ef017c962b278efe971`). Script chỉ đọc
`scripts/check_gitattributes_deviation.py` dùng một clone tạm, chỉ thay tệp `.gitattributes` ở gốc
giữa bản khóa và bản hiện tại, bỏ qua `docs/thesis/`. Kết quả ở `outputs/summary.json`:

- **Đủ 98 mục của khóa.** Chỉ `.gitattributes` lệch hash. 97 tệp còn lại khớp ở cả blob Git, work tree
  Windows, bản checkout mô phỏng runner Linux (`core.autocrlf=false`, `core.eol=lf`, không cấu hình hệ
  thống) và bản checkout với `core.autocrlf=true`. So với commit công bố `2600de1`, chỉ blob của
  `.gitattributes` khác.
- **Thuộc tính Git.** Cả 98 tệp có cùng thuộc tính trong bốn trường hợp: cây công bố `2600de1`, HEAD với
  `.gitattributes` gốc bản khóa, HEAD với bản hiện tại, và work tree (97 tệp `text=auto eol=lf`, chỉ mục
  LF; `wave_b_labels.csv` là `-text`, chỉ mục CRLF).
- **Phạm vi của quy tắc mới.** Trên 5061 đường dẫn được theo dõi, 2084 đường dẫn đổi thuộc tính
  (`text=auto` thành `-text`), tất cả nằm dưới 34 mẫu mới. Không đường dẫn nào trong 611 đường dẫn được
  bảo vệ: 98 của khóa này, 510 đường dẫn trong Git của mười một khóa Wave B, Wave C, v0.3 và thí điểm
  (`LOCK` của Wave C và của Wave B, `RESULTS_LOCK`, `REVIEW_LOCK`, `PATHS_LOCK`, `SELF_REVIEW_LOCK`,
  `LABELS_LOCK`, hai khóa v0.3, `EXPECTATIONS`, `FREEZE_v0.2_postformat`), và mọi tệp dưới
  `experiments/wave-c`, `wave-b`, `v03-interprocedural-guard`, `owasp-bp-pilot`.
- **Chuẩn hóa lại.** `git add --renormalize` trên checkout sạch: với bản hiện tại chỉ đổi 1 tệp
  (`experiments/reports/curling-0.2.0/findings-002.csv`, CRLF có từ trước, ngoài Wave C, giống nhau ở cả
  hai bản); với bản khóa đổi 637 tệp, tức thêm 636 tệp CRLF nằm trong các thư mục mà quy tắc mới bảo vệ.
  Không tệp được bảo vệ nào đổi, ở cả hai bản và cả hai cấu hình.
- **Đối chứng.** Thay gốc bằng `* text eol=crlf` làm đổi byte checkout của 97/98 tệp (trừ tệp `-text`),
  nên phép đo nhận ra được ảnh hưởng của thuộc tính.
- **Các khóa khác.** 510 tệp trong Git của mười một khóa trên đều khớp, trừ 11 mục của
  `FREEZE_v0.3_strict.sha256`. Blob của 11 mục này ở HEAD giống hệt ở commit công bố `2600de1`, tức đã
  lệch từ trước khi công bố, và thuộc tính của chúng không đổi, nên không liên quan `.gitattributes`. Theo
  `README.md` của Wave C, trạng thái strict được giữ bằng archive mà khóa dual ghim; script không kiểm
  điều này. Bản ghi này không ghi nhận và không hợp thức hóa các sai lệch đó. Các mục không có trong Git
  (archive trong `artifacts/v03/`, `.ruff_cache/`) không kiểm được.
- **Không có CRLF tiềm ẩn** dưới `text=auto` trong các đường dẫn được bảo vệ.

## 4. Ảnh hưởng đến kết quả Wave C

Không tìm thấy ảnh hưởng:

- Lượt chạy Wave C (`run.py --execute`) đã kiểm cả 98 đầu vào, gồm `.gitattributes`, với blob của commit
  công bố và với work tree lúc 2026-10-21T04:01Z (`results/study-001/original_run.json`).
- Commit cuối chạm `experiments/wave-c/` là `0c91482` (2026-10-28), trước thay đổi đầu tiên (2026-11-17).
  Từ `328fc57` đến HEAD không commit nào chạm bốn thư mục Wave C, Wave B, v0.3 và thí điểm. Giữa `2600de1`
  và HEAD, tệp duy nhất của khóa bị chạm là `.gitattributes`.
- Source và toolchain của Wave C là archive và tệp dưới `artifacts/` (1628 hash trong
  `toolchain.lock.json`, archive tar.gz trong `sources.lock.json`), Git không xử lý chúng. Không script,
  query hay shell nào của Wave C, Wave B, v0.3 và thí điểm đọc `.gitattributes`.

## 5. Kiểm tra có kiểm soát

`verify_freeze_with_deviations.py` kiểm mọi mục của `EXECUTION_LOCK.sha256` như `verify_freeze.py`
(dùng lại `local_path` và `sha256` của script đó; cùng quy tắc định dạng, đường dẫn an toàn, trùng lặp và
khóa rỗng) và báo mọi sai lệch thay vì dừng ở sai lệch đầu tiên. Một sai lệch chỉ được chấp nhận khi bản
ghi có đúng đường dẫn, hash đã khóa và hash hiện tại. Các trường hợp sau đều thất bại: sai lệch khác, tệp
thiếu, tệp đã ghi nhận nhưng lại đổi tiếp hoặc trở về đúng khóa, sai lệch cho đường dẫn ngoài khóa, bản ghi
gắn với một khóa có SHA-256 khác hoặc sai cấu trúc. Script in SHA-256 của khóa và của bản ghi ở mỗi lần
chạy. Workflow `research-publication` chạy script này với khóa gốc. Workflow cũng chạy khi bản ghi, script
hoặc `verify_freeze.py` thay đổi, và chạy tay được (`workflow_dispatch`). Test của script (trên dữ liệu tạm):
`experiments/tests/test_wave_c_execution_lock_deviations.py`.

Sửa ngày 2026-12-15, theo yêu cầu của chủ đề án: bỏ `.gitattributes` khỏi điều kiện kích hoạt workflow và bỏ
test ghim đúng nội dung khóa và `.gitattributes` hiện tại khỏi bộ `experiments`. Phép kiểm đó trùng với
workflow này, và làm mọi lần thêm dòng vào `.gitattributes` báo đỏ cả CI thường. Workflow vẫn phát hiện mọi sai
lệch chưa ghi nhận mỗi khi chạy.

## 6. Phê duyệt

Chủ đề án phê duyệt quy trình này ngày 2026-12-15: giữ nguyên `.gitattributes` và `EXECUTION_LOCK.sha256`,
kiểm tra ảnh hưởng của thay đổi, và chỉ ghi nhận sai lệch cùng cơ chế kiểm tra giới hạn đúng tệp và hash nếu
xác minh được thay đổi không ảnh hưởng đến tính hợp lệ của kết quả. Phê duyệt áp dụng cho quy trình, không
phải cho kết luận; kết luận dựa trên bằng chứng ở mục 3.

## 7. Giới hạn

- Thư mục bằng chứng nằm ngoài Git. Bản ghi chỉ ghim SHA-256 của `SHA256SUMS.txt`.
- Mô phỏng checkout Linux chạy bằng Git 2.45.2 trên Windows với cấu hình đã nêu, không chạy trên runner thật.
- Không chạy lại scanner hay evaluator của Wave C. Kết luận dựa trên byte, thuộc tính Git và lịch sử commit.
- Bản ghi chỉ áp dụng cho `verify_freeze_with_deviations.py`. `run.py --execute` vẫn so byte của cả 98 đầu
  vào với commit công bố và work tree, nên từ chối chạy ở HEAD vì `.gitattributes`. Muốn chạy lại Wave C
  phải dùng cây công bố `2600de1`.
- Bản ghi được trích SHA-256 ở đầu tài liệu này, nên theo quy tắc `git grep` của kho nó được coi là đã
  khóa. Điều đó là chủ ý: sai lệch mới cần một bản ghi mới, không sửa bản ghi này.
