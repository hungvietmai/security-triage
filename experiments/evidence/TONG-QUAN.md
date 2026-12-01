# Bảo quản bằng chứng nghiên cứu, phiên bản v1 (01/12/2026)

Tài liệu này nói rõ: bằng chứng nào đã được bảo quản, nằm ở đâu, kiểm lại bằng cách nào, và phần nào chưa được bảo quản.
Hướng dẫn kỹ thuật (tiếng Anh) nằm ở [`README.md`](README.md). Kế hoạch sao lưu nằm ở
[`KE-HOACH-SAO-LUU.md`](KE-HOACH-SAO-LUU.md).

## 0. Tình trạng: chưa hoàn tất

Việc bảo quản v1 **chưa hoàn tất** và không được mô tả là "đã bảo quản đầy đủ". Theo quyết định của chủ đề án ngày
01/12/2026:

- **Chưa có bản độc lập.** Mọi gói và bộ kê khai riêng vẫn nằm trên ổ D:, cùng ổ với bản gốc. Chỉ khi bản chép trên thiết
  bị vật lý của chủ đề án được kiểm mã băm và thử khôi phục xong (`KE-HOACH-SAO-LUU.md` mục 6) mới có bản độc lập.
- **12 mục mã đã đo không khôi phục được.** Danh sách ở `measured-code-missing.tsv` và mục 5.
- **Lớp D không được đóng gói:** 435 CSDL CodeQL (13,86 GiB) và các bộ đệm. Đánh giá ở mục 10.
- **Không đóng gói:**
  - 12 volume Docker (khoảng 28,9 GB, chưa bao giờ được đọc);
  - `D:\st-clean`, chỉ dùng làm nguồn tra mã băm;
  - `D:\st-audit\repro`, `.kilo/`, `docs/thesis/de-an/out/`.
- **Thay đổi sau lượt cuối** (16:16 ngày 01/12/2026) ở các thư mục mà tác tử khác đang ghi chưa được chụp.

Phần dưới đây mô tả những gì **đã** đóng gói và neo. Mọi chữ "đủ" trong tài liệu này nói về một khóa cụ thể (mọi mục của
khóa đó tìm lại được), không nói về toàn bộ bằng chứng.

## 1. Vì sao cần

Kiểm toán tái lập ngày 01/12/2026 (`artifacts/audit-2026-12-01/D/REPRODUCIBILITY.md`, phát hiện D-01 và D-02) cho thấy:

- bằng chứng của phần lớn số liệu Chương 3 chỉ có một bản, trong `artifacts/` trên máy này;
- thư mục này không nằm trong Git, và không mã băm kết quả nào được neo trong Git;
- mã đã đo của nhiều vòng không có trong lịch sử Git.

Phiên bản v1 làm hai việc:

- **Neo trong Git.** Thư mục này lưu mã băm SHA-256 của từng tệp bậc A, mã băm theo cây thư mục cho bậc B và C, và mã băm
  của từng gói.
- **Đóng gói.** Bằng chứng được đóng thành các gói zip có đánh phiên bản, mỗi gói có tệp kê khai riêng bên trong, đặt ở
  `D:\st-evidence\v1\`.

Gói **chưa** được chép sang thiết bị khác: hiện vẫn nằm trên cùng ổ D: với bản gốc.

## 2. Phân lớp

| Lớp | Nội dung | Cách neo trong Git |
|---|---|---|
| A | Bản ghi nghiên cứu: giao thức, khóa và tệp đóng băng, danh sách chọn mẫu, nhãn mọi giai đoạn kèm tệp gốc của người đọc, phân xử, kiểm định nhãn, script chấm và script chạy đúng bản đã chạy, kết quả, báo cáo, ghi chú sai lệch, sổ ghi. Gồm cả sổ kế hoạch `.superpowers/sdd/`, tệp chưa commit của kho chính và của worktree `-consol` | Kê từng tệp: `manifests/A/<thư mục>.tsv`. Riêng bốn thư mục đánh giá dành riêng thì kê khai chi tiết nằm ngoài kho (mục 11) |
| B | Đầu ra thô của công cụ và lượt quét, câu trả lời API (SARIF, log, `scan-out/`, `runs/`, `metadata/`, bộ nhớ đệm câu trả lời API). Quy tắc dự án cấm quét lại tập đã đo, nên coi là không thay thế được | Mỗi cây thư mục một dòng: `manifests/trees-BC.tsv` |
| C | Mã nguồn bên thứ ba: bản clone git, archive mã nguồn, cây snapshot đã giải nén, công cụ và dữ liệu tải về | Như B, thêm `c-sources.tsv`: có bản ghi để tải lại hay không, và giấy phép nếu thấy |
| D | Tái tạo được: cơ sở dữ liệu CodeQL, `__pycache__`, thư mục tạm của pytest | Chỉ kê số lượng: `inventory.tsv`; không đóng gói |
| E | Image container dùng khi đo | `images.tsv` |
| M | Mã đã đo, khôi phục theo mã băm (mục 5) | `measured-code*.tsv` |

Phân lớp dựa trên đường dẫn và cấu trúc thư mục.

- **Lớp D.** Chỉ gán theo tệp đánh dấu, ví dụ `codeql-database.yml`, hoặc theo tên thư mục bộ đệm. Không bao giờ gán D cho
  tệp nằm trong cây mã bên thứ ba.
- **Tệp không rõ lớp.** Được xếp vào A hoặc B, không xếp vào D.
- **Lỗi tra cứu ở lượt 1.** Do lỗi này, 1 342 tệp thuộc CSDL CodeQL (lớp D) và 29 tệp `.git` (lớp C) đã được đóng vào gói
  A hoặc B. Không tệp nào bị bỏ sót vì lỗi này; các gói chỉ chứa thêm những tệp đó.

## 3. Đã bảo quản gì, ở đâu

**Kiểm kê `artifacts/`.**

- Bản đếm cuối lúc 16:16: 842 341 mục, 54,24 GiB. Không tính thư mục làm việc của đợt bảo quản này.
- Các bản đếm trước: 838 414 tệp lúc 14:43 (lượt 1) và 841 089 lúc 15:35. Phần tăng thêm hầu hết nằm trong các thư mục
  đang ghi.
- Giữa các lượt không tệp nào bị xóa.

| Lớp | Số tệp | Dung lượng |
|---|---|---|
| A | 22 128 | 1,36 GiB |
| B | 65 123 | 12,24 GiB |
| C | 351 187 | 26,78 GiB |
| D | 403 902 (CSDL CodeQL 403 787) | 13,86 GiB |
| không đọc được | 1 thư mục (`final-fix/tmp/pytest-of-Admin`) | — |

**Ngoài `artifacts/`.**

| Nơi | Số tệp, dung lượng | Xử lý |
|---|---|---|
| `.superpowers/sdd/` | 732 tệp, 85 MiB (36 thư mục tạm pytest không đọc được) | Lớp A, gói `A--superpowers-sdd--*` |
| Kho chính: 22 kiểm thử chưa theo dõi, kế hoạch hợp nhất, `docs/thesis/ho-so-bao-ve/*`, `.vscode/settings.json` đã sửa, các `collection.log` và log kiểm khóa bị bỏ qua | 84 tệp + 85 tệp ở lượt cuối | Gói `A--repo-local--p01` và `--f01` |
| Phiếu xác minh nhãn gốc `HUONG_DAN.md`, `PHIEU_XAC_MINH.md` | 2 tệp | Gói riêng `A--owner-verification--p01`, nhãn "nội bộ" |
| Worktree `D:\security-triage-consol` | 25 tệp đã sửa, 0,46 MB mã mới, kèm bản `git diff --binary` | Gói `A--worktree-consol--p01` (mục `.review/` 185 MB là đầu ra kiểm thử: lớp D) |
| Worktree `D:\security-triage-py78` | 16 tệp đã sửa hoặc chưa theo dõi (đang ghi) | Gói `A--worktree-py78--f01` |
| Worktree `D:\security-triage-tools` | sạch | — |
| `D:\st-audit\tools`, `comparators`, `accept` (đang ghi) | 52 410 / 1 548 / 6 295 tệp | Gói `*--st-audit-*--f01` (phần clone trong `accept` không đóng gói) |
| `D:\st-audit\repro` (bản clone của kiểm toán D) | 68 293 tệp, 1,0 GiB | Lớp D, không đóng gói |
| `D:\st-clean` (bản xuất ngày 23/11, không có `.git`) | 41 142 tệp | Không đóng gói; chỉ dùng làm nguồn tra mã băm (mục 5) |

**Các gói** (`D:\st-evidence\v1\<lớp>\`). Mỗi gói có tệp `.sha256` đi kèm; danh sách đầy đủ nằm ở `packages.tsv` và
`D:\st-evidence\v1\INDEX.tsv`.

| Lớp | Số gói | Tệp | Dữ liệu gốc | Zip |
|---|---|---|---|---|
| A | 92 | 23 726 | 2,02 GiB | 0,78 GiB |
| B | 64 | 74 026 | 13,71 GiB | 2,08 GiB |
| C | 45 | 401 168 | 28,53 GiB | 25,88 GiB |
| M | 28 | 3 045 | 0,02 GiB | 0,01 GiB |
| E | 18 | 1 072 | 40,05 GiB | 23,88 GiB |
| **Tổng** | **247** | **503 037** | **84,3 GiB** | **52,6 GiB** |

**Gói `--pNN` và `--fNN`.**

- `--pNN` là gói của lượt 1, làm lúc 14:45–15:25.
- `--fNN` là gói của lượt cuối, làm lúc 15:35–15:45. Lượt này gồm:
  - các tệp mới hoặc đã đổi sau lượt 1;
  - bốn thư mục đang ghi mà lượt 1 cố ý bỏ ra: `audit-2026-12-01/E`, `comparator-audit-2026-12`, `tool-survey-2026-12`,
    `post-h7-improvement`;
  - các thư mục mới xuất hiện: `data-catalogue-2026-12`, `incident-review-2026-12`;
  - `D:\st-audit`.

`--f02` là lượt bổ sung lúc 16:16, cho những gì đổi sau 15:35. Lượt này có:

- `artifacts/cwe78-py-h7/H7-REPORT.md`, đã sửa;
- `label-qa/QA-ADDENDUM-1-POSTPONEMENT.md`, tệp mới;
- `h9-prep`;
- các thư mục mới `human-labelling-prep-2026-12`, `metrics-restoration-2026-12`;
- phần thay đổi tiếp của các thư mục đang ghi.

Các thư mục đang ghi chỉ là ảnh chụp tại thời điểm đó. Một tệp (`B--st-audit-tools--f01`) đổi trong lúc đọc; mã băm trong
gói là mã băm của byte đã lưu.

`A--repo-local--f01` có kèm bản nháp của chính thư mục `experiments/evidence/` lúc 15:35. Bản trong Git mới là bản có giá
trị.

## 4. Bảng theo vòng của Chương 3

Số liệu lấy từ bản đếm lúc 15:35. H7 có thêm 2 tệp ở lượt 16:16: `H7-REPORT.md` đã sửa, và một phụ lục mới của kiểm định
nhãn. `RESULT.json` và các tệp nhãn không đổi.

Cột C ghi phần có bản ghi để tải lại (SHA-256 của archive, commit, hoặc URL của remote) so với phần không có. Cột "Mã đã đo"
ghi số khóa đủ trên số khóa thiếu (mục 5).

| Vòng | Thư mục | A tệp / MiB | B MiB | C MiB (có / không bản ghi) | D MiB | Gói (số, zip MiB) | Mã đã đo |
|---|---|---|---|---|---|---|---|
| E9, E10 | `cwe78-py-eval` | 305 / 9,5 | 22,6 | 958,4 (958,2 / 0,1) | 0,1 | 4, 956,6 | 2 đủ |
| NVD-11 | `cwe78-redesign` | 132 / 31,5 | 5,7 | 50,7 (50,6 / 0,1) | 0,1 | 4, 55,1 | 1 đủ |
| Tập kiểm tra thứ hai | `cwe78-heldout2` | 185 / 83,1 | 12,4 | 360,6 (360,6 / 0) | 0,1 | 4, 362,4 | 1 đủ |
| Tập kiểm tra thứ ba | `cwe78-heldout3` | 511 / 5,2 | 8,2 | 868,0 (868,0 / 0) | 0,1 | 4, 866,1 | 1 đủ |
| H6-Py | `cwe78-py-h6` | 16 / 25,4 | 39,3 | — | — | 3, 6,9 | 1 đủ |
| H7 | `cwe78-py-h7` | 3 322 / 102,8 | 8 015,8 | 236,3 (235,8 / 0,6) | — | 7, 1 403,1 | 7 đủ |
| H2 | `cwe78-js-eval` | 179 / 4,0 | 1,7 | 568,8 (568,8 / 0) | 0,2 | 4, 569,9 | 2 đủ |
| H3-JS | `cwe78-js-heldout` | 474 / 3,2 | 19,3 | 68,0 (68,0 / 0) | 0,1 | 4, 71,4 | 1 đủ |
| H4-JS | `cwe78-js-flow` | 1 273 / 74,4 | 147,8 | 103,2 (58,7 / 44,5) | 0,1 | 4, 128,5 | 3 đủ |
| H5-JS | `cwe78-js-h5` | 675 / 15,1 | 57,9 | 277,2 (207,3 / 69,9) | 0,1 | 4, 286,3 | 2 đủ |
| CWE-22 JS 18/11, G6 | `cwe22js-eval` | 1 161 / 81,4 | 194,3 | 6 569,7 (4 985,3 / 1 584,4) | 3 157,0 | 5, 6 251,7 | 2 đủ |
| CWE-22 tập T (+M) | `cwe22-completion` | 406 / 48,3 | 63,0 | 1 034,6 (616,7 / 417,9) | — | 4, 807,5 | 2 đủ |
| CWE-22/CWE-79 Python | `py-families` | 1 542 / 29,8 | 224,5 | 848,6 (848,5 / 0) | 0 | 4, 464,6 | 1 đủ |
| SVEN | `cwe89-eval` | 231 / 30,7 | 3,2 | 14,8 (0 / 14,8) | — | 3, 13,2 | không có khóa mã |
| E7 | `cwe89-repo-eval` | 305 / 29,4 | 85,1 | 683,1 (683,1 / 0) | 0,1 | 4, 687,0 | 1 đủ |
| E8 | `cwe89-modes` | 199 / 16,2 | 20,4 | 329,4 (329,4 / 0) | 0 | 4, 307,2 | 1 đủ |
| CWE-89 NVD rà sâu | `cwe89-deep-eval` | 489 / 62,9 | 39,2 | 56,8 (56,8 / 0) | 0 | 4, 68,1 | 1 đủ |
| G10 | `cwe89-g10-heldout` | 473 / 105,6 | 66,4 | 50,5 (50,5 / 0) | 0,1 | 4, 75,4 | 1 đủ |
| Cổng 4, cổng 5, hướng A | `cwe89-r1` | 3 369 / 81,6 | 150,1 | 1 967,7 (1 215,1 / 752,5) | 9 283,1 | 5, 1 052,9 | 9 đủ |
| OSSF, E5, GHSA markup | `cwe79-eval` | 886 / 162,3 | 789,7 | 4 357,7 (3 182,5 / 1 175,2) | 0,1 | 5, 4 539,7 | 1 đủ |
| CWE-918 GHSA | `cwe918-eval` | 430 / 25,1 | 115,5 | 6 972,2 (4 490,9 / 2 481,4) | 0 | 5, 6 905,4 | 5 đủ |
| CWE-918 MCP | `cwe918-mcp-eval` | 196 / 10,9 | 43,2 | 509,4 (509,4 / 0) | 90,4 | 4, 510,9 | 2 thiếu |
| CWE-1471 | `cwe1471-eval` | 400 / 17,0 | 19,3 | 201,8 (82,0 / 120,1) | 1 499,9 | 4, 177,2 | 1 thiếu |
| LLM giải thích | `llm-explain` | 296 / 1,4 | 2,0 | — | 0 | 2, 1,2 | không có khóa mã |

Các thư mục còn lại (phát triển, cổng, spike, demo, kiểm toán) được đóng gói theo cùng cách. Số liệu của chúng có trong
`inventory.tsv` và `packages.tsv`.

**Mã băm kết quả của mọi vòng.**

- `results.tsv` có 619 tệp kết quả, điểm, khóa nhãn và báo cáo.
- Ví dụ, H7: `artifacts/cwe78-py-h7/measure/RESULT.json` có SHA-256 `a59cb914908d961d2c5d34749690282ca47a6dec8f51b322268d95b871eaa4c3`.
  Giá trị này đúng bằng giá trị ghi trong `RESULT.sha256`.
- Mọi tệp bậc A khác có trong `manifests/A/`.

## 5. Mã đã đo nhưng không có trong lịch sử Git

**Phạm vi.** Đã đọc 247 tệp khóa và tệp đóng băng (bản đếm 16:16), cả dạng `*.sha256` lẫn JSON. Có 60 khóa của các vòng
ghi mã của kho (`backend/`, `profiles/`, `rules/`, `experiments/`, `tools/`, `frontend/`), tổng cộng 2 997 mục khác nhau.
Hai khóa nữa thuộc các thư mục đang ghi (`incident-review-2026-12/MANIFEST.sha256` và
`tool-survey-2026-12/FINAL-FILES.sha256`, 12 mục). Cả hai đủ: bản sao của các mục nằm trong gói A của chính hai thư mục đó.

**Cách tìm byte có mã băm trùng.**

- Mọi blob trong kho Git, kể cả 4 đối tượng không còn commit nào trỏ tới.
- Cây làm việc của bốn worktree và `D:\st-clean`.
- Các diff đã lưu, áp lên commit gốc trong một thư mục nháp ngoài kho.
- Các tar đã lưu.
- Bản sao trong `artifacts/`.
- Thư mục `/app` và `/srv/triage` của 74 image dự án. Mỗi image được đọc qua một container mới tạo, không chạy, và xóa ngay
  sau đó. Đã thử 80 image: 2 image frontend không có hai thư mục này; với 4 image `st-accept-*` không tạo được container vì
  image không có lệnh mặc định.

Chỉ byte có SHA-256 bằng đúng mục khóa mới được tính.

| Nơi tìm thấy | Số mục |
|---|---|
| Commit trong Git, đúng byte | 2 859 |
| Commit trong Git, sau khi đổi ký tự xuống dòng LF↔CRLF (byte dẫn xuất, mã băm vẫn khớp khóa) | 40 |
| Diff hoặc tar đã lưu (`pre-build/`, `measured-tree/`), phần lớn sau khi áp diff rồi đổi CRLF→LF | 33 |
| Image container đã gắn tag | 15 |
| Cây làm việc chưa commit (`-consol`, kiểm thử chưa theo dõi của kho chính) | 13 |
| Bản sao trong `artifacts/` (`pre-edit/`, `frozen/`) | 12 |
| `D:\st-clean` | 9 |
| Đối tượng Git không còn commit nào trỏ tới (4 tệp backend của CWE-1471) | 4 |
| **Không tìm thấy** | **12** |

**Kết quả theo khóa.** Có 54/60 khóa được khôi phục đủ, 5 khóa một phần, 1 khóa không có tệp nào. Mỗi thư mục có một gói
`M--<thư mục>--p01`; bên trong, mỗi khóa có cây `measured-code/<khóa>/` và tệp `_STATUS.tsv`. Danh sách đầy đủ ở
`measured-code-locks.tsv`.

**Các vòng mà kiểm toán D ghi "không có trong Git", nay đã đủ.** Mỗi ô ghi số mục khôi phục được trên số mục của khóa đo.

| Vòng | Khóa đo | Mục |
|---|---|---|
| H5-JS | `FREEZE-1`, `FREEZE-2` | 4/4 và 6/6 |
| NVD-11 | `PROTOCOL-HELDOUT` | 17/17 |
| Tập kiểm tra thứ ba | `PROTOCOL-HELDOUT3` | 45/45 |
| H6 | `MEMBER` | 141/141 |
| Tập T | `PROTOCOL-HELDOUT` | 19/19 |
| CWE-22/CWE-79 Python | `FREEZE-1` | 150/150 |
| E8 | `PROTOCOL-CWE89-MODES` | 8/8 |
| NVD rà sâu | | 9/9 |
| E9, E10 | `step5` | 8/8 |
| H7 | `FREEZE-1`, `FREEZE-2` | 463/463 mỗi khóa |

**12 mục không tìm thấy.** Hiện không còn bản nào có đúng mã băm.

- `cwe1471-eval/LOCK-CWE1471.json`: `backend/Dockerfile.worker`.
- `cwe918-mcp-eval/LOCK-MCP-SSRF` (cả bản `.json` và bản `.sha256`): `frontend/openapi.json` và
  `frontend/src/types/api-schema.d.ts`. Image frontend không chứa mã nguồn.
- `cwe78-cwe89-consolidation/rule-u-measure/PRODUCT-FILES.sha256`: `sql_value_lists.py`, `detection.py`,
  `profiles/sql-injection-v0.11/{PROFILE.md, profile.json}`. Worktree `-consol` đã sửa các tệp này sau lượt đo.
- `cwe78-js-corroboration/gate/FREEZE.sha256`: `backend/app/triage/evidence_list.py`.
- `ranking-eval/PROTOCOL-RANKING.files.sha256`: `review_order.py`, `ordering.py`. Bản sửa đổi A1 của khóa này khôi phục đủ.

**Lưu ý.**

- 4 tệp CWE-1471 chỉ còn là đối tượng Git không có commit nào trỏ tới. Một lệnh `git gc` có thể xóa chúng. Từ nay gói
  `M--cwe1471-eval--p01` là bản bền của chúng.
- Các mục ghi "đổi ký tự xuống dòng" hoặc "áp diff" là byte dẫn xuất. Byte đó có mã băm bằng khóa, nhưng không phải bản
  sao của chính tệp trên đĩa lúc đo. Chi tiết ở `measured-code.tsv`, cột `variant`.
- Trong các bảng `measured-code*.tsv`, mã băm của tệp mã được ghi bằng 16 ký tự đầu (xem `README.md`). Mã băm đầy đủ nằm
  trong khóa gốc (lớp A) và trong `_STATUS.tsv` của gói M.

## 6. Kiểm thử khôi phục

**Phạm vi.** Đã giải nén vào `D:\st-evidence\restore-test\`:

- toàn bộ gói A của lượt 1;
- mọi gói B và C của H7;
- gói B của `cwe78-js-eval`, `cwe89-eval`, `cwe79-eval`, `cwe918-eval`, `multi-cwe-p2b`.

Gói A của lượt cuối và các gói M được giải nén vào một gốc riêng, `restore-test\final-pass-and-measured-code\`.

| Kiểm tra | Kết quả |
|---|---|
| Đối chiếu mọi tệp đã khôi phục với kê khai neo trong Git (`verify_evidence.py restored`) | 40 084 tệp, 0 lỗi |
| H7: `RESULT.json` so với `RESULT.sha256`; `LABELS.sha256` | Khớp; 3/3 tệp nhãn OK. Không chạy `main` của bộ chấm |
| H7: `posthoc/sensitivity.py` chạy trên cây đã khôi phục, ghi ra thư mục nháp (kịch bản K0 tính lại bằng hàm của bộ chấm đã đóng băng và chỉ chạy tiếp khi trùng `RESULT.json`) | Thoát 0. `SENSITIVITY.json` và `SENSITIVITY.md` trùng từng byte với bản đã lưu |
| H2: lệnh `score.py --json` mà kiểm toán đã dùng, trỏ vào bộ chấm và dữ liệu đã khôi phục | `score.json` trùng từng byte (`7f9441e7…`) với bản đã lưu và với bản trong Git |
| SVEN, E5, OSSF, CWE-918: `check_figures.py --artifacts=<cây đã khôi phục>` | 43/43 số khớp; bản gốc: 0 vấn đề |
| Mọi gói so với `packages.tsv` (`verify_evidence.py packages`) | 247 gói, 0 thiếu, 0 lệch; `INDEX.tsv` khớp `INDEX.tsv.sha256` |
| Gốc khôi phục 3 (`restore-test\final-pass-2\`: 14 gói A `--f02`) | 222 tệp, 0 lỗi |
| Lớp E: tên mỗi blob OCI (`blobs/sha256/<mã>`) so với SHA-256 của chính nó | 1 060/1 060 khớp (không nạp image) |
| Gốc khôi phục 1 kiểm lại với kê khai cuối của thư mục này | 40 084 tệp, 0 lỗi |
| Gốc khôi phục 2 (`restore-test\final-pass-and-measured-code\`: 12 gói A của lượt cuối và 28 gói M) | 4 108 tệp, 0 lỗi |
| Sau khi tách kê khai dành riêng (mục 11): gói 247/247; gốc 1 không có `--private` | 40 084 tệp, 0 lỗi, 4 dòng `NOTE` cho 4 gói dành riêng |
| Sau khi tách: gốc 1 và gốc 3 có `--private` | Bộ riêng khớp mã băm tổng; 40 084 và 222 tệp, 0 lỗi |
| Chạy thử hướng dẫn khôi phục từ thiết bị (`KE-HOACH-SAO-LUU.md` mục 6.5), nguồn D: thay cho thiết bị, đích trên C: | 7 484 tệp, 0 lỗi; `RESULT OK`; nhãn 3/3 |

Nhật ký: `artifacts/evidence-preservation-2026-12/logs/restore-test.log` và `logs/verify-final.log`.

## 7. Image container (lớp E)

**Kiểm kê.**

- Các vòng nêu 50 image dự án; 20 image được ghim theo ID trong khóa.
- Cả 50 đều còn trong kho Docker cục bộ. Kích thước cộng dồn là 71,5 GB; các lớp dùng chung bị đếm nhiều lần.
- Xem `images.tsv`.
- `865afc82…` trong `LOCK-CWE89-REPO.json` là mã băm của mã ứng dụng bên trong image, không phải ID image.

**Lưu image.**

- Cả 50 image đã được lưu bằng `docker save` thành ba bộ: 18 gói, 1 072 tệp, 40,05 GiB dữ liệu gốc, 23,88 GiB zip.
  - `E--lock-pinned-images--p01…p07`: 20 image được ghim trong khóa, 30 tag;
  - `E--round-named-images--p01…p07`: 22 image được các vòng nêu theo ID, 24 tag;
  - `E--remaining-named-images--p01…p04`: 8 image chỉ được nêu theo tag.
- Trong mỗi bộ, lớp dùng chung chỉ lưu một lần. Giữa các bộ thì có lặp lại.
- Cột `saved_package` của `images.tsv` ghi gói chứa từng image. Image worker của H7 (`cwe78-py-gate-lock`) và các image
  `*-lock` của các vòng Chương 3 đều đã được lưu.
- Cách khôi phục: giải nén mọi phần của **một** bộ vào một thư mục trống, rồi
  `tar -C <thư mục> --exclude=./_evidence -cf - . | docker load`. Đợt này không thử `docker load`, vì quy tắc không cho
  ghi vào kho Docker.
- Đã kiểm lại 1 060/1 060 blob theo mã băm của chính chúng.
- Lần thử đầu, lưu cả 50 image trong một lệnh, không ra byte nào sau 13 phút vì Docker đang chạy phân tích của tác tử khác,
  nên đã dừng và chia thành ba bộ.

## 8. Dữ liệu nhạy cảm

**Cách quét.**

- Đã quét mọi tệp văn bản (≤ 64 MiB) trong các gói tìm:
  - token (`ghp_`, `github_pat_`, `sk-`);
  - khóa AWS, khối khóa riêng, header `Authorization:`, mật khẩu trong URL, tệp `.env`;
  - dữ liệu cá nhân: tên, đăng nhập, e-mail và mã học viên của chủ đề án, đường dẫn thư mục nhà của chủ đề án trên một máy
    Linux khác, địa chỉ e-mail trong lớp A và B.
- 10 tệp văn bản lớn hơn được quét theo khối. 52 tệp nhị phân lớn và nội dung bên trong archive, pack git không được quét.
- Chỉ ghi đường dẫn, dòng và loại phát hiện, không ghi giá trị. Bảng đếm nằm ở `findings-summary.tsv`.

**Kết quả.**

- Các mẫu dạng token và khóa đều nằm trong dữ liệu của bên thứ ba: metadata và advisory của GitHub, diff, mã thử. Không
  thấy token, khóa hay header nào của chủ đề án trong log của dự án.
- Dữ liệu cá nhân có trong:
  - log tham chiếu `.git/logs` của các bản clone: tên đăng nhập và e-mail Git của chủ đề án;
  - `pre-build/HEAD.txt` và `measured-tree/untracked.txt`: tên tệp PDF đề cương, có mã học viên;
  - `incident-review-2026-12`;
  - `REPRODUCIBILITY.md` của kiểm toán D: đường dẫn thư mục nhà trên máy khác.
- PDF đề cương không có trong gói nào. Đã kiểm bằng SHA-256 của tệp, không chỉ bằng tên.

**Nhãn chia sẻ.** Mọi gói đều có nhãn **"nội bộ"**, vì:

- lớp A và B chứa nhãn, phân xử, dữ liệu cá nhân và đoạn mã bên thứ ba;
- lớp C có giấy phép đủ loại (GPL, AGPL, không rõ) và archive chưa được quét bên trong;
- lớp M là mã chưa công bố của đề án.

Giấy phép của từng gốc mã bên thứ ba nằm ở `c-sources.tsv`.

## 9. Chưa được bảo quản, hoặc vẫn chỉ có trên máy này

- **Chưa có bản độc lập.** Mọi gói v1 và bộ kê khai riêng vẫn nằm trên ổ D:, cùng ổ với bản gốc. Hỏng ổ là mất cả hai. Bản
  độc lập chỉ có khi bản chép trên thiết bị vật lý được kiểm xong (`KE-HOACH-SAO-LUU.md` mục 6).
- **Mã đã đo: 12 mục không khôi phục được.** Không còn bản nào có đúng mã băm khóa (mục 5, `measured-code-missing.tsv`).
  Sao lưu không cứu được các mục này.
- **Không đóng gói:**
  - lớp D: 435 CSDL CodeQL (13,86 GiB) và bộ đệm. Việc tạo lại CSDL **không** cho bản giống hệt, và với tập giữ lại thì
    tương đương quét lại (mục 10);
  - 12 volume Docker (khoảng 28,9 GB, gồm CSDL và kho đối tượng của các stack đo). Quy tắc của đợt này cấm đọc volume;
  - `D:\st-clean`, bản xuất ngày 23/11, chỉ dùng làm nguồn tra mã băm (9 mục mã đã đo được tìm thấy ở đây và đã nằm trong
    gói M);
  - `D:\st-audit\repro`;
  - `.kilo/`;
  - `docs/thesis/de-an/out/` (bản Word, dựng lại được từ Git bằng Pandoc 3.14).
- **Archive gốc của đợt C** (`artifacts/wave-c`, `artifacts/toolchains`, `artifacts/v03`) không có trên máy này (D-18).
- **Các thư mục đang ghi** chỉ là ảnh chụp lúc 15:35 và 16:16. Thay đổi sau 16:16 cần một lượt v2.
- **59 image khác của dự án** không được lưu. Chúng còn trong kho Docker nhưng không vòng nào nêu, ví dụ `*-dev`,
  `st-accept-*`, `st-verify-*`, `st-tools-*` (tổng 108 image dự án, đã lưu 50).

## 10. CSDL CodeQL (lớp D): có cần giữ để tái lập không

Đánh giá này chỉ dựa trên kiểm kê (tên, kích thước, khóa, kê khai gói); không mở CSDL nào. Bảng từng CSDL nằm ở
`codeql-databases.tsv`.

**Dữ kiện.**

- 435 CSDL, 403 787 tệp, 13,86 GiB.
- **Không mục khóa hay mục đóng băng nào trỏ vào bên trong một CSDL.** Không kết quả nào được khóa theo byte của CSDL.
  Kết quả của các vòng được neo vào đầu ra đã lưu: SARIF, `scan-out/`, tệp bằng chứng, điểm. Các đầu ra này đã được đóng
  gói ở lớp A và B.

| Nhóm | CSDL | Dung lượng | Thư mục |
|---|---|---|---|
| Tập giữ lại đã đo một lần (theo tên thư mục) | 332 | 9,68 GiB | `cwe89-r1/g4/measure` (cổng 4, 120), `cwe89-r1/g5/measure` (cổng 5, 160), `cwe22js-eval/rule/dbs` (vòng G6 của CWE-22 JS, 48), `cwe1471-eval/heldout` và `heldout2` (4) |
| Không tìm thấy mã nguồn đã đóng gói (so theo tên ca) | 5 | 0,11 GiB | `cwe918-mcp-eval/dev-dbs` (4), `multi-cwe-p1-audit/day3-artifacts/r1-priority` (1) |
| Phát triển, chạy thử, chạy lại, nghiệm thu | 98 | 4,08 GiB | `cwe89-r1/g4/{db, db-g10, dryrun-measure, dryrun-measure-old}`, `cwe89-r1/huong-a/acceptance`, `cwe1471-eval/{db, extra, sample}`, `multi-cwe-p1-audit`, `multi-cwe-p1b` |

**Khi nào cần CSDL.**

- **Tính lại số liệu đã công bố: không cần.** Các bộ chấm đọc đầu ra đã lưu, không đọc CSDL. Ba phép tính lại trong mục 6
  (H2, hậu kiểm H7, `check_figures.py`) đều chạy mà không có CSDL.
- **Xem lại sâu hơn: cần CSDL gốc.** Ví dụ:
  - lần lại đường đi dữ liệu của một cảnh báo mà SARIF không ghi đủ;
  - chạy một truy vấn kiểm tra mới;
  - trả lời câu hỏi kiểu "luồng này đi qua đâu".

  Không còn CSDL gốc thì phải tạo lại.

**Tạo lại được không, tốn gì, rủi ro gì.**

- **Nguyên liệu:**
  - mã nguồn đã quét: lớp C, tìm thấy theo tên ca cho 430/435 CSDL;
  - CodeQL 2.27.1 cùng các gói truy vấn: nằm trong các image đã lưu ở lớp E (ví dụ `cwe89-g4-lock`, `v09-measure`,
    `v010-dev`, `huong-a`), và được ghim bằng SHA-256 của bundle trong `tools/pins.env`;
  - gói bằng chứng `rules/codeql/*`: có trong Git và trong gói M;
  - script dựng: có trong gói A.
  - Theo kiểm kê, không CSDL nào thiếu image: image của mọi nhóm đã đo đều đã được lưu.
- **Chi phí** (ước lượng, chưa đo): dựng lại 435 CSDL cần khoảng mười đến vài chục giờ máy trên máy này. Kho Python mất
  vài phút mỗi kho, kho JavaScript lớn lâu hơn. Cần thêm công sức dựng lại đúng lệnh và môi trường của từng vòng.
- **Rủi ro khác biệt:**
  - CSDL tạo lại **không bao giờ giống từng byte**: có dấu thời gian, đường dẫn tạm, thứ tự tệp trích xuất, nhật ký.
  - Kết quả truy vấn thường giống, nếu cùng phiên bản CLI, cùng gói truy vấn, cùng mã nguồn và cùng lệnh dựng. Nhưng điều
    này không được bảo đảm: môi trường có thể khác (đường dẫn, biến môi trường, giới hạn thời gian và bộ nhớ của truy
    vấn), và trình trích xuất xử lý tệp rất lớn hoặc đã nén gọn có thể khác đi.
  - Khi có khác biệt mà không còn CSDL gốc thì không phân xử được bên nào đúng.
- **Quy tắc dự án:** tập giữ lại đã đo một lần không bao giờ được quét lại. Tạo lại 332 CSDL của tập giữ lại rồi chạy truy
  vấn trên đó chính là quét lại các tập này. Có cho phép hay không là việc của chủ đề án.
- **Không tạo lại được, theo kiểm kê:** 5 CSDL không tìm thấy mã nguồn đã đóng gói. Với 5 CSDL này, kho mã nguồn bên trong
  (`src.zip`) có thể là bản duy nhất của mã đã quét của các ca phát triển đó. Việc so theo tên ca là gần đúng.

**Khuyến nghị, để chủ đề án quyết định: giữ cả 435 CSDL** (13,86 GiB dữ liệu gốc; tỉ lệ nén chưa đo), bằng một lượt đóng
gói bổ sung rồi chép sang thiết bị vật lý. Lý do:

1. 332 CSDL của tập giữ lại là cách duy nhất xem lại các vòng đó mà không quét lại.
2. 5 CSDL có thể là bản duy nhất của mã nguồn bên trong chúng.
3. 98 CSDL phát triển tạo lại được, nhưng chỉ thêm 4,08 GiB. Con số này nhỏ so với 52,6 GiB đã đóng gói và so với dung
   lượng thiết bị khuyến nghị; giữ cả nhóm cũng tránh được sai sót khi lọc.

Phương án tối thiểu, nếu thiếu chỗ: giữ 337 CSDL ưu tiên 1 (9,79 GiB; cột `priority` = 1). Không nên chọn "không giữ": làm
vậy là mất khả năng xem lại các tập giữ lại mà không quét lại.

## 11. Các thư mục đánh giá dành riêng: kê khai chi tiết nằm ngoài kho

Theo quyết định của chủ đề án ngày 01/12/2026, tên tệp và mã băm từng tệp của bốn thư mục dành riêng cho đánh giá độc lập
**không** được đưa vào kho Git dùng chung. Bốn thư mục đó là:

- `artifacts/cwe78-js-h8`;
- `artifacts/cwe78-js-h8-measure`;
- `artifacts/cwe89-py-h8`;
- `artifacts/h9-prep`.

**Phần đã chuyển ra ngoài kho.** Phần này đã chuyển sang bộ kê khai riêng `D:\st-vault\evidence-private\v1\`, gồm 7 tệp
và 127 dòng:

- bốn kê khai lớp A;
- 3 dòng chi tiết theo thư mục con của `trees-BC.tsv`;
- 2 dòng của `measured-code-summary.tsv` có tên tệp khóa bên trong các thư mục đó;
- tệp `LUU-Y.md`, ghi bộ này là gì và cách kiểm.

**Phần còn trong Git, chỉ ở mức tổng:**

- dòng gói trong `packages.tsv`, gồm mã băm zip và mã băm kê khai bên trong gói, nên phép kiểm gói vẫn phủ mọi gói, kể
  cả gói dành riêng;
- tổng theo thư mục trong `inventory.tsv`;
- một dòng tổng cho mỗi lớp và mỗi thư mục trong `trees-BC.tsv`;
- số phát hiện theo gói;
- tệp `private-manifests.sha256`, ghi mã băm tổng của bộ riêng, số tệp, số dòng và ngày.

Mã băm tổng là SHA-256 của văn bản UTF-8 gồm một dòng `"<sha256>  <đường dẫn tương đối>\n"` cho mỗi tệp của bộ riêng.
Đường dẫn dùng `/`, và các dòng được sắp theo đường dẫn.

**Kiểm:**

- `verify_evidence.py private <bộ riêng>`: so bộ riêng với mã băm tổng.
- `verify_evidence.py restored <gốc> --private <bộ riêng>`: đối chiếu thêm các gói dành riêng đã khôi phục với kê khai
  chi tiết.
- Không có `--private`, lệnh vẫn kiểm từng tệp theo kê khai bên trong gói, và in một dòng `NOTE` nói rằng kê khai chi
  tiết là riêng.

Bộ riêng phải được chép sang thiết bị vật lý, **trong phần được mã hóa** (`KE-HOACH-SAO-LUU.md` mục 6.3).
