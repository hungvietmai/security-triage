# So sánh `minimal-v0.3` với `minimal-v0.2` trên dữ liệu đã lưu (CF-10)

Ngày 15/12/2026. Bản ghi này chỉ so sánh và lưu bằng chứng; nó **không** đổi mặc định, không sửa hồ sơ, mã, bản ghi
đóng băng hay đề án. Lần sửa được so là CF-10 (`docs/plans/app-completion-cf10.md`): `minimal-v0.3` = `minimal-v0.2`
trừ thành viên CWE-78 JavaScript/TypeScript `command-injection-js-min-v0.2`, đọc đầu ra bộ định vị lời gọi bằng bộ đọc
v2 (`backend/app/triage/sinks_javascript_v2.py`, khóa `javascript_locator`).

Mọi đầu ra nằm ở `D:\security-triage\artifacts\app-completion-v03\` (thư mục `artifacts/` không vào kho). Đường dẫn
tương đối bên dưới tính từ thư mục đó.

## 1. Kết luận

- **Hồi quy nghiêm trọng: không tìm thấy.**
  - Không đơn vị nào đổi ở Python (gate-v2, H7).
  - Các nhóm lỗi khác không có dữ liệu đã lưu để phát lại; thành viên của chúng giống hệt ở hai cấu hình.
  - Không đơn vị nào bị lọc ở cả hai cấu hình.
  - Không vị trí lỗi đã xác nhận nào rời danh sách rà.
- **Mọi số của bộ đánh giá 0.9.4 mà đề án trích từ `minimal-v0.2` giữ nguyên dưới `minimal-v0.3`.**
  - Trên H5-JS, so `result.json` của v0.2 và v0.3 (cùng dạng đầu vào): 146 248 lá, trong đó 4 lá khác, cả 4 là đường
    dẫn thư mục trong mô tả danh sách. `tables.json` bằng nhau.
  - Lý do số không đổi: quần thể 52 snapshot của bộ đánh giá loại `node-wifi` và `ai-sdlc`, hai snapshot có lời gọi bị
    v1 bỏ. Việc loại dựa trên lượt A2 đã lưu, không dựa trên cấu hình được đánh giá. Tác dụng của bản sửa vì vậy chỉ
    thấy ở hình học sản phẩm (mọi snapshot).
- **Thay đổi duy nhất nằm ở CWE-78 JavaScript trên H5-JS, ở 2 trong 65 snapshot.** Cả hai đều ở hình học sản phẩm
  (65 snapshot):
  - `node-wifi@2.0.11`: lượt chạy của thành viên đổi từ `partial` sang `completed`. 4 đơn vị rời (bậc U, danh sách
    tham khảo) gộp thành 1 đơn vị định vị được (P2, danh sách rà). Snapshot này nằm ngoài quần thể 52 snapshot của
    bộ đánh giá, vì lượt A2 đã lưu của nó chạy dở.
  - `strong-nginx-controller@1.0.2`: một đơn vị trong `test/test-install.js` mất cờ `arguments_unknown`. Đơn vị vẫn
    ngoài phạm vi rà, vẫn bậc P3, mã đơn vị không đổi.
  - Ngoài ra, ở `ai-sdlc` (cũng nằm ngoài quần thể), hồ sơ bằng chứng của 8 đơn vị ghi bước định vị là hoàn tất thay
    cho dở. Chỗ, bậc và mã đơn vị không đổi.
- **Đếm toàn tập H5-JS (65 snapshot):**
  - đơn vị 197 → 194;
  - danh sách rà 80 → 81;
  - danh sách tham khảo 95 → 91;
  - ngoài phạm vi 22 → 22;
  - bị lọc 0 → 0.
- **Thời gian:**
  - Bộ đọc v2 tốn bằng v1 trong sai số đo: trung vị 2,70 ms CPU mỗi snapshot ở cả hai; tổng 65 snapshot là
    7,77 s (v1) và 7,73 s (v2).
  - Ở snapshot mà bộ đọc từ tố chạy, v2 tốn thêm tối đa khoảng 1,7 ms.
  - Thời gian công cụ quét không đổi theo cấu tạo: hai hồ sơ chạy cùng công cụ, cùng lệnh, cùng luật.
  - R-TIME không có kết quả lưu trên đĩa.
- **CF-10 không phải ca lẻ.** Trên 257 snapshot JS/TS đọc được (năm tập, kể cả hai tập từng giữ lại, không có H8/H9):
  - v1 bỏ 16 lời gọi ở 12 snapshot và giữ 19 lời gọi với đối số chưa biết;
  - v2 đọc được 30 trong 35 lời gọi đó, bỏ 0 lời gọi, còn 5 lời gọi đối số chưa biết;
  - cú pháp làm v1 hỏng: chú thích 26/35, biểu thức chính quy 4/35, đối số mảng không phải literal 5/35 (v2 cũng
    không đọc);
  - đã kiểm nhân quả: bỏ chú thích, hoặc bỏ biểu thức chính quy, thì v1 tách được đúng các lời gọi của lớp tương ứng.
- **Còn một lỗi tách sai của v1 mà v2 giữ nguyên (lớp khác, mới thấy):** dấu phẩy cuối danh sách đối số rồi một chú
  thích dòng biến chú thích thành "đối số" thứ ba. Gặp 3 lời gọi, ở 1 snapshot của H3-JS. Đây là lỗi còn mở có từ v1,
  không phải hồi quy của `minimal-v0.3`.
- **Bộ định vị Python đọc bằng AST nên không có lỗi kiểu CF-10.** 11 đầu vào dựng sẵn đều đúng. Giới hạn của nó ở mức
  tệp: tệp Python không phân tích được thì cả tệp không có lời gọi. Gặp ở 6/36 snapshot gate-v2 (54 tệp) và 7/33
  snapshot H7 (21 tệp); hai cấu hình như nhau ở điểm này.

## 2. Ủy quyền, quy tắc và phạm vi

- Các tập đã đo một lần (gate-v2, H7, H5-JS) không được đo lại để chọn phương pháp. Ở đây chủ đề án yêu cầu rõ: phát
  lại `minimal-v0.3` trên đầu ra công cụ **đã lưu** của các tập có sẵn để so với `minimal-v0.2`. Phép phát lại này
  **không phải lượt quét mới**, không chạy công cụ quét, không dùng để chỉnh bất cứ điều gì. Không tham số, ngưỡng
  hay quy tắc nào được chọn sau khi thấy số.
- Không mở, đọc, liệt kê hay phát lại gì thuộc H8/H9:
  - không đụng `artifacts/*h8*`, `artifacts/cwe89-py-h8`, `artifacts/h9-prep/`, `D:\st-vault`;
  - phép đếm bản ghi chạy bỏ qua mọi thư mục cấp một của `artifacts` có tên chứa `h8` hoặc `h9`;
  - trong `docs/thesis/` chỉ đọc `BANG-SO-LIEU.md` (không đọc `QUY-UOC.md` vì không cần).
  - Một lệnh `find` lúc định hướng (lệnh đếm, trước khi lọc theo thư mục cấp một) đã duyệt bên trong các thư mục cấp
    một được phép. Nó chỉ khớp tên tệp `sink-locator-v0.json`, không mở tệp nào. Các tên thư mục như
    `GHSA-7h8w-…@pre` là snapshot của gate-v2, không phải tập dự trữ.
  - Một lệnh `grep -rn "R-TIME"` trên `artifacts/final-evidence-2026-12/` đã in ra một dòng (dòng 70, hàng "Q5 Chi
    phí") của `H8H9-PROPOSAL.md`. Tệp này là đề xuất giao thức nằm ở thư mục cấp một được phép, không phải dữ liệu
    H8/H9. Không đọc thêm gì từ tệp đó.
- Không sửa thứ gì có sẵn:
  - không sửa mã bộ đánh giá, bản kê đóng băng, lượt chạy đã lưu, hồ sơ, sổ khóa hay `PIPELINE_CHANGES.json`;
  - không sửa mã của hai bản checkout;
  - bộ đánh giá chạy nguyên bản theo đường dẫn, bằng `-I -B`.
- Không chạy công cụ quét, không Docker, không tải gì, không lệnh git đổi trạng thái. Chỉ dùng `git archive` để lấy
  bản sao mã.
- Mọi đầu ra mới nằm trong `artifacts/app-completion-v03/`, cộng tệp này.

## 3. Hai cấu hình khác nhau ở đâu (`checks/profile-check.json`)

Hai hồ sơ ghép được nạp bằng bộ nạp của ứng dụng (kiểm pin):

| | `minimal-v0.2` | `minimal-v0.3` |
|---|---|---|
| `profile.json` | `676de2fd…74d0` | `8f34bb7a…0775` |
| composition, review order, safety policy | — | giống hệt |
| CWE-78 Python | `command-injection-py-min-v0.2` `f8917cdd…` | cùng tệp |
| CWE-78 JS/TS | `command-injection-js-min-v0.1` `d7739e35…7302` | `command-injection-js-min-v0.2` `2f4dc678…edc4f` |
| CWE-89 Py/JS, CWE-22 Py/JS, CWE-79, CWE-918 | `sql-injection-v0.10`, `sql-injection-v0.4`, `path-traversal-v0.5`, `path-traversal-js-v0.4`, `cross-site-scripting-v0.1`, `ssrf-v0.1` | cùng tệp, cùng SHA-256 |

Trong cấu hình ngôn ngữ của thành viên CWE-78 JS/TS, chỉ ba khóa khác nhau: `config_id`, `purpose` và
`javascript_locator`. Công cụ, lượt chạy, luật Semgrep, truy vấn CodeQL, cấu hình ESLint, thời hạn, khối
`adjudication` (rỗng ở cả hai), phạm vi rà, quy tắc danh sách và luật Semgrep của bộ định vị đều bằng nhau. Vì vậy hai
cấu hình chạy cùng lệnh quét. Bộ đọc chỉ chạy sau, trên văn bản JSON mà bộ định vị đã ghi.

## 4. Các tập có số của `minimal-v0.2`, và tập nào phát lại được

Nguồn: `BANG-SO-LIEU.md`, `EVALUATOR/FREEZE-0.9.4-2026-12-02.md`, `final-evidence-2026-12/RESULTS-SHEET.md`,
`INTEGRATION/s6c-pending/replay-summary.md`, `final-evidence-2026-12/repro/reproduce_0.9.4.ps1`.

| Tập | Số của `minimal-v0.2` | Cách tạo | Phát lại ở đây |
|---|---|---|---|
| gate-v2 (36, CWE-78 Python) | FC, MM-03/04, RK, W5C, BG, SUP, OR, LO-01, LO-04 | phát lại r9 `INTEGRATION/runs/r9-gatev2-min02-recorded` (ô A2 + công tắc `--min02`, thận trọng, `recorded`), rồi các lượt nối 0.9.4 `20261202T003532Z`, `…003543Z` | có: r9 và dạng thường; v0.3 = v0.2 theo cấu tạo |
| H7 flow (33, CWE-78 Python) | như trên, MM-02, MM-06, LO-02 | r9 `r9-h7flow-min02-recorded`; lượt nối `…003537Z`, `…003547Z` | có, như trên |
| H5-JS (65, 52 dùng được, CWE-78 JS/TS) | FC, MM-01/04, RK, W5C, BG, SUP, OR, LO-03, CF-10 | r9 `r9-h5flow-min02-recorded`; lượt nối `…003540Z`, `…003549Z` | có |
| Thứ tự (OR), bỏ một nguồn (LO), so mức nghiêm trọng (SUP), kiểm W5 (W5C, BG) | tính từ chính các lượt trên | script riêng trong `final-evidence-2026-12/runs/`, `EVALUATOR/` | không chạy lại (mục 8.3) |
| RealVuln (127 ứng dụng, mọi nhóm) | RV-01…RV-08 | lượt quét thật qua API của bản phát hành | **không**: không có đầu ra công cụ thô lưu trên đĩa (mục 9) |
| R-TIME | (không có) | — | không có kết quả lưu (mục 9) |
| Nghiệm thu (CF-03, CF-15) | lọc 0, đầu cuối trên `visionmedia/send` | lượt quét qua API | **không**: chỉ có đầu ra API (mục 9) |

Ghi chú: thành viên CWE-78 của `minimal-v0.2` đã được chạy theo **hai dạng** trên ba tập.

- **Dạng ô r9** là cơ sở của số đóng băng. Đó là ô A2 của `command-injection-js-v0.2`/`-py-v0.3` với công tắc tắt
  bước bằng chứng, G4 (và G1, G3, G8 ở Python).
- **Dạng thường `i8v2-*-plain`** dùng chính thành viên `command-injection-*-min-*`, qua `harness/replay_policy.py`.

`minimal-v0.3` **không** dựng được ở dạng ô r9 mà không sửa mã hay bộ khung. Đã thử, chỉ đọc
(`scripts/r9_cell_probe.py`, `checks/r9-cell-reader-key-probe.txt`):
- Ô r9 ghim thành viên `command-injection-js-v0.2`. Cấu hình ghim của thành viên này có
  `adjudication.semgrep_evidence`, nên thêm khóa `javascript_locator` vào đó thì `check_javascript_locator` từ chối.
- Sau công tắc `--min02`, cấu hình hiệu lực của ô có `adjudication = {}`. Thêm khóa vào cấu hình hiệu lực thì phép kiểm
  **chấp nhận**.
- Nhưng ô không có công tắc nào chọn bộ đọc. Danh sách công tắc chỉ gồm nguồn phát hiện, bước bằng chứng, G4, gộp,
  phạm vi rà và quy tắc danh sách. Muốn có khóa thì phải chèn vào cấu hình bằng mã, tức là sửa bộ khung hoặc mã ô.

Vì vậy v0.3 được phát lại ở dạng thường bằng thành viên thật của nó. Dạng thường được nối với số đóng băng bằng ba
phép kiểm ở mục 6. Không dựng ô r9 nào có bộ đọc v2.

**H7 nhánh base.** Các lượt `r9-*-min02` và `i8v2-*` chỉ có nhánh flow của H7. Nhánh base chỉ có ở các ô A2
(`r3-h7base-a2`, dùng trong lệnh nối `h7-py-g3` làm `A3-a2-base`, không phải `minimal-v0.2`). Vì vậy không có số
`minimal-v0.2` nào trên H7 base để so.

## 5. Phương pháp

**Mã chạy.**
- `git archive 2899a02` (nhánh `feat/app-completion`, cây `74b0d532…`), lấy các thư mục `backend/app`, `profiles`,
  `rules`, `tools`, `experiments/{locators,configs,mappings,policy,rules}`. Thư mục tạm là
  `C:\Users\Admin\AppData\Local\Temp\claude\s\146575300487\scratchpad\v03\tree`.
- Bản sao này giống worktree đang sống ở 767/768 tệp. Tệp khác là `backend/app/workflows/scans/schemas.py`, do một
  phiên khác đang sửa; tệp này chỉ dùng cho API, đường phân tích không nhập nó.
- Bộ đọc v1 có SHA-256 `96f0bf2b…279d3`, v2 có `c49f6c22…d50a` (trùng bản ghi CF-10). `INPUTS.sha256` ghi băm của mọi
  tệp mã, hồ sơ, bộ khung và đầu vào, cùng băm gộp của từng thư mục dữ liệu đã dùng.

**Bộ khung phát lại** (`harness/`):
- `replay_cells.py` là bản sao của `D:\st-audit\integration\harness-int2\replay_cells.py`. Chỉ ba dòng đổi
  (`harness/DIFF-replay_cells.txt`): `WORKTREE` trỏ tới bản sao mã, `RUNS` trỏ tới `runs/`, `SCRATCH` trỏ tới thư mục
  tạm.
- `replay_cells_v2.py` (biến thể `--min02` của r9, `D:\st-audit\r9\harness`) và `replay_policy.py` được chép nguyên
  từng byte.
- Trình thông dịch: `D:\security-triage-app\backend\.venv` (Python 3.12.13), `-X utf8 -W ignore -B`,
  `PYTHONDONTWRITEBYTECODE=1`.

**Lệnh.** Cùng lệnh và cùng cờ với các lượt đã lưu:
- `replay_policy.py <set> --member profiles/command-injection-<py|js>-min-<v>/profile.json --run-id <id>`;
- `replay_cells_v2.py <set> policy --mode cautious --reading recorded --min02 --run-id <id>` (như `run_r9.ps1`).
- Lượt chạy:
  - dạng thường: `c-plain-{gatev2,h7flow}-pymin02`, `c-plain-h5flow-jsmin01` (v0.2) và `v03-plain-h5flow-jsmin02`
    (v0.3);
  - r9: `c-r9-{gatev2,h7flow,h5flow}-min02-recorded`.

**Bộ đánh giá 0.9.4.**
- `scripts/run_evaluator.py` chạy `code-export-v11` nguyên bản (70/70 tệp khớp `SHA256SUMS.txt` `1bfb5d25…`), bằng
  trình thông dịch của các lượt đóng băng (`D:\security-triage\backend\.venv`).
- Lệnh là sáu lệnh nối của `reproduce_0.9.4.ps1`: `--round gate-v2-arch4|gate-v2-g3|h7-py-arch3|h7-py-g3|h5-js-d2-arch3|h5-js-d2-g3`,
  cùng `--data-root`, `--comparators-root`, `--root dev-a/dev-b` và mọi `--a3` khác.
- Chỉ thay thư mục của `--a3 A3-cautious=…@flow`.
- Bản kê đóng băng: `FREEZE-…sha256` `e8a66cb4…`, `SUPPLEMENT-1` `27f6a2a8…`. 825 dòng của r9 và các lượt nối
  `0035*` đều khớp (`checks/freeze-supplement-r9-and-splice-verify.txt`). 70/70 tệp của bản xuất v11 khớp
  (`checks/code-export-v11-verify.txt`).

## 6. Tái lập đối chứng `minimal-v0.2` trên mã hiện tại

| Phép kiểm | Kết quả | Tệp |
|---|---|---|
| Dạng thường v0.2 so với `i8v2-*-plain` (sau giải nén `units.json`, `assessments.json`) | gate-v2 36/36, H7 33/33, H5 65/65 snapshot **giống từng byte**; `summary` của `index.json` bằng nhau | `checks/control-plain-*.json` |
| r9 làm lại so với r9 đóng băng (mọi tệp, sau giải nén) | 36/36, 33/33, 65/65 **giống từng byte**; `summary`, `cell` và mọi bản ghi (trừ `seconds`) bằng nhau; chỉ khác `argv`, `run_id`, `worktree` | `checks/control-r9-*.json` |
| Sáu lệnh nối chạy lại trên r9 đóng băng | 6/6: `result.json`, `tables.json` bằng nhau theo dạng chuẩn; `REPORT.md` giống từng byte | `eval/frozen/`, `checks/compare-eval-frozen.json` |
| Cầu nối: sáu lệnh nối với `A3-cautious` = dạng thường v0.2 | `tables.json` bằng nhau ở cả sáu. `result.json` khác 45 (G), 36 (H7), 31 (H5) lá, **tất cả là định dạng**: 13 lá mô tả ô (`arms/A3-cautious/*`: `cell_id`, công tắc, `units_from`), 4 lá ghi đường dẫn thư mục trong mô tả danh sách, 14–28 lá tóm tắt chính sách (bộ đánh giá chỉ dựng khối này từ bản ghi đóng góp của ô). **0 lá số liệu khác** | `eval/plain-v02/`, `checks/eval-pairs.json` |

Hai điều suy ra từ bảng trên.
- Mã hiện tại (gồm thay đổi CF-10) tái lập đúng đầu ra `minimal-v0.2` đã lưu ở cả hai dạng.
- Bộ đánh giá cho cùng số liệu dù đọc đầu ra dạng ô hay dạng thường.

Một giới hạn: khối `policy/A3-cautious` của bộ đánh giá không có ở dạng thường. Số đề nghị lọc và trạng thái chính sách
được lấy từ `index.json` của dạng thường; với Python chúng trùng R9 (FC-06, FC-07).

## 7. So sánh v0.2 và v0.3

### 7.1 gate-v2 và H7 (CWE-78 Python)

Thành viên Python của hai cấu hình là **cùng một tệp** (`f8917cdd…`). Vì vậy phát lại v0.3 trên hai tập này chính là
lượt đối chứng ở mục 6; không có lượt "v0.3" riêng. Số dưới đây đúng cho cả hai cấu hình.

Hình học sản phẩm (dạng thường, mọi snapshot):

| | gate-v2 (36) | H7 (33) |
|---|---|---|
| cảnh báo thô | 1 484 (Bandit 1 033, CodeQL 303, Semgrep 148) | 1 881 (Bandit 1 593, CodeQL 214, Semgrep 74) |
| đơn vị sau gộp (định vị được) | 1 084 (741) | 1 424 (1 219) |
| danh sách rà / tham khảo / lọc / ngoài phạm vi | 131 / 753 / 0 / 200 | 229 / 554 / 0 / 641 |
| bậc trên danh sách rà | P1 23, P2 13, P3 90, P4 2, U 3 | P1 4, P2 19, P3 155, P4 1, U 50 |
| lượt thành viên hoàn tất / dở | 30 / 6 | 26 / 7 |
| đề nghị lọc của quy tắc, đều giữ | 13 (G2: 1 có điều kiện, 12 không đủ bằng chứng) | 14 (8 có điều kiện, 6 không đủ bằng chứng) |

Hình học bộ đánh giá (lượt nối đóng băng; dạng thường v0.2 cho cùng số):

| | gate-v2 | H7 |
|---|---|---|
| hợp (A3-cautious) | 873 đơn vị, 80/82 vị trí, 36/36 ca | 767, 29/30, 13/14 |
| danh sách rà | 131 (lỗi 55 / an toàn 9 / chưa xác định 13 / chưa nhãn 54), 44/82, 19/36 | 228 (14/44/66/104), 14/30, 8/14; tỉ lệ trong mẫu 14/58 |
| danh sách tham khảo | 742 (53/88/40/561), 36/82, 22/36 | 539 (24/159/102/254), 15/30, 7/14 |
| precision | từ chối (R-PURP) | chỉ trong mẫu: hợp 38/241, rà 14/58, tham khảo 24/183 |
| W5, ngân sách chính / 10 / 25 / 50 % | 43,89 / 24,26 / 36,76 / 52,96 | 14,00 / 10,20 / 13,84 / 18,91 |
| đọc ngẫu nhiên cùng tập (RK-03) | 22,25 / 13,02 / 21,87 / 37,59 | 9,52 / 6,85 / 9,74 / 16,13 |

### 7.2 H5-JS (CWE-78 JavaScript/TypeScript)

**Hình học sản phẩm, 65 snapshot** (`checks/units-h5flow-v02-vs-v03.json`):

| | v0.2 (`js-min-v0.1`) | v0.3 (`js-min-v0.2`) |
|---|---|---|
| cảnh báo thô | 373 (CodeQL 157, ESLint 121, Semgrep 95) | 373, cùng từng cảnh báo |
| đơn vị sau gộp (định vị được) | 197 (166) | 194 (167) |
| đơn vị có cờ đối số chưa biết | 5 | 3 |
| danh sách rà | 80 (P1 23, P2 57) | 81 (P1 23, P2 58) |
| danh sách tham khảo | 95 (P2 7, P3 59, U 29) | 91 (P2 7, P3 59, U 25) |
| bị lọc | 0 | 0 |
| ngoài phạm vi | 22 | 22 |
| lượt thành viên hoàn tất / dở | 52 / 13 | 53 / 12 |
| đề nghị lọc của quy tắc | 0 | 0 |

Mỗi cảnh báo nằm trong đúng một đơn vị ở cả hai bên; không cảnh báo nào mất hay trùng.

`index.json` của cả hai lượt ghi `switched_off_rule_decisions: 1`. Đây là quyết định lọc G4 duy nhất của lượt A2 đã
lưu trên H5 (A2-02: lọc 1). Thành viên tối giản không có G4, nên lượt phát lại không đọc quyết định đó. Bộ khung đánh
dấu trường hợp này vì ở đơn vị ấy kết quả phát lại khác quyết định đã lưu. Điều đó đúng như nhau cho v0.2 và v0.3,
và đã có trong `i8v2-h5flow-plain`.

**Hình học bộ đánh giá, 52 snapshot dùng được** (`checks/eval-figures.json`). Quần thể do lượt A2 đã lưu quyết định
(`stored._usable` chỉ xét nhánh `base` và `flow`), nên 13 snapshot loại vẫn bị loại ở v0.3. `node-wifi` nằm trong số
đó.

| | v0.2 (đóng băng) | v0.3 |
|---|---|---|
| hợp: đơn vị (lỗi / an toàn / chưa xác định / chưa nhãn) | 111 (95/12/4/0) | 111 (95/12/4/0) |
| hợp: precision; cảnh báo sai | 0,888 (95/107); 12 | 0,888 (95/107); 12 |
| danh sách rà | 48 (47/0/1/0), precision 1,000 (47/47), FP 0 | như cũ |
| danh sách tham khảo | 63 (48/12/3/0), precision 0,800 (48/60), FP 12 | như cũ |
| độ phủ vị trí / ca: hợp | 47/59, 36/40 | 47/59, 36/40 |
| độ phủ vị trí / ca: danh sách rà | 30/59, 24/40 | 30/59, 24/40 |
| độ phủ vị trí / ca: danh sách tham khảo | 17/59, 13/40 | 17/59, 13/40 |
| W5, ngân sách chính / 10 / 25 / 50 % | 30 / 31,02 / 32,29 / 37,02 | như cũ |
| đọc ngẫu nhiên cùng tập (RK-03) | 27,83 / 29,35 / 30,62 / 35,19 | như cũ |
| W5 − ngẫu nhiên, theo dự án | +2,17; hơn 4 / kém 0 / hòa 36; p = 0,125 | như cũ |

Phép so `result.json` trực tiếp giữa v0.2 dạng thường và v0.3 dạng thường cho kết quả sau.
- `h5-js-d2-arch3`: 146 248 lá, 4 lá khác. `h5-js-d2-g3`: 73 531 lá, 4 lá khác.
- Cả 4 lá đều là đường dẫn thư mục trong mô tả danh sách.
- So với lượt đóng băng thì khác 31 lá, đúng như cầu nối v0.2 ở mục 6.

### 7.3 Các nhóm lỗi khác

Không tập đã lưu nào có lượt phát lại `minimal-v0.2` dạng ghép cho CWE-22, CWE-89, CWE-79, CWE-918. Các lượt r9 và
`i8v2` chỉ chứa thành viên CWE-78. Căn cứ để nói "không đổi" cho các nhóm này:
- thành viên giống hệt (cùng SHA-256 hồ sơ và cấu hình, mục 3);
- bộ đọc chỉ được gọi trong `_locate_sinks` cho cấu hình có khóa `javascript_locator`, tức chỉ thành viên CWE-78 JS;
- test `test_rule_g6_decides_alike_whether_the_command_injection_run_is_partial_or_complete` khóa G6 (CWE-22 JS) giống
  hệt giữa hai cấu hình.

Ở đây không có phép đo nào trên dữ liệu của các nhóm này.

## 8. Mọi đơn vị đã đổi

### 8.1 Danh sách đầy đủ (H5-JS; không có thay đổi nào khác ở bất kỳ tập nào)

| Snapshot (quần thể bộ đánh giá) | v0.2 | v0.3 | Nguyên nhân |
|---|---|---|---|
| `node-wifi@2.0.11` (loại: A2 đã lưu chạy dở) | `src/windows-connect.js` 4 đơn vị không định vị, mỗi đơn vị một cảnh báo: `:8` (ESLint), `:40`, `:45`, `:47` (CodeQL); danh sách tham khảo, bậc U | 1 đơn vị định vị `:8–18` `child_process.exec`, vai trò `shell_command`, 4 cảnh báo (CodeQL gắn bằng `explicit_link`, ESLint bằng `exact_span`); **danh sách rà, P2** (`D30_HIGH`, có luồng và hai công cụ) | v1 **bỏ** lời gọi `exec(cmd, { env }, function(…){ // … it's easier … })`: dấu `'` trong chú thích mở một "chuỗi" không đóng. v2 tách đúng ba đối số |
| `node-wifi@2.0.11` | `src/linux-connect.js:18–24`, rà, P2, `arguments_unknown` | cùng đơn vị, cùng chỗ, cùng bậc; đối số đã biết; lý do trong hồ sơ đổi từ `run_incomplete` sang `no_refuting_evidence` | v1 giữ lời gọi với đối số chưa biết vì chú thích chứa `(`/`'`. Lượt chạy nay hoàn tất |
| `node-wifi@2.0.11` (8 đơn vị còn lại) | rà | rà, chỗ và bậc không đổi; chỉ đổi `run_complete`, lý do và phần phủ của hồ sơ | lượt chạy `partial` → `completed` |
| `strong-nginx-controller@1.0.2` (**dùng được**) | `test/test-install.js:32–38`, ngoài phạm vi, P3, `arguments_unknown` | như cũ, mất cờ `arguments_unknown`; mã đơn vị không đổi | chú thích dòng có `'` trong hàm gọi lại; v2 tách được |
| `ai-sdlc-framework__ai-sdlc@717d7ecf068b` (loại) | 8 đơn vị | chỗ, bậc, mã đơn vị không đổi; hồ sơ bằng chứng ghi bước `sink-locator` là `completed` thay cho `partial` | v1 bỏ 4 lời gọi (chú thích có `'`). Các lời gọi này không có cảnh báo, và lượt chạy vẫn dở vì bước khác |

**Vị trí có nhãn.** `node-wifi` có 6 vị trí lỗi đã xác nhận.
- Dưới v0.2: 5 vị trí ở danh sách rà, `windows-connect.js:8` ở danh sách tham khảo (đây chính là CF-10 trong đề án).
- Dưới v0.3: cả 6 vị trí ở danh sách rà.
- Không vị trí nào rời danh sách rà, ở bất kỳ snapshot nào.

**Ảnh hưởng dự kiến số 2 của CF-10 không xảy ra trên dữ liệu này.** Theo dự kiến đó, khi lượt chạy hoàn tất thì đơn vị
một công cụ kiểu audit chuyển sang danh sách tham khảo. Ở `node-wifi` không đơn vị nào chuyển: danh sách tham khảo đi
từ 4 xuống 0.

### 8.2 Kiểm toàn bộ tệp (`checks/bytes-h5flow-v02-vs-v03.json`)

So từng byte `units.json` và `assessments.json` của 65 snapshot:
- 11 snapshot không có đơn vị nên giống hệt.
- 51 snapshot khác chỉ ở `spec_sha256` và `dossier.member` (tên thành viên `js-min-v0.1` → `js-min-v0.2`). Điều này
  đúng dự kiến.
- 3 snapshot có khác biệt khác: `node-wifi`, `ai-sdlc`, `strong-nginx-controller`, như bảng 8.1.

Ba snapshot khác có lời gọi mà hai bộ đọc xử lý khác nhau hoặc phải thử lại, nhưng đầu ra vẫn giống hệt.
- `umijs__umi`, `purocean__yn`: đối số chưa biết thành đối số đọc được, nhưng các lời gọi này không mang cảnh báo nào.
- `npm-rpi`: ba lời gọi `proc.exec([...].join(' '), …)` mang cảnh báo và nằm ở danh sách rà. v2 thử bộ từ tố rồi trả
  lại đúng bản ghi "đối số chưa biết" như v1 (quy tắc mảng của v1, cố ý giữ), nên đơn vị không đổi.
- Dưới v0.3 còn đúng 3 đơn vị mang cờ `arguments_unknown`, cả 3 là ba lời gọi đó của rpi. Dưới v0.2 có 5 đơn vị: thêm
  `node-wifi linux-connect.js:18` và `strong-nginx-controller test/test-install.js:32`.

### 8.3 Các số dẫn xuất (OR, SUP, LO, W5C, BG)

Không chạy lại. Lý do: trong 52 snapshot dùng được, thay đổi duy nhất là cờ của một đơn vị ngoài phạm vi. Đơn vị đó
giữ nguyên mã đơn vị, bậc và chỗ.

- Mọi lá số của bộ đánh giá bằng nhau (mục 7.2).
- Thứ tự hiển thị D1 (bậc rồi `unit_key`) của đơn vị đó cũng không đổi.
- Bỏ một công cụ không thể đưa một tệp kiểm thử vào phạm vi rà: phạm vi xét theo đường dẫn.
- Bộ đọc không phụ thuộc công cụ nào chạy.

Vì vậy các script của OR, SUP, LO, W5C, BG nhận đầu vào giống hệt trong quần thể của chúng. Đây là suy luận từ đầu vào
bằng nhau, **không phải lượt tính lại**.

## 9. Không phát lại hay không kiểm được

- **RealVuln (RV-01…RV-08).** Bản ghi lưu (`D:\st-audit\realvuln\rvscan\fetched\*.json`) là đầu ra API: đơn vị, cảnh
  báo, bước. Không có SARIF hay đầu ra bộ định vị trên đĩa; chúng nằm trong kho đối tượng của stack `rvscan` (Docker,
  không được dùng). Vì vậy không phát lại được. Hai kiểm tra chỉ đọc cho giới hạn sau.
  - Bước `sink-locator` JavaScript của cả 95 ứng dụng JS/TS ghi `completed`. Với v1, một lời gọi bị bỏ làm bước này
    thành `partial` (`analysis._locate_sinks`; `families.py` chép bản ghi bước vào báo cáo). Vậy RealVuln **không có
    lời gọi nào bị bỏ kiểu CF-10**. Hai lượt CWE-78 JS dở (`juice-shop`, `owasp-web-playground`) dở vì ESLint/CodeQL.
  - Trong 83 đơn vị CWE-78 JS của RealVuln có 2 đơn vị `role_unresolved`. Mã của cả hai là lời gọi thường, không có chú
    thích hay biểu thức chính quy (`spawn(command, args, {…})`); v1 tách được nên v2 cho cùng bản ghi.
  - Lớp "đối số chưa biết" không đo được: API không lộ cờ này.
  - Python của RealVuln không đổi theo cấu tạo.
- **R-TIME.** `final-evidence-2026-12/rtime/20261202T064259Z/` đã được liệt kê đủ. Thư mục có:
  - tệp chuẩn bị: `CONFIGS-a/b.json`, `INPUTS.json`, `schedule*.txt`, `PREFLIGHT*.sha256`, `PREP-REPORT.md`,
    `RESIDUAL-RISK.md`, `ROUND6-REPORT.md` (báo cáo sửa bộ chạy);
  - bốn lần chạy thử `smoke/` (ba `old-default`, một `final-candidate`, mỗi lần một đầu vào `i06`) và các quan sát của
    chúng. Theo phương án (`R-TIME-PLAN.md` §5 bước 4), lần chạy thử "không báo thời gian".

  Đã tìm `aggregate*.json`, `RESULT*.md`, tên chứa `rtime` trong `final-evidence-2026-12` (cả cây) và `D:\st-audit` (sâu
  4 cấp), và tìm "R-TIME" trong `D:\security-triage-app\docs`. Không có kết quả chiến dịch nào; `aggregate.json` duy
  nhất tìm thấy (`D:\st-audit\sarif\out\`) không liên quan. `RESULTS-SHEET.md` §5 ghi "(chờ)". BANG-SO-LIEU T-01 và
  MET-03 ghi không có phép đo thời gian. Tiền đề "R-TIME đã đo lượt quét đầy đủ của `minimal-v0.2`" **không có bằng
  chứng trên đĩa**.
- **Nghiệm thu (CF-03, CF-15) và các lượt đầu cuối.** Đã liệt kê:
  - `INTEGRATION/runs/e2e-*`: 12 thư mục, phần lớn là `minimal-v0.1`; chỉ `e2e-i3-p11-fixture-minimal-v02` và
    `e2e-i3-p15-cwe89-postgraas-minimal-v02` là v0.2;
  - `ACCEPTANCE-F-2026-12-02/runs/{s1…s6,…}`;
  - `runs/replay/acc-gatev2-plain` (phát lại Python gate-v2).

  Chúng chỉ chứa đầu ra API (`api-units`, `assessments`, `summary`, `objects`) hoặc đơn vị Python. Không có
  `sink-locator-v0.json` nào, nên không chạy được phép so bộ đọc. "Lọc 0" của v0.3 đúng theo cấu tạo: thành viên JS có
  khối `adjudication` rỗng, và việc từ chối kiểu fail-closed được khóa bằng test. Python giống hệt.
- **Hai snapshot H2** (`acrontum__filesystem-template`, `PhialsBasement__nmap-mcp-server`) không giải nén được trên
  Windows (`NotADirectoryError`, `FileExistsError`; nhiều khả năng do tên tệp không hợp lệ trên Windows hoặc trùng khi
  không phân biệt hoa thường, chưa kiểm).
  Khảo sát mục 10 vì vậy đọc 38/40 snapshot H2.
- **Thời gian công cụ quét** không đo lại; xem mục 3 và mục 11.

## 10. Khảo sát lỗi kiểu CF-10

### 10.1 JavaScript/TypeScript (`survey/`, `scripts/reader_survey.py`)

Phạm vi: mọi `sink-locator-v0.json` của dữ liệu thật trong `artifacts/` mà quy tắc cho phép đọc:
- H5-JS (base, flow);
- H4-JS (`cwe78-js-flow`, base, flow, dev-check);
- H3-JS (`cwe78-js-heldout`, base, new);
- H2 và J1 (`cwe78-js-ext/replay-out`, base, new, smoke);
- `cwe78-js-h5-dev-check-20261129`.

Các phần bị bỏ qua:
- `post-h7-improvement`: cả 393 tệp `sink-locator-v0.json` của thư mục này nằm trong `pytest-basetemp*` (dữ liệu dựng của
  bộ kiểm thử); 6 `run.json` JS có bước định vị ở đó cũng thuộc `pytest-basetemp3`. Các thư mục nghiệm thu và đầu cuối
  không có đầu ra bộ định vị (mục 9).
- `multi-cwe-p1-audit`, `multi-cwe-p1b` (5 tệp kiểm parity, không có danh sách tệp nén ghim).

Mỗi tệp nén được kiểm SHA-256 theo danh sách việc, giải nén bằng `unpack` của ứng dụng, đọc làm văn bản. Hai bộ đọc
chạy trên cùng đầu ra đã lưu. Cách phân loại từng lời gọi được kiểm lại với đầu ra thật của hai bộ đọc.

| Tập (nhánh mới nhất) | Snapshot | Lời gọi | v1 tách / chưa biết / bỏ | v2 tách (trong đó bằng bộ từ tố) / chưa biết / bỏ | Snapshot có lời gọi bị v1 bỏ |
|---|---|---|---|---|---|
| H5-JS flow | 65 | 1 279 | 1 262 / 12 / 5 | 1 275 (13) / 4 / 0 | 2 (`node-wifi`, `ai-sdlc`) |
| H4-JS flow | 40 | 303 | 297 / 1 / 5 | 303 (6) / 0 / 0 | 5 |
| H3-JS new | 30 | 244 | 239 / 1 / 4 | 244 (5) / 0 / 0 | 3 |
| H2 + J1 new | 122 (38 + 84) | 657 | 650 / 5 / 2 | 656 (6) / 1 / 0 | 2 (`electerm`, `mt7688-wiscan`) |
| **Tổng** | **257** | **2 483** | **2 448 / 19 / 16** | **2 478 (30) / 5 / 0** | **12 (4,7 %)** |

Các nhánh cũ (base) cho cùng số lời gọi bị bỏ. Hai dev-check dùng chung một `JOBS-dev.json` (cùng SHA-256): đó là
cùng 3 snapshot của H3, đọc ở ba nhánh. Chúng không có lời gọi nào v1 không tách.
Phép đếm bản ghi chạy (`survey/locator-step-census.json`) cũng cho đúng 12 snapshot JS có bước `sink-locator` dở vì
"could not be read as a call expression". Nó còn cho thấy lỗi có trong dữ liệu đã lưu của **cả bốn tập H2, H3, H4,
H5**, không riêng H5.

**Cú pháp làm v1 hỏng** (35 lời gọi khác nhau sau khi bỏ trùng giữa các nhánh; `survey/survey-summary.json` liệt kê
từng lời gọi):

| Lớp | v1 bỏ → v2 tách | v1 chưa biết → v2 tách | v1 chưa biết → v2 chưa biết | Tổng |
|---|---|---|---|---|
| chú thích (thường có `'` như "don't", "it's", hoặc ngoặc `(`/`[` trong chú thích) | 12 | 14 | 0 | 26 |
| biểu thức chính quy chứa dấu nháy hay ngoặc | 4 | 0 | 0 | 4 |
| template literal, chuỗi chứa ngoặc | 0 | 0 | 0 | 0 |
| đối số mở bằng `[` mà không phải một mảng literal (`[a, b].join(' ')`, lồng) | 0 | 0 | 5 | 5 |
| **Tổng** | **16** | **14** | **5** | **35** |

Lớp trên được gán theo sự có mặt của cú pháp. Để biết đó có phải nguyên nhân không, có kiểm thêm
(`scripts/causal_check.py`, `survey/causal-check.json`):
- Văn bản đầy đủ của từng lời gọi được cắt lại từ tệp nén. Quyết định của v1 khớp lại 35/35.
- Sau đó v1 chạy lại trên bản sao cùng độ dài, trong đó chú thích, hoặc biểu thức chính quy, hoặc cả hai bị thay bằng
  khoảng trắng.
- Kết quả: bỏ chú thích thì v1 tách được đúng 26 lời gọi lớp "chú thích" (12 bị bỏ, 14 chưa biết); bỏ biểu thức chính
  quy thì v1 tách được đúng 4 lời gọi lớp "biểu thức chính quy"; 5 lời gọi lớp mảng vẫn chưa biết khi bỏ cả hai.
- Vậy lớp theo sự có mặt trùng với nguyên nhân ở cả 35 lời gọi.

6/35 lời gọi nằm trong mã kiểm thử. Về mức hệ thống của lỗi:
- 12/257 snapshot (4,7 %) có lời gọi bị bỏ;
- 22/257 (8,6 %) có lời gọi v1 không tách;
- 35/2 483 lời gọi (1,4 %) không được v1 tách, trong đó 16 (0,64 %) bị bỏ hẳn.

**Kết luận: CF-10 là giới hạn có hệ thống của v1, không phải ca lẻ.**
- Bộ đọc theo dấu nháy và dấu ngoặc mà không theo chú thích và biểu thức chính quy. Trên mã thật, lỗi gặp chủ yếu qua
  chú thích tiếng Anh có dấu nháy đơn.
- v2 sửa 30/35 lời gọi; 5 lời gọi còn lại là quy tắc mảng cố ý giữ của v1.
- Không lời gọi nào bị v2 bỏ.

**Lỗi tách sai của v1, v2 giữ nguyên.** Bộ từ tố của v2 được chạy thêm trên mọi lời gọi mà v1 tách được (v2 không dùng
nó cho các lời gọi này):
- 2 448 lời gọi: 2 444 trùng với v1, 1 bất định ở bộ từ tố, **3 khác**;
- cả 3 ở `h3-serverless__serverless-at-681ca039550c`, `packages/mcp/src/lib/project-finder.js:23, 58, 63`;
- dạng lời gọi: `execAsync(`…`, { maxBuffer: … }, // Increase buffer size …\n)`;
- v1 ghi một "đối số" thứ ba chính là văn bản chú thích, vì dấu phẩy cuối rồi chú thích dòng không có ký tự nào làm
  `_moves_boundaries` báo động.

Theo thiết kế, v2 trả nguyên bản ghi của v1 cho mọi lời gọi v1 tách được, nên lỗi này còn ở `minimal-v0.3`.
- Ở đây đối số thừa nằm cuối nên không dời vị trí đối số nào.
- Nó làm "mọi đối số là literal" sai, tức chỉ làm mất khả năng chứng minh, theo hướng thận trọng.
- Lời gọi này không nằm trong tập có số của đề án.
- Đây là một lớp lỗi riêng, cần ghi vào việc còn lại của CF-10.

### 10.2 Python (`scripts/py_locator_probe.py`, `survey/py_locator_probe.json`)

Cả ba bộ định vị Python (`sinks_python.py`, `_v2`, `_v3`) phân tích bằng `ast.parse` và lấy đối số từ nút AST. Văn bản
lời gọi được cắt theo span của nút. Chú thích và chuỗi không thể dời biên đối số. Đã thử 11 đầu vào dựng; cả ba phiên
bản cho cùng kết quả đúng ở 10 đầu vào:
- chú thích chứa `)` giữa các đối số, hoặc `]` sau một đối số danh sách;
- chuỗi chứa `)`/`(`; f-string `f"{x})"`; f-string lồng (cú pháp 3.12);
- regex raw-string `r"\),"`; chuỗi ba nháy nhiều dòng chứa `)`;
- chú thích `(` sau lời gọi; nối dòng `\`; lambda chứa `print(")")`.

Đầu vào thứ 11 (một câu `print "x"` kiểu Python 2 trong cùng tệp) làm `ast.parse` lỗi. Khi đó **cả tệp** không có lời
gọi nào được định vị, và bước định vị thành `partial`.

Đó là giới hạn tương tự ở mức tệp, không ở mức lời gọi. Trong dữ liệu đã lưu:
- gate-v2: 6/36 snapshot có bước định vị Python dở (54 tệp không phân tích được);
- H7: 7/33 snapshot (21 tệp);
- toàn bộ `artifacts/` được phép đọc: 31/177 snapshot Python.

Giới hạn này như nhau ở `minimal-v0.2` và `minimal-v0.3`, vì thành viên Python giống hệt.

## 11. Thời gian xử lý (`timing/reader-cpu-H5-JS-flow.json`, `scripts/reader_timing.py`)

**Cách đo.**
- Đầu vào là 65 tệp `sink-locator-v0.json` của H5-JS flow, tức đúng các đầu ra đã phát lại.
- Nguồn được đọc một lần, ngoài vòng đo.
- Mỗi bộ đọc chạy trong vòng `k` lần sao cho một vòng ≥ 300 ms. Có 5 vòng, v1 và v2 xen kẽ. Lấy trung vị CPU
  (`process_time`) chia `k`.
- Đồng hồ CPU của Windows nhảy bước 15,625 ms. Vì vậy lần đo đầu (mỗi lần một lời gọi, `SUPERSEDED-…quantised.json`)
  bị lượng tử hóa và **đã bị thay**, không dùng.

| Mỗi snapshot (ms CPU) | trung vị | p95 | max | tổng 65 snapshot |
|---|---|---|---|---|
| v1 | 2,70 | 78,1 | 5 703 | 7 768 |
| v2 | 2,70 | 78,1 | 5 672 | 7 725 |
| v2 − v1 | 0,00 | +0,41 | +2,23 | −42,7 (nhiễu) |

- Snapshot mà bộ từ tố chạy:
  - `node-wifi`: 7,60 → 9,29 ms (+1,7);
  - `umijs__umi`: 15,6 → 16,5 ms;
  - `npm-rpi`: 2,49 → 2,83 ms.
- Mức tăng lớn nhất trong bảng (+2,23 ms, `chrome-launcher`) là một bước đồng hồ chia `k` = 7, tức nhiễu.
- Phần lớn thời gian của cả hai bộ đọc nằm ở hai snapshot lớn (`ai-sdlc` 5,7 s mỗi lần đọc, `wdio` 1,2 s), như nhau
  ở v1 và v2.
- Thời gian tường (`perf_counter`) cho cùng kết luận.

**Thời gian công cụ quét: không đổi theo cấu tạo.**
- Mục 3 đã kiểm: mọi khóa công cụ, lượt chạy, luật, truy vấn và thời hạn bằng nhau; luật Semgrep của bộ định vị bằng
  nhau. Chỉ khác khóa `javascript_locator`, mà khóa này chỉ chọn hàm Python đọc JSON sau khi Semgrep đã chạy.
- Thời gian phát lại toàn tập (dạng thường, gồm giải nén) là 2 ph 11 s (v0.2) và 2 ph 25 s (v0.3), chạy song song với
  việc khác. Đây không phải phép đo chi phí.
- Không có số R-TIME để so (mục 9).

## 12. Hồi quy

**Không tìm thấy hồi quy.** Những gì đã kiểm:
- mọi đơn vị của gate-v2, H7 (giống từng byte giữa các bản lưu và lượt đối chứng);
- mọi đơn vị của H5-JS (mục 8; mỗi cảnh báo một đơn vị ở cả hai bên);
- danh sách, bậc, lọc, ngoài phạm vi;
- mọi lá số của sáu lượt nối 0.9.4;
- vị trí có nhãn của `node-wifi`;
- cấu hình mọi thành viên của hai hồ sơ ghép.

Phát hiện phụ, không phải hồi quy của v0.3:
- lỗi tách sai "dấu phẩy cuối + chú thích dòng" của v1, mà v2 giữ nguyên (3 lời gọi, H3-JS);
- 5 lời gọi `[...].join(...)` vẫn đối số chưa biết.

Cả hai có từ trước `minimal-v0.3` và không đổi số nào của đề án.

## 13. Số liệu đề án cần cập nhật nếu dùng kết quả `minimal-v0.3`

Trạng thái:
- "không đổi (đã tính lại)": bộ đánh giá 0.9.4 chạy trên đầu ra v0.3 cho cùng giá trị;
- "không đổi (cùng thành viên)": số chỉ phụ thuộc thành viên giống hệt;
- "không đổi (suy ra)": đầu vào của script bằng nhau, không tính lại;
- "không tính lại được": kèm lý do;
- "đổi".

| Mã (BANG-SO-LIEU) | `minimal-v0.2` | `minimal-v0.3` | Trạng thái |
|---|---|---|---|
| CF-01 | cấu hình cuối `minimal-v0.2` | sẽ là `minimal-v0.3` | **đổi (lời văn)** nếu chuyển mặc định |
| CF-02 | v0.2 = v0.1 tắt lọc G8; mô phỏng r9 | thêm: thành viên JS đọc bằng bộ đọc v2 | **đổi (lời văn)** |
| CF-03 | lọc 0 trên bộ đối kháng, bộ mẫu, 4 snapshot phát triển | 0 theo cấu tạo (JS fail-closed, Python giống hệt) | không tính lại được (chỉ có đầu ra API); không đổi theo cấu tạo |
| CF-07 | thành viên CWE-78 JS/TS `command-injection-js-min-v0.1` | `command-injection-js-min-v0.2` | **đổi (lời văn)** |
| CF-09 | 1 484 cảnh báo, không mất (G) | như cũ | không đổi (cùng thành viên) |
| CF-10 | giới hạn đã biết: `node-wifi windows-connect.js:8` ở danh sách tham khảo | đã sửa: vị trí ở danh sách rà (P2); lỗi có ở 12/257 snapshot JS/TS của năm tập | **đổi (lời văn)**: không còn là giới hạn của cấu hình cuối; nên thêm lớp lỗi tách sai còn lại (mục 10.1) |
| CF-13 | khóa đơn vị, thứ tự hiển thị | như cũ | không đổi (mã) |
| CF-15 | nghiệm thu bản phát hành trên `visionmedia/send` (CWE-22) | — | không tính lại được (đầu ra API); thành viên CWE-22 giống hệt |
| FC-01 | 873 · 767 · 111; 80/36 · 29/13 · 47/36 | như cũ | không đổi (đã tính lại) |
| FC-02 | 131 · 228 · 48; 44/82, 19/36 · 14/30, 8/14 · 30/59, 24/40 | như cũ | không đổi (đã tính lại) |
| FC-03 | mất 0 · 0 · 0 | 0 · 0 · 0 | không đổi (đã tính lại) |
| FC-04 | tham khảo 742 (36/22) · 539 (15/7) · 63 (17/13) | như cũ | không đổi (đã tính lại) |
| FC-05 | lọc 0 · 0 · 0 | 0 · 0 · 0 | không đổi (đã tính lại; dạng thường cũng 0) |
| FC-06 | đề nghị lọc 13 · 14 · 0, đều giữ | 13 · 14 · 0 | không đổi (Python cùng thành viên; H5 dạng thường 0) |
| FC-07 | G 1/12, H7 8/6 | như cũ | không đổi (cùng thành viên) |
| FC-08 | 129→131 · 227→228 · 48→48. Ghi chú hình học sản phẩm của `cells-minimal-v0.1`: "80→80" | phần 0.9.4 như cũ | không đổi (phần 0.9.4). Ghi chú sản phẩm không thuộc v0.2; nếu muốn hình học sản phẩm H5 của `minimal-v0.3`: rà 81, tham khảo 91, đơn vị 194 (v0.2: 80 / 95 / 197) |
| MM-01 | rà 48 (47/0/1/0), 1,000; hợp 111 (95/12/4/0), 0,888; tham khảo 63 (48/12/3/0), 0,800 | như cũ | không đổi (đã tính lại) |
| MM-02, MM-03, MM-06 | H7, G | như cũ | không đổi (cùng thành viên) |
| MM-04 | độ phủ (= FC-01, FC-02) | như cũ | không đổi (đã tính lại) |
| MM-05 | các lý do từ chối | như cũ | không đổi (đã tính lại: cùng trạng thái `not_computable` và luật) |
| RK-01 | 43,9 · 14 · 30 | 43,89 · 14,00 · 30,00 | không đổi (đã tính lại) |
| RK-03 | 22,3 · 9,5 · 27,8 | 22,25 · 9,52 · 27,83 | không đổi (đã tính lại) |
| RK-04 | +21,64 · +4,48 · +2,17 (p 0,004 · 0,062 · 0,125) | H5 +2,17 (4/0/36; p 0,125); G, H7 cùng thành viên | không đổi (đã tính lại) |
| RK-05 | −0,10 · — · 0,00 | như cũ | không đổi (A2 và ô không đổi) |
| RK-02 | (không dùng làm kết quả) | — | không áp dụng |
| W5C-01…03, BG-01 | các phép so của kiểm W5 | như cũ | không đổi (suy ra): đầu vào bằng nhau |
| SUP-01…10 | W5 so với thứ tự mức nghiêm trọng | như cũ | không đổi (suy ra): `against_union` chạy trên `result.json` mà mọi lá số bằng nhau |
| OR-01…OR-11 | D1, O1, W5, RK, S* theo ngân sách | như cũ | không đổi (suy ra): đơn vị trong 52 snapshot dùng được như nhau, kể cả bậc và `unit_key` của đơn vị ngoài phạm vi duy nhất bị đổi cờ |
| LO-01, LO-02, LO-04 | bỏ một nguồn, Python | như cũ | không đổi (cùng thành viên) |
| LO-03 | bỏ một nguồn, H5-JS | như cũ | không đổi (suy ra): bộ đọc không phụ thuộc công cụ; thay đổi duy nhất trong quần thể là ở tệp kiểm thử ngoài phạm vi; không chạy lại `r10-h5flow-min02-*` |
| RV-01, RV-03, RV-05, RV-07, RV-08 (Python) | | | không đổi theo cấu tạo (thành viên Python giống hệt); không phát lại được |
| RV-02 (phần JS/TS), RV-04, RV-06 | | | không tính lại được (không có đầu ra công cụ lưu). Giới hạn: 0/95 bước định vị JS dở, nên không có lời gọi nào bị bỏ kiểu CF-10; lớp đối số chưa biết không quan sát được |
| T-01, MET-03 | không có phép đo thời gian | như cũ; thêm: bộ đọc v2 tốn như v1 (mục 11) | không đổi; R-TIME không có kết quả lưu |
| X-07 | an toàn có bằng chứng = 0 (ô thận trọng) | như cũ | không đổi |
| F-10 | giá của tắt G8 (`minimal-v0.1` → `-v0.2`): 0 đơn vị trên các tập đã lưu, 1 trên bộ mẫu | như cũ | không đổi (Python, cùng thành viên); v0.3 không thêm hay bớt quy tắc lọc nào |
| RP-02 | 20 lượt 0.9.4 (14 đóng băng + 6 lượt nối `minimal-v0.2`) tái lập, 0 giá trị khác | 6 lượt nối tái lập lại ở đây (mục 6); lượt nối với đầu ra v0.3 cho cùng số (mục 7.2) | không đổi |
| EV-04 | bộ tính Codex khớp 52 ô; nhánh tối giản chỉ khớp với W5 | — | không tính lại; đầu vào của nhánh tối giản (danh sách, phủ, xếp hạng) bằng nhau nên không có lý do để đổi |
| MET-11 | (đã thay bằng MM-01…MM-05) | — | không áp dụng |

Phạm vi đối chiếu bảng: đã đọc và lọc mục 1 của `BANG-SO-LIEU.md` (dòng 78–438) theo cột "Cấu hình" có
`minimal-v0.2`. Mọi mã có cấu hình đó đều có trong bảng trên. Mục 2 (đối chiếu bản thảo, từ dòng 439) không đọc. Chưa
kiểm số trong bản thảo chương nào ngoài các mã ở mục 1.

Không số nào trong các bảng đóng băng (DS, A2, RK-06…RK-15, CQ, DT, MET-01…MET-12, H7L, HS) phụ thuộc
`minimal-v0.2`: chúng mô tả công cụ, A2 hay các vòng lịch sử.

**Tóm lại:** không số nào của đề án đổi giá trị. Chỉ các dòng lời văn CF-01, CF-02, CF-07 và CF-10 phải viết lại nếu
`minimal-v0.3` trở thành cấu hình được báo cáo. Nếu đề án trích hình học sản phẩm của H5-JS cho nhánh tối giản (hiện chỉ
có ở ghi chú FC-08, cho `minimal-v0.1`), số của `minimal-v0.3` là 194 / 81 / 91 / 0 / 22.

## 14. Tệp đã ghi

Trong `D:\security-triage\artifacts\app-completion-v03\`:
- `INPUTS.sha256`: băm đầu vào. `OUTPUTS.sha256`: băm mọi tệp đầu ra.
- `harness/`: bộ khung đã chép, `DIFF-replay_cells.txt`.
- `runs/`: bảy lượt phát lại; mỗi lượt có `index.json` và tệp gz theo snapshot.
- `eval/{frozen,plain-v02,plain-v03}/`: lượt chạy 0.9.4, lệnh (`*.command.txt`), đầu ra và `pairs.tsv`.
- `checks/`:
  - kiểm đối chứng, cầu nối, so đơn vị, so byte, số trích, kiểm hồ sơ;
  - kiểm bản kê đóng băng (`freeze-supplement-r9-and-splice-*.txt`, `code-export-v11-verify.txt`);
  - phép thử ô r9 (`r9-cell-reader-key-probe.txt`).
- `survey/`:
  - `reader-H5-JS.json`, `reader-other-sets.json`, `survey-summary.json`;
  - `causal-check.json`, `locator-step-census.json`, `py_locator_probe.json`.
- `timing/reader-cpu-H5-JS-flow.json`. Tệp `SUPERSEDED-reader-cpu-H5-JS-quantised.json` đã bị thay, không dùng.
- `scripts/`: mọi script đã chạy.
- `logs/`: nhật ký. Thư mục `failed-first-attempt/` giữ lần chạy đầu, hỏng vì bản sao mã thiếu
  `experiments/rules`; lần đó không ghi đầu ra nào.
