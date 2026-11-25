# Tổng quan nghiên cứu

Điểm vào duy nhất cho trạng thái nghiên cứu. Mục 1–4 mô tả giai đoạn nghiên cứu CWE-22 tới
ngày 29/10/2026 (nhánh `feat/research-safety-evidence`); mục 5 được cập nhật tới ngày
15/11/2026 trên nhánh `feat/cwe22-triage`. Mọi số liệu dẫn từ báo cáo đã commit; mỗi mục có liên kết tới nguồn.

Nhiều tài liệu nghiên cứu bị khóa bằng SHA-256 và không được sửa, kể cả
[RESEARCH_LOG.md](../experiments/RESEARCH_LOG.md) (dừng ở mục ngày 2026-10-08). Vì vậy,
trạng thái mới chỉ được cập nhật ở đây và trong các tài liệu "sống" (xem
[mục 7](#7-quy-ước-tài-liệu)).

## 1. Câu hỏi nghiên cứu hiện tại

> Bằng chứng an toàn viết trong CodeQL có loại được cảnh báo sai (FP) **CWE-22** (vượt
> thư mục) trên mã **Python** mà không loại nhầm cảnh báo đúng (TP) hay không?

- **Đầu vào:** cảnh báo của truy vấn CodeQL mặc định (CodeQL 2.27.1, `python-queries`
  1.8.11, `python-all` 7.2.6).
- **Cơ chế:** thêm barrier hoặc loại trừ sink khi chứng minh được điều kiện an toàn.
  Thiếu bằng chứng, đường đi chưa phân giải được hoặc giả định không rõ thì **giữ cảnh báo**.
- **Ưu tiên:** không loại nhầm TP quan trọng hơn số FP loại được.
- **Ngoài phạm vi:** tầng này chỉ loại cảnh báo, nên recall không thể tăng. Lỗ hổng mà
  CodeQL bỏ sót vì thiếu mô hình nguồn/sink là bài toán phát hiện (FN), không phải giảm FP.
- **Semgrep** chỉ còn vai trò đối chứng: ở CWE-22 nó không cung cấp bằng chứng nào mà
  CodeQL thiếu (xem [mục 3.2](#32-benchmarkpython-bốn-cwe-1510)).

## 2. Diễn tiến

| # | Giai đoạn | Thời gian | Kết luận chính | Trạng thái |
|---:|---|---|---|---|
| 1 | CWE-78, Semgrep → thẩm định bằng CodeQL (JS + Python) | 24/09–08/10 | Recall của chuỗi bị chặn bởi Semgrep; CodeQL đơn lẻ tốt hơn | Dừng; mã vẫn chạy trong ứng dụng |
| 2 | BenchmarkPython, 4 CWE, ba công cụ | 15/10 | FP tập trung ở CodeQL (CWE-22/643); Semgrep không bổ sung bằng chứng | Hoàn tất |
| 3 | Bằng chứng an toàn v0.1 → v0.2 | 15–16/10 | v0.1 loại nhầm 10 phản ví dụ nên bị bỏ; v0.2 không loại nhầm | v0.2 là baseline |
| 4 | Đợt A: 2 dự án thật | 16/10 | Quá ít cảnh báo, chạm điều kiện dừng | Hoàn tất |
| 5 | Đợt B: 11 cặp CVE lỗi/vá | 16–21/10 | CodeQL không báo vị trí CVE nào; v0.2 loại 1 FP | Nhãn đã đủ (xác minh 29/10) |
| 6 | v0.3 strict/scoped (guard liên thủ tục) | 17–20/10 | Dev: strict loại thêm 0, scoped loại 8 (một nguyên nhân gốc) | Đóng băng |
| 7 | Đợt C: đánh giá độc lập, công bố giao thức trước khi quét | 21/10 | v0.3 loại thêm **0** so với v0.2 | Nhãn đã xác minh 29/10 |
| 8 | Tự rà kỹ thuật + bản thử v0.2.1 | 21/10 | `failed_acceptance` trên nhãn tự rà; v0.2.1 giữ lại ca bị loại | Chỉ là dữ liệu phát triển |
| 9 | Assistant rà 8 sink C và 17 cảnh báo B | 27/10 | C: 2 FP có điều kiện / 6 unknown; B: 4 TP / 9 FP có điều kiện / 4 unknown, đều là đề xuất | Không thay owner review |
| 10 | Chủ đề án xác minh đề xuất của assistant | 28–29/10 | C: 8 FP, v0.2 đạt, v0.3 loại thêm 0/5 FP. Mã thật gộp: v0.2 loại 4/43 FP, không mất TP | Một người, một lượt, không mù |

## 3. Kết quả theo giai đoạn

### 3.1 Giai đoạn CWE-78 (lịch sử)

Thiết kế: [giao thức v1.0.0](../experiments/EVALUATION_PROTOCOL.md) và
[Amendment 01–05](../experiments/amendments/). Chi tiết theo ngày nằm trong
[RESEARCH_LOG.md](../experiments/RESEARCH_LOG.md).

- **OWASP BenchmarkPython, 20 site CWE-78** ([báo cáo](../experiments/reports/owasp-python-development/REPORT.md)):
  Semgrep 7 TP / 7 FP / 6 FN; CodeQL 11 / 2 / 2. Một bộ lọc chỉ loại trên ứng viên Semgrep
  đạt F1 tối đa 0,70, trong khi CodeQL đơn lẻ đạt 0,85. Vì vậy
  [Amendment 01](../experiments/amendments/AMENDMENT_01_QT.md) chuyển ứng viên chính sang CodeQL.
- **11 package npm thật** (batch [01](../experiments/reports/development-batch-01/REPORT.md),
  [02](../experiments/reports/development-batch-02/REPORT.md),
  [03](../experiments/reports/development-batch-03/REPORT.md)): không xác nhận được FP nào trong phạm vi.
- **Sản phẩm của giai đoạn này**: bộ gộp `reconcile-v0.1` và chính sách ưu tiên
  [priority v0.1](../experiments/policy/PRIORITY_V0_1.md) (P1–P4/U, không xóa cảnh báo).
  Trên 20 site OWASP: TP rơi vào P1 = 7, P2 = 4; FP rơi vào P1 = 2, P3 = 5. Đây là phần
  ứng dụng web đang chạy (xem [architecture.md](architecture.md)).
- **pairs-v1** ([pairs/README.md](../experiments/pairs/README.md)): 50 cặp lỗi/vá được khóa
  nguồn (Ray lỗi tải do vượt 50 MiB). Vị trí lỗi đã xác định cho 26/34 cặp phát triển và
  9/16 cặp held-out. Cập nhật 15/11: tập phát triển đã quét bằng v0.2 và tập held-out đã mở một lần bằng v0.3 (xem mục 5).
- Toàn bộ nhãn của giai đoạn này do assistant viết, chưa có người duyệt.

### 3.2 BenchmarkPython bốn CWE (15/10)

Nguồn: [owasp-bp-pilot/README.md](../experiments/owasp-bp-pilot/README.md), phần 1–2.
Dữ liệu gồm 463 ca tổng hợp (CWE-22/78/79/643), chia theo hash thành nửa phát triển
(235 ca: 82 lỗi / 153 an toàn) và nửa kiểm tra (228 ca: 78 / 150).

| Cấu hình | Phát triển TP / FP / FN | Kiểm tra TP / FP / FN |
|---|---|---|
| A — Semgrep (61 rule cộng đồng) | 8 / 16 / 74 | 7 / 9 / 71 |
| B — CodeQL mặc định | 38 / 61 / 44 | 37 / 53 / 41 |
| C — A ∪ B | 40 / 69 / 42 | 37 / 59 / 41 |
| E — CodeQL + bằng chứng v0.1 | 38 / 0 / 44 | 37 / 0 / 41 |
| F — C + bộ quyết định | 40 / 8 / 42 | 37 / 6 / 41 |

- Gần như mọi FP thuộc nhóm chỉ CodeQL báo, ở CWE-22 và CWE-643. Semgrep không có rule
  XPath, và rule path traversal của nó chỉ bắt `open(request…)` trực tiếp.
- Đưa Semgrep vào (cấu hình F) làm giảm precision so với E.
- **Giới hạn:** hai nửa sinh từ cùng một bộ mẫu, nên kết quả nửa kiểm tra không đo được khả
  năng tổng quát sang mã thật.

### 3.3 Phản ví dụ và v0.2 (15–16/10)

Nguồn: [owasp-bp-pilot/README.md](../experiments/owasp-bp-pilot/README.md), phần 3. Bộ phản
ví dụ gồm 47 hàm Flask viết từ ngữ nghĩa của từng điều kiện an toàn.

| Phiên bản | UNSOUND (ca nguy hiểm bị loại) | MISSED | VACUOUS | Đạt |
|---|---:|---:|---:|---:|
| v0.1 (đóng băng) | **10** | 4 | 2 | 31 |
| v0.2 | **0** | 4 | 2 | 41 |

- v0.1 bị bỏ vì loại nhầm 10 ca nguy hiểm, ví dụ `startswith` không có dấu phân cách hay
  `..` kết hợp `os.path.join` với đường dẫn tuyệt đối.
- **v0.2 trên BenchmarkPython:** nửa kiểm tra còn 37 TP / 4 FP (loại 49/53 FP, tức 92,5%),
  **không mất TP** ở cả hai nửa. Chín FP còn lại đều dùng `startswith` không có dấu phân cách,
  và nhãn "an toàn" của OWASP cho các ca này còn tranh cãi.
- Query: [ql_v02/](../experiments/owasp-bp-pilot/ql_v02/). Khóa:
  `FREEZE_v0.2.sha256` và `FREEZE_v0.2_postformat.sha256` (xem
  [FREEZE_DEVIATION.md](../experiments/owasp-bp-pilot/FREEZE_DEVIATION.md)).

### 3.4 Đợt A — hai dự án thật (16/10)

Nguồn: [wave-a/README.md](../experiments/wave-a/README.md).

- **Flask-Admin:** 3 cảnh báo CWE-22 cùng một nguyên nhân (`is_in_folder` dùng `startswith`
  không có dấu phân cách). Nhãn `true_positive_conditional`, đã được chủ đề án duyệt.
  v0.2 không loại cảnh báo nào.
- **Paperless-ngx:** CodeQL không có cảnh báo nào trong bốn CWE.
- Đợt dừng theo điều kiện dừng đặt trước vì quá ít cảnh báo.

### 3.5 Đợt B — 11 cặp CVE lỗi/vá (16–21/10)

Nguồn: [wave-b/results/RESULTS.md](../experiments/wave-b/results/RESULTS.md); cách chọn mẫu ở
[SELECTION_PROTOCOL.md](../experiments/wave-b/SELECTION_PROTOCOL.md).

- **CodeQL không báo vị trí CVE nào trong cả 11 cặp**, ở cả bản lỗi lẫn bản vá. Phân tích
  độ phủ cho thấy nguồn (tham số tool MCP, tên member archive, request Quart…) hoặc sink
  (Selenium XPath) không được mô hình hóa.
- Có 60 cảnh báo khác, nằm ngoài vị trí CVE:

  | Phạm vi | Cảnh báo | TP | TP có điều kiện | FP | unknown | v0.2 loại đúng FP | v0.2 loại nhầm TP |
  |---|---:|---:|---:|---:|---:|---:|---:|
  | Mã sản phẩm | 44 | 4 | 3 | 33 | 4 | 1/33 | 0/7 |
  | Mã kiểm thử | 16 | 10 | 0 | 6 | 0 | 0/6 | 0/10 |

- 19/33 FP của mã sản phẩm do **guard liên thủ tục** (mlflow, Django). Đây là lý do làm v0.3.
- **RC-M6** (mlflow, 2 unknown) có thể là lỗ hổng thật. Chi tiết được giữ ngoài Git cho tới
  khi xác minh và báo kín cho maintainer.
- **Trạng thái nhãn:** bảng trên là nhãn đã khóa ngày 16/10. Ngày 29/10, chủ đề án xác minh
  17 cảnh báo còn chờ; số liệu cập nhật ở [mục 3.10](#310-chủ-đề-án-xác-minh-nhãn-282910).

### 3.6 v0.3 strict/scoped (17–20/10)

Nguồn: [v03-interprocedural-guard/README.md](../experiments/v03-interprocedural-guard/README.md),
[SPEC.md](../experiments/v03-interprocedural-guard/SPEC.md),
[quyết định](../experiments/v03-interprocedural-guard/DECISION_2026-10-20.md).

- Chứng minh guard ở hàm khác chặn bằng ngoại lệ. Ba thuộc tính trung gian là `Segment`,
  `SafeRel` và `Contained`. Chỉ được loại khi có thêm `AllowedRoot` (hợp đồng gốc của sink).
- **strict** (mặc định) chỉ dùng hợp đồng khai báo hoặc hợp đồng cục bộ. **scoped** thêm
  hợp đồng suy từ tài nguyên, dưới bốn giả định S-TEST, S-TMP, S-PURPOSE và S-ENV.
- Trên dữ liệu phát triển mlflow/Django: strict loại thêm 0; scoped loại 8 cảnh báo RC-M3,
  tất cả cùng một nguyên nhân gốc trên một repository.
- **Nút thắt** là chứng minh `AllowedRoot`, không phải nhận diện validator.
- Cả hai chế độ đã đóng băng bằng `FREEZE_v0.3_dual.sha256`.

### 3.7 Đợt C — đánh giá độc lập (21/10)

Nguồn: [giao thức](../experiments/wave-c/PROTOCOL.md),
[kết quả](../experiments/wave-c/results/study-001/RESULTS.md),
[quyết định](../experiments/wave-c/DECISION_2026-10-21.md),
[báo cáo tổng hợp](../experiments/wave-c/closeout/REPORT.md). Giao thức được công bố trước
khi quét (biên nhận ở [publication.json](../experiments/wave-c/publication.json)).

- 12 repository được chọn theo hash từ advisory PyPI CWE-22. Có 7 repository quét xong;
  3 vượt giới hạn 50 MiB (pytorch/serve, khoj, open-webui) và 2 bị từ chối vì archive chứa
  symlink (linuxfabrik/lib, scout).
- **Số sink trên 7 lượt quét:** `none` = 8 → `v0.2` = 5 → `strict` = 5 → `scoped` = 5.
- v0.3 **loại thêm 0/5** sink; `AllowedRoot` nhận diện được 0/5. Cả 5 sink còn lại đều thuộc
  một repository (atomic-agents-stack). Ba sink v0.2 loại đều ở pipecat và không phải đóng
  góp của v0.3.
- Đã chạy 105 lệnh scanner/diagnostic, tổng 3.358,2 giây; đối chiếu được 2.783 tệp `.py`.
- **Tự rà kỹ thuật** ([REVIEW.md](../experiments/wave-c/closeout/self-review/REVIEW.md)):
  nhãn đề xuất thành 2 FP có điều kiện và 6 unknown. Evaluator trả `failed_acceptance` vì
  v0.2 đã loại một ca nay được xếp unknown. Đây chưa phải TP bị loại đã được xác nhận.

### 3.8 Bản thử v0.2.1 (21/10, chỉ là phát triển)

Nguồn: [v021-normalization/README.md](../experiments/v021-normalization/README.md).

- Bỏ loại trừ sink `Path.resolve`/`os.path.realpath` dựa trên kiểm tra containment phía sau.
- Kết quả: giữ lại sink pipecat `run.py:215:18`, nâng tổng số sink từ 5 lên 6 trên 7 repository
  của đợt C. Không mất sink cũ trong các hồi quy đã chạy.
- Vì dữ liệu đợt C đã được dùng để sửa, kết quả này **không** được tính là kiểm chứng độc lập.

### 3.9 Lượt rà assistant 27/10

Nguồn: [gói rà mới](../experiments/reviews/2026-10-27-assistant-pass1/README.md),
[đợt C](../experiments/reviews/2026-10-27-assistant-pass1/wave-c.md),
[đợt B](../experiments/reviews/2026-10-27-assistant-pass1/wave-b.md).

- Đã đọc/đánh giá kỹ thuật cả 8 sink C và 17 cảnh báo B còn chờ. Đây là assistant đã
  thấy kết quả trước, không phải human review hoặc reviewer độc lập; không tăng số nhãn owner.
- C: đề xuất 2 FP có điều kiện / 6 unknown. Đối chiếu lại 18 path exemplar, 39 node và
  3 summary với source đúng hash. Evaluator đã khóa exit 2, `failed_acceptance`; mức loại
  thêm v0.3 vẫn bằng 0, tỷ lệ FP human-confirmed vẫn N/A.
- B: đề xuất 4 TP / 9 FP có điều kiện / 4 unknown. RC-M5 và RC-M7 đổi từ FP thành unknown:
  normalization trước guard chưa xác lập phạm vi metadata; JSON response upstream chưa có
  ràng buộc kiểu. RC-M5 là ca duy nhất v0.2 loại trong bảng lịch sử B.
- Source B chứa 17 sink giống nhau từng byte giữa commit lỗi/vá. Thiếu artifact đường đi
  CodeQL gốc B trên máy này, nên `all_reported_flows_reviewed=false` cho cả 17 đề xuất.
- Giữ nguyên template owner và nhãn/khóa lịch sử. Lượt này không bắt đầu đồng hồ human;
  hai lượt human vẫn phải cách ít nhất bảy ngày. Hồ sơ thời gian assistant được ghi riêng.

### 3.10 Chủ đề án xác minh nhãn (28–29/10)

Nguồn: [gói xác minh](../experiments/reviews/owner-verification/README.md),
[báo cáo evaluator](../experiments/reviews/owner-verification/evaluation/report.json).

**Cách làm.** Chủ đề án mở mã nguồn ở đúng commit và kiểm từng dữ kiện mà lượt rà assistant
(mục 3.9) nêu ra, rồi đồng ý hoặc sửa nhãn. Thời gian làm thực: 180 phút.

- Đây là rà **không mù**, một người, một lượt. Chưa có lượt hai cách 7 ngày như giao thức yêu
  cầu; đó là độ lệch giao thức.
- `all_reported_flows_reviewed = false` cho mọi nhãn.

**Ba quyết định chính sách**, chốt sau khi đã biết ảnh hưởng của chúng tới kết quả:

| | Quyết định | Áp dụng cho |
|---|---|---|
| P1 | `resolve()` chạy trước bước kiểm tra, chỉ tra metadata, **không** tính là lỗ hổng CWE-22 | pipecat `:215`, atomic `_io.py:110`, mlflow RC-M5 |
| P2 | Chấp nhận A-SYM: kẻ tấn công chỉ gửi request, không tạo được file hay symlink | các nhãn FP có điều kiện về symlink và TOCTOU |
| — | mlflow RC-M4 là FP vì **sai loại CWE** (cố ý cho chọn đường dẫn tùy ý, không có thư mục giới hạn); rủi ro phân quyền theo IP (CWE-291/862) ghi riêng | 2 cảnh báo |

**Kết quả theo nhãn đã xác minh (kịch bản chính):**

| | Nhãn | v0.2 | v0.3 strict/scoped |
|---|---|---|---|
| Đợt C, 8 sink | 8 FP (6 có điều kiện) | Loại 3, đều là FP; evaluator đã khóa exit 0, `no_observed_safety_failure` | **Loại thêm 0/5 FP**; `AllowedRoot` 0/5 |
| Đợt B, 44 cảnh báo mã sản phẩm | 35 FP, 1 TP, 6 TP có điều kiện, 2 unknown (RC-M6) | Loại 1 (RC-M5), là FP; không loại TP nào | — |
| **Gộp mã thật** | 43 FP, 7 TP/TP có điều kiện | **Loại 4/43 FP (khoảng 9%)**, giữ 7/7 TP | 0 FP thêm |

So với RESULTS.md của đợt B: RC-M4 chuyển từ unknown sang FP; RC-D1 chuyển từ TP sang TP có
điều kiện (chỉ tài khoản staff khai thác được; nội dung file chỉ lộ khi template bị tùy biến).

**Kịch bản thận trọng.** Coi mọi nhãn phụ thuộc P1 hoặc mang điều kiện là unknown:

| | Nhãn | v0.2 |
|---|---|---|
| Đợt C | 8 unknown | Loại 3 unknown → `failed_acceptance`; v0.3 không kiểm định được |
| Đợt B, mã sản phẩm | 24 FP, 13 unknown, 7 TP/TP có điều kiện | Loại 1 unknown (RC-M5) |

Kết luận "v0.2 an toàn trên mã thật" **phụ thuộc vào P1 và giả định A-SYM**. Luận văn phải
trình bày cả hai kịch bản.

**Ghi riêng, ngoài phạm vi CWE-22:**
- TOCTOU (CWE-367) ở pipecat;
- đi theo symlink (CWE-59) ở atomic dashboard;
- phân quyền theo IP (CWE-291/862) ở mlflow assistant;
- khuyến nghị gia cố cho RC-M7: kiểm tra kiểu hoặc luôn `jsonify` phản hồi của gateway.

## 4. Những gì được phép kết luận

**Có thể nói, kèm điều kiện:**

- Trên benchmark tổng hợp, v0.2 loại 92,5% FP của CodeQL ở nửa kiểm tra mà không mất TP.
- Guard ngây thơ là không an toàn: v0.1 loại nhầm 10 phản ví dụ nguy hiểm.
- Trên mã thật, theo nhãn chủ đề án đã xác minh: v0.2 loại **4/43 FP (khoảng 9%)** và không
  loại nhầm TP nào, kể cả hai lỗ hổng về sau thành CVE. Kết luận về an toàn phụ thuộc vào P1
  và A-SYM (mục 3.10, kịch bản thận trọng).
- **Khoảng cách benchmark – thực tế:** 92,5% trên benchmark so với khoảng 9% trên mã thật.
  FP trên mã thật chủ yếu cần lập luận liên thủ tục hoặc ngữ nghĩa (guard ở hàm khác, khóa do
  server sinh, luồng gọi không khả thi), không phải guard cục bộ mà v0.2 nhận ra.
- v0.3 không loại được FP nào trong 5 FP còn lại của đợt C. Đây là kết quả âm tính có kiểm
  định, gắn với nút thắt `AllowedRoot` (0/5).
- Hai nút thắt quan sát được: độ phủ mô hình nguồn/sink của CodeQL (0/11 vị trí CVE ở đợt B)
  và việc chứng minh gốc hợp lệ của sink (`AllowedRoot` 0/5 ở đợt C).

**Chưa thể nói:**

- Tỷ lệ 9% có tính đại diện: mẫu nhỏ, đợt C chỉ có 2 repository có cảnh báo, và 28/44 cảnh
  báo của đợt B thuộc mlflow.
- Nhãn đã được kiểm chứng độc lập: chỉ một người rà, không mù.
- v0.2 hoặc v0.3 an toàn tổng quát, hoặc tổng quát hóa ra ngoài các mẫu đã đo.

## 5. Việc còn mở

1. **Độ lệch giao thức về nhãn:** nhãn đã được xác minh (mục 3.10) nhưng không mù và chỉ một
   lượt. Hai cách tăng độ tin cậy, đều không bắt buộc:
   - một người rà thứ hai độc lập dùng template trống trong
     [owner-review/](../experiments/wave-c/closeout/owner-review/START_HERE.md);
   - lượt hai của chủ đề án, sớm nhất từ 05/11.

   Nếu không làm, ghi rõ độ lệch này trong phần hạn chế của luận văn.
2. **Bảng nhãn đợt B phiên bản 2:** nhãn xác minh đang nằm trong
   [wave-b.labels.json](../experiments/reviews/owner-verification/wave-b.labels.json).
   `wave_b_labels.csv` bị khóa, nên không sửa file đó.
3. **RC-M6:** xác minh trong môi trường cô lập; nếu đúng là lỗ hổng, báo kín cho mlflow.
4. **Đợt C:** kiểm tra near-duplicate ở mức ngữ nghĩa giữa các snapshot.
5. **Chọn baseline v0.2 hay v0.2.1.** Mọi đánh giá mới cần giao thức mới và dữ liệu chưa từng xem.
6. **Tích hợp ứng dụng** (đề án hướng ứng dụng):
   - Đã xong bước 1: profile `path-traversal-v0.2` chạy pack v0.2 trong worker và xếp cảnh
     báo P1 (còn báo) hoặc P4 (bằng chứng đã loại); xem [architecture.md](architecture.md).
   - Đã xong bước 2 (14/11): profile `command-injection-v0.2` thêm công cụ bổ trợ của đề
     cương vào bước sàng lọc (Bandit cho Python, eslint-plugin-security cho
     JavaScript/TypeScript) và chính sách ưu tiên v0.2; xem
     [PRIORITY_V0_2.md](../profiles/command-injection-v0.2/PRIORITY_V0_2.md). Profile này
     **chưa có số liệu đánh giá nào**.
   - Đã xong bước 3 (14/11): bước gạn `adjudicate-v0.2` (ứng viên theo lời gọi; G3 dùng luật
     bằng chứng nhánh chết của Semgrep CE, G1 dùng truy vấn bằng chứng CWE-78 của CodeQL trên
     cùng database, G2 dùng phân loại lệnh hằng của Bandit), báo cáo trước–sau và SARIF hợp
     nhất. Số liệu: [thesis/chapter-3-results.md](thesis/chapter-3-results.md). Trên 20 vị trí
     CWE-78 của OWASP BenchmarkPython: hợp các nguồn báo 13/13 lỗi thật; gạn 2/7 cảnh báo sai
     (1/7 chỉ bằng Semgrep), không gạn nhầm lỗi thật nào. **Đây là dữ liệu đã dùng để phát
     triển, không phải kiểm chứng độc lập.**
   - Kiểm tra độc lập quy mô nhỏ (14/11, giao thức băm trước khi quét): ba ứng dụng công khai
     chưa từng xem, 3/3 lỗi chèn lệnh đã công bố được báo, 0 bị gạn; một lỗi thật nằm ở P3 vì
     CodeQL im lặng. Xem [independent/PROTOCOL.md](../experiments/evaluation/independent/PROTOCOL.md).
   - Kiểm tra độc lập đợt 2 và 3 (14/11, cùng cách đăng ký): 52 package npm có CVE chèn lệnh
     của SecBench.js nằm ngoài inventory đã khóa, và ba ứng dụng Python. Trên 43 lượt quét
     hoàn tất của đợt 2, hợp các nguồn báo 32 vị trí lỗi đã công bố (CodeQL riêng 27, Semgrep
     riêng 12); đợt 3 báo 6/6. Không vị trí nào bị gạn; bước gạn cũng không gạn ứng viên nào.
     Chỉ có nhãn dương tính nên không tính được độ chính xác. Đợt 2 làm lộ một lỗi của
     worker (tệp có `\r\n` làm hỏng lượt quét, đã sửa) và 4 cảnh báo đúng dòng lỗi không gộp
     được vào lời gọi. Xem
     [independent-secbench/](../experiments/evaluation/independent-secbench/PROTOCOL.md),
     [independent-python/](../experiments/evaluation/independent-python/PROTOCOL.md) và
     [thesis/chuong-3-thuc-nghiem.md](thesis/chuong-3-thuc-nghiem.md).
   - Kiểm tra độc lập đợt 4 (14/11): 210 dòng mã minh họa của kho semgrep-rules, có cả nhãn
     "có lỗi" (135) và "an toàn" (75) do tác giả luật viết. Lượt quét đã đăng ký **thất bại**
     vì một tệp Python sai cú pháp làm bộ định vị lời gọi dừng cả lượt quét (đã sửa). Lượt
     quét lại sau khi sửa, ngoài kết quả đã đăng ký: hợp mọi nguồn P 0,66 / R 0,71 / F1 0,69;
     Semgrep riêng 0,88 / 0,36 / 0,51; CodeQL riêng 1,00 / 0,15 / 0,26. Lượt này `partial` nên
     bước gạn không gạn gì. Xem
     [independent-labeled/DEVIATIONS.md](../experiments/evaluation/independent-labeled/DEVIATIONS.md).
   - Kiểm tra độc lập đợt 5 (14–15/11): 20 công cụ dòng lệnh Python thật, không có nhãn. 18 lượt
     quét hoàn tất; bước gạn chuyển 19 trong 145 ứng viên sang "Đã gạn", tất cả theo quy tắc
     "lệnh là hằng" (G2). Phép kiểm độc lập đã đăng ký chấp nhận 17, đánh 2 là "không hằng";
     đọc lại cho thấy cả hai là lệnh hằng bọc trong lời gọi khác. G1 và G3 không gạn ứng viên
     nào. Xem [independent-filter/READING.md](../experiments/evaluation/independent-filter/READING.md).
   - `pairs-v1` (15/11): theo Amendment 06, tập phát triển (34 cặp) được quét một lần bằng v0.2,
     đúng các byte đã khóa: hợp mọi nguồn báo 21/22 vị trí đã biết ở lượt hoàn tất (CodeQL riêng
     18, Semgrep riêng 11), 0 bị gạn. Amendment 07 hoãn tập giữ lại; nó được mở sau đó bằng
     v0.3 theo Amendment 08 (mục bên dưới). Xem [pairs-v1/](../experiments/evaluation/pairs-v1/README.md).
   - Profile `command-injection-v0.3` (15/11, dữ liệu phát triển): sửa hai nguyên nhân ghép hụt
     trên JavaScript (Semgrep bỏ qua thư mục; luật định vị thiếu dạng bí danh) và thêm quy tắc
     gạn G4 cho lệnh hằng. Trên 84 package npm đã quét trước đó: hàng U 37 → 14 ứng viên, 23 cảnh
     báo gộp thêm, 0 ghép nhầm; G4 gạn 1 ứng viên. Nhãn cho mọi ứng viên JavaScript của 84 package
     (15/11, trợ lý AI đề xuất, chủ đề án rà từng ca cả 84 nhãn): hợp mọi nguồn TP 122, FP 11;
     11/133 ứng viên đã quyết định là cảnh báo sai, bước gạn chuyển đi
     1 và gạn nhầm 0; xem [js-labels-v0.3/](../experiments/evaluation/js-labels-v0.3/README.md). Xem [js-matching-v0.3/](../experiments/evaluation/js-matching-v0.3/READING.md).
   - Tập held-out của `pairs-v1` (15/11, Amendment 08): v0.3 được đóng băng bằng mã băm và commit
     trước, rồi 16 cặp được quét một lần, đúng các byte đã khóa: 12 lượt hoàn tất, 4 chạy dở.
     Hợp mọi nguồn báo 7/7 vị trí lỗi đã biết ở lượt hoàn tất (CodeQL riêng 6, Semgrep riêng 3) và
     9/9 tính cả lượt chạy dở; 0 bị gạn. Chỉ có nhãn dương tính và chỉ 9 vị trí. Xem
     [pairs-v1/](../experiments/evaluation/pairs-v1/README.md).
   - Profile thử nghiệm `command-injection-v0.4` (17–18/11): gói bằng chứng CodeQL cho JavaScript và
     quy tắc G5 (lệnh chỉ gồm hằng và số). Dữ liệu phát triển: G5 gạn 1 trong 10 đơn vị An toàn còn
     lại. Tập giữ lại mới H2 (40 advisory GHSA npm CWE-78/77, tách theo kho, giao thức băm trước khi
     tải): 35 snapshot hoàn tất, 44 vị trí lỗi, 48 đơn vị có nhãn do trợ lý AI gán; hợp mọi nguồn
     precision 0,70, recall 0,70; G5 gạn 0 nên không được tích hợp. Xem
     [cwe78-js-ghsa-v0.4/](../experiments/evaluation/cwe78-js-ghsa-v0.4/README.md) và [Chương 3 §3.3.5](thesis/chuong-3-thuc-nghiem.md#335-bằng-chứng-codeql-cho-cwe-78-trên-javascripttypescript-quy-tắc-g5).
   - Profile ghép `multi-cwe-v0.1` (15/11, nhánh `feat/multi-cwe-core`, kiểm chứng kỹ thuật trên dữ
     liệu phát triển): một lượt quét chạy CWE-78 và CWE-22 trên cùng một database CodeQL, định
     tuyến mỗi cảnh báo tới đúng một nhóm rồi dùng nguyên profile thành viên để thẩm định. Trên
     OWASP BenchmarkPython, mỗi nhóm cho đúng kết quả của lượt quét riêng profile đó (51 và 188
     kết quả công cụ; 24 và 125 đơn vị; 2 và 62 đơn vị đã gạn), không kết quả nào mất hay nằm trong
     hai đơn vị. Trong 188 kết quả của nhóm CWE-22 có 125 cảnh báo phát hiện và 63 kết quả của truy
     vấn bằng chứng mà profile v0.2 lưu kèm đơn vị. Không có nhãn nào được dùng và không có số liệu
     hiệu quả gạn mới: các điều kiện gạn vẫn là G1–G4 và pack v0.2 như đã đo, và số đơn vị đã gạn ở
     đây không phải số cảnh báo sai đã xác minh. Trên mã thật, một file có cả hai nhóm mới gặp một
     lần (`sgabe/DSVPWA`, `dsvpwa/handlers.py`); ca cảnh báo CWE-22 nằm bên trong một lời gọi CWE-78
     vẫn chỉ có trên nguồn tổng hợp. Xem [plans/multi-cwe.md](plans/multi-cwe.md), mục 17 và 18.
   - Profile ghép `multi-cwe-v0.2` (15/11, nhánh `feat/multi-cwe-p2a`, kiểm chứng kỹ thuật trên dữ
     liệu phát triển): thêm nhóm CWE-89 cho Python và JavaScript/TypeScript bằng truy vấn chuẩn của
     CodeQL, **chỉ phát hiện và giữ**. Không có chính sách xếp hạng, không có điều kiện gạn và
     **không có số liệu hiệu quả nào** cho CWE-89; không nhãn nào được dùng. Hai nhóm CWE-78 và
     CWE-22 cho đúng kết quả của `multi-cwe-v0.1`. Xem [plans/multi-cwe.md](plans/multi-cwe.md),
     mục 20. CodeQL không báo ca `sqli` nào của BenchmarkPython vì kết nối cơ sở dữ liệu đến từ hàm
     của chính benchmark, mà CodeQL không mô hình hóa là kết nối SQL (mục 20.11).
   - Profile ghép `multi-cwe-v0.3` (16/11, P2b, commit `64b6d78`, đã push; đo kỹ thuật trên dữ liệu
     phát triển có nhãn, **không** phải đánh giá độc lập): nhóm CWE-89 chạy thêm Semgrep (37 file luật
     thượng nguồn, chọn cơ học) và Bandit, chỉ gộp cảnh báo nằm trong cùng một lời gọi thực thi truy
     vấn của Python. Giao thức đo ghi và băm trước khi chạy hai công cụ trên nguồn có nhãn; mỗi nguồn
     quét một lần. **BenchmarkPython** (16 ca `sqli`, 5 đúng, 11 sai): CodeQL 0 ca; Semgrep báo 5 ca
     đúng, 0 ca sai, thêm 6 mục rà; Bandit báo cùng 5 ca đúng và cả 11 ca sai, thêm 16 mục rà; hợp
     nhất 28 cảnh báo thành 22 mục, không mục nào chứa cảnh báo của hai công cụ. **Juice Shop** (2 vị
     trí SQL có nhãn, chỉ nhãn dương tính): CodeQL và Semgrep đều báo cả 2 vị trí; Semgrep không bổ
     sung vị trí nào, thêm 18 mục rà. Chỉ là số đếm trên tập rất nhỏ. Xem
     [plans/multi-cwe.md](plans/multi-cwe.md), mục 21.
   - Đánh giá cấu hình CWE-89 (16/11, mốc `multi-cwe-v0.3`, không quét lại nguồn có nhãn): 12 cảnh
     báo Semgrep JS/TS ngoài nhãn của Juice Shop đều nằm trong `data/static/codefixes/`, mã không chạy
     trong ứng dụng (nhãn đề xuất 6 Có lỗi, 6 An toàn, chờ duyệt). Gộp theo lời gọi SQL được ước lượng
     giảm 25 mục còn 11. Bandit trên tập Python độc lập SVEN (174 cặp hàm, giao thức băm trước khi
     quét): thêm 45 ca dương mà CodeQL + Semgrep bỏ sót, nhưng cũng báo thêm 20 ca âm và 150 mục rà;
     toàn bộ phần thêm nằm ở mã gọi SQL qua hàm bọc. Đề xuất cấu hình: [plans/multi-cwe.md](plans/multi-cwe.md), mục 22.
   - Profile thử nghiệm `multi-cwe-v0.4` (16/11): cảnh báo Bandit B608 ở câu gán dựng chuỗi SQL được
     nối với cảnh báo CodeQL hoặc Semgrep tại lời gọi thực thi chuỗi đó khi biến chỉ được gán và đọc
     một lần. Chạy lại trên SARIF đã lưu của SVEN (giao thức băm trước, một sai lệch ghi lại): mục rà
     trong vùng có nhãn từ 343 xuống 306, không mất ca dương nào; 60/60 liên kết rà tay đúng. Sau gộp,
     Bandit thêm 45 ca dương, 20 ca âm và 113 mục rà so với CodeQL + Semgrep; đề xuất bật thường
     xuyên. SonarQube Community Build không có phân tích taint nên đối chứng chưa đo được. Xem
     [plans/multi-cwe.md](plans/multi-cwe.md), mục 23.
   - Profile thử nghiệm `multi-cwe-v0.5` (16/11): thêm nhóm CWE-79 cho JavaScript/TypeScript, bảy truy vấn
     CodeQL trong `Security/CWE-079/`, chỉ phát hiện và giữ. Ba nhóm cũ giống `v0.4` trên bảy nguồn phát
     triển; cảnh báo XSS giống CodeQL chạy riêng. Trên OSSF CVE Benchmark (49 ca XSS-only, giao thức băm
     trước khi quét, mỗi commit quét một lần): phát hiện **14/41** ca đo được (tầng có tên truy vấn trong
     phạm vi 14/34), 1/41 vị trí đã vá vẫn bị báo, 387 mục rà trên 87 commit, 372/390 cảnh báo ngoài vị
     trí có nhãn. Nhãn không độc lập với CodeQL (lời giải thích dùng tên truy vấn của nó), nhưng
     CodeQL 2.27.1 không báo gì trong 24 tệp có nhãn. Xem [plans/multi-cwe.md](plans/multi-cwe.md),
     mục 24.
   - Semgrep cho CWE-79 (16/11): rà lại 27 ca OSSF bỏ sót từ nhật ký và SARIF (cả 28 tệp được trích
     xuất; 13 ca là điểm ghi quen thuộc mà nguồn không thuộc mô hình của CodeQL). Tập mới, nhãn độc
     lập với CodeQL: 60 advisory npm CWE-79 của GitHub Advisory Database, nhãn từ bản vá, giao thức
     băm trước khi chạy, mỗi commit chạy một lần. CodeQL phát hiện 2/60 ca, Semgrep (36 luật thượng
     nguồn) thêm **9 ca có xác nhận tay** (người xét là trợ lý AI; việc giấu công cụ không trọn ở mức
     ca, sai lệch D1), nhưng thêm 5 157 mục rà sau gộp (573 mục cho mỗi ca thêm, trần đã chốt là 20). Gộp chỉ bớt 2,4% số mục; kiểm tay 47 liên kết gộp: 36 đúng, 11 sai.
     **Quyết định: không tích hợp Semgrep, giữ CodeQL cho XSS.** Xem
     [plans/multi-cwe.md](plans/multi-cwe.md), mục 25.
   - Profile thử nghiệm `multi-cwe-v0.6` (17/11): thêm nhóm CWE-918 (SSRF) cho Python và
     JavaScript/TypeScript, truy vấn CodeQL chọn theo nội dung kiểm tra (`py/full-ssrf`,
     `py/partial-ssrf`, `js/request-forgery`; không lấy `js/client-side-request-forgery` dù cùng nhãn
     CWE), chỉ phát hiện và giữ. Bốn nhóm cũ giống `v0.5` trên tám nguồn phát triển; cảnh báo SSRF
     giống CodeQL chạy riêng; SARIF giữ đủ cảnh báo gốc. Xem [plans/multi-cwe.md](plans/multi-cwe.md),
     mục 26.
   - Đánh giá độc lập CWE-918 (17/11, mục 27): 64 advisory GHSA có commit sửa (24 pip, 40 npm), mỗi kho
     một ca, nhãn vị trí lời gọi gửi yêu cầu gán trước khi chạy (AI gán, có người gán thứ hai trên 12 ca),
     giao thức băm trước. **CodeQL (`ssrf-v0.1`) phát hiện 1/20 ca Python và 2/21 ca JS/TS** (1/24 và
     2/40 advisory); 3/3 vị trí đã vá vẫn bị báo; mục rà thấp (Python 5 trên 24 commit, JS/TS 33 trên
     39, phần lớn chưa phân loại). 22/40 ca bỏ sót có nguyên nhân đã xác minh: nguồn ngoài mô hình đe dọa
     `remote` (tham số thư viện, cấu hình, cơ sở dữ liệu), framework hay thư viện không có mô hình (h3,
     Hono, Cloudflare Workers, swob, MCP, ofetch); 18 ca còn là giả thuyết.
   - CWE-22 cho JavaScript/TypeScript (18/11, mục 28): hai truy vấn chuẩn của CodeQL (`js/path-injection`,
     `js/zipslip`), chỉ phát hiện và giữ.
     - Advisory GHSA npm được chia theo kho trước khi đọc mã: 29 ca phát triển, 25 ca giữ lại, phần dự trữ
       niêm phong.
     - Dữ liệu phát triển không cho dạng cảnh báo sai nào lặp lại ở hai kho, nên không bật gạn.
     - Tập giữ lại đo một lần bằng `multi-cwe-v0.7` (CWE-22 JS/TS là nhóm riêng): CodeQL riêng → sau gộp
       → sau thẩm định là 11 → 11 → 11 mục; 7/52 vị trí lỗi đã biết, 4/15 ca, 0 gạn, 0 gạn nhầm.
     - `multi-cwe-v0.8` đưa CWE-22 về một nhóm cho hai ngôn ngữ, mỗi ngôn ngữ một thành viên. Nó cho
       cùng cảnh báo và quyết định trên dữ liệu phát triển và trên đầu ra đã lưu của tập giữ lại, và là
       lựa chọn chính của form tới khi `multi-cwe-v0.9` thay nó (18/11).
     - Xem [plans/multi-cwe.md](plans/multi-cwe.md) mục 28, [Chương 3 §3.3.6](thesis/chuong-3-thuc-nghiem.md#336-cwe-22-cho-javascripttypescript-dùng-lại-cơ-chế-của-cwe-78-multi-cwe-v07-multi-cwe-v08).
   - Quy tắc gạn G6 cho CWE-22 JavaScript/TypeScript (18/11, mục 29), hồ sơ thử nghiệm `multi-cwe-v0.9`:
     - Cơ chế: đường dẫn do máy chủ chọn, kể cả vị trí mà cấu hình multer đã chứng minh đặt cho tệp tải lên; gói
       CodeQL dùng lại khung của G5.
     - Dữ liệu phát triển (bốn nguồn bổ sung, chốt trước khi tải): 21 mục An toàn gạn đúng ở 3 phép kiểm độc lập, 3 kho.
     - Đo một lần sau khi khóa: tập dự trữ CWE-22 26 → 26 mục, 0 gạn; tập bổ sung chọn theo cơ chế 153 → 69 mục, 84
       gạn đúng ở 3 phép kiểm (2 dạng) thuộc 6 kho, 0 gạn nhầm, mọi Có lỗi và Chưa xác định được giữ.
     - Đạt ngưỡng trên tập bổ sung; chủ đề án chọn bật: mặc định của form là `multi-cwe-v0.9` (API không đổi; từ 20/11 là `multi-cwe-v0.12`, từ 23/11 là `multi-cwe-v0.18`, đều có G6). Xem
       [Chương 3 §3.3.7](thesis/chuong-3-thuc-nghiem.md#337-quy-tắc-gạn-g6-cho-cwe-22-javascripttypescript-multi-cwe-v09).
   - Thí điểm CWE-1471 trên JavaScript/TypeScript (18/11, mục 30), hồ sơ thử nghiệm `multi-cwe-v0.10`:
     - Ca phát triển Hono (GHSA-4h7h-rv7c-7m2v): CodeQL (86 mục) và Semgrep (653 mục) chạy riêng, lượt hoàn tất, không
       trúng; `multi-cwe-v0.9` không bao phủ.
     - Truy vấn mới tìm ra bước kiểm tra và bộ đọc cùng đọc `Content-Type` (2 mục ở cả hai snapshot); quy tắc G7 đối
       chiếu chúng và chỉ ở trước vá có giá trị thuộc lớp của advisory (8 giá trị). P giữ cùng một mục ở cả hai snapshot:
       phần phân biệt theo lớp và giá trị chứng minh thuộc về bước đối chiếu. Theo định nghĩa trúng đã khóa, chỉ P trúng trên
       hai snapshot thật trước vá, và phép cắt bỏ trong pipeline thật (cùng mã, bỏ khối đối chiếu) cho thấy chính bước đối
       chiếu tạo ra phần đó; chưa snapshot thật
       nào cho thấy nó làm cổng rời danh sách rà.
     - Phụ lục sau khi khóa: giá trị G7 nêu ở bản vá đầu là đúng các dạng của advisory GHSA-92p4-j3wq-jmqx ("incomplete
       fix", công bố 2026-11-11).
     - Hai ca giữ lại ở kho khác, Fastify (GHSA-247c-9743-5963) và Qwik (GHSA-r666-8gjf-4v5f, thêm sau khi khóa theo cùng
       tiêu chí): không cấu hình nào trúng; bước kiểm tra đọc header qua một hàm chuẩn hóa mà truy vấn không theo. Kết quả ở mức một ca minh họa; chưa bật mặc định. Xem
       [Chương 3 §3.3.8](thesis/chuong-3-thuc-nghiem.md#338-thí-điểm-cwe-1471-đối-chiếu-hai-bước-đọc-cùng-content-type-multi-cwe-v010).
   - SSRF đã công bố trên các dự án MCP độc lập (19/11, [mục 31](plans/multi-cwe.md)), hồ sơ thử nghiệm `multi-cwe-v0.11`:
     - Kiểm kê 3 275 advisory CWE-918: 123 liên quan MCP, 62 có bản vá đối chiếu được (41 kho). Nhóm G1 (tham số công cụ
       MCP đi tới yêu cầu HTTP) có 12 kho độc lập, chia 4 phát triển / 8 giữ lại; giao thức và khóa đặt trước đầu ra.
     - Tập giữ lại: CodeQL riêng 0/8, hồ sơ ghép hiện tại (`v0.9`) 0/8 (bằng CodeQL theo cấu tạo), Semgrep riêng 3/8
       (130 mục, 127 chưa phân loại). Truy vấn mới lấy đầu vào công cụ MCP làm nguồn (`ssrf-v0.2`): 2/8, cả hai Semgrep
       cũng thấy; 0 kho mà cả hai công cụ riêng bỏ sót; phối hợp thêm 0. Thu hẹp Semgrep theo dữ liệu phát triển: 0/8.
     - Quyết định theo luật đã khóa: dừng, không tích hợp; 5/8 kho bị mọi cấu hình bỏ sót (nguyên nhân đã xác minh ở 3).
   - CWE-89 Python khi quét cả kho (19/11, [mục 32](plans/multi-cwe.md)), `multi-cwe-v0.9`, thành viên `sql-injection-v0.3`:
     - 19 kho có lỗi CWE-89 đã công bố, không trùng SVEN hay tập đã dùng; 4 kho vượt giới hạn tải 50 MB, 15 kho đo được.
       Nhãn do trợ lý AI gán trước khi chạy.
     - Tiêu chí độc lập được nới so với mục 27: kho chỉ có tên trong danh sách ứng viên được giữ khi đã xác minh chưa
       từng được quét. Tiêu chí đổi trước mọi lượt chạy, sau khi thấy số advisory tăng 56 → 81. 6/15 kho chỉ có mặt nhờ
       tiêu chí này. Trên 9 kho theo tiêu chí cũ: phát hiện 8/9, Bandit bổ sung 2, quy tắc mục 23 không ổn định.
     - Phát hiện ca đã biết: CodeQL riêng 0/15, Semgrep 10/15, Bandit 11/15, hợp ba công cụ 14/15. Bandit bổ sung 4 kho,
       đều ở nơi chuỗi SQL không đi vào `execute` của DB-API, nhưng thêm 628 mục rà ở 10 kho (426 ở một kho).
     - Phép gộp: 2 709 cảnh báo còn 1 716 đơn vị (−37 %), không mất cảnh báo nào của ca đúng. Quy tắc mục 23 cho "bật
       thường xuyên", nhưng đảo khi bỏ rucio. Khi bỏ tệp kiểm thử cho mọi công cụ (đo bổ sung), nó cho "chỉ khi rà sâu"
       và đảo khi bỏ DIRAC. Khuyến nghị: Bandit ở chế độ rà sâu. Xem
       [Chương 3 §3.3.10](thesis/chuong-3-thuc-nghiem.md).
     - Đối chiếu sau đo (20/11): trong cơ sở dữ liệu lượt quét cục bộ, sáu kho chỉ có mặt nhờ tiêu chí nới không có
       lượt nào trước đợt.
   - Hai chế độ quét CWE-89 Python (19–20/11, [mục 33](plans/multi-cwe.md)):
     - **Hồ sơ:**
       - quét thường `multi-cwe-v0.12` (CodeQL + Semgrep, mặc định);
       - rà sâu `multi-cwe-v0.13` (thêm Bandit, đọc từ JSON của Bandit);
       - bản rà sâu đã đo là `multi-cwe-v0.9`.
     - **Công cụ cho người dùng:** phép so sánh hai lượt cùng commit (`GET /scans/{id}/compare/{baseline}`) và CLI
       `tools/triage_cli.py`.
     - **Đợt kiểm chứng:**
       - 3 ca có nhãn và 6 kho chưa có nhãn, độc lập theo tiêu chí chặt; giao thức chốt 17:09:56Z;
       - 24/24 lượt kết thúc;
       - quét thường và rà sâu cùng phát hiện 2/3 ca;
       - rà sâu thêm 387 mục (erpnext 289) và gộp 47 cảnh báo Bandit vào mục cũ. Đây là cận dưới, vì datasette thiếu
         dữ liệu Bandit; với `multi-cwe-v0.13` là 447 và 96;
       - CodeQL không có cảnh báo CWE-89 Python nào.
     - **Gộp với mục 32:** quét thường phát hiện 12/18 ca, rà sâu 16/18; 1 015 mục thêm (cận dưới; 1 075 khi tính đủ datasette), 525 ở 4 kho có ca thêm.
     - **Bandit 1.9.4 viết SARIF lỗi** khi chuỗi SQL nhiều dòng, mất mọi cảnh báo của datasette.
       - `multi-cwe-v0.13` lấy JSON rồi tự chuyển sang SARIF.
       - Nghiệm thu: cùng cảnh báo và cùng mục với v0.9 ở 6 kho; datasette có đủ 110 cảnh báo, rà sâu thêm 60 mục và
         gộp vào 49 mục.
     - Xem [Chương 3 §3.3.11](thesis/chuong-3-thuc-nghiem.md).
   - Kiểm toán Bandit và CWE-78 Python trên 14 kho độc lập (20/11, [mục 34](plans/multi-cwe.md)):
     - **Kiểm toán:** 684 lượt Bandit của ứng dụng; 655 sạch. Không tệp bị bỏ qua nào chứa vị trí có nhãn, nên không
       số phát hiện hay mẫu số nào đổi. Số mục rà ở PraisonAI, gitsome và transformers là cận dưới.
     - **Hồ sơ `command-injection-v0.5`:** như v0.3, Bandit của bộ điều hợp chính đọc báo cáo JSON. Tệp bị bỏ qua làm
       lượt `partial`, kèm tên tệp.
     - **Đợt E9:** 14 ca ở 14 kho, độc lập theo tiêu chí chặt; giao thức chốt 03:11:19Z.
       - Phát hiện: quy trình đầy đủ 11/14, CodeQL riêng 3/14, Bandit 10/14, Semgrep 4/14. Thêm 8 ca ở 8 kho so với
         CodeQL, không mất ca nào; K1–K3 đạt.
       - Gộp 390 → 265 mục (phần lớn Bandit tự gộp). So với Bandit chạy riêng rồi gộp cùng cách (262 mục), quy trình
         thêm 1 ca.
       - Thẩm định gạn đúng 10/10 mục.
     - **Bước cải tiến (nối bộ chạy chung):** +2 ca trên dữ liệu phát triển. Tập dự trữ 5 kho không có ca mà một bước
       nối áp dụng được, nên lợi ích chưa kiểm được; không tích hợp.
     - **Bảng đối chứng năm nhóm:** Chương 3 §3.3.14.
     - **Lượt bị tắt gạn và gạn theo từng mục** ([mục 35](plans/multi-cwe.md)):
       - E9: 4/28 snapshot bị tắt gạn, nhưng 0 mục bị giữ vì vậy;
       - `command-injection-v0.6` (thử nghiệm) đạt ba tình huống kiểm thử;
       - trên 6 kho chọn theo cơ chế, gạn thêm 0 mục, nên chưa đủ dữ liệu để quyết định.
     - **Xếp ưu tiên danh sách rà theo bằng chứng** ([mục 36](plans/multi-cwe.md), `artifacts/ranking-eval/`):
       - hồ sơ thử nghiệm `multi-cwe-v0.14` là v0.13 với thứ tự `evidence-order-v1`. Thứ tự xét lần lượt đường dữ liệu do
         công cụ báo, cảnh báo trên lời gọi đã định vị, rồi số công cụ;
       - được đo một lần trên E7–E10 đã lưu, không quét lại;
       - CWE-89: ngang thứ tự theo mức nghiêm trọng (đối chứng chính; 1 kho tăng, 1 kho giảm), vượt thứ tự mã băm hiện
         tại ở 3 kho;
       - CWE-78: 1 kho tăng so với các mức ưu tiên hiện hành;
       - đẩy xuống 15/16 mục chỉ Bandit thấy;
       - kết luận: không tích hợp.
     - **Phép so sánh hai lượt lớn** ([mục 37](plans/multi-cwe.md), `artifacts/compare-perf/`):
       - nguyên nhân: thiếu phép nối làm truy vấn thành tích Descartes (cpython: 9 264 416 dòng, hết bộ nhớ);
       - sau khi sửa, cặp cpython mất 0,07–0,12 giây qua HTTP; kết quả mem0 giống từng byte;
       - có trang so sánh trong giao diện, truy được về SARIF gốc; Playwright toàn stack đạt;
       - thứ tự theo mức nghiêm trọng không đạt tiêu chí so với thứ tự hiện tại (1 kho), nên không đưa vào giao diện.
     - **Giảm khối lượng rà sâu CWE-89** ([mục 38](plans/multi-cwe.md), `artifacts/cwe89-deep-eval/`):
       - D1 còn ở v0.13. `multi-cwe-v0.15`/`v0.16` (thử nghiệm) cho thành viên CWE-89 phạm vi tệp riêng. Mục ở mã kiểm
         thử có trạng thái "ngoài phạm vi rà", được lưu và liệt kê theo tệp;
       - dữ liệu phát triển: rà sâu 2 391 → 1 671 mục, không vị trí có nhãn nào bị ảnh hưởng;
       - nguyên nhân chính của phần rà sâu thêm: tên định danh từ cấu hình ("chưa xác định");
       - `multi-cwe-v0.17` gộp cảnh báo B608 cùng điểm. Trên 7 kho NVD độc lập (33 vị trí), nó chỉ giảm ở 1 kho, nên giữ
         thử nghiệm. Phạm vi giảm ở 2 kho (hrms, calibre; hrms dựng trên Frappe như erpnext), không mất ca nào;
       - Bandit là công cụ duy nhất thấy 26/33 vị trí.
     - **CWE-79 JS/TS, luật ghép HTML không thoát** ([mục 39](plans/multi-cwe.md), `artifacts/cwe79-eval/xss-mechanism/`):
       - Cơ chế chọn: chuỗi HTML dựng bằng template literal hay `+` với giá trị không thoát. Đây là nhóm lớn nhất
         (17/49) trong các ca CodeQL và Semgrep cùng bỏ sót ở tập 60 ca. Điểm thiếu nằm ở thao tác ghi HTML.
       - Tám luật Semgrep, đo trên 46 ca GHSA npm mới, mỗi snapshot một lần:
         - CodeQL 0 ca, Semgrep 5 ca, luật mới 12 ca; cả 12 ca đều là ca hai công cụ chạy riêng cùng bỏ sót;
         - nhưng khoảng 223 mục rà thêm mỗi ca thêm, so với trần 20.
       - Không tích hợp. Điểm nghẽn:
         - luật ở điểm ghi không phân biệt được giá trị tin cậy, nên cần mô hình nguồn;
         - luật vẫn báo mã đã vá ở 7/12 ca.
     - **CWE-78 Python, thẩm định theo từng lý do** ([mục 40](plans/multi-cwe.md), `artifacts/cwe78-redesign/`):
       - **Hồ sơ:** `command-injection-v0.7` (thử nghiệm) = `v0.6` cộng sổ lý do và quy tắc G8 (danh sách đối số hằng). Sổ
         lý do có ở chi tiết mục, trên giao diện và trên từng kết quả SARIF.
       - **Tập kiểm:** 11 ca NVD mới, mỗi snapshot một lần, cùng commit, phạm vi tệp và nhãn cho mọi cấu hình.
       - **Phát hiện:** CodeQL 2 ca; Bandit, hợp ba công cụ và hai pipeline cùng 8 ca.
       - **Cảnh báo sai đã xác nhận:** CodeQL 0. `v0.7` gạn 34 mục, đều sai, nên danh sách rà còn 236/270 mục. Cận dưới
         còn lại (≥ 33, so với ≥ 67 ở `v0.5`) dựa trên 88/236 mục có nhãn. Sổ lý do không đổi quyết định nào trên tập
         này.
       - **Không đạt đồng thời hai mục tiêu.** Thiết kế sổ lý do được đề xuất cho nhóm tiếp theo; G8 giữ thử nghiệm, vì
         phụ thuộc giả định A1.
     - **CWE-22 Python, sổ lý do cho thẩm định có bằng chứng** ([mục 41](plans/multi-cwe.md), `artifacts/cwe22-ledger/`):
       - **Hồ sơ:** `path-traversal-v0.4` (thử nghiệm) = `v0.2` cộng sổ lý do theo từng luồng (sink, nguồn). Mỗi mục sổ
         ghi mã cảnh báo SARIF gốc; giao diện mở đúng kết quả đó trong `report.sarif`.
       - **Quyết định trùng `v0.2`:** 4 kho chạy lại (13 vị trí, 0 đổi), phát lại 3 094/3 094 vị trí của 245 lượt hoàn
         tất, SARIF đợt C 8/8. Kỳ vọng chốt trước so với giá trị đã lưu không đạt ở 6/3 114 vị trí: hàng tạo trước cột
         trạng thái gạn (`DEVIATIONS.md` D1).
       - **Giảm cảnh báo sai (của bước thẩm định `v0.2`):** kịch bản chính gạn 3/13 vị trí, đều sai, giữ 1/1 ca đúng có
         nhãn bổ sung; kịch bản thận trọng 0 sai đã xác nhận bị gạn. Đợt B (lịch sử): giữ 4/4 ca đúng.
       - **Ca hai luồng, một bị bác bỏ:** 0/172 vị trí nhiều nguồn trong dữ liệu thực; kiểm bằng dữ liệu tổng hợp và một
         đầu vào tổng hợp qua CodeQL thật.
       - **Kết luận:** sổ lý do bổ sung khả năng truy vết, không đổi quyết định. Đề xuất dùng cho mọi nhóm có quy tắc gạn.
     - **CWE-22 trên Python và JavaScript/TypeScript: sửa D6, sổ lý do cho G6, tập kiểm mới** ([mục 42](plans/multi-cwe.md),
       `artifacts/cwe22-completion/`):
       - **Hồ sơ (thử nghiệm):**
         - `path-traversal-v0.5` giữ mọi vị trí có luồng không gọi tên được;
         - `path-traversal-js-v0.4` ghi sổ lý do cho G6;
         - `multi-cwe-v0.18` = `v0.12` với hai thành viên này.
       - **Phát lại:** 0 quyết định đổi trên 3 135 vị trí Python và 269 đơn vị G6 đã lưu.
       - **Tập T:** 24 ca NVD mới (12 Python, 12 JavaScript/TypeScript), giao thức chốt 09:41:17Z. CodeQL có 5 ca và 19
         cảnh báo sai đã xác nhận. `v0.18` giữ 5/5 ca, không thêm ca nào, cũng 19 sai. G6 gạn 0 lần: truy vấn bằng
         chứng trả 0 kết quả ở 11 kho.
       - **Nhánh tiền tố chặt (X):** thêm 1 vị trí, 0 ca. Không tích hợp.
       - **Tập M** (10 kho chọn theo cơ chế G6, mẫu số riêng): G6 gạn 3 mục, đều sai, ở 2 kho.
       - **Không đạt hai mục tiêu.** Quyết định tích hợp `v0.18` cho chế độ quét chuẩn, vì truy vết; không tích hợp X.
         Mặc định của form đổi sang `multi-cwe-v0.18` từ 23/11.
     - **CWE-78 Python, chứng minh lệnh hằng rộng hơn và Joern làm nguồn kiểm thứ hai**
       ([plans/pipeline-v2.md](plans/pipeline-v2.md), `artifacts/cwe78-const-proof/`):
       - **Hướng thử trước và dừng:** nhóm rà trước theo luồng dữ liệu ở CWE-89 Python, 15 kho đã lưu
         (`artifacts/cwe89-seeded-spike/`): nguồn từ xa 0 mục; thêm tham số hàm thì 72 % danh sách, 64,5 mục mỗi
         ca so với trần 20.
       - **Hồ sơ:** `command-injection-v0.8` (thử nghiệm) = `v0.7` cộng quy tắc G9. Hệ thống chứng minh lệnh chỉ
         gồm hằng (`const-origin-v1`); Joern v4.0.690 xác nhận cùng lời gọi trên đồ thị mã của riêng nó; thiếu một
         trong hai thì mục được giữ. Joern là thành phần tùy chọn của image worker.
       - **Dữ liệu phát triển, không chạy lại nhánh nào:** trên 11 kho NVD, G9 gạn 59 mục (30 mục mới so với
         `v0.7`; danh sách rà 236 → 206); trên 14 kho của đợt 20/11, 32 mục (27 mục mới so với `v0.5`;
         17 mục trong đó G8 của `v0.7` cũng gạn được, nên phần riêng của G9 khoảng 10 mục). Không ứng
         viên đúng hay ở vị trí ca nào bị chứng minh (0/31, 0/17). Joern: 25/25 snapshot, xác nhận 91/110 mục gạn
         được và 0/44 ứng viên đúng hay ở vị trí ca.
       - **Các số trên là dữ liệu phát triển;** phần phát hiện thêm vẫn đến từ Bandit; phần lớn mục bị gạn cần giả
         định A1; nhãn do AI gán.
       - **Nghiệm thu:** Joern thật trong image worker và ba lượt quét tổng hợp trên stack đầy đủ
         (kế hoạch mục 6).
     - **CWE-78 Python, tập kiểm thứ hai** (`artifacts/cwe78-heldout2/`, giao thức chốt 11:10:05Z ngày 24/11):
       - **Nguồn:** bộ lọc `cweId` của NVD không trả về bản ghi mà nhãn CWE-78/77 do bên báo cáo gắn. Bốn tầng nguồn
         chưa dùng được xét hết: 224 kho chưa từng đụng tới, 23 kho có bản vá Python, 11 ca.
       - **Cấu hình:** CodeQL, Semgrep, Bandit chạy riêng, hợp ba công cụ, `command-injection-v0.7` và `v0.8`; 55
         lượt, đều hoàn tất.
       - **Phát hiện:** CodeQL 2 ca, Semgrep 6, Bandit 10, pipeline 10. Một ca mọi cấu hình bỏ sót.
       - **Thẩm định:** 235 ứng viên; `v0.7` gạn 33, `v0.8` gạn 38; cả 38 mục có nhãn sai của hai tác tử gán nhãn;
         không mất ca; không mục nào ở vị trí có nhãn. Phần riêng của G9: 5 mục ở 4 kho.
       - **Theo tiêu chí đã chốt:** M1–M4 đạt (thước đo trước–sau), D1–D3 đạt, K3 (so với CodeQL) không đạt.
         `v0.7` một mình cũng đạt M1–M4. 33/38 mục bị gạn cần giả định A1; bỏ A1 còn 2 kho, vừa đúng ngưỡng.
       - **Giới hạn:** 11 ca; nhãn do AI gán và người gán nhãn không mù hoàn toàn với bối cảnh của dự án; phần phát
         hiện thêm đến từ Bandit; không có lượt chạy dở hay Joern lỗi trong tập này.
       - **Tích hợp (quyết định của chủ đề án, 24/11):** `v0.7` là thành viên CWE-78 của chế độ quét thường
         `multi-cwe-v0.19`, `v0.8` của chế độ rà sâu `multi-cwe-v0.20` (hai chế độ từ 24/11 tới 25/11). Mặc định của API
         không đổi.
         Trên dữ liệu phát triển hai hồ sơ ghép cho đúng quyết định của hồ sơ đơn; chúng được đo một lần trên tập kiểm
         thứ ba, ở dưới ([plans/pipeline-v2.md](plans/pipeline-v2.md), mục 11).
       - **Hướng mở rộng:** phạm vi rà cho mã kiểm thử (việc A, đã xây ngày 25/11 ở dạng thử nghiệm), điểm thực thi do dự
         án định nghĩa (7/36 ca của ba tập đã dùng bị cả ba công cụ bỏ sót) và quy tắc gạn mới (chưa xây); mục 12–13 của
         kế hoạch đó.
       - **Cách đọc hai yêu cầu (chủ đề án, 24/11):** so từng công cụ một. Trên hai tập chưa thấy đã chấm: bằng Bandit
         về số ca và ít cảnh báo sai đã xác nhận hơn (33 so với 67; 25 so với 62); nhiều ca hơn Semgrep và CodeQL, đổi lại
         nhiều mục phải rà hơn. Đây là đọc lại số đã có, không phải phép đo mới; phép so với Bandit là kết quả trước–sau
         dưới tên khác, 33/38 mục bị gạn cần giả định A1, nhãn do AI gán (Chương 3 §3.3.23).
       - **Việc A:** `command-injection-v0.9`/`v0.10` và `multi-cwe-v0.21`/`v0.22`: mục CWE-78 Python còn rà ở mã kiểm
         thử ra khỏi danh sách rà, vẫn được lưu và đếm riêng. Nghiệm thu trên dữ liệu phát triển: 14 lượt quét,
         64 phép kiểm đạt. Lúc đó hai chế độ của form không đổi.
       - **Tập kiểm thứ ba** (`artifacts/cwe78-heldout3/`, giao thức băm 19:50:25Z ngày 24/11): 173 kho xét hết, 1 ca, 7
         kho được quét bằng CodeQL, Semgrep, Bandit và bốn hồ sơ ghép `multi-cwe-v0.19` đến `v0.22`.
         - Phát hiện: chưa đủ dữ liệu; ca duy nhất không được công cụ hay danh sách nào tìm thấy.
         - Phạm vi rà: 147 → 66 mục (quét thường), 121 → 64 mục (rà sâu); 13 mục bị đưa ra có nhãn sai, 0 đúng,
           67 chưa gán nhãn; hồ sơ có phạm vi cho đúng kết quả của hồ sơ gốc.
         - Thẩm định trong hồ sơ ghép: gạn 9 và 35 mục, không mục nào có nhãn đúng.
         - Khuyến nghị theo quy tắc chốt trước: đủ điều kiện đổi. "Không mất ca" chỉ đạt theo nghĩa rỗng; nhãn do AI gán;
           kho có nhiều mục ngoài phạm vi nhất chạy dở ở CodeQL và bước bằng chứng Semgrep; sau khi bỏ cùng tệp, hồ sơ
           quét thường có phạm vi so với Bandit là 5 so với 9 nhãn sai, chưa đủ dữ liệu.
         - Nguồn Python độc lập đã biết đã hết.
       - **Đổi chế độ (quyết định của chủ đề án, 25/11):** chế độ quét thường là `multi-cwe-v0.21` (mặc định của
         form), chế độ rà sâu là `multi-cwe-v0.22`; `multi-cwe-v0.19` và `v0.20` còn trong form với nhãn "bản trước
         25/11". Mặc định của API không đổi. Phạm vi rà là quyết định theo tệp, không phải bằng chứng rằng cảnh báo
         sai; mục ngoài phạm vi vẫn được lưu và đếm riêng; "không mất ca" trên tập kiểm thứ ba chỉ đạt theo nghĩa
         rỗng ([plans/pipeline-v2.md](plans/pipeline-v2.md), mục 15).
       - **Mở rộng trên năm nhóm (25/11, dữ liệu phát triển):** ba cổng chốt trước, tính từ đầu ra đã lưu và một
         nhánh mới trên 60 bản đã lưu (`artifacts/multi-family/`). Cả ba không đạt: phạm vi rà chỉ có tác dụng rõ ở
         CWE-78 và CWE-89 Python; công cụ bắt mẫu thứ hai ở CWE-79 và CWE-918 tốn 43–562 mục cho mỗi ca thêm, kể cả
         khi bỏ mã kiểm thử hay chọn luật theo siêu dữ liệu; mô hình đe dọa `local` của CodeQL thêm 995 mục mà không
         ô nào dưới 20 mục cho mỗi ca. Chỉ ghép thêm hai hồ sơ thử nghiệm `multi-cwe-v0.23`/`v0.24` (phạm vi rà ở
         cả CWE-78 và CWE-89 Python). Giả thuyết còn lại, chưa thử: nguồn có mục tiêu hẹp (đối số của công cụ MCP)
         cho các nhóm ngoài CWE-918 ([plans/pipeline-v2.md](plans/pipeline-v2.md), mục 16).
       - **Mô hình mở đề xuất nguồn (25/11, dữ liệu phát triển, ngoài ứng dụng):** theo quyết định của chủ đề án, thử
         một LLM mã nguồn mở chạy cục bộ ở vai trò đề xuất nguồn cho CodeQL (tham số điểm vào), CodeQL vẫn chứng
         minh. Cổng thứ tư chốt trước; `qwen2.5-coder:14b` và `gpt-oss:20b` trên 43 ca. Không mô hình nào qua cổng
         nhiều nhóm: cả hai chỉ đạt ở CWE-918 Python; `gpt-oss:20b` ở CWE-22 JS/TS không qua điều kiện ổn định.
         Không tích hợp gì vào ứng dụng ([plans/pipeline-v2.md](plans/pipeline-v2.md), mục 17).
       - **Cổng cho bước gạn CWE-89 Python (25/11, dữ liệu phát triển, ngoài ứng dụng):** bộ chứng minh "văn bản SQL
         không chứa dữ liệu" (`sql-value-proof-v1`) trên đầu ra đã lưu. Lý do `values_not_data` qua cổng chốt trước:
         46/46 mục đã đọc là cảnh báo sai, không mục nào trúng ca đúng; phần chứng minh được là 5,9 % và 2,4 % danh
         sách rà sâu ở hai khối, và chỉ có ở chế độ rà sâu (mục chỉ Bandit báo)
         ([plans/pipeline-v2.md](plans/pipeline-v2.md), mục 18).
       - **Quy tắc G10 đã xây (25/11, thử nghiệm):** `multi-cwe-v0.25` là chế độ rà sâu có thêm bước gạn cho CWE-89
         Python: hệ thống chứng minh văn bản SQL không nhận dữ liệu, một gói truy vấn CodeQL xác nhận đúng biểu thức
         đó. Nghiệm thu trên stack thật bằng hai kho phát triển (DIRAC 10/10 phép kiểm, 37 mục; erpnext 5/5, 57 mục),
         các mục bị gạn trong phạm vi rà đúng như dự đoán.
         Chưa đo trên dữ liệu mới; hai nguồn advisory đã biết không còn ca có nhãn mới cho CWE-89 Python
         ([plans/pipeline-v2.md](plans/pipeline-v2.md), mục 19).
     - Xem [Chương 3 §3.3.12–3.3.27](thesis/chuong-3-thuc-nghiem.md).
   - Còn lại: đánh giá trên `pairs-v1` (chưa quét; điều kiện chặn và bộ chấm ở
     [pairs-v1/README.md](../experiments/evaluation/pairs-v1/README.md)), nhãn âm tính trên mã
     thật, gói bằng chứng cho JS/TS, bộ định vị lời gọi JavaScript, phiếu rà soát, hiển thị bảng bằng chứng
     CWE-22, đối chứng SonarQube cho CWE-79, CWE-79 cho Python, CWE-918 cho kho vượt giới hạn của ứng dụng
     và một công cụ thứ hai cho SSRF, đánh giá với người dùng.
     Hồ sơ đề án và bảng tiêu chí:
     [thesis/README.md](thesis/README.md).
7. **Tập held-out CWE-78** (16 cặp): đã mở một lần ngày 15/11 cho profile `command-injection-v0.3` theo Amendment 08. Hợp mọi nguồn báo 9/9 vị trí lỗi đã biết, 0 bị gạn; không còn dùng được cho phiên bản sau. Tập giữ lại H2 (40 advisory npm) đã dùng một lần ngày 17/11 cho `command-injection-v0.4`; cũng không còn dùng được. Tập giữ lại CWE-22 JS/TS (25 ca npm) đã dùng một lần ngày 18/11 cho `multi-cwe-v0.7`; phần dự trữ (20 kho) và phần đánh giá của nguồn chủ đề `multer` (30 kho) đã dùng một lần cùng ngày cho G6 (`multi-cwe-v0.9`). Cả ba không còn dùng được cho phiên bản sau. Đợt CWE-78 Python (E9, 14 kho `pip`) và tập dự trữ E10 (5 kho, advisory chưa rà soát) đã dùng một lần ngày 20/11, cũng không còn dùng được.
8. **Script bị khóa trên Windows:** code chưa khóa đã được sửa để đọc/ghi UTF-8 (27/10), nhưng
   các script bị khóa vẫn dùng bảng mã mặc định. Trên Windows phải chạy chúng với `PYTHONUTF8=1`.

## 6. Quy tắc bất biến

- Không thực thi source của dự án được quét, không cài dependency của nó, không chạy exploit.
- **Giới hạn archive:** 50 MiB tải về, 200 MiB giải nén, 20.000 mục. Từ chối path traversal
  và symlink trỏ ra ngoài gốc.
- **Phiên bản đã ghim:** Semgrep 1.178.0; CodeQL 2.27.1; `python-all` 7.2.6;
  `python-queries` 1.8.11; `javascript-queries` 2.4.6 ([tools/pins.env](../tools/pins.env)).
  Luôn dùng `--rerun` khi thay thư viện truy vấn.
- **Khóa trước khi chạy:** giao thức, mẫu, query và evaluator được khóa trước khi quét.
  Không sửa file đã khóa; mọi thay đổi phải tạo phiên bản và khóa mới kèm lý do.
- **Giữ thất bại:** lỗi tải, lỗi quét và kết quả bất lợi được giữ nguyên, không thay mẫu.
- **Dữ liệu đã xem là dữ liệu phát triển.** Nhãn tách khỏi đầu vào scanner. Đánh giá độc lập
  phải dùng dữ liệu chọn và khóa trước khi quét.

## 7. Quy ước tài liệu

- **Tài liệu sống**, phải phản ánh trạng thái hiện tại:
  - [README.md](../README.md), [docs/](.) và [experiments/README.md](../experiments/README.md);
  - các hướng dẫn `AGENTS.md`;
  - các tệp trạng thái chưa khóa như [closeout/STATUS.md](../experiments/wave-c/closeout/STATUS.md).
- **Tài liệu khóa:** tài liệu có SHA-256 nằm trong một manifest khóa (`*.sha256` hoặc profile
  scan). Không sửa, không đổi tên. Danh sách và cách kiểm tra nằm trong
  [experiments/README.md](../experiments/README.md#tài-liệu-bị-khóa).
- **Hồ sơ lịch sử:** báo cáo, amendment và nhật ký có ngày. Giữ nguyên nội dung; trạng thái
  mới chỉ cập nhật ở tài liệu sống.
- **Ngôn ngữ:**
  - Tiếng Việt: tài liệu tổng quan và nghiên cứu.
  - Tiếng Anh: hướng dẫn cho agent (`AGENTS.md`) và README nằm cạnh mã.
  - Hồ sơ lịch sử giữ nguyên ngôn ngữ gốc.
- [SECURITY_TRIAGE_AGENT_HANDOFF_2026-10-20.md](../SECURITY_TRIAGE_AGENT_HANDOFF_2026-10-20.md)
  ở thư mục gốc là ảnh chụp ngày 20/10, đã bị khóa bởi đợt C. Trạng thái hiện tại xem ở tài liệu này.
