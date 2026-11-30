# Hồ sơ đề án

Đề án thạc sĩ định hướng ứng dụng **"Xây dựng quy trình sàng lọc và thẩm định cảnh báo lỗ hổng
kết hợp Semgrep và CodeQL"**. Thư mục này chứa bản thảo ba chương, bảng đối chiếu với đề cương và
những gì cần để trình diễn.

- **Cập nhật:** 2026-11-17, nhánh `feat/multi-cwe-p2a`, đã push tới `4308d21`.
- **Mã đã kiểm thử của mốc mở rộng `multi-cwe-v0.6`:** commit `aa53444`.
- **CI:** chưa chạy trên nhánh này, vì workflow chỉ chạy ở `main` và pull request (xem
  [commitments.md](commitments.md)).
- Phần CWE-78 và CWE-22 được làm trên nhánh `feat/cwe22-triage`, ngày 14–15/11.

| Tài liệu | Dùng cho |
|---|---|
| [chuong-1-tong-quan.md](chuong-1-tong-quan.md) | Chương 1, đúng đề mục 1.1–1.5 của đề cương; trích dẫn đã đối chiếu với nguồn |
| [chuong-2-thiet-ke.md](chuong-2-thiet-ke.md) | Chương 2, đúng đề mục 2.1–2.6; giải trình điều chỉnh so với đề cương |
| [chuong-3-thuc-nghiem.md](chuong-3-thuc-nghiem.md) | Chương 3, đúng đề mục 3.1–3.5, thêm 3.2.4 và 3.3.4 cho phần mở rộng. Số liệu CWE-78, CWE-22 và CWE-918 tái lập được từ tệp trong repo; số liệu CWE-89, CWE-79 và nghiệm thu năm nhóm được tính lại từ bản chép tệp kết quả ở [multi-cwe-extension/](../../experiments/evaluation/multi-cwe-extension/README.md) |
| [ket-luan.md](ket-luan.md) | Phần Kết luận |
| [tai-lieu-tham-khao.md](tai-lieu-tham-khao.md) | Danh mục tài liệu tham khảo đã sửa theo nguồn; giữ số thứ tự của đề cương |
| [commitments.md](commitments.md) | Đối chiếu từng cam kết của đề cương với hiện trạng và minh chứng |
| [chapter-2-notes.md](chapter-2-notes.md), [chapter-3-results.md](chapter-3-results.md) | Ghi chú nguồn cho Chương 2 và 3: căn cứ mã nguồn, bảng số liệu chi tiết trên dữ liệu phát triển |
| [../demo/README.md](../demo/README.md) | Ảnh và kịch bản trình diễn trên ứng dụng chạy thật |
| [PROGRESS.md](PROGRESS.md) | Việc đã làm và bước tiếp theo, để tiếp tục khi gián đoạn |
| [../../profiles/command-injection-v0.3/PRIORITY_V0_3.md](../../profiles/command-injection-v0.3/PRIORITY_V0_3.md) | Đặc tả phiên bản 0.3: phạm vi tệp của Semgrep, bộ định vị v1, quy tắc gạn G4 |

Ba chương và phần Kết luận là văn bản đầy đủ theo đề mục của đề cương, viết bằng Markdown. Việc
còn lại để thành quyển nộp là của chủ đề án: duyệt nội dung, chuyển sang mẫu trình bày của
Học viện, và sửa danh mục tài liệu tham khảo theo bảng đối chiếu ở cuối Chương 1 (đề cương ghi
sai tác giả của [1], [6], [8]; không tìm thấy bài [9]).

## Quy trình đã cài đặt

**Phát hiện rộng → chuẩn hóa và gộp cảnh báo trùng → thẩm định và gạn cảnh báo sai → báo cáo
trước–sau.**

- CWE-78 (JavaScript/TypeScript và Python) là kịch bản đánh giá chính.
- CWE-22 trên Python minh họa thẩm định bằng bằng chứng; trên JavaScript/TypeScript có quy tắc gạn G6 từ
  `multi-cwe-v0.9` (trước đó chỉ phát hiện và giữ).
- Hệ thống bao phủ năm mã CWE (78, 22, 89, 79, 918). Hồ sơ ghép `multi-cwe-v0.9` là lựa chọn chính: năm nhóm,
  CWE-22 một nhóm với một thành viên cho mỗi ngôn ngữ, quy tắc gạn G6 cho CWE-22 JavaScript/TypeScript;
  `multi-cwe-v0.8` là cùng lượt quét không có G6. `multi-cwe-v0.7` là phiên bản đã đo trên tập giữ
  lại; nó từng tách CWE-22 thành hai mục theo ngôn ngữ.
- Hồ sơ ghép `multi-cwe-v0.6` là mốc trình diễn khả năng mở rộng lên năm nhóm lỗi trong một lượt quét:
  - CWE-89 có thêm gộp;
  - CWE-79 và CWE-918 chỉ phát hiện để người dùng rà.
- Mỗi nhóm có gì: [commitments.md §1](commitments.md#1-bốn-bước-của-đề-cương-trên-năm-nhóm-lỗi).
- Hai kịch bản bảo vệ, đã chạy qua ngày 17/11: [../demo/README.md](../demo/README.md#defence-scenarios-2026-11-17).

## Chạy và trình diễn

```bash
# 1. Dựng toàn bộ ứng dụng (lần đầu tải CodeQL, Node.js, Bandit, ESLint theo phiên bản ghim)
docker compose up --build -d --wait --wait-timeout 900

# 2. Mở http://localhost:5173, tạo dự án, tạo lượt quét với profile
#    "CWE-78 · Command injection (thêm Bandit, ESLint)" cho nguồn GitHub:
#    owner OWASP-Benchmark, repo BenchmarkPython,
#    commit f1291485808b66e20ddb6b01b10dc71b3df8c8ba
#    (khoảng 1–3 phút; đây là dữ liệu phát triển)

# 3. Trên trang lượt quét: bấm "Đã gạn" để xem ứng viên bị gạn và mở lại cảnh báo gốc;
#    cuộn tới "Báo cáo trước–sau"; tải báo cáo JSON và SARIF hợp nhất.

# 4. Dựng lại các bảng của Chương 3 từ báo cáo đã lưu (không cần stack)
python experiments/evaluation/before_after.py \
  experiments/evaluation/inputs/owasp-benchmarkpython-v0.2 \
  --labels experiments/labels/owasp-python-cwe78-expectations.json
python experiments/evaluation/independent-secbench/configurations.py \
  experiments/evaluation/independent-secbench/labels.json \
  experiments/evaluation/independent-secbench/inputs
python experiments/evaluation/independent-secbench/configurations.py \
  experiments/evaluation/independent-python/labels.json \
  experiments/evaluation/independent-python/inputs
```

Kịch bản trình diễn tự động và ảnh chụp: [../demo/README.md](../demo/README.md).
Kiểm tra mã: xem [../../README.md](../../README.md#kiểm-tra) và kết quả đã ghi ở
[../validation.md](../validation.md).

## Bảng tiêu chí

Chỉ đánh dấu **Đạt** khi có đầu ra đã kiểm chứng trong repo. Cột trạng thái ghi rõ phạm vi dữ
liệu: *phát triển* là dữ liệu đã xem khi xây dựng quy trình; *độc lập* là mã chưa từng quét hay
đọc, có giao thức và nhãn băm trước khi quét.

| Tiêu chí | Trạng thái | Minh chứng |
|---|---|---|
| Đối chiếu đề cương, lập bảng cam kết | Đạt | [commitments.md](commitments.md) |
| Giữ tên đề tài và bố cục ba chương; có văn bản ba chương | Đạt: văn bản đầy đủ mọi đề mục, trích dẫn đã đối chiếu. Chưa chuyển sang mẫu trình bày của Học viện | [chuong-1](chuong-1-tong-quan.md), [chuong-2](chuong-2-thiet-ke.md), [chuong-3](chuong-3-thuc-nghiem.md), [ket-luan](ket-luan.md) |
| Giải trình trong Chương 2 việc bổ sung nguồn ứng viên ngoài Semgrep | Đạt | [chuong-2 §2.2](chuong-2-thiet-ke.md#22-thiết-kế-tổng-thể-quy-trình-phân-tích-nhiều-bước), [§2.4.1](chuong-2-thiet-ke.md#241-nguyên-tắc-thẩm-định-có-trọng-tâm) |
| Tập ứng viên là hợp Semgrep và CodeQL trên cùng phiên bản mã, tái dùng SARIF | Đạt | [pipeline.py](../../backend/app/scanners/pipeline.py), [sarif.py](../../backend/app/scanners/sarif.py); 97 báo cáo đã lưu của lượt quét thật |
| Gộp cảnh báo cùng một vấn đề, giữ nguồn gốc; ca chưa chắc chắn giữ riêng | Đạt, kèm một khiếm khuyết đã đo: trên dữ liệu độc lập, 4/43 cảnh báo đúng dòng lỗi không gộp được vào lời gọi và nằm ở hàng U | [adjudicate.py](../../backend/app/triage/adjudicate.py), [test_adjudicate.py](../../backend/tests/triage/test_adjudicate.py); OWASP: 51 cảnh báo → 20 ứng viên; [posthoc-missed.json](../../experiments/evaluation/independent-secbench/results/posthoc-missed.json) |
| Đo đóng góp riêng của từng nguồn | Đạt (phát triển và độc lập) | Cột "chỉ công cụ này báo" của báo cáo; độc lập: 3 vị trí chỉ CodeQL báo, 3 vị trí chỉ ESLint báo ([chuong-3 §3.3.2](chuong-3-thuc-nghiem.md#332-mức-giảm-cảnh-báo-sai-theo-đối-chiếu)) |
| Chọn công cụ mã nguồn mở để gạn, thử trên dữ liệu phát triển, ghi tên/phiên bản/bằng chứng/điều kiện/chi phí | Đạt (phát triển). Trên mã chưa từng xem, quy tắc dùng Semgrep (G3) chưa gạn ứng viên nào; quy tắc dùng Bandit (G2) gạn 19 | Semgrep CE 1.178.0 (LGPL-2.1), luật nhánh chết, quy tắc G3: gạn 1/7 cảnh báo sai, 0/13 lỗi thật; 13/13 ca kiểm tra với Semgrep thật. Bảng so các phương án: [chuong-3 §3.3.2(b)](chuong-3-thuc-nghiem.md#332-mức-giảm-cảnh-báo-sai-theo-đối-chiếu). Bằng chứng CodeQL (bộ máy không mã nguồn mở) là lớp thứ hai, báo cáo tách riêng |
| Chỉ gạn khi có căn cứ cụ thể; thiếu bằng chứng, mâu thuẫn, chạy dở thì giữ | Đạt | 10 mã lý do giữ, kiểm thử trong [test_adjudicate.py](../../backend/tests/triage/test_adjudicate.py), [test_api.py](../../backend/tests/workflows/scans/test_api.py). Độc lập: 4 lỗi thật Python được truy vấn bằng chứng xét và giữ lại |
| Lưu bản gốc và lý do gạn; đếm riêng cảnh báo chỉ hạ ưu tiên | Đạt | `disposition`, bản ghi `adjudication`, cột "demoted" của báo cáo |
| So sánh Semgrep riêng, CodeQL riêng, tập hợp đã khử trùng, tập sau gạn trên cùng phiên bản mã và đơn vị đếm | Đạt: đủ nhãn trên dữ liệu phát triển (CWE-78 Python) và trên 210 vị trí độc lập có hai loại nhãn (lượt quét lại sau khi sửa lỗi); chỉ nhãn dương tính trên 43 vị trí JS và 7 vị trí Python độc lập còn lại | [owasp-benchmarkpython-v0.2.json](../../experiments/evaluation/results/owasp-benchmarkpython-v0.2.json); [independent-secbench/results](../../experiments/evaluation/independent-secbench/results/configurations.json); [independent-python/results](../../experiments/evaluation/independent-python/results/configurations.json) |
| Đo lỗi đúng, bỏ sót, sai gạn đúng, đúng gạn nhầm, chưa xác định bị gạn, thời gian | Đạt | [chuong-3 §3.3](chuong-3-thuc-nghiem.md#33-các-chỉ-số-đánh-giá). Lỗi đúng bị gạn nhầm: 0/13 (phát triển), 0/7 Python và 0/37 JS (độc lập) |
| Precision, recall, F1 khi đủ nhãn | Đạt trên dữ liệu phát triển (bảng a). Trên dữ liệu độc lập: **đạt ngoài kết quả đã đăng ký** — lượt quét đã đăng ký của đợt 4 thất bại vì lỗi của nguyên mẫu; số liệu lấy từ lượt quét lại sau khi sửa (hợp mọi nguồn: P 0,66, R 0,71, F1 0,69; Semgrep riêng 0,88/0,36/0,51; CodeQL riêng 1,00/0,15/0,26). Chưa có trên mã ứng dụng thật | Bảng (a) và (f) của [chuong-3 §3.3.2](chuong-3-thuc-nghiem.md#332-mức-giảm-cảnh-báo-sai-theo-đối-chiếu); [DEVIATIONS.md](../../experiments/evaluation/independent-labeled/DEVIATIONS.md) |
| Chốt tiêu chí lọc trước khi chấm; ghi tập phát triển, nguồn nhãn, giới hạn | Đạt, kèm giới hạn: tiêu chí được thiết kế khi đã biết benchmark; năm đợt độc lập được đăng ký bằng mã băm cục bộ và chỉ commit sau khi quét; riêng tập giữ lại `pairs-v1` có cấu hình được commit trước khi quét | [experiments/evaluation/README.md](../../experiments/evaluation/README.md); năm tệp `PREREGISTRATION.json`; sai lệch được ghi ở hai tệp `DEVIATIONS.md` ([đợt 2–3](../../experiments/evaluation/independent-secbench/DEVIATIONS.md), [đợt 4](../../experiments/evaluation/independent-labeled/DEVIATIONS.md)) |
| Kiểm tra trên mã chưa từng xem | Đạt, phạm vi: 79 nguồn (52 package npm có CVE thật, 6 ứng dụng luyện tập, 1 kho mã minh họa có hai loại nhãn, 20 công cụ dòng lệnh Python không có nhãn) | JS: 32/43 vị trí ở lượt quét hoàn tất được báo (CodeQL riêng 27, Semgrep riêng 12). Python: 7/7. Mã minh họa: 96/135 vị trí có lỗi. Không vị trí nào bị gạn. [independent-labeled/](../../experiments/evaluation/independent-labeled/PROTOCOL.md), [independent/](../../experiments/evaluation/independent/PROTOCOL.md), [independent-secbench/](../../experiments/evaluation/independent-secbench/PROTOCOL.md), [independent-python/](../../experiments/evaluation/independent-python/PROTOCOL.md) |
| Đánh giá trên tập giữ lại `pairs-v1` | **Đạt**, phạm vi: 16 cặp, 9 vị trí lỗi đã biết, chỉ nhãn dương tính; phiên bản 0.3 đóng băng trước khi quét | Hợp mọi nguồn báo 7/7 vị trí ở lượt quét hoàn tất (CodeQL riêng 6, Semgrep riêng 3), 9/9 tính cả lượt chạy dở; 0 bị gạn; 6/7 ở P1+P2. Cả 16 nguồn đúng byte đã khóa. [result.json](../../experiments/evaluation/pairs-v1/held_out/result.json), [Amendment 08](../../experiments/amendments/AMENDMENT_08_HELD_OUT_WITH_V0_3.md), [HELD_OUT_GATE.json](../../experiments/evaluation/pairs-v1/HELD_OUT_GATE.json). Tập phát triển (v0.2): 21/22, [result.json](../../experiments/evaluation/pairs-v1/development/result.json) |
| Báo cáo cả kết quả ngang hoặc kém đối chứng | Đạt | F1 sau gạn 0,84 so với CodeQL riêng 0,85; G2 gạn 0 ca; trên I1–I4 bước gạn không gạn gì (ở I4 vì lượt quét chạy dở); trên I5 chỉ quy tắc lệnh hằng gạn 19/145 ứng viên; 11/43 lỗ hổng thật không được báo; độ chính xác của hợp các nguồn (0,66) thấp hơn Semgrep và CodeQL chạy riêng; nhóm rà trước chỉ chứa 37/135 vị trí có lỗi của đợt 4; 3 lượt quét hỏng vì hai lỗi của nguyên mẫu |
| CWE-22 báo riêng làm minh họa | Đạt | [chuong-3 §3.3.2(h)](chuong-3-thuc-nghiem.md#332-mức-giảm-cảnh-báo-sai-theo-đối-chiếu) |
| Trình diễn trên ứng dụng chạy thật: ca một công cụ báo được giữ, ca trùng được gộp, ca sai được gạn có lý do, mở lại bản gốc, xuất báo cáo | Đạt | [adjudication-demo.mjs](../demo/adjudication-demo.mjs) chạy qua trên stack thật; ảnh trong [../demo/](../demo/README.md) |
| Bảng đối chứng tái lập được | Đạt | [test_evaluation.py](../../experiments/tests/test_evaluation.py) dựng lại mọi tệp kết quả từ báo cáo đã lưu và kiểm mã băm của 97 thư mục báo cáo |
| Tự kiểm thử, sửa lỗi và chạy lại | Đạt | Hai lỗi làm hỏng lượt quét, đều do dữ liệu độc lập làm lộ: tệp có `\r\n` (JavaScript) và tệp Python sai cú pháp. Cả hai đã sửa, có kiểm thử hồi quy, và nguồn bị lỗi được quét lại ([đợt 2](../../experiments/evaluation/independent-secbench/posthoc-after-fix/result.json), [đợt 4](../../experiments/evaluation/independent-labeled/results/posthoc-after-fix.json)) |
| Bước gạn hành động trên mã chưa từng xem, ở lượt quét hoàn tất | Đạt cho quy tắc G2; chưa đạt cho G1 và G3 | Đợt 5: 18/20 lượt hoàn tất, 19/145 ứng viên bị gạn. Phép kiểm độc lập đã đăng ký: 17 lệnh hằng, 2 bị đánh "không hằng"; đọc lại sau đó cho thấy cả hai là lệnh hằng bọc trong `int()`/`bool()`. [READING.md](../../experiments/evaluation/independent-filter/READING.md) |
| Hướng dẫn chạy; ghi chú Chương 2–3 | Đạt | Tài liệu trong thư mục này |

## Giai đoạn JavaScript/TypeScript (phiên bản 0.3, ngày 2026-11-15)

Toàn bộ là dữ liệu phát triển; chi tiết ở [READING.md](../../experiments/evaluation/js-matching-v0.3/READING.md).

| Tiêu chí | Trạng thái | Minh chứng |
|---|---|---|
| Tìm nguyên nhân bốn ca ghép hụt từ đầu ra đã lưu | Đạt | Hai ca do Semgrep bỏ qua `build/`, hai ca do luật định vị thiếu bí danh hai bước; không ca nào do bước chuẩn hóa hay đối sánh. [READING.md §1](../../experiments/evaluation/js-matching-v0.3/READING.md) |
| Sửa nguyên nhân khái quát được | Đạt | Phạm vi tệp do worker quyết định; bộ định vị v1 là tập cha của v0. [PRIORITY_V0_3.md](../../profiles/command-injection-v0.3/PRIORITY_V0_3.md) |
| Kiểm thử ca phải ghép và ca hai lời gọi gần nhau phải giữ riêng | Đạt | Semgrep thật: 19/19 ca định vị; [test_javascript_matching.py](../../backend/tests/triage/test_javascript_matching.py); backend 483 test đạt |
| Giữ riêng và ghi lý do khi thiếu căn cứ | Đạt | 14 cảnh báo vẫn ở hàng U, bốn nhóm lý do. [READING.md §4](../../experiments/evaluation/js-matching-v0.3/READING.md) |
| Đo riêng số ca ghép đúng được cải thiện và số ca ghép nhầm | Đạt (dữ liệu phát triển) | 84 nguồn: hàng U 37 → 14 ứng viên; 23 cảnh báo gộp thêm; 0 ghép nhầm; 0 mất ghép. [compare.json](../../experiments/evaluation/js-matching-v0.3/results/compare.json) |
| Chọn một nhóm cảnh báo sai hẹp cho JS/TS và xác định công cụ có đủ bằng chứng không | Đạt | Nhóm lệnh hằng; Semgrep CE đủ bằng chứng: 20/20 ca tổng hợp (6 hằng, 14 không hằng) |
| Tích hợp điều kiện gạn vào cấu hình mới, giữ đường dẫn về cảnh báo gốc và lý do | Đạt | Quy tắc G4 trong profile `command-injection-v0.3`; bản ghi thẩm định có luật bằng chứng, vùng mã lời gọi, mã băm tệp luật |
| Im lặng của công cụ hoặc việc ghép được không đủ để gạn | Đạt | G4 đòi bằng chứng đúng vùng mã lời gọi và không có công cụ nào khẳng định luồng; 7 ca phải giữ trong kiểm thử |
| Báo riêng số cảnh báo sai gạn đúng, cảnh báo đúng gạn nhầm, ca chưa đủ căn cứ | Đạt, với nhãn đối chứng độc lập cho nhóm lệnh hằng | 120 ứng viên gọi `exec`/`execSync`: cảnh báo sai nhóm lệnh hằng gạn đúng 1/1; ứng viên lệnh không hằng gạn nhầm 0/116; 0/62 vị trí lỗi đã biết bị gạn; 3 không đọc được. [constant-reference.json](../../experiments/evaluation/js-matching-v0.3/results/constant-reference.json) |
| Độ chính xác, độ bao phủ, F1 trên JavaScript có nhãn | Đạt trên 25 vị trí của bộ I4 (dữ liệu phát triển): v0.2 → v0.3 là 1,00/0,40/0,57 → 0,86/0,80/0,83 | [DEVIATIONS.md §4](../../experiments/evaluation/independent-labeled/DEVIATIONS.md) |
| Kết luận về điều kiện gạn đã thử | Đạt: G4 đúng (1/1, 0/116) nhưng tác động không đáng kể (1/146 ứng viên JavaScript) | [READING.md §5](../../experiments/evaluation/js-matching-v0.3/READING.md) |
| Cảnh báo sai trên JavaScript ngoài nhóm lệnh hằng | **Đạt trên nhãn đã có người kiểm** (chủ đề án rà từng ca cả 84 nhãn do trợ lý AI đề xuất, sửa 12, tách một ca thành bảy): 11/133 ứng viên đã quyết định là cảnh báo sai; bước gạn chuyển đi 1, gạn nhầm 0/122; 10 ca còn lại chưa có bằng chứng gạn. Dữ liệu phát triển, một người rà | [js-labels-v0.3/](../../experiments/evaluation/js-labels-v0.3/README.md), [labels.json](../../experiments/evaluation/js-labels-v0.3/labels.json), [score.json](../../experiments/evaluation/js-labels-v0.3/results/score.json) |
| Độ chính xác, độ bao phủ, F1 trên ứng viên JavaScript của mã thật | **Đạt trên nhãn đã có người kiểm**: hợp mọi nguồn 0,92 / 0,95 / 0,93 (TP 122, FP 11); CodeQL riêng 0,98 / 0,76 / 0,86; Semgrep ∪ CodeQL 0,96 / 0,85 / 0,90. Độ bao phủ và F1 là cận trên | [score.json](../../experiments/evaluation/js-labels-v0.3/results/score.json) |
| Ghi rõ dữ liệu dùng để sửa và dữ liệu dùng để đánh giá | Đạt | 10 nguồn đã đọc mã, 74 nguồn chưa đọc mã, báo tách riêng. [README.md](../../experiments/evaluation/js-matching-v0.3/README.md) |
| Kiểm thử luồng bị ảnh hưởng trên ứng dụng; trình diễn một ca JS/TS | Đạt | [js-matching-demo.mjs](../demo/js-matching-demo.mjs) chạy qua trên stack thật; ảnh trong [../demo/](../demo/README.md) |
| Đoạn bổ sung cho Chương 2–3 | Đạt | [chuong-2 §2.3.3, §2.4.2, §2.4.3](chuong-2-thiet-ke.md), [chuong-3 §3.3.2 (i), (j)](chuong-3-thuc-nghiem.md) |
| Giữ kết quả nghiên cứu đã khóa | Đạt | Profile v0.2 không đổi một byte; tệp đã đăng ký của các đợt độc lập không đổi, hai tệp mã quy trình thay đổi được ghi ở [PIPELINE_CHANGES.json](../../experiments/evaluation/PIPELINE_CHANGES.json) |

## Giai đoạn đa nhóm lỗi (hồ sơ ghép đến `multi-cwe-v0.6`, ngày 2026-11-15 đến 17)

Chi tiết ở [plans/multi-cwe.md](../plans/multi-cwe.md) mục 16–27.

| Tiêu chí | Trạng thái | Minh chứng |
|---|---|---|
| Năm nhóm lỗi chạy trong một lượt quét, từ chọn hồ sơ tới SARIF | Đạt | Lượt quét qua giao diện trên PyGoat ([§26.10](../plans/multi-cwe.md)); demo luồng 1 ngày 17/11 trên đầu vào tổng hợp ([../demo/README.md](../demo/README.md#defence-scenarios-2026-11-17)) |
| Thêm nhóm không đổi kết quả nhóm cũ | Đạt (dữ liệu phát triển) | Bốn nhóm cũ giống `v0.5` trên 8/8 nguồn, kể cả 9/9 lượt lỗi tiêm ([§26.4, §26.6](../plans/multi-cwe.md)) |
| SARIF hợp nhất giữ đủ cảnh báo gốc và nhãn CWE gốc | Đạt | 288/288 kết quả ([§26.5](../plans/multi-cwe.md)) |
| Gộp giảm mục rà cho nhóm mới mà không mất ca có nhãn | Đạt cho CWE-89, đo bằng chạy lại trên SARIF đã lưu | SVEN 174 cặp: 343 → 306 mục trong vùng có nhãn, sau sửa sai lệch D1; theo giao thức lúc chốt 322 ([§23.3](../plans/multi-cwe.md)). Quét cả kho 15 dự án độc lập: 2 709 cảnh báo → 1 716 mục, không mất cảnh báo nào của ca đúng ([§32](../plans/multi-cwe.md), Chương 3 §3.3.10) |
| Đo phát hiện của nhóm mới trên nhãn độc lập với CodeQL | Đạt về phép đo; kết quả thấp | CWE-79: 2/60 ca ([§25](../plans/multi-cwe.md)); CWE-918: 3/41 cặp đo hoàn tất ([§27](../plans/multi-cwe.md), [cwe918-ghsa-v0.6/](../../experiments/evaluation/cwe918-ghsa-v0.6/README.md)) |
| Bảng CWE-918 tái lập được từ tệp trong repo | Đạt | [test_cwe918_ghsa_bundle.py](../../experiments/tests/test_cwe918_ghsa_bundle.py) |
| Số liệu CWE-89, CWE-79 và nghiệm thu năm nhóm tính lại được từ tệp trong repo | Đạt (43/43 số) | [test_multi_cwe_extension_figures.py](../../experiments/tests/test_multi_cwe_extension_figures.py) |
| Gạn cho nhóm mới | Chưa | Ba nhóm mở rộng chỉ phát hiện và giữ |

## Giai đoạn bằng chứng CodeQL cho JavaScript/TypeScript (phiên bản 0.4, ngày 2026-11-17 đến 18)

Chi tiết ở [Chương 3 §3.3.5](chuong-3-thuc-nghiem.md#335-bằng-chứng-codeql-cho-cwe-78-trên-javascripttypescript-quy-tắc-g5).

| Tiêu chí | Trạng thái | Minh chứng |
|---|---|---|
| Cố định mốc và dựng lại bảng trước–sau của 84 package từ SARIF và nhãn đã lưu | Đạt | Mốc `aa53444`, `command-injection-v0.3`; [js-evidence-v0.4/](../../experiments/evaluation/js-evidence-v0.4/README.md) |
| Chọn dạng cảnh báo sai lặp lại, kiểm tra được bằng phân tích tĩnh | Đạt, trần thấp | Lệnh chỉ gồm hằng và số: 2/10 đơn vị An toàn còn lại trên dữ liệu phát triển |
| Gói bằng chứng CodeQL: truy vấn đối chứng và truy vấn có bằng chứng, điều kiện gạn và giữ | Đạt | [command-injection-evidence-js-v0.1/](../../rules/codeql/command-injection-evidence-js-v0.1/README.md), quy tắc G5 trong hồ sơ thử nghiệm `command-injection-v0.4`; 107 lời gọi đánh dấu trong sáu bộ ca; 23 kiểm thử backend |
| Giữ mục khi truy vấn lỗi, mâu thuẫn hoặc chưa đối chiếu được | Đạt | Sáu lý do giữ riêng của G5; lỗi bộ định vị JavaScript làm cả lượt quét thất bại được sửa sau phép đo (lượt quét thành chạy dở, giữ mọi cảnh báo) |
| Tập giữ lại mới, tách theo kho, chốt trước khi mở kết quả | Đạt | H2: 40 advisory npm, giao thức và script băm trước khi tải advisory; [cwe78-js-ghsa-v0.4/](../../experiments/evaluation/cwe78-js-ghsa-v0.4/README.md) |
| Bảng sáu cấu hình trên cùng đầu vào, thời gian từng bước, precision/recall/F1 | Đạt, nhãn do trợ lý AI gán | 35 snapshot hoàn tất, 44 vị trí lỗi, 48 đơn vị, mọi đơn vị có nhãn |
| Hồi quy hồ sơ cũ, SARIF giữ đủ cảnh báo gốc | Đạt | 6 package phát triển, trước và sau bản sửa bộ định vị |
| Quyết định tích hợp theo quy tắc chốt trước | Đạt: **không tích hợp** | G5 gạn 0 đơn vị trên H2; 19 lời gọi được chứng minh đều không có ứng viên |

## Giai đoạn CWE-22 cho JavaScript/TypeScript (`multi-cwe-v0.7` đã đo, `multi-cwe-v0.8` một nhóm, ngày 2026-11-18)

Chi tiết ở [Chương 3 §3.3.6](chuong-3-thuc-nghiem.md#336-cwe-22-cho-javascripttypescript-dùng-lại-cơ-chế-của-cwe-78-multi-cwe-v07-multi-cwe-v08) và [plans/multi-cwe.md §28](../plans/multi-cwe.md).

| Tiêu chí | Trạng thái | Minh chứng |
|---|---|---|
| Khép thực nghiệm G5: vì sao 75 mục vẫn phải rà, so hai bộ nhãn trên 10 ca, phiếu rà 40 ca | Đạt; phiếu đã có câu trả lời (18/11), trùng người gán 1 ở 31/40 ca, phiếu hiện đề xuất nên không mù | Chương 3 §3.3.5(f); [cwe78-js-ghsa-v0.4/site-review/](../../experiments/evaluation/cwe78-js-ghsa-v0.4/site-review/README.md) |
| Ghim truy vấn chuẩn của CodeQL, chạy riêng lấy mốc, tích hợp vào profile thử nghiệm, dùng lại database | Đạt | `path-traversal-js-v0.1` (`multi-cwe-v0.7`), `path-traversal-js-v0.2` (`multi-cwe-v0.8`); cảnh báo trùng CodeQL chạy riêng trên 56/56 snapshot phát triển đo được |
| Nhóm cũ không đổi; lượt mới chạy dở hay thất bại không ảnh hưởng nhóm khác | Đạt | `v0.7`: 9/9 nguồn, 4/4 lỗi tiêm; `v0.8`: 11/11 đầu vào, 4/4 lỗi tiêm |
| Luồng từ chọn profile tới tải SARIF | Đạt | Playwright trên stack đầy đủ: `multi-cwe-v07-full-stack.spec.ts`, `multi-cwe-v08-full-stack.spec.ts` (3/3) |
| Bằng chứng thẩm định cho một dạng cảnh báo sai CWE-22 | Không bật ở đợt này: không dạng nào đủ căn cứ; đợt G6 sau đó bổ sung dữ liệu và bật | Dữ liệu phát triển: mỗi cơ chế an toàn chỉ ở một kho (`dev/PATTERN-DECISION.md`); đợt G6 ở mục dưới |
| Đo trước–sau trên tập giữ lại riêng, chốt trước khi mở kết quả | Đạt, đo bằng `v0.7`; kết quả âm | 25 ca, 11 → 11 → 11 mục, 7/52 vị trí, 4/15 ca, 0 gạn; [cwe22js-ghsa-v0.7/](../../experiments/evaluation/cwe22js-ghsa-v0.7/README.md) |
| CWE-22 một nhóm cho hai ngôn ngữ | Đạt, nghiệm thu trên dữ liệu phát triển và đầu ra đã lưu | `multi-cwe-v0.8`; cùng cảnh báo và quyết định như `v0.7`; lượt `v0.7` đã lưu vẫn mở và xuất được |

## Giai đoạn quy tắc gạn G6 cho CWE-22 JavaScript/TypeScript (`multi-cwe-v0.9`, ngày 2026-11-18)

Chi tiết ở [Chương 3 §3.3.7](chuong-3-thuc-nghiem.md#337-quy-tắc-gạn-g6-cho-cwe-22-javascripttypescript-multi-cwe-v09) và [plans/multi-cwe.md §29](../plans/multi-cwe.md).

| Tiêu chí | Trạng thái | Minh chứng |
|---|---|---|
| Rà lại 25 mục An toàn, chọn cơ chế diễn đạt được bằng một điều kiện chung | Đạt | Đường dẫn do máy chủ chọn; "đã giới hạn trong thư mục" là 5 mục ở 2 kho nhưng 0 phép kiểm áp được (`ITEM-REVIEW.md`) |
| Ít nhất 3 phép kiểm độc lập ở 2 kho trên dữ liệu phát triển, trước khi khóa | Đạt | Bốn nguồn bổ sung chốt trước khi tải; 21 mục gạn đúng ở 3 phép kiểm, 3 kho, 0 gạn nhầm |
| Hồ sơ thử nghiệm mới, bằng chứng gắn đúng cảnh báo, lý do cho từng quyết định | Đạt | `path-traversal-js-v0.3`, `multi-cwe-v0.9`; gói [path-traversal-evidence-js-v0.1/](../../rules/codeql/path-traversal-evidence-js-v0.1/README.md) (18 bộ kiểm thử); 14 kiểm thử backend gồm thiếu bằng chứng, gán nhầm giữa hai cảnh báo, lượt chạy dở |
| Hồi quy: CWE-22 Python và các nhóm khác giữ kết quả | Đạt | `pygoat` với `v0.8` và `v0.9`: 16 ứng viên, 26 kết quả SARIF trùng; backend 830/2 (SQLite), 832 (PostgreSQL) |
| Khóa quy tắc, hồ sơ, cách chấm trước khi mở tập dự trữ; phiếu rà ẩn quyết định | Đạt | `LOCK-G6.json` 11:03:19Z; bốn người rà AI ngoài phiên điều phối, phiếu mù |
| Trên dữ liệu đo: gạn đúng ở ít nhất 2 phép kiểm độc lập thuộc 2 kho, giữ mọi Có lỗi và Chưa xác định | Đạt trên tập bổ sung; tập dự trữ không có ca áp dụng | Tập dự trữ 26 → 26 → 26; tập bổ sung 153 → 153 → 69, 84 gạn đúng ở 3 phép kiểm (2 dạng), 6 kho, 0 gạn nhầm |
| Bật mặc định và luồng thật từ form tới SARIF | Đạt | Chủ đề án chọn bật: form mặc định `multi-cwe-v0.9` (từ 20/11 là
`multi-cwe-v0.12`, từ 23/11 là `multi-cwe-v0.18`, đều có G6); Playwright `multi-cwe-v09-full-stack.spec.ts` tạo lượt bằng mặc định của form; API vẫn mặc định `command-injection-v0.1` |

## Thí điểm CWE-1471 trên JavaScript/TypeScript (`multi-cwe-v0.10`, ngày 2026-11-18)

Chi tiết ở [Chương 3 §3.3.8](chuong-3-thuc-nghiem.md#338-thí-điểm-cwe-1471-đối-chiếu-hai-bước-đọc-cùng-content-type-multi-cwe-v010) và [plans/multi-cwe.md §30](../plans/multi-cwe.md).

| Tiêu chí | Trạng thái | Minh chứng |
|---|---|---|
| Chốt cách đánh giá trước khi chạy; ghim mã nguồn, công cụ, bộ luật | Đạt | `PROTOCOL-CWE1471.md` băm lúc 15:18:49Z; tệp nén theo sha256; CodeQL 2.27.1, Semgrep 1.178.0, 205 tệp luật JS/TS |
| Đối chứng CodeQL, Semgrep, pipeline v0.9 trên cặp trước–sau vá | Đạt | Hono: C 86, S 653, V 0 mục; không trúng; lượt C, S hoàn tất, V `partial` vì nhóm SQL |
| Phần bổ sung hẹp trong hồ sơ thử nghiệm, chỉ ra hai bước và bằng chứng không nhất quán | Đạt | `parser-differential-js-v0.1`, G7; lý do nêu hai vị trí và giá trị chứng minh; 26 kiểm thử backend, 2 bộ kiểm thử của gói |
| So sánh bốn cấu hình, ghi công đúng thành phần | Đạt | Theo định nghĩa trúng đã khóa (vị trí và cơ chế), chỉ P trúng trên hai snapshot thật trước vá; Q chỉ trúng vị trí; hai đối chứng một phía và phép cắt bỏ trong pipeline thật (bỏ khối `crosscheck`: 2/2/2/1 mục rà, không trúng) cho thấy phần tăng thêm thuộc về bước đối chiếu. Chưa đo được lợi ích về độ chính xác: ở sau vá P vẫn giữ cùng mục. Bảng đầy đủ sáu snapshot ở plans §30.4 |
| Cảnh báo sai trên mẫu lành tính có nhãn | Đạt | 0 trên bộ kiểm thử của gói (2 cặp nhất quán, 5 ca không phải cặp); 0 mục trên mẫu 14 framework và middleware thật (không cặp nào được ghép). Cổng CSRF của Hono được G7 gạn trên 4/4 snapshot, nhưng đó là phán định, không phải nhãn |
| Khóa cấu hình trước khi mở tập giữ lại | Đạt | `LOCK-CWE1471.json` 16:10:44Z |
| Tập giữ lại cùng cơ chế ở kho khác | Kết quả âm | Fastify GHSA-247c và Qwik GHSA-r666 (thêm sau khi khóa theo cùng tiêu chí): không cấu hình nào trúng; truy vấn không nhận ra bước kiểm tra đọc header qua hàm chuẩn hóa |
| Kết luận | Một ca minh họa | Điểm nghẽn ở phía tìm hai bước; quyết định tiếp tục CWE-1471 hay chuyển sang CWE-918 trong MCP để chủ đề án chọn |

## Giai đoạn kiểm toán Bandit và CWE-78 Python trên kho độc lập (`command-injection-v0.5`, ngày 2026-11-20)

Chi tiết ở [Chương 3 §3.3.12–3.3.14](chuong-3-thuc-nghiem.md) và [plans/multi-cwe.md](../plans/multi-cwe.md) mục 34.

| Tiêu chí | Trạng thái | Minh chứng |
|---|---|---|
| Kiểm toán các lượt Bandit cũ trước khi dùng lại số liệu | Đạt | 684 lượt, 655 sạch, không vị trí có nhãn bị ảnh hưởng; ghi chú cận dưới thêm vào §3.3.2(g), §3.3.10 (§3.3.12); bảng theo từng lượt: [phu-luc-kiem-toan-bandit.md](phu-luc-kiem-toan-bandit.md) |
| Đường Bandit ghi được lượt chạy dở, tên tệp bị bỏ qua và các cảnh báo còn lại | Đạt | `command-injection-v0.5`; đầu vào có tệp lỗi cú pháp qua nhánh B và lượt P `a9a3ff30…` |
| Tập CWE-78 Python độc lập, nhãn và tiêu chí chốt trước khi chạy | Đạt | E9: 14 ca ở 14 kho; giao thức chốt 2026-11-20T03:11:19Z |
| Quy trình đáng dùng hơn CodeQL chạy riêng (K1–K3) | Đạt | 11/14 so với 3/14; +8 ca ở 8 kho, 0 mất (§3.3.13) |
| Tách tác động của gộp và thẩm định | Đạt | Gộp 390 → 265 (phần lớn Bandit tự gộp); 10 mục gạn đúng (5 vị trí, hai phía) |
| Một cải tiến có bằng chứng lặp lại, kiểm trên tập chưa dùng | Không đạt, giữ cấu hình | Nối bộ chạy chung: +2 ca trên dữ liệu phát triển; tập dự trữ E10 không có ca áp dụng được (+0 ca, 23 mục) |
| Bảng đối chứng năm nhóm lỗi theo ngôn ngữ | Đạt, có ô "chưa đủ dữ liệu" | §3.3.14 |
| Đo riêng lượt bị tắt gạn; thử gạn theo từng mục trên tập chọn theo cơ chế | Đã đo; chưa đủ dữ liệu để tích hợp | E9: 4/28 lượt bị tắt gạn, 0 mục mất; `command-injection-v0.6`: ba tình huống đạt, 6 kho chọn theo cơ chế gạn thêm 0 ([plans/multi-cwe.md §35](../plans/multi-cwe.md)) |

## Còn thiếu, và thao tác cần có

| Việc | Vì sao chưa có | Thao tác còn thiếu |
|---|---|---|
| Đánh giá độc lập cho phiên bản sau v0.4 | Tập giữ lại của `pairs-v1` (v0.3) và H2 (v0.4, JavaScript) đã được dùng; với CWE-78 Python, E9 và tập dự trữ E10 cũng đã dùng (20/11) | Một tập giữ lại mới |
| Người rà độc lập với quy trình | Chưa có ở đợt nào: nhãn CWE-78 do chủ đề án rà, không mù; nhãn của phần mở rộng (CWE-79 E5, CWE-918 E6) do trợ lý AI gán hoặc xác nhận, chủ đề án chưa duyệt; nhãn vị trí và nhãn ứng viên của tập giữ lại H2 (CWE-78 JavaScript, 40 advisory) do trợ lý AI gán, phân xử 6 ca bất đồng vị trí cũng do trợ lý AI, được chủ đề án chấp nhận làm phân xử của người rà (2026-11-18) nhưng chưa có người rà là con người. Gói rà mù cho 38/146 đơn vị JavaScript (mọi ca an toàn hoặc bị gạn, cộng mỗi ca thứ năm của phần còn lại) đã chuẩn bị theo `EVALUATION_PROTOCOL.md` §4 và được một mô hình AI (Codex) trả lời ngày 2026-11-18 theo yêu cầu của chủ đề án: trùng 34/38, kappa 0,79, không cặp nào đối nghịch An toàn/Có lỗi; chưa có người rà là con người | Gửi `artifacts/js-labels-v0.3/second-review/PACKET.md` và `answers.csv` cho một người không tham gia phát triển; khi có phiếu, chạy `second_review.py score`. Chi tiết ở [js-labels-v0.3/](../../experiments/evaluation/js-labels-v0.3/README.md) |
| Độ chính xác trên dữ liệu chưa từng dùng để phát triển | Độ chính xác JavaScript đo trên 84 package là dữ liệu phát triển; tập giữ lại chỉ có nhãn dương tính | Một tập kho mới được chốt, commit và push trước khi quét, rồi gán nhãn mù |
| Quy tắc gạn dựa trên luồng dữ liệu (G1, G3) hành động trên dữ liệu độc lập | Ở đợt 5 bước gạn đã hành động ở lượt quét hoàn tất (19/145 ứng viên, đều là lệnh hằng, quy tắc G2). G1 và G3 chưa gạn ứng viên nào ngoài dữ liệu phát triển | Dữ liệu độc lập có cảnh báo sai thuộc loại nhánh chết hoặc rào chắn mà gói bằng chứng mô tả; hoặc mở rộng gói bằng chứng theo mã thật |
| Bước gạn bị tắt khi lượt quét chạy dở | Thiết kế bảo thủ: một tệp không phân tích được là đủ. Hồ sơ thử nghiệm `command-injection-v0.6` thu hẹp xuống từng mục (bước 5, [plans/multi-cwe.md §35](../plans/multi-cwe.md)); trên 6 kho chọn theo cơ chế nó gạn thêm 0 mục, nên chưa đủ dữ liệu | Một tập có nhiều mục đủ bằng chứng G2 trên lượt chạy dở; và bước Semgrep ghi tệp nó bỏ qua (chưa thử) |
| Thứ tự danh sách rà | Thứ tự hiện tại xếp theo mức ưu tiên rồi mã băm; với CWE-89 cả danh sách là thứ tự mã băm | Thứ tự theo bằng chứng (`multi-cwe-v0.14`, thử nghiệm) đã đo một lần trên E7–E10. CWE-89: ngang thứ tự theo mức nghiêm trọng, vượt thứ tự mã băm ở 3 kho; CWE-78: 1 kho tăng; đẩy xuống ca chỉ Bandit thấy; không tích hợp (Chương 3 §3.3.15) |
| Khối lượng rà sâu CWE-89 Python | Phạm vi tệp của Semgrep CWE-89 do thành viên CWE-78 quyết định (D1); 1 075 mục chỉ có khi rà sâu trên 24 snapshot phát triển, phần lớn là phát hiện riêng của Bandit với tên định danh từ cấu hình | Phạm vi tệp khai báo (`multi-cwe-v0.15`/`v0.16`, thử nghiệm): mã kiểm thử ra khỏi danh sách rà nhưng vẫn được lưu và liệt kê; trên 7 kho độc lập giảm ở 2 kho (hrms, calibre; hrms dựng trên Frappe như kho phát triển erpnext), không mất ca. Gộp cùng điểm (`multi-cwe-v0.17`): chỉ giảm ở 1 kho, giữ thử nghiệm. Chương 3 mục 3.3.16 |
| Phát hiện CWE-79 JS/TS ngoài cấu hình hiện tại | CodeQL thấy 2/60 ca ở E5 và 0/46 ca ở tập kiểm mới; nhóm lớn nhất của ca bỏ sót là chuỗi HTML ghép giá trị không thoát | Luật Semgrep thử nghiệm cho cơ chế đó tìm thêm 12/46 ca ở 12 kho, nhưng tốn khoảng 223 mục rà mỗi ca (trần 20); không tích hợp, cần mô hình nguồn. Chương 3 mục 3.3.17 |
| Vừa phát hiện thêm vừa giảm cảnh báo sai so với CodeQL (CWE-78 Python) | Trên 11 ca NVD mới, CodeQL có 2 ca và 0 cảnh báo sai đã xác nhận | `command-injection-v0.7` (thẩm định theo từng lý do, G8) có 8 ca và 236 mục rà; 34 mục gạn đều sai (270 → 236). Không đạt đồng thời hai mục tiêu; thiết kế sổ lý do được đề xuất cho nhóm tiếp theo. Chương 3 mục 3.3.18 |
| Truy vết vì sao từng cảnh báo CWE-22 được giữ hay bị gạn | `path-traversal-v0.2` quyết định theo vị trí, không ghi lý do theo luồng | `path-traversal-v0.4` (thử nghiệm) thêm sổ lý do theo từng luồng và đường từ giao diện tới SARIF gốc. Quyết định trùng `v0.2` ở mọi phép đo (4 kho chạy lại, 3 094 vị trí phát lại, đợt C), nên sổ lý do chỉ bổ sung khả năng truy vết. Ca hai luồng mà một luồng bị bác bỏ chỉ có trên dữ liệu tổng hợp. Chương 3 mục 3.3.19 |
| Vừa phát hiện thêm vừa giảm cảnh báo sai so với CodeQL (CWE-22 Python và JavaScript/TypeScript) | Trên 24 ca NVD mới, CodeQL có 5 ca và 19 cảnh báo sai đã xác nhận; G6 gạn 0 lần trên kho thông thường | `multi-cwe-v0.18` (sửa D6, sổ lý do cho G6) giữ đủ 5 ca, không thêm ca, cùng 19 cảnh báo sai; nhánh tiền tố chặt thêm 1 vị trí, 0 ca. Không đạt hai mục tiêu. Cần cơ chế bỏ sót lặp lại trên kho thông thường, và bằng chứng gạn cho các loại cảnh báo sai còn lại ([Chương 3 §3.3.20](chuong-3-thuc-nghiem.md)) |
| Quyết định tích hợp bước thẩm định CWE-78 Python (`v0.7`, `v0.8`) | Đã đo trên tập kiểm thứ hai (11 ca, Chương 3 mục 3.3.22): theo thước đo trước–sau, cả hai mục tiêu đạt; `v0.7` (G2, G8) gạn 33 mục đều sai, G9 của `v0.8` thêm 5 mục; so với CodeQL thì không đạt; 33/38 mục cần giả định A1. Chủ đề án quyết định ngày 24/11: `v0.7` vào chế độ quét thường (`multi-cwe-v0.19`, mặc định của form tới 25/11), `v0.8` vào chế độ rà sâu (`multi-cwe-v0.20`, tới 25/11); hai hồ sơ ghép đã nghiệm thu trên dữ liệu phát triển. Việc A của hướng mở rộng (phạm vi rà cho mã kiểm thử, `multi-cwe-v0.21`/`v0.22`) đã xây và nghiệm thu trên dữ liệu phát triển ngày 25/11; cả bốn hồ sơ ghép được đo một lần trên tập kiểm thứ ba (Chương 3 mục 3.3.24); đọc theo từng công cụ ở Chương 3 mục 3.3.23 | Tập kiểm thứ ba đã đo ngày 25/11 (Chương 3 mục 3.3.24): 1 ca trong 173 kho, phát hiện chưa đủ dữ liệu; phạm vi rà 147 → 66 mục, khuyến nghị theo quy tắc chốt trước là "đủ điều kiện đổi". Chủ đề án quyết định đổi ngày 25/11: hai chế độ quét của form là `multi-cwe-v0.21`/`v0.22`, đọc kèm giới hạn ở [plans/pipeline-v2.md](../plans/pipeline-v2.md) mục 15; đợt mở rộng trên năm nhóm ngày 25/11 (Chương 3 mục 3.3.25, dữ liệu phát triển) cho ba cổng không đạt và hai hồ sơ thử nghiệm `multi-cwe-v0.23`/`v0.24`; việc B, C của hướng mở rộng chỉ còn đo được trên JavaScript/TypeScript ([plans/pipeline-v2.md](../plans/pipeline-v2.md) mục 12–14); đưa bằng chứng vào `experiments/evaluation/`; nếu cần nhãn không do AI gán thì phải có người rà |
| Bằng chứng gạn cho các loại cảnh báo sai JavaScript còn lại | Đã đo trên nhãn có người kiểm: bước gạn chuyển đi 1/11, còn 10 ca (6 đã kiểm tra hoặc trích dẫn, 2 giá trị nội bộ, 1 không qua shell, 1 lệnh hằng không được định vị) | Quyết định viết bằng chứng gạn cho loại nào; người rà thứ hai độc lập với quy trình nếu cần. Chi tiết ở [js-labels-v0.3/](../../experiments/evaluation/js-labels-v0.3/README.md) |
| 14 cảnh báo JavaScript vẫn ở hàng U sau phiên bản 0.3 | Thiếu căn cứ ghép: một cảnh báo nêu nhiều lời gọi (8), cảnh báo ở dòng nhập module (4), tệp đã đóng gói (1), thư viện bọc `mz/child_process` (1) | Cách biểu diễn một cảnh báo liên quan tới nhiều lời gọi; mở rộng danh sách module của bộ định vị |
| Dùng danh mục tài liệu tham khảo đã sửa | Danh mục của đề cương ghi sai tác giả ở [1], [6], [8] và có mục [9] không tìm thấy; bản đã sửa nằm ở [tai-lieu-tham-khao.md](tai-lieu-tham-khao.md) | Chủ đề án duyệt bản đã sửa, kiểm số trang và DOI của [1], đọc lại [5] |
| Phiếu rà soát của người rà | Ngoài phạm vi đợt này | Xem [commitments.md](commitments.md) |
| Đo quy tắc gạn G10 của CWE-89 Python (`multi-cwe-v0.25`) trên dữ liệu mới | Đã đo ngày 26/11 trên 17 kho chưa từng dùng (Chương 3 mục 3.3.28). Theo tiêu chí đã chốt, G10 không an toàn như đã xây (5/24 mục bị gạn được đọc mù là "chưa xác định"), và không làm danh sách rà ngắn đi ở kho nào. Số liệu của ngày 25/11 là trên dữ liệu phát triển (mục 3.3.27) | Chủ đề án quyết định giữ hay ẩn `multi-cwe-v0.25` khỏi form. Muốn kiểm lại "không gạn nhầm" cần một đợt mới, chốt trước, trên kho mới, với hồ sơ đọc cho thấy dòng gán mà chứng minh viện dẫn ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 20) |
| CWE-78 JavaScript/TypeScript: tìm các ca mà Semgrep, ESLint và CodeQL cùng bỏ sót (`command-injection-v0.11`) | Đã xây ở dạng thử nghiệm ngày 26/11 (Chương 3 mục 3.3.30). Trên dữ liệu phát triển: 5/5 ca bị bỏ sót được báo, không mất vị trí có nhãn nào, 21 mục rà thêm trên 119 nguồn; kết luận của cổng theo bản chốt là "không đọc được" và chỉ đạt với một sai khác ghi sau khi thấy kết quả. Luật viết từ chính năm ca đó; ngoài chúng chỉ tìm thêm 1 trong 13 vị trí bị bỏ sót. Không có cơ chế gạn mới cho JS/TS | **Đã đo ngày 26/11** trên tập kiểm mới H3-JS (Chương 3 mục 3.3.31): đủ điều kiện theo quy tắc chốt trước; 18/21 ca so với 13 của hồ sơ cũ và 8–11 của từng công cụ; 5 ca nhờ luật của dự án; yêu cầu 1 không đạt. Chủ đề án quyết định tích hợp ngày 26/11: hai chế độ là `multi-cwe-v0.26` và `multi-cwe-v0.27`. **Cơ chế gạn (yêu cầu 1) đã thử ngày 26/11 trên dữ liệu đã lưu (Chương 3 mục 3.3.32): cổng chốt trước cho kết luận "dừng"**; chứng minh lệnh hằng chỉ gạn 6/57 mục sai (Python 51 % và 60 %), không xây gì. **Cổng thứ hai với Joern cùng ngày (Chương 3 mục 3.3.33): "dừng, tiêu chí an toàn không đạt"**; quy tắc bỏ thông điệp `require` đưa ra 3 mục có lỗi và bị loại; bộ chứng minh trên Joern gạn 14/57 mục sai (4 nhờ lần ngược qua hàm), không gạn nhầm. Còn lại: người rà cho nhãn; chủ đề án quyết định dừng hẳn yêu cầu 1 cho CWE-78 JS/TS hay xây phép chứng minh như một cải thiện nhỏ ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 22.9 và 22.10) **Luồng JS/TS riêng theo bằng chứng (27/11, Chương 3 mục 3.3.34): đã xây và đo một lần trên tập mới H4-JS; không đạt.** Danh sách rà của nó tìm 18/30 ca so với 6, 16, 16 của ba công cụ, nhưng có 3 mục sai, bằng Semgrep và ESLint, nhiều hơn CodeQL (0); kết luận nguyên văn của bộ chấm là "không đọc được" vì một tệp nén bị từ chối. Không đưa vào ứng dụng. |
| Mô hình ngôn ngữ mã nguồn mở đề xuất nguồn cho CodeQL (CWE-22, CWE-79, CWE-918) | Đã thử ngoài ứng dụng ngày 25/11 trên dữ liệu phát triển (Chương 3 mục 3.3.26): hai mô hình chạy cục bộ, không mô hình nào qua cổng nhiều nhóm chốt trước (cả hai chỉ đạt ở CWE-918 Python); chưa tích hợp. Đề cương chỉ nêu LLM ở cam kết 18 (hỗ trợ giải thích, tùy chọn) | Ý kiến của giảng viên hướng dẫn về vai trò này; nếu thử tiếp: cổng mới trên ca chưa dùng ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 17) |
| CI trên nhánh đề án | Workflow chỉ chạy khi push lên `main` hoặc mở pull request; nhánh `feat/multi-cwe-p2a` đã push tới `4308d21` nhưng chưa có pull request, nên chưa có lượt CI nào. Bước `multi-cwe-v0.8` mới của `scan-parity` (`pygoat`, `visionmedia/send`, cảnh báo CWE-22 đã chốt) mới chạy ở máy cục bộ | Chủ đề án mở pull request; ghi kết quả CI vào [validation.md](../validation.md) |
| Điều kiện gạn cho CWE-89, CWE-79, CWE-918 | Các nhóm này chỉ phát hiện và giữ (CWE-89 có gộp); chưa có bằng chứng nào được kiểm chứng để gạn. CWE-22 JS/TS có G6 (`multi-cwe-v0.9`), nhưng trên advisory CWE-22 nó không áp dụng (0/26) | Gói bằng chứng cho từng nhóm, đo trên tập nhãn mới; với CWE-22 JS/TS, một cơ chế áp dụng được cho advisory (ví dụ phép kiểm tiền tố) cần dữ liệu ở nhiều kho hơn |
| Người rà là con người cho nhãn CWE-22 JS/TS | Nhãn vị trí và nhãn đơn vị do trợ lý AI gán; Codex gán độc lập 8 ca vị trí và 15 đơn vị; nhãn đo G6 do bốn trợ lý AI cùng họ mô hình với phiên điều phối gán | Gửi gói đơn vị `artifacts/cwe22js-eval/ghsa/unit-packets-held_out/` và mẫu trống `experiments/evaluation/cwe22js-g6-v0.9/answers/empty-template-*.json` cho một người không tham gia phát triển |
| Phép đo độc lập cho phiên bản sau `v0.9` | Tập giữ lại CWE-22 JS/TS, phần dự trữ (tập A) và phần đánh giá của nguồn chủ đề `multer` (tập B) đều đã đo | Khi G6 hay cảnh báo đổi: một tập độc lập mới, chốt tiêu chí chọn trước khi tải |
| Nhãn của phần mở rộng do người duyệt | Nhãn GHSA CWE-918 và xác nhận lần trúng CWE-79 do trợ lý AI gán | Chủ đề án duyệt mẫu nhãn ở [cwe918-ghsa-v0.6/](../../experiments/evaluation/cwe918-ghsa-v0.6/README.md) |
