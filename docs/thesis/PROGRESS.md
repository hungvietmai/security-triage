# Tiến độ hoàn thiện đề án

Ghi lại để tiếp tục khi phiên làm việc bị gián đoạn. Cập nhật lần cuối: 2026-11-18.

- **Nhánh làm việc:** `feat/multi-cwe-p2a`, đã push tới `4308d21`.
  - Mã đã kiểm thử của `multi-cwe-v0.6`: commit `aa53444`.
  - Hồ sơ thực nghiệm mục 26–27 của kế hoạch: commit `4308d21`.
- **CI:** workflow chỉ chạy khi push lên `main` hoặc mở pull request; nhánh chưa có pull request nên có
  0 lượt CI.
- Phần CWE-78 và CWE-22 bên dưới (mục 1–21) làm trên nhánh `feat/cwe22-triage` trước đó.

## Mục tiêu

Luồng **phát hiện rộng → chuẩn hóa và gộp cảnh báo trùng → thẩm định và gạn cảnh báo sai →
báo cáo trước–sau**, theo đề cương "Xây dựng quy trình sàng lọc và thẩm định cảnh báo lỗ hổng
kết hợp Semgrep và CodeQL". CWE-78 là kịch bản chính; CWE-22 trên Python là minh họa bổ sung.

## Đã làm (theo thứ tự)

1. Profile `path-traversal-v0.2` (đã commit `2344e5b`, `1d581a6`).
2. Bandit và ESLint trong bước phát hiện; profile `command-injection-v0.2`, chính sách ưu tiên
   v0.2, `rule-claims-v3`. Sửa lỗi CodeQL không trích xuất được TypeScript (thiếu Node.js).
3. Bước gạn `adjudicate-v0.2` ([backend/app/triage/adjudicate.py](../../backend/app/triage/adjudicate.py)):
   gộp đơn vị theo lời gọi thành ứng viên; quy tắc G3 (luật nhánh chết của Semgrep CE, công cụ
   mã nguồn mở được chọn cho bước gạn), G1 (bằng chứng an toàn của CodeQL) và G2 (lệnh là hằng,
   có Bandit xác nhận).
4. CodeQL chạy truy vấn bằng chứng CWE-78 trên chính database đã tạo
   ([rules/codeql/command-injection-evidence-v0.2/](../../rules/codeql/command-injection-evidence-v0.2/README.md)).
5. Migration `0007`, API `disposition`, `GET /scans/{id}/report` và `/report.sarif`.
6. Giao diện: danh sách rà chính / đã gạn, khối "Thẩm định" trong chi tiết, báo cáo trước–sau.
7. Đánh giá từ báo cáo đã lưu: [experiments/evaluation/](../../experiments/evaluation/README.md).
8. Trình diễn trên stack thật bằng trình duyệt: [docs/demo/README.md](../demo/README.md).
9. Kiểm tra độc lập quy mô nhỏ trên ba ứng dụng chưa từng quét, giao thức băm trước khi quét:
   [experiments/evaluation/independent/](../../experiments/evaluation/independent/PROTOCOL.md).
   **Không quét lại các nguồn này và không sửa ba tệp đã băm.**
10. Hồ sơ đề án: [commitments.md](commitments.md), [chapter-2-notes.md](chapter-2-notes.md),
   [chapter-3-results.md](chapter-3-results.md); bảng tiêu chí ở [README.md](README.md).
11. Kiểm tra độc lập đợt 2: 52 package npm có CVE chèn lệnh của SecBench.js nằm ngoài
   inventory đã khóa ([independent-secbench/](../../experiments/evaluation/independent-secbench/PROTOCOL.md)).
   Đợt 3: ba ứng dụng Python, sáu vị trí
   ([independent-python/](../../experiments/evaluation/independent-python/PROTOCOL.md)).
   **Không quét lại các nguồn này và không sửa các tệp đã băm**; sai lệch duy nhất được ghi ở
   [DEVIATIONS.md](../../experiments/evaluation/independent-secbench/DEVIATIONS.md).
12. Sửa lỗi tìm thấy nhờ đợt 2: worker đọc tệp nguồn có `\r\n` làm lệch vị trí byte của
   Semgrep và hỏng cả lượt quét ([acquisition.py](../../backend/app/scanners/acquisition.py)).
13. Bộ chấm cho `pairs-v1`, kiểm thử mà không quét cặp nào:
   [pairs-v1/](../../experiments/evaluation/pairs-v1/README.md).
14. Kiểm tra độc lập đợt 4, có cả nhãn an toàn: 210 dòng mã minh họa của kho semgrep-rules
   ([independent-labeled/](../../experiments/evaluation/independent-labeled/PROTOCOL.md)). Lượt
   quét đã đăng ký thất bại vì lỗi của nguyên mẫu; kết quả có P/R/F1 là của lượt quét lại sau
   khi sửa, ghi ở [DEVIATIONS.md](../../experiments/evaluation/independent-labeled/DEVIATIONS.md).
   **Không quét lại nguồn này.**
15. Sửa lỗi thứ hai do dữ liệu độc lập làm lộ: một tệp Python sai cú pháp làm hỏng cả lượt quét
   ([analysis.py](../../backend/app/workflows/scans/analysis.py)); nay lượt quét thành `partial`
   và không gạn gì.
16. Đối chiếu tài liệu tham khảo của đề cương với nguồn (bảng ở cuối Chương 1).
17. Kiểm tra độc lập đợt 5: 20 công cụ dòng lệnh Python thật, không có nhãn, để xem bước gạn có
   hành động ở lượt quét hoàn tất không ([independent-filter/](../../experiments/evaluation/independent-filter/PROTOCOL.md)).
   Kết quả và phần đọc lại: [READING.md](../../experiments/evaluation/independent-filter/READING.md). **Không quét lại.**
18. Danh mục tài liệu tham khảo đã sửa: [tai-lieu-tham-khao.md](tai-lieu-tham-khao.md).
19. `pairs-v1`: Amendment 06 (tập phát triển, v0.2), Amendment 07 (hoãn tập giữ lại) và Amendment
   08 (mở tập giữ lại cho v0.3). **Tập giữ lại đã được quét một lần ngày 2026-11-15**: hợp mọi
   nguồn báo 9/9 vị trí lỗi đã biết, 0 bị gạn. Không quét lại:
   [pairs-v1/](../../experiments/evaluation/pairs-v1/README.md).
20. Profile `command-injection-v0.3`: phạm vi tệp của Semgrep do worker quyết định, bộ định vị
   lời gọi JavaScript v1, quy tắc gạn G4 (lệnh hằng). So sánh v0.2 → v0.3 trên 84 nguồn:
   [js-matching-v0.3/](../../experiments/evaluation/js-matching-v0.3/READING.md).
21. Văn bản ba chương và Kết luận: [chuong-1-tong-quan.md](chuong-1-tong-quan.md),
   [chuong-2-thiet-ke.md](chuong-2-thiet-ke.md), [chuong-3-thuc-nghiem.md](chuong-3-thuc-nghiem.md),
   [ket-luan.md](ket-luan.md).
22. Kiến trúc đa nhóm lỗi (15–17/11):
   - hồ sơ ghép từ `multi-cwe-v0.1` (CWE-78 + CWE-22) tới `multi-cwe-v0.6`, thêm CWE-89, CWE-79,
     CWE-918;
   - thiết kế và kết quả ở [plans/multi-cwe.md](../plans/multi-cwe.md) mục 16–27.
   - **Không quét lại** các nguồn có nhãn đã đo ở đó: BenchmarkPython, Juice Shop, SVEN, OSSF, hai tập
     GHSA.
23. Đánh giá độc lập CWE-918 trên 64 advisory GHSA (17/11): 3/41 cặp đo hoàn tất được phát hiện.
   Hiện vật và lệnh dựng lại bảng: [cwe918-ghsa-v0.6/](../../experiments/evaluation/cwe918-ghsa-v0.6/README.md).
24. Hồ sơ đề án cập nhật cho phần mở rộng (17/11):
   - [commitments.md](commitments.md): bảng bốn bước × năm nhóm;
   - Chương 2 mục 2.2, 2.4.2, 2.6;
   - Chương 3 mục 3.1, 3.2.4, 3.3.4, 3.4, 3.5;
   - Kết luận.
25. Hai kịch bản bảo vệ chạy qua trên stack thật ngày 17/11: [../demo/README.md](../demo/README.md#defence-scenarios-2026-11-17).
   - Luồng 1: `v0.6` trên đầu vào tổng hợp năm nhóm, tới SARIF.
   - Luồng 2: CWE-78 trên OWASP, từ cảnh báo gốc tới báo cáo trước–sau.
26. Bằng chứng CodeQL cho CWE-78 trên JavaScript/TypeScript (17–18/11; commit `fe655ce`, `3d4a46f`, `89f905c`, `663fac2`): gói
   `rules/codeql/command-injection-evidence-js-v0.1/`, quy tắc G5, hồ sơ thử nghiệm
   `command-injection-v0.4`. Dữ liệu phát triển: [js-evidence-v0.4/](../../experiments/evaluation/js-evidence-v0.4/README.md).
   Tập giữ lại H2 (40 advisory npm): [cwe78-js-ghsa-v0.4/](../../experiments/evaluation/cwe78-js-ghsa-v0.4/README.md); G5 gạn 0, không
   tích hợp. Sau phép đo: sửa bộ định vị JavaScript để lời gọi không đọc được làm lượt quét chạy dở thay
   vì thất bại. Chương 2 §2.6, Chương 3 §3.1.1, §3.3.5, §3.4, §3.5 và `commitments.md` đã cập nhật.
   Chủ đề án chấp nhận đóng đợt này (18/11) với nhãn H2 do trợ lý AI gán và gói rà mù 38 mục khi đó còn chờ
   người rà thứ hai (Codex trả lời sau, ngày 18/11); hai khoảng trống này ghi ở Chương 3 §3.3.5(h) và `README.md` mục "Còn thiếu".

27. CWE-22 cho JavaScript/TypeScript (18/11; commit `3d4a46f`, `4a3fd13`, `663fac2`).
   - Khép G5: vì sao 75 mục vẫn phải rà, phiếu rà 40 ca (ngoài Git, chưa có người rà), Codex trả lời gói
     rà mù 38 đơn vị.
   - `multi-cwe-v0.7`: nhóm riêng `path-traversal-js`, đo một lần trên 25 ca giữ lại; 0 gạn, không bật gạn.
   - `multi-cwe-v0.8`: CWE-22 một nhóm, mỗi ngôn ngữ một thành viên; lựa chọn chính của form tới đợt G6.
   - Mặc định: form `multi-cwe-v0.8`; API (lời gọi bỏ trống profile) `command-injection-v0.1`.
   - CI `scan-parity` có thêm lượt `multi-cwe-v0.8` qua API (`pygoat`, `visionmedia/send`, cảnh báo đã chốt).
     Lượt này đạt ở máy cục bộ; CI thật chưa chạy.
   - Bộ hiện vật [cwe22js-ghsa-v0.7/](../../experiments/evaluation/cwe22js-ghsa-v0.7/README.md).
   - Chương 2, Chương 3 §3.3.6, `commitments.md`, [plans/multi-cwe.md §28](../plans/multi-cwe.md) đã cập nhật.

28. Quy tắc gạn G6 cho CWE-22 JavaScript/TypeScript (18/11; commit `6d1eee9`, `36d0eb7`, `3d4a46f`, `663fac2`).
   - Gói `rules/codeql/path-traversal-evidence-js-v0.1`, thành viên `path-traversal-js-v0.3`, hồ sơ thử nghiệm
     `multi-cwe-v0.9`, quy tắc G6 trong backend; 18 bộ kiểm thử của gói, 14 kiểm thử backend, e2e trên stack đầy đủ.
   - Bốn nguồn phát triển bổ sung; khóa lúc 11:03:19Z; tập dự trữ CWE-22 0/26 gạn; tập bổ sung 84/153 gạn, đều
     An toàn, 0 gạn nhầm.
   - Phiếu rà 40 ca của G5 đã có câu trả lời (`answers-40.json`): người rà trùng người gán 1 ở 31/40 ca.
   - Chủ đề án chọn bật: mặc định của form là `multi-cwe-v0.9`; API vẫn `command-injection-v0.1`.
   - Bộ hiện vật [cwe22js-g6-v0.9/](../../experiments/evaluation/cwe22js-g6-v0.9/README.md); Chương 2, Chương 3
     §3.3.7, `commitments.md`, [plans/multi-cwe.md §29](../plans/multi-cwe.md) đã cập nhật.

## Lệnh kiểm tra đã chạy và kết quả

Ghi trong [docs/validation.md](../validation.md), mục 2, các dòng từ ngày 2026-11-14 tới 2026-11-18.

## Trạng thái máy cục bộ khi dừng

- Ngày 2026-11-17, stack Docker đang chạy, worker image `272b8a94`, API image `63555a77`. Cơ sở dữ
  liệu có dự án "Demo năm nhóm (dữ liệu tổng hợp)" của luồng 1 và các dự án của mục 22–23.
- Cơ sở dữ liệu cục bộ có dự án "Danh gia truoc-sau (du lieu phat trien)" chứa các lượt quét
  dùng cho đánh giá, và dự án "Kiem chung profile path-traversal-v0.2" từ lần kiểm trước.
- Chromium của Playwright đã cài trên máy (dùng cho `npm run test:e2e` và kịch bản trình diễn).
- `artifacts/demo-adjudication/` (không theo dõi bởi Git) chứa ảnh và tệp xuất của lần trình
  diễn cuối.
- Cơ sở dữ liệu cục bộ có thêm 79 lượt quét của năm đợt kiểm tra độc lập và ba lượt quét lại
  sau khi sửa lỗi, trong cùng dự án "Danh gia truoc-sau (du lieu phat trien)".
- `artifacts/pair-sources/` **không có** trên máy này (bộ lưu trữ nguồn đã khóa của `pairs-v1`).
- Ngày 2026-11-18: worker được dựng lại sau bản sửa bộ định vị JavaScript. Image đã dùng cho tập giữ lại
  H2 được gắn thẻ `security-triage-worker:v04-measure` (`6e1abad1`) và `security-triage-api:v04-measure`
  (`edf73104`). Cơ sở dữ liệu có dự án "Danh gia CWE-78 JS giu lai" (80 lượt quét của H2) và 12 lượt
  quét hồi quy trên 6 package phát triển. `artifacts/cwe78-js-eval/` chứa bản sao kho, kho lưu trữ đã
  ghim và gói gán nhãn (có mã của bên thứ ba, không đưa vào Git).

- Ngày 2026-11-18 (CWE-22 JS/TS):
  - Image đã dùng cho tập giữ lại CWE-22 được gắn thẻ `security-triage-worker:v07-measure` (`9fba500e`) và
    `security-triage-api:v07-measure` (`e2f768b8`).
  - Image của `multi-cwe-v0.8`: `v08-dev1` (worker `483827ce`, API `652e4157`).
  - Cơ sở dữ liệu có các dự án "Danh gia CWE-22 JS development", "... held_out", "... development v0.8"
    và các lượt quét đầu vào tổng hợp.
  - `artifacts/cwe22js-eval/` chứa bản sao kho, kho nén, gói gán nhãn (có mã của bên thứ ba, không
    đưa vào Git) và cây mã đã đo (`measured-tree/`).

## Việc tiếp theo

1. Mở pull request khi chủ đề án quyết định, để CI chạy trên nhánh `feat/multi-cwe-p2a` (đã push tới
   `4308d21`; hai commit hồ sơ ngày 2026-11-17 mới ở máy cục bộ). Không commit file PDF đề cương.
   `.gitignore` đã thôi bỏ qua `experiments/evaluation/pairs-v1/held_out/collection.log` (16 dòng), tệp mà
   `test_evaluation.PairsHeldOutResultTests` đọc; tệp và `.gitignore` cần được commit cùng nhau.
2. Tập giữ lại của `pairs-v1` (v0.3) và H2 (v0.4) đã dùng xong; phiên bản sau cần một tập giữ lại mới.
3. Nhãn cho mọi ứng viên JavaScript của 84 nguồn: trợ lý AI đề xuất, chủ đề án rà từng ca cả 84
   nhãn (15/11; sửa 12, tách một ca thành bảy). Kết quả: 60 có lỗi, 11 an toàn, 13 chưa xác
   định; hợp mọi nguồn TP 122, FP 11; bước gạn chuyển đi 1 cảnh báo sai, gạn nhầm 0. Xem
   [js-labels-v0.3/](../../experiments/evaluation/js-labels-v0.3/README.md). Mã ứng dụng thật ngoài các package này
   vẫn chưa có nhãn. Người rà thứ hai: gói rà mù cho 38 đơn vị (15/11) được Codex trả lời ngày 18/11
   theo yêu cầu của chủ đề án (trùng 34/38, kappa 0,79; `agreement-codex.json`); chưa có người rà là con người.
4. Bằng chứng gạn cho các loại cảnh báo sai JavaScript còn lại (giá trị đã kiểm tra hoặc trích
   dẫn, giá trị nội bộ, lời gọi không qua shell); G5 (lệnh chỉ gồm hằng và số) không gạn gì trên H2; bộ định vị chưa thấy lời gọi qua
   `_child_process.default.exec` của mã Babel (`git-parse`); cách biểu diễn một cảnh báo liên quan
   tới nhiều lời gọi (14 cảnh báo còn ở hàng U, xem `js-matching-v0.3/READING.md`).
5. Duyệt văn bản ba chương, chuyển sang mẫu trình bày của Học viện; sửa danh mục tài liệu tham
   khảo theo bảng đối chiếu ở cuối Chương 1 ([1], [6], [8] sai tác giả; không tìm thấy [9]).
6. Quyết định có thu hẹp nguyên tắc "chạy dở thì giữ" xuống mức tệp hay không: hiện một tệp
   không phân tích được tắt bước gạn của cả lượt quét dùng hồ sơ đơn, hoặc của cả nhóm ở hồ sơ ghép.
7. Phiếu rà soát (kết luận đúng/sai của người rà) nếu cần đo với người dùng.
