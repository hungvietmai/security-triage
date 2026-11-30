# Tiến độ hoàn thiện đề án

Ghi lại để tiếp tục khi phiên làm việc bị gián đoạn. Cập nhật lần cuối: 2026-11-30.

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

- **30/11 — CWE-78 Python hai hướng:** đã xây B1/B2 và `evidence-list-py-v1`; cổng v0.1
  trên 36 snapshot phát triển đạt (B1 4/4, thêm 33/36; B2 3/3, thêm 30 ≤ 76, không gạn
  mục có nhãn). Chủ đề án chọn v0.2 / composite v0.34 đưa B2-only sang tham khảo: 30 lượt
  completed đổi 341/360 thành **97/604 review/reference**, không đổi disposition
  (0/264 mục B2 có sink). Chưa đăng ký. H6-Py hoàn tất danh sách metadata lúc
  **2026-11-29T17:39:24Z**: 8 650 advisory, nhiều nhất 4 ca đủ điều kiện (A 3, B 1, A0 0).
  A đã xét hết 90/90 nên lượt mở rộng một lần đã đăng ký trước không thêm được ca nào;
  bảng chính không thể đạt 12 ca. Kết luận theo quy tắc đã chốt: **"không đủ dữ liệu"**,
  biết trước khi tải hay quét; **không tải gì, không quét gì**. Lỗi kiểm trùng tên kho
  `roxy-wi/roxy-wi` / `hap-wi/roxy-wi` chưa sửa trong script đã chốt, không đổi kết luận.
  D1/D2 về ghim thành viên được công bố; D3 ghi lượt lập danh sách dùng `SSL_CERT_FILE`
  trỏ tới certifi vì kho chứng chỉ Windows thiếu chứng chỉ gốc mới của GitHub.
  Khảo sát nguồn mới theo yêu cầu của chủ đề án ngày 2026-11-30 chỉ đếm siêu dữ liệu,
  chưa chọn ca, chưa quét: advisory H6 đã loại có chỉ dấu Python còn 35 (2 có bản vá xác
  định được); pip CWE-88 đã duyệt còn 0; tìm từ khóa NVD với commit GitHub trong kho
  Python còn 10 (khoảng 2–4 ca chèn lệnh hệ điều hành theo mô tả). Bản xuất PyPI của OSV
  đã tải với sự đồng ý của chủ đề án, 38 353 940 byte, thêm nhiều nhất 1 ứng viên mới.
  Cùng 3 ca A đủ điều kiện của H6-Py, người điều phối ước lượng khoảng **6–9 ca tiềm năng**
  trước khi dựng và gán nhãn, dưới ngưỡng tối thiểu 12. Theo điều kiện đã nêu khi chủ đề án
  duyệt tải, **đo trên dữ liệu mới cho CWE-78 Python dừng ở đây**; chỉ giữ bằng chứng trên
  dữ liệu phát triển (cổng 36 snapshot; thành viên v0.2 chưa đăng ký).
  [Kết quả khảo sát](../../artifacts/cwe78-py-survey/READING.md).
  [Kết quả danh sách](../../artifacts/cwe78-py-h6/LISTING-RESULT.md),
  [sai lệch D1–D3](../../artifacts/cwe78-py-h6/DEVIATIONS.md),
  [kế hoạch và giới hạn đã biết](../plans/cwe78-py-both.md),
  [ghi chú chuyển tiếp](../../artifacts/cwe78-py-both/gate/V0.2-NOTE.md).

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

29. Thí điểm CWE-1471 trên JavaScript/TypeScript (18/11, chưa commit).
   - Gói `rules/codeql/parser-differential-js-v0.1` (truy vấn ghép bước kiểm tra với bộ đọc cùng đọc `Content-Type`),
     quy tắc đối chiếu G7 trong backend, thành viên `parser-differential-js-v0.1`, hồ sơ thử nghiệm `multi-cwe-v0.10`.
   - Hono (ca phát triển): CodeQL và Semgrep bỏ sót; G7 phân biệt trước và sau vá theo lớp của advisory (cùng một mục
     rà ở cả hai). Fastify (ca giữ lại, khóa lúc 16:10:44Z) và Qwik (ca giữ lại thêm sau khóa, cùng tiêu chí):
     không cấu hình nào trúng. Phụ lục: GHSA-92p4 của Hono xác nhận các giá trị G7 nêu ở bản vá đầu.
   - Nghi vấn "bản vá chưa kín" ghi riêng ở `artifacts/cwe1471-eval/NOTE-HONO-RESIDUAL.md`: đã được nhà bảo trì công bố.
   - Bộ hiện vật [cwe1471-js-v0.10/](../../experiments/evaluation/cwe1471-js-v0.10/README.md); Chương 2, Chương 3 §3.3.8,
     [plans/multi-cwe.md §30](../plans/multi-cwe.md) đã cập nhật.
30. SSRF đã công bố trên các dự án MCP độc lập (19/11, chưa commit): phương án dự phòng mà §3.3.8 khuyến nghị.
   - Kiểm kê 3 275 advisory CWE-918; nhóm G1 (tham số công cụ MCP đi tới yêu cầu HTTP) có 12 kho độc lập, chia 4 phát
     triển / 8 giữ lại; giao thức khóa 08:04:00Z, khóa thành phần 09:42:12Z, tập giữ lại đo một lần.
   - Thành phần thử: gói `rules/codeql/ssrf-mcp-{py,js}-v0.1`, thành viên `ssrf-v0.2`, hồ sơ thử nghiệm `multi-cwe-v0.11`.
   - Tập giữ lại: CodeQL riêng 0/8, `v0.9` 0/8, Semgrep riêng 3/8, hồ sơ mới 2/8 (đều nằm trong 3 kho Semgrep thấy).
     Theo luật đã khóa: dừng, không tích hợp. Chương 3 §3.3.9, [plans/multi-cwe.md §31](../plans/multi-cwe.md);
     hiện vật ở `artifacts/cwe918-mcp-eval/` (chưa có bản trong Git).
31. CWE-89 Python khi quét cả kho, trên dự án độc lập (19/11, chưa commit, không đổi mã):
   - 115 advisory CWE-89 của `pip`; 19 kho có ca, không trùng SVEN hay tập đã dùng; 4 kho vượt giới hạn tải, 15 kho đo
     được; giao thức khóa 14:55:41Z trước mọi lượt chạy; mỗi snapshot một lần mỗi nhánh.
   - CodeQL riêng 0/15, Semgrep 10/15, Bandit 11/15, hợp 14/15; Bandit bổ sung 4 kho, thêm 628 mục rà ở 10 kho.
   - Phép gộp 2 709 → 1 716 (−37 %), không mất cảnh báo của ca đúng; chấm lại và tải lại cho cùng kết quả.
   - Quy tắc mục 23 cho "bật thường xuyên" nhưng đảo khi bỏ rucio; đo bổ sung bỏ tệp kiểm thử cho mọi công cụ cho "chỉ
     khi rà sâu" và đảo khi bỏ DIRAC. Khuyến nghị: Bandit cho CWE-89 ở chế độ rà sâu (chưa đổi hồ sơ).
   - Chương 3 §3.3.10 và kết luận đã cập nhật; [plans/multi-cwe.md §32](../plans/multi-cwe.md); hiện vật ở
     `artifacts/cwe89-repo-eval/` (chưa có bản trong Git).
   - Đối chiếu sau đo (20/11): trong cơ sở dữ liệu lượt quét cục bộ, sáu kho của tiêu chí nới chỉ có lượt của chính đợt;
     đã ghi vào §3.3.10.
32. Hai chế độ quét CWE-89 Python và quy trình sử dụng (19–20/11, chưa commit):
   - **Sản phẩm:**
     - hồ sơ `multi-cwe-v0.12` (quét thường, mặc định của form) và `multi-cwe-v0.13` (rà sâu: Bandit xuất JSON rồi
       chuyển sang SARIF);
     - báo cáo ghi các bước đã chạy theo nhóm;
     - `GET /scans/{id}/compare/{baseline}`: mục mới, mục đã gộp, truy vết SARIF, dữ liệu thiếu;
     - CLI `tools/triage_cli.py`;
     - kịch bản CI `docs/demo/ci/`.
   - **Đợt kiểm chứng:**
     - 3 ca có nhãn và 6 kho chưa có nhãn; giao thức chốt 17:09:56Z;
     - 24/24 lượt kết thúc;
     - phát hiện 2/3 ở cả hai chế độ;
     - rà sâu thêm 387 mục (cận dưới: datasette thiếu dữ liệu Bandit; 447 với `multi-cwe-v0.13`).
   - **Sau đo:**
     - sửa ba lỗi hiển thị;
     - Bandit xuất JSON (`multi-cwe-v0.13`), nghiệm thu trên 7 commit: cùng cảnh báo và cùng mục với v0.9 ở 6 commit,
       datasette lấy lại 110 cảnh báo.
   - **Tài liệu:** Chương 3 §3.3.11 và kết luận; [plans/multi-cwe.md §33](../plans/multi-cwe.md); trình diễn:
     `docs/demo/README.md`, Flow 3.
   - **Hiện vật:** `artifacts/cwe89-modes/` (chưa có bản trong Git).
33. Kiểm toán Bandit và CWE-78 Python trên kho độc lập (20/11, chưa commit):
   - **Kiểm toán** (`artifacts/bandit-audit/`): 684 lượt, 655 sạch. Không vị trí có nhãn nào bị ảnh hưởng; ghi chú cận
     dưới đã thêm vào §3.3.2(g) và §3.3.10.
   - **Sản phẩm:** hồ sơ `command-injection-v0.5` (Bandit của bộ điều hợp chính đọc JSON), có kiểm thử và lựa chọn
     trong form.
   - **Đợt E9** (`artifacts/cwe78-py-eval/`): 14 ca ở 14 kho. Quy trình đầy đủ 11/14, CodeQL 3/14; K1–K3 đạt.
   - **Bước 4:** nguyên mẫu nối bộ chạy chung; tập dự trữ E10 (5 kho) không có ca mà một bước nối áp dụng được (+0 ca,
     23 mục), nên không tích hợp.
   - **Bước 5:** đo riêng lượt bị tắt gạn (E9: 4/28, 0 mục mất). Hồ sơ thử nghiệm `command-injection-v0.6` gạn theo
     từng mục khi chạy dở; ba tình huống kiểm thử đạt; tập 6 kho chọn theo cơ chế cho 0 mục gạn thêm, nên chưa đủ dữ
     liệu ([plans/multi-cwe.md §35](../plans/multi-cwe.md)).
   - **Tài liệu:** Chương 3 §3.3.12–3.3.14, kết luận, [plans/multi-cwe.md §34](../plans/multi-cwe.md).

34. Xếp ưu tiên danh sách rà theo bằng chứng (20/11, chưa commit):
   - **Chốt G2:**
     - SARIF đã lưu xác nhận lý do v0.6 giữ cả lượt cpython: Semgrep chỉ nêu tên tệp trong nội dung thông báo;
     - đối chứng hoàn tất: v0.5 và v0.6 cùng gạn `clear.py`.
   - **Sản phẩm:**
     - hồ sơ thử nghiệm `multi-cwe-v0.14`;
     - `GET /scans/{id}/units?order=queue|evidence`, với lý do ưu tiên của từng mục;
     - nút chuyển thứ tự và cột "Lý do ưu tiên" trong giao diện.
   - **Đo một lần** (`artifacts/ranking-eval/`): giao thức chốt trước, bổ sung A1 chốt trước khi chạy, 1000 lần xáo.
     - CWE-89: ngang thứ tự theo mức nghiêm trọng, vượt thứ tự mã băm hiện tại.
     - CWE-78: 1 kho tăng.
     - Không tích hợp ([plans/multi-cwe.md §36](../plans/multi-cwe.md), Chương 3 §3.3.15).

35. Phép so sánh hai lượt quét lớn (20/11, chưa commit):
   - **Sửa lỗi:** thiếu phép nối làm truy vấn đơn vị thành tích Descartes. Cặp cpython từ lỗi hết bộ nhớ sau 283 giây
     xuống 0,07–0,12 giây qua HTTP; kết quả mem0 không đổi từng byte.
   - **Giao diện:** trang so sánh, truy về SARIF gốc; Playwright toàn stack đạt 3/3.
   - **Mức nghiêm trọng:** không đưa vào giao diện, vì chỉ 1 kho đạt
     ([plans/multi-cwe.md §37](../plans/multi-cwe.md)).
36. Giảm khối lượng rà sâu CWE-89 Python (20/11, chưa commit):
   - **Phạm vi tệp:**
     - `multi-cwe-v0.15`, `multi-cwe-v0.16`, migration 0009 (trạng thái `out_of_scope`);
     - báo cáo có bảng tệp ngoài phạm vi, giao diện có danh sách "Ngoài phạm vi rà";
     - Playwright toàn stack 2/2.
   - **Gộp cùng điểm:** `multi-cwe-v0.17`, thử nghiệm. Trên tập kiểm độc lập chỉ giảm ở 1/7 kho.
   - **Số liệu:** Chương 3 §3.3.16, [plans/multi-cwe.md §38](../plans/multi-cwe.md),
     `artifacts/cwe89-deep-eval/REPORT-DEEP.md`.
37. CWE-79 JavaScript/TypeScript, luật ghép HTML không thoát (21/11, chưa commit; không đổi mã sản phẩm):
   - **Phân tích:** 49 ca cả hai công cụ bỏ sót và các nhóm luật Semgrep tốn mục rà, trên dữ liệu đã lưu của tập E5.
   - **Luật:** tám luật Semgrep. Giao thức chốt 05:01:59Z trước khi dựng tập kiểm.
   - **Tập kiểm:** 46 ca GHSA npm mới, đo một lần: R 12 ca thêm ở 12 kho, 223 mục mỗi ca. Không tích hợp.
   - **Số liệu:** Chương 3 §3.3.17, [plans/multi-cwe.md §39](../plans/multi-cwe.md).
38. CWE-78 Python, thiết kế lại luồng và thẩm định theo từng lý do (23/11, chưa commit):
   - **Thiết kế:**
     - đối chiếu với đề cương, sơ đồ luồng;
     - thành phần dùng lại và sửa;
     - đầu vào và đầu ra từng bước.
   - **Sản phẩm:** hồ sơ `command-injection-v0.7`, quy tắc G8, gói luật Semgrep v0.2, sổ lý do trong SARIF và trên giao
     diện. Có kiểm thử đơn vị, tích hợp và giao diện.
   - **Tập kiểm:** 11 ca NVD mới, giao thức chốt 05:23:32Z. Không đạt đồng thời hai mục tiêu:
     - CodeQL có 0 cảnh báo sai đã xác nhận;
     - `v0.7` có 8 ca, gạn 34 mục đều sai (270 → 236 mục); sổ lý do không đổi quyết định nào trên tập này.
   - **Số liệu:** Chương 3 §3.3.18, [plans/multi-cwe.md §40](../plans/multi-cwe.md).
39. CWE-22 Python, sổ lý do cho thẩm định có bằng chứng (23/11, chưa commit):
   - **Sản phẩm:** hồ sơ `path-traversal-v0.4`, `app/triage/safety_ledger.py`, vị trí SARIF của từng cảnh báo trong chi
     tiết mục, cột luồng và nút mở kết quả SARIF trên giao diện. Có kiểm thử đơn vị, tích hợp, giao diện và trình duyệt
     trên stack đầy đủ.
   - **Đối chứng:** CodeQL riêng, `v0.2`, `v0.4` trên 4 kho đã lưu; phát lại 3 114 vị trí; SARIF đợt C; quyết định
     lịch sử đợt B. Quyết định trùng `v0.2` ở mọi phép đo; sổ lý do bổ sung khả năng truy vết.
   - **Số liệu:** Chương 3 §3.3.19, [plans/multi-cwe.md §41](../plans/multi-cwe.md).
40. CWE-22 trên Python và JavaScript/TypeScript: sửa D6, sổ lý do cho G6, tập kiểm mới (23/11, chưa commit):
   - **Sản phẩm:**
     - hồ sơ `path-traversal-v0.5`, `path-traversal-js-v0.4`, `multi-cwe-v0.18`;
     - `app/triage/safety_ledger_v2.py`, `app/triage/path_evidence_ledger.py`;
     - cột "Bằng chứng G6" trên giao diện;
     - pack thử nghiệm `rules/codeql/path-traversal-strict-js-v0.1/`.

     Có kiểm thử đơn vị, tích hợp, giao diện và trình duyệt trên stack đầy đủ.
   - **Tập kiểm:** 24 ca NVD mới cộng 10 kho chọn theo cơ chế G6. Kết quả: 5/5 ca giữ, 0 ca thêm, 19 = 19 cảnh báo sai
     đã xác nhận. Không đạt hai mục tiêu.
   - **Tích hợp:** `multi-cwe-v0.18` là chế độ quét thường, mặc định của form từ 23/11 tới 24/11 (sau đó
     `multi-cwe-v0.19`, nay `multi-cwe-v0.21`), vì truy vết.
   - **Số liệu:** Chương 3 §3.3.20, [plans/multi-cwe.md §42](../plans/multi-cwe.md).
41. CWE-78 Python: chứng minh lệnh hằng rộng hơn, Joern làm nguồn kiểm thứ hai (23–24/11, chưa commit):
   - **Hướng dừng:** nhóm rà trước theo luồng dữ liệu, thử ở CWE-89 trên 15 kho đã lưu: 0 mục với nguồn từ xa, 72 %
     danh sách khi thêm tham số hàm. Dừng theo tiêu chí chốt trước.
   - **Sản phẩm:** hồ sơ `command-injection-v0.8`, quy tắc G9, `app/triage/const_origin.py`, bộ điều hợp
     `app/scanners/joern.py`, script `rules/joern/const-origin-v0.1/`, image Joern `tools/joern/`, Joern tùy chọn
     trong image worker (`JOERN_IMAGE`), nhãn trên giao diện. Có kiểm thử đơn vị và tích hợp; nghiệm thu bằng Joern
     thật trong image worker và ba lượt quét tổng hợp trên stack đầy đủ.
   - **Dữ liệu phát triển (chưa đo trên tập kiểm):** G9 gạn thêm 30 mục so với `v0.7` ở 11 kho NVD, và
     27 mục so với `v0.5` ở 14 kho của đợt 20/11 (khoảng 10 mục là phần riêng của G9, 17 mục G8 cũng gạn được);
     không ứng viên đúng hay ở vị trí ca nào bị chứng minh. Chưa kết luận được hai mục tiêu.
   - **Còn thiếu:** bằng chứng chưa vào `experiments/evaluation/`. Phép đo trên tập mới: điểm 42.
   - **Chạy thử trên mã thật:** bốn snapshot phát triển qua stack thật; số mục bị gạn trùng phép phát lại ở cả bốn.
   - **Số liệu:** Chương 3 §3.3.21, [plans/pipeline-v2.md](../plans/pipeline-v2.md).
42. CWE-78 Python, tập kiểm thứ hai (24/11, chưa commit):
   - **Nguồn:** bộ lọc `cweId` của NVD bỏ sót bản ghi được bên báo cáo gắn CWE-78/77; bốn tầng nguồn chưa dùng, 224
     kho đã xét hết, 11 ca.
   - **Giao thức:** chủ đề án duyệt bản nháp 2; chốt 11:10:05Z (57 tệp băm, image khóa `cwe78-heldout2-lock`).
   - **Kết quả:** CodeQL 2 ca, Semgrep 6, Bandit và pipeline 10. Thẩm định gạn 38/235 mục, đều sai, không mất ca.
     Theo thước đo trước–sau đã chốt, cả hai mục tiêu đạt; `v0.7` một mình cũng đạt; G9 thêm 5 mục; so với
     CodeQL (K3) không đạt.
   - **Quyết định của chủ đề án (24/11):** tích hợp cả hai, xem mục 43.
   - **Số liệu:** Chương 3 §3.3.22, `artifacts/cwe78-heldout2/REPORT-HELDOUT2.md`.
43. Hai chế độ quét với thành viên CWE-78 mới, và hướng mở rộng (24/11, chưa commit):
   - **Hồ sơ:** `multi-cwe-v0.19` (quét thường, mặc định của form từ 24/11 tới 25/11) là `multi-cwe-v0.18` với
     `command-injection-v0.7`; `multi-cwe-v0.20` (rà sâu, tới 25/11) là `multi-cwe-v0.13` với
     `command-injection-v0.8`. Chỉ thành viên CWE-78 đổi.
   - **Mã:** đăng ký hai hồ sơ; `joern-confirm` là bước bằng chứng của nhóm CWE-78; giới hạn mềm của tác vụ quét
     15 720 giây, giới hạn cứng 17 220 giây.
   - **Nghiệm thu:** trên dữ liệu phát triển, 16 lượt quét, 52 phép kiểm đạt. Nhóm CWE-78 cho đúng quyết định của hồ
     sơ đơn ở ba đầu vào có mốc so (mẫu tổng hợp, backintime, ajenti); bốn nhóm khác như chế độ cũ ở ajenti và pygoat;
     rà sâu trên worker không có Joern quét xong và quyết định như quét thường. Lúc đó hai hồ sơ ghép chưa được đo trên
     tập kiểm nào; chúng được đo ngày 25/11 (mục 45).
   - **Hướng mở rộng (kế hoạch):** phạm vi rà cho mã kiểm thử, điểm thực thi do dự án định nghĩa, quy tắc gạn mới; mỗi
     việc có cổng trên dữ liệu phát triển.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 11 và 12.
44. Việc A của hướng mở rộng, và cách đọc hai yêu cầu (25/11, chưa commit):
   - **Chủ đề án (24/11):** chọn việc A; "tốt hơn một công cụ" là tốt hơn một số công cụ tiêu biểu, so từng công cụ
     một; mục tiêu chính là giảm cảnh báo sai; được thử mọi cách.
   - **So từng công cụ (đọc lại hai tập đã chấm):** bằng Bandit về số ca, ít cảnh báo sai hơn (33 so với 67; 25 so với
     62); nhiều ca hơn Semgrep và CodeQL; không công cụ nào hơn pipeline ở cả hai yêu cầu. Phép so với Bandit là
     kết quả trước–sau dưới tên khác; cách đọc được nêu sau khi hai tập đã chấm.
   - **Đã xây:** phạm vi rà sau thẩm định cho CWE-78 Python; hồ sơ thử nghiệm `command-injection-v0.9`, `v0.10`,
     `multi-cwe-v0.21`, `v0.22`. Không sửa tệp đã khóa.
   - **Nghiệm thu:** 14 lượt quét trên dữ liệu phát triển, 64 phép kiểm đạt; ipython từ 68 còn 51 mục rà CWE-78.
   - **Chưa làm lúc đó:** đo trên tập kiểm (mục 45); quyết định đưa lên làm chế độ quét (mục 46); việc B, C.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 13; Chương 3 §3.3.23.
45. CWE-78 Python, tập kiểm thứ ba (25/11, chưa commit):
   - **Quyết định của chủ đề án:** đo trước khi đổi chế độ quét; chốt bản nháp giao thức ngày 25/11.
   - **Giao thức:** băm 19:50:25Z ngày 24/11 (UTC), 92 tệp, image khóa `cwe78-heldout3-lock`; năm sai lệch S1–S5.
   - **Tập:** 173 kho xét hết, 1 ca; quét 7 kho, 49 lượt (một kho chạy dở ở CodeQL và bước bằng chứng Semgrep); 30 gói nhãn, hai tác tử.
   - **Kết quả:** phát hiện chưa đủ dữ liệu (ca duy nhất không ai tìm được); phạm vi rà 147 → 66 và 121 → 64 mục, 13 mục
     bị đưa ra có nhãn sai, 0 đúng, 67/81 chưa gán nhãn; thẩm định gạn 9 và 35 mục, 0 đúng. Khuyến nghị theo quy tắc chốt trước:
     đủ điều kiện đổi; "không mất ca" chỉ đạt theo nghĩa rỗng.
   - **Sau đó:** chủ đề án quyết định đổi chế độ (mục 46). Các nguồn Python độc lập đã biết đã dùng hết.
   - **Số liệu:** Chương 3 §3.3.24, `artifacts/cwe78-heldout3/REPORT-HELDOUT3.md`.
46. Đổi hai chế độ quét sang hồ sơ có phạm vi rà (25/11, chưa commit):
   - **Quyết định của chủ đề án:** đổi, sau kết quả của mục 45. Quét thường là `multi-cwe-v0.21` (mặc định của form),
     rà sâu là `multi-cwe-v0.22`; `multi-cwe-v0.19` và `v0.20` còn trong form với nhãn "bản trước 25/11".
   - **Mã:** thứ tự, nhãn và mô tả của form; mặc định của hộp thoại tạo lượt quét; mô tả trường `profile` của API và
     kiểu API sinh lại. Không đổi hồ sơ, mô-đun đã băm, image worker hay mặc định của API.
   - **Đọc kèm:** phạm vi rà là quyết định theo tệp, không phải bằng chứng; "không mất ca" trên tập kiểm thứ ba chỉ
     đạt theo nghĩa rỗng; hồ sơ quét thường có phạm vi so với Bandit trên cùng tệp là chưa đủ dữ liệu; khi bật phạm
     vi rà, rà sâu chỉ ít hơn quét thường 2 mục trên tập đó.
   - **Chưa làm:** Playwright trên stack đầy đủ cho hai chế độ mới, CI; việc B, C.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 15.
47. Mở rộng trên năm nhóm lỗi: ba cổng chốt trước (25/11, chưa commit):
   - **Yêu cầu của chủ đề án:** giải pháp trên nhiều nhóm, không dồn vào một nhóm.
   - **Cách làm:** cổng viết và băm trước khi tính (`artifacts/multi-family/`); tính lại từ đầu ra đã lưu của năm
     nhóm bằng bốn tác tử, năm script tái lập được; một nhánh mới chạy trên 60 bản đã lưu.
   - **Kết quả:** cả ba cổng không đạt. Phạm vi rà chỉ có tác dụng rõ ở CWE-78 và CWE-89 Python; công cụ bắt mẫu
     thứ hai tốn 43–562 mục cho mỗi ca thêm; mô hình đe dọa `local` thêm 995 mục, tốt nhất 61–115 mục cho mỗi ca.
   - **Đã xây:** `multi-cwe-v0.23`, `multi-cwe-v0.24` (thử nghiệm); 6 kiểm thử mới; nghiệm thu 14/14 trên stack
     dựng lại.
   - **Chưa làm:** nguồn có mục tiêu hẹp (MCP, lời gọi công cụ từ LLM) cho các nhóm ngoài CWE-918; tập kiểm mới trên
     nhiều nhóm (chờ chủ đề án chốt).
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 16; Chương 3 §3.3.25.
48. Cổng thứ tư: mô hình mở đề xuất nguồn, CodeQL chứng minh (25/11, chưa commit):
   - **Quyết định của chủ đề án:** LLM chỉ đề xuất nguồn; mô hình mã nguồn mở, chạy cục bộ trong ứng dụng; không tự
     huấn luyện; thử từng mô hình một.
   - **Cách làm:** ngoài ứng dụng, ở `artifacts/multi-family/llm/`. Truy vấn CodeQL với tham số điểm vào làm nguồn;
     Ollama trong Docker với GPU; `qwen2.5-coder:14b` rồi `gpt-oss:20b`, cùng câu nhắc; chỉnh trên 60 ca, cổng
     `GATES-4.md` chốt trước khi chạy 43 ca của phần cổng; xác nhận tay từng ca thêm.
   - **Kết quả:** không mô hình nào qua cổng nhiều nhóm; cả hai chỉ đạt ở CWE-918 Python. `gpt-oss:20b` ở CWE-22
     JS/TS đủ số ca và số mục nhưng không qua điều kiện ổn định (9,3 % so với 5 %).
   - **Không xây gì trong ứng dụng.** Container `st-ollama` và hai mô hình (9,0 GB và 13,8 GB) còn trên máy, ngoài
     Compose.
   - **Chưa làm:** xin ý kiến giảng viên hướng dẫn về vai trò của LLM (ngoài cam kết 18). Nếu chủ đề án muốn thử
     tiếp: mô hình khác với đúng cổng này (được phép, nhưng mô hình được chọn sau khi đã xem kết quả), hoặc luật khác
     với cổng mới trên ca chưa dùng (còn 22 ca CWE-79 và 11 ca CWE-918 JS/TS; ba ô còn lại hết ca).
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 17; Chương 3 §3.3.26;
     `artifacts/multi-family/DEVIATIONS.md` (T1–T11).
49. Cổng cho bước gạn CWE-89 Python (25/11, chưa commit):
   - **Quyết định của chủ đề án:** làm cho CWE-89 Python điều đã làm cho CWE-78 Python. Hướng LLM của mục 48 chưa có
     quyết định dừng hay tiếp; không việc nào của nó đang chạy.
   - **Cách làm:** ở `artifacts/cwe89-values/`, ngoài ứng dụng. Bộ chứng minh `sql-value-proof-v1` (37 ca tổng hợp);
     cổng băm lúc 13:31:33Z; chạy lại trên đầu ra đã lưu của 24 snapshot phát triển và 7 kho của đợt 20/11; hai tác
     tử đọc mù 64 hồ sơ (41 mục được chứng minh, 23 mồi).
   - **Kết quả:** lý do `values_not_data` qua cổng (an toàn, 38/38 đọc là sai, có ở 3 kho của khối chưa xem). Phần
     chứng minh được là 99/1 671 (5,9 %) và 7/293 (2,4 %) mục rà sâu. Chỉ có tác dụng ở chế độ rà sâu (mục chỉ
     Bandit báo).
   - **Không xây gì trong ứng dụng.** Qua cổng chưa cho phép gạn: còn thiếu nguồn xác nhận thứ hai (chưa thiết kế) và
     phép đo trên kho mới.
   - **Chưa làm, chờ chủ đề án:** xây thành viên thử nghiệm và đo trên kho mới (tối đa 12 kho GHSA chưa dùng có bản
     vá chạm tệp `.py`; chưa kiểm giới hạn tải), hoặc dừng vì mức giảm nhỏ.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 18; Chương 3 §3.3.27;
     `artifacts/cwe89-values/DEVIATIONS.md` (V1–V15).
50. Xây quy tắc G10 cho CWE-89 Python (25/11, commit `fe9b47b..eb5bb68`):
   - **Quyết định của chủ đề án:** xây tiếp sau cổng của mục 49.
   - **Nguồn xác nhận thứ hai:** gói CodeQL `rules/codeql/sql-text-evidence-py-v0.1` (truy vấn đối chứng và truy vấn
     bằng chứng; 33 ca tổng hợp). Trên ba kho phát triển: xác nhận 89/89 mục, không chứng minh mục nào hệ thống từ
     chối.
   - **Trong ứng dụng:** `app/triage/sql_text_proof.py` (`sql-value-proof-v2`, chứng minh ít hơn bản cổng đúng 2
     mục), `app/triage/sql_text_evidence.py` (G10), `profiles/sql-injection-v0.9/`, `profiles/multi-cwe-v0.25/`
     (thử nghiệm, có trong form); 59 kiểm thử mới.
   - **Nghiệm thu trên stack dựng lại, hai kho phát triển:** DIRAC 10/10 phép kiểm, 37 mục bị gạn, trùng đúng dự
     đoán, danh sách rà CWE-89 của kho 406 → 369; erpnext 5/5, 57 mục bị gạn (51 trong phạm vi rà đúng như dự đoán,
     6 ở tệp kiểm thử).
   - **Phép đo trên dữ liệu mới:** làm ngày 26/11, ở mục 51.
   - **Lưu ý:** `profile.py`, `families.py` và `detection.py` đổi (thêm đường tùy chọn). Bốn mục vốn khớp nay lệch ở
     ba tệp băm của các đợt trước (tập kiểm thứ ba; tập kiểm CWE-89 20/11; tập kiểm CWE-22 23/11). Tệp băm không
     được sửa; danh sách ở `artifacts/cwe89-filter/manifest-state.json`.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 19; `artifacts/cwe89-filter/NOTES.md`.

51. Đo quy tắc G10 trên dữ liệu mới (26/11; tài liệu chưa commit, dữ liệu ở `artifacts/` không vào Git):
   - **Quyết định của chủ đề án:** làm cả hai cách đo (ca có nhãn mới từ NVD; kho chưa từng quét), và chấp nhận sai
     lệch D1 cho phần B ("Tải Cả A và B").
   - **Dữ liệu:** 8 ca có nhãn tìm ở phần NVD mà bộ lọc `cweId` bỏ sót (11 455 bản ghi bị bỏ sót, 242 kho chưa dùng);
     9 kho chưa từng quét. Tải 53 MB; `apache/superset` vượt 50 MB.
   - **Kết quả theo bảng đã chốt:** G10 không an toàn như đã xây. Toàn vẹn đạt 17/17 kho; không mất ca đạt nhưng chỉ
     2 ca được đếm; không gạn nhầm **không đạt** (5/24 mục bị gạn được đọc là "chưa xác định"); có giảm không đạt
     (64 mục bị gạn đều là mã kiểm thử ngoài phạm vi rà).
   - **Lỗi của giao thức, ghi lại và không sửa sau khi chấm:** hồ sơ đọc mù không cho thấy dòng gán hằng ở cấp mô-đun
     mà chứng minh dựa vào.
   - **Trạng thái:** `multi-cwe-v0.25` giữ là hồ sơ thử nghiệm. Chờ chủ đề án quyết định giữ hay ẩn nó khỏi form.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 20; Chương 3 §3.3.28;
     `artifacts/cwe89-g10-heldout/REPORT-G10.md`, `DEVIATIONS.md` (D1–D3, N1–N16).

52. Thử mô hình mở ở vai trò giải thích cảnh báo và gợi ý cách sửa (26/11; ngoài ứng dụng, chưa commit):
   - **Quyết định của chủ đề án:** tích hợp `gpt-oss` để giải thích và gợi ý cách sửa, danh sách rà không đổi; "nên
     thử nghiệm trước, thấy hợp thì dùng".
   - **Phép thử:** 66 mục CWE-89 Python có nhãn (19 lỗi thật, 27 báo sai, 20 chưa xác định), hai lần chạy, 6 mục cài
     chú thích; 7 tác tử chấm mù có đối chứng.
   - **Kết quả theo bảng đã chốt:** đủ điều kiện tích hợp giải thích và gợi ý sửa cho CWE-89 Python, không hiển thị
     nhận định (K3 6/27 và K7 57/66 không đạt); K2 (1/19) và K4 (6/66) đạt đúng ở ngưỡng; K5 đúng 16/19, gây hại 0.
   - **Cổng nhỏ thứ hai (chủ đề án cho làm tiếp):** lời nhắc không có nhận định, cửa sổ mã đã sửa, 57 mục mô hình chưa
     thấy. Không đạt: sai với mã 9/57 (ngưỡng 5), một gợi ý sửa gây hại (ngưỡng 0); các tiêu chí về giọng đạt. Theo
     bảng đã chốt: **không tích hợp**. Việc hỏi người hướng dẫn về vai trò LLM vẫn chưa làm.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 21; Chương 3 §3.3.29;
     `artifacts/llm-explain/REPORT-EXPLAIN.md`, `FIVE-OUTPUTS.md`, `gate2/REPORT-EXPLAIN-2.md`.
53. Quyết định mở rộng sang JavaScript/TypeScript (26/11):
   - **Quyết định của chủ đề án:** phát triển tiếp các nhóm lỗi hiện có cho JS/TS để chạy tốt và đạt hai yêu cầu; thay
     dòng "chưa mở rộng sang JavaScript" của kế hoạch.
   - **Đã làm:** rà hiện trạng JS/TS theo nhóm; gom số liệu đã lưu của CWE-78 JS/TS (5 ca mọi công cụ bỏ sót và cơ chế
     của từng ca, 14 mục sai theo cơ chế, 47 ứng viên advisory chưa dùng); ghi hai cổng có ngưỡng cho việc đầu.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 22.
54. CWE-78 JavaScript/TypeScript, bước đầu (26/11):
   - **Gạn theo bằng chứng:** dừng trước khi viết mã. Trên dữ liệu đã lưu, chứng minh lệnh hằng chỉ bác bỏ được 1–2
     trong 14 mục sai, dưới ngưỡng đã ghi.
   - **Đã xây (thử nghiệm):** bộ định vị `sink-locator-v2`, gói bốn luật `rules/semgrep/command-injection-js-v0.1`,
     bảng `rule-claims-v4`, thành viên `command-injection-v0.11` (JS/TS có thêm phạm vi rà cho thư mục kiểm thử),
     hồ sơ ghép `multi-cwe-v0.26`; đăng ký ở API và form, không phải chế độ quét.
   - **Cổng trên dữ liệu phát triển** (chạy lại 35 snapshot của H2 và 84 gói npm có nhãn bằng hai hồ sơ):
     - theo đúng bản chốt: "không đọc được", vì phép kiểm "nhánh gốc tái lập báo cáo đã lưu" sai ở 5 gói;
     - nguyên nhân là lỗi biểu diễn của bộ chạy lại; so từng ứng viên thì trùng 194/194 ở cả 119 nguồn;
     - với sai khác này (ghi sau khi thấy kết quả), mọi tiêu chí đạt: 5/5 ca bị bỏ sót được báo, không mất vị trí
       có nhãn nào, 21 mục rà thêm (0,18 mỗi nguồn), không vị trí có nhãn nào ra ngoài phạm vi rà.
   - **Giới hạn:** luật viết từ chính năm ca đó; ngoài chúng, luật mới chỉ tìm thêm 1 trong 13 vị trí bị bỏ sót.
     Hồ sơ mới thêm mục rà, không bớt cảnh báo sai.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 22; `artifacts/cwe78-js-ext/replay/`.
55. CWE-78 JavaScript/TypeScript, đo trên tập kiểm mới H3-JS (26/11):
   - **Chủ đề án duyệt tải** (26/11). Giao thức chốt băm trước khi tải; nhãn vị trí và bộ chấm chốt trước khi quét.
   - **Dữ liệu:** 49 advisory chưa dùng; 4 bị loại vì kho đã được vòng đo khác dùng; 30 ca dựng được; bảng chính
     21 ca ở 21 kho, 43 vị trí có nhãn. Hai người gán vị trí trùng nhau 30/30 ca; hai người đọc mù trùng 25/25 mục.
   - **Kết quả theo quy tắc chốt trước:** `command-injection-v0.11` đủ điều kiện đưa vào hai chế độ; không sai
     khác nào sau khi thấy kết quả.
     - Phát hiện: 18/21 ca (hồ sơ cũ 13; Semgrep 11, ESLint 9, CodeQL 8), không mất ca nào; 5 ca chỉ có nhờ luật
       `promisify(exec)` của dự án, ba luật còn lại không báo gì.
     - Chi phí: 24 mục rà thêm trên 26 snapshot (0,92; ngưỡng 1,0), trong đó 14 có lỗi, 9 an toàn.
     - Yêu cầu 1 không đạt với công cụ nào: 28 mục sai có nhãn so với 6–7 của một công cụ.
   - **Tích hợp (quyết định của chủ đề án, 26/11):** chế độ quét thường là `multi-cwe-v0.26`, chế độ rà sâu là
     `multi-cwe-v0.27` (thành viên CWE-78 `command-injection-v0.12`: Python của `v0.10`, JS/TS của `v0.11`); mặc
     định của form đổi theo; hai chế độ cũ còn trong form với nhãn "bản trước 26/11".
   - **Chưa làm:** người rà là con người cho nhãn; cơ chế gạn cho CWE-78 JS/TS (yêu cầu 1).
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 22.7; Chương 3 §3.3.31;
     `artifacts/cwe78-js-heldout/REPORT.md`.
56. CWE-78 JavaScript/TypeScript, yêu cầu 1: cổng C2-JS trên dữ liệu đã lưu (26/11), kết luận "dừng":
   - **Yêu cầu của chủ đề án:** đưa CWE-78 JS/TS lên ngang Python ở cả hai yêu cầu. Yêu cầu 2 đã đạt (mục 55).
   - **Cách làm:** kiểm kê 241 mục đang rà có nhãn của `command-injection-v0.11` trên H3-JS, H2 và J1 (57 mục sai);
     cổng có ngưỡng, bộ chứng minh và bộ chấm chốt băm trước khi chạy; chạy một lần. Không quét lại, không đổi mã
     ứng dụng hay hồ sơ.
   - **Cơ chế thử:** chứng minh lệnh có nguồn gốc hằng (M1); gộp cảnh báo CodeQL ở nơi dựng lệnh vào lời gọi chạy
     lệnh (M3).
   - **Kết quả theo bản chốt:** an toàn đạt (0 mục có lỗi bị chứng minh nhầm), không riêng một kho đạt (4 kho, 2
     tập); tỉ lệ gạn không đạt (12/57 và 11/37 so với ngưỡng 50 % và 40 %); so từng công cụ không đạt (0,683 so với
     0,731–0,769). Kết luận: dừng, không xây.
   - **Đọc thêm sau kết quả:** phần gạn theo bằng chứng, so được với Python, là M1 riêng: 6/57 (10,5 %; Python 51 %
     và 60 %); trên bảng chính H3-JS là 28 mục sai còn 25 (tỉ lệ mục đúng 0,594 lên 0,621). Sáu mục M3 gộp trên
     H3-JS là mục trùng lặp của cảnh báo CodeQL đúng, không phải cảnh báo sai được bớt.
   - **Sau đó:** chủ đề án hỏi còn cách nào không (ví dụ Joern) và yêu cầu chạy cổng mới (mục 57).
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 22.9; Chương 3 §3.3.32;
     `artifacts/cwe78-js-req1/RESULT.md`.
57. CWE-78 JavaScript/TypeScript, yêu cầu 1: cổng C3-JS với Joern trên dữ liệu đã lưu (26/11), kết luận "dừng, K1
    không đạt":
   - **Yêu cầu của chủ đề án:** chạy cổng mới với bộ lần ngược liên hàm bằng Joern.
   - **Cách làm:** kịch bản Joern `origin.sc` (hằng theo phạm vi, tham số và giá trị trả về của hàm chỉ được gọi
     trực tiếp trong tệp, phương thức chuỗi thuần, tùy chọn sau lệnh phải đọc được); thêm quy tắc R (thông điệp
     "Found require" của ESLint) và D (không qua shell, chương trình viết sẵn, dưới giả định A2 chưa được chấp nhận).
     164 ca tự viết qua Joern thật và 45 phép kiểm khô trước khi băm; băm lúc 11:16:20Z; chạy một lần.
   - **Kết quả theo bản chốt:** K1 không đạt (R đưa ra 3 mục có lỗi ở J1), nên dừng. K2 không đạt (29,8 %; có D
     35,1 %), K3 không đạt khi không có D (0,746 so với mốc 0,769) và đạt khi có D (0,789), K4 đạt.
   - **Bộ chứng minh trên Joern:** 0 trên 173 ứng viên có lỗi hay chưa xác định bị chứng minh; 14/57 mục sai được
     chứng minh (24,6 %; cổng C2 là 10,5 %; Python 51 % và 60 %), trong đó 4 nhờ lần ngược qua hàm.
   - **Đọc thêm sau kết quả:** không có R thì kết luận sẽ là "xây nếu chủ đề án chấp nhận A2", K3 qua sát một mục,
     tỉ lệ gạn 29,8 %, và ba mục D khớp đều ở một kho; văn bản cổng không cho bỏ R nên kết luận đã băm giữ nguyên.
   - **Chưa làm, chờ chủ đề án:** dừng hẳn yêu cầu 1 cho CWE-78 JS/TS, hay xây phép chứng minh như một cải thiện nhỏ
     (cần nguồn xác nhận thứ hai, nguồn ca mới và duyệt tải).
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 22.10; Chương 3 §3.3.33;
     `artifacts/cwe78-js-req1/c3/RESULT-C3.md`.
58. CWE-78 JavaScript/TypeScript: luồng riêng theo bằng chứng (26–27/11), đã xây, đã đo, kết luận "không đạt":
   - **Yêu cầu của chủ đề án:** thiết kế lại quy trình cho phù hợp JS/TS; tách JS/TS và Python thành hai luồng;
     chọn phương án có truy vấn nguồn MCP; đo trên dữ liệu mới, thiếu thì tìm thêm.
   - **Đã xây:** `command-injection-js-v0.1` (truy vấn `st/cwe-78-js/mcp-command-injection`, danh sách rà theo bằng
     chứng `evidence-list-v1`), `family-composition-v0.3`, `multi-cwe-v0.28` (thử nghiệm, chưa đăng ký vào ứng
     dụng). Kiểm thử backend đạt (1253 đạt, 2 bỏ qua, độ phủ 93,42 %).
   - **Dữ liệu phát triển:** hồ sơ mới chạy trọn vẹn trong ảnh đo trên ba snapshot của H3-JS; cảnh báo chuẩn và mọi
     mục bằng lượt `v0.11` đã lưu; cảnh báo MCP đưa các lời gọi có nhãn của hai ca MCP từ bậc P3 lên P1.
   - **Phép đo trên tập mới H4-JS (27/11):** quy tắc chọn và giao thức chốt trước khi tải; 41 ca dựng được (38 gói
     npm, 3 kho GitHub; mười kho GitHub nữa không được duyệt tải); nhãn vị trí do hai trợ lý AI gán độc lập (đồng
     thuận 39/41 ca), nhãn mục 148 mục; mỗi snapshot được mỗi hồ sơ quét một lần.
   - **Kết quả:** kết luận nguyên văn của bộ chấm đã chốt là "không đọc được" (một tệp nén bị bộ giải nén của ứng
     dụng từ chối; bước dựng ca đã không kiểm). Theo cách đọc ghi trước khi chấm, bỏ ca đó: "không đạt". Bảng chính
     30 ca: danh sách rà tìm 18 ca (Semgrep 6, ESLint 16, CodeQL 16), có 3 mục "An toàn" (Semgrep 3, ESLint 3,
     CodeQL 0). So với danh sách rà hiện hành: mục sai 10 còn 3, ca 23 còn 18. Truy vấn MCP thêm 1 ca.
   - **Hệ quả:** không đưa vào ứng dụng; hai chế độ không đổi. Dự đoán ghi trước ("đạt") sai.
   - **Chi tiết:** [plans/pipeline-js.md](../plans/pipeline-js.md); [plans/pipeline-v2.md](../plans/pipeline-v2.md),
     mục 22.12; Chương 3 §3.3.34; `artifacts/cwe78-js-flow/heldout/REPORT.md`.
59. CWE-22 và CWE-79 cho Python: giai đoạn 1 của luồng Python (27/11), đã xây (đo ở mục 61):
   - **Yêu cầu của chủ đề án:** mở rộng CWE-22 và CWE-79 cho Python theo kiểu luồng đang có tác dụng ở CWE-78
     Python; JS/TS nếu áp dụng được; mỗi ngôn ngữ một luồng; tận dụng skill, plugin và chia việc cho ChatGPT.
   - **Đã xây:** `path-traversal-v0.6` và `cross-site-scripting-py-v0.1` (CodeQL, Semgrep, Bandit; gộp theo lời
     gọi truy cập tệp hoặc lời gọi xuất HTML; phạm vi rà; không gạn), bộ định vị `call_sites.py`, hai gói luật
     Semgrep sao nguyên byte, hồ sơ ghép thử nghiệm `multi-cwe-v0.29` (chưa đăng ký vào ứng dụng).
   - **Cách chọn công cụ và luật:** tiêu chí viết và băm trước khi chạy
     (`artifacts/py-families/SELECTION-RULES.md`); danh sách lời gọi của bộ định vị chốt từ một lượt chạy thử trên
     mã tổng hợp. Không thêm công cụ, không có so sánh với công cụ cùng loại.
   - **Nghiệm thu:** Nghiệm thu trên mã tổng hợp (27/11, trong image worker, không mạng, mã và hồ sơ của cây làm việc được gắn vào): lượt Python của `multi-cwe-v0.29` hoàn tất trong 167 giây, mọi lượt chạy `completed`; 167 cảnh báo, mỗi cảnh báo nằm trong đúng một mục (CWE-22: 53 cảnh báo thành 46 mục; CWE-79: 114 thành 63); 20/20 phép kiểm đạt; không mục nào bị gạn, 20 mục nằm trong `tests/` ra khỏi danh sách rà (`artifacts/py-families/acceptance/`).
   - **Chia việc:** Codex (ChatGPT) làm hai lượt khảo sát mã chỉ đọc và viết bộ định vị cùng kiểm thử của nó
     theo đặc tả; phiên chính soát lại, chạy kiểm tra và làm phần còn lại.
   - **Chưa làm:** quy tắc gạn riêng từng nhóm (giai đoạn 2, mỗi quy tắc sau một cổng chốt trước), phép đo trên dữ
     liệu mới (cần chủ đề án duyệt danh sách tải), luồng JS/TS cho hai nhóm. Thiết kế:
     [plans/pipeline-py.md](../plans/pipeline-py.md).
60. CWE-22 Python: bước rào chắn trên mục đã gộp, và vòng dữ liệu mới cho CWE-22 và CWE-79 (27/11):
   - **Chủ đề án:** làm tiếp cả hai nhóm sau khi biết số của thí điểm tháng 10; tận dụng Codex.
   - **Giai đoạn 2a, đã xây:** `path-traversal-v0.7` mang quy tắc gạn của `path-traversal-v0.5` sang mục đã gộp
     (gói `rules/codeql/path-traversal-py-v0.3` gồm bản sao nguyên byte; `triage/path_barrier_units.py`); hồ sơ
     ghép thử nghiệm `multi-cwe-v0.30`. Tiêu chí nghiệm thu chốt trước khi viết mã. Phát lại 3 114 vị trí đã lưu:
     0 vị trí bị gạn sai, 0 lệch. Codex đọc phản biện mã (chỉ đọc): bảy phát hiện, sáu cái được sửa trước khi quét mã
     thật. Backend sau khi sửa: 1423 kiểm thử đạt, độ phủ 93,58 %. Nghiệm thu trong image worker trên
     mã tổng hợp: 232 cảnh báo, mỗi cảnh báo trong đúng một mục, 2 mục bị gạn đúng ca nhánh hằng.
   - **Vòng dữ liệu:** quy tắc chọn chốt trước khi liệt kê (GHSA, hệ pip: 564 advisory CWE-22, 520 CWE-79). Theo
     quy tắc gốc CWE-22 chỉ còn 6 kho chưa dùng, không đủ cho tập giữ lại; sai khác D1 (cho kho chỉ được liệt kê,
     chưa từng quét, quay lại) nâng lên 131 kho, có ghi cái giá. Danh sách tải của tập phát triển chờ duyệt.
   - **Chia việc:** Codex viết mô-đun bước rào chắn, kiểm thử của nó, kịch bản phát lại và kịch bản dựng ca;
     phiên chính viết tiêu chí, đặc tả, các chỗ nối, hồ sơ, chạy mọi kiểm tra và mọi lượt trong image.
   - **Tập phát triển (27/11):** 12 ca mỗi nhóm; nhãn vị trí trùng 24/24 giữa hai lượt đọc; nhãn mục 89 mục, trùng
     80/89 (kappa 0,67 và 0,81), 9 mục phân xử. Cổng chứng minh hằng chốt trước khi có nhãn mục: CWE-22 "too little
     data" (không mục nào trong tầm), CWE-79 "stop" (0/11 mục an toàn được chứng minh). Không tích hợp gì.
   - **Chưa làm:** luồng JS/TS cho hai nhóm (phép đo trên tập giữ lại: mục 61).
61. CWE-22 và CWE-79 Python: đo trên tập giữ lại (27/11):
   - **Chủ đề án:** "Đo lại và chỉ dùng Codex"; duyệt danh sách tải của tập giữ lại.
   - **Cách làm:** giao thức chốt cùng mã, hồ sơ và luật trước khi lấy ứng viên (`heldout/FREEZE-1.sha256`), nhãn vị
     trí chốt trước lượt quét (`FREEZE-2.sha256`); 23 lượt quét `multi-cwe-v0.30` một lần; hai luồng Codex độc lập đọc
     nhãn; phiên chính phân xử chỗ lệch từ mã; bộ chấm chạy một lần.
   - **Kết quả nguyên văn:** CWE-22 "đạt một phần" (11 ca), CWE-79 "không đạt" (8 ca). Yêu cầu giảm cảnh báo sai
     không đạt ở cả hai nhóm với mọi công cụ: bước rào chắn không gạn mục nào, danh sách rà là hợp các danh sách công
     cụ. Phát hiện: CWE-22 bằng CodeQL (4 ca), hơn Semgrep và Bandit; CWE-79 bằng Semgrep và Bandit (2 ca), hơn
     CodeQL.
   - **Giới hạn:** kappa nhãn mục CWE-22 là 0,25 (42/81 mục phân xử, cả 42 theo lượt đọc B, nên nhãn cuối CWE-22 là
     nhãn của một lượt đọc; cách đọc lời gọi kiểm tra tồn tại ghi là sai khác H5, không đổi phán quyết); CWE-79 0,85; 33 mục CWE-79 ngoài mẫu 120. Hai luồng cùng một mô hình; nhãn do AI
     gán, chưa có người rà. Sai khác H1–H5.
   - **Chia việc:** Codex đọc nhãn vị trí và nhãn mục (hai luồng độc lập cho mỗi lượt đọc; các luồng đọc nhãn mục
     chạy lại sau khi hết hạn mức); phiên chính dựng ca, quét, phân xử, chấm và ghi tài liệu.
   - **Hệ quả:** không tích hợp gì; hai tập giữ lại thành dữ liệu phát triển. Chi tiết:
     [plans/pipeline-py.md](../plans/pipeline-py.md) mục 13.
62. CWE-79 Python: khảo sát mục an toàn trước khi viết quy tắc gạn (28/11, dữ liệu phát triển, không xây gì):
   - **Chủ đề án:** "tiếp tục làm phối hợp với codex".
   - **Cách làm:** gộp mọi mục có nhãn của hai tập; Codex khảo sát chỉ đọc hình dạng mã của 184 mục CWE-79; phiên chính
     kiểm lại các dạng chứng minh và tính tác dụng của việc bỏ luật.
   - **Kết quả:** chứng minh đúng trong một tệp chỉ gạn khoảng 6/110 mục an toàn; bỏ tám luật chưa từng trúng lỗi
     thật giảm 68 xuống 39 mục an toàn nhưng 31/39 mục bị đưa ra là của indico, nên khớp quá mức và không dùng. Mục an
     toàn còn lại cần bằng chứng xuyên tệp.
   - **Chi tiết:** [plans/pipeline-py.md](../plans/pipeline-py.md) mục 14.
63. CWE-89 Python: cổng yêu cầu 1 bằng danh sách tham khảo theo nguồn gốc giá trị (28/11, dữ liệu phát triển, không xây gì):
   - **Chủ đề án:** "Kết hợp với codex. Hoàn thiện CWE-89 cho python, sao cho có thể đạt 2 yêu cầu".
   - **Cách làm:** tính thành phần danh sách trên 24 bản chụp đã lưu (không quét lại); cổng chốt băm trước; Codex viết
     script phân lớp nguồn gốc (chạy lại ở Python 3.12) và gán nhãn mù 89 mục, hai luồng độc lập; phiên chính chạy cổng một lần.
   - **Kết quả:** dừng. Mọi mức làm mất ca agno và đưa ra vị trí có nhãn; số mục an toàn ước lượng được đưa ra không vượt
     ngưỡng. Đề bài phân lớp có ba khiếm khuyết (thấy sau cổng). Ca django-tenants qua `quote_name` vẫn là lỗi, nên không
     thể tin hàm thoát theo tên. CWE-89 Python đạt yêu cầu 2, chưa đạt yêu cầu 1.
   - **Cổng thứ hai (28/11, "tìm mọi cách"):** chỉ tin hàm thoát khi chứng minh được theo thân hàm; cũng dừng, vì 4 mục
     đúng bị đưa ra (câu SQL được nối thêm sau phần Bandit báo). 131/135 mục đưa ra là cảnh báo sai; so với Semgrep đạt ở
     cách đọc chính nhưng phụ thuộc agno; so với Bandit không đạt.
   - **Cổng thứ ba (28/11):** 24 kho đã lưu khác, 471 mục đều có nhãn mù. An toàn, nhưng chỉ đưa ra 31 mục; danh sách
     rà vẫn nhiều mục an toàn hơn Bandit và Semgrep. Dừng. Yêu cầu 2 đạt so với cả ba công cụ.
   - **Lần thử thứ tư (28/11, "đi tiếp", ba lô tải do chủ đề án duyệt):** CodeQL xuyên hàm cùng Pyright, đo trên 120
     kho mới, 185 mục. Dừng: 41 mục đưa ra đều FP, nhưng danh sách rà còn 98 mục an toàn so với Bandit 83, Semgrep 78;
     trước–sau giảm 29,5 % (tính sau khi chấm). Đối chứng dương 11/20. Hai người đọc cùng mô hình.
   - **Lần thử thứ năm (28–29/11, "Hướng A", "tiếp, k cần duyệt tải, cứ tải tiếp"):** Bandit làm nền, mục chỉ Semgrep báo
     sang danh sách tham khảo; đo trên 160 kho mới, 168 mục. **Đạt so với Bandit** theo bản chốt: 48 mục an toàn so với 54,
     kể cả khi bỏ từng kho; 16 mục đưa ra đều FP. Không đạt so với Semgrep (28) và CodeQL. Mức hơn mỏng (đúng 6 mục FP có
     cảnh báo Bandit); yêu cầu 2 chỉ từ dữ liệu đã lưu (23 ca so với 21). Hai người đọc trùng 156/188; đối chứng 15/20.
   - **Xây Hướng A (29/11, "duyệt, bắt đầu xây dựng đi"):** thành viên `sql-injection-v0.10` và hồ sơ thử nghiệm
     `multi-cwe-v0.31` (chỉ chọn qua API); Pyright 1.1.414 và gói v0.2 trong image worker; ba script đã đo chuyển vào
     backend. Phát lại mọi đầu vào đã lưu của cổng 4 và 5 cho đúng 41 và 16 mục. Danh sách tham khảo có cột, số
     đếm, bộ lọc, lý do trong giao diện, báo cáo, so sánh, SARIF. Kiểm thử backend 2 303 đạt (độ phủ 93,39 %), frontend
     108. Nghiệm thu trên stack (DIRAC, erpnext, dữ liệu phát triển) 32/32, tập D trùng từng mục
     ([plans/cwe89-huong-a.md](../plans/cwe89-huong-a.md) mục 9).
   - **Chưa làm:** đưa `multi-cwe-v0.31` vào form hay thay chế độ rà sâu (quyết định của chủ đề án); Playwright trên
     stack đầy đủ; ghi các cổng 1–5 và bản xây vào Chương 3, phần kết luận hay hồ sơ luận văn; commit.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md) mục 23, 23.6 đến 23.9, `artifacts/cwe89-r1/`.
64. **CWE-78 JavaScript/TypeScript: danh sách rà cần công cụ thứ hai xác nhận (29/11).** Chủ đề án chọn "A", rồi
   "A và thêm một cổng thứ 4".
   - **Đã xây:** `evidence-list-v2`, thành viên `command-injection-js-v0.2`, hồ sơ ghép `multi-cwe-v0.32`. Mục P1/P2 chỉ ở
     danh sách rà khi có cảnh báo của hai công cụ hoặc một truy vấn có luồng dữ liệu không kiểu audit.
   - **Cổng công cụ thứ tư:** Opengrep và Bearer đều "dừng" (`artifacts/cwe78-js-corroboration/gate/GATE-RESULT.md`).
   - **Đo một lần trên tập mới H5-JS** (65 ca, bảng chính 40): bộ chấm đã chốt cho "đạt".
     - Danh sách rà có 0 mục an toàn và 24 ca; Semgrep 2 và 11, ESLint 5 và 30, CodeQL 3 và 22.
     - Mức hơn CodeQL đứng trên 3 cảnh báo của một ca mà bộ định vị bỏ sót lời gọi; đếm đúng chỗ thì "đạt một phần".
     - Danh sách rà hiện hành tìm 35 ca. Nhãn do Codex gán.
     - Báo cáo: `artifacts/cwe78-js-h5/REPORT.md`.
   - **Chạy thử trong ứng dụng:** `multi-cwe-v0.32` đăng ký chỉ qua API; lượt quét một kho phát triển hoàn tất, 7 mục rà và
     5 mục tham khảo.
   - **Chưa làm:** ghi vòng này vào Chương 3, phần kết luận và bảng tiêu chí; Playwright; commit.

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

- Ngày 2026-11-19 (CWE-89 quét cả kho):
  - Image khóa của đợt được gắn thêm thẻ `security-triage-worker:cwe89-repo-lock` (`a47141eb`) và
    `security-triage-api:cwe89-repo-lock` (`d0486b81`), trùng image `:latest` đang chạy.
  - Cơ sở dữ liệu có dự án "CWE-89 whole-repo multi-cwe-v0.9 …" với 38 lượt quét, 8 lượt `failed` vì vượt giới hạn tải.
  - Hai container đã thoát, `cwe89-repo-0` và `cwe89-repo-1`, còn trên máy.
  - `artifacts/cwe89-repo-eval/` chứa bản sao kho treeless, kho nén codeload và đầu ra, có mã của bên thứ ba, không
    đưa vào Git.

- Ngày 2026-11-20 (CWE-78 Python):
  - Image khóa của đợt được gắn thẻ `security-triage-worker:cwe78-py-lock` (`0c3a33bb`) và
    `security-triage-api:cwe78-py-lock` (`36cf1b72`), trùng image đang chạy.
  - Cơ sở dữ liệu có thêm 28 lượt quét của E9, 10 lượt của E10 và 1 lượt đối chứng (`a9a3ff30`).
  - Bước 5: image `security-triage-{worker,api,frontend}:cwe78-step5-lock` (worker `e08fc8e1`, api `8f4406d1`, frontend
    `98cb8e4d`) là image đang chạy. Cơ sở dữ liệu có thêm 18 lượt quét: 2 lượt đối chứng (`92095fd9` v0.5, `d0fb03a3`
    v0.6), 10 lượt hồi quy E10 bằng v0.6 và 6 lượt của tập theo cơ chế.
  - `artifacts/cwe78-py-eval/` chứa bản sao kho treeless, kho nén và đầu ra, có mã của bên thứ ba, không đưa vào Git.

- Ngày 2026-11-25 (tập kiểm thứ ba của CWE-78 Python và đổi chế độ quét):
  - Image khóa của tập kiểm thứ ba: `security-triage-{worker,api,frontend}:cwe78-heldout3-lock` (worker `b7f42c83`, có
    Joern v4.0.690; api `db8ed956`; frontend `5eeae63b`).
  - Sau khi đổi chế độ quét, api (`26427f54`) và frontend (`1ed6ac4e`) được dựng lại và đang chạy; worker đang chạy vẫn
    là `b7f42c83`. Các thẻ khóa vẫn trỏ ba image cũ.
  - Sau khi thêm `multi-cwe-v0.23`/`v0.24`, cả ba image được dựng lại và đang chạy: worker `f408513a` (có Joern
    v4.0.690), api `8b88e4ac`, frontend `ac1ce18e`. Cơ sở dữ liệu có thêm 4 lượt quét nghiệm thu của kho
    `sqlalchemy/alembic`.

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
