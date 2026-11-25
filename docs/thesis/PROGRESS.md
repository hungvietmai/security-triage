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
50. Xây quy tắc G10 cho CWE-89 Python (25/11, chưa commit):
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
   - **Chưa làm:** phép đo trên dữ liệu mới. GHSA (pip, CWE-89) không có advisory mới sau 22/10 và 30 kho còn lại đã
     bị loại theo luật chọn ca cũ; nguồn NVD có commit đã dùng hết. Cần chủ đề án chọn cách đo: kho chưa từng quét
     không có ca có nhãn (chỉ kiểm được "không gạn nhầm" và "có giảm"), hoặc tìm ca mới ở phần NVD mà bộ lọc `cweId`
     bỏ sót.
   - **Lưu ý:** `profile.py`, `families.py` và `detection.py` đổi (thêm đường tùy chọn). Bốn mục vốn khớp nay lệch ở
     ba tệp băm của các đợt trước (tập kiểm thứ ba; tập kiểm CWE-89 20/11; tập kiểm CWE-22 23/11). Tệp băm không
     được sửa; danh sách ở `artifacts/cwe89-filter/manifest-state.json`.
   - **Chi tiết:** [plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 19; `artifacts/cwe89-filter/NOTES.md`.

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
