# Sửa theo bản rà soát độc lập (RA-SOAT.md)

Ngày 2026-11-30. Mỗi dòng ứng với một phát hiện của `RA-SOAT.md`, theo mã của bản rà (số dòng là số dòng cũ). Trước khi
sửa một số hay một nhận định, người sửa mở nguồn mà bản rà dẫn; không phát hiện nào bị bác về nội dung. Không đo lại,
không sửa tệp ngoài thư mục `de-an/` và không sửa `RA-SOAT.md`, `NGUON-KET-QUA.md`, `PLAN.md`, `KE-HOACH.md`.

**Tổng: 78 phát hiện. ĐÃ SỬA 76; KHÔNG SỬA 2 (tai-lieu-tham-khao #2, phần `:1`; phu-luc #4).**

## chuong-3.md

| Mã | Kết quả | Ghi chú |
|---|---|---|
| ch3 #1 (`:379`, `:425`; `ket-luan.md:13`) | ĐÃ SỬA | "2–22 %: E9 2 %, NVD-11 13 %, tập kiểm tra thứ hai 16 %, tập kiểm tra thứ ba 6 % và 22 %"; đã kiểm `REPORT-HELDOUT3.md:17-18, 82-85` (156 → 147, 156 → 121), `REPORT-CWE78-PY.md:39`, `REPORT-HELDOUT.md:86`, `REPORT-HELDOUT2.md:96` |
| ch3 #2 (`:425`) | ĐÃ SỬA | Dùng câu của `NGUON-KET-QUA.md:247-248`, kèm điều kiện 3 mục đợt C "chưa xác định" (`chapter-3-results.md:176-180`) |
| ch3 #3 (`:427`) | ĐÃ SỬA | "Trên các tập đã đo, ..." |
| ch3 #4 (`:427`) | ĐÃ SỬA | Hơn Bandit ở R1, bằng ở R2, nên không hơn công cụ nào; đã kiểm `pipeline-v2.md:540-547` và định nghĩa ở `chuong-3.md:3`. Kết chương và `ket-luan.md` sửa theo |
| ch3 #5 (`:379`) | ĐÃ SỬA | "Trong các bước áp cho mọi mục, gộp ... nhiều nhất" |
| ch3 #6 (`:11-13`) | ĐÃ SỬA | Thêm "trừ các trường hợp ghi ở Bảng 3.20 và Phụ lục A"; câu "mỗi kho một ca, trước bản vá" giới hạn vào "phần lớn tập" và nêu ngoại lệ SVEN, OSSF, tập M, I1 (đã kiểm `multi-cwe.md:2180-2186`, `chuong-3-thuc-nghiem.md:1979`, `cwe22-completion/REPORT.md:131-132`); dòng I4 của Bảng 3.5 ghi "lượt quét lại ngoài đăng ký" (`research.md:313-319`) |
| ch3 #7 (`:35`) | ĐÃ SỬA | Sửa câu: tập `multer`, M, E11 chỉ ở lời bình; E7 và G10 có dòng trong Bảng 3.20 và dòng đó ghi rõ phần bị nới |
| ch3 #8 (Bảng 3.20, dòng G10) | ĐÃ SỬA | R1: gạn 64 mục, đều vốn ngoài phạm vi rà; đọc 24: 19 FP, 5 U, cả 5 ở một kho phần B. R2: "không đo; T2 (không mất ca)". Lặp lại ở `:415` và `ket-luan.md:29` cũng sửa ("được đọc là"). Nguồn `REPORT-G10.md:13-16, 46-47` |
| ch3 #9 (Bảng 3.17, 3.18) | ĐÃ SỬA | Tiêu đề cột R1 ghi 32 và 52 snapshot hoàn tất; ghi số chỉ trên bảng chính (H4-JS: L, S, E, C không đổi, `REPORT.md:49-51`; H5-JS: S 1, E 3, C 3); thêm điều kiện 3 về 2 mục Semgrep (người đọc A, `cocalc` ngoài bảng chính); "sáu điều kiện" |
| ch3 #10 (`:431`) | ĐÃ SỬA | "1/20 ca Python và 2/21 ca JS/TS", nguồn `multi-cwe.md:4019-4033` |
| ch3 #11 (thiếu kết quả kém) | ĐÃ SỬA | Thêm đoạn sau Bảng 3.20: thí điểm CWE-1471 và hai lượt mô hình ngôn ngữ lớn (9/57, một gợi ý sửa gây hại; đề xuất nguồn không qua); Kết chương và `ket-luan.md` nêu theo. Nguồn `research.md:445-448, 703-709` |
| ch3 #12 (`:95`, Bảng 3.19) | ĐÃ SỬA | "Luồng này không gạn thêm mục nào; G4 vẫn gạn lệnh hằng" (`cwe78-js-flow/heldout/REPORT.md:90`); dòng H4-JS và H5-JS của Bảng 3.19, dòng L, T của Bảng 3.4 sửa theo |
| ch3 #13 (`:108`) | ĐÃ SỬA | S1 và S2 tách đúng nghĩa (`REPORT-HELDOUT3.md:56-57`) |
| ch3 #14 (`:154`) | ĐÃ SỬA | "ESLint 0,4 s" |
| ch3 #15 (`:159`) | ĐÃ SỬA | Bỏ ghi chú người kiểm kê khỏi bảng; nguồn và phép tính lại vào chú thích; thêm "kể cả 13 lượt dở". Đã tính lại từ `RESULT.json`: 15,8/262,4/1 980,9 s và 16,5/258,9/2 033,9 s |
| ch3 #16 (`:281`) | ĐÃ SỬA | Chú thích dẫn `chapter-3-results.md:235-251` |
| ch3 #17 (`:230`) | ĐÃ SỬA | Chú thích dẫn `REPORT-HELDOUT.md:54-63` và `pipeline-v2.md:512-520` (dòng 513 nói "nhãn sai" là cận dưới; bảng bắt đầu từ dòng 518) |
| ch3 #18 (`:433`) | ĐÃ SỬA | Nêu 14 s trong 53 s (OWASP, dữ liệu phát triển) và 28 s ở I4; bỏ "chấp nhận được", ghi rằng chưa có ngưỡng chốt trước |
| ch3 #19 (`:413`) | ĐÃ SỬA | "ở 28 kho có mục CWE-89, trong 160 kho mới" (`g5/measure/REPORT.md:34, 93`) |
| ch3 #20 (Bảng 3.3) | ĐÃ SỬA | Ghi đến mức nguồn xác nhận: ghim theo mã băm ở nhiều lượt (ví dụ CWE-918 17/11, `multi-cwe.md:3988`), một lượt trên dữ liệu phát triển dùng `:latest` (`multi-cwe.md:729`). Không ghi "từ tập ... trở đi" vì nguồn đã đọc không cho biết tập đầu tiên. Không ghi ngày "16/11" của bản rà: mục chứa dòng 729 (§16) ghi ngày 2026-11-15 và không nêu ngày của lượt quét |
| ch3 #21 (Bảng 3.8, 3.19) | ĐÃ SỬA | "5 mục ở bản trước vá (10/10 tính cả bản sau vá)" (`REPORT-CWE78-PY.md:17, 35-40`) |
| ch3 #22 (`:187-196`) | ĐÃ SỬA | Nói rõ 8/9 vị trí là JavaScript (`pairs-v1/README.md:61`); không dời bảng để giữ số bảng |
| ch3 #23 (`:389`) | ĐÃ SỬA | Ô R2 đổi thành "Không đếm theo ca; 23/23 mục có lỗi được giữ" (nguồn không có số ca tìm được) |
| ch3 #24 (`:324`) | ĐÃ SỬA | Thân chương chỉ còn câu về cơ sở đếm của cột R1; phép tính lại và `commitments.md` chuyển vào chú thích |

## ket-luan.md

| Mã | Kết quả | Ghi chú |
|---|---|---|
| kl #1 (`:61`) | ĐÃ SỬA | Thêm "ở CWE-78 (hai ngôn ngữ) và CWE-89 Python"; đã kiểm `cwe22-completion/REPORT.md:8-9`, `py-families/heldout/SCORE.md:9-12, 24-27`. Cùng giới hạn thêm vào ý (1) của mục 3.4 |
| kl #2 (`:25`) | ĐÃ SỬA | "trên các tập đã đo, ... có nhiều cảnh báo sai hơn CodeQL" |
| kl #3 (`:13`) | ĐÃ SỬA | "2–22 %" |
| kl #4 (`:59`) | ĐÃ SỬA | Nêu hai lượt thử, lượt thứ hai "không đạt" (9/57, một gợi ý sửa gây hại), không tích hợp; rồi mới nêu hướng tiếp |
| kl #5 (`:21`) | ĐÃ SỬA | Thay bằng câu: chỉ H4-JS ("không đạt", cách đọc D5) và H5-JS ("đạt") được chấm theo hai trong ba chốt trước. Dùng "nhiều phán quyết" thay cho "phần lớn" trong câu đề nghị, vì đếm các phán quyết ở Bảng 3.6–3.20 không cho thấy quá nửa là bất lợi |
| kl #6 (`:23`) | ĐÃ SỬA | "bằng Bandit ở hai tập NVD ...; nếu chỉ tính lời gọi thực thi thì bằng cả ở E9" (`REPORT-CWE78-PY.md:23-24`) |
| kl #7 (`:17`) | ĐÃ SỬA | Thêm "so với 10 của CodeQL" (`chuong-3-thuc-nghiem.md:822-827`; có ở Bảng 3.15) |

## mo-dau.md

| Mã | Kết quả | Ghi chú |
|---|---|---|
| md #1 (`:62`) | ĐÃ SỬA | Thêm "ở CWE-78 và CWE-89 Python" |
| md #2 (`:62`) | ĐÃ SỬA | "chỉ một hồ sơ thử nghiệm (CWE-78 JS/TS, H5-JS) đạt theo thước đo hai trong ba, và hồ sơ đó chưa nằm trong biểu mẫu" (`NGUON-KET-QUA.md:251-253`) |
| md #3 (`:22`, `:64`) | ĐÃ SỬA | Bỏ lý do "phần lớn tập chỉ có nhãn vị trí"; lý do là cách học viên đọc hai yêu cầu ngày 24/11 (`pipeline-v2.md:497-504`). Đổi thước đo so với đề cương (PDF đề cương, trang 7 của tệp) đưa vào danh sách cần chấp thuận ở `:64` |
| md #4 (`:22`) | ĐÃ SỬA | Nêu lượt thử thứ hai không đạt; trích đúng "trong trường hợp có điều kiện mở rộng" (PDF đề cương, trang 8 của tệp) |

## chuong-2.md

| Mã | Kết quả | Ghi chú |
|---|---|---|
| ch2 #1 (`:26-31`, `:291-296`) | ĐÃ SỬA | Thêm đoạn "Thành phần thử nghiệm chưa đăng ký mà Chương 3 có đo" (`path-traversal-v0.7`, `cross-site-scripting-py-v0.1`, `multi-cwe-v0.30`, `command-injection-js-v0.1`/`multi-cwe-v0.28` với truy vấn MCP, `command-injection-py-v0.3`/`multi-cwe-v0.35`, quy tắc D trên `multi-cwe-v0.24`); đã kiểm tên trong `profiles/`, `rules/codeql/` và `backend/app/core/config.py:76`. `:30` ghi luồng CWE-79 Python là thử nghiệm. `mo-dau.md:33` không ghi "chỉ JS/TS" nên không cần sửa |
| ch2 #2 (`:398-399`) | ĐÃ SỬA | "Phần lớn bảng ..."; nêu ngoại lệ H3-JS, H4-JS, H5-JS và bước bằng chứng cổng 4, 5 |
| ch2 #3 (`:248-263`) | ĐÃ SỬA | Giữ ba điều chỉnh của `commitments.md` mục 3 (Global Constraints); thêm bốn điểm chưa có trong mục 3 nhưng cũng cần xin chấp thuận: Joern (G9; đề cương không nêu Joern), phạm vi rà, R1/R2 (đề cương trang 7 nêu precision, recall, F1), nhãn do AI gán. Không gọi các điểm này là "lệch đề cương" khi đề cương không nói tới chúng. Mở đầu, Kết luận và mục 2.6 sửa theo; ghi chú người soạn cập nhật |
| ch2 #4 (`:42`; `mo-dau.md:53`) | ĐÃ SỬA | Ghi ngưỡng hai trong ba là cách người điều phối (trợ lý AI) diễn giải thước đo của học viên (`cwe78-js-h5/REPORT.md:126-127`) |

## chuong-1.md

| Mã | Kết quả | Ghi chú |
|---|---|---|
| ch1 #1 (`:3`) | ĐÃ SỬA | "bốn công cụ chính"; thêm đoạn ngắn về Joern ở cuối mục 1.4 (`tools/joern/pins.env:3-4`, `tools/joern/README.md:39`) |
| ch1 #2 (`:36`, `:63`, `:142`) | ĐÃ SỬA | Đặt Bảng 1.1–1.3, thêm vào danh mục bảng ở `phan-dau.md` |
| ch1 #3 (`:71`) | ĐÃ SỬA | Ghi "dữ liệu phát triển"; chú thích dẫn `chapter-3-results.md:43-79` |
| ch1 #4 (`:113`) | ĐÃ SỬA | Dẫn `tools/eslint/package-lock.json:1027-1028` (và `tools/pins.env:16` cho ESLint). Bảng 2.3 của `chuong-2.md` thêm cùng nguồn |
| ch1 #5 (`:53`, `:77`) | ĐÃ SỬA | Thêm chú thích nguồn. Số dòng thật là `chuong-1-tong-quan.md:323` ([4], 17,5 %) và `:326` ([7], 10 % và 25 %), không phải 318-323 |
| ch1 #6 (`:108-111`) | ĐÃ SỬA | Bỏ "phổ biến nhất"; thêm thông điệp "Found require". Dòng thật là `research.md:739` (không phải 745-747); đã kiểm mã luật `detect-child-process.js:30-66` |

## phan-dau.md

| Mã | Kết quả | Ghi chú |
|---|---|---|
| pd #1 (`:67`) | ĐÃ SỬA | Một cách nói ở ba nơi: từ 15/11 gần như mọi nhãn do AI gán; học viên chấp nhận quy trình gán nhãn và phân xử bằng AI nhưng chưa rà từng nhãn của các tập kiểm tra (`chuong-3.md:52`, `phu-luc.md:7`; nhãn CWE-22 giai đoạn đầu và 84 package do học viên rà, `research.md:263-268, 333`); nguồn đổi từ bộ nhớ của trợ lý sang `docs/thesis/README.md:229` và `NGUON-KET-QUA.md:26, 329-330` |
| pd #2 (`:1`) | ĐÃ SỬA | Dẫn tệp PDF đề cương ở gốc kho, trang 1-2 |
| pd #3 (`:85-114`) | ĐÃ SỬA | Thêm CE, LLM; OWASP "Dự án mở toàn cầu về an toàn ứng dụng"; MIT ghi tên đầy đủ của viện |

## tai-lieu-tham-khao.md

| Mã | Kết quả | Ghi chú |
|---|---|---|
| tl #1 (`:5-84`) | ĐÃ SỬA | Đánh số lại 1–18 theo thứ tự danh mục (cũ [15] → [9]; [16]–[19] → [15]–[18]); trích dẫn ở Chương 1 sửa theo; Chương 2 chỉ dẫn [10], không đổi. Mỗi số 1–18 được trích ít nhất một lần |
| tl #2 (`:77`, `:1`) | KHÔNG SỬA | Phần `:1` còn mở: xác minh DOI của [1] và đọc toàn văn [5] cần mạng, lượt sửa này không dùng mạng; ghi chú trạng thái ở `:1` giữ lại theo PLAN Task 5. Phần `:77` đã sửa: ghi chú chuyển vào chú thích HTML |

## phu-luc.md

| Mã | Kết quả | Ghi chú |
|---|---|---|
| pl #1 (`:19`, `:21`) | ĐÃ SỬA | Ghi nghĩa của K3 ở từng vòng, như `chuong-3.md` |
| pl #2 (`:125-137`) | ĐÃ SỬA | Ba lệnh chỉ dựng lại số của OWASP (dữ liệu phát triển), Bảng 3.14 (I2) và I3; các bảng khác lấy từ `artifacts/` (`NGUON-KET-QUA.md:27-28`) |
| pl #3 (`:65`) | ĐÃ SỬA | Tách OSSF (không có phán quyết chốt trước, C 14/41) và E5 |
| pl #4 (`:25`) | KHÔNG SỬA | Chưa có kết quả H7 (`artifacts/cwe78-py-h7/measure/` chưa có báo cáo kết quả). Dòng giữ chuỗi `[CHỜ KẾT QUẢ H7]` để bước kiểm ở Task 7 bắt được và viết lại khi có kết quả |

## Thuật ngữ

| Mã | Kết quả | Ghi chú |
|---|---|---|
| T1 | ĐÃ SỬA | "mức" cho P1–P4, U ở Chương 3; "bậc độ lớn" giữ nguyên vì là nghĩa khác |
| T2 | ĐÃ SỬA | "biểu mẫu" ở Chương 3, Kết luận (không còn "form" ngoài tên tệp) |
| T3 | ĐÃ SỬA | "gạn" ở `chuong-3.md` (Bảng 3.20, đoạn CWE-22), `chuong-2.md:23`, `chuong-1.md` nguyên tắc 5, `phu-luc.md` A.4; "loại" nghĩa là kiểu hay bị loại khỏi bảng giữ nguyên |
| T4 | ĐÃ SỬA | "tập kiểm tra thứ hai/thứ ba" ở mọi phần, kể cả chú thích Bảng 3.11, 3.12 và danh mục bảng; "Giữ lại (...)" trong Bảng 3.20 và A.4 đổi thành "tập kiểm tra"; `chuong-3.md:11` giải thích chữ "giữ lại" trong tên gốc (như `pairs-v1` giữ lại) |
| T5 | ĐÃ SỬA | "học viên" thay "chủ đề án" ở mọi phần; "người điều phối" được giải thích là trợ lý AI điều phối các phép đo ở lần dùng đầu (Chương 2) và nhắc lại ở Chương 3, Kết luận, Phụ lục |
| T6 | ĐÃ SỬA | Chương 2 định nghĩa mục rà (CWE-78: ứng viên; nhóm khác: đơn vị); Chương 3 nêu đơn vị đếm của các tập Python và của H2, H4-JS, H5-JS |
| T7 | ĐÃ SỬA | Tiêu đề cột "R1 (đơn vị ghi trong ô)" ở Bảng 3.20 |
| T8 | ĐÃ SỬA | "tỉ lệ" và "10 %", "25 %", "17,5 %" ở Chương 1 |

## Ngôn ngữ

| Mã | Kết quả | Ghi chú |
|---|---|---|
| NN 1 (`ket-luan.md:15`) | ĐÃ SỬA | "Nhờ đó, các phán quyết bất lợi (...) được báo cáo nguyên văn." |
| NN 2 (`chuong-3.md:74`) | ĐÃ SỬA | Tách câu; giải thích "cây làm việc" |
| NN 3 (`chuong-3.md:265`) | ĐÃ SỬA | "đạt chỉ vì không có ca nào để mất: ..." |
| NN 4 (`chuong-3.md:410`, `ket-luan.md:29`) | ĐÃ SỬA | Câu viết lại theo đề nghị |
| NN 5 (`chuong-3.md:96`) | ĐÃ SỬA | Bỏ "audit" |
| NN 6 (`chuong-3.md:168`) | ĐÃ SỬA | Viết lại câu đầu đoạn |
| NN 7 (`chuong-3.md:355`) | ĐÃ SỬA | Điều kiện 2 tách thành ba câu |
| NN 8 (`chuong-3.md:429`) | ĐÃ SỬA | Tách thành nhiều câu |
| NN 9 (`chuong-2.md:302-303`) | ĐÃ SỬA | "bởi phép chứng minh lệnh hằng" |
| NN 10 (`chuong-2.md:327-329`) | ĐÃ SỬA | Tách câu, có chủ ngữ; nói rõ G1, G3 không xét trên lượt chạy dở (`architecture.md:35`) |
| NN 11 (`chuong-2.md:211-213`) | ĐÃ SỬA | Định nghĩa tách thành ba câu |
| NN 12 (`chuong-3.md:80`) | ĐÃ SỬA | "máy của học viên", "chưa lưu vào kho mã"; `ket-luan.md` sửa theo |
| NN 13 (`chuong-3.md:338`) | ĐÃ SỬA | Giải thích D5 ngay lần dùng đầu; A1 và D2 đã có định nghĩa ở PY-3 và đoạn R2 |
| NN 14 (`chuong-3.md:3`) | ĐÃ SỬA | Tách thành ba câu |
| NN 15 (`mo-dau.md:22`) | ĐÃ SỬA | Tách thành hai đoạn, mỗi đoạn một ý |
| NN 16 (từ tiếng Anh) | ĐÃ SỬA | Định nghĩa "snapshot" (Chương 3), "worker", "commit" (Chương 2) ở lần dùng đầu; thay "tarball", "registry", "archive", "image" (Chương 2) và "audit", "commit" (Chương 3) bằng từ tiếng Việt |

## Số từ sau khi sửa (`wc -w`, bỏ chú thích HTML)

| Phần | Số từ | Ngân sách (±10 %) |
|---|---:|---|
| Mở đầu | 1 638 | 1 350–1 650 |
| Chương 1 | 3 825 | 3 150–3 850 |
| Chương 2 | 5 976 | 4 950–6 050 |
| Chương 3 | 8 780 | 7 200–8 800 |
| Kết luận | 1 633 | 1 350–1 650 |
| Phần đầu, tài liệu tham khảo, phụ lục | 1 520; 502; 2 291 | ngoài ngân sách |

Số từ kể cả chú thích HTML (`wc -w` trực tiếp): Mở đầu 1 681, Chương 1 3 894, Chương 2 6 350, Chương 3 9 353, Kết
luận 1 734. Trang trong PDF đề cương được đối chiếu với bản trích văn bản có cùng SHA-256 với tệp PDF ở gốc kho.

Kiểm thêm: danh mục bảng ở `phan-dau.md` khớp 32 chú thích bảng của ba chương; mọi `[n]` từ 1 đến 18 có trong danh mục
và được trích; hai dòng `> [CHỜ KẾT QUẢ H7]` và các chỗ "[Học viên ...]", "[chữ ký]" còn nguyên; không phần nào dùng
từ mà Global Constraints cấm (kể cả trong chú thích).

## Lượt sửa 2

- `chuong-3.md:115`: đơn vị đếm của H2, H4-JS, H5-JS sửa thành "theo dòng có ứng viên bắt đầu"; chú thích nguồn sửa `:74` thành `:85`, `:815-816` thành `:806`, thêm `cwe78-js-h5/PROTOCOL.md:49`. Nguồn: `artifacts/cwe78-js-flow/heldout/PROTOCOL.md:85`, `artifacts/cwe78-js-h5/PROTOCOL.md:49`, `docs/thesis/chuong-3-thuc-nghiem.md:806`.
- `chuong-2.md:188-189`: "đếm theo đơn vị" sửa thành "đếm theo dòng có ứng viên bắt đầu". Nguồn: `artifacts/cwe78-js-h5/PROTOCOL.md:49`.
- `chuong-3.md:454`: CWE-1471 sửa thành "không tìm được ca nào", chỉ lượt thử mô hình ngôn ngữ lớn là "không đạt". Nguồn: `docs/research.md:445-448`.
- `phu-luc.md:19`: K2 sửa thành "không mất ca của công cụ nào", K1 vẫn so với CodeQL. Nguồn: `artifacts/cwe78-py-eval/REPORT-CWE78-PY.md:46-47`.
