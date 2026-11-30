# Rà soát độc lập bản thảo đề án (Task 6)

Ngày 2026-11-30. Người rà không soạn chương nào. Chỉ đọc; không đo lại, không sửa tệp nào ngoài tệp này.

**Tóm tắt: 78 phát hiện — Nghiêm trọng 9, Quan trọng 26, Nhỏ 43** (Nghiêm trọng = số sai hoặc nói quá bằng chứng;
Quan trọng = không nhất quán hoặc thiếu nguồn; Nhỏ = câu chữ). Số liệu trong các bảng Chương 3 khớp nguồn, trừ dải
"2–16 %". Bốn điểm người soạn nghi ngờ đều đúng về số; chỉ có điểm CWE-918 3/41 là cần đổi nguồn và cách viết.

**Phạm vi đã kiểm.** Mọi số trong các bảng của Chương 3, trong Mở đầu và Kết luận được đối chiếu với tệp kết quả gốc:
`REPORT-CWE78-PY.md`, `REPORT-HELDOUT.md`, `REPORT-HELDOUT2.md`, `REPORT-HELDOUT3.md`, `cwe78-js-heldout/REPORT.md`,
`cwe78-js-flow/heldout/REPORT.md`, `cwe78-js-h5/REPORT.md` và `RESULT.json`, `cwe22-completion/REPORT.md`,
`py-families/heldout/SCORE.md`, `REPORT-G10.md`, `cwe89-r1/g4|g5/measure/REPORT.md` và `REPORT-DEEP.md`; ngoài ra
`multi-cwe.md` §22.4, §25, §27, `pipeline-v2.md` §13, `pipeline-py.md` §13, `research.md` §4–§6, `chapter-3-results.md`,
`chuong-3-thuc-nghiem.md` (bảng §3.3.14, §3.3.3, §3.3.5f) và đề cương (bản trích văn bản của tệp PDF ở gốc kho).
Chương 1 và 2 được kiểm theo mẫu. Tiêu đề các mục khớp đề cương: mục 3.3 của đề cương là gạch đầu dòng, không có
3.3.1–3.3.3. Danh mục bảng và hình khớp 30 chú thích của Chương 2 và 3. Mọi `[n]` đều có trong danh mục, và mọi mục
trong danh mục đều được trích. Số từ (bỏ chú thích HTML) nằm trong ngân sách: Mở đầu 1 619, Chương 1 3 622,
Chương 2 5 459, Chương 3 8 276, Kết luận 1 548.

## Bốn điểm người soạn nghi ngờ

| Điểm | Kết luận | Nguồn đã mở |
|---|---|---|
| Semgrep 0 ở I1 phần JS (Bảng 3.13, `chuong-3.md:281`) | **Đúng.** Ở dvna và nodejs-goof chỉ CodeQL và ESLint báo; một vị trí Semgrep báo là DSVW (Python). Nên dẫn thẳng nguồn này thay vì `NGUON-KET-QUA.md#1A`, vì dòng đó không có cột S. | `docs/thesis/chapter-3-results.md:235-247` |
| Semgrep "≥ 1" ở NVD-11 (Bảng 3.10, `chuong-3.md:230`) | **Cách đọc đúng.** Bảng theo cấu hình ghi Semgrep 1 sai đã xác nhận, kèm 18/27 mục chưa phân xử, nên 1 là cận dưới. `pipeline-v2.md` ghi rõ mọi số "nhãn sai" là cận dưới. Nên dẫn hai dòng này. | `artifacts/cwe78-redesign/heldout/REPORT-HELDOUT.md:54-63`; `docs/plans/pipeline-v2.md:518-520` |
| CWE-918 "3/41" (`chuong-3.md:431`) | **Phép cộng đúng, nhưng nguồn đang dẫn không có số này.** Số 3/41 có ở `commitments.md` (cam kết 19, "3/41 cặp đo hoàn tất"). Hai mẫu số khác loại: Python 1/20 là ca có lời gọi trong kho, JS/TS 2/21 là cặp đo hoàn tất (2/23 ca trong phạm vi). Nên viết "1/20 ca Python và 2/21 ca JS/TS". | `docs/plans/multi-cwe.md:4019-4033`; `docs/thesis/commitments.md:76` (cam kết 19) |
| Thời gian H5-JS (Bảng 3.5, `chuong-3.md:159`) | **Đúng.** Tính lại từ `scan_seconds`: `base` (v0.11) có trung vị 15,8 s, lớn nhất 262,4 s, tổng 1 980,9 s; `flow` (js-v0.2) có 16,5 s, 258,9 s, 2 033,9 s, trên 65 snapshot, kể cả 13 lượt dở. | `artifacts/cwe78-js-h5/RESULT.json` (khóa `scan_seconds.base`, `scan_seconds.flow`) |

## Phát hiện theo tệp

### chuong-3.md

1. **[Nghiêm trọng] `:379`** "Bước gạn chỉ đưa ra 2–16 % danh sách". Câu này lặp ở `:425` và `ket-luan.md:13`.
   - **Sai:** ở tập kiểm thứ ba, chế độ rà sâu gạn 35/156 mục (22 %); quét thường gạn 9/156 (6 %). Số này nằm ngay
     trong Bảng 3.19.
   - **Sửa:** "2–22 %: E9 2 %, NVD-11 13 %, tập kiểm thứ hai 16 %, tập kiểm thứ ba 6 % (quét thường) và 22 % (rà sâu)".
     Hoặc giới hạn câu vào ba tập đầu.
   - **Nguồn:** `REPORT-HELDOUT3.md:17-18, 82-85` (156 → 147 và 156 → 121); `REPORT-CWE78-PY.md:39`;
     `REPORT-HELDOUT2.md:96`.
2. **[Nghiêm trọng] `:425`** "mọi mục bị gạn đã có nhãn trên dữ liệu chưa thấy đều là cảnh báo sai".
   - **Sai:** câu này mạnh hơn giới hạn được nói ("chưa quy tắc đã tích hợp nào gạn một mục có nhãn đúng"). Theo cách
     đọc thận trọng mà chính `:419` nêu, 3 mục do `path-traversal-v0.2` gạn ở đợt C thành "chưa xác định". Quy tắc này
     đã tích hợp. Đó cũng là lý do G10 bị gọi là không an toàn.
   - **Sửa:** dùng câu của `NGUON-KET-QUA.md`, kèm điều kiện về cách đọc thận trọng của đợt C.
   - **Nguồn:** `NGUON-KET-QUA.md:247-248`; `chapter-3-results.md:176-180`.
3. **[Nghiêm trọng] `:427`** "Một danh sách lấy hợp Bandit vì thế luôn có nhiều cảnh báo sai hơn CodeQL".
   - **Sai:** chữ "luôn" khái quát từ hai tập NVD (và tập kiểm thứ ba).
   - **Sửa:** "trên các tập đã đo, danh sách lấy hợp Bandit có nhiều cảnh báo sai hơn CodeQL".
   - **Nguồn:** `REPORT-HELDOUT.md:80-82`; `REPORT-HELDOUT2.md:81-88`.
4. **[Nghiêm trọng] `:427`** "quy trình cũng thua Semgrep về R1 và chỉ hơn được Bandit, chưa đủ cho thước đo hai trong
   ba".
   - **Sai:** theo định nghĩa ở `:3` (hơn một công cụ là hơn ở cả hai yêu cầu; bằng nhau là không hơn), quy trình không
     hơn Bandit: R1 hơn, nhưng R2 bằng (8 = 8, 10 = 10). Vậy quy trình hơn 0/3 công cụ, không phải 1/3.
   - **Sửa:** "hơn Bandit ở R1 nhưng chỉ bằng ở R2, nên theo quy tắc bằng nhau là không hơn, quy trình không hơn công
     cụ nào trong ba".
   - **Nguồn:** `pipeline-v2.md:540-547`.
5. **[Quan trọng] `:379`** "Gộp theo lời gọi giảm số mục nhiều nhất" mâu thuẫn với chính Bảng 3.19.
   - **Sai:** phạm vi rà giảm 147 → 66 (−55 %), tách danh sách ở H5-JS giảm 111 → 48 (−57 %), còn gộp giảm khoảng
     −32 % đến −37 %.
   - **Sửa:** "trong các bước áp cho mọi mục, gộp giảm nhiều nhất", hoặc bỏ chữ "nhiều nhất".
6. **[Quan trọng] `:11-13`** Hai câu khái quát quá mức.
   - **"Mỗi kho góp nhiều nhất một ca; snapshot được quét là commit ngay trước bản vá":** không đúng với SVEN (174 ca ở
     56 kho, quét tại commit sửa), OSSF (49 ca ở 38 kho), tập M (snapshot là HEAD) và các ứng dụng luyện tập I1.
   - **"Quy tắc chọn dữ liệu, giao thức, nhãn và bộ chấm được chốt bằng mã băm trước khi tải hoặc trước khi quét":** số
     liệu của I4 đến từ lượt quét lại nằm ngoài đăng ký, vậy mà thời gian của I4 vẫn nằm trong Bảng 3.5, bảng tự nhận
     "chỉ gồm số đo trên tập kiểm tra" (`:148`).
   - **Sửa:** thêm "trừ các trường hợp ghi ở Bảng 3.20 hoặc Phụ lục A". Bỏ I4 khỏi Bảng 3.5, hoặc ghi rõ "lượt quét
     lại ngoài đăng ký".
   - **Nguồn:** `multi-cwe.md:2180-2186`; `chuong-3-thuc-nghiem.md:1975, 1979`; `cwe22-completion/REPORT.md:131-132`;
     `research.md:313-319`.
7. **[Quan trọng] `:35` so với Bảng 3.20 `:393`, `:396`.** Đoạn `:35` nói các tập chọn theo cơ chế hoặc có tiêu chí
   bị nới "chỉ được nhắc trong lời bình". Nhưng Bảng 3.20 vẫn có dòng E7 (6/15 kho nhờ tiêu chí nới) và dòng G10 (17 kho,
   gồm 9 kho phần B có sai lệch D1). Cần tách hai dòng này ra, hoặc sửa câu `:35`.
8. **[Quan trọng] `:396`** Dòng G10 của Bảng 3.20 có hai lỗi.
   - **Số:** "24 mục gạn: 19 FP, 5 U" sai bản chất. G10 gạn 64 mục, tất cả vốn đã ngoài phạm vi rà; 24 là số mục được
     đọc. Cả 5 mục U nằm ở `amazon-redshift-python-driver`, thuộc phần B.
   - **Cột:** "T2 'đạt, căn cứ mỏng'" nằm ở cột R2, nhưng T2 là "không mất ca", không phải tìm nhiều ca hơn.
   - **Nguồn:** `REPORT-G10.md:13-16, 46-47`.
9. **[Quan trọng] Bảng 3.17 (`:326-336`) và 3.18 (`:340-350`).** Tiêu đề ghi "bảng chính", nhưng cột R1 đếm trên mọi
   snapshot quét hoàn tất.
   - **H5-JS:** chỉ tính snapshot của bảng chính thì S có 1 mục an toàn, E 3, C 3. Mức "đạt so với Semgrep" đứng trên 2
     mục, cả hai chỉ người đọc A gán, và một mục (cocalc) nằm ngoài bảng chính. Điều kiện này chưa có trong năm điều
     kiện ở `:352-358`.
   - **H4-JS:** đếm trên 32 snapshot; số không đổi.
   - **Nguồn:** `cwe78-js-h5/REPORT.md:27-28, 86`; `cwe78-js-flow/heldout/REPORT.md:49-51`.
10. **[Quan trọng] `:431`** "3/41 ca CWE-918": nguồn được dẫn không có số này, và hai mẫu số khác loại (xem bảng bốn
    điểm nghi ngờ).
11. **[Quan trọng] Thiếu kết quả kém.** Chương 3 không nhắc hai lượt thử mô hình ngôn ngữ lớn, dù đề cương có nêu mô
    hình ngôn ngữ lớn.
    - **Hai lượt thử:** giải thích cảnh báo: cổng 2 "không đạt", 9/57 lời giải thích sai với mã, 1 gợi ý sửa gây hại.
      Đề xuất nguồn: không qua.
    - **Cũng không nhắc:** thí điểm CWE-1471.
    - Phụ lục A.4 có liệt kê các kết quả này, nhưng Chương 3 và Kết luận phải nêu (Global Constraints: "nêu cả kết quả
      bằng hoặc kém").
    - **Nguồn:** `research.md:703-709`; `NGUON-KET-QUA.md:112`.
12. **[Nhỏ] `:95`** "Không mục nào bị gạn" (JS-4). Ở H4-JS, G4 vẫn gạn 1 mục lệnh hằng. Sửa thành "không gạn thêm mục
    nào". Cột "Cơ chế" của dòng H4-JS ở Bảng 3.19 (`:372`) cũng cần sửa như vậy. Nguồn:
    `cwe78-js-flow/heldout/REPORT.md:90`.
13. **[Nhỏ] `:108`** S2 không phải "không ca nào rời danh sách vì phạm vi". S2 là "không mục ngoài phạm vi nào có nhãn
    đúng"; S1 mới là tiêu chí không ca nào rời danh sách. Nguồn: `REPORT-HELDOUT3.md:56-57`.
14. **[Nhỏ] `:154`** Ở I2 (chỉ có package npm) chỉ ESLint chạy. Sửa "ESLint hoặc Bandit 0,4 s" thành "ESLint 0,4 s".
15. **[Nhỏ] `:159`** Bỏ dòng ghi chú "(người kiểm kê tự tính từ RESULT.json)" khỏi bảng; đưa nguồn vào chú thích HTML.
    Thêm "65 snapshot, kể cả 13 lượt dở".
16. **[Nhỏ] `:281`** Số đúng; dẫn `chapter-3-results.md:235-247`.
17. **[Nhỏ] `:230`** Số đúng; dẫn `REPORT-HELDOUT.md:54-63` và `pipeline-v2.md:518-520`.
18. **[Nhỏ] `:433`** "Bước bằng chứng thêm vài giây" là nói giảm.
    - **Số:** trên lượt OWASP, bằng chứng chiếm 14 s trong 53 s; ở I4, bằng chứng CodeQL mất 28 s.
    - **Đánh giá chưa có căn cứ:** "Chi phí thời gian chấp nhận được" không dựa trên ngưỡng nào đã chốt.
    - **Nguồn:** `chuong-3-thuc-nghiem.md:611, 619-626`.
19. **[Nhỏ] `:413`** "trên 160 kho mới, R và Bandit có cùng 34 mục có lỗi". Sửa thành "ở 28 kho có mục CWE-89, trong
    160 kho mới". Nguồn: `cwe89-r1/g5/measure/REPORT.md:34, 93`.
20. **[Nhỏ] Bảng 3.3 `:64`** "ảnh worker được ghim theo mã băm" không đúng với mọi lượt đo; lượt ngày 16/11 dùng
    `security-triage-worker:latest`. Ghi "từ tập ... trở đi". Nguồn: `multi-cwe.md:729`.
21. **[Nhỏ] Bảng 3.8 `:204` và Bảng 3.19 `:368`.** Danh sách P (260 mục) là bản trước vá, nơi có 5 mục bị gạn; con số
    10/10 tính cả hai phía bản vá. Ghi "5 mục ở bản trước vá (10/10 tính cả bản sau vá)". Nguồn:
    `REPORT-CWE78-PY.md:17, 35-40`.
22. **[Nhỏ] `:187-196`** Bảng 3.7 nằm dưới "Kết quả CWE-78 Python", nhưng 8/9 vị trí là JS. Nên đặt cạnh Bảng 3.13–3.14
    hoặc nói rõ. Nguồn: `experiments/evaluation/pairs-v1/README.md:61`.
23. **[Nhỏ] `:389`** Ở dòng CWE-22 JS dự trữ, cột R2 ghi "23/23 mục có lỗi được giữ", không phải số ca. Ghi số ca, hoặc
    đổi nhãn ô.
24. **[Nhỏ] `:324`** Thân chương dẫn tệp nội bộ `commitments.md` và một phép tính lại. Nên chuyển sang chú thích hoặc
    phụ lục. Câu "Bảng 3.16 dùng cơ sở sau khi bỏ" cũng không có đối tượng, vì Bảng 3.16 không có cột tỉ lệ.

### ket-luan.md

1. **[Nghiêm trọng] `:61`** "quy trình cải thiện khả năng phát hiện so với CodeQL và Semgrep chạy riêng" chưa giới
   hạn phạm vi.
   - **Sai:** ở CWE-22 tập T, P = C (5 = 5); ở CWE-22 Python, P = C (4 = 4); ở CWE-79 Python, P = S (2 = 2).
   - **Sửa:** thêm "ở CWE-78 (hai ngôn ngữ) và CWE-89 Python".
   - **Nguồn:** `cwe22-completion/REPORT.md:8-9`; `py-families/heldout/SCORE.md:9-12, 24-27`.
2. **[Nghiêm trọng] `:25`** "danh sách lấy hợp Bandit không thể có ít cảnh báo sai hơn CodeQL" là câu khái quát. Sửa
   thành "trên các tập đã đo, ...", giống mục 3 của chuong-3.
3. **[Nghiêm trọng] `:13`** "2–16 %" sai; xem mục 1 của chuong-3.
4. **[Nghiêm trọng] `:59`** "Nếu thử, mô hình chỉ nên đề xuất..." ngầm nói rằng mô hình ngôn ngữ lớn chưa được thử.
   - **Thực tế:** đã thử ngoài ứng dụng hai lượt (26/11). Lượt thứ hai "không đạt": lời giải thích sai với mã ở 9/57
     mục, một gợi ý sửa gây hại. Kết luận theo bảng đã chốt: không tích hợp.
   - **Sửa:** nêu kết quả này, rồi mới đề xuất hướng tiếp.
   - **Nguồn:** `research.md:703-709`; `commitments.md:75` (cam kết 18).
5. **[Quan trọng] `:21`** "Theo thước đo hai trong ba..., quy trình chưa đạt ở phần lớn các phép đo" là chấm lại mọi
   tập theo thước đo mà chỉ H4-JS và H5-JS chốt trước.
   - **Mâu thuẫn với:** `chuong-3.md:146` và `NGUON-KET-QUA.md:18-21`.
   - **Sửa:** "Chỉ hai tập được chấm theo thước đo hai trong ba chốt trước: H4-JS 'không đạt' (theo cách đọc D5),
     H5-JS 'đạt'. Các tập khác có tiêu chí riêng, và phần lớn phán quyết của chúng là không đạt, chưa đủ dữ liệu hoặc
     dừng."
6. **[Nhỏ] `:23`** Câu "chỉ hơn Bandit 1 ca ở E9" cần thêm: "bằng Bandit ở hai tập NVD; nếu chỉ tính lời gọi thực thi
   thì bằng cả ở E9". Nguồn: `REPORT-CWE78-PY.md:23-24`.
7. **[Nhỏ] `:17`** Câu "tìm ít ca hơn CodeQL chạy riêng: ở H2 chỉ 4 trong 22 ca" cần thêm số của CodeQL (10/22) để
   người đọc so được. Nguồn: `chuong-3-thuc-nghiem.md:822-827`.

### mo-dau.md

1. **[Nghiêm trọng] `:62`** "lấy hợp công cụ tìm được nhiều ca hơn CodeQL và Semgrep chạy riêng" chưa giới hạn phạm vi;
   xem mục 1 của ket-luan. Thêm "ở CWE-78 và CWE-89 Python".
2. **[Quan trọng] `:62`** "với một số nhóm lỗi, hướng đạt cả hai yêu cầu chưa có" ngầm nói rằng các nhóm khác đã có.
   Thực tế, chỉ một hồ sơ thử nghiệm (CWE-78 JS/TS, H5-JS) đạt theo thước đo hai trong ba, và hồ sơ đó không nằm trong
   biểu mẫu. Nguồn: `NGUON-KET-QUA.md:251-253`.
3. **[Quan trọng] `:22`** Lý do chuyển sang R1, R2 ("vì phần lớn tập dữ liệu chỉ có nhãn vị trí lỗi") không hợp lý.
   - **Vì sao:** R1 cũng cần nhãn âm. Chương 3 vẫn báo precision ở H2 (0,70 so với 0,93) và H3-JS.
   - **Lý do thật:** cách chủ đề án đọc hai yêu cầu ngày 24/11 (`pipeline-v2.md:497-503`).
   - **Thiếu ở `:64`:** việc đổi thước đo so với đề cương (precision, recall, F1; đề cương dòng 187-189) không có
     trong danh sách điều chỉnh cần người hướng dẫn chấp thuận.
4. **[Quan trọng] `:22`** Câu "Mô hình ngôn ngữ lớn chưa được đưa vào nguyên mẫu" đúng, nhưng bỏ sót hai lượt thử đã
   không đạt; xem mục 4 của ket-luan.

### chuong-2.md

1. **[Quan trọng] `:26-31`, `:291-296`** Chương 2 không mô tả các thành phần thử nghiệm mà Chương 3 đo.
   - **Luồng Python cho CWE-22 và CWE-79:** `path-traversal-v0.7`, `cross-site-scripting-py-v0.1`, `multi-cwe-v0.30`.
     Chương 2 (`:30`) và Mở đầu (`:33`) còn ghi CWE-79 chỉ có JavaScript/TypeScript.
   - **Quy tắc D ở cổng 4 và cổng 5:** `multi-cwe-v0.24` cộng bước bằng chứng chạy ngoài ứng dụng.
   - **Thành phần của luồng JS/TS riêng:** truy vấn MCP của `command-injection-js-v0.1`.
   - **Thành viên H7:** `command-injection-py-v0.3`.
   - **Sửa:** cần một đoạn ngắn về "hồ sơ thử nghiệm chưa đăng ký", để Chương 2 và Chương 3 không lệch nhau.
   - **Nguồn:** `pipeline-py.md:363-407`; `cwe89-r1/g5/measure/REPORT.md:21-24`.
2. **[Quan trọng] `:398-399`** "Các bảng ở Chương 3 được tính từ báo cáo và SARIF do ứng dụng xuất" mâu thuẫn với
   `chuong-3.md:74-76`: H3-JS, H4-JS và H5-JS chạy bằng bộ chạy riêng, còn bước bằng chứng của cổng 4 và cổng 5 chạy
   ngoài ứng dụng.
3. **[Quan trọng] `:248-263`** Danh sách điều chỉnh cần chấp thuận còn thiếu.
   - **Ba điều chỉnh hiện có** không gồm Joern (G9, chế độ rà sâu), phạm vi rà, thước đo R1/R2 và việc dùng nhãn do AI
     gán.
   - **Ghi chú người soạn `:262-263`** đã nêu Joern và phạm vi rà, nhưng Mở đầu (`:64`) và Kết luận (`:17`) vẫn chỉ ghi
     "ba điều chỉnh".
4. **[Nhỏ] `:42`** Ngưỡng "hơn ít nhất hai trong ba" là cách người điều phối diễn giải thước đo của chủ đề án, không
   phải quy định của chủ đề án. Câu ở đây và `mo-dau.md:53` trình bày nó như định nghĩa. Nguồn:
   `cwe78-js-h5/REPORT.md:126-127`.

### chuong-1.md

1. **[Quan trọng] `:3`** "bốn công cụ được dùng trong đề án". Đề án còn dùng Joern (Chương 2 `:317-323`, Bảng 3.3),
   nhưng Chương 1 không khảo sát nó. Cần thêm một đoạn ngắn ở 1.4, hoặc sửa câu.
2. **[Quan trọng] `:36`, `:63`, `:142`** Ba bảng không có số và chú thích, nên không có trong Danh mục các bảng. Cần đặt
   "Bảng 1.1"–"Bảng 1.3" và thêm vào `phan-dau.md`.
3. **[Nhỏ] `:71`** Thí điểm OWASP chưa được ghi là dữ liệu phát triển (Chương 2 `:225` có ghi). Chú thích nguồn thiếu
   số dòng; nên dẫn `chapter-3-results.md:43-79`.
4. **[Nhỏ] `:113`** Phiên bản eslint-plugin-security 4.2.1 không có ở `multi-cwe.md:730`. Nguồn đúng là
   `tools/eslint/package-lock.json:1027-1028`.
5. **[Nhỏ] `:53`, `:77`** Các số 10 %, 25 % và 17,5 % chỉ có trích dẫn `[n]`, chưa có chú thích nguồn HTML. Có thể dẫn
   bảng đối chiếu ở `chuong-1-tong-quan.md:318-323`.
6. **[Nhỏ] `:108-111`** Hai điểm cần sửa.
   - **"Phổ biến nhất":** chưa có căn cứ.
   - **Mô tả luật thiếu:** `detect-child-process` còn báo `require('child_process')` (thông điệp "Found require"), chứ
     không chỉ báo `exec()`. Nguồn: `research.md:745-747`.

### phan-dau.md

1. **[Quan trọng] `:67`** Khai báo AI viết "học viên chấp nhận kết quả gán nhãn của trợ lý trí tuệ nhân tạo làm phán
   quyết của người rà soát". `chuong-3.md:52` và `phu-luc.md:7` lại viết "chủ đề án chưa duyệt các nhãn này". Hai câu
   đọc như mâu thuẫn, và gọi cùng một người bằng hai tên. Cần một cách nói thống nhất, ví dụ "học viên chấp nhận quy
   trình gán nhãn bằng AI nhưng chưa rà từng nhãn".
2. **[Nhỏ] `:1`** Nguồn "de-cuong.txt" không có trong kho; tệp chỉ có trong thư mục tạm của phiên làm việc. Dẫn tệp
   PDF của đề cương ở gốc kho.
3. **[Nhỏ] `:85-114`** Danh mục từ viết tắt.
   - **Thiếu:** "CE" (Semgrep CE, dùng 10 lần ở Chương 1–3) và "LLM" (Phụ lục A.4).
   - **Sai nghĩa:** OWASP là "Open Worldwide…" nhưng nghĩa tiếng Việt ghi "ứng dụng web".
   - **Vòng lặp:** dòng "MIT | MIT License" giải thích MIT bằng chính nó.

### tai-lieu-tham-khao.md

1. **[Quan trọng] `:5-84`** Đánh số không liên tục.
   - **Lỗi:** danh mục nhảy từ [8] sang [10], vì đã bỏ [9]. Mục [15] đứng giữa [8] và [10].
   - **Sửa:** đánh số lại 1–18 theo thứ tự trong danh mục, rồi sửa các `[n]` ở Chương 1 và 2. Hiện ghi chú `:2` dặn
     "không đổi số".
2. **[Nhỏ] `:77`, `:1`** Còn hai việc dang dở.
   - **`:77`:** phần ghi chú "(trang của plugin; trang eslint.org chưa mở lại)" nằm ngay trong mục tài liệu; phải bỏ
     trước khi nộp.
   - **`:1`:** [1] chưa xác minh DOI và [5] chưa đọc toàn văn.

### phu-luc.md

1. **[Quan trọng] `:19`, `:21`** "K3" mang hai nghĩa mà không có lời giải thích.
   - **E9:** K3 là "không có ô không đánh giá được". Chữ "(so với CodeQL)" ở `:19` dễ làm người đọc hiểu là "ít cảnh
     báo sai hơn CodeQL".
   - **NVD-11:** K3 đúng là "ít cảnh báo sai hơn CodeQL".
   - **Sửa:** chép câu giải thích của `chuong-3.md:209` sang.
2. **[Quan trọng] `:125-137`** "Dựng lại các bảng của Chương 3 từ báo cáo đã lưu" là nói quá.
   - **Ba lệnh chỉ dựng lại được:** số của OWASP (dữ liệu phát triển), Bảng 3.14 (I2) và I3.
   - **Các bảng còn lại** lấy từ `artifacts/`, thư mục không được Git quản lý.
   - **Nguồn:** `NGUON-KET-QUA.md:27-28`.
3. **[Nhỏ] `:65`** Dòng gộp OSSF với E5 gán phán quyết của E5 ("Không tích hợp Semgrep") cho cả OSSF; OSSF không có
   phán quyết. Tách thành hai dòng.
4. **[Nhỏ] `:25`** Dòng H7 chứa nguyên văn chuỗi `[CHỜ KẾT QUẢ H7]`. Bước kiểm ở Task 7 ("không còn dòng [CHỜ KẾT QUẢ
   H7]") sẽ báo dòng này. Cần viết lại khi có kết quả.

## Thuật ngữ dùng theo hai cách

| # | Mức | Thuật ngữ | Chỗ dùng khác nhau | Đề nghị |
|---|---|---|---|---|
| T1 | Quan trọng | "mức" / "bậc" cho P1–P4, U | Chương 2 (Bảng 2.4, `:191-205`) dùng "mức"; Chương 3 (`:95`, `:115`, `:185`, `:284`, `:296`) dùng "bậc" | Dùng "mức" |
| T2 | Quan trọng | "form" / "biểu mẫu" | Chương 2 (`:96`, `:352`, `:411`) dùng "biểu mẫu"; Chương 3 (8 lần), Kết luận (5 lần) và Phụ lục dùng "form" | Dùng "biểu mẫu" |
| T3 | Quan trọng | "gạn" / "loại" | Chương 3 `:387` ("v0.2 loại 3/8"), `:419` ("Tỉ lệ loại 92,5 %", "loại nhầm"); Chương 2 `:23` ("Loại bớt cảnh báo") | Dùng "gạn" cho mọi bước thẩm định |
| T4 | Quan trọng | "tập kiểm tra" / "tập giữ lại" / "tập kiểm" / "Giữ lại" | `chuong-3.md:11` định nghĩa "tập kiểm tra (tập giữ lại)", rồi dùng "tập kiểm thứ hai/ba" (15 lần) và "Giữ lại (18/11)" trong Bảng 3.20 | Dùng một tên: "tập kiểm tra thứ hai" |
| T5 | Quan trọng | "chủ đề án" / "học viên" / "người điều phối" | Phần đầu dùng "học viên"; Mở đầu `:22`, Chương 3 `:52`, `:146`, `:358`, `:441`, Kết luận `:27`, `:37` dùng "chủ đề án" và "người điều phối", nhưng không định nghĩa. "Người điều phối" thực ra là trợ lý AI. | Giữ "học viên". Với "người điều phối", nói rõ là trợ lý AI điều phối các phép đo |
| T6 | Quan trọng | "đơn vị" / "ứng viên" / "mục rà" | Chương 2 `:176-186`: đơn vị gồm lời gọi và vai trò đối số; ứng viên là các đơn vị cùng lời gọi; "mục rà" dùng cho nhóm khác. Chương 3 `:115` lại viết "Đơn vị đếm là mục rà: một lời gọi". H5-JS và H2 đếm theo "đơn vị" (186 đơn vị; D2 gộp cặp đơn vị cùng dòng). | Định nghĩa một lần ở Chương 2; ở Chương 3 nêu đơn vị của từng tập |
| T7 | Nhỏ | Đơn vị R1: "mục an toàn", "mục sai có nhãn", "FP", "nhãn sai", "cảnh báo sai đã xác nhận" | `:136-142` có giải thích, nhưng Bảng 3.20 dùng "FP" | Ghi đơn vị trong tiêu đề cột của Bảng 3.20 |
| T8 | Nhỏ | "tỉ lệ" / "tỷ lệ"; "17,5%" / "29,5 %" | Chương 1 `:53`, `:77` so với Chương 3 | Thống nhất một cách viết |

## Ngôn ngữ (16 ví dụ, nặng nhất trước, đều mức Nhỏ)

1. `ket-luan.md:15` "xuất hiện đúng như chúng là": câu dịch từ "as they are". Viết lại: "Nhờ đó, các phán quyết bất lợi
   ('không đạt', 'không đủ dữ liệu', 'dừng') được báo cáo nguyên văn."
2. `chuong-3.md:74`: một gạch đầu dòng dài, nhiều từ dịch thẳng ("cây làm việc gắn chỉ đọc", "bộ chạy riêng"). Tách
   thành hai câu và giải thích "cây làm việc".
3. `chuong-3.md:265` "chỉ đạt theo nghĩa rỗng, vì không danh sách nào tìm được ca duy nhất": "nghĩa rỗng" khó hiểu,
   "ca duy nhất" mơ hồ. Viết lại: "đạt chỉ vì không có ca nào để mất: không danh sách nào tìm được ca duy nhất của tập".
4. `chuong-3.md:410` (lặp ở `ket-luan.md:29`) "chữ 'đạt một phần' đến từ CodeQL hơn hai công cụ bắt mẫu, không từ
   việc gộp thêm ca": khó đọc. Viết lại: "Mức 'đạt một phần' có được vì CodeQL tìm nhiều ca hơn Semgrep và Bandit; việc
   gộp không thêm ca nào."
5. `chuong-3.md:96` "một lời khẳng định luồng không thuộc loại audit": thuật ngữ nội bộ, lẫn tiếng Anh. Viết lại: "một
   luật khẳng định có luồng dữ liệu, không phải luật chỉ rà theo hình thức".
6. `chuong-3.md:168` "Với tỉ lệ thời gian giữa các bước, số duy nhất có đủ hai bước bằng chứng là...": câu lủng củng.
7. `chuong-3.md:355`: điều kiện 2 dài ba mệnh đề; nên tách thành hai câu.
8. `chuong-3.md:429`: bốn mệnh đề nối bằng dấu hai chấm và dấu chấm phẩy; không đọc được một hơi.
9. `chuong-2.md:302-303` "chỉ bị bác bỏ bằng chứng minh lệnh hằng": có thể đọc nhầm thành "bác bỏ bằng chứng". Viết
   "chỉ bị bác bỏ bởi phép chứng minh lệnh hằng".
10. `chuong-2.md:327-329` "Ngoại lệ duy nhất là CWE-78 Python khi lượt chạy dở ghi rõ tệp bị bỏ qua: ...; lý do kiểu
    luồng thì không.": khó hiểu. Nên tách thành hai câu, có chủ ngữ rõ.
11. `chuong-2.md:211-213`: định nghĩa "có trọng tâm" có ngoặc đơn lồng trong câu hỏi; nên tách.
12. `chuong-3.md:80` "nguồn của phần lớn số liệu chỉ có trên máy của đề án": "máy của đề án" không rõ, và "commit" là
    từ tiếng Anh. Viết "trên máy của học viên" và "chưa được lưu vào kho mã".
13. `chuong-3.md:338` "Cách đọc D5": mã D5 không được giải thích trong chương. A1 và D2 cũng gặp vấn đề tương tự ở các
    chỗ khác.
14. `chuong-3.md:3`: câu định nghĩa có hai mệnh đề chấm phẩy và một mệnh đề phụ; nên tách thành ba câu.
15. `mo-dau.md:22`: bốn ý trong một đoạn ba câu dài (thước đo của đề cương, thước đo mới, mô hình ngôn ngữ lớn, ai đặt
    thước đo); nên tách.
16. Cả bản thảo dùng nhiều từ tiếng Anh: "snapshot" (Chương 3, 12 lần), "worker", "commit", "archive", "tarball",
    "registry" (`chuong-2.md:70`), "audit". Nên chọn từ tiếng Việt, hoặc định nghĩa một lần ở lần đầu dùng.

## Chỗ trống và chỗ phải điền trước khi nộp

- `chuong-3.md:271`: `> [CHỜ KẾT QUẢ H7]`. Các câu phụ thuộc H7 cũng phải sửa: `:31` (Bảng 3.1, "Đang đo"), `:269`,
  `:453`.
- `ket-luan.md:45`: `> [CHỜ KẾT QUẢ H7]`. Các câu phụ thuộc: `:43`, `:49`.
- `mo-dau.md:74`: "Mục CWE-78 Python trên tập H7 để chỗ cho kết quả đang đo."
- `phu-luc.md:25`: dòng H7 chứa chuỗi `[CHỜ KẾT QUẢ H7]` và câu "Chưa có kết quả khi kiểm kê". Tình trạng lúc rà:
  `artifacts/cwe78-py-h7/measure/` chưa có báo cáo kết quả.
- `chuong-2.md:62-68`: chỗ đặt Hình 2.1 (mới có mô tả, chưa có hình).
- `phan-dau.md:49` "ngày ... tháng ... năm 2026"; `:53` `[chữ ký]`; `:61` `[Học viên tự viết]`; `:69` `[Học viên điều
  chỉnh theo quy định của Học viện]`; `:77` `[Tạo tự động khi xuất Word]`.
- `tai-lieu-tham-khao.md:1`: [1] chưa xác minh DOI, [5] chưa đọc toàn văn; `:77` ghi chú nằm trong mục tài liệu.
- `chuong-2.md:262-263`: ghi chú người soạn còn một việc mở: đưa Joern và phạm vi rà vào lần xin chấp thuận.
