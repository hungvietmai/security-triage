# Rà soát lại sau lượt sửa (Task 6, vòng 2)

Ngày 2026-11-30. Phạm vi: đối chiếu `RA-SOAT-SUA.md` với các tệp bản thảo hiện tại. Tôi mở lại nguồn của mọi con số
đã đổi. Chỉ đọc, không sửa tệp nào ngoài tệp này.

**Kết luận: đạt, còn 1 lỗi mới cần sửa trước khi xuất Word.**

- **9/9 phát hiện Nghiêm trọng và 26/26 phát hiện Quan trọng đã được xử lý.**
- **Mức Nhỏ (kiểm theo mẫu):** 41/43 đã xử lý. Hai mục chưa xử lý đều có lý do: xác minh [1] và [5] cần mạng; dòng H7
  ở phụ lục chờ kết quả.
- **Lỗi mới do lượt sửa gây ra:** 1 Quan trọng, 2 Nhỏ (mục cuối).
- **Ngân sách từ:** không phần nào vượt. Đếm bằng `wc -w` sau khi bỏ chú thích HTML, khớp số của người sửa: Mở đầu
  1 638, Chương 1 3 825, Chương 2 5 976, Chương 3 8 780, Kết luận 1 633.
- **Danh mục ở `phan-dau.md`:** khớp 32 chú thích bảng và 1 chú thích hình.
- **Trích dẫn:** [1]–[18] liên tục; mỗi số đều được trích và đều có trong danh mục.
- **Chú thích HTML:** cân (số `<!--` bằng số `-->` ở mọi tệp).

## Nghiêm trọng

| Mã | Trạng thái | Chỗ sửa | Đã kiểm lại |
|---|---|---|---|
| ch3 #1, kl #3 (2–16 %) | ĐÃ SỬA | `chuong-3.md:380`, `:428`; `ket-luan.md:13` | Dải mới "2–22 %". Các thành phần: E9 5/265 = 2 %; NVD-11 34/270 = 13 %; tập kiểm tra thứ hai 38/235 = 16 %; tập kiểm tra thứ ba 9/156 = 6 % và 35/156 = 22 %. Khớp `REPORT-CWE78-PY.md:39`, `REPORT-HELDOUT.md:86`, `REPORT-HELDOUT2.md:96`, `REPORT-HELDOUT3.md:17-18, 82-85` |
| ch3 #2 (mọi mục bị gạn đều sai) | ĐÃ SỬA | `chuong-3.md:428` | Câu nay theo đúng `NGUON-KET-QUA.md:247-248`, kèm điều kiện đợt C |
| ch3 #3 ("luôn") | ĐÃ SỬA | `chuong-3.md:430` | "Trên các tập đã đo" |
| ch3 #4 ("chỉ hơn được Bandit") | ĐÃ SỬA | `chuong-3.md:430`, `:454` | Câu mới: R1 hơn, R2 bằng, nên không hơn công cụ nào. Khớp `pipeline-v2.md:540-547` |
| kl #1 (phát hiện chưa giới hạn phạm vi) | ĐÃ SỬA | `ket-luan.md:61`; cùng sửa ở `chuong-3.md:426` | Đã thêm "ở CWE-78 (hai ngôn ngữ) và CWE-89 Python" |
| kl #2 ("không thể có") | ĐÃ SỬA | `ket-luan.md:25` | "trên các tập đã đo" |
| kl #4 (mô hình ngôn ngữ lớn) | ĐÃ SỬA | `ket-luan.md:59`; `chuong-3.md:420`; `mo-dau.md:24` | Lượt thứ hai: 9/57 lời giải thích sai, 1 gợi ý sửa gây hại; khớp `research.md:703-709` |
| md #1 (phát hiện chưa giới hạn phạm vi) | ĐÃ SỬA | `mo-dau.md:64` | Đã thêm "ở CWE-78 và CWE-89 Python" |

## Quan trọng

| Mã | Trạng thái | Chỗ sửa / ghi chú |
|---|---|---|
| ch3 #5 (gộp giảm nhiều nhất) | ĐÃ SỬA | `chuong-3.md:380`: "Trong các bước áp cho mọi mục" |
| ch3 #6 (khái quát ở 3.1.1) | ĐÃ SỬA | `chuong-3.md:11`, `:13`, `:148`, `:155`. Đã nêu ngoại lệ SVEN, OSSF, tập M, I1. Dòng I4 ghi là lượt quét lại ngoài đăng ký. Nguồn đã mở: `multi-cwe.md:2180-2186`, `chuong-3-thuc-nghiem.md:1979` |
| ch3 #7 (`:35` mâu thuẫn Bảng 3.20) | ĐÃ SỬA | `chuong-3.md:35`; Bảng 3.20 `:394`, `:397` ghi rõ phần bị nới |
| ch3 #8 (dòng G10) | ĐÃ SỬA | `chuong-3.md:397`, `:416`. Đã kiểm `REPORT-G10.md:13-16, 46-47`: 64 mục bị gạn, 24 mục được đọc, 5 U đều ở một kho phần B. T2 đã ra khỏi nghĩa R2 |
| ch3 #9 (R1 ngoài bảng chính) | ĐÃ SỬA | Đã kiểm `cwe78-js-h5/REPORT.md:27-28, 53, 86` và `cwe78-js-flow/heldout/REPORT.md:49-51`. Thay đổi: tiêu đề cột ở `chuong-3.md:328`, `:342`; câu ở `:338`, `:350`; điều kiện 3 ở `:356` |
| ch3 #10 (3/41) | ĐÃ SỬA | `chuong-3.md:434`: "1/20 ca Python và 2/21 ca JS/TS"; chú thích nêu hai mẫu số |
| ch3 #11 (thiếu kết quả kém) | ĐÃ SỬA | `chuong-3.md:420`, `:454` |
| kl #5 (chấm lại theo hai trong ba) | ĐÃ SỬA | `ket-luan.md:21` |
| md #2 ("một số nhóm lỗi") | ĐÃ SỬA | `mo-dau.md:64` |
| md #3 (lý do R1/R2; điều chỉnh) | ĐÃ SỬA | `mo-dau.md:22`, `:66`. Thông tin thước đo đã có trong đề cương (bản trích, dòng 187-189) |
| md #4 (mô hình ngôn ngữ lớn) | ĐÃ SỬA | `mo-dau.md:24`. Câu trích "trong trường hợp có điều kiện mở rộng" khớp đề cương (bản trích, dòng 192) |
| ch2 #1 (thành phần thử nghiệm) | ĐÃ SỬA | `chuong-2.md:30-32`, `:307-314`. Thư mục hồ sơ và luật đều có. `config.py:70-82` không đăng ký các hồ sơ v0.28, v0.30, v0.35 và các thành viên kể trên; v0.24 có đăng ký |
| ch2 #2 (bảng tính từ ứng dụng) | ĐÃ SỬA | `chuong-2.md:416-418` |
| ch2 #3 (điều chỉnh còn thiếu) | ĐÃ SỬA | `chuong-2.md:261-266`; `mo-dau.md:66`; `ket-luan.md:17` |
| ch1 #1 (Joern) | ĐÃ SỬA | `chuong-1.md:3`, `:144`. Đã kiểm `tools/joern/pins.env:3-4` |
| ch1 #2 (bảng không số) | ĐÃ SỬA | Bảng 1.1–1.3 ở `chuong-1.md:36`, `:65`, `:146`; đã có trong danh mục |
| pd #1 (khai báo AI so với "chưa duyệt") | ĐÃ SỬA | Ba nơi dùng một cách nói: `phan-dau.md:67`, `chuong-3.md:52`, `phu-luc.md:7`. Đã kiểm `docs/thesis/README.md:229` |
| tl #1 (đánh số) | ĐÃ SỬA | Danh mục [1]–[18] liên tục. Đã kiểm ánh xạ ở `chuong-1.md`: Rice [9], Semgrep [15], ESLint [16], CodeQL [17], điều khoản [18] |
| pl #1 (K3 hai nghĩa) | ĐÃ SỬA | `phu-luc.md:19`, `:21` (xem lỗi mới 3) |
| pl #2 (tái lập bảng) | ĐÃ SỬA | `phu-luc.md:125-127` |
| T1–T6 (thuật ngữ) | ĐÃ SỬA | Đã tìm trong phần thân (bỏ chú thích HTML) của mọi tệp. Không còn "chủ đề án", "người kiểm kê", "form", "bậc P/U", "tập kiểm thứ", "loại nhầm" hay "chắc chắn". "Người điều phối" đã được giải thích ở `chuong-2.md:44` và `chuong-3.md:146`. T6: xem lỗi mới 1 |

## Nhỏ (kiểm theo mẫu)

- **Đã kiểm, đúng:** ch3 #12–#24 (`:95`, `:108`, `:154`, `:159`, `:166`, `:233`, `:284`, `:324`, `:369`, `:373-374`,
  `:390`, `:414`, `:436`); kl #6, #7; ch2 #4; ch1 #3–#6; pd #2, #3; pl #3; T7, T8.
- **Các ví dụ ngôn ngữ đã kiểm:** số 1, 3, 4, 5, 9 và 14 đã được viết lại như đề nghị.
- **Thời gian H5-JS ở `chuong-3.md:166`:** đã tính lại từ `RESULT.json`; khớp.
- **Câu "Found require" ở `chuong-1.md:112`:** khớp mã luật
  (`tools/eslint/node_modules/eslint-plugin-security/rules/detect-child-process.js`).
- **Chưa sửa, có lý do:** `tai-lieu-tham-khao.md:1` ([1] chưa xác minh DOI, [5] chưa đọc toàn văn; cần mạng) và
  `phu-luc.md:25` (chờ H7). Đây là việc phải làm trước khi nộp.

## Lỗi mới do lượt sửa gây ra

1. **[Quan trọng] Định nghĩa đơn vị đếm sai.** Chỗ sai: `chuong-3.md:115` ("Ở H2, H4-JS và H5-JS, bộ chấm đếm theo đơn vị
   (lời gọi cùng vai trò đối số)") và `chuong-2.md:188-189` ("bộ chấm của vài tập JS/TS đếm theo đơn vị", với nghĩa
   "đơn vị" định nghĩa ở `chuong-2.md:179`).
   - **Sai:** giao thức của hai tập định nghĩa đơn vị là "một dòng của một tệp JS/TS mà ở đó có ứng viên bắt đầu", và
     phép đếm theo dòng. H2 cũng đếm theo "một dòng có ứng viên bắt đầu (một mục rà)".
   - **Nguồn:** `artifacts/cwe78-js-flow/heldout/PROTOCOL.md:85`; `artifacts/cwe78-js-h5/PROTOCOL.md:49, 137`;
     `docs/thesis/chuong-3-thuc-nghiem.md:806`.
   - **Chú thích nguồn hỏng:** chú thích ở `chuong-3.md:115` dẫn `cwe78-js-flow/heldout/PROTOCOL.md:74` (dòng đó nói về
     nhãn, không về đơn vị) và `chuong-3-thuc-nghiem.md:815-816`. Dòng đúng là `:85` và `:806`.
   - **Sửa:** "Ở H2, H4-JS và H5-JS, bộ chấm đếm theo dòng: mỗi dòng của tệp có ứng viên bắt đầu là một đơn vị (186 đơn
     vị ở H5-JS)". Sửa `chuong-2.md:188-189` theo, hoặc bỏ phần nói về bộ chấm ở đó.
2. **[Nhỏ] `chuong-3.md:454`** "thí điểm CWE-1471 và lượt thử mô hình ngôn ngữ lớn cũng không đạt".
   - **Sai:** CWE-1471 không có phán quyết "không đạt" chốt trước. Nguồn chỉ ghi không cấu hình nào trúng hai ca kiểm
     tra, kết quả dừng ở mức một ca minh họa (`research.md:445-448`). Đoạn `:420` đã viết đúng.
   - **Sửa:** "thí điểm CWE-1471 không tìm được ca nào, còn lượt thử mô hình ngôn ngữ lớn không đạt".
3. **[Nhỏ] `phu-luc.md:19`** "(K1, K2 so với CodeQL; ...)".
   - **Sai:** ở E9, K2 là "không mất ca nào mà một công cụ riêng thấy", tức xét mọi công cụ, không riêng CodeQL
     (`REPORT-CWE78-PY.md:46-47`).
   - **Sửa:** "K1 so với CodeQL; K2 không mất ca của công cụ nào; K3 là ...".

**Ghi chú về ngân sách từ (không phải lỗi).** Ba phần chỉ còn dưới 20 từ là chạm trần: Chương 3 (8 780/8 800), Mở đầu
(1 638/1 650), Kết luận (1 633/1 650). Khi điền kết quả H7 vào chỗ `[CHỜ KẾT QUẢ H7]` ở Chương 3 và Kết luận, cần bớt
chữ ở chỗ khác.
