# Soạn quyển đề án — kế hoạch thực hiện

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`)
> syntax for tracking.

**Goal:** Một quyển đề án khoảng 20 nghìn từ, tiếng Việt, đúng tên đề tài và bố cục ba chương của đề cương đã duyệt,
bản gốc Markdown trong `docs/thesis/de-an/`, xuất được sang Word.

**Architecture:** Mỗi phần là một tệp Markdown riêng. Người soạn rút gọn từ bản nháp trong `docs/thesis/` và từ bảng
nguồn kết quả `NGUON-KET-QUA.md`; mỗi số liệu kèm chú thích nguồn dạng HTML, bản Word tự bỏ. Một người rà soát độc
lập đối chiếu số liệu và kết luận với nguồn trước khi xuất.

**Tech Stack:** Markdown (CommonMark + bảng GFM); xuất Word bằng pandoc ở Task 7 (cần chủ đề án cho phép cài).

**Spec:** `docs/thesis/de-an/KE-HOACH.md` (duyệt 2026-11-30).

## Global Constraints

- Tên đề tài giữ nguyên: "Xây dựng quy trình sàng lọc và thẩm định cảnh báo lỗ hổng kết hợp Semgrep và CodeQL";
  chuyên ngành Khoa học máy tính, mã số 8.48.01.01; người hướng dẫn PGS. TS. Đỗ Xuân Chợ; học viên Mai Việt Hùng,
  B24CHKH038.
- Bố cục và số mục đúng đề cương: Chương 1 mục 1.1–1.5, Chương 2 mục 2.1–2.6, Chương 3 mục 3.1–3.5 (tiêu đề cấp 2 và
  cấp 3 như `chuong-1-tong-quan.md`, `chuong-2-thiet-ke.md`, `chuong-3-thuc-nghiem.md` đang dùng).
- Ngân sách từ (sai số ±10 %): Mở đầu 1 500; Chương 1 3 500; Chương 2 5 500; Chương 3 8 000; Kết luận 1 500. Phần đầu,
  tài liệu tham khảo, phụ lục ngoài ngân sách.
- Mỗi con số (trừ số mục, số bảng, năm trong trích dẫn) có chú thích ngay sau câu hoặc bảng:
  `<!-- nguồn: <đường dẫn>[#mục hoặc :dòng] -->`.
- Kết luận không vượt `docs/thesis/chapter-3-results.md` mục 3.8, `docs/research.md` mục 4 và `NGUON-KET-QUA.md` mục 4;
  nêu cả kết quả bằng hoặc kém công cụ đối chứng; không dùng "chắc chắn"; tập kiểm tra chỉ gọi là "đo một lần".
- Thước đo: R1 ít cảnh báo sai hơn, R2 tìm được nhiều ca hơn, đọc riêng với từng công cụ; "đạt" là hơn ít nhất hai
  trong ba công cụ, hòa tính là không hơn.
- Điều chỉnh so với đề cương lấy từ `docs/thesis/commitments.md` mục 3 và ghi là cần người hướng dẫn chấp thuận.
- Tiếng Việt khoa học, câu ngắn, không văn phong quảng cáo; thuật ngữ như `docs/research.md`; tên công cụ, mã CWE,
  tên profile giữ nguyên dạng.
- Không sửa bản nháp cũ trong `docs/thesis/` và không sửa tệp đã khóa; không đo lại; không chép nguyên văn tài liệu
  có bản quyền quá 15 từ.

## Review Focus

- Một số liệu chép sai hoặc lấy từ tập phát triển mà ghi là tập kiểm tra: người đọc tin sai kết quả.
- Một câu kết luận mạnh hơn bằng chứng (ví dụ "giảm cảnh báo sai" khi chỉ đạt với một công cụ).
- Hai chương nói khác nhau về cùng một thiết kế hoặc con số (Chương 2 mô tả bản cũ, Chương 3 đo bản mới).
- Thuật ngữ đổi giữa các chương (ví dụ "gạn" và "lọc", "danh sách rà" và "danh sách xem xét").
- Mục H7 còn chỗ trống bị quên khi xuất bản nộp.

---

### Task 1: Chương 1 — Tổng quan

**Files:** Create `docs/thesis/de-an/chuong-1.md`. Nguồn: `docs/thesis/chuong-1-tong-quan.md` (4 690 từ),
`docs/thesis/tai-lieu-tham-khao.md`.

- [ ] Rút gọn còn 3 500 từ, giữ mục 1.1.1–1.5 và các trích dẫn `[n]` theo danh mục hiện có; bỏ mục "Kết quả đối chiếu
  tài liệu tham khảo" (ghi chú người soạn). 1.3.2 nêu tiêu chí chọn Bandit (Python) và eslint-plugin-security (JS/TS).
- [ ] Kiểm: `wc -w` trong 3 150–3 850; mọi `[n]` có trong danh mục; không có số liệu thiếu chú thích nguồn.

### Task 2: Chương 2 — Thiết kế và xây dựng

**Files:** Create `docs/thesis/de-an/chuong-2.md`. Nguồn: `docs/thesis/chuong-2-thiet-ke.md` (bản 23/11),
`docs/architecture.md`, `README.md` (mục quy trình), `docs/thesis/commitments.md`, `NGUON-KET-QUA.md` mục 2
(ứng dụng như đã cài đặt, các chế độ quét hiện tại của biểu mẫu).

- [ ] Viết 5 500 từ theo 2.1–2.6, mô tả quy trình **như đã cài đặt ngày 2026-11-30**: hợp ứng viên của các công cụ, chuẩn
  hóa và gộp theo vị trí lời gọi, gạn chỉ bằng bằng chứng cụ thể (thiếu bằng chứng, xung đột hay chạy dở thì giữ), danh
  sách rà và danh sách tham khảo, báo cáo trước–sau và SARIF hợp nhất. 2.2 có Hình 2.1 (sơ đồ quy trình) dưới dạng chỗ
  đặt hình kèm mô tả; 2.4 giải thích vì sao thiết kế tuần tự của đề cương được điều chỉnh, ghi cần người hướng dẫn chấp
  thuận.
- [ ] Kiểm: `wc -w` trong 4 950–6 050; mỗi tên profile, luật, truy vấn nhắc tới có trong `profiles/` hoặc `rules/`;
  không mô tả thành phần chưa đăng ký trong ứng dụng như đang chạy.

### Task 3: Chương 3 — Thử nghiệm và đánh giá

**Files:** Create `docs/thesis/de-an/chuong-3.md`. Nguồn chính: `NGUON-KET-QUA.md`; phụ: `chuong-3-thuc-nghiem.md`,
`chapter-3-results.md`, `docs/research.md`.

- [ ] Viết 8 000 từ theo 3.1–3.5, sắp theo kết quả:
  - 3.1 dữ liệu (tập phát triển; tập kiểm tra đăng ký trước, chốt băm, đo một lần) và môi trường (ảnh worker ghim, không
    mạng).
  - 3.2 kịch bản: CWE-78 Python, CWE-78 JavaScript/TypeScript, so sánh trước–sau; mở rộng CWE-22, CWE-89, CWE-79,
    CWE-918.
  - 3.3 chỉ số: số cảnh báo trước–sau, R1/R2 theo từng công cụ, thời gian từng bước.
  - 3.4 kết quả và thảo luận: mỗi tập kiểm tra một bảng gọn (tập, cỡ, R1 và R2 với từng công cụ, phán quyết); phần
    mở rộng gộp một bảng; nêu thẳng các phán quyết "không đạt", "không đủ dữ liệu".
  - Mục CWE-78 Python trên tập H7 ghi đúng dòng `> [CHỜ KẾT QUẢ H7]` để điền sau.
  - 3.5 kết chương.
- [ ] Kiểm: `wc -w` trong 7 200–8 800; mọi số có chú thích nguồn trỏ tới `NGUON-KET-QUA.md` hoặc tệp kết quả; không bảng
  nào trộn tập phát triển với tập kiểm tra.

### Task 4: Mở đầu và Kết luận

**Files:** Create `docs/thesis/de-an/mo-dau.md`, `docs/thesis/de-an/ket-luan.md`. Nguồn: đề cương (mục lý do, mục tiêu,
phương pháp), ba chương mới, `docs/thesis/ket-luan.md`. Làm sau Task 1–3.

- [ ] Mở đầu 1 500 từ: lý do chọn đề tài, mục tiêu, đối tượng và phạm vi, phương pháp, đóng góp, bố cục.
- [ ] Kết luận 1 500 từ: kết quả đạt được, hạn chế (kể cả phần không đạt), hướng phát triển; không số liệu mới ngoài ba
  chương.
- [ ] Kiểm: hai `wc -w` trong 1 350–1 650; mọi số trong Kết luận xuất hiện trong Chương 3.

### Task 5: Phần đầu, tài liệu tham khảo, phụ lục

**Files:** Create `docs/thesis/de-an/phan-dau.md`, `tai-lieu-tham-khao.md`, `phu-luc.md`.

- [ ] Phần đầu: bìa ngoài, bìa trong (theo trang 1–2 đề cương), lời cam đoan (mẫu, chủ đề án ký), lời cảm ơn (chỗ để
  chủ đề án viết), khai báo sử dụng AI (phạm vi: mã nguồn, thí nghiệm, gán nhãn, soạn văn bản; chủ đề án duyệt câu
  chữ), danh mục từ viết tắt, danh mục bảng, danh mục hình (lập từ ba chương).
- [ ] Tài liệu tham khảo: chỉ các mục được trích; ghi rõ trạng thái kiểm của [1], [5].
- [ ] Phụ lục: bảng chi tiết các vòng đo đã lược khỏi Chương 3, cách đăng ký trước và chốt băm, hướng dẫn chạy.

### Task 6: Rà soát độc lập

- [ ] Một người rà mới (không soạn chương nào) đối chiếu từng số liệu với nguồn ghi trong chú thích, từng kết luận với
  giới hạn tuyên bố, thuật ngữ và số mục giữa các chương; báo cáo `RA-SOAT.md`. Sửa theo báo cáo, rà lại phần sửa.

### Task 7: Xuất Word

- [ ] Xin phép chủ đề án cài pandoc; ghép các tệp theo thứ tự, xuất `.docx` (A4, Times New Roman 13, giãn dòng 1,5,
  đánh số tự động, mục lục); kiểm số trang 70–90 và không còn dòng `[CHỜ KẾT QUẢ H7]` trước khi gọi là bản nộp.
