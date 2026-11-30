# Kế hoạch soạn quyển đề án (bản nộp)

Ngày 2026-11-30. Chủ đề án đã quyết: khoảng 20 nghìn từ (70–90 trang, như ba đề án mẫu cùng ngành của PTIT);
bản gốc Markdown trong `docs/thesis/de-an/`, xuất Word; việc dùng AI đã được phép và phải khai báo.

## Mục đích

Có một quyển đề án nộp được: đúng tên đề tài và bố cục ba chương của đề cương đã duyệt, đủ phần đầu theo thể thức,
mỗi số liệu truy được về tệp kết quả, mỗi kết luận không vượt quá bằng chứng. Các bản nháp hiện có (khoảng 83 nghìn
từ, riêng Chương 3 là 63 nghìn) là nguồn, không phải bản nộp.

## Cách tiếp cận

- **Đã chọn: rút gọn từ bản nháp.** Giữ khung và câu chữ đã có ở Chương 1, 2; viết lại Chương 3 theo kết quả, không
  theo trình tự các vòng đo. Chi tiết từng vòng chuyển sang phụ lục hoặc dẫn tới tệp kết quả.
- Không chọn: viết mới hoàn toàn từ `docs/research.md` (mất phần đã đối chiếu tài liệu ở Chương 1, 2); giữ bản dài
  rồi cắt dần (dễ sót mâu thuẫn giữa các vòng).

## Bố cục và ngân sách từ

| Phần | Từ (ước) | Nội dung chính |
|---|---|---|
| Phần đầu | — | Bìa ngoài, bìa trong, lời cam đoan, lời cảm ơn (chủ đề án tự viết), khai báo sử dụng AI, mục lục, danh mục từ viết tắt, bảng, hình |
| Mở đầu | 1 500 | Lý do chọn đề tài, mục tiêu, đối tượng và phạm vi, phương pháp, đóng góp, bố cục |
| Chương 1 | 3 500 | 1.1–1.5 theo đề cương: phân tích tĩnh và cảnh báo sai, kết hợp nhiều công cụ, Semgrep và công cụ bổ trợ, CodeQL |
| Chương 2 | 5 500 | 2.1–2.6: bài toán, quy trình như đã cài đặt (hợp ứng viên, gộp, gạn bằng bằng chứng, báo cáo trước–sau), các điều chỉnh so với đề cương và lý do |
| Chương 3 | 8 000 | 3.1–3.5: dữ liệu (tập phát triển, tập kiểm tra chỉ đo một lần), kịch bản, chỉ số, kết quả từng nhóm lỗi so với từng công cụ, chi phí thời gian, thảo luận và giới hạn |
| Kết luận | 1 500 | Kết quả đạt được, hạn chế (nêu thẳng phần không đạt), hướng phát triển |
| Tài liệu tham khảo | — | Rà lại hai mục còn mở [1], [5] |
| Phụ lục | ngoài ngân sách | Bảng chi tiết các vòng đo, cách đăng ký trước và chốt băm, hướng dẫn chạy nguyên mẫu |

Chương 3 lấy CWE-78 làm kịch bản chính (Python và JavaScript/TypeScript); CWE-22, CWE-89, CWE-79, CWE-918 tóm trong
một mục mở rộng. Mục CWE-78 Python trên tập H7 để chỗ trống "đang đo" và điền khi có kết quả.

## Quy tắc viết

- Tiếng Việt khoa học; giữ thuật ngữ đã dùng trong `docs/research.md`.
- Mỗi số liệu ghi nguồn (tệp kết quả hoặc mục trong `docs/research.md`) trong chú thích người soạn; bản Word bỏ chú thích
  này. Giới hạn tuyên bố theo `chapter-3-results.md` và `docs/research.md`; nêu cả kết quả bằng hoặc kém công cụ đối
  chứng; không dùng "chắc chắn".
- Các điều chỉnh so với đề cương lấy từ `commitments.md` mục 3, ghi là cần người hướng dẫn chấp thuận.
- Không đo lại, không sửa tệp đã khóa, không đổi tên đề tài.

## Các bước

1. Dàn ý chi tiết từng mục kèm ngân sách từ và nguồn (`DAN-Y.md`).
2. Soạn từng chương từ bản nháp theo dàn ý (`mo-dau.md`, `chuong-1.md`, `chuong-2.md`, `chuong-3.md`, `ket-luan.md`).
3. Rà soát độc lập: mọi số liệu đối chiếu với nguồn, mọi kết luận đối chiếu với giới hạn tuyên bố.
4. Phần đầu, phụ lục, tài liệu tham khảo.
5. Xuất Word: A4, Times New Roman 13, giãn dòng 1,5, đánh số chương–mục–bảng–hình, mục lục tự động. Máy chưa có
   pandoc; sẽ xin phép cài khi tới bước này. Có mẫu chính thức của Học viện thì dùng mẫu đó.

## Việc của chủ đề án

Lời cảm ơn, chữ ký, xác nhận của người hướng dẫn; xác nhận các điều chỉnh ở `commitments.md` mục 3; nội dung khai báo
AI theo quy định đã được phép.
