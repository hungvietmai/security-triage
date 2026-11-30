<!-- nguồn: bố cục theo trang 1-2 của đề cương đã duyệt (tệp "Đề cương đề án tốt nghiệp - Mai Việt Hùng - B24CHKH038.pdf" ở gốc kho, trang 1-2 của tệp PDF); tên đề tài, mã số, người hướng dẫn: docs/thesis/de-an/PLAN.md, Global Constraints -->

HỌC VIỆN CÔNG NGHỆ BƯU CHÍNH VIỄN THÔNG

---------------------------------------

**Mai Việt Hùng**

**ĐỀ ÁN TỐT NGHIỆP THẠC SĨ KỸ THUẬT**

Theo định hướng ứng dụng đối với đề án tốt nghiệp

**HÀ NỘI – 2026**

<div style="page-break-after: always;"></div>

HỌC VIỆN CÔNG NGHỆ BƯU CHÍNH VIỄN THÔNG

---------------------------------------

**Mai Việt Hùng**

# XÂY DỰNG QUY TRÌNH SÀNG LỌC VÀ THẨM ĐỊNH CẢNH BÁO LỖ HỔNG KẾT HỢP SEMGREP VÀ CODEQL

CHUYÊN NGÀNH: KHOA HỌC MÁY TÍNH

MÃ SỐ: 8.48.01.01

**ĐỀ ÁN TỐT NGHIỆP THẠC SĨ KỸ THUẬT**

(Theo định hướng ứng dụng)

NGƯỜI HƯỚNG DẪN KHOA HỌC

**PGS. TS. Đỗ Xuân Chợ**

**HÀ NỘI – 2026**

<div style="page-break-after: always;"></div>

# LỜI CAM ĐOAN

Tôi cam đoan đề án "Xây dựng quy trình sàng lọc và thẩm định cảnh báo lỗ hổng kết hợp Semgrep và CodeQL" là công trình nghiên cứu của riêng tôi, được thực hiện dưới sự hướng dẫn khoa học của PGS. TS. Đỗ Xuân Chợ.

Các kết quả trình bày trong đề án là trung thực và chưa từng được công bố trong bất kỳ công trình nào khác. Các tài liệu tham khảo được trích dẫn đầy đủ và đúng quy định.

Tôi xin chịu hoàn toàn trách nhiệm về lời cam đoan này.

Hà Nội, ngày ... tháng ... năm 2026

Học viên

[chữ ký]

Mai Việt Hùng

<div style="page-break-after: always;"></div>

# LỜI CẢM ƠN

[Học viên tự viết]

<div style="page-break-after: always;"></div>

# KHAI BÁO SỬ DỤNG CÔNG CỤ TRÍ TUỆ NHÂN TẠO

Trong quá trình thực hiện đề án, các công cụ trí tuệ nhân tạo đã hỗ trợ bốn việc: viết mã nguồn của nguyên mẫu, chạy các thí nghiệm, gán nhãn trong các phép đánh giá có nhãn, và soạn thảo văn bản. Từ ngày 15/11/2026, gần như mọi nhãn do trợ lý trí tuệ nhân tạo gán; học viên chấp nhận quy trình gán nhãn và phân xử này nhưng chưa rà từng nhãn do trợ lý gán trên các tập kiểm tra; chưa có người rà thứ hai là con người. Học viên đã đọc lại, kiểm tra và chịu trách nhiệm về toàn bộ nội dung, mã nguồn, số liệu và kết luận của đề án.

[Học viên điều chỉnh theo quy định của Học viện]

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:26 (từ 15/11 nhãn gần như luôn do trợ lý AI gán; chưa duyệt từng nhãn), :329-330 (chưa có người rà thứ hai là con người); docs/thesis/README.md:229 (học viên chấp nhận phân xử của trợ lý AI làm phân xử của người rà, 18/11) -->

<div style="page-break-after: always;"></div>

# MỤC LỤC

[Tạo tự động khi xuất Word]

<div style="page-break-after: always;"></div>

# DANH MỤC CÁC TỪ VIẾT TẮT

<!-- nguồn: lập bằng cách tìm các từ viết tắt trong chuong-1.md, chuong-2.md, chuong-3.md; tên công cụ (CodeQL, Semgrep, Bandit, ESLint, Joern) là tên riêng, không phải từ viết tắt -->

| Từ viết tắt | Tên đầy đủ | Nghĩa tiếng Việt |
|---|---|---|
| AI | Artificial Intelligence | Trí tuệ nhân tạo |
| API | Application Programming Interface | Giao diện lập trình ứng dụng |
| AST | Abstract Syntax Tree | Cây cú pháp trừu tượng |
| CE | Community Edition | Bản cộng đồng (mã nguồn mở) của Semgrep |
| CI | Continuous Integration | Tích hợp liên tục |
| CLI | Command-Line Interface | Giao diện dòng lệnh |
| CPU | Central Processing Unit | Bộ xử lý trung tâm |
| CVE | Common Vulnerabilities and Exposures | Mã định danh lỗ hổng công khai |
| CWE | Common Weakness Enumeration | Danh mục phân loại điểm yếu phần mềm |
| FN | False Negative | Bỏ sót (lỗi thật không được báo) |
| FP | False Positive | Cảnh báo sai |
| GHSA | GitHub Security Advisory | Thông báo an ninh của GitHub |
| JS | JavaScript | Ngôn ngữ JavaScript |
| JSON | JavaScript Object Notation | Định dạng dữ liệu JSON |
| LGPL | GNU Lesser General Public License | Giấy phép công cộng hạn chế GNU |
| LLM | Large Language Model | Mô hình ngôn ngữ lớn |
| MCP | Model Context Protocol | Giao thức ngữ cảnh mô hình |
| MIT | Massachusetts Institute of Technology | Giấy phép mã nguồn mở MIT, đặt theo tên Viện Công nghệ Massachusetts |
| NVD | National Vulnerability Database | Cơ sở dữ liệu lỗ hổng quốc gia của Hoa Kỳ |
| OSSF | Open Source Security Foundation | Quỹ An ninh mã nguồn mở |
| OWASP | Open Worldwide Application Security Project | Dự án mở toàn cầu về an toàn ứng dụng |
| R1, R2 | Requirement 1, Requirement 2 | Hai yêu cầu: R1 ít cảnh báo sai hơn, R2 tìm được nhiều ca hơn |
| SARIF | Static Analysis Results Interchange Format | Định dạng trao đổi kết quả phân tích tĩnh |
| SAST | Static Application Security Testing | Kiểm thử an toàn ứng dụng tĩnh |
| SHA | Secure Hash Algorithm | Thuật toán băm an toàn (SHA-256) |
| SQL | Structured Query Language | Ngôn ngữ truy vấn có cấu trúc |
| SVEN | (tên tập dữ liệu) | Tập dữ liệu cặp hàm lỗi/vá dùng cho CWE-89 |
| TP | True Positive | Cảnh báo đúng |
| TS | TypeScript | Ngôn ngữ TypeScript |
| YAML | YAML Ain't Markup Language | Định dạng tệp cấu hình YAML |

Ký hiệu dùng trong Chương 2, Chương 3 và Phụ lục:

| Ký hiệu | Nghĩa |
|---|---|
| C, S, B, E | CodeQL, Semgrep, Bandit, ESLint cùng eslint-plugin-security |
| P, L, T | Danh sách rà của cấu hình được đo; danh sách rà của hồ sơ có hai danh sách; danh sách tham khảo |
| P0 | Danh sách rà hiện hành, dùng để đối chiếu |
| P1–P4, U | Các mức ưu tiên rà soát; U là chưa xếp hạng (Bảng 2.4) |
| G1–G10 | Các quy tắc gạn bằng bằng chứng (Chương 2, Bảng 2.7) |
| E5, E7–E11, H2–H7, I1–I5, K, M, D, T | Mã của tập dữ liệu hoặc tiêu chí trong Chương 3 và Phụ lục A |

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md, mục "Quy ước" -->

<div style="page-break-after: always;"></div>

# DANH MỤC CÁC BẢNG

<!-- nguồn: chú thích "**Bảng N.M.**" trong chuong-1.md, chuong-2.md và chuong-3.md, theo thứ tự xuất hiện -->

- **Bảng 1.1.** Các thành phần của một cảnh báo
- **Bảng 1.2.** Kiểu sai số thường gặp theo kỹ thuật phân tích
- **Bảng 1.3.** So sánh bốn công cụ chính theo vai trò trong quy trình
- **Bảng 2.1.** Thành phần của nguyên mẫu
- **Bảng 2.2.** Hai chế độ quét hiện hành
- **Bảng 2.3.** Công cụ bổ trợ theo ngôn ngữ
- **Bảng 2.4.** Các mức ưu tiên rà soát
- **Bảng 2.5.** Vị trí được Semgrep và CodeQL báo trên thí điểm OWASP BenchmarkPython
- **Bảng 2.6.** Thành viên và bằng chứng của từng nhóm trong hai chế độ quét
- **Bảng 2.7.** Điều kiện của các quy tắc gạn trong hai chế độ quét
- **Bảng 2.8.** Nơi một mục có thể nằm sau một lượt quét
- **Bảng 2.9.** Nội dung báo cáo trước–sau
- **Bảng 3.1.** Các tập kiểm tra CWE-78 (đo một lần)
- **Bảng 3.2.** Các tập dữ liệu phát triển chính (dữ liệu phát triển)
- **Bảng 3.3.** Môi trường và cấu hình chạy
- **Bảng 3.4.** Các danh sách được so sánh
- **Bảng 3.5.** Thời gian chạy trên các tập kiểm tra (đo một lần)
- **Bảng 3.6.** CWE-78 Python, I1 phần Python và I3: 4 kho, 7 vị trí; R1 không đo (đo một lần)
- **Bảng 3.7.** CWE-78, `pairs-v1` giữ lại: 16 cặp CVE, 9 vị trí, Python và JS; R1 không đo (đo một lần)
- **Bảng 3.8.** CWE-78 Python, E9: 14 ca ở 14 kho, GHSA `pip` (đo một lần)
- **Bảng 3.9.** CWE-78 Python, E10: 5 kho dự trữ; R1 không đo (đo một lần)
- **Bảng 3.10.** CWE-78 Python, NVD-11: 11 ca, 17 vị trí (đo một lần)
- **Bảng 3.11.** CWE-78 Python, tập kiểm tra thứ hai: 11 ca, xét 224 kho (đo một lần)
- **Bảng 3.12.** CWE-78 Python, tập kiểm tra thứ ba: xét 173 kho, 1 ca, 7 kho được quét (đo một lần)
- **Bảng 3.13.** CWE-78 JS/TS, I1 phần JS: dvna, nodejs-goof, 2 vị trí; R1 không đo (đo một lần)
- **Bảng 3.14.** CWE-78 JS/TS, I2 SecBench.js: 52 package, 43 vị trí ở lượt hoàn tất; R1 không đo (đo một lần)
- **Bảng 3.15.** CWE-78 JS/TS, H2: 22 ca, 44 vị trí, 48 mục đều có nhãn (đo một lần)
- **Bảng 3.16.** CWE-78 JS/TS, H3-JS: 21 ca ở 21 kho, 43 vị trí (đo một lần)
- **Bảng 3.17.** CWE-78 JS/TS, H4-JS: bảng chính 30 ca, 80 vị trí (đo một lần)
- **Bảng 3.18.** CWE-78 JS/TS, H5-JS: bảng chính 40 ca, 59 vị trí (đo một lần)
- **Bảng 3.19.** Số mục trước và sau gộp, thẩm định, phạm vi rà và tách danh sách (đo một lần)
- **Bảng 3.20.** Kết quả phần mở rộng trên tập kiểm tra (đo một lần)

<div style="page-break-after: always;"></div>

# DANH MỤC CÁC HÌNH

<!-- nguồn: chú thích "**Hình N.M.**" trong chuong-1.md, chuong-2.md và chuong-3.md, theo thứ tự xuất hiện -->

- **Hình 2.1.** Quy trình sàng lọc và thẩm định cảnh báo của nguyên mẫu (trạng thái ngày 30/11/2026)
