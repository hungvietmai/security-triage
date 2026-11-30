# MỞ ĐẦU

## 1. Lý do chọn đề tài

Khi phát triển và triển khai liên tục, một lỗ hổng phát hiện muộn có thể làm lộ dữ liệu và gián đoạn dịch vụ. Phân tích mã nguồn tĩnh (Static Application Security Testing, SAST) giúp phát hiện sớm: nó chạy tự động và dễ gắn vào quy trình tích hợp liên tục.

Tuy nhiên, người rà soát thường gặp tỉ lệ cảnh báo sai cao, vì nhiều luật tổng quát chưa xét đủ luồng dữ liệu hay cách xử lý riêng của dự án. Số cảnh báo tăng thì thời gian xác minh tăng, và cảnh báo quan trọng có nguy cơ bị bỏ sót giữa đám cảnh báo nhiễu.

Có hai hướng giảm cảnh báo sai. Hướng thứ nhất dùng học máy phân loại cảnh báo; nó cần dữ liệu có nhãn và khó giải thích. Hướng thứ hai tổ chức phân tích thành nhiều bước: một bước rộng và rẻ tạo tập nghi vấn, một bước sâu và đắt xem lại tập đó. Đề cương đã duyệt chọn hướng thứ hai, với Semgrep và công cụ bổ trợ theo ngôn ngữ ở bước đầu, CodeQL ở bước thẩm định, và kết quả được chuẩn hóa theo SARIF.

Đề án đặt thêm một câu hỏi: quy trình kết hợp này có thật sự tốt hơn từng công cụ chạy riêng hay không, và tốt hơn ở điểm nào. Đó là lý do chọn đề tài "Xây dựng quy trình sàng lọc và thẩm định cảnh báo lỗ hổng kết hợp Semgrep và CodeQL". Về khoa học, đề án hệ thống hóa cơ sở về SAST và cảnh báo sai, và đề xuất cách đo kiểm chứng lại được. Về thực tiễn, nó cung cấp một nguyên mẫu chạy được và số đo trung thực.

## 2. Mục tiêu nghiên cứu

Đề án có bốn mục tiêu, bám theo đề cương.

1. **Về lý luận:** hệ thống hóa cơ sở lý thuyết về SAST và cảnh báo sai; nêu các nguyên tắc cho quy trình nhiều bước và tiêu chí thẩm định (Chương 1).
2. **Về thực tiễn:** xây dựng nguyên mẫu quy trình kết hợp nhiều công cụ để phát hiện, gộp, thẩm định và báo cáo cảnh báo lỗ hổng trong mã Python và JavaScript/TypeScript, xuất kết quả theo SARIF (Chương 2).
3. **Về đánh giá:** đo quy trình trên dữ liệu chưa thấy khi xây dựng, theo hai yêu cầu. Yêu cầu thứ nhất (R1): danh sách người rà phải đọc có ít cảnh báo sai hơn của công cụ đối chứng. Yêu cầu thứ hai (R2): danh sách đó tìm được nhiều ca lỗ hổng hơn. Mỗi yêu cầu được đọc riêng với từng công cụ chạy một mình (Chương 3).
4. **Về kết luận:** nêu rõ phần đạt, phần bằng hoặc kém công cụ đối chứng, và phần chưa đủ dữ liệu.

Đề cương nêu các chỉ số precision, recall và F1. Ngày 24/11/2026, sau khi đề cương được duyệt, học viên đọc hai mục tiêu thành hai yêu cầu R1, R2; đề án vì vậy báo R1, R2, kèm số cảnh báo trước và sau thẩm định và thời gian chạy. Chương 3 ghi rõ tập nào được chấm theo R1, R2 và tập nào theo tiêu chí riêng đã chốt trước.

Đề cương cũng nêu khả năng tích hợp mô hình ngôn ngữ lớn "trong trường hợp có điều kiện mở rộng". Lượt thử thứ hai, chạy ngoài ứng dụng với một mô hình mở, không đạt tiêu chí đã chốt, nên mô hình chưa được đưa vào nguyên mẫu. <!-- nguồn: đề cương (tệp "Đề cương đề án tốt nghiệp - Mai Việt Hùng - B24CHKH038.pdf" ở gốc kho), trang 7-8 của tệp PDF; docs/plans/pipeline-v2.md:497-504; docs/research.md:703-709 -->

## 3. Đối tượng và phạm vi nghiên cứu

**Đối tượng** gồm cảnh báo lỗ hổng do công cụ SAST sinh ra; quy trình nhiều bước nhằm giảm cảnh báo sai mà vẫn giữ độ bao phủ; và việc chuẩn hóa, gộp kết quả của nhiều công cụ.

**Phạm vi:**

- **Nội dung:** giảm cảnh báo sai trong phát hiện lỗ hổng bằng SAST. Kiểm thử động và kiểm thử xâm nhập thủ công nằm ngoài đề án.
- **Ngôn ngữ:** Python và JavaScript/TypeScript.
- **Công cụ:** Semgrep và CodeQL, cùng Bandit (Python) và ESLint với eslint-plugin-security (JavaScript/TypeScript), phiên bản được ghim.
- **Nhóm lỗi:** chèn lệnh hệ điều hành (CWE-78) là kịch bản chính trên cả hai ngôn ngữ; duyệt đường dẫn (CWE-22) là nhóm thứ hai có thẩm định bằng bằng chứng; SQL injection (CWE-89), cross-site scripting (CWE-79) và server-side request forgery (CWE-918) là phần mở rộng chỉ phát hiện và giữ.
- **Dữ liệu và môi trường:** mã nguồn mở công khai từ khuyến cáo bảo mật, cơ sở dữ liệu lỗ hổng và một số bộ chuẩn; máy cá nhân. Mã được quét không bao giờ được thực thi.

Đề án không đo thời gian rà soát của người dùng. Kết quả chỉ nói về các tập và cấu hình đã đo.

## 4. Phương pháp nghiên cứu

Đề án theo trình tự khảo sát, thiết kế, xây dựng nguyên mẫu, thực nghiệm và đánh giá.

**Khảo sát tài liệu.** Tổng hợp cơ sở về SAST, cảnh báo sai và các hướng giảm nó, cùng khả năng của các công cụ được dùng; từ đó rút ra các nguyên tắc cho quy trình nhiều bước.

**Thiết kế quy trình.** Bốn bước: phát hiện rộng, chuẩn hóa và gộp, thẩm định và gạn theo bằng chứng, báo cáo trước–sau. Ràng buộc: không xóa cảnh báo; chỉ gạn khi có bằng chứng cụ thể; thiếu bằng chứng hoặc mâu thuẫn thì giữ; truy vết được mọi quyết định.

**Xây dựng nguyên mẫu.** Một ứng dụng web chạy bằng Docker Compose, tự động hóa các bước trên với công cụ đã ghim.

**Thực nghiệm.**

- Tách *dữ liệu phát triển*, tức mã đã được quét hoặc đọc khi xây dựng quy trình, khỏi *tập kiểm tra*, tức mã chưa từng được dự án quét hay đọc.
- Với tập kiểm tra, quy tắc chọn dữ liệu, giao thức và bộ chấm được chốt bằng mã băm SHA-256 trước khi tải hoặc quét (trừ vài trường hợp ghi ở Chương 3); mỗi tập chỉ được đo một lần.
- Giữ nguyên lỗi tải, lỗi quét và kết quả bất lợi, không thay mẫu.
- Đọc kết quả theo R1 và R2 với từng công cụ; "đạt" nghĩa là hơn ít nhất hai trong ba công cụ, bằng nhau tính là không hơn. Ngưỡng này là cách trợ lý AI điều phối các phép đo diễn giải thước đo của học viên. <!-- nguồn: artifacts/cwe78-js-h5/REPORT.md:126-127 -->

Hạn chế của phương pháp: nhãn của phần lớn mục do trợ lý AI gán, chưa có người rà thứ hai; nhiều tập kiểm tra nhỏ; người xây quy trình cũng là người chấm.

## 5. Đóng góp của đề án

1. **Một quy trình và nguyên mẫu chạy được:** lấy hợp kết quả của nhiều công cụ, gộp theo lời gọi nguy hiểm, gạn theo bằng chứng, xuất báo cáo trước–sau và SARIF hợp nhất; xử lý năm nhóm lỗi trong một lượt quét.
2. **Một cách đọc kết quả theo từng công cụ:** R1 và R2 cho biết quy trình hơn ở đâu và kém ở đâu, thay vì một con số trung bình.
3. **Một quy ước đo giữ được tính độc lập:** tập kiểm tra chốt băm trước, đo một lần, giữ nguyên kết quả bất lợi.
4. **Một bộ số đo, kể cả số đo kém:** ở CWE-78 và CWE-89 Python, lấy hợp công cụ tìm được nhiều ca hơn CodeQL và Semgrep chạy riêng, nhưng so với công cụ bắt mẫu mạnh nhất thì phần hơn nhỏ; bước gạn đúng nhưng giảm ít; chỉ một hồ sơ thử nghiệm (CWE-78 JavaScript/TypeScript, trên H5-JS) đạt theo thước đo hai trong ba, và hồ sơ đó chưa nằm trong biểu mẫu. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:240-253 -->

Đề án đề nghị ba điều chỉnh so với đề cương, cần người hướng dẫn chấp thuận: tập ứng viên là hợp kết quả của mọi công cụ thay cho luồng nối tiếp; bước gạn có hai lớp bằng chứng; và CWE-78 là kịch bản chính, các nhóm còn lại là mở rộng. Bốn điểm khác chưa có trong danh sách đó cũng cần được chấp thuận: Joern ở chế độ rà sâu, phạm vi rà, thước đo R1, R2 thay cho precision, recall, F1, và nhãn do trợ lý AI gán. Chương 2 nêu lý do. <!-- nguồn: docs/thesis/commitments.md:78-90; chuong-2.md mục 2.4.1 -->

## 6. Bố cục của đề án

Ngoài mở đầu, kết luận, tài liệu tham khảo và phụ lục, đề án có ba chương theo bố cục của đề cương.

**Chương 1, Tổng quan về phân tích mã nguồn và các công cụ liên quan:** SAST, cảnh báo sai; nguyên tắc kết hợp nhiều công cụ; khảo sát Semgrep, công cụ bổ trợ theo ngôn ngữ và CodeQL.

**Chương 2, Thiết kế và xây dựng quy trình phân tích nhiều bước và chuẩn hóa kết quả:** bài toán, quy trình bốn bước như đã cài đặt, bước phát hiện, bước thẩm định và quy tắc gạn, chuẩn hóa và báo cáo, lý do điều chỉnh luồng nối tiếp.

**Chương 3, Thử nghiệm và đánh giá kết quả:** dữ liệu, kịch bản, chỉ số; kết quả từng nhóm lỗi so với từng công cụ; thảo luận. Mục CWE-78 Python trên tập H7 để chỗ cho kết quả đang đo.

**Kết luận** tổng hợp kết quả, hạn chế (kể cả phần chưa đạt) và hướng phát triển. **Phụ lục** gồm bảng chi tiết các vòng đo đã lược khỏi Chương 3, cách đăng ký trước và chốt băm, và hướng dẫn chạy nguyên mẫu.
