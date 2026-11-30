# KẾT LUẬN

> **Ghi chú cho người viết (không thuộc nội dung đề án).** Văn bản ngày 2026-11-14, phần hạn chế
> cập nhật ngày 2026-11-15; kết quả 5, hạn chế và hướng phát triển cập nhật ngày 2026-11-17 cho phần
> mở rộng sang năm nhóm lỗi, và ngày 2026-11-19 cho đợt CWE-89 quét cả kho (mục 3.3.10). Số liệu lấy
> từ [chuong-3-thuc-nghiem.md](chuong-3-thuc-nghiem.md);
> trạng thái từng cam kết ở [commitments.md](commitments.md).

**Kết quả đạt được.** Đề án đã xây dựng và đánh giá một quy trình bốn bước để sàng lọc và thẩm
định cảnh báo lỗ hổng, kết hợp Semgrep, công cụ bổ trợ theo ngôn ngữ (Bandit, ESLint với
eslint-plugin-security) và CodeQL: phát hiện rộng, chuẩn hóa và gộp cảnh báo trùng, thẩm định và
gạn cảnh báo sai, báo cáo trước–sau. Quy trình được cài đặt thành một nguyên mẫu chạy được trên
mã Python và JavaScript/TypeScript, với kết quả trao đổi theo SARIF và mọi công cụ, luật, truy
vấn được cố định phiên bản.

So với đề cương, đề án điều chỉnh một điểm: tập ứng viên là hợp kết quả của mọi công cụ, thay vì
chỉ là kết quả quét nhanh. Số đo cho thấy luồng nối tiếp làm mất các lỗi thật mà công cụ quét
nhanh bỏ sót.

Các kết quả chính:

1. Lấy hợp các nguồn phát hiện được nhiều lỗi thật hơn từng công cụ. Trên 43 lỗ hổng chèn lệnh
   thật của package npm mà dự án chưa từng xem, quy trình báo 32, so với 27 của CodeQL và 12 của
   Semgrep chạy riêng. Trên bộ OWASP BenchmarkPython, quy trình báo 13/13 lỗi thật, so với 11
   của CodeQL.
2. Gộp theo lời gọi biến cảnh báo của bốn công cụ thành một danh sách ứng viên, giữ nguyên nguồn
   gốc; trên bộ OWASP, 51 cảnh báo thô thành 20 mục rà soát.
3. Bước gạn chỉ hành động khi có bằng chứng cụ thể và chưa làm mất lỗi thật nào trong mọi phép
   đo, kể cả trên bảy vị trí lỗi Python chưa từng xem. Trên dữ liệu phát triển, nó loại 2 trong 7
   cảnh báo sai; 1 trong 7 nếu chỉ dùng công cụ mã nguồn mở. Trên 20 công cụ dòng lệnh Python
   thật chưa từng xem, nó gạn 19 trong 145 ứng viên của các lượt quét hoàn tất, đều là lời gọi
   có lệnh hằng.
4. Nhóm rà trước (P1 và P2) chứa phần lớn lỗi thật: 11/13 trên bộ OWASP và không kèm cảnh báo
   sai nào; 29/32 trên các package npm.
5. Quy trình mở rộng được sang năm nhóm lỗi, năm mã CWE, trong một lượt quét (hồ sơ `multi-cwe-v0.6`;
   `multi-cwe-v0.8` thêm CWE-22 cho JavaScript/TypeScript vào cùng nhóm CWE-22) mà không đổi kết quả của các
   nhóm đã có.
   - **Kỹ thuật:** trên tám nguồn phát triển, bốn nhóm cũ cho đúng kết quả của phiên bản trước, và tệp
     SARIF hợp nhất giữ đủ 288/288 cảnh báo gốc.
   - **Theo nhóm:**
     - CWE-22 có bước gạn dựa trên bằng chứng: ở giai đoạn nghiên cứu, gói bằng chứng loại 4/43 cảnh báo
       sai trên mã thật và giữ 7/7 lỗi thật;
     - CWE-89 có bước gộp: trong vùng có nhãn của 174 cặp lỗi/vá của bộ SVEN, số mục rà giảm từ 343
       xuống 306 (đo bằng chạy lại phép gộp trên SARIF đã lưu, sau khi sửa một lỗi so vùng của phép
       gộp; theo luật lúc chốt là 322), không mất ca có nhãn nào;
     - CWE-89 khi quét cả kho 15 dự án Python có lỗi đã công bố và chưa từng được quét (mục 3.3.10; 6 kho chỉ có mặt
       nhờ tiêu chí độc lập đã nới, xem phần hạn chế), với nhãn do trợ lý AI gán:
       - hợp Semgrep và Bandit phát hiện ca đã biết ở 14/15 kho; CodeQL riêng ở 0/15;
       - Bandit bổ sung 4 kho mà CodeQL và Semgrep bỏ sót, đều ở nơi chuỗi SQL không đi vào `execute` của
         DB-API: một hàm bọc của dự án, hay một phương thức thư viện khác tên. Ở 3 trong 4 kho đó, Bandit vẫn báo
         cả bản đã vá;
       - bước gộp giảm mục rà cả kho từ 2 709 xuống 1 716 (37 %) mà không mất cảnh báo nào của ca đúng;
     - CWE-89 Python có hai chế độ quét (mục 3.3.11): quét thường (CodeQL + Semgrep, mặc định) và rà sâu (thêm
       Bandit và bước nối B608).
       - Người dùng chọn chế độ ở form, API, dòng lệnh hay CI.
       - Phép so sánh hai lượt trên cùng commit tách mục rà sâu thêm khỏi mục chỉ được gộp thêm cảnh báo, trỏ mỗi
         cảnh báo về SARIF, và báo phần dữ liệu thiếu khi một công cụ không chạy xong.
       - Trên 9 kho độc lập mới (3 ca có nhãn, 6 kho chưa có nhãn), quy trình chạy hết 24/24 lượt.
       - Gộp với mục 3.3.10:

       | | Quét thường | Rà sâu |
       |---|---|---|
       | Ca phát hiện (18 ca có nhãn) | 12 | 16 |
       | Mục CWE-89 Python (24 kho) | 1 316 | 2 331 |
       | Mục rà sâu thêm | — | 1 015, trong đó 525 ở 4 kho có ca thêm |

       Số của rà sâu là cận dưới. Đợt đo dùng `multi-cwe-v0.9`, nên một kho (datasette) thiếu dữ liệu Bandit; tính
       đủ thì là 2 391 mục và 1 075 mục thêm.
       | Thời gian | như nhau | lượt Bandit thêm 0,4–9 giây |

       - Bandit chỉ thêm ca ở nơi SQL đi qua hàm bọc; ở 10/10 ca SQL vào `execute` trong cùng hàm, quét thường đã đủ.
       - Rà sâu vì thế hợp với mã chạy SQL qua hàm bọc hay lớp CSDL riêng, và với lúc rà định kỳ.
     - CWE-79 và CWE-918 chỉ phát hiện để người dùng rà.
6. CWE-78 Python trên 14 kho độc lập (Chương 3 mục 3.3.13, hồ sơ `command-injection-v0.5`), so trên cùng snapshot với
   CodeQL, Semgrep và Bandit chạy riêng:
   - **Phát hiện:** quy trình đầy đủ phát hiện 11/14 ca, CodeQL riêng 3/14. Nó thêm 8 ca ở 8 kho và không mất ca nào,
     nên ba tiêu chí chốt trước đều đạt.
   - **Phần tạo lợi ích là Bandit:** 5 ca chỉ Bandit thấy. So với Bandit chạy riêng rồi gộp cùng cách, quy trình thêm 1
     ca, với số mục gần bằng (260 so với 262).
   - **Gộp và thẩm định:** gộp giảm 32 % mục; thẩm định gạn đúng 10 mục (5 vị trí, trước và sau vá) và chỉ bớt 2 %
     mục.
   - **Bước cải tiến:** nối bộ chạy chung của dự án với nơi gọi thêm 2 ca trên dữ liệu phát triển. Tập dự trữ 5 kho
     không có ca nào mà bản sửa một bước áp dụng được, nên lợi ích chưa kiểm được; bản sửa không được đưa vào hồ sơ.
   - **Kiểm toán các lượt Bandit cũ:** không con số phát hiện hay mẫu số nào đổi. Số mục rà ở vài kho có tệp bị bỏ qua
     là cận dưới.
7. Xếp ưu tiên danh sách rà theo bằng chứng (Chương 3 mục 3.3.15, hồ sơ thử nghiệm `multi-cwe-v0.14`), đo một lần trên
   cùng danh sách mục của E7–E10:
   - **CWE-89:** so với danh sách hiện tại (thứ tự mã băm), thứ tự bằng chứng giúp gặp lỗi thật sớm hơn: thêm ca đúng
     vào 10 mục đầu ở 3 kho, không kho nào giảm, tổng trong 30 mục đầu không giảm. Nhưng so với mức nghiêm trọng của
     cảnh báo gốc (đối chứng chính), nó thêm ca ở 1 kho và bớt ở 1 kho.
   - **CWE-78:** so với các mức ưu tiên hiện hành, chỉ 1 kho tăng.
   - **Ca chỉ Bandit thấy:** thứ tự bằng chứng đẩy xuống 15/16 mục, vì cảnh báo ở câu dựng chuỗi không gắn được với
     lời gọi.
   - **Kết luận:** không tích hợp. Xếp theo mức nghiêm trọng cho tổng ngang thứ tự bằng chứng, nhưng so với thứ tự hiện
     tại nó cũng chỉ thêm ca ở 1 kho. Vì vậy chưa có căn cứ để đổi thứ tự mặc định.
8. Giảm khối lượng rà sâu CWE-89 Python (Chương 3 mục 3.3.16), đối chứng `multi-cwe-v0.13`:
   - **Sai lệch D1 đã sửa.** Thành viên CWE-89 khai báo phạm vi tệp của mình (`multi-cwe-v0.15` quét thường,
     `multi-cwe-v0.16` rà sâu). Mã kiểm thử ra khỏi danh sách rà nhưng vẫn được lưu, truy về SARIF và liệt kê theo tệp.
     - Trên dữ liệu phát triển: rà sâu 2 391 → 1 671 mục, quét thường 1 316 → 752.
     - Trên 7 kho độc lập: 7 mục ở 2 kho (hrms, calibre), không mất ca nào. hrms dựng trên Frappe như kho phát triển
       erpnext.
   - **Nguyên nhân chính của phần rà sâu thêm:** tên bảng hay cột lấy từ cấu hình được nội suy vào câu SQL (25,6 % theo
     trọng số kho). Đó là mục "chưa xác định", nên được giữ.
   - **Phép gộp cùng điểm** (`multi-cwe-v0.17`): không mất ca và không liên kết sai, nhưng trên tập kiểm chỉ giảm ở 1 kho,
     nên giữ ở mức thử nghiệm.
   - **Bandit:** trên tập kiểm, Bandit là công cụ duy nhất thấy 26/33 vị trí có nhãn. Điều này củng cố khuyến nghị dùng
     Bandit ở chế độ rà sâu.
9. CWE-79 JavaScript/TypeScript (Chương 3 mục 3.3.17):
   - **Cơ chế lặp lại:** trong 49 ca CodeQL và Semgrep cùng bỏ sót ở tập E5, nhóm lớn nhất (17 ca, 17 dự án) là chuỗi
     HTML dựng bằng cách ghép giá trị không thoát. Chỗ thiếu của phát hiện nằm ở thao tác ghi HTML; còn để giữ chi phí
     trong trần thì cần mô hình đầu vào.
   - **Luật thử nghiệm:** tám luật Semgrep cho cơ chế này. Trên 46 ca GHSA npm mới:
     - CodeQL 0 ca, Semgrep 5 ca, luật mới 12 ca;
     - cả 12 ca đều là ca hai công cụ chạy riêng cùng bỏ sót;
     - nhưng khoảng 223 mục rà thêm mỗi ca, so với trần 20, nên không tích hợp.
   - **Điểm nghẽn:**
     - mô hình nguồn;
     - phân biệt luồng đã xử lý an toàn: ở 7/12 ca, luật vẫn báo dòng đã vá, vì nó chỉ nhận ra lời gọi thoát ngay tại chỗ
       chèn;
     - 19/49 ca (hàm thoát thiếu sót, lỗi không phải ghi HTML) nằm ngoài tầm của mọi luật ở điểm ghi.
10. CWE-78 Python, thẩm định theo từng lý do báo (Chương 3 mục 3.3.18, `command-injection-v0.7`, thử nghiệm):
    - **Thiết kế:** mỗi cảnh báo của một mục là một lý do có trạng thái riêng. Mục chỉ được gạn khi mọi lý do đã bị bác bỏ
      bằng bằng chứng; mâu thuẫn hay thiếu dữ liệu thì giữ.
    - **Quy tắc G8:** danh sách đối số hằng, do hệ thống và Semgrep cùng xác nhận.
    - **Trên 11 ca NVD mới:**
      - CodeQL có 2 ca, 0 cảnh báo sai đã xác nhận, 8 mục;
      - pipeline mới có 8 ca (thêm 6, đều nhờ Bandit) và 236 mục rà;
      - 34 mục bị gạn, đều là cảnh báo sai (270 → 236 mục); không mất ca nào;
      - sổ lý do không đổi quyết định nào trên tập này: không lý do mâu thuẫn, không luồng bị bác bỏ.
    - **Kết luận:**
      - không đạt đồng thời hai mục tiêu, vì CodeQL không có cảnh báo sai nào để giảm thêm;
      - thiết kế sổ lý do được đề xuất cho nhóm lỗi tiếp theo;
      - G8 giữ thử nghiệm, vì 30/31 mục nó gạn cần giả định môi trường chạy tin cậy.
11. CWE-22 Python, sổ lý do cho thẩm định có bằng chứng (Chương 3 mục 3.3.19, `path-traversal-v0.4`, thử nghiệm):
    - **Thiết kế:** sổ lý do của CWE-78, ghi theo từng luồng (sink, nguồn). Vị trí chỉ bị gạn khi mọi luồng đã bị bác bỏ.
      Mỗi mục sổ ghi mã cảnh báo SARIF gốc, và giao diện mở đúng kết quả đó.
    - **Kết quả:** quyết định trùng `v0.2` trên 4 kho chạy lại, 3 094 vị trí phát lại và 8 vị trí đợt C. Sổ lý do bổ sung
      khả năng truy vết, không đổi quyết định.
    - **Giảm cảnh báo sai:** thuộc bước thẩm định có bằng chứng của `v0.2`:
      - kịch bản chính: 3/13 vị trí bị gạn, đều sai, và ca đúng có nhãn được giữ;
      - kịch bản thận trọng: 0 cảnh báo sai đã xác nhận bị gạn.
12. CWE-22 trên Python và JavaScript/TypeScript (Chương 3 mục 3.3.20, `multi-cwe-v0.18`, thử nghiệm):
    - **Thiết kế:**
      - `path-traversal-v0.5` giữ mọi vị trí có luồng không gọi tên được (sửa D6);
      - `path-traversal-js-v0.4` ghi sổ lý do cho G6: điều kiện, phạm vi bằng chứng, giả định, liên kết SARIF.
    - **Trên 24 ca NVD mới (12 Python, 12 JavaScript/TypeScript):**
      - CodeQL phát hiện 5 ca, với 19 cảnh báo sai đã xác nhận;
      - pipeline mới giữ đủ 5 ca, không thêm ca nào, và cũng có 19 cảnh báo sai;
      - 0 quyết định khác pipeline hiện tại;
      - G6 gạn 0 lần;
      - nhánh phát hiện tiền tố chặt thêm 1 vị trí, 0 ca.
    - **Trên 10 kho chọn theo cơ chế G6 (mẫu số riêng):** G6 gạn 3 mục, đều sai, ở 2 kho.
    - **Kết luận:**
      - không đạt cả hai mục tiêu;
      - sổ lý do bổ sung truy vết, không giảm cảnh báo sai; hai nhánh giữ mới chưa kích hoạt trên dữ liệu thật;
      - G6 chưa áp dụng được trên kho thông thường;
      - tích hợp `multi-cwe-v0.18` làm chế độ quét thường, mặc định của form từ 23/11 tới 24/11 (sau đó
        `multi-cwe-v0.19`, nay `multi-cwe-v0.21`), vì truy vết.
13. CWE-78 Python, chứng minh lệnh hằng rộng hơn và Joern làm nguồn kiểm thứ hai (Chương 3 mục 3.3.21,
    `command-injection-v0.8`, thử nghiệm):
    - **Thiết kế:** hệ thống chứng minh lệnh của lời gọi chỉ gồm hằng (chuỗi viết sẵn, phép ghép và định dạng trên
      hằng, tên gán đúng một lần cho hằng). Joern đọc lại cùng lời gọi trên đồ thị mã của riêng nó. Quy tắc G9 chỉ
      bác bỏ một lý do bắt mẫu khi cả hai cùng đồng ý.
    - **Trên dữ liệu đã lưu (dữ liệu phát triển):**
      - 11 kho NVD: G9 gạn 59 mục, 30 mục mới so với `v0.7` (270 → 236 → 206 mục rà);
      - 14 kho của đợt 20/11: G9 gạn 32 mục, 27 mục mới so với `v0.5`. Trong 27 mục đó, 17 mục G8 của `v0.7` cũng
        gạn được; phần riêng của G9 khoảng 10 mục;
      - không ứng viên đúng hay ở vị trí ca nào bị chứng minh (0/31 và 0/17); số ca phát hiện không đổi;
      - Joern xác nhận 91/110 mục gạn được và 0/44 ứng viên đúng hay ở vị trí ca.
    - **Hướng đã thử và dừng:** nhóm rà trước theo luồng dữ liệu (CWE-89, 15 kho đã lưu).
    - **Kết luận:**
      - các số trên là dữ liệu phát triển; phép đo trên tập độc lập ở điểm 14;
      - phần phát hiện thêm so với CodeQL và Semgrep vẫn đến từ Bandit;
      - `v0.8` giữ thử nghiệm; phần lớn mục bị gạn cần giả định môi trường chạy tin cậy; Joern là thành phần tùy
        chọn của worker.
14. CWE-78 Python, tập kiểm thứ hai (Chương 3 mục 3.3.22; `command-injection-v0.7` và `v0.8`):
    - **Tập kiểm:** 11 ca ở 11 kho, chọn từ 224 kho chưa từng đụng tới; nguồn là các bản ghi NVD và advisory mà bộ lọc
      của các đợt trước bỏ sót. Giao thức và tiêu chí chốt trước khi dựng tập.
    - **Phát hiện:** CodeQL 2 ca, Semgrep 6 ca, Bandit 10 ca, pipeline 10 ca. Phần thêm so với CodeQL và Semgrep đến
      từ Bandit.
    - **Giảm cảnh báo sai, trước và sau thẩm định:** 235 → 197 mục rà; 38 mục bị gạn đều có nhãn sai; không mất ca
      nào; không mục đúng nào bị gạn. `v0.7` gạn 33 mục, G9 của `v0.8` thêm 5 mục.
    - **Kết luận:**
      - theo thước đo trước–sau đã chốt, cả hai mục tiêu đạt trên tập này; `v0.7` một mình cũng đạt;
      - so với CodeQL chạy riêng (0 cảnh báo sai đã xác nhận, 19 mục cho 2 ca) thì không đạt: pipeline có 197 mục cho 10
        ca;
      - 33/38 mục bị gạn cần giả định môi trường chạy tin cậy;
      - G2 và G8 gạn đúng trên hai tập chưa thấy liên tiếp; G9 an toàn nhưng đóng góp nhỏ;
      - nhãn do AI gán, người gán nhãn không mù hoàn toàn với bối cảnh của dự án.
    - **Tích hợp (24/11):** `v0.7` vào chế độ quét thường (`multi-cwe-v0.19`), `v0.8` vào chế độ rà
      sâu (`multi-cwe-v0.20`); đây là hai chế độ từ 24/11 tới 25/11. Hai hồ sơ ghép được đo ở mục 16 dưới đây; trên dữ liệu phát triển, nhóm CWE-78 của
      chúng cho đúng quyết định của hồ sơ đơn ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 11).
15. CWE-78 Python, so với từng công cụ và phạm vi rà (Chương 3 mục 3.3.23; `command-injection-v0.9`, `v0.10`, thử nghiệm):
    - **Cách đọc yêu cầu (chủ đề án, 24/11):** tốt hơn một số công cụ tiêu biểu, so từng công cụ một; mục tiêu chính là
      giảm cảnh báo sai.
    - **Trên hai tập chưa thấy đã chấm (đọc lại số đã có):**
      - so với Bandit: cùng số ca, ít cảnh báo sai đã xác nhận hơn (33 so với 67; 25 so với 62);
      - so với Semgrep và CodeQL: nhiều ca hơn (8 so với 1 và 2; 10 so với 6 và 2), đổi lại nhiều mục phải rà hơn;
      - không công cụ nào hơn pipeline ở cả hai yêu cầu;
      - đọc kèm: phép so với Bandit là kết quả trước–sau dưới tên khác; 33/38 mục bị gạn cần giả định môi trường chạy
        tin cậy; nhãn do AI gán; cách đọc này được nêu sau khi hai tập đã chấm.
    - **Phạm vi rà:** mục còn rà ở mã kiểm thử ra khỏi danh sách rà, vẫn được lưu và đếm riêng; mục đã gạn theo bằng
      chứng giữ nguyên. Đã xây và nghiệm thu trên dữ liệu phát triển (14 lượt quét, 64 phép kiểm); đo ở mục 16
      dưới đây; là chế độ của form từ 25/11, mục 17 ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 13).
16. CWE-78 Python, tập kiểm thứ ba (Chương 3 mục 3.3.24; `multi-cwe-v0.19` đến `v0.22`):
    - **Tập kiểm:** 173 kho của nguồn Python độc lập cuối cùng đã biết, xét hết; 1 ca; 7 kho được quét (ca đó và sáu kho không
      thành ca). Giao thức và tiêu chí chốt trước khi mở dữ liệu.
    - **Phát hiện:** chưa đủ dữ liệu. Không công cụ nào và không danh sách nào của pipeline tìm được ca duy nhất.
    - **Phạm vi rà:** danh sách rà từ 147 còn 66 mục (quét thường) và từ 121 còn 64 mục (rà sâu), ở 3 kho; hồ sơ có phạm
      vi cho đúng kết quả của hồ sơ gốc; 13 mục bị đưa ra có nhãn sai, 0 đúng, 67 chưa gán nhãn.
    - **Thẩm định trong hồ sơ ghép:** gạn 9 và 35 mục, không mục nào có nhãn đúng.
    - **So với Bandit:** hai chế độ dùng lúc đo (`multi-cwe-v0.19`, `v0.20`) ít nhãn sai hơn (18 so với 26; 11 so với 26). Sau khi bỏ cùng tệp khỏi danh
      sách của Bandit, hồ sơ quét thường có phạm vi: 5 so với 9, chưa đủ dữ liệu; rà sâu có phạm vi: 4 so với 9, hơn.
    - **So với CodeQL và Semgrep:** hai công cụ này gần như
      không báo gì trên tập này, nên pipeline có nhiều nhãn sai hơn mà không hơn về số ca.
    - **Khuyến nghị theo quy tắc chốt trước:** đủ điều kiện đổi. Tiêu chí "không mất ca" chỉ đạt theo nghĩa rỗng; nhãn do
      AI gán; hiệu quả tập trung ở ba kho, và kho có nhiều mục ngoài phạm vi nhất chạy dở ở CodeQL và bước bằng
      chứng Semgrep ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 14).
17. Đổi hai chế độ quét (25/11, quyết định của chủ đề án sau mục 16):
    - **Hồ sơ:** quét thường là `multi-cwe-v0.21`, rà sâu là `multi-cwe-v0.22` (từ 26/11 là `multi-cwe-v0.26` và
      `multi-cwe-v0.27`, khác ở phần CWE-78 JavaScript/TypeScript, xem mục 23); hai hồ sơ trước
      (`multi-cwe-v0.19`, `v0.20`) còn chọn được trong form.
    - **Điều đã có số đo:** danh sách rà của nhóm CWE-78 ngắn hơn (147 → 66 và 121 → 64 mục trên tập kiểm thứ ba);
      trong 14 mục bị đưa ra có nhãn, không mục nào có nhãn đúng.
    - **Điều chưa có:** phạm vi rà là quyết định theo tệp, không phải bằng chứng rằng cảnh báo sai; "không mất ca"
      trên tập đó chỉ đạt theo nghĩa rỗng; so với Bandit trên cùng tệp, hồ sơ quét thường có phạm vi chưa đủ dữ liệu;
      khi bật phạm vi rà, rà sâu chỉ ít hơn quét thường 2 mục.
    - **Giữ lại được:** mục ngoài phạm vi vẫn được lưu, có trong SARIF và đếm riêng
      ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 15).
18. Năm nhóm lỗi, ba cổng chốt trước trên dữ liệu đã lưu (Chương 3 mục 3.3.25; dữ liệu phát triển):
    - **Phạm vi rà cho mã kiểm thử** an toàn ở mọi nhóm (không vị trí có nhãn nào ở mã kiểm thử) nhưng chỉ có tác
      dụng rõ ở nơi chạy công cụ bắt mẫu: CWE-78 Python và CWE-89 Python (557/1 716 mục). Ở CWE-22 và CWE-918 gần
      như không có gì để bỏ.
    - **Công cụ bắt mẫu thứ hai** cho các nhóm chỉ chạy CodeQL tốn 43–562 mục cho mỗi ca thêm; bỏ mã kiểm thử hay
      chọn luật theo siêu dữ liệu đều không đưa được xuống dưới ngưỡng.
    - **Mô hình đe dọa `local` của CodeQL** thêm 995 mục trên 60 bản và không ô nào dưới 20 mục cho mỗi ca.
    - **Đã xây:** hai hồ sơ thử nghiệm `multi-cwe-v0.23`, `multi-cwe-v0.24` (phạm vi rà ở cả CWE-78 và CWE-89
      Python), ghép từ thành viên đã có.
    - **Điều rút ra:** yêu cầu giảm cảnh báo sai nằm ở các nhóm có công cụ bắt mẫu; yêu cầu phát hiện nằm ở ba
      nhóm chỉ chạy CodeQL, và ở đó chưa có cách thêm ca nào đủ rẻ ngoài nguồn có mục tiêu hẹp, mới thử ở CWE-918
      ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 16).
19. Thử nghiệm ngoài ứng dụng: mô hình mở đề xuất nguồn, CodeQL chứng minh (Chương 3 mục 3.3.26; dữ liệu phát triển;
    ngoài đề cương, chưa tích hợp):
    - **Cơ chế:** CodeQL coi thêm tham số điểm vào là nguồn; một mô hình mã nguồn mở chạy cục bộ quyết định giữ tham
      số nào; mô hình không gạn cảnh báo.
    - **Kết quả trên 43 ca của phần cổng, cổng chốt trước:** không mô hình nào qua cổng nhiều nhóm. Cả
      `qwen2.5-coder:14b` và `gpt-oss:20b` chỉ đạt ở CWE-918 Python (3 ca thêm với 10,0 mục mỗi ca; 2 ca thêm với
      5,5 mục mỗi ca). `gpt-oss:20b` có 2 ca thêm với 16,0 mục mỗi ca ở CWE-22 JS/TS nhưng hai lần hỏi lệch nhau ở
      9,3 % số ứng viên, quá ngưỡng 5 %.
    - **Điều rút ra:** mở rộng nguồn làm CodeQL tới được 9 ca mà cấu hình mặc định bỏ sót, với 18–82 mục mỗi ca (tính
      theo vị trí, chưa xác nhận tay); mô
      hình cỡ 14–20 tỷ tham số bớt được mục ở Python nhưng chưa đủ ổn định và chưa đủ rộng để dùng chung cho ba nhóm
      ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 17).
20. CWE-89 Python, bước gạn "văn bản SQL không chứa dữ liệu" (Chương 3 mục 3.3.27; dữ liệu phát triển; đã xây ở
    mức thử nghiệm, chưa đo trên dữ liệu mới):
    - **Kết quả:** một lý do qua cổng chốt trước. 46/46 mục được chứng minh và đã đọc là cảnh báo sai; không mục nào
      trúng ca đúng đã biết.
    - **Độ lớn ở cổng (cả ba lý do):** 5,9 % danh sách rà sâu CWE-89 ở khối đã xem (phần lớn ở hai kho) và 2,4 % ở
      khối 7 kho chưa xem với ứng viên nào (3 trong 7 kho). Riêng phần quy tắc G10 gạn được, sau khi có nguồn xác nhận
      thứ hai: 89/1 671 mục (5,3 %) ở khối đã xem; ở khối 7 kho con số 2,4 % là trần. Chỉ có ở chế độ rà sâu; ở chế độ
      quét thường không có gì để gạn theo cách này.
    - **Điều rút ra:** có thể gạn đúng một phần nhỏ; phần lớn nhất của danh sách (tên định danh lấy từ cấu hình) vẫn
      không quyết định được bằng máy ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 18).
    - **Đã xây (thử nghiệm):** quy tắc G10 trong `multi-cwe-v0.25`, với nguồn xác nhận thứ hai là một gói truy vấn
      CodeQL (xác nhận 89/89 mục trên ba kho phát triển, không chứng minh mục nào hệ thống từ chối). Nghiệm thu trên
      hệ thống thật bằng hai kho phát triển: DIRAC 37 mục bị gạn, trùng đúng dự đoán (danh sách rà CWE-89 của kho từ
      406 còn 369); erpnext 57 mục, 51 mục trong phạm vi rà trùng đúng dự đoán. ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 19).
    - **Đo trên dữ liệu mới (26/11; Chương 3 mục 3.3.28):** 17 kho chưa từng dùng, giao thức chốt trước. Theo tiêu
      chí đã chốt, G10 không an toàn như đã xây: 5/24 mục bị gạn được đọc mù là "chưa xác định" (hồ sơ đọc không
      cho thấy dòng gán hằng mà chứng minh dựa vào; không mục nào là lỗi thật). G10 không làm danh sách rà ngắn đi
      ở kho nào: cả 64 mục nó gạn là mã kiểm thử vốn ngoài phạm vi rà. Quy tắc giữ ở hồ sơ thử nghiệm, không tích
      hợp ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 20).
21. Thử nghiệm ngoài ứng dụng: mô hình mở giải thích cảnh báo và gợi ý cách sửa (Chương 3 mục 3.3.29; 26/11).
    `gpt-oss:20b` chạy cục bộ, 66 mục CWE-89 Python có nhãn, tiêu chí chốt trước, chấm mù. Gợi ý sửa đúng ở 16/19 lỗi
    thật và không gợi ý nào gây hại; lời giải thích sai với mã ở 6/66 mục và 1/19 lỗi thật bị gọi là cảnh báo sai,
    cả hai đúng ở ngưỡng. Nhận định của mô hình không đủ tin (6/27 cảnh báo sai bị gọi là lỗi thật; hai lần chạy
    lệch nhau ở 9/66 mục), nên theo bảng đã chốt chỉ đủ điều kiện tích hợp phần giải thích và gợi ý sửa, không
    hiển thị nhận định. Cổng thứ hai, với lời nhắc không có nhận định trên 57 mục mô hình chưa thấy, không đạt: lời giải
    thích sai với mã ở 9/57 mục và một gợi ý sửa gây hại, dù không lỗi thật nào bị bảo bỏ qua. Không tích hợp
    ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 21).
22. CWE-78 JavaScript/TypeScript, bước mở rộng đầu (Chương 3 mục 3.3.30; 26/11; dữ liệu phát triển).
    Gạn theo bằng chứng dừng trước khi viết mã: chứng minh lệnh hằng chỉ bác bỏ được 1–2 trong 14 mục sai đã có nhãn.
    Phần phát hiện đã xây ở dạng thử nghiệm (`command-injection-v0.11`: bộ định vị lời gọi v2, bốn luật Semgrep của dự
    án, phạm vi rà cho thư mục kiểm thử). Chạy lại 119 nguồn có nhãn: 5/5 ca mà cả ba công cụ bỏ sót có vị trí có nhãn ở
    danh sách rà, không vị trí có nhãn nào bị mất, 21 mục rà thêm. Kết luận của cổng theo bản chốt là "không đọc được"
    (phép kiểm tái lập sai ở 5 gói vì lỗi biểu diễn của bộ chạy lại) và chỉ đạt với một sai khác ghi sau khi thấy kết
    quả. Luật viết từ chính năm ca đó; ngoài chúng chỉ tìm thêm 1 trong 13 vị trí bị bỏ sót
    ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 22).
23. CWE-78 JavaScript/TypeScript trên mã chưa thấy (Chương 3 mục 3.3.31; 26/11; tập kiểm H3-JS, đo một lần).
    21 ca ở 21 kho, giao thức chốt băm trước khi tải, nhãn do trợ lý AI gán. Theo quy tắc chốt trước, hồ sơ mới đủ
    điều kiện đưa vào hai chế độ. Nó tìm 18 ca, so với 13 của hồ sơ hiện hành và 11, 9, 8 của Semgrep, ESLint,
    CodeQL chạy riêng, không mất ca nào; 5 ca chỉ có nhờ luật `promisify(exec)` của dự án. Yêu cầu phát hiện vì vậy
    đạt với cả ba công cụ trên tập này. Yêu cầu giảm cảnh báo sai không đạt: danh sách rà có 28 mục sai có nhãn so
    với 6–7 của một công cụ. Ba trong bốn luật mới không báo gì trên tập này. Chủ đề án quyết định đưa cấu hình này
    vào hai chế độ của form ngày 26/11 (`multi-cwe-v0.26`, `multi-cwe-v0.27`)
    ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 22.7 và 22.8).
24. Bước gạn của CWE-78 không chuyển được sang JavaScript/TypeScript bằng chứng minh hằng (Chương 3 mục 3.3.32;
    26/11; dữ liệu đã lưu, cổng chốt trước, kết luận "dừng"). Trên 57 mục sai có nhãn của ba tập, chứng minh lệnh
    có nguồn gốc hằng gạn được 6 (10,5 %), không gạn nhầm mục có lỗi nào; ở Python con số là 51 % và 60 %. Mục sai
    của JavaScript/TypeScript phần lớn không phải lệnh viết sẵn mà là lệnh dựng từ giá trị nội bộ, lời gọi không
    qua shell, hay giá trị đã kiểm. Không có gì được xây; yêu cầu giảm cảnh báo sai cho CWE-78 JavaScript/TypeScript
    vẫn chưa đạt ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 22.9).
25. Chứng minh liên hàm bằng Joern cũng không đưa CWE-78 JavaScript/TypeScript tới mức của Python (Chương 3 mục
    3.3.33; 26/11; dữ liệu đã lưu, cổng chốt trước, kết luận "dừng, tiêu chí an toàn không đạt"). Tiêu chí an toàn
    không đạt vì một quy tắc đi kèm, bỏ thông điệp "Found require" của ESLint, đưa ra 3 mục có lỗi; quy tắc đó bị
    loại. Bộ chứng minh trên Joern không chứng minh nhầm ứng viên nào trong 173 ứng viên có lỗi hay chưa xác định,
    và gạn 14/57 mục sai (24,6 %; 4 trong số đó nhờ lần ngược qua hàm), gấp đôi bộ đọc văn bản nhưng vẫn xa mức 51 %
    và 60 % của Python. Không có gì được xây ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 22.10).
26. Đổi nguyên tắc từ gạn sang xác nhận cũng chưa đưa CWE-78 JavaScript/TypeScript qua được yêu cầu giảm cảnh báo
    sai (Chương 3 mục 3.3.34; 27/11; đo một lần trên tập mới H4-JS, 30 ca trong bảng chính). Luồng JS/TS riêng chỉ
    đưa mục có bằng chứng luồng vào danh sách rà. Danh sách đó tìm 18 ca so với 6, 16 và 16 của Semgrep, ESLint và
    CodeQL, nhưng có 3 mục sai, bằng Semgrep và ESLint và nhiều hơn CodeQL (0), nên không đạt tiêu chí chốt trước.
    So với danh sách rà hiện hành nó bớt 7 trong 10 mục sai, đổi lại 5 ca chuyển sang danh sách tham khảo. Kết luận
    nguyên văn của bộ chấm là "không đọc được" vì một tệp nén bị từ chối; "không đạt" là cách đọc ghi trước khi
    chấm. Luồng này không được đưa vào ứng dụng ([plans/pipeline-js.md](../plans/pipeline-js.md), mục 10).

**Hạn chế.**

- Phần bước gạn loại được còn hẹp. Trên mã chưa từng xem, chỉ quy tắc "lệnh là hằng" hoạt
  động; các quy tắc dựa trên bằng chứng luồng dữ liệu của Semgrep và CodeQL mới chỉ hoạt động
  trên dữ liệu phát triển. Một công cụ chạy dở, kể cả chỉ vì một tệp không phân tích được, tắt
  bước gạn của cả lượt quét dùng hồ sơ đơn; ở hồ sơ ghép, chỉ tắt bước gạn của nhóm có công cụ chạy
  dở. Trên tập CWE-78 Python độc lập, điều này không làm mất mục gạn nào (4/28 lượt bị tắt, 0 mục có bằng chứng
  G2). Hồ sơ thử nghiệm `command-injection-v0.6` thu hẹp nguyên tắc xuống từng mục và đạt ba tình huống kiểm thử.
  Nhưng trên 6 kho chọn theo cơ chế nó không gạn thêm mục nào, nên chưa đủ dữ liệu để đưa vào hồ sơ chính.
- Lấy hợp các nguồn đổi độ chính xác lấy độ bao phủ. Trên 210 dòng mã minh họa có cả nhãn an
  toàn mà dự án chưa từng xem, quy trình đạt F1 0,69, cao hơn mọi công cụ chạy riêng, nhưng độ
  chính xác 0,66 thấp hơn Semgrep (0,88) và CodeQL (1,00). Trên bộ OWASP, F1 của quy trình
  (0,84) không vượt CodeQL chạy riêng (0,85). Trên mã thật, độ chính xác mới có cho ứng viên
  JavaScript của 84 package là dữ liệu phát triển (0,92, theo nhãn do tác giả rà, không mù). Trên
  mã chưa từng xem, tập giữ lại H2 (40 advisory npm, nhãn do trợ lý AI gán) cho precision 0,70 và
  recall 0,70 khi lấy hợp các nguồn.
- Với JavaScript/TypeScript, bước gạn chỉ có một quy tắc hẹp cho lệnh hằng. Trên 84 package là
  dữ liệu phát triển, nó chuyển đi 1 trong 11 cảnh báo sai đã được rà và không gạn nhầm ca nào
  trong 122 ca có lỗi; mười cảnh báo sai còn lại chưa có bằng chứng để gạn. Gói bằng chứng CodeQL
  thử nghiệm (G5, lệnh chỉ gồm hằng và số) gạn thêm 1 trong 10 ca đó, nhưng 0 trên tập giữ lại H2:
  các lời gọi nó chứng minh được đều không có cảnh báo, nên nó không giảm khối lượng rà. Không có mục
  nào bị gạn, nên tỷ lệ gạn nhầm của G5 trên mã chưa từng xem chưa đo được. Theo quy tắc chốt trước,
  G5 không được tích hợp và giữ ở hồ sơ thử nghiệm.
- CWE-22 trên JavaScript/TypeScript:
  - Ở đợt đầu, dữ liệu phát triển không cho dạng cảnh báo sai nào lặp lại ở hai kho, nên chưa có điều kiện
    gạn.
  - Trên 25 ca giữ lại (đo một lần bằng `multi-cwe-v0.7`), hai truy vấn chuẩn của CodeQL báo 7/52 vị trí
    lỗi đã biết, ở 4/15 ca, với 11 mục phải rà và 0 mục bị gạn.
  - `multi-cwe-v0.8` đưa CWE-22 về một nhóm cho hai ngôn ngữ, mỗi ngôn ngữ một thành viên, với cùng
    cảnh báo và quyết định.
  - Quy tắc G6 (`multi-cwe-v0.9`, đường dẫn do máy chủ chọn, kể cả vị trí multer đặt cho tệp tải lên) được
    khóa trước khi mở dữ liệu đo. Trên tập dự trữ CWE-22 nó không gạn mục nào (0/26), vì cảnh báo của các
    kho advisory không đến từ tệp tải lên. Trên một tập bổ sung chọn theo cơ chế, nó gạn 84/153 mục, đều An
    toàn, ở 3 phép kiểm độc lập thuộc 6 kho, và giữ mọi Có lỗi và Chưa xác định. Nhãn do trợ lý AI gán.
    G6 là mặc định của form; nó đúng nơi nó áp dụng, nhưng hiếm khi áp dụng cho advisory.
- Tập giữ lại gồm các cặp phiên bản lỗi/vá của CVE thật đã được dùng một lần cho phiên bản 0.3:
  quy trình báo cả 9 vị trí lỗi đã biết và không gạn nhầm ca nào. Nhưng chín vị trí là quá ít
  để nêu một tỷ lệ, và tập này chỉ có nhãn dương tính.
- Ba nhóm mở rộng chưa có điều kiện gạn, và hiệu quả phát hiện của hai nhóm thấp trên ca có nhãn độc
  lập.
  - CodeQL phát hiện 2/60 ca CWE-79 trong bảng chính đã chốt (60 advisory npm, nhãn độc lập).
  - CodeQL phát hiện 3/41 ca CWE-918 có cặp đo hoàn tất: 1/20 Python, 2/21 JavaScript/TypeScript.
  - Với CWE-918, 22 trong 40 ca không phát hiện có nguyên nhân đã xác minh nằm ngoài mô hình của truy
    vấn:
    - nguồn không phải yêu cầu từ xa, hoặc framework không có mô hình: 21 ca;
    - lời gọi qua `getattr` động: 1 ca.
  - Phép đo này chỉ chạy riêng ba truy vấn CWE-918 của `v0.6`, không phải lượt quét đầy đủ năm nhóm.
  - Nhãn của nó do trợ lý AI gán.
- Nhãn JavaScript của CWE-78 do chủ đề án rà, không mù. Gói rà mù 38 đơn vị cho người rà thứ hai được
  một mô hình AI (Codex) trả lời theo yêu cầu của chủ đề án: trùng 34/38 (kappa 0,79), không cặp nào
  đối nghịch An toàn/Có lỗi. Chưa có người rà thứ hai là con người.
- CWE-78 Python (mục 3.3.13): nhãn do trợ lý AI gán, chỉ có nhãn dương, nên chưa có độ chính xác của danh sách rà.
  Lợi ích phát hiện đến từ Bandit, với 23,6 mục rà cho mỗi ca phát hiện, so với 3,0 của CodeQL. Từ 24/11, hai chế độ
  quét (`multi-cwe-v0.19`, `multi-cwe-v0.20`; từ 25/11 là `multi-cwe-v0.21`, `multi-cwe-v0.22`) đọc báo cáo JSON
  của Bandit cho CWE-78; các hồ sơ ghép cũ hơn vẫn để
  Bandit tự viết SARIF.
- CWE-89 khi quét cả kho (mục 3.3.10):
  - **Bandit thêm khối lượng rà rộng hơn phần ca nó thêm.** Bandit thêm 628 mục rà ở 10/15 kho, trong đó 6 kho
    không được thêm ca nào; riêng một kho chiếm 426 mục.
  - **Quy tắc chốt trước không cho khuyến nghị ổn định.**
    - Theo giao thức, nó cho "bật thường xuyên", nhưng kết luận đảo khi bỏ rucio, kho không có ca nào được phát hiện
      mà có nhiều mục rà từ tệp kiểm thử.
    - Đo bổ sung với cùng phạm vi mã cho mọi công cụ (bỏ tệp kiểm thử), nó cho "chỉ khi rà sâu", và kết luận đảo khi
      bỏ DIRAC, kho chiếm 426/628 mục Bandit thêm.
    - Khuyến nghị triển khai vì vậy là dùng Bandit cho CWE-89 ở chế độ rà sâu.
  - **CodeQL không phát hiện ca nào,** dù đã phân tích các tệp có lỗi. Phần lớn các ca là mã thư viện, nơi giá
    trị đến từ người gọi API.
  - **Chưa có độ chính xác.** 1 625 mục chưa phân loại chưa được rà.
  - **Tiêu chí độc lập đã nới so với các đợt trước.**
    - Tiêu chí cũ loại cả kho từng có tên trong danh sách ứng viên.
    - Tiêu chí mới giữ các kho chỉ từng được liệt kê, sau khi xác minh đó là kho chưa từng được quét. Căn cứ: tìm
      toàn văn trong tệp của dự án, và tra cơ sở dữ liệu lượt quét cục bộ (có từ 27/10). Ở đó, sáu kho này chỉ có lượt
      của chính đợt đo.
    - Tiêu chí được đổi trước mọi lượt chạy công cụ, nhưng sau khi thấy nó nâng số advisory từ 56 lên 81.
    - 6/15 kho đo được chỉ có mặt nhờ tiêu chí mới, trong đó có 2/4 kho Bandit bổ sung.
    - Trên 9 kho theo tiêu chí cũ:
      - hợp ba công cụ phát hiện 8/9 kho, Bandit bổ sung 2 kho;
      - mục rà giảm từ 2 147 xuống 1 423;
      - quy tắc chốt trước cho "chỉ khi rà sâu" với cách biệt rất nhỏ, và đảo ở 7/9 lần bỏ một kho.
    - Khuyến nghị dùng Bandit ở chế độ rà sâu không đổi.
  - **Phạm vi tệp của Semgrep chưa tách:** trong hồ sơ ghép, phạm vi tệp của Semgrep CWE-89 do thành viên CWE-78
    quyết định, nên nó đọc cả thư mục kiểm thử.
- Hai chế độ quét CWE-89 (mục 3.3.11):
  - **Cỡ mẫu:** đợt kiểm chứng mới chỉ có 3 ca có nhãn, nên nó chứng minh quy trình sử dụng, không cho tỷ lệ phát
    hiện.
  - **Kho chưa có nhãn:** 6 kho chọn theo phán đoán, mục của chúng chưa được rà.
  - **Bandit 1.9.4:**
    - Bộ định dạng SARIF của nó có lỗi, đã làm mất mọi cảnh báo Bandit của một kho trong đợt đo.
    - Chế độ rà sâu hiện lấy báo cáo JSON của Bandit rồi tự chuyển sang SARIF. Nghiệm thu cho cùng cảnh báo và cùng
      mục với bản cũ ở 6 kho, và lấy lại đủ 110 cảnh báo ở kho bị lỗi.
    - Bandit của nhóm CWE-78 dùng đường mới này từ 24/11 (`multi-cwe-v0.19`, `multi-cwe-v0.20`, và hai chế độ thay chúng từ 25/11); các hồ sơ
      ghép cũ
      hơn vẫn dùng đường cũ.
- Nguyên mẫu chạy cục bộ cho một người dùng và chưa được đánh giá với người rà soát. Repo có workflow
  CI, nhưng nó chưa chạy trên nhánh của đề án, vì nhánh chưa có pull request; kiểm thử được chạy cục bộ.

**Hướng phát triển.**

- Mở rộng bằng chứng cho JavaScript/TypeScript sang các dạng còn lại (giá trị đã kiểm tra hoặc trích
  dẫn, giá trị nội bộ): dạng lệnh chỉ gồm hằng và số đã thử và không có tác dụng trên mã thật chưa
  từng xem. Mở rộng các tình huống an toàn cho Python dựa trên mã thực tế thay vì benchmark.
- Tiếp tục hoàn thiện đối sánh trên JavaScript: phiên bản 0.3 đã đưa 23 trong 37 cảnh báo ghép
  hụt về đúng lời gọi; phần còn lại cần cách biểu diễn một cảnh báo liên quan tới nhiều lời gọi.
- Gán nhãn một mẫu ứng viên trên mã ứng dụng thật với người rà độc lập với quy trình, để đo độ
  chính xác ngoài dữ liệu phát triển; dùng một tập giữ lại mới cho các phiên
  bản sau.
- Với CWE-78 trên Python ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 12; kế hoạch, chưa xây, mọi căn cứ là tính lại trên ba tập đã dùng):
  - phạm vi rà cho mã kiểm thử đã đo trên tập kiểm thứ ba (mục 14 của kế hoạch); phần "không mất ca" vẫn cần một tập
    có ca được tìm thấy, mà các nguồn Python độc lập đã biết đã dùng hết;
  - thêm điểm thực thi do dự án định nghĩa. 7/36 ca bị cả ba công cụ bỏ sót: 4 ở lời gọi tiến trình ngoài
    `subprocess`/`os`, 3 ở hàm bọc của dự án. Đây là việc duy nhất có thể cho pipeline một ca mà không công cụ chạy
    riêng nào tìm được;
  - các nguồn độc lập đã biết cho CWE-78 Python đã dùng hết (173 kho cuối chỉ cho 1 ca), nên phần phát hiện của việc trên phải đo
    trên JavaScript/TypeScript hoặc vẫn là giả thuyết.
- Với các nhóm mở rộng:
  - thêm điều kiện gạn dựa trên bằng chứng như đã làm với CWE-22;
  - bổ sung mô hình nguồn cho các framework mà truy vấn CWE-918 chưa biết (h3, Hono, Cloudflare
    Workers, máy chủ MCP);
  - xét một công cụ thứ hai cho SSRF, đo trên một tập nhãn mới, vì tập GHSA hiện có đã dùng.
- Với CWE-89 trên Python:
  - rà một mẫu các mục chưa phân loại của đợt quét cả kho để có độ chính xác;
  - cho thành viên CWE-89 phạm vi tệp Semgrep của riêng nó;
  - giữ Bandit ở chế độ rà sâu cho tới khi có một tập kho mới đủ lớn để quy tắc chọn cấu hình cho kết luận ổn định;
  - nếu khối lượng rà là ràng buộc, chỉ giữ cảnh báo Bandit ở nơi chuỗi SQL không đi vào `execute`. Điều kiện
    này rút từ chính 15 kho đã đo, nên cần đo lại trên một tập mới trước khi áp dụng.
- Mở pull request để CI chạy trên nhánh của đề án. Mở rộng job quét của CI, hiện chỉ dùng hồ sơ mặc
  định, sang các hồ sơ của đề án.
- Nghiên cứu dùng mô hình ngôn ngữ lớn để giải thích cảnh báo hoặc gợi ý sửa lỗi trong báo cáo,
  với điều kiện giữ nguyên tắc chỉ gạn khi có bằng chứng kiểm tra lại được.
