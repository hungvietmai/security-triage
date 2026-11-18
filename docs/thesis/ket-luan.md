# KẾT LUẬN

> **Ghi chú cho người viết (không thuộc nội dung đề án).** Văn bản ngày 2026-11-14, phần hạn chế
> cập nhật ngày 2026-11-15; kết quả 5, hạn chế và hướng phát triển cập nhật ngày 2026-11-17 cho phần
> mở rộng sang năm nhóm lỗi. Số liệu lấy từ [chuong-3-thuc-nghiem.md](chuong-3-thuc-nghiem.md);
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
     - CWE-79 và CWE-918 chỉ phát hiện để người dùng rà.

**Hạn chế.**

- Phần bước gạn loại được còn hẹp. Trên mã chưa từng xem, chỉ quy tắc "lệnh là hằng" hoạt
  động; các quy tắc dựa trên bằng chứng luồng dữ liệu của Semgrep và CodeQL mới chỉ hoạt động
  trên dữ liệu phát triển. Một công cụ chạy dở, kể cả chỉ vì một tệp không phân tích được, tắt
  bước gạn của cả lượt quét dùng hồ sơ đơn; ở hồ sơ ghép, chỉ tắt bước gạn của nhóm có công cụ chạy
  dở.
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
- Với các nhóm mở rộng:
  - thêm điều kiện gạn dựa trên bằng chứng như đã làm với CWE-22;
  - bổ sung mô hình nguồn cho các framework mà truy vấn CWE-918 chưa biết (h3, Hono, Cloudflare
    Workers, máy chủ MCP);
  - xét một công cụ thứ hai cho SSRF, đo trên một tập nhãn mới, vì tập GHSA hiện có đã dùng.
- Mở pull request để CI chạy trên nhánh của đề án. Mở rộng job quét của CI, hiện chỉ dùng hồ sơ mặc
  định, sang các hồ sơ của đề án.
- Nghiên cứu dùng mô hình ngôn ngữ lớn để giải thích cảnh báo hoặc gợi ý sửa lỗi trong báo cáo,
  với điều kiện giữ nguyên tắc chỉ gạn khi có bằng chứng kiểm tra lại được.
