# KẾT LUẬN

Đề án xây dựng một quy trình sàng lọc và thẩm định cảnh báo lỗ hổng kết hợp Semgrep, CodeQL và công cụ bổ trợ theo ngôn ngữ, rồi đo nó trên dữ liệu chưa thấy theo hai yêu cầu: ít cảnh báo sai hơn (R1) và tìm được nhiều ca hơn (R2), mỗi yêu cầu so riêng với từng công cụ chạy một mình. Mọi số liệu dưới đây đã có trong Chương 3.

## 1. Kết quả đạt được

**Về lý luận.** Đề án hệ thống hóa cơ sở về SAST và cảnh báo sai, và rút ra năm nguyên tắc cho quy trình nhiều bước (mục 1.2.2).

**Về nguyên mẫu.** Nguyên mẫu là một ứng dụng web chạy bằng Docker Compose, công cụ và luật ghim theo mã băm. Nó lấy hợp kết quả của các công cụ, gộp theo lời gọi nguy hiểm, chỉ gạn khi có bằng chứng (không xóa cảnh báo nào, thiếu bằng chứng thì giữ kèm mã lý do), rồi xuất báo cáo trước–sau và SARIF hợp nhất. Hai chế độ quét hiện hành là `multi-cwe-v0.26` (quét thường) và `multi-cwe-v0.27` (rà sâu). <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#2 -->

**Về phát hiện.** Lấy hợp các công cụ tìm được nhiều ca hơn CodeQL và Semgrep chạy riêng ở CWE-78 trên cả hai ngôn ngữ và ở CWE-89 Python. Ví dụ: ở E9 (CWE-78 Python), quy trình tìm 11 trong 14 ca, CodeQL 3 và Semgrep 4; ở H3-JS, cấu hình JavaScript/TypeScript của biểu mẫu tìm 18 trong 21 ca, hồ sơ cũ 13. <!-- nguồn: artifacts/cwe78-js-heldout/REPORT.md:10-29, 51-62, artifacts/cwe78-py-eval/REPORT-CWE78-PY.md:12-49 -->

**Về giảm cảnh báo sai.** Bước gạn theo bằng chứng đã gạn đúng ở nơi nó hành động, trên dữ liệu chưa thấy: 34 và 38 mục có nhãn đều là cảnh báo sai ở hai tập NVD của CWE-78 Python, và 10/10 mục ở E9 (tính cả hai phía bản vá). Nhưng phần danh sách được đưa ra chỉ 2–22 %, và phần lớn các mục này cần giả định môi trường chạy là tin cậy. <!-- nguồn: artifacts/cwe78-redesign/heldout/REPORT-HELDOUT.md:53-106, artifacts/cwe78-heldout2/REPORT-HELDOUT2.md:81-88, 96, artifacts/cwe78-py-eval/REPORT-CWE78-PY.md:12-49, artifacts/cwe78-heldout3/REPORT-HELDOUT3.md:17-18, 82-85; chuong-3.md mục 3.4, sau Bảng 3.19 -->

**Về phương pháp đo.** Mỗi tập kiểm tra được đăng ký trước, chốt băm và đo một lần; lỗi được giữ nguyên. Nhờ đó, các phán quyết bất lợi ("không đạt", "không đủ dữ liệu", "dừng") được báo cáo nguyên văn.

**Về điều chỉnh so với đề cương.** Luồng nối tiếp Semgrep rồi CodeQL của đề cương tìm ít ca hơn CodeQL chạy riêng: ở H2 chỉ 4 trong 22 ca, so với 10 của CodeQL. Đề án vì vậy dùng tập ứng viên là hợp kết quả của mọi công cụ, bước gạn hai lớp bằng chứng và CWE-78 làm kịch bản chính. Ba điều chỉnh này cần người hướng dẫn chấp thuận, cùng bốn điểm khác chưa có trong danh sách đó: Joern ở chế độ rà sâu, phạm vi rà, thước đo R1, R2 và nhãn do trợ lý AI gán. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#4, docs/thesis/de-an/NGUON-KET-QUA.md#1A, docs/thesis/chuong-3-thuc-nghiem.md:822-827, docs/thesis/commitments.md:78-90; bốn điểm: chuong-2.md mục 2.4.1 -->

## 2. Hạn chế

Chỉ hai tập được chấm theo thước đo hai trong ba chốt trước ("đạt" là hơn ít nhất hai trong ba công cụ, bằng nhau tính là không hơn): H4-JS "không đạt" (theo cách đọc D5), H5-JS "đạt". Ngưỡng này là cách người điều phối (trợ lý AI điều phối các phép đo) diễn giải thước đo của học viên. Các tập khác có tiêu chí riêng; nhiều phán quyết của chúng là không đạt, chưa đủ dữ liệu hoặc dừng. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:14-21; chuong-3.md mục 3.3 ("Phán quyết"), Bảng 3.17, 3.18, 3.20 -->

**Hợp công cụ chủ yếu thừa hưởng từ công cụ bắt mẫu.** So với công cụ bắt mẫu mạnh nhất, quy trình chỉ bằng hoặc hơn ít. Ở H5-JS, danh sách rà của hồ sơ thử nghiệm tìm 24 ca, ít hơn ESLint (30); chỉ danh sách P0 của biểu mẫu (35) hơn. Với CWE-78 Python, quy trình bằng Bandit ở hai tập NVD và chỉ hơn 1 ca ở E9; nếu chỉ tính lời gọi thực thi thì bằng cả ở E9. <!-- nguồn: artifacts/cwe78-js-h5/REPORT.md:9-39, 69-84, artifacts/cwe78-py-eval/REPORT-CWE78-PY.md:23-24, docs/thesis/de-an/NGUON-KET-QUA.md#4 -->

**CWE-78 Python: chưa có phán quyết hai trong ba nào chốt trước.** CodeQL báo rất ít trên mã Python thật và không có cảnh báo sai đã xác nhận, nên trên các tập đã đo, danh sách lấy hợp Bandit có nhiều cảnh báo sai hơn CodeQL. Theo bảng đọc lại sau khi chấm, quy trình hơn Bandit ở R1 nhưng chỉ bằng ở R2, và thua Semgrep ở R1. Câu "quy trình đạt hai yêu cầu cho CWE-78 Python" vì vậy chưa có căn cứ. Dữ liệu mới cũng khan hiếm: tập kiểm tra thứ ba có 1 ca trong 173 kho; H6-Py dừng ở khâu liệt kê (8 650 advisory, nhiều nhất 4 ca, dưới ngưỡng 12). <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#4, docs/plans/pipeline-v2.md:540-547, artifacts/cwe78-heldout3/REPORT-HELDOUT3.md:9-21, 78-93, docs/research.md:846-851 -->

**CWE-78 JavaScript/TypeScript: cấu hình của biểu mẫu không đạt R1.** Ở H3-JS, danh sách của biểu mẫu có 28 mục sai so với 6–7 của ba công cụ; ở H4-JS 10 mục an toàn so với 3, 3 và 0; ở H5-JS 11 so với 2, 5 và 3. Hai hướng thay đổi đổi R2 lấy R1: tách danh sách (H4-JS) mất 5 ca khỏi danh sách rà; đòi công cụ thứ hai xác nhận (H5-JS) đẩy 12 ca sang danh sách tham khảo. Kết quả "đạt" của H5-JS thuộc hồ sơ thử nghiệm chỉ chọn được qua API; mức hơn CodeQL ở đó đứng trên 3 cảnh báo của một snapshot; đếm tại lời gọi `util.promisify(cp.exec)` thì chỉ còn "đạt một phần". <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#4, docs/research.md:727-756, artifacts/cwe78-js-h5/REPORT.md:9-41, 69-84, 123-127 -->

**Phần mở rộng: không phán quyết chốt trước nào đạt ở cả hai yêu cầu.** CWE-22 Python chỉ "đạt một phần": mức này có được vì CodeQL tìm nhiều ca hơn Semgrep và Bandit; việc gộp không thêm ca nào. CWE-79 Python "không đạt": danh sách rà có 44 mục an toàn, so với 1, 43 và 27. Cổng 5 của CWE-89 chỉ "đạt so với Bandit" và kém Semgrep (48 so với 28); cổng 4 có 98 cảnh báo sai, nhiều hơn cả Bandit và Semgrep. Quy tắc G10 không được tích hợp vì 5 trong 24 mục bị gạn được đọc là "chưa xác định". Thí điểm CWE-1471 không tìm được ca nào trong hai ca kiểm tra. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A, artifacts/cwe89-r1/g5/measure/REPORT.md:58-75, 91-112, artifacts/cwe89-g10-heldout/REPORT-G10.md:9-22, docs/research.md:445-448 -->

**Bước gạn nhỏ và phụ thuộc giả định.** Ở tập kiểm tra thứ hai, 33/38 mục bị gạn cần giả định A1. Ở tập kiểm tra thứ ba chỉ 8/9 và 15/35 mục bị gạn có nhãn. Đề án vì vậy không nói bước gạn không bao giờ sai.

**Giới hạn của dữ liệu và việc đo.**

- *Nhãn* phần lớn do trợ lý AI gán, thường hai luồng của cùng một mô hình, chưa có người rà thứ hai; nhiều số R1 là cận dưới.
- *Cỡ và độ tập trung:* 11 ca ở mỗi tập NVD, 1 ca ở tập kiểm tra thứ ba; một kho chiếm 26 trong 37 mục có lỗi ở cổng 5.
- *Ai thiết kế, ai chấm:* người điều phối vừa xây hồ sơ vừa chấm; quy tắc của H5-JS rút ra từ bảng số của H4-JS.
- *Tái lập:* các hồ sơ từ `multi-cwe-v0.26` trở đi chưa được lưu vào kho mã, và tệp kết quả trong `artifacts/` không được Git quản lý.
- *Chưa đo* thời gian rà của người dùng; thời gian chạy chỉ cho bậc độ lớn. CI chưa chạy trên nhánh đề án.

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:7-28, docs/thesis/de-an/NGUON-KET-QUA.md#2, docs/thesis/de-an/NGUON-KET-QUA.md#3, artifacts/cwe89-r1/g5/measure/REPORT.md:91-112, artifacts/cwe78-js-h5/REPORT.md:40-41, 123-124 -->

**Phần còn mở: tập H7.** Với CWE-78 Python, tập H7 đang được đo theo giao thức đăng ký trước; các kết luận về CWE-78 Python ở trên cần được đọc lại khi có kết quả đó.

> [CHỜ KẾT QUẢ H7]

## 3. Hướng phát triển

**Hoàn tất H7.** Ghi kết quả vào Chương 3 và đọc lại các kết luận về CWE-78 Python theo đúng phán quyết đã chốt trước, không đổi tiêu chí sau khi biết số.

**Giảm cảnh báo sai cho CWE-78 JavaScript/TypeScript.** Cần các phép chứng minh mới cho những dạng mục sai mà quy tắc lệnh hằng không với tới (mục 3.4), kèm tập kiểm tra mới chốt băm trước.

**Làm thước đo vững hơn.** Cần người rà thứ hai độc lập cho nhãn, ít nhất trên một mẫu; thêm dữ liệu cho Python, nơi nguồn công khai gần cạn (ví dụ lỗi cấy vào mã thật, báo riêng); và đo thời gian rà của người dùng.

**Bổ sung bằng chứng cho các nhóm chỉ phát hiện và giữ** (CWE-79, CWE-918, CWE-89). Mỗi quy tắc mới phải đăng ký trước, đo một lần trên dữ liệu chưa thấy và nêu cả số mục có lỗi bị gạn nhầm.

**Đưa nguyên mẫu vào quy trình làm việc.** Cần chạy trong CI, thử hai hồ sơ thử nghiệm trên mã thật của một nhóm phát triển, và đưa hồ sơ cùng tệp kết quả hiện chỉ có trên máy của học viên vào nơi lưu có kiểm soát phiên bản.

**Mô hình ngôn ngữ lớn.** Đề cương nêu khả năng dùng mô hình ngôn ngữ lớn để giải thích cảnh báo. Hai lượt thử ngoài ứng dụng với một mô hình mở chạy cục bộ dẫn tới quyết định không tích hợp: lượt thứ hai "không đạt" (lời giải thích sai với mã ở 9/57 mục, một gợi ý sửa gây hại). Nếu thử tiếp, mô hình chỉ nên đề xuất, quyết định gạn vẫn do bằng chứng kiểm tra được, và phải qua cùng thước đo R1, R2. <!-- nguồn: chuong-3.md mục 3.4 (sau Bảng 3.20); docs/research.md:703-709; docs/thesis/commitments.md:75 -->

Tóm lại, ở CWE-78 (hai ngôn ngữ) và CWE-89 Python, quy trình tìm được nhiều ca hơn CodeQL và Semgrep chạy riêng, và bước gạn đúng ở nơi có bằng chứng. Nhưng quy trình chưa chứng tỏ được là hơn từng công cụ ở cả hai yêu cầu. Các kết luận chỉ áp dụng cho các tập và cấu hình đã đo.
