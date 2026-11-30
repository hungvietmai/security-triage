# CHƯƠNG 1: TỔNG QUAN VỀ PHÂN TÍCH MÃ NGUỒN VÀ CÁC CÔNG CỤ LIÊN QUAN

Chương này trình bày cơ sở của phân tích mã nguồn tĩnh, bản chất của cảnh báo và vấn đề cảnh báo sai, lý do và nguyên tắc phối hợp nhiều công cụ, sau đó khảo sát bốn công cụ chính của đề án: Semgrep, Bandit, ESLint với eslint-plugin-security, và CodeQL. Joern, công cụ tùy chọn, được giới thiệu ngắn ở cuối mục 1.4.

## 1.1. Tổng quan về phân tích mã nguồn tự động trong kiểm tra an toàn phần mềm

### 1.1.1. Khái quát về phân tích mã nguồn tĩnh

**Khái niệm và mục tiêu.** Kiểm thử an toàn ứng dụng tĩnh (Static Application Security Testing, SAST) là việc dùng công cụ để tìm dấu hiệu lỗ hổng bảo mật trong mã nguồn mà không chạy chương trình. Công cụ đọc mã, dựng một mô hình của chương trình và đối chiếu mô hình đó với mô tả của từng loại lỗi. Vì không cần môi trường chạy, SAST áp dụng được từ lúc viết mã và trong mỗi lần tích hợp, sớm hơn kiểm thử động và kiểm thử xâm nhập.

Mục tiêu của SAST là phát hiện sớm lỗi thuộc các nhóm đã biết, ví dụ chèn lệnh hệ điều hành (CWE-78) hay duyệt đường dẫn (CWE-22), chỉ ra vị trí cụ thể để lập trình viên sửa, và tạo kết quả lặp lại được trên cùng một phiên bản mã.

**Các hướng tiếp cận phổ biến.** Công cụ SAST khác nhau chủ yếu ở mô hình chương trình mà chúng dựng và ở độ sâu của phép suy luận trên mô hình đó.

1. *Khớp mẫu cú pháp.* Công cụ phân tích mã thành cây cú pháp trừu tượng (AST) và tìm các nút khớp một mẫu, ví dụ "mọi lời gọi `subprocess.run` có tham số `shell=True`". Cách này nhanh, dễ viết luật và dễ giải thích. Nó không biết dữ liệu trong lời gọi đến từ đâu, nên báo cả những lời gọi có đối số là hằng.
2. *Phân tích luồng dữ liệu và phân tích vết bẩn (taint analysis).* Công cụ mô hình hóa ba loại điểm: **nguồn** (source) là nơi dữ liệu không tin cậy đi vào, **đích** (sink) là thao tác nguy hiểm, và **bộ làm sạch** (sanitizer) là thao tác khiến dữ liệu an toàn. Cảnh báo được sinh ra khi có đường đi từ nguồn tới đích không qua bộ làm sạch. Phân tích *trong một hàm* (intraprocedural) rẻ nhưng mất dấu khi dữ liệu đi qua lời gọi hàm; phân tích *liên hàm* (interprocedural) theo được dữ liệu qua nhiều hàm và nhiều tệp với chi phí cao hơn.
3. *Truy vấn trên cơ sở dữ liệu mã.* Mã nguồn được trích xuất thành một cơ sở dữ liệu quan hệ chứa AST, đồ thị luồng điều khiển và luồng dữ liệu. Mỗi loại lỗi là một truy vấn trên cơ sở dữ liệu đó. CodeQL thuộc nhóm này.

Xét đoạn mã Python sau:

```python
def ping(request):
    host = request.args["host"]           # nguồn: dữ liệu từ người dùng
    subprocess.run("ping -c 1 " + host,   # đích: lệnh shell
                   shell=True)
```

Công cụ khớp mẫu báo dòng `subprocess.run` vì có `shell=True`; công cụ phân tích vết bẩn báo vì `host` đi từ `request.args` tới đối số lệnh. Nếu `host` là chuỗi hằng, công cụ thứ nhất vẫn báo còn công cụ thứ hai thì không. Nếu `host` đi qua một hàm bọc chưa được mô hình hóa, công cụ thứ hai im lặng trong khi lỗi vẫn còn. Đó là hai loại sai số mà mọi công cụ SAST phải đánh đổi.

**Giới hạn về nguyên lý.** Mọi tính chất không tầm thường về hành vi của chương trình đều không quyết định được bằng thuật toán trong trường hợp tổng quát (định lý Rice [9]). Công cụ vì thế phải xấp xỉ: xấp xỉ rộng thì báo thừa (cảnh báo sai), xấp xỉ hẹp thì bỏ sót. Không có cấu hình nào loại được cả hai.

### 1.1.2. Cảnh báo trong phân tích mã nguồn

**Thông tin cơ bản của cảnh báo và yêu cầu truy vết.** Một cảnh báo hữu ích phải trả lời được: lỗi gì, ở đâu, vì sao công cụ cho là lỗi, và kết quả này sinh ra từ đâu. Tương ứng, cảnh báo cần có các thành phần ở Bảng 1.1.

**Bảng 1.1.** Các thành phần của một cảnh báo

| Thành phần | Nội dung |
|---|---|
| Luật | Mã định danh của luật hoặc truy vấn, nhóm lỗi (CWE), mức độ |
| Vị trí | Tệp, dòng và cột bắt đầu, kết thúc của vùng mã |
| Giải thích | Thông điệp; với phân tích luồng dữ liệu là dãy các bước từ nguồn tới đích |
| Nguồn gốc | Tên và phiên bản công cụ, bộ luật, phiên bản mã nguồn được quét |

Thành phần cuối quyết định khả năng tái lập: cùng một kho mã, khác phiên bản công cụ hoặc bộ luật sẽ cho tập cảnh báo khác. Định dạng SARIF 2.1.0 của OASIS [10] biểu diễn cả bốn thành phần trong một tài liệu JSON: `tool.driver` mô tả công cụ và luật, `results[].locations` mô tả vị trí, `results[].codeFlows` mô tả đường đi của dữ liệu, `results[].suppressions` ghi nhận cảnh báo đã bị gạn cùng lý do. Semgrep [12], Bandit [11] và CodeQL [14] đều xuất được SARIF, và nền tảng quét mã của GitHub nhận định dạng này [13]. Đề án dùng SARIF làm định dạng trao đổi duy nhất giữa công cụ và hệ thống.

**Tiêu chí đánh giá chất lượng cảnh báo.** Khi có nhãn đúng/sai cho từng vị trí, kết quả của công cụ được chia thành:

- *đúng dương tính* (true positive, TP): công cụ báo và vị trí thật sự có lỗi;
- *dương tính giả* (false positive, FP), hay cảnh báo sai: công cụ báo nhưng vị trí an toàn;
- *âm tính giả* (false negative, FN), hay bỏ sót: vị trí có lỗi mà công cụ không báo.

Từ đó tính độ chính xác (precision) = TP / (TP + FP), độ bao phủ (recall) = TP / (TP + FN) và F1 = 2 × precision × recall / (precision + recall). Các chỉ số này chỉ có nghĩa trên một tập vị trí đã gán nhãn. Trên mã thực tế, số lỗi thật chưa biết nên độ bao phủ thường chỉ tính được trên các lỗ hổng đã công bố. Các nghiên cứu về hành vi của lập trình viên còn dùng khái niệm cảnh báo *đáng hành động* (actionable): cảnh báo mà người nhận thực sự sửa. Yedida và cộng sự [8] xuất phát từ nhận xét rằng lập trình viên chỉ xử lý một phần nhỏ cảnh báo của công cụ phân tích tĩnh, và huấn luyện mô hình dự đoán loại cảnh báo này trên các dự án Java.

**Vấn đề cảnh báo sai và tác động trong dự án thực tế.** Cảnh báo sai gây ba loại chi phí. Thứ nhất là thời gian: mỗi cảnh báo cần một người đọc mã để phân loại. Thứ hai là niềm tin. Nhóm xây dựng nền tảng Tricorder tại Google [7] định nghĩa *cảnh báo sai hiệu dụng* (effective false positive) là mọi báo cáo mà người nhận chọn không xử lý, tức là nhìn từ phía lập trình viên. Họ yêu cầu tỉ lệ này dưới 10 % đối với kết quả hiển thị lúc rà soát mã; bộ phân tích bị đánh dấu "không hữu ích" trên 25 % có thể bị tắt. <!-- nguồn: docs/thesis/chuong-1-tong-quan.md:326 (đối chiếu [7]: ngưỡng 10 % và 25 % đọc trực tiếp trong bài) --> Thứ ba là rủi ro bị che khuất: khi danh sách quá dài, lỗi thật nằm lẫn giữa cảnh báo sai và dễ bị bỏ qua. Hu và cộng sự [3] khảo sát việc tắt cảnh báo trong mã Python, Java và JavaScript với bốn công cụ (Pylint, Checkstyle, PMD, ESLint): cảnh báo sai là một trong các lý do phổ biến để tắt, và một phần chỉ thị tắt có thể vô tình che cảnh báo phát sinh về sau.

Các nghiên cứu so sánh công cụ SAST, về khả năng phát hiện, cách báo cáo và tính dễ dùng [1] hay trên lỗ hổng thực tế của mã Java [2], là cơ sở để đề án không giả định trước rằng một công cụ đơn lẻ đủ tốt, mà đo từng công cụ trên cùng dữ liệu trước khi kết hợp.

## 1.2. Tổng quan về cách tiếp cận kết hợp nhiều công cụ để giảm cảnh báo sai

### 1.2.1. Lý do cần kết hợp nhiều công cụ

Các công cụ dùng kỹ thuật khác nhau nên sai theo cách khác nhau (Bảng 1.2).

**Bảng 1.2.** Kiểu sai số thường gặp theo kỹ thuật phân tích

| Kỹ thuật | Thường báo thừa khi | Thường bỏ sót khi |
|---|---|---|
| Khớp mẫu cú pháp | Lời gọi nguy hiểm về hình thức nhưng đối số an toàn | Lời gọi không khớp mẫu đã viết |
| Vết bẩn trong một hàm | Dữ liệu được làm sạch ở hàm khác | Nguồn và đích nằm ở hai hàm |
| Vết bẩn liên hàm | Đường đi tồn tại trên đồ thị nhưng không xảy ra khi chạy | Nguồn, đích hoặc hàm trung gian chưa được mô hình hóa |

Từ Bảng 1.2 có hai hệ quả. Một là tập lỗi thật mà mỗi công cụ báo không trùng nhau, nên lấy **hợp** kết quả có thể tăng độ bao phủ. Hai là một công cụ có thể cung cấp thông tin mà công cụ kia thiếu về cùng một vị trí, nên kết quả của công cụ này dùng để **thẩm định** cảnh báo của công cụ kia.

Thí điểm của đề án trên 20 vị trí chèn lệnh của bộ OWASP BenchmarkPython (dữ liệu phát triển) minh họa cả hai hệ quả: CodeQL báo 11 trên 13 lỗi thật và hai lỗi còn lại chỉ được Bandit báo; ngược lại, cả bảy vị trí an toàn đều bị ít nhất một công cụ khớp mẫu báo. <!-- nguồn: docs/thesis/chapter-3-results.md:43-79 -->

Cái giá của việc lấy hợp là số cảnh báo tăng và cùng một lỗi bị báo nhiều lần ở những vị trí hơi khác nhau. Kết hợp nhiều công cụ vì thế kéo theo hai bài toán: **gộp** các cảnh báo cùng một vấn đề và **gạn** bớt cảnh báo sai.

### 1.2.2. Nguyên tắc sàng lọc và thẩm định theo nhiều bước

Tài liệu về giảm cảnh báo sai đi theo hai hướng. Hướng thứ nhất dùng học máy để phân loại cảnh báo sau khi công cụ đã sinh ra chúng: mạng nơ-ron tích chập phân loại cảnh báo sai của bộ kiểm tra tĩnh trong tích hợp liên tục [5]; mô hình Transformer lọc cảnh báo sai của bộ phát hiện lỗi, với mức tăng độ chính xác được báo cáo là 17,5 % [4] <!-- nguồn: docs/thesis/chuong-1-tong-quan.md:323 (đối chiếu [4]: con số lấy từ tóm tắt) -->; hay bộ phân loại cắt tỉa cạnh sai trong đồ thị lời gọi tĩnh [6]. Hướng này cần dữ liệu huấn luyện có nhãn và cho quyết định khó giải thích. Hướng thứ hai tổ chức phân tích thành nhiều bước: bước đầu rẻ và rộng tạo tập nghi vấn, bước sau đắt và sâu xem xét lại tập đó. Đề án đi theo hướng thứ hai, vì kết quả giải thích được bằng chính bằng chứng của công cụ và không cần dữ liệu huấn luyện.

Đề án đặt năm nguyên tắc cho quy trình nhiều bước, dùng làm ràng buộc thiết kế ở Chương 2.

1. **Không xóa cảnh báo.** Bước thẩm định chỉ thay đổi nơi hiển thị và thứ tự rà soát. Cảnh báo bị gạn vẫn xem lại được cùng nguyên bản và lý do.
2. **Chỉ gạn khi có bằng chứng cụ thể.** Bằng chứng là một phát biểu kiểm tra lại được về chính vị trí đó, ví dụ "dữ liệu chỉ tới lệnh qua một nhánh không bao giờ chạy".
3. **Im lặng không phải bằng chứng.** Việc một công cụ không báo một vị trí không chứng minh vị trí đó an toàn; có thể công cụ chưa mô hình hóa nguồn dữ liệu.
4. **Thiếu thì giữ.** Khi công cụ chạy dở, bằng chứng mâu thuẫn hoặc không đối chiếu được vị trí, cảnh báo ở lại danh sách rà chính.
5. **Đo cả phần mất.** Mọi phép gạn phải đi kèm số lỗi thật bị gạn nhầm trên dữ liệu có nhãn, bên cạnh số cảnh báo sai được gạn.

Nguyên tắc 3 ảnh hưởng trực tiếp tới thiết kế: nếu công cụ phân tích sâu chỉ xem lại những vị trí công cụ quét nhanh đã báo, mọi lỗi công cụ quét nhanh bỏ sót sẽ mất hẳn. Chương 2 trình bày điều chỉnh vì lý do này.

## 1.3. Khảo sát công cụ sàng lọc nhanh

### 1.3.1. Semgrep

Semgrep là công cụ phân tích tĩnh mã nguồn mở (bản Community Edition, giấy phép LGPL-2.1) hỗ trợ nhiều ngôn ngữ, trong đó có Python, JavaScript và TypeScript [15]. Đặc điểm chính:

- **Luật viết bằng YAML, mẫu viết bằng chính cú pháp của ngôn ngữ đích.** Mẫu `subprocess.run($CMD, shell=True, ...)` khớp mọi lời gọi có dạng đó; `$CMD` là biến mẫu (metavariable), `...` khớp phần còn lại.
- **Chế độ vết bẩn** (`mode: taint`) cho phép khai báo nguồn, đích và bộ làm sạch bằng mẫu. Ở bản Community Edition, phép phân tích này giới hạn trong một hàm.
- **Lan truyền hằng.** Semgrep suy ra giá trị của biến được gán hằng và cho phép so sánh giá trị đó trong luật (`metavariable-comparison`). Đề án dùng khả năng này ở bước thẩm định để chứng minh một nhánh điều kiện không bao giờ chạy (Chương 2).
- **Không cần biên dịch hay cài phụ thuộc** của dự án được quét, nên thời gian chạy ngắn; xuất SARIF bằng tham số dòng lệnh [12].

Hạn chế: luật khớp mẫu báo theo hình thức của lời gọi nên sinh nhiều cảnh báo sai; luật vết bẩn của bản Community Edition không theo được dữ liệu qua lời gọi hàm nên bỏ sót lỗi có nguồn và đích ở hai hàm khác nhau.

Đề án dùng Semgrep 1.178.0 <!-- nguồn: docs/plans/multi-cwe.md:730 --> với luật cộng đồng ở bước phát hiện và một gói luật tự viết ở bước thẩm định.

### 1.3.2. Công cụ bổ trợ theo ngôn ngữ

Công cụ bổ trợ được chọn theo sáu tiêu chí xuất phát từ yêu cầu của quy trình: mã nguồn mở với giấy phép cho phép dùng trong nghiên cứu (để tái lập); có luật cho nhóm lỗi mục tiêu tại vị trí lời gọi (để gộp được với cảnh báo của công cụ khác); xuất được SARIF (để dùng chung bộ chuẩn hóa); không cần chạy hay cài đặt mã được quét (để an toàn với mã không tin cậy); cấu hình cố định được từ bên ngoài kho mã (để mã bị quét không tự tắt được luật); thời gian chạy ngắn (đúng vai trò quét nhanh).

**Tiêu chí lựa chọn công cụ cho JavaScript/TypeScript.** ESLint là bộ kiểm tra mã của hệ sinh thái JavaScript (giấy phép MIT); eslint-plugin-security (Apache-2.0) bổ sung các luật bảo mật [16]. Với nhóm lỗi chèn lệnh, plugin có luật `detect-child-process`. Luật này báo lời gọi `child_process.exec()` có đối số đầu không phải chuỗi hằng, và báo cả câu lệnh `require('child_process')` (thông điệp "Found require"). <!-- nguồn: tools/eslint/node_modules/eslint-plugin-security/rules/detect-child-process.js:30-66; docs/research.md:739 --> Kết quả được xuất SARIF qua bộ định dạng `@microsoft/eslint-formatter-sarif`. Hai điểm cần lưu ý khi dùng ESLint làm công cụ bảo mật:

- mặc định ESLint tôn trọng chú thích `eslint-disable` và tệp cấu hình nằm trong kho mã, nên phải chạy với cấu hình tuyệt đối từ bên ngoài và tắt chú thích nội tuyến;
- ngoài thông điệp về `require`, luật chỉ xét `exec()`; các hàm `spawn`, `execFile`, `execSync` nằm ngoài phạm vi.

Đề án dùng ESLint 10.15.0 và eslint-plugin-security 4.2.1. <!-- nguồn: tools/pins.env:16 (ESLint); tools/eslint/package-lock.json:1027-1028 (eslint-plugin-security) -->

**Tiêu chí lựa chọn công cụ cho Python.** Bandit là công cụ của nhóm PyCQA (Apache-2.0) chuyên tìm lỗi bảo mật phổ biến trong mã Python bằng cách duyệt AST và chạy các bộ kiểm tra theo từng loại nút [11]. Với nhóm lỗi chèn lệnh, Bandit có các kiểm tra tại vị trí lời gọi, như `B602` và `B604` (có `shell=True`), `B603` và `B606` (khởi chạy tiến trình không qua shell), `B605` (khởi chạy tiến trình qua shell). Mỗi kết quả có mức nghiêm trọng và độ tin cậy; riêng `B602` và `B605` hạ mức nghiêm trọng xuống LOW khi đối số lệnh là chuỗi hằng. Đề án dùng chi tiết này làm một nguồn bằng chứng ở bước thẩm định. Tương tự ESLint, Bandit đọc tệp cấu hình `.bandit` và chú thích `# nosec` trong mã được quét, nên phải chạy với cấu hình đã cố định và bỏ qua `# nosec`.

Đề án dùng Bandit 1.9.4. <!-- nguồn: docs/plans/multi-cwe.md:730 -->

Cả hai công cụ bổ trợ chỉ khớp mẫu cú pháp. Chúng báo rộng, nhanh, không phân biệt đối số an toàn hay không, và vì thế phù hợp với vai trò tạo tập nghi vấn hơn là vai trò thẩm định.

## 1.4. Khảo sát công cụ thẩm định sâu CodeQL

CodeQL là bộ máy phân tích ngữ nghĩa mã nguồn do GitHub phát triển [17]. Nó hoạt động theo hai giai đoạn:

1. **Trích xuất.** Mã nguồn được chuyển thành một cơ sở dữ liệu chứa cây cú pháp, đồ thị luồng điều khiển, đồ thị luồng dữ liệu và thông tin kiểu. Với Python và JavaScript/TypeScript, bước này không cần biên dịch dự án.
2. **Truy vấn.** Mỗi loại lỗi được viết thành một truy vấn bằng ngôn ngữ QL, một ngôn ngữ logic hướng đối tượng. Thư viện chuẩn cung cấp sẵn mô hình nguồn, đích và bước lan truyền cho nhiều khung phát triển.

Các đặc điểm quan trọng đối với đề án:

- **Phân tích vết bẩn liên hàm.** CodeQL theo dữ liệu qua lời gọi hàm, thuộc tính đối tượng và nhiều tệp. Truy vấn dạng đường đi (path query) trả về không chỉ vị trí đích mà cả dãy bước từ nguồn tới đích, được ghi trong `codeFlows` của SARIF [14].
- **Mở rộng được bằng rào chắn (barrier).** Người viết truy vấn có thể khai báo thêm điều kiện chặn luồng. Đề án dùng cơ chế này để viết các *truy vấn bằng chứng an toàn*: cùng một truy vấn gốc nhưng thêm rào chắn; cảnh báo biến mất sau khi thêm rào chắn là cảnh báo có bằng chứng bác bỏ.
- **Một cơ sở dữ liệu, nhiều truy vấn.** Trích xuất là phần tốn thời gian nhất; sau đó có thể chạy thêm truy vấn mà không trích xuất lại, nên bước thẩm định chỉ tốn thêm thời gian chạy truy vấn.
- **Chi phí.** Thời gian và bộ nhớ lớn hơn các công cụ khớp mẫu; trong các lần đo ở Chương 3, CodeQL chiếm phần lớn thời gian của mỗi lượt quét.
- **Giấy phép.** Thư viện và truy vấn chuẩn là mã nguồn mở (giấy phép MIT). Bản thân CodeQL CLI **không phải** mã nguồn mở: điều khoản sử dụng cho phép dùng miễn phí cho nghiên cứu học thuật và cho mã nguồn mở [18]. Đề án ghi rõ điểm này.

Hạn chế: CodeQL chỉ báo khi nguồn, đích và mọi bước trung gian đều đã được mô hình hóa; dữ liệu đi vào qua lớp bọc tự viết hoặc thư viện chưa có mô hình không tạo cảnh báo. Trong thí điểm, đây là nguyên nhân của hai lỗi thật mà CodeQL bỏ sót. <!-- nguồn: docs/thesis/chapter-3-results.md -->

Đề án dùng CodeQL 2.27.1 <!-- nguồn: docs/plans/multi-cwe.md:730 --> với các truy vấn chèn lệnh mặc định cho mỗi ngôn ngữ, và các gói truy vấn bằng chứng tự viết cho Python.

**Joern, công cụ tùy chọn.** Joern là bộ phân tích mã nguồn mở (Apache-2.0) dựng đồ thị thuộc tính mã (code property graph) từ mã nguồn và truy vấn được bằng script. Đề án chỉ dùng Joern v4.0.690 ở chế độ rà sâu cho CWE-78 Python, để xác nhận lần thứ hai rằng một lệnh chỉ dựng từ hằng (quy tắc G9, Chương 2); nó không phải nguồn phát hiện. <!-- nguồn: tools/joern/pins.env:3-4; tools/joern/README.md:39; docs/architecture.md:37 -->

**Bảng 1.3.** So sánh bốn công cụ chính theo vai trò trong quy trình

| | Semgrep CE | Bandit | ESLint + plugin-security | CodeQL |
|---|---|---|---|---|
| Ngôn ngữ trong đề án | Python, JS/TS | Python | JS/TS | Python, JS/TS |
| Kỹ thuật | Khớp mẫu; vết bẩn trong một hàm | Khớp mẫu trên AST | Khớp mẫu trên AST | Vết bẩn liên hàm trên cơ sở dữ liệu mã |
| Có đường đi của dữ liệu | Có, với luật vết bẩn | Không | Không | Có |
| Chi phí chạy | Thấp | Thấp | Thấp | Cao |
| Giấy phép | LGPL-2.1 | Apache-2.0 | MIT / Apache-2.0 | Truy vấn: MIT; CLI: không mã nguồn mở |
| Vai trò trong đề án | Nguồn phát hiện; bằng chứng thẩm định | Nguồn phát hiện; tín hiệu lệnh hằng | Nguồn phát hiện | Nguồn phát hiện; bằng chứng thẩm định |

## 1.5. Kết chương

Chương này đã trình bày ba nội dung. Thứ nhất, cảnh báo sai là hệ quả của việc xấp xỉ trong phân tích tĩnh, và tác động của nó tới người dùng đủ lớn để quyết định một công cụ có được dùng hay không. Thứ hai, các công cụ sai theo cách khác nhau, nên kết hợp chúng vừa tăng được độ bao phủ vừa tạo ra thông tin để thẩm định, với điều kiện giải quyết được việc gộp cảnh báo trùng và tuân theo năm nguyên tắc ở mục 1.2.2. Thứ ba, bốn công cụ chính có vai trò bổ sung cho nhau: Semgrep, Bandit và ESLint quét nhanh và rộng; CodeQL phân tích sâu, có đường đi của dữ liệu và mở rộng được để tạo bằng chứng. Chương 2 dùng các kết luận này để thiết kế quy trình.
