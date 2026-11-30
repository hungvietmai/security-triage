# CHƯƠNG 2: THIẾT KẾ VÀ XÂY DỰNG QUY TRÌNH PHÂN TÍCH NHIỀU BƯỚC VÀ CHUẨN HÓA KẾT QUẢ

<!-- ghi chú người soạn: chương mô tả cây làm việc ngày 30/11/2026; hai chế độ multi-cwe-v0.26/v0.27 chưa commit
(docs/thesis/de-an/NGUON-KET-QUA.md:206-211). Không nêu tổng số profile (NGUON-KET-QUA.md:289-293). -->

Chương này trình bày bài toán, mục tiêu thiết kế, quy trình mà đề án xây dựng và nguyên mẫu cài đặt quy trình đó, theo
trạng thái ngày 30/11/2026. Quy trình gồm bốn bước: phát hiện rộng, chuẩn hóa và gộp, thẩm định và gạn theo bằng chứng,
báo cáo trước–sau. <!-- nguồn: docs/thesis/commitments.md:33 --> Số liệu đánh giá nằm ở Chương 3; chương này chỉ dẫn
những số đo đã quyết định thiết kế.

## 2.1. Mô tả bài toán và mục tiêu thiết kế

### 2.1.1. Bài toán giảm cảnh báo sai trong phân tích mã nguồn

**Đầu vào** là một phiên bản cố định của mã nguồn Python hoặc JavaScript/TypeScript: một package npm theo đúng phiên
bản, hoặc một commit GitHub (phiên bản đã ghi của kho mã) xác định bằng mã băm 40 ký tự. <!-- nguồn: docs/architecture.md:8-9 -->

**Đầu ra** là danh sách các vị trí nghi có lỗ hổng thuộc các nhóm lỗi mục tiêu, sắp theo thứ tự rà soát. Mỗi vị trí kèm
cảnh báo gốc của từng công cụ và bằng chứng đã dùng để giữ hay gạn nó.

**Khó khăn** (mục 1.2.1). Mỗi công cụ bỏ sót một phần lỗi thật. Dùng nhiều công cụ thì số cảnh báo tăng, cùng một lời
gọi bị báo nhiều lần, và phần thêm vào chủ yếu đến từ luật khớp mẫu, loại luật báo sai nhiều. Gạn bớt cảnh báo lại có
nguy cơ gạn nhầm lỗi thật. Bài toán vì vậy là ghép kết quả của nhiều công cụ thành một danh sách mà người rà đọc ít mục
sai hơn, trong khi không đánh mất lỗi thật mà ít nhất một công cụ đã thấy.

**Nhóm lỗi.** Nguyên mẫu xử lý năm nhóm lỗi trong một lượt quét: <!-- nguồn: profiles/multi-cwe-v0.26/profile.json -->

- **Kịch bản chính:** chèn lệnh hệ điều hành (CWE-78) trên cả hai ngôn ngữ, đủ bốn bước.
- **Nhóm thẩm định thứ hai:** duyệt đường dẫn (CWE-22) trên cả hai ngôn ngữ, gạn bằng truy vấn bằng chứng của CodeQL.
- **Phần mở rộng, chỉ phát hiện và giữ:** SQL injection (CWE-89, có thêm bước gộp), cross-site scripting (CWE-79; trong hai
  chế độ quét chỉ có JavaScript/TypeScript, luồng Python là thử nghiệm, mục 2.4.2) và server-side request forgery
  (CWE-918).

### 2.1.2. Mục tiêu của quy trình đề xuất

Quy trình có hai mục tiêu: phát hiện được lỗi thật, và giảm số cảnh báo sai mà người rà phải đọc. Ngày 24/11/2026, học
viên đọc hai mục tiêu này thành hai yêu cầu đo được: <!-- nguồn: docs/plans/pipeline-v2.md:497-503 -->

- **R1:** danh sách rà của quy trình có ít cảnh báo sai hơn công cụ đối chứng;
- **R2:** danh sách rà tìm được nhiều ca lỗi hơn công cụ đối chứng.

Mỗi yêu cầu được so riêng với từng công cụ chạy một mình: CodeQL, Semgrep, và Bandit (Python) hoặc ESLint
(JavaScript/TypeScript). Một phép đo "đạt" khi quy trình hơn ít nhất hai trong ba công cụ; bằng nhau tính là không hơn.
Ngưỡng này không phải quy định của học viên: đó là cách người điều phối các phép đo (một trợ lý AI) diễn giải thước
đo của học viên, ghi trong báo cáo H5-JS.
<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:12-17; docs/plans/cwe78-py-h7.md:23; artifacts/cwe78-js-h5/REPORT.md:126-127 --> Giảm cảnh báo sai là mục tiêu
chính, nhưng yêu cầu phát hiện không được bỏ quên. Cách đọc này có sau đề cương; đề cương không đòi quy trình ít cảnh báo
sai hơn từng công cụ. <!-- nguồn: docs/thesis/commitments.md:96-98 --> Chương 3 ghi rõ tập kiểm tra nào được chấm theo
cách đọc này và tập nào theo tiêu chí riêng đã chốt trước.

Một lỗi thật bị loại khỏi danh sách gây hại nhiều hơn một cảnh báo sai còn sót lại. Từ đó và từ năm nguyên tắc ở mục
1.2.2, quy trình tuân theo bốn ràng buộc thiết kế: <!-- nguồn: docs/thesis/de-an/chuong-1.md:83-89 -->

- **Không xóa.** Cảnh báo bị gạn sang một danh sách riêng, xem lại được cùng cảnh báo gốc, quy tắc và bằng chứng.
- **Bảo thủ.** Chỉ gạn khi có bằng chứng cụ thể về chính vị trí đó; thiếu bằng chứng, mâu thuẫn hoặc chạy dở thì giữ.
  Một công cụ im lặng không phải là bằng chứng.
- **Tái lập.** Công cụ, luật, truy vấn và cấu hình được ghim phiên bản và mã băm SHA-256. Đổi hành vi thì tạo hồ sơ quét
  phiên bản mới, không sửa hồ sơ đã đo.
- **Truy vết.** Mỗi quyết định ghi quy tắc, bằng chứng và mã lý do, truy được về cảnh báo gốc trong SARIF.

## 2.2. Thiết kế tổng thể quy trình phân tích nhiều bước

Hình 2.1 tóm tắt quy trình như đã cài đặt.

**Hình 2.1.** Quy trình sàng lọc và thẩm định cảnh báo của nguyên mẫu (trạng thái ngày 30/11/2026)

> *Chỗ đặt hình. Sơ đồ khối từ trên xuống:* (0) mã nguồn cố định, có SHA-256; (1) phát hiện rộng: Semgrep, Bandit,
> ESLint + eslint-plugin-security, CodeQL đặt song song, mỗi công cụ một tệp SARIF; (2) chuẩn hóa, phân nhóm, gộp thành
> ứng viên, xếp mức; (3) thẩm định, nhận mũi tên từ khối "bước bằng chứng" (CodeQL, Semgrep CE, chứng minh lệnh hằng;
> Joern nét đứt, chỉ rà sâu), ra hai nhánh "đã gạn" và "giữ, kèm lý do"; (4) phạm vi rà; (5) khối nét đứt "thử nghiệm":
> danh sách rà và danh sách tham khảo; (6) báo cáo trước–sau, SARIF hợp nhất, so sánh. Không mũi tên nào dẫn tới "xóa".

Trước bốn bước là việc **thu nhận mã nguồn**. Gói nén npm được kiểm bằng trường `dist.integrity` của kho gói npm; tệp
nén mã nguồn từ GitHub được tin ở lần tải đầu. Tệp nén được lưu lại để lần quét sau dùng đúng các byte đó. Khi giải
nén, worker (tiến trình xử lý nền, Bảng 2.1) giới hạn 50 MiB tải về, 200 MiB sau giải nén, 20 000 mục, và từ chối path traversal cùng symlink trỏ ra ngoài.
<!-- nguồn: docs/architecture.md:120-125 --> Bốn bước được trình bày ở mục 2.3 (phát hiện, chuẩn hóa và gộp), 2.4 (thẩm
định, phạm vi rà) và 2.5 (báo cáo).

Mã được quét không bao giờ được thực thi và phụ thuộc của nó không được cài đặt. <!-- nguồn: docs/architecture.md:533-534 -->

**Nguyên mẫu** là một ứng dụng web chạy bằng Docker Compose trên máy cục bộ, cho một người dùng, không có đăng nhập.
<!-- nguồn: docs/architecture.md:101-112 --> Các thành phần ở Bảng 2.1.

**Bảng 2.1.** Thành phần của nguyên mẫu

| Thành phần | Vai trò |
|---|---|
| Giao diện (React, TypeScript) | Tạo dự án và lượt quét; danh sách rà và đã gạn; bằng chứng; báo cáo; so sánh |
| API (FastAPI) | Ghi trạng thái rồi trả ngay; trả kết quả, báo cáo và SARIF |
| Worker (Celery): tiến trình xử lý nền | Tải mã nguồn, chạy công cụ đã ghim, gộp, thẩm định |
| PostgreSQL | Cảnh báo chuẩn hóa, đơn vị, kết quả thẩm định, nguồn gốc |
| Kho đối tượng S3 (SeaweedFS) | Tệp nén mã nguồn, SARIF thô, nhật ký |

**Hồ sơ quét (scan profile)** liệt kê công cụ, luật, truy vấn, tệp cấu hình và mã băm SHA-256 của từng tệp. Lúc khởi
động, worker kiểm mã băm mọi tệp của mọi hồ sơ và phiên bản mọi công cụ; sai lệch thì từ chối chạy.
<!-- nguồn: docs/architecture.md:127-128 --> **Hồ sơ ghép** không có luật hay chính sách riêng: nó ghim theo mã băm các
hồ sơ thành viên, mỗi thành viên xử lý một nhóm lỗi (mục 2.4.2).

**Hai chế độ quét của biểu mẫu** ở Bảng 2.2. Lời gọi API không ghi hồ sơ vẫn dùng `command-injection-v0.1`, để không đổi
hành vi của bên gọi. Hồ sơ cũ vẫn chọn được để tái lập các lượt đã đo. Hai hồ sơ thử nghiệm `multi-cwe-v0.31` và
`multi-cwe-v0.32` chỉ chọn được qua API. <!-- nguồn: README.md:13-19; backend/app/core/config.py:37-82; frontend/src/features/scans/api/create-scan.ts:11-18 -->

**Bảng 2.2.** Hai chế độ quét hiện hành

| Chế độ | Hồ sơ ghép | Điểm khác nhau | Thời gian tối đa |
|---|---|---|---|
| Quét thường (mặc định từ 26/11) | `multi-cwe-v0.26` | CWE-89 Python chạy CodeQL và Semgrep; CWE-22 có sổ lý do | 13 740 giây |
| Rà sâu | `multi-cwe-v0.27` | CWE-89 Python thêm Bandit; CWE-78 Python thêm G9 với Joern; CWE-22 chưa có sổ lý do | 15 540 giây |

<!-- nguồn: README.md:13-17; docs/architecture.md:61; docs/thesis/de-an/NGUON-KET-QUA.md:181-198 -->

Thiết kế này khác luồng nối tiếp của đề cương ở cách tạo tập ứng viên; lý do ở mục 2.4.1.

## 2.3. Thiết kế bước sinh cảnh báo ban đầu

### 2.3.1. Sàng lọc nhanh bằng Semgrep

Đề án dùng Semgrep 1.178.0. <!-- nguồn: tools/pins.env:6 --> Luật được sao chép vào kho của đề án, ghi nguồn thượng
nguồn và ghim mã băm; lúc quét không tải luật từ mạng.

- **CWE-78, Python:** bốn luật cộng đồng, gồm cả luật khớp mẫu (`subprocess-shell-true`) lẫn luật vết bẩn cho Flask
  (`subprocess-injection`). <!-- nguồn: profiles/command-injection-v0.9/python.json:16-37 -->
- **CWE-78, JavaScript/TypeScript:** bốn luật cộng đồng, cộng bốn luật của dự án (`rules/semgrep/command-injection-js-v0.1/`)
  cho lệnh shell ghép từ phần không phải hằng ở các dạng mà luật cộng đồng và ESLint không nêu: `promisify(exec)`, tùy
  chọn `shell` qua biến, `cmd /c`, `execFile` gọi một shell. <!-- nguồn: profiles/command-injection-v0.11/javascript.json:16-57; README.md:200-201 -->
- **CWE-89:** 37 tệp luật thượng nguồn nguyên văn (`rules/semgrep/sql-injection-v0.1/`). <!-- nguồn: docs/architecture.md:44 -->

**Ngữ nghĩa của từng luật** được khai báo trong bảng `rule-claims-v4`: luật *khẳng định luồng dữ liệu* (flow) hay chỉ
*rà soát theo hình thức* (audit); bốn luật của dự án thuộc loại sau. Bước thẩm định dựa vào khai báo này (mục 2.4.3).
<!-- nguồn: docs/architecture.md:61 -->

**Phạm vi tệp do worker quyết định** (`worker-controlled-v1`). Semgrep mặc định bỏ qua `build/`, `dist/`, `test/`, trong
khi CodeQL và ESLint vẫn quét chúng, và một tệp `.semgrepignore` trong mã bị quét có thể ẩn tệp tùy ý. Phạm vi lệch nhau
làm cảnh báo không gộp được, nên worker tự quyết định phạm vi của Semgrep. <!-- nguồn: docs/thesis/chuong-2-thiet-ke.md:206-210; docs/architecture.md:32 -->

### 2.3.2. Sinh thêm cảnh báo bằng công cụ bổ trợ theo ngôn ngữ

**Bảng 2.3.** Công cụ bổ trợ theo ngôn ngữ

| Công cụ | Phiên bản | Ngôn ngữ | Luật được bật |
|---|---|---|---|
| Bandit | 1.9.4 | Python | CWE-78: `B602`–`B607`, `B609`. CWE-89 (chỉ rà sâu): `B608`, `B610`, `B611` |
| ESLint + eslint-plugin-security | 10.15.0 + 4.2.1 | JavaScript/TypeScript | `security/detect-child-process` |

<!-- nguồn: tools/pins.env:12,16; tools/eslint/package-lock.json:1027-1028 (eslint-plugin-security 4.2.1); profiles/command-injection-v0.9/python.json:45-51; profiles/sql-injection-v0.5/python.json:186-188; profiles/command-injection-v0.11/javascript.json:58-60 -->

Kiểm tra `B404` (dòng `import subprocess`) không được bật vì nó không chỉ vào một lời gọi, nên không gộp được với cảnh
báo khác. Bandit xuất JSON rồi hệ thống tự chuyển sang SARIF (`json-to-sarif-v1`), vì bộ định dạng SARIF của Bandit 1.9.4
có thể lỗi trên chuỗi nhiều dòng và làm mất mọi cảnh báo của lượt. Tệp Bandit bỏ qua làm lượt ở trạng thái "chạy dở",
kèm tên tệp. <!-- nguồn: README.md:116-117; docs/architecture.md:34 -->

**An toàn khi quét mã không tin cậy.** Cả hai công cụ mặc định đọc cấu hình và chú thích trong chính mã được quét, nên mã
có thể tự tắt luật. Bandit vì thế chạy với cấu hình đã ghim (`--ini`) và `--ignore-nosec`; ESLint nhận cấu hình bằng
đường dẫn tuyệt đối và tắt chú thích `eslint-disable`. Tệp ESLint không đọc được làm lượt "chạy dở", không phải "không
có cảnh báo". <!-- nguồn: docs/architecture.md:131-134 -->

**CodeQL cũng là một nguồn phát hiện.** Với CWE-78, CodeQL 2.27.1 chạy hai truy vấn chuẩn `CommandInjection.ql` và
`UnsafeShellCommandConstruction.ql` cho mỗi ngôn ngữ. <!-- nguồn: tools/pins.env:7; profiles/command-injection-v0.9/python.json:55-58 -->
Các nhóm khác chạy truy vấn chuẩn của nhóm trên cùng cơ sở dữ liệu (mục 2.4.2). Trong một ngôn ngữ, tối đa hai công cụ
chạy song song; các ngôn ngữ chạy lần lượt. <!-- nguồn: docs/architecture.md:129-130 -->

### 2.3.3. Tổng hợp và sàng lọc tập nghi vấn ban đầu

Bước này biến các tệp SARIF rời rạc thành một danh sách mà người rà đọc được, qua năm việc.

**(1) Chuẩn hóa.** Mỗi kết quả SARIF thành một cảnh báo chuẩn hóa: công cụ, luật, tệp, vùng mã, thông điệp, đường đi của
dữ liệu nếu có, và nguyên bản kết quả. Nhãn CWE do công cụ báo được giữ nguyên văn, tách khỏi CWE theo luật đã ghim. Tệp
SARIF sai định dạng làm bước đó thất bại, không được hiểu là "không có cảnh báo".

**(2) Phân nhóm và định tuyến.** Mỗi cảnh báo được gán vào đúng một nhóm lỗi theo lượt chạy đã sinh ra nó, rồi chỉ đi vào
bộ gộp và bộ thẩm định của nhóm đó. Cảnh báo không xác định được nhóm thành một mục ở mức U trong danh sách rà và không
bao giờ bị gạn. <!-- nguồn: docs/architecture.md:211-221 -->

**(3) Gộp thành đơn vị.** Các công cụ chỉ vào những chỗ khác nhau cho cùng một vấn đề: CodeQL chỉ vào đối số lệnh, Bandit
và ESLint chỉ vào cả lời gọi. Với CWE-78, bộ định vị dùng cây cú pháp tìm mọi lời gọi thực thi lệnh (`subprocess`,
`os.system`, `child_process`…); bộ định vị JavaScript phiên bản 2 nhận thêm `promisify` của `exec` và `execFile`.
<!-- nguồn: docs/architecture.md:61 --> Mỗi cảnh báo được ghép vào một lời gọi theo một trong ba căn cứ, và căn cứ được
lưu lại: *liên kết tường minh* (công cụ chỉ thẳng tới vị trí lệnh), *chứa trong* (vùng cảnh báo nằm trong vùng lời gọi),
*trùng vùng*. <!-- nguồn: docs/thesis/chuong-2-thiet-ke.md:189-197 --> Khóa của một **đơn vị** gồm phiên bản mã, tệp, vùng lời gọi và vai trò của đối số (lệnh shell, tên chương
trình, danh sách tham số). Các nhóm khác:

- **CWE-89, Python:** cảnh báo của các công cụ thành một đơn vị khi cùng nằm trọn trong một lời gọi thực thi SQL
  (`sql-call-site-v2`). Ở rà sâu, cảnh báo Bandit `B608` tại câu dựng chuỗi SQL được nối vào lời gọi chạy chuỗi đó, khi
  biến chỉ được gán và đọc một lần. JavaScript/TypeScript chưa có bộ định vị. <!-- nguồn: docs/architecture.md:242-265 -->
- **CWE-22, CWE-79, CWE-918:** mỗi vị trí được báo là một đơn vị.

**(4) Gộp thành ứng viên.** Với CWE-78, các đơn vị cùng một lời gọi thành một **ứng viên**, vì người rà xem một lời gọi
một lần. Mỗi dòng của danh sách là một **mục rà**: ở CWE-78 là một ứng viên, ở các nhóm khác là một đơn vị; bộ chấm
của vài tập JS/TS đếm theo dòng có ứng viên bắt đầu, và Chương 3 ghi đơn vị đếm của từng tập. Trên 15 kho CWE-89 Python của tập E7 (đo một lần, cấu hình có Bandit như chế độ rà
sâu), phép gộp đưa 2 709 cảnh báo về 1 716 mục. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:89,257 -->

**(5) Giữ riêng ca chưa xác định.** Cảnh báo không ghép được vào lời gọi nào, có vai trò đối số chưa xác định, hoặc nằm
trên dòng có ký tự ngoài ASCII không bị ép ghép; chúng thành ứng viên riêng ở mức U.

**Xếp ưu tiên.** Đơn vị CWE-78 được xếp mức theo một danh sách quyết định có thứ tự (`priority-v0.2`), quy tắc đầu tiên
khớp sẽ quyết định (Bảng 2.4); đơn vị của nhóm chỉ phát hiện và giữ luôn ở mức U.

**Bảng 2.4.** Các mức ưu tiên rà soát

| Mức | Tình huống điển hình |
|---|---|
| P1 | CodeQL báo đường đi hợp lệ của dữ liệu tới đối số lệnh, thường cùng một công cụ khác |
| P2 | CodeQL báo nhưng chưa có đường đi hợp lệ, hoặc ngữ nghĩa shell của lời gọi chưa rõ |
| U | Không gộp được vào lời gọi nào, hoặc nhóm chưa xếp hạng: cần người xem |
| P3 | Chỉ luật rà soát theo hình thức báo |
| P4 | Toàn bộ lệnh là chuỗi hằng |

Mức là **thứ tự rà soát**, không phải nhãn đúng/sai, và không mức nào ẩn cảnh báo. "Hạ ưu tiên" là xếp ở P3, P4 nhưng
vẫn ở danh sách rà; "gạn" là chuyển sang danh sách đã gạn (mục 2.4). Hai việc được đếm tách biệt.

## 2.4. Thiết kế bước thẩm định sâu bằng CodeQL

### 2.4.1. Nguyên tắc thẩm định có trọng tâm

"Có trọng tâm" nghĩa là bước thẩm định chỉ xét các ứng viên đã có. Với mỗi ứng viên, nó trả lời một câu hỏi: *điều công
cụ khẳng định có đứng vững không*. Điều được khẳng định là một luồng dữ liệu, hoặc một lời gọi có hình thức nguy hiểm.
Bước này không tìm thêm lỗi mới.

**Cặp truy vấn của CodeQL.** Với mỗi truy vấn mặc định cần thẩm định, đề án viết một *truy vấn đối chứng* (phát biểu lại
truy vấn mặc định) và một *truy vấn có bằng chứng* (truy vấn đối chứng cộng các rào chắn mô tả tình huống an toàn). Cả hai
chạy trên chính cơ sở dữ liệu của bước phát hiện, không trích xuất lại. Cảnh báo mà truy vấn đối chứng báo đúng vị trí
nhưng truy vấn có bằng chứng không còn báo là cảnh báo **có bằng chứng bác bỏ**. Truy vấn đối chứng không báo đúng vị trí
thì không đối chiếu được, và cảnh báo được giữ. Ngoài CodeQL, bằng chứng còn đến từ luật Semgrep CE và từ các phép
chứng minh lệnh hằng của chính hệ thống; mỗi phép chứng minh chỉ có hiệu lực khi một nguồn thứ hai (Bandit, Semgrep CE
hoặc Joern) xác nhận cùng lời gọi.

**Điều chỉnh so với đề cương.** Đề cương mô tả luồng nối tiếp: Semgrep và công cụ bổ trợ quét nhanh để tạo danh sách ban
đầu, sau đó CodeQL thẩm định "tại các vị trí đã được cảnh báo". Thí điểm trên 20 vị trí chèn lệnh của OWASP
BenchmarkPython (dữ liệu phát triển: 13 lỗi thật, 7 an toàn), lấy riêng Semgrep làm công cụ sàng lọc, cho thấy giới hạn
của luồng này (Bảng 2.5).

**Bảng 2.5.** Vị trí được Semgrep và CodeQL báo trên thí điểm OWASP BenchmarkPython

| Nhóm vị trí | Lỗi thật | An toàn |
|---|---:|---:|
| Chỉ Semgrep báo | 0 | 5 |
| Chỉ CodeQL báo | 4 | 0 |
| Cả hai báo | 7 | 2 |
| Cả hai không báo | 2 | — |

<!-- nguồn: docs/thesis/chapter-2-notes.md:48-58 -->

Bốn lỗi thật chỉ CodeQL báo không bao giờ tới bước thẩm định nếu CodeQL chỉ xem vị trí Semgrep đã báo. Luồng nối tiếp vì
thế đạt tối đa 7 trên 13 lỗi thật kể cả khi thẩm định hoàn hảo; F1 tối đa 0,70, thấp hơn CodeQL chạy riêng (0,85).
<!-- nguồn: docs/thesis/chapter-2-notes.md:59-61; docs/research.md:50-53 --> Hai lỗi còn lại chỉ Bandit báo.
<!-- nguồn: docs/thesis/chapter-3-results.md:76-79 --> Trên tập H2 (CWE-78 JavaScript/TypeScript, 40 advisory npm, đo
một lần), Semgrep sàng lọc rồi CodeQL thẩm định trúng 4 trong 22 ca; thêm ESLint vào bước sàng lọc thì trúng 8 ca;
hợp mọi nguồn sau gộp trúng 17 ca.
<!-- nguồn: docs/thesis/chuong-3-thuc-nghiem.md:814-833; docs/thesis/de-an/NGUON-KET-QUA.md:59 --> Điều này trái với mục tiêu phát hiện và với nguyên tắc "im
lặng không phải bằng chứng" (mục 1.2.2).

Đề án vì vậy có ba điều chỉnh so với đề cương: <!-- nguồn: docs/thesis/commitments.md:78-90 -->

1. **Tập ứng viên là hợp kết quả của mọi công cụ** trên cùng phiên bản mã. CodeQL vừa là nguồn ứng viên vừa là công cụ
   thẩm định; truy vấn bằng chứng của nó vẫn chỉ xét cảnh báo đã có.
2. **Bước gạn có hai lớp:** luật bằng chứng của Semgrep CE (mã nguồn mở) và truy vấn bằng chứng của CodeQL (CodeQL CLI
   không phải mã nguồn mở).
3. **Phạm vi nhóm lỗi:** CWE-78 là kịch bản chính; CWE-22 minh họa thẩm định bằng bằng chứng (ngày 30/11, có quy tắc
   gạn ở cả hai ngôn ngữ); CWE-89, CWE-79, CWE-918 là phần mở rộng chỉ phát hiện và giữ.

**Ba điều chỉnh này cần người hướng dẫn chấp thuận.** <!-- nguồn: docs/thesis/commitments.md:59,78 --> Bốn điểm khác
chưa có trong danh sách trên nhưng cũng cần đưa vào cùng lần xin chấp thuận: quy tắc G9 dùng Joern, một
công cụ ngoài đề cương, ở chế độ rà sâu (mục 2.4.3); phạm vi rà cho mã kiểm thử (mục 2.4.3); thước đo R1, R2 thay cho
precision, recall, F1 của đề cương (mục 2.1.2); và nhãn của phần lớn tập kiểm tra do trợ lý AI gán (Chương 3).
<!-- nguồn: commitments.md:78-90 (ba điều chỉnh, không có bốn điểm này); đề cương, tệp PDF ở gốc kho, trang 7 (precision,
recall, F1; đề cương không nêu Joern); docs/plans/pipeline-v2.md:497-504; docs/thesis/de-an/NGUON-KET-QUA.md:26 --> Các thành phần
khác giữ nguyên: Semgrep quét nhanh, công cụ bổ trợ theo ngôn ngữ, chuẩn hóa theo SARIF, báo cáo trước và sau thẩm định.
Tên đề tài vẫn đúng; phần thay đổi là thứ tự phối hợp. Giới hạn cần nêu: trên dữ liệu chưa thấy, phần lớn ca mà hợp các
công cụ tìm thêm đến từ Bandit hoặc ESLint, không phải từ việc phối hợp. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:240-243 -->

<!-- ghi chú người soạn: commitments.md mục 3 ghi ngày 18/11, còn gọi G6 là thử nghiệm; nay G6 có trong hai chế độ.
Joern, phạm vi rà, thước đo R1/R2 và nhãn do AI gán không có trong mục 3; đoạn trên đã nêu chúng là điểm cần xin chấp thuận. -->

### 2.4.2. Tổ chức thẩm định theo nhóm lỗi ưu tiên

Mỗi nhóm lỗi do một hồ sơ thành viên xử lý ở mỗi ngôn ngữ; bằng chứng và quy tắc gạn thuộc về thành viên (Bảng 2.6).

**Bảng 2.6.** Thành viên và bằng chứng của từng nhóm trong hai chế độ quét

| Nhóm, ngôn ngữ | Thành viên (quét thường / rà sâu) | Phát hiện | Bằng chứng và quy tắc gạn |
|---|---|---|---|
| CWE-78, Python | `command-injection-v0.11` / `command-injection-v0.12` | Semgrep, Bandit, CodeQL | G1 (`rules/codeql/command-injection-evidence-v0.2`); G2; G3 và G8 (`rules/semgrep/command-injection-evidence-v0.2`); rà sâu thêm G9 (Joern) |
| CWE-78, JS/TS | như trên | Semgrep, ESLint, CodeQL | G4 (`rules/semgrep/command-injection-evidence-js-v0.1`) |
| CWE-22, Python | `path-traversal-v0.5` / `path-traversal-v0.2` | CodeQL | Gói bằng chứng an toàn `rules/codeql/path-traversal-v0.2`; quét thường có sổ lý do |
| CWE-22, JS/TS | `path-traversal-js-v0.4` / `path-traversal-js-v0.3` | CodeQL | G6 (`rules/codeql/path-traversal-evidence-js-v0.1`); quét thường có sổ lý do |
| CWE-89 | `sql-injection-v0.4` / `sql-injection-v0.5` | CodeQL, Semgrep; rà sâu thêm Bandit (Python) | Không |
| CWE-79, JS/TS | `cross-site-scripting-v0.1` | CodeQL (7 truy vấn) | Không |
| CWE-918 | `ssrf-v0.1` | CodeQL (3 truy vấn) | Không |

<!-- nguồn: profiles/multi-cwe-v0.26/profile.json; profiles/multi-cwe-v0.27/profile.json; docs/thesis/de-an/NGUON-KET-QUA.md:184-197; docs/architecture.md:46,277-280 -->

**Lượt quét nhiều nhóm** theo bốn nguyên tắc. <!-- nguồn: docs/architecture.md:206-228 --> Thứ nhất, công cụ chỉ chạy
một lần: thành viên CWE-78 tạo một cơ sở dữ liệu CodeQL cho mỗi ngôn ngữ, và truy vấn của các nhóm khác chạy trên chính
cơ sở dữ liệu đó, mỗi nhóm một lượt có SARIF, nhật ký và trạng thái riêng. Thứ hai, cảnh báo được định tuyến trước khi
gộp, nên kết quả của một nhóm bằng kết quả quét riêng hồ sơ thành viên. Thứ ba, không có điều kiện gạn dùng chung. Thứ
tư, lỗi được cô lập: một lượt thất bại hay chạy dở chỉ ảnh hưởng nhóm đó ở ngôn ngữ đó. Truy vấn được chọn theo nội dung
kiểm tra, không theo nhãn CWE: `js/client-side-request-forgery` mang nhãn CWE-918 nhưng kiểm yêu cầu do trình duyệt gửi,
nên không thuộc nhóm này. <!-- nguồn: docs/architecture.md:280-283 -->

**Nhóm chỉ phát hiện và giữ** không có bước gạn, vì chưa có loại bằng chứng nào được kiểm chứng cho nhóm đó; mọi cảnh
báo của nhóm ở danh sách rà, mức U.

**Chỉ có ở hồ sơ thử nghiệm:** quy tắc G5 (`command-injection-v0.4`), G7 (CWE-1471, `multi-cwe-v0.10`) và G10 (CWE-89,
`multi-cwe-v0.25`) không có trong hai chế độ quét. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:171-173 --> Chương 3
trình bày lý do.

**Thành phần thử nghiệm chưa đăng ký mà Chương 3 có đo.** Các hồ sơ sau có thư mục trong `profiles/` nhưng chưa được
đăng ký trong ứng dụng, nên không chọn được từ biểu mẫu hay API: luồng Python cho CWE-22 và CWE-79
(`path-traversal-v0.7` có bước rào chắn, `cross-site-scripting-py-v0.1`, ghép trong `multi-cwe-v0.30`); luồng JS/TS
riêng `command-injection-js-v0.1` (`multi-cwe-v0.28`), thêm truy vấn CodeQL lấy đầu vào công cụ MCP làm nguồn
(`rules/codeql/command-injection-mcp-js-v0.1`); thành viên Python của tập H7, `command-injection-py-v0.3`
(`multi-cwe-v0.35`). Quy tắc D của cổng 4 và cổng 5 CWE-89 là bước bằng chứng chạy ngoài ứng dụng, trên kết quả quét
của hồ sơ thử nghiệm `multi-cwe-v0.24`. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:196, 204; backend/app/core/config.py:76 (trong các hồ sơ ghép kể trên, chỉ multi-cwe-v0.24 được đăng ký); docs/plans/pipeline-py.md:363-407;
docs/research.md:745-756; artifacts/cwe89-r1/g5/measure/REPORT.md:21-24 -->

### 2.4.3. Tiêu chí quyết định sau thẩm định

**Sổ lý do cho CWE-78 Python** (`per-reason-v1`). Mỗi cảnh báo của một ứng viên là một *lý do báo* có trạng thái riêng:
bị bác bỏ bởi một quy tắc có tên, bị bác bỏ theo giả định A1 đã khai báo, còn mở, mâu thuẫn, hoặc chưa kiểm được. Ứng
viên chỉ rời danh sách rà khi **mọi** lý do đã bị bác bỏ. Lý do kiểu luồng dữ liệu chỉ bị bác bỏ bằng bằng chứng về
luồng (G1, G3); lý do kiểu hình thức chỉ bị bác bỏ bởi phép chứng minh lệnh hằng (G2, G8, và G9 ở rà sâu). `B607` chỉ bị
bác bỏ theo giả định A1, `B609` không bao giờ. Chứng minh lệnh hằng gặp một luồng chưa bị bác bỏ là mâu thuẫn, và ứng
viên được giữ. <!-- nguồn: docs/architecture.md:36-37 --> Điều kiện của từng quy tắc ở Bảng 2.7.

**Bảng 2.7.** Điều kiện của các quy tắc gạn trong hai chế độ quét

| Quy tắc | Nguồn bằng chứng | Điều kiện (phải đủ tất cả) |
|---|---|---|
| G1 | CodeQL | Truy vấn đối chứng báo đúng luồng; truy vấn có bằng chứng không còn báo |
| G2 | Hệ thống và Bandit | Hệ thống chứng minh toàn bộ lệnh là chuỗi hằng; Bandit xếp lời gọi ở mức dành cho lệnh hằng; không công cụ nào khẳng định luồng |
| G3 | Semgrep CE | Luật đối chứng báo lệnh, luật bằng chứng không báo; mọi đường đi công cụ khác báo đều qua một phép gán trong nhánh không bao giờ chạy |
| G4 | Semgrep CE | Lời gọi `exec`/`execSync` của `child_process` có chuỗi lệnh hằng đúng vùng lời gọi; không công cụ nào khẳng định luồng |
| G6 | CodeQL | Hai lượt hoàn tất; mọi cảnh báo là `js/path-injection`; đường dẫn được chứng minh do máy chủ chọn ở mọi vị trí của lời gọi |
| G8 | Hệ thống và Semgrep CE | Đối số của lời gọi `subprocess` toàn chuỗi hằng hoặc `sys.executable`; Semgrep xác nhận từng phần tử |
| G9 (rà sâu) | Hệ thống và Joern | Lệnh chỉ dựng từ hằng; script Joern đã ghim xác nhận cùng lời gọi |
| CWE-22 Python | CodeQL | Truy vấn có rào chắn không còn báo mọi luồng mà truy vấn gốc báo tới vị trí đó |

<!-- nguồn: docs/architecture.md:32,36-37,39,41,50,150-160 -->

Joern v4.0.690 là tùy chọn trong ảnh worker; worker không có Joern vẫn quét xong ở chế độ rà sâu, nhưng G9 không gạn
gì. <!-- nguồn: tools/joern/pins.env:4; docs/architecture.md:57 -->

**Các trường hợp giữ lại**, mỗi trường hợp kèm một mã lý do hiển thị cho người rà:

- công cụ thất bại hoặc chạy dở. Có một ngoại lệ, ở CWE-78 Python: khi lượt chạy dở ghi rõ tệp nào bị bỏ qua, phép
  chứng minh lệnh hằng vẫn được xét ở những tệp mà mọi công cụ đã phân tích. Các quy tắc dựa trên luồng dữ liệu (G1, G3)
  không được xét trên lượt chạy dở. Khi công cụ thất bại, hoặc không biết tệp nào bị bỏ qua, mọi mục được giữ; <!-- nguồn: backend/app/triage/adjudicate.py:708-783; docs/architecture.md:35 -->
- bước bằng chứng không hoàn tất, ví dụ worker không có Joern;
- truy vấn có bằng chứng vẫn báo luồng, hoặc truy vấn đối chứng không báo đúng vị trí;
- công cụ khác vẫn khẳng định luồng (mâu thuẫn), hoặc khẳng định mà không kèm đường đi;
- chỉ một nguồn nói lệnh là hằng: giữ, chỉ hạ ưu tiên;
- không có bằng chứng nào.

Việc một công cụ **không báo** một vị trí không có trong điều kiện của quy tắc nào, nên cảnh báo chỉ do luật khớp mẫu báo
không bị gạn, dù nhiều khả năng sai; chúng nằm ở P3. Bản ghi thẩm định lưu trạng thái, quy tắc đã thỏa, lý do giữ, bằng
chứng và phiên bản bộ quy tắc; cảnh báo gốc, đơn vị và mức ưu tiên không đổi. Các quy tắc dựa trên giả định cần nêu khi
dùng kết quả: Semgrep CE chỉ phân tích trong một hàm; đường đi CodeQL xuất ra chỉ là đường đi mẫu; rào chắn CWE-78 được
phát triển trên OWASP BenchmarkPython; giả định A1 coi môi trường chạy là tin cậy.

**Sau thẩm định: phạm vi rà và danh sách tham khảo.** Hai bước này chạy sau khi thẩm định đã quyết định, nên số mục "gạn
theo bằng chứng" không phụ thuộc vào chúng.

- **Phạm vi rà** (`review-scope-v1`, CWE-78, cả hai ngôn ngữ và hai chế độ). Mục còn ở danh sách rà mà nằm ở mã kiểm
  thử nhận trạng thái **ngoài phạm vi rà**. Đây là quyết định theo tệp, không phải bằng chứng rằng cảnh báo sai. Mục vẫn
  được lưu, có trong SARIF, đếm riêng, và không bao giờ tính là đã gạn. <!-- nguồn: docs/architecture.md:413-427; README.md:200-204 -->
- **Danh sách tham khảo** (thử nghiệm). Ứng dụng có thể chia các mục còn rà thành *danh sách rà* và *danh sách tham
  khảo*, nhưng chỉ hai hồ sơ thử nghiệm chọn qua API dùng cách chia này: `multi-cwe-v0.31` (CWE-89 Python,
  `bandit-base-list-v1`) và `multi-cwe-v0.32` (CWE-78 JavaScript/TypeScript, `evidence-list-v2`: mục P1, P2 chỉ ở danh
  sách rà khi có công cụ thứ hai hoặc một luật khẳng định luồng cùng báo). Mục tham khảo không phải mục đã gạn. Ở hai
  chế độ của biểu mẫu, danh sách tham khảo rỗng. <!-- nguồn: docs/architecture.md:66-84; docs/thesis/de-an/NGUON-KET-QUA.md:202-203 -->

**Bảng 2.8.** Nơi một mục có thể nằm sau một lượt quét

| Nơi | Mục vào đó khi | Trong SARIF hợp nhất | Là đã gạn |
|---|---|---|---|
| Danh sách rà | Mặc định | Có | Không |
| Đã gạn | Bằng chứng bác bỏ mọi lý do báo | Có, kèm `suppressions` | Có |
| Ngoài phạm vi rà | Còn rà và nằm ở mã kiểm thử | Có, kèm `reviewScope` | Không |
| Tham khảo (thử nghiệm) | Hồ sơ thử nghiệm xếp vào đó | Có, kèm `reviewList` | Không |

## 2.5. Chuẩn hóa kết quả và thiết kế báo cáo

**Đầu vào chuẩn hóa.** Mọi công cụ xuất SARIF 2.1.0 [10], định dạng duy nhất hệ thống đọc; thêm một công cụ chỉ cần nó
xuất được SARIF và có luật chỉ vào vị trí lời gọi. **Báo cáo trước–sau** có các nhóm số liệu ở Bảng 2.9, cho từng nhóm
lỗi và từng ngôn ngữ.
<!-- nguồn: docs/architecture.md:81-82,172-183,348,386-388 -->

**Bảng 2.9.** Nội dung báo cáo trước–sau

| Nhóm số liệu | Nội dung |
|---|---|
| Các bước | Cảnh báo thô (tách khỏi kết quả truy vấn bằng chứng), đơn vị, ứng viên, danh sách rà, đã gạn, chỉ hạ ưu tiên, ngoài phạm vi rà, tham khảo |
| Đóng góp từng công cụ | Số ứng viên công cụ có báo; số ứng viên **chỉ** công cụ đó báo |
| Kết quả gạn | Số ứng viên theo từng quy tắc, kèm lý do |
| Thời gian | Trạng thái và thời gian của từng bước, từng công cụ |
| Nguồn gốc | Mã băm mã nguồn và hồ sơ quét, phiên bản công cụ, bộ gộp và bộ quy tắc |

Cột "chỉ công cụ đó báo" là căn cứ để quyết định có giữ một nguồn phát hiện hay không.

**SARIF hợp nhất.** Hệ thống xuất một tệp SARIF 2.1.0 chứa mọi cảnh báo gốc của mọi công cụ. Mỗi cảnh báo mang thêm khóa
ứng viên, mức ưu tiên, kết quả thẩm định, nhóm lỗi, nhãn CWE của công cụ và theo luật đã ghim, vai trò của kết quả (phát
hiện hay truy vấn bằng chứng), và mục sổ lý do nếu có. Cảnh báo đã gạn mang trường `suppressions` kèm lý do, đúng cách
SARIF biểu diễn cảnh báo bị ẩn có chủ ý [10]. Một trình xem SARIF bất kỳ vì thế hiển thị danh sách sau thẩm định, trong
khi dữ liệu trước thẩm định vẫn nằm đủ trong cùng tệp. <!-- nguồn: docs/architecture.md:172-183,498 -->

**So sánh hai lượt quét** cùng mã nguồn, ví dụ rà sâu với quét thường. Cảnh báo được khớp theo công cụ, luật, đường dẫn
và vùng mã; mỗi mục của lượt sau được xếp là không đổi, đã gộp thêm, mới, hay chia lại; mục không còn cảnh báo nào được
ghi là mất; bước chưa hoàn tất được liệt kê. Công cụ dòng lệnh `tools/triage_cli.py` gọi cùng chức năng để dùng trong CI.
<!-- nguồn: docs/architecture.md:332-351 -->

**Giao diện.** Trang lượt quét có bảng nhóm lỗi kèm trạng thái từng lượt chạy, bộ lọc theo nhóm, mức, công cụ và danh
sách. Mở một mục sẽ thấy cảnh báo gốc của từng công cụ, căn cứ gộp, đường đi của dữ liệu, quy tắc, bằng chứng và sổ lý
do; mỗi cảnh báo mở được đúng kết quả của nó trong SARIF hợp nhất. <!-- nguồn: docs/architecture.md:497,510-513 -->

**Lưu trữ để tái lập.** Mỗi lượt quét lưu tệp nén mã nguồn cùng SHA-256, SARIF thô của từng công cụ, nhật ký, cấu hình và
mã băm hồ sơ quét. <!-- nguồn: docs/architecture.md:166-168 --> Phần lớn bảng ở Chương 3 được tính từ báo cáo và SARIF do
ứng dụng xuất, bằng script không cần công cụ quét. Ngoại lệ: H3-JS, H4-JS và H5-JS chạy bằng một kịch bản chạy riêng
trong ảnh worker, còn bước bằng chứng của cổng 4 và cổng 5 CWE-89 chạy ngoài ứng dụng (mục 3.1.2).

## 2.6. Kết chương

Chương này đã trình bày quy trình bốn bước và nguyên mẫu cài đặt nó, theo trạng thái ngày 30/11/2026. Bốn điểm chính:

1. **Tập ứng viên là hợp kết quả của mọi công cụ**, điều chỉnh so với luồng nối tiếp của đề cương, xuất phát từ số đo
   thí điểm và cần người hướng dẫn chấp thuận, cùng bốn điểm khác nêu ở mục 2.4.1. CodeQL vừa thẩm định vừa là nguồn
   phát hiện.
2. **Gộp theo lời gọi** biến cảnh báo của nhiều công cụ thành một danh sách ứng viên, giữ nguồn gốc của từng cảnh báo.
3. **Gạn chỉ bằng bằng chứng cụ thể**; thiếu bằng chứng, mâu thuẫn hoặc chạy dở thì giữ lại (ngoại lệ hẹp ở mục 2.4.3),
   không cảnh báo nào bị xóa. Phạm vi rà và danh sách tham khảo được đếm riêng, không tính là gạn.
4. **Mở rộng theo nhóm lỗi mà không đổi kết quả của nhóm cũ:** một lượt quét chạy năm nhóm trên chung cơ sở dữ liệu
   CodeQL; hai chế độ của biểu mẫu là `multi-cwe-v0.26` và `multi-cwe-v0.27`.

Giới hạn của thiết kế:

- CWE-78 JavaScript/TypeScript chỉ có quy tắc gạn hẹp G4; bốn luật của dự án thêm mục rà, không bớt cảnh báo sai.
  <!-- nguồn: README.md:205 -->
- Cảnh báo chỉ do luật khớp mẫu báo không bị gạn; lượng này có thể lớn trên mã thực tế.
- CWE-89, CWE-79, CWE-918 chưa có điều kiện gạn; chất lượng phát hiện của chúng là chất lượng của công cụ đã chọn.
- Chế độ rà sâu cần worker có Joern; không có thì G9 không gạn gì.
- Nguyên mẫu chạy cục bộ cho một người dùng; CI chưa chạy trên nhánh đề án (0 lượt). <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:336 -->

Chương 3 đánh giá quy trình theo hai yêu cầu R1 và R2, so với từng công cụ trên cùng phiên bản mã và cùng đơn vị đếm.
