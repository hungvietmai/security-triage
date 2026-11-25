# CHƯƠNG 2: THIẾT KẾ VÀ XÂY DỰNG QUY TRÌNH PHÂN TÍCH NHIỀU BƯỚC VÀ CHUẨN HÓA KẾT QUẢ

> **Ghi chú cho người viết (không thuộc nội dung đề án).** Văn bản ngày 2026-11-14, theo đúng
> đề mục của đề cương; cập nhật ngày 2026-11-17 cho phần mở rộng sang năm nhóm lỗi (mục 2.2, 2.4.2,
> 2.6), theo mã ở commit `aa53444`. Căn cứ mã nguồn và số liệu của CWE-78 nằm ở
> [chapter-2-notes.md](chapter-2-notes.md); của phần mở rộng ở
> [docs/architecture.md §3.1](../architecture.md) và [plans/multi-cwe.md](../plans/multi-cwe.md); số
> liệu đánh giá nằm ở Chương 3. Mục 2.2 và 2.4.1 giải trình điểm điều chỉnh so với đề cương; điểm
> này cần người hướng dẫn chấp thuận.

Chương này mô tả bài toán, các mục tiêu thiết kế, quy trình bốn bước mà đề án xây dựng và nguyên
mẫu cài đặt quy trình đó. Quy trình gồm: phát hiện rộng, chuẩn hóa và gộp cảnh báo trùng, thẩm
định và gạn cảnh báo sai, báo cáo trước–sau.

## 2.1. Mô tả bài toán và mục tiêu thiết kế

### 2.1.1. Bài toán giảm cảnh báo sai trong phân tích mã nguồn

**Đầu vào** là một phiên bản cố định của mã nguồn (một package npm theo đúng phiên bản, hoặc một
commit của kho GitHub) viết bằng Python hoặc JavaScript/TypeScript.

**Đầu ra** là danh sách các vị trí nghi có lỗ hổng thuộc nhóm lỗi mục tiêu, được sắp theo thứ tự
rà soát, kèm bằng chứng cho từng vị trí.

**Khó khăn** nằm ở ba điểm đã phân tích trong Chương 1:

1. Mỗi công cụ bỏ sót một phần lỗi thật, nên chỉ dùng một công cụ là chấp nhận trước phần bỏ sót
   của công cụ đó.
2. Dùng nhiều công cụ thì số cảnh báo tăng, cùng một lời gọi bị báo nhiều lần ở các vị trí hơi
   khác nhau, và phần lớn cảnh báo thêm vào đến từ luật khớp mẫu có tỷ lệ sai cao.
3. Loại bớt cảnh báo luôn có nguy cơ loại nhầm lỗi thật; nguy cơ này phải được kiểm soát bằng
   thiết kế và đo được bằng số liệu.

**Nhóm lỗi.**

- **Kịch bản chính:** chèn lệnh hệ điều hành (CWE-78), trên cả hai ngôn ngữ.
- **Minh họa bổ sung cho bước thẩm định:** duyệt đường dẫn (CWE-22), trên Python. Từ
  `multi-cwe-v0.8`, CWE-22 có cả JavaScript/TypeScript, chỉ phát hiện và giữ; hồ sơ thử nghiệm `multi-cwe-v0.9`
  thêm quy tắc gạn G6 cho CWE-22 JavaScript/TypeScript (mục 2.4.2).
- **Mốc trình diễn khả năng mở rộng** (mục 2.4.2): cùng quy trình được mở rộng thêm ba nhóm. Nhóm
  này chạy chung trong một lượt quét qua profile ghép `multi-cwe-v0.6`.
  - CWE-89: SQL injection;
  - CWE-79: cross-site scripting;
  - CWE-918: server-side request forgery.
  Hệ thống bao phủ năm mã CWE: 78, 22, 89, 79, 918. Hồ sơ thử nghiệm `multi-cwe-v0.9` là lựa chọn
  chính; nó giữ năm nhóm, cho CWE-22 một thành viên cho mỗi ngôn ngữ và thêm quy tắc gạn G6 cho CWE-22
  JavaScript/TypeScript; `multi-cwe-v0.8` là cùng lượt quét không có G6. Hồ sơ `multi-cwe-v0.7`, phiên
  bản đã đo trên tập giữ lại, từng tách CWE-22 thành hai mục theo ngôn ngữ (mục 2.4.2).

### 2.1.2. Mục tiêu của quy trình đề xuất

Quy trình có hai mục tiêu, xếp theo thứ tự ưu tiên:

1. **Phát hiện được nhiều lỗi thật nhất** trong phạm vi đánh giá.
2. **Giảm số cảnh báo sai người rà phải đọc, đồng thời đo được số cảnh báo đúng bị mất** do bước
   gạn.

Thứ tự này có chủ ý: một lỗi thật bị loại khỏi danh sách gây hại nhiều hơn một cảnh báo sai còn
sót lại. Từ hai mục tiêu và năm nguyên tắc ở mục 1.2.2, đề án đặt ba ràng buộc thiết kế:

- **R1 — Không xóa.** Không bước nào xóa cảnh báo. Cảnh báo bị gạn chuyển sang một danh sách
  riêng, xem lại được cùng cảnh báo gốc, quy tắc đã áp dụng và bằng chứng.
- **R2 — Bảo thủ.** Chỉ gạn khi có bằng chứng cụ thể về chính vị trí đó. Thiếu bằng chứng, bằng
  chứng mâu thuẫn hoặc công cụ chạy dở thì giữ lại.
- **R3 — Tái lập.** Mọi công cụ, luật, truy vấn và cấu hình được cố định phiên bản và mã băm;
  mỗi lượt quét lưu lại đầu ra thô của công cụ.

## 2.2. Thiết kế tổng thể quy trình phân tích nhiều bước

**Quy trình.**

```
Mã nguồn (một phiên bản cố định, có SHA-256)
   │
   ▼
[1] Phát hiện rộng       Semgrep, Bandit (Python), ESLint + eslint-plugin-security (JS/TS), CodeQL
   │                     → cảnh báo thô, mỗi công cụ một tệp SARIF
   ▼
[2] Chuẩn hóa và gộp     SARIF → cảnh báo chuẩn hóa → đơn vị (lời gọi + vai trò đối số)
   │                     → ứng viên rà soát (mỗi lời gọi một mục)
   ▼
[3] Thẩm định và gạn     xếp ưu tiên P1–P4/U; bằng chứng của Semgrep, CodeQL và Bandit
   │                     → danh sách rà chính / danh sách đã gạn
   ▼
[4] Báo cáo trước–sau    số liệu từng bước, đóng góp từng công cụ, thời gian, SARIF hợp nhất
```

**Điều chỉnh so với đề cương.** Đề cương mô tả luồng nối tiếp: Semgrep và công cụ bổ trợ quét
nhanh để tạo danh sách cảnh báo ban đầu, sau đó CodeQL thẩm định "tại các vị trí đã được cảnh
báo". Thí điểm trên 20 vị trí chèn lệnh của OWASP BenchmarkPython (13 lỗi thật, 7 an toàn) cho
thấy luồng này có một giới hạn không khắc phục được ở bước sau:

| Nhóm vị trí | Lỗi thật | An toàn |
|---|---:|---:|
| Chỉ Semgrep báo | 0 | 5 |
| Chỉ CodeQL báo | 4 | 0 |
| Cả hai báo | 7 | 2 |
| Không công cụ nào trong hai công cụ báo | 2 | — |

Bốn lỗi thật chỉ CodeQL báo sẽ không bao giờ tới bước thẩm định nếu CodeQL chỉ xem những vị trí
Semgrep đã báo. Luồng nối tiếp vì thế chỉ đạt tối đa 7 trên 13 lỗi thật, kể cả khi bước thẩm
định hoàn hảo, thấp hơn CodeQL chạy riêng (11 trên 13). Điều này trái với mục tiêu thứ nhất.

Đề án vì vậy điều chỉnh một điểm: **tập ứng viên là hợp kết quả của mọi công cụ trên cùng phiên
bản mã**, thay vì chỉ là kết quả quét nhanh. Các thành phần khác của đề cương được giữ nguyên:

| Thành phần của đề cương | Trong quy trình đã xây dựng |
|---|---|
| Semgrep quét nhanh | Giữ nguyên; là một nguồn ứng viên |
| Công cụ bổ trợ theo ngôn ngữ (Bandit, eslint-plugin-security) | Giữ nguyên; là nguồn ứng viên |
| CodeQL thẩm định sâu có trọng tâm | Giữ: truy vấn bằng chứng chỉ xét các cảnh báo đã có. Thêm: kết quả truy vấn mặc định của CodeQL cũng là nguồn ứng viên |
| Chuẩn hóa theo SARIF, báo cáo trước và sau thẩm định | Giữ nguyên |

Tên đề tài vẫn mô tả đúng quy trình: kết hợp Semgrep và CodeQL để sàng lọc và thẩm định cảnh báo.
Phần thay đổi là thứ tự phối hợp. Việc bổ sung nguồn ứng viên được quyết định bằng số đo: đóng
góp riêng của từng công cụ được báo cáo ở mỗi lượt quét (mục 2.5) và ở Chương 3.

**Nguyên mẫu.** Quy trình được cài đặt thành một ứng dụng web chạy bằng Docker Compose:

| Thành phần | Vai trò |
|---|---|
| Giao diện (React, TypeScript) | Tạo dự án và lượt quét; danh sách rà chính, danh sách đã gạn; chi tiết bằng chứng; báo cáo trước–sau |
| API (FastAPI) | Nhận yêu cầu, ghi trạng thái, trả kết quả và báo cáo |
| Worker (Celery) | Tải mã nguồn, chạy bốn công cụ theo phiên bản đã ghim, gộp, thẩm định |
| PostgreSQL | Cảnh báo chuẩn hóa, đơn vị, ứng viên, kết quả thẩm định, nguồn gốc |
| Kho đối tượng (S3) | Tệp nén mã nguồn, SARIF thô, nhật ký |

Một lượt quét đi qua các bước: tải và kiểm tra mã băm của mã nguồn; kiểm tra phiên bản công cụ;
chạy các công cụ phát hiện; chuẩn hóa và gộp; chạy các bước bằng chứng; thẩm định; lưu kết quả.
Mã được quét **không bao giờ được thực thi** và phụ thuộc của nó không được cài đặt.

**Hồ sơ quét (scan profile).** Mỗi nhóm lỗi có một hồ sơ liệt kê công cụ, luật, truy vấn, tệp cấu
hình và mã băm SHA-256 của từng tệp. Worker từ chối chạy khi phiên bản công cụ hoặc mã băm không
khớp.

- **Kết quả đánh giá chính** của đề án dùng hai hồ sơ đơn:
  - `command-injection-v0.2` cho CWE-78, rồi `command-injection-v0.3` (sửa đối sánh JavaScript, thêm
    quy tắc G4); hồ sơ thử nghiệm `command-injection-v0.4` thêm quy tắc G5 cho JavaScript/TypeScript
    (mục 2.4.3), được đo riêng ở Chương 3;
  - `path-traversal-v0.2` cho CWE-22.
- **Hồ sơ ghép** (`multi-cwe-v0.1` đến `multi-cwe-v0.10`) không có luật hay chính sách riêng. Nó ghim
  theo mã băm hồ sơ của các thành viên, mỗi thành viên ứng với một **nhóm phân tích** (mục 2.4.2).

## 2.3. Thiết kế bước sinh cảnh báo ban đầu

### 2.3.1. Sàng lọc nhanh bằng Semgrep

Semgrep 1.178.0 chạy bốn luật cộng đồng cho mỗi ngôn ngữ, gồm cả luật khớp mẫu (ví dụ lời gọi
`subprocess` có `shell=True`) lẫn luật vết bẩn trong một hàm. Luật được sao chép vào kho của đề
án và ghim mã băm, không tải từ mạng lúc quét. Đầu ra là một tệp SARIF.

Ngữ nghĩa của từng luật được khai báo riêng: luật thuộc loại khẳng định luồng dữ liệu hay loại rà
soát theo hình thức, loại nguồn dữ liệu mà luật mô hình hóa. Bước thẩm định dùng khai báo này để
phân biệt "công cụ khẳng định có luồng dữ liệu tới lệnh" với "công cụ chỉ thấy một lời gọi có
hình thức nguy hiểm".

### 2.3.2. Sinh thêm cảnh báo bằng công cụ bổ trợ theo ngôn ngữ

| Công cụ | Phiên bản | Ngôn ngữ | Luật được bật |
|---|---|---|---|
| Bandit | 1.9.4 | Python | `B602`–`B607`, `B609`: các kiểm tra chèn lệnh tại vị trí lời gọi |
| ESLint + eslint-plugin-security | 10.15.0 + 4.2.1 | JavaScript/TypeScript | `security/detect-child-process` |

Kiểm tra `B404` của Bandit (dòng `import subprocess`) bị loại vì nó không chỉ vào một lời gọi
thực thi lệnh nên không gộp được với cảnh báo của công cụ khác.

**An toàn khi quét mã không tin cậy.** Cả hai công cụ mặc định đọc cấu hình và chú thích nằm
trong chính mã được quét, tức là mã được quét có thể tự tắt luật. Đề án đã kiểm chứng điều này
với tệp `.bandit`. Cách xử lý:

- Bandit chạy với tệp cấu hình đã ghim (`--ini`) và bỏ qua chú thích `# nosec`
  (`--ignore-nosec`);
- ESLint chạy với tệp cấu hình và bộ định dạng theo đường dẫn tuyệt đối bên ngoài mã được quét,
  và tắt chú thích `eslint-disable`;
- tệp mà ESLint không phân tích cú pháp được khiến bước ESLint ở trạng thái "chạy dở", không
  phải "không có cảnh báo"; tương tự, tệp Python mà bộ định vị lời gọi không phân tích được
  khiến lượt quét của ngôn ngữ đó ở trạng thái "chạy dở".

### 2.3.3. Tổng hợp và sàng lọc tập nghi vấn ban đầu

Bước này biến các tệp SARIF rời rạc thành một danh sách mà người rà đọc được, qua bốn việc.

**(1) Chuẩn hóa.** Mỗi kết quả SARIF trở thành một cảnh báo chuẩn hóa gồm công cụ, luật, tệp,
vùng mã, thông điệp, đường đi của dữ liệu nếu có, và nguyên bản kết quả gốc. Tệp SARIF sai định
dạng làm lượt quét thất bại; nó không được hiểu là "không có cảnh báo".

**(2) Gộp thành đơn vị.** Các công cụ chỉ vào những vị trí khác nhau cho cùng một vấn đề: CodeQL
chỉ vào đối số lệnh, Bandit và ESLint chỉ vào cả lời gọi, luật vết bẩn của Semgrep chỉ vào biểu
thức đích. Để gộp, một bộ định vị dùng AST tìm mọi lời gọi thực thi lệnh trong mã (các hàm của
`subprocess`, `os.system`, `child_process`...). Mỗi cảnh báo được ghép vào một lời gọi theo một
trong ba căn cứ, và căn cứ được lưu lại:

| Căn cứ | Ý nghĩa |
|---|---|
| Liên kết tường minh | Công cụ chỉ thẳng tới vị trí lệnh của lời gọi |
| Chứa trong | Vùng mã của cảnh báo nằm trong vùng mã của lời gọi |
| Trùng vùng | Vùng mã của cảnh báo trùng đúng vùng mã của lời gọi |

Khóa của một **đơn vị** gồm phiên bản mã, tệp, vùng mã của lời gọi và vai trò của đối số (lệnh
shell, tên chương trình, danh sách tham số).

**Bộ định vị lời gọi JavaScript và phạm vi tệp (phiên bản 0.3).** Việc gộp chỉ làm được khi lời
gọi đã được định vị. Dữ liệu chưa từng xem cho thấy hai nguyên nhân khiến cảnh báo đúng dòng lỗi
vẫn không có lời gọi để gộp vào, và cả hai đều nằm ở khâu định vị chứ không ở khâu đối sánh:

- *Phạm vi tệp không thống nhất giữa các công cụ.* Semgrep, công cụ chạy luật định vị, mặc định
  bỏ qua các thư mục như `build/`, `dist/`, `test/`, trong khi CodeQL và ESLint vẫn quét chúng.
  Ngoài ra một tệp `.semgrepignore` nằm trong mã bị quét có thể làm Semgrep bỏ qua tệp tùy ý.
  Từ phiên bản 0.3, worker tự ghi tệp này (chỉ bỏ `node_modules/`) và xóa mọi tệp cùng tên
  trong bản giải nén, nên mã bị quét không còn quyết định được phạm vi.
- *Luật định vị thiếu các cách khai báo thường gặp.* Bộ định vị v1 giữ mọi luật của v0 và thêm
  bí danh hai bước (`var exec = cp.exec`), destructuring, hàm đã `promisify`, `require` nội
  tuyến và tiền tố `node:`. Một tên chỉ được coi là lời gọi thực thi lệnh khi nó được buộc vào
  module `child_process` trong cùng tệp; `db.exec(sql)` hay `regex.exec(text)` không được định
  vị.

Ba căn cứ ghép không đổi. Cảnh báo vẫn thiếu căn cứ thì được giữ riêng, ví dụ cảnh báo của
CodeQL nêu cùng lúc nhiều lời gọi dùng chung một chuỗi lệnh, hay cảnh báo của ESLint đặt ở dòng
nhập module.

**(3) Gộp thành ứng viên rà soát.** Các đơn vị thuộc cùng một lời gọi tạo thành một **ứng viên**,
vì người rà xem một lời gọi một lần. Ứng viên là đơn vị đếm của mọi bảng CWE-78 trong đề án. Các
nhóm chỉ phát hiện và giữ (mục 2.4.2) đếm theo **mục rà**: mỗi vị trí được báo một mục, hoặc một lời
gọi SQL một mục khi có gộp.

**(4) Giữ riêng ca chưa chắc chắn.** Cảnh báo không ghép được vào lời gọi nào, cảnh báo có vai
trò đối số chưa xác định, và cảnh báo trên dòng có ký tự ngoài ASCII (không so được cột một cách
tin cậy) không bị ép ghép. Chúng thành ứng viên riêng và được đánh dấu.

**Xếp ưu tiên.** Mỗi đơn vị được xếp vào một mức rà soát theo một danh sách quyết định có thứ tự;
quy tắc đầu tiên khớp sẽ quyết định:

| Mức | Tình huống điển hình |
|---|---|
| P1 | Có đường đi hợp lệ của dữ liệu tới đối số lệnh do CodeQL báo, thường cùng ít nhất một công cụ quét nhanh |
| P2 | CodeQL báo nhưng chưa có đường đi hợp lệ tới đối số lệnh, hoặc ngữ nghĩa shell của lời gọi chưa rõ |
| U | Cảnh báo không gộp được vào lời gọi nào: cần người xem |
| P3 | Chỉ công cụ khớp mẫu báo |
| P4 | Toàn bộ lệnh là chuỗi hằng |

Mức ưu tiên là **thứ tự rà soát**, không phải nhãn đúng/sai, và không mức nào ẩn cảnh báo. Trong
đề án, "hạ ưu tiên" nghĩa là xếp ở P3 hoặc P4 nhưng vẫn nằm trong danh sách rà chính; "gạn" nghĩa
là chuyển sang danh sách riêng (mục 2.4). Hai khái niệm được đếm tách biệt trong mọi báo cáo.

## 2.4. Thiết kế bước thẩm định sâu bằng CodeQL

### 2.4.1. Nguyên tắc thẩm định có trọng tâm

"Có trọng tâm" trong đề án có nghĩa: bước thẩm định chỉ xét các ứng viên đã có, và với mỗi ứng
viên chỉ tìm bằng chứng cho một câu hỏi: *luồng dữ liệu mà công cụ khẳng định có thật sự tới được
lệnh không*. Nó không tìm thêm lỗi mới.

**Cách tạo bằng chứng bằng CodeQL.** Với mỗi truy vấn mặc định, đề án viết một cặp truy vấn:

- *truy vấn đối chứng*: phát biểu lại truy vấn mặc định trong gói truy vấn của đề án;
- *truy vấn có bằng chứng*: truy vấn đối chứng cộng thêm các rào chắn mô tả tình huống an toàn.

Cả hai chạy trên chính cơ sở dữ liệu mà bước phát hiện đã tạo, nên không phải trích xuất lại. Một
cảnh báo mà truy vấn đối chứng báo đúng vị trí nhưng truy vấn có bằng chứng không còn báo là cảnh
báo **có bằng chứng bác bỏ**. Truy vấn đối chứng là điều kiện bắt buộc: nếu nó không báo đúng vị
trí của cảnh báo gốc thì không đối chiếu được, và cảnh báo được giữ.

**Lớp bằng chứng bằng công cụ mã nguồn mở.** Bộ máy CodeQL CLI không phải mã nguồn mở. Để bước
gạn không phụ thuộc hoàn toàn vào nó, đề án thêm một lớp bằng chứng độc lập dùng Semgrep CE. Bốn
phương án đã được thử trên dữ liệu phát triển trước khi chọn; kết quả thử nằm ở Chương 3. Gói
luật được chọn gồm ba luật:

| Luật | Báo gì |
|---|---|
| Đối chứng | Đối số lệnh nhận dữ liệu từ yêu cầu web, tham số hàm, tham số dòng lệnh, biến môi trường hoặc `input()` |
| Bằng chứng | Như trên, trừ các luồng đi qua một phép gán nằm trong nhánh không bao giờ chạy |
| Phép gán chết | Vế phải của từng phép gán như vậy |

Một nhánh "không bao giờ chạy" khi điều kiện của nó là một phép so sánh số nguyên mà Semgrep rút
gọn được thành hằng. Ví dụ:

```python
def handler(request):
    param = request.args["x"]
    if 7 * 42 - 86 > 200:      # luôn đúng
        cmd = "echo safe"
    else:
        cmd = param            # phép gán chết: không bao giờ chạy
    subprocess.run(cmd, shell=True)
```

Công cụ phân tích luồng dữ liệu không đánh giá điều kiện sẽ báo `param` chảy tới `cmd`. Luật
bằng chứng chỉ ra rằng luồng đó chỉ đi qua phép gán chết.

### 2.4.2. Tổ chức thẩm định theo nhóm lỗi ưu tiên

| Nhóm lỗi | Ngôn ngữ | Nguồn bằng chứng | Tình huống an toàn được mô tả |
|---|---|---|---|
| CWE-78 | Python | Semgrep CE (gói luật nhánh chết) | Nhánh có điều kiện số nguyên hằng không bao giờ chạy |
| CWE-78 | Python | CodeQL (gói bằng chứng v0.2) | Nhánh điều kiện hằng; đọc phần tử hằng của tập hợp; đoạn đường dẫn bị định tuyến cố định |
| CWE-78 | Python | Bandit cùng chứng minh của hệ thống | Toàn bộ lệnh là chuỗi hằng |
| CWE-22 | Python | CodeQL (gói bằng chứng v0.2) | Các kiểm tra đường dẫn làm luồng không còn khai thác được |
| CWE-78 | JavaScript/TypeScript | Semgrep CE (luật lệnh hằng, từ phiên bản 0.3) | Chuỗi lệnh của lời gọi `exec` hoặc `execSync` là hằng lúc biên dịch |
| CWE-78 | JavaScript/TypeScript | CodeQL (gói bằng chứng js-0.1, hồ sơ thử nghiệm `command-injection-v0.4`) | Mọi phần của chuỗi lệnh của lời gọi `exec` hoặc `execSync` là hằng hoặc giá trị số, kể cả khi đi qua biến, hàm cục bộ chỉ được gọi trong tệp và các phép duyệt mảng |
| CWE-22 | JavaScript/TypeScript | CodeQL (gói `path-traversal-evidence-js-v0.1`, hồ sơ thử nghiệm `multi-cwe-v0.9`) | Toàn bộ giá trị đường dẫn ở cảnh báo chỉ gồm hằng, số, thư mục do tiến trình hay người vận hành chọn, tên ngẫu nhiên và vị trí mà cấu hình multer đã được chứng minh đặt cho tệp tải lên; mọi nguồn CodeQL báo tới đó là tệp tải lên |
| CWE-1471 | JavaScript/TypeScript | CodeQL (truy vấn `st/cwe-1471-js/interpretation-pair` của gói `parser-differential-js-v0.1`, hồ sơ thử nghiệm `multi-cwe-v0.10`), rồi phép đối chiếu trong backend | Một bước kiểm tra và mọi bộ đọc body của cùng package diễn giải giá trị `Content-Type` như nhau trên 22 giá trị thử cho mỗi loại media (ngữ pháp `media-type` của RFC 9110) | Quy tắc G7 |

Mỗi gói bằng chứng là một phiên bản cố định, có mã băm trong hồ sơ quét. Thay đổi một rào chắn
đòi hỏi một phiên bản gói và một hồ sơ mới. Với JavaScript/TypeScript, đề án có bằng chứng lệnh
hằng (G4) và, trong hồ sơ thử nghiệm `command-injection-v0.4`, bằng chứng CodeQL về cách dựng chuỗi
lệnh (G5).

Hai gói CodeQL khác nhau về cách đọc kết quả. Gói Python (G1) có truy vấn bằng chứng là truy vấn mặc
định thêm rào chắn: truy vấn đó **không còn báo** luồng thì luồng bị bác bỏ. Gói JavaScript (G5) có
truy vấn bằng chứng chỉ báo lời gọi mà nó **chứng minh được** an toàn; truy vấn đối chứng báo mọi lời
gọi gói xét tới. Phép chứng minh đóng khi không chắc: giá trị nào gói không giải thích được (kết quả
lời gọi hàm, đọc thuộc tính, biến toàn cục, tham số của hàm có thể được gọi từ nơi khác) đều coi là
có thể chứa dữ liệu vào. Gói bỏ cuộc trên cả database khi mã được quét thay một đối tượng dựng sẵn mà
phép chứng minh dựa vào (`Math`, `Number`, `String.prototype`, `Array.prototype`…), và trên cả tệp
khi tệp có `eval` trực tiếp hoặc `with`. Gói chưa xét giá trị đã được kiểm tra hay trích dẫn, nên
không thay được một phép phân tích luồng dữ liệu đầy đủ; đây là giới hạn được nêu lại ở mục 2.6 và
Chương 3.

Gói CWE-22 cho JavaScript/TypeScript (G6, hồ sơ thử nghiệm `multi-cwe-v0.9`) dùng lại khung của G5: một
truy vấn đối chứng (mọi vị trí `js/path-injection` báo, kèm lời gọi chứa vị trí đó) và một truy vấn bằng
chứng báo vị trí mà nó chứng minh được; phép chứng minh là bản chép của gói G5, thêm các lá riêng của đường
dẫn. Phần phải thiết kế riêng là điều kiện về thư viện tải tệp: vị trí multer đặt cho tệp chỉ được coi là
do máy chủ chọn khi **mọi** cấu hình multer trong database có thư mục cố định và tên tệp một đoạn có phần
neo, không có middleware tải lên khác, và tên tệp thô của máy khách chỉ được nhận khi phiên bản multer khai
báo dùng busboy 1.x (busboy cũ giữ `\` sau `/`, là dấu phân cách trên Windows). G6 gạn hai đối số của một
lời gọi cùng nhau, nên bằng chứng cho đối số này không bao giờ được dùng cho đối số kia.

**Đối chiếu hai bước đọc cùng một đầu vào (CWE-1471, thí điểm).** Một lỗi parser differential không có luồng từ nguồn
tới sink: hai bước của cùng gói đọc cùng một giá trị và diễn giải nó khác nhau. Hồ sơ thử nghiệm `multi-cwe-v0.10` tách
việc này thành hai phần:

- **Tìm hai bước:** truy vấn của đề án tìm các `if` quyết định trên giá trị `Content-Type` của request, phân vai *bước
  kiểm tra* (bỏ qua kiểm tra, hoặc chỉ từ chối, với loại media nó nhận ra) và *bộ đọc* (đọc body khi nhận ra), rồi
  ghép chúng theo package và loại media.
- **Đối chiếu:** quy tắc G7 đánh giá hai điều kiện trên tập giá trị thử sinh từ ngữ pháp `media-type`. Mục được giữ khi
  có giá trị bước kiểm tra bỏ qua mà bộ đọc vẫn nhận, kèm hai vị trí và giá trị đó; mục bị gạn khi hai bước nhất quán
  trên mọi giá trị thử.

Chỉ phần đối chiếu mới tạo ra bằng chứng cho từng mục. Truy vấn chỉ nói hai bước cùng đọc một đầu vào.

**Mở rộng sang năm nhóm lỗi trong một lượt quét.** Hồ sơ ghép `multi-cwe-v0.6` chạy năm nhóm trên
cùng một phiên bản mã, mỗi nhóm do đúng một hồ sơ thành viên xử lý:

1. **Chạy công cụ một lần.**
   - Công cụ phát hiện và CodeQL của thành viên đứng đầu (CWE-78) chạy như ở hồ sơ đơn, tạo **một**
     cơ sở dữ liệu CodeQL cho mỗi ngôn ngữ.
   - Truy vấn của mỗi nhóm khác chạy trên chính cơ sở dữ liệu đó, trong một lượt riêng có tên, ví dụ
     `codeql-ssrf`. Mỗi lượt có SARIF, nhật ký và trạng thái riêng.
2. **Phân loại.** Mỗi cảnh báo giữ nhãn CWE gốc của công cụ và được gán vào đúng một nhóm phân tích
   theo lượt đã sinh ra nó.
3. **Định tuyến trước khi gộp.** Cảnh báo của nhóm nào chỉ vào bộ gộp và bộ thẩm định của thành viên
   nhóm đó. Với cùng phiên bản mã, kết quả của một nhóm bằng kết quả quét riêng hồ sơ thành viên.
4. **Không cảnh báo nào nằm ngoài một mục rà.** Cảnh báo không xác định được nhóm, hoặc thuộc nhóm
   chạy dở, vẫn thành mục ở mức U trong danh sách rà và không bao giờ bị gạn.
5. **Không có điều kiện gạn dùng chung.** Quy tắc G1–G4 thuộc CWE-78, gói bằng chứng v0.2 thuộc CWE-22
   Python, G6 thuộc CWE-22 JavaScript/TypeScript, G7 thuộc CWE-1471 (thí điểm); hồ sơ ghép không thêm hay nới
   điều kiện nào.
6. **Lỗi được cô lập.** Một lượt của một nhóm thất bại, chạy dở hay quá giới hạn thời gian chỉ ảnh hưởng
   nhóm đó ở ngôn ngữ đó; SARIF vẫn giữ mọi cảnh báo đã thu được.

| Nhóm (hồ sơ thành viên) | Ngôn ngữ | Phát hiện | Chuẩn hóa và gộp | Thẩm định và gạn |
|---|---|---|---|---|
| CWE-78 (`command-injection-v0.3`) | Python, JS/TS | Semgrep, Bandit, ESLint + eslint-plugin-security, CodeQL | Theo lời gọi và vai trò đối số | G1–G4 (mục 2.4.3) |
| CWE-22, Python (`path-traversal-v0.2`) | Python | CodeQL | Mỗi vị trí một đơn vị | Gói bằng chứng an toàn CodeQL v0.2 |
| CWE-22, JS/TS (`path-traversal-js-v0.2`, từ `multi-cwe-v0.8`) | JS/TS | CodeQL: `js/path-injection`, `js/zipslip` | Mỗi vị trí một đơn vị | Không: phát hiện và giữ (dữ liệu phát triển không cho dạng cảnh báo sai nào đủ căn cứ, mục 3.3.6) |
| CWE-22, JS/TS (`path-traversal-js-v0.3`, hồ sơ thử nghiệm `multi-cwe-v0.9`) | JS/TS | Như trên | Mỗi vị trí một đơn vị | Quy tắc G6: gói bằng chứng CodeQL `path-traversal-evidence-js-v0.1` chạy trên cùng database; chỉ gạn khi toàn bộ đường dẫn được chứng minh do máy chủ chọn (mục 3.3.7) |
| CWE-1471, JS/TS (`parser-differential-js-v0.1`, hồ sơ thử nghiệm `multi-cwe-v0.10`) | JS/TS | CodeQL: truy vấn của đề án ghép bước kiểm tra với bộ đọc cùng đọc `Content-Type` | Mỗi bước kiểm tra một đơn vị | Quy tắc G7: gạn khi hai bước nhất quán trên mọi giá trị thử; giữ kèm giá trị chứng minh khi chúng khác nhau (mục 3.3.8) |
| CWE-89 (`sql-injection-v0.3`) | Python, JS/TS | Semgrep (37 tệp luật cộng đồng), Bandit B608/B610/B611 (Python), CodeQL | Gộp các công cụ trong cùng một lời gọi thực thi SQL của Python; nối cảnh báo Bandit B608 ở câu dựng truy vấn với lời gọi chạy nó | Không: phát hiện và giữ |
| CWE-79 (`cross-site-scripting-v0.1`) | JS/TS | CodeQL, 7 truy vấn `Security/CWE-079/` | Mỗi vị trí một đơn vị | Không: phát hiện và giữ |
| CWE-918 (`ssrf-v0.1`) | Python, JS/TS | CodeQL: `py/full-ssrf`, `py/partial-ssrf`, `js/request-forgery` | Mỗi vị trí một đơn vị | Không: phát hiện và giữ |

- **Chọn truy vấn theo nội dung kiểm tra, không theo nhãn CWE.** Ví dụ,
  `js/client-side-request-forgery` cũng mang nhãn CWE-918 nhưng kiểm yêu cầu do trình duyệt gửi, nên
  không thuộc nhóm CWE-918.
- **Một nhóm CWE-22, mỗi ngôn ngữ một thành viên** (`multi-cwe-v0.8`, cách ghép
  `family-composition-v0.2`):
  - Mỗi cặp nhóm × ngôn ngữ có đúng một thành viên; phạm vi ngôn ngữ của thành viên là các ngôn ngữ
    có cấu hình trong manifest. Hai thành viên của một nhóm có chung một ngôn ngữ là lỗi cấu hình: hồ
    sơ bị từ chối khi nạp, kèm tên nhóm, ngôn ngữ và hai profile.
  - Python: `path-traversal-v0.2`, gói bằng chứng an toàn so truy vấn gốc với truy vấn có rào chắn.
    Cơ chế này viết cho thư viện Python, nên không dùng cho JavaScript.
  - JavaScript/TypeScript: `path-traversal-js-v0.2`, hai truy vấn chuẩn của CodeQL, mọi cảnh báo ở danh
    sách rà.
  - Trong một lượt ngôn ngữ, nhóm vẫn chỉ có một thành viên, nên định tuyến, gộp và thẩm định như mục
    trên. Chính sách gạn là của thành viên đã xử lý cảnh báo; thành viên JavaScript không dùng điều kiện
    gạn của thành viên Python.
  - Báo cáo hiện CWE-22 một lần, với trạng thái, profile thành viên và số đơn vị theo từng ngôn ngữ.
    Mỗi ứng viên mang ngôn ngữ và profile thành viên. Mỗi cảnh báo dẫn về lượt chạy của ngôn ngữ đó
    (`codeql-path-traversal`) và SARIF gốc của lượt.
- **`multi-cwe-v0.7`, phiên bản đã đo**, đặt cùng hai truy vấn JavaScript vào một nhóm riêng
  (`path-traversal-js`, thành viên `path-traversal-js-v0.1`), vì khi đó mỗi nhóm chỉ nhận một thành viên.
  Phép đo trên tập giữ lại dùng phiên bản này; nó được giữ nguyên để tra cứu và tái lập.
- **Nhóm "phát hiện và giữ"** không có bước gạn, vì chưa có bằng chứng nào được kiểm chứng cho nhóm
  đó. Mọi cảnh báo của nhóm vào danh sách rà chính ở mức U, với trạng thái bằng chứng "chưa đủ".
  Bước báo cáo trước–sau vẫn đếm riêng từng nhóm.

### 2.4.3. Tiêu chí quyết định sau thẩm định

Với mỗi ứng viên, bước thẩm định kiểm tra mọi quy tắc gạn. Ứng viên được chuyển sang danh sách
"Đã gạn" khi **ít nhất một** quy tắc thỏa đủ mọi điều kiện của nó; báo cáo ghi lại tất cả các quy
tắc đã thỏa.

| Quy tắc | Nguồn bằng chứng | Điều kiện (phải đủ tất cả) |
|---|---|---|
| G3 — nhánh không bao giờ chạy | Semgrep CE (mã nguồn mở) | (a) Luật đối chứng báo lệnh của ứng viên, luật bằng chứng không báo. (b) Mọi luồng do công cụ khác báo tại lời gọi đều kèm đường đi, và mỗi đường đi có một bước nằm trên dòng của một phép gán chết. (c) Truy vấn bằng chứng của CodeQL, nếu có, không còn báo luồng đó |
| G1 — bằng chứng an toàn của CodeQL | CodeQL | (a) Ứng viên có luồng do truy vấn mặc định báo. (b) Truy vấn đối chứng báo đúng vị trí đó. (c) Truy vấn có bằng chứng không còn báo. (d) Không công cụ nào khác khẳng định luồng dữ liệu tại lời gọi |
| G2 — lệnh là hằng | Bandit cùng chứng minh của hệ thống | (a) Hệ thống chứng minh toàn bộ lệnh là chuỗi hằng. (b) Bandit xếp lời gọi ở mức dành cho lệnh hằng. (c) Không công cụ nào khẳng định luồng dữ liệu |
| G4 — lệnh hằng trên JavaScript/TypeScript (phiên bản 0.3) | Semgrep CE (mã nguồn mở) | (a) Lời gọi là `exec` hoặc `execSync` của `child_process`, tức nhận toàn bộ lệnh trong một chuỗi. (b) Luật bằng chứng báo đúng vùng mã của lời gọi đó là có chuỗi lệnh hằng, kể cả khi lệnh đi qua biến. (c) Không công cụ nào khẳng định luồng dữ liệu tới lệnh |
| G5 — lệnh chỉ gồm hằng và số trên JavaScript/TypeScript (hồ sơ thử nghiệm `command-injection-v0.4`) | CodeQL (gói bằng chứng js-0.1) | (a) Lượt quét và bước bằng chứng hoàn tất. (b) Lời gọi là `exec`, `execSync` hoặc `util.promisify(exec)`. (c) Truy vấn đối chứng báo đúng vùng mã của lời gọi. (d) Truy vấn có bằng chứng báo đúng vùng đó. (e) Không công cụ nào khẳng định luồng dữ liệu tới lời gọi. (f) Mọi cảnh báo khác tại lời gọi đến từ luật đã biết là chỉ khớp mẫu |
| G6 — đường dẫn CWE-22 do máy chủ chọn trên JavaScript/TypeScript (hồ sơ thử nghiệm `multi-cwe-v0.9`) | CodeQL (gói `path-traversal-evidence-js-v0.1`) | (a) Lượt phát hiện và lượt bằng chứng của nhóm hoàn tất. (b) Mọi cảnh báo của đơn vị là `js/path-injection`. (c) Truy vấn đối chứng báo đúng vùng của đơn vị, kèm lời gọi chứa nó. (d) Truy vấn bằng chứng báo đúng vùng đó. (e) Mọi vị trí khác mà truy vấn đối chứng báo trong cùng lời gọi cũng thỏa (b)–(d) |
| G7 — hai bước diễn giải `Content-Type` như nhau (CWE-1471, hồ sơ thử nghiệm `multi-cwe-v0.10`) | CodeQL (gói `parser-differential-js-v0.1`) và phép đối chiếu của backend | (a) Lượt của nhóm hoàn tất. (b) Cảnh báo là kết quả của truy vấn ghép cặp và đọc được mô tả hai bước. (c) Mọi giá trị thử đánh giá được, và không có giá trị nào bước kiểm tra không nhận ra trong khi một bộ đọc vẫn nhận |

Điều kiện (b) của G3 nối phép phân tích trong một hàm của Semgrep với khẳng định liên hàm của công
cụ khác: G3 chỉ gạn khi chính đường đi mà công cụ kia đưa ra cũng đi qua nhánh chết.

**Các trường hợp luôn giữ lại.** Mỗi ứng viên được giữ mang một mã lý do hiển thị cho người rà:

| Tình huống | Hệ quả |
|---|---|
| Một công cụ chạy dở hoặc thất bại | Hồ sơ đơn: không gạn ứng viên nào của lượt quét. Hồ sơ ghép: không gạn ứng viên nào của nhóm có công cụ đó; các nhóm khác không đổi |
| Bước bằng chứng không hoàn tất | Giữ |
| Truy vấn có bằng chứng vẫn báo luồng | Giữ |
| Luồng do một truy vấn chưa có bản bằng chứng báo | Giữ |
| Truy vấn đối chứng không báo đúng vị trí | Giữ: không đối chiếu được |
| Công cụ khác vẫn khẳng định luồng (mâu thuẫn) | Giữ |
| Công cụ khác khẳng định luồng mà không kèm đường đi | Giữ: không kiểm tra được |
| G5: truy vấn đối chứng không xét đúng lời gọi đã định vị | Giữ: không đối chiếu được |
| G5: đã chứng minh, nhưng chưa xác định được luật của một cảnh báo khác khẳng định gì | Giữ |
| G6: đơn vị có cảnh báo `js/zipslip`, kết quả đối chứng không nêu lời gọi, hay một đối số khác của cùng lời gọi chưa được chứng minh | Giữ |
| G7: có giá trị bước kiểm tra bỏ qua mà bộ đọc nhận; phép toán hay biểu thức chính quy ngoài mô hình; thông điệp không mô tả một cặp | Giữ, kèm hai vị trí và giá trị chứng minh nếu có |
| Một đường đi được báo không qua nhánh chết | Giữ |
| Chỉ một nguồn nói lệnh là hằng | Giữ, chỉ hạ ưu tiên |
| Không có bằng chứng nào | Giữ |

Việc một công cụ **không báo** một vị trí không xuất hiện trong bảng điều kiện của quy tắc nào:
im lặng không được dùng làm bằng chứng. Hệ quả là các cảnh báo chỉ do luật khớp mẫu báo không bị
gạn dù nhiều khả năng là cảnh báo sai; chúng được xếp ở P3.

**Bản ghi thẩm định.** Mỗi ứng viên lưu: trạng thái (rà soát hay đã gạn), các quy tắc đã thỏa,
lý do giữ nếu được giữ, bằng chứng (vị trí lệnh, vị trí phép gán chết, mã truy vấn), phiên bản
bộ quy tắc, và một câu giải thích cho người rà. Cảnh báo gốc, đơn vị và mức ưu tiên của ứng viên
đã gạn không bị thay đổi.

**Giả định của các quy tắc**, cần được nêu khi dùng kết quả:

- Semgrep CE chỉ phân tích trong một hàm; biến cấp mô-đun được gán đúng một lần được coi là hằng;
  nguồn dữ liệu là một danh sách cố định.
- Đường đi do CodeQL xuất ra là một số đường đi mẫu, không phải mọi đường đi. Một đường đi không
  được xuất và không qua nhánh chết sẽ không được nhìn thấy.
- Các rào chắn của gói bằng chứng CWE-78 được phát triển trên bộ OWASP BenchmarkPython.

**Biến thể thử nghiệm: thẩm định theo từng lý do báo** (hồ sơ `command-injection-v0.7`, Python; sơ đồ và đối chiếu ở kế
hoạch mục 40). Cách xét "ít nhất một quy tắc thỏa" ở trên quyết định cho cả ứng viên. Biến thể này xét từng cảnh báo của
ứng viên như một lý do báo riêng.

- **Trạng thái của mỗi lý do:**
  - bị bác bỏ bằng bằng chứng của một quy tắc có tên;
  - bị bác bỏ theo giả định A1 đã khai báo (môi trường chạy là tin cậy);
  - còn mở;
  - mâu thuẫn với bằng chứng khác;
  - chưa kiểm được vì thiếu dữ liệu.
- **Điều kiện gạn:** ứng viên chỉ rời danh sách rà khi mọi lý do đã bị bác bỏ.
- **Luồng dữ liệu** chỉ bị bác bỏ bằng bằng chứng về luồng (G1, G3).
- **Lý do bắt mẫu** chỉ bị bác bỏ bằng chứng minh lệnh là hằng có hai nguồn:
  - G2;
  - quy tắc **G8**: danh sách đối số của lời gọi `subprocess` gồm toàn chuỗi hằng hay `sys.executable`, do hệ thống chứng
    minh và hai luật bằng chứng của Semgrep CE xác nhận từng phần tử.
- **Chứng minh hằng gặp luồng chưa bị bác bỏ:** đó là mâu thuẫn, và ứng viên được giữ.
- **Truy vết:** sổ lý do có ở chi tiết mục, trên giao diện, và trên mỗi kết quả SARIF xuất ra.

**Sổ lý do cho CWE-22 Python** (hồ sơ thử nghiệm `path-traversal-v0.4`, kế hoạch mục 41). Thẩm định có bằng chứng của
`path-traversal-v0.2` quyết định theo vị trí. Sổ lý do ghi vì sao, theo từng cảnh báo và từng luồng.

- **Luồng:** một cặp (sink, nguồn). Nguồn lấy từ các vị trí liên quan của kết quả CodeQL; CodeQL gộp các nguồn của một
  sink vào một kết quả.
- **Trạng thái của một luồng:**
  - bị bác bỏ khi truy vấn có bằng chứng an toàn không còn báo nó;
  - còn mở khi truy vấn đó vẫn báo, kèm kết quả bằng chứng tương ứng.
- **Điều kiện gạn:** vị trí chỉ bị gạn khi mọi luồng đã bị bác bỏ.
- **Giữ, kèm lý do:**
  - lượt chạy dở;
  - thiếu vùng mã;
  - bằng chứng nêu nguồn mà truy vấn gốc không có;
  - các luồng không tách được, khi truy vấn bằng chứng còn báo vị trí đó. Nếu truy vấn bằng chứng im lặng, `v0.4` gạn
    vị trí (lỗi D6, sửa ở `v0.5` dưới đây).
- **Truy vết:** mỗi mục sổ ghi mã cảnh báo trong SARIF gốc. Khung chi tiết mục mở đúng kết quả đó trong `report.sarif`.
- **Giới hạn:** một luồng là một nút nguồn của CodeQL; với Flask, mọi luồng từ đối tượng `request` gộp làm một.

**Sửa lỗi luồng không gọi tên được** (hồ sơ thử nghiệm `path-traversal-v0.5`, kế hoạch mục 42).

- **Lỗi D6 của `v0.4`:** khi cảnh báo gốc không nêu nguồn nào và truy vấn bằng chứng im lặng, vị trí bị gạn. Sự im
  lặng bị coi là bác bỏ cả những luồng không gọi tên được.
- **Ở `v0.5`:** mọi vị trí có cảnh báo gốc hay kết quả bằng chứng không nêu nguồn đều được giữ, ở P1, mọi luồng "chưa
  xét". Lý do nêu mã của các cảnh báo trong SARIF gốc.

**Sổ lý do cho G6 của CWE-22 JavaScript/TypeScript** (hồ sơ thành viên `path-traversal-js-v0.4`, hồ sơ ghép
`multi-cwe-v0.18`). Mỗi cảnh báo của một mục có một mục sổ, theo cách của bản Python. Mục sổ ghi:

- **trạng thái:** bị bác bỏ, còn mở hay chưa xét;
- **điều kiện G6:** từng điều kiện, đúng, sai hay chưa xét;
- **phạm vi bằng chứng:** vị trí, lời gọi, các vị trí khác trong lời gọi;
- **SARIF:** mã kết quả đối chứng và kết quả bằng chứng;
- **giả định:** đã được truy vấn kiểm, như cấu hình `multer`, hay chỉ khai báo, như thư mục do người vận hành đặt.

Chỉ một thay đổi tác động tới quyết định: G6 xét từng vị trí mà truy vấn đối chứng báo. Khi trong cùng lời gọi còn một
cảnh báo chưa bị bác bỏ, mục mà G6 gạn được giữ lại.

**Nhánh phát hiện thử nghiệm cho CWE-22 JavaScript** (`rules/codeql/path-traversal-strict-js-v0.1/`). Đây là một biến
thể của `js/path-injection`: phép kiểm tiền tố chỉ được coi là giới hạn thư mục khi thư mục kết thúc bằng dấu phân
cách. Nhánh này không có trong hồ sơ nào, vì trên tập kiểm nó không thêm ca đúng nào (Chương 3 mục 3.3.20).

## 2.5. Chuẩn hóa kết quả và thiết kế báo cáo

**Đầu vào chuẩn hóa.** Mọi công cụ xuất SARIF 2.1.0; hệ thống chỉ đọc định dạng này. Thêm một
công cụ mới vào quy trình chỉ cần công cụ đó xuất được SARIF và có luật chỉ vào vị trí lời gọi.

**Báo cáo trước–sau** của một lượt quét gồm:

| Nhóm số liệu | Nội dung |
|---|---|
| Các bước của quy trình | Số cảnh báo thô, số đơn vị, số ứng viên, số ứng viên trong danh sách rà chính, số đã gạn, số chỉ hạ ưu tiên |
| Đóng góp của từng công cụ | Số ứng viên công cụ có báo; số ứng viên **chỉ** công cụ đó báo |
| Kết quả gạn | Số ứng viên theo từng quy tắc; danh sách ứng viên kèm quy tắc và lý do |
| Thời gian | Trạng thái và thời gian của từng bước, từng công cụ |
| Nguồn gốc | Mã băm của mã nguồn, hồ sơ quét, phiên bản công cụ, phiên bản bộ gộp và bộ quy tắc |

Cột "chỉ công cụ đó báo" là căn cứ để quyết định có giữ một nguồn phát hiện hay không.

**SARIF hợp nhất.** Hệ thống xuất một tệp SARIF 2.1.0 chứa mọi cảnh báo gốc của mọi công cụ. Mỗi
cảnh báo mang thêm khóa ứng viên, mức ưu tiên, kết quả thẩm định, và ở lượt quét ghép, nhóm phân tích
cùng nhãn CWE gốc của công cụ. Cảnh báo đã gạn mang trường
`suppressions` kèm lý do, đúng cách SARIF biểu diễn cảnh báo bị ẩn có chủ ý [10]. Một trình xem
SARIF bất kỳ vì thế hiển thị danh sách sau thẩm định, trong khi dữ liệu trước thẩm định vẫn nằm
đủ trong cùng tệp.

**Giao diện.** Trang lượt quét có hai danh sách: "Rà soát" (danh sách chính, sắp theo P1 → P4) và
"Đã gạn". Mở một ứng viên sẽ thấy cảnh báo gốc của từng công cụ, căn cứ gộp, đường đi của dữ
liệu, và khối "Thẩm định" nêu quy tắc và bằng chứng. Ứng viên đã gạn mở lại được với đầy đủ
thông tin như ứng viên trong danh sách chính.

**Lưu trữ để tái lập.** Mỗi lượt quét lưu tệp nén mã nguồn cùng SHA-256, SARIF thô của từng
công cụ, nhật ký, cấu hình và mã băm của hồ sơ quét. Mọi bảng ở Chương 3 được tính từ báo cáo và
tệp SARIF do ứng dụng xuất, bằng các script chạy được mà không cần công cụ quét.

## 2.6. Kết chương

Chương này đã trình bày quy trình bốn bước và nguyên mẫu cài đặt nó. Bốn điểm chính:

1. **Tập ứng viên là hợp kết quả của mọi công cụ.** Đây là điều chỉnh so với luồng nối tiếp của
   đề cương, xuất phát từ số đo thí điểm: luồng nối tiếp làm mất các lỗi thật mà công cụ quét
   nhanh bỏ sót. CodeQL giữ vai trò thẩm định và có thêm vai trò nguồn phát hiện.
2. **Gộp theo lời gọi** biến cảnh báo của bốn công cụ thành một danh sách ứng viên, giữ nguyên
   nguồn gốc và giữ riêng các ca chưa chắc chắn.
3. **Gạn theo bằng chứng, có hai lớp**: luật của Semgrep CE (mã nguồn mở) và truy vấn bằng chứng
   của CodeQL, cùng tín hiệu lệnh hằng của Bandit. Mọi trường hợp thiếu bằng chứng, mâu thuẫn
   hoặc chạy dở đều giữ lại; không cảnh báo nào bị xóa.
4. **Mở rộng theo nhóm lỗi mà không đổi kết quả của nhóm cũ.**
   - Hồ sơ ghép `multi-cwe-v0.6` chạy năm nhóm trong một lượt quét, dùng chung cơ sở dữ liệu CodeQL;
     `multi-cwe-v0.8` thêm thành viên JavaScript cho nhóm CWE-22.
   - Mỗi nhóm chỉ đi qua bộ gộp và bộ thẩm định của chính nó.
   - Bốn bước có đủ cho CWE-78. CWE-22 có thẩm định bằng bằng chứng trên Python, chỉ phát hiện và
     giữ trên JavaScript/TypeScript. CWE-89 có gộp nhưng không gạn. CWE-79 và CWE-918 chỉ phát hiện
     và giữ.

Giới hạn của thiết kế:

- Với JavaScript/TypeScript, bước gạn chỉ có một quy tắc hẹp (G4, lệnh hằng). Các tình huống an
  toàn khác chưa có bằng chứng, và dữ liệu hiện có chỉ chứa một ca thỏa G4. Quy tắc G5 (bằng chứng
  CodeQL về lệnh chỉ gồm hằng và số, hồ sơ thử nghiệm `command-injection-v0.4`) không gạn được cảnh
  báo nào trên tập giữ lại H2, nên không vào luồng chính (mục 3.3.5).
- Bộ định vị lời gọi JavaScript tách lời gọi bằng cách theo dấu nháy, không theo biểu thức chính quy
  hay chú thích. Lời gọi nó không tách được (ví dụ có `/"/g` trong hàm callback) bị bỏ qua và lượt
  quét thành chạy dở, nên không gì bị gạn; trước khi sửa, lỗi này làm cả lượt quét thất bại.
- Cảnh báo chỉ do luật khớp mẫu báo không có bằng chứng bác bỏ nên không bị gạn; lượng cảnh báo
  này có thể lớn trên mã thực tế.
- Luật `detect-child-process` của eslint-plugin-security chỉ bao phủ `exec()`.
- Ba nhóm mở rộng (CWE-89, CWE-79, CWE-918) chưa có điều kiện gạn nào. Người dùng rà mọi cảnh báo
  của chúng, và chất lượng phát hiện của chúng là chất lượng của công cụ đã chọn. CWE-22 của
  JavaScript/TypeScript (`multi-cwe-v0.7`, `multi-cwe-v0.8`) cũng vậy: trên dữ liệu phát triển, mỗi cơ chế an toàn bị
  CodeQL báo nhầm (so tiền tố bằng `substr`, `dirname` của đường dẫn tải lên, luồng qua đối tượng cấu
  hình) chỉ gặp ở một kho, nên chưa đặt điều kiện gạn (mục 3.3.6).
- Nguyên mẫu là ứng dụng một người dùng chạy cục bộ.
- Job `scan-parity` trong CI dựng ứng dụng và quét qua API:
  - một package bằng hồ sơ mặc định của API (`command-injection-v0.1`);
  - hai kho bằng `multi-cwe-v0.8`, với danh sách cảnh báo CWE-22 đã chốt.
- Bước `multi-cwe-v0.8` mới chạy ở máy cục bộ; CI chưa chạy, vì nhánh chưa có pull request. Các hồ sơ
  khác của đề án chưa có trong CI.

Chương 3 đánh giá quy trình: từng công cụ riêng, tập hợp đã gộp, và danh sách sau khi gạn, trên
cùng phiên bản mã và cùng đơn vị đếm; rồi kết quả của phần mở rộng sang năm nhóm lỗi (mục 3.3.4).
