# CHƯƠNG 3: THỬ NGHIỆM VÀ ĐÁNH GIÁ KẾT QUẢ

> **Ghi chú cho người viết (không thuộc nội dung đề án).** Văn bản ngày 2026-11-14, theo đúng
> đề mục của đề cương; mục 3.1, 3.2.4, 3.3.4, 3.4 và 3.5 cập nhật ngày 2026-11-17 cho phần mở rộng
> sang năm nhóm lỗi. Nguồn của các con số:
>
> - **CWE-78 và CWE-22:** tái lập được từ tệp đã lưu trong repo. Dữ liệu phát triển ở
>   [chapter-3-results.md](chapter-3-results.md) và `experiments/evaluation/results/`; năm đợt kiểm
>   tra độc lập ở `experiments/evaluation/independent*/`; tập giữ lại H2 ở `cwe78-js-ghsa-v0.4/`, tập
>   giữ lại CWE-22 JavaScript/TypeScript ở `cwe22js-ghsa-v0.7/`. Lệnh dựng lại bảng:
>   [experiments/evaluation/README.md](../../experiments/evaluation/README.md).
> - **CWE-918:** tái lập được từ [experiments/evaluation/cwe918-ghsa-v0.6/](../../experiments/evaluation/cwe918-ghsa-v0.6/README.md)
>   (`rebuild_tables.py`).
> - **CWE-89, CWE-79 và nghiệm thu năm nhóm:** bản chép nguyên byte các tệp kết quả ở
>   [multi-cwe-extension/](../../experiments/evaluation/multi-cwe-extension/README.md); `check_figures.py` tính lại
>   43 số của mục 3.3.4(a), (c), (d) từ các bản chép đó. Lượt quét, SARIF và snapshot chứa mã của bên
>   thứ ba nên ở lại `artifacts/`, ngoài Git; lệnh và đường dẫn đầu ra ghi ở
>   [plans/multi-cwe.md](../plans/multi-cwe.md) mục 21–26.

Chương này đánh giá quy trình đã thiết kế ở Chương 2 theo hai câu hỏi tương ứng với hai mục tiêu
của nó:

- **Q1 — Phát hiện.** Lấy hợp các nguồn có báo được nhiều lỗi thật hơn từng công cụ chạy riêng
  không?
- **Q2 — Thẩm định.** Bước gạn loại được bao nhiêu cảnh báo sai, và làm mất bao nhiêu lỗi thật?

Hai câu hỏi được trả lời trên kịch bản chính CWE-78 (mục 3.3.1–3.3.3). Mục 3.3.4 xét thêm khả năng mở
rộng quy trình sang năm nhóm lỗi: CWE-22, CWE-89, CWE-79, CWE-918.

## 3.1. Bộ dữ liệu và thiết lập thực nghiệm

### 3.1.1. Bộ dữ liệu đánh giá

Đề án phân biệt hai loại dữ liệu. **Dữ liệu phát triển** là dữ liệu đã được quét và xem trong
lúc xây dựng quy trình; kết quả trên đó cho biết quy trình làm được gì trên những ca nó đã thấy.
**Dữ liệu độc lập** là mã mà dự án chưa từng quét hay đọc; với loại này, câu hỏi, nhãn, cách
chấm và mã băm của cấu hình được ghi lại trước khi quét, và mỗi nguồn chỉ quét một lần.

| Bộ dữ liệu | Loại | Nội dung | Nhãn |
|---|---|---|---|
| D1. OWASP BenchmarkPython, nhóm chèn lệnh | Phát triển | 20 vị trí trong mã Python tổng hợp | 13 có lỗi, 7 an toàn; nhãn của tác giả bộ dữ liệu |
| D2. Mười hai package npm | Phát triển | Mã JavaScript/TypeScript thực tế | Không đủ nhãn; chỉ đếm |
| D3. Dữ liệu CWE-22 | Phát triển và kiểm tra của giai đoạn nghiên cứu | OWASP BenchmarkPython (4 nhóm lỗi) và các kho Python thực tế | Nhãn của bộ dữ liệu; nhãn mã thật do chủ đề án xác minh |
| I1. Ba ứng dụng luyện tập | Độc lập | 2 ứng dụng JavaScript, 1 ứng dụng Python | 3 vị trí lỗi do tác giả ứng dụng công bố |
| I2. Package npm có CVE chèn lệnh | Độc lập | 52 package của bộ SecBench.js | 52 vị trí lỗi do bộ dữ liệu công bố |
| I3. Ba ứng dụng luyện tập Python | Độc lập | 3 ứng dụng Flask | 6 vị trí lỗi đã công bố |
| I4. Bộ kiểm thử luật của kho semgrep-rules | Độc lập | 210 dòng mã minh họa (185 Python, 25 JavaScript/TypeScript) | 135 có lỗi, 75 an toàn; nhãn của tác giả luật |
| I5. Hai mươi công cụ dòng lệnh Python | Độc lập | Mã ứng dụng thật trên GitHub, chọn bằng một truy vấn tìm kiếm cố định | Không có nhãn; chỉ kiểm các ứng viên bị gạn |
| P1. Tập phát triển của `pairs-v1` | Phát triển (quét lần đầu) | 34 cặp phiên bản lỗi/vá của CVE thật; chỉ quét bản có lỗi | 26 vị trí lỗi đã biết, xác định trước khi quét |
| H1. Tập giữ lại của `pairs-v1` | **Giữ lại**: chọn và khóa từ tháng 10, chưa từng quét cho tới khi phiên bản 0.3 được đóng băng | 16 cặp phiên bản lỗi/vá của CVE thật; chỉ quét bản có lỗi, một lần | 9 vị trí lỗi đã biết (8 JavaScript, 1 Python), xác định trước khi quét |
| H2. Advisory GHSA CWE-78/CWE-77 cho npm | **Giữ lại**: chọn sau khi khóa hồ sơ `command-injection-v0.4`, tách theo kho và tên gói khỏi mọi dữ liệu của dự án | 40 ca, mỗi kho một ca, commit trước và sau bản vá, quét một lần | 51 vị trí lỗi đã biết của 27 ca chèn lệnh qua shell, gán trước khi quét; nhãn mọi ứng viên được chọn, gán sau khi quét; người gán là trợ lý AI |
| J1. 84 package npm đã quét ở các đợt trước | Phát triển | Quét lại bằng phiên bản 0.3 để so đối sánh | 69 vị trí lỗi đã biết. Mục 3.3.2(l) gán nhãn mọi ứng viên JavaScript: 62 ứng viên trùng vị trí lỗi đã biết giữ nhãn CVE; 84 ứng viên còn lại có nhãn do trợ lý AI đề xuất và chủ đề án rà, không mù (60 có lỗi, 11 an toàn, 13 chưa xác định) |
| M1. Tám nguồn phát triển của phần mở rộng | Phát triển, không nhãn | Ba đầu vào tổng hợp (ba, bốn, năm nhóm lỗi) và năm ứng dụng luyện tập (PyGoat, Vulpy, DSVPWA, DVPWA, NodeGoat) | Không nhãn; dùng để đối chứng kỹ thuật |
| E1. OWASP BenchmarkPython, nhóm `sqli` | Phát triển | 16 ca SQL injection trong mã Python tổng hợp | 5 có lỗi, 11 an toàn; nhãn của tác giả bộ dữ liệu |
| E2. OWASP Juice Shop | Phát triển | Ứng dụng JavaScript/TypeScript | 2 vị trí SQL có lỗi; không nhãn âm tính |
| E3. SVEN, biến thể "file" | Độc lập với cấu hình CWE-89 | 174 cặp hàm Python lỗi/vá của 56 kho | Phiên bản lỗi là ca dương, phiên bản vá là ca âm |
| E4. OSSF CVE Benchmark, nhóm XSS | Có nhãn, không độc lập với CodeQL | 49 ca CWE-79 của package npm, mỗi ca hai commit | Dòng điểm yếu của bộ dữ liệu, một phần suy từ CodeQL |
| E5. Advisory GHSA CWE-79 | Độc lập với CodeQL | 60 advisory npm, mỗi kho một ca, commit trước và sau bản vá | Vùng mã bản vá đổi; vị trí trúng được xác nhận tay |
| E6. Advisory GHSA CWE-918 | Độc lập với CodeQL | 64 advisory (24 pip, 40 npm), mỗi kho một ca, commit trước và sau bản vá | Vị trí lời gọi gửi yêu cầu, gán trước khi chạy; người gán là trợ lý AI |

**Cách chọn I2.** SecBench.js là bộ dữ liệu lỗ hổng thật của package npm; mỗi mục có mã CVE hoặc
mã khuyến cáo và vị trí lời gọi nguy hiểm. Đợt I2 lấy **toàn bộ** các mục chèn lệnh mà dự án
chưa từng đưa vào danh mục dữ liệu của mình (53 mục), loại 1 mục có siêu dữ liệu mâu thuẫn bằng
một quy tắc cơ học, còn 52 nguồn. Không mục nào được chọn hay bỏ bằng tay, và mã nguồn của chúng
không được tải hay đọc trước khi quét.

**Cách chọn I4.** Kho luật cộng đồng của Semgrep giữ cạnh mỗi luật một tệp kiểm thử, trong đó
tác giả luật đánh dấu dòng nào phải bị báo và dòng nào không được báo. Đợt I4 lấy **toàn bộ**
các luật theo dõi dữ liệu không tin cậy tới lệnh hệ điều hành (chế độ vết bẩn, gắn CWE-78) của
Python và JavaScript/TypeScript, tổng cộng 25 luật, và dùng các đánh dấu đó làm nhãn "có lỗi"
và "an toàn". Nhãn được dựng bằng script; nội dung các tệp không được đọc trước khi quét. Dự
án từng chép tệp luật từ kho này nhưng chưa từng chép hay quét tệp kiểm thử.

**Giới hạn của dữ liệu.**

- D1 là mã tổng hợp sinh từ một bộ mẫu; 20 vị trí không phải 20 dự án độc lập. Các cơ chế bằng
  chứng của bước gạn được phát triển khi đã biết các ca an toàn của D1.
- I1, I2 và I3 **chỉ có nhãn dương tính**. Chúng cho biết độ bao phủ và số lỗi thật bị gạn nhầm,
  nhưng không cho biết độ chính xác.
- I4 có cả hai loại nhãn, nhưng là mã minh họa ngắn của luật Semgrep. Trên 64 vị trí thuộc
  kiểm thử của chính các luật mà quy trình đang chạy, Semgrep được chấm bằng kỳ vọng của chính
  nó; kết luận về Semgrep vì vậy chỉ dựa trên 146 vị trí còn lại.
- I1 và I3 là ứng dụng cố ý có lỗ hổng, lỗi được viết ở dạng dễ thấy. Package trong I2 phần lớn
  nhỏ.
- `pairs-v1` là tập 50 cặp phiên bản lỗi/vá của CVE thật đã khóa nguồn. **Tập phát triển** (34
  cặp) được quét một lần bằng phiên bản 0.2. **Tập giữ lại** (16 cặp) chỉ dùng được một lần:
  nó được mở ngày 2026-11-15 cho phiên bản 0.3, sau khi cấu hình được đóng băng bằng mã băm và
  commit. Mọi cặp của cả hai tập được quét đúng các byte đã khóa. Tập này chỉ có nhãn dương
  tính và chỉ 9 vị trí, nên nó cho số đếm về phát hiện, không cho độ chính xác.
- J1 gồm các nguồn đã quét trước đó, trong đó 10 nguồn đã được đọc mã để tìm lỗi cần sửa. Kết
  quả trên J1 là kết quả phát triển, không phải kiểm tra độc lập.
- Dữ liệu của phần mở rộng (M1, E1–E6):
  - **E1, E2** là dữ liệu phát triển và rất nhỏ.
  - **E3** được quét một lần với cấu hình CWE-89 đã chốt; phép gộp sau đó chạy lại trên SARIF đã lưu
    của chính lượt quét đó.
  - **E4** có nhãn không độc lập với CodeQL.
  - **E5, E6** có nhãn độc lập với CodeQL nhưng chỉ dựa vào bản vá. Nhãn E6 do trợ lý AI gán, có người
    gán thứ hai trên một mẫu 12 ca. Ca âm của E5, E6 là vị trí đã vá, không phải mã an toàn bất kỳ.

### 3.1.2. Môi trường và cấu hình chạy

| Mục | Giá trị |
|---|---|
| Hồ sơ quét | `command-injection-v0.2` (CWE-78), `path-traversal-v0.2` (CWE-22); cố định bằng SHA-256. Phần mở rộng (mục 3.3.4): hồ sơ ghép `multi-cwe-v0.3` đến `multi-cwe-v0.6` và các thành viên `sql-injection-v0.2`, `v0.3`, `cross-site-scripting-v0.1`, `ssrf-v0.1` |
| Công cụ phát hiện | Semgrep CE 1.178.0; CodeQL 2.27.1; Bandit 1.9.4; ESLint 10.15.0 với eslint-plugin-security 4.2.1 |
| Bước thẩm định | Bộ quy tắc `adjudicate-v0.2`: G3 (Semgrep CE), G1 (CodeQL), G2 (Bandit) |
| Môi trường | Docker Compose trên máy cá nhân (Windows, Docker Desktop); CodeQL giới hạn 2 GB bộ nhớ |
| Đơn vị đếm | CWE-78: ứng viên rà soát, tức một lời gọi thực thi lệnh, hoặc một cảnh báo không ghép được vào lời gọi nào (giữ riêng, hàng U). CWE-22 và các nhóm của phần mở rộng: mục rà, mỗi vị trí được báo một mục (CWE-89: một lời gọi SQL khi có gộp) |
| Quy tắc khớp nhãn | Một vị trí có nhãn được tính là "được báo" khi có ứng viên cùng tệp và bắt đầu đúng dòng đó |

Với CWE-78, mọi lượt quét chạy qua nguyên mẫu, đúng như một người dùng thao tác. Các bảng được tính
từ báo cáo và tệp SARIF hợp nhất do nguyên mẫu xuất ra; mỗi tệp đã lưu có mã băm đi kèm, và một bộ
kiểm thử dựng lại toàn bộ bảng kết quả từ các tệp đó. Số liệu CWE-22 của mục 3.3.2(h) là của giai
đoạn nghiên cứu; lượt chạy lại qua nguyên mẫu trên hai kho cho đúng kết quả đó.

Phần mở rộng (mục 3.3.4) có ba cách chạy, ghi rõ ở từng kết quả:

- **lượt quét của nguyên mẫu:** MC-1, CWE-89 trên E1–E3, CWE-79 trên E4;
- **chạy lại phép gộp trên SARIF đã lưu:** CWE-89 `multi-cwe-v0.4`;
- **chạy công cụ bằng adapter của nguyên mẫu, ngoài lượt quét:** CodeQL và Semgrep trên E5, ba truy vấn
  CWE-918 trên E6.

Với ba đợt độc lập, các tệp sau được băm trước lượt quét đầu tiên: giao thức, tệp nhãn, script
chấm, hồ sơ quét, bộ quy tắc gạn, các gói bằng chứng và tệp phiên bản công cụ. Bộ quy tắc gạn và
các gói bằng chứng **không thay đổi** giữa ba đợt.

## 3.2. Thiết kế kịch bản thử nghiệm

### 3.2.1. Kịch bản thử nghiệm cho JavaScript và TypeScript

| Kịch bản | Dữ liệu | Câu hỏi | Kết quả đo |
|---|---|---|---|
| JS-1 | D2 | Gộp cảnh báo của ba công cụ cho ra bao nhiêu ứng viên; từng công cụ đóng góp gì | Số lượng theo từng bước; chưa có nhãn |
| JS-2 | I1 (2 ứng dụng) | Lỗi đã công bố có được báo không | Độ bao phủ trên 2 vị trí |
| JS-3 | I2 (52 package) | Q1 trên lỗ hổng thật; bước gạn có gây hại không | Độ bao phủ theo từng cấu hình; số lỗi thật bị gạn; mức ưu tiên |
| JS-4 | I4 (25 vị trí) | Q1 khi có cả nhãn an toàn | TP, FP, FN, TN, độ chính xác, độ bao phủ, F1 |
| JS-5 | P1 (24 cặp JavaScript) | Q1 trên CVE thật của tập phát triển | Độ bao phủ theo từng cấu hình trên vị trí lỗi đã biết |
| JS-6 | J1 | Bản sửa đối sánh (phiên bản 0.3) gộp thêm được bao nhiêu cảnh báo, có ghép nhầm không; điều kiện gạn hẹp cho JavaScript có hoạt động đúng không | Số ứng viên ở hàng U trước và sau; cảnh báo mới gộp; ghép nhầm; ứng viên bị gạn |
| JS-7, PY-8 | H1 | Q1 và phần "mất" của Q2 trên tập giữ lại, với cấu hình đóng băng trước khi quét | Vị trí lỗi đã biết được báo theo từng cấu hình; vị trí bị gạn; mức ưu tiên |
| JS-8 | J1 (84 package, đầu ra phiên bản 0.3 đã lưu) | Q2 trên JavaScript: tỷ lệ cảnh báo sai trong danh sách rà và phần bước gạn chuyển đi, với nhãn do trợ lý AI đề xuất và chủ đề án rà từng ca | TP, FP, chưa xác định theo từng cấu hình; cảnh báo sai còn lại theo loại |

Với JavaScript/TypeScript, bước gạn không có gói bằng chứng luồng dữ liệu; từ phiên bản 0.3 nó chỉ có
quy tắc G4 cho lệnh hằng. Các kịch bản JS vì thế chủ yếu trả lời Q1 và kiểm tra rằng bước thẩm định
không làm mất lỗi thật; chỉ JS-8 đo phần bước gạn chuyển đi, trên dữ liệu phát triển.

### 3.2.2. Kịch bản thử nghiệm cho Python

| Kịch bản | Dữ liệu | Câu hỏi | Kết quả đo |
|---|---|---|---|
| PY-1 | D1 | Q1 và Q2 trên dữ liệu có đủ nhãn | TP, FP, FN, độ chính xác, độ bao phủ, F1 của từng cấu hình; số cảnh báo sai và lỗi thật bị gạn theo từng quy tắc |
| PY-2 | D1 | Chọn công cụ mã nguồn mở cho bước gạn | Số cảnh báo sai có bằng chứng, số lỗi thật bị gạn nhầm, chi phí của từng phương án |
| PY-3 | I1 (1 ứng dụng), I3 | Q1 và phần "mất" của Q2 trên mã chưa từng xem | Độ bao phủ; số lỗi thật bị gạn |
| PY-4 | D3 | Bước thẩm định bằng CodeQL trên nhóm lỗi thứ hai (CWE-22) | Số cảnh báo sai được loại và lỗi thật bị loại nhầm |
| PY-5 | I4 (185 vị trí) | Q1 và Q2 trên mã chưa từng xem có cả nhãn an toàn | TP, FP, FN, TN, độ chính xác, độ bao phủ, F1; số vị trí an toàn và có lỗi bị gạn |
| PY-6 | I5 (20 kho) | Bước gạn có hành động ở lượt quét hoàn tất không, và có gạn đúng không | Số ứng viên bị gạn theo quy tắc; phán quyết của một phép kiểm độc lập với ứng dụng cho từng ứng viên bị gạn |
| PY-7 | P1 (10 cặp Python) | Q1 và phần "mất" của Q2 trên CVE thật của tập phát triển | Độ bao phủ; vị trí lỗi bị gạn; kiểm các ứng viên bị gạn |

### 3.2.3. Kịch bản so sánh trước và sau thẩm định

Mọi kịch bản so các cấu hình sau **trên cùng phiên bản mã và cùng đơn vị đếm**:

| Cấu hình | Người rà nhìn thấy |
|---|---|
| Semgrep riêng | Các ứng viên Semgrep có báo |
| CodeQL riêng | Các ứng viên CodeQL có báo |
| Công cụ bổ trợ riêng | Các ứng viên Bandit hoặc ESLint có báo |
| Semgrep ∪ CodeQL | Hợp hai công cụ nêu trong tên đề tài, đã gộp cảnh báo trùng |
| Hợp mọi nguồn | Toàn bộ ứng viên trước khi gạn |
| Sau gạn, chỉ công cụ mã nguồn mở | Bỏ các ứng viên bị gạn bởi quy tắc dùng Semgrep hoặc Bandit |
| Sau gạn, mọi quy tắc | Danh sách rà chính |
| Nhóm rà trước | Các ứng viên P1 và P2 của danh sách rà chính |

Vì mọi cấu hình được suy ra từ cùng một lượt quét, khác biệt giữa chúng không do khác phiên bản
mã hay khác lần chạy. Tiêu chí gạn được cố định trong mã trước khi chấm. Một lỗi thật bị gạn
được tính là thất bại của bước gạn, bất kể lý do.

### 3.2.4. Kịch bản cho phần mở rộng sang năm nhóm lỗi

Phần mở rộng có hai loại câu hỏi, đo tách biệt:

- **câu hỏi kỹ thuật:** thêm nhóm có làm đổi kết quả của nhóm cũ không, và lượt quét đầy đủ có giữ đủ
  cảnh báo không;
- **câu hỏi hiệu quả:** nhóm mới phát hiện được bao nhiêu ca có nhãn.

| Kịch bản | Hồ sơ | Dữ liệu | Câu hỏi | Đơn vị đếm |
|---|---|---|---|---|
| MC-1 | `multi-cwe-v0.6` | M1 | Năm nhóm chạy trong một lượt quét; bốn nhóm cũ có giống `multi-cwe-v0.5` không; cảnh báo CWE-918 có giống CodeQL chạy riêng không; SARIF có giữ đủ không; lỗi của một nhóm có lan sang nhóm khác không | Đơn vị, cảnh báo và kết quả SARIF theo nhóm, trên 8 nguồn |
| MC-2 | `multi-cwe-v0.3`, `multi-cwe-v0.4` (CWE-89) | E1, E2, E3 | Gộp cảnh báo của ba công cụ giảm bao nhiêu mục rà mà không mất ca có nhãn | Mục rà; ca dương và ca âm của E3 |
| MC-3 | `multi-cwe-v0.5` (CWE-79) | E4, E5 | CodeQL phát hiện bao nhiêu ca XSS có nhãn; thêm Semgrep có đáng không | Ca phát hiện trên ca đo được; mục rà |
| MC-4 | `ssrf-v0.1` của `multi-cwe-v0.6` (CWE-918) | E6 | Bao nhiêu ca trước bản vá được phát hiện, bao nhiêu vị trí đã vá còn bị báo, người dùng phải rà bao nhiêu mục | Ca phát hiện trên cặp đo hoàn tất; mục rà |

MC-4 chạy riêng ba truy vấn CWE-918 qua adapter CodeQL của ứng dụng, trong image worker của `v0.6`.
Nó **không** phải một lượt quét đầy đủ năm nhóm: phần đó là MC-1.

## 3.3. Các chỉ số đánh giá

### 3.3.1. Số cảnh báo ban đầu và số cảnh báo sau thẩm định

**Python, dữ liệu phát triển (PY-1).**

| Bước | Số lượng |
|---|---:|
| Cảnh báo thô của mọi công cụ | 51 |
| Đơn vị (gộp theo lời gọi và vai trò đối số) | 24 |
| Ứng viên rà soát | 20 |
| Danh sách rà chính sau khi gạn | 18 |
| Đã gạn | 2 |
| Chỉ hạ ưu tiên, vẫn trong danh sách chính | 7 |

Gộp theo lời gọi giảm 51 cảnh báo thô xuống 20 mục cần rà mà không mất cảnh báo gốc nào.

**JavaScript/TypeScript, dữ liệu phát triển (JS-1).** Mười hai package cho 100 cảnh báo thô, gộp
thành 66 ứng viên; không ứng viên nào bị gạn; 52 ứng viên chỉ bị hạ ưu tiên. Riêng package
`node-gyp` kèm mã Python và sinh 51 lời gọi do Bandit báo, trong đó 42 lời gọi không công cụ nào
khác báo; tất cả ở mức P3. Đây là ví dụ thực tế về lượng cảnh báo mà công cụ khớp mẫu tạo ra.

**Dữ liệu độc lập.**

| Đợt | Lượt quét hoàn tất | Ứng viên ngoài vị trí có nhãn | Trong đó ở P1 / P2 / U / P3 | Đã gạn |
|---|---:|---:|---|---:|
| I1 | 3/3 | 3 | 0 / 0 / 0 / 3 | 0 |
| I2 | 43/52 (3 chạy dở, 6 lỗi) | 47 | 20 / 8 / 14 / 5 | 0 |
| I3 | 3/3 | 2 | 0 / 0 / 0 / 2 | 0 |
| I4 | 0/1 (lượt đã đăng ký lỗi; lượt quét lại sau khi sửa lỗi: chạy dở) | 200 | không tách | 0 |
| I5 | 18/20 (1 chạy dở, 1 lỗi) | 184 (không có nhãn) | 0 / 2 / 18 / 145 trong danh sách chính | 19 |

Ở các đợt I1 đến I4, bước gạn không chuyển ứng viên nào sang danh sách "Đã gạn". Ở I5, nó
chuyển 19 trong 145 ứng viên của 18 lượt quét hoàn tất. 47 ứng viên chưa có nhãn của I2 và 165
ứng viên còn lại của I5 là khối lượng người rà còn phải xem; không biết bao nhiêu trong số đó
là lỗi thật.

### 3.3.2. Mức giảm cảnh báo sai theo đối chiếu

**(a) Q1 và Q2 trên dữ liệu phát triển có đủ nhãn (PY-1).** 20 vị trí: 13 có lỗi, 7 an toàn.

| Cấu hình | Ứng viên | TP | FP | FN | Độ chính xác | Độ bao phủ | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Semgrep riêng | 14 | 7 | 7 | 6 | 0,50 | 0,54 | 0,52 |
| CodeQL riêng | 13 | 11 | 2 | 2 | 0,85 | 0,85 | 0,85 |
| Bandit riêng | 20 | 13 | 7 | 0 | 0,65 | 1,00 | 0,79 |
| Semgrep ∪ CodeQL | 18 | 11 | 7 | 2 | 0,61 | 0,85 | 0,71 |
| Hợp mọi nguồn | 20 | 13 | 7 | 0 | 0,65 | 1,00 | 0,79 |
| Sau gạn, chỉ công cụ mã nguồn mở | 19 | 13 | 6 | 0 | 0,68 | 1,00 | 0,81 |
| **Sau gạn, mọi quy tắc** | 18 | 13 | 5 | 0 | 0,72 | 1,00 | 0,84 |
| Nhóm rà trước (P1+P2) | 11 | 11 | 0 | 2 | 1,00 | 0,85 | 0,92 |

Tác động của bước thẩm định lên 20 vị trí:

| Nhóm sau thẩm định | Lỗi thật | An toàn |
|---|---:|---:|
| Đã gạn | 0 | 2 |
| — thỏa G3 (Semgrep CE) | 0 | 1 |
| — thỏa G1 (CodeQL) | 0 | 2 |
| — thỏa G2 (Bandit, lệnh hằng) | 0 | 0 |
| Giữ, nhóm rà trước P1+P2 | 11 | 0 |
| Giữ, chỉ hạ ưu tiên xuống P3 | 2 | 5 |

Một ứng viên có thể thỏa nhiều quy tắc: một ca thỏa cả G3 lẫn G1, một ca chỉ thỏa G1.

**(b) Lựa chọn công cụ cho bước gạn (PY-2).** Trên cùng 7 vị trí an toàn và 13 lỗi thật:

| Phương án | Loại bằng chứng | Cảnh báo sai có bằng chứng | Lỗi thật bị gạn nhầm | Thời gian thêm |
|---|---|---:|---:|---:|
| **Semgrep CE, luật nhánh chết** (được chọn) | Luồng chỉ đi qua nhánh điều kiện hằng không bao giờ chạy | 1/7 | 0/13 | 3,6 giây |
| Truy vấn bằng chứng CodeQL | Rào chắn: nhánh hằng, phần tử hằng, định tuyến cố định | 2/7 | 0/13 | 10,4 giây |
| Bandit, phân loại lệnh hằng | Mức LOW khi lệnh là chuỗi hằng | 0/7 | 0/13 | 1,8 giây |
| Semgrep CE, luật thử "lệnh là hằng" | Lan truyền hằng trong hàm | 0/7 | 0/13 | 1,4 giây |
| ESLint với eslint-plugin-security | Không có bằng chứng dùng được | — | — | — |

Semgrep CE được chọn làm công cụ mã nguồn mở cho bước gạn vì nó là phương án mã nguồn mở duy
nhất bác bỏ được một cảnh báo sai mà không gạn nhầm lỗi thật, và đầu ra của nó (vị trí lệnh, vị
trí phép gán chết) đủ để đối chiếu với đường đi mà công cụ khác báo. Truy vấn bằng chứng của
CodeQL được giữ làm lớp thứ hai. Năm vị trí an toàn còn lại an toàn vì lý do về giá trị (đọc đúng
khóa hằng của từ điển, hàm phụ trả về hằng); không phương án nào đã thử chứng minh được, nên
chúng được giữ.

**(c) Q1 trên lỗ hổng thật chưa từng xem (JS-3).** 52 package, mỗi package một vị trí lỗi đã công
bố. 43 lượt quét hoàn tất; theo giao thức đã định trước, đây là mẫu số của bảng.

| Cấu hình | Vị trí lỗi được báo (trên 43) | Tỷ lệ |
|---|---:|---:|
| Semgrep riêng | 12 | 0,28 |
| CodeQL riêng | 27 | 0,63 |
| ESLint riêng | 27 | 0,63 |
| Semgrep ∪ CodeQL | 29 | 0,67 |
| **Hợp mọi nguồn** | **32** | **0,74** |
| Sau gạn | 32 | 0,74 |
| Nhóm rà trước (P1+P2) | 29 | 0,67 |

- Ba vị trí chỉ CodeQL báo và ba vị trí chỉ ESLint báo; không vị trí nào chỉ Semgrep báo.
- Không vị trí lỗi nào bị gạn. Trong 32 vị trí được báo: 14 ở P1, 15 ở P2, 3 ở P3.
- Tính trên cả 52 nguồn, kể cả lượt chạy dở và lượt lỗi: 35 vị trí được báo, 17 không.

Chín nguồn không cho lượt quét hoàn tất:

| Số nguồn | Trạng thái | Nguyên nhân |
|---:|---|---|
| 4 | Lỗi | Phiên bản package không còn trên npm |
| 2 | Lỗi | **Lỗi của nguyên mẫu**: tệp nguồn dùng xuống dòng kiểu Windows làm bộ định vị lời gọi JavaScript dừng cả lượt quét |
| 3 | Chạy dở | ESLint không phân tích được một tệp; cả ba vị trí lỗi vẫn được báo |

Lỗi của nguyên mẫu đã được sửa và có kiểm thử hồi quy. Hai nguồn đó được quét lại sau khi sửa:
một lượt hoàn tất và vị trí lỗi được báo (ESLint và Semgrep, P2); một lượt chạy dở và vị trí lỗi
không được báo. Hai kết quả này **nằm ngoài** bảng đã đăng ký và không được cộng vào.

Đọc lại 11 vị trí không được báo trong các lượt hoàn tất (việc đọc lại này làm sau khi biết kết
quả, đúng như giao thức đã ghi):

| Số vị trí | Tình trạng |
|---:|---|
| 5 | Không công cụ nào báo gì trong tệp đó |
| 4 | Có công cụ báo đúng dòng, nhưng cảnh báo không gộp được vào lời gọi nào và nằm ở hàng U |
| 1 | CodeQL báo ở dòng khác và nêu dòng lỗi là vị trí liên quan |
| 1 | Công cụ chỉ báo dòng khác trong tệp |

Bốn ca thứ hai là thiếu sót của bộ định vị lời gọi JavaScript (nó không nhận ra một số cách khai
báo `child_process`), không phải của công cụ phát hiện. Người rà vẫn thấy các cảnh báo này ở
hàng U, nhưng chúng không được tính là "được báo" theo quy tắc đã định.

**(d) Q1 và phần "mất" của Q2 trên mã Python chưa từng xem (PY-3).** Bảy vị trí lỗi đã công bố
trong bốn ứng dụng (một của I1, sáu của I3; bốn trong sáu vị trí của I3 là hai lỗi lặp lại ở hai
tệp gần như trùng nhau).

| Chỉ số | Kết quả |
|---|---|
| Vị trí được báo bởi hợp mọi nguồn | 7/7 |
| Semgrep riêng / Bandit riêng / CodeQL riêng | 7/7, 7/7, 5/7 |
| Vị trí bị gạn | **0/7** |
| Mức ưu tiên | 5 ở P1, 1 ở P2, 1 ở P3 |

Ở bốn vị trí, truy vấn bằng chứng của CodeQL đã thực sự xét luồng dữ liệu và **vẫn báo luồng**,
nên ứng viên được giữ với lý do tương ứng. Đây là trường hợp bước gạn được kích hoạt trên lỗi
thật và quyết định đúng. Hai lời gọi có lệnh là chuỗi hằng trong cùng ứng dụng chỉ bị Bandit
báo; chúng ở P3 và không bị gạn vì chỉ có một nguồn bằng chứng.

**(e) Đợt I1.** Cả ba vị trí đã công bố đều được báo, không vị trí nào bị gạn: hai vị trí
JavaScript ở P1 (CodeQL và ESLint), vị trí Python ở P3 (Semgrep và Bandit; CodeQL im lặng).

**(f) Đủ chỉ số trên mã chưa từng xem (PY-5, JS-4).** Đợt I4 có 135 vị trí có lỗi và 75 vị trí an
toàn.

*Kết quả đã đăng ký:* lượt quét duy nhất đã đăng ký **thất bại**. Một tệp Python cố ý sai cú
pháp trong kho làm bộ định vị lời gọi Python của nguyên mẫu dừng cả lượt quét. Không có ứng
viên nào, nên mọi cấu hình có TP = 0 và FN = 135. Kết quả này cho biết nguyên mẫu không quét
được kho, không cho biết gì về chất lượng phát hiện.

*Kết quả của lượt quét lại sau khi sửa lỗi.* Lỗi được sửa (tệp không phân tích được bị bỏ qua,
lượt quét thành "chạy dở"), kho được quét lại một lần và chấm bằng đúng nhãn và script đã băm
trước lượt đầu. Vì giao thức ghi "quét một lần", bảng dưới đây **nằm ngoài kết quả đã đăng
ký**. Lượt đầu không sinh cảnh báo nào và bản sửa không đụng tới phát hiện, gộp, xếp ưu tiên
hay gạn; đó là căn cứ để vẫn trình bày bảng này như một kết quả mô tả.

Trên cả 210 vị trí:

| Cấu hình | TP | FP | FN | TN | Độ chính xác | Độ bao phủ | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Semgrep riêng | 49 | 7 | 86 | 68 | 0,88 | 0,36 | 0,51 |
| CodeQL riêng | 20 | 0 | 115 | 75 | 1,00 | 0,15 | 0,26 |
| Bandit riêng | 88 | 47 | 47 | 28 | 0,65 | 0,65 | 0,65 |
| ESLint riêng | 1 | 0 | 134 | 75 | 1,00 | 0,01 | 0,01 |
| Semgrep ∪ CodeQL | 49 | 7 | 86 | 68 | 0,88 | 0,36 | 0,51 |
| **Hợp mọi nguồn** | 96 | 49 | 39 | 26 | 0,66 | 0,71 | 0,69 |
| Sau gạn (chỉ công cụ mã nguồn mở, và mọi quy tắc) | 96 | 49 | 39 | 26 | 0,66 | 0,71 | 0,69 |
| Nhóm rà trước (P1+P2) | 37 | 3 | 98 | 72 | 0,93 | 0,27 | 0,42 |

Trên 146 vị trí thuộc kiểm thử của các luật mà quy trình **không** chạy (93 có lỗi, 53 an
toàn), tức là bỏ phần Semgrep được chấm bằng kỳ vọng của chính nó:

| Cấu hình | TP | FP | FN | TN | Độ chính xác | Độ bao phủ | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Semgrep riêng | 19 | 3 | 74 | 50 | 0,86 | 0,20 | 0,33 |
| CodeQL riêng | 0 | 0 | 93 | 53 | — | 0,00 | — |
| Bandit riêng | 62 | 35 | 31 | 18 | 0,64 | 0,67 | 0,65 |
| Semgrep ∪ CodeQL | 19 | 3 | 74 | 50 | 0,86 | 0,20 | 0,33 |
| **Hợp mọi nguồn** | 66 | 36 | 27 | 17 | 0,65 | 0,71 | 0,68 |
| Sau gạn | 66 | 36 | 27 | 17 | 0,65 | 0,71 | 0,68 |
| Nhóm rà trước (P1+P2) | 7 | 1 | 86 | 52 | 0,88 | 0,08 | 0,14 |

- **Bước gạn không gạn vị trí nào, an toàn hay có lỗi.** Lượt quét lại ở trạng thái "chạy dở"
  (bước định vị Python bỏ qua tệp sai cú pháp; CodeQL cho JavaScript chạy dở), và theo thiết
  kế một lượt chạy dở không gạn gì. Câu hỏi Q2 vì vậy **không có câu trả lời** trên I4; 49 cảnh
  báo sai còn nguyên trong danh sách, 46 trong số đó ở P3 hoặc P4.
- Hợp mọi nguồn có F1 cao nhất (0,69), nhờ độ bao phủ; độ chính xác của nó (0,66) thấp hơn
  Semgrep riêng (0,88) và CodeQL riêng (1,00).
- CodeQL báo ít (20/135) vì nhiều đoạn mã minh họa nhận dữ liệu từ nguồn mà truy vấn mặc định
  không mô hình hóa, như sự kiện của hàm đám mây hay tham số của hàm thường.
- Nhóm rà trước rất chính xác (0,93) nhưng chỉ chứa 37/135 vị trí có lỗi; 59 vị trí có lỗi nằm
  ở P3.

**(g) Bước gạn trên mã Python thật chưa từng xem (PY-6).** Hai mươi công cụ dòng lệnh viết bằng
Python được chọn bằng một truy vấn tìm kiếm cố định trên GitHub (20 kết quả đầu theo số sao).
Các kho này không có lỗ hổng đã biết, nên đợt I5 không đo phát hiện; nó chỉ hỏi bước gạn làm
gì ở lượt quét hoàn tất và có làm đúng không.

| Chỉ số | Kết quả |
|---|---|
| Lượt quét | 18 hoàn tất, 1 chạy dở, 1 lỗi (ứng dụng từ chối tệp nén có mục không an toàn) |
| Ứng viên ở 18 lượt hoàn tất | 145 |
| Đã gạn | **19** (13%), ở 2 trong 18 kho |
| Quy tắc | G2 (lệnh là hằng, Bandit cùng chứng minh của hệ thống): 19. G1: 0. G3: 0 |
| Phép kiểm độc lập đã chốt trước | 17 "lệnh là hằng"; 2 "không hằng" |

Phép kiểm độc lập không dùng mã của nguyên mẫu: nó đọc tệp ở commit đã ghim, phân tích cú pháp
bằng thư viện chuẩn của Python và xét đối số lệnh của lời gọi trên dòng đó. Theo diễn giải đã
chốt trước, **kết quả đã đăng ký là 17 ứng viên gạn đúng và 2 ứng viên bị đánh là gạn sai**.

Đọc lại hai ca đó sau khi có kết quả: ở cả hai dòng, lời gọi chạy lệnh nằm trong một lời gọi
bọc ngoài, `int(getoutput("nproc"))` và `bool(getoutput("pacman -Qs auto-cpufreq"))`. Lệnh là
chuỗi hằng; phép kiểm viết trước đã xét cả lời gọi bọc ngoài. Nhận định sau khi đọc lại là cả
19 ứng viên bị gạn đều có lệnh hằng, nhưng nhận định này là xem xét sau và không thay con số
đã đăng ký.

- Đây là lần đầu bước gạn hành động trên mã chưa từng xem, và ở lượt quét chạy dở nó không gạn
  gì (39 ứng viên được giữ), đúng thiết kế.
- Chỉ quy tắc dễ nhất hoạt động. Hai quy tắc dựa trên bằng chứng về luồng dữ liệu (G1, G3) không
  gạn ứng viên nào: trong 184 ứng viên, CodeQL chỉ báo 2.
- 177 trong 184 ứng viên chỉ do Bandit báo. Sau gạn, 145 ứng viên còn ở P3: bước gạn bỏ được
  phần chắc chắn an toàn, phần lớn khối lượng rà soát vẫn còn.
- Không có nhãn dương tính, nên đợt này không cho biết bước gạn có làm mất lỗi thật hay không
  ngoài 19 ứng viên đã kiểm.

**(h) Minh họa bổ sung: CWE-22 trên Python (PY-4).** Số liệu của giai đoạn nghiên cứu cho gói
bằng chứng CodeQL v0.2:

| Dữ liệu | Cảnh báo sai được loại | Lỗi thật bị loại nhầm |
|---|---|---|
| OWASP BenchmarkPython, nửa kiểm tra, 4 nhóm lỗi | 49/53 (92,5%) | 0/37 |
| Mã thật, nhãn do chủ đề án xác minh | 4/43 (khoảng 9%) | 0/7 |

Kết quả "không loại nhầm" trên mã thật dựa trên hai giả định gán nhãn; theo cách đọc thận trọng
hơn, ba cảnh báo bị loại ở một kho trở thành "chưa xác định". Chạy lại qua nguyên mẫu cho đúng
kết quả của nghiên cứu: một kho giữ cả 3 cảnh báo, một kho có cả 3 cảnh báo ở danh sách "Đã gạn".

**(i) CVE thật của tập phát triển `pairs-v1`, phiên bản 0.2 (JS-5, PY-7).** 34 cặp, mỗi cặp quét
bản có lỗi một lần; 30 lượt hoàn tất, 4 lượt chạy dở. Cả 34 nguồn được tải lại qua nguyên mẫu và
có đúng mã băm SHA-256 đã khóa. 26 cặp có vị trí lỗi đã biết, 22 trong số đó thuộc lượt hoàn
tất.

| Cấu hình | Vị trí lỗi đã biết được báo (trên 22) | Tỷ lệ |
|---|---:|---:|
| Semgrep riêng | 11 | 0,50 |
| CodeQL riêng | 18 | 0,82 |
| ESLint riêng | 12 | 0,55 |
| Semgrep ∪ CodeQL | 19 | 0,86 |
| **Hợp mọi nguồn** | **21** | **0,95** |
| Sau gạn | 21 | 0,95 |
| Nhóm rà trước (P1+P2) | 18 | 0,82 |

- Tính cả bốn lượt chạy dở: 25 trên 26 vị trí được báo. Hai vị trí chỉ CodeQL báo, một vị trí
  chỉ ESLint báo, một vị trí chỉ Bandit báo.
- Không vị trí lỗi đã biết nào bị gạn.
- Ngoài các vị trí đã biết còn 821 ứng viên chưa có nhãn, phần lớn ở các kho Python lớn; 71
  trong số đó bị gạn, tất cả theo quy tắc lệnh hằng (G2). Phép kiểm độc lập của đợt I5 xác nhận
  cả 71 có lệnh là chuỗi hằng.
- Đây là dữ liệu phát triển: các nguồn này được dự án chọn và chuẩn bị từ trước, dù chưa từng
  quét. Kết quả không thay cho đánh giá trên tập giữ lại.

**(j) Sửa đối sánh và thử điều kiện gạn cho JavaScript/TypeScript, phiên bản 0.3 (JS-6).** Ở
đợt I2, bốn vị trí lỗi có công cụ báo đúng dòng nhưng cảnh báo nằm ở hàng U. Chẩn đoán trên
đầu ra đã lưu cho thấy cả bốn do khâu định vị lời gọi: hai ca vì Semgrep bỏ qua thư mục
`build/`, hai ca vì luật định vị thiếu dạng bí danh hai bước. Phiên bản 0.3 sửa hai nguyên nhân
đó (mục 2.3.3) và thêm quy tắc gạn G4 (mục 2.4.3). 84 package npm đã quét trước đó được quét
lại; 10 package đã được đọc mã để tìm lỗi, 74 package chưa.

| Chỉ số (phiên bản 0.2 → 0.3) | 10 nguồn đã đọc mã | 74 nguồn chưa đọc mã | Cả 84 |
|---|---:|---:|---:|
| Ứng viên JavaScript | 18 → 15 | 132 → 131 | 150 → 146 |
| Ứng viên ở hàng U | 13 → 0 | 24 → 14 | 37 → 14 |
| Cảnh báo từng ở U, nay gộp vào đúng lời gọi | 13 | 10 | **23** |
| Cảnh báo mới gộp nhưng nằm ngoài vùng mã của lời gọi (ghép nhầm) | 0 | 0 | **0** |
| Cảnh báo trước gộp được, nay ở U | 0 | 0 | 0 |
| Vị trí lỗi đã biết được báo | 2 → 8 (trên 10) | 53 → 54 (trên 59) | 55 → 62 (trên 69) |
| Vị trí lỗi đã biết bị gạn | 0 | 0 | 0 |
| Ứng viên bị gạn | 1 | 0 | 1 |

- *Đối sánh.* 23 cảnh báo được gộp thêm, không ca nào ghép nhầm theo phép kiểm vùng mã, và
  không cảnh báo nào mất lời gọi đã có. Trên ca tổng hợp, bộ định vị v1 nhận đúng 13 dạng lời
  gọi phải định vị và bỏ qua đúng 6 dạng không phải `child_process`; hai lời gọi liền kề được
  giữ thành hai ứng viên.
- *Phần chưa gộp được.* 14 cảnh báo vẫn ở hàng U và được giữ riêng: 8 cảnh báo của CodeQL nêu
  cùng lúc nhiều lời gọi dùng chung một chuỗi lệnh; 4 cảnh báo của ESLint đặt ở dòng nhập
  module; 1 ở tệp đã đóng gói; 1 ở lời gọi qua thư viện bọc.
- *Điều kiện gạn.* Bằng chứng "lệnh là hằng" của Semgrep CE đúng trên 20 ca tổng hợp (6 ca hằng
  được nhận, 14 ca không hằng không bị nhận). Để có nhãn đối chứng, một bộ gán nhãn độc lập
  (dùng bộ phân tích cú pháp `espree`, không dùng Semgrep) xét cả 120 ứng viên gọi `exec` hoặc
  `execSync`: 1 ứng viên có lệnh hằng, 116 không hằng, 3 không đọc được. G4 gạn đúng ứng viên
  có lệnh hằng (1/1) và không gạn ứng viên nào có lệnh không hằng (0/116). Ứng viên bị gạn là
  `exec(ipCommand, ...)` trong `arpping`, biến chỉ nhận hai chuỗi hằng theo hệ điều hành; vị trí
  lỗi đã công bố của chính package đó vẫn ở danh sách rà chính.
- *Trên JavaScript có nhãn.* Bộ I4 có 25 vị trí JavaScript có nhãn (15 có lỗi, 10 an toàn). Quét
  lại bằng phiên bản 0.3, hợp mọi nguồn báo 12 vị trí có lỗi thay vì 6: độ bao phủ 0,40 → 0,80,
  độ chính xác 1,00 → 0,86 (2 vị trí an toàn nay được tính là báo sai), F1 0,57 → 0,83. Khác
  biệt đến từ đối sánh; công cụ phát hiện không đổi. Lượt quét chạy dở nên không quy tắc gạn
  nào hoạt động và không vị trí có nhãn nào bị gạn. Kho này đã được quét trước đó, nên đây là
  kết quả phát triển.
- *Tác động.* Nhóm cảnh báo sai mà G4 xử lý chỉ chiếm 1 trong 146 ứng viên JavaScript. G4 đúng
  nhưng gần như không giảm khối lượng rà soát trên dữ liệu này, vì các luật bắt mẫu cho
  JavaScript hiếm khi báo một lệnh hằng.
- *Điều không kết luận được.* Hàng U giảm chỉ chứng minh đối sánh tốt hơn. Nhãn đối chứng chỉ
  bao phủ nhóm lệnh hằng; các loại cảnh báo sai khác trên JavaScript không đo được bằng nhãn đó (xem mục (l)) nên chưa đo
  được. Số vị trí lỗi "được báo" tăng vì cách đếm cần một ứng viên có lời gọi; các công cụ đã
  báo những vị trí đó từ trước.

**(k) Tập giữ lại của `pairs-v1`, phiên bản 0.3 (JS-7, PY-8).** Đây là phép đo duy nhất trong
chương được thực hiện trên dữ liệu giữ lại theo đúng nghĩa: 16 cặp được chọn và khóa nguồn từ
tháng 10, vị trí lỗi được xác định trước khi có bất kỳ đầu ra công cụ nào, và không cặp nào
được quét cho tới khi phiên bản 0.3 hoàn tất. Trình tự: chạy thử phiên bản 0.3 trên 9 cặp
Python của tập phát triển (không lượt nào lỗi); ghi mã băm của 48 tệp quyết định phát hiện, gộp,
xếp ưu tiên, gạn và chấm; commit; kiểm lại mã băm và commit bản ghi kiểm; rồi quét mỗi cặp một
lần. Cả 16 nguồn có đúng mã băm đã khóa; 12 lượt hoàn tất, 4 lượt chạy dở, không lượt nào lỗi.

| Cấu hình | Vị trí lỗi đã biết được báo (trên 7, ở lượt quét hoàn tất) |
|---|---:|
| Semgrep riêng | 3 |
| CodeQL riêng | 6 |
| ESLint riêng | 4 |
| Semgrep ∪ CodeQL | 6 |
| **Hợp mọi nguồn** | **7** |
| Sau gạn | 7 |
| Nhóm rà trước (P1+P2) | 6 |

- Tính cả bốn lượt chạy dở, cả 9 trên 9 vị trí đã biết đều được báo (8 JavaScript, 1 Python).
- Vị trí Python duy nhất chỉ Bandit báo và nằm ở P3; hai vị trí JavaScript chỉ CodeQL báo.
  Semgrep ∪ CodeQL, hai công cụ trong tên đề tài, báo 6 trên 7.
- Không vị trí lỗi nào bị gạn. Bước gạn cũng không gạn ứng viên nào trong lượt này.
- Ngoài các vị trí đã biết còn 156 ứng viên chưa có nhãn (142 ở P3, 7 ở hàng U).

Kết quả này thuận cho mục tiêu phát hiện, nhưng phạm vi của nó hẹp: chín vị trí là quá ít để
nêu một tỷ lệ, chỉ có nhãn dương tính nên không có độ chính xác, và nó không cho biết bước gạn
có ích hay không. Tập giữ lại nay đã được dùng và không còn là dữ liệu độc lập cho phiên bản
sau.

**(l) Nhãn cho mọi ứng viên JavaScript của phiên bản 0.3 (JS-8).** Để đo cảnh báo sai ngoài
nhóm lệnh hằng, mọi ứng viên JavaScript/TypeScript của 84 package ở mục (j) được gán nhãn; không
quét lại gì. 62 ứng viên trùng vị trí lỗi đã biết giữ nhãn CVE. Với các ứng viên còn lại, **trợ
lý lập trình AI đề xuất nhãn bằng cách đọc mã nguồn**, theo tiêu chí được chốt và ghi mã băm
trước khi tạo phiếu; phiếu không ghi công cụ nào báo, mức ưu tiên hay quyết định giữ/gạn. Sau
đó **chủ đề án rà từng ca kèm đoạn mã**: 31 nhãn được đề xuất "an toàn" hoặc "chưa xác định"
trong một phiên hỏi đáp (sửa 12), và 47 nhãn được đề xuất "có lỗi" trong một tệp rà (đồng ý
44; 3 ca được quyết định sau khi đối chiếu dòng bắt đầu của cảnh báo trong báo cáo đã lưu, trong
đó một ca được tách thành bảy đơn vị). Mỗi quyết định và ghi chú của người rà nằm trong tệp
nhãn. Giới hạn còn lại: chỉ một người rà, người đó là chủ đề án và đã thấy đề xuất của trợ lý;
84 package là dữ liệu phát triển. Đây là kết quả trên nhãn đã có người kiểm, không phải đánh
giá độc lập. Sau khi rà có 84 nhãn: 60 có lỗi, 11 an toàn, 13 chưa xác định (phần lớn là
package có mục đích chạy lệnh của bên gọi, như `shelljs` hay `grunt-shell`).

| Cấu hình | TP | FP | Chưa xác định | FN | Độ chính xác | Độ bao phủ (cận trên) | F1 (cận trên) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Semgrep riêng | 52 | 4 | 9 | 77 | 0,93 | 0,40 | 0,56 |
| CodeQL riêng | 98 | 2 | 1 | 31 | 0,98 | 0,76 | 0,86 |
| ESLint riêng | 83 | 9 | 6 | 46 | 0,90 | 0,64 | 0,75 |
| Semgrep ∪ CodeQL | 109 | 4 | 10 | 20 | 0,96 | 0,85 | 0,90 |
| Hợp mọi nguồn | 122 | 11 | 13 | 7 | 0,92 | 0,95 | 0,93 |
| Sau gạn | 122 | 10 | 13 | 7 | 0,92 | 0,95 | 0,93 |
| Nhóm rà trước (P1+P2), sau gạn | 97 | 4 | 9 | 32 | 0,96 | 0,75 | 0,84 |

- *Bước gạn.* Nó chuyển đi 1 trong 11 ứng viên an toàn (lệnh hằng, quy tắc G4) và không ứng
  viên có lỗi nào. 10 ứng viên an toàn còn lại vẫn nằm trong danh sách rà: 6 ca giá trị đã
  được kiểm tra hoặc trích dẫn trước khi ghép, 2 ca lệnh chỉ ghép từ giá trị do package tự đặt,
  1 ca gọi không qua shell, và 1 ca lệnh hằng mà lời gọi không được định vị nên G4 không có
  gì để xét. Bốn trong số đó nằm ở P1 hoặc P2.
- *Hàng U.* Trong 14 đơn vị ở hàng U, 12 là cảnh báo đúng. Trong `git-parse`, hai lời gọi
  `exec` có lỗi (`dist/checkout_commit.js:34`, `dist/git_diff.js:22`) không được công cụ nào
  định vị; dấu vết duy nhất là cảnh báo của ESLint trên dòng `require`. Người rà gán nhãn cảnh
  báo trên dòng `require` theo các lời gọi của mô-đun đó, và đếm mỗi cảnh báo chưa ghép là một
  đơn vị theo dòng bắt đầu của nó. Đây là lý do hàng U phải được giữ trong danh sách rà.
- *Đọc kết quả.* Danh sách rà JavaScript chủ yếu là cảnh báo đúng (122 trên 133 ứng viên đã
  quyết định), nên phần có thể gạn vốn nhỏ. Bước gạn hiện có **không giảm** cảnh báo sai ngoài
  nhóm lệnh hằng; các loại còn lại cần bằng chứng mà quy trình chưa có. Lấy hợp các nguồn tăng
  số cảnh báo đúng từ 98 (CodeQL riêng) lên 122 với cái giá 9 cảnh báo sai thêm.
- *Giới hạn.* Độ bao phủ và F1 là cận trên, vì mẫu số chỉ gồm vị trí có lỗi mà một công cụ
  hoặc một CVE đã chỉ ra. Một đơn vị là một mục của danh sách rà, không phải một lỗ hổng: bảy
  cảnh báo chưa ghép của `extra-asciinema` nói về hai lời gọi vốn cũng là đơn vị. Chi tiết,
  tiêu chí, từng quyết định rà và các sai lệch so với bản đã băm:
  [js-labels-v0.3/](../../experiments/evaluation/js-labels-v0.3/README.md).

### 3.3.3. Thời gian chạy theo từng bước và tổng thời gian chạy

Mỗi nguồn được đo một lần trên máy cá nhân, các công cụ chạy song song từng đôi; các con số chỉ
cho biết bậc độ lớn.

| Dữ liệu | Số lượt | Tổng thời gian một lượt (giây) | Ghi chú |
|---|---:|---|---|
| D1 (Python) | 1 | 53 | Một lần đo khác trong ngày, khi máy bận, mất 171 giây |
| D2 (12 package npm) | 12 | 13 đến 43 | |
| I2 (52 package npm) | 52 | Trung vị 14,5; lớn nhất 28,8; tổng 720 | |
| I3 (3 ứng dụng Python) | 3 | Trung vị 15,3 | |
| I4 (một kho, hai ngôn ngữ), lượt quét lại | 1 | 165 | CodeQL phân tích: 39 giây (Python), 76 giây (JavaScript, chạy dở); bằng chứng CodeQL 28 giây, bằng chứng Semgrep 2 giây |
| I5 (20 kho Python) | 20 | Trung vị 17,0; lớn nhất 36,2; tổng 377 | |
| P1 (34 cặp, phiên bản 0.2) | 34 | Trung vị 14,8; lớn nhất 410; tổng 1.833 | Các kho Python lớn chiếm phần lớn thời gian |
| H1 (16 cặp, phiên bản 0.3) | 16 | Trung vị 15,1; lớn nhất 111; tổng 490 | |

Thời gian từng bước, trung vị trên 46 lượt của I2 có chạy công cụ, và lượt D1:

| Bước | I2, trung vị (giây) | D1 (giây) |
|---|---:|---:|
| Semgrep | 1,2 | 3,2 |
| Công cụ bổ trợ (ESLint hoặc Bandit) | 0,4 | 1,9 |
| CodeQL tạo cơ sở dữ liệu | 4,5 | 18,9 |
| CodeQL phân tích | 7,4 | 17,5 |
| Bằng chứng Semgrep | — | 3,6 |
| Bằng chứng CodeQL | — | 10,4 |

CodeQL chiếm phần lớn thời gian của mỗi lượt. Hai bước bằng chứng dùng lại dữ liệu sẵn có (mã đã
giải nén, cơ sở dữ liệu đã tạo), nên trên D1 chúng thêm khoảng 14 giây vào một lượt 53 giây.

### 3.3.4. Mở rộng sang năm nhóm lỗi

Mục này trình bày CWE-22 qua thẩm định bằng bằng chứng, CWE-89 qua giảm mục rà nhờ gộp, và CWE-79,
CWE-918 qua khả năng mở rộng cùng giới hạn phát hiện. CWE-78 đã được trình bày ở mục 3.3.1–3.3.3.

**(a) Nghiệm thu kỹ thuật lượt quét đầy đủ năm nhóm (MC-1).**

- **Thiết lập:** hồ sơ `multi-cwe-v0.6`, dữ liệu M1 (8 nguồn), so với `multi-cwe-v0.5` và với CodeQL
  chạy riêng trên cùng snapshot.
- **Bốn nhóm cũ:** giống `v0.5` trên **8/8 nguồn**, xét cả đơn vị, đánh giá, báo cáo và SARIF theo
  nhóm. Vẫn giống khi lượt CWE-918 bị tiêm lỗi: **9/9 lượt lỗi** (Python, JavaScript hay cả hai, ba
  kiểu lỗi), và khi lượt CWE-918 Python treo quá giới hạn 600 giây.
- **CWE-918:** **13/13 cảnh báo** giống CodeQL chạy riêng (15 lượt theo ngôn ngữ), cùng luật, vị trí
  và thông điệp.
- **SARIF hợp nhất:** giữ **288/288 kết quả** của 8 lượt quét, mỗi kết quả giữ lượt, luật, vị trí và
  nhãn CWE gốc; không kết quả CWE-918 nào bị ẩn.
- **Chi phí:** thêm 5,5–12,3 giây mỗi lượt quét khi bộ đệm biên dịch đã có (6 nguồn). Hai lượt quét đầu
  sau khi dựng lại worker, lúc bộ đệm còn trống, thêm khoảng 460 giây, chủ yếu để biên dịch truy vấn.
- **Luồng giao diện:** từ chọn hồ sơ tới tải SARIF, trên PyGoat: năm nhóm `completed`, 16 đơn vị,
  SARIF 26 kết quả.
- **Ý nghĩa:** đây là kết quả kỹ thuật, không phải số đo hiệu quả phát hiện. Nguồn:
  [plans/multi-cwe.md §26](../plans/multi-cwe.md); tệp kết quả ở [multi-cwe-extension/](../../experiments/evaluation/multi-cwe-extension/README.md)
  (riêng lượt qua giao diện trên PyGoat chỉ lưu ngoài Git, vì tệp chứa mã của PyGoat).

**(b) CWE-22: thẩm định bằng bằng chứng.**

- Kết quả đánh giá là của gói bằng chứng CodeQL v0.2 ở giai đoạn nghiên cứu, đã trình bày ở mục
  3.3.2(h): trên mã thật, nhãn do chủ đề án xác minh, loại 4/43 cảnh báo sai và giữ 7/7 lỗi thật.
- Hồ sơ `path-traversal-v0.2` cài đặt gói đó. Lượt chạy lại qua nguyên mẫu trên hai kho cho đúng kết
  quả nghiên cứu.
- Trong lượt quét ghép, nhóm CWE-22 cho đúng kết quả của hồ sơ đơn trên cùng snapshot (kiểm bằng
  golden ở giai đoạn P1, [plans/multi-cwe.md §16–18](../plans/multi-cwe.md)).
- Đây là nhóm thứ hai, sau CWE-78, có bước gạn dựa trên bằng chứng.

**(c) CWE-89: giảm mục rà nhờ gộp (MC-2).** Đơn vị đếm là **mục rà**.

| Hồ sơ | Dữ liệu (mẫu số) | Kết quả |
|---|---|---|
| `multi-cwe-v0.3` (`sql-injection-v0.2`) | E1: 16 ca (5 có lỗi, 11 an toàn) | 28 cảnh báo → 22 mục rà. Ca có lỗi được báo: CodeQL 0/5, Semgrep 5/5, Bandit 5/5. Ca an toàn bị báo: Semgrep 0/11, Bandit 11/11 |
| `multi-cwe-v0.3` | E2: 2 vị trí SQL | Lượt quét `partial`: lượt CodeQL và lượt Semgrep đều tự ghi chạy dở. CodeQL 2/2, Semgrep 2/2; 25 mục rà (JavaScript/TypeScript chưa gộp giữa công cụ) |
| `multi-cwe-v0.3` | E3: 174 cặp | So với CodeQL + Semgrep, Bandit thêm 45 ca dương được báo và 20 ca âm bị báo, cùng 150 mục rà trong vùng có nhãn (193 → 343) |
| `multi-cwe-v0.4` (`sql-injection-v0.3`, phép gộp `sql-call-site-v2`) | E3, chạy lại phép gộp trên 1 268 cảnh báo SARIF đã lưu, không quét lại | Mục rà trong vùng có nhãn **343 → 306** (−11%), cả tập 833 → 731, sau khi sửa sai lệch D1; theo luật lúc chốt giao thức: 343 → 322 và 833 → 775. Ca dương và ca âm bị báo không đổi (171 và 24). Cả 45/45 ca dương riêng Bandit bổ sung vẫn có mục. Rà tay 60 liên kết rút ngẫu nhiên trong 102: 60 đúng |

- Gộp giảm khối lượng rà mà không làm mất ca có nhãn nào. Nhưng nó không gạn: 20 ca âm Bandit báo
  thêm vẫn nằm trong danh sách.
- Phép đo 343 → 306 là chạy lại phép gộp trên SARIF đã lưu, không phải một lượt quét mới của ứng
  dụng. Phép gộp `v0.4` được kiểm thêm bằng sáu lượt quét thật trên sáu nguồn phát triển không nhãn:
  CWE-78 và CWE-22 giống hệt `v0.3` ([plans/multi-cwe.md §23.6](../plans/multi-cwe.md)).
- **Sai lệch D1** của giao thức gộp: luật lúc chốt so cả dòng cuối của vùng Bandit báo, mà Bandit
  1.9.4 ghi sai dòng cuối của chuỗi nhiều dòng. Lỗi lộ ra sau khi đã thấy số đo trên SVEN. Vì vậy
  306 là số sau khi sửa; 322 là số theo giao thức lúc chốt. Cả hai đều không mất ca có nhãn nào.
- Nguồn: [plans/multi-cwe.md §21.6, §22.4, §23.3](../plans/multi-cwe.md); tệp kết quả ở
  [multi-cwe-extension/](../../experiments/evaluation/multi-cwe-extension/README.md).

**(d) CWE-79: mở rộng và giới hạn phát hiện (MC-3).** Hồ sơ `multi-cwe-v0.5`, thành viên
`cross-site-scripting-v0.1` (CodeQL, 7 truy vấn, chỉ JavaScript/TypeScript).

- **E4** (nhãn không độc lập với CodeQL): 49 ca được chọn; phát hiện **14/41 ca đo được** (lượt
  trước bản vá `completed`); 1/41 vị trí đã vá vẫn bị báo. 387 mục rà trên 87 commit được chọn. Nhóm
  CWE-79 đo được trên 79 commit (73 `completed`, 6 `partial`). 8 commit không đo được: 4 lỗi HTTP 404,
  2 tệp nén vượt 50 MB, 2 không có tệp của ngôn ngữ nào.
- **E5** (nhãn độc lập với CodeQL): CodeQL phát hiện **2/60 ca** của bảng chính đã chốt, gồm các ca
  không công cụ nào thất bại; 23 trong 60 ca có ít nhất một lượt `partial`. Trên 37 ca cả hai công cụ
  `completed`, CodeQL cũng phát hiện 2.
  - Thêm Semgrep (36 luật cộng đồng, chạy riêng ngoài ứng dụng) tìm thêm 9 ca có xác nhận tay, nhưng
    thêm 5 157 mục rà sau gộp, tức 573 mục cho mỗi ca thêm.
  - Người xác nhận tay là trợ lý AI thực hiện phép đo. Việc giấu tên công cụ khi xác nhận không trọn
    ở mức ca (sai lệch D1), nhưng không đổi quyết định.
  - Ngưỡng đã chốt trước là 20 mục cho mỗi ca thêm, nên Semgrep **không** được tích hợp.
- Nguồn: [plans/multi-cwe.md §24.7, §25](../plans/multi-cwe.md); tệp kết quả ở [multi-cwe-extension/](../../experiments/evaluation/multi-cwe-extension/README.md).

**(e) CWE-918: mở rộng và giới hạn phát hiện (MC-4).**

- **Thiết lập:** thành viên `ssrf-v0.1` của `multi-cwe-v0.6`. Phép đo chạy riêng ba truy vấn CodeQL
  (`py/full-ssrf`, `py/partial-ssrf`, `js/request-forgery`) qua adapter của ứng dụng, mỗi snapshot một
  lần, trên 64 advisory E6.
- **Thứ tự:** nhãn gán trước khi chạy; giao thức băm lúc 12:21:51Z; một sửa đổi băm trước khi đọc kết
  quả.
- **Mẫu số chính:** ca có lời gọi gửi yêu cầu trong kho, với cặp đo hoàn tất (lượt của ngôn ngữ của ca
  `completed` trên cả hai commit).

| | Python | JavaScript/TypeScript | Hai ngôn ngữ |
|---|---|---|---|
| Advisory / ca đủ điều kiện | 24 / 20 | 40 / 23 | 64 / 43 |
| Cặp đo hoàn tất (dở) | 20 (0) | 21 (2) | 41 (2) |
| **Phát hiện trên cặp đo hoàn tất** | **1/20** | **2/21** | **3/41** |
| Phát hiện trên tổng advisory | 1/24 | 2/40 | 3/64 |
| Vị trí đã vá vẫn bị báo (trên vị trí được phát hiện) | 1/1 | 2/2 | 3/3 |
| Mục rà CWE-918 trên commit trước bản vá (chưa phân loại) | 5 trên 24 commit (4) | 33 trên 39 commit (31) | 38 (35) |
| Thời gian mỗi lượt, tạo cơ sở dữ liệu / phân tích (trung vị, theo ngôn ngữ của lượt) | 10,3 / 13,1 giây (56 lượt) | 11,0 / 14,4 giây (114 lượt) | — |

- **Rà lại 40 ca không được phát hiện** (38 ca bỏ sót có cặp hoàn tất và 2 ca dở): **22 ca có nguyên
  nhân đã xác minh**. Nguồn của ca nằm ngoài mô hình đe dọa mặc định của truy vấn (tham số thư viện,
  tệp cấu hình, giá trị đọc lại từ cơ sở dữ liệu), hoặc framework hay thư viện gửi yêu cầu không có
  mô hình trong gói truy vấn đã ghim (h3, Hono, Cloudflare Workers, swob, MCP, ofetch, `acme`), hoặc
  lời gọi qua `getattr` động. 18 ca còn lại chỉ có giả thuyết.
- **Ba ca được phát hiện** đều có đường dữ liệu đi đúng điểm vào advisory nêu. Sau bản vá, CodeQL vẫn
  báo cùng đường, vì phép kiểm của bản vá không là rào chắn của truy vấn.
- **Tập dữ liệu ban đầu của dự án** (OSSF, 3 ca JavaScript, 2 đo được): 1 phát hiện, 1 bỏ sót. Tập này
  chưa đủ căn cứ, nên mới dựng E6.
- **Nguồn và lệnh dựng lại bảng:** [cwe918-ghsa-v0.6/](../../experiments/evaluation/cwe918-ghsa-v0.6/README.md);
  [plans/multi-cwe.md §27](../plans/multi-cwe.md).

**Tóm tắt phần mở rộng.**

| Nhóm | Hồ sơ | Bước có bằng chứng | Kết quả chính (đơn vị, mẫu số) |
|---|---|---|---|
| CWE-22 | `path-traversal-v0.2` (gói bằng chứng v0.2) | Thẩm định và gạn | Cảnh báo sai bị loại 4/43, lỗi thật bị loại 0/7 (mã thật; số của giai đoạn nghiên cứu, nguyên mẫu chạy lại đúng trên hai kho) |
| CWE-89 | `multi-cwe-v0.4` | Gộp | Mục rà 343 → 306 trong vùng có nhãn của 174 cặp SVEN (sau sửa sai lệch D1; theo giao thức lúc chốt: 322), không mất ca có nhãn |
| CWE-79 | `multi-cwe-v0.5` | Phát hiện | CodeQL 2/60 ca có nhãn độc lập (bảng chính đã chốt); 14/41 ca OSSF đo được |
| CWE-918 | `multi-cwe-v0.6` (`ssrf-v0.1`) | Phát hiện | 3/41 cặp đo hoàn tất (1/20 Python, 2/21 JS/TS) |
| Năm nhóm | `multi-cwe-v0.6` | Kỹ thuật | Bốn nhóm cũ giống `v0.5` trên 8/8 nguồn; SARIF 288/288 |

### 3.3.5. Bằng chứng CodeQL cho CWE-78 trên JavaScript/TypeScript (quy tắc G5)

**Câu hỏi.** Bằng chứng CodeQL mới gạn thêm được bao nhiêu cảnh báo sai trên mã thật, có gạn nhầm ca
đúng không, và người rà phải xem ít hơn bao nhiêu mục?

**(a) Mốc.** Mã kiểm thử của `multi-cwe-v0.6` ở `aa53444`; nhóm CWE-78 của nó là
`command-injection-v0.3` (manifest `1b3b824a…`). Công cụ: Semgrep CE 1.178.0, CodeQL 2.27.1 (gói truy
vấn JavaScript 2.4.6, thư viện `codeql/javascript-all` 2.10.2), ESLint 10.15.0 với
eslint-plugin-security 4.2.1. Bảng trước–sau của 84 package (mục 3.3.2(l)) dựng lại từ SARIF và nhãn
đã lưu cho đúng từng byte. Gói rà mù 38 mục đã được trả lời: người rà thứ hai là một mô hình AI (Codex, theo yêu cầu của chủ đề án ngày 2026-11-18), không phải con người: trùng 34/38 (kappa 0,79), trùng 15/15 vị trí CVE đã biết, không cặp nào đối nghịch An toàn/Có lỗi; bốn bất đồng đều qua "chưa xác định" và được giữ là chưa giải quyết.

**(b) Dạng cảnh báo sai được chọn.** Sau `v0.3`, danh sách rà của 84 package còn 10 đơn vị An toàn:
6 `validated_or_escaped`, 2 `internal_values_only`, 1 `constant_command` (lời gọi không định vị được),
1 `no_shell`. Chỉ 2 trong 11 đơn vị An toàn có cảnh báo CodeQL, nên một quy tắc kiểu G1 (so truy vấn
CodeQL mặc định với bản có rào chắn) nhiều nhất chạm tới 2 đơn vị, và cả hai cũng có cảnh báo Semgrep.
Dạng được chọn là **chuỗi lệnh chỉ gồm hằng và giá trị số**: phân tích tĩnh kiểm tra được, và gặp lại
trong `killport` (pid đổi bằng `+x` rồi đi qua `map` và `async.each`) và `nodemon` (`lib/version.js`:
hàm cục bộ mà mọi lời gọi truyền chuỗi hằng). Trần biết trước trên dữ liệu phát triển là 2/10 đơn vị
An toàn; các đơn vị còn lại cần bằng chứng về kiểm tra hay trích dẫn giá trị, gói không mô hình hóa.

**(c) Gói bằng chứng và quy tắc G5.** Gói CodeQL `command-injection-evidence-js-v0.1`, hồ sơ thử nghiệm
`command-injection-v0.4` (manifest `dbc6b595…`). Truy vấn đối chứng báo mọi lời gọi `exec`, `execSync`
hay `util.promisify(exec)`; truy vấn có bằng chứng chỉ báo lời gọi mà mọi phần của chuỗi lệnh được chứng
minh là hằng hoặc số. Phép chứng minh đóng khi không chắc, bỏ cuộc trên cả database khi mã được quét
thay một đối tượng dựng sẵn mà nó dựa vào, và trên cả tệp khi có `eval` trực tiếp hoặc `with`. G5 gạn
khi (mục 2.4.3): lượt quét và bước bằng chứng hoàn tất; lời gọi được định vị và được truy vấn đối chứng
xét đúng vùng; truy vấn bằng chứng báo đúng vùng; không công cụ nào khẳng định luồng dữ liệu; mọi cảnh
báo khác chỉ khớp mẫu. Mâu thuẫn hay luật chưa phân loại giữ mục lại, kèm lý do riêng.

Kiểm thử: 107 lời gọi đánh dấu trong sáu bộ ca tổng hợp (29 chứng minh, 78 giữ; lớp chặn bỏ cuộc
13 lần) đều đúng, chạy trong image worker; 23 kiểm thử backend cho G5 và hồ sơ `v0.4`. Hai vòng rà phản
biện do một mô hình khác viết 21 và 8 ca nhằm làm gói chứng minh sai một lệnh có thể bị chèn; trước khi
sửa gói chứng minh sai 20/21 và 7/8, sau khi sửa 0. Các ca đó là bộ kiểm thử `adversarial*`.

**(d) Kết quả trên dữ liệu phát triển (84 package, gói viết khi đã thấy dữ liệu).** 326 lời gọi
`exec`/`execSync` được định vị, 323 được truy vấn đối chứng xét đúng vùng; 161 lời gọi được chứng minh,
159 trong số đó không có ứng viên. Trên 146 đơn vị có nhãn: chứng minh 2 An toàn, 0 Có lỗi, 0 Chưa xác
định; G5 gạn 1 (`nodemon` `lib/version.js:79`), giữ 1 vì Semgrep khẳng định luồng (`killport`
`index.js:29`). Đơn vị An toàn trong danh sách rà 10 → 9, số mục rà 145 → 144. Trong 69 vị trí lỗi
đã biết, chỉ một vị trí được chứng minh: "published sink" của SecBench.js cho `enpeem` trỏ vào
`exec('npm -v')`, lệnh hằng; lời gọi có lỗi thật của hàm đó (dòng 114) không được chứng minh. Hồi quy
qua ứng dụng trên 6 package: `v0.3` cho đúng bản xuất đã lưu, `v0.4` bỏ G5 bằng `v0.3`, SARIF giữ đủ
cảnh báo gốc.

**(e) Tập giữ lại H2.** Giao thức (`PROTOCOL-CWE78-JS.md`), hướng dẫn gán nhãn, mọi script, mã băm của
hồ sơ `v0.4` và gói bằng chứng, cây mã ứng dụng (`b763e9d5`, trên `5dd6590`) và hai image được băm lúc
2026-11-17T17:35:32Z, **trước khi** tải advisory nào (`FREEZE.json`).

- **Nguồn:** GitHub Advisory Database, hệ sinh thái npm, CWE-78 và CWE-77, đã duyệt: 518 advisory.
- **Tách khỏi dữ liệu phát triển:** loại advisory có kho hoặc tên gói trùng bất kỳ tập dữ liệu nào của
  dự án (53 advisory; gồm SecBench.js, 84 nguồn J1, `pairs-v1`, OSSF), do GitHub Security Lab hay
  CodeQL tìm ra, bị thu hồi, mang điểm yếu khác, hoặc không có đúng một commit sửa lỗi. Còn 110 ứng
  viên của 99 kho; thứ tự cố định theo mã băm.
- **Ca:** 40 ca đầu thỏa điều kiện (một ca mỗi kho, một commit cha, tệp JS/TS bị sửa, tối đa 400 dòng
  đổi, kho lưu trữ trong giới hạn của ứng dụng). Mỗi ca hai snapshot: trước bản vá và bản vá, quét
  đúng một lần qua API bằng `command-injection-v0.4` trên kho lưu trữ đã ghim mã băm.
- **Nhãn vị trí lỗi** (trước khi quét, chỉ từ advisory, bản vá và mã của hai commit): 27 ca
  `shell_command` với 51 vị trí, 6 ca `argument_injection`, 5 ca `other`, 2 ca chưa xác định. Chỉ ca
  `shell_command` vào số phát hiện và bỏ sót. Người gán là trợ lý AI; một mô hình khác gán độc lập 10
  ca đầu (mục (f)).
- **Nhãn ứng viên** (sau khi quét, từ gói chỉ có mã, không tên công cụ hay quyết định): người gán A gán
  mọi đơn vị được chọn (60), người gán B (mô hình khác) gán mọi đơn vị bị gạn và một phần năm số còn
  lại (12), trộn chung để B không biết đơn vị nào bị gạn. A và B trùng 12/12.
- **Đơn vị đếm:** một dòng có ứng viên bắt đầu (một mục rà). **Quy tắc ghép nhãn:** đơn vị trùng dòng
  bắt đầu lời gọi của vị trí lỗi đã biết là Có lỗi; mọi đơn vị còn nhận nhãn ứng viên; hai nhãn khác
  nhau là "tranh chấp" và tính như Chưa xác định. **Lượt chạy dở:** báo riêng, không vào bảng chính.
- **Quy tắc tích hợp** (chốt trước): G5 được đề xuất khi, trên mọi snapshot hoàn tất, nó gạn ít nhất một
  đơn vị mà mọi nhãn là An toàn và `v0.3` không gạn, **và** không gạn đơn vị nào có nhãn Có lỗi hay
  Chưa xác định.

**(f) Kết quả trên H2.** 80 lượt quét: 69 hoàn tất, 7 chạy dở, 4 thất bại. Bốn lượt thất bại là hai ca
`electerm` và `mt7688-wiscan`, do lỗi của bộ định vị điểm chìm JavaScript có từ `v0.3` (xem (h)). Bảng
chính dùng 35 snapshot trước bản vá có lượt quét hoàn tất: 44 vị trí lỗi đã biết, 48 đơn vị, mọi đơn
vị đều có nhãn.

| Cấu hình | Mục phải rà | Vị trí lỗi được báo / 44 | Bỏ sót | Ca trúng / 22 | Có lỗi | An toàn | Chưa xác định | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Semgrep riêng | 38 | 25 | 19 | 11 | 25 | 11 | 2 | 0,69 | 0,57 | 0,63 |
| CodeQL riêng | 14 | 12 | 32 | 10 | 13 | 1 | 0 | 0,93 | 0,27 | 0,42 |
| ESLint riêng | 15 | 11 | 33 | 11 | 10 | 4 | 1 | 0,71 | 0,25 | 0,37 |
| Semgrep sàng lọc → CodeQL thẩm định (đề cương) | 7 | 6 | 38 | 4 | 6 | 1 | 0 | 0,86 | 0,14 | 0,24 |
| (Semgrep ∪ ESLint) sàng lọc → CodeQL thẩm định | 11 | 10 | 34 | 8 | 10 | 1 | 0 | 0,91 | 0,23 | 0,36 |
| Hợp mọi nguồn sau gộp | 48 | 31 | 13 | 17 | 32 | 14 | 2 | 0,70 | 0,70 | 0,70 |
| Sau thẩm định hiện tại (`v0.3`, G1–G4) | 48 | 31 | 13 | 17 | 32 | 14 | 2 | 0,70 | 0,70 | 0,70 |
| Sau bằng chứng mới (`v0.4`, thêm G5) | 48 | 31 | 13 | 17 | 32 | 14 | 2 | 0,70 | 0,70 | 0,70 |

Precision tính trên đơn vị: Có lỗi / (Có lỗi + An toàn), bỏ Chưa xác định. Recall tính trên vị trí lỗi
đã biết. F1 ghép hai số đó nên chỉ để so các cấu hình với nhau. "Ca trúng" là ca `shell_command` có
ít nhất một vị trí lỗi được báo (22 ca có lượt quét trước bản vá hoàn tất). Vị trí dồn vào một ca:
`Orcus2021/code-review-mcp-server` chiếm 17/44 vị trí, nên recall theo vị trí phụ thuộc nhiều vào ca
đó; theo ca, hợp mọi nguồn trúng 17/22, luồng của đề cương 4/22.

- **G5 không giảm khối lượng rà trên tập giữ lại (kết quả âm).** Trên 69 lượt quét hoàn tất có 75 ứng
  viên và 0 ứng viên bị gạn, bởi G5 hay bởi các quy tắc cũ. Số mục phải rà ở bảng chính: 48 → 48 → 48.
- **Gạn nhầm:** 0 ca đúng hay chưa xác định bị gạn nhầm, báo dưới dạng số đếm. Tỷ lệ gạn nhầm trong số
  các mục bị gạn **không tính được**, vì không có mục nào bị gạn; con số 0 này không chứng tỏ G5 an
  toàn.
- **Bước chứng minh trên ca có lỗi** (một số đo hẹp hơn, không phải tỷ lệ gạn nhầm): truy vấn có bằng
  chứng không chứng minh lời gọi nào là vị trí lỗi: 0 trong 41 vị trí lỗi
  đã biết mà truy vấn đối chứng xét (51 vị trí; 3 thuộc snapshot thất bại, 7 không phải lời gọi
  `exec`/`execSync`), và 0 trong 33 đơn vị có nhãn Có lỗi hay Chưa xác định được xét (38 đơn vị).
- **Vì sao G5 không gạn gì:** trên các lượt hoàn tất có 75 ứng viên. 49 ứng viên ở lời gọi `exec` hoặc
  `execSync`, cả 49 đều được truy vấn đối chứng xét và **không** được chứng minh là lệnh chỉ gồm hằng
  và số. 26 ứng viên còn lại ở `spawn`/`spawnSync`, ngoài phạm vi G5. Lượt chẩn đoán đăng ký trước (`diagnose.py`, trên đúng kho lưu trữ đã ghim) cho thấy lý do: trên 69
  snapshot hoàn tất, bộ định vị tìm 95 lời gọi `exec`/`execSync`, truy vấn đối chứng xét cả 95, truy vấn
  có bằng chứng chứng minh 19, và **không lời gọi nào trong 19 có ứng viên**. Gói chỉ chứng minh được
  những lời gọi mà không công cụ nào báo. Lớp chặn bỏ cuộc (cho cả database hoặc một tệp) ở 9 snapshot
  của 5 ca.
- **Vì sao cả 75 mục vẫn phải rà** (đọc sau khi chấm, từ báo cáo, lượt chẩn đoán và nhãn đã lưu; không
  chạy truy vấn mới trên tập giữ lại; `figures.py`, `g5_scope_breakdown`):

  | Nhóm theo G5 | Ứng viên | Có lỗi | An toàn | Chưa xác định / tranh chấp | Chưa gán nhãn |
  |---|---:|---:|---:|---:|---:|
  | Ngoài phạm vi (`spawn`, `spawnSync`) | 26 | — | — | — | — |
  | Thuộc phạm vi, đã xét, không chứng minh được | 43 | 29 | 6 | 4 | 4 |
  | Thuộc phạm vi, thiếu dữ liệu: lớp chặn bỏ cuộc cho cả database | 6 | 2 | 2 | 0 | 2 |
  | Thuộc phạm vi, đã chứng minh nhưng bị chặn vì mâu thuẫn | 0 | | | | |
  | Thuộc phạm vi, truy vấn đối chứng không xét | 0 | | | | |

  Trong 8 đơn vị An toàn thuộc phạm vi, 4 thuộc dạng G5 nhắm tới (lệnh hằng hoặc chỉ gồm số) nhưng
  không được chứng minh, mỗi đơn vị vì một chỗ gói không mô hình hóa: `node-tree-kill` (`pid` là tham
  số của hàm được xuất, chỉ có phép kiểm `typeof pid !== "number"`), `global-modules-path` (lệnh lấy
  giá trị trả về của một hàm có biến bị gán lại có điều kiện), `ntesseract` (`child.pid` là thuộc tính
  của tiến trình con) và `hfs` (biểu thức chọn giữa hai hằng, nhưng lớp chặn bỏ cuộc cho cả database).
  4 đơn vị còn lại là dạng an toàn khác (giá trị nội bộ 3, đã kiểm tra 1). Không có chỗ hở nào lặp lại,
  nên sửa gói cho một chỗ chỉ gỡ được một mục; H2 nay đã là dữ liệu đã xem, không dùng để đo lại.
- **Mục gộp nhầm:** phép kiểm đã khóa đánh dấu 18 cảnh báo ở 5 đơn vị có vị trí báo nằm ngoài vùng lời
  gọi được ghép. Cả 18 đều là `js/shell-command-constructed-from-input` của CodeQL, loại cảnh báo đặt
  vị trí chính ở chỗ dựng chuỗi lệnh; vị trí liên quan "shell command" của cả 18 nằm trong đúng lời
  gọi được ghép. Đọc lại theo vị trí điểm chìm (sai lệch D6, sau khi chấm): 0 mục gộp nhầm.
- **Thời gian** (trung vị trên 69 lượt hoàn tất, một lần đo): bước bằng chứng mới `codeql-evidence`
  3,97 giây (lớn nhất 4,73); tạo cơ sở dữ liệu CodeQL 4,78; truy vấn CodeQL 7,58; Semgrep 1,27; ESLint
  0,41; bộ định vị 1,07; bước bằng chứng Semgrep 1,12. Cả lượt quét trong worker: trung vị 19,3 giây,
  lớn nhất 93,3.
- **Lượt chạy dở:** 3 snapshot trước bản vá (`haxcms-nodejs`, `graphql-tools`, `workers-sdk`; 4 vị trí
  lỗi đã biết, 2 được báo, 19 đơn vị, 17 chưa gán nhãn) và 4 snapshot bản vá; không gạn gì.
- **Snapshot bản vá** (34 lượt hoàn tất): 27 đơn vị, không đơn vị nào có nhãn Có lỗi. 13 trong 42 vị
  trí đã vá của các lượt này vẫn được báo (8 An toàn, 5 Chưa xác định), không vị trí nào bị gạn.
- **Phân tích riêng trên 10 ca gán đôi** (sai lệch D5, không thay kết quả trên): hai người gán vị trí
  trùng hẳn 4/10 ca, cùng nhãn ca và loại điểm yếu 8/10; 22 vị trí chung, 4 chỉ người thứ nhất, 7 chỉ
  người thứ hai. Trợ lý điều phối phân xử 6 ca bất đồng theo tiêu chí ghi trong
  `site-review/REVIEW.md`, trước khi đọc kết quả quét (tệp ghi lúc 2026-11-17T18:04:39Z, giữa lượt quét);
  người dùng chấp nhận phân xử này làm phân xử của người rà. Trên 5 ca `shell_command` có lượt quét
  trước bản vá hoàn tất:

  | Bộ nhãn vị trí | Ca trúng | Ca bỏ sót | Vị trí | Được báo | Bỏ sót | Recall theo vị trí |
  |---|---:|---:|---:|---:|---:|---:|
  | Người gán 1 (giao thức) | 4 | 1 | 22 | 14 | 8 | 0,64 |
  | Người gán 2 | 4 | 1 | 25 | 15 | 10 | 0,60 |
  | Sau phân xử | 4 | 1 | 24 | 14 | 10 | 0,58 |

  Ba bộ nhãn cho cùng số ca trúng; khác nhau chỉ ở số vị trí (17 vị trí của `Orcus2021` giống nhau ở
  cả ba bộ).
- **Phiếu rà độc lập 40 ca** (`site-review/REVIEW-40.md`, không có kết quả quét; trả lời trong
  `answers-40.json`, do chủ đề án cung cấp ngày 2026-11-18; tệp không ghi ai điền). Người rà quyết định
  lại từng ca theo cùng tiêu chí: 24 ca có vị trí `shell_command`, 5 `argument_injection`, 8 `other`, 3
  chưa xác định. Chấm bằng `site-review/score_40.py`, cùng quy tắc ghép của `score.py`; kết quả của giao
  thức (người gán 1) không đổi:

  | Bộ nhãn vị trí | Ca được tính | Ca có vị trí được báo | Vị trí được báo | Bỏ sót | Recall theo vị trí |
  |---|---:|---:|---:|---:|---:|
  | Người gán 1 (giao thức), 40 ca | 22 | 17 | 31 | 13 | 0,70 |
  | Người rà độc lập, 40 ca | 20 | 16 | 27 | 10 | 0,73 |
  | Người rà độc lập, trên 10 ca gán đôi | 5 | 4 | 12 | 7 | 0,63 |

  G5 không gạn gì nên số sau v0.4 bằng số trên ở cả hai bộ. Người rà trùng người gán 1 ở 31/40 ca
  (quyết định và vị trí), chỉ khác vị trí ở 3 ca (bớt 5 lời gọi CLI ở `Orcus2021`, thêm 2 lời gọi cài đặt
  ở `lifion-verify-deps`, bỏ lời gọi `eval` ở `pixl-class`) và khác loại hay mức xác định ở 6 ca
  (`SignalK`, `create-mcp-server-stdio`, `haxcms-nodejs`, `snyk-php-plugin` thành chưa xác định hoặc
  `other`; `node-chromedriver` thành `other`; `snowflake-connector` được xác định là `other`). Phiếu có in
  đề xuất của người gán, nên mức trùng 31/40 không mù với người gán 1.

**(g) Quyết định tích hợp: không đưa G5 vào luồng chính.** Điều kiện lợi ích không đạt: G5 không gạn đơn
vị nào trên H2, nên không giảm khối lượng rà. Điều kiện "0 ca đúng hoặc chưa xác định bị gạn nhầm" đạt
về số đếm chỉ vì không có gì bị gạn; tỷ lệ gạn nhầm không tính được. Kết quả đã khóa giữ nguyên.
`command-injection-v0.4` giữ là hồ sơ thử nghiệm; nhóm CWE-78 của `multi-cwe-v0.6` vẫn dùng
`command-injection-v0.3`. Hồi quy trên 6 package phát triển cho thấy `v0.3` không đổi và SARIF của
`v0.4` giữ đủ cảnh báo gốc. Đây là kết quả âm và hợp lệ: trên mã thật chưa từng xem, các lời gọi
`exec` có cảnh báo không phải loại lệnh chỉ gồm hằng và số; gói bằng chứng chỉ chứng minh được những
lời gọi mà không công cụ nào báo.

**(h) Giới hạn và sai lệch.**

- **Nhãn do trợ lý AI gán.** Nhãn vị trí: một trợ lý (bốn phiên) cho 40 ca, một mô hình khác cho 10 ca;
  nhãn ứng viên: hai mô hình, trùng 12/12 trên phần chung. Người dùng chấp nhận phân xử AI cho 6 ca
  bất đồng vị trí. Phiếu rà độc lập 40 ca đã được trả lời (bảng ở (f)); tệp trả lời không ghi người điền
  là ai, nên chưa khẳng định đây là nhãn của con người.
- **Recall chỉ đo ở vị trí lỗi đã biết** của 27 ca `shell_command`; ca chèn đối số, ca `other` và ca chưa
  xác định không vào. Mức đồng thuận vị trí 4/10 cho thấy recall phụ thuộc người gán (bảng ở (f)), và
  một ca chiếm 17/44 vị trí; số theo ca (17/22) ít phụ thuộc vào cách đếm vị trí hơn.
- **Không đo được độ an toàn của G5 trên H2.** Không có lần gạn nào, nên tỷ lệ gạn nhầm không tính được
  và số 0 ca đúng bị gạn nhầm không phải bằng chứng G5 an toàn. Hai số đo hẹp hơn chỉ cho biết bước
  chứng minh không chứng minh lời gọi có lỗi nào: 0/41 vị trí lỗi được xét trên H2 (mục (f)) và 0/122
  đơn vị Có lỗi trên dữ liệu phát triển.
- **Lỗi bộ định vị điểm chìm JavaScript (D3).** Lời gọi `exec(...)` nhiều dòng có biểu thức chính quy
  chứa dấu nháy trong hàm callback làm cả lượt quét thất bại, nên hai ca không có mục nào để rà. Sau
  phép đo, bộ định vị được sửa: lời gọi không đọc được bị bỏ qua, bước định vị và lượt quét thành
  `partial`, mọi cảnh báo được giữ và không gì bị gạn (kiểm thử
  `backend/tests/workflows/scans/test_javascript_locator_unreadable.py`). H2 không được quét lại bằng
  bản đã sửa.
- **Sai lệch khác:** D1 người gán vị trí dùng lệnh `git log` chỉ đọc ngoài danh sách; D2 `score.py` gọi
  lượt quét thất bại là `other_profile`; D4 `locate_spans.py` chạy qua một lớp bọc vì lỗi D3; D5 phân
  tích riêng 10 ca gán đôi; D6 đọc lại phép kiểm mục gộp nhầm theo vị trí điểm chìm, sau khi chấm.
  Không tệp nào trong `FREEZE.json` bị sửa trước khi chấm; sau khi chấm, cây mã ứng dụng mà nó ghi
  mã băm đổi vì bản sửa D3 (giao thức, script, hồ sơ và gói bằng chứng không đổi).
- Thời gian đo một lần; 3 trong 40 ca trước bản vá chạy dở và 2 ca thất bại.

**Tái lập.** [experiments/evaluation/cwe78-js-ghsa-v0.4/](../../experiments/evaluation/cwe78-js-ghsa-v0.4/README.md)
giữ giao thức, script, nhãn, báo cáo và SARIF của 80 lượt quét, `score.json` và các bảng; `figures.py`
tính lại các số của mục này mà `score.py` không tính (tách điểm chìm, lượt chẩn đoán, phép kiểm gộp nhầm
đọc lại, thời gian cả lượt, số theo ca, vị trí đã vá);
`experiments/tests/test_cwe78_js_ghsa_bundle.py` kiểm các tệp đã khóa và chấm lại từ bản sao của thư
mục. Dữ liệu phát triển và hồi quy: [experiments/evaluation/js-evidence-v0.4/](../../experiments/evaluation/js-evidence-v0.4/README.md).

### 3.3.6. CWE-22 cho JavaScript/TypeScript: dùng lại cơ chế của CWE-78 (`multi-cwe-v0.7`, `multi-cwe-v0.8`)

**Câu hỏi.** Cơ chế thẩm định bằng bằng chứng của CWE-78 dùng lại được đến đâu cho CWE-22 trên
JavaScript/TypeScript?

**Hai phiên bản, một phép đo.** Mọi số đo trên tập giữ lại ở mục này là của `multi-cwe-v0.7`:

| Phiên bản | Vai trò | Cách xếp CWE-22 |
|---|---|---|
| `multi-cwe-v0.7` | Phiên bản đã đo; khóa bằng mã băm, giữ để tra cứu và tái lập | Hai mục theo ngôn ngữ: nhóm `path-traversal` (Python, `path-traversal-v0.2`) và nhóm riêng `path-traversal-js` (JS/TS, `path-traversal-js-v0.1`), vì khi đó mỗi nhóm chỉ nhận một thành viên |
| `multi-cwe-v0.8` | Lựa chọn chính của form | Một nhóm `path-traversal`, mỗi ngôn ngữ một thành viên: Python `path-traversal-v0.2` như trước, JS/TS `path-traversal-js-v0.2` với hai truy vấn của `v0.7` |

Hệ thống bao phủ năm mã CWE: 78, 22, 89, 79, 918. `v0.8` không được đo lại trên tập giữ lại. Nó được nghiệm
thu trên dữ liệu phát triển, và trên đầu ra đã lưu của 50 snapshot giữ lại (mục (f)): trên đó nó cho đúng
cảnh báo và quyết định của `v0.7`. Nếu một phiên bản sau đổi cảnh báo hay quyết định gạn, cần một tập độc lập
mới để đo hiệu quả phát hiện của phiên bản đó.

**(a) Nhóm mới và truy vấn.**

- Hai truy vấn chuẩn của CodeQL mang nhãn CWE-22 cho JavaScript: `js/path-injection` (`TaintedPath.ql`) và
  `js/zipslip` (`ZipSlip.ql`). Gói `codeql/javascript-queries` 2.4.6, CodeQL 2.27.1; truy vấn được ghim bằng
  SHA-256.
- Hai truy vấn chạy trong một lượt riêng trên database JavaScript của lượt quét, không tạo database mới.
- Đơn vị là mỗi vị trí CodeQL báo, ở mức U, không có điều kiện gạn.

**(b) Đối chứng kỹ thuật của `v0.7`** (dữ liệu phát triển không nhãn, stack thật):

- **Năm nhóm cũ không đổi:** năm nhóm cũ của `v0.7` giống hệt mốc `v0.6` trên 9/9 nguồn phát triển. Các
  nguồn là tám nguồn của mục 3.3.4 và một đầu vào tổng hợp mới, gọi là đầu vào sáu nhóm. Nó có ca cho sáu
  nhóm của `v0.7`: CWE-78, CWE-22 Python, CWE-89, CWE-79, CWE-918, CWE-22 JS/TS, tức năm mã CWE.
- **Phát hiện trên đầu vào sáu nhóm:** nhóm mới báo đúng 5 ca dương tổng hợp và không báo 5 ca an toàn. Một
  dòng có cả CWE-22 và CWE-78 cho hai đơn vị riêng.
- **Bằng CodeQL chạy riêng:** cảnh báo của lượt trong ứng dụng trùng CodeQL chạy riêng trên đúng byte của
  snapshot (5 = 5; 0 = 0 trên hai nguồn khác). Trên 58 snapshot phát triển GHSA, 56/56 snapshot đo được
  bằng nhau; 2 snapshot `fastify-static` thất bại ở cả hai phía, vì bộ giải nén của ứng dụng từ chối một
  liên kết tượng trưng.
- **Tiêm lỗi ở ranh giới công cụ:** lượt mới thất bại trước khi ghi, thoát mã khác 0 sau khi ghi, hoặc báo
  chưa hoàn tất. Cả ba lần, năm nhóm kia giống hệt lượt sạch và mọi cảnh báo đã có được giữ ở danh sách rà.
- **Luồng qua giao diện:** chọn profile trong form, lọc theo nhóm, mở chi tiết đơn vị, xem báo cáo trước–sau
  và tải SARIF (Playwright trên stack đầy đủ).

**(c) Dữ liệu phát triển và quyết định về bằng chứng.**

- **Kiểm kê:** advisory GHSA npm CWE-22/23/36. Kết quả: 596 advisory, 127 ứng viên ở 88 kho, sau khi loại
  mọi kho và gói đã dùng, kể cả 40 kho của H2.
- **Chia tập:** chia theo băm của tên kho trước khi đọc mã nào. Phần phát triển có 29 ca; phần giữ lại có
  25 ca; phần dự trữ được niêm phong.
- **Phát hiện trên phần phát triển (CodeQL chạy riêng):** 41 cảnh báo ở 40 vị trí theo tệp và dòng, chỉ ở 4
  ca. Có 85 vị trí lỗi đã biết; 8 được báo, ở 3/21 ca.
- **Nhãn của 40 vị trí** (trợ lý AI, gói chỉ có mã): 9 Có lỗi, 31 An toàn.
- **Tiêu chí "dạng lặp lại", chốt trước:** ít nhất 3 đơn vị An toàn ở ít nhất 2 kho có chung một lý do an
  toàn kiểm được bằng phân tích tĩnh. **Đọc theo cơ chế an toàn, không dạng nào đạt**; mỗi cơ chế chỉ gặp ở
  một kho:

  | Cơ chế an toàn | Đơn vị | Kho |
  |---|---:|---:|
  | So tiền tố bằng `substr` sau chuẩn hóa | 4 | 1 |
  | `dirname` của đường dẫn tải lên multer | 8 | 1 |
  | Luồng qua đối tượng cấu hình của nhà phát triển | 12 | 1 |
  | Chỉ còn phần tên | 6 | 1 |
  | Hàm phụ kiểm rồi ném lỗi | 1 | 1 |

- **Cách đọc tiêu chí là một lựa chọn.** Gộp theo loại An toàn thì đạt về số: `contained` có 5 đơn vị ở 2
  kho, `not_external` có 20 đơn vị ở 2 kho. Nhưng mỗi loại gồm hai cơ chế khác nhau, và một điều kiện gạn
  chỉ nhận ra được một cơ chế; viết điều kiện cho một cơ chế thì chỉ chạm tới một kho.
  - Cách đọc theo cơ chế được chọn **sau khi** đã xem nhãn của dữ liệu phát triển
    (`dev/PATTERN-DECISION.md`, 2026-11-18, trước lần chốt thứ hai và trước khi đọc mã của tập giữ lại).
  - Nếu đọc theo loại, cần viết và kiểm một điều kiện gạn cho từng cơ chế. Quyết định không bật gạn có
    thể được xem lại theo cách đọc đó.
- **Quyết định:** nhóm chỉ phát hiện và giữ; không viết điều kiện gạn. Profile phát hiện được hoàn thành;
  chưa bật gạn vì, theo cách đọc trên, dữ liệu phát triển không cho dạng nào đủ căn cứ.

**(d) Tập giữ lại, đo bằng `multi-cwe-v0.7`** (`PROTOCOL-CWE22-JS.md`).

- **Chốt trước khi mở kết quả** (chốt lần hai lúc 2026-11-18T03:03:59Z): nhãn, phiên bản (cây mã, hai
  image, hồ sơ, hai truy vấn), phạm vi quét, đơn vị đếm và cách xử lý lượt chạy dở.
- **Nhãn vị trí lỗi đã biết:** gán từ advisory và bản vá trước khi quét. Người gán 1 là trợ lý AI, bốn
  phiên, gán mọi ca. Người gán 2 là Codex, gán độc lập 8 ca đầu; hai bên trùng hẳn 6/8 ca, 2 ca khác ở số
  vị trí.
- **Quét:** mỗi snapshot đúng một lần, từ 03:20:48Z đến 04:35:24Z.
- **Nhãn đơn vị** (sau khi quét, gói chỉ có mã): người gán A (trợ lý AI, ba phiên) gán cả 72 đơn vị. Người
  gán B (Codex) gán 15 đơn vị chọn theo băm; hai bên trùng 14/15, và đơn vị khác nhau được tính là tranh
  chấp.
- **Bảng chính:** 22 snapshot trước bản vá, trên đúng byte đã ghim, lượt quét không thất bại, bước của nhóm
  `completed`. Ngoài bảng chính có 3 ca, liệt kê riêng:
  - `erxes` và `vite`: lượt của nhóm `partial`, vì CodeQL báo `js/parse-error` ở 50 và 45 tệp.
  - `chrome-devtools-mcp`: tạo database JavaScript thất bại.

| Cấu hình (cùng 22 snapshot) | Mục phải rà | Vị trí lỗi được báo / 52 | Ca trúng / 15 | Có lỗi | An toàn | Chưa xác định / tranh chấp | Bị gạn | Gạn nhầm | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeQL riêng | 11 | 7 | 4 | 8 | 1 | 2 | — | — | 0,89 | 0,13 | 0,23 |
| Sau gộp | 11 | 7 | 4 | 8 | 1 | 2 | — | — | 0,89 | 0,13 | 0,23 |
| Sau thẩm định | 11 | 7 | 4 | 8 | 1 | 2 | 0 | 0 | 0,89 | 0,13 | 0,23 |

- **Kết quả âm hợp lệ:**
  - không cảnh báo sai nào được gạn, vì nhóm không có điều kiện gạn;
  - 0 ca đúng hoặc chưa xác định bị gạn nhầm (số đếm); tỷ lệ gạn nhầm không tính được;
  - theo quy tắc chốt trước, **không đề xuất bật gạn**.
- **Mục phải rà:** 11 → 11 → 11. Mỗi vị trí chỉ có một cảnh báo, nên phép gộp không giảm gì.
- **Phát hiện thấp:** 9 trong 15 ca có vị trí lỗi đã biết không có đơn vị CWE-22 nào. Hai truy vấn chuẩn
  bỏ sót phần lớn lỗi duyệt đường dẫn của các thư viện npm này; bảng đo đúng phát hiện của công cụ đã chọn.
- **Snapshot bản vá** (22 lượt dùng được): 11 mục, gồm 4 Có lỗi và 7 An toàn (chỉ còn phần tên 3, đã kiểm
  nằm trong thư mục 3, không định giới hạn 1). CodeQL vẫn báo cả vị trí đã vá.
- **Ba ca ngoài bảng chính:** `erxes` và `vite` có 26 đơn vị trước bản vá, gồm 14 Có lỗi và 12 An toàn, nhưng
  0/7 vị trí lỗi đã biết được báo. `chrome-devtools-mcp` không có đơn vị nào.
- **Thời gian** (trung vị trên 44 lượt dùng được, một lần đo, có tranh chấp CPU với lượt quét phát triển):
  bước mới `codeql-path-traversal-js` 5,74 giây (lớn nhất 13,94); tạo database 6,55; lượt CodeQL CWE-78
  8,87; cả lượt quét trong worker 45,1 (lớn nhất 135).

**(e) CWE-78/G5 và CWE-22/JS/TS, mỗi phép đo một mẫu số.**

| Phép đo | CWE-78/G5 trên H2 (`command-injection-v0.4`) | CWE-22/JS/TS trên tập giữ lại (`multi-cwe-v0.7`) |
|---|---|---|
| Tập, đơn vị đếm | 40 advisory npm CWE-78/77; bảng chính 35 snapshot trước bản vá; đơn vị sau gộp theo lời gọi | 25 advisory npm CWE-22/23/36; bảng chính 22 snapshot trước bản vá; mỗi vị trí báo một đơn vị |
| Lượt dùng được | 69/80 lượt hoàn tất | 44/50 lượt (lượt quét không thất bại, bước của nhóm hoàn tất) |
| Vị trí lỗi đã biết được báo | 31/44 (hợp nguồn); CodeQL riêng 12/44 | 7/52 (chỉ CodeQL) |
| Ca trúng | 17/22 (hợp nguồn) | 4/15 |
| Mục phải rà: CodeQL riêng → sau gộp → sau thẩm định | 14 → 48 (hợp bốn nguồn) → 48 | 11 → 11 → 11 |
| Precision có nhãn (Có lỗi / (Có lỗi + An toàn)) | 0,70 (32/46) | 0,89 (8/9) |
| Mục bị gạn | 0/75 ứng viên của 69 lượt | 0/72 đơn vị của 50 lượt |
| Ca đúng / chưa xác định bị gạn nhầm | 0 | 0 |
| Mục thuộc phạm vi của điều kiện gạn | 49/75 (`exec`, `execSync`) | Không có điều kiện gạn |
| Lý do không gạn | Gói không chứng minh được lời gọi nào có ứng viên | Không dạng cảnh báo sai nào lặp lại trên dữ liệu phát triển |
| Thời gian của bước mới | `codeql-evidence` 3,97 giây | `codeql-path-traversal-js` 5,74 giây |
| Nhãn | Trợ lý AI; Codex rà mù 38 đơn vị, trùng 34/38 | Trợ lý AI; Codex gán độc lập 8 ca vị trí (trùng 6/8) và 15 đơn vị (trùng 14/15) |

Hai cột có mẫu số khác nhau; không cộng hay so tỷ lệ giữa hai cột. Điểm chung là kết quả âm của bước gạn: cả
hai cơ chế đều không loại được cảnh báo sai nào trên tập giữ lại của mình, vì những lý do khác nhau.

**(f) Phiên bản `multi-cwe-v0.8`: một nhóm CWE-22, nghiệm thu trên dữ liệu phát triển.** Kiểm thử của ứng dụng (`test_path_traversal_languages.py`, 17 kiểm thử) và nghiệm thu trên stack thật, image
`v08-dev1` (worker `483827ce`, API `652e4157`). Không phép nào dùng tập giữ lại làm phép đo mới.

| Phép kiểm | Đầu vào | Kết quả |
|---|---|---|
| Lỗi cấu hình | Hai thành viên của một nhóm cùng ngôn ngữ | Bị từ chối khi nạp, báo tên nhóm, ngôn ngữ và hai profile; cách ghép cũ vẫn chỉ nhận một thành viên mỗi nhóm |
| Chỉ Python | Phần Python của đầu vào sáu nhóm | Một nhóm CWE-22, một lượt Python với `path-traversal-v0.2`; 3 đơn vị và SARIF bằng `v0.7` (mốc: `v0.7` chạy trên mã mới, vì đầu vào này được tạo sau phép đo; `v0.7` trên mã mới bằng `v0.7` đã đo, xem dòng dưới) |
| Chỉ JS/TS | Phần JS/TS của đầu vào sáu nhóm; `NodeGoat` | Một nhóm CWE-22, một lượt JavaScript với `path-traversal-js-v0.2`; 5 đơn vị (0 ở `NodeGoat`) có cùng luật, vị trí, thông điệp, kết quả SARIF gốc và quyết định như `v0.7` (mốc của phần JS/TS: `v0.7` trên mã mới, như dòng trên) |
| Có cả hai | Đầu vào sáu, năm, bốn, ba nhóm; `pygoat`, `vulpy`, `DSVPWA`, `dvpwa` (đều có tệp JS) | 9/9 nguồn đạt: bốn nhóm kia, CWE-22 Python và CWE-22 JS/TS bằng `v0.7`; CWE-22 hiện một lần trong lượt quét và báo cáo, mỗi ngôn ngữ một lượt, một dòng và một profile; 0 đơn vị JS/TS bị gạn |
| Dữ liệu GHSA phát triển | 8 snapshot phát triển có cảnh báo CWE-22 JS/TS (4 ca: `localhost-now`, `payload`, `mcphub`, `send`), quét lại bằng `v0.8` | 8/8 đạt: 41 ứng viên CWE-22 JS/TS bằng `v0.7` theo vị trí, quyết định, lý do, trạng thái bằng chứng và số cảnh báo; SARIF gốc của lượt, đọc từ kho lưu của ứng dụng, trùng hoàn toàn; SARIF xuất chỉ khác ba khóa định danh mang tên nhóm (`analysisFamily`, `unitKey`, `candidateKey`); CWE-22 Python và các nhóm khác bằng; 0 bị gạn |
| Một ngôn ngữ chạy dở | Stack thật: đầu vào sáu nhóm, lỗi tiêm vào lượt CWE-22 **JavaScript** (thất bại trước khi ghi, thoát mã khác 0, báo chưa hoàn tất). Chiều ngược lại (lượt CWE-22 **Python** thất bại hoặc chạy dở) chỉ kiểm bằng kiểm thử của ứng dụng, với công cụ giả lập | Kiểm thử: phần JS/TS, bốn nhóm kia và SARIF JS bằng lượt sạch. Stack thật, 4/4 đạt: lượt Python của nhóm vẫn `completed`, 3 đơn vị Python và SARIF Python bằng lượt sạch và vẫn xuất được; bốn nhóm kia bằng lượt sạch; cảnh báo JS đã có được giữ ở danh sách rà |
| `v0.7` trên mã mới | Đầu vào sáu nhóm | Cả sáu nhóm bằng lượt `v0.7` đã đo (bỏ các khóa đợt này thêm) |
| Lượt `v0.7` đã lưu | 108 lượt quét của nghiên cứu CWE-22 (50 giữ lại, 58 phát triển) | 108/108 mở được; SARIF xuất bằng tệp đã lưu; báo cáo bằng tệp đã lưu trừ các khóa thêm (`language`, `profile_id` của ứng viên, `languages` của nhóm) |
| Kiểm tra trên đầu ra đã lưu | SARIF gốc của lượt `codeql-path-traversal-js` của 50 snapshot giữ lại, đọc lại từ kho lưu của ứng dụng | Bước tạo đơn vị của thành viên phát hiện, chạy lại theo `v0.7`, cho đúng 72 mã đơn vị đã lưu và đúng quyết định API hiển thị; chạy theo `v0.8` cho cùng 72 đơn vị ở cùng vị trí và cùng quyết định, chỉ khác định danh theo tên nhóm; 0 bị gạn. Đây là kiểm tra trên đầu ra đã lưu, không phải phép đo mới |
| Giao diện | Playwright trên stack đầy đủ (`multi-cwe-v08-full-stack.spec.ts`), chạy lại trên image `v08-dev2` với manifest đã sửa | 3/3 đạt (45 giây); bảng chi tiết đơn vị ghi lượt `codeql-path-traversal` và ngôn ngữ của cảnh báo, kiểm trên một đơn vị Python và một đơn vị JS/TS; form mặc định chọn `v0.8`, lượt quét `visionmedia/send` (dữ liệu phát triển) có 4 đơn vị JS/TS ở danh sách rà, 0 bị gạn; lượt `v0.8` của đầu vào sáu nhóm hiện một hàng CWE-22 với hai dòng ngôn ngữ (Python 3 đơn vị, JS/TS 5) và tải được SARIF; lượt có lượt JavaScript chạy dở vẫn hiện Python `completed` và SARIF vẫn có kết quả Python |
| CI `scan-parity`, chạy ở máy cục bộ | Các lệnh của job: `curling` không ghi profile; `pygoat` và `visionmedia/send` với `profile=multi-cwe-v0.8` qua API; đầu vào sáu nhóm kiểm thêm bằng cùng script | Đạt cả bốn: mặc định của API vẫn `command-injection-v0.1`; `pygoat` một nhóm CWE-22, Python 3 ứng viên và 6 kết quả SARIF đúng danh sách đã chốt, JS/TS hoàn tất với 0 cảnh báo; `send` đủ 4 cảnh báo CWE-22 JS/TS đã chốt trong báo cáo và SARIF; đầu vào sáu nhóm 3 Python và 5 JS/TS trong một nhóm. Đối chứng âm thất bại đúng. **CI thật chưa chạy** (chưa có pull request) |

Kết luận: trên mọi đầu vào đã kiểm, `v0.8` cho cùng cảnh báo và cùng quyết định giữ/gạn như `v0.7`; chỉ cách
nhóm và cách hiển thị thay đổi. Vì vậy số đo của `v0.7` trên tập giữ lại mô tả đúng phần phát hiện và gạn
của `v0.8`, nhưng vẫn được ghi là số đo của `v0.7`. `v0.8` là lựa chọn chính của form (từ 18/11 là `v0.9`, mục 3.3.7); API vẫn mặc định
`command-injection-v0.1`.

Các lượt nghiệm thu chạy với manifest `multi-cwe-v0.8` `28152d5a…`. Manifest hiện tại `94e1a0fb…` chỉ
khác ở một câu của `COMPOSITION.md`: câu cũ ghi sai rằng `v0.7` đã rời form. Sau khi sửa, lượt quét
đầu vào sáu nhóm (`compare-v08-final.json`) và e2e được chạy lại với manifest mới; cả hai đạt.

**(g) Phần dùng lại và phần phải thiết kế riêng.**

| Phần | Dùng lại từ CWE-78 và các nhóm trước | Thiết kế riêng cho CWE-22 JS/TS |
|---|---|---|
| Phát hiện | Lượt quét ghép, database CodeQL dùng chung, lượt có tên, ghim truy vấn bằng SHA-256 | Chọn hai truy vấn chuẩn theo nội dung kiểm tra |
| Chuẩn hóa và gộp | Đơn vị theo vị trí của thành viên phát hiện (như CWE-79, CWE-918); phân loại theo lượt chạy trước mọi phép gộp | Không gộp theo lời gọi: chưa có bộ định vị thao tác tệp cho JavaScript |
| Thẩm định và gạn | Cách lưu bằng chứng và quyết định (`adjudication`, `kept_because`, trạng thái bằng chứng), luật giữ khi chạy dở hoặc thiếu bằng chứng, quy tắc đề xuất bật gạn | Tiêu chí "dạng lặp lại" và các lớp An toàn của CWE-22 (`contained`, `name_only`, `not_external`, `no_boundary_intended`); chưa có truy vấn bằng chứng nào |
| Báo cáo | Báo cáo trước–sau và SARIF hợp nhất theo nhóm | Ở `v0.8`: thành viên theo ngôn ngữ, số liệu và trạng thái theo ngôn ngữ, mỗi ứng viên mang ngôn ngữ và profile |
| Đánh giá | Giao thức chốt hai lần, chia theo kho, gói gán nhãn chỉ có mã, người gán thứ hai, bộ hiện vật có kiểm thử | Nhãn vị trí theo khoảng dòng của lời gọi thao tác tệp; câu hỏi gán nhãn riêng cho đường dẫn |

Gói bằng chứng G5 của CWE-78 không dùng lại được: nó chứng minh chuỗi lệnh chỉ gồm hằng, còn an toàn của
CWE-22 nằm ở phép chuẩn hóa và kiểm tiền tố hay ở nguồn của đường dẫn. Gói bằng chứng của CWE-22 Python cũng
không dùng được, vì nó viết cho thư viện Python.

**(h) Giới hạn.**

- Nhãn do trợ lý AI gán (vị trí: bốn phiên; đơn vị: ba phiên). Người gán thứ hai là một mô hình AI khác, chỉ
  cho 8 ca vị trí và 15 đơn vị. Chưa có người rà là con người.
- Tập nhỏ: 15 ca có vị trí lỗi đã biết trong bảng chính, 11 mục. Precision tính trên 9 mục có nhãn rõ.
- 3/25 ca nằm ngoài bảng chính vì CodeQL chạy dở hoặc thất bại. Hai trong ba ca đó chứa phần lớn đơn vị
  (26/37 đơn vị trước bản vá).
- Một mục là một đơn vị của ứng dụng; hai cảnh báo cùng dòng khác cột thành hai đơn vị (sai lệch D1, không gặp
  trên tập giữ lại).
- Thời gian đo một lần, có tranh chấp CPU.
- Tập giữ lại này đã được xem; nó không còn độc lập cho phiên bản sau của cấu hình.

**Tái lập.**

- [experiments/evaluation/cwe22js-ghsa-v0.7/](../../experiments/evaluation/cwe22js-ghsa-v0.7/README.md) giữ:
  - hai giao thức và hai bản ghi chốt;
  - script, nhãn, báo cáo và SARIF của 108 lượt quét;
  - `score-held_out.json`, `figures.json`, dữ liệu phát triển và các đối chứng kỹ thuật.
- `experiments/tests/test_cwe22js_ghsa_bundle.py` kiểm các tệp đã khóa và chấm lại từ bản sao của thư mục.
- Bảng (d) dựng lại bằng `score.py held_out` và `figures.py`; bảng (e) lấy cột CWE-78 từ
  `cwe78-js-ghsa-v0.4/score.json` và `figures.json`.

### 3.3.7. Quy tắc gạn G6 cho CWE-22 JavaScript/TypeScript (`multi-cwe-v0.9`)

Câu hỏi: có dạng cảnh báo sai CWE-22 JS/TS nào chuyển được thành quy tắc gạn có bằng chứng cho từng mục, giảm số
mục rà trên dữ liệu độc lập mà không gạn cảnh báo đúng? Bảng của `v0.7` ở mục 3.3.6 giữ nguyên.

**(a) Rà lại các mục An toàn.** Đọc lại luồng mà CodeQL **thực sự báo** cho 25 mục An toàn của dữ liệu phát triển:

- 4 mục "đã giới hạn trong thư mục" của `send` có luồng đi qua nhánh không có thư mục gốc, không qua phép kiểm tiền
  tố; bản trước vá (Có lỗi) có đúng các luồng đó;
- mục còn lại của nhóm này (`mcphub`) có luồng là thư mục tạm do máy chủ chọn.

Theo cách đếm của đợt (mục rà, **phép kiểm an toàn độc lập**, kho), nhóm "đã giới hạn" là 5 mục ở 2 kho nhưng 0 phép
kiểm áp được; một điều kiện gạn duy nhất không bao quát được cả hai. 12 mục cấu hình của `payload` không chứng minh
được tĩnh. Cơ chế được chọn: **đường dẫn do máy chủ chọn**, kể cả vị trí multer đặt cho tệp tải lên.

**(b) Điều kiện gạn và bằng chứng.** Gói `path-traversal-evidence-js-v0.1` có truy vấn đối chứng (mọi vị trí
`js/path-injection` báo, kèm lời gọi chứa nó) và truy vấn bằng chứng.

- **Điều kiện của truy vấn bằng chứng:** toàn bộ giá trị đường dẫn chỉ gồm hằng, số, thư mục do tiến trình hay
  người vận hành chọn, tên ngẫu nhiên, và `req.file.path`/`destination`/`filename` khi mọi cấu hình multer trong
  database được chứng minh (thư mục cố định, tên một đoạn có phần neo, không `preservePath`, không middleware tải
  lên khác; tên thô của máy khách chỉ khi multer khai báo dùng busboy 1.x). Mọi nguồn CodeQL báo tới vị trí đó cũng
  phải là tệp tải lên.
- **Quy tắc G6:** chỉ gạn khi hai lượt hoàn tất, bằng chứng đúng vùng và mọi đối số khác của cùng lời gọi cũng được
  chứng minh.
- **Ví dụ bằng chứng của một mục bị gạn:** quyết định `F6_SERVER_CHOSEN_PATH`; ID lượt
  `codeql-evidence-path-traversal`; hai rule ID và hash hai truy vấn; ID kết quả bằng chứng; thông điệp nêu vị trí
  các cấu hình multer (`src/controllers/mcpbController.ts:24` và `:9`); vùng của lời gọi; ID cảnh báo gốc. Cảnh báo gốc
  vẫn ở SARIF, kèm `suppressions` và `filterRule`.
- **Ca giữ:** ở `mcphub` trước vá, `renameSync(<thư mục tạm>, <thư mục ghép tên lấy từ tệp nén>)` có hai cảnh báo; chỉ
  đối số đầu chứng minh được, nên cả hai được giữ.

**(c) Dữ liệu phát triển.** Bốn nguồn bổ sung, mỗi nguồn chốt và băm trước khi tải danh sách; tập dự trữ không được
dùng. Ba nguồn advisory cho rất ít mã tải lên (0, 5, 2 ca); nguồn kho gắn chủ đề `multer` (lọc theo tệp đọc
`req.file(s)….path` và nhập `fs`) cho 9 kho có cảnh báo tải lên. Tổng 109 đơn vị ở 18 kho; G6 gạn 21 mục An toàn ở
**3 phép kiểm độc lập, 3 kho** (`mcphub`, `SayanSaha2003`, `alibia-phanuel`), 0 gạn nhầm; đạt ngưỡng của đợt (ít nhất 3
phép kiểm ở 2 kho). Nhãn của 6 mục mới do phiên điều phối gán sau khi thấy quyết định; `SayanSaha2003` chỉ được chứng
minh sau khi kho này làm lộ một lỗi của gói, đã sửa kèm kiểm thử. Trước khi khóa, rà soát tìm ra một lỗ thật: busboy
cũ giữ `\` sau `/` trong tên tệp (dấu phân cách trên Windows), nên gói chỉ nhận tên thô dưới multer dùng busboy 1.x.

**(d) Khóa và phép đo.** Giao thức, script, hồ sơ, gói và mã của quy tắc băm lúc 2026-11-18T11:03:19Z, gắn với image
`v09-measure`, trước khi dựng hay đọc tập dự trữ. Tập A là phần dự trữ 20 kho của kiểm kê CWE-22 (15 ca, 30
snapshot). Tập B (phần đánh giá của nguồn chủ đề `multer`, 30 kho, một snapshot) chỉ mở khi G6 gạn ở ít hơn 2 kho của A.
Mọi đơn vị được bốn người rà AI ngoài phiên điều phối gán nhãn trên phiếu mù.

| | A: dự trữ CWE-22 | B: bổ sung (`multer`) |
|---|---:|---:|
| Snapshot trong bảng chính | 30 | 29 (1 chạy dở) |
| CodeQL riêng / sau gộp / sau gạn | 26 / 26 / 26 | 153 / 153 / **69** |
| Gạn đúng: mục / phép kiểm độc lập / kho | 0 / 0 / 0 | **84 / 3 / 6** |
| Gạn nhầm (Có lỗi hoặc Chưa xác định) | 0 | **0** |
| Có lỗi được giữ / Chưa xác định được giữ | 23/23 / — | 22/22 / 2/2 |
| Lượt bằng chứng, trung vị | 5,9 s | 5,6 s |

- **Đọc chặt hơn:** ba chữ ký của B là hai **dạng** (`multer({ dest })` ở 4 kho; tên `Date.now()`-tên máy khách ở 2
  kho), cả hai đã gặp ở dữ liệu phát triển: B xác nhận chúng trên kho mới, không thêm dạng mới. 75/84 mục thuộc hai
  kho.
- **Ca giữ đúng nhờ điều kiện phiên bản:** hai kho dùng multer 1.4.2 (busboy 0.2) bị người rà gán Có lỗi hoặc Chưa
  xác định vì `\` trên Windows; G6 không gạn chúng.
- **Thời gian:** trung vị ở bảng là khi worker đã biên dịch truy vấn; lượt đầu sau khi khởi động worker mất 57–88 s.
- **Luồng thật:** tạo lượt `v0.9` từ form, báo cáo và SARIF tải về (e2e trên stack đầy đủ); đầu vào hỗn hợp
  Python và JS cho kết quả trùng `v0.8`; bộ hồi quy của backend, frontend và thực nghiệm đạt (`docs/validation.md`).

**(e) CWE-78/G5 và CWE-22/G6, mỗi phép đo một mẫu số.**

| | CWE-78/G5 (`command-injection-v0.4`, H2) | CWE-22/G6 (`multi-cwe-v0.9`, A) | CWE-22/G6 (B, chọn theo cơ chế) |
|---|---:|---:|---:|
| Mẫu số | 75 mục trên 69 lượt hoàn tất | 26 mục trên 30 snapshot | 153 mục trên 29 snapshot |
| Mục bị gạn | 0 | 0 | 84 (55%) |
| Gạn nhầm | 0 | 0 | 0 |
| Dạng bằng chứng | lệnh chỉ gồm hằng và số | đường dẫn do máy chủ chọn | như A |

**(f) Quyết định.** Ngưỡng đã khóa đạt trên tập B (gạn đúng ở ít nhất 2 phép kiểm độc lập thuộc 2 kho, 0 gạn nhầm trên
mọi tập đã đo). Trên tập dự trữ, G6 không có ca nào để gạn. Theo giao thức, G6 đủ điều kiện để đề xuất bật mặc định. Vì
tiêu chí của chủ đề án nêu "trên tập dự trữ" còn mục tiêu cho phép tập bổ sung, quyết định được hỏi riêng; chủ đề án
chọn bật: mặc định của form là `multi-cwe-v0.9`, `multi-cwe-v0.8` (cùng lượt quét, không có G6) đứng ngay sau; mặc
định của API không đổi.

**(g) Giới hạn.**

- Tập B chọn theo cơ chế (kho gắn chủ đề `multer`, phần lớn là ứng dụng mẫu): đo độ đúng nơi G6 áp dụng, không đo mức
  phổ biến; trên advisory CWE-22 (tập A) mức áp dụng là 0.
- Nhãn do trợ lý AI cùng họ mô hình với phiên điều phối gán, mỗi đơn vị một nhãn; phiếu nêu các sự kiện về multer và
  busboy mà quy tắc dựa vào. Có mẫu trả lời trống cho người rà là con người.
- Điều kiện multer áp cho cả database: một cấu hình không đọc được tắt mọi chứng minh; mô-đun cấu hình và tham số của
  hàm xuất ra không được theo.
- Đo một lần, một máy.

**Tái lập.** [experiments/evaluation/cwe22js-g6-v0.9/](../../experiments/evaluation/cwe22js-g6-v0.9/README.md) giữ giao
thức, bản ghi khóa, script, đầu ra của 64 lượt quét, phiếu giao việc, nhãn và kết quả chấm; bảng (d) dựng lại bằng
`score_g6.py`.

## 3.4. Nhận xét và thảo luận

**Về Q1 — phát hiện.**

1. *Lấy hợp các nguồn báo được nhiều lỗi thật hơn mọi công cụ chạy riêng, trên cả dữ liệu phát
   triển lẫn dữ liệu độc lập.* Trên 43 lỗ hổng thật của package npm: 32 so với 27 của CodeQL và
   12 của Semgrep. Trên bảy vị trí Python độc lập: 7 so với 5 của CodeQL. Trên I4 (lượt quét lại):
   96/135 so với 88 của Bandit, 49 của Semgrep và 20 của CodeQL.
2. *Hai công cụ trong tên đề tài chưa đủ.* Semgrep ∪ CodeQL đạt 29/43; công cụ bổ trợ thêm 3 vị
   trí. Trên D1, hai lỗi thật chỉ Bandit báo. Việc đề cương đưa công cụ bổ trợ vào quy trình
   được số liệu ủng hộ.
3. *Điều chỉnh từ luồng nối tiếp sang lấy hợp có căn cứ trên dữ liệu độc lập.* Nếu CodeQL chỉ
   xét những vị trí công cụ quét nhanh đã báo, ba vị trí chỉ CodeQL báo trong I2 sẽ không vào
   danh sách.
4. *Độ bao phủ còn xa mức đầy đủ.* 11 trong 43 lỗ hổng thật không được báo theo quy tắc khớp;
   với 5 trong số đó không công cụ nào báo gì. Trên I4, 39/135 vị trí có lỗi không được báo.
5. *Cái giá của độ bao phủ là độ chính xác.* Trên I4, hợp mọi nguồn có F1 cao nhất (0,69)
   nhưng độ chính xác 0,66, thấp hơn Semgrep riêng (0,88) và CodeQL riêng (1,00). Phần lớn cảnh
   báo sai thêm vào đến từ Bandit (47 trong 49).

**Về Q2 — thẩm định.**

6. *Bước gạn không làm mất lỗi thật nào trong mọi phép đo:* 0/13 trên D1; 0/7 trên Python độc
   lập, trong đó bốn vị trí đã được truy vấn bằng chứng xét và giữ lại; 0 trên các vị trí
   JavaScript, nơi bước gạn chỉ có quy tắc lệnh hằng G4 (từ phiên bản 0.3). Con số này cần đọc theo
   hai nhóm. Ở D1,
   I5, tập phát triển `pairs-v1` và 84 package JavaScript, bước gạn có gạn ứng viên (2, 19, 71
   và 1) và không ứng viên nào trong số đó là vị trí lỗi đã biết. Ở I1–I3 và tập giữ lại, nó
   không gạn ứng viên nào, nên "không mất" ở đó chưa phải là phép thử của bước gạn.
7. *Lợi ích của bước gạn có thật nhưng hẹp.* Trên D1 nó loại 2/7 cảnh báo sai (1/7 nếu chỉ dùng
   công cụ mã nguồn mở). Trên dữ liệu độc lập: ở I1–I3 không ứng viên nào có bằng chứng bác bỏ;
   ở I4 lượt quét chạy dở nên bước gạn không hoạt động; ở I5 nó gạn 19 trong 145 ứng viên của
   các lượt hoàn tất, tất cả theo quy tắc "lệnh là hằng" và đều là lệnh hằng khi kiểm lại. Như
   vậy trên mã chưa từng xem, chỉ quy tắc dựa vào Bandit (G2) đã được thấy hoạt động; hai quy
   tắc dựa vào bằng chứng luồng dữ liệu (G3 của Semgrep, G1 của CodeQL) mới chỉ hoạt động trên
   dữ liệu phát triển. Các tình huống mà gói bằng chứng CWE-78 mô tả chủ yếu khớp mẫu của D1;
   với CWE-22, tỷ lệ loại trên mã thật (khoảng 9%) thấp hơn nhiều so với trên benchmark
   (92,5%). Nguyên tắc "chạy dở thì giữ" an toàn nhưng có giá: với hồ sơ đơn, chỉ một tệp không
   phân tích được trong kho là đủ để tắt bước gạn cho cả lượt quét; với hồ sơ ghép, chỉ tắt bước
   gạn của nhóm có công cụ chạy dở.
8. *Quy trình không vượt CodeQL chạy riêng về F1 trên D1* (0,84 so với 0,85): độ bao phủ cao hơn
   (1,00 so với 0,85) nhưng độ chính xác thấp hơn (0,72 so với 0,85). Phần cảnh báo sai còn lại
   đến từ luật khớp mẫu và không có bằng chứng bác bỏ.
9. *Xếp ưu tiên cho nhóm rà trước chính xác, nhưng độ bao phủ của nhóm đó phụ thuộc vào CodeQL.*
   Nhóm rà trước chứa 11/13 lỗi thật và không có cảnh báo sai trên D1; 29/32 trên I2; 6/7 trên
   Python độc lập. Trên I4, nơi CodeQL báo ít, nhóm này vẫn chính xác (0,93) nhưng chỉ chứa
   37/135 vị trí có lỗi; 59 vị trí có lỗi nằm ở P3. Mức P3 phản ánh việc thiếu bằng chứng về
   luồng dữ liệu, không phản ánh mức nguy hiểm; người rà chỉ đọc P1 và P2 sẽ bỏ sót.

**Về nguyên mẫu.**

10. Dữ liệu độc lập làm lộ bốn khiếm khuyết mà dữ liệu phát triển không cho thấy: lỗi xử lý ký
    tự xuống dòng làm hỏng lượt quét JavaScript (đã sửa); một tệp Python sai cú pháp làm hỏng cả
    lượt quét (đã sửa); bộ định vị lời gọi JavaScript bỏ qua một số cách khai báo, khiến 4 cảnh
    báo đúng nằm ở hàng U thay vì được gộp (đã sửa một phần ở phiên bản 0.3, xem kết luận 11); và
    thông báo lỗi không rõ khi phiên bản package không còn tồn tại.

**Về phiên bản 0.3.**

11. *Một phần cảnh báo ở hàng U là lỗi của khâu định vị, không phải cảnh báo khó.* Sửa phạm vi
    tệp và luật định vị đưa 23 trong 37 cảnh báo về đúng lời gọi mà không ghép nhầm ca nào. Phần
    còn lại ở hàng U có lý do cụ thể và được giữ riêng.
12. *Quy tắc gạn cho JavaScript đúng nhưng tác động nhỏ.* Đối chiếu với nhãn đối chứng độc lập,
    quy tắc lệnh hằng gạn đúng 1/1 và gạn nhầm 0/116. Nhưng nhóm cảnh báo sai này chỉ có một ca
    trong 84 nguồn. Muốn giảm cảnh báo sai trên JavaScript một cách đáng kể cần bằng chứng cho
    các loại khác (kết luận 15).
13. *Trên CVE thật của tập phát triển, lấy hợp các nguồn báo 21/22 vị trí đã biết* (CodeQL riêng
    18), và quy tắc lệnh hằng gạn 71 ứng viên, đều được kiểm lại là lệnh hằng.

**Về tập giữ lại.**

14. *Trên chín lỗ hổng thật của tập giữ lại, quy trình báo đủ cả chín và không gạn nhầm ca nào.*
    CodeQL chạy riêng báo 6 trên 7 vị trí ở các lượt hoàn tất; phần chênh là một vị trí Python
    chỉ Bandit báo. Đây là bằng chứng độc lập cho mục tiêu thứ nhất, ở quy mô số đếm. Nó không
    bổ sung gì cho mục tiêu thứ hai.

**Về cảnh báo sai trên JavaScript.**

15. *Trên nhãn đã được chủ đề án rà từng ca, 11 trong 133 ứng viên JavaScript đã quyết định là
    cảnh báo sai, và bước gạn chỉ chuyển đi một.* Mười ca còn lại thuộc các loại mà quy trình
    chưa có bằng chứng để gạn. Không ứng viên có lỗi nào trong 122 bị gạn. Kết quả cho biết
    bước gạn JavaScript hiện an toàn nhưng gần như không có tác dụng, chỉ ra loại bằng chứng
    cần bổ sung, và cho thấy hàng U chứa 12 cảnh báo đúng, gồm lời gọi mà không công cụ nào
    định vị được. Đây là dữ liệu phát triển với một người rà.

**Về phần mở rộng sang năm nhóm lỗi.**

16. *Kiến trúc mở rộng được mà không đổi kết quả cũ.* Thêm lần lượt CWE-89, CWE-79, CWE-918 không làm
    đổi kết quả của các nhóm đã có: bốn nhóm cũ giống `v0.5` trên 8/8 nguồn, kể cả khi lượt của nhóm
    mới lỗi hay treo. SARIF hợp nhất giữ đủ cảnh báo gốc của cả năm nhóm.
17. *Gộp giảm khối lượng rà, nhưng không thay được bước gạn.* Ở CWE-89, nối cảnh báo Bandit vào lời gọi
    SQL giảm 11% mục rà trong vùng có nhãn mà không mất ca có nhãn nào. Cảnh báo sai của Bandit vẫn
    nằm trong danh sách, vì nhóm này chưa có bằng chứng để gạn.
18. *Ở nhóm chỉ phát hiện, chất lượng của nhóm là chất lượng của công cụ, và nó thấp trên ca có nhãn
    độc lập.*
    - CodeQL phát hiện 2/60 ca CWE-79 và 3/41 ca CWE-918.
    - Với CWE-918, hơn một nửa số ca không được phát hiện có nguyên nhân đã xác minh là nằm ngoài mô
      hình của truy vấn.
    - Hai nhóm này nên được trình bày là khả năng mở rộng của quy trình, không phải bằng chứng hiệu
      quả.
19. *Thêm công cụ khớp mẫu tăng phát hiện nhưng đội khối lượng rà.* Semgrep thêm 9 ca CWE-79 với cái
    giá 573 mục rà mỗi ca, vượt ngưỡng 20 mục đã chốt trước, nên không được tích hợp. Hiện tượng tương
    tự đã thấy với Bandit ở CWE-78 (mục 3.3.1). Một bước gạn có bằng chứng là một cách có thể giảm
    khối lượng này, nhưng đề án chưa đo điều đó cho CWE-79.

**Về bằng chứng CodeQL cho JavaScript (G5).**

20. *Bằng chứng mới không giảm khối lượng rà trên mã thật chưa từng xem.* G5
    gạn 1/10 cảnh báo sai còn lại trên dữ liệu phát triển, nơi nó được viết, và 0/14 trên tập giữ lại H2.
    Trên H2 nó chứng minh 19 lời gọi `exec`/`execSync` là lệnh chỉ gồm hằng và số, nhưng không công cụ
    nào báo các lời gọi đó; mọi lời gọi có cảnh báo đều không chứng minh được. Theo quy tắc chốt trước,
    G5 không được tích hợp và giữ ở hồ sơ thử nghiệm. Không có mục nào bị gạn, nên H2 không cho biết tỷ lệ
    gạn nhầm của G5. Cảnh báo sai còn lại của JavaScript cần bằng chứng về kiểm tra hoặc trích
    dẫn giá trị, loại bằng chứng gói chưa mô hình hóa.
21. *Trên H2, luồng nối tiếp của đề cương mất phần lớn lỗi thật.* Semgrep sàng lọc rồi CodeQL thẩm định
    chỉ còn 6/44 vị trí lỗi đã biết (recall 0,14; theo ca 4/22), so với 31/44 (theo ca 17/22) khi lấy hợp
    mọi nguồn; độ chính xác
    cao hơn (0,86 so với 0,70). Điều này lặp lại trên mã thật chưa từng xem kết quả đã dẫn tới điều
    chỉnh lấy hợp nguồn ở Chương 2.

**Về CWE-22 trên JavaScript/TypeScript (mục 3.3.6).**

22. *Cơ chế thẩm định của CWE-78 dùng lại được phần khung, không dùng lại được bằng chứng.*
    - Dùng lại được: lượt quét ghép, database chung, đơn vị, cách lưu quyết định và bằng chứng, luật giữ
      khi chạy dở, quy tắc bật gạn và giao thức đo.
    - Không dùng lại được: gói G5, vì nó chứng minh lệnh hằng, còn an toàn của CWE-22 nằm ở phép chuẩn hóa
      và kiểm tiền tố hay ở nguồn của đường dẫn.
    - Trên dữ liệu phát triển, mỗi cơ chế an toàn bị CodeQL báo nhầm chỉ gặp ở một kho, nên chưa viết điều
      kiện gạn nào.
    - Trên tập giữ lại (đo bằng `multi-cwe-v0.7`): 11 → 11 → 11 mục, 0 gạn, 0 gạn nhầm. Đây là kết quả âm
      cùng chiều với G5 nhưng khác lý do: G5 có điều kiện gạn mà không chứng minh được lời gọi nào có
      cảnh báo; CWE-22 JS/TS không có điều kiện gạn nào đủ căn cứ.
23. *Hai truy vấn chuẩn phát hiện ít lỗi duyệt đường dẫn của thư viện npm.*
    - Trên tập giữ lại, đo bằng `multi-cwe-v0.7`: 7/52 vị trí lỗi đã biết, 4/15 ca; 9/15 ca không có cảnh
      báo nào.
    - Độ chính xác trên mục có nhãn rõ cao (8/9), nhưng mẫu số nhỏ.
    - CodeQL vẫn báo cả vị trí đã vá (7 mục An toàn ở snapshot bản vá).
24. *Một nhóm CWE-22 cho hai ngôn ngữ không đổi kết quả.*
    - `multi-cwe-v0.8` gộp hai mục CWE-22 của `v0.7` thành một nhóm, mỗi ngôn ngữ một thành viên.
    - Trên mọi đầu vào đã kiểm, nó cho cùng cảnh báo và cùng quyết định; chỉ cách nhóm và cách hiển thị
      đổi.
    - Số đo trên tập giữ lại vẫn là của `v0.7`.
25. *Một quy tắc gạn có bằng chứng cho CWE-22 JS/TS đúng nơi nó áp dụng, nhưng hiếm khi áp dụng trên advisory.*
    - G6 gạn 84/153 mục rà của tập bổ sung chọn theo cơ chế, đều An toàn, giữ mọi Có lỗi và Chưa xác định.
    - Trên tập dự trữ CWE-22 nó không gạn gì: cảnh báo của các kho advisory không đến từ tệp tải lên.
    - Phần dùng lại được từ G5 là khung; phần phải làm riêng là điều kiện về thư viện tải tệp, kể cả phiên bản.

**Giới hạn của kết luận.**

- **Rà mù lần hai do AI làm.** Gói 38 đơn vị JavaScript (chuẩn bị ngày 2026-11-15) được trả lời ngày
  2026-11-18 bởi Codex, theo yêu cầu của chủ đề án: trùng 34/38 (kappa 0,79), trùng 15/15 vị trí CVE đã
  biết, 9/11 đơn vị An toàn; không cặp nào đối nghịch An toàn/Có lỗi. Hai đơn vị bị gạn trên dữ liệu
  phát triển (G4, G5) đều được người rà thứ hai đồng ý là An toàn. Bốn bất đồng được giữ là chưa giải
  quyết; nếu tính chúng là chưa xác định, precision của hợp nguồn ở mục (l) là 0,93 thay vì 0,92. Nhãn
  của mục (l) vẫn do chủ đề án rà, không mù; chưa có người rà thứ hai là con người
  ([agreement-codex.json](../../experiments/evaluation/js-labels-v0.3/second-review/agreement-codex.json)).
- **Nhãn của phần mở rộng do trợ lý AI gán hoặc xác nhận:**
  - CWE-918 (E6) và các lần trúng của CWE-79 (E5);
  - CWE-22 JS/TS: nhãn vị trí và nhãn đơn vị của dữ liệu phát triển và của tập giữ lại. Codex gán độc
    lập 8 ca vị trí và 15 đơn vị.
  - Chủ đề án chưa duyệt các nhãn này.
- **CI chưa chạy trên nhánh đề án.** Workflow chỉ chạy khi push lên `main` hoặc mở pull request; kết
  quả kiểm thử là của các lần chạy cục bộ ([validation.md](../validation.md)). Một kiểm thử thực nghiệm
  từng lỗi trên bản xuất sạch vì đọc tệp log của tập giữ lại mà Git bỏ qua; tệp đó nay được đưa vào
  danh sách theo dõi (chờ commit), và bộ kiểm thử đạt trên bản xuất sạch.
- Độ chính xác và F1 trên dữ liệu độc lập chỉ có ở I4: mã minh họa của luật, không phải mã ứng
  dụng, và từ lượt quét lại sau khi sửa lỗi chứ không phải lượt đã đăng ký. Trên mã ứng dụng
  thật, độ chính xác CWE-78 chỉ có trên 84 package JavaScript là dữ liệu phát triển (mục (l)); trên
  mã thật chưa từng xem, chỉ tập giữ lại H2 (mục 3.3.5) có precision, recall và F1, với nhãn do
  trợ lý AI gán. Với CWE-22 trên JavaScript/TypeScript, tập giữ lại 25 advisory (mục 3.3.6, đo bằng
  `multi-cwe-v0.7`) có các số đó trên 11 mục, cũng với nhãn do trợ lý AI gán.
- Nhãn của I2 và I4 do bộ dữ liệu và tác giả luật công bố, nhãn của D1 do tác giả benchmark
  đưa ra; dự án không gán nhãn độc lập.
- Năm đợt độc lập được đăng ký bằng mã băm trong cùng phiên làm việc với lượt quét, chưa được
  công bố bằng commit; không có dấu thời gian bên ngoài chứng minh thứ tự. Script chấm của đợt 2
  phải sửa một dòng sau khi quét; sai lệch này được ghi lại và không đổi cách tính.
- Các lượt quét của ba đợt độc lập đầu chạy trên phiên bản nguyên mẫu còn lỗi xử lý ký tự xuống
  dòng. Ngoài hai lượt bị hỏng, lỗi này có thể đã làm sai vùng đối số ở tệp JavaScript khác có
  xuống dòng kiểu Windows, khiến số vị trí được báo thấp hơn thực tế. Các nguồn này không được
  quét lại, để giữ nguyên tắc mỗi nguồn quét một lần.
- Tập giữ lại của `pairs-v1` chỉ có 9 vị trí lỗi đã biết và chỉ có nhãn dương tính; bốn trong
  mười sáu lượt quét chạy dở. Kết quả trên tập phát triển của `pairs-v1` và trên 84 package quét
  lại là kết quả phát triển.
- Thời gian được đo một lần cho mỗi nguồn.
- Chưa có phép đo với người rà: chưa biết quy trình có giảm thời gian rà soát thực tế không.

## 3.5. Kết chương

Chương này đã đánh giá quy trình trên dữ liệu phát triển và trên năm đợt dữ liệu chưa từng xem, cộng
các tập giữ lại về sau: H2 (CWE-78 JavaScript, mục 3.3.5) và tập CWE-22 JavaScript/TypeScript (mục 3.3.6).
Kết quả ủng hộ mục tiêu thứ nhất của quy trình: lấy hợp các nguồn phát hiện được nhiều lỗi thật
hơn từng công cụ, kể cả trên 43 lỗ hổng thật của package npm, với cái giá là độ chính xác thấp
hơn công cụ phân tích luồng dữ liệu chạy riêng. Với mục tiêu thứ hai, kết quả có hai mặt: bước
gạn chưa làm mất lỗi thật nào trong mọi phép đo và đã hành động đúng trên mã thật chưa từng
xem, nhưng phần nó loại được ở đó chỉ là các lời gọi có lệnh hằng; các quy tắc dựa trên bằng
chứng luồng dữ liệu mới chỉ thấy hoạt động trên dữ liệu phát triển. Thứ tự rà soát cho một
nhóm rà trước chính xác, nhưng nhóm đó chỉ bao phủ tốt khi CodeQL báo được luồng dữ liệu.

Phần mở rộng sang năm nhóm lỗi cho thấy quy trình mở rộng được về kỹ thuật. Một lượt quét `v0.6` chạy
năm nhóm, giữ nguyên kết quả của bốn nhóm cũ và giữ đủ cảnh báo gốc. Bốn bước mới có đủ cho CWE-78:
CWE-22 có thẩm định bằng bằng chứng, CWE-89 có gộp, còn CWE-79 và CWE-918 chỉ phát hiện để người dùng
rà. Với hai nhóm cuối, CodeQL phát hiện ít ca có nhãn độc lập (2/60 và 3/41). Riêng với CWE-918, hơn
một nửa số ca không được phát hiện (22/40) có nguyên nhân đã xác minh là nằm ngoài mô hình của truy
vấn. Với CWE-79, nguyên nhân mới chỉ được phân loại bằng cách đọc mã.

Ba việc cần làm để có kết luận mạnh hơn: gán nhãn một mẫu ứng viên trên mã ứng dụng thật
với người rà độc lập với quy trình; mở rộng bằng chứng gạn sang các loại cảnh báo sai đã
thấy trên JavaScript (giá trị đã kiểm tra hoặc trích dẫn, lệnh ghép từ giá trị nội bộ, lời gọi
không qua shell); và xét lại phạm vi của nguyên tắc "chạy dở thì giữ" để một tệp không
phân tích được không tắt bước gạn của cả lượt quét (hồ sơ đơn) hay của cả nhóm (hồ sơ ghép).
Bằng chứng CodeQL mới cho JavaScript (G5) không gạn được cảnh báo nào trên tập giữ lại H2 nên không vào
luồng chính. Với CWE-22 trên JavaScript/TypeScript, tập giữ lại (đo bằng `multi-cwe-v0.7`) cho 11 → 11 → 11
mục, 0 gạn, và `multi-cwe-v0.8` đưa CWE-22 về một nhóm mà không đổi cảnh báo hay quyết định. Quy tắc G6 của
`multi-cwe-v0.9` (đường dẫn do máy chủ chọn) gạn 84/153 mục của tập bổ sung chọn theo cơ chế, đều An toàn, và 0/26
mục của tập dự trữ CWE-22; nó là mặc định của form theo quyết định của chủ đề án.

Các tập giữ lại đã được dùng: `pairs-v1`, H2 và tập giữ lại CWE-22 JS/TS; một đánh giá độc lập cho
phiên bản sau cần một tập mới. Phần dự trữ của kiểm kê CWE-22 (20 kho) và phần đánh giá của nguồn chủ đề
`multer` đã được mở một lần cho G6.
