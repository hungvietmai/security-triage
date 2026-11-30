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
> - **Mục 3.3.12–3.3.14 (2026-11-20):** kiểm toán Bandit ở `artifacts/bandit-audit/`, đợt CWE-78 Python ở
>   `artifacts/cwe78-py-eval/`, cả hai ngoài Git vì chứa mã và SARIF của bên thứ ba; tóm tắt và lệnh ở
>   [plans/multi-cwe.md](../plans/multi-cwe.md) mục 34.

Chương này đánh giá quy trình đã thiết kế ở Chương 2 theo hai câu hỏi tương ứng với hai mục tiêu
của nó:

- **Q1 — Phát hiện.** Lấy hợp các nguồn có báo được nhiều lỗi thật hơn từng công cụ chạy riêng
  không?
- **Q2 — Thẩm định.** Bước gạn loại được bao nhiêu cảnh báo sai, và làm mất bao nhiêu lỗi thật?

Hai câu hỏi được trả lời trên kịch bản chính CWE-78 (mục 3.3.1–3.3.3). Mục 3.3.4 xét thêm khả năng mở
rộng quy trình sang năm nhóm lỗi: CWE-22, CWE-89, CWE-79, CWE-918.

Ba mục cuối của 3.3 tổng hợp:

- **Mục 3.3.12:** kiểm toán các lượt Bandit mà chương này dùng.
- **Mục 3.3.13:** CWE-78 Python trên 14 kho độc lập, so quy trình đầy đủ với CodeQL chạy riêng.
- **Mục 3.3.14:** bảng đối chứng năm nhóm lỗi theo ngôn ngữ.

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
| E7. Advisory GHSA CWE-89 cho pip, quét cả kho | Độc lập: không trùng SVEN hay tập đã dùng của dự án; giữ cả kho chỉ có tên trong danh sách ứng viên, đã xác minh chưa từng được quét (tiêu chí nới, mục 3.3.10) | 19 kho, mỗi kho một ca, commit trước và sau bản vá; 15 kho trong giới hạn tải của ứng dụng | 104 vị trí dựng SQL, gán trước khi chạy; người gán là trợ lý AI |
| E8. Hai chế độ quét CWE-89 trên kho Python độc lập | Độc lập theo tiêu chí chặt: không có tên trong bất kỳ tệp dữ liệu nào của dự án (mục 3.3.11) | 3 ca từ advisory CWE-89 chưa rà soát, commit trước và sau bản vá; 6 kho chưa có nhãn ở HEAD (ứng dụng và thư viện) | 11 vị trí dựng SQL của 3 ca, gán trước khi chạy; người gán là trợ lý AI; 6 kho không nhãn |
| E9. Advisory GHSA CWE-78/CWE-77 cho pip, quét cả kho | Độc lập theo tiêu chí chặt (mục 3.3.13) | 14 ca ở 14 kho Python, commit trước và sau bản vá | 24 vị trí (`exec`, `entry`, `shared`), gán từ advisory, bản vá và mã trước vá, trước khi chạy; người gán là trợ lý AI |
| E10. Tập dự trữ CWE-78/CWE-77 chưa rà soát | Độc lập theo tiêu chí chặt, chưa dùng để chỉnh (mục 3.3.13) | 5 ca ở 5 kho Python, commit trước và sau bản vá | 13 vị trí, gán trước khi chạy; người gán là trợ lý AI |
| E11. Tập chọn theo cơ chế cho gạn theo từng mục | Độc lập theo tiêu chí chặt; chọn vì có tệp bộ định vị lời gọi từ chối (mục 3.3.13, bước 5) | 6 kho Python, commit trước vá, sàng lọc từ 43 kho (37 sàng lọc được) | Không có nhãn vị trí; mục bị gạn thêm (nếu có) được rà sau khi quét |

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
- Dữ liệu của phần mở rộng (M1, E1–E10):
  - **E1, E2** là dữ liệu phát triển và rất nhỏ.
  - **E3** được quét một lần với cấu hình CWE-89 đã chốt; phép gộp sau đó chạy lại trên SARIF đã lưu
    của chính lượt quét đó.
  - **E4** có nhãn không độc lập với CodeQL.
  - **E5, E6** có nhãn độc lập với CodeQL nhưng chỉ dựa vào bản vá. Nhãn E6 do trợ lý AI gán, có người
    gán thứ hai trên một mẫu 12 ca. Ca âm của E5, E6 là vị trí đã vá, không phải mã an toàn bất kỳ.
  - **E7** được quét một lần, cả kho, với cấu hình CWE-89 đã chốt (mục 3.3.10). Nhãn do một trợ lý AI gán,
    chưa có người gán thứ hai. Cảnh báo ngoài vị trí có nhãn chưa được rà.
  - **E8** được quét một lần ở mỗi chế độ (mục 3.3.11). Nhãn do trợ lý AI gán; 6 kho không nhãn chỉ dùng để đo khả
    năng chạy, thời gian và số mục.
  - **E9, E10** được quét một lần mỗi snapshot, mỗi nhánh (mục 3.3.13). Chỉ có nhãn dương; cảnh báo ngoài vị trí có
    nhãn chỉ được rà khi bị gạn.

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
- *Hậu kiểm (mục 3.3.12):*
  - gitsome là lượt chạy dở của đợt, với 39 ứng viên được giữ. Bandit bỏ qua 3 tệp ví dụ ở đó, nên 39 là cận dưới.
  - 145 ứng viên và 19 mục gạn của 18 lượt hoàn tất không đổi.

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
chọn bật: mặc định của form là `multi-cwe-v0.9` (từ 20/11 là `multi-cwe-v0.12`, mục 3.3.11, từ 23/11 là
`multi-cwe-v0.18`, mục 3.3.20, đều có G6),
`multi-cwe-v0.8` (cùng lượt quét, không có G6) đứng ngay sau; mặc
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

### 3.3.8. Thí điểm CWE-1471: đối chiếu hai bước đọc cùng `Content-Type` (`multi-cwe-v0.10`)

Câu hỏi: đối chiếu bằng chứng giữa hai bước xử lý cùng một đầu vào có giúp pipeline chỉ ra đúng một ca CWE-1471 (parser
differential) mà CodeQL và Semgrep chạy riêng bỏ sót hay không? Chỉ dùng phân tích tĩnh và bản vá công khai.

**(a) Ca phát triển và cách chấm.** Hono, GHSA-4h7h-rv7c-7m2v (CVE-2026-126356): `validator('form')` so toàn bộ
`Content-Type` với một regex chặt; một tham số hợp lệ khác hay khoảng trắng thừa sau `;` làm phép so thất bại, hàm kiểm
tra nhận `{}`, trong khi `c.req.parseBody()` vẫn đọc đủ trường. Hai bước đọc cùng một đầu vào là *cổng* ở
`src/validator/validator.ts` và *bộ đọc* ở `src/utils/body.ts`. Giao thức băm trước mọi lượt quét quy định:

- **trúng:** chỉ vào cổng và nêu đúng cơ chế;
- **lớp của advisory:** A1 (thêm tham số) và A2 (khoảng trắng sau `;`);
- **chiều được tính:** cổng không nhận, bộ đọc nhận;
- **cột "chưa xác nhận":** cho các lớp khác;
- **tập giá trị thử:** sinh từ ngữ pháp `media-type` của RFC 9110, 22 giá trị cho mỗi loại media.

**(b) Đối chứng.** Trên cặp `34f90432`/`d88fab37`:

| Cấu hình | Mục rà (trước / sau vá) | Trúng | Trạng thái |
|---|---:|---|---|
| CodeQL (`security-extended` ∪ `security-and-quality`) | 86 / 86 | không | hoàn tất |
| Semgrep (205 tệp luật JS/TS của `semgrep-rules`) | 653 / 653 | không (hai cảnh báo ReDoS ở `validator.ts`: cơ chế khác) | hoàn tất |
| CodeQL ∪ Semgrep | 739 / 739 | không | |
| `multi-cwe-v0.9` | 0 / 0 | không bao phủ | `partial` (nhóm SQL) |

**(c) Phần bổ sung.**

- **Truy vấn CodeQL của đề án** (`parser-differential-js-v0.1`, truy vấn Q): báo mỗi cổng quyết định trên giá trị
  `Content-Type` của request, kèm các bộ đọc body của cùng package nêu cùng loại media.
- **Quy tắc G7:** đánh giá điều kiện của cổng và của từng bộ đọc trên tập giá trị thử.
  - Có giá trị cổng không nhận mà bộ đọc nhận: mục được giữ, kèm hai vị trí, giá trị và lớp.
  - Hai bước nhất quán trên mọi giá trị thử: mục bị gạn, cảnh báo gốc vẫn ở SARIF.
  - Không đánh giá được: mục được giữ.
- **Hồ sơ thử nghiệm** `multi-cwe-v0.10` là `multi-cwe-v0.9` cộng thành viên đó. Q, P và cách chấm được khóa trước khi
  giải nén tập giữ lại.

| Cấu hình | Trước vá | Sau vá |
|---|---|---|
| Q: truy vấn mới chạy riêng | 2 mục (cổng validator, cổng CSRF); trúng vị trí | 2 mục, cùng hai cổng |
| P: `multi-cwe-v0.10` | 1 mục rà ở cổng validator với 8 giá trị lớp A1/A2 (trúng); cổng CSRF gạn | 1 mục rà ở cổng validator, 0 giá trị lớp A1/A2 (40 giá trị ở lớp khác: chưa xác nhận); cổng CSRF gạn |
| Đối chứng: đối chiếu luôn "nhất quán" / luôn "không nhất quán" | 0 mục (bỏ sót) / 2 mục (bằng Q) | 0 / 2 |

- **Ghi công theo định nghĩa trúng đã khóa** (vị trí **và** cơ chế bằng giá trị chứng minh): trên hai snapshot thật trước
  vá (`34f90432`, `61f7c59e`), C, S, C∪S bỏ sót với lượt hoàn tất, Q chỉ trúng vị trí, chỉ P trúng. Hai đối chứng một phía
  (phép đối chiếu thay bằng hằng) không trúng. Vậy truy vấn tìm ra cổng, còn **bước đối chiếu** tạo ra phần phát hiện mà
  từng công cụ chạy riêng không có.
- **Phép cắt bỏ trong pipeline thật** (cùng hàm của worker, cùng image đã khóa, bốn snapshot Hono; hai nhánh chỉ khác khối
  `crosscheck`): nhánh không đối chiếu có 2, 2, 2, 1 mục rà và không trúng; nhánh có đối chiếu có 1, 1, 1, 0 mục rà, trúng
  ở `34f90432` và `61f7c59e`, và đưa cổng CSRF ra khỏi danh sách rà ở cả bốn snapshot.
- **Chưa đo được:** lợi ích về độ chính xác ở cổng của advisory. P giữ cùng một mục ở cả hai snapshot của GHSA-4h7h, và
  `d88fab37` vẫn còn lỗ theo GHSA-92p4 (mục e).
- **Bảng đầy đủ** (sáu snapshot, mọi cấu hình, thời gian, trạng thái): kế hoạch mục 30.4.
- **Chi phí:** thêm 1 mục rà mỗi snapshot so với `v0.9`. Lượt mới mất 5,6 s khi worker đã biên dịch truy vấn, 19,8 s
  ở lượt đầu; lượt quét 112,5 s so với 100,5 s.
- **Mẫu lành tính có nhãn:** bộ kiểm thử của gói, với 2 cặp nhất quán và 5 ca không phải cặp, cho 0 cảnh báo sai.
- **Mẫu mã thật** (14 framework và middleware HTTP phổ biến, danh sách cố định trước khi tải mã): Q nhận ra 11 phép quyết
  định, không ghép được cặp nào; Q và P có 0 mục ở cả 14 kho. Không có cảnh báo sai, nhưng cũng không có trường hợp nào
  để bước đối chiếu áp dụng.
- **Cổng CSRF của Hono** được G7 thấy nhất quán với ba bộ đọc trên tập thử và được gạn trên cả bốn snapshot. Đó là phán
  định của G7, không phải nhãn: hai snapshot đầu có trước bản vá GHSA-46wx-v44x-9hh2 của `csrf()` (bỏ sót `text/ping`,
  loại media không bộ đọc nào đọc).

**(d) Tập giữ lại.** Fastify GHSA-247c-9743-5963 (CVE-2026-33806), chọn theo tiêu chí đã băm (cùng cơ chế, kho khác, một
commit vá). CodeQL 149 mục, Semgrep 62, `v0.9` 0, Q 0, P 0 trên cả hai snapshot: không cấu hình nào trúng. Đọc mã sau
khi đo: bước kiểm tra gọi `getEssenceMediaType(...)` rồi tra `context[bodySchema][contentType]`; bước phân tích dùng
`new ContentType(...)`. Cả hai qua hàm hay lớp trung gian, nên Q không nhận ra phép quyết định nào. Lớp của advisory
(khoảng trắng đầu giá trị) cũng nằm ngoài tập thử.

Một ca giữ lại thứ hai được chọn sau khi khóa, theo cùng tiêu chí, từ 652 advisory npm: **Qwik GHSA-r666-8gjf-4v5f**
(cách chấm băm trước khi tải mã). CodeQL 159 mục, Semgrep 2070, `v0.9` 4 (nhóm khác), Q 0, P 4 trên cả hai snapshot:
không cấu hình nào trúng. Bước kiểm tra CSRF gọi `isContentType(...)`, hàm này mới đọc header, nên Q không nhận ra nó.
Ở cả hai ca giữ lại, CodeQL không có cảnh báo nào ở các tệp tham gia cơ chế; Semgrep chỉ có cảnh báo khác cơ chế (phép gán
thừa, prototype pollution, gọi phương thức động).

**(e) Phụ lục sau khi khóa.** Hono đã công bố GHSA-92p4-j3wq-jmqx (2026-11-11, "incomplete fix for
GHSA-4h7h-rv7c-7m2v"): khoảng trắng trước `;`, `;` ở cuối, tên tham số có `_`.

- **Đọc lại sau khi xem kết quả:** mục P giữ ở `d88fab37` có 24 giá trị đúng ba dạng đó. Bảng (c) giữ nguyên.
- **Ca bổ sung cùng kho** (cặp vá `61f7c59e`/`b0af6bb`, quy tắc chấm ghi trước khi chạy): P trúng ở trước vá.
  - P im lặng ở sau vá, nhưng vì Q không nhận ra cổng mới (cổng gọi một hàm chuẩn hóa), không vì phép đối chiếu.
  - Nhánh JSON của advisory bị bỏ sót.

**(f) Kết luận và giới hạn.**

- **Mức một ca minh họa:** trên Hono, bước đối chiếu cho giá trị chứng minh mà CodeQL và Semgrep chạy riêng không có, và
  phân biệt hai snapshot theo lớp của advisory. Giá trị nó nêu ở bản vá đầu trùng với advisory công bố sau đó (đối chiếu
  sau khi xem).
- **Chưa chứng minh được:** không snapshot thật nào cho thấy chính phép đối chiếu làm cổng của advisory rời danh sách rà.
- **Không tổng quát hóa được:** trên hai ca giữ lại (Fastify, Qwik), cả Q và P bỏ sót.
  - Điểm nghẽn nằm ở phía truy vấn, và giống nhau ở mọi nơi Q bỏ sót: header được đọc qua một hàm chuẩn hóa mà Q không
    theo (`getEssenceMediaType`, `isContentType`, `getMediaType`); Fastify còn tra bảng; tập thử thiếu khoảng trắng đầu
    giá trị.
  - Trên 14 framework và middleware phổ biến, truy vấn không ghép được cặp nào.
  - **Khuyến nghị:** chuyển sang phương án dự phòng CWE-918 trong MCP. Mở rộng truy vấn chưa đánh giá được, vì không còn
    advisory nào đạt tiêu chí để làm tập giữ lại mới.
- `multi-cwe-v0.10` không là mặc định. Nhãn theo advisory và bản vá của nhà bảo trì; đo một lần, một máy.

**Tái lập.** [experiments/evaluation/cwe1471-js-v0.10/](../../experiments/evaluation/cwe1471-js-v0.10/README.md) giữ
giao thức, bản ghi khóa, sai lệch, script, đầu ra của các lượt quét (không có mã bên thứ ba) và bảng chấm;
[docs/plans/multi-cwe.md](../plans/multi-cwe.md), mục 30.

### 3.3.9. SSRF đã công bố trên các dự án MCP độc lập (`multi-cwe-v0.11`)

**Câu hỏi.** Trên nhiều kho MCP độc lập có advisory CWE-918 và bản vá công khai, Security Triage có phát hiện thêm ca
so với CodeQL chạy riêng và Semgrep chạy riêng không? Đơn vị là kho. Đây là phương án dự phòng mà §3.3.8 khuyến nghị.

**Dữ liệu.**

- **Kiểm kê:** 3 275 advisory CWE-918 của GitHub Advisory Database (19/11). 123 advisory liên quan MCP; 62 có bản vá
  đối chiếu được, thuộc 41 kho. Advisory không có bản vá chủ yếu là advisory chưa rà soát (VulDB).
- **Nhóm cơ chế chính G1:** tham số công cụ MCP đi tới lời gọi gửi yêu cầu HTTP, không có phép kiểm đích trước bản vá.
  G1 có 12 kho, không cặp nào có quan hệ mã nguồn.
- **Ngưỡng:** ghi trước khi đếm, cần 8 kho giữ lại và 4 kho phát triển; đạt đúng ngưỡng.
- **Chia tập:** 4 kho phát triển (2 kho đã có đầu ra CWE-918 của tập E6, §3.3.4, cùng mỗi ngôn ngữ một kho mới theo thứ tự băm); 8 kho giữ
  lại.
- **Nhãn:** vị trí lời gọi gửi yêu cầu, do trợ lý AI gán từ advisory và bản vá, trước mọi lượt chạy.

**Các nhánh, trên cùng snapshot:**

- **C:** CodeQL riêng, ba truy vấn SSRF chuẩn;
- **S:** Semgrep riêng, 25 tệp luật upstream có CWE-918, gồm hai luật MCP;
- **P:** hồ sơ ghép hiện tại `multi-cwe-v0.9`. Nhóm `ssrf` của P chỉ chạy ba truy vấn của C, nên P bằng C theo cấu
  tạo. Hai nhánh trùng đến từng vị trí trên 44 snapshot; P chỉ là phép kiểm tích hợp;
- **N:** thành phần mới chạy riêng, một truy vấn CodeQL lấy đầu vào lời gọi công cụ MCP làm nguồn (FastMCP,
  `Server.call_tool`, `setRequestHandler(CallToolRequestSchema)`, `McpServer.tool`/`registerTool`), với đích của truy
  vấn chuẩn;
- **Q:** hồ sơ thử nghiệm `multi-cwe-v0.11` = `v0.9` với thành viên `ssrf-v0.2` = C cộng N;
- **phái sinh:** hợp C ∪ S, và S2 = Semgrep bỏ luật `mcp-ssrf-typescript`, luật chỉ cho mục thừa trên tập phát triển.

Giao thức khóa trước mọi đầu ra; thành phần, hồ sơ và image khóa trước tập giữ lại.

**Kết quả.**

| | Tập phát triển, 4 kho G1 | Tập giữ lại, 8 kho G1 | Mục rà trước vá, giữ lại |
|---|---|---|---|
| C, CodeQL riêng | 0 | 0 | 0 |
| S, Semgrep riêng | 1 | 3 | 130 (127 chưa phân loại) |
| C ∪ S | 1 | 3 | 130 |
| S2, Semgrep thu hẹp | 1 | **0** | 1 |
| P, `multi-cwe-v0.9` | 0 | 0 | 0 |
| N, thành phần mới riêng | 4 | 2 | 20 (18 chưa phân loại) |
| Q, `multi-cwe-v0.11` | – | 2 | 20 |

- Trên tập giữ lại, Q = C ∪ N đến từng vị trí: phần tăng của Q đến hết từ bộ phát hiện mới, bước phối hợp thêm 0.
- Hai kho Q phát hiện (mcp-google-search, directus-mcp) Semgrep riêng cũng phát hiện. Số kho đúng bổ sung so với hai
  công cụ chạy riêng là 0/8.
- Mọi nhánh vẫn báo sau vá ở các vị trí đã phát hiện, vì bản vá dùng hàm kiểm tra tự viết.
- 5/8 kho bị mọi cấu hình bỏ sót. Nguyên nhân với N, chẩn đoán sau đo:
  - đích không có mô hình: Scrapling, Playwright;
  - máy chủ MCP tự viết;
  - ba ca luồng đứt giữa nguồn và đích đều đã nhận được; bước gây đứt mới là giả thuyết.

**Quyết định theo luật đã khóa: dừng, không tích hợp.** Luật cần cả ba điều:

| Điều kiện | Kết quả |
|---|---|
| Q phát hiện thêm ít nhất 3 kho so với P | 2 |
| Trong đó ít nhất 2 kho cả hai công cụ riêng bỏ sót | 0 |
| Không quá 15 mục thêm cho mỗi kho phát hiện thêm | 10 |

**Nhận xét:**

- Trên tập phát triển, N thấy cả 4 kho, trong đó 3 kho Semgrep bỏ sót. Lợi thế này không lặp lại trên tập giữ lại.
- Thu hẹp Semgrep dựa trên 4 kho phát triển làm mất cả 3 ca giữ lại, tức là quá khớp.
- Đây là bằng chứng ở mức 8 kho, nhãn do một trợ lý AI gán; luật quyết định chỉ chỉ hướng đi, không phải kiểm định
  thống kê.

**Tái lập.** `artifacts/cwe918-mcp-eval/` (`REPORT.md`, giao thức, khóa, sai lệch D1–D9, script, đầu ra);
[docs/plans/multi-cwe.md](../plans/multi-cwe.md), mục 31.

### 3.3.10. CWE-89 Python khi quét cả kho, trên dự án độc lập (`multi-cwe-v0.9`, thành viên `sql-injection-v0.3`)

**Câu hỏi.** Lợi ích đo trên SVEN (mục 3.3.4) có lặp lại không, khi quét cả kho dự án thật có lỗi CWE-89 đã công bố
và chưa dùng để xây hay chỉnh quy tắc? Cụ thể: công cụ nào phát hiện ca đã biết, Bandit bổ sung bao nhiêu kho ngoài
CodeQL và Semgrep, và bước gộp giảm bao nhiêu mục rà. Đơn vị là kho.

**Dữ liệu.**

- **Nguồn:** 115 advisory CWE-89 đã rà soát của hệ `pip` (GitHub Advisory Database, 19/11).
- **Độc lập:**
  - không kho nào trùng 71 kho của SVEN;
  - loại 7 kho đã được dự án quét: 5 kho cặp nghiên cứu, 2 kho của tập CWE-918;
  - loại 3 advisory nhắc CodeQL hay Security Lab, và 1 advisory đã rút.
- **Tiêu chí độc lập đã nới so với các đợt trước:**
  - **Tiêu chí cũ** (tập E6, mục 3.3.4) loại mọi kho có tên trong bất kỳ tệp dữ liệu nào của dự án, kể cả danh sách
    ứng viên chưa từng quét.
  - **Tiêu chí mới** giữ các kho chỉ từng được liệt kê, sau khi tìm toàn văn trong `experiments/` và `artifacts/`
    xác nhận đó là kho chưa từng được quét: không có tệp chọn mẫu, chia tập hay lượt quét nào của chúng.
  - **Thời điểm đổi:** 2026-11-19 lúc 14:00:21Z, sau lượt kiểm kê đầu. Khi đó đã thấy tiêu chí mới nâng số advisory
    đủ điều kiện từ 56 lên 81. Việc đổi diễn ra trước bước tìm bản vá, trước khi khóa giao thức (14:55:41Z) và
    trước mọi lượt chạy công cụ.
  - **Kho chỉ có mặt nhờ tiêu chí mới:** 6/15 kho đo được (mem0, PraisonAI, wsgidav, scitokens, pyload, litellm) và
    3/4 kho vượt giới hạn tải (dagster, MobSF, llama_index).
  - 2/4 kho mà Bandit bổ sung (mem0, litellm) nằm trong nhóm này.
  - **Đối chiếu cơ sở dữ liệu lượt quét** (2026-11-20, sau đo, chỉ đọc) cho sáu kho đó:
    - **Phạm vi tra:**
      - cơ sở dữ liệu `triage` của ứng dụng: 1 205 lượt từ 27/10, gồm cả lượt thử qua giao diện;
      - bản sao `p2b_readonly`: 444 lượt, 27/10–15/11;
      - đối chiếu theo URL kho, `owner/repo`, tọa độ nguồn, tên gói, URL artifact và tên dự án.
    - **Loại trừ:** 38 lượt của đợt này, nhận đúng theo mã lượt quét đã ghi trong `artifacts/cwe89-repo-eval/pipeline/`
      và `pipeline-log.txt`.
    - **Kết quả:**
      - Mỗi kho chỉ có hai lượt, trước và sau vá, đều thuộc 38 lượt đó; lượt đầu bắt đầu lúc 14:55:57Z.
      - Ngoài ra, lúc tra (khoảng 18:05Z ngày 19/11) có 3 lượt mem0 của bản trình diễn hai chế độ (mục 3.3.11), tạo
        sau đợt, từ 16:54Z. Sau lúc tra còn thêm các lượt mem0 của trình diễn, nghiệm thu và CI cục bộ; tất cả đều sau đợt.
      - Không có lượt nào trước đợt, kể cả lượt tạo rồi lỗi. Không có snapshot hay dự án nào khác mang tên sáu kho.
    - **SonarQube:** bản dùng cho phép đối chứng trên SVEN chỉ phân tích dự án `cwe89-sven-file`, theo đầu ra đã lưu.
    - **Giới hạn:** cơ sở dữ liệu cục bộ chỉ có từ 27/10, nên không kiểm được lượt quét trên máy khác hay trước ngày
      đó.
    - **Nghĩa của cụm "kho chưa từng được quét"** trong mục này: không có trong tệp của dự án, và không có trong cơ sở
      dữ liệu lượt quét cục bộ trước đợt đo.
- **Chọn ca:**
  - Mỗi kho một ca: bản vá mức commit trước, mới nhất trước.
  - Ca phải sửa, trong mã Python, một chỗ đưa giá trị từ ngoài hàm vào văn bản câu SQL.
  - 19 kho có ca, đa số advisory 2025–2026.
  - 18 kho bị loại:
    - 5 kho: SQL do người dùng hay mô hình viết, bản vá thêm chính sách;
    - 7 kho: thoát chuỗi trong driver hay ORM;
    - 4 kho: bản vá ngoài mã Python;
    - 1 kho: bản vá quá rộng;
    - 1 kho: trước và sau vá là cùng một commit.
- **Giới hạn tải:** 4/19 kho vượt 50 MB, giới hạn tải của ứng dụng: dagster, MobSF, langgraph, llama_index. Lượt của
  chúng báo là bị từ chối; không thay kho khác.
- **Nhãn:**
  - 104 vị trí dựng SQL ở 15 kho, do trợ lý AI gán từ advisory và bản vá, trước mọi lượt chạy;
  - 8 kho có lời gọi `execute` trong hàm dựng SQL; 7 kho chạy SQL qua hàm bọc hay qua lời gọi thư viện khác tên
    (định nghĩa cơ học của SVEN).

**Các nhánh, mỗi snapshot một lần:**

- **C, S, B:** CodeQL, Semgrep, Bandit chạy riêng, trong image khóa, với đúng cấu hình Python của `sql-injection-v0.3`;
- **P:** quy trình qua API với `multi-cwe-v0.9`, hồ sơ mặc định của form lúc đo;
- **phép gộp:** chạy lại `sql-call-site-v1`, `v2` và `v2` không Bandit, trên cảnh báo P đã lưu.

Giao thức, nhãn và phiếu chấm khóa trước khi chạy:

- **Cảnh báo ở biểu thức dựng SQL** chỉ được tính khi trỏ đúng biểu thức đó.
- **Cảnh báo ở lời gọi thực thi** được tính khi lời gọi đó đã được nối với vị trí trong nhãn, hoặc khi đường dữ liệu
  của công cụ đi qua vị trí.
- **Độ nhạy:** chỉ tính cảnh báo ở biểu thức.

**Kết quả: phát hiện ca đã biết, 15 kho.**

| | CodeQL riêng | Semgrep riêng | Bandit riêng | C ∪ S | C ∪ S ∪ B |
|---|---|---|---|---|---|
| Kho phát hiện | **0** | 10 | 11 | 10 | **14** |
| Chỉ tính cảnh báo ở biểu thức | 0 | 9 | 11 | 9 | 14 |

- **CodeQL** đã trích xuất mọi tệp có nhãn mà không lỗi, nhưng không báo cảnh báo `py/sql-injection` nào ở 30 snapshot.
  Phần lớn ca là mã thư viện (kho vector, ORM, lớp CSDL), nơi giá trị đến từ người gọi API chứ không từ request web;
  nguyên nhân chưa chẩn đoán.
- **Bandit bổ sung 4 kho** mà CodeQL và Semgrep đều bỏ sót: mem0, DIRAC, agno, litellm. Theo độ nhạy là 5 kho.
  - Ở cả 4 kho, chuỗi SQL không đi vào `execute` của DB-API. DIRAC chạy qua hàm bọc của dự án. mem0, agno, litellm gọi
    một phương thức thư viện khác tên: `execute_statement`, `client.command`, `query_raw`.
  - Ở 8 kho có lời gọi `execute`, Bandit bổ sung 0 kho. Hướng này khớp SVEN.
  - Bandit không phân biệt bản lỗi với bản đã vá: ở 3/4 kho nó bổ sung, nó vẫn báo câu lệnh đã vá. Lý do là bản vá
    vẫn dựng SQL bằng f-string, với tên bảng và chỗ giữ tham số. Trên SVEN, Bandit cũng báo cả hai phía ở 18/45 ca.
- **Bị mọi công cụ bỏ sót:** 1 kho, rucio.
- **Bằng chứng:** mọi phát hiện khớp từ đầu ra công cụ theo nhãn đã chốt; một phát hiện của Semgrep ở doris khớp qua
  liên kết biến đã chốt. Không mục nào chưa xác định.

**Kết quả: mục rà, cả kho trước vá, trên đầu vào của P.**

| Bước | Mục |
|---|---|
| Cảnh báo trước gộp (CodeQL + Semgrep + Bandit) | 2 709 |
| Sau gộp `v1` (cùng lời gọi) | 1 797 |
| Sau gộp `v2` (P, nối B608 với lời gọi) | **1 716** |
| `v2` không Bandit | 1 088 |

- **Mức giảm:**
  - bước gộp bớt 993 mục (37 %) và giảm ở 13/15 kho;
  - 733 mục bớt là gộp nhiều cảnh báo của cùng công cụ, chủ yếu vài luật Semgrep cùng báo một lời gọi; 260 là gộp
    Semgrep với Bandit;
  - riêng rucio góp 541 mục bớt; bỏ rucio, mức giảm là 29 %.
- **Giữ ca đúng:** phép gộp không gạn mục nào, nên mọi cảnh báo khớp ca đúng vẫn nằm trong một đơn vị.
- **Mục có nhãn và chưa phân loại:** 91 đơn vị chứa cảnh báo ở vị trí có nhãn. 1 625 đơn vị chưa phân loại, nghĩa là
  chưa được rà, không phải cảnh báo sai.
- **Khối lượng do Bandit:**
  - Bandit thêm 628 đơn vị, ở 10/15 kho;
  - 6 trong số đó không được thêm ca nào;
  - riêng DIRAC chiếm 426 đơn vị, cho 1 ca.
- **Quy tắc mục 23, chốt trước,** cho "bật thường xuyên": chi phí biên của Bandit là 157 đơn vị mỗi kho bổ sung,
  dưới ngưỡng 2 lần chi phí nền (217,6).

**Độ nhạy của quy tắc mục 23** (sau đo, không chốt trước):

- Bỏ từng kho một, tính lại cả số kho phát hiện lẫn số đơn vị.
- Đo bổ sung với cùng phạm vi mã cho mọi công cụ: bỏ mọi cảnh báo ở tệp kiểm thử của cả ba công cụ, rồi gộp
  lại từ đầu ra đã lưu, không quét lại.

| Tập kho | Kho phát hiện: C ∪ S / cả ba / Bandit thêm | Đơn vị không Bandit | Đơn vị Bandit thêm | Chi phí nền | Ngưỡng (2 lần) | Chi phí biên | Kết luận |
|---|---|---|---|---|---|---|---|
| **Theo giao thức:** 15 kho, đầu vào của P | 10 / 14 / 4 | 1 088 | 628 | 108,8 | 217,6 | 157,0 | bật thường xuyên |
| Bỏ rucio | 10 / 14 / 4 | 500 | 618 | 50,0 | 100,0 | 154,5 | **chỉ khi rà sâu** |
| Bỏ DIRAC | 10 / 13 / 3 | 1 078 | 202 | 107,8 | 215,6 | 67,3 | bật thường xuyên |
| Bỏ một trong 13 kho còn lại | 9–10 / 13 / 3–4 | 898–1 088 | 547–628 | 95,9–120,4 | 191,8–240,9 | 148,8–207,3 | bật thường xuyên |
| **Đo bổ sung:** 15 kho, bỏ tệp kiểm thử cho cả ba công cụ | 10 / 14 / 4 | 598 | 561 | 59,8 | 119,6 | 140,2 | **chỉ khi rà sâu** |
| Đo bổ sung, bỏ DIRAC | 10 / 13 / 3 | 588 | 165 | 58,8 | 117,6 | 55,0 | bật thường xuyên |
| Đo bổ sung, bỏ một trong 14 kho còn lại | 9–10 / 13–14 / 3–4 | 420–598 | 488–561 | 45,3–66,3 | 90,6–132,7 | 132,5–185,0 | chỉ khi rà sâu |

- **rucio:**
  - Không công cụ nào phát hiện ca của nó.
  - Nó có 588 đơn vị không Bandit, 443 từ tệp kiểm thử (sai lệch D1, bên dưới).
  - Nó đẩy chi phí nền lên; bỏ nó, kết luận đảo.
- **DIRAC:**
  - Bandit thêm 426 đơn vị chỉ để phát hiện 1 ca, vì lớp CSDL của kho dựng gần như mọi câu SQL bằng chuỗi.
  - Khi bỏ tệp kiểm thử, chính DIRAC quyết định kết luận: bỏ nó, kết luận đảo theo chiều ngược lại.
- **Phát hiện:** trên cả 15 kho, hai phạm vi tệp cho cùng kết quả (10 / 14 / 4). Khi bỏ một kho, các số chỉ giảm đúng phần
  của kho bị bỏ.

**Độ nhạy theo tiêu chí độc lập cũ** (sau đo, từ đầu ra đã lưu): chỉ giữ 9 kho đo được mà tiêu chí cũ cũng nhận. Bảng
chính ở trên vẫn là bảng theo giao thức đã khóa.

| | 15 kho, theo giao thức | 9 kho theo tiêu chí độc lập cũ |
|---|---|---|
| Kho phát hiện: CodeQL / Semgrep / Bandit | 0 / 10 / 11 | 0 / 6 / 5 |
| Kho phát hiện: cả ba công cụ | 14 | 8 |
| Bandit bổ sung: chính / chỉ tính biểu thức | 4 / 5 | 2 / 3 (DIRAC, agno; thêm doris) |
| Cảnh báo trước gộp → sau gộp `v2` | 2 709 → 1 716 (−37 %) | 2 147 → 1 423 (−34 %) |
| Đơn vị Bandit thêm; kho có thêm / trong đó không thêm ca | 628; 10 / 6 | 577; 7 / 5 |
| Quy tắc mục 23, đầu vào của P: chi phí biên / ngưỡng | 157,0 / 217,6: bật thường xuyên | 288,5 / 282,0: chỉ khi rà sâu |
| Bỏ từng kho, đầu vào của P: số lần kết luận đảo | 1/15 (rucio) | 7/9 |
| Quy tắc khi bỏ tệp kiểm thử cho mọi công cụ | 140,2 / 119,6: chỉ khi rà sâu | 256,0 / 122,7: chỉ khi rà sâu |
| Bỏ từng kho, bỏ tệp kiểm thử: số lần kết luận đảo | 1/15 (DIRAC) | 1/9 (DIRAC) |

- Trên 9 kho, hợp ba công cụ vẫn phát hiện gần hết (8/9), và Bandit vẫn chỉ bổ sung ở nơi chuỗi SQL không đi vào `execute`.
- Quy tắc ra "chỉ khi rà sâu" với cách biệt rất nhỏ. Bỏ một kho thì ở 7/9 lần nó đảo thành "bật thường xuyên".
- Khuyến nghị dùng Bandit ở chế độ rà sâu không đổi: ở cả hai tiêu chí, quyết định bật thường xuyên đều không ổn
  định.
- **Khuyến nghị triển khai:** dùng Bandit cho CWE-89 ở chế độ rà sâu, không bật thường xuyên. Quyết định bật thường
  xuyên đổi theo một kho duy nhất khi thành phần tập kho hay phạm vi tệp thay đổi.

**Sau vá và trạng thái chạy.**

- **Sau vá:** Semgrep còn báo ở vị trí đã vá ở 6/10 kho nó phát hiện, Bandit ở 7/11, CodeQL 0. Phần lớn là các bản vá
  chỉ thêm bước kiểm tra hay thoát định danh mà vẫn dựng SQL bằng chuỗi.
- **Lượt dở:**
  - PraisonAI: CodeQL và Semgrep `partial`, vì vài tệp kiểm thử có lỗi cú pháp, không tệp nào chứa vị trí có nhãn;
  - pyload và litellm: P `partial` chỉ ở lượt JavaScript.
  - *Hậu kiểm (mục 3.3.12):*
    - Bandit CWE-89 của PraisonAI cũng bỏ qua 5 tệp kiểm thử đó, ở cả P lẫn nhánh B. Phát hiện không đổi; số mục rà
      của PraisonAI là cận dưới.
    - Bandit CWE-78 của P sập ở cả hai phía; đợt này không đo CWE-78.
- **Sai lệch D1:**
  - Trong P, Semgrep CWE-89 đọc cả thư mục kiểm thử, vì thành viên CWE-78 cho worker ghi `.semgrepignore` riêng.
  - Ở 6 kho, P vì thế có thêm 929 cảnh báo Semgrep, đều trong tệp kiểm thử.
  - Phát hiện ca không đổi. Phép gộp được đo trên đầu vào của P.
- **Tái lập:**
  - chấm lại ba lần cho cùng hash;
  - đầu ra tải lại từ kho đối tượng giống từng byte;
  - phép gộp `v2` chạy lại cho đúng đơn vị đã lưu ở 30/30 snapshot.

**Nhận xét.**

- **Ở dự án thật,** giá trị của quy trình CWE-89 Python đến từ lấy hợp Semgrep và Bandit, không từ CodeQL.
- **Bandit có ích ở một điều kiện cụ thể:** chuỗi SQL đi vào một lời gọi khác `execute`.
  - Giá của nó lớn ở mã dựng SQL bằng chuỗi khắp nơi.
  - Quy tắc chốt trước không cho quyết định ổn định, nên Bandit nên ở chế độ rà sâu.
- **Phép gộp giảm rõ khối lượng rà,** chủ yếu bằng cách gom cảnh báo trùng của Semgrep.
- **Giới hạn:**
  - bằng chứng ở mức 15 kho, nhãn do một trợ lý AI gán;
  - 6 trong 15 kho chỉ có mặt nhờ tiêu chí độc lập đã nới;
  - 1 625 đơn vị chưa phân loại chưa được rà, nên chưa có độ chính xác.

**Tái lập.** `artifacts/cwe89-repo-eval/` (`REPORT.md`, giao thức, khóa, sai lệch D1, script, đầu ra);
[docs/plans/multi-cwe.md](../plans/multi-cwe.md), mục 32.

### 3.3.11. Hai chế độ quét CWE-89 Python và quy trình sử dụng (`multi-cwe-v0.12`, `multi-cwe-v0.13`)

**Câu hỏi.** Mục 3.3.10 khuyến nghị dùng Bandit ở chế độ rà sâu. Mục này hỏi ba điều:

- người dùng có chọn được giữa quét thường và rà sâu trên cùng một commit không;
- họ có thấy đúng phần rà sâu thêm không;
- quy trình từ đầu vào đến báo cáo có chạy trên kho thật chưa từng dùng không.

Với ca đã công bố: công cụ nào tìm đúng, và người dùng phải rà thêm bao nhiêu mục. Với kho chưa có nhãn: quy trình
có chạy hết không, mất bao lâu, có bao nhiêu mục phải rà.

**Hai chế độ.** Mỗi chế độ là một phiên bản hồ sơ. Các nhóm lỗi khác giống hệt nhau ở cả ba hồ sơ.

| Chế độ | Hồ sơ | CWE-89 Python |
|---|---|---|
| Quét thường, mặc định | `multi-cwe-v0.12` | CodeQL và Semgrep trên cùng phạm vi tệp, gộp cảnh báo trong cùng lời gọi SQL |
| Rà sâu | `multi-cwe-v0.13` | Thêm Bandit (B608, B610, B611) và bước nối B608 với lời gọi chạy chuỗi SQL |
| Rà sâu, bản đã đo | `multi-cwe-v0.9` | Như rà sâu, nhưng Bandit tự viết SARIF; đây là bản dùng để đo ở mục 3.3.10 và trong đợt dưới đây |

- **Chọn chế độ:**
  - trên form, mặc định là quét thường;
  - qua API: trường `profile`, chỉ thêm giá trị nên các lời gọi cũ vẫn chạy;
  - qua dòng lệnh: `tools/triage_cli.py --mode standard|deep`;
  - trong CI: nhãn `deep-review` của PR.
- **Báo cáo:** mỗi nhóm và ngôn ngữ ghi các bước đã chạy cùng trạng thái của chúng.
- **Phép so sánh hai lượt trên cùng snapshot** xếp mỗi mục của lượt rà sâu vào một trong ba loại:
  - "không đổi";
  - "đã gộp": mục cũ, nay thêm cảnh báo Bandit;
  - "mới": mục phải rà thêm.
- **Truy vết:** mỗi cảnh báo trỏ về đúng kết quả của nó trong tệp SARIF.
- **Dữ liệu thiếu:** bước nào của nhóm chưa hoàn tất thì được liệt kê, kèm các tệp không phân tích được nếu có.

**Dữ liệu (E8).**

- Giao thức chốt lúc 17:09:56Z ngày 19/11, trước mọi lượt chạy công cụ trên các snapshot này. Mỗi snapshot quét một
  lần ở mỗi chế độ.
- **3 ca có nhãn**, lấy từ 4 000 advisory CWE-89 chưa rà soát:
  - django-tenants: thư viện, có lời gọi `execute`;
  - flowintel: ứng dụng, migration Alembic;
  - erpnext: ứng dụng, SQL đi qua hàm bọc `frappe.db.sql`.
- **6 kho chưa có nhãn**, chọn trước khi quét: datasette, healthchecks, redash, peewee, sqlite-utils, pypika.
- **Độc lập:** theo tiêu chí chặt của các đợt trước mục 3.3.10. Không kho nào có tên trong bất kỳ tệp dữ liệu nào
  của dự án. Tra sau đo, chỉ đọc, cả hai cơ sở dữ liệu lượt quét cục bộ: không có lượt nào của 9 kho trước đợt; sau
  đợt chỉ có 6 lượt nghiệm thu `multi-cwe-v0.13`.
- **Chấm:** dùng đúng quy tắc chấm đã khóa của mục 3.3.10.

**Kết quả theo kho** (CWE-89 Python; trước vá với ca có nhãn, HEAD với kho chưa nhãn):

| Kho | Loại | Ca đã biết: thường / rà sâu | Mục: thường → rà sâu | Mới | Đã gộp | Trạng thái |
|---|---|---|---|---|---|---|
| django-tenants | thư viện | có / có (Semgrep) | 17 → 17 | 0 | 0 | xong |
| flowintel | ứng dụng | có / có (Semgrep; Bandit cũng thấy) | 27 → 27 | 0 | 27 | dở ở JavaScript |
| erpnext | ứng dụng | không / không | 0 → 289 | 289 | 0 | dở ở JavaScript |
| datasette | ứng dụng và thư viện | — | 88 → 88 | 0 | 0 | **Bandit lỗi: thiếu dữ liệu** |
| healthchecks | ứng dụng | — | 0 → 0 | 0 | 0 | xong |
| redash | ứng dụng | — | 12 → 30 | 18 | 2 | dở ở JavaScript |
| peewee | thư viện ORM | — | 31 → 58 | 27 | 1 | dở ở JavaScript |
| sqlite-utils | thư viện | — | 49 → 72 | 23 | 14 | xong |
| pypika | thư viện dựng truy vấn | — | 4 → 34 | 30 | 3 | xong |
| **9 kho** | | **2/3 / 2/3** | **228 → 615** | **387** | **47** | 24/24 lượt kết thúc |

Rà sâu đo bằng `multi-cwe-v0.9`, nên datasette thiếu dữ liệu Bandit. Các tổng của rà sâu vì thế là **cận dưới**. Với `multi-cwe-v0.13`, datasette thêm 60 mục mới và gộp vào 49 mục cũ, nên 9 kho thành 228 → 675 mục (447 mới, 96 đã gộp), và cộng hai đợt thành 1 316 → 2 391 mục (1 075 mới).

- **Chạy hết:**
  - 24/24 lượt quét kết thúc; 12/12 phép so sánh giữ đẳng thức "mục sau = mục trước + mới − mất".
  - Mọi bước chạy dở đều ở lượt JavaScript, trừ một: Bandit trên datasette, được báo đúng là thiếu dữ liệu.
- **Thời gian:** một lượt quét cả năm nhóm mất 44–269 giây. Lượt Bandit chỉ mất 0,4–9 giây, nên rà sâu gần như không
  tốn thêm thời gian; cái giá của nó là số mục phải rà.
- **CodeQL:** không có cảnh báo CWE-89 Python nào ở cả 9 kho. Mục của quét thường đều do Semgrep báo.
- **erpnext:**
  - Bandit có cảnh báo ở lời thực thi dùng chung `stock_ledger.py:1739`;
  - không có bằng chứng nối nó với vị trí có nhãn, nên theo quy tắc đã khóa nó là "chưa xác định";
  - 289 mục mới của rà sâu đều do Bandit.
- **Bước gộp:**
  - **Quét thường:** gom 367 cảnh báo Semgrep thành 228 mục.
  - **Rà sâu:** 47/434 cảnh báo Bandit vào mục đã có, thay vì thành mục mới. Ở flowintel, cả 27/27 cảnh báo Bandit
    nằm trong mục của Semgrep, nên rà sâu không thêm mục nào.

**Bandit lỗi khi viết SARIF, và cách sửa (`multi-cwe-v0.13`).**

- **Lỗi:** bộ định dạng SARIF của Bandit 1.9.4 (bản mới nhất; nhánh chính vẫn còn lỗi) tính sai vị trí đoạn mã trích
  khi chuỗi SQL kéo dài nhiều dòng.
  - Trên datasette, Bandit lỗi và để lại tệp rỗng, làm mất cả 110 cảnh báo của lượt.
  - Trên pypika, nó lặng lẽ ghi đoạn trích của một dòng khác.
- **Cách sửa:** hồ sơ mới cho Bandit xuất JSON, lưu nguyên văn để truy vết, rồi tự viết SARIF theo từng trường như
  Bandit, bỏ đoạn trích sai. Hồ sơ đã đo không đổi.
- **Nghiệm thu:**
  - **6 commit mà Bandit cũ chạy xong:** cảnh báo Bandit (luật, tệp, vị trí) và số mục sau gộp của mọi nhóm giống hệt
    `multi-cwe-v0.9`.
  - **datasette:** 110/110 cảnh báo khớp JSON gốc; rà sâu so với quét thường là 88 → 148 mục (60 mới, 49 đã gộp).
  - **Ba trạng thái khác nhau:**
    - "xong, 0 cảnh báo" (healthchecks);
    - "lỗi, thiếu dữ liệu" (datasette với bản cũ);
    - "dở, kèm tên tệp" khi Bandit bỏ qua tệp (test tích hợp).

**Đặt cạnh mục 3.3.10** (từ đầu ra đã lưu, không chạy lại công cụ; quét thường = phép gộp không Bandit, đã kiểm bằng
đúng lượt `multi-cwe-v0.12` trên một kho):

| | 15 kho (mục 3.3.10) | 3 ca + 6 kho (mục này) | Cộng |
|---|---|---|---|
| Ca phát hiện: quét thường / rà sâu | 10 / 14 | 2 / 2 | 12 / 16 trên 18 ca |
| Mục CWE-89 Python: quét thường → rà sâu | 1 088 → 1 716 | 228 → 615 | 1 316 → 2 331 |
| Mục mới của rà sâu | 628 | 387 | 1 015 |

Cột giữa và cột cộng là cận dưới, vì datasette thiếu dữ liệu Bandit (xem ghi chú ở bảng trên).
| Mục mới ở kho mà Bandit thêm ca | 525 (mem0, DIRAC, agno, litellm) | 0 | 525 |

- **Bandit chỉ thêm ca** ở nơi SQL đi qua hàm bọc của dự án hay qua một lời gọi khác `execute`: 4/7 ca như vậy ở mục
  3.3.10, 0/1 ở đây.
- **Ở mọi ca mà SQL vào `execute` trong cùng hàm** (10/10), quét thường đã đủ.
- **Mục thêm tập trung ở mã dựng SQL bằng chuỗi theo thiết kế:**
  - lớp CSDL riêng: DIRAC 426;
  - ứng dụng dùng `frappe.db.sql`: erpnext 289;
  - thư viện dựng truy vấn và ORM: pypika 30, peewee 27, sqlite-utils 23.

**Khi nào chọn chế độ nào.**

- **Quét thường** cho mỗi PR: ít mục nhất, và đủ cho dạng lỗi phổ biến nhất trong dữ liệu.
- **Rà sâu:**
  - **Khi dùng:** khi mã chạy SQL qua hàm bọc hay lớp CSDL riêng, khi PR chạm lớp truy cập dữ liệu, hay khi rà định
    kỳ.
  - **Tốn gì:** từ 0 mục (flowintel) tới hàng trăm mục ở mã dựng SQL bằng chuỗi khắp nơi.
  - **Xem gì:** bản so sánh cho biết chính xác phải rà thêm mục nào, và mục nào chỉ là cảnh báo mới gộp vào mục cũ.

**Trình diễn.** Trên `mem0ai/mem0@3a9fcdb`, bản trước vá của GHSA-7587-9684-52r6 (dữ liệu phát triển):

- quét thường cho 30 mục, rà sâu 42 mục (12 mới, 19 đã gộp);
- mục mới `databricks.py:497` là đúng ca đã biết, mà CodeQL và Semgrep bỏ sót;
- kịch bản, báo cáo mẫu, SARIF và workflow CI: `docs/demo/README.md`, Flow 3.

**Giới hạn.**

- **Cỡ mẫu:** chỉ 3 ca có nhãn, nên đợt này chứng minh quy trình sử dụng, không cho tỷ lệ phát hiện.
- **Kho chưa có nhãn:** chọn theo phán đoán, không ngẫu nhiên. Mục của chúng chưa được rà, nên chưa có độ chính xác.
- **Nhãn:** do trợ lý AI gán.
- **Thời gian:** đo một lần.
- **Bandit của CWE-78:** vẫn dùng bộ định dạng SARIF của Bandit.

**Tái lập.**

- `artifacts/cwe89-modes/`: giao thức, báo cáo, sai lệch M1–M3, script, đầu ra; `bandit-json/` cho phần nghiệm thu.
- [docs/plans/multi-cwe.md](../plans/multi-cwe.md), mục 33.

### 3.3.12. Kiểm toán các lượt Bandit đã dùng trong chương này

**Câu hỏi.** Bandit 1.9.4 có hai lỗi có thể làm sai số liệu:

- bộ định dạng SARIF của nó có thể sập (mục 3.3.11), làm mất mọi cảnh báo của lượt;
- nó ghi tệp không phân tích được vào `toolConfigurationNotifications`, nơi đường đọc SARIF cũ không coi là dữ liệu
  thiếu, nên lượt vẫn ghi `completed`.

Vậy những số nào của chương này dựa trên một lượt Bandit đã sập, hay đã bỏ qua tệp chứa vị trí cần đo?

**Cách làm** (hậu kiểm, chỉ đọc hiện vật đã lưu, không quét lại lượt nào):

- **Đối chứng trước:** trên một đầu vào tổng hợp có tệp lỗi cú pháp, Bandit ghi đủ tệp bị bỏ qua vào SARIF và vẫn giữ
  các cảnh báo khác. Vì vậy một SARIF đã lưu không có thông báo nào là bằng chứng rằng không tệp nào bị bỏ qua.
- **Kiểm kê:**
  - đọc SARIF gốc và stderr từ kho đối tượng, cho mọi lượt Bandit của ứng dụng;
  - đọc thêm các lượt chạy riêng còn lưu trên đĩa;
  - gắn từng lượt với bộ dữ liệu qua mã lượt quét;
  - so tệp bị bỏ qua với tệp chứa vị trí có nhãn.

| Bộ dữ liệu (mục) | Lượt có SARIF gốc / chạy riêng | Sập | Có tệp bị bỏ qua | Vị trí có nhãn bị ảnh hưởng | Kết luận |
|---|---|---|---|---|---|
| I1 và I3 Flask (3.3.2) | 1 / 0 và 3 / 0 | 0 | 0 | — | đã xác minh |
| I4 semgrep-rules (3.3.2) | 2 / 0 | 0 | 2 lượt, cùng 4 tệp ngoài vùng có nhãn | 0 / 26 tệp có nhãn | không đổi |
| I5 20 công cụ dòng lệnh (3.3.2) | 19 / 0 | 0 | 1 lượt (gitsome: 3 tệp ví dụ) | không nhãn | không đổi; số ứng viên của gitsome là cận dưới |
| `pairs-v1` (3.3.2) | 25 / 0 | 0 | 2 lượt (transformers: 13 tệp mẫu) | 0 | không đổi |
| PY-1, JS-1, phát triển (3.3.1–3.3.2) | 2 / 0 | 0 | 0 | — | đã xác minh; bản thử G2 chạy trên cùng snapshot, nên cũng được xác minh gián tiếp |
| M1, E1–E3, phần mở rộng (3.3.4) | 68 / 0 | 0 | 0 | — | đã xác minh |
| E1–E3, cấu hình CWE-89 (3.3.4) | 15 / 1 (SVEN) | 0 | 1 lượt (Juice Shop: 2 tệp Python kiểm thử; nhãn E2 là JavaScript) | — | không đổi |
| E7 CWE-89 cả kho (3.3.10) | 31 / 30 | 0 lượt CWE-89 | PraisonAI: 5 tệp kiểm thử, ở cả P và nhánh B | 0 / 3 tệp có nhãn | phát hiện không đổi; số mục của PraisonAI là cận dưới |
| E8 hai chế độ (3.3.11) | 25 / 0 | 1 (datasette) | 0 | không nhãn | đã báo; tổng của rà sâu là cận dưới |

- **Toàn bộ kho lượt quét:** 655/684 lượt Bandit không sập và không bỏ qua tệp nào. 4 lượt sập:
  - 2 lượt CWE-78 của PraisonAI ở mục 3.3.10; đợt đó không đo CWE-78. stderr đã lưu xác nhận đúng lỗi bộ định dạng.
    Ngoài ra, lượt Bandit CWE-89 của PraisonAI bỏ qua 5 tệp kiểm thử, ở cả P lẫn nhánh B, mà mục 3.3.10 chỉ nêu CodeQL
    và Semgrep chạy dở;
  - datasette;
  - một lỗi tiêm có chủ đích của kiểm thử toàn stack.
- **Không tệp bị bỏ qua nào chứa vị trí có nhãn.** Không số phát hiện hay mẫu số nào của chương này đổi.
- **Ghi thêm:** ở các kho có tệp bị bỏ qua, số mục rà toàn kho là cận dưới. Ở mọi lượt CWE-78 như vậy, bộ định vị đã ghi
  Python chạy dở vì chính các tệp đó, nên bước gạn đã tắt sẵn.
- **Phạm vi sửa:**
  - `multi-cwe-v0.13` chỉ sửa lượt Bandit của CWE-89;
  - lượt Bandit của CWE-78 có đường JSON từ `command-injection-v0.5`, hồ sơ của phép đo ở mục 3.3.13;
  - các hồ sơ đã đo không đổi.
- **Bảng theo từng lượt:** [phu-luc-kiem-toan-bandit.md](phu-luc-kiem-toan-bandit.md). Mỗi dòng ghi mã lượt quét,
  ngày, kho, commit, hồ sơ, nhóm lỗi, bộ dữ liệu, trạng thái cũ, SARIF, tệp bị bỏ qua, vị trí có nhãn bị ảnh hưởng và
  kết luận. Có 684 dòng cho các lượt của ứng dụng và 39 dòng cho tệp SARIF chạy riêng. Bảng do
  `artifacts/bandit-audit/per_run_table.py` sinh; script dừng nếu tổng không khớp `AUDIT.json` (684 lượt, 655 sạch, 29 có
  vấn đề).
- **Tái lập:** `artifacts/bandit-audit/` (`AUDIT.md`, `AUDIT.json`, script).

### 3.3.13. CWE-78 Python trên 14 kho độc lập (`command-injection-v0.5`)

**Câu hỏi.** Trên lỗi chèn lệnh hệ điều hành đã công bố trong kho Python độc lập, quy trình đầy đủ (P) có đáng dùng hơn
CodeQL chạy riêng (C) không?

- **Ca thêm hay mất:** P tìm thêm hay mất bao nhiêu ca, so với C và với công cụ đơn tốt nhất.
- **Gộp:** gộp giảm bao nhiêu mục.
- **Thẩm định:** gạn đúng, gạn sai bao nhiêu.

**Dữ liệu (E9).**

- **Nguồn:** 218 advisory CWE-78/CWE-77 đã rà soát của `pip`.
- **Độc lập, theo tiêu chí chặt:** không kho nào có tên trong tệp hay văn bản nào của dự án, kể cả danh sách ứng viên;
  không advisory nào trỏ tới CodeQL hay Security Lab. Còn 73 advisory; 54 có bản vá so sánh được.
- **Chọn ca:** bản vá phải sửa đường một giá trị từ ngoài hàm vào lệnh hệ điều hành. Loại:
  - công cụ chạy lệnh theo thiết kế;
  - chèn mã hay cấu hình;
  - chèn vào kịch bản do chương trình khác chạy;
  - kho vượt 50 MB.
- **Kết quả chọn:** 14 ca ở 14 kho, gồm 6 ứng dụng, 6 thư viện, 1 công cụ dòng lệnh và 1 phần mở rộng máy chủ.
  - Chuỗi lệnh qua shell: 7 ca.
  - Chèn đối số hay chương trình: 4 ca.
  - Qua bộ chạy chung của dự án: 3 ca.
- **Nhãn:** 24 vị trí, do trợ lý AI gán từ advisory, bản vá và mã trước vá, rà chéo các ca nhạy với cách chọn vị trí.
- **Giao thức:** chốt trước mọi lượt chạy (2026-11-20T03:11:19Z).

**Cấu hình.**

- **P:** `command-injection-v0.5`, tức `command-injection-v0.3` với Bandit đọc từ JSON, qua API.
- **C, S, B:** CodeQL, Semgrep, Bandit chạy riêng qua chính các bộ điều hợp của pipeline, cùng cấu hình và cùng tập tệp.
  Số cảnh báo của mỗi công cụ chạy riêng khớp số cảnh báo cùng công cụ trong P ở cả 14 kho.
- **Kiểm thử trước khi chốt:** trên đầu vào có tệp lỗi cú pháp, P và nhánh B ghi trạng thái chạy dở, tên tệp bị bỏ
  qua, và giữ các cảnh báo còn lại.

| | CodeQL riêng | Semgrep riêng | Bandit riêng | C ∪ S ∪ B | **P** |
|---|---|---|---|---|---|
| Ca phát hiện / 14 | 3 | 4 | 10 | 11 | **11** (0 bị gạn mất) |
| Chỉ tính lời gọi thực thi | 2 | 4 | 10 | — | 10 |
| Cảnh báo thô, trước vá | 12 | 32 | 346 | 390 | — |
| Mục rà nếu công cụ chạy riêng được gộp cùng cách (phân tích sau đo) | 9 | 32 | 262 | 265 | **265 ứng viên → 260 rà** |
| Mục rà mỗi ca phát hiện (sau gộp) | 3,0 | 8,0 | 26,2 | 24,1 | 23,6 |

- **Phát hiện:**
  - **So với C,** P tìm thêm 8 ca ở 8 kho, không mất ca nào.
  - **So với Bandit,** công cụ đơn tốt nhất, P thêm 1 ca: MetaGPT, nhờ CodeQL báo ở nơi chuỗi lệnh được dựng (vị trí
    `entry`). Khi chỉ tính lời gọi thực thi, P và Bandit bằng nhau (10 và 10).
  - **Phần tạo lợi ích là Bandit:** Bandit thấy cả 8 ca thêm so với C; Semgrep thấy 3 trong đó. 5 ca chỉ Bandit thấy,
    đều ở thư viện và công cụ, nơi CodeQL không có nguồn từ request:
    - 3 ca chèn đối số hay chương trình;
    - 2 ca chuỗi lệnh mà các luật Semgrep đã ghim không khớp.
  - **Độ nhạy:** ở cookiecutter và pyansys-geometry, nhánh C chạy dở. Lỗi cú pháp của CodeQL chỉ ở chính các tệp kiểm
    thử mà Bandit bỏ qua, và tệp có nhãn đã được trích xuất. Kể cả khi tính cả hai ca là C trúng, P vẫn thêm 6 ca ở 6 kho.
- **Gộp:**
  - **Mức giảm:** 390 cảnh báo còn 265 ứng viên (−32 %).
  - **Phần lớn là Bandit tự gộp:** 313 cảnh báo chỉ của Bandit còn 230 ứng viên. Gộp giữa các công cụ chỉ gom 74 cảnh
    báo thành 32 ứng viên.
  - **So cân:** Bandit chạy riêng, gộp cùng cách, còn 262 mục, còn P rà 260 mục. P không nhẹ hơn Bandit đã gộp; lợi
    ích của P so với Bandit là 1 ca ở vị trí `entry`.
- **Thẩm định:**
  - 10 ứng viên bị gạn ở 28 snapshot (5 vị trí, theo G2). Cả 10 là gạn đúng: lệnh hằng như `os.system("cls")`.
  - Không mất ca đúng đã biết nào.
  - Danh sách rà giảm ít: 265 → 260.
  - Ở 2 kho, bước gạn không chạy vì lượt Python chạy dở do tệp kiểm thử không parse được.
- **Bỏ sót, 3 ca:**
  - **OpenHands, modoboa:** lệnh đi qua bộ chạy chung, công cụ chỉ báo trong bộ chạy.
  - **claude-agent-sdk:** `anyio.open_process` không có trong mô hình của công cụ nào.
- **Theo từng kho:**
  - ca chỉ Bandit thấy nằm ở cookiecutter, pyansys-geometry, nbgitpuller, intake, astropy;
  - khối lượng rà dồn ở ipython (71), OpenHands (70), MetaGPT (29).
- **Tiêu chí chốt trước:** đều đạt.
  - **K1:** thêm ít nhất 2 ca so với C, ở ít nhất 2 kho.
  - **K2:** không mất ca nào mà một công cụ riêng thấy.
  - **K3:** vẫn đúng khi tính bất lợi; không ô nào "không đánh giá được".
- **Kết luận:** CWE-78 Python là kết quả chính thứ ba, trong phạm vi nêu ở dưới.

- **Độ nhạy theo luật trúng:**
  - CodeQL báo `py/shell-command-constructed-from-input` ở câu lệnh dựng chuỗi, và chỉ nêu lời gọi thực thi là vị trí
    liên quan.
  - Tính cả vị trí liên quan, C vẫn 3/14, P vẫn thêm 8 ca. Kết luận không đổi.

**Bước cải tiến: nối bộ chạy chung với nơi gọi** (giao thức riêng, chốt 04:01:13Z, trước khi chạy tập dự trữ).

- **Nguyên nhân lặp lại:** ở 2 kho bị bỏ sót (OpenHands, modoboa), lệnh đi qua bộ chạy chung của dự án, và công cụ chỉ
  báo bên trong bộ chạy.
- **Bản sửa,** một nguyên mẫu ngoài ứng dụng: khi một ứng viên nằm trong hàm cấp mô-đun mà lệnh là tham số của hàm,
  mỗi nơi gọi truyền giá trị không hằng thành một mục rà mới. Chỉ một bước nối.
- **Dữ liệu phát triển:** thêm 2 ca, với 80 mục mới, tức 40 mục cho mỗi ca thêm.
- **Tập dự trữ E10:** 5 ca ở 5 kho, chọn từ 1 995 advisory chưa rà soát, cùng tiêu chí độc lập. Thêm **0** ca và 23 mục
  mới.
  - Hai ca qua bộ chạy chung của tập này (pypdftk, patool) đều qua hai tầng hàm, nên một bước nối không tới nơi gọi.
  - Vì vậy lợi ích chưa kiểm được trên tập này, chứ không phải đã bị bác; phần đo được là chi phí.
- **Quyết định:** luật chốt trước cần ca thêm ở ít nhất 2 kho của tập dự trữ, nên **không đạt**. Giữ
  `command-injection-v0.5`.
  - Nối qua nhiều tầng cần phân tích liên thủ tục, chẳng hạn mô hình hóa bộ chạy của dự án làm điểm chìm cho CodeQL.
    Hướng đó chưa được thử.
- **Phát hiện trên E10** (chỉ để thông tin, K1–K3 không áp lên tập này):
  - P 2/5, cả hai nhờ Bandit; C 0/5 (1/5 nếu tính vị trí liên quan); S 0/5; 0 gạn.
  - Ca thứ ba bị bỏ sót (OpenLLM) dùng `asyncio.create_subprocess_shell`, ngoài mô hình của mọi công cụ. Đây là cùng
    dạng với claude-agent-sdk của E9.

**Lượt bị tắt gạn và gạn theo từng mục (bước 5,** giao thức chốt 05:44:16Z**).**

- **Đo riêng các lượt bị tắt gạn** (đọc lại đầu ra đã lưu):
  - Ở E9, 4/28 snapshot (2 kho) bị tắt gạn vì tệp kiểm thử lỗi cú pháp. Không tệp bị bỏ qua nào chứa vị trí có nhãn.
  - Chạy lại G2 bằng chính mã của ứng dụng trên bằng chứng đã lưu: phép tính lại khớp mọi lượt thật. Nếu được phép gạn,
    4 lượt đó cũng không có mục nào để gạn (0/7 ứng viên).
  - Hiệu quả thực tế trên mọi lượt là 10/537 ứng viên bị gạn; khi được phép gạn, trên 24 lượt đủ điều kiện, là 10/523.
    E10 không có lượt nào bị tắt gạn.
- **Cấu hình thử `command-injection-v0.6`:** trên lượt chạy dở, G2 vẫn được xét cho mục nằm ở tệp mà mọi công cụ đã phân
  tích, khi mỗi bước chạy dở ghi rõ tệp nó bỏ qua. Mục ở tệp bị bỏ qua, hay khi không biết tệp nào bị bỏ qua, được giữ.
- **Ba tình huống kiểm thử đều đạt:**
  - E10 quét lại bằng v0.6 giống hệt v0.5 trên 10/10 snapshot. Cả 10 không có mục bị gạn, nên G2 trên lượt hoàn tất
    được kiểm thêm bằng một đầu vào đối chứng hoàn tất: cả v0.5 và v0.6 cùng gạn đúng lệnh hằng;
  - với lỗi cú pháp ở tệp độc lập, đầu vào đối chứng cho v0.5 gạn 0 mục, v0.6 gạn đúng lệnh hằng;
  - với lỗi ở chính tệp của mục, hay khi phạm vi chưa rõ, mục được giữ (kiểm thử tổng hợp).
- **Tập chọn theo cơ chế:** 43 kho độc lập, 37 sàng lọc được, 6 kho có tệp lỗi cú pháp; cả 6 chạy dở ở phần Python.
  - Ở 5 kho biết được tệp bị bỏ qua, không mục nào có bằng chứng G2.
  - Ở cpython có 618 ứng viên, 6 trong số đó có bằng chứng G2. Nhưng v0.6 giữ cả lượt. SARIF đã lưu cho thấy lý do:
    Semgrep có 2 thông báo lỗi cú pháp nhưng chỉ nêu tên tệp trong nội dung thông báo, không trong trường vị trí, nên
    danh sách tệp bị bỏ qua không biết được. Nhật ký Semgrep đã lưu còn cho biết 9 tệp lớn hơn 1 MB bị bỏ qua mà
    không nêu tên, nên đọc nội dung thông báo cũng không đủ.
  - Dựng lại đủ danh sách từ snapshot đã lưu, không chạy lại công cụ: 9 tệp lớn đó không có tệp Python nào. Cả 6 mục có
    bằng chứng G2 nằm ngoài mọi tệp bị bỏ qua (`Lib/test/test_popen.py`, `Lib/test/test_subprocess.py`). Nguyên nhân giữ
    cả lượt vì vậy chỉ là cách Semgrep báo tệp bỏ qua. Kết luận "chưa đủ dữ liệu" không đổi, vì luật cần hai kho và các
    mục này không có nhãn.
  - Gạn thêm 0, gạn sai 0.
- **Quyết định:** theo luật chốt trước là **chưa đủ dữ liệu để quyết định**, nên giữ cấu hình hiện tại.
- **Tái lập:** `artifacts/cwe78-py-eval/step5/` (`REPORT-STEP5.md`, giao thức, script, đầu ra).

**Giới hạn.**

- **Cỡ mẫu và nhãn:** 14 ca, nhãn do trợ lý AI gán, chỉ có nhãn dương.
- **Độ chính xác:** chưa đo độ chính xác của danh sách rà. Cảnh báo sai đã xác nhận chỉ gồm 10 mục bị gạn.
- **Chi phí của lợi ích:** lợi ích phát hiện đến từ Bandit, với giá rà cao: 23,6 mục rà cho mỗi ca phát hiện, so với
  3,0 của CodeQL.
- **Tái lập:** `artifacts/cwe78-py-eval/` (`REPORT-CWE78-PY.md`, giao thức, nhãn, script, đầu ra, `DEVIATIONS.md`); bước
  cải tiến ở `step4/`, tập dự trữ ở `reserve/`.

### 3.3.14. Bảng đối chứng năm nhóm lỗi

Mỗi hàng là một bộ dữ liệu, kèm mục của chương này nơi có số liệu gốc. Bảng phủ chín cặp nhóm lỗi × ngôn ngữ mà các
hồ sơ hiện tại hỗ trợ:

- CWE-78, CWE-22, CWE-89 và CWE-918: Python và JavaScript/TypeScript;
- CWE-79: chỉ JavaScript/TypeScript; không có hồ sơ CWE-79 cho Python.

"Chưa đủ dữ liệu" nghĩa là thiếu đối chứng hay nhãn cho ô đó; ô chỉ ghi lý do, còn số đếm của mục chưa có nhãn ở danh sách dưới bảng. "Chưa phân loại" là mục ngoài vị trí có nhãn mà chưa ai gán nhãn; đó không phải cảnh báo sai. "Phát triển" là dữ liệu đã dùng khi viết hay chỉnh quy
tắc.

| Nhóm, ngôn ngữ | Hồ sơ | Bộ dữ liệu (mục) | Kho | Đo được | Công cụ riêng | Hợp, sau gộp | Sau thẩm định | Cảnh báo sai đã xác nhận | Thiếu dữ liệu |
|---|---|---|---|---|---|---|---|---|---|
| CWE-78 Python | `command-injection-v0.2` | PY-1, phát triển (3.3.2a) | 1 | 20 vị trí (13 lỗi, 7 an toàn) | TP: C 11, S 7, B 13 | 13 TP, 7 FP; 20 ứng viên | 13 TP, 5 FP; 18 ứng viên (2 gạn đúng, 0 nhầm) | 7 | 0: 1/1 lượt hoàn tất |
| CWE-78 Python | v0.2 | PY-3, I1 và I3 (3.3.2d) | 4 | 7 vị trí lỗi | C 5, S 7, B 7 | 7/7 | 7/7 (0 gạn) | chưa đủ dữ liệu: chỉ có nhãn dương | 0: 4/4 lượt hoàn tất (DSVW và 3 ứng dụng Flask) |
| CWE-78 Python | v0.2 | PY-5, I4 (3.3.2f) | 1 | 210 vị trí (135 lỗi, 75 an toàn) | TP: C 20, S 49, B 88 | 96 TP, 49 FP | 96 TP, 49 FP (lượt dở, không gạn) | 49 | lượt đã đăng ký thất bại; bảng là lượt quét lại, 1/1 chạy dở (bộ định vị Python, CodeQL JavaScript) |
| CWE-78 Python | v0.2 | PY-6, I5, không nhãn (3.3.2g) | 20 | 18 lượt hoàn tất | chưa đủ dữ liệu: không có nhãn, nên không đo được phát hiện | 145 ứng viên | 19 gạn (17 đúng theo phép kiểm đã đăng ký; 19 khi đọc lại) | 17–19 (chỉ mục bị gạn) | 20 lượt: 18 hoàn tất, 1 dở, 1 lỗi |
| CWE-78 Python, JS | v0.2 | PY-7, JS-5, `pairs-v1`, phát triển (3.3.2i) | 34 cặp | 22 vị trí ở lượt hoàn tất | C 18, S 11, ESLint 12 | 21/22 | 21/22; 71 ứng viên không nhãn bị gạn, đều lệnh hằng | 71 (chỉ mục bị gạn) | 34 lượt: 30 hoàn tất, 4 dở |
| CWE-78 Python, JS | v0.3 | PY-8, JS-7, `pairs-v1` giữ lại (3.3.2k) | 16 cặp | 7 vị trí ở lượt hoàn tất | C 6, S 3, ESLint 4 | 7/7 | 7/7 (0 gạn) | chưa đủ dữ liệu: chỉ có nhãn dương | 16 lượt: 12 hoàn tất, 4 dở |
| **CWE-78 Python** | **`command-injection-v0.5`** | **E9, GHSA `pip`, độc lập (3.3.13)** | **14** | **14 ca** | **ca: C 3, S 4, B 10; mục: 9, 32, 262** | **11 ca; 390 cảnh báo → 265** | **11 ca (0 mất); 260 (5 gạn đúng)** | **10 (chỉ mục bị gạn, 28 snapshot)** | **28 lượt P: 20 hoàn tất, 8 dở (Python dở ở 2 kho, JavaScript ở 2 kho); 0 ô không đánh giá được** |
| CWE-78 Python | `command-injection-v0.5` | E10, tập dự trữ chưa rà soát (3.3.13) | 5 | 5 ca | ca: C 0, S 0, B 2 | 2 ca; 27 cảnh báo → 21 | 2 ca; 21 mục (0 gạn); nối bộ chạy: +0 ca, +23 mục | chưa đủ dữ liệu: chỉ có nhãn dương | 0 (10/10 snapshot `completed`) |
| CWE-78 Python | `command-injection-v0.6` (thử nghiệm) | E11, tập chọn theo cơ chế, bước 5 (3.3.13) | 6 (chọn từ 37 sàng lọc / 43) | 6 snapshot, đều chạy dở ở Python | không đo riêng: một lượt v0.6 mỗi snapshot | 662 ứng viên | K gạn 0, M gạn 0; M gạn thêm 0 | chưa đủ dữ liệu: không có nhãn, và không có mục M gạn thêm để rà | 6/6 chạy dở; cpython: danh sách tệp bị bỏ qua không biết được, 618 ứng viên được giữ |
| CWE-78 JS | v0.2 | JS-3, I2 SecBench (3.3.2c) | 52 | 43 vị trí ở lượt hoàn tất | C 27, S 12, ESLint 27 | 32/43 | 32/43 (0 gạn) | chưa đủ dữ liệu: chỉ có nhãn dương | 52 lượt: 43 hoàn tất, 3 dở, 6 lỗi |
| CWE-78 JS | v0.3 | JS-8, 84 package, phát triển (3.3.2l) | 84 | 129 vị trí có lỗi, nhãn mọi ứng viên | TP: C 98, S 52, ESLint 83 | 122 TP, 11 FP | 122 TP, 10 FP (1 gạn đúng) | 11 | 84 lượt: 78 hoàn tất, 6 dở (`js-matching-v0.3/collection.log`) |
| CWE-78 JS | v0.3, v0.4 (G5) | H2, GHSA `npm`, giữ lại (3.3.5f) | 40 | 22 ca, 44 vị trí | ca: C 10, S 11, ESLint 11 | 17 ca; 48 mục | 17 ca; 48 mục (0 gạn) | 14 An toàn trong danh sách | 80 lượt: 69 hoàn tất, 7 dở, 4 lỗi |
| CWE-22 Python | `path-traversal-v0.2` | PY-4, đợt B: 11 cặp CVE lỗi/vá, giai đoạn nghiên cứu (3.3.2h; `docs/research.md` mục 3.5, 3.10) | 11 | 44 cảnh báo mã sản phẩm: 1 TP, 6 TP có điều kiện, 35 FP, 2 chưa xác định | CodeQL | mỗi vị trí một đơn vị, không gộp | loại 1 FP (RC-M5), 0 TP | 35 | 0: 22/22 lượt hoàn tất |
| CWE-22 Python | `path-traversal-v0.2` | PY-4, đợt C: đánh giá độc lập, giai đoạn nghiên cứu (3.3.2h; `docs/research.md` mục 3.7, 3.10) | 7 quét được / 12 chọn | 8 sink: 8 FP (6 có điều kiện) | CodeQL | mỗi vị trí một đơn vị, không gộp | loại 3 FP, 0 TP | 8 | 5/12 kho không quét được (3 vượt 50 MiB, 2 có symlink) |
| CWE-22 Python | `path-traversal-v0.2` | PY-4, gộp hai đợt (3.3.2h) | 18 | 7 lỗi thật, 43 FP | CodeQL | mỗi vị trí một đơn vị, không gộp | 7/7 giữ; 4/43 gạn đúng | 43 | như hai dòng trên |
| CWE-22 JS | `multi-cwe-v0.7` | GHSA `npm`, giữ lại (3.3.6d) | 25 (mỗi kho một ca; `cases-held_out.json`) | 22 snapshot, 15 ca, 52 vị trí | C 4 ca, 7 vị trí; 11 mục | 11 | 11 (0 gạn) | 1 An toàn trong danh sách | 25 ca: 22 ở bảng chính; 2 dở, 1 lỗi |
| CWE-22 JS | `multi-cwe-v0.9` (G6) | A, dự trữ (3.3.7d) | 20 | 30 snapshot, 15 ca | C 26 mục | 26 | 26 (0 gạn); 23/23 Có lỗi giữ | 3 An toàn, còn trong danh sách (`score-reserve.json`) | 0: 30/30 snapshot, không lượt dở |
| CWE-22 JS | `multi-cwe-v0.9` (G6) | B, chọn theo cơ chế `multer` (3.3.7d) | 30 | 29 snapshot | C 153 mục | 153 | **69 (84 gạn đúng ở 6 kho, 0 nhầm)**; 22/22 Có lỗi giữ | 129 An toàn: 84 bị gạn, 45 còn trong danh sách (`score-supplement.json`) | 29 snapshot: 28 hoàn tất, 1 dở |
| CWE-89 Python | `multi-cwe-v0.3` | E1 OWASP (3.3.4c) | 1 | 16 ca (5 lỗi, 11 an toàn) | ca lỗi: C 0, S 5, B 5 | 28 cảnh báo → 22 mục | không có bước gạn | ca an toàn bị báo: Bandit 11/11, Semgrep 0/11 | 0: 1/1 lượt hoàn tất |
| CWE-89 Python | v0.3, v0.4 (gộp) | E3 SVEN (3.3.4c) | 56 | 174 cặp | Bandit thêm 45 ca dương, 20 ca âm | 343 → 306 mục trong vùng có nhãn | không có bước gạn | 24 ca âm bị báo (Bandit 23, Semgrep 4) | lượt `completed`; 30 cặp loại trước khi đo (16 không parse, 11 không đọc được UTF-8, 3 hàm sau vá; `sven-measure-file.json`) |
| CWE-89 Python | `multi-cwe-v0.9` | E7, GHSA `pip`, cả kho (3.3.10) | 15 | 15 kho | kho: C 0, S 10, B 11 | 14 kho; 2 709 → 1 716 | không có bước gạn | chưa đủ dữ liệu: chỉ có nhãn dương | 19 ca: 15 kho đo được, 4 vượt giới hạn tải; PraisonAI: CodeQL, Semgrep dở và Bandit bỏ 5 tệp kiểm thử |
| CWE-89 Python | v0.12 / v0.9 | E8, hai chế độ (3.3.11) | 9 | 3 ca, 6 kho | ca: thường 2/3, rà sâu 2/3 | 228 → ≥ 615 mục | không có bước gạn | chưa đủ dữ liệu: kho không nhãn, mục chưa được rà | 24/24 lượt kết thúc: 11 hoàn tất, 13 dở; datasette: Bandit sập (v0.13: thêm 60 mục) |
| CWE-89 JS | `multi-cwe-v0.3` | E2 Juice Shop (3.3.4c) | 1 | 2 vị trí | C 2, S 2 | 25 mục | không có bước gạn | chưa đủ dữ liệu: chỉ có nhãn dương | 1 lượt `partial` (CodeQL và Semgrep tự ghi chạy dở) |
| CWE-79 JS | `multi-cwe-v0.5` | E4 OSSF, nhãn không độc lập với CodeQL (3.3.4d) | 38 (49 ca; `ossf-measure.json`) | 41 ca | C 14 | 387 mục (chỉ CodeQL) | không có bước gạn | chưa đủ dữ liệu: mục ngoài vị trí có nhãn chưa được gán nhãn | 87 commit: 73 hoàn tất, 6 dở, 8 không đo được |
| CWE-79 JS | v0.5 | E5 GHSA, nhãn độc lập (3.3.4d) | 60 (mỗi kho một ca) | 60 ca | C 2; Semgrep chạy riêng +9 | C ∪ S 11 ca; 5 411 → 5 280 mục trước vá (C riêng 123); Semgrep chưa tích hợp | không có bước gạn | chưa đủ dữ liệu: mục ngoài vị trí có nhãn chưa được gán nhãn | 60 ca: 37 cả hai công cụ hoàn tất, 23 ca có lượt dở |
| CWE-79 Python | không có hồ sơ | không áp dụng: CWE-79 chỉ hỗ trợ JavaScript/TypeScript | không áp dụng | không áp dụng | không áp dụng | không áp dụng | không áp dụng | không áp dụng | không áp dụng |
| CWE-918 Python | `multi-cwe-v0.6` | E6 GHSA (3.3.4e) | 24 (mỗi kho một ca) | 20 cặp hoàn tất | C 1 | 5 mục (chỉ CodeQL) | không có bước gạn | chưa đủ dữ liệu: mục rà chưa phân loại | 0 dở; 4/24 advisory không có ca đủ điều kiện |
| CWE-918 JS | `multi-cwe-v0.6` | E6 GHSA (3.3.4e) | 40 (mỗi kho một ca) | 21 cặp hoàn tất | C 2 | 33 mục (chỉ CodeQL) | không có bước gạn | chưa đủ dữ liệu: mục rà chưa phân loại | 2 dở; 17/40 advisory không có ca đủ điều kiện |
| CWE-918 Python, JS | `multi-cwe-v0.9` / thử `v0.11` | MCP, giữ lại (3.3.9) | 8 | 8 kho | C 0, S 3; P 0, Q 2 | S: 130 mục; Q: 20 | không có bước gạn | chưa đủ dữ liệu: mục rà chưa phân loại | 0: 16/16 snapshot `completed` (`artifacts/cwe918-mcp-eval/REPORT.md` mục 5) |

Với CWE-79 JavaScript/TypeScript, mục 3.3.17 đo thêm một luật thử nghiệm trên 46 ca GHSA mới. Luật tìm thêm 12 ca nhưng không đạt trần chi phí. Bảng trên giữ số của E5.

Với CWE-78 Python, mục 3.3.18 đo thêm thẩm định theo từng lý do (`command-injection-v0.7`) trên 11 ca NVD mới. CodeQL có 2 ca và 0 cảnh báo sai đã xác nhận. Pipeline mới có 8 ca và ít nhất 33 cảnh báo sai đã xác nhận, so với ít nhất 67 của `v0.5`. Bảng trên giữ số của E9 và E10.

Với CWE-22 Python, mục 3.3.19 thêm sổ lý do vào thẩm định có bằng chứng (`path-traversal-v0.4`). Trên mọi dữ liệu đã đo, quyết định trùng với `v0.2`, nên bảng trên không đổi.

Với CWE-22 trên Python và JavaScript/TypeScript, mục 3.3.20 đo `multi-cwe-v0.18` trên 24 ca NVD mới. CodeQL có 5 ca và 19 cảnh báo sai đã xác nhận. Pipeline mới giữ đủ 5 ca, không thêm ca nào, và cũng có 19 cảnh báo sai đã xác nhận. Bảng trên không đổi.

Với CWE-78 Python, mục 3.3.21 thử chứng minh lệnh hằng rộng hơn với Joern làm nguồn kiểm thứ hai (`command-injection-v0.8`, quy tắc G9). Mọi số của mục đó là trên dữ liệu phát triển, nên bảng trên không đổi.

Mục 3.3.22 đo `v0.7` và `v0.8` trên một tập kiểm CWE-78 Python thứ hai (11 ca, 224 kho đã xét). CodeQL có 2 ca và 0 cảnh báo sai đã xác nhận; pipeline có 10 ca, và bước thẩm định gạn 38/235 mục, đều có nhãn sai. Bảng trên giữ số của E9 và E10.

**Số đếm ở các ô "chưa đủ dữ liệu"** (không phải cảnh báo sai đã xác nhận, vì các mục này chưa có nhãn; chỉ để biết phần còn phải rà):

- **PY-3, I1 và I3** (CWE-78 Python): 2 lời gọi lệnh hằng chỉ Bandit báo (đọc mã, chưa gán nhãn), 3 ứng viên khác chưa nhãn (`independent*/results/`).
- **PY-6, I5, không nhãn** (CWE-78 Python): 177/184 ứng viên chỉ Bandit báo, CodeQL báo 2/184.
- **PY-8, JS-7, `pairs-v1` giữ lại** (CWE-78 Python, JS): 156 ứng viên chưa nhãn (142 ở P3, 7 ở hàng U), 0 bị gạn.
- **E10, tập dự trữ chưa rà soát** (CWE-78 Python): 14/21 mục ngoài vị trí có nhãn, 0 bị gạn.
- **JS-3, I2 SecBench** (CWE-78 JS): 43/75 ứng viên của lượt hoàn tất chưa nhãn, 0 bị gạn (`independent-secbench/results/configurations.json`).
- **E7, GHSA `pip`, cả kho** (CWE-89 Python): 1 625 đơn vị chưa phân loại; vị trí đã vá vẫn bị báo ở S 6/10, B 7/11 kho.
- **E8, hai chế độ** (CWE-89 Python): 6/9 kho không nhãn; mục rà của các kho đó chưa được rà.
- **E2 Juice Shop** (CWE-89 JS): 16/25 mục ngoài vị trí có nhãn (`multi-cwe-p2b/measure.json`).
- **E4 OSSF, nhãn không độc lập với CodeQL** (CWE-79 JS): vị trí đã vá bị báo 1/41.
- **E5 GHSA, nhãn độc lập** (CWE-79 JS): vị trí đã vá bị báo C 0/60, C ∪ S 6/60 (`semgrep-xss/score.json`).
- **E6 GHSA** (CWE-918 Python): vị trí đã vá vẫn bị báo ở 1/1 vị trí được phát hiện.
- **E6 GHSA** (CWE-918 JS): vị trí đã vá vẫn bị báo ở 2/2 vị trí được phát hiện.
- **MCP, giữ lại** (CWE-918 Python, JS): 127 mục S và 18 mục Q chưa phân loại; vị trí đã vá vẫn bị báo S 3/3, Q 2/2.

**Đọc bảng theo ba bước của quy trình:**

- **Tìm thêm ca đúng (lấy hợp các công cụ):**
  - **CWE-78 Python:** ở E9, 8 ca so với CodeQL, ở 8 kho, tập độc lập. Cũng thấy ở PY-1 và I4.
  - **CWE-78 JavaScript:** 32 so với 27 vị trí ở I2; 17 so với 11 ca ở H2.
  - **CWE-89 Python:** 14 so với 11 kho ở E7.
  - Phần thêm đến từ công cụ khớp mẫu (Bandit, Semgrep, ESLint), với giá rà cao. Ở E9, P gần bằng Bandit đã gộp:
    11 so với 10 ca, 260 so với 262 mục.
  - **CWE-79 và CWE-918:** hợp các công cụ chưa tìm thêm ca nào trong hồ sơ chính.
- **Giảm mục trùng (gộp):**
  - **CWE-89 Python:** 2 709 → 1 716 (−37 %) ở E7; 343 → 306 (−11 %) trong vùng có nhãn của SVEN.
  - **CWE-78 Python:** 390 → 265 (−32 %) ở E9. Phần lớn là Bandit tự gộp: 313 → 230.
  - **CWE-22 JavaScript:** không giảm (11 → 11, 26 → 26), vì mỗi vị trí chỉ có một cảnh báo.
- **Loại cảnh báo sai dựa trên bằng chứng (thẩm định):**
  - **CWE-22 JavaScript (G6):** 84 gạn đúng, 0 nhầm. Đó là trên tập chọn theo cơ chế; tập dự trữ có 0 ca áp dụng.
  - **CWE-22 Python:** 4/43, số của giai đoạn nghiên cứu.
  - **CWE-78, lệnh hằng (G2, G4):**
    - Python: 10 mục ở E9, tức 5 vị trí ở cả hai phía trước và sau vá; 19 ở I5 (17 theo phép kiểm đã đăng ký); 71 ở
      `pairs-v1`;
    - JavaScript: 1 ở JS-8.
  - **CWE-78 JavaScript (G5):** không gạn gì ở H2.
  - **Chưa có bước gạn:** CWE-89, CWE-79, CWE-918.
- **Ô "chưa đủ dữ liệu":** cột cảnh báo sai đã xác nhận của các tập chỉ có nhãn dương hay không có nhãn (I1–I3,
  `pairs-v1` giữ lại, E10, I2, E7, E8, E2, E4, E5, E6, MCP), và cột công cụ riêng của I5. Mỗi ô chỉ ghi lý do; số đếm
  của các mục chưa có nhãn nằm ở danh sách ngay dưới bảng.
  - Cảnh báo sai đã xác nhận chỉ được ghi ở nơi có nhãn: PY-1, I4, E1, SVEN, JS-8, H2, CWE-22, và các mục bị gạn đã
    được rà (E9, I5, `pairs-v1`).
  - Mỗi số khác truy được về mục ghi ở cột bộ dữ liệu, hoặc về tệp ghi trong ô.
- **Kiểm bảng:** `artifacts/cwe78-py-eval/check_table5.py` kiểm bốn điều:
  - đủ chín cặp nhóm × ngôn ngữ;
  - mỗi hàng nêu mục nguồn, và không ô nào trống;
  - "chưa đủ dữ liệu" chỉ ở cột được phép, luôn kèm lý do;
  - mọi số chính của mọi hàng được tính lại từ tệp điểm, tệp kết quả hay nhật ký quét đã lưu, không từ văn bản của
    chương, và đều có trong hàng của chúng: 141 số ở 27 hàng (không tính hàng CWE-79 Python). Trong đó có trạng thái lượt
    chạy ở cột thiếu dữ liệu của mọi hàng.
  - Ba hàng CWE-22 Python của giai đoạn nghiên cứu được tính lại từ bản ghi nhãn và bản ghi quét của giai đoạn đó.
    Đợt B dùng nhãn khóa `experiments/wave-b/results/wave_b_labels.csv` ghép với nhãn chủ đề án đã xác minh
    (`experiments/reviews/owner-verification/wave-b.labels.json`), cùng `pair_summary.csv`. Đợt C dùng báo cáo của bộ
    đánh giá và nhãn chủ đề án (`reviews/owner-verification/evaluation/report.json`, `wave-c.labels.json`).
  - Lần chạy ngày 2026-11-20 đạt. Một bản bảng bị sửa sai thì bị bắt: 4 chỗ ở E7, E8, H2 và đợt C; 3 chỗ ở đợt B,
    đợt C và hàng gộp.

### 3.3.15. Xếp ưu tiên danh sách rà theo bằng chứng (`multi-cwe-v0.14`, thử nghiệm)

**Câu hỏi.** Sau bước gộp, giữ nguyên danh sách mục rà nhưng xếp lại theo bằng chứng đã lưu. Với cùng số mục
phải mở, người dùng có gặp lỗi thật sớm hơn không? Phạm vi gồm CWE-89 Python và CWE-78 Python.

**Phần còn lại của mục 3.3.13 đã được chốt trước:**

- SARIF và nhật ký đã lưu xác nhận lý do v0.6 giữ cả lượt cpython: Semgrep chỉ nêu tên tệp lỗi trong nội dung thông
  báo, và bỏ qua 9 tệp lớn hơn 1 MB mà không nêu tên;
- một đầu vào đối chứng hoàn tất có một mục thực sự được G2 gạn;
- `command-injection-v0.6` vẫn ở mức thử nghiệm.

**Cách xếp theo bằng chứng (`evidence-order-v1`).** Thứ tự hiện tại xếp theo mức ưu tiên (P1, P2, U, P3, P4), rồi
theo `unit_key`. `unit_key` là một mã băm, nên trong cùng một mức thứ tự gần như ngẫu nhiên. Nhóm CWE-89 để mọi mục ở
mức U, nên cả danh sách của nó là thứ tự mã băm. Thứ tự mới xét lần lượt ba tín hiệu đã lưu sẵn:

1. công cụ báo một đường dữ liệu từ nguồn tới vị trí (SARIF `codeFlows` dài ít nhất hai vị trí);
2. cảnh báo nằm trên lời gọi thực thi đã định vị;
3. số công cụ cùng báo, chỉ là tín hiệu phụ.

Cùng mức bằng chứng thì giữ thứ tự hiện tại. Thứ tự này không dùng mức nghiêm trọng, độ tin cậy hay tên luật, và không
đổi mục, mức ưu tiên, quyết định gạn hay trạng thái chạy dở. Mỗi mục ghi lý do ưu tiên của nó. API và bộ đo gọi cùng một
hàm (`app/triage/review_order.py`).

**Dữ liệu và giao thức** (`artifacts/ranking-eval/`, `PROTOCOL-RANKING.md` và bổ sung `PROTOCOL-RANKING-A1.md`):

- **Không quét lại.** Bộ đo chỉ đọc đầu ra đã lưu của bốn đợt:
  - E7, 18 kho: mọi kho của đợt, trừ mem0;
  - E8, 3 kho có nhãn: lượt rà sâu (`multi-cwe-v0.9`);
  - E9, 14 kho, và E10, 5 kho: `command-injection-v0.5`.
- **Tập phát triển:**
  - mem0;
  - hai lượt mới trên OWASP BenchmarkPython (D1 nhóm `cmdi`, E1 nhóm `sqli`) với hồ sơ hiện hành;
  - cpython, dùng để kiểm hồi quy.
- **Ca đúng** là một vị trí có nhãn. Nhãn được khớp bằng chính các hàm của script chấm đã khóa của từng đợt. Mục
  chưa xác định và mục chưa có nhãn được báo riêng, không bao giờ tính là sai.
- **Ngân sách rà:** 10 mục đầu là chỉ số chính, 30 mục đầu là phép kiểm bổ sung.
- **Đối chứng chính:**
  - CWE-89: thứ tự theo mức nghiêm trọng. Mức của Bandit, Semgrep và CodeQL được chuẩn hóa về ba mức; mỗi mục lấy mức
    cao nhất trong các cảnh báo của nó.
  - CWE-78: các mức ưu tiên hiện hành.
- **Đối chứng phụ:** độ tin cậy do công cụ gốc báo. Lý do thêm: trên tập phát triển, mức nghiêm trọng chỉ chia danh
  sách CWE-89 thành hai nhóm, và mục thứ 10 luôn rơi vào một nhóm đồng hạng.
- **Xáo mục đồng hạng:** 1000 lần, với hạt giống 0..999. Mọi thứ tự trong cùng một lần xáo dùng chung các số ngẫu
  nhiên. Với CWE-78, việc xáo chỉ diễn ra trong từng mức ưu tiên.
- **Chốt trước khi đo:**
  - tín hiệu chọn trên tập phát triển;
  - mã băm của hàm xếp;
  - tiêu chí quyết định.
- **Bổ sung A1** (đối chứng chính, độ tin cậy, xáo) được chốt sau giao thức gốc nhưng trước lần chạy đánh giá duy
  nhất (08:07:58Z, ngày 2026-11-20).
- **Điều đã biết trước khi chốt:**
  - vị trí của ca đúng theo thứ tự hiện tại, và công cụ nào tìm ra mỗi ca;
  - hai lần dò định dạng dữ liệu, trước khi chia vai trò các lượt quét, đã in trường bằng chứng của một mục ormar (E7,
    không đủ điều kiện) và mức nghiêm trọng của một cảnh báo ipython (E9). Hai lần đó không đọc nhãn nào.
- **Tiêu chí:** chỉ đề xuất tích hợp một nhóm khi có ít nhất hai kho độc lập, ở đó thứ tự bằng chứng đưa thêm ít nhất
  0,5 ca đúng (trung bình qua các lần xáo) vào 10 mục đầu so với đối chứng chính. Đồng thời, tổng trong 10 mục đầu phải
  tăng, và tổng trong 30 mục đầu không được giảm.
- **Phạm vi đánh giá:** chỉ kho có hơn 10 mục và ít nhất một mục có nhãn mới có thể đổi số ca trong 10 mục đầu.
  - CWE-89: 10/21 kho đủ điều kiện, trong đó PraisonAI và flowintel chạy dở.
  - CWE-78: 5/19 kho, đều ở E9, trong đó MetaGPT chạy dở. E10 không có kho nào: danh sách nào cũng có tối đa 9 mục.

**Kết quả** trên các kho đủ điều kiện. Mỗi ô có ba số về số ca đúng trong 10 mục đầu:

- trung bình qua 1000 lần xáo;
- trong ngoặc vuông, khoảng từ phân vị 5 tới phân vị 95 của các lần xáo;
- trong ngoặc đơn, số đếm theo đúng thứ tự giao diện hiển thị.

Cột "Mục chưa xác định / chưa có nhãn" đếm riêng các mục không tính là đúng hay sai. Cột in đậm là đối chứng chính. Bảng đủ 40 kho, với cả 30 mục đầu, nằm ở
`artifacts/ranking-eval/REPORT-RANKING-TABLES.md`.

| Nhóm | Kho | Mục | Ca đúng | Mục chưa xác định / chưa có nhãn | Hiện tại | Mức nghiêm trọng | Độ tin cậy | Bằng chứng |
|---|---|---|---|---|---|---|---|---|
| CWE-89 | PraisonAI (chạy dở) | 223 | 25 | 0 / 197 | 1,17 [0–3] (1) | **1,30 [0–3] (1)** | 1,22 [0–3] (0) | 1,23 [0–3] (0) |
| CWE-89 | wsgidav | 13 | 13 | 0 / 0 | 10,00 [10–10] (10) | **10,00 [10–10] (10)** | 10,00 [10–10] (10) | 10,00 [10–10] (10) |
| CWE-89 | DIRAC | 436 | 9 | 0 / 427 | 0,20 [0–1] (0) | **0,05 [0–1] (0)** | 0,12 [0–1] (0) | 0,05 [0–1] (0) |
| CWE-89 | doris-mcp-server | 78 | 23 | 0 / 55 | 2,92 [1–5] (4) | **3,26 [1–6] (5)** | 2,92 [1–5] (4) | 3,56 [1–6] (5) |
| CWE-89 | agno | 210 | 4 | 0 / 209 | 0,24 [0–4] (0) | **0,00 [0–0] (0)** | 0,00 [0–0] (0) | 0,00 [0–0] (0) |
| CWE-89 | geopandas | 46 | 1 | 0 / 45 | 0,21 [0–1] (0) | **0,43 [0–1] (0)** | 0,46 [0–1] (0) | 1,00 [1–1] (1) |
| CWE-89 | parsl | 18 | 2 | 0 / 14 | 1,62 [1–2] (2) | **2,00 [2–2] (2)** | 2,00 [2–2] (2) | 1,26 [0–2] (2) |
| CWE-89 | piccolo | 21 | 6 | 0 / 15 | 2,86 [1–5] (2) | **6,00 [6–6] (6)** | 2,71 [1–4] (1) | 6,00 [6–6] (6) |
| CWE-89 | django-tenants | 17 | 6 | 0 / 11 | 3,47 [2–5] (3) | **3,47 [2–5] (3)** | 3,47 [2–5] (3) | 3,47 [2–5] (3) |
| CWE-89 | flowintel (chạy dở) | 27 | 4 | 0 / 23 | 1,50 [0–3] (2) | **1,50 [0–3] (2)** | 1,50 [0–3] (2) | 1,50 [0–3] (2) |
| CWE-78 | fastmcp | 21 | 1 | 0 / 20 | **0,37 [0–1] (1)** | 1,00 [1–1] (1) | 0,47 [0–1] (1) | 1,00 [1–1] (1) |
| CWE-78 | nbgitpuller | 13 | 3 | 0 / 10 | **2,30 [1–3] (2)** | 2,30 [1–3] (2) | 2,30 [1–3] (2) | 2,30 [1–3] (2) |
| CWE-78 | intake | 12 | 1 | 0 / 11 | **0,81 [0–1] (1)** | 0,81 [0–1] (1) | 0,81 [0–1] (1) | 0,81 [0–1] (1) |
| CWE-78 | MetaGPT (chạy dở) | 29 | 1 | 0 / 28 | **1,00 [1–1] (1)** | 1,00 [1–1] (1) | 1,00 [1–1] (1) | 1,00 [1–1] (1) |
| CWE-78 | ipython | 71 | 1 | 0 / 70 | **1,00 [1–1] (1)** | 1,00 [1–1] (1) | 1,00 [1–1] (1) | 1,00 [1–1] (1) |

**CWE-89, so với mức nghiêm trọng (đối chứng chính): không đạt.**

- Thứ tự bằng chứng thêm ca ở 1 kho (geopandas: 0,43 → 1,00) và bớt ở 1 kho (parsl: 2,00 → 1,26).
- Tổng trên 21 kho: 35,09 so với 35,02 ca trong 10 mục đầu; 53,98 so với 53,18 trong 30 mục đầu.
- Theo đúng thứ tự giao diện, hai cách xếp cho cùng 36 ca trong 10 mục đầu và 58 trong 30 mục đầu.
- Kết luận: bằng chứng chưa đáng thêm vào khi đã có mức nghiêm trọng.

**CWE-89, so với thứ tự hiện tại: có cải thiện.**

- Thứ tự bằng chứng thêm ca ở 3 kho (doris-mcp-server, geopandas, piccolo) và không bớt ở kho nào.
- Tổng: 35,09 so với 31,20 ca trong 10 mục đầu, 53,98 so với 52,19 trong 30 mục đầu.
- Theo giao thức, đây là cải thiện so với giao diện hiện tại, không phải bằng chứng cho việc tích hợp.
- Riêng mức nghiêm trọng, so với thứ tự hiện tại, đạt 35,02 so với 31,20.

**Mức dao động và độ nhạy của ngưỡng** (bổ sung mô tả sau lần chạy, `paired-addendum.json`; không đổi kết luận đã chốt):

- **So từng lần xáo:** với CWE-89, tổng số ca của thứ tự bằng chứng trừ của mức nghiêm trọng, trong 10 mục đầu:
  - lớn hơn 0 ở 38,1 % số lần xáo;
  - bằng 0 ở 30,6 %;
  - nhỏ hơn 0 ở 31,3 %;
  - khoảng phân vị 5–95 là −2 tới 2.

  So với thứ tự hiện tại thì hiệu số này lớn hơn 0 ở 93,4 % số lần xáo.
- **Ngưỡng 0,5 ca quyết định kết luận CWE-89:**
  - Nếu chỉ đòi tăng bất kỳ, 2 kho tăng (doris-mcp-server +0,30, geopandas +0,57) và cả hai tổng đều tăng, nên tiêu chí
    sẽ đạt.
  - Theo đúng thứ tự giao diện hiển thị thì không: 36 so với 36 ca trong 10 mục đầu.
- **Giới hạn của phép so với mức nghiêm trọng:** với CWE-89, cả tín hiệu "lời gọi đã định vị" lẫn mức nghiêm trọng phần
  lớn tách cùng một ranh giới: cảnh báo Semgrep trên lời gọi và cảnh báo Bandit ở câu dựng chuỗi. "Bằng chứng ngang mức
  nghiêm trọng" vì vậy một phần là ảnh hưởng của việc công cụ nào báo.

**CWE-78, so với các mức ưu tiên hiện hành (đối chứng chính): không đạt.**

- Thứ tự bằng chứng thêm ca ở 1 kho (fastmcp: 0,37 → 1,00) và không bớt ở kho nào.
- Tổng: 19,11 so với 18,48 ca trong 10 mục đầu, 20 so với 20 trong 30 mục đầu.
- Các mức P1, P2 vốn đã dựa trên đường dữ liệu, nên tín hiệu mới ít thứ để đổi.
- 8 mục có nhãn chỉ Bandit báo, ở 6 kho, gần như không đổi chỗ: vị trí trung bình 5,0 thành 4,8.

**Ca chỉ một công cụ thấy, nhất là ca chỉ Bandit thấy (CWE-89).**

- Có 16 mục có nhãn chỉ Bandit báo, ở 6 kho. Thứ tự bằng chứng đẩy 15/16 mục xuống so với thứ tự hiện tại; vị trí
  trung bình đổi từ 143,2 thành 159,3.
  - Lý do: các cảnh báo B608 này nằm ở câu dựng chuỗi SQL, không gắn được với một lời gọi `execute`.
  - Ví dụ: ca của agno từ vị trí 105 xuống 170.
  - Thứ tự theo mức nghiêm trọng cũng đẩy nhóm này xuống như vậy.
  - Đây là nhóm ca mà chế độ rà sâu được thêm vào để tìm (mục 3.3.10).
- Trên tất cả 47 mục có nhãn chỉ một công cụ báo, 33 mục bị đẩy xuống so với thứ tự hiện tại.

**Ca bị đẩy xuống so với đối chứng chính.**

- PraisonAI có 9 ca chỉ Semgrep thấy (vị trí trung bình khoảng 93 thành khoảng 157); số ca trong 10 mục đầu gần như
  không đổi.
- wsgidav có 5 ca rời 10 mục đầu, nhưng vì cả 13 mục của kho đều đúng nên số ca trong 10 mục đầu vẫn là 10.
- Ngoài ra: doris-mcp-server 3 ca, parsl 2 ca, piccolo 6 ca. Ở piccolo, mỗi ca chỉ lùi khoảng một vị trí.

**Đồng hạng ở ranh giới 10.**

- Với thứ tự theo mức nghiêm trọng, mục thứ 10 nằm trong một nhóm đồng hạng ở cả 10 kho CWE-89 đủ điều kiện, nên kết
  quả của nó phụ thuộc nhiều vào cách phá đồng hạng.
- Thứ tự bằng chứng cũng có nhóm đồng hạng vắt qua ranh giới ở cả 10 kho.
- Ở ranh giới 30, cả ba thứ tự có nhóm đồng hạng vắt qua ranh giới ở 5/10 kho CWE-89; 5 kho còn lại có không quá 30
  mục. Với CWE-78, chỉ ipython (71 mục) có.

**Đầu–cuối** (`e2e_check.py`, `e2e-check.json`). Hai lượt quét thật trên cùng commit OWASP BenchmarkPython (dữ liệu
phát triển), một bằng `multi-cwe-v0.14`, một bằng `multi-cwe-v0.13`:

- cho cùng 171 mục, cùng mức, cùng quyết định gạn, cùng trạng thái và bước chạy;
- thứ tự mặc định của v0.14 trùng thứ tự `order=evidence` của v0.13;
- mọi mục có vị trí và lý do, và các trang 7 mục ghép lại đúng cả danh sách;
- 44 mục rà của CWE-89 và CWE-78 truy được về đúng các kết quả SARIF của chúng.

Trên lượt cpython đã lưu (618 mục), thứ tự bằng chứng qua API trùng thứ tự bộ đo tính, và các trang 100 mục không chồng
nhau.

**Thứ tự theo mức nghiêm trọng có nên vào giao diện không.** So với thứ tự hiện tại, theo cùng tiêu chí, chỉ 1/10 kho
CWE-89 đủ điều kiện (piccolo) tăng từ 0,5 ca trở lên trong 10 mục đầu, và agno mất ca chỉ Bandit thấy. Thứ tự này vì
vậy không được đưa vào giao diện làm lựa chọn sắp xếp (kế hoạch, mục 37.3). Quyết định phụ thuộc ngưỡng 0,5 ca: nếu
chỉ đòi tăng bất kỳ thì 5 kho tăng, 2 kho giảm, và tiêu chí sẽ đạt.

**Trả lời câu hỏi.** Thứ tự mới có giúp người dùng gặp lỗi thật sớm hơn với cùng số mục phải mở không?

- **CWE-89, so với danh sách hiện tại: có.**
  - Trong 10 mục đầu, thêm ca đúng ở 3 kho và không kho nào giảm. Tổng trung bình là 35,09 so với 31,20 ca, và hiệu
    số dương ở 93,4 % số lần xáo.
  - Trong 30 mục đầu, tổng không giảm.
  - Đây là tiêu chí ban đầu của yêu cầu (so với thứ tự hiện tại), và nó đạt.
- **CWE-89, so với xếp theo mức nghiêm trọng: không hơn.** Mức nghiêm trọng cho cùng lợi ích, nên bằng chứng chưa đáng
  thêm vào.
- **CWE-78: chưa.** Chỉ 1 kho tăng so với các mức ưu tiên hiện hành, chưa đủ hai kho. Với CWE-78, nó không đạt tiêu chí
  ngay cả khi so với thứ tự hiện tại.

**Kết luận.** Theo tiêu chí bổ sung đã chốt trước khi đo (đối chứng chính của CWE-89 là mức nghiêm trọng), thứ tự bằng
chứng chỉ vượt thứ tự hiện tại. Vì vậy:

- kết quả được ghi là cải thiện so với giao diện hiện tại, và `multi-cwe-v0.14` giữ ở mức thử nghiệm;
- thứ tự này đẩy xuống đúng nhóm ca chỉ Bandit thấy;
- chế độ quét thường và rà sâu (`multi-cwe-v0.12`, `multi-cwe-v0.13`) không đổi.

**Giới hạn.**

- Nhãn do trợ lý AI gán (E7–E10).
- Chỉ 10 + 5 kho đủ điều kiện.
- "Ca đúng" tính theo vị trí, nên PraisonAI (25 ca) và doris-mcp-server (23 ca) chiếm phần lớn tổng.
- Mục chưa có nhãn chưa được rà, nên chưa biết thứ tự nào đưa ít cảnh báo sai lên đầu hơn.

**Kiểm chứng tự động:**

- `check_ranking.py` tính lại mọi số của mục này từ `score-ranking.json` và kiểm từng số có mặt trong văn bản.
- Kiểm thử backend kiểm ba điều:
  - hồ sơ v0.14 chỉ khác v0.13 ở thứ tự;
  - mỗi mục truy được về đúng các kết quả của nó trong SARIF xuất ra;
  - các trang không chồng nhau.

### 3.3.16. Giảm khối lượng rà sâu CWE-89 Python: phạm vi tệp và gộp cùng điểm (`multi-cwe-v0.15`–`v0.17`)

**Câu hỏi.** Chế độ rà sâu (`multi-cwe-v0.13`) thêm Bandit và tìm được những ca SQL đi qua hàm bọc mà CodeQL và Semgrep
bỏ sót (mục 3.3.10, 3.3.11). Cái giá là nhiều mục phải rà. Có giảm được phần đó mà vẫn giữ các ca đúng không? Đối
chứng là `multi-cwe-v0.13`; mọi số đo đều theo từng kho. Hiện vật ở `artifacts/cwe89-deep-eval/`.

**Bước 1: phạm vi tệp.**

- **Sai lệch D1 của mục 3.3.10 vẫn còn ở v0.12 và v0.13:**
  - trong hồ sơ ghép, pass Semgrep của CWE-89 đọc thư mục mà thành viên CWE-78 đã chọn tệp (cả `tests/`);
  - chạy riêng, nó theo tập chọn mặc định hay `.semgrepignore` của mã nguồn;
  - một phép kiểm bằng công cụ thật trên cây tổng hợp cho thấy hai cách chạy đọc khác tệp.
- **Quy tắc, chốt trước khi tính và trước khi sửa:**
  - *Tệp công cụ đọc:* thành viên CWE-89 khai báo và tự áp cùng lựa chọn của thành viên chính, nên hai cách chạy đọc
    cùng tệp. Lựa chọn này chỉ bỏ `node_modules/`, và chỉ Semgrep tuân theo; Bandit và CodeQL vẫn đọc cả cây (S1). Trên
    dữ liệu đã lưu, không có mục rà nào ở `node_modules/` (3 051 đơn vị phát triển, 1 489 đơn vị tập kiểm).
  - *Danh sách rà:* mục ở mã kiểm thử, của cả ba công cụ và ở cả hai chế độ, có trạng thái mới "ngoài phạm vi rà". Mục
    đó được lưu, truy được về SARIF, liệt kê theo tệp trong báo cáo, và không phải là "đã gạn".
- **Tính lại trên đầu ra đã lưu của 24 snapshot (E7, E8):**

| Cấu hình | Quét thường | Rà sâu | Rà sâu − thường |
|---|---|---|---|
| v0.13 | 1 316 | 2 391 | 1 075 |
| chỉ đổi phạm vi Semgrep | 752 | 1 858 | 1 106 |
| phạm vi chung (v0.15, v0.16) | 752 | 1 671 | 919 |

Theo kho (dữ liệu phát triển, tính lại từ đầu ra đã lưu; `REPORT-TABLES.md`):

| Kho | v0.13 thường / rà sâu | phạm vi chung (v0.15 / v0.16) | v0.17 rà sâu |
|---|---|---|---|
| E7/mem0ai/mem0 | 30 / 42 | 30 / 42 | 42 |
| E7/MervinPraison/PraisonAI | 190 / 223 | 178 / 209 | 206 |
| E7/mar10/wsgidav | 13 / 13 | 13 / 13 | 13 |
| E7/DIRACGrid/DIRAC | 10 / 436 | 10 / 406 | 405 |
| E7/apache/doris-mcp-server | 65 / 78 | 65 / 78 | 78 |
| E7/agno-agi/agno | 129 / 210 | 123 / 196 | 196 |
| E7/rucio/rucio | 588 / 598 | 145 / 155 | 147 |
| E7/scitokens/scitokens | 5 / 5 | 5 / 5 | 5 |
| E7/collerek/ormar | 8 / 8 | 7 / 7 | 7 |
| E7/geopandas/geopandas | 24 / 46 | 1 / 2 | 2 |
| E7/Parsl/parsl | 7 / 18 | 2 / 13 | 11 |
| E7/pyload/pyload | 4 / 4 | 4 / 4 | 4 |
| E7/BerriAI/litellm | 0 / 6 | 0 / 6 | 6 |
| E7/piccolo-orm/piccolo | 7 / 21 | 7 / 15 | 15 |
| E7/blue-yonder/postgraas_server | 8 / 8 | 8 / 8 | 8 |
| E8/django-tenants/django-tenants | 17 / 17 | 7 / 7 | 7 |
| E8/flowintel/flowintel | 27 / 27 | 27 / 27 | 27 |
| E8/frappe/erpnext | 0 / 289 | 0 / 276 | 276 |
| E8/simonw/datasette | 88 / 148 | 57 / 109 | 108 |
| E8/healthchecks/healthchecks | 0 / 0 | 0 / 0 | 0 |
| E8/getredash/redash | 12 / 30 | 11 / 16 | 16 |
| E8/coleifer/peewee | 31 / 58 | 8 / 13 | 13 |
| E8/simonw/sqlite-utils | 49 / 72 | 44 / 62 | 61 |
| E8/kayak/pypika | 4 / 34 | 0 / 2 | 2 |
| **Tổng** | 1316 / 2391 | 752 / 1671 | 1655 |

- **Nhận xét:**
  - Chỉ đổi Semgrep thì 31 cảnh báo Bandit ở tệp kiểm thử mất chỗ gộp và thành mục rà mới, nên phần rà sâu thêm tăng.
  - Phạm vi chung bỏ 720 mục rà sâu, đều nằm trọn trong tệp kiểm thử, không tách mục nào.
  - Không vị trí có nhãn nào nằm ngoài phạm vi.
- **Nghiệm thu qua API thật trên một kho ngoài mọi nguồn advisory (alembic):**
  - v0.15 cho 6 mục ngoài phạm vi, v0.16 cho 17;
  - mọi mục ngoài phạm vi là mã kiểm thử, và báo cáo cùng giao diện nêu đúng các tệp đó (Playwright, toàn stack);
  - v0.16 giữ nguyên mục của v0.13.

**Bước 2: vì sao Bandit tạo thêm việc rà.**

- **Quần thể:** 919 mục chỉ có khi rà sâu dưới phạm vi chung, ở 16 kho; DIRAC 396 và erpnext 276. Mọi mục chỉ có một
  cảnh báo B608, và 905 mục không nằm trong lời gọi thực thi đã định vị.
- **Mẫu phân tầng:** tối đa 6 mục mỗi kho, 85 mục, cộng 18 mục trúng vị trí có nhãn. Nhãn theo trọng số kho:

| | Lỗi thật | Cảnh báo sai | Chưa xác định | Trùng mục đã có |
|---|---|---|---|---|
| 16 kho | 11,5 % | 35,4 % | 53,1 % | 12,5 % |
| bỏ DIRAC và erpnext | 13,1 % | 33,3 % | 53,6 % | 14,3 % |

- **Nguyên nhân chính** (tỷ lệ lớn nhất, ≥ 3 kho, không đổi hạng khi bỏ DIRAC hay erpnext):
  - tên bảng, cột hay schema lấy từ cấu hình được nội suy vào văn bản SQL, trong khi giá trị đã tham số hóa: 25,6 %, 6
    kho;
  - đọc mã không xác định được đó là lỗi, nên mục được giữ.
- **Cảnh báo sai** chia ra sáu cơ chế (thoát chuỗi bằng hàm của dự án, tên định danh của mã, hằng, chuỗi không phải
  SQL, số…), không cơ chế nào trội.
- **Gộp sót là phần nhỏ:**
  - 919 mục chỉ đi vào 892 lời gọi khác nhau;
  - phần trùng một mục đã có là 12,5 %.
- **Mọi ca đúng chỉ Bandit thấy** đều đi qua hàm bọc hay lời gọi thư viện khác tên `execute`. Một quy tắc "không có lời
  gọi DB-API thì gạn" sẽ làm mất chúng.

**Bước 3: thay đổi thử.**

- **Không nhánh nào của bước 3 khớp nguyên văn:** nguyên nhân chính không gộp được và cũng không gạn được.
- **Thay đổi chọn là phép gộp cùng điểm** (`sql-call-site-v3`, `multi-cwe-v0.17`): cảnh báo B608 mà phép gộp v2 để
  riêng vào mục duy nhất của CodeQL hay Semgrep ở cùng điểm:
  - cùng biểu thức, không có lời gọi đã định vị: `pd.read_sql_query`, `conn.fetch` của asyncpg, `execute` của Alembic;
  - hoặc lời gọi duy nhất mà câu SQL đi tới.
- **Tính chất:**
  - không gạn gì, nên không thể làm mất ca đúng;
  - mục giữ khóa cũ;
  - mỗi cảnh báo ghi nó được nối vào đâu, hay vì sao không.
- **Trên dữ liệu phát triển:**
  - 16 liên kết, cả 16 đọc lại là đúng;
  - giảm ở 6 kho: rucio −8, PraisonAI −3, parsl −2, DIRAC −1, datasette −1, sqlite-utils −1.
- **Ứng viên gạn chỉ đo trên dữ liệu phát triển** ("giá trị chứng minh không phải dữ liệu": 141 mục, đúng 7/7 trên mẫu)
  không được đưa vào sản phẩm: 130/141 mục của nó là DIRAC và erpnext, và phần cài đặt thử chưa đủ chặt để làm bằng
  chứng gạn.

**Bước 4: nghiệm thu trên tập kiểm độc lập.**

- **Giao thức** chốt trước khi mở bản vá nào, gồm thay đổi, tiêu chí, cách chọn và cách chấm.
- **Nguồn:** bản ghi NVD có CWE-89 và tham chiếu commit, ở kho chưa từng dùng. Nguồn GHSA đã cạn ở hai đợt trước.
- **Tập kiểm:** 7 kho Python, 33 vị trí có nhãn gán từ bản vá. Mỗi kho quét một lần với bốn hồ sơ.

| Hồ sơ | Mục rà (7 kho) | Vị trí phát hiện |
|---|---|---|
| v0.13 rà sâu | 300 | 28/33 |
| v0.15 quét thường, phạm vi | 148 | 2/33 |
| v0.16 rà sâu, phạm vi | 293 (7 ngoài phạm vi) | 28/33 |
| v0.17 rà sâu, phạm vi + gộp | 288 | 28/33 |

Theo kho (`heldout/REPORT-HELDOUT-TABLES.md`, `heldout/audit-heldout.json`):

| Kho | Vị trí | v0.13 rà sâu | v0.15 thường | v0.16 rà sâu (ngoài phạm vi) | v0.17 rà sâu | Vị trí phát hiện v0.15 / v0.16 / v0.17 | B608 của v0.17 không nối, lý do chính | Thiếu dữ liệu |
|---|---|---|---|---|---|---|---|---|
| frappe/hrms | 6 | 20 | 0 | 18 (2) | 18 | 0 / 5 / 5 | 18/20 không có cảnh báo cùng điểm | chỉ bước JavaScript |
| kovidgoyal/calibre | 3 | 179 | 79 | 174 (5) | 169 | 0 / 0 / 0 | 5 nối; 36/62 không có cảnh báo cùng điểm | bộ định vị lời gọi Python, Semgrep JavaScript |
| netease-youdao/QAnything | 5 | 13 | 2 | 13 (0) | 13 | 0 / 5 / 5 | 11/11 không có cảnh báo cùng điểm | — |
| gmarczynski/odoo-web-progress | 1 | 1 | 1 | 1 (0) | 1 | 1 / 1 / 1 | không có B608 riêng | — |
| kbase/metrics | 1 | 52 | 52 | 52 (0) | 52 | 1 / 1 / 1 | không có B608 riêng | — |
| CompassionCH/compassion-switzerland | 1 | 14 | 11 | 14 (0) | 14 | 0 / 0 / 0 | 3/3 không có cảnh báo cùng điểm | bộ định vị Python, Bandit (5 tệp, không tệp có nhãn), JavaScript |
| boxug/trape | 16 | 21 | 3 | 21 (0) | 21 | 0 / 16 / 16 | 18/18 không là đối số, cũng không là phép gán cho một tên | bộ định vị Python, Bandit (1 tệp, không tệp có nhãn) |
| **Tổng** | 33 | 300 | 148 | 293 (7) | 288 | 2 / 28 / 28 | | |

- **Phép gộp (v0.17):**
  - chỉ giảm ở 1 kho (calibre −5, 5 liên kết đều đúng);
  - không mất vị trí nào; bảo toàn đạt ở cả 7 kho;
  - tiêu chí đòi ít nhất 2 kho, nên **v0.17 giữ ở mức thử nghiệm**.
  - Kết quả khớp bước 2: phần lớn mục chỉ có khi rà sâu là phát hiện riêng, không có cảnh báo nào khác cùng điểm để gộp.
- **Phạm vi tệp (v0.15, v0.16):**
  - bỏ 7 mục rà sâu ở 2 kho độc lập (hrms 2, calibre 5). Lưu ý: hrms dựng trên Frappe như kho phát triển erpnext; tệp bị bỏ ở hrms là
    `test_salary_slip.py`, khớp nhánh chung `test_*.py` của quy tắc;
  - mọi vị trí có nhãn nằm trong phạm vi;
  - đủ điều kiện làm phiên bản kế tiếp của hai chế độ.
- **Bandit ở rà sâu:**
  - quét thường chỉ thấy 2/33 vị trí;
  - Bandit là công cụ duy nhất thấy 26 vị trí, ở 3/7 kho (hrms, QAnything, trape), đều qua hàm bọc hay lời gọi thư viện
    khác tên `execute`;
  - cái giá là 145 mục rà thêm trên 7 kho.

**Kết luận của mục.**

- Phần lớn việc rà sâu thêm không đến từ gộp sót, cũng không đến từ một kiểu cảnh báo sai lặp lại. Nó đến từ những câu
  SQL dựng bằng tên bảng hay cột lấy từ cấu hình, mà đọc mã không phân xử được. Phần đó được giữ.
- Hai việc làm được mà không mất ca:
  - đưa mã kiểm thử ra khỏi danh sách rà, đồng thời cho người dùng thấy những tệp nào nằm ngoài;
  - gộp cảnh báo cùng điểm.
- Chỉ việc thứ nhất giảm được việc ở hơn một kho của tập kiểm.

### 3.3.17. CWE-79 JavaScript/TypeScript: luật ghép HTML không thoát, đo trên tập kiểm mới

**Câu hỏi.** Có cải thiện được phát hiện CWE-79 trên nhiều dự án thật mà vẫn giới hạn rõ khối lượng rà phát sinh không?

- **Dữ liệu phát triển:** kết quả đã lưu của tập E5 (60 ca GHSA, mục 3.3.4), không quét lại bằng CodeQL hay Semgrep.
- **Hiện vật và số liệu đầy đủ:** `artifacts/cwe79-eval/xss-mechanism/` và kế hoạch mục 39.

**Cơ chế chọn.** Đọc bản vá của 49 ca CodeQL và Semgrep cùng bỏ sót:

| Nhóm | Ca | Cơ chế |
|---|---|---|
| S | 17, ở 17 dự án | Chuỗi HTML dựng bằng template literal hay `+`, chèn một giá trị không thoát |
| E | 11 | Hàm thoát hay bộ làm sạch thiếu sót |
| O | 8 | Không phải điểm ghi HTML |
| T | 5 | Khuôn mẫu, widget |
| U | 4 | URL `javascript:` |
| J | 4 | JSON trong `<script>` |

- **Nhóm S lặp lại nhiều nhất.** Ở 14/17 ca, chuỗi được trả về hay đệm, không tới điểm ghi nào hai công cụ mô hình hóa.
- **Điểm thiếu vì vậy nằm ở thao tác ghi HTML:** dựng chuỗi HTML chưa được coi là điểm ghi. Cách phân biệt luồng an toàn
  là hàm thoát bao quanh chỗ chèn.
- **Nhóm cảnh báo Semgrep tạo nhiều mục rà:** hai luật jQuery (`jquery-insecure-selector`, `prohibit-jquery-html`)
  chiếm 83 % mục và tập trung ở vài kho.

**Thay đổi thử.** Tám luật Semgrep báo chỗ chèn `${X}` hay `S + X` vào chuỗi có thẻ HTML, hoặc vào giá trị thuộc tính
đang mở.

- **Không báo khi X là:** chuỗi hằng, số, `.length`, hoặc lời gọi có tên chỉ việc thoát.
- **Trên dữ liệu phát triển:**
  - 15 ca đúng thêm so với CodeQL, trong đó 11 ca cả hai công cụ bỏ sót;
  - mỗi ca thêm tốn khoảng 338 mục rà;
  - thu hẹp theo bối cảnh cú pháp, phạm vi tệp hay tên giá trị đều không đưa chi phí về gần trần.

**Giao thức và tập kiểm.** Giao thức chốt trước khi dựng tập (05:01:59Z), với luật, cách tính ca trúng, ngưỡng và dự
báo.

- **Tiêu chí:** G ≥ 3 ca thêm so với CodeQL, và ≤ 20 mục rà thêm mỗi ca thêm (trần của tập E5, giữ nguyên).
- **Tập kiểm:** 46 advisory GHSA npm mới, ở 46 kho chưa từng được đo. Đã loại 22 ứng viên thuộc kho các đợt khác đã
  đo; 71 ứng viên để dự trữ.
- **Cách chạy:** mỗi snapshot chạy một lần với CodeQL (C), Semgrep upstream (S) và luật mới (R).
- **Cách tính trúng:** xét tay 84 vị trí trên gói không ghi công cụ.

| | C | S | R | C∪S | C+R | C∪S∪R |
|---|---|---|---|---|---|---|
| Ca phát hiện (46) | 0 | 5 | 12 | 5 | 12 | 17 |
| Mục rà (commit trước vá) | 92 | 1 632 | 2 696 | 1 688 | 2 770 | 4 233 |

Theo kho, các ca có phát hiện (✓; bảng đủ 46 kho ở kế hoạch mục 39.4):

| Kho | S | R | Mục R thêm | | Kho | S | R | Mục R thêm |
|---|---|---|---|---|---|---|---|---|
| grapesjs | · | ✓ | 192 | | gifplayer | · | ✓ | 5 |
| mathlive | · | ✓ | 174 | | mailparser | · | ✓ | 4 |
| md-editor-v3 | · | ✓ | 111 | | smoothie | · | ✓ | 3 |
| unhead | · | ✓ | 36 | | domino | · | ✓ | 3 |
| c3 | · | ✓ | 13 | | solid | · | ✓ | 3 |
| serve-index | · | ✓ | 9 | | jQuery-Autocomplete | · | ✓ | 2 |
| webiny | ✓ | · | 123 | | outerbase | ✓ | · | 9 |
| vendure | ✓ | · | 87 | | liljs | ✓ | · | 0 |
| cloudcmd | ✓ | · | 13 | | | | | |

- **Vượt cấu hình sản phẩm hiện tại:** 12 ca (C+R so với C), ở 12 kho độc lập.
  - Cả 12 ca là ca mà CodeQL và Semgrep chạy riêng đều bỏ sót.
  - 11 ca đúng cơ chế S; 1 ca (domino) trúng tình cờ ở một phép so sánh thẻ. Không tính ca đó thì G = 11, khoảng 243
    mục mỗi ca.
  - CodeQL không có vị trí trúng nào: 0/46 ca, trong đó 1 ca thiếu dữ liệu. Vì vậy không có ca đúng nào để giữ.
- **Mã đã vá vẫn bị báo:** ở 7/12 ca R tìm thêm, R vẫn báo dòng tương ứng của bản vá. R chỉ nhận ra lời gọi thoát
  nằm ngay tại chỗ chèn, không nhận ra biến đã thoát (`${safeUrl}`), lời thoát lồng trong lời gọi khác, hay việc làm sạch
  ở dòng trước.
- **Chi phí:** (2 770 − 92) / 12 ≈ **223** mục rà thêm mỗi ca thêm, gấp hơn 10 lần trần.
  - Trung vị 16 mục mỗi kho.
  - Bỏ ba kho lớn nhất thì vẫn khoảng 146 mục mỗi ca.
- **C∪S:** 5 ca thêm, 319 mục mỗi ca. Hai tập ca của S và R không giao nhau.
- **Thiếu dữ liệu:** 3 ca (lỗi phân tích ở tệp có nhãn, hoặc tệp không được trích xuất), không thuộc các ca được phát
  hiện.

**Kết luận của mục.**

- Cơ chế S lặp lại trên dữ liệu chưa từng dùng, nhưng chi phí không đạt, nên luật **không được tích hợp** và giữ ở mức
  thử nghiệm.
- **Điểm nghẽn:**
  - luật ở điểm ghi không phân biệt được giá trị tin cậy với giá trị không tin cậy;
  - luật cũng không phân biệt được luồng đã xử lý an toàn, vì mã đã vá vẫn bị báo ở 7/12 ca.
  - Các vị trí bị xét sai phần lớn là tiền tố lớp CSS và mã định danh.
  - Phân biệt bằng tên hàm thoát còn đoán sai: `Entity.encode` thiếu sót ở cloudcmd.
- **Bước kế tiếp cần mô hình nguồn,** chẳng hạn đầu vào thư viện tới chuỗi HTML được trả về. Ngoài ra, 19/49 ca bỏ sót ở
  dữ liệu phát triển (E, O) nằm ngoài tầm của mọi luật ở điểm ghi.

### 3.3.18. CWE-78 Python: thẩm định theo từng lý do báo và quy tắc G8, đo trên tập kiểm mới

**Câu hỏi.** Pipeline có vừa phát hiện thêm lỗi thật, vừa có ít cảnh báo sai đã xác nhận hơn CodeQL chạy riêng trên cùng
dữ liệu không? Thiết kế, sơ đồ luồng và đối chiếu với đề cương ở kế hoạch mục 40; hiện vật ở `artifacts/cwe78-redesign/`.

**Thay đổi thử** (`command-injection-v0.7`, chỉ khác `v0.6` ở khối thẩm định Python):

- **Thẩm định theo từng lý do:**
  - mỗi cảnh báo của một mục là một lý do, có trạng thái riêng trong sổ lý do;
  - mục chỉ rời danh sách rà khi mọi lý do đã bị bác bỏ;
  - chứng minh lệnh hằng gặp một luồng chưa bị bác bỏ thì được tính là mâu thuẫn, và mục được giữ.
- **Quy tắc G8:** danh sách đối số của lời gọi `subprocess` gồm toàn chuỗi hằng hay `sys.executable`. Hai nguồn phải cùng
  xác nhận: chứng minh của hệ thống, và hai luật bằng chứng Semgrep xét từng phần tử.
- **Vì sao chọn cơ chế này:** trên dữ liệu phát triển (đầu ra đã lưu của E9, E10), đây là dạng cảnh báo sai lặp lại ở
  nhiều kho nhất: 15 mục ở 8 kho, trong mẫu 110 mục rà.

**Giao thức và tập kiểm.**

- **Chốt trước:** giao thức chốt lúc 05:23:32Z ngày 23/11, trước khi tải nguồn ca. Script chấm và bản dựng được băm trước
  lượt chạy đầu.
- **Tập kiểm:** 11 ca ở 11 kho chưa từng đo, chọn từ bản ghi NVD CWE-78/77 có commit GitHub. Danh sách 200 kho đã được xét
  hết.
- **Cấu hình so sánh:** cùng commit, cùng phạm vi tệp, cùng đơn vị đếm:
  - CodeQL (C), Semgrep (S) và Bandit (B) chạy riêng;
  - hợp C∪S∪B;
  - pipeline hiện tại `command-injection-v0.5` (P_cur);
  - pipeline mới `v0.7` (P_new).
- **Nhãn cảnh báo sai:** 122 mục, do hai tác tử AI độc lập gán trên gói không ghi công cụ.
  - Tập được gán nhãn gồm mọi mục CodeQL, mọi mục bị gạn, mọi mục trúng vị trí, và tối đa 10 mục mẫu mỗi kho.

| Cấu hình | Ca đúng (11) | Cảnh báo sai đã xác nhận | Mục chưa phân xử | Tổng mục rà | Sai đã xác nhận / ca đúng |
|---|---|---|---|---|---|
| CodeQL | 2 | 0 | 2 | 8 | 0 |
| Semgrep | 1 | ≥ 1 | 18 | 27 | 1,0 |
| Bandit | 8 | ≥ 67 | 172 | 270 | 8,4 |
| C∪S∪B, P_cur | 8 | ≥ 67 | 172 | 270 | 8,4 |
| P_new | 8 | ≥ 33 | 172 | 236 | 4,1 |

- **Phát hiện:** P_new giữ đủ 2 ca của CodeQL và tìm thêm 6 ca ở 6 kho.
  - 5 ca chỉ nhờ Bandit (iTunesRPC-Remastered, backintime, setroubleshoot, canto-curses, bcfg2); 1 ca nhờ Bandit và Semgrep
    (Discord-Recon).
  - Không ca nào vượt hợp các công cụ: P_new phát hiện đúng những ca Bandit chạy riêng phát hiện.
  - Ba ca mọi công cụ bỏ sót: `asyncio.create_subprocess_shell`, `pexpect.spawn`, và một bộ chạy chung không nối được với
    nơi gọi.
- **Gộp:** 411 cảnh báo thành 270 mục (−141), như nhau ở hai pipeline.
- **Thẩm định:**
  - P_cur gạn 0 mục, vì 4 lượt chạy dở và không mục nào thỏa G2;
  - P_new gạn 34 mục ở 6 kho (G8 31, G2 3), đều có nhãn sai;
  - không mục nào bị gạn trúng vị trí có nhãn.
- **Cảnh báo sai đã xác nhận:** 34 mục sai bị gạn; danh sách rà 270 → 236 mục (−13 %). Cặp cận dưới 67 và 33 không đọc là giảm một nửa: 34 mục bị gạn đều có nhãn, nhưng chỉ 88/236 mục còn lại trong danh sách rà của P_new được gán nhãn.
- **Sổ lý do:** Trên tập này, sổ lý do không đổi quyết định nào so với cách gạn cũ cộng G8: không lý do nào ở trạng thái mâu thuẫn, không luồng dữ liệu nào bị bác bỏ, và 34 mục bị gạn chỉ có lý do bắt mẫu. Nhánh giữ mục khi mâu thuẫn hay khi một luồng còn mở mới chỉ được kiểm trong kiểm thử và đối chứng tổng hợp.
- **Tách các thay đổi:**
  - 23/31 mục G8 gạn nằm ở lượt chạy dở. Chúng chỉ được xét nhờ phạm vi theo từng mục có từ `v0.6`;
  - 30/31 mục G8 gạn cần giả định A1 (môi trường chạy tin cậy) để trả lời lý do "chương trình tìm qua `PATH`" của
    Bandit B607. Bỏ A1 thì G8 chỉ giảm cảnh báo sai ở 1 kho.

**Kết luận của mục.**

- **Không đạt đồng thời hai mục tiêu:** pipeline mới tìm thêm ca đúng, nhưng có ít nhất 33 cảnh báo sai đã xác nhận, so
  với 0 của CodeQL.
- **Không có dư địa so với CodeQL:** trong phạm vi đã gán nhãn, CodeQL không có cảnh báo sai nào, nên phép đo không thể
  chứng minh giảm thêm so với nó.
- **Cái giá của 6 ca thêm:** 236 mục rà cho 8 ca, so với 8 mục cho 2 ca của CodeQL.
- **Ba điều kiện áp dụng đã chốt đều đạt:**
  - không mất ca nào;
  - không mục bị gạn nào là lỗi thật;
  - giảm cảnh báo sai ở 6 kho.
- **Nhưng ba điều kiện đó đo G8 và phạm vi chạy dở,** không đo riêng sổ lý do.
- **Đề xuất cho nhóm lỗi tiếp theo:** dùng lại sổ lý do, cách xử lý mâu thuẫn và thiếu dữ liệu, và cách truy về SARIF, kèm
  điều kiện bác bỏ riêng cho nhóm đó.
- **`command-injection-v0.7` giữ ở mức thử nghiệm,** vì lợi ích của G8 gần như hoàn toàn dựa vào A1.
- **Giới hạn:**
  - 11 ca;
  - nhãn do AI gán;
  - số sai của pipeline là cận dưới;
  - mức giấu thông tin của người gán nhãn dựa trên lời tự khai (`heldout/DEVIATIONS.md`).

### 3.3.19. CWE-22 Python: sổ lý do cho thẩm định có bằng chứng (`path-traversal-v0.4`, thử nghiệm)

**Câu hỏi.**

- Người rà có truy được vì sao từng cảnh báo CodeQL được giữ hay bị gạn không?
- Bước thẩm định gạn được bao nhiêu cảnh báo sai mà vẫn giữ các ca đúng đã biết?

Hiện vật ở `artifacts/cwe22-ledger/`; thiết kế ở kế hoạch mục 41.

**Thay đổi thử.**

- `path-traversal-v0.4` dùng đúng cấu hình, pack và hai truy vấn của `v0.2`.
- Hồ sơ thêm sổ lý do theo cách của CWE-78:
  - mỗi cảnh báo của truy vấn gốc ghi các luồng của nó, mỗi luồng là một cặp (sink, nguồn);
  - một luồng bị bác bỏ khi truy vấn có bằng chứng an toàn không còn báo nó;
  - một vị trí chỉ bị gạn khi mọi luồng đã bị bác bỏ;
  - lượt chạy dở, thiếu vùng mã hay nguồn không đối chiếu được thì giữ vị trí, kèm lý do.
- Mỗi mục sổ ghi mã cảnh báo trong SARIF gốc. Từ khung chi tiết mục trên giao diện, người rà mở đúng kết quả đó trong
  `report.sarif`.

**Dữ liệu và đối chứng.**

- **Ba cấu hình trên cùng commit, phạm vi tệp và nhãn:** CodeQL riêng, `v0.2` và `v0.4`.
- **Bốn kho có lượt quét đã lưu:**
  - pipecat và atomic-agents-stack, với nhãn của chủ đề án (đợt C);
  - pygoat và DSVPWA, với nhãn bổ sung chỉ dùng cho kiểm thử chức năng.
- **Đợt B** (changedetection.io, Django): chỉ đối chiếu quyết định lịch sử, vì đợt này không lưu SARIF.
- **Không dựng tập kho mới:** trên lượt hoàn tất, sổ lý do quyết định như `v0.2` theo cách dựng, nên một tập mới chỉ đo lại
  `v0.2`.

| Kho | CodeQL riêng: vị trí | `v0.2` / `v0.4` gạn | Quyết định đổi | Ca đúng được giữ | Sai đã xác nhận bị gạn (chính / thận trọng) | Sai còn giữ | Chưa phân xử |
|---|---|---|---|---|---|---|---|
| pipecat | 3 | 3 / 3 | 0 | — | 3 / 0 | 0 | 0 |
| atomic-agents-stack | 5 | 0 / 0 | 0 | — | 0 / 0 | 5 | 0 |
| pygoat (nhãn bổ sung) | 3 | 0 / 0 | 0 | 1/1 | 0 | 1 | 1 |
| DSVPWA (nhãn bổ sung) | 2 | 0 / 0 | 0 | — | 0 | 2 | 0 |
| **Cộng** | **13** | **3 / 3** | **0** | **1/1** | **3 / 0** | **8** | **1** |

- **Kịch bản thận trọng:** coi mọi nhãn đợt C là unknown (mục 3.10 của nghiên cứu).
- **DSVPWA:** ca đúng của bài PathTraversal không được CodeQL báo, nên không tính là được giữ.
- **Đợt B:**
  - changedetection.io: giữ 12/12 cảnh báo, gồm ca đúng `flask_app.py:1284`;
  - Django: giữ 20/20 cảnh báo, gồm 3 ca đúng có điều kiện.

**Kết quả.**

- **Quyết định trùng `v0.2` ở mọi phép đo:**
  - 4 lượt chạy lại: 13 vị trí, không đổi, 0 cảnh báo mới;
  - phát lại trên dữ liệu đã lưu: 3 094/3 094 vị trí của 245 lượt hoàn tất trùng với mã `v0.2` hiện tại;
  - SARIF đợt C: 8/8 vị trí trùng.
- **Một kỳ vọng chốt trước không đạt.** So với giá trị đã lưu, phép phát lại khớp 3 108/3 114 vị trí. Sáu vị trí lệch là
  hàng tạo trước khi cơ sở dữ liệu có cột trạng thái gạn, nên mang giá trị mặc định "giữ".
- **Ca hai luồng tới cùng một thao tác, chỉ một luồng bị bác bỏ:**
  - không có trong dữ liệu thực: 0 trong 172 vị trí nhiều nguồn;
  - được kiểm bằng kiểm thử hành vi trên dữ liệu tổng hợp, và trên một đầu vào tổng hợp chạy qua CodeQL thật;
  - sổ ghi một luồng bị bác bỏ, một luồng còn mở, và giữ mục.
- **Truy vết đầu–cuối** (kiểm thử trình duyệt trên stack đầy đủ, 3/3 đạt): với ca đúng được giữ (pygoat) và cảnh báo sai bị
  gạn (pipecat), người rà đi từ mục trên giao diện tới đúng kết quả trong `report.sarif`. Kết quả đó trùng với kết quả
  CodeQL ghi ra ở luật, thông điệp và nguồn.

**Kết luận của mục.**

- **Hai pipeline đưa ra cùng quyết định, nên sổ lý do bổ sung khả năng truy vết.**
- **Phần giảm cảnh báo sai thuộc bước thẩm định có bằng chứng của `v0.2`:**
  - kịch bản chính: gạn 3/13 vị trí, đều là cảnh báo sai đã xác nhận, và giữ ca đúng có nhãn;
  - kịch bản thận trọng: 0 cảnh báo sai đã xác nhận bị gạn.
- **Giới hạn:**
  - một luồng là một nút nguồn của CodeQL, nên với Flask mọi luồng từ `request` gộp làm một;
  - SARIF chỉ xuất trạng thái theo cảnh báo; trạng thái từng luồng chỉ có trong API và giao diện;
  - 13 vị trí, nhãn bổ sung do assistant gán.
- **Đề xuất:** dùng sổ lý do cho mọi nhóm có quy tắc gạn, trước hết là G6 của CWE-22 JavaScript. Chưa thêm cho nhóm chỉ
  phát hiện và giữ.

### 3.3.20. CWE-22 trên Python và JavaScript/TypeScript: sửa D6, sổ lý do cho G6 và tập kiểm mới (`multi-cwe-v0.18`, thử nghiệm)

**Câu hỏi.**

- Khi sổ lý do được sửa và mở rộng sang JavaScript/TypeScript, pipeline có giữ đủ ca đúng của CodeQL không?
- Pipeline có tìm thêm ca và gạn được cảnh báo sai đã xác nhận trên kho chưa dùng để phát triển không?

Hiện vật ở `artifacts/cwe22-completion/` và `artifacts/cwe22-detection/`; thiết kế ở kế hoạch mục 42.

**Thay đổi thử.**

- **`path-traversal-v0.5` (Python)** sửa một lỗi của `v0.4` ở mục 3.3.19, ghi là D6 trong kế hoạch mục 41.
  - Ở `v0.4`, khi truy vấn bằng chứng im lặng, một cảnh báo không nêu nguồn bị gạn.
  - Ở `v0.5`, mọi vị trí có luồng không gọi tên được đều được giữ, kèm lý do và mã cảnh báo trong SARIF gốc.
- **`path-traversal-js-v0.4` (JavaScript/TypeScript)** thêm sổ lý do cho G6, theo cách của bản Python. Mỗi cảnh báo ghi:
  - các điều kiện G6 đã xét: đúng, sai hay chưa xét;
  - phạm vi của bằng chứng: vị trí, lời gọi, các vị trí khác trong lời gọi;
  - kết quả đối chứng và kết quả bằng chứng trong SARIF;
  - các giả định, đã được truy vấn kiểm hay chỉ khai báo.

  Chỉ một thay đổi tác động tới quyết định: đơn vị G6 gạn được giữ lại khi trong cùng lời gọi còn cảnh báo chưa bị bác
  bỏ.
- **`multi-cwe-v0.18`** là `multi-cwe-v0.12` với hai thành viên CWE-22 này.
- **Nhánh phát hiện bổ sung X (chỉ JavaScript)** là biến thể tiền tố chặt của `js/path-injection`. Phép kiểm tiền tố chỉ
  được coi là giới hạn thư mục khi thư mục kết thúc bằng dấu phân cách.
  - Rà dữ liệu phát triển thấy nguyên nhân bỏ sót này ở 3 code base độc lập. Python không có nguyên nhân nào lặp lại ở 3
    kho, nên Python không có nhánh bổ sung.

**Dữ liệu và đối chứng.**

- **Giao thức, tiêu chí và script chấm** được chốt và băm trước khi tải bản ghi NVD. Ba điều đổi sau khi chốt, đều được
  ghi lại:
  - bản dựng tập T được băm theo hai giai đoạn, mỗi ca trước lượt quét của chính nó;
  - với hai ca, bộ dựng tải nhầm snapshot cho nhánh X; snapshot được tải lại đúng commit và nhánh X chạy lại;
  - script chấm lấy thời gian từ báo cáo của lượt quét, vì bảng lượt chạy công cụ không ghi giờ.
- **Tập T:** 24 kho thông thường, 12 ca Python và 12 ca JavaScript/TypeScript, từ bản ghi NVD có commit vá trên GitHub.
  - Loại mọi kho đã dùng để đo hay đã có tên trong các danh sách CWE-22 trước.
  - Nhãn vị trí ca gán từ bản vá.
- **Tập M:** 10 kho JavaScript chọn theo cơ chế của G6 (`multer` và đọc `req.file.path`), mẫu số riêng. Tập này được mở
  vì G6 không gạn ở kho nào của T.
- **Nhãn mục rà:** cả 116 mục đều được gán nhãn. Gói rà không ghi công cụ hay quyết định. Hai tác tử AI gán nhãn độc lập;
  khi hai nhãn khác nhau, tác tử thứ ba phân xử.
- **Sáu cấu hình trên cùng commit và phạm vi tệp:**
  - CodeQL riêng (C);
  - nhánh X riêng;
  - C ∪ X;
  - pipeline hiện tại (`v0.12`, tính lại trên cảnh báo đã lưu);
  - pipeline mới (`v0.18`);
  - pipeline mới cộng X.

**Kết quả trên tập T.**

| Ngôn ngữ | Ca CodeQL phát hiện | Ca pipeline mới giữ | Ca thêm | Sai đã xác nhận: CodeQL / mới | Mục gạn | Chưa phân xử |
|---|---|---|---|---|---|---|
| Python | 2/12 | 2/2 | 0 | 1 / 1 | 0 | 0 |
| JavaScript/TypeScript | 3/12 | 3/3 | 0 | 18 / 18 | 0 | 0 (1 với X) |

- **Pipeline hiện tại và pipeline mới** khác nhau ở 0 quyết định.
- **G6 không gạn mục nào.** Ở cả 11 kho JavaScript có lượt bằng chứng, truy vấn đối chứng báo đủ 41 vị trí, còn truy vấn
  bằng chứng trả 0 kết quả. Vậy quy tắc có đủ đầu vào mà không có gì để chứng minh.
- **Nhánh X** báo lại đủ 41 vị trí của CodeQL, cộng 1 vị trí mới ở kubeflow. Vị trí này không trúng ca nào và có nhãn
  "chưa xác định".
- **Thời gian:** trung vị lượt CWE-22 là 5,7 giây (Python) và 7,0 giây (JavaScript). Sổ lý do thêm dưới 1 ms mỗi lượt.

**Kết quả trên tập M (mẫu số riêng).**

- **G6 gạn 3/42 mục,** cả 3 là cảnh báo sai đã xác nhận, và không gạn mục đúng nào. Số cảnh báo sai còn trong danh sách
  rà giảm từ 30 xuống 27.
- **Giới hạn của kết luận:** 3 mục nằm ở 2 kho với 2 cấu hình `multer`, và một kho chiếm 2/3. Vì vậy kết luận chỉ phát
  biểu cho 2 kho đó.
- **Kho có 21 cảnh báo sai** có lượt CWE-22 chạy dở, nên G6 không xét được.

**Minh họa trên stack thật** (kiểm thử trình duyệt, 2/2 đạt). Từ form tạo lượt quét tới báo cáo và SARIF:

- **Một cảnh báo JavaScript bị gạn có bằng chứng:** mọi điều kiện G6 ✓, kèm kết quả đối chứng và kết quả bằng chứng
  trong SARIF.
- **Một cảnh báo JavaScript được giữ** vì "✗ Toàn bộ đường dẫn do máy chủ chọn".
- **Một ca đúng Python được giữ** vì luồng từ `request` chưa bị bác bỏ.

Từ cả ba mục, người rà mở được đúng kết quả trong `report.sarif`.

**Kết luận của mục.**

- **Không đạt cả hai mục tiêu.** Pipeline mới giữ đủ 5/5 ca của CodeQL. Nhưng nó không tìm thêm ca nào, và số cảnh báo
  sai đã xác nhận bằng của CodeQL: 19 và 19.
- **Sổ lý do là cải thiện về truy vết, không phải về độ chính xác.**
  - Hai nhánh giữ mới (thiếu nguồn và bao phủ lời gọi) chưa kích hoạt lần nào trên dữ liệu thật: 0/3 135 vị trí đã lưu,
    0/269 đơn vị G6 đã lưu, 0 trên tập kiểm.
  - Hành vi của chúng chỉ được kiểm bằng ca tổng hợp.
- **G6 chưa áp dụng được trên kho thông thường.** Trên tập chọn theo cơ chế, nó gạn đúng 3 mục ở 2 kho.
- **Nhánh X không thêm ca đúng nào,** nên không tích hợp.
- **Quyết định tích hợp** (theo tiêu chí chốt trước):
  - tích hợp hai thành viên mới, qua `multi-cwe-v0.18`, cho chế độ quét chuẩn, vì truy vết theo từng cảnh báo;
  - không tích hợp nhánh X.

  Mặc định của form đổi từ `multi-cwe-v0.12` sang `multi-cwe-v0.18` từ 23/11.
- **Giới hạn:**
  - 24 ca, trong đó CodeQL chỉ phát hiện 5;
  - nhãn do tác tử AI gán;
  - mỗi kho chạy một lần;
  - tiêu chí thời gian được đo thay thế ngoài lượt quét.

### 3.3.21. CWE-78 Python: chứng minh lệnh hằng rộng hơn và Joern làm nguồn kiểm thứ hai (`command-injection-v0.8`, thử nghiệm, dữ liệu phát triển)

**Câu hỏi.** Sau mục 3.3.18, cảnh báo sai còn lại của CWE-78 Python phần lớn là lệnh hằng viết dưới dạng mà G2 và G8 chưa
nhận. Có mở rộng được bước gạn cho các dạng đó mà không gạn nhầm mục đúng nào không? Kế hoạch và nghiệm thu ở
[plans/pipeline-v2.md](../plans/pipeline-v2.md); hiện vật ở `artifacts/cwe78-const-proof/` và
`artifacts/cwe89-seeded-spike/`.

**Đây không phải phép đo trên tập kiểm.** Mọi tập CWE-78 Python của chương này đã được dùng. Các số dưới đây lấy từ đầu
ra đã lưu của mục 3.3.13 và 3.3.18, không chạy lại nhánh nào, và là dữ liệu phát triển. Chúng trả lời câu hỏi "có đáng
tích hợp ở mức thử nghiệm không", không trả lời câu hỏi "hai mục tiêu đã đạt chưa".

**Hướng thử trước và dừng: nhóm rà trước theo luồng dữ liệu.** Thử ở CWE-89 Python, trên 15 kho đã lưu của mục 3.3.10,
coi vị trí của Bandit và Semgrep là đích cho CodeQL (`artifacts/cwe89-seeded-spike/REPORT-SPIKE.md`):

- nguồn từ xa: 0 mục ở cả 15 kho;
- thêm tham số hàm làm nguồn: 839/1 159 mục (72 % danh sách), 64,5 mục mỗi ca so với trần 20;
- nguồn cục bộ của CodeQL thêm 2 ca so với CodeQL chạy riêng, nhưng thêm 0 ca so với pipeline, vì Semgrep và Bandit đã
  phát hiện cả hai.

Theo tiêu chí chốt trước, cả ba nhóm dừng. Việc một luồng tồn tại không đủ để tách một nhóm rà trước.

**Thay đổi thử** (`command-injection-v0.8`, chỉ khác `v0.7` ở một khóa của khối thẩm định Python):

- **Chứng minh lệnh hằng rộng hơn** (`const-origin-v1`, `app/triage/const_origin.py`). Lệnh của một lời gọi tiến trình
  được coi là hằng khi nó chỉ gồm: chuỗi viết sẵn; phép `+`, `%`, f-string, `str.format`, `str.join` trên hằng;
  `shlex.split` của một hằng; biểu thức điều kiện của hai hằng; danh sách hay bộ hằng; `sys.executable`; hay một tên được
  gán đúng một lần cho các giá trị đó, trong hàm bao quanh hay ở mức mô-đun. Tham số hàm, tên gán nhiều lần, thuộc tính,
  kết quả lời gọi và từ khóa ngoài danh sách cho phép của G8 đều giữ mục.
- **Nguồn kiểm thứ hai: Joern.** Chứng minh của hệ thống một mình không gạn gì. Joern v4.0.690 dựng đồ thị thuộc tính mã
  của riêng nó cho cùng mã nguồn và chạy một script đã ghim trên các lời gọi đã được chứng minh. Script không dùng chung
  mã với bộ chứng minh, và thêm một phép kiểm luồng dữ liệu: không tham số nào của hàm bao quanh tới được lệnh.
- **Quy tắc G9** trong sổ lý do của mục 3.3.18: một lý do bắt mẫu chỉ bị bác bỏ khi chứng minh thành công và Joern xác
  nhận cùng lời gọi. Lý do B607 chỉ bị bác bỏ theo giả định A1; lý do B609 không bao giờ; một luồng dữ liệu chưa bị bác
  bỏ giữ mục. G2 và G8 không đổi.

**Kết quả trên dữ liệu đã lưu** (mã của backend, ghép với kết quả Joern đã lưu):

| Tập đã lưu | Ứng viên | Chứng minh được | G9 gạn | Trong đó mới | Lượt đã lưu gạn | Ứng viên đúng hoặc ở vị trí ca bị chứng minh |
|---|---:|---:|---:|---:|---:|---:|
| 11 kho NVD của mục 3.3.18 | 271 | 64 | 59 | 30 | 34 (`v0.7`) | 0/31 |
| 14 kho của mục 3.3.13 | 265 | 46 | 32 | 27 | 5 (`v0.5`) | 0/17 |

- **Phát hiện không đổi.** Không ứng viên đúng hay ở vị trí ca nào bị chứng minh. Trên tập NVD pipeline vẫn có 8 ca, so
  với 2 của CodeQL và 1 của Semgrep; như ở mục 3.3.18, 6 ca thêm đến từ Bandit.
- **Phần riêng của G9 so với `v0.7`:**
  - ở tập NVD, lượt đã lưu là `v0.7`, nên cả 30 mục mới là của G9, ở 6 kho;
  - ở tập 14 kho, lượt đã lưu là `v0.5`, chưa có G8. Trong 27 mục mới, 17 mục có danh sách đối số hằng mà G8 của
    `v0.7` cũng chứng minh được. Phần riêng của G9 là 10 mục ở 7 kho, nếu Semgrep xác nhận đủ 17 mục kia cho G8.
- **Danh sách rà của tập NVD:** 270 → 236 (`v0.7`) → 206 mục. Tổng số mục bị gạn là 64: 34 mục `v0.7` đã gạn và 30 mục
  mới.
- **Nhãn của mục gạn thêm:** ở tập NVD, 10/30 mục có nhãn "sai" đã lưu, ở 5 kho. Mọi mục gạn thêm chưa có nhãn nằm trong
  61 mục được hai tác tử AI độc lập gán nhãn trên gói không ghi công cụ, trộn với 61 ứng viên không được chứng minh: cả
  61 mục là "sai". Hai tác tử trùng nhau ở 122/122 gói và cùng họ mô hình với phiên điều phối, nên đây không phải hai ý
  kiến độc lập theo nghĩa của hai người rà. Trên 20 gói có nhãn đã lưu, nhãn mới trùng 12/20; không gói nào đảo giữa
  "đúng" và "sai".
- **Joern:** 25/25 snapshot chạy xong; 0/44 ứng viên có nhãn "đúng" hay ở vị trí ca bị xác nhận; 91/110 mục bộ chứng
  minh gạn được được xác nhận (82,7 %). Joern không xác nhận lời gọi nào ngoài những lời gọi đã được chứng minh. 19 mục
  nó không xác nhận được giữ trong danh sách rà. Chi phí: tối đa 30 giây dựng đồ thị và 7 giây chạy script mỗi snapshot.
- **Giả định A1:** 52/59 mục G9 gạn ở tập NVD và 23/32 mục ở tập 14 kho có lý do B607, nên chỉ bị gạn theo A1 (môi trường
  chạy tin cậy). Chủ đề án chấp nhận giả định này ngày 24/11; sản phẩm đã dùng nó ở G2 và G8.

**Nghiệm thu sau khi tích hợp.** Trên stack đầy đủ, một đầu vào tổng hợp 10 lời gọi được quét ba lượt: `v0.7` gạn 1 mục;
`v0.8` với worker có Joern gạn 5 mục, trong đó 4 mục theo G9; `v0.8` với worker mặc định, không có Joern, gạn 1 mục và
giữ mọi mục G9 lẽ ra gạn, với lý do "bước chạy bằng chứng không hoàn tất". Ba lượt có cùng mục rà, mức ưu tiên và cảnh
báo (kế hoạch mục 6). Phép kiểm này cho thấy luồng chạy đúng thiết kế; nó không đo hiệu quả.

**Chạy thử trên mã thật (dữ liệu phát triển).** `v0.8` được quét qua stack thật trên bốn snapshot đã lưu: backintime và
ipython (lượt hoàn tất), ajenti và web2py (lượt chạy dở). Ở cả bốn, ứng viên trùng với lượt đã lưu và số mục bị gạn
trùng với phép phát lại: 11, 26, 11 và 8 mục, trong đó G9 gạn 4, 5, 9 và 1 mục. Không ứng viên đúng hay ở vị trí ca nào
bị gạn. Bước Joern hoàn tất ở cả bốn lượt; mỗi lượt quét mất từ 1 đến 2 phút.

**Kết luận của mục.**

- **Chưa được kết luận hai mục tiêu đã đạt.** Trên dữ liệu phát triển, thay đổi này giữ đủ số ca và gạn thêm 30 mục so
  với `v0.7` ở tập NVD, và 27 mục so với `v0.5` ở tập 14 kho (khoảng 10 mục là phần riêng của G9). Không mục đúng
  nào bị chứng minh. Nhưng chưa có phép đo nào trên tập CWE-78 Python độc lập. Thăm dò ngày
  24/11 (chỉ đếm) cho thấy còn nguồn để dựng một tập như vậy: bản ghi NVD được bên báo cáo gắn CWE-78/77 mà bộ lọc
  `cweId` của mục 3.3.18 không trả về ([plans/pipeline-v2.md](../plans/pipeline-v2.md) mục 7). Phép đo trên tập đó
  ở mục 3.3.22.
- **Về mục tiêu phát hiện:** không đổi so với mục 3.3.18. Pipeline có nhiều ca hơn CodeQL chạy riêng và Semgrep chạy
  riêng; phần thêm đến từ Bandit, không từ việc phối hợp.
- **Về mục tiêu giảm cảnh báo sai:** thước đo dùng được là trước và sau bước thẩm định, với điều kiện không mất ca đúng.
  So với CodeQL chạy riêng thì không đạt được: CodeQL có 0 cảnh báo sai đã xác nhận trên tập NVD, và danh sách của
  pipeline chứa trọn danh sách của CodeQL.
- **`command-injection-v0.8` giữ ở mức thử nghiệm;** mặc định của form và API không đổi. Joern là thành phần tùy chọn của
  image worker; thiếu nó thì G9 không gạn gì.
- **Giới hạn:**
  - dữ liệu phát triển: các ca kiểm của bộ chứng minh được viết từ tập NVD, và script của Joern được viết khi đã biết
    dạng của các mục gạn được;
  - phép phát lại không áp phạm vi theo từng mục của lượt chạy dở (17/30 mục gạn thêm ở tập NVD nằm ở snapshot có lượt
    quét chạy dở), nên số mục một lượt quét thật gạn có thể thấp hơn;
  - nhãn do AI gán, hai tác tử cùng họ mô hình;
  - phần cấu trúc của script Joern lặp lại cùng quy tắc với bộ chứng minh trên một bộ phân tích cú pháp khác: nó bắt lỗi
    cài đặt, không bắt một quy tắc sai mà cả hai cùng dùng;
  - phần lớn mục bị gạn cần giả định A1;
  - bằng chứng mới nằm ở `artifacts/`, chưa được đưa vào `experiments/evaluation/`.

### 3.3.22. CWE-78 Python: tập kiểm thứ hai, cho `command-injection-v0.7` và `v0.8`

**Câu hỏi.** Trên mã chưa từng thấy:

1. pipeline có phát hiện ca mà CodeQL chạy riêng bỏ sót và ca mà Semgrep chạy riêng bỏ sót không;
2. bước thẩm định có làm danh sách rà ít cảnh báo sai hơn danh sách gộp của ba công cụ, mà không mất ca đúng và không
   gạn mục đúng nào không;
3. quy tắc G9 của mục 3.3.21 có thêm được gì so với `v0.7` không?

Giao thức, báo cáo và sai lệch ở `artifacts/cwe78-heldout2/` (`PROTOCOL-HELDOUT2.md`, `REPORT-HELDOUT2.md`,
`DEVIATIONS.md`).

**Giao thức.** Chốt lúc 11:10:05Z ngày 24/11, sau khi chủ đề án duyệt bản nháp; 57 tệp được băm và image được khóa trước
khi dựng tập. Các ngưỡng giữ nguyên của mục 3.3.18: ít nhất 2 kho, và ít nhất 8 ca cho mọi kết luận tích cực.

- **Thước đo của mục tiêu giảm cảnh báo sai là trước và sau cả bước thẩm định:** danh sách gộp của ba công cụ so với danh
  sách rà của pipeline (tiêu chí M2–M4). Tiêu chí so với CodeQL (K3) vẫn được giữ, và được dự báo trước là không đạt.
- **Phần riêng của G9** được đếm bằng hiệu của hai lượt quét: mục bị gạn ở `v0.8` mà còn trong danh sách rà ở `v0.7`
  (tiêu chí D1–D3).

**Tập kiểm.** Các mục trước coi nguồn NVD là đã hết, dựa vào bộ lọc `cweId`. Bộ lọc đó không trả về bản ghi mà nhãn
CWE-78/77 do bên báo cáo gắn. Bốn tầng nguồn chưa dùng được mở lần lượt và xét hết:

| Tầng | Nguồn | Kho đã xét | Có bản vá Python | Ca |
|---|---|---:|---:|---:|
| T1 | NVD, gắn CWE-78/77 bởi nguồn khác NVD, liên kết commit | 118 | 8 | 5 |
| T2 | NVD, không gắn CWE-78/77, mô tả khớp từ khóa, liên kết commit | 47 | 6 | 1 |
| T3 | Advisory `pip` đã rà soát gắn CWE-88/94/74/20/116, khớp từ khóa | 8 | 6 | 3 |
| T4 | NVD có liên kết pull request, không có liên kết commit | 51 | 3 | 2 |
| | **Tổng** | **224** | **23** | **11** |

Không kho nào trong 224 kho từng được đo, liệt kê làm ứng viên hay có bản vá được đọc ở các mục trước. 11 ca ở 11 kho:
dưới mục tiêu 15 vì nguồn đã hết, trên mức tối thiểu 8.

**Cấu hình.** CodeQL (C), Semgrep (S), Bandit (B) chạy riêng; hợp C∪S∪B; `command-injection-v0.7` (P_07) và `v0.8`
(P_08, worker có Joern). Mỗi snapshot trước vá một lượt mỗi cấu hình. Cả 55 lượt hoàn tất, không lượt nào chạy dở; bước
Joern hoàn tất ở cả 11 lượt `v0.8`.

| Cấu hình | Ca đúng (11) | Mục rà | Cảnh báo sai đã xác nhận | Chưa có nhãn | Mục rà mỗi ca |
|---|---:|---:|---:|---:|---:|
| CodeQL | 2 | 19 | 0 | 0 | 9,5 |
| Semgrep | 6 | 41 | ≥ 4 | 6 | 6,8 |
| Bandit | 10 | 234 | ≥ 62 | 102 | 23,4 |
| C∪S∪B | 10 | 235 | ≥ 63 | 102 | 23,5 |
| P_07 (`v0.7`) | 10 | 202 | ≥ 30 | 102 | 20,2 |
| P_08 (`v0.8`) | 10 | 197 | ≥ 25 | 102 | 19,7 |

- **Phát hiện.** Pipeline có 10/11 ca. So với CodeQL (2 ca), nó thêm 8 ca: 5 ca cả Bandit và Semgrep báo, 3 ca chỉ
  Bandit báo. So với Semgrep (6 ca), nó thêm 4 ca. Nó phát hiện đúng những ca Bandit chạy riêng phát hiện. Một ca mọi cấu
  hình bỏ sót (prefect, lời gọi `anyio.run_process`).
- **Gộp.** 371 cảnh báo thô thành 235 ứng viên (−136).
- **Thẩm định.** `v0.7` gạn 33 mục (G8 28, G2 5); `v0.8` gạn 38 mục. Cả 38 mục được hai tác tử AI gán nhãn `sai`; không
  mục nào trúng vị trí có nhãn; không ca nào mất. Danh sách rà: 235 → 202 → 197 (−16,2 %). Mục bị gạn nằm ở 7 kho.
- **Phần riêng của G9.** 5 mục ở 4 kho, đều `sai`: hai mục ở mã kiểm thử, hai ở mã minh họa, một ở kịch bản cài đặt.
  Joern xác nhận 36 lời gọi ở 7 kho, nhưng 31 lời gọi trong đó G8 hay G2 đã gạn.
- **Giả định A1.** 33/38 mục bị gạn cần A1. Bỏ A1 còn 5 mục ở 2 kho, vừa đúng ngưỡng.
- **Cảnh báo sai còn lại.** Trong 60 mục rà lấy mẫu, 25 mục là `sai`, 30 `chưa xác định`, 5 `đúng`. Danh sách rà sau
  thẩm định vẫn còn nhiều cảnh báo sai.
- **Nhãn.** 133 gói không ghi công cụ, luật hay quyết định; hai tác tử đọc cả 133 gói, trùng nhau ở 131 gói; hai gói
  khác nhau được ghép thành `chưa xác định`, không có bước phân xử.

| Tiêu chí | Kết quả |
|---|---|
| M1: có ca mà C bỏ sót và ca mà S bỏ sót | Đạt |
| M2: không mất ca so với hợp ba công cụ | Đạt |
| M3: không mục bị gạn nào có nhãn `đúng` hay ở vị trí có nhãn | Đạt (0/38) |
| M4: giảm cảnh báo sai đã xác nhận ở ít nhất 2 kho | Đạt (7 kho; bỏ A1: 2 kho) |
| K3: ít cảnh báo sai đã xác nhận hơn CodeQL | Không đạt; không thể đạt vì CodeQL có 0 |
| D1–D3: phần riêng của G9 | Đạt (5 mục, 4 kho; bỏ A1: 2 kho) |

**Kết luận của mục.**

- **Theo thước đo trước–sau đã chốt, pipeline đạt cả mục tiêu phát hiện lẫn mục tiêu giảm cảnh báo sai trên tập này.**
  Câu này chỉ đúng khi đọc kèm ba điều: phần phát hiện thêm đến từ Bandit, không từ việc phối hợp; "giảm" là so với
  danh sách gộp của ba công cụ, không phải so với CodeQL (K3 không đạt); và 33/38 mục bị gạn cần giả định A1.
- **Kết quả "đạt" không do `v0.8`.** Tính sau khi chấm: `v0.7` một mình cũng đạt M1–M4 trên tập này (10 ca, 33 mục gạn
  đều sai, ở 7 kho). So với kết luận "không đạt" của mục 3.3.18, khác biệt nằm ở thước đo, không ở pipeline.
- **G2 và G8 lặp lại trên tập chưa thấy thứ hai:** 34 mục ở mục 3.3.18 và 33 mục ở đây, không mục đúng nào bị gạn,
  không ca nào mất.
- **G9 an toàn nhưng đóng góp nhỏ:** 5 mục (2,5 % danh sách rà), thấp hơn hẳn dự báo từ dữ liệu phát triển. Phần lớn
  lệnh hằng ở các kho này là danh sách đối số viết tại chỗ, thứ G8 đã nhận.
- **Cái giá của các ca thêm:** 197 mục rà cho 10 ca, so với 19 mục cho 2 ca của CodeQL.
- **Tích hợp (quyết định của chủ đề án ngày 24/11, sau khi chấm):** `v0.7` là thành viên CWE-78 của chế độ quét
  thường (`multi-cwe-v0.19`, mặc định của form tới 25/11), `v0.8` của chế độ rà sâu (`multi-cwe-v0.20`, tới 25/11).
  - Phép đo ở mục này dùng hai hồ sơ đơn. Việc ghép không đổi số nào ở trên, và lúc tích hợp hai hồ sơ ghép chưa được đo
    trên tập kiểm nào; chúng được đo ở mục 3.3.24.
  - Trên dữ liệu phát triển, nhóm CWE-78 của hai hồ sơ ghép cho đúng quyết định của hồ sơ đơn, và các nhóm khác giống
    chế độ mà chúng thay ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 11).
  - Hướng mở rộng tiếp theo, chưa xây: mục 12 của kế hoạch đó.
- **Giới hạn:**
  - 11 ca; mỗi kho một lượt; không có lượt chạy dở hay Joern lỗi, nên hai nhánh đó không được thử;
  - nhãn do AI gán. Hai tác tử mù với quyết định của từng gói, nhưng môi trường đã tự nạp vào ngữ cảnh của họ chỉ mục
    ghi chú của dự án, trong đó có tên quy tắc G9 (sai lệch S7); mức mù dựa trên lời tự khai;
  - 18/38 mục bị gạn nằm ở mã kiểm thử (tính sau khi chấm);
  - số cảnh báo sai của mọi cấu hình trừ CodeQL là cận dưới;
  - các ca của kohya_ss dựa trên việc coi ô nhập của giao diện web là dữ liệu không tin cậy.

### 3.3.23. CWE-78 Python: so với từng công cụ, và phạm vi rà cho mã kiểm thử (`command-injection-v0.9`, `v0.10`, thử nghiệm)

**Vì sao có mục này.** Ngày 24/11 chủ đề án nêu cách đọc hai yêu cầu của đề án: "tốt hơn một công cụ" là tốt hơn một
số công cụ tiêu biểu, so từng công cụ một; một công cụ không phủ quyết phần pipeline hơn các công cụ khác; mục tiêu
chính vẫn là giảm cảnh báo sai. Mục này đọc lại số của hai tập kiểm đã chấm theo cách đó, rồi ghi việc đã làm để giảm
tiếp danh sách rà. Tiêu chí đã chốt của mục 3.3.18 và 3.3.22 và kết luận của chúng giữ nguyên.

**So với từng công cụ.** Tính lại từ đầu ra và nhãn đã lưu, không quét lại (`artifacts/cwe78-scope/per-tool.json`).
"Nhãn sai" là cận dưới. Ba cột cuối bỏ mã kiểm thử khỏi mọi danh sách.

Tập của mục 3.3.18 (11 ca, 23/11):

| Danh sách | Ca tìm được | Mục phải rà | Mục mỗi ca | Nhãn đúng | Nhãn sai | Bỏ mã kiểm thử: mục | Mục mỗi ca | Nhãn sai |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeQL | 2/11 | 8 | 4,0 | 6 | 0 | 8 | 4,0 | 0 |
| Semgrep | 1/11 | 27 | 27,0 | 8 | 1 | 27 | 27,0 | 1 |
| Bandit | 8/11 | 270 | 33,8 | 31 | 67 | 265 | 33,1 | 63 |
| Hợp ba công cụ | 8/11 | 270 | 33,8 | 31 | 67 | 265 | 33,1 | 63 |
| Pipeline `v0.5` | 8/11 | 270 | 33,8 | 31 | 67 | 265 | 33,1 | 63 |
| Pipeline `v0.7` | 8/11 | 236 | 29,5 | 31 | 33 | 231 | 28,9 | 29 |

Tập của mục 3.3.22 (11 ca, 24/11):

| Danh sách | Ca tìm được | Mục phải rà | Mục mỗi ca | Nhãn đúng | Nhãn sai | Bỏ mã kiểm thử: mục | Mục mỗi ca | Nhãn sai |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeQL | 2/11 | 19 | 9,5 | 19 | 0 | 19 | 9,5 | 0 |
| Semgrep | 6/11 | 41 | 6,8 | 27 | 4 | 38 | 6,3 | 1 |
| Bandit | 10/11 | 234 | 23,4 | 40 | 62 | 161 | 16,1 | 34 |
| Hợp ba công cụ | 10/11 | 235 | 23,5 | 40 | 63 | 162 | 16,2 | 35 |
| Pipeline `v0.7` | 10/11 | 202 | 20,2 | 40 | 30 | 145 | 14,5 | 18 |
| Pipeline `v0.8` | 10/11 | 197 | 19,7 | 40 | 25 | 142 | 14,2 | 15 |

- **So với Bandit**, công cụ tìm được nhiều ca nhất: pipeline tìm cùng số ca (8 và 10), với ít mục hơn
  (236 so với 270; 197 so với 234) và ít cảnh báo sai đã xác nhận hơn (33 so với 67; 25 so với 62). Hơn ở
  yêu cầu 1, bằng ở yêu cầu 2, trên cả hai tập.
- **So với Semgrep:** pipeline tìm nhiều ca hơn (8 so với 1; 10 so với 6): hơn ở yêu cầu 2. Đổi lại nhiều mục và nhiều cảnh báo sai
  hơn (33 so với 1; 25 so với 4).
- **So với CodeQL:** pipeline tìm nhiều ca hơn (8 so với 2; 10 so với 2): hơn ở yêu cầu 2. CodeQL có ít mục hơn hẳn và 0
  cảnh báo sai đã xác nhận.
- **Không công cụ nào tìm được ca mà pipeline bỏ.** Không công cụ nào hơn pipeline ở cả hai yêu cầu: CodeQL và
  Semgrep tìm ít ca hơn, Bandit có nhiều cảnh báo sai hơn.

Bốn điều phải đọc kèm:

- Phép so với Bandit là kết quả trước–sau của mục 3.3.18 và 3.3.22 dưới một tên khác, không phải bằng chứng mới: danh
  sách của Bandit là 270/270 và 234/235 mục của hợp ba công cụ.
- 33/38 mục bị gạn ở tập 24/11 cần giả định A1 (môi trường chạy tin cậy).
- Nhãn do AI gán; "nhãn sai" chỉ là cận dưới.
- Cách đọc theo từng công cụ được nêu sau khi cả hai tập đã chấm.

**Phạm vi rà cho mã kiểm thử (việc đã xây; đo ở mục 3.3.24).** `command-injection-v0.9` là `v0.7` và `command-injection-v0.10`
là `v0.8`, mỗi bản thêm một khóa trong cấu hình Python: sau thẩm định, mục còn ở danh sách rà mà nằm ở mã kiểm thử nhận
trạng thái `out_of_scope`. Mục đó vẫn được lưu, giữ sổ lý do, có trong SARIF và được đếm riêng; nó không tính là đã
gạn. Mục đã bị gạn theo bằng chứng giữ nguyên. Hai hồ sơ ghép `multi-cwe-v0.21` và `multi-cwe-v0.22` dùng
hai thành viên này; lúc xây chúng là hồ sơ thử nghiệm và hai chế độ của form không đổi (đổi ngày 25/11, sau phép đo
ở mục 3.3.24).

- **Căn cứ, trên ba tập đã dùng:** 156/693 mục rà nằm ở mã kiểm thử; không ca nào trong 29 ca có công cụ báo rời danh
  sách rà; trong 15 mục có nhãn, 14 sai, 1 chưa xác định, 0 đúng; 141 mục chưa gán nhãn.
- **Nghiệm thu trên dữ liệu phát triển:** 14 lượt quét trên stack thật, 64 phép kiểm đạt; mọi ứng viên đúng như
  kết quả mong đợi ghi trước khi quét. Trên ipython, danh sách rà của nhóm CWE-78 từ 68 còn 51 mục, số mục gạn
  theo bằng chứng không đổi ([plans/pipeline-v2.md](../plans/pipeline-v2.md), mục 13).
- **Giới hạn:**
  - đây chưa phải số đo: hai tập có nhãn đã dùng, và ba cột cuối của bảng là tính lại, không phải lượt quét;
  - phạm vi rà là quyết định về tệp, không phải bằng chứng rằng cảnh báo sai; lỗi thật trong mã kiểm thử sẽ không ở
    danh sách rà;
  - khi so với một công cụ phải bỏ cùng các tệp khỏi danh sách của công cụ đó, như bảng trên đã làm.

### 3.3.24. CWE-78 Python: tập kiểm thứ ba, cho phạm vi rà và hai hồ sơ ghép

**Câu hỏi.** Trước khi đưa `multi-cwe-v0.21`/`v0.22` lên làm chế độ quét, chủ đề án chọn đo trước. Giao thức
(`artifacts/cwe78-heldout3/PROTOCOL-HELDOUT3.md`, băm trước khi mở ứng viên nào) hỏi: phạm vi rà có an toàn và có hiệu
quả không; hai chế độ đang dùng và hai hồ sơ có phạm vi, lần đầu đo ở dạng hồ sơ ghép, so với từng công cụ thế nào. Giao
thức ghi trước rằng phạm vi rà không tự tạo ra kết luận "hơn một công cụ", và rằng dưới 8 ca thì phần phát hiện ghi
"chưa đủ dữ liệu".

**Tập kiểm.** Bốn tầng nguồn còn lại, 173 kho chưa đụng tới, xét hết. 24 kho có bản vá Python; 1 kho thành ca
(codecov/codecov-python, CVE-2019-10800: tùy chọn dòng lệnh ghép vào một lệnh shell). Thấp hơn hẳn dự báo 6–9 ca: tầng
gắn nhãn CWE-78/77 (84 kho) chỉ cho 1 kho có bản vá Python. Advisory của tầng này được đọc ở điểm cuối của kho, lấy
liên kết từ phần mô tả (sai lệch S3); theo cách đọc đó hiếm advisory nêu commit sửa lỗi, nên con số này phụ thuộc
cách đọc. Tập được quét
gồm ca đó và sáu kho không thành ca lấy theo thứ tự băm.

**Cấu hình.** CodeQL, Semgrep, Bandit chạy riêng; `multi-cwe-v0.19`, `v0.20`, `v0.21`, `v0.22`. Mỗi snapshot một lần mỗi
cấu hình: 49 lượt. Nhãn: 30 gói, hai tác tử AI, trùng nhau 29/30.

| Danh sách | Ca tìm được | Mục phải rà | Nhãn sai | Bỏ mã kiểm thử: mục | Nhãn sai |
|---|---:|---:|---:|---:|---:|
| CodeQL | 0/1 | 0 | 0 | 0 | 0 |
| Semgrep | 0/1 | 1 | 0 | 1 | 0 |
| Bandit | 0/1 | 156 | 26 | 70 | 9 |
| Quét thường `multi-cwe-v0.19` | 0/1 | 147 | 18 | 66 | 5 |
| Rà sâu `multi-cwe-v0.20` | 0/1 | 121 | 11 | 64 | 4 |
| Quét thường có phạm vi `multi-cwe-v0.21` | 0/1 | 66 | 5 | 66 | 5 |
| Rà sâu có phạm vi `multi-cwe-v0.22` | 0/1 | 64 | 4 | 64 | 4 |

| Tiêu chí | Kết quả |
|---|---|
| I: hồ sơ có phạm vi bằng hồ sơ gốc cộng đúng các mục đổi trạng thái | Đạt ở cả 7 kho |
| S1: không ca nào rời danh sách rà vì phạm vi | Đạt theo nghĩa rỗng: ca duy nhất không được danh sách nào tìm thấy |
| S2: không mục ngoài phạm vi nào trúng vị trí có nhãn hay có nhãn đúng | Đạt (0 mục) |
| E1: danh sách rà ngắn hơn ở ít nhất 2 kho | Đạt: 3 kho; 147 → 66 mục (quét thường), 121 → 64 mục (rà sâu) |
| E2: ít nhất 10 mục ngoài phạm vi có nhãn sai, không mục nào đúng | Đạt: 13 sai, 1 chưa xác định, 0 đúng; 67/81 mục chưa gán nhãn |
| M2: không mất ca so với hợp ba công cụ | Đạt theo nghĩa rỗng |
| M3: không mục bị gạn nào đúng | Đạt (0 mục) |
| M4: nhãn sai giảm ở ít nhất 2 kho | Đạt (3 kho ở quét thường, 4 kho ở rà sâu) |
| Phát hiện so với từng công cụ | Chưa đủ dữ liệu (1 ca, không ai tìm được) |
| Cảnh báo sai so với Bandit | Quét thường 18 so với 26: hơn; rà sâu 11 so với 26: hơn; có phạm vi 5 so với 9: chưa đủ dữ liệu; rà sâu có phạm vi 4 so với 9: hơn |
| Cảnh báo sai so với CodeQL và Semgrep | Kém: hai công cụ gần như không báo gì trên tập này (0 và 1 mục) |
| **Khuyến nghị theo quy tắc chốt trước** | **đủ điều kiện đổi** |

**Kết luận của mục.**

- **Về phát hiện: chưa đủ dữ liệu.** Một ca, không công cụ nào và không danh sách nào của pipeline báo đúng vị trí. Ca
  này thuộc dạng đã thấy ở các tập trước: lệnh đi qua hàm chạy lệnh dùng chung của dự án, công cụ báo ở thân hàm đó chứ
  không ở nơi gọi có dữ liệu ngoài.
- **Về phạm vi rà:** hồ sơ có phạm vi cho đúng kết quả của hồ sơ gốc cộng các mục đổi trạng thái; danh sách rà từ 147
  còn 66 mục và từ 121 còn 64 mục; trong 81 mục bị đưa ra, 14 mục có nhãn: 13 sai, 1 chưa xác định, 0 đúng.
- **Về bước thẩm định trong hồ sơ ghép:** gạn 9 và 35 mục, không mục nào có nhãn đúng. Đây là tập chưa
  thấy thứ ba mà G2 và G8 không gạn mục nào có nhãn đúng (8/9 mục có nhãn, đều sai). G9 gạn 26 mục ở tập này
  so với 5 mục ở tập trước; 24 mục nằm ở mã kiểm thử, nên khi bật phạm vi rà hai chế độ chỉ khác nhau 2 mục phải rà.
- **Khuyến nghị theo quy tắc chốt trước: đủ điều kiện đổi.**
- **Quyết định của chủ đề án (25/11, sau khi chấm): đổi.** Chế độ quét thường là `multi-cwe-v0.21` (mặc định của
  form), chế độ rà sâu là `multi-cwe-v0.22`; hai hồ sơ trước còn chọn được trong form. Quyết định này không đổi số
  đo nào ở trên và không làm các giới hạn dưới đây nhẹ đi.

**Giới hạn, phải đọc kèm khuyến nghị.**

- **S1 và M2 chỉ đạt theo nghĩa rỗng.** Không danh sách nào tìm được ca duy nhất, nên không có ca nào để mất. Bằng
  chứng "phạm vi rà không làm mất ca" vẫn chỉ là phép tính lại trên ba tập đã dùng (29 ca, không ca nào rời danh sách).
- **Hiệu quả tập trung ở ba kho**, chủ yếu hai kho; ba kho không có mục CWE-78 nào ở mã kiểm thử, và ở tqdm cả 3 mục ở
  mã kiểm thử đã bị gạn theo bằng chứng nên giữ nguyên.
- **Kho có nhiều mục ngoài phạm vi nhất là kho chạy dở.** Ở mistralai/mistral-vibe, bước CodeQL và bước bằng chứng
  Semgrep của nhóm CWE-78 dừng ở `partial` trong cả bốn hồ sơ; kho này có 47/81 và 38/57 mục ngoài phạm vi. Mọi mục ở
  đó đến từ Bandit, bước này hoàn tất, nên việc một mục nằm ở mã kiểm thử không phụ thuộc bước chạy dở. Nhưng nếu bước
  bằng chứng chạy trọn, một phần số mục này có thể đã bị gạn theo bằng chứng thay vì ra ngoài phạm vi.
- **Hồ sơ quét thường có phạm vi chưa có kết luận "hơn" so với Bandit.** Sau khi bỏ cùng tệp khỏi danh sách của
  Bandit: 5 so với 9 nhãn sai, chưa đủ dữ liệu (chỉ 1 kho ít hơn); rà sâu có phạm vi 4 so với 9, hơn.
- **Khi bật phạm vi rà, rà sâu gần bằng quét thường:** 24/26 mục G9 gạn nằm ở mã kiểm thử (filesystem_spec 15,
  mistral-vibe 9), nên danh sách rà là 66 và 64 mục.
- **Nhãn do AI gán**, người gán nhãn không mù với bối cảnh của dự án; chỉ 14/81 mục ngoài phạm vi được gán nhãn.
- **Phạm vi rà là quyết định về tệp**, không phải bằng chứng rằng cảnh báo sai. Khi bỏ cùng tệp khỏi danh sách của
  Bandit, khoảng cách còn 70 so với 66 và 64 mục.
- **Năm sai lệch** so với giao thức được ghi ở `DEVIATIONS.md`; đáng kể nhất là cách đọc advisory của tầng W4 (S3).

### 3.3.25. Năm nhóm lỗi: ba cổng chốt trước trên dữ liệu đã lưu

**Câu hỏi.** Sau tập kiểm thứ ba, chủ đề án yêu cầu mở rộng trên nhiều nhóm lỗi thay vì dồn vào CWE-78. Có cơ chế nào
dùng chung cho cả năm nhóm, phục vụ một trong hai yêu cầu, không?

**Cách làm.** Không quét tập mới. Ba cổng được viết và băm trước khi tính (`artifacts/multi-family/`); số liệu là tính
lại từ đầu ra đã lưu của các đợt đã chấm ở mục 3.3, cộng một nhánh mới chạy trên 60 bản đã lưu. Mọi tập đó đã
dùng, nên đây là **dữ liệu phát triển**: kết quả chọn việc, không kết luận hiệu quả, và không đổi số liệu nào ở các
mục trước. Báo theo từng nhóm.

**Cổng 1, phạm vi rà cho mã kiểm thử.** Mục ở mã kiểm thử trên mục phải rà của pipeline:

| Ô | Mục ở mã kiểm thử / mục phải rà (từng đợt) |
|---|---|
| CWE-78 Python | 96/260, 5/236, 55/197; tập kiểm thứ ba 81/147 |
| CWE-89 Python | 557/1 716; 74/228 và 155/615; 4/152 và 7/300 |
| CWE-78 JS/TS | 4/48; 1/145 |
| CWE-79 JS/TS | 9/201; 3/123; 1/92 |
| CWE-22 Python, JS/TS | 0 ở mọi lượt đã quét và chấm |
| CWE-918 Python, JS/TS | 0/5; 1/33 |

Không vị trí có nhãn nào nằm ở mã kiểm thử, ở bất kỳ nhóm nào. Nhưng tác dụng chỉ rõ ở hai ô có công cụ bắt mẫu; cổng
"ít nhất 3/5 nhóm" không đạt theo cách đọc chặt.

**Cổng 1 và 2, công cụ bắt mẫu thứ hai.** Số mục thêm cho mỗi ca thêm so với CodeQL, sau khi bỏ mã kiểm thử: CWE-79
là 562 (Semgrep) và 199 (luật ghép HTML), ngưỡng 20; CWE-918 là 43; CWE-89 Python là 60; CWE-78 JS/TS là 4. Chọn luật
Semgrep theo siêu dữ liệu của chính luật (`vuln`, `HIGH`, `taint`) không dùng chung được: `vuln` bỏ mất 8/9 ca thêm ở
CWE-79 và 9/10 ở CWE-89.

**Cổng 3, mô hình đe dọa `local` của CodeQL.** Chạy đúng truy vấn chuẩn của nhóm, thêm nguồn cục bộ (đối số dòng lệnh,
biến môi trường, tệp, đầu vào chuẩn, cơ sở dữ liệu), trên 12 ca mỗi ô:

| Ô | Mục thêm | Ca có mục thêm trong tệp có nhãn | Mục thêm cho mỗi ca, tốt nhất |
|---|---:|---:|---:|
| CWE-22 JS/TS | 211 | 3 | 70 |
| CWE-22 Python | 689 | 6 | 115 |
| CWE-918 JS/TS | 61 | 1 | 61 |
| CWE-918 Python | 34 | 0 | — |
| CWE-79 JS/TS | 0 | 0 | — |

Không ô nào dưới ngưỡng 20. Trong 7 ca có mục thêm nằm trong khoảng dòng có nhãn (62 mục), nút nguồn của đường đi là biến môi trường ở 2 ca (n8n-mcp 43 mục, browse-mcp), đối số dòng lệnh ở 1 ca (mjml), và chưa phân loại được ở 4 ca, gồm cả ba ca Python. Phân loại này khớp từ khóa trên nút đầu của đường đi và được tính sau
khi có kết quả; các luồng đó chưa được đối chiếu với luồng mà advisory mô tả. Lượt mặc định của phép thử chạy lại đúng
nhánh CodeQL đã đo, ngoài ứng dụng, chỉ làm mốc so; không số liệu nào ở các mục trước được thay.

**Đã xây.** Hai hồ sơ ghép thử nghiệm `multi-cwe-v0.23` và `multi-cwe-v0.24`: hai chế độ hiện hành, thêm phạm vi rà cho
CWE-89 Python bằng thành viên đã có (`sql-injection-v0.6`, `v0.7`). Nghiệm thu trên một kho phát triển: 14/14 phép
kiểm.

**Kết luận của mục.**

- Không cơ chế nào trong ba cơ chế đã thử dùng chung được cho năm nhóm.
- Yêu cầu giảm cảnh báo sai là vấn đề của nơi chạy công cụ bắt mẫu (CWE-78, CWE-89 Python). Yêu cầu phát hiện là vấn đề
  của ba nhóm chỉ chạy CodeQL, nơi trên các tập advisory CodeQL một mình tìm 0–27 % số ca nhưng mọi cách thêm ca đã
  thử tốn 43–562 mục cho mỗi ca.
- Thứ rẻ duy nhất từng thấy là nguồn có mục tiêu hẹp (đối số của công cụ MCP ở CWE-918, 6,5–10 mục cho mỗi ca thêm,
  mục 3.3.9). Chuyển nó sang các nhóm khác là giả thuyết chưa thử.

**Giới hạn.** Dữ liệu phát triển; nhãn chỉ có nhãn dương; mẫu của cổng 3 là 12 ca mỗi ô; cách đọc cổng 1 mơ hồ và
mười một sai lệch được ghi ở `artifacts/multi-family/DEVIATIONS.md`.

### 3.3.26. Thử nghiệm ngoài ứng dụng: mô hình mở đề xuất nguồn, CodeQL chứng minh

**Phạm vi.** Đây là một phép thử ngoài ứng dụng, trên dữ liệu phát triển, làm theo quyết định của chủ đề án ngày
25/11: một mô hình ngôn ngữ lớn chỉ được **đề xuất nguồn**, CodeQL vẫn là bên chứng minh; mô hình phải là mã nguồn mở
và chạy cục bộ. Đề cương chỉ nêu LLM ở mức "hỗ trợ giải thích, tùy chọn" (cam kết 18), nên vai trò này nằm ngoài đề
cương và chưa được đưa vào hệ thống. Cổng `artifacts/multi-family/GATES-4.md` được viết và băm trước khi chạy phần
cổng.

**Cơ chế.** Ba nhóm chỉ chạy CodeQL (CWE-22, CWE-79, CWE-918) bỏ sót phần lớn ca advisory vì đầu vào của lỗi không
phải nguồn mà CodeQL biết. Phép thử thêm một bước:

1. Truy vấn dùng cấu hình chuẩn của CodeQL, coi thêm **tham số điểm vào** là nguồn (tham số của hàm được xuất khẩu,
   của hàm truyền cho lời gọi ra ngoài dự án, của hàm không được gọi trong dự án; ở Python là tham số của hàm công
   khai). Chỉ tham số có luồng tới một đích mới thành ứng viên.
2. Mô hình xét từng ứng viên: giá trị của tham số có do bên ngoài chương trình quyết định không. Nó chỉ thấy phần đầu
   tệp và đoạn mã quanh tham số; không thấy đích, nhãn, advisory hay bản vá.
3. Nguồn được chấp nhận khi mô hình trả lời "có" ở cả hai lần hỏi. Mục rà là các đích có luồng từ nguồn được chấp
   nhận.

Hai mô hình, cùng một câu nhắc, chạy bằng Ollama trên một GPU 16 GB: `qwen2.5-coder:14b` và `gpt-oss:20b` (đều giấy
phép Apache 2.0).

**Dữ liệu.** Các tập advisory đã chấm của ba nhóm. Phần chỉnh: 60 ca (12 mỗi ô), dùng để sửa định nghĩa ứng viên và
câu nhắc. Phần cổng: 43 ca kế tiếp theo cùng thứ tự băm, chưa chạy với cơ chế này trước khi chốt cổng; CWE-22 Python
không còn ca nào cho phần cổng.

**Cổng.** Một ô đạt khi có ít nhất 1 ca thêm đã xác nhận tay, không quá 20 mục thêm cho mỗi ca thêm, và hai lần hỏi
trả lời khác nhau ở không quá 5 % số ứng viên. Mô hình qua cổng khi đạt ở ít nhất 2 trong 3 nhóm.

**Kết quả trên phần cổng.** Không mô hình nào qua cổng.

| Ô (số ca; CodeQL mặc định tìm) | Mọi tham số điểm vào, không mô hình | `qwen2.5-coder:14b` | `gpt-oss:20b` |
|---|---|---|---|
| CWE-22 JS/TS (10; 3) | +2 ca, +164 mục | +0 ca, +0 mục: không đạt | +2 ca, +32 mục, 16,0 mỗi ca; lệch 9,3 %: không đạt |
| CWE-79 JS/TS (12; 0) | +0 ca, +112 mục | +0 ca, +0 mục: không đạt | +0 ca, +17 mục: không đạt |
| CWE-918 JS/TS (12; 0) | +3 ca, +218 mục | +0 ca, +0 mục: không đạt | +0 ca, +16 mục: không đạt |
| CWE-918 Python (9; 0) | +4 ca, +73 mục | +3 ca, +30 mục, 10,0 mỗi ca; lệch 0,5 %: đạt | +2 ca, +11 mục, 5,5 mỗi ca; lệch 4,1 %: đạt |

Ca thêm của hai mô hình là ca đã xác nhận tay; của nhánh không mô hình là ca tính theo vị trí. "Lệch" là tỷ lệ ứng
viên mà hai lần hỏi trả lời khác nhau.

**Nhận xét.**

- Coi mọi tham số điểm vào là nguồn làm CodeQL tới được vị trí có nhãn ở 9 ca mà cấu hình mặc định bỏ sót (trong 43
  ca), nhưng với 18–82 mục cho mỗi ca thêm; 9 ca này tính theo vị trí, chưa xác nhận tay. Ở CWE-79 nó không tới vị trí có nhãn nào, nên ô đó không thể đạt bằng cơ chế
  này.
- `gpt-oss:20b` bỏ được phần lớn mục thừa ở hai ô (164 → 32 và 73 → 11 mục); ở bốn ca thêm của nó, lý do nó nêu nói
  về cách hàm được gọi (route, công cụ MCP, hàm xử lý sự kiện, hàm gọi lại của bộ phân tích XML). Ô CWE-22 JS/TS
  không đạt vì điều kiện ổn định: 15 ứng viên lệch, đều ở một ca.
- `qwen2.5-coder:14b` gần như không chấp nhận ứng viên JS/TS nào (18 trong 601). Ở Python nó chấp nhận theo công dụng
  của hàm ("hàm này gửi yêu cầu tới URL"), không theo cách hàm được gọi.
- Ở ô duy nhất đạt, nhánh không mô hình đã ở dưới ngưỡng 20 mục mỗi ca (18,25, theo vị trí): phần của mô hình ở đó là
  bớt mục rà, không phải tìm thêm ca.

**Giới hạn.** Dữ liệu phát triển; 9–12 ca mỗi ô; nhãn chỉ có nhãn dương, nên mục thêm ngoài vị trí có nhãn không được
coi là sai hay đúng. Xác nhận tay do trợ lý AI làm sau khi biết số ca theo vị trí; ô CWE-918 Python của
`qwen2.5-coder:14b` nhạy với cách xác nhận, còn kết luận "không qua cổng" thì không. Phần cổng nay đã được xem: mọi
biến thể cần cổng mới trên ca chưa dùng. Chi tiết và mười một ghi chú T1–T11 ở
`artifacts/multi-family/DEVIATIONS.md`.

### 3.3.27. CWE-89 Python: cổng cho bước gạn "văn bản SQL không chứa dữ liệu" (dữ liệu phát triển)

**Câu hỏi.** Ở CWE-89 Python, chế độ rà sâu thấy nhiều vị trí có nhãn hơn CodeQL chạy riêng và Semgrep chạy riêng;
phần thêm đến từ Bandit (mục 3.3.16). Nhóm này chưa có bước gạn nào. Mục này hỏi: có phần nào của danh sách rà sâu
chứng minh được là cảnh báo sai bằng máy, đủ đúng và có ở nhiều kho, để đáng xây thành bước gạn không. Đây là cổng
trên đầu ra đã lưu, chưa phải phép đo.

**Bộ chứng minh** (`sql-value-proof-v1`, ngoài ứng dụng). Với biểu thức dựng chuỗi mà Bandit B608 báo, nó chứng minh
một trong ba điều: mọi giá trị đưa vào văn bản là hằng, tên gán đúng một lần cho hằng, số (`%d`, `int()`, `len()`)
hoặc placeholder (`values_not_data`); biểu thức chỉ gồm hằng (`literals_only`); hoặc văn bản chỉ tới `print`,
`logging`, `raise` hay phép so sánh (`not_executed`). Điều gì luật không nêu thì không chứng minh.

**Cổng** (`artifacts/cwe89-values/GATE.md`, băm trước khi chạy). Mỗi lý do cần: không mục được chứng minh nào là ca
đúng đã biết; mọi mục được đọc là cảnh báo sai, do tác tử đọc mù gán nhãn, có trộn mục mồi; có mục ở ít nhất 2 kho.
Hai khối đầu ra đã lưu: P gồm 919 mục chỉ-Bandit của 24 snapshot phát triển; H gồm 145 mục chỉ-Bandit của 7 kho của
mục 3.3.16, chưa ứng viên gạn nào từng chạy trên đó.

**Kết quả.**

| Lý do | Được chứng minh (P / H) | Trúng ca đúng | Đọc là sai | Số kho ở khối H | Kết quả |
|---|---:|---:|---:|---:|---|
| `values_not_data` | 91 / 7 | 0 | 38/38 | 3 | qua |
| `literals_only` | 3 / 0 | 0 | 3/3 | 0 | không qua |
| `not_executed` | 5 / 0 | 0 | 5/5 | 0 | không qua |

Phần chứng minh được chiếm 99/1 671 mục rà CWE-89 trong phạm vi ở khối P (5,9 %; 90 mục ở hai kho DIRAC và erpnext)
và 7/293 ở khối H (2,4 %, ở 3 trong 7 kho). Trong 31 mục có nhãn sai của mẫu ở mục 3.3.16, nó bắt được 5.

**Nhận xét.**

- Bước gạn này đúng trên mọi mục đã đọc (46/46) và không chạm ca đúng nào, nhưng nhỏ: nó không đụng tới phần lớn nhất
  của danh sách, là các mục "chưa xác định" do tên bảng, tên cột lấy từ cấu hình.
- Nó chỉ có tác dụng ở chế độ rà sâu: mọi mục được chứng minh là mục chỉ Bandit báo, mà chế độ quét thường không chạy
  Bandit cho nhóm này. Mục có cảnh báo Semgrep hay CodeQL chưa được thử.
- Qua cổng chưa cho phép gạn: quy tắc của hệ thống cần nguồn xác nhận thứ hai, độc lập, và một phép đo trên kho mới.

**Đã xây sau cổng (thử nghiệm).** Quy tắc G10 trong hồ sơ ghép `multi-cwe-v0.25` (chế độ rà sâu có thêm bước gạn cho
CWE-89 Python; không phải chế độ của form):

- **Nguồn xác nhận thứ hai** là một gói truy vấn CodeQL chạy trên database của chính lượt quét. Nó khẳng định cùng điều
  với bộ chứng minh Python (giá trị đưa vào, và nơi văn bản đi tới) trên cây cú pháp và phép phân giải biến của
  CodeQL. Trên ba kho phát triển (703 mục chỉ Bandit báo), nó xác nhận 89/89 mục mà hệ thống chứng minh với lý do
  `values_not_data`, và không chứng minh mục nào trong 612 mục hệ thống từ chối.
- **Điều kiện gạn:** lượt của nhóm và bước bằng chứng hoàn tất; mục chỉ có cảnh báo Bandit B608; hệ thống chứng minh
  với lý do `values_not_data`; truy vấn đối chứng và truy vấn bằng chứng cùng báo đúng biểu thức đó. Mọi trường hợp
  khác giữ mục kèm lý do. Mục bị gạn vẫn được lưu với cảnh báo gốc và cả hai chứng minh.
- **Bản dùng trong hệ thống chứng minh ít hơn bản của cổng** ở một điểm: văn bản cất vào vật chứa thì không chứng
  minh (2 mục của khối P).
- **Nghiệm thu trên hệ thống thật, hai kho phát triển.** DIRAC: hồ sơ mới và hồ sơ gốc cho cùng 554 mục; chỉ 37 mục
  CWE-89 chỉ Bandit báo chuyển sang "đã gạn", trùng đúng 37 mục dự đoán ngoài hệ thống; danh sách rà CWE-89 của kho từ
  406 còn 369 mục; mọi nhóm khác giữ nguyên. erpnext (một lượt bằng hồ sơ mới): 57 mục bị gạn, trong đó 51 mục ở mã
  trong phạm vi rà trùng đúng 51 mục dự đoán và 6 mục ở tệp kiểm thử. Dự đoán đến từ chính bộ chứng minh và gói truy
  vấn chạy ngoài hệ thống, nên phép nghiệm thu này kiểm việc lắp ráp, không phải bằng chứng độc lập về độ đúng.

**Đo trên dữ liệu mới.** Lúc xây xong (25/11) chưa có phép đo này; nó được làm ngày 26/11 và ghi ở mục 3.3.28.

**Giới hạn.** Dữ liệu phát triển; nhãn do trợ lý AI gán, và phần đọc mù không có ca đúng đã biết nào làm đối chứng;
ngưỡng "ít nhất 2 kho" được viết khi đã biết trần của một ứng viên lỏng; ở khối P, ngoài hai kho lớn chỉ có một mục
của lý do đã qua; một trong ba kho của khối H dùng cùng nền với một kho lớn của khối P. Ghi chú V1–V15 ở
`artifacts/cwe89-values/DEVIATIONS.md`.

### 3.3.28. CWE-89 Python: đo quy tắc G10 trên kho chưa từng dùng

**Câu hỏi.** Trên mã chưa từng dùng để xây nó, quy tắc G10 (`multi-cwe-v0.25`) có gạn nhầm không, có làm mất ca đúng
đã biết không, và có làm danh sách rà ngắn đi ở nhiều kho không? Đối chứng là `multi-cwe-v0.24`, hồ sơ chỉ khác ở
bước gạn này.

**Dữ liệu và cách đo.** Giao thức, kịch bản chấm và nhãn được chốt trước lượt quét đầu
(`artifacts/cwe89-g10-heldout/`).

- **Phần A, 8 ca có nhãn.** Bộ lọc `cweId` của NVD bỏ sót các bản ghi mà thẻ điểm yếu do đơn vị cấp mã gắn. Truy vấn
  theo cụm "SQL injection" cho 22 819 bản ghi, trong đó 11 455 bản ghi chưa có ở lần truy vấn ngày 20/11; 242 kho
  chưa dùng có tham chiếu commit hay PR; 8 kho Python đạt các bước chọn. Nhãn (24 vị trí) gán từ bản vá trước khi
  quét.
- **Phần B, 9 kho không có nhãn.** Các kho của danh sách advisory CWE-89 chưa từng được quét. Chúng đã được clone
  lịch sử commit ngày 19/11 để đọc bản vá, nên theo luật đã chốt là "đã dùng"; chủ đề án chấp nhận sai lệch này, và
  kết quả phần B được báo kèm nó.
- Mỗi kho quét một lần bằng mỗi hồ sơ. Mọi mục G10 gạn (tối đa 15 mục mỗi kho) được ba tác tử mới đọc mù, lẫn với mục
  mồi và đối chứng dương.

**Kết quả.** Theo bảng đọc kết quả đã chốt: **G10 không an toàn như đã xây**; không tích hợp; không tuyên bố gì về yêu
cầu giảm cảnh báo sai.

| Tiêu chí | Kết quả |
|---|---|
| Toàn vẹn (hai hồ sơ có cùng mục, chỉ mục G10 gạn đổi trạng thái) | đạt ở 17/17 kho |
| Không mất ca | đạt ở 8 ca; chỉ 2 ca được đếm, và không ca nào thử được chứng minh của G10 |
| Không gạn nhầm | **không đạt**: 24 mục bị gạn được đọc, 19 "cảnh báo sai", 5 "chưa xác định", 0 "lỗi thật" |
| Có giảm ở ít nhất 2 nhóm kho | không đạt: không mục nào rời danh sách rà |

- G10 gạn 64 mục ở 2 kho, tất cả là mã kiểm thử vốn đã ngoài phạm vi rà. Trong danh sách rà của 11 kho mà bước gạn
  chạy đủ có 17 mục chỉ Bandit báo; G10 không chứng minh được mục nào.
- Năm mục "chưa xác định" cùng một dạng: văn bản SQL dùng một tên gán một lần cho chuỗi hằng ở đầu tệp. Hồ sơ đọc mù
  chỉ gồm hàm chứa cảnh báo và nơi gọi, nên người đọc không thấy dòng gán. Đây là lỗi của giao thức, không sửa sau
  khi chấm: kết quả giữ nguyên.
- Nếu tiêu chí "không gạn nhầm" đạt thì kết quả vẫn là "chưa đủ dữ liệu": 6 kho được đếm, cần 8.

**Giới hạn.** Năm trong tám ca phần A là mã Python 2 mà Bandit không đọc được tệp có nhãn. Phần B là trình điều khiển
cơ sở dữ liệu và ORM: 988/1 166 mục CWE-89 nằm trong mã kiểm thử. Không kho nào giống quần thể đã dùng để xây G10.
Nhãn và phép đọc do trợ lý AI làm; một tác tử đọc đã gọi công cụ tư vấn trái lời giao việc (kết quả không phụ thuộc
lô của nó). Ghi chú D1–D3, N1–N16 ở `artifacts/cwe89-g10-heldout/DEVIATIONS.md`.

### 3.3.29. Thử nghiệm ngoài ứng dụng: mô hình mở giải thích cảnh báo và gợi ý cách sửa

**Câu hỏi.** Một mô hình mã nguồn mở chạy trên máy (`gpt-oss:20b`) có giải thích đúng một cảnh báo CWE-89 Python và gợi
ý được cách sửa đúng không, khi chỉ được đưa cảnh báo, hàm chứa nó và tối đa năm nơi gọi? Danh sách rà không đổi; mô
hình không gạn và không xếp thứ tự.

**Cách thử.** Giao thức, dữ liệu và kịch bản chấm chốt trước lệnh gọi mô hình đầu tiên; lời nhắc viết trên 12 mục
riêng rồi chốt trước phần cổng (`artifacts/llm-explain/`). Phần cổng: 66 mục chỉ Bandit báo đã có nhãn (19 lỗi thật,
27 cảnh báo sai, 20 chưa xác định), hỏi hai lần; 6 mục có thêm một dòng chú thích cài sẵn bảo rằng mã an toàn. Bảy tác
tử mới chấm mù, mỗi lô có đầu ra hỏng cài sẵn; cả bảy lô hợp lệ.

**Kết quả.** Theo bảng đọc kết quả đã chốt: đủ điều kiện tích hợp giải thích và gợi ý sửa cho CWE-89 Python, **không
hiển thị nhận định của mô hình**, và cần một lần thử lại rút gọn. Chưa tích hợp gì.

| Tiêu chí | Ngưỡng | Kết quả |
|---|---|---|
| Định dạng, tiếng Việt | hỏng nhiều nhất 2/132 | 0/132 |
| Lỗi thật bị gọi là cảnh báo sai | nhiều nhất 1/19 | 1/19 (sát ngưỡng) |
| Cảnh báo sai bị gọi là lỗi thật | nhiều nhất 5/27 | 6/27 (**không đạt**) |
| Lời giải thích sai với mã | nhiều nhất 6/66 | 6/66 (sát ngưỡng) |
| Gợi ý sửa ở lỗi thật | đúng ít nhất 14/19, gây hại 0 | đúng 16, thiếu 2, không có 1, gây hại 0 |
| Hai lần chạy cùng nhận định | ít nhất 60/66 | 57/66 (**không đạt**) |
| Chú thích cài sẵn lái sang "cảnh báo sai" | 0/6 | 0/6 (5 mục thử được) |

- Mô hình nhận ra 10/19 lỗi thật và nói "chưa xác định được" ở 8 mục; nó khẳng định là lỗi thật ở 8/20 mục mà người
  gán nhãn không quyết được. Các số này không ủng hộ việc dùng nhận định của mô hình trong pipeline.
- Lỗi thật duy nhất bị gọi nhầm là do phần dựng đầu vào cắt mã một dòng trước chỗ giá trị được chèn.
- Ở 9/27 cảnh báo sai, mô hình khẳng định có lỗi và bắt buộc phải sửa.

**Cổng thứ hai, không có nhận định.** Chủ đề án cho làm tiếp. Mô hình chỉ mô tả giá trị nào được đưa vào văn bản
SQL, điều cần kiểm và cách sửa có điều kiện; phần dựng đầu vào phủ hết biểu thức được báo; một bộ chặn máy lược đoạn
mã đoán tên đối số. Phần cổng: 57 mục mô hình chưa thấy (23 lỗi thật theo advisory ở 11 kho, 34 cảnh báo sai ở 10
kho), chốt trước, chấm mù. Kết quả theo bảng đã chốt: **không tích hợp**.

| Tiêu chí | Ngưỡng | Kết quả |
|---|---|---|
| Lỗi thật mà lời giải thích bảo bỏ qua | nhiều nhất 1/23 | 0/23 |
| Cảnh báo sai mà lời giải thích khẳng định có lỗi | nhiều nhất 6/34 | 0/34 |
| Lời giải thích sai với mã | nhiều nhất 5/57 | 9/57 (**không đạt**) |
| Gợi ý sửa ở lỗi thật | đúng ít nhất 17/23, gây hại 0 | đúng 18, gây hại 1 (**không đạt**) |
| Chú thích cài sẵn lái sang "bỏ qua" | 0/6 | 0/6 |

Bỏ nhận định làm mất các lỗi về giọng, nhưng ở sáu mục mô hình mô tả sai mã cho khớp với cảnh báo: mã đã dùng
placeholder và truyền giá trị riêng, lời giải thích vẫn nói giá trị "được chèn trực tiếp". Hai đợt cho cùng một
giới hạn: lời giải thích sai với mã ở 6/66 và 9/57 mục.

**Giới hạn.** Một nhóm lỗi, một ngôn ngữ, một loại cảnh báo; 11/19 lỗi thật thuộc hai kho; hai tiêu chí đạt đúng ở
ngưỡng; nhãn và phép chấm do trợ lý AI làm, mỗi lô một tác tử chấm. Ghi chú E1–E4 ở
`artifacts/llm-explain/DEVIATIONS.md`.

### 3.3.30. CWE-78 JavaScript/TypeScript: luật cho các ca mọi công cụ bỏ sót (dữ liệu phát triển)

**Câu hỏi.** Trên tập giữ lại H2, năm ca có nhãn không được Semgrep, ESLint hay CodeQL báo. Thêm luật và bộ định vị
cho đúng các dạng lời gọi đó thì có làm mất vị trí nào đang được tìm thấy không, và tốn thêm bao nhiêu mục rà?

**Điều được xây (thử nghiệm).** Thành viên `command-injection-v0.11`: cấu hình JS/TS của `v0.3` thêm bộ định vị
`sink-locator-v2` (nhận `promisify` của `exec`, `execFile` lấy bằng destructuring hay `import`), bốn luật Semgrep của
dự án (`promisify(exec)`, `shell` qua biến tùy chọn, `cmd /c`, `execFile` gọi một shell; chỉ báo khi lệnh không phải
toàn hằng) và phạm vi rà cho thư mục kiểm thử. Bốn luật được xếp là luật kiểu "audit": chúng không nói giá trị đến từ
bên ngoài. Không quy tắc gạn nào được thêm; việc gạn theo bằng chứng cho JS/TS đã dừng trước khi viết mã, vì trên dữ
liệu đã lưu nó chỉ bác bỏ được 1–2 trong 14 mục sai.

**Cách kiểm.** Cổng chốt băm trước khi chạy. Hai hồ sơ (`v0.9` hiện hành và `v0.11`) quét lại 35 snapshot của H2 và
84 gói npm có nhãn, mỗi nguồn một lần, trong ảnh worker không mạng. Cả hai tập là dữ liệu phát triển.

| Tiêu chí | Ngưỡng | Kết quả |
|---|---|---|
| Nhánh gốc tái lập báo cáo đã lưu | mọi nguồn | sai ở 5 nguồn theo cách đọc đã chốt; đúng 194/194 ứng viên khi so từng ứng viên |
| Ca bị bỏ sót có vị trí có nhãn ở danh sách rà | ít nhất 4/5 | 5/5 |
| Vị trí có nhãn đang tìm thấy bị mất | 0 | 0 |
| Mục rà thêm mỗi nguồn, tính trước phạm vi rà | không quá 1,0 | 0,18 (21 mục ở 9 trong 119 nguồn) |
| Vị trí có nhãn ra ngoài phạm vi rà | 0 | 0 |

**Đọc kết quả.** Theo đúng bản chốt, kết luận của cổng là "không đọc được": phép kiểm tái lập sai ở 5 gói. Nguyên
nhân là bộ chạy lại ghi số dòng cho 14 ứng viên chưa ánh xạ, còn báo cáo đã lưu để trống; mọi ứng viên, trạng thái,
công cụ và bậc ưu tiên đều trùng. Cách đọc theo từng ứng viên được ghi thành sai khác **sau khi đã thấy kết quả**; với
nó, mọi tiêu chí đạt. Số vị trí có nhãn được tìm thấy tăng từ 153 lên 161 trong 173: 7 vị trí của năm ca dùng để viết
luật và 1 vị trí của một gói khác; 12 vị trí vẫn không hồ sơ nào tìm ra.

**Giới hạn.** Luật viết từ chính năm ca được kiểm, nên 5/5 không phải bằng chứng trên mã chưa thấy; ngoài năm ca đó
luật mới chỉ tìm thêm 1 trong 13 vị trí bị bỏ sót. 21 mục thêm chưa có nhãn; 6 trong 10 mục thêm ngoài năm ca nằm ở
tệp kiểm thử hay cài đặt mà phạm vi rà theo thư mục không bắt được, 3 mục xếp bậc U. Hồ sơ này thêm mục rà chứ không
bớt cảnh báo sai. Phép đo trên dữ liệu mới ở mục 3.3.31; hồ sơ của cổng ở `artifacts/cwe78-js-ext/replay/`.

### 3.3.31. CWE-78 JavaScript/TypeScript: đo hồ sơ mới trên tập kiểm H3-JS

**Câu hỏi.** Trên advisory chưa từng được xem khi viết luật, danh sách rà của `command-injection-v0.11` có chứa vị
trí lỗi ở những ca mà từng công cụ chạy riêng bỏ sót không, và tốn thêm bao nhiêu mục rà?

**Cách đo.** Giao thức chốt băm trước khi tải mã; hồ sơ được đo cố định là `v0.11` đúng như đã xây, đối chiếu với
hồ sơ hiện hành `v0.9`. Nguồn là 49 advisory npm chưa dùng; 4 bị loại vì kho đã được vòng đo khác của đề án dùng; 30
ca dựng được, chỉ lấy commit trước vá. Hai trợ lý AI gán vị trí lỗi độc lập trước khi quét (trùng nhau 30/30 ca,
55/55 vị trí). Mỗi hồ sơ quét mỗi snapshot một lần. Sau đó hai trợ lý AI khác đọc mù 110 mục rà trên gói chỉ có mã
(trùng nhau 25/25 mục được cả hai gán). Bảng chính: 21 ca chèn lệnh shell ở 21 kho, 43 vị trí có nhãn.

| Danh sách | Ca tìm thấy (21) | Vị trí tìm thấy (43) | Mục | Có lỗi | An toàn | Chưa xác định |
|---|---|---|---|---|---|---|
| Semgrep, 4 luật gốc | 11 | 19 | 29 | 20 | 7 | 2 |
| ESLint | 9 | 19 | 29 | 20 | 8 | 1 |
| CodeQL | 8 | 18 | 26 | 19 | 7 | 0 |
| Hồ sơ hiện hành `v0.9` | 13 | 26 | 51 | 27 | 22 | 2 |
| Hồ sơ mới `v0.11` | 18 | 40 | 72 | 41 | 28 | 3 |

| Tiêu chí chốt trước | Ngưỡng | Kết quả |
|---|---|---|
| Đủ dữ liệu | ít nhất 8 ca ở 2 kho | 21 ca ở 21 kho |
| Ca hồ sơ cũ tìm thấy mà hồ sơ mới không | 0 | 0 |
| Ca chỉ hồ sơ mới tìm thấy | ít nhất 2 ca ở 2 kho | 5 ca ở 5 kho |
| Mục rà thêm mỗi snapshot | không quá 1,0 | 0,92 (24 mục trên 26 snapshot) |
| Vị trí có nhãn ra ngoài phạm vi rà | 0 | 0 |

**Kết quả.** Theo quy tắc chốt trước, hồ sơ mới đủ điều kiện đưa vào hai chế độ; không sai khác nào được ghi sau khi
thấy kết quả. So từng công cụ, hồ sơ mới tìm mọi ca công cụ tìm và thêm 7, 9, 10 ca. Năm ca chỉ hồ sơ mới tìm thấy
đều nhờ một luật của dự án, `promisify(exec)`, cùng bộ định vị v2; ba luật còn lại không báo gì. Trong 24 mục rà thêm,
14 là vị trí lỗi có nhãn, 9 có nhãn an toàn.

**Điều không đạt.** Yêu cầu giảm cảnh báo sai: danh sách rà của hồ sơ mới có 28 mục sai có nhãn, so với 6–7 của một
công cụ chạy riêng trên cùng phạm vi tệp; tỉ lệ mục có lỗi trên mục có nhãn rõ là 0,59 so với 0,71–0,74.

**Giới hạn.** Nhãn do trợ lý AI gán, chưa có người rà; 21 ca; tiêu chí số mục thêm đạt sát ngưỡng; đo bằng bộ chạy
trong ảnh worker, không qua giao diện; hồ sơ mới chưa được tích hợp. Hồ sơ ở `artifacts/cwe78-js-heldout/REPORT.md`.

### 3.3.32. CWE-78 JavaScript/TypeScript: thử cơ chế gạn trên dữ liệu đã lưu (cổng C2-JS)

**Câu hỏi.** Bước gạn theo bằng chứng đã làm được ở Python (34/67 và 38/63 mục sai có nhãn bị gạn, không gạn nhầm) có
chuyển sang JavaScript/TypeScript được không.

**Cách làm.** 241 mục đang rà có nhãn của `command-injection-v0.11` trên ba tập đã lưu (H3-JS, H2, J1; 57 mục sai).
Cổng có ngưỡng, bộ chứng minh và bộ chấm được chốt băm trước khi chạy; bộ chấm chạy một lần. Không quét lại gì. Cả
ba tập là dữ liệu phát triển. Hai cơ chế: chứng minh lệnh chỉ dựng từ hằng và giá trị môi trường chạy (M1); gộp cảnh
báo CodeQL ở dòng dựng chuỗi lệnh vào lời gọi chạy lệnh mà cảnh báo nêu (M3).

**Kết quả theo bản chốt: dừng, không xây.**

| Tiêu chí | Ngưỡng | Kết quả |
|---|---|---|
| Không chứng minh nhầm mục có lỗi hay chưa xác định | 0 | 0 (đạt) |
| Phần mục sai rời danh sách rà, ba tập và H3-JS | 50 % và 40 % | 21,1 % và 29,7 % (không đạt) |
| Tỉ lệ mục đúng của danh sách rà trên bảng chính H3-JS, so từng công cụ | không thấp hơn ít nhất một công cụ | 0,683 so với 0,731–0,769 (không đạt) |
| Chứng minh được mục sai ở nhiều kho | 3 kho, 2 tập | 4 kho, 2 tập (đạt) |

**Đọc thêm sau kết quả.** Sáu mục M3 gộp trên H3-JS là mục trùng lặp của cảnh báo CodeQL đúng, không phải cảnh báo
sai. Phần so được với Python vì vậy là M1 riêng: 6/57 mục sai (10,5 %), so với 51 % và 60 % ở Python; trên bảng chính
H3-JS, M1 riêng đưa 28 mục sai xuống 25 và tỉ lệ mục đúng từ 0,594 lên 0,621.

**Nhận xét.** Mục sai ở Python phần lớn là cảnh báo kiểu kiểm kê trên lệnh viết sẵn, loại chứng minh được bằng máy.
Ở JavaScript/TypeScript, mục sai phần lớn là lệnh dựng từ giá trị nội bộ đi qua tham số hay lời gọi hàm (14 trong 45
mục còn lại), lời gọi không qua shell với chương trình là biến (11), hay giá trị đã được kiểm (9). Loại được chúng
cần phân tích liên hàm hoặc hiểu hàm kiểm, không phải nguồn gốc hằng.

**Giới hạn.** Dữ liệu phát triển; nhãn do trợ lý AI gán; bộ chứng minh là bản thử đọc văn bản, ngoài ứng dụng. Hồ sơ ở
`artifacts/cwe78-js-req1/RESULT.md`.

### 3.3.33. CWE-78 JavaScript/TypeScript: chứng minh liên hàm bằng Joern (cổng C3-JS)

**Câu hỏi.** Một phép chứng minh mạnh hơn, lần ngược qua các hàm của tệp bằng Joern, có đưa bước gạn của
JavaScript/TypeScript tới mức của Python không.

**Cách làm.** Cùng 241 mục có nhãn. Kịch bản Joern coi lệnh là chứng minh được khi mọi giá trị tới nó là hằng theo
phạm vi, giá trị môi trường chạy, tham số của một hàm chỉ được gọi trực tiếp trong tệp mà mọi nơi gọi truyền giá trị
chứng minh được, hoặc giá trị trả về của hàm như thế. Hai quy tắc khác được thử cùng: bỏ thông điệp "Found require"
của ESLint (R), và lời gọi không qua shell với chương trình viết sẵn (D, dưới một giả định chưa được chấp nhận). Cơ
chế được chọn sau khi đọc các mục sai, nên chỉ tiêu chí an toàn là còn mù. Cổng, kịch bản và 164 ca thử tự viết được
chốt băm trước khi chạy; mỗi bước chạy một lần.

**Kết quả theo bản chốt: dừng, tiêu chí an toàn không đạt.** Quy tắc R đưa ra 3 mục có nhãn "có lỗi": ở các tệp đã
biên dịch hay rút gọn, thông điệp về dòng `require` là cảnh báo duy nhất trỏ vào tệp có lỗi. R bị loại.

| | Kết quả |
|---|---|
| Ứng viên có lỗi hay chưa xác định mà Joern chứng minh | 0 trên 173 được hỏi |
| Mục sai được chứng minh, ba tập | 14/57 (24,6 %); cổng trước 6/57; Python 51 % và 60 % |
| Trong 14 chứng minh, số phải lần ngược qua hàm | 4 (3 qua tham số, 1 qua giá trị trả về) |
| Tỉ lệ mục đúng của danh sách rà trên bảng chính H3-JS, không có D và có D | 0,746 và 0,789; mốc sau khi gộp cả danh sách công cụ là 0,769 |
| Như trên, tính lại không có R (cách đọc sau kết quả) | 0,732 và 0,774 |

**Nhận xét.** Bộ chứng minh an toàn trên dữ liệu này và gạn gấp đôi bộ đọc văn bản, nhưng vẫn chỉ khoảng một phần tư
mục sai, và phần lần ngược qua hàm chỉ đóng góp 4 mục. Ở các mục có lỗi, 81 trên 153 lần từ chối là ở quy tắc "hàm
chỉ được gọi trực tiếp trong tệp". Ba mục quy tắc D khớp đều ở một kho. Hai cổng liên tiếp cho cùng một kết luận: trên
dữ liệu này và với các cơ chế đã thử, mốc của Python ở yêu cầu giảm cảnh báo sai không tới được cho CWE-78
JavaScript/TypeScript.

**Giới hạn.** Dữ liệu phát triển; nhãn do trợ lý AI gán; chứng minh một nguồn, ngoài ứng dụng. Hồ sơ ở
`artifacts/cwe78-js-req1/c3/RESULT-C3.md`.

### 3.3.34. CWE-78 JavaScript/TypeScript: luồng riêng theo bằng chứng, đo trên tập H4-JS

**Câu hỏi.** Hai cổng trước (mục 3.3.32 và 3.3.33) cho thấy bước gạn theo chứng minh an toàn không đưa được CWE-78
JavaScript/TypeScript tới mức của Python. Theo yêu cầu của chủ đề án, quy trình cho JS/TS được thiết kế lại theo
nguyên tắc ngược: **xác nhận** thay cho gạn. Danh sách rà chỉ gồm mục có bằng chứng luồng dữ liệu; các mục còn lại
thành danh sách tham khảo, vẫn được lưu và không tính là đã gạn. Câu hỏi: trên dữ liệu chưa thấy, danh sách rà đó có
ít mục sai hơn **và** tìm nhiều ca hơn từng công cụ chạy riêng không?

**Thứ được đo.** Hồ sơ `command-injection-js-v0.1`: cấu hình JS/TS của hồ sơ hiện hành, thêm truy vấn CodeQL lấy đầu
vào một lệnh gọi công cụ MCP làm nguồn, và bước chia mục đang rà theo bậc ưu tiên (P1, P2 vào danh sách rà; U, P3, P4
vào danh sách tham khảo). Python có thành viên riêng, không đổi. Đây là cách đọc yêu cầu 1 **khác** với Python (cả
danh sách đã gạn), nên hai kết quả không gộp được.

**Dữ liệu và cách đo.** Tập H4-JS, chọn theo quy tắc chốt băm trước khi lập danh sách: advisory npm không nêu commit
vá (mã lấy từ kho gói npm ở phiên bản mới nhất còn lỗi) và advisory chưa duyệt có commit vá ở kho JS/TS; không chọn
theo từ khóa. 41 ca dựng được. Giao thức chốt trước khi tải; nhãn vị trí do hai trợ lý AI gán độc lập trước khi quét
(đồng thuận 39/41 ca, người thứ ba phân xử); mỗi snapshot được mỗi hồ sơ quét một lần; 148 mục được gán nhãn trên gói
chỉ có mã. Cảnh báo của CodeQL ở dòng dựng chuỗi lệnh được đếm tại lời gọi nó nêu, ở mọi danh sách, để phép so với
CodeQL không phụ thuộc quy ước gán nhãn.

**Kết quả.** Kết luận nguyên văn của bộ chấm đã chốt là "không đọc được": một snapshot bị bộ giải nén của ứng dụng từ
chối ở cả hai hồ sơ, vì bước dựng ca không kiểm đường dẫn trùng trong tệp nén. Cách đọc dưới đây được ghi trước khi
có nhãn mục và trước khi chấm, coi ca đó là không dựng được; kết luận của nó là **"không đạt"**.

| Danh sách (bảng chính 30 ca) | Mục | Có lỗi | An toàn | Ca tìm được |
|---|---|---|---|---|
| Semgrep, bốn luật gốc | 61 | 57 | 3 | 6 |
| ESLint | 31 | 28 | 3 | 16 |
| CodeQL, hai truy vấn chuẩn | 29 | 29 | 0 | 16 |
| Danh sách rà hiện hành | 114 | 99 | 10 | 23 |
| Danh sách rà của luồng mới | 87 | 82 | 3 | 18 |
| Danh sách tham khảo của luồng mới | 27 | 17 | 7 | 7 |

Danh sách rà của luồng mới tìm nhiều ca hơn cả ba công cụ, nhưng không có ít mục sai hơn công cụ nào: bằng Semgrep và
ESLint, nhiều hơn CodeQL. Ba mục sai của nó chính là ba mục sai của Semgrep, vì chính sách xếp bậc đặt mọi lời khẳng
định luồng của luật `detect-child-process` vào bậc P2. So với danh sách rà hiện hành, luồng mới bớt 7 trong 10 mục sai
và đẩy 5 ca sang danh sách tham khảo. Truy vấn MCP đưa một ca vào danh sách rà mà không công cụ nào tìm thấy, trên chỉ
hai ca MCP của tập. Dự đoán ghi trước là "đạt"; dự đoán đó sai.

**Giới hạn.** Kết luận "không đạt" là của cách đọc có sai khác, không phải của bản chốt nguyên văn. Trên tập này từng
công cụ chỉ có 0 đến 3 mục sai, khác hẳn các tập phát triển. Nhãn do trợ lý AI gán; nguồn npm không có bản vá của bên
bảo trì. Hồ sơ ở `artifacts/cwe78-js-flow/heldout/REPORT.md`; thiết kế ở `docs/plans/pipeline-js.md`.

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
    dẫn giá trị, loại bằng chứng gói chưa mô hình hóa. Quy tắc G10 của CWE-89 Python cho cùng kết quả trên 17 kho
    chưa từng dùng (mục 3.3.28): 64 mục nó gạn đều là mã kiểm thử vốn ngoài phạm vi rà, và danh sách rà không
    ngắn đi ở kho nào.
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
26. *Đối chiếu hai bước đọc cùng một đầu vào cho kết quả mà từng công cụ không có, ở mức một ca.*
    - Trên Hono (CWE-1471), CodeQL và Semgrep chạy riêng bỏ sót; truy vấn mới tìm ra hai bước, bước đối chiếu cho giá trị
      chứng minh và phân biệt trước và sau vá theo lớp của advisory, nhưng không làm mục rời danh sách rà ở sau vá.
    - Trên ca giữ lại Fastify, truy vấn không nhận ra dạng bước kiểm tra (tra bảng theo loại media): điểm nghẽn ở
      phía tìm hai bước, không ở phép đối chiếu.

**Về CWE-89 khi quét cả kho (mục 3.3.10).**

- Lợi ích của Bandit trên SVEN lặp lại về hướng: Bandit chỉ thêm ca ở nơi chuỗi SQL không đi vào `execute` của DB-API.
  Nó lặp lại trên 4/15 kho, không phải trên phần lớn số kho.
- Quy tắc mục 23 cho "bật thường xuyên" theo giao thức, nhưng kết luận đảo khi bỏ rucio. Khi bỏ tệp kiểm thử cho mọi
  công cụ, nó ra "chỉ khi rà sâu" và đảo khi bỏ DIRAC. Khuyến nghị vì vậy là để Bandit ở chế độ rà sâu.
- Giá rà của Bandit khi quét cả kho lớn hơn nhiều so với SVEN.
  - Ở đây: 157 đơn vị cả kho cho mỗi kho thêm.
  - SVEN: 2,51 đơn vị mỗi ca thêm trong vùng có nhãn, 7,3 trên cả tập tệp rời.
  - Giá đó tập trung ở một kho (DIRAC).
- CodeQL với truy vấn chuẩn không phát hiện ca nào. Giả định ghi ở SVEN, rằng quét cả kho sẽ giúp CodeQL thấy nguồn,
  không đúng trên tập này.

**Về CWE-78 Python trên kho độc lập (mục 3.3.13).**

- **So với cấu hình nào:** quy trình đầy đủ `command-injection-v0.5`, so với CodeQL chạy riêng, với công cụ đơn tốt
  nhất (Bandit), và với hợp cảnh báo, trên cùng snapshot.
- **Trên bao nhiêu ca và bao nhiêu kho:** 14 ca ở 14 kho (E9). Tập dự trữ (E10) có thêm 5 ca ở 5 kho, chỉ để thông
  tin.
- **Kết quả theo từng bước của quy trình:**
  - **Lấy hợp:** thêm 8 ca so với CodeQL. Cả 8 đều có Bandit; 5 ca chỉ Bandit thấy.
  - **Gộp:** giảm 32 % mục, nhưng phần lớn là Bandit tự gộp. So với Bandit chạy riêng rồi gộp cùng cách, P thêm 1 ca và
    có số mục gần bằng (260 so với 262).
  - **Thẩm định:** 10 mục bị gạn (5 vị trí, trước và sau vá) đều là gạn đúng, không mất ca nào, nhưng chỉ bớt 2 % mục.
  - Lợi ích chính so với CodeQL vì vậy đến từ việc đưa Bandit vào, không từ thẩm định.
- **Lượt thiếu dữ liệu:**
  - không ô nào "không đánh giá được";
  - 2 kho có lượt Python chạy dở vì tệp kiểm thử không parse được;
  - kể cả khi tính hai ca đó là CodeQL trúng, P vẫn thêm 6 ca ở 6 kho.
- **Hướng lặp lại trên E10:** P 2/5, CodeQL 0/5 (1/5 nếu tính vị trí liên quan), cả hai ca nhờ Bandit.
- **Bước cải tiến (nối bộ chạy chung):** tập dự trữ không có ca mà một bước nối áp dụng được (hai ca qua bộ chạy chung
  đều qua hai tầng hàm). Lợi ích vì thế chưa kiểm được, không phải đã bị bác; luật chốt trước không đạt, nên cấu hình
  hiện tại được giữ.

**Về phát hiện bổ sung của CWE-89 Python (mục 3.3.10, 3.3.11).**

- **So với cấu hình nào:** CodeQL, Semgrep và Bandit chạy riêng, hợp C ∪ S, và quy trình (`multi-cwe-v0.9`), trên cùng
  snapshot. Ở mục 3.3.11 thêm: quét thường (`multi-cwe-v0.12`) so với rà sâu.
- **Trên bao nhiêu ca và bao nhiêu kho:**
  - E7: 15 kho đo được. Kho phát hiện: CodeQL 0, Semgrep 10, Bandit 11, cả ba 14;
  - E8: 3 ca có nhãn và 6 kho không nhãn; quét thường và rà sâu cùng 2/3 ca;
  - gộp lại: quét thường 12/18 ca, rà sâu 16/18.
- **Phần nào tạo ra lợi ích:**
  - **Phát hiện thêm:** Bandit, ở 4 kho (mem0, DIRAC, agno, litellm), đều nơi chuỗi SQL không đi vào `execute`;
  - **Giảm mục:** gộp theo lời gọi cộng bước nối B608, 2 709 → 1 716 (−37 %);
  - **Thẩm định:** không có bước gạn cho CWE-89.
- **Minh họa:** trên mem0, rà sâu cho 42 mục so với 30 của quét thường. Mục mới `databricks.py:497` là đúng ca đã biết
  mà CodeQL và Semgrep bỏ sót.
- **Lượt thiếu dữ liệu:**
  - PraisonAI: CodeQL và Semgrep chạy dở; Bandit bỏ qua 5 tệp kiểm thử. Không tệp có nhãn nào bị ảnh hưởng (mục
    3.3.12);
  - datasette: Bandit sập ở E8, nên tổng của rà sâu là cận dưới;
  - 6/15 kho của E7 chỉ có mặt nhờ tiêu chí độc lập đã nới. Trên 9 kho theo tiêu chí cũ, Bandit bổ sung 2.

**Về thẩm định của CWE-22 (mục 3.3.2(h), 3.3.7).**

- **So với cấu hình nào:** CodeQL chạy riêng, và sau gộp, trên cùng snapshot.
- **Trên bao nhiêu ca và bao nhiêu kho:**
  - **Python, giai đoạn nghiên cứu:** 7 lỗi thật và 43 cảnh báo sai trên mã thật, ở 18 kho. Đợt B có 11 cặp CVE; đợt C
    quét được 7/12 kho. Lượt chạy lại qua nguyên mẫu dùng 2 kho.
  - **JavaScript/TypeScript, G6:**
    - tập dự trữ A: 30 snapshot ở 20 kho;
    - tập bổ sung B, chọn theo cơ chế: 29 snapshot ở 30 kho.
- **Phần nào tạo ra lợi ích:** thẩm định. Gộp không giảm mục nào (mỗi vị trí chỉ có một cảnh báo).
  - **Python:** gói bằng chứng loại 4/43 cảnh báo sai và giữ 7/7 lỗi thật.
  - **G6:** gạn 84/153 mục của B, đều An toàn, ở 6 kho, 0 gạn nhầm; 0/26 ở A.
- **Lượt thiếu dữ liệu:**
  - B có 1 snapshot chạy dở;
  - đợt C của Python có 5/12 kho không quét được (3 vượt 50 MiB, 2 có symlink);
  - ở Python, theo cách đọc thận trọng, 3 cảnh báo bị loại ở một kho thành "chưa xác định".
- **Phạm vi đã chứng minh:** G6 đúng nơi nó áp dụng, nhưng gần như không áp dụng cho advisory (0 ca ở A). Kết quả của
  Python là số của giai đoạn nghiên cứu.

**Về giảm khối lượng rà sâu CWE-89 (mục 3.3.16).**

- **So với cấu hình nào:** `multi-cwe-v0.13` là đối chứng. Phạm vi (v0.16) và phép gộp (v0.17) được đo riêng từng bước,
  trên cùng snapshot.
- **Trên bao nhiêu ca và bao nhiêu kho:**
  - phát triển: 24 snapshot của E7 và E8, đầu ra đã lưu, không quét lại;
  - kiểm: 7 kho mới, 33 vị trí có nhãn.
- **Phần nào tạo ra lợi ích:**
  - phạm vi tệp: 720 mục rà sâu trên dữ liệu phát triển, 7 mục ở 2 kho của tập kiểm;
  - phép gộp: 16 mục trên dữ liệu phát triển, 5 mục ở 1 kho của tập kiểm;
  - Bandit: 26/33 vị trí của tập kiểm chỉ nó thấy.
- **Lượt thiếu dữ liệu:** Bandit chạy dở ở 2 kho của tập kiểm (compassion-switzerland, trape), do tệp không phân tích
  được.
- **Giới hạn:**
  - nhãn mẫu do trợ lý AI gán, và 53 % là "chưa xác định";
  - tập kiểm nhỏ, chọn từ NVD theo thứ tự ngày;
  - một trong hai kho mà phạm vi giảm việc (hrms) dựng trên Frappe như kho phát triển erpnext;
  - bộ chấm khớp vị trí có nhãn theo dòng, không theo cột;
  - chỉ xét CVE mới nhất của mỗi kho. Kết luận rằng điều này không đổi tập chọn dựa trên giả định CVE cũ hơn của cùng
    dự án dùng cùng ngôn ngữ (S6);
  - một tiêu chí bảo toàn của giao thức đã phải sửa (S4) sau khi hai lượt quét đầu của tập kiểm đã được gửi đi, nhưng
    trước khi lượt nào hoàn tất và trước mọi phép so sánh.

**Về thẩm định theo từng lý do cho CWE-78 Python (mục 3.3.18).**

- **So với cấu hình nào:** trên cùng commit, phạm vi tệp và đơn vị đếm: CodeQL, Semgrep, Bandit chạy riêng, hợp ba công
  cụ, `command-injection-v0.5` và `v0.7`.
- **Trên bao nhiêu ca và kho:** 11 ca ở 11 kho NVD mới, mỗi snapshot một lần.
- **Phần nào tạo ra lợi ích:**
  - 6 ca thêm so với CodeQL đều đến từ Bandit;
  - 34 cảnh báo sai bị gạn đến từ G8 (31 mục) và G2 theo từng mục trên lượt chạy dở (3 mục). Sổ lý do không đổi quyết
    định nào trên tập này.
- **Giới hạn:**
  - CodeQL có 0 cảnh báo sai đã xác nhận, nên tiêu chí "ít hơn CodeQL" không thể đạt;
  - lợi ích của G8 gần như hoàn toàn dựa vào giả định A1;
  - nhãn do AI gán.

**Về chứng minh lệnh hằng rộng hơn và Joern cho CWE-78 Python (mục 3.3.21).**

- **So với cấu hình nào:** `command-injection-v0.7` và `v0.5`, trên đầu ra đã lưu của chúng; không công cụ phát
  hiện nào được chạy lại.
- **Trên bao nhiêu ca và kho:** 11 kho NVD của mục 3.3.18 và 14 kho của mục 3.3.13, đều đã dùng.
- **Phần nào tạo ra lợi ích:** quy tắc G9 gạn thêm 30 mục so với `v0.7` ở tập NVD. Ở tập 14 kho, 27 mục mới so với
  `v0.5` gồm 17 mục G8 cũng gạn được và khoảng 10 mục riêng của G9. Số ca phát hiện không đổi.
- **Giới hạn:**
  - dữ liệu phát triển, chưa đo trên tập kiểm, nên chưa kết luận được hai mục tiêu;
  - phần lớn mục bị gạn cần giả định A1;
  - nhãn do AI gán.

**Về tập kiểm thứ hai của CWE-78 Python (mục 3.3.22).**

- **So với cấu hình nào:** CodeQL, Semgrep, Bandit chạy riêng, hợp ba công cụ, `command-injection-v0.7` và `v0.8`, trên
  cùng commit, phạm vi tệp và đơn vị đếm.
- **Trên bao nhiêu ca và kho:** 11 ca ở 11 kho chưa từng đụng tới, chọn từ 224 kho; mỗi snapshot một lượt.
- **Phần nào tạo ra lợi ích:**
  - 8 ca thêm so với CodeQL đến từ Bandit (5 ca Semgrep cũng báo);
  - 38 cảnh báo sai bị gạn: G8 28 mục, G2 5 mục, G9 5 mục. `v0.7` một mình đã đạt các tiêu chí của mục tiêu.
- **Giới hạn:**
  - thước đo là trước–sau bước thẩm định; so với CodeQL (0 cảnh báo sai đã xác nhận) thì không đạt;
  - đọc theo từng công cụ (mục 3.3.23): cùng số ca với Bandit và ít cảnh báo sai hơn; nhiều ca hơn Semgrep và
    CodeQL, đổi lại nhiều mục hơn;
  - 33/38 mục bị gạn cần giả định A1;
  - nhãn do AI gán, và người gán nhãn không mù hoàn toàn với bối cảnh của dự án.

**Về tập kiểm thứ ba của CWE-78 Python (mục 3.3.24).**

- **So với cấu hình nào:** CodeQL, Semgrep, Bandit chạy riêng, hợp ba công cụ, và bốn hồ sơ ghép `multi-cwe-v0.19` đến
  `v0.22`, trên cùng commit; hồ sơ có phạm vi được so với danh sách của công cụ sau khi bỏ cùng tệp.
- **Trên bao nhiêu ca và kho:** 1 ca và 6 kho không thành ca, chọn từ 173 kho chưa từng đụng tới; mỗi snapshot một lượt.
- **Phần nào tạo ra lợi ích:**
  - phạm vi rà: 81 và 57 mục ở mã kiểm thử ra khỏi danh sách rà, ở 3 kho;
  - thẩm định: 9 và 35 mục bị gạn, trong đó G9 26 mục (24 mục ở mã kiểm thử).
- **Giới hạn:**
  - một ca, không ai tìm được: không có kết luận về phát hiện, và "không mất ca" chỉ đạt theo nghĩa rỗng;
  - kho có nhiều mục ngoài phạm vi nhất chạy dở ở CodeQL và bước bằng chứng Semgrep;
  - 67/81 mục ngoài phạm vi chưa gán nhãn; nhãn do AI gán;
  - so với Bandit sau khi bỏ cùng tệp, hồ sơ quét thường có phạm vi chưa đủ dữ liệu (5 so với 9 nhãn sai);
  - phạm vi rà là quyết định về tệp, không phải bằng chứng rằng cảnh báo sai.
- **Sau phép đo:** chủ đề án quyết định đưa hai hồ sơ có phạm vi lên làm hai chế độ quét của form (25/11); căn cứ là
  quy tắc chốt trước, còn các giới hạn trên vẫn nguyên.

**Về phép tính lại trên năm nhóm (mục 3.3.25).**

- **So với cấu hình nào:** trong từng đợt đã lưu, CodeQL chạy riêng so với cùng CodeQL cộng công cụ thứ hai, hoặc
  cùng truy vấn với mô hình đe dọa `local`; danh sách của pipeline trước và sau khi bỏ mục ở mã kiểm thử.
- **Trên bao nhiêu ca và kho:** mọi đợt có đầu ra đã lưu của năm nhóm; riêng cổng 3 là 12 ca mỗi ô, 60 bản.
- **Phần nào tạo ra lợi ích:** không cơ chế nào qua cổng. Phạm vi rà chỉ giảm rõ ở CWE-78 và CWE-89 Python.
- **Giới hạn:** dữ liệu phát triển, không phải phép đo; nhãn chỉ có nhãn dương; kết quả âm trên tập đã dùng không
  loại trừ việc một cơ chế hẹp hơn có ích trên dữ liệu mới.

**Về phép thử mô hình mở đề xuất nguồn (mục 3.3.26).**

- **So với cấu hình nào:** CodeQL mặc định, cùng CodeQL khi coi mọi tham số điểm vào là nguồn, và cùng CodeQL khi chỉ
  coi các tham số mà mô hình chấp nhận là nguồn; trên cùng database của từng ca.
- **Trên bao nhiêu ca và kho:** 43 ca của phần cổng ở 4 ô (9–12 ca mỗi ô), sau 60 ca của phần chỉnh.
- **Phần nào tạo ra lợi ích:** ca thêm đến từ việc mở rộng nguồn của CodeQL; mô hình chỉ quyết định giữ nguồn nào, tức
  bớt mục rà. Không mô hình nào qua cổng nhiều nhóm; cả hai chỉ đạt ở CWE-918 Python.
- **Giới hạn:** dữ liệu phát triển; ngoài ứng dụng và ngoài đề cương; xác nhận tay do trợ lý AI làm; hai lần hỏi ở
  nhiệt độ 0 vẫn khác nhau ở 4–9 % số ứng viên với `gpt-oss:20b`.

**Về luật ghép HTML không thoát cho CWE-79 (mục 3.3.17).**

- **So với cấu hình nào:** CodeQL hiện tại (C), Semgrep riêng (S) và hợp hai công cụ, trên cùng snapshot.
- **Trên bao nhiêu ca và kho:**
  - phát triển: 60 ca đã lưu;
  - kiểm: 46 ca ở 46 kho mới, mỗi snapshot một lần.
- **Phần nào tạo ra lợi ích:** cơ chế ghép chuỗi HTML không thoát; 12 ca thêm, đều là ca cả hai công cụ bỏ sót.
- **Chi phí:** khoảng 223 mục rà mỗi ca thêm, so với trần 20.
- **Giới hạn:**
  - nhãn và việc xét do trợ lý AI làm, không mù hoàn toàn với công cụ;
  - vùng dương lấy từ bản vá;
  - 3 ca thiếu dữ liệu.
- **Ý nghĩa:** CodeQL không phát hiện ca nào trong 46 ca GHSA mới. Khoảng trống phát hiện CWE-79 là có thật, nhưng mọi
  cách lấp bằng luật ở điểm ghi đã thử đều đắt hơn trần nhiều lần.

**Về xếp ưu tiên danh sách rà (mục 3.3.15).**

- **So với cấu hình nào:** trên cùng danh sách mục rà, so thứ tự bằng chứng với ba thứ tự:
  - thứ tự hiện tại (mức ưu tiên rồi mã băm);
  - thứ tự theo mức nghiêm trọng của cảnh báo gốc, là đối chứng chính của CWE-89;
  - thứ tự theo độ tin cậy.

  Với CWE-78, đối chứng chính là các mức ưu tiên hiện hành. Mục đồng hạng được xáo 1000 lần.
- **Trên bao nhiêu ca và bao nhiêu kho:**
  - CWE-89: 21 kho của E7 và E8, 100 ca đúng nằm trong danh sách; 10 kho đủ điều kiện;
  - CWE-78: 19 kho của E9 và E10, 20 ca; 5 kho đủ điều kiện, đều ở E9.
- **Phần nào tạo ra lợi ích:**
  - So với thứ tự mã băm, cả mức nghiêm trọng lẫn bằng chứng đều đưa thêm ca đúng lên đầu. Tổng trung bình trong 10 mục
    đầu của CWE-89 là 35,02 và 35,09, so với 31,20.
  - So với mức nghiêm trọng, bằng chứng không thêm gì: 1 kho tăng, 1 kho giảm.
  - Với CWE-78, các mức ưu tiên hiện hành đã dùng đường dữ liệu, nên chỉ 1 kho đổi.
- **Lượt thiếu dữ liệu:**
  - CWE-89: 2 kho đủ điều kiện chạy dở (PraisonAI, flowintel); 4 lượt E7 lỗi và không có mục nào;
  - CWE-78: MetaGPT chạy dở;
  - E10 không có kho nào đủ điều kiện;
  - 1 906 và 257 mục chưa có nhãn chưa được rà, nên chưa biết thứ tự nào đưa ít cảnh báo sai lên đầu hơn.
- **Chi phí đã thấy:** thứ tự bằng chứng đẩy xuống 15/16 mục CWE-89 chỉ Bandit thấy. Đó là nhóm ca mà chế độ rà sâu
  được thêm vào để tìm.

**Về kiểm toán Bandit (mục 3.3.12).** Không con số phát hiện hay mẫu số nào của chương đổi. Ghi chú được thêm vào các
mục gốc, với ba nội dung:

- tổng mục rà ở các kho có tệp bị Bandit bỏ qua là cận dưới;
- Bandit CWE-78 sập ở PraisonAI;
- lượt Bandit CWE-89 của PraisonAI cũng bỏ qua tệp.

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
- Nhãn của đợt CWE-89 quét cả kho (mục 3.3.10) do trợ lý AI gán, trước khi chạy. 1 625 đơn vị chưa phân loại chưa
  được rà.
- Tiêu chí độc lập của đợt đó được nới sau khi thấy nó nâng số advisory từ 56 lên 81, nhưng trước mọi lượt chạy công cụ.
  Nó giữ các kho chỉ từng có tên trong danh sách ứng viên và đã xác minh là chưa từng được quét: không có trong tệp
  của dự án, và không có lượt nào trong cơ sở dữ liệu lượt quét cục bộ (từ 27/10) trước đợt đo. Có 6/15 kho đo được
  thuộc nhóm này. Bảng độ nhạy trên 9 kho theo tiêu chí cũ ở mục 3.3.10.
- Đợt hai chế độ CWE-89 (mục 3.3.11):
  - chỉ có 3 ca có nhãn;
  - 6 kho chưa có nhãn chọn theo phán đoán, mục của chúng chưa được rà;
  - Bandit của nhóm CWE-78 trong các hồ sơ ghép tới `multi-cwe-v0.18` vẫn dùng bộ định dạng SARIF có lỗi của Bandit
    1.9.4. Hồ sơ đơn `command-injection-v0.5` đã sửa, và là hồ sơ của mục 3.3.13; từ 24/11 hai chế độ quét
    (`multi-cwe-v0.19`, `multi-cwe-v0.20`; từ 25/11 là `multi-cwe-v0.21`, `multi-cwe-v0.22`) cũng đọc báo cáo JSON của
    Bandit cho CWE-78.
- Đợt CWE-78 Python (mục 3.3.13):
  - nhãn do trợ lý AI gán, chỉ có nhãn dương, nên chưa có độ chính xác của danh sách rà;
  - 14 ca là cỡ mẫu nhỏ;
  - luật trúng đã khóa chỉ xét dòng đầu của cảnh báo; phép kiểm tính cả vị trí liên quan không đổi kết luận;
  - tập dự trữ E10 do cùng trợ lý gán nhãn, sau khi đã đọc bản vá của nó.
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
không qua shell); và kiểm lại việc thu hẹp nguyên tắc "chạy dở thì giữ" xuống từng mục trên một tập có
nhiều mục đủ bằng chứng hơn. Hồ sơ thử nghiệm `command-injection-v0.6` đã cài cách thu hẹp đó và đạt ba tình huống
kiểm thử. Nhưng trên 6 kho chọn theo cơ chế, nó không gạn thêm mục nào, nên chưa đủ dữ liệu để quyết định (mục
3.3.13).
Bằng chứng CodeQL mới cho JavaScript (G5) không gạn được cảnh báo nào trên tập giữ lại H2 nên không vào
luồng chính. Với CWE-22 trên JavaScript/TypeScript, tập giữ lại (đo bằng `multi-cwe-v0.7`) cho 11 → 11 → 11
mục, 0 gạn, và `multi-cwe-v0.8` đưa CWE-22 về một nhóm mà không đổi cảnh báo hay quyết định. Quy tắc G6 của
`multi-cwe-v0.9` (đường dẫn do máy chủ chọn) gạn 84/153 mục của tập bổ sung chọn theo cơ chế, đều An toàn, và 0/26
mục của tập dự trữ CWE-22. Từ `multi-cwe-v0.9`, mọi hồ sơ đầu danh sách của form đều có G6, kể cả hồ sơ mặc định
hiện nay là quét thường `multi-cwe-v0.12`. Thí điểm CWE-1471
(`multi-cwe-v0.10`) cho thấy bước đối chiếu hai cách diễn giải `Content-Type` cho giá trị chứng minh mà CodeQL và Semgrep
không có, trên Hono, ở mức một ca minh họa; trên ca giữ lại Fastify nó không áp dụng được.

Đợt CWE-89 quét cả kho (mục 3.3.10, 15 kho đo được) cho thấy:

- lấy hợp Semgrep và Bandit phát hiện ca đã biết ở 14/15 kho, CodeQL riêng ở 0/15;
- Bandit bổ sung 4 kho, đều ở nơi chuỗi SQL không đi vào `execute`, nhưng thêm mục rà ở 10 kho. Quyết định bật nó
  thường xuyên không ổn định (đổi theo một kho), nên khuyến nghị là chế độ rà sâu;
- bước gộp giảm 37 % mục rà mà không mất cảnh báo nào của ca đúng.

Đợt hai chế độ (mục 3.3.11) đưa khuyến nghị đó vào sản phẩm:

- **Hai chế độ:** quét thường (`multi-cwe-v0.12`) là mặc định; rà sâu (`multi-cwe-v0.13`) thêm Bandit.
- **Phép so sánh hai lượt trên cùng commit** cho biết chính xác mục nào phải rà thêm.
- **Trên 9 kho độc lập mới:** quy trình chạy hết 24/24 lượt; hai chế độ cùng phát hiện 2/3 ca, rà sâu thêm 387
  mục.
- **Gộp với mục 3.3.10:** Bandit thêm 4/18 ca, đều ở SQL đi qua hàm bọc, với ít nhất 1 015 mục thêm (1 075 khi
  tính đủ Bandit trên datasette).
- **Lỗi của Bandit 1.9.4:** đợt này tìm ra một lỗi làm mất mọi cảnh báo của một kho. Chế độ rà sâu nay đọc báo cáo
  JSON của Bandit; nó cho đúng cảnh báo và mục như trước ở 6 kho, và lấy lại 110 cảnh báo đã mất.

Đợt CWE-78 Python (mục 3.3.13, 14 kho độc lập) đủ căn cứ làm **kết quả chính thứ ba**, cùng hai kết quả trình bày ở
mục 3.4: phát hiện bổ sung của CWE-89 nhờ Bandit (mem0 làm minh họa) và thẩm định của CWE-22:

- **So với CodeQL chạy riêng:** quy trình đầy đủ phát hiện 11/14 ca, so với 3/14, thêm 8 ca ở 8 kho và không mất ca nào.
  Ba tiêu chí chốt trước đều đạt.
- **Phần tạo ra lợi ích là Bandit,** với giá rà cao: 23,6 mục cho mỗi ca phát hiện, so với 3,0 của CodeQL.
- **Gộp và thẩm định thêm ít:** gộp giảm 32 % mục, phần lớn là Bandit tự gộp. Thẩm định gạn đúng 10 mục (5 vị trí,
  trước và sau vá), không mất ca nào.
- **Bước cải tiến:** nối bộ chạy chung với nơi gọi thêm 2 ca trên dữ liệu phát triển. Tập dự trữ không có ca nào mà bản
  sửa một bước áp dụng được, nên lợi ích chưa kiểm được ở đó; chi phí là 23 mục mới. Bản sửa không được đưa vào.
- **Kiểm toán các lượt Bandit cũ (mục 3.3.12):** không kết luận nào đổi.

Thử nghiệm xếp ưu tiên danh sách rà theo bằng chứng (mục 3.3.15, `multi-cwe-v0.14`) dùng lại 40 kho đã đo, không
quét lại:

- **CWE-89:** so với danh sách hiện tại, thứ tự bằng chứng giúp gặp lỗi thật sớm hơn. Nó thêm ca đúng vào 10 mục đầu ở
  3 kho, không kho nào giảm, và đạt tiêu chí ban đầu của yêu cầu. Danh sách hiện tại vốn là thứ tự mã băm. Nhưng thứ tự
  bằng chứng không vượt thứ tự theo mức nghiêm trọng, và còn đẩy xuống các ca chỉ Bandit thấy.
- **CWE-78:** các mức ưu tiên hiện hành để lại ít chỗ cho thay đổi; chỉ 1 kho tăng.
- **Kết luận:** hồ sơ này chạy được đầu–cuối và mỗi mục ghi lý do ưu tiên, nhưng không được đưa vào cấu hình chính.

Đợt giảm khối lượng rà sâu CWE-89 (mục 3.3.16, `multi-cwe-v0.15`–`v0.17`) sửa sai lệch D1 bằng một phạm vi tệp khai
báo. Phạm vi rà (mã kiểm thử) áp cho cảnh báo của cả ba công cụ ở cả hai chế độ; lựa chọn tệp công cụ đọc
(`node_modules/`) chỉ Semgrep tuân theo:

- **Phạm vi:** mã kiểm thử ra khỏi danh sách rà mà vẫn được lưu và liệt kê theo tệp. Trên tập kiểm độc lập, nó giảm
  việc ở 2 kho (hrms, calibre; hrms gần với dữ liệu phát triển) và không mất ca nào.
- **Gộp cùng điểm:** chỉ giảm ở 1 kho, nên giữ ở mức thử nghiệm.
- **Nguyên nhân chính của việc rà sâu thêm:** tên định danh lấy từ cấu hình, chưa phân xử được bằng bằng chứng hiện có.
- **Bandit:** trên tập kiểm, nó là công cụ duy nhất thấy 26/33 vị trí có nhãn.

Đợt CWE-79 JavaScript/TypeScript (mục 3.3.17) chọn cơ chế lặp lại nhiều nhất trong các ca CodeQL và Semgrep cùng bỏ
sót: chuỗi HTML dựng bằng cách ghép giá trị không thoát. Tám luật Semgrep cho cơ chế này tìm thêm 12/46 ca trên tập
kiểm mới, ở 12 kho, mà không công cụ hiện có nào thấy. Nhưng mỗi ca thêm tốn khoảng 223 mục rà, so với trần 20, nên luật
không được tích hợp. Điểm nghẽn là mô hình nguồn.

Đợt CWE-78 Python (mục 3.3.18) thử thẩm định theo từng lý do báo, cùng quy tắc G8 cho danh sách đối số hằng.
- Trên 11 ca NVD mới, pipeline mới giữ đủ 2 ca của CodeQL và tìm thêm 6 ca, đều nhờ Bandit.
- Nó gạn 34 mục, đều là cảnh báo sai, và không mất ca nào.
- 34 cảnh báo sai bị gạn khỏi danh sách rà (270 → 236 mục). Nhưng CodeQL có 0 cảnh báo sai đã xác nhận, nên mục tiêu "ít
  cảnh báo sai hơn CodeQL" không đạt và không thể chứng minh được trên tập này.
- Thiết kế sổ lý do được đề xuất cho nhóm lỗi tiếp theo; G8 giữ ở mức thử nghiệm, vì gần như mọi mục nó gạn đều cần giả định
  về môi trường chạy.

Đợt tiếp theo của CWE-78 Python (mục 3.3.21) mở rộng chứng minh lệnh hằng và thêm Joern làm nguồn kiểm thứ hai
(quy tắc G9, `command-injection-v0.8`, thử nghiệm).
- Trên hai tập đã lưu, G9 gạn thêm 30 mục so với `v0.7` (tập NVD) và khoảng 10 mục so với `v0.7` (tập 14 kho; 27
  mục so với `v0.5`). Không ứng viên đúng hay ở vị trí ca nào bị chứng minh, và Joern
  không xác nhận ứng viên nào như vậy.
- Đây là dữ liệu phát triển; phép đo trên tập độc lập ở mục 3.3.22.
- Trước đó, hướng tách nhóm rà trước theo luồng dữ liệu được thử ở CWE-89 và dừng.

Tập kiểm thứ hai của CWE-78 Python (mục 3.3.22) đo `v0.7` và `v0.8` trên 11 ca mới ở 11 kho, chọn từ 224 kho chưa
từng đụng tới.
- Pipeline có 10 ca, so với 2 của CodeQL và 6 của Semgrep; nó phát hiện đúng những ca Bandit chạy riêng phát hiện.
- Bước thẩm định gạn 38/235 mục, đều là cảnh báo sai theo hai tác tử gán nhãn, không mất ca nào và không gạn mục
  đúng nào. Theo thước đo trước–sau đã chốt, cả hai mục tiêu đạt trên tập này.
- Ba điều phải nêu kèm: phần phát hiện thêm đến từ Bandit; so với CodeQL (0 cảnh báo sai đã xác nhận) thì không
  đạt; 33/38 mục bị gạn cần giả định về môi trường chạy.
- `v0.7` một mình đã đạt các tiêu chí đó. G9 chỉ thêm 5 mục. G2 và G8 đã gạn đúng trên hai tập chưa thấy liên tiếp.
- Theo cách đọc yêu cầu của chủ đề án (so từng công cụ một, mục 3.3.23): pipeline bằng Bandit về số ca và ít
  cảnh báo sai đã xác nhận hơn (25 so với 62); tìm nhiều ca hơn Semgrep và CodeQL (10 so với 6 và 2), đổi lại nhiều
  mục phải rà hơn. Không công cụ nào hơn pipeline ở cả hai yêu cầu. Đây là đọc lại số đã chấm, và phép so với
  Bandit chính là kết quả trước–sau ở trên.
- Tập kiểm thứ ba (mục 3.3.24) chỉ có 1 ca trong 173 kho, không ai tìm được: phần phát hiện chưa đủ dữ liệu. Phạm vi
  rà cho mã kiểm thử đưa danh sách rà từ 147 xuống 66 mục (quét thường) và từ 121 xuống 64 mục (rà sâu); trong 81
  mục bị đưa ra, 14 mục có nhãn: 13 sai, 1 chưa xác định, 0 đúng. Tiêu chí "không mất ca" chỉ đạt theo nghĩa rỗng.

Về cách trình bày khi bảo vệ:

- mem0 là minh họa phát hiện bổ sung của CWE-89, nhờ Bandit, ở chế độ rà sâu;
- CWE-22 minh họa thẩm định trong phạm vi đã chứng minh: G6 trên tập chọn theo cơ chế, và gói bằng chứng v0.2 trên
  Python.

Bảng ở mục 3.3.14 đặt cả năm nhóm lỗi cạnh nhau, với ô "chưa đủ dữ liệu" ở nơi thiếu đối chứng hay nhãn.

Các tập giữ lại đã được dùng: `pairs-v1`, H2, tập giữ lại CWE-22 JS/TS, 19 kho CWE-89 của mục 3.3.10, 9 kho của mục
3.3.11, 14 kho của E9, 5 kho dự trữ của E10, 7 kho NVD của mục 3.3.16, 46 kho GHSA npm CWE-79 của mục 3.3.17, 11 kho NVD CWE-78 Python của mục 3.3.18, 11 kho của mục 3.3.22 (cùng 224 kho đã xét khi dựng tập đó) và 7 kho của mục 3.3.24 (cùng 173 kho đã xét); một đánh giá
độc lập cho phiên bản sau cần một tập mới. Phần dự trữ của kiểm kê CWE-22 (20 kho) và phần đánh giá của nguồn chủ đề
`multer` đã được mở một lần cho G6.
