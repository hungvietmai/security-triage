# CHƯƠNG 3: THỬ NGHIỆM VÀ ĐÁNH GIÁ KẾT QUẢ

Chương này đánh giá quy trình đã mô tả ở Chương 2 theo hai yêu cầu. Yêu cầu thứ nhất (R1) là danh sách người rà phải đọc có ít cảnh báo sai hơn danh sách của công cụ đối chứng. Yêu cầu thứ hai (R2) là quy trình tìm được nhiều ca lỗ hổng hơn công cụ đó. Mỗi yêu cầu được đọc riêng với từng công cụ một: CodeQL, Semgrep và công cụ bổ trợ theo ngôn ngữ (Bandit cho Python, ESLint với eslint-plugin-security cho JavaScript/TypeScript). So với một công cụ, quy trình được tính là hơn khi nó hơn ở cả hai yêu cầu. Kết luận chung "đạt" nghĩa là hơn ít nhất hai trong ba công cụ. Bằng nhau tính là không hơn. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:7-28 -->

Kịch bản chính là chèn lệnh hệ điều hành (CWE-78) trên Python và JavaScript/TypeScript; CWE-22, CWE-89, CWE-79 và CWE-918 được tóm trong một phần mở rộng. Kết quả được sắp theo nhóm lỗi và tập dữ liệu, không theo thứ tự các vòng đo.

## 3.1. Bộ dữ liệu và thiết lập thực nghiệm

### 3.1.1. Bộ dữ liệu đánh giá

**Hai loại dữ liệu.** *Dữ liệu phát triển* là mã đã được quét hoặc đọc trong lúc xây dựng quy trình. Kết quả trên đó chỉ cho biết quy trình xử lý thế nào những ca nó đã thấy. *Tập kiểm tra* là mã chưa từng được dự án quét hay đọc; tên gốc của vài tập dùng chữ "giữ lại" (*held-out*). Với mỗi tập kiểm tra, quy tắc chọn dữ liệu, giao thức, nhãn vị trí lỗi và bộ chấm được ghi và chốt bằng mã băm SHA-256 trước khi tải hoặc trước khi quét, trừ các trường hợp ghi ở Bảng 3.20 và Phụ lục A. Mỗi *snapshot* (bản mã nguồn của một kho tại một phiên bản xác định) được mỗi cấu hình quét đúng một lần. Lỗi tải, lỗi quét và kết quả bất lợi được giữ nguyên, không thay mẫu. Sau khi đo, tập đó trở thành dữ liệu phát triển và không được quét lại. <!-- nguồn: docs/research.md:827, docs/research.md:888-892 -->

**Nguồn của tập kiểm tra.** Ca được lấy từ khuyến cáo công khai (GHSA cho `pip` và `npm`, NVD có liên kết tới bản vá), bộ SecBench.js và vài ứng dụng luyện tập có lỗi đã công bố. Ở phần lớn tập, mỗi kho góp nhiều nhất một ca và snapshot được quét là phiên bản ngay trước bản vá. Ngoại lệ là SVEN (174 ca ở 56 kho, quét tại phiên bản sửa), OSSF (49 ca ở 38 kho), tập M (phiên bản mới nhất của kho) và các ứng dụng luyện tập của I1. <!-- nguồn: docs/plans/multi-cwe.md:2180-2186; docs/thesis/chuong-3-thuc-nghiem.md:1979; artifacts/cwe22-completion/REPORT.md:131-132 --> Bảng 3.1 liệt kê các tập kiểm tra của CWE-78.

**Bảng 3.1.** Các tập kiểm tra CWE-78 (đo một lần)

| Tập | Ngày | Ngôn ngữ | Nguồn | Cỡ |
|---|---|---|---|---|
| I1 + I3 | 14/11 | Python | Ứng dụng luyện tập | 4 kho, 7 vị trí |
| I1, phần JS | 14/11 | JS | dvna, nodejs-goof | 2 vị trí |
| I2 | 14/11 | JS | SecBench.js | 52 package; 43 vị trí ở lượt hoàn tất |
| `pairs-v1` giữ lại | 15/11 | Python, JS | Cặp CVE lỗi/vá | 16 cặp, 9 vị trí |
| H2 | 17/11 | JS | GHSA `npm` | 22 ca, 44 vị trí |
| E9; E10 | 20/11 | Python | GHSA `pip` | 14 ca ở 14 kho; 5 kho dự trữ |
| NVD-11 | 23/11 | Python | NVD | 11 ca, 17 vị trí |
| Tập kiểm tra thứ hai | 24/11 | Python | NVD, advisory `pip` (xét 224 kho) | 11 ca |
| Tập kiểm tra thứ ba | 24–25/11 | Python | NVD, advisory (xét 173 kho) | 1 ca; 7 kho được quét |
| H3-JS | 26/11 | JS | GHSA `npm` | 21 ca, 43 vị trí |
| H4-JS; H5-JS | 27/11; 29/11 | JS | Advisory `npm`, GitHub | Bảng chính 30 ca; 40 ca |
| H6-Py | 29/11 | Python | GHSA (xét 8 650 advisory) | Nhiều nhất 4 ca; không quét |
| H7-Py, H7-Inj | 30/11 | Python | Dữ liệu thật; lỗi cấy | Đang đo |

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A -->

Tập kiểm tra của bốn nhóm mở rộng được tóm ở Bảng 3.20. Một số tập chọn theo cơ chế mà quy tắc cần thử hoặc có tiêu chí độc lập bị nới (tập `multer` và tập M cho G6, E11, 6/15 kho của E7, phần B của G10), nên không đại diện cho kho thông thường. Tập `multer`, tập M và E11 chỉ được nhắc trong lời bình; E7 và G10 vẫn có dòng trong Bảng 3.20, và dòng đó ghi rõ phần dữ liệu bị nới. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1B -->

**Dữ liệu phát triển.** Bảng 3.2 nêu các tập phát triển chính; số liệu trên chúng chỉ dùng để giải thích thiết kế.

**Bảng 3.2.** Các tập dữ liệu phát triển chính (dữ liệu phát triển)

| Tập | Nội dung | Vai trò |
|---|---|---|
| OWASP BenchmarkPython, CWE-78 | 20 vị trí mã tổng hợp: 13 lỗi, 7 an toàn | Xây quy tắc gạn G1–G3 |
| `pairs-v1`, phần phát triển | 34 cặp CVE lỗi/vá | Thử `command-injection-v0.2` |
| 84 package npm | 122 mục có lỗi, 11 mục sai | Thử quy tắc G4 cho JS/TS |
| 36 snapshot Python | Cổng của thành viên Python mới và cổng v2 của H7 | Chọn cấu hình trước H6, H7 |
| CWE-22 | BenchmarkPython (nửa kiểm tra); đợt B gồm 11 cặp CVE | Xây và chỉnh `path-traversal-v0.2`, `v0.3` |
| CWE-89 | Chạy lại phép gộp trên SARIF đã lưu của SVEN; cổng 1–3 và cổng "văn bản SQL" | Thử gộp và quy tắc G10 |

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1C -->

**Nhãn.** Nhãn vị trí lỗi được gán trước khi quét. Nhãn của từng mục trong danh sách (có lỗi, an toàn, chưa xác định) được gán sau khi quét, theo gói đọc đã băm trước. Từ ngày 15/11, gần như mọi nhãn do trợ lý AI gán, thường là hai luồng độc lập của cùng một mô hình. Học viên chấp nhận cách gán nhãn và phân xử này nhưng chưa rà từng nhãn của các tập kiểm tra. Mức đồng thuận cao, ví dụ 64/65 ca và 56/56 mục ở H5-JS, vì thế chỉ cho thấy cách gán lặp lại được, không tương đương hai người độc lập cùng xác nhận. Nhãn mã thật của CWE-22 giai đoạn đầu do học viên xác minh, một lượt, không mù. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:7-28, artifacts/cwe78-js-h5/REPORT.md:50-65, docs/research.md:263-268, docs/thesis/README.md:229 -->

### 3.1.2. Môi trường và cấu hình chạy

Bảng 3.3 nêu môi trường chung của các phép đo.

**Bảng 3.3.** Môi trường và cấu hình chạy

| Thành phần | Giá trị |
|---|---|
| Công cụ phát hiện | Semgrep CE 1.178.0; CodeQL 2.27.1 (gói truy vấn `python-queries` 1.8.11, `javascript-queries` 2.4.6); Bandit 1.9.4; ESLint 10.15.0 với eslint-plugin-security 4.2.1 |
| Công cụ bằng chứng tùy chọn | Joern v4.0.690, chỉ cho quy tắc G9 ở chế độ rà sâu CWE-78 Python |
| Hạ tầng | Docker Compose trên máy cá nhân Windows, một người dùng; ảnh worker ghim theo mã băm ở nhiều lượt (ví dụ CWE-918, 17/11), không phải mọi lượt: một lượt trên dữ liệu phát triển dùng `security-triage-worker:latest` |
| Giới hạn mã nguồn | 50 MiB tải về, 200 MiB giải nén, 20 000 mục; từ chối path traversal và symlink ra ngoài |
| Thời gian tối đa một lượt | 13 740 giây (quét thường), 15 540 giây (rà sâu) |
| Chế độ hiện hành của biểu mẫu | Quét thường `multi-cwe-v0.26` (mặc định), rà sâu `multi-cwe-v0.27` |

<!-- nguồn: tools/pins.env, docs/research.md:883-887, docs/thesis/de-an/NGUON-KET-QUA.md#2, artifacts/cwe78-heldout2/REPORT-HELDOUT2.md; ảnh worker: docs/plans/multi-cwe.md:722-735 (§16.4, mục ghi ngày 2026-11-15: latest, dữ liệu phát triển), :3988 (v06-measure, sha256, CWE-918 ngày 17/11) -->

**Cách chạy theo từng tập.** Phiên bản công cụ giống nhau, nhưng đường chạy khác nhau:

- các tập CWE-78 Python từ E9 đến tập kiểm tra thứ ba chạy quy trình qua API của ứng dụng; danh sách của từng công cụ có lượt chạy riêng trên cùng snapshot;
- H3-JS, H4-JS, H5-JS chạy bằng một kịch bản chạy riêng trong ảnh worker đã ghim, không mạng. Mã và hồ sơ quét lấy từ cây làm việc (bản mã đang sửa trên máy, chưa lưu vào kho mã), gắn ở chế độ chỉ đọc; H4-JS và H5-JS kiểm băm từng tệp trước khi quét. Đây không phải lượt quét qua API hay giao diện;
- hai tập Python của CWE-22, CWE-79 chạy trong ảnh worker, không mạng;
- cổng 4 và cổng 5 của CWE-89 quét trong ứng dụng bằng `multi-cwe-v0.24`, còn bước bằng chứng chạy ngoài ứng dụng, không mạng. <!-- nguồn: artifacts/cwe78-py-eval/PROTOCOL-CWE78-PY.md:55, artifacts/cwe78-redesign/heldout/PROTOCOL-HELDOUT.md:22-23, artifacts/cwe78-heldout3/PROTOCOL-HELDOUT3.md:243, artifacts/cwe78-js-heldout/PROTOCOL.md:34-37, artifacts/cwe78-js-flow/heldout/PROTOCOL.md:38-40, artifacts/cwe78-js-h5/PROTOCOL.md:56-68, docs/plans/pipeline-py.md:363-407, artifacts/cwe89-r1/g5/measure/REPORT.md:3-11 -->

Mã được quét không bao giờ được thực thi. <!-- nguồn: docs/research.md:880-892 -->

**Trạng thái của cấu hình được đo.** Cấu hình CWE-78 của biểu mẫu là cấu hình đã đo trên H3-JS (JS/TS) và trên tập kiểm tra thứ ba (Python). Hồ sơ của H4-JS (`multi-cwe-v0.28`) chưa được đăng ký; hồ sơ của H5-JS (`multi-cwe-v0.32`) chỉ chọn được qua API. Các hồ sơ từ `multi-cwe-v0.26` trở đi chưa được lưu vào kho mã, và tệp kết quả trong `artifacts/` không được Git quản lý, nên nguồn của phần lớn số liệu chỉ có trên máy của học viên. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#2, docs/thesis/de-an/NGUON-KET-QUA.md:7-28 -->

## 3.2. Thiết kế kịch bản thử nghiệm

Mọi kịch bản cố định trước khi quét: tập dữ liệu, cấu hình được đo (hồ sơ cùng mã băm), các danh sách đem so và quy tắc chấm.

Kịch bản mở rộng cho CWE-22, CWE-89, CWE-79 và CWE-918 có hai loại. *Chỉ phát hiện và giữ* (CWE-79 JS/TS, CWE-918, CWE-22 JS/TS trước G6) không có bước gạn, nên chỉ đo số ca tìm được và số mục phải rà. *Cổng gạn* (CWE-22 Python, G6, G10, các cổng CWE-89) đo xem quy tắc gạn có đưa ra mục có lỗi không và có làm danh sách ít mục sai hơn công cụ không.

### 3.2.1. Kịch bản thử nghiệm cho JavaScript và TypeScript

Với JS/TS, ba công cụ được lấy hợp là Semgrep, CodeQL và ESLint; quy tắc gạn duy nhất đã tích hợp là G4, cho lệnh hằng.

- **JS-1, độ bao phủ trên lỗi đã công bố** (I1 phần JS, I2, `pairs-v1` giữ lại): hợp các nguồn có báo nhiều vị trí lỗi hơn từng công cụ không, và có vị trí lỗi nào bị gạn không. Các tập chỉ có nhãn dương nên không đo được R1.
- **JS-2, bằng chứng CodeQL (H2):** quy tắc G5 có gạn được mục sai không; đo kèm luồng nối tiếp của đề cương (Semgrep sàng lọc, CodeQL thẩm định).
- **JS-3, luật phát hiện mới (H3-JS).** `command-injection-v0.11` thêm bốn luật Semgrep của dự án, bộ định vị lời gọi v2 và phạm vi rà cho thư mục kiểm thử. Câu hỏi: có tìm thêm ca mà không mất ca nào của hồ sơ cũ, trong trần chi phí rà đã định không.
- **JS-4, luồng JS/TS riêng (H4-JS).** `command-injection-js-v0.1` chia mục thành *danh sách rà* L (mức P1, P2, có bằng chứng luồng dữ liệu) và *danh sách tham khảo* T (các mức còn lại), thêm một truy vấn CodeQL lấy đầu vào công cụ MCP làm nguồn. Luồng này không gạn thêm mục nào; G4 vẫn gạn lệnh hằng như trước. <!-- nguồn: artifacts/cwe78-js-flow/heldout/REPORT.md:90 -->
- **JS-5, danh sách rà cần công cụ thứ hai xác nhận (H5-JS).** `command-injection-js-v0.2` chỉ đưa mục P1, P2 vào L khi mục có cảnh báo của ít nhất hai công cụ, hoặc có một luật khẳng định có luồng dữ liệu, không phải luật chỉ rà theo hình thức; mục khác sang T.

H4-JS và H5-JS có bộ chấm hai trong ba và dự đoán kết quả, cả hai ghi trước khi chấm (mục 3.3). <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:7-28, docs/research.md:710-783 -->

### 3.2.2. Kịch bản thử nghiệm cho Python

Với Python, ba công cụ là Semgrep, CodeQL và Bandit (đọc qua JSON, gộp vào lời gọi đã định vị). Bước gạn có G1, G2, G3, G8, và thêm G9 ở chế độ rà sâu.

- **PY-1, độ bao phủ trên lỗi đã công bố** (I1 phần Python, I3, `pairs-v1` giữ lại): như JS-1.
- **PY-2, quy trình phối hợp so với CodeQL chạy riêng** (E9, E10; `command-injection-v0.5`). Tiêu chí K1–K3 của vòng này: thêm ca so với CodeQL ở nhiều kho, không mất ca mà một công cụ riêng thấy, kết luận không đổi khi tính bất lợi các ô không đánh giá được. Không tiêu chí nào nói về cảnh báo sai.
- **PY-3, thẩm định theo từng lý do báo (NVD-11; `command-injection-v0.7`).** Quy tắc G8 gạn lời gọi mà mọi lý do báo đều bị bác. Lý do B607 (chương trình tìm qua biến `PATH`) chỉ bị bác theo giả định A1: môi trường chạy là tin cậy. Từ vòng này, K1–K3 mang nghĩa khác: giữ đủ ca của CodeQL (K1), thêm ca so với CodeQL (K2), ít cảnh báo sai đã xác nhận hơn CodeQL (K3); D1–D3 chấm riêng quy tắc mới.
- **PY-4, chứng minh lệnh hằng rộng hơn với Joern (tập kiểm tra thứ hai; `v0.8`).** Quy tắc G9 chỉ gạn khi Joern xác nhận lời gọi. Tiêu chí M1–M4 là thước đo trước–sau, kèm D1–D3 cho phần riêng của G9 và K3 so với CodeQL.
- **PY-5, phạm vi rà cho mã kiểm thử (tập kiểm tra thứ ba; `multi-cwe-v0.21`, `v0.22`).** Sau thẩm định, mục ở `test/`, `tests/`, `testing/` nhận trạng thái "ngoài phạm vi". Mục đó vẫn được lưu và đếm riêng, không tính là đã gạn. Tiêu chí: toàn vẹn (I), không ca nào rời danh sách vì phạm vi (S1), không mục ngoài phạm vi nào có nhãn đúng (S2), danh sách ngắn hơn (E1–E3), và M2–M4.
- **PY-6, thước đo hai trong ba cho Python (H6-Py, H7).** Hai tập dùng cùng tiêu chí với H4-JS và H5-JS: toàn vẹn, đủ dữ liệu, không mất, R1 và R2 theo từng công cụ. H7 gồm H7-Py trên dữ liệu thật (ngưỡng tối thiểu 12 ca) và H7-Inj trên lỗi cấy vào mã thật, báo cáo riêng.

<!-- nguồn: artifacts/cwe78-py-eval/REPORT-CWE78-PY.md:12-49, artifacts/cwe78-redesign/heldout/REPORT-HELDOUT.md:53-106, artifacts/cwe78-heldout2/REPORT-HELDOUT2.md:6-30, artifacts/cwe78-heldout3/REPORT-HELDOUT3.md:9-21, 56-57, docs/plans/cwe78-py-h7.md -->

### 3.2.3. Kịch bản so sánh trước và sau thẩm định

Mọi danh sách trong một phép so được tính trên cùng phiên bản mã, cùng phạm vi tệp và cùng đơn vị đếm. Đơn vị đếm là mục rà (mục 2.3.3). Ở các tập CWE-78 Python, một mục là một ứng viên: một lời gọi nguy hiểm đã định vị, gom mọi cảnh báo của mọi công cụ trỏ vào lời gọi đó. Ở H2, H4-JS và H5-JS, bộ chấm đếm theo dòng: mỗi dòng của tệp có ứng viên bắt đầu là một đơn vị (186 đơn vị ở H5-JS). <!-- nguồn: artifacts/cwe78-py-eval/REPORT-CWE78-PY.md:17; docs/thesis/chuong-3-thuc-nghiem.md:806; artifacts/cwe78-js-flow/heldout/PROTOCOL.md:85; artifacts/cwe78-js-h5/PROTOCOL.md:49; artifacts/cwe78-js-h5/REPORT.md:58 --> Cảnh báo không ghép được vào lời gọi nào thành mục riêng ở mức U. Danh sách của một công cụ chạy riêng được gộp theo cùng khóa, để số mục của công cụ và của quy trình so được với nhau. Bảng 3.4 nêu các danh sách.

**Bảng 3.4.** Các danh sách được so sánh

| Danh sách | Nội dung |
|---|---|
| C, S, B, E | Mục có cảnh báo của CodeQL, Semgrep, Bandit, ESLint, gộp theo cùng khóa lời gọi |
| Hợp ba công cụ | Mọi mục trước thẩm định |
| P | Danh sách rà của cấu hình được đo, sau khi bỏ mục bị gạn có bằng chứng |
| P có phạm vi | P bỏ mục ở mã kiểm thử; các mục này "ngoài phạm vi", không phải "đã gạn" |
| L, T | Danh sách rà và danh sách tham khảo của luồng JS/TS riêng; L cộng T là mọi mục còn rà, luồng này không gạn thêm mục nào |
| P0 | Danh sách rà hiện hành của biểu mẫu cho JS/TS (`command-injection-v0.11`), dùng để đối chiếu |

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:7-28, docs/thesis/de-an/NGUON-KET-QUA.md#2 -->

Ba nguyên tắc áp cho mọi phép so: chỉ gạn khi có bằng chứng cụ thể (mục 2.4.3); một vị trí lỗi có nhãn bị gạn là thất bại của bước gạn, bất kể lý do; mục ra khỏi danh sách vì phạm vi rà được báo tách khỏi mục bị gạn. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#2, docs/thesis/de-an/NGUON-KET-QUA.md#4 -->

## 3.3. Các chỉ số đánh giá

**Số cảnh báo trước và sau thẩm định.** Chương đếm cảnh báo thô, mục sau gộp, mục còn rà, mục đã gạn, mục ngoài phạm vi và mục tham khảo. Các số này cho biết khối lượng rà giảm ở bước nào, nhưng tự chúng không nói mục bị bỏ là đúng hay sai.

**R1, cảnh báo sai trong danh sách.** Mỗi tập dùng một trong ba đơn vị, và bảng kết quả ghi rõ đơn vị đó:

- *An toàn*: số mục có nhãn an toàn trong danh sách, khi mọi mục được gán nhãn;
- *≥*: cận dưới của số cảnh báo sai đã xác nhận, khi chỉ một phần mục có nhãn;
- *không đo*: tập chỉ có nhãn dương (vị trí lỗi), nên không tính được cảnh báo sai.

Ở H3-JS, đơn vị là "mục sai có nhãn" trong cùng phạm vi tệp. Ở các cổng CWE-89, đơn vị là số mục FP trong danh sách. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:7-28 -->

**R2, số ca tìm được.** Một ca được tính là tìm thấy khi danh sách có một mục ở đúng vị trí lỗi đã gán nhãn: cùng tệp, bắt đầu đúng dòng đó. Các tập sớm (I1, I2, I3, `pairs-v1`) đếm theo vị trí lỗi thay vì theo ca. Báo cáo H3-JS dùng chữ "R2" cho tiêu chí chi phí (mục rà thêm mỗi snapshot); ở đó yêu cầu 2 mang mã D2. Chương này dùng R2 theo nghĩa số ca. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A -->

**Phán quyết.** Trong các tập đã có kết quả, thước đo hai trong ba, với bằng nhau là không hơn, chỉ được chốt trước ở H4-JS và H5-JS. Báo cáo H5-JS ghi rằng ngưỡng này là cách người điều phối (trợ lý AI điều phối các phép đo) diễn giải thước đo của học viên. Các tập khác có tiêu chí riêng, chốt trước khi quét (K, M, D, T, E…). Chương trích phán quyết của chúng nguyên văn và không chấm lại theo thước đo hai trong ba. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:7-28, artifacts/cwe78-js-h5/REPORT.md:126-127, docs/plans/pipeline-v2.md:510-556 -->

**Chi phí thời gian.** Thời gian được ghi theo lượt quét và, khi có, theo từng bước. Mỗi số là một lần đo trên máy cá nhân, có tranh chấp CPU, nên chỉ cho bậc độ lớn. Chưa có lượt đo lặp, và thời gian rà của người dùng chưa được đo. Bảng 3.5 chỉ gồm số đo trên tập kiểm tra, trừ dòng I4 là lượt quét lại ngoài đăng ký. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#3; I4: docs/research.md:313-319 -->

**Bảng 3.5.** Thời gian chạy trên các tập kiểm tra (đo một lần)

| Phạm vi | Số đo |
|---|---|
| I2, 52 package npm, `v0.2` | Một lượt: trung vị 14,5 s, lớn nhất 28,8 s, tổng 720 s. Từng bước (trung vị): Semgrep 1,2 s; ESLint 0,4 s; CodeQL tạo cơ sở dữ liệu 4,5 s; CodeQL phân tích 7,4 s |
| I3, I5, `pairs-v1` giữ lại; I4 | Trung vị một lượt: 15,3 s; 17,0 s; 15,1 s. I4 (lượt quét lại ngoài đăng ký): 165 s |
| E9, CWE-78 Python, `v0.5` | Mỗi kho: 15–163 s |
| Tập kiểm tra thứ hai, `v0.8` | `joern-confirm` lâu nhất 71 s; lượt `v0.8` dài hơn `v0.7` nhiều nhất 58 s; ảnh worker 4,7 GB so với 2,2 GB |
| H3-JS, 30 snapshot | `v0.9` tổng 746 s; `v0.11` tổng 753 s |
| H5-JS, 65 snapshot, kể cả 13 lượt dở | `v0.11`: trung vị 15,8 s, lớn nhất 262 s, tổng 1 981 s. `js-v0.2`: trung vị 16,5 s, lớn nhất 259 s, tổng 2 034 s |
| SVEN, CWE-89 | Một lượt: CodeQL 6,5 s, Semgrep 6,6 s, Bandit 1,9 s |
| E8, CWE-89 rà sâu | Bandit thêm 0,4–9 s mỗi lượt |
| E5, CWE-79 (mỗi snapshot) | CodeQL trung vị 30,8 s (tổng 5 412 s); Semgrep trung vị 9,7 s, tức thêm khoảng 37 % |
| CWE-918, GHSA | Tạo cơ sở dữ liệu / phân tích, trung vị: Python 10,3 / 13,1 s; JS 11,0 / 14,4 s |
| Tập T, CWE-22, `multi-cwe-v0.18` | Lượt ghép, trung vị: Python 95,2 s, JS 85,2 s. Sổ lý do: 0,26 ms (Python), 0,10 ms (JS) |

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#3; dòng I2: docs/thesis/chuong-3-thuc-nghiem.md:616-621 (I2 chỉ gồm package npm, nên công cụ bổ trợ là ESLint); dòng H5-JS: artifacts/cwe78-js-h5/RESULT.json, khóa scan_seconds.base và scan_seconds.flow, 65 snapshot, trung vị, lớn nhất và tổng tính lại từ tệp (base 15,8/262,4/1 980,9 s; flow 16,5/258,9/2 033,9 s); 13 lượt dở: artifacts/cwe78-js-h5/REPORT.md:53 -->

Chỉ một lượt có đủ thời gian của cả hai bước bằng chứng: lượt OWASP BenchmarkPython (dữ liệu phát triển), 53 s. Trong đó, CodeQL tạo cơ sở dữ liệu 18,9 s và phân tích 17,5 s; bằng chứng Semgrep 3,6 s; bằng chứng CodeQL 10,4 s. Hai bước bằng chứng dùng lại mã đã giải nén và cơ sở dữ liệu đã tạo, nên không phải trích xuất lại. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#3, docs/thesis/chapter-3-results.md:197-222 -->

## 3.4. Nhận xét và thảo luận

Mỗi tập kiểm tra CWE-78 có một bảng với hàng là danh sách, cột là R1 (đơn vị ghi trong tiêu đề cột) và R2; phán quyết chốt trước ghi nguyên văn dưới bảng.

**Kết quả CWE-78 Python.** Bảng 3.6, 3.7 và 3.9 là các tập chỉ có nhãn dương, nên R1 không đo được với mọi danh sách và bảng chỉ ghi R2. Bảng 3.7 gồm cả hai ngôn ngữ, và 8 trong 9 vị trí của nó là JavaScript. <!-- nguồn: experiments/evaluation/pairs-v1/README.md:61 -->

**Bảng 3.6.** CWE-78 Python, I1 phần Python và I3: 4 kho, 7 vị trí; R1 không đo (đo một lần)

| Danh sách | R2 (vị trí, trên 7) |
|---|---|
| P (`v0.2`) | 7 |
| CodeQL | 5 |
| Semgrep | 7 |
| Bandit | 7 |

Phán quyết: giao thức băm trước; nguồn đã đọc không nêu phán quyết. Không mục nào bị gạn; lỗi ở DSVW nằm ở mức P3. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A, docs/thesis/chapter-3-results.md:235-256 -->

**Bảng 3.7.** CWE-78, `pairs-v1` giữ lại: 16 cặp CVE, 9 vị trí, Python và JS; R1 không đo (đo một lần)

| Danh sách | R2 (vị trí ở lượt hoàn tất, trên 7) |
|---|---|
| P (`v0.3`) | 7 (9/9 tính cả lượt dở) |
| CodeQL | 6 |
| Semgrep | 3 |
| ESLint | 4 |

Phán quyết: nguồn đã đọc không nêu phán quyết; 0 mục bị gạn. Trong 16 lượt, 12 hoàn tất và 4 chạy dở; tập chỉ có 1 vị trí Python. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A, docs/research.md:336-340 -->

Trên hai tập này, hợp các nguồn báo đủ vị trí đã biết và không gạn vị trí nào. Ở Bảng 3.6, P chỉ bằng Semgrep và Bandit, hơn CodeQL 2 vị trí. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A -->

**Bảng 3.8.** CWE-78 Python, E9: 14 ca ở 14 kho, GHSA `pip` (đo một lần)

| Danh sách | R1 | R2 (ca, trên 14) | Mục rà |
|---|---|---|---|
| P (`v0.5`) | không đo; 5 mục bị gạn ở bản trước vá (10/10 tính cả bản sau vá), đều gạn đúng | 11 | 260 |
| CodeQL | không đo | 3 | 9 |
| Semgrep | không đo | 4 | 32 |
| Bandit | không đo | 10 | 262 |

Phán quyết: "K1, K2, K3 đều đạt" (tiêu chí so với CodeQL). Ở vòng này K3 là "không có ô không đánh giá được", không phải tiêu chí về cảnh báo sai. <!-- nguồn: artifacts/cwe78-py-eval/REPORT-CWE78-PY.md:12-49 -->

Cả 8 ca P tìm thêm so với CodeQL đều có trong danh sách Bandit. So với Bandit, P chỉ thêm 1 ca (nhờ CodeQL báo ở nơi dựng chuỗi lệnh); khi chỉ tính lời gọi thực thi, hai bên bằng nhau. P có 23,6 mục rà mỗi ca tìm được, CodeQL 3,0. <!-- nguồn: artifacts/cwe78-py-eval/REPORT-CWE78-PY.md:12-49 -->

**Bảng 3.9.** CWE-78 Python, E10: 5 kho dự trữ; R1 không đo (đo một lần)

| Danh sách | R2 (ca) |
|---|---|
| P (`v0.5`) | 2 |
| CodeQL | 0 |
| Semgrep | 0 |
| Bandit | 2 |

Phán quyết: "Bước nối bộ chạy: lợi ích chưa kiểm được". <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A -->

**Bảng 3.10.** CWE-78 Python, NVD-11: 11 ca, 17 vị trí (đo một lần)

| Danh sách | R1 (cảnh báo sai đã xác nhận; cận dưới trừ CodeQL) | R2 (ca, trên 11) |
|---|---|---|
| P (`v0.7`) | ≥ 33 | 8 |
| CodeQL | 0 (mọi mục có nhãn) | 2 |
| Semgrep | ≥ 1 | 1 |
| Bandit | ≥ 67 | 8 |

Phán quyết: "không tuyên bố đạt đồng thời hai mục tiêu". K3 không đạt, và không thể đạt trên tập này, vì CodeQL có 0 cảnh báo sai đã xác nhận. <!-- nguồn: artifacts/cwe78-redesign/heldout/REPORT-HELDOUT.md:53-106; Semgrep "≥ 1" là cận dưới: REPORT-HELDOUT.md:54-63 (1 sai đã xác nhận, 18/27 mục chưa phân xử), docs/plans/pipeline-v2.md:512-520 -->

Trong 31 mục do G8 gạn, 30 mục chỉ bị gạn nhờ giả định A1; bỏ A1 thì G8 chỉ còn giảm cảnh báo sai ở 1 kho. Cặp cận dưới 67 và 33 không được đọc là giảm một nửa, vì chỉ 122 trong 270 mục có nhãn. <!-- nguồn: artifacts/cwe78-redesign/heldout/REPORT-HELDOUT.md:53-106 -->

**Bảng 3.11.** CWE-78 Python, tập kiểm tra thứ hai: 11 ca, xét 224 kho (đo một lần)

| Danh sách | R1 (cảnh báo sai đã xác nhận; cận dưới trừ CodeQL) | R2 (ca, trên 11) |
|---|---|---|
| P (`v0.8`) | ≥ 25 | 10 |
| P (`v0.7`) | ≥ 30 | 10 |
| CodeQL | 0 (mọi mục có nhãn) | 2 |
| Semgrep | ≥ 4 | 6 |
| Bandit | ≥ 62 | 10 |

Phán quyết, theo thước đo trước–sau của giao thức (M1–M4, D1–D3): "đạt cả mục tiêu phát hiện lẫn mục tiêu giảm cảnh báo sai". K3 (so với CodeQL) không đạt. <!-- nguồn: artifacts/cwe78-heldout2/REPORT-HELDOUT2.md:6-30, 81-88 -->

Phán quyết "đạt" ở đây so trước và sau thẩm định, không so với từng công cụ. Bỏ giả định A1 thì M4 chỉ còn đạt ở 2 kho, sát ngưỡng. P tìm đúng 10 ca mà Bandit chạy riêng tìm. `v0.7`, không có G9, cũng đạt M1–M4; phần riêng của G9 chỉ là 5 mục. <!-- nguồn: artifacts/cwe78-heldout2/REPORT-HELDOUT2.md:6-30, 81-88, 135-138 -->

Hai tập NVD (Bảng 3.10 và 3.11) có một bảng đọc lại theo từng công cụ, làm sau khi cả hai đã chấm, nên không phải phép đo mới. Theo bảng đó, so với Bandit, quy trình bằng ở R2 và có ít cảnh báo sai đã xác nhận hơn (số ở Bảng 3.10, 3.11). Phần hơn này chính là kết quả trước–sau dưới tên khác, vì danh sách Bandit gần trùng danh sách hợp trước thẩm định. So với CodeQL và Semgrep, quy trình hơn ở R2 nhưng có nhiều cảnh báo sai hơn. Không có phán quyết hai trong ba nào được chốt trước cho CWE-78 Python. <!-- nguồn: docs/plans/pipeline-v2.md:510-556, docs/thesis/de-an/NGUON-KET-QUA.md#1A -->

**Bảng 3.12.** CWE-78 Python, tập kiểm tra thứ ba: xét 173 kho, 1 ca, 7 kho được quét (đo một lần)

| Danh sách | R1 (nhãn sai, cận dưới), giữ mã kiểm thử | R1, bỏ mã kiểm thử ở mọi danh sách | R2 (ca, trên 1) |
|---|---|---|---|
| Quét thường (`v0.19`; có phạm vi: `v0.21`) | 18 | 5 | 0 |
| Rà sâu (`v0.20`; có phạm vi: `v0.22`) | 11 | 4 | 0 |
| CodeQL | 0 (0 mục) | 0 | 0 |
| Semgrep | 0 (1 mục) | 0 | 0 |
| Bandit | 26 | 9 | 0 |

Phán quyết: khuyến nghị "đủ điều kiện đổi"; về phát hiện, "chưa đủ dữ liệu". <!-- nguồn: artifacts/cwe78-heldout3/REPORT-HELDOUT3.md:9-21, 78-93 -->

Bảng ghi cả hai cơ sở tính R1. So với Bandit sau khi bỏ cùng các tệp kiểm thử, quét thường có phạm vi "chưa đủ dữ liệu" (5 so với 9), rà sâu có phạm vi "hơn" (4 so với 9). So với CodeQL và Semgrep, mọi hồ sơ đều kém về nhãn sai mà không hơn về số ca. Tiêu chí "không mất ca" đạt chỉ vì không có ca nào để mất: không danh sách nào tìm được ca duy nhất của tập. <!-- nguồn: artifacts/cwe78-heldout3/REPORT-HELDOUT3.md:9-21, 78-93, docs/thesis/de-an/NGUON-KET-QUA.md#2 -->

H6-Py không có bảng. Sau khi xét 8 650 advisory, tập có nhiều nhất 4 ca đủ điều kiện, dưới ngưỡng 12. Phán quyết theo quy tắc đã chốt là "không đủ dữ liệu", biết trước khi tải, nên không snapshot nào được tải hay quét. <!-- nguồn: docs/research.md:846-851, artifacts/cwe78-py-h6/LISTING-RESULT.md -->

Tập H7 đang được đo theo giao thức đăng ký trước, với cùng tiêu chí hai trong ba như H4-JS và H5-JS; kết quả trên lỗi cấy (H7-Inj) sẽ được báo riêng, không tính là kết quả trên dữ liệu thật. <!-- nguồn: docs/plans/cwe78-py-h7.md, artifacts/cwe78-py-h7/MEASURE-PLAN.md -->

> [CHỜ KẾT QUẢ H7]

**Kết quả CWE-78 JavaScript/TypeScript.** Ba tập đầu (Bảng 3.13–3.15) dùng hồ sơ cũ; ba tập sau đo ba hướng thay đổi. Hai tập đầu chỉ có nhãn dương.

**Bảng 3.13.** CWE-78 JS/TS, I1 phần JS: dvna, nodejs-goof, 2 vị trí; R1 không đo (đo một lần)

| Danh sách | R2 (vị trí, trên 2) |
|---|---|
| P (`v0.2`) | 2 |
| CodeQL | 2 |
| Semgrep | 0 |
| ESLint | 2 |

Phán quyết: giao thức băm trước; nguồn đã đọc không nêu phán quyết. Cả hai vị trí ở mức P1. <!-- nguồn: docs/thesis/chapter-3-results.md:235-251 (cột "Công cụ báo": dvna và nodejs-goof chỉ CodeQL, ESLint; Semgrep chỉ báo DSVW, Python), docs/thesis/de-an/NGUON-KET-QUA.md#1A -->

**Bảng 3.14.** CWE-78 JS/TS, I2 SecBench.js: 52 package, 43 vị trí ở lượt hoàn tất; R1 không đo (đo một lần)

| Danh sách | R2 (vị trí, trên 43) |
|---|---|
| P (`v0.2`) | 32 |
| CodeQL | 27 |
| Semgrep | 12 |
| ESLint | 27 |
| Semgrep ∪ CodeQL | 29 |

Phán quyết: đăng ký trước; nguồn đã đọc không nêu phán quyết. Mức P1 và P2 chứa 29/32 vị trí được báo. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A, docs/research.md:303-312 -->

**Bảng 3.15.** CWE-78 JS/TS, H2: 22 ca, 44 vị trí, 48 mục đều có nhãn (đo một lần)

| Danh sách | R1 (mục an toàn) | R2 (ca, trên 22) |
|---|---|---|
| P (`v0.3`; `v0.4` cho cùng số) | 14 | 17 |
| CodeQL | 1 | 10 |
| Semgrep | 11 | 11 |
| ESLint | 4 | 11 |
| Semgrep sàng lọc, CodeQL thẩm định (luồng đề cương) | 1 | 4 |

Phán quyết: "Không đưa G5 vào luồng chính" (G5 không gạn mục nào). <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A, docs/thesis/chuong-3-thuc-nghiem.md:818-827, 915 -->

H2 được chấm trước khi có thước đo theo từng công cụ, nên phán quyết chỉ nói về G5. Đọc theo số, hợp các nguồn tìm nhiều ca nhất nhưng có nhiều mục an toàn hơn cả ba công cụ; tỉ lệ mục đúng của P là 0,70, của CodeQL là 0,93. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A -->

**Bảng 3.16.** CWE-78 JS/TS, H3-JS: 21 ca ở 21 kho, 43 vị trí (đo một lần)

| Danh sách | R1 (mục sai có nhãn, cùng phạm vi tệp) | R2 (ca, trên 21) |
|---|---|---|
| P (`v0.11`, hiện là phần JS/TS của biểu mẫu) | 28 | 18 |
| Hồ sơ cũ (`v0.9`) | 19 | 13 |
| CodeQL | 7 | 8 |
| Semgrep | 6 | 11 |
| ESLint | 6 | 9 |

Phán quyết: "Đủ điều kiện đưa v0.11 vào hai chế độ". Hai dòng sau được báo cáo nhưng không dùng để quyết định: D2 (yêu cầu 2) đạt với cả ba công cụ; R1 (yêu cầu 1) không đạt với công cụ nào. <!-- nguồn: artifacts/cwe78-js-heldout/REPORT.md:10-29, 51-62 -->

Hồ sơ mới tìm 5 ca mà mọi công cụ và hồ sơ cũ bỏ sót, cả 5 nhờ một luật của dự án cho `promisify(exec)`. Cột R1 của Bảng 3.16 đếm mục sai của từng công cụ sau khi bỏ cùng các tệp ngoài phạm vi rà, như hồ sơ được đo. <!-- nguồn: artifacts/cwe78-js-heldout/REPORT.md:51-62 (cột "An toàn", số trong ngoặc là sau khi bỏ tệp ngoài phạm vi: S 6, E 6, C 7). Ghi chú cho người đọc nguồn: tỉ lệ mục đúng của ba công cụ ở REPORT.md:59-60 (0,74; 0,71; 0,73) tính trước khi bỏ tệp ngoài phạm vi (20/27, 20/28, 19/26); docs/thesis/commitments.md:106 (0,731-0,769) tính sau khi bỏ (20/26, 20/26, 19/26); NGUON-KET-QUA.md#5 mâu thuẫn 4 -->

**Bảng 3.17.** CWE-78 JS/TS, H4-JS: bảng chính 30 ca, 80 vị trí (đo một lần)

| Danh sách | R1 (mục an toàn, trên 32 snapshot quét hoàn tất) | R2 (ca, trên 30) |
|---|---|---|
| L (`command-injection-js-v0.1`) | 3 | 18 |
| P0 (`v0.11`, đối chiếu) | 10 | 23 |
| CodeQL | 0 | 16 |
| Semgrep | 3 | 6 |
| ESLint | 3 | 16 |

Phán quyết nguyên văn của bộ chấm: "không đọc được: thiếu kết quả quét". Cách đọc D5 (theo sai khác mang mã D5 của vòng đo, ghi trước khi chấm) bỏ một ca mà bộ giải nén của ứng dụng từ chối do lỗi của bước dựng ca; theo cách đọc đó: "không đạt". <!-- nguồn: artifacts/cwe78-js-flow/heldout/REPORT.md:9-43 -->

L tìm nhiều ca hơn cả ba công cụ, nhưng không có ít mục an toàn hơn công cụ nào. Dự đoán ghi trước là "đạt"; dự đoán sai. Tính riêng trên snapshot của bảng chính, số mục an toàn của L, Semgrep, ESLint và CodeQL không đổi. <!-- nguồn: artifacts/cwe78-js-flow/heldout/REPORT.md:9-51, docs/research.md:745-756 -->

**Bảng 3.18.** CWE-78 JS/TS, H5-JS: bảng chính 40 ca, 59 vị trí (đo một lần)

| Danh sách | R1 (mục an toàn, trên 52 snapshot quét hoàn tất) | R2 (ca, trên 40) |
|---|---|---|
| L (`command-injection-js-v0.2`) | 0 | 24 |
| P0 (`v0.11`, đối chiếu) | 11 | 35 |
| CodeQL | 3 | 22 |
| Semgrep | 2 | 11 |
| ESLint | 5 | 30 |

Phán quyết: "đạt"; thắng Semgrep và CodeQL, thua ESLint. Tính riêng trên snapshot của bảng chính, số mục an toàn của Semgrep, ESLint, CodeQL là 1, 3, 3. <!-- nguồn: artifacts/cwe78-js-h5/REPORT.md:9-39, 53, 69-86 -->

Đây là phép đo duy nhất trong đề án cho kết luận "đạt" theo bộ chấm hai trong ba chốt trước. Kết luận này phải đọc kèm sáu điều kiện.

1. Nó thuộc về hồ sơ thử nghiệm `multi-cwe-v0.32`, chỉ chọn được qua API, không phải chế độ của biểu mẫu.
2. Mức hơn CodeQL đứng trên 3 cảnh báo ở một snapshot (`publint`). Chúng trỏ tới lời gọi `util.promisify(cp.exec)` mà bộ định vị không nhận ra. Nếu đếm các cảnh báo này tại lời gọi đó, CodeQL có 0 mục an toàn và 23 ca; kết luận khi đó chỉ còn "đạt một phần".
3. Mức hơn Semgrep đứng trên 2 mục an toàn, cả hai chỉ người đọc A gán, và một mục (`cocalc`) nằm ngoài bảng chính.
4. Riêng nguồn A (34/40 ca) cũng chỉ "đạt một phần".
5. Cái giá nằm ở R2: L tìm 24 ca, P0 tìm 35, và 12 ca chỉ nằm ở danh sách tham khảo.
6. Ngưỡng hai trong ba là cách người điều phối diễn giải thước đo của học viên.

Mười một ca khác rơi khỏi bảng chính vì snapshot quét dở ở cả hai hồ sơ. <!-- nguồn: artifacts/cwe78-js-h5/REPORT.md:9-41, 69-84, 123-127, docs/thesis/de-an/NGUON-KET-QUA.md#4 -->

**Trước và sau thẩm định.** Bảng 3.19 gom các phép so trước–sau trên tập kiểm tra. Cột cuối cho biết nhãn của phần bị đưa ra khỏi danh sách rà.

**Bảng 3.19.** Số mục trước và sau gộp, thẩm định, phạm vi rà và tách danh sách (đo một lần)

| Tập | Cảnh báo thô → sau gộp | Danh sách rà trước → sau | Cơ chế | Nhãn của phần bị đưa ra |
|---|---|---|---|---|
| E9 | 390 → 265 | 265 → 260 | Gạn G2 | 5 mục gạn ở bản trước vá (10/10 tính cả bản sau vá) đều là lệnh hằng |
| NVD-11 | 411 → 270 | 270 → 236 | Gạn G2, G8 | 34/34 sai; 30/31 mục G8 cần A1 |
| Tập kiểm tra thứ hai | 371 → 235 | 235 → 202 (`v0.7`), 197 (`v0.8`) | Gạn G2, G8, G9 | 38/38 sai; 33/38 cần A1 |
| Tập kiểm tra thứ ba | — | 147 → 66 (quét thường); 121 → 64 (rà sâu) | Phạm vi rà, sau 9 và 35 mục bị gạn | 81 mục ngoài phạm vi ở quét thường: 13 sai, 1 chưa xác định, 0 đúng, 67 chưa nhãn; mục bị gạn: 8 và 15 sai, 0 đúng |
| H4-JS | — | P0 114 → L 87 | Chuyển sang T, không gạn thêm | T: 17 có lỗi, 7 an toàn, 3 chưa xác định |
| H5-JS | — | P0 111 → L 48 | Chuyển sang T, không gạn thêm | T (67 mục): 53 có lỗi, 11 an toàn, 3 chưa xác định |
| E7, CWE-89 | 2 709 → 1 716 | Không có bước gạn | Gộp | — |
| Cổng 4, CWE-89 | — | 185 → 144 | Quy tắc D | 41/41 FP |

<!-- nguồn: artifacts/cwe78-py-eval/REPORT-CWE78-PY.md:12-49, artifacts/cwe78-redesign/heldout/REPORT-HELDOUT.md:53-106, artifacts/cwe78-heldout2/REPORT-HELDOUT2.md:81-88, artifacts/cwe78-heldout3/REPORT-HELDOUT3.md:9-21, artifacts/cwe78-js-flow/heldout/REPORT.md:9-43, artifacts/cwe78-js-h5/REPORT.md:69-84, docs/thesis/de-an/NGUON-KET-QUA.md#4, artifacts/cwe89-r1/g4/measure/REPORT.md:43-57 -->

Ở H5-JS, P0 và L thuộc hai lượt quét của hai hồ sơ, nên số mục không khớp tuyệt đối (L cộng T là 115). Ở cổng 4, số FP trong danh sách giảm từ 139 xuống 98 (−29,5 %); phép so này tính sau khi chấm, ngoài tiêu chí của cổng. Bảng cho thấy hai điều. Trong các bước áp cho mọi mục, gộp theo lời gọi giảm số mục nhiều nhất, khoảng một phần ba ở CWE-78 Python, nhưng phần lớn là do Bandit tự gộp: ở E9, 313 cảnh báo chỉ của Bandit còn 230 mục. Bước gạn đưa ra 2–22 % danh sách: E9 2 %, NVD-11 13 %, tập kiểm tra thứ hai 16 %, tập kiểm tra thứ ba 6 % (quét thường) và 22 % (rà sâu). <!-- nguồn: artifacts/cwe89-r1/g4/measure/REPORT.md:43-57, artifacts/cwe78-py-eval/REPORT-CWE78-PY.md:12-49 (E9: 265 → 260, dòng 39), artifacts/cwe78-redesign/heldout/REPORT-HELDOUT.md:86 (270 → 236, −13 %), artifacts/cwe78-heldout2/REPORT-HELDOUT2.md:81-88, 96 (235 → 197, −16,2 %), artifacts/cwe78-heldout3/REPORT-HELDOUT3.md:17-18, 82-85 (hợp 156 → 147 và 156 → 121, tức 9/156 và 35/156) -->

**Phần mở rộng sang bốn nhóm lỗi.** Bảng 3.20 tóm các tập kiểm tra của CWE-22, CWE-89, CWE-79 và CWE-918.

**Bảng 3.20.** Kết quả phần mở rộng trên tập kiểm tra (đo một lần)

| Nhóm | Tập (ngày, cỡ) | Cấu hình | R1 (đơn vị ghi trong ô) | R2 | Phán quyết chốt trước |
|---|---|---|---|---|---|
| CWE-22 Py | Đợt C (21/10): 7 kho quét được, 8 sink | `path-traversal-v0.2`, `v0.3` | 8/8 là FP; `v0.2` gạn 3/8, `v0.3` gạn thêm 0/5 | chỉ có CodeQL | `v0.3` gạn thêm 0 |
| CWE-22 JS | Tập kiểm tra (18/11): 15 ca, 52 vị trí | `multi-cwe-v0.7` | 1 an toàn trong 11 mục | P = C: 4/15 ca | Chỉ phát hiện và giữ; 0 gạn |
| CWE-22 JS | Dự trữ (18/11): 15 ca | `multi-cwe-v0.9` (G6) | 3 an toàn còn trong danh sách; 0 gạn | Không đếm theo ca; 23/23 mục có lỗi được giữ | G6 không có ca để áp dụng |
| CWE-22 Py, JS | Tập T (23/11): 24 ca NVD | `multi-cwe-v0.18` | Sai đã xác nhận: P 19 = C 19 | P 5 = C 5 | "Hai mục tiêu: không đạt" |
| CWE-22 Py | Tập kiểm tra (27/11): 11 ca | `multi-cwe-v0.30` | An toàn/tổng: P 5/77; C 2/73, S 0/0, B 3/10 | P 4; C 4, S 0, B 1 | "Đạt một phần" |
| CWE-89 Py | SVEN (16/11): 174 cặp hàm, 56 kho | `multi-cwe-v0.3` | Ca âm bị báo: C 0, S 4, B 23; cả ba 24 | Ca dương: C 7, S 126, B 167; cả ba 171 | "Đề xuất dùng thường xuyên" |
| CWE-89 Py | E7 (19/11): 15 kho, 6 kho nhờ tiêu chí nới | `multi-cwe-v0.9` | không đo | Kho: C 0, S 10, B 11; hợp 14/15 | "Bật thường xuyên"; đảo khi bỏ rucio |
| CWE-89 Py | E8 (20/11): 9 kho, 3 ca có nhãn | `v0.12` so với `v0.9`, `v0.13` | không đo | Ca: quét thường 2/3, rà sâu 2/3 | Kiểm chứng quy trình sử dụng, không cho tỉ lệ |
| CWE-89 Py | NVD (20/11): 7 kho, 33 vị trí | `v0.13`, `v0.15`–`v0.17` | không đo | Vị trí: quét thường 2/33, rà sâu 28/33 | `v0.17` không đạt tiêu chí 1; phạm vi rà đủ điều kiện |
| CWE-89 Py | G10 (26/11): 17 kho, 9 kho phần B có sai lệch D1 | `multi-cwe-v0.25` | Gạn 64 mục, đều vốn ngoài phạm vi rà; đọc 24 mục: 19 FP, 5 U (cả 5 ở một kho phần B) | không đo; T2 ("không mất ca"): "đạt, căn cứ mỏng" | "G10 không an toàn như đã xây" |
| CWE-89 Py | Cổng 4 (28/11): 120 kho, 185 mục | Hợp trừ D | FP: P 98; B 83, S 78, C 0 | không đo | "Dừng" |
| CWE-89 Py | Cổng 5 (28–29/11): 160 kho, 168 mục | Nền Bandit R | FP: R 48; B 54, S 28, C 0 | Không đo trên kho mới | "Đạt so với Bandit" |
| CWE-79 JS | OSSF (16/11): 41 ca đo được; nhãn không độc lập với CodeQL | `multi-cwe-v0.5` | không đo | C 14/41 | — |
| CWE-79 JS | E5 (16/11): 60 advisory | C, C ∪ S | Vị trí đã vá bị báo: C 0/60, C ∪ S 6/60 | C 2; C ∪ S 11 | "Không tích hợp Semgrep" |
| CWE-79 JS | GHSA (21/11): 46 ca | 8 luật Semgrep R | không đo | C 0, S 5, R 12 | "Không được tích hợp" |
| CWE-79 Py | Tập kiểm tra (27/11): 8 ca | `multi-cwe-v0.30` | An toàn/tổng: P 44/78; C 1/1, S 43/77, B 27/49 | P 2; C 0, S 2, B 2 | "Không đạt" |
| CWE-918 | GHSA (17/11): 64 advisory | `ssrf-v0.1` | không đo | C: Python 1/20, JS 2/21 | — (mô tả) |
| CWE-918 | MCP (19/11): 8 kho | `multi-cwe-v0.9`, `v0.11` | không đo | C 0/8, P 0/8, S 3/8, Q 2/8 | "Dừng, không tích hợp" |

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A; dòng G10: artifacts/cwe89-g10-heldout/REPORT-G10.md:13-16, 46-50 -->

Không phán quyết chốt trước nào trong Bảng 3.20 là "đạt" ở cả hai yêu cầu; hai phán quyết thuận nhất là "đạt một phần" (CWE-22 Python) và "đạt so với Bandit" (cổng 5).

- *CWE-22 Python* chỉ "đạt một phần". R1 không đạt với công cụ nào. R2 hơn Semgrep và Bandit nhưng bằng CodeQL. Mức "đạt một phần" có được vì CodeQL tìm nhiều ca hơn Semgrep và Bandit; việc gộp không thêm ca nào. Đồng thuận nhãn mục của nhóm này thấp (kappa 0,25).
- *CWE-79 Python* "không đạt": danh sách rà có 44 mục an toàn, so với 1, 43 và 27 của ba công cụ.
- *CWE-22 trên tập T*: quy trình chỉ bằng CodeQL ở cả hai yêu cầu.
- *Cổng 5 của CWE-89* chỉ hơn Bandit 6 mục an toàn (3 mục khi bỏ một kho), và kém Semgrep (48 so với 28). R2 của cổng này (23 ca so với 21) lấy từ 48 kho đã lưu, tức dữ liệu phát triển; ở 28 kho có mục CWE-89, trong 160 kho mới, R và Bandit có cùng 34 mục có lỗi.
- *Cổng 4* có 98 FP, nhiều hơn cả Bandit và Semgrep.
- *Quy tắc G10* không an toàn theo tiêu chí đã chốt: trong 24 mục bị gạn được đọc, 5 mục là "chưa xác định". G10 cũng không đưa mục nào ra khỏi danh sách rà, và không được tích hợp.

<!-- nguồn: docs/plans/pipeline-py.md:363-407, artifacts/cwe89-r1/g5/measure/REPORT.md:34, 58-75, 91-112, artifacts/cwe89-g10-heldout/REPORT-G10.md:9-22, 46-47, docs/thesis/de-an/NGUON-KET-QUA.md#1C -->

Hai thử nghiệm khác cũng cho kết quả kém. Thí điểm CWE-1471 (`multi-cwe-v0.10`) không tìm được ca nào trong hai ca kiểm tra (Fastify, Qwik). Mô hình ngôn ngữ lớn mở `gpt-oss:20b`, chạy cục bộ ngoài ứng dụng, được thử để giải thích cảnh báo CWE-89 Python. Ở lượt thứ hai, trên 57 mục mô hình chưa thấy, lời giải thích sai với mã ở 9/57 mục và có một gợi ý sửa gây hại; phán quyết theo bảng đã chốt là "không đạt", không tích hợp. Một lượt dùng mô hình để đề xuất nguồn dữ liệu cho CodeQL, trên dữ liệu phát triển, cũng không qua cổng. <!-- nguồn: docs/research.md:445-448, 703-709; docs/thesis/de-an/NGUON-KET-QUA.md:111-112, 156 -->

Ba con số thường được trích cho CWE-22 không thuộc bảng trên. Tỉ lệ gạn 92,5 % cảnh báo sai là trên benchmark, tức dữ liệu phát triển. Tỉ lệ 4/43 trên mã thật gộp đợt C (3 mục) với đợt B (1 mục, dữ liệu phát triển). Theo cách đọc thận trọng, ba mục của đợt C là "chưa xác định", nên không khẳng định được rằng chúng không bị gạn nhầm. Trên tập bổ sung `multer`, chọn theo cơ chế, G6 gạn đúng 84 mục và không gạn nhầm mục nào, nhưng 45 mục an toàn vẫn còn trong danh sách. Kết quả này không đại diện cho kho thông thường: trên tập T, truy vấn bằng chứng của G6 trả 0 kết quả ở cả 11 kho. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A, docs/thesis/de-an/NGUON-KET-QUA.md#1B, docs/thesis/de-an/NGUON-KET-QUA.md#4, docs/thesis/chapter-3-results.md:176-180 -->

**Thảo luận.** Các nhận xét sau chỉ dùng số đo trên tập kiểm tra, trừ chỗ ghi rõ là dữ liệu phát triển.

*(1) Ở CWE-78 và CWE-89 Python, lấy hợp các công cụ tìm được nhiều ca hơn CodeQL và Semgrep chạy riêng, nhưng lợi ích chủ yếu đến từ công cụ bắt mẫu.* So với Bandit, P chỉ bằng ở hai tập NVD và hơn 1 ca ở E9; ở H5-JS, danh sách rà L tìm ít ca hơn ESLint (24 so với 30), chỉ P0 (35) hơn. Hai công cụ trong tên đề tài chưa đủ: ở I2, Semgrep ∪ CodeQL báo 29 vị trí so với 32 của hợp mọi nguồn; ở H2, luồng nối tiếp Semgrep rồi CodeQL chỉ tìm 4/22 ca. Đây là căn cứ của điều chỉnh sang hợp ứng viên (mục 2.4.1), điều chỉnh cần người hướng dẫn chấp thuận. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#4, docs/thesis/de-an/NGUON-KET-QUA.md#1A -->

*(2) Bước gạn đúng ở nơi nó hành động, nhưng nhỏ và phụ thuộc giả định.* Trong các mục bị gạn đã có nhãn trên dữ liệu chưa thấy, chưa quy tắc đã tích hợp nào gạn một mục có nhãn đúng. Điều kiện: theo cách đọc thận trọng, 3 mục do `path-traversal-v0.2` gạn ở đợt C thành "chưa xác định". Phần danh sách được giảm chỉ 2–22 %, và 33/38 mục ở tập kiểm tra thứ hai cần giả định A1. Không phải mục bị gạn nào cũng có nhãn: ở tập kiểm tra thứ ba chỉ 8/9 và 15/35. Quy tắc G10, chưa tích hợp, đã gạn 5 mục bị đọc là "chưa xác định". Vì vậy chương không nói bước gạn không bao giờ sai. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:244-250, docs/thesis/chapter-3-results.md:176-180 -->

*(3) Với CWE-78 Python, R1 so với CodeQL không thể đạt trên các tập đã có.* CodeQL báo rất ít trên mã Python thật (8 và 19 mục ở hai tập NVD) và không có cảnh báo sai đã xác nhận nào. Trên các tập đã đo, danh sách lấy hợp Bandit vì thế có nhiều cảnh báo sai hơn CodeQL. Theo bảng đọc lại sau khi chấm, quy trình cũng thua Semgrep về R1. Nó hơn Bandit ở R1 nhưng chỉ bằng ở R2, nên theo quy tắc bằng nhau là không hơn, quy trình không hơn công cụ nào trong ba. Câu "quy trình đạt hai yêu cầu cho CWE-78 Python" vì vậy chưa có căn cứ. <!-- nguồn: docs/plans/pipeline-v2.md:510-556 (so với Bandit: dòng 540-547), artifacts/cwe78-redesign/heldout/REPORT-HELDOUT.md:80-82, artifacts/cwe78-heldout2/REPORT-HELDOUT2.md:81-88, docs/thesis/de-an/NGUON-KET-QUA.md#4 -->

*(4) Với JS/TS, cấu hình của biểu mẫu (P0) không đạt R1 trên cả ba tập đo nó.* Ở H3-JS, P0 có 28 mục sai, ba công cụ có 6–7. Ở H4-JS, P0 có 10 mục an toàn, ba công cụ có 3, 3 và 0. Ở H5-JS, con số là 11 so với 2, 5 và 3. Mục sai của JS/TS phần lớn là lệnh dựng từ giá trị nội bộ qua tham số, lời gọi không qua shell với chương trình là biến, hay giá trị đã được kiểm; quy tắc lệnh hằng không với tới. Hai hướng thay đổi đều đổi R2 lấy R1: tách danh sách (H4-JS) giảm mục an toàn từ 10 xuống 3 nhưng mất 5 ca khỏi danh sách rà; đòi công cụ thứ hai xác nhận (H5-JS) đưa về 0 nhưng đẩy 12 ca sang danh sách tham khảo. Hướng đạt chưa nằm trong biểu mẫu. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#4, docs/research.md:727-756 -->

*(5) Ở các nhóm chỉ phát hiện, chất lượng của nhóm là chất lượng của công cụ.* CodeQL tìm 2/60 ca CWE-79 ở E5; với CWE-918 ở GHSA, nó tìm 1/20 ca Python và 2/21 ca JS/TS. Semgrep tìm thêm ca, nhưng mỗi ca thêm tốn khoảng 573 mục rà ở E5 và 223 mục với luật R, so với trần 20. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A; CWE-918: docs/plans/multi-cwe.md:4019-4033 (Python 1/20 ca có lời gọi trong kho; JS/TS 2/21 cặp đo hoàn tất, 2/23 ca trong phạm vi) -->

*(6) CodeQL chiếm phần lớn thời gian chạy.* Một lượt quét package npm nhỏ mất khoảng 15 giây, phần lớn là CodeQL; một kho Python ở E9 mất tới 163 giây. Bước bằng chứng không nhỏ: trên lượt OWASP (dữ liệu phát triển), hai bước bằng chứng chiếm 14 s trong 53 s; ở I4 (lượt quét lại ngoài đăng ký), bằng chứng CodeQL mất 28 s. Sổ lý do dưới 1 ms; luật mới gần như không đổi tổng thời gian (746 so với 753 s ở H3-JS). Joern đắt nhất: tới 71 s cho một kho và ảnh worker lớn gấp đôi. Chưa có ngưỡng thời gian nào được chốt trước, nên chương không đánh giá chi phí là chấp nhận được hay không; thời gian rà của con người chưa được đo. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#3, docs/thesis/chuong-3-thuc-nghiem.md:611, 616-628 -->

*(7) Các yếu tố đe dọa tính hợp lệ.*

- **Nhãn:** do AI gán, thường hai luồng của cùng một mô hình, chưa có người rà thứ hai; nhiều số R1 là cận dưới.
- **Cỡ và độ tập trung:** 11 ca ở mỗi tập NVD, 1 ca ở tập kiểm tra thứ ba; một kho chiếm 26 trong 37 mục có lỗi ở cổng 5.
- **Khan hiếm dữ liệu:** 173 kho cho 1 ca ở tập kiểm tra thứ ba; 8 650 advisory cho nhiều nhất 4 ca ở H6.
- **Lượt quét dở** bị loại khỏi bảng chính, như 11 ca ở H5-JS.
- **Ai thiết kế, ai chấm:** người điều phối vừa xây hồ sơ vừa chấm; quy tắc của H5-JS được rút ra từ bảng số của H4-JS. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:7-28, docs/thesis/de-an/NGUON-KET-QUA.md#1A, artifacts/cwe89-r1/g5/measure/REPORT.md:91-112, artifacts/cwe78-js-h5/REPORT.md:40-41, 123-124 -->

Sai khác so với giao thức được ghi trong `DEVIATIONS.md` của từng tập; không sai khác nào được dùng để đổi phán quyết nguyên văn.

## 3.5. Kết chương

Chương 3 đã đánh giá quy trình trên các tập kiểm tra chốt băm trước và đo một lần, theo hai yêu cầu, với từng công cụ một.

Về phát hiện, lấy hợp các công cụ tìm được nhiều ca hơn CodeQL và Semgrep chạy riêng ở CWE-78 (hai ngôn ngữ) và CWE-89 Python. So với công cụ bắt mẫu mạnh nhất, quy trình chỉ bằng hoặc hơn ít; phần lớn lợi ích đến từ Bandit hoặc ESLint. Luồng nối tiếp của đề cương tìm ít ca hơn CodeQL chạy riêng, nên quy trình chuyển sang hợp ứng viên; điều chỉnh này cần người hướng dẫn chấp thuận. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#4 -->

Về giảm cảnh báo sai, bước gạn đã gạn đúng trên dữ liệu chưa thấy (34 và 38 mục có nhãn sai ở hai tập NVD; 5 mục ở E9, 10/10 tính cả bản sau vá), nhưng phần giảm nhỏ và phần lớn các mục này cần giả định môi trường chạy tin cậy. So với từng công cụ, CWE-78 Python hơn Bandit ở R1 nhưng chỉ bằng ở R2, và không thể hơn CodeQL về R1 trên các tập đã đo. CWE-78 JS/TS với cấu hình của biểu mẫu không đạt R1 ở cả ba tập kiểm tra. Kết quả "đạt" duy nhất theo bộ chấm hai trong ba thuộc hồ sơ thử nghiệm `command-injection-js-v0.2` trên H5-JS; mức hơn CodeQL đứng trên ba cảnh báo của một snapshot, và 12 ca chỉ nằm ở danh sách tham khảo. Ở phần mở rộng, không phán quyết chốt trước nào là "đạt" ở cả hai yêu cầu; thí điểm CWE-1471 không tìm được ca nào, còn lượt thử mô hình ngôn ngữ lớn không đạt. <!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#4 -->

Với CWE-78 Python, tập H7 đang được đo; kết quả sẽ được bổ sung vào mục 3.4, và các kết luận về CWE-78 Python ở trên cần được đọc lại khi có kết quả đó. Các giới hạn chính (nhãn do AI gán, tập kiểm tra nhỏ, nguồn dữ liệu công khai gần cạn, chưa đo thời gian rà của người dùng) được tổng hợp cùng hướng khắc phục trong phần Kết luận.
