# PHỤ LỤC

## Phụ lục A. Các vòng đo đã lược khỏi Chương 3

Bảng liệt kê mọi vòng đo trong `NGUON-KET-QUA.md` mục 1 mà Chương 3 chỉ nêu gọn. Cột "Bảng" chỉ bảng của Chương 3 có
số liệu của vòng đó. Mọi tập dưới đây đã đo một lần và sau đó chỉ là dữ liệu phát triển; không quét lại. Nhãn từ
15/11 gần như luôn do trợ lý AI gán; học viên chấp nhận cách gán này nhưng chưa rà từng nhãn của các tập kiểm tra. R1 và R2 theo từng công cụ; "đạt" nghĩa là hơn ít nhất hai
trong ba công cụ, bằng nhau không tính là hơn. Ký hiệu: C = CodeQL, S = Semgrep, B = Bandit, E = ESLint cùng
eslint-plugin-security, P = danh sách rà của cấu hình được đo.

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A (quy ước đầu tệp và mục 1A) -->

### A.1. CWE-78 Python

| Ngày | Tập (cỡ) | Phương pháp (cấu hình) | Phán quyết chốt trước | Bảng | Nguồn |
|---|---|---|---|---|---|
| 14/11 | I1 (DSVW) và I3: 4 kho, 7 vị trí lỗi | `command-injection-v0.2` | Nguồn đã đọc không nêu phán quyết. R2: P 7/7; C 5, S 7, B 7 | 3.6 | `docs/thesis/chapter-3-results.md` dòng 235–256 |
| 15/11 | `pairs-v1` giữ lại: 16 cặp CVE, Python và JS | `command-injection-v0.3`, đóng băng trước | Nguồn đã đọc không nêu phán quyết; 0 mục bị gạn. R2: P 7/7 vị trí ở lượt hoàn tất; C 6, S 3, E 4 | 3.7 | `docs/research.md` dòng 336–340 |
| 20/11 | E9: 14 ca ở 14 kho, GHSA `pip` | `command-injection-v0.5` | K1, K2, K3 đều đạt (K1 so với CodeQL; K2 không mất ca của công cụ nào; ở vòng này K3 là "không có ô không đánh giá được", không phải tiêu chí về cảnh báo sai). R2: P 11; C 3, S 4, B 10; 10/10 mục bị gạn là gạn đúng | 3.8 | `artifacts/cwe78-py-eval/REPORT-CWE78-PY.md` dòng 12–49 |
| 20/11 | E10: 5 kho dự trữ | `command-injection-v0.5` | Bước nối bộ chạy: lợi ích chưa kiểm được. R2: P 2; C 0, S 0, B 2 | 3.9 | `docs/thesis/chuong-3-thuc-nghiem.md` dòng 1963 |
| 23/11 | NVD-11: 11 ca, 17 vị trí | `command-injection-v0.7` | Không tuyên bố đạt đồng thời hai mục tiêu; K3 (từ vòng này: ít cảnh báo sai đã xác nhận hơn CodeQL) không đạt vì CodeQL có 0 cảnh báo sai. R2: P 8; C 2, S 1, B 8 | 3.10 | `artifacts/cwe78-redesign/heldout/REPORT-HELDOUT.md` dòng 53–106 |
| 24/11 | Tập kiểm tra thứ hai: 11 ca (xét 224 kho) | `command-injection-v0.7` và `v0.8` | Đạt mục tiêu phát hiện và mục tiêu giảm cảnh báo sai theo thước đo trước–sau; K3 không đạt. R2: P 10; C 2, S 6, B 10 | 3.11 | `artifacts/cwe78-heldout2/REPORT-HELDOUT2.md` dòng 6–30 |
| 24–25/11 | Tập kiểm tra thứ ba: xét 173 kho, được 1 ca, 7 kho được quét | `multi-cwe-v0.19`–`v0.22` | Khuyến nghị "đủ điều kiện đổi"; phát hiện "chưa đủ dữ liệu". R2: 0/1 ở mọi danh sách | 3.12 | `artifacts/cwe78-heldout3/REPORT-HELDOUT3.md` dòng 9–21, 78–93 |
| 29/11 | H6-Py | thành viên `py-v0.1`/`v0.2` | "Không đủ dữ liệu": biết trước khi tải, không tải, không quét | (nêu trong văn bản) | `docs/research.md` dòng 846–851 |
| 30/11 | H7-Py và H7-Inj | `command-injection-py-v0.3` / `multi-cwe-v0.35` | Chưa có kết quả khi kiểm kê; Chương 3 để chỗ `[CHỜ KẾT QUẢ H7]` | — | `artifacts/cwe78-py-h7/MEASURE-PLAN.md` |

### A.2. CWE-78 JavaScript/TypeScript

| Ngày | Tập (cỡ) | Phương pháp (cấu hình) | Phán quyết chốt trước | Bảng | Nguồn |
|---|---|---|---|---|---|
| 14/11 | I1 phần JS: dvna, nodejs-goof (2 vị trí) | `command-injection-v0.2` | Nguồn đã đọc không nêu phán quyết. R2: P 2/2; C 2, E 2 | 3.13 | `docs/thesis/chapter-3-results.md` dòng 237–251 |
| 14/11 | I2 SecBench.js: 52 npm, 43 vị trí ở lượt hoàn tất | `command-injection-v0.2` | Nguồn đã đọc không nêu phán quyết. R2: P 32; C 27, S 12, E 27 | 3.14 | `docs/research.md` dòng 303–312 |
| 17/11 | H2: 22 ca, 44 vị trí | `command-injection-v0.3` và `v0.4` (G5) | Không đưa G5 vào luồng chính (G5 gạn 0). R1 (an toàn): P 14; S 11, C 1, E 4. R2: P 17/22; S 11, C 10, E 11 | 3.15 | `docs/thesis/chuong-3-thuc-nghiem.md` dòng 818–827, 915 |
| 26/11 | H3-JS: 21 ca ở 21 kho, 43 vị trí | `command-injection-v0.11` | Đủ điều kiện đưa vào hai chế độ; yêu cầu 2 đạt với cả ba công cụ, yêu cầu 1 không đạt với công cụ nào | 3.16 | `artifacts/cwe78-js-heldout/REPORT.md` dòng 10–29 |
| 27/11 | H4-JS: bảng chính 30 ca, 80 vị trí | `command-injection-js-v0.1` | "Không đọc được: thiếu kết quả quét"; cách đọc D5 ghi trước khi chấm: không đạt | 3.17 | `artifacts/cwe78-js-flow/heldout/REPORT.md` dòng 9–43 |
| 29/11 | H5-JS: bảng chính 40 ca, 59 vị trí | `command-injection-js-v0.2` | Đạt: hơn S và C, kém E. Khi đếm cảnh báo `publint` tại lời gọi, còn "đạt một phần" | 3.18 | `artifacts/cwe78-js-h5/REPORT.md` dòng 9–39, 69–84 |

### A.3. Tập không nhãn âm và tập chọn theo cơ chế

| Ngày | Tập | Kết quả và phán quyết | Nguồn |
|---|---|---|---|
| 14–15/11 | I4: 210 dòng mã minh họa semgrep-rules | Lượt quét đã đăng ký thất bại; lượt quét lại nằm ngoài đăng ký, lượt đó `partial` nên không gạn gì | `docs/research.md` dòng 313–319 |
| 14–15/11 | I5: 20 công cụ dòng lệnh Python, không nhãn | Gạn 19/145 ứng viên theo G2; đọc lại thì cả 19 là lệnh hằng | `docs/research.md` dòng 320–324 |
| 18/11 | G6, tập bổ sung `multer` (30 kho) | 153 → 69 mục; 0 gạn nhầm; "đạt ngưỡng trên tập bổ sung"; tập chọn theo cơ chế | `docs/thesis/chuong-3-thuc-nghiem.md` dòng 1973 |
| 23/11 | Tập M, CWE-22 (10 kho chọn theo cơ chế G6) | 3 mục gạn đúng ở 2 kho; không dùng cho tiêu chí hai mục tiêu | `artifacts/cwe22-completion/REPORT.md` §3.3 |
| 20/11 | E11 (6 kho, `command-injection-v0.6`) | 662 ứng viên, gạn thêm 0; "chưa đủ dữ liệu" | `docs/thesis/chuong-3-thuc-nghiem.md` dòng 1964 |

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A, #1B -->

### A.4. Các nhóm lỗi mở rộng

| Ngày | Tập (cỡ) | Phương pháp (cấu hình) | Phán quyết chốt trước | Nguồn |
|---|---|---|---|---|
| 21/10 | CWE-22, đợt C: 12 kho, quét được 7, 8 sink | `path-traversal-v0.2`, `v0.3` | v0.3 gạn thêm 0 | `docs/research.md` dòng 159–165 |
| 18/11 | CWE-22 JS/TS, tập kiểm tra: 22 snapshot, 15 ca | `multi-cwe-v0.7` | Chỉ phát hiện và giữ; 0 gạn | `docs/plans/multi-cwe.md` dòng 4367–4369 |
| 18/11 | Dự trữ CWE-22 JS/TS: 20 kho, 30 snapshot | `multi-cwe-v0.9` (G6) | G6 không có ca để áp dụng; 0 gạn | `docs/thesis/chuong-3-thuc-nghiem.md` dòng 1972 |
| 23/11 | CWE-22, tập T: 24 ca NVD | `multi-cwe-v0.18` | Hai mục tiêu: không đạt; G6 gạn 0 | `artifacts/cwe22-completion/REPORT.md` dòng 8–19 |
| 27/11 | CWE-22 Python, tập kiểm tra: 11 ca | `path-traversal-v0.7` / `multi-cwe-v0.30` | Đạt một phần; R1 không đạt với công cụ nào | `artifacts/py-families/heldout/SCORE.md` dòng 1–16 |
| 16/11 | CWE-89, SVEN: 174 cặp hàm, 56 kho | `multi-cwe-v0.3` | Đề xuất dùng thường xuyên (Bandit thêm 45 ca dương) | `docs/plans/multi-cwe.md` §22.4 |
| 19/11 | CWE-89, E7: 15 kho đo được | `multi-cwe-v0.9` | Bật thường xuyên theo giao thức, nhưng đảo khi bỏ một kho | `docs/research.md` dòng 457–470 |
| 20/11 | CWE-89, E8: 9 kho; 7 kho NVD, 33 vị trí | `v0.12`/`v0.13`, `v0.15`–`v0.17` | Kiểm chứng quy trình; v0.17 không đạt tiêu chí 1, giữ thử nghiệm | `artifacts/cwe89-deep-eval/REPORT-DEEP.md` dòng 145–204 |
| 26/11 | CWE-89, G10: 17 kho | `multi-cwe-v0.25` | Không an toàn như đã xây: không tích hợp | `artifacts/cwe89-g10-heldout/REPORT-G10.md` dòng 9–22 |
| 28/11 | CWE-89, cổng 4: 120 kho mới | Hợp trừ D | Dừng | `artifacts/cwe89-r1/g4/measure/REPORT.md` dòng 3–7 |
| 28–29/11 | CWE-89, cổng 5: 160 kho mới | Danh sách nền Bandit | Đạt so với Bandit; không đạt so với S và C | `artifacts/cwe89-r1/g5/measure/REPORT.md` dòng 3–11 |
| 16/11 | CWE-79, OSSF CVE Benchmark: 49 ca, 41 đo được; nhãn không độc lập với CodeQL | `multi-cwe-v0.5` | Không có phán quyết chốt trước; C 14/41 | `docs/research.md` dòng 388–395 |
| 16/11 | CWE-79, E5: 60 advisory GHSA npm | C so với C ∪ S | Không tích hợp Semgrep (573 mục rà thêm mỗi ca thêm, trần 20) | `docs/plans/multi-cwe.md` §25.4–25.6 |
| 21/11 | CWE-79, 46 ca GHSA npm, luật ghép HTML | 8 luật Semgrep | Không được tích hợp (khoảng 223 mục mỗi ca thêm) | `docs/thesis/chuong-3-thuc-nghiem.md` §3.3.17 |
| 27/11 | CWE-79 Python, tập kiểm tra: 8 ca | `cross-site-scripting-py-v0.1` / `v0.30` | Không đạt | `artifacts/py-families/heldout/SCORE.md` dòng 18–27 |
| 17/11 | CWE-918: 64 advisory GHSA | `ssrf-v0.1` | CodeQL phát hiện rất ít ca | `docs/plans/multi-cwe.md` §27.4 |
| 19/11 | CWE-918, MCP: 8 kho | `multi-cwe-v0.9`, truy vấn MCP | Dừng, không tích hợp | `docs/research.md` dòng 450–456 |
| 18/11 | CWE-1471: Fastify, Qwik | — | Không cấu hình nào trúng; chưa bật mặc định | `docs/research.md` dòng 445–448 |
| 26/11 | LLM giải thích, 57 mục CWE-89 | — | Không đạt; không tích hợp | `docs/research.md` dòng 703–709 |

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md#1A (CWE-22, CWE-89, CWE-79, CWE-918); Chương 3 gộp các dòng này vào Bảng 3.20 -->

## Phụ lục B. Đăng ký trước và chốt băm

Đề án dùng hai cơ chế để một kết quả không bị sửa theo kết quả. Cả hai đã được thực hành trong các vòng đo, nhưng cách
thực hành không đồng đều giữa các vòng.

**Đăng ký trước.** Trước khi quét, người thực hiện ghi giao thức: cách chọn mẫu, cấu hình đo, truy vấn, bộ chấm và
tiêu chí phán quyết. Dữ liệu được chọn và khóa trước khi quét. Nhãn tách khỏi đầu vào của công cụ quét. Bộ chấm chốt
trước theo đúng thước đo "hơn ít nhất hai trong ba công cụ, bằng nhau không tính là hơn" chỉ có ở H4-JS và H5-JS. Với
các vòng khác, phán quyết theo tiêu chí riêng của từng vòng (K, M, D, T). Ngưỡng hai trong ba là cách người điều phối
(trợ lý AI điều phối các phép đo) diễn giải thước đo của học viên, được ghi trong báo cáo H5.

<!-- nguồn: docs/research.md §6 ("Khóa trước khi chạy", "Dữ liệu đã xem là dữ liệu phát triển"); docs/thesis/de-an/NGUON-KET-QUA.md#1 (quy ước "Đạt theo hai trong ba", "Các bộ chấm khác") -->

**Chốt băm.** Giao thức, mẫu, truy vấn và bộ chấm được khóa trước khi quét bằng giá trị băm SHA-256 ghi trong tệp
khóa (`*.sha256`, `FREEZE_v0.3_dual.json` hoặc `profile.json` của hồ sơ). Không sửa tệp đã khóa; mọi thay đổi tạo một
phiên bản và một khóa mới kèm lý do. Khi chạy, worker kiểm băm của mọi hồ sơ và công cụ quét, rồi chạy công cụ theo hồ
sơ đã ghim. Phiên bản công cụ cũng được ghim: Semgrep 1.178.0, CodeQL 2.27.1, `python-all` 7.2.6, `python-queries`
1.8.11, `javascript-queries` 2.4.6.

<!-- nguồn: AGENTS.md#Documentation (tài liệu khóa, SHA-256 trong manifest); docs/research.md §6 (phiên bản đã ghim); docs/thesis/de-an/NGUON-KET-QUA.md#2 (worker kiểm hash của mọi profile và scanner) -->

**Giữ thất bại.** Lỗi tải, lỗi quét và kết quả bất lợi được giữ nguyên, không thay mẫu. Một tập đã đo thì trở thành
dữ liệu phát triển và không được quét lại; vì thế đề án chỉ gọi tập kiểm tra là "đo một lần". Trường hợp biết trước là
không đủ dữ liệu (H6-Py) thì không tải và không quét.

**Giới hạn.** Thư mục `artifacts/` không được quản lý phiên bản, nên các tệp kết quả chỉ có trên máy thực hiện. Nhãn
do trợ lý AI gán, thường là hai luồng của cùng một mô hình, nên không phải hai người độc lập cùng xác nhận.

<!-- nguồn: docs/research.md §6 ("Giữ thất bại"); docs/thesis/de-an/NGUON-KET-QUA.md#4 (mục "Không được nói") và #5 (Nhãn; Commit) -->

## Phụ lục C. Hướng dẫn chạy nguyên mẫu

Yêu cầu: Docker Desktop hoặc Docker Engine kèm Compose từ 2.24.4; không cần cài Node.js, Python, PostgreSQL hay Redis
trên máy. Lần đầu cần tải ảnh và bản CodeQL đã ghim.

```bash
# 1. Dựng toàn bộ ứng dụng
docker compose up --build -d --wait --wait-timeout 900
docker compose ps -a
```

Giao diện nằm ở <http://localhost:5173>; tài liệu API ở <http://localhost:8000/api/docs>; kiểm tra sẵn sàng ở
<http://localhost:8000/api/v1/health/ready>. Hai dịch vụ `migrate` và `storage-init` kết thúc với `Exited (0)` là bình
thường.

2. Mở giao diện, tạo một dự án, rồi tạo lượt quét với hồ sơ "CWE-78 · Command injection (thêm Bandit, ESLint)" cho nguồn
   GitHub: owner `OWASP-Benchmark`, repo `BenchmarkPython`, commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`. Lượt quét
   mất khoảng 1–3 phút; đây là dữ liệu phát triển.
3. Trên trang lượt quét, bấm "Đã gạn" để xem ứng viên bị gạn và mở lại cảnh báo gốc; cuộn tới "Báo cáo trước–sau"; tải
   báo cáo JSON và SARIF hợp nhất.
4. Dựng lại một phần số liệu từ báo cáo đã lưu trong kho mã, không cần chạy ngăn xếp: ba lệnh dưới đây cho số của thí
   điểm OWASP (dữ liệu phát triển), Bảng 3.14 (I2) và tập I3 (một phần Bảng 3.6). Các bảng khác của Chương 3 lấy từ
   `artifacts/`, thư mục không được Git quản lý, nên chỉ dựng lại được trên máy của học viên.

<!-- nguồn: docs/thesis/de-an/NGUON-KET-QUA.md:27-28; experiments/evaluation/independent-secbench và independent-python là I2 và I3 (docs/research.md:303-312) -->

```bash
python experiments/evaluation/before_after.py \
  experiments/evaluation/inputs/owasp-benchmarkpython-v0.2 \
  --labels experiments/labels/owasp-python-cwe78-expectations.json
python experiments/evaluation/independent-secbench/configurations.py \
  experiments/evaluation/independent-secbench/labels.json \
  experiments/evaluation/independent-secbench/inputs
python experiments/evaluation/independent-secbench/configurations.py \
  experiments/evaluation/independent-python/labels.json \
  experiments/evaluation/independent-python/inputs
```

Để dừng hoặc xóa: `docker compose stop`, `docker compose down`. Chỉ dùng `down --volumes` khi chủ động muốn xóa dữ liệu
cục bộ. Hồ sơ nhiều nhóm lỗi trong một lượt quét chọn được trên biểu mẫu tạo lượt quét; quét thường dùng
`multi-cwe-v0.26`, rà sâu dùng `multi-cwe-v0.27`. Nguyên mẫu chạy cục bộ cho một người dùng, không có đăng nhập.

<!-- nguồn: docs/thesis/README.md#Chạy và trình diễn (bước 1-4, lệnh và commit); README.md#Chạy toàn bộ bằng Docker (yêu cầu, địa chỉ, dừng và xóa); docs/thesis/de-an/NGUON-KET-QUA.md#2 (chế độ hiện hành của form, một người dùng không đăng nhập) -->
