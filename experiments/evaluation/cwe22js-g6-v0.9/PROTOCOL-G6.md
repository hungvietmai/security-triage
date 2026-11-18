# Giao thức đo quy tắc gạn G6 (CWE-22 JS/TS, `multi-cwe-v0.9`), chốt trước khi mở tập dự trữ

Tệp này, các script nó nêu, manifest của profile và gói bằng chứng được băm vào `LOCK-G6.json` **trước khi** dựng
ca, quét hay đọc mã của bất kỳ kho nào trong tập dự trữ CWE-22 hay phần đánh giá bổ sung.

## 1. Đối tượng đo

- Profile `multi-cwe-v0.9`, thành viên `path-traversal-js-v0.3`, gói `rules/codeql/path-traversal-evidence-js-v0.1`,
  quy tắc G6 (`backend/app/triage/path_evidence.py`), đường chạy (`backend/app/workflows/scans/families.py`,
  `detection.py`); mã băm từng tệp ở `LOCK-G6.json`.
- Image worker và API dựng từ đúng cây mã đó, gắn nhãn `v09-measure`; ID image ghi vào bản ghi lượt chạy.

## 2. Tập đo

- **A. Tập dự trữ CWE-22**: 20 kho, phần `reserve` của `../ghsa/candidates.json` (kiểm kê chốt 2026-11-18T02:14:22Z).
  Ca dựng bằng `build_reserve.py`: đúng các quy tắc của `../ghsa/build_cases.py` (một ca mỗi kho, commit sửa có một
  commit cha, tệp JS/TS đủ điều kiện, tối đa 400 dòng, kho lưu trữ trong giới hạn), theo thứ tự cố định, không giới
  hạn số ca. Hai snapshot mỗi ca (trước và sau bản vá).
- **B. Tập đánh giá bổ sung**: phần `held_out` của nguồn chủ đề `multer` (`../topic/`, chốt 09:07:34Z, lệch T1),
  dựng bằng `../topic/build_cases_t1.py held_out 30 LOCK-G6.json`, một snapshot mỗi kho. **B chỉ được mở** khi, sau
  khi quét xong A, G6 gạn đơn vị ở **ít hơn 2 kho** của A: khi đó A thiếu ca để kiểm ngưỡng. Quyết định này dựa trên
  đầu ra quét, trước mọi nhãn.

## 3. Chạy

- Mỗi snapshot một lượt quét qua API với `profile = multi-cwe-v0.9`, lần lượt từng lượt (không song song).
- Ba mức trên **cùng một đầu ra**: **CodeQL riêng** = mọi cảnh báo của lượt `codeql-path-traversal` (JavaScript);
  **sau gộp** = các đơn vị của thành viên (một vùng được báo mỗi đơn vị; giống hệt `multi-cwe-v0.8` theo kiểm thử
  `test_path_evidence_rule.py`); **sau gạn** = các đơn vị không bị G6 gạn.
- Thời gian: giây của lượt `codeql-path-traversal`, của lượt `codeql-evidence-path-traversal` (thời gian tăng thêm)
  và của cả lượt quét.

## 4. Đơn vị đếm và lượt chạy dở

- Một **mục rà** là một đơn vị (vùng được báo: tệp, dòng và cột bắt đầu) của nhóm CWE-22 trong lượt JavaScript.
- Một **lượt chạy dở** là snapshot mà lượt quét thất bại (không có kết quả), quét trên kho lưu trữ khác bản đã ghim,
  hoặc một trong hai lượt CWE-22 JavaScript (`codeql-path-traversal`, `codeql-evidence-path-traversal`) không
  `completed`. G6 không gạn gì khi lượt bằng chứng hay lượt phát hiện chưa xong (giữ với lý do). Các đơn vị của lượt
  chạy dở được báo trong một bảng riêng và không vào bảng chính. Lượt quét `partial` vì một nhóm **khác** (ví dụ lượt
  Semgrep của `sql-injection`) vẫn vào bảng chính; số lượt như vậy được báo kèm.

## 5. Nhãn

- Mọi đơn vị CWE-22 JS của bảng chính được một **người rà độc lập** gán nhãn (Có lỗi, An toàn, Chưa xác định),
  không phải phiên điều phối này. Gói rà (`make_packets_g6.py`) cho mỗi đơn vị: rule, vùng, thông điệp, các bước của
  luồng CodeQL đầu tiên kèm dòng mã, mã quanh điểm chìm, và mọi cấu hình multer của snapshot dưới dạng văn bản.
  Gói **không** có quyết định, lý do hay lượt bằng chứng của hệ thống; đơn vị bị gạn và bị giữ trộn lẫn theo thứ tự
  khóa.
- Người rà độc lập là một trợ lý AI chạy ngoài phiên điều phối, chỉ nhận gói rà (chủ đề án đã chấp nhận dùng trợ lý AI
  làm người kiểm chuẩn); nhãn ghi rõ điều đó. Kèm theo là `answers.json` trống cùng định dạng, để một người rà là
  con người trả lời sau; khi có, kết quả được chấm lại bằng cùng script và báo cạnh kết quả của trợ lý AI.

## 6. Chấm (`score_g6.py`)

- Mỗi tập (A, và B nếu mở): số mục rà ở ba mức; số đơn vị bị gạn; **gạn đúng** (bị gạn, nhãn An toàn); **gạn nhầm**
  (bị gạn, nhãn Có lỗi hoặc Chưa xác định); Có lỗi được giữ; Chưa xác định được giữ; thời gian.
- **Ba số song song** cho gạn đúng: số mục, số **phép kiểm độc lập** và số kho. Một phép kiểm là chữ ký
  `checks.signature` của các cấu hình multer mà thông điệp bằng chứng của đơn vị nêu (phần liên quan tới chứng minh
  sau chuẩn hóa: bỏ khoảng trắng, chú thích; thay chuỗi, số và tên biến cục bộ bằng ký hiệu chung). Hai đơn vị có
  cùng chữ ký là một phép kiểm, kể cả khi ở hai kho: mã sao chép chỉ tính một lần.
- Báo riêng kết quả theo tiêu chí cũ (số mục, số kho).
- **Các lựa chọn khi đếm, chốt ở đây:**
  - Chuỗi và mẫu chuỗi (template) được thay bằng một ký hiệu, nên hai tên tệp khác nhau chỉ ở phần trong mẫu là
    **một** phép kiểm. Cách này thận trọng: có thể gộp hai cấu hình thật ra khác nhau, không bao giờ tách một cấu
    hình làm hai.
  - Một chữ ký đã gặp trên dữ liệu phát triển (ví dụ `dest: S`) **vẫn được tính** khi nó gạn đúng trên tập đánh giá:
    tập đánh giá đo độ đúng trên mã mới. Báo cáo ghi thêm số phép kiểm khi bỏ các chữ ký đã gặp ở dữ liệu phát triển.
  - Hai kho chép mã của nhau mà có cùng chữ ký là một phép kiểm; ngưỡng "2 phép kiểm ở 2 kho" đòi hai chữ ký **khác
    nhau** ở hai kho **khác nhau**, nên kho chép không làm đạt ngưỡng.

## 7. Ngưỡng bật mặc định

G6 (tức `multi-cwe-v0.9`) chỉ được đề xuất làm mặc định khi **cả hai** điều sau đúng:

1. trên A (hoặc trên B khi B được mở theo §2), G6 **gạn đúng ở ít nhất 2 phép kiểm độc lập thuộc ít nhất 2 kho khác
   nhau**;
2. trên **mọi** tập đã đo, **0** đơn vị Có lỗi hoặc Chưa xác định bị gạn.

Nếu có gạn nhầm: không bật; sửa trên dữ liệu phát triển và đánh giá phiên bản sửa trên một tập mới. Kết quả âm được
ghi như kết quả dương.
