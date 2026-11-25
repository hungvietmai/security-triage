# Đặc tả profile parser-differential-js-v0.1: CWE-1471 JS/TS và quy tắc G7

- **Ngày:** 2026-11-18.
- **Trạng thái:** **thử nghiệm** (đợt thí điểm CWE-1471, [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md),
  mục 30). Không phải mặc định của form.
- **Kiểu profile:** `detection`, schema 1, có phép đối chiếu (`crosscheck`). Profile chỉ chạy như thành viên
  JavaScript/TypeScript của nhóm `parser-differential` trong `multi-cwe-v0.10`, trên database CodeQL do thành
  viên đứng đầu tạo ra.
- **Phát hiện:** truy vấn `queries/interpretation_pairs.ql` (`st/cwe-1471-js/interpretation-pair`) của gói
  `rules/codeql/parser-differential-js-v0.1` (gói của dự án, các tệp ghim trong `profile.json`). Mỗi kết quả là
  một *bước kiểm tra* (cổng) quyết định trên giá trị `Content-Type` của request, kèm mọi *bộ đọc* body của cùng
  gói nêu cùng một loại media. Mỗi kết quả là một đơn vị, mức `U`.

## Quy tắc G7 (`G7_JS_CONTENT_TYPE_AGREEMENT`)

Phép đối chiếu (`backend/app/triage/parser_differential.py`) đánh giá điều kiện của cổng và của từng bộ đọc trên
tập giá trị thử `rfc9110-media-type-v0.1`: 22 giá trị cho mỗi loại media mà hai bước cùng nêu, chia lớp A0, A1,
A2, U1–U5, M1 như mục 5 của giao thức thí điểm.

- **Không nhất quán** (giữ để rà, lý do `interpreters_disagree`): có một giá trị mà cổng không nhận ra trong khi
  một bộ đọc vẫn nhận; lý do nêu vị trí cổng, vị trí bộ đọc, giá trị và lớp của nó.
- **Nhất quán** (gạn, quyết định `F7_INTERPRETATIONS_AGREE`): mọi giá trị thử đều đánh giá được và cổng nhận ra
  mọi giá trị mà mọi bộ đọc nhận. Cảnh báo gốc vẫn ở SARIF xuất ra.
- **Không xác định** (giữ, `crosscheck_undetermined`): một phép toán, một biểu thức chính quy hay một phép thử
  khác ngoài header mà bộ đánh giá không mô hình hóa.
- **Giữ** khi lượt phát hiện chưa hoàn tất (`run_incomplete`) hoặc cảnh báo không mang mô tả của một cặp
  (`not_an_interpretation_pair`).
- Cổng *skip-gate* nhận ra một giá trị khi điều kiện bỏ qua của nó sai; cổng *reject-gate* nhận ra một giá trị
  khi điều kiện từ chối của nó đúng, với mọi phép thử khác trong chuỗi `&&` coi như đúng. Một phép thử khác nằm
  dưới `||` hay `!` làm kết quả không xác định.
