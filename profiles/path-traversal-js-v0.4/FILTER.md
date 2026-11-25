# Đặc tả profile path-traversal-js-v0.4: G6 có sổ lý do (CWE-22 JS/TS)

- **Ngày:** 2026-11-23.
- **Trạng thái:** **thử nghiệm**. Kế hoạch và kết quả: [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 42.
- **Kiểu profile:** `detection`, schema 1, có gói bằng chứng.
- **Phạm vi:** chỉ chạy như thành viên JavaScript/TypeScript của nhóm `path-traversal` trong `multi-cwe-v0.18`.
- **Giống hệt `path-traversal-js-v0.3`:**
  - phát hiện: tệp cấu hình `profiles/path-traversal-js-v0.3/javascript.json`, truy vấn `js/path-injection` và
    `js/zipslip`;
  - gói bằng chứng `rules/codeql/path-traversal-evidence-js-v0.1/`: cùng hai truy vấn, cùng hash, cùng giới hạn 180 giây;
  - quy tắc G6 (`backend/app/triage/path_evidence.py`): [FILTER.md của v0.3](../path-traversal-js-v0.3/FILTER.md),
    mục 2.
- `path-traversal-js-v0.3` và `multi-cwe-v0.9`/`v0.12` không đổi.

## 1. Sổ lý do (`"adjudication": {"reasons": "per-reason-v1"}`)

`backend/app/triage/path_evidence_ledger.py` (phiên bản `path-evidence-ledger-v1`) nhận quyết định của G6 và ghi cho
**từng cảnh báo** của mỗi đơn vị:

- **Trạng thái:**
  - `refuted` (G6) khi đơn vị bị gạn;
  - `open` khi đường dẫn không được chứng minh, hoặc lời gọi chưa được bao phủ;
  - `not_checked` khi lượt dở, bước bằng chứng lỗi, luật không được xét (`js/zipslip`) hay truy vấn đối chứng không báo
    đúng vùng.
- **Điều kiện đã kiểm**, mỗi điều kiện đúng, sai hay chưa xét:
  - lượt phát hiện và lượt bằng chứng hoàn tất;
  - luật được gói bằng chứng xét;
  - truy vấn đối chứng báo đúng vùng và nêu lời gọi;
  - truy vấn bằng chứng chứng minh toàn bộ đường dẫn do máy chủ chọn. Trong truy vấn, điều này đã gồm: mọi nguồn là
    tệp tải lên, và mọi cấu hình multer trong database được chứng minh;
  - mọi đường dẫn khác trong lời gọi được chứng minh;
  - mọi cảnh báo trong lời gọi đã bị bác bỏ.
- **Phạm vi bằng chứng:** vị trí, lời gọi, các vị trí khác trong lời gọi và trạng thái của từng vị trí.
- **Luồng của cảnh báo:** các nguồn trong `relatedLocations` của kết quả, mỗi luồng cùng trạng thái với cảnh báo.
- **Liên kết SARIF:**
  - `raw_id` của cảnh báo;
  - `control_raw_id` và `evidence_raw_id`: kết quả trong SARIF của lượt `codeql-evidence-path-traversal`;
  - vị trí của cảnh báo trong `/report.sarif`, có trong chi tiết đơn vị.
- **Giả định của chứng minh:**
  - `checked_by_query`, tức truy vấn tự kiểm: cấu hình multer, dải phiên bản multer khi dùng tên gốc, nguồn là tệp tải
    lên;
  - `declared`, tức thuộc mô hình đe dọa của quy tắc, không kiểm được từ mã: thư mục và biến môi trường do người vận
    hành đặt; multer và busboy hành xử như mã đã đọc.

## 2. Khác G6 về quyết định: bao phủ cả lời gọi

G6 chỉ xét các vị trí truy vấn đối chứng báo. Một cảnh báo khác nằm trong **vùng của cùng lời gọi** không được G6 tính,
nên có thể để một đường dẫn anh em bị gạn:

- cảnh báo `js/zipslip`;
- một vị trí `js/path-injection` mà truy vấn đối chứng không khớp vùng.

Sổ lý do thêm một điều kiện: một đơn vị G6 gạn được giữ khi có cảnh báo nào khác của thành viên này nằm trong vùng lời
gọi của nó mà chưa bị bác bỏ.

- Mã: `another_alert_in_the_call_not_refuted`.
- Quyết định: `F6_KEPT_CALL_NOT_COVERED`.

Mọi quyết định khác là của G6.
